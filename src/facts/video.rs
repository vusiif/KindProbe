use std::io::{Read, Seek, SeekFrom};

use crate::budget::BudgetReader;
use crate::model::DetectError;

use super::{EncodingDetail, FactsOutcome, RecompressibilityHint, VideoEncodingFacts};

const MAX_ISOBMFF_TOP_BOXES: usize = 64;
const MAX_MOOV_BYTES: usize = 1024 * 1024;
const MAX_AVI_HDR_BYTES: usize = 32 * 1024;
const MAX_EBML_SCAN_BYTES: usize = 64 * 1024;

fn is_uncompressed_isobmff_video(fourcc: &str) -> bool {
    matches!(
        fourcc,
        "raw " | "v210" | "r210" | "2vuy" | "yuv2" | "UYVY" | "YUY2" | "v308" | "v408" | "v410"
    )
}

fn is_uncompressed_isobmff_audio(fourcc: &str) -> bool {
    matches!(
        fourcc,
        "lpcm" | "sowt" | "twos" | "raw " | "fl32" | "fl64" | "in24" | "in32" | "NONE"
    )
}

fn is_uncompressed_avi_video(fourcc: &str) -> bool {
    matches!(
        fourcc,
        "RGB" | "DIB" | "RAW" | "YUY2" | "UYVY" | "I420" | "YV12" | "IYUV" | "v210"
    )
}

fn is_uncompressed_ebml_video(codec_id: &str) -> bool {
    codec_id.eq_ignore_ascii_case("V_UNCOMPRESSED")
}

fn is_uncompressed_ebml_audio(codec_id: &str) -> bool {
    codec_id.starts_with("A_PCM/")
}

fn format_fourcc(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(4);
    for &b in bytes.iter().take(4) {
        if b.is_ascii_graphic() || b == b' ' {
            s.push(b as char);
        } else {
            s.push('?');
        }
    }
    s.trim_end().to_string()
}

fn push_unique(vec: &mut Vec<String>, val: String) {
    if !val.is_empty() && !vec.contains(&val) {
        vec.push(val);
    }
}

fn compute_bitrate_kbps(file_size: Option<u64>, duration_millis: Option<u64>) -> Option<u64> {
    let bytes = file_size?;
    let ms = duration_millis?;
    if ms == 0 {
        return None;
    }
    // bytes * 8 bits / ms == kbps
    let kbps = (u128::from(bytes) * 8) / u128::from(ms);
    u64::try_from(kbps).ok()
}

fn classify_video_hint(facts: &VideoEncodingFacts) -> RecompressibilityHint {
    if facts.has_uncompressed_video {
        RecompressibilityHint::HighGeneric
    } else if facts.has_uncompressed_audio {
        RecompressibilityHint::MediumGeneric
    } else if !facts.video_codecs.is_empty() || !facts.audio_codecs.is_empty() {
        RecompressibilityHint::AlreadyCompressed
    } else {
        RecompressibilityHint::Unknown
    }
}

fn iter_boxes(data: &[u8]) -> Vec<(&[u8; 4], &[u8])> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos + 8 <= data.len() {
        let size32 = u32::from_be_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]);
        let fourcc: &[u8; 4] = match data[pos + 4..pos + 8].try_into() {
            Ok(f) => f,
            Err(_) => break,
        };
        let (hdr_len, box_len) = if size32 == 1 {
            if pos + 16 > data.len() {
                break;
            }
            let size64 = u64::from_be_bytes([
                data[pos + 8],
                data[pos + 9],
                data[pos + 10],
                data[pos + 11],
                data[pos + 12],
                data[pos + 13],
                data[pos + 14],
                data[pos + 15],
            ]);
            let Ok(sz) = usize::try_from(size64) else {
                break;
            };
            (16usize, sz)
        } else if size32 == 0 {
            (8usize, data.len() - pos)
        } else {
            (8usize, size32 as usize)
        };
        if box_len < hdr_len || pos.saturating_add(box_len) > data.len() {
            break;
        }
        out.push((fourcc, &data[pos + hdr_len..pos + box_len]));
        pos += box_len;
    }
    out
}

fn parse_moov_payload(moov: &[u8], file_size: Option<u64>) -> VideoEncodingFacts {
    let mut duration_millis: Option<u64> = None;
    let mut width: Option<u32> = None;
    let mut height: Option<u32> = None;
    let mut video_codecs = Vec::new();
    let mut audio_codecs = Vec::new();
    let mut has_uncompressed_video = false;
    let mut has_uncompressed_audio = false;

    for (fourcc, payload) in iter_boxes(moov) {
        if fourcc == b"mvhd" && payload.len() >= 20 {
            let version = payload[0];
            if version == 0 && payload.len() >= 20 {
                let timescale =
                    u32::from_be_bytes([payload[12], payload[13], payload[14], payload[15]]);
                let duration =
                    u32::from_be_bytes([payload[16], payload[17], payload[18], payload[19]]);
                if timescale > 0 && duration > 0 {
                    duration_millis = Some((u64::from(duration) * 1000) / u64::from(timescale));
                }
            } else if version == 1 && payload.len() >= 32 {
                let timescale =
                    u32::from_be_bytes([payload[20], payload[21], payload[22], payload[23]]);
                let duration = u64::from_be_bytes([
                    payload[24],
                    payload[25],
                    payload[26],
                    payload[27],
                    payload[28],
                    payload[29],
                    payload[30],
                    payload[31],
                ]);
                if timescale > 0 && duration > 0 {
                    let ms = (u128::from(duration) * 1000) / u128::from(timescale);
                    duration_millis = u64::try_from(ms).ok();
                }
            }
        } else if fourcc == b"trak" {
            let mut trak_w = None;
            let mut trak_h = None;
            let mut handler_type: Option<[u8; 4]> = None;
            let mut stsd_codecs: Vec<[u8; 4]> = Vec::new();

            for (t_fcc, t_body) in iter_boxes(payload) {
                if t_fcc == b"tkhd" && t_body.len() >= 84 {
                    let version = t_body[0];
                    let off = if version == 1 { 88 } else { 76 };
                    if t_body.len() >= off + 8 {
                        let w = u32::from_be_bytes([
                            t_body[off],
                            t_body[off + 1],
                            t_body[off + 2],
                            t_body[off + 3],
                        ]) >> 16;
                        let h = u32::from_be_bytes([
                            t_body[off + 4],
                            t_body[off + 5],
                            t_body[off + 6],
                            t_body[off + 7],
                        ]) >> 16;
                        if w > 0 && h > 0 {
                            trak_w = Some(w);
                            trak_h = Some(h);
                        }
                    }
                } else if t_fcc == b"mdia" {
                    for (m_fcc, m_body) in iter_boxes(t_body) {
                        if m_fcc == b"hdlr" && m_body.len() >= 12 {
                            if let Ok(ht) = m_body[8..12].try_into() {
                                handler_type = Some(ht);
                            }
                        } else if m_fcc == b"minf" {
                            for (mi_fcc, mi_body) in iter_boxes(m_body) {
                                if mi_fcc == b"stbl" {
                                    for (s_fcc, s_body) in iter_boxes(mi_body) {
                                        if s_fcc == b"stsd" && s_body.len() >= 16 {
                                            let count = u32::from_be_bytes([
                                                s_body[4], s_body[5], s_body[6], s_body[7],
                                            ])
                                            .min(8);
                                            let mut p = 8usize;
                                            for _ in 0..count {
                                                if p + 8 > s_body.len() {
                                                    break;
                                                }
                                                let sz = u32::from_be_bytes([
                                                    s_body[p],
                                                    s_body[p + 1],
                                                    s_body[p + 2],
                                                    s_body[p + 3],
                                                ])
                                                    as usize;
                                                if sz < 8
                                                    || p.checked_add(sz)
                                                        .is_none_or(|end| end > s_body.len())
                                                {
                                                    break;
                                                }
                                                if let Ok(cf) = s_body[p + 4..p + 8].try_into() {
                                                    stsd_codecs.push(cf);
                                                }
                                                p += sz;
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            match handler_type.as_ref() {
                Some(b"vide") => {
                    if width.is_none() {
                        width = trak_w;
                        height = trak_h;
                    }
                    for raw_cc in &stsd_codecs {
                        let raw_str = std::str::from_utf8(raw_cc).unwrap_or("");
                        if is_uncompressed_isobmff_video(raw_str) {
                            has_uncompressed_video = true;
                        }
                        push_unique(&mut video_codecs, format_fourcc(raw_cc));
                    }
                }
                Some(b"soun") => {
                    for raw_cc in &stsd_codecs {
                        let raw_str = std::str::from_utf8(raw_cc).unwrap_or("");
                        if is_uncompressed_isobmff_audio(raw_str) {
                            has_uncompressed_audio = true;
                        }
                        push_unique(&mut audio_codecs, format_fourcc(raw_cc));
                    }
                }
                _ => {}
            }
        }
    }

    VideoEncodingFacts {
        width,
        height,
        duration_millis,
        bitrate_kbps: compute_bitrate_kbps(file_size, duration_millis),
        video_codecs,
        audio_codecs,
        has_uncompressed_video,
        has_uncompressed_audio,
    }
}

fn inspect_isobmff<R: Read + Seek>(
    reader: &mut BudgetReader<R>,
    file_size: Option<u64>,
) -> Result<FactsOutcome, DetectError> {
    let total_len = match file_size {
        Some(len) => len,
        None => match reader.seek(SeekFrom::End(0)) {
            Ok(len) => len,
            Err(_) => {
                return Ok(FactsOutcome::Limited {
                    hint: RecompressibilityHint::Unknown,
                    detail: None,
                });
            }
        },
    };
    if reader.seek(SeekFrom::Start(0)).is_err() {
        return Ok(FactsOutcome::Limited {
            hint: RecompressibilityHint::Unknown,
            detail: None,
        });
    }

    let mut pos = 0u64;
    for _ in 0..MAX_ISOBMFF_TOP_BOXES {
        if pos.saturating_add(8) > total_len {
            break;
        }
        if reader.seek(SeekFrom::Start(pos)).is_err() {
            return Ok(FactsOutcome::Limited {
                hint: RecompressibilityHint::Unknown,
                detail: None,
            });
        }
        let mut hdr = [0u8; 8];
        if reader.read_exact(&mut hdr).is_err() {
            return Ok(FactsOutcome::Limited {
                hint: RecompressibilityHint::Unknown,
                detail: None,
            });
        }
        let size32 = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
        let fourcc = &hdr[4..8];
        let (hdr_len, box_size) = if size32 == 1 {
            let mut ext = [0u8; 8];
            if reader.read_exact(&mut ext).is_err() {
                return Ok(FactsOutcome::Limited {
                    hint: RecompressibilityHint::Unknown,
                    detail: None,
                });
            }
            (16u64, u64::from_be_bytes(ext))
        } else if size32 == 0 {
            (8u64, total_len.saturating_sub(pos))
        } else {
            (8u64, u64::from(size32))
        };

        if box_size < hdr_len || pos.saturating_add(box_size) > total_len {
            break;
        }

        if fourcc == b"moov" {
            let payload_len = box_size - hdr_len;
            if payload_len > MAX_MOOV_BYTES as u64 {
                return Ok(FactsOutcome::Limited {
                    hint: RecompressibilityHint::Unknown,
                    detail: None,
                });
            }
            let mut moov = vec![0u8; payload_len as usize];
            if reader.read_exact(&mut moov).is_err() {
                return Ok(FactsOutcome::Limited {
                    hint: RecompressibilityHint::Unknown,
                    detail: None,
                });
            }
            let facts = parse_moov_payload(&moov, Some(total_len));
            let hint = classify_video_hint(&facts);
            return Ok(FactsOutcome::Complete {
                hint,
                detail: EncodingDetail::Video(facts),
            });
        }

        pos = pos.saturating_add(box_size);
    }

    Ok(FactsOutcome::Limited {
        hint: RecompressibilityHint::Unknown,
        detail: None,
    })
}

fn read_ebml_id(data: &[u8], pos: &mut usize) -> Option<u32> {
    if *pos >= data.len() {
        return None;
    }
    let first = data[*pos];
    if first == 0 {
        return None;
    }
    let len = first.leading_zeros() as usize + 1;
    if len > 4 || *pos + len > data.len() {
        return None;
    }
    let mut id = 0u32;
    for i in 0..len {
        id = (id << 8) | u32::from(data[*pos + i]);
    }
    *pos += len;
    Some(id)
}

fn read_ebml_size(data: &[u8], pos: &mut usize) -> Option<Option<u64>> {
    if *pos >= data.len() {
        return None;
    }
    let first = data[*pos];
    if first == 0 {
        return None;
    }
    let len = first.leading_zeros() as usize + 1;
    if len > 8 || *pos + len > data.len() {
        return None;
    }
    let mask = if len == 8 { 0u8 } else { 0xFFu8 >> len };
    let mut val = u64::from(first & mask);
    let mut all_ones = (first & mask) == mask;
    for i in 1..len {
        let b = data[*pos + i];
        if b != 0xFF {
            all_ones = false;
        }
        val = (val << 8) | u64::from(b);
    }
    *pos += len;
    if all_ones {
        Some(None) // Unknown/streaming size
    } else {
        Some(Some(val))
    }
}

fn read_ebml_uint(bytes: &[u8]) -> u64 {
    let mut v = 0u64;
    for &b in bytes.iter().take(8) {
        v = (v << 8) | u64::from(b);
    }
    v
}

fn inspect_matroska<R: Read + Seek>(
    reader: &mut BudgetReader<R>,
    file_size: Option<u64>,
) -> Result<FactsOutcome, DetectError> {
    let mut buf = vec![0u8; MAX_EBML_SCAN_BYTES];
    let mut total = 0usize;
    while total < buf.len() {
        match reader.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(e) => {
                if reader.is_budget_exceeded() {
                    break;
                }
                return Err(DetectError::Io(e));
            }
        }
    }
    let data = &buf[..total];
    let mut pos = 0usize;

    // 1. Skip EBML header (0x1A45DFA3)
    let Some(0x1A45_DFA3) = read_ebml_id(data, &mut pos) else {
        return Ok(FactsOutcome::Limited {
            hint: RecompressibilityHint::Unknown,
            detail: None,
        });
    };
    let Some(Some(ebml_size)) = read_ebml_size(data, &mut pos) else {
        return Ok(FactsOutcome::Limited {
            hint: RecompressibilityHint::Unknown,
            detail: None,
        });
    };
    let Ok(ebml_sz) = usize::try_from(ebml_size) else {
        return Ok(FactsOutcome::Limited {
            hint: RecompressibilityHint::Unknown,
            detail: None,
        });
    };
    if pos.saturating_add(ebml_sz) > data.len() {
        return Ok(FactsOutcome::Limited {
            hint: RecompressibilityHint::Unknown,
            detail: None,
        });
    }
    pos += ebml_sz;

    // 2. Enter Segment (0x18538067)
    let Some(0x1853_8067) = read_ebml_id(data, &mut pos) else {
        return Ok(FactsOutcome::Limited {
            hint: RecompressibilityHint::Unknown,
            detail: None,
        });
    };
    if read_ebml_size(data, &mut pos).is_none() {
        return Ok(FactsOutcome::Limited {
            hint: RecompressibilityHint::Unknown,
            detail: None,
        });
    }

    let mut timestamp_scale_ns: u64 = 1_000_000;
    let mut duration_ticks: Option<f64> = None;
    let mut width: Option<u32> = None;
    let mut height: Option<u32> = None;
    let mut video_codecs = Vec::new();
    let mut audio_codecs = Vec::new();
    let mut has_uncompressed_video = false;
    let mut has_uncompressed_audio = false;

    while pos < data.len() {
        let Some(id) = read_ebml_id(data, &mut pos) else {
            break;
        };
        let Some(size_opt) = read_ebml_size(data, &mut pos) else {
            break;
        };
        // Stop once we reach media Clusters.
        if id == 0x1F43_B675 {
            break;
        }
        let Some(size_u64) = size_opt else {
            break;
        };
        let Ok(size) = usize::try_from(size_u64) else {
            break;
        };
        if pos.saturating_add(size) > data.len() {
            break;
        }
        let body = &data[pos..pos + size];
        pos += size;

        if id == 0x1549_A966 {
            // Info
            let mut p = 0usize;
            while p < body.len() {
                let Some(cid) = read_ebml_id(body, &mut p) else {
                    break;
                };
                let Some(Some(csz)) = read_ebml_size(body, &mut p) else {
                    break;
                };
                let Ok(csz) = usize::try_from(csz) else {
                    break;
                };
                if p.saturating_add(csz) > body.len() {
                    break;
                }
                let val = &body[p..p + csz];
                p += csz;
                if cid == 0x2A_D7B1 && !val.is_empty() && val.len() <= 8 {
                    let s = read_ebml_uint(val);
                    if s > 0 {
                        timestamp_scale_ns = s;
                    }
                } else if cid == 0x4489 {
                    if val.len() == 4 {
                        duration_ticks = Some(f64::from(f32::from_be_bytes([
                            val[0], val[1], val[2], val[3],
                        ])));
                    } else if val.len() == 8 {
                        duration_ticks = Some(f64::from_be_bytes([
                            val[0], val[1], val[2], val[3], val[4], val[5], val[6], val[7],
                        ]));
                    }
                }
            }
        } else if id == 0x1654_AE6B {
            // Tracks
            let mut p = 0usize;
            while p < body.len() {
                let Some(tid) = read_ebml_id(body, &mut p) else {
                    break;
                };
                let Some(Some(tsz)) = read_ebml_size(body, &mut p) else {
                    break;
                };
                let Ok(tsz) = usize::try_from(tsz) else {
                    break;
                };
                if p.saturating_add(tsz) > body.len() {
                    break;
                }
                let tbody = &body[p..p + tsz];
                p += tsz;
                if tid != 0xAE {
                    continue;
                }

                let mut track_type = 0u64;
                let mut codec_id: Option<String> = None;
                let mut tw = None;
                let mut th = None;

                let mut tp = 0usize;
                while tp < tbody.len() {
                    let Some(eid) = read_ebml_id(tbody, &mut tp) else {
                        break;
                    };
                    let Some(Some(esz)) = read_ebml_size(tbody, &mut tp) else {
                        break;
                    };
                    let Ok(esz) = usize::try_from(esz) else {
                        break;
                    };
                    if tp.saturating_add(esz) > tbody.len() {
                        break;
                    }
                    let eval = &tbody[tp..tp + esz];
                    tp += esz;

                    match eid {
                        0x83 if !eval.is_empty() && eval.len() <= 8 => {
                            track_type = read_ebml_uint(eval);
                        }
                        0x86 => {
                            if let Ok(s) = std::str::from_utf8(eval) {
                                codec_id = Some(s.trim_end_matches('\0').to_string());
                            }
                        }
                        0xE0 => {
                            // Video sub-element
                            let mut vp = 0usize;
                            while vp < eval.len() {
                                let Some(vid) = read_ebml_id(eval, &mut vp) else {
                                    break;
                                };
                                let Some(Some(vsz)) = read_ebml_size(eval, &mut vp) else {
                                    break;
                                };
                                let Ok(vsz) = usize::try_from(vsz) else {
                                    break;
                                };
                                if vp.saturating_add(vsz) > eval.len() {
                                    break;
                                }
                                let vval = &eval[vp..vp + vsz];
                                vp += vsz;
                                if vid == 0xB0 && !vval.is_empty() && vval.len() <= 8 {
                                    tw = u32::try_from(read_ebml_uint(vval)).ok();
                                } else if vid == 0xBA && !vval.is_empty() && vval.len() <= 8 {
                                    th = u32::try_from(read_ebml_uint(vval)).ok();
                                }
                            }
                        }
                        _ => {}
                    }
                }

                if track_type == 1 {
                    if width.is_none() {
                        width = tw;
                        height = th;
                    }
                    if let Some(cid) = codec_id {
                        if is_uncompressed_ebml_video(&cid) {
                            has_uncompressed_video = true;
                        }
                        push_unique(&mut video_codecs, cid);
                    }
                } else if track_type == 2 {
                    if let Some(cid) = codec_id {
                        if is_uncompressed_ebml_audio(&cid) {
                            has_uncompressed_audio = true;
                        }
                        push_unique(&mut audio_codecs, cid);
                    }
                }
            }
        }
    }

    let duration_millis = duration_ticks.and_then(|ticks| {
        if !ticks.is_finite() || ticks <= 0.0 {
            return None;
        }
        let ms = (ticks * (timestamp_scale_ns as f64)) / 1_000_000.0;
        if ms.is_finite() && ms >= 0.0 && ms <= (u64::MAX as f64) {
            Some(ms as u64)
        } else {
            None
        }
    });

    let facts = VideoEncodingFacts {
        width,
        height,
        duration_millis,
        bitrate_kbps: compute_bitrate_kbps(file_size, duration_millis),
        video_codecs,
        audio_codecs,
        has_uncompressed_video,
        has_uncompressed_audio,
    };
    let hint = classify_video_hint(&facts);
    if hint == RecompressibilityHint::Unknown {
        return Ok(FactsOutcome::Limited {
            hint,
            detail: Some(EncodingDetail::Video(facts)),
        });
    }
    Ok(FactsOutcome::Complete {
        hint,
        detail: EncodingDetail::Video(facts),
    })
}

fn inspect_avi<R: Read + Seek>(
    reader: &mut BudgetReader<R>,
    file_size: Option<u64>,
) -> Result<FactsOutcome, DetectError> {
    let mut buf = vec![0u8; MAX_AVI_HDR_BYTES];
    let mut total = 0usize;
    while total < buf.len() {
        match reader.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(e) => {
                if reader.is_budget_exceeded() {
                    break;
                }
                return Err(DetectError::Io(e));
            }
        }
    }
    let data = &buf[..total];
    if data.len() < 12 || &data[0..4] != b"RIFF" || &data[8..12] != b"AVI " {
        return Ok(FactsOutcome::Limited {
            hint: RecompressibilityHint::Unknown,
            detail: None,
        });
    }

    let mut width: Option<u32> = None;
    let mut height: Option<u32> = None;
    let mut duration_millis: Option<u64> = None;
    let mut video_codecs = Vec::new();
    let mut audio_codecs = Vec::new();
    let mut has_uncompressed_video = false;
    let mut has_uncompressed_audio = false;

    let mut pos = 12usize;
    while pos + 8 <= data.len() {
        let id = &data[pos..pos + 4];
        let sz = u32::from_le_bytes([data[pos + 4], data[pos + 5], data[pos + 6], data[pos + 7]])
            as usize;
        let body_start = pos + 8;
        let padded = sz.saturating_add(1) & !1;
        if id == b"LIST" && body_start + 4 <= data.len() {
            let list_type = &data[body_start..body_start + 4];
            if list_type == b"hdrl" {
                let hdrl_end = body_start.saturating_add(sz).min(data.len());
                let mut hp = body_start + 4;
                while hp + 8 <= hdrl_end {
                    let cid = &data[hp..hp + 4];
                    let csz = u32::from_le_bytes([
                        data[hp + 4],
                        data[hp + 5],
                        data[hp + 6],
                        data[hp + 7],
                    ]) as usize;
                    let cbody_start = hp + 8;
                    let cbody_end = cbody_start.saturating_add(csz).min(hdrl_end);
                    let cpadded = csz.saturating_add(1) & !1;

                    if cid == b"avih" && cbody_start + 40 <= cbody_end {
                        let us_per_frame = u32::from_le_bytes([
                            data[cbody_start],
                            data[cbody_start + 1],
                            data[cbody_start + 2],
                            data[cbody_start + 3],
                        ]);
                        let total_frames = u32::from_le_bytes([
                            data[cbody_start + 16],
                            data[cbody_start + 17],
                            data[cbody_start + 18],
                            data[cbody_start + 19],
                        ]);
                        let w = u32::from_le_bytes([
                            data[cbody_start + 32],
                            data[cbody_start + 33],
                            data[cbody_start + 34],
                            data[cbody_start + 35],
                        ]);
                        let h = u32::from_le_bytes([
                            data[cbody_start + 36],
                            data[cbody_start + 37],
                            data[cbody_start + 38],
                            data[cbody_start + 39],
                        ]);
                        if w > 0 && h > 0 {
                            width = Some(w);
                            height = Some(h);
                        }
                        if us_per_frame > 0 && total_frames > 0 {
                            duration_millis =
                                Some((u64::from(us_per_frame) * u64::from(total_frames)) / 1000);
                        }
                    } else if cid == b"LIST"
                        && cbody_start + 4 <= cbody_end
                        && &data[cbody_start..cbody_start + 4] == b"strl"
                    {
                        let mut sp = cbody_start + 4;
                        let mut stream_type: Option<[u8; 4]> = None;
                        let mut handler: Option<String> = None;

                        while sp + 8 <= cbody_end {
                            let sid = &data[sp..sp + 4];
                            let ssz = u32::from_le_bytes([
                                data[sp + 4],
                                data[sp + 5],
                                data[sp + 6],
                                data[sp + 7],
                            ]) as usize;
                            let sbody_start = sp + 8;
                            let sbody_end = sbody_start.saturating_add(ssz).min(cbody_end);
                            let spadded = ssz.saturating_add(1) & !1;

                            if sid == b"strh" && sbody_start + 8 <= sbody_end {
                                if let Ok(st) = data[sbody_start..sbody_start + 4].try_into() {
                                    stream_type = Some(st);
                                }
                                let h_raw = &data[sbody_start + 4..sbody_start + 8];
                                if h_raw != [0, 0, 0, 0] {
                                    handler = Some(format_fourcc(h_raw));
                                }
                            } else if sid == b"strf" {
                                if stream_type.as_ref() == Some(b"vids")
                                    && sbody_start + 20 <= sbody_end
                                {
                                    let comp = &data[sbody_start + 16..sbody_start + 20];
                                    let codec = if comp == [0, 0, 0, 0] {
                                        "RGB".to_string()
                                    } else {
                                        format_fourcc(comp)
                                    };
                                    if is_uncompressed_avi_video(&codec) {
                                        has_uncompressed_video = true;
                                    }
                                    push_unique(&mut video_codecs, codec);
                                    handler = None;
                                } else if stream_type.as_ref() == Some(b"auds")
                                    && sbody_start + 2 <= sbody_end
                                {
                                    let tag = u16::from_le_bytes([
                                        data[sbody_start],
                                        data[sbody_start + 1],
                                    ]);
                                    let codec = match tag {
                                        0x0001 => {
                                            has_uncompressed_audio = true;
                                            "pcm".to_string()
                                        }
                                        0x0003 => {
                                            has_uncompressed_audio = true;
                                            "pcm_float".to_string()
                                        }
                                        0x0055 => "mp3".to_string(),
                                        0x00FF | 0x1600 => "aac".to_string(),
                                        0x2000 => "ac3".to_string(),
                                        other => format!("0x{other:04x}"),
                                    };
                                    push_unique(&mut audio_codecs, codec);
                                }
                            }
                            if spadded == 0 && ssz == 0 {
                                sp += 8;
                            } else {
                                sp = sbody_start.saturating_add(spadded);
                            }
                        }
                        if stream_type.as_ref() == Some(b"vids") {
                            if let Some(h) = handler {
                                if is_uncompressed_avi_video(&h) {
                                    has_uncompressed_video = true;
                                }
                                push_unique(&mut video_codecs, h);
                            }
                        }
                    }

                    if cpadded == 0 && csz == 0 {
                        hp += 8;
                    } else {
                        hp = cbody_start.saturating_add(cpadded);
                    }
                }
                break;
            }
        }
        if padded == 0 && sz == 0 {
            pos += 8;
        } else {
            pos = body_start.saturating_add(padded);
        }
    }

    let facts = VideoEncodingFacts {
        width,
        height,
        duration_millis,
        bitrate_kbps: compute_bitrate_kbps(file_size, duration_millis),
        video_codecs,
        audio_codecs,
        has_uncompressed_video,
        has_uncompressed_audio,
    };
    let hint = classify_video_hint(&facts);
    Ok(FactsOutcome::Complete {
        hint,
        detail: EncodingDetail::Video(facts),
    })
}

pub(crate) fn inspect_video_facts<R: Read + Seek>(
    fid: &str,
    reader: &mut BudgetReader<R>,
    file_size: Option<u64>,
) -> Result<FactsOutcome, DetectError> {
    match fid {
        "mp4" | "mov" | "m4a" | "m4b" | "3gp" | "3g2" => inspect_isobmff(reader, file_size),
        "mkv" | "webm" => inspect_matroska(reader, file_size),
        "avi" => inspect_avi(reader, file_size),
        _ => Ok(FactsOutcome::Unsupported),
    }
}
