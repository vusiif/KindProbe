use std::io::{Read, Seek, SeekFrom};

use crate::budget::BudgetReader;
use crate::model::DetectError;

use super::{
    compute_ratio_permille, AudioEncoding, AudioEncodingFacts, EncodingDetail, FactsOutcome,
    RecompressibilityHint,
};

const MAX_RIFF_CHUNKS: usize = 64;
const MAX_IFF_CHUNKS: usize = 64;
const MAX_OGG_TAIL_SCAN: u64 = 16 * 1024;
const MAX_MP3_SCAN_BYTES: usize = 4096;

fn read_exact_bounded<R: Read + Seek>(
    reader: &mut BudgetReader<R>,
    buf: &mut [u8],
) -> Result<bool, DetectError> {
    let mut filled = 0;
    while filled < buf.len() {
        match reader.read(&mut buf[filled..]) {
            Ok(0) => return Ok(false),
            Ok(n) => filled += n,
            Err(e) => {
                if reader.is_budget_exceeded() {
                    return Ok(false);
                }
                return Err(DetectError::Io(e));
            }
        }
    }
    Ok(true)
}

fn read_up_to<R: Read + Seek>(
    reader: &mut BudgetReader<R>,
    max_len: usize,
) -> Result<Vec<u8>, DetectError> {
    let mut buf = vec![0u8; max_len];
    let mut filled = 0;
    while filled < max_len {
        match reader.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) => {
                if reader.is_budget_exceeded() {
                    break;
                }
                return Err(DetectError::Io(e));
            }
        }
    }
    buf.truncate(filled);
    Ok(buf)
}

fn compute_bitrate_kbps(file_size: Option<u64>, duration_millis: Option<u64>) -> Option<u64> {
    let bytes = file_size?;
    let ms = duration_millis?;
    if ms == 0 {
        return None;
    }
    let kbps = (u128::from(bytes) * 8) / u128::from(ms);
    u64::try_from(kbps).ok()
}

fn classify_audio_hint(encoding: AudioEncoding) -> RecompressibilityHint {
    match encoding {
        AudioEncoding::Pcm | AudioEncoding::IeeeFloat => RecompressibilityHint::HighGeneric,
        AudioEncoding::Alaw | AudioEncoding::Mulaw | AudioEncoding::Adpcm => {
            RecompressibilityHint::MediumGeneric
        }
        AudioEncoding::Flac
        | AudioEncoding::Mp3
        | AudioEncoding::Aac
        | AudioEncoding::Vorbis
        | AudioEncoding::Opus
        | AudioEncoding::Speex => RecompressibilityHint::AlreadyCompressed,
        AudioEncoding::Other => RecompressibilityHint::Unknown,
    }
}

fn is_lossless_encoding(encoding: AudioEncoding) -> Option<bool> {
    match encoding {
        AudioEncoding::Pcm | AudioEncoding::IeeeFloat | AudioEncoding::Flac => Some(true),
        AudioEncoding::Alaw
        | AudioEncoding::Mulaw
        | AudioEncoding::Adpcm
        | AudioEncoding::Mp3
        | AudioEncoding::Aac
        | AudioEncoding::Vorbis
        | AudioEncoding::Opus
        | AudioEncoding::Speex => Some(false),
        AudioEncoding::Other => None,
    }
}

fn finish_audio(
    facts: AudioEncodingFacts,
    budget_exceeded: bool,
) -> Result<FactsOutcome, DetectError> {
    let hint = classify_audio_hint(facts.encoding);
    if budget_exceeded {
        Ok(FactsOutcome::Limited {
            hint,
            detail: Some(EncodingDetail::Audio(facts)),
        })
    } else {
        Ok(FactsOutcome::Complete {
            hint,
            detail: EncodingDetail::Audio(facts),
        })
    }
}

pub(super) fn inspect_audio_facts<R: Read + Seek>(
    format_id: &str,
    reader: &mut BudgetReader<R>,
    file_size: Option<u64>,
) -> Result<FactsOutcome, DetectError> {
    match format_id {
        "wav" => inspect_wav_facts(reader, file_size),
        "aiff" => inspect_aiff_facts(reader, file_size),
        "flac" => inspect_flac_facts(reader, file_size),
        "opus" | "ogg" => inspect_ogg_facts(reader, file_size),
        "mp3" => inspect_mp3_facts(reader, file_size),
        "aac" => inspect_aac_facts(reader, file_size),
        "au" => inspect_au_facts(reader, file_size),
        _ => Ok(FactsOutcome::Unsupported),
    }
}

/// Parses RIFF WAVE and RF64 WAVE headers (`ds64`, `fmt `, `data`) without reading audio samples.
fn inspect_wav_facts<R: Read + Seek>(
    reader: &mut BudgetReader<R>,
    file_size: Option<u64>,
) -> Result<FactsOutcome, DetectError> {
    let mut top = [0u8; 12];
    if !read_exact_bounded(reader, &mut top)? {
        return Ok(FactsOutcome::Limited {
            hint: RecompressibilityHint::Unknown,
            detail: None,
        });
    }
    let is_rf64 = &top[0..4] == b"RF64";
    if (!is_rf64 && &top[0..4] != b"RIFF") || &top[8..12] != b"WAVE" {
        return Ok(FactsOutcome::Unsupported);
    }

    let mut pos: u64 = 12;
    let mut rf64_data_size: Option<u64> = None;
    let mut data_size: Option<u64> = None;
    let mut encoding: Option<AudioEncoding> = None;
    let mut channels: Option<u16> = None;
    let mut sample_rate: Option<u32> = None;
    let mut byte_rate: Option<u32> = None;
    let mut bits_per_sample: Option<u16> = None;

    for _ in 0..MAX_RIFF_CHUNKS {
        if let Some(sz) = file_size {
            if pos + 8 > sz {
                break;
            }
        }
        if reader.seek(SeekFrom::Start(pos)).is_err() {
            break;
        }
        let mut ch_hdr = [0u8; 8];
        if !read_exact_bounded(reader, &mut ch_hdr)? {
            break;
        }
        let chunk_id = &ch_hdr[0..4];
        let chunk_size32 = u32::from_le_bytes([ch_hdr[4], ch_hdr[5], ch_hdr[6], ch_hdr[7]]);
        let payload_pos = pos + 8;

        if is_rf64 && chunk_id == b"ds64" && chunk_size32 >= 28 {
            let mut ds = [0u8; 28];
            if read_exact_bounded(reader, &mut ds)? {
                rf64_data_size = Some(u64::from_le_bytes([
                    ds[8], ds[9], ds[10], ds[11], ds[12], ds[13], ds[14], ds[15],
                ]));
            }
        } else if chunk_id == b"fmt " && chunk_size32 >= 16 {
            let read_len = (chunk_size32 as usize).min(40);
            let mut fmt = vec![0u8; read_len];
            if read_exact_bounded(reader, &mut fmt)? {
                let format_tag = u16::from_le_bytes([fmt[0], fmt[1]]);
                let ch = u16::from_le_bytes([fmt[2], fmt[3]]);
                let sr = u32::from_le_bytes([fmt[4], fmt[5], fmt[6], fmt[7]]);
                let br = u32::from_le_bytes([fmt[8], fmt[9], fmt[10], fmt[11]]);
                let bps = u16::from_le_bytes([fmt[14], fmt[15]]);

                channels = (ch > 0).then_some(ch);
                sample_rate = (sr > 0).then_some(sr);
                byte_rate = (br > 0).then_some(br);
                bits_per_sample = (bps > 0).then_some(bps);
                encoding = Some(decode_wav_format_tag(format_tag, &fmt));
            }
        } else if chunk_id == b"data" {
            let actual = if is_rf64 && chunk_size32 == 0xFFFF_FFFF {
                rf64_data_size
            } else {
                Some(u64::from(chunk_size32))
            };
            data_size = actual;
            if encoding.is_some() {
                break;
            }
        }

        let effective_size = if is_rf64 && chunk_id == b"data" && chunk_size32 == 0xFFFF_FFFF {
            match rf64_data_size {
                Some(s) => s,
                None => break,
            }
        } else {
            u64::from(chunk_size32)
        };
        let padded = effective_size.saturating_add(effective_size & 1);
        match payload_pos.checked_add(padded) {
            Some(next) if next > pos => pos = next,
            _ => break,
        }
        if encoding.is_some() && data_size.is_some() {
            break;
        }
    }

    let Some(enc) = encoding else {
        return Ok(FactsOutcome::Limited {
            hint: RecompressibilityHint::Unknown,
            detail: None,
        });
    };

    let duration_millis = match (data_size, byte_rate) {
        (Some(ds), Some(br)) if br > 0 => {
            u64::try_from((u128::from(ds) * 1000) / u128::from(br)).ok()
        }
        _ => None,
    };

    let bitrate_kbps = byte_rate
        .map(|br| (u64::from(br) * 8) / 1000)
        .filter(|&b| b > 0)
        .or_else(|| compute_bitrate_kbps(file_size, duration_millis));

    let uncompressed_pcm_bytes = match enc {
        AudioEncoding::Pcm | AudioEncoding::IeeeFloat => data_size,
        _ => None,
    };

    let pcm_ratio_permille = match (file_size, uncompressed_pcm_bytes) {
        (Some(sz), Some(pcm)) => compute_ratio_permille(sz, pcm),
        _ => None,
    };

    finish_audio(
        AudioEncodingFacts {
            encoding: enc,
            is_lossless: is_lossless_encoding(enc),
            sample_rate,
            channels,
            bits_per_sample,
            duration_millis,
            bitrate_kbps,
            uncompressed_pcm_bytes,
            pcm_ratio_permille,
        },
        reader.is_budget_exceeded(),
    )
}

fn decode_wav_format_tag(tag: u16, fmt: &[u8]) -> AudioEncoding {
    const KSDATAFORMAT_SUBTYPE_TAIL: [u8; 14] = [
        0x00, 0x00, 0x00, 0x00, 0x10, 0x00, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71,
    ];
    let effective_tag = if tag == 0xFFFE && fmt.len() >= 40 {
        if fmt[26..40] == KSDATAFORMAT_SUBTYPE_TAIL {
            u16::from_le_bytes([fmt[24], fmt[25]])
        } else {
            tag
        }
    } else {
        tag
    };

    match effective_tag {
        0x0001 => AudioEncoding::Pcm,
        0x0003 => AudioEncoding::IeeeFloat,
        0x0006 => AudioEncoding::Alaw,
        0x0007 => AudioEncoding::Mulaw,
        0x0002 | 0x0011 => AudioEncoding::Adpcm,
        0x0055 => AudioEncoding::Mp3,
        0x00FF | 0x1600 | 0x1610 => AudioEncoding::Aac,
        _ => AudioEncoding::Other,
    }
}

/// Decodes IEEE 754 80-bit big-endian extended float (used in AIFF `COMM` sampleRate).
fn decode_ieee_extended80(bytes: &[u8; 10]) -> Option<u32> {
    let sign = (bytes[0] & 0x80) != 0;
    let exp = (u16::from(bytes[0] & 0x7F) << 8) | u16::from(bytes[1]);
    let mantissa = u64::from_be_bytes([
        bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7], bytes[8], bytes[9],
    ]);
    if sign || exp == 0 || exp == 0x7FFF || mantissa == 0 {
        return None;
    }
    let unbiased = i32::from(exp) - 16383 - 63;
    let val = (mantissa as f64) * 2.0f64.powi(unbiased);
    if !val.is_finite() || val < 1.0 || val > f64::from(u32::MAX) {
        return None;
    }
    Some(val.round() as u32)
}

/// Parses IFF `FORM` `AIFF`/`AIFC` `COMM` chunk.
fn inspect_aiff_facts<R: Read + Seek>(
    reader: &mut BudgetReader<R>,
    file_size: Option<u64>,
) -> Result<FactsOutcome, DetectError> {
    let mut top = [0u8; 12];
    if !read_exact_bounded(reader, &mut top)? {
        return Ok(FactsOutcome::Limited {
            hint: RecompressibilityHint::Unknown,
            detail: None,
        });
    }
    let is_aifc = &top[8..12] == b"AIFC";
    if &top[0..4] != b"FORM" || (!is_aifc && &top[8..12] != b"AIFF") {
        return Ok(FactsOutcome::Unsupported);
    }

    let mut pos: u64 = 12;
    for _ in 0..MAX_IFF_CHUNKS {
        if let Some(sz) = file_size {
            if pos + 8 > sz {
                break;
            }
        }
        if reader.seek(SeekFrom::Start(pos)).is_err() {
            break;
        }
        let mut ch_hdr = [0u8; 8];
        if !read_exact_bounded(reader, &mut ch_hdr)? {
            break;
        }
        let chunk_id = &ch_hdr[0..4];
        let chunk_size = u32::from_be_bytes([ch_hdr[4], ch_hdr[5], ch_hdr[6], ch_hdr[7]]);
        let payload_pos = pos + 8;

        if chunk_id == b"COMM" && chunk_size >= 18 {
            let read_len = (chunk_size as usize).min(22);
            let mut comm = vec![0u8; read_len];
            if read_exact_bounded(reader, &mut comm)? {
                let ch = u16::from_be_bytes([comm[0], comm[1]]);
                let frames = u32::from_be_bytes([comm[2], comm[3], comm[4], comm[5]]);
                let bps = u16::from_be_bytes([comm[6], comm[7]]);
                let ext80: [u8; 10] = comm[8..18].try_into().unwrap_or([0u8; 10]);
                let sr = decode_ieee_extended80(&ext80);

                let enc = if is_aifc && comm.len() >= 22 {
                    match &comm[18..22] {
                        b"NONE" | b"sowt" | b"twos" | b"raw " => AudioEncoding::Pcm,
                        b"fl32" | b"fl64" | b"FL32" | b"FL64" => AudioEncoding::IeeeFloat,
                        b"alaw" | b"ALAW" => AudioEncoding::Alaw,
                        b"ulaw" | b"ULAW" => AudioEncoding::Mulaw,
                        b"ima4" | b"IMA4" => AudioEncoding::Adpcm,
                        _ => AudioEncoding::Other,
                    }
                } else {
                    AudioEncoding::Pcm
                };

                let duration_millis = sr.and_then(|rate| {
                    if rate == 0 {
                        None
                    } else {
                        u64::try_from((u128::from(frames) * 1000) / u128::from(rate)).ok()
                    }
                });
                let uncompressed_pcm_bytes =
                    if matches!(enc, AudioEncoding::Pcm | AudioEncoding::IeeeFloat)
                        && ch > 0
                        && bps > 0
                        && frames > 0
                    {
                        let bytes_per_sample = u128::from(bps).div_ceil(8);
                        u64::try_from(u128::from(frames) * u128::from(ch) * bytes_per_sample).ok()
                    } else {
                        None
                    };
                let pcm_ratio_permille = match (file_size, uncompressed_pcm_bytes) {
                    (Some(sz), Some(pcm)) => compute_ratio_permille(sz, pcm),
                    _ => None,
                };
                let bitrate_kbps = compute_bitrate_kbps(file_size, duration_millis);

                return finish_audio(
                    AudioEncodingFacts {
                        encoding: enc,
                        is_lossless: is_lossless_encoding(enc),
                        sample_rate: sr,
                        channels: (ch > 0).then_some(ch),
                        bits_per_sample: (bps > 0).then_some(bps),
                        duration_millis,
                        bitrate_kbps,
                        uncompressed_pcm_bytes,
                        pcm_ratio_permille,
                    },
                    reader.is_budget_exceeded(),
                );
            }
        }

        let padded = u64::from(chunk_size).saturating_add(u64::from(chunk_size & 1));
        match payload_pos.checked_add(padded) {
            Some(next) if next > pos => pos = next,
            _ => break,
        }
    }

    Ok(FactsOutcome::Limited {
        hint: RecompressibilityHint::Unknown,
        detail: None,
    })
}

fn parse_flac_streaminfo(info: &[u8], file_size: Option<u64>) -> AudioEncodingFacts {
    let sample_rate =
        (u32::from(info[10]) << 12) | (u32::from(info[11]) << 4) | (u32::from(info[12]) >> 4);
    let channels = u16::from((info[12] >> 1) & 0x07) + 1;
    let bits_per_sample = u16::from(((info[12] & 0x01) << 4) | (info[13] >> 4)) + 1;
    let total_samples = (u64::from(info[13] & 0x0F) << 32)
        | (u64::from(info[14]) << 24)
        | (u64::from(info[15]) << 16)
        | (u64::from(info[16]) << 8)
        | u64::from(info[17]);

    let sr_opt = (sample_rate > 0).then_some(sample_rate);
    let duration_millis = sr_opt.and_then(|sr| {
        if total_samples == 0 {
            None
        } else {
            u64::try_from((u128::from(total_samples) * 1000) / u128::from(sr)).ok()
        }
    });
    let uncompressed_pcm_bytes = if total_samples > 0 {
        let bytes_per_sample = u128::from(bits_per_sample).div_ceil(8);
        u64::try_from(u128::from(total_samples) * u128::from(channels) * bytes_per_sample).ok()
    } else {
        None
    };
    let pcm_ratio_permille = match (file_size, uncompressed_pcm_bytes) {
        (Some(sz), Some(pcm)) => compute_ratio_permille(sz, pcm),
        _ => None,
    };
    let bitrate_kbps = compute_bitrate_kbps(file_size, duration_millis);

    AudioEncodingFacts {
        encoding: AudioEncoding::Flac,
        is_lossless: Some(true),
        sample_rate: sr_opt,
        channels: Some(channels),
        bits_per_sample: Some(bits_per_sample),
        duration_millis,
        bitrate_kbps,
        uncompressed_pcm_bytes,
        pcm_ratio_permille,
    }
}

/// Parses native FLAC `fLaC` + 34-byte `STREAMINFO` block (RFC 9639).
fn inspect_flac_facts<R: Read + Seek>(
    reader: &mut BudgetReader<R>,
    file_size: Option<u64>,
) -> Result<FactsOutcome, DetectError> {
    let mut hdr = [0u8; 42];
    if !read_exact_bounded(reader, &mut hdr)? {
        return Ok(FactsOutcome::Limited {
            hint: RecompressibilityHint::AlreadyCompressed,
            detail: None,
        });
    }
    if &hdr[0..4] != b"fLaC" {
        return Ok(FactsOutcome::Unsupported);
    }
    let block_type = hdr[4] & 0x7F;
    let block_len = (usize::from(hdr[5]) << 16) | (usize::from(hdr[6]) << 8) | usize::from(hdr[7]);
    if block_type != 0 || block_len < 34 {
        return Ok(FactsOutcome::Limited {
            hint: RecompressibilityHint::AlreadyCompressed,
            detail: None,
        });
    }

    let facts = parse_flac_streaminfo(&hdr[8..42], file_size);
    finish_audio(facts, reader.is_budget_exceeded())
}

/// Scans the trailing Ogg window (<= 16 KiB) for the last valid granule position.
fn scan_ogg_last_granule<R: Read + Seek>(
    reader: &mut BudgetReader<R>,
    file_size: Option<u64>,
) -> Result<Option<u64>, DetectError> {
    let Some(sz) = file_size else {
        return Ok(None);
    };
    if sz < 27 {
        return Ok(None);
    }
    let start = sz.saturating_sub(MAX_OGG_TAIL_SCAN);
    if let Err(e) = reader.seek(SeekFrom::Start(start)) {
        if reader.is_budget_exceeded() {
            return Ok(None);
        }
        return Err(DetectError::Io(e));
    }
    let read_len = usize::try_from(sz - start).unwrap_or(MAX_OGG_TAIL_SCAN as usize);
    let tail = read_up_to(reader, read_len)?;
    if tail.len() < 27 {
        return Ok(None);
    }
    for i in (0..=tail.len() - 27).rev() {
        if &tail[i..i + 4] == b"OggS" && tail[i + 4] == 0 {
            let granule = u64::from_le_bytes([
                tail[i + 6],
                tail[i + 7],
                tail[i + 8],
                tail[i + 9],
                tail[i + 10],
                tail[i + 11],
                tail[i + 12],
                tail[i + 13],
            ]);
            if granule != u64::MAX && granule > 0 {
                return Ok(Some(granule));
            }
        }
    }
    Ok(None)
}

/// Parses Ogg BOS page (`OpusHead`, `\x01vorbis`, `\x7fFLAC`, `Speex   `) and trailing granule duration.
fn inspect_ogg_facts<R: Read + Seek>(
    reader: &mut BudgetReader<R>,
    file_size: Option<u64>,
) -> Result<FactsOutcome, DetectError> {
    let head = read_up_to(reader, 512)?;
    if head.len() < 28 || &head[0..4] != b"OggS" || head[4] != 0 {
        return Ok(FactsOutcome::Unsupported);
    }
    let num_segments = head[26] as usize;
    let payload_off = 27 + num_segments;
    if head.len() <= payload_off {
        return Ok(FactsOutcome::Limited {
            hint: RecompressibilityHint::AlreadyCompressed,
            detail: None,
        });
    }
    let pkt = &head[payload_off..];

    let mut facts = if pkt.len() >= 19 && &pkt[0..8] == b"OpusHead" {
        let channels = u16::from(pkt[9]);
        let pre_skip = u16::from_le_bytes([pkt[10], pkt[11]]);
        let input_sr = u32::from_le_bytes([pkt[12], pkt[13], pkt[14], pkt[15]]);
        let granule = scan_ogg_last_granule(reader, file_size)?;
        let duration_millis = granule.and_then(|g| {
            let samples = g.saturating_sub(u64::from(pre_skip));
            if samples == 0 {
                None
            } else {
                u64::try_from((u128::from(samples) * 1000) / 48_000).ok()
            }
        });
        AudioEncodingFacts {
            encoding: AudioEncoding::Opus,
            is_lossless: Some(false),
            sample_rate: Some(if input_sr > 0 { input_sr } else { 48_000 }),
            channels: (channels > 0).then_some(channels),
            bits_per_sample: None,
            duration_millis,
            bitrate_kbps: compute_bitrate_kbps(file_size, duration_millis),
            uncompressed_pcm_bytes: None,
            pcm_ratio_permille: None,
        }
    } else if pkt.len() >= 30 && &pkt[0..7] == b"\x01vorbis" {
        let channels = u16::from(pkt[11]);
        let sample_rate = u32::from_le_bytes([pkt[12], pkt[13], pkt[14], pkt[15]]);
        let bitrate_nominal = i32::from_le_bytes([pkt[20], pkt[21], pkt[22], pkt[23]]);
        let sr_opt = (sample_rate > 0).then_some(sample_rate);
        let granule = scan_ogg_last_granule(reader, file_size)?;
        let duration_millis = match (granule, sr_opt) {
            (Some(g), Some(sr)) => u64::try_from((u128::from(g) * 1000) / u128::from(sr)).ok(),
            _ => None,
        };
        let nominal_kbps = (bitrate_nominal > 0).then_some((bitrate_nominal as u64) / 1000);
        AudioEncodingFacts {
            encoding: AudioEncoding::Vorbis,
            is_lossless: Some(false),
            sample_rate: sr_opt,
            channels: (channels > 0).then_some(channels),
            bits_per_sample: None,
            duration_millis,
            bitrate_kbps: compute_bitrate_kbps(file_size, duration_millis).or(nominal_kbps),
            uncompressed_pcm_bytes: None,
            pcm_ratio_permille: None,
        }
    } else if pkt.len() >= 51 && &pkt[0..5] == b"\x7fFLAC" && &pkt[9..13] == b"fLaC" {
        parse_flac_streaminfo(&pkt[17..51], file_size)
    } else if pkt.len() >= 52 && &pkt[0..8] == b"Speex   " {
        let sample_rate = u32::from_le_bytes([pkt[36], pkt[37], pkt[38], pkt[39]]);
        let channels = u32::from_le_bytes([pkt[48], pkt[49], pkt[50], pkt[51]]);
        let sr_opt = (sample_rate > 0).then_some(sample_rate);
        let granule = scan_ogg_last_granule(reader, file_size)?;
        let duration_millis = match (granule, sr_opt) {
            (Some(g), Some(sr)) => u64::try_from((u128::from(g) * 1000) / u128::from(sr)).ok(),
            _ => None,
        };
        AudioEncodingFacts {
            encoding: AudioEncoding::Speex,
            is_lossless: Some(false),
            sample_rate: sr_opt,
            channels: u16::try_from(channels).ok().filter(|&c| c > 0),
            bits_per_sample: None,
            duration_millis,
            bitrate_kbps: compute_bitrate_kbps(file_size, duration_millis),
            uncompressed_pcm_bytes: None,
            pcm_ratio_permille: None,
        }
    } else {
        AudioEncodingFacts {
            encoding: AudioEncoding::Other,
            is_lossless: None,
            sample_rate: None,
            channels: None,
            bits_per_sample: None,
            duration_millis: None,
            bitrate_kbps: None,
            uncompressed_pcm_bytes: None,
            pcm_ratio_permille: None,
        }
    };

    if matches!(facts.encoding, AudioEncoding::Other) {
        // Generic Ogg stream (e.g., Theora or unknown codec) is still already compressed.
        if reader.is_budget_exceeded() {
            return Ok(FactsOutcome::Limited {
                hint: RecompressibilityHint::AlreadyCompressed,
                detail: Some(EncodingDetail::Audio(facts)),
            });
        }
        return Ok(FactsOutcome::Complete {
            hint: RecompressibilityHint::AlreadyCompressed,
            detail: EncodingDetail::Audio(facts),
        });
    }

    if facts.bitrate_kbps == Some(0) {
        facts.bitrate_kbps = None;
    }
    finish_audio(facts, reader.is_budget_exceeded())
}

fn skip_id3v2_tag<R: Read + Seek>(reader: &mut BudgetReader<R>) -> Result<u64, DetectError> {
    let mut hdr = [0u8; 10];
    if !read_exact_bounded(reader, &mut hdr)? {
        return Ok(0);
    }
    if &hdr[0..3] == b"ID3"
        && hdr[3] < 0xFF
        && hdr[4] < 0xFF
        && (hdr[6] & 0x80) == 0
        && (hdr[7] & 0x80) == 0
        && (hdr[8] & 0x80) == 0
        && (hdr[9] & 0x80) == 0
    {
        let tag_size = (u64::from(hdr[6]) << 21)
            | (u64::from(hdr[7]) << 14)
            | (u64::from(hdr[8]) << 7)
            | u64::from(hdr[9]);
        let footer = if (hdr[5] & 0x10) != 0 { 10 } else { 0 };
        let offset = 10u64.saturating_add(tag_size).saturating_add(footer);
        if let Err(e) = reader.seek(SeekFrom::Start(offset)) {
            if reader.is_budget_exceeded() {
                return Ok(0);
            }
            return Err(DetectError::Io(e));
        }
        return Ok(offset);
    }
    if let Err(e) = reader.seek(SeekFrom::Start(0)) {
        if reader.is_budget_exceeded() {
            return Ok(0);
        }
        return Err(DetectError::Io(e));
    }
    Ok(0)
}

#[derive(Clone, Copy)]
struct Mp3FrameInfo {
    mpeg_version: u8, // 3=MPEG1, 2=MPEG2, 0=MPEG2.5
    layer: u8,        // 3=L1, 2=L2, 1=L3
    has_crc: bool,
    bitrate_kbps: u32,
    sample_rate: u32,
    channels: u16,
    samples_per_frame: u32,
    side_info_len: usize,
}

fn parse_mp3_frame_header(b: &[u8]) -> Option<Mp3FrameInfo> {
    if b.len() < 4 || b[0] != 0xFF || (b[1] & 0xE0) != 0xE0 {
        return None;
    }
    let mpeg_version = (b[1] >> 3) & 0x03;
    let layer = (b[1] >> 1) & 0x03;
    if mpeg_version == 1 || layer == 0 {
        return None;
    }
    let bitrate_idx = ((b[2] >> 4) & 0x0F) as usize;
    let sr_idx = ((b[2] >> 2) & 0x03) as usize;
    if bitrate_idx == 0 || bitrate_idx == 15 || sr_idx == 3 {
        return None;
    }

    const BITRATES_V1_L1: [u32; 16] = [
        0, 32, 64, 96, 128, 160, 192, 224, 256, 288, 320, 352, 384, 416, 448, 0,
    ];
    const BITRATES_V1_L2: [u32; 16] = [
        0, 32, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 384, 0,
    ];
    const BITRATES_V1_L3: [u32; 16] = [
        0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 0,
    ];
    const BITRATES_V2_L1: [u32; 16] = [
        0, 32, 48, 56, 64, 80, 96, 112, 128, 144, 160, 176, 192, 224, 256, 0,
    ];
    const BITRATES_V2_L23: [u32; 16] = [
        0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160, 0,
    ];

    let bitrate_kbps = match (mpeg_version, layer) {
        (3, 3) => BITRATES_V1_L1[bitrate_idx],
        (3, 2) => BITRATES_V1_L2[bitrate_idx],
        (3, 1) => BITRATES_V1_L3[bitrate_idx],
        (_, 3) => BITRATES_V2_L1[bitrate_idx],
        _ => BITRATES_V2_L23[bitrate_idx],
    };

    const SR_V1: [u32; 3] = [44_100, 48_000, 32_000];
    const SR_V2: [u32; 3] = [22_050, 24_000, 16_000];
    const SR_V25: [u32; 3] = [11_025, 12_000, 8_000];
    let sample_rate = match mpeg_version {
        3 => SR_V1[sr_idx],
        2 => SR_V2[sr_idx],
        _ => SR_V25[sr_idx],
    };

    let channel_mode = (b[3] >> 6) & 0x03;
    let channels = if channel_mode == 3 { 1 } else { 2 };
    let samples_per_frame = match (mpeg_version, layer) {
        (_, 3) => 384,
        (_, 2) => 1152,
        (3, 1) => 1152,
        _ => 576,
    };
    let side_info_len = match (mpeg_version, channels) {
        (3, 1) => 17,
        (3, _) => 32,
        (_, 1) => 9,
        _ => 17,
    };

    let has_crc = (b[1] & 0x01) == 0;
    Some(Mp3FrameInfo {
        mpeg_version,
        layer,
        has_crc,
        bitrate_kbps,
        sample_rate,
        channels,
        samples_per_frame,
        side_info_len,
    })
}

/// Parses MPEG audio frame header (plus optional Xing/Info/VBRI VBR frame count) after skipping ID3v2.
fn inspect_mp3_facts<R: Read + Seek>(
    reader: &mut BudgetReader<R>,
    file_size: Option<u64>,
) -> Result<FactsOutcome, DetectError> {
    let audio_start = skip_id3v2_tag(reader)?;
    let buf = read_up_to(reader, MAX_MP3_SCAN_BYTES)?;

    let mut found: Option<(usize, Mp3FrameInfo)> = None;
    if buf.len() >= 4 {
        for i in 0..=buf.len() - 4 {
            if let Some(info) = parse_mp3_frame_header(&buf[i..]) {
                found = Some((i, info));
                break;
            }
        }
    }

    let Some((frame_off, info)) = found else {
        return Ok(FactsOutcome::Complete {
            hint: RecompressibilityHint::AlreadyCompressed,
            detail: EncodingDetail::Audio(AudioEncodingFacts {
                encoding: AudioEncoding::Mp3,
                is_lossless: Some(false),
                sample_rate: None,
                channels: None,
                bits_per_sample: None,
                duration_millis: None,
                bitrate_kbps: None,
                uncompressed_pcm_bytes: None,
                pcm_ratio_permille: None,
            }),
        });
    };

    // Check Xing / Info VBR header at frame_off + 4 + crc_len + side_info_len (Layer III)
    let mut vbr_frames: Option<u32> = None;
    if info.layer == 1 {
        let crc_len = if info.has_crc { 2 } else { 0 };
        let xing_off = frame_off + 4 + crc_len + info.side_info_len;
        if buf.len() >= xing_off + 12
            && (&buf[xing_off..xing_off + 4] == b"Xing" || &buf[xing_off..xing_off + 4] == b"Info")
        {
            let flags = u32::from_be_bytes([
                buf[xing_off + 4],
                buf[xing_off + 5],
                buf[xing_off + 6],
                buf[xing_off + 7],
            ]);
            if (flags & 0x0001) != 0 {
                let count = u32::from_be_bytes([
                    buf[xing_off + 8],
                    buf[xing_off + 9],
                    buf[xing_off + 10],
                    buf[xing_off + 11],
                ]);
                if count > 0 {
                    vbr_frames = Some(count);
                }
            }
        }
        // Check VBRI header at frame_off + 4 + 32 (MPEG1)
        let vbri_off = frame_off + 36;
        if vbr_frames.is_none()
            && info.mpeg_version == 3
            && buf.len() >= vbri_off + 18
            && &buf[vbri_off..vbri_off + 4] == b"VBRI"
        {
            let count = u32::from_be_bytes([
                buf[vbri_off + 14],
                buf[vbri_off + 15],
                buf[vbri_off + 16],
                buf[vbri_off + 17],
            ]);
            if count > 0 {
                vbr_frames = Some(count);
            }
        }
    }

    let audio_bytes = file_size.map(|sz| sz.saturating_sub(audio_start + frame_off as u64));
    let duration_millis = if let Some(frames) = vbr_frames {
        let total_samples = u128::from(frames) * u128::from(info.samples_per_frame);
        u64::try_from((total_samples * 1000) / u128::from(info.sample_rate)).ok()
    } else if let Some(bytes) = audio_bytes {
        if info.bitrate_kbps > 0 && bytes > 0 {
            u64::try_from((u128::from(bytes) * 8) / u128::from(info.bitrate_kbps)).ok()
        } else {
            None
        }
    } else {
        None
    };

    let bitrate_kbps = if vbr_frames.is_some() {
        compute_bitrate_kbps(audio_bytes, duration_millis).or(Some(u64::from(info.bitrate_kbps)))
    } else {
        Some(u64::from(info.bitrate_kbps))
    };

    finish_audio(
        AudioEncodingFacts {
            encoding: AudioEncoding::Mp3,
            is_lossless: Some(false),
            sample_rate: Some(info.sample_rate),
            channels: Some(info.channels),
            bits_per_sample: None,
            duration_millis,
            bitrate_kbps,
            uncompressed_pcm_bytes: None,
            pcm_ratio_permille: None,
        },
        reader.is_budget_exceeded(),
    )
}

/// Parses raw AAC ADTS header (ISO 13818-7).
fn inspect_aac_facts<R: Read + Seek>(
    reader: &mut BudgetReader<R>,
    _file_size: Option<u64>,
) -> Result<FactsOutcome, DetectError> {
    let _ = skip_id3v2_tag(reader)?;
    let mut hdr = [0u8; 7];
    if !read_exact_bounded(reader, &mut hdr)? {
        return Ok(FactsOutcome::Limited {
            hint: RecompressibilityHint::AlreadyCompressed,
            detail: None,
        });
    }
    if hdr[0] != 0xFF || (hdr[1] & 0xF6) != 0xF0 {
        return Ok(FactsOutcome::Unsupported);
    }

    const ADTS_SAMPLE_RATES: [u32; 13] = [
        96_000, 88_200, 64_000, 48_000, 44_100, 32_000, 24_000, 22_050, 16_000, 12_000, 11_025,
        8_000, 7_350,
    ];
    let sr_idx = ((hdr[2] >> 2) & 0x0F) as usize;
    let sample_rate = ADTS_SAMPLE_RATES.get(sr_idx).copied();
    let ch_cfg = ((hdr[2] & 0x01) << 2) | ((hdr[3] >> 6) & 0x03);
    let channels = match ch_cfg {
        1..=6 => Some(u16::from(ch_cfg)),
        7 => Some(8),
        _ => None,
    };

    finish_audio(
        AudioEncodingFacts {
            encoding: AudioEncoding::Aac,
            is_lossless: Some(false),
            sample_rate,
            channels,
            bits_per_sample: None,
            duration_millis: None,
            bitrate_kbps: None,
            uncompressed_pcm_bytes: None,
            pcm_ratio_permille: None,
        },
        reader.is_budget_exceeded(),
    )
}

/// Parses Sun/NeXT `.au`/`.snd` 24-byte big-endian header.
fn inspect_au_facts<R: Read + Seek>(
    reader: &mut BudgetReader<R>,
    file_size: Option<u64>,
) -> Result<FactsOutcome, DetectError> {
    let mut hdr = [0u8; 24];
    if !read_exact_bounded(reader, &mut hdr)? {
        return Ok(FactsOutcome::Limited {
            hint: RecompressibilityHint::Unknown,
            detail: None,
        });
    }
    if &hdr[0..4] != b".snd" {
        return Ok(FactsOutcome::Unsupported);
    }
    let data_offset = u32::from_be_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
    if data_offset < 24 {
        return Ok(FactsOutcome::Limited {
            hint: RecompressibilityHint::Unknown,
            detail: None,
        });
    }
    let data_size_raw = u32::from_be_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]);
    let enc_code = u32::from_be_bytes([hdr[12], hdr[13], hdr[14], hdr[15]]);
    let sample_rate = u32::from_be_bytes([hdr[16], hdr[17], hdr[18], hdr[19]]);
    let channels = u32::from_be_bytes([hdr[20], hdr[21], hdr[22], hdr[23]]);

    let (encoding, bits_per_sample): (AudioEncoding, Option<u16>) = match enc_code {
        1 => (AudioEncoding::Mulaw, Some(8)),
        2 => (AudioEncoding::Pcm, Some(8)),
        3 => (AudioEncoding::Pcm, Some(16)),
        4 => (AudioEncoding::Pcm, Some(24)),
        5 => (AudioEncoding::Pcm, Some(32)),
        6 => (AudioEncoding::IeeeFloat, Some(32)),
        7 => (AudioEncoding::IeeeFloat, Some(64)),
        27 => (AudioEncoding::Alaw, Some(8)),
        23..=26 => (AudioEncoding::Adpcm, None),
        _ => (AudioEncoding::Other, None),
    };

    let data_size = if data_size_raw == 0xFFFF_FFFF {
        file_size.map(|sz| sz.saturating_sub(u64::from(data_offset)))
    } else {
        Some(u64::from(data_size_raw))
    };

    let sr_opt = (sample_rate > 0).then_some(sample_rate);
    let ch_opt = u16::try_from(channels).ok().filter(|&c| c > 0);
    let duration_millis = match (data_size, sr_opt, ch_opt, bits_per_sample) {
        (Some(ds), Some(sr), Some(ch), Some(bps)) if bps > 0 => {
            let bytes_per_frame = u128::from(ch) * u128::from(bps).div_ceil(8);
            u128::from(ds)
                .checked_div(bytes_per_frame)
                .and_then(|frames| u64::try_from((frames * 1000) / u128::from(sr)).ok())
        }
        _ => None,
    };

    let uncompressed_pcm_bytes = match encoding {
        AudioEncoding::Pcm | AudioEncoding::IeeeFloat => data_size,
        _ => None,
    };
    let pcm_ratio_permille = match (file_size, uncompressed_pcm_bytes) {
        (Some(sz), Some(pcm)) => compute_ratio_permille(sz, pcm),
        _ => None,
    };
    let bitrate_kbps = compute_bitrate_kbps(file_size, duration_millis);

    finish_audio(
        AudioEncodingFacts {
            encoding,
            is_lossless: is_lossless_encoding(encoding),
            sample_rate: sr_opt,
            channels: ch_opt,
            bits_per_sample,
            duration_millis,
            bitrate_kbps,
            uncompressed_pcm_bytes,
            pcm_ratio_permille,
        },
        reader.is_budget_exceeded(),
    )
}
