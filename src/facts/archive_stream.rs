use std::io::{Read, Seek, SeekFrom};

use crate::budget::BudgetReader;
use crate::model::DetectError;

use super::{
    ArchiveStreamEncoding, ArchiveStreamFacts, EncodingDetail, FactsOutcome, RecompressibilityHint,
};

fn parse_zstd_frame_content_size(header: &[u8]) -> Option<u64> {
    if header.len() < 6 || header[0..4] != [0x28, 0xB5, 0x2F, 0xFD] {
        return None;
    }
    let fhd = header[4];
    let fcs_flag = fhd >> 6;
    let single_segment = (fhd & 0x20) != 0;
    let dict_id_flag = fhd & 0x03;

    let dict_id_len: usize = match dict_id_flag {
        0 => 0,
        1 => 1,
        2 => 2,
        3 => 4,
        _ => 0,
    };
    let window_desc_len: usize = if single_segment { 0 } else { 1 };
    let fcs_len: usize = match fcs_flag {
        0 => usize::from(single_segment),
        1 => 2,
        2 => 4,
        3 => 8,
        _ => 0,
    };
    if fcs_len == 0 {
        return None;
    }

    let fcs_start = 5 + window_desc_len + dict_id_len;
    if header.len() < fcs_start + fcs_len {
        return None;
    }
    let slice = &header[fcs_start..fcs_start + fcs_len];
    match fcs_len {
        1 => Some(u64::from(slice[0])),
        2 => Some(u64::from(u16::from_le_bytes([slice[0], slice[1]])) + 256),
        4 => Some(u64::from(u32::from_le_bytes([
            slice[0], slice[1], slice[2], slice[3],
        ]))),
        8 => Some(u64::from_le_bytes([
            slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
        ])),
        _ => None,
    }
}

fn read_rar5_vint(bytes: &[u8], pos: &mut usize) -> Option<u64> {
    let mut result = 0u64;
    let mut shift = 0u32;
    while *pos < bytes.len() && shift < 64 {
        let b = bytes[*pos];
        *pos += 1;
        result |= u64::from(b & 0x7F) << shift;
        if (b & 0x80) == 0 {
            return Some(result);
        }
        shift += 7;
    }
    None
}

fn read_up_to<R: Read + Seek>(
    reader: &mut BudgetReader<R>,
    buf: &mut [u8],
) -> Result<usize, DetectError> {
    let mut filled = 0;
    while filled < buf.len() {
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
    Ok(filled)
}

pub(crate) fn inspect_archive_stream_facts<R: Read + Seek>(
    fid: &str,
    reader: &mut BudgetReader<R>,
    file_size: Option<u64>,
) -> Result<FactsOutcome, DetectError> {
    let mut header = [0u8; 64];
    let n = read_up_to(reader, &mut header)?;
    if reader.is_budget_exceeded() {
        return Ok(FactsOutcome::Limited {
            hint: RecompressibilityHint::Unknown,
            detail: None,
        });
    }
    let head = &header[..n];

    let (hint, facts) = match fid {
        "tar" => (
            RecompressibilityHint::HighGeneric,
            ArchiveStreamFacts {
                encoding: ArchiveStreamEncoding::Uncompressed,
                uncompressed_size_hint: file_size,
                is_size_hint_mod32: false,
                header_encrypted: Some(false),
                header_encoded: Some(false),
            },
        ),
        "gzip" | "tar.gz" | "svgz" => {
            let mut isize_hint = None;
            if file_size.is_none_or(|len| len >= 18) && reader.seek(SeekFrom::End(-4)).is_ok() {
                let mut trailer = [0u8; 4];
                if reader.read_exact(&mut trailer).is_ok() {
                    isize_hint = Some(u64::from(u32::from_le_bytes(trailer)));
                }
            }
            (
                RecompressibilityHint::DeflateRecompressible,
                ArchiveStreamFacts {
                    encoding: ArchiveStreamEncoding::Deflate,
                    uncompressed_size_hint: isize_hint,
                    is_size_hint_mod32: isize_hint.is_some(),
                    header_encrypted: Some(false),
                    header_encoded: Some(false),
                },
            )
        }
        "zstd" => (
            RecompressibilityHint::AlreadyCompressed,
            ArchiveStreamFacts {
                encoding: ArchiveStreamEncoding::Zstd,
                uncompressed_size_hint: parse_zstd_frame_content_size(head),
                is_size_hint_mod32: false,
                header_encrypted: Some(false),
                header_encoded: Some(false),
            },
        ),
        "xz" => (
            RecompressibilityHint::AlreadyCompressed,
            ArchiveStreamFacts {
                encoding: ArchiveStreamEncoding::Lzma,
                uncompressed_size_hint: None,
                is_size_hint_mod32: false,
                header_encrypted: Some(false),
                header_encoded: Some(false),
            },
        ),
        "bzip2" => (
            RecompressibilityHint::AlreadyCompressed,
            ArchiveStreamFacts {
                encoding: ArchiveStreamEncoding::Bzip2,
                uncompressed_size_hint: None,
                is_size_hint_mod32: false,
                header_encrypted: Some(false),
                header_encoded: Some(false),
            },
        ),
        "7z" => {
            let mut header_encoded = None;
            if head.len() >= 32 {
                let next_offset = u64::from_le_bytes([
                    head[12], head[13], head[14], head[15], head[16], head[17], head[18], head[19],
                ]);
                let next_size = u64::from_le_bytes([
                    head[20], head[21], head[22], head[23], head[24], head[25], head[26], head[27],
                ]);
                if next_size > 0 {
                    if let Some(target) = 32u64.checked_add(next_offset) {
                        if reader.seek(SeekFrom::Start(target)).is_ok() {
                            let mut tag = [0u8; 1];
                            if reader.read_exact(&mut tag).is_ok() {
                                header_encoded = match tag[0] {
                                    0x01 => Some(false), // kHeader (plain)
                                    0x17 => Some(true),  // kEncodedHeader (compressed or encrypted)
                                    _ => None,
                                };
                            }
                        }
                    }
                }
            }
            (
                RecompressibilityHint::AlreadyCompressed,
                ArchiveStreamFacts {
                    encoding: ArchiveStreamEncoding::SevenZ,
                    uncompressed_size_hint: None,
                    is_size_hint_mod32: false,
                    header_encrypted: None,
                    header_encoded,
                },
            )
        }
        "rar" => {
            let is_rar5 =
                head.len() >= 8 && head[..8] == [0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x01, 0x00];
            let mut header_encrypted = None;
            if is_rar5 && head.len() >= 16 {
                // RAR5 first block starts at offset 8: 4-byte CRC32 + vint header_size + vint header_type.
                let mut pos = 12usize;
                if read_rar5_vint(head, &mut pos).is_some() {
                    if let Some(block_type) = read_rar5_vint(head, &mut pos) {
                        header_encrypted = Some(block_type == 4);
                    }
                }
            } else if head.len() >= 14
                && head[..7] == [0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x00]
                && head[9] == 0x73
            {
                let flags = u16::from_le_bytes([head[10], head[11]]);
                header_encrypted = Some((flags & 0x0080) != 0);
            }
            (
                RecompressibilityHint::AlreadyCompressed,
                ArchiveStreamFacts {
                    encoding: if is_rar5 {
                        ArchiveStreamEncoding::Rar5
                    } else {
                        ArchiveStreamEncoding::Rar4
                    },
                    uncompressed_size_hint: None,
                    is_size_hint_mod32: false,
                    header_encrypted,
                    header_encoded: None,
                },
            )
        }
        _ => return Ok(FactsOutcome::Unsupported),
    };

    Ok(FactsOutcome::Complete {
        hint,
        detail: EncodingDetail::ArchiveStream(facts),
    })
}
