use std::io::{Read, Seek, SeekFrom};

use crate::budget::{BudgetReader, DetectOptions};
use crate::model::DetectError;

use super::{
    compute_ratio_permille, EncodingDetail, FactsOutcome, RecompressibilityHint, ZipEncodingFacts,
};

const EOCD_SEARCH_MAX: usize = 65_536 + 22;

struct ZipCdLocation {
    cd_offset: u64,
    cd_size: u64,
    cd_entries: u64,
    is_zip64: bool,
}

fn find_zip_cd<R: Read + Seek>(
    reader: &mut BudgetReader<R>,
    options: &DetectOptions,
) -> Result<Option<ZipCdLocation>, DetectError> {
    let file_len = match reader.seek(SeekFrom::End(0)) {
        Ok(len) => len,
        Err(e) => {
            if reader.is_budget_exceeded() {
                return Ok(None);
            }
            return Err(DetectError::Io(e));
        }
    };
    if file_len < 22 {
        return Ok(None);
    }

    let max_search = EOCD_SEARCH_MAX.min(options.max_zip_directory_window);
    let search_len = usize::try_from(file_len.min(max_search as u64)).unwrap_or(max_search);
    if search_len < 22 {
        return Ok(None);
    }
    let search_start = file_len - search_len as u64;
    if reader.seek(SeekFrom::Start(search_start)).is_err() {
        return Ok(None);
    }

    let mut tail = vec![0u8; search_len];
    if reader.read_exact(&mut tail).is_err() {
        return Ok(None);
    }

    let mut eocd_rel = None;
    for pos in (0..=tail.len() - 22).rev() {
        if &tail[pos..pos + 4] == b"PK\x05\x06" {
            let comment_len = u16::from_le_bytes([tail[pos + 20], tail[pos + 21]]) as usize;
            if pos.checked_add(22).and_then(|v| v.checked_add(comment_len)) == Some(tail.len()) {
                eocd_rel = Some(pos);
                break;
            }
        }
    }
    let Some(pos) = eocd_rel else {
        return Ok(None);
    };

    let entries_16 = u16::from_le_bytes([tail[pos + 10], tail[pos + 11]]);
    let size_32 = u32::from_le_bytes([
        tail[pos + 12],
        tail[pos + 13],
        tail[pos + 14],
        tail[pos + 15],
    ]);
    let offset_32 = u32::from_le_bytes([
        tail[pos + 16],
        tail[pos + 17],
        tail[pos + 18],
        tail[pos + 19],
    ]);

    let mut cd_entries = u64::from(entries_16);
    let mut cd_size = u64::from(size_32);
    let mut cd_offset = u64::from(offset_32);
    let mut is_zip64 = entries_16 == u16::MAX || size_32 == u32::MAX || offset_32 == u32::MAX;

    // Resolve ZIP64 EOCD Locator (20 bytes immediately preceding EOCD) if present.
    if is_zip64 && pos >= 20 && &tail[pos - 20..pos - 16] == b"PK\x06\x07" {
        let z64_eocd_off = u64::from_le_bytes([
            tail[pos - 12],
            tail[pos - 11],
            tail[pos - 10],
            tail[pos - 9],
            tail[pos - 8],
            tail[pos - 7],
            tail[pos - 6],
            tail[pos - 5],
        ]);
        if z64_eocd_off
            .checked_add(56)
            .is_some_and(|end| end <= file_len)
            && reader.seek(SeekFrom::Start(z64_eocd_off)).is_ok()
        {
            let mut z64 = [0u8; 56];
            if reader.read_exact(&mut z64).is_ok() && &z64[0..4] == b"PK\x06\x06" {
                cd_entries = u64::from_le_bytes([
                    z64[32], z64[33], z64[34], z64[35], z64[36], z64[37], z64[38], z64[39],
                ]);
                cd_size = u64::from_le_bytes([
                    z64[40], z64[41], z64[42], z64[43], z64[44], z64[45], z64[46], z64[47],
                ]);
                cd_offset = u64::from_le_bytes([
                    z64[48], z64[49], z64[50], z64[51], z64[52], z64[53], z64[54], z64[55],
                ]);
                is_zip64 = true;
            }
        }
    }

    if cd_offset
        .checked_add(cd_size)
        .is_none_or(|end| end > file_len)
    {
        return Ok(None);
    }

    Ok(Some(ZipCdLocation {
        cd_offset,
        cd_size,
        cd_entries,
        is_zip64,
    }))
}

fn parse_zip64_extra(
    extra: &[u8],
    need_uncompressed: bool,
    need_compressed: bool,
) -> (Option<u64>, Option<u64>) {
    let mut pos = 0usize;
    while pos.checked_add(4).is_some_and(|end| end <= extra.len()) {
        let header_id = u16::from_le_bytes([extra[pos], extra[pos + 1]]);
        let data_size = u16::from_le_bytes([extra[pos + 2], extra[pos + 3]]) as usize;
        pos += 4;
        if pos
            .checked_add(data_size)
            .is_none_or(|end| end > extra.len())
        {
            break;
        }
        if header_id == 0x0001 {
            let field = &extra[pos..pos + data_size];
            let mut cursor = 0usize;
            let uncomp = if need_uncompressed && cursor + 8 <= field.len() {
                let v = u64::from_le_bytes([
                    field[cursor],
                    field[cursor + 1],
                    field[cursor + 2],
                    field[cursor + 3],
                    field[cursor + 4],
                    field[cursor + 5],
                    field[cursor + 6],
                    field[cursor + 7],
                ]);
                cursor += 8;
                Some(v)
            } else {
                None
            };
            let comp = if need_compressed && cursor + 8 <= field.len() {
                let v = u64::from_le_bytes([
                    field[cursor],
                    field[cursor + 1],
                    field[cursor + 2],
                    field[cursor + 3],
                    field[cursor + 4],
                    field[cursor + 5],
                    field[cursor + 6],
                    field[cursor + 7],
                ]);
                Some(v)
            } else {
                None
            };
            return (uncomp, comp);
        }
        pos += data_size;
    }
    (None, None)
}

fn classify_zip_hint(facts: &ZipEncodingFacts) -> RecompressibilityHint {
    let total_payload = facts
        .stored_bytes
        .saturating_add(facts.deflate_compressed_bytes)
        .saturating_add(facts.other_compressed_bytes)
        .saturating_add(facts.encrypted_bytes);

    if total_payload == 0 {
        return RecompressibilityHint::Unknown;
    }

    let stored_permille = compute_ratio_permille(facts.stored_bytes, total_payload).unwrap_or(0);
    let deflate_permille =
        compute_ratio_permille(facts.deflate_compressed_bytes, total_payload).unwrap_or(0);
    let opaque_bytes = facts
        .other_compressed_bytes
        .saturating_add(facts.encrypted_bytes);
    let opaque_permille = compute_ratio_permille(opaque_bytes, total_payload).unwrap_or(0);

    if stored_permille >= 900 {
        RecompressibilityHint::HighGeneric
    } else if deflate_permille >= 900 {
        RecompressibilityHint::DeflateRecompressible
    } else if opaque_permille >= 900 {
        RecompressibilityHint::AlreadyCompressed
    } else {
        RecompressibilityHint::Mixed
    }
}

pub(crate) fn inspect_zip_facts<R: Read + Seek>(
    reader: &mut BudgetReader<R>,
    options: &DetectOptions,
) -> Result<FactsOutcome, DetectError> {
    let Some(loc) = find_zip_cd(reader, options)? else {
        return Ok(FactsOutcome::Limited {
            hint: RecompressibilityHint::Unknown,
            detail: None,
        });
    };

    if loc.cd_size > options.max_zip_directory_window as u64
        || loc.cd_entries > options.max_entries as u64
    {
        return Ok(FactsOutcome::Limited {
            hint: RecompressibilityHint::Unknown,
            detail: None,
        });
    }

    if reader.seek(SeekFrom::Start(loc.cd_offset)).is_err() {
        return Ok(FactsOutcome::Limited {
            hint: RecompressibilityHint::Unknown,
            detail: None,
        });
    }
    let Ok(cd_size_usize) = usize::try_from(loc.cd_size) else {
        return Ok(FactsOutcome::Limited {
            hint: RecompressibilityHint::Unknown,
            detail: None,
        });
    };
    let mut cd_bytes = vec![0u8; cd_size_usize];
    if reader.read_exact(&mut cd_bytes).is_err() {
        return Ok(FactsOutcome::Limited {
            hint: RecompressibilityHint::Unknown,
            detail: None,
        });
    }

    let mut file_entries = 0usize;
    let mut dir_entries = 0usize;
    let mut is_zip64 = loc.is_zip64;
    let mut total_uncompressed_bytes = 0u64;
    let mut total_compressed_bytes = 0u64;
    let mut stored_entries = 0usize;
    let mut stored_bytes = 0u64;
    let mut deflate_entries = 0usize;
    let mut deflate_compressed_bytes = 0u64;
    let mut deflate_uncompressed_bytes = 0u64;
    let mut other_compressed_entries = 0usize;
    let mut other_compressed_bytes = 0u64;
    let mut other_uncompressed_bytes = 0u64;
    let mut encrypted_entries = 0usize;
    let mut encrypted_bytes = 0u64;

    let mut pos = 0usize;
    let mut total_entries = 0usize;

    while pos.checked_add(46).is_some_and(|end| end <= cd_bytes.len()) {
        if &cd_bytes[pos..pos + 4] != b"PK\x01\x02" {
            return Ok(FactsOutcome::Limited {
                hint: RecompressibilityHint::Unknown,
                detail: None,
            });
        }
        total_entries += 1;
        if total_entries > options.max_entries {
            return Ok(FactsOutcome::Limited {
                hint: RecompressibilityHint::Unknown,
                detail: None,
            });
        }

        let flags = u16::from_le_bytes([cd_bytes[pos + 8], cd_bytes[pos + 9]]);
        let method = u16::from_le_bytes([cd_bytes[pos + 10], cd_bytes[pos + 11]]);
        let comp32 = u32::from_le_bytes([
            cd_bytes[pos + 20],
            cd_bytes[pos + 21],
            cd_bytes[pos + 22],
            cd_bytes[pos + 23],
        ]);
        let uncomp32 = u32::from_le_bytes([
            cd_bytes[pos + 24],
            cd_bytes[pos + 25],
            cd_bytes[pos + 26],
            cd_bytes[pos + 27],
        ]);
        let fn_len = u16::from_le_bytes([cd_bytes[pos + 28], cd_bytes[pos + 29]]) as usize;
        let extra_len = u16::from_le_bytes([cd_bytes[pos + 30], cd_bytes[pos + 31]]) as usize;
        let comment_len = u16::from_le_bytes([cd_bytes[pos + 32], cd_bytes[pos + 33]]) as usize;

        let Some(fn_start) = pos.checked_add(46) else {
            return Ok(FactsOutcome::Limited {
                hint: RecompressibilityHint::Unknown,
                detail: None,
            });
        };
        let Some(fn_end) = fn_start.checked_add(fn_len) else {
            return Ok(FactsOutcome::Limited {
                hint: RecompressibilityHint::Unknown,
                detail: None,
            });
        };
        let Some(extra_end) = fn_end.checked_add(extra_len) else {
            return Ok(FactsOutcome::Limited {
                hint: RecompressibilityHint::Unknown,
                detail: None,
            });
        };
        let Some(next_pos) = extra_end.checked_add(comment_len) else {
            return Ok(FactsOutcome::Limited {
                hint: RecompressibilityHint::Unknown,
                detail: None,
            });
        };
        if next_pos > cd_bytes.len() {
            return Ok(FactsOutcome::Limited {
                hint: RecompressibilityHint::Unknown,
                detail: None,
            });
        }

        let name = &cd_bytes[fn_start..fn_end];
        let extra = &cd_bytes[fn_end..extra_end];
        let need_uncomp = uncomp32 == u32::MAX;
        let need_comp = comp32 == u32::MAX;
        let (uncomp, comp) = if need_uncomp || need_comp {
            is_zip64 = true;
            let (z_uncomp, z_comp) = parse_zip64_extra(extra, need_uncomp, need_comp);
            (
                z_uncomp.unwrap_or(u64::from(uncomp32)),
                z_comp.unwrap_or(u64::from(comp32)),
            )
        } else {
            (u64::from(uncomp32), u64::from(comp32))
        };

        if name.ends_with(b"/") && comp == 0 && uncomp == 0 {
            dir_entries += 1;
        } else {
            file_entries += 1;
            total_compressed_bytes = total_compressed_bytes.saturating_add(comp);
            total_uncompressed_bytes = total_uncompressed_bytes.saturating_add(uncomp);

            if (flags & 0x0001) != 0 {
                encrypted_entries += 1;
                encrypted_bytes = encrypted_bytes.saturating_add(comp);
            } else if method == 0 {
                stored_entries += 1;
                stored_bytes = stored_bytes.saturating_add(comp);
            } else if method == 8 {
                deflate_entries += 1;
                deflate_compressed_bytes = deflate_compressed_bytes.saturating_add(comp);
                deflate_uncompressed_bytes = deflate_uncompressed_bytes.saturating_add(uncomp);
            } else {
                other_compressed_entries += 1;
                other_compressed_bytes = other_compressed_bytes.saturating_add(comp);
                other_uncompressed_bytes = other_uncompressed_bytes.saturating_add(uncomp);
            }
        }

        pos = next_pos;
    }

    if total_entries as u64 != loc.cd_entries || pos != cd_bytes.len() {
        return Ok(FactsOutcome::Limited {
            hint: RecompressibilityHint::Unknown,
            detail: None,
        });
    }

    let facts = ZipEncodingFacts {
        file_entries,
        dir_entries,
        is_zip64,
        total_uncompressed_bytes,
        total_compressed_bytes,
        stored_entries,
        stored_bytes,
        deflate_entries,
        deflate_compressed_bytes,
        deflate_uncompressed_bytes,
        other_compressed_entries,
        other_compressed_bytes,
        other_uncompressed_bytes,
        encrypted_entries,
        encrypted_bytes,
        payload_ratio_permille: compute_ratio_permille(
            total_compressed_bytes,
            total_uncompressed_bytes,
        ),
    };
    let hint = classify_zip_hint(&facts);
    Ok(FactsOutcome::Complete {
        hint,
        detail: EncodingDetail::ZipArchive(facts),
    })
}
