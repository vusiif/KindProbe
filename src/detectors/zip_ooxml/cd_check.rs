use crate::budget::{BudgetReader, DetectOptions};
use crate::model::{DetectError, DetectionReport, Inspection, WarningItem};
use std::io::{Read, Seek, SeekFrom};

pub struct ZipCdPreCheckResult {
    pub cd_total_entries: usize,
}

struct EocdRecord {
    idx: usize,
    total_entries: u16,
    cd_size: u32,
    cd_offset: u32,
}

fn find_eocd_in_slice(slice: &[u8]) -> Option<EocdRecord> {
    for i in (0..=slice.len().saturating_sub(22)).rev() {
        if &slice[i..i + 4] == b"PK\x05\x06" {
            let comment_len = u16::from_le_bytes([slice[i + 20], slice[i + 21]]) as usize;
            if i + 22 + comment_len != slice.len() {
                continue;
            }
            let total_entries = u16::from_le_bytes([slice[i + 10], slice[i + 11]]);
            let cd_size =
                u32::from_le_bytes([slice[i + 12], slice[i + 13], slice[i + 14], slice[i + 15]]);
            let cd_offset =
                u32::from_le_bytes([slice[i + 16], slice[i + 17], slice[i + 18], slice[i + 19]]);
            return Some(EocdRecord {
                idx: i,
                total_entries,
                cd_size,
                cd_offset,
            });
        }
    }
    None
}

fn resolve_zip64_eocd<R: Read + Seek>(
    reader: &mut BudgetReader<R>,
    slice: &[u8],
    slice_start_offset: u64,
    eocd: &EocdRecord,
    file_len: u64,
) -> Result<Option<(usize, usize, u64)>, DetectError> {
    if eocd.idx < 20 {
        return Ok(None);
    }
    let loc_start = eocd.idx - 20;
    let loc = &slice[loc_start..eocd.idx];
    if &loc[0..4] != b"PK\x06\x07" {
        return Ok(None);
    }
    let z64_offset = u64::from_le_bytes([
        loc[8], loc[9], loc[10], loc[11], loc[12], loc[13], loc[14], loc[15],
    ]);
    let Some(z64_end) = z64_offset.checked_add(56) else {
        return Ok(None);
    };
    if z64_end > file_len {
        return Ok(None);
    }

    let mut z64_buf = [0u8; 56];
    if z64_offset >= slice_start_offset {
        let rel = (z64_offset - slice_start_offset) as usize;
        let Some(rel_end) = rel.checked_add(56) else {
            return Ok(None);
        };
        if rel_end > slice.len() {
            return Ok(None);
        }
        z64_buf.copy_from_slice(&slice[rel..rel_end]);
    } else {
        if let Err(e) = reader.seek(SeekFrom::Start(z64_offset)) {
            if reader.is_budget_exceeded() {
                return Ok(None);
            }
            return Err(DetectError::Io(e));
        }
        if reader.read_exact(&mut z64_buf).is_err() {
            return Ok(None);
        }
    }

    if &z64_buf[0..4] != b"PK\x06\x06" {
        return Ok(None);
    }

    let total_entries_64 = u64::from_le_bytes([
        z64_buf[32],
        z64_buf[33],
        z64_buf[34],
        z64_buf[35],
        z64_buf[36],
        z64_buf[37],
        z64_buf[38],
        z64_buf[39],
    ]);
    let cd_size_64 = u64::from_le_bytes([
        z64_buf[40],
        z64_buf[41],
        z64_buf[42],
        z64_buf[43],
        z64_buf[44],
        z64_buf[45],
        z64_buf[46],
        z64_buf[47],
    ]);
    let cd_offset_64 = u64::from_le_bytes([
        z64_buf[48],
        z64_buf[49],
        z64_buf[50],
        z64_buf[51],
        z64_buf[52],
        z64_buf[53],
        z64_buf[54],
        z64_buf[55],
    ]);

    let Ok(total_entries) = usize::try_from(total_entries_64) else {
        return Ok(None);
    };
    let Ok(cd_size) = usize::try_from(cd_size_64) else {
        return Ok(None);
    };
    Ok(Some((total_entries, cd_size, cd_offset_64)))
}

/// Validates ZIP End of Central Directory and Central Directory Headers
/// within `max_zip_directory_window` and `max_entries`.
pub fn precheck_zip_central_directory<R: Read + Seek>(
    reader: &mut BudgetReader<R>,
    options: &DetectOptions,
    report: &mut DetectionReport,
) -> Result<Option<ZipCdPreCheckResult>, DetectError> {
    let file_len = match reader.seek(SeekFrom::End(0)) {
        Ok(l) => l,
        Err(e) => {
            if reader.is_budget_exceeded() {
                report.inspection = Inspection::Limited;
                report.warnings.push(WarningItem::new(
                    "budget.source_read_exceeded",
                    "Total source read budget exceeded during detection",
                ));
                return Ok(None);
            }
            return Err(DetectError::Io(e));
        }
    };

    let mut cd_total_entries = 0usize;
    let mut cd_size = 0usize;
    let mut cd_offset = 0u64;
    let mut eocd_found = false;
    let mut needs_zip64 = false;

    if file_len >= 22 {
        let fast_probe_len = 1024usize.min(file_len as usize);
        let fast_seek_pos = file_len - fast_probe_len as u64;
        let mut fast_buf = [0u8; 1024];
        let mut fast_eocd: Option<EocdRecord> = None;

        if reader.seek(SeekFrom::Start(fast_seek_pos)).is_ok()
            && reader.read_exact(&mut fast_buf[..fast_probe_len]).is_ok()
        {
            fast_eocd = find_eocd_in_slice(&fast_buf[..fast_probe_len]);
        }

        if let Some(eocd) = fast_eocd {
            needs_zip64 = eocd.total_entries == 0xFFFF
                || eocd.cd_size == u32::MAX
                || eocd.cd_offset == u32::MAX;
            if needs_zip64 {
                if let Some((t, s, o)) = resolve_zip64_eocd(
                    reader,
                    &fast_buf[..fast_probe_len],
                    fast_seek_pos,
                    &eocd,
                    file_len,
                )? {
                    cd_total_entries = t;
                    cd_size = s;
                    cd_offset = o;
                    eocd_found = true;
                }
            } else {
                cd_total_entries = eocd.total_entries as usize;
                cd_size = eocd.cd_size as usize;
                cd_offset = eocd.cd_offset as u64;
                eocd_found = true;
            }
        }

        if !eocd_found && !needs_zip64 && file_len > 1024 {
            let tail_search_len = 65536usize.min(file_len as usize);
            let seek_pos = file_len - tail_search_len as u64;
            if reader.seek(SeekFrom::Start(seek_pos)).is_ok() {
                let mut tail_buf = vec![0u8; tail_search_len];
                if reader.read_exact(&mut tail_buf).is_ok() {
                    if let Some(eocd) = find_eocd_in_slice(&tail_buf) {
                        let is_z64 = eocd.total_entries == 0xFFFF
                            || eocd.cd_size == u32::MAX
                            || eocd.cd_offset == u32::MAX;
                        if is_z64 {
                            if let Some((t, s, o)) =
                                resolve_zip64_eocd(reader, &tail_buf, seek_pos, &eocd, file_len)?
                            {
                                cd_total_entries = t;
                                cd_size = s;
                                cd_offset = o;
                                eocd_found = true;
                            }
                        } else {
                            cd_total_entries = eocd.total_entries as usize;
                            cd_size = eocd.cd_size as usize;
                            cd_offset = eocd.cd_offset as u64;
                            eocd_found = true;
                        }
                    }
                }
            }
        }
    }

    if reader.is_budget_exceeded() {
        report.inspection = Inspection::Limited;
        report.warnings.push(WarningItem::new(
            "budget.source_read_exceeded",
            "Total source read budget exceeded during detection",
        ));
        return Ok(None);
    }

    if !eocd_found {
        report.inspection = Inspection::Limited;
        report.warnings.push(WarningItem::new(
            "zip.truncated_or_corrupted",
            "Failed to find ZIP End of Central Directory record",
        ));
        return Ok(None);
    }

    if cd_size > options.max_zip_directory_window {
        report.inspection = Inspection::Limited;
        report.warnings.push(WarningItem::new(
            "budget.zip_directory_window_exceeded",
            format!(
                "ZIP central directory size ({}) exceeded budget limit ({})",
                cd_size, options.max_zip_directory_window
            ),
        ));
        return Ok(None);
    }

    if cd_total_entries > options.max_entries {
        report.inspection = Inspection::Limited;
        report.warnings.push(WarningItem::new(
            "budget.entries_exceeded",
            format!(
                "ZIP entry count ({}) exceeded budget limit ({})",
                cd_total_entries, options.max_entries
            ),
        ));
        return Ok(None);
    }

    let Some(cd_end) = cd_offset.checked_add(cd_size as u64) else {
        report.inspection = Inspection::Limited;
        report.warnings.push(WarningItem::new(
            "zip.truncated_or_corrupted",
            "Central directory offset and size overflow",
        ));
        return Ok(None);
    };
    if cd_end > file_len {
        report.inspection = Inspection::Limited;
        report.warnings.push(WarningItem::new(
            "zip.truncated_or_corrupted",
            "Central directory offset and size exceed file length",
        ));
        return Ok(None);
    }

    if let Err(e) = reader.seek(SeekFrom::Start(cd_offset)) {
        if reader.is_budget_exceeded() {
            report.inspection = Inspection::Limited;
            report.warnings.push(WarningItem::new(
                "budget.source_read_exceeded",
                "Total source read budget exceeded during detection",
            ));
            return Ok(None);
        }
        return Err(DetectError::Io(e));
    }

    let mut cd_bytes = vec![0u8; cd_size];
    if let Err(e) = reader.read_exact(&mut cd_bytes) {
        if reader.is_budget_exceeded() {
            report.inspection = Inspection::Limited;
            report.warnings.push(WarningItem::new(
                "budget.source_read_exceeded",
                "Total source read budget exceeded during detection",
            ));
            return Ok(None);
        }
        report.inspection = Inspection::Limited;
        report.warnings.push(WarningItem::new(
            "zip.truncated_or_corrupted",
            format!("Failed to read ZIP central directory: {}", e),
        ));
        return Ok(None);
    }

    let mut pos = 0usize;
    let mut actual_entries = 0usize;
    let mut overlap_or_oob = false;
    let mut corrupted_cd = false;

    while pos + 46 <= cd_bytes.len() {
        if &cd_bytes[pos..pos + 4] != b"PK\x01\x02" {
            corrupted_cd = true;
            break;
        }
        actual_entries += 1;
        if actual_entries > options.max_entries {
            report.inspection = Inspection::Limited;
            report.warnings.push(WarningItem::new(
                "budget.entries_exceeded",
                format!(
                    "ZIP entry count exceeded budget limit ({})",
                    options.max_entries
                ),
            ));
            return Ok(None);
        }

        let compressed_size = u32::from_le_bytes([
            cd_bytes[pos + 20],
            cd_bytes[pos + 21],
            cd_bytes[pos + 22],
            cd_bytes[pos + 23],
        ]);
        let fn_len = u16::from_le_bytes([cd_bytes[pos + 28], cd_bytes[pos + 29]]) as usize;
        let extra_len = u16::from_le_bytes([cd_bytes[pos + 30], cd_bytes[pos + 31]]) as usize;
        let comment_len = u16::from_le_bytes([cd_bytes[pos + 32], cd_bytes[pos + 33]]) as usize;
        let local_header_offset = u32::from_le_bytes([
            cd_bytes[pos + 42],
            cd_bytes[pos + 43],
            cd_bytes[pos + 44],
            cd_bytes[pos + 45],
        ]);

        if local_header_offset != u32::MAX && cd_offset > 0 {
            let lfh_off = local_header_offset as u64;
            let payload_end = if compressed_size != u32::MAX {
                lfh_off
                    .checked_add(30)
                    .and_then(|v| v.checked_add(fn_len as u64))
                    .and_then(|v| v.checked_add(compressed_size as u64))
            } else {
                Some(lfh_off)
            };
            if lfh_off >= cd_offset || payload_end.is_none_or(|end| end > cd_offset) {
                overlap_or_oob = true;
                break;
            }
        }

        let Some(next_pos) = pos
            .checked_add(46)
            .and_then(|v| v.checked_add(fn_len))
            .and_then(|v| v.checked_add(extra_len))
            .and_then(|v| v.checked_add(comment_len))
        else {
            corrupted_cd = true;
            break;
        };
        if next_pos > cd_bytes.len() {
            corrupted_cd = true;
            break;
        }
        pos = next_pos;
    }

    if !overlap_or_oob && (pos != cd_bytes.len() || actual_entries != cd_total_entries) {
        corrupted_cd = true;
    }

    if overlap_or_oob {
        report.inspection = Inspection::Limited;
        report.warnings.push(WarningItem::new(
            "zip.truncated_or_corrupted",
            "ZIP local file header or compressed payload overlaps central directory",
        ));
        return Ok(None);
    }

    if corrupted_cd {
        report.inspection = Inspection::Limited;
        report.warnings.push(WarningItem::new(
            "zip.truncated_or_corrupted",
            "ZIP central directory is truncated or contains invalid entry headers",
        ));
        return Ok(None);
    }

    Ok(Some(ZipCdPreCheckResult {
        cd_total_entries: actual_entries,
    }))
}
