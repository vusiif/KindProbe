//! Bounded ZIP central directory fact extraction and byte-based payload rules for SeedArc.

use std::collections::BTreeMap;

use crate::export::jcs::JcsValue;

use super::input::ExtraSource;
use super::model::{PayloadState, SeedArcResult};

/// Default upper bound on ZIP central directory entries inspected (`max_entries`).
pub const DEFAULT_MAX_ZIP_ENTRIES: usize = 10_000;

/// Fact key for the total number of ZIP central directory entries.
pub const FACT_ENTRIES: &str = "entries";
/// Fact key for the number of stored (`method == 0`) ZIP entries.
pub const FACT_STORED_ENTRIES: &str = "stored_entries";
/// Fact key for the total uncompressed byte size of stored (`method == 0`) ZIP entries.
pub const FACT_STORED_BYTES: &str = "stored_bytes";
/// Fact key for the number of compressed (`method != 0`) ZIP entries.
pub const FACT_COMPRESSED_ENTRIES: &str = "compressed_entries";
/// Fact key for the total compressed byte size of compressed (`method != 0`) ZIP entries.
pub const FACT_COMPRESSED_BYTES: &str = "compressed_bytes";

const EOCD_SIG: &[u8; 4] = b"PK\x05\x06";
const CD_HEADER_SIG: &[u8; 4] = b"PK\x01\x02";
const ZIP64_EOCD_SIG: &[u8; 4] = b"PK\x06\x06";
const ZIP64_LOCATOR_SIG: &[u8; 4] = b"PK\x06\x07";

const EOCD_FIXED_LEN: usize = 22;
const ZIP64_LOCATOR_LEN: usize = 20;
const ZIP64_EOCD_FIXED_LEN: usize = 56;
const ZIP64_EOCD_MIN_BODY_SIZE: u64 = 44;
const CD_HEADER_FIXED_LEN: usize = 46;
const ZIP64_EXTRA_TAG: u16 = 0x0001;

/// Parsed byte-level statistics from a verified ZIP central directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZipCentralDirectoryStats {
    pub entries: u64,
    pub stored_entries: u64,
    pub stored_bytes: u64,
    pub compressed_entries: u64,
    pub compressed_bytes: u64,
}

impl ZipCentralDirectoryStats {
    /// Computes the byte-based SeedArc `PayloadState` from verified ZIP directory statistics.
    pub const fn payload_state(&self) -> PayloadState {
        if self.entries == 0 {
            PayloadState::None
        } else if self.stored_bytes == 0 && self.compressed_entries > 0 {
            PayloadState::Compressed
        } else if self.compressed_bytes == 0 {
            PayloadState::None
        } else {
            PayloadState::Mixed
        }
    }
}

/// Outcome of running the `zip_central_directory` SeedArc check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZipCentralDirectoryOutcome {
    pub payload: PayloadState,
    pub limited: bool,
    pub stats: Option<ZipCentralDirectoryStats>,
}

impl ZipCentralDirectoryOutcome {
    /// Returns the strict limited fallback (`limited = true`, all 5 facts `null`, `payload = Unknown`).
    pub const fn limited() -> Self {
        Self {
            payload: PayloadState::Unknown,
            limited: true,
            stats: None,
        }
    }

    /// Builds a complete, verified outcome from parsed directory statistics.
    pub const fn from_stats(stats: ZipCentralDirectoryStats) -> Self {
        Self {
            payload: stats.payload_state(),
            limited: false,
            stats: Some(stats),
        }
    }

    /// Writes all 5 ZIP fact keys into `facts`, emitting `JcsValue::Null` when limited.
    pub fn write_facts(&self, facts: &mut BTreeMap<String, JcsValue>) {
        match self.stats {
            Some(stats) if !self.limited => {
                facts.insert(FACT_ENTRIES.to_string(), JcsValue::UInt(stats.entries));
                facts.insert(
                    FACT_STORED_ENTRIES.to_string(),
                    JcsValue::UInt(stats.stored_entries),
                );
                facts.insert(
                    FACT_STORED_BYTES.to_string(),
                    JcsValue::UInt(stats.stored_bytes),
                );
                facts.insert(
                    FACT_COMPRESSED_ENTRIES.to_string(),
                    JcsValue::UInt(stats.compressed_entries),
                );
                facts.insert(
                    FACT_COMPRESSED_BYTES.to_string(),
                    JcsValue::UInt(stats.compressed_bytes),
                );
            }
            _ => {
                facts.insert(FACT_ENTRIES.to_string(), JcsValue::Null);
                facts.insert(FACT_STORED_ENTRIES.to_string(), JcsValue::Null);
                facts.insert(FACT_STORED_BYTES.to_string(), JcsValue::Null);
                facts.insert(FACT_COMPRESSED_ENTRIES.to_string(), JcsValue::Null);
                facts.insert(FACT_COMPRESSED_BYTES.to_string(), JcsValue::Null);
            }
        }
    }

    /// Returns a fresh `BTreeMap` containing all 5 ZIP central directory facts.
    pub fn into_facts(&self) -> BTreeMap<String, JcsValue> {
        let mut facts = BTreeMap::new();
        self.write_facts(&mut facts);
        facts
    }

    /// Applies `payload`, `limited`, and all 5 ZIP facts onto a [`SeedArcResult`].
    pub fn apply_to_result(&self, result: &mut SeedArcResult) {
        result.payload = self.payload;
        if self.limited {
            result.limited = true;
        }
        self.write_facts(&mut result.facts);
    }
}

/// Runs the `zip_central_directory` check over `source` using [`DEFAULT_MAX_ZIP_ENTRIES`].
pub fn check_zip_central_directory<S: ExtraSource>(source: &mut S) -> ZipCentralDirectoryOutcome {
    check_zip_central_directory_with_max_entries(source, DEFAULT_MAX_ZIP_ENTRIES)
}

/// Runs the `zip_central_directory` check over `source` with an explicit `max_entries` cap.
pub fn check_zip_central_directory_with_max_entries<S: ExtraSource>(
    source: &mut S,
    max_entries: usize,
) -> ZipCentralDirectoryOutcome {
    let budget = source.budget();
    let window = source.window();
    let tail = window.tail;

    let Some(tail_len_u64) = u64::try_from(tail.len()).ok() else {
        return ZipCentralDirectoryOutcome::limited();
    };
    let Some(tail_start) = window.size.checked_sub(tail_len_u64) else {
        return ZipCentralDirectoryOutcome::limited();
    };

    let Some(eocd) = find_eocd_in_tail(tail) else {
        return ZipCentralDirectoryOutcome::limited();
    };

    let Some(eocd_file_offset) = tail_start.checked_add(eocd.pos as u64) else {
        return ZipCentralDirectoryOutcome::limited();
    };

    let Some(location) = resolve_cd_location(tail, tail_start, &eocd, eocd_file_offset) else {
        return ZipCentralDirectoryOutcome::limited();
    };

    let max_entries_u64 = u64::try_from(max_entries).unwrap_or(u64::MAX);
    if location.expected_entries > max_entries_u64 {
        return ZipCentralDirectoryOutcome::limited();
    }

    let budget_cd_u64 = u64::try_from(budget.zip_directory_bytes).unwrap_or(u64::MAX);
    if location.cd_size > budget_cd_u64 {
        return ZipCentralDirectoryOutcome::limited();
    }

    let Ok(cd_size) = usize::try_from(location.cd_size) else {
        return ZipCentralDirectoryOutcome::limited();
    };

    let Some(cd_end) = location.cd_offset.checked_add(location.cd_size) else {
        return ZipCentralDirectoryOutcome::limited();
    };
    if cd_end > window.size || cd_end > location.dir_end_limit {
        return ZipCentralDirectoryOutcome::limited();
    }

    if window.tail_contains(location.cd_offset, cd_size) {
        let Some(rel_start) = location
            .cd_offset
            .checked_sub(tail_start)
            .and_then(|v| usize::try_from(v).ok())
        else {
            return ZipCentralDirectoryOutcome::limited();
        };
        let Some(rel_end) = rel_start.checked_add(cd_size) else {
            return ZipCentralDirectoryOutcome::limited();
        };
        let Some(cd_bytes) = tail.get(rel_start..rel_end) else {
            return ZipCentralDirectoryOutcome::limited();
        };
        return parse_central_directory(cd_bytes, location.expected_entries, max_entries);
    }

    let Ok(cd_bytes) = source.read_zip_directory(location.cd_offset, cd_size) else {
        return ZipCentralDirectoryOutcome::limited();
    };
    if cd_bytes.len() != cd_size {
        return ZipCentralDirectoryOutcome::limited();
    }

    parse_central_directory(&cd_bytes, location.expected_entries, max_entries)
}

#[derive(Debug, Clone, Copy)]
struct EocdRecord {
    pos: usize,
    total_entries: u16,
    cd_size: u32,
    cd_offset: u32,
}

#[derive(Debug, Clone, Copy)]
struct CdLocation {
    expected_entries: u64,
    cd_size: u64,
    cd_offset: u64,
    dir_end_limit: u64,
}

fn find_eocd_in_tail(tail: &[u8]) -> Option<EocdRecord> {
    if tail.len() < EOCD_FIXED_LEN {
        return None;
    }

    for pos in (0..=tail.len() - EOCD_FIXED_LEN).rev() {
        if &tail[pos..pos + 4] != EOCD_SIG {
            continue;
        }
        let comment_len = u16::from_le_bytes([tail[pos + 20], tail[pos + 21]]) as usize;
        let matches_eof = pos
            .checked_add(EOCD_FIXED_LEN)
            .and_then(|v| v.checked_add(comment_len))
            == Some(tail.len());
        if !matches_eof {
            continue;
        }

        let total_entries = u16::from_le_bytes([tail[pos + 10], tail[pos + 11]]);
        let cd_size = u32::from_le_bytes([
            tail[pos + 12],
            tail[pos + 13],
            tail[pos + 14],
            tail[pos + 15],
        ]);
        let cd_offset = u32::from_le_bytes([
            tail[pos + 16],
            tail[pos + 17],
            tail[pos + 18],
            tail[pos + 19],
        ]);

        return Some(EocdRecord {
            pos,
            total_entries,
            cd_size,
            cd_offset,
        });
    }

    None
}

fn resolve_cd_location(
    tail: &[u8],
    tail_start: u64,
    eocd: &EocdRecord,
    eocd_file_offset: u64,
) -> Option<CdLocation> {
    let needs_zip64 =
        eocd.total_entries == u16::MAX || eocd.cd_size == u32::MAX || eocd.cd_offset == u32::MAX;
    if !needs_zip64 {
        return Some(CdLocation {
            expected_entries: u64::from(eocd.total_entries),
            cd_size: u64::from(eocd.cd_size),
            cd_offset: u64::from(eocd.cd_offset),
            dir_end_limit: eocd_file_offset,
        });
    }

    let loc_start = eocd.pos.checked_sub(ZIP64_LOCATOR_LEN)?;
    let loc = tail.get(loc_start..eocd.pos)?;
    if &loc[0..4] != ZIP64_LOCATOR_SIG {
        return None;
    }

    let z64_eocd_offset = read_u64_le_at(loc, 8)?;
    let loc_file_offset = tail_start.checked_add(u64::try_from(loc_start).ok()?)?;

    // ZIP64 EOCD must reside completely within `tail` at its declared offset.
    if z64_eocd_offset < tail_start {
        return None;
    }
    let z64_rel = usize::try_from(z64_eocd_offset.checked_sub(tail_start)?).ok()?;
    let z64_fixed_end = z64_rel.checked_add(ZIP64_EOCD_FIXED_LEN)?;
    if z64_fixed_end > loc_start {
        return None;
    }

    let z64 = tail.get(z64_rel..z64_fixed_end)?;
    if &z64[0..4] != ZIP64_EOCD_SIG {
        return None;
    }

    let z64_body_size = read_u64_le_at(z64, 4)?;
    if z64_body_size < ZIP64_EOCD_MIN_BODY_SIZE {
        return None;
    }
    let z64_record_end = z64_eocd_offset
        .checked_add(12)?
        .checked_add(z64_body_size)?;
    if z64_record_end > loc_file_offset {
        return None;
    }

    let z64_entries = read_u64_le_at(z64, 32)?;
    let z64_cd_size = read_u64_le_at(z64, 40)?;
    let z64_cd_offset = read_u64_le_at(z64, 48)?;

    if eocd.total_entries != u16::MAX && z64_entries != u64::from(eocd.total_entries) {
        return None;
    }
    if eocd.cd_size != u32::MAX && z64_cd_size != u64::from(eocd.cd_size) {
        return None;
    }
    if eocd.cd_offset != u32::MAX && z64_cd_offset != u64::from(eocd.cd_offset) {
        return None;
    }

    Some(CdLocation {
        expected_entries: z64_entries,
        cd_size: z64_cd_size,
        cd_offset: z64_cd_offset,
        dir_end_limit: z64_eocd_offset,
    })
}

fn parse_central_directory(
    cd: &[u8],
    expected_entries: u64,
    max_entries: usize,
) -> ZipCentralDirectoryOutcome {
    let mut pos = 0usize;
    let mut entries = 0u64;
    let mut stored_entries = 0u64;
    let mut stored_bytes = 0u64;
    let mut compressed_entries = 0u64;
    let mut compressed_bytes = 0u64;

    let max_entries_u64 = u64::try_from(max_entries).unwrap_or(u64::MAX);

    while pos < cd.len() {
        let Some(fixed_end) = pos.checked_add(CD_HEADER_FIXED_LEN) else {
            return ZipCentralDirectoryOutcome::limited();
        };
        let Some(header) = cd.get(pos..fixed_end) else {
            return ZipCentralDirectoryOutcome::limited();
        };
        if &header[0..4] != CD_HEADER_SIG {
            return ZipCentralDirectoryOutcome::limited();
        }

        let Some(next_entries) = entries.checked_add(1) else {
            return ZipCentralDirectoryOutcome::limited();
        };
        if next_entries > max_entries_u64 {
            return ZipCentralDirectoryOutcome::limited();
        }
        entries = next_entries;

        let method = u16::from_le_bytes([header[10], header[11]]);
        let comp_size_32 = u32::from_le_bytes([header[20], header[21], header[22], header[23]]);
        let uncomp_size_32 = u32::from_le_bytes([header[24], header[25], header[26], header[27]]);
        let fn_len = u16::from_le_bytes([header[28], header[29]]) as usize;
        let extra_len = u16::from_le_bytes([header[30], header[31]]) as usize;
        let comment_len = u16::from_le_bytes([header[32], header[33]]) as usize;

        let Some(extra_start) = fixed_end.checked_add(fn_len) else {
            return ZipCentralDirectoryOutcome::limited();
        };
        let Some(extra_end) = extra_start.checked_add(extra_len) else {
            return ZipCentralDirectoryOutcome::limited();
        };
        let Some(next_pos) = extra_end.checked_add(comment_len) else {
            return ZipCentralDirectoryOutcome::limited();
        };
        if next_pos > cd.len() {
            return ZipCentralDirectoryOutcome::limited();
        }

        let Some((uncomp_size, comp_size)) =
            resolve_entry_sizes(&cd[extra_start..extra_end], uncomp_size_32, comp_size_32)
        else {
            return ZipCentralDirectoryOutcome::limited();
        };

        if method == 0 {
            let Some(next_stored_entries) = stored_entries.checked_add(1) else {
                return ZipCentralDirectoryOutcome::limited();
            };
            let Some(next_stored_bytes) = stored_bytes.checked_add(uncomp_size) else {
                return ZipCentralDirectoryOutcome::limited();
            };
            stored_entries = next_stored_entries;
            stored_bytes = next_stored_bytes;
        } else {
            let Some(next_comp_entries) = compressed_entries.checked_add(1) else {
                return ZipCentralDirectoryOutcome::limited();
            };
            let Some(next_comp_bytes) = compressed_bytes.checked_add(comp_size) else {
                return ZipCentralDirectoryOutcome::limited();
            };
            compressed_entries = next_comp_entries;
            compressed_bytes = next_comp_bytes;
        }

        pos = next_pos;
    }

    if entries != expected_entries {
        return ZipCentralDirectoryOutcome::limited();
    }

    ZipCentralDirectoryOutcome::from_stats(ZipCentralDirectoryStats {
        entries,
        stored_entries,
        stored_bytes,
        compressed_entries,
        compressed_bytes,
    })
}

fn resolve_entry_sizes(extra: &[u8], uncomp_32: u32, comp_32: u32) -> Option<(u64, u64)> {
    let need_uncomp64 = uncomp_32 == u32::MAX;
    let need_comp64 = comp_32 == u32::MAX;

    let mut ep = 0usize;
    let mut z64_sizes: Option<(u64, u64)> = None;

    while ep < extra.len() {
        let header_end = ep.checked_add(4)?;
        let chunk_hdr = extra.get(ep..header_end)?;
        let tag = u16::from_le_bytes([chunk_hdr[0], chunk_hdr[1]]);
        let data_size = u16::from_le_bytes([chunk_hdr[2], chunk_hdr[3]]) as usize;
        let data_end = header_end.checked_add(data_size)?;
        let data = extra.get(header_end..data_end)?;

        if tag == ZIP64_EXTRA_TAG {
            if z64_sizes.is_some() {
                return None;
            }
            let mut cursor = 0usize;
            let uncomp = if need_uncomp64 {
                let val = read_u64_le_at(data, cursor)?;
                cursor = cursor.checked_add(8)?;
                val
            } else {
                u64::from(uncomp_32)
            };
            let comp = if need_comp64 {
                read_u64_le_at(data, cursor)?
            } else {
                u64::from(comp_32)
            };
            z64_sizes = Some((uncomp, comp));
        }

        ep = data_end;
    }

    if need_uncomp64 || need_comp64 {
        z64_sizes
    } else {
        Some((u64::from(uncomp_32), u64::from(comp_32)))
    }
}

fn read_u64_le_at(buf: &[u8], offset: usize) -> Option<u64> {
    let end = offset.checked_add(8)?;
    let slice = buf.get(offset..end)?;
    let arr: [u8; 8] = slice.try_into().ok()?;
    Some(u64::from_le_bytes(arr))
}
