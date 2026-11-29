//! Bounded structural fact checks for PE overlays (`pe_overlay`) and CFB CAB streams (`cfb_cab_streams`).

use std::collections::{BTreeMap, BTreeSet};

use crate::export::jcs::JcsValue;

use super::input::ExtraSource;
use super::model::{PayloadState, SeedArcResult};

/// Maximum number of bytes probed at `overlay_offset` to identify `overlay_format`.
pub const PE_OVERLAY_PROBE_BYTES: usize = 4_096;

/// MS-CFB compound file magic bytes.
pub const CFB_MAGIC: [u8; 8] = [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];

/// Streams smaller than 4096 bytes live in the CFB mini-stream and are ignored.
pub const CFB_MINI_STREAM_CUTOFF: u64 = 4_096;

/// Maximum number of largest root CFB stream candidates probed per detection.
pub const CFB_MAX_CANDIDATES: usize = 2;

/// Default cap on CFB directory entries inspected from `window.head`.
pub const CFB_DEFAULT_MAX_ENTRIES: usize = 10_000;

const CFB_MAX_REG_SECTOR: u32 = 0xFFFF_FFFA;
const CFB_ENDOFCHAIN: u32 = 0xFFFF_FFFE;
const CFB_NOSTREAM: u32 = 0xFFFF_FFFF;

/// Result of running the `pe_overlay` structural check on a bounded SeedArc source.
///
/// Invariant for truncated/corrupt PE headers or section bounds:
/// - If the DOS/PE/COFF header, optional header, or section table does not fit completely
///   within `window.head`, or any section offset calculation overflows `u32`, or
///   `max_section_end > window.size` (truncated PE), this returns `limited = true`,
///   `payload = PayloadState::Unknown`, and empty facts (`{}`).
/// - If `window.size == max_section_end`, there is no overlay: `limited = false`,
///   `payload = PayloadState::None`, and empty facts (`{}`).
/// - If `window.size > max_section_end`, an overlay exists: `payload = PayloadState::Mixed`
///   regardless of `overlay_format`, `overlay_offset` and `overlay_size` are populated,
///   and `overlay_format` is `Some(...)` or `None` (`null`). If probing `overlay_offset`
///   fails or returns fewer than `min(overlay_size, 4096)` bytes, `limited = true` and
///   `overlay_format = None`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeOverlayOutcome {
    pub payload: PayloadState,
    pub limited: bool,
    pub overlay_offset: Option<u64>,
    pub overlay_size: Option<u64>,
    pub overlay_format: Option<String>,
}

impl PeOverlayOutcome {
    const fn limited_unknown() -> Self {
        Self {
            payload: PayloadState::Unknown,
            limited: true,
            overlay_offset: None,
            overlay_size: None,
            overlay_format: None,
        }
    }

    const fn no_overlay() -> Self {
        Self {
            payload: PayloadState::None,
            limited: false,
            overlay_offset: None,
            overlay_size: None,
            overlay_format: None,
        }
    }

    /// Converts this outcome into the deterministic `facts` map for [`SeedArcResult`].
    pub fn to_facts(&self) -> BTreeMap<String, JcsValue> {
        let mut facts = BTreeMap::new();
        if let (Some(offset), Some(size)) = (self.overlay_offset, self.overlay_size) {
            facts.insert("overlay_offset".to_string(), JcsValue::UInt(offset));
            facts.insert("overlay_size".to_string(), JcsValue::UInt(size));
            facts.insert(
                "overlay_format".to_string(),
                match &self.overlay_format {
                    Some(fmt) => JcsValue::String(fmt.clone()),
                    None => JcsValue::Null,
                },
            );
        }
        facts
    }

    /// Applies `payload`, `limited`, and `facts` onto a [`SeedArcResult`].
    pub fn apply_to_result(&self, result: &mut SeedArcResult) {
        result.payload = self.payload;
        result.limited |= self.limited;
        result.facts = self.to_facts();
    }
}

/// Result of running the `cfb_cab_streams` structural check on a bounded SeedArc source.
///
/// `payload` is always [`PayloadState::Unknown`] for CFB containers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CfbCabStreamsOutcome {
    pub payload: PayloadState,
    pub limited: bool,
    pub cab_streams: usize,
    pub cab_bytes: u64,
    pub unprobed_candidates: usize,
}

impl CfbCabStreamsOutcome {
    const fn empty(limited: bool) -> Self {
        Self {
            payload: PayloadState::Unknown,
            limited,
            cab_streams: 0,
            cab_bytes: 0,
            unprobed_candidates: 0,
        }
    }

    /// Converts this outcome into the deterministic `facts` map for [`SeedArcResult`].
    pub fn to_facts(&self) -> BTreeMap<String, JcsValue> {
        let mut facts = BTreeMap::new();
        facts.insert(
            "cab_streams".to_string(),
            JcsValue::UInt(self.cab_streams as u64),
        );
        facts.insert("cab_bytes".to_string(), JcsValue::UInt(self.cab_bytes));
        facts.insert(
            "unprobed_candidates".to_string(),
            JcsValue::UInt(self.unprobed_candidates as u64),
        );
        facts
    }

    /// Applies `payload`, `limited`, and `facts` onto a [`SeedArcResult`].
    pub fn apply_to_result(&self, result: &mut SeedArcResult) {
        result.payload = PayloadState::Unknown;
        result.limited |= self.limited;
        result.facts = self.to_facts();
    }
}

/// Checks a PE file for trailing overlay data using `window.head` for section headers
/// and at most one bounded read (`head`/`tail` or `source.read_extra`) at `overlay_offset`.
///
/// `probe_overlay` must be non-recursive and is invoked with at most `PE_OVERLAY_PROBE_BYTES`
/// (4096) bytes starting at `overlay_offset`.
pub fn check_pe_overlay<S: ExtraSource>(
    source: &mut S,
    probe_overlay: fn(&[u8]) -> Option<String>,
) -> PeOverlayOutcome {
    let window = source.window();
    let head = window.head;

    if head.len() < 0x40 || !head.starts_with(b"MZ") {
        return PeOverlayOutcome::limited_unknown();
    }

    let Some(e_lfanew) = read_u32_le(head, 0x3C) else {
        return PeOverlayOutcome::limited_unknown();
    };
    if e_lfanew < 0x40 {
        return PeOverlayOutcome::limited_unknown();
    }
    let Ok(pe_offset) = usize::try_from(e_lfanew) else {
        return PeOverlayOutcome::limited_unknown();
    };
    let Some(coff_start) = pe_offset.checked_add(4) else {
        return PeOverlayOutcome::limited_unknown();
    };
    let Some(opt_start) = pe_offset.checked_add(24) else {
        return PeOverlayOutcome::limited_unknown();
    };
    if opt_start > head.len() || head.get(pe_offset..coff_start) != Some(b"PE\0\0") {
        return PeOverlayOutcome::limited_unknown();
    }

    let Some(num_sections) = read_u16_le(head, coff_start + 2) else {
        return PeOverlayOutcome::limited_unknown();
    };
    let Some(size_of_opt) = read_u16_le(head, coff_start + 16).map(usize::from) else {
        return PeOverlayOutcome::limited_unknown();
    };
    let Some(sections_start) = opt_start.checked_add(size_of_opt) else {
        return PeOverlayOutcome::limited_unknown();
    };
    let Some(table_bytes) = usize::from(num_sections).checked_mul(40) else {
        return PeOverlayOutcome::limited_unknown();
    };
    let Some(sections_end) = sections_start.checked_add(table_bytes) else {
        return PeOverlayOutcome::limited_unknown();
    };
    if sections_end > head.len() {
        return PeOverlayOutcome::limited_unknown();
    }

    let max_section_end: u64 = if num_sections == 0 {
        let Ok(end) = u64::try_from(sections_start) else {
            return PeOverlayOutcome::limited_unknown();
        };
        end
    } else {
        let Ok(mut max_end) = u64::try_from(sections_end) else {
            return PeOverlayOutcome::limited_unknown();
        };
        for idx in 0..usize::from(num_sections) {
            let sec_off = sections_start + idx * 40;
            let sec = &head[sec_off..sec_off + 40];
            let Some(raw_size) = read_u32_le(sec, 16) else {
                return PeOverlayOutcome::limited_unknown();
            };
            if raw_size == 0 {
                continue;
            }
            let Some(raw_ptr) = read_u32_le(sec, 20) else {
                return PeOverlayOutcome::limited_unknown();
            };
            let Some(sec_end) = raw_ptr.checked_add(raw_size) else {
                return PeOverlayOutcome::limited_unknown();
            };
            max_end = max_end.max(u64::from(sec_end));
        }
        max_end
    };

    if window.size < max_section_end {
        return PeOverlayOutcome::limited_unknown();
    }
    if window.size == max_section_end {
        return PeOverlayOutcome::no_overlay();
    }

    let overlay_offset = max_section_end;
    let overlay_size = window.size - max_section_end;
    let probe_len = usize::try_from(overlay_size.min(PE_OVERLAY_PROBE_BYTES as u64))
        .unwrap_or(PE_OVERLAY_PROBE_BYTES);

    let (overlay_format, limited) =
        if let Some(slice) = window.read_from_head_or_tail(overlay_offset, probe_len) {
            (probe_overlay(slice.as_ref()), false)
        } else {
            match source.read_extra(overlay_offset, probe_len) {
                Ok(bytes) if bytes.len() == probe_len => (probe_overlay(&bytes), false),
                Ok(_) | Err(_) => (None, true),
            }
        };

    PeOverlayOutcome {
        payload: PayloadState::Mixed,
        limited,
        overlay_offset: Some(overlay_offset),
        overlay_size: Some(overlay_size),
        overlay_format,
    }
}

#[derive(Debug, Clone, Copy)]
struct CfbCandidate {
    dir_id: u32,
    start_sector: u32,
    stream_size: u64,
}

/// Checks a CFB container for embedded `MSCF` CAB streams using [`CFB_DEFAULT_MAX_ENTRIES`].
pub fn check_cfb_cab_streams<S: ExtraSource>(source: &mut S) -> CfbCabStreamsOutcome {
    check_cfb_cab_streams_with_max_entries(source, CFB_DEFAULT_MAX_ENTRIES)
}

/// Checks a CFB container for embedded `MSCF` CAB streams with an explicit directory entry cap.
pub fn check_cfb_cab_streams_with_max_entries<S: ExtraSource>(
    source: &mut S,
    max_entries: usize,
) -> CfbCabStreamsOutcome {
    let (sector_size_u64, candidates, parse_limited) = {
        let window = source.window();
        let head = window.head;

        if head.len() < 512 || !head.starts_with(&CFB_MAGIC) {
            return CfbCabStreamsOutcome::empty(true);
        }

        let Some(major_version) = read_u16_le(head, 26) else {
            return CfbCabStreamsOutcome::empty(true);
        };
        let Some(byte_order) = read_u16_le(head, 28) else {
            return CfbCabStreamsOutcome::empty(true);
        };
        let Some(sector_shift) = read_u16_le(head, 30) else {
            return CfbCabStreamsOutcome::empty(true);
        };
        if byte_order != 0xFFFE || !matches!(major_version, 3 | 4) {
            return CfbCabStreamsOutcome::empty(true);
        }

        let (sector_size, entries_per_sector) = match sector_shift {
            9 => (512usize, 4usize),
            12 => (4096usize, 32usize),
            _ => return CfbCabStreamsOutcome::empty(true),
        };

        let Some(first_dir_sector) = read_u32_le(head, 48) else {
            return CfbCabStreamsOutcome::empty(true);
        };
        if first_dir_sector > CFB_MAX_REG_SECTOR {
            return CfbCabStreamsOutcome::empty(true);
        }

        let max_dir_sectors = max_entries
            .div_ceil(entries_per_sector)
            .saturating_mul(4)
            .max(4);
        let mut visited_dir_sectors = BTreeSet::new();
        let mut dir_entries: Vec<&[u8]> = Vec::new();
        let mut cur_dir_sector = first_dir_sector;
        let mut chain_limited = false;

        for step in 0..=max_dir_sectors {
            if cur_dir_sector == CFB_ENDOFCHAIN {
                break;
            }
            if step == max_dir_sectors
                || cur_dir_sector > CFB_MAX_REG_SECTOR
                || !visited_dir_sectors.insert(cur_dir_sector)
            {
                chain_limited = true;
                break;
            }

            let Some(dir_sec) = sector_slice_in_head(head, cur_dir_sector, sector_size) else {
                chain_limited = true;
                break;
            };

            for chunk in dir_sec.as_chunks::<128>().0 {
                if dir_entries.len() >= max_entries {
                    chain_limited = true;
                    break;
                }
                dir_entries.push(chunk);
            }
            if chain_limited {
                break;
            }

            let Some(next) = next_fat_sector_in_head(head, sector_size, cur_dir_sector) else {
                chain_limited = true;
                break;
            };
            cur_dir_sector = next;
        }

        if dir_entries.is_empty() || dir_entries[0][66] != 5 {
            return CfbCabStreamsOutcome::empty(true);
        }

        let Some(root_child) = read_u32_le(dir_entries[0], 76) else {
            return CfbCabStreamsOutcome::empty(true);
        };

        let mut bst_limited = false;
        let mut candidates = Vec::new();

        if root_child != CFB_NOSTREAM {
            let mut visited_sids = BTreeSet::new();
            visited_sids.insert(0);
            let mut stack = vec![root_child];
            let mut steps = 0usize;

            while let Some(sid) = stack.pop() {
                if sid == CFB_NOSTREAM {
                    continue;
                }
                steps = steps.saturating_add(1);
                if steps > max_entries {
                    bst_limited = true;
                    break;
                }
                let Ok(sid_idx) = usize::try_from(sid) else {
                    bst_limited = true;
                    break;
                };
                let Some(entry) = dir_entries.get(sid_idx) else {
                    bst_limited = true;
                    break;
                };
                if !visited_sids.insert(sid) {
                    bst_limited = true;
                    break;
                }

                let Some(left_sid) = read_u32_le(entry, 68) else {
                    bst_limited = true;
                    break;
                };
                let Some(right_sid) = read_u32_le(entry, 72) else {
                    bst_limited = true;
                    break;
                };
                if right_sid != CFB_NOSTREAM {
                    stack.push(right_sid);
                }
                if left_sid != CFB_NOSTREAM {
                    stack.push(left_sid);
                }

                // MS-CFB §2.6.1: Object Type 2 = Stream. Ignore mini-stream entries (< 4096 B).
                if entry[66] == 2 {
                    let Some(start_sector) = read_u32_le(entry, 116) else {
                        bst_limited = true;
                        break;
                    };
                    let stream_size = if major_version == 3 {
                        let Some(sz) = read_u32_le(entry, 120) else {
                            bst_limited = true;
                            break;
                        };
                        u64::from(sz)
                    } else {
                        let Some(sz) = read_u64_le(entry, 120) else {
                            bst_limited = true;
                            break;
                        };
                        sz
                    };

                    if stream_size >= CFB_MINI_STREAM_CUTOFF && start_sector <= CFB_MAX_REG_SECTOR {
                        candidates.push(CfbCandidate {
                            dir_id: sid,
                            start_sector,
                            stream_size,
                        });
                    }
                }
            }
        }

        candidates.sort_by(|a, b| {
            b.stream_size
                .cmp(&a.stream_size)
                .then_with(|| a.dir_id.cmp(&b.dir_id))
        });
        candidates.truncate(CFB_MAX_CANDIDATES);

        (sector_size as u64, candidates, chain_limited || bst_limited)
    };

    let mut cab_streams = 0usize;
    let mut cab_bytes = 0u64;
    let mut unprobed_candidates = 0usize;
    let mut overflow_limited = false;

    for cand in candidates {
        let Some(offset) = u64::from(cand.start_sector)
            .checked_add(1)
            .and_then(|idx| idx.checked_mul(sector_size_u64))
        else {
            unprobed_candidates += 1;
            continue;
        };

        let magic: Option<[u8; 4]> = {
            let window = source.window();
            window
                .read_from_head_or_tail(offset, 4)
                .and_then(|slice| slice.as_ref().try_into().ok())
        }
        .or_else(|| match source.read_extra(offset, 4) {
            Ok(bytes) if bytes.len() == 4 => bytes.as_slice().try_into().ok(),
            Ok(_) | Err(_) => None,
        });

        match magic {
            Some(bytes) => {
                if &bytes == b"MSCF" {
                    cab_streams += 1;
                    match cab_bytes.checked_add(cand.stream_size) {
                        Some(sum) => cab_bytes = sum,
                        None => {
                            overflow_limited = true;
                            cab_bytes = u64::MAX;
                        }
                    }
                }
            }
            None => {
                unprobed_candidates += 1;
            }
        }
    }

    let limited = parse_limited || overflow_limited || unprobed_candidates > 0;
    CfbCabStreamsOutcome {
        payload: PayloadState::Unknown,
        limited,
        cab_streams,
        cab_bytes,
        unprobed_candidates,
    }
}

fn read_u16_le(buf: &[u8], offset: usize) -> Option<u16> {
    let end = offset.checked_add(2)?;
    let slice = buf.get(offset..end)?;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32_le(buf: &[u8], offset: usize) -> Option<u32> {
    let end = offset.checked_add(4)?;
    let slice = buf.get(offset..end)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_u64_le(buf: &[u8], offset: usize) -> Option<u64> {
    let end = offset.checked_add(8)?;
    let slice = buf.get(offset..end)?;
    Some(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

fn sector_slice_in_head(head: &[u8], sector_id: u32, sector_size: usize) -> Option<&[u8]> {
    if sector_id > CFB_MAX_REG_SECTOR {
        return None;
    }
    let start = usize::try_from(sector_id)
        .ok()?
        .checked_add(1)?
        .checked_mul(sector_size)?;
    let end = start.checked_add(sector_size)?;
    head.get(start..end)
}

fn resolve_fat_sector_in_head(head: &[u8], sector_size: usize, fat_idx: usize) -> Option<u32> {
    if fat_idx < 109 {
        let off = 76 + fat_idx * 4;
        return read_u32_le(head, off);
    }

    let entries_per_difat = (sector_size / 4).checked_sub(1)?;
    if entries_per_difat == 0 {
        return None;
    }

    let mut rem = fat_idx - 109;
    let mut difat_sector = read_u32_le(head, 68)?;
    let num_difat = read_u32_le(head, 72)? as usize;
    let max_hops = num_difat.clamp(1, 256);
    let mut visited = BTreeSet::new();

    for _ in 0..max_hops {
        if difat_sector > CFB_MAX_REG_SECTOR || !visited.insert(difat_sector) {
            return None;
        }
        let difat_slice = sector_slice_in_head(head, difat_sector, sector_size)?;
        if rem < entries_per_difat {
            return read_u32_le(difat_slice, rem * 4);
        }
        rem -= entries_per_difat;
        difat_sector = read_u32_le(difat_slice, entries_per_difat * 4)?;
    }

    None
}

fn next_fat_sector_in_head(head: &[u8], sector_size: usize, sector_id: u32) -> Option<u32> {
    let fat_entries_per_sector = sector_size / 4;
    let fat_idx = usize::try_from(sector_id).ok()? / fat_entries_per_sector;
    let slot_idx = usize::try_from(sector_id).ok()? % fat_entries_per_sector;
    let fat_sector_id = resolve_fat_sector_in_head(head, sector_size, fat_idx)?;
    let fat_slice = sector_slice_in_head(head, fat_sector_id, sector_size)?;
    read_u32_le(fat_slice, slot_idx * 4)
}
