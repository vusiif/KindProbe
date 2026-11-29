use std::collections::HashSet;
use std::io::{self, Read, Seek, SeekFrom};

use crate::budget::{BudgetReader, DetectOptions};
use crate::model::{
    DetectError, DetectionReport, EvidenceItem, Identification, Inspection, Verification,
    WarningItem,
};

pub const CFB_MAGIC: &[u8] = &[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];
const CFB_MAX_REG_SECTOR: u32 = 0xFFFFFFFA;
const CFB_ENDOFCHAIN: u32 = 0xFFFFFFFE;

enum CfbPrecheckOutcome {
    Valid(usize),
    CorruptedOrInvalidChain,
    EntriesExceeded(usize),
    SourceBudgetExceeded,
}

fn read_cfb_sector<R: Read + Seek>(
    reader: &mut BudgetReader<R>,
    sector_id: u32,
    buf: &mut [u8],
) -> Result<bool, DetectError> {
    let sector_size = buf.len() as u64;
    let Some(offset) = (sector_id as u64)
        .checked_add(1)
        .and_then(|idx| idx.checked_mul(sector_size))
    else {
        return Ok(false);
    };
    if let Err(e) = reader.seek(SeekFrom::Start(offset)) {
        if reader.is_budget_exceeded() {
            return Ok(false);
        }
        return Err(DetectError::Io(e));
    }
    if let Err(e) = reader.read_exact(buf) {
        if reader.is_budget_exceeded()
            || e.kind() == io::ErrorKind::UnexpectedEof
            || e.kind() == io::ErrorKind::InvalidData
        {
            return Ok(false);
        }
        return Err(DetectError::Io(e));
    }
    Ok(true)
}

fn resolve_cfb_fat_sector<R: Read + Seek>(
    reader: &mut BudgetReader<R>,
    header: &[u8; 512],
    sector_size: usize,
    fat_idx: usize,
    difat_buf: &mut [u8],
) -> Result<Option<u32>, DetectError> {
    if fat_idx < 109 {
        let off = 76 + fat_idx * 4;
        return Ok(Some(u32::from_le_bytes([
            header[off],
            header[off + 1],
            header[off + 2],
            header[off + 3],
        ])));
    }

    let entries_per_difat = (sector_size / 4).saturating_sub(1);
    if entries_per_difat == 0 {
        return Ok(None);
    }
    let mut rem = fat_idx - 109;
    let mut difat_sector = u32::from_le_bytes([header[68], header[69], header[70], header[71]]);
    let num_difat = u32::from_le_bytes([header[72], header[73], header[74], header[75]]) as usize;
    let max_hops = num_difat.clamp(1, 256);

    for _ in 0..max_hops {
        if difat_sector > CFB_MAX_REG_SECTOR {
            return Ok(None);
        }
        if !read_cfb_sector(reader, difat_sector, difat_buf)? {
            return Ok(None);
        }
        if rem < entries_per_difat {
            let off = rem * 4;
            return Ok(Some(u32::from_le_bytes([
                difat_buf[off],
                difat_buf[off + 1],
                difat_buf[off + 2],
                difat_buf[off + 3],
            ])));
        }
        rem -= entries_per_difat;
        let next_off = entries_per_difat * 4;
        difat_sector = u32::from_le_bytes([
            difat_buf[next_off],
            difat_buf[next_off + 1],
            difat_buf[next_off + 2],
            difat_buf[next_off + 3],
        ]);
    }

    Ok(None)
}

enum FatStep {
    Next(u32),
    Corrupted,
    BudgetExceeded,
}

#[allow(clippy::too_many_arguments)]
fn next_fat_sector<R: Read + Seek>(
    reader: &mut BudgetReader<R>,
    header: &[u8; 512],
    sector_size: usize,
    sector_id: u32,
    fat_buf: &mut [u8],
    difat_buf: &mut [u8],
    cached_fat_sector: &mut Option<u32>,
) -> Result<FatStep, DetectError> {
    let fat_entries_per_sector = sector_size / 4;
    let fat_idx = (sector_id as usize) / fat_entries_per_sector;
    let slot_idx = (sector_id as usize) % fat_entries_per_sector;
    let Some(fat_sector_id) =
        resolve_cfb_fat_sector(reader, header, sector_size, fat_idx, difat_buf)?
    else {
        return Ok(if reader.is_budget_exceeded() {
            FatStep::BudgetExceeded
        } else {
            FatStep::Corrupted
        });
    };
    if fat_sector_id > CFB_MAX_REG_SECTOR {
        return Ok(FatStep::Corrupted);
    }
    if *cached_fat_sector != Some(fat_sector_id) {
        if !read_cfb_sector(reader, fat_sector_id, fat_buf)? {
            return Ok(if reader.is_budget_exceeded() {
                FatStep::BudgetExceeded
            } else {
                FatStep::Corrupted
            });
        }
        *cached_fat_sector = Some(fat_sector_id);
    }
    let off = slot_idx * 4;
    Ok(FatStep::Next(u32::from_le_bytes([
        fat_buf[off],
        fat_buf[off + 1],
        fat_buf[off + 2],
        fat_buf[off + 3],
    ])))
}

#[allow(clippy::too_many_arguments)]
fn validate_stream_fat_chain<R: Read + Seek>(
    reader: &mut BudgetReader<R>,
    header: &[u8; 512],
    sector_size: usize,
    start_sector: u32,
    fat_buf: &mut [u8],
    difat_buf: &mut [u8],
    cached_fat_sector: &mut Option<u32>,
) -> Result<FatStep, DetectError> {
    const MAX_STREAM_CHAIN_CHECK_HOPS: usize = 4096;
    let mut visited = HashSet::new();
    let mut cur = start_sector;
    for _ in 0..MAX_STREAM_CHAIN_CHECK_HOPS {
        if cur == CFB_ENDOFCHAIN {
            return Ok(FatStep::Next(CFB_ENDOFCHAIN));
        }
        if cur > CFB_MAX_REG_SECTOR || !visited.insert(cur) {
            return Ok(FatStep::Corrupted);
        }
        match next_fat_sector(
            reader,
            header,
            sector_size,
            cur,
            fat_buf,
            difat_buf,
            cached_fat_sector,
        )? {
            FatStep::Next(next) => cur = next,
            other => return Ok(other),
        }
    }
    Ok(FatStep::Next(CFB_ENDOFCHAIN))
}

/// Validates MS-CFB header and directory sector chain within bounded entries and read budgets.
fn validate_cfb_container<R: Read + Seek>(
    reader: &mut BudgetReader<R>,
    max_entries: usize,
) -> Result<CfbPrecheckOutcome, DetectError> {
    if let Err(e) = reader.seek(SeekFrom::Start(0)) {
        if reader.is_budget_exceeded() {
            return Ok(CfbPrecheckOutcome::SourceBudgetExceeded);
        }
        return Err(DetectError::Io(e));
    }

    let mut header = [0u8; 512];
    if let Err(e) = reader.read_exact(&mut header) {
        if reader.is_budget_exceeded() {
            return Ok(CfbPrecheckOutcome::SourceBudgetExceeded);
        }
        if e.kind() == io::ErrorKind::UnexpectedEof {
            return Ok(CfbPrecheckOutcome::CorruptedOrInvalidChain);
        }
        return Err(DetectError::Io(e));
    }

    if !header.starts_with(CFB_MAGIC) {
        return Ok(CfbPrecheckOutcome::CorruptedOrInvalidChain);
    }

    let major_version = u16::from_le_bytes([header[26], header[27]]);
    let byte_order = u16::from_le_bytes([header[28], header[29]]);
    let sector_shift = u16::from_le_bytes([header[30], header[31]]);
    if byte_order != 0xFFFE || !matches!(major_version, 3 | 4) {
        return Ok(CfbPrecheckOutcome::CorruptedOrInvalidChain);
    }

    let (sector_size, entries_per_sector) = match sector_shift {
        9 => (512usize, 4usize),
        12 => (4096usize, 32usize),
        _ => return Ok(CfbPrecheckOutcome::CorruptedOrInvalidChain),
    };

    let mini_stream_cutoff =
        u32::from_le_bytes([header[56], header[57], header[58], header[59]]) as u64;

    let max_dir_sectors = max_entries
        .div_ceil(entries_per_sector)
        .saturating_mul(4)
        .max(4);
    let num_dir_sectors =
        u32::from_le_bytes([header[40], header[41], header[42], header[43]]) as usize;
    if sector_shift == 12 && num_dir_sectors > max_dir_sectors {
        return Ok(CfbPrecheckOutcome::EntriesExceeded(max_entries + 1));
    }

    let mut cur_dir_sector = u32::from_le_bytes([header[48], header[49], header[50], header[51]]);
    if cur_dir_sector > CFB_MAX_REG_SECTOR {
        return Ok(CfbPrecheckOutcome::CorruptedOrInvalidChain);
    }

    let mut active_entries = 0usize;
    let mut visited_dir_sectors = HashSet::new();
    let mut dir_buf = vec![0u8; sector_size];
    let mut fat_buf = vec![0u8; sector_size];
    let mut difat_buf = vec![0u8; sector_size];
    let mut cached_fat_sector: Option<u32> = None;

    for sector_step in 0..=max_dir_sectors {
        if cur_dir_sector == CFB_ENDOFCHAIN {
            break;
        }
        if cur_dir_sector > CFB_MAX_REG_SECTOR {
            return Ok(CfbPrecheckOutcome::CorruptedOrInvalidChain);
        }
        if sector_step == max_dir_sectors {
            return Ok(CfbPrecheckOutcome::EntriesExceeded(
                active_entries.max(max_entries + 1),
            ));
        }
        if !visited_dir_sectors.insert(cur_dir_sector) {
            return Ok(CfbPrecheckOutcome::CorruptedOrInvalidChain);
        }
        if !read_cfb_sector(reader, cur_dir_sector, &mut dir_buf)? {
            if reader.is_budget_exceeded() {
                return Ok(CfbPrecheckOutcome::SourceBudgetExceeded);
            }
            return Ok(CfbPrecheckOutcome::CorruptedOrInvalidChain);
        }

        for chunk in dir_buf.as_chunks::<128>().0 {
            // MS-CFB 2.6.1: Object Type at offset 66 (1=Storage, 2=Stream, 5=Root Storage)
            if matches!(chunk[66], 1 | 2 | 5) {
                active_entries += 1;
                if active_entries > max_entries {
                    return Ok(CfbPrecheckOutcome::EntriesExceeded(active_entries));
                }
            }
        }

        for chunk in dir_buf.as_chunks::<128>().0 {
            let obj_type = chunk[66];
            if matches!(obj_type, 2 | 5) {
                let start_sec =
                    u32::from_le_bytes([chunk[116], chunk[117], chunk[118], chunk[119]]);
                let stream_size = if major_version == 3 {
                    u32::from_le_bytes([chunk[120], chunk[121], chunk[122], chunk[123]]) as u64
                } else {
                    u64::from_le_bytes([
                        chunk[120], chunk[121], chunk[122], chunk[123], chunk[124], chunk[125],
                        chunk[126], chunk[127],
                    ])
                };
                if (obj_type == 5 && stream_size > 0 && start_sec <= CFB_MAX_REG_SECTOR)
                    || (obj_type == 2
                        && stream_size >= mini_stream_cutoff
                        && start_sec != CFB_ENDOFCHAIN)
                {
                    match validate_stream_fat_chain(
                        reader,
                        &header,
                        sector_size,
                        start_sec,
                        &mut fat_buf,
                        &mut difat_buf,
                        &mut cached_fat_sector,
                    )? {
                        FatStep::Next(_) => {}
                        FatStep::Corrupted => {
                            return Ok(CfbPrecheckOutcome::CorruptedOrInvalidChain);
                        }
                        FatStep::BudgetExceeded => {
                            return Ok(CfbPrecheckOutcome::SourceBudgetExceeded);
                        }
                    }
                }
            }
        }

        match next_fat_sector(
            reader,
            &header,
            sector_size,
            cur_dir_sector,
            &mut fat_buf,
            &mut difat_buf,
            &mut cached_fat_sector,
        )? {
            FatStep::Next(next) => cur_dir_sector = next,
            FatStep::Corrupted => return Ok(CfbPrecheckOutcome::CorruptedOrInvalidChain),
            FatStep::BudgetExceeded => return Ok(CfbPrecheckOutcome::SourceBudgetExceeded),
        }
    }

    if active_entries == 0 {
        return Ok(CfbPrecheckOutcome::CorruptedOrInvalidChain);
    }

    Ok(CfbPrecheckOutcome::Valid(active_entries))
}

/// Detects MS-CFB compound file containers without subtype-specific stream parsing.
pub fn detect_cfb<R: Read + Seek>(
    reader: &mut BudgetReader<R>,
    options: &DetectOptions,
) -> Result<DetectionReport, DetectError> {
    let mut report = DetectionReport {
        schema_version: 1,
        format_id: None,
        category: "container".to_string(),
        container_id: Some("cfb".to_string()),
        identification: Identification::ContainerOnly,
        verification: Verification::Structure,
        inspection: Inspection::Complete,
        evidence: vec![EvidenceItem::new("cfb.header")],
        warnings: Vec::new(),
        stats: Default::default(),
        candidates: None,
    };

    match validate_cfb_container(reader, options.max_entries)? {
        CfbPrecheckOutcome::Valid(entries_count) => {
            report.identification = Identification::Format;
            report.format_id = Some("cfb".to_string());
            report.stats.entries_inspected = entries_count;
            report.evidence.push(EvidenceItem::new("cfb.directory"));
        }
        CfbPrecheckOutcome::CorruptedOrInvalidChain => {
            report.inspection = Inspection::Limited;
            report.warnings.push(WarningItem::new(
                "cfb.corrupted_or_invalid_chain",
                "Failed to validate compound document header or directory chain",
            ));
        }
        CfbPrecheckOutcome::EntriesExceeded(entries_count) => {
            report.stats.entries_inspected = entries_count;
            report.inspection = Inspection::Limited;
            report.warnings.push(WarningItem::new(
                "budget.entries_exceeded",
                format!(
                    "CFB entry count ({}) exceeded budget limit ({})",
                    entries_count, options.max_entries
                ),
            ));
        }
        CfbPrecheckOutcome::SourceBudgetExceeded => {
            report.inspection = Inspection::Limited;
            report.warnings.push(WarningItem::new(
                "budget.source_read_exceeded",
                "Total source read budget exceeded during detection",
            ));
        }
    }

    Ok(report)
}

/// Backwards compatible alias for detect_cfb
pub use detect_cfb as detect_cfb_doc;
