pub mod doc;
pub mod office_extra;
pub mod ppt;
pub mod xls;

use std::collections::HashSet;
use std::io::{self, Cursor, Read, Seek, SeekFrom};

use crate::budget::{BudgetReader, DetectOptions};
use crate::model::{
    DetectError, DetectionReport, EvidenceItem, ExtensionStatus, Identification, Inspection,
    Verification, WarningItem,
};
pub use doc::verify_cfb_doc;
pub use office_extra::{
    verify_cfb_msg, verify_cfb_msi, verify_cfb_ooxml_encrypted, verify_cfb_pub, verify_cfb_vsd,
};
pub use ppt::verify_cfb_ppt;
pub use xls::verify_cfb_xls;

pub const CFB_MAGIC: &[u8] = &[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];
const CFB_HEADER_SIZE: usize = 512;
const CFB_STREAM_MAX_BUFFER_SIZE: usize = 4096;
const CFB_MAX_REG_SECTOR: u32 = 0xFFFFFFFA;
const CFB_MAX_CACHED_SECTORS: usize = 32;

/// Small bounded cache of FAT/directory sectors already read during CFB precheck so
/// `cfb::CompoundFile` replays them from memory without repeating OS seeks or reads.
struct CfbSectorCache {
    sector_size: usize,
    offsets: Vec<u64>,
    data: Vec<u8>,
}

impl CfbSectorCache {
    fn new() -> Self {
        Self {
            sector_size: 0,
            offsets: Vec::new(),
            data: Vec::new(),
        }
    }

    fn insert(&mut self, offset: u64, sector: &[u8]) {
        if self.offsets.len() >= CFB_MAX_CACHED_SECTORS {
            return;
        }
        if self.sector_size == 0 {
            self.sector_size = sector.len();
        } else if self.sector_size != sector.len() {
            return;
        }
        if self.offsets.contains(&offset) {
            return;
        }
        self.offsets.push(offset);
        self.data.extend_from_slice(sector);
    }

    #[inline]
    fn find_slice(&self, pos: u64) -> Option<&[u8]> {
        let sz = self.sector_size as u64;
        if sz == 0 {
            return None;
        }
        for (idx, &off) in self.offsets.iter().enumerate() {
            if pos >= off && pos < off + sz {
                let start = idx * self.sector_size + (pos - off) as usize;
                let end = (idx + 1) * self.sector_size;
                return Some(&self.data[start..end]);
            }
        }
        None
    }
}

enum CfbPrecheckOutcome {
    Proceed { reuse_header: bool },
    EntriesExceeded(usize),
    SourceBudgetExceeded,
}

/// Replays the already budgeted CFB header and prechecked FAT/directory sectors.
/// Defers physical seeks until a cache-miss read occurs so cached sectors require zero OS seeks.
struct CfbHeaderReader<'a, R> {
    source: &'a mut BudgetReader<R>,
    header: &'a [u8],
    sectors: Option<&'a CfbSectorCache>,
    position: u64,
    needs_seek: bool,
    lazy_seek: bool,
}

impl<R: Read + Seek> Read for CfbHeaderReader<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.position < self.header.len() as u64 {
            let mut cached = &self.header[self.position as usize..];
            let count = cached.read(buf)?;
            self.position += count as u64;
            self.needs_seek |= count != 0;
            return Ok(count);
        }
        if let Some(cached) = self.sectors.and_then(|s| s.find_slice(self.position)) {
            let mut slice = cached;
            let count = slice.read(buf)?;
            self.position += count as u64;
            self.needs_seek |= count != 0;
            return Ok(count);
        }
        if self.needs_seek && !buf.is_empty() {
            self.source.seek(SeekFrom::Start(self.position))?;
            self.needs_seek = false;
        }
        let count = self.source.read(buf)?;
        self.position = self.position.saturating_add(count as u64);
        Ok(count)
    }
}

impl<R: Seek> Seek for CfbHeaderReader<'_, R> {
    fn seek(&mut self, requested: SeekFrom) -> io::Result<u64> {
        if self.lazy_seek {
            match requested {
                SeekFrom::Start(pos) => {
                    self.position = pos;
                    self.needs_seek = true;
                    return Ok(pos);
                }
                SeekFrom::Current(offset) => {
                    let pos = self.position.checked_add_signed(offset).ok_or_else(|| {
                        io::Error::new(io::ErrorKind::InvalidInput, "invalid CFB seek offset")
                    })?;
                    self.position = pos;
                    self.needs_seek = true;
                    return Ok(pos);
                }
                SeekFrom::End(_) => {}
            }
        }
        let requested = match requested {
            SeekFrom::Current(offset) if self.needs_seek => {
                let position = self.position.checked_add_signed(offset).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidInput, "invalid CFB seek offset")
                })?;
                SeekFrom::Start(position)
            }
            other => other,
        };
        self.position = self.source.seek(requested)?;
        self.needs_seek = false;
        Ok(self.position)
    }
}

fn read_cfb_sector<R: Read + Seek>(
    reader: &mut BudgetReader<R>,
    cached_prefix: &[u8],
    sector_cache: &mut CfbSectorCache,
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
    if let Ok(off) = usize::try_from(offset) {
        if let Some(end) = off.checked_add(buf.len()) {
            if end <= cached_prefix.len() {
                buf.copy_from_slice(&cached_prefix[off..end]);
                return Ok(true);
            }
        }
    }
    if let Some(cached) = sector_cache.find_slice(offset) {
        if cached.len() == buf.len() {
            buf.copy_from_slice(cached);
            return Ok(true);
        }
    }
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
    sector_cache.insert(offset, buf);
    Ok(true)
}

fn resolve_cfb_fat_sector<R: Read + Seek>(
    reader: &mut BudgetReader<R>,
    cached_prefix: &[u8],
    sector_cache: &mut CfbSectorCache,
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
        if !read_cfb_sector(reader, cached_prefix, sector_cache, difat_sector, difat_buf)? {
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

/// Pre-validates MS-CFB directory entry count and sector chain capacity before `CompoundFile::open`
/// materializes the entire directory tree in memory.
fn precheck_cfb_directory_budget<R: Read + Seek>(
    reader: &mut BudgetReader<R>,
    cached_prefix: &[u8],
    sector_cache: &mut CfbSectorCache,
    max_entries: usize,
    header: &mut [u8; CFB_HEADER_SIZE],
) -> Result<CfbPrecheckOutcome, DetectError> {
    if cached_prefix.len() >= CFB_HEADER_SIZE {
        header.copy_from_slice(&cached_prefix[..CFB_HEADER_SIZE]);
    } else {
        if let Err(e) = reader.seek(SeekFrom::Start(0)) {
            if reader.is_budget_exceeded() {
                return Ok(CfbPrecheckOutcome::SourceBudgetExceeded);
            }
            return Err(DetectError::Io(e));
        }

        if let Err(e) = reader.read_exact(header) {
            if reader.is_budget_exceeded() {
                return Ok(CfbPrecheckOutcome::SourceBudgetExceeded);
            }
            if e.kind() == io::ErrorKind::UnexpectedEof {
                let _ = reader.seek(SeekFrom::Start(0));
                return Ok(CfbPrecheckOutcome::Proceed {
                    reuse_header: false,
                });
            }
            return Err(DetectError::Io(e));
        }
    }

    let sector_shift = u16::from_le_bytes([header[30], header[31]]);
    let (sector_size, entries_per_sector) = match sector_shift {
        9 => (512usize, 4usize),
        12 => (4096usize, 32usize),
        _ => {
            reader.seek(SeekFrom::Start(0)).map_err(DetectError::Io)?;
            return Ok(CfbPrecheckOutcome::Proceed {
                reuse_header: false,
            });
        }
    };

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
    let mut active_entries = 0usize;
    let mut small_visited = [0u32; 16];
    let mut small_visited_len = 0usize;
    let mut visited_overflow: Option<HashSet<u32>> = None;
    let mut dir_stack = [0u8; 4096];
    let mut fat_stack = [0u8; 4096];
    let mut difat_buf = Vec::new();
    let dir_buf = &mut dir_stack[..sector_size];
    let fat_buf = &mut fat_stack[..sector_size];
    let mut cached_fat_sector: Option<u32> = None;
    let fat_entries_per_sector = sector_size / 4;

    for sector_step in 0..=max_dir_sectors {
        if cur_dir_sector > CFB_MAX_REG_SECTOR {
            break;
        }
        if sector_step == max_dir_sectors {
            return Ok(CfbPrecheckOutcome::EntriesExceeded(
                active_entries.max(max_entries + 1),
            ));
        }
        let is_new = if let Some(ref mut set) = visited_overflow {
            set.insert(cur_dir_sector)
        } else if small_visited[..small_visited_len].contains(&cur_dir_sector) {
            false
        } else if small_visited_len < small_visited.len() {
            small_visited[small_visited_len] = cur_dir_sector;
            small_visited_len += 1;
            true
        } else {
            let mut set = HashSet::with_capacity(32);
            set.extend(small_visited.iter().copied());
            let inserted = set.insert(cur_dir_sector);
            visited_overflow = Some(set);
            inserted
        };
        if !is_new {
            break;
        }
        if !read_cfb_sector(reader, cached_prefix, sector_cache, cur_dir_sector, dir_buf)? {
            if reader.is_budget_exceeded() {
                return Ok(CfbPrecheckOutcome::SourceBudgetExceeded);
            }
            break;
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

        let fat_idx = (cur_dir_sector as usize) / fat_entries_per_sector;
        let slot_idx = (cur_dir_sector as usize) % fat_entries_per_sector;
        if fat_idx >= 109 && difat_buf.is_empty() {
            difat_buf.resize(sector_size, 0);
        }
        let Some(fat_sector_id) = resolve_cfb_fat_sector(
            reader,
            cached_prefix,
            sector_cache,
            header,
            sector_size,
            fat_idx,
            &mut difat_buf,
        )?
        else {
            if reader.is_budget_exceeded() {
                return Ok(CfbPrecheckOutcome::SourceBudgetExceeded);
            }
            break;
        };
        if fat_sector_id > CFB_MAX_REG_SECTOR {
            break;
        }
        if cached_fat_sector != Some(fat_sector_id) {
            if !read_cfb_sector(reader, cached_prefix, sector_cache, fat_sector_id, fat_buf)? {
                if reader.is_budget_exceeded() {
                    return Ok(CfbPrecheckOutcome::SourceBudgetExceeded);
                }
                break;
            }
            cached_fat_sector = Some(fat_sector_id);
        }
        let off = slot_idx * 4;
        cur_dir_sector = u32::from_le_bytes([
            fat_buf[off],
            fat_buf[off + 1],
            fat_buf[off + 2],
            fat_buf[off + 3],
        ]);
    }

    Ok(CfbPrecheckOutcome::Proceed { reuse_header: true })
}

/// Detects CFB compound file structure and specific formats (DOC, XLS, PPT, MSG, VSD, MSI, PUB).
pub fn detect_cfb<R: Read + Seek>(
    reader: &mut BudgetReader<R>,
    options: &DetectOptions,
) -> Result<DetectionReport, DetectError> {
    detect_cfb_inner(reader, &[], options)
}

/// Detects CFB compound file structure while reusing the already-read initial header window.
pub(crate) fn detect_cfb_with_header<R: Read + Seek>(
    reader: &mut BudgetReader<R>,
    initial_header: &[u8],
    reached_eof: bool,
    options: &DetectOptions,
) -> Result<DetectionReport, DetectError> {
    let default_budget = DetectOptions::default().max_source_bytes_read;
    if options.max_source_bytes_read >= default_budget {
        if reached_eof && !initial_header.is_empty() {
            let mut mem_reader = BudgetReader::new(Cursor::new(initial_header), usize::MAX)
                .with_max_seeks(options.max_entries.saturating_mul(8).max(4096));
            return detect_cfb_inner(&mut mem_reader, initial_header, options);
        }
        if initial_header.len() >= CFB_HEADER_SIZE {
            return detect_cfb_inner(reader, initial_header, options);
        }
    }
    detect_cfb_inner(reader, &[], options)
}

fn detect_cfb_inner<R: Read + Seek>(
    reader: &mut BudgetReader<R>,
    cached_prefix: &[u8],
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
        recommended_extension: None,
        accepted_extensions: Vec::new(),
        extension_status: ExtensionStatus::Undetermined,
        evidence: vec![EvidenceItem::new("cfb.header")],
        warnings: Vec::new(),
        stats: Default::default(),
        candidates: None,
    };

    let mut header = [0u8; CFB_HEADER_SIZE];
    let mut sector_cache = CfbSectorCache::new();
    let reuse_header = match precheck_cfb_directory_budget(
        reader,
        cached_prefix,
        &mut sector_cache,
        options.max_entries,
        &mut header,
    )? {
        CfbPrecheckOutcome::Proceed { reuse_header } => reuse_header,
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
            return Ok(report);
        }
        CfbPrecheckOutcome::SourceBudgetExceeded => {
            report.inspection = Inspection::Limited;
            report.warnings.push(WarningItem::new(
                "budget.source_read_exceeded",
                "Total source read budget exceeded during detection",
            ));
            return Ok(report);
        }
    };

    let budget_handle = reader.budget_exceeded_handle();
    // Keep the original sequence of source reads for smaller caller budgets.
    let reuse_header = reuse_header
        && options.max_source_bytes_read >= DetectOptions::default().max_source_bytes_read;
    let replay_slice: &[u8] = if reuse_header {
        if cached_prefix.len() >= CFB_HEADER_SIZE {
            cached_prefix
        } else {
            &header
        }
    } else {
        if let Err(e) = reader.seek(SeekFrom::Start(0)) {
            if reader.is_budget_exceeded() {
                report.inspection = Inspection::Limited;
                report.warnings.push(WarningItem::new(
                    "budget.source_read_exceeded",
                    "Total source read budget exceeded during detection",
                ));
                return Ok(report);
            }
            return Err(DetectError::Io(e));
        }
        &[]
    };
    let header_reader = CfbHeaderReader {
        source: reader,
        header: replay_slice,
        sectors: if reuse_header {
            Some(&sector_cache)
        } else {
            None
        },
        position: 0,
        needs_seek: reuse_header,
        lazy_seek: reuse_header,
    };
    let mut comp = match cfb::OpenOptions::new()
        .max_buffer_size(CFB_STREAM_MAX_BUFFER_SIZE)
        .open_with(header_reader)
    {
        Ok(c) => c,
        Err(e) => {
            if budget_handle.load(std::sync::atomic::Ordering::Relaxed) {
                report.inspection = Inspection::Limited;
                report.warnings.push(WarningItem::new(
                    "budget.source_read_exceeded",
                    "Total source read budget exceeded during detection",
                ));
                return Ok(report);
            }
            if e.kind() == io::ErrorKind::InvalidData || e.kind() == io::ErrorKind::UnexpectedEof {
                report.inspection = Inspection::Limited;
                report.warnings.push(WarningItem::new(
                    "cfb.corrupted_or_invalid_chain",
                    format!("Failed to open compound document: {}", e),
                ));
                return Ok(report);
            }
            return Err(DetectError::Io(e));
        }
    };

    report.evidence.push(EvidenceItem::new("cfb.directory"));

    // Check CFB entries budget and discover root streams in a single walk pass
    let mut entries_count = 0;
    let mut word_doc = None::<(std::borrow::Cow<'static, std::path::Path>, u64)>;
    let mut xls_doc = None::<(std::borrow::Cow<'static, std::path::Path>, u64)>;
    let mut ppt_doc = None::<(std::borrow::Cow<'static, std::path::Path>, u64)>;
    let mut table_0 = None::<std::borrow::Cow<'static, std::path::Path>>;
    let mut table_1 = None::<std::borrow::Cow<'static, std::path::Path>>;
    let mut current_user_path = None::<std::borrow::Cow<'static, std::path::Path>>;
    let mut msg_props = None::<(std::borrow::Cow<'static, std::path::Path>, u64)>;
    let mut has_msg_companion = false;
    let mut visio_doc = None::<(std::borrow::Cow<'static, std::path::Path>, u64)>;
    let mut enc_info = None::<(std::borrow::Cow<'static, std::path::Path>, u64)>;
    let mut enc_pkg_len = None::<u64>;
    let mut pub_contents = None::<(std::borrow::Cow<'static, std::path::Path>, u64)>;
    let mut has_quill_storage = false;
    let mut has_quill_contents = false;
    let root_clsid: [u8; 16] = *comp.root_entry().clsid().as_bytes();

    for entry in comp.walk() {
        entries_count += 1;
        if entries_count > options.max_entries {
            report.stats.entries_inspected = entries_count;
            report.inspection = Inspection::Limited;
            report.warnings.push(WarningItem::new(
                "budget.entries_exceeded",
                format!(
                    "CFB entry count ({}) exceeded budget limit ({})",
                    entries_count, options.max_entries
                ),
            ));
            return Ok(report);
        }

        if entry.path() == std::path::Path::new("/Quill/QuillSub/Contents") && entry.is_stream() {
            has_quill_contents = true;
        }

        if entry.path().parent() == Some(std::path::Path::new("/")) {
            let name = entry.name();
            if name.starts_with("__substg1.0_") || name.eq_ignore_ascii_case("__nameid_version1.0")
            {
                has_msg_companion = true;
            }
            if entry.is_storage() && name.eq_ignore_ascii_case("Quill") {
                has_quill_storage = true;
            }
            if entry.is_stream() {
                if name == "WordDocument" {
                    word_doc = Some((
                        std::borrow::Cow::Borrowed(std::path::Path::new("/WordDocument")),
                        entry.len(),
                    ));
                } else if name.eq_ignore_ascii_case("WordDocument") {
                    word_doc = Some((
                        std::borrow::Cow::Owned(entry.path().to_path_buf()),
                        entry.len(),
                    ));
                } else if name == "Workbook" {
                    xls_doc = Some((
                        std::borrow::Cow::Borrowed(std::path::Path::new("/Workbook")),
                        entry.len(),
                    ));
                } else if name == "Book" {
                    xls_doc = Some((
                        std::borrow::Cow::Borrowed(std::path::Path::new("/Book")),
                        entry.len(),
                    ));
                } else if name.eq_ignore_ascii_case("Workbook") || name.eq_ignore_ascii_case("Book")
                {
                    xls_doc = Some((
                        std::borrow::Cow::Owned(entry.path().to_path_buf()),
                        entry.len(),
                    ));
                } else if name == "PowerPoint Document" {
                    ppt_doc = Some((
                        std::borrow::Cow::Borrowed(std::path::Path::new("/PowerPoint Document")),
                        entry.len(),
                    ));
                } else if name.eq_ignore_ascii_case("PowerPoint Document") {
                    ppt_doc = Some((
                        std::borrow::Cow::Owned(entry.path().to_path_buf()),
                        entry.len(),
                    ));
                } else if name == "Current User" {
                    current_user_path = Some(std::borrow::Cow::Borrowed(std::path::Path::new(
                        "/Current User",
                    )));
                } else if name.eq_ignore_ascii_case("Current User") {
                    current_user_path = Some(std::borrow::Cow::Owned(entry.path().to_path_buf()));
                } else if name == "0Table" {
                    table_0 = Some(std::borrow::Cow::Borrowed(std::path::Path::new("/0Table")));
                } else if name.eq_ignore_ascii_case("0Table") {
                    table_0 = Some(std::borrow::Cow::Owned(entry.path().to_path_buf()));
                } else if name == "1Table" {
                    table_1 = Some(std::borrow::Cow::Borrowed(std::path::Path::new("/1Table")));
                } else if name.eq_ignore_ascii_case("1Table") {
                    table_1 = Some(std::borrow::Cow::Owned(entry.path().to_path_buf()));
                } else if name == "__properties_version1.0" {
                    msg_props = Some((
                        std::borrow::Cow::Borrowed(std::path::Path::new(
                            "/__properties_version1.0",
                        )),
                        entry.len(),
                    ));
                } else if name.eq_ignore_ascii_case("__properties_version1.0") {
                    msg_props = Some((
                        std::borrow::Cow::Owned(entry.path().to_path_buf()),
                        entry.len(),
                    ));
                } else if name == "VisioDocument" {
                    visio_doc = Some((
                        std::borrow::Cow::Borrowed(std::path::Path::new("/VisioDocument")),
                        entry.len(),
                    ));
                } else if name.eq_ignore_ascii_case("VisioDocument") {
                    visio_doc = Some((
                        std::borrow::Cow::Owned(entry.path().to_path_buf()),
                        entry.len(),
                    ));
                } else if name == "EncryptionInfo" {
                    enc_info = Some((
                        std::borrow::Cow::Borrowed(std::path::Path::new("/EncryptionInfo")),
                        entry.len(),
                    ));
                } else if name.eq_ignore_ascii_case("EncryptionInfo") {
                    enc_info = Some((
                        std::borrow::Cow::Owned(entry.path().to_path_buf()),
                        entry.len(),
                    ));
                } else if name.eq_ignore_ascii_case("EncryptedPackage") {
                    enc_pkg_len = Some(entry.len());
                } else if name == "Contents" {
                    pub_contents = Some((
                        std::borrow::Cow::Borrowed(std::path::Path::new("/Contents")),
                        entry.len(),
                    ));
                } else if name.eq_ignore_ascii_case("Contents") {
                    pub_contents = Some((
                        std::borrow::Cow::Owned(entry.path().to_path_buf()),
                        entry.len(),
                    ));
                }
            }
        }
    }
    report.stats.entries_inspected = entries_count;

    // 1. Try Word Document verification if WordDocument stream exists
    if let Some((path, len)) = word_doc {
        if verify_cfb_doc(
            &mut comp,
            &path,
            len,
            table_0.as_deref(),
            table_1.as_deref(),
            &budget_handle,
            &mut report,
        )? {
            return Ok(report);
        }
    }

    // 2. Try Excel Workbook verification if Workbook/Book stream exists
    if let Some((path, len)) = xls_doc {
        if verify_cfb_xls(&mut comp, &path, len, &budget_handle, &mut report)? {
            return Ok(report);
        }
    }

    // 3. Try PowerPoint verification if PowerPoint Document stream exists
    if let Some((path, len)) = ppt_doc {
        if verify_cfb_ppt(
            &mut comp,
            &path,
            len,
            current_user_path.as_deref(),
            &budget_handle,
            &mut report,
        )? {
            return Ok(report);
        }
    }

    // 4. Try Encrypted OOXML package verification (MS-OFFCRYPTO)
    if let (Some((info_path, info_len)), Some(pkg_len)) = (enc_info, enc_pkg_len) {
        if verify_cfb_ooxml_encrypted(
            &mut comp,
            &info_path,
            info_len,
            pkg_len,
            &budget_handle,
            &mut report,
        )? {
            return Ok(report);
        }
    }

    // 5. Try Outlook .msg verification (MS-OXMSG)
    if let Some((props_path, props_len)) = msg_props {
        if verify_cfb_msg(
            &mut comp,
            &props_path,
            props_len,
            has_msg_companion,
            &budget_handle,
            &mut report,
        )? {
            return Ok(report);
        }
    }

    // 6. Try legacy Visio .vsd verification
    if let Some((visio_path, visio_len)) = visio_doc {
        if verify_cfb_vsd(
            &mut comp,
            &visio_path,
            visio_len,
            &budget_handle,
            &mut report,
        )? {
            return Ok(report);
        }
    }

    // 7. Try Windows Installer (.msi/.msp/.mst/.msm) via Root Storage CLSID
    if verify_cfb_msi(&root_clsid, &mut report) {
        return Ok(report);
    }

    // 8. Try Microsoft Publisher (.pub) verification
    if verify_cfb_pub(
        &mut comp,
        &root_clsid,
        pub_contents.as_ref().map(|(p, l)| (p.as_ref(), *l)),
        has_quill_storage,
        has_quill_contents,
        &budget_handle,
        &mut report,
    )? {
        return Ok(report);
    }

    // If no specific office format confirmed, report remains ContainerOnly (CFB)
    Ok(report)
}

/// Backwards compatible alias for detect_cfb
pub use detect_cfb as detect_cfb_doc;
