use super::opc::{normalize_opc_path, normalize_opc_path_cow};
use crate::budget::{BudgetReader, DetectOptions};
use crate::model::{DetectError, DetectionReport, Identification, Inspection, WarningItem};
use std::borrow::Cow;
use std::collections::{
    hash_map::{Entry, RandomState},
    HashMap,
};
use std::hash::{BuildHasher, Hasher};
use std::io::{Read, Seek, SeekFrom};

#[derive(Debug, Clone)]
pub struct ZipEntryMeta {
    pub name: String,
    pub compression_method: u16,
    pub flags: u16,
    pub compressed_size: u32,
    pub local_header_offset: u32,
}

const MAX_CACHED_XML_ENTRIES: usize = 128;

pub struct ZipCdPreCheckResult {
    pub cd_total_entries: usize,
    pub cd_size: usize,
    pub cd_offset: u64,
    pub is_zip64: bool,
    pub has_content_types: bool,
    pub has_rels: bool,
    pub has_ooxml_subdirs: bool,
    pub has_apk_manifest: bool,
    pub has_apk_dex: bool,
    pub apk_manifest_entry: Option<ZipEntryMeta>,
    pub has_aab_bundle: bool,
    pub has_npz_array: bool,
    pub has_ipa_payload: bool,
    pub has_jar_manifest: bool,
    pub has_kmz_kml: bool,
    pub has_mimetype: bool,
    pub mimetype_entry: Option<ZipEntryMeta>,
    pub epub_mimetype_flags: Option<u16>,
    pub has_epub_container: bool,
    pub has_whl_dist_info: bool,
    pub has_vsix_manifest: bool,
    pub has_nupkg_nuspec: bool,
    pub has_xpi_manifest: bool,
    pub has_msix_manifest: bool,
    pub has_iwork_keynote: bool,
    pub has_iwork_numbers: bool,
    pub has_iwork_pages: bool,
    pub content_types_entry: Option<ZipEntryMeta>,
    pub rels_entry: Option<ZipEntryMeta>,
    pub xml_entries: Vec<ZipEntryMeta>,
    pub xml_entries_capped: bool,
}

const NAME_LIST_LIMIT: usize = 32;

#[derive(Clone, Copy)]
struct FastBuildHasher {
    seed: u64,
}

impl FastBuildHasher {
    fn new() -> Self {
        Self {
            seed: RandomState::new().hash_one(0x9E37_79B9_7F4A_7C15u64),
        }
    }
}

struct FastHasher {
    state: u64,
}

impl Hasher for FastHasher {
    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        let mut h = self.state;
        let (chunks, rem) = bytes.as_chunks::<8>();
        for chunk in chunks {
            let v = u64::from_ne_bytes(*chunk);
            h = (h ^ v).wrapping_mul(0x9E37_79B9_7F4A_7C15).rotate_left(27);
        }
        for &b in rem {
            h = (h ^ u64::from(b)).wrapping_mul(0x9E37_79B9_7F4A_7C15);
        }
        h ^= bytes.len() as u64;
        self.state = h;
    }

    #[inline]
    fn finish(&self) -> u64 {
        let mut h = self.state;
        h ^= h >> 33;
        h = h.wrapping_mul(0xFF51_AFD7_ED55_8CCD);
        h ^= h >> 33;
        h
    }
}

impl BuildHasher for FastBuildHasher {
    type Hasher = FastHasher;

    #[inline]
    fn build_hasher(&self) -> Self::Hasher {
        FastHasher { state: self.seed }
    }
}

enum ZipNameMap<K, V> {
    Small(Vec<(K, V)>),
    Large(HashMap<K, V, FastBuildHasher>),
}

impl<K: Eq + std::hash::Hash, V: Copy> ZipNameMap<K, V> {
    fn with_expected_len(expected: usize) -> Self {
        if expected <= NAME_LIST_LIMIT {
            Self::Small(Vec::with_capacity(expected))
        } else {
            Self::Large(HashMap::with_capacity_and_hasher(
                expected,
                FastBuildHasher::new(),
            ))
        }
    }

    fn insert_or_update(&mut self, name: K, value: V, update: impl FnOnce(&K, V) -> V) -> bool {
        match self {
            Self::Small(names) => {
                if let Some((key, seen)) = names.iter_mut().find(|(key, _)| *key == name) {
                    *seen = update(key, *seen);
                    return false;
                }
                if names.len() == NAME_LIST_LIMIT {
                    let mut map = HashMap::with_capacity_and_hasher(
                        NAME_LIST_LIMIT * 2,
                        FastBuildHasher::new(),
                    );
                    map.extend(names.drain(..));
                    map.insert(name, value);
                    *self = Self::Large(map);
                } else {
                    names.push((name, value));
                }
                true
            }
            Self::Large(names) => match names.entry(name) {
                Entry::Occupied(mut entry) => {
                    let updated = update(entry.key(), *entry.get());
                    entry.insert(updated);
                    false
                }
                Entry::Vacant(entry) => {
                    entry.insert(value);
                    true
                }
            },
        }
    }
}

struct ZipNameIndex<'a> {
    expected: usize,
    changed_raw: Option<ZipNameMap<&'a [u8], ()>>,
    // Each normalized path records whether an identical raw name also occurred.
    normalized: ZipNameMap<Cow<'a, str>, bool>,
}

impl<'a> ZipNameIndex<'a> {
    fn with_expected_len(expected: usize) -> Self {
        Self {
            expected,
            changed_raw: None,
            normalized: ZipNameMap::with_expected_len(expected),
        }
    }

    fn record_entry(
        &mut self,
        raw: &'a [u8],
        normalized: Cow<'a, str>,
        report_conflict: bool,
    ) -> (bool, Option<String>) {
        // A borrowed normalized name is a subslice of raw. Equal lengths imply
        // identical bytes, so one lookup in the normalized map can check both uses.
        let unchanged = matches!(normalized, Cow::Borrowed(name) if !name.is_empty() && name.len() == raw.len());
        let mut raw_duplicate = false;
        if !unchanged {
            // Equal raw names always normalize the same way. Only names that
            // cannot share their normalized key need the separate raw index.
            let changed = self
                .changed_raw
                .get_or_insert_with(|| ZipNameMap::with_expected_len(self.expected));
            raw_duplicate = !changed.insert_or_update(raw, (), |_, ()| {});
        }

        let mut conflict = None;
        if !normalized.is_empty() {
            self.normalized
                .insert_or_update(normalized, unchanged, |key, saw_unchanged| {
                    raw_duplicate |= saw_unchanged && unchanged;
                    if report_conflict && !raw_duplicate {
                        conflict = Some(key.to_string());
                    }
                    saw_unchanged || unchanged
                });
        }

        (raw_duplicate, conflict)
    }
}

struct EocdInfo {
    total_entries: u64,
    cd_size: u64,
    cd_offset: u64,
    eocd_offset: u64,
    contiguous_single_disk: bool,
}

fn find_eocd_in_slice(slice: &[u8], file_len: u64) -> Option<EocdInfo> {
    for i in (0..=slice.len().saturating_sub(22)).rev() {
        if &slice[i..i + 4] == b"PK\x05\x06" {
            let comment_len = u16::from_le_bytes([slice[i + 20], slice[i + 21]]) as usize;
            if i + 22 + comment_len != slice.len() {
                continue;
            }
            let total_ent = u16::from_le_bytes([slice[i + 10], slice[i + 11]]) as u64;
            let size =
                u32::from_le_bytes([slice[i + 12], slice[i + 13], slice[i + 14], slice[i + 15]])
                    as u64;
            let offset =
                u32::from_le_bytes([slice[i + 16], slice[i + 17], slice[i + 18], slice[i + 19]])
                    as u64;
            let eocd_offset = file_len - (slice.len() - i) as u64;
            let contiguous_single_disk = slice[i + 4..i + 8] == [0; 4]
                && slice[i + 8..i + 10] == slice[i + 10..i + 12]
                && offset.checked_add(size) == Some(eocd_offset);
            return Some(EocdInfo {
                total_entries: total_ent,
                cd_size: size,
                cd_offset: offset,
                eocd_offset,
                contiguous_single_disk,
            });
        }
    }
    None
}

fn read_at_cached_tail_or_reader<R: Read + Seek>(
    reader: &mut BudgetReader<R>,
    cached_tail: &[u8],
    file_len: u64,
    offset: u64,
    out: &mut [u8],
) -> Result<bool, DetectError> {
    let tail_start = file_len.saturating_sub(cached_tail.len() as u64);
    if offset >= tail_start {
        if let Some(rel_start) = offset.checked_sub(tail_start) {
            if let Ok(start) = usize::try_from(rel_start) {
                if let Some(end) = start.checked_add(out.len()) {
                    if end <= cached_tail.len() {
                        out.copy_from_slice(&cached_tail[start..end]);
                        return Ok(true);
                    }
                }
            }
        }
    }
    if let Err(e) = reader.seek(SeekFrom::Start(offset)) {
        if reader.is_budget_exceeded() {
            return Ok(false);
        }
        return Err(DetectError::Io(e));
    }
    if let Err(e) = reader.read_exact(out) {
        if reader.is_budget_exceeded() || e.kind() == std::io::ErrorKind::UnexpectedEof {
            return Ok(false);
        }
        return Err(DetectError::Io(e));
    }
    Ok(true)
}

/// Pre-checks ZIP End of Central Directory and Central Directory Headers
/// to enforce max_zip_directory_window, max_entries, and detect duplicate/conflicting members.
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

    let tail_search_len = file_len.min(65536 + 22) as usize;
    let mut eocd = None;
    let mut cached_tail: &[u8] = &[];
    let mut fast_buf = [0u8; 1024];
    let mut full_tail = Vec::new();

    if file_len >= 22 {
        // Fast probe: check the last 1024 bytes using a stack buffer
        let fast_probe_len = file_len.min(fast_buf.len() as u64) as usize;
        let fast_seek_pos = file_len - fast_probe_len as u64;
        if reader.seek(SeekFrom::Start(fast_seek_pos)).is_ok()
            && reader.read_exact(&mut fast_buf[..fast_probe_len]).is_ok()
        {
            cached_tail = &fast_buf[..fast_probe_len];
            eocd = find_eocd_in_slice(cached_tail, file_len);
        }

        // If not found in the last 1024 bytes and file is larger, fall back to full tail search
        if eocd.is_none() && file_len > 1024 && !reader.is_budget_exceeded() {
            let seek_pos = file_len - tail_search_len as u64;
            if reader.seek(SeekFrom::Start(seek_pos)).is_ok() {
                full_tail.resize(tail_search_len, 0);
                if reader.read_exact(&mut full_tail).is_ok() {
                    cached_tail = &full_tail;
                    eocd = find_eocd_in_slice(cached_tail, file_len);
                }
            }
        }
    }

    let Some(eocd_info) = eocd else {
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
            "Failed to find ZIP End of Central Directory record",
        ));
        return Ok(None);
    };

    let mut cd_total_entries = eocd_info.total_entries;
    let mut cd_size_u64 = eocd_info.cd_size;
    let mut cd_offset = eocd_info.cd_offset;
    let mut contiguous_single_disk = eocd_info.contiguous_single_disk;
    let mut any_zip64 = cd_total_entries == 0xFFFF
        || cd_size_u64 == u64::from(u32::MAX)
        || cd_offset == u64::from(u32::MAX);

    // Resolve real 64-bit directory metadata when standard EOCD uses ZIP64 sentinel values.
    if any_zip64 {
        if let Some(locator_offset) = eocd_info.eocd_offset.checked_sub(20) {
            let mut locator = [0u8; 20];
            let locator_ok = read_at_cached_tail_or_reader(
                reader,
                cached_tail,
                file_len,
                locator_offset,
                &mut locator,
            )?;
            if !locator_ok && reader.is_budget_exceeded() {
                report.inspection = Inspection::Limited;
                report.warnings.push(WarningItem::new(
                    "budget.source_read_exceeded",
                    "Total source read budget exceeded during detection",
                ));
                return Ok(None);
            }
            if locator_ok && &locator[0..4] == b"PK\x06\x07" {
                let zip64_eocd_offset = u64::from_le_bytes([
                    locator[8],
                    locator[9],
                    locator[10],
                    locator[11],
                    locator[12],
                    locator[13],
                    locator[14],
                    locator[15],
                ]);
                let total_disks =
                    u32::from_le_bytes([locator[16], locator[17], locator[18], locator[19]]);
                if total_disks > 1
                    || zip64_eocd_offset
                        .checked_add(56)
                        .is_none_or(|end| end > locator_offset)
                {
                    report.inspection = Inspection::Limited;
                    report.warnings.push(WarningItem::new(
                        "zip.truncated_or_corrupted",
                        "ZIP64 End of Central Directory locator is invalid or multi-disk",
                    ));
                    return Ok(None);
                }
                let mut z64 = [0u8; 56];
                let z64_ok = read_at_cached_tail_or_reader(
                    reader,
                    cached_tail,
                    file_len,
                    zip64_eocd_offset,
                    &mut z64,
                )?;
                if !z64_ok && reader.is_budget_exceeded() {
                    report.inspection = Inspection::Limited;
                    report.warnings.push(WarningItem::new(
                        "budget.source_read_exceeded",
                        "Total source read budget exceeded during detection",
                    ));
                    return Ok(None);
                }
                if !z64_ok || &z64[0..4] != b"PK\x06\x06" {
                    report.inspection = Inspection::Limited;
                    report.warnings.push(WarningItem::new(
                        "zip.truncated_or_corrupted",
                        "Failed to read valid ZIP64 End of Central Directory record",
                    ));
                    return Ok(None);
                }
                let record_size = u64::from_le_bytes([
                    z64[4], z64[5], z64[6], z64[7], z64[8], z64[9], z64[10], z64[11],
                ]);
                if record_size < 44
                    || zip64_eocd_offset
                        .checked_add(12)
                        .and_then(|v| v.checked_add(record_size))
                        .is_none_or(|end| end > locator_offset)
                {
                    report.inspection = Inspection::Limited;
                    report.warnings.push(WarningItem::new(
                        "zip.truncated_or_corrupted",
                        "ZIP64 End of Central Directory record size is invalid",
                    ));
                    return Ok(None);
                }
                cd_total_entries = u64::from_le_bytes([
                    z64[32], z64[33], z64[34], z64[35], z64[36], z64[37], z64[38], z64[39],
                ]);
                cd_size_u64 = u64::from_le_bytes([
                    z64[40], z64[41], z64[42], z64[43], z64[44], z64[45], z64[46], z64[47],
                ]);
                cd_offset = u64::from_le_bytes([
                    z64[48], z64[49], z64[50], z64[51], z64[52], z64[53], z64[54], z64[55],
                ]);
                contiguous_single_disk = false;
            }
        }
    }

    if cd_size_u64 > options.max_zip_directory_window as u64 {
        report.inspection = Inspection::Limited;
        report.warnings.push(WarningItem::new(
            "budget.zip_directory_window_exceeded",
            format!(
                "ZIP central directory size ({}) exceeded budget limit ({})",
                cd_size_u64, options.max_zip_directory_window
            ),
        ));
        return Ok(None);
    }

    if cd_total_entries > options.max_entries as u64 {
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

    let cd_size = cd_size_u64 as usize;
    let Some(cd_end) = cd_offset.checked_add(cd_size_u64) else {
        report.inspection = Inspection::Limited;
        report.warnings.push(WarningItem::new(
            "zip.truncated_or_corrupted",
            "Central directory offset and size overflow file bounds",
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

    let mut has_content_types = false;
    let mut has_rels = false;
    let mut has_ooxml_subdirs = false;
    let mut has_apk_manifest = false;
    let mut has_apk_dex = false;
    let mut apk_manifest_entry: Option<ZipEntryMeta> = None;
    let mut has_aab_bundle = false;
    let mut has_npz_array = false;
    let mut has_ipa_payload = false;
    let mut has_jar_manifest = false;
    let mut has_kmz_kml = false;
    let mut has_mimetype = false;
    let mut mimetype_entry: Option<ZipEntryMeta> = None;
    let mut has_epub_container = false;
    let mut has_whl_dist_info = false;
    let mut has_vsix_manifest = false;
    let mut has_nupkg_nuspec = false;
    let mut has_xpi_manifest = false;
    let mut has_msix_manifest = false;
    let mut has_keynote_apxl = false;
    let mut has_iwork_doc_iwa = false;
    let mut has_iwork_slide_iwa = false;
    let mut has_iwork_calc_iwa = false;
    let mut has_iwork_metadata = false;
    let mut content_types_entry: Option<ZipEntryMeta> = None;
    let mut rels_entry: Option<ZipEntryMeta> = None;
    let mut xml_entries: Vec<ZipEntryMeta> = Vec::new();
    let mut xml_entries_capped = false;

    // Reuse a complete cached directory without allocating or reading again. For partial
    // overlap, prefer a single contiguous read unless the duplicate bytes would exceed
    // the source budget. The cached tail extends to EOF, so any overlap is a CD suffix.
    let tail_start = file_len - cached_tail.len() as u64;
    let remaining_source_bytes = options
        .max_source_bytes_read
        .saturating_sub(reader.total_read_bytes());
    let cached_suffix =
        if cd_end > tail_start && (cd_offset >= tail_start || cd_size > remaining_source_bytes) {
            let start = (cd_offset.max(tail_start) - tail_start) as usize;
            let end = (cd_end - tail_start) as usize;
            &cached_tail[start..end]
        } else {
            &[]
        };
    let prefix_len = cd_size - cached_suffix.len();
    let mut cd_buffer;
    let cd_bytes = if prefix_len == 0 {
        cached_suffix
    } else {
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

        cd_buffer = vec![0u8; cd_size];
        if let Err(e) = reader.read_exact(&mut cd_buffer[..prefix_len]) {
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
        cd_buffer[prefix_len..].copy_from_slice(cached_suffix);
        &cd_buffer
    };

    let mut pos = 0;
    let mut actual_entries = 0usize;
    let mut seen_names = ZipNameIndex::with_expected_len(cd_total_entries as usize);
    let mut duplicate_entry: Option<String> = None;
    let mut conflicting_norm: Option<String> = None;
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
        let flags = u16::from_le_bytes([cd_bytes[pos + 8], cd_bytes[pos + 9]]);
        let compression_method = u16::from_le_bytes([cd_bytes[pos + 10], cd_bytes[pos + 11]]);
        let compressed_size = u32::from_le_bytes([
            cd_bytes[pos + 20],
            cd_bytes[pos + 21],
            cd_bytes[pos + 22],
            cd_bytes[pos + 23],
        ]);
        let uncompressed_size = u32::from_le_bytes([
            cd_bytes[pos + 24],
            cd_bytes[pos + 25],
            cd_bytes[pos + 26],
            cd_bytes[pos + 27],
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
        if local_header_offset == u32::MAX
            || compressed_size == u32::MAX
            || uncompressed_size == u32::MAX
        {
            any_zip64 = true;
        }
        if local_header_offset != u32::MAX {
            let lfh_off = local_header_offset as u64;
            if lfh_off >= cd_offset
                || (compressed_size != u32::MAX
                    && lfh_off
                        .saturating_add(30)
                        .saturating_add(fn_len as u64)
                        .saturating_add(compressed_size as u64)
                        > cd_offset)
            {
                overlap_or_oob = true;
                break;
            }
        }
        let fn_start = pos + 46;
        let Some(fn_end) = fn_start.checked_add(fn_len) else {
            corrupted_cd = true;
            break;
        };
        let Some(next_pos) = fn_end
            .checked_add(extra_len)
            .and_then(|v| v.checked_add(comment_len))
        else {
            corrupted_cd = true;
            break;
        };
        if next_pos > cd_bytes.len() {
            corrupted_cd = true;
            break;
        }
        let raw_bytes = &cd_bytes[fn_start..fn_end];

        let make_meta = |name_bytes: &[u8]| -> Option<ZipEntryMeta> {
            if (flags & 0x0001) != 0
                || (compression_method != 0 && compression_method != 8)
                || local_header_offset == u32::MAX
                || compressed_size == u32::MAX
                || uncompressed_size == u32::MAX
            {
                return None;
            }
            std::str::from_utf8(name_bytes)
                .ok()
                .map(|name| ZipEntryMeta {
                    name: name.to_string(),
                    compression_method,
                    flags,
                    compressed_size,
                    local_header_offset,
                })
        };

        // Check OOXML, package, and container indicators on raw bytes via first/last-byte dispatch
        if let Some(&last_b) = raw_bytes.last() {
            if !has_ooxml_subdirs {
                if let Some(&first_b) = raw_bytes.first() {
                    if matches!(first_b, b'w' | b'x' | b'p' | b'v' | b'c' | b'd')
                        && (raw_bytes.starts_with(b"word/")
                            || raw_bytes.starts_with(b"xl/")
                            || raw_bytes.starts_with(b"ppt/")
                            || raw_bytes.starts_with(b"visio/")
                            || raw_bytes.starts_with(b"customXml/")
                            || raw_bytes.starts_with(b"docProps/"))
                    {
                        has_ooxml_subdirs = true;
                    }
                }
            }

            match last_b {
                b'l' | b'L' => {
                    if raw_bytes == b"[Content_Types].xml" {
                        has_content_types = true;
                        if content_types_entry.is_none() {
                            content_types_entry = make_meta(raw_bytes);
                        }
                    } else if raw_bytes.len() > 4
                        && raw_bytes[raw_bytes.len() - 4..].eq_ignore_ascii_case(b".xml")
                    {
                        if xml_entries.len() < MAX_CACHED_XML_ENTRIES {
                            if let Some(meta) = make_meta(raw_bytes) {
                                xml_entries.push(meta);
                            } else {
                                xml_entries_capped = true;
                            }
                        } else {
                            xml_entries_capped = true;
                        }
                        if raw_bytes == b"AndroidManifest.xml" {
                            has_apk_manifest = true;
                            if apk_manifest_entry.is_none() {
                                apk_manifest_entry = make_meta(raw_bytes);
                            }
                        } else if raw_bytes == b"META-INF/container.xml" {
                            has_epub_container = true;
                        } else if raw_bytes == b"AppxManifest.xml" {
                            has_msix_manifest = true;
                        }
                    } else if raw_bytes == b"doc.kml" {
                        has_kmz_kml = true;
                    } else if raw_bytes == b"index.apxl" {
                        has_keynote_apxl = true;
                    } else if !has_whl_dist_info && raw_bytes.ends_with(b".dist-info/WHEEL") {
                        has_whl_dist_info = true;
                    }
                }
                b's' => {
                    if raw_bytes == b"_rels/.rels" {
                        has_rels = true;
                        if rels_entry.is_none() {
                            rels_entry = make_meta(raw_bytes);
                        }
                    }
                }
                b'x' => {
                    if raw_bytes == b"classes.dex" {
                        has_apk_dex = true;
                    }
                }
                b'b' => {
                    if raw_bytes == b"BundleConfig.pb" {
                        has_aab_bundle = true;
                    }
                }
                b'y' => {
                    if !has_npz_array && raw_bytes.ends_with(b".npy") {
                        has_npz_array = true;
                    }
                }
                b't' => {
                    if !has_ipa_payload
                        && raw_bytes.starts_with(b"Payload/")
                        && raw_bytes.ends_with(b".app/Info.plist")
                    {
                        has_ipa_payload = true;
                    } else if raw_bytes == b"extension.vsixmanifest" {
                        has_vsix_manifest = true;
                    } else if raw_bytes == b"Metadata/Properties.plist"
                        || raw_bytes == b"Metadata/BuildVersionHistory.plist"
                    {
                        has_iwork_metadata = true;
                    }
                }
                b'F' => {
                    if raw_bytes == b"META-INF/MANIFEST.MF" {
                        has_jar_manifest = true;
                    }
                }
                b'e' => {
                    if raw_bytes == b"mimetype" {
                        has_mimetype = true;
                        if mimetype_entry.is_none() {
                            mimetype_entry = make_meta(raw_bytes);
                        }
                    }
                }
                b'c' => {
                    if !has_nupkg_nuspec
                        && raw_bytes.ends_with(b".nuspec")
                        && !raw_bytes.contains(&b'/')
                    {
                        has_nupkg_nuspec = true;
                    }
                }
                b'f' => {
                    if raw_bytes == b"install.rdf" {
                        has_xpi_manifest = true;
                    }
                }
                b'a' => {
                    if raw_bytes == b"META-INF/mozilla.rsa" {
                        has_xpi_manifest = true;
                    } else if raw_bytes == b"Index/Document.iwa" {
                        has_iwork_doc_iwa = true;
                    } else if raw_bytes.ends_with(b".iwa") {
                        if raw_bytes.starts_with(b"Index/Slide")
                            || raw_bytes.starts_with(b"Index/MasterSlide")
                        {
                            has_iwork_slide_iwa = true;
                        } else if raw_bytes.starts_with(b"Index/CalculationEngine") {
                            has_iwork_calc_iwa = true;
                        }
                    }
                }
                _ => {}
            }
        }

        let norm = match std::str::from_utf8(raw_bytes) {
            Ok(s) => normalize_opc_path_cow(s),
            Err(_) => Cow::Owned(normalize_opc_path(&String::from_utf8_lossy(raw_bytes))),
        };
        let (duplicates_raw, conflict) = seen_names.record_entry(
            raw_bytes,
            norm,
            conflicting_norm.is_none() && duplicate_entry.is_none(),
        );
        if duplicates_raw && duplicate_entry.is_none() {
            duplicate_entry = Some(String::from_utf8_lossy(raw_bytes).into_owned());
        }
        if conflict.is_some() {
            conflicting_norm = conflict;
        }
        pos = next_pos;
    }

    if !overlap_or_oob && (pos != cd_bytes.len() || actual_entries as u64 != cd_total_entries) {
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

    if let Some(dup) = duplicate_entry {
        report.identification = Identification::ContainerOnly;
        report.format_id = None;
        report.recommended_extension = None;
        report.inspection = Inspection::Ambiguous;
        report.warnings.push(WarningItem::new(
            "zip.conflicting_entries",
            format!("Duplicate ZIP entry detected: '{}'", dup),
        ));
        return Ok(None);
    }

    if let Some(conf) = conflicting_norm {
        report.identification = Identification::ContainerOnly;
        report.format_id = None;
        report.recommended_extension = None;
        report.inspection = Inspection::Ambiguous;
        report.warnings.push(WarningItem::new(
            "zip.conflicting_entries",
            format!("Conflicting normalized ZIP path detected: '{}'", conf),
        ));
        return Ok(None);
    }

    Ok(Some(ZipCdPreCheckResult {
        cd_total_entries: actual_entries,
        cd_size,
        cd_offset,
        is_zip64: any_zip64,
        has_content_types,
        has_rels,
        has_ooxml_subdirs,
        has_apk_manifest,
        has_apk_dex,
        apk_manifest_entry,
        has_aab_bundle,
        has_npz_array,
        has_ipa_payload,
        has_jar_manifest,
        has_kmz_kml,
        has_mimetype,
        mimetype_entry,
        epub_mimetype_flags: if contiguous_single_disk && has_mimetype && !any_zip64 {
            super::epub::precheck_mimetype(cd_bytes)
        } else {
            None
        },
        has_epub_container,
        has_whl_dist_info,
        has_vsix_manifest,
        has_nupkg_nuspec,
        has_xpi_manifest,
        has_msix_manifest,
        has_iwork_keynote: has_keynote_apxl || (has_iwork_doc_iwa && has_iwork_slide_iwa),
        has_iwork_numbers: has_iwork_calc_iwa && (has_iwork_doc_iwa || has_iwork_metadata),
        has_iwork_pages: has_iwork_doc_iwa
            && has_iwork_metadata
            && !has_iwork_slide_iwa
            && !has_iwork_calc_iwa,
        content_types_entry,
        rels_entry,
        xml_entries,
        xml_entries_capped,
    }))
}
