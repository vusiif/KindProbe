use flate2::read::DeflateDecoder;
use std::io::{Read, Seek, SeekFrom};
use zip::ZipArchive;

use super::cd_check::ZipCdPreCheckResult;
use crate::budget::{BudgetReader, DetectOptions};
use crate::detectors::archives::crc32::crc32_ieee;
use crate::model::{DetectionReport, EvidenceItem, Identification, Inspection, Verification};

const EPUB_MIMETYPE: &[u8] = b"application/epub+zip";
const CONTAINER_NAME: &[u8] = b"META-INF/container.xml";
const LOCAL_HEADER_LEN: usize = 30;
const CD_HEADER_LEN: usize = 46;
const MAX_MIMETYPE_BYTES: usize = 80;
const MAX_DIRECT_MIMETYPE_COMPRESSED: u32 = 512;

const ODF_TYPES: &[(&str, &str, &[&str])] = &[
    (
        "application/vnd.oasis.opendocument.text",
        "odt",
        &["odt", "ott"],
    ),
    (
        "application/vnd.oasis.opendocument.text-template",
        "odt",
        &["odt", "ott"],
    ),
    (
        "application/vnd.oasis.opendocument.spreadsheet",
        "ods",
        &["ods", "ots"],
    ),
    (
        "application/vnd.oasis.opendocument.spreadsheet-template",
        "ods",
        &["ods", "ots"],
    ),
    (
        "application/vnd.oasis.opendocument.presentation",
        "odp",
        &["odp", "otp"],
    ),
    (
        "application/vnd.oasis.opendocument.presentation-template",
        "odp",
        &["odp", "otp"],
    ),
    (
        "application/vnd.oasis.opendocument.graphics",
        "odg",
        &["odg", "otg"],
    ),
    (
        "application/vnd.oasis.opendocument.graphics-template",
        "odg",
        &["odg", "otg"],
    ),
];

/// Checks the canonical EPUB layout after the ordinary central-directory validation.
/// Leave extra fields and nonstandard disk metadata for ZipArchive to interpret.
pub(super) fn precheck_mimetype(mut directory: &[u8]) -> Option<u16> {
    let first = directory.get(..CD_HEADER_LEN + 8)?;
    let flags = u16::from_le_bytes([first[8], first[9]]);
    let size = (EPUB_MIMETYPE.len() as u32).to_le_bytes();
    if flags & !0x0800 != 0
        || first[10..12] != [0; 2]
        || first[16..20] != crc32_ieee(EPUB_MIMETYPE).to_le_bytes()
        || first[20..24] != size
        || first[24..28] != size
        || first[28..30] != [8, 0]
        || first[42..46] != [0; 4]
        || &first[CD_HEADER_LEN..] != b"mimetype"
    {
        return None;
    }
    while !directory.is_empty() {
        let header = directory.get(..CD_HEADER_LEN)?;
        if header[30..32] != [0; 2] || header[34..36] != [0; 2] {
            return None;
        }
        let name_len = usize::from(u16::from_le_bytes([header[28], header[29]]));
        let comment_len = usize::from(u16::from_le_bytes([header[32], header[33]]));
        directory = directory.get(CD_HEADER_LEN + name_len + comment_len..)?;
    }
    Some(flags)
}

fn apply_epub(report: &mut DetectionReport, has_container: bool) {
    report.identification = Identification::Format;
    report.format_id = Some("epub".to_string());
    report.category = "document".to_string();
    report.container_id = Some("zip".to_string());
    report.verification = Verification::Structure;
    report.inspection = Inspection::Complete;
    report.recommended_extension = Some("epub".to_string());
    report.accepted_extensions = vec!["epub".to_string()];
    report.evidence.push(EvidenceItem::new("epub.mimetype"));
    if has_container {
        report.evidence.push(EvidenceItem::new("epub.container"));
    }
}

fn apply_odf(report: &mut DetectionReport, fid: &str, exts: &[&str]) {
    report.identification = Identification::Format;
    report.format_id = Some(fid.to_string());
    report.category = "document".to_string();
    report.container_id = Some("zip".to_string());
    report.verification = Verification::Structure;
    report.inspection = Inspection::Complete;
    report.recommended_extension = Some(fid.to_string());
    report.accepted_extensions = exts.iter().map(|s| s.to_string()).collect();
    report.evidence.push(EvidenceItem::new("odf.mimetype"));
}

fn read_at_cached<R: Read + Seek>(
    reader: &mut BudgetReader<R>,
    initial_header: &[u8],
    offset: u64,
    out: &mut [u8],
) -> bool {
    if let Ok(off) = usize::try_from(offset) {
        if let Some(end) = off.checked_add(out.len()) {
            if end <= initial_header.len() {
                out.copy_from_slice(&initial_header[off..end]);
                return true;
            }
        }
    }
    reader.seek(SeekFrom::Start(offset)).is_ok() && reader.read_exact(out).is_ok()
}

/// Handles EPUB (stored or deflated, with or without extra fields) and ODF (`odt`/`ods`/`odp`/`odg`)
/// directly from the prechecked central directory and already-read header without opening `ZipArchive`.
/// Non-standard or corrupted layouts fall back cleanly to `ZipArchive`.
pub(super) fn check_epub_or_odf_direct<R: Read + Seek>(
    reader: &mut BudgetReader<R>,
    initial_header: &[u8],
    cd: &ZipCdPreCheckResult,
    _options: &DetectOptions,
    report: &mut DetectionReport,
) -> bool {
    if cd.is_zip64 {
        return false;
    }

    // Ultra-fast path for canonical stored EPUB with zero extra fields
    if check_epub_direct(reader, initial_header, cd, report) {
        return true;
    }
    if reader.is_budget_exceeded() {
        return false;
    }

    let Some(meta) = cd.mimetype_entry.as_ref() else {
        return false;
    };
    if meta.compressed_size > MAX_DIRECT_MIMETYPE_COMPRESSED
        || (meta.compression_method != 0 && meta.compression_method != 8)
    {
        return false;
    }

    let lfh_offset = u64::from(meta.local_header_offset);
    let mut lfh = [0u8; LOCAL_HEADER_LEN + 8];
    if lfh_offset + (lfh.len() as u64) > cd.cd_offset
        || !read_at_cached(reader, initial_header, lfh_offset, &mut lfh)
    {
        return false;
    }
    if &lfh[..4] != b"PK\x03\x04"
        || lfh[8..10] != meta.compression_method.to_le_bytes()
        || lfh[26..28] != [8, 0]
        || &lfh[LOCAL_HEADER_LEN..] != b"mimetype"
    {
        return false;
    }

    let extra_len = u64::from(u16::from_le_bytes([lfh[28], lfh[29]]));
    let data_offset = lfh_offset + (LOCAL_HEADER_LEN as u64) + 8 + extra_len;
    let comp_len = meta.compressed_size as usize;
    if data_offset + (comp_len as u64) > cd.cd_offset {
        return false;
    }

    let mut comp_buf = [0u8; MAX_DIRECT_MIMETYPE_COMPRESSED as usize];
    let comp_slice = &mut comp_buf[..comp_len];
    if !read_at_cached(reader, initial_header, data_offset, comp_slice) {
        return false;
    }

    let mut raw_buf = [0u8; MAX_MIMETYPE_BYTES + 1];
    let raw_len = if meta.compression_method == 0 {
        if comp_len > MAX_MIMETYPE_BYTES {
            return false;
        }
        raw_buf[..comp_len].copy_from_slice(comp_slice);
        comp_len
    } else {
        let mut decoder = DeflateDecoder::new(&comp_slice[..]);
        let mut filled = 0usize;
        while filled < raw_buf.len() {
            match decoder.read(&mut raw_buf[filled..]) {
                Ok(0) => break,
                Ok(n) => filled += n,
                Err(_) => return false,
            }
        }
        if filled > MAX_MIMETYPE_BYTES {
            return false;
        }
        filled
    };

    let Ok(mime_str) = std::str::from_utf8(&raw_buf[..raw_len]) else {
        return false;
    };
    let mime = mime_str.trim();

    if mime.eq_ignore_ascii_case("application/epub+zip") {
        if cd.has_epub_container {
            let Some(container_meta) = cd
                .xml_entries
                .iter()
                .find(|entry| entry.name.as_bytes() == CONTAINER_NAME)
            else {
                return false;
            };
            let offset = u64::from(container_meta.local_header_offset);
            let mut chdr = [0u8; LOCAL_HEADER_LEN + CONTAINER_NAME.len()];
            let end = offset + (chdr.len() as u64) + u64::from(container_meta.compressed_size);
            if end > cd.cd_offset
                || !read_at_cached(reader, initial_header, offset, &mut chdr)
                || &chdr[..4] != b"PK\x03\x04"
                || chdr[8..10] != container_meta.compression_method.to_le_bytes()
                || chdr[26..28] != (CONTAINER_NAME.len() as u16).to_le_bytes()
                || &chdr[LOCAL_HEADER_LEN..] != CONTAINER_NAME
                || end + u64::from(u16::from_le_bytes([chdr[28], chdr[29]])) > cd.cd_offset
            {
                return false;
            }
        }
        report.stats.entries_inspected = cd.cd_total_entries;
        report
            .evidence
            .push(EvidenceItem::new("zip.central_directory"));
        apply_epub(report, cd.has_epub_container);
        return true;
    }

    for &(expected_mime, fid, exts) in ODF_TYPES {
        if mime.eq_ignore_ascii_case(expected_mime) {
            report.stats.entries_inspected = cd.cd_total_entries;
            report
                .evidence
                .push(EvidenceItem::new("zip.central_directory"));
            apply_odf(report, fid, exts);
            return true;
        }
    }

    false
}

/// Handles a canonical stored EPUB mimetype using the prechecked central directory.
/// Other layouts and inconsistent local headers remain on the ZipArchive path.
pub(super) fn check_epub_direct<R: Read + Seek>(
    reader: &mut BudgetReader<R>,
    initial_header: &[u8],
    cd: &ZipCdPreCheckResult,
    report: &mut DetectionReport,
) -> bool {
    let Some(flags) = cd.epub_mimetype_flags else {
        return false;
    };
    let mut entry = [0u8; LOCAL_HEADER_LEN + 8 + EPUB_MIMETYPE.len()];
    if entry.len() as u64 > cd.cd_offset || !read_at_cached(reader, initial_header, 0, &mut entry) {
        return false;
    }
    let mime_size = (EPUB_MIMETYPE.len() as u32).to_le_bytes();
    if &entry[..4] != b"PK\x03\x04"
        || entry[6..8] != flags.to_le_bytes()
        || entry[8..10] != [0; 2]
        || entry[14..18] != crc32_ieee(EPUB_MIMETYPE).to_le_bytes()
        || entry[18..22] != mime_size
        || entry[22..26] != mime_size
        || entry[26..30] != [8, 0, 0, 0]
        || &entry[30..38] != b"mimetype"
        || &entry[38..] != EPUB_MIMETYPE
    {
        return false;
    }

    if cd.has_epub_container {
        let Some(meta) = cd
            .xml_entries
            .iter()
            .find(|entry| entry.name.as_bytes() == CONTAINER_NAME)
        else {
            return false;
        };
        let offset = u64::from(meta.local_header_offset);
        let mut header = [0u8; LOCAL_HEADER_LEN + CONTAINER_NAME.len()];
        let end = offset + header.len() as u64 + u64::from(meta.compressed_size);
        if meta.flags & !0x0800 != 0
            || end > cd.cd_offset
            || !read_at_cached(reader, initial_header, offset, &mut header)
            || &header[..4] != b"PK\x03\x04"
            || header[6..8] != meta.flags.to_le_bytes()
            || header[8..10] != meta.compression_method.to_le_bytes()
            || header[18..22] != meta.compressed_size.to_le_bytes()
            || header[26..28] != (CONTAINER_NAME.len() as u16).to_le_bytes()
            || &header[LOCAL_HEADER_LEN..] != CONTAINER_NAME
            || end + u64::from(u16::from_le_bytes([header[28], header[29]])) > cd.cd_offset
        {
            return false;
        }
    }

    report.stats.entries_inspected = cd.cd_total_entries;
    report
        .evidence
        .push(EvidenceItem::new("zip.central_directory"));
    apply_epub(report, cd.has_epub_container);
    true
}

/// Inspects ZIP archive for EPUB (OCF) or OpenDocument (ODF) mimetype specification.
pub fn check_epub_or_odf<R: Read + std::io::Seek>(
    archive: &mut ZipArchive<R>,
    report: &mut DetectionReport,
) -> bool {
    let mut mimetype_content = None;

    if let Ok(mut entry) = archive.by_name("mimetype") {
        let mut buf = [0u8; MAX_MIMETYPE_BYTES + 1];
        let mut filled = 0usize;
        let mut read_ok = true;
        while filled < buf.len() {
            match entry.read(&mut buf[filled..]) {
                Ok(0) => break,
                Ok(n) => filled += n,
                Err(_) => {
                    read_ok = false;
                    break;
                }
            }
        }
        if read_ok && filled <= MAX_MIMETYPE_BYTES {
            if let Ok(s) = std::str::from_utf8(&buf[..filled]) {
                mimetype_content = Some(s.trim().to_ascii_lowercase());
            }
        }
    }

    let mime = match mimetype_content {
        Some(m) => m,
        None => return false,
    };

    if mime == "application/epub+zip" {
        let has_container = archive.by_name("META-INF/container.xml").is_ok();
        apply_epub(report, has_container);
        return true;
    }

    for &(m, fid, exts) in ODF_TYPES {
        if mime == m {
            apply_odf(report, fid, exts);
            return true;
        }
    }

    false
}
