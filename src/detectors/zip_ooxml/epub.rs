use std::io::{Read, Seek, SeekFrom};
use zip::ZipArchive;

use super::cd_check::ZipCdPreCheckResult;
use crate::budget::BudgetReader;
use crate::detectors::archives::crc32::crc32_ieee;
use crate::model::{DetectionReport, EvidenceItem, Identification, Inspection, Verification};

const EPUB_MIMETYPE: &[u8] = b"application/epub+zip";
const CONTAINER_NAME: &[u8] = b"META-INF/container.xml";
const LOCAL_HEADER_LEN: usize = 30;
const CD_HEADER_LEN: usize = 46;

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

/// Handles a canonical stored EPUB mimetype using the prechecked central directory.
/// Other layouts and inconsistent local headers remain on the ZipArchive path.
pub(super) fn check_epub_direct<R: Read + Seek>(
    reader: &mut BudgetReader<R>,
    cd: &ZipCdPreCheckResult,
    report: &mut DetectionReport,
) -> bool {
    let Some(flags) = cd.epub_mimetype_flags else {
        return false;
    };
    let mut entry = [0u8; LOCAL_HEADER_LEN + 8 + EPUB_MIMETYPE.len()];
    if entry.len() as u64 > cd.cd_offset
        || reader.seek(SeekFrom::Start(0)).is_err()
        || reader.read_exact(&mut entry).is_err()
    {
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
            || reader.seek(SeekFrom::Start(offset)).is_err()
            || reader.read_exact(&mut header).is_err()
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
        let mut buf = [0u8; 80];
        if let Ok(n) = entry.read(&mut buf) {
            if let Ok(s) = std::str::from_utf8(&buf[..n]) {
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

    const ODF_TYPES: &[(&str, &str, &[&str])] = &[
        (
            "application/vnd.oasis.opendocument.text",
            "odt",
            &["odt", "ott"],
        ),
        (
            "application/vnd.oasis.opendocument.spreadsheet",
            "ods",
            &["ods", "ots"],
        ),
        (
            "application/vnd.oasis.opendocument.presentation",
            "odp",
            &["odp", "otp"],
        ),
        (
            "application/vnd.oasis.opendocument.graphics",
            "odg",
            &["odg", "otg"],
        ),
    ];

    for &(m, fid, exts) in ODF_TYPES {
        if mime == m {
            report.identification = Identification::Format;
            report.format_id = Some(fid.to_string());
            report.category = "document".to_string();
            report.container_id = Some("zip".to_string());
            report.verification = Verification::Structure;
            report.inspection = Inspection::Complete;
            report.recommended_extension = Some(fid.to_string());
            report.accepted_extensions = exts.iter().map(|s| s.to_string()).collect();
            report.evidence.push(EvidenceItem::new("odf.mimetype"));
            return true;
        }
    }

    false
}
