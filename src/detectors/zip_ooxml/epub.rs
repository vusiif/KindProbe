use std::io::Read;
use zip::ZipArchive;

use crate::detectors::DetectionSink;
#[cfg(feature = "report")]
use crate::model::DetectionReport;
use crate::model::{Inspection, Verification};

/// Classifies a normalized (trimmed, ASCII-lowercased) ZIP `mimetype` entry into EPUB or ODF.
pub(crate) fn classify_mimetype_into<S: DetectionSink>(
    mime: &str,
    has_epub_container: bool,
    sink: &mut S,
) -> bool {
    if mime == "application/epub+zip" {
        sink.set_format_confirmed(
            "epub",
            "document",
            Some("zip"),
            Verification::Structure,
            Inspection::Complete,
            "epub",
            &["epub"],
        );
        sink.push_evidence("epub.mimetype");
        if has_epub_container {
            sink.push_evidence("epub.container");
        }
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
            sink.set_format_confirmed(
                fid,
                "document",
                Some("zip"),
                Verification::Structure,
                Inspection::Complete,
                fid,
                exts,
            );
            sink.push_evidence("odf.mimetype");
            return true;
        }
    }

    false
}

/// Inspects ZIP archive for EPUB (OCF) or OpenDocument (ODF) mimetype specification.
pub(crate) fn check_epub_or_odf_into<R: Read + std::io::Seek, S: DetectionSink>(
    archive: &mut ZipArchive<R>,
    sink: &mut S,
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

    let has_container =
        mime == "application/epub+zip" && archive.by_name("META-INF/container.xml").is_ok();
    classify_mimetype_into(&mime, has_container, sink)
}

/// Inspects ZIP archive for EPUB (OCF) or OpenDocument (ODF) mimetype specification.
#[cfg(feature = "report")]
pub fn check_epub_or_odf<R: Read + std::io::Seek>(
    archive: &mut ZipArchive<R>,
    report: &mut DetectionReport,
) -> bool {
    check_epub_or_odf_into(archive, report)
}
