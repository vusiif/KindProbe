//! Coarse-grained file classification (`FileClass`) by file name or by content + file name.
//!
//! Provides two deterministic classification modes:
//! - Name-only: [`classify_by_name`] / [`classify_by_path`]
//! - Content-aware: [`classify_from_detection`], [`classify_with_core`], [`classify_with_report`],
//!   [`classify_bytes`], [`classify_path`]

pub mod format_table;
pub mod name_table;
pub mod text_sniff;

use std::fmt;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::budget::DetectOptions;
use crate::model::{DetectError, DetectionCore, DetectionReport, Identification};

pub use format_table::{format_classes, lookup_format_class};
pub use name_table::{compound_suffixes, exact_source_text_names, extension_classes};
pub use text_sniff::{is_json_prefix, is_xml_prefix, sniff_text_head, JSON_MAX_DEPTH};

/// Maximum prefix length for JSON/XML sniffing and `vmdk`/`stl` text-variant disambiguation
/// in [`classify_bytes`] and [`classify_path`], also bounded by the source read budget.
pub const CLASSIFY_HEAD_BYTES: usize = 65_536;

/// Coarse-grained file class.
///
/// The intermediate `unknown` state used during name/content lookup is never returned;
/// unresolved files fall back to [`FileClass::OtherCompressible`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileClass {
    SourceText,
    ExecutableLib,
    Structured,
    OtherCompressible,
    Compressed,
}

impl FileClass {
    /// All five canonical [`FileClass`] variants in contract order.
    pub const ALL: [FileClass; 5] = [
        FileClass::SourceText,
        FileClass::ExecutableLib,
        FileClass::Structured,
        FileClass::OtherCompressible,
        FileClass::Compressed,
    ];

    /// Returns the fixed snake_case string name of this file class.
    pub const fn as_str(self) -> &'static str {
        match self {
            FileClass::SourceText => "source_text",
            FileClass::ExecutableLib => "executable_lib",
            FileClass::Structured => "structured",
            FileClass::OtherCompressible => "other_compressible",
            FileClass::Compressed => "compressed",
        }
    }
}

impl fmt::Display for FileClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Fast name-only classification without opening the file.
///
/// Extracts the final path segment (splitting on both `/` and `\`), lowercases ASCII `A`–`Z`
/// only, checks compound suffixes before extensions, and falls back to
/// [`FileClass::OtherCompressible`] when unmapped.
#[inline]
pub fn classify_by_name(path_or_name: &str) -> FileClass {
    name_table::lookup_name_class(path_or_name).unwrap_or(FileClass::OtherCompressible)
}

/// Fast name-only classification from a [`Path`] without opening the file.
pub fn classify_by_path(path: &Path) -> FileClass {
    let raw = path.to_string_lossy();
    classify_by_name(&raw)
}

/// Content-aware classification from raw detection fields, a bounded `head` slice, and an
/// optional file name or path.
///
/// Follows the canonical fold-then-classify order so `main` matches `seedarc-r2.1`:
/// 1. Canonicalize `main`-specific container subtypes (`zip`/`cfb`/`gzip`) and text subtypes
///    (`json`, `yaml`, source code, etc.) into the shared 563-format vocabulary.
/// 2. If a non-`text` format is confirmed, return that format's class.
/// 3. If canonical format is `text`, prefer `source_text` / `structured` from `file_name`;
///    otherwise sniff `head` for XML (`<?xml`) or JSON prefix, falling back to `source_text`.
/// 4. If no format is recognized, use `file_name`'s mapped class, or `other_compressible`.
pub fn classify_from_detection(
    identification: Identification,
    format_id: Option<&str>,
    container_id: Option<&str>,
    head: &[u8],
    file_name: Option<&str>,
) -> FileClass {
    match format_table::canonicalize_main_format(identification, format_id, container_id, head) {
        Some("text") => {
            if let Some(name) = file_name {
                if let Some(cls @ (FileClass::SourceText | FileClass::Structured)) =
                    name_table::lookup_name_class(name)
                {
                    return cls;
                }
            }
            sniff_text_head(head)
        }
        Some(canonical_id) => {
            lookup_format_class(canonical_id).unwrap_or(FileClass::OtherCompressible)
        }
        None => file_name
            .and_then(name_table::lookup_name_class)
            .unwrap_or(FileClass::OtherCompressible),
    }
}

/// Content-aware classification built on a [`DetectionCore`], bounded `head` bytes, and
/// optional file name or path.
#[inline]
pub fn classify_with_core(core: &DetectionCore, head: &[u8], file_name: Option<&str>) -> FileClass {
    classify_from_detection(
        core.identification,
        core.format_id,
        core.container_id,
        head,
        file_name,
    )
}

/// Content-aware classification built on a [`DetectionReport`], bounded `head` bytes, and
/// optional file name or path.
#[inline]
pub fn classify_with_report(
    report: &DetectionReport,
    head: &[u8],
    file_name: Option<&str>,
) -> FileClass {
    classify_from_detection(
        report.identification,
        report.format_id.as_deref(),
        report.container_id.as_deref(),
        head,
        file_name,
    )
}

/// Runs detection on `bytes` and returns the content-aware [`FileClass`].
/// Classification examines at most [`CLASSIFY_HEAD_BYTES`] and the configured source read limit.
pub fn classify_bytes(
    bytes: &[u8],
    file_name: Option<&str>,
    options: &DetectOptions,
) -> Result<FileClass, DetectError> {
    let core = crate::detect_bytes_core(bytes, options)?;
    let head = &bytes[..bytes.len().min(classification_head_limit(options))];
    Ok(classify_with_core(&core, head, file_name))
}

fn classification_head_limit(options: &DetectOptions) -> usize {
    CLASSIFY_HEAD_BYTES.min(options.max_source_bytes_read)
}

/// Opens `path` once (verifying it is a regular file on the open handle), runs content detection,
/// and returns the content-aware [`FileClass`]. The classifier reuses the detection header and
/// reads any required continuation within the same source budget.
pub fn classify_path(path: &Path, options: &DetectOptions) -> Result<FileClass, DetectError> {
    let mut file = match File::open(path) {
        Ok(f) => f,
        Err(e) => {
            if let Ok(meta) = path.metadata() {
                if !meta.is_file() {
                    return Err(DetectError::NotRegularFile(
                        path.to_string_lossy().to_string(),
                    ));
                }
            }
            return Err(DetectError::Io(e));
        }
    };

    let meta = file.metadata().map_err(DetectError::Io)?;
    if !meta.is_file() {
        return Err(DetectError::NotRegularFile(
            path.to_string_lossy().to_string(),
        ));
    }

    let file_name = path.to_string_lossy();
    classify_reader(&mut file, &file_name, options)
}

fn classify_reader<R: Read + Seek>(
    reader: &mut R,
    file_name: &str,
    options: &DetectOptions,
) -> Result<FileClass, DetectError> {
    let head_limit = classification_head_limit(options);
    crate::detect_reader_core_with_header(reader, options, |reader, core, header, reached_eof| {
        let head = &header[..header.len().min(head_limit)];
        let remaining_budget = options
            .max_source_bytes_read
            .saturating_sub(reader.total_read_bytes());
        let extra = (head_limit - head.len()).min(remaining_budget);
        if reached_eof || extra == 0 || !needs_classification_head(&core, file_name) {
            return Ok(classify_with_core(&core, head, Some(file_name)));
        }

        let mut extended_head = Vec::with_capacity(head.len() + extra.min(8192));
        extended_head.extend_from_slice(head);
        reader.seek(SeekFrom::Start(head.len() as u64))?;
        reader.take(extra as u64).read_to_end(&mut extended_head)?;
        Ok(classify_with_core(&core, &extended_head, Some(file_name)))
    })
}

// Only extend the header for vmdk/stl text variants or text that cannot be classified by name.
fn needs_classification_head(core: &DetectionCore, file_name: &str) -> bool {
    match (core.identification, core.format_id, core.container_id) {
        (Identification::Format, Some(fid), container_id)
            if !matches!(container_id, Some("zip" | "cfb"))
                && !matches!(fid, "tar.gz" | "svgz") =>
        {
            if matches!(fid, "vmdk" | "stl") {
                true
            } else {
                let folds_to_text = fid == "text"
                    || (format_table::map_legacy_binary_alias(fid).is_none()
                        && lookup_format_class(fid).is_none());
                folds_to_text
                    && !matches!(
                        name_table::lookup_name_class(file_name),
                        Some(FileClass::SourceText | FileClass::Structured)
                    )
            }
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{self, Cursor};

    struct CountingReader<'a> {
        inner: Cursor<&'a [u8]>,
        bytes_read: usize,
    }

    impl Read for CountingReader<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let read = self.inner.read(buf)?;
            self.bytes_read += read;
            Ok(read)
        }
    }

    impl Seek for CountingReader<'_> {
        fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
            self.inner.seek(pos)
        }
    }

    #[test]
    fn classification_reuses_detection_head_within_source_budget() {
        let bytes = format!(r#"{{"{}":1}}"#, "a".repeat(220));
        let cases = [
            ("input", 16, 128, FileClass::SourceText, 128),
            ("input", 16, bytes.len(), FileClass::Structured, bytes.len()),
            ("input", 256, 256, FileClass::Structured, bytes.len()),
            ("input.json", 16, 256, FileClass::Structured, 16),
        ];
        for (name, initial_window_size, max_source_bytes_read, expected_class, expected_reads) in
            cases
        {
            let options = DetectOptions {
                initial_window_size,
                max_source_bytes_read,
                ..DetectOptions::default()
            };
            let mut reader = CountingReader {
                inner: Cursor::new(bytes.as_bytes()),
                bytes_read: 0,
            };
            assert_eq!(
                classify_reader(&mut reader, name, &options).unwrap(),
                expected_class
            );
            assert_eq!(reader.bytes_read, expected_reads);
        }
    }
}
