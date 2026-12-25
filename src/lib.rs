#![forbid(unsafe_code)]

pub mod budget;
pub mod classify;
pub mod detectors;
pub mod export;
pub mod model;
pub mod seedarc;

use std::fs::File;
use std::io::{Cursor, Read, Seek};
use std::path::Path;
use std::time::Instant;

pub use budget::{BudgetReader, DetectOptions};
pub use classify::{classify_by_name, classify_by_path, classify_seedarc, FileClass};
pub use model::{
    DetectError, DetectionCore, DetectionReport, DetectionStats, ErrorDetails, ErrorEnvelope,
    EvidenceItem, Identification, Inspection, Verification, WarningItem,
};

/// Detects the format of a file at the given path.
///
/// Follows symlinks safely, verifies that the target is a regular file,
/// and identifies the format via content evidence.
///
/// # Examples
///
/// ```no_run
/// use std::path::Path;
/// use kindprobe::{detect_path, DetectOptions};
///
/// let report = detect_path(Path::new("sample.png"), &DetectOptions::default())?;
/// assert_eq!(report.format_id.as_deref(), Some("png"));
/// # Ok::<(), kindprobe::DetectError>(())
/// ```
pub fn detect_path(path: &Path, options: &DetectOptions) -> Result<DetectionReport, DetectError> {
    let start = Instant::now();

    let mut file = match File::open(path) {
        Ok(f) => f,
        Err(e) => {
            // On platforms like Windows, opening a directory returns PermissionDenied.
            // Check if the path actually exists and is a directory / non-regular file.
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

    let meta = match file.metadata() {
        Ok(m) => m,
        Err(e) => return Err(DetectError::Io(e)),
    };

    if !meta.is_file() {
        return Err(DetectError::NotRegularFile(
            path.to_string_lossy().to_string(),
        ));
    }

    let mut report = detect_reader(&mut file, options)?;
    report.stats.duration_micros = start.elapsed().as_micros() as u64;

    Ok(report)
}

/// Lightweight detection for an in-memory byte slice returning a zero-allocation [`DetectionCore`].
///
/// # Examples
///
/// ```
/// use kindprobe::{detect_bytes_core, DetectOptions, Identification};
///
/// let png = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR";
/// let core = detect_bytes_core(png, &DetectOptions::default())?;
/// assert_eq!(core.identification, Identification::Format);
/// assert_eq!(core.format_id, Some("png"));
/// # Ok::<(), kindprobe::DetectError>(())
/// ```
pub fn detect_bytes_core(
    bytes: &[u8],
    options: &DetectOptions,
) -> Result<DetectionCore, DetectError> {
    if options.max_source_bytes_read < options.initial_window_size
        && options.max_source_bytes_read < bytes.len()
    {
        let core = DetectionCore::budget_exceeded();
        if let Err(inv) = core.validate_invariants() {
            return Err(DetectError::InvalidParameter(format!(
                "Invariant violation: {}",
                inv
            )));
        }
        return Ok(core);
    }

    match detectors::detect_bytes_non_container_core(bytes, options)? {
        Some(core) => {
            if let Err(inv) = core.validate_invariants() {
                return Err(DetectError::InvalidParameter(format!(
                    "Invariant violation: {}",
                    inv
                )));
            }
            Ok(core)
        }
        None => {
            let mut cursor = Cursor::new(bytes);
            detect_reader_core(&mut cursor, options)
        }
    }
}

/// Detects the format of an in-memory byte slice.
///
/// # Examples
///
/// ```
/// use kindprobe::{detect_bytes, DetectOptions};
///
/// let pdf = b"%PDF-1.7\n";
/// let report = detect_bytes(pdf, &DetectOptions::default())?;
/// assert_eq!(report.format_id.as_deref(), Some("pdf"));
/// # Ok::<(), kindprobe::DetectError>(())
/// ```
pub fn detect_bytes(bytes: &[u8], options: &DetectOptions) -> Result<DetectionReport, DetectError> {
    let start = Instant::now();

    // Check read budget consistency with detect_reader:
    // If the read budget is exhausted before the initial window can be read from non-empty input
    if options.max_source_bytes_read < options.initial_window_size
        && options.max_source_bytes_read < bytes.len()
    {
        let core = DetectionCore::budget_exceeded();
        let report = core.to_report(DetectionStats {
            source_bytes_read: options.max_source_bytes_read,
            seek_count: 0,
            entries_inspected: 0,
            decompressed_bytes: 0,
            duration_micros: start.elapsed().as_micros() as u64,
        });
        if let Err(inv) = report.validate_invariants() {
            return Err(DetectError::InvalidParameter(format!(
                "Invariant violation: {}",
                inv
            )));
        }
        return Ok(report);
    }

    let mut report = match detectors::detect_bytes_non_container(bytes, options)? {
        Some(rep) => rep,
        None => {
            let mut cursor = Cursor::new(bytes);
            let mut budget_reader = BudgetReader::new(&mut cursor, options.max_source_bytes_read)
                .with_max_seeks(options.max_entries.saturating_mul(8).max(4096));
            let mut rep = detectors::detect_stream(&mut budget_reader, options)?;
            budget_reader.populate_stats(&mut rep.stats);
            if budget_reader.is_budget_exceeded() {
                rep.inspection = Inspection::Limited;
                if !rep
                    .warnings
                    .iter()
                    .any(|w| w.code == "budget.source_read_exceeded")
                {
                    rep.warnings.push(WarningItem::new(
                        "budget.source_read_exceeded",
                        "Total source read budget exceeded during detection",
                    ));
                }
            }
            rep
        }
    };

    report.stats.duration_micros = start.elapsed().as_micros() as u64;

    // Verify invariants
    if let Err(inv) = report.validate_invariants() {
        return Err(DetectError::InvalidParameter(format!(
            "Invariant violation: {}",
            inv
        )));
    }

    Ok(report)
}

/// Lightweight detection for a seekable reader returning zero-allocation [`DetectionCore`].
///
/// # Examples
///
/// ```
/// use std::io::Cursor;
/// use kindprobe::{detect_reader_core, DetectOptions};
///
/// let mut cursor = Cursor::new(b"{\"hello\": \"world\"}\n");
/// let core = detect_reader_core(&mut cursor, &DetectOptions::default())?;
/// assert_eq!(core.format_id, Some("text"));
/// # Ok::<(), kindprobe::DetectError>(())
/// ```
pub fn detect_reader_core<R: Read + Seek>(
    reader: &mut R,
    options: &DetectOptions,
) -> Result<DetectionCore, DetectError> {
    let mut budget_reader = BudgetReader::new(reader, options.max_source_bytes_read)
        .with_max_seeks(options.max_entries.saturating_mul(8).max(4096));
    let mut core = detectors::detect_stream_core(&mut budget_reader, options)?;

    if budget_reader.is_budget_exceeded() {
        core.inspection = Inspection::Limited;
        if core.warning.is_none() {
            core.warning = Some((
                "budget.source_read_exceeded",
                "Total source read budget exceeded during detection",
            ));
        }
    }

    if let Err(inv) = core.validate_invariants() {
        return Err(DetectError::InvalidParameter(format!(
            "Invariant violation: {}",
            inv
        )));
    }
    Ok(core)
}

/// Lightweight detection for a file path returning zero-allocation DetectionCore.
pub fn detect_path_core(
    path: &Path,
    options: &DetectOptions,
) -> Result<DetectionCore, DetectError> {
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

    detect_reader_core(&mut file, options)
}

/// Detects the format of a seekable reader using content-first structural analysis.
///
/// # Examples
///
/// ```
/// use std::io::Cursor;
/// use kindprobe::{detect_reader, DetectOptions};
///
/// let mut cursor = Cursor::new(b"fLaC\x00\x00\x00\x22");
/// let report = detect_reader(&mut cursor, &DetectOptions::default())?;
/// assert_eq!(report.format_id.as_deref(), Some("flac"));
/// # Ok::<(), kindprobe::DetectError>(())
/// ```
pub fn detect_reader<R: Read + Seek>(
    reader: &mut R,
    options: &DetectOptions,
) -> Result<DetectionReport, DetectError> {
    let start = Instant::now();
    let mut budget_reader = BudgetReader::new(reader, options.max_source_bytes_read)
        .with_max_seeks(options.max_entries.saturating_mul(8).max(4096));

    let mut report = detectors::detect_stream(&mut budget_reader, options)?;

    // Populate I/O stats
    budget_reader.populate_stats(&mut report.stats);

    // If budget limit was exhausted by the reader
    if budget_reader.is_budget_exceeded() {
        report.inspection = Inspection::Limited;
        if !report
            .warnings
            .iter()
            .any(|w| w.code == "budget.source_read_exceeded")
        {
            report.warnings.push(WarningItem::new(
                "budget.source_read_exceeded",
                "Total source read budget exceeded during detection",
            ));
        }
    }

    report.stats.duration_micros = start.elapsed().as_micros() as u64;

    // Verify invariants
    if let Err(inv) = report.validate_invariants() {
        return Err(DetectError::InvalidParameter(format!(
            "Invariant violation: {}",
            inv
        )));
    }

    Ok(report)
}
