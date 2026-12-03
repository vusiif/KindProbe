use cfb::CompoundFile;
use std::io::Read;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::detectors::DetectionSink;
#[cfg(feature = "report")]
use crate::model::DetectionReport;
use crate::model::{DetectError, Inspection, Verification};

pub const FIB_WIDENT_WORD97: u16 = 0xA5EC;
pub const FIB_NFIB_WORD97_MIN: u16 = 0x00C1;

/// Verifies MS-DOC WordDocument stream and corresponding 0Table/1Table stream into a DetectionSink.
pub(crate) fn verify_cfb_doc_into<R: Read + std::io::Seek, S: DetectionSink>(
    comp: &mut CompoundFile<R>,
    stream_path: &Path,
    word_stream_len: u64,
    table_0_path: Option<&Path>,
    table_1_path: Option<&Path>,
    budget_handle: &AtomicBool,
    sink: &mut S,
) -> Result<bool, DetectError> {
    if word_stream_len < 32 {
        sink.push_warning("cfb.invalid_word_fib", || {
            format!(
                "WordDocument stream size ({}) is smaller than FibBase header (32 bytes)",
                word_stream_len
            )
        });
        return Ok(false);
    }

    sink.push_evidence("cfb.word_document_stream");

    let mut stream = match comp.open_stream(stream_path) {
        Ok(s) => s,
        Err(e) => {
            if budget_handle.load(Ordering::Relaxed) {
                sink.set_inspection(Inspection::Limited);
                sink.push_warning("budget.source_read_exceeded", || {
                    "Total source read budget exceeded during detection".to_string()
                });
                return Ok(false);
            }
            sink.push_warning("cfb.stream_open_error", || e.to_string());
            return Ok(false);
        }
    };

    let mut fib_header = [0u8; 64];
    let bytes_read = match stream.read(&mut fib_header) {
        Ok(n) => n,
        Err(e) => {
            if budget_handle.load(Ordering::Relaxed) {
                sink.set_inspection(Inspection::Limited);
                sink.push_warning("budget.source_read_exceeded", || {
                    "Total source read budget exceeded during detection".to_string()
                });
                return Ok(false);
            }
            sink.push_warning("cfb.stream_read_error", || e.to_string());
            return Ok(false);
        }
    };

    if bytes_read < 32 {
        sink.push_warning("cfb.invalid_word_fib", || {
            "Could not read complete 32-byte FibBase header".to_string()
        });
        return Ok(false);
    }

    let w_ident = u16::from_le_bytes([fib_header[0], fib_header[1]]);
    let n_fib = u16::from_le_bytes([fib_header[2], fib_header[3]]);

    if w_ident != FIB_WIDENT_WORD97 {
        sink.push_warning("cfb.invalid_word_fib", || {
            format!(
                "Invalid FibBase wIdent: 0x{:04X} (expected 0xA5EC)",
                w_ident
            )
        });
        return Ok(false);
    }

    if !(FIB_NFIB_WORD97_MIN..=0x0112).contains(&n_fib) {
        sink.push_warning("cfb.unsupported_word_version", || {
            format!(
                "Unsupported nFib version: 0x{:04X} (expected Word 97..2007: 0x00C1..=0x0112)",
                n_fib
            )
        });
        return Ok(false);
    }

    // Check flags at offset 10..12
    let flags = u16::from_le_bytes([fib_header[10], fib_header[11]]);
    let is_encrypted = (flags & (1 << 8)) != 0;
    if is_encrypted {
        sink.push_warning("cfb.document_encrypted", || {
            "Word document stream indicates password protection / encryption".to_string()
        });
    }

    // Verify required table stream indicated by fWhichTblStm (bit 9)
    let is_1table = (flags & 0x0200) != 0;
    let required_table_name = if is_1table { "1Table" } else { "0Table" };

    let table_hint = if is_1table {
        table_1_path
    } else {
        table_0_path
    };
    let fallback_path;
    let actual_table_path: &Path = if let Some(p) = table_hint {
        p
    } else {
        let mut found = None;
        if let Ok(root_entries) = comp.read_storage("/") {
            for entry in root_entries {
                if entry.name().eq_ignore_ascii_case(required_table_name) && entry.is_stream() {
                    found = Some(entry.path().to_path_buf());
                    break;
                }
            }
        }
        match found {
            Some(p) => {
                fallback_path = p;
                &fallback_path
            }
            None => {
                sink.push_warning("cfb.table_stream_missing", || {
                    format!(
                        "Required table stream '{}' indicated by fWhichTblStm is missing",
                        required_table_name
                    )
                });
                return Ok(false);
            }
        }
    };

    // Verify table stream can be opened and read using its actual path
    match comp.open_stream(actual_table_path) {
        Ok(mut t_stream) => {
            let mut probe_buf = [0u8; 1];
            if let Err(e) = t_stream.read(&mut probe_buf) {
                if budget_handle.load(Ordering::Relaxed) {
                    sink.set_inspection(Inspection::Limited);
                    sink.push_warning("budget.source_read_exceeded", || {
                        "Total source read budget exceeded during detection".to_string()
                    });
                    return Ok(false);
                }
                sink.push_warning("cfb.table_stream_read_error", || {
                    format!(
                        "Failed to read required table stream '{}': {}",
                        required_table_name, e
                    )
                });
                return Ok(false);
            }
        }
        Err(e) => {
            if budget_handle.load(Ordering::Relaxed) {
                sink.set_inspection(Inspection::Limited);
                sink.push_warning("budget.source_read_exceeded", || {
                    "Total source read budget exceeded during detection".to_string()
                });
                return Ok(false);
            }
            sink.push_warning("cfb.table_stream_open_error", || {
                format!(
                    "Failed to open required table stream '{}': {}",
                    required_table_name, e
                )
            });
            return Ok(false);
        }
    }

    // Confirmed Word 97+ DOC!
    sink.set_format_confirmed(
        "doc",
        "document",
        Some("cfb"),
        Verification::Structure,
        Inspection::Complete,
        "doc",
        &["doc", "dot"],
    );
    sink.push_evidence("cfb.fib_word97");

    Ok(true)
}

/// Verifies MS-DOC WordDocument stream and corresponding 0Table/1Table stream.
#[cfg(feature = "report")]
pub fn verify_cfb_doc<R: Read + std::io::Seek>(
    comp: &mut CompoundFile<R>,
    stream_path: &Path,
    word_stream_len: u64,
    table_0_path: Option<&Path>,
    table_1_path: Option<&Path>,
    budget_handle: &AtomicBool,
    report: &mut DetectionReport,
) -> Result<bool, DetectError> {
    verify_cfb_doc_into(
        comp,
        stream_path,
        word_stream_len,
        table_0_path,
        table_1_path,
        budget_handle,
        report,
    )
}
