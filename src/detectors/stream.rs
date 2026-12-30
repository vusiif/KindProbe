use std::io::{Read, Seek, SeekFrom};

use super::cfb::{detect_cfb_with_header, CFB_MAGIC};
use super::dmg::{probe_dmg_header_at_exact_eof, probe_dmg_stream_core};
use super::fast_path::{
    probe_fast_path_core_with_eof, probe_fast_path_with_eof, FastPathCoreOutcome,
};
use super::images::tga::{
    parse_tga_header, probe_tga_header_at_exact_eof, probe_tga_stream_core, TGA_FOOTER_MAGIC_LEN,
};
use super::models_bin::probe_binary_stl_stream_core;
use super::signatures::{
    probe_signatures, probe_signatures_core, SignatureMatch, SignatureMatchCore,
};
use super::zip_ooxml::detect_zip_ooxml_with_header;
use super::{
    can_probe_beyond_header, disks, text, truncated_candidate_str, truncated_report,
    truncated_slice_report,
};
use crate::budget::{BudgetReader, DetectOptions};
use crate::model::{
    DetectError, DetectionCore, DetectionReport, ExtensionStatus, Identification, Inspection,
    Verification, WarningItem,
};

enum HeaderReadOutcome {
    Ready {
        total_read: usize,
        reached_eof: bool,
    },
    BudgetExceeded,
}

fn read_stream_header<R: Read + Seek>(
    reader: &mut BudgetReader<R>,
    header_buf: &mut [u8],
    options: &DetectOptions,
    rewind_header: bool,
    known_file_len: Option<u64>,
) -> Result<HeaderReadOutcome, DetectError> {
    let mut total_read = 0;
    let mut reached_eof = false;
    if header_buf.is_empty() {
        if known_file_len == Some(0) {
            reached_eof = true;
        } else if options.max_source_bytes_read > 0 {
            let mut probe = [0u8; 1];
            match reader.read(&mut probe) {
                Ok(0) => reached_eof = true,
                Ok(_) => {}
                Err(e) => {
                    if reader.is_budget_exceeded() {
                        return Ok(HeaderReadOutcome::BudgetExceeded);
                    }
                    return Err(DetectError::Io(e));
                }
            }
        }
    }
    while total_read < header_buf.len() {
        match reader.read(&mut header_buf[total_read..]) {
            Ok(0) => {
                reached_eof = true;
                break;
            }
            Ok(bytes) => {
                total_read += bytes;
                if let Some(len) = known_file_len {
                    if total_read > 0 && (total_read as u64) == len && total_read < header_buf.len()
                    {
                        reached_eof = true;
                        break;
                    }
                }
            }
            Err(e) => {
                if reader.is_budget_exceeded() {
                    return Ok(HeaderReadOutcome::BudgetExceeded);
                }
                return Err(DetectError::Io(e));
            }
        }
    }

    if !reached_eof
        && options.max_source_bytes_read < options.initial_window_size
        && total_read == options.max_source_bytes_read
    {
        let mut probe = [0u8; 1];
        match reader.read(&mut probe) {
            Ok(0) => reached_eof = true,
            Ok(_) => {}
            Err(e) => {
                if reader.is_budget_exceeded() {
                    return Ok(HeaderReadOutcome::BudgetExceeded);
                }
                return Err(DetectError::Io(e));
            }
        }
    }

    if rewind_header {
        if let Err(e) = reader.seek(SeekFrom::Start(0)) {
            if reader.is_budget_exceeded() {
                return Ok(HeaderReadOutcome::BudgetExceeded);
            }
            return Err(DetectError::Io(e));
        }
    }

    Ok(HeaderReadOutcome::Ready {
        total_read,
        reached_eof,
    })
}

/// Zero-allocation stream detector returning DetectionCore directly for all non-ZIP/non-CFB formats.
pub fn detect_stream_core<R: Read + Seek>(
    reader: &mut BudgetReader<R>,
    options: &DetectOptions,
) -> Result<DetectionCore, DetectError> {
    detect_stream_core_with_header(reader, options, |_, core, _, _| Ok(core))
}

pub(crate) fn detect_stream_core_with_header<R: Read + Seek, T>(
    reader: &mut BudgetReader<R>,
    options: &DetectOptions,
    finish: impl FnOnce(&mut BudgetReader<R>, DetectionCore, &[u8], bool) -> Result<T, DetectError>,
) -> Result<T, DetectError> {
    detect_stream_core_with_header_opts(reader, options, true, None, finish)
}

pub(crate) fn detect_stream_core_with_header_opts<R: Read + Seek, T>(
    reader: &mut BudgetReader<R>,
    options: &DetectOptions,
    rewind_header: bool,
    known_file_len: Option<u64>,
    finish: impl FnOnce(&mut BudgetReader<R>, DetectionCore, &[u8], bool) -> Result<T, DetectError>,
) -> Result<T, DetectError> {
    let header_cap = options
        .initial_window_size
        .min(options.max_source_bytes_read);
    let mut stack_buf = [0u8; 4096];
    let mut heap_buf;
    let header_buf: &mut [u8] = if header_cap <= 4096 {
        &mut stack_buf[..header_cap]
    } else {
        heap_buf = vec![0u8; header_cap];
        &mut heap_buf[..]
    };

    let (total_read, reached_eof) =
        match read_stream_header(reader, header_buf, options, rewind_header, known_file_len)? {
            HeaderReadOutcome::Ready {
                total_read,
                reached_eof,
            } => (total_read, reached_eof),
            HeaderReadOutcome::BudgetExceeded => {
                return finish(reader, DetectionCore::budget_exceeded(), &[], false);
            }
        };
    let header = &header_buf[..total_read];
    let core = probe_stream_core(reader, header, reached_eof, options)?;
    finish(reader, core, header, reached_eof)
}

fn probe_stream_core<R: Read + Seek>(
    reader: &mut BudgetReader<R>,
    header: &[u8],
    reached_eof: bool,
    options: &DetectOptions,
) -> Result<DetectionCore, DetectError> {
    if header.is_empty() {
        return Ok(if reached_eof {
            DetectionCore::empty()
        } else {
            DetectionCore::unknown()
        });
    }

    match probe_fast_path_core_with_eof(reader, header, reached_eof, options)? {
        FastPathCoreOutcome::Core(core) => return Ok(core),
        FastPathCoreOutcome::Report(rep) => return Ok(DetectionCore::from_report(&rep)),
        FastPathCoreOutcome::None => (),
    }

    match probe_signatures_core(header) {
        SignatureMatchCore::Confirmed(core) => return Ok(core),
        SignatureMatchCore::Truncated(fmt) => {
            return Ok(DetectionCore::truncated(truncated_candidate_str(fmt)));
        }
        SignatureMatchCore::None => (),
    }

    if header.len() >= 4 && (header.starts_with(b"PK\x03\x04") || header.starts_with(b"PK\x05\x06"))
    {
        let rep = detect_zip_ooxml_with_header(reader, header, reached_eof, options)?;
        return Ok(DetectionCore::from_report(&rep));
    } else if (header.len() >= 2 && header.starts_with(b"PK")) && header.len() < 4 {
        return Ok(DetectionCore::truncated("zip"));
    }

    if header.len() >= 8 && header.starts_with(CFB_MAGIC) {
        let rep = detect_cfb_with_header(reader, header, reached_eof, options)?;
        return Ok(DetectionCore::from_report(&rep));
    } else if header.len() >= 2 && header.starts_with(&[0xD0, 0xCF]) && header.len() < 8 {
        return Ok(DetectionCore::truncated("cfb"));
    }

    if let Some(iso_core) = disks::probe_iso_buffer_core(header) {
        return Ok(iso_core);
    }

    if let Some(core) = text::probe_text_core(header) {
        return Ok(core);
    }

    if let Some(dmg_core) = probe_dmg_header_at_exact_eof(reader, header, reached_eof)? {
        return Ok(dmg_core);
    }

    if let Some(tga_core) = probe_tga_header_at_exact_eof(reader, header, reached_eof)? {
        return Ok(tga_core);
    }

    if !reached_eof {
        if header.len() < (disks::iso::ISO_OFFSET as usize) + 6
            && can_probe_beyond_header(reader.total_read_bytes(), options.max_source_bytes_read, 6)
        {
            if let Some(core) = disks::probe_iso_stream_core(reader) {
                return Ok(core);
            }
        }

        if can_probe_beyond_header(reader.total_read_bytes(), options.max_source_bytes_read, 8) {
            if let Some(dmg_core) = probe_dmg_stream_core(reader) {
                return Ok(dmg_core);
            }
        }

        if parse_tga_header(header).is_some()
            && can_probe_beyond_header(
                reader.total_read_bytes(),
                options.max_source_bytes_read,
                TGA_FOOTER_MAGIC_LEN,
            )
        {
            if let Some(tga_core) = probe_tga_stream_core(reader, header) {
                return Ok(tga_core);
            }
        }
    }

    if let Some(stl_core) = probe_binary_stl_stream_core(reader, header, reached_eof)? {
        return Ok(stl_core);
    }

    Ok(DetectionCore::unknown())
}

pub fn detect_stream<R: Read + Seek>(
    reader: &mut BudgetReader<R>,
    options: &DetectOptions,
) -> Result<DetectionReport, DetectError> {
    detect_stream_opts(reader, options, true, None)
}

pub(crate) fn detect_stream_opts<R: Read + Seek>(
    reader: &mut BudgetReader<R>,
    options: &DetectOptions,
    rewind_header: bool,
    known_file_len: Option<u64>,
) -> Result<DetectionReport, DetectError> {
    // Clamp header allocation to the readable budget ceiling (stack buffer up to 4 KiB)
    let header_cap = options
        .initial_window_size
        .min(options.max_source_bytes_read);
    let mut stack_buf = [0u8; 4096];
    let mut heap_buf;
    let header_buf: &mut [u8] = if header_cap <= 4096 {
        &mut stack_buf[..header_cap]
    } else {
        heap_buf = vec![0u8; header_cap];
        &mut heap_buf[..]
    };
    let (total_read, reached_eof) =
        match read_stream_header(reader, header_buf, options, rewind_header, known_file_len)? {
            HeaderReadOutcome::Ready {
                total_read,
                reached_eof,
            } => (total_read, reached_eof),
            HeaderReadOutcome::BudgetExceeded => {
                return Ok(DetectionCore::budget_exceeded()
                    .to_report(Default::default(), ExtensionStatus::Undetermined));
            }
        };
    let header = &header_buf[..total_read];

    if header.is_empty() {
        let core = if reached_eof {
            DetectionCore::empty()
        } else {
            DetectionCore::unknown()
        };
        return Ok(core.to_report(Default::default(), ExtensionStatus::Undetermined));
    }

    if let Some(rep) = probe_fast_path_with_eof(reader, header, reached_eof, options)? {
        return Ok(rep);
    }

    match probe_signatures(header) {
        SignatureMatch::Confirmed(rep) => return Ok(*rep),
        SignatureMatch::Truncated(fmt) => return Ok(truncated_report(fmt, 0)),
        SignatureMatch::None => (),
    }

    if header.len() >= 4 && (header.starts_with(b"PK\x03\x04") || header.starts_with(b"PK\x05\x06"))
    {
        return detect_zip_ooxml_with_header(reader, header, reached_eof, options);
    } else if (header.len() >= 2 && header.starts_with(b"PK")) && header.len() < 4 {
        return Ok(truncated_slice_report("zip", 0));
    }

    if header.len() >= 8 && header.starts_with(CFB_MAGIC) {
        return detect_cfb_with_header(reader, header, reached_eof, options);
    } else if header.len() >= 2 && header.starts_with(&[0xD0, 0xCF]) && header.len() < 8 {
        return Ok(truncated_slice_report("cfb", 0));
    }

    if let Some(rep) = disks::probe_iso_buffer(header).into_report() {
        return Ok(rep);
    }

    if let Some(rep) = text::probe_text(header) {
        return Ok(rep);
    }

    if let Some(dmg_core) = probe_dmg_header_at_exact_eof(reader, header, reached_eof)? {
        return Ok(dmg_core.to_report(Default::default(), ExtensionStatus::Undetermined));
    }

    if let Some(tga_core) = probe_tga_header_at_exact_eof(reader, header, reached_eof)? {
        return Ok(tga_core.to_report(Default::default(), ExtensionStatus::Undetermined));
    }

    if !reached_eof {
        if header.len() < (disks::iso::ISO_OFFSET as usize) + 6
            && can_probe_beyond_header(reader.total_read_bytes(), options.max_source_bytes_read, 6)
        {
            if let Some(rep) = disks::probe_iso_stream(reader) {
                return Ok(rep);
            }
        }

        if can_probe_beyond_header(reader.total_read_bytes(), options.max_source_bytes_read, 8) {
            if let Some(dmg_core) = probe_dmg_stream_core(reader) {
                return Ok(dmg_core.to_report(Default::default(), ExtensionStatus::Undetermined));
            }
        }

        if parse_tga_header(header).is_some()
            && can_probe_beyond_header(
                reader.total_read_bytes(),
                options.max_source_bytes_read,
                TGA_FOOTER_MAGIC_LEN,
            )
        {
            if let Some(tga_core) = probe_tga_stream_core(reader, header) {
                return Ok(tga_core.to_report(Default::default(), ExtensionStatus::Undetermined));
            }
        }
    }

    if let Some(stl_core) = probe_binary_stl_stream_core(reader, header, reached_eof)? {
        return Ok(stl_core.to_report(Default::default(), ExtensionStatus::Undetermined));
    }

    Ok(DetectionReport {
        schema_version: 1,
        format_id: None,
        category: "unknown".to_string(),
        container_id: None,
        identification: Identification::Unknown,
        verification: Verification::None,
        inspection: Inspection::Complete,
        recommended_extension: None,
        accepted_extensions: Vec::new(),
        extension_status: ExtensionStatus::Undetermined,
        evidence: Vec::new(),
        warnings: vec![WarningItem::new(
            "format.unknown",
            "No matching signature or structural evidence found",
        )],
        stats: Default::default(),
        candidates: None,
    })
}
