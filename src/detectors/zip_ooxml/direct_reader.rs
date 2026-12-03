use flate2::read::DeflateDecoder;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};
use zip::ZipArchive;

use crate::budget::{BudgetReader, DecompressLimitReader, DetectOptions};
use crate::detectors::DetectionSink;
use crate::model::{DetectError, Inspection};

use super::cd_check::ZipEntryMeta;
use super::opc::XmlWarning;
use super::ZipSink;

pub(super) struct XmlPartSpec<'a> {
    pub(super) entry_name: &'a str,
    pub(super) missing_code: &'static str,
    pub(super) missing_msg: &'static str,
    pub(super) xml_limit_msg: &'static str,
}

fn run_bounded_xml_reader<S: Read, T, F, Sink: DetectionSink>(
    stream: S,
    xml_limit_msg: &'static str,
    options: &DetectOptions,
    zip_sink: &mut ZipSink<'_, Sink>,
    parse_fn: F,
) -> Option<T>
where
    F: FnOnce(&mut dyn BufRead) -> Result<T, XmlWarning>,
{
    let remaining_total = options
        .max_total_decompressed_bytes
        .saturating_sub(zip_sink.decompressed_bytes);
    let allowed = options.max_single_decompressed_bytes.min(remaining_total);
    if allowed == 0 {
        zip_sink.sink.set_inspection(Inspection::Limited);
        zip_sink
            .sink
            .push_warning("budget.total_decompressed_exceeded", || {
                "Cumulative decompressed byte budget exceeded".to_string()
            });
        return None;
    }

    let mut limit_reader = DecompressLimitReader::new(stream, allowed);
    let result = {
        let mut buf_reader = BufReader::with_capacity(4096, &mut limit_reader);
        parse_fn(&mut buf_reader)
    };
    zip_sink.add_decompressed_bytes(limit_reader.bytes_read());

    if limit_reader.is_exceeded() {
        zip_sink.sink.set_inspection(Inspection::Limited);
        if zip_sink.decompressed_bytes >= options.max_total_decompressed_bytes {
            zip_sink
                .sink
                .push_warning("budget.total_decompressed_exceeded", || {
                    "Cumulative decompressed byte budget exceeded".to_string()
                });
        } else {
            zip_sink
                .sink
                .push_warning("budget.xml_output_exceeded", || xml_limit_msg.to_string());
        }
        return None;
    }

    match result {
        Ok(val) => Some(val),
        Err(warn) => {
            if warn.code == "ooxml.conflicting_relationships" {
                zip_sink.sink.set_inspection(Inspection::Ambiguous);
            }
            zip_sink.sink.push_warning(warn.code, || warn.message);
            None
        }
    }
}

pub(super) fn stream_zip_xml_bounded<R: Read + Seek, T, F, Sink: DetectionSink>(
    archive: &mut ZipArchive<&mut BudgetReader<R>>,
    spec: &XmlPartSpec<'_>,
    options: &DetectOptions,
    zip_sink: &mut ZipSink<'_, Sink>,
    parse_fn: F,
) -> Option<T>
where
    F: FnOnce(&mut dyn BufRead) -> Result<T, XmlWarning>,
{
    let entry = match archive.by_name(spec.entry_name) {
        Ok(e) => e,
        Err(_) => {
            zip_sink
                .sink
                .push_warning(spec.missing_code, || spec.missing_msg.to_string());
            return None;
        }
    };

    run_bounded_xml_reader(entry, spec.xml_limit_msg, options, zip_sink, parse_fn)
}

pub(super) enum DirectEntryOutcome<T> {
    Done(Option<T>),
    Fallback,
}

pub(super) enum DirectManifestOutcome {
    Done(super::apk_manifest::ApkManifestStatus),
    Fallback,
}

fn direct_deflate_decoder<R: Read>(stream: R, compressed_size: u32) -> DeflateDecoder<R> {
    // The input is capped at the member size, so the decoder cannot fill a larger buffer.
    let capacity = compressed_size.clamp(1, 32 * 1024) as usize;
    DeflateDecoder::new_with_buf(stream, vec![0; capacity])
}

pub(super) fn verify_apk_manifest_direct<R: Read + Seek, Sink: DetectionSink>(
    reader: &mut BudgetReader<R>,
    meta: &ZipEntryMeta,
    cd_offset: u64,
    options: &DetectOptions,
    zip_sink: &mut ZipSink<'_, Sink>,
) -> Result<DirectManifestOutcome, DetectError> {
    match position_at_direct_entry(reader, meta, cd_offset) {
        Ok(true) => {}
        Ok(false) => {
            if reader.is_budget_exceeded() {
                zip_sink.sink.set_inspection(Inspection::Limited);
                zip_sink.push_source_budget_warning_once();
                return Ok(DirectManifestOutcome::Done(
                    super::apk_manifest::ApkManifestStatus::BudgetExceeded,
                ));
            }
            return Ok(DirectManifestOutcome::Fallback);
        }
        Err(e) => {
            if reader.is_budget_exceeded() {
                zip_sink.sink.set_inspection(Inspection::Limited);
                zip_sink.push_source_budget_warning_once();
                return Ok(DirectManifestOutcome::Done(
                    super::apk_manifest::ApkManifestStatus::BudgetExceeded,
                ));
            }
            return Err(e);
        }
    }

    let compressed = (&mut *reader).take(meta.compressed_size as u64);
    let status = match meta.compression_method {
        0 => super::apk_manifest::verify_apk_manifest_stream_into(compressed, options, zip_sink),
        8 => super::apk_manifest::verify_apk_manifest_stream_into(
            direct_deflate_decoder(compressed, meta.compressed_size),
            options,
            zip_sink,
        ),
        _ => return Ok(DirectManifestOutcome::Fallback),
    };

    if status != super::apk_manifest::ApkManifestStatus::Valid && reader.is_budget_exceeded() {
        zip_sink.sink.set_inspection(Inspection::Limited);
        zip_sink.push_source_budget_warning_once();
        return Ok(DirectManifestOutcome::Done(
            super::apk_manifest::ApkManifestStatus::BudgetExceeded,
        ));
    }

    Ok(DirectManifestOutcome::Done(status))
}

fn position_at_direct_entry<R: Read + Seek>(
    reader: &mut BudgetReader<R>,
    meta: &ZipEntryMeta,
    cd_offset: u64,
) -> Result<bool, DetectError> {
    let lfh_off = meta.local_header_offset as u64;
    reader.seek(SeekFrom::Start(lfh_off))?;
    let mut lfh = [0u8; 30];
    if reader.read_exact(&mut lfh).is_err() {
        return Ok(false);
    }
    if &lfh[0..4] != b"PK\x03\x04" {
        return Ok(false);
    }
    let lfh_fn_len = u16::from_le_bytes([lfh[26], lfh[27]]) as u64;
    let lfh_extra_len = u16::from_le_bytes([lfh[28], lfh[29]]) as u64;
    let Some(data_offset) = lfh_off
        .checked_add(30)
        .and_then(|v| v.checked_add(lfh_fn_len))
        .and_then(|v| v.checked_add(lfh_extra_len))
    else {
        return Ok(false);
    };
    if cd_offset > 0 && data_offset.saturating_add(meta.compressed_size as u64) > cd_offset {
        return Ok(false);
    }
    reader.seek(SeekFrom::Start(data_offset))?;
    Ok(true)
}

pub(super) fn stream_direct_xml_bounded<R: Read + Seek, T, F, Sink: DetectionSink>(
    reader: &mut BudgetReader<R>,
    meta: &ZipEntryMeta,
    cd_offset: u64,
    xml_limit_msg: &'static str,
    options: &DetectOptions,
    zip_sink: &mut ZipSink<'_, Sink>,
    parse_fn: F,
) -> Result<DirectEntryOutcome<T>, DetectError>
where
    F: FnOnce(&mut dyn BufRead) -> Result<T, XmlWarning>,
{
    match position_at_direct_entry(reader, meta, cd_offset) {
        Ok(true) => {}
        Ok(false) => {
            if reader.is_budget_exceeded() {
                zip_sink.sink.set_inspection(Inspection::Limited);
                zip_sink.push_source_budget_warning_once();
                return Ok(DirectEntryOutcome::Done(None));
            }
            return Ok(DirectEntryOutcome::Fallback);
        }
        Err(e) => {
            if reader.is_budget_exceeded() {
                zip_sink.sink.set_inspection(Inspection::Limited);
                zip_sink.push_source_budget_warning_once();
                return Ok(DirectEntryOutcome::Done(None));
            }
            return Err(e);
        }
    }

    let compressed = (&mut *reader).take(meta.compressed_size as u64);
    let parsed = match meta.compression_method {
        0 => run_bounded_xml_reader(compressed, xml_limit_msg, options, zip_sink, parse_fn),
        8 => run_bounded_xml_reader(
            direct_deflate_decoder(compressed, meta.compressed_size),
            xml_limit_msg,
            options,
            zip_sink,
            parse_fn,
        ),
        _ => return Ok(DirectEntryOutcome::Fallback),
    };

    if parsed.is_none() && reader.is_budget_exceeded() {
        zip_sink.sink.set_inspection(Inspection::Limited);
        zip_sink.push_source_budget_warning_once();
    }

    Ok(DirectEntryOutcome::Done(parsed))
}

/// Reads up to `buf.len()` bytes of a ZIP entry directly from its verified Central Directory offset
/// without instantiating `ZipArchive`. Returns `Ok(None)` when direct reading cannot proceed
/// (encrypted, unsupported method, corrupt LFH, or budget exceeded — callers check `is_budget_exceeded()`).
pub(super) fn read_direct_entry_prefix<R: Read + Seek>(
    reader: &mut BudgetReader<R>,
    meta: &ZipEntryMeta,
    cd_offset: u64,
    buf: &mut [u8],
) -> Result<Option<usize>, DetectError> {
    match position_at_direct_entry(reader, meta, cd_offset) {
        Ok(true) => {}
        Ok(false) => return Ok(None),
        Err(e) => {
            if reader.is_budget_exceeded() {
                return Ok(None);
            }
            return Err(e);
        }
    }

    fn read_prefix<S: Read>(mut stream: S, buf: &mut [u8]) -> Option<usize> {
        let mut filled = 0;
        while filled < buf.len() {
            match stream.read(&mut buf[filled..]) {
                Ok(0) => break,
                Ok(n) => filled += n,
                Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => return None,
            }
        }
        Some(filled)
    }

    let compressed = (&mut *reader).take(meta.compressed_size as u64);
    let read_res = match meta.compression_method {
        0 => read_prefix(compressed, buf),
        8 => read_prefix(
            direct_deflate_decoder(compressed, meta.compressed_size),
            buf,
        ),
        _ => return Ok(None),
    };

    Ok(read_res)
}
