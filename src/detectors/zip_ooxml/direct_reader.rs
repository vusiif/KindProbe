use flate2::read::DeflateDecoder;
use flate2::{Decompress, FlushDecompress, Status};
use std::io::{self, BufRead, Read, Seek, SeekFrom};
use zip::ZipArchive;

use crate::budget::{BudgetReader, DecompressLimitReader, DetectOptions};
use crate::model::{DetectError, DetectionReport, Inspection, WarningItem};

use super::cd_check::ZipEntryMeta;

const SMALL_COMPRESSED_STACK_CAP: usize = 4096;

/// Stack-backed `BufRead` avoiding a 4 KiB heap `BufReader` allocation per XML part.
struct StackBufReader<'a, R> {
    inner: R,
    buf: &'a mut [u8; 4096],
    pos: usize,
    cap: usize,
}

impl<'a, R: Read> StackBufReader<'a, R> {
    fn new(inner: R, buf: &'a mut [u8; 4096]) -> Self {
        Self {
            inner,
            buf,
            pos: 0,
            cap: 0,
        }
    }
}

impl<R: Read> Read for StackBufReader<'_, R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let avail = self.fill_buf()?;
        let n = avail.len().min(out.len());
        out[..n].copy_from_slice(&avail[..n]);
        self.consume(n);
        Ok(n)
    }
}

impl<R: Read> BufRead for StackBufReader<'_, R> {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        if self.pos >= self.cap {
            self.pos = 0;
            self.cap = self.inner.read(&mut self.buf[..])?;
        }
        Ok(&self.buf[self.pos..self.cap])
    }

    fn consume(&mut self, amt: usize) {
        self.pos = (self.pos + amt).min(self.cap);
    }
}

/// Reusable scratch state across multiple OOXML XML parts (`_rels/.rels`, `[Content_Types].xml`,
/// main document part) so the 32 KiB `flate2::Decompress` state is allocated at most once per file.
pub(super) struct DirectXmlScratch {
    cd_offset: u64,
    decompress: Option<Decompress>,
    xml_buf: [u8; 4096],
}

impl DirectXmlScratch {
    pub(super) fn new(cd_offset: u64) -> Self {
        Self {
            cd_offset,
            decompress: None,
            xml_buf: [0u8; 4096],
        }
    }
}

struct SliceDeflateReader<'a> {
    input: &'a [u8],
    decomp: &'a mut Decompress,
    eof: bool,
}

impl<'a> SliceDeflateReader<'a> {
    fn new(input: &'a [u8], decomp: &'a mut Decompress) -> Self {
        Self {
            input,
            decomp,
            eof: false,
        }
    }
}

impl Read for SliceDeflateReader<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.eof || out.is_empty() {
            return Ok(0);
        }
        loop {
            let before_in = self.decomp.total_in();
            let before_out = self.decomp.total_out();
            let status = self
                .decomp
                .decompress(self.input, out, FlushDecompress::None)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            let consumed = (self.decomp.total_in() - before_in) as usize;
            let produced = (self.decomp.total_out() - before_out) as usize;
            self.input = &self.input[consumed..];
            if status == Status::StreamEnd {
                self.eof = true;
                return Ok(produced);
            }
            if produced > 0 {
                return Ok(produced);
            }
            if consumed == 0 {
                if self.input.is_empty() {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated deflate stream",
                    ));
                }
                return Ok(0);
            }
        }
    }
}

pub(super) struct XmlPartSpec<'a> {
    pub(super) entry_name: &'a str,
    pub(super) missing_code: &'static str,
    pub(super) missing_msg: &'static str,
    pub(super) xml_limit_msg: &'static str,
}

fn run_bounded_xml_reader_with_buf<S: Read, T, F>(
    stream: S,
    xml_buf: &mut [u8; 4096],
    xml_limit_msg: &'static str,
    options: &DetectOptions,
    report: &mut DetectionReport,
    parse_fn: F,
) -> Option<T>
where
    F: FnOnce(&mut dyn BufRead) -> Result<T, WarningItem>,
{
    let remaining_total = options
        .max_total_decompressed_bytes
        .saturating_sub(report.stats.decompressed_bytes);
    let allowed = options.max_single_decompressed_bytes.min(remaining_total);
    if allowed == 0 {
        report.inspection = Inspection::Limited;
        report.warnings.push(WarningItem::new(
            "budget.total_decompressed_exceeded",
            "Cumulative decompressed byte budget exceeded",
        ));
        return None;
    }

    let mut limit_reader = DecompressLimitReader::new(stream, allowed);
    let result = {
        let mut buf_reader = StackBufReader::new(&mut limit_reader, xml_buf);
        parse_fn(&mut buf_reader)
    };
    report.stats.decompressed_bytes += limit_reader.bytes_read();

    if limit_reader.is_exceeded() {
        report.inspection = Inspection::Limited;
        if report.stats.decompressed_bytes >= options.max_total_decompressed_bytes {
            report.warnings.push(WarningItem::new(
                "budget.total_decompressed_exceeded",
                "Cumulative decompressed byte budget exceeded",
            ));
        } else {
            report.warnings.push(WarningItem::new(
                "budget.xml_output_exceeded",
                xml_limit_msg,
            ));
        }
        return None;
    }

    match result {
        Ok(val) => Some(val),
        Err(warn) => {
            if warn.code == "ooxml.conflicting_relationships" {
                report.inspection = Inspection::Ambiguous;
            }
            report.warnings.push(warn);
            None
        }
    }
}

pub(super) fn stream_zip_xml_bounded<R: Read + Seek, T, F>(
    archive: &mut ZipArchive<&mut BudgetReader<R>>,
    spec: &XmlPartSpec<'_>,
    options: &DetectOptions,
    report: &mut DetectionReport,
    parse_fn: F,
) -> Option<T>
where
    F: FnOnce(&mut dyn BufRead) -> Result<T, WarningItem>,
{
    let entry = match archive.by_name(spec.entry_name) {
        Ok(e) => e,
        Err(_) => {
            report
                .warnings
                .push(WarningItem::new(spec.missing_code, spec.missing_msg));
            return None;
        }
    };

    let mut xml_buf = [0u8; 4096];
    run_bounded_xml_reader_with_buf(
        entry,
        &mut xml_buf,
        spec.xml_limit_msg,
        options,
        report,
        parse_fn,
    )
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

pub(super) fn verify_apk_manifest_direct<R: Read + Seek>(
    reader: &mut BudgetReader<R>,
    meta: &ZipEntryMeta,
    cd_offset: u64,
    options: &DetectOptions,
    report: &mut DetectionReport,
) -> Result<DirectManifestOutcome, DetectError> {
    match position_at_direct_entry(reader, meta, cd_offset) {
        Ok(true) => {}
        Ok(false) => {
            if reader.is_budget_exceeded() {
                report.inspection = Inspection::Limited;
                report.warnings.push(WarningItem::new(
                    "budget.source_read_exceeded",
                    "Total source read budget exceeded during detection",
                ));
                return Ok(DirectManifestOutcome::Done(
                    super::apk_manifest::ApkManifestStatus::BudgetExceeded,
                ));
            }
            return Ok(DirectManifestOutcome::Fallback);
        }
        Err(e) => {
            if reader.is_budget_exceeded() {
                report.inspection = Inspection::Limited;
                report.warnings.push(WarningItem::new(
                    "budget.source_read_exceeded",
                    "Total source read budget exceeded during detection",
                ));
                return Ok(DirectManifestOutcome::Done(
                    super::apk_manifest::ApkManifestStatus::BudgetExceeded,
                ));
            }
            return Err(e);
        }
    }

    let compressed = (&mut *reader).take(meta.compressed_size as u64);
    let status = match meta.compression_method {
        0 => super::apk_manifest::verify_apk_manifest_stream(compressed, options, report),
        8 => super::apk_manifest::verify_apk_manifest_stream(
            direct_deflate_decoder(compressed, meta.compressed_size),
            options,
            report,
        ),
        _ => return Ok(DirectManifestOutcome::Fallback),
    };

    if status != super::apk_manifest::ApkManifestStatus::Valid && reader.is_budget_exceeded() {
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

impl DirectXmlScratch {
    pub(super) fn stream_xml_bounded<R: Read + Seek, T, F>(
        &mut self,
        reader: &mut BudgetReader<R>,
        meta: &ZipEntryMeta,
        xml_limit_msg: &'static str,
        options: &DetectOptions,
        report: &mut DetectionReport,
        parse_fn: F,
    ) -> Result<DirectEntryOutcome<T>, DetectError>
    where
        F: FnOnce(&mut dyn BufRead) -> Result<T, WarningItem>,
    {
        match position_at_direct_entry(reader, meta, self.cd_offset) {
            Ok(true) => {}
            Ok(false) => {
                if reader.is_budget_exceeded() {
                    report.inspection = Inspection::Limited;
                    report.warnings.push(WarningItem::new(
                        "budget.source_read_exceeded",
                        "Total source read budget exceeded during detection",
                    ));
                    return Ok(DirectEntryOutcome::Done(None));
                }
                return Ok(DirectEntryOutcome::Fallback);
            }
            Err(e) => {
                if reader.is_budget_exceeded() {
                    report.inspection = Inspection::Limited;
                    report.warnings.push(WarningItem::new(
                        "budget.source_read_exceeded",
                        "Total source read budget exceeded during detection",
                    ));
                    return Ok(DirectEntryOutcome::Done(None));
                }
                return Err(e);
            }
        }

        let comp_len = meta.compressed_size as usize;
        let parsed = match meta.compression_method {
            0 => {
                let compressed = (&mut *reader).take(meta.compressed_size as u64);
                run_bounded_xml_reader_with_buf(
                    compressed,
                    &mut self.xml_buf,
                    xml_limit_msg,
                    options,
                    report,
                    parse_fn,
                )
            }
            8 if comp_len <= SMALL_COMPRESSED_STACK_CAP => {
                let mut comp_stack = [0u8; SMALL_COMPRESSED_STACK_CAP];
                let slice = &mut comp_stack[..comp_len];
                if let Err(e) = reader.read_exact(slice) {
                    if reader.is_budget_exceeded() {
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
                        return Ok(DirectEntryOutcome::Done(None));
                    }
                    if e.kind() == io::ErrorKind::UnexpectedEof {
                        return Ok(DirectEntryOutcome::Fallback);
                    }
                    return Err(DetectError::Io(e));
                }
                let DirectXmlScratch {
                    decompress,
                    xml_buf,
                    ..
                } = self;
                let decomp = match decompress {
                    Some(d) => {
                        d.reset(false);
                        d
                    }
                    None => decompress.insert(Decompress::new(false)),
                };
                let inflate = SliceDeflateReader::new(slice, decomp);
                run_bounded_xml_reader_with_buf(
                    inflate,
                    xml_buf,
                    xml_limit_msg,
                    options,
                    report,
                    parse_fn,
                )
            }
            8 => {
                let compressed = (&mut *reader).take(meta.compressed_size as u64);
                run_bounded_xml_reader_with_buf(
                    direct_deflate_decoder(compressed, meta.compressed_size),
                    &mut self.xml_buf,
                    xml_limit_msg,
                    options,
                    report,
                    parse_fn,
                )
            }
            _ => return Ok(DirectEntryOutcome::Fallback),
        };

        if parsed.is_none() && reader.is_budget_exceeded() {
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

        Ok(DirectEntryOutcome::Done(parsed))
    }
}
