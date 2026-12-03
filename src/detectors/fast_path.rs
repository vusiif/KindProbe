#[cfg(feature = "report")]
use super::archives::{probe_archive_signatures, ArchiveMatch};
use super::archives::{probe_archive_signatures_core, ArchiveMatchCore};
#[cfg(feature = "report")]
use super::cfb::detect_cfb;
use super::cfb::{detect_cfb_core, CFB_MAGIC};
#[cfg(all(feature = "report", feature = "full-detectors"))]
use super::databases::{probe_database_signatures, DatabaseMatch};
#[cfg(feature = "full-detectors")]
use super::databases::{probe_database_signatures_core, DatabaseMatchCore};
#[cfg(all(feature = "report", feature = "full-detectors"))]
use super::disks::{probe_disk_signatures, DiskMatch};
#[cfg(feature = "full-detectors")]
use super::disks::{probe_disk_signatures_core, DiskMatchCore};
#[cfg(all(feature = "report", feature = "full-detectors"))]
use super::ebooks::{probe_ebook_signatures, EbookMatch};
#[cfg(feature = "full-detectors")]
use super::ebooks::{probe_ebook_signatures_core, EbookMatchCore};
#[cfg(all(feature = "report", feature = "full-detectors"))]
use super::executables::{probe_executable_signatures, ExecutableMatch};
#[cfg(feature = "full-detectors")]
use super::executables::{probe_executable_signatures_core, ExecutableMatchCore};
#[cfg(all(feature = "report", feature = "full-detectors"))]
use super::fonts::{probe_font_signatures, FontMatch};
#[cfg(feature = "full-detectors")]
use super::fonts::{probe_font_signatures_core, FontMatchCore};
#[cfg(feature = "report")]
use super::media::{probe_media_signatures, MediaMatch};
use super::media::{probe_media_signatures_core, MediaMatchCore};
#[cfg(feature = "report")]
#[cfg(all(feature = "report", feature = "full-detectors"))]
use super::rules::probe_rule_by_format;
#[cfg(feature = "full-detectors")]
use super::rules::probe_rule_by_format_core;
#[cfg(feature = "report")]
use super::signatures::make_pdf_report;
use super::signatures::{make_pdf_core, PDF_SIGNATURE};
#[cfg(feature = "report")]
use super::zip_ooxml::detect_zip_ooxml;
use super::zip_ooxml::detect_zip_ooxml_core;
use crate::budget::{BudgetReader, DetectOptions};
use crate::extension::find_registered_format;
use crate::model::DetectionCore;
#[cfg(feature = "report")]
use crate::model::{DetectionReport, ExtensionStatus};
use std::borrow::Cow;
use std::io::{Read, Seek};

fn normalize_hint(options: &DetectOptions) -> Option<Cow<'_, str>> {
    match &options.extension_hint {
        Some(h) if !h.trim().is_empty() => {
            let trimmed = h.trim();
            if trimmed.bytes().any(|b| b.is_ascii_uppercase()) {
                Some(Cow::Owned(trimmed.to_ascii_lowercase()))
            } else {
                Some(Cow::Borrowed(trimmed))
            }
        }
        _ => None,
    }
}

fn is_container_fid(fid: &str) -> bool {
    matches!(
        fid,
        "zip"
            | "docx"
            | "xlsx"
            | "pptx"
            | "docm"
            | "xlsm"
            | "pptm"
            | "jar"
            | "apk"
            | "epub"
            | "odt"
            | "ods"
            | "odp"
            | "kmz"
            | "ipa"
            | "cfb"
            | "doc"
            | "xls"
            | "ppt"
            | "msi"
    )
}

fn is_zip_container_fid(fid: &str) -> bool {
    matches!(
        fid,
        "zip"
            | "docx"
            | "xlsx"
            | "pptx"
            | "docm"
            | "xlsm"
            | "pptm"
            | "jar"
            | "apk"
            | "epub"
            | "odt"
            | "ods"
            | "odp"
            | "kmz"
            | "ipa"
            | "aab"
            | "vsix"
            | "nupkg"
            | "whl"
            | "xpi"
            | "msix"
            | "npz"
    )
}

fn is_cfb_container_fid(fid: &str) -> bool {
    matches!(fid, "cfb" | "doc" | "xls" | "ppt" | "msi")
}

fn check_zip_or_cfb_core<R: Read + Seek>(
    reader: &mut BudgetReader<R>,
    header: &[u8],
    options: &DetectOptions,
    fid: &str,
) -> Result<Option<DetectionCore>, crate::model::DetectError> {
    if is_zip_container_fid(fid)
        && header.len() >= 4
        && (header.starts_with(b"PK\x03\x04") || header.starts_with(b"PK\x05\x06"))
    {
        let core = detect_zip_ooxml_core(reader, options)?;
        return Ok(Some(core));
    } else if is_cfb_container_fid(fid)
        && header.len() >= 8
        && header.starts_with(CFB_MAGIC)
    {
        let core = detect_cfb_core(reader, options)?;
        return Ok(Some(core));
    }
    Ok(None)
}

#[cfg(feature = "report")]
fn check_zip_or_cfb<R: Read + Seek>(
    reader: &mut BudgetReader<R>,
    header: &[u8],
    options: &DetectOptions,
    fid: &str,
) -> Result<Option<DetectionReport>, crate::model::DetectError> {
    if is_zip_container_fid(fid)
        && header.len() >= 4
        && (header.starts_with(b"PK\x03\x04") || header.starts_with(b"PK\x05\x06"))
    {
        let rep = detect_zip_ooxml(reader, options)?;
        return Ok(Some(rep));
    } else if is_cfb_container_fid(fid)
        && header.len() >= 8
        && header.starts_with(CFB_MAGIC)
    {
        let rep = detect_cfb(reader, options)?;
        return Ok(Some(rep));
    }
    Ok(None)
}

fn probe_by_fid_core(header: &[u8], fid: &str) -> Option<DetectionCore> {
    match fid {
        "png" => match super::images::png::probe_png(header) {
            super::images::png::PngProbeResult::Confirmed { has_ihdr } => {
                Some(super::images::png::make_png_core(has_ihdr))
            }
            _ => None,
        },
        "jpeg" => match super::images::jpeg::probe_jpeg(header) {
            super::images::jpeg::JpegProbeResult::Confirmed { has_segment } => {
                Some(super::images::jpeg::make_jpeg_core(has_segment))
            }
            _ => None,
        },
        "gif" => match super::images::gif::probe_gif(header) {
            super::images::gif::GifProbeResult::Confirmed { has_screen_desc } => {
                Some(super::images::gif::make_gif_core(has_screen_desc))
            }
            _ => None,
        },
        "7z" | "rar" | "tar.gz" | "svgz" | "gzip" | "bzip2" | "tar" | "xz" | "zstd" => {
            match probe_archive_signatures_core(header) {
                ArchiveMatchCore::Confirmed(c) => Some(c),
                _ => None,
            }
        }
        "mp4" | "mov" | "m4a" | "webm" | "mkv" | "wav" | "webp" | "avi" | "mp3" => {
            match probe_media_signatures_core(header) {
                MediaMatchCore::Confirmed(c) => Some(c),
                _ => None,
            }
        }
        #[cfg(feature = "full-detectors")]
        "elf" | "pe" | "wasm" | "macho" | "class" => match probe_executable_signatures_core(header)
        {
            ExecutableMatchCore::Confirmed(c) => Some(c),
            _ => None,
        },
        #[cfg(feature = "full-detectors")]
        "ttf" | "otf" | "woff" | "woff2" => match probe_font_signatures_core(header) {
            FontMatchCore::Confirmed(c) => Some(c),
            _ => None,
        },
        #[cfg(feature = "full-detectors")]
        "sqlite3" | "gpkg" | "pcap" | "pcapng" | "parquet" | "avro" => {
            match probe_database_signatures_core(header) {
                DatabaseMatchCore::Confirmed(c) => Some(c),
                _ => None,
            }
        }
        #[cfg(feature = "full-detectors")]
        "qcow2" | "vmdk" | "vhd" | "vhdx" | "iso" => match probe_disk_signatures_core(header) {
            DiskMatchCore::Confirmed(c) => Some(c),
            _ => None,
        },
        #[cfg(feature = "full-detectors")]
        "mobi" => match probe_ebook_signatures_core(header) {
            EbookMatchCore::Confirmed(c) => Some(c),
            _ => None,
        },
        // Text/config/source hints must not preempt binary signatures, ISO, or declarative rules.
        #[cfg(feature = "full-detectors")]
        _ => probe_rule_by_format_core(header, fid),
        #[cfg(not(feature = "full-detectors"))]
        _ => None,
    }
}

/// Zero-allocation fast path probe for streams, delegating only ZIP/CFB containers to full parsers.
pub fn probe_fast_path_core<R: Read + Seek>(
    reader: &mut BudgetReader<R>,
    header: &[u8],
    options: &DetectOptions,
) -> Result<Option<DetectionCore>, crate::model::DetectError> {
    let Some(hint) = normalize_hint(options) else {
        return Ok(None);
    };
    let fid = find_registered_format(&hint).unwrap_or(&hint);
    if is_container_fid(fid) {
        return check_zip_or_cfb_core(reader, header, options, fid);
    }
    if fid == "pdf" {
        // Only short-circuit PDF when %PDF- is anchored at byte 0; offset %PDF- must run full binary/container checks first.
        return Ok(if header.starts_with(PDF_SIGNATURE) {
            Some(make_pdf_core())
        } else {
            None
        });
    }
    if let Some(core) = probe_by_fid_core(header, fid) {
        if core.format_id == Some(fid) {
            return Ok(Some(core));
        }
    }
    Ok(None)
}

/// Optimistically validates whether the input stream matches the extension hint.
#[cfg(feature = "report")]
pub fn probe_fast_path<R: Read + Seek>(
    reader: &mut BudgetReader<R>,
    header: &[u8],
    options: &DetectOptions,
) -> Result<Option<DetectionReport>, crate::model::DetectError> {
    let Some(hint) = normalize_hint(options) else {
        return Ok(None);
    };
    let fid = find_registered_format(&hint).unwrap_or(&hint);
    if is_container_fid(fid) {
        return check_zip_or_cfb(reader, header, options, fid);
    }
    if fid == "pdf" {
        return Ok(if header.starts_with(PDF_SIGNATURE) {
            Some(make_pdf_report())
        } else {
            None
        });
    }
    if let Some(r) = probe_by_fid(header, fid) {
        if r.format_id.as_deref() == Some(fid) {
            return Ok(Some(r));
        }
    }
    Ok(None)
}

#[cfg(feature = "report")]
fn probe_by_fid(header: &[u8], fid: &str) -> Option<DetectionReport> {
    match fid {
        "png" => match super::images::png::probe_png(header) {
            super::images::png::PngProbeResult::Confirmed { has_ihdr } => {
                Some(super::images::png::make_png_report(has_ihdr))
            }
            _ => None,
        },
        "jpeg" => match super::images::jpeg::probe_jpeg(header) {
            super::images::jpeg::JpegProbeResult::Confirmed { has_segment } => {
                Some(super::images::jpeg::make_jpeg_report(has_segment))
            }
            _ => None,
        },
        "gif" => match super::images::gif::probe_gif(header) {
            super::images::gif::GifProbeResult::Confirmed { has_screen_desc } => {
                Some(super::images::gif::make_gif_report(has_screen_desc))
            }
            _ => None,
        },
        "7z" | "rar" | "tar.gz" | "svgz" | "gzip" | "bzip2" | "tar" | "xz" | "zstd" => {
            match probe_archive_signatures(header) {
                ArchiveMatch::Confirmed(r) => Some(*r),
                _ => None,
            }
        }
        "mp4" | "mov" | "m4a" | "webm" | "mkv" | "wav" | "webp" | "avi" | "mp3" => {
            match probe_media_signatures(header) {
                MediaMatch::Confirmed(r) => Some(*r),
                _ => None,
            }
        }
        #[cfg(feature = "full-detectors")]
        "elf" | "pe" | "wasm" | "macho" | "class" => match probe_executable_signatures(header) {
            ExecutableMatch::Confirmed(r) => Some(*r),
            _ => None,
        },
        #[cfg(feature = "full-detectors")]
        "ttf" | "otf" | "woff" | "woff2" => match probe_font_signatures(header) {
            FontMatch::Confirmed(r) => Some(*r),
            _ => None,
        },
        #[cfg(feature = "full-detectors")]
        "sqlite3" | "gpkg" | "pcap" | "pcapng" | "parquet" | "avro" => {
            match probe_database_signatures(header) {
                DatabaseMatch::Confirmed(r) => Some(*r),
                _ => None,
            }
        }
        #[cfg(feature = "full-detectors")]
        "qcow2" | "vmdk" | "vhd" | "vhdx" | "iso" => match probe_disk_signatures(header) {
            DiskMatch::Confirmed(r) => Some(*r),
            _ => None,
        },
        #[cfg(feature = "full-detectors")]
        "mobi" => match probe_ebook_signatures(header) {
            EbookMatch::Confirmed(r) => Some(*r),
            _ => None,
        },
        // Text/config/source hints must not preempt binary signatures, ISO, or declarative rules.
        #[cfg(feature = "full-detectors")]
        _ => probe_rule_by_format(header, fid),
        #[cfg(not(feature = "full-detectors"))]
        _ => None,
    }
}

/// Slice-only fast path probe returning a zero-allocation DetectionCore.
pub fn probe_fast_path_slice_core(
    header: &[u8],
    options: &DetectOptions,
) -> Result<Option<DetectionCore>, crate::model::DetectError> {
    let Some(hint) = normalize_hint(options) else {
        return Ok(None);
    };
    let fid = find_registered_format(&hint).unwrap_or(&hint);
    if is_container_fid(fid) {
        return Ok(None);
    }
    if fid == "pdf" {
        return Ok(if header.starts_with(PDF_SIGNATURE) {
            Some(make_pdf_core())
        } else {
            None
        });
    }
    if let Some(core) = probe_by_fid_core(header, fid) {
        if core.format_id == Some(fid) {
            return Ok(Some(core));
        }
    }
    Ok(None)
}

/// Slice-only fast path probe (skips container readers).
#[cfg(feature = "report")]
pub fn probe_fast_path_slice(
    header: &[u8],
    options: &DetectOptions,
) -> Result<Option<DetectionReport>, crate::model::DetectError> {
    match probe_fast_path_slice_core(header, options)? {
        Some(core) => Ok(Some(
            core.to_report(Default::default(), ExtensionStatus::Undetermined),
        )),
        None => Ok(None),
    }
}
