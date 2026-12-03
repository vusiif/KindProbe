use super::cfb::CFB_MAGIC;
#[cfg(feature = "full-detectors")]
use super::dmg::probe_dmg_slice_core;
#[cfg(feature = "report")]
use super::signatures::{probe_signatures, SignatureMatch};
use super::signatures::{probe_signatures_core, SignatureMatchCore};
#[cfg(feature = "report")]
use super::{truncated_report, truncated_slice_report};
#[cfg(feature = "full-detectors")]
use super::{can_probe_beyond_header, disks};
#[cfg(feature = "full-detectors")]
use super::text;
use super::{fast_path, truncated_candidate_str};
use crate::budget::DetectOptions;
use crate::model::{DetectError, DetectionCore};
#[cfg(feature = "report")]
use crate::model::{DetectionReport, DetectionStats, ExtensionStatus};

fn probe_non_container_header_core(
    header: &[u8],
    options: &DetectOptions,
) -> Result<Option<DetectionCore>, DetectError> {
    if header.is_empty() {
        return Ok(Some(DetectionCore::empty()));
    }

    if let Some(core) = fast_path::probe_fast_path_slice_core(header, options)? {
        return Ok(Some(core));
    }

    match probe_signatures_core(header) {
        SignatureMatchCore::Confirmed(core) => return Ok(Some(core)),
        SignatureMatchCore::Truncated(fmt) => {
            return Ok(Some(DetectionCore::truncated(truncated_candidate_str(fmt))));
        }
        SignatureMatchCore::None => (),
    }

    if (header.len() >= 2 && header.starts_with(b"PK")) && header.len() < 4 {
        return Ok(Some(DetectionCore::truncated("zip")));
    }

    if header.len() >= 2 && header.starts_with(&[0xD0, 0xCF]) && header.len() < 8 {
        return Ok(Some(DetectionCore::truncated("cfb")));
    }

    if (header.len() >= 4
        && (header.starts_with(b"PK\x03\x04") || header.starts_with(b"PK\x05\x06")))
        || (header.len() >= 8 && header.starts_with(CFB_MAGIC))
    {
        return Ok(None);
    }

    // Reuse bytes already in the initial header window before text or seeks.
    #[cfg(feature = "full-detectors")]
    if let Some(iso_core) = disks::probe_iso_buffer_core(header) {
        return Ok(Some(iso_core));
    }

    // Classify text/structured text from header before attempting out-of-window ISO/DMG seeks.
    #[cfg(feature = "full-detectors")]
    if let Some(core) = text::probe_text_core(header) {
        return Ok(Some(core));
    }

    Ok(None)
}

fn is_full_container_prefix(header: &[u8]) -> bool {
    (header.len() >= 4 && (header.starts_with(b"PK\x03\x04") || header.starts_with(b"PK\x05\x06")))
        || (header.len() >= 8 && header.starts_with(CFB_MAGIC))
}

#[cfg(feature = "report")]
fn probe_non_container_header_report(
    header: &[u8],
    options: &DetectOptions,
) -> Result<Option<DetectionReport>, DetectError> {
    if header.is_empty() {
        return Ok(Some(
            DetectionCore::empty().to_report(Default::default(), ExtensionStatus::Undetermined),
        ));
    }

    if let Some(mut rep) = fast_path::probe_fast_path_slice(header, options)? {
        rep.stats.source_bytes_read = header.len();
        return Ok(Some(rep));
    }

    match probe_signatures(header) {
        SignatureMatch::Confirmed(mut rep) => {
            rep.stats.source_bytes_read = header.len();
            return Ok(Some(*rep));
        }
        SignatureMatch::Truncated(fmt) => {
            return Ok(Some(truncated_report(fmt, header.len())));
        }
        SignatureMatch::None => (),
    }

    if (header.len() >= 2 && header.starts_with(b"PK")) && header.len() < 4 {
        return Ok(Some(truncated_slice_report("zip", header.len())));
    }

    if header.len() >= 2 && header.starts_with(&[0xD0, 0xCF]) && header.len() < 8 {
        return Ok(Some(truncated_slice_report("cfb", header.len())));
    }

    Ok(None)
}

pub fn detect_bytes_non_container_core(
    bytes: &[u8],
    options: &DetectOptions,
) -> Result<Option<DetectionCore>, DetectError> {
    let header_len = bytes
        .len()
        .min(options.initial_window_size)
        .min(options.max_source_bytes_read);
    let header = &bytes[..header_len];
    let header_is_eof = header_len == bytes.len();

    if let Some(core) = probe_non_container_header_core(header, options)? {
        return Ok(Some(core));
    }

    if is_full_container_prefix(header) {
        return Ok(None);
    }

    if header_is_eof {
        #[cfg(feature = "full-detectors")]
        if let Some(dmg_core) = probe_dmg_slice_core(header) {
            return Ok(Some(dmg_core));
        }
        return Ok(Some(DetectionCore::unknown()));
    }

    #[cfg(feature = "full-detectors")]
    {
        let mut bytes_read = header.len();
        if header.len() < (disks::iso::ISO_OFFSET as usize) + 6
            && can_probe_beyond_header(bytes_read, options.max_source_bytes_read, 6)
        {
            if bytes.len() >= (disks::iso::ISO_OFFSET as usize) + 6 {
                bytes_read = bytes_read.saturating_add(6);
            }
            if let Some(iso_core) = disks::probe_iso_buffer_core(bytes) {
                return Ok(Some(iso_core));
            }
        }

        if can_probe_beyond_header(bytes_read, options.max_source_bytes_read, 8) {
            if let Some(dmg_core) = probe_dmg_slice_core(bytes) {
                return Ok(Some(dmg_core));
            }
        }
    }

    let _ = bytes;
    Ok(Some(DetectionCore::unknown()))
}

/// Evaluates an in-memory buffer for non-container formats returning an owned DetectionReport.
/// Returns Ok(None) only if the input starts with a container signature (ZIP / CFB) and needs stream parsing.
#[cfg(feature = "report")]
pub fn detect_bytes_non_container(
    bytes: &[u8],
    options: &DetectOptions,
) -> Result<Option<DetectionReport>, DetectError> {
    let header_len = bytes
        .len()
        .min(options.initial_window_size)
        .min(options.max_source_bytes_read);
    let header = &bytes[..header_len];
    let header_is_eof = header_len == bytes.len();

    if let Some(rep) = probe_non_container_header_report(header, options)? {
        return Ok(Some(rep));
    }

    if is_full_container_prefix(header) {
        return Ok(None);
    }

    #[cfg(feature = "full-detectors")]
    if let disks::IsoMatch::Confirmed(mut rep) = disks::probe_iso_buffer(header) {
        rep.stats.source_bytes_read = header.len();
        return Ok(Some(*rep));
    }

    #[cfg(feature = "full-detectors")]
    if let Some(mut rep) = text::probe_text(header) {
        rep.stats.source_bytes_read = header.len();
        return Ok(Some(rep));
    }

    if header_is_eof {
        #[cfg(feature = "full-detectors")]
        if let Some(dmg_core) = probe_dmg_slice_core(header) {
            return Ok(Some(dmg_core.to_report(
                DetectionStats {
                    source_bytes_read: header.len(),
                    ..Default::default()
                },
                ExtensionStatus::Undetermined,
            )));
        }
        return Ok(Some(DetectionCore::unknown().to_report(
            DetectionStats {
                source_bytes_read: header.len(),
                ..Default::default()
            },
            ExtensionStatus::Undetermined,
        )));
    }

    #[cfg_attr(not(feature = "full-detectors"), allow(unused_mut))]
    let mut bytes_read = header.len();
    #[cfg_attr(not(feature = "full-detectors"), allow(unused_mut))]
    let mut seek_count = 0usize;
    #[cfg(feature = "full-detectors")]
    {
        if header.len() < (disks::iso::ISO_OFFSET as usize) + 6
            && can_probe_beyond_header(bytes_read, options.max_source_bytes_read, 6)
        {
            if bytes.len() >= (disks::iso::ISO_OFFSET as usize) + 6 {
                bytes_read = bytes_read.saturating_add(6);
            }
            seek_count = seek_count.saturating_add(1);
            if let disks::IsoMatch::Confirmed(mut rep) = disks::probe_iso_buffer(bytes) {
                rep.stats.source_bytes_read = bytes_read;
                rep.stats.seek_count = seek_count;
                return Ok(Some(*rep));
            }
        }

        if can_probe_beyond_header(bytes_read, options.max_source_bytes_read, 8) {
            if bytes.len() >= 512 {
                bytes_read = bytes_read.saturating_add(8);
            }
            seek_count = seek_count.saturating_add(1);
            if let Some(dmg_core) = probe_dmg_slice_core(bytes) {
                return Ok(Some(dmg_core.to_report(
                    DetectionStats {
                        source_bytes_read: bytes_read,
                        seek_count,
                        ..Default::default()
                    },
                    ExtensionStatus::Undetermined,
                )));
            }
        }
    }

    Ok(Some(DetectionCore::unknown().to_report(
        DetectionStats {
            source_bytes_read: bytes_read,
            seek_count,
            ..Default::default()
        },
        ExtensionStatus::Undetermined,
    )))
}

/// Direct in-memory slice detection returning zero-allocation DetectionCore.
/// Returns Ok(None) if the slice requires seekable container stream detection (ZIP, CFB, ISO).
pub fn detect_slice_non_container_core(
    header: &[u8],
    options: &DetectOptions,
) -> Result<Option<DetectionCore>, DetectError> {
    if header.len() >= options.initial_window_size {
        if header.is_empty() {
            return Ok(Some(DetectionCore::empty()));
        }
        if let Some(core) = fast_path::probe_fast_path_slice_core(header, options)? {
            return Ok(Some(core));
        }
        match probe_signatures_core(header) {
            SignatureMatchCore::Confirmed(core) => return Ok(Some(core)),
            SignatureMatchCore::Truncated(fmt) => {
                return Ok(Some(DetectionCore::truncated(truncated_candidate_str(fmt))));
            }
            SignatureMatchCore::None => (),
        }
        return Ok(None);
    }
    detect_bytes_non_container_core(header, options)
}

/// Direct in-memory slice detection for non-container formats.
/// Returns Ok(None) if the slice requires seekable container stream detection (ZIP, CFB, ISO).
#[cfg(feature = "report")]
pub fn detect_slice_non_container(
    header: &[u8],
    options: &DetectOptions,
) -> Result<Option<DetectionReport>, DetectError> {
    if let Some(rep) = probe_non_container_header_report(header, options)? {
        return Ok(Some(rep));
    }

    if is_full_container_prefix(header) || header.len() >= options.initial_window_size {
        return Ok(None);
    }

    #[cfg(feature = "full-detectors")]
    if let Some(mut rep) = text::probe_text(header) {
        rep.stats.source_bytes_read = header.len();
        return Ok(Some(rep));
    }

    Ok(Some(DetectionCore::unknown().to_report(
        DetectionStats {
            source_bytes_read: header.len(),
            ..Default::default()
        },
        ExtensionStatus::Undetermined,
    )))
}
