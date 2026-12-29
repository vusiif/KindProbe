use super::cfb::CFB_MAGIC;
use super::dmg::probe_dmg_slice_core;
use super::images::tga::{parse_tga_header, probe_tga_slice_core, TGA_FOOTER_MAGIC_LEN};
use super::models_bin::probe_binary_stl_slice_core;
use super::signatures::{
    probe_signatures, probe_signatures_core, SignatureMatch, SignatureMatchCore,
};
use super::{
    can_probe_beyond_header, disks, fast_path, text, truncated_candidate_str, truncated_report,
    truncated_slice_report,
};
use crate::budget::DetectOptions;
use crate::model::{DetectError, DetectionCore, DetectionReport, DetectionStats, ExtensionStatus};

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
    if let Some(iso_core) = disks::probe_iso_buffer_core(header) {
        return Ok(Some(iso_core));
    }

    // Classify text/structured text from header before attempting out-of-window ISO/DMG seeks.
    if let Some(core) = text::probe_text_core(header) {
        return Ok(Some(core));
    }

    Ok(None)
}

fn is_full_container_prefix(header: &[u8]) -> bool {
    (header.len() >= 4 && (header.starts_with(b"PK\x03\x04") || header.starts_with(b"PK\x05\x06")))
        || (header.len() >= 8 && header.starts_with(CFB_MAGIC))
}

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
        if let Some(dmg_core) = probe_dmg_slice_core(header) {
            return Ok(Some(dmg_core));
        }
        if let Some(tga_core) = probe_tga_slice_core(header) {
            return Ok(Some(tga_core));
        }
        if let Some(stl_core) = probe_binary_stl_slice_core(header) {
            return Ok(Some(stl_core));
        }
        return Ok(Some(DetectionCore::unknown()));
    }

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
        if bytes.len() >= 512 {
            bytes_read = bytes_read.saturating_add(8);
        }
        if let Some(dmg_core) = probe_dmg_slice_core(bytes) {
            return Ok(Some(dmg_core));
        }
    }

    if parse_tga_header(header).is_some()
        && can_probe_beyond_header(
            bytes_read,
            options.max_source_bytes_read,
            TGA_FOOTER_MAGIC_LEN,
        )
    {
        if let Some(tga_core) = probe_tga_slice_core(bytes) {
            return Ok(Some(tga_core));
        }
    }

    if header.len() >= 134 && can_probe_beyond_header(bytes_read, options.max_source_bytes_read, 0)
    {
        if let Some(stl_core) = probe_binary_stl_slice_core(bytes) {
            return Ok(Some(stl_core));
        }
    }

    Ok(Some(DetectionCore::unknown()))
}

/// Evaluates an in-memory buffer for non-container formats returning an owned DetectionReport.
/// Returns Ok(None) only if the input starts with a container signature (ZIP / CFB) and needs stream parsing.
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

    if let disks::IsoMatch::Confirmed(mut rep) = disks::probe_iso_buffer(header) {
        rep.stats.source_bytes_read = header.len();
        return Ok(Some(*rep));
    }

    if let Some(mut rep) = text::probe_text(header) {
        rep.stats.source_bytes_read = header.len();
        return Ok(Some(rep));
    }

    if header_is_eof {
        if let Some(dmg_core) = probe_dmg_slice_core(header) {
            return Ok(Some(dmg_core.to_report(
                DetectionStats {
                    source_bytes_read: header.len(),
                    ..Default::default()
                },
                ExtensionStatus::Undetermined,
            )));
        }
        if let Some(tga_core) = probe_tga_slice_core(header) {
            return Ok(Some(tga_core.to_report(
                DetectionStats {
                    source_bytes_read: header.len(),
                    ..Default::default()
                },
                ExtensionStatus::Undetermined,
            )));
        }
        if let Some(stl_core) = probe_binary_stl_slice_core(header) {
            return Ok(Some(stl_core.to_report(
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

    let mut bytes_read = header.len();
    let mut seek_count = 0usize;
    if header.len() < (disks::iso::ISO_OFFSET as usize) + 6
        && can_probe_beyond_header(bytes_read, options.max_source_bytes_read, 6)
    {
        if bytes.len() >= (disks::iso::ISO_OFFSET as usize) + 6 {
            bytes_read = bytes_read.saturating_add(6);
            seek_count = seek_count.saturating_add(1);
        }
        if let disks::IsoMatch::Confirmed(mut rep) = disks::probe_iso_buffer(bytes) {
            rep.stats.source_bytes_read = bytes_read;
            rep.stats.seek_count = seek_count;
            return Ok(Some(*rep));
        }
    }

    if can_probe_beyond_header(bytes_read, options.max_source_bytes_read, 8) {
        if bytes.len() >= 512 {
            bytes_read = bytes_read.saturating_add(8);
            seek_count = seek_count.saturating_add(1);
        }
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

    if parse_tga_header(header).is_some()
        && can_probe_beyond_header(
            bytes_read,
            options.max_source_bytes_read,
            TGA_FOOTER_MAGIC_LEN,
        )
    {
        if bytes.len() >= TGA_FOOTER_MAGIC_LEN {
            bytes_read = bytes_read.saturating_add(TGA_FOOTER_MAGIC_LEN);
            seek_count = seek_count.saturating_add(1);
        }
        if let Some(tga_core) = probe_tga_slice_core(bytes) {
            return Ok(Some(tga_core.to_report(
                DetectionStats {
                    source_bytes_read: bytes_read,
                    seek_count,
                    ..Default::default()
                },
                ExtensionStatus::Undetermined,
            )));
        }
    }

    if header.len() >= 134 && can_probe_beyond_header(bytes_read, options.max_source_bytes_read, 0)
    {
        if let Some(stl_core) = probe_binary_stl_slice_core(bytes) {
            seek_count = seek_count.saturating_add(1);
            return Ok(Some(stl_core.to_report(
                DetectionStats {
                    source_bytes_read: bytes_read,
                    seek_count,
                    ..Default::default()
                },
                ExtensionStatus::Undetermined,
            )));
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
