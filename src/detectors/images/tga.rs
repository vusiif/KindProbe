use std::io::{Read, Seek, SeekFrom};

use crate::budget::BudgetReader;
use crate::model::{DetectError, DetectionCore, Identification, Inspection, Verification};

pub const TGA_FOOTER_MAGIC: &[u8] = b"TRUEVISION-XFILE.\0";
pub const TGA_FOOTER_MAGIC_LEN: usize = 18;
const TGA_HEADER_LEN: usize = 18;
const TGA_V2_FOOTER_LEN: usize = 26;

#[derive(Debug, Clone, Copy)]
pub(crate) struct TgaHeader {
    pub id_len: usize,
    pub color_map_type: u8,
    pub image_type: u8,
    pub color_map_len: u16,
    pub color_map_depth: u8,
    pub width: u16,
    pub height: u16,
    pub pixel_depth: u8,
}

impl TgaHeader {
    fn expected_uncompressed_len(&self) -> Option<u64> {
        if !matches!(self.image_type, 1..=3) {
            return None;
        }
        if self.width < 2 && self.height < 2 {
            return None;
        }
        let cm_bytes = if self.color_map_type == 1 {
            let entry_bytes = u64::from(self.color_map_depth).div_ceil(8);
            u64::from(self.color_map_len).checked_mul(entry_bytes)?
        } else {
            0
        };
        let pixel_bytes = u64::from(self.pixel_depth).div_ceil(8);
        let pixels = u64::from(self.width).checked_mul(u64::from(self.height))?;
        let image_bytes = pixels.checked_mul(pixel_bytes)?;
        (TGA_HEADER_LEN as u64)
            .checked_add(self.id_len as u64)?
            .checked_add(cm_bytes)?
            .checked_add(image_bytes)
    }
}

pub(crate) fn parse_tga_header(header: &[u8]) -> Option<TgaHeader> {
    if header.len() < TGA_HEADER_LEN {
        return None;
    }

    let id_len = header[0] as usize;
    let color_map_type = header[1];
    let image_type = header[2];
    let color_map_origin = u16::from_le_bytes([header[3], header[4]]);
    let color_map_len = u16::from_le_bytes([header[5], header[6]]);
    let color_map_depth = header[7];
    let width = u16::from_le_bytes([header[12], header[13]]);
    let height = u16::from_le_bytes([header[14], header[15]]);
    let pixel_depth = header[16];
    let descriptor = header[17];

    if color_map_type > 1 {
        return None;
    }
    if !matches!(image_type, 1..=3 | 9..=11) {
        return None;
    }
    if color_map_type == 0 {
        if matches!(image_type, 1 | 9)
            || color_map_origin != 0
            || color_map_len != 0
            || color_map_depth != 0
        {
            return None;
        }
    } else if color_map_len == 0 || !matches!(color_map_depth, 15 | 16 | 24 | 32) {
        return None;
    }

    if width == 0 || height == 0 {
        return None;
    }

    let valid_depth = match image_type {
        1 | 9 => matches!(pixel_depth, 8 | 16),
        2 | 10 => matches!(pixel_depth, 15 | 16 | 24 | 32),
        3 | 11 => matches!(pixel_depth, 8 | 16),
        _ => false,
    };
    if !valid_depth {
        return None;
    }

    // Bits 6..7 of image descriptor are reserved and must be 0.
    if (descriptor & 0xC0) != 0 {
        return None;
    }
    let alpha_bits = descriptor & 0x0F;
    let valid_alpha = match pixel_depth {
        8 | 15 | 24 => alpha_bits == 0,
        16 => alpha_bits <= 1,
        32 => alpha_bits == 0 || alpha_bits == 8,
        _ => false,
    };
    if !valid_alpha {
        return None;
    }

    Some(TgaHeader {
        id_len,
        color_map_type,
        image_type,
        color_map_len,
        color_map_depth,
        width,
        height,
        pixel_depth,
    })
}

pub fn make_tga_core(secondary_evidence: &'static str) -> DetectionCore {
    DetectionCore {
        format_id: Some("tga"),
        category: "image",
        container_id: None,
        identification: Identification::Format,
        verification: Verification::Structure,
        inspection: Inspection::Complete,
        recommended_extension: Some("tga"),
        accepted_extensions: &["tga", "icb", "vda", "vst"],
        primary_evidence: Some("sig.tga.header"),
        secondary_evidence: Some(secondary_evidence),
        warning: None,
        candidate: None,
    }
}

pub(crate) fn probe_tga_slice_core(bytes: &[u8]) -> Option<DetectionCore> {
    let meta = parse_tga_header(bytes)?;
    if bytes.len() >= TGA_HEADER_LEN + TGA_V2_FOOTER_LEN && bytes.ends_with(TGA_FOOTER_MAGIC) {
        return Some(make_tga_core("sig.tga.footer"));
    }
    if let Some(expected_len) = meta.expected_uncompressed_len() {
        if expected_len >= 22 && expected_len == bytes.len() as u64 {
            return Some(make_tga_core("sig.tga.size"));
        }
    }
    None
}

pub(crate) fn probe_tga_header_at_exact_eof<R: Read + Seek>(
    reader: &mut BudgetReader<R>,
    header: &[u8],
    reached_eof: bool,
) -> Result<Option<DetectionCore>, DetectError> {
    let Some(tga_core) = probe_tga_slice_core(header) else {
        return Ok(None);
    };
    if reached_eof {
        return Ok(Some(tga_core));
    }
    match reader.seek(SeekFrom::End(0)) {
        Ok(end) if end == header.len() as u64 => Ok(Some(tga_core)),
        Ok(_) => Ok(None),
        Err(e) => {
            if reader.is_budget_exceeded() {
                return Ok(None);
            }
            Err(DetectError::Io(e))
        }
    }
}

pub(crate) fn probe_tga_stream_core<R: Read + Seek>(
    reader: &mut BudgetReader<R>,
    header: &[u8],
) -> Option<DetectionCore> {
    let meta = parse_tga_header(header)?;
    let footer_start = reader
        .seek(SeekFrom::End(-(TGA_FOOTER_MAGIC_LEN as i64)))
        .ok()?;
    let file_len = footer_start.checked_add(TGA_FOOTER_MAGIC_LEN as u64)?;
    let mut trailer = [0u8; TGA_FOOTER_MAGIC_LEN];
    if reader.read_exact(&mut trailer).is_ok()
        && file_len >= (TGA_HEADER_LEN + TGA_V2_FOOTER_LEN) as u64
        && trailer == TGA_FOOTER_MAGIC
    {
        return Some(make_tga_core("sig.tga.footer"));
    }
    if let Some(expected_len) = meta.expected_uncompressed_len() {
        if expected_len >= 22 && expected_len == file_len {
            return Some(make_tga_core("sig.tga.size"));
        }
    }
    None
}
