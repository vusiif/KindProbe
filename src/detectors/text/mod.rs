pub mod gateway;
pub mod plain;

use gateway::examine_text_gateway;
use plain::make_plain_text_core;

use crate::model::{DetectionCore, DetectionReport};

fn probe_utf16_bom_text_core(header: &[u8]) -> Option<DetectionCore> {
    if header.len() < 4 {
        return None;
    }
    let is_le = header.starts_with(b"\xFF\xFE");
    let is_be = header.starts_with(b"\xFE\xFF");
    if !is_le && !is_be {
        return None;
    }
    // Reject UTF-32 LE BOM (FF FE 00 00)
    if is_le && header[2] == 0 && header[3] == 0 {
        return None;
    }

    let payload = &header[2..header.len().min(4098)];
    let mut even_len = payload.len() & !1;
    if even_len == 0 {
        return None;
    }
    if even_len >= 4 {
        let last_unit = if is_le {
            u16::from_le_bytes([payload[even_len - 2], payload[even_len - 1]])
        } else {
            u16::from_be_bytes([payload[even_len - 2], payload[even_len - 1]])
        };
        if (0xD800..=0xDBFF).contains(&last_unit) {
            even_len -= 2;
        }
    }
    let units = payload[..even_len].as_chunks::<2>().0.iter().map(|c| {
        if is_le {
            u16::from_le_bytes([c[0], c[1]])
        } else {
            u16::from_be_bytes([c[0], c[1]])
        }
    });

    let mut control_count = 0usize;
    let mut char_count = 0usize;
    for res in char::decode_utf16(units) {
        let ch = res.ok()?;
        if ch == '\0' {
            return None;
        }
        char_count += 1;
        let cp = ch as u32;
        if (cp <= 0x1F || (0x7F..=0x9F).contains(&cp)) && ch != '\t' && ch != '\n' && ch != '\r' {
            control_count += 1;
        }
    }

    if char_count == 0 || control_count * 100 > char_count {
        return None;
    }

    Some(make_plain_text_core())
}

/// Probes whether the header bytes belong to valid UTF-8 or UTF-16 BOM text, returning zero-allocation DetectionCore.
pub fn probe_text_core(header: &[u8]) -> Option<DetectionCore> {
    match examine_text_gateway(header) {
        Some(text) => {
            // 1-byte buffers are too short to safely confirm plain text (avoids false positives on 1-byte binary prefixes).
            if text.len() < 2 {
                return None;
            }
            Some(make_plain_text_core())
        }
        None => probe_utf16_bom_text_core(header),
    }
}

/// Probes whether the header bytes belong to valid text.
pub fn probe_text(header: &[u8]) -> Option<DetectionReport> {
    probe_text_core(header).map(|core| core.to_report(Default::default()))
}
