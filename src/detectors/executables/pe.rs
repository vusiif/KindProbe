use super::pe_meta::extract_pe_metadata;
use crate::model::{
    DetectionCore, DetectionReport, EvidenceItem, Identification, Inspection, Verification,
};

pub enum PeMatch {
    Confirmed(Box<DetectionReport>),
    Truncated(String),
    None,
}

pub fn make_pe_core(verification: Verification, _is_dll: bool) -> DetectionCore {
    DetectionCore {
        format_id: Some("pe"),
        category: "executable",
        container_id: None,
        identification: Identification::Format,
        verification,
        inspection: Inspection::Complete,
        primary_evidence: Some("sig.pe.mz_header"),
        secondary_evidence: if verification == Verification::Structure {
            Some("sig.pe.signature")
        } else {
            None
        },
        warning: None,
        candidate: None,
    }
}

fn valid_pe_header_offset(header: &[u8]) -> Option<usize> {
    if header.len() < 0x40 {
        return None;
    }
    let pe_offset =
        u32::from_le_bytes([header[0x3C], header[0x3D], header[0x3E], header[0x3F]]) as usize;
    let pe_sig_end = pe_offset.checked_add(4)?;
    if pe_offset >= 0x40
        && pe_sig_end <= header.len()
        && &header[pe_offset..pe_sig_end] == b"PE\0\0"
    {
        Some(pe_offset)
    } else {
        None
    }
}

#[inline]
fn has_valid_mz_prefix(header: &[u8]) -> bool {
    // MS-DOS IMAGE_DOS_HEADER: magic "MZ" at 0..2 and e_cblp (bytes on last 512B page, 0..=511) at 2..4,
    // so byte 3 always has its upper 7 bits clear ((header[3] & 0xFE) == 0). Rejects plain ASCII "MZ..." text.
    header.len() >= 4 && header.starts_with(b"MZ") && (header[3] & 0xFE) == 0
}

pub fn probe_pe_core(header: &[u8]) -> Option<DetectionCore> {
    if !has_valid_mz_prefix(header) {
        return None;
    }

    let (verification, is_dll) = match valid_pe_header_offset(header) {
        Some(pe_offset) => {
            let (dll_flag, _) = extract_pe_metadata(header, pe_offset);
            (Verification::Structure, dll_flag)
        }
        None => (Verification::Signature, false),
    };

    Some(make_pe_core(verification, is_dll))
}

/// Probes Windows Portable Executable (PE) / DOS MZ format.
pub fn probe_pe(header: &[u8]) -> PeMatch {
    if header.len() < 4 {
        if (header.len() == 1 && header[0] == b'M')
            || (header.len() == 3
                && header.starts_with(b"MZ")
                && !crate::detectors::rules::engine::is_ascii_text_byte(header[2]))
        {
            return PeMatch::Truncated("pe".to_string());
        }
        return PeMatch::None;
    }

    if !has_valid_mz_prefix(header) {
        return PeMatch::None;
    }

    let mut evidence = vec![EvidenceItem::new("sig.pe.mz_header")];
    let (verification, is_dll) = match valid_pe_header_offset(header) {
        Some(pe_offset) => {
            evidence.push(EvidenceItem::new("sig.pe.signature"));
            let (dll_flag, meta_items) = extract_pe_metadata(header, pe_offset);
            evidence.extend(meta_items);
            (Verification::Structure, dll_flag)
        }
        None => (Verification::Signature, false),
    };

    let _ = is_dll;

    PeMatch::Confirmed(Box::new(DetectionReport {
        schema_version: 1,
        format_id: Some("pe".to_string()),
        category: "executable".to_string(),
        container_id: None,
        identification: Identification::Format,
        verification,
        inspection: Inspection::Complete,
        evidence,
        warnings: Vec::new(),
        stats: Default::default(),
        candidates: None,
    }))
}
