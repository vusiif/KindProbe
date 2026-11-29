use crate::model::{
    DetectionCore, DetectionReport, EvidenceItem, Identification, Inspection, Verification,
};

pub const SEVENZ_SIGNATURE: &[u8] = &[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C];

pub enum SevenZProbeResult {
    Confirmed,
    Truncated,
    None,
}

pub fn probe_sevenz(header: &[u8]) -> SevenZProbeResult {
    if header.len() >= 6 && header.starts_with(SEVENZ_SIGNATURE) {
        SevenZProbeResult::Confirmed
    } else if header.len() >= 2 && header.len() < 6 && SEVENZ_SIGNATURE.starts_with(header) {
        SevenZProbeResult::Truncated
    } else {
        SevenZProbeResult::None
    }
}

pub fn make_sevenz_core() -> DetectionCore {
    DetectionCore {
        format_id: Some("7z"),
        category: "archive",
        container_id: Some("7z"),
        identification: Identification::Format,
        verification: Verification::Signature,
        inspection: Inspection::Complete,
        primary_evidence: Some("sig.7z.header"),
        secondary_evidence: None,
        warning: None,
        candidate: None,
    }
}

pub fn make_sevenz_report() -> DetectionReport {
    DetectionReport {
        schema_version: 1,
        format_id: Some("7z".to_string()),
        category: "archive".to_string(),
        container_id: Some("7z".to_string()),
        identification: Identification::Format,
        verification: Verification::Signature,
        inspection: Inspection::Complete,
        evidence: vec![EvidenceItem::new("sig.7z.header")],
        warnings: Vec::new(),
        stats: Default::default(),
        candidates: None,
    }
}
