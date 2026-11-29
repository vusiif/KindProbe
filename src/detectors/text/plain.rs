use crate::model::{DetectionCore, DetectionReport, Identification, Inspection, Verification};

/// Makes a zero-allocation DetectionCore for text files.
pub const fn make_plain_text_core() -> DetectionCore {
    DetectionCore {
        format_id: Some("text"),
        category: "text",
        container_id: None,
        identification: Identification::Format,
        verification: Verification::Structure,
        inspection: Inspection::Complete,
        primary_evidence: Some("sig.text.plain"),
        secondary_evidence: None,
        warning: None,
        candidate: None,
    }
}

/// Makes a detection report for text files.
pub fn make_plain_text_report() -> DetectionReport {
    make_plain_text_core().to_report(Default::default())
}
