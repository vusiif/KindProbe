use crate::detectors::rules::types::{MagicPattern, SignatureRule};
use crate::model::Verification;

pub static EMBEDDED_AUTOMOTIVE_BUSES_RULES: &[SignatureRule] = &[
    SignatureRule {
        format_id: "kvaser_memorator_kme",
        category: "automotive",
        container_id: None,
        patterns: &[MagicPattern::new(0, b"KVASER_MEMORATOR_LOG_V1\x00")],
        min_header_len: 24,
        priority: 50,
        evidence_code: "rule.kvaser_memorator_kme.magic",
        verification: Verification::Signature,
        validator: None,
    },
    SignatureRule {
        format_id: "asam_mdf2",
        category: "automotive",
        container_id: None,
        patterns: &[MagicPattern::new(0, b"MDF     2.00    ")],
        min_header_len: 16,
        priority: 50,
        evidence_code: "rule.asam_mdf2.magic",
        verification: Verification::Signature,
        validator: None,
    },
    SignatureRule {
        format_id: "asam_mdf3",
        category: "automotive",
        container_id: None,
        patterns: &[MagicPattern::new(0, b"MDF     3.30    ")],
        min_header_len: 16,
        priority: 50,
        evidence_code: "rule.asam_mdf3.magic",
        verification: Verification::Signature,
        validator: None,
    },
];
