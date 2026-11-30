use crate::detectors::rules::types::{MagicPattern, SignatureRule};
use crate::model::Verification;

pub static PHYSICS_AND_SPECTROSCOPY_RULES: &[SignatureRule] = &[
    SignatureRule {
        format_id: "root",
        category: "scientific",
        container_id: None,
        patterns: &[MagicPattern::new(0, b"root\x00")],
        min_header_len: 5,
        priority: 50,
        evidence_code: "rule.root.magic",
        verification: Verification::Signature,
        validator: None,
    },
    SignatureRule {
        format_id: "baf",
        category: "scientific",
        container_id: None,
        patterns: &[MagicPattern::new(0, b"BAF2.0")],
        min_header_len: 6,
        priority: 50,
        evidence_code: "rule.baf.magic",
        verification: Verification::Signature,
        validator: None,
    },
];
