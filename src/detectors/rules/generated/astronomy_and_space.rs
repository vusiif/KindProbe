use crate::detectors::rules::types::{MagicPattern, SignatureRule};
use crate::model::Verification;

pub static ASTRONOMY_AND_SPACE_RULES: &[SignatureRule] = &[
    SignatureRule {
        format_id: "spk",
        category: "scientific",
        container_id: None,
        patterns: &[MagicPattern::new(0, b"DAFT/SPK")],
        min_header_len: 8,
        priority: 50,
        evidence_code: "rule.spk.magic",
        verification: Verification::Signature,
        validator: None,
    },
    SignatureRule {
        format_id: "asdf",
        category: "scientific",
        container_id: None,
        patterns: &[MagicPattern::new(0, b"#ASDF 1.0.0")],
        min_header_len: 10,
        priority: 50,
        evidence_code: "rule.asdf.magic",
        verification: Verification::Signature,
        validator: None,
    },
];
