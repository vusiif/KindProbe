use crate::detectors::rules::types::{MagicPattern, SignatureRule};
use crate::model::Verification;

pub static EDA_AND_HARDWARE_LAYOUT_RULES: &[SignatureRule] = &[
    SignatureRule {
        format_id: "gdsii",
        category: "engineering",
        container_id: None,
        patterns: &[MagicPattern::new(0, b"\x00\x06\x00\x02")],
        min_header_len: 4,
        priority: 50,
        evidence_code: "rule.gdsii.magic",
        verification: Verification::Signature,
        validator: None,
    },
    SignatureRule {
        format_id: "oasis",
        category: "engineering",
        container_id: None,
        patterns: &[MagicPattern::new(0, b"%START-OASIS\r\n")],
        min_header_len: 14,
        priority: 50,
        evidence_code: "rule.oasis.magic",
        verification: Verification::Signature,
        validator: None,
    },
    SignatureRule {
        format_id: "ghdl_ghw",
        category: "engineering",
        container_id: None,
        patterns: &[MagicPattern::new(0, b"GHW\x01")],
        min_header_len: 4,
        priority: 50,
        evidence_code: "rule.ghdl_ghw.magic",
        verification: Verification::Signature,
        validator: None,
    },
];
