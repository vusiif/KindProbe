use crate::detectors::rules::types::{MagicPattern, SignatureRule};
use crate::model::Verification;

pub static AUTOMOTIVE_AND_EDA_RULES: &[SignatureRule] = &[
    SignatureRule {
        format_id: "mdf",
        category: "database",
        container_id: None,
        patterns: &[MagicPattern::new(0, b"MDF4    ")],
        min_header_len: 8,
        priority: 50,
        evidence_code: "rule.mdf.magic",
        verification: Verification::Signature,
        validator: None,
    },
    SignatureRule {
        format_id: "fsdb",
        category: "scientific",
        container_id: None,
        patterns: &[MagicPattern::new(0, b"FSDB")],
        min_header_len: 4,
        priority: 50,
        evidence_code: "rule.fsdb.magic",
        verification: Verification::Signature,
        validator: None,
    },
    SignatureRule {
        format_id: "bit",
        category: "hardware",
        container_id: None,
        patterns: &[MagicPattern::new(
            0,
            b"\x00\x09\x0f\xf0\x0f\xf0\x0f\xf0\x0f\xf0\x00\x00\x01",
        )],
        min_header_len: 13,
        priority: 50,
        evidence_code: "rule.bit.magic",
        verification: Verification::Signature,
        validator: None,
    },
    SignatureRule {
        format_id: "jed",
        category: "hardware",
        container_id: None,
        patterns: &[MagicPattern::new(0, b"\x02\r\nNOTE JEDEC")],
        min_header_len: 12,
        priority: 50,
        evidence_code: "rule.jed.magic",
        verification: Verification::Signature,
        validator: None,
    },
];
