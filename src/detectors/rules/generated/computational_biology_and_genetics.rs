use crate::detectors::rules::types::{MagicPattern, SignatureRule};
use crate::model::Verification;

pub static COMPUTATIONAL_BIOLOGY_AND_GENETICS_RULES: &[SignatureRule] = &[
    SignatureRule {
        format_id: "plink_bed_binary",
        category: "bioinformatics",
        container_id: None,
        patterns: &[MagicPattern::new(0, b"\x6c\x1b\x01")],
        min_header_len: 3,
        priority: 50,
        evidence_code: "rule.plink_bed_binary.magic",
        verification: Verification::Signature,
        validator: None,
    },
    SignatureRule {
        format_id: "two_bit_dna",
        category: "bioinformatics",
        container_id: None,
        patterns: &[MagicPattern::new(0, b"\x1a\x41\x27\x43")],
        min_header_len: 4,
        priority: 50,
        evidence_code: "rule.two_bit_dna.magic",
        verification: Verification::Signature,
        validator: None,
    },
    SignatureRule {
        format_id: "bigbed_annotation",
        category: "bioinformatics",
        container_id: None,
        patterns: &[MagicPattern::new(0, b"\x87\x89\x56\xeb")],
        min_header_len: 4,
        priority: 50,
        evidence_code: "rule.bigbed_annotation.magic",
        verification: Verification::Signature,
        validator: None,
    },
];
