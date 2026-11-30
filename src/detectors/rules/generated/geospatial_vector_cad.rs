use crate::detectors::rules::engine::validate_binary_6_from_3;
use crate::detectors::rules::types::{MagicPattern, SignatureRule};
use crate::model::Verification;

pub static GEOSPATIAL_VECTOR_CAD_RULES: &[SignatureRule] = &[
    SignatureRule {
        format_id: "pbf",
        category: "gis",
        container_id: None,
        patterns: &[MagicPattern::new(0, b"\x00\x00\x00\x0dOSMHeader\x08")],
        min_header_len: 18,
        priority: 50,
        evidence_code: "rule.pbf.magic",
        verification: Verification::Signature,
        validator: None,
    },
    SignatureRule {
        format_id: "dgn",
        category: "cad",
        container_id: None,
        patterns: &[MagicPattern::new(0, b"\x08\x05\x19\x00")],
        min_header_len: 4,
        priority: 50,
        evidence_code: "rule.dgn.magic",
        verification: Verification::Signature,
        validator: None,
    },
    SignatureRule {
        format_id: "gxt",
        category: "gis",
        container_id: None,
        patterns: &[MagicPattern::new(0, b"GXT")],
        min_header_len: 6,
        priority: 50,
        evidence_code: "rule.gxt.magic",
        verification: Verification::Signature,
        validator: Some(validate_binary_6_from_3),
    },
];
