//! Deterministic SeedArc export primitives (RFC 8785 JCS, SHA-256, rules, classes, and test vectors).

pub mod class_vectors;
pub mod classes;
pub mod jcs;
pub mod rules;
pub mod sha256;
pub mod vectors;

pub use jcs::{
    cmp_utf16, compute_classes_id, compute_classes_id_json, compute_ruleset_id,
    compute_ruleset_id_json, json_to_jcs_bytes, to_jcs_bytes, to_jcs_string, JcsError, JcsValue,
    MAX_JCS_DEPTH,
};
pub use sha256::{encode_hex_lower, sha256, sha256_hex_prefixed, Sha256};
