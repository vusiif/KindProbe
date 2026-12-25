//! Deterministic `seedarc/classes.json` builder and RFC 8785 JCS serializer.

use std::collections::BTreeSet;

use crate::classify::{
    compound_suffixes, exact_source_text_names, extension_classes, format_classes, FileClass,
};
use crate::seedarc::payload_table::PAYLOAD_TABLE;

use super::jcs::{compute_classes_id, to_jcs_bytes, JcsError, JcsValue};

/// Contract schema identifier for exported SeedArc file-class tables.
pub const CLASSES_SCHEMA: &str = "kindprobe-seedarc-classes/1";

/// Frozen `seedarc-r2` `ruleset_id` pinned by `seedarc-r2.1`.
pub const FROZEN_R2_RULESET_ID: &str =
    "sha256:4331dcae7434bc3c15b2adaa871f3eccb0d25f516fd868c484cd975381d0b72c";

/// Complete exported `seedarc/classes.json` payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportedClasses {
    pub schema: String,
    pub classes_id: String,
    pub ruleset_id: String,
    pub kindprobe_version: String,
    pub commit: String,
    pub classes: Vec<String>,
    pub formats: Vec<(String, FileClass)>,
    pub suffixes: Vec<(String, FileClass)>,
    pub extensions: Vec<(String, FileClass)>,
    pub exact: Vec<(String, FileClass)>,
}

impl ExportedClasses {
    /// Converts this classes bundle into an integer-only JCS AST object.
    pub fn to_jcs_value(&self) -> JcsValue {
        let classes_arr = self
            .classes
            .iter()
            .map(|c| JcsValue::String(c.clone()))
            .collect();

        let formats_arr = self
            .formats
            .iter()
            .map(|(id, cls)| {
                JcsValue::Object(vec![
                    ("id".to_string(), JcsValue::String(id.clone())),
                    (
                        "class".to_string(),
                        JcsValue::String(cls.as_str().to_string()),
                    ),
                ])
            })
            .collect();

        let suffixes_arr = self
            .suffixes
            .iter()
            .map(|(suf, cls)| {
                JcsValue::Object(vec![
                    ("suffix".to_string(), JcsValue::String(suf.clone())),
                    (
                        "class".to_string(),
                        JcsValue::String(cls.as_str().to_string()),
                    ),
                ])
            })
            .collect();

        let extensions_arr = self
            .extensions
            .iter()
            .map(|(ext, cls)| {
                JcsValue::Object(vec![
                    ("ext".to_string(), JcsValue::String(ext.clone())),
                    (
                        "class".to_string(),
                        JcsValue::String(cls.as_str().to_string()),
                    ),
                ])
            })
            .collect();

        let exact_arr = self
            .exact
            .iter()
            .map(|(name, cls)| {
                JcsValue::Object(vec![
                    ("name".to_string(), JcsValue::String(name.clone())),
                    (
                        "class".to_string(),
                        JcsValue::String(cls.as_str().to_string()),
                    ),
                ])
            })
            .collect();

        JcsValue::Object(vec![
            ("schema".to_string(), JcsValue::String(self.schema.clone())),
            (
                "classes_id".to_string(),
                JcsValue::String(self.classes_id.clone()),
            ),
            (
                "ruleset_id".to_string(),
                JcsValue::String(self.ruleset_id.clone()),
            ),
            (
                "source".to_string(),
                JcsValue::Object(vec![
                    (
                        "kindprobe".to_string(),
                        JcsValue::String(self.kindprobe_version.clone()),
                    ),
                    ("commit".to_string(), JcsValue::String(self.commit.clone())),
                ]),
            ),
            ("classes".to_string(), JcsValue::Array(classes_arr)),
            ("formats".to_string(), JcsValue::Array(formats_arr)),
            (
                "names".to_string(),
                JcsValue::Object(vec![
                    ("suffixes".to_string(), JcsValue::Array(suffixes_arr)),
                    ("extensions".to_string(), JcsValue::Array(extensions_arr)),
                    ("exact".to_string(), JcsValue::Array(exact_arr)),
                ]),
            ),
        ])
    }
}

/// Builds the canonical `seedarc/classes.json` bundle, asserting exact 563-format parity with
/// `seedarc-r2` and computing `classes_id` via RFC 8785 JCS + SHA-256.
pub fn build_classes_bundle(commit: &str) -> Result<ExportedClasses, JcsError> {
    let raw_formats = format_classes();
    let r2_ids: BTreeSet<&str> = PAYLOAD_TABLE.iter().map(|e| e.format_id).collect();
    let cls_ids: BTreeSet<&str> = raw_formats.iter().map(|(id, _)| *id).collect();
    assert_eq!(
        r2_ids, cls_ids,
        "FORMAT_CLASS_TABLE must match all 563 seedarc-r2 formats exactly"
    );

    let formats: Vec<(String, FileClass)> = raw_formats
        .iter()
        .map(|&(id, cls)| (id.to_string(), cls))
        .collect();
    let suffixes: Vec<(String, FileClass)> = compound_suffixes()
        .iter()
        .map(|&s| (s.to_string(), FileClass::Compressed))
        .collect();
    let extensions: Vec<(String, FileClass)> = extension_classes()
        .iter()
        .map(|&(e, cls)| (e.to_string(), cls))
        .collect();
    let exact: Vec<(String, FileClass)> = exact_source_text_names()
        .iter()
        .map(|&n| (n.to_string(), FileClass::SourceText))
        .collect();

    let mut bundle = ExportedClasses {
        schema: CLASSES_SCHEMA.to_string(),
        classes_id: String::new(),
        ruleset_id: FROZEN_R2_RULESET_ID.to_string(),
        kindprobe_version: env!("CARGO_PKG_VERSION").to_string(),
        commit: commit.to_string(),
        classes: FileClass::ALL
            .iter()
            .map(|c| c.as_str().to_string())
            .collect(),
        formats,
        suffixes,
        extensions,
        exact,
    };

    let provisional = bundle.to_jcs_value();
    bundle.classes_id = compute_classes_id(&provisional)?;
    Ok(bundle)
}

/// Exports `seedarc/classes.json` as canonical RFC 8785 UTF-8 bytes without a trailing newline.
pub fn export_classes_jcs_bytes(commit: &str) -> Result<Vec<u8>, JcsError> {
    let bundle = build_classes_bundle(commit)?;
    to_jcs_bytes(&bundle.to_jcs_value())
}
