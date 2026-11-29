//! Deterministic `seedarc/rules.json` builder and RFC 8785 JCS serializer.

use std::collections::BTreeMap;
use std::process::Command;

use crate::detectors::cfb::CFB_MAGIC;
use crate::detectors::rules::static_index::{BUCKETS, OFFSET_GROUPS};
use crate::detectors::rules::SignatureRule;
use crate::seedarc::input::{
    DEFAULT_EXTRA_READS, DEFAULT_EXTRA_READ_BYTES, DEFAULT_HEAD_BYTES, DEFAULT_TAIL_BYTES,
    DEFAULT_ZIP_DIRECTORY_BYTES,
};
use crate::seedarc::payload_table::PAYLOAD_TABLE;

use super::jcs::{compute_ruleset_id, to_jcs_bytes, JcsError, JcsValue};

/// Contract schema identifier for exported SeedArc rulesets.
pub const RULES_SCHEMA: &str = "kindprobe-seedarc-rules/1";

/// Closed set of 20 structural check names and their version numbers (`CHECKS.md`).
pub const CLOSED_CHECKS: &[(&str, u64)] = &[
    ("binary_not_ascii", 1),
    ("cfb_cab_streams", 1),
    ("der_nonzero_len", 1),
    ("ebml_doctype_webm", 1),
    ("ico_header", 1),
    ("isobmff_ftyp_brand", 1),
    ("java_class_version", 1),
    ("mp3_frame_sync", 1),
    ("onnx_protobuf", 1),
    ("pdf_header_scan", 1),
    ("pe_overlay", 1),
    ("pfx_asn1", 1),
    ("safetensors_header", 1),
    ("sfnt_table_count", 1),
    ("tar_header_checksum", 1),
    ("tar_ova_ovf", 1),
    ("text_utf8", 1),
    ("tiff_ifd_offset", 1),
    ("tiff_raw_subtype", 1),
    ("zip_central_directory", 1),
];

/// Window location for a match clause (`"head"` or `"tail"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MatchLocation {
    Head,
    Tail,
}

impl MatchLocation {
    /// Returns the canonical JSON string for this location.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Head => "head",
            Self::Tail => "tail",
        }
    }
}

/// Byte pattern clause within a SeedArc rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleMatchClause {
    pub at: MatchLocation,
    pub offset: usize,
    pub hex: String,
    pub mask: Option<String>,
}

impl RuleMatchClause {
    /// Converts this clause into an integer-only JCS AST object.
    pub fn to_jcs_value(&self) -> JcsValue {
        JcsValue::Object(vec![
            (
                "at".to_string(),
                JcsValue::String(self.at.as_str().to_string()),
            ),
            ("offset".to_string(), JcsValue::UInt(self.offset as u64)),
            ("hex".to_string(), JcsValue::String(self.hex.clone())),
            (
                "mask".to_string(),
                match &self.mask {
                    Some(m) => JcsValue::String(m.clone()),
                    None => JcsValue::Null,
                },
            ),
        ])
    }
}

/// Ordered detection rule in `seedarc/rules.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportedRule {
    pub order: usize,
    pub id: String,
    pub format: String,
    pub matches: Vec<RuleMatchClause>,
    pub check: Option<String>,
}

impl ExportedRule {
    /// Converts this rule into an integer-only JCS AST object.
    pub fn to_jcs_value(&self) -> JcsValue {
        JcsValue::Object(vec![
            ("order".to_string(), JcsValue::UInt(self.order as u64)),
            ("id".to_string(), JcsValue::String(self.id.clone())),
            ("format".to_string(), JcsValue::String(self.format.clone())),
            (
                "match".to_string(),
                JcsValue::Array(
                    self.matches
                        .iter()
                        .map(RuleMatchClause::to_jcs_value)
                        .collect(),
                ),
            ),
            (
                "check".to_string(),
                match &self.check {
                    Some(c) => JcsValue::String(c.clone()),
                    None => JcsValue::Null,
                },
            ),
        ])
    }
}

/// Format metadata entry in `seedarc/rules.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportedFormat {
    pub id: String,
    pub container: Option<String>,
    pub payload: String,
    pub payload_from: Option<String>,
}

impl ExportedFormat {
    /// Converts this format entry into an integer-only JCS AST object.
    pub fn to_jcs_value(&self) -> JcsValue {
        JcsValue::Object(vec![
            ("id".to_string(), JcsValue::String(self.id.clone())),
            (
                "container".to_string(),
                match &self.container {
                    Some(c) => JcsValue::String(c.clone()),
                    None => JcsValue::Null,
                },
            ),
            (
                "payload".to_string(),
                JcsValue::String(self.payload.clone()),
            ),
            (
                "payload_from".to_string(),
                match &self.payload_from {
                    Some(p) => JcsValue::String(p.clone()),
                    None => JcsValue::Null,
                },
            ),
        ])
    }
}

/// Complete exported SeedArc ruleset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportedRuleset {
    pub schema: String,
    pub kindprobe_version: String,
    pub commit: String,
    pub ruleset_id: String,
    pub formats: Vec<ExportedFormat>,
    pub rules: Vec<ExportedRule>,
    pub checks: Vec<(&'static str, u64)>,
}

impl ExportedRuleset {
    /// Converts the complete ruleset into a JCS AST object.
    pub fn to_jcs_value(&self) -> JcsValue {
        let mut entries = self.body_jcs_entries();
        entries.push((
            "source".to_string(),
            JcsValue::Object(vec![
                (
                    "kindprobe".to_string(),
                    JcsValue::String(self.kindprobe_version.clone()),
                ),
                ("commit".to_string(), JcsValue::String(self.commit.clone())),
            ]),
        ));
        entries.push((
            "ruleset_id".to_string(),
            JcsValue::String(self.ruleset_id.clone()),
        ));
        JcsValue::Object(entries)
    }

    fn body_jcs_entries(&self) -> Vec<(String, JcsValue)> {
        let budget = JcsValue::Object(vec![
            (
                "head".to_string(),
                JcsValue::UInt(DEFAULT_HEAD_BYTES as u64),
            ),
            (
                "tail".to_string(),
                JcsValue::UInt(DEFAULT_TAIL_BYTES as u64),
            ),
            (
                "extra_reads".to_string(),
                JcsValue::UInt(DEFAULT_EXTRA_READS as u64),
            ),
            (
                "extra_read_bytes".to_string(),
                JcsValue::UInt(DEFAULT_EXTRA_READ_BYTES as u64),
            ),
            (
                "zip_directory_bytes".to_string(),
                JcsValue::UInt(DEFAULT_ZIP_DIRECTORY_BYTES as u64),
            ),
        ]);
        let formats = JcsValue::Array(
            self.formats
                .iter()
                .map(ExportedFormat::to_jcs_value)
                .collect(),
        );
        let rules = JcsValue::Array(self.rules.iter().map(ExportedRule::to_jcs_value).collect());
        let checks = JcsValue::Array(
            self.checks
                .iter()
                .map(|&(name, version)| {
                    JcsValue::Object(vec![
                        ("name".to_string(), JcsValue::String(name.to_string())),
                        ("version".to_string(), JcsValue::UInt(version)),
                    ])
                })
                .collect(),
        );
        vec![
            ("schema".to_string(), JcsValue::String(self.schema.clone())),
            ("budget".to_string(), budget),
            ("formats".to_string(), formats),
            ("rules".to_string(), rules),
            ("checks".to_string(), checks),
        ]
    }
}

/// Resolves the deterministic git commit hash of the repository at `CARGO_MANIFEST_DIR`.
pub fn resolve_git_commit() -> String {
    let output = Command::new("git")
        .args(["rev-parse", "HEAD"])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output();
    if let Ok(out) = output {
        if out.status.success() {
            let trimmed = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !trimmed.is_empty() {
                return trimmed;
            }
        }
    }
    "unknown".to_string()
}

/// Returns the canonical `container` identifier for a retained `format_id`.
pub const fn format_container_id(format_id: &str) -> Option<&'static str> {
    if eq_bytes(format_id, "7z") {
        Some("7z")
    } else if eq_bytes(format_id, "rar") {
        Some("rar")
    } else if eq_bytes(format_id, "gzip") {
        Some("gzip")
    } else if eq_bytes(format_id, "bzip2") {
        Some("bzip2")
    } else if eq_bytes(format_id, "xz") {
        Some("xz")
    } else if eq_bytes(format_id, "zstd") {
        Some("zstd")
    } else if eq_bytes(format_id, "tar") || eq_bytes(format_id, "ova") {
        Some("tar")
    } else if eq_bytes(format_id, "appimage") {
        Some("elf")
    } else if eq_bytes(format_id, "gpkg") {
        Some("sqlite3")
    } else if eq_bytes(format_id, "mobi") {
        Some("palmdoc")
    } else if eq_bytes(format_id, "webm") || eq_bytes(format_id, "mkv") {
        Some("matroska")
    } else if eq_bytes(format_id, "mov")
        || eq_bytes(format_id, "m4a")
        || eq_bytes(format_id, "m4b")
        || eq_bytes(format_id, "3gp")
        || eq_bytes(format_id, "3g2")
        || eq_bytes(format_id, "cr3")
        || eq_bytes(format_id, "avif")
        || eq_bytes(format_id, "heic")
        || eq_bytes(format_id, "heif")
        || eq_bytes(format_id, "mp4")
    {
        Some("isobmff")
    } else if eq_bytes(format_id, "wav")
        || eq_bytes(format_id, "webp")
        || eq_bytes(format_id, "avi")
    {
        Some("riff")
    } else if eq_bytes(format_id, "deb") {
        Some("ar")
    } else if eq_bytes(format_id, "ogg") {
        Some("ogg")
    } else if eq_bytes(format_id, "zip") {
        Some("zip")
    } else if eq_bytes(format_id, "cfb") {
        Some("cfb")
    } else {
        None
    }
}

const fn eq_bytes(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut i = 0;
    while i < ab.len() {
        if ab[i] != bb[i] {
            return false;
        }
        i += 1;
    }
    true
}

/// Encodes a byte slice as lowercase hexadecimal.
pub fn encode_bytes_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Builds the complete `ExportedRuleset` matching `detect_seedarc_source` and `CHECKS.md`.
pub fn build_ruleset(commit: &str) -> Result<ExportedRuleset, JcsError> {
    let formats = PAYLOAD_TABLE
        .iter()
        .map(|entry| ExportedFormat {
            id: entry.format_id.to_string(),
            container: format_container_id(entry.format_id).map(str::to_string),
            payload: entry.default_payload.as_str().to_string(),
            payload_from: entry.payload_from.map(str::to_string),
        })
        .collect();

    let rules = build_ordered_rules();
    let checks = CLOSED_CHECKS.to_vec();

    let mut ruleset = ExportedRuleset {
        schema: RULES_SCHEMA.to_string(),
        kindprobe_version: env!("CARGO_PKG_VERSION").to_string(),
        commit: commit.to_string(),
        ruleset_id: String::new(),
        formats,
        rules,
        checks,
    };

    let for_hash = JcsValue::Object(ruleset.body_jcs_entries());
    ruleset.ruleset_id = compute_ruleset_id(&for_hash)?;
    Ok(ruleset)
}

/// Serializes `rules.json` as canonical RFC 8785 UTF-8 bytes without a trailing newline.
pub fn export_rules_jcs_bytes(commit: &str) -> Result<Vec<u8>, JcsError> {
    let ruleset = build_ruleset(commit)?;
    to_jcs_bytes(&ruleset.to_jcs_value())
}

struct RuleBuilder {
    rules: Vec<ExportedRule>,
    id_counts: BTreeMap<String, usize>,
}

impl RuleBuilder {
    fn new() -> Self {
        Self {
            rules: Vec::new(),
            id_counts: BTreeMap::new(),
        }
    }

    fn alloc_id(&mut self, base: &str) -> String {
        let count = self.id_counts.entry(base.to_string()).or_insert(0);
        *count += 1;
        if *count == 1 {
            base.to_string()
        } else {
            format!("{base}-{}", *count)
        }
    }

    fn push(&mut self, id: &str, format: &str, matches: Vec<RuleMatchClause>, check: Option<&str>) {
        let order = self.rules.len();
        let unique_id = self.alloc_id(id);
        self.rules.push(ExportedRule {
            order,
            id: unique_id,
            format: format.to_string(),
            matches,
            check: check.map(str::to_string),
        });
    }

    fn push_head(&mut self, id: &str, format: &str, bytes: &[u8], check: Option<&str>) {
        self.push(id, format, vec![head_clause(0, bytes, None)], check);
    }
}

fn head_clause(offset: usize, bytes: &[u8], mask: Option<&[u8]>) -> RuleMatchClause {
    RuleMatchClause {
        at: MatchLocation::Head,
        offset,
        hex: encode_bytes_hex(bytes),
        mask: mask.map(encode_bytes_hex),
    }
}

fn len_guard_clause(min_len: usize) -> RuleMatchClause {
    RuleMatchClause {
        at: MatchLocation::Head,
        offset: min_len - 1,
        hex: "00".to_string(),
        mask: Some("00".to_string()),
    }
}

fn push_isobmff_ftyp_rules(b: &mut RuleBuilder, prefix_zero: bool) {
    const BRANDS: &[&str] = &[
        "mov", "m4a", "m4b", "3gp", "3g2", "cr3", "avif", "heic", "heif", "mp4",
    ];
    for &fmt in BRANDS {
        let mut clauses = Vec::new();
        let id = if prefix_zero {
            clauses.push(head_clause(0, &[0x00, 0x00, 0x00], None));
            format!("isobmff-00-{fmt}")
        } else {
            format!("isobmff-ftyp-{fmt}")
        };
        clauses.push(head_clause(4, b"ftyp", None));
        b.push(&id, fmt, clauses, Some("isobmff_ftyp_brand"));
    }
}

/// Maps a declarative/generated rule's validator to its closed check name and minimum length.
pub fn map_rule_check_and_min_len(rule: &SignatureRule) -> (Option<&'static str>, usize) {
    if rule.validator.is_none() {
        return (None, rule.min_header_len);
    }

    match rule.format_id {
        "tiff" => (Some("tiff_ifd_offset"), rule.min_header_len.max(8)),
        "ico" | "cur" => (Some("ico_header"), rule.min_header_len.max(6)),
        "der" => (Some("der_nonzero_len"), rule.min_header_len.max(4)),
        "eot" => (Some("binary_not_ascii"), rule.min_header_len.max(16)),
        "crn" => (Some("binary_not_ascii"), rule.min_header_len.max(4)),
        "3ds" | "bik" | "gxt" | "hfv" | "orc" | "sg2" | "stl" => {
            (Some("binary_not_ascii"), rule.min_header_len.max(6))
        }
        other => unreachable!("unmapped validator on declarative rule {other:?}"),
    }
}

fn export_static_rule(b: &mut RuleBuilder, rule: &SignatureRule) {
    let (check, effective_min_len) = map_rule_check_and_min_len(rule);
    let mut clauses = Vec::with_capacity(rule.patterns.len() + 1);
    let mut max_end = 0usize;

    for pat in rule.patterns {
        max_end = max_end.max(pat.offset + pat.bytes.len());
        clauses.push(head_clause(pat.offset, pat.bytes, pat.mask));
    }
    if effective_min_len > max_end && effective_min_len > 0 {
        clauses.push(len_guard_clause(effective_min_len));
    }

    let id = rule.evidence_code.replace('.', "-");
    b.push(&id, rule.format_id, clauses, check);
}

fn build_ordered_rules() -> Vec<ExportedRule> {
    let mut b = RuleBuilder::new();

    // Phase 1: First-byte dispatch matching src/detectors/signatures.rs
    // 0x89: PNG
    b.push_head("png-header", "png", b"\x89PNG\r\n\x1a\n", None);

    // 0xFF: JPEG, then raw MP3 Layer III frame sync
    b.push_head("jpeg-soi", "jpeg", &[0xFF, 0xD8, 0xFF], None);
    b.push(
        "mp3-frame-sync",
        "mp3",
        vec![
            head_clause(0, &[0xFF, 0xE2], Some(&[0xFF, 0xE6])),
            len_guard_clause(3),
        ],
        Some("mp3_frame_sync"),
    );

    // b'G': GGUF (v1..=v3) before GIF87a/GIF89a
    b.push_head("gguf-v1", "gguf", b"GGUF\x01\x00\x00\x00", None);
    b.push_head("gguf-v2", "gguf", b"GGUF\x02\x00\x00\x00", None);
    b.push_head("gguf-v3", "gguf", b"GGUF\x03\x00\x00\x00", None);
    b.push_head("gif-87a", "gif", b"GIF87a", None);
    b.push_head("gif-89a", "gif", b"GIF89a", None);

    // b'7': 7z
    b.push_head(
        "7z-header",
        "7z",
        &[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C],
        None,
    );

    // b'R': RAR5/RAR4 before RIFF subtypes (WAV, WebP, AVI)
    b.push_head(
        "rar-v5",
        "rar",
        &[0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x01, 0x00],
        None,
    );
    b.push_head(
        "rar-v4",
        "rar",
        &[0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x00],
        None,
    );
    b.push(
        "wav-riff",
        "wav",
        vec![head_clause(0, b"RIFF", None), head_clause(8, b"WAVE", None)],
        None,
    );
    b.push(
        "webp-riff",
        "webp",
        vec![head_clause(0, b"RIFF", None), head_clause(8, b"WEBP", None)],
        None,
    );
    b.push(
        "avi-riff",
        "avi",
        vec![head_clause(0, b"RIFF", None), head_clause(8, b"AVI ", None)],
        None,
    );

    // 0x1F, b'B', 0xFD, 0x28: Gzip, Bzip2, XZ, Zstd
    b.push_head("gzip-header", "gzip", &[0x1F, 0x8B], None);
    b.push_head("bzip2-header", "bzip2", b"BZh", None);
    b.push_head(
        "xz-header",
        "xz",
        &[0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00],
        None,
    );
    b.push_head("zstd-header", "zstd", &[0x28, 0xB5, 0x2F, 0xFD], None);

    // 0x1A, b'I': WebM before MKV, ID3v2 MP3
    b.push_head(
        "webm-ebml",
        "webm",
        &[0x1A, 0x45, 0xDF, 0xA3],
        Some("ebml_doctype_webm"),
    );
    b.push_head("mkv-ebml", "mkv", &[0x1A, 0x45, 0xDF, 0xA3], None);
    b.push(
        "mp3-id3v2",
        "mp3",
        vec![head_clause(0, b"ID3", None), len_guard_clause(10)],
        Some("mp3_frame_sync"),
    );

    // 0x7F, b'M', 0xFE, 0xCE, 0xCF, 0xCA, 0xBE, 0xED: AppImage, ELF, PE, Mach-O, Class, PCAP nano LE
    b.push(
        "appimage-elf",
        "appimage",
        vec![
            head_clause(0, b"\x7FELF", None),
            head_clause(8, b"AI\x02", None),
            len_guard_clause(12),
        ],
        None,
    );
    b.push(
        "elf-header",
        "elf",
        vec![head_clause(0, b"\x7FELF", None), len_guard_clause(16)],
        None,
    );
    b.push_head("pe-mz", "pe", b"MZ", Some("pe_overlay"));
    b.push(
        "class-cafe-babe",
        "class",
        vec![
            head_clause(0, &[0xCA, 0xFE, 0xBA, 0xBE], None),
            len_guard_clause(8),
        ],
        Some("java_class_version"),
    );
    b.push_head("macho-le32", "macho", &[0xCE, 0xFA, 0xED, 0xFE], None);
    b.push_head("macho-le64", "macho", &[0xCF, 0xFA, 0xED, 0xFE], None);
    b.push_head("macho-be32", "macho", &[0xFE, 0xED, 0xFA, 0xCE], None);
    b.push_head("macho-be64", "macho", &[0xFE, 0xED, 0xFA, 0xCF], None);
    b.push_head("macho-fat-be", "macho", &[0xCA, 0xFE, 0xBA, 0xBE], None);
    b.push_head("macho-fat-le", "macho", &[0xBE, 0xBA, 0xFE, 0xCA], None);
    b.push_head("pcap-nano-le", "pcap", &[0x4D, 0x3C, 0xB2, 0xA1], None);

    // 0x00: 00 00 00 ISOBMFF, WASM, MDB/ACCDB (before TTF per CHECKS.md §3.14), TTF
    push_isobmff_ftyp_rules(&mut b, true);
    for (suffix, tag) in [("moov", b"moov"), ("wide", b"wide"), ("free", b"free")] {
        b.push(
            &format!("isobmff-mov-{suffix}"),
            "mov",
            vec![
                head_clause(0, &[0x00, 0x00, 0x00], None),
                head_clause(4, tag, None),
            ],
            None,
        );
    }
    b.push_head("wasm-header", "wasm", &[0x00, 0x61, 0x73, 0x6D], None);
    b.push_head("mdb-jet", "mdb", b"\x00\x01\x00\x00Standard Jet DB", None);
    b.push_head(
        "accdb-ace",
        "accdb",
        b"\x00\x01\x00\x00Standard ACE DB",
        None,
    );
    b.push_head(
        "ttf-sfnt",
        "ttf",
        &[0x00, 0x01, 0x00, 0x00],
        Some("sfnt_table_count"),
    );

    // b'O', b'w': OTF, Avro, WOFF, WOFF2
    b.push_head("otf-sfnt", "otf", b"OTTO", Some("sfnt_table_count"));
    b.push_head("avro-header", "avro", b"Obj\x01", None);
    b.push_head("woff-header", "woff", b"wOFF", None);
    b.push_head("woff2-header", "woff2", b"wOF2", None);

    // b'S', 0xD4, 0xA1, 0x0A, b'P': GPKG before SQLite3, PCAP/PCAPNG, Parquet
    b.push(
        "gpkg-gpkg",
        "gpkg",
        vec![
            head_clause(0, b"SQLite format 3\0", None),
            head_clause(68, b"GPKG", None),
        ],
        None,
    );
    b.push(
        "gpkg-gp10",
        "gpkg",
        vec![
            head_clause(0, b"SQLite format 3\0", None),
            head_clause(68, b"GP10", None),
        ],
        None,
    );
    b.push_head("sqlite3-header", "sqlite3", b"SQLite format 3\0", None);
    b.push_head("pcapng-shb", "pcapng", &[0x0A, 0x0D, 0x0D, 0x0A], None);
    b.push_head("pcap-micro-le", "pcap", &[0xD4, 0xC3, 0xB2, 0xA1], None);
    b.push_head("pcap-micro-be", "pcap", &[0xA1, 0xB2, 0xC3, 0xD4], None);
    b.push_head("pcap-nano-be", "pcap", &[0xA1, 0xB2, 0x3C, 0x4D], None);
    b.push_head("parquet-header", "parquet", b"PAR1", None);

    // b'Q', b'K', b'#', b'c', b'v': QCOW2, VMDK, VHDX, VHD
    b.push_head("qcow2-header", "qcow2", &[0x51, 0x46, 0x49, 0xFB], None);
    b.push_head("vmdk-sparse", "vmdk", b"KDMV", None);
    b.push_head("vmdk-descriptor", "vmdk", b"# Disk DescriptorFile", None);
    b.push_head("vhdx-header", "vhdx", b"vhdxfile", None);
    b.push_head("vhd-header", "vhd", b"conectix", None);

    // Phase 2: Bounded non-zero offset & modern_binary rules (exact order of signatures.rs)
    b.push(
        "pst-header",
        "pst",
        vec![head_clause(0, b"!BDN", None), len_guard_clause(12)],
        None,
    );
    b.push(
        "figma-header",
        "figma",
        vec![head_clause(0, b"fig-kiwi", None), len_guard_clause(12)],
        None,
    );
    b.push(
        "pfx-3082",
        "pfx",
        vec![head_clause(0, &[0x30, 0x82], None), len_guard_clause(24)],
        Some("pfx_asn1"),
    );
    b.push(
        "pfx-3080",
        "pfx",
        vec![head_clause(0, &[0x30, 0x80], None), len_guard_clause(24)],
        Some("pfx_asn1"),
    );
    b.push(
        "pf-mam04",
        "pf",
        vec![head_clause(0, b"MAM\x04", None), len_guard_clause(8)],
        None,
    );
    b.push("pf-scca", "pf", vec![head_clause(4, b"SCCA", None)], None);
    b.push(
        "tflite-header",
        "tflite",
        vec![head_clause(4, b"TFL3", None)],
        None,
    );
    b.push(
        "safetensors-header",
        "safetensors",
        vec![head_clause(8, b"{", None), len_guard_clause(20)],
        Some("safetensors_header"),
    );
    b.push_head(
        "lnk-clsid",
        "lnk",
        b"\x4C\x00\x00\x00\x01\x14\x02\x00\x00\x00\x00\x00\xC0\x00\x00\x00\x00\x00\x00\x46",
        None,
    );
    b.push(
        "mxf-partition",
        "mxf",
        vec![
            head_clause(
                0,
                b"\x06\x0E\x2B\x34\x02\x05\x01\x01\x0D\x01\x02\x01\x01\x02",
                None,
            ),
            len_guard_clause(16),
        ],
        None,
    );
    b.push_head("raf-header", "raf", b"FUJIFILMCCD-RAW ", None);
    b.push(
        "cr2-le",
        "cr2",
        vec![
            head_clause(0, b"II*\0", None),
            head_clause(8, b"CR", None),
            len_guard_clause(12),
        ],
        None,
    );
    b.push(
        "cr2-be",
        "cr2",
        vec![
            head_clause(0, b"MM\0*", None),
            head_clause(8, b"CR", None),
            len_guard_clause(12),
        ],
        None,
    );
    for fmt in ["nef", "arw", "dng"] {
        b.push(
            &format!("{fmt}-le"),
            fmt,
            vec![head_clause(0, b"II*\0", None), len_guard_clause(12)],
            Some("tiff_raw_subtype"),
        );
        b.push(
            &format!("{fmt}-be"),
            fmt,
            vec![head_clause(0, b"MM\0*", None), len_guard_clause(12)],
            Some("tiff_raw_subtype"),
        );
    }
    b.push(
        "onnx-protobuf",
        "onnx",
        vec![head_clause(0, &[0x08], None), len_guard_clause(16)],
        Some("onnx_protobuf"),
    );
    for ver in [1u8, 2, 3] {
        b.push(
            &format!("npy-v{ver}"),
            "npy",
            vec![
                head_clause(0, &[0x93, b'N', b'U', b'M', b'P', b'Y', ver], None),
                len_guard_clause(10),
            ],
            None,
        );
    }
    b.push(
        "asar-header",
        "asar",
        vec![
            head_clause(0, b"\x04\x00\x00\x00", None),
            head_clause(16, b"{\"files\":{", None),
        ],
        None,
    );
    b.push(
        "ova-ustar",
        "ova",
        vec![head_clause(257, b"ustar", None)],
        Some("tar_ova_ovf"),
    );

    // Remaining Phase 2 signatures: generic ftyp ISOBMFF, tar, mobi, iso
    push_isobmff_ftyp_rules(&mut b, false);
    b.push(
        "tar-ustar-nul",
        "tar",
        vec![head_clause(257, b"ustar\0", None), len_guard_clause(512)],
        Some("tar_header_checksum"),
    );
    b.push(
        "tar-ustar-space",
        "tar",
        vec![head_clause(257, b"ustar ", None), len_guard_clause(512)],
        Some("tar_header_checksum"),
    );
    b.push(
        "mobi-bookmobi",
        "mobi",
        vec![head_clause(60, b"BOOKMOBI", None)],
        None,
    );
    b.push(
        "mobi-booktext",
        "mobi",
        vec![head_clause(60, b"BOOKTEXt", None)],
        None,
    );
    b.push(
        "iso-pvd-01",
        "iso",
        vec![head_clause(32768, b"\x01CD001", None)],
        None,
    );
    b.push(
        "iso-pvd-02",
        "iso",
        vec![head_clause(32768, b"\x02CD001", None)],
        None,
    );

    // Phase 3: Indexed declarative & generated rules (BUCKETS then OFFSET_GROUPS)
    // `mdb` and `accdb` were already emitted before `ttf` per CHECKS.md §3.14.
    for bucket in BUCKETS {
        for &rule in bucket {
            if matches!(rule.format_id, "mdb" | "accdb") {
                continue;
            }
            export_static_rule(&mut b, rule);
        }
    }
    for group in OFFSET_GROUPS {
        for &rule in group.rules {
            export_static_rule(&mut b, rule);
        }
    }

    // Phase 4: PDF header scan (1024-byte bounded)
    b.push(
        "pdf-header-scan",
        "pdf",
        Vec::new(),
        Some("pdf_header_scan"),
    );

    // Phase 5: ZIP & CFB containers
    b.push_head(
        "zip-local-header",
        "zip",
        b"PK\x03\x04",
        Some("zip_central_directory"),
    );
    b.push_head(
        "zip-eocd",
        "zip",
        b"PK\x05\x06",
        Some("zip_central_directory"),
    );
    b.push_head("cfb-header", "cfb", CFB_MAGIC, Some("cfb_cab_streams"));

    // Phase 6: Text fallback (MUST follow all binary rules)
    b.push("text-utf8", "text", Vec::new(), Some("text_utf8"));

    // Phase 7: DMG tail signature at EOF - 512
    b.push(
        "dmg-koly-v4",
        "dmg",
        vec![RuleMatchClause {
            at: MatchLocation::Tail,
            offset: 512,
            hex: encode_bytes_hex(b"koly\x00\x00\x00\x04"),
            mask: None,
        }],
        None,
    );

    b.rules
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detectors::rules::{DECLARATIVE_RULES, GENERATED_RULES};

    #[test]
    fn all_declarative_and_generated_validators_are_mapped() {
        for rule in DECLARATIVE_RULES
            .iter()
            .chain(GENERATED_RULES.iter().flat_map(|g| g.iter()))
        {
            let (check, min_len) = map_rule_check_and_min_len(rule);
            assert_eq!(
                rule.validator.is_some(),
                check.is_some(),
                "validator mapping mismatch for {} ({})",
                rule.format_id,
                rule.evidence_code
            );
            assert!(min_len >= rule.min_header_len);
        }
    }
}
