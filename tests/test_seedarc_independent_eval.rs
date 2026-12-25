#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Cursor};
use std::path::Path;

use kindprobe::export::jcs::{
    compute_classes_id_json, compute_ruleset_id_json, to_jcs_bytes, to_jcs_string, JcsValue,
};
use kindprobe::export::rules::{
    build_ruleset, export_rules_jcs_bytes, resolve_git_commit, CLOSED_CHECKS,
};
use kindprobe::export::vectors::export_vectors_jsonl_bytes;
use kindprobe::seedarc::payload_table::PAYLOAD_TABLE;
use kindprobe::seedarc::{
    detect_seedarc_classified_source, detect_seedarc_source, ExtraReadError, ExtraSource,
    InputWindow, SeedArcBudget, SeekableSource, VectorSource,
};
use serde::Deserialize;
use serde_json::{Map, Value};

const MAX_ENTRIES: usize = 10_000;

#[derive(Debug, Deserialize)]
struct SourceSpec {
    kindprobe: String,
    commit: String,
}

#[derive(Debug, Deserialize)]
struct RulesFile {
    schema: String,
    source: SourceSpec,
    ruleset_id: String,
    budget: BudgetConfig,
    formats: Vec<FormatSpec>,
    rules: Vec<RuleSpec>,
    checks: Vec<CheckSpec>,
}

#[derive(Debug, Deserialize)]
struct BudgetConfig {
    head: usize,
    tail: usize,
    extra_reads: usize,
    extra_read_bytes: usize,
    zip_directory_bytes: usize,
}

#[derive(Debug, Deserialize)]
struct FormatSpec {
    id: String,
    container: Option<String>,
    payload: String,
    payload_from: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RuleSpec {
    order: u64,
    #[allow(dead_code)]
    id: String,
    format: String,
    #[serde(rename = "match")]
    matches: Vec<MatchSpec>,
    check: Option<String>,
}

#[derive(Debug, Deserialize)]
struct MatchSpec {
    at: String,
    offset: u64,
    hex: String,
    mask: Option<String>,
}

#[derive(Debug, Deserialize)]
struct CheckSpec {
    name: String,
    version: u64,
}

#[derive(Debug, Clone)]
struct CompiledMatch {
    at_head: bool,
    offset: u64,
    pattern: Vec<u8>,
    mask: Vec<u8>,
}

#[derive(Debug, Clone)]
struct CompiledRule {
    format: String,
    matches: Vec<CompiledMatch>,
    match_end: usize,
    check: Option<String>,
}

#[derive(Debug, Clone)]
struct FormatMeta {
    container: Option<String>,
    payload: String,
    payload_from: Option<String>,
}

struct CompiledRuleset {
    budget: BudgetConfig,
    formats: HashMap<String, FormatMeta>,
    rules: Vec<CompiledRule>,
}

#[derive(Debug, Deserialize)]
struct VectorExtra {
    offset: u64,
    hex: String,
}

#[derive(Debug, Deserialize)]
struct VectorLine {
    name: String,
    size: u64,
    head_hex: String,
    tail_hex: String,
    extra: Vec<VectorExtra>,
    expect: Value,
}

#[derive(Debug, PartialEq, Eq)]
struct EvalResult {
    format: Option<String>,
    container: Option<String>,
    payload: String,
    limited: bool,
    facts: Map<String, Value>,
}

impl EvalResult {
    fn to_json_value(&self) -> Value {
        let mut obj = Map::new();
        obj.insert(
            "container".to_string(),
            match &self.container {
                Some(c) => Value::String(c.clone()),
                None => Value::Null,
            },
        );
        obj.insert("facts".to_string(), Value::Object(self.facts.clone()));
        obj.insert(
            "format".to_string(),
            match &self.format {
                Some(f) => Value::String(f.clone()),
                None => Value::Null,
            },
        );
        obj.insert("limited".to_string(), Value::Bool(self.limited));
        obj.insert("payload".to_string(), Value::String(self.payload.clone()));
        Value::Object(obj)
    }
}

fn assert_no_floats(val: &Value, context: &str) {
    match val {
        Value::Number(n) => {
            assert!(
                n.is_u64() || n.is_i64(),
                "float number found in {context}: {n}"
            );
        }
        Value::Array(arr) => {
            for item in arr {
                assert_no_floats(item, context);
            }
        }
        Value::Object(map) => {
            for (k, v) in map {
                assert_no_floats(v, &format!("{context}.{k}"));
            }
        }
        _ => {}
    }
}

fn decode_hex(hex: &str) -> Result<Vec<u8>, String> {
    if !hex.len().is_multiple_of(2) {
        return Err(format!("odd hex length: {}", hex.len()));
    }
    let bytes = hex.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for i in (0..bytes.len()).step_by(2) {
        let hi = hex_nibble(bytes[i])?;
        let lo = hex_nibble(bytes[i + 1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(format!("invalid hex byte: {b:#x}")),
    }
}

fn u16_le(b: &[u8], i: usize) -> u16 {
    u16::from_le_bytes([b[i], b[i + 1]])
}

fn u16_be(b: &[u8], i: usize) -> u16 {
    u16::from_be_bytes([b[i], b[i + 1]])
}

fn u32_le(b: &[u8], i: usize) -> u32 {
    u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]])
}

fn u32_be(b: &[u8], i: usize) -> u32 {
    u32::from_be_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]])
}

fn u64_le(b: &[u8], i: usize) -> u64 {
    u64::from_le_bytes([
        b[i],
        b[i + 1],
        b[i + 2],
        b[i + 3],
        b[i + 4],
        b[i + 5],
        b[i + 6],
        b[i + 7],
    ])
}

fn u64_be(b: &[u8], i: usize) -> u64 {
    u64::from_be_bytes([
        b[i],
        b[i + 1],
        b[i + 2],
        b[i + 3],
        b[i + 4],
        b[i + 5],
        b[i + 6],
        b[i + 7],
    ])
}

struct EvalEnv<'a> {
    head: &'a [u8],
    tail: &'a [u8],
    size: u64,
    extra: &'a [(u64, Vec<u8>)],
    budget: &'a BudgetConfig,
    extra_reads_used: usize,
    zip_directory_used: bool,
}

impl<'a> EvalEnv<'a> {
    fn new(
        head: &'a [u8],
        tail: &'a [u8],
        size: u64,
        extra: &'a [(u64, Vec<u8>)],
        budget: &'a BudgetConfig,
    ) -> Self {
        Self {
            head,
            tail,
            size,
            extra,
            budget,
            extra_reads_used: 0,
            zip_directory_used: false,
        }
    }

    fn tail_start(&self) -> Option<u64> {
        self.size.checked_sub(self.tail.len() as u64)
    }

    fn tail_contains(&self, offset: u64, len: u64) -> bool {
        let Some(end) = offset.checked_add(len) else {
            return false;
        };
        let Some(ts) = self.tail_start() else {
            return false;
        };
        offset >= ts && end <= self.size
    }

    fn read_from_head_or_tail(&self, offset: u64, len: u64) -> Option<Vec<u8>> {
        let end = offset.checked_add(len)?;
        if end > self.size {
            return None;
        }
        let ts = self.tail_start()?;
        let hlen = self.head.len() as u64;
        if end <= hlen {
            Some(self.head[offset as usize..end as usize].to_vec())
        } else if offset >= ts {
            let s = (offset - ts) as usize;
            let e = (end - ts) as usize;
            Some(self.tail[s..e].to_vec())
        } else if offset < hlen && hlen >= ts {
            let mut buf = Vec::with_capacity(len as usize);
            buf.extend_from_slice(&self.head[offset as usize..]);
            let tail_off = (hlen - ts) as usize;
            let tail_end = (end - ts) as usize;
            buf.extend_from_slice(&self.tail[tail_off..tail_end]);
            Some(buf)
        } else {
            None
        }
    }

    fn read_extra(&mut self, offset: u64, max_len: usize) -> Result<Vec<u8>, ()> {
        if self.extra_reads_used >= self.budget.extra_reads {
            return Err(());
        }
        if max_len > self.budget.extra_read_bytes {
            return Err(());
        }
        if offset > self.size || (offset == self.size && max_len > 0) {
            return Err(());
        }
        self.extra_reads_used += 1;
        let to_read = (max_len as u64).min(self.size - offset) as usize;
        if to_read == 0 {
            return Ok(Vec::new());
        }
        self.lookup_extra(offset, to_read)
    }

    fn read_zip_directory(&mut self, offset: u64, len: u64) -> Result<Vec<u8>, ()> {
        if self.zip_directory_used {
            return Err(());
        }
        if len > self.budget.zip_directory_bytes as u64 {
            return Err(());
        }
        let end = offset.checked_add(len).ok_or(())?;
        if end > self.size || self.tail_contains(offset, len) {
            return Err(());
        }
        self.zip_directory_used = true;
        if len == 0 {
            return Ok(Vec::new());
        }
        self.lookup_extra(offset, len as usize)
    }

    fn lookup_extra(&self, offset: u64, len: usize) -> Result<Vec<u8>, ()> {
        let end = offset.checked_add(len as u64).ok_or(())?;
        for (off, data) in self.extra {
            if let Some(entry_end) = off.checked_add(data.len() as u64) {
                if offset >= *off && end <= entry_end {
                    let rel = (offset - *off) as usize;
                    return Ok(data[rel..rel + len].to_vec());
                }
            }
        }
        Err(())
    }
}

fn match_item_holds(item: &CompiledMatch, head: &[u8], tail: &[u8]) -> bool {
    let n = item.pattern.len();
    let slice = if item.at_head {
        let Some(end) = item.offset.checked_add(n as u64) else {
            return false;
        };
        if end > head.len() as u64 {
            return false;
        }
        &head[item.offset as usize..end as usize]
    } else {
        let tlen = tail.len() as u64;
        if item.offset > tlen || (n as u64) > item.offset {
            return false;
        }
        let start = (tlen - item.offset) as usize;
        &tail[start..start + n]
    };

    for ((&b, &p), &m) in slice.iter().zip(item.pattern.iter()).zip(item.mask.iter()) {
        if (b & m) != (p & m) {
            return false;
        }
    }
    true
}

fn is_container_fact_check(name: &str) -> bool {
    matches!(
        name,
        "cfb_cab_streams" | "pe_overlay" | "zip_central_directory"
    )
}

fn evaluate(ruleset: &CompiledRuleset, env: &mut EvalEnv<'_>) -> EvalResult {
    for rule in &ruleset.rules {
        if !rule
            .matches
            .iter()
            .all(|m| match_item_holds(m, env.head, env.tail))
        {
            continue;
        }

        let fmt_meta = &ruleset.formats[&rule.format];

        if let Some(check_name) = &rule.check {
            if is_container_fact_check(check_name) {
                let (limited, payload_opt, facts) = match check_name.as_str() {
                    "cfb_cab_streams" => check_cfb_cab_streams(env),
                    "pe_overlay" => check_pe_overlay(ruleset, env),
                    "zip_central_directory" => check_zip_central_directory(env),
                    _ => unreachable!(),
                };
                let payload = if fmt_meta.payload_from.as_deref() == Some(check_name.as_str()) {
                    payload_opt.unwrap_or_else(|| fmt_meta.payload.clone())
                } else {
                    fmt_meta.payload.clone()
                };
                return EvalResult {
                    format: Some(rule.format.clone()),
                    container: fmt_meta.container.clone(),
                    payload,
                    limited,
                    facts,
                };
            } else if !run_recognition_check(check_name, &rule.format, rule.match_end, env.head) {
                continue;
            }
        }

        return EvalResult {
            format: Some(rule.format.clone()),
            container: fmt_meta.container.clone(),
            payload: fmt_meta.payload.clone(),
            limited: false,
            facts: Map::new(),
        };
    }

    EvalResult {
        format: None,
        container: None,
        payload: "unknown".to_string(),
        limited: false,
        facts: Map::new(),
    }
}

fn probe_overlay(ruleset: &CompiledRuleset, probe_bytes: &[u8]) -> Option<String> {
    for rule in &ruleset.rules {
        if rule.matches.iter().any(|m| !m.at_head) {
            continue;
        }
        if !rule
            .matches
            .iter()
            .all(|m| match_item_holds(m, probe_bytes, &[]))
        {
            continue;
        }
        if let Some(check_name) = &rule.check {
            if !is_container_fact_check(check_name)
                && !run_recognition_check(check_name, &rule.format, rule.match_end, probe_bytes)
            {
                continue;
            }
        }
        return Some(rule.format.clone());
    }
    None
}

fn run_recognition_check(name: &str, format: &str, match_end: usize, head: &[u8]) -> bool {
    match name {
        "binary_not_ascii" => check_binary_not_ascii(match_end, head),
        "der_nonzero_len" => check_der_nonzero_len(head),
        "ebml_doctype_webm" => check_ebml_doctype_webm(head),
        "ico_header" => check_ico_header(head),
        "isobmff_ftyp_brand" => check_isobmff_ftyp_brand(format, head),
        "java_class_version" => check_java_class_version(head),
        "mp3_frame_sync" => check_mp3_frame_sync(head),
        "onnx_protobuf" => check_onnx_protobuf(head),
        "pdf_header_scan" => check_pdf_header_scan(head),
        "pfx_asn1" => check_pfx_asn1(head),
        "safetensors_header" => check_safetensors_header(head),
        "sfnt_table_count" => check_sfnt_table_count(head),
        "tar_header_checksum" => check_tar_header_checksum(head),
        "tar_ova_ovf" => check_tar_ova_ovf(head),
        "text_utf8" => check_text_utf8(head),
        "tiff_ifd_offset" => check_tiff_ifd_offset(head),
        "tiff_raw_subtype" => check_tiff_raw_subtype(format, head),
        other => panic!("unknown recognition check: {other}"),
    }
}

fn is_ascii_text_byte(b: u8) -> bool {
    b == 0x09 || b == 0x0A || b == 0x0D || (0x20..=0x7E).contains(&b)
}

fn check_binary_not_ascii(match_end: usize, head: &[u8]) -> bool {
    if head.len() < match_end {
        return false;
    }
    let scan_end = head.len().min(match_end.max(16));
    head[..scan_end].iter().any(|&b| !is_ascii_text_byte(b))
}

fn check_der_nonzero_len(head: &[u8]) -> bool {
    if head.len() < 4 {
        return false;
    }
    u16_be(head, 2) > 0
}

fn check_ebml_doctype_webm(head: &[u8]) -> bool {
    if head.len() < 4 || head[0..4] != [0x1A, 0x45, 0xDF, 0xA3] {
        return false;
    }
    let scan_limit = head.len().min(512);
    if scan_limit <= 4 {
        return false;
    }
    for i in 4..=scan_limit - 3 {
        if head[i] == 0x42 && head[i + 1] == 0x82 {
            let len_byte = head[i + 2];
            let len = if (len_byte & 0x80) != 0 {
                (len_byte & 0x7F) as usize
            } else {
                0
            };
            let val_start = i + 3;
            if len > 0 && val_start + len <= head.len() {
                let val = &head[val_start..val_start + len];
                if std::str::from_utf8(val).is_ok() {
                    let mut s = val;
                    while let Some(&0x00) = s.first() {
                        s = &s[1..];
                    }
                    while let Some(&0x00) = s.last() {
                        s = &s[..s.len() - 1];
                    }
                    if s.eq_ignore_ascii_case(b"webm") {
                        return true;
                    }
                }
            }
            return false;
        }
    }
    false
}

fn check_ico_header(head: &[u8]) -> bool {
    if head.len() < 6 {
        return false;
    }
    let count = u16_le(head, 4);
    (1..=256).contains(&count)
}

fn check_isobmff_ftyp_brand(format: &str, head: &[u8]) -> bool {
    if head.len() < 8 || &head[4..8] != b"ftyp" {
        return false;
    }
    let box_size = u32_be(head, 0);
    let major_brand = if box_size == 1 {
        if head.len() < 20 {
            return false;
        }
        let large_size = u64_be(head, 8);
        if large_size < 24 {
            return false;
        }
        &head[16..20]
    } else {
        if box_size < 16 || head.len() < 12 {
            return false;
        }
        &head[8..12]
    };

    let mapped = match major_brand {
        b"qt  " => "mov",
        b"M4A " => "m4a",
        b"M4B " => "m4b",
        b"3gp4" | b"3gp5" | b"3gp6" | b"3gp7" | b"3gp8" | b"3gp9" => "3gp",
        b"3g2a" | b"3g2b" | b"3g2c" => "3g2",
        b"crx " => "cr3",
        b"avif" | b"avis" => "avif",
        b"heic" | b"heix" | b"hevc" | b"hevx" | b"heim" | b"heis" => "heic",
        b"mif1" | b"msf1" | b"heif" => "heif",
        _ => "mp4",
    };

    mapped == format
}

fn check_java_class_version(head: &[u8]) -> bool {
    if head.len() < 8 {
        return false;
    }
    let minor = u16_be(head, 4);
    let major = u16_be(head, 6);
    (minor == 0 || minor == 0xFFFF) && (43..=100).contains(&major)
}

fn is_mp3_frame_sync(b0: u8, b1: u8) -> bool {
    b0 == 0xFF && (b1 & 0xE6) == 0xE2 && (b1 & 0x18) != 0x08
}

fn check_mp3_frame_sync(head: &[u8]) -> bool {
    if head.len() >= 3 && &head[0..3] == b"ID3" {
        if head.len() < 10 {
            return false;
        }
        return head[3] < 0xFF
            && head[6] < 0x80
            && head[7] < 0x80
            && head[8] < 0x80
            && head[9] < 0x80;
    }
    if head.len() < 3 || !is_mp3_frame_sync(head[0], head[1]) {
        return false;
    }
    let bitrate_idx = (head[2] >> 4) & 0x0F;
    let sample_rate_idx = (head[2] >> 2) & 0x03;
    bitrate_idx != 0x0F && sample_rate_idx != 0x03
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn check_onnx_protobuf(head: &[u8]) -> bool {
    if head.len() < 16 || head[0] != 0x08 || !(1..=20).contains(&head[1]) {
        return false;
    }
    let scan = &head[..head.len().min(4096)];
    contains_subslice(scan, b"onnx")
        || contains_subslice(scan, b"pytorch")
        || contains_subslice(scan, b"tf2onnx")
        || contains_subslice(scan, b"keras2onnx")
}

fn check_pdf_header_scan(head: &[u8]) -> bool {
    let scan_limit = head.len().min(1024);
    if scan_limit < 5 {
        return false;
    }
    contains_subslice(&head[..scan_limit], b"%PDF-")
}

fn check_pfx_asn1(head: &[u8]) -> bool {
    if head.len() < 24 || !(head[0..2] == [0x30, 0x82] || head[0..2] == [0x30, 0x80]) {
        return false;
    }
    let scan = &head[..head.len().min(64)];
    let version3 = [0x02, 0x01, 0x03];
    let pkcs7_data_oid = [
        0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01,
    ];
    contains_subslice(scan, &version3) && contains_subslice(scan, &pkcs7_data_oid)
}

fn check_safetensors_header(head: &[u8]) -> bool {
    if head.len() < 20 || head[8] != 0x7B {
        return false;
    }
    let meta_len = u64_le(head, 0);
    if !(2..=100_000_000).contains(&meta_len) {
        return false;
    }
    let check_end = head.len().min(8 + meta_len as usize);
    let json_slice = &head[8..check_end];
    contains_subslice(json_slice, b"\"dtype\"")
        || contains_subslice(json_slice, b"\"__metadata__\"")
        || contains_subslice(json_slice, b"\"shape\"")
}

fn check_sfnt_table_count(head: &[u8]) -> bool {
    if head.len() < 4 {
        return false;
    }
    let is_ttf = head[0..4] == [0x00, 0x01, 0x00, 0x00];
    let is_otf = &head[0..4] == b"OTTO";
    if !is_ttf && !is_otf {
        return false;
    }
    if is_ttf
        && head.len() >= 19
        && (&head[4..19] == b"Standard Jet DB" || &head[4..19] == b"Standard ACE DB")
    {
        return false;
    }
    if head.len() < 12 {
        return true;
    }
    let num_tables = u16_be(head, 4);
    (1..=200).contains(&num_tables)
}

fn check_tar_header_checksum(head: &[u8]) -> bool {
    if head.len() < 512 {
        return false;
    }
    &head[257..263] == b"ustar\0" || &head[257..263] == b"ustar "
}

fn check_tar_ova_ovf(head: &[u8]) -> bool {
    if head.len() < 262 || &head[257..262] != b"ustar" {
        return false;
    }
    let name_end = head[..100].iter().position(|&b| b == 0x00).unwrap_or(100);
    name_end >= 4 && &head[name_end - 4..name_end] == b".ovf"
}

fn is_disallowed_control_cp(cp: u32) -> bool {
    (cp <= 0x1F || (0x7F..=0x9F).contains(&cp)) && cp != 0x09 && cp != 0x0A && cp != 0x0D
}

fn check_text_utf8(head: &[u8]) -> bool {
    if check_text_utf8_path_a(head) {
        return true;
    }
    check_text_utf16_path_b(head)
}

fn check_text_utf8_path_a(head: &[u8]) -> bool {
    if head.is_empty() {
        return false;
    }
    let raw = if head.len() >= 3 && head[0..3] == [0xEF, 0xBB, 0xBF] {
        &head[3..]
    } else {
        head
    };
    if raw.len() < 2 {
        return false;
    }
    let b0 = raw[0];
    if !(b0 == 0x09
        || b0 == 0x0A
        || b0 == 0x0D
        || (0x20..=0x7E).contains(&b0)
        || (0xC2..=0xF4).contains(&b0))
    {
        return false;
    }

    let max_controls = raw.len() / 100;
    let mut control_count: usize = 0;
    let mut ascii_end = raw.len();
    for (idx, &b) in raw.iter().enumerate() {
        if b >= 0x80 {
            ascii_end = idx;
            break;
        }
        if b == 0x00 {
            return false;
        }
        if (b < 0x20 && b != 0x09 && b != 0x0A && b != 0x0D) || b == 0x7F {
            control_count += 1;
            if control_count > max_controls {
                return false;
            }
        }
    }

    if ascii_end == raw.len() {
        return true;
    }

    if raw[ascii_end..].contains(&0x00) {
        return false;
    }

    let s = match std::str::from_utf8(raw) {
        Ok(valid) => valid,
        Err(e) => {
            if e.valid_up_to() > 0 && e.error_len().is_none() {
                std::str::from_utf8(&raw[..e.valid_up_to()]).unwrap()
            } else {
                return false;
            }
        }
    };

    if s.len() < 2 {
        return false;
    }

    let mut total_chars: u64 = 0;
    let mut utf8_controls: u64 = 0;
    for ch in s.chars() {
        total_chars += 1;
        if is_disallowed_control_cp(ch as u32) {
            utf8_controls += 1;
        }
    }

    utf8_controls
        .checked_mul(100)
        .is_some_and(|v| v <= total_chars)
}

fn check_text_utf16_path_b(head: &[u8]) -> bool {
    if head.len() < 4 {
        return false;
    }
    let is_le = if head[0..2] == [0xFF, 0xFE] && !(head[2] == 0x00 && head[3] == 0x00) {
        true
    } else if head[0..2] == [0xFE, 0xFF] {
        false
    } else {
        return false;
    };

    let payload = &head[2..head.len().min(4098)];
    let mut even_len = payload.len() & !1;
    if even_len == 0 {
        return false;
    }
    if even_len >= 4 {
        let last_unit = if is_le {
            u16_le(payload, even_len - 2)
        } else {
            u16_be(payload, even_len - 2)
        };
        if (0xD800..=0xDBFF).contains(&last_unit) {
            even_len -= 2;
        }
    }

    let mut char_count: u64 = 0;
    let mut control_count: u64 = 0;
    let mut i = 0;
    while i < even_len {
        let unit = if is_le {
            u16_le(payload, i)
        } else {
            u16_be(payload, i)
        };
        i += 2;
        let cp = if (0xD800..=0xDBFF).contains(&unit) {
            if i >= even_len {
                return false;
            }
            let lo = if is_le {
                u16_le(payload, i)
            } else {
                u16_be(payload, i)
            };
            i += 2;
            if !(0xDC00..=0xDFFF).contains(&lo) {
                return false;
            }
            0x10000 + (((unit as u32 - 0xD800) << 10) | (lo as u32 - 0xDC00))
        } else if (0xDC00..=0xDFFF).contains(&unit) {
            return false;
        } else {
            unit as u32
        };

        if cp == 0x0000 {
            return false;
        }
        char_count += 1;
        if is_disallowed_control_cp(cp) {
            control_count += 1;
        }
    }

    char_count > 0
        && control_count
            .checked_mul(100)
            .is_some_and(|v| v <= char_count)
}

fn check_tiff_ifd_offset(head: &[u8]) -> bool {
    if head.len() < 8 {
        return false;
    }
    let ifd = if head[0..4] == [0x49, 0x49, 0x2A, 0x00] {
        u32_le(head, 4)
    } else if head[0..4] == [0x4D, 0x4D, 0x00, 0x2A] {
        u32_be(head, 4)
    } else {
        return false;
    };
    (8..=0x7FFF_FFFF).contains(&ifd)
}

fn check_tiff_raw_subtype(format: &str, head: &[u8]) -> bool {
    if head.len() < 12 {
        return false;
    }
    if !(head[0..4] == [0x49, 0x49, 0x2A, 0x00] || head[0..4] == [0x4D, 0x4D, 0x00, 0x2A]) {
        return false;
    }
    let scan = &head[..head.len().min(4096)];
    match format {
        "nef" => contains_subslice(scan, b"NIKON CORPORATION"),
        "arw" => {
            contains_subslice(scan, b"SONY")
                && (contains_subslice(scan, b"ILCE-")
                    || contains_subslice(scan, b"DSC-")
                    || contains_subslice(scan, b"SLT-"))
        }
        "dng" => contains_subslice(scan, b"Adobe") && contains_subslice(scan, b"DNG"),
        _ => false,
    }
}

fn check_pe_overlay(
    ruleset: &CompiledRuleset,
    env: &mut EvalEnv<'_>,
) -> (bool, Option<String>, Map<String, Value>) {
    let unknown = || (true, Some("unknown".to_string()), Map::new());

    if env.head.len() < 0x40 || &env.head[0..2] != b"MZ" {
        return unknown();
    }
    let e_lfanew = u32_le(env.head, 0x3C);
    if e_lfanew < 0x40 {
        return unknown();
    }
    let pe_offset = e_lfanew as u64;
    let Some(coff_start) = pe_offset.checked_add(4) else {
        return unknown();
    };
    let Some(opt_start) = pe_offset.checked_add(24) else {
        return unknown();
    };
    if opt_start > env.head.len() as u64 {
        return unknown();
    }
    if env.head[pe_offset as usize..coff_start as usize] != [0x50, 0x45, 0x00, 0x00] {
        return unknown();
    }

    let num_sections = u16_le(env.head, coff_start as usize + 2);
    let size_of_opt = u16_le(env.head, coff_start as usize + 16);

    let Some(sections_start) = opt_start.checked_add(size_of_opt as u64) else {
        return unknown();
    };
    let Some(table_bytes) = (num_sections as u64).checked_mul(40) else {
        return unknown();
    };
    let Some(sections_end) = sections_start.checked_add(table_bytes) else {
        return unknown();
    };
    if sections_end > env.head.len() as u64 {
        return unknown();
    }

    let max_section_end = if num_sections == 0 {
        sections_start
    } else {
        let mut max_end = sections_end;
        for idx in 0..num_sections as usize {
            let s = sections_start as usize + idx * 40;
            let sec = &env.head[s..s + 40];
            let raw_size = u32_le(sec, 16);
            if raw_size == 0 {
                continue;
            }
            let raw_ptr = u32_le(sec, 20);
            let Some(sec_end) = raw_ptr.checked_add(raw_size) else {
                return unknown();
            };
            if (sec_end as u64) > max_end {
                max_end = sec_end as u64;
            }
        }
        max_end
    };

    if env.size < max_section_end {
        return unknown();
    }
    if env.size == max_section_end {
        return (false, Some("none".to_string()), Map::new());
    }

    let overlay_offset = max_section_end;
    let overlay_size = env.size - max_section_end;
    let probe_len = overlay_size.min(4096) as usize;

    let probe_bytes = if let Some(b) = env.read_from_head_or_tail(overlay_offset, probe_len as u64)
    {
        Ok(b)
    } else {
        env.read_extra(overlay_offset, probe_len)
    };

    let (limited, overlay_format) = match probe_bytes {
        Ok(bytes) if bytes.len() == probe_len => (false, probe_overlay(ruleset, &bytes)),
        _ => (true, None),
    };

    let mut facts = Map::new();
    facts.insert(
        "overlay_format".to_string(),
        match overlay_format {
            Some(f) => Value::String(f),
            None => Value::Null,
        },
    );
    facts.insert("overlay_offset".to_string(), Value::from(overlay_offset));
    facts.insert("overlay_size".to_string(), Value::from(overlay_size));
    (limited, Some("mixed".to_string()), facts)
}

fn check_cfb_cab_streams(env: &mut EvalEnv<'_>) -> (bool, Option<String>, Map<String, Value>) {
    const CFB_MAGIC: [u8; 8] = [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];
    const CFB_MAX_REG_SECTOR: u32 = 0xFFFF_FFFA;
    const CFB_ENDOFCHAIN: u32 = 0xFFFF_FFFE;
    const CFB_NOSTREAM: u32 = 0xFFFF_FFFF;

    let cfb_facts = |cab_bytes: u64, cab_streams: u64, unprobed: u64| {
        let mut facts = Map::new();
        facts.insert("cab_bytes".to_string(), Value::from(cab_bytes));
        facts.insert("cab_streams".to_string(), Value::from(cab_streams));
        facts.insert("unprobed_candidates".to_string(), Value::from(unprobed));
        facts
    };

    if env.head.len() < 512 || env.head[0..8] != CFB_MAGIC {
        return (true, None, cfb_facts(0, 0, 0));
    }
    let major_version = u16_le(env.head, 26);
    if major_version != 3 && major_version != 4 {
        return (true, None, cfb_facts(0, 0, 0));
    }
    if u16_le(env.head, 28) != 0xFFFE {
        return (true, None, cfb_facts(0, 0, 0));
    }
    let (sector_size, entries_per_sector): (usize, usize) = match u16_le(env.head, 30) {
        9 => (512, 4),
        12 => (4096, 32),
        _ => return (true, None, cfb_facts(0, 0, 0)),
    };
    let first_dir_sector = u32_le(env.head, 48);
    if first_dir_sector > CFB_MAX_REG_SECTOR {
        return (true, None, cfb_facts(0, 0, 0));
    }

    let sector_slice_in_head = |sector_id: u32| -> Option<&[u8]> {
        if sector_id > CFB_MAX_REG_SECTOR {
            return None;
        }
        let start = (sector_id as u64)
            .checked_add(1)?
            .checked_mul(sector_size as u64)?;
        let end = start.checked_add(sector_size as u64)?;
        if end > env.head.len() as u64 {
            return None;
        }
        Some(&env.head[start as usize..end as usize])
    };

    let next_fat_sector_in_head = |sector_id: u32| -> Option<u32> {
        let fat_entries_per_sector = sector_size / 4;
        let fat_idx = (sector_id as usize) / fat_entries_per_sector;
        let slot_idx = (sector_id as usize) % fat_entries_per_sector;

        let fat_sector_id = if fat_idx < 109 {
            u32_le(env.head, 76 + fat_idx * 4)
        } else {
            let entries_per_difat = (sector_size / 4) - 1;
            let mut rem = fat_idx - 109;
            let mut difat_sector = u32_le(env.head, 68);
            let num_difat = u32_le(env.head, 72);
            let max_hops = num_difat.clamp(1, 256) as usize;
            let mut visited = HashSet::new();
            let mut resolved = None;
            for _ in 0..max_hops {
                if difat_sector > CFB_MAX_REG_SECTOR || !visited.insert(difat_sector) {
                    return None;
                }
                let difat_slice = sector_slice_in_head(difat_sector)?;
                if rem < entries_per_difat {
                    resolved = Some(u32_le(difat_slice, rem * 4));
                    break;
                }
                rem -= entries_per_difat;
                difat_sector = u32_le(difat_slice, entries_per_difat * 4);
            }
            resolved?
        };

        let fat_slice = sector_slice_in_head(fat_sector_id)?;
        Some(u32_le(fat_slice, slot_idx * 4))
    };

    let max_dir_sectors = MAX_ENTRIES
        .div_ceil(entries_per_sector)
        .saturating_mul(4)
        .max(4);
    let mut visited_dir_sectors = HashSet::new();
    let mut dir_entries: Vec<&[u8]> = Vec::new();
    let mut cur = first_dir_sector;
    let mut chain_limited = false;

    for step in 0..=max_dir_sectors {
        if cur == CFB_ENDOFCHAIN {
            break;
        }
        if step == max_dir_sectors || cur > CFB_MAX_REG_SECTOR || !visited_dir_sectors.insert(cur) {
            chain_limited = true;
            break;
        }
        let Some(sec) = sector_slice_in_head(cur) else {
            chain_limited = true;
            break;
        };
        let mut hit_cap = false;
        for chunk in sec.as_chunks::<128>().0 {
            if dir_entries.len() >= MAX_ENTRIES {
                chain_limited = true;
                hit_cap = true;
                break;
            }
            dir_entries.push(chunk);
        }
        if hit_cap {
            break;
        }
        let Some(next) = next_fat_sector_in_head(cur) else {
            chain_limited = true;
            break;
        };
        cur = next;
    }

    if dir_entries.is_empty() || dir_entries[0][66] != 5 {
        return (true, None, cfb_facts(0, 0, 0));
    }

    let root_child = u32_le(dir_entries[0], 76);
    let mut bst_limited = false;
    struct Candidate {
        dir_id: usize,
        start_sector: u32,
        stream_size: u64,
    }
    let mut candidates = Vec::new();

    if root_child != CFB_NOSTREAM {
        let mut visited_sids = HashSet::new();
        visited_sids.insert(0usize);
        let mut stack = vec![root_child as usize];
        let mut steps: usize = 0;

        while let Some(sid) = stack.pop() {
            if sid == CFB_NOSTREAM as usize {
                continue;
            }
            steps += 1;
            if steps > MAX_ENTRIES || sid >= dir_entries.len() || !visited_sids.insert(sid) {
                bst_limited = true;
                break;
            }
            let entry = dir_entries[sid];
            let left_sid = u32_le(entry, 68);
            let right_sid = u32_le(entry, 72);
            if right_sid != CFB_NOSTREAM {
                stack.push(right_sid as usize);
            }
            if left_sid != CFB_NOSTREAM {
                stack.push(left_sid as usize);
            }
            if entry[66] == 2 {
                let start_sector = u32_le(entry, 116);
                let stream_size = if major_version == 3 {
                    u32_le(entry, 120) as u64
                } else {
                    u64_le(entry, 120)
                };
                if stream_size >= 4096 && start_sector <= CFB_MAX_REG_SECTOR {
                    candidates.push(Candidate {
                        dir_id: sid,
                        start_sector,
                        stream_size,
                    });
                }
            }
        }
    }

    candidates.sort_by(|a, b| {
        b.stream_size
            .cmp(&a.stream_size)
            .then_with(|| a.dir_id.cmp(&b.dir_id))
    });
    candidates.truncate(2);

    let mut cab_streams: u64 = 0;
    let mut cab_bytes: u64 = 0;
    let mut unprobed_candidates: u64 = 0;
    let mut overflow_limited = false;

    for cand in candidates {
        let offset = match (cand.start_sector as u64)
            .checked_add(1)
            .and_then(|v| v.checked_mul(sector_size as u64))
        {
            Some(off) => off,
            None => {
                unprobed_candidates += 1;
                continue;
            }
        };
        let bytes = if let Some(b) = env.read_from_head_or_tail(offset, 4) {
            Ok(b)
        } else {
            env.read_extra(offset, 4)
        };
        match bytes {
            Ok(b) if b.len() >= 4 => {
                if &b[0..4] == b"MSCF" {
                    cab_streams += 1;
                    match cab_bytes.checked_add(cand.stream_size) {
                        Some(sum) => cab_bytes = sum,
                        None => {
                            overflow_limited = true;
                            cab_bytes = u64::MAX;
                        }
                    }
                }
            }
            _ => {
                unprobed_candidates += 1;
            }
        }
    }

    let limited = chain_limited || bst_limited || overflow_limited || (unprobed_candidates > 0);
    (
        limited,
        None,
        cfb_facts(cab_bytes, cab_streams, unprobed_candidates),
    )
}

fn check_zip_central_directory(
    env: &mut EvalEnv<'_>,
) -> (bool, Option<String>, Map<String, Value>) {
    const EOCD_SIG: [u8; 4] = [0x50, 0x4B, 0x05, 0x06];
    const ZIP64_LOCATOR_SIG: [u8; 4] = [0x50, 0x4B, 0x06, 0x07];
    const ZIP64_EOCD_SIG: [u8; 4] = [0x50, 0x4B, 0x06, 0x06];
    const CD_HEADER_SIG: [u8; 4] = [0x50, 0x4B, 0x01, 0x02];

    let limited_unknown = || {
        let mut facts = Map::new();
        facts.insert("compressed_bytes".to_string(), Value::Null);
        facts.insert("compressed_entries".to_string(), Value::Null);
        facts.insert("entries".to_string(), Value::Null);
        facts.insert("stored_bytes".to_string(), Value::Null);
        facts.insert("stored_entries".to_string(), Value::Null);
        (true, Some("unknown".to_string()), facts)
    };

    let Some(tail_start) = env.tail_start() else {
        return limited_unknown();
    };
    if env.tail.len() < 22 {
        return limited_unknown();
    }

    let mut eocd_pos = None;
    for pos in (0..=env.tail.len() - 22).rev() {
        if env.tail[pos..pos + 4] == EOCD_SIG {
            let comment_len = u16_le(env.tail, pos + 20) as usize;
            if pos.checked_add(22).and_then(|v| v.checked_add(comment_len)) == Some(env.tail.len())
            {
                eocd_pos = Some(pos);
                break;
            }
        }
    }
    let Some(pos) = eocd_pos else {
        return limited_unknown();
    };

    let total_entries = u16_le(env.tail, pos + 10);
    let cd_size = u32_le(env.tail, pos + 12);
    let cd_offset = u32_le(env.tail, pos + 16);
    let Some(eocd_file_offset) = tail_start.checked_add(pos as u64) else {
        return limited_unknown();
    };

    let needs_zip64 = total_entries == 0xFFFF || cd_size == 0xFFFF_FFFF || cd_offset == 0xFFFF_FFFF;
    let (expected_entries, cd_size_64, cd_offset_64, dir_end_limit) = if !needs_zip64 {
        (
            total_entries as u64,
            cd_size as u64,
            cd_offset as u64,
            eocd_file_offset,
        )
    } else {
        let Some(loc_start) = pos.checked_sub(20) else {
            return limited_unknown();
        };
        if env.tail[loc_start..loc_start + 4] != ZIP64_LOCATOR_SIG {
            return limited_unknown();
        }
        let z64_eocd_offset = u64_le(env.tail, loc_start + 8);
        let Some(loc_file_offset) = tail_start.checked_add(loc_start as u64) else {
            return limited_unknown();
        };
        if z64_eocd_offset < tail_start {
            return limited_unknown();
        }
        let z64_rel = (z64_eocd_offset - tail_start) as usize;
        let Some(z64_fixed_end) = z64_rel.checked_add(56) else {
            return limited_unknown();
        };
        if z64_fixed_end > loc_start {
            return limited_unknown();
        }
        if env.tail[z64_rel..z64_rel + 4] != ZIP64_EOCD_SIG {
            return limited_unknown();
        }
        let z64_body_size = u64_le(env.tail, z64_rel + 4);
        if z64_body_size < 44 {
            return limited_unknown();
        }
        let Some(z64_record_end) = z64_eocd_offset
            .checked_add(12)
            .and_then(|v| v.checked_add(z64_body_size))
        else {
            return limited_unknown();
        };
        if z64_record_end > loc_file_offset {
            return limited_unknown();
        }
        let z64_entries = u64_le(env.tail, z64_rel + 32);
        let z64_cd_size = u64_le(env.tail, z64_rel + 40);
        let z64_cd_offset = u64_le(env.tail, z64_rel + 48);

        if total_entries != 0xFFFF && z64_entries != total_entries as u64 {
            return limited_unknown();
        }
        if cd_size != 0xFFFF_FFFF && z64_cd_size != cd_size as u64 {
            return limited_unknown();
        }
        if cd_offset != 0xFFFF_FFFF && z64_cd_offset != cd_offset as u64 {
            return limited_unknown();
        }
        (z64_entries, z64_cd_size, z64_cd_offset, z64_eocd_offset)
    };

    if expected_entries > MAX_ENTRIES as u64 || cd_size_64 > env.budget.zip_directory_bytes as u64 {
        return limited_unknown();
    }
    let Some(cd_end) = cd_offset_64.checked_add(cd_size_64) else {
        return limited_unknown();
    };
    if cd_end > env.size || cd_end > dir_end_limit {
        return limited_unknown();
    }

    let cd: Vec<u8> = if env.tail_contains(cd_offset_64, cd_size_64) {
        let s = (cd_offset_64 - tail_start) as usize;
        let e = (cd_end - tail_start) as usize;
        env.tail[s..e].to_vec()
    } else {
        match env.read_zip_directory(cd_offset_64, cd_size_64) {
            Ok(b) if b.len() as u64 == cd_size_64 => b,
            _ => return limited_unknown(),
        }
    };

    let mut p: usize = 0;
    let mut entries: u64 = 0;
    let mut stored_entries: u64 = 0;
    let mut stored_bytes: u64 = 0;
    let mut compressed_entries: u64 = 0;
    let mut compressed_bytes: u64 = 0;

    while p < cd.len() {
        let Some(fixed_end) = p.checked_add(46) else {
            return limited_unknown();
        };
        if fixed_end > cd.len() || cd[p..p + 4] != CD_HEADER_SIG {
            return limited_unknown();
        }
        entries = match entries.checked_add(1) {
            Some(v) if v <= MAX_ENTRIES as u64 => v,
            _ => return limited_unknown(),
        };

        let method = u16_le(&cd, p + 10);
        let comp_32 = u32_le(&cd, p + 20);
        let uncomp_32 = u32_le(&cd, p + 24);
        let fn_len = u16_le(&cd, p + 28) as usize;
        let extra_len = u16_le(&cd, p + 30) as usize;
        let comment_len = u16_le(&cd, p + 32) as usize;

        let Some(extra_start) = fixed_end.checked_add(fn_len) else {
            return limited_unknown();
        };
        let Some(extra_end) = extra_start.checked_add(extra_len) else {
            return limited_unknown();
        };
        let Some(next_p) = extra_end.checked_add(comment_len) else {
            return limited_unknown();
        };
        if next_p > cd.len() {
            return limited_unknown();
        }

        let need_u64 = uncomp_32 == 0xFFFF_FFFF;
        let need_c64 = comp_32 == 0xFFFF_FFFF;
        let mut uncomp_size = uncomp_32 as u64;
        let mut comp_size = comp_32 as u64;
        let mut saw_zip64_extra = false;

        let extra = &cd[extra_start..extra_end];
        let mut ep: usize = 0;
        while ep < extra.len() {
            let Some(hdr_end) = ep.checked_add(4) else {
                return limited_unknown();
            };
            if hdr_end > extra.len() {
                return limited_unknown();
            }
            let tag = u16_le(extra, ep);
            let data_size = u16_le(extra, ep + 2) as usize;
            let Some(data_end) = hdr_end.checked_add(data_size) else {
                return limited_unknown();
            };
            if data_end > extra.len() {
                return limited_unknown();
            }
            if tag == 0x0001 {
                if saw_zip64_extra {
                    return limited_unknown();
                }
                saw_zip64_extra = true;
                let data = &extra[hdr_end..data_end];
                let mut cursor: usize = 0;
                if need_u64 {
                    if cursor + 8 > data.len() {
                        return limited_unknown();
                    }
                    uncomp_size = u64_le(data, cursor);
                    cursor += 8;
                }
                if need_c64 {
                    if cursor + 8 > data.len() {
                        return limited_unknown();
                    }
                    comp_size = u64_le(data, cursor);
                }
            }
            ep = data_end;
        }
        if (need_u64 || need_c64) && !saw_zip64_extra {
            return limited_unknown();
        }

        if method == 0 {
            stored_entries += 1;
            stored_bytes = match stored_bytes.checked_add(uncomp_size) {
                Some(v) => v,
                None => return limited_unknown(),
            };
        } else {
            compressed_entries += 1;
            compressed_bytes = match compressed_bytes.checked_add(comp_size) {
                Some(v) => v,
                None => return limited_unknown(),
            };
        }

        p = next_p;
    }

    if entries != expected_entries {
        return limited_unknown();
    }

    let payload = if entries == 0 {
        "none"
    } else if stored_bytes == 0 && compressed_entries > 0 {
        "compressed"
    } else if compressed_bytes == 0 {
        "none"
    } else {
        "mixed"
    };

    let mut facts = Map::new();
    facts.insert(
        "compressed_bytes".to_string(),
        Value::from(compressed_bytes),
    );
    facts.insert(
        "compressed_entries".to_string(),
        Value::from(compressed_entries),
    );
    facts.insert("entries".to_string(), Value::from(entries));
    facts.insert("stored_bytes".to_string(), Value::from(stored_bytes));
    facts.insert("stored_entries".to_string(), Value::from(stored_entries));
    (false, Some(payload.to_string()), facts)
}

fn load_ruleset(path: &Path) -> CompiledRuleset {
    let raw_str = std::fs::read_to_string(path).expect("read seedarc/rules.json");
    let raw_val: Value = serde_json::from_str(&raw_str).expect("parse seedarc/rules.json");
    assert_no_floats(&raw_val, "rules.json");

    let rules_file: RulesFile =
        serde_json::from_value(raw_val.clone()).expect("deserialize rules.json");

    assert_eq!(rules_file.schema, "kindprobe-seedarc-rules/1");
    let computed_id = compute_ruleset_id_json(&raw_val).expect("compute ruleset_id");
    assert_eq!(
        rules_file.ruleset_id, computed_id,
        "ruleset_id mismatch in seedarc/rules.json"
    );

    // Verify sorting invariants from BRIEF.md §5.2
    for w in rules_file.formats.windows(2) {
        assert!(w[0].id < w[1].id, "formats not sorted by id");
    }
    for w in rules_file.rules.windows(2) {
        assert!(
            w[0].order < w[1].order,
            "rules not strictly sorted by order"
        );
    }
    for w in rules_file.checks.windows(2) {
        assert!(w[0].name < w[1].name, "checks not sorted by name");
    }

    let known_checks: BTreeMap<String, u64> = rules_file
        .checks
        .iter()
        .map(|c| {
            let expected_ver = match c.name.as_str() {
                "binary_not_ascii" | "text_utf8" => 2,
                _ => 1,
            };
            assert_eq!(
                c.version, expected_ver,
                "unexpected check version for {}",
                c.name
            );
            (c.name.clone(), c.version)
        })
        .collect();
    assert_eq!(known_checks.len(), 20, "expected 20 closed checks");

    let mut formats = HashMap::with_capacity(rules_file.formats.len());
    for f in rules_file.formats {
        formats.insert(
            f.id,
            FormatMeta {
                container: f.container,
                payload: f.payload,
                payload_from: f.payload_from,
            },
        );
    }

    let mut rules = Vec::with_capacity(rules_file.rules.len());
    for r in rules_file.rules {
        assert!(
            formats.contains_key(&r.format),
            "rule {} references unknown format {}",
            r.id,
            r.format
        );
        if let Some(ref chk) = r.check {
            assert!(
                known_checks.contains_key(chk),
                "rule {} references unknown check {chk}",
                r.id
            );
        }
        let mut matches = Vec::with_capacity(r.matches.len());
        let mut match_end = 0usize;
        for m in r.matches {
            let at_head = match m.at.as_str() {
                "head" => true,
                "tail" => false,
                other => panic!("unknown match.at: {other}"),
            };
            let pattern = decode_hex(&m.hex).expect("valid pattern hex");
            if at_head {
                match_end = match_end.max(m.offset as usize + pattern.len());
            }
            let mask = match m.mask {
                Some(ref mask_hex) => {
                    let mbytes = decode_hex(mask_hex).expect("valid mask hex");
                    assert_eq!(
                        mbytes.len(),
                        pattern.len(),
                        "mask/hex length mismatch in rule {}",
                        r.id
                    );
                    mbytes
                }
                None => vec![0xFF; pattern.len()],
            };
            matches.push(CompiledMatch {
                at_head,
                offset: m.offset,
                pattern,
                mask,
            });
        }
        rules.push(CompiledRule {
            format: r.format,
            matches,
            match_end,
            check: r.check,
        });
    }

    CompiledRuleset {
        budget: rules_file.budget,
        formats,
        rules,
    }
}

#[test]
fn rules_json_contract_invariants_and_determinism() {
    let rules_bytes = fs::read("seedarc/rules.json").expect("read seedarc/rules.json");
    assert!(
        !rules_bytes.ends_with(b"\n") && !rules_bytes.ends_with(b"\r"),
        "rules.json must NOT have a trailing newline"
    );

    let rules_val: Value = serde_json::from_slice(&rules_bytes).expect("parse rules.json as JSON");
    assert_no_floats(&rules_val, "rules.json");
    assert_eq!(
        to_jcs_bytes(&JcsValue::from_json(&rules_val).unwrap()).unwrap(),
        rules_bytes,
        "rules.json is not strictly RFC 8785 JCS canonical"
    );

    let parsed: RulesFile =
        serde_json::from_value(rules_val.clone()).expect("deserialize RulesFile");
    assert_eq!(parsed.schema, "kindprobe-seedarc-rules/1");
    assert_eq!(parsed.source.kindprobe, env!("CARGO_PKG_VERSION"));
    assert!(!parsed.source.commit.is_empty());

    let expected_ruleset_id = compute_ruleset_id_json(&rules_val).expect("compute_ruleset_id_json");
    assert_eq!(parsed.ruleset_id, expected_ruleset_id);

    assert_eq!(parsed.budget.head, 65_536);
    assert_eq!(parsed.budget.tail, 65_536);
    assert_eq!(parsed.budget.extra_reads, 2);
    assert_eq!(parsed.budget.extra_read_bytes, 4_096);
    assert_eq!(parsed.budget.zip_directory_bytes, 1_048_576);

    assert_eq!(parsed.formats.len(), 563);
    assert_eq!(parsed.formats.len(), PAYLOAD_TABLE.len());
    for (f, p) in parsed.formats.iter().zip(PAYLOAD_TABLE.iter()) {
        assert_eq!(f.id, p.format_id);
        assert_eq!(f.payload, p.default_payload.as_str());
        assert_eq!(f.payload_from.as_deref(), p.payload_from);
    }

    assert_eq!(parsed.checks.len(), CLOSED_CHECKS.len());
    for (c, &(expected_name, expected_ver)) in parsed.checks.iter().zip(CLOSED_CHECKS.iter()) {
        assert_eq!(c.name, expected_name);
        assert_eq!(c.version, expected_ver);
    }

    let format_ids: BTreeSet<&str> = parsed.formats.iter().map(|f| f.id.as_str()).collect();
    let check_names: BTreeSet<&str> = parsed.checks.iter().map(|c| c.name.as_str()).collect();
    let mut used_checks = BTreeSet::new();
    let mut seen_rule_ids = BTreeSet::new();
    for (idx, rule) in parsed.rules.iter().enumerate() {
        assert_eq!(rule.order, idx as u64, "rule order gap/mismatch at {idx}");
        assert!(
            seen_rule_ids.insert(rule.id.as_str()),
            "duplicate rule id: {}",
            rule.id
        );
        assert!(format_ids.contains(rule.format.as_str()));
        if let Some(chk) = &rule.check {
            assert!(check_names.contains(chk.as_str()));
            used_checks.insert(chk.as_str());
        }
    }
    assert_eq!(
        used_checks, check_names,
        "every closed check must be referenced by at least one rule"
    );

    let run1 = export_rules_jcs_bytes(&parsed.source.commit).unwrap();
    let run2 = export_rules_jcs_bytes(&parsed.source.commit).unwrap();
    assert_eq!(run1, run2);
    assert_eq!(run1, rules_bytes);

    let commit = resolve_git_commit();
    let rs1 = build_ruleset(&commit).unwrap();
    let rs2 = build_ruleset(&commit).unwrap();
    assert_eq!(rs1.ruleset_id, expected_ruleset_id);
    assert_eq!(rs1, rs2);
}

#[test]
fn independent_clean_room_evaluator_matches_all_vectors_and_reference() {
    let rules_bytes = fs::read("seedarc/rules.json").expect("read seedarc/rules.json");
    let rules_file: RulesFile = serde_json::from_slice(&rules_bytes).expect("parse rules.json");
    let ruleset = load_ruleset(Path::new("seedarc/rules.json"));

    let vectors_text = fs::read_to_string("seedarc/vectors.jsonl").expect("read vectors.jsonl");
    let rs = build_ruleset(&rules_file.source.commit).unwrap();
    let v_run1 = export_vectors_jsonl_bytes(&rs).unwrap();
    let v_run2 = export_vectors_jsonl_bytes(&rs).unwrap();
    assert_eq!(v_run1, v_run2);
    assert_eq!(v_run1, vectors_text.as_bytes());

    let vectors_file = File::open("seedarc/vectors.jsonl").expect("open seedarc/vectors.jsonl");
    let reader = BufReader::new(vectors_file);

    let mut count = 0usize;
    let mut prev_name: Option<String> = None;
    let mut fmt_pos = BTreeSet::new();
    let mut fmt_neg = BTreeSet::new();
    let mut seen_sizes = BTreeSet::new();
    let mut raw_lines = Vec::new();

    for (idx, line_res) in reader.lines().enumerate() {
        let line = line_res.expect("read line");
        if line.is_empty() {
            continue;
        }
        let raw_val: Value = serde_json::from_str(&line).expect("parse vector JSON");
        assert_no_floats(&raw_val, &format!("vectors.jsonl line {}", idx + 1));
        let jcs_line = to_jcs_string(&JcsValue::from_json(&raw_val).unwrap()).unwrap();
        assert_eq!(
            jcs_line,
            line,
            "vector line {} is not RFC 8785 JCS canonical",
            idx + 1
        );

        let vec_line: VectorLine = serde_json::from_value(raw_val).expect("deserialize VectorLine");
        if let Some(prev) = &prev_name {
            assert!(
                prev < &vec_line.name,
                "vectors.jsonl not strictly sorted by name: {prev} vs {}",
                vec_line.name
            );
        }
        prev_name = Some(vec_line.name.clone());
        seen_sizes.insert(vec_line.size);

        if let Some(id) = vec_line
            .name
            .strip_prefix("fmt-")
            .and_then(|s| s.strip_suffix("-pos"))
        {
            fmt_pos.insert(id.to_string());
        }
        if let Some(id) = vec_line
            .name
            .strip_prefix("fmt-")
            .and_then(|s| s.strip_suffix("-neg"))
        {
            fmt_neg.insert(id.to_string());
        }
        raw_lines.push(line);

        let head = decode_hex(&vec_line.head_hex).expect("decode head_hex");
        let tail = decode_hex(&vec_line.tail_hex).expect("decode tail_hex");
        assert!(
            head.len() <= ruleset.budget.head
                && head.len() as u64 == vec_line.size.min(ruleset.budget.head as u64),
            "head length mismatch on vector `{}`",
            vec_line.name
        );
        assert!(
            tail.len() <= ruleset.budget.tail
                && tail.len() as u64 == vec_line.size.min(ruleset.budget.tail as u64),
            "tail length mismatch on vector `{}`",
            vec_line.name
        );
        let extra: Vec<(u64, Vec<u8>)> = vec_line
            .extra
            .into_iter()
            .map(|e| (e.offset, decode_hex(&e.hex).expect("decode extra hex")))
            .collect();

        // 1. Clean-room independent evaluator
        let mut env = EvalEnv::new(&head, &tail, vec_line.size, &extra, &ruleset.budget);
        let eval_res = evaluate(&ruleset, &mut env);
        let eval_json = eval_res.to_json_value();
        assert_eq!(
            eval_json, vec_line.expect,
            "clean-room evaluator mismatch on vector `{}`",
            vec_line.name
        );

        // 2. Rust reference implementation on the exact same head/tail/size/extra bytes
        let mut source =
            VectorSource::new(head, tail, vec_line.size, extra).expect("construct VectorSource");
        let ref_res = detect_seedarc_source(&mut source).expect("detect_seedarc_source");
        let ref_json = serde_json::to_value(&ref_res).expect("serialize SeedArcResult");
        assert_eq!(
            ref_json, vec_line.expect,
            "reference detect_seedarc_source mismatch on vector `{}`",
            vec_line.name
        );

        count += 1;
    }

    assert_eq!(
        count, 1386,
        "expected 1386 vectors in seedarc/vectors.jsonl"
    );
    assert_eq!(fmt_pos.len(), 563);
    assert_eq!(fmt_neg.len(), 563);

    for &(chk_name, _) in CLOSED_CHECKS {
        let count_prefix = match chk_name {
            "ebml_doctype_webm" => "chk-ebml-doctype-",
            "isobmff_ftyp_brand" => "chk-isobmff-",
            "java_class_version" => "chk-java-class-",
            "mp3_frame_sync" => "chk-mp3-",
            "pdf_header_scan" => "chk-pdf-header-scan-",
            "sfnt_table_count" => "chk-sfnt-",
            "tar_header_checksum" => "chk-tar-checksum-",
            "text_utf8" => "chk-text-utf8-",
            "tiff_ifd_offset" => "chk-tiff-ifd-",
            "tiff_raw_subtype" => "chk-tiff-raw-",
            "zip_central_directory" => "chk-zip-cd-",
            other => {
                let prefix = format!("chk-{}-", other.replace('_', "-"));
                let total = raw_lines
                    .iter()
                    .filter(|l| l.contains(&format!("\"name\":\"{prefix}")))
                    .count();
                assert!(
                    total >= 5,
                    "expected >= 5 vectors for check {chk_name}, got {total}"
                );
                continue;
            }
        };
        let total = raw_lines
            .iter()
            .filter(|l| l.contains(&format!("\"name\":\"{count_prefix}")))
            .count();
        assert!(
            total >= 5,
            "expected >= 5 vectors for check {chk_name}, got {total}"
        );
    }

    for required_size in [0u64, 1, 3, 65_535, 65_536, 131_072, 131_073] {
        assert!(
            seen_sizes.contains(&required_size),
            "missing required boundary size {required_size}"
        );
    }
}

#[test]
fn every_rule_in_rules_json_is_reachable_and_matches_reference() {
    let rules_bytes = fs::read("seedarc/rules.json").expect("read seedarc/rules.json");
    let rules_file: RulesFile = serde_json::from_slice(&rules_bytes).expect("parse rules.json");
    let ruleset = load_ruleset(Path::new("seedarc/rules.json"));

    for rule in &rules_file.rules {
        let mut head_len = 16usize;
        for m in &rule.matches {
            if m.at == "head" {
                head_len = head_len.max(m.offset as usize + m.hex.len() / 2);
            }
        }
        let buf = if rule.format == "dmg" {
            let mut b = vec![0u8; 512];
            b[0..8].copy_from_slice(b"koly\x00\x00\x00\x04");
            b
        } else if rule.format == "text" {
            b"hello world\n".to_vec()
        } else if rule.format == "pdf" {
            b"%PDF-1.7\n".to_vec()
        } else if rule.format == "tar" {
            let mut b = vec![0u8; 512];
            b[257..263].copy_from_slice(if rule.id.contains("space") {
                b"ustar "
            } else {
                b"ustar\0"
            });
            b
        } else if rule.format == "ova" {
            let mut b = vec![0u8; 512];
            b[0..7].copy_from_slice(b"vm.ovf\0");
            b[257..263].copy_from_slice(b"ustar\0");
            b
        } else {
            let extra_min = match rule.check.as_deref() {
                Some("isobmff_ftyp_brand") => 20,
                Some("tiff_raw_subtype") => 64,
                Some("safetensors_header") => 24,
                Some("pfx_asn1") => 24,
                Some("onnx_protobuf") => 16,
                Some("ebml_doctype_webm") => 12,
                Some("sfnt_table_count") => 12,
                Some("tiff_ifd_offset") => 8,
                Some("java_class_version") => 8,
                Some("ico_header") => 6,
                Some("der_nonzero_len") => 6,
                Some("mp3_frame_sync") => 10,
                _ => 0,
            };
            let mut b = vec![0u8; head_len.max(extra_min)];
            for m in &rule.matches {
                if m.at == "head" {
                    let pat = decode_hex(&m.hex).unwrap();
                    let mask = m
                        .mask
                        .as_deref()
                        .map(|h| decode_hex(h).unwrap())
                        .unwrap_or_else(|| vec![0xFFu8; pat.len()]);
                    for i in 0..pat.len() {
                        b[m.offset as usize + i] = pat[i] & mask[i];
                    }
                }
            }
            match rule.check.as_deref() {
                Some("binary_not_ascii") => {
                    let scan_end = b.len().min(head_len.max(16));
                    let mut placed = false;
                    for (pos, byte) in b.iter_mut().enumerate().take(scan_end) {
                        let in_pat = rule.matches.iter().any(|c| {
                            c.at == "head"
                                && c.mask.as_deref() != Some("00")
                                && pos >= c.offset as usize
                                && pos < c.offset as usize + c.hex.len() / 2
                        });
                        if !in_pat {
                            *byte = 0x80;
                            placed = true;
                            break;
                        }
                    }
                    if !placed {
                        let last = b.len() - 1;
                        b[last] = 0x80;
                    }
                }
                Some("der_nonzero_len") => {
                    b[2] = 0x00;
                    b[3] = 0x10;
                }
                Some("ebml_doctype_webm") => b[4..11].copy_from_slice(b"\x42\x82\x84webm"),
                Some("ico_header") => {
                    b[4] = 1;
                    b[5] = 0;
                }
                Some("isobmff_ftyp_brand") => {
                    if rule.id.starts_with("isobmff-ftyp-") {
                        // Non-zero byte 0 exercises generic ftyp rules without matching 00 00 00 ftyp
                        b[0..4].copy_from_slice(&0x0100_0000u32.to_be_bytes());
                    } else {
                        b[0..4].copy_from_slice(&20u32.to_be_bytes());
                    }
                    b[4..8].copy_from_slice(b"ftyp");
                    let brand: &[u8; 4] = match rule.format.as_str() {
                        "mov" => b"qt  ",
                        "m4a" => b"M4A ",
                        "m4b" => b"M4B ",
                        "3gp" => b"3gp4",
                        "3g2" => b"3g2a",
                        "cr3" => b"crx ",
                        "avif" => b"avif",
                        "heic" => b"heic",
                        "heif" => b"mif1",
                        _ => b"isom",
                    };
                    b[8..12].copy_from_slice(brand);
                }
                Some("java_class_version") => {
                    b[6..8].copy_from_slice(&52u16.to_be_bytes());
                }
                Some("mp3_frame_sync") => {
                    if b.starts_with(b"ID3") {
                        b[3] = 3;
                    } else {
                        b[0] = 0xFF;
                        b[1] = 0xFB;
                        b[2] = 0x90;
                    }
                }
                Some("onnx_protobuf") => {
                    b[0] = 0x08;
                    b[1] = 0x09;
                    b[2..6].copy_from_slice(b"onnx");
                }
                Some("pfx_asn1") => {
                    b[4..7].copy_from_slice(b"\x02\x01\x03");
                    b[8..19].copy_from_slice(b"\x06\x09\x2A\x86\x48\x86\xF7\x0D\x01\x07\x01");
                }
                Some("safetensors_header") => {
                    b[0..8].copy_from_slice(&14u64.to_le_bytes());
                    b[8..22].copy_from_slice(b"{\"dtype\":\"F32\"");
                }
                Some("sfnt_table_count") => {
                    b[4..6].copy_from_slice(&12u16.to_be_bytes());
                }
                Some("tiff_ifd_offset") => {
                    if b.starts_with(b"II*\0") {
                        b[4..8].copy_from_slice(&8u32.to_le_bytes());
                    } else {
                        b[4..8].copy_from_slice(&8u32.to_be_bytes());
                    }
                }
                Some("tiff_raw_subtype") => {
                    if b.starts_with(b"II*\0") {
                        b[4..8].copy_from_slice(&8u32.to_le_bytes());
                    } else {
                        b[4..8].copy_from_slice(&8u32.to_be_bytes());
                    }
                    let marker: &[u8] = match rule.format.as_str() {
                        "nef" => b"NIKON CORPORATION",
                        "arw" => b"SONY ILCE-7",
                        "dng" => b"Adobe DNG",
                        _ => b"",
                    };
                    b[16..16 + marker.len()].copy_from_slice(marker);
                }
                _ => {}
            }
            b
        };

        let mut vec_src = VectorSource::from_slice(&buf);
        let ref_res = detect_seedarc_source(&mut vec_src).unwrap();
        let ref_json = serde_json::to_value(&ref_res).unwrap();

        let win = vec_src.window();
        let mut env = EvalEnv::new(win.head, win.tail, win.size, &[], &ruleset.budget);
        let eval_json = evaluate(&ruleset, &mut env).to_json_value();

        assert_eq!(
            eval_json, ref_json,
            "parity mismatch for rule {} (format {})",
            rule.id, rule.format
        );
        assert_eq!(
            ref_res.format.as_deref(),
            Some(rule.format.as_str()),
            "rule {} unexpectedly shadowed by {:?}",
            rule.id,
            ref_res.format
        );
    }
}

struct RecordingSeekSource<'a> {
    inner: SeekableSource<Cursor<&'a [u8]>>,
    recorded: Vec<(u64, Vec<u8>)>,
}

impl<'a> RecordingSeekSource<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            inner: SeekableSource::new(Cursor::new(data)).unwrap(),
            recorded: Vec::new(),
        }
    }
}

impl ExtraSource for RecordingSeekSource<'_> {
    fn window(&self) -> InputWindow<'_> {
        self.inner.window()
    }

    fn budget(&self) -> SeedArcBudget {
        self.inner.budget()
    }

    fn read_extra(&mut self, offset: u64, max_len: usize) -> Result<Vec<u8>, ExtraReadError> {
        let b = self.inner.read_extra(offset, max_len)?;
        self.recorded.push((offset, b.clone()));
        Ok(b)
    }

    fn read_zip_directory(&mut self, offset: u64, len: usize) -> Result<Vec<u8>, ExtraReadError> {
        let b = self.inner.read_zip_directory(offset, len)?;
        self.recorded.push((offset, b.clone()));
        Ok(b)
    }

    fn remaining_extra_reads(&self) -> usize {
        self.inner.remaining_extra_reads()
    }

    fn zip_directory_used(&self) -> bool {
        self.inner.zip_directory_used()
    }
}

#[test]
fn differential_fuzz_clean_room_evaluator_matches_reference() {
    let ruleset = load_ruleset(Path::new("seedarc/rules.json"));

    let check_case = |label: &str, data: &[u8]| {
        let mut rec = RecordingSeekSource::new(data);
        let ref_res = detect_seedarc_source(&mut rec).expect("detect_seedarc_source");
        let ref_json = serde_json::to_value(&ref_res).unwrap();

        let win = rec.window();
        let mut env = EvalEnv::new(win.head, win.tail, win.size, &rec.recorded, &ruleset.budget);
        let eval_json = evaluate(&ruleset, &mut env).to_json_value();

        assert_eq!(
            eval_json,
            ref_json,
            "differential mismatch on {label} (len={}, prefix={:02x?})",
            data.len(),
            &data[..data.len().min(16)]
        );
    };

    // 1. Targeted adversarial & regression cases
    let targeted: &[(&str, &[u8])] = &[
        ("empty", b""),
        ("pdf-trunc-3", b"%PD"),
        ("pk-2b", b"PK"),
        ("pk-text", b"PK=123\n"),
        ("gif-trunc-4", b"GIF8"),
        ("id3-text", b"ID3=tag\n"),
        ("mz-2b", b"MZ"),
        ("mz-3b-ascii", b"MZa"),
        ("mz-text", b"MZ-1000 manual\n"),
        ("mz-4b-dos", b"MZ\x90\x00"),
        ("riff-unkn-bin", b"RIFF\x10\x00\x00\x00UNKN"),
        ("riff-unkn-text", b"RIFF1234UNKN text\n"),
        ("itemfree-text", b"Itemfree shipping\n"),
        ("roomfree-text", b"Roomfree layout\n"),
        ("ftypmoov-text", b"ftypmoov\n"),
        ("true-text", b"true\n"),
        ("dar-4b", &[0x00, 0x00, 0x00, 0x7B]),
        ("h264-5b", &[0x00, 0x00, 0x00, 0x01, 0x67]),
        ("h265-6b", &[0x00, 0x00, 0x00, 0x01, 0x40, 0x01]),
        ("mp4-trunc-6b", b"\x00\x00\x00\x14ft"),
        ("reason-text", b"REASON: cancelled\n"),
        ("logg-text", b"LOGGING=debug\n"),
        ("mac-text", b"MAC OS X\n"),
        ("open-text", b"OPENSSH CONFIG\n"),
        ("lha-flag-text", b"  -lh   human sizes\n"),
        ("scca-text", b"1234SCCA race\n"),
        ("tfl3-text", b"testTFL3 line\n"),
        ("duck-text", b"01234567DUCK soup\n"),
    ];
    for &(label, data) in targeted {
        check_case(label, data);
    }

    // Backup.ovf / G-prefixed OVA tar header (tests Phase 1 vs Phase 2 ordering)
    let mut g_ova = vec![0u8; 512];
    g_ova[0..9].copy_from_slice(b"Guest.ovf");
    g_ova[257..263].copy_from_slice(b"ustar\0");
    check_case("g-prefixed-ova", &g_ova);

    let mut b_ova = vec![0u8; 512];
    b_ova[0..10].copy_from_slice(b"Backup.ovf");
    b_ova[257..263].copy_from_slice(b"ustar\0");
    check_case("b-prefixed-ova", &b_ova);

    // 2. Deterministic PRNG differential fuzzing (5,000 mutated / random / ASCII / binary inputs)
    let mut state: u64 = 0x5EED_A2C2_2026_1129;
    let mut next_u64 = || -> u64 {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };

    let seeds: &[&[u8]] = &[
        b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR",
        b"\xFF\xD8\xFF\xE0\x00\x10JFIF",
        b"GIF89a\x01\x00\x01\x00",
        b"GGUF\x03\x00\x00\x00",
        b"RIFF$\x00\x00\x00WAVEfmt ",
        b"PK\x03\x04\x14\x00\x00\x00",
        b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1",
        b"\x7FELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00",
        b"MZ\x90\x00\x03\x00\x00\x00",
        b"\x00\x00\x00\x14ftypisom\x00\x00\x02\x00",
        b"%PDF-1.7\n",
        b"\xFF\xFEh\x00e\x00l\x00l\x00o\x00",
        b"Plain ASCII line for differential fuzzing.\n",
    ];

    for iter in 0..5_000usize {
        let mode = next_u64() % 4;
        let buf: Vec<u8> = match mode {
            0 => {
                // Random binary length 0..=1200
                let len = (next_u64() as usize) % 1201;
                (0..len).map(|_| (next_u64() & 0xFF) as u8).collect()
            }
            1 => {
                // Random printable ASCII length 0..=1200
                let len = (next_u64() as usize) % 1201;
                (0..len)
                    .map(|_| {
                        let r = (next_u64() % 98) as u8;
                        match r {
                            95 => b'\n',
                            96 => b'\r',
                            97 => b'\t',
                            _ => 0x20 + r,
                        }
                    })
                    .collect()
            }
            2 => {
                // Mutated & truncated known magic seed
                let seed = seeds[(next_u64() as usize) % seeds.len()];
                let cut = (next_u64() as usize) % (seed.len() + 8);
                let mut v = seed[..cut.min(seed.len())].to_vec();
                while v.len() < cut {
                    v.push((next_u64() & 0xFF) as u8);
                }
                if !v.is_empty() && (next_u64() & 1) == 0 {
                    let idx = (next_u64() as usize) % v.len();
                    v[idx] ^= 1u8 << (next_u64() % 8);
                }
                v
            }
            _ => {
                // Non-zero offset ASCII word embedded in ASCII or zero-padded buffer
                let len = 8 + ((next_u64() as usize) % 600);
                let fill = if (next_u64() & 1) == 0 { b'A' } else { 0u8 };
                let mut v = vec![fill; len];
                let words: &[&[u8]] = &[
                    b"DICM",
                    b"SCRM",
                    b"MAP ",
                    b"SEGA",
                    b"DUCK",
                    b"SCCA",
                    b"TFL3",
                    b"-lh5-",
                    b"ftyp",
                    b"ustar\0",
                    b"%PDF-",
                    b"koly\x00\x00\x00\x04",
                ];
                let w = words[(next_u64() as usize) % words.len()];
                if w.len() <= v.len() {
                    let off = (next_u64() as usize) % (v.len() - w.len() + 1);
                    v[off..off + w.len()].copy_from_slice(w);
                }
                v
            }
        };
        check_case(&format!("fuzz-{iter}"), &buf);
    }
}

// =============================================================================
// Independent Clean-Room Evaluator for `seedarc-r2.1` (`classes.json` + `CLASSES.md`)
// Does NOT call `kindprobe::classify` or `kindprobe::seedarc::packed` during evaluation.
// =============================================================================

#[derive(Debug, Deserialize)]
struct ClassesFormatEntry {
    id: String,
    class: String,
}

#[derive(Debug, Deserialize)]
struct ClassesSuffixEntry {
    suffix: String,
    class: String,
}

#[derive(Debug, Deserialize)]
struct ClassesExtEntry {
    ext: String,
    class: String,
}

#[derive(Debug, Deserialize)]
struct ClassesExactEntry {
    name: String,
    class: String,
}

#[derive(Debug, Deserialize)]
struct ClassesNamesSection {
    suffixes: Vec<ClassesSuffixEntry>,
    extensions: Vec<ClassesExtEntry>,
    exact: Vec<ClassesExactEntry>,
}

#[derive(Debug, Deserialize)]
struct ClassesFile {
    schema: String,
    classes_id: String,
    ruleset_id: String,
    source: SourceSpec,
    classes: Vec<String>,
    formats: Vec<ClassesFormatEntry>,
    names: ClassesNamesSection,
}

#[derive(Debug, Deserialize)]
struct ClassVectorLine {
    name: String,
    file_name: String,
    size: u64,
    head_hex: String,
    tail_hex: String,
    extra: Vec<VectorExtra>,
    expect: Value,
}

struct CleanRoomClassesTable {
    formats: HashMap<String, String>,
    suffixes: Vec<(String, String)>,
    extensions: HashMap<String, String>,
    exact: HashMap<String, String>,
}

impl CleanRoomClassesTable {
    fn from_file(doc: &ClassesFile) -> Self {
        let mut formats = HashMap::with_capacity(doc.formats.len());
        for f in &doc.formats {
            formats.insert(f.id.clone(), f.class.clone());
        }
        let suffixes = doc
            .names
            .suffixes
            .iter()
            .map(|s| (s.suffix.clone(), s.class.clone()))
            .collect();
        let mut extensions = HashMap::with_capacity(doc.names.extensions.len());
        for e in &doc.names.extensions {
            extensions.insert(e.ext.clone(), e.class.clone());
        }
        let mut exact = HashMap::with_capacity(doc.names.exact.len());
        for x in &doc.names.exact {
            exact.insert(x.name.clone(), x.class.clone());
        }
        Self {
            formats,
            suffixes,
            extensions,
            exact,
        }
    }

    fn lookup_name(&self, path_or_name: &str) -> Option<&str> {
        let seg = match path_or_name.rfind(['/', '\\']) {
            Some(i) => &path_or_name[i + 1..],
            None => path_or_name,
        };
        if seg.is_empty() {
            return None;
        }
        let lower_bytes: Vec<u8> = seg
            .as_bytes()
            .iter()
            .map(|&b| if b.is_ascii_uppercase() { b + 32 } else { b })
            .collect();
        let lower = std::str::from_utf8(&lower_bytes).expect("ASCII lower preserves UTF-8");

        for (suf, cls) in &self.suffixes {
            if lower.ends_with(suf.as_str()) {
                return Some(cls.as_str());
            }
        }
        match lower.rfind('.') {
            None | Some(0) => {
                if self.extensions.get(lower).map(String::as_str) == Some("source_text") {
                    return Some("source_text");
                }
                self.exact.get(lower).map(String::as_str)
            }
            Some(pos) => self.extensions.get(&lower[pos..]).map(String::as_str),
        }
    }

    fn classify_by_name(&self, path_or_name: &str) -> &str {
        self.lookup_name(path_or_name)
            .unwrap_or("other_compressible")
    }
}

fn clean_room_sniff_text(head: &[u8]) -> &'static str {
    let mut s = head;
    if s.starts_with(b"\xEF\xBB\xBF") {
        s = &s[3..];
    }
    let start = s
        .iter()
        .position(|&b| !matches!(b, b' ' | b'\t' | b'\n' | b'\r'))
        .unwrap_or(s.len());
    s = &s[start..];
    if s.starts_with(b"<?xml") {
        return "structured";
    }
    if clean_room_is_json_prefix(s) {
        "structured"
    } else {
        "source_text"
    }
}

fn clean_room_is_json_prefix(s: &[u8]) -> bool {
    const MAX_DEPTH: usize = 64;
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum C {
        Obj,
        Arr,
    }
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum N {
        Minus,
        Zero,
        Int,
        Dot,
        Frac,
        Exp,
        ExpSign,
        ExpDig,
    }
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum S {
        ArrFirst,
        Val,
        KeyOrEnd,
        Key,
        Colon,
        CommaOrEnd,
        Done,
        Str(bool),
        Esc(bool),
        Uni(bool, u8),
        Num(N),
        Lit(&'static [u8], u8),
    }

    let ws = |b: u8| matches!(b, b' ' | b'\t' | b'\n' | b'\r');
    let Some(&first) = s.first() else {
        return false;
    };
    let mut stk = [C::Obj; MAX_DEPTH];
    let mut d = 1usize;
    let mut st = match first {
        b'{' => {
            stk[0] = C::Obj;
            S::KeyOrEnd
        }
        b'[' => {
            stk[0] = C::Arr;
            S::ArrFirst
        }
        _ => return false,
    };
    let mut sep = false;
    let mut i = 1usize;
    while i < s.len() {
        let b = s[i];
        match st {
            S::Str(k) => {
                if b == b'"' {
                    st = if k { S::Colon } else { S::CommaOrEnd };
                } else if b == b'\\' {
                    st = S::Esc(k);
                } else if b < 0x20 {
                    return false;
                }
                i += 1;
            }
            S::Esc(k) => {
                match b {
                    b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => st = S::Str(k),
                    b'u' => st = S::Uni(k, 4),
                    _ => return false,
                }
                i += 1;
            }
            S::Uni(k, r) => {
                if !b.is_ascii_hexdigit() {
                    return false;
                }
                st = if r <= 1 { S::Str(k) } else { S::Uni(k, r - 1) };
                i += 1;
            }
            S::Lit(t, p) => {
                if b != t[p as usize] {
                    return false;
                }
                st = if (p as usize) + 1 >= t.len() {
                    S::CommaOrEnd
                } else {
                    S::Lit(t, p + 1)
                };
                i += 1;
            }
            S::Num(n) => match n {
                N::Minus => {
                    if b == b'0' {
                        st = S::Num(N::Zero);
                        i += 1;
                    } else if (b'1'..=b'9').contains(&b) {
                        st = S::Num(N::Int);
                        i += 1;
                    } else {
                        return false;
                    }
                }
                N::Zero => match b {
                    b'.' => {
                        st = S::Num(N::Dot);
                        i += 1;
                    }
                    b'e' | b'E' => {
                        st = S::Num(N::Exp);
                        i += 1;
                    }
                    _ if ws(b) || matches!(b, b',' | b'}' | b']') => st = S::CommaOrEnd,
                    _ => return false,
                },
                N::Int => match b {
                    b'0'..=b'9' => i += 1,
                    b'.' => {
                        st = S::Num(N::Dot);
                        i += 1;
                    }
                    b'e' | b'E' => {
                        st = S::Num(N::Exp);
                        i += 1;
                    }
                    _ if ws(b) || matches!(b, b',' | b'}' | b']') => st = S::CommaOrEnd,
                    _ => return false,
                },
                N::Dot => {
                    if b.is_ascii_digit() {
                        st = S::Num(N::Frac);
                        i += 1;
                    } else {
                        return false;
                    }
                }
                N::Frac => match b {
                    b'0'..=b'9' => i += 1,
                    b'e' | b'E' => {
                        st = S::Num(N::Exp);
                        i += 1;
                    }
                    _ if ws(b) || matches!(b, b',' | b'}' | b']') => st = S::CommaOrEnd,
                    _ => return false,
                },
                N::Exp => match b {
                    b'+' | b'-' => {
                        st = S::Num(N::ExpSign);
                        i += 1;
                    }
                    b'0'..=b'9' => {
                        st = S::Num(N::ExpDig);
                        i += 1;
                    }
                    _ => return false,
                },
                N::ExpSign => {
                    if b.is_ascii_digit() {
                        st = S::Num(N::ExpDig);
                        i += 1;
                    } else {
                        return false;
                    }
                }
                N::ExpDig => match b {
                    b'0'..=b'9' => i += 1,
                    _ if ws(b) || matches!(b, b',' | b'}' | b']') => st = S::CommaOrEnd,
                    _ => return false,
                },
            },
            S::KeyOrEnd => {
                if ws(b) {
                    i += 1;
                } else if b == b'"' {
                    st = S::Str(true);
                    i += 1;
                } else if b == b'}' {
                    d -= 1;
                    st = if d == 0 { S::Done } else { S::CommaOrEnd };
                    i += 1;
                } else {
                    return false;
                }
            }
            S::Key => {
                if ws(b) {
                    i += 1;
                } else if b == b'"' {
                    st = S::Str(true);
                    i += 1;
                } else {
                    return false;
                }
            }
            S::Colon => {
                if ws(b) {
                    i += 1;
                } else if b == b':' {
                    sep = true;
                    st = S::Val;
                    i += 1;
                } else {
                    return false;
                }
            }
            S::ArrFirst | S::Val => {
                if ws(b) {
                    i += 1;
                } else if b == b']' && st == S::ArrFirst {
                    d -= 1;
                    st = if d == 0 { S::Done } else { S::CommaOrEnd };
                    i += 1;
                } else {
                    match b {
                        b'{' => {
                            if d >= MAX_DEPTH {
                                return false;
                            }
                            stk[d] = C::Obj;
                            d += 1;
                            st = S::KeyOrEnd;
                        }
                        b'[' => {
                            if d >= MAX_DEPTH {
                                return false;
                            }
                            stk[d] = C::Arr;
                            d += 1;
                            st = S::ArrFirst;
                        }
                        b'"' => st = S::Str(false),
                        b'-' => st = S::Num(N::Minus),
                        b'0' => st = S::Num(N::Zero),
                        b'1'..=b'9' => st = S::Num(N::Int),
                        b't' => st = S::Lit(b"true", 1),
                        b'f' => st = S::Lit(b"false", 1),
                        b'n' => st = S::Lit(b"null", 1),
                        _ => return false,
                    }
                    i += 1;
                }
            }
            S::CommaOrEnd => {
                if ws(b) {
                    i += 1;
                } else if b == b',' {
                    sep = true;
                    st = match stk[d - 1] {
                        C::Obj => S::Key,
                        C::Arr => S::Val,
                    };
                    i += 1;
                } else if (b == b'}' && stk[d - 1] == C::Obj) || (b == b']' && stk[d - 1] == C::Arr)
                {
                    d -= 1;
                    st = if d == 0 { S::Done } else { S::CommaOrEnd };
                    i += 1;
                } else {
                    return false;
                }
            }
            S::Done => {
                if ws(b) {
                    i += 1;
                } else {
                    return false;
                }
            }
        }
    }
    sep
}

fn clean_room_packed_bytes(res: &EvalResult, size: u64, ruleset: &CompiledRuleset) -> Option<u64> {
    if res.limited {
        return None;
    }
    let cand = match res.payload.as_str() {
        "compressed" => Some(size),
        "none" => Some(0),
        _ => match res.format.as_deref() {
            Some("zip") if res.payload == "mixed" => {
                res.facts.get("compressed_bytes").and_then(Value::as_u64)
            }
            Some("pe") => {
                let ov_size = res.facts.get("overlay_size").and_then(Value::as_u64)?;
                let ov_fmt = res.facts.get("overlay_format").and_then(Value::as_str)?;
                let meta = ruleset.formats.get(ov_fmt)?;
                if meta.payload == "compressed" {
                    Some(ov_size)
                } else {
                    None
                }
            }
            Some("cfb") => {
                let streams = res.facts.get("cab_streams").and_then(Value::as_u64)?;
                if streams > 0 {
                    res.facts.get("cab_bytes").and_then(Value::as_u64)
                } else {
                    None
                }
            }
            _ => None,
        },
    };
    cand.filter(|&v| v <= size)
}

#[test]
fn independent_clean_room_evaluator_matches_classes_json_and_all_class_vectors() {
    let rules_bytes = fs::read("seedarc/rules.json").expect("read seedarc/rules.json");
    let rules_file: RulesFile = serde_json::from_slice(&rules_bytes).expect("parse rules.json");
    let ruleset = load_ruleset(Path::new("seedarc/rules.json"));

    let classes_bytes = fs::read("seedarc/classes.json").expect("read seedarc/classes.json");
    assert!(
        !classes_bytes.ends_with(b"\n"),
        "seedarc/classes.json must not end with a trailing newline"
    );
    let classes_val: Value = serde_json::from_slice(&classes_bytes).expect("parse classes.json");
    assert_no_floats(&classes_val, "classes.json");
    let canonical_classes = to_jcs_bytes(&JcsValue::from_json(&classes_val).unwrap()).unwrap();
    assert_eq!(
        canonical_classes, classes_bytes,
        "seedarc/classes.json is not canonical RFC 8785 JCS"
    );

    let classes_file: ClassesFile =
        serde_json::from_value(classes_val.clone()).expect("deserialize ClassesFile");
    assert_eq!(classes_file.schema, "kindprobe-seedarc-classes/1");
    assert_eq!(classes_file.ruleset_id, rules_file.ruleset_id);
    assert_eq!(
        classes_file.classes_id,
        compute_classes_id_json(&classes_val).unwrap()
    );
    assert_eq!(
        classes_file.classes,
        vec![
            "source_text",
            "executable_lib",
            "structured",
            "other_compressible",
            "compressed"
        ]
    );
    assert!(!classes_file.source.kindprobe.is_empty());
    assert!(!classes_file.source.commit.is_empty());

    // Exact 563-format coverage and sortedness
    assert_eq!(classes_file.formats.len(), rules_file.formats.len());
    for w in classes_file.formats.windows(2) {
        assert!(w[0].id.as_bytes() < w[1].id.as_bytes());
    }
    let rule_ids: BTreeSet<&str> = rules_file.formats.iter().map(|f| f.id.as_str()).collect();
    let cls_ids: BTreeSet<&str> = classes_file.formats.iter().map(|f| f.id.as_str()).collect();
    assert_eq!(rule_ids, cls_ids);

    for w in classes_file.names.suffixes.windows(2) {
        assert!(w[0].suffix.as_bytes() < w[1].suffix.as_bytes());
    }
    for w in classes_file.names.extensions.windows(2) {
        assert!(w[0].ext.as_bytes() < w[1].ext.as_bytes());
    }
    for w in classes_file.names.exact.windows(2) {
        assert!(w[0].name.as_bytes() < w[1].name.as_bytes());
    }

    let table = CleanRoomClassesTable::from_file(&classes_file);
    assert_eq!(
        table.formats.get("text").map(String::as_str),
        Some("source_text")
    );

    // Evaluate all vectors in seedarc/class-vectors.jsonl
    let f = File::open("seedarc/class-vectors.jsonl").expect("open seedarc/class-vectors.jsonl");
    let reader = BufReader::new(f);
    let mut count = 0usize;
    let mut prev_name: Option<String> = None;

    for (idx, line_res) in reader.lines().enumerate() {
        let line = line_res.expect("read line");
        if line.is_empty() {
            continue;
        }
        let raw_val: Value = serde_json::from_str(&line).expect("parse class vector JSON");
        assert_no_floats(&raw_val, &format!("class-vectors.jsonl line {}", idx + 1));
        let jcs_line = to_jcs_string(&JcsValue::from_json(&raw_val).unwrap()).unwrap();
        assert_eq!(
            jcs_line,
            line,
            "class vector line {} is not RFC 8785 JCS canonical",
            idx + 1
        );

        let vec_line: ClassVectorLine =
            serde_json::from_value(raw_val).expect("deserialize ClassVectorLine");
        if let Some(prev) = &prev_name {
            assert!(
                prev < &vec_line.name,
                "class-vectors.jsonl not strictly sorted by name: {prev} vs {}",
                vec_line.name
            );
        }
        prev_name = Some(vec_line.name.clone());

        let head = decode_hex(&vec_line.head_hex).expect("decode head_hex");
        let tail = decode_hex(&vec_line.tail_hex).expect("decode tail_hex");
        let extra: Vec<(u64, Vec<u8>)> = vec_line
            .extra
            .into_iter()
            .map(|e| (e.offset, decode_hex(&e.hex).expect("decode extra hex")))
            .collect();

        // 1. Pure clean-room evaluation using ONLY rules.json + classes.json + CHECKS.md + CLASSES.md
        let mut env = EvalEnv::new(&head, &tail, vec_line.size, &extra, &ruleset.budget);
        let eval_res = evaluate(&ruleset, &mut env);
        let class_by_name = table.classify_by_name(&vec_line.file_name).to_string();
        let class = match eval_res.format.as_deref() {
            Some("text") => match table.lookup_name(&vec_line.file_name) {
                Some("source_text") => "source_text".to_string(),
                Some("structured") => "structured".to_string(),
                _ => clean_room_sniff_text(&head).to_string(),
            },
            Some(fmt) => table
                .formats
                .get(fmt)
                .cloned()
                .expect("every format in rules.json must exist in classes.json"),
            None => table.classify_by_name(&vec_line.file_name).to_string(),
        };
        let packed_bytes = clean_room_packed_bytes(&eval_res, vec_line.size, &ruleset);

        let mut eval_expect = match eval_res.to_json_value() {
            Value::Object(m) => m,
            _ => unreachable!(),
        };
        eval_expect.insert("class".to_string(), Value::String(class));
        eval_expect.insert("class_by_name".to_string(), Value::String(class_by_name));
        eval_expect.insert(
            "packed_bytes".to_string(),
            match packed_bytes {
                Some(n) => Value::Number(n.into()),
                None => Value::Null,
            },
        );
        assert_eq!(
            Value::Object(eval_expect),
            vec_line.expect,
            "clean-room evaluator mismatch on class vector `{}`",
            vec_line.name
        );

        // 2. Reference implementation parity
        let mut src =
            VectorSource::new(head, tail, vec_line.size, extra).expect("construct VectorSource");
        let (ref_res, ref_cls) =
            detect_seedarc_classified_source(&mut src, Some(&vec_line.file_name))
                .expect("detect_seedarc_classified_source");
        let mut ref_expect = match serde_json::to_value(&ref_res).unwrap() {
            Value::Object(m) => m,
            _ => unreachable!(),
        };
        ref_expect.insert(
            "class".to_string(),
            Value::String(ref_cls.class.as_str().to_string()),
        );
        ref_expect.insert(
            "class_by_name".to_string(),
            Value::String(ref_cls.class_by_name.as_str().to_string()),
        );
        ref_expect.insert(
            "packed_bytes".to_string(),
            match ref_cls.packed_bytes {
                Some(n) => Value::Number(n.into()),
                None => Value::Null,
            },
        );
        assert_eq!(
            Value::Object(ref_expect),
            vec_line.expect,
            "reference mismatch on class vector `{}`",
            vec_line.name
        );

        count += 1;
    }

    assert_eq!(
        count, 444,
        "expected 444 vectors in seedarc/class-vectors.jsonl"
    );
}
