#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::Path;

use kindprobe::export::jcs::compute_ruleset_id_json;
use kindprobe::seedarc::{detect_seedarc_source, VectorSource};
use serde::Deserialize;
use serde_json::{Map, Value};

const MAX_ENTRIES: usize = 10_000;

#[derive(Debug, Deserialize)]
struct RulesFile {
    schema: String,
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
            } else if !run_recognition_check(check_name, &rule.format, env.head) {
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
                && !run_recognition_check(check_name, &rule.format, probe_bytes)
            {
                continue;
            }
        }
        return Some(rule.format.clone());
    }
    None
}

fn run_recognition_check(name: &str, format: &str, head: &[u8]) -> bool {
    match name {
        "binary_not_ascii" => check_binary_not_ascii(format, head),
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

fn check_binary_not_ascii(format: &str, head: &[u8]) -> bool {
    let (min_len, start) = match format {
        "eot" => (16, 0),
        "crn" => (4, 2),
        "3ds" | "hfv" | "sg2" => (6, 2),
        "gxt" | "orc" | "stl" => (6, 3),
        "bik" => (6, 4),
        _ => return false,
    };
    if head.len() < min_len {
        return false;
    }
    let scan_end = head.len().min(16);
    head[start..scan_end]
        .iter()
        .any(|&b| !is_ascii_text_byte(b))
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
    if head.len() < 2 || !is_mp3_frame_sync(head[0], head[1]) {
        return false;
    }
    if head.len() >= 3 {
        let bitrate_idx = (head[2] >> 4) & 0x0F;
        let sample_rate_idx = (head[2] >> 2) & 0x03;
        if bitrate_idx == 0x0F || sample_rate_idx == 0x03 {
            return false;
        }
    }
    true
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
    let is_ttf = head[0..4] == [0x00, 0x01, 0x00, 0x00] || &head[0..4] == b"true";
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
    let even_len = payload.len() & !1;
    if even_len == 0 {
        return false;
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
            assert_eq!(c.version, 1, "unsupported check version for {}", c.name);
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
        for m in r.matches {
            let at_head = match m.at.as_str() {
                "head" => true,
                "tail" => false,
                other => panic!("unknown match.at: {other}"),
            };
            let pattern = decode_hex(&m.hex).expect("valid pattern hex");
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
fn independent_clean_room_evaluator_matches_all_vectors_and_reference() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let ruleset = load_ruleset(&manifest_dir.join("seedarc/rules.json"));

    let vectors_file =
        File::open(manifest_dir.join("seedarc/vectors.jsonl")).expect("open seedarc/vectors.jsonl");
    let reader = BufReader::new(vectors_file);

    let mut count = 0usize;
    for (idx, line_res) in reader.lines().enumerate() {
        let line = line_res.expect("read line");
        if line.is_empty() {
            continue;
        }
        let raw_val: Value = serde_json::from_str(&line).expect("parse vector JSON");
        assert_no_floats(&raw_val, &format!("vectors.jsonl line {}", idx + 1));

        let vec_line: VectorLine = serde_json::from_value(raw_val).expect("deserialize VectorLine");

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
        count, 1855,
        "expected 1855 vectors in seedarc/vectors.jsonl"
    );
}
