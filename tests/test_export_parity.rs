#![forbid(unsafe_code)]

//! Independent standalone evaluator for `seedarc/rules.json` + `seedarc/CHECKS.md` (§5.6).
//!
//! IMPORTANT: This evaluator MUST NOT call any detector or container-check implementation from
//! `kindprobe::detectors` or `kindprobe::seedarc::{zip_facts, pe_cfb_facts, payload_table}`.
//! It implements `seedarc/CHECKS.md` purely from `rules.json` and the `CHECKS.md` spec, then
//! verifies 100% parity against both `vectors.jsonl` `expect` and `detect_seedarc_source`.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use kindprobe::export::jcs::{compute_ruleset_id_json, to_jcs_bytes, to_jcs_string, JcsValue};
use kindprobe::export::rules::{build_ruleset, export_rules_jcs_bytes, resolve_git_commit};
use kindprobe::export::vectors::export_vectors_jsonl_bytes;
use kindprobe::seedarc::input::{ExtraSource, VectorSource};
use kindprobe::seedarc::model::detect_seedarc_source;
use kindprobe::seedarc::payload_table::PAYLOAD_TABLE;
use serde::Deserialize;

#[derive(Debug, Deserialize)]
struct BudgetJson {
    head: usize,
    tail: usize,
    extra_reads: usize,
    extra_read_bytes: usize,
    zip_directory_bytes: usize,
}

#[derive(Debug, Deserialize)]
struct SourceJson {
    kindprobe: String,
    commit: String,
}

#[derive(Debug, Deserialize)]
struct FormatJson {
    id: String,
    container: Option<String>,
    payload: String,
    payload_from: Option<String>,
}

#[derive(Debug, Deserialize)]
struct MatchJson {
    at: String,
    offset: usize,
    hex: String,
    mask: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RuleJson {
    order: usize,
    id: String,
    format: String,
    #[serde(rename = "match")]
    matches: Vec<MatchJson>,
    check: Option<String>,
}

#[derive(Debug, Deserialize)]
struct CheckJson {
    name: String,
    version: u64,
}

#[derive(Debug, Deserialize)]
struct RulesFileJson {
    schema: String,
    source: SourceJson,
    ruleset_id: String,
    budget: BudgetJson,
    formats: Vec<FormatJson>,
    rules: Vec<RuleJson>,
    checks: Vec<CheckJson>,
}

#[derive(Debug, Deserialize)]
struct ExtraEntryJson {
    offset: u64,
    hex: String,
}

#[derive(Debug, Deserialize)]
struct VectorLineJson {
    name: String,
    size: u64,
    head_hex: String,
    tail_hex: String,
    extra: Vec<ExtraEntryJson>,
    expect: serde_json::Value,
}

#[derive(Debug, Clone)]
struct CompiledMatch {
    is_tail: bool,
    offset: usize,
    pattern: Vec<u8>,
    mask: Option<Vec<u8>>,
}

#[derive(Debug, Clone)]
struct CompiledRule {
    format: String,
    matches: Vec<CompiledMatch>,
    check: Option<String>,
}

struct CompiledRuleset {
    budget: BudgetJson,
    formats: BTreeMap<String, FormatJson>,
    rules: Vec<CompiledRule>,
}

struct StandaloneSource {
    head: Vec<u8>,
    tail: Vec<u8>,
    size: u64,
    extra: Vec<(u64, Vec<u8>)>,
    extra_reads_used: usize,
    zip_directory_used: bool,
    max_extra_reads: usize,
    max_extra_read_bytes: usize,
    max_zip_directory_bytes: usize,
}

impl StandaloneSource {
    fn from_vector(vec: &VectorLineJson, budget: &BudgetJson) -> Self {
        let head = decode_hex(&vec.head_hex);
        let tail = decode_hex(&vec.tail_hex);
        let extra = vec
            .extra
            .iter()
            .map(|e| (e.offset, decode_hex(&e.hex)))
            .collect();
        Self {
            head,
            tail,
            size: vec.size,
            extra,
            extra_reads_used: 0,
            zip_directory_used: false,
            max_extra_reads: budget.extra_reads,
            max_extra_read_bytes: budget.extra_read_bytes,
            max_zip_directory_bytes: budget.zip_directory_bytes,
        }
    }

    fn tail_start(&self) -> Option<u64> {
        let tail_len = u64::try_from(self.tail.len()).ok()?;
        self.size.checked_sub(tail_len)
    }

    fn tail_contains(&self, offset: u64, len: usize) -> bool {
        let Some(len_u64) = u64::try_from(len).ok() else {
            return false;
        };
        let Some(end) = offset.checked_add(len_u64) else {
            return false;
        };
        let Some(tail_start) = self.tail_start() else {
            return false;
        };
        offset >= tail_start && end <= self.size
    }

    fn read_from_head_or_tail(&self, offset: u64, len: usize) -> Option<Cow<'_, [u8]>> {
        let head_len = u64::try_from(self.head.len()).ok()?;
        let tail_len = u64::try_from(self.tail.len()).ok()?;
        if head_len > self.size || tail_len > self.size {
            return None;
        }
        let len_u64 = u64::try_from(len).ok()?;
        let end = offset.checked_add(len_u64)?;
        if end > self.size {
            return None;
        }
        let tail_start = self.size.checked_sub(tail_len)?;

        if end <= head_len {
            let start = usize::try_from(offset).ok()?;
            let finish = start.checked_add(len)?;
            return self.head.get(start..finish).map(Cow::Borrowed);
        }
        if offset >= tail_start {
            let rel_start = usize::try_from(offset.checked_sub(tail_start)?).ok()?;
            let rel_end = rel_start.checked_add(len)?;
            return self.tail.get(rel_start..rel_end).map(Cow::Borrowed);
        }
        if offset < head_len && head_len >= tail_start {
            let head_start = usize::try_from(offset).ok()?;
            let tail_skip = usize::try_from(head_len.checked_sub(tail_start)?).ok()?;
            let tail_end = usize::try_from(end.checked_sub(tail_start)?).ok()?;
            let mut combined = Vec::with_capacity(len);
            combined.extend_from_slice(self.head.get(head_start..)?);
            combined.extend_from_slice(self.tail.get(tail_skip..tail_end)?);
            return Some(Cow::Owned(combined));
        }
        None
    }

    fn read_extra(&mut self, offset: u64, max_len: usize) -> Option<Vec<u8>> {
        if self.extra_reads_used >= self.max_extra_reads || max_len > self.max_extra_read_bytes {
            return None;
        }
        let avail = self.size.checked_sub(offset)?;
        if avail == 0 && max_len > 0 {
            return None;
        }
        let to_read = max_len.min(usize::try_from(avail).unwrap_or(usize::MAX));
        if to_read == 0 {
            self.extra_reads_used += 1;
            return Some(Vec::new());
        }
        for (entry_off, entry_bytes) in &self.extra {
            if *entry_off <= offset {
                if let Ok(rel) = usize::try_from(offset - *entry_off) {
                    if rel < entry_bytes.len() {
                        let take = to_read.min(entry_bytes.len() - rel);
                        let out = entry_bytes[rel..rel + take].to_vec();
                        self.extra_reads_used += 1;
                        return Some(out);
                    }
                }
            }
        }
        if let Some(cow) = self.read_from_head_or_tail(offset, to_read) {
            let out = cow.into_owned();
            self.extra_reads_used += 1;
            return Some(out);
        }
        None
    }

    fn read_zip_directory(&mut self, offset: u64, len: usize) -> Option<Vec<u8>> {
        if self.zip_directory_used || len > self.max_zip_directory_bytes {
            return None;
        }
        let len_u64 = u64::try_from(len).ok()?;
        let end = offset.checked_add(len_u64)?;
        if end > self.size || self.tail_contains(offset, len) {
            return None;
        }
        if len == 0 {
            self.zip_directory_used = true;
            return Some(Vec::new());
        }
        for (entry_off, entry_bytes) in &self.extra {
            if *entry_off <= offset {
                if let Ok(rel) = usize::try_from(offset - *entry_off) {
                    if let Some(rel_end) = rel.checked_add(len) {
                        if rel_end <= entry_bytes.len() {
                            self.zip_directory_used = true;
                            return Some(entry_bytes[rel..rel_end].to_vec());
                        }
                    }
                }
            }
        }
        if let Some(cow) = self.read_from_head_or_tail(offset, len) {
            let out = cow.into_owned();
            self.zip_directory_used = true;
            return Some(out);
        }
        None
    }
}

fn decode_hex(hex: &str) -> Vec<u8> {
    assert_eq!(hex.len() % 2, 0, "hex length must be even");
    let bytes = hex.as_bytes();
    let val = |c: u8| match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        b'A'..=b'F' => c - b'A' + 10,
        other => panic!("invalid hex byte: {other}"),
    };
    bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|p| (val(p[0]) << 4) | val(p[1]))
        .collect()
}

fn u16_le(b: &[u8], i: usize) -> Option<u16> {
    let s = b.get(i..i.checked_add(2)?)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

fn u16_be(b: &[u8], i: usize) -> Option<u16> {
    let s = b.get(i..i.checked_add(2)?)?;
    Some(u16::from_be_bytes([s[0], s[1]]))
}

fn u32_le(b: &[u8], i: usize) -> Option<u32> {
    let s = b.get(i..i.checked_add(4)?)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn u32_be(b: &[u8], i: usize) -> Option<u32> {
    let s = b.get(i..i.checked_add(4)?)?;
    Some(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

fn u64_le(b: &[u8], i: usize) -> Option<u64> {
    let s = b.get(i..i.checked_add(8)?)?;
    Some(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

fn u64_be(b: &[u8], i: usize) -> Option<u64> {
    let s = b.get(i..i.checked_add(8)?)?;
    Some(u64::from_be_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

fn match_clause_holds(head: &[u8], tail: &[u8], clause: &CompiledMatch) -> bool {
    let n = clause.pattern.len();
    let slice = if !clause.is_tail {
        let Some(end) = clause.offset.checked_add(n) else {
            return false;
        };
        let Some(s) = head.get(clause.offset..end) else {
            return false;
        };
        s
    } else {
        if clause.offset > tail.len() || n > clause.offset {
            return false;
        }
        let start = tail.len() - clause.offset;
        &tail[start..start + n]
    };

    match &clause.mask {
        None => slice == clause.pattern.as_slice(),
        Some(mask) => slice
            .iter()
            .zip(mask.iter())
            .zip(clause.pattern.iter())
            .all(|((&b, &m), &p)| (b & m) == (p & m)),
    }
}

fn is_ascii_text_byte(b: u8) -> bool {
    b == 0x09 || b == 0x0A || b == 0x0D || (0x20..=0x7E).contains(&b)
}

fn is_disallowed_control_cp(cp: u32) -> bool {
    (cp <= 0x1F || (0x7F..=0x9F).contains(&cp)) && cp != 0x09 && cp != 0x0A && cp != 0x0D
}

fn check_binary_not_ascii(head: &[u8], format: &str) -> bool {
    let (min_len, start) = match format {
        "eot" => (16usize, 0usize),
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
    u16_be(head, 2).is_some_and(|len| len > 0)
}

fn check_ebml_doctype_webm(head: &[u8]) -> bool {
    if head.len() < 4 || &head[0..4] != b"\x1A\x45\xDF\xA3" {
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
                if let Ok(s) = std::str::from_utf8(&head[val_start..val_start + len]) {
                    if s.trim_matches('\0').eq_ignore_ascii_case("webm") {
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
    u16_le(head, 4).is_some_and(|count| (1..=256).contains(&count))
}

fn check_isobmff_ftyp_brand(head: &[u8], format: &str) -> bool {
    if head.len() < 8 || &head[4..8] != b"ftyp" {
        return false;
    }
    let Some(box_size) = u32_be(head, 0) else {
        return false;
    };
    let brand = if box_size == 1 {
        if head.len() < 20 {
            return false;
        }
        let Some(large_size) = u64_be(head, 8) else {
            return false;
        };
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

    let mapped = match brand {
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
    let (Some(minor), Some(major)) = (u16_be(head, 4), u16_be(head, 6)) else {
        return false;
    };
    (minor == 0 || minor == 0xFFFF) && (43..=100).contains(&major)
}

fn is_mp3_frame_sync(b0: u8, b1: u8) -> bool {
    b0 == 0xFF && (b1 & 0xE6) == 0xE2 && (b1 & 0x18) != 0x08
}

fn check_mp3_frame_sync(head: &[u8]) -> bool {
    if head.starts_with(b"ID3") {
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

fn check_onnx_protobuf(head: &[u8]) -> bool {
    if head.len() < 16 || head[0] != 0x08 || !(1..=20).contains(&head[1]) {
        return false;
    }
    let scan = &head[..head.len().min(4096)];
    scan.windows(4).any(|w| w == b"onnx")
        || scan.windows(7).any(|w| w == b"pytorch")
        || scan.windows(7).any(|w| w == b"tf2onnx")
        || scan.windows(10).any(|w| w == b"keras2onnx")
}

fn check_pdf_header_scan(head: &[u8]) -> bool {
    let scan_limit = head.len().min(1024);
    if scan_limit < 5 {
        return false;
    }
    head[..scan_limit].windows(5).any(|w| w == b"%PDF-")
}

fn check_pfx_asn1(head: &[u8]) -> bool {
    if head.len() < 24 || (!head.starts_with(&[0x30, 0x82]) && !head.starts_with(&[0x30, 0x80])) {
        return false;
    }
    let scan = &head[..head.len().min(64)];
    scan.windows(3).any(|w| w == b"\x02\x01\x03")
        && scan
            .windows(11)
            .any(|w| w == b"\x06\x09\x2A\x86\x48\x86\xF7\x0D\x01\x07\x01")
}

fn check_safetensors_header(head: &[u8]) -> bool {
    if head.len() < 20 || head[8] != b'{' {
        return false;
    }
    let Some(meta_len) = u64_le(head, 0) else {
        return false;
    };
    if !(2..=100_000_000).contains(&meta_len) {
        return false;
    }
    let check_end = head.len().min(8 + meta_len as usize);
    let json_slice = &head[8..check_end];
    json_slice.windows(7).any(|w| w == b"\"dtype\"")
        || json_slice.windows(14).any(|w| w == b"\"__metadata__\"")
        || json_slice.windows(7).any(|w| w == b"\"shape\"")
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
    u16_be(head, 4).is_some_and(|num_tables| (1..=200).contains(&num_tables))
}

fn check_tar_header_checksum(head: &[u8]) -> bool {
    head.len() >= 512 && (&head[257..263] == b"ustar\0" || &head[257..263] == b"ustar ")
}

fn check_tar_ova_ovf(head: &[u8]) -> bool {
    if head.len() < 262 || &head[257..262] != b"ustar" {
        return false;
    }
    let name_end = head[..100].iter().position(|&b| b == 0).unwrap_or(100);
    name_end >= 4 && &head[name_end - 4..name_end] == b".ovf"
}

fn check_text_utf8(head: &[u8]) -> bool {
    // Path A: UTF-8 / ASCII
    let path_a = (|| -> bool {
        if head.is_empty() {
            return false;
        }
        let raw = if head.starts_with(b"\xEF\xBB\xBF") {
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
        let mut control_count = 0usize;
        let mut ascii_end = raw.len();
        for (idx, &b) in raw.iter().enumerate() {
            if b == 0 {
                return false;
            }
            if b >= 0x80 {
                ascii_end = idx;
                break;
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
        if raw[ascii_end..].contains(&0) {
            return false;
        }
        let s = match std::str::from_utf8(raw) {
            Ok(valid) => valid,
            Err(e) => {
                let valid_len = e.valid_up_to();
                if valid_len > 0 && e.error_len().is_none() {
                    std::str::from_utf8(&raw[..valid_len]).unwrap_or("")
                } else {
                    return false;
                }
            }
        };
        if s.len() < 2 {
            return false;
        }
        let mut total_chars = 0usize;
        let mut ctrl = 0usize;
        for ch in s.chars() {
            total_chars += 1;
            if is_disallowed_control_cp(ch as u32) {
                ctrl += 1;
            }
        }
        ctrl * 100 <= total_chars
    })();

    if path_a {
        return true;
    }

    // Path B: UTF-16 BOM
    if head.len() < 4 {
        return false;
    }
    let is_le = head.starts_with(b"\xFF\xFE") && !(head[2] == 0 && head[3] == 0);
    let is_be = head.starts_with(b"\xFE\xFF");
    if !is_le && !is_be {
        return false;
    }
    let payload = &head[2..head.len().min(4098)];
    let even_len = payload.len() & !1;
    if even_len == 0 {
        return false;
    }
    let units = payload[..even_len].as_chunks::<2>().0.iter().map(|c| {
        if is_le {
            u16::from_le_bytes([c[0], c[1]])
        } else {
            u16::from_be_bytes([c[0], c[1]])
        }
    });
    let mut char_count = 0usize;
    let mut ctrl = 0usize;
    for res in char::decode_utf16(units) {
        let Ok(ch) = res else {
            return false;
        };
        if ch == '\0' {
            return false;
        }
        char_count += 1;
        if is_disallowed_control_cp(ch as u32) {
            ctrl += 1;
        }
    }
    char_count > 0 && ctrl * 100 <= char_count
}

fn check_tiff_ifd_offset(head: &[u8]) -> bool {
    if head.len() < 8 {
        return false;
    }
    let ifd = if &head[0..4] == b"II*\0" {
        u32_le(head, 4)
    } else if &head[0..4] == b"MM\0*" {
        u32_be(head, 4)
    } else {
        None
    };
    ifd.is_some_and(|v| (8..=0x7FFF_FFFF).contains(&v))
}

fn check_tiff_raw_subtype(head: &[u8], format: &str) -> bool {
    if head.len() < 12 || (&head[0..4] != b"II*\0" && &head[0..4] != b"MM\0*") {
        return false;
    }
    let scan = &head[..head.len().min(4096)];
    match format {
        "nef" => scan.windows(17).any(|w| w == b"NIKON CORPORATION"),
        "arw" => {
            scan.windows(4).any(|w| w == b"SONY")
                && (scan.windows(5).any(|w| w == b"ILCE-")
                    || scan.windows(4).any(|w| w == b"DSC-")
                    || scan.windows(4).any(|w| w == b"SLT-"))
        }
        "dng" => scan.windows(5).any(|w| w == b"Adobe") && scan.windows(3).any(|w| w == b"DNG"),
        _ => false,
    }
}

fn run_recognition_check(name: &str, head: &[u8], format: &str) -> bool {
    match name {
        "binary_not_ascii" => check_binary_not_ascii(head, format),
        "der_nonzero_len" => check_der_nonzero_len(head),
        "ebml_doctype_webm" => check_ebml_doctype_webm(head),
        "ico_header" => check_ico_header(head),
        "isobmff_ftyp_brand" => check_isobmff_ftyp_brand(head, format),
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
        "tiff_raw_subtype" => check_tiff_raw_subtype(head, format),
        other => panic!("unexpected recognition check {other}"),
    }
}

fn probe_overlay_non_recursive(ruleset: &CompiledRuleset, probe_bytes: &[u8]) -> Option<String> {
    let slice = &probe_bytes[..probe_bytes.len().min(4096)];
    for rule in &ruleset.rules {
        if rule.matches.iter().any(|m| m.is_tail) {
            continue;
        }
        if !rule
            .matches
            .iter()
            .all(|m| match_clause_holds(slice, &[], m))
        {
            continue;
        }
        match rule.check.as_deref() {
            None | Some("zip_central_directory" | "pe_overlay" | "cfb_cab_streams") => {
                return Some(rule.format.clone());
            }
            Some(chk) => {
                if run_recognition_check(chk, slice, &rule.format) {
                    return Some(rule.format.clone());
                }
            }
        }
    }
    None
}

fn run_pe_overlay(
    ruleset: &CompiledRuleset,
    source: &mut StandaloneSource,
) -> (String, bool, BTreeMap<String, JcsValue>) {
    let head = &source.head;
    if head.len() < 0x40 || !head.starts_with(b"MZ") {
        return ("unknown".to_string(), true, BTreeMap::new());
    }
    let Some(e_lfanew) = u32_le(head, 0x3C) else {
        return ("unknown".to_string(), true, BTreeMap::new());
    };
    if e_lfanew < 0x40 {
        return ("unknown".to_string(), true, BTreeMap::new());
    }
    let pe_offset = e_lfanew as usize;
    let Some(coff_start) = pe_offset.checked_add(4) else {
        return ("unknown".to_string(), true, BTreeMap::new());
    };
    let Some(opt_start) = pe_offset.checked_add(24) else {
        return ("unknown".to_string(), true, BTreeMap::new());
    };
    if opt_start > head.len() || head.get(pe_offset..coff_start) != Some(b"PE\0\0") {
        return ("unknown".to_string(), true, BTreeMap::new());
    }
    let (Some(num_sections), Some(size_of_opt)) =
        (u16_le(head, coff_start + 2), u16_le(head, coff_start + 16))
    else {
        return ("unknown".to_string(), true, BTreeMap::new());
    };
    let Some(sections_start) = opt_start.checked_add(usize::from(size_of_opt)) else {
        return ("unknown".to_string(), true, BTreeMap::new());
    };
    let Some(table_bytes) = usize::from(num_sections).checked_mul(40) else {
        return ("unknown".to_string(), true, BTreeMap::new());
    };
    let Some(sections_end) = sections_start.checked_add(table_bytes) else {
        return ("unknown".to_string(), true, BTreeMap::new());
    };
    if sections_end > head.len() {
        return ("unknown".to_string(), true, BTreeMap::new());
    }

    let max_section_end: u64 = if num_sections == 0 {
        sections_start as u64
    } else {
        let mut max_end = sections_end as u64;
        for idx in 0..usize::from(num_sections) {
            let sec = &head[sections_start + idx * 40..sections_start + (idx + 1) * 40];
            let raw_size = u32_le(sec, 16).unwrap();
            if raw_size == 0 {
                continue;
            }
            let raw_ptr = u32_le(sec, 20).unwrap();
            let Some(sec_end) = raw_ptr.checked_add(raw_size) else {
                return ("unknown".to_string(), true, BTreeMap::new());
            };
            max_end = max_end.max(u64::from(sec_end));
        }
        max_end
    };

    if source.size < max_section_end {
        return ("unknown".to_string(), true, BTreeMap::new());
    }
    if source.size == max_section_end {
        return ("none".to_string(), false, BTreeMap::new());
    }

    let overlay_offset = max_section_end;
    let overlay_size = source.size - max_section_end;
    let probe_len = usize::try_from(overlay_size.min(4096)).unwrap_or(4096);
    let probe_bytes = source
        .read_from_head_or_tail(overlay_offset, probe_len)
        .map(|cow| cow.into_owned())
        .or_else(|| source.read_extra(overlay_offset, probe_len));

    let (overlay_format, limited) = match probe_bytes {
        Some(bytes) if bytes.len() == probe_len => {
            (probe_overlay_non_recursive(ruleset, &bytes), false)
        }
        _ => (None, true),
    };

    let mut facts = BTreeMap::new();
    facts.insert("overlay_offset".to_string(), JcsValue::UInt(overlay_offset));
    facts.insert("overlay_size".to_string(), JcsValue::UInt(overlay_size));
    facts.insert(
        "overlay_format".to_string(),
        match overlay_format {
            Some(f) => JcsValue::String(f),
            None => JcsValue::Null,
        },
    );
    ("mixed".to_string(), limited, facts)
}

fn run_zip_central_directory(
    source: &mut StandaloneSource,
) -> (String, bool, BTreeMap<String, JcsValue>) {
    let limited_unknown = || {
        let mut facts = BTreeMap::new();
        for k in [
            "entries",
            "stored_entries",
            "stored_bytes",
            "compressed_entries",
            "compressed_bytes",
        ] {
            facts.insert(k.to_string(), JcsValue::Null);
        }
        ("unknown".to_string(), true, facts)
    };

    let Some(tail_start) = source.tail_start() else {
        return limited_unknown();
    };
    let tail = &source.tail;
    if tail.len() < 22 {
        return limited_unknown();
    }

    let mut found_eocd = None;
    for pos in (0..=tail.len() - 22).rev() {
        if &tail[pos..pos + 4] != b"PK\x05\x06" {
            continue;
        }
        let comment_len = u16_le(tail, pos + 20).unwrap() as usize;
        if pos.checked_add(22).and_then(|v| v.checked_add(comment_len)) == Some(tail.len()) {
            found_eocd = Some((
                pos,
                u16_le(tail, pos + 10).unwrap(),
                u32_le(tail, pos + 12).unwrap(),
                u32_le(tail, pos + 16).unwrap(),
            ));
            break;
        }
    }
    let Some((pos, total_entries, cd_size_32, cd_offset_32)) = found_eocd else {
        return limited_unknown();
    };
    let Some(eocd_file_offset) = tail_start.checked_add(pos as u64) else {
        return limited_unknown();
    };

    let needs_zip64 =
        total_entries == u16::MAX || cd_size_32 == u32::MAX || cd_offset_32 == u32::MAX;
    let (expected_entries, cd_size_64, cd_offset_64, dir_end_limit) = if !needs_zip64 {
        (
            u64::from(total_entries),
            u64::from(cd_size_32),
            u64::from(cd_offset_32),
            eocd_file_offset,
        )
    } else {
        let Some(loc_start) = pos.checked_sub(20) else {
            return limited_unknown();
        };
        if tail.get(loc_start..loc_start + 4) != Some(b"PK\x06\x07") {
            return limited_unknown();
        }
        let z64_eocd_off = u64_le(tail, loc_start + 8).unwrap();
        let Some(loc_file_off) = tail_start.checked_add(loc_start as u64) else {
            return limited_unknown();
        };
        if z64_eocd_off < tail_start {
            return limited_unknown();
        }
        let Ok(z64_rel) = usize::try_from(z64_eocd_off - tail_start) else {
            return limited_unknown();
        };
        let Some(z64_fixed_end) = z64_rel.checked_add(56) else {
            return limited_unknown();
        };
        if z64_fixed_end > loc_start || tail.get(z64_rel..z64_rel + 4) != Some(b"PK\x06\x06") {
            return limited_unknown();
        }
        let z64_body = u64_le(tail, z64_rel + 4).unwrap();
        if z64_body < 44 {
            return limited_unknown();
        }
        let Some(z64_rec_end) = z64_eocd_off
            .checked_add(12)
            .and_then(|v| v.checked_add(z64_body))
        else {
            return limited_unknown();
        };
        if z64_rec_end > loc_file_off {
            return limited_unknown();
        }
        let z64_entries = u64_le(tail, z64_rel + 32).unwrap();
        let z64_cd_size = u64_le(tail, z64_rel + 40).unwrap();
        let z64_cd_off = u64_le(tail, z64_rel + 48).unwrap();
        if (total_entries != u16::MAX && z64_entries != u64::from(total_entries))
            || (cd_size_32 != u32::MAX && z64_cd_size != u64::from(cd_size_32))
            || (cd_offset_32 != u32::MAX && z64_cd_off != u64::from(cd_offset_32))
        {
            return limited_unknown();
        }
        (z64_entries, z64_cd_size, z64_cd_off, z64_eocd_off)
    };

    if expected_entries > 10_000 || cd_size_64 > source.max_zip_directory_bytes as u64 {
        return limited_unknown();
    }
    let Ok(cd_size) = usize::try_from(cd_size_64) else {
        return limited_unknown();
    };
    let Some(cd_end) = cd_offset_64.checked_add(cd_size_64) else {
        return limited_unknown();
    };
    if cd_end > source.size || cd_end > dir_end_limit {
        return limited_unknown();
    }

    let cd_owned: Vec<u8>;
    let cd: &[u8] = if source.tail_contains(cd_offset_64, cd_size) {
        let rel_start = usize::try_from(cd_offset_64 - tail_start).unwrap();
        &source.tail[rel_start..rel_start + cd_size]
    } else {
        let Some(bytes) = source.read_zip_directory(cd_offset_64, cd_size) else {
            return limited_unknown();
        };
        if bytes.len() != cd_size {
            return limited_unknown();
        }
        cd_owned = bytes;
        &cd_owned
    };

    let mut p = 0usize;
    let mut entries = 0u64;
    let mut stored_entries = 0u64;
    let mut stored_bytes = 0u64;
    let mut compressed_entries = 0u64;
    let mut compressed_bytes = 0u64;

    while p < cd.len() {
        let Some(fixed_end) = p.checked_add(46) else {
            return limited_unknown();
        };
        if fixed_end > cd.len() || &cd[p..p + 4] != b"PK\x01\x02" {
            return limited_unknown();
        }
        entries += 1;
        if entries > 10_000 {
            return limited_unknown();
        }
        let method = u16_le(cd, p + 10).unwrap();
        let comp_32 = u32_le(cd, p + 20).unwrap();
        let uncomp_32 = u32_le(cd, p + 24).unwrap();
        let fn_len = u16_le(cd, p + 28).unwrap() as usize;
        let extra_len = u16_le(cd, p + 30).unwrap() as usize;
        let comment_len = u16_le(cd, p + 32).unwrap() as usize;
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

        let need_u64 = uncomp_32 == u32::MAX;
        let need_c64 = comp_32 == u32::MAX;
        let extra = &cd[extra_start..extra_end];
        let mut ep = 0usize;
        let mut z64_sizes = None;
        while ep < extra.len() {
            let Some(hdr_end) = ep.checked_add(4) else {
                return limited_unknown();
            };
            if hdr_end > extra.len() {
                return limited_unknown();
            }
            let tag = u16_le(extra, ep).unwrap();
            let data_sz = u16_le(extra, ep + 2).unwrap() as usize;
            let Some(data_end) = hdr_end.checked_add(data_sz) else {
                return limited_unknown();
            };
            if data_end > extra.len() {
                return limited_unknown();
            }
            if tag == 0x0001 {
                if z64_sizes.is_some() {
                    return limited_unknown();
                }
                let data = &extra[hdr_end..data_end];
                let mut cur = 0usize;
                let uncomp = if need_u64 {
                    let Some(v) = u64_le(data, cur) else {
                        return limited_unknown();
                    };
                    cur += 8;
                    v
                } else {
                    u64::from(uncomp_32)
                };
                let comp = if need_c64 {
                    let Some(v) = u64_le(data, cur) else {
                        return limited_unknown();
                    };
                    v
                } else {
                    u64::from(comp_32)
                };
                z64_sizes = Some((uncomp, comp));
            }
            ep = data_end;
        }
        let (uncomp_size, comp_size) = if need_u64 || need_c64 {
            let Some(sz) = z64_sizes else {
                return limited_unknown();
            };
            sz
        } else {
            (u64::from(uncomp_32), u64::from(comp_32))
        };

        if method == 0 {
            stored_entries += 1;
            let Some(sum) = stored_bytes.checked_add(uncomp_size) else {
                return limited_unknown();
            };
            stored_bytes = sum;
        } else {
            compressed_entries += 1;
            let Some(sum) = compressed_bytes.checked_add(comp_size) else {
                return limited_unknown();
            };
            compressed_bytes = sum;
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

    let mut facts = BTreeMap::new();
    facts.insert("entries".to_string(), JcsValue::UInt(entries));
    facts.insert("stored_entries".to_string(), JcsValue::UInt(stored_entries));
    facts.insert("stored_bytes".to_string(), JcsValue::UInt(stored_bytes));
    facts.insert(
        "compressed_entries".to_string(),
        JcsValue::UInt(compressed_entries),
    );
    facts.insert(
        "compressed_bytes".to_string(),
        JcsValue::UInt(compressed_bytes),
    );
    (payload.to_string(), false, facts)
}

fn cfb_sector_slice(head: &[u8], sector_id: u32, sector_size: usize) -> Option<&[u8]> {
    if sector_id > 0xFFFF_FFFA {
        return None;
    }
    let start = usize::try_from(sector_id)
        .ok()?
        .checked_add(1)?
        .checked_mul(sector_size)?;
    let end = start.checked_add(sector_size)?;
    head.get(start..end)
}

fn cfb_next_fat_sector(head: &[u8], sector_size: usize, sector_id: u32) -> Option<u32> {
    let fat_per_sec = sector_size / 4;
    let fat_idx = usize::try_from(sector_id).ok()? / fat_per_sec;
    let slot_idx = usize::try_from(sector_id).ok()? % fat_per_sec;
    let fat_sector_id = if fat_idx < 109 {
        u32_le(head, 76 + fat_idx * 4)?
    } else {
        let entries_per_difat = (sector_size / 4).checked_sub(1)?;
        if entries_per_difat == 0 {
            return None;
        }
        let mut rem = fat_idx - 109;
        let mut difat_sector = u32_le(head, 68)?;
        let num_difat = u32_le(head, 72)? as usize;
        let max_hops = num_difat.clamp(1, 256);
        let mut visited = BTreeSet::new();
        let mut found = None;
        for _ in 0..max_hops {
            if difat_sector > 0xFFFF_FFFA || !visited.insert(difat_sector) {
                return None;
            }
            let difat_slice = cfb_sector_slice(head, difat_sector, sector_size)?;
            if rem < entries_per_difat {
                found = Some(u32_le(difat_slice, rem * 4)?);
                break;
            }
            rem -= entries_per_difat;
            difat_sector = u32_le(difat_slice, entries_per_difat * 4)?;
        }
        found?
    };
    let fat_slice = cfb_sector_slice(head, fat_sector_id, sector_size)?;
    u32_le(fat_slice, slot_idx * 4)
}

fn run_cfb_cab_streams(
    source: &mut StandaloneSource,
) -> (String, bool, BTreeMap<String, JcsValue>) {
    let empty_facts = |limited: bool| {
        let mut facts = BTreeMap::new();
        facts.insert("cab_streams".to_string(), JcsValue::UInt(0));
        facts.insert("cab_bytes".to_string(), JcsValue::UInt(0));
        facts.insert("unprobed_candidates".to_string(), JcsValue::UInt(0));
        ("unknown".to_string(), limited, facts)
    };

    let (sector_size, candidates, parse_limited) = {
        let head = &source.head;
        if head.len() < 512 || !head.starts_with(b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1") {
            return empty_facts(true);
        }
        let (Some(major_ver), Some(byte_order), Some(sector_shift)) =
            (u16_le(head, 26), u16_le(head, 28), u16_le(head, 30))
        else {
            return empty_facts(true);
        };
        if byte_order != 0xFFFE || !matches!(major_ver, 3 | 4) {
            return empty_facts(true);
        }
        let (sector_size, entries_per_sector) = match sector_shift {
            9 => (512usize, 4usize),
            12 => (4096usize, 32usize),
            _ => return empty_facts(true),
        };
        let Some(first_dir_sector) = u32_le(head, 48) else {
            return empty_facts(true);
        };
        if first_dir_sector > 0xFFFF_FFFA {
            return empty_facts(true);
        }

        let max_dir_sectors = 10_000usize
            .div_ceil(entries_per_sector)
            .saturating_mul(4)
            .max(4);
        let mut visited_dir = BTreeSet::new();
        let mut dir_entries: Vec<&[u8]> = Vec::new();
        let mut cur = first_dir_sector;
        let mut chain_limited = false;

        for step in 0..=max_dir_sectors {
            if cur == 0xFFFF_FFFE {
                break;
            }
            if step == max_dir_sectors || cur > 0xFFFF_FFFA || !visited_dir.insert(cur) {
                chain_limited = true;
                break;
            }
            let Some(sec) = cfb_sector_slice(head, cur, sector_size) else {
                chain_limited = true;
                break;
            };
            for chunk in sec.as_chunks::<128>().0 {
                if dir_entries.len() >= 10_000 {
                    chain_limited = true;
                    break;
                }
                dir_entries.push(chunk);
            }
            if chain_limited {
                break;
            }
            let Some(next) = cfb_next_fat_sector(head, sector_size, cur) else {
                chain_limited = true;
                break;
            };
            cur = next;
        }

        if dir_entries.is_empty() || dir_entries[0][66] != 5 {
            return empty_facts(true);
        }
        let root_child = u32_le(dir_entries[0], 76).unwrap();
        let mut bst_limited = false;
        let mut cands: Vec<(u32, u32, u64)> = Vec::new(); // (dir_id, start_sector, stream_size)
        if root_child != 0xFFFF_FFFF {
            let mut visited_sids = BTreeSet::new();
            visited_sids.insert(0);
            let mut stack = vec![root_child];
            let mut steps = 0usize;
            while let Some(sid) = stack.pop() {
                if sid == 0xFFFF_FFFF {
                    continue;
                }
                steps += 1;
                if steps > 10_000 {
                    bst_limited = true;
                    break;
                }
                let Some(entry) = dir_entries.get(sid as usize) else {
                    bst_limited = true;
                    break;
                };
                if !visited_sids.insert(sid) {
                    bst_limited = true;
                    break;
                }
                let left = u32_le(entry, 68).unwrap();
                let right = u32_le(entry, 72).unwrap();
                if right != 0xFFFF_FFFF {
                    stack.push(right);
                }
                if left != 0xFFFF_FFFF {
                    stack.push(left);
                }
                if entry[66] == 2 {
                    let start_sec = u32_le(entry, 116).unwrap();
                    let sz = if major_ver == 3 {
                        u64::from(u32_le(entry, 120).unwrap())
                    } else {
                        u64_le(entry, 120).unwrap()
                    };
                    if sz >= 4096 && start_sec <= 0xFFFF_FFFA {
                        cands.push((sid, start_sec, sz));
                    }
                }
            }
        }
        cands.sort_by(|a, b| b.2.cmp(&a.2).then_with(|| a.0.cmp(&b.0)));
        cands.truncate(2);
        (sector_size as u64, cands, chain_limited || bst_limited)
    };

    let mut cab_streams = 0u64;
    let mut cab_bytes = 0u64;
    let mut unprobed = 0u64;
    let mut overflow_limited = false;

    for (_, start_sec, stream_size) in candidates {
        let Some(offset) = u64::from(start_sec)
            .checked_add(1)
            .and_then(|s| s.checked_mul(sector_size))
        else {
            unprobed += 1;
            continue;
        };
        let bytes = source
            .read_from_head_or_tail(offset, 4)
            .map(|cow| cow.into_owned())
            .or_else(|| source.read_extra(offset, 4));
        match bytes {
            Some(b) if b.len() == 4 => {
                if b.as_slice() == b"MSCF" {
                    cab_streams += 1;
                    match cab_bytes.checked_add(stream_size) {
                        Some(sum) => cab_bytes = sum,
                        None => {
                            overflow_limited = true;
                            cab_bytes = u64::MAX;
                        }
                    }
                }
            }
            _ => unprobed += 1,
        }
    }

    let limited = parse_limited || overflow_limited || unprobed > 0;
    let mut facts = BTreeMap::new();
    facts.insert("cab_streams".to_string(), JcsValue::UInt(cab_streams));
    facts.insert("cab_bytes".to_string(), JcsValue::UInt(cab_bytes));
    facts.insert("unprobed_candidates".to_string(), JcsValue::UInt(unprobed));
    ("unknown".to_string(), limited, facts)
}

fn evaluate_standalone(ruleset: &CompiledRuleset, source: &mut StandaloneSource) -> JcsValue {
    for rule in &ruleset.rules {
        if !rule
            .matches
            .iter()
            .all(|m| match_clause_holds(&source.head, &source.tail, m))
        {
            continue;
        }
        let fmt_info = ruleset.formats.get(&rule.format).unwrap();
        let (payload, limited, facts) = match rule.check.as_deref() {
            None => (fmt_info.payload.clone(), false, BTreeMap::new()),
            Some("zip_central_directory") => run_zip_central_directory(source),
            Some("pe_overlay") => run_pe_overlay(ruleset, source),
            Some("cfb_cab_streams") => run_cfb_cab_streams(source),
            Some(chk) => {
                if !run_recognition_check(chk, &source.head, &rule.format) {
                    continue;
                }
                (fmt_info.payload.clone(), false, BTreeMap::new())
            }
        };

        let facts_entries: Vec<(String, JcsValue)> = facts.into_iter().collect();
        return JcsValue::Object(vec![
            ("format".to_string(), JcsValue::String(rule.format.clone())),
            (
                "container".to_string(),
                match &fmt_info.container {
                    Some(c) => JcsValue::String(c.clone()),
                    None => JcsValue::Null,
                },
            ),
            ("payload".to_string(), JcsValue::String(payload)),
            ("limited".to_string(), JcsValue::Bool(limited)),
            ("facts".to_string(), JcsValue::Object(facts_entries)),
        ]);
    }

    JcsValue::Object(vec![
        ("format".to_string(), JcsValue::Null),
        ("container".to_string(), JcsValue::Null),
        (
            "payload".to_string(),
            JcsValue::String("unknown".to_string()),
        ),
        ("limited".to_string(), JcsValue::Bool(false)),
        ("facts".to_string(), JcsValue::Object(Vec::new())),
    ])
}

fn compile_ruleset(rules_json: &RulesFileJson) -> CompiledRuleset {
    let mut formats = BTreeMap::new();
    for fmt in &rules_json.formats {
        formats.insert(
            fmt.id.clone(),
            FormatJson {
                id: fmt.id.clone(),
                container: fmt.container.clone(),
                payload: fmt.payload.clone(),
                payload_from: fmt.payload_from.clone(),
            },
        );
    }

    let rules = rules_json
        .rules
        .iter()
        .map(|r| CompiledRule {
            format: r.format.clone(),
            matches: r
                .matches
                .iter()
                .map(|m| CompiledMatch {
                    is_tail: match m.at.as_str() {
                        "head" => false,
                        "tail" => true,
                        other => panic!("invalid match.at: {other}"),
                    },
                    offset: m.offset,
                    pattern: decode_hex(&m.hex),
                    mask: m.mask.as_deref().map(decode_hex),
                })
                .collect(),
            check: r.check.clone(),
        })
        .collect();

    CompiledRuleset {
        budget: BudgetJson {
            head: rules_json.budget.head,
            tail: rules_json.budget.tail,
            extra_reads: rules_json.budget.extra_reads,
            extra_read_bytes: rules_json.budget.extra_read_bytes,
            zip_directory_bytes: rules_json.budget.zip_directory_bytes,
        },
        formats,
        rules,
    }
}

#[test]
fn rules_json_contract_invariants_and_determinism() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let rules_bytes = fs::read(root.join("seedarc/rules.json")).expect("read seedarc/rules.json");
    assert!(
        !rules_bytes.ends_with(b"\n") && !rules_bytes.ends_with(b"\r"),
        "rules.json must NOT have a trailing newline"
    );

    let rules_val: serde_json::Value =
        serde_json::from_slice(&rules_bytes).expect("parse rules.json as JSON");
    assert_eq!(
        to_jcs_bytes(&JcsValue::from_json(&rules_val).unwrap()).unwrap(),
        rules_bytes,
        "rules.json is not strictly RFC 8785 JCS canonical"
    );

    let parsed: RulesFileJson =
        serde_json::from_slice(&rules_bytes).expect("deserialize RulesFileJson");
    assert_eq!(parsed.schema, "kindprobe-seedarc-rules/1");
    assert_eq!(parsed.source.kindprobe, env!("CARGO_PKG_VERSION"));
    assert!(!parsed.source.commit.is_empty());

    let expected_ruleset_id = compute_ruleset_id_json(&rules_val).expect("compute_ruleset_id_json");
    assert_eq!(parsed.ruleset_id, expected_ruleset_id);

    assert_eq!(parsed.budget.head, 65536);
    assert_eq!(parsed.budget.tail, 65536);
    assert_eq!(parsed.budget.extra_reads, 2);
    assert_eq!(parsed.budget.extra_read_bytes, 4096);
    assert_eq!(parsed.budget.zip_directory_bytes, 1_048_576);

    // Formats sorted by id, exact 806 formats matching PAYLOAD_TABLE
    assert_eq!(parsed.formats.len(), 806);
    assert_eq!(parsed.formats.len(), PAYLOAD_TABLE.len());
    for pair in parsed.formats.windows(2) {
        assert!(
            pair[0].id < pair[1].id,
            "formats not sorted: {} vs {}",
            pair[0].id,
            pair[1].id
        );
    }
    for (f, p) in parsed.formats.iter().zip(PAYLOAD_TABLE.iter()) {
        assert_eq!(f.id, p.format_id);
        assert_eq!(f.payload, p.default_payload.as_str());
        assert_eq!(f.payload_from.as_deref(), p.payload_from);
    }
    let zip_fmt = parsed.formats.iter().find(|f| f.id == "zip").unwrap();
    assert_eq!(zip_fmt.payload, "unknown");
    assert_eq!(
        zip_fmt.payload_from.as_deref(),
        Some("zip_central_directory")
    );
    let pe_fmt = parsed.formats.iter().find(|f| f.id == "pe").unwrap();
    assert_eq!(pe_fmt.payload, "unknown");
    assert_eq!(pe_fmt.payload_from.as_deref(), Some("pe_overlay"));

    // Checks sorted by name, exact 20 closed checks
    assert_eq!(parsed.checks.len(), 20);
    for pair in parsed.checks.windows(2) {
        assert!(pair[0].name < pair[1].name);
    }
    for c in &parsed.checks {
        assert_eq!(c.version, 1);
    }

    let format_ids: BTreeSet<&str> = parsed.formats.iter().map(|f| f.id.as_str()).collect();
    let check_names: BTreeSet<&str> = parsed.checks.iter().map(|c| c.name.as_str()).collect();
    let mut used_checks = BTreeSet::new();
    let mut seen_rule_ids = BTreeSet::new();

    for (idx, rule) in parsed.rules.iter().enumerate() {
        assert_eq!(rule.order, idx, "rule order gap/mismatch at {idx}");
        assert!(
            seen_rule_ids.insert(rule.id.as_str()),
            "duplicate rule id: {}",
            rule.id
        );
        assert!(
            format_ids.contains(rule.format.as_str()),
            "rule {} references unknown format {}",
            rule.id,
            rule.format
        );
        if let Some(chk) = &rule.check {
            assert!(
                check_names.contains(chk.as_str()),
                "rule {} references unknown check {chk}",
                rule.id
            );
            used_checks.insert(chk.as_str());
        }
    }
    assert_eq!(
        used_checks, check_names,
        "every closed check must be referenced by at least one rule"
    );

    // Determinism: exporting twice with same commit produces byte-for-byte identical output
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
fn vectors_jsonl_standalone_evaluator_and_reference_parity() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let rules_bytes = fs::read(root.join("seedarc/rules.json")).expect("read seedarc/rules.json");
    let rules_json: RulesFileJson = serde_json::from_slice(&rules_bytes).expect("parse rules.json");
    let compiled = compile_ruleset(&rules_json);

    let vectors_text =
        fs::read_to_string(root.join("seedarc/vectors.jsonl")).expect("read seedarc/vectors.jsonl");
    let lines: Vec<&str> = vectors_text.lines().collect();
    assert!(
        lines.len() >= 806 * 2,
        "expected >= 1612 vectors, got {}",
        lines.len()
    );

    // Determinism of vectors.jsonl generation
    let rs = build_ruleset(&rules_json.source.commit).unwrap();
    let v_run1 = export_vectors_jsonl_bytes(&rs).unwrap();
    let v_run2 = export_vectors_jsonl_bytes(&rs).unwrap();
    assert_eq!(v_run1, v_run2);
    assert_eq!(v_run1, vectors_text.as_bytes());

    let mut prev_name: Option<String> = None;
    let mut fmt_pos = BTreeSet::new();
    let mut fmt_neg = BTreeSet::new();
    let mut check_counts: BTreeMap<&str, usize> = BTreeMap::new();
    let mut seen_sizes = BTreeSet::new();

    for (line_idx, raw_line) in lines.iter().enumerate() {
        let val: serde_json::Value = serde_json::from_str(raw_line)
            .unwrap_or_else(|e| panic!("invalid JSON on line {line_idx}: {e}"));
        let jcs_line = to_jcs_string(&JcsValue::from_json(&val).unwrap()).unwrap();
        assert_eq!(
            &jcs_line, raw_line,
            "vector line {line_idx} is not RFC 8785 JCS canonical"
        );

        let vec_json: VectorLineJson = serde_json::from_value(val).unwrap();
        if let Some(prev) = &prev_name {
            assert!(
                prev < &vec_json.name,
                "vectors.jsonl not strictly sorted by name: {prev} vs {}",
                vec_json.name
            );
        }
        prev_name = Some(vec_json.name.clone());
        seen_sizes.insert(vec_json.size);

        if let Some(id) = vec_json
            .name
            .strip_prefix("fmt-")
            .and_then(|s| s.strip_suffix("-pos"))
        {
            fmt_pos.insert(id.to_string());
        }
        if let Some(id) = vec_json
            .name
            .strip_prefix("fmt-")
            .and_then(|s| s.strip_suffix("-neg"))
        {
            fmt_neg.insert(id.to_string());
        }

        for &(chk_name, _) in kindprobe::export::rules::CLOSED_CHECKS {
            let prefix = format!("chk-{}-", chk_name.replace('_', "-"));
            if vec_json.name.starts_with(&prefix) {
                *check_counts.entry(chk_name).or_insert(0) += 1;
            }
        }

        // 1. Run independent standalone evaluator (rules.json + CHECKS.md ONLY)
        let mut standalone_src = StandaloneSource::from_vector(&vec_json, &compiled.budget);
        let standalone_out = evaluate_standalone(&compiled, &mut standalone_src);
        let expect_jcs = JcsValue::from_json(&vec_json.expect).unwrap();
        assert_eq!(
            to_jcs_string(&standalone_out).unwrap(),
            to_jcs_string(&expect_jcs).unwrap(),
            "standalone evaluator mismatch on vector {}",
            vec_json.name
        );

        // 2. Run Rust reference implementation (`detect_seedarc_source` on `VectorSource`)
        let head = decode_hex(&vec_json.head_hex);
        let tail = decode_hex(&vec_json.tail_hex);
        let extra = vec_json
            .extra
            .iter()
            .map(|e| (e.offset, decode_hex(&e.hex)))
            .collect();
        let mut ref_src = VectorSource::new(head, tail, vec_json.size, extra).unwrap();
        let ref_out = detect_seedarc_source(&mut ref_src).unwrap().to_jcs_value();
        assert_eq!(
            to_jcs_string(&ref_out).unwrap(),
            to_jcs_string(&expect_jcs).unwrap(),
            "reference detect_seedarc_source mismatch on vector {}",
            vec_json.name
        );
    }

    // Coverage checks
    assert_eq!(
        fmt_pos.len(),
        806,
        "expected positive vectors for all 806 formats"
    );
    assert_eq!(
        fmt_neg.len(),
        806,
        "expected negative vectors for all 806 formats"
    );

    for &(chk_name, _) in kindprobe::export::rules::CLOSED_CHECKS {
        // Handle shorthand check prefixes (`chk-cfb-cab-streams-*`, `chk-ebml-doctype-*`, `chk-isobmff-*`, `chk-java-class-*`, `chk-mp3-*`, `chk-pdf-header-*`, `chk-sfnt-*`, `chk-tar-checksum-*`, `chk-tar-ova-ovf-*`, `chk-tiff-ifd-*`, `chk-tiff-raw-*`, `chk-zip-cd-*`)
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
            _ => "",
        };
        let total = if count_prefix.is_empty() {
            *check_counts.get(chk_name).unwrap_or(&0)
        } else {
            lines
                .iter()
                .filter(|l| l.contains(&format!("\"name\":\"{count_prefix}")))
                .count()
        };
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
fn every_rule_in_rules_json_matches_reference_and_standalone() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let rules_bytes = fs::read(root.join("seedarc/rules.json")).expect("read seedarc/rules.json");
    let rules_json: RulesFileJson = serde_json::from_slice(&rules_bytes).expect("parse rules.json");
    let compiled = compile_ruleset(&rules_json);

    let known_shadowed_formats: BTreeSet<&str> = [
        "itb",
        "msx_rom_cas",
        "openvms_crash_dump",
        "qnx_ifs",
        "sega_saturn_cue",
        "unreal_uasset",
    ]
    .into_iter()
    .collect();

    for rule in &rules_json.rules {
        let mut head_len = 16usize;
        for m in &rule.matches {
            if m.at == "head" {
                head_len = head_len.max(m.offset + m.hex.len() / 2);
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
                    let pat = decode_hex(&m.hex);
                    let mask = m
                        .mask
                        .as_deref()
                        .map(decode_hex)
                        .unwrap_or_else(|| vec![0xFFu8; pat.len()]);
                    for i in 0..pat.len() {
                        b[m.offset + i] = pat[i] & mask[i];
                    }
                }
            }
            match rule.check.as_deref() {
                Some("binary_not_ascii") => {
                    let last = b.len() - 1;
                    b[last] = 0x80;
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
                    b[0..4].copy_from_slice(&20u32.to_be_bytes());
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
        let ref_jcs = to_jcs_string(&ref_res.to_jcs_value()).unwrap();

        let win = vec_src.window();
        let mut sa_src = StandaloneSource {
            head: win.head.to_vec(),
            tail: win.tail.to_vec(),
            size: win.size,
            extra: Vec::new(),
            extra_reads_used: 0,
            zip_directory_used: false,
            max_extra_reads: compiled.budget.extra_reads,
            max_extra_read_bytes: compiled.budget.extra_read_bytes,
            max_zip_directory_bytes: compiled.budget.zip_directory_bytes,
        };
        let sa_jcs = to_jcs_string(&evaluate_standalone(&compiled, &mut sa_src)).unwrap();

        assert_eq!(
            sa_jcs, ref_jcs,
            "parity mismatch for rule {} (format {})",
            rule.id, rule.format
        );

        // Unless this is an overlapping rule (generic ftyp shadowed by 00 00 00 ftyp, or
        // one of the 6 static_index.rs shadowed rules), the target format must be matched.
        if !rule.id.starts_with("isobmff-ftyp-")
            && !known_shadowed_formats.contains(rule.format.as_str())
        {
            assert_eq!(
                ref_res.format.as_deref(),
                Some(rule.format.as_str()),
                "rule {} unexpectedly shadowed by {:?}",
                rule.id,
                ref_res.format
            );
        }
    }
}
