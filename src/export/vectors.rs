//! Deterministic `seedarc/vectors.jsonl` generator computed from `detect_seedarc_source`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};

use crate::seedarc::input::{
    ExtraReadError, ExtraSource, InputWindow, SeedArcBudget, SeekableSource, VectorSource,
    DEFAULT_HEAD_BYTES, DEFAULT_TAIL_BYTES, DEFAULT_ZIP_DIRECTORY_BYTES,
};
use crate::seedarc::model::{detect_seedarc_source, SeedArcResult};
use crate::seedarc::payload_table::PAYLOAD_TABLE;
use crate::seedarc::pe_cfb_facts::CFB_MAGIC;

use super::jcs::{to_jcs_string, JcsError, JcsValue};
use super::rules::{encode_bytes_hex, ExportedRule, ExportedRuleset, MatchLocation};

/// Single test vector record matching `seedarc/vectors.jsonl`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportedVector {
    pub name: String,
    pub size: u64,
    pub head_hex: String,
    pub tail_hex: String,
    pub extra: Vec<(u64, String)>,
    pub expect: SeedArcResult,
}

impl ExportedVector {
    /// Converts this vector into an integer-only JCS AST object.
    pub fn to_jcs_value(&self) -> JcsValue {
        let extra_arr = self
            .extra
            .iter()
            .map(|(offset, hex)| {
                JcsValue::Object(vec![
                    ("offset".to_string(), JcsValue::UInt(*offset)),
                    ("hex".to_string(), JcsValue::String(hex.clone())),
                ])
            })
            .collect();

        JcsValue::Object(vec![
            ("name".to_string(), JcsValue::String(self.name.clone())),
            ("size".to_string(), JcsValue::UInt(self.size)),
            (
                "head_hex".to_string(),
                JcsValue::String(self.head_hex.clone()),
            ),
            (
                "tail_hex".to_string(),
                JcsValue::String(self.tail_hex.clone()),
            ),
            ("extra".to_string(), JcsValue::Array(extra_arr)),
            ("expect".to_string(), self.expect.to_jcs_value()),
        ])
    }
}

struct RecordingSource<'a> {
    inner: SeekableSource<Cursor<&'a [u8]>>,
    recorded: Vec<(u64, Vec<u8>)>,
}

impl<'a> RecordingSource<'a> {
    fn new(data: &'a [u8]) -> Self {
        let inner =
            SeekableSource::new(Cursor::new(data)).expect("in-memory SeekableSource construction");
        Self {
            inner,
            recorded: Vec::new(),
        }
    }
}

impl ExtraSource for RecordingSource<'_> {
    fn window(&self) -> InputWindow<'_> {
        self.inner.window()
    }

    fn budget(&self) -> SeedArcBudget {
        self.inner.budget()
    }

    fn read_extra(&mut self, offset: u64, max_len: usize) -> Result<Vec<u8>, ExtraReadError> {
        let bytes = self.inner.read_extra(offset, max_len)?;
        self.recorded.push((offset, bytes.clone()));
        Ok(bytes)
    }

    fn read_zip_directory(&mut self, offset: u64, len: usize) -> Result<Vec<u8>, ExtraReadError> {
        let bytes = self.inner.read_zip_directory(offset, len)?;
        self.recorded.push((offset, bytes.clone()));
        Ok(bytes)
    }

    fn remaining_extra_reads(&self) -> usize {
        self.inner.remaining_extra_reads()
    }

    fn zip_directory_used(&self) -> bool {
        self.inner.zip_directory_used()
    }
}

fn vector_from_bytes(name: &str, data: &[u8]) -> ExportedVector {
    let mut rec = RecordingSource::new(data);
    let expect = detect_seedarc_source(&mut rec).expect("detect_seedarc_source on bytes");
    let win = rec.window();
    let head = win.head.to_vec();
    let tail = win.tail.to_vec();
    let size = win.size;
    let extra_raw = rec.recorded;

    let mut verify_src = VectorSource::new(head.clone(), tail.clone(), size, extra_raw.clone())
        .expect("valid VectorSource");
    let verify_expect =
        detect_seedarc_source(&mut verify_src).expect("detect_seedarc_source on VectorSource");
    assert_eq!(
        expect, verify_expect,
        "SeekableSource vs VectorSource mismatch on {name}"
    );

    ExportedVector {
        name: name.to_string(),
        size,
        head_hex: encode_bytes_hex(&head),
        tail_hex: encode_bytes_hex(&tail),
        extra: extra_raw
            .into_iter()
            .map(|(off, bytes)| (off, encode_bytes_hex(&bytes)))
            .collect(),
        expect,
    }
}

fn vector_from_parts(
    name: &str,
    head: Vec<u8>,
    tail: Vec<u8>,
    size: u64,
    extra_raw: Vec<(u64, Vec<u8>)>,
) -> ExportedVector {
    let mut src = VectorSource::new(head.clone(), tail.clone(), size, extra_raw.clone())
        .expect("valid VectorSource from parts");
    let expect = detect_seedarc_source(&mut src).expect("detect_seedarc_source on parts");
    ExportedVector {
        name: name.to_string(),
        size,
        head_hex: encode_bytes_hex(&head),
        tail_hex: encode_bytes_hex(&tail),
        extra: extra_raw
            .into_iter()
            .map(|(off, bytes)| (off, encode_bytes_hex(&bytes)))
            .collect(),
        expect,
    }
}

fn decode_hex(hex: &str) -> Vec<u8> {
    assert!(hex.len().is_multiple_of(2), "even hex length");
    let bytes = hex.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let hex_val = |c: u8| -> u8 {
        match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            b'A'..=b'F' => c - b'A' + 10,
            _ => panic!("invalid hex digit"),
        }
    };
    for pair in bytes.as_chunks::<2>().0 {
        out.push((hex_val(pair[0]) << 4) | hex_val(pair[1]));
    }
    out
}

fn build_pe_bytes(
    e_lfanew: u32,
    size_of_opt: u16,
    sections: &[(u32, u32)], // (raw_size, raw_ptr)
    total_len: usize,
) -> Vec<u8> {
    let mut buf = vec![0u8; total_len];
    buf[0..2].copy_from_slice(b"MZ");
    buf[0x3C..0x40].copy_from_slice(&e_lfanew.to_le_bytes());

    let pe = e_lfanew as usize;
    buf[pe..pe + 4].copy_from_slice(b"PE\0\0");
    buf[pe + 4..pe + 6].copy_from_slice(&0x014Cu16.to_le_bytes());
    buf[pe + 6..pe + 8].copy_from_slice(&(sections.len() as u16).to_le_bytes());
    buf[pe + 20..pe + 22].copy_from_slice(&size_of_opt.to_le_bytes());
    buf[pe + 22..pe + 24].copy_from_slice(&0x0002u16.to_le_bytes());
    if size_of_opt >= 2 {
        buf[pe + 24..pe + 26].copy_from_slice(&0x010Bu16.to_le_bytes());
    }

    let sec_start = pe + 24 + usize::from(size_of_opt);
    for (idx, &(raw_size, raw_ptr)) in sections.iter().enumerate() {
        let off = sec_start + idx * 40;
        buf[off..off + 5].copy_from_slice(b".text");
        buf[off + 16..off + 20].copy_from_slice(&raw_size.to_le_bytes());
        buf[off + 20..off + 24].copy_from_slice(&raw_ptr.to_le_bytes());
    }
    buf
}

fn push_cd_entry(
    buf: &mut Vec<u8>,
    name: &[u8],
    method: u16,
    comp_size: u32,
    uncomp_size: u32,
    local_header_offset: u32,
    extra: &[u8],
) {
    buf.extend_from_slice(b"PK\x01\x02");
    buf.extend_from_slice(&20u16.to_le_bytes());
    buf.extend_from_slice(&20u16.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&method.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(&comp_size.to_le_bytes());
    buf.extend_from_slice(&uncomp_size.to_le_bytes());
    buf.extend_from_slice(&(name.len() as u16).to_le_bytes());
    buf.extend_from_slice(&(extra.len() as u16).to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(&local_header_offset.to_le_bytes());
    buf.extend_from_slice(name);
    buf.extend_from_slice(extra);
}

fn build_eocd(entries: u16, cd_size: u32, cd_offset: u32, comment: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(22 + comment.len());
    out.extend_from_slice(b"PK\x05\x06");
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&entries.to_le_bytes());
    out.extend_from_slice(&entries.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&(comment.len() as u16).to_le_bytes());
    out.extend_from_slice(comment);
    out
}

fn build_zip_bytes(prefix_len: usize, cd: &[u8], entries: u16) -> Vec<u8> {
    let mut out = vec![0u8; prefix_len];
    if prefix_len >= 4 {
        out[0..4].copy_from_slice(b"PK\x03\x04");
    }
    let cd_offset = out.len() as u32;
    out.extend_from_slice(cd);
    out.extend_from_slice(&build_eocd(entries, cd.len() as u32, cd_offset, &[]));
    out
}

#[derive(Clone, Copy)]
struct CfbEntrySpec {
    obj_type: u8,
    left_sid: u32,
    right_sid: u32,
    child_sid: u32,
    start_sector: u32,
    stream_size: u64,
}

const CFB_NOSTREAM: u32 = 0xFFFF_FFFF;
const CFB_ENDOFCHAIN: u32 = 0xFFFF_FFFE;
const CFB_FATSECT: u32 = 0xFFFF_FFFD;

fn build_cfb_image(
    major_version: u16,
    sector_shift: u16,
    fat_sectors: &[u32],
    dir_entries: &[CfbEntrySpec],
    dir_sector_ids: &[u32],
    total_size: usize,
) -> Vec<u8> {
    let sector_size = 1usize << sector_shift;
    let mut buf = vec![0u8; total_size];
    buf[0..8].copy_from_slice(&CFB_MAGIC);
    buf[24..26].copy_from_slice(&0x003Eu16.to_le_bytes());
    buf[26..28].copy_from_slice(&major_version.to_le_bytes());
    buf[28..30].copy_from_slice(&0xFFFEu16.to_le_bytes());
    buf[30..32].copy_from_slice(&sector_shift.to_le_bytes());
    buf[32..34].copy_from_slice(&6u16.to_le_bytes());
    buf[44..48].copy_from_slice(&(fat_sectors.len() as u32).to_le_bytes());
    buf[48..52].copy_from_slice(&dir_sector_ids[0].to_le_bytes());
    buf[56..60].copy_from_slice(&4096u32.to_le_bytes());
    buf[60..64].copy_from_slice(&CFB_ENDOFCHAIN.to_le_bytes());
    buf[68..72].copy_from_slice(&CFB_ENDOFCHAIN.to_le_bytes());

    for slot in 0..109 {
        let val = fat_sectors.get(slot).copied().unwrap_or(CFB_NOSTREAM);
        let off = 76 + slot * 4;
        buf[off..off + 4].copy_from_slice(&val.to_le_bytes());
    }

    let entries_per_fat = sector_size / 4;
    for &fat_sec in fat_sectors {
        let start = (fat_sec as usize + 1) * sector_size;
        for i in 0..entries_per_fat {
            let off = start + i * 4;
            buf[off..off + 4].copy_from_slice(&CFB_NOSTREAM.to_le_bytes());
        }
    }

    let write_fat = |buf: &mut [u8], sec_id: u32, val: u32| {
        let fat_idx = (sec_id as usize) / entries_per_fat;
        let slot_idx = (sec_id as usize) % entries_per_fat;
        if let Some(&fat_sec) = fat_sectors.get(fat_idx) {
            let off = (fat_sec as usize + 1) * sector_size + slot_idx * 4;
            buf[off..off + 4].copy_from_slice(&val.to_le_bytes());
        }
    };

    for &fat_sec in fat_sectors {
        write_fat(&mut buf, fat_sec, CFB_FATSECT);
    }
    for (idx, &dir_sec) in dir_sector_ids.iter().enumerate() {
        let next = dir_sector_ids
            .get(idx + 1)
            .copied()
            .unwrap_or(CFB_ENDOFCHAIN);
        write_fat(&mut buf, dir_sec, next);
    }

    let entries_per_dir_sec = sector_size / 128;
    for (idx, spec) in dir_entries.iter().enumerate() {
        let sec_idx = idx / entries_per_dir_sec;
        let in_sec = idx % entries_per_dir_sec;
        let dir_sec = dir_sector_ids[sec_idx];
        let off = (dir_sec as usize + 1) * sector_size + in_sec * 128;
        buf[off + 66] = spec.obj_type;
        buf[off + 68..off + 72].copy_from_slice(&spec.left_sid.to_le_bytes());
        buf[off + 72..off + 76].copy_from_slice(&spec.right_sid.to_le_bytes());
        buf[off + 76..off + 80].copy_from_slice(&spec.child_sid.to_le_bytes());
        buf[off + 116..off + 120].copy_from_slice(&spec.start_sector.to_le_bytes());
        if major_version == 3 {
            buf[off + 120..off + 124].copy_from_slice(&(spec.stream_size as u32).to_le_bytes());
        } else {
            buf[off + 120..off + 128].copy_from_slice(&spec.stream_size.to_le_bytes());
        }
    }

    buf
}

fn build_tar_block(name: &[u8], magic: &[u8; 6], valid_checksum: bool) -> Vec<u8> {
    let mut blk = vec![0u8; 512];
    let n = name.len().min(100);
    blk[..n].copy_from_slice(&name[..n]);
    blk[257..263].copy_from_slice(magic);
    if valid_checksum {
        for b in &mut blk[148..156] {
            *b = b' ';
        }
        let sum: u32 = blk.iter().map(|&b| u32::from(b)).sum();
        let chk = format!("{sum:06o}\0 ");
        blk[148..156].copy_from_slice(chk.as_bytes());
    }
    blk
}

fn build_positive_for_rule(rule: &ExportedRule) -> Vec<u8> {
    match rule.format.as_str() {
        "pe" => return build_pe_bytes(0x80, 0xE0, &[(0x200, 0x200)], 0x400),
        "zip" => {
            let mut cd = Vec::new();
            push_cd_entry(&mut cd, b"a.bin", 8, 12, 20, 0, &[]);
            return build_zip_bytes(32, &cd, 1);
        }
        "cfb" => {
            return build_cfb_image(
                3,
                9,
                &[0],
                &[CfbEntrySpec {
                    obj_type: 5,
                    left_sid: CFB_NOSTREAM,
                    right_sid: CFB_NOSTREAM,
                    child_sid: CFB_NOSTREAM,
                    start_sector: CFB_ENDOFCHAIN,
                    stream_size: 0,
                }],
                &[1],
                1536,
            );
        }
        "pdf" => return b"%PDF-1.7\n".to_vec(),
        "text" => return b"hello seedarc\n".to_vec(),
        "dmg" => {
            let mut buf = vec![0u8; 512];
            buf[0..8].copy_from_slice(b"koly\x00\x00\x00\x04");
            return buf;
        }
        "tar" => return build_tar_block(b"file.txt", b"ustar\0", true),
        "ova" => return build_tar_block(b"appliance.ovf", b"ustar\0", true),
        _ => {}
    }

    let mut head_len = 0usize;
    for clause in &rule.matches {
        if clause.at == MatchLocation::Head {
            head_len = head_len.max(clause.offset + clause.hex.len() / 2);
        }
    }
    match rule.check.as_deref() {
        Some("isobmff_ftyp_brand") => head_len = head_len.max(20),
        Some("tiff_raw_subtype") => head_len = head_len.max(64),
        Some("safetensors_header") => head_len = head_len.max(24),
        Some("pfx_asn1") => head_len = head_len.max(24),
        Some("onnx_protobuf") => head_len = head_len.max(16),
        Some("ebml_doctype_webm") => head_len = head_len.max(12),
        Some("sfnt_table_count") => head_len = head_len.max(12),
        Some("tiff_ifd_offset") => head_len = head_len.max(8),
        Some("java_class_version") => head_len = head_len.max(8),
        Some("ico_header") => head_len = head_len.max(6),
        Some("der_nonzero_len") => head_len = head_len.max(6),
        Some("mp3_frame_sync") => head_len = head_len.max(10),
        Some("binary_not_ascii") => head_len = head_len.max(16),
        _ => {}
    }

    let mut buf = vec![0u8; head_len.max(16)];
    for clause in &rule.matches {
        if clause.at == MatchLocation::Head {
            let pat = decode_hex(&clause.hex);
            let mask = clause
                .mask
                .as_deref()
                .map(decode_hex)
                .unwrap_or_else(|| vec![0xFFu8; pat.len()]);
            for i in 0..pat.len() {
                buf[clause.offset + i] = pat[i] & mask[i];
            }
        }
    }

    match rule.check.as_deref() {
        Some("binary_not_ascii") => {
            // Ensure at least one non-ASCII byte in [0..min(len, max(16, match_end))]
            let scan_end = buf.len().min(head_len.max(16));
            let mut placed = false;
            for (pos, byte) in buf.iter_mut().enumerate().take(scan_end) {
                let in_pattern = rule.matches.iter().any(|c| {
                    c.at == MatchLocation::Head
                        && c.mask.as_deref() != Some("00")
                        && pos >= c.offset
                        && pos < c.offset + c.hex.len() / 2
                });
                if !in_pattern {
                    *byte = 0x80;
                    placed = true;
                    break;
                }
            }
            if !placed {
                let last = buf.len() - 1;
                buf[last] = 0x80;
            }
        }
        Some("der_nonzero_len") => {
            buf[2] = 0x00;
            buf[3] = 0x10;
        }
        Some("ebml_doctype_webm") => {
            buf[4..11].copy_from_slice(b"\x42\x82\x84webm");
        }
        Some("ico_header") => {
            buf[4] = 0x01;
            buf[5] = 0x00;
        }
        Some("isobmff_ftyp_brand") => {
            buf[0..4].copy_from_slice(&20u32.to_be_bytes());
            buf[4..8].copy_from_slice(b"ftyp");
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
            buf[8..12].copy_from_slice(brand);
        }
        Some("java_class_version") => {
            buf[4..6].copy_from_slice(&0u16.to_be_bytes());
            buf[6..8].copy_from_slice(&52u16.to_be_bytes());
        }
        Some("mp3_frame_sync") => {
            if buf.starts_with(b"ID3") {
                buf[3] = 0x03;
                buf[6..10].copy_from_slice(&[0, 0, 0, 0]);
            } else {
                buf[0] = 0xFF;
                buf[1] = 0xFB;
                buf[2] = 0x90;
                buf[3] = 0x00;
            }
        }
        Some("onnx_protobuf") => {
            buf[0] = 0x08;
            buf[1] = 0x09;
            buf[2..6].copy_from_slice(b"onnx");
        }
        Some("pfx_asn1") => {
            buf[4..7].copy_from_slice(b"\x02\x01\x03");
            buf[8..19].copy_from_slice(b"\x06\x09\x2A\x86\x48\x86\xF7\x0D\x01\x07\x01");
        }
        Some("safetensors_header") => {
            buf[0..8].copy_from_slice(&14u64.to_le_bytes());
            buf[8..22].copy_from_slice(b"{\"dtype\":\"F32\"");
        }
        Some("sfnt_table_count") => {
            buf[4..6].copy_from_slice(&12u16.to_be_bytes());
        }
        Some("tiff_ifd_offset") => {
            if buf.starts_with(b"II*\0") {
                buf[4..8].copy_from_slice(&8u32.to_le_bytes());
            } else {
                buf[4..8].copy_from_slice(&8u32.to_be_bytes());
            }
        }
        Some("tiff_raw_subtype") => {
            if buf.starts_with(b"II*\0") {
                buf[4..8].copy_from_slice(&8u32.to_le_bytes());
            } else {
                buf[4..8].copy_from_slice(&8u32.to_be_bytes());
            }
            let marker: &[u8] = match rule.format.as_str() {
                "nef" => b"NIKON CORPORATION",
                "arw" => b"SONY ILCE-7M4",
                "dng" => b"Adobe DNG",
                _ => b"",
            };
            buf[16..16 + marker.len()].copy_from_slice(marker);
        }
        _ => {}
    }

    buf
}

fn build_negative_near_miss(fmt: &str, rule: &ExportedRule, pos: &[u8]) -> Vec<u8> {
    match fmt {
        "text" => return vec![0x00, b'a', b'b', b'c'],
        "pdf" => return b"%PDX-1.7\n\x00".to_vec(),
        "dmg" => {
            let mut neg = pos.to_vec();
            neg[7] ^= 0x01;
            return neg;
        }
        "pe" => {
            let mut neg = pos.to_vec();
            neg[1] = b'X';
            return neg;
        }
        _ => {}
    }

    // Mutate the last byte of the primary match clause (prefer flipping high bit to avoid
    // accidental text_utf8 fallback on short ASCII magics).
    if let Some(clause) = rule
        .matches
        .iter()
        .find(|c| c.at == MatchLocation::Head && c.mask.as_deref() != Some("00"))
    {
        let pat_len = clause.hex.len() / 2;
        let target_idx = clause.offset + pat_len - 1;
        for xor in [0x80u8, 0x01u8, 0xFFu8] {
            let mut candidate = pos.to_vec();
            candidate[target_idx] ^= xor;
            let v = vector_from_bytes("probe", &candidate);
            if v.expect.format.as_deref() != Some(fmt) {
                return candidate;
            }
        }
        // Fallback: truncate to 1 byte before pattern end if single-bit flips matched an adjacent rule
        if target_idx > 0 {
            let mut trunc = pos[..target_idx].to_vec();
            if !trunc.is_empty() {
                trunc[0] ^= 0x80;
            }
            return trunc;
        }
    }

    let mut neg = pos.to_vec();
    if !neg.is_empty() {
        neg[0] ^= 0x80;
    }
    neg
}

fn collect_fixture_paths(dir: &Path, out: &mut Vec<PathBuf>) {
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)
        .expect("read fixtures dir")
        .filter_map(|e| e.ok().map(|de| de.path()))
        .collect();
    entries.sort();
    for path in entries {
        if path.is_dir() {
            collect_fixture_paths(&path, out);
        } else {
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if name == "verifier_manifest.json" {
                continue;
            }
            out.push(path);
        }
    }
}

fn sanitize_name(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect()
}

/// Generates all deterministic SeedArc test vectors sorted strictly by `name`.
pub fn build_all_vectors(ruleset: &ExportedRuleset) -> Vec<ExportedVector> {
    let mut vectors: BTreeMap<String, ExportedVector> = BTreeMap::new();
    let mut add = |vec: ExportedVector| {
        let prev = vectors.insert(vec.name.clone(), vec);
        assert!(prev.is_none(), "duplicate vector name");
    };

    // 1. Canonical positive & near-miss negative for EVERY retained format (zero shadow exemptions)
    let mut first_rule_by_fmt: BTreeMap<&str, &ExportedRule> = BTreeMap::new();
    for rule in &ruleset.rules {
        first_rule_by_fmt
            .entry(rule.format.as_str())
            .or_insert(rule);
    }

    for entry in PAYLOAD_TABLE {
        let fmt = entry.format_id;
        let rule = first_rule_by_fmt
            .get(fmt)
            .unwrap_or_else(|| panic!("missing exported rule for format {fmt}"));
        let pos = build_positive_for_rule(rule);
        let pos_vec = vector_from_bytes(&format!("fmt-{fmt}-pos"), &pos);
        assert_eq!(
            pos_vec.expect.format.as_deref(),
            Some(fmt),
            "positive vector for {fmt} detected as {:?}",
            pos_vec.expect.format
        );
        add(pos_vec);

        let neg = build_negative_near_miss(fmt, rule, &pos);
        let neg_vec = vector_from_bytes(&format!("fmt-{fmt}-neg"), &neg);
        assert_ne!(
            neg_vec.expect.format.as_deref(),
            Some(fmt),
            "negative vector for {fmt} still detected as {fmt}"
        );
        add(neg_vec);
    }

    // 2. Boundary size vectors: 0, 1, 3, H - 1, H, H + T, H + T + 1
    add(vector_from_bytes("boundary-size-0", &[]));
    add(vector_from_bytes("boundary-size-1", b"a"));
    add(vector_from_bytes("boundary-size-3-ascii", b"abc"));
    add(vector_from_bytes("boundary-size-3-binary", b"\x89PN"));

    let mut buf_h_m1 = vec![b'a'; DEFAULT_HEAD_BYTES - 1];
    buf_h_m1[DEFAULT_HEAD_BYTES - 2] = b'\n';
    add(vector_from_bytes("boundary-size-h-minus-1-text", &buf_h_m1));

    let mut buf_h = vec![0u8; DEFAULT_HEAD_BYTES];
    buf_h[DEFAULT_HEAD_BYTES - 512..DEFAULT_HEAD_BYTES - 504]
        .copy_from_slice(b"koly\x00\x00\x00\x04");
    add(vector_from_bytes("boundary-size-h-dmg", &buf_h));

    let ht_len = DEFAULT_HEAD_BYTES + DEFAULT_TAIL_BYTES;
    let mut buf_ht = vec![0u8; ht_len];
    buf_ht[ht_len - 512..ht_len - 504].copy_from_slice(b"koly\x00\x00\x00\x04");
    add(vector_from_bytes("boundary-size-h-plus-t-dmg", &buf_ht));

    let ht_p1_len = DEFAULT_HEAD_BYTES + DEFAULT_TAIL_BYTES + 1;
    let mut buf_ht_p1 = vec![0u8; ht_p1_len];
    buf_ht_p1[ht_p1_len - 512..ht_p1_len - 504].copy_from_slice(b"koly\x00\x00\x00\x04");
    add(vector_from_bytes(
        "boundary-size-h-plus-t-plus-1-dmg",
        &buf_ht_p1,
    ));

    // 3. Rule-order precedence & conflict vectors
    let mut eac3 = vec![0u8; 8];
    eac3[0..2].copy_from_slice(&[0x0B, 0x77]);
    eac3[5] = 0x58;
    add(vector_from_bytes("order-eac3-before-ac3", &eac3));
    add(vector_from_bytes(
        "order-ac3-fallback",
        &[0x0B, 0x77, 0x00, 0x00, 0x00, 0x00],
    ));

    let mut gpkg = vec![0u8; 72];
    gpkg[0..16].copy_from_slice(b"SQLite format 3\0");
    gpkg[68..72].copy_from_slice(b"GPKG");
    add(vector_from_bytes("order-gpkg-before-sqlite3", &gpkg));

    let mut appimage = vec![0u8; 16];
    appimage[0..4].copy_from_slice(b"\x7FELF");
    appimage[8..11].copy_from_slice(b"AI\x02");
    add(vector_from_bytes("order-appimage-before-elf", &appimage));

    let mut deb = vec![0u8; 24];
    deb[0..8].copy_from_slice(b"!<arch>\n");
    deb[8..21].copy_from_slice(b"debian-binary");
    add(vector_from_bytes("order-deb-before-ar", &deb));

    let mut mdb = vec![0u8; 20];
    mdb[0..19].copy_from_slice(b"\x00\x01\x00\x00Standard Jet DB");
    add(vector_from_bytes("order-mdb-before-ttf", &mdb));

    let mut itb = vec![0u8; 16];
    itb[0..7].copy_from_slice(b"\xD0\x0D\xFE\xED\x00\x00\x01");
    add(vector_from_bytes("order-itb-before-dtb", &itb));

    let mut openvms = vec![0u8; 20];
    openvms[0..16].copy_from_slice(b"OPENVMS_DUMP_V1\0");
    add(vector_from_bytes("order-openvms-before-ubnt", &openvms));

    add(vector_from_bytes(
        "order-000000-dar-4b",
        &[0x00, 0x00, 0x00, 0x7B],
    ));
    add(vector_from_bytes(
        "order-000000-h264-5b",
        &[0x00, 0x00, 0x00, 0x01, 0x67],
    ));
    add(vector_from_bytes(
        "order-riff-unknown-subtype-text",
        b"RIFF1234UNKN plain text\n",
    ));
    let mut text_129_d = vec![b'a'; 129];
    text_129_d[128] = b'D';
    add(vector_from_bytes(
        "order-offset128-1byte-d-remains-text",
        &text_129_d,
    ));

    // 4. Exhaustive check vectors (>= 5 per check for all 20 closed checks)
    add_binary_not_ascii_vectors(&mut add);
    add_cfb_vectors(&mut add);
    add_der_vectors(&mut add);
    add_ebml_vectors(&mut add);
    add_ico_vectors(&mut add);
    add_isobmff_vectors(&mut add);
    add_java_class_vectors(&mut add);
    add_mp3_vectors(&mut add);
    add_onnx_vectors(&mut add);
    add_pdf_vectors(&mut add);
    add_pe_vectors(&mut add);
    add_pfx_vectors(&mut add);
    add_safetensors_vectors(&mut add);
    add_sfnt_vectors(&mut add);
    add_tar_and_ova_vectors(&mut add);
    add_text_vectors(&mut add);
    add_tiff_vectors(&mut add);
    add_zip_vectors(&mut add);

    // 5. All repository fixtures/ (bounded to head/tail/extra)
    let fixtures_root = Path::new("fixtures");
    let mut fixture_paths = Vec::new();
    collect_fixture_paths(fixtures_root, &mut fixture_paths);
    let mut seen_rel = BTreeSet::new();
    for path in fixture_paths {
        let rel = path
            .strip_prefix(fixtures_root)
            .expect("strip fixtures prefix")
            .to_string_lossy()
            .replace('\\', "/");
        assert!(seen_rel.insert(rel.clone()));
        let bytes = fs::read(&path).expect("read fixture file");
        let name = format!("fixture-{}", sanitize_name(&rel));
        add(vector_from_bytes(&name, &bytes));
    }

    vectors.into_values().collect()
}

fn add_binary_not_ascii_vectors(add: &mut impl FnMut(ExportedVector)) {
    add(vector_from_bytes(
        "chk-binary-not-ascii-crn-pos",
        b"Cr\x00\x01",
    ));
    add(vector_from_bytes(
        "chk-binary-not-ascii-crn-text-counter",
        b"Crates of apples\n",
    ));
    add(vector_from_bytes(
        "chk-binary-not-ascii-crn-trunc-3",
        b"Cr\x00",
    ));
    add(vector_from_bytes(
        "chk-binary-not-ascii-stl-text-counter",
        b"850000 lines of text\n",
    ));
    add(vector_from_bytes(
        "chk-binary-not-ascii-orc-text-counter",
        b"ORC is plain ASCII\n",
    ));
    add(vector_from_bytes(
        "chk-binary-not-ascii-bik-text-counter",
        b"BIKINI plain text\n",
    ));
    add(vector_from_bytes(
        "chk-binary-not-ascii-hfv-text-counter",
        b"BDF font text\n",
    ));
    add(vector_from_bytes(
        "chk-binary-not-ascii-eot-text-counter",
        b"01234567LPabcdef",
    ));
    add(vector_from_bytes(
        "chk-binary-not-ascii-boundary-idx15-binary",
        b"Crabcdefghijklm\x00xyz",
    ));
    add(vector_from_bytes(
        "chk-binary-not-ascii-boundary-idx16-text",
        b"Crabcdefghijklmn\x00xyz",
    ));
    add(vector_from_bytes(
        "chk-binary-not-ascii-rfl-text-counter",
        b"REASON: user cancelled operation\n",
    ));
    add(vector_from_bytes(
        "chk-binary-not-ascii-blf-text-counter",
        b"LOGGING = info\n",
    ));
    add(vector_from_bytes(
        "chk-binary-not-ascii-ape-text-counter",
        b"MAC address table entry\n",
    ));
    add(vector_from_bytes(
        "chk-binary-not-ascii-ubnt-text-counter",
        b"OPENSSL_CONF=/etc/ssl/openssl.cnf\n",
    ));
    add(vector_from_bytes(
        "chk-binary-not-ascii-lha-text-counter",
        b"  -lh   human-readable sizes\n",
    ));
    add(vector_from_bytes(
        "chk-binary-not-ascii-pf-scca-text-counter",
        b"1234SCCA club standings\n",
    ));
    add(vector_from_bytes(
        "chk-binary-not-ascii-pe-mz-text-counter",
        b"MZ-1000 service manual\n",
    ));
    let dna_g = b"G".repeat(600);
    add(vector_from_bytes(
        "chk-binary-not-ascii-ts-dna-text-counter",
        &dna_g,
    ));
}

fn add_cfb_vectors(add: &mut impl FnMut(ExportedVector)) {
    // 1. 0 CAB streams
    let cfb_zero = build_cfb_image(
        3,
        9,
        &[0],
        &[
            CfbEntrySpec {
                obj_type: 5,
                left_sid: CFB_NOSTREAM,
                right_sid: CFB_NOSTREAM,
                child_sid: 1,
                start_sector: CFB_ENDOFCHAIN,
                stream_size: 0,
            },
            CfbEntrySpec {
                obj_type: 2,
                left_sid: CFB_NOSTREAM,
                right_sid: CFB_NOSTREAM,
                child_sid: CFB_NOSTREAM,
                start_sector: 2,
                stream_size: 8192,
            },
        ],
        &[1],
        4096,
    );
    add(vector_from_bytes("chk-cfb-cab-streams-zero", &cfb_zero));

    // 2. 2 CAB streams selected out of 3 in unread gap (largest 2 + dir_id tie-break)
    let gap_total = DEFAULT_HEAD_BYTES + DEFAULT_TAIL_BYTES + 64 * 1024;
    let sec_a = 150u32;
    let sec_b = 170u32;
    let sec_c = 190u32;
    let mut cfb_two = build_cfb_image(
        3,
        9,
        &[0],
        &[
            CfbEntrySpec {
                obj_type: 5,
                left_sid: CFB_NOSTREAM,
                right_sid: CFB_NOSTREAM,
                child_sid: 1,
                start_sector: CFB_ENDOFCHAIN,
                stream_size: 0,
            },
            CfbEntrySpec {
                obj_type: 2,
                left_sid: CFB_NOSTREAM,
                right_sid: 2,
                child_sid: CFB_NOSTREAM,
                start_sector: sec_a,
                stream_size: 5000,
            },
            CfbEntrySpec {
                obj_type: 2,
                left_sid: CFB_NOSTREAM,
                right_sid: 3,
                child_sid: CFB_NOSTREAM,
                start_sector: sec_b,
                stream_size: 16_384,
            },
            CfbEntrySpec {
                obj_type: 2,
                left_sid: CFB_NOSTREAM,
                right_sid: CFB_NOSTREAM,
                child_sid: CFB_NOSTREAM,
                start_sector: sec_c,
                stream_size: 16_384,
            },
        ],
        &[1],
        gap_total,
    );
    for sec in [sec_a, sec_b, sec_c] {
        let off = (sec as usize + 1) * 512;
        cfb_two[off..off + 4].copy_from_slice(b"MSCF");
    }
    add(vector_from_bytes(
        "chk-cfb-cab-streams-two-of-three-in-gap",
        &cfb_two,
    ));

    // 3. Mini-stream entry (< 4096 B) pointing to MSCF is ignored
    let mut cfb_mini = build_cfb_image(
        3,
        9,
        &[0],
        &[
            CfbEntrySpec {
                obj_type: 5,
                left_sid: CFB_NOSTREAM,
                right_sid: CFB_NOSTREAM,
                child_sid: 1,
                start_sector: CFB_ENDOFCHAIN,
                stream_size: 0,
            },
            CfbEntrySpec {
                obj_type: 2,
                left_sid: CFB_NOSTREAM,
                right_sid: CFB_NOSTREAM,
                child_sid: CFB_NOSTREAM,
                start_sector: 2,
                stream_size: 4095,
            },
        ],
        &[1],
        4096,
    );
    cfb_mini[(2 + 1) * 512..(2 + 1) * 512 + 4].copy_from_slice(b"MSCF");
    add(vector_from_bytes(
        "chk-cfb-cab-streams-mini-ignored",
        &cfb_mini,
    ));

    // 4. Directory chain outside head -> limited = true
    let mut cfb_chain_out = build_cfb_image(
        3,
        9,
        &[0],
        &[CfbEntrySpec {
            obj_type: 5,
            left_sid: CFB_NOSTREAM,
            right_sid: CFB_NOSTREAM,
            child_sid: CFB_NOSTREAM,
            start_sector: CFB_ENDOFCHAIN,
            stream_size: 0,
        }],
        &[1, 200],
        DEFAULT_HEAD_BYTES + 4096,
    );
    // Point dir sector 1 -> sector 200 (outside 64 KiB head)
    cfb_chain_out[512 + 4] = 200;
    add(vector_from_bytes(
        "chk-cfb-cab-streams-dir-chain-outside-head",
        &cfb_chain_out,
    ));

    // 5. Missing extra data for candidate in gap -> unprobed_candidates = 1, limited = true
    add(vector_from_parts(
        "chk-cfb-cab-streams-extra-missing",
        cfb_two[..DEFAULT_HEAD_BYTES].to_vec(),
        cfb_two[gap_total - DEFAULT_TAIL_BYTES..].to_vec(),
        gap_total as u64,
        Vec::new(),
    ));

    // 6. v4 4096-byte sectors
    let mut cfb_v4 = build_cfb_image(
        4,
        12,
        &[0],
        &[
            CfbEntrySpec {
                obj_type: 5,
                left_sid: CFB_NOSTREAM,
                right_sid: CFB_NOSTREAM,
                child_sid: 1,
                start_sector: CFB_ENDOFCHAIN,
                stream_size: 0,
            },
            CfbEntrySpec {
                obj_type: 2,
                left_sid: CFB_NOSTREAM,
                right_sid: CFB_NOSTREAM,
                child_sid: CFB_NOSTREAM,
                start_sector: 2,
                stream_size: 4096,
            },
        ],
        &[1],
        16384,
    );
    cfb_v4[(2 + 1) * 4096..(2 + 1) * 4096 + 4].copy_from_slice(b"MSCF");
    add(vector_from_bytes("chk-cfb-cab-streams-v4-4096", &cfb_v4));

    // 7. Truncated CFB (< 512 bytes) -> limited = true
    add(vector_from_bytes(
        "chk-cfb-cab-streams-truncated-8b",
        &CFB_MAGIC,
    ));

    // 8. Sector offset overflow in candidate -> unprobed_candidates = 1, limited = true
    let mut cfb_ovf = build_cfb_image(
        4,
        12,
        &[0],
        &[
            CfbEntrySpec {
                obj_type: 5,
                left_sid: CFB_NOSTREAM,
                right_sid: CFB_NOSTREAM,
                child_sid: 1,
                start_sector: CFB_ENDOFCHAIN,
                stream_size: 0,
            },
            CfbEntrySpec {
                obj_type: 2,
                left_sid: CFB_NOSTREAM,
                right_sid: CFB_NOSTREAM,
                child_sid: CFB_NOSTREAM,
                start_sector: 0xFFFF_FFF0,
                stream_size: 8192,
            },
        ],
        &[1],
        12288,
    );
    let _ = &mut cfb_ovf;
    add(vector_from_bytes(
        "chk-cfb-cab-streams-sector-oob",
        &cfb_ovf,
    ));
}

fn add_der_vectors(add: &mut impl FnMut(ExportedVector)) {
    add(vector_from_bytes(
        "chk-der-nonzero-len-pos",
        &[0x30, 0x82, 0x00, 0x10, 0x02, 0x01],
    ));
    add(vector_from_bytes(
        "chk-der-nonzero-len-boundary-1",
        &[0x30, 0x82, 0x00, 0x01],
    ));
    add(vector_from_bytes(
        "chk-der-nonzero-len-zero",
        &[0x30, 0x82, 0x00, 0x00],
    ));
    add(vector_from_bytes(
        "chk-der-nonzero-len-trunc-3",
        &[0x30, 0x82, 0x01],
    ));
    add(vector_from_bytes(
        "chk-der-nonzero-len-wrong-tag",
        &[0x30, 0x81, 0x04, 0x00],
    ));
}

fn add_ebml_vectors(add: &mut impl FnMut(ExportedVector)) {
    add(vector_from_bytes(
        "chk-ebml-doctype-webm-lower",
        b"\x1A\x45\xDF\xA3\x42\x82\x84webm",
    ));
    add(vector_from_bytes(
        "chk-ebml-doctype-webm-upper-nul",
        b"\x1A\x45\xDF\xA3\x42\x82\x86\x00WEBM\x00",
    ));
    add(vector_from_bytes(
        "chk-ebml-doctype-matroska-mkv",
        b"\x1A\x45\xDF\xA3\x42\x82\x88matroska",
    ));
    let mut beyond = vec![0u8; 520];
    beyond[0..4].copy_from_slice(b"\x1A\x45\xDF\xA3");
    beyond[512..519].copy_from_slice(b"\x42\x82\x84webm");
    add(vector_from_bytes(
        "chk-ebml-doctype-beyond-512-mkv",
        &beyond,
    ));
    add(vector_from_bytes(
        "chk-ebml-doctype-truncated-val-mkv",
        b"\x1A\x45\xDF\xA3\x42\x82\x84web",
    ));
}

fn add_ico_vectors(add: &mut impl FnMut(ExportedVector)) {
    add(vector_from_bytes(
        "chk-ico-header-ico-1",
        &[0, 0, 1, 0, 1, 0],
    ));
    add(vector_from_bytes(
        "chk-ico-header-ico-256",
        &[0, 0, 1, 0, 0, 1],
    ));
    add(vector_from_bytes(
        "chk-ico-header-cur-1",
        &[0, 0, 2, 0, 1, 0],
    ));
    add(vector_from_bytes(
        "chk-ico-header-count-0",
        &[0, 0, 1, 0, 0, 0],
    ));
    add(vector_from_bytes(
        "chk-ico-header-count-257",
        &[0, 0, 1, 0, 1, 1],
    ));
    add(vector_from_bytes(
        "chk-ico-header-trunc-5",
        &[0, 0, 1, 0, 1],
    ));
}

fn add_isobmff_vectors(add: &mut impl FnMut(ExportedVector)) {
    for (name, brand) in [
        ("mov", b"qt  "),
        ("m4a", b"M4A "),
        ("cr3", b"crx "),
        ("avif", b"avif"),
        ("heic", b"heic"),
        ("heif", b"mif1"),
        ("mp4", b"isom"),
    ] {
        let mut buf = vec![0u8; 20];
        buf[0..4].copy_from_slice(&20u32.to_be_bytes());
        buf[4..8].copy_from_slice(b"ftyp");
        buf[8..12].copy_from_slice(brand);
        add(vector_from_bytes(
            &format!("chk-isobmff-brand-{name}"),
            &buf,
        ));
    }
    let mut box64 = vec![0u8; 24];
    box64[0..4].copy_from_slice(&1u32.to_be_bytes());
    box64[4..8].copy_from_slice(b"ftyp");
    box64[8..16].copy_from_slice(&24u64.to_be_bytes());
    box64[16..20].copy_from_slice(b"mp42");
    add(vector_from_bytes("chk-isobmff-box64-mp4", &box64));

    let mut small_box = vec![0u8; 20];
    small_box[0..4].copy_from_slice(&12u32.to_be_bytes());
    small_box[4..8].copy_from_slice(b"ftyp");
    small_box[8..12].copy_from_slice(b"isom");
    add(vector_from_bytes("chk-isobmff-box-size-lt-16", &small_box));

    let mut small_box64 = vec![0u8; 24];
    small_box64[0..4].copy_from_slice(&1u32.to_be_bytes());
    small_box64[4..8].copy_from_slice(b"ftyp");
    small_box64[8..16].copy_from_slice(&20u64.to_be_bytes());
    small_box64[16..20].copy_from_slice(b"isom");
    add(vector_from_bytes("chk-isobmff-box64-lt-24", &small_box64));
}

fn add_java_class_vectors(add: &mut impl FnMut(ExportedVector)) {
    add(vector_from_bytes(
        "chk-java-class-min-43",
        &[0xCA, 0xFE, 0xBA, 0xBE, 0x00, 0x00, 0x00, 43],
    ));
    add(vector_from_bytes(
        "chk-java-class-preview-100",
        &[0xCA, 0xFE, 0xBA, 0xBE, 0xFF, 0xFF, 0x00, 100],
    ));
    add(vector_from_bytes(
        "chk-java-class-major-42-macho",
        &[0xCA, 0xFE, 0xBA, 0xBE, 0x00, 0x00, 0x00, 42],
    ));
    add(vector_from_bytes(
        "chk-java-class-major-101-macho",
        &[0xCA, 0xFE, 0xBA, 0xBE, 0x00, 0x00, 0x00, 101],
    ));
    add(vector_from_bytes(
        "chk-java-class-minor-1-macho",
        &[0xCA, 0xFE, 0xBA, 0xBE, 0x00, 0x01, 0x00, 52],
    ));
    add(vector_from_bytes(
        "chk-java-class-trunc-7-macho",
        &[0xCA, 0xFE, 0xBA, 0xBE, 0x00, 0x00, 0x34],
    ));
}

fn add_mp3_vectors(add: &mut impl FnMut(ExportedVector)) {
    add(vector_from_bytes(
        "chk-mp3-id3v2-valid",
        b"ID3\x04\x00\x00\x00\x00\x00\x20",
    ));
    add(vector_from_bytes(
        "chk-mp3-id3v2-bad-ver",
        b"ID3\xFF\x00\x00\x00\x00\x00\x20",
    ));
    add(vector_from_bytes(
        "chk-mp3-id3v2-bad-synchsafe",
        b"ID3\x03\x00\x00\x80\x00\x00\x20",
    ));
    add(vector_from_bytes("chk-mp3-raw-2b", &[0xFF, 0xFB]));
    add(vector_from_bytes("chk-mp3-raw-3b", &[0xFF, 0xFB, 0x90]));
    add(vector_from_bytes(
        "chk-mp3-raw-bad-bitrate",
        &[0xFF, 0xFB, 0xF0, 0x00],
    ));
    add(vector_from_bytes(
        "chk-mp3-raw-bad-samplerate",
        &[0xFF, 0xFB, 0x0C, 0x00],
    ));
}

fn add_onnx_vectors(add: &mut impl FnMut(ExportedVector)) {
    let mut within = vec![0u8; 4096];
    within[0] = 0x08;
    within[1] = 0x09;
    within[4092..4096].copy_from_slice(b"onnx");
    add(vector_from_bytes(
        "chk-onnx-protobuf-boundary-4096",
        &within,
    ));

    let mut beyond = vec![0u8; 4120];
    beyond[0] = 0x08;
    beyond[1] = 0x09;
    beyond[4096..4103].copy_from_slice(b"pytorch");
    add(vector_from_bytes("chk-onnx-protobuf-beyond-4096", &beyond));

    let mut ir0 = vec![0u8; 16];
    ir0[0] = 0x08;
    ir0[1] = 0x00;
    ir0[2..6].copy_from_slice(b"onnx");
    add(vector_from_bytes("chk-onnx-protobuf-ir-0", &ir0));

    let mut ir21 = vec![0u8; 16];
    ir21[0] = 0x08;
    ir21[1] = 21;
    ir21[2..6].copy_from_slice(b"onnx");
    add(vector_from_bytes("chk-onnx-protobuf-ir-21", &ir21));

    let mut trunc = vec![0u8; 15];
    trunc[0] = 0x08;
    trunc[1] = 0x08;
    trunc[2..6].copy_from_slice(b"onnx");
    add(vector_from_bytes("chk-onnx-protobuf-trunc-15", &trunc));
}

fn add_pdf_vectors(add: &mut impl FnMut(ExportedVector)) {
    add(vector_from_bytes(
        "chk-pdf-header-scan-offset-0",
        b"%PDF-1.7\n",
    ));
    let mut b1024 = vec![0u8; 1024];
    b1024[1019..1024].copy_from_slice(b"%PDF-");
    add(vector_from_bytes("chk-pdf-header-scan-offset-1019", &b1024));

    let mut b1025 = vec![0u8; 1030];
    b1025[1020..1025].copy_from_slice(b"%PDF-");
    add(vector_from_bytes(
        "chk-pdf-header-scan-offset-1020-beyond",
        &b1025,
    ));

    add(vector_from_bytes(
        "chk-pdf-header-scan-trunc-nul",
        b"%PDF\x00",
    ));
    add(vector_from_bytes(
        "chk-pdf-header-scan-absent",
        b"\x00\x01\x02\x03\x04\x05",
    ));
}

fn add_pe_vectors(add: &mut impl FnMut(ExportedVector)) {
    add(vector_from_bytes(
        "chk-pe-overlay-none",
        &build_pe_bytes(0x80, 0xE0, &[(0x400, 0x400)], 0x800),
    ));

    let pe_end = DEFAULT_HEAD_BYTES + 4096;
    let total_gap = pe_end + 8192 + DEFAULT_TAIL_BYTES;
    let gap_sec = [(pe_end as u32 - 0x400, 0x400)];
    for (suffix, magic) in [
        ("7z", b"7z\xBC\xAF\x27\x1C\x00\x04".as_slice()),
        ("zip", b"PK\x03\x04\x14\x00\x00\x00".as_slice()),
        ("cab", b"MSCF\x00\x00\x00\x00\x2C\x00\x00\x00".as_slice()),
        ("pe-nonrec", b"MZ\x90\x00\x03\x00\x00\x00".as_slice()),
        ("unknown", b"\x99\x88\x77\x66unknown".as_slice()),
    ] {
        let mut pe = build_pe_bytes(0x80, 0xE0, &gap_sec, total_gap);
        pe[pe_end..pe_end + magic.len()].copy_from_slice(magic);
        add(vector_from_bytes(
            &format!("chk-pe-overlay-gap-{suffix}"),
            &pe,
        ));
    }

    // Extra missing in gap
    let mut pe_miss = build_pe_bytes(0x80, 0xE0, &gap_sec, total_gap);
    pe_miss[pe_end..pe_end + 6].copy_from_slice(b"7z\xBC\xAF\x27\x1C");
    add(vector_from_parts(
        "chk-pe-overlay-extra-missing",
        pe_miss[..DEFAULT_HEAD_BYTES].to_vec(),
        pe_miss[total_gap - DEFAULT_TAIL_BYTES..].to_vec(),
        total_gap as u64,
        Vec::new(),
    ));

    // Section table exceeds head
    let mut pe_sec_oob = vec![0u8; 512];
    pe_sec_oob[0..2].copy_from_slice(b"MZ");
    pe_sec_oob[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    pe_sec_oob[0x80..0x84].copy_from_slice(b"PE\0\0");
    pe_sec_oob[0x86..0x88].copy_from_slice(&2000u16.to_le_bytes());
    add(vector_from_bytes(
        "chk-pe-overlay-section-table-oob",
        &pe_sec_oob,
    ));

    // u32 section end overflow
    add(vector_from_bytes(
        "chk-pe-overlay-u32-overflow",
        &build_pe_bytes(0x80, 0xE0, &[(0x2000, 0xFFFF_F000)], 0x1000),
    ));

    // Truncated PE (size < max_section_end)
    add(vector_from_bytes(
        "chk-pe-overlay-truncated-section",
        &build_pe_bytes(0x80, 0xE0, &[(0x4000, 0x400)], 0x1000),
    ));

    // Zero sections + bss skipped
    add(vector_from_bytes(
        "chk-pe-overlay-zero-sections-none",
        &build_pe_bytes(0x80, 0xE0, &[], 0x80 + 24 + 0xE0),
    ));
}

fn add_pfx_vectors(add: &mut impl FnMut(ExportedVector)) {
    let mut valid_82 = vec![0u8; 32];
    valid_82[0..2].copy_from_slice(&[0x30, 0x82]);
    valid_82[4..7].copy_from_slice(b"\x02\x01\x03");
    valid_82[8..19].copy_from_slice(b"\x06\x09\x2A\x86\x48\x86\xF7\x0D\x01\x07\x01");
    add(vector_from_bytes("chk-pfx-asn1-3082-pos", &valid_82));

    let mut valid_80 = valid_82.clone();
    valid_80[1] = 0x80;
    add(vector_from_bytes("chk-pfx-asn1-3080-pos", &valid_80));

    let mut no_oid = vec![0u8; 32];
    no_oid[0..4].copy_from_slice(&[0x30, 0x82, 0x00, 0x20]);
    no_oid[4..7].copy_from_slice(b"\x02\x01\x03");
    add(vector_from_bytes("chk-pfx-asn1-missing-oid-der", &no_oid));

    let mut no_ver = vec![0u8; 32];
    no_ver[0..4].copy_from_slice(&[0x30, 0x82, 0x00, 0x20]);
    no_ver[8..19].copy_from_slice(b"\x06\x09\x2A\x86\x48\x86\xF7\x0D\x01\x07\x01");
    add(vector_from_bytes("chk-pfx-asn1-missing-ver-der", &no_ver));

    let mut beyond_64 = vec![0u8; 96];
    beyond_64[0..4].copy_from_slice(&[0x30, 0x82, 0x00, 0x50]);
    beyond_64[64..67].copy_from_slice(b"\x02\x01\x03");
    beyond_64[68..79].copy_from_slice(b"\x06\x09\x2A\x86\x48\x86\xF7\x0D\x01\x07\x01");
    add(vector_from_bytes("chk-pfx-asn1-beyond-64-der", &beyond_64));
}

fn add_safetensors_vectors(add: &mut impl FnMut(ExportedVector)) {
    let mut meta = vec![0u8; 32];
    meta[0..8].copy_from_slice(&20u64.to_le_bytes());
    meta[8..23].copy_from_slice(b"{\"__metadata__\"");
    add(vector_from_bytes(
        "chk-safetensors-header-metadata-pos",
        &meta,
    ));

    let mut len1 = vec![0u8; 24];
    len1[0..8].copy_from_slice(&1u64.to_le_bytes());
    len1[8..22].copy_from_slice(b"{\"dtype\":\"F32\"");
    add(vector_from_bytes(
        "chk-safetensors-header-meta-len-1",
        &len1,
    ));

    let mut huge = vec![0u8; 24];
    huge[0..8].copy_from_slice(&100_000_001u64.to_le_bytes());
    huge[8..22].copy_from_slice(b"{\"dtype\":\"F32\"");
    add(vector_from_bytes(
        "chk-safetensors-header-meta-len-too-large",
        &huge,
    ));

    let mut outside = vec![0u8; 32];
    outside[0..8].copy_from_slice(&4u64.to_le_bytes());
    outside[8..22].copy_from_slice(b"{}  \"shape\":[]");
    add(vector_from_bytes(
        "chk-safetensors-header-key-outside-meta-len",
        &outside,
    ));

    let mut trunc = vec![0u8; 19];
    trunc[0..8].copy_from_slice(&10u64.to_le_bytes());
    trunc[8..19].copy_from_slice(b"{\"dtype\":1}");
    add(vector_from_bytes("chk-safetensors-header-trunc-19", &trunc));
}

fn add_sfnt_vectors(add: &mut impl FnMut(ExportedVector)) {
    add(vector_from_bytes(
        "chk-sfnt-ttf-tables-1",
        &[0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0],
    ));
    add(vector_from_bytes(
        "chk-sfnt-ttf-tables-200",
        &[0, 1, 0, 0, 0, 200, 0, 0, 0, 0, 0, 0],
    ));
    add(vector_from_bytes(
        "chk-sfnt-ttf-short-8",
        &[0, 1, 0, 0, 0, 0, 0, 0],
    ));
    add(vector_from_bytes(
        "chk-sfnt-ttf-tables-0-fail",
        &[0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    ));
    add(vector_from_bytes(
        "chk-sfnt-ttf-tables-201-fail",
        &[0, 1, 0, 0, 0, 201, 0, 0, 0, 0, 0, 0],
    ));
    add(vector_from_bytes(
        "chk-sfnt-otf-tables-12",
        b"OTTO\x00\x0C\x00\x00\x00\x00\x00\x00",
    ));
}

fn add_tar_and_ova_vectors(add: &mut impl FnMut(ExportedVector)) {
    add(vector_from_bytes(
        "chk-tar-checksum-valid-ustar-nul",
        &build_tar_block(b"archive.bin", b"ustar\0", true),
    ));
    add(vector_from_bytes(
        "chk-tar-checksum-valid-ustar-space",
        &build_tar_block(b"archive.bin", b"ustar ", true),
    ));
    add(vector_from_bytes(
        "chk-tar-checksum-zeroed-ustar-space",
        &build_tar_block(b"archive.bin", b"ustar ", false),
    ));
    let trunc = build_tar_block(b"archive.bin", b"ustar\0", true)[..511].to_vec();
    add(vector_from_bytes("chk-tar-checksum-trunc-511", &trunc));
    add(vector_from_bytes(
        "chk-tar-checksum-bad-magic",
        &build_tar_block(b"archive.bin", b"ustarX", true),
    ));

    add(vector_from_bytes(
        "chk-tar-ova-ovf-nul-terminated",
        &build_tar_block(b"vm.ovf\0extra", b"ustar\0", true),
    ));
    add(vector_from_bytes(
        "chk-tar-ova-ovf-exact-100",
        &build_tar_block(
            &[vec![b'a'; 96], b".ovf".to_vec()].concat(),
            b"ustar\0",
            true,
        ),
    ));
    add(vector_from_bytes(
        "chk-tar-ova-ovf-uppercase-tar",
        &build_tar_block(b"vm.OVF", b"ustar\0", true),
    ));
    add(vector_from_bytes(
        "chk-tar-ova-ovf-no-dot-tar",
        &build_tar_block(b"myovf", b"ustar\0", true),
    ));
    add(vector_from_bytes(
        "chk-tar-ova-ovf-trunc-261",
        &build_tar_block(b"vm.ovf", b"ustar\0", true)[..261],
    ));
}

fn add_text_vectors(add: &mut impl FnMut(ExportedVector)) {
    add(vector_from_bytes("chk-text-utf8-ascii-2b", b"hi"));
    add(vector_from_bytes(
        "chk-text-utf8-bom-truncated-multibyte",
        b"\xEF\xBB\xBFhello \xE4\xB8",
    ));
    add(vector_from_bytes(
        "chk-text-utf8-utf16le-bom",
        b"\xFF\xFEh\x00i\x00",
    ));
    add(vector_from_bytes(
        "chk-text-utf8-utf16be-bom",
        b"\xFE\xFF\x00h\x00i",
    ));
    add(vector_from_bytes(
        "chk-text-utf8-utf32le-bom-reject",
        b"\xFF\xFE\x00\x00h\x00\x00\x00",
    ));
    add(vector_from_bytes(
        "chk-text-utf8-high-control-ratio-reject",
        b"ab\x01\x02\x03",
    ));
    add(vector_from_bytes(
        "chk-text-utf8-unpaired-utf16-surrogate-reject",
        b"\xFE\xFF\xD8\x00",
    ));
    let mut utf16_split_4098 = Vec::with_capacity(4100);
    utf16_split_4098.extend_from_slice(b"\xFF\xFE");
    for _ in 0..2047 {
        utf16_split_4098.extend_from_slice(&b"a\x00"[..]);
    }
    // Place U+1F600 (D83D DE00) across bytes 4096..4100 so high surrogate sits at 4096..4098
    utf16_split_4098.extend_from_slice(&0xD83Du16.to_le_bytes());
    utf16_split_4098.extend_from_slice(&0xDE00u16.to_le_bytes());
    add(vector_from_bytes(
        "chk-text-utf8-utf16le-surrogate-split-4098",
        &utf16_split_4098,
    ));
}

fn add_tiff_vectors(add: &mut impl FnMut(ExportedVector)) {
    add(vector_from_bytes(
        "chk-tiff-ifd-le-8",
        &[b'I', b'I', 0x2A, 0x00, 8, 0, 0, 0],
    ));
    add(vector_from_bytes(
        "chk-tiff-ifd-le-max",
        &[b'I', b'I', 0x2A, 0x00, 0xFF, 0xFF, 0xFF, 0x7F],
    ));
    add(vector_from_bytes(
        "chk-tiff-ifd-be-8",
        &[b'M', b'M', 0x00, 0x2A, 0, 0, 0, 8],
    ));
    add(vector_from_bytes(
        "chk-tiff-ifd-le-7-fail",
        &[b'I', b'I', 0x2A, 0x00, 7, 0, 0, 0],
    ));
    add(vector_from_bytes(
        "chk-tiff-ifd-le-overflow-fail",
        &[b'I', b'I', 0x2A, 0x00, 0x00, 0x00, 0x00, 0x80],
    ));

    let mut nef = vec![0u8; 40];
    nef[0..8].copy_from_slice(&[b'I', b'I', 0x2A, 0x00, 8, 0, 0, 0]);
    nef[16..33].copy_from_slice(b"NIKON CORPORATION");
    add(vector_from_bytes("chk-tiff-raw-nef", &nef));

    let mut arw_missing_model = vec![0u8; 32];
    arw_missing_model[0..8].copy_from_slice(&[b'I', b'I', 0x2A, 0x00, 8, 0, 0, 0]);
    arw_missing_model[16..20].copy_from_slice(b"SONY");
    add(vector_from_bytes(
        "chk-tiff-raw-arw-missing-model-tiff",
        &arw_missing_model,
    ));

    let mut dng_beyond = vec![0u8; 4120];
    dng_beyond[0..8].copy_from_slice(&[b'I', b'I', 0x2A, 0x00, 8, 0, 0, 0]);
    dng_beyond[4096..4105].copy_from_slice(b"Adobe DNG");
    add(vector_from_bytes(
        "chk-tiff-raw-dng-beyond-4096-tiff",
        &dng_beyond,
    ));

    let mut cr2_before_nef = vec![0u8; 40];
    cr2_before_nef[0..12].copy_from_slice(b"II*\x00\x08\x00\x00\x00CR\x02\x00");
    cr2_before_nef[16..33].copy_from_slice(b"NIKON CORPORATION");
    add(vector_from_bytes(
        "chk-tiff-raw-cr2-before-nef",
        &cr2_before_nef,
    ));

    let mut arw = vec![0u8; 40];
    arw[0..8].copy_from_slice(&[b'I', b'I', 0x2A, 0x00, 8, 0, 0, 0]);
    arw[16..20].copy_from_slice(b"SONY");
    arw[22..30].copy_from_slice(b"ILCE-7M4");
    add(vector_from_bytes("chk-tiff-raw-arw", &arw));

    let mut dng = vec![0u8; 40];
    dng[0..8].copy_from_slice(&[b'M', b'M', 0x00, 0x2A, 0, 0, 0, 8]);
    dng[16..25].copy_from_slice(b"Adobe DNG");
    add(vector_from_bytes("chk-tiff-raw-dng", &dng));
}

fn add_zip_vectors(add: &mut impl FnMut(ExportedVector)) {
    // 1. Empty ZIP (0 entries) -> payload=none
    add(vector_from_bytes(
        "chk-zip-cd-empty-none",
        &build_zip_bytes(0, &[], 0),
    ));

    // 2. Stored only -> payload=none
    let mut cd_stored = Vec::new();
    push_cd_entry(&mut cd_stored, b"store.bin", 0, 200, 200, 0, &[]);
    add(vector_from_bytes(
        "chk-zip-cd-stored-none",
        &build_zip_bytes(32, &cd_stored, 1),
    ));

    // 3. Mixed stored + compressed -> payload=mixed
    let mut cd_mixed = Vec::new();
    push_cd_entry(&mut cd_mixed, b"raw.bin", 0, 200, 200, 0, &[]);
    push_cd_entry(&mut cd_mixed, b"comp.bin", 8, 90, 500, 240, &[]);
    add(vector_from_bytes(
        "chk-zip-cd-mixed",
        &build_zip_bytes(64, &cd_mixed, 2),
    ));

    // 4. CD between 64 KiB and 1 MiB (requires dedicated read_zip_directory in extra)
    let mut cd_mid = Vec::new();
    for i in 0..1_500u32 {
        let name = format!("f{i:04}.dat");
        push_cd_entry(&mut cd_mid, name.as_bytes(), 8, 120, 500, i * 160, &[]);
    }
    assert!(cd_mid.len() > DEFAULT_TAIL_BYTES && cd_mid.len() <= DEFAULT_ZIP_DIRECTORY_BYTES);
    add(vector_from_bytes(
        "chk-zip-cd-64k-to-1m-extra",
        &build_zip_bytes(80_000, &cd_mid, 1_500),
    ));

    // 5. CD > 1 MiB -> limited=true, payload=unknown, 5 null facts (synthetic parts, no 1 MiB hex bloat)
    let cd_over_1m_size = (DEFAULT_ZIP_DIRECTORY_BYTES + 256) as u64;
    let cd_over_off = 64u64;
    let eocd_over = build_eocd(4_097, cd_over_1m_size as u32, cd_over_off as u32, &[]);
    let total_over = cd_over_off + cd_over_1m_size + eocd_over.len() as u64;
    let mut head_over = vec![0u8; DEFAULT_HEAD_BYTES];
    head_over[0..4].copy_from_slice(b"PK\x03\x04");
    let mut tail_over = vec![0u8; DEFAULT_TAIL_BYTES];
    let eocd_start_in_tail = DEFAULT_TAIL_BYTES - eocd_over.len();
    tail_over[eocd_start_in_tail..].copy_from_slice(&eocd_over);
    add(vector_from_parts(
        "chk-zip-cd-over-1mib-limited",
        head_over,
        tail_over,
        total_over,
        Vec::new(),
    ));

    // 6. ZIP64 EOCD + 0x0001 extra field
    let mut z64_extra = Vec::new();
    z64_extra.extend_from_slice(&0x0001u16.to_le_bytes());
    z64_extra.extend_from_slice(&16u16.to_le_bytes());
    z64_extra.extend_from_slice(&5_000_000_000u64.to_le_bytes()); // uncomp
    z64_extra.extend_from_slice(&1_234_567_890u64.to_le_bytes()); // comp
    let mut cd_z64 = Vec::new();
    push_cd_entry(
        &mut cd_z64,
        b"big.bin",
        8,
        u32::MAX,
        u32::MAX,
        0,
        &z64_extra,
    );
    let cd_z64_off = 64u64;
    let z64_eocd_off = cd_z64_off + cd_z64.len() as u64;
    let mut z64_rec = Vec::new();
    z64_rec.extend_from_slice(b"PK\x06\x06");
    z64_rec.extend_from_slice(&44u64.to_le_bytes());
    z64_rec.extend_from_slice(&45u16.to_le_bytes());
    z64_rec.extend_from_slice(&45u16.to_le_bytes());
    z64_rec.extend_from_slice(&0u32.to_le_bytes());
    z64_rec.extend_from_slice(&0u32.to_le_bytes());
    z64_rec.extend_from_slice(&1u64.to_le_bytes());
    z64_rec.extend_from_slice(&1u64.to_le_bytes());
    z64_rec.extend_from_slice(&(cd_z64.len() as u64).to_le_bytes());
    z64_rec.extend_from_slice(&cd_z64_off.to_le_bytes());

    let mut z64_loc = Vec::new();
    z64_loc.extend_from_slice(b"PK\x06\x07");
    z64_loc.extend_from_slice(&0u32.to_le_bytes());
    z64_loc.extend_from_slice(&z64_eocd_off.to_le_bytes());
    z64_loc.extend_from_slice(&1u32.to_le_bytes());

    let eocd_z64 = build_eocd(u16::MAX, u32::MAX, u32::MAX, &[]);
    let mut zip64_bytes = vec![0u8; cd_z64_off as usize];
    zip64_bytes[0..4].copy_from_slice(b"PK\x03\x04");
    zip64_bytes.extend_from_slice(&cd_z64);
    zip64_bytes.extend_from_slice(&z64_rec);
    zip64_bytes.extend_from_slice(&z64_loc);
    zip64_bytes.extend_from_slice(&eocd_z64);
    add(vector_from_bytes("chk-zip-cd-zip64-eocd", &zip64_bytes));

    // 7. max_entries exceeded (10,001 declared in EOCD) -> limited=true
    let eocd_10001 = build_eocd(10_001, 0, 64, &[]);
    let mut zip_10001 = vec![0u8; 64];
    zip_10001[0..4].copy_from_slice(b"PK\x03\x04");
    zip_10001.extend_from_slice(&eocd_10001);
    add(vector_from_bytes(
        "chk-zip-cd-max-entries-exceeded",
        &zip_10001,
    ));

    // 8. Entry count mismatch -> limited=true
    add(vector_from_bytes(
        "chk-zip-cd-entry-count-mismatch",
        &build_zip_bytes(32, &cd_stored, 2),
    ));

    // 9. EOCD comment > 65514 pushes EOCD out of 64 KiB tail -> limited=true
    let comment_big = vec![b'C'; 65_515];
    let mut zip_comment = vec![0u8; 64];
    zip_comment[0..4].copy_from_slice(b"PK\x03\x04");
    zip_comment.extend_from_slice(&cd_stored);
    zip_comment.extend_from_slice(&build_eocd(1, cd_stored.len() as u32, 64, &comment_big));
    add(vector_from_bytes(
        "chk-zip-cd-eocd-outside-tail",
        &zip_comment,
    ));
}

/// Serializes `vectors.jsonl` as `\n`-delimited RFC 8785 JCS lines sorted by `name`.
pub fn export_vectors_jsonl_bytes(ruleset: &ExportedRuleset) -> Result<Vec<u8>, JcsError> {
    let vectors = build_all_vectors(ruleset);
    let mut out = String::new();
    for (idx, vec) in vectors.iter().enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        let line = to_jcs_string(&vec.to_jcs_value())?;
        out.push_str(&line);
    }
    out.push('\n');
    Ok(out.into_bytes())
}
