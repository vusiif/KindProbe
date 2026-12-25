//! Deterministic `seedarc/class-vectors.jsonl` generator covering name-only appendix entries,
//! file-name edge cases, content/name mismatches, XML/JSON prefix state machine boundaries,
//! `packed_bytes` (all cases including limited and inconsistent), and size/head boundaries.

use std::collections::BTreeMap;
use std::io::Cursor;

use crate::classify::{
    compound_suffixes, exact_source_text_names, extension_classes, FileClass, JSON_MAX_DEPTH,
};
use crate::seedarc::input::{
    ExtraReadError, ExtraSource, InputWindow, SeedArcBudget, SeekableSource, VectorSource,
    DEFAULT_HEAD_BYTES,
};
use crate::seedarc::model::{detect_seedarc_source, PayloadState, SeedArcResult};
use crate::seedarc::packed::{evaluate_class_and_packed, SeedArcClassResult};
use crate::seedarc::pe_cfb_facts::CFB_MAGIC;

use super::jcs::{to_jcs_string, JcsError, JcsValue};
use super::rules::encode_bytes_hex;

/// Single test vector record matching `seedarc/class-vectors.jsonl`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportedClassVector {
    pub name: String,
    pub file_name: String,
    pub size: u64,
    pub head_hex: String,
    pub tail_hex: String,
    pub extra: Vec<(u64, String)>,
    pub expect: SeedArcResult,
    pub expect_class: SeedArcClassResult,
}

impl ExportedClassVector {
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

        let JcsValue::Object(mut expect_entries) = self.expect.to_jcs_value() else {
            unreachable!("SeedArcResult::to_jcs_value always yields Object");
        };
        expect_entries.push((
            "class".to_string(),
            JcsValue::String(self.expect_class.class.as_str().to_string()),
        ));
        expect_entries.push((
            "class_by_name".to_string(),
            JcsValue::String(self.expect_class.class_by_name.as_str().to_string()),
        ));
        expect_entries.push((
            "packed_bytes".to_string(),
            match self.expect_class.packed_bytes {
                Some(n) => JcsValue::UInt(n),
                None => JcsValue::Null,
            },
        ));

        JcsValue::Object(vec![
            ("name".to_string(), JcsValue::String(self.name.clone())),
            (
                "file_name".to_string(),
                JcsValue::String(self.file_name.clone()),
            ),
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
            ("expect".to_string(), JcsValue::Object(expect_entries)),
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

fn vector_from_bytes(name: &str, file_name: &str, data: &[u8]) -> ExportedClassVector {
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
        "SeekableSource vs VectorSource mismatch on class vector {name}"
    );

    let expect_class = evaluate_class_and_packed(&expect, &head, size, Some(file_name));

    let extra = extra_raw
        .into_iter()
        .map(|(off, bytes)| (off, encode_bytes_hex(&bytes)))
        .collect();

    ExportedClassVector {
        name: name.to_string(),
        file_name: file_name.to_string(),
        size,
        head_hex: encode_bytes_hex(&head),
        tail_hex: encode_bytes_hex(&tail),
        extra,
        expect,
        expect_class,
    }
}

fn vector_from_window(
    name: &str,
    file_name: &str,
    size: u64,
    head: Vec<u8>,
    tail: Vec<u8>,
    extra_raw: Vec<(u64, Vec<u8>)>,
) -> ExportedClassVector {
    let mut src = VectorSource::new(head.clone(), tail.clone(), size, extra_raw.clone())
        .expect("valid VectorSource");
    let expect = detect_seedarc_source(&mut src).expect("detect_seedarc_source on VectorSource");
    let expect_class = evaluate_class_and_packed(&expect, &head, size, Some(file_name));
    let extra = extra_raw
        .into_iter()
        .map(|(off, bytes)| (off, encode_bytes_hex(&bytes)))
        .collect();

    ExportedClassVector {
        name: name.to_string(),
        file_name: file_name.to_string(),
        size,
        head_hex: encode_bytes_hex(&head),
        tail_hex: encode_bytes_hex(&tail),
        extra,
        expect,
        expect_class,
    }
}

fn build_pe_bytes(
    e_lfanew: u32,
    size_of_opt: u16,
    sections: &[(u32, u32)],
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
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(&local_header_offset.to_le_bytes());
    buf.extend_from_slice(name);
}

fn build_zip_bytes(prefix_len: usize, cd: &[u8], entries: u16) -> Vec<u8> {
    let mut out = vec![0u8; prefix_len];
    if prefix_len >= 4 {
        out[0..4].copy_from_slice(b"PK\x03\x04");
    }
    let cd_offset = out.len() as u32;
    out.extend_from_slice(cd);
    out.extend_from_slice(b"PK\x05\x06");
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&entries.to_le_bytes());
    out.extend_from_slice(&entries.to_le_bytes());
    out.extend_from_slice(&(cd.len() as u32).to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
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

fn build_cfb_image(dir_entries: &[CfbEntrySpec], total_size: usize) -> Vec<u8> {
    let sector_size = 512usize;
    let mut buf = vec![0u8; total_size];
    buf[0..8].copy_from_slice(&CFB_MAGIC);
    buf[24..26].copy_from_slice(&0x003Eu16.to_le_bytes());
    buf[26..28].copy_from_slice(&3u16.to_le_bytes());
    buf[28..30].copy_from_slice(&0xFFFEu16.to_le_bytes());
    buf[30..32].copy_from_slice(&9u16.to_le_bytes());
    buf[32..34].copy_from_slice(&6u16.to_le_bytes());
    buf[44..48].copy_from_slice(&1u32.to_le_bytes());
    buf[48..52].copy_from_slice(&1u32.to_le_bytes());
    buf[56..60].copy_from_slice(&4096u32.to_le_bytes());
    buf[60..64].copy_from_slice(&CFB_ENDOFCHAIN.to_le_bytes());
    buf[68..72].copy_from_slice(&CFB_ENDOFCHAIN.to_le_bytes());

    for slot in 0..109 {
        let val = if slot == 0 { 0u32 } else { CFB_NOSTREAM };
        let off = 76 + slot * 4;
        buf[off..off + 4].copy_from_slice(&val.to_le_bytes());
    }

    // FAT sector 0 at offset 512
    for i in 0..(sector_size / 4) {
        let off = sector_size + i * 4;
        buf[off..off + 4].copy_from_slice(&CFB_NOSTREAM.to_le_bytes());
    }
    buf[sector_size..sector_size + 4].copy_from_slice(&CFB_FATSECT.to_le_bytes());
    buf[sector_size + 4..sector_size + 8].copy_from_slice(&CFB_ENDOFCHAIN.to_le_bytes());

    // Directory sector 1 at offset 1024
    for (idx, spec) in dir_entries.iter().enumerate() {
        let off = 2 * sector_size + idx * 128;
        buf[off + 66] = spec.obj_type;
        buf[off + 68..off + 72].copy_from_slice(&spec.left_sid.to_le_bytes());
        buf[off + 72..off + 76].copy_from_slice(&spec.right_sid.to_le_bytes());
        buf[off + 76..off + 80].copy_from_slice(&spec.child_sid.to_le_bytes());
        buf[off + 116..off + 120].copy_from_slice(&spec.start_sector.to_le_bytes());
        buf[off + 120..off + 124].copy_from_slice(&(spec.stream_size as u32).to_le_bytes());
    }

    buf
}

fn sanitize_name_token(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect()
}

/// Builds the complete sorted list of `seedarc/class-vectors.jsonl` records.
pub fn build_class_vectors() -> Vec<ExportedClassVector> {
    let mut map: BTreeMap<String, ExportedClassVector> = BTreeMap::new();
    let mut insert = |v: ExportedClassVector| {
        let prev = map.insert(v.name.clone(), v);
        assert!(prev.is_none(), "duplicate class vector name");
    };

    // -------------------------------------------------------------------------
    // 1. Every frozen appendix entry (name-only on empty 0-byte payload)
    // -------------------------------------------------------------------------
    for &suf in compound_suffixes() {
        let name = format!("appendix-suffix-{}", sanitize_name_token(&suf[1..]));
        let file_name = format!("archive{suf}");
        let v = vector_from_bytes(&name, &file_name, b"");
        assert_eq!(v.expect_class.class_by_name, FileClass::Compressed);
        assert_eq!(v.expect_class.class, FileClass::Compressed);
        assert_eq!(v.expect_class.packed_bytes, None);
        insert(v);
    }

    for &(ext, expected) in extension_classes() {
        let name = format!("appendix-ext-{}", sanitize_name_token(&ext[1..]));
        let file_name = format!("sample{ext}");
        let v = vector_from_bytes(&name, &file_name, b"");
        assert_eq!(v.expect_class.class_by_name, expected);
        assert_eq!(v.expect_class.class, expected);
        assert_eq!(v.expect_class.packed_bytes, None);
        insert(v);
    }

    for &exact in exact_source_text_names() {
        let name = format!("appendix-exact-{}", sanitize_name_token(exact));
        let v = vector_from_bytes(&name, exact, b"");
        assert_eq!(v.expect_class.class_by_name, FileClass::SourceText);
        assert_eq!(v.expect_class.class, FileClass::SourceText);
        assert_eq!(v.expect_class.packed_bytes, None);
        insert(v);
    }

    // -------------------------------------------------------------------------
    // 2. File-name edge cases
    // -------------------------------------------------------------------------
    let name_edges: &[(&str, &str, FileClass)] = &[
        (
            "name-case-upper-ext",
            "DIR/SUB/MAIN.RS",
            FileClass::SourceText,
        ),
        (
            "name-case-upper-compound",
            "BACKUP.TAR.GZ",
            FileClass::Compressed,
        ),
        (
            "name-case-upper-exact",
            "project/MAKEFILE",
            FileClass::SourceText,
        ),
        (
            "name-case-upper-leading-dot",
            ".GITIGNORE",
            FileClass::SourceText,
        ),
        (
            "name-no-ext-unknown",
            "random_binary_blob",
            FileClass::OtherCompressible,
        ),
        (
            "name-no-ext-gitignore",
            "gitignore",
            FileClass::OtherCompressible,
        ),
        (
            "name-leading-dot-only-source",
            ".gitignore",
            FileClass::SourceText,
        ),
        ("name-leading-dot-rs", ".rs", FileClass::SourceText),
        (
            "name-leading-dot-zip-not-matched",
            ".zip",
            FileClass::OtherCompressible,
        ),
        (
            "name-leading-dot-json-not-matched",
            ".json",
            FileClass::OtherCompressible,
        ),
        (
            "name-leading-dot-exe-not-matched",
            ".exe",
            FileClass::OtherCompressible,
        ),
        (
            "name-multi-dot-json",
            "app.config.prod.json",
            FileClass::Structured,
        ),
        (
            "name-multi-dot-tar-gz-txt",
            "archive.tar.gz.txt",
            FileClass::SourceText,
        ),
        (
            "name-multi-dot-txt-tar-zst",
            "notes.txt.tar.zst",
            FileClass::Compressed,
        ),
        (
            "name-chinese-docx",
            "文档/季度报告.docx",
            FileClass::Compressed,
        ),
        (
            "name-chinese-json-upper",
            "配置\\参数.JSON",
            FileClass::Structured,
        ),
        (
            "name-chinese-no-ext",
            "无扩展名文件",
            FileClass::OtherCompressible,
        ),
        ("name-empty", "", FileClass::OtherCompressible),
        (
            "name-trailing-slash",
            "dir/subdir/",
            FileClass::OtherCompressible,
        ),
        ("name-trailing-dot", "file.", FileClass::OtherCompressible),
        (
            "name-trailing-dot-after-ext",
            "main.rs.",
            FileClass::OtherCompressible,
        ),
        ("name-single-dot", ".", FileClass::OtherCompressible),
        (
            "name-win-path-sep",
            "C:\\Windows\\System32\\kernel32.dll",
            FileClass::ExecutableLib,
        ),
    ];
    for &(vname, fname, expected) in name_edges {
        let v = vector_from_bytes(vname, fname, b"");
        assert_eq!(v.expect_class.class_by_name, expected, "vector {vname}");
        assert_eq!(v.expect_class.class, expected, "vector {vname}");
        insert(v);
    }

    // -------------------------------------------------------------------------
    // 3. Name vs content mismatches, collisions (.ts/.dts/.vhd), and XAR/JMOD/CH8/CDX
    // -------------------------------------------------------------------------
    // Text disguised as .jpg -> source_text, packed_bytes = 0
    let v = vector_from_bytes(
        "mismatch-text-named-jpg",
        "photo.jpg",
        b"just plain text disguised as jpeg\n",
    );
    assert_eq!(v.expect_class.class_by_name, FileClass::Compressed);
    assert_eq!(v.expect_class.class, FileClass::SourceText);
    assert_eq!(v.expect_class.packed_bytes, Some(0));
    insert(v);

    // JSON disguised as .jpg -> structured, packed_bytes = 0
    let v = vector_from_bytes(
        "mismatch-json-named-jpg",
        "data.jpg",
        b"{\"id\": 42, \"ok\": true}\n",
    );
    assert_eq!(v.expect_class.class_by_name, FileClass::Compressed);
    assert_eq!(v.expect_class.class, FileClass::Structured);
    assert_eq!(v.expect_class.packed_bytes, Some(0));
    insert(v);

    // JSON named .rs -> source_text (text step 2 trusts source_text extension)
    let v = vector_from_bytes(
        "mismatch-json-named-rs",
        "macro_input.rs",
        b"{\"id\": 42}\n",
    );
    assert_eq!(v.expect_class.class_by_name, FileClass::SourceText);
    assert_eq!(v.expect_class.class, FileClass::SourceText);
    assert_eq!(v.expect_class.packed_bytes, Some(0));
    insert(v);

    // Plain text named .yaml -> structured (text step 2 trusts structured extension)
    let v = vector_from_bytes(
        "text-plain-named-yaml",
        "settings.yaml",
        b"key: value\nlist:\n  - one\n",
    );
    assert_eq!(v.expect_class.class_by_name, FileClass::Structured);
    assert_eq!(v.expect_class.class, FileClass::Structured);
    assert_eq!(v.expect_class.packed_bytes, Some(0));
    insert(v);

    // YAML / TOML / CSV without extension -> source_text (never guessed from content)
    let v = vector_from_bytes(
        "text-yaml-no-ext",
        "config",
        b"---\nname: seedarc\nlevel: 3\n",
    );
    assert_eq!(v.expect_class.class, FileClass::SourceText);
    insert(v);

    let v = vector_from_bytes("text-csv-no-ext", "table", b"a,b,c\n1,2,3\n4,5,6\n");
    assert_eq!(v.expect_class.class, FileClass::SourceText);
    insert(v);

    // PE disguised as .txt -> executable_lib, packed_bytes = 0 (no overlay)
    let pe_clean = build_pe_bytes(0x80, 0xE0, &[(0x200, 0x200)], 0x400);
    let v = vector_from_bytes("mismatch-pe-named-txt", "notes.txt", &pe_clean);
    assert_eq!(v.expect.format.as_deref(), Some("pe"));
    assert_eq!(v.expect_class.class_by_name, FileClass::SourceText);
    assert_eq!(v.expect_class.class, FileClass::ExecutableLib);
    assert_eq!(v.expect_class.packed_bytes, Some(0));
    insert(v);

    // JPEG without extension -> compressed, packed_bytes = size
    let jpeg = b"\xFF\xD8\xFF\xE0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00\xFF\xD9";
    let v = vector_from_bytes("mismatch-jpeg-no-ext", "image_no_ext", jpeg);
    assert_eq!(v.expect.format.as_deref(), Some("jpeg"));
    assert_eq!(v.expect_class.class_by_name, FileClass::OtherCompressible);
    assert_eq!(v.expect_class.class, FileClass::Compressed);
    assert_eq!(v.expect_class.packed_bytes, Some(jpeg.len() as u64));
    insert(v);

    // Collision .ts: MPEG-TS video stream vs TypeScript source
    let mut mpeg_ts = vec![0u8; 188 * 4];
    mpeg_ts[0] = 0x47;
    mpeg_ts[1] = 0x40;
    mpeg_ts[188] = 0x47;
    mpeg_ts[376] = 0x47;
    mpeg_ts[564] = 0x47;
    let v = vector_from_bytes("collision-ts-mpeg-stream", "stream.ts", &mpeg_ts);
    assert_eq!(v.expect.format.as_deref(), Some("ts"));
    assert_eq!(v.expect_class.class_by_name, FileClass::SourceText);
    assert_eq!(v.expect_class.class, FileClass::Compressed);
    assert_eq!(v.expect_class.packed_bytes, Some(mpeg_ts.len() as u64));
    insert(v);

    let v = vector_from_bytes(
        "collision-ts-typescript-source",
        "index.ts",
        b"export function add(a: number, b: number): number { return a + b; }\n",
    );
    assert_eq!(v.expect.format.as_deref(), Some("text"));
    assert_eq!(v.expect_class.class_by_name, FileClass::SourceText);
    assert_eq!(v.expect_class.class, FileClass::SourceText);
    assert_eq!(v.expect_class.packed_bytes, Some(0));
    insert(v);

    // Collision .dts: DTS compressed audio vs DeviceTree source
    let dts_audio = b"\x7F\xFE\x80\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00";
    let v = vector_from_bytes("collision-dts-audio", "track.dts", dts_audio);
    assert_eq!(v.expect.format.as_deref(), Some("dts"));
    assert_eq!(v.expect_class.class_by_name, FileClass::SourceText);
    assert_eq!(v.expect_class.class, FileClass::Compressed);
    assert_eq!(v.expect_class.packed_bytes, Some(dts_audio.len() as u64));
    insert(v);

    let v = vector_from_bytes(
        "collision-dts-devicetree-source",
        "board.dts",
        b"/dts-v1/;\n/ {\n    model = \"demo\";\n};\n",
    );
    assert_eq!(v.expect.format.as_deref(), Some("text"));
    assert_eq!(v.expect_class.class_by_name, FileClass::SourceText);
    assert_eq!(v.expect_class.class, FileClass::SourceText);
    assert_eq!(v.expect_class.packed_bytes, Some(0));
    insert(v);

    // XAR (macOS .pkg) -> compressed, payload = unknown -> packed_bytes = null
    let xar_hdr = b"xar!\x00\x1C\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00";
    let v = vector_from_bytes("format-xar-macos-pkg", "installer.pkg", xar_hdr);
    assert_eq!(v.expect.format.as_deref(), Some("xar"));
    assert_eq!(v.expect_class.class_by_name, FileClass::Compressed);
    assert_eq!(v.expect_class.class, FileClass::Compressed);
    assert_eq!(v.expect_class.packed_bytes, None);
    insert(v);

    let v = vector_from_bytes("format-xar-no-ext", "archive_xar", xar_hdr);
    assert_eq!(v.expect.format.as_deref(), Some("xar"));
    assert_eq!(v.expect_class.class_by_name, FileClass::OtherCompressible);
    assert_eq!(v.expect_class.class, FileClass::Compressed);
    assert_eq!(v.expect_class.packed_bytes, None);
    insert(v);

    // JMOD -> compressed, CH8 -> other_compressible, CDX -> other_compressible
    let v = vector_from_bytes(
        "format-jmod-compressed",
        "java.base.jmod",
        b"JM\x01\x00PK\x03\x04\x14\x00\x00\x00",
    );
    assert_eq!(v.expect.format.as_deref(), Some("jmod"));
    assert_eq!(v.expect_class.class, FileClass::Compressed);
    insert(v);

    let v = vector_from_bytes(
        "format-ch8-other-compressible",
        "rom.ch8",
        b"\x12\x00\x00\x00\x00\x00\x00\x00",
    );
    assert_eq!(v.expect.format.as_deref(), Some("ch8"));
    assert_eq!(v.expect_class.class, FileClass::OtherCompressible);
    insert(v);

    let v = vector_from_bytes(
        "format-cdx-chemdraw-collision",
        "molecule.cdx",
        b"VjCD0100\x04\x03\x02\x01\x00\x00\x00\x00",
    );
    assert_eq!(v.expect.format.as_deref(), Some("cdx"));
    assert_eq!(v.expect_class.class_by_name, FileClass::Structured);
    assert_eq!(v.expect_class.class, FileClass::OtherCompressible);
    insert(v);

    // -------------------------------------------------------------------------
    // 4. JSON & XML head sniffer vectors
    // -------------------------------------------------------------------------
    let sniff_cases: &[(&str, &[u8], FileClass)] = &[
        (
            "sniff-xml-basic",
            b"<?xml version=\"1.0\"?><a/>",
            FileClass::Structured,
        ),
        (
            "sniff-xml-bom-ws",
            b"\xEF\xBB\xBF  \r\n\t<?xml version=\"1.0\"?>",
            FileClass::Structured,
        ),
        (
            "sniff-xml-no-decl",
            b"<root><item>1</item></root>",
            FileClass::SourceText,
        ),
        (
            "sniff-json-object",
            b"{\"a\": 1, \"b\": \"hi\"}",
            FileClass::Structured,
        ),
        ("sniff-json-array", b"[1, 2, 3]", FileClass::Structured),
        (
            "sniff-json-bom-ws",
            b"\xEF\xBB\xBF\n\t {\"k\": -0.5e+2, \"ok\": true}",
            FileClass::Structured,
        ),
        (
            "sniff-json-truncated-string",
            b"{\"key\": \"unterminated value at head boundary",
            FileClass::Structured,
        ),
        (
            "sniff-json-truncated-after-colon",
            b"{\"key\":",
            FileClass::Structured,
        ),
        (
            "sniff-json-truncated-number",
            b"[1, 234.5e+",
            FileClass::Structured,
        ),
        (
            "sniff-json-truncated-literal",
            b"{\"ok\": tru",
            FileClass::Structured,
        ),
        ("sniff-json-empty-object", b"{}", FileClass::SourceText),
        ("sniff-json-empty-array", b"[]", FileClass::SourceText),
        (
            "sniff-json-single-string-with-sep",
            b"[\"a:b,c\"]",
            FileClass::SourceText,
        ),
        (
            "sniff-toml-package-header",
            b"[package]\nname = \"kindprobe\"\n",
            FileClass::SourceText,
        ),
        (
            "sniff-json-trailing-comma",
            b"[1, 2,]",
            FileClass::SourceText,
        ),
        (
            "sniff-json-leading-zero",
            b"{\"a\": 01}",
            FileClass::SourceText,
        ),
        (
            "sniff-json-bad-escape",
            b"{\"a\": \"\\x\"}",
            FileClass::SourceText,
        ),
        (
            "sniff-json-trailing-garbage",
            b"{\"a\": 1} extra",
            FileClass::SourceText,
        ),
    ];
    for &(vname, data, expected) in sniff_cases {
        let v = vector_from_bytes(vname, "noext", data);
        assert_eq!(v.expect.format.as_deref(), Some("text"), "vector {vname}");
        assert_eq!(v.expect_class.class, expected, "vector {vname}");
        insert(v);
    }

    // Depth 64 (valid) vs Depth 65 (exceeds max depth 64 -> source_text)
    let mut depth_64 = vec![b'['; JSON_MAX_DEPTH];
    depth_64.extend_from_slice(b"1,2");
    depth_64.extend(std::iter::repeat_n(b']', JSON_MAX_DEPTH));
    let v = vector_from_bytes("sniff-json-depth-64-ok", "noext", &depth_64);
    assert_eq!(v.expect_class.class, FileClass::Structured);
    insert(v);

    let mut depth_65 = vec![b'['; JSON_MAX_DEPTH + 1];
    depth_65.extend_from_slice(b"1,2");
    depth_65.extend(std::iter::repeat_n(b']', JSON_MAX_DEPTH + 1));
    let v = vector_from_bytes("sniff-json-depth-65-reject", "noext", &depth_65);
    assert_eq!(v.expect_class.class, FileClass::SourceText);
    insert(v);

    // -------------------------------------------------------------------------
    // 5. B (`packed_bytes`): every row of the table + limited + inconsistent
    // -------------------------------------------------------------------------
    // Row 1: limited == true -> null (truncated ZIP with no EOCD)
    let v = vector_from_bytes(
        "packed-limited-truncated-zip",
        "broken.zip",
        b"PK\x03\x04\x14\x00",
    );
    assert!(v.expect.limited);
    assert_eq!(v.expect_class.class, FileClass::Compressed);
    assert_eq!(v.expect_class.packed_bytes, None);
    insert(v);

    // Row 2: payload == compressed -> size (PNG & all-compressed ZIP)
    let png =
        b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x02\x00\x00\x00";
    let v = vector_from_bytes("packed-compressed-png", "pic.png", png);
    assert_eq!(v.expect.payload, PayloadState::Compressed);
    assert_eq!(v.expect_class.packed_bytes, Some(png.len() as u64));
    insert(v);

    let mut cd_comp = Vec::new();
    push_cd_entry(&mut cd_comp, b"a.bin", 8, 50, 200, 0);
    let zip_all_comp = build_zip_bytes(80, &cd_comp, 1);
    let v = vector_from_bytes("packed-compressed-zip", "all_deflate.zip", &zip_all_comp);
    assert_eq!(v.expect.payload, PayloadState::Compressed);
    assert_eq!(v.expect_class.packed_bytes, Some(zip_all_comp.len() as u64));
    insert(v);

    // Row 3: payload == none -> 0 (stored-only ZIP & WAV)
    let mut cd_stored = Vec::new();
    push_cd_entry(&mut cd_stored, b"raw.txt", 0, 40, 40, 0);
    let zip_stored = build_zip_bytes(80, &cd_stored, 1);
    let v = vector_from_bytes("packed-none-stored-zip", "stored.zip", &zip_stored);
    assert_eq!(v.expect.payload, PayloadState::None);
    assert_eq!(v.expect_class.class, FileClass::Compressed);
    assert_eq!(v.expect_class.packed_bytes, Some(0));
    insert(v);

    let wav = b"RIFF$\x00\x00\x00WAVEfmt \x10\x00\x00\x00\x01\x00\x01\x00\x44\xAC\x00\x00";
    let v = vector_from_bytes("packed-none-wav", "sound.wav", wav);
    assert_eq!(v.expect.payload, PayloadState::None);
    assert_eq!(v.expect_class.class, FileClass::OtherCompressible);
    assert_eq!(v.expect_class.packed_bytes, Some(0));
    insert(v);

    // Row 4: ZIP payload == mixed -> compressed_bytes
    let mut cd_mixed = Vec::new();
    push_cd_entry(&mut cd_mixed, b"raw.txt", 0, 30, 30, 0);
    push_cd_entry(&mut cd_mixed, b"packed.bin", 8, 45, 180, 60);
    let zip_mixed = build_zip_bytes(160, &cd_mixed, 2);
    let v = vector_from_bytes("packed-zip-mixed", "mixed.zip", &zip_mixed);
    assert_eq!(v.expect.payload, PayloadState::Mixed);
    assert_eq!(v.expect_class.packed_bytes, Some(45));
    insert(v);

    // Row 4 inconsistent: ZIP compressed_bytes > size -> null
    let mut cd_inconsistent = Vec::new();
    push_cd_entry(&mut cd_inconsistent, b"raw.txt", 0, 10, 10, 0);
    push_cd_entry(&mut cd_inconsistent, b"huge.bin", 8, 999_999, 1_000_000, 30);
    let zip_inconsistent = build_zip_bytes(80, &cd_inconsistent, 2);
    let v = vector_from_bytes(
        "packed-zip-mixed-inconsistent-exceeds-size",
        "corrupt.zip",
        &zip_inconsistent,
    );
    assert_eq!(v.expect.payload, PayloadState::Mixed);
    assert_eq!(v.expect_class.packed_bytes, None);
    insert(v);

    // Row 5a: PE with compressed overlay (7z) -> overlay_size
    let mut pe_7z = build_pe_bytes(0x80, 0xE0, &[(0x200, 0x200)], 0x400 + 64);
    pe_7z[0x400..0x406].copy_from_slice(b"7z\xBC\xAF\x27\x1C");
    let v = vector_from_bytes("packed-pe-overlay-compressed-7z", "setup.exe", &pe_7z);
    assert_eq!(v.expect.payload, PayloadState::Mixed);
    assert_eq!(v.expect_class.class, FileClass::ExecutableLib);
    assert_eq!(v.expect_class.packed_bytes, Some(64));
    insert(v);

    // Row 5b: PE with non-compressed overlay (plain text) -> null
    let mut pe_txt = build_pe_bytes(0x80, 0xE0, &[(0x200, 0x200)], 0x400 + 32);
    pe_txt[0x400..0x420].copy_from_slice(b"plain ascii overlay payload data");
    let v = vector_from_bytes("packed-pe-overlay-noncompressed-text", "app.exe", &pe_txt);
    assert_eq!(v.expect.payload, PayloadState::Mixed);
    assert_eq!(v.expect_class.packed_bytes, None);
    insert(v);

    // Row 5c: PE with unknown-payload overlay (zip) -> null
    let mut pe_zip = build_pe_bytes(0x80, 0xE0, &[(0x200, 0x200)], 0x400 + 32);
    pe_zip[0x400..0x404].copy_from_slice(b"PK\x03\x04");
    let v = vector_from_bytes("packed-pe-overlay-unknown-zip", "sfx.exe", &pe_zip);
    assert_eq!(v.expect.payload, PayloadState::Mixed);
    assert_eq!(v.expect_class.packed_bytes, None);
    insert(v);

    // Row 5d: PE with overlay in unread gap (limited == true) -> null
    let pe_gap_head = build_pe_bytes(0x80, 0xE0, &[(0x10000, 0x200)], 0x1000);
    let v = vector_from_window(
        "packed-pe-overlay-limited-gap",
        "big_setup.exe",
        200_000,
        pe_gap_head,
        vec![0u8; 64],
        vec![],
    );
    assert!(v.expect.limited);
    assert_eq!(v.expect_class.packed_bytes, None);
    insert(v);

    // Row 6a: CFB with CAB stream (cab_streams > 0) -> cab_bytes
    let cfb_entries_cab = [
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
    ];
    let mut cfb_cab = build_cfb_image(&cfb_entries_cab, 8192);
    // Sector 2 starts at (2 + 1) * 512 = 1536
    cfb_cab[1536..1540].copy_from_slice(b"MSCF");
    let v = vector_from_bytes("packed-cfb-with-cab", "installer.msi", &cfb_cab);
    assert_eq!(v.expect.format.as_deref(), Some("cfb"));
    assert_eq!(v.expect_class.class, FileClass::OtherCompressible);
    assert_eq!(v.expect_class.packed_bytes, Some(4096));
    insert(v);

    // Row 6b: CFB without CAB streams -> null
    let mut cfb_no_cab = build_cfb_image(&cfb_entries_cab, 8192);
    cfb_no_cab[1536..1540].copy_from_slice(b"DATA");
    let v = vector_from_bytes("packed-cfb-without-cab", "plain.doc", &cfb_no_cab);
    assert_eq!(v.expect.format.as_deref(), Some("cfb"));
    assert_eq!(v.expect_class.packed_bytes, None);
    insert(v);

    // Row 6c inconsistent: CFB cab_bytes > size -> null
    let cfb_entries_over = [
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
            stream_size: 99_999,
        },
    ];
    let mut cfb_over = build_cfb_image(&cfb_entries_over, 8192);
    cfb_over[1536..1540].copy_from_slice(b"MSCF");
    let v = vector_from_bytes(
        "packed-cfb-cab-inconsistent-exceeds-size",
        "corrupt.msi",
        &cfb_over,
    );
    assert_eq!(v.expect.format.as_deref(), Some("cfb"));
    assert_eq!(v.expect_class.packed_bytes, None);
    insert(v);

    // Row 7: other (PDF payload=unknown, class=compressed -> packed_bytes=null)
    let v = vector_from_bytes("packed-other-pdf-unknown", "doc.pdf", b"%PDF-1.7\n%test\n");
    assert_eq!(v.expect.format.as_deref(), Some("pdf"));
    assert_eq!(v.expect.payload, PayloadState::Unknown);
    assert_eq!(v.expect_class.class, FileClass::Compressed);
    assert_eq!(v.expect_class.packed_bytes, None);
    insert(v);

    // -------------------------------------------------------------------------
    // 6. Length 0, 1, and head (65536) boundaries
    // -------------------------------------------------------------------------
    let v = vector_from_bytes("boundary-len-0-unknown", "empty.bin", b"");
    assert_eq!(v.expect.format, None);
    assert_eq!(v.expect_class.class, FileClass::OtherCompressible);
    assert_eq!(v.expect_class.packed_bytes, None);
    insert(v);

    let v = vector_from_bytes("boundary-len-1-ascii", "one.rs", b"x");
    assert_eq!(v.expect.format, None);
    assert_eq!(v.expect_class.class, FileClass::SourceText);
    assert_eq!(v.expect_class.packed_bytes, None);
    insert(v);

    let v = vector_from_bytes("boundary-len-1-binary", "one.bin", b"\xFF");
    assert_eq!(v.expect.format, None);
    assert_eq!(v.expect_class.class, FileClass::OtherCompressible);
    assert_eq!(v.expect_class.packed_bytes, None);
    insert(v);

    // Exact head boundary (65536 bytes): valid JSON truncated right at byte 65536
    let mut head_exact = Vec::with_capacity(DEFAULT_HEAD_BYTES);
    head_exact.extend_from_slice(b"{\"blob\":\"");
    head_exact.resize(DEFAULT_HEAD_BYTES, b'a');
    let v = vector_from_bytes("boundary-head-65536-json-prefix", "big_noext", &head_exact);
    assert_eq!(v.expect.format.as_deref(), Some("text"));
    assert_eq!(v.expect_class.class, FileClass::Structured);
    assert_eq!(v.expect_class.packed_bytes, Some(0));
    insert(v);

    // File > head boundary (70000 bytes): head is 65536-byte truncated JSON, tail has closing `"}`
    let mut big_json = vec![b'a'; 70_000];
    big_json[..9].copy_from_slice(b"{\"blob\":\"");
    big_json[69_998..70_000].copy_from_slice(b"\"}");
    let v = vector_from_bytes("boundary-over-head-70000-json", "huge_noext", &big_json);
    assert_eq!(v.expect.format.as_deref(), Some("text"));
    assert_eq!(v.expect_class.class, FileClass::Structured);
    assert_eq!(v.expect_class.packed_bytes, Some(0));
    insert(v);

    map.into_values().collect()
}

/// Serializes `seedarc/class-vectors.jsonl` as sorted single-line RFC 8785 JCS records
/// terminated by `\n`.
pub fn export_class_vectors_jsonl_bytes() -> Result<Vec<u8>, JcsError> {
    let vectors = build_class_vectors();
    let mut out = String::new();
    for v in &vectors {
        let line = to_jcs_string(&v.to_jcs_value())?;
        out.push_str(&line);
        out.push('\n');
    }
    Ok(out.into_bytes())
}
