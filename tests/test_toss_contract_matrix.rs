//! Phase 1: Toss dispatch & DetectionCore contract matrix on baseline 9c2d858.
//!
//! Uses ONLY core public APIs so it remains compatible with
//! `--no-default-features --features toss-core` (no DetectionReport, no serde).

#![forbid(unsafe_code)]

use kindprobe::{
    detect_path_core, detect_reader_core, DetectOptions, DetectionCore, Identification, Inspection,
    Verification,
};
use std::fs::{self, File};
use std::io::{Cursor, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("kp_toss_matrix_{}_{}_{}", prefix, pid, seq));
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn write(&self, name: &str, bytes: &[u8]) -> PathBuf {
        let p = self.path.join(name);
        fs::write(&p, bytes).expect("write temp fixture");
        p
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

/// Mirror of Toss `Kind` from `/srv/work/toss-ref/src/detection/mod.rs` (2083869f).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TossKind {
    Archive,
    CorruptArchive,
    Image,
    Media,
    Document,
    LegacyDocument,
    Epub,
    Pdf,
    Spreadsheet,
    Workbook,
    Unknown,
}

fn toss_kind_from_extension(path: &Path) -> Option<TossKind> {
    let ext = path.extension()?.to_str()?;
    match ext.to_ascii_lowercase().as_str() {
        "zip" | "7z" | "rar" => Some(TossKind::Archive),
        "jpg" | "jpeg" | "png" | "bmp" | "gif" => Some(TossKind::Image),
        "mp4" | "mkv" | "webm" | "avi" | "mov" | "mp3" | "flac" | "wav" => Some(TossKind::Media),
        "docx" => Some(TossKind::Document),
        "doc" => Some(TossKind::LegacyDocument),
        "epub" => Some(TossKind::Epub),
        "pdf" => Some(TossKind::Pdf),
        "xlsx" | "xlsm" => Some(TossKind::Workbook),
        "csv" | "tsv" => Some(TossKind::Spreadsheet),
        _ => None,
    }
}

fn toss_kind_from_magic(header: &[u8]) -> Option<TossKind> {
    if header.starts_with(b"%PDF-") {
        return Some(TossKind::Pdf);
    }
    if header.starts_with(b"PK\x03\x04")
        || header.starts_with(b"PK\x05\x06")
        || header.starts_with(b"PK\x07\x08")
        || header.starts_with(b"7z\xBC\xAF\x27\x1C")
        || header.starts_with(b"Rar!\x1A\x07")
    {
        return Some(TossKind::Archive);
    }
    if header.starts_with(&[0xFF, 0xD8, 0xFF])
        || header.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A])
        || header.starts_with(b"GIF87a")
        || header.starts_with(b"GIF89a")
        || header.starts_with(b"BM")
    {
        return Some(TossKind::Image);
    }
    if header.get(8..12) == Some(&b"AVI "[..])
        || header.get(8..12) == Some(&b"WAVE"[..])
        || header.get(4..8) == Some(&b"ftyp"[..])
        || header.starts_with(&[0x1A, 0x45, 0xDF, 0xA3])
        || header.starts_with(b"fLaC")
        || header.starts_with(b"ID3")
    {
        return Some(TossKind::Media);
    }
    None
}

/// Exact replica of Toss `probe()` + `classify_file()` in `/srv/work/toss-ref/src/detection/mod.rs`.
fn toss_probe_core(result: DetectionCore, hint: Option<TossKind>) -> Option<TossKind> {
    if hint == Some(TossKind::Archive)
        && result
            .warning
            .is_some_and(|(code, _)| code == "zip.truncated_or_corrupted")
    {
        return Some(TossKind::CorruptArchive);
    }
    if matches!(result.container_id, Some("zip" | "cfb"))
        && (result.inspection != Inspection::Complete
            || result.identification == Identification::ContainerOnly)
    {
        return Some(match hint {
            Some(
                kind @ (TossKind::Document
                | TossKind::LegacyDocument
                | TossKind::Workbook
                | TossKind::Epub),
            ) => kind,
            _ => TossKind::Unknown,
        });
    }
    if result.identification != Identification::Format {
        return None;
    }
    match result.format_id? {
        "zip" | "7z" | "rar" => Some(hint.unwrap_or(TossKind::Archive)),
        "docx" if result.verification == Verification::Structure => Some(TossKind::Document),
        "doc" if result.verification == Verification::Structure => Some(TossKind::LegacyDocument),
        "xlsx" | "xlsm" if result.verification == Verification::Structure => {
            Some(TossKind::Workbook)
        }
        "epub" if result.verification == Verification::Structure => Some(TossKind::Epub),
        "pdf" => Some(TossKind::Pdf),
        "jpeg" | "png" | "bmp" | "gif" => Some(TossKind::Image),
        "mp4" | "mov" | "mkv" | "webm" | "avi" | "mp3" | "flac" | "wav" => Some(TossKind::Media),
        _ if hint == Some(TossKind::Archive)
            && result.container_id == Some("zip")
            && result.category == "package"
            && result.verification == Verification::Structure =>
        {
            Some(TossKind::Archive)
        }
        _ if matches!(hint, None | Some(TossKind::Archive))
            && result.container_id == Some("zip") =>
        {
            Some(TossKind::Unknown)
        }
        _ => None,
    }
}

fn toss_classify_path(path: &Path, options: &DetectOptions) -> (DetectionCore, TossKind) {
    let hint = toss_kind_from_extension(path);
    let core = detect_path_core(path, options).expect("detect_path_core");
    let kind = if let Some(k) = toss_probe_core(core, hint) {
        k
    } else {
        let bytes = fs::read(path).expect("read fallback header");
        let sniff_len = bytes.len().min(16);
        hint.or_else(|| toss_kind_from_magic(&bytes[..sniff_len]))
            .unwrap_or(TossKind::Unknown)
    };
    (core, kind)
}

// --- Minimal in-test binary sample synthesizers ---

fn build_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut buf = Vec::new();
    {
        let mut zw = zip::ZipWriter::new(Cursor::new(&mut buf));
        let opts = zip::write::SimpleFileOptions::default();
        for (name, data) in entries {
            zw.start_file(*name, opts).unwrap();
            zw.write_all(data).unwrap();
        }
        zw.finish().unwrap();
    }
    buf
}

fn build_xlsm() -> Vec<u8> {
    let ct = br#"<?xml version="1.0" encoding="UTF-8"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/xl/workbook.xml" ContentType="application/vnd.ms-excel.sheet.macroEnabled.main+xml"/>
</Types>"#;
    let rels = br#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>
</Relationships>"#;
    let wb = br#"<?xml version="1.0" encoding="UTF-8"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheets/></workbook>"#;
    build_zip(&[
        ("[Content_Types].xml", ct),
        ("_rels/.rels", rels),
        ("xl/workbook.xml", wb),
    ])
}

fn build_epub() -> Vec<u8> {
    let container = br#"<?xml version="1.0" encoding="UTF-8"?>
<container version="1.0" xmlns="urn:oasis:names:tc:opendocument:xmlns:container">
  <rootfiles><rootfile full-path="OEBPS/content.opf" media-type="application/oebps-package+xml"/></rootfiles>
</container>"#;
    build_zip(&[
        ("mimetype", b"application/epub+zip"),
        ("META-INF/container.xml", container),
    ])
}

fn build_odt() -> Vec<u8> {
    build_zip(&[
        ("mimetype", b"application/vnd.oasis.opendocument.text"),
        ("content.xml", b"<office:document-content/>"),
    ])
}

fn build_jar_zip() -> Vec<u8> {
    build_zip(&[
        ("META-INF/MANIFEST.MF", b"Manifest-Version: 1.0\r\nMain-Class: Main\r\n"),
        ("Main.class", b"\xCA\xFE\xBA\xBE\x00\x00\x00\x34"),
    ])
}

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

fn build_7z() -> Vec<u8> {
    let mut buf = vec![0u8; 32];
    buf[0..6].copy_from_slice(&[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C]);
    buf[6] = 0x00;
    buf[7] = 0x04;
    let crc = crc32_ieee(&buf[12..32]);
    buf[8..12].copy_from_slice(&crc.to_le_bytes());
    buf
}

fn build_rar5() -> Vec<u8> {
    vec![0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x01, 0x00, 0x00, 0x00]
}

fn build_jpeg() -> Vec<u8> {
    vec![
        0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, b'J', b'F', b'I', b'F', 0x00, 0x01, 0x01, 0x00, 0x00,
        0x01, 0x00, 0x01, 0x00, 0x00, 0xFF, 0xD9,
    ]
}

fn build_bmp() -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(b"BM");
    v.extend_from_slice(&58u32.to_le_bytes());
    v.extend_from_slice(&[0u8; 4]);
    v.extend_from_slice(&54u32.to_le_bytes());
    v.extend_from_slice(&40u32.to_le_bytes());
    v.extend_from_slice(&1u32.to_le_bytes());
    v.extend_from_slice(&1u32.to_le_bytes());
    v.extend_from_slice(&1u16.to_le_bytes());
    v.extend_from_slice(&24u16.to_le_bytes());
    v.extend_from_slice(&[0u8; 24]);
    v.extend_from_slice(&[0xFF, 0x00, 0x00, 0x00]);
    v
}

fn build_gif() -> Vec<u8> {
    let mut v = Vec::from(&b"GIF89a"[..]);
    v.extend_from_slice(&1u16.to_le_bytes()); // width = 1
    v.extend_from_slice(&1u16.to_le_bytes()); // height = 1
    v.extend_from_slice(&[0x00, 0x00, 0x00, 0x3B]);
    v
}

fn build_mov() -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&20u32.to_be_bytes());
    v.extend_from_slice(b"ftyp");
    v.extend_from_slice(b"qt  ");
    v.extend_from_slice(&0u32.to_be_bytes());
    v.extend_from_slice(b"qt  ");
    v
}

fn build_ebml(doctype: &[u8]) -> Vec<u8> {
    let mut v = vec![0x1A, 0x45, 0xDF, 0xA3, 0x9F, 0x42, 0x82];
    v.push(0x80 | (doctype.len() as u8));
    v.extend_from_slice(doctype);
    v
}

fn build_avi() -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(b"RIFF");
    v.extend_from_slice(&16u32.to_le_bytes());
    v.extend_from_slice(b"AVI ");
    v.extend_from_slice(b"LIST\x04\x00\x00\x00hdrl");
    v
}

#[test]
fn test_all_toss_formats_core_and_dispatch() {
    let tmp = TempDirGuard::new("all_formats");
    let opts = DetectOptions::default();

    let xlsm_bytes = build_xlsm();
    let epub_bytes = build_epub();
    let sevenz_bytes = build_7z();
    let rar_bytes = build_rar5();
    let jpeg_bytes = build_jpeg();
    let bmp_bytes = build_bmp();
    let gif_bytes = build_gif();
    let mov_bytes = build_mov();
    let mkv_bytes = build_ebml(b"matroska");
    let webm_bytes = build_ebml(b"webm");
    let avi_bytes = build_avi();

    let xlsm_p = tmp.write("sample.xlsm", &xlsm_bytes);
    let epub_p = tmp.write("sample.epub", &epub_bytes);
    let sevenz_p = tmp.write("sample.7z", &sevenz_bytes);
    let rar_p = tmp.write("sample.rar", &rar_bytes);
    let jpeg_p = tmp.write("sample.jpg", &jpeg_bytes);
    let bmp_p = tmp.write("sample.bmp", &bmp_bytes);
    let gif_p = tmp.write("sample.gif", &gif_bytes);
    let mov_p = tmp.write("sample.mov", &mov_bytes);
    let mkv_p = tmp.write("sample.mkv", &mkv_bytes);
    let webm_p = tmp.write("sample.webm", &webm_bytes);
    let avi_p = tmp.write("sample.avi", &avi_bytes);

    struct FormatCase<'a> {
        path: PathBuf,
        expected_id: Option<&'a str>,
        expected_ident: Identification,
        expected_verif: Verification,
        expected_toss: TossKind,
    }

    let cases = [
        FormatCase {
            path: PathBuf::from("fixtures/true_doc.doc"),
            expected_id: Some("doc"),
            expected_ident: Identification::Format,
            expected_verif: Verification::Structure,
            expected_toss: TossKind::LegacyDocument,
        },
        FormatCase {
            path: PathBuf::from("fixtures/true_docx.docx"),
            expected_id: Some("docx"),
            expected_ident: Identification::Format,
            expected_verif: Verification::Structure,
            expected_toss: TossKind::Document,
        },
        FormatCase {
            path: PathBuf::from("fixtures/real/sample.xlsx"),
            expected_id: Some("xlsx"),
            expected_ident: Identification::Format,
            expected_verif: Verification::Structure,
            expected_toss: TossKind::Workbook,
        },
        FormatCase {
            path: xlsm_p,
            expected_id: Some("xlsm"),
            expected_ident: Identification::Format,
            expected_verif: Verification::Structure,
            expected_toss: TossKind::Workbook,
        },
        FormatCase {
            path: epub_p,
            expected_id: Some("epub"),
            expected_ident: Identification::Format,
            expected_verif: Verification::Structure,
            expected_toss: TossKind::Epub,
        },
        FormatCase {
            path: PathBuf::from("fixtures/plain_zip.zip"),
            expected_id: Some("zip"),
            expected_ident: Identification::Format,
            expected_verif: Verification::Structure,
            expected_toss: TossKind::Archive,
        },
        FormatCase {
            path: sevenz_p,
            expected_id: Some("7z"),
            expected_ident: Identification::Format,
            expected_verif: Verification::Structure,
            expected_toss: TossKind::Archive,
        },
        FormatCase {
            path: rar_p,
            expected_id: Some("rar"),
            expected_ident: Identification::Format,
            expected_verif: Verification::Structure,
            expected_toss: TossKind::Archive,
        },
        FormatCase {
            path: PathBuf::from("fixtures/valid_pdf.pdf"),
            expected_id: Some("pdf"),
            expected_ident: Identification::Format,
            expected_verif: Verification::Signature,
            expected_toss: TossKind::Pdf,
        },
        FormatCase {
            path: jpeg_p,
            expected_id: Some("jpeg"),
            expected_ident: Identification::Format,
            expected_verif: Verification::Structure,
            expected_toss: TossKind::Image,
        },
        FormatCase {
            path: PathBuf::from("fixtures/valid_png.png"),
            expected_id: Some("png"),
            expected_ident: Identification::Format,
            expected_verif: Verification::Structure,
            expected_toss: TossKind::Image,
        },
        // Baseline 9c2d858 has no BMP detector: KindProbe returns Unknown, Toss falls back to extension/magic -> Image.
        FormatCase {
            path: bmp_p,
            expected_id: None,
            expected_ident: Identification::Unknown,
            expected_verif: Verification::None,
            expected_toss: TossKind::Image,
        },
        FormatCase {
            path: gif_p,
            expected_id: Some("gif"),
            expected_ident: Identification::Format,
            expected_verif: Verification::Structure,
            expected_toss: TossKind::Image,
        },
        FormatCase {
            path: PathBuf::from("fixtures/real/sample.mp4"),
            expected_id: Some("mp4"),
            expected_ident: Identification::Format,
            expected_verif: Verification::Structure,
            expected_toss: TossKind::Media,
        },
        FormatCase {
            path: mov_p,
            expected_id: Some("mov"),
            expected_ident: Identification::Format,
            expected_verif: Verification::Structure,
            expected_toss: TossKind::Media,
        },
        FormatCase {
            path: mkv_p,
            expected_id: Some("mkv"),
            expected_ident: Identification::Format,
            expected_verif: Verification::Structure,
            expected_toss: TossKind::Media,
        },
        FormatCase {
            path: webm_p,
            expected_id: Some("webm"),
            expected_ident: Identification::Format,
            expected_verif: Verification::Structure,
            expected_toss: TossKind::Media,
        },
        FormatCase {
            path: avi_p,
            expected_id: Some("avi"),
            expected_ident: Identification::Format,
            expected_verif: Verification::Signature,
            expected_toss: TossKind::Media,
        },
        FormatCase {
            path: PathBuf::from("fixtures/real/sample.mp3"),
            expected_id: Some("mp3"),
            expected_ident: Identification::Format,
            expected_verif: Verification::Structure,
            expected_toss: TossKind::Media,
        },
        FormatCase {
            path: PathBuf::from("fixtures/real/sample.flac"),
            expected_id: Some("flac"),
            expected_ident: Identification::Format,
            expected_verif: Verification::Structure,
            expected_toss: TossKind::Media,
        },
        FormatCase {
            path: PathBuf::from("fixtures/real/sample.wav"),
            expected_id: Some("wav"),
            expected_ident: Identification::Format,
            expected_verif: Verification::Structure,
            expected_toss: TossKind::Media,
        },
    ];

    for c in &cases {
        let (core, toss_kind) = toss_classify_path(&c.path, &opts);
        assert_eq!(core.format_id, c.expected_id, "format_id for {:?}", c.path);
        assert_eq!(
            core.identification, c.expected_ident,
            "identification for {:?}",
            c.path
        );
        assert_eq!(
            core.verification, c.expected_verif,
            "verification for {:?}",
            c.path
        );
        assert_eq!(
            core.inspection,
            Inspection::Complete,
            "inspection for {:?}",
            c.path
        );
        assert_eq!(
            toss_kind, c.expected_toss,
            "Toss dispatch kind for {:?}",
            c.path
        );

        // Also verify detect_reader_core parity on the same file
        let mut file = File::open(&c.path).unwrap();
        let reader_core = detect_reader_core(&mut file, &opts).unwrap();
        assert_eq!(reader_core.format_id, core.format_id);
        assert_eq!(reader_core.container_id, core.container_id);
        assert_eq!(reader_core.identification, core.identification);
        assert_eq!(reader_core.verification, core.verification);
        assert_eq!(reader_core.inspection, core.inspection);
    }
}

#[test]
fn test_renamed_uppercase_noext_and_hash_invariance() {
    let tmp = TempDirGuard::new("renamed");
    let opts = DetectOptions::default();

    let docx_bytes = fs::read("fixtures/true_docx.docx").unwrap();
    let xlsx_bytes = fs::read("fixtures/real/sample.xlsx").unwrap();
    let doc_bytes = fs::read("fixtures/true_doc.doc").unwrap();
    let epub_bytes = build_epub();

    let renamed_cases: &[(&str, &[u8], &str, TossKind)] = &[
        ("docx_as_zip.zip", &docx_bytes, "docx", TossKind::Document),
        ("DOCX_AS_ZIP.ZIP", &docx_bytes, "docx", TossKind::Document),
        ("docx_noext", &docx_bytes, "docx", TossKind::Document),
        ("xlsx_as_zip.zip", &xlsx_bytes, "xlsx", TossKind::Workbook),
        ("xlsx_as_csv.csv", &xlsx_bytes, "xlsx", TossKind::Workbook),
        ("XLSX_AS_CSV.CSV", &xlsx_bytes, "xlsx", TossKind::Workbook),
        ("xlsx_noext", &xlsx_bytes, "xlsx", TossKind::Workbook),
        (
            "doc_as_docx.docx",
            &doc_bytes,
            "doc",
            TossKind::LegacyDocument,
        ),
        (
            "DOC_AS_DOCX.DOCX",
            &doc_bytes,
            "doc",
            TossKind::LegacyDocument,
        ),
        ("doc_noext", &doc_bytes, "doc", TossKind::LegacyDocument),
        ("epub_as_xlsx.xlsx", &epub_bytes, "epub", TossKind::Epub),
        ("EPUB_AS_XLSX.XLSX", &epub_bytes, "epub", TossKind::Epub),
        ("epub_noext", &epub_bytes, "epub", TossKind::Epub),
    ];

    for &(name, raw, expected_id, expected_toss) in renamed_cases {
        let hash_before = fnv1a_64(raw);
        let p = tmp.write(name, raw);

        let (core, toss_kind) = toss_classify_path(&p, &opts);
        assert_eq!(core.format_id, Some(expected_id), "case {}", name);
        assert_eq!(core.identification, Identification::Format, "case {}", name);
        assert_eq!(core.verification, Verification::Structure, "case {}", name);
        assert_eq!(core.inspection, Inspection::Complete, "case {}", name);
        assert_eq!(toss_kind, expected_toss, "toss dispatch for {}", name);

        let mut f = File::open(&p).unwrap();
        let rcore = detect_reader_core(&mut f, &opts).unwrap();
        assert_eq!(rcore.format_id, Some(expected_id), "reader case {}", name);

        let after_bytes = fs::read(&p).unwrap();
        assert_eq!(
            fnv1a_64(&after_bytes),
            hash_before,
            "file hash must remain unchanged for {}",
            name
        );
    }
}

#[test]
fn test_jar_unsupported_office_disguised_corrupt_empty_and_budget() {
    let tmp = TempDirGuard::new("edge_matrix");
    let opts = DetectOptions::default();

    // 1. Plain ZIP with JAR manifest (.zip vs no-ext)
    let jar_bytes = build_jar_zip();
    let jar_zip = tmp.write("bundle.zip", &jar_bytes);
    let jar_noext = tmp.write("bundle_noext", &jar_bytes);

    let (core_jz, kind_jz) = toss_classify_path(&jar_zip, &opts);
    assert_eq!(core_jz.format_id, Some("jar"));
    assert_eq!(core_jz.container_id, Some("zip"));
    assert_eq!(core_jz.category, "package");
    assert_eq!(core_jz.verification, Verification::Structure);
    assert_eq!(kind_jz, TossKind::Archive);

    let (core_jn, kind_jn) = toss_classify_path(&jar_noext, &opts);
    assert_eq!(core_jn.format_id, Some("jar"));
    assert_eq!(core_jn.container_id, Some("zip"));
    assert_eq!(core_jn.category, "package");
    assert_eq!(core_jn.verification, Verification::Structure);
    // Without .zip hint, Toss probe() falls through to the `container_id == Some("zip")` guard -> Unknown.
    assert_eq!(kind_jn, TossKind::Unknown);

    // 2. Unsupported Office ZIP (pptx, odt) as .zip and no-ext -> TossKind::Unknown
    let pptx_bytes = fs::read("fixtures/real/sample.pptx").unwrap();
    let odt_bytes = build_odt();
    for (name, bytes, expected_id) in [
        ("pres.zip", pptx_bytes.as_slice(), "pptx"),
        ("pres_noext", pptx_bytes.as_slice(), "pptx"),
        ("text.zip", odt_bytes.as_slice(), "odt"),
        ("text_noext", odt_bytes.as_slice(), "odt"),
    ] {
        let p = tmp.write(name, bytes);
        let (core, kind) = toss_classify_path(&p, &opts);
        assert_eq!(core.format_id, Some(expected_id), "{}", name);
        assert_eq!(core.container_id, Some("zip"), "{}", name);
        assert_eq!(
            kind,
            TossKind::Unknown,
            "unsupported office {} must not extract",
            name
        );
    }

    // 3. Generic ZIP / CFB disguised as doc/docx and no-ext
    let plain_zip = fs::read("fixtures/plain_zip.zip").unwrap();
    let plain_cfb = fs::read("fixtures/plain_cfb.cfb").unwrap();
    let fake_docx = fs::read("fixtures/fake_docx_zip.zip").unwrap();
    let fake_doc = fs::read("fixtures/fake_doc_cfb.doc").unwrap();

    // plain_zip disguised as .doc -> format_id=zip -> Toss returns hint (LegacyDocument)
    let p_zip_doc = tmp.write("plain_as.doc", &plain_zip);
    let (c, k) = toss_classify_path(&p_zip_doc, &opts);
    assert_eq!(c.format_id, Some("zip"));
    assert_eq!(k, TossKind::LegacyDocument);

    // plain_zip no-ext -> format_id=zip -> Archive
    let p_zip_noext = tmp.write("plain_noext", &plain_zip);
    let (c, k) = toss_classify_path(&p_zip_noext, &opts);
    assert_eq!(c.format_id, Some("zip"));
    assert_eq!(k, TossKind::Archive);

    // fake_docx_zip as .docx -> ContainerOnly -> Document; as no-ext -> ContainerOnly -> Unknown
    let p_fake_docx = tmp.write("fake.docx", &fake_docx);
    let (c, k) = toss_classify_path(&p_fake_docx, &opts);
    assert_eq!(c.identification, Identification::ContainerOnly);
    assert_eq!(c.container_id, Some("zip"));
    assert_eq!(k, TossKind::Document);

    let p_fake_docx_noext = tmp.write("fake_docx_noext", &fake_docx);
    let (c, k) = toss_classify_path(&p_fake_docx_noext, &opts);
    assert_eq!(c.identification, Identification::ContainerOnly);
    assert_eq!(c.container_id, Some("zip"));
    assert_eq!(k, TossKind::Unknown);

    // plain_cfb as .doc -> ContainerOnly -> LegacyDocument; no-ext -> Unknown
    let p_cfb_doc = tmp.write("plain_cfb.doc", &plain_cfb);
    let (c, k) = toss_classify_path(&p_cfb_doc, &opts);
    assert_eq!(c.identification, Identification::ContainerOnly);
    assert_eq!(c.container_id, Some("cfb"));
    assert_eq!(k, TossKind::LegacyDocument);

    let p_cfb_noext = tmp.write("plain_cfb_noext", &plain_cfb);
    let (c, k) = toss_classify_path(&p_cfb_noext, &opts);
    assert_eq!(c.identification, Identification::ContainerOnly);
    assert_eq!(c.container_id, Some("cfb"));
    assert_eq!(k, TossKind::Unknown);

    // fake_doc_cfb as .doc and no-ext
    let (c, k) = toss_classify_path(Path::new("fixtures/fake_doc_cfb.doc"), &opts);
    assert_eq!(c.identification, Identification::ContainerOnly);
    assert_eq!(c.container_id, Some("cfb"));
    assert_eq!(k, TossKind::LegacyDocument);

    let p_fdoc_noext = tmp.write("fake_doc_noext", &fake_doc);
    let (c, k) = toss_classify_path(&p_fdoc_noext, &opts);
    assert_eq!(c.identification, Identification::ContainerOnly);
    assert_eq!(c.container_id, Some("cfb"));
    assert_eq!(k, TossKind::Unknown);

    // 4. Truncated/corrupt ZIP: assert warning code zip.truncated_or_corrupted
    let (c_tzip, k_tzip) = toss_classify_path(Path::new("fixtures/truncated_zip.zip"), &opts);
    assert_eq!(c_tzip.identification, Identification::ContainerOnly);
    assert_eq!(c_tzip.container_id, Some("zip"));
    assert_eq!(c_tzip.inspection, Inspection::Limited);
    assert_eq!(
        c_tzip.warning.map(|(code, _)| code),
        Some("zip.truncated_or_corrupted")
    );
    assert_eq!(k_tzip, TossKind::CorruptArchive);

    let tzip_bytes = fs::read("fixtures/truncated_zip.zip").unwrap();
    let p_tzip_noext = tmp.write("truncated_zip_noext", &tzip_bytes);
    let (c_tzip_n, k_tzip_n) = toss_classify_path(&p_tzip_noext, &opts);
    assert_eq!(
        c_tzip_n.warning.map(|(code, _)| code),
        Some("zip.truncated_or_corrupted")
    );
    assert_eq!(k_tzip_n, TossKind::Unknown);

    // 5. Empty file
    let (c_empty, k_empty) = toss_classify_path(Path::new("fixtures/empty_file.bin"), &opts);
    assert_eq!(c_empty.identification, Identification::Unknown);
    assert_eq!(c_empty.format_id, None);
    assert_eq!(c_empty.inspection, Inspection::Complete);
    assert_eq!(c_empty.warning.map(|(code, _)| code), Some("input.empty"));
    assert_eq!(k_empty, TossKind::Unknown);

    // 6. Budget-exhausted samples (Inspection::Limited)
    // 6a. Deep XML budget exceeded
    let (c_deep, k_deep) = toss_classify_path(Path::new("fixtures/budget_xml_deep.docx"), &opts);
    assert_eq!(c_deep.format_id, Some("docx"));
    assert_eq!(c_deep.container_id, Some("zip"));
    assert_eq!(c_deep.inspection, Inspection::Limited);
    assert_eq!(
        c_deep.warning.map(|(code, _)| code),
        Some("budget.xml_depth_exceeded")
    );
    assert_eq!(k_deep, TossKind::Document);

    // Same deep XML without extension -> Toss refuses to treat Limited container as Document
    let deep_bytes = fs::read("fixtures/budget_xml_deep.docx").unwrap();
    let p_deep_noext = tmp.write("budget_xml_deep_noext", &deep_bytes);
    let (c_deep_n, k_deep_n) = toss_classify_path(&p_deep_noext, &opts);
    assert_eq!(c_deep_n.inspection, Inspection::Limited);
    assert_eq!(k_deep_n, TossKind::Unknown);

    // 6b. Source read budget exhausted
    let tiny_opts = DetectOptions {
        max_source_bytes_read: 16,
        ..DetectOptions::default()
    };
    let c_budget = detect_path_core(Path::new("fixtures/true_docx.docx"), &tiny_opts).unwrap();
    assert_eq!(c_budget.inspection, Inspection::Limited);
}
