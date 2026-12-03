//! Phase 1: Reader & Path core API contract tests on baseline 9c2d858.
//!
//! Uses ONLY core public APIs so it remains compatible with
//! `--no-default-features --features toss-core` (no DetectionReport, no serde).

#![forbid(unsafe_code)]

use kindprobe::{
    detect_path_core, detect_reader_core, DetectError, DetectOptions, DetectionCore,
    Identification, Inspection, Verification,
};
use std::fs::{self, File};
use std::io::{Cursor, Read, Seek, SeekFrom};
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
        let path = std::env::temp_dir().join(format!("kp_reader_contract_{}_{}_{}", prefix, pid, seq));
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

fn assert_core_eq(lhs: &DetectionCore, rhs: &DetectionCore, ctx: &str) {
    assert_eq!(lhs.format_id, rhs.format_id, "format_id: {}", ctx);
    assert_eq!(lhs.category, rhs.category, "category: {}", ctx);
    assert_eq!(lhs.container_id, rhs.container_id, "container_id: {}", ctx);
    assert_eq!(
        lhs.identification, rhs.identification,
        "identification: {}",
        ctx
    );
    assert_eq!(lhs.verification, rhs.verification, "verification: {}", ctx);
    assert_eq!(lhs.inspection, rhs.inspection, "inspection: {}", ctx);
    assert_eq!(
        lhs.recommended_extension, rhs.recommended_extension,
        "recommended_extension: {}",
        ctx
    );
    assert_eq!(
        lhs.warning.map(|(c, _)| c),
        rhs.warning.map(|(c, _)| c),
        "warning code: {}",
        ctx
    );
}

#[test]
fn test_path_vs_reader_parity_and_extension_hint() {
    let fixtures = [
        ("fixtures/valid_png.png", Some("png")),
        ("fixtures/valid_pdf.pdf", Some("pdf")),
        ("fixtures/plain_zip.zip", Some("zip")),
        ("fixtures/true_docx.docx", Some("docx")),
        ("fixtures/true_doc.doc", Some("doc")),
        ("fixtures/real/sample.xlsx", Some("xlsx")),
        ("fixtures/real/sample.mp4", Some("mp4")),
        ("fixtures/real/sample.flac", Some("flac")),
        ("fixtures/real/sample.wav", Some("wav")),
        ("fixtures/empty_file.bin", Some("bin")),
        ("fixtures/truncated_zip.zip", Some("zip")),
        ("fixtures/fake_docx_zip.zip", Some("zip")),
        ("fixtures/fake_doc_cfb.doc", Some("doc")),
    ];

    for (rel, ext) in fixtures {
        let path = Path::new(rel);
        let default_opts = DetectOptions::default();
        let hinted_opts = DetectOptions {
            extension_hint: ext.map(|s| s.to_string()),
            ..DetectOptions::default()
        };

        let path_core = detect_path_core(path, &default_opts).expect("detect_path_core");

        let mut file_hinted = File::open(path).expect("open read-only file");
        let reader_hinted =
            detect_reader_core(&mut file_hinted, &hinted_opts).expect("detect_reader_core hinted");
        assert_core_eq(&path_core, &reader_hinted, rel);

        let mut file_no_hint = File::open(path).expect("open read-only file");
        let reader_no_hint =
            detect_reader_core(&mut file_no_hint, &default_opts).expect("detect_reader_core");
        assert_core_eq(&path_core, &reader_no_hint, rel);
    }

    // Explicit extension_hint on detect_path_core overrides path extension derivation.
    let override_opts = DetectOptions {
        extension_hint: Some("zip".to_string()),
        ..DetectOptions::default()
    };
    let path_override =
        detect_path_core(Path::new("fixtures/true_docx.docx"), &override_opts).unwrap();
    let mut f = File::open("fixtures/true_docx.docx").unwrap();
    let reader_override = detect_reader_core(&mut f, &override_opts).unwrap();
    assert_core_eq(&path_override, &reader_override, "explicit extension_hint");
    assert_eq!(path_override.format_id, Some("docx"));
    assert_eq!(path_override.verification, Verification::Structure);
}

#[test]
fn test_unicode_filenames_parity() {
    let tmp = TempDirGuard::new("unicode");
    let opts = DetectOptions::default();

    let docx_bytes = fs::read("fixtures/true_docx.docx").unwrap();
    let pdf_bytes = fs::read("fixtures/valid_pdf.pdf").unwrap();
    let zip_bytes = fs::read("fixtures/plain_zip.zip").unwrap();

    let cases: &[(&str, &[u8], Option<&str>, &str)] = &[
        ("测试文档_日本語_🚀.docx", &docx_bytes, Some("docx"), "docx"),
        ("résumé_ümlaut.pdf", &pdf_bytes, Some("pdf"), "pdf"),
        ("アーカイブ.zip", &zip_bytes, Some("zip"), "zip"),
        ("无后缀文件_αβγ", &docx_bytes, None, "docx"),
    ];

    for &(name, bytes, hint, expected_id) in cases {
        let p = tmp.write(name, bytes);
        let path_core = detect_path_core(&p, &opts).expect("unicode detect_path_core");
        assert_eq!(path_core.format_id, Some(expected_id), "{}", name);

        let mut f = File::open(&p).expect("open unicode file read-only");
        let reader_opts = DetectOptions {
            extension_hint: hint.map(|s| s.to_string()),
            ..DetectOptions::default()
        };
        let reader_core = detect_reader_core(&mut f, &reader_opts).expect("unicode reader");
        assert_core_eq(&path_core, &reader_core, name);
    }
}

#[test]
fn test_rejects_directory_and_non_regular_file() {
    let opts = DetectOptions::default();

    // Directory must return DetectError::NotRegularFile
    let err = detect_path_core(Path::new("fixtures"), &opts).unwrap_err();
    assert!(
        matches!(err, DetectError::NotRegularFile(_)),
        "expected NotRegularFile for directory, got {:?}",
        err
    );

    #[cfg(unix)]
    {
        // Character device /dev/null must return DetectError::NotRegularFile
        let dev_null = Path::new("/dev/null");
        if dev_null.exists() {
            let err = detect_path_core(dev_null, &opts).unwrap_err();
            assert!(
                matches!(err, DetectError::NotRegularFile(_)),
                "expected NotRegularFile for /dev/null, got {:?}",
                err
            );
        }
    }
}

#[test]
fn test_readonly_file_handle_and_reread_unchanged() {
    let opts = DetectOptions::default();

    for rel in [
        "fixtures/valid_png.png",
        "fixtures/valid_pdf.pdf",
        "fixtures/plain_zip.zip",
        "fixtures/true_docx.docx",
        "fixtures/true_doc.doc",
        "fixtures/empty_file.bin",
    ] {
        let original = fs::read(rel).unwrap();
        let mut file = File::open(rel).unwrap(); // read-only handle

        let core = detect_reader_core(&mut file, &opts).unwrap();
        assert_ne!(core.category, "");

        // Caller can seek back to start and re-read the entire file unchanged
        file.seek(SeekFrom::Start(0)).unwrap();
        let mut reread = Vec::new();
        file.read_to_end(&mut reread).unwrap();
        assert_eq!(reread, original, "re-read mismatch for {}", rel);
    }
}

#[test]
fn test_reader_initial_nonzero_and_post_call_cursor_positions() {
    let opts = DetectOptions::default();

    // 1. Post-call cursor position for signature & empty formats:
    //    `read_stream_header_and_rewind` reads initial window and seeks to SeekFrom::Start(0).
    for rel in [
        "fixtures/valid_png.png",
        "fixtures/valid_pdf.pdf",
        "fixtures/empty_file.bin",
        "fixtures/random_garbage.bin",
    ] {
        let mut file = File::open(rel).unwrap();
        let _ = detect_reader_core(&mut file, &opts).unwrap();
        let pos = file.stream_position().unwrap();
        assert_eq!(
            pos, 0,
            "expected post-call cursor at 0 for signature/empty/unknown {}, got {}",
            rel, pos
        );
    }

    // 2. Post-call cursor position for container formats (ZIP/DOCX/CFB):
    //    After header rewind to 0, container parsers seek/read into central directory / FAT
    //    and leave the cursor at a non-zero offset.
    for rel in [
        "fixtures/plain_zip.zip",
        "fixtures/true_docx.docx",
        "fixtures/true_doc.doc",
    ] {
        let mut file = File::open(rel).unwrap();
        let core = detect_reader_core(&mut file, &opts).unwrap();
        assert_eq!(core.identification, Identification::Format);
        let pos = file.stream_position().unwrap();
        assert!(
            pos > 0,
            "expected non-zero post-call cursor for container {}, got {}",
            rel,
            pos
        );
    }

    // 3. Initial non-zero reader position behavior:
    //    `read_stream_header_and_rewind` reads the initial header from the *current* cursor
    //    position, then rewinds via `SeekFrom::Start(0)`.
    //    3a. Valid PNG at offset 0, reader seeked to offset 8 -> header read from offset 8
    //        misses PNG signature -> Unknown, and cursor is rewound to 0.
    let png_bytes = fs::read("fixtures/valid_png.png").unwrap();
    let mut png_cursor = Cursor::new(png_bytes.as_slice());
    png_cursor.seek(SeekFrom::Start(8)).unwrap();
    let core_mid = detect_reader_core(&mut png_cursor, &opts).unwrap();
    assert_eq!(core_mid.identification, Identification::Unknown);
    assert_eq!(png_cursor.stream_position().unwrap(), 0);

    //    3b. 32 zero-bytes padding followed by valid PNG at offset 32, reader seeked to 32 ->
    //        header read from offset 32 matches PNG signature, and cursor is rewound to 0.
    let mut padded_png = vec![0u8; 32];
    padded_png.extend_from_slice(&png_bytes);
    let mut padded_png_cursor = Cursor::new(padded_png.as_slice());
    padded_png_cursor.seek(SeekFrom::Start(32)).unwrap();
    let core_padded_png = detect_reader_core(&mut padded_png_cursor, &opts).unwrap();
    assert_eq!(core_padded_png.format_id, Some("png"));
    assert_eq!(core_padded_png.identification, Identification::Format);
    assert_eq!(padded_png_cursor.stream_position().unwrap(), 0);

    //    3c. 32 zero-bytes padding followed by valid ZIP at offset 32, reader seeked to 32 ->
    //        initial header sees `PK\x03\x04` at offset 32, then rewinds to SeekFrom::Start(0),
    //        causing `detect_zip_ooxml` to parse from offset 0 (the zero padding) -> Limited/corrupt!
    //        This locks the exact baseline contract: callers must pass readers at offset 0.
    let zip_bytes = fs::read("fixtures/plain_zip.zip").unwrap();
    let mut padded_zip = vec![0u8; 32];
    padded_zip.extend_from_slice(&zip_bytes);
    let mut padded_zip_cursor = Cursor::new(padded_zip.as_slice());
    padded_zip_cursor.seek(SeekFrom::Start(32)).unwrap();
    let core_padded_zip = detect_reader_core(&mut padded_zip_cursor, &opts).unwrap();
    assert_eq!(core_padded_zip.container_id, Some("zip"));
    assert_eq!(core_padded_zip.inspection, Inspection::Limited);
    assert_eq!(
        core_padded_zip.warning.map(|(c, _)| c),
        Some("zip.truncated_or_corrupted")
    );
}
