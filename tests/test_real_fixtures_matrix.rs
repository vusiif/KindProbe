use kindprobe::budget::DetectOptions;
use kindprobe::extension::compare_extension;
use kindprobe::{
    detect_bytes, detect_path, detect_reader, ExtensionStatus, Identification, Inspection,
    Verification,
};
use serde::Deserialize;
use std::collections::HashSet;
use std::ffi::OsStr;
use std::fs;
use std::io::Cursor;
use std::path::PathBuf;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

#[test]
fn test_real_fixtures_file_handle_matrix() {
    let opts = DetectOptions::default();
    let fixtures_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join("real");

    let matrix: &[(&str, &str, &str, Verification)] = &[
        ("sample.flv", "flv", "video", Verification::Signature),
        ("sample.amr", "amr", "audio", Verification::Signature),
        ("sample.ac3", "ac3", "audio", Verification::Signature),
        ("sample.caf", "caf", "audio", Verification::Signature),
        ("sample.drc", "drc", "video", Verification::Signature),
        ("sample.mng", "mng", "video", Verification::Signature),
        ("sample.xcf", "xcf", "image", Verification::Signature),
        ("sample.exr", "exr", "image", Verification::Signature),
        ("sample.fits", "fits", "image", Verification::Signature),
        ("sample.icns", "icns", "image", Verification::Signature),
        ("sample.jp2", "jp2", "image", Verification::Signature),
        ("sample.bpg", "bpg", "image", Verification::Signature),
        ("sample.pbm", "pbm", "image", Verification::Signature),
        ("sample.pgm", "pgm", "image", Verification::Signature),
        ("sample.ppm", "ppm", "image", Verification::Signature),
        ("sample.dcm", "dicom", "document", Verification::Signature),
        (
            "sample.ps",
            "postscript",
            "document",
            Verification::Signature,
        ),
        ("sample.rtf", "rtf", "document", Verification::Signature),
        ("sample.dwg", "dwg", "document", Verification::Signature),
        ("sample.cpio", "cpio", "archive", Verification::Signature),
        ("sample.lz", "lz", "archive", Verification::Signature),
        ("sample.cab", "cab", "archive", Verification::Signature),
        (
            "sample.sqlite3",
            "sqlite3",
            "database",
            Verification::Structure,
        ),
        ("sample.pcap", "pcap", "capture", Verification::Structure),
        (
            "sample.parquet",
            "parquet",
            "database",
            Verification::Structure,
        ),
        ("sample.xlsx", "xlsx", "document", Verification::Structure),
        ("sample.pptx", "pptx", "document", Verification::Structure),
        ("sample.wasm", "wasm", "executable", Verification::Structure),
        ("sample.elf", "elf", "executable", Verification::Structure),
        ("sample.exe", "pe", "executable", Verification::Structure),
        ("sample.webp", "webp", "image", Verification::Structure),
        ("sample.wav", "wav", "audio", Verification::Structure),
        ("sample.mp3", "mp3", "audio", Verification::Structure),
        ("sample.mp4", "mp4", "video", Verification::Structure),
        ("sample.flac", "flac", "audio", Verification::Structure),
        ("sample.ogg", "ogg", "audio", Verification::Structure),
        ("sample.woff2", "woff2", "font", Verification::Structure),
    ];

    for &(file_name, expected_fid, expected_cat, expected_verif) in matrix {
        let file_path = fixtures_dir.join(file_name);
        assert!(
            file_path.is_file(),
            "Fixture file not found: {:?}",
            file_path
        );

        // 1. End-to-end OS handle detection
        let rep = detect_path(&file_path, &opts)
            .unwrap_or_else(|e| panic!("Failed to detect path {:?}: {:?}", file_path, e));

        assert_eq!(
            rep.identification,
            Identification::Format,
            "Mismatch for {}",
            file_name
        );
        assert_eq!(
            rep.format_id.as_deref(),
            Some(expected_fid),
            "Format ID mismatch for {}",
            file_name
        );
        assert_eq!(
            rep.category, expected_cat,
            "Category mismatch for {}",
            file_name
        );
        assert_eq!(
            rep.verification, expected_verif,
            "Verification level mismatch for {}",
            file_name
        );

        // 2. Extension diagnosis with real file extension
        let ext = file_path.extension().unwrap_or_default();
        let match_status = compare_extension(&rep, Some(ext));
        assert_eq!(
            match_status,
            ExtensionStatus::Match,
            "Expected extension match for {}",
            file_name
        );

        // 3. Extension diagnosis with intentionally mismatched extension
        let mismatch_status = compare_extension(&rep, Some(OsStr::new("mismatched_xyz_ext_test")));
        assert_eq!(mismatch_status, ExtensionStatus::Unrecognized);

        let conflict_status = compare_extension(&rep, Some(OsStr::new("png")));
        if expected_fid != "png" {
            assert_eq!(conflict_status, ExtensionStatus::Mismatch);
        }
    }
}

#[derive(Deserialize)]
struct ExportedFixture {
    file: String,
    expected_format: String,
    expected_container: Option<String>,
    size_bytes: usize,
    sha256: String,
    exporter: String,
}

fn exported_fixtures_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/exported")
}

#[test]
fn test_exported_fixtures_across_detection_entry_points() {
    let dir = exported_fixtures_dir();
    let manifest = fs::read(dir.join("manifest.json")).expect("read exported fixture manifest");
    let fixtures: Vec<ExportedFixture> =
        serde_json::from_slice(&manifest).expect("parse exported fixture manifest");
    assert!(!fixtures.is_empty());

    let options = DetectOptions::default();
    let mut seen = HashSet::new();
    for fixture in &fixtures {
        let name = &fixture.file;
        assert!(seen.insert(name), "duplicate fixture: {name}");
        assert!(
            !fixture.exporter.trim().is_empty(),
            "missing exporter: {name}"
        );
        assert_eq!(fixture.sha256.len(), 64, "invalid digest length: {name}");
        assert!(
            fixture.sha256.bytes().all(|byte| byte.is_ascii_hexdigit()),
            "invalid digest: {name}"
        );

        let path = dir.join(name);
        let bytes = fs::read(&path).unwrap_or_else(|error| panic!("read {name}: {error}"));
        assert_eq!(bytes.len(), fixture.size_bytes, "size of {name}");
        let reports = [
            ("path", detect_path(&path, &options), ExtensionStatus::Match),
            (
                "bytes",
                detect_bytes(&bytes, &options),
                ExtensionStatus::Missing,
            ),
            (
                "reader",
                detect_reader(&mut Cursor::new(&bytes), &options),
                ExtensionStatus::Missing,
            ),
        ];

        for (source, result, extension_status) in reports {
            let report = result.unwrap_or_else(|error| panic!("{source} {name}: {error}"));
            assert_eq!(
                report.identification,
                Identification::Format,
                "{source} {name}"
            );
            assert_eq!(
                report.format_id.as_deref(),
                Some(fixture.expected_format.as_str()),
                "{source} {name}"
            );
            assert_eq!(
                report.container_id, fixture.expected_container,
                "{source} {name}"
            );
            assert_eq!(
                report.verification,
                Verification::Structure,
                "{source} {name}"
            );
            assert_eq!(report.inspection, Inspection::Complete, "{source} {name}");
            assert_eq!(report.extension_status, extension_status, "{source} {name}");
        }
    }
}

#[test]
fn test_exported_fixtures_batch_reports_keep_identity_with_modified_names() {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("current time after Unix epoch")
        .as_nanos();
    let temp =
        std::env::temp_dir().join(format!("kindprobe_exported_{}_{nonce}", std::process::id()));
    fs::create_dir(&temp).expect("create unique fixture directory");
    let wrong_extension = temp.join("note.docx");
    let no_extension = temp.join("image");
    let dir = exported_fixtures_dir();
    let result = (|| {
        fs::copy(dir.join("note.zip"), &wrong_extension)?;
        fs::copy(dir.join("image.png"), &no_extension)?;
        Command::new(env!("CARGO_BIN_EXE_kindprobe"))
            .arg("--jsonl-report")
            .args([&wrong_extension, &no_extension])
            .output()
    })();
    for file in [&wrong_extension, &no_extension] {
        if let Err(error) = fs::remove_file(file) {
            assert_eq!(error.kind(), std::io::ErrorKind::NotFound);
        }
    }
    fs::remove_dir(&temp).expect("remove fixture directory");

    let output = result.expect("run batch reports for renamed fixtures");
    assert_eq!(output.status.code(), Some(0));
    let rows: Vec<serde_json::Value> = std::str::from_utf8(&output.stdout)
        .expect("UTF-8 JSONL")
        .lines()
        .map(|line| serde_json::from_str(line).expect("JSONL report row"))
        .collect();
    let expected = [
        (wrong_extension, "zip", "mismatch"),
        (no_extension, "png", "missing"),
    ];
    assert_eq!(rows.len(), expected.len());
    for (row, (path, format, extension_status)) in rows.iter().zip(expected) {
        assert_eq!(row["path"].as_str(), Some(path.to_string_lossy().as_ref()));
        assert_eq!(row["status"], "ok");
        assert_eq!(row["report"]["format_id"], format);
        assert_eq!(row["report"]["extension_status"], extension_status);
    }
}
