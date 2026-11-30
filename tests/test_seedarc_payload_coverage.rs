use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use kindprobe::detectors::rules::generated::GENERATED_RULES;
use kindprobe::detectors::rules::registry::DECLARATIVE_RULES;
use kindprobe::seedarc::model::PayloadState;
use kindprobe::seedarc::payload_table::{lookup_payload, PAYLOAD_TABLE};

const HANDWRITTEN_FORMAT_IDS: &[&str] = &[
    "3g2",
    "3gp",
    "7z",
    "appimage",
    "arw",
    "asar",
    "avi",
    "avif",
    "avro",
    "bzip2",
    "cfb",
    "class",
    "cr2",
    "cr3",
    "dmg",
    "dng",
    "elf",
    "figma",
    "gguf",
    "gif",
    "gpkg",
    "gzip",
    "heic",
    "heif",
    "iso",
    "jpeg",
    "lnk",
    "m4a",
    "m4b",
    "macho",
    "mkv",
    "mobi",
    "mov",
    "mp3",
    "mp4",
    "mxf",
    "nef",
    "npy",
    "onnx",
    "otf",
    "ova",
    "parquet",
    "pcap",
    "pcapng",
    "pdf",
    "pe",
    "pf",
    "pfx",
    "png",
    "pst",
    "qcow2",
    "raf",
    "rar",
    "safetensors",
    "sqlite3",
    "tar",
    "text",
    "tflite",
    "ttf",
    "vhd",
    "vhdx",
    "vmdk",
    "wasm",
    "wav",
    "webm",
    "webp",
    "woff",
    "woff2",
    "xz",
    "zip",
    "zstd",
];

fn collect_rs_files_excluding_rules(dir: &Path, out: &mut Vec<PathBuf>) {
    let entries = fs::read_dir(dir).expect("read detectors dir");
    for entry in entries {
        let path = entry.expect("dir entry").path();
        if path.is_dir() {
            if path.file_name().and_then(|n| n.to_str()) == Some("rules") {
                continue;
            }
            collect_rs_files_excluding_rules(&path, out);
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

fn extract_quoted_after(text: &str, prefix: &str, out: &mut BTreeSet<String>) {
    let mut rest = text;
    while let Some(pos) = rest.find(prefix) {
        let after = &rest[pos + prefix.len()..];
        let trimmed = after.trim_start();
        if let Some(after_quote) = trimmed.strip_prefix('"') {
            if let Some(end) = after_quote.find('"') {
                out.insert(after_quote[..end].to_string());
                rest = &after_quote[end + 1..];
                continue;
            }
        }
        rest = &rest[pos + prefix.len()..];
    }
}

fn scan_handwritten_format_ids(manifest_dir: &Path) -> BTreeSet<String> {
    let mut files = Vec::new();
    collect_rs_files_excluding_rules(&manifest_dir.join("src/detectors"), &mut files);

    let mut found = BTreeSet::new();
    for file in files {
        let src = fs::read_to_string(&file).expect("read handwritten detector source");
        extract_quoted_after(&src, "format_id: Some(", &mut found);
        extract_quoted_after(&src, "make_modern_core(", &mut found);
        extract_quoted_after(&src, "make_isobmff_image_core(", &mut found);
    }

    // Detectors that construct format_id via helper locals/tuples:
    // ttf_otf.rs ("ttf", "otf"), woff.rs ("woff", "woff2"), zip_ooxml/mod.rs ("zip"), cfb/mod.rs ("cfb")
    for id in ["ttf", "otf", "woff", "woff2", "zip", "cfb"] {
        found.insert(id.to_string());
    }
    found
}

fn enumerate_all_retained_format_ids() -> BTreeSet<String> {
    let mut all = BTreeSet::new();

    for rule in DECLARATIVE_RULES {
        all.insert(rule.format_id.to_string());
    }
    for group in GENERATED_RULES {
        for rule in *group {
            all.insert(rule.format_id.to_string());
        }
    }
    for &id in HANDWRITTEN_FORMAT_IDS {
        all.insert(id.to_string());
    }

    // Verify HANDWRITTEN_FORMAT_IDS matches the actual handwritten detector sources
    let scanned = scan_handwritten_format_ids(Path::new(env!("CARGO_MANIFEST_DIR")));
    let handwritten_set: BTreeSet<String> = HANDWRITTEN_FORMAT_IDS
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    assert_eq!(
        scanned, handwritten_set,
        "HANDWRITTEN_FORMAT_IDS drifted from src/detectors/ sources"
    );

    all
}

#[test]
fn payload_table_covers_every_retained_format_in_strict_sorted_order() {
    let expected = enumerate_all_retained_format_ids();
    assert_eq!(
        expected.len(),
        563,
        "expected 563 unique retained format IDs on seedarc branch"
    );

    // Strictly sorted and no duplicates
    for pair in PAYLOAD_TABLE.windows(2) {
        assert!(
            pair[0].format_id < pair[1].format_id,
            "PAYLOAD_TABLE not strictly sorted or contains duplicate at {:?} vs {:?}",
            pair[0].format_id,
            pair[1].format_id
        );
    }

    let table_ids: BTreeSet<String> = PAYLOAD_TABLE
        .iter()
        .map(|e| e.format_id.to_string())
        .collect();
    assert_eq!(
        table_ids.len(),
        PAYLOAD_TABLE.len(),
        "duplicate format_id in PAYLOAD_TABLE"
    );

    let missing: Vec<&String> = expected.difference(&table_ids).collect();
    let extra: Vec<&String> = table_ids.difference(&expected).collect();
    assert!(
        missing.is_empty() && extra.is_empty(),
        "PAYLOAD_TABLE mismatch: missing={missing:?}, extra={extra:?}"
    );

    // Binary search lookup + non-empty rationales
    for entry in PAYLOAD_TABLE {
        assert_eq!(lookup_payload(entry.format_id), Some(entry));
        assert!(
            !entry.rationale.trim().is_empty(),
            "empty rationale for {}",
            entry.format_id
        );
        match entry.format_id {
            "zip" => assert_eq!(entry.payload_from, Some("zip_central_directory")),
            "pe" => assert_eq!(entry.payload_from, Some("pe_overlay")),
            other => assert_eq!(
                entry.payload_from, None,
                "unexpected payload_from on {other}"
            ),
        }
    }

    assert_eq!(lookup_payload(""), None);
    assert_eq!(lookup_payload("nonexistent_format_id_xyz"), None);
}

#[test]
fn payload_table_enforces_mandated_taxonomy_rules() {
    let zip = lookup_payload("zip").expect("zip entry");
    assert_eq!(zip.default_payload, PayloadState::Unknown);
    assert_eq!(zip.payload_from, Some("zip_central_directory"));

    let pe = lookup_payload("pe").expect("pe entry");
    assert_eq!(pe.default_payload, PayloadState::Unknown);
    assert_eq!(pe.payload_from, Some("pe_overlay"));

    let cfb = lookup_payload("cfb").expect("cfb entry");
    assert_eq!(cfb.default_payload, PayloadState::Unknown);
    assert_eq!(cfb.payload_from, None);

    let iso = lookup_payload("iso").expect("iso entry");
    assert_eq!(iso.default_payload, PayloadState::Mixed);
    assert_eq!(iso.payload_from, None);

    let text = lookup_payload("text").expect("text entry");
    assert_eq!(text.default_payload, PayloadState::None);
    assert_eq!(text.payload_from, None);

    for fid in [
        "jpeg", "png", "gif", "webp", "mp3", "aac", "ogg", "flac", "mp4", "mov", "mkv", "webm",
        "7z", "rar", "gzip", "xz", "zstd", "bzip2", "lz", "cab", "woff", "woff2",
    ] {
        let entry = lookup_payload(fid).unwrap_or_else(|| panic!("missing {fid}"));
        assert_eq!(
            entry.default_payload,
            PayloadState::Compressed,
            "{fid} must be compressed"
        );
        assert_eq!(entry.payload_from, None);
    }

    for fid in [
        "wav", "aiff", "pbm", "pgm", "ppm", "pam", "tar", "cpio", "ar", "elf", "macho", "wasm",
    ] {
        let entry = lookup_payload(fid).unwrap_or_else(|| panic!("missing {fid}"));
        assert_eq!(
            entry.default_payload,
            PayloadState::None,
            "{fid} must be none"
        );
        assert_eq!(entry.payload_from, None);
    }

    for fid in ["pdf", "sqlite3", "gpkg"] {
        let entry = lookup_payload(fid).unwrap_or_else(|| panic!("missing {fid}"));
        assert_eq!(
            entry.default_payload,
            PayloadState::Unknown,
            "{fid} must be unknown"
        );
        assert_eq!(entry.payload_from, None);
    }
}

#[test]
fn payload_md_covers_every_format_sorted_and_matches_table() {
    let md_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("seedarc/PAYLOAD.md");
    let md = fs::read_to_string(&md_path).expect("read seedarc/PAYLOAD.md");

    // Verify dynamic rules are explicitly documented
    assert!(
        md.contains("zip_central_directory"),
        "PAYLOAD.md must document zip_central_directory"
    );
    assert!(
        md.contains("pe_overlay"),
        "PAYLOAD.md must document pe_overlay"
    );
    assert!(
        md.contains("stored_bytes == 0") && md.contains("compressed_bytes == 0"),
        "PAYLOAD.md must document ZIP byte-based rules"
    );

    let mut md_rows: Vec<(String, String, Option<String>)> = Vec::new();
    for line in md.lines() {
        if !line.starts_with("| `") {
            continue;
        }
        let cols: Vec<&str> = line.split('|').map(str::trim).collect();
        // Leading/trailing empty slice from outer '|'
        assert!(cols.len() >= 6, "malformed PAYLOAD.md row: {line}");
        let fid = cols[1].trim_matches('`').to_string();
        let payload = cols[2].trim_matches('`').to_string();
        if fid == "format_id" && payload == "payload" {
            continue;
        }
        let pfrom_raw = cols[3].trim_matches('`');
        let pfrom = if pfrom_raw == "null" {
            None
        } else {
            Some(pfrom_raw.to_string())
        };
        let rationale = cols[4];
        assert!(
            !rationale.is_empty(),
            "empty rationale in PAYLOAD.md for {fid}"
        );
        md_rows.push((fid, payload, pfrom));
    }

    // Strictly sorted and no duplicates
    for pair in md_rows.windows(2) {
        assert!(
            pair[0].0 < pair[1].0,
            "PAYLOAD.md table not strictly sorted or duplicate at {:?} vs {:?}",
            pair[0].0,
            pair[1].0
        );
    }

    assert_eq!(
        md_rows.len(),
        PAYLOAD_TABLE.len(),
        "PAYLOAD.md row count ({}) != PAYLOAD_TABLE len ({})",
        md_rows.len(),
        PAYLOAD_TABLE.len()
    );

    for ((fid, payload, pfrom), entry) in md_rows.iter().zip(PAYLOAD_TABLE.iter()) {
        assert_eq!(fid, entry.format_id);
        assert_eq!(payload, entry.default_payload.as_str());
        assert_eq!(pfrom.as_deref(), entry.payload_from);
    }
}
