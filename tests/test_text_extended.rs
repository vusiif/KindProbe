use kindprobe::budget::DetectOptions;
use kindprobe::{detect_bytes, Identification, Inspection, Verification};

#[test]
fn test_detect_structured_and_plain_text_collapse() {
    let opts = DetectOptions::default();

    let mut json_with_bom = vec![0xEF, 0xBB, 0xBF];
    json_with_bom.extend_from_slice(b"   \n  {\"name\": \"kindprobe\", \"active\": true}\n");

    let mut utf16_le = vec![0xFF, 0xFE];
    for ch in "Hello UTF-16LE".encode_utf16() {
        utf16_le.extend_from_slice(&ch.to_le_bytes());
    }
    let mut utf16_be = vec![0xFE, 0xFF];
    for ch in "Hello UTF-16BE".encode_utf16() {
        utf16_be.extend_from_slice(&ch.to_be_bytes());
    }

    let cases: [(&str, &[u8]); 10] = [
        ("json_bom", &json_with_bom),
        ("json_arr", b"[1, 2, 3, {\"key\": \"value\"}]"),
        ("xml", b"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<root><item id=\"1\"/></root>"),
        ("html", b"<!DOCTYPE html>\n<html><head><title>KindProbe</title></head><body><h1>Hello</h1></body></html>"),
        ("yaml", b"---\nname: kindprobe\nversion: 1.0\nenabled: true\n"),
        ("toml", b"[package]\nname = \"kindprobe\"\nversion = \"0.1.0\"\nedition = \"2021\"\n"),
        ("csv", b"id,name,role\n1,Alice,Engineer\n2,Bob,Architect\n"),
        ("tsv", b"id\tname\trole\n1\tAlice\tEngineer\n2\tBob\tArchitect\n"),
        ("utf16_le", &utf16_le),
        ("utf16_be", &utf16_be),
    ];

    for (label, bytes) in cases {
        let rep = detect_bytes(bytes, &opts).expect(label);
        assert_eq!(rep.identification, Identification::Format, "{label}");
        assert_eq!(rep.format_id.as_deref(), Some("text"), "{label}");
        assert_eq!(rep.category, "text", "{label}");
        assert_eq!(rep.verification, Verification::Structure, "{label}");
        assert_eq!(rep.inspection, Inspection::Complete, "{label}");
        assert!(
            rep.evidence.iter().any(|e| e.code == "sig.text.plain"),
            "{label}"
        );
    }
}

#[test]
fn test_detect_plain_text() {
    let opts = DetectOptions::default();

    let plain = b"This is just a simple plain text message without any structured syntax.\nIt has multiple sentences.";
    let rep = detect_bytes(plain, &opts).expect("detect plain text");
    assert_eq!(rep.identification, Identification::Format);
    assert_eq!(rep.format_id.as_deref(), Some("text"));
    assert_eq!(rep.category, "text");
    assert_eq!(rep.verification, Verification::Structure);
    assert!(rep.evidence.iter().any(|e| e.code == "sig.text.plain"));
}

#[test]
fn test_binary_and_utf32_bom_not_falsely_detected_as_text() {
    let opts = DetectOptions::default();

    // Binary data with null bytes
    let bin = b"Some random ASCII looking prefix \x00\x01\x02\xFF\xFE other junk";
    let rep = detect_bytes(bin, &opts).expect("detect binary");
    assert_eq!(rep.identification, Identification::Unknown);
    assert!(rep.warnings.iter().any(|w| w.code == "format.unknown"));

    // UTF-32LE BOM (FF FE 00 00) must not match UTF-16LE text
    let utf32_le = [0xFF, 0xFE, 0x00, 0x00, b'A', 0x00, 0x00, 0x00];
    let rep_u32 = detect_bytes(&utf32_le, &opts).expect("detect utf32");
    assert_eq!(rep_u32.identification, Identification::Unknown);
}

#[test]
fn test_text_heuristic_and_short_pattern_false_positive_fixes() {
    let opts = DetectOptions::default();

    for sample in [
        b"# Build Guide\n\n```c\n#include <stdio.h>\n```\n".as_slice(),
        b"[TOC]\n\nSection overview without assignments\n".as_slice(),
        b"---\ntitle: Guide\n---\n\n# Heading\n\n```bash\necho ok\n```\n".as_slice(),
        b"<customRoot><child id=\"1\"/></customRoot>".as_slice(),
        b"S1: Introduction and overview of data\n".as_slice(),
        b"Create a new configuration file before starting.\n".as_slice(),
        b"MM: Meeting minutes and action items\n".as_slice(),
        b"BDD scenario description for authentication\n".as_slice(),
        b":User documentation notes on protocols\n".as_slice(),
        b"12345678LP plain ASCII content line\n".as_slice(),
        b"850ms latency observed in eu-west\n".as_slice(),
        b"ORC columnar storage overview notes\n".as_slice(),
        b":10:30 meeting scheduled with team\n".as_slice(),
        b"SMK toolkit documentation notes\n".as_slice(),
        b"$GPS_MODE=high precision config\n".as_slice(),
        b"BIKING trail route summary notes\n".as_slice(),
        b"GXT parser design documentation\n".as_slice(),
        b"%FS placeholder text note here\n".as_slice(),
        b"#define KINDPROBE_LIMIT 128\n#include <stdint.h>\nint add(int a, int b) { return a + b; }\n".as_slice(),
    ] {
        let rep = detect_bytes(sample, &opts).unwrap();
        assert_eq!(
            rep.format_id.as_deref(),
            Some("text"),
            "unexpected match for {:?}",
            std::str::from_utf8(sample)
        );
    }
}
