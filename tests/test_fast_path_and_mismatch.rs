use kindprobe::budget::DetectOptions;
use kindprobe::{detect_bytes, detect_path, Identification};
use std::fs;
use std::path::Path;

#[test]
fn test_content_first_hits_on_real_fixtures() {
    let opts = DetectOptions::default();

    let cases = [
        ("fixtures/valid_png.png", "png"),
        ("fixtures/valid_pdf.pdf", "pdf"),
        ("fixtures/plain_zip.zip", "zip"),
        ("fixtures/true_docx.docx", "zip"),
        ("fixtures/true_doc.doc", "cfb"),
    ];

    for (file_path, expected_fid) in cases {
        let p = Path::new(file_path);
        let rep = detect_path(p, &opts).expect("detect_path should succeed");
        assert_eq!(rep.identification, Identification::Format);
        assert_eq!(rep.format_id.as_deref(), Some(expected_fid));

        let bytes = fs::read(p).expect("read fixture bytes");
        let rep_bytes = detect_bytes(&bytes, &opts).expect("detect_bytes should succeed");
        assert_eq!(rep_bytes.identification, Identification::Format);
        assert_eq!(rep_bytes.format_id.as_deref(), Some(expected_fid));
    }
}

#[test]
fn test_declarative_rules_and_formats() {
    let opts = DetectOptions::default();

    // 1. DuckDB (magic "DUCK" at offset 8, min_len 12)
    let mut duckdb_buf = vec![0u8; 1024];
    duckdb_buf[8..12].copy_from_slice(b"DUCK");
    let rep_duck = detect_bytes(&duckdb_buf, &opts).unwrap();
    assert_eq!(rep_duck.format_id.as_deref(), Some("duckdb"));

    // 2. FLAC
    let mut flac_buf = vec![0u8; 128];
    flac_buf[..4].copy_from_slice(b"fLaC");
    flac_buf[4] = 0x00;
    let rep_flac = detect_bytes(&flac_buf, &opts).unwrap();
    assert_eq!(rep_flac.format_id.as_deref(), Some("flac"));

    // 3. Text (collapsed from JSON)
    let json_bytes = b"{\"kind\": \"probe\", \"version\": 1}";
    let rep_json = detect_bytes(json_bytes, &opts).unwrap();
    assert_eq!(rep_json.format_id.as_deref(), Some("text"));

    // 4. ELF
    let mut elf_buf = vec![0u8; 128];
    elf_buf[..4].copy_from_slice(b"\x7fELF");
    elf_buf[4] = 2; // 64-bit
    elf_buf[5] = 1; // Little endian
    elf_buf[6] = 1; // Version 1
    let rep_elf = detect_bytes(&elf_buf, &opts).unwrap();
    assert_eq!(rep_elf.format_id.as_deref(), Some("elf"));
}

#[test]
fn test_adversarial_mismatch_content_priority() {
    let opts = DetectOptions::default();

    // 1. fixtures/mismatched_png.pdf (PNG content with .pdf extension)
    let p_png_as_pdf = Path::new("fixtures/mismatched_png.pdf");
    let rep1 = detect_path(p_png_as_pdf, &opts).expect("detect_path should succeed");
    assert_eq!(
        rep1.format_id.as_deref(),
        Some("png"),
        "Must detect real format as png"
    );

    // 2. fixtures/mismatched_doc.docx (CFB content with .docx extension)
    let p_doc_as_docx = Path::new("fixtures/mismatched_doc.docx");
    let rep2 = detect_path(p_doc_as_docx, &opts).expect("detect_path should succeed");
    assert_eq!(
        rep2.format_id.as_deref(),
        Some("cfb"),
        "Must detect real format as cfb"
    );

    // 3. PE executable
    let mut pe_buf = vec![0u8; 512];
    pe_buf[..2].copy_from_slice(b"MZ");
    pe_buf[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    pe_buf[0x80..0x84].copy_from_slice(b"PE\0\0");
    let rep3 = detect_bytes(&pe_buf, &opts).unwrap();
    assert_eq!(
        rep3.format_id.as_deref(),
        Some("pe"),
        "Must detect true PE format"
    );

    // 4. Plain ZIP
    let plain_zip = fs::read("fixtures/plain_zip.zip").unwrap();
    let rep4 = detect_bytes(&plain_zip, &opts).unwrap();
    assert_eq!(rep4.format_id.as_deref(), Some("zip"), "Must detect zip");

    // 5. Fake DOCX (missing [Content_Types].xml) -> valid ZIP container collapses to zip
    let fake_docx = fs::read("fixtures/fake_docx_zip.zip").unwrap();
    let rep5 = detect_bytes(&fake_docx, &opts).unwrap();
    assert_eq!(rep5.identification, Identification::Format);
    assert_eq!(rep5.format_id.as_deref(), Some("zip"));
    assert_eq!(rep5.container_id.as_deref(), Some("zip"));
}

#[test]
fn test_truncated_fallback() {
    let opts = DetectOptions::default();

    let p_trunc = Path::new("fixtures/truncated_png.png");
    let rep_trunc = detect_path(p_trunc, &opts).unwrap();
    assert!(rep_trunc
        .warnings
        .iter()
        .any(|w| w.code == "input.truncated"));

    let png_bytes = fs::read("fixtures/valid_png.png").unwrap();
    let rep = detect_bytes(&png_bytes, &opts).unwrap();
    assert_eq!(rep.format_id.as_deref(), Some("png"));
}

#[test]
fn test_content_priority_over_embedded_markers() {
    let opts = DetectOptions::default();

    // 1. Valid PNG containing "%PDF-" within first 1024 bytes
    let mut png_with_pdf = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x06\x00\x00\x00\x1f\x15\xc4\x89".to_vec();
    png_with_pdf.extend_from_slice(b"%PDF-1.7\n");
    let rep_png = detect_bytes(&png_with_pdf, &opts).unwrap();
    assert_eq!(rep_png.format_id.as_deref(), Some("png"));

    // 2. RTF must be detected as rtf, not text
    let rtf_bytes = br"{\rtf1\ansi\deff0{\fonttbl{\f0 Arial;}}hello}";
    let rep_rtf = detect_bytes(rtf_bytes, &opts).unwrap();
    assert_eq!(rep_rtf.format_id.as_deref(), Some("rtf"));

    // 3. VMDK text descriptor must be detected as vmdk, not text
    let vmdk_desc = b"# Disk DescriptorFile\nversion=1\n";
    let rep_vmdk = detect_bytes(vmdk_desc, &opts).unwrap();
    assert_eq!(rep_vmdk.format_id.as_deref(), Some("vmdk"));
}
