use kindprobe::budget::DetectOptions;
use kindprobe::{
    detect_bytes, detect_bytes_core, detect_reader_core, Identification, Inspection, Verification,
};
use std::io::Cursor;

#[test]
fn test_fast_path_does_not_preempt_modern_binary_or_tiff() {
    // 1. CR2 with .tif extension must still detect as cr2.
    let mut cr2 = vec![0u8; 32];
    cr2[0..4].copy_from_slice(b"II*\0");
    cr2[4..8].copy_from_slice(&16u32.to_le_bytes());
    cr2[8..10].copy_from_slice(b"CR");
    cr2[10] = 2;
    let tif_opts = DetectOptions {
        extension_hint: Some("tif".to_string()),
        ..DetectOptions::default()
    };
    let rep_cr2 = detect_bytes(&cr2, &tif_opts).expect("detect cr2 with .tif");
    assert_eq!(rep_cr2.format_id.as_deref(), Some("cr2"));
    assert_eq!(
        detect_bytes_core(&cr2, &tif_opts).unwrap().format_id,
        Some("cr2")
    );

    // 2. NEF with .tif extension must still detect as nef.
    let mut nef = vec![0u8; 128];
    nef[0..4].copy_from_slice(b"II*\0");
    nef[4..8].copy_from_slice(&8u32.to_le_bytes());
    nef[16..33].copy_from_slice(b"NIKON CORPORATION");
    let rep_nef = detect_bytes(&nef, &tif_opts).expect("detect nef with .tif");
    assert_eq!(rep_nef.format_id.as_deref(), Some("nef"));

    // 3. DNG with .tif extension must still detect as dng.
    let mut dng = vec![0u8; 128];
    dng[0..4].copy_from_slice(b"II*\0");
    dng[4..8].copy_from_slice(&8u32.to_le_bytes());
    dng[16..25].copy_from_slice(b"Adobe DNG");
    let rep_dng = detect_bytes(&dng, &tif_opts).expect("detect dng with .tif");
    assert_eq!(rep_dng.format_id.as_deref(), Some("dng"));

    // 4. AppImage with .elf extension must still detect as appimage.
    let mut appimage = vec![0u8; 64];
    appimage[0..4].copy_from_slice(b"\x7FELF");
    appimage[4] = 2;
    appimage[5] = 1;
    appimage[6] = 1;
    appimage[8..11].copy_from_slice(b"AI\x02");
    let elf_opts = DetectOptions {
        extension_hint: Some("elf".to_string()),
        ..DetectOptions::default()
    };
    let rep_appimage = detect_bytes(&appimage, &elf_opts).expect("detect appimage with .elf");
    assert_eq!(rep_appimage.format_id.as_deref(), Some("appimage"));

    // 5. TIFF BE with .3ds extension must detect as tiff, not 3ds.
    let mut tiff_be = vec![0u8; 16];
    tiff_be[0..4].copy_from_slice(b"MM\0*");
    tiff_be[4..8].copy_from_slice(&8u32.to_be_bytes());
    let ds_opts = DetectOptions {
        extension_hint: Some("3ds".to_string()),
        ..DetectOptions::default()
    };
    let rep_tiff_be = detect_bytes(&tiff_be, &ds_opts).expect("detect tiff be with .3ds");
    assert_eq!(rep_tiff_be.format_id.as_deref(), Some("tiff"));

    // 6. BigTIFF BE and CRW BE must not match the 2-byte MM 3ds rule directly.
    let mut bigtiff_be = vec![0u8; 16];
    bigtiff_be[0..4].copy_from_slice(b"MM\0+");
    bigtiff_be[4..6].copy_from_slice(&8u16.to_be_bytes());
    assert_ne!(
        detect_bytes(&bigtiff_be, &ds_opts)
            .unwrap()
            .format_id
            .as_deref(),
        Some("3ds")
    );
    let mut crw_be = vec![0u8; 16];
    crw_be[0..14].copy_from_slice(b"MM\x00\x00\x00\x1aHEAPCCDR");
    assert_eq!(
        detect_bytes(&crw_be, &ds_opts)
            .unwrap()
            .format_id
            .as_deref(),
        Some("crw")
    );
}

#[test]
fn test_text_json_yaml_diff_and_shebang_fixes() {
    let opts = DetectOptions::default();

    // Timestamped log line must NOT be detected as json.
    let log_line = b"[2026-12-29 12:00:00] INFO service started\n";
    let rep_log = detect_bytes(log_line, &opts).expect("detect log line");
    assert_ne!(rep_log.format_id.as_deref(), Some("json"));
    assert_eq!(rep_log.format_id.as_deref(), Some("txt"));

    // Valid JSON containing "/*" inside a string must remain json (not json5).
    let json_glob = br#"{"include": ["src/*"], "url": "https://example.com"}"#;
    let rep_json = detect_bytes(json_glob, &opts).expect("detect json with glob");
    assert_eq!(rep_json.format_id.as_deref(), Some("json"));

    // Real JSON5 comment outside strings must still detect as json5.
    let json5 = b"{\n  // comment\n  \"a\": 1\n}\n";
    assert_eq!(
        detect_bytes(json5, &opts).unwrap().format_id.as_deref(),
        Some("json5")
    );

    // Unified diff starting with "--- a/" must detect as diff, not yaml.
    let diff = b"--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1,2 +1,2 @@\n-old\n+new\n";
    let rep_diff = detect_bytes(diff, &opts).expect("detect unified diff");
    assert_ne!(rep_diff.format_id.as_deref(), Some("yaml"));
    assert_eq!(rep_diff.format_id.as_deref(), Some("diff"));

    // Bare "---" divider text must not match yaml.
    let divider = b"---\nJust plain notes after a separator line.\n";
    assert_ne!(
        detect_bytes(divider, &opts).unwrap().format_id.as_deref(),
        Some("yaml")
    );

    // Shebang parsing must not match substring "sh".
    let node_path = b"#!/usr/share/nodejs/node\nconsole.log('hi');\n";
    let rep_node = detect_bytes(node_path, &opts).expect("detect node shebang");
    assert_eq!(rep_node.format_id.as_deref(), Some("js"));
    assert_eq!(rep_node.verification, Verification::Signature);

    for other_shell in [
        b"#!/usr/bin/env fish\necho hi\n".as_slice(),
        b"#!/bin/csh\necho hi\n".as_slice(),
        b"#!/usr/bin/wish\nputs hi\n".as_slice(),
        b"#!/usr/bin/env powershell\nWrite-Host hi\n".as_slice(),
    ] {
        let rep = detect_bytes(other_shell, &opts).expect("detect non-sh shebang");
        assert_ne!(
            rep.format_id.as_deref(),
            Some("sh"),
            "unexpected sh match for {:?}",
            String::from_utf8_lossy(other_shell)
        );
    }
}

#[test]
fn test_apple_truetype_draco_and_aac_validator() {
    let opts = DetectOptions::default();

    // Apple TrueType ("true") font with 12-byte offset table.
    let mut apple_ttf = vec![0u8; 32];
    apple_ttf[0..4].copy_from_slice(b"true");
    apple_ttf[4..6].copy_from_slice(&12u16.to_be_bytes());
    let rep_ttf = detect_bytes(&apple_ttf, &opts).expect("detect apple ttf");
    assert_eq!(rep_ttf.format_id.as_deref(), Some("ttf"));
    assert_eq!(rep_ttf.category, "font");
    assert_eq!(rep_ttf.verification, Verification::Structure);

    // Short text starting with "true" must not falsely match ttf.
    let true_txt = b"true\n";
    assert_ne!(
        detect_bytes(true_txt, &opts).unwrap().format_id.as_deref(),
        Some("ttf")
    );

    // Draco encoder_method = 2 (POINT_CLOUD_KD_TREE_ENCODING) must be accepted.
    let draco_kd = b"DRACO\x02\x02\x00\x02\x00\xAA\xBB";
    let rep_draco = detect_bytes(draco_kd, &opts).expect("detect draco kd-tree");
    assert_eq!(rep_draco.format_id.as_deref(), Some("draco"));

    // AAC ADTS with reserved sample rate index (15) must be rejected.
    let invalid_aac_sr = [0xFF, 0xF1, 0x3C, 0x80, 0x00, 0x00, 0x00];
    assert_ne!(
        detect_bytes(&invalid_aac_sr, &opts)
            .unwrap()
            .format_id
            .as_deref(),
        Some("aac")
    );

    // AAC ADTS with impossible frame_length = 3 must be rejected.
    let invalid_aac_len = [0xFF, 0xF1, 0x4C, 0x80, 0x00, 0x60, 0x00];
    assert_ne!(
        detect_bytes(&invalid_aac_len, &opts)
            .unwrap()
            .format_id
            .as_deref(),
        Some("aac")
    );
}

#[test]
fn test_detect_reader_core_preserves_budget_warning_over_format_unknown() {
    let mut data = vec![0x00u8; 2048];
    data[0..4].copy_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
    let mut cursor = Cursor::new(data);
    let opts = DetectOptions {
        initial_window_size: 1024,
        max_source_bytes_read: 512,
        ..DetectOptions::default()
    };
    let core = detect_reader_core(&mut cursor, &opts).expect("detect_reader_core");
    assert_eq!(core.identification, Identification::Unknown);
    assert_eq!(core.inspection, Inspection::Limited);
    assert_eq!(
        core.warning.map(|(code, _)| code),
        Some("budget.source_read_exceeded")
    );
}

#[test]
fn test_track3_core_detector_and_cli_edge_cases() {
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use kindprobe::{detect_reader, DetectionCore, ExtensionStatus};
    use std::io::Write;
    use std::process::Command;

    // 1. initial_window_size == 0 on non-empty reader must NOT falsely report input.empty
    let zero_win = DetectOptions {
        initial_window_size: 0,
        ..DetectOptions::default()
    };
    let mut non_empty = Cursor::new(b"hello world".as_slice());
    let rep_ne = detect_reader(&mut non_empty, &zero_win).expect("detect non-empty zero win");
    assert!(
        !rep_ne.warnings.iter().any(|w| w.code == "input.empty"),
        "non-empty input with initial_window_size=0 must not report input.empty"
    );
    let mut truly_empty = Cursor::new(b"".as_slice());
    let rep_em = detect_reader(&mut truly_empty, &zero_win).expect("detect empty zero win");
    assert!(rep_em.warnings.iter().any(|w| w.code == "input.empty"));

    // 2. DetectionCore::from_report must preserve recommended_extension = None
    let mut rep_no_ext =
        DetectionCore::unknown().to_report(Default::default(), ExtensionStatus::Undetermined);
    rep_no_ext.identification = Identification::Format;
    rep_no_ext.format_id = Some("png".to_string());
    rep_no_ext.recommended_extension = None;
    let core_no_ext = DetectionCore::from_report(&rep_no_ext);
    assert_eq!(core_no_ext.recommended_extension, None);

    // 3. CRX hinted vs unhinted parity: valid v3 succeeds with Structure, invalid version rejected
    let opts = DetectOptions::default();
    let crx_v3 = b"Cr24\x03\x00\x00\x00\x10\x00\x00\x00payload";
    let rep_crx_plain = detect_bytes(crx_v3, &opts).expect("crx plain");
    let mut crx_hinted = opts.clone();
    crx_hinted.extension_hint = Some("crx".to_string());
    let rep_crx_hint = detect_bytes(crx_v3, &crx_hinted).expect("crx hinted");
    assert_eq!(rep_crx_plain.format_id.as_deref(), Some("crx"));
    assert_eq!(rep_crx_plain.verification, Verification::Structure);
    assert_eq!(rep_crx_hint.format_id, rep_crx_plain.format_id);
    assert_eq!(rep_crx_hint.verification, rep_crx_plain.verification);

    let crx_bad_ver = b"Cr24\x99\x00\x00\x00\x10\x00\x00\x00payload";
    assert_ne!(
        detect_bytes(crx_bad_ver, &opts)
            .expect("crx bad ver")
            .format_id
            .as_deref(),
        Some("crx")
    );

    // 4. 2-byte ASCII "M<" and "\n\r" must NOT falsely report truncated pcap
    for sample in [b"M<".as_slice(), b"\n\r".as_slice()] {
        let rep = detect_bytes(sample, &opts).expect("2-byte ascii");
        assert!(
            !rep.candidates
                .as_deref()
                .unwrap_or(&[])
                .iter()
                .any(|c| c == "pcap"),
            "2-byte {:?} should not suggest truncated pcap",
            sample
        );
    }

    // 5. Gzipped plain text starting with "<svga" must stay plain gzip, not svgz
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(b"<svga mode=1024x768> not an svg image")
        .unwrap();
    let gz_not_svg = enc.finish().unwrap();
    let rep_gz = detect_bytes(&gz_not_svg, &opts).expect("detect gz non-svg");
    assert_eq!(rep_gz.format_id.as_deref(), Some("gzip"));

    // 6. CLI accepts --jobs=2 and -j2 shorthand
    let bin = env!("CARGO_BIN_EXE_kindprobe");
    for flag in ["--jobs=2", "-j2"] {
        let out = Command::new(bin)
            .args(["--jsonl", flag, "fixtures/valid_png.png"])
            .output()
            .expect("run kindprobe with jobs flag");
        assert!(
            out.status.success(),
            "flag {flag} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}
