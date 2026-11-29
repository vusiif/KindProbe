use kindprobe::budget::DetectOptions;
use kindprobe::{detect_bytes, detect_bytes_core, Identification};
use std::io::Cursor;

fn assert_both_paths(data: &[u8], expected_fmt: &str) {
    let opts = DetectOptions::default();
    let rep = detect_bytes(data, &opts).expect("detect_bytes");
    let core = detect_bytes_core(data, &opts).expect("detect_bytes_core");
    assert_eq!(
        rep.identification,
        Identification::Format,
        "fmt={}",
        expected_fmt
    );
    assert_eq!(rep.format_id.as_deref(), Some(expected_fmt));
    assert_eq!(core.format_id, Some(expected_fmt));
    assert_eq!(core.identification, Identification::Format);
}

#[test]
fn test_modern_isobmff_images_avif_heic_heif() {
    let avif = b"\x00\x00\x00\x18ftypavif\x00\x00\x00\x00avifmif1miaf";
    let heic = b"\x00\x00\x00\x18ftypheic\x00\x00\x00\x00mif1heic";
    let heif = b"\x00\x00\x00\x18ftypmif1\x00\x00\x00\x00mif1heic";

    assert_both_paths(avif, "avif");
    assert_both_paths(heic, "heic");
    assert_both_paths(heif, "heif");
    assert_both_paths(b"\x00\x00\x00\x18ftypM4B \x00\x00\x00\x00M4B ", "m4b");
    assert_both_paths(b"\x00\x00\x00\x18ftyp3gp5\x00\x00\x00\x003gp5", "3gp");
    assert_both_paths(b"\x00\x00\x00\x18ftyp3g2a\x00\x00\x00\x003g2a", "3g2");
    assert_both_paths(b"\x00\x00\x00\x18ftypcrx \x00\x00\x00\x00crx ", "cr3");
}

#[test]
fn test_active_raw_scientific_asar_ova_and_npz() {
    let mut raf = b"FUJIFILMCCD-RAW ".to_vec();
    raf.extend_from_slice(&[0u8; 16]);
    assert_both_paths(&raf, "raf");

    let cr2 = b"II*\x00\x10\x00\x00\x00CR\x02\x00\x00\x00\x00\x00";
    assert_both_paths(cr2, "cr2");

    let npy = b"\x93NUMPY\x01\x00\x10\x00{'descr':'<f4'}";
    assert_both_paths(npy, "npy");

    let mut asar = Vec::new();
    asar.extend_from_slice(&4u32.to_le_bytes());
    asar.extend_from_slice(&40u32.to_le_bytes());
    asar.extend_from_slice(&36u32.to_le_bytes());
    asar.extend_from_slice(&32u32.to_le_bytes());
    asar.extend_from_slice(br#"{"files":{"app.js":{}}}"#);
    assert_both_paths(&asar, "asar");

    // OVA (POSIX TAR with .ovf first entry)
    let mut ova = vec![0u8; 512];
    let ovf_name = b"vm.ovf";
    ova[..ovf_name.len()].copy_from_slice(ovf_name);
    ova[257..263].copy_from_slice(b"ustar\0");
    assert_both_paths(&ova, "ova");
}

#[test]
fn test_modern_binary_formats_expanded() {
    let mut appimage = vec![0u8; 64];
    appimage[0..4].copy_from_slice(b"\x7FELF");
    appimage[8..11].copy_from_slice(b"AI\x02");
    assert_both_paths(&appimage, "appimage");

    // DMG 512-byte koly trailer
    let mut dmg = vec![0u8; 1024];
    let t_off = dmg.len() - 512;
    dmg[t_off..t_off + 4].copy_from_slice(b"koly");
    dmg[t_off + 4..t_off + 8].copy_from_slice(&4u32.to_be_bytes());
    assert_both_paths(&dmg, "dmg");
    let mut cur = Cursor::new(dmg);
    let rep_reader =
        kindprobe::detect_reader(&mut cur, &DetectOptions::default()).expect("dmg reader");
    assert_eq!(rep_reader.format_id.as_deref(), Some("dmg"));

    let mut nef = b"II*\x00\x08\x00\x00\x00\x00\x00\x00\x00".to_vec();
    nef.extend_from_slice(b"NIKON CORPORATION\x00NIKON D850");
    assert_both_paths(&nef, "nef");

    let mut arw = b"II*\x00\x08\x00\x00\x00\x00\x00\x00\x00".to_vec();
    arw.extend_from_slice(b"SONY\x00ILCE-7M4");
    assert_both_paths(&arw, "arw");

    let mut dng = b"II*\x00\x08\x00\x00\x00\x00\x00\x00\x00".to_vec();
    dng.extend_from_slice(b"Adobe DNG Converter");
    assert_both_paths(&dng, "dng");

    let mut onnx = vec![0x08, 0x09, 0x12, 0x07];
    onnx.extend_from_slice(b"pytorch");
    onnx.extend_from_slice(b"\x1a\x04onnx\x00\x00\x00\x00");
    assert_both_paths(&onnx, "onnx");

    let lnk = b"\x4C\x00\x00\x00\x01\x14\x02\x00\x00\x00\x00\x00\xC0\x00\x00\x00\x00\x00\x00\x46\x00\x00\x00\x00";
    assert_both_paths(lnk, "lnk");

    let mxf = b"\x06\x0E\x2B\x34\x02\x05\x01\x01\x0D\x01\x02\x01\x01\x02\x04\x00";
    assert_both_paths(mxf, "mxf");

    assert_both_paths(b"MAM\x04\x00\x10\x00\x00\x00\x00\x00\x00", "pf");
    assert_both_paths(b"Cr24\x03\x00\x00\x00\x10\x00\x00\x00", "crx");
    assert_both_paths(
        b"\x30\x82\x01\x00\x02\x01\x03\x30\x82\x00\x80\x06\x09\x2A\x86\x48\x86\xF7\x0D\x01\x07\x01\x00\x00",
        "pfx",
    );
    assert_both_paths(b"fig-kiwi\x00\x00\x00\x01\x00\x00\x00\x00", "figma");
}

#[test]
fn test_modern_ai_models_and_pst() {
    // GGUF v3
    let mut gguf = Vec::new();
    gguf.extend_from_slice(b"GGUF");
    gguf.extend_from_slice(&3u32.to_le_bytes());
    gguf.extend_from_slice(&[0u8; 16]);
    assert_both_paths(&gguf, "gguf");

    // Safetensors
    let header_json = br#"{"__metadata__":{"format":"pt"},"weight":{"dtype":"F16","shape":[4,4],"data_offsets":[0,32]}}"#;
    let mut safetensors = Vec::new();
    safetensors.extend_from_slice(&(header_json.len() as u64).to_le_bytes());
    safetensors.extend_from_slice(header_json);
    safetensors.extend_from_slice(&[0u8; 32]);
    assert_both_paths(&safetensors, "safetensors");

    // TFLite (FlatBuffer file_identifier "TFL3" at offset 4)
    let tflite = b"\x1c\x00\x00\x00TFL3\x00\x00\x00\x00\x00\x00";
    assert_both_paths(tflite, "tflite");

    // Outlook PST / OST
    let pst = b"!BDN\x00\x00\x00\x00SM\x13\x00\x01\x01\x00\x00";
    assert_both_paths(pst, "pst");
}

#[test]
fn test_modern_text_formats_collapse() {
    // UTF-16 LE BOM plain text
    let mut utf16_txt = vec![0xFF, 0xFE];
    for unit in "Hello UTF-16 World\r\nLine 2\r\n".encode_utf16() {
        utf16_txt.extend_from_slice(&unit.to_le_bytes());
    }
    assert_both_paths(&utf16_txt, "text");

    // UTF-16 LE BOM Windows .reg
    let mut utf16_reg = vec![0xFF, 0xFE];
    for unit in
        "Windows Registry Editor Version 5.00\r\n\r\n[HKEY_CURRENT_USER\\Software\\KindProbe]\r\n"
            .encode_utf16()
    {
        utf16_reg.extend_from_slice(&unit.to_le_bytes());
    }
    assert_both_paths(&utf16_reg, "text");

    let text_samples: [&[u8]; 12] = [
        b"<template><div>{{ msg }}</div></template>\n<script setup>\nconst msg = 'hi';\n</script>\n",
        b"cmake_minimum_required(VERSION 3.20)\nproject(kindprobe LANGUAGES CXX)\n",
        b"From: alice@example.com\r\nTo: bob@example.com\r\nSubject: Hello KindProbe\r\n\r\nBody.\r\n",
        b"; Application configuration\n[database]\nhost = 127.0.0.1\nport = 5432\n",
        b"# Build stage\nFROM rust:1.85-alpine\nWORKDIR /app\nRUN cargo build --release\n",
        b"body {\n  margin: 0;\n  padding: 16px;\n  display: flex;\n}\n",
        b"{\"id\":1,\"ok\":true}\n{\"id\":2,\"ok\":false}\n",
        b"{\"version\":4,\"terraform_version\":\"1.8.0\",\"resources\":[]}",
        b"@startuml\nAlice -> Bob: Hello\n@enduml\n",
        b"{\n  // JSON5 config\n  name: 'kindprobe',\n  enabled: true,\n}\n",
        b"local function greet(name)\n  print('hi ' .. name)\nend\n",
        b"using System;\nnamespace Demo {\n  class Program { static void Main() {} }\n}\n",
    ];
    for sample in text_samples {
        assert_both_paths(sample, "text");
    }
}
