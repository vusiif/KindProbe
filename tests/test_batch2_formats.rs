use kindprobe::budget::DetectOptions;
use kindprobe::classify::{classify_bytes, FileClass};
use kindprobe::extension::compare_extension;
use kindprobe::{
    detect_bytes, detect_bytes_core, detect_reader, detect_reader_core, ExtensionStatus,
    Identification, Inspection, Verification,
};
use std::ffi::OsStr;
use std::io::{Cursor, Write};
use zip::{write::SimpleFileOptions, CompressionMethod, ZipWriter};

fn build_cfb(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let cursor = Cursor::new(Vec::new());
    let mut comp = cfb::CompoundFile::create(cursor).expect("create cfb");
    for &(path, data) in entries {
        let mut s = comp.create_stream(path).expect("create stream");
        s.write_all(data).expect("write stream");
    }
    comp.into_inner().into_inner()
}

fn build_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
    let stored = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
    for &(name, data) in entries {
        zip.start_file(name, stored).expect("start zip entry");
        zip.write_all(data).expect("write zip entry");
    }
    zip.finish().expect("finish zip").into_inner()
}

fn build_binary_stl(facet_count: u32) -> Vec<u8> {
    let mut out = vec![0u8; 84 + (facet_count as usize) * 50];
    out[..17].copy_from_slice(b"KindProbe Bin STL");
    out[80..84].copy_from_slice(&facet_count.to_le_bytes());
    for i in 0..facet_count as usize {
        let base = 84 + i * 50;
        // Normal (0, 0, 1)
        out[base + 8..base + 12].copy_from_slice(&1.0f32.to_le_bytes());
        // Vertex 1 (0, 0, 0), Vertex 2 (1, 0, 0), Vertex 3 (0, 1, 0)
        out[base + 24..base + 28].copy_from_slice(&1.0f32.to_le_bytes());
        out[base + 40..base + 44].copy_from_slice(&1.0f32.to_le_bytes());
    }
    out
}

#[test]
fn test_cfb_outlook_msg_valid_and_spoofed() {
    let opts = DetectOptions::default();

    let props = vec![0u8; 32]; // 8 reserved zero bytes + header
    let msg_bytes = build_cfb(&[
        ("/__properties_version1.0", &props),
        ("/__substg1.0_0037001F", b"Subject"),
    ]);

    let rep = detect_bytes(&msg_bytes, &opts).expect("detect msg");
    assert_eq!(rep.identification, Identification::Format);
    assert_eq!(rep.format_id.as_deref(), Some("msg"));
    assert_eq!(rep.container_id.as_deref(), Some("cfb"));
    assert_eq!(rep.verification, Verification::Structure);
    assert_eq!(rep.recommended_extension.as_deref(), Some("msg"));
    assert_eq!(
        compare_extension(&rep, Some(OsStr::new("msg"))),
        ExtensionStatus::Match
    );
    assert_eq!(
        compare_extension(&rep, Some(OsStr::new("oft"))),
        ExtensionStatus::Match
    );

    let mut hint_opts = opts.clone();
    hint_opts.extension_hint = Some("msg".to_string());
    let named = detect_bytes(&msg_bytes, &hint_opts).expect("detect hinted msg");
    assert_eq!(named.format_id.as_deref(), Some("msg"));
    let core_msg = detect_bytes_core(&msg_bytes, &opts).expect("detect core msg");
    assert_eq!(core_msg.format_id, Some("msg"));
    assert_eq!(
        classify_bytes(&msg_bytes, None, &opts).expect("classify msg"),
        FileClass::OtherCompressible
    );

    // Spoofed: non-zero reserved prefix
    let mut bad_props = vec![0u8; 32];
    bad_props[0] = 0xFF;
    let spoofed = build_cfb(&[
        ("/__properties_version1.0", &bad_props),
        ("/__substg1.0_0037001F", b"Subject"),
    ]);
    let rep_bad = detect_bytes(&spoofed, &opts).expect("detect spoofed msg");
    assert_eq!(rep_bad.identification, Identification::ContainerOnly);
    assert_eq!(rep_bad.container_id.as_deref(), Some("cfb"));

    // Missing companion substg/recip/attach/nameid
    let no_companion = build_cfb(&[("/__properties_version1.0", &props)]);
    let rep_no_comp = detect_bytes(&no_companion, &opts).expect("detect msg without companion");
    assert_eq!(rep_no_comp.identification, Identification::ContainerOnly);
}

#[test]
fn test_cfb_legacy_visio_vsd_valid_and_spoofed() {
    let opts = DetectOptions::default();

    let mut visio_stream = b"Visio (TM) Drawing\r\n\0".to_vec();
    visio_stream.extend_from_slice(&[0x0Bu8, 0x00, 0x00, 0x00]);
    let vsd_bytes = build_cfb(&[("/VisioDocument", &visio_stream)]);

    let rep = detect_bytes(&vsd_bytes, &opts).expect("detect vsd");
    assert_eq!(rep.identification, Identification::Format);
    assert_eq!(rep.format_id.as_deref(), Some("vsd"));
    assert_eq!(rep.container_id.as_deref(), Some("cfb"));
    assert_eq!(rep.verification, Verification::Structure);
    assert_eq!(
        compare_extension(&rep, Some(OsStr::new("vsd"))),
        ExtensionStatus::Match
    );
    assert_eq!(
        compare_extension(&rep, Some(OsStr::new("vss"))),
        ExtensionStatus::Match
    );

    let spoofed = build_cfb(&[("/VisioDocument", b"Not a Visio drawing payload!!")]);
    let rep_bad = detect_bytes(&spoofed, &opts).expect("detect spoofed vsd");
    assert_eq!(rep_bad.identification, Identification::ContainerOnly);
}

#[test]
fn test_cfb_ooxml_encrypted_valid_and_spoofed() {
    let opts = DetectOptions::default();

    // MS-OFFCRYPTO Agile Encryption: VersionMajor=4, VersionMinor=4
    let mut enc_info = [0u8; 16];
    enc_info[0..2].copy_from_slice(&4u16.to_le_bytes());
    enc_info[2..4].copy_from_slice(&4u16.to_le_bytes());
    let enc_pkg = [0xAAu8; 64];

    let data = build_cfb(&[
        ("/EncryptionInfo", &enc_info),
        ("/EncryptedPackage", &enc_pkg),
    ]);

    let rep = detect_bytes(&data, &opts).expect("detect encrypted ooxml");
    assert_eq!(rep.identification, Identification::Format);
    assert_eq!(rep.format_id.as_deref(), Some("ooxml_encrypted"));
    assert_eq!(rep.container_id.as_deref(), Some("cfb"));
    assert!(rep
        .warnings
        .iter()
        .any(|w| w.code == "cfb.document_encrypted"));
    assert_eq!(
        compare_extension(&rep, Some(OsStr::new("docx"))),
        ExtensionStatus::Match
    );
    assert_eq!(
        compare_extension(&rep, Some(OsStr::new("xlsx"))),
        ExtensionStatus::Match
    );
    assert_eq!(
        compare_extension(&rep, Some(OsStr::new("pptx"))),
        ExtensionStatus::Match
    );

    // Invalid version (major = 99)
    let mut bad_info = [0u8; 16];
    bad_info[0..2].copy_from_slice(&99u16.to_le_bytes());
    bad_info[2..4].copy_from_slice(&4u16.to_le_bytes());
    let bad = build_cfb(&[
        ("/EncryptionInfo", &bad_info),
        ("/EncryptedPackage", &enc_pkg),
    ]);
    let rep_bad = detect_bytes(&bad, &opts).expect("detect bad encrypted ooxml");
    assert_eq!(rep_bad.identification, Identification::ContainerOnly);
}

#[test]
fn test_zip_visio_vsdx_vsdm_and_ooxml_addins() {
    let opts = DetectOptions::default();

    let vsdx = build_zip(&[
        (
            "[Content_Types].xml",
            br#"<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Override PartName="/visio/document.xml" ContentType="application/vnd.ms-visio.drawing.main+xml"/></Types>"#,
        ),
        (
            "_rels/.rels",
            br#"<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.microsoft.com/visio/2010/relationships/document" Target="visio/document.xml"/></Relationships>"#,
        ),
        (
            "visio/document.xml",
            br#"<VisioDocument xmlns="http://schemas.microsoft.com/office/visio/2012/main"/>"#,
        ),
    ]);
    let rep_vsdx = detect_bytes(&vsdx, &opts).expect("detect vsdx");
    assert_eq!(rep_vsdx.identification, Identification::Format);
    assert_eq!(rep_vsdx.format_id.as_deref(), Some("vsdx"));
    assert_eq!(
        detect_bytes_core(&vsdx, &opts)
            .expect("detect core vsdx")
            .format_id,
        Some("vsdx")
    );
    assert_eq!(rep_vsdx.container_id.as_deref(), Some("zip"));
    assert_eq!(
        compare_extension(&rep_vsdx, Some(OsStr::new("vsdx"))),
        ExtensionStatus::Match
    );
    assert_eq!(
        classify_bytes(&vsdx, None, &opts).expect("classify vsdx"),
        FileClass::Compressed
    );

    let vsdm = build_zip(&[
        (
            "[Content_Types].xml",
            br#"<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Override PartName="/visio/document.xml" ContentType="application/vnd.ms-visio.drawing.macroEnabled.main+xml"/></Types>"#,
        ),
        (
            "_rels/.rels",
            br#"<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.microsoft.com/visio/2010/relationships/document" Target="visio/document.xml"/></Relationships>"#,
        ),
        (
            "visio/document.xml",
            br#"<VisioDocument xmlns="http://schemas.microsoft.com/office/visio/2012/main"/>"#,
        ),
    ]);
    let rep_vsdm = detect_bytes(&vsdm, &opts).expect("detect vsdm");
    assert_eq!(rep_vsdm.format_id.as_deref(), Some("vsdm"));
    assert_eq!(
        compare_extension(&rep_vsdm, Some(OsStr::new("vsdm"))),
        ExtensionStatus::Match
    );

    // Spoofed Visio root element should not pass as vsdx
    let spoof_vsdx = build_zip(&[
        (
            "[Content_Types].xml",
            br#"<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Override PartName="/visio/document.xml" ContentType="application/vnd.ms-visio.drawing.main+xml"/></Types>"#,
        ),
        (
            "_rels/.rels",
            br#"<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.microsoft.com/visio/2010/relationships/document" Target="visio/document.xml"/></Relationships>"#,
        ),
        ("visio/document.xml", br#"<NotVisio xmlns="urn:fake"/>"#),
    ]);
    let rep_spoof = detect_bytes(&spoof_vsdx, &opts).expect("detect spoofed vsdx");
    assert_ne!(rep_spoof.format_id.as_deref(), Some("vsdx"));

    // Excel macro-enabled add-in (.xlam) -> xlsm
    let xlam = build_zip(&[
        (
            "[Content_Types].xml",
            br#"<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Override PartName="/xl/workbook.xml" ContentType="application/vnd.ms-excel.addin.macroEnabled.main+xml"/></Types>"#,
        ),
        (
            "_rels/.rels",
            br#"<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>"#,
        ),
        (
            "xl/workbook.xml",
            br#"<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"/>"#,
        ),
    ]);
    let rep_xlam = detect_bytes(&xlam, &opts).expect("detect xlam");
    assert_eq!(rep_xlam.format_id.as_deref(), Some("xlsm"));
    assert_eq!(
        compare_extension(&rep_xlam, Some(OsStr::new("xlam"))),
        ExtensionStatus::Match
    );

    // PowerPoint macro-enabled add-in (.ppam) -> pptm
    let ppam = build_zip(&[
        (
            "[Content_Types].xml",
            br#"<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Override PartName="/ppt/presentation.xml" ContentType="application/vnd.ms-powerpoint.addin.macroEnabled.main+xml"/></Types>"#,
        ),
        (
            "_rels/.rels",
            br#"<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="ppt/presentation.xml"/></Relationships>"#,
        ),
        (
            "ppt/presentation.xml",
            br#"<presentation xmlns="http://schemas.openxmlformats.org/presentationml/2006/main"/>"#,
        ),
    ]);
    let rep_ppam = detect_bytes(&ppam, &opts).expect("detect ppam");
    assert_eq!(rep_ppam.format_id.as_deref(), Some("pptm"));
    assert_eq!(
        compare_extension(&rep_ppam, Some(OsStr::new("ppam"))),
        ExtensionStatus::Match
    );
}

#[test]
fn test_rf64_wav_and_ogg_opus() {
    let opts = DetectOptions::default();

    // RF64 WAV
    let mut rf64 = Vec::new();
    rf64.extend_from_slice(b"RF64");
    rf64.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    rf64.extend_from_slice(b"WAVE");
    rf64.extend_from_slice(b"ds64");
    rf64.extend_from_slice(&28u32.to_le_bytes());
    rf64.extend_from_slice(&[0u8; 28]);
    let rep_rf64 = detect_bytes(&rf64, &opts).expect("detect rf64");
    assert_eq!(rep_rf64.identification, Identification::Format);
    assert_eq!(rep_rf64.format_id.as_deref(), Some("wav"));
    assert_eq!(rep_rf64.container_id.as_deref(), Some("riff"));
    assert_eq!(
        compare_extension(&rep_rf64, Some(OsStr::new("rf64"))),
        ExtensionStatus::Match
    );
    assert_eq!(
        compare_extension(&rep_rf64, Some(OsStr::new("wav"))),
        ExtensionStatus::Match
    );
    assert!(rep_rf64
        .evidence
        .iter()
        .any(|e| e.code == "sig.rf64.header"));

    // Ogg Opus BOS page with OpusHead
    let mut opus = vec![0u8; 47];
    opus[0..4].copy_from_slice(b"OggS");
    opus[4] = 0; // stream_structure_version
    opus[5] = 0x02; // BOS flag
    opus[26] = 1; // page_segments = 1
    opus[27] = 19; // segment length
    opus[28..36].copy_from_slice(b"OpusHead");
    opus[36] = 1; // version

    let rep_opus = detect_bytes(&opus, &opts).expect("detect opus");
    assert_eq!(rep_opus.identification, Identification::Format);
    assert_eq!(rep_opus.format_id.as_deref(), Some("opus"));
    assert_eq!(rep_opus.container_id.as_deref(), Some("ogg"));
    assert_eq!(
        compare_extension(&rep_opus, Some(OsStr::new("opus"))),
        ExtensionStatus::Match
    );
    assert_eq!(
        classify_bytes(&opus, None, &opts).expect("classify opus"),
        FileClass::Compressed
    );

    let mut opus_hint = opts.clone();
    opus_hint.extension_hint = Some("opus".to_string());
    let named_opus = detect_bytes(&opus, &opus_hint).expect("detect hinted opus");
    assert_eq!(named_opus.format_id.as_deref(), Some("opus"));

    // Generic Ogg Vorbis should still detect as "ogg"
    let mut vorbis = vec![0u8; 47];
    vorbis[0..4].copy_from_slice(b"OggS");
    vorbis[4] = 0;
    vorbis[5] = 0x02;
    vorbis[26] = 1;
    vorbis[27] = 30;
    vorbis[28..35].copy_from_slice(b"\x01vorbis");
    let rep_vorbis = detect_bytes(&vorbis, &opts).expect("detect vorbis");
    assert_eq!(rep_vorbis.format_id.as_deref(), Some("ogg"));
}

#[test]
fn test_ascii_fbx_and_ascii_dxf() {
    let opts = DetectOptions::default();

    let fbx = b"; FBX 7.4.0 project file\n; Created by Blender\nFBXHeaderExtension:  {\n}\n";
    let rep_fbx = detect_bytes(fbx, &opts).expect("detect ascii fbx");
    assert_eq!(rep_fbx.identification, Identification::Format);
    assert_eq!(rep_fbx.format_id.as_deref(), Some("fbx"));
    assert_eq!(rep_fbx.category, "model");
    assert_eq!(
        classify_bytes(fbx, None, &opts).expect("classify fbx"),
        FileClass::SourceText
    );

    // Non-version comment starting with "; FBX " should not match FBX
    let fake_fbx = b"; FBX notes for today's meeting\n";
    let rep_fake_fbx = detect_bytes(fake_fbx, &opts).expect("detect fake fbx");
    assert_ne!(rep_fake_fbx.format_id.as_deref(), Some("fbx"));

    // Standard ASCII DXF
    let dxf = b"  0\r\nSECTION\r\n  2\r\nHEADER\r\n  9\r\n$ACADVER\r\n  1\r\nAC1027\r\n  0\r\nENDSEC\r\n  0\r\nEOF\r\n";
    let rep_dxf = detect_bytes(dxf, &opts).expect("detect ascii dxf");
    assert_eq!(rep_dxf.identification, Identification::Format);
    assert_eq!(rep_dxf.format_id.as_deref(), Some("dxf"));
    assert_eq!(rep_dxf.category, "cad");
    assert_eq!(
        classify_bytes(dxf, None, &opts).expect("classify dxf"),
        FileClass::SourceText
    );

    // ASCII DXF with leading 999 comment pair
    let dxf_comment = b"999\nGenerated by KindProbe\n0\nSECTION\n2\nENTITIES\n0\nENDSEC\n0\nEOF\n";
    let rep_dxf_c = detect_bytes(dxf_comment, &opts).expect("detect commented ascii dxf");
    assert_eq!(rep_dxf_c.format_id.as_deref(), Some("dxf"));

    // Plain text starting with 0 should stay txt
    let plain = b"0\nhello world\n2\nnot a dxf\n";
    let rep_plain = detect_bytes(plain, &opts).expect("detect plain");
    assert_eq!(rep_plain.format_id.as_deref(), Some("txt"));
}

#[test]
fn test_binary_stl_small_large_parity_and_negatives() {
    let opts = DetectOptions::default();

    // Small binary STL (<= 4 KiB): 10 facets -> 584 bytes
    let small = build_binary_stl(10);
    let rep_s = detect_bytes(&small, &opts).expect("detect small stl");
    assert_eq!(rep_s.identification, Identification::Format);
    assert_eq!(rep_s.format_id.as_deref(), Some("stl"));
    assert_eq!(rep_s.category, "model");
    assert_eq!(rep_s.verification, Verification::Structure);
    assert_eq!(rep_s.inspection, Inspection::Complete);
    assert_eq!(
        classify_bytes(&small, None, &opts).expect("classify binary stl"),
        FileClass::OtherCompressible
    );

    let rep_s_reader = detect_reader(&mut Cursor::new(&small), &opts).expect("reader small stl");
    assert_eq!(rep_s_reader.format_id, rep_s.format_id);
    assert_eq!(
        detect_bytes_core(&small, &opts).expect("core small"),
        detect_reader_core(&mut Cursor::new(&small), &opts).expect("core reader small")
    );

    // Large binary STL (> 4 KiB initial window): 200 facets -> 10,084 bytes
    let large = build_binary_stl(200);
    assert!(large.len() > opts.initial_window_size);
    let rep_l = detect_bytes(&large, &opts).expect("detect large stl");
    assert_eq!(rep_l.format_id.as_deref(), Some("stl"));
    let rep_l_reader = detect_reader(&mut Cursor::new(&large), &opts).expect("reader large stl");
    assert_eq!(rep_l_reader.format_id.as_deref(), Some("stl"));
    assert_eq!(
        detect_bytes_core(&large, &opts).expect("core large"),
        detect_reader_core(&mut Cursor::new(&large), &opts).expect("core reader large")
    );

    // Truncated binary STL -> must NOT false-positive as stl
    let trunc = &small[..small.len() - 4];
    let rep_trunc = detect_bytes(trunc, &opts).expect("detect trunc stl");
    assert_ne!(rep_trunc.format_id.as_deref(), Some("stl"));

    // All-zero vertices -> must NOT false-positive as stl
    let mut zero_verts = vec![0u8; 84 + 50];
    zero_verts[80..84].copy_from_slice(&1u32.to_le_bytes());
    let rep_zero = detect_bytes(&zero_verts, &opts).expect("detect zero stl");
    assert_ne!(rep_zero.format_id.as_deref(), Some("stl"));

    // NaN vertex -> must NOT false-positive as stl
    let mut nan_stl = build_binary_stl(1);
    nan_stl[84..88].copy_from_slice(&f32::NAN.to_le_bytes());
    let rep_nan = detect_bytes(&nan_stl, &opts).expect("detect nan stl");
    assert_ne!(rep_nan.format_id.as_deref(), Some("stl"));

    // ASCII STL still detects as stl and classifies as SourceText
    let ascii_stl = b"solid cube\n  facet normal 0 0 1\n    outer loop\n      vertex 0 0 0\n    endloop\n  endfacet\nendsolid cube\n";
    let rep_ascii = detect_bytes(ascii_stl, &opts).expect("detect ascii stl");
    assert_eq!(rep_ascii.format_id.as_deref(), Some("stl"));
    assert_eq!(
        classify_bytes(ascii_stl, None, &opts).expect("classify ascii stl"),
        FileClass::SourceText
    );
}
