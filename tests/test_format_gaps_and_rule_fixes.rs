use kindprobe::budget::DetectOptions;
use kindprobe::classify::{classify_bytes, FileClass};
use kindprobe::extension::compare_extension;
use kindprobe::{
    detect_bytes, detect_bytes_core, detect_reader, detect_reader_core, ExtensionStatus,
    Identification, Inspection, Verification,
};
use std::ffi::OsStr;
use std::io::{Cursor, Write};
use zip::write::SimpleFileOptions;
use zip::ZipWriter;

fn make_bmp_v3(width: i32, height: i32, bpp: u16) -> Vec<u8> {
    let pixel_bytes = 16usize;
    let file_size = (54 + pixel_bytes) as u32;
    let mut v = Vec::with_capacity(file_size as usize);
    v.extend_from_slice(b"BM");
    v.extend_from_slice(&file_size.to_le_bytes());
    v.extend_from_slice(&[0, 0, 0, 0]);
    v.extend_from_slice(&54u32.to_le_bytes());
    v.extend_from_slice(&40u32.to_le_bytes());
    v.extend_from_slice(&width.to_le_bytes());
    v.extend_from_slice(&height.to_le_bytes());
    v.extend_from_slice(&1u16.to_le_bytes());
    v.extend_from_slice(&bpp.to_le_bytes());
    v.extend_from_slice(&0u32.to_le_bytes()); // BI_RGB
    v.extend_from_slice(&(pixel_bytes as u32).to_le_bytes());
    v.extend_from_slice(&[0u8; 16]);
    v.extend_from_slice(&vec![0xAB; pixel_bytes]);
    v
}

fn make_tga_v2(width: u16, height: u16, image_type: u8, payload_len: usize) -> Vec<u8> {
    let mut v = vec![0u8; 18];
    v[2] = image_type; // e.g. 2 (uncompressed truecolor) or 10 (RLE truecolor)
    v[12..14].copy_from_slice(&width.to_le_bytes());
    v[14..16].copy_from_slice(&height.to_le_bytes());
    v[16] = 24;
    v[17] = 0x20; // top-to-bottom, 0 alpha bits
    v.extend(std::iter::repeat_n(0x42, payload_len));
    v.extend_from_slice(&[0u8; 8]); // extension + developer area offsets
    v.extend_from_slice(b"TRUEVISION-XFILE.\0");
    v
}

fn make_tga_v1_uncompressed(width: u16, height: u16) -> Vec<u8> {
    let mut v = vec![0u8; 18];
    v[2] = 2; // uncompressed truecolor
    v[12..14].copy_from_slice(&width.to_le_bytes());
    v[14..16].copy_from_slice(&height.to_le_bytes());
    v[16] = 24;
    v[17] = 0x00;
    let pixel_bytes = usize::from(width) * usize::from(height) * 3;
    v.extend(std::iter::repeat_n(0x7F, pixel_bytes));
    v
}

fn make_xlsb_package(workbook_bytes: &[u8]) -> Vec<u8> {
    let mut buf = Vec::new();
    {
        let mut zip = ZipWriter::new(Cursor::new(&mut buf));
        let options =
            SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);

        zip.start_file("_rels/.rels", options).unwrap();
        zip.write_all(
            br#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.bin"/>
</Relationships>"#,
        )
        .unwrap();

        zip.start_file("[Content_Types].xml", options).unwrap();
        zip.write_all(
            br#"<?xml version="1.0" encoding="UTF-8"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Override PartName="/xl/workbook.bin" ContentType="application/vnd.ms-excel.sheet.binary.macroEnabled.main"/>
</Types>"#,
        )
        .unwrap();

        zip.start_file("xl/workbook.bin", options).unwrap();
        zip.write_all(workbook_bytes).unwrap();

        zip.finish().unwrap();
    }
    buf
}

fn assert_all_entry_points_match(bytes: &[u8], expected_fid: &str) {
    let opts = DetectOptions::default();
    let rep = detect_bytes(bytes, &opts).unwrap();
    let core = detect_bytes_core(bytes, &opts).unwrap();
    let mut cur_r = Cursor::new(bytes);
    let rep_r = detect_reader(&mut cur_r, &opts).unwrap();
    let mut cur_c = Cursor::new(bytes);
    let core_r = detect_reader_core(&mut cur_c, &opts).unwrap();

    assert_eq!(rep.identification, Identification::Format);
    assert_eq!(rep.inspection, Inspection::Complete);
    assert_eq!(rep.format_id.as_deref(), Some(expected_fid));
    assert_eq!(core.format_id, Some(expected_fid));
    assert_eq!(rep_r.format_id.as_deref(), Some(expected_fid));
    assert_eq!(core_r.format_id, Some(expected_fid));
}

#[test]
fn test_detect_bmp_variants_and_anti_false_positive() {
    let opts = DetectOptions::default();

    // Windows BITMAPINFOHEADER (bottom-up and top-down)
    let bmp_v3 = make_bmp_v3(64, 48, 24);
    assert_all_entry_points_match(&bmp_v3, "bmp");
    let rep = detect_bytes(&bmp_v3, &opts).unwrap();
    assert_eq!(rep.category, "image");
    assert_eq!(rep.verification, Verification::Structure);
    assert_eq!(
        compare_extension(&rep, Some(OsStr::new("bmp"))),
        ExtensionStatus::Match
    );
    assert_eq!(
        compare_extension(&rep, Some(OsStr::new("dib"))),
        ExtensionStatus::Match
    );
    assert_eq!(
        classify_bytes(&bmp_v3, Some("photo.bmp"), &opts).unwrap(),
        FileClass::OtherCompressible
    );
    assert_eq!(
        classify_bytes(&bmp_v3, Some("noext"), &opts).unwrap(),
        FileClass::OtherCompressible
    );

    let bmp_top_down = make_bmp_v3(16, -16, 32);
    assert_all_entry_points_match(&bmp_top_down, "bmp");

    // OS/2 1.x BITMAPCOREHEADER (dib_size = 12)
    let mut bmp_core = Vec::new();
    bmp_core.extend_from_slice(b"BM");
    bmp_core.extend_from_slice(&38u32.to_le_bytes());
    bmp_core.extend_from_slice(&[0, 0, 0, 0]);
    bmp_core.extend_from_slice(&26u32.to_le_bytes());
    bmp_core.extend_from_slice(&12u32.to_le_bytes());
    bmp_core.extend_from_slice(&2u16.to_le_bytes());
    bmp_core.extend_from_slice(&2u16.to_le_bytes());
    bmp_core.extend_from_slice(&1u16.to_le_bytes());
    bmp_core.extend_from_slice(&24u16.to_le_bytes());
    bmp_core.extend_from_slice(&[0u8; 12]);
    assert_all_entry_points_match(&bmp_core, "bmp");

    // Plain ASCII text starting with "BM" must stay text, never BMP
    let bm_text = b"BM is just a plain text prefix for benchmark notes.\n";
    let rep_txt = detect_bytes(bm_text, &opts).unwrap();
    assert_eq!(rep_txt.format_id.as_deref(), Some("txt"));
}

#[test]
fn test_detect_tga_v2_v1_large_and_anti_false_positive() {
    let opts = DetectOptions::default();

    // 1. Small TGA 2.0 (fits inside 4 KiB initial window)
    let tga_small = make_tga_v2(64, 48, 10, 512);
    assert_all_entry_points_match(&tga_small, "tga");
    let rep = detect_bytes(&tga_small, &opts).unwrap();
    assert_eq!(rep.category, "image");
    assert_eq!(rep.verification, Verification::Structure);
    assert!(rep.evidence.iter().any(|e| e.code == "sig.tga.footer"));
    assert_eq!(
        compare_extension(&rep, Some(OsStr::new("tga"))),
        ExtensionStatus::Match
    );
    assert_eq!(
        classify_bytes(&tga_small, Some("sprite.tga"), &opts).unwrap(),
        FileClass::OtherCompressible
    );
    assert_eq!(
        classify_bytes(&tga_small, None, &opts).unwrap(),
        FileClass::OtherCompressible
    );

    // 2. Large TGA 2.0 (> 4 KiB initial window -> exercises stream seek path)
    let tga_large = make_tga_v2(128, 128, 10, 12_000);
    assert_all_entry_points_match(&tga_large, "tga");

    // 3. Uncompressed TGA 1.0 without footer (small and > 4 KiB)
    let tga_v1_small = make_tga_v1_uncompressed(16, 16);
    assert_all_entry_points_match(&tga_v1_small, "tga");
    let rep_v1 = detect_bytes(&tga_v1_small, &opts).unwrap();
    assert!(rep_v1.evidence.iter().any(|e| e.code == "sig.tga.size"));

    let tga_v1_large = make_tga_v1_uncompressed(64, 64);
    assert!(tga_v1_large.len() > 4096);
    assert_all_entry_points_match(&tga_v1_large, "tga");

    // 4. Truncated TGA 1.0 without footer must NOT be falsely confirmed as TGA
    let truncated_v1 = &tga_v1_small[..tga_v1_small.len() - 10];
    let rep_trunc = detect_bytes(truncated_v1, &opts).unwrap();
    assert_eq!(rep_trunc.identification, Identification::Unknown);
}

#[test]
fn test_detect_psb_and_bigtiff() {
    let opts = DetectOptions::default();

    // PSB (8BPS version 2)
    let psb = b"8BPS\x00\x02\x00\x00\x00\x00\x00\x00\x00\x03\x00\x00\x00\x40\x00\x00\x00\x40";
    assert_all_entry_points_match(psb, "psb");
    let rep_psb = detect_bytes(psb, &opts).unwrap();
    assert_eq!(
        compare_extension(&rep_psb, Some(OsStr::new("psb"))),
        ExtensionStatus::Match
    );
    assert_eq!(
        classify_bytes(psb, Some("huge.psb"), &opts).unwrap(),
        FileClass::OtherCompressible
    );

    // BigTIFF Little-Endian & Big-Endian
    let bigtiff_le = b"II\x2B\x00\x08\x00\x00\x00\x10\x00\x00\x00\x00\x00\x00\x00";
    assert_all_entry_points_match(bigtiff_le, "bigtiff");
    let rep_btf = detect_bytes(bigtiff_le, &opts).unwrap();
    assert_eq!(
        compare_extension(&rep_btf, Some(OsStr::new("btf"))),
        ExtensionStatus::Match
    );
    assert_eq!(
        compare_extension(&rep_btf, Some(OsStr::new("tif"))),
        ExtensionStatus::Match
    );
    assert_eq!(
        classify_bytes(bigtiff_le, Some("mosaic.btf"), &opts).unwrap(),
        FileClass::OtherCompressible
    );

    let bigtiff_be = b"MM\x00\x2B\x00\x08\x00\x00\x00\x00\x00\x00\x00\x00\x00\x10";
    assert_all_entry_points_match(bigtiff_be, "bigtiff");
}

#[test]
fn test_detect_xlsb_valid_and_spoofed() {
    let opts = DetectOptions::default();

    // Valid BIFF12 workbook starting with BrtBeginBook (0x83, 0x01, 0x00)
    let xlsb = make_xlsb_package(&[0x83, 0x01, 0x00, 0x80, 0x01, 0x00]);
    assert_all_entry_points_match(&xlsb, "xlsb");
    let rep = detect_bytes(&xlsb, &opts).unwrap();
    assert_eq!(rep.container_id.as_deref(), Some("zip"));
    assert_eq!(rep.verification, Verification::Structure);
    assert!(rep
        .evidence
        .iter()
        .any(|e| e.code == "ooxml.spreadsheet_binary_main_part"));
    assert_eq!(
        compare_extension(&rep, Some(OsStr::new("xlsb"))),
        ExtensionStatus::Match
    );
    assert_eq!(
        classify_bytes(&xlsb, Some("book.xlsb"), &opts).unwrap(),
        FileClass::Compressed
    );

    // Spoofed XLSB with non-BIFF12 workbook.bin must stay ContainerOnly
    let spoofed = make_xlsb_package(b"not a biff12 workbook");
    let rep_bad = detect_bytes(&spoofed, &opts).unwrap();
    assert_eq!(rep_bad.identification, Identification::ContainerOnly);
    assert_eq!(rep_bad.format_id, None);
    assert!(rep_bad
        .warnings
        .iter()
        .any(|w| w.code == "ooxml.invalid_root_element"));
}

#[test]
fn test_fixed_pronom_aligned_static_rules() {
    let opts = DetectOptions::default();

    // 1. Pro Tools Session (.pts / .ptf / .ptx)
    assert_all_entry_points_match(
        b"\x030010111100101011\x00\x00\x00\x00",
        "pro_tools_session_pts",
    );

    // 2. ClarisWorks / AppleWorks (.cwk, BOBO at offset 4)
    assert_all_entry_points_match(b"\x06\x07\xe1\x00BOBO\x00\x00\x00\x00", "claris_works_cwk");

    // 3. QuarkXPress (.qxd / .qxp, MMXPR / IIXPR at offset 2)
    assert_all_entry_points_match(b"\x00\x00MMXPR\x00\x00", "quark_xpress_qxd");
    assert_all_entry_points_match(b"\x00\x00IIXPR\x00\x00", "quark_xpress_qxd");

    // 4. ECW (65 02 01 02) & DTED (UHL1)
    assert_all_entry_points_match(b"\x65\x02\x01\x02\x00\x00\x00\x00", "ecw_compressed");
    assert_all_entry_points_match(b"UHL10000000W0000000N", "dted_elevation");

    // 5. PEA (\x00\x00POD\x00) & ZPAQ (7kSt / zPQ\x01 / zPQ\x02)
    assert_all_entry_points_match(b"\x00\x00POD\x00\x01\x00", "pea");
    assert_all_entry_points_match(b"7kSt\xa0\x31\x83\xd3\x8c\xb2", "zpaq");
    assert_all_entry_points_match(b"zPQ\x01\x01\x00", "zpaq");
    assert_all_entry_points_match(b"zPQ\x02\x01\x00", "zpaq");

    // 6. DEX 040 & 041
    assert_all_entry_points_match(b"dex\n040\x00\x00\x00\x00\x00", "dex");
    assert_all_entry_points_match(b"dex\n041\x00\x00\x00\x00\x00", "dex");

    // 7. Netpbm ASCII (P1/P2/P3), CRLF binary, and plain text anti-false-positive
    assert_all_entry_points_match(b"P1\n# comment\n4 4\n0 1 0 1\n", "pbm");
    assert_all_entry_points_match(b"P2\r\n8 8\r\n255\r\n0 128\r\n", "pgm");
    assert_all_entry_points_match(b"P3 2 2 255 255 0 0\n", "ppm");
    assert_all_entry_points_match(b"P4\r\n16 16\r\n\x00\xff", "pbm");
    let p1_text = detect_bytes(b"P1 is the highest priority task.\n", &opts).unwrap();
    assert_eq!(p1_text.format_id.as_deref(), Some("txt"));

    // 8. CPG short charset vs ordinary UTF-8 prose
    assert_all_entry_points_match(b"UTF-8\n", "cpg");
    let utf8_prose = detect_bytes(
        b"UTF-8 encoding notes for KindProbe regression tests.\n",
        &opts,
    )
    .unwrap();
    assert_eq!(utf8_prose.format_id.as_deref(), Some("txt"));

    // 9. WinHelp .hlp extension consistency
    let hlp_rep = detect_bytes(b"?_\x03\x00\x00\x00\x00\x00", &opts).unwrap();
    assert_eq!(hlp_rep.format_id.as_deref(), Some("hlp"));
    assert_eq!(
        compare_extension(&hlp_rep, Some(OsStr::new("hlp"))),
        ExtensionStatus::Match
    );
}
