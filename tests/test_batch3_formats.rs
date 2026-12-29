use kindprobe::budget::DetectOptions;
use kindprobe::classify::{classify_bytes, FileClass};
use kindprobe::extension::compare_extension;
use kindprobe::{detect_bytes, detect_bytes_core, ExtensionStatus, Identification, Verification};
use std::ffi::OsStr;
use std::io::{Cursor, Write};
use zip::{write::SimpleFileOptions, CompressionMethod, ZipWriter};

fn build_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
    let stored = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
    for &(name, data) in entries {
        zip.start_file(name, stored).expect("start zip entry");
        zip.write_all(data).expect("write zip entry");
    }
    zip.finish().expect("finish zip").into_inner()
}

fn build_cfb_with_root_clsid(clsid_le: Option<[u8; 16]>, entries: &[(&str, &[u8])]) -> Vec<u8> {
    let cursor = Cursor::new(Vec::new());
    let mut comp = cfb::CompoundFile::create(cursor).expect("create cfb");
    for &(path, data) in entries {
        if let Some(parent) = std::path::Path::new(path).parent() {
            if parent != std::path::Path::new("/") {
                comp.create_storage_all(parent).expect("create storage");
            }
        }
        let mut s = comp.create_stream(path).expect("create stream");
        s.write_all(data).expect("write stream");
    }
    let mut bytes = comp.into_inner().into_inner();
    if let Some(clsid) = clsid_le {
        // Patch Root Entry CLSID directly in the first directory sector (offset 80..96 of entry 0).
        let sector_shift = u16::from_le_bytes([bytes[30], bytes[31]]);
        let sector_size = 1usize << sector_shift;
        let dir_sector = u32::from_le_bytes([bytes[48], bytes[49], bytes[50], bytes[51]]) as usize;
        let dir_off = (dir_sector + 1) * sector_size;
        bytes[dir_off + 80..dir_off + 96].copy_from_slice(&clsid);
    }
    bytes
}

#[test]
fn test_cfb_msi_and_publisher_pub() {
    let opts = DetectOptions::default();

    // MSI Root CLSID {000C1084-0000-0000-C000-000000000046} in MS-CFB mixed-endian byte order
    let msi_clsid_le: [u8; 16] = [
        0x84, 0x10, 0x0C, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x46,
    ];
    let msi_bytes = build_cfb_with_root_clsid(Some(msi_clsid_le), &[("/_StringData", b"msi")]);
    let rep_msi = detect_bytes(&msi_bytes, &opts).expect("detect msi");
    assert_eq!(rep_msi.identification, Identification::Format);
    assert_eq!(rep_msi.format_id.as_deref(), Some("msi"));
    assert_eq!(rep_msi.container_id.as_deref(), Some("cfb"));
    assert_eq!(rep_msi.category, "package");
    assert_eq!(
        compare_extension(&rep_msi, Some(OsStr::new("msi"))),
        ExtensionStatus::Match
    );
    assert_eq!(
        compare_extension(&rep_msi, Some(OsStr::new("msp"))),
        ExtensionStatus::Match
    );
    assert_eq!(
        detect_bytes_core(&msi_bytes, &opts)
            .expect("core msi")
            .format_id,
        Some("msi")
    );
    assert_eq!(
        classify_bytes(&msi_bytes, None, &opts).expect("classify msi"),
        FileClass::OtherCompressible
    );

    // Microsoft Publisher via /Quill/QuillSub/Contents + /Contents
    let pub_bytes = build_cfb_with_root_clsid(
        None,
        &[
            ("/Contents", &[0xE8, 0xAC, 0x2C, 0x00, 0x01, 0x02]),
            ("/Quill/QuillSub/Contents", b"Quill96 Story Group Class"),
        ],
    );
    let rep_pub = detect_bytes(&pub_bytes, &opts).expect("detect pub");
    assert_eq!(rep_pub.identification, Identification::Format);
    assert_eq!(rep_pub.format_id.as_deref(), Some("pub"));
    assert_eq!(rep_pub.container_id.as_deref(), Some("cfb"));
    assert_eq!(
        compare_extension(&rep_pub, Some(OsStr::new("pub"))),
        ExtensionStatus::Match
    );
    assert_eq!(
        detect_bytes_core(&pub_bytes, &opts)
            .expect("core pub")
            .format_id,
        Some("pub")
    );

    // Generic CFB with only /Contents (no Quill, no Publisher CLSID) stays ContainerOnly
    let plain_cfb = build_cfb_with_root_clsid(None, &[("/Contents", b"random data")]);
    let rep_plain = detect_bytes(&plain_cfb, &opts).expect("detect plain cfb");
    assert_eq!(rep_plain.identification, Identification::ContainerOnly);
}

#[test]
fn test_zip_apple_iwork_pages_numbers_keynote() {
    let opts = DetectOptions::default();

    // Modern Apple Pages
    let pages = build_zip(&[
        ("Index/Document.iwa", b"\x00\x01iwa"),
        ("Metadata/Properties.plist", b"bplist00"),
    ]);
    let rep_pages = detect_bytes(&pages, &opts).expect("detect pages");
    assert_eq!(rep_pages.format_id.as_deref(), Some("pages"));
    assert_eq!(rep_pages.container_id.as_deref(), Some("zip"));
    assert_eq!(
        compare_extension(&rep_pages, Some(OsStr::new("pages"))),
        ExtensionStatus::Match
    );
    assert_eq!(
        detect_bytes_core(&pages, &opts)
            .expect("core pages")
            .format_id,
        Some("pages")
    );
    assert_eq!(
        classify_bytes(&pages, None, &opts).expect("classify pages"),
        FileClass::Compressed
    );

    // Modern Apple Numbers
    let numbers = build_zip(&[
        ("Index/Document.iwa", b"\x00\x01iwa"),
        ("Index/CalculationEngine-123.iwa", b"\x00\x02calc"),
        ("Metadata/Properties.plist", b"bplist00"),
    ]);
    let rep_numbers = detect_bytes(&numbers, &opts).expect("detect numbers");
    assert_eq!(rep_numbers.format_id.as_deref(), Some("numbers"));
    assert_eq!(
        compare_extension(&rep_numbers, Some(OsStr::new("numbers"))),
        ExtensionStatus::Match
    );

    // Modern Apple Keynote
    let keynote = build_zip(&[
        ("Index/Document.iwa", b"\x00\x01iwa"),
        ("Index/Slide-1.iwa", b"\x00\x03slide"),
        ("Metadata/Properties.plist", b"bplist00"),
    ]);
    let rep_key = detect_bytes(&keynote, &opts).expect("detect keynote");
    assert_eq!(rep_key.format_id.as_deref(), Some("keynote"));
    assert_eq!(
        compare_extension(&rep_key, Some(OsStr::new("key"))),
        ExtensionStatus::Match
    );

    // Legacy iWork '09 Keynote (index.apxl)
    let keynote09 = build_zip(&[("index.apxl", b"<key:presentation/>")]);
    let rep_key09 = detect_bytes(&keynote09, &opts).expect("detect keynote 09");
    assert_eq!(rep_key09.format_id.as_deref(), Some("keynote"));
}

#[test]
fn test_onenote_aseprite_draco_crw_feather_sqlite2_aup3_rsid_netcdf_pbm() {
    let opts = DetectOptions::default();

    // 1. Microsoft OneNote .one and .onetoc2
    let mut one = vec![0u8; 64];
    one[0..16].copy_from_slice(b"\xe4\x52\x5c\x7b\x8c\xd8\xa7\x4d\xae\xb1\x53\x78\xd0\x29\x96\xd3");
    one[32..48]
        .copy_from_slice(b"\x3f\xdd\x9a\x10\x1b\x91\xf5\x49\xa5\xd0\x17\x91\xed\xc8\xae\xd8");
    let rep_one = detect_bytes(&one, &opts).expect("detect one");
    assert_eq!(rep_one.format_id.as_deref(), Some("one"));
    assert_eq!(rep_one.verification, Verification::Structure);
    assert_eq!(
        classify_bytes(&one, None, &opts).expect("classify one"),
        FileClass::OtherCompressible
    );

    let mut onetoc2 = one.clone();
    onetoc2[0..16]
        .copy_from_slice(b"\xa1\x2f\xff\x43\xd9\xef\x76\x4c\x9e\xe2\x10\xea\x57\x22\x76\x5f");
    let rep_toc = detect_bytes(&onetoc2, &opts).expect("detect onetoc2");
    assert_eq!(rep_toc.format_id.as_deref(), Some("onetoc2"));

    // 2. Aseprite sprite (valid and invalid color depth)
    let mut ase = vec![0u8; 160];
    ase[0..4].copy_from_slice(&160u32.to_le_bytes());
    ase[4..6].copy_from_slice(&0xA5E0u16.to_le_bytes());
    ase[6..8].copy_from_slice(&1u16.to_le_bytes()); // frames
    ase[8..10].copy_from_slice(&32u16.to_le_bytes()); // width
    ase[10..12].copy_from_slice(&32u16.to_le_bytes()); // height
    ase[12..14].copy_from_slice(&32u16.to_le_bytes()); // RGBA 32bpp
    let rep_ase = detect_bytes(&ase, &opts).expect("detect aseprite");
    assert_eq!(rep_ase.format_id.as_deref(), Some("aseprite"));
    assert_eq!(
        compare_extension(&rep_ase, Some(OsStr::new("aseprite"))),
        ExtensionStatus::Match
    );
    assert_eq!(
        compare_extension(&rep_ase, Some(OsStr::new("ase"))),
        ExtensionStatus::Match
    );
    assert_eq!(
        classify_bytes(&ase, None, &opts).expect("classify aseprite"),
        FileClass::OtherCompressible
    );

    let mut bad_ase = ase.clone();
    bad_ase[12..14].copy_from_slice(&24u16.to_le_bytes()); // invalid bpp
    assert_ne!(
        detect_bytes(&bad_ase, &opts)
            .expect("detect bad aseprite")
            .format_id
            .as_deref(),
        Some("aseprite")
    );

    // 3. Google Draco 3D mesh
    let draco = b"DRACO\x02\x02\x01\x01\x00\xAA\xBB";
    let rep_draco = detect_bytes(draco, &opts).expect("detect draco");
    assert_eq!(rep_draco.format_id.as_deref(), Some("draco"));
    assert_eq!(
        classify_bytes(draco, None, &opts).expect("classify draco"),
        FileClass::Compressed
    );

    // 4. Canon CRW (LE & BE)
    let crw_le = b"II\x1a\x00\x00\x00HEAPCCDR\x00\x01";
    assert_eq!(
        detect_bytes(crw_le, &opts)
            .expect("detect crw le")
            .format_id
            .as_deref(),
        Some("crw")
    );
    assert_eq!(
        classify_bytes(crw_le, None, &opts).expect("classify crw"),
        FileClass::OtherCompressible
    );
    let crw_be = b"MM\x00\x00\x00\x1aHEAPCCDR\x00\x01";
    assert_eq!(
        detect_bytes(crw_be, &opts)
            .expect("detect crw be")
            .format_id
            .as_deref(),
        Some("crw")
    );

    // 5. Feather V1 & SQLite 2
    let feather = b"FEA1\x00\x00\x00\x00payload";
    assert_eq!(
        detect_bytes(feather, &opts)
            .expect("detect feather")
            .format_id
            .as_deref(),
        Some("feather")
    );
    assert_eq!(
        classify_bytes(feather, None, &opts).expect("classify feather"),
        FileClass::Structured
    );

    let sqlite2 = b"** This file contains an SQLite 2.1 database **\x00\x00\x00\x00\x00";
    assert_eq!(
        detect_bytes(sqlite2, &opts)
            .expect("detect sqlite2")
            .format_id
            .as_deref(),
        Some("sqlite2")
    );
    assert_eq!(
        classify_bytes(sqlite2, None, &opts).expect("classify sqlite2"),
        FileClass::Structured
    );

    // 6. Audacity 3.x AUP3 (SQLite3 with application_id "AUDY")
    let mut aup3 = vec![0u8; 100];
    aup3[0..16].copy_from_slice(b"SQLite format 3\0");
    aup3[16..18].copy_from_slice(&4096u16.to_be_bytes());
    aup3[18] = 1;
    aup3[19] = 1;
    aup3[68..72].copy_from_slice(b"AUDY");
    let rep_aup3 = detect_bytes(&aup3, &opts).expect("detect aup3");
    assert_eq!(rep_aup3.format_id.as_deref(), Some("aup3"));
    assert_eq!(rep_aup3.container_id.as_deref(), Some("sqlite3"));
    assert_eq!(
        detect_bytes_core(&aup3, &opts)
            .expect("core aup3")
            .format_id,
        Some("aup3")
    );
    assert_eq!(
        classify_bytes(&aup3, None, &opts).expect("classify aup3"),
        FileClass::Structured
    );

    // 7. Real SID (RSID), netCDF CDF-2 & CDF-5, Deluxe Paint PBM
    let rsid = b"RSID\x00\x02\x00\x7c\x00\x00";
    assert_eq!(
        detect_bytes(rsid, &opts)
            .expect("detect rsid")
            .format_id
            .as_deref(),
        Some("sid")
    );
    assert_eq!(
        detect_bytes(b"CDF\x02\x00\x00\x00\x00", &opts)
            .expect("detect cdf2")
            .format_id
            .as_deref(),
        Some("netcdf")
    );
    assert_eq!(
        detect_bytes(b"CDF\x05\x00\x00\x00\x00", &opts)
            .expect("detect cdf5")
            .format_id
            .as_deref(),
        Some("netcdf")
    );
    assert_eq!(
        detect_bytes(b"FORM\x00\x00\x00\x10PBM BMHD", &opts)
            .expect("detect dp pbm")
            .format_id
            .as_deref(),
        Some("ilbm")
    );
}
