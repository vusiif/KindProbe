use kindprobe::budget::DetectOptions;
use kindprobe::extension::compare_extension;
use kindprobe::{detect_bytes, ExtensionStatus, Identification, Inspection, Verification};
use std::ffi::OsStr;
use std::io::{Cursor, Write};

fn create_cfb_xls(stream_name: &str, biff_version: u16) -> Vec<u8> {
    let cursor = Cursor::new(Vec::new());
    let mut comp = cfb::CompoundFile::create(cursor).expect("create cfb");

    // BIFF BOF record: opcode = 0x0809, length = 16, version = biff_version, substream = 0x0005 (Workbook)
    let mut bof = [0u8; 16];
    bof[0..2].copy_from_slice(&0x0809u16.to_le_bytes()); // BOF
    bof[2..4].copy_from_slice(&16u16.to_le_bytes()); // len
    bof[4..6].copy_from_slice(&biff_version.to_le_bytes()); // vers
    bof[6..8].copy_from_slice(&0x0005u16.to_le_bytes()); // dt = Workbook

    {
        let mut stream = comp
            .create_stream(format!("/{}", stream_name))
            .expect("create stream");
        stream.write_all(&bof).expect("write bof");
        // Write extra padding bytes
        stream.write_all(&[0u8; 48]).expect("write padding");
    }

    let inner = comp.into_inner();
    inner.into_inner()
}

fn create_cfb_ppt(has_current_user: bool, ppt_stream_len: usize) -> Vec<u8> {
    let cursor = Cursor::new(Vec::new());
    let mut comp = cfb::CompoundFile::create(cursor).expect("create cfb");

    let mut ppt_data = vec![0xAAu8; ppt_stream_len];
    if ppt_data.len() >= 8 {
        // MS-PPT DocumentContainer RecordHeader: recVer=0x0F, recInstance=0, recType=0x03E8
        ppt_data[0..2].copy_from_slice(&0x000Fu16.to_le_bytes());
        ppt_data[2..4].copy_from_slice(&0x03E8u16.to_le_bytes());
        ppt_data[4..8].copy_from_slice(&((ppt_stream_len - 8) as u32).to_le_bytes());
    }
    {
        let mut stream = comp
            .create_stream("/PowerPoint Document")
            .expect("create ppt stream");
        stream.write_all(&ppt_data).expect("write ppt");
    }

    if has_current_user {
        let mut cu = [0u8; 20];
        cu[0..2].copy_from_slice(&0x0000u16.to_le_bytes());
        cu[2..4].copy_from_slice(&0x0FF6u16.to_le_bytes()); // RT_CurrentUserAtom
        cu[4..8].copy_from_slice(&20u32.to_le_bytes());
        cu[8..12].copy_from_slice(&20u32.to_le_bytes());
        cu[12..16].copy_from_slice(&0xE391_C05Fu32.to_le_bytes());
        let mut user_stream = comp
            .create_stream("/Current User")
            .expect("create user stream");
        user_stream.write_all(&cu).expect("write user");
    }

    let inner = comp.into_inner();
    inner.into_inner()
}

#[test]
fn test_detect_xls_biff8_success() {
    let data = create_cfb_xls("Workbook", 0x0600); // Excel 97-2003 BIFF8
    let rep = detect_bytes(&data, &DetectOptions::default()).expect("detect xls");

    assert_eq!(rep.identification, Identification::Format);
    assert_eq!(rep.format_id.as_deref(), Some("xls"));
    assert_eq!(rep.category, "document");
    assert_eq!(rep.container_id.as_deref(), Some("cfb"));
    assert_eq!(rep.verification, Verification::Structure);
    assert_eq!(rep.inspection, Inspection::Complete);
    assert_eq!(rep.recommended_extension.as_deref(), Some("xls"));
    assert_eq!(rep.accepted_extensions, vec!["xls", "xlt"]);
    assert!(rep.evidence.iter().any(|e| e.code == "cfb.workbook_stream"));
    assert!(rep.evidence.iter().any(|e| e.code == "cfb.biff_record"));

    // Extension matching
    assert_eq!(
        compare_extension(&rep, Some(OsStr::new("xls"))),
        ExtensionStatus::Match
    );
    assert_eq!(
        compare_extension(&rep, Some(OsStr::new("XLT"))),
        ExtensionStatus::Match
    );
    assert_eq!(
        compare_extension(&rep, Some(OsStr::new("docx"))),
        ExtensionStatus::Mismatch
    );
    assert_eq!(
        compare_extension(&rep, Some(OsStr::new("ppt"))),
        ExtensionStatus::Mismatch
    );
}

#[test]
fn test_detect_xls_biff5_book_stream() {
    let data = create_cfb_xls("Book", 0x0500); // Excel 5.0/95 BIFF5
    let rep = detect_bytes(&data, &DetectOptions::default()).expect("detect biff5");

    assert_eq!(rep.identification, Identification::Format);
    assert_eq!(rep.format_id.as_deref(), Some("xls"));
    assert_eq!(rep.container_id.as_deref(), Some("cfb"));
    assert_eq!(rep.verification, Verification::Structure);
}

#[test]
fn test_detect_ppt_success() {
    let data = create_cfb_ppt(true, 64);
    let rep = detect_bytes(&data, &DetectOptions::default()).expect("detect ppt");

    assert_eq!(rep.identification, Identification::Format);
    assert_eq!(rep.format_id.as_deref(), Some("ppt"));
    assert_eq!(rep.category, "document");
    assert_eq!(rep.container_id.as_deref(), Some("cfb"));
    assert_eq!(rep.verification, Verification::Structure);
    assert_eq!(rep.inspection, Inspection::Complete);
    assert_eq!(rep.recommended_extension.as_deref(), Some("ppt"));
    assert_eq!(rep.accepted_extensions, vec!["ppt", "pot", "pps"]);
    assert!(rep
        .evidence
        .iter()
        .any(|e| e.code == "cfb.powerpoint_stream"));
    assert!(rep
        .evidence
        .iter()
        .any(|e| e.code == "cfb.current_user_stream"));

    // Extension matching
    assert_eq!(
        compare_extension(&rep, Some(OsStr::new("ppt"))),
        ExtensionStatus::Match
    );
    assert_eq!(
        compare_extension(&rep, Some(OsStr::new("pot"))),
        ExtensionStatus::Match
    );
    assert_eq!(
        compare_extension(&rep, Some(OsStr::new("pps"))),
        ExtensionStatus::Match
    );
    assert_eq!(
        compare_extension(&rep, Some(OsStr::new("pdf"))),
        ExtensionStatus::Mismatch
    );
}

#[test]
fn test_detect_ppt_without_current_user() {
    let data = create_cfb_ppt(false, 40);
    let rep = detect_bytes(&data, &DetectOptions::default()).expect("detect ppt");

    assert_eq!(rep.identification, Identification::Format);
    assert_eq!(rep.format_id.as_deref(), Some("ppt"));
    assert!(rep
        .evidence
        .iter()
        .any(|e| e.code == "cfb.powerpoint_stream"));
    assert!(!rep
        .evidence
        .iter()
        .any(|e| e.code == "cfb.current_user_stream"));
}

#[test]
fn test_detect_xls_invalid_bof() {
    let cursor = Cursor::new(Vec::new());
    let mut comp = cfb::CompoundFile::create(cursor).expect("create cfb");

    // Invalid opcode 0x1234
    let mut bof = [0u8; 16];
    bof[0..2].copy_from_slice(&0x1234u16.to_le_bytes());
    {
        let mut stream = comp.create_stream("/Workbook").expect("create stream");
        stream.write_all(&bof).expect("write bof");
    }

    let inner = comp.into_inner();
    let data = inner.into_inner();

    let rep = detect_bytes(&data, &DetectOptions::default()).expect("detect invalid bof");
    assert_eq!(rep.identification, Identification::ContainerOnly);
    assert_eq!(rep.format_id, None);
    assert_eq!(rep.container_id.as_deref(), Some("cfb"));
    assert!(rep
        .warnings
        .iter()
        .any(|w| w.code == "cfb.invalid_biff_bof"));
}

#[test]
fn test_detect_xls_unsupported_biff_version() {
    let data = create_cfb_xls("Workbook", 0x0200); // BIFF2 (not supported in CFB)
    let rep = detect_bytes(&data, &DetectOptions::default()).expect("detect biff2");

    assert_eq!(rep.identification, Identification::ContainerOnly);
    assert_eq!(rep.format_id, None);
    assert!(rep
        .warnings
        .iter()
        .any(|w| w.code == "cfb.unsupported_biff_version"));
}

#[test]
fn test_detect_ppt_stream_too_short() {
    let data = create_cfb_ppt(false, 16); // < 32 bytes
    let rep = detect_bytes(&data, &DetectOptions::default()).expect("detect short ppt");

    assert_eq!(rep.identification, Identification::ContainerOnly);
    assert_eq!(rep.format_id, None);
    assert!(rep
        .warnings
        .iter()
        .any(|w| w.code == "cfb.invalid_powerpoint_stream"));
}

#[test]
fn test_detect_ppt_forged_garbage_stream() {
    let cursor = Cursor::new(Vec::new());
    let mut comp = cfb::CompoundFile::create(cursor).expect("create cfb");
    {
        let mut stream = comp
            .create_stream("/PowerPoint Document")
            .expect("create ppt");
        stream.write_all(&[0xAAu8; 64]).expect("write garbage");
    }
    let data = comp.into_inner().into_inner();
    let rep = detect_bytes(&data, &DetectOptions::default()).expect("detect forged ppt");

    assert_eq!(rep.identification, Identification::ContainerOnly);
    assert_eq!(rep.format_id, None);
    assert!(rep
        .warnings
        .iter()
        .any(|w| w.code == "cfb.invalid_powerpoint_stream"));
}

#[test]
fn test_cfb_large_ppt_and_xls_streams_stay_bounded_in_source_reads() {
    let opts = DetectOptions::default();

    // 256 KiB PowerPoint Document stream: only the 8-byte RecordHeader + Current User header
    // need to be read, never the whole 256 KiB stream.
    let big_ppt = create_cfb_ppt(true, 256 * 1024);
    let rep_ppt = detect_bytes(&big_ppt, &opts).expect("detect large ppt");
    assert_eq!(rep_ppt.identification, Identification::Format);
    assert_eq!(rep_ppt.format_id.as_deref(), Some("ppt"));
    assert_eq!(rep_ppt.inspection, Inspection::Complete);
    assert!(
        rep_ppt.stats.source_bytes_read < 32 * 1024,
        "large PPT read too many bytes: {}",
        rep_ppt.stats.source_bytes_read
    );

    // 128 KiB Excel Workbook stream: only the BOF record needs to be read.
    let cursor = Cursor::new(Vec::new());
    let mut comp = cfb::CompoundFile::create(cursor).expect("create cfb");
    let mut wb = vec![0u8; 128 * 1024];
    wb[0..2].copy_from_slice(&0x0809u16.to_le_bytes());
    wb[2..4].copy_from_slice(&16u16.to_le_bytes());
    wb[4..6].copy_from_slice(&0x0600u16.to_le_bytes());
    wb[6..8].copy_from_slice(&0x0005u16.to_le_bytes());
    {
        let mut s = comp.create_stream("/Workbook").expect("create workbook");
        s.write_all(&wb).expect("write workbook");
    }
    let big_xls = comp.into_inner().into_inner();
    let rep_xls = detect_bytes(&big_xls, &opts).expect("detect large xls");
    assert_eq!(rep_xls.identification, Identification::Format);
    assert_eq!(rep_xls.format_id.as_deref(), Some("xls"));
    assert_eq!(rep_xls.inspection, Inspection::Complete);
    assert!(
        rep_xls.stats.source_bytes_read < 32 * 1024,
        "large XLS read too many bytes: {}",
        rep_xls.stats.source_bytes_read
    );
}

#[test]
fn test_cfb_small_source_budget_never_confirms_ppt_when_current_user_exceeds_budget() {
    use kindprobe::detect_path;
    use std::path::Path;

    let ppt_path = Path::new("fixtures/corpus-v2/powerpoint-field-log.ppt");
    let xls_path = Path::new("fixtures/corpus-v2/excel-field-log.xls");

    // Default budget: bounded source reads on real exported corpus fixtures
    let default_opts = DetectOptions::default();
    let ppt_default = detect_path(ppt_path, &default_opts).expect("detect corpus ppt");
    assert_eq!(ppt_default.format_id.as_deref(), Some("ppt"));
    assert_eq!(ppt_default.inspection, Inspection::Complete);
    assert!(
        ppt_default.stats.source_bytes_read <= 24 * 1024,
        "expected <= 24 KiB for corpus PPT, got {}",
        ppt_default.stats.source_bytes_read
    );

    let xls_default = detect_path(xls_path, &default_opts).expect("detect corpus xls");
    assert_eq!(xls_default.format_id.as_deref(), Some("xls"));
    assert_eq!(xls_default.inspection, Inspection::Complete);
    assert!(
        xls_default.stats.source_bytes_read <= 16 * 1024,
        "expected <= 16 KiB for corpus XLS, got {}",
        xls_default.stats.source_bytes_read
    );

    // Small budget sweep (4, 8, 16, 64 KiB): when Limited, PPT must stay ContainerOnly
    // rather than confirming format_id = Some("ppt") after a budgeted Current User failure.
    for budget in [4 * 1024, 8 * 1024, 16 * 1024, 64 * 1024] {
        let opts = DetectOptions {
            max_source_bytes_read: budget,
            ..Default::default()
        };
        let rep = detect_path(ppt_path, &opts).expect("detect ppt under tight budget");
        if rep.inspection == Inspection::Limited {
            assert_eq!(
                rep.identification,
                Identification::ContainerOnly,
                "budget={budget} reported Limited but still confirmed {:?}",
                rep.format_id
            );
            assert_eq!(rep.format_id, None, "budget={budget}");
            assert!(
                rep.warnings
                    .iter()
                    .any(|w| w.code == "budget.source_read_exceeded"),
                "budget={budget} missing budget.source_read_exceeded: {:?}",
                rep.warnings
            );
        } else {
            assert_eq!(rep.format_id.as_deref(), Some("ppt"), "budget={budget}");
        }
    }

    // With 4 KiB stream buffer, 64 KiB budget completes PPT and 16 KiB completes XLS.
    let ppt_64k = detect_path(
        ppt_path,
        &DetectOptions {
            max_source_bytes_read: 64 * 1024,
            ..Default::default()
        },
    )
    .expect("detect ppt 64k");
    assert_eq!(ppt_64k.format_id.as_deref(), Some("ppt"));
    assert_eq!(ppt_64k.inspection, Inspection::Complete);

    let xls_16k = detect_path(
        xls_path,
        &DetectOptions {
            max_source_bytes_read: 16 * 1024,
            ..Default::default()
        },
    )
    .expect("detect xls 16k");
    assert_eq!(xls_16k.format_id.as_deref(), Some("xls"));
    assert_eq!(xls_16k.inspection, Inspection::Complete);
}
