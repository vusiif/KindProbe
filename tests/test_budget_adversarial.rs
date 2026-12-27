use kindprobe::budget::DetectOptions;
use kindprobe::{detect_path, Identification, Inspection};
use std::path::Path;

#[test]
fn test_budget_xml_depth() {
    let options = DetectOptions::default();

    // Deep XML fixture has 80 nested levels (budget is 64)
    let rep = detect_path(Path::new("fixtures/budget_xml_deep.docx"), &options).unwrap();
    assert_eq!(rep.identification, Identification::Format);
    assert_eq!(rep.format_id.as_deref(), Some("docx"));
    assert_eq!(rep.inspection, Inspection::Limited);
    assert!(rep
        .warnings
        .iter()
        .any(|w| w.code == "budget.xml_depth_exceeded"));
}

#[test]
fn test_empty_and_truncated() {
    let options = DetectOptions::default();

    // Empty file
    let rep = detect_path(Path::new("fixtures/empty_file.bin"), &options).unwrap();
    assert_eq!(rep.identification, Identification::Unknown);
    assert!(rep.warnings.iter().any(|w| w.code == "input.empty"));

    // Truncated PNG
    let rep = detect_path(Path::new("fixtures/truncated_png.png"), &options).unwrap();
    assert_eq!(rep.identification, Identification::Unknown);
    assert!(rep.warnings.iter().any(|w| w.code == "input.truncated"));

    // Truncated PDF
    let rep = detect_path(Path::new("fixtures/truncated_pdf.pdf"), &options).unwrap();
    assert_eq!(rep.identification, Identification::Unknown);
    assert!(rep.warnings.iter().any(|w| w.code == "input.truncated"));

    // Truncated ZIP
    let rep = detect_path(Path::new("fixtures/truncated_zip.zip"), &options).unwrap();
    assert_eq!(rep.identification, Identification::ContainerOnly);
    assert_eq!(rep.container_id.as_deref(), Some("zip"));
    assert_eq!(rep.inspection, Inspection::Limited);

    // Truncated CFB
    let rep = detect_path(Path::new("fixtures/truncated_cfb.doc"), &options).unwrap();
    assert_eq!(rep.identification, Identification::ContainerOnly);
    assert_eq!(rep.container_id.as_deref(), Some("cfb"));
    assert_eq!(rep.inspection, Inspection::Limited);

    // Random garbage
    let rep = detect_path(Path::new("fixtures/random_garbage.bin"), &options).unwrap();
    assert_eq!(rep.identification, Identification::Unknown);
    assert!(rep.warnings.iter().any(|w| w.code == "format.unknown"));
}

#[test]
fn test_real_io_errors_return_err() {
    use kindprobe::detect_reader;
    use kindprobe::model::DetectError;
    use std::io::{self, Read, Seek, SeekFrom};

    struct FailingReader {
        fail_read: bool,
        fail_seek: bool,
    }

    impl Read for FailingReader {
        fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
            if self.fail_read {
                Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "simulated broken pipe",
                ))
            } else {
                Ok(0)
            }
        }
    }

    impl Seek for FailingReader {
        fn seek(&mut self, _pos: SeekFrom) -> io::Result<u64> {
            if self.fail_seek {
                Err(io::Error::other("simulated seek error"))
            } else {
                Ok(0)
            }
        }
    }

    let options = DetectOptions::default();

    // 1. Read failure
    let mut r1 = FailingReader {
        fail_read: true,
        fail_seek: false,
    };
    match detect_reader(&mut r1, &options) {
        Err(DetectError::Io(e)) => assert_eq!(e.kind(), io::ErrorKind::BrokenPipe),
        other => panic!("Expected DetectError::Io, got {:?}", other),
    }

    // 2. Seek failure
    let mut r2 = FailingReader {
        fail_read: false,
        fail_seek: true,
    };
    match detect_reader(&mut r2, &options) {
        Err(DetectError::Io(e)) => assert_eq!(e.kind(), io::ErrorKind::Other),
        other => panic!("Expected DetectError::Io, got {:?}", other),
    }
}

#[test]
fn test_budget_zip_directory_window() {
    let options = DetectOptions {
        max_zip_directory_window: 10,
        ..Default::default()
    };

    let rep = detect_path(Path::new("fixtures/plain_zip.zip"), &options).unwrap();
    assert_eq!(rep.identification, Identification::ContainerOnly);
    assert_eq!(rep.inspection, Inspection::Limited);
    assert!(rep
        .warnings
        .iter()
        .any(|w| w.code == "budget.zip_directory_window_exceeded"));
}

#[test]
fn test_budget_total_decompressed_bytes() {
    let options = DetectOptions {
        max_total_decompressed_bytes: 50,
        ..Default::default()
    };

    let rep = detect_path(Path::new("fixtures/true_docx.docx"), &options).unwrap();
    assert_eq!(rep.identification, Identification::ContainerOnly);
    assert_eq!(rep.inspection, Inspection::Limited);
    assert!(rep
        .warnings
        .iter()
        .any(|w| w.code == "budget.total_decompressed_exceeded"));
}

#[test]
fn test_cfb_entries_budget_and_stats() {
    let options = DetectOptions::default();

    // 1. Verify entries_inspected is populated (> 0)
    let rep = detect_path(Path::new("fixtures/plain_cfb.cfb"), &options).unwrap();
    assert!(
        rep.stats.entries_inspected > 0,
        "entries_inspected must be > 0 for CFB files"
    );

    // 2. Verify max_entries triggers budget.entries_exceeded
    let restricted_options = DetectOptions {
        max_entries: 1,
        ..Default::default()
    };

    let rep_limited =
        detect_path(Path::new("fixtures/plain_cfb.cfb"), &restricted_options).unwrap();
    assert_eq!(rep_limited.inspection, Inspection::Limited);
    assert!(rep_limited
        .warnings
        .iter()
        .any(|w| w.code == "budget.entries_exceeded"));

    // 3. Pre-parse directory sector cap stops excessive directory chains before CompoundFile::open
    //    even if subsequent chained sectors point out-of-bounds or contain malformed data.
    let mut forged_cfb = vec![0u8; 512 * 4];
    forged_cfb[..8].copy_from_slice(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]);
    forged_cfb[24..26].copy_from_slice(&0x003Eu16.to_le_bytes()); // minor version
    forged_cfb[26..28].copy_from_slice(&0x0003u16.to_le_bytes()); // major v3
    forged_cfb[28..30].copy_from_slice(&0xFFFEu16.to_le_bytes()); // byte order
    forged_cfb[30..32].copy_from_slice(&9u16.to_le_bytes()); // 512-byte sectors
    forged_cfb[32..34].copy_from_slice(&6u16.to_le_bytes()); // 64-byte mini sectors
    forged_cfb[44..48].copy_from_slice(&1u32.to_le_bytes()); // num FAT sectors
    forged_cfb[48..52].copy_from_slice(&1u32.to_le_bytes()); // first dir sector = 1
    forged_cfb[76..80].copy_from_slice(&0u32.to_le_bytes()); // DIFAT[0] = FAT sector 0
    for idx in 1..109 {
        let off = 76 + idx * 4;
        forged_cfb[off..off + 4].copy_from_slice(&0xFFFFFFFFu32.to_le_bytes());
    }
    // FAT sector 0 (file offset 512): sector 1 points to invalid/huge sector 99999 (never reached!)
    forged_cfb[512..516].copy_from_slice(&0xFFFFFFFDu32.to_le_bytes()); // FATSECT
    forged_cfb[516..520].copy_from_slice(&99_999u32.to_le_bytes()); // dir sector 1 -> unreachable
                                                                    // Dir sector 1 (file offset 1024): 4 active entries (> max_entries = 2)
    for slot in 0..4 {
        let entry_off = 1024 + slot * 128;
        forged_cfb[entry_off + 66] = if slot == 0 { 5 } else { 2 }; // Root + 3 streams
    }
    let precheck_opts = DetectOptions {
        max_entries: 2,
        ..Default::default()
    };
    let rep_precheck =
        kindprobe::detect_bytes(&forged_cfb, &precheck_opts).expect("precheck cfb report");
    assert_eq!(rep_precheck.identification, Identification::ContainerOnly);
    assert_eq!(rep_precheck.inspection, Inspection::Limited);
    assert!(rep_precheck
        .warnings
        .iter()
        .any(|w| w.code == "budget.entries_exceeded"));
}

fn stored_zip_with_names(names: &[&[u8]]) -> Vec<u8> {
    let mut zip = Vec::new();
    let mut directory = Vec::new();
    for name in names {
        let offset = u32::try_from(zip.len()).unwrap();
        let name_len = u16::try_from(name.len()).unwrap();

        let mut local = [0; 30];
        local[..4].copy_from_slice(b"PK\x03\x04");
        local[4] = 20;
        local[26..28].copy_from_slice(&name_len.to_le_bytes());
        zip.extend_from_slice(&local);
        zip.extend_from_slice(name);

        let mut record = [0; 46];
        record[..4].copy_from_slice(b"PK\x01\x02");
        record[4] = 20;
        record[6] = 20;
        record[28..30].copy_from_slice(&name_len.to_le_bytes());
        record[42..46].copy_from_slice(&offset.to_le_bytes());
        directory.extend_from_slice(&record);
        directory.extend_from_slice(name);
    }

    let count = u16::try_from(names.len()).unwrap().to_le_bytes();
    let cd_size = u32::try_from(directory.len()).unwrap();
    let cd_offset = u32::try_from(zip.len()).unwrap();
    let mut end = [0; 22];
    end[..4].copy_from_slice(b"PK\x05\x06");
    end[8..10].copy_from_slice(&count);
    end[10..12].copy_from_slice(&count);
    end[12..16].copy_from_slice(&cd_size.to_le_bytes());
    end[16..20].copy_from_slice(&cd_offset.to_le_bytes());
    zip.extend_from_slice(&directory);
    zip.extend_from_slice(&end);
    zip
}

#[test]
fn test_zip_conflicting_duplicate_entries() {
    let cases: &[(&[&[u8]], &str)] = &[
        (
            &[b"test.txt", b"test.txt"],
            "Duplicate ZIP entry detected: 'test.txt'",
        ),
        (
            &[b"dir/item", b"dir//item"],
            "Conflicting normalized ZIP path detected: 'dir/item'",
        ),
        (
            &[b"dir//item", b"dir/item"],
            "Conflicting normalized ZIP path detected: 'dir/item'",
        ),
        (
            &[b"/dir/item", b"dir//item"],
            "Conflicting normalized ZIP path detected: 'dir/item'",
        ),
        (
            &[b"dir//item", b"dir/item", b"dir/item"],
            "Duplicate ZIP entry detected: 'dir/item'",
        ),
        (
            &[b"dir/item", b"dir//item", b"dir//item"],
            "Duplicate ZIP entry detected: 'dir//item'",
        ),
        (
            &[b"other//name", b"other/name", b"a", b"a", b"b", b"b"],
            "Duplicate ZIP entry detected: 'a'",
        ),
        (
            &[b"dir/", b"dir"],
            "Conflicting normalized ZIP path detected: 'dir'",
        ),
        (&[b"", b" ", b""], "Duplicate ZIP entry detected: ''"),
        (
            &[b"x/\x80", b"x/\x81"],
            "Conflicting normalized ZIP path detected: 'x/�'",
        ),
        (
            &[b"x/\x80", "x/�".as_bytes(), b"x/\x80"],
            "Duplicate ZIP entry detected: 'x/�'",
        ),
    ];

    for padding in [0, 30, 33] {
        let prefix: Vec<_> = (0..padding).map(|i| format!("file_{i}.bin")).collect();
        for &(suffix, warning) in cases {
            let names: Vec<_> = prefix
                .iter()
                .map(|s| s.as_bytes())
                .chain(suffix.iter().copied())
                .collect();
            let zip = stored_zip_with_names(&names);
            let report = kindprobe::detect_bytes(&zip, &DetectOptions::default()).unwrap();
            assert_eq!(
                report.identification,
                Identification::ContainerOnly,
                "{names:?}"
            );
            assert_eq!(report.inspection, Inspection::Ambiguous, "{names:?}");
            let conflict = report
                .warnings
                .iter()
                .find(|w| w.code == "zip.conflicting_entries");
            assert_eq!(
                conflict.map(|w| w.message.as_str()),
                Some(warning),
                "{names:?}"
            );
        }
    }
}

#[test]
fn test_zip_distinct_names_normalizing_to_empty() {
    for padding in [0, 33] {
        let prefix: Vec<_> = (0..padding).map(|i| format!("file_{i}.bin")).collect();
        let empty_names: &[&[u8]] = &[b"", b" ", b"\t"];
        let names: Vec<_> = prefix
            .iter()
            .map(|s| s.as_bytes())
            .chain(empty_names.iter().copied())
            .collect();
        let zip = stored_zip_with_names(&names);
        let report = kindprobe::detect_bytes(&zip, &DetectOptions::default()).unwrap();
        assert_eq!(report.format_id.as_deref(), Some("zip"));
        assert_eq!(report.inspection, Inspection::Complete);
        assert!(report.warnings.is_empty());
    }
}

#[test]
fn test_zip_underreported_directory_count_after_name_index_growth() {
    let names: Vec<_> = (0..33).map(|i| format!("file_{i}.bin")).collect();
    let raw_names: Vec<_> = names.iter().map(|name| name.as_bytes()).collect();
    let mut zip = stored_zip_with_names(&raw_names);
    let directory_end_record = zip.len() - 22;
    let count = 32u16.to_le_bytes();
    zip[directory_end_record + 8..directory_end_record + 10].copy_from_slice(&count);
    zip[directory_end_record + 10..directory_end_record + 12].copy_from_slice(&count);

    let report = kindprobe::detect_bytes(&zip, &DetectOptions::default()).unwrap();
    assert_eq!(report.inspection, Inspection::Limited);
    assert!(report
        .warnings
        .iter()
        .any(|warning| warning.code == "zip.truncated_or_corrupted"));
}

#[test]
fn test_decompress_limit_reader_exact_and_overflow_boundaries() {
    use kindprobe::budget::DecompressLimitReader;
    use std::io::{Cursor, Read};

    let limit = 256 * 1024; // 256 KiB

    // Case 1: Exact 256 KiB stream
    let exact_data = vec![b'A'; limit];
    let mut reader = DecompressLimitReader::new(Cursor::new(&exact_data), limit);
    let mut out = Vec::new();
    let res = reader.read_to_end(&mut out);
    assert!(res.is_ok(), "reading exactly 256 KiB to EOF must succeed");
    assert_eq!(out.len(), limit);
    assert!(
        !reader.is_exceeded(),
        "must NOT report exceeded when input exactly equals limit and ends"
    );

    // Case 2: 256 KiB + 1 byte stream (truly exceeded)
    let overflow_data = vec![b'A'; limit + 1];
    let mut reader = DecompressLimitReader::new(Cursor::new(&overflow_data), limit);
    let mut out = Vec::new();
    let res = reader.read_to_end(&mut out);
    assert!(
        res.is_err(),
        "reading 256 KiB + 1 must error when exceeding limit"
    );
    assert!(
        reader.is_exceeded(),
        "must report exceeded when input has extra byte beyond limit"
    );
}
