use std::path::Path;

use kindprobe::budget::DetectOptions;
use kindprobe::classify::{
    classify_by_name, classify_by_path, classify_bytes, classify_from_detection, classify_path,
    classify_with_core, classify_with_report, compound_suffixes, exact_source_text_names,
    extension_classes, format_classes, is_json_prefix, is_xml_prefix, lookup_format_class,
    sniff_text_head, FileClass, CLASSIFY_HEAD_BYTES, JSON_MAX_DEPTH,
};
use kindprobe::{detect_bytes, detect_bytes_core, Identification};

#[test]
fn test_static_tables_sorted_unique_and_complete() {
    let suffixes = compound_suffixes();
    assert_eq!(suffixes.len(), 7);
    for w in suffixes.windows(2) {
        assert!(
            w[0].as_bytes() < w[1].as_bytes(),
            "suffixes not sorted: {:?}",
            w
        );
    }
    for &s in suffixes {
        assert!(s.is_ascii() && s == s.to_ascii_lowercase());
        assert!(s.starts_with('.'));
    }

    let exts = extension_classes();
    assert_eq!(exts.len(), 335);
    let mut c_comp = 0usize;
    let mut c_exec = 0usize;
    let mut c_struct = 0usize;
    let mut c_text = 0usize;
    for w in exts.windows(2) {
        assert!(
            w[0].0.as_bytes() < w[1].0.as_bytes(),
            "extensions not strictly sorted: {:?} vs {:?}",
            w[0],
            w[1]
        );
    }
    for &(ext, cls) in exts {
        assert!(ext.is_ascii() && ext == ext.to_ascii_lowercase());
        assert!(ext.starts_with('.'));
        match cls {
            FileClass::Compressed => c_comp += 1,
            FileClass::ExecutableLib => c_exec += 1,
            FileClass::Structured => c_struct += 1,
            FileClass::SourceText => c_text += 1,
            FileClass::OtherCompressible => panic!("unexpected OtherCompressible in ext table"),
        }
    }
    assert_eq!(c_comp, 80);
    assert_eq!(c_exec, 36);
    assert_eq!(c_struct, 56);
    assert_eq!(c_text, 163);

    let exact = exact_source_text_names();
    assert_eq!(exact.len(), 22);
    for w in exact.windows(2) {
        assert!(
            w[0].as_bytes() < w[1].as_bytes(),
            "exact names not sorted: {:?}",
            w
        );
    }
    for &name in exact {
        assert!(name.is_ascii() && name == name.to_ascii_lowercase());
        assert!(!name.contains('.'));
    }

    let formats = format_classes();
    assert_eq!(formats.len(), 563);
    for w in formats.windows(2) {
        assert!(
            w[0].0.as_bytes() < w[1].0.as_bytes(),
            "formats not strictly sorted: {:?} vs {:?}",
            w[0],
            w[1]
        );
    }
    assert_eq!(lookup_format_class("text"), Some(FileClass::SourceText));
    assert_eq!(lookup_format_class("pdf"), Some(FileClass::Compressed));
    assert_eq!(lookup_format_class("zip"), Some(FileClass::Compressed));
    assert_eq!(lookup_format_class("jmod"), Some(FileClass::Compressed));
    assert_eq!(lookup_format_class("xar"), Some(FileClass::Compressed));
    assert_eq!(
        lookup_format_class("ch8"),
        Some(FileClass::OtherCompressible)
    );
    assert_eq!(
        lookup_format_class("cdx"),
        Some(FileClass::OtherCompressible)
    );
    assert_eq!(lookup_format_class("pe"), Some(FileClass::ExecutableLib));
    assert_eq!(lookup_format_class("sqlite3"), Some(FileClass::Structured));
    assert_eq!(
        lookup_format_class("wav"),
        Some(FileClass::OtherCompressible)
    );
}

#[test]
fn test_classify_by_name_covers_every_appendix_entry() {
    for &suf in compound_suffixes() {
        let name = format!("archive{suf}");
        assert_eq!(
            classify_by_name(&name),
            FileClass::Compressed,
            "suffix {suf}"
        );
        let upper = name.to_ascii_uppercase();
        assert_eq!(
            classify_by_name(&upper),
            FileClass::Compressed,
            "uppercase suffix {upper}"
        );
    }

    for &(ext, expected) in extension_classes() {
        let sample = format!("sample{ext}");
        assert_eq!(classify_by_name(&sample), expected, "ext {ext}");
        let upper = format!("DIR/SUB\\SAMPLE{}", ext.to_ascii_uppercase());
        assert_eq!(classify_by_name(&upper), expected, "upper ext {upper}");
    }

    for &exact in exact_source_text_names() {
        assert_eq!(
            classify_by_name(exact),
            FileClass::SourceText,
            "exact {exact}"
        );
        let upper = format!("project/{}", exact.to_ascii_uppercase());
        assert_eq!(
            classify_by_name(&upper),
            FileClass::SourceText,
            "upper exact {upper}"
        );
    }
}

#[test]
fn test_classify_by_name_edge_cases() {
    // Empty, trailing slash, trailing dot
    assert_eq!(classify_by_name(""), FileClass::OtherCompressible);
    assert_eq!(classify_by_name("dir/"), FileClass::OtherCompressible);
    assert_eq!(classify_by_name("dir\\"), FileClass::OtherCompressible);
    assert_eq!(classify_by_name("file."), FileClass::OtherCompressible);
    assert_eq!(classify_by_name("file.rs."), FileClass::OtherCompressible);
    assert_eq!(classify_by_name("."), FileClass::OtherCompressible);
    assert_eq!(classify_by_name(".."), FileClass::OtherCompressible);

    // Leading single dot: only source_text ext table + exact table
    assert_eq!(classify_by_name(".gitignore"), FileClass::SourceText);
    assert_eq!(classify_by_name(".GITIGNORE"), FileClass::SourceText);
    assert_eq!(classify_by_name(".editorconfig"), FileClass::SourceText);
    assert_eq!(classify_by_name(".dockerignore"), FileClass::SourceText);
    assert_eq!(classify_by_name(".env"), FileClass::SourceText);
    assert_eq!(classify_by_name(".gitattributes"), FileClass::SourceText);
    assert_eq!(classify_by_name(".rs"), FileClass::SourceText);
    // Leading single dot NOT in source_text must NOT match compressed/structured/executable_lib
    assert_eq!(classify_by_name(".zip"), FileClass::OtherCompressible);
    assert_eq!(classify_by_name(".json"), FileClass::OtherCompressible);
    assert_eq!(classify_by_name(".exe"), FileClass::OtherCompressible);

    // No dot, not in exact table
    assert_eq!(
        classify_by_name("unknownfile"),
        FileClass::OtherCompressible
    );
    assert_eq!(classify_by_name("gitignore"), FileClass::OtherCompressible);

    // Multiple dots & compound suffix precedence
    assert_eq!(classify_by_name("foo.bar.json"), FileClass::Structured);
    assert_eq!(
        classify_by_name("backup.2026.tar.gz"),
        FileClass::Compressed
    );
    assert_eq!(
        classify_by_name("archive.tar.gz.txt"),
        FileClass::SourceText
    );
    assert_eq!(
        classify_by_name("archive.txt.tar.zst"),
        FileClass::Compressed
    );

    // Non-ASCII / Chinese file names and paths
    assert_eq!(classify_by_name("文档/报告.docx"), FileClass::Compressed);
    assert_eq!(classify_by_name("配置\\数据.JSON"), FileClass::Structured);
    assert_eq!(
        classify_by_name("没有后缀的中文文件"),
        FileClass::OtherCompressible
    );
    assert_eq!(classify_by_name("目录/说明.MD"), FileClass::SourceText);

    // Very long file name (> 256 bytes stack buffer fallback)
    let long_name = format!("{}.JSON", "A".repeat(400));
    assert_eq!(classify_by_name(&long_name), FileClass::Structured);
    let long_unknown = format!("{}.UNKNOWN", "B".repeat(400));
    assert_eq!(
        classify_by_name(&long_unknown),
        FileClass::OtherCompressible
    );

    // Path helper parity
    assert_eq!(
        classify_by_path(Path::new("src/main.rs")),
        FileClass::SourceText
    );
    assert_eq!(
        classify_by_path(Path::new("C:\\Users\\demo\\Makefile")),
        FileClass::SourceText
    );
}

#[test]
fn test_json_and_xml_prefix_state_machine() {
    // XML positives & BOM/whitespace
    assert!(is_xml_prefix(b"<?xml version=\"1.0\"?>"));
    assert!(is_xml_prefix(b"\xEF\xBB\xBF  \n\t<?xml version=\"1.0\"?>"));
    assert!(!is_xml_prefix(b"<root><child/></root>"));
    assert!(!is_xml_prefix(b"<?XML version=\"1.0\"?>"));

    // JSON positives
    assert!(is_json_prefix(b"{\"a\": 1}"));
    assert!(is_json_prefix(
        b"\xEF\xBB\xBF\r\n {\"k\": \"v\", \"n\": -12.34e+5}"
    ));
    assert!(is_json_prefix(b"[1, 2, 3]"));
    assert!(is_json_prefix(b"[true, false, null]"));
    assert!(is_json_prefix(b"{\"esc\": \"a\\nb\\t\\\"\\\\\\/\\u0041\"}"));

    // JSON valid truncated prefixes (must still have structural ',' or ':')
    assert!(is_json_prefix(b"{\"key\":"));
    assert!(is_json_prefix(b"{\"key\": \"unterminated string"));
    assert!(is_json_prefix(b"{\"key\": \"\\u12"));
    assert!(is_json_prefix(b"{\"key\": 123."));
    assert!(is_json_prefix(b"{\"key\": 1e+"));
    assert!(is_json_prefix(b"{\"key\": tr"));
    assert!(is_json_prefix(b"[1, "));
    assert!(is_json_prefix(b"[1, -"));
    assert!(is_json_prefix(b"[0, fa"));

    // JSON negatives: empty / no structural ',' or ':'
    assert!(!is_json_prefix(b""));
    assert!(!is_json_prefix(b"{}"));
    assert!(!is_json_prefix(b"[]"));
    assert!(!is_json_prefix(b"[1]"));
    assert!(!is_json_prefix(b"[\"a:b,c\"]"));
    assert!(!is_json_prefix(b"{\"unterminated_key_no_colon\""));

    // JSON negatives: TOML / JS / invalid syntax
    assert!(!is_json_prefix(b"[package]\nname = \"kindprobe\"\n"));
    assert!(!is_json_prefix(b"{foo: 1}"));
    assert!(!is_json_prefix(b"[1, 2,]"));
    assert!(!is_json_prefix(b"{\"a\": 1,}"));
    assert!(!is_json_prefix(b"{\"a\": 01}"));
    assert!(!is_json_prefix(b"{\"a\": \"bad\\x\"}"));
    assert!(!is_json_prefix(b"{\"a\": \"\\u123g\"}"));
    assert!(!is_json_prefix(b"{\"a\": \"ctrl\x01char\"}"));
    assert!(!is_json_prefix(b"{\"a\": 1} trailing"));
    assert!(!is_json_prefix(b"[1., 2]"));
    assert!(!is_json_prefix(b"[1e, 2]"));
    assert!(!is_json_prefix(b"[-, 2]"));

    // Depth boundary: exactly JSON_MAX_DEPTH (64) allowed, 65 rejected
    let mut depth_64 = vec![b'['; JSON_MAX_DEPTH];
    depth_64.extend_from_slice(b"1,2");
    depth_64.extend(std::iter::repeat_n(b']', JSON_MAX_DEPTH));
    assert!(is_json_prefix(&depth_64));

    let mut depth_65 = vec![b'['; JSON_MAX_DEPTH + 1];
    depth_65.extend_from_slice(b"1,2");
    depth_65.extend(std::iter::repeat_n(b']', JSON_MAX_DEPTH + 1));
    assert!(!is_json_prefix(&depth_65));

    // Even when a ':' appeared before depth overflow, depth > 64 must reject
    let mut obj_overflow = Vec::new();
    for _ in 0..=JSON_MAX_DEPTH {
        obj_overflow.extend_from_slice(b"{\"a\":");
    }
    assert!(!is_json_prefix(&obj_overflow));

    assert_eq!(sniff_text_head(b"{\"a\": 1}"), FileClass::Structured);
    assert_eq!(
        sniff_text_head(b"<?xml version=\"1.0\"?>"),
        FileClass::Structured
    );
    assert_eq!(
        sniff_text_head(b"[package]\nname = \"x\""),
        FileClass::SourceText
    );
    assert_eq!(sniff_text_head(b"{}"), FileClass::SourceText);
}

#[test]
fn test_content_classification_folding_and_mismatches() {
    let opts = DetectOptions::default();

    // 1. Plain text disguised as .jpg -> SourceText (content wins over .jpg)
    let cls = classify_bytes(b"hello plain text document\n", Some("fake.jpg"), &opts).unwrap();
    assert_eq!(cls, FileClass::SourceText);

    // 2. JSON text disguised as .jpg -> Structured (name is compressed, not source_text/structured,
    //    so falls through to XML/JSON head sniffer)
    let cls = classify_bytes(b"{\"hello\": \"world\"}\n", Some("fake.jpg"), &opts).unwrap();
    assert_eq!(cls, FileClass::Structured);

    // 3. JSON text named .rs -> SourceText (text step 2 trusts source_text/structured file name)
    let cls = classify_bytes(b"{\"hello\": \"world\"}\n", Some("macro.rs"), &opts).unwrap();
    assert_eq!(cls, FileClass::SourceText);

    // 4. YAML / TOML / CSV without extension MUST NOT be guessed from content -> SourceText
    //    (verifies main text subtypes fold to "text" before classification!)
    let yaml = b"---\nname: kindprobe\nversion: 1\n";
    assert_eq!(
        classify_bytes(yaml, Some("noext"), &opts).unwrap(),
        FileClass::SourceText
    );
    assert_eq!(
        classify_bytes(yaml, Some("config.yaml"), &opts).unwrap(),
        FileClass::Structured
    );

    let toml = b"[package]\nname = \"kindprobe\"\nversion = \"0.2.1\"\n";
    assert_eq!(
        classify_bytes(toml, Some("noext"), &opts).unwrap(),
        FileClass::SourceText
    );
    assert_eq!(
        classify_bytes(toml, Some("Cargo.toml"), &opts).unwrap(),
        FileClass::Structured
    );

    let csv = b"id,name,score\n1,alice,95\n2,bob,88\n";
    assert_eq!(
        classify_bytes(csv, Some("noext"), &opts).unwrap(),
        FileClass::SourceText
    );
    assert_eq!(
        classify_bytes(csv, Some("table.csv"), &opts).unwrap(),
        FileClass::Structured
    );

    // 5. PE executable disguised as .txt -> ExecutableLib
    let pe_bytes = std::fs::read("fixtures/real/sample.exe").unwrap();
    assert_eq!(
        classify_bytes(&pe_bytes, Some("readme.txt"), &opts).unwrap(),
        FileClass::ExecutableLib
    );

    // 6. JPEG without extension -> Compressed
    let jpg_bytes = std::fs::read("fixtures/exported/progressive.jpg").unwrap();
    assert_eq!(
        classify_bytes(&jpg_bytes, Some("noext"), &opts).unwrap(),
        FileClass::Compressed
    );
    assert_eq!(
        classify_bytes(&jpg_bytes, None, &opts).unwrap(),
        FileClass::Compressed
    );

    // 7. Extension collisions: .ts (TypeScript vs MPEG-TS), .dts (DeviceTree vs DTS audio), .vhd
    assert_eq!(classify_by_name("app.ts"), FileClass::SourceText);
    assert_eq!(
        classify_bytes(b"export const x: number = 1;\n", Some("app.ts"), &opts).unwrap(),
        FileClass::SourceText
    );
    // MPEG-TS sync packets (0x47 every 188 bytes x 4 packets, min_header_len = 565)
    let mut mpeg_ts = vec![0u8; 188 * 4];
    mpeg_ts[0] = 0x47;
    mpeg_ts[1] = 0x40;
    mpeg_ts[188] = 0x47;
    mpeg_ts[376] = 0x47;
    mpeg_ts[564] = 0x47;
    assert_eq!(
        classify_bytes(&mpeg_ts, Some("stream.ts"), &opts).unwrap(),
        FileClass::Compressed
    );

    assert_eq!(classify_by_name("board.dts"), FileClass::SourceText);
    let dts_audio = b"\x7F\xFE\x80\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00";
    assert_eq!(
        classify_bytes(dts_audio, Some("track.dts"), &opts).unwrap(),
        FileClass::Compressed
    );

    assert_eq!(classify_by_name("rtl.vhd"), FileClass::SourceText);
    let mut vhd_disk = vec![0u8; 512];
    vhd_disk[..8].copy_from_slice(b"conectix");
    assert_eq!(
        classify_bytes(&vhd_disk, Some("disk.vhd"), &opts).unwrap(),
        FileClass::OtherCompressible
    );

    // 8. Container folding: DOCX/XLSX -> zip -> Compressed; DOC -> cfb -> OtherCompressible
    let docx = std::fs::read("fixtures/true_docx.docx").unwrap();
    assert_eq!(
        classify_bytes(&docx, Some("renamed.txt"), &opts).unwrap(),
        FileClass::Compressed
    );
    let doc = std::fs::read("fixtures/true_doc.doc").unwrap();
    assert_eq!(
        classify_bytes(&doc, Some("renamed.zip"), &opts).unwrap(),
        FileClass::OtherCompressible
    );

    // 9. Text VMDK descriptor & ASCII STL fold to "text"
    let vmdk_desc = b"# Disk DescriptorFile\nversion=1\nCID=fffffffe\n";
    assert_eq!(
        classify_bytes(vmdk_desc, Some("disk.vmdk"), &opts).unwrap(),
        FileClass::SourceText
    );
    let ascii_stl = b"solid cube\n  facet normal 0 0 1\nendsolid cube\n";
    assert_eq!(
        classify_bytes(ascii_stl, Some("mesh.stl"), &opts).unwrap(),
        FileClass::SourceText
    );

    // 9b. XAR (macOS .pkg) classifies as Compressed regardless of extension
    let xar_hdr = b"xar!\x00\x1c\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00";
    assert_eq!(
        classify_bytes(xar_hdr, Some("installer.pkg"), &opts).unwrap(),
        FileClass::Compressed
    );
    assert_eq!(
        classify_bytes(xar_hdr, Some("noext"), &opts).unwrap(),
        FileClass::Compressed
    );

    // 10. Empty (0 byte) and 1-byte inputs
    assert_eq!(
        classify_bytes(b"", Some("empty.rs"), &opts).unwrap(),
        FileClass::SourceText
    );
    assert_eq!(
        classify_bytes(b"", Some("empty.bin"), &opts).unwrap(),
        FileClass::OtherCompressible
    );
    assert_eq!(
        classify_bytes(b"a", Some("one.json"), &opts).unwrap(),
        FileClass::Structured
    );
    assert_eq!(
        classify_bytes(b"\xFF", Some("one.bin"), &opts).unwrap(),
        FileClass::OtherCompressible
    );

    // 11. Generic ContainerOnly RIFF folds to None -> falls back to file name
    assert_eq!(
        classify_from_detection(
            Identification::ContainerOnly,
            None,
            Some("riff"),
            b"RIFF\x00\x00\x00\x00XXXX",
            Some("clip.avi"),
        ),
        FileClass::Compressed
    );
    assert_eq!(
        classify_from_detection(
            Identification::ContainerOnly,
            None,
            Some("zip"),
            b"PK\x03\x04",
            Some("broken.txt"),
        ),
        FileClass::Compressed
    );
    assert_eq!(
        classify_from_detection(
            Identification::ContainerOnly,
            None,
            Some("cfb"),
            b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1",
            Some("ole.zip"),
        ),
        FileClass::OtherCompressible
    );
}

#[test]
fn test_classify_path_bytes_core_and_report_parity_on_fixtures() {
    let opts = DetectOptions::default();
    let sample_paths = [
        "fixtures/valid_png.png",
        "fixtures/valid_pdf.pdf",
        "fixtures/true_docx.docx",
        "fixtures/true_doc.doc",
        "fixtures/plain_zip.zip",
        "fixtures/plain_cfb.cfb",
        "fixtures/empty_file.bin",
        "fixtures/random_garbage.bin",
        "fixtures/exported/data.json",
        "fixtures/exported/database.sqlite3",
        "fixtures/exported/image.png",
        "fixtures/exported/note.zip",
        "fixtures/exported/progressive.jpg",
        "fixtures/exported/sheet.xlsx",
        "fixtures/real/sample.exe",
        "fixtures/real/sample.elf",
        "fixtures/real/sample.wasm",
        "fixtures/real/sample.wav",
        "fixtures/real/sample.sqlite3",
        "fixtures/real/sample.parquet",
    ];

    for p in sample_paths {
        let path = Path::new(p);
        let bytes = std::fs::read(path).unwrap();
        let head = &bytes[..bytes.len().min(CLASSIFY_HEAD_BYTES)];
        let from_path = classify_path(path, &opts).unwrap();
        let from_bytes = classify_bytes(&bytes, Some(p), &opts).unwrap();
        let core = detect_bytes_core(&bytes, &opts).unwrap();
        let report = detect_bytes(&bytes, &opts).unwrap();
        let from_core = classify_with_core(&core, head, Some(p));
        let from_report = classify_with_report(&report, head, Some(p));
        assert_eq!(from_path, from_bytes, "path vs bytes mismatch on {p}");
        assert_eq!(from_core, from_bytes, "core vs bytes mismatch on {p}");
        assert_eq!(from_report, from_bytes, "report vs bytes mismatch on {p}");
    }
}

#[test]
fn test_classify_path_and_bytes_agree_at_source_budget_boundaries() {
    use std::io::Write;

    let path =
        std::env::temp_dir().join(format!("kindprobe_classify_budget_{}", std::process::id()));
    let bytes = format!(r#"{{"{}":1}}"#, "a".repeat(220));
    let mut file = std::fs::File::options()
        .write(true)
        .create_new(true)
        .open(&path)
        .unwrap();
    file.write_all(bytes.as_bytes()).unwrap();
    drop(file);

    let name = path.to_string_lossy();
    let results = [
        (128, FileClass::SourceText),
        (bytes.len(), FileClass::Structured),
    ]
    .map(|(max_source_bytes_read, expected)| {
        let options = DetectOptions {
            initial_window_size: 128,
            max_source_bytes_read,
            ..DetectOptions::default()
        };
        (
            classify_path(&path, &options),
            classify_bytes(bytes.as_bytes(), Some(&name), &options),
            expected,
        )
    });
    std::fs::remove_file(&path).unwrap();

    for (from_path, from_bytes, expected) in results {
        assert_eq!(from_path.unwrap(), expected);
        assert_eq!(from_bytes.unwrap(), expected);
    }
}

#[test]
fn test_classify_all_fixtures_no_panic_and_parity() {
    fn collect_files(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
        let mut entries: Vec<_> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        entries.sort();
        for p in entries {
            if p.is_dir() {
                collect_files(&p, out);
            } else if p.is_file() {
                out.push(p);
            }
        }
    }

    let mut files = Vec::new();
    collect_files(Path::new("fixtures"), &mut files);
    assert!(
        files.len() >= 90,
        "expected >= 90 fixture files, got {}",
        files.len()
    );

    let opts = DetectOptions::default();
    for path in &files {
        let bytes = std::fs::read(path).unwrap();
        let head = &bytes[..bytes.len().min(CLASSIFY_HEAD_BYTES)];
        let name = path.to_string_lossy();
        let from_path = classify_path(path, &opts).unwrap();
        let from_bytes = classify_bytes(&bytes, Some(&name), &opts).unwrap();
        let core = detect_bytes_core(&bytes, &opts).unwrap();
        let report = detect_bytes(&bytes, &opts).unwrap();
        assert_eq!(
            from_path,
            from_bytes,
            "path vs bytes mismatch on {}",
            path.display()
        );
        assert_eq!(
            classify_with_core(&core, head, Some(&name)),
            from_bytes,
            "core vs bytes mismatch on {}",
            path.display()
        );
        assert_eq!(
            classify_with_report(&report, head, Some(&name)),
            from_bytes,
            "report vs bytes mismatch on {}",
            path.display()
        );
    }
}

#[test]
fn test_classify_by_name_100k_throughput_sanity() {
    let corpus = [
        "src/lib.rs",
        "archive.tar.gz",
        "dir/sub/config.JSON",
        "C:\\Windows\\System32\\kernel32.dll",
        "Makefile",
        ".gitignore",
        "文档/报告.docx",
        "photo.JPEG",
        "audio/track.wav",
        "unknown_file_without_ext",
    ];
    let start = std::time::Instant::now();
    let mut acc = 0usize;
    for i in 0..100_000usize {
        let cls = classify_by_name(corpus[i % corpus.len()]);
        acc += cls as usize;
    }
    let elapsed = start.elapsed();
    assert!(acc > 0);
    // Keep debug-mode guard generous; release timing is also measured separately.
    assert!(
        elapsed.as_secs_f64() < 5.0,
        "100k classify_by_name took unexpectedly long: {:?}",
        elapsed
    );
    eprintln!("100k classify_by_name elapsed: {:?}", elapsed);
}

#[test]
fn test_classify_deterministic_fuzz_smoke() {
    let mut state: u64 = 0x5EED_A2C1_2026_1225;
    let next_u8 = |s: &mut u64| -> u8 {
        *s = s
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (*s >> 56) as u8
    };

    let json_alphabet = b" \t\r\n{}[],:\"\\u0123456789abcdefABCDEFtruefalsn-+.eE/";
    let opts = DetectOptions::default();

    for i in 0..2000usize {
        let len = (i % 128) + 1;
        let mut buf = Vec::with_capacity(len);
        for _ in 0..len {
            let b = if i % 2 == 0 {
                json_alphabet[(next_u8(&mut state) as usize) % json_alphabet.len()]
            } else {
                next_u8(&mut state)
            };
            buf.push(b);
        }

        let j1 = is_json_prefix(&buf);
        let j2 = is_json_prefix(&buf);
        assert_eq!(j1, j2);

        let x1 = is_xml_prefix(&buf);
        let x2 = is_xml_prefix(&buf);
        assert_eq!(x1, x2);

        let name = String::from_utf8_lossy(&buf[..buf.len().min(32)]);
        assert_eq!(classify_by_name(&name), classify_by_name(&name));

        if i < 300 {
            let c1 = classify_bytes(&buf, Some(&name), &opts).unwrap();
            let c2 = classify_bytes(&buf, Some(&name), &opts).unwrap();
            assert_eq!(c1, c2);
        }
    }
}
