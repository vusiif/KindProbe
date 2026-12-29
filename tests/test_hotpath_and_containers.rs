use flate2::write::DeflateEncoder;
use flate2::Compression;
use kindprobe::budget::{BudgetReader, DetectOptions};
use kindprobe::detectors::zip_ooxml::cd_check::precheck_zip_central_directory;
use kindprobe::detectors::zip_ooxml::packages::check_zip_packages_with_options;
use kindprobe::{
    detect_bytes, detect_bytes_core, detect_path, detect_path_core, detect_reader,
    detect_reader_core, DetectionReport, ExtensionStatus, Identification, Inspection, Verification,
};
use std::io::{Cursor, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

static TEMP_COUNTER: AtomicUsize = AtomicUsize::new(0);

struct TempFile {
    path: PathBuf,
}

impl TempFile {
    fn new(name: &str, bytes: &[u8]) -> Self {
        let id = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "kindprobe_hotpath_{}_{}_{}",
            std::process::id(),
            id,
            name
        ));
        std::fs::write(&path, bytes).expect("write temp file");
        Self { path }
    }
}

impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

fn build_plain_zip(extra_padding: usize) -> Vec<u8> {
    let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
    let stored = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
    zip.start_file("hello.txt", stored).expect("start file");
    zip.write_all(b"hello world").expect("write hello");
    if extra_padding > 0 {
        zip.start_file("pad.bin", stored).expect("start pad");
        zip.write_all(&vec![0x5Au8; extra_padding])
            .expect("write pad");
    }
    zip.finish().expect("finish zip").into_inner()
}

fn build_docx_with_methods(
    rels_method: CompressionMethod,
    ct_method: CompressionMethod,
    doc_method: CompressionMethod,
    extra_padding: usize,
) -> Vec<u8> {
    let rels = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
</Relationships>"#;
    let ct = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
</Types>"#;
    let doc = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p/></w:body></w:document>"#;

    let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
    let opts = |m| SimpleFileOptions::default().compression_method(m);
    zip.start_file("_rels/.rels", opts(rels_method))
        .expect("start rels");
    zip.write_all(rels).expect("write rels");
    zip.start_file("[Content_Types].xml", opts(ct_method))
        .expect("start ct");
    zip.write_all(ct).expect("write ct");
    zip.start_file("word/document.xml", opts(doc_method))
        .expect("start doc");
    zip.write_all(doc).expect("write doc");
    if extra_padding > 0 {
        zip.start_file("word/media/pad.bin", opts(CompressionMethod::Stored))
            .expect("start pad");
        zip.write_all(&vec![0x33u8; extra_padding])
            .expect("write pad");
    }
    zip.finish().expect("finish docx").into_inner()
}

fn build_mimetype_zip(mime: &[u8], method: CompressionMethod, extra_padding: usize) -> Vec<u8> {
    let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
    let opts = SimpleFileOptions::default().compression_method(method);
    zip.start_file("mimetype", opts).expect("start mimetype");
    zip.write_all(mime).expect("write mimetype");
    if mime == b"application/epub+zip" {
        zip.start_file(
            "META-INF/container.xml",
            SimpleFileOptions::default().compression_method(CompressionMethod::Stored),
        )
        .expect("start container");
        zip.write_all(br#"<container version="1.0" xmlns="urn:oasis:names:tc:opendocument:xmlns:container"><rootfiles><rootfile full-path="content.opf" media-type="application/oebps-package+xml"/></rootfiles></container>"#)
            .expect("write container");
    }
    if extra_padding > 0 {
        zip.start_file(
            "pad.bin",
            SimpleFileOptions::default().compression_method(CompressionMethod::Stored),
        )
        .expect("start pad");
        zip.write_all(&vec![0x77u8; extra_padding])
            .expect("write pad");
    }
    zip.finish().expect("finish mimetype zip").into_inner()
}

fn build_cfb_doc_minimal(extra_padding: usize) -> Vec<u8> {
    let mut comp = cfb::CompoundFile::create(Cursor::new(Vec::new())).expect("create cfb");
    let mut fib = vec![0u8; 68.max(extra_padding)];
    fib[0..2].copy_from_slice(&0xA5ECu16.to_le_bytes()); // wIdent
    fib[2..4].copy_from_slice(&0x00C1u16.to_le_bytes()); // nFib (Word 97)
    {
        let mut s = comp.create_stream("/WordDocument").expect("create stream");
        s.write_all(&fib).expect("write fib");
    }
    {
        let mut t = comp.create_stream("/0Table").expect("create 0Table");
        t.write_all(&[0u8; 16]).expect("write 0Table");
    }
    comp.into_inner().into_inner()
}

fn assert_api_parity(name: &str, bytes: &[u8], ext: &str, expected_fid: &str) {
    let options = DetectOptions::default();
    let tmp = TempFile::new(&format!("{name}.{ext}"), bytes);

    let rep_path = detect_path(&tmp.path, &options).expect("detect_path");
    let rep_reader = detect_reader(&mut Cursor::new(bytes), &options).expect("detect_reader");
    let rep_bytes = detect_bytes(bytes, &options).expect("detect_bytes");

    let core_path = detect_path_core(&tmp.path, &options).expect("detect_path_core");
    let core_reader =
        detect_reader_core(&mut Cursor::new(bytes), &options).expect("detect_reader_core");
    let core_bytes = detect_bytes_core(bytes, &options).expect("detect_bytes_core");

    assert_eq!(rep_path.identification, Identification::Format, "{name}");
    assert_eq!(rep_path.format_id.as_deref(), Some(expected_fid), "{name}");
    assert_eq!(rep_path.extension_status, ExtensionStatus::Match, "{name}");

    let normalize = |mut r: DetectionReport| {
        r.stats = Default::default();
        r.extension_status = ExtensionStatus::Undetermined;
        r
    };
    assert_eq!(
        normalize(rep_path.clone()),
        normalize(rep_reader),
        "{name} path vs reader"
    );
    assert_eq!(
        normalize(rep_path),
        normalize(rep_bytes),
        "{name} path vs bytes"
    );

    assert_eq!(core_path.identification, Identification::Format, "{name}");
    assert_eq!(core_path.format_id, Some(expected_fid), "{name}");
    assert_eq!(core_path, core_reader, "{name} core path vs reader");
    assert_eq!(core_path, core_bytes, "{name} core path vs bytes");
}

#[test]
fn test_hotpath_small_and_large_container_parity() {
    for (label, pad) in [("small", 0usize), ("large", 8192usize)] {
        assert_api_parity(&format!("zip_{label}"), &build_plain_zip(pad), "zip", "zip");
        assert_api_parity(
            &format!("docx_{label}"),
            &build_docx_with_methods(
                CompressionMethod::Deflated,
                CompressionMethod::Stored,
                CompressionMethod::Deflated,
                pad,
            ),
            "docx",
            "docx",
        );
        assert_api_parity(
            &format!("epub_{label}"),
            &build_mimetype_zip(b"application/epub+zip", CompressionMethod::Stored, pad),
            "epub",
            "epub",
        );
        assert_api_parity(
            &format!("odt_{label}"),
            &build_mimetype_zip(
                b"application/vnd.oasis.opendocument.text",
                CompressionMethod::Stored,
                pad,
            ),
            "odt",
            "odt",
        );
        assert_api_parity(
            &format!("cfb_doc_{label}"),
            &build_cfb_doc_minimal(pad),
            "doc",
            "doc",
        );
    }
}

#[test]
fn test_direct_xml_scratch_reuse_and_truncated_deflate_rejected() {
    let options = DetectOptions::default();

    // Reuse DirectXmlScratch across alternating compression methods in both orders.
    let d_s_d = build_docx_with_methods(
        CompressionMethod::Deflated,
        CompressionMethod::Stored,
        CompressionMethod::Deflated,
        0,
    );
    let rep1 = detect_bytes(&d_s_d, &options).expect("detect d-s-d");
    assert_eq!(rep1.format_id.as_deref(), Some("docx"));
    assert_eq!(rep1.inspection, Inspection::Complete);

    let s_d_s = build_docx_with_methods(
        CompressionMethod::Stored,
        CompressionMethod::Deflated,
        CompressionMethod::Stored,
        0,
    );
    let rep2 = detect_bytes(&s_d_s, &options).expect("detect s-d-s");
    assert_eq!(rep2.format_id.as_deref(), Some("docx"));
    assert_eq!(rep2.inspection, Inspection::Complete);

    // Truncate the deflated payload of word/document.xml inside a manually constructed ZIP
    // so SliceDeflateReader hits BufError (consumed==0, produced==0, !input.is_empty()).
    let doc_xml = br#"<?xml version="1.0" encoding="UTF-8"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>hello world repeated repeated repeated repeated</w:t></w:r></w:p></w:body></w:document>"#;
    let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
    enc.write_all(doc_xml).expect("encode deflate");
    let mut full_deflated = enc.finish().expect("finish deflate");
    // Drop the last 4 bytes so the deflate stream is truncated before StreamEnd.
    full_deflated.truncate(full_deflated.len() - 4);

    let mut raw_zip = build_docx_with_methods(
        CompressionMethod::Deflated,
        CompressionMethod::Stored,
        CompressionMethod::Deflated,
        0,
    );
    // Locate word/document.xml LFH and overwrite its compressed payload with truncated deflate
    // while keeping the exact compressed_size length via trailing garbage bytes.
    let marker = b"word/document.xml";
    let lfh_start = (0..raw_zip.len().saturating_sub(30 + marker.len()))
        .find(|&i| {
            &raw_zip[i..i + 4] == b"PK\x03\x04" && &raw_zip[i + 30..i + 30 + marker.len()] == marker
        })
        .expect("find doc LFH");
    let fn_len = u16::from_le_bytes([raw_zip[lfh_start + 26], raw_zip[lfh_start + 27]]) as usize;
    let extra_len = u16::from_le_bytes([raw_zip[lfh_start + 28], raw_zip[lfh_start + 29]]) as usize;
    let comp_size = u32::from_le_bytes([
        raw_zip[lfh_start + 18],
        raw_zip[lfh_start + 19],
        raw_zip[lfh_start + 20],
        raw_zip[lfh_start + 21],
    ]) as usize;
    let data_start = lfh_start + 30 + fn_len + extra_len;
    let copy_len = full_deflated.len().min(comp_size);
    raw_zip[data_start..data_start + copy_len].copy_from_slice(&full_deflated[..copy_len]);
    for b in &mut raw_zip[data_start + copy_len..data_start + comp_size] {
        *b = 0;
    }

    let rep_trunc = detect_bytes(&raw_zip, &options).expect("detect truncated deflate docx");
    // Must not masquerade as a clean, valid Complete DOCX!
    assert_ne!(rep_trunc.format_id.as_deref(), Some("docx"));
    assert!(!rep_trunc.warnings.is_empty());
}

#[test]
fn test_epub_deflated_odf_templates_and_oversized_mimetype_rejected() {
    let options = DetectOptions::default();

    // Deflated EPUB mimetype
    let epub_def = build_mimetype_zip(b"application/epub+zip", CompressionMethod::Deflated, 0);
    let rep_epub = detect_bytes(&epub_def, &options).expect("detect deflated epub");
    assert_eq!(rep_epub.format_id.as_deref(), Some("epub"));
    assert_eq!(rep_epub.inspection, Inspection::Complete);

    // ODF template MIME types
    let templates = [
        (
            b"application/vnd.oasis.opendocument.text-template".as_slice(),
            "odt",
            "ott",
        ),
        (
            b"application/vnd.oasis.opendocument.spreadsheet-template".as_slice(),
            "ods",
            "ots",
        ),
        (
            b"application/vnd.oasis.opendocument.presentation-template".as_slice(),
            "odp",
            "otp",
        ),
        (
            b"application/vnd.oasis.opendocument.graphics-template".as_slice(),
            "odg",
            "otg",
        ),
    ];
    for (mime, expected_fid, tmpl_ext) in templates {
        for method in [CompressionMethod::Stored, CompressionMethod::Deflated] {
            let data = build_mimetype_zip(mime, method, 0);
            let rep = detect_bytes(&data, &options).expect("detect odf template");
            assert_eq!(rep.format_id.as_deref(), Some(expected_fid));
            assert!(
                rep.accepted_extensions.iter().any(|e| e == tmpl_ext),
                "expected {tmpl_ext} in {:?}",
                rep.accepted_extensions
            );
        }
    }

    // >80B mimetype with trailing garbage must be rejected on both stored and deflated paths.
    let mut garbage_mime = b"application/epub+zip".to_vec();
    garbage_mime.extend(std::iter::repeat_n(b' ', 70));
    garbage_mime.extend_from_slice(b"GARBAGE");
    assert!(garbage_mime.len() > 80);

    for method in [CompressionMethod::Stored, CompressionMethod::Deflated] {
        let data = build_mimetype_zip(&garbage_mime, method, 0);
        let rep = detect_bytes(&data, &options).expect("detect oversized mimetype");
        assert_ne!(
            rep.format_id.as_deref(),
            Some("epub"),
            "oversized mimetype ({method:?}) must not be accepted as epub"
        );
        assert_eq!(rep.format_id.as_deref(), Some("zip"));
    }
}

#[test]
fn test_cfb_many_dir_sectors_and_case_insensitive_current_user() {
    let options = DetectOptions::default();

    // 1. CFB with >16 directory sectors (v3 uses 512B sectors = 4 dir entries per sector).
    // 72 streams + 1 root entry = 73 entries => 19 directory sectors (>16, triggers HashSet overflow).
    let mut comp = cfb::CompoundFile::create(Cursor::new(Vec::new())).expect("create cfb");
    for i in 0..72 {
        let mut s = comp
            .create_stream(format!("/s_{i:03}"))
            .expect("create stream");
        s.write_all(&[i as u8; 8]).expect("write stream");
    }
    // Add a valid WordDocument stream so we verify full directory walk completes cleanly.
    let mut fib = [0u8; 68];
    fib[0..2].copy_from_slice(&0xA5ECu16.to_le_bytes());
    fib[2..4].copy_from_slice(&0x00C1u16.to_le_bytes());
    comp.create_stream("/WordDocument")
        .expect("create word")
        .write_all(&fib)
        .expect("write word");
    comp.create_stream("/0Table")
        .expect("create 0Table")
        .write_all(&[0u8; 16])
        .expect("write 0Table");
    let many_dir_cfb = comp.into_inner().into_inner();
    let rep_many = detect_bytes(&many_dir_cfb, &options).expect("detect many-dir cfb");
    assert_eq!(rep_many.format_id.as_deref(), Some("doc"));
    assert_eq!(rep_many.inspection, Inspection::Complete);
    assert!(rep_many.stats.entries_inspected >= 74);

    // 2. Case-insensitive "current user" PPT stream (valid header).
    let mut comp = cfb::CompoundFile::create(Cursor::new(Vec::new())).expect("create ppt cfb");
    let mut ppt_data = vec![0xAAu8; 64];
    ppt_data[0..2].copy_from_slice(&0x000Fu16.to_le_bytes());
    ppt_data[2..4].copy_from_slice(&0x03E8u16.to_le_bytes());
    ppt_data[4..8].copy_from_slice(&(56u32).to_le_bytes());
    comp.create_stream("/PowerPoint Document")
        .expect("create ppt")
        .write_all(&ppt_data)
        .expect("write ppt");
    let mut cu = [0u8; 20];
    cu[2..4].copy_from_slice(&0x0FF6u16.to_le_bytes());
    cu[4..8].copy_from_slice(&20u32.to_le_bytes());
    cu[8..12].copy_from_slice(&20u32.to_le_bytes());
    cu[12..16].copy_from_slice(&0xE391_C05Fu32.to_le_bytes());
    comp.create_stream("/current user")
        .expect("create lower current user")
        .write_all(&cu)
        .expect("write cu");
    let ppt_ci = comp.into_inner().into_inner();
    let rep_ppt = detect_bytes(&ppt_ci, &options).expect("detect ppt ci");
    assert_eq!(rep_ppt.format_id.as_deref(), Some("ppt"));
    assert!(rep_ppt
        .evidence
        .iter()
        .any(|e| e.code == "cfb.current_user_stream"));

    // 3. Truncated (<16B) "Current User" stream must NOT emit cfb.current_user_stream.
    let mut comp = cfb::CompoundFile::create(Cursor::new(Vec::new())).expect("create ppt trunc cu");
    comp.create_stream("/PowerPoint Document")
        .expect("create ppt")
        .write_all(&ppt_data)
        .expect("write ppt");
    comp.create_stream("/Current User")
        .expect("create short cu")
        .write_all(&[0u8; 8])
        .expect("write short cu");
    let ppt_short_cu = comp.into_inner().into_inner();
    let rep_short = detect_bytes(&ppt_short_cu, &options).expect("detect ppt short cu");
    assert_eq!(rep_short.format_id.as_deref(), Some("ppt"));
    assert!(!rep_short
        .evidence
        .iter()
        .any(|e| e.code == "cfb.current_user_stream"));
}

/// Converts a standard small ZIP into a valid ZIP64 archive whose standard EOCD
/// uses sentinel values (`0xFFFF`, `0xFFFFFFFF`, `0xFFFFFFFF`) pointing to a real
/// `PK\x06\x06` ZIP64 EOCD and `PK\x06\x07` ZIP64 EOCD Locator.
fn convert_to_zip64_sentinels(base_zip: &[u8]) -> Vec<u8> {
    let eocd_pos = base_zip.len() - 22;
    assert_eq!(&base_zip[eocd_pos..eocd_pos + 4], b"PK\x05\x06");
    let total_entries =
        u16::from_le_bytes([base_zip[eocd_pos + 10], base_zip[eocd_pos + 11]]) as u64;
    let cd_size = u32::from_le_bytes([
        base_zip[eocd_pos + 12],
        base_zip[eocd_pos + 13],
        base_zip[eocd_pos + 14],
        base_zip[eocd_pos + 15],
    ]) as u64;
    let cd_offset = u32::from_le_bytes([
        base_zip[eocd_pos + 16],
        base_zip[eocd_pos + 17],
        base_zip[eocd_pos + 18],
        base_zip[eocd_pos + 19],
    ]) as u64;

    let mut out = base_zip[..eocd_pos].to_vec();
    let zip64_eocd_offset = out.len() as u64;

    // ZIP64 End of Central Directory Record (56 bytes)
    out.extend_from_slice(b"PK\x06\x06");
    out.extend_from_slice(&44u64.to_le_bytes()); // size of remaining record
    out.extend_from_slice(&45u16.to_le_bytes()); // version made by
    out.extend_from_slice(&45u16.to_le_bytes()); // version needed
    out.extend_from_slice(&0u32.to_le_bytes()); // disk number
    out.extend_from_slice(&0u32.to_le_bytes()); // disk with start of CD
    out.extend_from_slice(&total_entries.to_le_bytes());
    out.extend_from_slice(&total_entries.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());

    // ZIP64 End of Central Directory Locator (20 bytes)
    out.extend_from_slice(b"PK\x06\x07");
    out.extend_from_slice(&0u32.to_le_bytes()); // disk with start of ZIP64 EOCD
    out.extend_from_slice(&zip64_eocd_offset.to_le_bytes());
    out.extend_from_slice(&1u32.to_le_bytes()); // total disks

    // Standard EOCD with ZIP64 sentinel values (22 bytes)
    out.extend_from_slice(b"PK\x05\x06");
    out.extend_from_slice(&0u16.to_le_bytes()); // disk number
    out.extend_from_slice(&0u16.to_le_bytes()); // disk with start of CD
    out.extend_from_slice(&0xFFFFu16.to_le_bytes()); // entries on disk sentinel
    out.extend_from_slice(&0xFFFFu16.to_le_bytes()); // total entries sentinel
    out.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes()); // cd size sentinel
    out.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes()); // cd offset sentinel
    out.extend_from_slice(&0u16.to_le_bytes()); // comment length
    out
}

#[test]
fn test_zip64_sentinels_detected_and_budget_enforced() {
    let options = DetectOptions::default();

    let z64_plain = convert_to_zip64_sentinels(&build_plain_zip(0));
    let rep_plain = detect_bytes(&z64_plain, &options).expect("detect zip64 plain");
    assert_eq!(rep_plain.format_id.as_deref(), Some("zip"));
    assert_eq!(rep_plain.inspection, Inspection::Complete);

    let z64_docx = convert_to_zip64_sentinels(&build_docx_with_methods(
        CompressionMethod::Deflated,
        CompressionMethod::Stored,
        CompressionMethod::Deflated,
        0,
    ));
    let rep_docx = detect_bytes(&z64_docx, &options).expect("detect zip64 docx");
    assert_eq!(rep_docx.format_id.as_deref(), Some("docx"));
    assert_eq!(rep_docx.inspection, Inspection::Complete);

    // Budget is enforced against real 64-bit values (max_entries = 1 < 3 DOCX entries).
    let tight_opts = DetectOptions {
        max_entries: 1,
        ..Default::default()
    };
    let rep_lim = detect_bytes(&z64_docx, &tight_opts).expect("detect zip64 limited");
    assert_eq!(rep_lim.inspection, Inspection::Limited);
    assert!(rep_lim
        .warnings
        .iter()
        .any(|w| w.code == "budget.entries_exceeded"));
}

#[test]
fn test_cd_offset_zero_overlap_rejected() {
    // Craft a minimal ZIP whose EOCD claims cd_offset = 0 and cd_size = 47 with a single CD header
    // having local_header_offset = 0 (which overlaps cd_offset = 0).
    let mut data = vec![0u8; 47 + 22];
    data[0..4].copy_from_slice(b"PK\x01\x02");
    data[28..30].copy_from_slice(&1u16.to_le_bytes()); // fn_len = 1
    data[42..46].copy_from_slice(&0u32.to_le_bytes()); // local_header_offset = 0
    data[46] = b'a';
    let eocd = 47;
    data[eocd..eocd + 4].copy_from_slice(b"PK\x05\x06");
    data[eocd + 8..eocd + 10].copy_from_slice(&1u16.to_le_bytes());
    data[eocd + 10..eocd + 12].copy_from_slice(&1u16.to_le_bytes());
    data[eocd + 12..eocd + 16].copy_from_slice(&47u32.to_le_bytes());
    data[eocd + 16..eocd + 20].copy_from_slice(&0u32.to_le_bytes()); // cd_offset = 0

    let mut report = DetectionReport {
        schema_version: 1,
        format_id: None,
        category: "container".to_string(),
        container_id: Some("zip".to_string()),
        identification: Identification::ContainerOnly,
        verification: Verification::Structure,
        inspection: Inspection::Complete,
        recommended_extension: None,
        accepted_extensions: Vec::new(),
        extension_status: ExtensionStatus::Undetermined,
        evidence: Vec::new(),
        warnings: Vec::new(),
        stats: Default::default(),
        candidates: None,
    };
    let mut reader = BudgetReader::new(Cursor::new(&data), 1024 * 1024);
    let res = precheck_zip_central_directory(&mut reader, &DetectOptions::default(), &mut report)
        .expect("precheck should not IO error");
    assert!(res.is_none());
    assert_eq!(report.inspection, Inspection::Limited);
    assert!(report
        .warnings
        .iter()
        .any(|w| w.code == "zip.truncated_or_corrupted"));
}

#[test]
fn test_cd_check_budget_exceeded_not_reported_as_corrupted() {
    let data = build_plain_zip(8192);
    let mut report = DetectionReport {
        schema_version: 1,
        format_id: None,
        category: "container".to_string(),
        container_id: Some("zip".to_string()),
        identification: Identification::ContainerOnly,
        verification: Verification::Structure,
        inspection: Inspection::Complete,
        recommended_extension: None,
        accepted_extensions: Vec::new(),
        extension_status: ExtensionStatus::Undetermined,
        evidence: Vec::new(),
        warnings: Vec::new(),
        stats: Default::default(),
        candidates: None,
    };
    // Budget smaller than the 1024B fast tail probe forces budget exhaustion during EOCD read.
    let mut reader = BudgetReader::new(Cursor::new(&data), 64);
    let res = precheck_zip_central_directory(&mut reader, &DetectOptions::default(), &mut report)
        .expect("precheck should not IO error");
    assert!(res.is_none());
    assert_eq!(report.inspection, Inspection::Limited);
    assert!(report
        .warnings
        .iter()
        .any(|w| w.code == "budget.source_read_exceeded"));
    assert!(!report
        .warnings
        .iter()
        .any(|w| w.code == "zip.truncated_or_corrupted"));
}

#[test]
fn test_npz_fallback_path_and_package_priority_parity() {
    let options = DetectOptions::default();

    // Non-EPUB/ODF mimetype forces zip_ooxml/mod.rs onto the ZipArchive fallback path.
    let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
    let stored = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
    zip.start_file("mimetype", stored).expect("start mimetype");
    zip.write_all(b"application/octet-stream")
        .expect("write mimetype");
    zip.start_file("arr_0.npy", stored).expect("start npy");
    zip.write_all(b"\x93NUMPY").expect("write npy");
    let npz_bytes = zip.finish().expect("finish npz").into_inner();

    let rep = detect_bytes(&npz_bytes, &options).expect("detect npz fallback");
    assert_eq!(rep.identification, Identification::Format);
    assert_eq!(rep.format_id.as_deref(), Some("npz"));
    assert_eq!(rep.verification, Verification::Structure);
    assert_eq!(rep.inspection, Inspection::Complete);

    // Direct check_zip_packages_with_options matches check_cd_packages priority: npz beats vsix/xpi.
    let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
    zip.start_file("extension.vsixmanifest", stored)
        .expect("start vsix");
    zip.write_all(b"<PackageManifest/>").expect("write vsix");
    zip.start_file("install.rdf", stored).expect("start xpi");
    zip.write_all(b"<RDF/>").expect("write xpi");
    zip.start_file("weights.npy", stored).expect("start npy");
    zip.write_all(b"\x93NUMPY").expect("write npy");
    let multi_bytes = zip.finish().expect("finish multi").into_inner();

    let mut archive = ZipArchive::new(Cursor::new(&multi_bytes)).expect("open archive");
    let mut direct_rep = DetectionReport {
        schema_version: 1,
        format_id: None,
        category: "container".to_string(),
        container_id: Some("zip".to_string()),
        identification: Identification::ContainerOnly,
        verification: Verification::Structure,
        inspection: Inspection::Complete,
        recommended_extension: None,
        accepted_extensions: Vec::new(),
        extension_status: ExtensionStatus::Undetermined,
        evidence: Vec::new(),
        warnings: Vec::new(),
        stats: Default::default(),
        candidates: None,
    };
    assert!(check_zip_packages_with_options(
        &mut archive,
        &options,
        &mut direct_rep
    ));
    assert_eq!(direct_rep.format_id.as_deref(), Some("npz"));
}

fn build_axml_dos_manifest(use_utf16: bool, big_str_len: usize, attr_count: usize) -> Vec<u8> {
    let manifest = b"manifest";
    let package = b"package";
    let big = vec![b'A'; big_str_len];
    let strings: [&[u8]; 3] = [manifest, package, &big];

    let mut string_data = Vec::new();
    let mut offsets = Vec::with_capacity(strings.len());
    for s in strings {
        offsets.push(string_data.len() as u32);
        if use_utf16 {
            let char_len = s.len();
            if char_len >= 0x8000 {
                string_data.extend_from_slice(&((0x8000 | (char_len >> 16)) as u16).to_le_bytes());
                string_data.extend_from_slice(&((char_len & 0xFFFF) as u16).to_le_bytes());
            } else {
                string_data.extend_from_slice(&(char_len as u16).to_le_bytes());
            }
            for &b in s {
                string_data.push(b);
                string_data.push(0);
            }
            string_data.extend_from_slice(&[0, 0]);
        } else {
            let len = s.len();
            // UTF-16 length then UTF-8 byte length
            for _ in 0..2 {
                if len >= 0x80 {
                    string_data.push(0x80 | ((len >> 8) as u8));
                    string_data.push((len & 0xFF) as u8);
                } else {
                    string_data.push(len as u8);
                }
            }
            string_data.extend_from_slice(s);
            string_data.push(0);
        }
    }
    while !string_data.len().is_multiple_of(4) {
        string_data.push(0);
    }

    let pool_hdr_size = 28usize;
    let strings_start = pool_hdr_size + offsets.len() * 4;
    let pool_size = strings_start + string_data.len();

    let mut pool = Vec::with_capacity(pool_size);
    pool.extend_from_slice(&0x0001u16.to_le_bytes()); // RES_STRING_POOL_TYPE
    pool.extend_from_slice(&(pool_hdr_size as u16).to_le_bytes());
    pool.extend_from_slice(&(pool_size as u32).to_le_bytes());
    pool.extend_from_slice(&(offsets.len() as u32).to_le_bytes());
    pool.extend_from_slice(&0u32.to_le_bytes()); // style_count
    pool.extend_from_slice(&(if use_utf16 { 0u32 } else { 0x0100u32 }).to_le_bytes()); // flags
    pool.extend_from_slice(&(strings_start as u32).to_le_bytes());
    pool.extend_from_slice(&0u32.to_le_bytes()); // styles_start
    for off in offsets {
        pool.extend_from_slice(&off.to_le_bytes());
    }
    pool.extend_from_slice(&string_data);

    // Build root <manifest> START_ELEMENT with many attributes pointing to the huge string (idx=2)
    // followed by a final valid package="AAA..." attribute.
    let attr_total = attr_count + 1;
    let elem_size = 16 + 20 + attr_total * 20;
    let mut start_elem = Vec::with_capacity(elem_size);
    start_elem.extend_from_slice(&0x0102u16.to_le_bytes()); // RES_XML_START_ELEMENT_TYPE
    start_elem.extend_from_slice(&16u16.to_le_bytes());
    start_elem.extend_from_slice(&(elem_size as u32).to_le_bytes());
    start_elem.extend_from_slice(&1u32.to_le_bytes()); // line
    start_elem.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes()); // comment
    start_elem.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes()); // ns
    start_elem.extend_from_slice(&0u32.to_le_bytes()); // name = "manifest"
    start_elem.extend_from_slice(&20u16.to_le_bytes()); // attr_start
    start_elem.extend_from_slice(&20u16.to_le_bytes()); // attr_size
    start_elem.extend_from_slice(&(attr_total as u16).to_le_bytes());
    start_elem.extend_from_slice(&[0u8; 6]); // id/class/style indices

    for _ in 0..attr_count {
        start_elem.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes()); // ns
        start_elem.extend_from_slice(&2u32.to_le_bytes()); // name = huge string (idx 2)
        start_elem.extend_from_slice(&2u32.to_le_bytes()); // raw = huge string
        start_elem.extend_from_slice(&8u16.to_le_bytes()); // typed_value size
        start_elem.push(0); // res0
        start_elem.push(3); // TYPE_STRING
        start_elem.extend_from_slice(&2u32.to_le_bytes()); // data = huge string
    }
    // Valid package attribute at the end so every preceding huge attribute is inspected.
    start_elem.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    start_elem.extend_from_slice(&1u32.to_le_bytes()); // name = "package"
    start_elem.extend_from_slice(&2u32.to_le_bytes()); // raw = non-empty huge string
    start_elem.extend_from_slice(&8u16.to_le_bytes());
    start_elem.push(0);
    start_elem.push(3);
    start_elem.extend_from_slice(&2u32.to_le_bytes());

    let mut end_elem = Vec::with_capacity(24);
    end_elem.extend_from_slice(&0x0103u16.to_le_bytes()); // RES_XML_END_ELEMENT_TYPE
    end_elem.extend_from_slice(&16u16.to_le_bytes());
    end_elem.extend_from_slice(&24u32.to_le_bytes());
    end_elem.extend_from_slice(&1u32.to_le_bytes());
    end_elem.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    end_elem.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    end_elem.extend_from_slice(&0u32.to_le_bytes()); // name = "manifest"

    let total_size = 8 + pool.len() + start_elem.len() + end_elem.len();
    let mut axml = Vec::with_capacity(total_size);
    axml.extend_from_slice(&0x0003u16.to_le_bytes()); // RES_XML_TYPE
    axml.extend_from_slice(&8u16.to_le_bytes());
    axml.extend_from_slice(&(total_size as u32).to_le_bytes());
    axml.extend_from_slice(&pool);
    axml.extend_from_slice(&start_elem);
    axml.extend_from_slice(&end_elem);
    axml
}

#[test]
fn test_axml_string_pool_dos_zero_alloc_fast() {
    let options = DetectOptions::default();

    for (label, use_utf16, big_len) in [
        ("utf8", false, 100 * 1024),
        ("utf16", true, 50 * 1024), // 100 KiB encoded in UTF-16LE
    ] {
        // ~250 KiB total AXML with ~7,500 attributes all pointing to the 100 KiB string
        let axml = build_axml_dos_manifest(use_utf16, big_len, 7_500);
        assert!(axml.len() <= options.max_single_decompressed_bytes);

        let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
        let deflated = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        zip.start_file("AndroidManifest.xml", deflated)
            .expect("start manifest");
        zip.write_all(&axml).expect("write manifest");
        let apk_bytes = zip.finish().expect("finish apk").into_inner();

        let started = Instant::now();
        let rep = detect_bytes(&apk_bytes, &options).expect("detect axml dos apk");
        let elapsed = started.elapsed();

        assert_eq!(rep.format_id.as_deref(), Some("apk"), "{label}");
        assert_eq!(rep.inspection, Inspection::Complete, "{label}");
        assert!(
            elapsed.as_secs() < 5,
            "AXML {label} took too long: {elapsed:?}"
        );
    }
}
