//! Phase 3A: I/O Overhead & Duplicate-Read Profiling under `toss-core`.
//!
//! Uses ONLY core public APIs (`detect_path_core`, `detect_reader_core`, `DetectOptions`,
//! `DetectionCore`, `Identification`, `Inspection`, `Verification`) so it compiles and
//! runs under both `--no-default-features --features toss-core` and `--all-features`.

#![forbid(unsafe_code)]

use kindprobe::{
    detect_path_core, detect_reader_core, DetectOptions, DetectionCore, Identification, Inspection,
    Verification,
};
use std::fs::{self, File};
use std::io::{self, Cursor, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("kp_io_profile_{}_{}_{}", prefix, pid, seq));
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn write(&self, name: &str, bytes: &[u8]) -> PathBuf {
        let p = self.path.join(name);
        fs::write(&p, bytes).expect("write temp fixture");
        p
    }

    fn copy_from(&self, src: &Path, dst_name: &str) -> PathBuf {
        let bytes = fs::read(src).unwrap_or_else(|e| panic!("read {}: {}", src.display(), e));
        self.write(dst_name, &bytes)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// Counting wrapper around any `Read + Seek` stream that records exact read byte
/// intervals `[offset, offset + len)`, total bytes read, unique bytes read,
/// duplicate reread bytes, read call count, and seek call count.
struct CountingReader<R> {
    inner: R,
    pos: u64,
    ranges: Vec<(u64, u64)>,
    total_bytes_read: u64,
    read_calls: usize,
    seek_calls: usize,
}

impl<R: Read + Seek> CountingReader<R> {
    fn new(inner: R) -> Self {
        Self {
            inner,
            pos: 0,
            ranges: Vec::new(),
            total_bytes_read: 0,
            read_calls: 0,
            seek_calls: 0,
        }
    }

    fn unique_bytes_read(&self) -> u64 {
        if self.ranges.is_empty() {
            return 0;
        }
        let mut sorted = self.ranges.clone();
        sorted.sort_unstable_by_key(|&(start, end)| (start, end));
        let mut unique = 0u64;
        let (mut cur_start, mut cur_end) = sorted[0];
        for &(start, end) in &sorted[1..] {
            if start <= cur_end {
                if end > cur_end {
                    cur_end = end;
                }
            } else {
                unique += cur_end - cur_start;
                cur_start = start;
                cur_end = end;
            }
        }
        unique += cur_end - cur_start;
        unique
    }

    fn duplicate_reread_bytes(&self) -> u64 {
        self.total_bytes_read
            .saturating_sub(self.unique_bytes_read())
    }
}

impl<R: Read + Seek> Read for CountingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.read_calls += 1;
        let n = self.inner.read(buf)?;
        if n > 0 {
            let start = self.pos;
            let end = start + n as u64;
            self.ranges.push((start, end));
            self.pos = end;
            self.total_bytes_read += n as u64;
        }
        Ok(n)
    }
}

impl<R: Read + Seek> Seek for CountingReader<R> {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        self.seek_calls += 1;
        let new_pos = self.inner.seek(pos)?;
        self.pos = new_pos;
        Ok(new_pos)
    }
}

#[derive(Clone, Debug)]
struct IoStats {
    total_bytes_read: u64,
    unique_bytes_read: u64,
    duplicate_reread_bytes: u64,
    read_calls: usize,
    seek_calls: usize,
    inspection: Inspection,
    warning_code: Option<&'static str>,
}

#[derive(Clone, Debug)]
struct LatencyStats {
    median_us: f64,
    p95_us: f64,
}

#[derive(Clone, Debug)]
struct WorkloadProfile {
    category: &'static str,
    name: &'static str,
    file_size: u64,
    format_id: Option<&'static str>,
    path_lat: LatencyStats,
    reader_hint_lat: LatencyStats,
    reader_nohint_lat: LatencyStats,
    reader_hint_io: IoStats,
    reader_nohint_io: IoStats,
}

fn compute_latency_stats(samples_ns: &[u128]) -> LatencyStats {
    assert!(!samples_ns.is_empty(), "samples must not be empty");
    let mut sorted = samples_ns.to_vec();
    sorted.sort_unstable();
    let n = sorted.len();
    let median_ns = if n % 2 == 1 {
        sorted[n / 2] as f64
    } else {
        (sorted[n / 2 - 1] + sorted[n / 2]) as f64 / 2.0
    };
    let p95_idx = ((n as f64 * 0.95).ceil() as usize)
        .saturating_sub(1)
        .min(n - 1);
    let p95_ns = sorted[p95_idx] as f64;
    LatencyStats {
        median_us: median_ns / 1000.0,
        p95_us: p95_ns / 1000.0,
    }
}

fn assert_core_parity(lhs: &DetectionCore, rhs: &DetectionCore, ctx: &str) {
    assert_eq!(lhs.format_id, rhs.format_id, "format_id mismatch: {}", ctx);
    assert_eq!(
        lhs.container_id, rhs.container_id,
        "container_id mismatch: {}",
        ctx
    );
    assert_eq!(
        lhs.identification, rhs.identification,
        "identification mismatch: {}",
        ctx
    );
    assert_eq!(
        lhs.verification, rhs.verification,
        "verification mismatch: {}",
        ctx
    );
    assert_eq!(
        lhs.inspection, rhs.inspection,
        "inspection mismatch: {}",
        ctx
    );
    assert_eq!(
        lhs.warning.map(|(c, _)| c),
        rhs.warning.map(|(c, _)| c),
        "warning mismatch: {}",
        ctx
    );
}

fn profile_io_once(path: &Path, hint: Option<&str>) -> (DetectionCore, IoStats) {
    let file = File::open(path).unwrap_or_else(|e| panic!("open {}: {}", path.display(), e));
    let mut cr = CountingReader::new(file);
    let opts = DetectOptions {
        extension_hint: hint.map(|s| s.to_string()),
        ..DetectOptions::default()
    };
    let core = detect_reader_core(&mut cr, &opts)
        .unwrap_or_else(|e| panic!("detect_reader_core {}: {:?}", path.display(), e));
    let unique = cr.unique_bytes_read();
    let dup = cr.duplicate_reread_bytes();
    assert!(
        cr.total_bytes_read >= unique,
        "total_bytes_read ({}) < unique_bytes_read ({}) for {}",
        cr.total_bytes_read,
        unique,
        path.display()
    );
    assert!(
        cr.read_calls > 0,
        "expected read_calls > 0 for {}",
        path.display()
    );
    assert!(
        unique > 0,
        "expected unique_bytes_read > 0 for {}",
        path.display()
    );
    let stats = IoStats {
        total_bytes_read: cr.total_bytes_read,
        unique_bytes_read: unique,
        duplicate_reread_bytes: dup,
        read_calls: cr.read_calls,
        seek_calls: cr.seek_calls,
        inspection: core.inspection,
        warning_code: core.warning.map(|(c, _)| c),
    };
    (core, stats)
}

#[allow(clippy::too_many_arguments)]
fn run_workload(
    category: &'static str,
    name: &'static str,
    path: &Path,
    hint: Option<&str>,
    warmup: usize,
    iters: usize,
    expected_format: Option<&'static str>,
    expected_container: Option<&'static str>,
    expected_ident: Identification,
    expected_verif: Verification,
    expected_insp: Inspection,
    expected_warning: Option<&'static str>,
) -> WorkloadProfile {
    let file_size = fs::metadata(path)
        .unwrap_or_else(|e| panic!("metadata {}: {}", path.display(), e))
        .len();

    let path_opts = DetectOptions::default();
    let reader_hint_opts = DetectOptions {
        extension_hint: hint.map(|s| s.to_string()),
        ..DetectOptions::default()
    };
    let reader_nohint_opts = DetectOptions::default();

    // Exact I/O profiling pass with CountingReader
    let (core_hint, io_hint) = profile_io_once(path, hint);
    let (core_nohint, io_nohint) = profile_io_once(path, None);
    let core_path = detect_path_core(path, &path_opts)
        .unwrap_or_else(|e| panic!("detect_path_core {}: {:?}", path.display(), e));

    assert_core_parity(&core_path, &core_hint, &format!("{} path vs hint", name));
    assert_core_parity(
        &core_hint,
        &core_nohint,
        &format!("{} hint vs nohint", name),
    );

    assert_eq!(
        core_path.format_id, expected_format,
        "{}: format_id",
        name
    );
    assert_eq!(
        core_path.container_id, expected_container,
        "{}: container_id",
        name
    );
    assert_eq!(
        core_path.identification, expected_ident,
        "{}: identification",
        name
    );
    assert_eq!(
        core_path.verification, expected_verif,
        "{}: verification",
        name
    );
    assert_eq!(
        core_path.inspection, expected_insp,
        "{}: inspection",
        name
    );
    assert_eq!(
        core_path.warning.map(|(c, _)| c),
        expected_warning,
        "{}: warning",
        name
    );

    // Interleaved latency measurement (reusing open File handles for reader_core)
    let mut file_hint = File::open(path).expect("open reader hint");
    let mut file_nohint = File::open(path).expect("open reader nohint");

    let mut path_ns = Vec::with_capacity(iters);
    let mut hint_ns = Vec::with_capacity(iters);
    let mut nohint_ns = Vec::with_capacity(iters);

    for i in 0..(warmup + iters) {
        let phase = i % 3;
        if phase == 0 {
            let t0 = Instant::now();
            let _ = detect_path_core(path, &path_opts).unwrap();
            let d0 = t0.elapsed().as_nanos();

            file_hint.seek(SeekFrom::Start(0)).unwrap();
            let t1 = Instant::now();
            let _ = detect_reader_core(&mut file_hint, &reader_hint_opts).unwrap();
            let d1 = t1.elapsed().as_nanos();

            file_nohint.seek(SeekFrom::Start(0)).unwrap();
            let t2 = Instant::now();
            let _ = detect_reader_core(&mut file_nohint, &reader_nohint_opts).unwrap();
            let d2 = t2.elapsed().as_nanos();

            if i >= warmup {
                path_ns.push(d0);
                hint_ns.push(d1);
                nohint_ns.push(d2);
            }
        } else if phase == 1 {
            file_hint.seek(SeekFrom::Start(0)).unwrap();
            let t1 = Instant::now();
            let _ = detect_reader_core(&mut file_hint, &reader_hint_opts).unwrap();
            let d1 = t1.elapsed().as_nanos();

            file_nohint.seek(SeekFrom::Start(0)).unwrap();
            let t2 = Instant::now();
            let _ = detect_reader_core(&mut file_nohint, &reader_nohint_opts).unwrap();
            let d2 = t2.elapsed().as_nanos();

            let t0 = Instant::now();
            let _ = detect_path_core(path, &path_opts).unwrap();
            let d0 = t0.elapsed().as_nanos();

            if i >= warmup {
                path_ns.push(d0);
                hint_ns.push(d1);
                nohint_ns.push(d2);
            }
        } else {
            file_nohint.seek(SeekFrom::Start(0)).unwrap();
            let t2 = Instant::now();
            let _ = detect_reader_core(&mut file_nohint, &reader_nohint_opts).unwrap();
            let d2 = t2.elapsed().as_nanos();

            let t0 = Instant::now();
            let _ = detect_path_core(path, &path_opts).unwrap();
            let d0 = t0.elapsed().as_nanos();

            file_hint.seek(SeekFrom::Start(0)).unwrap();
            let t1 = Instant::now();
            let _ = detect_reader_core(&mut file_hint, &reader_hint_opts).unwrap();
            let d1 = t1.elapsed().as_nanos();

            if i >= warmup {
                path_ns.push(d0);
                hint_ns.push(d1);
                nohint_ns.push(d2);
            }
        }
    }

    let path_lat = compute_latency_stats(&path_ns);
    let reader_hint_lat = compute_latency_stats(&hint_ns);
    let reader_nohint_lat = compute_latency_stats(&nohint_ns);

    assert!(path_lat.median_us <= path_lat.p95_us);
    assert!(reader_hint_lat.median_us <= reader_hint_lat.p95_us);
    assert!(reader_nohint_lat.median_us <= reader_nohint_lat.p95_us);

    WorkloadProfile {
        category,
        name,
        file_size,
        format_id: core_path.format_id,
        path_lat,
        reader_hint_lat,
        reader_nohint_lat,
        reader_hint_io: io_hint,
        reader_nohint_io: io_nohint,
    }
}

// --- Workload synthesizers ---

fn build_stored_zip_many_entries(count: usize, name_pad_len: usize) -> Vec<u8> {
    let mut buf = Vec::with_capacity(count * (80 + name_pad_len));
    {
        let mut zw = zip::ZipWriter::new(Cursor::new(&mut buf));
        let opts = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored);
        let pad = "a".repeat(name_pad_len);
        for i in 0..count {
            let name = format!("dir_{}/entry_{:05}_{}.bin", i % 32, i, pad);
            zw.start_file(&name, opts).unwrap();
            zw.write_all(b"x").unwrap();
        }
        zw.finish().unwrap();
    }
    buf
}

fn build_multipart_docx() -> Vec<u8> {
    let ct = br#"<?xml version="1.0" encoding="UTF-8"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
  <Override PartName="/word/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml"/>
  <Override PartName="/word/settings.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.settings+xml"/>
</Types>"#;
    let rels = br#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
  <Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties" Target="docProps/core.xml"/>
</Relationships>"#;
    let doc_rels = br#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>
</Relationships>"#;
    let doc_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>Hello KindProbe</w:t></w:r></w:p></w:body></w:document>"#;

    let mut buf = Vec::new();
    {
        let mut zw = zip::ZipWriter::new(Cursor::new(&mut buf));
        let opts = zip::write::SimpleFileOptions::default();
        let parts: Vec<(&str, &[u8])> = vec![
            ("[Content_Types].xml", ct),
            ("_rels/.rels", rels),
            ("word/_rels/document.xml.rels", doc_rels),
            ("word/styles.xml", b"<w:styles/>"),
            ("word/settings.xml", b"<w:settings/>"),
            ("word/numbering.xml", b"<w:numbering/>"),
            ("word/fontTable.xml", b"<w:fonts/>"),
            ("docProps/core.xml", b"<cp:coreProperties/>"),
            ("docProps/app.xml", b"<Properties/>"),
        ];
        for (name, data) in parts {
            zw.start_file(name, opts).unwrap();
            zw.write_all(data).unwrap();
        }
        for i in 0..20 {
            let media = format!("word/media/image{}.png", i);
            zw.start_file(&media, opts).unwrap();
            zw.write_all(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A])
                .unwrap();
        }
        zw.start_file("word/document.xml", opts).unwrap();
        zw.write_all(doc_xml).unwrap();
        zw.finish().unwrap();
    }
    buf
}

fn build_multipart_xlsx() -> Vec<u8> {
    let ct = br#"<?xml version="1.0" encoding="UTF-8"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>
</Types>"#;
    let rels = br#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>
</Relationships>"#;
    let wb = br#"<?xml version="1.0" encoding="UTF-8"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/></sheets></workbook>"#;

    let mut buf = Vec::new();
    {
        let mut zw = zip::ZipWriter::new(Cursor::new(&mut buf));
        let opts = zip::write::SimpleFileOptions::default();
        zw.start_file("[Content_Types].xml", opts).unwrap();
        zw.write_all(ct).unwrap();
        zw.start_file("_rels/.rels", opts).unwrap();
        zw.write_all(rels).unwrap();
        zw.start_file("xl/styles.xml", opts).unwrap();
        zw.write_all(b"<styleSheet/>").unwrap();
        zw.start_file("xl/sharedStrings.xml", opts).unwrap();
        zw.write_all(b"<sst count=\"1\" uniqueCount=\"1\"><si><t>A</t></si></sst>")
            .unwrap();
        for i in 1..=10 {
            let name = format!("xl/worksheets/sheet{}.xml", i);
            zw.start_file(&name, opts).unwrap();
            zw.write_all(b"<worksheet><sheetData/></worksheet>").unwrap();
        }
        zw.start_file("xl/workbook.xml", opts).unwrap();
        zw.write_all(wb).unwrap();
        zw.finish().unwrap();
    }
    buf
}

fn build_epub() -> Vec<u8> {
    let container = br#"<?xml version="1.0" encoding="UTF-8"?>
<container version="1.0" xmlns="urn:oasis:names:tc:opendocument:xmlns:container">
  <rootfiles><rootfile full-path="OEBPS/content.opf" media-type="application/oebps-package+xml"/></rootfiles>
</container>"#;
    let opf = br#"<?xml version="1.0" encoding="UTF-8"?>
<package xmlns="http://www.idpf.org/2007/opf" version="3.0"><metadata/><manifest/><spine/></package>"#;

    let mut buf = Vec::new();
    {
        let mut zw = zip::ZipWriter::new(Cursor::new(&mut buf));
        let stored = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored);
        let deflated = zip::write::SimpleFileOptions::default();
        zw.start_file("mimetype", stored).unwrap();
        zw.write_all(b"application/epub+zip").unwrap();
        zw.start_file("META-INF/container.xml", deflated).unwrap();
        zw.write_all(container).unwrap();
        zw.start_file("OEBPS/content.opf", deflated).unwrap();
        zw.write_all(opf).unwrap();
        for i in 1..=5 {
            let name = format!("OEBPS/chapter{}.xhtml", i);
            zw.start_file(&name, deflated).unwrap();
            zw.write_all(b"<html xmlns=\"http://www.w3.org/1999/xhtml\"><body><p>Text</p></body></html>")
                .unwrap();
        }
        zw.finish().unwrap();
    }
    buf
}

fn build_large_cfb_doc(total_payload_bytes: usize) -> Vec<u8> {
    let cursor = Cursor::new(Vec::new());
    let mut comp = cfb::CompoundFile::create(cursor).unwrap();

    let mut fib = vec![0u8; 4096];
    fib[0..2].copy_from_slice(&0xA5ECu16.to_le_bytes()); // wIdent
    fib[2..4].copy_from_slice(&0x00C1u16.to_le_bytes()); // nFib
    fib[10..12].copy_from_slice(&0x1200u16.to_le_bytes()); // flags: bit 9 (0x0200) => 1Table
    fib[12..14].copy_from_slice(&0x00BFu16.to_le_bytes());
    comp.create_stream("/WordDocument")
        .unwrap()
        .write_all(&fib)
        .unwrap();
    comp.create_stream("/1Table")
        .unwrap()
        .write_all(&vec![0x11u8; 8192])
        .unwrap();
    comp.create_stream("/SummaryInformation")
        .unwrap()
        .write_all(&vec![0x22u8; 4096])
        .unwrap();

    let remaining = total_payload_bytes.saturating_sub(4096 + 8192 + 4096);
    let chunk = remaining / 4;
    for i in 0..4 {
        let name = format!("/ExtraStream{}", i);
        comp.create_stream(&name)
            .unwrap()
            .write_all(&vec![(i as u8).wrapping_add(0x30); chunk])
            .unwrap();
    }

    comp.into_inner().into_inner()
}

fn build_large_plain_cfb(total_payload_bytes: usize) -> Vec<u8> {
    let cursor = Cursor::new(Vec::new());
    let mut comp = cfb::CompoundFile::create(cursor).unwrap();
    let streams = 8usize;
    let per_stream = total_payload_bytes / streams;
    for i in 0..streams {
        let name = format!("/Stream{}", i);
        comp.create_stream(&name)
            .unwrap()
            .write_all(&vec![(i as u8).wrapping_add(0x41); per_stream])
            .unwrap();
    }
    comp.into_inner().into_inner()
}

fn print_profile_table(profiles: &[WorkloadProfile]) {
    println!("\n=== Phase 3A: I/O & Latency Profiling (`toss-core`) ===");
    println!(
        "{:<14} | {:<26} | {:>8} | {:<6} | {:>9} | {:>9} | {:>9} | {:>9} | {:>9} | {:>9} | {:>8} | {:>8} | {:>8} | {:>5} | {:>5} | {:<10}",
        "Category",
        "Workload",
        "Size(B)",
        "Fmt",
        "PathMed",
        "PathP95",
        "HintMed",
        "HintP95",
        "NoHntMed",
        "NoHntP95",
        "TotRead",
        "UniqRead",
        "DupRead",
        "Reads",
        "Seeks",
        "Insp/Warn"
    );
    println!("{}", "-".repeat(198));
    for p in profiles {
        let io = &p.reader_nohint_io;
        let insp_warn = match io.warning_code {
            Some(w) => format!("{:?}:{}", io.inspection, w),
            None => format!("{:?}", io.inspection),
        };
        println!(
            "{:<14} | {:<26} | {:>8} | {:<6} | {:>7.1}us | {:>7.1}us | {:>7.1}us | {:>7.1}us | {:>7.1}us | {:>7.1}us | {:>8} | {:>8} | {:>8} | {:>5} | {:>5} | {}",
            p.category,
            p.name,
            p.file_size,
            p.format_id.unwrap_or("-"),
            p.path_lat.median_us,
            p.path_lat.p95_us,
            p.reader_hint_lat.median_us,
            p.reader_hint_lat.p95_us,
            p.reader_nohint_lat.median_us,
            p.reader_nohint_lat.p95_us,
            io.total_bytes_read,
            io.unique_bytes_read,
            io.duplicate_reread_bytes,
            io.read_calls,
            io.seek_calls,
            insp_warn,
        );
    }
    println!("\n--- With-Hint vs No-Hint I/O Delta (where different) ---");
    for p in profiles {
        let h = &p.reader_hint_io;
        let n = &p.reader_nohint_io;
        if h.total_bytes_read != n.total_bytes_read
            || h.read_calls != n.read_calls
            || h.seek_calls != n.seek_calls
        {
            println!(
                "  {}: hint=(tot={}, uniq={}, dup={}, r={}, s={}) vs nohint=(tot={}, uniq={}, dup={}, r={}, s={})",
                p.name,
                h.total_bytes_read,
                h.unique_bytes_read,
                h.duplicate_reread_bytes,
                h.read_calls,
                h.seek_calls,
                n.total_bytes_read,
                n.unique_bytes_read,
                n.duplicate_reread_bytes,
                n.read_calls,
                n.seek_calls,
            );
        }
    }
}

#[test]
fn test_toss_io_profile_all_workloads() {
    let tmp = TempDirGuard::new("suite");
    let mut profiles = Vec::new();

    // 1) Small files
    profiles.push(run_workload(
        "1-Small",
        "valid_png.png",
        Path::new("fixtures/valid_png.png"),
        Some("png"),
        15,
        60,
        Some("png"),
        None,
        Identification::Format,
        Verification::Structure,
        Inspection::Complete,
        None,
    ));
    profiles.push(run_workload(
        "1-Small",
        "valid_pdf.pdf",
        Path::new("fixtures/valid_pdf.pdf"),
        Some("pdf"),
        15,
        60,
        Some("pdf"),
        None,
        Identification::Format,
        Verification::Signature,
        Inspection::Complete,
        None,
    ));
    profiles.push(run_workload(
        "1-Small",
        "real/sample.mp3",
        Path::new("fixtures/real/sample.mp3"),
        Some("mp3"),
        15,
        60,
        Some("mp3"),
        None,
        Identification::Format,
        Verification::Structure,
        Inspection::Complete,
        None,
    ));

    // 2) Extensionless files
    let noext_png = tmp.copy_from(Path::new("fixtures/valid_png.png"), "noext_png");
    let noext_docx = tmp.copy_from(Path::new("fixtures/true_docx.docx"), "noext_docx");
    let noext_zip = tmp.copy_from(Path::new("fixtures/plain_zip.zip"), "noext_zip");
    let noext_doc = tmp.copy_from(Path::new("fixtures/true_doc.doc"), "noext_doc");

    profiles.push(run_workload(
        "2-Extensionless",
        "noext_png",
        &noext_png,
        None,
        15,
        60,
        Some("png"),
        None,
        Identification::Format,
        Verification::Structure,
        Inspection::Complete,
        None,
    ));
    profiles.push(run_workload(
        "2-Extensionless",
        "noext_docx",
        &noext_docx,
        None,
        15,
        60,
        Some("docx"),
        Some("zip"),
        Identification::Format,
        Verification::Structure,
        Inspection::Complete,
        None,
    ));
    profiles.push(run_workload(
        "2-Extensionless",
        "noext_zip",
        &noext_zip,
        None,
        15,
        60,
        Some("zip"),
        Some("zip"),
        Identification::Format,
        Verification::Structure,
        Inspection::Complete,
        None,
    ));
    profiles.push(run_workload(
        "2-Extensionless",
        "noext_doc",
        &noext_doc,
        None,
        15,
        60,
        Some("doc"),
        Some("cfb"),
        Identification::Format,
        Verification::Structure,
        Inspection::Complete,
        None,
    ));

    // 3) Large central-directory ZIP
    let zip_2k_path = tmp.write(
        "synth_zip_2000.zip",
        &build_stored_zip_many_entries(2_000, 12),
    );
    let zip_10k_stress_path = tmp.write(
        "synth_zip_10050_entries.zip",
        &build_stored_zip_many_entries(10_050, 12),
    );
    let zip_near_1mib_path = tmp.write(
        "synth_zip_near_1mib_cd.zip",
        &build_stored_zip_many_entries(8_500, 48),
    );

    profiles.push(run_workload(
        "3-LargeZipCD",
        "synth_zip_2000.zip",
        &zip_2k_path,
        Some("zip"),
        5,
        15,
        Some("zip"),
        Some("zip"),
        Identification::Format,
        Verification::Structure,
        Inspection::Complete,
        None,
    ));
    profiles.push(run_workload(
        "3-LargeZipCD",
        "synth_zip_10050_entries",
        &zip_10k_stress_path,
        Some("zip"),
        5,
        15,
        None,
        Some("zip"),
        Identification::ContainerOnly,
        Verification::Structure,
        Inspection::Limited,
        Some("budget.entries_exceeded"),
    ));
    profiles.push(run_workload(
        "3-LargeZipCD",
        "synth_zip_near_1mib_cd",
        &zip_near_1mib_path,
        Some("zip"),
        5,
        15,
        Some("zip"),
        Some("zip"),
        Identification::Format,
        Verification::Structure,
        Inspection::Complete,
        None,
    ));

    // 4) Complex OOXML & EPUB
    let synth_docx_path = tmp.write("synth_multipart.docx", &build_multipart_docx());
    let synth_xlsx_path = tmp.write("synth_multipart.xlsx", &build_multipart_xlsx());
    let synth_epub_path = tmp.write("synth.epub", &build_epub());

    profiles.push(run_workload(
        "4-OOXML/EPUB",
        "true_docx.docx",
        Path::new("fixtures/true_docx.docx"),
        Some("docx"),
        15,
        60,
        Some("docx"),
        Some("zip"),
        Identification::Format,
        Verification::Structure,
        Inspection::Complete,
        None,
    ));
    profiles.push(run_workload(
        "4-OOXML/EPUB",
        "real/sample.xlsx",
        Path::new("fixtures/real/sample.xlsx"),
        Some("xlsx"),
        15,
        60,
        Some("xlsx"),
        Some("zip"),
        Identification::Format,
        Verification::Structure,
        Inspection::Complete,
        None,
    ));
    profiles.push(run_workload(
        "4-OOXML/EPUB",
        "synth_multipart.docx",
        &synth_docx_path,
        Some("docx"),
        15,
        60,
        Some("docx"),
        Some("zip"),
        Identification::Format,
        Verification::Structure,
        Inspection::Complete,
        None,
    ));
    profiles.push(run_workload(
        "4-OOXML/EPUB",
        "synth_multipart.xlsx",
        &synth_xlsx_path,
        Some("xlsx"),
        15,
        60,
        Some("xlsx"),
        Some("zip"),
        Identification::Format,
        Verification::Structure,
        Inspection::Complete,
        None,
    ));
    profiles.push(run_workload(
        "4-OOXML/EPUB",
        "synth.epub",
        &synth_epub_path,
        Some("epub"),
        15,
        60,
        Some("epub"),
        Some("zip"),
        Identification::Format,
        Verification::Structure,
        Inspection::Complete,
        None,
    ));

    // 5) Large CFB
    let synth_cfb_doc_path = tmp.write(
        "synth_512k_doc.doc",
        &build_large_cfb_doc(512 * 1024),
    );
    let synth_cfb_plain_path = tmp.write(
        "synth_512k_plain.cfb",
        &build_large_plain_cfb(512 * 1024),
    );

    profiles.push(run_workload(
        "5-LargeCFB",
        "true_doc.doc",
        Path::new("fixtures/true_doc.doc"),
        Some("doc"),
        15,
        60,
        Some("doc"),
        Some("cfb"),
        Identification::Format,
        Verification::Structure,
        Inspection::Complete,
        None,
    ));
    profiles.push(run_workload(
        "5-LargeCFB",
        "synth_512k_doc.doc",
        &synth_cfb_doc_path,
        Some("doc"),
        5,
        15,
        Some("doc"),
        Some("cfb"),
        Identification::Format,
        Verification::Structure,
        Inspection::Complete,
        None,
    ));
    profiles.push(run_workload(
        "5-LargeCFB",
        "synth_512k_plain.cfb",
        &synth_cfb_plain_path,
        Some("cfb"),
        5,
        15,
        None,
        Some("cfb"),
        Identification::ContainerOnly,
        Verification::Structure,
        Inspection::Complete,
        None,
    ));

    print_profile_table(&profiles);
}
