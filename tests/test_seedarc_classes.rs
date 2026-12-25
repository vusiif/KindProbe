#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};

use kindprobe::classify::{
    classify_by_name, classify_by_path, classify_seedarc, lookup_format_class, FileClass,
};
use kindprobe::export::class_vectors::export_class_vectors_jsonl_bytes;
use kindprobe::export::classes::{build_classes_bundle, export_classes_jcs_bytes};
use kindprobe::export::jcs::JcsValue;
use kindprobe::seedarc::{
    compute_packed_bytes, detect_seedarc_classified_source, detect_seedarc_source, ExtraReadError,
    ExtraSource, InputWindow, PayloadState, SeedArcBudget, SeedArcResult, SeekableSource,
};

struct CountingSource<R> {
    inner: SeekableSource<R>,
    extra_reads: usize,
    extra_bytes: usize,
    zip_dir_reads: usize,
    zip_dir_bytes: usize,
}

impl<R: std::io::Read + std::io::Seek> CountingSource<R> {
    fn new(reader: R) -> Self {
        Self {
            inner: SeekableSource::new(reader).expect("SeekableSource::new"),
            extra_reads: 0,
            extra_bytes: 0,
            zip_dir_reads: 0,
            zip_dir_bytes: 0,
        }
    }
}

impl<R: std::io::Read + std::io::Seek> ExtraSource for CountingSource<R> {
    fn window(&self) -> InputWindow<'_> {
        self.inner.window()
    }

    fn budget(&self) -> SeedArcBudget {
        self.inner.budget()
    }

    fn read_extra(&mut self, offset: u64, max_len: usize) -> Result<Vec<u8>, ExtraReadError> {
        let out = self.inner.read_extra(offset, max_len)?;
        self.extra_reads += 1;
        self.extra_bytes += out.len();
        Ok(out)
    }

    fn read_zip_directory(&mut self, offset: u64, len: usize) -> Result<Vec<u8>, ExtraReadError> {
        let out = self.inner.read_zip_directory(offset, len)?;
        self.zip_dir_reads += 1;
        self.zip_dir_bytes += out.len();
        Ok(out)
    }

    fn remaining_extra_reads(&self) -> usize {
        self.inner.remaining_extra_reads()
    }

    fn zip_directory_used(&self) -> bool {
        self.inner.zip_directory_used()
    }
}

fn collect_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let mut entries: Vec<_> = fs::read_dir(dir)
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

#[test]
fn content_classification_reads_zero_extra_bytes_over_r2() {
    let mut files = Vec::new();
    collect_files(Path::new("fixtures"), &mut files);
    assert!(!files.is_empty());

    for path in &files {
        let bytes = fs::read(path).unwrap();
        let name = path.to_string_lossy();

        let mut base_src = CountingSource::new(Cursor::new(bytes.as_slice()));
        let base_res = detect_seedarc_source(&mut base_src).unwrap();

        let mut cls_src = CountingSource::new(Cursor::new(bytes.as_slice()));
        let (cls_res, cls_info) =
            detect_seedarc_classified_source(&mut cls_src, Some(&name)).unwrap();

        assert_eq!(base_res, cls_res, "result drift on {}", path.display());
        assert_eq!(base_src.extra_reads, cls_src.extra_reads);
        assert_eq!(base_src.extra_bytes, cls_src.extra_bytes);
        assert_eq!(base_src.zip_dir_reads, cls_src.zip_dir_reads);
        assert_eq!(base_src.zip_dir_bytes, cls_src.zip_dir_bytes);

        if let Some(pb) = cls_info.packed_bytes {
            assert!(pb <= bytes.len() as u64);
        }
        if cls_res.limited {
            assert!(cls_info.packed_bytes.is_none());
        }
    }
}

#[test]
fn packed_bytes_direct_unit_edge_cases() {
    let make = |format: Option<&str>,
                payload: PayloadState,
                limited: bool,
                facts: Vec<(&str, JcsValue)>| {
        let mut map = BTreeMap::new();
        for (k, v) in facts {
            map.insert(k.to_string(), v);
        }
        SeedArcResult {
            format: format.map(str::to_string),
            container: None,
            payload,
            limited,
            facts: map,
        }
    };

    // Limited always returns None
    let r = make(Some("png"), PayloadState::Compressed, true, vec![]);
    assert_eq!(compute_packed_bytes(&r, 1000), None);

    // Compressed -> size; None -> 0
    let r = make(Some("png"), PayloadState::Compressed, false, vec![]);
    assert_eq!(compute_packed_bytes(&r, 1234), Some(1234));
    let r = make(Some("text"), PayloadState::None, false, vec![]);
    assert_eq!(compute_packed_bytes(&r, 1234), Some(0));

    // ZIP mixed -> compressed_bytes (or None if > size)
    let r = make(
        Some("zip"),
        PayloadState::Mixed,
        false,
        vec![("compressed_bytes", JcsValue::UInt(500))],
    );
    assert_eq!(compute_packed_bytes(&r, 1000), Some(500));
    assert_eq!(compute_packed_bytes(&r, 499), None);

    // PE overlay compressed vs non-compressed vs > size
    let r = make(
        Some("pe"),
        PayloadState::Mixed,
        false,
        vec![
            ("overlay_size", JcsValue::UInt(300)),
            ("overlay_format", JcsValue::String("7z".into())),
        ],
    );
    assert_eq!(compute_packed_bytes(&r, 1000), Some(300));
    assert_eq!(compute_packed_bytes(&r, 299), None);

    let r_zip_ov = make(
        Some("pe"),
        PayloadState::Mixed,
        false,
        vec![
            ("overlay_size", JcsValue::UInt(300)),
            ("overlay_format", JcsValue::String("zip".into())),
        ],
    );
    assert_eq!(compute_packed_bytes(&r_zip_ov, 1000), None);

    // CFB cab_streams > 0 -> cab_bytes; == 0 -> None; > size -> None
    let r = make(
        Some("cfb"),
        PayloadState::Unknown,
        false,
        vec![
            ("cab_streams", JcsValue::UInt(1)),
            ("cab_bytes", JcsValue::UInt(4096)),
        ],
    );
    assert_eq!(compute_packed_bytes(&r, 8192), Some(4096));
    assert_eq!(compute_packed_bytes(&r, 2048), None);

    let r0 = make(
        Some("cfb"),
        PayloadState::Unknown,
        false,
        vec![
            ("cab_streams", JcsValue::UInt(0)),
            ("cab_bytes", JcsValue::UInt(0)),
        ],
    );
    assert_eq!(compute_packed_bytes(&r0, 8192), None);
}

#[test]
fn classes_and_vectors_export_determinism_and_format_spot_checks() {
    let c1 = export_classes_jcs_bytes("deadbeef").unwrap();
    let c2 = export_classes_jcs_bytes("deadbeef").unwrap();
    assert_eq!(c1, c2);
    assert!(!c1.ends_with(b"\n"));

    let b1 = build_classes_bundle("aaaa").unwrap();
    let b2 = build_classes_bundle("bbbb").unwrap();
    assert_eq!(
        b1.classes_id, b2.classes_id,
        "classes_id must ignore source.commit"
    );

    let v1 = export_class_vectors_jsonl_bytes().unwrap();
    let v2 = export_class_vectors_jsonl_bytes().unwrap();
    assert_eq!(v1, v2);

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
    assert_eq!(
        classify_by_path(Path::new("dir/foo.tar.zst")),
        FileClass::Compressed
    );
    assert_eq!(
        classify_seedarc(&SeedArcResult::unknown(), b"", Some("Makefile")),
        FileClass::SourceText
    );
}

#[test]
fn classify_by_name_100k_speed_benchmark() {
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
        acc += classify_by_name(corpus[i % corpus.len()]) as usize;
    }
    let elapsed = start.elapsed();
    assert!(acc > 0);
    eprintln!("seedarc-r2.1 100k classify_by_name elapsed: {:?}", elapsed);
    if !cfg!(debug_assertions) {
        assert!(
            elapsed.as_secs_f64() < 0.2,
            "Release 100k classify_by_name exceeded 0.2s target: {:?}",
            elapsed
        );
    }
}
