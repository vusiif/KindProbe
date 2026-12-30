use kindprobe::budget::DetectOptions;
use kindprobe::extension::compare_extension;
use kindprobe::{
    detect_bytes, detect_bytes_core, detect_reader, detect_reader_core,
    inspect_encoding_facts_bytes, inspect_encoding_facts_reader, inspect_encoding_facts_with_core,
    ExtensionStatus, Identification,
};
use std::ffi::OsStr;
use std::io::{self, Cursor, Read, Seek, SeekFrom};

struct FastRng(u64);

impl FastRng {
    fn new(seed: u64) -> Self {
        Self(if seed == 0 { 0x853c49e6748fea9b } else { seed })
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn fill_bytes(&mut self, buf: &mut [u8]) {
        for chunk in buf.chunks_mut(8) {
            let val = self.next_u64();
            let val_bytes = val.to_le_bytes();
            let len = chunk.len();
            chunk.copy_from_slice(&val_bytes[..len]);
        }
    }
}

#[test]
fn test_chaos_fuzzing_no_panic_and_invariants() {
    let mut rng = FastRng::new(0xDEADBEEF_CAFE1234);
    let opts = DetectOptions::default();

    let lengths = [
        0, 1, 2, 3, 4, 7, 8, 15, 16, 64, 127, 128, 512, 1024, 4096, 8192,
    ];

    for &len in &lengths {
        for _ in 0..100 {
            let mut payload = vec![0u8; len];
            rng.fill_bytes(&mut payload);

            // Invariant 1: detect_bytes must never panic
            let rep1 =
                detect_bytes(&payload, &opts).expect("detect_bytes never errors on mem slice");

            // Invariant 2: detect_reader must match detect_bytes idempotently
            let mut cursor = Cursor::new(&payload);
            let rep2 = detect_reader(&mut cursor, &opts).expect("detect_reader must succeed");

            assert_eq!(rep1.format_id, rep2.format_id);
            assert_eq!(rep1.identification, rep2.identification);
            assert_eq!(rep1.category, rep2.category);

            // Invariant 3: Extension diagnosis is purely orthogonal to content identification
            let ext_none = compare_extension(&rep1, None);
            assert_eq!(ext_none, ExtensionStatus::Missing);

            let ext_unrec =
                compare_extension(&rep1, Some(OsStr::new("nonexistent_unknown_ext_12345")));
            let expected_unrec = if rep1.identification == Identification::Format {
                ExtensionStatus::Unrecognized
            } else {
                ExtensionStatus::Undetermined
            };
            assert_eq!(ext_unrec, expected_unrec);

            // Invariant 4: Source read budget is strictly respected
            assert!(rep1.stats.source_bytes_read <= opts.max_source_bytes_read);
        }
    }
}

#[test]
fn test_prefix_truncation_fuzzing() {
    let opts = DetectOptions::default();

    let full_signatures: &[(&[u8], &str)] = &[
        (b"FLV\x01", "flv"),
        (b"#!AMR\n", "amr"),
        (b"\x89PNG\r\n\x1a\n", "png"),
        (b"%PDF-", "pdf"),
        (b"PK\x03\x04", "zip"),
        (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "cfb"),
        (b"SQLite format 3\0", "sqlite3"),
        (b"fLaC", "flac"),
        (b"OggS", "ogg"),
        (b"gimp xcf ", "xcf"),
        (b"7z\xbc\xaf\x27\x1c", "7z"),
        (b"Rar!\x1a\x07\x00", "rar"),
    ];

    for &(sig, expected_cand) in full_signatures {
        for trunc_len in 1..sig.len() {
            let prefix = &sig[..trunc_len];
            let rep = detect_bytes(prefix, &opts).expect("detect prefix");

            // Must NOT falsely confirm the full format
            assert_eq!(
                rep.identification,
                Identification::Unknown,
                "Falsely confirmed prefix: {:?}",
                prefix
            );

            // If it identifies as truncated, must output warning and non-empty candidates
            if rep.warnings.iter().any(|w| w.code == "input.truncated") {
                let candidates = rep
                    .candidates
                    .as_deref()
                    .expect("truncated must provide candidates");
                assert!(
                    !candidates.is_empty(),
                    "Candidates list must not be empty for prefix {:?}",
                    prefix
                );

                // For unambiguous multi-byte prefixes (len >= 2), candidate must match
                if prefix.len() >= 2 && !matches!(prefix, b"PK" | b"%P") {
                    assert!(
                        candidates.iter().any(|c| c == expected_cand),
                        "Expected candidate '{}' not found in {:?} for prefix {:?}",
                        expected_cand,
                        candidates,
                        prefix
                    );
                }
            }
        }
    }
}

#[test]
fn test_bit_flipping_mutation_fuzzing() {
    let mut rng = FastRng::new(0x12345678_9ABCDEF0);
    let opts = DetectOptions::default();

    let base_samples: &[&[u8]] = &[
        b"FLV\x01\x05\x00\x00\x00\x09",
        b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR",
        b"%PDF-1.7\n1 0 obj\n<<>>\nendobj",
        b"SQLite format 3\0\x10\x00\x01\x01",
        b"gimp xcf v011\x00\x00\x00",
    ];

    for &sample in base_samples {
        for _ in 0..50 {
            let mut mutated = sample.to_vec();
            // Flip 1 to 3 random bits in the header
            let flips = (rng.next_u64() % 3 + 1) as usize;
            for _ in 0..flips {
                let byte_idx = (rng.next_u64() as usize) % mutated.len();
                let bit_idx = (rng.next_u64() % 8) as u8;
                mutated[byte_idx] ^= 1 << bit_idx;
            }

            // Must never panic or crash under arbitrary bit-corruption
            let rep = detect_bytes(&mutated, &opts).expect("must survive bit-flip corruption");
            assert!(rep.stats.source_bytes_read <= opts.max_source_bytes_read);
        }
    }
}

struct ShortChunkReader<'a> {
    inner: Cursor<&'a [u8]>,
    max_chunk: usize,
}

impl<'a> ShortChunkReader<'a> {
    fn new(data: &'a [u8], max_chunk: usize) -> Self {
        Self {
            inner: Cursor::new(data),
            max_chunk: max_chunk.max(1),
        }
    }
}

impl Read for ShortChunkReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let cap = buf.len().min(self.max_chunk);
        self.inner.read(&mut buf[..cap])
    }
}

impl Seek for ShortChunkReader<'_> {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        self.inner.seek(pos)
    }
}

#[test]
fn test_encoding_facts_chaos_and_prefix_fuzzing() {
    let mut rng = FastRng::new(0xFAC7_5EED_2026_1230);
    let opts = DetectOptions::default();
    let tight = DetectOptions {
        initial_window_size: 256,
        max_source_bytes_read: 512,
        max_zip_directory_window: 512,
        ..DetectOptions::default()
    };

    let prefixes: &[&[u8]] = &[
        b"",
        b"\x89PNG\r\n\x1a\n",
        b"\xFF\xD8\xFF",
        b"GIF89a",
        b"BM",
        b"II*\x00",
        b"II+\x00",
        b"RIFF\x24\x00\x00\x00WEBP",
        b"RIFF\x24\x00\x00\x00AVI ",
        b"RIFF\x24\x00\x00\x00WAVE",
        b"RF64\xFF\xFF\xFF\xFFWAVE",
        b"FORM\x00\x00\x00\x20AIFF",
        b"fLaC",
        b"OggS\x00\x02",
        b"ID3\x03\x00",
        b"\xFF\xFB\x90\x00",
        b"\xFF\xF1\x50\x80",
        b".snd\x00\x00\x00\x18",
        b"\x00\x00\x00\x18ftypmp42",
        b"\x1A\x45\xDF\xA3",
        b"PK\x03\x04",
        b"\x1F\x8B\x08\x00",
        b"\x28\xB5\x2F\xFD",
        b"\xFD7zXZ\x00",
        b"BZh9",
        b"7z\xBC\xAF\x27\x1C",
        b"Rar!\x1A\x07\x01\x00",
    ];

    let tail_lens = [0usize, 1, 7, 32, 128, 512];
    for &prefix in prefixes {
        for &tail_len in &tail_lens {
            for _ in 0..8 {
                let mut payload = vec![0u8; prefix.len() + tail_len];
                payload[..prefix.len()].copy_from_slice(prefix);
                rng.fill_bytes(&mut payload[prefix.len()..]);

                let from_bytes = inspect_encoding_facts_bytes(&payload, &opts)
                    .expect("inspect_encoding_facts_bytes must not error on slice");
                let from_reader = inspect_encoding_facts_reader(&mut Cursor::new(&payload), &opts)
                    .expect("inspect_encoding_facts_reader must not error on Cursor");
                assert_eq!(from_bytes.identification, from_reader.identification);
                assert_eq!(from_bytes.format_id, from_reader.format_id);
                assert_eq!(from_bytes.container_id, from_reader.container_id);
                assert_eq!(from_bytes.inspection, from_reader.inspection);
                assert_eq!(from_bytes.recompressibility, from_reader.recompressibility);

                let core = detect_bytes_core(&payload, &opts).expect("detect_bytes_core");
                let with_core = inspect_encoding_facts_with_core(
                    &core,
                    &mut Cursor::new(&payload),
                    Some(payload.len() as u64),
                    &opts,
                )
                .expect("inspect_encoding_facts_with_core");
                assert_eq!(with_core.format_id, from_bytes.format_id);

                let _ = inspect_encoding_facts_bytes(&payload, &tight);
            }
        }
    }
}

#[test]
fn test_short_chunk_reader_budget_parity_fuzzing() {
    let mut rng = FastRng::new(0x5407_C400_9911_2233);
    let default_opts = DetectOptions::default();
    let tight_opts = DetectOptions {
        initial_window_size: 128,
        max_source_bytes_read: 512,
        max_zip_directory_window: 512,
        max_entries: 32,
        ..DetectOptions::default()
    };

    // Exercise real corpus-v3 + exported fixtures under 1-byte and 7-byte short reads.
    let fixture_paths = [
        "fixtures/exported/image.png",
        "fixtures/exported/progressive.jpg",
        "fixtures/exported/sheet.xlsx",
        "fixtures/exported/note.zip",
        "fixtures/true_doc.doc",
        "fixtures/corpus-v3/canvas.bmp",
        "fixtures/corpus-v3/canvas.tga",
        "fixtures/corpus-v3/tile.btf",
        "fixtures/corpus-v3/workbook.xlsb",
        "fixtures/corpus-v3/message.msg",
        "fixtures/corpus-v3/tone_rf64.wav",
        "fixtures/corpus-v3/tone.opus",
        "fixtures/corpus-v3/raw_clip.avi",
        "fixtures/corpus-v3/mesh.stl",
        "fixtures/corpus-v3/archive.gz",
    ];

    for rel in fixture_paths {
        let data = std::fs::read(rel).expect("read fixture");
        let expected = detect_bytes(&data, &default_opts).expect("detect_bytes");
        for chunk in [1usize, 7] {
            let mut r1 = ShortChunkReader::new(&data, chunk);
            let mut r2 = ShortChunkReader::new(&data, chunk);
            let rep = detect_reader(&mut r1, &default_opts).expect("detect_reader short");
            let core =
                detect_reader_core(&mut r2, &default_opts).expect("detect_reader_core short");
            assert_eq!(
                rep.identification, expected.identification,
                "{rel} chunk={chunk}"
            );
            assert_eq!(rep.format_id, expected.format_id, "{rel} chunk={chunk}");
            assert_eq!(
                rep.format_id.as_deref(),
                core.format_id,
                "{rel} chunk={chunk}"
            );
            assert_eq!(rep.inspection, core.inspection, "{rel} chunk={chunk}");

            let mut tr1 = ShortChunkReader::new(&data, chunk);
            let mut tr2 = ShortChunkReader::new(&data, chunk);
            let trep = detect_reader(&mut tr1, &tight_opts).expect("detect_reader tight");
            let tcore =
                detect_reader_core(&mut tr2, &tight_opts).expect("detect_reader_core tight");
            assert_eq!(
                trep.identification, tcore.identification,
                "{rel} tight chunk={chunk}"
            );
            assert_eq!(
                trep.format_id.as_deref(),
                tcore.format_id,
                "{rel} tight chunk={chunk}"
            );
            assert_eq!(
                trep.inspection, tcore.inspection,
                "{rel} tight chunk={chunk}"
            );
        }
    }

    // Plus random byte payloads under short reads and tight budgets.
    for len in [0usize, 1, 15, 64, 300, 1024] {
        for _ in 0..20 {
            let mut buf = vec![0u8; len];
            rng.fill_bytes(&mut buf);
            let chunk = ((rng.next_u64() % 11) + 1) as usize;
            let mut r1 = ShortChunkReader::new(&buf, chunk);
            let mut r2 = ShortChunkReader::new(&buf, chunk);
            let rep = detect_reader(&mut r1, &tight_opts).expect("short random reader");
            let core = detect_reader_core(&mut r2, &tight_opts).expect("short random core");
            assert_eq!(rep.identification, core.identification);
            assert_eq!(rep.format_id.as_deref(), core.format_id);
            assert_eq!(rep.inspection, core.inspection);
        }
    }
}
