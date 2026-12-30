#![no_main]

use std::io::{self, Cursor, Read, Seek, SeekFrom};

use kindprobe::budget::DetectOptions;
use kindprobe::{detect_bytes, detect_reader, detect_reader_core};
use libfuzzer_sys::fuzz_target;

/// Wraps a `Cursor<&[u8]>` to force short reads of at most `max_chunk` bytes per `read()`.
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

fuzz_target!(|data: &[u8]| {
    if data.len() < 2 {
        return;
    }

    let max_chunk = (usize::from(data[0]) % 13) + 1;
    let budget_mode = data[1] % 4;
    let payload = &data[2..];

    let default_opts = DetectOptions::default();
    let mut r1 = ShortChunkReader::new(payload, max_chunk);
    let mut r2 = ShortChunkReader::new(payload, max_chunk);
    if let (Ok(rep), Ok(core)) = (
        detect_reader(&mut r1, &default_opts),
        detect_reader_core(&mut r2, &default_opts),
    ) {
        assert_eq!(rep.identification, core.identification);
        assert_eq!(rep.format_id.as_deref(), core.format_id);
        assert_eq!(rep.inspection, core.inspection);

        if let Ok(from_bytes) = detect_bytes(payload, &default_opts) {
            assert_eq!(from_bytes.identification, rep.identification);
            assert_eq!(from_bytes.format_id, rep.format_id);
        }
    }

    let tight_opts = match budget_mode {
        0 => DetectOptions {
            initial_window_size: 64,
            max_source_bytes_read: 256,
            max_zip_directory_window: 256,
            max_entries: 16,
            ..DetectOptions::default()
        },
        1 => DetectOptions {
            initial_window_size: 16,
            max_source_bytes_read: 64,
            ..DetectOptions::default()
        },
        2 => DetectOptions {
            initial_window_size: 512,
            max_source_bytes_read: 1024,
            max_single_decompressed_bytes: 512,
            max_total_decompressed_bytes: 1024,
            ..DetectOptions::default()
        },
        _ => DetectOptions {
            initial_window_size: 4096,
            max_source_bytes_read: 4096,
            ..DetectOptions::default()
        },
    };

    let mut tr1 = ShortChunkReader::new(payload, max_chunk);
    let mut tr2 = ShortChunkReader::new(payload, max_chunk);
    if let (Ok(rep), Ok(core)) = (
        detect_reader(&mut tr1, &tight_opts),
        detect_reader_core(&mut tr2, &tight_opts),
    ) {
        assert_eq!(rep.identification, core.identification);
        assert_eq!(rep.format_id.as_deref(), core.format_id);
        assert_eq!(rep.inspection, core.inspection);
    }
});
