#![no_main]

use std::io::Cursor;

use kindprobe::budget::DetectOptions;
use kindprobe::{
    detect_bytes_core, inspect_encoding_facts_bytes, inspect_encoding_facts_reader,
    inspect_encoding_facts_with_core,
};
use libfuzzer_sys::fuzz_target;

const PREFIXES: &[&[u8]] = &[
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

fuzz_target!(|data: &[u8]| {
    if data.is_empty() {
        return;
    }

    let prefix = PREFIXES[usize::from(data[0]) % PREFIXES.len()];
    let mut buf = Vec::with_capacity(prefix.len() + data.len().saturating_sub(1));
    buf.extend_from_slice(prefix);
    buf.extend_from_slice(&data[1..]);

    let opts = DetectOptions::default();
    if let (Ok(from_bytes), Ok(from_reader)) = (
        inspect_encoding_facts_bytes(&buf, &opts),
        inspect_encoding_facts_reader(&mut Cursor::new(&buf), &opts),
    ) {
        assert_eq!(from_bytes.identification, from_reader.identification);
        assert_eq!(from_bytes.format_id, from_reader.format_id);
        assert_eq!(from_bytes.container_id, from_reader.container_id);
        assert_eq!(from_bytes.inspection, from_reader.inspection);
        assert_eq!(from_bytes.recompressibility, from_reader.recompressibility);
    }

    if let Ok(core) = detect_bytes_core(&buf, &opts) {
        let mut cursor = Cursor::new(&buf);
        let _ = inspect_encoding_facts_with_core(&core, &mut cursor, Some(buf.len() as u64), &opts);
    }

    let tight = DetectOptions {
        initial_window_size: 256,
        max_source_bytes_read: 512,
        max_zip_directory_window: 512,
        ..DetectOptions::default()
    };
    let _ = inspect_encoding_facts_bytes(&buf, &tight);
});
