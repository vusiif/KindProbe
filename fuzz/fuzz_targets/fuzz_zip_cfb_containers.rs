#![no_main]

use std::io::Cursor;

use kindprobe::budget::DetectOptions;
use kindprobe::detect_bytes;
use kindprobe::seedarc::pe_cfb_facts::{check_cfb_cab_streams, check_pe_overlay, CFB_MAGIC};
use kindprobe::seedarc::zip_facts::check_zip_central_directory;
use kindprobe::seedarc::{
    detect_seedarc_source, probe_overlay_format, SeekableSource, VectorSource, DEFAULT_HEAD_BYTES,
    DEFAULT_TAIL_BYTES,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.is_empty() {
        return;
    }
    let opts = DetectOptions::default();
    let mut buf = Vec::with_capacity(data.len() + 8);
    match data[0] % 4 {
        0 => buf.extend_from_slice(b"PK\x03\x04"),
        1 => buf.extend_from_slice(b"PK\x05\x06"),
        2 => buf.extend_from_slice(&CFB_MAGIC),
        _ => buf.extend_from_slice(b"MZ"),
    }
    buf.extend_from_slice(&data[1..]);
    let _ = detect_bytes(&buf, &opts);

    let mut seekable =
        SeekableSource::new(Cursor::new(buf.as_slice())).expect("SeekableSource::new");
    let seek_res =
        detect_seedarc_source(&mut seekable).expect("detect_seedarc_source(SeekableSource)");

    let mut vector = VectorSource::from_slice(&buf);
    let vec_res = detect_seedarc_source(&mut vector).expect("detect_seedarc_source(VectorSource)");
    if buf.len() <= DEFAULT_HEAD_BYTES + DEFAULT_TAIL_BYTES {
        assert_eq!(seek_res, vec_res);
    }

    let mut zip_src =
        SeekableSource::new(Cursor::new(buf.as_slice())).expect("SeekableSource::new");
    let _ = check_zip_central_directory(&mut zip_src);

    let mut pe_src = SeekableSource::new(Cursor::new(buf.as_slice())).expect("SeekableSource::new");
    let _ = check_pe_overlay(&mut pe_src, probe_overlay_format);

    let mut cfb_src =
        SeekableSource::new(Cursor::new(buf.as_slice())).expect("SeekableSource::new");
    let _ = check_cfb_cab_streams(&mut cfb_src);
});
