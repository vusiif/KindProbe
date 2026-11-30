#![no_main]

use std::io::Cursor;

use kindprobe::budget::DetectOptions;
use kindprobe::seedarc::pe_cfb_facts::{check_cfb_cab_streams, check_pe_overlay};
use kindprobe::seedarc::zip_facts::check_zip_central_directory;
use kindprobe::seedarc::{
    detect_seedarc_source, detect_seedarc_window, probe_overlay_format, ExtraSource,
    SeekableSource, VectorSource, DEFAULT_HEAD_BYTES, DEFAULT_TAIL_BYTES,
};
use kindprobe::{detect_bytes, detect_bytes_core};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let opts = DetectOptions::default();
    if let (Ok(report), Ok(core)) = (detect_bytes(data, &opts), detect_bytes_core(data, &opts)) {
        assert_eq!(report.format_id.as_deref(), core.format_id);
        assert_eq!(report.identification, core.identification);
    }

    let mut vector = VectorSource::from_slice(data);
    let win_res = detect_seedarc_window(&vector.window());
    let vec_res = detect_seedarc_source(&mut vector).expect("detect_seedarc_source(VectorSource)");
    assert_eq!(win_res, vec_res);

    let mut seekable = SeekableSource::new(Cursor::new(data)).expect("SeekableSource::new");
    let seek_res =
        detect_seedarc_source(&mut seekable).expect("detect_seedarc_source(SeekableSource)");
    if data.len() <= DEFAULT_HEAD_BYTES + DEFAULT_TAIL_BYTES {
        assert_eq!(seek_res, vec_res);
    }

    let mut seek_zip = SeekableSource::new(Cursor::new(data)).expect("SeekableSource::new");
    let _ = check_zip_central_directory(&mut seek_zip);

    let mut seek_pe = SeekableSource::new(Cursor::new(data)).expect("SeekableSource::new");
    let _ = check_pe_overlay(&mut seek_pe, probe_overlay_format);

    let mut seek_cfb = SeekableSource::new(Cursor::new(data)).expect("SeekableSource::new");
    let _ = check_cfb_cab_streams(&mut seek_cfb);

    let _ = probe_overlay_format(data);
    let _ = seek_res.to_jcs_bytes().expect("SeedArcResult JCS serialization");
});
