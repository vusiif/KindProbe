#![no_main]

use std::io::Cursor;

use kindprobe::classify::{
    classify_by_name, is_json_prefix, is_xml_prefix, sniff_text_head, FileClass,
};
use kindprobe::seedarc::{detect_seedarc_classified_source, SeekableSource};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let is_xml = is_xml_prefix(data);
    let is_json = is_json_prefix(data);
    let sniff = sniff_text_head(data);
    if is_xml || is_json {
        assert_eq!(sniff, FileClass::Structured);
    } else {
        assert_eq!(sniff, FileClass::SourceText);
    }

    let split = data.len().min(64);
    let name = String::from_utf8_lossy(&data[..split]);
    let by_name = classify_by_name(&name);
    assert_eq!(by_name, classify_by_name(&name));

    let payload = &data[split..];
    if let Ok(mut src) = SeekableSource::new(Cursor::new(payload)) {
        if let Ok((res, cls)) = detect_seedarc_classified_source(&mut src, Some(&name)) {
            if let Some(pb) = cls.packed_bytes {
                assert!(pb <= payload.len() as u64);
            }
            if res.limited {
                assert!(cls.packed_bytes.is_none());
            }
        }
    }
});
