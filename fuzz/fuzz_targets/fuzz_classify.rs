#![no_main]

use kindprobe::budget::DetectOptions;
use kindprobe::classify::{
    classify_by_name, classify_bytes, is_json_prefix, is_xml_prefix, sniff_text_head, FileClass,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // 1. JSON / XML prefix sniffers on arbitrary byte slices
    let is_xml = is_xml_prefix(data);
    let is_json = is_json_prefix(data);
    let sniff = sniff_text_head(data);
    if is_xml || is_json {
        assert_eq!(sniff, FileClass::Structured);
    } else {
        assert_eq!(sniff, FileClass::SourceText);
    }

    // 2. File-name classifier on arbitrary UTF-8 (lossy) names/paths
    let split = data.len().min(64);
    let name = String::from_utf8_lossy(&data[..split]);
    let by_name = classify_by_name(&name);
    assert_eq!(by_name, classify_by_name(&name));

    // 3. Content-aware classifier parity and determinism
    let payload = &data[split..];
    let opts = DetectOptions::default();
    if let Ok(cls1) = classify_bytes(payload, Some(&name), &opts) {
        let cls2 = classify_bytes(payload, Some(&name), &opts).expect("deterministic classify");
        assert_eq!(cls1, cls2);
    }
});
