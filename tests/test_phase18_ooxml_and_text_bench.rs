use std::time::Instant;

use kindprobe::{detect_bytes, DetectOptions, Identification};

fn build_stored_zip(entry_count: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut cd = Vec::new();
    let payload = b"dummy-payload-0123456789abcdef";

    for i in 0..entry_count {
        let local_offset = out.len() as u32;
        let name = format!("part_{:03}.bin", i);
        let name_bytes = name.as_bytes();
        let name_len = name_bytes.len() as u16;
        let data_len = payload.len() as u32;

        out.extend_from_slice(b"PK\x03\x04");
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&data_len.to_le_bytes());
        out.extend_from_slice(&data_len.to_le_bytes());
        out.extend_from_slice(&name_len.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(payload);

        cd.extend_from_slice(b"PK\x01\x02");
        cd.extend_from_slice(&20u16.to_le_bytes());
        cd.extend_from_slice(&20u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u32.to_le_bytes());
        cd.extend_from_slice(&0u32.to_le_bytes());
        cd.extend_from_slice(&data_len.to_le_bytes());
        cd.extend_from_slice(&data_len.to_le_bytes());
        cd.extend_from_slice(&name_len.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u32.to_le_bytes());
        cd.extend_from_slice(&0u32.to_le_bytes());
        cd.extend_from_slice(&local_offset.to_le_bytes());
        cd.extend_from_slice(name_bytes);
    }

    let cd_offset = out.len() as u32;
    let cd_size = cd.len() as u32;
    let count = entry_count as u16;
    out.extend_from_slice(&cd);

    out.extend_from_slice(b"PK\x05\x06");
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

fn bench_group(name: &str, samples: &[(&str, Vec<u8>, Option<&str>)], iters: usize) -> f64 {
    let opts = DetectOptions::default();
    let start = Instant::now();
    for _ in 0..iters {
        for &(label, ref bytes, expected_fmt) in samples {
            let report = detect_bytes(bytes, &opts).expect("detect_bytes");
            assert_eq!(
                report.format_id.as_deref(),
                expected_fmt,
                "Mismatch on sample '{}': got {:?}, warnings={:?}",
                label,
                report.format_id,
                report.warnings
            );
            if expected_fmt.is_some() {
                assert_eq!(report.identification, Identification::Format);
            }
        }
    }
    let elapsed = start.elapsed().as_secs_f64();
    let total_ops = (iters * samples.len()) as f64;
    let ns_per_op = (elapsed * 1e9) / total_ops;
    let ops_per_sec = total_ops / elapsed;
    println!(
        "[Phase 18 Bench] {:<28} | {:>7} ops | {:>7.3} s | {:>9.1} ns/op | {:>10.0} ops/s",
        name, total_ops as usize, elapsed, ns_per_op, ops_per_sec
    );
    elapsed
}

#[test]
fn test_phase18_zip_and_text_anti_overfitting_bench() {
    let zip_small = build_stored_zip(3);
    let zip_medium = build_stored_zip(25);
    let zip_large_cd = build_stored_zip(58);

    let zip_samples = vec![
        ("zip_small_3_entries", zip_small, Some("zip")),
        ("zip_medium_25_entries", zip_medium, Some("zip")),
        ("zip_large_58_entries", zip_large_cd, Some("zip")),
    ];

    let ascii_prose_16k = "The quick brown fox jumps over the lazy dog while scanning large ASCII documents cleanly.\n"
        .repeat(200);
    let utf8_mixed_16k = format!(
        "{}\n2026-11-24 INFO 用户请求处理完成 latency=1.2ms status=ok\n{}",
        "server.worker.heartbeat ok=true\n".repeat(150),
        "日志条目结束：一切正常\n".repeat(120)
    );
    let json_payload_16k = format!(
        "{{\"items\":[{}],\"ok\":true}}",
        (0..220)
            .map(|i| format!("{{\"id\":{},\"name\":\"item_{}\"}}", i, i))
            .collect::<Vec<_>>()
            .join(",")
    );
    let rust_source_8k =
        "pub fn compute(v: &[u64]) -> u64 { v.iter().copied().sum() }\n".repeat(140);
    let mut near_miss_binary_8k = vec![b'A'; 8192];
    near_miss_binary_8k[3900] = 0x00;

    let text_samples = vec![
        (
            "ascii_prose_16k",
            ascii_prose_16k.into_bytes(),
            Some("text"),
        ),
        ("utf8_mixed_16k", utf8_mixed_16k.into_bytes(), Some("text")),
        (
            "json_payload_16k",
            json_payload_16k.into_bytes(),
            Some("text"),
        ),
        ("rust_source_8k", rust_source_8k.into_bytes(), Some("text")),
        ("near_miss_binary_8k", near_miss_binary_8k, None),
    ];

    let mut total = 0.0;
    total += bench_group("ZIP Container Diverse", &zip_samples, 1000);
    total += bench_group("Text & Near-Miss 8K-16K", &text_samples, 1500);
    println!("[Phase 18 Bench] TOTAL elapsed: {:.3} s", total);
}
