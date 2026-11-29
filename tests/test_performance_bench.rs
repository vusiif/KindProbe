use kindprobe::budget::DetectOptions;
use kindprobe::{detect_bytes, detect_bytes_core, detect_path, detect_reader};
use std::fs::File;
use std::path::PathBuf;
use std::time::Instant;

#[test]
fn test_micro_benchmark_performance() {
    let opts = DetectOptions::default();
    let fixtures_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures");
    let real_dir = fixtures_dir.join("real");

    println!("\n==================================================================");
    println!("             KindProbe Real Performance Benchmark                ");
    println!("==================================================================");

    // -------------------------------------------------------------------------
    // 1. Memory Slice Content Detection (detect_bytes & detect_bytes_core)
    // -------------------------------------------------------------------------
    let samples: &[(&str, &[u8])] = &[
        ("PNG Image (Hardcoded Early)", b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x06\x00\x00\x00\x1f\x15\xc4\x89"),
        ("JPEG Image (Hardcoded Early)", b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x01\x00\x60\x00\x60\x00\x00"),
        ("PDF Document (Scan Window)", b"%PDF-1.7\n1 0 obj\n<<>>\nendobj"),
        ("Blender 3D (Rules Partition 1)", b"BLENDER_v293\x00\x00\x00\x00"),
        ("HDF5 Scientific (Rules Partition 2)", b"\x89HDF\r\n\x1a\n\x00\x00\x00\x00"),
        ("FLV Video (Rules Partition 1)", b"FLV\x01\x05\x00\x00\x00\x09\x00\x00\x00\x00"),
        ("Java KeyStore (Declarative Rules)", b"\xfe\xed\xfe\xed\x00\x00\x00\x02"),
        ("LIDAR LAS (Declarative Rules)", b"LASF\x00\x00\x00\x00\x01\x04"),
        ("CAN Matrix SYM (Rules Partition 44)", b"FormatVersion=5.0\n"),
        ("Retro Sharp XDF (Rules Partition 59)", b"XDF\x00\x00\x00\x01\x00\x00\x00"),
        ("Python Shebang (Text Engine)", b"#!/usr/bin/env python3\nimport sys\nprint('hello')\n"),
        ("C Source Code (Text Engine)", b"#include <stdio.h>\nint main() { printf(\"hello\\n\"); return 0; }\n"),
        ("Verilog HDL Source (Text Engine)", b"module counter(input clk, output reg [3:0] q);\nalways @(posedge clk) q <= q + 1;\nendmodule\n"),
        ("Unknown Binary (Full Scan Miss)", b"\x12\x34\x56\x78\x9a\xbc\xde\xf0\x11\x22\x33\x44"),
    ];

    let bytes_iterations = 200_000;
    for &(name, data) in samples {
        let start = Instant::now();
        for _ in 0..bytes_iterations {
            let _ = detect_bytes(data, &opts);
        }
        let dur = start.elapsed();
        let ns_per_op = dur.as_nanos() as f64 / bytes_iterations as f64;
        let qps = bytes_iterations as f64 / dur.as_secs_f64();

        let start_core = Instant::now();
        for _ in 0..bytes_iterations {
            let _ = detect_bytes_core(data, &opts);
        }
        let dur_core = start_core.elapsed();
        let ns_core = dur_core.as_nanos() as f64 / bytes_iterations as f64;
        let qps_core = bytes_iterations as f64 / dur_core.as_secs_f64();

        println!("[2] {} :", name);
        println!(
            "    Full Report:     {:.2} ns / op ({:.2} kops/s)",
            ns_per_op,
            qps / 1000.0
        );
        println!(
            "    Core (Zero-Alloc): {:.2} ns / op ({:.2} kops/s) -> {:.1}x speedup",
            ns_core,
            qps_core / 1000.0,
            ns_per_op / ns_core
        );
    }

    // -------------------------------------------------------------------------
    // 3. Direct Path & Real Fixtures
    // -------------------------------------------------------------------------

    // -------------------------------------------------------------------------
    // 4. Real Disk File Detection (detect_path - includes OS open + fstat)
    // -------------------------------------------------------------------------
    let disk_files = [
        "sample.flv",
        "sample.blend",
        "sample.fits",
        "sample.h5",
        "sample.pbm",
    ];
    let path_iterations = 2_000;
    println!("[4] detect_path (Full OS open + fstat + budget read):");
    for &file_name in &disk_files {
        let path = real_dir.join(file_name);
        if !path.exists() {
            continue;
        }
        let start = Instant::now();
        for _ in 0..path_iterations {
            let _ = detect_path(&path, &opts);
        }
        let dur = start.elapsed();
        let us_per_op = dur.as_micros() as f64 / path_iterations as f64;
        let qps = path_iterations as f64 / dur.as_secs_f64();
        println!(
            "    File {}: {:.2} μs / detection ({:.0} files/sec)",
            file_name, us_per_op, qps
        );
    }

    // -------------------------------------------------------------------------
    // 5. Deep Structural Container Detection (Plain ZIP, ZIP/OOXML DOCX & CFB DOC)
    // -------------------------------------------------------------------------
    let zip_path = fixtures_dir.join("plain_zip.zip");
    let docx_path = fixtures_dir.join("true_docx.docx");
    let doc_path = fixtures_dir.join("true_doc.doc");
    let container_iterations = 5_000;

    println!("[5] Deep Container Structural Parsing (in-memory reader):");
    if zip_path.exists() {
        let mut f = File::open(&zip_path).unwrap();
        let mut buf = Vec::new();
        std::io::Read::read_to_end(&mut f, &mut buf).unwrap();

        let start = Instant::now();
        for _ in 0..container_iterations {
            let mut cur = std::io::Cursor::new(&buf);
            let _ = detect_reader(&mut cur, &opts);
        }
        let dur = start.elapsed();
        let us_per_op = dur.as_micros() as f64 / container_iterations as f64;
        let qps = container_iterations as f64 / dur.as_secs_f64();
        println!("    Plain ZIP (Single Central Directory Walk + Short Circuit):");
        println!("        Latency:    {:.2} μs / archive", us_per_op);
        println!("        Throughput: {:.0} archives / sec", qps);
    }
    if docx_path.exists() {
        let mut f = File::open(&docx_path).unwrap();
        let mut buf = Vec::new();
        std::io::Read::read_to_end(&mut f, &mut buf).unwrap();

        let start = Instant::now();
        for _ in 0..container_iterations {
            let mut cur = std::io::Cursor::new(&buf);
            let _ = detect_reader(&mut cur, &opts);
        }
        let dur = start.elapsed();
        let us_per_op = dur.as_micros() as f64 / container_iterations as f64;
        let qps = container_iterations as f64 / dur.as_secs_f64();
        println!("    DOCX (ZIP EOCD + Central Directory + XML Pull Parser):");
        println!("        Latency:    {:.2} μs / document", us_per_op);
        println!("        Throughput: {:.0} documents / sec", qps);
    }

    if doc_path.exists() {
        let mut f = File::open(&doc_path).unwrap();
        let mut buf = Vec::new();
        std::io::Read::read_to_end(&mut f, &mut buf).unwrap();

        let start = Instant::now();
        for _ in 0..container_iterations {
            let mut cur = std::io::Cursor::new(&buf);
            let _ = detect_reader(&mut cur, &opts);
        }
        let dur = start.elapsed();
        let us_per_op = dur.as_micros() as f64 / container_iterations as f64;
        let qps = container_iterations as f64 / dur.as_secs_f64();
        println!("    DOC (CFB Sector Navigation + WordDocument Stream + FIB Verification):");
        println!("        Latency:    {:.2} μs / document", us_per_op);
        println!("        Throughput: {:.0} documents / sec", qps);
    }
    println!("==================================================================\n");
}
