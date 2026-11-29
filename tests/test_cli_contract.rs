use kindprobe::model::{DetectionReport, ErrorEnvelope, Identification, Inspection};
use std::io::Write;
use std::process::{Command, Stdio};

const BIN_PATH: &str = env!("CARGO_BIN_EXE_kindprobe");

#[test]
fn test_cli_flags() {
    // --help
    let output = Command::new(BIN_PATH)
        .env("LC_ALL", "C")
        .arg("--help")
        .output()
        .expect("run --help");
    assert_eq!(output.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("USAGE:"));

    // --version
    let output = Command::new(BIN_PATH)
        .env("LC_ALL", "C")
        .arg("--version")
        .output()
        .expect("run --version");
    assert_eq!(output.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("kindprobe"));

    // Missing arguments
    let output = Command::new(BIN_PATH)
        .env("LC_ALL", "C")
        .output()
        .expect("run no args");
    assert_eq!(output.status.code(), Some(2));

    // Unknown option
    let output = Command::new(BIN_PATH)
        .env("LC_ALL", "C")
        .arg("--unknown-flag-xyz")
        .output()
        .expect("run unknown flag");
    assert_eq!(output.status.code(), Some(2));
}

#[test]
fn test_cli_io_errors_and_json_envelope() {
    // Non-existent file in text mode -> exit code 4
    let output = Command::new(BIN_PATH)
        .env("LC_ALL", "C")
        .arg("fixtures/does_not_exist_xyz.bin")
        .output()
        .expect("run missing file");
    assert_eq!(output.status.code(), Some(4));

    // Non-existent file in JSON mode -> exit code 4 + full ErrorEnvelope validation
    let output = Command::new(BIN_PATH)
        .arg("--json")
        .arg("fixtures/does_not_exist_xyz.bin")
        .output()
        .expect("run missing file json");
    assert_eq!(output.status.code(), Some(4));
    let stdout = String::from_utf8_lossy(&output.stdout);
    let env: ErrorEnvelope = serde_json::from_str(stdout.trim())
        .expect("must deserialize full ErrorEnvelope on missing file");
    assert_eq!(env.schema_version, 1);
    assert_eq!(env.error.code, "io.open_failed");
    assert!(!env.error.message.is_empty());

    // Directory path in JSON mode (not regular file) -> exit code 4 + full ErrorEnvelope validation
    let output = Command::new(BIN_PATH)
        .arg("--json")
        .arg("fixtures")
        .output()
        .expect("run dir");
    assert_eq!(output.status.code(), Some(4));
    let stdout = String::from_utf8_lossy(&output.stdout);
    let env: ErrorEnvelope = serde_json::from_str(stdout.trim())
        .expect("must deserialize full ErrorEnvelope on non regular file");
    assert_eq!(env.schema_version, 1);
    assert_eq!(env.error.code, "io.not_regular_file");
    assert!(!env.error.message.is_empty());
}

#[test]
fn test_cli_exit_codes_and_envelopes_full_coverage() {
    // 1. Exit code 0: Format confirmed and inspection complete (valid_png.png)
    let output = Command::new(BIN_PATH)
        .arg("--json")
        .arg("fixtures/valid_png.png")
        .output()
        .expect("run valid_png");
    assert_eq!(output.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&output.stdout);
    let report: DetectionReport = serde_json::from_str(stdout.trim())
        .expect("must deserialize full DetectionReport on exit code 0");
    assert_eq!(report.schema_version, 1);
    assert_eq!(report.format_id.as_deref(), Some("png"));
    assert_eq!(report.identification, Identification::Format);
    assert_eq!(report.inspection, Inspection::Complete);

    // 2. Exit code 2: CLI argument error (unknown option or missing arg)
    // In text mode:
    let output = Command::new(BIN_PATH)
        .env("LC_ALL", "C")
        .arg("--unknown-flag-xyz")
        .output()
        .expect("run unknown flag text");
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("unrecognized option"));

    let output = Command::new(BIN_PATH)
        .env("LC_ALL", "C")
        .output()
        .expect("run missing arg text");
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("missing file argument"));

    // In JSON mode: emits ErrorEnvelope on stdout with exit code 2
    let output = Command::new(BIN_PATH)
        .arg("--json")
        .arg("--unknown-flag-xyz")
        .output()
        .expect("run unknown flag json");
    assert_eq!(output.status.code(), Some(2));
    let stdout = String::from_utf8_lossy(&output.stdout);
    let env: ErrorEnvelope = serde_json::from_str(stdout.trim())
        .expect("must deserialize full ErrorEnvelope on exit 2 with --json");
    assert_eq!(env.schema_version, 1);
    assert_eq!(env.error.code, "error.invalid_arguments");
    assert!(env.error.message.contains("unrecognized option"));

    // In JSON mode: --json placed after bad option
    let output = Command::new(BIN_PATH)
        .arg("--unknown-flag-xyz")
        .arg("--json")
        .output()
        .expect("run bad option before --json");
    assert_eq!(output.status.code(), Some(2));
    let stdout = String::from_utf8_lossy(&output.stdout);
    let env: ErrorEnvelope = serde_json::from_str(stdout.trim())
        .expect("must deserialize full ErrorEnvelope when --json is placed after bad option");
    assert_eq!(env.schema_version, 1);
    assert_eq!(env.error.code, "error.invalid_arguments");

    // In JSON mode: missing file argument
    let output = Command::new(BIN_PATH)
        .arg("--json")
        .output()
        .expect("run missing file json");
    assert_eq!(output.status.code(), Some(2));
    let stdout = String::from_utf8_lossy(&output.stdout);
    let env: ErrorEnvelope = serde_json::from_str(stdout.trim())
        .expect("must deserialize full ErrorEnvelope on missing file argument in JSON mode");
    assert_eq!(env.schema_version, 1);
    assert_eq!(env.error.code, "error.invalid_arguments");
    assert!(env.error.message.contains("missing file argument"));

    // In JSON mode: multiple file arguments
    let output = Command::new(BIN_PATH)
        .arg("--json")
        .arg("fixtures/valid_png.png")
        .arg("fixtures/valid_pdf.pdf")
        .output()
        .expect("run multiple files json");
    assert_eq!(output.status.code(), Some(2));
    let stdout = String::from_utf8_lossy(&output.stdout);
    let env: ErrorEnvelope = serde_json::from_str(stdout.trim())
        .expect("must deserialize full ErrorEnvelope on multiple files in JSON mode");
    assert_eq!(env.schema_version, 1);
    assert_eq!(env.error.code, "error.invalid_arguments");
    assert!(env.error.message.contains("multiple file arguments"));

    // 3. Exit code 3: Format not confirmed / container only / inspection limited
    // cfb_cyclic_chain.doc: container_only + limited -> exit code 3
    let output = Command::new(BIN_PATH)
        .arg("--json")
        .arg("fixtures/cfb_cyclic_chain.doc")
        .output()
        .expect("run cfb_cyclic_chain");
    assert_eq!(output.status.code(), Some(3));
    let stdout = String::from_utf8_lossy(&output.stdout);
    let report: DetectionReport = serde_json::from_str(stdout.trim())
        .expect("must deserialize full DetectionReport on exit code 3 (container_only)");
    assert_eq!(report.schema_version, 1);
    assert_eq!(report.identification, Identification::ContainerOnly);
    assert_eq!(report.container_id.as_deref(), Some("cfb"));
    assert_eq!(report.format_id, None);
    assert_eq!(report.inspection, Inspection::Limited);

    // truncated_zip.zip: limited inspection -> exit code 3
    let output = Command::new(BIN_PATH)
        .arg("--json")
        .arg("fixtures/truncated_zip.zip")
        .output()
        .expect("run truncated_zip");
    assert_eq!(output.status.code(), Some(3));
    let stdout = String::from_utf8_lossy(&output.stdout);
    let report: DetectionReport = serde_json::from_str(stdout.trim())
        .expect("must deserialize full DetectionReport on exit code 3 (limited)");
    assert_eq!(report.schema_version, 1);
    assert_eq!(report.inspection, Inspection::Limited);

    // 4. Exit code 4: I/O or non-regular file tested in test_cli_io_errors_and_json_envelope
}

#[test]
fn test_cli_double_dash_leading_dash() {
    // Handling leading dash file name
    let output = Command::new(BIN_PATH)
        .env("LC_ALL", "C")
        .arg("--")
        .arg("fixtures/valid_png.png")
        .output()
        .expect("run double dash");
    assert_eq!(output.status.code(), Some(0));
}

#[test]
fn test_cli_non_utf8_arguments_and_paths() {
    #[cfg(unix)]
    {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;

        // 1. Non-UTF-8 option flag should return exit code 2, not panic
        let output = Command::new(BIN_PATH)
            .env("LC_ALL", "C")
            .arg(OsStr::from_bytes(b"--invalid\xff\xfe"))
            .output()
            .expect("run non-utf8 flag");
        assert_eq!(output.status.code(), Some(2));

        // 2. Non-UTF-8 file path should execute without panic
        let non_utf8_path = OsStr::from_bytes(b"/tmp/kindprobe_test_non_utf8_\xff\xfe.png");
        let png_sig = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x02\x00\x00\x00\x5c\x72\x1c\x5d\x00\x00\x00\x00IEND\xae\x42\x60\x82";
        match std::fs::write(std::path::Path::new(non_utf8_path), png_sig) {
            Ok(()) => {
                let output = Command::new(BIN_PATH)
                    .arg("--json")
                    .arg(non_utf8_path)
                    .output()
                    .expect("run non-utf8 path");
                assert_eq!(output.status.code(), Some(0));
                let stdout = String::from_utf8_lossy(&output.stdout);
                let report: DetectionReport = serde_json::from_str(stdout.trim())
                    .expect("must deserialize full DetectionReport on non-utf8 path");
                assert_eq!(report.schema_version, 1);
                assert_eq!(report.format_id.as_deref(), Some("png"));

                let _ = std::fs::remove_file(std::path::Path::new(non_utf8_path));
            }
            Err(_) => {
                // File systems like macOS APFS reject non-UTF-8 filenames at OS level (EILSEQ).
                // Ensure CLI handles such non-UTF-8 path arguments safely without panicking.
                let output = Command::new(BIN_PATH)
                    .env("LC_ALL", "C")
                    .arg(non_utf8_path)
                    .output()
                    .expect("run non-utf8 non-existent path");
                assert_eq!(output.status.code(), Some(4));
                let stderr = String::from_utf8_lossy(&output.stderr);
                assert!(stderr.contains("io.open_failed"));
            }
        }
    }

    // 3. Long multibyte path exceeding 1024 bytes with boundary across non-ASCII character
    // Must safely truncate at unicode character boundary without slicing panic
    let mut long_str = "x".repeat(1023);
    long_str.push_str("测试超长路径样本.bin");
    let output = Command::new(BIN_PATH)
        .env("LC_ALL", "C")
        .arg(&long_str)
        .output()
        .expect("run long multibyte path");
    assert_eq!(output.status.code(), Some(4));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("[truncated]"));
    assert!(stderr.contains("io.open_failed"));
}

#[test]
fn test_dedicated_interactive_console_behavior() {
    // Note on test coverage boundary:
    // On Linux CI/containers, these tests verify the logic flow, single-exit finalization,
    // immediate non-blocking execution under piped/redirected standard streams, EOF resilience,
    // --json bypass, and exact 0/2/3/4 exit code preservation.
    // Physical Windows CSRSS/Conhost console allocation, GetConsoleWindow() presence, and
    // GetConsoleProcessList() == 1 (Explorer) vs >= 2 (shell) behavior are verified on Windows.

    // 1. Normal execution (default / noninteractive / piped streams):
    // Must NOT output pause prompt or wait, and must strictly retain 0, 2, 3, 4 exit codes.
    let test_cases = [
        (&["fixtures/valid_png.png"][..], 0),
        (&["--unknown-flag-xyz"][..], 2),
        (&["fixtures/cfb_cyclic_chain.doc"][..], 3),
        (&["fixtures/does_not_exist_xyz.bin"][..], 4),
    ];
    for (args, expected_code) in test_cases {
        let mut child = Command::new(BIN_PATH)
            .env("LC_ALL", "C")
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap_or_else(|e| panic!("spawn failed for args {:?}: {}", args, e));
        // Drop stdin immediately (simulate empty pipe / EOF)
        drop(child.stdin.take());
        let output = child.wait_with_output().expect("wait child");
        assert_eq!(
            output.status.code(),
            Some(expected_code),
            "failed for args {:?}",
            args
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            !stdout.contains("Press Enter to close"),
            "stdout had pause text for {:?}",
            args
        );
        assert!(
            !stderr.contains("Press Enter to close"),
            "stderr had pause text for {:?}",
            args
        );
    }

    // 2. --json mode: must NOT pause or output pause prompt even if test flag is set
    let output = Command::new(BIN_PATH)
        .env("LC_ALL", "C")
        .env("KINDPROBE_TEST_DEDICATED_CONSOLE", "1")
        .arg("--json")
        .arg("fixtures/valid_png.png")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("run json with flag");
    assert_eq!(output.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!stdout.contains("Press Enter to close"));
    assert!(!stderr.contains("Press Enter to close"));

    // 3. Dedicated console: double click with no arguments
    // Must display drag-a-file usage hint, prompt "Press Enter to close...", and exit code 2
    let mut child = Command::new(BIN_PATH)
        .env("LC_ALL", "C")
        .env("KINDPROBE_TEST_DEDICATED_CONSOLE", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn double-click");
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(b"\n");
    }
    let output = child.wait_with_output().expect("wait double-click");
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("Drag and drop a file onto kindprobe.exe"));
    assert!(stderr.contains("Press Enter to close..."));

    // 4. Dedicated console: dropping a single valid file
    // Must display normal identification report, prompt "Press Enter to close...", and exit code 0
    let mut child = Command::new(BIN_PATH)
        .env("LC_ALL", "C")
        .env("KINDPROBE_TEST_DEDICATED_CONSOLE", "1")
        .arg("fixtures/valid_png.png")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn drag single file");
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(b"\n");
    }
    let output = child.wait_with_output().expect("wait drag single file");
    assert_eq!(output.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stdout.contains("File: fixtures/valid_png.png"));
    assert!(stdout.contains("Identification: Format (png)"));
    assert!(stderr.contains("Press Enter to close..."));

    // 5. Dedicated console: dropping non-existent file
    // Must display error, prompt "Press Enter to close...", and exit code 4
    let mut child = Command::new(BIN_PATH)
        .env("LC_ALL", "C")
        .env("KINDPROBE_TEST_DEDICATED_CONSOLE", "1")
        .arg("fixtures/does_not_exist_xyz.bin")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn drag missing file");
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(b"\n");
    }
    let output = child.wait_with_output().expect("wait drag missing file");
    assert_eq!(output.status.code(), Some(4));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("io.open_failed"));
    assert!(stderr.contains("Press Enter to close..."));

    // 6. Dedicated console: dropping multiple files
    // Must display multiple file arguments error, prompt "Press Enter to close...", and exit code 2
    let mut child = Command::new(BIN_PATH)
        .env("LC_ALL", "C")
        .env("KINDPROBE_TEST_DEDICATED_CONSOLE", "1")
        .arg("fixtures/valid_png.png")
        .arg("fixtures/valid_pdf.pdf")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn drag multiple files");
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(b"\n");
    }
    let output = child.wait_with_output().expect("wait drag multiple files");
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("multiple file arguments provided"));
    assert!(stderr.contains("Press Enter to close..."));

    // 7. Dedicated console with immediate EOF (stdin closed without Enter):
    // Must NOT hang or infinite-loop, and must exit with the original exit code.
    let mut child = Command::new(BIN_PATH)
        .env("LC_ALL", "C")
        .env("KINDPROBE_TEST_DEDICATED_CONSOLE", "1")
        .arg("fixtures/valid_png.png")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn drag single file with EOF");
    // Close stdin immediately
    drop(child.stdin.take());
    let output = child.wait_with_output().expect("wait EOF drag file");
    assert_eq!(output.status.code(), Some(0));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("Press Enter to close..."));
}

#[test]
fn test_cli_help_version_and_reports() {
    let output = Command::new(BIN_PATH)
        .arg("--help")
        .output()
        .expect("run help");
    assert_eq!(output.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("USAGE:"));
    assert!(stdout.contains("ARGS:"));
    assert!(stdout.contains("OPTIONS:"));
    assert!(stdout.contains("EXIT CODES:"));
    assert!(stdout.contains("Content-first file format identification tool"));

    let output_ver = Command::new(BIN_PATH)
        .arg("--version")
        .output()
        .expect("run version");
    assert_eq!(output_ver.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&output_ver.stdout).starts_with("kindprobe "));

    let output = Command::new(BIN_PATH)
        .arg("fixtures/valid_png.png")
        .output()
        .expect("run png");
    assert_eq!(output.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("File: fixtures/valid_png.png"));
    assert!(stdout.contains("Identification: Format (png)"));
    assert!(stdout.contains("Category: image"));
    assert!(stdout.contains("Verification: Structure"));
    assert!(stdout.contains("Inspection: Complete"));
    assert!(stdout.contains("Stats:"));
    assert!(stdout.contains("Source Read:"));

    let output = Command::new(BIN_PATH)
        .arg("fixtures/cfb_cyclic_chain.doc")
        .output()
        .expect("run container");
    assert_eq!(output.status.code(), Some(3));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Identification: ContainerOnly (none)"));
    assert!(stdout.contains("Container: cfb"));
    assert!(stdout.contains("Category: container"));
}

#[test]
fn test_cli_arguments_and_io_errors_en() {
    let out_missing = Command::new(BIN_PATH).output().expect("run missing arg");
    assert_eq!(out_missing.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out_missing.stderr)
        .contains("Error: missing file argument; use --help for usage information"));

    let out_opt = Command::new(BIN_PATH)
        .arg("--unrecognized-opt")
        .output()
        .expect("run bad opt");
    assert_eq!(out_opt.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out_opt.stderr)
        .contains("Error: unrecognized option '--unrecognized-opt'"));

    let out_multi = Command::new(BIN_PATH)
        .arg("fixtures/valid_png.png")
        .arg("fixtures/valid_pdf.pdf")
        .output()
        .expect("run multi files");
    assert_eq!(out_multi.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out_multi.stderr)
        .contains("Error: multiple file arguments provided"));

    let out_io = Command::new(BIN_PATH)
        .arg("fixtures/not_found_sample.bin")
        .output()
        .expect("run missing file");
    assert_eq!(out_io.status.code(), Some(4));
    assert!(String::from_utf8_lossy(&out_io.stderr)
        .contains("Error [io.open_failed]: Failed to open or read file"));

    let out_dir = Command::new(BIN_PATH)
        .arg("fixtures")
        .output()
        .expect("run dir");
    assert_eq!(out_dir.status.code(), Some(4));
    assert!(String::from_utf8_lossy(&out_dir.stderr)
        .contains("Error [io.not_regular_file]: Path 'fixtures' is not a regular file"));
}

#[test]
fn test_cli_json_contract_identical_across_locales() {
    let locales = [
        "C",
        "POSIX",
        "en_US.UTF-8",
        "zh_CN.UTF-8",
        "zh_TW.UTF-8",
        "zh_HK.UTF-8",
        "ja_JP.UTF-8",
    ];

    // 1. Success detection JSON must be byte-for-byte identical across all locales
    let mut baseline_json: Option<String> = None;
    for loc in locales {
        let output = Command::new(BIN_PATH)
            .env("LC_ALL", loc)
            .arg("--json")
            .arg("fixtures/valid_png.png")
            .output()
            .unwrap_or_else(|e| panic!("run json under {}: {}", loc, e));
        assert_eq!(output.status.code(), Some(0));
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
        let mut report: DetectionReport = serde_json::from_str(&stdout)
            .unwrap_or_else(|e| panic!("parse json under {}: {}", loc, e));
        assert_eq!(report.schema_version, 1);
        assert_eq!(report.format_id.as_deref(), Some("png"));
        assert_eq!(report.category, "image");
        assert_eq!(report.identification, Identification::Format);
        assert_eq!(report.inspection, Inspection::Complete);
        assert_eq!(
            report.verification,
            kindprobe::model::Verification::Structure
        );

        // Normalize non-deterministic runtime duration for exact schema/content comparison
        report.stats.duration_micros = 0;
        let normalized = serde_json::to_string(&report).unwrap();

        if let Some(ref base) = baseline_json {
            assert_eq!(
                &normalized, base,
                "JSON stdout deviated under locale {}",
                loc
            );
        } else {
            baseline_json = Some(normalized);
        }
    }

    // 2. ErrorEnvelope for missing file must be identical across all locales
    let mut baseline_err: Option<String> = None;
    for loc in locales {
        let output = Command::new(BIN_PATH)
            .env("LC_ALL", loc)
            .arg("--json")
            .arg("fixtures/not_found_sample.bin")
            .output()
            .unwrap_or_else(|e| panic!("run missing file json under {}: {}", loc, e));
        assert_eq!(output.status.code(), Some(4));
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
        let env: ErrorEnvelope = serde_json::from_str(&stdout)
            .unwrap_or_else(|e| panic!("parse error envelope under {}: {}", loc, e));
        assert_eq!(env.schema_version, 1);
        assert_eq!(env.error.code, "io.open_failed");
        assert!(env.error.message.starts_with("Failed to open or read file"));

        if let Some(ref base) = baseline_err {
            assert_eq!(&stdout, base, "ErrorEnvelope deviated under locale {}", loc);
        } else {
            baseline_err = Some(stdout);
        }
    }

    // 3. ErrorEnvelope for invalid argument must be identical across all locales
    let mut baseline_arg_err: Option<String> = None;
    for loc in locales {
        let output = Command::new(BIN_PATH)
            .env("LC_ALL", loc)
            .arg("--json")
            .arg("--invalid-flag-abc")
            .output()
            .unwrap_or_else(|e| panic!("run arg error json under {}: {}", loc, e));
        assert_eq!(output.status.code(), Some(2));
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
        let env: ErrorEnvelope = serde_json::from_str(&stdout)
            .unwrap_or_else(|e| panic!("parse arg error envelope under {}: {}", loc, e));
        assert_eq!(env.schema_version, 1);
        assert_eq!(env.error.code, "error.invalid_arguments");
        assert_eq!(
            env.error.message,
            "unrecognized option '--invalid-flag-abc'"
        );

        if let Some(ref base) = baseline_arg_err {
            assert_eq!(
                &stdout, base,
                "Arg ErrorEnvelope deviated under locale {}",
                loc
            );
        } else {
            baseline_arg_err = Some(stdout);
        }
    }
}
