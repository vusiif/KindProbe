#![forbid(unsafe_code)]

mod cli;

use std::env;
use std::ffi::{OsStr, OsString};
use std::io::Write;
use std::path::PathBuf;
use std::process;
use std::time::Instant;

use kindprobe::budget::DetectOptions;
use kindprobe::detect_path;
use kindprobe::model::{DetectError, ErrorDetails, ErrorEnvelope, EvidenceItem};

const VERSION: &str = env!("CARGO_PKG_VERSION");

use cli::batch::run_batch;

fn is_dedicated_interactive_console() -> bool {
    std::env::var_os("KINDPROBE_TEST_DEDICATED_CONSOLE").is_some_and(|v| v == "1")
}

fn extract_arch_display(evidence: &[EvidenceItem]) -> Option<&str> {
    for ev in evidence {
        if ev.code.contains(".arch.") || ev.code == "sig.macho.universal" {
            if let Some(desc) = &ev.description {
                return Some(desc.trim_start_matches("Target Architecture: "));
            }
        }
    }
    None
}

fn print_help() {
    println!(
        "KindProbe v{} - Content-first file format identification tool

USAGE:
    kindprobe [OPTIONS] <FILE>
    kindprobe [OPTIONS] -- <FILE>
    kindprobe --batch [-r] [--jsonl] <PATH>...

ARGS:
    <FILE>    Path to the file to inspect
    <PATH>    File or directory paths in batch mode

OPTIONS:
    --json           Output machine-readable JSON v1 to stdout
    --batch          Enable batch mode (multiple files/dirs via zero-alloc core)
    -r, --recursive  Recursively traverse directories (implies --batch)
    --jsonl          Output one JSON object per line (implies --batch)
    -j, --jobs <N>   Worker threads in batch mode (default: auto-detected CPU count)
    -h, --help       Print help information
    -V, --version    Print version information

EXIT CODES:
    0    Format confirmed and inspection complete
    2    CLI argument error
    3    Format not confirmed, container only, or inspection limited/ambiguous
    4    I/O error, file not found, permission denied, or not a regular file
    1    Unexpected internal failure
",
        VERSION
    );
}

fn print_version() {
    println!("kindprobe {}", VERSION);
}

enum ArgErrorType {
    UnrecognizedOption(String),
    InvalidOptionValue { option: String, value: String },
    MissingOptionValue(String),
    MultipleFiles,
    MissingFile,
}

fn print_arg_error(json_mode: bool, err: ArgErrorType) -> i32 {
    if json_mode {
        let msg = match &err {
            ArgErrorType::UnrecognizedOption(s) => format!("unrecognized option '{}'", s),
            ArgErrorType::InvalidOptionValue { option, value } => {
                format!("invalid value '{}' for option '{}'", value, option)
            }
            ArgErrorType::MissingOptionValue(opt) => {
                format!("option '{}' requires a value", opt)
            }
            ArgErrorType::MultipleFiles => "multiple file arguments provided".to_string(),
            ArgErrorType::MissingFile => {
                "missing file argument; use --help for usage information".to_string()
            }
        };
        let env = ErrorEnvelope {
            schema_version: 1,
            error: ErrorDetails {
                code: "error.invalid_arguments".to_string(),
                message: msg,
            },
        };
        let json_err = serde_json::to_string(&env).unwrap_or_else(|_| {
            r#"{"schema_version":1,"error":{"code":"error.invalid_arguments","message":"argument error"}}"#.to_string()
        });
        println!("{}", json_err);
    } else {
        match &err {
            ArgErrorType::UnrecognizedOption(s) => {
                eprintln!("Error: unrecognized option '{}'", s);
            }
            ArgErrorType::InvalidOptionValue { option, value } => {
                eprintln!("Error: invalid value '{}' for option '{}'", value, option);
            }
            ArgErrorType::MissingOptionValue(opt) => {
                eprintln!("Error: option '{}' requires a value", opt);
            }
            ArgErrorType::MultipleFiles => {
                eprintln!("Error: multiple file arguments provided");
            }
            ArgErrorType::MissingFile => {
                eprintln!("Error: missing file argument; use --help for usage information");
            }
        }
    }
    2
}

fn run(args: &[OsString], json_mode: bool, is_dedicated: bool) -> i32 {
    let cli_start = Instant::now();

    let mut target_files: Vec<PathBuf> = Vec::new();
    let mut after_double_dash = false;
    let mut batch_mode = false;
    let mut recursive = false;
    let mut jsonl_mode = false;
    let mut jobs: Option<usize> = None;

    let mut i = 1;
    while i < args.len() {
        let arg = &args[i];
        if after_double_dash {
            if !batch_mode && !target_files.is_empty() {
                return print_arg_error(json_mode, ArgErrorType::MultipleFiles);
            }
            target_files.push(PathBuf::from(arg));
        } else if arg == OsStr::new("--") {
            after_double_dash = true;
        } else if arg == OsStr::new("--json") {
            // Handled in pre-scan; in batch mode, --json emits JSONL
        } else if arg == OsStr::new("--batch") {
            batch_mode = true;
        } else if arg == OsStr::new("-r") || arg == OsStr::new("--recursive") {
            batch_mode = true;
            recursive = true;
        } else if arg == OsStr::new("--jsonl") {
            batch_mode = true;
            jsonl_mode = true;
        } else if arg == OsStr::new("-j") || arg == OsStr::new("--jobs") {
            let opt_str = arg.to_string_lossy().into_owned();
            i += 1;
            if i >= args.len() {
                return print_arg_error(json_mode, ArgErrorType::MissingOptionValue(opt_str));
            }
            let val_str = args[i].to_string_lossy().into_owned();
            match val_str.parse::<usize>() {
                Ok(n) if n >= 1 => jobs = Some(n),
                _ => {
                    return print_arg_error(
                        json_mode,
                        ArgErrorType::InvalidOptionValue {
                            option: opt_str,
                            value: val_str,
                        },
                    );
                }
            }
        } else if arg == OsStr::new("-h") || arg == OsStr::new("--help") {
            print_help();
            return 0;
        } else if arg == OsStr::new("-V") || arg == OsStr::new("--version") {
            print_version();
            return 0;
        } else {
            let s = arg.to_string_lossy();
            if s.starts_with('-') {
                return print_arg_error(
                    json_mode,
                    ArgErrorType::UnrecognizedOption(s.into_owned()),
                );
            } else {
                if !batch_mode && !target_files.is_empty() {
                    return print_arg_error(json_mode, ArgErrorType::MultipleFiles);
                }
                target_files.push(PathBuf::from(arg));
            }
        }
        i += 1;
    }

    if batch_mode {
        if target_files.is_empty() {
            return print_arg_error(json_mode, ArgErrorType::MissingFile);
        }
        return run_batch(&target_files, recursive, jsonl_mode || json_mode, jobs);
    }

    let file_path = match target_files.into_iter().next() {
        Some(f) => f,
        None => {
            if is_dedicated {
                eprintln!(
                    "KindProbe v{} - Content-first file format identification tool\n\n\
                     Drag and drop a file onto kindprobe.exe to identify its format.\n\n\
                     Usage:\n    \
                         kindprobe [OPTIONS] <FILE>\n    \
                         kindprobe [OPTIONS] -- <FILE>\n\n\
                     For command-line options and syntax, run: kindprobe --help",
                    VERSION
                );
                return 2;
            } else {
                return print_arg_error(json_mode, ArgErrorType::MissingFile);
            }
        }
    };

    let path = file_path.as_path();
    let display_str = file_path.to_string_lossy();
    let bounded_display = if display_str.len() > 1024 {
        let mut end = 1024;
        while !display_str.is_char_boundary(end) {
            end -= 1;
        }
        format!("{}...[truncated]", &display_str[..end])
    } else {
        display_str.to_string()
    };

    let options = DetectOptions::default();

    match detect_path(path, &options) {
        Ok(report) => {
            let cli_elapsed_micros = cli_start.elapsed().as_micros() as u64;

            if json_mode {
                let serialized = match serde_json::to_string(&report) {
                    Ok(s) => s,
                    Err(e) => {
                        eprintln!("Serialization error: {}", e);
                        return 1;
                    }
                };
                println!("{}", serialized);
            } else {
                println!("File: {}", bounded_display);
                println!(
                    "Identification: {:?} ({})",
                    report.identification,
                    report.format_id.as_deref().unwrap_or("none")
                );
                println!("Category: {}", report.category);
                if let Some(arch) = extract_arch_display(&report.evidence) {
                    println!("Target Architecture: {}", arch);
                }
                if let Some(cid) = &report.container_id {
                    println!("Container: {}", cid);
                }
                println!("Verification: {:?}", report.verification);
                println!("Inspection: {:?}", report.inspection);
                if !report.evidence.is_empty() {
                    println!("Evidence:");
                    for ev in &report.evidence {
                        if let Some(desc) = &ev.description {
                            println!("  - {} ({})", ev.code, desc);
                        } else {
                            println!("  - {}", ev.code);
                        }
                    }
                }
                if !report.warnings.is_empty() {
                    println!("Warnings:");
                    for w in &report.warnings {
                        println!("  - [{}] {}", w.code, w.message);
                    }
                }
                println!("Stats:");
                println!("  Source Read: {} bytes", report.stats.source_bytes_read);
                println!("  Seeks: {}", report.stats.seek_count);
                println!("  Entries Inspected: {}", report.stats.entries_inspected);
                println!("  Decompressed: {} bytes", report.stats.decompressed_bytes);
                println!("  Engine Time: {} µs", report.stats.duration_micros);
                println!("  CLI Total Time: {} µs", cli_elapsed_micros);
            }

            report.cli_exit_code()
        }
        Err(err) => {
            let (code_str, json_msg_str, exit_code) = match &err {
                DetectError::Io(e) => (
                    "io.open_failed",
                    format!("Failed to open or read file '{}': {}", bounded_display, e),
                    4,
                ),
                DetectError::NotRegularFile(_) => (
                    "io.not_regular_file",
                    format!(
                        "Path '{}' is not a regular file (e.g. directory or device)",
                        bounded_display
                    ),
                    4,
                ),
                DetectError::InvalidParameter(msg) => ("error.invalid_parameter", msg.clone(), 1),
            };

            if json_mode {
                let env = ErrorEnvelope {
                    schema_version: 1,
                    error: ErrorDetails {
                        code: code_str.to_string(),
                        message: json_msg_str,
                    },
                };
                let json_err = serde_json::to_string(&env).unwrap_or_else(|_| {
                    r#"{"schema_version":1,"error":{"code":"error.serialization_failure","message":"failed to serialize error envelope"}}"#.to_string()
                });
                println!("{}", json_err);
            } else {
                eprintln!("Error [{}]: {}", code_str, json_msg_str);
            }
            exit_code
        }
    }
}

fn main() {
    let args: Vec<OsString> = env::args_os().collect();

    let mut json_mode = false;
    let mut saw_double_dash = false;
    for arg in &args[1..] {
        if saw_double_dash {
            break;
        }
        if arg == OsStr::new("--") {
            saw_double_dash = true;
        } else if arg == OsStr::new("--json") || arg == OsStr::new("--jsonl") {
            json_mode = true;
        }
    }

    let is_dedicated = if json_mode {
        false
    } else {
        is_dedicated_interactive_console()
    };

    let exit_code = run(&args, json_mode, is_dedicated);

    if is_dedicated {
        let _ = std::io::stdout().flush();
        let _ = std::io::stderr().flush();
        eprintln!("\nPress Enter to close...");
        let _ = std::io::stderr().flush();
        let mut line = String::new();
        let _ = std::io::stdin().read_line(&mut line);
    }

    process::exit(exit_code);
}
