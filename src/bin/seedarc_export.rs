#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::path::PathBuf;
use std::process;

use kindprobe::export::jcs::to_jcs_bytes;
use kindprobe::export::rules::{build_ruleset, resolve_git_commit};
use kindprobe::export::vectors::export_vectors_jsonl_bytes;

fn print_usage() {
    eprintln!("Usage: seedarc-export <OUTPUT_DIR>");
}

fn run() -> Result<(), String> {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.len() != 1 || args[0] == "-h" || args[0] == "--help" {
        print_usage();
        return if args.len() == 1 {
            Ok(())
        } else {
            Err("expected exactly 1 argument: <OUTPUT_DIR>".to_string())
        };
    }

    let out_dir = PathBuf::from(&args[0]);
    fs::create_dir_all(&out_dir).map_err(|e| {
        format!(
            "failed to create output directory {}: {e}",
            out_dir.display()
        )
    })?;

    let commit = resolve_git_commit();
    let ruleset = build_ruleset(&commit).map_err(|e| format!("failed to build ruleset: {e}"))?;
    let rules_bytes =
        to_jcs_bytes(&ruleset.to_jcs_value()).map_err(|e| format!("JCS rules error: {e}"))?;
    let vectors_bytes =
        export_vectors_jsonl_bytes(&ruleset).map_err(|e| format!("JCS vectors error: {e}"))?;

    let rules_path = out_dir.join("rules.json");
    let vectors_path = out_dir.join("vectors.jsonl");

    fs::write(&rules_path, &rules_bytes)
        .map_err(|e| format!("failed to write {}: {e}", rules_path.display()))?;
    fs::write(&vectors_path, &vectors_bytes)
        .map_err(|e| format!("failed to write {}: {e}", vectors_path.display()))?;

    println!(
        "Exported {} formats, {} rules, {} checks ({}) -> {}, {}",
        ruleset.formats.len(),
        ruleset.rules.len(),
        ruleset.checks.len(),
        ruleset.ruleset_id,
        rules_path.display(),
        vectors_path.display(),
    );
    Ok(())
}

fn main() {
    if let Err(err) = run() {
        eprintln!("Error: {err}");
        process::exit(2);
    }
}
