#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::path::PathBuf;
use std::process;

use kindprobe::export::class_vectors::export_class_vectors_jsonl_bytes;
use kindprobe::export::classes::{build_classes_bundle, FROZEN_R2_RULESET_ID};
use kindprobe::export::jcs::to_jcs_bytes;
use kindprobe::export::rules::{build_ruleset, resolve_git_commit};
use kindprobe::export::vectors::export_vectors_jsonl_bytes;

fn print_usage() {
    eprintln!("Usage:");
    eprintln!("  seedarc-export [--commit <SHA>] <OUTPUT_DIR>");
    eprintln!("  seedarc-export --classes [--commit <SHA>] <OUTPUT_DIR>");
}

fn run() -> Result<(), String> {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || args.iter().any(|a| a == "-h" || a == "--help") {
        print_usage();
        return if args.is_empty() {
            Err("expected <OUTPUT_DIR>".to_string())
        } else {
            Ok(())
        };
    }

    let mut classes_only = false;
    let mut commit: Option<String> = None;
    let mut out_dir_arg: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--classes" => {
                classes_only = true;
                i += 1;
            }
            "--commit" => {
                let Some(sha) = args.get(i + 1) else {
                    print_usage();
                    return Err("missing argument for --commit".to_string());
                };
                commit = Some(sha.clone());
                i += 2;
            }
            arg if arg.starts_with('-') => {
                print_usage();
                return Err(format!("unknown flag: {arg}"));
            }
            dir => {
                if out_dir_arg.is_some() {
                    print_usage();
                    return Err("unexpected extra argument".to_string());
                }
                out_dir_arg = Some(dir.to_string());
                i += 1;
            }
        }
    }

    let out_arg = out_dir_arg.ok_or_else(|| {
        print_usage();
        "expected <OUTPUT_DIR>".to_string()
    })?;
    let commit = commit.unwrap_or_else(resolve_git_commit);

    let out_dir = PathBuf::from(&out_arg);
    fs::create_dir_all(&out_dir).map_err(|e| {
        format!(
            "failed to create output directory {}: {e}",
            out_dir.display()
        )
    })?;

    if classes_only {
        let ruleset =
            build_ruleset(&commit).map_err(|e| format!("failed to build ruleset: {e}"))?;
        if ruleset.ruleset_id != FROZEN_R2_RULESET_ID {
            return Err(format!(
                "ruleset_id drift detected: expected {}, got {}",
                FROZEN_R2_RULESET_ID, ruleset.ruleset_id
            ));
        }
        let bundle =
            build_classes_bundle(&commit).map_err(|e| format!("failed to build classes: {e}"))?;
        let classes_bytes =
            to_jcs_bytes(&bundle.to_jcs_value()).map_err(|e| format!("JCS classes error: {e}"))?;
        let class_vectors_bytes = export_class_vectors_jsonl_bytes()
            .map_err(|e| format!("JCS class-vectors error: {e}"))?;

        let classes_path = out_dir.join("classes.json");
        let vectors_path = out_dir.join("class-vectors.jsonl");

        fs::write(&classes_path, &classes_bytes)
            .map_err(|e| format!("failed to write {}: {e}", classes_path.display()))?;
        fs::write(&vectors_path, &class_vectors_bytes)
            .map_err(|e| format!("failed to write {}: {e}", vectors_path.display()))?;

        let vector_count = class_vectors_bytes.iter().filter(|&&b| b == b'\n').count();
        println!(
            "Exported {} formats, {} suffixes, {} extensions, {} exact names, {} class vectors ({}) -> {}, {}",
            bundle.formats.len(),
            bundle.suffixes.len(),
            bundle.extensions.len(),
            bundle.exact.len(),
            vector_count,
            bundle.classes_id,
            classes_path.display(),
            vectors_path.display(),
        );
        return Ok(());
    }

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
