# KindProbe Handoff (`seedarc` Branch — Post-`seedarc-r2` CLI Trimming)

## 1. [已完成] (Completed)
- **`seedarc-r2` (`e7ed28b` / `5870973`, pushed to `origin/seedarc` + tags `seedarc-r1`, `seedarc-r2`)**:
  - Eliminated all Rust vs. `rules.json` + `CHECKS.md` divergences, fixed all 6 shadowed/duplicate rules, bumped `binary_not_ascii` (`v2`) & `text_utf8` (`v2`), guarded `pe` (`"MZ"`), collapsed 240 remaining text-like formats + `vmdk-descriptor` + ASCII `stl` into `text` (`563` formats, `624` rules, `20` checks, `1,386` vectors), consolidated clean-room evaluator tests, and deleted 3 leftover `swarm-*` branches.
- **Legacy `kindprobe` CLI Removal (`main` & `v0.2.1` untouched)**:
  - Audited `src/main.rs` and `src/cli/` first: confirmed `BudgetReader` (`src/budget/`), handle-level regular-file verification (`src/lib.rs::{detect_path, detect_path_core}`), and both fuzz targets (`fuzz/fuzz_targets/*.rs`) live exclusively in the library.
  - Deleted `src/main.rs`, `src/cli/`, `tests/test_cli_contract.rs`, `tests/test_phase19_batch_cli.rs`, and the CLI subtest in `tests/test_executables_arch.rs`; removed `[[bin]] name = "kindprobe"` from `Cargo.toml` (only `kindprobe` lib + `seedarc-export` bin remain).
  - Updated `README.md`, `.github/workflows/release.yml`, `seedarc/PROVENANCE.md`, and `seedarc/CHANGELOG.md` (confirming `serde` + `serde_json` remain the only two dependencies; removed CLI had zero extra crate dependencies).

## 2. [当前状态] (Current State)
- **Branch / Tag:** `seedarc` synced with `origin/seedarc` (`seedarc-r2` at `5870973`; `main`, `v0.2.0`, `v0.2.1`, `seedarc-r1`, `seedarc-r2` untouched). Working tree clean.
- **Export Bundle (`seedarc/`):** **Unchanged** from `seedarc-r2` (`563` formats, `624` rules, `20` checks, `1,386` vectors).
  - `ruleset_id`: `sha256:4331dcae7434bc3c15b2adaa871f3eccb0d25f516fd868c484cd975381d0b72c`
  - `seedarc/vectors.jsonl` SHA-256: `8b2d6459b91fc4866b36da633cd618cddbf8d5864226f9c56d7676fab56d70e2` (verified byte-for-byte identical via `seedarc-export`)
- **Verification (Windows MSVC):**
  - `cargo fmt --check`: PASS
  - `cargo clippy --all-targets --all-features -- -D warnings`: PASS (0 warnings)
  - `cargo test --all-targets` & `cargo test --doc`: PASS (all library, fixtures non-regression, 1,386-vector clean-room evaluator, and 5,030-case differential fuzz tests)
  - `fuzz/fuzz_targets/*.rs`: verified library-only imports (libFuzzer runtime not run; nightly/`cargo-fuzz` not installed)

## 3. [待办与阻塞] (Blockers & Next Steps)
- **No blockers.** Ready for SeedArc C++23 matcher implementation consuming `seedarc-r2` (`seedarc/{rules.json, CHECKS.md, vectors.jsonl}`).
