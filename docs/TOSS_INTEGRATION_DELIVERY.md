# KindProbe `toss-integration` Delivery Report

## 1. Baseline & Candidate Scope

- **KindProbe Baseline**: `9c2d858929a62c6aacc0f1ae0a541396d53f6cb1` (`v0.2.1`)
- **KindProbe Candidate Branch**: `toss-integration` (core implementation commit `2233899a8a71c0ad14505cf7fe69d895bc444209`)
- **Toss Baseline**: `2083869f` (`content-detection` enabled by `full`)

---

## 2. Feature Design & Toss Dependency Recipe

### Recommended Toss Dependency Recipe
```toml
kindprobe = { git = "https://github.com/vusiif/KindProbe", rev = "2233899a8a71c0ad14505cf7fe69d895bc444209", default-features = false, features = ["toss-core"], optional = true }
```

### Itemized Pruned vs. Retained Components (Batch 2A & Batch 2B)

| Batch | Pruned / Gated Behind `full-detectors` or `report`/`cli` | Retained in `toss-core` |
| --- | --- | --- |
| **Batch 2A** (CLI & Report) | Standalone CLI binary (`required-features`), `DetectionReport`, detailed statistics, evidence lists, `serde` / `serde_json` derivations and serialization | `detect_path_core`, `detect_reader_core`, `DetectionCore`, `DetectOptions`, `DetectError`, `Identification` (`Format`/`ContainerOnly`/`Unknown`), `Verification` (`Structure`/`Signature`/`None`), `Inspection` (`Complete`/`Limited`/`Ambiguous`), diagnostic `warning` codes (e.g. `zip.truncated_or_corrupted`) |
| **Batch 2B** (Detectors) | Non-Toss detector families gated behind `full-detectors`: `detectors::text`, `detectors::rules` (and `rules/generated/*`), `probe_rule_by_format` / `probe_rule_by_format_core` fallbacks, non-Toss archive nested probes | All 21 Toss formats (`doc`, `docx`, `xlsx`, `xlsm`, `epub`, `zip`, `7z`, `rar`, `pdf`, `jpeg`, `png`, `bmp`, `gif`, `mp4`, `mov`, `mkv`, `webm`, `avi`, `mp3`, `flac`, `wav`), minimal `flac` signature check (`b"fLaC"`, `min_header_len = 8`, `(header[4] & 0x7F) == 0`) in `probe_media_signatures_core`, ZIP/CFB structure disambiguation, resource budgets |

### `flate2` Retention Rationale
- `flate2` (`v1.1.10`) is intentionally retained in `toss-core` because `zip_ooxml` requires DEFLATE decompression to inspect OOXML/EPUB entries (`docx`, `xlsx`, `xlsm`, `epub`, `zip`).

### Standalone vs. Full-Feature Toss Dependency Impact
- **KindProbe standalone (`toss-core`)**: Drops `serde` (`v1.0.229`) and `serde_json` (`v1.0.154`) from `kindprobe`'s direct dependencies (`43 -> 36` crates, `-7` total deps; clean release lib build `21.37s -> 16.88s`, `-4.49s` / `-21.0%`).
- **Toss full-feature (`--all-features`)**: Total unique crates remain `380 -> 380` (`0` delta) because Toss itself uses `serde` and `flate2` in other features.

---

## 3. Contract Parity Matrix & Reader Cursor Contract

- **Format Parity**: **0 diffs** across all 21 Toss formats (`doc`, `docx`, `xlsx`, `xlsm`, `epub`, `zip`, `7z`, `rar`, `pdf`, `jpeg`, `png`, `bmp`, `gif`, `mp4`, `mov`, `mkv`, `webm`, `avi`, `mp3`, `flac`, `wav`).
- **Edge & Adversarial Cases**: Verified via `test_toss_contract_matrix` and `test_reader_contract` with 0 diffs across renamed files (e.g. DOCX/XLSX as `.zip`/`.csv`, DOC as `.docx`, EPUB as `.xlsx`), extensionless files, JAR-manifest ZIPs, unsupported Office/generic ZIP/CFB containers, corrupt/truncated ZIPs (`zip.truncated_or_corrupted`), empty files, and budget-exhausted samples (`Limited:budget.entries_exceeded`).
- **Reader Cursor Contract**: `detect_reader_core` preserves `extension_hint` parity with `detect_path_core`, handles initial/post-call cursor positions deterministically, and rejects non-regular files on the path API.

---

## 4. Phase 3A vs. Phase 3B I/O & Latency Comparison

Measured with `cargo test --release --no-default-features --features toss-core --test test_toss_io_profile -- --nocapture`:

| Category | Workload | Size (B) | Fmt | 3A PathMed (us) | 3B PathMed (us) | 3A PathP95 (us) | 3B PathP95 (us) | 3A TotRead (B) | 3B TotRead (B) | 3A DupRead (B) | 3B DupRead (B) | 3A Reads | 3B Reads | 3A Seeks | 3B Seeks |
| --- | --- | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1-Small | `valid_png.png` | 45 | `png` | 4.4 | 4.4 | 4.6 | 5.6 | 45 | 45 | 0 | 0 | 2 | 2 | 1 | 1 |
| 1-Small | `valid_pdf.pdf` | 77 | `pdf` | 4.4 | 4.5 | 4.9 | 5.7 | 77 | 77 | 0 | 0 | 2 | 2 | 1 | 1 |
| 1-Small | `real/sample.mp3` | 14 | `mp3` | 4.6 | 4.5 | 5.1 | 4.8 | 14 | 14 | 0 | 0 | 2 | 2 | 1 | 1 |
| 2-Extensionless | `noext_png` | 45 | `png` | 4.3 | 4.2 | 5.2 | 5.7 | 45 | 45 | 0 | 0 | 2 | 2 | 1 | 1 |
| 2-Extensionless | `noext_docx` | 859 | `docx` | 18.9 | 25.7 | 27.2 | 29.7 | 2508 | 2323 | 1649 | 1464 | 10 | 9 | 10 | 9 |
| 2-Extensionless | `noext_zip` | 166 | `zip` | 6.1 | 7.2 | 6.7 | 7.8 | 387 | 332 | 221 | 166 | 4 | 3 | 4 | 3 |
| 2-Extensionless | `noext_doc` | 9728 | `doc` | 177.9 | 30.0 | 340.9 | 37.6 | 14932 | 15360 | 5204 | 5632 | 355 | 23 | 25 | 25 |
| 3-LargeZipCD | `synth_zip_2000.zip` | 292762 | `zip` | 381.2 | 283.6 | 498.0 | 508.6 | 166490 | 165488 | 1002 | 0 | 3 | 3 | 4 | 4 |
| 3-LargeZipCD | `synth_zip_10050_entries` | 1471088 | `-` | 6.1 | 6.0 | 20.0 | 10.7 | 5120 | 5120 | 0 | 0 | 2 | 2 | 3 | 3 |
| 3-LargeZipCD | `synth_zip_near_1mib_cd` | 1856202 | `zip` | 1451.3 | 2321.8 | 36698.0 | 4949.1 | 996960 | 995958 | 1002 | 0 | 3 | 3 | 4 | 4 |
| 4-OOXML/EPUB | `true_docx.docx` | 859 | `docx` | 20.1 | 19.5 | 28.0 | 31.2 | 2508 | 2323 | 1649 | 1464 | 10 | 9 | 10 | 9 |
| 4-OOXML/EPUB | `real/sample.xlsx` | 851 | `xlsx` | 19.1 | 20.2 | 31.0 | 29.3 | 2486 | 2303 | 1635 | 1452 | 10 | 9 | 10 | 9 |
| 4-OOXML/EPUB | `synth_multipart.docx` | 4593 | `docx` | 21.8 | 30.3 | 25.2 | 63.8 | 7815 | 6813 | 3222 | 2220 | 9 | 9 | 10 | 10 |
| 4-OOXML/EPUB | `synth_multipart.xlsx` | 2666 | `xlsx` | 20.2 | 31.2 | 39.6 | 58.7 | 5343 | 4341 | 2677 | 1675 | 10 | 10 | 10 | 10 |
| 4-OOXML/EPUB | `synth.epub` | 1574 | `epub` | 19.9 | 10.5 | 29.3 | 11.3 | 4758 | 2648 | 3184 | 1074 | 26 | 5 | 14 | 5 |
| 5-LargeCFB | `true_doc.doc` | 9728 | `doc` | 189.2 | 35.5 | 267.1 | 57.8 | 14932 | 15360 | 5204 | 5632 | 355 | 23 | 25 | 25 |
| 5-LargeCFB | `synth_512k_doc.doc` | 536576 | `doc` | 1162.0 | 51.0 | 1445.0 | 70.1 | 33364 | 37376 | 8788 | 12800 | 2554 | 10 | 12 | 12 |
| 5-LargeCFB | `synth_512k_plain.cfb` | 536576 | `-` | 1299.4 | 32.1 | 22514.4 | 34.3 | 21076 | 25088 | 8788 | 12800 | 2551 | 7 | 9 | 9 |

- **Path vs. Reader API Delta (Phase 3A Baseline)**: On small files (`45 B`), `detect_reader_core` (Hint/NoHint) avoids file-open overhead (`1.2–1.4 us` median vs `4.3–4.6 us` for `detect_path_core`). On larger ZIP/CFB workloads, I/O dominates and both APIs track closely.
- **Phase 3B Key Gains**:
  - **CFB (`BufReader` sector-aligned)**: `synth_512k_doc.doc` reads `2,554 -> 10` (`-99.6%`), median `1162.0 -> 51.0 us` (`22.8x` faster); `synth_512k_plain.cfb` reads `2,551 -> 7` (`-99.7%`), median `1299.4 -> 32.1 us` (`40.5x` faster).
  - **EPUB direct fast path**: `synth.epub` reads `26 -> 5` (`-80.8%`), seeks `14 -> 5` (`-64.3%`), total read `4,758 -> 2,648 B` (`-44.3%`), median `19.9 -> 10.5 us` (`1.9x` faster).
  - **ZIP CD overlap reuse**: Eliminated `1,002 B` duplicate read on `synth_zip_2000.zip` and `synth_zip_near_1mib_cd` (`0 B` duplicate).

---

## 5. Dual-Platform Toss Verification Summary

### Windows MSVC x64 (`toss_ab_win.md`, Toss `2083869f`, Release LTO=fat, codegen-units=1)
- **EXE Size**: `24,775,168 B` (Baseline A) -> `24,280,064 B` (Candidate B), **`-495,104 B` (`-2.0%`)**
- **Release Build Time**: `900.38s` -> `381.68s` (`-518.7s`)
- **Tests**: Targeted (`info`, `archive`, `word`, `word_legacy`, `epub`, `spreadsheet`) **PASS**; Full (`cargo test --all-features`) **PASS**; No-default (`cargo test --no-default-features`) **PASS**.
- **Interleaved `toss info` Startup-to-Exit Latency (ms, Cold 1st Run + 15x Warm Interleaved)**:

| Sample | Stdout Parity | Cold A (ms) | Cold B (ms) | Warm A Med | Warm A P95 | Warm B Med | Warm B P95 |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `valid_png.png` | IDENTICAL | 134.83 | 114.16 | 51.23 | 74.02 | 50.37 | 100.11 |
| `true_docx.docx` | IDENTICAL | 67.32 | 94.19 | 54.82 | 96 | 53.19 | 100.72 |
| `sample.xlsx` | IDENTICAL | 51.83 | 52.5 | 51.87 | 74.24 | 51.75 | 59.14 |
| `true_doc.doc` | IDENTICAL | 51.56 | 54.79 | 49.82 | 76.18 | 51.45 | 59.52 |
| `plain_zip.zip` | IDENTICAL | 57.64 | 37.58 | 48.28 | 55.84 | 50.2 | 60.16 |
| `truncated_zip` | IDENTICAL | 53.76 | 50.05 | 50.35 | 76.88 | 49.89 | 63.51 |

### Linux x86_64 (`toss_ab_linux.md`, Toss `2083869f`, `rustc 1.99.0`)
- **Targeted** (`info`, `archive`, `word`, `word_legacy`, `epub`, `spreadsheet`): **101 passed, 0 failed, 0 ignored**
- **Full (`--all-features`)**: **343 passed, 0 failed, 3 ignored**
- **Minimal (`--no-default-features`)**: **144 passed, 0 failed, 3 ignored**
- **Release Check (`cargo check --release --all-features`)**: **PASS** (`35.50s`)

---

## 6. Toss Handback Instructions

1. **Update Toss `Cargo.toml`**: Pin `kindprobe` to the immutable `rev = "2233899a8a71c0ad14505cf7fe69d895bc444209"` (or the tip of `toss-integration`) with `default-features = false, features = ["toss-core"]`.
2. **Update `Cargo.lock`**: Run `cargo update -p kindprobe` in Toss to refresh `Cargo.lock`.
3. **MSRV 1.92 CI Verification**: Local verification ran on `rustc 1.99.x`; run Toss CI against **Rust 1.92** (MSRV) with `--locked --all-features` and `--no-default-features` before merging.
