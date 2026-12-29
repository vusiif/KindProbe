# Changelog

## [0.4.0] - 2026-12-29

### Added

- Add bounded encoding and recompressibility facts API (`inspect_encoding_facts_bytes`, `inspect_encoding_facts_reader`, `inspect_encoding_facts_path`, `inspect_encoding_facts_with_core`) covering ZIP archives, non-ZIP archive streams, raster images, video containers, and audio formats (`src/facts/`).
- Add `--facts`, `--facts --json`, `--batch --facts`, and `--batch --facts --jsonl` CLI modes.
- Batch 1 format detectors & PRONOM alignment (`948e7d5`): add BMP, TGA (header/size/v2 footer validation), PSB, BigTIFF (LE/BE), and XLSB OOXML detection; align static rules with PRONOM and expand format regression tests.
- Batch 2 format detectors (`4885301`): add Outlook MSG/OFT, legacy Visio VSD/VSS/VST, Visio OOXML VSDX/VSDM, encrypted OOXML CFB packages, RF64 WAV, Ogg Opus (`OpusHead`), ASCII DXF, ASCII FBX, and Binary STL (header + facet-count length validation).
- Batch 3 format detectors (`025a6b3`): add Windows Installer (MSI/MSP/MST/MSM), Microsoft Publisher (PUB), Apple iWork (Pages/Numbers/Keynote), OneNote (`one`/`onetoc2`), Aseprite, Google Draco, Audacity AUP3 (`AUDY` SQLite subtype), Canon CRW (LE/BE), Apache Feather V1, SQLite 2, Commodore 64 Real SID (`RSID`), and netCDF CDF-2/CDF-5.

### Performance

- Cap CFB stream internal buffer to 4 KiB (`cfb::OpenOptions::max_buffer_size`) to eliminate over-reading on legacy Office probes (PPT/XLS) and tighten PPT stream budget checks (`55646c7`).
- Skip redundant path syscalls, reuse header buffers across ZIP/CFB detectors, optimize CFB directory deduplication for large containers, and pool OOXML deflate/XML scratch buffers (`001c112`).
- Gate pre-open `std::fs::metadata(path)` behind `#[cfg(unix)]` in path-based APIs, enable release ThinLTO (`lto = "thin"`, `codegen-units = 1`), add a zero-false-negative 2048-bit bigram + 128-bit ASCII `WindowView` pre-filter across `source_code/`, speed up ZIP central directory scanning with first/last-byte dispatch and per-archive seeded `FastBuildHasher`, and cache prechecked CFB sectors with deferred `CfbHeaderReader` seeks (`56cd5d3`).

### Security & Fixes (P0/P1 Audit Hardening)

- Prevent unbounded 1-byte `read_exact` syscall storms in JPEG marker scanning (`src/facts/image.rs`) with stack-buffered scanning and consecutive fill-byte caps.
- Check `std::fs::metadata(path)` before `File::open(path)` on Unix (`#[cfg(unix)]`) in `detect_path`, `detect_path_core`, and `inspect_encoding_facts_path` so POSIX FIFOs do not block in `open(2)`, while retaining post-open `fstat` checks on all platforms.
- Eliminate `AxmlStringPool` heap-allocation amplification in APK binary manifest parsing (`src/detectors/zip_ooxml/apk_manifest.rs`).
- Handle ZIP64 sentinel values in central directory precheck (`cd_check.rs`) and restore `npz` detection in the `ZipArchive` fallback path (`packages.rs`).
- Fix uncompressed AVI video FourCC matching (`DIB`/`RAW`), share source read budget across detection and facts inspection, handle MP3 CRC16 offsets in `Xing`/`Info` parsing, fix TIFF `BitsPerSample` arrays, and return `Unknown` for empty/dir-only ZIPs.
- Prevent extension fast-path from preempting `modern_binary` and higher-priority signatures (`fast_path.rs`); preserve `budget.source_read_exceeded` over `format.unknown` in `*_core` APIs and register missing CFB warning codes in `src/model/tables.rs`.
- Reject truncated deflate streams (`BufError`) in `SliceDeflateReader`, validate EPUB/ODF mimetype bounds and template MIME types, align CFB PPT `Current User` case-insensitive path handling, handle symlinks safely in batch walker, and move Chinese evidence explanations in `src/cli/i18n.rs`.
- Tighten text/rule disambiguation for unified diffs vs YAML, timestamped log lines vs JSON, `"/*"` inside JSON strings vs JSON5, shebang interpreter parsing, `3ds` vs TIFF BE/BigTIFF BE/CRW BE, AAC ADTS headers, Draco `encoder_method=2`, and Apple TrueType `true` dispatch.

### Testing & CI

- Gate releases on the v2 file identification corpus (`.github/workflows/release.yml`, `ebac19a`).
- Cover legacy Office files (`.xls`, `.ppt`) in the v2 corpus (`6179e23`).
- Add a reproducible mixed-corpus performance baseline script and report (`e3c8351`, `research/mixed-corpus-baseline-2026-12-29.md`) and CFB Office stream read profiling (`b4f0554`, `research/cfb-office-stream-profile-2026-12-29.md`).
- Replace fixed shared temp filenames in `tests/test_codex_acceptance_regression.rs` with unique RAII-guarded paths and strengthen `test_p0_4_mismatched_container_hint_no_double_parse` with `CountingReader` single-pass bounded I/O assertions.
- Add regression suites for encoding facts (`test_encoding_facts.rs`), Batches 1–3 formats, container hot paths (`test_hotpath_and_containers.rs`), and P0/P1 audit fixes (`test_audit_p0_p1_fixes.rs`).

### Documentation & Packaging

- Sync `README.md` rule count (`801` across `60` generated domain modules + `20` core declarative rules), extension registry count (`1,435`), dependency versions against `Cargo.lock`, `--facts` CLI flags, `inspect_encoding_facts_*` API, and Batches 1–3 formats.
- Exclude `docs/`, `fuzz/`, and `tasks/` from crates.io packaging in `Cargo.toml`.
- Fix `rule_tables.rs` partition count comment (`59` -> `60`) and drifted `#L` anchors in `research/*.md`.

## [0.3.2] - 2026-12-28

### Performance

- Check for duplicate ZIP member names and normalized path conflicts with one lookup when normalization leaves the name unchanged.

### Testing

- Expand the file identification corpus to 30 inputs and 82 cases, including PowerShell CSV and TSV, multilingual and nested ZIP archives, ZIP archives with explicit directory entries, and EPUB and OpenDocument Text exports.
- Run the v2 corpus in strict mode on Windows, Linux, and macOS CI. Fail on unexpected identification, inspection, or extension results.

## [0.3.1] - 2026-12-28

### Fixes

- Recognize quoted CSV and TSV fields, including embedded delimiters, doubled quotes, and multiline records.

### Performance

- Check already-normalized ZIP member paths in one pass during central directory scanning.

### Testing

- Add a reproducible file identification baseline with original names, missing and incorrect extensions, and budget controls.

## [0.3.0] - 2026-12-27

### Added

- Add `FileClass` and Rust APIs for grouping files by name or detected content.
- Add `--stdin` to identify a single binary stream with a bounded input buffer.
- Add `--jsonl-report` to emit full JSON v1 diagnostic reports in batch mode.

### Fixes

- Apply the same classification prefix limit to paths and byte slices. Path classification reuses the detection header and extends it within the remaining source read budget.

### Performance

- Reuse CFB precheck data and ZIP central directory bytes, and read eligible EPUB entries directly.

### Maintenance

- Update parsing dependencies, including `cfb` to 0.17, and add regression fixtures produced by standard file exporters.

## [0.2.1] - 2026-11-28

### Fixes

- Run batch workers concurrently, preserve JSONL output order, bound queued work, and report worker and output failures.
- Align slice and reader detection at source-budget boundaries, including DMG trailers at the end of the header window.
- Check CFB directory limits before parsing the compound file and validate APK manifests in both binary and plain XML. APK identification allows packages without DEX files.

### Performance

- Select discriminating signature bytes at compile time to reduce the candidates checked in dense rule buckets.
- Size direct Deflate input buffers to the compressed ZIP member, reducing allocation for small OOXML parts and APK manifests.

### Maintenance

- Split the batch CLI, detection API, report model, and container and text parsers into focused modules.

## [0.2.0] - 2026-11-27

### Performance
- **Zero-Allocation Core Engine (`DetectionCore`)**: Stack-only `Copy` detection path via `detect_bytes_core`, `detect_reader_core`, and `detect_path_core`.
- **Single-Pass OOXML Central Directory Reuse**: Cached verified Stored/Deflate OOXML entry offsets (`direct_reader.rs`) during initial Central Directory walk, skipping duplicate EOCD/CD parsing with safe `ZipArchive` fallback for edge cases.
- **Static Read-Only Lookup & Bucketed Extension Registry**: Compile-time `.rodata` bucket tables (`776` deduplicated rules across `static_index.rs`) and binary-search extension registry (`1,399` mappings).
- **SWAR Text Gateway & Modular Source Detector**: 8-byte SWAR ASCII/NUL/control-byte fast scan (`>= 64B`) and modularized source/config/XML heuristics (`source_code/` submodules).
- **ZIP Central Directory Dedup & Core Parity**: Inline linear `FastNameSet` for small archives (`<= 32` entries) and shared metadata parsers across binary/media/archive detectors.
- **Multi-Core Parallel Batch CLI**: `--batch`, `-r/--recursive`, `--jsonl`, and `-j/--jobs <N>` powered by `std::thread::scope`, modularized under `src/cli/`.

### Security & Hardening
- **Streaming OOXML XML Parsing & Traversal Defense**: `BufReader<DecompressLimitReader>` streaming pull-parsing for `_rels/.rels`, `[Content_Types].xml`, and main document parts; strict OPC path traversal & conflicting entry checks; `BudgetReader` EOF/seek hardening.
- **Short Signature & Text Heuristic Disambiguation**: Structural/non-ASCII validators for short & ASCII-prefix rules (`ac3`/`eac3`, `pk`/`pkf`, `3ds`, `eot`, `der`, `srec`, `crn`, `xbm`, `stl`, `orc`, `ihex`, `smk`, `sp3`, `nmea`, `kml`, `bik`, `gxt`, `gbr`) and refined Markdown/TOML/YAML/XML detection.
- **Structural Anti-Spoofing & Invariants**: `[MS-PPT]` `RecordHeader` & `CurrentUserAtom` validation (`0x0FF6`, `0xE391C05F`/`0xF3D1C4DF`), ZIP Central Directory overlap/OOB local header rejection, and compile-time rule index invariant checks.
- **Resilience, Fuzzing & Verification Matrix**: `EINTR` retry loops in `BudgetReader`/`DecompressLimitReader`, `verifier_manifest.json` integration, `37` real-world/spec-compliant binary fixtures (`fixtures/real/`), runnable `lib.rs` doctests, `cargo-fuzz` targets (`fuzz/`), and RustSec CI audit.

### Packaging & Tooling
- Enforced `cargo fmt --check` and `cargo test --doc` in CI, added crates.io package metadata to `Cargo.toml`, and hardened Python helper scripts for cross-platform execution.

## [0.1.0] - 2026-11-23
- Initial release with content-first detection engine, bounded `BudgetReader`, JSON v1 CLI contract, and 1000+ format rules.
