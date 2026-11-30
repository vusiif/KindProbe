# KindProbe Handoff (`seedarc` Branch — `seedarc-r2`)

## 1. [已完成] (Completed)
- **Parity & Guard Fixes (`e7ed28b`)**:
  - Eliminated all Rust vs. `rules.json` + `CHECKS.md` divergences: stopped short-circuiting on `Truncated`, generic `RIFF` `ContainerOnly`, and 2..7B `PK`/`CFB` prefixes; fixed 1-byte non-zero-offset `engine.rs` false truncations, `mp4.rs` `[0,0,0]` / `"free"` false positives, and Phase-1 vs. Phase-2 dispatch ordering (`'G'`, `'!'`, `0x7F`, `'f'`, `tar@257`, `iso@32768`).
  - Resolved all 6 shadowed/duplicate rules (`itb` & `openvms_crash_dump` priority `55`; removed exact duplicates `msx_rom_cas`, `qnx_ifs`, `unreal_uasset`; `sega_saturn_cue` merged into `text`).
  - Bumped `binary_not_ascii` (`v2`, `[0 .. min(len, max(16, match_end))]`) across 34 ASCII-magic binary formats, guarded `pe` (`"MZ"`) with `(header[3] & 0xFE) == 0`, guarded `pf`/`tflite` at offset 4, and bumped `text_utf8` (`v2`) to trim trailing incomplete UTF-16 high surrogates at byte `4098`.
  - Removed `env!("CARGO_MANIFEST_DIR")` host-path baking from `src/` and added `--commit <SHA>` to `seedarc-export`.
- **Text-Format Consolidation (`563` Retained Formats)**:
  - Collapsed 240 remaining text-like formats plus `vmdk-descriptor` and ASCII CAD `stl` (`"solid "`) into `text` (`payload = "none"`), deleting 3 emptied generated modules (`cad_and_gnss`, `finance_and_fintech`, `playlists`), rebuilding `static_index.rs` (`514` static rules), syncing `payload_table.rs` / `PAYLOAD.md`, and logging every merged/removed ID in `seedarc/CHANGELOG.md`.
- **Suite Consolidation, Docs & Release Tag (`seedarc-r2`)**:
  - Merged `tests/test_export_parity.rs` into `tests/test_seedarc_independent_eval.rs` (zero-exemption 624-rule reachability + 5,030-case differential fuzzer + `fuzz_detect_bytes.rs` parity assertion), updated 21 legacy integration test targets, aligned `README.md`, `seedarc/PROVENANCE.md`, and `.github/workflows/release.yml`, deleted the 3 leftover local `swarm-*` branches, exported the `seedarc-r2` bundle (`source_commit = "e7ed28b"`), and tagged `seedarc-r2`.

## 2. [当前状态] (Current State)
- **Branch / Tag:** `seedarc` tagged `seedarc-r2` (`seedarc-r1`, `v0.2.0`, `v0.2.1`, and `main` untouched). Working tree clean.
- **Export Bundle (`seedarc/`, `source_commit = "e7ed28b"`):** `563` formats (`128` compressed, `269` none, `3` mixed, `163` unknown), `624` rules, `20` checks, `1,386` vectors.
  - `ruleset_id`: `sha256:4331dcae7434bc3c15b2adaa871f3eccb0d25f516fd868c484cd975381d0b72c`
  - `seedarc/rules.json` SHA-256: `87415d101a6e8b9bc6c906a37bbee57327d7d11143b6cd80ad3542ad52c304ab`
  - `seedarc/vectors.jsonl` SHA-256: `8b2d6459b91fc4866b36da633cd618cddbf8d5864226f9c56d7676fab56d70e2`
- **Verification (Windows MSVC):**
  - `cargo fmt --check`: PASS
  - `cargo clippy --all-targets --all-features -- -D warnings`: PASS (0 warnings)
  - `cargo test --all-targets` & `cargo test --doc`: PASS (all unit, integration, doc, 1,386-vector clean-room evaluator, and 5,030-case differential fuzz tests)

## 3. [待办与阻塞] (Blockers & Next Steps)
- **No blockers.** `seedarc-r2` is committed and tagged locally on `seedarc`; push `seedarc` and `seedarc-r2` to remote only when requested by the user.
