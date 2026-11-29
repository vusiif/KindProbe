# Changelog (`seedarc`)

All notable changes to the `seedarc` branch deliverables (`seedarc/rules.json`, `seedarc/CHECKS.md`, `seedarc/PAYLOAD.md`, `seedarc/PROVENANCE.md`, and `seedarc/vectors.jsonl`) are documented in this file.

---

## `seedarc-r1` (pending user approval)

- **Tag:** `seedarc-r1` (annotated tag on `seedarc` branch, pending user approval; final release commit will be recorded at tag time)
- **Base Commit:** `b625883` (prior to `seedarc/CHANGELOG.md` and release-report commits)
- **Baseline:** `v0.2.1` (`9c2d858`)
- **`schema`:** `"kindprobe-seedarc-rules/1"`
- **`ruleset_id`:** `sha256:2616c7fb4a200d1faf1db1fc2da3576c38e0a7771a879ca88e37198901bfa65a`
- **Export Totals:** `806` formats (`128` `compressed`, `508` `none`, `3` `mixed`, `167` `unknown` including dynamic fallbacks), `872` rules, `20` closed checks (`version: 1`), `1855` test vectors

### Summary of Changes vs. `v0.2.1`

#### S1: Trimming & Format Consolidations (`dd76efb`, `50a0bcb`, `e03d94e`, `3b15c86`)

- **Extension & fast-path removal (`dd76efb`):** Removed `src/extension/` (extension diagnosis, recommended extensions, extension mapping tables) and fast-path probing.
- **22 ZIP subtypes collapsed into `zip` (`50a0bcb`):**
  - OOXML (6): `docx`, `docm`, `xlsx`, `xlsm`, `pptx`, `pptm`
  - ODF & EPUB (5): `odt`, `ods`, `odp`, `odg`, `epub`
  - ZIP packages (11): `apk`, `aab`, `ipa`, `jar`, `kmz`, `npz`, `whl`, `vsix`, `nupkg`, `xpi`, `msix`
- **3 CFB subtypes collapsed into `cfb` (`50a0bcb`):** `doc`, `xls`, `ppt`.
- **2 nested gzip subtypes collapsed into `gzip` (`50a0bcb`):** `tar.gz`, `svgz` (`src/detectors/archives/nested.rs` removed).
- **Text, source-code, UTF-16 BOM, and pure-text generated rules collapsed into `text` (`e03d94e`, `3b15c86`):**
  - Removed `src/detectors/text/` sub-detectors (`txt`, `json`, `xml`, `html`, `yaml`, `toml`, `csv`, `tsv`, `eml`, `source_code/*`, and UTF-16 BOM text subtypes), unifying into `text` (`payload = "none"`).
  - Pruned **15 unique pure-text generated format IDs** (`19` rules in `src/detectors/rules/generated/*.rs`, `3b15c86`) into `text`: `ableton_preset_adv`, `bib`, `gbr`, `har`, `ihex`, `kml`, `nmea`, `php`, `proto`, `renoise_song_xml`, `sigmf_meta`, `sp3`, `sql`, `srec`, `xbm`.
- **6 duplicate/shadowed generated rules deleted (`3b15c86`):** `canon_cr3`, `geopackage`, `mobipocket`, `pcapng`, `pkf`, `sigmf`.
- **Dependencies & CLI trimmed (`50a0bcb`, `e03d94e`):** Removed `zip`, `flate2`, `quick-xml`, and `cfb` crates (retaining only `serde` and `serde_json`); removed CLI i18n and human-readable text report output.

#### S2: Payload Classification & Container Facts (`d0b039a`, `b01a1c2`, `5a5ea2a`, `f270773`, `1067d68`)

- **Bounded input model & unified result (`d0b039a`):** Standardized on `head` (`H = 65536`), `tail` (`T = 65536`), `size`, and bounded extra reads; introduced `SeedArcResult` (`format`, `container`, `payload`, `limited`, `facts`).
- **Payload taxonomy (`f270773`, `seedarc/PAYLOAD.md`):** Assigned deterministic `payload` states (`compressed`, `none`, `mixed`, `unknown`) and rationales for all `806` retained formats.
- **Container fact & payload checks (`b01a1c2`, `5a5ea2a`, `1067d68`):**
  - `zip_central_directory`: parses EOCD / ZIP64 EOCD from `tail` or one dedicated `read_zip_directory` (capped at `1048576` bytes, `max_entries = 10000`); emits `entries`, `stored_entries`, `stored_bytes`, `compressed_entries`, `compressed_bytes`; determines ZIP `payload` strictly by byte totals (`unknown` when `limited`, `none` when `entries == 0` or `compressed_bytes == 0`, `compressed` when `stored_bytes == 0 && compressed_entries > 0`, otherwise `mixed`).
  - `pe_overlay`: computes `overlay_offset`, `overlay_size`, and `overlay_format` (via bounded `extra_read`); sets PE `payload` to `none` (`overlay_size == 0`), `mixed` (`overlay_size > 0`), or `unknown` (`limited`).
  - `cfb_cab_streams`: walks FAT/DIFAT and directory sectors strictly within `head` (512B/4096B sectors, `max_entries = 10000`) and probes up to 2 largest root-storage streams via `extra_read` for `MSCF`; emits `cab_streams`, `cab_bytes`, and `unprobed_candidates` (`cfb` `payload` remains `"unknown"`).

#### S3: Contract, Export & Refinements (`a11af89`, `548e58a`, `216999d`, `730455c`, `b625883`)

- **Canonical export & `ruleset_id` (`a11af89`, `b625883`):** Added `seedarc-export` with RFC 8785 JCS serialization and pure safe Rust SHA-256 `ruleset_id` computation.
- **Contract refinements (`seedarc/rules.json`):**
  - `schema`: `"kindprobe-seedarc-rules/1"`.
  - `budget.zip_directory_bytes`: `1048576` (dedicated ZIP central-directory read cap, separate from `extra_reads`).
  - `formats[].payload_from`: names the dynamic payload check (`"zip_central_directory"` for `zip`, `"pe_overlay"` for `pe`, `null` otherwise) while `formats[].payload` remains `"unknown"` as the static fallback when `limited == true` or the check is not executed.
- **Closed checks specification (`216999d`, `730455c`, `seedarc/CHECKS.md`):** Specified all `20` closed `version: 1` checks byte-for-byte (`17` recognition checks including `binary_not_ascii`, plus `3` container fact/payload checks).
- **Provenance & vectors (`548e58a`, `b625883`):** Documented `GPL-3.0-or-later` licensing, crate audit, Apache-2.0 Tika attribution, and clean-room sample provenance in `seedarc/PROVENANCE.md`; exported `1855` test vectors in `seedarc/vectors.jsonl` verified by standalone evaluator parity tests.

### Test Vector Expectation Changes

- `seedarc-r1` is the initial `seedarc` release; no prior `seedarc-r0` vectors exist, so there are no vector expectation changes from a previous `seedarc` release.
