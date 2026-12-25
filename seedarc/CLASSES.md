# KindProbe `seedarc-r2.1` File Classification & Packed-Byte Specification (`CLASSES.md`)

This document specifies, byte-for-byte, the deterministic algorithms for:

- **Feature A (`FileClass`)**: name-only (`class_by_name`) and content-aware (`class`) file classification using `seedarc/classes.json`.
- **Feature B (`packed_bytes`)**: exact calculation of already-compressed byte counts from `seedarc/rules.json` detection results and container facts.

A clean-room C++23 (or any other language) implementation reading only `seedarc/rules.json`, `seedarc/CHECKS.md`, `seedarc/classes.json`, and this document MUST produce identical results to KindProbe on every input and test vector.

---

## 1. Contract & `classes_id`

- **Schema:** `"kindprobe-seedarc-classes/1"`
- **Pinned `ruleset_id`:** `"sha256:4331dcae7434bc3c15b2adaa871f3eccb0d25f516fd868c484cd975381d0b72c"` (unchanged from `seedarc-r2`)
- **Current `classes_id`:** `"sha256:688975dcd538ae3331762b30a67ac3e651d7bf1118167bd29ff9ca6964ef315f"`
- **Serialization:** RFC 8785 (JCS), UTF-8, no trailing newline, integers only (no floating-point numbers).
- **`classes_id` computation:** Remove the top-level `"classes_id"` and `"source"` keys from the `classes.json` JSON object, canonicalize the remaining object with RFC 8785 (keys sorted by UTF-16 code unit order), hash the UTF-8 bytes with SHA-256, and format as `"sha256:<64 lowercase hex>"`.
- **Sorting & uniqueness invariants:**
  - `formats` has exactly `563` entries (matching `rules.json` 1:1), strictly sorted by ASCII byte order of `id`, no duplicates.
  - `names.suffixes` (`7`), `names.extensions` (`335`), and `names.exact` (`22`) are each strictly sorted by ASCII byte order of their key, lowercase ASCII only, no duplicates.

---

## 2. FileClass Vocabulary

There are five final classes with fixed spelling:

| Value | Meaning |
| --- | --- |
| `source_text` | Source code, scripts, documentation, logs, and plain text |
| `executable_lib` | Executables, shared/static libraries, object files, debug symbols, bytecode |
| `structured` | JSON, XML, YAML, TOML, CSV/TSV, databases, and tabular datasets |
| `other_compressible` | Other uncompressed data (WAV, BMP, uncompressed fonts, disk images, binary scientific/CAD/raw formats) |
| `compressed` | Data whose primary content is already compressed or encrypted |

An internal `unknown` state (represented as `null`/`None`) is used only during intermediate lookup and MUST NEVER appear in the final output of either `class_by_name` or `class`.

> **Separation from `payload`:** `FileClass` answers "what kind of file is this" while `payload` answers "whether its interior is compressed". For example, `pdf` has `class = "compressed"` while `payload = "unknown"` and `packed_bytes = null`.

---

## 3. Feature A: File Classification Algorithms

### 3.1 Intermediate Name Lookup: `lookup_name_class(path_or_name) -> Option<FileClass>`

Input: `path_or_name`, a UTF-8 byte sequence (file name or path). No filesystem access is performed.

1. **Extract last path segment:** Scan `path_or_name` for the last occurrence of `'/'` (`0x2F`) or `'\'` (`0x5C`). Take the slice strictly after that byte (or the entire string if neither separator appears).
2. If the segment is empty (`len == 0`), return `unknown` (`None`).
3. **ASCII-only lowercase:** For every byte `b` in the segment, if `0x41 <= b <= 0x5A` (`'A'..'Z'`), map it to `b + 0x20` (`'a'..'z'`). Leave all other bytes (including non-ASCII UTF-8 bytes) unchanged. Do NOT apply locale-dependent case folding. Call the result `lower`.
4. **Compound suffixes first:** For each entry `(suffix, class)` in `classes.json` `names.suffixes` (all 7 map to `compressed`), if `lower` ends with `suffix` (byte-wise suffix comparison), return `Some(class)`.
5. **Final dot lookup:** Find the last occurrence of `'.'` (`0x2E`) in `lower`:
   - **No dot (`None`) OR single leading dot (`Some(0)`):** (Examples: `"makefile"`, `".gitignore"`, `".env"`, `".rs"`, `".zip"`.)
     1. Look up the entire string `lower` in `names.extensions`. If found **and** its mapped class is `source_text`, return `Some(source_text)`. (If found with any other class such as `compressed`, `structured`, or `executable_lib`, ignore it.)
     2. Look up the entire string `lower` in `names.exact`. If found, return `Some(entry.class)` (`source_text`).
     3. Otherwise return `unknown` (`None`).
   - **Final dot at index `pos > 0`:** (Examples: `"foo.rs"`, `"a.b.json"`, `"file."`.)
     - Let `ext = lower[pos..]` (including the leading `'.'`).
     - Look up `ext` in `names.extensions`. If found, return `Some(entry.class)`; otherwise return `unknown` (`None`).

### 3.2 Name-Only Query: `classify_by_name(path_or_name) -> FileClass`

```text
match lookup_name_class(path_or_name):
    Some(c) => c
    None    => other_compressible
```

### 3.3 Content-Aware Query: `classify_with_content(result, head, file_name) -> FileClass`

Inputs:
- `result`: the `SeedArcResult` produced by evaluating `rules.json` + `CHECKS.md` on the file.
- `head`: the already-read leading window bytes (up to `65536` bytes). Zero additional reads are performed.
- `file_name`: optional UTF-8 path/name string.

Evaluate in this exact order:

1. **Confirmed non-`text` format:** If `result.format` is non-null and `result.format != "text"`:
   - Look up `result.format` in `classes.json` `formats` and return its `class`.
2. **Confirmed `text` format:** If `result.format == "text"`:
   - If `file_name` is present and `lookup_name_class(file_name)` returns `Some(c)` where `c` is `source_text` or `structured`, return `c`.
   - Otherwise run `sniff_text_head(head)` (§3.4): return `structured` if XML or JSON prefix matches, else `source_text`.
3. **Unrecognized format (`result.format == null`):**
   - If `file_name` is present and `lookup_name_class(file_name)` returns `Some(c)`, return `c`.
   - Otherwise return `other_compressible`.

### 3.4 Text Head Sniffing: XML & JSON Prefix State Machine (`sniff_text_head`)

Only `head` is inspected. YAML, TOML, and CSV are NEVER guessed from content (they rely solely on file extensions in step 2).

#### Step 1: Strip UTF-8 BOM and Leading Whitespace

1. If `head` begins with the 3-byte UTF-8 BOM `[0xEF, 0xBB, 0xBF]`, advance past those 3 bytes.
2. Advance past any leading JSON/ASCII whitespace bytes: `0x20` (`' '`), `0x09` (`'	'`), `0x0A` (`'
'`), `0x0D` (`''`).
3. Call the remaining slice `slice`. If `slice.len() == 0`, return `source_text`.

#### Step 2: XML Check (`is_xml_prefix`)

- If `slice` starts with the exact 5 ASCII bytes `<?xml` (`[0x3C, 0x3F, 0x78, 0x6D, 0x6C]`), return `structured`.

#### Step 3: JSON Prefix State Machine (`is_json_prefix`)

Validates that `slice` is a syntactically valid RFC 8259 prefix of a JSON object (`{...`) or array (`[...`) containing **at least one structural `:` or `,`** (outside string literals), with maximum nesting depth `MAX_DEPTH = 64`, using fixed stack memory, no AST, and no recursion.

**State variables:**
- `stack[64]` of `Container { Object, Array }`
- `depth: usize` (starts at `1`)
- `has_sep: bool` (starts at `false`)
- `state: State`
- `idx: usize` (starts at `1`)

**Initialization (byte `slice[0]`):**
- If `slice[0] == '{'` (`0x7B`): `stack[0] = Object`, `state = ExpectKeyOrEnd`.
- Else if `slice[0] == '['` (`0x5B`): `stack[0] = Array`, `state = ExpectArrayFirstOrEnd`.
- Else: return `false`.

**Whitespace predicate:** `is_ws(b)` is true iff `b in {0x20, 0x09, 0x0A, 0x0D}`.

**Main loop (`while idx < slice.len()`):** Let `b = slice[idx]`. Any transition not listed below immediately returns `false`.

| State | Condition on `b` | Action / Next State | Advance `idx`? |
| --- | --- | --- | --- |
| `InString(is_key)` | `b == '"'` (`0x22`) | If `is_key` -> `ExpectColon`, else -> `ExpectCommaOrEnd` | +1 |
| `InString(is_key)` | `b == '\'` (`0x5C`) | `InStringEscape(is_key)` | +1 |
| `InString(is_key)` | `b >= 0x20` | stay `InString(is_key)` (raw `< 0x20` rejected) | +1 |
| `InStringEscape(is_key)` | `b in {'"', '\', '/', 'b', 'f', 'n', 'r', 't'}` | `InString(is_key)` | +1 |
| `InStringEscape(is_key)` | `b == 'u'` | `InStringUnicode(is_key, remaining=4)` | +1 |
| `InStringUnicode(is_key, rem)` | `b` is ASCII hex (`0-9`, `a-f`, `A-F`) | If `rem == 1` -> `InString(is_key)`, else `InStringUnicode(is_key, rem - 1)` | +1 |
| `InLiteral(expected, pos)` | `b == expected[pos]` | If `pos + 1 == expected.len()` -> `ExpectCommaOrEnd`, else `InLiteral(expected, pos + 1)` | +1 |
| `InNumber(AfterMinus)` | `b == '0'` | `InNumber(AfterZero)` | +1 |
| `InNumber(AfterMinus)` | `b in '1'..'9'` | `InNumber(InInt)` | +1 |
| `InNumber(AfterZero)` | `b == '.'` | `InNumber(AfterDot)` | +1 |
| `InNumber(AfterZero)` | `b in {'e', 'E'}` | `InNumber(AfterExp)` | +1 |
| `InNumber(AfterZero)` | `is_ws(b)` or `b in {',', '}', ']'}` | `ExpectCommaOrEnd` | **+0** (re-process `b`) |
| `InNumber(InInt)` | `b in '0'..'9'` | `InNumber(InInt)` | +1 |
| `InNumber(InInt)` | `b == '.'` | `InNumber(AfterDot)` | +1 |
| `InNumber(InInt)` | `b in {'e', 'E'}` | `InNumber(AfterExp)` | +1 |
| `InNumber(InInt)` | `is_ws(b)` or `b in {',', '}', ']'}` | `ExpectCommaOrEnd` | **+0** |
| `InNumber(AfterDot)` | `b in '0'..'9'` | `InNumber(InFrac)` | +1 |
| `InNumber(InFrac)` | `b in '0'..'9'` | `InNumber(InFrac)` | +1 |
| `InNumber(InFrac)` | `b in {'e', 'E'}` | `InNumber(AfterExp)` | +1 |
| `InNumber(InFrac)` | `is_ws(b)` or `b in {',', '}', ']'}` | `ExpectCommaOrEnd` | **+0** |
| `InNumber(AfterExp)` | `b in {'+', '-'}` | `InNumber(AfterExpSign)` | +1 |
| `InNumber(AfterExp)` | `b in '0'..'9'` | `InNumber(InExp)` | +1 |
| `InNumber(AfterExpSign)` | `b in '0'..'9'` | `InNumber(InExp)` | +1 |
| `InNumber(InExp)` | `b in '0'..'9'` | `InNumber(InExp)` | +1 |
| `InNumber(InExp)` | `is_ws(b)` or `b in {',', '}', ']'}` | `ExpectCommaOrEnd` | **+0** |
| `ExpectKeyOrEnd` | `is_ws(b)` | stay | +1 |
| `ExpectKeyOrEnd` | `b == '"'` | `InString(is_key=true)` | +1 |
| `ExpectKeyOrEnd` | `b == '}'` | `depth -= 1`; if `depth == 0` -> `Done` else `ExpectCommaOrEnd` | +1 |
| `ExpectKey` | `is_ws(b)` | stay | +1 |
| `ExpectKey` | `b == '"'` | `InString(is_key=true)` | +1 |
| `ExpectColon` | `is_ws(b)` | stay | +1 |
| `ExpectColon` | `b == ':'` | **`has_sep = true`**; `ExpectValue` | +1 |
| `ExpectArrayFirstOrEnd` | `is_ws(b)` | stay | +1 |
| `ExpectArrayFirstOrEnd` | `b == ']'` | `depth -= 1`; if `depth == 0` -> `Done` else `ExpectCommaOrEnd` | +1 |
| `ExpectArrayFirstOrEnd` or `ExpectValue` | `b == '{'` | If `depth >= 64` return `false`; `stack[depth] = Object`; `depth += 1`; `ExpectKeyOrEnd` | +1 |
| `ExpectArrayFirstOrEnd` or `ExpectValue` | `b == '['` | If `depth >= 64` return `false`; `stack[depth] = Array`; `depth += 1`; `ExpectArrayFirstOrEnd` | +1 |
| `ExpectArrayFirstOrEnd` or `ExpectValue` | `b == '"'` | `InString(is_key=false)` | +1 |
| `ExpectArrayFirstOrEnd` or `ExpectValue` | `b == '-'` | `InNumber(AfterMinus)` | +1 |
| `ExpectArrayFirstOrEnd` or `ExpectValue` | `b == '0'` | `InNumber(AfterZero)` | +1 |
| `ExpectArrayFirstOrEnd` or `ExpectValue` | `b in '1'..'9'` | `InNumber(InInt)` | +1 |
| `ExpectArrayFirstOrEnd` or `ExpectValue` | `b == 't'` | `InLiteral("true", 1)` | +1 |
| `ExpectArrayFirstOrEnd` or `ExpectValue` | `b == 'f'` | `InLiteral("false", 1)` | +1 |
| `ExpectArrayFirstOrEnd` or `ExpectValue` | `b == 'n'` | `InLiteral("null", 1)` | +1 |
| `ExpectValue` | `is_ws(b)` | stay | +1 |
| `ExpectCommaOrEnd` | `is_ws(b)` | stay | +1 |
| `ExpectCommaOrEnd` | `b == ','` | **`has_sep = true`**; if `stack[depth - 1] == Object` -> `ExpectKey` else `ExpectValue` | +1 |
| `ExpectCommaOrEnd` | `(b == '}' && stack[depth-1] == Object)` or `(b == ']' && stack[depth-1] == Array)` | `depth -= 1`; if `depth == 0` -> `Done` else `ExpectCommaOrEnd` | +1 |
| `Done` | `is_ws(b)` | stay | +1 |

**Termination (when `idx == slice.len()`):** Return `has_sep`. If `true`, `sniff_text_head` returns `structured`; otherwise `source_text`.

Because termination accepts any mid-token state when `slice` ends (string, escape, hex digits, number, literal, or unclosed containers), valid JSON documents truncated at the 64 KiB `head` boundary still return `true` as long as at least one structural `:` or `,` was seen before truncation and no syntax or depth error occurred.

---

## 4. Feature B: `packed_bytes` Algorithm

Input: `result` (`SeedArcResult` from `rules.json` + `CHECKS.md`) and `size` (unsigned 64-bit file length in bytes). Output: `Option<u64>` (JSON non-negative integer or `null`). Never estimates; unknown cases return `null`.

Evaluate in this exact order to obtain an optional candidate `cand: Option<u64>`:

1. If `result.limited == true` -> `null`.
2. If `result.payload == "compressed"` -> `Some(size)`.
3. If `result.payload == "none"` -> `Some(0)`.
4. If `result.format == "zip"` and `result.payload == "mixed"`:
   - `cand = non_negative_u64(result.facts["compressed_bytes"])`.
5. Else if `result.format == "pe"`:
   - Let `overlay_size = non_negative_u64(result.facts["overlay_size"])`.
   - Let `overlay_format = string(result.facts["overlay_format"])`.
   - Look up `overlay_format` in `rules.json` `formats[].payload` (the static payload field; dynamic formats such as `"zip"` and `"pe"` have static `payload = "unknown"`, not `"compressed"`).
   - If `overlay_size` is present and `overlay_format`'s static `payload == "compressed"`, then `cand = Some(overlay_size)`, else `null`.
6. Else if `result.format == "cfb"`:
   - Let `cab_streams = non_negative_u64(result.facts["cab_streams"])`.
   - If `cab_streams` is present and `cab_streams > 0`, `cand = non_negative_u64(result.facts["cab_bytes"])`, else `null`.
7. Otherwise -> `null`.

**Consistency guard:** If `cand == Some(v)` and `v <= size`, return `Some(v)`. If `v > size`, the container metadata is self-inconsistent; return `null`.

---

## 5. Complete 563-Format Classification Table

Distribution across the 563 `seedarc-r2` formats:
- `compressed`: `134`
- `executable_lib`: `21`
- `structured`: `32`
- `source_text`: `1` (`text` placeholder; resolved at runtime by §3.3 step 2)
- `other_compressible`: `375`

| `format_id` | `payload` (`rules.json`) | `payload_from` | `class` |
| --- | --- | --- | --- |
| `3ds` | `none` | `null` | `other_compressible` |
| `3g2` | `compressed` | `null` | `compressed` |
| `3gp` | `compressed` | `null` | `compressed` |
| `7z` | `compressed` | `null` | `compressed` |
| `aac` | `compressed` | `null` | `compressed` |
| `ab1` | `none` | `null` | `other_compressible` |
| `abf` | `none` | `null` | `other_compressible` |
| `ac3` | `compressed` | `null` | `compressed` |
| `ac4` | `compressed` | `null` | `compressed` |
| `accdb` | `none` | `null` | `structured` |
| `ace` | `compressed` | `null` | `compressed` |
| `adf` | `none` | `null` | `other_compressible` |
| `adobe_indesign_idml_manifest` | `none` | `null` | `other_compressible` |
| `aep` | `unknown` | `null` | `other_compressible` |
| `afdesign` | `compressed` | `null` | `compressed` |
| `aff` | `unknown` | `null` | `other_compressible` |
| `age` | `compressed` | `null` | `compressed` |
| `aiff` | `none` | `null` | `other_compressible` |
| `airodump_ivs` | `none` | `null` | `other_compressible` |
| `aix_core_dump` | `none` | `null` | `other_compressible` |
| `alcohol_mds` | `none` | `null` | `other_compressible` |
| `allwinner_egon` | `none` | `null` | `other_compressible` |
| `alz` | `compressed` | `null` | `compressed` |
| `amiga_hdf_hardfile` | `none` | `null` | `other_compressible` |
| `amr` | `compressed` | `null` | `compressed` |
| `android_adb_backup` | `unknown` | `null` | `other_compressible` |
| `apa` | `unknown` | `null` | `other_compressible` |
| `ape` | `compressed` | `null` | `compressed` |
| `appimage` | `mixed` | `null` | `compressed` |
| `ar` | `none` | `null` | `executable_lib` |
| `arc` | `compressed` | `null` | `compressed` |
| `argus_audit_record` | `none` | `null` | `other_compressible` |
| `arj` | `compressed` | `null` | `compressed` |
| `arrow` | `unknown` | `null` | `structured` |
| `art` | `compressed` | `null` | `compressed` |
| `arw` | `unknown` | `null` | `other_compressible` |
| `asam_mdf2` | `none` | `null` | `other_compressible` |
| `asam_mdf3` | `none` | `null` | `other_compressible` |
| `asar` | `none` | `null` | `other_compressible` |
| `asdf` | `unknown` | `null` | `other_compressible` |
| `ase` | `none` | `null` | `other_compressible` |
| `asf` | `compressed` | `null` | `compressed` |
| `astc` | `compressed` | `null` | `compressed` |
| `atr` | `none` | `null` | `other_compressible` |
| `au` | `none` | `null` | `other_compressible` |
| `audiomulch_document` | `unknown` | `null` | `other_compressible` |
| `avi` | `compressed` | `null` | `compressed` |
| `avif` | `compressed` | `null` | `compressed` |
| `avro` | `unknown` | `null` | `structured` |
| `avs` | `compressed` | `null` | `compressed` |
| `avs2` | `compressed` | `null` | `compressed` |
| `baf` | `none` | `null` | `other_compressible` |
| `bag` | `unknown` | `null` | `other_compressible` |
| `basis` | `compressed` | `null` | `compressed` |
| `bc` | `none` | `null` | `executable_lib` |
| `bcf` | `compressed` | `null` | `compressed` |
| `bcfks` | `compressed` | `null` | `compressed` |
| `bcm_trx` | `unknown` | `null` | `other_compressible` |
| `bdf_biosemi` | `none` | `null` | `other_compressible` |
| `beam` | `none` | `null` | `executable_lib` |
| `bgi` | `none` | `null` | `other_compressible` |
| `bhyve_nvram_image` | `none` | `null` | `other_compressible` |
| `big` | `none` | `null` | `other_compressible` |
| `bigbed_annotation` | `compressed` | `null` | `compressed` |
| `bik` | `compressed` | `null` | `compressed` |
| `bip_binary_raster` | `none` | `null` | `other_compressible` |
| `bit` | `none` | `null` | `other_compressible` |
| `bitcoin_blk_dat` | `none` | `null` | `other_compressible` |
| `bitcoin_testnet_blk` | `none` | `null` | `other_compressible` |
| `bitwig_preset_bw` | `unknown` | `null` | `other_compressible` |
| `bkd` | `none` | `null` | `other_compressible` |
| `blend` | `none` | `null` | `other_compressible` |
| `blf` | `compressed` | `null` | `compressed` |
| `blindwrite_b5t` | `none` | `null` | `other_compressible` |
| `blindwrite_b6t` | `none` | `null` | `other_compressible` |
| `bnk` | `unknown` | `null` | `other_compressible` |
| `bootimg` | `unknown` | `null` | `other_compressible` |
| `bpg` | `compressed` | `null` | `compressed` |
| `bplist` | `none` | `null` | `structured` |
| `bps` | `none` | `null` | `other_compressible` |
| `bsp` | `unknown` | `null` | `other_compressible` |
| `btsnoop` | `none` | `null` | `other_compressible` |
| `bufr` | `none` | `null` | `other_compressible` |
| `bzip2` | `compressed` | `null` | `compressed` |
| `bzip3_archive` | `compressed` | `null` | `compressed` |
| `c4d` | `unknown` | `null` | `other_compressible` |
| `cab` | `compressed` | `null` | `compressed` |
| `caf` | `unknown` | `null` | `other_compressible` |
| `cardano_chunk` | `none` | `null` | `other_compressible` |
| `cas` | `none` | `null` | `other_compressible` |
| `cbfs` | `unknown` | `null` | `other_compressible` |
| `cbor` | `none` | `null` | `structured` |
| `cdx` | `none` | `null` | `other_compressible` |
| `cfb` | `unknown` | `null` | `other_compressible` |
| `cff` | `none` | `null` | `other_compressible` |
| `cfile` | `none` | `null` | `other_compressible` |
| `cgm` | `none` | `null` | `other_compressible` |
| `ch8` | `none` | `null` | `other_compressible` |
| `chd` | `compressed` | `null` | `compressed` |
| `chia_plot_v1` | `compressed` | `null` | `compressed` |
| `chm` | `compressed` | `null` | `compressed` |
| `chr` | `none` | `null` | `other_compressible` |
| `cin` | `none` | `null` | `other_compressible` |
| `cinrad` | `none` | `null` | `other_compressible` |
| `clamav_cvd` | `compressed` | `null` | `compressed` |
| `claris_works_cwk` | `unknown` | `null` | `other_compressible` |
| `class` | `none` | `null` | `executable_lib` |
| `clickhouse_bin_column` | `compressed` | `null` | `compressed` |
| `cnt_neuroscan` | `none` | `null` | `other_compressible` |
| `coad_network_log` | `none` | `null` | `other_compressible` |
| `corel_presentations_shw` | `unknown` | `null` | `other_compressible` |
| `couchdb_couch_file` | `unknown` | `null` | `structured` |
| `cpio` | `none` | `null` | `other_compressible` |
| `cpm_imd` | `none` | `null` | `other_compressible` |
| `cpt` | `unknown` | `null` | `other_compressible` |
| `cr2` | `compressed` | `null` | `compressed` |
| `cr3` | `compressed` | `null` | `compressed` |
| `cram` | `compressed` | `null` | `compressed` |
| `cramfs_img` | `compressed` | `null` | `compressed` |
| `crn` | `compressed` | `null` | `compressed` |
| `crt_c64` | `none` | `null` | `other_compressible` |
| `crx` | `compressed` | `null` | `compressed` |
| `cryengine_chunk` | `unknown` | `null` | `other_compressible` |
| `cso` | `compressed` | `null` | `compressed` |
| `cuneiform_fed` | `unknown` | `null` | `other_compressible` |
| `cur` | `unknown` | `null` | `other_compressible` |
| `cxd` | `unknown` | `null` | `other_compressible` |
| `cxp` | `unknown` | `null` | `other_compressible` |
| `daa` | `compressed` | `null` | `compressed` |
| `dalvik_oat` | `none` | `null` | `executable_lib` |
| `dalvik_odex` | `none` | `null` | `executable_lib` |
| `dalvik_vdex` | `none` | `null` | `executable_lib` |
| `dar` | `unknown` | `null` | `other_compressible` |
| `dds` | `unknown` | `null` | `other_compressible` |
| `deb` | `compressed` | `null` | `compressed` |
| `der` | `none` | `null` | `other_compressible` |
| `dex` | `none` | `null` | `executable_lib` |
| `dfu` | `none` | `null` | `other_compressible` |
| `dgn` | `none` | `null` | `other_compressible` |
| `dicom` | `unknown` | `null` | `other_compressible` |
| `dim` | `none` | `null` | `other_compressible` |
| `discjuggler_cdi` | `none` | `null` | `other_compressible` |
| `djvu` | `compressed` | `null` | `compressed` |
| `dlink_fw` | `unknown` | `null` | `other_compressible` |
| `dls` | `none` | `null` | `other_compressible` |
| `dmg` | `unknown` | `null` | `compressed` |
| `dmp` | `none` | `null` | `other_compressible` |
| `dmr_capture` | `unknown` | `null` | `other_compressible` |
| `dng` | `unknown` | `null` | `other_compressible` |
| `dogecoin_blk_dat` | `none` | `null` | `other_compressible` |
| `dorade` | `unknown` | `null` | `other_compressible` |
| `dpx` | `none` | `null` | `other_compressible` |
| `drc` | `compressed` | `null` | `compressed` |
| `dsk` | `none` | `null` | `other_compressible` |
| `dsk_cpc` | `none` | `null` | `other_compressible` |
| `dstar_voice` | `unknown` | `null` | `other_compressible` |
| `dtb` | `none` | `null` | `other_compressible` |
| `dted_elevation` | `none` | `null` | `other_compressible` |
| `dts` | `compressed` | `null` | `compressed` |
| `duckdb` | `unknown` | `null` | `structured` |
| `dvd_bup` | `none` | `null` | `other_compressible` |
| `dvi` | `none` | `null` | `other_compressible` |
| `dwf` | `unknown` | `null` | `other_compressible` |
| `dwg` | `unknown` | `null` | `other_compressible` |
| `dxf_bin` | `none` | `null` | `other_compressible` |
| `e57` | `none` | `null` | `other_compressible` |
| `eac3` | `compressed` | `null` | `compressed` |
| `ecm` | `none` | `null` | `other_compressible` |
| `ecw_compressed` | `compressed` | `null` | `compressed` |
| `edf` | `none` | `null` | `other_compressible` |
| `elf` | `none` | `null` | `executable_lib` |
| `elixir_beam_chunk` | `none` | `null` | `executable_lib` |
| `emf` | `none` | `null` | `other_compressible` |
| `eot` | `unknown` | `null` | `other_compressible` |
| `eps_bin` | `none` | `null` | `other_compressible` |
| `erdas_imagine_raw` | `unknown` | `null` | `other_compressible` |
| `esp32_img` | `none` | `null` | `other_compressible` |
| `etcd_wal_segment` | `none` | `null` | `structured` |
| `etherpeek_v7` | `none` | `null` | `other_compressible` |
| `evtx` | `none` | `null` | `other_compressible` |
| `ewf` | `compressed` | `null` | `compressed` |
| `exr` | `unknown` | `null` | `other_compressible` |
| `fbx` | `unknown` | `null` | `other_compressible` |
| `fcp` | `unknown` | `null` | `other_compressible` |
| `fcs` | `none` | `null` | `other_compressible` |
| `fh` | `unknown` | `null` | `other_compressible` |
| `figma` | `compressed` | `null` | `compressed` |
| `firebird_fdb` | `none` | `null` | `structured` |
| `fits` | `none` | `null` | `other_compressible` |
| `flac` | `compressed` | `null` | `compressed` |
| `flc` | `compressed` | `null` | `compressed` |
| `fli` | `compressed` | `null` | `compressed` |
| `flif` | `compressed` | `null` | `compressed` |
| `flv` | `compressed` | `null` | `compressed` |
| `fnt` | `none` | `null` | `other_compressible` |
| `fpa` | `unknown` | `null` | `other_compressible` |
| `freebsd_minidump` | `none` | `null` | `other_compressible` |
| `freesurfer_surf` | `none` | `null` | `other_compressible` |
| `fsdb` | `compressed` | `null` | `compressed` |
| `fxb` | `unknown` | `null` | `other_compressible` |
| `fxp` | `unknown` | `null` | `other_compressible` |
| `gamecube_gcm_raw` | `none` | `null` | `other_compressible` |
| `gamecube_iso_gcm` | `none` | `null` | `other_compressible` |
| `gamejack_xmd` | `none` | `null` | `other_compressible` |
| `gb` | `none` | `null` | `other_compressible` |
| `gba` | `none` | `null` | `other_compressible` |
| `gbs` | `none` | `null` | `other_compressible` |
| `gdsii` | `none` | `null` | `other_compressible` |
| `gear_mastering_p01` | `none` | `null` | `other_compressible` |
| `gen` | `none` | `null` | `other_compressible` |
| `gf` | `none` | `null` | `other_compressible` |
| `gguf` | `none` | `null` | `other_compressible` |
| `ghdl_ghw` | `none` | `null` | `other_compressible` |
| `gif` | `compressed` | `null` | `compressed` |
| `gig` | `none` | `null` | `other_compressible` |
| `glb` | `unknown` | `null` | `other_compressible` |
| `gpkg` | `unknown` | `null` | `structured` |
| `graal_truffle_cache` | `none` | `null` | `executable_lib` |
| `grass_gis_raster` | `unknown` | `null` | `other_compressible` |
| `grib` | `unknown` | `null` | `other_compressible` |
| `grp` | `none` | `null` | `other_compressible` |
| `gxt` | `unknown` | `null` | `other_compressible` |
| `gzip` | `compressed` | `null` | `compressed` |
| `h264` | `compressed` | `null` | `compressed` |
| `h265` | `compressed` | `null` | `compressed` |
| `hdf4` | `unknown` | `null` | `other_compressible` |
| `hdf5` | `unknown` | `null` | `other_compressible` |
| `hdi` | `none` | `null` | `other_compressible` |
| `hdlc_stream` | `none` | `null` | `other_compressible` |
| `hdr` | `unknown` | `null` | `other_compressible` |
| `heic` | `compressed` | `null` | `compressed` |
| `heif` | `compressed` | `null` | `compressed` |
| `het` | `unknown` | `null` | `other_compressible` |
| `hfv` | `none` | `null` | `other_compressible` |
| `hlp` | `unknown` | `null` | `other_compressible` |
| `hpux_crash_dump` | `none` | `null` | `other_compressible` |
| `hve` | `none` | `null` | `other_compressible` |
| `icns` | `unknown` | `null` | `other_compressible` |
| `ico` | `unknown` | `null` | `other_compressible` |
| `ilbm` | `unknown` | `null` | `other_compressible` |
| `infinity_ward_ff` | `compressed` | `null` | `compressed` |
| `intel_conf` | `none` | `null` | `other_compressible` |
| `internet_archive_arc` | `unknown` | `null` | `other_compressible` |
| `ipf` | `unknown` | `null` | `other_compressible` |
| `ipfix_stream` | `none` | `null` | `other_compressible` |
| `ips` | `none` | `null` | `other_compressible` |
| `iris` | `unknown` | `null` | `other_compressible` |
| `isc` | `compressed` | `null` | `compressed` |
| `iso` | `mixed` | `null` | `other_compressible` |
| `isz` | `compressed` | `null` | `compressed` |
| `it` | `unknown` | `null` | `other_compressible` |
| `itb` | `unknown` | `null` | `other_compressible` |
| `ivf` | `compressed` | `null` | `compressed` |
| `jed` | `none` | `null` | `other_compressible` |
| `jks` | `unknown` | `null` | `other_compressible` |
| `jmod` | `unknown` | `null` | `compressed` |
| `jp2` | `compressed` | `null` | `compressed` |
| `jpeg` | `compressed` | `null` | `compressed` |
| `jxl` | `compressed` | `null` | `compressed` |
| `kbx` | `none` | `null` | `other_compressible` |
| `kdb` | `compressed` | `null` | `compressed` |
| `kdbx` | `compressed` | `null` | `compressed` |
| `ksd` | `unknown` | `null` | `other_compressible` |
| `ktx` | `unknown` | `null` | `other_compressible` |
| `ktx2` | `unknown` | `null` | `other_compressible` |
| `kvaser_memorator_kme` | `none` | `null` | `other_compressible` |
| `las` | `none` | `null` | `other_compressible` |
| `ledger_backup_apdu` | `none` | `null` | `other_compressible` |
| `leveldb_log` | `none` | `null` | `structured` |
| `lha` | `compressed` | `null` | `compressed` |
| `lit` | `compressed` | `null` | `compressed` |
| `litecoin_blk_dat` | `none` | `null` | `other_compressible` |
| `lmdb_data_mdb` | `none` | `null` | `structured` |
| `lnk` | `none` | `null` | `other_compressible` |
| `lnx` | `none` | `null` | `other_compressible` |
| `logic_pro_project_legacy` | `unknown` | `null` | `other_compressible` |
| `lotus_123_wk1` | `none` | `null` | `structured` |
| `lotus_123_wk4` | `none` | `null` | `structured` |
| `lotus_word_pro` | `unknown` | `null` | `other_compressible` |
| `luac` | `none` | `null` | `executable_lib` |
| `lwo` | `none` | `null` | `other_compressible` |
| `lz` | `compressed` | `null` | `compressed` |
| `lz4` | `compressed` | `null` | `compressed` |
| `lzo` | `compressed` | `null` | `compressed` |
| `m2ts` | `compressed` | `null` | `compressed` |
| `m4a` | `compressed` | `null` | `compressed` |
| `m4b` | `compressed` | `null` | `compressed` |
| `macho` | `none` | `null` | `executable_lib` |
| `mat5` | `unknown` | `null` | `other_compressible` |
| `maxima_wxmx_manifest` | `none` | `null` | `other_compressible` |
| `mcap` | `unknown` | `null` | `other_compressible` |
| `mcl` | `unknown` | `null` | `other_compressible` |
| `mdb` | `none` | `null` | `structured` |
| `mdf` | `unknown` | `null` | `other_compressible` |
| `mdi` | `compressed` | `null` | `compressed` |
| `med` | `none` | `null` | `other_compressible` |
| `mer` | `unknown` | `null` | `other_compressible` |
| `micromed_trc` | `none` | `null` | `other_compressible` |
| `microsoft_works_wps` | `none` | `null` | `other_compressible` |
| `mid` | `none` | `null` | `other_compressible` |
| `minitab_mtw` | `unknown` | `null` | `structured` |
| `mkv` | `compressed` | `null` | `compressed` |
| `mlp` | `compressed` | `null` | `compressed` |
| `mng` | `compressed` | `null` | `compressed` |
| `mo` | `none` | `null` | `other_compressible` |
| `mobi` | `compressed` | `null` | `compressed` |
| `mod` | `none` | `null` | `other_compressible` |
| `monero_block_cache` | `none` | `null` | `other_compressible` |
| `mov` | `compressed` | `null` | `compressed` |
| `mp3` | `compressed` | `null` | `compressed` |
| `mp4` | `compressed` | `null` | `compressed` |
| `mpt1327` | `none` | `null` | `other_compressible` |
| `mrc` | `none` | `null` | `other_compressible` |
| `mseed` | `unknown` | `null` | `other_compressible` |
| `mus` | `none` | `null` | `other_compressible` |
| `mwp` | `unknown` | `null` | `other_compressible` |
| `mxf` | `unknown` | `null` | `other_compressible` |
| `mysql_innodb_ibd` | `unknown` | `null` | `structured` |
| `n64` | `none` | `null` | `other_compressible` |
| `nds` | `none` | `null` | `other_compressible` |
| `nef` | `unknown` | `null` | `other_compressible` |
| `neo4j_store_db` | `none` | `null` | `structured` |
| `neogeo_pocket_ngp` | `none` | `null` | `other_compressible` |
| `nero_nrg2` | `none` | `null` | `other_compressible` |
| `nes` | `none` | `null` | `other_compressible` |
| `netbsd_core_dump` | `none` | `null` | `other_compressible` |
| `netcdf` | `unknown` | `null` | `other_compressible` |
| `netgear_fw` | `unknown` | `null` | `other_compressible` |
| `netmon_2_capture` | `none` | `null` | `other_compressible` |
| `nexrad` | `compressed` | `null` | `compressed` |
| `nfd` | `none` | `null` | `other_compressible` |
| `ni_tdms` | `none` | `null` | `other_compressible` |
| `nifti2` | `none` | `null` | `other_compressible` |
| `nii` | `none` | `null` | `other_compressible` |
| `nintendo_yaz0` | `compressed` | `null` | `compressed` |
| `nitf` | `unknown` | `null` | `other_compressible` |
| `nki` | `unknown` | `null` | `other_compressible` |
| `novatel_gps` | `none` | `null` | `other_compressible` |
| `npy` | `none` | `null` | `other_compressible` |
| `nrg` | `none` | `null` | `other_compressible` |
| `nsf` | `none` | `null` | `other_compressible` |
| `nsp` | `unknown` | `null` | `other_compressible` |
| `nut` | `unknown` | `null` | `other_compressible` |
| `oasis` | `unknown` | `null` | `other_compressible` |
| `ogg` | `compressed` | `null` | `compressed` |
| `ogre3d_mesh` | `none` | `null` | `other_compressible` |
| `olympus_orf` | `unknown` | `null` | `other_compressible` |
| `onnx` | `none` | `null` | `other_compressible` |
| `openvms_crash_dump` | `none` | `null` | `other_compressible` |
| `openwrt_trx` | `unknown` | `null` | `other_compressible` |
| `orc` | `unknown` | `null` | `structured` |
| `otf` | `none` | `null` | `other_compressible` |
| `ova` | `mixed` | `null` | `other_compressible` |
| `pack200` | `compressed` | `null` | `compressed` |
| `padus_cdi_v3` | `none` | `null` | `other_compressible` |
| `pak` | `none` | `null` | `other_compressible` |
| `pam` | `none` | `null` | `other_compressible` |
| `panasonic_rw2` | `unknown` | `null` | `other_compressible` |
| `parquet` | `unknown` | `null` | `structured` |
| `pat` | `unknown` | `null` | `other_compressible` |
| `pbf` | `compressed` | `null` | `compressed` |
| `pbm` | `none` | `null` | `other_compressible` |
| `pcap` | `none` | `null` | `other_compressible` |
| `pcapng` | `none` | `null` | `other_compressible` |
| `pcd` | `unknown` | `null` | `other_compressible` |
| `pcf` | `none` | `null` | `other_compressible` |
| `pcg` | `none` | `null` | `other_compressible` |
| `pcidsk_database` | `unknown` | `null` | `other_compressible` |
| `pck` | `none` | `null` | `other_compressible` |
| `pcx` | `compressed` | `null` | `compressed` |
| `pdf` | `unknown` | `null` | `compressed` |
| `pe` | `unknown` | `"pe_overlay"` | `executable_lib` |
| `pea` | `compressed` | `null` | `compressed` |
| `pf` | `unknown` | `null` | `other_compressible` |
| `pfb` | `unknown` | `null` | `other_compressible` |
| `pfm` | `none` | `null` | `other_compressible` |
| `pfx` | `unknown` | `null` | `other_compressible` |
| `pgm` | `none` | `null` | `other_compressible` |
| `pk` | `none` | `null` | `other_compressible` |
| `pkm` | `compressed` | `null` | `compressed` |
| `plex_tools_pxi` | `none` | `null` | `other_compressible` |
| `plink_bed_binary` | `none` | `null` | `other_compressible` |
| `ply` | `none` | `null` | `other_compressible` |
| `png` | `compressed` | `null` | `compressed` |
| `postgresql_base_block` | `none` | `null` | `structured` |
| `ppm` | `none` | `null` | `other_compressible` |
| `pro_codesys` | `unknown` | `null` | `other_compressible` |
| `pro_tools_session_pts` | `unknown` | `null` | `other_compressible` |
| `ps2_npo_memory_card` | `none` | `null` | `other_compressible` |
| `psd` | `unknown` | `null` | `other_compressible` |
| `pst` | `unknown` | `null` | `other_compressible` |
| `pvr` | `unknown` | `null` | `other_compressible` |
| `pvrt` | `compressed` | `null` | `compressed` |
| `pyc` | `none` | `null` | `executable_lib` |
| `qcow` | `unknown` | `null` | `other_compressible` |
| `qcow2` | `unknown` | `null` | `other_compressible` |
| `qemu_cow_v1` | `unknown` | `null` | `other_compressible` |
| `qnx_core_dump` | `none` | `null` | `other_compressible` |
| `qnxifs` | `unknown` | `null` | `other_compressible` |
| `qoi` | `compressed` | `null` | `compressed` |
| `quark_xpress_qxd` | `unknown` | `null` | `other_compressible` |
| `quattro_pro_wq1` | `none` | `null` | `structured` |
| `r_workspace_rdata` | `none` | `null` | `other_compressible` |
| `rad` | `none` | `null` | `other_compressible` |
| `raf` | `unknown` | `null` | `other_compressible` |
| `rar` | `compressed` | `null` | `compressed` |
| `ras` | `unknown` | `null` | `other_compressible` |
| `rdata` | `none` | `null` | `other_compressible` |
| `realm` | `none` | `null` | `structured` |
| `reaper_peak_file` | `none` | `null` | `other_compressible` |
| `redis_dump_rdb9` | `unknown` | `null` | `structured` |
| `rfcat_capture` | `none` | `null` | `other_compressible` |
| `rfl` | `compressed` | `null` | `compressed` |
| `rkfw` | `unknown` | `null` | `other_compressible` |
| `rm` | `compressed` | `null` | `compressed` |
| `rocksdb_sst_file` | `unknown` | `null` | `structured` |
| `rockstar_rpf` | `unknown` | `null` | `other_compressible` |
| `root` | `unknown` | `null` | `other_compressible` |
| `rpa` | `unknown` | `null` | `other_compressible` |
| `rpm` | `compressed` | `null` | `compressed` |
| `s3m` | `none` | `null` | `other_compressible` |
| `s7opt` | `unknown` | `null` | `other_compressible` |
| `s7p` | `unknown` | `null` | `other_compressible` |
| `sad` | `none` | `null` | `other_compressible` |
| `safetensors` | `none` | `null` | `other_compressible` |
| `sage_math_sobj` | `unknown` | `null` | `other_compressible` |
| `sas7bdat` | `unknown` | `null` | `structured` |
| `scylladb_sstable` | `unknown` | `null` | `structured` |
| `segy` | `none` | `null` | `other_compressible` |
| `sf2` | `none` | `null` | `other_compressible` |
| `sflow_v5_dump` | `none` | `null` | `other_compressible` |
| `sg2` | `none` | `null` | `other_compressible` |
| `sgi` | `unknown` | `null` | `other_compressible` |
| `sharp_x68000_xdf` | `none` | `null` | `other_compressible` |
| `shp` | `none` | `null` | `other_compressible` |
| `sid` | `none` | `null` | `other_compressible` |
| `simg` | `none` | `null` | `other_compressible` |
| `singularity_sif` | `compressed` | `null` | `compressed` |
| `sit` | `compressed` | `null` | `compressed` |
| `sld` | `none` | `null` | `other_compressible` |
| `smc` | `unknown` | `null` | `other_compressible` |
| `smk` | `compressed` | `null` | `compressed` |
| `snappy` | `compressed` | `null` | `compressed` |
| `snf` | `none` | `null` | `other_compressible` |
| `snoop` | `none` | `null` | `other_compressible` |
| `solana_ledger_slice` | `none` | `null` | `other_compressible` |
| `solaris_savecore_dump` | `none` | `null` | `other_compressible` |
| `soundfont_3` | `compressed` | `null` | `compressed` |
| `source_bsp` | `unknown` | `null` | `other_compressible` |
| `source_mdl` | `none` | `null` | `other_compressible` |
| `sparseimage` | `none` | `null` | `other_compressible` |
| `spc` | `none` | `null` | `other_compressible` |
| `spd` | `none` | `null` | `other_compressible` |
| `spike2_smr` | `none` | `null` | `other_compressible` |
| `spirv_shader` | `none` | `null` | `executable_lib` |
| `spk` | `none` | `null` | `other_compressible` |
| `spss_sav_system` | `unknown` | `null` | `structured` |
| `sqlite3` | `unknown` | `null` | `structured` |
| `squashfs` | `compressed` | `null` | `compressed` |
| `sqx` | `compressed` | `null` | `compressed` |
| `sstable` | `unknown` | `null` | `structured` |
| `staroffice_calc_sdc` | `unknown` | `null` | `structured` |
| `stata_dta_118` | `none` | `null` | `structured` |
| `steinberg_vstpreset` | `unknown` | `null` | `other_compressible` |
| `stl` | `none` | `null` | `other_compressible` |
| `stx` | `none` | `null` | `other_compressible` |
| `surfer_grid_bin6` | `none` | `null` | `other_compressible` |
| `surfer_grid_bin7` | `none` | `null` | `other_compressible` |
| `swf` | `unknown` | `null` | `other_compressible` |
| `swift_module_sib` | `none` | `null` | `executable_lib` |
| `t64` | `none` | `null` | `other_compressible` |
| `tak` | `compressed` | `null` | `compressed` |
| `tap` | `none` | `null` | `other_compressible` |
| `tar` | `none` | `null` | `other_compressible` |
| `terragen_terrain` | `none` | `null` | `other_compressible` |
| `tetra_capture` | `unknown` | `null` | `other_compressible` |
| `text` | `none` | `null` | `source_text` |
| `tflite` | `none` | `null` | `other_compressible` |
| `tiff` | `unknown` | `null` | `other_compressible` |
| `tm2` | `none` | `null` | `other_compressible` |
| `tmsi_poly5` | `none` | `null` | `other_compressible` |
| `toast` | `none` | `null` | `other_compressible` |
| `torrent` | `none` | `null` | `other_compressible` |
| `tpl` | `unknown` | `null` | `other_compressible` |
| `tpm2_key` | `none` | `null` | `other_compressible` |
| `trezor_metadata` | `none` | `null` | `other_compressible` |
| `truehd` | `compressed` | `null` | `compressed` |
| `trx` | `unknown` | `null` | `other_compressible` |
| `ts` | `compressed` | `null` | `compressed` |
| `tta` | `compressed` | `null` | `compressed` |
| `ttf` | `none` | `null` | `other_compressible` |
| `tvp` | `unknown` | `null` | `other_compressible` |
| `two_bit_dna` | `none` | `null` | `other_compressible` |
| `tzx` | `none` | `null` | `other_compressible` |
| `u3d` | `compressed` | `null` | `compressed` |
| `uasset` | `unknown` | `null` | `other_compressible` |
| `ubifs` | `unknown` | `null` | `other_compressible` |
| `ubnt` | `unknown` | `null` | `other_compressible` |
| `ubx` | `none` | `null` | `other_compressible` |
| `uf2` | `none` | `null` | `other_compressible` |
| `uimage` | `unknown` | `null` | `other_compressible` |
| `unity3d` | `unknown` | `null` | `other_compressible` |
| `unityweb` | `unknown` | `null` | `other_compressible` |
| `unreal_upk` | `unknown` | `null` | `other_compressible` |
| `ups` | `none` | `null` | `other_compressible` |
| `usdc` | `compressed` | `null` | `compressed` |
| `v64` | `none` | `null` | `other_compressible` |
| `v8_code_cache` | `none` | `null` | `executable_lib` |
| `vc1` | `compressed` | `null` | `compressed` |
| `vdi` | `none` | `null` | `other_compressible` |
| `vectrex_game_rom` | `none` | `null` | `other_compressible` |
| `veg` | `unknown` | `null` | `other_compressible` |
| `vf` | `none` | `null` | `other_compressible` |
| `vfb` | `unknown` | `null` | `other_compressible` |
| `vgm` | `none` | `null` | `other_compressible` |
| `vhd` | `none` | `null` | `other_compressible` |
| `vhdx` | `none` | `null` | `other_compressible` |
| `virtual_cd_vc4` | `none` | `null` | `other_compressible` |
| `vmdk` | `unknown` | `null` | `other_compressible` |
| `vmware_nvram_image` | `none` | `null` | `other_compressible` |
| `voc` | `none` | `null` | `other_compressible` |
| `vpk` | `none` | `null` | `other_compressible` |
| `vtf` | `unknown` | `null` | `other_compressible` |
| `vxworks_core_dump` | `none` | `null` | `other_compressible` |
| `w64` | `none` | `null` | `other_compressible` |
| `wad` | `none` | `null` | `other_compressible` |
| `warc` | `none` | `null` | `other_compressible` |
| `wasm` | `none` | `null` | `executable_lib` |
| `wav` | `none` | `null` | `other_compressible` |
| `webm` | `compressed` | `null` | `compressed` |
| `webp` | `compressed` | `null` | `compressed` |
| `wii_iso_wbfs` | `none` | `null` | `other_compressible` |
| `wim` | `unknown` | `null` | `other_compressible` |
| `winhelp` | `unknown` | `null` | `other_compressible` |
| `wmf` | `none` | `null` | `other_compressible` |
| `woff` | `compressed` | `null` | `compressed` |
| `woff2` | `compressed` | `null` | `compressed` |
| `wonderswan_wsc_rom` | `none` | `null` | `other_compressible` |
| `wpg` | `unknown` | `null` | `other_compressible` |
| `wri` | `none` | `null` | `other_compressible` |
| `wv` | `compressed` | `null` | `compressed` |
| `xar` | `unknown` | `null` | `compressed` |
| `xbe` | `none` | `null` | `executable_lib` |
| `xcf` | `unknown` | `null` | `other_compressible` |
| `xdf` | `none` | `null` | `other_compressible` |
| `xdf_biosignals` | `none` | `null` | `other_compressible` |
| `xen_save_record` | `none` | `null` | `other_compressible` |
| `xex` | `none` | `null` | `executable_lib` |
| `xm` | `none` | `null` | `other_compressible` |
| `xnb` | `unknown` | `null` | `other_compressible` |
| `xz` | `compressed` | `null` | `compressed` |
| `yac` | `unknown` | `null` | `other_compressible` |
| `yaesu_fusion` | `unknown` | `null` | `other_compressible` |
| `yamaha_tyros_voice` | `unknown` | `null` | `other_compressible` |
| `yubikey_oath` | `none` | `null` | `other_compressible` |
| `z` | `compressed` | `null` | `compressed` |
| `z64` | `none` | `null` | `other_compressible` |
| `zip` | `unknown` | `"zip_central_directory"` | `compressed` |
| `zoo` | `compressed` | `null` | `compressed` |
| `zpaq` | `compressed` | `null` | `compressed` |
| `zstd` | `compressed` | `null` | `compressed` |
| `zstd_dict` | `none` | `null` | `other_compressible` |
| `zx81_p_tape` | `none` | `null` | `other_compressible` |
