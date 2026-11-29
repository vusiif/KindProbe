# Signature Sources and Rule Provenance Review (`seedarc` Branch)

**Scope:** `seedarc/BRIEF.md` §2.4 (Dependencies & Licensing), §3.1–§3.2 (Retained vs. Collapsed Rules), §5.2 (Exported Rule Table Provenance).  
**Audited Checkout:** `a11af89` (`seedarc` branch lineage; updated from P0-R baseline `2026-10-31`).  
**Project License:** `GPL-3.0-or-later` (`Cargo.toml`, `LICENSE`).

---

## 1. External Signature Databases, Tools, and Specifications Evaluated

| Dataset / Source | Canonical Reference | Format / Artifact | Version / Commit | SHA-256 (if vendored) | License / Terms | Usage Status in `seedarc` | Retained Rules / Scope | Rejected / Pruned Scope |
|---|---|---|---|---|---|---|---|---|
| **Apache Tika `tika-mimetypes.xml`** | [Apache Tika](https://tika.apache.org/) | Vendored XML (`tools/data/tika-mimetypes.xml`, 7,745 lines, 1,598 `<mime-type>` entries) | Vendored in `867f8de` | `d2db9e72c5a8f57358e37c560b7a16d1cc6940bc1377cf4712e86dc099630204` | **Apache License, Version 2.0** (Apache Software Foundation; upstream notes data derived from Apache Nutch, Apache HTTP Server, `file(1)`, etc.) | **Imported (bootstrapped via `tools/codegen.py`) & Reference** | Used in `867f8de` to bootstrap initial `media.rs`, `images.rs`, `documents.rs`, `archives.rs` rules; 43 retained formats in `codegen.py`'s `SELECTED_FORMATS` match `<mime-type>` + `<magic>` entries in `tika-mimetypes.xml`; ~64 rules in `generated/*.rs` and 7 rules in `registry.rs` share exact magic-byte patterns present in `tika-mimetypes.xml`. | `<glob>` patterns excluded (content-first policy); unanchored/text rules excluded or collapsed (`xbm` pruned in `3b15c86`; extension registry removed in `dd76efb`). |
| **PRONOM Binary & Container Signatures** (The National Archives UK) | [PRONOM Signature List](https://pronom.nationalarchives.gov.uk/signature-list) | External XML (`DROID_SignatureFile_V125.xml`, `container-signature-20260119.xml`) | V125 / 2026-01-19 | `1a284a57d102996ab99e393dc40e7e213039ab44e1573c55fa9d9935840515cf` (`data_1-11-9.zip`, not vendored in repo) | **Open Government Licence v2.0 (OGL-v2.0)** | **`reference_only`** | Cross-checked PUIDs and BOF byte constants for `png` (`fmt/11`), `pdf` (`fmt/18`), and `zip` (`x-fmt/263`) in P0-R (`research/rules-manifest.json`). | Unanchored BOF/EOF scans rejected (unbounded I/O). Container signatures 1020/1030 rejected for direct import in P0-R; in `seedarc`, OOXML/DOC subtype discrimination itself was collapsed into `zip`/`cfb` (§3.2). |
| **freedesktop `shared-mime-info`** | [freedesktop.org shared-mime-info](https://specifications.freedesktop.org/shared-mime-info/latest/) | External XML (`freedesktop.org.xml`) | 2.4 | Extracted externally in `data_1-11-9.zip` (not vendored) | **GNU GPL v2.0 or later** | **Not imported (`0` rules)** | None. | Excluded to avoid embedding GPL-2.0-only rule payloads without audit and because `<glob>` matching is prohibited. |
| **Public Open Standards & Vendor Format Specifications** | ISO/IEC, IETF RFCs, W3C, ECMA, PKWARE, Microsoft Open Specs, Xiph, Khronos, vendor specs | Technical specifications | Current published specs | N/A | Public standards / Open Specifications Promise / format documentation | **Primary authoritative source** | All 71 hand-written format detectors (`src/detectors/`), structural validators in `registry.rs`, and magic offsets/bytes across the 46 directly-authored vertical-domain modules in `src/detectors/rules/generated/`. | Non-deterministic heuristics, float scoring, and extension-based inference removed. |
| **`file` / `libmagic` (5.46), `Siegfried` (1.11.9), `infer` (0.22.0), `file-format` (0.29.0)** | See `research/third_party_matrix.md` | External tools & Rust crates | `5.46` / `1.11.9` / `0.22.0` / `0.29.0` | N/A | BSD-2-Clause / Apache-2.0 / MIT / MIT OR Apache-2.0 | **`reference_only` (benchmark baseline)** | Used solely in P0-R comparative benchmarks (`research/candidates.md`). | Zero code, regexes, or signature tables copied into `KindProbe`. |

---

## 2. Audit of Retained Rules in the `seedarc` Codebase (`a11af89`)

On the `seedarc` branch at commit `a11af89`, all retained format detection spans **806 unique `format_id`s** across three non-overlapping layers:

### 2.1 Hand-Written Structural and Signature Detectors (`71` unique `format_id`s)

Implemented directly in safe Rust under `src/detectors/` from public format specifications (no third-party signature databases or crates):

| Module Group | Retained `format_id`s (`71`) | Primary Authoritative Specifications |
|---|---|---|
| `src/detectors/archives/` | `7z`, `rar`, `gzip`, `bzip2`, `tar`, `xz`, `zstd` (`7`) | 7z signature header (`37 7A BC AF 27 1C`), RAR4/RAR5 (`Rar!\x1a\x07...`), RFC 1952 (gzip), bzip2 (`BZh`), POSIX.1-1988 `ustar` + header checksum (`tar`), XZ Utils `.xz` format, RFC 8878 (zstd). *(Note: `nested.rs` for `tar.gz`/`svgz` and `flate2` were removed in `50a0bcb`.)* |
| `src/detectors/zip_ooxml/`, `src/detectors/cfb/` | `zip`, `cfb` (`2`) | PKWARE `APPNOTE.TXT` (ZIP/ZIP64 EOCD & Central Directory); Microsoft `[MS-CFB]` (Compound File Binary v3/v4 header, FAT & directory chains). *(Note: OOXML/ODF/EPUB/APK/IPA/JAR/KMZ/NPZ/WHL/VSIX/NUPKG/XPI/MSIX/AAB collapsed into `zip`, and DOC/XLS/PPT collapsed into `cfb` in `50a0bcb`.)* |
| `src/detectors/images/` | `png`, `jpeg`, `gif` (`3`) | ISO/IEC 15948 (PNG magic + `IHDR`), ISO/IEC 10918-1 (JPEG `FF D8 FF` + segment marker), CompuServe GIF87a/GIF89a + logical screen descriptor. |
| `src/detectors/media/` | `avi`, `wav`, `webp`, `mkv`, `webm`, `mp3`, `mp4`, `mov`, `m4a`, `m4b`, `3gp`, `3g2`, `avif`, `heic`, `heif`, `cr3` (`16`) + generic `riff` container | Microsoft/IBM RIFF, WAVE (`fmt `), Google WebP (`VP8`/`VP8L`/`VP8X`), EBML / Matroska / WebM DocType, ISO/IEC 11172-3 MP3 frame sync & ID3v2, ISO/IEC 14496-12 ISO-BMFF `ftyp` major/compatible brands (`mp4`, QuickTime `qt  `, `M4A `, `M4B `, `3gp*`, `3g2*`, `avif`, `heic`/`heif`, Canon `crx `). |
| `src/detectors/executables/` | `elf`, `pe`, `wasm`, `macho`, `class` (`5`) | Tool Interface Standard ELF specification, Microsoft PE/COFF (`MZ` + `e_lfanew` + `PE\0\0`), WebAssembly Core Specification (`\0asm\x01\0\0\0`), Apple Mach-O / Universal Binary (`FEEDFACE`/`FEEDFACF`/`CAFEBABE`), JVM Class File (`CAFEBABE` + minor/major version disambiguation). |
| `src/detectors/fonts/` | `ttf`, `otf`, `woff`, `woff2` (`4`) | ISO/IEC 14496-22 OpenType / Apple TrueType (`sfnt` `numTables` validation + Access Jet/ACE disambiguation), W3C WOFF 1.0 (`wOFF`), W3C WOFF 2.0 (`wOF2`). |
| `src/detectors/databases/` | `sqlite3`, `gpkg`, `parquet`, `avro`, `pcap`, `pcapng` (`6`) | SQLite3 database file header (`SQLite format 3\0` + page size/version), OGC GeoPackage (`GPKG`/`GP10` application_id), Apache Parquet (`PAR1`), Apache Avro OCF (`Obj\x01`), libpcap & PCAPNG Section Header Block specs. |
| `src/detectors/disks/`, `src/detectors/dmg.rs` | `iso`, `qcow2`, `vhd`, `vhdx`, `vmdk`, `dmg` (`6`) | ECMA-119 / ISO 9660 (`CD001` at `0x8000`), QEMU QCOW2 (`QFI\xfb`), Microsoft VHD (`conectix`) & VHDX (`vhdxfile`), VMware VMDK (`KDMV` / descriptor), Apple UDIF DMG (`koly` v4 trailer at EOF-512). |
| `src/detectors/ebooks/` | `mobi` (`1`, `container_id = "palmdoc"`) | PalmDB / Mobipocket (`BOOKMOBI`, `BOOKTEXt` at offset 60). |
| `src/detectors/signatures.rs` | `pdf` (`1`) | ISO 32000-1 (`%PDF-` within first 1024 bytes). |
| `src/detectors/text/` | `text` (`1`) | RFC 3629 UTF-8 / UTF-16 BOM (`FF FE` / `FE FF`) integer control-character ratio gateway. *(Note: JSON/YAML/TOML/XML/HTML/CSV/TSV/source-code subtypes collapsed into `text` in `e03d94e`.)* |
| `src/detectors/modern_binary.rs` | `gguf`, `pst`, `figma`, `pfx`, `pf`, `tflite`, `safetensors`, `lnk`, `mxf`, `appimage`, `raf`, `cr2`, `nef`, `arw`, `dng`, `onnx`, `npy`, `asar`, `ova` (`19`) | ggml GGUF spec, Microsoft `[MS-PST]` (`!BDN`), Figma `.fig` (`fig-kiwi`), RFC 7292 PKCS#12 ASN.1 OID, Windows Prefetch (`MAM\x04`/`SCCA`), TensorFlow Lite FlatBuffers (`TFL3`), HuggingFace SafeTensors header, Microsoft `[MS-SHLLINK]` CLSID, SMPTE ST 377-1 MXF partition pack, AppImage Type 2 (`ELF` + `AI\x02`), camera RAW TIFF/header specs (`raf`, `cr2`, `nef`, `arw`, `dng`), ONNX protobuf header, NumPy `.npy` (`\x93NUMPY`), Electron ASAR header, DMTF OVA (`ustar` + `.ovf`). |

### 2.2 Hand-Authored Declarative Rules (`src/detectors/rules/registry.rs`: `18` rules, `13` unique `format_id`s)

| `format_id` | Rule Count | Pattern / Validator | Provenance / Specification |
|---|---|---|---|
| `deb` | 1 | `0:"!<arch>\n"` + `8:"debian-binary"` | Debian `deb(5)` `ar` archive format; also in `tika-mimetypes.xml` (`application/x-debian-package`). |
| `rpm` | 2 | `0:ED AB EE DB 03` / `04` | RPM v3/v4 lead header specification; also in `tika-mimetypes.xml` (`application/x-rpm`). |
| `crx` | 1 | `0:"Cr24"` + masked version `4:[02 00 00 00] & [FE FF FF FF]` (v2/v3) | Chrome Extension CRX2/CRX3 specification; `Cr24` also in `tika-mimetypes.xml` (`application/x-chrome-package`). |
| `flac` | 1 | `0:"fLaC"` + masked metadata block header `4:[00] & [7F]` | Xiph.Org FLAC bitstream specification (STREAMINFO block type 0); `fLaC` also in `tika-mimetypes.xml` (`audio/x-flac`). |
| `ogg` | 1 | `0:"OggS"` + masked stream version & header_type `4:[00 00] & [FF F8]` | RFC 3533 Ogg encapsulation format; `OggS` also in `tika-mimetypes.xml` (`application/ogg`). |
| `psd` | 1 | `0:"8BPS\x00\x01\x00\x00\x00\x00\x00\x00"` | Adobe Photoshop PSD file format specification; `8BPS` also in `tika-mimetypes.xml` (`image/vnd.adobe.photoshop`). |
| `tiff` | 2 | `0:"II*\0"` / `0:"MM\0*"` + `validate_tiff_le` / `validate_tiff_be` (IFD offset `8..=0x7FFF_FFFF`) | Adobe TIFF 6.0 specification; magic bytes also in `tika-mimetypes.xml` (`image/tiff`). |
| `ico`, `cur` | 2 | `0:00 00 01 00` / `0:00 00 02 00` + `validate_ico_or_cur` (`count in 1..=256`) | Microsoft Windows ICO/CUR resource format; ICO magic also in `tika-mimetypes.xml` (`image/vnd.microsoft.icon`). |
| `aac` | 2 | `0:FF F1` / `0:FF F9` | ISO/IEC 13818-7 / 14496-3 ADTS syncword (MPEG-4 / MPEG-2 AAC). |
| `aiff` | 2 | `0:"FORM"` + `8:"AIFF"` / `8:"AIFC"` | Apple / EA IFF-85 AIFF & AIFC specification; also in `tika-mimetypes.xml` (`audio/x-aiff`). |
| `mid` | 1 | `0:"MThd\x00\x00\x00\x06"` | Standard MIDI File (SMF) 1.0 specification; also in `tika-mimetypes.xml` (`audio/midi`). |
| `chm` | 2 | `0:"ITSF\x03\x00\x00\x00"` / `0:"ITSF\x04\x00\x00\x00"` | Microsoft HTML Help (`ITSF`) specification; `ITSF` also in `tika-mimetypes.xml` (`application/vnd.ms-htmlhelp`). |

### 2.3 Modular Generated Declarative Rules (`src/detectors/rules/generated/*.rs`: `743` rules, `722` unique `format_id`s across `60` modules)

Together with `registry.rs` (`18` rules / `13` formats), `src/detectors/rules/static_index.rs` compiles **761** declarative `SignatureRule`s covering **735** unique `format_id`s:

1. **Historical `tools/codegen.py` Partition Origin (`14` modules carrying `codegen.py` header)**:
   - Initially bootstrapped in `867f8de` from `tools/data/tika-mimetypes.xml` (`media.rs`, `images.rs`, `documents.rs`, `archives.rs`), then expanded in `44a35fd`, `8ae16ff`, `6a9b565` using `codegen.py`'s explicit `SELECTED_FORMATS` dictionary (`94` formats across `14` categories: `media`, `audio_chips`, `images`, `netpbm`, `documents`, `archives`, `models`, `scientific`, `roms`, `packages`, `database`, `fonts`, `crypto`, `disk_images`), and subsequently expanded directly in Rust (`audio_chips.rs`, `cad_and_gnss.rs`, `crypto.rs`, `disk_images.rs`, `fonts.rs`, `images.rs`, `media.rs`, `netpbm.rs`, `packages.rs`, `playlists.rs`, `roms.rs`, `scientific.rs`, `subtitles.rs`, `telecom_exchange.rs`).
   - Of `codegen.py`'s `94` `SELECTED_FORMATS` entries:
     - **93** are retained in `generated/*.rs` (`xbm` was pruned in `3b15c86` as pure C source text).
     - **43** of the 93 retained `SELECTED_FORMATS` entries directly correspond to `<mime-type>` + `<magic>` entries in `tools/data/tika-mimetypes.xml`: `flv`, `amr`, `ac3`, `au`, `caf`, `drc`, `mng`, `sid`, `torrent`, `mod`, `xcf`, `exr`, `fits`, `icns`, `jp2`, `bpg`, `djvu`, `nitf`, `mdi`, `pbm`, `pgm`, `ppm`, `dicom`, `postscript`, `rtf`, `dwg`, `dwf`, `wri`, `xar`, `cpio`, `lz`, `arj`, `zoo`, `cab`, `sit`, `hdf4`, `netcdf`, `shp`, `grib`, `mat5`, `snappy`, `z`, `pfb`.
     - **50** of the 93 retained `SELECTED_FORMATS` entries were curated from format specifications / community documentation without `<magic>` entries in `tika-mimetypes.xml` (e.g., `ape`, `wv`, `spc`, `vgm`, `s3m`, `xm`, `it`, `pam`, `sgi`, `wim`, `sqx`, `blend`, `glb`, `fbx`, `3ds`, `ply`, `step`, `lwo`, `hdf5`, `root`, `mrc`, `nes`, `z64`, `n64`, `v64`, `gba`, `gb`, `nds`, `lha`, `zpaq`, `arrow`, `kdbx`, `kdb`, `realm`, `las`, `afm`, `jks`, `pem`, `der`, `vdi`, `chd`, `cso`, `nrg`, plus `xpm`, `dxf_bin`, `ace`, `pcf`, `bdf`, `eot`, `pgp`).
   - Across **all 60** `generated/*.rs` modules (`743` rules), **64 rules (`58` unique `format_id`s)** have exact magic-byte matches present in `tools/data/tika-mimetypes.xml` (`30` from the `43` `codegen.py` formats above—the other `13` differ in prefix length or encoding—plus `22` additional format-specific matches: `afm`, `ar`, `bplist`, `cbor`, `cdx`, `cgm`, `der`, `dpx`, `dvi`, `eac3`, `emf`, `eps_bin`, `ics`, `internet_archive_arc`, `lotus_123_wk4`, `lz4`, `m3u`, `pfa`, `rm`, `swf`, `vcf`, `wpg`, and `6` prefix/container-only overlaps: `fnt`, `it`, and RIFF subtypes `sf2`, `dls`, `gig`, `veg`).
   - `tools/codegen.py` itself is marked `[DEPRECATED HISTORICAL P0-R SCAFFOLD]` and aborts unless `--force` is passed.

2. **Directly-Authored Vertical Domain Modules (`46` additional modules)**:
   - Added in `00c7283`..`d48e749` directly in Rust (`SignatureRule` tables) from public technical standards and open format documentation across specialized domains (codecs, compilers/IR, computational biology, crypto/security, storage engines, EDA/PCB, embedded/RTOS/automotive, finance, forensics/firmware, games, geospatial, PLC/SCADA, legacy filesystems, math/CAS, network captures, neuro-imaging, office, crash dumps, optical disc images, physics/spectroscopy, pro-audio, retro gaming, robotics, sensors, telecom/SDR, textures, vector graphics, video editing/streams, virtualization).

---

## 3. `seedarc` S1 Pruning & Acceptance Policy

1. **Collapsed / Removed in `seedarc` S1 (`dd76efb`..`3b15c86`)**:
   - **Dependencies dropped**: `zip`, `quick-xml`, `cfb`, `flate2` (leaving only `serde` and `serde_json`).
   - **Container & nested collapses**: OOXML/ODF/EPUB/APK/IPA/JAR/KMZ/NPZ/WHL/VSIX/NUPKG/XPI/MSIX/AAB -> `zip`; DOC/XLS/PPT -> `cfb`; `tar.gz`/`svgz` -> `gzip`; text subtypes (JSON/YAML/TOML/CSV/TSV/XML/HTML/source code) -> `text`; extension registry (`src/extension/`) removed.
   - **Generated rule pruning (`3b15c86`)**: 21 `format_id`s removed from `generated/*.rs` (15 pure-text rules collapsed into `text`: `ableton_preset_adv`, `bib`, `gbr`, `har`, `ihex`, `kml`, `nmea`, `php`, `proto`, `renoise_song_xml`, `sigmf_meta`, `sp3`, `sql`, `srec`, `xbm`; and 6 rules shadowed/duplicated by hand-written detectors: `canon_cr3`, `geopackage`, `mobipocket`, `pcapng`, `pkf`, `sigmf`).
2. **Quarantine & Export Readiness Rules**:
   - **No GPL-2.0-only or proprietary rule databases**: Only public format specifications, clean-room Rust rules, and Apache-2.0-compatible `tika-mimetypes.xml` magic entries (with attribution) are admitted.
   - **Bounded I/O & Determinism**: Unanchored full-file scans and floating-point heuristics are forbidden. Short ASCII-prefix rules (`orc`, `bik`, `gxt`, `3ds`, `sg2`, `hfv`, `stl`, `eot`, `crn`) use integer `validate_binary_not_ascii` checks (`engine.rs`), and maskable validators (`crx`, `flac`, `ogg`) were converted to declarative `MagicPattern::with_mask` entries in `3b15c86`.
