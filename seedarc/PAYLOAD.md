# KindProbe `seedarc` Payload Compression-State Taxonomy (`PAYLOAD.md`)

This document specifies the deterministic `payload` compression state (`compressed`, `none`, `mixed`, `unknown`) and `payload_from` rule for every format ID retained on the `seedarc` branch (`seedarc/BRIEF.md` §§4.2, 4.6, 5.2).

## Summary

- **Total retained formats:** 806
- **`compressed`:** 128
- **`none`:** 508
- **`mixed`:** 3
- **`unknown` (including dynamic fallback):** 167 (`zip` via `zip_central_directory`, `pe` via `pe_overlay`, plus static `unknown` formats)

## Dynamic `payload_from` Rules

Formats with non-null `payload_from` use `unknown` as their static fallback (`default_payload`) when the named structural check is not executed or `limited == true`. When the check completes without limit, it determines `payload` deterministically as follows:

### `zip` (`payload_from = "zip_central_directory"`)

Evaluated strictly by byte totals (not entry counts) in this exact order:
1. `limited == true` -> `unknown`
2. `entries == 0` -> `none`
3. `stored_bytes == 0 && compressed_entries > 0` -> `compressed`
4. `compressed_bytes == 0` -> `none`
5. Otherwise -> `mixed`

### `pe` (`payload_from = "pe_overlay"`)

Evaluated from section-table bounds vs. total file size:
1. `limited == true` -> `unknown`
2. No overlay (`overlay_size == 0` / absent) -> `none`
3. Has overlay (`overlay_size > 0`) -> `mixed` (independent of `overlay_format`)

### `cfb` (`payload_from = null`, facts via `cfb_cab_streams`)

- `cfb` always reports `payload = "unknown"`. CAB stream facts (`cab_streams`, `cab_bytes`, `unprobed_candidates`) are reported via `cfb_cab_streams` so SeedArc can apply its own threshold policy.

### `iso` (`payload_from = null`) and `text` (`payload_from = null`)

- `iso` always reports `payload = "mixed"`.
- `text` always reports `payload = "none"`.

## Complete Format Payload Table (806 Retained Formats)

| `format_id` | `payload` | `payload_from` | Rationale |
| --- | --- | --- | --- |
| `3ds` | `none` | `null` | Uncompressed 3D chunked binary mesh format |
| `3g2` | `compressed` | `null` | 3GPP2 ISO-BMFF compressed mobile video/audio |
| `3gp` | `compressed` | `null` | 3GPP ISO-BMFF compressed mobile video/audio |
| `7z` | `compressed` | `null` | 7z archive using LZMA/LZMA2/BCJ2 entropy compression |
| `a2l` | `none` | `null` | Plain ASCII EDA/automotive hardware description or simulation text |
| `aac` | `compressed` | `null` | MPEG-2/4 ADTS AAC perceptual-coded audio stream |
| `ab1` | `none` | `null` | Applied Biosystems ABIF uncompressed Sanger chromatogram binary |
| `abf` | `none` | `null` | Uncompressed binary scientific vector, density map, or trace data |
| `ac3` | `compressed` | `null` | Dolby Digital AC-3 perceptual compressed audio |
| `ac4` | `compressed` | `null` | Compressed elementary video or audio bitstream |
| `accdb` | `none` | `null` | Microsoft Access ACE uncompressed page database |
| `ace` | `compressed` | `null` | Compressed archive or framing stream |
| `adf` | `none` | `null` | Uncompressed retro disk/tape image, ROM, tracker module, or executable |
| `adobe_framemaker_fm` | `none` | `null` | Plain-text JSON/XML/MIF office or desktop publishing document |
| `adobe_indesign_idml_manifest` | `none` | `null` | Uncompressed legacy spreadsheet/word-processor binary or manifest |
| `adobe_xd_manifest` | `none` | `null` | Plain-text JSON/XML/MIF office or desktop publishing document |
| `aem` | `none` | `null` | Uncompressed astronomy/geodesy ASCII table or ephemeris record |
| `aep` | `unknown` | `null` | Proprietary video/3D binary project; internal compression unknown |
| `afdesign` | `compressed` | `null` | Affinity Designer package using zlib/zstd-compressed delta streams |
| `aff` | `unknown` | `null` | Firmware, forensic, or game binary container with optional or mixed compression |
| `afm` | `none` | `null` | Plain ASCII font metric or outline definition |
| `afni_head` | `none` | `null` | Plain ASCII neuroimaging/EEG header or marker metadata |
| `age` | `compressed` | `null` | age encrypted file containing ChaCha20-Poly1305 ciphertext near entropy limit |
| `age_identity` | `none` | `null` | Plain-text PEM, INI, XML, JSON, or key-profile security artifact |
| `aiff` | `none` | `null` | Apple/EA IFF-85 AIFF uncompressed PCM audio interchange file |
| `aimppl` | `none` | `null` | Plain-text, XML, or JSON media playlist |
| `airodump_ivs` | `none` | `null` | Uncompressed binary network telemetry or packet capture |
| `aix_core_dump` | `none` | `null` | Uncompressed OS kernel or process crash dump |
| `alcohol_mds` | `none` | `null` | Uncompressed optical disc descriptor or raw sector mastering image |
| `ale` | `none` | `null` | Plain ASCII/XML/JSON LUT, edit decision list, or timeline project |
| `allwinner_egon` | `none` | `null` | Uncompressed embedded bootloader or flash firmware image |
| `alz` | `compressed` | `null` | Compressed archive or framing stream |
| `amiga_hdf_hardfile` | `none` | `null` | Uncompressed retro console ROM, memory card, or raw/scrubbed disc image |
| `amr` | `compressed` | `null` | 3GPP Adaptive Multi-Rate compressed speech frames |
| `android_adb_backup` | `unknown` | `null` | ADB backup header followed by optionally zlib-compressed and optionally encrypted tar stream |
| `android_tombstone` | `none` | `null` | Plain-text OS crash report, panic log, or core metadata |
| `antex` | `none` | `null` | Uncompressed astronomy/geodesy ASCII table or ephemeris record |
| `apa` | `unknown` | `null` | Proprietary industrial PLC/SCADA binary project; internal compression unknown |
| `ape` | `compressed` | `null` | Monkey's Audio lossless compressed audio |
| `appimage` | `mixed` | `null` | AppImage Type 2 combines an uncompressed ELF runtime stub with a compressed SquashFS payload |
| `apple_spin_dump` | `none` | `null` | Plain-text OS crash report, panic log, or core metadata |
| `apr` | `none` | `null` | Plain ASCII/XML GIS vector project or interchange file |
| `aprs_packet` | `none` | `null` | Plain-text APRS, Kismet log, or GNU Radio YAML flowgraph |
| `ar` | `none` | `null` | Unix ar static library archive, uncompressed |
| `arc` | `compressed` | `null` | Compressed archive or framing stream |
| `argus_audit_record` | `none` | `null` | Uncompressed binary network telemetry or packet capture |
| `arj` | `compressed` | `null` | ARJ LZSS/Huffman-compressed archive |
| `arrow` | `unknown` | `null` | Apache Arrow IPC stream/file supports uncompressed and LZ4/Zstd compressed buffers |
| `art` | `compressed` | `null` | AOL Johnson-Grace ART compressed image |
| `arw` | `unknown` | `null` | Sony ARW camera RAW supports uncompressed and compressed modes |
| `asam_mdf2` | `none` | `null` | Uncompressed binary automotive CAN log or ASAM MDF 2/3 measurement file |
| `asam_mdf3` | `none` | `null` | Uncompressed binary automotive CAN log or ASAM MDF 2/3 measurement file |
| `asar` | `none` | `null` | Electron ASAR archive with JSON header and concatenated uncompressed files |
| `asdf` | `unknown` | `null` | ASDF combines YAML metadata with binary arrays that may be zlib/bz2/lz4-compressed |
| `ase` | `none` | `null` | Adobe Swatch Exchange uncompressed binary color palette |
| `asf` | `compressed` | `null` | Microsoft ASF container for WMV/WMA compressed media |
| `ass` | `none` | `null` | Plain-text or XML subtitle/index file |
| `astc` | `compressed` | `null` | Compressed GPU texture or Smacker video format |
| `asx` | `none` | `null` | Plain-text, XML, or JSON media playlist |
| `atr` | `none` | `null` | Legacy uncompressed floppy/hard disk sector or cartridge image |
| `au` | `none` | `null` | Sun/NeXT .au audio normally storing uncompressed PCM/mu-law samples |
| `audacity_aup_classic` | `none` | `null` | Plain-text/XML audio production script or project definition |
| `audiomulch_document` | `unknown` | `null` | Proprietary audio DAW/plugin binary format; internal compression unknown |
| `autosar_arxml` | `none` | `null` | Plain ASCII/XML/INI automotive bus description or CAN log |
| `avi` | `compressed` | `null` | RIFF AVI multimedia container typically wrapping compressed video/audio codecs |
| `avif` | `compressed` | `null` | ISO-BMFF AV1-compressed still/animated image |
| `avro` | `unknown` | `null` | Apache Avro OCF supports null (uncompressed) as well as deflate/snappy/zstd codecs |
| `avs` | `compressed` | `null` | Compressed elementary video or audio bitstream |
| `avs2` | `compressed` | `null` | Compressed elementary video or audio bitstream |
| `b4s` | `none` | `null` | Plain-text, XML, or JSON media playlist |
| `baf` | `none` | `null` | Bruker BAF uncompressed mass spectrometry binary |
| `bag` | `unknown` | `null` | Robotics/firmware container supporting optional LZ4/Zstd/bz2/gzip/LZF compression |
| `basis` | `compressed` | `null` | Compressed GPU texture or Smacker video format |
| `bc` | `none` | `null` | LLVM bitcode IR stream (uncompressed bit-packed records) |
| `bcf` | `compressed` | `null` | BCF2 genomic variant format using BGZF/zlib compression by default |
| `bcfks` | `compressed` | `null` | Bouncy Castle FIPS KeyStore encrypted near entropy limit |
| `bcm_trx` | `unknown` | `null` | Embedded firmware container wrapping uncompressed headers with optionally compressed kernel/rootfs |
| `bdf` | `none` | `null` | Plain ASCII font metric or outline definition |
| `bdf_biosemi` | `none` | `null` | Uncompressed binary biosignal, EEG, or neuroimaging data |
| `beam` | `none` | `null` | Erlang BEAM IFF module with uncompressed chunks |
| `bgi` | `none` | `null` | Uncompressed legacy font metric, bitmap font, or BGI resource |
| `bhyve_nvram_image` | `none` | `null` | Uncompressed VM firmware NVRAM or guest save state |
| `big` | `none` | `null` | Uncompressed game resource pack, ROM, or raw PCM voice file |
| `bigbed_annotation` | `compressed` | `null` | UCSC bigBed indexed binary format using zlib-compressed data blocks |
| `bik` | `compressed` | `null` | RAD Game Tools Bink compressed video/audio stream |
| `bip39_seed_backup` | `none` | `null` | Plain-text JSON wallet or BIP39 mnemonic backup |
| `bip_binary_raster` | `none` | `null` | Uncompressed binary raster elevation or heightfield grid |
| `bit` | `none` | `null` | Xilinx FPGA uncompressed configuration bitstream |
| `bitcoin_blk_dat` | `none` | `null` | Uncompressed binary blockchain block/ledger/device dump |
| `bitcoin_testnet_blk` | `none` | `null` | Uncompressed binary blockchain block/ledger/device dump |
| `bitwarden_export` | `none` | `null` | Plain-text PEM, INI, XML, JSON, or key-profile security artifact |
| `bitwig_preset_bw` | `unknown` | `null` | Proprietary audio DAW/plugin binary format; internal compression unknown |
| `bkd` | `none` | `null` | Legacy uncompressed floppy/hard disk sector or cartridge image |
| `blend` | `none` | `null` | Uncompressed Blender .blend DNA/data blocks (compressed .blend is gzip/zstd) |
| `blf` | `compressed` | `null` | Vector BLF CAN log using zlib compression on log objects |
| `blindwrite_b5t` | `none` | `null` | Uncompressed optical disc descriptor or raw sector mastering image |
| `blindwrite_b6t` | `none` | `null` | Uncompressed optical disc descriptor or raw sector mastering image |
| `bloomberg_data` | `none` | `null` | Plain ASCII/XML financial messaging or market data exchange text |
| `bnk` | `unknown` | `null` | Pro-audio/scientific container supporting both raw and compressed chunks |
| `bootimg` | `unknown` | `null` | Firmware, forensic, or game binary container with optional or mixed compression |
| `bpg` | `compressed` | `null` | Compressed raster or document image format |
| `bplist` | `none` | `null` | Apple binary property list (bplist00), uncompressed |
| `bps` | `none` | `null` | Uncompressed console ROM image, tape snapshot, or binary ROM patch |
| `brainvision_vhdr` | `none` | `null` | Plain ASCII neuroimaging/EEG header or marker metadata |
| `brainvision_vmrk` | `none` | `null` | Plain ASCII neuroimaging/EEG header or marker metadata |
| `bsdl` | `none` | `null` | Plain ASCII EDA/automotive hardware description or simulation text |
| `bsp` | `unknown` | `null` | Game engine bundle/map supporting uncompressed and LZ4/LZMA/zlib compressed lumps |
| `btsnoop` | `none` | `null` | Uncompressed binary telecom framing or HCI/RF capture |
| `bufr` | `none` | `null` | WMO BUFR bit-packed meteorological tables without entropy compression |
| `bvh` | `none` | `null` | Plain ASCII/uncompressed 3D mesh, CAD, or motion-capture format |
| `bzip2` | `compressed` | `null` | Bzip2 Burrows-Wheeler + Huffman compressed stream |
| `bzip3_archive` | `compressed` | `null` | BZip3 BWT+LZP+arithmetic-coded compressed archive |
| `c4d` | `unknown` | `null` | Proprietary video/3D binary project; internal compression unknown |
| `cab` | `compressed` | `null` | Microsoft Cabinet archive using MSZIP/LZX/Quantum compression |
| `caf` | `unknown` | `null` | Apple Core Audio Format can wrap raw PCM or compressed AAC/ALAC/Opus audio |
| `cals` | `none` | `null` | CALS raster metadata ASCII header |
| `can_candbc_v2` | `none` | `null` | Plain ASCII/XML/INI automotive bus description or CAN log |
| `can_open_dcf` | `none` | `null` | Plain ASCII/XML/INI automotive bus description or CAN log |
| `can_open_eds` | `none` | `null` | Plain ASCII/XML/INI automotive bus description or CAN log |
| `candump_log` | `none` | `null` | Plain ASCII/XML/INI automotive bus description or CAN log |
| `canmatrix_sym` | `none` | `null` | Plain ASCII/XML/INI automotive bus description or CAN log |
| `cardano_chunk` | `none` | `null` | Uncompressed binary blockchain block/ledger/device dump |
| `cas` | `none` | `null` | Uncompressed retro disk/tape image, ROM, tracker module, or executable |
| `cassandra_sstable_toc` | `none` | `null` | Cassandra SSTable TOC plain-text component list |
| `cbfs` | `unknown` | `null` | Firmware, forensic, or game binary container with optional or mixed compression |
| `cbor` | `none` | `null` | CBOR self-describing binary data, uncompressed |
| `cdl` | `none` | `null` | Plain ASCII/XML/JSON LUT, edit decision list, or timeline project |
| `cdrdao_toc` | `none` | `null` | Plain ASCII optical disc CUE/TOC/CCD control file |
| `cdrwin_cue` | `none` | `null` | Plain ASCII optical disc CUE/TOC/CCD control file |
| `cdx` | `none` | `null` | ChemDraw binary tagged record format, uncompressed |
| `cfb` | `unknown` | `null` | MS-CFB compound binary container; streams may be uncompressed or contain CAB streams (see cfb_cab_streams) |
| `cff` | `none` | `null` | Uncompressed or lightweight bitmap/outline font or TeX DVI stream |
| `cfile` | `none` | `null` | Raw uncompressed complex float32 IQ SDR samples |
| `cgm` | `none` | `null` | Uncompressed binary vector graphics metafile or slide |
| `ch8` | `none` | `null` | Uncompressed legacy font metric, bitmap font, or BGI resource |
| `chd` | `compressed` | `null` | MAME Compressed Hunks of Data disc image |
| `chia_plot_v1` | `compressed` | `null` | Chia Proof-of-Space plot containing pseudorandom lookup tables near entropy limit |
| `chm` | `compressed` | `null` | Microsoft ITSF Compiled HTML Help using LZX compression on content sections |
| `chr` | `none` | `null` | Uncompressed legacy font metric, bitmap font, or BGI resource |
| `cif` | `none` | `null` | Plain ASCII macromolecular or crystallographic text |
| `cin` | `none` | `null` | Kodak Cineon uncompressed 10-bit film raster image |
| `cinrad` | `none` | `null` | CINRAD radar uncompressed base data binary |
| `cisco_running_config` | `none` | `null` | Plain ASCII network configuration, MIB, or text capture |
| `citygml` | `none` | `null` | Plain ASCII/XML GIS vector project or interchange file |
| `clamav_cvd` | `compressed` | `null` | ClamAV CVD header followed by gzip-compressed tar signature database |
| `claris_works_cwk` | `unknown` | `null` | Proprietary legacy office/DTP binary; internal compression unknown |
| `class` | `none` | `null` | JVM class file with uncompressed constant pool and bytecode |
| `clickhouse_bin_column` | `compressed` | `null` | ClickHouse .bin column file using LZ4/ZSTD block compression by default |
| `clk` | `none` | `null` | Uncompressed astronomy/geodesy ASCII table or ephemeris record |
| `clonecd_ccd` | `none` | `null` | Plain ASCII optical disc CUE/TOC/CCD control file |
| `cloud_init_userdata` | `none` | `null` | Plain-text XML/JSON/YAML/INI virtualization manifest or configuration |
| `clustal_alignment` | `none` | `null` | Plain ASCII/XML/JSON bioinformatics sequence, annotation, or alignment text |
| `cnt_neuroscan` | `none` | `null` | Uncompressed binary biosignal, EEG, or neuroimaging data |
| `coad_network_log` | `none` | `null` | Uncompressed binary network telemetry or packet capture |
| `coq_proof_v` | `none` | `null` | Plain ASCII/XML computer algebra notebook, worksheet, or proof script |
| `corel_presentations_shw` | `unknown` | `null` | Proprietary legacy office/DTP binary; internal compression unknown |
| `couchdb_couch_file` | `unknown` | `null` | Database storage engine format with optional/configurable block or string compression |
| `cpg` | `none` | `null` | Plain ASCII/XML GIS vector project or interchange file |
| `cpio` | `none` | `null` | POSIX cpio archive with uncompressed headers and member bytes |
| `cpm_imd` | `none` | `null` | Legacy uncompressed floppy/hard disk sector or cartridge image |
| `cpt` | `unknown` | `null` | Creative design binary format supporting optional RLE or internal compression |
| `cr2` | `compressed` | `null` | Canon CR2 camera RAW uses lossless JPEG compression on sensor data |
| `cr3` | `compressed` | `null` | Canon CR3 ISO-BMFF container with lossless-compressed RAW sensor data |
| `cram` | `compressed` | `null` | CRAM genomic alignment format using gzip/bzip2/lzma/rANS slice compression |
| `cramfs_img` | `compressed` | `null` | Linux CramFS filesystem with zlib-compressed read-only pages |
| `cranelift_clif` | `none` | `null` | Plain ASCII compiler IR, assembly, or disassembly text |
| `crl` | `none` | `null` | ASCII-armored Base64 or plain-text cryptographic key/certificate/signature |
| `crn` | `compressed` | `null` | Compressed GPU texture or Smacker video format |
| `crt_c64` | `none` | `null` | Legacy uncompressed floppy/hard disk sector or cartridge image |
| `crx` | `compressed` | `null` | Chrome CRX package header wrapping a compressed ZIP archive |
| `cryengine_chunk` | `unknown` | `null` | Game engine asset container supporting optional or per-entry compression |
| `cso` | `compressed` | `null` | Compressed ISO (CISO) zlib/LZ4 disc image |
| `csr` | `none` | `null` | ASCII-armored Base64 or plain-text cryptographic key/certificate/signature |
| `cube` | `none` | `null` | Plain ASCII/XML/JSON LUT, edit decision list, or timeline project |
| `cue` | `none` | `null` | Plain-text, XML, or JSON media playlist |
| `cuneiform_fed` | `unknown` | `null` | Cuneiform OCR binary document format; internal compression unknown |
| `cur` | `unknown` | `null` | Windows CUR cursor resource can embed uncompressed BMP/DIB bitmaps or compressed PNG frames |
| `cwls_las` | `none` | `null` | CWLS LAS well-log ASCII text |
| `cxd` | `unknown` | `null` | Proprietary industrial PLC/SCADA binary project; internal compression unknown |
| `cxp` | `unknown` | `null` | Proprietary industrial PLC/SCADA binary project; internal compression unknown |
| `daa` | `compressed` | `null` | PowerISO Direct-Access-Archive compressed disc image |
| `dalvik_oat` | `none` | `null` | Uncompressed serialized compiler module, bytecode cache, or AOT binary |
| `dalvik_odex` | `none` | `null` | Uncompressed serialized compiler module, bytecode cache, or AOT binary |
| `dalvik_vdex` | `none` | `null` | Uncompressed serialized compiler module, bytecode cache, or AOT binary |
| `dar` | `unknown` | `null` | DAR archive supports per-file compression or uncompressed storage |
| `dbc` | `none` | `null` | Plain ASCII EDA/automotive hardware description or simulation text |
| `dds` | `unknown` | `null` | GPU texture container supporting both raw pixel formats and BC/ETC/ASTC/Zstd compression |
| `deb` | `compressed` | `null` | Debian ar package whose payload is dominated by compressed control.tar and data.tar members |
| `def_layout` | `none` | `null` | Plain ASCII/XML EDA hardware layout or timing specification |
| `der` | `none` | `null` | ASN.1 DER uncompressed binary encoding |
| `dex` | `none` | `null` | Android Dalvik Executable uncompressed bytecode and metadata tables |
| `dfu` | `none` | `null` | STMicroelectronics DfuSe firmware wrapping raw flash blocks |
| `dgn` | `none` | `null` | Bentley MicroStation DGN uncompressed binary CAD design |
| `dicom` | `unknown` | `null` | DICOM medical image supports uncompressed pixels and JPEG/JPEG2000/RLE transfer syntaxes |
| `dim` | `none` | `null` | Legacy uncompressed floppy/hard disk sector or cartridge image |
| `discjuggler_cdi` | `none` | `null` | Uncompressed optical disc descriptor or raw sector mastering image |
| `djvu` | `compressed` | `null` | Compressed raster or document image format |
| `dlink_fw` | `unknown` | `null` | Embedded firmware container wrapping uncompressed headers with optionally compressed kernel/rootfs |
| `dls` | `none` | `null` | Downloadable Sounds RIFF bank with uncompressed PCM wave pool |
| `dmg` | `unknown` | `null` | Apple UDIF DMG supports raw uncompressed blocks as well as zlib/bzip2/lzfse chunks |
| `dmp` | `none` | `null` | Windows Minidump MDMP uncompressed memory/thread streams |
| `dmr_capture` | `unknown` | `null` | Digital voice/trunked radio capture mixing framing headers with low-rate vocoder frames |
| `dng` | `unknown` | `null` | Adobe DNG TIFF-based RAW supports uncompressed and lossless JPEG-compressed tiles |
| `docker_image_manifest_v2` | `none` | `null` | Plain-text XML/JSON/YAML/INI virtualization manifest or configuration |
| `dogecoin_blk_dat` | `none` | `null` | Uncompressed binary blockchain block/ledger/device dump |
| `dorade` | `unknown` | `null` | Sensor/radar/seismic format supporting raw or Steim/RLE/proprietary compression |
| `dotnet_cil_text` | `none` | `null` | Plain ASCII compiler IR, assembly, or disassembly text |
| `dpx` | `none` | `null` | SMPTE DPX uncompressed digital cinema raster image |
| `drc` | `compressed` | `null` | Dirac wavelet-compressed video bitstream |
| `dreamcast_gdi` | `none` | `null` | Plain ASCII disc track layout sheet |
| `dsk` | `none` | `null` | Uncompressed retro disk/tape image, ROM, tracker module, or executable |
| `dsk_cpc` | `none` | `null` | Legacy uncompressed floppy/hard disk sector or cartridge image |
| `dstar_voice` | `unknown` | `null` | Digital voice/trunked radio capture mixing framing headers with low-rate vocoder frames |
| `dtb` | `none` | `null` | Flattened Devicetree Blob, uncompressed binary |
| `dted_elevation` | `none` | `null` | Uncompressed binary raster elevation or heightfield grid |
| `dts` | `compressed` | `null` | DTS Coherent Acoustics compressed audio bitstream |
| `duckdb` | `unknown` | `null` | DuckDB storage file uses mixed lightweight encodings and optional Zstd/LZ4 compression |
| `dvd_bup` | `none` | `null` | DVD-Video IFO/BUP uncompressed binary navigation metadata |
| `dvi` | `none` | `null` | Uncompressed or lightweight bitmap/outline font or TeX DVI stream |
| `dwf` | `unknown` | `null` | Autodesk DWF may be uncompressed ASCII/binary or ZIP-packaged |
| `dwg` | `unknown` | `null` | AutoCAD DWG uses uncompressed sections in legacy versions and LZ77 compression in R13+ |
| `dxf_bin` | `none` | `null` | AutoCAD Binary DXF uncompressed tagged records |
| `e00` | `none` | `null` | Esri ARC/INFO Export ASCII interchange text |
| `e00_cov` | `none` | `null` | Plain ASCII/XML GIS vector project or interchange file |
| `e57` | `none` | `null` | ASTM E57 uncompressed 3D point cloud binary + XML trailer |
| `eac3` | `compressed` | `null` | Compressed elementary video or audio bitstream |
| `ebics_request` | `none` | `null` | Plain ASCII/XML financial messaging or market data exchange text |
| `ecm` | `none` | `null` | ECM error-code-stripped raw disc sector image without entropy compression |
| `ecw_compressed` | `compressed` | `null` | ERDAS ECW wavelet-compressed geospatial imagery |
| `edf` | `none` | `null` | European Data Format uncompressed 16-bit biosignal binary |
| `edif` | `none` | `null` | Plain ASCII EDA/automotive hardware description or simulation text |
| `edifact` | `none` | `null` | Plain ASCII/MIME contact, calendar, financial, or interchange text |
| `edl` | `none` | `null` | Plain ASCII/XML/JSON LUT, edit decision list, or timeline project |
| `eds` | `none` | `null` | Plain ASCII/XML industrial device or CNC specification |
| `eeglab_set` | `none` | `null` | Plain ASCII neuroimaging/EEG header or marker metadata |
| `electrum_wallet_v1` | `none` | `null` | Plain-text JSON wallet or BIP39 mnemonic backup |
| `elf` | `none` | `null` | ELF executable/shared object with uncompressed code and data segments |
| `elixir_beam_chunk` | `none` | `null` | Uncompressed serialized compiler module, bytecode cache, or AOT binary |
| `embl_flat_file` | `none` | `null` | Plain ASCII/XML/JSON bioinformatics sequence, annotation, or alignment text |
| `emf` | `none` | `null` | Uncompressed binary vector graphics metafile or slide |
| `envi` | `none` | `null` | ENVI remote sensing ASCII header |
| `eot` | `unknown` | `null` | Embedded OpenType supports both raw SFNT and MTX-compressed fonts |
| `eps_bin` | `none` | `null` | Uncompressed binary vector graphics metafile or slide |
| `erdas_imagine_raw` | `unknown` | `null` | Geospatial raster format supporting both raw and compressed tile/row storage |
| `esp32_img` | `none` | `null` | Uncompressed embedded bootloader or flash firmware image |
| `esri_ascii_grid` | `none` | `null` | Plain ASCII/XML geospatial raster grid or metadata |
| `etcd_wal_segment` | `none` | `null` | Uncompressed database engine page store or write-ahead log |
| `ethereum_keystore_v3` | `none` | `null` | Plain-text JSON wallet or BIP39 mnemonic backup |
| `etherpeek_v7` | `none` | `null` | Uncompressed binary network telemetry or packet capture |
| `evtx` | `none` | `null` | Windows EVTX event log storing uncompressed binary XML chunks |
| `ewf` | `compressed` | `null` | EnCase Expert Witness Format EWF storing zlib-compressed disk chunks |
| `excellon_drl` | `none` | `null` | Plain ASCII/XML EDA hardware layout or timing specification |
| `exr` | `unknown` | `null` | Image container supporting both uncompressed and compressed pixel representations |
| `facturx_invoice` | `none` | `null` | Plain ASCII/XML financial messaging or market data exchange text |
| `fb2` | `none` | `null` | FictionBook 2.0 XML e-book text |
| `fbx` | `unknown` | `null` | Autodesk FBX binary nodes may contain zlib-compressed array properties |
| `fcp` | `unknown` | `null` | Proprietary video/3D binary project; internal compression unknown |
| `fcpxml` | `none` | `null` | Plain ASCII/XML/JSON LUT, edit decision list, or timeline project |
| `fcs` | `none` | `null` | Flow Cytometry Standard ASCII header + uncompressed binary event records |
| `fh` | `unknown` | `null` | Creative design binary format supporting optional RLE or internal compression |
| `fibex_xml` | `none` | `null` | Plain ASCII/XML/INI automotive bus description or CAN log |
| `fig` | `none` | `null` | Plain ASCII vector drawing or IGES CAD text |
| `figma` | `compressed` | `null` | Figma .fig binary wraps zlib/zstd-compressed kiwi scene data |
| `fints_message` | `none` | `null` | Plain ASCII/XML financial messaging or market data exchange text |
| `finvoice_xml` | `none` | `null` | Plain ASCII/XML financial messaging or market data exchange text |
| `firebird_fdb` | `none` | `null` | Uncompressed database engine page store or write-ahead log |
| `fits` | `none` | `null` | FITS astronomical image with ASCII headers and uncompressed raster array |
| `fix_protocol` | `none` | `null` | Plain ASCII/XML financial messaging or market data exchange text |
| `flac` | `compressed` | `null` | Xiph FLAC lossless entropy-coded audio frames |
| `flc` | `compressed` | `null` | Compressed image or delta/RLE animation format |
| `fli` | `compressed` | `null` | Compressed image or delta/RLE animation format |
| `flif` | `compressed` | `null` | Compressed image or delta/RLE animation format |
| `flv` | `compressed` | `null` | Flash Video container wrapping compressed video and audio streams |
| `fnt` | `none` | `null` | Uncompressed or lightweight bitmap/outline font or TeX DVI stream |
| `fpa` | `unknown` | `null` | Sensor/radar/seismic format supporting raw or Steim/RLE/proprietary compression |
| `fpml_financial` | `none` | `null` | Plain ASCII/XML financial messaging or market data exchange text |
| `freebsd_minidump` | `none` | `null` | Uncompressed OS kernel or process crash dump |
| `freesurfer_surf` | `none` | `null` | Uncompressed binary biosignal, EEG, or neuroimaging data |
| `fsdb` | `compressed` | `null` | Synopsys/Novas FSDB waveform database using proprietary signal compression |
| `fxb` | `unknown` | `null` | Pro-audio/scientific container supporting both raw and compressed chunks |
| `fxp` | `unknown` | `null` | Pro-audio/scientific container supporting both raw and compressed chunks |
| `gamecube_gcm_raw` | `none` | `null` | Uncompressed retro console ROM, memory card, or raw/scrubbed disc image |
| `gamecube_iso_gcm` | `none` | `null` | Uncompressed retro console ROM, memory card, or raw/scrubbed disc image |
| `gamejack_xmd` | `none` | `null` | Uncompressed optical disc descriptor or raw sector mastering image |
| `gamess` | `none` | `null` | Plain ASCII/XML physics, chemistry, or spectroscopy file |
| `gap_groups_script` | `none` | `null` | Plain ASCII/XML computer algebra notebook, worksheet, or proof script |
| `gaussian` | `none` | `null` | Plain ASCII/XML physics, chemistry, or spectroscopy file |
| `gb` | `none` | `null` | Uncompressed console ROM image, tape snapshot, or binary ROM patch |
| `gba` | `none` | `null` | Uncompressed console ROM image, tape snapshot, or binary ROM patch |
| `gbs` | `none` | `null` | Game Boy Sound uncompressed Z80 chiptune program |
| `gdal_vrt_xml` | `none` | `null` | Plain ASCII/XML geospatial raster grid or metadata |
| `gdsii` | `none` | `null` | GDSII uncompressed binary IC layout stream |
| `gear_mastering_p01` | `none` | `null` | Uncompressed optical disc descriptor or raw sector mastering image |
| `gedcom` | `none` | `null` | Plain ASCII/MIME contact, calendar, financial, or interchange text |
| `gen` | `none` | `null` | Uncompressed game resource pack, ROM, or raw PCM voice file |
| `genbank_xml` | `none` | `null` | Plain ASCII/XML/JSON bioinformatics sequence, annotation, or alignment text |
| `geogebra_ggb_xml` | `none` | `null` | Plain ASCII/XML computer algebra notebook, worksheet, or proof script |
| `gerber_x2` | `none` | `null` | Plain ASCII/XML EDA hardware layout or timing specification |
| `gf` | `none` | `null` | Uncompressed legacy font metric, bitmap font, or BGI resource |
| `gff3_annotation` | `none` | `null` | Plain ASCII/XML/JSON bioinformatics sequence, annotation, or alignment text |
| `gguf` | `none` | `null` | GGUF LLM model with raw/quantized uncompressed tensor weights |
| `ghdl_ghw` | `none` | `null` | GHDL uncompressed binary simulation waveform |
| `gif` | `compressed` | `null` | GIF87a/GIF89a LZW-compressed raster image stream |
| `gig` | `none` | `null` | GigaSampler RIFF bank storing uncompressed PCM samples |
| `gimple_dump` | `none` | `null` | Plain ASCII compiler IR, assembly, or disassembly text |
| `glb` | `unknown` | `null` | Binary glTF 2.0 container may mix raw vertex buffers with compressed textures or Draco meshes |
| `gml` | `none` | `null` | Plain ASCII/XML GIS vector project or interchange file |
| `gnucash_xml` | `none` | `null` | Plain ASCII/XML financial messaging or market data exchange text |
| `gnuradio_grc` | `none` | `null` | Plain-text APRS, Kismet log, or GNU Radio YAML flowgraph |
| `godot_resource` | `none` | `null` | Plain-text YAML/INI/VMT game engine scene or material definition |
| `godot_scene` | `none` | `null` | Plain-text YAML/INI/VMT game engine scene or material definition |
| `gpkg` | `unknown` | `null` | OGC GeoPackage over SQLite3; may store uncompressed vector tables or compressed raster tiles |
| `gpx_trk` | `none` | `null` | Plain ASCII/XML GIS vector project or interchange file |
| `graal_truffle_cache` | `none` | `null` | Uncompressed serialized compiler module, bytecode cache, or AOT binary |
| `grass_gis_raster` | `unknown` | `null` | Geospatial raster format supporting both raw and compressed tile/row storage |
| `grib` | `unknown` | `null` | Scientific container supporting both uncompressed arrays and deflate/szip/JPEG2000 filters |
| `grp` | `none` | `null` | Uncompressed game resource pack, ROM, or raw PCM voice file |
| `gsd` | `none` | `null` | Plain ASCII/XML industrial device or CNC specification |
| `gtf2_annotation` | `none` | `null` | Plain ASCII/XML/JSON bioinformatics sequence, annotation, or alignment text |
| `gxt` | `unknown` | `null` | Binary geospatial/game table; internal compression unknown |
| `gzip` | `compressed` | `null` | RFC 1952 DEFLATE compressed stream (includes tar.gz/svgz) |
| `h264` | `compressed` | `null` | Compressed elementary video or audio bitstream |
| `h265` | `compressed` | `null` | Compressed elementary video or audio bitstream |
| `hdf4` | `unknown` | `null` | Scientific container supporting both uncompressed arrays and deflate/szip/JPEG2000 filters |
| `hdf5` | `unknown` | `null` | Scientific container supporting both uncompressed arrays and deflate/szip/JPEG2000 filters |
| `hdi` | `none` | `null` | Legacy uncompressed floppy/hard disk sector or cartridge image |
| `hdlc_stream` | `none` | `null` | Uncompressed binary telecom framing or HCI/RF capture |
| `hdr` | `unknown` | `null` | Legacy raster format supporting both raw uncompressed and RLE-encoded scanlines |
| `heic` | `compressed` | `null` | ISO-BMFF HEVC-compressed still/sequence image |
| `heif` | `compressed` | `null` | ISO-BMFF HEIF-compressed image container |
| `het` | `unknown` | `null` | Hercules Emulated Tape supports uncompressed, zlib, and bzip2 tape blocks |
| `hfv` | `none` | `null` | Uncompressed retro disk/tape image, ROM, tracker module, or executable |
| `hlp` | `unknown` | `null` | Windows HLP binary supports optional LZ77 phrase compression |
| `hpux_crash_dump` | `none` | `null` | Uncompressed OS kernel or process crash dump |
| `hve` | `none` | `null` | Windows Registry hive binary storing uncompressed cell bins |
| `icns` | `unknown` | `null` | Image container supporting both uncompressed and compressed pixel representations |
| `ico` | `unknown` | `null` | Windows ICO resource can embed uncompressed BMP/DIB bitmaps or compressed PNG frames |
| `ics` | `none` | `null` | Plain ASCII/MIME contact, calendar, financial, or interchange text |
| `idrisi_raster_doc` | `none` | `null` | Plain ASCII/XML geospatial raster grid or metadata |
| `idx` | `none` | `null` | Plain-text or XML subtitle/index file |
| `iges` | `none` | `null` | Plain ASCII vector drawing or IGES CAD text |
| `ilbm` | `unknown` | `null` | Legacy raster format supporting both raw uncompressed and RLE-encoded scanlines |
| `infinity_ward_ff` | `compressed` | `null` | Call of Duty FastFile zlib-compressed asset stream |
| `intel_conf` | `none` | `null` | Uncompressed embedded bootloader or flash firmware image |
| `internet_archive_arc` | `unknown` | `null` | Internet Archive ARC container records may be uncompressed or gzip-compressed |
| `ipc2581` | `none` | `null` | Plain ASCII/XML EDA hardware layout or timing specification |
| `ipf` | `unknown` | `null` | SPS IPF preservation image combines uncompressed headers with zlib-compressed track chunks |
| `ipfix_stream` | `none` | `null` | Uncompressed binary network telemetry or packet capture |
| `ips` | `none` | `null` | Uncompressed console ROM image, tape snapshot, or binary ROM patch |
| `iris` | `unknown` | `null` | Sensor/radar/seismic format supporting raw or Steim/RLE/proprietary compression |
| `isc` | `compressed` | `null` | InstallShield compressed cabinet archive |
| `iso` | `mixed` | `null` | ISO 9660 disc image mixing uncompressed directory structures with arbitrary member payloads |
| `iso20022_camt053` | `none` | `null` | Plain ASCII/XML financial messaging or market data exchange text |
| `iso20022_pain001` | `none` | `null` | Plain ASCII/XML financial messaging or market data exchange text |
| `isz` | `compressed` | `null` | UltraISO compressed ISO disc image |
| `it` | `unknown` | `null` | Impulse Tracker module supports uncompressed PCM and IT214/215 compressed samples |
| `itb` | `unknown` | `null` | Embedded firmware container wrapping uncompressed headers with optionally compressed kernel/rootfs |
| `ivf` | `compressed` | `null` | IVF frame wrapper for VP8/VP9/AV1 compressed video bitstreams |
| `jcamp` | `none` | `null` | Plain ASCII/XML physics, chemistry, or spectroscopy file |
| `jed` | `none` | `null` | Plain ASCII EDA/automotive hardware description or simulation text |
| `jks` | `unknown` | `null` | Java KeyStore mixing encrypted private keys with unencrypted certificate entries |
| `jlink_hex` | `none` | `null` | Plain ASCII hexadecimal or flasher script firmware format |
| `jmod` | `unknown` | `null` | Java JMOD module package wrapping class/native payloads |
| `jp2` | `compressed` | `null` | Compressed raster or document image format |
| `jpeg` | `compressed` | `null` | ISO/IEC 10918-1 JPEG DCT + Huffman/arithmetic entropy-coded image |
| `jspf` | `none` | `null` | Plain-text, XML, or JSON media playlist |
| `juniper_set_config` | `none` | `null` | Plain ASCII network configuration, MIB, or text capture |
| `jxl` | `compressed` | `null` | Compressed image or delta/RLE animation format |
| `kbx` | `none` | `null` | GnuPG Keybox uncompressed binary key store |
| `kdb` | `compressed` | `null` | KeePass 1.x encrypted binary database near entropy limit |
| `kdbx` | `compressed` | `null` | KeePass 2.x encrypted and gzip-compressed database |
| `keepassx_xml` | `none` | `null` | Plain-text PEM, INI, XML, JSON, or key-profile security artifact |
| `kismet_log` | `none` | `null` | Plain-text APRS, Kismet log, or GNU Radio YAML flowgraph |
| `korg_ksc_script` | `none` | `null` | Plain-text/XML audio production script or project definition |
| `ksd` | `unknown` | `null` | Pro-audio/scientific container supporting both raw and compressed chunks |
| `ktx` | `unknown` | `null` | GPU texture container supporting both raw pixel formats and BC/ETC/ASTC/Zstd compression |
| `ktx2` | `unknown` | `null` | GPU texture container supporting both raw pixel formats and BC/ETC/ASTC/Zstd compression |
| `kvaser_memorator_kme` | `none` | `null` | Uncompressed binary automotive CAN log or ASAM MDF 2/3 measurement file |
| `landxml` | `none` | `null` | Plain ASCII/XML GIS vector project or interchange file |
| `las` | `none` | `null` | ASPRS LAS uncompressed binary LiDAR point cloud |
| `ldf` | `none` | `null` | Plain ASCII EDA/automotive hardware description or simulation text |
| `ldif` | `none` | `null` | Plain ASCII/MIME contact, calendar, financial, or interchange text |
| `ledger_backup_apdu` | `none` | `null` | Uncompressed binary blockchain block/ledger/device dump |
| `lef` | `none` | `null` | Plain ASCII/XML EDA hardware layout or timing specification |
| `leveldb_log` | `none` | `null` | Uncompressed database engine page store or write-ahead log |
| `lha` | `compressed` | `null` | Compressed archive or framing stream |
| `liberty_timing` | `none` | `null` | Plain ASCII/XML EDA hardware layout or timing specification |
| `lin_protocol_cfg` | `none` | `null` | Plain ASCII/XML/INI automotive bus description or CAN log |
| `linux_vmcore_elf_note` | `none` | `null` | Plain-text OS crash report, panic log, or core metadata |
| `lit` | `compressed` | `null` | Microsoft Reader .lit e-book using LZX compression |
| `litecoin_blk_dat` | `none` | `null` | Uncompressed binary blockchain block/ledger/device dump |
| `llvm_mir_yaml` | `none` | `null` | Plain ASCII compiler IR, assembly, or disassembly text |
| `lmdb_data_mdb` | `none` | `null` | Uncompressed database engine page store or write-ahead log |
| `lnk` | `none` | `null` | Microsoft Shell Link binary structure, uncompressed |
| `lnx` | `none` | `null` | Uncompressed retro disk/tape image, ROM, tracker module, or executable |
| `loc` | `none` | `null` | Plain ASCII/XML/JSON CAD, WebAssembly text, or GNSS/GIS exchange format |
| `logic_pro_project_legacy` | `unknown` | `null` | Proprietary audio DAW/plugin binary format; internal compression unknown |
| `look` | `none` | `null` | Plain ASCII/XML/JSON LUT, edit decision list, or timeline project |
| `lotus_123_wk1` | `none` | `null` | Uncompressed legacy spreadsheet/word-processor binary or manifest |
| `lotus_123_wk4` | `none` | `null` | Uncompressed legacy spreadsheet/word-processor binary or manifest |
| `lotus_word_pro` | `unknown` | `null` | Proprietary legacy office/DTP binary; internal compression unknown |
| `lrc` | `none` | `null` | Plain-text or XML subtitle/index file |
| `luac` | `none` | `null` | Compiled Lua bytecode chunk, uncompressed |
| `lwo` | `none` | `null` | Uncompressed 3D chunked binary mesh format |
| `lz` | `compressed` | `null` | lzip LZMA-compressed stream |
| `lz4` | `compressed` | `null` | Compressed archive or framing stream |
| `lzo` | `compressed` | `null` | Compressed archive or framing stream |
| `m2ts` | `compressed` | `null` | BDAV MPEG-2 Transport Stream carrying compressed Blu-ray A/V |
| `m3u` | `none` | `null` | Plain-text, XML, or JSON media playlist |
| `m4a` | `compressed` | `null` | ISO-BMFF MPEG-4 compressed audio (AAC/ALAC) |
| `m4b` | `compressed` | `null` | ISO-BMFF compressed audiobook stream |
| `macho` | `none` | `null` | Mach-O / Universal binary with uncompressed code and data segments |
| `macos_panic_report` | `none` | `null` | Plain-text OS crash report, panic log, or core metadata |
| `manifest` | `none` | `null` | Java JAR MANIFEST.MF plain ASCII metadata |
| `maple_worksheet_mw` | `none` | `null` | Plain ASCII/XML computer algebra notebook, worksheet, or proof script |
| `mat5` | `unknown` | `null` | Scientific container supporting both uncompressed arrays and deflate/szip/JPEG2000 filters |
| `mathcad_xmcd` | `none` | `null` | Plain ASCII/XML computer algebra notebook, worksheet, or proof script |
| `mathematica_notebook` | `none` | `null` | Plain ASCII/XML computer algebra notebook, worksheet, or proof script |
| `maxima_wxmx_manifest` | `none` | `null` | Plain ASCII/XML computer algebra notebook, worksheet, or proof script |
| `mca` | `none` | `null` | Plain ASCII/XML physics, chemistry, or spectroscopy file |
| `mcap` | `unknown` | `null` | Robotics/firmware container supporting optional LZ4/Zstd/bz2/gzip/LZF compression |
| `mcl` | `unknown` | `null` | Sensor/radar/seismic format supporting raw or Steim/RLE/proprietary compression |
| `mdb` | `none` | `null` | Microsoft Access Jet uncompressed page database |
| `mdf` | `unknown` | `null` | ASAM MDF4 measurement file supports uncompressed and zlib-compressed data blocks |
| `mdi` | `compressed` | `null` | Compressed raster or document image format |
| `med` | `none` | `null` | Uncompressed retro disk/tape image, ROM, tracker module, or executable |
| `mer` | `unknown` | `null` | Proprietary industrial PLC/SCADA binary project; internal compression unknown |
| `mgf` | `none` | `null` | Plain ASCII/XML physics, chemistry, or spectroscopy file |
| `mhtml` | `none` | `null` | Plain ASCII/MIME contact, calendar, financial, or interchange text |
| `micromed_trc` | `none` | `null` | Uncompressed binary biosignal, EEG, or neuroimaging data |
| `microsoft_works_wps` | `none` | `null` | Uncompressed legacy spreadsheet/word-processor binary or manifest |
| `mid` | `none` | `null` | Standard MIDI File uncompressed event tracks |
| `mif` | `none` | `null` | Plain ASCII/XML/JSON CAD, WebAssembly text, or GNSS/GIS exchange format |
| `minisig` | `none` | `null` | ASCII-armored Base64 or plain-text cryptographic key/certificate/signature |
| `minitab_mtw` | `unknown` | `null` | Statistical/math binary serialization supporting optional compression |
| `mir_rust_dump` | `none` | `null` | Plain ASCII compiler IR, assembly, or disassembly text |
| `mkv` | `compressed` | `null` | Matroska EBML container carrying compressed video/audio streams |
| `mlp` | `compressed` | `null` | Compressed elementary video or audio bitstream |
| `mng` | `compressed` | `null` | MNG animated image stream using zlib-compressed PNG/JNG frames |
| `mo` | `none` | `null` | GNU gettext compiled message catalog, uncompressed |
| `mobi` | `compressed` | `null` | Mobipocket/PalmDOC e-book using PalmDOC LZ77 or Huff/CDIC compression |
| `mod` | `none` | `null` | ProTracker MOD module with uncompressed 8-bit PCM samples |
| `mol2` | `none` | `null` | Tripos MOL2 molecular structure ASCII text |
| `monero_block_cache` | `none` | `null` | Uncompressed binary blockchain block/ledger/device dump |
| `mov` | `compressed` | `null` | QuickTime ISO-BMFF container carrying compressed media streams |
| `mp3` | `compressed` | `null` | MPEG-1/2 Audio Layer III Huffman-coded bitstream |
| `mp4` | `compressed` | `null` | ISO-BMFF MP4 container carrying compressed audio/video streams |
| `mpt1327` | `none` | `null` | Uncompressed binary telecom framing or HCI/RF capture |
| `mrc` | `none` | `null` | Uncompressed binary scientific vector, density map, or trace data |
| `mseed` | `unknown` | `null` | Sensor/radar/seismic format supporting raw or Steim/RLE/proprietary compression |
| `msx_rom_cas` | `none` | `null` | Uncompressed retro console ROM, memory card, or raw/scrubbed disc image |
| `mt940_statement` | `none` | `null` | Plain ASCII/XML financial messaging or market data exchange text |
| `mus` | `none` | `null` | Uncompressed retro disk/tape image, ROM, tracker module, or executable |
| `mwp` | `unknown` | `null` | Proprietary industrial PLC/SCADA binary project; internal compression unknown |
| `mxf` | `unknown` | `null` | SMPTE MXF container can wrap uncompressed PCM/YUV or compressed essence streams |
| `mysql_innodb_ibd` | `unknown` | `null` | Database storage engine format with optional/configurable block or string compression |
| `mzml` | `unknown` | `null` | mzML XML may contain zlib-compressed Base64 binary spectral peak arrays |
| `mzxml` | `unknown` | `null` | mzXML may contain zlib-compressed Base64 peak arrays |
| `n64` | `none` | `null` | Uncompressed console ROM image, tape snapshot, or binary ROM patch |
| `nds` | `none` | `null` | Uncompressed console ROM image, tape snapshot, or binary ROM patch |
| `nef` | `unknown` | `null` | Nikon NEF camera RAW supports uncompressed, lossless, and lossy compression |
| `neo4j_store_db` | `none` | `null` | Uncompressed database engine page store or write-ahead log |
| `neogeo_pocket_ngp` | `none` | `null` | Uncompressed retro console ROM, memory card, or raw/scrubbed disc image |
| `nero_nrg2` | `none` | `null` | Uncompressed optical disc descriptor or raw sector mastering image |
| `nes` | `none` | `null` | Uncompressed console ROM image, tape snapshot, or binary ROM patch |
| `netbsd_core_dump` | `none` | `null` | Uncompressed OS kernel or process crash dump |
| `netcdf` | `unknown` | `null` | Scientific container supporting both uncompressed arrays and deflate/szip/JPEG2000 filters |
| `netgear_fw` | `unknown` | `null` | Embedded firmware container wrapping uncompressed headers with optionally compressed kernel/rootfs |
| `netmon_2_capture` | `none` | `null` | Uncompressed binary network telemetry or packet capture |
| `newick_tree_file` | `none` | `null` | Plain ASCII/XML/JSON bioinformatics sequence, annotation, or alignment text |
| `nexrad` | `compressed` | `null` | NEXRAD Level II archive containing bzip2-compressed radial blocks |
| `nexus` | `none` | `null` | Plain ASCII/XML physics, chemistry, or spectroscopy file |
| `nexus_phylogenetic` | `none` | `null` | Plain ASCII/XML/JSON bioinformatics sequence, annotation, or alignment text |
| `nfd` | `none` | `null` | Legacy uncompressed floppy/hard disk sector or cartridge image |
| `ni_tdms` | `none` | `null` | Uncompressed binary biosignal, EEG, or neuroimaging data |
| `nifti2` | `none` | `null` | Uncompressed binary biosignal, EEG, or neuroimaging data |
| `nii` | `none` | `null` | NIfTI-1 uncompressed neuroimaging volume (gzipped variant is gzip) |
| `nintendo_yaz0` | `compressed` | `null` | Nintendo Yaz0 LZ77-compressed data stream |
| `nitf` | `unknown` | `null` | Image container supporting both uncompressed and compressed pixel representations |
| `nki` | `unknown` | `null` | Pro-audio/scientific container supporting both raw and compressed chunks |
| `nmredata` | `none` | `null` | Plain ASCII/XML physics, chemistry, or spectroscopy file |
| `novatel_gps` | `none` | `null` | NovAtel OEM uncompressed binary GNSS logs |
| `npy` | `none` | `null` | NumPy .npy array header + raw uncompressed dense binary buffer |
| `nrg` | `none` | `null` | Nero NRG raw optical disc sector image |
| `nsf` | `none` | `null` | NES Sound Format uncompressed 6502 chiptune program |
| `nsp` | `unknown` | `null` | Nintendo Switch PFS0 container wrapping encrypted/compressed NCA partitions |
| `nut` | `unknown` | `null` | NUT multimedia container can hold raw PCM/YUV or compressed streams |
| `nvidia_ptx` | `none` | `null` | NVIDIA PTX plain ASCII GPU assembly source |
| `oasis` | `unknown` | `null` | SEMI P39 OASIS IC layout supports uncompressed records and CBLOCK compression |
| `oci_image_manifest` | `none` | `null` | Plain-text XML/JSON/YAML/INI virtualization manifest or configuration |
| `odb_step` | `none` | `null` | Plain ASCII/XML EDA hardware layout or timing specification |
| `oem` | `none` | `null` | Uncompressed astronomy/geodesy ASCII table or ephemeris record |
| `off` | `none` | `null` | Plain ASCII/uncompressed 3D mesh, CAD, or motion-capture format |
| `ofx` | `none` | `null` | Plain ASCII/MIME contact, calendar, financial, or interchange text |
| `ogg` | `compressed` | `null` | RFC 3533 Ogg container wrapping Vorbis/Opus/Theora/Speex compressed streams |
| `ogre3d_mesh` | `none` | `null` | Uncompressed compiled 3D game mesh binary |
| `olympus_orf` | `unknown` | `null` | Olympus ORF camera RAW supports uncompressed and lossless-compressed frames |
| `onnx` | `none` | `null` | ONNX Protobuf model graph with uncompressed float/int tensor weights |
| `openvms_crash_dump` | `none` | `null` | Uncompressed OS kernel or process crash dump |
| `openvpn_conf` | `none` | `null` | Plain-text PEM, INI, XML, JSON, or key-profile security artifact |
| `openwrt_trx` | `unknown` | `null` | Embedded firmware container wrapping uncompressed headers with optionally compressed kernel/rootfs |
| `orc` | `unknown` | `null` | Apache ORC columnar file supports NONE, ZLIB, SNAPPY, LZO, LZ4, and ZSTD |
| `orca` | `none` | `null` | Plain ASCII/XML physics, chemistry, or spectroscopy file |
| `osm` | `none` | `null` | Plain ASCII/XML/JSON CAD, WebAssembly text, or GNSS/GIS exchange format |
| `otf` | `none` | `null` | OpenType SFNT font with uncompressed CFF or TrueType tables |
| `otio` | `none` | `null` | Plain ASCII/XML/JSON LUT, edit decision list, or timeline project |
| `ova` | `mixed` | `null` | DMTF OVA tar archive bundling OVF XML descriptors and virtual disk images |
| `ovf_envelope` | `none` | `null` | Plain-text XML/JSON/YAML/INI virtualization manifest or configuration |
| `pack200` | `compressed` | `null` | Java Pack200 entropy-coded/gzipped archive |
| `padus_cdi_v3` | `none` | `null` | Uncompressed optical disc descriptor or raw sector mastering image |
| `pak` | `none` | `null` | Uncompressed game resource pack, ROM, or raw PCM voice file |
| `pam` | `none` | `null` | Netpbm/XPM uncompressed bitmap or ASCII pixmap |
| `panasonic_rw2` | `unknown` | `null` | Panasonic RW2 camera RAW; compression depends on camera model |
| `parallels_pvs_config` | `none` | `null` | Plain-text XML/JSON/YAML/INI virtualization manifest or configuration |
| `pari_gp_script` | `none` | `null` | Plain ASCII/XML computer algebra notebook, worksheet, or proof script |
| `parquet` | `unknown` | `null` | Apache Parquet columnar pages support uncompressed as well as Snappy/Gzip/Zstd codecs |
| `pat` | `unknown` | `null` | Creative design binary format supporting optional RLE or internal compression |
| `pbf` | `compressed` | `null` | OpenStreetMap PBF protobuf blobs compressed with zlib by default |
| `pbm` | `none` | `null` | Netpbm/XPM uncompressed bitmap or ASCII pixmap |
| `pcap` | `none` | `null` | libpcap packet capture storing uncompressed packet records |
| `pcapng` | `none` | `null` | PCAPNG capture storing uncompressed section and packet blocks |
| `pcd` | `unknown` | `null` | Robotics/firmware container supporting optional LZ4/Zstd/bz2/gzip/LZF compression |
| `pcf` | `none` | `null` | X11 PCF uncompressed bitmap font (compressed variant is gzip) |
| `pcg` | `none` | `null` | KORG synthesizer patch binary, uncompressed |
| `pcidsk_database` | `unknown` | `null` | Geospatial raster format supporting both raw and compressed tile/row storage |
| `pck` | `none` | `null` | Uncompressed game resource pack, ROM, or raw PCM voice file |
| `pcu` | `none` | `null` | Plain ASCII/XML industrial device or CNC specification |
| `pcx` | `compressed` | `null` | PCX RLE-encoded raster image |
| `pdb` | `none` | `null` | Plain ASCII macromolecular or crystallographic text |
| `pdf` | `unknown` | `null` | ISO 32000-1 PDF stream compression depends on per-object filters (/FlateDecode, /DCTDecode, etc.) |
| `pe` | `unknown` | `pe_overlay` | PE/COFF executable payload derived from pe_overlay (none without overlay, mixed with overlay); fallback unknown |
| `pea` | `compressed` | `null` | Compressed archive or framing stream |
| `peak_can_trc` | `none` | `null` | Plain ASCII/XML/INI automotive bus description or CAN log |
| `pem` | `none` | `null` | ASCII-armored Base64 or plain-text cryptographic key/certificate/signature |
| `pf` | `unknown` | `null` | Windows Prefetch covers both Xpress-Huffman compressed (MAM\x04) and uncompressed (SCCA) variants |
| `pfa` | `none` | `null` | Plain ASCII font metric or outline definition |
| `pfb` | `unknown` | `null` | PostScript Type 1 PFB mixes ASCII header with eexec-encrypted charstrings |
| `pfm` | `none` | `null` | Uncompressed legacy font metric, bitmap font, or BGI resource |
| `pfx` | `unknown` | `null` | PKCS#12 PFX mixes unencrypted metadata/certificates with encrypted key bags |
| `pgm` | `none` | `null` | Netpbm/XPM uncompressed bitmap or ASCII pixmap |
| `pgp` | `none` | `null` | ASCII-armored Base64 or plain-text cryptographic key/certificate/signature |
| `pizzly_fusion_json` | `none` | `null` | Plain ASCII/XML/JSON bioinformatics sequence, annotation, or alignment text |
| `pk` | `none` | `null` | Uncompressed or lightweight bitmap/outline font or TeX DVI stream |
| `pkcs15_profile` | `none` | `null` | Plain-text PEM, INI, XML, JSON, or key-profile security artifact |
| `pkcs7_pem` | `none` | `null` | Plain-text PEM, INI, XML, JSON, or key-profile security artifact |
| `pkm` | `compressed` | `null` | Compressed GPU texture or Smacker video format |
| `plex_tools_pxi` | `none` | `null` | Uncompressed optical disc descriptor or raw sector mastering image |
| `plink_bed_binary` | `none` | `null` | PLINK uncompressed 2-bit packed binary genotype matrix |
| `pls` | `none` | `null` | Plain-text, XML, or JSON media playlist |
| `ply` | `none` | `null` | Plain ASCII/uncompressed 3D mesh, CAD, or motion-capture format |
| `png` | `compressed` | `null` | ISO/IEC 15948 PNG with DEFLATE-compressed IDAT image data |
| `postgresql_base_block` | `none` | `null` | Uncompressed database engine page store or write-ahead log |
| `postscript` | `none` | `null` | Adobe PostScript ASCII page-description program |
| `ppk` | `none` | `null` | ASCII-armored Base64 or plain-text cryptographic key/certificate/signature |
| `ppm` | `none` | `null` | Netpbm/XPM uncompressed bitmap or ASCII pixmap |
| `prj` | `none` | `null` | Plain ASCII/XML GIS vector project or interchange file |
| `pro_codesys` | `unknown` | `null` | Proprietary industrial PLC/SCADA binary project; internal compression unknown |
| `pro_tools_session_pts` | `unknown` | `null` | Proprietary audio DAW/plugin binary format; internal compression unknown |
| `ps2_npo_memory_card` | `none` | `null` | Uncompressed retro console ROM, memory card, or raw/scrubbed disc image |
| `psd` | `unknown` | `null` | Adobe PSD supports both raw uncompressed and RLE/ZIP-compressed layer channels |
| `pst` | `unknown` | `null` | Microsoft Outlook PST/OST supports uncompressed and LZFu-compressed item data |
| `pvr` | `unknown` | `null` | GPU texture container supporting both raw pixel formats and BC/ETC/ASTC/Zstd compression |
| `pvrt` | `compressed` | `null` | Compressed GPU texture or Smacker video format |
| `pyc` | `none` | `null` | Python marshaled bytecode, uncompressed |
| `qcow` | `unknown` | `null` | QEMU QCOW v1 supports optional zlib cluster compression |
| `qcow2` | `unknown` | `null` | QEMU QCOW2 disk image supports uncompressed and zlib/zstd-compressed clusters |
| `qemu_cow_v1` | `unknown` | `null` | QEMU COW v1 virtual disk; optional compression/sparse layout |
| `qgs` | `none` | `null` | Plain ASCII/XML GIS vector project or interchange file |
| `qif` | `none` | `null` | Plain ASCII/MIME contact, calendar, financial, or interchange text |
| `qnx_core_dump` | `none` | `null` | Uncompressed OS kernel or process crash dump |
| `qnx_ifs` | `unknown` | `null` | Embedded firmware container wrapping uncompressed headers with optionally compressed kernel/rootfs |
| `qnxifs` | `unknown` | `null` | Firmware, forensic, or game binary container with optional or mixed compression |
| `qoi` | `compressed` | `null` | Compressed raster or document image format |
| `qso` | `none` | `null` | Uncompressed astronomy/geodesy ASCII table or ephemeris record |
| `quark_xpress_qxd` | `unknown` | `null` | Proprietary legacy office/DTP binary; internal compression unknown |
| `quattro_pro_wq1` | `none` | `null` | Uncompressed legacy spreadsheet/word-processor binary or manifest |
| `r_workspace_rdata` | `none` | `null` | Uncompressed statistical/R serialization dataset (gzipped RData is gzip) |
| `rad` | `none` | `null` | Uncompressed retro disk/tape image, ROM, tracker module, or executable |
| `radius_dictionary` | `none` | `null` | Plain ASCII network configuration, MIB, or text capture |
| `raf` | `unknown` | `null` | Fujifilm RAF camera RAW supports uncompressed and lossless-compressed sensor data |
| `ram` | `none` | `null` | Plain-text, XML, or JSON media playlist |
| `rar` | `compressed` | `null` | RAR4/RAR5 compressed archive stream |
| `ras` | `unknown` | `null` | Legacy raster format supporting both raw uncompressed and RLE-encoded scanlines |
| `rdata` | `none` | `null` | Uncompressed binary scientific vector, density map, or trace data |
| `realm` | `none` | `null` | Realm memory-mapped uncompressed B-tree database |
| `reaper_peak_file` | `none` | `null` | REAPER uncompressed waveform peak summary cache |
| `redis_dump_rdb9` | `unknown` | `null` | Database storage engine format with optional/configurable block or string compression |
| `reuters_data` | `none` | `null` | Plain ASCII/XML financial messaging or market data exchange text |
| `rfcat_capture` | `none` | `null` | Uncompressed binary telecom framing or HCI/RF capture |
| `rfl` | `compressed` | `null` | Reason ReFill packed archive using zlib/audio compression |
| `rinex_nav` | `none` | `null` | Uncompressed astronomy/geodesy ASCII table or ephemeris record |
| `rinex_obs` | `none` | `null` | Uncompressed astronomy/geodesy ASCII table or ephemeris record |
| `rkfw` | `unknown` | `null` | Firmware, forensic, or game binary container with optional or mixed compression |
| `rm` | `compressed` | `null` | RealMedia container for RealVideo/RealAudio compressed streams |
| `rocksdb_sst_file` | `unknown` | `null` | Database storage engine format with optional/configurable block or string compression |
| `rockstar_rpf` | `unknown` | `null` | Game engine asset container supporting optional or per-entry compression |
| `root` | `unknown` | `null` | CERN ROOT binary file supports uncompressed and zlib/LZ4/Zstd-compressed branches |
| `rpa` | `unknown` | `null` | Ren'Py RPA archive with zlib-compressed index over raw or pre-compressed assets |
| `rpm` | `compressed` | `null` | RPM package header followed by gzip/xz/zstd-compressed cpio payload |
| `rtf` | `none` | `null` | Rich Text Format ASCII document markup |
| `s3m` | `none` | `null` | Scream Tracker 3 module with pattern data and uncompressed PCM samples |
| `s7opt` | `unknown` | `null` | Proprietary industrial PLC/SCADA binary project; internal compression unknown |
| `s7p` | `unknown` | `null` | Proprietary industrial PLC/SCADA binary project; internal compression unknown |
| `sad` | `none` | `null` | Legacy uncompressed floppy/hard disk sector or cartridge image |
| `safetensors` | `none` | `null` | HuggingFace SafeTensors JSON header + raw uncompressed tensor buffers |
| `sage_math_sobj` | `unknown` | `null` | Statistical/math binary serialization supporting optional compression |
| `sas7bdat` | `unknown` | `null` | Pro-audio/scientific container supporting both raw and compressed chunks |
| `sbv` | `none` | `null` | Plain-text or XML subtitle/index file |
| `scribus_document` | `none` | `null` | Plain-text JSON/XML/MIF office or desktop publishing document |
| `scylladb_sstable` | `unknown` | `null` | Database storage engine format with optional/configurable block or string compression |
| `sdf` | `none` | `null` | Plain XML robotics kinematics or simulation description |
| `sdp` | `none` | `null` | RFC 4566 Session Description Protocol ASCII text |
| `sega_saturn_cue` | `none` | `null` | Plain ASCII disc track layout sheet |
| `segy` | `none` | `null` | Uncompressed binary scientific vector, density map, or trace data |
| `sf2` | `none` | `null` | SoundFont 2 RIFF bank containing uncompressed 16-bit PCM wavetables |
| `sfd` | `none` | `null` | Plain ASCII/XML font source or property list |
| `sflow_v5_dump` | `none` | `null` | Uncompressed binary network telemetry or packet capture |
| `sg2` | `none` | `null` | SEG-2 seismic uncompressed binary trace data |
| `sgi` | `unknown` | `null` | Legacy raster format supporting both raw uncompressed and RLE-encoded scanlines |
| `sharp_x68000_xdf` | `none` | `null` | Uncompressed retro console ROM, memory card, or raw/scrubbed disc image |
| `shelx` | `none` | `null` | Plain ASCII/XML physics, chemistry, or spectroscopy file |
| `shp` | `none` | `null` | Uncompressed binary scientific vector, density map, or trace data |
| `sid` | `none` | `null` | C64 SID music dump with uncompressed 6502 code and register data |
| `simg` | `none` | `null` | Android sparse image storing uncompressed raw/fill blocks |
| `sinex` | `none` | `null` | Uncompressed astronomy/geodesy ASCII table or ephemeris record |
| `singularity_sif` | `compressed` | `null` | Singularity SIF image wrapping a compressed SquashFS rootfs |
| `sit` | `compressed` | `null` | StuffIt compressed archive |
| `sld` | `none` | `null` | Uncompressed binary vector graphics metafile or slide |
| `smc` | `unknown` | `null` | Proprietary industrial PLC/SCADA binary project; internal compression unknown |
| `smi` | `none` | `null` | Plain-text or XML subtitle/index file |
| `smil` | `none` | `null` | Plain-text, XML, or JSON media playlist |
| `smk` | `compressed` | `null` | Compressed GPU texture or Smacker video format |
| `snappy` | `compressed` | `null` | Compressed archive or framing stream |
| `snf` | `none` | `null` | Uncompressed or lightweight bitmap/outline font or TeX DVI stream |
| `snmp_mib_definition` | `none` | `null` | Plain ASCII network configuration, MIB, or text capture |
| `snoop` | `none` | `null` | RFC 1761 snoop uncompressed binary packet capture |
| `solana_ledger_slice` | `none` | `null` | Uncompressed binary blockchain block/ledger/device dump |
| `solaris_savecore_dump` | `none` | `null` | Uncompressed OS kernel or process crash dump |
| `soundfont_3` | `compressed` | `null` | SoundFont 3 bank using Ogg Vorbis compressed samples |
| `soundfont_sfz` | `none` | `null` | Plain-text/XML audio production script or project definition |
| `source_bsp` | `unknown` | `null` | Game engine asset container supporting optional or per-entry compression |
| `source_mdl` | `none` | `null` | Uncompressed compiled 3D game mesh binary |
| `source_vmt` | `none` | `null` | Plain-text YAML/INI/VMT game engine scene or material definition |
| `sparseimage` | `none` | `null` | Apple sparse disk image storing uncompressed allocated bands |
| `spc` | `none` | `null` | SNES SPC700 uncompressed 64 KiB RAM and DSP register snapshot |
| `spd` | `none` | `null` | Uncompressed legacy font metric, bitmap font, or BGI resource |
| `spef` | `none` | `null` | Plain ASCII/XML EDA hardware layout or timing specification |
| `spike2_smr` | `none` | `null` | Uncompressed binary biosignal, EEG, or neuroimaging data |
| `spirv_assembly` | `none` | `null` | Plain ASCII compiler IR, assembly, or disassembly text |
| `spirv_shader` | `none` | `null` | Khronos SPIR-V uncompressed 32-bit binary intermediate representation |
| `spk` | `none` | `null` | Uncompressed astronomy/geodesy ASCII table or ephemeris record |
| `spkac` | `none` | `null` | Plain-text PEM, INI, XML, JSON, or key-profile security artifact |
| `spss_sav_system` | `unknown` | `null` | Statistical/math binary serialization supporting optional compression |
| `sqlite3` | `unknown` | `null` | SQLite3 B-tree database pages; uncompressed by default but may hold compressed user blobs |
| `squashfs` | `compressed` | `null` | SquashFS read-only filesystem using zlib/xz/lzo/zstd compressed blocks by default |
| `sqx` | `compressed` | `null` | SQX compressed archive |
| `srt` | `none` | `null` | Plain-text or XML subtitle/index file |
| `sshkey` | `none` | `null` | ASCII-armored Base64 or plain-text cryptographic key/certificate/signature |
| `sshpub` | `none` | `null` | ASCII-armored Base64 or plain-text cryptographic key/certificate/signature |
| `sstable` | `unknown` | `null` | SSTable data blocks may be uncompressed or Snappy/LZ4/Zstd compressed |
| `staroffice_calc_sdc` | `unknown` | `null` | Proprietary legacy office/DTP binary; internal compression unknown |
| `stata_dta_118` | `none` | `null` | Uncompressed statistical/R serialization dataset (gzipped RData is gzip) |
| `steinberg_vstpreset` | `unknown` | `null` | Proprietary audio DAW/plugin binary format; internal compression unknown |
| `step` | `none` | `null` | Plain ASCII/uncompressed 3D mesh, CAD, or motion-capture format |
| `stl` | `none` | `null` | ASCII STL 3D mesh or EBU STL binary subtitle blocks, both uncompressed |
| `stockholm_alignment` | `none` | `null` | Plain ASCII/XML/JSON bioinformatics sequence, annotation, or alignment text |
| `stx` | `none` | `null` | Legacy uncompressed floppy/hard disk sector or cartridge image |
| `sub` | `none` | `null` | Plain-text or XML subtitle/index file |
| `surfer_grid_ascii` | `none` | `null` | Plain ASCII/XML geospatial raster grid or metadata |
| `surfer_grid_bin6` | `none` | `null` | Uncompressed binary raster elevation or heightfield grid |
| `surfer_grid_bin7` | `none` | `null` | Uncompressed binary raster elevation or heightfield grid |
| `svf` | `none` | `null` | Plain ASCII EDA/automotive hardware description or simulation text |
| `swf` | `unknown` | `null` | Adobe SWF supports uncompressed FWS, zlib CWS, and LZMA ZWS streams |
| `swift_module_sib` | `none` | `null` | Uncompressed serialized compiler module, bytecode cache, or AOT binary |
| `swift_mt_msg` | `none` | `null` | Plain ASCII/XML financial messaging or market data exchange text |
| `systemd_coredump` | `none` | `null` | Plain-text OS crash report, panic log, or core metadata |
| `systemd_nspawn_config` | `none` | `null` | Plain-text XML/JSON/YAML/INI virtualization manifest or configuration |
| `t64` | `none` | `null` | Uncompressed console ROM image, tape snapshot, or binary ROM patch |
| `tab` | `none` | `null` | Plain ASCII/XML/JSON CAD, WebAssembly text, or GNSS/GIS exchange format |
| `tak` | `compressed` | `null` | TAK lossless compressed audio stream |
| `tap` | `none` | `null` | Uncompressed retro disk/tape image, ROM, tracker module, or executable |
| `tar` | `none` | `null` | POSIX ustar archive with uncompressed headers and member payloads |
| `tcx` | `none` | `null` | Plain ASCII/XML/JSON CAD, WebAssembly text, or GNSS/GIS exchange format |
| `terragen_terrain` | `none` | `null` | Uncompressed binary raster elevation or heightfield grid |
| `tetra_capture` | `unknown` | `null` | Digital voice/trunked radio capture mixing framing headers with low-rate vocoder frames |
| `text` | `none` | `null` | Uncompressed UTF-8 or UTF-16 plain/structured text |
| `tflite` | `none` | `null` | TensorFlow Lite FlatBuffer model with uncompressed tensor weights |
| `ti_txt` | `none` | `null` | Plain ASCII hexadecimal or flasher script firmware format |
| `tiff` | `unknown` | `null` | TIFF 6.0 container supports uncompressed strips/tiles as well as LZW/Deflate/JPEG |
| `tle` | `none` | `null` | Uncompressed astronomy/geodesy ASCII table or ephemeris record |
| `tm2` | `none` | `null` | PlayStation 2 TIM2 uncompressed texture image |
| `tmsi_poly5` | `none` | `null` | Uncompressed binary biosignal, EEG, or neuroimaging data |
| `toast` | `none` | `null` | Roxio Toast raw optical disc image |
| `topojson` | `none` | `null` | Plain ASCII/XML/JSON CAD, WebAssembly text, or GNSS/GIS exchange format |
| `torrent` | `none` | `null` | BitTorrent bencoded metadata dictionary, uncompressed |
| `tpl` | `unknown` | `null` | GPU texture container supporting both raw pixel formats and BC/ETC/ASTC/Zstd compression |
| `tpm2_key` | `none` | `null` | TPM2 binary key blob, uncompressed |
| `trezor_metadata` | `none` | `null` | Uncompressed binary blockchain block/ledger/device dump |
| `truehd` | `compressed` | `null` | Compressed elementary video or audio bitstream |
| `trx` | `unknown` | `null` | Firmware, forensic, or game binary container with optional or mixed compression |
| `ts` | `compressed` | `null` | MPEG-2 Transport Stream carrying compressed broadcast A/V |
| `tss2_key` | `none` | `null` | Plain-text PEM, INI, XML, JSON, or key-profile security artifact |
| `tta` | `compressed` | `null` | True Audio lossless compressed audio |
| `ttf` | `none` | `null` | TrueType SFNT font with uncompressed glyph tables |
| `ttml` | `none` | `null` | Plain-text or XML subtitle/index file |
| `ttx` | `none` | `null` | Plain ASCII/XML font source or property list |
| `tvp` | `unknown` | `null` | Proprietary video/3D binary project; internal compression unknown |
| `two_bit_dna` | `none` | `null` | UCSC 2bit uncompressed 2-bit-per-base DNA sequence archive |
| `tzx` | `none` | `null` | Uncompressed retro disk/tape image, ROM, tracker module, or executable |
| `u3d` | `compressed` | `null` | ECMA-363 Universal 3D format using arithmetic bit-coding compression |
| `uasset` | `unknown` | `null` | Game engine bundle/map supporting uncompressed and LZ4/LZMA/zlib compressed lumps |
| `ubifs` | `unknown` | `null` | Embedded firmware container wrapping uncompressed headers with optionally compressed kernel/rootfs |
| `ubnt` | `unknown` | `null` | Firmware, forensic, or game binary container with optional or mixed compression |
| `ubx` | `none` | `null` | u-blox UBX uncompressed binary GNSS frames |
| `uf2` | `none` | `null` | Uncompressed embedded bootloader or flash firmware image |
| `ufo` | `none` | `null` | Plain ASCII/XML font source or property list |
| `uimage` | `unknown` | `null` | Robotics/firmware container supporting optional LZ4/Zstd/bz2/gzip/LZF compression |
| `unity3d` | `unknown` | `null` | Game engine bundle/map supporting uncompressed and LZ4/LZMA/zlib compressed lumps |
| `unity_scene` | `none` | `null` | Plain-text YAML/INI/VMT game engine scene or material definition |
| `unityweb` | `unknown` | `null` | Pro-audio/scientific container supporting both raw and compressed chunks |
| `unreal_uasset` | `unknown` | `null` | Game engine asset container supporting optional or per-entry compression |
| `unreal_upk` | `unknown` | `null` | Game engine asset container supporting optional or per-entry compression |
| `ups` | `none` | `null` | Uncompressed console ROM image, tape snapshot, or binary ROM patch |
| `urdf` | `none` | `null` | Plain XML robotics kinematics or simulation description |
| `usdc` | `compressed` | `null` | USD Crate binary format using LZ4 compression on path/value arrays |
| `usf` | `none` | `null` | Plain-text or XML subtitle/index file |
| `v64` | `none` | `null` | Uncompressed console ROM image, tape snapshot, or binary ROM patch |
| `v8_code_cache` | `none` | `null` | Uncompressed serialized compiler module, bytecode cache, or AOT binary |
| `vagrant_box_json` | `none` | `null` | Plain-text XML/JSON/YAML/INI virtualization manifest or configuration |
| `vc1` | `compressed` | `null` | Compressed elementary video or audio bitstream |
| `vcd` | `none` | `null` | Plain ASCII EDA/automotive hardware description or simulation text |
| `vcd_waveform` | `none` | `null` | Plain ASCII/XML EDA hardware layout or timing specification |
| `vcf` | `none` | `null` | Plain ASCII/MIME contact, calendar, financial, or interchange text |
| `vcf_variant_text` | `none` | `null` | Plain ASCII/XML/JSON bioinformatics sequence, annotation, or alignment text |
| `vdi` | `none` | `null` | VirtualBox VDI disk image allocating uncompressed 1 MiB blocks |
| `vector_asc_log` | `none` | `null` | Plain ASCII/XML/INI automotive bus description or CAN log |
| `vectrex_game_rom` | `none` | `null` | Uncompressed retro console ROM, memory card, or raw/scrubbed disc image |
| `veg` | `unknown` | `null` | Proprietary video/3D binary project; internal compression unknown |
| `vf` | `none` | `null` | Uncompressed legacy font metric, bitmap font, or BGI resource |
| `vfb` | `unknown` | `null` | FontLab VFB proprietary binary; internal compression unknown |
| `vgm` | `none` | `null` | Uncompressed Video Game Music register stream (gzipped variant is gzip) |
| `vhd` | `none` | `null` | Microsoft VHD fixed/dynamic virtual disk blocks are uncompressed |
| `vhdx` | `none` | `null` | Microsoft VHDX virtual hard disk blocks are uncompressed |
| `virtual_cd_vc4` | `none` | `null` | Uncompressed optical disc descriptor or raw sector mastering image |
| `virtualbox_vbox_config` | `none` | `null` | Plain-text XML/JSON/YAML/INI virtualization manifest or configuration |
| `visual_networks_traffic` | `none` | `null` | Plain ASCII network configuration, MIB, or text capture |
| `vmdk` | `unknown` | `null` | VMware VMDK supports raw/sparse uncompressed extents and streamOptimized deflate compression |
| `vmware_nvram_image` | `none` | `null` | Uncompressed VM firmware NVRAM or guest save state |
| `voc` | `none` | `null` | Uncompressed game resource pack, ROM, or raw PCM voice file |
| `votable` | `none` | `null` | Uncompressed astronomy/geodesy ASCII table or ephemeris record |
| `vpj` | `none` | `null` | Plain ASCII/XML/JSON LUT, edit decision list, or timeline project |
| `vpk` | `none` | `null` | Uncompressed game resource pack, ROM, or raw PCM voice file |
| `vpl` | `none` | `null` | Plain ASCII/XML font source or property list |
| `vrml` | `none` | `null` | Plain ASCII/XML/JSON CAD, WebAssembly text, or GNSS/GIS exchange format |
| `vtf` | `unknown` | `null` | GPU texture container supporting both raw pixel formats and BC/ETC/ASTC/Zstd compression |
| `vtt` | `none` | `null` | Plain-text or XML subtitle/index file |
| `vxworks_core_dump` | `none` | `null` | Uncompressed OS kernel or process crash dump |
| `w64` | `none` | `null` | Sony Wave64 uncompressed PCM audio |
| `wad` | `none` | `null` | Uncompressed game resource pack, ROM, or raw PCM voice file |
| `warc` | `none` | `null` | ISO 28500 uncompressed WARC web archive (warc.gz is gzip) |
| `wasm` | `none` | `null` | WebAssembly binary module with uncompressed sections |
| `wat` | `none` | `null` | Plain ASCII/XML/JSON CAD, WebAssembly text, or GNSS/GIS exchange format |
| `wav` | `none` | `null` | RIFF WAVE audio container normally carrying uncompressed PCM samples |
| `webm` | `compressed` | `null` | WebM EBML container with VP8/VP9/AV1 video and Vorbis/Opus audio |
| `webp` | `compressed` | `null` | RIFF WebP VP8/VP8L lossy or lossless compressed image |
| `wgl` | `none` | `null` | Plain ASCII/XML EDA hardware layout or timing specification |
| `wii_iso_wbfs` | `none` | `null` | Uncompressed retro console ROM, memory card, or raw/scrubbed disc image |
| `wim` | `unknown` | `null` | Microsoft WIM image supports uncompressed, XPRESS, LZX, and LZMS resources |
| `winhelp` | `unknown` | `null` | Windows WinHelp binary supports optional LZ77 phrase compression |
| `wireguard_conf` | `none` | `null` | Plain-text PEM, INI, XML, JSON, or key-profile security artifact |
| `wireshark_k12_text` | `none` | `null` | Plain ASCII network configuration, MIB, or text capture |
| `wmf` | `none` | `null` | Uncompressed binary vector graphics metafile or slide |
| `woff` | `compressed` | `null` | WOFF 1.0 font with zlib-compressed SFNT tables |
| `woff2` | `compressed` | `null` | WOFF 2.0 font with Brotli-compressed glyph and table streams |
| `wonderswan_wsc_rom` | `none` | `null` | Uncompressed retro console ROM, memory card, or raw/scrubbed disc image |
| `wor` | `none` | `null` | Plain ASCII/XML GIS vector project or interchange file |
| `wpg` | `unknown` | `null` | Creative design binary format supporting optional RLE or internal compression |
| `wpl` | `none` | `null` | Plain-text, XML, or JSON media playlist |
| `wri` | `none` | `null` | Microsoft Write legacy document, uncompressed |
| `wv` | `compressed` | `null` | WavPack lossless/hybrid compressed audio |
| `xar` | `unknown` | `null` | XAR archive with zlib-compressed XML TOC and per-file compression choices |
| `xbe` | `none` | `null` | Uncompressed retro disk/tape image, ROM, tracker module, or executable |
| `xcf` | `unknown` | `null` | Image container supporting both uncompressed and compressed pixel representations |
| `xcos` | `none` | `null` | Plain ASCII/XML industrial device or CNC specification |
| `xdf` | `none` | `null` | Legacy uncompressed floppy/hard disk sector or cartridge image |
| `xdf_biosignals` | `none` | `null` | Uncompressed binary biosignal, EEG, or neuroimaging data |
| `xen_save_record` | `none` | `null` | Uncompressed VM firmware NVRAM or guest save state |
| `xex` | `none` | `null` | Uncompressed retro disk/tape image, ROM, tracker module, or executable |
| `xm` | `none` | `null` | FastTracker II Extended Module with patterns and uncompressed/delta-PCM samples |
| `xnb` | `unknown` | `null` | Firmware, forensic, or game binary container with optional or mixed compression |
| `xpm` | `none` | `null` | Netpbm/XPM uncompressed bitmap or ASCII pixmap |
| `xspf` | `none` | `null` | Plain-text, XML, or JSON media playlist |
| `xz` | `compressed` | `null` | XZ container wrapping LZMA2 compressed stream |
| `yac` | `unknown` | `null` | Firmware, forensic, or game binary container with optional or mixed compression |
| `yaesu_fusion` | `unknown` | `null` | Digital voice/trunked radio capture mixing framing headers with low-rate vocoder frames |
| `yamaha_tyros_voice` | `unknown` | `null` | Proprietary audio DAW/plugin binary format; internal compression unknown |
| `yubikey_oath` | `none` | `null` | YubiKey OATH uncompressed binary/metadata record |
| `z` | `compressed` | `null` | Compressed archive or framing stream |
| `z64` | `none` | `null` | Uncompressed console ROM image, tape snapshot, or binary ROM patch |
| `zip` | `unknown` | `zip_central_directory` | ZIP archive payload derived dynamically from zip_central_directory byte rule; fallback unknown when limited |
| `zoo` | `compressed` | `null` | Zoo LZW/LZSS-compressed archive |
| `zpaq` | `compressed` | `null` | Compressed archive or framing stream |
| `zpl` | `none` | `null` | Plain-text, XML, or JSON media playlist |
| `zstd` | `compressed` | `null` | RFC 8878 Zstandard compressed stream |
| `zstd_dict` | `none` | `null` | Zstandard trained dictionary raw entropy tables and content |
| `zx81_p_tape` | `none` | `null` | Uncompressed retro console ROM, memory card, or raw/scrubbed disc image |
