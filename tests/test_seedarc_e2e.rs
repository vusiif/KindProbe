use std::fs::File;
use std::io::Cursor;
use std::path::Path;

use kindprobe::budget::DetectOptions;
use kindprobe::detect_bytes;
use kindprobe::export::jcs::JcsValue;
use kindprobe::seedarc::pe_cfb_facts::CFB_MAGIC;
use kindprobe::seedarc::zip_facts::{
    FACT_COMPRESSED_BYTES, FACT_COMPRESSED_ENTRIES, FACT_ENTRIES, FACT_STORED_BYTES,
    FACT_STORED_ENTRIES,
};
use kindprobe::seedarc::{
    detect_seedarc_reader, detect_seedarc_source, detect_seedarc_window, ExtraSource, PayloadState,
    SeedArcResult, SeekableSource, VectorSource, DEFAULT_HEAD_BYTES, DEFAULT_TAIL_BYTES,
    DEFAULT_ZIP_DIRECTORY_BYTES,
};

struct PeSectionSpec {
    raw_size: u32,
    raw_ptr: u32,
}

fn build_pe_bytes(
    e_lfanew: u32,
    size_of_opt: u16,
    sections: &[PeSectionSpec],
    total_len: usize,
) -> Vec<u8> {
    let mut buf = vec![0u8; total_len];
    buf[0..2].copy_from_slice(b"MZ");
    buf[0x3C..0x40].copy_from_slice(&e_lfanew.to_le_bytes());

    let pe = e_lfanew as usize;
    buf[pe..pe + 4].copy_from_slice(b"PE\0\0");
    buf[pe + 4..pe + 6].copy_from_slice(&0x014Cu16.to_le_bytes());
    buf[pe + 6..pe + 8].copy_from_slice(&(sections.len() as u16).to_le_bytes());
    buf[pe + 20..pe + 22].copy_from_slice(&size_of_opt.to_le_bytes());
    buf[pe + 22..pe + 24].copy_from_slice(&0x0002u16.to_le_bytes());
    if size_of_opt >= 2 {
        let opt = pe + 24;
        buf[opt..opt + 2].copy_from_slice(&0x010Bu16.to_le_bytes());
    }

    let sec_start = pe + 24 + usize::from(size_of_opt);
    for (idx, sec) in sections.iter().enumerate() {
        let off = sec_start + idx * 40;
        buf[off..off + 5].copy_from_slice(b".text");
        buf[off + 16..off + 20].copy_from_slice(&sec.raw_size.to_le_bytes());
        buf[off + 20..off + 24].copy_from_slice(&sec.raw_ptr.to_le_bytes());
    }

    buf
}

fn push_cd_entry(
    buf: &mut Vec<u8>,
    name: &[u8],
    method: u16,
    comp_size: u32,
    uncomp_size: u32,
    local_header_offset: u32,
) {
    buf.extend_from_slice(b"PK\x01\x02");
    buf.extend_from_slice(&20u16.to_le_bytes());
    buf.extend_from_slice(&20u16.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&method.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(&comp_size.to_le_bytes());
    buf.extend_from_slice(&uncomp_size.to_le_bytes());
    buf.extend_from_slice(&(name.len() as u16).to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(&local_header_offset.to_le_bytes());
    buf.extend_from_slice(name);
}

fn build_eocd(entries: u16, cd_size: u32, cd_offset: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(22);
    out.extend_from_slice(b"PK\x05\x06");
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&entries.to_le_bytes());
    out.extend_from_slice(&entries.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

fn build_zip_bytes(prefix_len: usize, cd: &[u8], entries: u16) -> Vec<u8> {
    let mut out = vec![0u8; prefix_len];
    if prefix_len >= 4 {
        out[0..4].copy_from_slice(b"PK\x03\x04");
    }
    let cd_offset = out.len() as u32;
    out.extend_from_slice(cd);
    out.extend_from_slice(&build_eocd(entries, cd.len() as u32, cd_offset));
    out
}

#[derive(Clone)]
struct CfbStreamSpec {
    obj_type: u8,
    left_sid: u32,
    right_sid: u32,
    child_sid: u32,
    start_sector: u32,
    stream_size: u64,
}

const NOSTREAM: u32 = 0xFFFF_FFFF;
const ENDOFCHAIN: u32 = 0xFFFF_FFFE;
const FATSECT: u32 = 0xFFFF_FFFD;

fn build_cfb_image(
    fat_sectors: &[u32],
    dir_entries: &[CfbStreamSpec],
    dir_sector_ids: &[u32],
    total_size: usize,
) -> Vec<u8> {
    let sector_size = 512usize;
    let mut buf = vec![0u8; total_size];
    buf[0..8].copy_from_slice(&CFB_MAGIC);
    buf[24..26].copy_from_slice(&0x003Eu16.to_le_bytes());
    buf[26..28].copy_from_slice(&3u16.to_le_bytes());
    buf[28..30].copy_from_slice(&0xFFFEu16.to_le_bytes());
    buf[30..32].copy_from_slice(&9u16.to_le_bytes());
    buf[32..34].copy_from_slice(&6u16.to_le_bytes());
    buf[44..48].copy_from_slice(&(fat_sectors.len() as u32).to_le_bytes());
    buf[48..52].copy_from_slice(&dir_sector_ids[0].to_le_bytes());
    buf[56..60].copy_from_slice(&4096u32.to_le_bytes());
    buf[60..64].copy_from_slice(&ENDOFCHAIN.to_le_bytes());
    buf[68..72].copy_from_slice(&ENDOFCHAIN.to_le_bytes());

    for slot in 0..109 {
        let val = fat_sectors.get(slot).copied().unwrap_or(NOSTREAM);
        let off = 76 + slot * 4;
        buf[off..off + 4].copy_from_slice(&val.to_le_bytes());
    }

    let entries_per_fat = sector_size / 4;
    for &fat_sec in fat_sectors {
        let start = (fat_sec as usize + 1) * sector_size;
        for i in 0..entries_per_fat {
            let off = start + i * 4;
            buf[off..off + 4].copy_from_slice(&NOSTREAM.to_le_bytes());
        }
    }

    let write_fat = |buf: &mut [u8], sec_id: u32, val: u32| {
        let fat_idx = (sec_id as usize) / entries_per_fat;
        let slot_idx = (sec_id as usize) % entries_per_fat;
        if let Some(&fat_sec) = fat_sectors.get(fat_idx) {
            let off = (fat_sec as usize + 1) * sector_size + slot_idx * 4;
            buf[off..off + 4].copy_from_slice(&val.to_le_bytes());
        }
    };

    for &fat_sec in fat_sectors {
        write_fat(&mut buf, fat_sec, FATSECT);
    }
    for (idx, &dir_sec) in dir_sector_ids.iter().enumerate() {
        let next = dir_sector_ids.get(idx + 1).copied().unwrap_or(ENDOFCHAIN);
        write_fat(&mut buf, dir_sec, next);
    }

    let entries_per_dir_sec = sector_size / 128;
    for (idx, spec) in dir_entries.iter().enumerate() {
        let sec_idx = idx / entries_per_dir_sec;
        let in_sec = idx % entries_per_dir_sec;
        let dir_sec = dir_sector_ids[sec_idx];
        let off = (dir_sec as usize + 1) * sector_size + in_sec * 128;
        buf[off + 66] = spec.obj_type;
        buf[off + 68..off + 72].copy_from_slice(&spec.left_sid.to_le_bytes());
        buf[off + 72..off + 76].copy_from_slice(&spec.right_sid.to_le_bytes());
        buf[off + 76..off + 80].copy_from_slice(&spec.child_sid.to_le_bytes());
        buf[off + 116..off + 120].copy_from_slice(&spec.start_sector.to_le_bytes());
        buf[off + 120..off + 124].copy_from_slice(&(spec.stream_size as u32).to_le_bytes());
    }

    buf
}

fn detect_fixture(path: &str) -> SeedArcResult {
    let mut file = File::open(Path::new(path)).unwrap_or_else(|e| panic!("open {path}: {e}"));
    let rdr_res = detect_seedarc_reader(&mut file).unwrap_or_else(|e| panic!("detect {path}: {e}"));

    let bytes = std::fs::read(Path::new(path)).unwrap();
    let mut vec_src = VectorSource::from_slice(&bytes);
    let vec_res = detect_seedarc_source(&mut vec_src).unwrap();
    let win_res = detect_seedarc_window(&vec_src.window());
    assert_eq!(rdr_res, vec_res, "reader vs vector mismatch for {path}");
    assert_eq!(rdr_res, win_res, "reader vs window mismatch for {path}");
    rdr_res
}

#[test]
fn e2e_real_fixtures_identification_payload_and_facts() {
    // 1. sample.exe (200 B truncated section table -> format="pe", limited=true, payload=unknown)
    let exe = detect_fixture("fixtures/real/sample.exe");
    assert_eq!(exe.format.as_deref(), Some("pe"));
    assert_eq!(exe.container, None);
    assert_eq!(exe.payload, PayloadState::Unknown);
    assert!(exe.limited);
    assert!(exe.facts.is_empty());

    // 2. Compressed media / archives
    for (path, fmt, container) in [
        ("fixtures/real/sample.flac", "flac", None),
        ("fixtures/real/sample.mp3", "mp3", None),
        ("fixtures/valid_png.png", "png", None),
        ("fixtures/real/sample.ogg", "ogg", Some("ogg")),
        ("fixtures/real/sample.cab", "cab", None),
        ("fixtures/real/sample.mp4", "mp4", Some("isobmff")),
        ("fixtures/real/sample.woff2", "woff2", None),
    ] {
        let res = detect_fixture(path);
        assert_eq!(res.format.as_deref(), Some(fmt), "{path}");
        assert_eq!(res.container.as_deref(), container, "{path}");
        assert_eq!(res.payload, PayloadState::Compressed, "{path}");
        assert!(!res.limited, "{path}");
        assert!(res.facts.is_empty(), "{path}");
    }

    // 3. Uncompressed media / executables
    for (path, fmt, container) in [
        ("fixtures/real/sample.wav", "wav", Some("riff")),
        ("fixtures/real/sample.elf", "elf", None),
        ("fixtures/real/sample.wasm", "wasm", None),
        ("fixtures/real/sample.cpio", "cpio", None),
    ] {
        let res = detect_fixture(path);
        assert_eq!(res.format.as_deref(), Some(fmt), "{path}");
        assert_eq!(res.container.as_deref(), container, "{path}");
        assert_eq!(res.payload, PayloadState::None, "{path}");
        assert!(!res.limited, "{path}");
        assert!(res.facts.is_empty(), "{path}");
    }

    // 4. Unknown-payload non-containers
    for (path, fmt) in [
        ("fixtures/real/sample.sqlite3", "sqlite3"),
        ("fixtures/valid_pdf.pdf", "pdf"),
    ] {
        let res = detect_fixture(path);
        assert_eq!(res.format.as_deref(), Some(fmt), "{path}");
        assert_eq!(res.container, None, "{path}");
        assert_eq!(res.payload, PayloadState::Unknown, "{path}");
        assert!(!res.limited, "{path}");
        assert!(res.facts.is_empty(), "{path}");
    }

    // 5. ZIP containers (plain_zip + OOXML collapsed to zip)
    for path in [
        "fixtures/plain_zip.zip",
        "fixtures/true_docx.docx",
        "fixtures/real/sample.pptx",
        "fixtures/real/sample.xlsx",
    ] {
        let res = detect_fixture(path);
        assert_eq!(res.format.as_deref(), Some("zip"), "{path}");
        assert_eq!(res.container.as_deref(), Some("zip"), "{path}");
        assert!(!res.limited, "{path}");
        assert_eq!(res.facts.len(), 5, "{path}");
        for key in [
            FACT_ENTRIES,
            FACT_STORED_ENTRIES,
            FACT_STORED_BYTES,
            FACT_COMPRESSED_ENTRIES,
            FACT_COMPRESSED_BYTES,
        ] {
            assert!(
                matches!(res.facts.get(key), Some(JcsValue::UInt(_))),
                "expected UInt fact {key} on {path}"
            );
        }
        assert_ne!(res.payload, PayloadState::Unknown, "{path}");
    }

    // 6. Truncated ZIP (8 B -> format="zip", container="zip", limited=true, 5 null facts, payload=unknown)
    let trunc_zip = detect_fixture("fixtures/truncated_zip.zip");
    assert_eq!(trunc_zip.format.as_deref(), Some("zip"));
    assert_eq!(trunc_zip.container.as_deref(), Some("zip"));
    assert_eq!(trunc_zip.payload, PayloadState::Unknown);
    assert!(trunc_zip.limited);
    for key in [
        FACT_ENTRIES,
        FACT_STORED_ENTRIES,
        FACT_STORED_BYTES,
        FACT_COMPRESSED_ENTRIES,
        FACT_COMPRESSED_BYTES,
    ] {
        assert_eq!(trunc_zip.facts.get(key), Some(&JcsValue::Null));
    }

    // 7. CFB containers
    for path in ["fixtures/plain_cfb.cfb", "fixtures/true_doc.doc"] {
        let res = detect_fixture(path);
        assert_eq!(res.format.as_deref(), Some("cfb"), "{path}");
        assert_eq!(res.container.as_deref(), Some("cfb"), "{path}");
        assert_eq!(res.payload, PayloadState::Unknown, "{path}");
        assert!(!res.limited, "{path}");
        assert_eq!(res.facts.get("cab_streams"), Some(&JcsValue::UInt(0)));
        assert_eq!(res.facts.get("cab_bytes"), Some(&JcsValue::UInt(0)));
        assert_eq!(
            res.facts.get("unprobed_candidates"),
            Some(&JcsValue::UInt(0))
        );
    }

    // 8. Truncated CFB (12 B -> format="cfb", container="cfb", limited=true, payload=unknown)
    let trunc_cfb = detect_fixture("fixtures/truncated_cfb.doc");
    assert_eq!(trunc_cfb.format.as_deref(), Some("cfb"));
    assert_eq!(trunc_cfb.container.as_deref(), Some("cfb"));
    assert_eq!(trunc_cfb.payload, PayloadState::Unknown);
    assert!(trunc_cfb.limited);

    // 9. Empty file -> unknown
    let empty = detect_fixture("fixtures/empty_file.bin");
    assert_eq!(empty, SeedArcResult::unknown());
}

#[test]
fn e2e_pe_no_overlay_and_overlays_in_gap() {
    // 1. PE without overlay -> payload=none, facts={}
    let no_ov_pe = build_pe_bytes(
        0x80,
        0xE0,
        &[PeSectionSpec {
            raw_size: 0x1000,
            raw_ptr: 0x400,
        }],
        0x1400,
    );
    let res_none = detect_seedarc_reader(&mut Cursor::new(no_ov_pe.as_slice())).unwrap();
    assert_eq!(res_none.format.as_deref(), Some("pe"));
    assert_eq!(res_none.container, None);
    assert_eq!(res_none.payload, PayloadState::None);
    assert!(!res_none.limited);
    assert!(res_none.facts.is_empty());

    // 2. PE + 7z, PE + CAB, PE + ZIP, PE + PE (non-recursive!), PE + unknown in unread gap
    let pe_end = DEFAULT_HEAD_BYTES + 4096;
    let overlay_len = 8192usize;
    let total_size = pe_end + overlay_len + DEFAULT_TAIL_BYTES;
    let sections = [PeSectionSpec {
        raw_size: (pe_end - 0x400) as u32,
        raw_ptr: 0x400,
    }];

    let cases: [(&[u8], Option<&str>); 5] = [
        (b"7z\xBC\xAF\x27\x1C\x00\x04", Some("7z")),
        (b"MSCF\x00\x00\x00\x00\x2C\x00\x00\x00", Some("cab")),
        (b"PK\x03\x04\x14\x00\x00\x00", Some("zip")),
        (b"MZ\x90\x00\x03\x00\x00\x00", Some("pe")),
        (b"\x99\x88\x77\x66unknown-payload", None),
    ];

    for (magic, expected_fmt) in cases {
        let mut pe = build_pe_bytes(0x80, 0xE0, &sections, total_size);
        pe[pe_end..pe_end + magic.len()].copy_from_slice(magic);

        let res_rdr = detect_seedarc_reader(&mut Cursor::new(pe.as_slice())).unwrap();
        assert_eq!(res_rdr.format.as_deref(), Some("pe"));
        assert_eq!(res_rdr.container, None);
        assert_eq!(res_rdr.payload, PayloadState::Mixed);
        assert!(!res_rdr.limited);
        assert_eq!(res_rdr.facts.len(), 3);
        assert_eq!(
            res_rdr.facts.get("overlay_offset"),
            Some(&JcsValue::UInt(pe_end as u64))
        );
        assert_eq!(
            res_rdr.facts.get("overlay_size"),
            Some(&JcsValue::UInt((overlay_len + DEFAULT_TAIL_BYTES) as u64))
        );
        assert_eq!(
            res_rdr.facts.get("overlay_format"),
            Some(&match expected_fmt {
                Some(f) => JcsValue::String(f.to_string()),
                None => JcsValue::Null,
            })
        );

        let mut vec_with_extra = VectorSource::new(
            pe[..DEFAULT_HEAD_BYTES].to_vec(),
            pe[total_size - DEFAULT_TAIL_BYTES..].to_vec(),
            total_size as u64,
            vec![(pe_end as u64, pe[pe_end..pe_end + 4096].to_vec())],
        )
        .unwrap();
        let res_vec = detect_seedarc_source(&mut vec_with_extra).unwrap();
        assert_eq!(res_rdr, res_vec);

        // Window-only detection (no extra read available in gap): still Mixed with offset/size, limited=true, overlay_format=null.
        let win_only = detect_seedarc_window(&VectorSource::from_slice(&pe).window());
        assert_eq!(win_only.format.as_deref(), Some("pe"));
        assert_eq!(win_only.payload, PayloadState::Mixed);
        assert!(win_only.limited);
        assert_eq!(win_only.facts.get("overlay_format"), Some(&JcsValue::Null));
    }
}

#[test]
fn e2e_zip_stored_plus_compressed_and_large_cd() {
    // 1. ZIP with stored + compressed -> payload=mixed, 5 exact facts
    let mut cd_mixed = Vec::new();
    push_cd_entry(&mut cd_mixed, b"raw.bin", 0, 200, 200, 0);
    push_cd_entry(&mut cd_mixed, b"comp.bin", 8, 90, 500, 240);
    let zip_mixed = build_zip_bytes(64, &cd_mixed, 2);

    let res_mixed = detect_seedarc_reader(&mut Cursor::new(zip_mixed.as_slice())).unwrap();
    assert_eq!(res_mixed.format.as_deref(), Some("zip"));
    assert_eq!(res_mixed.container.as_deref(), Some("zip"));
    assert_eq!(res_mixed.payload, PayloadState::Mixed);
    assert!(!res_mixed.limited);
    assert_eq!(res_mixed.facts.get(FACT_ENTRIES), Some(&JcsValue::UInt(2)));
    assert_eq!(
        res_mixed.facts.get(FACT_STORED_ENTRIES),
        Some(&JcsValue::UInt(1))
    );
    assert_eq!(
        res_mixed.facts.get(FACT_STORED_BYTES),
        Some(&JcsValue::UInt(200))
    );
    assert_eq!(
        res_mixed.facts.get(FACT_COMPRESSED_ENTRIES),
        Some(&JcsValue::UInt(1))
    );
    assert_eq!(
        res_mixed.facts.get(FACT_COMPRESSED_BYTES),
        Some(&JcsValue::UInt(90))
    );

    // 2. ZIP with CD between 64 KiB and 1 MiB -> reader succeeds, window-only is limited=true
    let mut cd_mid = Vec::new();
    for i in 0..2_000u32 {
        let name = format!("f{i:04}.dat");
        push_cd_entry(&mut cd_mid, name.as_bytes(), 8, 120, 500, i * 160);
    }
    assert!(cd_mid.len() > DEFAULT_TAIL_BYTES && cd_mid.len() <= DEFAULT_ZIP_DIRECTORY_BYTES);
    let zip_mid = build_zip_bytes(80_000, &cd_mid, 2_000);

    let res_mid = detect_seedarc_reader(&mut Cursor::new(zip_mid.as_slice())).unwrap();
    assert_eq!(res_mid.format.as_deref(), Some("zip"));
    assert_eq!(res_mid.container.as_deref(), Some("zip"));
    assert_eq!(res_mid.payload, PayloadState::Compressed);
    assert!(!res_mid.limited);
    assert_eq!(
        res_mid.facts.get(FACT_ENTRIES),
        Some(&JcsValue::UInt(2_000))
    );
    assert_eq!(
        res_mid.facts.get(FACT_COMPRESSED_BYTES),
        Some(&JcsValue::UInt(240_000))
    );

    let res_mid_win = detect_seedarc_window(&VectorSource::from_slice(&zip_mid).window());
    assert_eq!(res_mid_win.format.as_deref(), Some("zip"));
    assert_eq!(res_mid_win.container.as_deref(), Some("zip"));
    assert_eq!(res_mid_win.payload, PayloadState::Unknown);
    assert!(res_mid_win.limited);
    assert_eq!(res_mid_win.facts.get(FACT_ENTRIES), Some(&JcsValue::Null));

    // 3. Large ZIP CD (> 1 MiB) -> format="zip", limited=true, payload=unknown, 5 null facts
    let mut cd_huge = Vec::with_capacity(DEFAULT_ZIP_DIRECTORY_BYTES + 256);
    let name_210 = [b'x'; 210]; // 46 + 210 = 256 B
    for i in 0..4_097u32 {
        push_cd_entry(&mut cd_huge, &name_210, 8, 10, 20, i * 64);
    }
    assert!(cd_huge.len() > DEFAULT_ZIP_DIRECTORY_BYTES);
    let zip_huge = build_zip_bytes(64, &cd_huge, 4_097);

    let res_huge = detect_seedarc_reader(&mut Cursor::new(zip_huge.as_slice())).unwrap();
    assert_eq!(res_huge.format.as_deref(), Some("zip"));
    assert_eq!(res_huge.container.as_deref(), Some("zip"));
    assert_eq!(res_huge.payload, PayloadState::Unknown);
    assert!(res_huge.limited);
    for key in [
        FACT_ENTRIES,
        FACT_STORED_ENTRIES,
        FACT_STORED_BYTES,
        FACT_COMPRESSED_ENTRIES,
        FACT_COMPRESSED_BYTES,
    ] {
        assert_eq!(res_huge.facts.get(key), Some(&JcsValue::Null));
    }
}

#[test]
fn e2e_cfb_with_mscf_iso_text_empty_and_onnx_bound() {
    // 1. CFB with MSCF stream in unread gap
    let total_size = DEFAULT_HEAD_BYTES + DEFAULT_TAIL_BYTES + 64 * 1024;
    let stream_sec = 160u32;
    let entries = [
        CfbStreamSpec {
            obj_type: 5,
            left_sid: NOSTREAM,
            right_sid: NOSTREAM,
            child_sid: 1,
            start_sector: ENDOFCHAIN,
            stream_size: 0,
        },
        CfbStreamSpec {
            obj_type: 2,
            left_sid: NOSTREAM,
            right_sid: NOSTREAM,
            child_sid: NOSTREAM,
            start_sector: stream_sec,
            stream_size: 24_576,
        },
    ];
    let mut cfb = build_cfb_image(&[0], &entries, &[1], total_size);
    let stream_off = (stream_sec as usize + 1) * 512;
    cfb[stream_off..stream_off + 4].copy_from_slice(b"MSCF");

    let res_cfb = detect_seedarc_reader(&mut Cursor::new(cfb.as_slice())).unwrap();
    assert_eq!(res_cfb.format.as_deref(), Some("cfb"));
    assert_eq!(res_cfb.container.as_deref(), Some("cfb"));
    assert_eq!(res_cfb.payload, PayloadState::Unknown);
    assert!(!res_cfb.limited);
    assert_eq!(res_cfb.facts.get("cab_streams"), Some(&JcsValue::UInt(1)));
    assert_eq!(
        res_cfb.facts.get("cab_bytes"),
        Some(&JcsValue::UInt(24_576))
    );
    assert_eq!(
        res_cfb.facts.get("unprobed_candidates"),
        Some(&JcsValue::UInt(0))
    );

    // 2. ISO 9660 -> payload=mixed
    let mut iso = vec![0u8; 40_000];
    iso[0x8000..0x8006].copy_from_slice(b"\x01CD001");
    let res_iso = detect_seedarc_reader(&mut Cursor::new(iso.as_slice())).unwrap();
    assert_eq!(res_iso.format.as_deref(), Some("iso"));
    assert_eq!(res_iso.container, None);
    assert_eq!(res_iso.payload, PayloadState::Mixed);
    assert!(!res_iso.limited);
    assert!(res_iso.facts.is_empty());

    // 3. Text -> payload=none
    let txt = b"{\"seedarc\": true}\n";
    let res_txt = detect_seedarc_reader(&mut Cursor::new(txt.as_slice())).unwrap();
    assert_eq!(res_txt.format.as_deref(), Some("text"));
    assert_eq!(res_txt.container, None);
    assert_eq!(res_txt.payload, PayloadState::None);
    assert!(!res_txt.limited);
    assert!(res_txt.facts.is_empty());

    // 4. Empty (0 B) -> unknown
    let res_empty = detect_seedarc_reader(&mut Cursor::new(Vec::<u8>::new())).unwrap();
    assert_eq!(res_empty, SeedArcResult::unknown());

    // 5. ONNX protobuf marker scan is strictly bounded to 4096 B so v0.2.1 (4 KiB) and SeedArc (64 KiB) match
    let mut onnx_within = vec![0x00u8; 8192];
    onnx_within[0] = 0x08;
    onnx_within[1] = 0x09;
    onnx_within[4000..4004].copy_from_slice(b"onnx");
    let mut src_within = SeekableSource::new(Cursor::new(onnx_within.as_slice())).unwrap();
    let res_within = detect_seedarc_source(&mut src_within).unwrap();
    assert_eq!(res_within.format.as_deref(), Some("onnx"));
    assert_eq!(
        detect_bytes(&onnx_within, &DetectOptions::default())
            .unwrap()
            .format_id
            .as_deref(),
        Some("onnx")
    );

    let mut onnx_beyond = vec![0x00u8; 8192];
    onnx_beyond[0] = 0x08;
    onnx_beyond[1] = 0x09;
    onnx_beyond[5000..5004].copy_from_slice(b"onnx");
    let mut src_beyond = SeekableSource::new(Cursor::new(onnx_beyond.as_slice())).unwrap();
    let res_beyond = detect_seedarc_source(&mut src_beyond).unwrap();
    assert_ne!(res_beyond.format.as_deref(), Some("onnx"));
    assert_ne!(
        detect_bytes(&onnx_beyond, &DetectOptions::default())
            .unwrap()
            .format_id
            .as_deref(),
        Some("onnx")
    );
}
