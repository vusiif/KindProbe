use std::collections::BTreeMap;
use std::fs;
use std::io::Cursor;
use std::path::Path;

use kindprobe::detectors::signatures::{probe_signatures_core, SignatureMatchCore};
use kindprobe::export::jcs::JcsValue;
use kindprobe::seedarc::pe_cfb_facts::{
    check_cfb_cab_streams, check_cfb_cab_streams_with_max_entries, check_pe_overlay,
    CfbCabStreamsOutcome, PeOverlayOutcome, CFB_MAGIC,
};
use kindprobe::seedarc::{
    ExtraSource, PayloadState, SeedArcBudget, SeedArcResult, SeekableSource, VectorSource,
    DEFAULT_HEAD_BYTES, DEFAULT_TAIL_BYTES,
};

/// Non-recursive overlay probe wrapping non-container signatures + archive/zip/cfb/installer rules.
fn test_probe_overlay(bytes: &[u8]) -> Option<String> {
    if bytes.starts_with(b"PK\x03\x04") || bytes.starts_with(b"PK\x05\x06") {
        return Some("zip".to_string());
    }
    if bytes.starts_with(&CFB_MAGIC) {
        return Some("cfb".to_string());
    }
    if bytes.len() >= 28 && &bytes[4..20] == b"\xEF\xBE\xAD\xDENullsoftInst" {
        return Some("nsis".to_string());
    }
    if bytes.starts_with(b"Inno Setup Setup Data") {
        return Some("inno".to_string());
    }
    match probe_signatures_core(bytes) {
        SignatureMatchCore::Confirmed(core) => core.format_id.map(str::to_string),
        _ => None,
    }
}

struct PeSectionSpec {
    raw_size: u32,
    raw_ptr: u32,
}

/// Builds a minimal valid PE32 header + section table padded out to `total_len`.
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
    // Machine = x86 (0x014C)
    buf[pe + 4..pe + 6].copy_from_slice(&0x014Cu16.to_le_bytes());
    // NumberOfSections
    let num_sections = sections.len() as u16;
    buf[pe + 6..pe + 8].copy_from_slice(&num_sections.to_le_bytes());
    // SizeOfOptionalHeader
    buf[pe + 20..pe + 22].copy_from_slice(&size_of_opt.to_le_bytes());
    // Characteristics = EXECUTABLE_IMAGE
    buf[pe + 22..pe + 24].copy_from_slice(&0x0002u16.to_le_bytes());

    if size_of_opt >= 2 {
        let opt = pe + 24;
        buf[opt..opt + 2].copy_from_slice(&0x010Bu16.to_le_bytes());
    }

    let sec_start = pe + 24 + usize::from(size_of_opt);
    for (idx, sec) in sections.iter().enumerate() {
        let off = sec_start + idx * 40;
        buf[off..off + 5].copy_from_slice(b".sect");
        buf[off + 16..off + 20].copy_from_slice(&sec.raw_size.to_le_bytes());
        buf[off + 20..off + 24].copy_from_slice(&sec.raw_ptr.to_le_bytes());
    }

    buf
}

fn check_pe_both_sources(data: &[u8]) -> PeOverlayOutcome {
    let mut seekable = SeekableSource::new(Cursor::new(data)).unwrap();
    let mut vector = VectorSource::from_slice(data);
    let out_s = check_pe_overlay(&mut seekable, test_probe_overlay);
    let out_v = check_pe_overlay(&mut vector, test_probe_overlay);
    assert_eq!(out_s, out_v, "SeekableSource and VectorSource disagreed");
    out_s
}

#[test]
fn pe_no_overlay_returns_none_and_empty_facts() {
    let sections = [
        PeSectionSpec {
            raw_size: 0x1000,
            raw_ptr: 0x0400,
        },
        PeSectionSpec {
            raw_size: 0x0800,
            raw_ptr: 0x1400,
        },
    ];
    let total_size = 0x1C00usize;
    let pe = build_pe_bytes(0x80, 0xE0, &sections, total_size);

    let out = check_pe_both_sources(&pe);
    assert_eq!(out.payload, PayloadState::None);
    assert!(!out.limited);
    assert_eq!(out.overlay_offset, None);
    assert_eq!(out.overlay_size, None);
    assert_eq!(out.overlay_format, None);
    assert!(out.to_facts().is_empty());

    let mut res = SeedArcResult::unknown();
    res.format = Some("pe".to_string());
    out.apply_to_result(&mut res);
    assert_eq!(res.payload, PayloadState::None);
    assert!(!res.limited);
    assert!(res.facts.is_empty());
}

#[test]
fn pe_overlay_in_unread_gap_probes_formats_via_single_extra_read() {
    let pe_end = DEFAULT_HEAD_BYTES + 4096;
    let overlay_len = 8192usize;
    let total_size = pe_end + overlay_len + DEFAULT_TAIL_BYTES;
    let sections = [PeSectionSpec {
        raw_size: (pe_end - 0x400) as u32,
        raw_ptr: 0x400,
    }];

    let cases: [(&[u8], Option<&str>); 6] = [
        (b"7z\xBC\xAF\x27\x1C\x00\x04", Some("7z")),
        (b"PK\x03\x04\x14\x00\x00\x00", Some("zip")),
        (b"MSCF\x00\x00\x00\x00\x2C\x00\x00\x00", Some("cab")),
        (
            b"\x00\x00\x00\x00\xEF\xBE\xAD\xDENullsoftInst\x00\x00\x00\x00\x00\x00\x00\x00",
            Some("nsis"),
        ),
        (b"Inno Setup Setup Data (5.5.7)", Some("inno")),
        (b"\x99\x88\x77\x66unknown-payload", None),
    ];

    for (magic, expected_fmt) in cases {
        let mut pe = build_pe_bytes(0x80, 0xE0, &sections, total_size);
        pe[pe_end..pe_end + magic.len()].copy_from_slice(magic);

        let mut seekable = SeekableSource::new(Cursor::new(pe.as_slice())).unwrap();
        let out_s = check_pe_overlay(&mut seekable, test_probe_overlay);
        assert_eq!(
            seekable.remaining_extra_reads(),
            1,
            "overlay in unread gap should consume exactly 1 extra read"
        );

        let mut vector = VectorSource::new(
            pe[..DEFAULT_HEAD_BYTES].to_vec(),
            pe[total_size - DEFAULT_TAIL_BYTES..].to_vec(),
            total_size as u64,
            vec![(pe_end as u64, pe[pe_end..pe_end + 4096].to_vec())],
        )
        .unwrap();
        let out_v = check_pe_overlay(&mut vector, test_probe_overlay);
        assert_eq!(out_s, out_v);
        assert_eq!(vector.remaining_extra_reads(), 1);

        assert_eq!(out_s.payload, PayloadState::Mixed);
        assert!(!out_s.limited);
        assert_eq!(out_s.overlay_offset, Some(pe_end as u64));
        assert_eq!(
            out_s.overlay_size,
            Some((overlay_len + DEFAULT_TAIL_BYTES) as u64)
        );
        assert_eq!(out_s.overlay_format.as_deref(), expected_fmt);

        let facts = out_s.to_facts();
        assert_eq!(
            facts.get("overlay_offset"),
            Some(&JcsValue::UInt(pe_end as u64))
        );
        assert_eq!(
            facts.get("overlay_size"),
            Some(&JcsValue::UInt((overlay_len + DEFAULT_TAIL_BYTES) as u64))
        );
        assert_eq!(
            facts.get("overlay_format"),
            Some(&match expected_fmt {
                Some(f) => JcsValue::String(f.to_string()),
                None => JcsValue::Null,
            })
        );
    }
}

#[test]
fn pe_overlay_in_head_uses_zero_extra_reads() {
    let sections = [PeSectionSpec {
        raw_size: 0x400,
        raw_ptr: 0x400,
    }];
    let pe_end = 0x800usize;
    let mut pe = build_pe_bytes(0x80, 0xE0, &sections, pe_end + 64);
    pe[pe_end..pe_end + 6].copy_from_slice(b"7z\xBC\xAF\x27\x1C");

    let mut seekable = SeekableSource::new(Cursor::new(pe.as_slice())).unwrap();
    let out = check_pe_overlay(&mut seekable, test_probe_overlay);
    assert_eq!(seekable.remaining_extra_reads(), 2);
    assert_eq!(out.payload, PayloadState::Mixed);
    assert!(!out.limited);
    assert_eq!(out.overlay_offset, Some(pe_end as u64));
    assert_eq!(out.overlay_size, Some(64));
    assert_eq!(out.overlay_format.as_deref(), Some("7z"));
}

#[test]
fn pe_zero_sections_no_overlay_and_with_overlay() {
    // e_lfanew = 0x80, COFF = 24 bytes, opt = 0xE0 -> sections_start = 0x178.
    let sections_start = 0x80usize + 24 + 0xE0;
    let exact = build_pe_bytes(0x80, 0xE0, &[], sections_start);
    let out_exact = check_pe_both_sources(&exact);
    assert_eq!(out_exact.payload, PayloadState::None);
    assert!(!out_exact.limited);
    assert!(out_exact.to_facts().is_empty());

    let mut with_overlay = build_pe_bytes(0x80, 0xE0, &[], sections_start + 32);
    with_overlay[sections_start..sections_start + 6].copy_from_slice(b"7z\xBC\xAF\x27\x1C");
    let out_ov = check_pe_both_sources(&with_overlay);
    assert_eq!(out_ov.payload, PayloadState::Mixed);
    assert!(!out_ov.limited);
    assert_eq!(out_ov.overlay_offset, Some(sections_start as u64));
    assert_eq!(out_ov.overlay_size, Some(32));
    assert_eq!(out_ov.overlay_format.as_deref(), Some("7z"));
}

#[test]
fn pe_bss_zero_raw_size_sections_are_skipped() {
    // .text ends at 0x1000, .bss has SizeOfRawData == 0 with bogus huge PointerToRawData.
    let sections = [
        PeSectionSpec {
            raw_size: 0x0C00,
            raw_ptr: 0x0400,
        },
        PeSectionSpec {
            raw_size: 0,
            raw_ptr: 0xDEAD_BEEF,
        },
    ];
    let pe = build_pe_bytes(0x80, 0xE0, &sections, 0x1000);
    let out = check_pe_both_sources(&pe);
    assert_eq!(out.payload, PayloadState::None);
    assert!(!out.limited);
    assert!(out.to_facts().is_empty());

    // All sections have SizeOfRawData == 0 -> max_section_end == sections_end.
    let sections_end = 0x80usize + 24 + 0xE0 + 40;
    let all_bss = build_pe_bytes(
        0x80,
        0xE0,
        &[PeSectionSpec {
            raw_size: 0,
            raw_ptr: 0xDEAD_BEEF,
        }],
        sections_end,
    );
    let out_bss = check_pe_both_sources(&all_bss);
    assert_eq!(out_bss.payload, PayloadState::None);
    assert!(!out_bss.limited);
}

#[test]
fn pe_section_table_exceeds_head_and_overflow_and_truncated_bounds() {
    // 1. Section table extends past 64 KiB head (e_lfanew = 0x80, opt = 0xE0, 2000 sections -> 80 KiB table).
    let mut big_table = build_pe_bytes(0x80, 0xE0, &[], 100_000);
    big_table[0x80 + 6..0x80 + 8].copy_from_slice(&2000u16.to_le_bytes());
    let out_big = check_pe_both_sources(&big_table);
    assert_eq!(out_big.payload, PayloadState::Unknown);
    assert!(out_big.limited);
    assert!(out_big.to_facts().is_empty());

    // 2. Section offset overflow (PointerToRawData + SizeOfRawData > u32::MAX).
    let overflow_pe = build_pe_bytes(
        0x80,
        0xE0,
        &[PeSectionSpec {
            raw_size: 0x2000,
            raw_ptr: 0xFFFF_F000,
        }],
        0x1000,
    );
    let out_ovf = check_pe_both_sources(&overflow_pe);
    assert_eq!(out_ovf.payload, PayloadState::Unknown);
    assert!(out_ovf.limited);
    assert!(out_ovf.to_facts().is_empty());

    // 3. Truncated PE (max_section_end > window.size).
    let truncated_pe = build_pe_bytes(
        0x80,
        0xE0,
        &[PeSectionSpec {
            raw_size: 0x2000,
            raw_ptr: 0x0400,
        }],
        0x1000,
    );
    let out_trunc = check_pe_both_sources(&truncated_pe);
    assert_eq!(out_trunc.payload, PayloadState::Unknown);
    assert!(out_trunc.limited);
    assert!(out_trunc.to_facts().is_empty());

    // 4. Corrupt e_lfanew (< 0x40 and u32::MAX) and short MZ (< 0x40).
    let mut small_lfanew = build_pe_bytes(0x80, 0xE0, &[], 0x400);
    small_lfanew[0x3C..0x40].copy_from_slice(&0x20u32.to_le_bytes());
    assert!(check_pe_both_sources(&small_lfanew).limited);

    let mut max_lfanew = build_pe_bytes(0x80, 0xE0, &[], 0x400);
    max_lfanew[0x3C..0x40].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(check_pe_both_sources(&max_lfanew).limited);

    assert!(check_pe_both_sources(b"MZ\x90\x00").limited);
}

#[test]
fn pe_overlay_extra_reads_exhausted_or_short_is_mixed_limited_null_format() {
    let pe_end = DEFAULT_HEAD_BYTES + 4096;
    let total_size = pe_end + 8192 + DEFAULT_TAIL_BYTES;
    let sections = [PeSectionSpec {
        raw_size: (pe_end - 0x400) as u32,
        raw_ptr: 0x400,
    }];
    let mut pe = build_pe_bytes(0x80, 0xE0, &sections, total_size);
    pe[pe_end..pe_end + 6].copy_from_slice(b"7z\xBC\xAF\x27\x1C");

    // Exhaust extra reads beforehand.
    let mut seekable = SeekableSource::new(Cursor::new(pe.as_slice())).unwrap();
    let _ = seekable.read_extra(pe_end as u64, 4).unwrap();
    let _ = seekable.read_extra(pe_end as u64, 4).unwrap();
    assert_eq!(seekable.remaining_extra_reads(), 0);

    let out_exh = check_pe_overlay(&mut seekable, test_probe_overlay);
    assert_eq!(out_exh.payload, PayloadState::Mixed);
    assert!(out_exh.limited);
    assert_eq!(out_exh.overlay_offset, Some(pe_end as u64));
    assert_eq!(
        out_exh.overlay_size,
        Some((8192 + DEFAULT_TAIL_BYTES) as u64)
    );
    assert_eq!(out_exh.overlay_format, None);
    assert_eq!(
        out_exh.to_facts().get("overlay_format"),
        Some(&JcsValue::Null)
    );

    // Short extra data in VectorSource (< min(overlay_size, 4096) == 4096).
    let mut vector_short = VectorSource::new(
        pe[..DEFAULT_HEAD_BYTES].to_vec(),
        pe[total_size - DEFAULT_TAIL_BYTES..].to_vec(),
        total_size as u64,
        vec![(pe_end as u64, pe[pe_end..pe_end + 128].to_vec())],
    )
    .unwrap();
    let out_short = check_pe_overlay(&mut vector_short, test_probe_overlay);
    assert_eq!(out_short.payload, PayloadState::Mixed);
    assert!(out_short.limited);
    assert_eq!(out_short.overlay_format, None);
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

#[allow(clippy::too_many_arguments)]
fn build_cfb_image(
    major_version: u16,
    sector_shift: u16,
    first_dir_sector: u32,
    fat_sectors: &[u32],
    dir_entries: &[CfbStreamSpec],
    dir_sector_ids: &[u32],
    total_size: usize,
    fat_overrides: &[(u32, u32)],
) -> Vec<u8> {
    let sector_size = 1usize << sector_shift;
    let mut buf = vec![0u8; total_size];

    buf[0..8].copy_from_slice(&CFB_MAGIC);
    buf[24..26].copy_from_slice(&0x003Eu16.to_le_bytes());
    buf[26..28].copy_from_slice(&major_version.to_le_bytes());
    buf[28..30].copy_from_slice(&0xFFFEu16.to_le_bytes());
    buf[30..32].copy_from_slice(&sector_shift.to_le_bytes());
    buf[32..34].copy_from_slice(&6u16.to_le_bytes());
    buf[44..48].copy_from_slice(&(fat_sectors.len() as u32).to_le_bytes());
    buf[48..52].copy_from_slice(&first_dir_sector.to_le_bytes());
    buf[56..60].copy_from_slice(&4096u32.to_le_bytes());
    buf[60..64].copy_from_slice(&ENDOFCHAIN.to_le_bytes());
    buf[68..72].copy_from_slice(&ENDOFCHAIN.to_le_bytes());

    for slot in 0..109 {
        let val = fat_sectors.get(slot).copied().unwrap_or(NOSTREAM);
        let off = 76 + slot * 4;
        buf[off..off + 4].copy_from_slice(&val.to_le_bytes());
    }

    // Initialize FAT sectors as FREESECT (0xFFFFFFFF), mark FAT sectors + dir chain.
    let entries_per_fat = sector_size / 4;
    for &fat_sec in fat_sectors {
        let start = (fat_sec as usize + 1) * sector_size;
        if start + sector_size <= buf.len() {
            for i in 0..entries_per_fat {
                let off = start + i * 4;
                buf[off..off + 4].copy_from_slice(&NOSTREAM.to_le_bytes());
            }
        }
    }

    let write_fat = |buf: &mut [u8], sec_id: u32, val: u32| {
        let fat_idx = (sec_id as usize) / entries_per_fat;
        let slot_idx = (sec_id as usize) % entries_per_fat;
        if let Some(&fat_sec) = fat_sectors.get(fat_idx) {
            let off = (fat_sec as usize + 1) * sector_size + slot_idx * 4;
            if off + 4 <= buf.len() {
                buf[off..off + 4].copy_from_slice(&val.to_le_bytes());
            }
        }
    };

    for &fat_sec in fat_sectors {
        write_fat(&mut buf, fat_sec, FATSECT);
    }
    for (idx, &dir_sec) in dir_sector_ids.iter().enumerate() {
        let next = dir_sector_ids.get(idx + 1).copied().unwrap_or(ENDOFCHAIN);
        write_fat(&mut buf, dir_sec, next);
    }
    for &(sec_id, val) in fat_overrides {
        write_fat(&mut buf, sec_id, val);
    }

    let entries_per_dir_sec = sector_size / 128;
    for (idx, spec) in dir_entries.iter().enumerate() {
        let sec_idx = idx / entries_per_dir_sec;
        let in_sec = idx % entries_per_dir_sec;
        if let Some(&dir_sec) = dir_sector_ids.get(sec_idx) {
            let off = (dir_sec as usize + 1) * sector_size + in_sec * 128;
            if off + 128 <= buf.len() {
                buf[off + 66] = spec.obj_type;
                buf[off + 68..off + 72].copy_from_slice(&spec.left_sid.to_le_bytes());
                buf[off + 72..off + 76].copy_from_slice(&spec.right_sid.to_le_bytes());
                buf[off + 76..off + 80].copy_from_slice(&spec.child_sid.to_le_bytes());
                buf[off + 116..off + 120].copy_from_slice(&spec.start_sector.to_le_bytes());
                if major_version == 3 {
                    buf[off + 120..off + 124]
                        .copy_from_slice(&(spec.stream_size as u32).to_le_bytes());
                } else {
                    buf[off + 120..off + 128].copy_from_slice(&spec.stream_size.to_le_bytes());
                }
            }
        }
    }

    buf
}

fn check_cfb_both_sources(data: &[u8]) -> CfbCabStreamsOutcome {
    let mut seekable = SeekableSource::new(Cursor::new(data)).unwrap();
    let mut vector = VectorSource::from_slice(data);
    let out_s = check_cfb_cab_streams(&mut seekable);
    let out_v = check_cfb_cab_streams(&mut vector);
    assert_eq!(out_s, out_v, "SeekableSource and VectorSource disagreed");
    out_s
}

fn check_cfb_both_sources_with_extra(data: &[u8], extra_offsets: &[u64]) -> CfbCabStreamsOutcome {
    let mut seekable = SeekableSource::new(Cursor::new(data)).unwrap();
    let extra = extra_offsets
        .iter()
        .map(|&off| {
            let start = off as usize;
            let end = (start + 4).min(data.len());
            (off, data[start..end].to_vec())
        })
        .collect();
    let mut vector = VectorSource::new(
        data[..DEFAULT_HEAD_BYTES.min(data.len())].to_vec(),
        data[data.len().saturating_sub(DEFAULT_TAIL_BYTES)..].to_vec(),
        data.len() as u64,
        extra,
    )
    .unwrap();
    let out_s = check_cfb_cab_streams(&mut seekable);
    let out_v = check_cfb_cab_streams(&mut vector);
    assert_eq!(out_s, out_v, "SeekableSource and VectorSource disagreed");
    out_s
}

#[test]
fn cfb_zero_cab_streams() {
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
            start_sector: 2,
            stream_size: 8192,
        },
    ];
    let mut img = build_cfb_image(3, 9, 1, &[0], &entries, &[1], 16 * 512, &[]);
    // Stream 1 at sector 2 (offset 1536) is NOT MSCF.
    img[3 * 512..3 * 512 + 4].copy_from_slice(b"TEST");

    let out = check_cfb_both_sources(&img);
    assert_eq!(out.payload, PayloadState::Unknown);
    assert!(!out.limited);
    assert_eq!(out.cab_streams, 0);
    assert_eq!(out.cab_bytes, 0);
    assert_eq!(out.unprobed_candidates, 0);
}

#[test]
fn cfb_picks_largest_two_in_gap_and_tie_breaks_by_dir_id() {
    // Place 4 root streams in the unread gap (> 64 KiB, < size - 64 KiB) of a ~256 KiB file.
    // sector_size = 512:
    //   dir_id 1: size 4096  (MSCF, should NOT be probed because top 2 are larger)
    //   dir_id 2: size 8192  (non-MSCF, 2nd largest -> probed, not counted)
    //   dir_id 3: size 16384 (MSCF, largest -> probed, counted)
    //   dir_id 4: size 4096  (MSCF)
    let total_size = DEFAULT_HEAD_BYTES + DEFAULT_TAIL_BYTES + 128 * 1024;
    let s1_sec = 140u32; // (140+1)*512 = 72192 (in unread gap)
    let s2_sec = 160u32;
    let s3_sec = 180u32;
    let s4_sec = 220u32;

    let entries = [
        CfbStreamSpec {
            obj_type: 5,
            left_sid: NOSTREAM,
            right_sid: NOSTREAM,
            child_sid: 2,
            start_sector: ENDOFCHAIN,
            stream_size: 0,
        },
        CfbStreamSpec {
            obj_type: 2,
            left_sid: NOSTREAM,
            right_sid: NOSTREAM,
            child_sid: NOSTREAM,
            start_sector: s1_sec,
            stream_size: 4096,
        },
        CfbStreamSpec {
            obj_type: 2,
            left_sid: 1,
            right_sid: 3,
            child_sid: NOSTREAM,
            start_sector: s2_sec,
            stream_size: 8192,
        },
        CfbStreamSpec {
            obj_type: 2,
            left_sid: NOSTREAM,
            right_sid: 4,
            child_sid: NOSTREAM,
            start_sector: s3_sec,
            stream_size: 16384,
        },
        CfbStreamSpec {
            obj_type: 2,
            left_sid: NOSTREAM,
            right_sid: NOSTREAM,
            child_sid: NOSTREAM,
            start_sector: s4_sec,
            stream_size: 4096,
        },
    ];

    let mut img = build_cfb_image(3, 9, 1, &[0], &entries, &[1, 2], total_size, &[]);
    let off = |sec: u32| (sec as usize + 1) * 512;
    img[off(s1_sec)..off(s1_sec) + 4].copy_from_slice(b"MSCF");
    img[off(s2_sec)..off(s2_sec) + 4].copy_from_slice(b"DATA");
    img[off(s3_sec)..off(s3_sec) + 4].copy_from_slice(b"MSCF");
    img[off(s4_sec)..off(s4_sec) + 4].copy_from_slice(b"MSCF");

    let mut seekable = SeekableSource::new(Cursor::new(img.as_slice())).unwrap();
    let out_s = check_cfb_cab_streams(&mut seekable);
    assert_eq!(seekable.remaining_extra_reads(), 0); // Exactly 2 extra reads used for top 2!
    assert_eq!(out_s.payload, PayloadState::Unknown);
    assert!(!out_s.limited);
    assert_eq!(out_s.cab_streams, 1);
    assert_eq!(out_s.cab_bytes, 16384);
    assert_eq!(out_s.unprobed_candidates, 0);

    // Tie-break test: 3 equal-sized streams (10_000 B): dir_id 1 (MSCF), dir_id 2 (MSCF), dir_id 3 (DATA).
    // Top 2 by dir_id ASC must be dir_id 1 and dir_id 2 -> both MSCF -> 2 streams, 20_000 bytes.
    let tie_entries = [
        CfbStreamSpec {
            obj_type: 5,
            left_sid: NOSTREAM,
            right_sid: NOSTREAM,
            child_sid: 2,
            start_sector: ENDOFCHAIN,
            stream_size: 0,
        },
        CfbStreamSpec {
            obj_type: 2,
            left_sid: NOSTREAM,
            right_sid: NOSTREAM,
            child_sid: NOSTREAM,
            start_sector: s1_sec,
            stream_size: 10_000,
        },
        CfbStreamSpec {
            obj_type: 2,
            left_sid: 1,
            right_sid: 3,
            child_sid: NOSTREAM,
            start_sector: s2_sec,
            stream_size: 10_000,
        },
        CfbStreamSpec {
            obj_type: 2,
            left_sid: NOSTREAM,
            right_sid: NOSTREAM,
            child_sid: NOSTREAM,
            start_sector: s3_sec,
            stream_size: 10_000,
        },
    ];
    let mut tie_img = build_cfb_image(3, 9, 1, &[0], &tie_entries, &[1], total_size, &[]);
    tie_img[off(s1_sec)..off(s1_sec) + 4].copy_from_slice(b"MSCF");
    tie_img[off(s2_sec)..off(s2_sec) + 4].copy_from_slice(b"MSCF");
    tie_img[off(s3_sec)..off(s3_sec) + 4].copy_from_slice(b"DATA");

    let out_tie =
        check_cfb_both_sources_with_extra(&tie_img, &[off(s1_sec) as u64, off(s2_sec) as u64]);
    assert!(!out_tie.limited);
    assert_eq!(out_tie.cab_streams, 2);
    assert_eq!(out_tie.cab_bytes, 20_000);
    assert_eq!(out_tie.unprobed_candidates, 0);
}

#[test]
fn cfb_mini_stream_entries_are_ignored_even_if_pointing_to_mscf() {
    // dir_id 1: 4095 bytes (< 4096 -> mini-stream) pointing at sector 2 containing "MSCF" -> ignored.
    // dir_id 2: 4096 bytes (== 4096 -> regular stream) pointing at sector 3 containing "MSCF" -> counted!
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
            right_sid: 2,
            child_sid: NOSTREAM,
            start_sector: 2,
            stream_size: 4095,
        },
        CfbStreamSpec {
            obj_type: 2,
            left_sid: NOSTREAM,
            right_sid: NOSTREAM,
            child_sid: NOSTREAM,
            start_sector: 3,
            stream_size: 4096,
        },
    ];
    let mut img = build_cfb_image(3, 9, 1, &[0], &entries, &[1], 16 * 512, &[]);
    img[3 * 512..3 * 512 + 4].copy_from_slice(b"MSCF");
    img[4 * 512..4 * 512 + 4].copy_from_slice(b"MSCF");

    let out = check_cfb_both_sources(&img);
    assert!(!out.limited);
    assert_eq!(out.cab_streams, 1);
    assert_eq!(out.cab_bytes, 4096);
    assert_eq!(out.unprobed_candidates, 0);
}

#[test]
fn cfb_v4_4096_byte_sectors_and_64bit_sizes() {
    let total_size = DEFAULT_HEAD_BYTES + DEFAULT_TAIL_BYTES + 64 * 1024;
    let stream_sec = 20u32; // (20 + 1) * 4096 = 86_016 (unread gap)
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
            stream_size: 65_536,
        },
    ];
    let mut img = build_cfb_image(4, 12, 1, &[0], &entries, &[1], total_size, &[]);
    let stream_off = (stream_sec as usize + 1) * 4096;
    img[stream_off..stream_off + 4].copy_from_slice(b"MSCF");

    let out = check_cfb_both_sources_with_extra(&img, &[stream_off as u64]);
    assert!(!out.limited);
    assert_eq!(out.cab_streams, 1);
    assert_eq!(out.cab_bytes, 65_536);
    assert_eq!(out.unprobed_candidates, 0);
}

#[test]
fn cfb_fat_or_dir_chain_exceeding_head_sets_limited() {
    // Directory sector 1 in head, chained to directory sector 200 (offset > 64 KiB).
    let total_size = 250 * 512;
    let entries = [CfbStreamSpec {
        obj_type: 5,
        left_sid: NOSTREAM,
        right_sid: NOSTREAM,
        child_sid: NOSTREAM,
        start_sector: ENDOFCHAIN,
        stream_size: 0,
    }];
    let img1 = build_cfb_image(3, 9, 1, &[0], &entries, &[1, 200], total_size, &[]);
    let out1 = check_cfb_both_sources(&img1);
    assert_eq!(out1.payload, PayloadState::Unknown);
    assert!(out1.limited);

    // FAT sector itself outside head (sector 200).
    let img2 = build_cfb_image(3, 9, 1, &[200], &entries, &[1], total_size, &[]);
    let out2 = check_cfb_both_sources(&img2);
    assert_eq!(out2.payload, PayloadState::Unknown);
    assert!(out2.limited);
}

#[test]
fn cfb_extra_reads_exhausted_increments_unprobed_candidates_and_sets_limited() {
    let total_size = DEFAULT_HEAD_BYTES + DEFAULT_TAIL_BYTES + 128 * 1024;
    let s1_sec = 150u32;
    let s2_sec = 170u32;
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
            right_sid: 2,
            child_sid: NOSTREAM,
            start_sector: s1_sec,
            stream_size: 20_000,
        },
        CfbStreamSpec {
            obj_type: 2,
            left_sid: NOSTREAM,
            right_sid: NOSTREAM,
            child_sid: NOSTREAM,
            start_sector: s2_sec,
            stream_size: 10_000,
        },
    ];
    let mut img = build_cfb_image(3, 9, 1, &[0], &entries, &[1], total_size, &[]);
    let off = |sec: u32| (sec as usize + 1) * 512;
    img[off(s1_sec)..off(s1_sec) + 4].copy_from_slice(b"MSCF");
    img[off(s2_sec)..off(s2_sec) + 4].copy_from_slice(b"MSCF");

    // 1 extra read already spent -> only largest candidate (20_000) is probed; 2nd is unprobed.
    let mut seekable_1 = SeekableSource::new(Cursor::new(img.as_slice())).unwrap();
    let _ = seekable_1.read_extra(off(s1_sec) as u64, 4).unwrap();
    let out_1 = check_cfb_cab_streams(&mut seekable_1);
    assert!(out_1.limited);
    assert_eq!(out_1.cab_streams, 1);
    assert_eq!(out_1.cab_bytes, 20_000);
    assert_eq!(out_1.unprobed_candidates, 1);

    // 0 extra reads available -> both candidates unprobed.
    let mut vector_0 = VectorSource::from_slice_with_budget(
        &img,
        SeedArcBudget {
            extra_reads: 0,
            ..SeedArcBudget::DEFAULT
        },
    );
    let out_0 = check_cfb_cab_streams(&mut vector_0);
    assert!(out_0.limited);
    assert_eq!(out_0.cab_streams, 0);
    assert_eq!(out_0.cab_bytes, 0);
    assert_eq!(out_0.unprobed_candidates, 2);

    let facts = out_0.to_facts();
    assert_eq!(facts.get("cab_streams"), Some(&JcsValue::UInt(0)));
    assert_eq!(facts.get("cab_bytes"), Some(&JcsValue::UInt(0)));
    assert_eq!(facts.get("unprobed_candidates"), Some(&JcsValue::UInt(2)));
}

#[test]
fn cfb_cycles_max_entries_and_invalid_sector_size() {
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
            left_sid: 1, // self-cycle in BST!
            right_sid: NOSTREAM,
            child_sid: NOSTREAM,
            start_sector: 2,
            stream_size: 4096,
        },
    ];
    let mut bst_cycle = build_cfb_image(3, 9, 1, &[0], &entries, &[1], 16 * 512, &[]);
    bst_cycle[3 * 512..3 * 512 + 4].copy_from_slice(b"MSCF");
    let out_bst = check_cfb_both_sources(&bst_cycle);
    assert!(out_bst.limited);
    assert_eq!(out_bst.payload, PayloadState::Unknown);

    // Directory FAT cycle (dir sector 1 -> 1).
    let dir_cycle = build_cfb_image(3, 9, 1, &[0], &entries, &[1], 16 * 512, &[(1, 1)]);
    let out_dir_cycle = check_cfb_both_sources(&dir_cycle);
    assert!(out_dir_cycle.limited);

    // Invalid sector shift (10 = 1024 bytes, forbidden by spec).
    let mut bad_shift = build_cfb_image(3, 9, 1, &[0], &entries, &[1], 16 * 512, &[]);
    bad_shift[30..32].copy_from_slice(&10u16.to_le_bytes());
    let out_shift = check_cfb_both_sources(&bad_shift);
    assert!(out_shift.limited);
    assert_eq!(out_shift.cab_streams, 0);
    assert_eq!(out_shift.cab_bytes, 0);

    // Max entries cap enforced cleanly.
    let mut ok_img = build_cfb_image(
        3,
        9,
        1,
        &[0],
        &[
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
                start_sector: 2,
                stream_size: 4096,
            },
        ],
        &[1],
        16 * 512,
        &[],
    );
    ok_img[3 * 512..3 * 512 + 4].copy_from_slice(b"MSCF");
    let mut src_cap = VectorSource::from_slice(&ok_img);
    let out_cap = check_cfb_cab_streams_with_max_entries(&mut src_cap, 2);
    assert!(out_cap.limited);

    // Truncated header (< 512 B) & invalid magic.
    assert!(check_cfb_both_sources(&CFB_MAGIC).limited);
    assert!(check_cfb_both_sources(&[0u8; 512]).limited);
}

#[test]
fn cfb_real_fixtures_behavior() {
    for path in [
        "fixtures/plain_cfb.cfb",
        "fixtures/true_doc.doc",
        "fixtures/fake_doc_cfb.doc",
    ] {
        let bytes = fs::read(Path::new(path)).unwrap();
        let out = check_cfb_both_sources(&bytes);
        assert_eq!(out.payload, PayloadState::Unknown, "{path}");
        assert!(!out.limited, "{path} should not be limited");
        assert_eq!(out.cab_streams, 0, "{path}");
        assert_eq!(out.cab_bytes, 0, "{path}");
        assert_eq!(out.unprobed_candidates, 0, "{path}");
    }

    // Note: `fixtures/cfb_cyclic_chain.doc` has its cycle in stream 1's FAT chain (sector 2 <-> 3),
    // while its directory chain ends cleanly at sector 1 and stream 1 is not MSCF.
    let cyclic = fs::read(Path::new("fixtures/cfb_cyclic_chain.doc")).unwrap();
    let out_cyclic = check_cfb_both_sources(&cyclic);
    assert_eq!(out_cyclic.payload, PayloadState::Unknown);
    assert!(!out_cyclic.limited);
    assert_eq!(out_cyclic.cab_streams, 0);
    assert_eq!(out_cyclic.cab_bytes, 0);
    assert_eq!(out_cyclic.unprobed_candidates, 0);

    let mut res = SeedArcResult::unknown();
    res.container = Some("cfb".to_string());
    out_cyclic.apply_to_result(&mut res);
    let jcs = res.to_jcs_string().unwrap();
    let expected: BTreeMap<&str, u64> = BTreeMap::from([
        ("cab_bytes", 0),
        ("cab_streams", 0),
        ("unprobed_candidates", 0),
    ]);
    for (k, v) in expected {
        assert!(jcs.contains(&format!("\"{k}\":{v}")));
    }
}
