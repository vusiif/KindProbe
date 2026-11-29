use std::fs::File;
use std::io::Cursor;
use std::path::Path;

use kindprobe::export::jcs::JcsValue;
use kindprobe::seedarc::zip_facts::{
    check_zip_central_directory, check_zip_central_directory_with_max_entries,
    ZipCentralDirectoryOutcome, ZipCentralDirectoryStats, DEFAULT_MAX_ZIP_ENTRIES,
    FACT_COMPRESSED_BYTES, FACT_COMPRESSED_ENTRIES, FACT_ENTRIES, FACT_STORED_BYTES,
    FACT_STORED_ENTRIES,
};
use kindprobe::seedarc::{
    ExtraReadError, ExtraSource, InputWindow, PayloadState, SeedArcBudget, SeedArcResult,
    SeekableSource, VectorSource, DEFAULT_HEAD_BYTES, DEFAULT_TAIL_BYTES,
    DEFAULT_ZIP_DIRECTORY_BYTES,
};

struct SpySource<S> {
    inner: S,
    extra_calls: usize,
    zip_dir_calls: usize,
}

impl<S> SpySource<S> {
    fn new(inner: S) -> Self {
        Self {
            inner,
            extra_calls: 0,
            zip_dir_calls: 0,
        }
    }
}

impl<S: ExtraSource> ExtraSource for SpySource<S> {
    fn window(&self) -> InputWindow<'_> {
        self.inner.window()
    }

    fn budget(&self) -> SeedArcBudget {
        self.inner.budget()
    }

    fn read_extra(&mut self, offset: u64, max_len: usize) -> Result<Vec<u8>, ExtraReadError> {
        self.extra_calls += 1;
        self.inner.read_extra(offset, max_len)
    }

    fn read_zip_directory(&mut self, offset: u64, len: usize) -> Result<Vec<u8>, ExtraReadError> {
        self.zip_dir_calls += 1;
        self.inner.read_zip_directory(offset, len)
    }

    fn remaining_extra_reads(&self) -> usize {
        self.inner.remaining_extra_reads()
    }

    fn zip_directory_used(&self) -> bool {
        self.inner.zip_directory_used()
    }
}

fn push_cd_entry(
    buf: &mut Vec<u8>,
    name: &[u8],
    method: u16,
    comp_size: u32,
    uncomp_size: u32,
    extra: &[u8],
    local_header_offset: u32,
) {
    buf.extend_from_slice(b"PK\x01\x02");
    buf.extend_from_slice(&20u16.to_le_bytes()); // version made by
    buf.extend_from_slice(&20u16.to_le_bytes()); // version needed
    buf.extend_from_slice(&0u16.to_le_bytes()); // flags
    buf.extend_from_slice(&method.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes()); // mod time
    buf.extend_from_slice(&0u16.to_le_bytes()); // mod date
    buf.extend_from_slice(&0u32.to_le_bytes()); // crc32
    buf.extend_from_slice(&comp_size.to_le_bytes());
    buf.extend_from_slice(&uncomp_size.to_le_bytes());
    buf.extend_from_slice(&(name.len() as u16).to_le_bytes());
    buf.extend_from_slice(&(extra.len() as u16).to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes()); // comment len
    buf.extend_from_slice(&0u16.to_le_bytes()); // disk start
    buf.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
    buf.extend_from_slice(&0u32.to_le_bytes()); // external attrs
    buf.extend_from_slice(&local_header_offset.to_le_bytes());
    buf.extend_from_slice(name);
    buf.extend_from_slice(extra);
}

fn build_eocd(entries: u16, cd_size: u32, cd_offset: u32, comment: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(22 + comment.len());
    out.extend_from_slice(b"PK\x05\x06");
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&entries.to_le_bytes());
    out.extend_from_slice(&entries.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&(comment.len() as u16).to_le_bytes());
    out.extend_from_slice(comment);
    out
}

fn build_zip64_eocd(entries: u64, cd_size: u64, cd_offset: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(56);
    out.extend_from_slice(b"PK\x06\x06");
    out.extend_from_slice(&44u64.to_le_bytes()); // size of remaining record
    out.extend_from_slice(&45u16.to_le_bytes()); // version made by
    out.extend_from_slice(&45u16.to_le_bytes()); // version needed
    out.extend_from_slice(&0u32.to_le_bytes()); // disk number
    out.extend_from_slice(&0u32.to_le_bytes()); // disk with cd
    out.extend_from_slice(&entries.to_le_bytes());
    out.extend_from_slice(&entries.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out
}

fn build_zip64_locator(z64_eocd_offset: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(20);
    out.extend_from_slice(b"PK\x06\x07");
    out.extend_from_slice(&0u32.to_le_bytes()); // disk with z64 eocd
    out.extend_from_slice(&z64_eocd_offset.to_le_bytes());
    out.extend_from_slice(&1u32.to_le_bytes()); // total disks
    out
}

fn build_zip_bytes(prefix_len: usize, cd: &[u8], entries: u16, comment: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; prefix_len];
    if prefix_len >= 4 {
        out[0..4].copy_from_slice(b"PK\x03\x04");
    }
    let cd_offset = out.len() as u32;
    out.extend_from_slice(cd);
    let eocd = build_eocd(entries, cd.len() as u32, cd_offset, comment);
    out.extend_from_slice(&eocd);
    out
}

fn zip64_extra_chunk(fields: &[u64]) -> Vec<u8> {
    let data_len = (fields.len() * 8) as u16;
    let mut extra = Vec::with_capacity(4 + data_len as usize);
    extra.extend_from_slice(&0x0001u16.to_le_bytes());
    extra.extend_from_slice(&data_len.to_le_bytes());
    for &val in fields {
        extra.extend_from_slice(&val.to_le_bytes());
    }
    extra
}

fn assert_limited_outcome(outcome: &ZipCentralDirectoryOutcome) {
    assert!(outcome.limited, "expected limited=true, got {outcome:?}");
    assert_eq!(outcome.payload, PayloadState::Unknown);
    assert_eq!(outcome.stats, None);

    let facts = outcome.into_facts();
    assert_eq!(facts.len(), 5);
    for key in [
        FACT_ENTRIES,
        FACT_STORED_ENTRIES,
        FACT_STORED_BYTES,
        FACT_COMPRESSED_ENTRIES,
        FACT_COMPRESSED_BYTES,
    ] {
        assert_eq!(
            facts.get(key),
            Some(&JcsValue::Null),
            "expected {key} to be null when limited"
        );
    }
}

fn assert_stats_facts(outcome: &ZipCentralDirectoryOutcome, expected: ZipCentralDirectoryStats) {
    assert!(!outcome.limited, "expected limited=false, got {outcome:?}");
    assert_eq!(outcome.stats, Some(expected));
    assert_eq!(outcome.payload, expected.payload_state());

    let facts = outcome.into_facts();
    assert_eq!(facts.len(), 5);
    assert_eq!(
        facts.get(FACT_ENTRIES),
        Some(&JcsValue::UInt(expected.entries))
    );
    assert_eq!(
        facts.get(FACT_STORED_ENTRIES),
        Some(&JcsValue::UInt(expected.stored_entries))
    );
    assert_eq!(
        facts.get(FACT_STORED_BYTES),
        Some(&JcsValue::UInt(expected.stored_bytes))
    );
    assert_eq!(
        facts.get(FACT_COMPRESSED_ENTRIES),
        Some(&JcsValue::UInt(expected.compressed_entries))
    );
    assert_eq!(
        facts.get(FACT_COMPRESSED_BYTES),
        Some(&JcsValue::UInt(expected.compressed_bytes))
    );
}

#[test]
fn cd_inside_tail_uses_zero_zip_directory_reads() {
    let mut cd = Vec::new();
    push_cd_entry(&mut cd, b"a.bin", 0, 100, 100, &[], 0);
    push_cd_entry(&mut cd, b"b.bin", 8, 250, 1000, &[], 130);

    // Put 200 KiB of payload before CD so head and tail are disjoint, while CD+EOCD fits in <=64 KiB tail.
    let data = build_zip_bytes(200_000, &cd, 2, &[]);
    assert!(cd.len() + 22 <= DEFAULT_TAIL_BYTES);

    let mut spy_seek = SpySource::new(SeekableSource::new(Cursor::new(data.as_slice())).unwrap());
    let out_seek = check_zip_central_directory(&mut spy_seek);
    assert_eq!(spy_seek.zip_dir_calls, 0);
    assert_eq!(spy_seek.extra_calls, 0);
    assert!(!spy_seek.zip_directory_used());
    assert_stats_facts(
        &out_seek,
        ZipCentralDirectoryStats {
            entries: 2,
            stored_entries: 1,
            stored_bytes: 100,
            compressed_entries: 1,
            compressed_bytes: 250,
        },
    );
    assert_eq!(out_seek.payload, PayloadState::Mixed);

    let mut spy_vec = SpySource::new(VectorSource::from_slice(&data));
    let out_vec = check_zip_central_directory(&mut spy_vec);
    assert_eq!(spy_vec.zip_dir_calls, 0);
    assert_eq!(spy_vec.extra_calls, 0);
    assert_eq!(out_seek, out_vec);
}

#[test]
fn cd_between_64k_and_1m_uses_single_zip_directory_read() {
    let mut cd = Vec::new();
    // 2,000 entries * 54 bytes = 108,000 bytes (> 64 KiB, <= 1 MiB)
    for i in 0..2_000u32 {
        let name = format!("f{i:04}.dat");
        push_cd_entry(&mut cd, name.as_bytes(), 8, 120, 500, &[], i * 160);
    }
    assert!(cd.len() > DEFAULT_TAIL_BYTES);
    assert!(cd.len() <= DEFAULT_ZIP_DIRECTORY_BYTES);

    let prefix_len = 80_000usize;
    let cd_offset = prefix_len as u64;
    let data = build_zip_bytes(prefix_len, &cd, 2_000, &[]);

    let mut spy_seek = SpySource::new(SeekableSource::new(Cursor::new(data.as_slice())).unwrap());
    let out_seek = check_zip_central_directory(&mut spy_seek);
    assert_eq!(spy_seek.zip_dir_calls, 1);
    assert_eq!(spy_seek.extra_calls, 0);
    assert!(spy_seek.zip_directory_used());
    assert_stats_facts(
        &out_seek,
        ZipCentralDirectoryStats {
            entries: 2_000,
            stored_entries: 0,
            stored_bytes: 0,
            compressed_entries: 2_000,
            compressed_bytes: 2_000 * 120,
        },
    );
    assert_eq!(out_seek.payload, PayloadState::Compressed);

    let vec_src = VectorSource::new(
        data[..DEFAULT_HEAD_BYTES].to_vec(),
        data[data.len() - DEFAULT_TAIL_BYTES..].to_vec(),
        data.len() as u64,
        vec![(cd_offset, cd.clone())],
    )
    .unwrap();
    let mut spy_vec = SpySource::new(vec_src);
    let out_vec = check_zip_central_directory(&mut spy_vec);
    assert_eq!(spy_vec.zip_dir_calls, 1);
    assert_eq!(spy_vec.extra_calls, 0);
    assert_eq!(out_seek, out_vec);
}

#[test]
fn cd_over_1mib_is_limited_with_null_facts_and_zero_reads() {
    // Exact 1 MiB (1_048_576 B) boundary with 4,096 entries * 256 B each succeeds with 1 read.
    let mut cd_exact = Vec::with_capacity(DEFAULT_ZIP_DIRECTORY_BYTES);
    let name_210 = [b'x'; 210]; // 46 + 210 = 256 bytes
    for i in 0..4_096u32 {
        push_cd_entry(&mut cd_exact, &name_210, 8, 10, 20, &[], i * 64);
    }
    assert_eq!(cd_exact.len(), DEFAULT_ZIP_DIRECTORY_BYTES);
    let data_exact = build_zip_bytes(64, &cd_exact, 4_096, &[]);
    let mut spy_exact =
        SpySource::new(SeekableSource::new(Cursor::new(data_exact.as_slice())).unwrap());
    let out_exact = check_zip_central_directory(&mut spy_exact);
    assert_eq!(spy_exact.zip_dir_calls, 1);
    assert_stats_facts(
        &out_exact,
        ZipCentralDirectoryStats {
            entries: 4_096,
            stored_entries: 0,
            stored_bytes: 0,
            compressed_entries: 4_096,
            compressed_bytes: 40_960,
        },
    );

    // 1_048_577 B (> 1 MiB) is rejected with 0 reads, limited = true, all 5 null, Unknown.
    let mut cd_over = cd_exact;
    cd_over.truncate(DEFAULT_ZIP_DIRECTORY_BYTES - 256);
    let name_211 = [b'y'; 211]; // 46 + 211 = 257 bytes -> total 1_048_577 bytes
    push_cd_entry(&mut cd_over, &name_211, 8, 10, 20, &[], 0);
    assert_eq!(cd_over.len(), DEFAULT_ZIP_DIRECTORY_BYTES + 1);

    let data = build_zip_bytes(64, &cd_over, 4_096, &[]);
    let mut spy = SpySource::new(SeekableSource::new(Cursor::new(data.as_slice())).unwrap());
    let outcome = check_zip_central_directory(&mut spy);
    assert_eq!(spy.zip_dir_calls, 0);
    assert_eq!(spy.extra_calls, 0);
    assert_limited_outcome(&outcome);
}

#[test]
fn payload_states_empty_dir_plus_compressed_stored_and_mixed() {
    // 1. 0-entry empty ZIP -> None
    let empty_data = build_zip_bytes(0, &[], 0, &[]);
    let mut empty_src = SeekableSource::new(Cursor::new(empty_data.as_slice())).unwrap();
    let empty_out = check_zip_central_directory(&mut empty_src);
    assert_stats_facts(
        &empty_out,
        ZipCentralDirectoryStats {
            entries: 0,
            stored_entries: 0,
            stored_bytes: 0,
            compressed_entries: 0,
            compressed_bytes: 0,
        },
    );
    assert_eq!(empty_out.payload, PayloadState::None);

    // 2. 0-byte directory entries (method 0, uncomp 0) + compressed entries -> Compressed
    let mut dir_plus_comp = Vec::new();
    push_cd_entry(&mut dir_plus_comp, b"assets/", 0, 0, 0, &[], 0);
    push_cd_entry(&mut dir_plus_comp, b"assets/nested/", 0, 0, 0, &[], 40);
    push_cd_entry(
        &mut dir_plus_comp,
        b"assets/data.bin",
        8,
        512,
        2048,
        &[],
        80,
    );
    let dpc_data = build_zip_bytes(128, &dir_plus_comp, 3, &[]);
    let mut dpc_src = SeekableSource::new(Cursor::new(dpc_data.as_slice())).unwrap();
    let dpc_out = check_zip_central_directory(&mut dpc_src);
    assert_stats_facts(
        &dpc_out,
        ZipCentralDirectoryStats {
            entries: 3,
            stored_entries: 2,
            stored_bytes: 0,
            compressed_entries: 1,
            compressed_bytes: 512,
        },
    );
    assert_eq!(dpc_out.payload, PayloadState::Compressed);

    // 3. Pure stored (method 0, non-zero uncompressed) -> None
    let mut pure_stored = Vec::new();
    push_cd_entry(&mut pure_stored, b"raw1.bin", 0, 1024, 1024, &[], 0);
    push_cd_entry(&mut pure_stored, b"raw2.bin", 0, 2048, 2048, &[], 1100);
    let stored_data = build_zip_bytes(64, &pure_stored, 2, &[]);
    let mut stored_src = SeekableSource::new(Cursor::new(stored_data.as_slice())).unwrap();
    let stored_out = check_zip_central_directory(&mut stored_src);
    assert_stats_facts(
        &stored_out,
        ZipCentralDirectoryStats {
            entries: 2,
            stored_entries: 2,
            stored_bytes: 3072,
            compressed_entries: 0,
            compressed_bytes: 0,
        },
    );
    assert_eq!(stored_out.payload, PayloadState::None);

    // 4. Stored bytes > 0 + 0-byte compressed entry (compressed_bytes == 0) -> None
    let mut stored_plus_empty_comp = Vec::new();
    push_cd_entry(&mut stored_plus_empty_comp, b"raw.bin", 0, 500, 500, &[], 0);
    push_cd_entry(
        &mut stored_plus_empty_comp,
        b"empty_deflate.bin",
        8,
        0,
        0,
        &[],
        600,
    );
    let sec_data = build_zip_bytes(64, &stored_plus_empty_comp, 2, &[]);
    let mut sec_src = SeekableSource::new(Cursor::new(sec_data.as_slice())).unwrap();
    let sec_out = check_zip_central_directory(&mut sec_src);
    assert_stats_facts(
        &sec_out,
        ZipCentralDirectoryStats {
            entries: 2,
            stored_entries: 1,
            stored_bytes: 500,
            compressed_entries: 1,
            compressed_bytes: 0,
        },
    );
    assert_eq!(sec_out.payload, PayloadState::None);

    // 5. Mixed (stored_bytes > 0 and compressed_bytes > 0) -> Mixed
    let mut mixed = Vec::new();
    push_cd_entry(&mut mixed, b"raw.bin", 0, 128, 256, &[], 0);
    push_cd_entry(&mut mixed, b"zip.bin", 8, 64, 512, &[], 300);
    let mixed_data = build_zip_bytes(64, &mixed, 2, &[]);
    let mut mixed_src = SeekableSource::new(Cursor::new(mixed_data.as_slice())).unwrap();
    let mixed_out = check_zip_central_directory(&mut mixed_src);
    assert_stats_facts(
        &mixed_out,
        ZipCentralDirectoryStats {
            entries: 2,
            stored_entries: 1,
            stored_bytes: 256,
            compressed_entries: 1,
            compressed_bytes: 64,
        },
    );
    assert_eq!(mixed_out.payload, PayloadState::Mixed);
}

#[test]
fn zip64_eocd_and_extra_field_0x0001_parsing() {
    let uncomp_big: u64 = 5_000_000_000; // > 4 GiB
    let comp_big: u64 = 3_000_000_000;
    let only_uncomp_big: u64 = 4_500_000_000;
    let only_comp_big: u64 = 4_300_000_000;

    let mut cd = Vec::new();
    // Entry 1: stored, both 32-bit fields == 0xFFFFFFFF -> 8B uncomp, 8B comp in 0x0001
    let extra1 = zip64_extra_chunk(&[uncomp_big, uncomp_big]);
    push_cd_entry(
        &mut cd,
        b"huge_stored.bin",
        0,
        u32::MAX,
        u32::MAX,
        &extra1,
        0,
    );
    // Entry 2: deflate, both 32-bit fields == 0xFFFFFFFF -> 8B uncomp, 8B comp in 0x0001
    let extra2 = zip64_extra_chunk(&[uncomp_big, comp_big]);
    push_cd_entry(
        &mut cd,
        b"huge_comp.bin",
        8,
        u32::MAX,
        u32::MAX,
        &extra2,
        u32::MAX,
    );
    // Entry 3: deflate, only uncompressed is 0xFFFFFFFF (preceded by a non-0x0001 extra chunk)
    let mut extra3 = vec![0x55, 0x54, 0x02, 0x00, 0xAA, 0xBB];
    extra3.extend_from_slice(&zip64_extra_chunk(&[only_uncomp_big]));
    push_cd_entry(&mut cd, b"partial1.bin", 8, 777, u32::MAX, &extra3, 100);
    // Entry 4: deflate, only compressed is 0xFFFFFFFF
    let extra4 = zip64_extra_chunk(&[only_comp_big]);
    push_cd_entry(
        &mut cd,
        b"partial2.bin",
        8,
        u32::MAX,
        999,
        &extra4,
        u32::MAX,
    );
    // Entry 5: stored, only local header offset is 0xFFFFFFFF (sizes are 32-bit)
    let extra5 = zip64_extra_chunk(&[6_000_000_000]);
    push_cd_entry(&mut cd, b"offset_only.bin", 0, 42, 42, &extra5, u32::MAX);

    let cd_offset: u64 = 8_000_000_000;
    let z64_eocd_offset = cd_offset + cd.len() as u64;
    let z64_eocd = build_zip64_eocd(5, cd.len() as u64, cd_offset);
    let z64_loc = build_zip64_locator(z64_eocd_offset);
    let eocd = build_eocd(5, cd.len() as u32, u32::MAX, &[]);

    let mut tail = Vec::new();
    tail.extend_from_slice(&cd);
    tail.extend_from_slice(&z64_eocd);
    tail.extend_from_slice(&z64_loc);
    tail.extend_from_slice(&eocd);

    let total_size = cd_offset + tail.len() as u64;
    let mut head = vec![0u8; DEFAULT_HEAD_BYTES];
    head[0..4].copy_from_slice(b"PK\x03\x04");

    let mut padded_tail = vec![0u8; DEFAULT_TAIL_BYTES - tail.len()];
    padded_tail.extend_from_slice(&tail);

    let mut spy = SpySource::new(VectorSource::new(head, padded_tail, total_size, vec![]).unwrap());
    let outcome = check_zip_central_directory(&mut spy);
    assert_eq!(spy.zip_dir_calls, 0);
    assert_stats_facts(
        &outcome,
        ZipCentralDirectoryStats {
            entries: 5,
            stored_entries: 2,
            stored_bytes: uncomp_big + 42,
            compressed_entries: 3,
            compressed_bytes: comp_big + 777 + only_comp_big,
        },
    );
    assert_eq!(outcome.payload, PayloadState::Mixed);
}

#[test]
fn zip64_invalid_locator_outside_tail_or_inconsistent_is_limited() {
    let mut cd = Vec::new();
    push_cd_entry(&mut cd, b"a.bin", 8, 10, 20, &[], 0);
    let cd_offset: u64 = 1_000_000;

    // 1. ZIP64 EOCD declared outside tail
    let mut head = vec![0u8; DEFAULT_HEAD_BYTES];
    head[0..4].copy_from_slice(b"PK\x03\x04");
    let total_size = cd_offset + cd.len() as u64 + 56 + 20 + 22;
    let z64_loc_outside = build_zip64_locator(100); // outside tail
    let eocd_sentinel = build_eocd(1, cd.len() as u32, u32::MAX, &[]);
    let mut tail_outside = vec![0u8; DEFAULT_TAIL_BYTES - 42];
    tail_outside.extend_from_slice(&z64_loc_outside);
    tail_outside.extend_from_slice(&eocd_sentinel);
    let mut src_outside =
        VectorSource::new(head.clone(), tail_outside, total_size, vec![]).unwrap();
    assert_limited_outcome(&check_zip_central_directory(&mut src_outside));

    // 2. ZIP64 EOCD disagrees with non-sentinel 32-bit EOCD field (entries=1 vs z64_entries=2)
    let z64_eocd_offset = cd_offset + cd.len() as u64;
    let z64_eocd_bad = build_zip64_eocd(2, cd.len() as u64, cd_offset);
    let z64_loc_good = build_zip64_locator(z64_eocd_offset);
    let mut tail_mismatch = vec![0u8; DEFAULT_TAIL_BYTES - (56 + 20 + 22)];
    tail_mismatch.extend_from_slice(&z64_eocd_bad);
    tail_mismatch.extend_from_slice(&z64_loc_good);
    tail_mismatch.extend_from_slice(&eocd_sentinel);
    let mut src_mismatch = VectorSource::new(head, tail_mismatch, total_size, vec![]).unwrap();
    assert_limited_outcome(&check_zip_central_directory(&mut src_mismatch));

    // 3. CD entry has 0xFFFFFFFF size without 0x0001 extra field
    let mut bad_cd = Vec::new();
    push_cd_entry(&mut bad_cd, b"missing_extra.bin", 8, u32::MAX, 100, &[], 0);
    let bad_zip = build_zip_bytes(64, &bad_cd, 1, &[]);
    let mut bad_src = SeekableSource::new(Cursor::new(bad_zip.as_slice())).unwrap();
    assert_limited_outcome(&check_zip_central_directory(&mut bad_src));

    // 4. CD entry has truncated 0x0001 extra field (only 8 bytes when both sizes are 0xFFFFFFFF)
    let mut trunc_extra_cd = Vec::new();
    let short_z64 = zip64_extra_chunk(&[1234]);
    push_cd_entry(
        &mut trunc_extra_cd,
        b"short_extra.bin",
        8,
        u32::MAX,
        u32::MAX,
        &short_z64,
        0,
    );
    let trunc_zip = build_zip_bytes(64, &trunc_extra_cd, 1, &[]);
    let mut trunc_src = SeekableSource::new(Cursor::new(trunc_zip.as_slice())).unwrap();
    assert_limited_outcome(&check_zip_central_directory(&mut trunc_src));
}

#[test]
fn truncated_cd_and_entry_count_mismatch_are_limited() {
    // 1. Truncated CD header (CD declared 10 bytes larger than actual valid header, or cut short)
    let mut cd = Vec::new();
    push_cd_entry(&mut cd, b"file.txt", 0, 10, 10, &[], 0);
    let truncated_cd = &cd[..cd.len() - 3];
    let data = build_zip_bytes(64, truncated_cd, 1, &[]);
    let mut src = SeekableSource::new(Cursor::new(data.as_slice())).unwrap();
    assert_limited_outcome(&check_zip_central_directory(&mut src));

    // 2. Entry count mismatch (EOCD claims 2, CD has 1)
    let mismatch_data = build_zip_bytes(64, &cd, 2, &[]);
    let mut mismatch_src = SeekableSource::new(Cursor::new(mismatch_data.as_slice())).unwrap();
    assert_limited_outcome(&check_zip_central_directory(&mut mismatch_src));

    // 3. Corrupted signature inside CD
    let mut corrupt_cd = cd.clone();
    corrupt_cd[0] = b'X';
    let corrupt_data = build_zip_bytes(64, &corrupt_cd, 1, &[]);
    let mut corrupt_src = SeekableSource::new(Cursor::new(corrupt_data.as_slice())).unwrap();
    assert_limited_outcome(&check_zip_central_directory(&mut corrupt_src));

    // 4. CD overlaps EOCD
    let mut overlap_raw = vec![0u8; 64];
    overlap_raw[0..4].copy_from_slice(b"PK\x03\x04");
    let overlap_eocd = build_eocd(1, cd.len() as u32, 64, &[]);
    overlap_raw.extend_from_slice(&cd[..cd.len() - 4]);
    overlap_raw.extend_from_slice(&overlap_eocd);
    let mut overlap_src = SeekableSource::new(Cursor::new(overlap_raw.as_slice())).unwrap();
    assert_limited_outcome(&check_zip_central_directory(&mut overlap_src));
}

#[test]
fn max_entries_boundary_and_exceeded() {
    // Exact default max_entries (10,000) fits in 460,000 B (<= 1 MiB) and succeeds.
    let mut cd_10000 = Vec::with_capacity(DEFAULT_MAX_ZIP_ENTRIES * 46);
    for _ in 0..DEFAULT_MAX_ZIP_ENTRIES {
        push_cd_entry(&mut cd_10000, b"", 8, 1, 2, &[], 0);
    }
    let data_10000 = build_zip_bytes(64, &cd_10000, DEFAULT_MAX_ZIP_ENTRIES as u16, &[]);
    let mut src_10000 = SeekableSource::new(Cursor::new(data_10000.as_slice())).unwrap();
    let out_10000 = check_zip_central_directory(&mut src_10000);
    assert_stats_facts(
        &out_10000,
        ZipCentralDirectoryStats {
            entries: 10_000,
            stored_entries: 0,
            stored_bytes: 0,
            compressed_entries: 10_000,
            compressed_bytes: 10_000,
        },
    );

    // 10,001 entries exceeds default max_entries -> limited=true, 0 zip_dir reads.
    let mut cd_10001 = cd_10000;
    push_cd_entry(&mut cd_10001, b"", 8, 1, 2, &[], 0);
    let data_10001 = build_zip_bytes(64, &cd_10001, (DEFAULT_MAX_ZIP_ENTRIES + 1) as u16, &[]);
    let mut spy_10001 =
        SpySource::new(SeekableSource::new(Cursor::new(data_10001.as_slice())).unwrap());
    let out_10001 = check_zip_central_directory(&mut spy_10001);
    assert_eq!(spy_10001.zip_dir_calls, 0);
    assert_limited_outcome(&out_10001);

    // Lying EOCD (claims 2 entries, CD actually contains 3) with max_entries = 2 -> limited=true.
    let mut cd_3 = Vec::new();
    for _ in 0..3 {
        push_cd_entry(&mut cd_3, b"x", 0, 1, 1, &[], 0);
    }
    let lying_data = build_zip_bytes(64, &cd_3, 2, &[]);
    let mut lying_src = SeekableSource::new(Cursor::new(lying_data.as_slice())).unwrap();
    assert_limited_outcome(&check_zip_central_directory_with_max_entries(
        &mut lying_src,
        2,
    ));
}

#[test]
fn offset_and_byte_sum_overflow_are_limited() {
    // 1. cd_offset + cd_size overflows u64 in ZIP64 EOCD
    let z64_eocd_offset = 1_000_000u64 - 98;
    let z64_eocd = build_zip64_eocd(1, 100, u64::MAX - 20);
    let z64_loc = build_zip64_locator(z64_eocd_offset);
    let eocd = build_eocd(1, 100, u32::MAX, &[]);

    let mut tail = vec![0u8; DEFAULT_TAIL_BYTES - 98];
    tail.extend_from_slice(&z64_eocd);
    tail.extend_from_slice(&z64_loc);
    tail.extend_from_slice(&eocd);

    let mut head = vec![0u8; DEFAULT_HEAD_BYTES];
    head[0..4].copy_from_slice(b"PK\x03\x04");
    let mut overflow_src = VectorSource::new(head.clone(), tail, 1_000_000, vec![]).unwrap();
    assert_limited_outcome(&check_zip_central_directory(&mut overflow_src));

    // 2. stored_bytes sum overflows u64 via two ZIP64 entries
    let mut cd = Vec::new();
    let big = u64::MAX / 2 + 10;
    let extra = zip64_extra_chunk(&[big]);
    push_cd_entry(&mut cd, b"a", 0, 1, u32::MAX, &extra, 0);
    push_cd_entry(&mut cd, b"b", 0, 1, u32::MAX, &extra, 100);
    let sum_overflow_data = build_zip_bytes(64, &cd, 2, &[]);
    let mut sum_src = SeekableSource::new(Cursor::new(sum_overflow_data.as_slice())).unwrap();
    assert_limited_outcome(&check_zip_central_directory(&mut sum_src));

    // 3. compressed_bytes sum overflows u64 via two ZIP64 entries
    let mut comp_cd = Vec::new();
    push_cd_entry(&mut comp_cd, b"a", 8, u32::MAX, 1, &extra, 0);
    push_cd_entry(&mut comp_cd, b"b", 8, u32::MAX, 1, &extra, 100);
    let comp_overflow_data = build_zip_bytes(64, &comp_cd, 2, &[]);
    let mut comp_src = SeekableSource::new(Cursor::new(comp_overflow_data.as_slice())).unwrap();
    assert_limited_outcome(&check_zip_central_directory(&mut comp_src));
}

#[test]
fn eocd_pushed_out_of_tail_by_comment_over_65514_bytes() {
    let mut cd = Vec::new();
    push_cd_entry(&mut cd, b"k.bin", 8, 50, 100, &[], 0);

    // Exact boundary: comment_len = 65_514 => EOCD is 22 + 65_514 = 65_536 bytes from EOF (fits in tail!)
    let comment_fit = vec![b'C'; 65_514];
    let data_fit = build_zip_bytes(1024, &cd, 1, &comment_fit);
    let mut src_fit = SeekableSource::new(Cursor::new(data_fit.as_slice())).unwrap();
    let out_fit = check_zip_central_directory(&mut src_fit);
    assert_stats_facts(
        &out_fit,
        ZipCentralDirectoryStats {
            entries: 1,
            stored_entries: 0,
            stored_bytes: 0,
            compressed_entries: 1,
            compressed_bytes: 50,
        },
    );

    // Exceeds tail: comment_len = 65_515 => EOCD starts 65_537 bytes from EOF (1 byte before tail)
    let comment_over = vec![b'C'; 65_515];
    let data_over = build_zip_bytes(1024, &cd, 1, &comment_over);
    let mut src_over = SeekableSource::new(Cursor::new(data_over.as_slice())).unwrap();
    assert_limited_outcome(&check_zip_central_directory(&mut src_over));
}

#[test]
fn extra_read_error_yields_limited_and_jcs_serializes_deterministically() {
    // 120 KiB CD, VectorSource provided without `extra` entry => MissingExtraData -> limited = true.
    let mut cd = Vec::new();
    for i in 0..2_000u32 {
        let name = format!("f{i:04}.dat");
        push_cd_entry(&mut cd, name.as_bytes(), 0, 10, 10, &[], i * 64);
    }
    let data = build_zip_bytes(80_000, &cd, 2_000, &[]);
    let mut missing_extra = VectorSource::new(
        data[..DEFAULT_HEAD_BYTES].to_vec(),
        data[data.len() - DEFAULT_TAIL_BYTES..].to_vec(),
        data.len() as u64,
        vec![],
    )
    .unwrap();
    let outcome = check_zip_central_directory(&mut missing_extra);
    assert_limited_outcome(&outcome);

    // Pre-consumed dedicated ZIP directory read yields ZipDirectoryAlreadyUsed -> limited = true.
    let mut pre_used = SeekableSource::new(Cursor::new(data.as_slice())).unwrap();
    let _ = pre_used.read_zip_directory(0, 16).unwrap();
    assert!(pre_used.zip_directory_used());
    assert_limited_outcome(&check_zip_central_directory(&mut pre_used));

    let mut result = SeedArcResult {
        format: Some("zip".to_string()),
        container: Some("zip".to_string()),
        payload: PayloadState::Unknown,
        limited: false,
        facts: Default::default(),
    };
    outcome.apply_to_result(&mut result);
    let jcs = result.to_jcs_string().unwrap();
    assert_eq!(
        jcs,
        r#"{"container":"zip","facts":{"compressed_bytes":null,"compressed_entries":null,"entries":null,"stored_bytes":null,"stored_entries":null},"format":"zip","limited":true,"payload":"unknown"}"#
    );
}

#[test]
fn real_zip_and_docx_fixtures_parse_cleanly() {
    for path in [
        "fixtures/plain_zip.zip",
        "fixtures/true_docx.docx",
        "fixtures/true_docx_strict.docx",
        "fixtures/true_docx_rel_path.docx",
        "fixtures/fake_docx_zip.zip",
    ] {
        let file = File::open(Path::new(path)).unwrap();
        let mut source = SeekableSource::new(file).unwrap();
        let outcome = check_zip_central_directory(&mut source);
        assert!(!outcome.limited, "fixture {path} unexpectedly limited");
        let stats = outcome.stats.expect("stats present");
        assert_eq!(
            stats.entries,
            stats.stored_entries + stats.compressed_entries,
            "{path}"
        );
    }
}
