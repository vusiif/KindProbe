use std::collections::BTreeMap;
use std::io::{self, Cursor, Read, Seek, SeekFrom};

use kindprobe::export::jcs::{to_jcs_string, JcsValue};
use kindprobe::seedarc::{
    detect_seedarc_reader, detect_seedarc_source, detect_seedarc_window, ExtraReadError,
    ExtraSource, InputError, InputWindow, PayloadState, SeedArcBudget, SeedArcResult,
    SeekableSource, VectorSource, DEFAULT_EXTRA_READS, DEFAULT_EXTRA_READ_BYTES,
    DEFAULT_HEAD_BYTES, DEFAULT_TAIL_BYTES, DEFAULT_ZIP_DIRECTORY_BYTES,
};

struct CountingReader<R> {
    inner: R,
    bytes_read: usize,
}

impl<R> CountingReader<R> {
    fn new(inner: R) -> Self {
        Self {
            inner,
            bytes_read: 0,
        }
    }
}

impl<R: Read> Read for CountingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.bytes_read += n;
        Ok(n)
    }
}

impl<R: Seek> Seek for CountingReader<R> {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        self.inner.seek(pos)
    }
}

fn deterministic_bytes(len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut x: u32 = 0x1234_5679;
    for i in 0..len {
        x = x.wrapping_mul(1664525).wrapping_add(1013904223);
        out.push(((x >> 24) as u8) ^ ((i & 0xFF) as u8));
    }
    out
}

#[test]
fn budget_constants_match_contract() {
    let budget = SeedArcBudget::default();
    assert_eq!(budget.head, 65_536);
    assert_eq!(budget.tail, 65_536);
    assert_eq!(budget.extra_reads, 2);
    assert_eq!(budget.extra_read_bytes, 4_096);
    assert_eq!(budget.zip_directory_bytes, 1_048_576);
    assert_eq!(DEFAULT_HEAD_BYTES, 65_536);
    assert_eq!(DEFAULT_TAIL_BYTES, 65_536);
    assert_eq!(DEFAULT_EXTRA_READS, 2);
    assert_eq!(DEFAULT_EXTRA_READ_BYTES, 4_096);
    assert_eq!(DEFAULT_ZIP_DIRECTORY_BYTES, 1_048_576);
}

#[test]
fn seekable_and_vector_overlap_boundary_parity() {
    let h = DEFAULT_HEAD_BYTES;
    let t = DEFAULT_TAIL_BYTES;
    let sizes = [0usize, 1, 3, h - 1, h, h + 1, h + t - 1, h + t, h + t + 1];

    for &size in &sizes {
        let data = deterministic_bytes(size);
        let counting = CountingReader::new(Cursor::new(data.as_slice()));
        let seekable = SeekableSource::new(counting).expect("seekable init");
        let vector = VectorSource::from_slice(&data);

        let w_seek = seekable.window();
        let w_vec = vector.window();

        assert_eq!(w_seek.size, size as u64, "size mismatch for {size}");
        assert_eq!(w_vec.size, size as u64, "size mismatch for {size}");
        assert_eq!(w_seek.head, w_vec.head, "head mismatch for size {size}");
        assert_eq!(w_seek.tail, w_vec.tail, "tail mismatch for size {size}");
        assert_eq!(w_seek.head.len(), size.min(h));
        assert_eq!(w_seek.tail.len(), size.min(t));

        // Check head, tail, overlap, and gap lookups.
        if size > 0 {
            assert_eq!(
                w_seek.read_from_head_or_tail(0, 1).as_deref(),
                Some(&data[0..1])
            );
            assert_eq!(
                w_vec.read_from_head_or_tail(0, 1).as_deref(),
                Some(&data[0..1])
            );
            assert_eq!(
                w_seek
                    .read_from_head_or_tail((size - 1) as u64, 1)
                    .as_deref(),
                Some(&data[size - 1..size])
            );
            assert_eq!(
                w_vec
                    .read_from_head_or_tail((size - 1) as u64, 1)
                    .as_deref(),
                Some(&data[size - 1..size])
            );
        } else {
            assert_eq!(
                w_seek.read_from_head_or_tail(0, 0).as_deref(),
                Some(&[][..])
            );
            assert_eq!(w_seek.read_from_head_or_tail(0, 1), None);
        }

        if size <= h + t && size >= 4 {
            // Contiguous/overlapping across the middle boundary must succeed.
            let mid = (size / 2).saturating_sub(2);
            let span = 4.min(size - mid);
            assert_eq!(
                w_seek.read_from_head_or_tail(mid as u64, span).as_deref(),
                Some(&data[mid..mid + span])
            );
            assert_eq!(
                w_vec.read_from_head_or_tail(mid as u64, span).as_deref(),
                Some(&data[mid..mid + span])
            );
        }

        if size == h + t + 1 {
            // Byte at exact offset H is in the unread gap between head and tail.
            assert_eq!(w_seek.read_from_head_or_tail(h as u64, 1), None);
            assert_eq!(w_vec.read_from_head_or_tail(h as u64, 1), None);
            assert_eq!(w_seek.read_from_head_or_tail((h - 1) as u64, 3), None);
            assert_eq!(
                w_seek.read_from_head_or_tail((h + 1) as u64, 1).as_deref(),
                Some(&data[h + 1..h + 2])
            );
        }

        // Verify SeekableSource never re-reads overlapping bytes or exceeds H + T.
        let bytes_read = seekable.into_inner().bytes_read;
        assert!(
            bytes_read <= size.min(h + t),
            "read {bytes_read} bytes for size {size}, expected <= {}",
            size.min(h + t)
        );
    }
}

#[test]
fn extra_reads_budget_and_max_bytes_enforced() {
    let size = DEFAULT_HEAD_BYTES + DEFAULT_TAIL_BYTES + 16_384;
    let data = deterministic_bytes(size);

    let off1 = (DEFAULT_HEAD_BYTES + 100) as u64;
    let off2 = (DEFAULT_HEAD_BYTES + 5_000) as u64;
    let off3 = (DEFAULT_HEAD_BYTES + 10_000) as u64;

    let mut seekable = SeekableSource::new(Cursor::new(data.as_slice())).unwrap();
    let mut vector = VectorSource::new(
        data[..DEFAULT_HEAD_BYTES].to_vec(),
        data[size - DEFAULT_TAIL_BYTES..].to_vec(),
        size as u64,
        vec![
            (
                off1,
                data[off1 as usize..off1 as usize + DEFAULT_EXTRA_READ_BYTES].to_vec(),
            ),
            (off2, data[off2 as usize..off2 as usize + 128].to_vec()),
            (off3, data[off3 as usize..off3 as usize + 64].to_vec()),
        ],
    )
    .unwrap();

    // Oversized single read (> 4096) must be rejected without consuming extra_reads budget.
    assert!(matches!(
        seekable.read_extra(off1, DEFAULT_EXTRA_READ_BYTES + 1),
        Err(ExtraReadError::ExtraReadSizeExceeded {
            requested: 4097,
            limit: 4096
        })
    ));
    assert!(matches!(
        vector.read_extra(off1, DEFAULT_EXTRA_READ_BYTES + 1),
        Err(ExtraReadError::ExtraReadSizeExceeded {
            requested: 4097,
            limit: 4096
        })
    ));
    assert_eq!(seekable.remaining_extra_reads(), DEFAULT_EXTRA_READS);
    assert_eq!(vector.remaining_extra_reads(), DEFAULT_EXTRA_READS);

    // 1st valid read (exact 4096 bytes).
    let b1_s = seekable.read_extra(off1, DEFAULT_EXTRA_READ_BYTES).unwrap();
    let b1_v = vector.read_extra(off1, DEFAULT_EXTRA_READ_BYTES).unwrap();
    assert_eq!(b1_s.len(), DEFAULT_EXTRA_READ_BYTES);
    assert_eq!(b1_s, b1_v);
    assert_eq!(
        b1_s,
        data[off1 as usize..off1 as usize + DEFAULT_EXTRA_READ_BYTES]
    );
    assert_eq!(seekable.remaining_extra_reads(), 1);
    assert_eq!(vector.remaining_extra_reads(), 1);

    // 2nd valid read (128 bytes).
    let b2_s = seekable.read_extra(off2, 128).unwrap();
    let b2_v = vector.read_extra(off2, 128).unwrap();
    assert_eq!(b2_s, b2_v);
    assert_eq!(b2_s, data[off2 as usize..off2 as usize + 128]);
    assert_eq!(seekable.remaining_extra_reads(), 0);
    assert_eq!(vector.remaining_extra_reads(), 0);

    // 3rd call must be rejected due to exhausted budget.
    assert!(matches!(
        seekable.read_extra(off3, 64),
        Err(ExtraReadError::ExtraReadsExhausted { limit: 2 })
    ));
    assert!(matches!(
        vector.read_extra(off3, 64),
        Err(ExtraReadError::ExtraReadsExhausted { limit: 2 })
    ));
}

#[test]
fn extra_read_short_near_eof_does_not_fail() {
    let data = deterministic_bytes(200);
    let mut seekable = SeekableSource::new(Cursor::new(data.as_slice())).unwrap();
    let mut vector = VectorSource::from_slice(&data);

    let s = seekable.read_extra(190, DEFAULT_EXTRA_READ_BYTES).unwrap();
    let v = vector.read_extra(190, DEFAULT_EXTRA_READ_BYTES).unwrap();
    assert_eq!(s, &data[190..200]);
    assert_eq!(v, &data[190..200]);
}

#[test]
fn zip_directory_single_use_limit_and_tail_refusal() {
    // 2 MiB file so CD can be outside tail and >1 MiB can be tested in-bounds.
    let size = 2 * 1024 * 1024;
    let data = deterministic_bytes(size);
    let cd_offset = 100_000u64;
    let cd_len = 256 * 1024;

    let mut seekable = SeekableSource::new(Cursor::new(data.as_slice())).unwrap();
    let mut vector = VectorSource::new(
        data[..DEFAULT_HEAD_BYTES].to_vec(),
        data[size - DEFAULT_TAIL_BYTES..].to_vec(),
        size as u64,
        vec![(
            cd_offset,
            data[cd_offset as usize..cd_offset as usize + cd_len].to_vec(),
        )],
    )
    .unwrap();

    // 1. > 1 MiB rejected without consuming the single ZIP CD read.
    assert!(matches!(
        seekable.read_zip_directory(cd_offset, DEFAULT_ZIP_DIRECTORY_BYTES + 1),
        Err(ExtraReadError::ZipDirectorySizeExceeded {
            requested: 1_048_577,
            limit: 1_048_576
        })
    ));
    assert!(matches!(
        vector.read_zip_directory(cd_offset, DEFAULT_ZIP_DIRECTORY_BYTES + 1),
        Err(ExtraReadError::ZipDirectorySizeExceeded {
            requested: 1_048_577,
            limit: 1_048_576
        })
    ));
    assert!(!seekable.zip_directory_used());
    assert!(!vector.zip_directory_used());

    // 2. CD already fitting inside tail is refused without consuming the read.
    let in_tail_offset = (size - 1024) as u64;
    assert!(matches!(
        seekable.read_zip_directory(in_tail_offset, 512),
        Err(ExtraReadError::ZipDirectoryAlreadyInTail { .. })
    ));
    assert!(matches!(
        vector.read_zip_directory(in_tail_offset, 512),
        Err(ExtraReadError::ZipDirectoryAlreadyInTail { .. })
    ));
    assert!(!seekable.zip_directory_used());
    assert!(!vector.zip_directory_used());

    // 3. Valid dedicated ZIP CD read succeeds and does NOT touch extra_reads budget.
    let cd_s = seekable.read_zip_directory(cd_offset, cd_len).unwrap();
    let cd_v = vector.read_zip_directory(cd_offset, cd_len).unwrap();
    assert_eq!(cd_s, cd_v);
    assert_eq!(cd_s, data[cd_offset as usize..cd_offset as usize + cd_len]);
    assert!(seekable.zip_directory_used());
    assert!(vector.zip_directory_used());
    assert_eq!(seekable.remaining_extra_reads(), DEFAULT_EXTRA_READS);
    assert_eq!(vector.remaining_extra_reads(), DEFAULT_EXTRA_READS);

    // 4. Second dedicated ZIP CD read is rejected.
    assert!(matches!(
        seekable.read_zip_directory(cd_offset, 64),
        Err(ExtraReadError::ZipDirectoryAlreadyUsed)
    ));
    assert!(matches!(
        vector.read_zip_directory(cd_offset, 64),
        Err(ExtraReadError::ZipDirectoryAlreadyUsed)
    ));
}

#[test]
fn checked_arithmetic_overflow_safety_no_panics() {
    let data = deterministic_bytes(1024);
    let mut seekable = SeekableSource::new(Cursor::new(data.as_slice())).unwrap();
    let mut vector = VectorSource::from_slice(&data);
    let win = seekable.window();

    assert_eq!(win.read_from_head_or_tail(u64::MAX, 1), None);
    assert_eq!(win.read_from_head_or_tail(u64::MAX, 0), None);
    assert_eq!(win.read_from_head_or_tail(10, usize::MAX), None);
    assert!(!win.tail_contains(u64::MAX, 1));
    assert!(!win.tail_contains(10, usize::MAX));

    assert!(matches!(
        seekable.read_extra(u64::MAX, 16),
        Err(ExtraReadError::OutOfBounds { .. })
    ));
    assert!(matches!(
        vector.read_extra(u64::MAX, 16),
        Err(ExtraReadError::OutOfBounds { .. })
    ));
    assert!(matches!(
        seekable.read_zip_directory(u64::MAX - 5, 10),
        Err(ExtraReadError::OutOfBounds { .. })
    ));
    assert!(matches!(
        vector.read_zip_directory(u64::MAX - 5, 10),
        Err(ExtraReadError::OutOfBounds { .. })
    ));
    assert!(matches!(
        seekable.read_zip_directory(10, DEFAULT_ZIP_DIRECTORY_BYTES),
        Err(ExtraReadError::OutOfBounds { .. })
    ));
}

#[test]
fn input_window_rejects_invalid_buffers() {
    assert!(matches!(
        InputWindow::new(&[1, 2, 3], &[1, 2], 2),
        Err(InputError::WindowExceedsSize { .. })
    ));
    assert!(matches!(
        InputWindow::new(&[1, 2, 3], &[1, 9, 3], 3),
        Err(InputError::InconsistentOverlap)
    ));
    assert!(matches!(
        VectorSource::new(
            vec![0; DEFAULT_HEAD_BYTES + 1],
            vec![],
            (DEFAULT_HEAD_BYTES + 1) as u64,
            vec![]
        ),
        Err(InputError::HeadExceedsBudget { .. })
    ));
}

#[test]
fn seedarc_result_jcs_and_detection_entry_points() {
    // 1. SeedArcResult serialization & deterministic UTF-16 JCS ordering.
    let mut facts = BTreeMap::new();
    facts.insert("\u{FFFF}".to_string(), JcsValue::UInt(3));
    facts.insert("\u{E000}".to_string(), JcsValue::UInt(2));
    facts.insert("\u{10000}".to_string(), JcsValue::UInt(1));

    let res = SeedArcResult {
        format: Some("zip".to_string()),
        container: Some("zip".to_string()),
        payload: PayloadState::Mixed,
        limited: false,
        facts,
    };
    let jcs = res.to_jcs_string().unwrap();
    assert_eq!(
        jcs,
        "{\"container\":\"zip\",\"facts\":{\"\u{10000}\":1,\"\u{E000}\":2,\"\u{FFFF}\":3},\"format\":\"zip\",\"limited\":false,\"payload\":\"mixed\"}"
    );
    assert_eq!(to_jcs_string(&res.to_jcs_value()).unwrap(), jcs);
    let json_val = serde_json::to_value(&res).unwrap();
    assert_eq!(json_val["payload"], "mixed");
    assert_eq!(json_val["limited"], false);

    // 2. Empty file -> unknown.
    let mut empty_cur = Cursor::new(Vec::<u8>::new());
    let empty_res = detect_seedarc_reader(&mut empty_cur).unwrap();
    assert_eq!(empty_res, SeedArcResult::unknown());

    // 3. PNG in head.
    let png =
        b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x02\x00\x00\x00";
    let mut png_src = VectorSource::from_slice(png);
    let png_win = detect_seedarc_window(&png_src.window());
    let png_src_res = detect_seedarc_source(&mut png_src).unwrap();
    let png_rdr_res = detect_seedarc_reader(&mut Cursor::new(png.as_slice())).unwrap();
    assert_eq!(png_win.format.as_deref(), Some("png"));
    assert_eq!(png_win, png_src_res);
    assert_eq!(png_win, png_rdr_res);

    // 4. Text in head.
    let txt = b"{\"hello\": \"seedarc\"}\n";
    let txt_res = detect_seedarc_reader(&mut Cursor::new(txt.as_slice())).unwrap();
    assert_eq!(txt_res.format.as_deref(), Some("text"));

    // 5. ISO 9660 at offset 0x8000 (within 64 KiB head).
    let mut iso = vec![0u8; 40_000];
    iso[0x8000..0x8006].copy_from_slice(b"\x01CD001");
    let iso_res = detect_seedarc_reader(&mut Cursor::new(iso.as_slice())).unwrap();
    assert_eq!(iso_res.format.as_deref(), Some("iso"));

    // 6. DMG koly trailer at -512 in a > 128 KiB file (detected via tail).
    let dmg_size = DEFAULT_HEAD_BYTES + DEFAULT_TAIL_BYTES + 4096;
    let mut dmg = vec![0u8; dmg_size];
    let koly_off = dmg_size - 512;
    dmg[koly_off..koly_off + 4].copy_from_slice(b"koly");
    dmg[koly_off + 4..koly_off + 8].copy_from_slice(&4u32.to_be_bytes());
    let mut dmg_vec = VectorSource::from_slice(&dmg);
    let dmg_res_r = detect_seedarc_reader(&mut Cursor::new(dmg.as_slice())).unwrap();
    let dmg_res_v = detect_seedarc_source(&mut dmg_vec).unwrap();
    assert_eq!(dmg_res_r.format.as_deref(), Some("dmg"));
    assert_eq!(dmg_res_r, dmg_res_v);
}
