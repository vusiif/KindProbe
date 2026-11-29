use kindprobe::budget::{BudgetReader, DetectOptions};
use kindprobe::{detect_bytes, detect_reader, Identification, Inspection};
use std::io::{self, Cursor, Read, Seek, SeekFrom};

struct InterruptedReader<R> {
    inner: R,
    toggle: bool,
}

impl<R: Read> Read for InterruptedReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.toggle = !self.toggle;
        if self.toggle {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "simulated EINTR",
            ));
        }
        self.inner.read(buf)
    }
}

impl<R: Seek> Seek for InterruptedReader<R> {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        self.inner.seek(pos)
    }
}

fn build_stored_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut cd = Vec::new();

    for &(name, data) in entries {
        let local_offset = out.len() as u32;
        let name_bytes = name.as_bytes();
        let name_len = name_bytes.len() as u16;
        let data_len = data.len() as u32;

        // Local file header
        out.extend_from_slice(b"PK\x03\x04");
        out.extend_from_slice(&20u16.to_le_bytes()); // version
        out.extend_from_slice(&0u16.to_le_bytes()); // flags
        out.extend_from_slice(&0u16.to_le_bytes()); // stored
        out.extend_from_slice(&0u32.to_le_bytes()); // time/date
        out.extend_from_slice(&0u32.to_le_bytes()); // crc32
        out.extend_from_slice(&data_len.to_le_bytes()); // comp size
        out.extend_from_slice(&data_len.to_le_bytes()); // uncomp size
        out.extend_from_slice(&name_len.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // extra len
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(data);

        // Central directory header
        cd.extend_from_slice(b"PK\x01\x02");
        cd.extend_from_slice(&20u16.to_le_bytes());
        cd.extend_from_slice(&20u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u32.to_le_bytes());
        cd.extend_from_slice(&0u32.to_le_bytes());
        cd.extend_from_slice(&data_len.to_le_bytes());
        cd.extend_from_slice(&data_len.to_le_bytes());
        cd.extend_from_slice(&name_len.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u32.to_le_bytes());
        cd.extend_from_slice(&0u32.to_le_bytes());
        cd.extend_from_slice(&local_offset.to_le_bytes());
        cd.extend_from_slice(name_bytes);
    }

    let cd_offset = out.len() as u32;
    let cd_size = cd.len() as u32;
    let count = entries.len() as u16;
    out.extend_from_slice(&cd);

    // EOCD
    out.extend_from_slice(b"PK\x05\x06");
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

#[test]
fn test_phase17_budget_reader_interrupted_retry() {
    let zip_bytes = build_stored_zip(&[("hello.txt", b"EINTR resilience")]);
    let mut reader = InterruptedReader {
        inner: Cursor::new(zip_bytes),
        toggle: false,
    };
    let rep = detect_reader(&mut reader, &DetectOptions::default()).expect("detect_reader");
    assert_eq!(rep.identification, Identification::Format);
    assert_eq!(rep.format_id.as_deref(), Some("zip"));
    assert_eq!(rep.inspection, Inspection::Complete);
}

#[test]
fn test_phase17_zip_overlap_cd_rejected() {
    let mut zip_bytes = build_stored_zip(&[("hello.txt", b"data")]);
    // Locate last PK\x01\x02 in Central Directory and corrupt its compressed_size to overlap cd_offset
    let cd_pos = zip_bytes
        .windows(4)
        .rposition(|w| w == b"PK\x01\x02")
        .expect("find CD header");
    // compressed_size at offset +20..+24: set to 0x0FFF_FFFF (overlaps cd_offset)
    zip_bytes[cd_pos + 20..cd_pos + 24].copy_from_slice(&0x0FFF_FFFFu32.to_le_bytes());

    let rep = detect_bytes(&zip_bytes, &DetectOptions::default()).expect("detect overlap zip");
    assert_eq!(rep.identification, Identification::ContainerOnly);
    assert_eq!(rep.format_id, None);
    assert_eq!(rep.inspection, Inspection::Limited);
    assert!(rep
        .warnings
        .iter()
        .any(|w| w.code == "zip.truncated_or_corrupted"));
}

#[test]
fn test_step3_eocd_forged_entry_count_and_budget_reader_boundary() {
    // 1. Forged ZIP EOCD total_entries=1 while actual CD contains 5 PK\x01\x02 entries
    //    (tested with max_entries=3): actual parsed count must trigger budget.entries_exceeded.
    let mut raw = build_stored_zip(&[
        ("f0.txt", b"hi"),
        ("f1.txt", b"hi"),
        ("f2.txt", b"hi"),
        ("f3.txt", b"hi"),
        ("f4.txt", b"hi"),
    ]);
    let eocd_pos = raw.windows(4).rposition(|w| w == b"PK\x05\x06").unwrap();
    raw[eocd_pos + 8..eocd_pos + 10].copy_from_slice(&1u16.to_le_bytes());
    raw[eocd_pos + 10..eocd_pos + 12].copy_from_slice(&1u16.to_le_bytes());

    let opts = DetectOptions {
        max_entries: 3,
        ..DetectOptions::default()
    };
    let rep = detect_bytes(&raw, &opts).unwrap();
    assert_eq!(rep.identification, Identification::ContainerOnly);
    assert_eq!(rep.inspection, Inspection::Limited);
    assert!(rep
        .warnings
        .iter()
        .any(|w| w.code == "budget.entries_exceeded"));

    // 2. BudgetReader exact boundary EOF must not trigger budget_exceeded
    let mut br = BudgetReader::new(Cursor::new(b"abcd".to_vec()), 4);
    let mut buf = [0u8; 4];
    assert_eq!(br.read(&mut buf).unwrap(), 4);
    assert_eq!(br.read(&mut buf).unwrap(), 0);
    assert!(!br.is_budget_exceeded());
}
