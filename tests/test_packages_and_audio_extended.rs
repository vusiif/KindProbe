use kindprobe::budget::DetectOptions;
use kindprobe::{detect_bytes, Identification, Verification};

#[test]
fn test_detect_aac_audio() {
    let opts = DetectOptions::default();

    let aac_bytes = [0xFF, 0xF1, 0x50, 0x80];
    let rep = detect_bytes(&aac_bytes, &opts).expect("detect aac");
    assert_eq!(rep.identification, Identification::Format);
    assert_eq!(rep.format_id.as_deref(), Some("aac"));
    assert_eq!(rep.category, "audio");
    assert_eq!(rep.verification, Verification::Structure);
    assert!(rep.evidence.iter().any(|e| e.code == "sig.aac.magic"));
}

#[test]
fn test_detect_aiff_and_midi() {
    let opts = DetectOptions::default();

    // 1. AIFF Audio ("FORM" .... "AIFF")
    let mut aiff = vec![0u8; 16];
    aiff[0..4].copy_from_slice(b"FORM");
    aiff[4..8].copy_from_slice(&16u32.to_be_bytes());
    aiff[8..12].copy_from_slice(b"AIFF");

    let rep_aiff = detect_bytes(&aiff, &opts).expect("detect aiff");
    assert_eq!(rep_aiff.identification, Identification::Format);
    assert_eq!(rep_aiff.format_id.as_deref(), Some("aiff"));
    assert_eq!(rep_aiff.category, "audio");

    // 2. MIDI Audio ("MThd" + length 6)
    let mut midi = vec![0u8; 16];
    midi[0..4].copy_from_slice(b"MThd");
    midi[4..8].copy_from_slice(&6u32.to_be_bytes()); // length = 6

    let rep_mid = detect_bytes(&midi, &opts).expect("detect midi");
    assert_eq!(rep_mid.identification, Identification::Format);
    assert_eq!(rep_mid.format_id.as_deref(), Some("mid"));
    assert_eq!(rep_mid.category, "audio");
}

#[test]
fn test_detect_chm_document() {
    let opts = DetectOptions::default();

    // CHM ("ITSF" + version 3)
    let mut chm = vec![0u8; 16];
    chm[0..4].copy_from_slice(b"ITSF");
    chm[4..8].copy_from_slice(&3u32.to_le_bytes()); // version = 3

    let rep_chm = detect_bytes(&chm, &opts).expect("detect chm");
    assert_eq!(rep_chm.identification, Identification::Format);
    assert_eq!(rep_chm.format_id.as_deref(), Some("chm"));
    assert_eq!(rep_chm.category, "document");
    assert_eq!(rep_chm.verification, Verification::Structure);
    assert!(rep_chm.evidence.iter().any(|e| e.code == "sig.chm.magic"));
}
