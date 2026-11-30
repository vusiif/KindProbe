use kindprobe::budget::DetectOptions;
use kindprobe::detect_bytes;
use kindprobe::model::Identification;

#[test]
fn test_detect_audio_synth_and_db() {
    let opts = DetectOptions::default();

    // 1. SoundFont 2.0 (SF2)
    let mut sf2 = vec![0u8; 32];
    sf2[0..4].copy_from_slice(b"RIFF");
    sf2[8..12].copy_from_slice(b"sfbk");
    let rep_sf2 = detect_bytes(&sf2, &opts).expect("detect sf2");
    assert_eq!(rep_sf2.format_id.as_deref(), Some("sf2"));
    assert_eq!(rep_sf2.category, "audio");

    // 2. Downloadable Sounds (DLS)
    let mut dls = vec![0u8; 32];
    dls[0..4].copy_from_slice(b"RIFF");
    dls[8..12].copy_from_slice(b"DLS ");
    let rep_dls = detect_bytes(&dls, &opts).expect("detect dls");
    assert_eq!(rep_dls.format_id.as_deref(), Some("dls"));
    assert_eq!(rep_dls.category, "audio");

    // 3. True Audio (TTA)
    let mut tta = vec![0u8; 32];
    tta[0..4].copy_from_slice(b"TTA1");
    let rep_tta = detect_bytes(&tta, &opts).expect("detect tta");
    assert_eq!(rep_tta.format_id.as_deref(), Some("tta"));
    assert_eq!(rep_tta.category, "audio");

    // 4. DuckDB
    let mut duckdb = vec![0u8; 32];
    duckdb[8..12].copy_from_slice(b"DUCK");
    let rep_duckdb = detect_bytes(&duckdb, &opts).expect("detect duckdb");
    assert_eq!(rep_duckdb.format_id.as_deref(), Some("duckdb"));
    assert_eq!(rep_duckdb.category, "database");

    // 5. Protein Data Bank (PDB) -> merges into text
    let pdb = b"HEADER    PROTEIN                         01-JAN-20   1ABC\n";
    let rep_pdb = detect_bytes(pdb, &opts).expect("detect pdb");
    assert_eq!(rep_pdb.format_id.as_deref(), Some("text"));
    assert_eq!(rep_pdb.category, "text");

    // 6. Generic RIFF Container fallback
    let mut riff_generic = vec![0u8; 32];
    riff_generic[0..4].copy_from_slice(b"RIFF");
    riff_generic[8..12].copy_from_slice(b"UNKN");
    let rep_generic = detect_bytes(&riff_generic, &opts).expect("detect generic riff");
    assert_eq!(rep_generic.identification, Identification::ContainerOnly);
    assert_eq!(rep_generic.container_id.as_deref(), Some("riff"));
}

#[test]
fn test_detect_packages_and_disks() {
    let opts = DetectOptions::default();

    // 1. LZ4 Archive
    let mut lz4 = vec![0u8; 32];
    lz4[0..4].copy_from_slice(b"\x04\x22\x4d\x18");
    let rep_lz4 = detect_bytes(&lz4, &opts).expect("detect lz4");
    assert_eq!(rep_lz4.format_id.as_deref(), Some("lz4"));
    assert_eq!(rep_lz4.category, "archive");

    // 2. PeaZip Archive (PEA)
    let mut pea = vec![0u8; 32];
    pea[0..3].copy_from_slice(b"\xea\x06\x00");
    let rep_pea = detect_bytes(&pea, &opts).expect("detect pea");
    assert_eq!(rep_pea.format_id.as_deref(), Some("pea"));
    assert_eq!(rep_pea.category, "archive");

    // 3. QCOW v1
    let mut qcow = vec![0u8; 32];
    qcow[0..4].copy_from_slice(b"QFI\xeb");
    let rep_qcow = detect_bytes(&qcow, &opts).expect("detect qcow");
    assert_eq!(rep_qcow.format_id.as_deref(), Some("qcow"));
    assert_eq!(rep_qcow.category, "disk");

    // 4. Apple Sparse Image
    let mut sprs = vec![0u8; 32];
    sprs[0..4].copy_from_slice(b"sprs");
    let rep_sprs = detect_bytes(&sprs, &opts).expect("detect sprs");
    assert_eq!(rep_sprs.format_id.as_deref(), Some("sparseimage"));
    assert_eq!(rep_sprs.category, "disk");
}

#[test]
fn test_detect_images_and_rom_patches() {
    let opts = DetectOptions::default();

    // 1. PCX
    let mut pcx = vec![0u8; 32];
    pcx[0..3].copy_from_slice(b"\x0a\x05\x01");
    let rep_pcx = detect_bytes(&pcx, &opts).expect("detect pcx");
    assert_eq!(rep_pcx.format_id.as_deref(), Some("pcx"));
    assert_eq!(rep_pcx.category, "image");

    // 2. XPM -> merges into text
    let xpm = b"/* XPM */\nstatic char * icon[] = {\n\"16 16 2 1\",\n};\n";
    let rep_xpm = detect_bytes(xpm, &opts).expect("detect xpm");
    assert_eq!(rep_xpm.format_id.as_deref(), Some("text"));
    assert_eq!(rep_xpm.category, "text");

    // 3. IPS Patch
    let mut ips = vec![0u8; 32];
    ips[0..5].copy_from_slice(b"PATCH");
    let rep_ips = detect_bytes(&ips, &opts).expect("detect ips");
    assert_eq!(rep_ips.format_id.as_deref(), Some("ips"));
    assert_eq!(rep_ips.category, "rom");

    // 4. BPS Patch
    let mut bps = vec![0u8; 32];
    bps[0..4].copy_from_slice(b"BPS1");
    let rep_bps = detect_bytes(&bps, &opts).expect("detect bps");
    assert_eq!(rep_bps.format_id.as_deref(), Some("bps"));
    assert_eq!(rep_bps.category, "rom");
}
