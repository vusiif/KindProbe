use kindprobe::budget::DetectOptions;
use kindprobe::detect_bytes;

#[test]
fn test_detect_game_assets_and_engines() {
    let opts = DetectOptions::default();

    // 1. Doom WAD (IWAD & PWAD)
    let mut iwad = vec![0u8; 32];
    iwad[0..4].copy_from_slice(b"IWAD");
    let rep_iwad = detect_bytes(&iwad, &opts).expect("detect iwad");
    assert_eq!(rep_iwad.format_id.as_deref(), Some("wad"));

    let mut pwad = vec![0u8; 32];
    pwad[0..4].copy_from_slice(b"PWAD");
    let rep_pwad = detect_bytes(&pwad, &opts).expect("detect pwad");
    assert_eq!(rep_pwad.format_id.as_deref(), Some("wad"));

    // 2. Quake PAK
    let mut pak = vec![0u8; 32];
    pak[0..4].copy_from_slice(b"PACK");
    let rep_pak = detect_bytes(&pak, &opts).expect("detect pak");
    assert_eq!(rep_pak.format_id.as_deref(), Some("pak"));

    // 3. Godot Engine Package (PCK)
    let mut pck = vec![0u8; 32];
    pck[0..4].copy_from_slice(b"GDPC");
    let rep_pck = detect_bytes(&pck, &opts).expect("detect pck");
    assert_eq!(rep_pck.format_id.as_deref(), Some("pck"));

    // 4. Unity AssetBundle (UnityFS)
    let mut unity = vec![0u8; 32];
    unity[0..7].copy_from_slice(b"UnityFS");
    let rep_unity = detect_bytes(&unity, &opts).expect("detect unity");
    assert_eq!(rep_unity.format_id.as_deref(), Some("unity3d"));

    // 5. Valve PacKage (VPK)
    let mut vpk = vec![0u8; 32];
    vpk[0..4].copy_from_slice(b"\x34\x12\xaa\x55");
    let rep_vpk = detect_bytes(&vpk, &opts).expect("detect vpk");
    assert_eq!(rep_vpk.format_id.as_deref(), Some("vpk"));

    // 6. EA Games BIG
    let mut big = vec![0u8; 32];
    big[0..4].copy_from_slice(b"BIG4");
    let rep_big = detect_bytes(&big, &opts).expect("detect big");
    assert_eq!(rep_big.format_id.as_deref(), Some("big"));

    // 7. Build Engine GRP
    let mut grp = vec![0u8; 32];
    grp[0..12].copy_from_slice(b"KenSilverman");
    let rep_grp = detect_bytes(&grp, &opts).expect("detect grp");
    assert_eq!(rep_grp.format_id.as_deref(), Some("grp"));
}

#[test]
fn test_detect_robotics_and_firmware() {
    let opts = DetectOptions::default();

    // 1. Foxglove MCAP
    let mut mcap = vec![0u8; 32];
    mcap[0..8].copy_from_slice(b"\x89MCAP0\r\n");
    let rep_mcap = detect_bytes(&mcap, &opts).expect("detect mcap");
    assert_eq!(rep_mcap.format_id.as_deref(), Some("mcap"));
    assert_eq!(rep_mcap.category, "scientific");

    // 2. ROS Bag V2.0
    let mut bag = vec![0u8; 32];
    bag[0..13].copy_from_slice(b"#ROSBAG V2.0\n");
    let rep_bag = detect_bytes(&bag, &opts).expect("detect bag");
    assert_eq!(rep_bag.format_id.as_deref(), Some("bag"));
    assert_eq!(rep_bag.category, "scientific");

    // 3. Point Cloud Data (PCD)
    let mut pcd = vec![0u8; 32];
    pcd[0..8].copy_from_slice(b"# .PCD v");
    let rep_pcd = detect_bytes(&pcd, &opts).expect("detect pcd");
    assert_eq!(rep_pcd.format_id.as_deref(), Some("pcd"));
    assert_eq!(rep_pcd.category, "scientific");

    // 4. Flattened Device Tree (DTB)
    let mut dtb = vec![0u8; 32];
    dtb[0..4].copy_from_slice(b"\xd0\x0d\xfe\xed");
    let rep_dtb = detect_bytes(&dtb, &opts).expect("detect dtb");
    assert_eq!(rep_dtb.format_id.as_deref(), Some("dtb"));
    assert_eq!(rep_dtb.category, "system");

    // 5. Das U-Boot Image (uImage)
    let mut uimage = vec![0u8; 32];
    uimage[0..4].copy_from_slice(b"\x27\x05\x19\x56");
    let rep_uimage = detect_bytes(&uimage, &opts).expect("detect uimage");
    assert_eq!(rep_uimage.format_id.as_deref(), Some("uimage"));
    assert_eq!(rep_uimage.category, "system");

    // 6. CRAM Alignment
    let mut cram = vec![0u8; 32];
    cram[0..4].copy_from_slice(b"CRAM");
    let rep_cram = detect_bytes(&cram, &opts).expect("detect cram");
    assert_eq!(rep_cram.format_id.as_deref(), Some("cram"));
    assert_eq!(rep_cram.category, "scientific");

    // 7. Binary VCF (BCF)
    let mut bcf = vec![0u8; 32];
    bcf[0..4].copy_from_slice(b"BCF\x02");
    let rep_bcf = detect_bytes(&bcf, &opts).expect("detect bcf");
    assert_eq!(rep_bcf.format_id.as_deref(), Some("bcf"));
    assert_eq!(rep_bcf.category, "scientific");
}

#[test]
fn test_detect_fonts_and_vector_fig() {
    let opts = DetectOptions::default();

    // 1. Compact Font Format (CFF)
    let mut cff = vec![0u8; 32];
    cff[0..4].copy_from_slice(b"\x01\x00\x04\x01");
    let rep_cff = detect_bytes(&cff, &opts).expect("detect cff");
    assert_eq!(rep_cff.format_id.as_deref(), Some("cff"));
    assert_eq!(rep_cff.category, "font");

    // 2. Windows Font Resource (FNT)
    let mut fnt = vec![0u8; 32];
    fnt[0..4].copy_from_slice(b"\x00\x03\x00\x00");
    let rep_fnt = detect_bytes(&fnt, &opts).expect("detect fnt");
    assert_eq!(rep_fnt.format_id.as_deref(), Some("fnt"));
    assert_eq!(rep_fnt.category, "font");

    // 3. Xfig Vector Drawing (FIG) -> merges into text
    let fig = b"#FIG 3.2\nLandscape\nCenter\nMetric\n";
    let rep_fig = detect_bytes(fig, &opts).expect("detect fig");
    assert_eq!(rep_fig.format_id.as_deref(), Some("text"));
    assert_eq!(rep_fig.category, "text");
}
