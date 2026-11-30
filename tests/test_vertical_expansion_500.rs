use kindprobe::budget::DetectOptions;
use kindprobe::{detect_bytes, Verification};

#[test]
fn test_detect_batch_500_system_and_media() {
    let opts = DetectOptions::default();

    // 1. SquashFS compressed read-only filesystem (sqsh / squashfs)
    let sqsh_data = b"hsqs\x00\x00\x00\x00";
    let rep_sqsh = detect_bytes(sqsh_data, &opts).expect("detect squashfs");
    assert_eq!(rep_sqsh.format_id.as_deref(), Some("squashfs"));
    assert_eq!(rep_sqsh.category, "archive");
    assert_eq!(rep_sqsh.verification, Verification::Signature);

    // 2. NES Sound Format (nsf)
    let nsf_data = b"NESM\x1a\x01\x01\x00";
    let rep_nsf = detect_bytes(nsf_data, &opts).expect("detect nsf");
    assert_eq!(rep_nsf.format_id.as_deref(), Some("nsf"));
    assert_eq!(rep_nsf.category, "audio");

    // 3. LLVM Bitcode (bc)
    let bc_data = b"BC\xc0\xde\x00\x00\x01\x00";
    let rep_bc = detect_bytes(bc_data, &opts).expect("detect bc");
    assert_eq!(rep_bc.format_id.as_deref(), Some("bc"));
    assert_eq!(rep_bc.category, "bytecode");

    // 4. KML Keyhole Markup Language (kml) -> merges into text
    let kml_data = b"<kml xmlns=\"http://www.opengis.net/kml/2.2\"><Document></Document></kml>";
    let rep_kml = detect_bytes(kml_data, &opts).expect("detect kml");
    assert_eq!(rep_kml.format_id.as_deref(), Some("text"));
    assert_eq!(rep_kml.category, "text");

    // 5. OpenSSH Ed25519 Public Key (pub) -> merges into text
    let pub_data = b"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKey pubkey";
    let rep_pub = detect_bytes(pub_data, &opts).expect("detect sshpub");
    assert_eq!(rep_pub.format_id.as_deref(), Some("text"));
    assert_eq!(rep_pub.category, "text");

    // 6. Apache ORC Columnar Database (orc)
    let orc_data = b"ORC\x00\x00\x01\x00";
    let rep_orc = detect_bytes(orc_data, &opts).expect("detect orc");
    assert_eq!(rep_orc.format_id.as_deref(), Some("orc"));
    assert_eq!(rep_orc.category, "database");

    // 7. Compressed ISO Image (isz)
    let isz_data = b"IsZ\x01\x00\x00\x00\x00";
    let rep_isz = detect_bytes(isz_data, &opts).expect("detect isz");
    assert_eq!(rep_isz.format_id.as_deref(), Some("isz"));
    assert_eq!(rep_isz.category, "disk");

    // 8. WARC Web ARChive (warc)
    let warc_data = b"WARC/1.0\r\nWARC-Type: warcinfo\r\n";
    let rep_warc = detect_bytes(warc_data, &opts).expect("detect warc");
    assert_eq!(rep_warc.format_id.as_deref(), Some("warc"));
    assert_eq!(rep_warc.category, "document");

    // 9. Adobe BDF Bitmap Distribution Font (bdf) -> merges into text
    let bdf_data = b"STARTFONT 2.1\nFONT Sample\n";
    let rep_bdf = detect_bytes(bdf_data, &opts).expect("detect bdf");
    assert_eq!(rep_bdf.format_id.as_deref(), Some("text"));
    assert_eq!(rep_bdf.category, "text");

    // 10. Unreal Engine Asset Package (uasset / umap)
    let uasset_data = b"\xc1\x83\x2a\x9e\x00\x00\x00\x00";
    let rep_uasset = detect_bytes(uasset_data, &opts).expect("detect uasset");
    assert_eq!(rep_uasset.format_id.as_deref(), Some("uasset"));
    assert_eq!(rep_uasset.category, "game");

    // 11. Quite OK Image Format (qoi)
    let qoi_data = b"qoif\x00\x00\x01\x00\x00\x00\x01\x00\x04\x00";
    let rep_qoi = detect_bytes(qoi_data, &opts).expect("detect qoi");
    assert_eq!(rep_qoi.format_id.as_deref(), Some("qoi"));
    assert_eq!(rep_qoi.category, "image");

    // 12. Dolby Digital AC-3 Audio (ac3)
    let ac3_data = b"\x0b\x77\x00\x00";
    let rep_ac3 = detect_bytes(ac3_data, &opts).expect("detect ac3");
    assert_eq!(rep_ac3.format_id.as_deref(), Some("ac3"));
    assert_eq!(rep_ac3.category, "audio");
}

#[test]
fn test_detect_batch_500_engineering_and_protocols() {
    let opts = DetectOptions::default();

    // 13. Stanford PLY 3D Model (ply)
    let ply_data = b"ply\nformat ascii 1.0\n";
    let rep_ply = detect_bytes(ply_data, &opts).expect("detect ply");
    assert_eq!(rep_ply.format_id.as_deref(), Some("ply"));
    assert_eq!(rep_ply.category, "model");

    // 14. Scream Tracker 3 Music Module (s3m)
    let mut s3m_data = vec![0u8; 44];
    s3m_data.extend_from_slice(b"SCRM\x00\x00\x00\x00");
    let rep_s3m = detect_bytes(&s3m_data, &opts).expect("detect s3m");
    assert_eq!(rep_s3m.format_id.as_deref(), Some("s3m"));
    assert_eq!(rep_s3m.category, "audio");

    // 15. Netpbm Portable Arbitrary Map (pam)
    let pam_data = b"P7\nWIDTH 10\nHEIGHT 10\n";
    let rep_pam = detect_bytes(pam_data, &opts).expect("detect pam");
    assert_eq!(rep_pam.format_id.as_deref(), Some("pam"));
    assert_eq!(rep_pam.category, "image");

    // 16. HTTP Archive (har) -> merges into text
    let har_data = b"{\"log\":{\"version\":\"1.2\"}}";
    let rep_har = detect_bytes(har_data, &opts).expect("detect har");
    assert_eq!(rep_har.format_id.as_deref(), Some("text"));
    assert_eq!(rep_har.category, "text");

    // 17. Synchronized Multimedia Integration Language (smil) -> merges into text
    let smil_data = b"<smil><head></head><body></body></smil>";
    let rep_smil = detect_bytes(smil_data, &opts).expect("detect smil");
    assert_eq!(rep_smil.format_id.as_deref(), Some("text"));
    assert_eq!(rep_smil.category, "text");

    // 18. Unified Robot Description Format (urdf) -> merges into text
    let urdf_data = b"<robot name=\"test_robot\"><link name=\"base\"/></robot>";
    let rep_urdf = detect_bytes(urdf_data, &opts).expect("detect urdf");
    assert_eq!(rep_urdf.format_id.as_deref(), Some("text"));
    assert_eq!(rep_urdf.category, "text");

    // 19. International Patching System (ips)
    let ips_data = b"PATCH\x00\x01\x00\x00";
    let rep_ips = detect_bytes(ips_data, &opts).expect("detect ips");
    assert_eq!(rep_ips.format_id.as_deref(), Some("ips"));
    assert_eq!(rep_ips.category, "rom");

    // 20. Axon Binary File electrophysiology (abf)
    let abf_data = b"ABF \x00\x00\x01\x00";
    let rep_abf = detect_bytes(abf_data, &opts).expect("detect abf");
    assert_eq!(rep_abf.format_id.as_deref(), Some("abf"));
    assert_eq!(rep_abf.category, "scientific");

    // 21. MicroDVD Subtitle (sub) -> merges into text
    let sub_data = b"{1}{1}00:00:01/Hello MicroDVD";
    let rep_sub = detect_bytes(sub_data, &opts).expect("detect sub");
    assert_eq!(rep_sub.format_id.as_deref(), Some("text"));
    assert_eq!(rep_sub.category, "text");

    // 22. Open Financial Exchange (ofx / qfx) -> merges into text
    let ofx_data = b"OFXHEADER:100\nDATA:OFXSGML\n";
    let rep_ofx = detect_bytes(ofx_data, &opts).expect("detect ofx");
    assert_eq!(rep_ofx.format_id.as_deref(), Some("text"));
    assert_eq!(rep_ofx.category, "text");

    // 23. Basis Universal GPU Texture (basis)
    let basis_data = b"sB\x01\x00\x00\x00\x00\x00";
    let rep_basis = detect_bytes(basis_data, &opts).expect("detect basis");
    assert_eq!(rep_basis.format_id.as_deref(), Some("basis"));
    assert_eq!(rep_basis.category, "texture");

    // 24. AutoCAD Slide Vector Graphic (sld)
    let sld_data = b"AutoCAD Slide\r\n\x1a\x00\x00\x00";
    let rep_sld = detect_bytes(sld_data, &opts).expect("detect sld");
    assert_eq!(rep_sld.format_id.as_deref(), Some("sld"));
    assert_eq!(rep_sld.category, "image");
}

#[test]
fn test_detect_batch_535_multidisciplinary_formats() {
    let opts = DetectOptions::default();

    // 1. Disk ARchive (dar)
    let dar_data = b"\x00\x00\x00\x7b\x00\x00\x00\x00";
    let rep_dar = detect_bytes(dar_data, &opts).expect("detect dar");
    assert_eq!(rep_dar.format_id.as_deref(), Some("dar"));
    assert_eq!(rep_dar.category, "archive");

    // 2. Game Boy Sound System (gbs)
    let gbs_data = b"GBS\x01\x01\x01\x00";
    let rep_gbs = detect_bytes(gbs_data, &opts).expect("detect gbs");
    assert_eq!(rep_gbs.format_id.as_deref(), Some("gbs"));
    assert_eq!(rep_gbs.category, "audio");

    // 3. Java 9+ Module Archive (jmod)
    let jmod_data = b"JM\x01\x00\x00\x00\x00\x00";
    let rep_jmod = detect_bytes(jmod_data, &opts).expect("detect jmod");
    assert_eq!(rep_jmod.format_id.as_deref(), Some("jmod"));
    assert_eq!(rep_jmod.category, "bytecode");

    // 4. MapInfo Interchange Format (mif / mid) -> merges into text
    let mif_data = b"Version 300\nColumns 2\n";
    let rep_mif = detect_bytes(mif_data, &opts).expect("detect mif");
    assert_eq!(rep_mif.format_id.as_deref(), Some("text"));
    assert_eq!(rep_mif.category, "text");

    // 5. Certificate Revocation List (crl) -> merges into text
    let crl_data = b"-----BEGIN X509 CRL-----\nMIIB";
    let rep_crl = detect_bytes(crl_data, &opts).expect("detect crl");
    assert_eq!(rep_crl.format_id.as_deref(), Some("text"));
    assert_eq!(rep_crl.category, "text");

    // 6. LevelDB / RocksDB SSTable (sstable / sst)
    let sst_data = b"SST1\x00\x00\x00\x00";
    let rep_sst = detect_bytes(sst_data, &opts).expect("detect sstable");
    assert_eq!(rep_sst.format_id.as_deref(), Some("sstable"));
    assert_eq!(rep_sst.category, "database");

    // 7. Compressed ISO Image (cso)
    let cso_data = b"CISO\x01\x00\x00\x00";
    let rep_cso = detect_bytes(cso_data, &opts).expect("detect cso");
    assert_eq!(rep_cso.format_id.as_deref(), Some("cso"));
    assert_eq!(rep_cso.category, "disk");

    // 8. Windows Help File (winhelp / hlp)
    let hlp_data = b"?_\x00\x00\x00\x00\x00\x00";
    let rep_hlp = detect_bytes(hlp_data, &opts).expect("detect winhelp");
    assert_eq!(rep_hlp.format_id.as_deref(), Some("winhelp"));
    assert_eq!(rep_hlp.category, "document");

    // 9. X11 Portable Compiled Font (pcf)
    let pcf_data = b"\x01fcp\x00\x00\x00\x00";
    let rep_pcf = detect_bytes(pcf_data, &opts).expect("detect pcf");
    assert_eq!(rep_pcf.format_id.as_deref(), Some("pcf"));
    assert_eq!(rep_pcf.category, "font");

    // 10. Quake BSP Map (bsp)
    let bsp_data = b"IBSP\x1e\x00\x00\x00";
    let rep_bsp = detect_bytes(bsp_data, &opts).expect("detect bsp");
    assert_eq!(rep_bsp.format_id.as_deref(), Some("bsp"));
    assert_eq!(rep_bsp.category, "game");

    // 11. Better Portable Graphics (bpg)
    let bpg_data = b"BPG\xfb\x00\x00\x00\x00";
    let rep_bpg = detect_bytes(bpg_data, &opts).expect("detect bpg");
    assert_eq!(rep_bpg.format_id.as_deref(), Some("bpg"));
    assert_eq!(rep_bpg.category, "image");

    // 12. True Audio Lossless (tta)
    let tta_data = b"TTA1\x01\x00\x02\x00";
    let rep_tta = detect_bytes(tta_data, &opts).expect("detect tta");
    assert_eq!(rep_tta.format_id.as_deref(), Some("tta"));
    assert_eq!(rep_tta.category, "audio");

    // 13. 3D Studio Mesh (3ds)
    let ds_data = b"\x4d\x4d\x00\x00\x00\x00";
    let rep_3ds = detect_bytes(ds_data, &opts).expect("detect 3ds");
    assert_eq!(rep_3ds.format_id.as_deref(), Some("3ds"));
    assert_eq!(rep_3ds.category, "model");

    // 14. FastTracker 2 Extended Module (xm)
    let xm_data = b"Extended Module: Song Name\x1a";
    let rep_xm = detect_bytes(xm_data, &opts).expect("detect xm");
    assert_eq!(rep_xm.format_id.as_deref(), Some("xm"));
    assert_eq!(rep_xm.category, "audio");

    // 15. X BitMap (xbm) -> merges into text
    let xbm_data = b"#define test_width 16\n#define test_height 16\n";
    let rep_xbm = detect_bytes(xbm_data, &opts).expect("detect xbm");
    assert_eq!(rep_xbm.format_id.as_deref(), Some("text"));
    assert_eq!(rep_xbm.category, "text");

    // 16. JAR Manifest (manifest / mf) -> merges into text
    let mf_data = b"Manifest-Version: 1.0\r\nCreated-By: 17.0.1\r\n";
    let rep_mf = detect_bytes(mf_data, &opts).expect("detect manifest");
    assert_eq!(rep_mf.format_id.as_deref(), Some("text"));
    assert_eq!(rep_mf.category, "text");

    // 17. RealAudio Metafile (ram) -> merges into text
    let ram_data = b"rtsp://streaming.example.com/live.rm\n";
    let rep_ram = detect_bytes(ram_data, &opts).expect("detect ram");
    assert_eq!(rep_ram.format_id.as_deref(), Some("text"));
    assert_eq!(rep_ram.category, "text");

    // 18. Gazebo Simulation Description Format (sdf) -> merges into text
    let sdf_data = b"<sdf version=\"1.6\"><world name=\"default\"></world></sdf>";
    let rep_sdf = detect_bytes(sdf_data, &opts).expect("detect sdf");
    assert_eq!(rep_sdf.format_id.as_deref(), Some("text"));
    assert_eq!(rep_sdf.category, "text");

    // 19. Game Boy Advance ROM (gba)
    let gba_data = b"\x00\x00\x00\x00\x24\xff\xae\x51";
    let rep_gba = detect_bytes(gba_data, &opts).expect("detect gba");
    assert_eq!(rep_gba.format_id.as_deref(), Some("gba"));
    assert_eq!(rep_gba.category, "rom");

    // 20. SEG-Y Seismic Data (segy / sgy)
    let sgy_data = b"C 1 Client: KindProbe Project\n";
    let rep_sgy = detect_bytes(sgy_data, &opts).expect("detect segy");
    assert_eq!(rep_sgy.format_id.as_deref(), Some("segy"));
    assert_eq!(rep_sgy.category, "scientific");

    // 21. EBU STL Broadcast Subtitle (stl)
    let stl_data = b"850\x00\x00\x00\x00";
    let rep_stl = detect_bytes(stl_data, &opts).expect("detect stl");
    assert_eq!(rep_stl.format_id.as_deref(), Some("stl"));
    assert_eq!(rep_stl.category, "media");

    // 22. MHTML Web Archive (mhtml / mht) -> merges into text
    let mhtml_data = b"From: <Saved by Web Browser>\nSubject: Test\n";
    let rep_mhtml = detect_bytes(mhtml_data, &opts).expect("detect mhtml");
    assert_eq!(rep_mhtml.format_id.as_deref(), Some("text"));
    assert_eq!(rep_mhtml.category, "text");

    // 23. Crunch Advanced GPU Texture (crn)
    let crn_data = b"Cr\x00\x01\x00\x00";
    let rep_crn = detect_bytes(crn_data, &opts).expect("detect crn");
    assert_eq!(rep_crn.format_id.as_deref(), Some("crn"));
    assert_eq!(rep_crn.category, "texture");

    // 24. IGES CAD Exchange (iges / igs) -> merges into text
    let mut iges_data = vec![b' '; 72];
    iges_data.extend_from_slice(b"S      1");
    let rep_iges = detect_bytes(&iges_data, &opts).expect("detect iges");
    assert_eq!(rep_iges.format_id.as_deref(), Some("text"));
    assert_eq!(rep_iges.category, "text");
}
