use kindprobe::budget::DetectOptions;
use kindprobe::{detect_bytes, Identification, Verification};

#[test]
fn test_detect_playlists_and_cue() {
    let opts = DetectOptions::default();

    // 1. M3U Playlist -> merges into text
    let m3u_data = b"#EXTM3U\n#EXTINF:123,Sample Song\nsample.mp3\n";
    let rep_m3u = detect_bytes(m3u_data, &opts).expect("detect m3u");
    assert_eq!(rep_m3u.identification, Identification::Format);
    assert_eq!(rep_m3u.format_id.as_deref(), Some("text"));
    assert_eq!(rep_m3u.verification, Verification::Structure);

    // 2. PLS Playlist -> merges into text
    let pls_data = b"[playlist]\nNumberOfEntries=1\nFile1=http://stream.example.com\n";
    let rep_pls = detect_bytes(pls_data, &opts).expect("detect pls");
    assert_eq!(rep_pls.format_id.as_deref(), Some("text"));

    // 3. CUE Sheet -> merges into text
    let cue_data = b"FILE \"album.wav\" WAVE\n  TRACK 01 AUDIO\n    TITLE \"Track 1\"\n";
    let rep_cue = detect_bytes(cue_data, &opts).expect("detect cue");
    assert_eq!(rep_cue.format_id.as_deref(), Some("text"));

    // 4. WPL Windows Media Playlist -> merges into text
    let wpl_data = b"<?wpl version=\"1.0\"?>\n<smil><head></head><body></body></smil>";
    let rep_wpl = detect_bytes(wpl_data, &opts).expect("detect wpl");
    assert_eq!(rep_wpl.format_id.as_deref(), Some("text"));

    // 5. XSPF XML Shareable Playlist -> merges into text
    let xspf_data =
        b"<playlist version=\"1\" xmlns=\"http://xspf.org/ns/0/\">\n<trackList/>\n</playlist>";
    let rep_xspf = detect_bytes(xspf_data, &opts).expect("detect xspf");
    assert_eq!(rep_xspf.format_id.as_deref(), Some("text"));

    // 6. ASX Advanced Stream Redirector -> merges into text
    let asx_data = b"<asx version=\"3.0\">\n<entry><ref href=\"http://test.asx\"/></entry></asx>";
    let rep_asx = detect_bytes(asx_data, &opts).expect("detect asx");
    assert_eq!(rep_asx.format_id.as_deref(), Some("text"));

    // 7. B4S Winamp Playlist -> merges into text
    let b4s_data = b"Winamp XML Playlist 1.0\n<playlist></playlist>";
    let rep_b4s = detect_bytes(b4s_data, &opts).expect("detect b4s");
    assert_eq!(rep_b4s.format_id.as_deref(), Some("text"));

    // 8. JSPF JSON Shareable Playlist -> merges into text
    let jspf_data = b"{\"playlist\":{\"title\":\"Sample Playlist\",\"track\":[]}}";
    let rep_jspf = detect_bytes(jspf_data, &opts).expect("detect jspf");
    assert_eq!(rep_jspf.format_id.as_deref(), Some("text"));

    // 9. Zune XML Playlist (zpl) -> merges into text
    let zpl_data = b"<?zpl version=\"2.0\"?>\n<smil><head></head><body><seq></seq></body></smil>";
    let rep_zpl = detect_bytes(zpl_data, &opts).expect("detect zpl");
    assert_eq!(rep_zpl.format_id.as_deref(), Some("text"));

    // 10. AIMP4 Text Playlist (aimppl4) -> merges into text; binary NUL header is Unknown
    let aimp_bin = b"AIMP30\x00\x01\x00\x00Sample AIMP Playlist";
    assert_eq!(
        detect_bytes(aimp_bin, &opts)
            .expect("detect aimp bin")
            .format_id,
        None
    );
    let aimp_text = b"#-----SUMMARY-----\nID={00000000-0000-0000-0000-000000000000}\n";
    let rep_aimp = detect_bytes(aimp_text, &opts).expect("detect aimppl text");
    assert_eq!(rep_aimp.format_id.as_deref(), Some("text"));
}

#[test]
fn test_detect_telecom_and_firmware_exchange() {
    let opts = DetectOptions::default();

    // 1. Apple Binary Property List (bplist)
    let bplist_data = b"bplist00\xd1\x01\x02\x54root\x08\x0b\x00\x00";
    let rep_bp = detect_bytes(bplist_data, &opts).expect("detect bplist");
    assert_eq!(rep_bp.format_id.as_deref(), Some("bplist"));

    // 2. Motorola S-Record Header (srec S0) -> merges into text
    let srec_s0 = b"S00F000068656C6C6F202020202000004C\n";
    let rep_s0 = detect_bytes(srec_s0, &opts).expect("detect srec S0");
    assert_eq!(rep_s0.format_id.as_deref(), Some("text"));

    // 3. Motorola S-Record Data (srec S1 & S3) -> merges into text
    let srec_s1 = b"S1130000285C000000000000000000000000000066\n";
    let rep_s1 = detect_bytes(srec_s1, &opts).expect("detect srec S1");
    assert_eq!(rep_s1.format_id.as_deref(), Some("text"));

    let srec_s3 = b"S31500000000285C000000000000000000000000000062\n";
    let rep_s3 = detect_bytes(srec_s3, &opts).expect("detect srec S3");
    assert_eq!(rep_s3.format_id.as_deref(), Some("text"));

    // 4. HDF4 Scientific Dataset
    let hdf4_data = b"\x0e\x03\x13\x01\x00\x00\x00\x00\x00\x00\x00\x00";
    let rep_h4 = detect_bytes(hdf4_data, &opts).expect("detect hdf4");
    assert_eq!(rep_h4.format_id.as_deref(), Some("hdf4"));

    // 5. vCard Virtual Contact (vcf) -> merges into text
    let vcf_data = b"BEGIN:VCARD\r\nVERSION:3.0\r\nFN:KindProbe User\r\nEND:VCARD\r\n";
    let rep_vcf = detect_bytes(vcf_data, &opts).expect("detect vcf");
    assert_eq!(rep_vcf.format_id.as_deref(), Some("text"));

    // 6. iCalendar Schedule (ics) -> merges into text
    let ics_data =
        b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//KindProbe//EN\r\nEND:VCALENDAR\r\n";
    let rep_ics = detect_bytes(ics_data, &opts).expect("detect ics");
    assert_eq!(rep_ics.format_id.as_deref(), Some("text"));

    // 7. LDIF LDAP Data Interchange -> merges into text
    let ldif_data = b"version: 1\ndn: cn=KindProbe, dc=example, dc=com\n";
    let rep_ldif = detect_bytes(ldif_data, &opts).expect("detect ldif");
    assert_eq!(rep_ldif.format_id.as_deref(), Some("text"));

    // 8. Intel HEX (ihex) -> merges into text
    let ihex_data = b":10010000214601360121470136007EFE09D2190140\n:00000001FF\n";
    let rep_ihex = detect_bytes(ihex_data, &opts).expect("detect ihex");
    assert_eq!(rep_ihex.format_id.as_deref(), Some("text"));

    // 9. Quicken Interchange Format (qif) -> merges into text
    let qif_data = b"!Type:Bank\nD03/03/2026\nT-100.00\nPKindProbe Store\n^\n";
    let rep_qif = detect_bytes(qif_data, &opts).expect("detect qif");
    assert_eq!(rep_qif.format_id.as_deref(), Some("text"));

    // 10. GEDCOM FamilySearch Genealogy Data (ged) -> merges into text
    let ged_data = b"0 HEAD\n1 SOUR KindProbe\n1 GEDC\n2 VERS 5.5.1\n";
    let rep_ged = detect_bytes(ged_data, &opts).expect("detect gedcom");
    assert_eq!(rep_ged.format_id.as_deref(), Some("text"));

    // 11. UN/EDIFACT Electronic Data Interchange (edifact / edi) -> merges into text
    let edi_data = b"UNA:+.? 'UNB+UNOC:3+SENDER+RECEIVER+261123:0000+1'";
    let rep_edi = detect_bytes(edi_data, &opts).expect("detect edifact");
    assert_eq!(rep_edi.format_id.as_deref(), Some("text"));
}
