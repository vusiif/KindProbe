use kindprobe::budget::DetectOptions;
use kindprobe::{detect_bytes, Identification, Verification};

#[test]
fn test_detect_subtitles_and_lyrics() {
    let opts = DetectOptions::default();

    // 1. WebVTT modern web video text tracks
    let vtt_data = b"WEBVTT\n\n00:00:01.000 --> 00:00:04.000\nHello World\n";
    let rep_vtt = detect_bytes(vtt_data, &opts).expect("detect vtt");
    assert_eq!(rep_vtt.identification, Identification::Format);
    assert_eq!(rep_vtt.format_id.as_deref(), Some("vtt"));
    assert_eq!(rep_vtt.verification, Verification::Signature);

    // 2. Advanced SubStation Alpha (ASS & SSA)
    let ass_data = b"[Script Info]\nTitle: KindProbe Subtitle\nScriptType: v4.00+\n";
    let rep_ass = detect_bytes(ass_data, &opts).expect("detect ass");
    assert_eq!(rep_ass.format_id.as_deref(), Some("ass"));

    // 3. SubRip Subtitle (SRT CRLF & LF)
    let srt_crlf = b"1\r\n00:00:01,000 --> 00:00:04,000\r\nSubtitle line 1\r\n\r\n";
    let rep_srt1 = detect_bytes(srt_crlf, &opts).expect("detect srt crlf");
    assert_eq!(rep_srt1.format_id.as_deref(), Some("srt"));

    let srt_lf = b"1\n00:00:01,000 --> 00:00:04,000\nSubtitle line 1\n\n";
    let rep_srt2 = detect_bytes(srt_lf, &opts).expect("detect srt lf");
    assert_eq!(rep_srt2.format_id.as_deref(), Some("srt"));

    // 4. SAMI Synchronized Accessible Media Interchange
    let sami_data = b"<SAMI>\n<HEAD><TITLE>KindProbe</TITLE></HEAD><BODY></BODY></SAMI>";
    let rep_smi = detect_bytes(sami_data, &opts).expect("detect sami");
    assert_eq!(rep_smi.format_id.as_deref(), Some("smi"));

    // 5. LRC Synchronized Lyrics
    let lrc_data = b"[ti:Test Song]\n[ar:Artist]\n[00:01.00]Song lyrics line 1\n";
    let rep_lrc = detect_bytes(lrc_data, &opts).expect("detect lrc");
    assert_eq!(rep_lrc.format_id.as_deref(), Some("lrc"));

    // 6. YouTube Subtitle (sbv)
    let sbv_data = b"0:00:01.000,0:00:04.000\nHello YouTube subtitle\n";
    let rep_sbv = detect_bytes(sbv_data, &opts).expect("detect sbv");
    assert_eq!(rep_sbv.format_id.as_deref(), Some("sbv"));

    // 7. W3C Timed Text Markup Language (ttml / dfxp)
    let ttml_data =
        b"<tt xmlns=\"http://www.w3.org/ns/ttml\"><body><div><p>Subtitle</p></div></body></tt>";
    let rep_ttml = detect_bytes(ttml_data, &opts).expect("detect ttml");
    assert_eq!(rep_ttml.format_id.as_deref(), Some("ttml"));

    // 8. VobSub DVD Subtitle Index (idx)
    let idx_data = b"# VobSub index file, v7 (do not modify this line!)\nsize: 720x480\n";
    let rep_idx = detect_bytes(idx_data, &opts).expect("detect idx");
    assert_eq!(rep_idx.format_id.as_deref(), Some("idx"));

    // 9. Universal Subtitle Format (usf)
    let usf_data =
        b"<USFSubtitles version=\"1.0\"><metadata><title>Test</title></metadata></USFSubtitles>";
    let rep_usf = detect_bytes(usf_data, &opts).expect("detect usf");
    assert_eq!(rep_usf.format_id.as_deref(), Some("usf"));
}

#[test]
fn test_detect_cad_models_and_navigation() {
    let opts = DetectOptions::default();

    // 1. STL 3D Stereolithography mesh
    let stl_data = b"solid cube\n  facet normal 0 0 0\n  endfacet\nendsolid cube\n";
    let rep_stl = detect_bytes(stl_data, &opts).expect("detect stl");
    assert_eq!(rep_stl.format_id.as_deref(), Some("stl"));

    // 2. VRML 3D Model
    let vrml_data = b"#VRML V2.0 utf8\nGroup {\n  children []\n}\n";
    let rep_vrml = detect_bytes(vrml_data, &opts).expect("detect vrml");
    assert_eq!(rep_vrml.format_id.as_deref(), Some("vrml"));

    // 3. WebAssembly Text (WAT)
    let wat_data = b"(module\n  (func $main (result i32)\n    i32.const 42))\n";
    let rep_wat = detect_bytes(wat_data, &opts).expect("detect wat");
    assert_eq!(rep_wat.format_id.as_deref(), Some("wat"));

    // 4. NMEA 0183 GPS Sentence -> merges into text
    let nmea_data = b"$GPGGA,123519,4807.038,N,01131.000,E,1,08,0.9,545.4,M,46.9,M,,*47\r\n";
    let rep_nmea = detect_bytes(nmea_data, &opts).expect("detect nmea");
    assert_eq!(rep_nmea.format_id.as_deref(), Some("text"));

    // 5. BibTeX Reference -> merges into text
    let bib_data =
        b"@article{kindprobe2026,\n  author = {Deepmind},\n  title = {KindProbe Architecture}\n}\n";
    let rep_bib = detect_bytes(bib_data, &opts).expect("detect bib");
    assert_eq!(rep_bib.format_id.as_deref(), Some("text"));

    // 6. OpenStreetMap XML Geodata (osm)
    let osm_data = b"<osm version=\"0.6\" generator=\"KindProbe\"><node id=\"1\" lat=\"51.5\" lon=\"-0.1\"/></osm>";
    let rep_osm = detect_bytes(osm_data, &opts).expect("detect osm");
    assert_eq!(rep_osm.format_id.as_deref(), Some("osm"));

    // 7. MapInfo Table (tab)
    let tab_data = b"!table\n!version 300\n!charset WindowsLatin1\nDefinition Table\n";
    let rep_tab = detect_bytes(tab_data, &opts).expect("detect tab");
    assert_eq!(rep_tab.format_id.as_deref(), Some("tab"));

    // 8. TopoJSON Geospatial Topology (topojson)
    let topo_data = b"{\"type\":\"Topology\",\"objects\":{},\"arcs\":[]}";
    let rep_topo = detect_bytes(topo_data, &opts).expect("detect topojson");
    assert_eq!(rep_topo.format_id.as_deref(), Some("topojson"));

    // 9. Garmin Training Center XML (tcx)
    let tcx_data = b"<TrainingCenterDatabase xmlns=\"http://www.garmin.com/xmlschemas/TrainingCenterDatabase/v2\"><Activities/></TrainingCenterDatabase>";
    let rep_tcx = detect_bytes(tcx_data, &opts).expect("detect tcx");
    assert_eq!(rep_tcx.format_id.as_deref(), Some("tcx"));

    // 10. EasyGPS / TopoGrafix Waypoint XML (loc)
    let loc_data = b"<loc version=\"1.0\" src=\"EasyGPS\"><waypoint><name>Sample WP</name><coord lat=\"37.7\" lon=\"-122.4\"/></waypoint></loc>";
    let rep_loc = detect_bytes(loc_data, &opts).expect("detect loc");
    assert_eq!(rep_loc.format_id.as_deref(), Some("loc"));
}
