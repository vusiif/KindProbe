use flate2::write::GzEncoder;
use flate2::Compression;
use kindprobe::budget::DetectOptions;
use kindprobe::{
    inspect_encoding_facts_bytes, inspect_encoding_facts_path, ArchiveStreamEncoding,
    EncodingDetail, Identification, ImageEncoding, Inspection, RecompressibilityHint,
};
use std::io::{Cursor, Write};
use std::path::Path;
use std::process::Command;
use zip::write::SimpleFileOptions;
use zip::ZipWriter;

fn build_zip(entries: &[(&str, &[u8], zip::CompressionMethod)]) -> Vec<u8> {
    let mut buf = Vec::new();
    {
        let mut zip = ZipWriter::new(Cursor::new(&mut buf));
        for &(name, data, method) in entries {
            let opt = SimpleFileOptions::default().compression_method(method);
            zip.start_file(name, opt).unwrap();
            zip.write_all(data).unwrap();
        }
        zip.finish().unwrap();
    }
    buf
}

fn mp4_box(fourcc: &[u8; 4], payload: &[u8]) -> Vec<u8> {
    let len = (8 + payload.len()) as u32;
    let mut out = Vec::with_capacity(len as usize);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(fourcc);
    out.extend_from_slice(payload);
    out
}

fn build_mp4_with_trailing_moov(
    video_codec: &[u8; 4],
    audio_codec: Option<&[u8; 4]>,
    mdat_size: usize,
) -> Vec<u8> {
    let mut file = Vec::new();
    file.extend_from_slice(&mp4_box(b"ftyp", b"isom\x00\x00\x02\x00isommp41"));
    file.extend_from_slice(&mp4_box(b"mdat", &vec![0xAA; mdat_size]));

    // mvhd v0: timescale = 1000, duration = 2500 (2.5s)
    let mut mvhd = vec![0u8; 100];
    mvhd[12..16].copy_from_slice(&1000u32.to_be_bytes());
    mvhd[16..20].copy_from_slice(&2500u32.to_be_bytes());

    let make_trak = |handler: &[u8; 4], codec: &[u8; 4], w: u32, h: u32| -> Vec<u8> {
        let mut tkhd = vec![0u8; 84];
        tkhd[76..80].copy_from_slice(&(w << 16).to_be_bytes());
        tkhd[80..84].copy_from_slice(&(h << 16).to_be_bytes());

        let mut hdlr = vec![0u8; 24];
        hdlr[8..12].copy_from_slice(handler);

        let mut stsd = vec![0u8; 24];
        stsd[4..8].copy_from_slice(&1u32.to_be_bytes()); // entry_count = 1
        stsd[8..12].copy_from_slice(&16u32.to_be_bytes()); // entry_size = 16
        stsd[12..16].copy_from_slice(codec);

        let stbl = mp4_box(b"stbl", &mp4_box(b"stsd", &stsd));
        let minf = mp4_box(b"minf", &stbl);
        let mut mdia_payload = mp4_box(b"hdlr", &hdlr);
        mdia_payload.extend_from_slice(&minf);
        let mdia = mp4_box(b"mdia", &mdia_payload);

        let mut trak_payload = mp4_box(b"tkhd", &tkhd);
        trak_payload.extend_from_slice(&mdia);
        mp4_box(b"trak", &trak_payload)
    };

    let mut moov_payload = mp4_box(b"mvhd", &mvhd);
    moov_payload.extend_from_slice(&make_trak(b"vide", video_codec, 1920, 1080));
    if let Some(ac) = audio_codec {
        moov_payload.extend_from_slice(&make_trak(b"soun", ac, 0, 0));
    }
    file.extend_from_slice(&mp4_box(b"moov", &moov_payload));
    file
}

#[test]
fn test_zip_facts_stored_deflate_and_mixed() {
    let opts = DetectOptions::default();
    let payload_a = vec![b'A'; 4096];
    let payload_b = (0..4096u32)
        .map(|i| (i.wrapping_mul(31) ^ (i >> 3)) as u8)
        .collect::<Vec<_>>();

    // 1. Pure Stored ZIP -> HighGeneric
    let stored_zip = build_zip(&[("a.txt", &payload_a, zip::CompressionMethod::Stored)]);
    let rep = inspect_encoding_facts_bytes(&stored_zip, &opts).unwrap();
    assert_eq!(rep.format_id.as_deref(), Some("zip"));
    assert_eq!(rep.recompressibility, RecompressibilityHint::HighGeneric);
    match rep.detail {
        Some(EncodingDetail::ZipArchive(z)) => {
            assert_eq!(z.file_entries, 1);
            assert_eq!(z.stored_entries, 1);
            assert_eq!(z.stored_bytes, 4096);
            assert_eq!(z.deflate_entries, 0);
            assert_eq!(z.payload_ratio_permille, Some(1000));
        }
        other => panic!("unexpected detail: {:?}", other),
    }

    // 2. Real DOCX (Deflate-backed) -> DeflateRecompressible
    let docx_rep =
        inspect_encoding_facts_path(Path::new("fixtures/true_docx.docx"), &opts).unwrap();
    assert_eq!(docx_rep.format_id.as_deref(), Some("docx"));
    assert_eq!(
        docx_rep.recompressibility,
        RecompressibilityHint::DeflateRecompressible
    );
    match docx_rep.detail {
        Some(EncodingDetail::ZipArchive(z)) => {
            assert!(z.deflate_entries > 0);
            assert!(z.deflate_compressed_bytes > 0);
            assert!(z.deflate_uncompressed_bytes >= z.deflate_compressed_bytes);
        }
        other => panic!("unexpected detail: {:?}", other),
    }

    // 3. Mixed ZIP (roughly equal Stored and Deflate compressed bytes) -> Mixed
    let mixed_zip = build_zip(&[
        ("raw.bin", &payload_a, zip::CompressionMethod::Stored),
        ("comp.bin", &payload_b, zip::CompressionMethod::Deflated),
    ]);
    let mixed_rep = inspect_encoding_facts_bytes(&mixed_zip, &opts).unwrap();
    assert_eq!(mixed_rep.recompressibility, RecompressibilityHint::Mixed);
    match mixed_rep.detail {
        Some(EncodingDetail::ZipArchive(z)) => {
            assert_eq!(z.stored_entries, 1);
            assert_eq!(z.stored_bytes, 4096);
            assert_eq!(z.deflate_entries, 1);
            assert!(z.deflate_compressed_bytes > 1000);
        }
        other => panic!("unexpected detail: {:?}", other),
    }
}

#[test]
fn test_archive_stream_facts_gzip_zstd_rar5() {
    let opts = DetectOptions::default();

    // 1. Gzip with exact ISIZE hint
    let raw = b"KindProbe gzip test payload repeated ".repeat(40);
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(&raw).unwrap();
    let gz = enc.finish().unwrap();
    let gz_rep = inspect_encoding_facts_bytes(&gz, &opts).unwrap();
    assert_eq!(
        gz_rep.recompressibility,
        RecompressibilityHint::DeflateRecompressible
    );
    match gz_rep.detail {
        Some(EncodingDetail::ArchiveStream(a)) => {
            assert_eq!(a.encoding, ArchiveStreamEncoding::Deflate);
            assert_eq!(a.uncompressed_size_hint, Some(raw.len() as u64));
            assert!(a.is_size_hint_mod32);
        }
        other => panic!("unexpected detail: {:?}", other),
    }

    // 2. Zstd frame with Single_Segment_Flag=1 and 4-byte Frame_Content_Size (fcs_flag=2)
    //    FHD = (2 << 6) | 0x20 = 0xA0
    let mut zst = vec![0x28, 0xB5, 0x2F, 0xFD, 0xA0];
    zst.extend_from_slice(&123_456u32.to_le_bytes());
    zst.extend_from_slice(&[0u8; 8]);
    let zst_rep = inspect_encoding_facts_bytes(&zst, &opts).unwrap();
    assert_eq!(
        zst_rep.recompressibility,
        RecompressibilityHint::AlreadyCompressed
    );
    match zst_rep.detail {
        Some(EncodingDetail::ArchiveStream(a)) => {
            assert_eq!(a.encoding, ArchiveStreamEncoding::Zstd);
            assert_eq!(a.uncompressed_size_hint, Some(123_456));
            assert!(!a.is_size_hint_mod32);
        }
        other => panic!("unexpected detail: {:?}", other),
    }

    // 3. RAR5 with encryption header block (type = 4)
    let mut rar5_enc = vec![0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x01, 0x00];
    rar5_enc.extend_from_slice(&[0x11, 0x22, 0x33, 0x44]); // CRC32
    rar5_enc.push(0x0A); // header size vint
    rar5_enc.push(0x04); // block type 4 = encryption header
    rar5_enc.extend_from_slice(&[0u8; 16]);
    let rar_rep = inspect_encoding_facts_bytes(&rar5_enc, &opts).unwrap();
    match rar_rep.detail {
        Some(EncodingDetail::ArchiveStream(a)) => {
            assert_eq!(a.encoding, ArchiveStreamEncoding::Rar5);
            assert_eq!(a.header_encrypted, Some(true));
        }
        other => panic!("unexpected detail: {:?}", other),
    }
}

#[test]
fn test_image_facts_png_jpeg_bmp_tga_tiff_webp() {
    let opts = DetectOptions::default();

    // 1. Real PNG -> DeflateRecompressible
    let png_rep =
        inspect_encoding_facts_path(Path::new("fixtures/exported/image.png"), &opts).unwrap();
    assert_eq!(
        png_rep.recompressibility,
        RecompressibilityHint::DeflateRecompressible
    );
    match png_rep.detail {
        Some(EncodingDetail::Image(img)) => {
            assert_eq!(img.encoding, ImageEncoding::Deflate);
            assert!(img.width.unwrap_or(0) > 0);
            assert!(img.uncompressed_pixel_bytes.unwrap_or(0) > 0);
        }
        other => panic!("unexpected detail: {:?}", other),
    }

    // 2. Real Progressive JPEG -> JpegRecompressible, Huffman (not arithmetic)
    let jpg_rep =
        inspect_encoding_facts_path(Path::new("fixtures/exported/progressive.jpg"), &opts).unwrap();
    assert_eq!(
        jpg_rep.recompressibility,
        RecompressibilityHint::JpegRecompressible
    );
    match jpg_rep.detail {
        Some(EncodingDetail::Image(img)) => {
            assert_eq!(img.encoding, ImageEncoding::JpegProgressive);
            assert_eq!(img.is_arithmetic_coded, Some(false));
            assert!(img.width.unwrap_or(0) > 0);
            assert!(img.components.unwrap_or(0) > 0);
        }
        other => panic!("unexpected detail: {:?}", other),
    }

    // 3. Baseline JPEG with oversized (> 4 KiB) APP1 EXIF segment before SOF0
    let mut big_exif_jpg = vec![0xFF, 0xD8, 0xFF, 0xE1];
    big_exif_jpg.extend_from_slice(&6002u16.to_be_bytes());
    big_exif_jpg.extend(std::iter::repeat_n(0x00, 6000));
    big_exif_jpg.extend_from_slice(&[0xFF, 0xC0, 0x00, 0x11, 8]); // SOF0, precision=8
    big_exif_jpg.extend_from_slice(&480u16.to_be_bytes()); // height
    big_exif_jpg.extend_from_slice(&640u16.to_be_bytes()); // width
    big_exif_jpg.push(3); // components = 3
    big_exif_jpg.extend_from_slice(&[0u8; 9]);
    big_exif_jpg.extend_from_slice(&[0xFF, 0xD9]);
    let exif_rep = inspect_encoding_facts_bytes(&big_exif_jpg, &opts).unwrap();
    assert_eq!(
        exif_rep.recompressibility,
        RecompressibilityHint::JpegRecompressible
    );
    match exif_rep.detail {
        Some(EncodingDetail::Image(img)) => {
            assert_eq!(img.encoding, ImageEncoding::JpegBaseline);
            assert_eq!(img.width, Some(640));
            assert_eq!(img.height, Some(480));
            assert_eq!(img.components, Some(3));
            assert_eq!(img.is_arithmetic_coded, Some(false));
        }
        other => panic!("unexpected detail: {:?}", other),
    }

    // 4. Arithmetic-coded JPEG (SOF9) -> AlreadyCompressed
    let mut arith_jpg = vec![0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10];
    arith_jpg.extend_from_slice(b"JFIF\0\x01\x01\x00\x00\x01\x00\x01\x00\x00");
    arith_jpg.extend_from_slice(&[
        0xFF, 0xC9, 0x00, 0x0B, 8, 0, 32, 0, 64, 3, 0, 0, 0, 0xFF, 0xD9,
    ]);
    let arith_rep = inspect_encoding_facts_bytes(&arith_jpg, &opts).unwrap();
    assert_eq!(
        arith_rep.recompressibility,
        RecompressibilityHint::AlreadyCompressed
    );
    match arith_rep.detail {
        Some(EncodingDetail::Image(img)) => {
            assert_eq!(img.encoding, ImageEncoding::JpegArithmetic);
            assert_eq!(img.is_arithmetic_coded, Some(true));
        }
        other => panic!("unexpected detail: {:?}", other),
    }

    // 5. Uncompressed BMP vs RLE8 BMP
    let mut bmp_raw = vec![0u8; 70];
    bmp_raw[0..2].copy_from_slice(b"BM");
    bmp_raw[2..6].copy_from_slice(&70u32.to_le_bytes());
    bmp_raw[10..14].copy_from_slice(&54u32.to_le_bytes());
    bmp_raw[14..18].copy_from_slice(&40u32.to_le_bytes());
    bmp_raw[18..22].copy_from_slice(&100i32.to_le_bytes());
    bmp_raw[22..26].copy_from_slice(&50i32.to_le_bytes());
    bmp_raw[26..28].copy_from_slice(&1u16.to_le_bytes());
    bmp_raw[28..30].copy_from_slice(&24u16.to_le_bytes());
    bmp_raw[30..34].copy_from_slice(&0u32.to_le_bytes()); // BI_RGB
    let bmp_rep = inspect_encoding_facts_bytes(&bmp_raw, &opts).unwrap();
    assert_eq!(
        bmp_rep.recompressibility,
        RecompressibilityHint::HighGeneric
    );
    match bmp_rep.detail {
        Some(EncodingDetail::Image(img)) => {
            assert_eq!(img.encoding, ImageEncoding::Uncompressed);
            assert_eq!(img.uncompressed_pixel_bytes, Some(100 * 50 * 3));
        }
        other => panic!("unexpected detail: {:?}", other),
    }

    let mut bmp_rle = bmp_raw.clone();
    bmp_rle[28..30].copy_from_slice(&8u16.to_le_bytes());
    bmp_rle[30..34].copy_from_slice(&1u32.to_le_bytes()); // BI_RLE8
    let bmp_rle_rep = inspect_encoding_facts_bytes(&bmp_rle, &opts).unwrap();
    assert_eq!(
        bmp_rle_rep.recompressibility,
        RecompressibilityHint::MediumGeneric
    );

    // 6. TIFF with Compression=1 (Uncompressed) vs Compression=8 (Deflate)
    let make_tiff = |compression: u16| -> Vec<u8> {
        let mut t = Vec::new();
        t.extend_from_slice(b"II\x2A\x00");
        t.extend_from_slice(&8u32.to_le_bytes()); // IFD at 8
        t.extend_from_slice(&3u16.to_le_bytes()); // 3 entries
                                                  // ImageWidth (256) = 32
        t.extend_from_slice(&[0x00, 0x01, 0x04, 0x00, 1, 0, 0, 0, 32, 0, 0, 0]);
        // ImageLength (257) = 16
        t.extend_from_slice(&[0x01, 0x01, 0x04, 0x00, 1, 0, 0, 0, 16, 0, 0, 0]);
        // Compression (259)
        t.extend_from_slice(&259u16.to_le_bytes());
        t.extend_from_slice(&3u16.to_le_bytes());
        t.extend_from_slice(&1u32.to_le_bytes());
        t.extend_from_slice(&compression.to_le_bytes());
        t.extend_from_slice(&[0, 0]);
        t.extend_from_slice(&0u32.to_le_bytes()); // next IFD = 0
        t
    };
    let tiff_raw = inspect_encoding_facts_bytes(&make_tiff(1), &opts).unwrap();
    assert_eq!(
        tiff_raw.recompressibility,
        RecompressibilityHint::HighGeneric
    );
    let tiff_def = inspect_encoding_facts_bytes(&make_tiff(8), &opts).unwrap();
    assert_eq!(
        tiff_def.recompressibility,
        RecompressibilityHint::DeflateRecompressible
    );
}

#[test]
fn test_video_facts_mp4_trailing_moov_and_codecs() {
    let opts = DetectOptions::default();

    // 1. Standard H.264 + AAC MP4 with trailing moov after 20 KiB mdat -> AlreadyCompressed
    let mp4_h264 = build_mp4_with_trailing_moov(b"avc1", Some(b"mp4a"), 20_000);
    let rep = inspect_encoding_facts_bytes(&mp4_h264, &opts).unwrap();
    assert_eq!(rep.format_id.as_deref(), Some("mp4"));
    assert_eq!(rep.inspection, Inspection::Complete);
    assert_eq!(
        rep.recompressibility,
        RecompressibilityHint::AlreadyCompressed
    );
    match rep.detail {
        Some(EncodingDetail::Video(v)) => {
            assert_eq!(v.width, Some(1920));
            assert_eq!(v.height, Some(1080));
            assert_eq!(v.duration_millis, Some(2500));
            assert_eq!(v.video_codecs, vec!["avc1"]);
            assert_eq!(v.audio_codecs, vec!["mp4a"]);
            assert!(!v.has_uncompressed_video);
            assert!(!v.has_uncompressed_audio);
        }
        other => panic!("unexpected detail: {:?}", other),
    }

    // 2. H.264 + uncompressed PCM audio (sowt) -> MediumGeneric
    let mp4_pcm = build_mp4_with_trailing_moov(b"avc1", Some(b"sowt"), 4096);
    let pcm_rep = inspect_encoding_facts_bytes(&mp4_pcm, &opts).unwrap();
    assert_eq!(
        pcm_rep.recompressibility,
        RecompressibilityHint::MediumGeneric
    );

    // 3. Uncompressed video (v210) -> HighGeneric
    let mp4_raw = build_mp4_with_trailing_moov(b"v210", None, 4096);
    let raw_rep = inspect_encoding_facts_bytes(&mp4_raw, &opts).unwrap();
    assert_eq!(
        raw_rep.recompressibility,
        RecompressibilityHint::HighGeneric
    );
}

#[test]
fn test_cli_facts_json_and_conflict_guard() {
    let bin = env!("CARGO_BIN_EXE_kindprobe");

    let out = Command::new(bin)
        .args(["--facts", "--json", "fixtures/true_docx.docx"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let val: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(val["format_id"], "docx");
    assert_eq!(val["recompressibility"], "deflate_recompressible");
    assert_eq!(val["detail"]["kind"], "zip_archive");

    // --facts with --batch must return exit code 2
    let conflict = Command::new(bin)
        .args(["--facts", "--batch", "fixtures/true_docx.docx"])
        .output()
        .unwrap();
    assert_eq!(conflict.status.code(), Some(2));
}

#[test]
fn test_facts_deterministic_fuzz_no_panic() {
    let opts = DetectOptions::default();
    let mut state: u64 = 0xFAC7_5EED_2026_1229;
    let next_u8 = |s: &mut u64| -> u8 {
        *s = s
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (*s >> 56) as u8
    };
    let prefixes: &[&[u8]] = &[
        b"PK\x03\x04",
        b"\xFF\xD8\xFF\xE0",
        b"\x89PNG\r\n\x1a\n",
        b"BM",
        b"II\x2A\x00",
        b"\x00\x00\x00\x14ftypisom",
        b"\x1A\x45\xDF\xA3",
        b"RIFF\x24\x00\x00\x00AVI ",
    ];

    for i in 0..400usize {
        let mut buf = prefixes[i % prefixes.len()].to_vec();
        let extra = (i % 128) + 8;
        for _ in 0..extra {
            buf.push(next_u8(&mut state));
        }
        let r1 = inspect_encoding_facts_bytes(&buf, &opts).unwrap();
        let r2 = inspect_encoding_facts_bytes(&buf, &opts).unwrap();
        assert_eq!(r1, r2);
        assert!(matches!(
            r1.identification,
            Identification::Format | Identification::ContainerOnly | Identification::Unknown
        ));
    }
}
