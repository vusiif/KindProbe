use flate2::write::GzEncoder;
use flate2::Compression;
use kindprobe::budget::DetectOptions;
use kindprobe::{
    inspect_encoding_facts_bytes, inspect_encoding_facts_path, inspect_encoding_facts_reader,
    inspect_encoding_facts_with_core, ArchiveStreamEncoding, AudioEncoding, DetectionCore,
    EncodingDetail, Identification, ImageEncoding, Inspection, RecompressibilityHint, Verification,
};
use std::cell::Cell;
use std::io::{self, Cursor, Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::process::Command;
use std::rc::Rc;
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

    // --facts with --batch --jsonl outputs per-file facts JSONL
    let batch_jsonl = Command::new(bin)
        .args([
            "--batch",
            "--facts",
            "--jsonl",
            "fixtures/true_docx.docx",
            "fixtures/plain_zip.zip",
        ])
        .output()
        .unwrap();
    assert_eq!(batch_jsonl.status.code(), Some(0));
    let lines: Vec<&str> = std::str::from_utf8(&batch_jsonl.stdout)
        .unwrap()
        .lines()
        .collect();
    assert_eq!(lines.len(), 2);
    let l0: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
    let l1: serde_json::Value = serde_json::from_str(lines[1]).unwrap();
    assert_eq!(l0["status"], "ok");
    assert_eq!(l0["facts"]["format_id"], "docx");
    assert_eq!(l0["facts"]["recompressibility"], "deflate_recompressible");
    assert_eq!(l1["status"], "ok");
    assert_eq!(l1["facts"]["format_id"], "zip");

    // --facts with --batch (text) works
    let batch_text = Command::new(bin)
        .args(["--batch", "--facts", "fixtures/true_docx.docx"])
        .output()
        .unwrap();
    assert_eq!(batch_text.status.code(), Some(0));
    let text_out = String::from_utf8_lossy(&batch_text.stdout);
    assert!(text_out.contains("docx"));
    assert!(text_out.contains("DeflateRecompressible"));

    // --facts with --stdin or --jsonl-report must return exit code 2
    let conflict_stdin = Command::new(bin)
        .args(["--facts", "--stdin"])
        .output()
        .unwrap();
    assert_eq!(conflict_stdin.status.code(), Some(2));

    let conflict_report = Command::new(bin)
        .args(["--facts", "--jsonl-report", "fixtures/true_docx.docx"])
        .output()
        .unwrap();
    assert_eq!(conflict_report.status.code(), Some(2));
}

#[test]
fn test_audio_facts_wav_rf64_aiff_flac_ogg_opus_mp3_aac_au() {
    let opts = DetectOptions::default();

    // 1. PCM WAV (16-bit 44.1kHz stereo, 1 second = 176400 bytes) -> HighGeneric
    let mut wav_pcm = Vec::new();
    let data_bytes: u32 = 176_400;
    wav_pcm.extend_from_slice(b"RIFF");
    wav_pcm.extend_from_slice(&(36 + data_bytes).to_le_bytes());
    wav_pcm.extend_from_slice(b"WAVE");
    wav_pcm.extend_from_slice(b"fmt ");
    wav_pcm.extend_from_slice(&16u32.to_le_bytes());
    wav_pcm.extend_from_slice(&1u16.to_le_bytes()); // PCM
    wav_pcm.extend_from_slice(&2u16.to_le_bytes()); // stereo
    wav_pcm.extend_from_slice(&44_100u32.to_le_bytes());
    wav_pcm.extend_from_slice(&176_400u32.to_le_bytes()); // byte rate
    wav_pcm.extend_from_slice(&4u16.to_le_bytes()); // block align
    wav_pcm.extend_from_slice(&16u16.to_le_bytes()); // bits per sample
    wav_pcm.extend_from_slice(b"data");
    wav_pcm.extend_from_slice(&data_bytes.to_le_bytes());
    wav_pcm.extend_from_slice(&[0u8; 64]); // header-only synthetic body
    let rep_wav = inspect_encoding_facts_bytes(&wav_pcm, &opts).unwrap();
    assert_eq!(rep_wav.format_id.as_deref(), Some("wav"));
    assert_eq!(
        rep_wav.recompressibility,
        RecompressibilityHint::HighGeneric
    );
    match rep_wav.detail {
        Some(EncodingDetail::Audio(a)) => {
            assert_eq!(a.encoding, AudioEncoding::Pcm);
            assert_eq!(a.is_lossless, Some(true));
            assert_eq!(a.sample_rate, Some(44_100));
            assert_eq!(a.channels, Some(2));
            assert_eq!(a.bits_per_sample, Some(16));
            assert_eq!(a.duration_millis, Some(1000));
            assert_eq!(a.bitrate_kbps, Some(1411));
            assert_eq!(a.uncompressed_pcm_bytes, Some(176_400));
        }
        other => panic!("unexpected wav detail: {:?}", other),
    }

    // 2. WAV mu-law (0x0007) -> MediumGeneric
    let mut wav_ulaw = wav_pcm.clone();
    wav_ulaw[20..22].copy_from_slice(&7u16.to_le_bytes());
    let rep_ulaw = inspect_encoding_facts_bytes(&wav_ulaw, &opts).unwrap();
    assert_eq!(
        rep_ulaw.recompressibility,
        RecompressibilityHint::MediumGeneric
    );
    match rep_ulaw.detail {
        Some(EncodingDetail::Audio(a)) => {
            assert_eq!(a.encoding, AudioEncoding::Mulaw);
            assert_eq!(a.is_lossless, Some(false));
        }
        other => panic!("unexpected ulaw detail: {:?}", other),
    }

    // 3. RF64 IEEE Float WAV (ds64 64-bit data size) -> HighGeneric
    let mut rf64 = Vec::new();
    rf64.extend_from_slice(b"RF64");
    rf64.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    rf64.extend_from_slice(b"WAVE");
    rf64.extend_from_slice(b"ds64");
    rf64.extend_from_slice(&28u32.to_le_bytes());
    rf64.extend_from_slice(&5_000_000_100u64.to_le_bytes()); // riffSize
    rf64.extend_from_slice(&5_000_000_000u64.to_le_bytes()); // dataSize (> 4 GiB)
    rf64.extend_from_slice(&0u64.to_le_bytes()); // sampleCount
    rf64.extend_from_slice(&0u32.to_le_bytes()); // tableLength
    rf64.extend_from_slice(b"fmt ");
    rf64.extend_from_slice(&16u32.to_le_bytes());
    rf64.extend_from_slice(&3u16.to_le_bytes()); // IEEE float
    rf64.extend_from_slice(&2u16.to_le_bytes());
    rf64.extend_from_slice(&48_000u32.to_le_bytes());
    rf64.extend_from_slice(&384_000u32.to_le_bytes());
    rf64.extend_from_slice(&8u16.to_le_bytes());
    rf64.extend_from_slice(&32u16.to_le_bytes());
    rf64.extend_from_slice(b"data");
    rf64.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    let rep_rf64 = inspect_encoding_facts_bytes(&rf64, &opts).unwrap();
    assert_eq!(rep_rf64.format_id.as_deref(), Some("wav"));
    assert_eq!(
        rep_rf64.recompressibility,
        RecompressibilityHint::HighGeneric
    );
    match rep_rf64.detail {
        Some(EncodingDetail::Audio(a)) => {
            assert_eq!(a.encoding, AudioEncoding::IeeeFloat);
            assert_eq!(a.sample_rate, Some(48_000));
            assert_eq!(a.bits_per_sample, Some(32));
            assert_eq!(a.uncompressed_pcm_bytes, Some(5_000_000_000));
        }
        other => panic!("unexpected rf64 detail: {:?}", other),
    }

    // 4. AIFF PCM (44.1 kHz = 0x400E AC44 0000 0000 0000) -> HighGeneric
    let mut aiff = Vec::new();
    aiff.extend_from_slice(b"FORM");
    aiff.extend_from_slice(&46u32.to_be_bytes());
    aiff.extend_from_slice(b"AIFF");
    aiff.extend_from_slice(b"COMM");
    aiff.extend_from_slice(&18u32.to_be_bytes());
    aiff.extend_from_slice(&2u16.to_be_bytes()); // stereo
    aiff.extend_from_slice(&44_100u32.to_be_bytes()); // 1 second
    aiff.extend_from_slice(&16u16.to_be_bytes()); // 16-bit
    aiff.extend_from_slice(&[0x40, 0x0E, 0xAC, 0x44, 0, 0, 0, 0, 0, 0]); // 44100 Hz
    aiff.extend_from_slice(b"SSND");
    aiff.extend_from_slice(&8u32.to_be_bytes());
    aiff.extend_from_slice(&[0u8; 8]);
    let rep_aiff = inspect_encoding_facts_bytes(&aiff, &opts).unwrap();
    assert_eq!(rep_aiff.format_id.as_deref(), Some("aiff"));
    assert_eq!(
        rep_aiff.recompressibility,
        RecompressibilityHint::HighGeneric
    );
    match rep_aiff.detail {
        Some(EncodingDetail::Audio(a)) => {
            assert_eq!(a.encoding, AudioEncoding::Pcm);
            assert_eq!(a.sample_rate, Some(44_100));
            assert_eq!(a.channels, Some(2));
            assert_eq!(a.bits_per_sample, Some(16));
            assert_eq!(a.duration_millis, Some(1000));
            assert_eq!(a.uncompressed_pcm_bytes, Some(176_400));
        }
        other => panic!("unexpected aiff detail: {:?}", other),
    }

    // 5. FLAC STREAMINFO (48 kHz, 2 ch, 24-bit, 96000 samples = 2.0s) -> AlreadyCompressed
    let mut flac = vec![0u8; 42 + 100];
    flac[0..4].copy_from_slice(b"fLaC");
    flac[4] = 0x80; // last metadata block, type 0 (STREAMINFO)
    flac[5..8].copy_from_slice(&[0, 0, 34]);
    let sr: u32 = 48_000;
    let ch: u8 = 2 - 1;
    let bps: u8 = 24 - 1;
    let total_samples: u64 = 96_000;
    flac[8 + 10] = (sr >> 12) as u8;
    flac[8 + 11] = ((sr >> 4) & 0xFF) as u8;
    flac[8 + 12] = (((sr & 0x0F) as u8) << 4) | (ch << 1) | ((bps >> 4) & 0x01);
    flac[8 + 13] = ((bps & 0x0F) << 4) | (((total_samples >> 32) & 0x0F) as u8);
    flac[8 + 14..8 + 18].copy_from_slice(&(total_samples as u32).to_be_bytes());
    let rep_flac = inspect_encoding_facts_bytes(&flac, &opts).unwrap();
    assert_eq!(rep_flac.format_id.as_deref(), Some("flac"));
    assert_eq!(
        rep_flac.recompressibility,
        RecompressibilityHint::AlreadyCompressed
    );
    match rep_flac.detail {
        Some(EncodingDetail::Audio(a)) => {
            assert_eq!(a.encoding, AudioEncoding::Flac);
            assert_eq!(a.is_lossless, Some(true));
            assert_eq!(a.sample_rate, Some(48_000));
            assert_eq!(a.channels, Some(2));
            assert_eq!(a.bits_per_sample, Some(24));
            assert_eq!(a.duration_millis, Some(2000));
            assert_eq!(a.uncompressed_pcm_bytes, Some(96_000 * 2 * 3));
        }
        other => panic!("unexpected flac detail: {:?}", other),
    }

    // 6. Ogg Opus with trailing granule page (pre_skip=312, granule=96312 -> 2000 ms)
    let mut opus = vec![0u8; 47];
    opus[0..4].copy_from_slice(b"OggS");
    opus[4] = 0;
    opus[5] = 0x02; // BOS
    opus[26] = 1;
    opus[27] = 19;
    opus[28..36].copy_from_slice(b"OpusHead");
    opus[36] = 1;
    opus[37] = 2; // stereo
    opus[38..40].copy_from_slice(&312u16.to_le_bytes()); // pre_skip
    opus[40..44].copy_from_slice(&48_000u32.to_le_bytes());
    let mut eos_page = vec![0u8; 32];
    eos_page[0..4].copy_from_slice(b"OggS");
    eos_page[4] = 0;
    eos_page[5] = 0x04; // EOS
    eos_page[6..14].copy_from_slice(&96_312u64.to_le_bytes());
    opus.extend_from_slice(&eos_page);
    let rep_opus = inspect_encoding_facts_bytes(&opus, &opts).unwrap();
    assert_eq!(rep_opus.format_id.as_deref(), Some("opus"));
    assert_eq!(
        rep_opus.recompressibility,
        RecompressibilityHint::AlreadyCompressed
    );
    match rep_opus.detail {
        Some(EncodingDetail::Audio(a)) => {
            assert_eq!(a.encoding, AudioEncoding::Opus);
            assert_eq!(a.sample_rate, Some(48_000));
            assert_eq!(a.channels, Some(2));
            assert_eq!(a.duration_millis, Some(2000));
        }
        other => panic!("unexpected opus detail: {:?}", other),
    }

    // 7. Ogg Vorbis BOS page
    let mut vorbis = vec![0u8; 58];
    vorbis[0..4].copy_from_slice(b"OggS");
    vorbis[4] = 0;
    vorbis[5] = 0x02;
    vorbis[26] = 1;
    vorbis[27] = 30;
    vorbis[28..35].copy_from_slice(b"\x01vorbis");
    vorbis[39] = 2; // channels
    vorbis[40..44].copy_from_slice(&44_100u32.to_le_bytes());
    vorbis[48..52].copy_from_slice(&128_000i32.to_le_bytes());
    let rep_vorbis = inspect_encoding_facts_bytes(&vorbis, &opts).unwrap();
    assert_eq!(rep_vorbis.format_id.as_deref(), Some("ogg"));
    match rep_vorbis.detail {
        Some(EncodingDetail::Audio(a)) => {
            assert_eq!(a.encoding, AudioEncoding::Vorbis);
            assert_eq!(a.sample_rate, Some(44_100));
            assert_eq!(a.channels, Some(2));
            assert_eq!(a.bitrate_kbps, Some(128));
        }
        other => panic!("unexpected vorbis detail: {:?}", other),
    }

    // 8. MP3 with ID3v2 + MPEG1 Layer III 128 kbps 44.1 kHz stereo + Xing frame count (100 frames)
    let mut mp3 = Vec::new();
    mp3.extend_from_slice(b"ID3\x03\x00\x00\x00\x00\x00\x0A"); // 10-byte ID3v2 body
    mp3.extend_from_slice(&[0u8; 10]);
    // MPEG1 (11), Layer III (01), no CRC (1) -> 0xFB; 128 kbps (1001), 44.1kHz (00) -> 0x90; stereo (00) -> 0x00
    let mut frame = vec![0u8; 128];
    frame[0..4].copy_from_slice(&[0xFF, 0xFB, 0x90, 0x00]);
    // Xing at offset 4 + 32 = 36
    frame[36..40].copy_from_slice(b"Xing");
    frame[40..44].copy_from_slice(&1u32.to_be_bytes()); // frames flag
    frame[44..48].copy_from_slice(&100u32.to_be_bytes()); // 100 frames * 1152 / 44100 = 2612 ms
    mp3.extend_from_slice(&frame);
    let rep_mp3 = inspect_encoding_facts_bytes(&mp3, &opts).unwrap();
    assert_eq!(rep_mp3.format_id.as_deref(), Some("mp3"));
    assert_eq!(
        rep_mp3.recompressibility,
        RecompressibilityHint::AlreadyCompressed
    );
    match rep_mp3.detail {
        Some(EncodingDetail::Audio(a)) => {
            assert_eq!(a.encoding, AudioEncoding::Mp3);
            assert_eq!(a.sample_rate, Some(44_100));
            assert_eq!(a.channels, Some(2));
            assert_eq!(a.duration_millis, Some(2612));
        }
        other => panic!("unexpected mp3 detail: {:?}", other),
    }

    // 9. AAC ADTS (48 kHz = idx 3, stereo = ch_cfg 2)
    let mut aac = vec![0u8; 32];
    aac[0] = 0xFF;
    aac[1] = 0xF1; // MPEG-4 ADTS, no CRC
    aac[2] = (1 << 6) | (3 << 2); // AAC-LC, 48kHz
    aac[3] = 2 << 6; // 2 channels
    let rep_aac = inspect_encoding_facts_bytes(&aac, &opts).unwrap();
    assert_eq!(rep_aac.format_id.as_deref(), Some("aac"));
    match rep_aac.detail {
        Some(EncodingDetail::Audio(a)) => {
            assert_eq!(a.encoding, AudioEncoding::Aac);
            assert_eq!(a.sample_rate, Some(48_000));
            assert_eq!(a.channels, Some(2));
        }
        other => panic!("unexpected aac detail: {:?}", other),
    }

    // 10. Sun/NeXT .au 16-bit linear PCM (encoding=3, 16kHz, mono) -> HighGeneric
    let mut au = Vec::new();
    au.extend_from_slice(b".snd");
    au.extend_from_slice(&24u32.to_be_bytes());
    au.extend_from_slice(&32_000u32.to_be_bytes()); // 1 second
    au.extend_from_slice(&3u32.to_be_bytes()); // 16-bit linear PCM
    au.extend_from_slice(&16_000u32.to_be_bytes());
    au.extend_from_slice(&1u32.to_be_bytes());
    au.extend_from_slice(&[0u8; 16]);
    let rep_au = inspect_encoding_facts_bytes(&au, &opts).unwrap();
    assert_eq!(rep_au.format_id.as_deref(), Some("au"));
    assert_eq!(rep_au.recompressibility, RecompressibilityHint::HighGeneric);
    match rep_au.detail {
        Some(EncodingDetail::Audio(a)) => {
            assert_eq!(a.encoding, AudioEncoding::Pcm);
            assert_eq!(a.sample_rate, Some(16_000));
            assert_eq!(a.channels, Some(1));
            assert_eq!(a.bits_per_sample, Some(16));
            assert_eq!(a.duration_millis, Some(1000));
            assert_eq!(a.uncompressed_pcm_bytes, Some(32_000));
        }
        other => panic!("unexpected au detail: {:?}", other),
    }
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
        b"RIFF\x24\x00\x00\x00WAVE",
        b"RF64\xFF\xFF\xFF\xFFWAVE",
        b"FORM\x00\x00\x00\x24AIFF",
        b"fLaC\x00\x00\x00\x22",
        b"OggS\x00\x02",
        b"ID3\x03\x00\x00",
        b"\xFF\xFB\x90\x00",
        b"\xFF\xF1\x4C\x80",
        b".snd\x00\x00\x00\x18",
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

struct CountingReader {
    inner: Cursor<Vec<u8>>,
    read_calls: Rc<Cell<usize>>,
    bytes_read: Rc<Cell<usize>>,
}

impl Read for CountingReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.read_calls.set(self.read_calls.get() + 1);
        let n = self.inner.read(buf)?;
        self.bytes_read.set(self.bytes_read.get() + n);
        Ok(n)
    }
}

impl Seek for CountingReader {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        self.inner.seek(pos)
    }
}

fn build_avi_with_video_fourcc(fourcc: &[u8; 4]) -> Vec<u8> {
    let mut strh = Vec::new();
    strh.extend_from_slice(b"vids");
    strh.extend_from_slice(fourcc);
    strh.extend_from_slice(&[0u8; 48]);

    let mut strf = vec![0u8; 40];
    strf[0..4].copy_from_slice(&40u32.to_le_bytes()); // biSize
    strf[4..8].copy_from_slice(&320i32.to_le_bytes()); // biWidth
    strf[8..12].copy_from_slice(&240i32.to_le_bytes()); // biHeight
    strf[16..20].copy_from_slice(fourcc); // biCompression

    let chunk = |id: &[u8; 4], body: &[u8]| -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + body.len());
        out.extend_from_slice(id);
        out.extend_from_slice(&(body.len() as u32).to_le_bytes());
        out.extend_from_slice(body);
        out
    };
    let list = |kind: &[u8; 4], body: &[u8]| -> Vec<u8> {
        let mut payload = Vec::with_capacity(4 + body.len());
        payload.extend_from_slice(kind);
        payload.extend_from_slice(body);
        chunk(b"LIST", &payload)
    };

    let mut avih = vec![0u8; 56];
    avih[0..4].copy_from_slice(&33_333u32.to_le_bytes()); // ~30 fps
    avih[16..20].copy_from_slice(&30u32.to_le_bytes()); // 30 frames
    avih[32..36].copy_from_slice(&320u32.to_le_bytes());
    avih[36..40].copy_from_slice(&240u32.to_le_bytes());

    let mut strl_body = chunk(b"strh", &strh);
    strl_body.extend_from_slice(&chunk(b"strf", &strf));
    let mut hdrl_body = chunk(b"avih", &avih);
    hdrl_body.extend_from_slice(&list(b"strl", &strl_body));
    let hdrl = list(b"hdrl", &hdrl_body);

    let mut riff = Vec::new();
    riff.extend_from_slice(b"RIFF");
    riff.extend_from_slice(&((4 + hdrl.len()) as u32).to_le_bytes());
    riff.extend_from_slice(b"AVI ");
    riff.extend_from_slice(&hdrl);
    riff
}

#[test]
fn test_jpeg_all_ff_bounded_reads() {
    let opts = DetectOptions::default();
    let mut data = vec![0xFF, 0xD8];
    data.resize(64 * 1024 + 2, 0xFF);
    let len = data.len() as u64;

    let read_calls = Rc::new(Cell::new(0usize));
    let bytes_read = Rc::new(Cell::new(0usize));
    let mut reader = CountingReader {
        inner: Cursor::new(data),
        read_calls: Rc::clone(&read_calls),
        bytes_read: Rc::clone(&bytes_read),
    };

    let core = DetectionCore {
        format_id: Some("jpeg"),
        category: "image",
        container_id: None,
        identification: Identification::Format,
        verification: Verification::Signature,
        inspection: Inspection::Complete,
        recommended_extension: Some("jpg"),
        accepted_extensions: &["jpg", "jpeg"],
        primary_evidence: None,
        secondary_evidence: None,
        warning: None,
        candidate: None,
    };

    let rep = inspect_encoding_facts_with_core(&core, &mut reader, Some(len), &opts).unwrap();
    assert_eq!(rep.inspection, Inspection::Limited);
    assert_eq!(rep.recompressibility, RecompressibilityHint::Unknown);
    assert!(
        read_calls.get() <= 4,
        "all-0xFF JPEG should perform bounded buffered reads, got {} calls",
        read_calls.get()
    );
    assert!(bytes_read.get() <= 2048);
}

#[test]
fn test_avi_dib_and_raw_uncompressed_video() {
    let opts = DetectOptions::default();
    for fourcc in [b"DIB ", b"RAW "] {
        let avi = build_avi_with_video_fourcc(fourcc);
        let rep = inspect_encoding_facts_bytes(&avi, &opts).unwrap();
        assert_eq!(rep.format_id.as_deref(), Some("avi"));
        assert_eq!(rep.recompressibility, RecompressibilityHint::HighGeneric);
        match rep.detail {
            Some(EncodingDetail::Video(v)) => {
                assert!(v.has_uncompressed_video);
                assert_eq!(v.width, Some(320));
                assert_eq!(v.height, Some(240));
            }
            other => panic!("unexpected avi detail for {:?}: {:?}", fourcc, other),
        }
    }
}

#[test]
fn test_mp3_crc_with_xing_vbr_frames() {
    let opts = DetectOptions::default();

    // MPEG1 (11), Layer III (01), CRC protected (0) -> 0xFA; 128 kbps, 44.1 kHz -> 0x90; stereo -> 0x00
    let mut stereo = vec![0u8; 128];
    stereo[0..4].copy_from_slice(&[0xFF, 0xFA, 0x90, 0x00]);
    stereo[4..6].copy_from_slice(&[0xAB, 0xCD]); // 2-byte CRC16
                                                 // Xing at 4 + 2 (CRC) + 32 (stereo side info) = 38
    stereo[38..42].copy_from_slice(b"Xing");
    stereo[42..46].copy_from_slice(&1u32.to_be_bytes());
    stereo[46..50].copy_from_slice(&100u32.to_be_bytes()); // 100 * 1152 / 44100 = 2612 ms
    let rep_stereo = inspect_encoding_facts_bytes(&stereo, &opts).unwrap();
    assert_eq!(rep_stereo.format_id.as_deref(), Some("mp3"));
    match rep_stereo.detail {
        Some(EncodingDetail::Audio(a)) => {
            assert_eq!(a.encoding, AudioEncoding::Mp3);
            assert_eq!(a.channels, Some(2));
            assert_eq!(a.duration_millis, Some(2612));
        }
        other => panic!("unexpected stereo crc mp3 detail: {:?}", other),
    }

    // Mono with CRC: channel_mode=3 (0xC0), side info = 17, Xing at 4 + 2 + 17 = 23
    let mut mono = vec![0u8; 128];
    mono[0..4].copy_from_slice(&[0xFF, 0xFA, 0x90, 0xC0]);
    mono[4..6].copy_from_slice(&[0x12, 0x34]); // 2-byte CRC16
    mono[23..27].copy_from_slice(b"Xing");
    mono[27..31].copy_from_slice(&1u32.to_be_bytes());
    mono[31..35].copy_from_slice(&50u32.to_be_bytes()); // 50 * 1152 / 44100 = 1306 ms
    let rep_mono = inspect_encoding_facts_bytes(&mono, &opts).unwrap();
    assert_eq!(rep_mono.format_id.as_deref(), Some("mp3"));
    match rep_mono.detail {
        Some(EncodingDetail::Audio(a)) => {
            assert_eq!(a.encoding, AudioEncoding::Mp3);
            assert_eq!(a.channels, Some(1));
            assert_eq!(a.duration_millis, Some(1306));
        }
        other => panic!("unexpected mono crc mp3 detail: {:?}", other),
    }
}

#[test]
fn test_empty_and_dir_only_zip_returns_unknown() {
    let opts = DetectOptions::default();

    // 1. Completely empty ZIP
    let mut empty_buf = Vec::new();
    {
        let zip = ZipWriter::new(Cursor::new(&mut empty_buf));
        zip.finish().unwrap();
    }
    let rep_empty = inspect_encoding_facts_bytes(&empty_buf, &opts).unwrap();
    assert_eq!(rep_empty.format_id.as_deref(), Some("zip"));
    assert_eq!(rep_empty.recompressibility, RecompressibilityHint::Unknown);

    // 2. Directory-only ZIP
    let mut dir_buf = Vec::new();
    {
        let mut zip = ZipWriter::new(Cursor::new(&mut dir_buf));
        zip.add_directory("folder/", SimpleFileOptions::default())
            .unwrap();
        zip.finish().unwrap();
    }
    let rep_dir = inspect_encoding_facts_bytes(&dir_buf, &opts).unwrap();
    assert_eq!(rep_dir.format_id.as_deref(), Some("zip"));
    assert_eq!(rep_dir.recompressibility, RecompressibilityHint::Unknown);
    match rep_dir.detail {
        Some(EncodingDetail::ZipArchive(z)) => {
            assert_eq!(z.file_entries, 0);
            assert_eq!(z.dir_entries, 1);
        }
        other => panic!("unexpected dir-only zip detail: {:?}", other),
    }
}

#[test]
fn test_tiff_rgb_and_bigtiff_rgba_bits_per_sample() {
    let opts = DetectOptions::default();

    // 1. Classic TIFF with SamplesPerPixel=3 and BitsPerSample=[16, 16, 16] stored by offset (bpp=48)
    let bps_offset: u32 = 8 + 2 + 5 * 12 + 4;
    let mut tiff = Vec::new();
    tiff.extend_from_slice(b"II\x2A\x00");
    tiff.extend_from_slice(&8u32.to_le_bytes()); // IFD offset
    tiff.extend_from_slice(&5u16.to_le_bytes()); // 5 entries
                                                 // ImageWidth (256) = 10
    tiff.extend_from_slice(&[0x00, 0x01, 0x04, 0x00, 1, 0, 0, 0, 10, 0, 0, 0]);
    // ImageLength (257) = 20
    tiff.extend_from_slice(&[0x01, 0x01, 0x04, 0x00, 1, 0, 0, 0, 20, 0, 0, 0]);
    // BitsPerSample (258), SHORT(3), count=3, offset=bps_offset
    tiff.extend_from_slice(&258u16.to_le_bytes());
    tiff.extend_from_slice(&3u16.to_le_bytes());
    tiff.extend_from_slice(&3u32.to_le_bytes());
    tiff.extend_from_slice(&bps_offset.to_le_bytes());
    // Compression (259) = 1
    tiff.extend_from_slice(&[0x03, 0x01, 0x03, 0x00, 1, 0, 0, 0, 1, 0, 0, 0]);
    // SamplesPerPixel (277) = 3
    tiff.extend_from_slice(&[0x15, 0x01, 0x03, 0x00, 1, 0, 0, 0, 3, 0, 0, 0]);
    tiff.extend_from_slice(&0u32.to_le_bytes()); // next IFD
    assert_eq!(tiff.len() as u32, bps_offset);
    for v in [16u16, 16u16, 16u16] {
        tiff.extend_from_slice(&v.to_le_bytes());
    }
    let rep_rgb = inspect_encoding_facts_bytes(&tiff, &opts).unwrap();
    assert_eq!(
        rep_rgb.recompressibility,
        RecompressibilityHint::HighGeneric
    );
    match rep_rgb.detail {
        Some(EncodingDetail::Image(img)) => {
            assert_eq!(img.width, Some(10));
            assert_eq!(img.height, Some(20));
            assert_eq!(img.components, Some(3));
            assert_eq!(img.bits_per_pixel, Some(48));
            assert_eq!(img.uncompressed_pixel_bytes, Some(10 * 20 * 6));
        }
        other => panic!("unexpected tiff rgb detail: {:?}", other),
    }

    // 2. Classic TIFF RGB [8, 8, 8] (bpp=24)
    let mut tiff_888 = tiff.clone();
    let off = bps_offset as usize;
    tiff_888[off..off + 6].copy_from_slice(&[8, 0, 8, 0, 8, 0]);
    let rep_888 = inspect_encoding_facts_bytes(&tiff_888, &opts).unwrap();
    match rep_888.detail {
        Some(EncodingDetail::Image(img)) => {
            assert_eq!(img.components, Some(3));
            assert_eq!(img.bits_per_pixel, Some(24));
            assert_eq!(img.uncompressed_pixel_bytes, Some(10 * 20 * 3));
        }
        other => panic!("unexpected tiff 888 detail: {:?}", other),
    }

    // 3. BigTIFF RGBA [8, 8, 8, 8] stored inline in the 8-byte value slot
    let mut big = Vec::new();
    big.extend_from_slice(b"II");
    big.extend_from_slice(&43u16.to_le_bytes()); // BigTIFF magic
    big.extend_from_slice(&8u16.to_le_bytes()); // offset byte size
    big.extend_from_slice(&0u16.to_le_bytes()); // reserved
    big.extend_from_slice(&16u64.to_le_bytes()); // IFD offset
    big.extend_from_slice(&4u64.to_le_bytes()); // 4 entries
    let mut push_big = |tag: u16, ftype: u16, count: u64, val: [u8; 8]| {
        big.extend_from_slice(&tag.to_le_bytes());
        big.extend_from_slice(&ftype.to_le_bytes());
        big.extend_from_slice(&count.to_le_bytes());
        big.extend_from_slice(&val);
    };
    push_big(256, 4, 1, 16u64.to_le_bytes());
    push_big(257, 4, 1, 12u64.to_le_bytes());
    push_big(258, 3, 4, [8, 0, 8, 0, 8, 0, 8, 0]);
    push_big(277, 3, 1, 4u64.to_le_bytes());
    big.extend_from_slice(&0u64.to_le_bytes());
    let rep_big = inspect_encoding_facts_bytes(&big, &opts).unwrap();
    match rep_big.detail {
        Some(EncodingDetail::Image(img)) => {
            assert_eq!(img.width, Some(16));
            assert_eq!(img.height, Some(12));
            assert_eq!(img.components, Some(4));
            assert_eq!(img.bits_per_pixel, Some(32));
            assert_eq!(img.uncompressed_pixel_bytes, Some(16 * 12 * 4));
        }
        other => panic!("unexpected bigtiff rgba detail: {:?}", other),
    }
}

#[test]
fn test_facts_shared_source_read_budget() {
    // Baseline JPEG with 6000-byte APP1 EXIF segment (> 4096 initial window).
    // With a 4500-byte total budget, detection reads 4096 bytes leaving only 404 bytes
    // for facts inspection (vs. 4500 bytes if detection and facts used separate budgets).
    let mut jpg = vec![0xFF, 0xD8, 0xFF, 0xE1];
    jpg.extend_from_slice(&6002u16.to_be_bytes());
    jpg.extend(std::iter::repeat_n(0x00, 6000));
    jpg.extend_from_slice(&[0xFF, 0xC0, 0x00, 0x11, 8, 0, 16, 0, 16, 3]);
    jpg.extend_from_slice(&[0u8; 9]);
    jpg.extend_from_slice(&[0xFF, 0xD9]);

    let opts = DetectOptions {
        max_source_bytes_read: 4500,
        ..DetectOptions::default()
    };
    let read_calls = Rc::new(Cell::new(0usize));
    let bytes_read = Rc::new(Cell::new(0usize));
    let mut reader = CountingReader {
        inner: Cursor::new(jpg),
        read_calls: Rc::clone(&read_calls),
        bytes_read: Rc::clone(&bytes_read),
    };

    let rep = inspect_encoding_facts_reader(&mut reader, &opts).unwrap();
    assert_eq!(rep.inspection, Inspection::Limited);
    // Allow at most BudgetReader's 1-byte EOF probe beyond the shared budget.
    assert!(
        bytes_read.get() <= opts.max_source_bytes_read + 1,
        "combined detection + facts reads ({}) must not exceed budget ({})",
        bytes_read.get(),
        opts.max_source_bytes_read
    );
}
