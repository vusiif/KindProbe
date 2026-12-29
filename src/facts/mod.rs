//! Bounded, deterministic encoding and storage facts for downstream compression tools.
//!
//! Unlike format detection alone, this module inspects container directories, image headers,
//! and video/audio track tables within strict `BudgetReader` limits so callers (such as
//! archivers) can decide whether a file is worth generic compression, deflate/JPEG
//! recompression, or direct storage.

mod archive_stream;
mod audio;
mod image;
mod video;
mod zip_archive;

use std::fs::File;
use std::io::{Cursor, Read, Seek, SeekFrom};
use std::path::Path;

use serde::Serialize;

use crate::budget::{BudgetReader, DetectOptions};
use crate::model::{DetectError, DetectionCore, Identification, Inspection};

/// High-level routing hint derived strictly from deterministic encoding/storage facts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RecompressibilityHint {
    /// Predominantly uncompressed payload (e.g., TAR, uncompressed BMP/TGA/TIFF, stored ZIP, raw video).
    HighGeneric,
    /// Light or legacy compression or mixed uncompressed audio track (e.g., RLE, GIF LZW, PCM audio in video).
    MediumGeneric,
    /// Deflate-backed payload (e.g., PNG, Gzip, Deflate-heavy ZIP/OOXML): low generic gain, suitable for Deflate recompression.
    DeflateRecompressible,
    /// Huffman-coded JPEG (Baseline/Progressive): ~0% generic gain, suitable for lossless JPEG recompression (JXL/Lepton/Brunsli).
    JpegRecompressible,
    /// Modern high-entropy compression or encrypted payload: store directly.
    AlreadyCompressed,
    /// Mixed container payload containing substantial stored and compressed bytes; inspect per-method totals.
    Mixed,
    /// Insufficient facts or unsupported format; do not guess.
    Unknown,
}

/// Per-method byte breakdown for ZIP-based containers (`.zip`, `.docx`, `.apk`, `.jar`, `.epub`, etc.).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ZipEncodingFacts {
    pub file_entries: usize,
    pub dir_entries: usize,
    pub is_zip64: bool,
    pub total_uncompressed_bytes: u64,
    pub total_compressed_bytes: u64,
    pub stored_entries: usize,
    pub stored_bytes: u64,
    pub deflate_entries: usize,
    pub deflate_compressed_bytes: u64,
    pub deflate_uncompressed_bytes: u64,
    pub other_compressed_entries: usize,
    pub other_compressed_bytes: u64,
    pub other_uncompressed_bytes: u64,
    pub encrypted_entries: usize,
    pub encrypted_bytes: u64,
    /// `total_compressed_bytes * 1000 / total_uncompressed_bytes` when uncompressed bytes > 0.
    pub payload_ratio_permille: Option<u32>,
}

/// Encoding family for single-stream or non-ZIP archive formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ArchiveStreamEncoding {
    Uncompressed,
    Deflate,
    Zstd,
    Lzma,
    Bzip2,
    SevenZ,
    Rar4,
    Rar5,
}

/// Facts for non-ZIP archives (`tar`, `gzip`, `zstd`, `xz`, `bzip2`, `7z`, `rar`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ArchiveStreamFacts {
    pub encoding: ArchiveStreamEncoding,
    pub uncompressed_size_hint: Option<u64>,
    pub is_size_hint_mod32: bool,
    pub header_encrypted: Option<bool>,
    pub header_encoded: Option<bool>,
}

/// Image internal compression/coding method.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ImageEncoding {
    Uncompressed,
    Rle,
    Lzw,
    Deflate,
    JpegBaseline,
    JpegProgressive,
    JpegArithmetic,
    JpegLossless,
    JpegOther,
    WebpLossy,
    WebpLossless,
    WebpExtended,
    Av1,
    Hevc,
    JpegXl,
    Other,
}

/// Encoding and pixel-baseline facts for raster image formats.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ImageEncodingFacts {
    pub width: Option<u32>,
    pub height: Option<u32>,
    pub bits_per_pixel: Option<u16>,
    pub components: Option<u8>,
    pub encoding: ImageEncoding,
    pub is_arithmetic_coded: Option<bool>,
    pub uncompressed_pixel_bytes: Option<u64>,
    /// `file_size * 1000 / uncompressed_pixel_bytes` when both are known and non-zero.
    pub pixel_ratio_permille: Option<u32>,
}

/// Track and codec facts for video containers (`mp4`, `mov`, `mkv`, `webm`, `avi`, etc.).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VideoEncodingFacts {
    pub width: Option<u32>,
    pub height: Option<u32>,
    pub duration_millis: Option<u64>,
    pub bitrate_kbps: Option<u64>,
    pub video_codecs: Vec<String>,
    pub audio_codecs: Vec<String>,
    pub has_uncompressed_video: bool,
    pub has_uncompressed_audio: bool,
}

/// Audio codec / sample representation family.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AudioEncoding {
    Pcm,
    IeeeFloat,
    Alaw,
    Mulaw,
    Adpcm,
    Flac,
    Mp3,
    Aac,
    Vorbis,
    Opus,
    Speex,
    Other,
}

/// Encoding, sample-rate, and PCM baseline facts for standalone audio files.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AudioEncodingFacts {
    pub encoding: AudioEncoding,
    pub is_lossless: Option<bool>,
    pub sample_rate: Option<u32>,
    pub channels: Option<u16>,
    pub bits_per_sample: Option<u16>,
    pub duration_millis: Option<u64>,
    pub bitrate_kbps: Option<u64>,
    pub uncompressed_pcm_bytes: Option<u64>,
    /// `file_size * 1000 / uncompressed_pcm_bytes` when both are known and non-zero.
    pub pcm_ratio_permille: Option<u32>,
}

/// Format-specific encoding and storage facts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EncodingDetail {
    ZipArchive(ZipEncodingFacts),
    ArchiveStream(ArchiveStreamFacts),
    Image(ImageEncodingFacts),
    Video(VideoEncodingFacts),
    Audio(AudioEncodingFacts),
}

/// Top-level report returned by `inspect_encoding_facts_*`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EncodingFactsReport {
    pub schema_version: u32,
    pub format_id: Option<String>,
    pub container_id: Option<String>,
    pub identification: Identification,
    pub inspection: Inspection,
    pub file_size: Option<u64>,
    pub recompressibility: RecompressibilityHint,
    pub detail: Option<EncodingDetail>,
}

pub(crate) fn compute_ratio_permille(numerator: u64, denominator: u64) -> Option<u32> {
    if denominator == 0 {
        return None;
    }
    let scaled = (u128::from(numerator) * 1000) / u128::from(denominator);
    Some(scaled.min(u128::from(u32::MAX)) as u32)
}

/// Inspects encoding and recompressibility facts from an in-memory byte slice.
pub fn inspect_encoding_facts_bytes(
    bytes: &[u8],
    options: &DetectOptions,
) -> Result<EncodingFactsReport, DetectError> {
    let mut cursor = Cursor::new(bytes);
    inspect_encoding_facts_reader(&mut cursor, options)
}

/// Inspects encoding and recompressibility facts from a seekable reader.
pub fn inspect_encoding_facts_reader<R: Read + Seek>(
    reader: &mut R,
    options: &DetectOptions,
) -> Result<EncodingFactsReport, DetectError> {
    let max_seeks = options.max_entries.saturating_mul(8).max(4096);
    let (core, bytes_used, seeks_used, detect_budget_exceeded) =
        crate::detect_reader_core_with_header_opts(
            &mut *reader,
            options,
            true,
            None,
            |br, core, _, _| {
                Ok((
                    core,
                    br.total_read_bytes(),
                    br.seek_count(),
                    br.is_budget_exceeded(),
                ))
            },
        )?;
    let _ = reader.seek(SeekFrom::Start(0));
    let file_size = reader.seek(SeekFrom::End(0)).ok();
    let _ = reader.seek(SeekFrom::Start(0));
    let mut report = inspect_encoding_facts_with_remaining_budget(
        &core,
        reader,
        file_size,
        options,
        options.max_source_bytes_read.saturating_sub(bytes_used),
        max_seeks.saturating_sub(seeks_used),
    )?;
    if detect_budget_exceeded {
        report.inspection = Inspection::Limited;
    }
    Ok(report)
}

/// Inspects encoding and recompressibility facts for a regular file path.
pub fn inspect_encoding_facts_path(
    path: &Path,
    options: &DetectOptions,
) -> Result<EncodingFactsReport, DetectError> {
    // On Unix, verify regular file before open(2) so POSIX FIFOs never block.
    #[cfg(unix)]
    {
        let pre_meta = std::fs::metadata(path).map_err(DetectError::Io)?;
        if !pre_meta.is_file() {
            return Err(DetectError::NotRegularFile(
                path.to_string_lossy().to_string(),
            ));
        }
    }

    let mut file = match File::open(path) {
        Ok(f) => f,
        Err(e) => {
            if let Ok(meta) = path.metadata() {
                if !meta.is_file() {
                    return Err(DetectError::NotRegularFile(
                        path.to_string_lossy().to_string(),
                    ));
                }
            }
            return Err(DetectError::Io(e));
        }
    };

    // Re-check metadata on the opened descriptor to guard against TOCTOU replacement.
    let meta = file.metadata().map_err(DetectError::Io)?;
    if !meta.is_file() {
        return Err(DetectError::NotRegularFile(
            path.to_string_lossy().to_string(),
        ));
    }

    let file_size = Some(meta.len());
    let mut local_opts = options.clone();
    if local_opts.extension_hint.is_none() {
        if let Some(ext) = path.extension().and_then(|s| s.to_str()) {
            local_opts.extension_hint = Some(ext.to_string());
        }
    }
    let max_seeks = local_opts.max_entries.saturating_mul(8).max(4096);
    let (core, bytes_used, seeks_used, detect_budget_exceeded) =
        crate::detect_reader_core_with_header_opts(
            &mut file,
            &local_opts,
            false,
            file_size,
            |br, core, _, _| {
                Ok((
                    core,
                    br.total_read_bytes(),
                    br.seek_count(),
                    br.is_budget_exceeded(),
                ))
            },
        )?;
    file.seek(SeekFrom::Start(0)).map_err(DetectError::Io)?;
    let mut report = inspect_encoding_facts_with_remaining_budget(
        &core,
        &mut file,
        file_size,
        &local_opts,
        local_opts.max_source_bytes_read.saturating_sub(bytes_used),
        max_seeks.saturating_sub(seeks_used),
    )?;
    if detect_budget_exceeded {
        report.inspection = Inspection::Limited;
    }
    Ok(report)
}

/// Inspects encoding and recompressibility facts reusing an existing [`DetectionCore`].
pub fn inspect_encoding_facts_with_core<R: Read + Seek>(
    core: &DetectionCore,
    reader: &mut R,
    file_size: Option<u64>,
    options: &DetectOptions,
) -> Result<EncodingFactsReport, DetectError> {
    inspect_encoding_facts_with_remaining_budget(
        core,
        reader,
        file_size,
        options,
        options.max_source_bytes_read,
        options.max_entries.saturating_mul(8).max(4096),
    )
}

fn inspect_encoding_facts_with_remaining_budget<R: Read + Seek>(
    core: &DetectionCore,
    reader: &mut R,
    file_size: Option<u64>,
    options: &DetectOptions,
    remaining_bytes: usize,
    remaining_seeks: usize,
) -> Result<EncodingFactsReport, DetectError> {
    let mut report = EncodingFactsReport {
        schema_version: 1,
        format_id: core.format_id.map(str::to_string),
        container_id: core.container_id.map(str::to_string),
        identification: core.identification,
        inspection: core.inspection,
        file_size,
        recompressibility: RecompressibilityHint::Unknown,
        detail: None,
    };

    if core.inspection == Inspection::Limited || core.identification == Identification::Unknown {
        return Ok(report);
    }

    let mut budget_reader =
        BudgetReader::new(reader, remaining_bytes).with_max_seeks(remaining_seeks);

    let fid = core.format_id.unwrap_or("");
    let cid = core.container_id.unwrap_or("");

    let outcome = if cid == "zip" || fid == "zip" {
        zip_archive::inspect_zip_facts(&mut budget_reader, options)
    } else if matches!(
        fid,
        "tar" | "gzip" | "tar.gz" | "svgz" | "zstd" | "xz" | "bzip2" | "7z" | "rar"
    ) {
        archive_stream::inspect_archive_stream_facts(fid, &mut budget_reader, file_size)
    } else if matches!(
        fid,
        "bmp"
            | "tga"
            | "png"
            | "jpeg"
            | "gif"
            | "webp"
            | "tiff"
            | "bigtiff"
            | "avif"
            | "heic"
            | "heif"
            | "jxl"
    ) {
        image::inspect_image_facts(fid, &mut budget_reader, file_size)
    } else if matches!(
        fid,
        "mp4" | "mov" | "m4a" | "m4b" | "3gp" | "3g2" | "mkv" | "webm" | "avi"
    ) {
        video::inspect_video_facts(fid, &mut budget_reader, file_size)
    } else if matches!(
        fid,
        "wav" | "aiff" | "flac" | "opus" | "ogg" | "mp3" | "aac" | "au"
    ) {
        audio::inspect_audio_facts(fid, &mut budget_reader, file_size)
    } else {
        Ok(FactsOutcome::Unsupported)
    }?;

    match outcome {
        FactsOutcome::Complete { hint, detail } => {
            report.recompressibility = hint;
            report.detail = Some(detail);
        }
        FactsOutcome::Limited { hint, detail } => {
            report.inspection = Inspection::Limited;
            report.recompressibility = hint;
            report.detail = detail;
        }
        FactsOutcome::Unsupported => {}
    }

    if budget_reader.is_budget_exceeded() {
        report.inspection = Inspection::Limited;
    }

    Ok(report)
}

pub(crate) enum FactsOutcome {
    Complete {
        hint: RecompressibilityHint,
        detail: EncodingDetail,
    },
    Limited {
        hint: RecompressibilityHint,
        detail: Option<EncodingDetail>,
    },
    Unsupported,
}
