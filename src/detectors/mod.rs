pub mod archives;
pub mod cfb;
pub mod databases;
pub mod disks;
mod dmg;
pub mod ebooks;
pub mod executables;
pub mod fast_path;
pub mod fonts;
pub mod images;
pub mod media;
mod models_bin;
mod modern_binary;
pub mod rules;
pub mod signatures;
mod slice;
mod stream;
pub mod text;
pub mod zip_ooxml;

use crate::model::{
    DetectionCore, DetectionReport, DetectionStats, ExtensionStatus, Identification, Inspection,
    Verification, WarningItem,
};

pub use slice::{
    detect_bytes_non_container, detect_bytes_non_container_core, detect_slice_non_container,
    detect_slice_non_container_core,
};
pub use stream::{detect_stream, detect_stream_core};
pub(crate) use stream::{detect_stream_core_with_header_opts, detect_stream_opts};

pub(super) fn truncated_candidate_str(fmt: std::borrow::Cow<'static, str>) -> &'static str {
    match fmt {
        std::borrow::Cow::Borrowed(s) => s,
        std::borrow::Cow::Owned(ref s) => match s.as_str() {
            "pe" => "pe",
            "elf" => "elf",
            "wasm" => "wasm",
            "macho" => "macho",
            "7z" => "7z",
            "rar" => "rar",
            "zip" => "zip",
            "cfb" => "cfb",
            "tar" => "tar",
            "gzip" => "gzip",
            "bzip2" => "bzip2",
            "xz" => "xz",
            "zstd" => "zstd",
            "sqlite" | "sqlite3" => "sqlite3",
            "pcap" => "pcap",
            "pcapng" => "pcapng",
            "parquet" => "parquet",
            "avro" => "avro",
            "mp3" => "mp3",
            "mp4" => "mp4",
            "webm" => "webm",
            "mkv" => "mkv",
            "wav" => "wav",
            "webp" => "webp",
            "avi" => "avi",
            "iso" => "iso",
            "qcow2" => "qcow2",
            "vmdk" => "vmdk",
            "vhd" => "vhd",
            "vhdx" => "vhdx",
            "mobi" => "mobi",
            "palmdoc" => "palmdoc",
            "ttf" => "ttf",
            "otf" => "otf",
            "woff" => "woff",
            "woff2" => "woff2",
            _ => crate::extension::find_registered_format(s).unwrap_or("unknown"),
        },
    }
}

pub(super) fn can_probe_beyond_header(
    bytes_read: usize,
    max_source_bytes_read: usize,
    needed: usize,
) -> bool {
    max_source_bytes_read.saturating_sub(bytes_read) >= needed
}

pub(super) fn truncated_report(fmt: String, source_bytes_read: usize) -> DetectionReport {
    DetectionReport {
        schema_version: 1,
        format_id: None,
        category: "unknown".to_string(),
        container_id: None,
        identification: Identification::Unknown,
        verification: Verification::None,
        inspection: Inspection::Complete,
        recommended_extension: None,
        accepted_extensions: Vec::new(),
        extension_status: ExtensionStatus::Undetermined,
        evidence: Vec::new(),
        warnings: vec![WarningItem::new(
            "input.truncated",
            format!("Input header matches truncated signature for {}", fmt),
        )],
        stats: DetectionStats {
            source_bytes_read,
            ..Default::default()
        },
        candidates: Some(vec![fmt]),
    }
}

pub(super) fn truncated_slice_report(
    candidate: &'static str,
    source_bytes_read: usize,
) -> DetectionReport {
    DetectionCore::truncated(candidate).to_report(
        DetectionStats {
            source_bytes_read,
            ..Default::default()
        },
        ExtensionStatus::Undetermined,
    )
}
