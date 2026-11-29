pub mod archives;
pub mod cfb;
pub mod databases;
pub mod disks;
mod dmg;
pub mod ebooks;
pub mod executables;
pub mod fonts;
pub mod images;
pub mod media;
mod modern_binary;
pub mod rules;
pub mod signatures;
mod slice;
mod stream;
pub mod text;
pub mod zip_ooxml;

use crate::model::{
    DetectionCore, DetectionReport, DetectionStats, Identification, Inspection, Verification,
    WarningItem,
};

pub(crate) use dmg::probe_dmg_slice_core;
pub use slice::{
    detect_bytes_non_container, detect_bytes_non_container_core, detect_slice_non_container,
    detect_slice_non_container_core,
};
pub use stream::{detect_stream, detect_stream_core};

pub(super) fn truncated_candidate_str(fmt: std::borrow::Cow<'static, str>) -> &'static str {
    match fmt {
        std::borrow::Cow::Borrowed(s) => s,
        std::borrow::Cow::Owned(ref s) => {
            crate::model::tables::static_format_id(s).unwrap_or("unknown")
        }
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
    DetectionCore::truncated(candidate).to_report(DetectionStats {
        source_bytes_read,
        ..Default::default()
    })
}
