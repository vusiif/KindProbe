pub mod archives;
pub mod cfb;
#[cfg(feature = "full-detectors")]
pub mod databases;
#[cfg(feature = "full-detectors")]
pub mod disks;
#[cfg(feature = "full-detectors")]
mod dmg;
#[cfg(feature = "full-detectors")]
pub mod ebooks;
#[cfg(feature = "full-detectors")]
pub mod executables;
pub mod fast_path;
#[cfg(feature = "full-detectors")]
pub mod fonts;
pub mod images;
pub mod media;
#[cfg(feature = "full-detectors")]
mod modern_binary;
#[cfg(feature = "full-detectors")]
pub mod rules;
pub mod signatures;
mod slice;
mod stream;
#[cfg(feature = "full-detectors")]
pub mod text;
pub mod zip_ooxml;

#[cfg(feature = "report")]
use crate::model::{
    DetectionReport, DetectionStats, EvidenceItem, ExtensionStatus, Identification, Inspection,
    Verification, WarningItem,
};
#[cfg(not(feature = "report"))]
use crate::model::{Identification, Inspection, Verification};
use crate::model::DetectionCore;

#[cfg(feature = "report")]
pub use slice::{detect_bytes_non_container, detect_slice_non_container};
pub use slice::{detect_bytes_non_container_core, detect_slice_non_container_core};
#[cfg(feature = "report")]
pub use stream::detect_stream;
pub use stream::detect_stream_core;

pub(crate) trait DetectionSink {
    #[allow(clippy::too_many_arguments)]
    fn set_format_confirmed(
        &mut self,
        format_id: &'static str,
        category: &'static str,
        container_id: Option<&'static str>,
        verification: Verification,
        inspection: Inspection,
        recommended_extension: &'static str,
        accepted_extensions: &'static [&'static str],
    );
    fn set_container_only(&mut self, inspection: Inspection);
    fn set_inspection(&mut self, inspection: Inspection);
    fn set_entries_inspected(&mut self, count: usize);
    fn add_decompressed_bytes(&mut self, bytes: usize);
    fn push_evidence(&mut self, code: &'static str);
    fn push_warning(&mut self, code: &'static str, message: impl FnOnce() -> String);
}

impl DetectionSink for DetectionCore {
    fn set_format_confirmed(
        &mut self,
        format_id: &'static str,
        category: &'static str,
        container_id: Option<&'static str>,
        verification: Verification,
        inspection: Inspection,
        recommended_extension: &'static str,
        accepted_extensions: &'static [&'static str],
    ) {
        self.identification = Identification::Format;
        self.format_id = Some(format_id);
        self.category = category;
        self.container_id = container_id;
        self.verification = verification;
        self.inspection = inspection;
        self.recommended_extension = Some(recommended_extension);
        self.accepted_extensions = accepted_extensions;
    }

    fn set_container_only(&mut self, inspection: Inspection) {
        self.identification = Identification::ContainerOnly;
        self.format_id = None;
        self.recommended_extension = None;
        self.accepted_extensions = &[];
        self.inspection = inspection;
    }

    fn set_inspection(&mut self, inspection: Inspection) {
        self.inspection = inspection;
    }

    fn set_entries_inspected(&mut self, _count: usize) {}

    fn add_decompressed_bytes(&mut self, _bytes: usize) {}

    fn push_evidence(&mut self, code: &'static str) {
        if self.primary_evidence.is_none() {
            self.primary_evidence = Some(code);
        } else if self.secondary_evidence.is_none() {
            self.secondary_evidence = Some(code);
        }
    }

    fn push_warning(&mut self, code: &'static str, _message: impl FnOnce() -> String) {
        if self.warning.is_none() {
            self.warning = crate::model::tables::find_static_warning(code);
        }
    }
}

#[cfg(feature = "report")]
impl DetectionSink for DetectionReport {
    fn set_format_confirmed(
        &mut self,
        format_id: &'static str,
        category: &'static str,
        container_id: Option<&'static str>,
        verification: Verification,
        inspection: Inspection,
        recommended_extension: &'static str,
        accepted_extensions: &'static [&'static str],
    ) {
        self.identification = Identification::Format;
        self.format_id = Some(format_id.to_string());
        self.category = category.to_string();
        self.container_id = container_id.map(|s| s.to_string());
        self.verification = verification;
        self.inspection = inspection;
        self.recommended_extension = Some(recommended_extension.to_string());
        self.accepted_extensions = accepted_extensions.iter().map(|s| (*s).to_string()).collect();
    }

    fn set_container_only(&mut self, inspection: Inspection) {
        self.identification = Identification::ContainerOnly;
        self.format_id = None;
        self.recommended_extension = None;
        self.accepted_extensions.clear();
        self.inspection = inspection;
    }

    fn set_inspection(&mut self, inspection: Inspection) {
        self.inspection = inspection;
    }

    fn set_entries_inspected(&mut self, count: usize) {
        self.stats.entries_inspected = count;
    }

    fn add_decompressed_bytes(&mut self, bytes: usize) {
        self.stats.decompressed_bytes += bytes;
    }

    fn push_evidence(&mut self, code: &'static str) {
        self.evidence.push(EvidenceItem::new(code));
    }

    fn push_warning(&mut self, code: &'static str, message: impl FnOnce() -> String) {
        self.warnings.push(WarningItem::new(code, message()));
    }
}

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

#[cfg(feature = "full-detectors")]
pub(super) fn can_probe_beyond_header(
    bytes_read: usize,
    max_source_bytes_read: usize,
    needed: usize,
) -> bool {
    max_source_bytes_read.saturating_sub(bytes_read) >= needed
}

#[cfg(feature = "report")]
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

#[cfg(feature = "report")]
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
