#[cfg(feature = "report")]
use super::tables::{
    find_static_evidence, find_static_warning, static_accepted_extensions, static_format_id,
    static_recommended_extension,
};
#[cfg(feature = "report")]
use super::{
    DetectionReport, DetectionStats, EvidenceItem, ExtensionStatus, WarningItem,
};
use super::{validate_state_invariants, Identification, Inspection, Verification};

/// Lightweight, zero-allocation detection result representation.
/// Contains borrowed metadata for high-throughput filtering, scanner pipelines, and low-latency probing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DetectionCore {
    pub format_id: Option<&'static str>,
    pub category: &'static str,
    pub container_id: Option<&'static str>,
    pub identification: Identification,
    pub verification: Verification,
    pub inspection: Inspection,
    pub recommended_extension: Option<&'static str>,
    pub accepted_extensions: &'static [&'static str],
    pub primary_evidence: Option<&'static str>,
    pub secondary_evidence: Option<&'static str>,
    pub warning: Option<(&'static str, &'static str)>,
    pub candidate: Option<&'static str>,
}

impl DetectionCore {
    pub const fn empty() -> Self {
        Self {
            format_id: None,
            category: "unknown",
            container_id: None,
            identification: Identification::Unknown,
            verification: Verification::None,
            inspection: Inspection::Complete,
            recommended_extension: None,
            accepted_extensions: &[],
            primary_evidence: None,
            secondary_evidence: None,
            warning: Some(("input.empty", "Input file has 0 bytes")),
            candidate: None,
        }
    }

    pub const fn unknown() -> Self {
        Self {
            format_id: None,
            category: "unknown",
            container_id: None,
            identification: Identification::Unknown,
            verification: Verification::None,
            inspection: Inspection::Complete,
            recommended_extension: None,
            accepted_extensions: &[],
            primary_evidence: None,
            secondary_evidence: None,
            warning: Some((
                "format.unknown",
                "No matching signature or structural evidence found",
            )),
            candidate: None,
        }
    }

    pub const fn budget_exceeded() -> Self {
        Self {
            format_id: None,
            category: "unknown",
            container_id: None,
            identification: Identification::Unknown,
            verification: Verification::None,
            inspection: Inspection::Limited,
            recommended_extension: None,
            accepted_extensions: &[],
            primary_evidence: None,
            secondary_evidence: None,
            warning: Some((
                "budget.source_read_exceeded",
                "Total source read budget exceeded during detection",
            )),
            candidate: None,
        }
    }

    pub const fn truncated(candidate: &'static str) -> Self {
        Self {
            format_id: None,
            category: "unknown",
            container_id: None,
            identification: Identification::Unknown,
            verification: Verification::None,
            inspection: Inspection::Complete,
            recommended_extension: None,
            accepted_extensions: &[],
            primary_evidence: None,
            secondary_evidence: None,
            warning: Some((
                "input.truncated",
                "Input header matches truncated signature",
            )),
            candidate: Some(candidate),
        }
    }

    /// Converts the zero-allocation DetectionCore into an owned DetectionReport.
    #[cfg(feature = "report")]
    pub fn to_report(
        &self,
        stats: DetectionStats,
        extension_status: ExtensionStatus,
    ) -> DetectionReport {
        let mut evidence = Vec::new();
        if let Some(code) = self.primary_evidence {
            evidence.push(EvidenceItem::new(code));
        }
        if let Some(code) = self.secondary_evidence {
            evidence.push(EvidenceItem::new(code));
        }

        let mut accepted_extensions = Vec::with_capacity(self.accepted_extensions.len());
        for &ext in self.accepted_extensions {
            accepted_extensions.push(ext.to_string());
        }

        let warnings = match self.warning {
            Some((code, msg)) => vec![WarningItem::new(code, msg)],
            None => Vec::new(),
        };

        let candidates = self.candidate.map(|c| vec![c.to_string()]);

        DetectionReport {
            schema_version: 1,
            format_id: self.format_id.map(|s| s.to_string()),
            category: self.category.to_string(),
            container_id: self.container_id.map(|s| s.to_string()),
            identification: self.identification,
            verification: self.verification,
            inspection: self.inspection,
            recommended_extension: self.recommended_extension.map(|s| s.to_string()),
            accepted_extensions,
            extension_status,
            evidence,
            warnings,
            stats,
            candidates,
        }
    }

    /// Validates invariants according to specification §6.2.
    pub fn validate_invariants(&self) -> Result<(), &'static str> {
        validate_state_invariants(
            self.identification,
            self.verification,
            self.inspection,
            self.format_id.is_some(),
            self.container_id.is_some(),
            self.recommended_extension.is_some(),
        )
    }

    /// Constructs a DetectionCore from an existing DetectionReport.
    #[cfg(feature = "report")]
    pub fn from_report(rep: &DetectionReport) -> Self {
        let format_id: Option<&'static str> = rep.format_id.as_deref().and_then(|fid| {
            static_format_id(fid).or_else(|| crate::extension::find_registered_format(fid))
        });
        let category: &'static str = match rep.category.as_str() {
            "archive" => "archive",
            "audio" => "audio",
            "automotive" => "automotive",
            "bioinformatics" => "bioinformatics",
            "blockchain" => "blockchain",
            "bytecode" => "bytecode",
            "cad" => "cad",
            "calendar" => "calendar",
            "capture" => "capture",
            "code" => "code",
            "configuration" => "configuration",
            "contact" => "contact",
            "container" => "container",
            "crypto" => "crypto",
            "data" => "data",
            "database" => "database",
            "disk" => "disk",
            "disk_image" => "disk_image",
            "document" => "document",
            "ebook" => "ebook",
            "emulation" => "emulation",
            "engineering" => "engineering",
            "exchange" => "exchange",
            "executable" => "executable",
            "finance" => "finance",
            "firmware" => "firmware",
            "font" => "font",
            "forensics" => "forensics",
            "game" => "game",
            "game_asset" => "game_asset",
            "geospatial" => "geospatial",
            "gis" => "gis",
            "hardware" => "hardware",
            "image" => "image",
            "location" => "location",
            "material" => "material",
            "media" => "media",
            "model" => "model",
            "multimedia" => "multimedia",
            "navigation" => "navigation",
            "network" => "network",
            "package" => "package",
            "robotics" => "robotics",
            "rom" => "rom",
            "schema" => "schema",
            "scientific" => "scientific",
            "security" => "security",
            "source" => "source",
            "system" => "system",
            "telecom" => "telecom",
            "text" => "text",
            "texture" => "texture",
            "translation" => "translation",
            "video" => "video",
            "virtualization" => "virtualization",
            "web" => "web",
            _ => "unknown",
        };
        let container_id: Option<&'static str> = rep.container_id.as_deref().and_then(|cid| {
            crate::extension::find_registered_format(cid).or(match cid {
                "riff" => Some("riff"),
                "cfb" => Some("cfb"),
                "xml" => Some("xml"),
                "json" => Some("json"),
                "zip" => Some("zip"),
                "tar" => Some("tar"),
                "gzip" => Some("gzip"),
                "bzip2" => Some("bzip2"),
                "xz" => Some("xz"),
                "zstd" => Some("zstd"),
                "7z" => Some("7z"),
                "rar" => Some("rar"),
                "isobmff" => Some("isobmff"),
                "matroska" => Some("matroska"),
                "palmdoc" => Some("palmdoc"),
                "sqlite3" => Some("sqlite3"),
                "ar" => Some("ar"),
                "ogg" => Some("ogg"),
                _ => None,
            })
        });

        let primary_evidence = rep
            .evidence
            .first()
            .and_then(|e| find_static_evidence(&e.code));
        let secondary_evidence = rep
            .evidence
            .get(1)
            .and_then(|e| find_static_evidence(&e.code));
        let accepted_extensions = format_id.map(static_accepted_extensions).unwrap_or(&[]);
        let recommended_extension = format_id.and_then(|fid| {
            rep.recommended_extension
                .as_deref()
                .and_then(|rec| {
                    if rec == fid {
                        Some(fid)
                    } else {
                        static_recommended_extension(fid)
                    }
                })
                .or(Some(fid))
        });
        let warning = rep
            .warnings
            .first()
            .and_then(|w| find_static_warning(&w.code));
        let candidate = rep
            .candidates
            .as_ref()
            .and_then(|c| c.first())
            .and_then(|s| {
                static_format_id(s).or_else(|| crate::extension::find_registered_format(s))
            });

        Self {
            format_id,
            category,
            container_id,
            identification: rep.identification,
            verification: rep.verification,
            inspection: rep.inspection,
            recommended_extension,
            accepted_extensions,
            primary_evidence,
            secondary_evidence,
            warning,
            candidate,
        }
    }
}
