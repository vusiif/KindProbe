pub mod core;
pub mod tables;

use std::fmt;

pub use self::core::DetectionCore;
pub use self::tables::find_static_evidence;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
pub enum Identification {
    Format,
    ContainerOnly,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
pub enum Verification {
    Signature,
    Structure,
    None,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
pub enum Inspection {
    Complete,
    Limited,
    Ambiguous,
}

#[cfg(feature = "report")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExtensionStatus {
    Match,
    Mismatch,
    Missing,
    Unrecognized,
    Undetermined,
}

#[cfg(feature = "report")]
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct EvidenceItem {
    pub code: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

#[cfg(feature = "report")]
impl EvidenceItem {
    pub fn new(code: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            description: None,
        }
    }

    pub fn with_desc(code: impl Into<String>, desc: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            description: Some(desc.into()),
        }
    }
}

#[cfg(feature = "report")]
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct WarningItem {
    pub code: String,
    pub message: String,
}

#[cfg(feature = "report")]
impl WarningItem {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
        }
    }
}

#[cfg(feature = "report")]
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct DetectionStats {
    pub source_bytes_read: usize,
    pub seek_count: usize,
    pub entries_inspected: usize,
    pub decompressed_bytes: usize,
    pub duration_micros: u64,
}

#[cfg(feature = "report")]
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct DetectionReport {
    pub schema_version: u32,
    pub format_id: Option<String>,
    pub category: String,
    pub container_id: Option<String>,
    pub identification: Identification,
    pub verification: Verification,
    pub inspection: Inspection,
    pub recommended_extension: Option<String>,
    pub accepted_extensions: Vec<String>,
    pub extension_status: ExtensionStatus,
    pub evidence: Vec<EvidenceItem>,
    pub warnings: Vec<WarningItem>,
    pub stats: DetectionStats,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub candidates: Option<Vec<String>>,
}

pub(crate) fn validate_state_invariants(
    identification: Identification,
    verification: Verification,
    inspection: Inspection,
    has_format_id: bool,
    has_container_id: bool,
    has_recommended_extension: bool,
) -> Result<(), &'static str> {
    if identification == Identification::Format {
        if !has_format_id {
            return Err("identification=format requires format_id to be non-null");
        }
    } else if has_format_id {
        return Err("identification != format requires format_id to be null");
    }

    if identification != Identification::Format && has_recommended_extension {
        return Err("identification != format requires recommended_extension to be null");
    }

    if identification == Identification::Format && inspection == Inspection::Ambiguous {
        return Err("FORBIDDEN: identification=format cannot be ambiguous");
    }

    if verification == Verification::None
        && (identification == Identification::Format || has_container_id)
    {
        return Err("verification=none cannot coexist with confirmed format or container");
    }

    Ok(())
}

#[cfg(feature = "report")]
impl DetectionReport {
    /// Validates the legal state invariants according to specification §6.2.
    pub fn validate_invariants(&self) -> Result<(), &'static str> {
        if self.schema_version != 1 {
            return Err("schema_version must be 1");
        }
        validate_state_invariants(
            self.identification,
            self.verification,
            self.inspection,
            self.format_id.is_some(),
            self.container_id.is_some(),
            self.recommended_extension.is_some(),
        )
    }

    /// Computes the CLI exit code according to specification §8.
    pub fn cli_exit_code(&self) -> i32 {
        if self.identification == Identification::Format && self.inspection == Inspection::Complete
        {
            0
        } else {
            3
        }
    }
}

#[cfg(feature = "report")]
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ErrorEnvelope {
    pub schema_version: u32,
    pub error: ErrorDetails,
}

#[cfg(feature = "report")]
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ErrorDetails {
    pub code: String,
    pub message: String,
}

#[derive(Debug)]
pub enum DetectError {
    Io(std::io::Error),
    NotRegularFile(String),
    InvalidParameter(String),
}

impl fmt::Display for DetectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DetectError::Io(e) => write!(f, "I/O error: {}", e),
            DetectError::NotRegularFile(path) => write!(f, "Not a regular file: {}", path),
            DetectError::InvalidParameter(msg) => write!(f, "Invalid parameter: {}", msg),
        }
    }
}

impl std::error::Error for DetectError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            DetectError::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<std::io::Error> for DetectError {
    fn from(e: std::io::Error) -> Self {
        DetectError::Io(e)
    }
}
