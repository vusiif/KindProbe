//! Unified SeedArc output model and entry points.

use std::collections::BTreeMap;
use std::fmt;
use std::io::{Read, Seek};

use serde::ser::{SerializeMap, SerializeSeq, SerializeStruct};
use serde::{Deserialize, Serialize, Serializer};

use crate::detectors::cfb::CFB_MAGIC;
use crate::detectors::signatures::{probe_signatures_core, SignatureMatchCore};
use crate::detectors::{disks, probe_dmg_slice_core, text};
use crate::export::jcs::{to_jcs_bytes, to_jcs_string, JcsError, JcsValue};
use crate::model::{DetectionCore, Inspection};

use super::input::{ExtraReadError, ExtraSource, InputError, InputWindow, SeekableSource};

/// Compression state of a file's payload reported to SeedArc.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PayloadState {
    Compressed,
    None,
    Mixed,
    Unknown,
}

impl PayloadState {
    /// Returns the canonical snake_case string representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Compressed => "compressed",
            Self::None => "none",
            Self::Mixed => "mixed",
            Self::Unknown => "unknown",
        }
    }
}

impl fmt::Display for PayloadState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Unified SeedArc detection result (`format`, `container`, `payload`, `limited`, `facts`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeedArcResult {
    pub format: Option<String>,
    pub container: Option<String>,
    pub payload: PayloadState,
    pub limited: bool,
    pub facts: BTreeMap<String, JcsValue>,
}

impl SeedArcResult {
    /// Returns an unrecognized, non-limited result with unknown payload and empty facts.
    pub fn unknown() -> Self {
        Self {
            format: None,
            container: None,
            payload: PayloadState::Unknown,
            limited: false,
            facts: BTreeMap::new(),
        }
    }

    /// Converts an S1 [`DetectionCore`] into a [`SeedArcResult`] with placeholder payload
    /// and empty facts until format payload tables and container checks are plugged in.
    pub fn from_core(core: &DetectionCore) -> Self {
        Self {
            format: core.format_id.map(str::to_string),
            container: core.container_id.map(str::to_string),
            payload: PayloadState::Unknown,
            limited: core.inspection == Inspection::Limited,
            facts: BTreeMap::new(),
        }
    }

    /// Converts this result to an integer-only [`JcsValue`] AST for RFC 8785 serialization.
    pub fn to_jcs_value(&self) -> JcsValue {
        let facts_entries = self
            .facts
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        JcsValue::Object(vec![
            (
                "format".to_string(),
                match &self.format {
                    Some(f) => JcsValue::String(f.clone()),
                    None => JcsValue::Null,
                },
            ),
            (
                "container".to_string(),
                match &self.container {
                    Some(c) => JcsValue::String(c.clone()),
                    None => JcsValue::Null,
                },
            ),
            (
                "payload".to_string(),
                JcsValue::String(self.payload.as_str().to_string()),
            ),
            ("limited".to_string(), JcsValue::Bool(self.limited)),
            ("facts".to_string(), JcsValue::Object(facts_entries)),
        ])
    }

    /// Serializes this result as canonical RFC 8785 UTF-8 JSON without a trailing newline.
    pub fn to_jcs_string(&self) -> Result<String, JcsError> {
        to_jcs_string(&self.to_jcs_value())
    }

    /// Serializes this result as canonical RFC 8785 UTF-8 bytes without a trailing newline.
    pub fn to_jcs_bytes(&self) -> Result<Vec<u8>, JcsError> {
        to_jcs_bytes(&self.to_jcs_value())
    }
}

struct JcsValueSer<'a>(&'a JcsValue);

impl Serialize for JcsValueSer<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self.0 {
            JcsValue::Null => serializer.serialize_unit(),
            JcsValue::Bool(b) => serializer.serialize_bool(*b),
            JcsValue::Int(n) => serializer.serialize_i64(*n),
            JcsValue::UInt(n) => serializer.serialize_u64(*n),
            JcsValue::String(s) => serializer.serialize_str(s),
            JcsValue::Array(items) => {
                let mut seq = serializer.serialize_seq(Some(items.len()))?;
                for item in items {
                    seq.serialize_element(&JcsValueSer(item))?;
                }
                seq.end()
            }
            JcsValue::Object(entries) => {
                let mut map = serializer.serialize_map(Some(entries.len()))?;
                for (k, v) in entries {
                    map.serialize_entry(k, &JcsValueSer(v))?;
                }
                map.end()
            }
        }
    }
}

struct FactsMapSer<'a>(&'a BTreeMap<String, JcsValue>);

impl Serialize for FactsMapSer<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(self.0.len()))?;
        for (k, v) in self.0 {
            map.serialize_entry(k, &JcsValueSer(v))?;
        }
        map.end()
    }
}

impl Serialize for SeedArcResult {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut state = serializer.serialize_struct("SeedArcResult", 5)?;
        state.serialize_field("format", &self.format)?;
        state.serialize_field("container", &self.container)?;
        state.serialize_field("payload", &self.payload)?;
        state.serialize_field("limited", &self.limited)?;
        state.serialize_field("facts", &FactsMapSer(&self.facts))?;
        state.end()
    }
}

/// Errors returned by SeedArc detection entry points.
#[derive(Debug)]
pub enum SeedArcError {
    Input(InputError),
    ExtraRead(ExtraReadError),
    Jcs(JcsError),
}

impl fmt::Display for SeedArcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Input(err) => write!(f, "{err}"),
            Self::ExtraRead(err) => write!(f, "{err}"),
            Self::Jcs(err) => write!(f, "{err}"),
        }
    }
}

impl std::error::Error for SeedArcError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Input(err) => Some(err),
            Self::ExtraRead(err) => Some(err),
            Self::Jcs(err) => Some(err),
        }
    }
}

impl From<InputError> for SeedArcError {
    fn from(err: InputError) -> Self {
        Self::Input(err)
    }
}

impl From<ExtraReadError> for SeedArcError {
    fn from(err: ExtraReadError) -> Self {
        Self::ExtraRead(err)
    }
}

impl From<JcsError> for SeedArcError {
    fn from(err: JcsError) -> Self {
        Self::Jcs(err)
    }
}

/// Runs S1 format/container identification over a bounded `InputWindow` (`head` + `tail` for DMG).
pub fn detect_seedarc_window(window: &InputWindow<'_>) -> SeedArcResult {
    if window.size == 0 || window.head.is_empty() {
        return SeedArcResult::unknown();
    }

    match probe_signatures_core(window.head) {
        SignatureMatchCore::Confirmed(core) => return SeedArcResult::from_core(&core),
        SignatureMatchCore::Truncated(_) => return SeedArcResult::unknown(),
        SignatureMatchCore::None => (),
    }

    if window.head.len() >= 4
        && (window.head.starts_with(b"PK\x03\x04") || window.head.starts_with(b"PK\x05\x06"))
    {
        return SeedArcResult {
            format: None,
            container: Some("zip".to_string()),
            payload: PayloadState::Unknown,
            limited: false,
            facts: BTreeMap::new(),
        };
    } else if window.head.len() >= 2 && window.head.starts_with(b"PK") && window.head.len() < 4 {
        return SeedArcResult::unknown();
    }

    if window.head.len() >= 8 && window.head.starts_with(CFB_MAGIC) {
        return SeedArcResult {
            format: None,
            container: Some("cfb".to_string()),
            payload: PayloadState::Unknown,
            limited: false,
            facts: BTreeMap::new(),
        };
    } else if window.head.len() >= 2
        && window.head.starts_with(&[0xD0, 0xCF])
        && window.head.len() < 8
    {
        return SeedArcResult::unknown();
    }

    if let Some(iso_core) = disks::probe_iso_buffer_core(window.head) {
        return SeedArcResult::from_core(&iso_core);
    }

    if let Some(text_core) = text::probe_text_core(window.head) {
        return SeedArcResult::from_core(&text_core);
    }

    if let Some(dmg_core) = probe_dmg_slice_core(window.tail) {
        return SeedArcResult::from_core(&dmg_core);
    }

    SeedArcResult::unknown()
}

/// Runs SeedArc detection over an [`ExtraSource`] (`SeekableSource` or `VectorSource`).
pub fn detect_seedarc_source<S: ExtraSource>(
    source: &mut S,
) -> Result<SeedArcResult, SeedArcError> {
    let window = source.window();
    let result = detect_seedarc_window(&window);
    // Container fact checks (zip_central_directory, pe_overlay, cfb_cab_streams)
    // and full payload mapping will plug into this entry point in Tasks 6-8.
    let _ = source;
    Ok(result)
}

/// Runs SeedArc detection over any seekable reader under the strict 64 KiB head/tail budget.
pub fn detect_seedarc_reader<R: Read + Seek>(
    reader: &mut R,
) -> Result<SeedArcResult, SeedArcError> {
    let mut source = SeekableSource::new(reader)?;
    detect_seedarc_source(&mut source)
}
