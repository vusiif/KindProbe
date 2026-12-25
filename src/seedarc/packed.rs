//! Packed (already-compressed) byte count computation and combined classification helpers
//! built directly on top of existing `seedarc-r2` detection results and container facts.

use crate::classify::{classify_by_name, classify_seedarc, FileClass};
use crate::export::jcs::JcsValue;

use super::input::ExtraSource;
use super::model::{detect_seedarc_source, PayloadState, SeedArcError, SeedArcResult};
use super::payload_table::lookup_payload;

fn fact_u64(result: &SeedArcResult, key: &str) -> Option<u64> {
    match result.facts.get(key)? {
        JcsValue::UInt(v) => Some(*v),
        JcsValue::Int(v) if *v >= 0 => Some(*v as u64),
        _ => None,
    }
}

fn fact_str<'a>(result: &'a SeedArcResult, key: &str) -> Option<&'a str> {
    match result.facts.get(key)? {
        JcsValue::String(s) => Some(s.as_str()),
        _ => None,
    }
}

/// Computes `packed_bytes` (already-compressed bytes inside the file) strictly from an existing
/// [`SeedArcResult`] and file `size`, without performing any extra I/O or estimation.
///
/// Rules (in exact priority order):
/// 1. `result.limited == true` -> `None`
/// 2. `result.payload == PayloadState::Compressed` -> `Some(size)`
/// 3. `result.payload == PayloadState::None` -> `Some(0)`
/// 4. `format == Some("zip") && payload == PayloadState::Mixed` -> `facts["compressed_bytes"]`
/// 5. `format == Some("pe")` with overlay -> `facts["overlay_size"]` when `overlay_format`'s
///    static payload is `Compressed`, otherwise `None`
/// 6. `format == Some("cfb")` -> `facts["cab_bytes"]` when `facts["cab_streams"] > 0`,
///    otherwise `None`
/// 7. Everything else -> `None`
///
/// Any candidate value exceeding `size` is treated as inconsistent and returns `None`.
pub fn compute_packed_bytes(result: &SeedArcResult, size: u64) -> Option<u64> {
    if result.limited {
        return None;
    }

    let candidate = match result.payload {
        PayloadState::Compressed => Some(size),
        PayloadState::None => Some(0),
        PayloadState::Mixed | PayloadState::Unknown => match result.format.as_deref() {
            Some("zip") if result.payload == PayloadState::Mixed => {
                fact_u64(result, "compressed_bytes")
            }
            Some("pe") => {
                let overlay_size = fact_u64(result, "overlay_size")?;
                let overlay_fmt = fact_str(result, "overlay_format")?;
                let entry = lookup_payload(overlay_fmt)?;
                if entry.default_payload == PayloadState::Compressed {
                    Some(overlay_size)
                } else {
                    None
                }
            }
            Some("cfb") => {
                let cab_streams = fact_u64(result, "cab_streams")?;
                if cab_streams > 0 {
                    fact_u64(result, "cab_bytes")
                } else {
                    None
                }
            }
            _ => None,
        },
    };

    candidate.filter(|&v| v <= size)
}

/// Classification and packed-byte evaluation output derived from a [`SeedArcResult`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SeedArcClassResult {
    pub class: FileClass,
    pub class_by_name: FileClass,
    pub packed_bytes: Option<u64>,
}

/// Evaluates `class`, `class_by_name`, and `packed_bytes` from an already-computed
/// [`SeedArcResult`], `head` slice, file `size`, and optional `file_name`.
pub fn evaluate_class_and_packed(
    result: &SeedArcResult,
    head: &[u8],
    size: u64,
    file_name: Option<&str>,
) -> SeedArcClassResult {
    let class_by_name = file_name
        .map(classify_by_name)
        .unwrap_or(FileClass::OtherCompressible);
    let class = classify_seedarc(result, head, file_name);
    let packed_bytes = compute_packed_bytes(result, size);
    SeedArcClassResult {
        class,
        class_by_name,
        packed_bytes,
    }
}

/// Runs standard `seedarc-r2` detection on `source` and evaluates [`SeedArcClassResult`]
/// without reading any additional bytes beyond `detect_seedarc_source`.
pub fn detect_seedarc_classified_source<S: ExtraSource>(
    source: &mut S,
    file_name: Option<&str>,
) -> Result<(SeedArcResult, SeedArcClassResult), SeedArcError> {
    let result = detect_seedarc_source(source)?;
    let win = source.window();
    let class_res = evaluate_class_and_packed(&result, win.head, win.size, file_name);
    Ok((result, class_res))
}
