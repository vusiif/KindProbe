use std::io::{Read, Seek, SeekFrom};

use crate::budget::BudgetReader;
use crate::model::{DetectError, DetectionCore, Identification, Inspection, Verification};

const STL_HEADER_LEN: usize = 84;
const STL_FACET_LEN: u64 = 50;
const STL_FIRST_FACET_END: usize = STL_HEADER_LEN + 50;
const STL_MAX_FACETS: u32 = 50_000_000;

fn expected_binary_stl_len(header: &[u8]) -> Option<u64> {
    if header.len() < STL_FIRST_FACET_END || header.starts_with(b"solid ") {
        return None;
    }

    let facet_count = u32::from_le_bytes([header[80], header[81], header[82], header[83]]);
    if facet_count == 0 || facet_count > STL_MAX_FACETS {
        return None;
    }

    // Validate the first facet's 12 IEEE-754 floats (normal + 3 vertices):
    // all must be finite, and the 3 vertices must not all be identical zero vectors.
    let mut any_nonzero_vertex = false;
    for i in 0..12usize {
        let off = STL_HEADER_LEN + i * 4;
        let v = f32::from_le_bytes([
            header[off],
            header[off + 1],
            header[off + 2],
            header[off + 3],
        ]);
        if !v.is_finite() {
            return None;
        }
        if i >= 3 && v != 0.0 {
            any_nonzero_vertex = true;
        }
    }
    if !any_nonzero_vertex {
        return None;
    }

    (STL_HEADER_LEN as u64).checked_add(u64::from(facet_count).checked_mul(STL_FACET_LEN)?)
}

pub(super) fn make_binary_stl_core() -> DetectionCore {
    DetectionCore {
        format_id: Some("stl"),
        category: "model",
        container_id: None,
        identification: Identification::Format,
        verification: Verification::Structure,
        inspection: Inspection::Complete,
        recommended_extension: Some("stl"),
        accepted_extensions: &["stl"],
        primary_evidence: Some("sig.stl.binary_header"),
        secondary_evidence: Some("sig.stl.facet_count"),
        warning: None,
        candidate: None,
    }
}

pub(super) fn probe_binary_stl_slice_core(bytes: &[u8]) -> Option<DetectionCore> {
    let expected = expected_binary_stl_len(bytes)?;
    if expected == bytes.len() as u64 {
        Some(make_binary_stl_core())
    } else {
        None
    }
}

pub(super) fn probe_binary_stl_stream_core<R: Read + Seek>(
    reader: &mut BudgetReader<R>,
    header: &[u8],
    reached_eof: bool,
) -> Result<Option<DetectionCore>, DetectError> {
    let Some(expected) = expected_binary_stl_len(header) else {
        return Ok(None);
    };
    if reached_eof {
        return Ok((expected == header.len() as u64).then(make_binary_stl_core));
    }
    match reader.seek(SeekFrom::End(0)) {
        Ok(end) if end == expected => Ok(Some(make_binary_stl_core())),
        Ok(_) => Ok(None),
        Err(e) => {
            if reader.is_budget_exceeded() {
                return Ok(None);
            }
            Err(DetectError::Io(e))
        }
    }
}
