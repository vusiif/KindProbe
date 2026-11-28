use std::io::{Read, Seek, SeekFrom};

use crate::budget::BudgetReader;
use crate::model::{DetectError, DetectionCore, Identification, Inspection, Verification};

pub(super) fn make_dmg_core() -> DetectionCore {
    DetectionCore {
        format_id: Some("dmg"),
        category: "disk",
        container_id: None,
        identification: Identification::Format,
        verification: Verification::Structure,
        inspection: Inspection::Complete,
        recommended_extension: Some("dmg"),
        accepted_extensions: &["dmg"],
        primary_evidence: Some("sig.dmg.koly"),
        secondary_evidence: None,
        warning: None,
        candidate: None,
    }
}

pub(super) fn probe_dmg_slice_core(bytes: &[u8]) -> Option<DetectionCore> {
    if bytes.len() < 512 {
        return None;
    }
    let trailer = &bytes[bytes.len() - 512..bytes.len() - 504];
    if &trailer[0..4] == b"koly"
        && u32::from_be_bytes([trailer[4], trailer[5], trailer[6], trailer[7]]) == 4
    {
        return Some(make_dmg_core());
    }
    None
}

pub(super) fn probe_dmg_stream_core<R: Read + Seek>(
    reader: &mut BudgetReader<R>,
) -> Option<DetectionCore> {
    if reader.seek(SeekFrom::End(-512)).is_err() {
        return None;
    }
    let mut trailer = [0u8; 8];
    if reader.read_exact(&mut trailer).is_ok()
        && &trailer[0..4] == b"koly"
        && u32::from_be_bytes([trailer[4], trailer[5], trailer[6], trailer[7]]) == 4
    {
        return Some(make_dmg_core());
    }
    None
}

pub(super) fn probe_dmg_header_at_exact_eof<R: Read + Seek>(
    reader: &mut BudgetReader<R>,
    header: &[u8],
    reached_eof: bool,
) -> Result<Option<DetectionCore>, DetectError> {
    let Some(dmg_core) = probe_dmg_slice_core(header) else {
        return Ok(None);
    };
    if reached_eof {
        return Ok(Some(dmg_core));
    }
    match reader.seek(SeekFrom::End(0)) {
        Ok(end) if end == header.len() as u64 => Ok(Some(dmg_core)),
        Ok(_) => Ok(None),
        Err(e) => {
            if reader.is_budget_exceeded() {
                return Ok(None);
            }
            Err(DetectError::Io(e))
        }
    }
}
