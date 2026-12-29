use cfb::CompoundFile;
use std::io::Read;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::model::{
    DetectError, DetectionReport, EvidenceItem, Identification, Inspection, Verification,
    WarningItem,
};

const VISIO_MAGIC: &[u8] = b"Visio (TM) Drawing\r\n\0";

fn check_budget_or_warn(
    budget_handle: &AtomicBool,
    report: &mut DetectionReport,
    warn_code: &'static str,
    err: std::io::Error,
) {
    if budget_handle.load(Ordering::Relaxed) {
        report.inspection = Inspection::Limited;
        report.warnings.push(WarningItem::new(
            "budget.source_read_exceeded",
            "Total source read budget exceeded during detection",
        ));
    } else {
        report
            .warnings
            .push(WarningItem::new(warn_code, err.to_string()));
    }
}

/// Verifies MS-OFFCRYPTO encrypted OOXML packages (`.docx`/`.xlsx`/`.pptx` wrapped in CFB).
pub fn verify_cfb_ooxml_encrypted<R: Read + std::io::Seek>(
    comp: &mut CompoundFile<R>,
    enc_info_path: &Path,
    enc_info_len: u64,
    enc_pkg_len: u64,
    budget_handle: &AtomicBool,
    report: &mut DetectionReport,
) -> Result<bool, DetectError> {
    if enc_info_len < 8 || enc_pkg_len < 8 {
        return Ok(false);
    }

    let mut header = [0u8; 8];
    match comp.open_stream(enc_info_path) {
        Ok(mut s) => {
            if let Err(e) = s.read_exact(&mut header) {
                check_budget_or_warn(budget_handle, report, "cfb.stream_read_error", e);
                return Ok(false);
            }
        }
        Err(e) => {
            check_budget_or_warn(budget_handle, report, "cfb.stream_open_error", e);
            return Ok(false);
        }
    }

    // MS-OFFCRYPTO 2.3.1: VersionMajor in {2, 3, 4}, VersionMinor in {2, 3, 4}.
    let version_major = u16::from_le_bytes([header[0], header[1]]);
    let version_minor = u16::from_le_bytes([header[2], header[3]]);
    if !(2..=4).contains(&version_major) || !(2..=4).contains(&version_minor) {
        return Ok(false);
    }

    report.identification = Identification::Format;
    report.format_id = Some("ooxml_encrypted".to_string());
    report.category = "document".to_string();
    report.container_id = Some("cfb".to_string());
    report.verification = Verification::Structure;
    report.inspection = Inspection::Complete;
    report.recommended_extension = Some("docx".to_string());
    report.accepted_extensions = vec![
        "docx".to_string(),
        "xlsx".to_string(),
        "pptx".to_string(),
        "docm".to_string(),
        "xlsm".to_string(),
        "pptm".to_string(),
        "xlsb".to_string(),
    ];
    report
        .evidence
        .push(EvidenceItem::new("cfb.ooxml_encryption_info"));
    report
        .evidence
        .push(EvidenceItem::new("cfb.ooxml_encrypted_package"));
    report.warnings.push(WarningItem::new(
        "cfb.document_encrypted",
        "Encrypted OOXML document package detected in CFB container",
    ));
    Ok(true)
}

/// Verifies Microsoft Outlook `.msg` (MS-OXMSG) CFB structure.
pub fn verify_cfb_msg<R: Read + std::io::Seek>(
    comp: &mut CompoundFile<R>,
    props_path: &Path,
    props_len: u64,
    has_msg_companion: bool,
    budget_handle: &AtomicBool,
    report: &mut DetectionReport,
) -> Result<bool, DetectError> {
    if !has_msg_companion || props_len < 24 {
        return Ok(false);
    }

    let mut hdr = [0u8; 24];
    match comp.open_stream(props_path) {
        Ok(mut s) => {
            if let Err(e) = s.read_exact(&mut hdr) {
                check_budget_or_warn(budget_handle, report, "cfb.stream_read_error", e);
                return Ok(false);
            }
        }
        Err(e) => {
            check_budget_or_warn(budget_handle, report, "cfb.stream_open_error", e);
            return Ok(false);
        }
    }

    // MS-OXMSG 2.4.1: Top-level __properties_version1.0 begins with 8 reserved zero bytes.
    if hdr[0..8] != [0u8; 8] {
        return Ok(false);
    }

    report.identification = Identification::Format;
    report.format_id = Some("msg".to_string());
    report.category = "document".to_string();
    report.container_id = Some("cfb".to_string());
    report.verification = Verification::Structure;
    report.inspection = Inspection::Complete;
    report.recommended_extension = Some("msg".to_string());
    report.accepted_extensions = vec!["msg".to_string(), "oft".to_string()];
    report
        .evidence
        .push(EvidenceItem::new("cfb.msg_properties"));
    report.evidence.push(EvidenceItem::new("cfb.msg_storage"));
    Ok(true)
}

/// Verifies legacy Microsoft Visio `.vsd` CFB structure.
pub fn verify_cfb_vsd<R: Read + std::io::Seek>(
    comp: &mut CompoundFile<R>,
    stream_path: &Path,
    stream_len: u64,
    budget_handle: &AtomicBool,
    report: &mut DetectionReport,
) -> Result<bool, DetectError> {
    if stream_len < VISIO_MAGIC.len() as u64 {
        return Ok(false);
    }

    let mut buf = [0u8; 21];
    match comp.open_stream(stream_path) {
        Ok(mut s) => {
            if let Err(e) = s.read_exact(&mut buf) {
                check_budget_or_warn(budget_handle, report, "cfb.stream_read_error", e);
                return Ok(false);
            }
        }
        Err(e) => {
            check_budget_or_warn(budget_handle, report, "cfb.stream_open_error", e);
            return Ok(false);
        }
    }

    if buf != VISIO_MAGIC {
        return Ok(false);
    }

    report.identification = Identification::Format;
    report.format_id = Some("vsd".to_string());
    report.category = "document".to_string();
    report.container_id = Some("cfb".to_string());
    report.verification = Verification::Structure;
    report.inspection = Inspection::Complete;
    report.recommended_extension = Some("vsd".to_string());
    report.accepted_extensions = vec!["vsd".to_string(), "vss".to_string(), "vst".to_string()];
    report.evidence.push(EvidenceItem::new("cfb.visio_stream"));
    Ok(true)
}
