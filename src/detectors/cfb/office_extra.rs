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

/// Official Windows Installer Root Storage CLSIDs (big-endian RFC 4122 bytes).
const MSI_CLSIDS: &[[u8; 16]] = &[
    // {000C1084-0000-0000-C000-000000000046} MSI Database
    [
        0x00, 0x0C, 0x10, 0x84, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x46,
    ],
    // {000C1086-0000-0000-C000-000000000046} MSP Patch
    [
        0x00, 0x0C, 0x10, 0x86, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x46,
    ],
    // {000C1082-0000-0000-C000-000000000046} MST Transform
    [
        0x00, 0x0C, 0x10, 0x82, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x46,
    ],
    // {000C1085-0000-0000-C000-000000000046} MSM Merge Module
    [
        0x00, 0x0C, 0x10, 0x85, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x46,
    ],
];

/// Microsoft Publisher Root Storage CLSID: {00021201-0000-0000-C000-000000000046}.
const PUBLISHER_CLSID: [u8; 16] = [
    0x00, 0x02, 0x12, 0x01, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46,
];

/// Verifies Windows Installer (`.msi`/`.msp`/`.mst`/`.msm`) via official Root Storage CLSID.
pub fn verify_cfb_msi(root_clsid: &[u8; 16], report: &mut DetectionReport) -> bool {
    if !MSI_CLSIDS.iter().any(|c| c == root_clsid) {
        return false;
    }

    report.identification = Identification::Format;
    report.format_id = Some("msi".to_string());
    report.category = "package".to_string();
    report.container_id = Some("cfb".to_string());
    report.verification = Verification::Structure;
    report.inspection = Inspection::Complete;
    report.recommended_extension = Some("msi".to_string());
    report.accepted_extensions = vec![
        "msi".to_string(),
        "msp".to_string(),
        "mst".to_string(),
        "msm".to_string(),
    ];
    report.evidence.push(EvidenceItem::new("cfb.msi_clsid"));
    true
}

/// Verifies Microsoft Publisher (`.pub`) CFB structure via `/Quill` + `/Contents` or Root CLSID.
pub fn verify_cfb_pub<R: Read + std::io::Seek>(
    comp: &mut CompoundFile<R>,
    root_clsid: &[u8; 16],
    contents_stream: Option<(&Path, u64)>,
    has_quill_storage: bool,
    has_quill_contents: bool,
    budget_handle: &AtomicBool,
    report: &mut DetectionReport,
) -> Result<bool, DetectError> {
    let is_pub_clsid = root_clsid == &PUBLISHER_CLSID;
    let Some((contents_path, contents_len)) = contents_stream else {
        return Ok(false);
    };

    let mut verified = is_pub_clsid || has_quill_contents;
    if !verified && has_quill_storage && contents_len >= 4 {
        let mut magic = [0u8; 4];
        match comp.open_stream(contents_path) {
            Ok(mut s) => {
                if let Err(e) = s.read_exact(&mut magic) {
                    check_budget_or_warn(budget_handle, report, "cfb.stream_read_error", e);
                    return Ok(false);
                }
                if magic == [0xE8, 0xAC, 0x2C, 0x00] || magic == [0xE7, 0xAC, 0x2C, 0x00] {
                    verified = true;
                }
            }
            Err(e) => {
                check_budget_or_warn(budget_handle, report, "cfb.stream_open_error", e);
                return Ok(false);
            }
        }
    }

    if !verified {
        return Ok(false);
    }

    report.identification = Identification::Format;
    report.format_id = Some("pub".to_string());
    report.category = "document".to_string();
    report.container_id = Some("cfb".to_string());
    report.verification = Verification::Structure;
    report.inspection = Inspection::Complete;
    report.recommended_extension = Some("pub".to_string());
    report.accepted_extensions = vec!["pub".to_string()];
    report
        .evidence
        .push(EvidenceItem::new("cfb.publisher_contents"));
    Ok(true)
}
