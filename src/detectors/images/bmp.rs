use crate::model::{
    DetectionCore, DetectionReport, ExtensionStatus, Identification, Inspection, Verification,
};

pub const BMP_SIGNATURE: &[u8] = b"BM";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BmpProbeResult {
    Confirmed,
    Truncated,
    None,
}

fn is_valid_dib_size(size: u32) -> bool {
    matches!(size, 12 | 40 | 52 | 56 | 64 | 108 | 124)
}

pub fn probe_bmp(header: &[u8]) -> BmpProbeResult {
    if header.len() < 2 || &header[0..2] != BMP_SIGNATURE {
        return BmpProbeResult::None;
    }
    if header.len() >= 10 && header[6..10] != [0, 0, 0, 0] {
        return BmpProbeResult::None;
    }
    if header.len() < 18 {
        if header.len() >= 14 {
            let bf_size = u32::from_le_bytes([header[2], header[3], header[4], header[5]]);
            let bf_off_bits = u32::from_le_bytes([header[10], header[11], header[12], header[13]]);
            if bf_off_bits >= 26 && (bf_size == 0 || bf_size >= bf_off_bits) {
                return BmpProbeResult::Truncated;
            }
        }
        return BmpProbeResult::None;
    }

    let bf_size = u32::from_le_bytes([header[2], header[3], header[4], header[5]]);
    let bf_off_bits = u32::from_le_bytes([header[10], header[11], header[12], header[13]]);
    let dib_size = u32::from_le_bytes([header[14], header[15], header[16], header[17]]);

    if !is_valid_dib_size(dib_size) {
        return BmpProbeResult::None;
    }
    let min_off = 14u32.saturating_add(dib_size);
    if bf_off_bits < min_off || (bf_size != 0 && bf_size < bf_off_bits) {
        return BmpProbeResult::None;
    }

    if dib_size == 12 {
        if header.len() < 26 {
            return BmpProbeResult::Truncated;
        }
        let width = u16::from_le_bytes([header[18], header[19]]);
        let height = u16::from_le_bytes([header[20], header[21]]);
        let planes = u16::from_le_bytes([header[22], header[23]]);
        let bpp = u16::from_le_bytes([header[24], header[25]]);
        if width > 0 && height > 0 && planes == 1 && matches!(bpp, 1 | 4 | 8 | 24) {
            return BmpProbeResult::Confirmed;
        }
        return BmpProbeResult::None;
    }

    if header.len() < 30 {
        return BmpProbeResult::Truncated;
    }
    let width = i32::from_le_bytes([header[18], header[19], header[20], header[21]]);
    let height = i32::from_le_bytes([header[22], header[23], header[24], header[25]]);
    let planes = u16::from_le_bytes([header[26], header[27]]);
    let bpp = u16::from_le_bytes([header[28], header[29]]);

    if width <= 0
        || height == 0
        || height == i32::MIN
        || planes != 1
        || !matches!(bpp, 0 | 1 | 2 | 4 | 8 | 16 | 24 | 32)
    {
        return BmpProbeResult::None;
    }

    if header.len() >= 34 {
        let compression = u32::from_le_bytes([header[30], header[31], header[32], header[33]]);
        if !(compression <= 6 || (11..=13).contains(&compression)) {
            return BmpProbeResult::None;
        }
    }

    BmpProbeResult::Confirmed
}

pub fn make_bmp_core() -> DetectionCore {
    DetectionCore {
        format_id: Some("bmp"),
        category: "image",
        container_id: None,
        identification: Identification::Format,
        verification: Verification::Structure,
        inspection: Inspection::Complete,
        recommended_extension: Some("bmp"),
        accepted_extensions: &["bmp", "dib"],
        primary_evidence: Some("sig.bmp.header"),
        secondary_evidence: Some("sig.bmp.dib"),
        warning: None,
        candidate: None,
    }
}

pub fn make_bmp_report() -> DetectionReport {
    make_bmp_core().to_report(Default::default(), ExtensionStatus::Undetermined)
}
