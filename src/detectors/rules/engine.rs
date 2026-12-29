use super::types::{SignatureRule, ValidationStatus};
use crate::model::{DetectionCore, DetectionReport, ExtensionStatus, Identification, Inspection};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleMatchCore {
    Confirmed(DetectionCore),
    Truncated(&'static str),
    None,
}

pub enum RuleMatch {
    Confirmed(Box<DetectionReport>),
    Truncated(String),
    None,
}

#[inline]
pub fn evaluate_single_rule_core(header: &[u8], rule: &SignatureRule) -> RuleMatchCore {
    let mut pattern_truncated = false;

    for pat in rule.patterns {
        if header.len() < pat.offset {
            return if pattern_truncated {
                RuleMatchCore::Truncated(rule.format_id)
            } else {
                RuleMatchCore::None
            };
        }

        let available = &header[pat.offset..];
        if available.len() < pat.bytes.len() {
            if available.len() >= 2 || (pat.offset > 0 && !available.is_empty()) {
                let is_trunc = match pat.mask {
                    Some(m) => available
                        .iter()
                        .zip(m)
                        .zip(pat.bytes)
                        .all(|((&b, &mk), &p)| (b & mk) == p),
                    None => pat.bytes.starts_with(available),
                };
                if is_trunc {
                    pattern_truncated = true;
                }
            }
            return if pattern_truncated {
                RuleMatchCore::Truncated(rule.format_id)
            } else {
                RuleMatchCore::None
            };
        } else {
            let is_match = match pat.mask {
                Some(m) => available[..pat.bytes.len()]
                    .iter()
                    .zip(m)
                    .zip(pat.bytes)
                    .all(|((&b, &mk), &p)| (b & mk) == p),
                None => match pat.bytes.len() {
                    2 => {
                        let b = &available[..2];
                        b[0] == pat.bytes[0] && b[1] == pat.bytes[1]
                    }
                    4 => {
                        let b = &available[..4];
                        u32::from_ne_bytes([b[0], b[1], b[2], b[3]])
                            == u32::from_ne_bytes([
                                pat.bytes[0],
                                pat.bytes[1],
                                pat.bytes[2],
                                pat.bytes[3],
                            ])
                    }
                    8 => {
                        let b = &available[..8];
                        u64::from_ne_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
                            == u64::from_ne_bytes([
                                pat.bytes[0],
                                pat.bytes[1],
                                pat.bytes[2],
                                pat.bytes[3],
                                pat.bytes[4],
                                pat.bytes[5],
                                pat.bytes[6],
                                pat.bytes[7],
                            ])
                    }
                    _ => &available[..pat.bytes.len()] == pat.bytes,
                },
            };
            if !is_match {
                return if pattern_truncated {
                    RuleMatchCore::Truncated(rule.format_id)
                } else {
                    RuleMatchCore::None
                };
            }
        }
    }

    if header.len() < rule.min_header_len {
        return if header.len() >= 2 {
            RuleMatchCore::Truncated(rule.format_id)
        } else {
            RuleMatchCore::None
        };
    }

    if let Some(validator) = rule.validator {
        match validator(header) {
            ValidationStatus::Valid => (),
            ValidationStatus::Truncated => return RuleMatchCore::Truncated(rule.format_id),
            ValidationStatus::Invalid => return RuleMatchCore::None,
        }
    }

    RuleMatchCore::Confirmed(DetectionCore {
        format_id: Some(rule.format_id),
        category: rule.category,
        container_id: rule.container_id,
        identification: Identification::Format,
        verification: rule.verification,
        inspection: Inspection::Complete,
        recommended_extension: Some(rule.recommended_ext),
        accepted_extensions: rule.accepted_exts,
        primary_evidence: Some(rule.evidence_code),
        secondary_evidence: None,
        warning: None,
        candidate: None,
    })
}

#[inline]
pub fn evaluate_single_rule(header: &[u8], rule: &SignatureRule) -> RuleMatch {
    match evaluate_single_rule_core(header, rule) {
        RuleMatchCore::Confirmed(core) => RuleMatch::Confirmed(Box::new(
            core.to_report(Default::default(), ExtensionStatus::Undetermined),
        )),
        RuleMatchCore::Truncated(cand) => RuleMatch::Truncated(cand.to_string()),
        RuleMatchCore::None => RuleMatch::None,
    }
}

pub fn evaluate_rules_core(header: &[u8], rules: &[SignatureRule]) -> RuleMatchCore {
    let mut truncated_candidate: Option<&'static str> = None;
    for rule in rules {
        match evaluate_single_rule_core(header, rule) {
            RuleMatchCore::Confirmed(core) => return RuleMatchCore::Confirmed(core),
            RuleMatchCore::Truncated(cand) => {
                if truncated_candidate.is_none() {
                    truncated_candidate = Some(cand);
                }
            }
            RuleMatchCore::None => (),
        }
    }
    truncated_candidate
        .map(RuleMatchCore::Truncated)
        .unwrap_or(RuleMatchCore::None)
}

pub fn evaluate_rules(header: &[u8], rules: &[SignatureRule]) -> RuleMatch {
    let mut truncated_candidate: Option<String> = None;
    for rule in rules {
        match evaluate_single_rule(header, rule) {
            RuleMatch::Confirmed(rep) => return RuleMatch::Confirmed(rep),
            RuleMatch::Truncated(cand) => {
                if truncated_candidate.is_none() {
                    truncated_candidate = Some(cand);
                }
            }
            RuleMatch::None => (),
        }
    }
    truncated_candidate
        .map(RuleMatch::Truncated)
        .unwrap_or(RuleMatch::None)
}

#[inline]
pub(crate) fn validate_min_bytes(header: &[u8], min_len: usize) -> ValidationStatus {
    if header.len() < min_len {
        ValidationStatus::Truncated
    } else {
        ValidationStatus::Valid
    }
}

pub(crate) fn validate_min_4(header: &[u8]) -> ValidationStatus {
    validate_min_bytes(header, 4)
}

pub(crate) fn validate_min_6(header: &[u8]) -> ValidationStatus {
    validate_min_bytes(header, 6)
}

pub(crate) fn validate_binary_not_ascii(
    header: &[u8],
    min_len: usize,
    ascii_check_from: usize,
) -> ValidationStatus {
    if header.len() < min_len {
        return ValidationStatus::Truncated;
    }
    let slice = &header[ascii_check_from..header.len().min(16)];
    if slice
        .iter()
        .all(|b| b.is_ascii_graphic() || matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
    {
        ValidationStatus::Invalid
    } else {
        ValidationStatus::Valid
    }
}

pub(crate) fn validate_binary_6_from_2(header: &[u8]) -> ValidationStatus {
    validate_binary_not_ascii(header, 6, 2)
}

/// Validates 2-byte `MM` 3DS rule while rejecting TIFF BE, BigTIFF BE, and CRW BE headers.
pub(crate) fn validate_3ds_mm(header: &[u8]) -> ValidationStatus {
    match validate_binary_6_from_2(header) {
        ValidationStatus::Valid => {
            if header.starts_with(b"MM\x00*")
                || header.starts_with(b"MM\x00+")
                || header.starts_with(b"MM\x00\x00\x00\x1a")
            {
                ValidationStatus::Invalid
            } else {
                ValidationStatus::Valid
            }
        }
        other => other,
    }
}

pub(crate) fn validate_binary_6_from_3(header: &[u8]) -> ValidationStatus {
    validate_binary_not_ascii(header, 6, 3)
}

pub(crate) fn validate_binary_6_from_4(header: &[u8]) -> ValidationStatus {
    validate_binary_not_ascii(header, 6, 4)
}

pub(crate) fn validate_nmea(header: &[u8]) -> ValidationStatus {
    if header.len() < 7 {
        return ValidationStatus::Truncated;
    }
    if header[3..6].iter().all(|b| b.is_ascii_uppercase()) && header[6] == b',' {
        ValidationStatus::Valid
    } else {
        ValidationStatus::Invalid
    }
}

pub(crate) fn validate_kml_open(header: &[u8]) -> ValidationStatus {
    if header.len() < 5 {
        return ValidationStatus::Truncated;
    }
    if matches!(header[4], b' ' | b'>' | b'\t' | b'\r' | b'\n') {
        ValidationStatus::Valid
    } else {
        ValidationStatus::Invalid
    }
}

pub(crate) fn validate_gerber(header: &[u8]) -> ValidationStatus {
    if header.len() < 6 {
        return ValidationStatus::Truncated;
    }
    let slice = &header[3..header.len().min(32)];
    let is_gerber_fs = (header[3] == b'L' || header[3] == b'T') && slice.contains(&b'*');
    if is_gerber_fs || validate_binary_not_ascii(header, 6, 3) == ValidationStatus::Valid {
        ValidationStatus::Valid
    } else {
        ValidationStatus::Invalid
    }
}

pub(crate) fn validate_xbm(header: &[u8]) -> ValidationStatus {
    if header.len() < 16 && !header.contains(&b'\n') {
        return ValidationStatus::Truncated;
    }
    if header
        .windows(6)
        .any(|w| w == b"_width" || w == b"_bits[" || w == b"_bits ")
        || header.windows(7).any(|w| w == b"_height")
    {
        ValidationStatus::Valid
    } else {
        ValidationStatus::Invalid
    }
}

pub(crate) fn validate_ihex(header: &[u8]) -> ValidationStatus {
    if header.len() < 11 {
        return ValidationStatus::Truncated;
    }
    if header[1..11].iter().all(|b| b.is_ascii_hexdigit()) {
        ValidationStatus::Valid
    } else {
        ValidationStatus::Invalid
    }
}

pub(crate) fn validate_smk(header: &[u8]) -> ValidationStatus {
    if header.len() < 4 {
        return ValidationStatus::Truncated;
    }
    if header[3] == b'2' || header[3] == b'4' {
        ValidationStatus::Valid
    } else {
        ValidationStatus::Invalid
    }
}

pub(crate) fn validate_sp3(header: &[u8]) -> ValidationStatus {
    if header.len() < 7 {
        return ValidationStatus::Truncated;
    }
    if header[3..7].iter().all(|b| b.is_ascii_digit()) {
        ValidationStatus::Valid
    } else {
        ValidationStatus::Invalid
    }
}

pub(crate) fn validate_eot(header: &[u8]) -> ValidationStatus {
    validate_binary_not_ascii(header, 16, 0)
}

pub(crate) fn validate_der(header: &[u8]) -> ValidationStatus {
    if header.len() < 4 {
        return ValidationStatus::Truncated;
    }
    let len = u16::from_be_bytes([header[2], header[3]]);
    if len > 0 {
        ValidationStatus::Valid
    } else {
        ValidationStatus::Invalid
    }
}

pub(crate) fn validate_z_compress(header: &[u8]) -> ValidationStatus {
    if header.len() < 4 {
        return ValidationStatus::Truncated;
    }
    let flags = header[2];
    if (flags & 0x60) == 0 && (9..=16).contains(&(flags & 0x1F)) {
        ValidationStatus::Valid
    } else {
        ValidationStatus::Invalid
    }
}

pub(crate) fn validate_sgi(header: &[u8]) -> ValidationStatus {
    if header.len() < 6 {
        return ValidationStatus::Truncated;
    }
    if (header[2] == 0 || header[2] == 1) && (header[3] == 1 || header[3] == 2) {
        ValidationStatus::Valid
    } else {
        ValidationStatus::Invalid
    }
}

pub(crate) fn validate_ac3(header: &[u8]) -> ValidationStatus {
    if header.len() < 4 {
        return ValidationStatus::Truncated;
    }
    // E-AC-3 uses bitstream id (bsid = header[5] >> 3) in 11..=16; yield to the eac3 rule.
    if header.len() >= 6 && (11..=16).contains(&(header[5] >> 3)) {
        ValidationStatus::Invalid
    } else {
        ValidationStatus::Valid
    }
}

pub(crate) fn validate_eac3(header: &[u8]) -> ValidationStatus {
    if header.len() < 6 {
        return ValidationStatus::Invalid;
    }
    if (11..=16).contains(&(header[5] >> 3)) {
        ValidationStatus::Valid
    } else {
        ValidationStatus::Invalid
    }
}

fn skip_netpbm_ws_and_comments(header: &[u8], mut i: usize) -> usize {
    while i < header.len() {
        let b = header[i];
        if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
            i += 1;
        } else if b == b'#' {
            while i < header.len() && header[i] != b'\n' {
                i += 1;
            }
        } else {
            break;
        }
    }
    i
}

pub(crate) fn validate_netpbm_binary(header: &[u8]) -> ValidationStatus {
    if header.len() < 3 {
        return ValidationStatus::Truncated;
    }
    if !matches!(header[2], b'\n' | b'\r' | b' ' | b'\t') {
        return ValidationStatus::Invalid;
    }
    let idx = skip_netpbm_ws_and_comments(header, 3);
    if idx >= header.len() || header[idx].is_ascii_digit() {
        ValidationStatus::Valid
    } else {
        ValidationStatus::Invalid
    }
}

pub(crate) fn validate_netpbm_ascii(header: &[u8]) -> ValidationStatus {
    if header.len() < 6 {
        return ValidationStatus::Truncated;
    }
    if !matches!(header[2], b'\n' | b'\r' | b' ' | b'\t') {
        return ValidationStatus::Invalid;
    }
    let i1 = skip_netpbm_ws_and_comments(header, 3);
    let mut j1 = i1;
    while j1 < header.len() && header[j1].is_ascii_digit() {
        j1 += 1;
    }
    if j1 == i1 || j1 >= header.len() || !matches!(header[j1], b' ' | b'\t' | b'\r' | b'\n' | b'#')
    {
        return ValidationStatus::Invalid;
    }
    let i2 = skip_netpbm_ws_and_comments(header, j1);
    let mut j2 = i2;
    while j2 < header.len() && header[j2].is_ascii_digit() {
        j2 += 1;
    }
    if j2 > i2 && (j2 == header.len() || matches!(header[j2], b' ' | b'\t' | b'\r' | b'\n' | b'#'))
    {
        ValidationStatus::Valid
    } else {
        ValidationStatus::Invalid
    }
}

pub(crate) fn validate_cpg(header: &[u8]) -> ValidationStatus {
    if header.len() < 5 {
        return ValidationStatus::Truncated;
    }
    // ESRI .cpg files contain only a short charset identifier (e.g., "UTF-8\n").
    if header.len() <= 32
        && header[5..]
            .iter()
            .all(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
    {
        ValidationStatus::Valid
    } else {
        ValidationStatus::Invalid
    }
}

pub(crate) fn validate_fbx_ascii(header: &[u8]) -> ValidationStatus {
    if header.len() < 16 {
        return ValidationStatus::Truncated;
    }
    // Standard ASCII FBX begins with "; FBX <digit>..." (e.g. "; FBX 7.4.0 project file")
    if header[6].is_ascii_digit() {
        ValidationStatus::Valid
    } else {
        ValidationStatus::Invalid
    }
}

/// Validates MS-ONESTORE `guidFileFormat` at offset 32..48 ({109ADD3F-911B-49F5-A5D0-1791EDC8AED8}).
pub(crate) fn validate_onenote(header: &[u8]) -> ValidationStatus {
    const ONESTORE_FORMAT_GUID: [u8; 16] = [
        0x3F, 0xDD, 0x9A, 0x10, 0x1B, 0x91, 0xF5, 0x49, 0xA5, 0xD0, 0x17, 0x91, 0xED, 0xC8, 0xAE,
        0xD8,
    ];
    if header.len() < 48 {
        return ValidationStatus::Truncated;
    }
    if header[32..48] == ONESTORE_FORMAT_GUID {
        ValidationStatus::Valid
    } else {
        ValidationStatus::Invalid
    }
}

/// Validates Aseprite 128-byte sprite header (magic 0xA5E0 at offset 4..6).
pub(crate) fn validate_aseprite(header: &[u8]) -> ValidationStatus {
    if header.len() < 128 {
        return ValidationStatus::Truncated;
    }
    let file_size = u32::from_le_bytes([header[0], header[1], header[2], header[3]]);
    let frames = u16::from_le_bytes([header[6], header[7]]);
    let width = u16::from_le_bytes([header[8], header[9]]);
    let height = u16::from_le_bytes([header[10], header[11]]);
    let color_depth = u16::from_le_bytes([header[12], header[13]]);
    let reserved_tail_zero = header[120..128] == [0u8; 8];
    if file_size >= 128
        && frames >= 1
        && width >= 1
        && height >= 1
        && matches!(color_depth, 8 | 16 | 32)
        && reserved_tail_zero
    {
        ValidationStatus::Valid
    } else {
        ValidationStatus::Invalid
    }
}

/// Validates Google Draco 3D mesh bitstream header (`DRACO` + version + encoder fields).
pub(crate) fn validate_draco(header: &[u8]) -> ValidationStatus {
    if header.len() < 10 {
        return ValidationStatus::Truncated;
    }
    let major = header[5];
    let minor = header[6];
    let encoder_type = header[7];
    let encoder_method = header[8];
    if (1..=3).contains(&major) && minor <= 10 && encoder_type <= 1 && encoder_method <= 2 {
        ValidationStatus::Valid
    } else {
        ValidationStatus::Invalid
    }
}

/// Validates Real SID (`RSID`) header version (2..=4) and data offset (0x007C).
pub(crate) fn validate_rsid(header: &[u8]) -> ValidationStatus {
    if header.len() < 8 {
        return ValidationStatus::Truncated;
    }
    let version = u16::from_be_bytes([header[4], header[5]]);
    let data_offset = u16::from_be_bytes([header[6], header[7]]);
    if (2..=4).contains(&version) && data_offset == 0x007C {
        ValidationStatus::Valid
    } else {
        ValidationStatus::Invalid
    }
}
