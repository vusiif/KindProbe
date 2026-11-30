use crate::detectors::rules::types::{MagicPattern, SignatureRule};
use crate::model::Verification;

pub static CRYPTOGRAPHIC_TOKENS_AND_SECURITY_RULES: &[SignatureRule] = &[
    SignatureRule {
        format_id: "clamav_cvd",
        category: "security",
        container_id: None,
        patterns: &[MagicPattern::new(0, b"ClamAV-VDB:")],
        min_header_len: 11,
        priority: 50,
        evidence_code: "rule.clamav_cvd.magic",
        verification: Verification::Signature,
        validator: None,
    },
    SignatureRule {
        format_id: "tpm2_key",
        category: "crypto",
        container_id: None,
        patterns: &[MagicPattern::new(0, b"TPM2_KEY")],
        min_header_len: 8,
        priority: 50,
        evidence_code: "rule.tpm2_key.magic",
        verification: Verification::Signature,
        validator: None,
    },
    SignatureRule {
        format_id: "yubikey_oath",
        category: "crypto",
        container_id: None,
        patterns: &[MagicPattern::new(0, b"YUBICO_OATH_V1")],
        min_header_len: 14,
        priority: 50,
        evidence_code: "rule.yubikey_oath.magic",
        verification: Verification::Signature,
        validator: None,
    },
    SignatureRule {
        format_id: "android_adb_backup",
        category: "archive",
        container_id: None,
        patterns: &[MagicPattern::new(0, b"ANDROID BACKUP\n")],
        min_header_len: 15,
        priority: 50,
        evidence_code: "rule.android_adb_backup.magic",
        verification: Verification::Signature,
        validator: None,
    },
];
