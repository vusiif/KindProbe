use crate::detectors::rules::engine::has_non_ascii_text_byte;
use crate::model::{DetectionCore, Identification, Inspection, Verification};

const fn make_modern_core(
    format_id: &'static str,
    category: &'static str,
    container_id: Option<&'static str>,
    verification: Verification,
    primary_evidence: &'static str,
) -> DetectionCore {
    DetectionCore {
        format_id: Some(format_id),
        category,
        container_id,
        identification: Identification::Format,
        verification,
        inspection: Inspection::Complete,
        primary_evidence: Some(primary_evidence),
        secondary_evidence: None,
        warning: None,
        candidate: None,
    }
}

pub(super) fn probe_gguf_core(header: &[u8]) -> Option<DetectionCore> {
    if header.len() >= 8 && header.starts_with(b"GGUF") {
        let ver = u32::from_le_bytes([header[4], header[5], header[6], header[7]]);
        if (1..=3).contains(&ver) {
            return Some(make_modern_core(
                "gguf",
                "model",
                None,
                Verification::Structure,
                "sig.gguf.header",
            ));
        }
    }
    None
}

pub(super) fn probe_appimage_core(header: &[u8]) -> Option<DetectionCore> {
    if header.len() >= 12 && header.starts_with(b"\x7FELF") && &header[8..11] == b"AI\x02" {
        return Some(make_modern_core(
            "appimage",
            "package",
            Some("elf"),
            Verification::Structure,
            "sig.appimage.elf",
        ));
    }
    None
}

pub(super) fn probe_modern_binary_core(header: &[u8]) -> Option<DetectionCore> {
    if let Some(core) = probe_gguf_core(header) {
        return Some(core);
    }

    if header.len() >= 12 && header.starts_with(b"!BDN") {
        return Some(make_modern_core(
            "pst",
            "email",
            None,
            Verification::Signature,
            "sig.pst.header",
        ));
    }

    if header.len() >= 12 && header.starts_with(b"fig-kiwi") {
        return Some(make_modern_core(
            "figma",
            "design",
            None,
            Verification::Signature,
            "sig.figma.header",
        ));
    }

    if header.len() >= 24
        && (header.starts_with(b"\x30\x82") || header.starts_with(b"\x30\x80"))
        && header[..header.len().min(64)]
            .windows(3)
            .any(|w| w == b"\x02\x01\x03")
        && header[..header.len().min(64)]
            .windows(11)
            .any(|w| w == b"\x06\x09\x2A\x86\x48\x86\xF7\x0D\x01\x07\x01")
    {
        return Some(make_modern_core(
            "pfx",
            "crypto",
            None,
            Verification::Structure,
            "sig.pfx.asn1",
        ));
    }

    if header.len() >= 8
        && (header.starts_with(b"MAM\x04")
            || (&header[4..8] == b"SCCA"
                && has_non_ascii_text_byte(&header[..header.len().min(16)])))
    {
        return Some(make_modern_core(
            "pf",
            "system",
            None,
            Verification::Signature,
            "sig.pf.header",
        ));
    }

    if header.len() >= 8
        && &header[4..8] == b"TFL3"
        && has_non_ascii_text_byte(&header[..header.len().min(16)])
    {
        return Some(make_modern_core(
            "tflite",
            "model",
            None,
            Verification::Signature,
            "sig.tflite.header",
        ));
    }

    if header.len() >= 20 && header[8] == b'{' {
        let meta_len = u64::from_le_bytes([
            header[0], header[1], header[2], header[3], header[4], header[5], header[6], header[7],
        ]);
        if (2..=100_000_000).contains(&meta_len) {
            let check_end = header.len().min(8usize.saturating_add(meta_len as usize));
            let json_slice = &header[8..check_end];
            if json_slice.windows(7).any(|w| w == b"\"dtype\"")
                || json_slice.windows(14).any(|w| w == b"\"__metadata__\"")
                || json_slice.windows(7).any(|w| w == b"\"shape\"")
            {
                return Some(make_modern_core(
                    "safetensors",
                    "model",
                    None,
                    Verification::Structure,
                    "sig.safetensors.header",
                ));
            }
        }
    }

    if header.len() >= 20
        && header.starts_with(
            b"\x4C\x00\x00\x00\x01\x14\x02\x00\x00\x00\x00\x00\xC0\x00\x00\x00\x00\x00\x00\x46",
        )
    {
        return Some(make_modern_core(
            "lnk",
            "system",
            None,
            Verification::Structure,
            "sig.lnk.clsid",
        ));
    }

    if header.len() >= 16
        && header.starts_with(b"\x06\x0E\x2B\x34\x02\x05\x01\x01\x0D\x01\x02\x01\x01\x02")
    {
        return Some(make_modern_core(
            "mxf",
            "video",
            None,
            Verification::Structure,
            "sig.mxf.partition",
        ));
    }

    if let Some(core) = probe_appimage_core(header) {
        return Some(core);
    }

    if header.len() >= 16 && header.starts_with(b"FUJIFILMCCD-RAW ") {
        return Some(make_modern_core(
            "raf",
            "image",
            None,
            Verification::Signature,
            "sig.raf.header",
        ));
    }

    if header.len() >= 12 && (header.starts_with(b"II*\x00") || header.starts_with(b"MM\x00*")) {
        if &header[8..10] == b"CR" {
            return Some(make_modern_core(
                "cr2",
                "image",
                None,
                Verification::Structure,
                "sig.cr2.header",
            ));
        }
        let scan = &header[..header.len().min(4096)];
        if scan.windows(17).any(|w| w == b"NIKON CORPORATION") {
            return Some(make_modern_core(
                "nef",
                "image",
                None,
                Verification::Structure,
                "sig.nef.tiff",
            ));
        }
        if scan.windows(4).any(|w| w == b"SONY")
            && (scan.windows(5).any(|w| w == b"ILCE-")
                || scan.windows(4).any(|w| w == b"DSC-")
                || scan.windows(4).any(|w| w == b"SLT-"))
        {
            return Some(make_modern_core(
                "arw",
                "image",
                None,
                Verification::Structure,
                "sig.arw.tiff",
            ));
        }
        if scan.windows(5).any(|w| w == b"Adobe") && scan.windows(3).any(|w| w == b"DNG") {
            return Some(make_modern_core(
                "dng",
                "image",
                None,
                Verification::Structure,
                "sig.dng.tiff",
            ));
        }
    }

    if header.len() >= 16 && header[0] == 0x08 && (1..=20).contains(&header[1]) {
        let scan = &header[..header.len().min(4096)];
        if scan.windows(4).any(|w| w == b"onnx")
            || scan.windows(7).any(|w| w == b"pytorch")
            || scan.windows(7).any(|w| w == b"tf2onnx")
            || scan.windows(10).any(|w| w == b"keras2onnx")
        {
            return Some(make_modern_core(
                "onnx",
                "model",
                None,
                Verification::Structure,
                "sig.onnx.protobuf",
            ));
        }
    }

    if header.len() >= 10 && header.starts_with(b"\x93NUMPY") && (1..=3).contains(&header[6]) {
        return Some(make_modern_core(
            "npy",
            "scientific",
            None,
            Verification::Structure,
            "sig.npy.header",
        ));
    }

    if header.len() >= 26
        && &header[0..4] == b"\x04\x00\x00\x00"
        && &header[16..26] == b"{\"files\":{"
    {
        return Some(make_modern_core(
            "asar",
            "archive",
            None,
            Verification::Structure,
            "sig.asar.header",
        ));
    }

    if header.len() >= 262 && &header[257..262] == b"ustar" {
        let name_end = header[..100].iter().position(|&b| b == 0).unwrap_or(100);
        if header[..name_end].ends_with(b".ovf") {
            return Some(make_modern_core(
                "ova",
                "virtualization",
                Some("tar"),
                Verification::Structure,
                "sig.ova.ovf",
            ));
        }
    }

    None
}
