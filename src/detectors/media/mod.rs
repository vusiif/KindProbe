pub mod matroska;
pub mod mp3;
pub mod mp4;
pub mod riff;

use crate::model::DetectionCore;
#[cfg(feature = "report")]
use crate::model::DetectionReport;
use matroska::{probe_matroska_core, MatroskaMatchCore};
#[cfg(feature = "report")]
use matroska::{probe_matroska, MatroskaMatch};
use mp3::{probe_mp3_core, Mp3MatchCore};
#[cfg(feature = "report")]
use mp3::{probe_mp3, Mp3Match};
use mp4::{probe_mp4_core, Mp4MatchCore};
#[cfg(feature = "report")]
use mp4::{probe_mp4, Mp4Match};
use riff::{probe_riff_core, RiffMatchCore};
#[cfg(feature = "report")]
use riff::{probe_riff, RiffMatch};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MediaMatchCore {
    Confirmed(DetectionCore),
    Truncated(&'static str),
    None,
}

#[cfg(feature = "report")]
pub enum MediaMatch {
    Confirmed(Box<DetectionReport>),
    Truncated(String),
    None,
}

/// Probes media signatures returning zero-allocation DetectionCore.
pub fn probe_media_signatures_core(header: &[u8]) -> MediaMatchCore {
    // 1. MP4 / MOV (ISO-BMFF)
    match probe_mp4_core(header) {
        Mp4MatchCore::Confirmed(c) => return MediaMatchCore::Confirmed(c),
        Mp4MatchCore::Truncated(fmt) => return MediaMatchCore::Truncated(fmt),
        Mp4MatchCore::None => (),
    }

    // 2. WebM / MKV (EBML)
    match probe_matroska_core(header) {
        MatroskaMatchCore::Confirmed(c) => return MediaMatchCore::Confirmed(c),
        MatroskaMatchCore::Truncated(fmt) => return MediaMatchCore::Truncated(fmt),
        MatroskaMatchCore::None => (),
    }

    // 3. RIFF (WAV, WebP, AVI)
    match probe_riff_core(header) {
        RiffMatchCore::Confirmed(c) => return MediaMatchCore::Confirmed(c),
        RiffMatchCore::Truncated(fmt) => return MediaMatchCore::Truncated(fmt),
        RiffMatchCore::None => (),
    }

    // 4. MP3 (ID3v2 & frame sync)
    match probe_mp3_core(header) {
        Mp3MatchCore::Confirmed(c) => return MediaMatchCore::Confirmed(c),
        Mp3MatchCore::Truncated(fmt) => return MediaMatchCore::Truncated(fmt),
        Mp3MatchCore::None => (),
    }

    // 5. FLAC Audio
    if header.starts_with(b"fLaC") {
        if header.len() < 8 {
            return MediaMatchCore::Truncated("flac");
        }
        if (header[4] & 0x7F) == 0 {
            return MediaMatchCore::Confirmed(DetectionCore {
                format_id: Some("flac"),
                category: "audio",
                container_id: None,
                identification: crate::model::Identification::Format,
                verification: crate::model::Verification::Structure,
                inspection: crate::model::Inspection::Complete,
                recommended_extension: Some("flac"),
                accepted_extensions: &["flac"],
                primary_evidence: Some("sig.flac.magic"),
                secondary_evidence: None,
                warning: None,
                candidate: None,
            });
        }
    }

    MediaMatchCore::None
}

/// Probes media container and codec signatures (MP4, MOV, WebM, MKV, WAV, WebP, AVI, MP3).
#[cfg(feature = "report")]
pub fn probe_media_signatures(header: &[u8]) -> MediaMatch {
    // 1. MP4 / MOV (ISO-BMFF)
    match probe_mp4(header) {
        Mp4Match::Confirmed(rep) => return MediaMatch::Confirmed(rep),
        Mp4Match::Truncated(fmt) => return MediaMatch::Truncated(fmt),
        Mp4Match::None => (),
    }

    // 2. WebM / MKV (EBML)
    match probe_matroska(header) {
        MatroskaMatch::Confirmed(rep) => return MediaMatch::Confirmed(rep),
        MatroskaMatch::Truncated(fmt) => return MediaMatch::Truncated(fmt),
        MatroskaMatch::None => (),
    }

    // 3. RIFF (WAV, WebP, AVI)
    match probe_riff(header) {
        RiffMatch::Confirmed(rep) => return MediaMatch::Confirmed(rep),
        RiffMatch::Truncated(fmt) => return MediaMatch::Truncated(fmt),
        RiffMatch::None => (),
    }

    // 4. MP3 (ID3v2 & frame sync)
    match probe_mp3(header) {
        Mp3Match::Confirmed(rep) => return MediaMatch::Confirmed(rep),
        Mp3Match::Truncated(fmt) => return MediaMatch::Truncated(fmt),
        Mp3Match::None => (),
    }

    MediaMatch::None
}
