mod devops_and_idl;
mod idl_and_diagrams;
mod infra_and_langs;
mod infra_configs;
mod pre_token;
mod specialized_and_styles;
mod specialized_extra;
mod token_scan;

use std::ops::Deref;

use crate::model::{
    DetectionCore, DetectionReport, ExtensionStatus, Identification, Inspection, Verification,
};

#[inline(always)]
const fn bigram_bit(b0: u8, b1: u8) -> usize {
    (((b0 as u32).wrapping_mul(0x9E37_79B1) ^ (b1 as u32).wrapping_mul(0x85EB_CA77)) >> 21) as usize
}

/// Single-pass 2048-bit bigram + 128-bit ASCII bitmask index over a clamped <= 4 KiB text window.
/// Guarantees zero false negatives: every literal substring present in `text` has all of its
/// adjacent byte bigrams set, allowing non-matching `contains()` calls to reject in O(1).
pub(super) struct WindowView<'a> {
    text: &'a str,
    ascii_mask: u128,
    bigrams: [u64; 32],
}

impl<'a> WindowView<'a> {
    #[inline]
    pub(super) fn new(text: &'a str) -> Self {
        let bytes = text.as_bytes();
        let mut ascii_mask = 0u128;
        let mut bigrams = [0u64; 32];

        if let Some(&first) = bytes.first() {
            if first < 128 {
                ascii_mask |= 1u128 << first;
            }
            let mut prev = first;
            for &b in &bytes[1..] {
                if b < 128 {
                    ascii_mask |= 1u128 << b;
                }
                let bit = bigram_bit(prev, b);
                bigrams[bit >> 6] |= 1u64 << (bit & 63);
                prev = b;
            }
        }

        Self {
            text,
            ascii_mask,
            bigrams,
        }
    }

    #[inline(always)]
    fn has_bigram(&self, b0: u8, b1: u8) -> bool {
        let bit = bigram_bit(b0, b1);
        (self.bigrams[bit >> 6] & (1u64 << (bit & 63))) != 0
    }

    #[inline(always)]
    pub(super) fn contains<N: FastNeedle>(&self, needle: N) -> bool {
        needle.matches_in(self)
    }
}

impl Deref for WindowView<'_> {
    type Target = str;

    #[inline(always)]
    fn deref(&self) -> &Self::Target {
        self.text
    }
}

pub(super) trait FastNeedle {
    fn matches_in(self, view: &WindowView<'_>) -> bool;
}

impl FastNeedle for &str {
    #[inline(always)]
    fn matches_in(self, view: &WindowView<'_>) -> bool {
        let nb = self.as_bytes();
        let len = nb.len();
        if len >= 2 {
            if !view.has_bigram(nb[0], nb[1]) {
                return false;
            }
            if len >= 3 && !view.has_bigram(nb[len - 2], nb[len - 1]) {
                return false;
            }
            if len >= 5 && !view.has_bigram(nb[len / 2 - 1], nb[len / 2]) {
                return false;
            }
            if len >= 8 && !view.has_bigram(nb[2], nb[3]) {
                return false;
            }
        } else if len == 1 {
            let b = nb[0];
            if b < 128 {
                return (view.ascii_mask & (1u128 << b)) != 0;
            }
        }
        view.text.contains(self)
    }
}

impl FastNeedle for &&str {
    #[inline(always)]
    fn matches_in(self, view: &WindowView<'_>) -> bool {
        (*self).matches_in(view)
    }
}

impl FastNeedle for char {
    #[inline(always)]
    fn matches_in(self, view: &WindowView<'_>) -> bool {
        let code = self as u32;
        if code < 128 {
            return (view.ascii_mask & (1u128 << code)) != 0;
        }
        view.text.contains(self)
    }
}

fn clamp_window(text: &str) -> &str {
    if text.len() > 4096 {
        let mut end = 4096;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        &text[..end]
    } else {
        text
    }
}

/// High-performance source code and script probe returning zero-allocation DetectionCore.
pub fn probe_source_code_core(text: &str) -> Option<DetectionCore> {
    let window_str = clamp_window(text);
    let w_bytes = window_str.as_bytes();
    let window = WindowView::new(window_str);

    pre_token::probe_shebang_and_pretoken(text, &window, w_bytes)
        .or_else(|| token_scan::probe_token_scan(&window))
        .or_else(|| devops_and_idl::probe_devops_and_idl(&window, w_bytes))
        .or_else(|| infra_and_langs::probe_infra_and_langs(&window, w_bytes))
        .or_else(|| specialized_and_styles::probe_specialized_and_styles(&window, w_bytes))
}

/// Probes source code returning an owned DetectionReport.
pub fn probe_source_code(text: &str) -> Option<DetectionReport> {
    probe_source_code_core(text)
        .map(|core| core.to_report(Default::default(), ExtensionStatus::Undetermined))
}

pub(super) fn make_source_core(
    fid: &'static str,
    exts: &'static [&'static str],
    evidence: &'static str,
    ver: Verification,
) -> DetectionCore {
    DetectionCore {
        format_id: Some(fid),
        category: "text",
        container_id: None,
        identification: Identification::Format,
        verification: ver,
        inspection: Inspection::Complete,
        recommended_extension: Some(exts[0]),
        accepted_extensions: exts,
        primary_evidence: Some(evidence),
        secondary_evidence: None,
        warning: None,
        candidate: None,
    }
}
