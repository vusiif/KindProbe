use std::io::{Read, Seek, SeekFrom};

use crate::budget::BudgetReader;
use crate::model::DetectError;

use super::{
    compute_ratio_permille, EncodingDetail, FactsOutcome, ImageEncoding, ImageEncodingFacts,
    RecompressibilityHint,
};

const MAX_JPEG_SEGMENTS: usize = 64;
const MAX_JPEG_FF_RUN: usize = 64;
const JPEG_SCAN_BUF_SIZE: usize = 512;
const MAX_TIFF_IFD_ENTRIES: usize = 128;

fn read_up_to<R: Read + Seek>(
    reader: &mut BudgetReader<R>,
    buf: &mut [u8],
) -> Result<usize, DetectError> {
    let mut filled = 0;
    while filled < buf.len() {
        match reader.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) => {
                if reader.is_budget_exceeded() {
                    break;
                }
                return Err(DetectError::Io(e));
            }
        }
    }
    Ok(filled)
}

struct JpegScanner<'a, R> {
    reader: &'a mut BudgetReader<R>,
    buf: [u8; JPEG_SCAN_BUF_SIZE],
    pos: usize,
    len: usize,
}

impl<'a, R: Read + Seek> JpegScanner<'a, R> {
    fn new(reader: &'a mut BudgetReader<R>) -> Self {
        Self {
            reader,
            buf: [0u8; JPEG_SCAN_BUF_SIZE],
            pos: 0,
            len: 0,
        }
    }

    fn next_byte(&mut self) -> Option<u8> {
        if self.pos >= self.len {
            let n = self.reader.read(&mut self.buf).ok()?;
            if n == 0 {
                return None;
            }
            self.pos = 0;
            self.len = n;
        }
        let b = self.buf[self.pos];
        self.pos += 1;
        Some(b)
    }

    fn read_exact(&mut self, out: &mut [u8]) -> bool {
        let mut written = 0;
        while written < out.len() {
            let avail = self.len - self.pos;
            if avail > 0 {
                let take = (out.len() - written).min(avail);
                out[written..written + take].copy_from_slice(&self.buf[self.pos..self.pos + take]);
                self.pos += take;
                written += take;
            } else {
                let n = match self.reader.read(&mut self.buf) {
                    Ok(0) | Err(_) => return false,
                    Ok(n) => n,
                };
                self.pos = 0;
                self.len = n;
            }
        }
        true
    }

    fn skip(&mut self, count: usize) -> bool {
        let avail = self.len - self.pos;
        if count <= avail {
            self.pos += count;
            true
        } else {
            let rem = count - avail;
            self.pos = 0;
            self.len = 0;
            self.reader.seek(SeekFrom::Current(rem as i64)).is_ok()
        }
    }
}

fn calc_pixel_bytes(width: Option<u32>, height: Option<u32>, bpp: Option<u16>) -> Option<u64> {
    let w = u64::from(width?);
    let h = u64::from(height?);
    let b = u64::from(bpp?);
    if w == 0 || h == 0 || b == 0 {
        return None;
    }
    let total_bits = w.checked_mul(h)?.checked_mul(b)?;
    Some(total_bits.div_ceil(8))
}

struct ImageSummary {
    width: Option<u32>,
    height: Option<u32>,
    bits_per_pixel: Option<u16>,
    components: Option<u8>,
    encoding: ImageEncoding,
    is_arithmetic_coded: Option<bool>,
}

fn finish_image(
    summary: ImageSummary,
    file_size: Option<u64>,
    hint: RecompressibilityHint,
) -> FactsOutcome {
    let uncompressed_pixel_bytes =
        calc_pixel_bytes(summary.width, summary.height, summary.bits_per_pixel);
    let pixel_ratio_permille = match (file_size, uncompressed_pixel_bytes) {
        (Some(f), Some(raw)) => compute_ratio_permille(f, raw),
        _ => None,
    };
    FactsOutcome::Complete {
        hint,
        detail: EncodingDetail::Image(ImageEncodingFacts {
            width: summary.width,
            height: summary.height,
            bits_per_pixel: summary.bits_per_pixel,
            components: summary.components,
            encoding: summary.encoding,
            is_arithmetic_coded: summary.is_arithmetic_coded,
            uncompressed_pixel_bytes,
            pixel_ratio_permille,
        }),
    }
}

fn inspect_bmp(head: &[u8], file_size: Option<u64>) -> FactsOutcome {
    if head.len() < 26 {
        return FactsOutcome::Limited {
            hint: RecompressibilityHint::Unknown,
            detail: None,
        };
    }
    let dib_size = u32::from_le_bytes([head[14], head[15], head[16], head[17]]);
    if dib_size == 12 {
        let w = u32::from(u16::from_le_bytes([head[18], head[19]]));
        let h = u32::from(u16::from_le_bytes([head[20], head[21]]));
        let bpp = u16::from_le_bytes([head[24], head[25]]);
        return finish_image(
            ImageSummary {
                width: Some(w),
                height: Some(h),
                bits_per_pixel: Some(bpp),
                components: None,
                encoding: ImageEncoding::Uncompressed,
                is_arithmetic_coded: None,
            },
            file_size,
            RecompressibilityHint::HighGeneric,
        );
    }
    if head.len() < 34 {
        return FactsOutcome::Limited {
            hint: RecompressibilityHint::Unknown,
            detail: None,
        };
    }
    let w = i32::from_le_bytes([head[18], head[19], head[20], head[21]]).unsigned_abs();
    let h = i32::from_le_bytes([head[22], head[23], head[24], head[25]]).unsigned_abs();
    let bpp = u16::from_le_bytes([head[28], head[29]]);
    let comp = u32::from_le_bytes([head[30], head[31], head[32], head[33]]);
    let (encoding, hint) = match comp {
        0 | 3 | 6 => (
            ImageEncoding::Uncompressed,
            RecompressibilityHint::HighGeneric,
        ),
        1 | 2 | 12 | 13 => (ImageEncoding::Rle, RecompressibilityHint::MediumGeneric),
        4 => (
            ImageEncoding::JpegOther,
            RecompressibilityHint::JpegRecompressible,
        ),
        5 => (
            ImageEncoding::Deflate,
            RecompressibilityHint::DeflateRecompressible,
        ),
        _ => (ImageEncoding::Other, RecompressibilityHint::Unknown),
    };
    finish_image(
        ImageSummary {
            width: Some(w),
            height: Some(h),
            bits_per_pixel: (bpp > 0).then_some(bpp),
            components: None,
            encoding,
            is_arithmetic_coded: None,
        },
        file_size,
        hint,
    )
}

fn inspect_tga(head: &[u8], file_size: Option<u64>) -> FactsOutcome {
    if head.len() < 18 {
        return FactsOutcome::Limited {
            hint: RecompressibilityHint::Unknown,
            detail: None,
        };
    }
    let image_type = head[2];
    let w = u32::from(u16::from_le_bytes([head[12], head[13]]));
    let h = u32::from(u16::from_le_bytes([head[14], head[15]]));
    let bpp = u16::from(head[16]);
    let (encoding, hint) = match image_type {
        1..=3 => (
            ImageEncoding::Uncompressed,
            RecompressibilityHint::HighGeneric,
        ),
        9..=11 => (ImageEncoding::Rle, RecompressibilityHint::MediumGeneric),
        _ => (ImageEncoding::Other, RecompressibilityHint::Unknown),
    };
    finish_image(
        ImageSummary {
            width: Some(w),
            height: Some(h),
            bits_per_pixel: Some(bpp),
            components: None,
            encoding,
            is_arithmetic_coded: None,
        },
        file_size,
        hint,
    )
}

fn inspect_png(head: &[u8], file_size: Option<u64>) -> FactsOutcome {
    if head.len() < 29 || &head[12..16] != b"IHDR" {
        return finish_image(
            ImageSummary {
                width: None,
                height: None,
                bits_per_pixel: None,
                components: None,
                encoding: ImageEncoding::Deflate,
                is_arithmetic_coded: None,
            },
            file_size,
            RecompressibilityHint::DeflateRecompressible,
        );
    }
    let w = u32::from_be_bytes([head[16], head[17], head[18], head[19]]);
    let h = u32::from_be_bytes([head[20], head[21], head[22], head[23]]);
    let bit_depth = head[24];
    let color_type = head[25];
    let components = match color_type {
        0 => Some(1u8), // Grayscale
        2 => Some(3u8), // RGB
        3 => Some(1u8), // Indexed palette
        4 => Some(2u8), // Grayscale + Alpha
        6 => Some(4u8), // RGBA
        _ => None,
    };
    let bpp = components.map(|c| u16::from(bit_depth).saturating_mul(u16::from(c)));
    finish_image(
        ImageSummary {
            width: Some(w),
            height: Some(h),
            bits_per_pixel: bpp,
            components,
            encoding: ImageEncoding::Deflate,
            is_arithmetic_coded: None,
        },
        file_size,
        RecompressibilityHint::DeflateRecompressible,
    )
}

fn inspect_gif(head: &[u8], file_size: Option<u64>) -> FactsOutcome {
    let (w, h) = if head.len() >= 10 {
        let width = u32::from(u16::from_le_bytes([head[6], head[7]]));
        let height = u32::from(u16::from_le_bytes([head[8], head[9]]));
        ((width > 0).then_some(width), (height > 0).then_some(height))
    } else {
        (None, None)
    };
    finish_image(
        ImageSummary {
            width: w,
            height: h,
            bits_per_pixel: Some(8),
            components: Some(1),
            encoding: ImageEncoding::Lzw,
            is_arithmetic_coded: None,
        },
        file_size,
        RecompressibilityHint::MediumGeneric,
    )
}

fn inspect_webp(head: &[u8], file_size: Option<u64>) -> FactsOutcome {
    if head.len() < 16 {
        return FactsOutcome::Limited {
            hint: RecompressibilityHint::AlreadyCompressed,
            detail: None,
        };
    }
    let chunk = &head[12..16];
    let (encoding, w, h, bpp) = if chunk == b"VP8 " {
        let dims = if head.len() >= 30 && head[23..26] == [0x9D, 0x01, 0x2A] {
            let w = u32::from(u16::from_le_bytes([head[26], head[27]]) & 0x3FFF);
            let h = u32::from(u16::from_le_bytes([head[28], head[29]]) & 0x3FFF);
            (Some(w), Some(h))
        } else {
            (None, None)
        };
        (ImageEncoding::WebpLossy, dims.0, dims.1, Some(24))
    } else if chunk == b"VP8L" {
        let dims = if head.len() >= 25 && head[20] == 0x2F {
            let bits = u32::from_le_bytes([head[21], head[22], head[23], head[24]]);
            let w = (bits & 0x3FFF) + 1;
            let h = ((bits >> 14) & 0x3FFF) + 1;
            (Some(w), Some(h))
        } else {
            (None, None)
        };
        (ImageEncoding::WebpLossless, dims.0, dims.1, Some(32))
    } else if chunk == b"VP8X" {
        let dims = if head.len() >= 30 {
            let w =
                (u32::from(head[24]) | (u32::from(head[25]) << 8) | (u32::from(head[26]) << 16))
                    + 1;
            let h =
                (u32::from(head[27]) | (u32::from(head[28]) << 8) | (u32::from(head[29]) << 16))
                    + 1;
            (Some(w), Some(h))
        } else {
            (None, None)
        };
        (ImageEncoding::WebpExtended, dims.0, dims.1, Some(32))
    } else {
        (ImageEncoding::Other, None, None, None)
    };
    finish_image(
        ImageSummary {
            width: w,
            height: h,
            bits_per_pixel: bpp,
            components: None,
            encoding,
            is_arithmetic_coded: None,
        },
        file_size,
        RecompressibilityHint::AlreadyCompressed,
    )
}

fn inspect_jpeg<R: Read + Seek>(
    reader: &mut BudgetReader<R>,
    file_size: Option<u64>,
) -> Result<FactsOutcome, DetectError> {
    if reader.seek(SeekFrom::Start(2)).is_err() {
        return Ok(FactsOutcome::Limited {
            hint: RecompressibilityHint::Unknown,
            detail: None,
        });
    }

    let mut scanner = JpegScanner::new(reader);

    for _ in 0..MAX_JPEG_SEGMENTS {
        // Skip up to 16 non-0xFF padding bytes to locate marker prefix.
        let mut found_ff = false;
        for _ in 0..16 {
            let Some(b) = scanner.next_byte() else {
                return Ok(FactsOutcome::Limited {
                    hint: RecompressibilityHint::Unknown,
                    detail: None,
                });
            };
            if b == 0xFF {
                found_ff = true;
                break;
            }
        }
        if !found_ff {
            return Ok(FactsOutcome::Limited {
                hint: RecompressibilityHint::Unknown,
                detail: None,
            });
        }

        // Bound consecutive 0xFF fill bytes to prevent scanning adversarial files.
        let mut marker_opt = None;
        for _ in 0..MAX_JPEG_FF_RUN {
            let Some(b) = scanner.next_byte() else {
                return Ok(FactsOutcome::Limited {
                    hint: RecompressibilityHint::Unknown,
                    detail: None,
                });
            };
            if b != 0xFF {
                marker_opt = Some(b);
                break;
            }
        }
        let Some(marker) = marker_opt else {
            return Ok(FactsOutcome::Limited {
                hint: RecompressibilityHint::Unknown,
                detail: None,
            });
        };

        // Standalone markers without length payload
        if marker == 0x00 || marker == 0x01 || (0xD0..=0xD8).contains(&marker) {
            continue;
        }
        // EOI or Start of Scan without seeing SOF first
        if marker == 0xD9 || marker == 0xDA {
            break;
        }

        let mut len_buf = [0u8; 2];
        if !scanner.read_exact(&mut len_buf) {
            return Ok(FactsOutcome::Limited {
                hint: RecompressibilityHint::Unknown,
                detail: None,
            });
        }
        let seg_len = u16::from_be_bytes(len_buf) as usize;
        if seg_len < 2 {
            break;
        }
        let payload_len = seg_len - 2;

        // SOF markers: C0..=C3, C5..=C7, C9..=CB, CD..=CF (C4=DHT, C8=JPG, CC=DAC)
        let is_sof = matches!(
            marker,
            0xC0 | 0xC1
                | 0xC2
                | 0xC3
                | 0xC5
                | 0xC6
                | 0xC7
                | 0xC9
                | 0xCA
                | 0xCB
                | 0xCD
                | 0xCE
                | 0xCF
        );
        if is_sof {
            if payload_len < 6 {
                break;
            }
            let mut sof = [0u8; 6];
            if !scanner.read_exact(&mut sof) {
                return Ok(FactsOutcome::Limited {
                    hint: RecompressibilityHint::Unknown,
                    detail: None,
                });
            }
            let precision = sof[0];
            let height = u32::from(u16::from_be_bytes([sof[1], sof[2]]));
            let width = u32::from(u16::from_be_bytes([sof[3], sof[4]]));
            let components = sof[5];
            let bpp = u16::from(precision).saturating_mul(u16::from(components));

            let (encoding, is_arith, hint) = match marker {
                0xC0 => (
                    ImageEncoding::JpegBaseline,
                    false,
                    RecompressibilityHint::JpegRecompressible,
                ),
                0xC2 => (
                    ImageEncoding::JpegProgressive,
                    false,
                    RecompressibilityHint::JpegRecompressible,
                ),
                0xC1 => (
                    ImageEncoding::JpegOther,
                    false,
                    RecompressibilityHint::JpegRecompressible,
                ),
                0xC9..=0xCB => (
                    ImageEncoding::JpegArithmetic,
                    true,
                    RecompressibilityHint::AlreadyCompressed,
                ),
                0xC3 | 0xC7 | 0xCF => (
                    ImageEncoding::JpegLossless,
                    marker == 0xCB || marker == 0xCF,
                    RecompressibilityHint::AlreadyCompressed,
                ),
                _ => (
                    ImageEncoding::JpegOther,
                    matches!(marker, 0xCD..=0xCF),
                    RecompressibilityHint::AlreadyCompressed,
                ),
            };

            return Ok(finish_image(
                ImageSummary {
                    width: (width > 0).then_some(width),
                    height: (height > 0).then_some(height),
                    bits_per_pixel: (bpp > 0).then_some(bpp),
                    components: (components > 0).then_some(components),
                    encoding,
                    is_arithmetic_coded: Some(is_arith),
                },
                file_size,
                hint,
            ));
        }

        if !scanner.skip(payload_len) {
            return Ok(FactsOutcome::Limited {
                hint: RecompressibilityHint::Unknown,
                detail: None,
            });
        }
    }

    Ok(FactsOutcome::Limited {
        hint: RecompressibilityHint::Unknown,
        detail: None,
    })
}

fn read_u16_endian(bytes: &[u8], le: bool) -> u16 {
    if le {
        u16::from_le_bytes([bytes[0], bytes[1]])
    } else {
        u16::from_be_bytes([bytes[0], bytes[1]])
    }
}

fn read_u32_endian(bytes: &[u8], le: bool) -> u32 {
    if le {
        u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
    } else {
        u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
    }
}

fn read_u64_endian(bytes: &[u8], le: bool) -> u64 {
    if le {
        u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ])
    } else {
        u64::from_be_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ])
    }
}

fn inspect_tiff<R: Read + Seek>(
    head: &[u8],
    reader: &mut BudgetReader<R>,
    file_size: Option<u64>,
) -> Result<FactsOutcome, DetectError> {
    if head.len() < 8 {
        return Ok(FactsOutcome::Limited {
            hint: RecompressibilityHint::Unknown,
            detail: None,
        });
    }
    let le = &head[0..2] == b"II";
    let magic = read_u16_endian(&head[2..4], le);
    let is_bigtiff = magic == 43;

    let ifd_offset = if is_bigtiff {
        if head.len() < 16 {
            return Ok(FactsOutcome::Limited {
                hint: RecompressibilityHint::Unknown,
                detail: None,
            });
        }
        read_u64_endian(&head[8..16], le)
    } else {
        u64::from(read_u32_endian(&head[4..8], le))
    };

    if reader.seek(SeekFrom::Start(ifd_offset)).is_err() {
        return Ok(FactsOutcome::Limited {
            hint: RecompressibilityHint::Unknown,
            detail: None,
        });
    }

    let entry_count = if is_bigtiff {
        let mut buf = [0u8; 8];
        if reader.read_exact(&mut buf).is_err() {
            return Ok(FactsOutcome::Limited {
                hint: RecompressibilityHint::Unknown,
                detail: None,
            });
        }
        read_u64_endian(&buf, le).min(MAX_TIFF_IFD_ENTRIES as u64) as usize
    } else {
        let mut buf = [0u8; 2];
        if reader.read_exact(&mut buf).is_err() {
            return Ok(FactsOutcome::Limited {
                hint: RecompressibilityHint::Unknown,
                detail: None,
            });
        }
        usize::from(read_u16_endian(&buf, le)).min(MAX_TIFF_IFD_ENTRIES)
    };

    let entry_len = if is_bigtiff { 20 } else { 12 };
    let mut table = vec![0u8; entry_count * entry_len];
    if reader.read_exact(&mut table).is_err() {
        return Ok(FactsOutcome::Limited {
            hint: RecompressibilityHint::Unknown,
            detail: None,
        });
    }

    let mut width: Option<u32> = None;
    let mut height: Option<u32> = None;
    let mut compression: u16 = 1; // TIFF default is 1 (uncompressed)
    let mut samples_per_pixel: u16 = 1;
    let mut bits_per_sample: Option<u16> = None;
    let mut bits_per_pixel_sum: Option<u16> = None;

    for chunk in table.chunks_exact(entry_len) {
        let tag = read_u16_endian(&chunk[0..2], le);
        let field_type = read_u16_endian(&chunk[2..4], le);
        let count = if is_bigtiff {
            read_u64_endian(&chunk[4..12], le)
        } else {
            u64::from(read_u32_endian(&chunk[4..8], le))
        };
        let val_bytes = if is_bigtiff {
            &chunk[12..20]
        } else {
            &chunk[8..12]
        };

        let inline_u32 = || -> Option<u32> {
            match field_type {
                3 => Some(u32::from(read_u16_endian(&val_bytes[0..2], le))), // SHORT
                4 => Some(read_u32_endian(&val_bytes[0..4], le)),            // LONG
                16 if is_bigtiff => u32::try_from(read_u64_endian(val_bytes, le)).ok(), // LONG8
                _ => None,
            }
        };

        match tag {
            256 if count == 1 => width = inline_u32(),
            257 if count == 1 => height = inline_u32(),
            258 if field_type == 3 && (1..=16).contains(&count) => {
                let c = count as usize;
                if c == 1 {
                    bits_per_sample = Some(read_u16_endian(&val_bytes[0..2], le));
                } else {
                    let inline_cap = if is_bigtiff { 4 } else { 2 };
                    let mut raw = [0u8; 32];
                    let byte_len = c * 2;
                    let ok = if c <= inline_cap {
                        raw[..byte_len].copy_from_slice(&val_bytes[..byte_len]);
                        true
                    } else {
                        let offset = if is_bigtiff {
                            read_u64_endian(val_bytes, le)
                        } else {
                            u64::from(read_u32_endian(val_bytes, le))
                        };
                        reader.seek(SeekFrom::Start(offset)).is_ok()
                            && reader.read_exact(&mut raw[..byte_len]).is_ok()
                    };
                    if ok {
                        let mut sum = 0u16;
                        for idx in 0..c {
                            let bps = read_u16_endian(&raw[idx * 2..idx * 2 + 2], le);
                            sum = sum.saturating_add(bps);
                        }
                        if sum > 0 {
                            bits_per_pixel_sum = Some(sum);
                        }
                    }
                }
            }
            259 if count == 1 => {
                if let Some(v) = inline_u32() {
                    if let Ok(c) = u16::try_from(v) {
                        compression = c;
                    }
                }
            }
            277 if count == 1 => {
                if let Some(v) = inline_u32() {
                    samples_per_pixel = v.clamp(1, 16) as u16;
                }
            }
            _ => {}
        }
    }

    let bpp = bits_per_pixel_sum
        .or_else(|| bits_per_sample.map(|bps| bps.saturating_mul(samples_per_pixel)))
        .or_else(|| Some(8u16.saturating_mul(samples_per_pixel)));

    let (encoding, hint) = match compression {
        1 => (
            ImageEncoding::Uncompressed,
            RecompressibilityHint::HighGeneric,
        ),
        32773 => (ImageEncoding::Rle, RecompressibilityHint::MediumGeneric),
        5 => (ImageEncoding::Lzw, RecompressibilityHint::MediumGeneric),
        8 | 32946 => (
            ImageEncoding::Deflate,
            RecompressibilityHint::DeflateRecompressible,
        ),
        6 | 7 => (
            ImageEncoding::JpegOther,
            RecompressibilityHint::JpegRecompressible,
        ),
        _ => (
            ImageEncoding::Other,
            RecompressibilityHint::AlreadyCompressed,
        ),
    };

    Ok(finish_image(
        ImageSummary {
            width,
            height,
            bits_per_pixel: bpp,
            components: Some(samples_per_pixel as u8),
            encoding,
            is_arithmetic_coded: None,
        },
        file_size,
        hint,
    ))
}

pub(crate) fn inspect_image_facts<R: Read + Seek>(
    fid: &str,
    reader: &mut BudgetReader<R>,
    file_size: Option<u64>,
) -> Result<FactsOutcome, DetectError> {
    if fid == "jpeg" {
        return inspect_jpeg(reader, file_size);
    }

    let mut header = [0u8; 64];
    let n = read_up_to(reader, &mut header)?;
    if reader.is_budget_exceeded() {
        return Ok(FactsOutcome::Limited {
            hint: RecompressibilityHint::Unknown,
            detail: None,
        });
    }
    let head = &header[..n];

    let outcome = match fid {
        "bmp" => inspect_bmp(head, file_size),
        "tga" => inspect_tga(head, file_size),
        "png" => inspect_png(head, file_size),
        "gif" => inspect_gif(head, file_size),
        "webp" => inspect_webp(head, file_size),
        "tiff" | "bigtiff" => inspect_tiff(head, reader, file_size)?,
        "avif" => finish_image(
            ImageSummary {
                width: None,
                height: None,
                bits_per_pixel: None,
                components: None,
                encoding: ImageEncoding::Av1,
                is_arithmetic_coded: None,
            },
            file_size,
            RecompressibilityHint::AlreadyCompressed,
        ),
        "heic" | "heif" => finish_image(
            ImageSummary {
                width: None,
                height: None,
                bits_per_pixel: None,
                components: None,
                encoding: ImageEncoding::Hevc,
                is_arithmetic_coded: None,
            },
            file_size,
            RecompressibilityHint::AlreadyCompressed,
        ),
        "jxl" => finish_image(
            ImageSummary {
                width: None,
                height: None,
                bits_per_pixel: None,
                components: None,
                encoding: ImageEncoding::JpegXl,
                is_arithmetic_coded: None,
            },
            file_size,
            RecompressibilityHint::AlreadyCompressed,
        ),
        _ => FactsOutcome::Unsupported,
    };

    Ok(outcome)
}
