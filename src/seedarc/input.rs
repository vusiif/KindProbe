//! Bounded head/tail input window and extra-read budget enforcement for SeedArc.

use std::borrow::Cow;
use std::fmt;
use std::io::{self, Read, Seek, SeekFrom};

use serde::{Deserialize, Serialize};

/// Default head window size in bytes (64 KiB).
pub const DEFAULT_HEAD_BYTES: usize = 65_536;
/// Default tail window size in bytes (64 KiB).
pub const DEFAULT_TAIL_BYTES: usize = 65_536;
/// Default maximum number of bounded extra reads per detection.
pub const DEFAULT_EXTRA_READS: usize = 2;
/// Default maximum byte length of each bounded extra read (4 KiB).
pub const DEFAULT_EXTRA_READ_BYTES: usize = 4_096;
/// Default maximum byte length of the single dedicated ZIP central directory read (1 MiB).
pub const DEFAULT_ZIP_DIRECTORY_BYTES: usize = 1_048_576;

/// Strict I/O budget limits matching the `seedarc/rules.json` `budget` contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeedArcBudget {
    pub head: usize,
    pub tail: usize,
    pub extra_reads: usize,
    pub extra_read_bytes: usize,
    pub zip_directory_bytes: usize,
}

impl SeedArcBudget {
    /// Default SeedArc budget (`65536 / 65536 / 2 / 4096 / 1048576`).
    pub const DEFAULT: Self = Self {
        head: DEFAULT_HEAD_BYTES,
        tail: DEFAULT_TAIL_BYTES,
        extra_reads: DEFAULT_EXTRA_READS,
        extra_read_bytes: DEFAULT_EXTRA_READ_BYTES,
        zip_directory_bytes: DEFAULT_ZIP_DIRECTORY_BYTES,
    };
}

impl Default for SeedArcBudget {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Errors encountered while constructing a bounded SeedArc input source or window.
#[derive(Debug)]
pub enum InputError {
    HeadExceedsBudget { len: usize, limit: usize },
    TailExceedsBudget { len: usize, limit: usize },
    WindowExceedsSize { window_len: usize, size: u64 },
    InconsistentOverlap,
    Io(io::Error),
}

impl fmt::Display for InputError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::HeadExceedsBudget { len, limit } => {
                write!(f, "head buffer length {len} exceeds budget ({limit})")
            }
            Self::TailExceedsBudget { len, limit } => {
                write!(f, "tail buffer length {len} exceeds budget ({limit})")
            }
            Self::WindowExceedsSize { window_len, size } => {
                write!(
                    f,
                    "window buffer length {window_len} exceeds total file size {size}"
                )
            }
            Self::InconsistentOverlap => {
                write!(f, "head and tail buffers disagree in overlapping region")
            }
            Self::Io(err) => write!(f, "I/O error while reading input window: {err}"),
        }
    }
}

impl std::error::Error for InputError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<io::Error> for InputError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

/// Errors returned by bounded extra reads or the dedicated ZIP central directory read.
#[derive(Debug)]
pub enum ExtraReadError {
    ExtraReadsExhausted { limit: usize },
    ExtraReadSizeExceeded { requested: usize, limit: usize },
    ZipDirectoryAlreadyUsed,
    ZipDirectorySizeExceeded { requested: usize, limit: usize },
    ZipDirectoryAlreadyInTail { offset: u64, len: usize },
    OutOfBounds { offset: u64, len: usize, size: u64 },
    MissingExtraData { offset: u64, len: usize },
    Io(io::Error),
}

impl fmt::Display for ExtraReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ExtraReadsExhausted { limit } => {
                write!(f, "extra read budget exhausted (limit: {limit})")
            }
            Self::ExtraReadSizeExceeded { requested, limit } => {
                write!(
                    f,
                    "extra read length {requested} exceeds per-read limit ({limit})"
                )
            }
            Self::ZipDirectoryAlreadyUsed => {
                write!(f, "dedicated ZIP central directory read already used")
            }
            Self::ZipDirectorySizeExceeded { requested, limit } => {
                write!(
                    f,
                    "ZIP central directory length {requested} exceeds limit ({limit})"
                )
            }
            Self::ZipDirectoryAlreadyInTail { offset, len } => {
                write!(
                    f,
                    "ZIP central directory [{offset}..+{len}) already fits inside tail"
                )
            }
            Self::OutOfBounds { offset, len, size } => {
                write!(
                    f,
                    "read [{offset}..+{len}) is out of bounds for size {size}"
                )
            }
            Self::MissingExtraData { offset, len } => {
                write!(
                    f,
                    "vector source does not contain extra bytes for [{offset}..+{len})"
                )
            }
            Self::Io(err) => write!(f, "I/O error during extra read: {err}"),
        }
    }
}

impl std::error::Error for ExtraReadError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<io::Error> for ExtraReadError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

/// Bounded view over a file's `head`, `tail`, and total `size`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InputWindow<'a> {
    pub head: &'a [u8],
    pub tail: &'a [u8],
    pub size: u64,
}

impl<'a> InputWindow<'a> {
    /// Constructs a validated `InputWindow` ensuring neither slice exceeds `size`
    /// and any overlapping region is byte-identical.
    pub fn new(head: &'a [u8], tail: &'a [u8], size: u64) -> Result<Self, InputError> {
        let head_len = u64::try_from(head.len()).unwrap_or(u64::MAX);
        if head_len > size {
            return Err(InputError::WindowExceedsSize {
                window_len: head.len(),
                size,
            });
        }
        let tail_len = u64::try_from(tail.len()).unwrap_or(u64::MAX);
        if tail_len > size {
            return Err(InputError::WindowExceedsSize {
                window_len: tail.len(),
                size,
            });
        }
        let tail_start = size - tail_len;
        if head_len > tail_start {
            let overlap_start =
                usize::try_from(tail_start).map_err(|_| InputError::InconsistentOverlap)?;
            let overlap_len = usize::try_from(head_len - tail_start)
                .map_err(|_| InputError::InconsistentOverlap)?;
            if head.get(overlap_start..) != tail.get(..overlap_len) {
                return Err(InputError::InconsistentOverlap);
            }
        }
        Ok(Self { head, tail, size })
    }

    /// Returns the starting file offset of `tail`.
    pub fn tail_start(&self) -> u64 {
        let tail_len = u64::try_from(self.tail.len()).unwrap_or(u64::MAX);
        self.size.saturating_sub(tail_len)
    }

    /// Returns `true` if `[offset .. offset + len)` lies completely within `tail`.
    pub fn tail_contains(&self, offset: u64, len: usize) -> bool {
        let Some(len_u64) = u64::try_from(len).ok() else {
            return false;
        };
        let Some(end) = offset.checked_add(len_u64) else {
            return false;
        };
        let tail_len = u64::try_from(self.tail.len()).unwrap_or(u64::MAX);
        let Some(tail_start) = self.size.checked_sub(tail_len) else {
            return false;
        };
        offset >= tail_start && end <= self.size
    }

    /// Reads `[offset .. offset + len)` from `head`, `tail`, or a contiguous/overlapping
    /// span bridging `head` and `tail` using checked arithmetic only.
    pub fn read_from_head_or_tail(&self, offset: u64, len: usize) -> Option<Cow<'a, [u8]>> {
        let head_len = u64::try_from(self.head.len()).ok()?;
        let tail_len = u64::try_from(self.tail.len()).ok()?;
        if head_len > self.size || tail_len > self.size {
            return None;
        }
        let len_u64 = u64::try_from(len).ok()?;
        let end = offset.checked_add(len_u64)?;
        if end > self.size {
            return None;
        }
        let tail_start = self.size.checked_sub(tail_len)?;

        if end <= head_len {
            let start = usize::try_from(offset).ok()?;
            let finish = start.checked_add(len)?;
            return self.head.get(start..finish).map(Cow::Borrowed);
        }

        if offset >= tail_start {
            let rel_start = usize::try_from(offset.checked_sub(tail_start)?).ok()?;
            let rel_end = rel_start.checked_add(len)?;
            return self.tail.get(rel_start..rel_end).map(Cow::Borrowed);
        }

        if offset < head_len && head_len >= tail_start {
            let head_start = usize::try_from(offset).ok()?;
            let tail_skip = usize::try_from(head_len.checked_sub(tail_start)?).ok()?;
            let tail_end = usize::try_from(end.checked_sub(tail_start)?).ok()?;
            let head_part = self.head.get(head_start..)?;
            let tail_part = self.tail.get(tail_skip..tail_end)?;
            let mut combined = Vec::with_capacity(len);
            combined.extend_from_slice(head_part);
            combined.extend_from_slice(tail_part);
            return Some(Cow::Owned(combined));
        }

        None
    }
}

/// Bounded source abstraction supporting head/tail windows, extra reads, and a single ZIP CD read.
pub trait ExtraSource {
    /// Returns the bounded `head`/`tail`/`size` view.
    fn window(&self) -> InputWindow<'_>;

    /// Returns the active budget configuration.
    fn budget(&self) -> SeedArcBudget;

    /// Performs a bounded extra read of at most `max_len` bytes starting at `offset`.
    fn read_extra(&mut self, offset: u64, max_len: usize) -> Result<Vec<u8>, ExtraReadError>;

    /// Performs the single dedicated ZIP central directory read of `len` bytes at `offset`.
    fn read_zip_directory(&mut self, offset: u64, len: usize) -> Result<Vec<u8>, ExtraReadError>;

    /// Returns the number of extra reads still available.
    fn remaining_extra_reads(&self) -> usize;

    /// Returns `true` if the single dedicated ZIP central directory read has already been used.
    fn zip_directory_used(&self) -> bool;
}

/// Seekable reader backed by one-shot bounded `head` and `tail` buffers.
pub struct SeekableSource<R> {
    reader: R,
    head: Vec<u8>,
    tail: Vec<u8>,
    size: u64,
    budget: SeedArcBudget,
    extra_reads_used: usize,
    zip_directory_used: bool,
}

impl<R: Read + Seek> SeekableSource<R> {
    /// Reads `head` and `tail` once using `SeedArcBudget::DEFAULT`.
    pub fn new(reader: R) -> Result<Self, InputError> {
        Self::with_budget(reader, SeedArcBudget::DEFAULT)
    }

    /// Reads `head` and `tail` once under the given `SeedArcBudget`, avoiding duplicate
    /// reads when `size <= budget.head + budget.tail`.
    pub fn with_budget(mut reader: R, budget: SeedArcBudget) -> Result<Self, InputError> {
        let size = reader.seek(SeekFrom::End(0))?;
        let head_cap = u64::try_from(budget.head).unwrap_or(u64::MAX);
        let head_len = usize::try_from(size.min(head_cap)).unwrap_or(budget.head);

        let mut head = vec![0u8; head_len];
        if head_len > 0 {
            reader.seek(SeekFrom::Start(0))?;
            reader.read_exact(&mut head)?;
        }

        let tail_cap = u64::try_from(budget.tail).unwrap_or(u64::MAX);
        let tail_len = usize::try_from(size.min(tail_cap)).unwrap_or(budget.tail);
        let tail_start = size.saturating_sub(u64::try_from(tail_len).unwrap_or(u64::MAX));

        let mut tail = Vec::with_capacity(tail_len);
        let head_len_u64 = u64::try_from(head_len).unwrap_or(u64::MAX);
        if tail_len > 0 {
            if tail_start < head_len_u64 {
                let overlap_start =
                    usize::try_from(tail_start).map_err(|_| InputError::InconsistentOverlap)?;
                tail.extend_from_slice(&head[overlap_start..]);
                let remaining = tail_len.saturating_sub(tail.len());
                if remaining > 0 {
                    reader.seek(SeekFrom::Start(head_len_u64))?;
                    let old_len = tail.len();
                    tail.resize(old_len + remaining, 0);
                    reader.read_exact(&mut tail[old_len..])?;
                }
            } else {
                reader.seek(SeekFrom::Start(tail_start))?;
                tail.resize(tail_len, 0);
                reader.read_exact(&mut tail)?;
            }
        }

        Ok(Self {
            reader,
            head,
            tail,
            size,
            budget,
            extra_reads_used: 0,
            zip_directory_used: false,
        })
    }

    /// Consumes the source and returns the underlying reader.
    pub fn into_inner(self) -> R {
        self.reader
    }
}

impl<R: Read + Seek> ExtraSource for SeekableSource<R> {
    fn window(&self) -> InputWindow<'_> {
        InputWindow {
            head: &self.head,
            tail: &self.tail,
            size: self.size,
        }
    }

    fn budget(&self) -> SeedArcBudget {
        self.budget
    }

    fn read_extra(&mut self, offset: u64, max_len: usize) -> Result<Vec<u8>, ExtraReadError> {
        if self.extra_reads_used >= self.budget.extra_reads {
            return Err(ExtraReadError::ExtraReadsExhausted {
                limit: self.budget.extra_reads,
            });
        }
        if max_len > self.budget.extra_read_bytes {
            return Err(ExtraReadError::ExtraReadSizeExceeded {
                requested: max_len,
                limit: self.budget.extra_read_bytes,
            });
        }
        let Some(avail) = self.size.checked_sub(offset) else {
            return Err(ExtraReadError::OutOfBounds {
                offset,
                len: max_len,
                size: self.size,
            });
        };
        if avail == 0 && max_len > 0 {
            return Err(ExtraReadError::OutOfBounds {
                offset,
                len: max_len,
                size: self.size,
            });
        }

        let avail_usize = usize::try_from(avail).unwrap_or(usize::MAX);
        let to_read = max_len.min(avail_usize);
        self.extra_reads_used += 1;

        if to_read == 0 {
            return Ok(Vec::new());
        }

        self.reader.seek(SeekFrom::Start(offset))?;
        let mut buf = vec![0u8; to_read];
        self.reader.read_exact(&mut buf)?;
        Ok(buf)
    }

    fn read_zip_directory(&mut self, offset: u64, len: usize) -> Result<Vec<u8>, ExtraReadError> {
        if self.zip_directory_used {
            return Err(ExtraReadError::ZipDirectoryAlreadyUsed);
        }
        if len > self.budget.zip_directory_bytes {
            return Err(ExtraReadError::ZipDirectorySizeExceeded {
                requested: len,
                limit: self.budget.zip_directory_bytes,
            });
        }
        let len_u64 = u64::try_from(len).map_err(|_| ExtraReadError::OutOfBounds {
            offset,
            len,
            size: self.size,
        })?;
        let end = offset
            .checked_add(len_u64)
            .ok_or(ExtraReadError::OutOfBounds {
                offset,
                len,
                size: self.size,
            })?;
        if end > self.size {
            return Err(ExtraReadError::OutOfBounds {
                offset,
                len,
                size: self.size,
            });
        }
        if self.window().tail_contains(offset, len) {
            return Err(ExtraReadError::ZipDirectoryAlreadyInTail { offset, len });
        }

        self.zip_directory_used = true;
        if len == 0 {
            return Ok(Vec::new());
        }

        self.reader.seek(SeekFrom::Start(offset))?;
        let mut buf = vec![0u8; len];
        self.reader.read_exact(&mut buf)?;
        Ok(buf)
    }

    fn remaining_extra_reads(&self) -> usize {
        self.budget
            .extra_reads
            .saturating_sub(self.extra_reads_used)
    }

    fn zip_directory_used(&self) -> bool {
        self.zip_directory_used
    }
}

/// In-memory bounded vector source matching the `seedarc/vectors.jsonl` representation.
#[derive(Debug, Clone)]
pub struct VectorSource {
    head: Vec<u8>,
    tail: Vec<u8>,
    size: u64,
    extra: Vec<(u64, Vec<u8>)>,
    budget: SeedArcBudget,
    extra_reads_used: usize,
    zip_directory_used: bool,
}

impl VectorSource {
    /// Constructs a `VectorSource` using `SeedArcBudget::DEFAULT`.
    pub fn new(
        head: Vec<u8>,
        tail: Vec<u8>,
        size: u64,
        extra: Vec<(u64, Vec<u8>)>,
    ) -> Result<Self, InputError> {
        Self::with_budget(head, tail, size, extra, SeedArcBudget::DEFAULT)
    }

    /// Constructs a `VectorSource` under a custom `SeedArcBudget`, validating buffer bounds
    /// and overlap consistency.
    pub fn with_budget(
        head: Vec<u8>,
        tail: Vec<u8>,
        size: u64,
        extra: Vec<(u64, Vec<u8>)>,
        budget: SeedArcBudget,
    ) -> Result<Self, InputError> {
        if head.len() > budget.head {
            return Err(InputError::HeadExceedsBudget {
                len: head.len(),
                limit: budget.head,
            });
        }
        if tail.len() > budget.tail {
            return Err(InputError::TailExceedsBudget {
                len: tail.len(),
                limit: budget.tail,
            });
        }
        InputWindow::new(&head, &tail, size)?;

        Ok(Self {
            head,
            tail,
            size,
            extra,
            budget,
            extra_reads_used: 0,
            zip_directory_used: false,
        })
    }

    /// Builds a `VectorSource` from a complete in-memory byte slice using `SeedArcBudget::DEFAULT`.
    pub fn from_slice(data: &[u8]) -> Self {
        Self::from_slice_with_budget(data, SeedArcBudget::DEFAULT)
    }

    /// Builds a `VectorSource` from a complete in-memory byte slice under a custom `SeedArcBudget`.
    pub fn from_slice_with_budget(data: &[u8], budget: SeedArcBudget) -> Self {
        let size = u64::try_from(data.len()).unwrap_or(u64::MAX);
        let head_len = data.len().min(budget.head);
        let tail_len = data.len().min(budget.tail);
        let tail_start = data.len().saturating_sub(tail_len);
        Self {
            head: data[..head_len].to_vec(),
            tail: data[tail_start..].to_vec(),
            size,
            extra: Vec::new(),
            budget,
            extra_reads_used: 0,
            zip_directory_used: false,
        }
    }

    fn find_extra_prefix(&self, offset: u64, max_len: usize) -> Option<&[u8]> {
        for (entry_off, entry_bytes) in &self.extra {
            if *entry_off > offset {
                continue;
            }
            let Ok(rel) = usize::try_from(offset - *entry_off) else {
                continue;
            };
            if rel < entry_bytes.len() {
                let take = max_len.min(entry_bytes.len() - rel);
                return Some(&entry_bytes[rel..rel + take]);
            }
        }
        None
    }

    fn find_extra_exact(&self, offset: u64, len: usize) -> Option<&[u8]> {
        for (entry_off, entry_bytes) in &self.extra {
            if *entry_off > offset {
                continue;
            }
            let Ok(rel) = usize::try_from(offset - *entry_off) else {
                continue;
            };
            let Some(rel_end) = rel.checked_add(len) else {
                continue;
            };
            if rel_end <= entry_bytes.len() {
                return Some(&entry_bytes[rel..rel_end]);
            }
        }
        None
    }
}

impl ExtraSource for VectorSource {
    fn window(&self) -> InputWindow<'_> {
        InputWindow {
            head: &self.head,
            tail: &self.tail,
            size: self.size,
        }
    }

    fn budget(&self) -> SeedArcBudget {
        self.budget
    }

    fn read_extra(&mut self, offset: u64, max_len: usize) -> Result<Vec<u8>, ExtraReadError> {
        if self.extra_reads_used >= self.budget.extra_reads {
            return Err(ExtraReadError::ExtraReadsExhausted {
                limit: self.budget.extra_reads,
            });
        }
        if max_len > self.budget.extra_read_bytes {
            return Err(ExtraReadError::ExtraReadSizeExceeded {
                requested: max_len,
                limit: self.budget.extra_read_bytes,
            });
        }
        let Some(avail) = self.size.checked_sub(offset) else {
            return Err(ExtraReadError::OutOfBounds {
                offset,
                len: max_len,
                size: self.size,
            });
        };
        if avail == 0 && max_len > 0 {
            return Err(ExtraReadError::OutOfBounds {
                offset,
                len: max_len,
                size: self.size,
            });
        }

        let avail_usize = usize::try_from(avail).unwrap_or(usize::MAX);
        let to_read = max_len.min(avail_usize);
        if to_read == 0 {
            self.extra_reads_used += 1;
            return Ok(Vec::new());
        }

        if let Some(slice) = self.find_extra_prefix(offset, to_read) {
            let out = slice.to_vec();
            self.extra_reads_used += 1;
            return Ok(out);
        }
        if let Some(cow) = self.window().read_from_head_or_tail(offset, to_read) {
            let out = cow.into_owned();
            self.extra_reads_used += 1;
            return Ok(out);
        }

        Err(ExtraReadError::MissingExtraData {
            offset,
            len: to_read,
        })
    }

    fn read_zip_directory(&mut self, offset: u64, len: usize) -> Result<Vec<u8>, ExtraReadError> {
        if self.zip_directory_used {
            return Err(ExtraReadError::ZipDirectoryAlreadyUsed);
        }
        if len > self.budget.zip_directory_bytes {
            return Err(ExtraReadError::ZipDirectorySizeExceeded {
                requested: len,
                limit: self.budget.zip_directory_bytes,
            });
        }
        let len_u64 = u64::try_from(len).map_err(|_| ExtraReadError::OutOfBounds {
            offset,
            len,
            size: self.size,
        })?;
        let end = offset
            .checked_add(len_u64)
            .ok_or(ExtraReadError::OutOfBounds {
                offset,
                len,
                size: self.size,
            })?;
        if end > self.size {
            return Err(ExtraReadError::OutOfBounds {
                offset,
                len,
                size: self.size,
            });
        }
        if self.window().tail_contains(offset, len) {
            return Err(ExtraReadError::ZipDirectoryAlreadyInTail { offset, len });
        }

        if len == 0 {
            self.zip_directory_used = true;
            return Ok(Vec::new());
        }

        if let Some(slice) = self.find_extra_exact(offset, len) {
            let out = slice.to_vec();
            self.zip_directory_used = true;
            return Ok(out);
        }
        if let Some(cow) = self.window().read_from_head_or_tail(offset, len) {
            let out = cow.into_owned();
            self.zip_directory_used = true;
            return Ok(out);
        }

        Err(ExtraReadError::MissingExtraData { offset, len })
    }

    fn remaining_extra_reads(&self) -> usize {
        self.budget
            .extra_reads
            .saturating_sub(self.extra_reads_used)
    }

    fn zip_directory_used(&self) -> bool {
        self.zip_directory_used
    }
}
