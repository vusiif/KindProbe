//! SeedArc unified detection output model and bounded head/tail input engine.

pub mod input;
pub mod model;
pub mod packed;
pub mod payload_table;
pub mod pe_cfb_facts;
pub mod zip_facts;

pub use input::{
    ExtraReadError, ExtraSource, InputError, InputWindow, SeedArcBudget, SeekableSource,
    VectorSource, DEFAULT_EXTRA_READS, DEFAULT_EXTRA_READ_BYTES, DEFAULT_HEAD_BYTES,
    DEFAULT_TAIL_BYTES, DEFAULT_ZIP_DIRECTORY_BYTES,
};
pub use model::{
    detect_seedarc_reader, detect_seedarc_source, detect_seedarc_window, probe_overlay_format,
    PayloadState, SeedArcError, SeedArcResult,
};
pub use packed::{
    compute_packed_bytes, detect_seedarc_classified_source, evaluate_class_and_packed,
    SeedArcClassResult,
};
