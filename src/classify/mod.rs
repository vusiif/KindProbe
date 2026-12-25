//! Coarse-grained file classification (`FileClass`) by file name or by content + file name.

pub mod format_table;
pub mod name_table;
pub mod text_sniff;

use std::fmt;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::seedarc::model::SeedArcResult;

pub use format_table::{format_classes, lookup_format_class};
pub use name_table::{compound_suffixes, exact_source_text_names, extension_classes};
pub use text_sniff::{is_json_prefix, is_xml_prefix, sniff_text_head, JSON_MAX_DEPTH};

/// Coarse-grained file class.
///
/// The intermediate `unknown` state used during name/content lookup is never returned;
/// unresolved files fall back to [`FileClass::OtherCompressible`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileClass {
    SourceText,
    ExecutableLib,
    Structured,
    OtherCompressible,
    Compressed,
}

impl FileClass {
    /// All five canonical [`FileClass`] variants in contract order.
    pub const ALL: [FileClass; 5] = [
        FileClass::SourceText,
        FileClass::ExecutableLib,
        FileClass::Structured,
        FileClass::OtherCompressible,
        FileClass::Compressed,
    ];

    /// Returns the fixed snake_case string name of this file class.
    pub const fn as_str(self) -> &'static str {
        match self {
            FileClass::SourceText => "source_text",
            FileClass::ExecutableLib => "executable_lib",
            FileClass::Structured => "structured",
            FileClass::OtherCompressible => "other_compressible",
            FileClass::Compressed => "compressed",
        }
    }
}

impl fmt::Display for FileClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Fast name-only classification without opening the file.
#[inline]
pub fn classify_by_name(path_or_name: &str) -> FileClass {
    name_table::lookup_name_class(path_or_name).unwrap_or(FileClass::OtherCompressible)
}

/// Fast name-only classification from a [`Path`] without opening the file.
pub fn classify_by_path(path: &Path) -> FileClass {
    let raw = path.to_string_lossy();
    classify_by_name(&raw)
}

/// Content-aware classification from an existing [`SeedArcResult`], the already-read `head`
/// window, and an optional file name or path. Performs zero additional I/O.
pub fn classify_seedarc(result: &SeedArcResult, head: &[u8], file_name: Option<&str>) -> FileClass {
    match result.format.as_deref() {
        Some("text") => {
            if let Some(name) = file_name {
                if let Some(cls @ (FileClass::SourceText | FileClass::Structured)) =
                    name_table::lookup_name_class(name)
                {
                    return cls;
                }
            }
            sniff_text_head(head)
        }
        Some(fmt_id) => lookup_format_class(fmt_id).unwrap_or(FileClass::OtherCompressible),
        None => file_name
            .and_then(name_table::lookup_name_class)
            .unwrap_or(FileClass::OtherCompressible),
    }
}
