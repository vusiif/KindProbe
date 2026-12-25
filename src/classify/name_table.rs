//! Frozen file-name classification tables (compound suffixes, extensions, exact names).

use super::FileClass;

const STACK_NAME_CAP: usize = 256;

/// Compound suffixes (all mapped to [`FileClass::Compressed`]), sorted in ASCII byte order.
pub static COMPOUND_SUFFIXES: &[&str] = &[
    ".tar.br",
    ".tar.bz2",
    ".tar.gz",
    ".tar.lz4",
    ".tar.lzma",
    ".tar.xz",
    ".tar.zst",
];

/// Single extensions (with leading `.`), sorted strictly in ASCII byte order.
pub static EXTENSION_CLASSES: &[(&str, FileClass)] = &[
    (".1", FileClass::SourceText),
    (".2", FileClass::SourceText),
    (".3", FileClass::SourceText),
    (".3gp", FileClass::Compressed),
    (".4", FileClass::SourceText),
    (".5", FileClass::SourceText),
    (".6", FileClass::SourceText),
    (".7", FileClass::SourceText),
    (".7z", FileClass::Compressed),
    (".8", FileClass::SourceText),
    (".a", FileClass::ExecutableLib),
    (".aab", FileClass::Compressed),
    (".aac", FileClass::Compressed),
    (".accdb", FileClass::Structured),
    (".ace", FileClass::Compressed),
    (".ada", FileClass::SourceText),
    (".adb", FileClass::SourceText),
    (".adoc", FileClass::SourceText),
    (".ads", FileClass::SourceText),
    (".apk", FileClass::Compressed),
    (".appimage", FileClass::Compressed),
    (".arj", FileClass::Compressed),
    (".arrow", FileClass::Structured),
    (".asciidoc", FileClass::SourceText),
    (".asm", FileClass::SourceText),
    (".avi", FileClass::Compressed),
    (".avif", FileClass::Compressed),
    (".avro", FileClass::Structured),
    (".awk", FileClass::SourceText),
    (".bash", FileClass::SourceText),
    (".bat", FileClass::SourceText),
    (".bazel", FileClass::SourceText),
    (".bc", FileClass::ExecutableLib),
    (".beam", FileClass::ExecutableLib),
    (".bib", FileClass::SourceText),
    (".br", FileClass::Compressed),
    (".bson", FileClass::Structured),
    (".bz2", FileClass::Compressed),
    (".bzl", FileClass::SourceText),
    (".c", FileClass::SourceText),
    (".cab", FileClass::Compressed),
    (".capnp", FileClass::SourceText),
    (".cbor", FileClass::Structured),
    (".cbr", FileClass::Compressed),
    (".cbz", FileClass::Compressed),
    (".cc", FileClass::SourceText),
    (".cdx", FileClass::Structured),
    (".cfg", FileClass::SourceText),
    (".cjs", FileClass::SourceText),
    (".cl", FileClass::SourceText),
    (".class", FileClass::ExecutableLib),
    (".clj", FileClass::SourceText),
    (".cljs", FileClass::SourceText),
    (".cls", FileClass::SourceText),
    (".cmake", FileClass::SourceText),
    (".cmd", FileClass::SourceText),
    (".com", FileClass::ExecutableLib),
    (".conf", FileClass::SourceText),
    (".cpl", FileClass::ExecutableLib),
    (".cpp", FileClass::SourceText),
    (".crx", FileClass::Compressed),
    (".cs", FileClass::SourceText),
    (".csh", FileClass::SourceText),
    (".csproj", FileClass::Structured),
    (".css", FileClass::SourceText),
    (".csv", FileClass::Structured),
    (".cts", FileClass::SourceText),
    (".cu", FileClass::SourceText),
    (".cuh", FileClass::SourceText),
    (".cxx", FileClass::SourceText),
    (".d", FileClass::SourceText),
    (".dart", FileClass::SourceText),
    (".db", FileClass::Structured),
    (".db3", FileClass::Structured),
    (".dbf", FileClass::Structured),
    (".dbg", FileClass::ExecutableLib),
    (".deb", FileClass::Compressed),
    (".def", FileClass::SourceText),
    (".dex", FileClass::ExecutableLib),
    (".dfa", FileClass::Structured),
    (".diff", FileClass::SourceText),
    (".djvu", FileClass::Compressed),
    (".dll", FileClass::ExecutableLib),
    (".dmg", FileClass::Compressed),
    (".dockerignore", FileClass::SourceText),
    (".docx", FileClass::Compressed),
    (".drv", FileClass::ExecutableLib),
    (".dts", FileClass::SourceText),
    (".dtsi", FileClass::SourceText),
    (".dwo", FileClass::ExecutableLib),
    (".dwp", FileClass::ExecutableLib),
    (".dylib", FileClass::ExecutableLib),
    (".ear", FileClass::Compressed),
    (".editorconfig", FileClass::SourceText),
    (".efi", FileClass::ExecutableLib),
    (".egg", FileClass::Compressed),
    (".el", FileClass::SourceText),
    (".elf", FileClass::ExecutableLib),
    (".env", FileClass::SourceText),
    (".epub", FileClass::Compressed),
    (".erl", FileClass::SourceText),
    (".ex", FileClass::SourceText),
    (".exe", FileClass::ExecutableLib),
    (".exp", FileClass::ExecutableLib),
    (".exs", FileClass::SourceText),
    (".f", FileClass::SourceText),
    (".f90", FileClass::SourceText),
    (".f95", FileClass::SourceText),
    (".fbs", FileClass::SourceText),
    (".feather", FileClass::Structured),
    (".fish", FileClass::SourceText),
    (".flac", FileClass::Compressed),
    (".flv", FileClass::Compressed),
    (".for", FileClass::SourceText),
    (".fs", FileClass::SourceText),
    (".fsproj", FileClass::Structured),
    (".fst", FileClass::Structured),
    (".geojson", FileClass::Structured),
    (".gif", FileClass::Compressed),
    (".gitattributes", FileClass::SourceText),
    (".gitignore", FileClass::SourceText),
    (".glsl", FileClass::SourceText),
    (".go", FileClass::SourceText),
    (".gql", FileClass::SourceText),
    (".gradle", FileClass::SourceText),
    (".graphql", FileClass::SourceText),
    (".groovy", FileClass::SourceText),
    (".gz", FileClass::Compressed),
    (".h", FileClass::SourceText),
    (".har", FileClass::Structured),
    (".hcl", FileClass::SourceText),
    (".heic", FileClass::Compressed),
    (".heif", FileClass::Compressed),
    (".hh", FileClass::SourceText),
    (".hlsl", FileClass::SourceText),
    (".hpp", FileClass::SourceText),
    (".hrl", FileClass::SourceText),
    (".hs", FileClass::SourceText),
    (".htm", FileClass::SourceText),
    (".html", FileClass::SourceText),
    (".hxx", FileClass::SourceText),
    (".ics", FileClass::Structured),
    (".idl", FileClass::SourceText),
    (".ilk", FileClass::ExecutableLib),
    (".inc", FileClass::SourceText),
    (".info", FileClass::SourceText),
    (".ini", FileClass::SourceText),
    (".inl", FileClass::SourceText),
    (".ipa", FileClass::Compressed),
    (".ipp", FileClass::SourceText),
    (".jar", FileClass::Compressed),
    (".java", FileClass::SourceText),
    (".jfif", FileClass::Compressed),
    (".jl", FileClass::SourceText),
    (".jpe", FileClass::Compressed),
    (".jpeg", FileClass::Compressed),
    (".jpg", FileClass::Compressed),
    (".js", FileClass::SourceText),
    (".json", FileClass::Structured),
    (".json5", FileClass::Structured),
    (".jsonc", FileClass::Structured),
    (".jsonl", FileClass::Structured),
    (".jsx", FileClass::SourceText),
    (".jxl", FileClass::Compressed),
    (".kconfig", FileClass::SourceText),
    (".ko", FileClass::ExecutableLib),
    (".ksh", FileClass::SourceText),
    (".kt", FileClass::SourceText),
    (".kts", FileClass::SourceText),
    (".less", FileClass::SourceText),
    (".lib", FileClass::ExecutableLib),
    (".lisp", FileClass::SourceText),
    (".lock", FileClass::Structured),
    (".log", FileClass::SourceText),
    (".lua", FileClass::SourceText),
    (".lz4", FileClass::Compressed),
    (".lzh", FileClass::Compressed),
    (".lzma", FileClass::Compressed),
    (".lzo", FileClass::Compressed),
    (".m", FileClass::SourceText),
    (".m2ts", FileClass::Compressed),
    (".m4a", FileClass::Compressed),
    (".m4v", FileClass::Compressed),
    (".mak", FileClass::SourceText),
    (".man", FileClass::SourceText),
    (".map", FileClass::SourceText),
    (".markdown", FileClass::SourceText),
    (".md", FileClass::SourceText),
    (".mdb", FileClass::Structured),
    (".mjs", FileClass::SourceText),
    (".mk", FileClass::SourceText),
    (".mkv", FileClass::Compressed),
    (".ml", FileClass::SourceText),
    (".mli", FileClass::SourceText),
    (".mm", FileClass::SourceText),
    (".mov", FileClass::Compressed),
    (".mp3", FileClass::Compressed),
    (".mp4", FileClass::Compressed),
    (".msgpack", FileClass::Structured),
    (".mts", FileClass::SourceText),
    (".n3", FileClass::Structured),
    (".ndjson", FileClass::Structured),
    (".nim", FileClass::SourceText),
    (".nix", FileClass::SourceText),
    (".node", FileClass::ExecutableLib),
    (".nt", FileClass::Structured),
    (".nupkg", FileClass::Compressed),
    (".nuspec", FileClass::Structured),
    (".o", FileClass::ExecutableLib),
    (".obj", FileClass::ExecutableLib),
    (".ocx", FileClass::ExecutableLib),
    (".odex", FileClass::ExecutableLib),
    (".odp", FileClass::Compressed),
    (".ods", FileClass::Compressed),
    (".odt", FileClass::Compressed),
    (".oga", FileClass::Compressed),
    (".ogg", FileClass::Compressed),
    (".opus", FileClass::Compressed),
    (".orc", FileClass::Structured),
    (".org", FileClass::SourceText),
    (".parquet", FileClass::Structured),
    (".pas", FileClass::SourceText),
    (".patch", FileClass::SourceText),
    (".pb", FileClass::Structured),
    (".pdb", FileClass::ExecutableLib),
    (".pdf", FileClass::Compressed),
    (".php", FileClass::SourceText),
    (".pkg", FileClass::Compressed),
    (".pl", FileClass::SourceText),
    (".plist", FileClass::Structured),
    (".pm", FileClass::SourceText),
    (".png", FileClass::Compressed),
    (".po", FileClass::SourceText),
    (".pod", FileClass::SourceText),
    (".pom", FileClass::Structured),
    (".pot", FileClass::SourceText),
    (".pptx", FileClass::Compressed),
    (".properties", FileClass::SourceText),
    (".props", FileClass::Structured),
    (".proto", FileClass::SourceText),
    (".ps1", FileClass::SourceText),
    (".psd1", FileClass::SourceText),
    (".psm1", FileClass::SourceText),
    (".psv", FileClass::Structured),
    (".py", FileClass::SourceText),
    (".pyc", FileClass::ExecutableLib),
    (".pyd", FileClass::ExecutableLib),
    (".pyi", FileClass::SourceText),
    (".pyo", FileClass::ExecutableLib),
    (".r", FileClass::SourceText),
    (".rar", FileClass::Compressed),
    (".rb", FileClass::SourceText),
    (".rdf", FileClass::Structured),
    (".res", FileClass::ExecutableLib),
    (".rkt", FileClass::SourceText),
    (".rlib", FileClass::ExecutableLib),
    (".rmeta", FileClass::ExecutableLib),
    (".rpm", FileClass::Compressed),
    (".rs", FileClass::SourceText),
    (".rst", FileClass::SourceText),
    (".s", FileClass::SourceText),
    (".sarc", FileClass::Compressed),
    (".sarif", FileClass::Structured),
    (".sass", FileClass::SourceText),
    (".scala", FileClass::SourceText),
    (".scm", FileClass::SourceText),
    (".scr", FileClass::ExecutableLib),
    (".scss", FileClass::SourceText),
    (".sdb", FileClass::Structured),
    (".sed", FileClass::SourceText),
    (".sh", FileClass::SourceText),
    (".snap", FileClass::SourceText),
    (".so", FileClass::ExecutableLib),
    (".spdx", FileClass::Structured),
    (".sql", FileClass::SourceText),
    (".sqlite", FileClass::Structured),
    (".sqlite3", FileClass::Structured),
    (".squashfs", FileClass::Compressed),
    (".stderr", FileClass::SourceText),
    (".stdout", FileClass::SourceText),
    (".sty", FileClass::SourceText),
    (".sv", FileClass::SourceText),
    (".svg", FileClass::SourceText),
    (".swift", FileClass::SourceText),
    (".sys", FileClass::ExecutableLib),
    (".targets", FileClass::Structured),
    (".tbz2", FileClass::Compressed),
    (".tex", FileClass::SourceText),
    (".text", FileClass::SourceText),
    (".tf", FileClass::SourceText),
    (".tgz", FileClass::Compressed),
    (".thrift", FileClass::SourceText),
    (".toml", FileClass::Structured),
    (".topojson", FileClass::Structured),
    (".tpp", FileClass::SourceText),
    (".ts", FileClass::SourceText),
    (".tsv", FileClass::Structured),
    (".tsx", FileClass::SourceText),
    (".ttl", FileClass::Structured),
    (".txt", FileClass::SourceText),
    (".txz", FileClass::Compressed),
    (".tzst", FileClass::Compressed),
    (".v", FileClass::SourceText),
    (".vb", FileClass::SourceText),
    (".vbproj", FileClass::Structured),
    (".vcf", FileClass::Structured),
    (".vcxproj", FileClass::Structured),
    (".vhd", FileClass::SourceText),
    (".vhdl", FileClass::SourceText),
    (".vim", FileClass::SourceText),
    (".vsix", FileClass::Compressed),
    (".war", FileClass::Compressed),
    (".wasm", FileClass::ExecutableLib),
    (".webm", FileClass::Compressed),
    (".webp", FileClass::Compressed),
    (".wgsl", FileClass::SourceText),
    (".whl", FileClass::Compressed),
    (".wma", FileClass::Compressed),
    (".wmv", FileClass::Compressed),
    (".woff", FileClass::Compressed),
    (".woff2", FileClass::Compressed),
    (".xhtml", FileClass::SourceText),
    (".xlsx", FileClass::Compressed),
    (".xml", FileClass::Structured),
    (".xpi", FileClass::Compressed),
    (".xsd", FileClass::Structured),
    (".xsl", FileClass::Structured),
    (".xslt", FileClass::Structured),
    (".xz", FileClass::Compressed),
    (".yaml", FileClass::Structured),
    (".yml", FileClass::Structured),
    (".zig", FileClass::SourceText),
    (".zip", FileClass::Compressed),
    (".zsh", FileClass::SourceText),
    (".zst", FileClass::Compressed),
];

/// Exact whole file names mapped to [`FileClass::SourceText`], sorted in ASCII byte order.
pub static EXACT_SOURCE_TEXT_NAMES: &[&str] = &[
    "authors",
    "changelog",
    "changes",
    "copying",
    "credits",
    "dockerfile",
    "gemfile",
    "gnumakefile",
    "install",
    "justfile",
    "kconfig",
    "license",
    "maintainers",
    "makefile",
    "news",
    "notice",
    "patents",
    "procfile",
    "rakefile",
    "readme",
    "todo",
    "vagrantfile",
];

/// Returns the frozen compound suffix table (all [`FileClass::Compressed`]).
pub fn compound_suffixes() -> &'static [&'static str] {
    COMPOUND_SUFFIXES
}

/// Returns the frozen extension-to-class table.
pub fn extension_classes() -> &'static [(&'static str, FileClass)] {
    EXTENSION_CLASSES
}

/// Returns the frozen exact file-name table (all [`FileClass::SourceText`]).
pub fn exact_source_text_names() -> &'static [&'static str] {
    EXACT_SOURCE_TEXT_NAMES
}

#[inline]
fn extract_last_segment(path_or_name: &str) -> &str {
    match path_or_name.rfind(['/', '\\']) {
        Some(idx) => &path_or_name[idx + 1..],
        None => path_or_name,
    }
}

#[inline]
fn lookup_extension(ext_lower: &str) -> Option<FileClass> {
    EXTENSION_CLASSES
        .binary_search_by(|&(k, _)| k.as_bytes().cmp(ext_lower.as_bytes()))
        .ok()
        .map(|i| EXTENSION_CLASSES[i].1)
}

#[inline]
fn lookup_exact_source_text(name_lower: &str) -> bool {
    EXACT_SOURCE_TEXT_NAMES
        .binary_search_by(|&k| k.as_bytes().cmp(name_lower.as_bytes()))
        .is_ok()
}

fn lookup_normalized_name(lower: &str) -> Option<FileClass> {
    if lower.is_empty() {
        return None;
    }

    // 1. Compound suffixes first (all map to Compressed).
    for &suffix in COMPOUND_SUFFIXES {
        if lower.ends_with(suffix) {
            return Some(FileClass::Compressed);
        }
    }

    // 2. Locate the final dot.
    match lower.rfind('.') {
        // No dot, or only a single leading dot (e.g. `.gitignore`):
        // look up the entire name against the `source_text` extension table and exact-name table.
        None | Some(0) => {
            if lookup_extension(lower) == Some(FileClass::SourceText)
                || lookup_exact_source_text(lower)
            {
                Some(FileClass::SourceText)
            } else {
                None
            }
        }
        // Final dot after position 0: look up `.ext` across all extension classes.
        Some(dot_pos) => lookup_extension(&lower[dot_pos..]),
    }
}

/// Looks up the intermediate file class from a path or file name.
///
/// Returns `None` (`unknown`) when no rule matches.
pub(crate) fn lookup_name_class(path_or_name: &str) -> Option<FileClass> {
    let segment = extract_last_segment(path_or_name);
    if segment.is_empty() {
        return None;
    }

    let bytes = segment.as_bytes();
    if !bytes.iter().any(|b| b.is_ascii_uppercase()) {
        return lookup_normalized_name(segment);
    }

    if bytes.len() <= STACK_NAME_CAP {
        let mut buf = [0u8; STACK_NAME_CAP];
        for (dst, &src) in buf[..bytes.len()].iter_mut().zip(bytes) {
            *dst = src.to_ascii_lowercase();
        }
        // Lowercasing ASCII `A..=Z` preserves valid UTF-8 byte boundaries.
        if let Ok(lower) = std::str::from_utf8(&buf[..bytes.len()]) {
            return lookup_normalized_name(lower);
        }
    }

    let lower = segment.to_ascii_lowercase();
    lookup_normalized_name(&lower)
}
