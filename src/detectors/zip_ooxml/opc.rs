use crate::model::WarningItem;
use quick_xml::events::Event;
use quick_xml::reader::Reader as XmlReader;
use std::io::BufRead;

pub const TRANSITIONAL_REL_OFFICE_DOC: &str =
    "http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument";
pub const STRICT_REL_OFFICE_DOC: &str =
    "http://purl.oclc.org/ooxml/officeDocument/relationships/officeDocument";
pub const VISIO_REL_DOC: &str = "http://schemas.microsoft.com/visio/2010/relationships/document";

fn is_normalized_opc_path(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    let Some(&last) = bytes.last() else {
        return true;
    };
    if last == b'/' || last == b'\\' || last.is_ascii_whitespace() {
        return false;
    }

    let mut segment_start = 0;
    for (i, &byte) in bytes.iter().enumerate() {
        if byte == b'/' {
            if matches!(&bytes[segment_start..i], b"" | b"." | b"..") {
                return false;
            }
            segment_start = i + 1;
        } else if byte == b'\\' || byte.is_ascii_whitespace() {
            return false;
        }
    }
    !matches!(&bytes[segment_start..], b"." | b"..")
}

/// Normalizes an OPC relative or absolute path relative to package root.
/// Returns `None` if traversal segments (`..`) escape above package root
/// or the resulting normalized path is empty.
pub fn try_normalize_opc_path(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let stripped = trimmed.trim_start_matches('/');
    if is_normalized_opc_path(stripped) {
        return (!stripped.is_empty()).then(|| stripped.to_string());
    }
    let s = trimmed.replace('\\', "/");
    let parts = s.split('/');
    let mut stack = Vec::new();

    for p in parts {
        let seg = p.trim();
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            stack.pop()?;
        } else {
            stack.push(seg);
        }
    }
    if stack.is_empty() {
        None
    } else {
        Some(stack.join("/"))
    }
}

/// Normalizes an OPC relative or absolute path relative to package root.
/// Returns normalized path without leading slash, e.g. "word/document.xml".
pub fn normalize_opc_path(raw: &str) -> String {
    let trimmed = raw.trim();
    let stripped = trimmed.trim_start_matches('/');
    if is_normalized_opc_path(stripped) {
        return stripped.to_string();
    }
    let s = trimmed.replace('\\', "/");
    let parts = s.split('/');
    let mut stack = Vec::new();

    for p in parts {
        let seg = p.trim();
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            stack.pop();
        } else {
            stack.push(seg);
        }
    }
    stack.join("/")
}

/// Normalizes an OPC relative or absolute path, returning a borrowed `Cow`
/// if already clean to avoid heap allocations.
pub fn normalize_opc_path_cow<'a>(raw: &'a str) -> std::borrow::Cow<'a, str> {
    let trimmed = raw.trim();
    let stripped = trimmed.trim_start_matches('/');
    if is_normalized_opc_path(stripped) {
        std::borrow::Cow::Borrowed(stripped)
    } else {
        std::borrow::Cow::Owned(normalize_opc_path(raw))
    }
}

/// Resolves a target relative to a base directory within an OPC package.
/// Rejects paths that escape the package root (`..` past root).
pub fn resolve_target_path(base_dir: &str, target: &str) -> Option<String> {
    let trimmed = target.trim();
    let has_backslash = trimmed.as_bytes().contains(&b'\\');
    let t_cow = if has_backslash {
        std::borrow::Cow::Owned(trimmed.replace('\\', "/"))
    } else {
        std::borrow::Cow::Borrowed(trimmed)
    };
    let t = t_cow.as_ref();
    if t.starts_with('/') {
        try_normalize_opc_path(t)
    } else {
        let combined = if base_dir.is_empty() {
            std::borrow::Cow::Borrowed(t)
        } else {
            std::borrow::Cow::Owned(format!("{}/{}", base_dir, t))
        };
        try_normalize_opc_path(&combined)
    }
}

/// Parses `_rels/.rels` XML to find the officeDocument core relationship target.
pub fn parse_package_relationships<R: BufRead>(reader: R) -> Result<Option<String>, WarningItem> {
    let mut reader = XmlReader::from_reader(reader);
    reader.config_mut().trim_text(false);
    reader.config_mut().check_comments = false;

    let mut target_val: Option<String> = None;
    let mut buf = Vec::new();

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(ref e)) | Ok(Event::Empty(ref e)) => {
                if e.name().as_ref() == "Relationship" {
                    let mut is_office_doc = false;
                    let mut rel_target = None;

                    for attr in e.attributes().flatten() {
                        if attr.key.as_ref() == "Type" {
                            let val = attr.value.as_ref();
                            if val == TRANSITIONAL_REL_OFFICE_DOC
                                || val == STRICT_REL_OFFICE_DOC
                                || val == VISIO_REL_DOC
                            {
                                is_office_doc = true;
                            }
                        } else if attr.key.as_ref() == "Target" {
                            rel_target = Some(attr.value);
                        }
                    }

                    if is_office_doc {
                        if let Some(target_str) = rel_target {
                            if !target_str.is_empty() {
                                if target_val.is_some() {
                                    return Err(WarningItem::new(
                                        "ooxml.conflicting_relationships",
                                        "Multiple officeDocument core relationships found in _rels/.rels",
                                    ));
                                }
                                target_val = Some(target_str.into_owned());
                            }
                        }
                    }
                }
            }
            Ok(Event::Eof) => break,
            Err(e) => {
                return Err(WarningItem::new(
                    "ooxml.rels_xml_error",
                    format!("XML error parsing _rels/.rels: {}", e),
                ));
            }
            _ => (),
        }
        buf.clear();
    }

    Ok(target_val)
}

/// Parses `[Content_Types].xml` to locate the content type of the target part.
pub fn parse_content_types<R: BufRead>(
    reader: R,
    normalized_target: &str,
) -> Result<Option<String>, WarningItem> {
    let mut reader = XmlReader::from_reader(reader);
    reader.config_mut().trim_text(false);
    reader.config_mut().check_comments = false;

    let file_name = normalized_target
        .rsplit('/')
        .next()
        .unwrap_or(normalized_target);
    let target_ext = file_name.rsplit_once('.').map(|(_, ext)| ext).unwrap_or("");

    let mut matched_override: Option<String> = None;
    let mut matched_default: Option<String> = None;

    let mut buf = Vec::new();
    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(ref e)) | Ok(Event::Empty(ref e)) => {
                if matched_override.is_some() {
                    buf.clear();
                    continue;
                }
                let name = e.name();
                if name.as_ref() == "Override" {
                    let mut matches = false;
                    let mut ct_val = None;
                    for attr in e.attributes().flatten() {
                        if attr.key.as_ref() == "PartName" {
                            let val = attr.value.as_ref();
                            let trimmed_val = val.strip_prefix('/').unwrap_or(val);
                            if trimmed_val.eq_ignore_ascii_case(normalized_target) {
                                matches = true;
                            }
                        } else if attr.key.as_ref() == "ContentType" {
                            ct_val = Some(attr.value);
                        }
                    }
                    if matches && matched_override.is_none() {
                        if let Some(val) = ct_val {
                            matched_override = Some(val.into_owned());
                        }
                    }
                } else if name.as_ref() == "Default" {
                    let mut matches = false;
                    let mut ct_val = None;
                    for attr in e.attributes().flatten() {
                        if attr.key.as_ref() == "Extension" {
                            if attr.value.eq_ignore_ascii_case(target_ext) {
                                matches = true;
                            }
                        } else if attr.key.as_ref() == "ContentType" {
                            ct_val = Some(attr.value);
                        }
                    }
                    if matches && matched_default.is_none() {
                        if let Some(val) = ct_val {
                            matched_default = Some(val.into_owned());
                        }
                    }
                }
            }
            Ok(Event::Eof) => break,
            Err(e) => {
                return Err(WarningItem::new(
                    "ooxml.content_types_xml_error",
                    format!("XML error parsing [Content_Types].xml: {}", e),
                ));
            }
            _ => (),
        }
        buf.clear();
    }

    if let Some(ct) = matched_override {
        return Ok(Some(ct));
    }
    if let Some(ct) = matched_default {
        return Ok(Some(ct));
    }

    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::is_normalized_opc_path;

    #[test]
    fn single_pass_matches_previous_normalized_path_rules() {
        let parts = [
            "", ".", "..", "...", "a", "file.xml", "a b", "\t", "\n", "\u{00a0}", "资料",
        ];
        for first in parts {
            for separator in ["", "/", "//", "\\", " / "] {
                for last in parts {
                    for path in [
                        format!("{first}{separator}{last}"),
                        format!("word/{first}{separator}{last}/part.xml"),
                    ] {
                        let expected = path.is_empty()
                            || (!path.bytes().any(|b| b == b'\\' || b.is_ascii_whitespace())
                                && path.split('/').all(|part| !matches!(part, "" | "." | "..")));
                        assert_eq!(is_normalized_opc_path(&path), expected, "{path:?}");
                    }
                }
            }
        }
    }
}
