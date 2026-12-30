use crate::model::{
    DetectionCore, DetectionReport, ExtensionStatus, Identification, Inspection, Verification,
};

/// Probes whether the text represents a YAML or TOML configuration document, returning zero-allocation DetectionCore.
pub fn probe_config_core(text: &str) -> Option<DetectionCore> {
    let trimmed = text.trim_start();
    if trimmed.is_empty() {
        return None;
    }

    // 1. INI detection: Semicolon comment followed by [section] or key=value
    let mut lines = trimmed.lines().filter(|l| !l.trim().is_empty());
    if let Some(first_line) = lines.next() {
        let fl = first_line.trim();
        if fl.starts_with(';') {
            if let Some(next_line) = lines.next() {
                let nl = next_line.trim();
                if (nl.starts_with('[') && nl.ends_with(']')) || nl.contains('=') {
                    return Some(make_config_core(
                        "ini",
                        &["ini", "cfg", "conf"],
                        "sig.text.ini",
                    ));
                }
            }
        }
    }

    // 2. TOML detection (skipping leading `#` comments, excluding shebangs/preprocessor/Rust attrs)
    if is_toml_document(trimmed) {
        return Some(make_config_core("toml", &["toml"], "sig.text.toml"));
    }

    // 3. EML (RFC 5322 email) detection: >= 2 standard email headers at top
    let mut eml_headers = 0usize;
    for line in trimmed.lines().take(12) {
        if line.trim().is_empty() {
            break;
        }
        let lb = line.as_bytes();
        let is_hdr = lb
            .get(..5)
            .is_some_and(|p| p.eq_ignore_ascii_case(b"from:"))
            || lb.get(..3).is_some_and(|p| p.eq_ignore_ascii_case(b"to:"))
            || lb
                .get(..8)
                .is_some_and(|p| p.eq_ignore_ascii_case(b"subject:"))
            || lb
                .get(..5)
                .is_some_and(|p| p.eq_ignore_ascii_case(b"date:"))
            || lb
                .get(..13)
                .is_some_and(|p| p.eq_ignore_ascii_case(b"mime-version:"))
            || lb
                .get(..11)
                .is_some_and(|p| p.eq_ignore_ascii_case(b"message-id:"));
        if is_hdr {
            eml_headers += 1;
            if eml_headers >= 2 {
                return Some(DetectionCore {
                    format_id: Some("eml"),
                    category: "email",
                    container_id: None,
                    identification: Identification::Format,
                    verification: Verification::Structure,
                    inspection: Inspection::Complete,
                    recommended_extension: Some("eml"),
                    accepted_extensions: &["eml", "mht"],
                    primary_evidence: Some("sig.text.eml"),
                    secondary_evidence: None,
                    warning: None,
                    candidate: None,
                });
            }
        }
    }

    // 2. YAML detection: Starts with document marker "---" (excluding unified diff, bare dividers,
    //    and Astro/Markdown frontmatter) or structured key: value pairs.
    if is_yaml_doc_start(trimmed) {
        return Some(make_config_core("yaml", &["yaml", "yml"], "sig.text.yaml"));
    }

    // Heuristic for key: value structured documents
    let mut valid_yaml_lines = 0usize;
    let mut total_lines = 0usize;

    for line in trimmed.lines().take(10) {
        let l = line.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        total_lines += 1;
        if l.starts_with("- ") {
            valid_yaml_lines += 1;
        } else if let Some((k, v)) = l.split_once(':') {
            let k_trimmed = k.trim();
            if !k_trimmed.is_empty()
                && !k_trimmed.contains(' ')
                && k_trimmed
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
            {
                valid_yaml_lines += 1;
                if matches!(v.trim(), "|" | ">" | "|-" | ">-" | "|+" | ">+") {
                    break;
                }
            }
        }
    }

    if total_lines >= 2
        && valid_yaml_lines == total_lines
        && !(trimmed.contains("web: ")
            && (trimmed.contains("worker: ") || trimmed.contains("release: ")))
        && !(trimmed.contains("User-agent:")
            && (trimmed.contains("Disallow:") || trimmed.contains("Allow:")))
    {
        return Some(make_config_core("yaml", &["yaml", "yml"], "sig.text.yaml"));
    }

    None
}

fn is_toml_section_header(line: &str) -> bool {
    if !line.starts_with('[') || !line.ends_with(']') || line.len() < 3 {
        return false;
    }
    if matches!(
        line,
        "[*]"
            | "[Unit]"
            | "[Desktop Entry]"
            | "[user]"
            | "[core]"
            | "[Flatpak Ref]"
            | "[mysqld]"
            | "[PHP]"
    ) || line.starts_with("[submodule ")
        || line.starts_with("[program:")
        || line.contains("://")
        || line.contains('(')
    {
        return false;
    }
    let inner = if let Some(s) = line.strip_prefix("[[").and_then(|s| s.strip_suffix("]]")) {
        s.trim()
    } else {
        line[1..line.len() - 1].trim()
    };
    !inner.is_empty()
        && inner.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'"' | b'\'' | b' ')
        })
}

fn is_toml_assignment(line: &str) -> bool {
    let Some((lhs, rhs)) = line.split_once('=') else {
        return false;
    };
    let k = lhs.trim();
    let v = rhs.trim();
    if k.is_empty() || v.is_empty() || v.starts_with('=') {
        return false;
    }
    // Reject shell/code declarations (`const x =`, `let x =`, `export x =`, `var x =`, `def `)
    if k.contains(' ') {
        return false;
    }
    // Reject ALL_CAPS .env variables without section headers by requiring valid TOML bare/dotted key
    let valid_key = k
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'"' | b'\''));
    if !valid_key {
        return false;
    }
    true
}

fn is_toml_typed_value(line: &str) -> bool {
    let Some((_, rhs)) = line.split_once('=') else {
        return false;
    };
    let v = rhs.trim();
    v.starts_with('"')
        || v.starts_with('\'')
        || v.starts_with('[')
        || v.starts_with('{')
        || v == "true"
        || v == "false"
        || v.starts_with("true ")
        || v.starts_with("false ")
}

fn is_toml_document(trimmed: &str) -> bool {
    // Exclude shebangs, C/C++ preprocessor, and Rust attributes immediately
    if trimmed.starts_with("#!")
        || trimmed.starts_with("#include")
        || trimmed.starts_with("#define")
        || trimmed.starts_with("#ifndef")
        || trimmed.starts_with("#ifdef")
        || trimmed.starts_with("#pragma")
        || trimmed.starts_with("#[")
    {
        return false;
    }

    let mut non_comment_lines = trimmed
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'));

    let Some(first_code) = non_comment_lines.next() else {
        return false;
    };

    if trimmed.lines().any(|l| l.trim_start().starts_with(';')) {
        return false;
    }

    // Case A: First non-comment line is a TOML `[section]` or `[[array_table]]` header.
    if is_toml_section_header(first_code) {
        return non_comment_lines
            .take(64)
            .any(|l| !l.starts_with('[') && is_toml_assignment(l));
    }

    // Case B: Top-level TOML key = value (e.g. wrangler.toml / pyproject.toml) followed by
    // a `[section]`/`[[array]]` header or >= 3 typed TOML assignments.
    if is_toml_assignment(first_code)
        && first_code
            .split_once('=')
            .is_some_and(|(k, _)| k.trim().bytes().any(|b| b.is_ascii_lowercase()))
    {
        let mut typed_assignments = usize::from(is_toml_typed_value(first_code));
        let mut has_section = false;
        for line in non_comment_lines.take(40) {
            if is_toml_section_header(line) {
                has_section = true;
                break;
            }
            if is_toml_assignment(line) && is_toml_typed_value(line) {
                typed_assignments += 1;
            }
        }
        if (has_section && typed_assignments >= 1) || typed_assignments >= 3 {
            return true;
        }
    }

    false
}

fn is_yaml_doc_start(trimmed: &str) -> bool {
    let Some(after) = trimmed.strip_prefix("---") else {
        return false;
    };
    if after.starts_with(" a/") || after.starts_with(" b/") {
        return false;
    }
    if (after.starts_with(' ') || after.starts_with('\t')) && trimmed.contains("\n+++ ") {
        return false;
    }
    if trimmed.contains("\n---") {
        let is_astro =
            (trimmed.contains("import ") || trimmed.contains("const ")) && trimmed.contains('<');
        let is_md_frontmatter =
            trimmed.contains("\n# ") || trimmed.contains("\n## ") || trimmed.contains("\n```");
        if is_astro || is_md_frontmatter {
            return false;
        }
    }
    if let Some(rest) = after
        .strip_prefix("\r\n")
        .or_else(|| after.strip_prefix('\n'))
    {
        return rest
            .lines()
            .map(str::trim)
            .find(|l| !l.is_empty())
            .is_some_and(|l| {
                l.starts_with("- ")
                    || l.starts_with('#')
                    || l.starts_with('{')
                    || l.starts_with('[')
                    || l.split_once(':').is_some_and(|(k, v)| {
                        let k = k.trim();
                        !k.is_empty()
                            && !k.contains(' ')
                            && k.chars()
                                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
                            && (v.is_empty() || v.starts_with(' ') || v.starts_with('\t'))
                    })
            });
    }
    if let Some(rest) = after.strip_prefix(' ').or_else(|| after.strip_prefix('\t')) {
        let r = rest.trim_start();
        return r.starts_with('#')
            || r.starts_with('{')
            || r.starts_with('[')
            || r.starts_with("- ");
    }
    false
}

/// Probes whether the text represents a YAML or TOML configuration document.
pub fn probe_config(text: &str) -> Option<DetectionReport> {
    probe_config_core(text)
        .map(|core| core.to_report(Default::default(), ExtensionStatus::Undetermined))
}

fn make_config_core(
    fid: &'static str,
    exts: &'static [&'static str],
    ev: &'static str,
) -> DetectionCore {
    DetectionCore {
        format_id: Some(fid),
        category: "text",
        container_id: None,
        identification: Identification::Format,
        verification: Verification::Structure,
        inspection: Inspection::Complete,
        recommended_extension: Some(fid),
        accepted_extensions: exts,
        primary_evidence: Some(ev),
        secondary_evidence: None,
        warning: None,
        candidate: None,
    }
}
