use super::xml_html::make_core;
use crate::model::DetectionCore;

pub(super) fn probe_xml_subformats(
    head: &[u8],
    trimmed: &str,
    is_xml_head: bool,
) -> Option<DetectionCore> {
    let contains_sub =
        |pattern: &[u8]| -> bool { head.windows(pattern.len()).any(|w| w == pattern) };
    if (head.starts_with(b"<ivy-module") || (is_xml_head && contains_sub(b"<ivy-module")))
        && trimmed.contains("<info")
    {
        return Some(make_core(
            "ivy",
            "text",
            Some("xml"),
            "xml",
            &["xml"],
            "sig.text.ivy",
        ));
    }
    if (head.starts_with(b"<testsuite") || (is_xml_head && contains_sub(b"<testsuite")))
        && trimmed.contains("<testcase")
    {
        return Some(make_core(
            "junit",
            "data",
            Some("xml"),
            "xml",
            &["xml"],
            "sig.text.junit",
        ));
    }
    if (head.starts_with(b"<coverage") || (is_xml_head && contains_sub(b"<coverage")))
        && trimmed.contains("<packages")
        && trimmed.contains("line-rate=")
    {
        return Some(make_core(
            "cobertura",
            "data",
            Some("xml"),
            "xml",
            &["xml"],
            "sig.text.cobertura",
        ));
    }
    if (head.starts_with(b"<checkstyle") || (is_xml_head && contains_sub(b"<checkstyle")))
        && trimmed.contains("<file")
        && trimmed.contains("<error")
    {
        return Some(make_core(
            "checkstyle",
            "data",
            Some("xml"),
            "xml",
            &["xml"],
            "sig.text.checkstyle",
        ));
    }
    if (head.starts_with(b"<interface") || (is_xml_head && contains_sub(b"<interface")))
        && trimmed.contains("<object class=\"Gtk")
    {
        return Some(make_core(
            "glade",
            "text",
            Some("xml"),
            "glade",
            &["glade", "ui"],
            "sig.text.glade",
        ));
    }
    if (head.starts_with(b"<ui") || (is_xml_head && contains_sub(b"<ui")))
        && trimmed.contains("<widget class=")
    {
        return Some(make_core(
            "qt_ui",
            "text",
            Some("xml"),
            "ui",
            &["ui", "xml"],
            "sig.text.qt_ui",
        ));
    }
    if (head.starts_with(b"<xliff") || (is_xml_head && contains_sub(b"<xliff")))
        && trimmed.contains("<file")
        && (trimmed.contains("<trans-unit") || trimmed.contains("<unit"))
    {
        return Some(make_core(
            "xliff",
            "text",
            Some("xml"),
            "xlf",
            &["xlf", "xliff"],
            "sig.text.xliff",
        ));
    }
    if (head.starts_with(b"<tmx") || (is_xml_head && contains_sub(b"<tmx")))
        && trimmed.contains("<tu")
        && trimmed.contains("<tuv")
    {
        return Some(make_core(
            "tmx",
            "text",
            Some("xml"),
            "tmx",
            &["tmx", "xml"],
            "sig.text.tmx",
        ));
    }
    if (head.starts_with(b"<score-partwise") || (is_xml_head && contains_sub(b"<score-partwise")))
        && trimmed.contains("<part")
    {
        return Some(make_core(
            "musicxml",
            "audio",
            Some("xml"),
            "musicxml",
            &["musicxml", "xml"],
            "sig.text.musicxml",
        ));
    }
    if (head.starts_with(b"<mxfile") || (is_xml_head && contains_sub(b"<mxfile")))
        && (trimmed.contains("<diagram") || trimmed.contains("<mxGraphModel"))
    {
        return Some(make_core(
            "drawio",
            "diagram",
            Some("xml"),
            "drawio",
            &["drawio", "xml"],
            "sig.text.drawio",
        ));
    }
    if (head.starts_with(b"<definitions")
        || head.starts_with(b"<bpmn:definitions")
        || (is_xml_head && (contains_sub(b"<definitions") || contains_sub(b"<bpmn:definitions"))))
        && trimmed.contains("omg.org/spec/BPMN")
    {
        return Some(make_core(
            "bpmn",
            "diagram",
            Some("xml"),
            "bpmn",
            &["bpmn", "xml"],
            "sig.text.bpmn",
        ));
    }
    if (head.starts_with(b"<configuration") || (is_xml_head && contains_sub(b"<configuration")))
        && trimmed.contains("<packageSources")
    {
        return Some(make_core(
            "nuget_config",
            "configuration",
            Some("xml"),
            "config",
            &["config", "xml"],
            "sig.text.nuget_config",
        ));
    }
    if (head.starts_with(b"<settings") || (is_xml_head && contains_sub(b"<settings")))
        && trimmed.contains("maven.apache.org/SETTINGS")
    {
        return Some(make_core(
            "maven_settings",
            "configuration",
            Some("xml"),
            "xml",
            &["xml"],
            "sig.text.maven_settings",
        ));
    }
    if (head.starts_with(b"<rdf:rdf") || (is_xml_head && contains_sub(b"<rdf:rdf")))
        && trimmed.contains("w3.org/2002/07/owl#")
    {
        return Some(make_core(
            "owl",
            "data",
            Some("xml"),
            "owl",
            &["owl", "xml"],
            "sig.text.owl",
        ));
    }
    if (head.starts_with(b"<mets") || (is_xml_head && contains_sub(b"<mets")))
        && trimmed.contains("loc.gov/METS/")
    {
        return Some(make_core(
            "mets",
            "document",
            Some("xml"),
            "xml",
            &["xml"],
            "sig.text.mets",
        ));
    }
    if (head.starts_with(b"<mods") || (is_xml_head && contains_sub(b"<mods")))
        && trimmed.contains("loc.gov/mods/v3")
    {
        return Some(make_core(
            "mods",
            "document",
            Some("xml"),
            "xml",
            &["xml"],
            "sig.text.mods",
        ));
    }
    if (head.starts_with(b"<article") || (is_xml_head && contains_sub(b"<article")))
        && trimmed.contains("dtd-version=")
        && trimmed.contains("<article-meta")
    {
        return Some(make_core(
            "jats",
            "document",
            Some("xml"),
            "xml",
            &["xml", "nxml"],
            "sig.text.jats",
        ));
    }
    if (head.starts_with(b"<srx") || (is_xml_head && contains_sub(b"<srx")))
        && trimmed.contains("<languagerules")
    {
        return Some(make_core(
            "srx",
            "text",
            Some("xml"),
            "srx",
            &["srx", "xml"],
            "sig.text.srx",
        ));
    }
    if (head.starts_with(b"<tbx")
        || head.starts_with(b"<martif")
        || (is_xml_head && (contains_sub(b"<tbx") || contains_sub(b"<martif"))))
        && trimmed.contains("<termEntry")
    {
        return Some(make_core(
            "tbx",
            "text",
            Some("xml"),
            "tbx",
            &["tbx", "xml"],
            "sig.text.tbx",
        ));
    }

    None
}
