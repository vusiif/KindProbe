use super::make_source_core;
use crate::model::{DetectionCore, Verification};

pub(super) fn probe_idl_and_diagrams(
    window: &super::WindowView<'_>,
    w_bytes: &[u8],
) -> Option<DetectionCore> {
    // Mermaid diagram (.mmd / .mermaid)
    let trimmed_mmd = window.trim_start();
    if (trimmed_mmd.starts_with("flowchart ")
        || trimmed_mmd.starts_with("graph ")
        || trimmed_mmd.starts_with("sequenceDiagram")
        || trimmed_mmd.starts_with("classDiagram")
        || trimmed_mmd.starts_with("stateDiagram")
        || trimmed_mmd.starts_with("erDiagram"))
        && (window.contains("-->")
            || window.contains("->")
            || window.contains("||--")
            || window.contains("participant "))
    {
        return Some(make_source_core(
            "mmd",
            &["mmd", "mermaid"],
            "sig.text.mermaid",
            Verification::Structure,
        ));
    }

    // Graphviz DOT (.dot / .gv)
    if (window.contains("digraph ")
        || window.contains("strict digraph ")
        || window.contains("strict graph "))
        && w_bytes.contains(&b'{')
        && w_bytes.contains(&b'}')
        && (window.contains("->") || window.contains("--"))
    {
        return Some(make_source_core(
            "dot",
            &["dot", "gv"],
            "sig.text.dot",
            Verification::Structure,
        ));
    }

    // Apache Thrift IDL (.thrift)
    if window.contains("namespace ")
        && (window.contains("struct ") || window.contains("service "))
        && (window.contains("1:") || window.contains("2:"))
    {
        return Some(make_source_core(
            "thrift",
            &["thrift"],
            "sig.text.thrift",
            Verification::Structure,
        ));
    }

    // FlatBuffers Schema (.fbs)
    if window.contains("table ")
        && (window.contains("root_type ") || window.contains("file_identifier "))
        && w_bytes.contains(&b'{')
    {
        return Some(make_source_core(
            "fbs",
            &["fbs"],
            "sig.text.fbs",
            Verification::Structure,
        ));
    }

    // Cap'n Proto (.capnp)
    if window.contains("@0x") && window.contains("struct ") && window.contains("@0") {
        return Some(make_source_core(
            "capnp",
            &["capnp"],
            "sig.text.capnp",
            Verification::Structure,
        ));
    }

    // AWS Smithy IDL (.smithy)
    if window.contains("$version:")
        && window.contains("namespace ")
        && (window.contains("service ") || window.contains("structure "))
    {
        return Some(make_source_core(
            "smithy",
            &["smithy"],
            "sig.text.smithy",
            Verification::Structure,
        ));
    }

    // EditorConfig (.editorconfig)
    if (window.contains("root = true") || window.contains("[*]"))
        && (window.contains("indent_style")
            || window.contains("indent_size")
            || window.contains("end_of_line"))
    {
        return Some(make_source_core(
            "editorconfig",
            &["editorconfig"],
            "sig.text.editorconfig",
            Verification::Structure,
        ));
    }

    // Open Policy Agent Rego (.rego)
    if window.contains("package ")
        && (window.contains("default ") || window.contains("allow") || window.contains("deny"))
        && window.contains("input.")
        && w_bytes.contains(&b'{')
    {
        return Some(make_source_core(
            "rego",
            &["rego"],
            "sig.text.rego",
            Verification::Structure,
        ));
    }

    // Jsonnet (.jsonnet / .libsonnet)
    if window.contains("local ")
        && (window.contains("std.") || window.contains("+:") || window.contains("::"))
        && w_bytes.contains(&b'{')
        && w_bytes.contains(&b'}')
    {
        return Some(make_source_core(
            "jsonnet",
            &["jsonnet", "libsonnet"],
            "sig.text.jsonnet",
            Verification::Structure,
        ));
    }

    // Azure Bicep (.bicep)
    if window.contains("param ")
        && window.contains("resource ")
        && (window.contains("'Microsoft.")
            || window.contains("@description(")
            || window.contains("= {"))
    {
        return Some(make_source_core(
            "bicep",
            &["bicep"],
            "sig.text.bicep",
            Verification::Structure,
        ));
    }

    // DirectX HLSL (.hlsl / .fx)
    if (window.contains("cbuffer ")
        || window.contains("StructuredBuffer<")
        || window.contains("Texture2D"))
        && (window.contains("SV_Position")
            || window.contains("SV_Target")
            || window.contains("float4"))
    {
        return Some(make_source_core(
            "hlsl",
            &["hlsl", "fx"],
            "sig.text.hlsl",
            Verification::Structure,
        ));
    }

    // Dhall configuration (.dhall)
    if window.contains("let ")
        && (window.contains(" in ") || window.contains("\nin "))
        && (window.contains(": Type") || window.contains(": Text") || window.contains(": Natural"))
        && !w_bytes.contains(&b';')
    {
        return Some(make_source_core(
            "dhall",
            &["dhall"],
            "sig.text.dhall",
            Verification::Structure,
        ));
    }

    // Justfile (.just)
    if (window.contains("set shell") || window.contains(":="))
        && window.contains(":\n")
        && (window.contains("\n    ") || window.contains("\n\t"))
        && !window.contains(".PHONY:")
        && !w_bytes.contains(&b';')
    {
        return Some(make_source_core(
            "just",
            &["just"],
            "sig.text.just",
            Verification::Structure,
        ));
    }

    // Lean 4 (.lean)
    if (window.contains("theorem ") || window.contains("lemma ") || window.contains("inductive "))
        && window.contains(":=")
        && (window.contains("by ") || window.contains("Prop") || window.contains("Nat"))
    {
        return Some(make_source_core(
            "lean",
            &["lean"],
            "sig.text.lean",
            Verification::Structure,
        ));
    }

    // KDL Document Language (.kdl)
    if w_bytes.contains(&b'{')
        && w_bytes.contains(&b'}')
        && !w_bytes.contains(&b';')
        && !window.contains("#ifndef")
        && !window.contains("#define")
        && !window.contains("extern \"C\"")
        && window.lines().any(|l| {
            let t = l.trim();
            t.ends_with(" {") && t.contains('"')
        })
        && !window.contains("server {")
        && !window.contains("plugins {")
        && !window.contains("job \"")
        && !window.contains(" = ")
    {
        return Some(make_source_core(
            "kdl",
            &["kdl"],
            "sig.text.kdl",
            Verification::Structure,
        ));
    }

    // Rusty Object Notation (.ron)
    let ron_trimmed = window.trim();
    if ron_trimmed.starts_with('(')
        && ron_trimmed.ends_with(')')
        && ron_trimmed.contains(": ")
        && !w_bytes.contains(&b';')
        && !ron_trimmed.contains("(ns ")
        && !ron_trimmed.contains("(module")
    {
        return Some(make_source_core(
            "ron",
            &["ron"],
            "sig.text.ron",
            Verification::Structure,
        ));
    }

    // JSON5 / JSONC (.json5 / .jsonc)
    if (ron_trimmed.starts_with('{')
        || ron_trimmed.starts_with("//")
        || ron_trimmed.starts_with("/*"))
        && (window.contains("// ") || window.contains("/*"))
        && w_bytes.contains(&b'{')
        && w_bytes.contains(&b'}')
        && window.contains(": ")
        && !w_bytes.contains(&b';')
        && !window.contains("function ")
        && !window.contains("const ")
        && !window.contains("import ")
    {
        return Some(make_source_core(
            "json5",
            &["json5", "jsonc"],
            "sig.text.json5",
            Verification::Structure,
        ));
    }

    // Gherkin BDD (.feature)
    if window.contains("Feature:")
        && (window.contains("Scenario:") || window.contains("Scenario Outline:"))
        && (window.contains("Given ") || window.contains("When ") || window.contains("Then "))
    {
        return Some(make_source_core(
            "gherkin",
            &["feature"],
            "sig.text.gherkin",
            Verification::Structure,
        ));
    }

    // Neo4j Cypher (.cypher / .cql)
    if window.contains("MATCH (")
        && (window.contains("RETURN ") || window.contains("WHERE ") || window.contains("CREATE ("))
    {
        return Some(make_source_core(
            "cypher",
            &["cypher", "cql"],
            "sig.text.cypher",
            Verification::Structure,
        ));
    }

    // W3C SPARQL (.rq / .sparql)
    if (window.contains("SELECT ") || window.contains("PREFIX "))
        && (window.contains("WHERE {") || window.contains("WHERE{"))
        && (window.contains("?") || window.contains("FILTER "))
    {
        return Some(make_source_core(
            "sparql",
            &["rq", "sparql"],
            "sig.text.sparql",
            Verification::Structure,
        ));
    }

    // Well-Known Text Geometry (.wkt)
    if ron_trimmed.starts_with("POINT (")
        || ron_trimmed.starts_with("LINESTRING (")
        || ron_trimmed.starts_with("POLYGON ((")
        || ron_trimmed.starts_with("MULTIPOLYGON ((")
        || ron_trimmed.starts_with("GEOMETRYCOLLECTION (")
        || (ron_trimmed.starts_with("SRID=")
            && (ron_trimmed.contains(";POINT") || ron_trimmed.contains(";POLYGON")))
    {
        return Some(make_source_core(
            "wkt",
            &["wkt"],
            "sig.text.wkt",
            Verification::Structure,
        ));
    }
    None
}
