use super::make_source_core;
use crate::model::{DetectionCore, Verification};

pub(super) fn probe_specialized_extra(
    window: &super::WindowView<'_>,
    w_bytes: &[u8],
) -> Option<DetectionCore> {
    // Common Lisp (.lisp / .lsp / .cl)
    if window.contains("(defun ")
        && (window.contains("(defparameter ")
            || window.contains("(defvar ")
            || window.contains("(format t "))
    {
        return Some(make_source_core(
            "lisp",
            &["lisp", "lsp", "cl"],
            "sig.text.lisp",
            Verification::Structure,
        ));
    }

    // ReScript (.res / .resi)
    if window.contains("let ")
        && (window.contains("Js.log(")
            || window.contains("Console.log(")
            || window.contains("@react.component"))
        && !w_bytes.contains(&b';')
    {
        return Some(make_source_core(
            "rescript",
            &["res", "resi"],
            "sig.text.rescript",
            Verification::Structure,
        ));
    }

    // Salesforce Apex (.cls / .trigger)
    if window.contains("public with sharing class ")
        || (window.contains("trigger ")
            && window.contains(" on ")
            && window.contains("before insert"))
    {
        return Some(make_source_core(
            "apex",
            &["cls", "trigger"],
            "sig.text.apex",
            Verification::Structure,
        ));
    }

    // SAP ABAP (.abap)
    if window.contains("REPORT ")
        && (window.contains("DATA:") || window.contains("WRITE:") || window.contains("SELECT "))
    {
        return Some(make_source_core(
            "abap",
            &["abap"],
            "sig.text.abap",
            Verification::Structure,
        ));
    }

    // C# (.cs)
    if window.contains("using System")
        && (window.contains("namespace ")
            || window.contains("class ")
            || window.contains("record "))
    {
        return Some(make_source_core(
            "cs",
            &["cs"],
            "sig.text.csharp",
            Verification::Structure,
        ));
    }

    // Swift (.swift)
    if (window.contains("import Foundation")
        || window.contains("import SwiftUI")
        || window.contains("import UIKit"))
        && (window.contains("func ")
            || window.contains("struct ")
            || window.contains("class ")
            || window.contains("let "))
    {
        return Some(make_source_core(
            "swift",
            &["swift"],
            "sig.text.swift",
            Verification::Structure,
        ));
    }

    // R (.r)
    if window.contains("<-")
        && (window.contains("library(")
            || window.contains("data.frame(")
            || window.contains("ggplot("))
    {
        return Some(make_source_core(
            "r",
            &["r", "R"],
            "sig.text.r",
            Verification::Structure,
        ));
    }

    // .env (dotenv)
    let env_hits = window
        .lines()
        .take(20)
        .filter(|l| {
            let t = l.trim();
            if let Some((k, _v)) = t.split_once('=') {
                !k.is_empty()
                    && !k.contains(' ')
                    && k.bytes()
                        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
                    && (k.contains('_')
                        || matches!(k, "PORT" | "HOST" | "DEBUG" | "ENV" | "SECRET"))
            } else {
                false
            }
        })
        .count();
    if env_hits >= 2 {
        return Some(make_source_core(
            "env",
            &["env"],
            "sig.text.env",
            Verification::Structure,
        ));
    }

    // Gradle (.gradle) & Nginx (.conf)
    if (window.contains("plugins {") || window.contains("dependencies {"))
        && (window.contains("implementation")
            || window.contains("testImplementation")
            || window.contains("apply plugin:"))
    {
        return Some(make_source_core(
            "gradle",
            &["gradle"],
            "sig.text.gradle",
            Verification::Structure,
        ));
    }
    if (window.contains("server {") || window.contains("http {"))
        && (window.contains("listen ")
            || window.contains("location ")
            || window.contains("server_name "))
    {
        return Some(make_source_core(
            "nginx",
            &["conf"],
            "sig.text.nginx",
            Verification::Structure,
        ));
    }

    // .gitignore / .dockerignore
    let ignore_patterns = [
        "target/",
        "node_modules/",
        "__pycache__/",
        ".DS_Store",
        "*.log",
        "*.pyc",
        "dist/",
        "build/",
        ".env",
    ];
    let ignore_hits = ignore_patterns
        .iter()
        .filter(|pat| window.lines().any(|l| l.trim() == **pat))
        .count();
    if ignore_hits >= 2 {
        return Some(make_source_core(
            "gitignore",
            &["gitignore", "dockerignore"],
            "sig.text.gitignore",
            Verification::Structure,
        ));
    }

    // PowerShell (.ps1)
    if ((window.contains("[CmdletBinding(")
        || window.contains("param(")
        || window.contains("Param(")
        || window.contains("$PSScriptRoot"))
        && (window.contains("Write-Host")
            || window.contains("Write-Output")
            || window.contains("Get-ChildItem")
            || window.contains("Set-ExecutionPolicy")
            || w_bytes.contains(&b'$')))
        || (window.contains("<#")
            && (window.contains(".Synopsis")
                || window.contains(".SYNOPSIS")
                || window.contains(".Description")
                || window.contains(".DESCRIPTION"))
            && (window.contains(".Parameter")
                || window.contains(".PARAMETER")
                || window.contains(".Example")
                || window.contains(".EXAMPLE")
                || window.contains("$Env:")
                || window.contains("$env:")))
    {
        return Some(make_source_core(
            "ps1",
            &["ps1", "psm1", "psd1"],
            "sig.text.powershell",
            Verification::Structure,
        ));
    }

    // Nix expression (.nix)
    if (window.contains("{ pkgs ?")
        || window.contains("stdenv.mkDerivation")
        || window.contains("pkgs.mkShell"))
        && window.contains(';')
    {
        return Some(make_source_core(
            "nix",
            &["nix"],
            "sig.text.nix",
            Verification::Structure,
        ));
    }

    // SQL (.sql)
    let has_sql = ((window.contains("CREATE TABLE ") || window.contains("create table "))
        && window.contains('('))
        || ((window.contains("SELECT ") || window.contains("select "))
            && (window.contains(" FROM ") || window.contains(" from "))
            && window.contains(';'))
        || ((window.contains("INSERT INTO ") || window.contains("insert into "))
            && (window.contains("VALUES") || window.contains("values")));
    if has_sql {
        return Some(make_source_core(
            "sql",
            &["sql"],
            "sig.text.sql",
            Verification::Structure,
        ));
    }

    // Lua (.lua)
    if window.contains("local ")
        && window.contains("function ")
        && window.contains("end")
        && !window.contains('{')
        && !window.contains("using ")
    {
        return Some(make_source_core(
            "lua",
            &["lua"],
            "sig.text.lua",
            Verification::Structure,
        ));
    }

    // Julia (.jl) — require line-start `using ` and `function ` so comments/TOML prose do not false-match
    if window.contains("using ")
        && window.contains("function ")
        && window.contains("end")
        && (window.contains("::") || window.contains("println(") || window.contains('@'))
        && window.lines().any(|l| l.trim_start().starts_with("using "))
        && window
            .lines()
            .any(|l| l.trim_start().starts_with("function "))
    {
        return Some(make_source_core(
            "jl",
            &["jl"],
            "sig.text.julia",
            Verification::Structure,
        ));
    }

    // TypeScript & JavaScript (placed after specialized web/IDL/mobile languages like Astro/Dart/IDL
    // and before CSS so JS files containing inline CSS strings are not hijacked by CSS)
    if let Some(js_ts) = probe_js_ts(window) {
        return Some(js_ts);
    }

    // SCSS (check before CSS since SCSS shares CSS properties + `$` vars / `@mixin`)
    if w_bytes.contains(&b'{')
        && w_bytes.contains(&b'}')
        && (window.contains("@mixin ")
            || window.contains("@include ")
            || (w_bytes.contains(&b'$') && window.contains(": ")))
        && (window.contains("color:")
            || window.contains("margin:")
            || window.contains("padding:")
            || window.contains("display:"))
    {
        return Some(make_source_core(
            "scss",
            &["scss"],
            "sig.text.scss",
            Verification::Structure,
        ));
    }

    // Less (.less) before CSS
    if w_bytes.contains(&b'{')
        && w_bytes.contains(&b'}')
        && w_bytes.contains(&b'@')
        && window.lines().any(|l| {
            let t = l.trim_start();
            t.starts_with('@')
                && t.contains(':')
                && t.ends_with(';')
                && !t.starts_with("@media")
                && !t.starts_with("@import")
        })
        && (window.contains("color:")
            || window.contains("margin:")
            || window.contains("padding:")
            || window.contains("display:"))
    {
        return Some(make_source_core(
            "less",
            &["less"],
            "sig.text.less",
            Verification::Structure,
        ));
    }

    // CSS detection: braces + >= 2 CSS property/at-rule markers
    if w_bytes.contains(&b'{') && w_bytes.contains(&b'}') {
        let css_markers = [
            "color:",
            "display:",
            "margin:",
            "padding:",
            "font-size:",
            "font-family:",
            "font-weight:",
            "background:",
            "background-color:",
            "width:",
            "height:",
            "border:",
            "border-radius:",
            "position:",
            "text-align:",
            "box-shadow:",
            ":root",
            "var(--",
            "@media ",
            "@import ",
        ];
        let hits = css_markers.iter().filter(|m| window.contains(*m)).count();
        if hits >= 2 {
            return Some(make_source_core(
                "css",
                &["css"],
                "sig.text.css",
                Verification::Structure,
            ));
        }
    }
    None
}

fn probe_js_ts(window: &super::WindowView<'_>) -> Option<DetectionCore> {
    if window.contains("<?php") || window.contains("#include") {
        return None;
    }

    let mut has_js_es_import = false;
    let mut has_js_export = false;
    let mut has_js_decl = false;
    let mut has_js_function = false;
    let mut has_ts_decl = false;
    let mut in_code_fence = false;

    for line in window.lines() {
        let trimmed = line.trim_start();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with("```") {
            in_code_fence = !in_code_fence;
            continue;
        }
        if in_code_fence
            || trimmed.starts_with("//")
            || trimmed.starts_with("/*")
            || trimmed.starts_with('*')
        {
            continue;
        }

        let trimmed_bytes = trimmed.as_bytes();
        let split_pos = trimmed_bytes
            .iter()
            .position(|&b| b.is_ascii_whitespace() || b == b'(');
        let (first_word, rest) = match split_pos {
            Some(pos) => (&trimmed[..pos], trimmed[pos..].trim_start()),
            None => (trimmed, ""),
        };

        match first_word {
            "const" | "var" => has_js_decl = true,
            "let" => {
                if !rest.starts_with("mut ") {
                    has_js_decl = true;
                }
            }
            "function" => has_js_function = true,
            "async" if rest.starts_with("function ") => has_js_function = true,
            "export" => {
                if rest.starts_with("interface ") || rest.starts_with("type ") {
                    has_ts_decl = true;
                    has_js_export = true;
                } else if rest.starts_with("default ")
                    || rest.starts_with("const ")
                    || rest.starts_with("let ")
                    || rest.starts_with("var ")
                    || rest.starts_with("function ")
                    || rest.starts_with("async ")
                    || rest.starts_with("class ")
                    || rest.starts_with("enum ")
                    || rest.starts_with('{')
                    || rest.starts_with("* ")
                {
                    has_js_export = true;
                }
            }
            "import" => {
                let is_es = rest.starts_with('{')
                    || rest.starts_with("* as ")
                    || rest.starts_with("type ")
                    || rest.contains(" from '")
                    || rest.contains(" from \"");
                if is_es {
                    has_js_es_import = true;
                    if rest.starts_with("type ") || rest.contains(" type ") {
                        has_ts_decl = true;
                    }
                }
            }
            "interface" if trimmed.ends_with('{') => has_ts_decl = true,
            "type" if rest.contains(" = ") && !rest.ends_with(':') => has_ts_decl = true,
            _ => {}
        }
    }

    let has_ts_type_ann = window.contains(": string")
        || window.contains(": number")
        || window.contains(": boolean")
        || window.contains(": void")
        || window.contains(": unknown")
        || window.contains(": any")
        || window.contains(": never")
        || window.contains(": Record<")
        || window.contains(": Promise<")
        || window.contains(": Array<")
        || window.contains(" as const")
        || window.contains("implements ")
        || window.contains("readonly ");
    let has_cjs = window.contains("module.exports")
        || window.contains("exports.")
        || window.contains("require('")
        || window.contains("require(\"");
    let has_js_idiom = has_cjs
        || window.contains("=>")
        || window.contains("===")
        || window.contains("!==")
        || window.contains("console.")
        || window.contains("document.")
        || window.contains("window.")
        || window.contains("process.")
        || window.contains("JSON.parse(")
        || window.contains("JSON.stringify(")
        || window.contains("addEventListener(")
        || window.contains(".prototype.")
        || window.contains("'use strict'")
        || window.contains("\"use strict\"");

    if (has_ts_decl && (has_js_es_import || has_js_export || has_js_decl || has_ts_type_ann))
        || ((has_js_es_import || has_js_export || has_js_decl || has_js_function)
            && has_ts_type_ann
            && !window.contains("fn ")
            && !window.contains("func "))
    {
        return Some(make_source_core(
            "ts",
            &["ts", "mts", "cts"],
            "sig.text.typescript",
            Verification::Structure,
        ));
    }

    let has_minified_js = (window.contains("function(")
        || window.contains("function (")
        || window.contains("=>")
        || window.contains("window.")
        || window.contains("document."))
        && (window.contains("===")
            || window.contains("!==")
            || window.contains(".prototype.")
            || window.contains("'use strict'")
            || window.contains("\"use strict\"")
            || window.contains("addEventListener(")
            || window.contains("document.getElement")
            || window.contains("document.querySelector")
            || window.contains("document.createElement")
            || window.contains("typeof "));

    if (has_js_es_import
        || has_js_export
        || has_cjs
        || has_minified_js
        || ((has_js_decl || has_js_function) && has_js_idiom)
        || (has_js_function
            && window.contains('{')
            && window.contains('}')
            && window.contains(';')))
        && !window.contains("fn ")
    {
        return Some(make_source_core(
            "js",
            &["js", "mjs", "cjs"],
            "sig.text.javascript",
            Verification::Structure,
        ));
    }

    None
}
