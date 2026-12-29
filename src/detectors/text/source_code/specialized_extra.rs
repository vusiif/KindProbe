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
    if (window.contains("[CmdletBinding(")
        || window.contains("param(")
        || window.contains("Param(")
        || window.contains("$PSScriptRoot"))
        && (window.contains("Write-Host")
            || window.contains("Write-Output")
            || window.contains("Get-ChildItem")
            || window.contains("Set-ExecutionPolicy")
            || w_bytes.contains(&b'$'))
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

    // Julia (.jl)
    if window.contains("using ")
        && window.contains("function ")
        && window.contains("end")
        && (window.contains("::") || window.contains("println(") || window.contains('@'))
    {
        return Some(make_source_core(
            "jl",
            &["jl"],
            "sig.text.julia",
            Verification::Structure,
        ));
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
            "background:",
            "width:",
            "height:",
            "border:",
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
