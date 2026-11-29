use kindprobe::budget::DetectOptions;
use kindprobe::{detect_bytes, Identification, Verification};

#[test]
fn test_detect_python_and_shell_shebang_as_text() {
    let opts = DetectOptions::default();

    let py_shebang = b"#!/usr/bin/env python3\nimport sys\nprint('hello')\n";
    let rep_py = detect_bytes(py_shebang, &opts).expect("detect python shebang");
    assert_eq!(rep_py.identification, Identification::Format);
    assert_eq!(rep_py.format_id.as_deref(), Some("text"));
    assert_eq!(rep_py.category, "text");
    assert_eq!(rep_py.verification, Verification::Structure);

    let sh_shebang = b"#!/bin/bash\necho 'hello world'\n";
    let rep_sh = detect_bytes(sh_shebang, &opts).expect("detect shell shebang");
    assert_eq!(rep_sh.format_id.as_deref(), Some("text"));
    assert_eq!(rep_sh.category, "text");
    assert_eq!(rep_sh.verification, Verification::Structure);
}

#[test]
fn test_detect_source_code_languages_as_text() {
    let opts = DetectOptions::default();

    let samples: [&[u8]; 10] = [
        b"#include <stdio.h>\nint main() { printf(\"hello\\n\"); return 0; }\n",
        b"#include <iostream>\nnamespace test {\nclass MyClass {};\n}\n",
        b"package com.kindprobe;\npublic class App {\n    public static void main(String[] args) {}\n}\n",
        b"module counter(input clk, output reg [3:0] q);\nalways @(posedge clk) q <= q + 1;\nendmodule\n",
        b"use std::io;\nfn main() {\n    println!(\"KindProbe\");\n}\n",
        b"package main\nimport \"fmt\"\nfunc main() {\n    fmt.Println(\"Go\")\n}\n",
        b"// Copyright (c) 2026\n\npub struct Config;\nimpl Config {\n    pub fn new() -> Self { Self }\n}\n",
        b"/* Multi-line license header */\nimport java.util.List;\npublic class Worker {}\n",
        b"// Precompiled header\n#include <vector>\nnamespace core {\ntemplate<typename T> class Pool {};\n}\n",
        b"\"\"\"Module documentation\"\"\"\nimport os\n\ndef run():\n    return 42\n",
    ];

    for sample in samples {
        let rep = detect_bytes(sample, &opts).expect("detect source code as text");
        assert_eq!(rep.identification, Identification::Format);
        assert_eq!(rep.format_id.as_deref(), Some("text"));
        assert_eq!(rep.category, "text");
    }
}
