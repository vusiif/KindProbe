use kindprobe::export::{
    cmp_utf16, compute_ruleset_id, compute_ruleset_id_json, encode_hex_lower, json_to_jcs_bytes,
    sha256, sha256_hex_prefixed, to_jcs_bytes, to_jcs_string, JcsError, JcsValue, Sha256,
    MAX_JCS_DEPTH,
};
use std::cmp::Ordering;

#[test]
fn sha256_all_four_fips_180_4_vectors() {
    // 1. Empty string ""
    assert_eq!(
        encode_hex_lower(&sha256(b"")),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        sha256_hex_prefixed(b""),
        "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );

    // 2. "abc"
    assert_eq!(
        encode_hex_lower(&sha256(b"abc")),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        sha256_hex_prefixed(b"abc"),
        "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );

    // 3. 448-bit message
    let msg_448 = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    assert_eq!(
        encode_hex_lower(&sha256(msg_448)),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );
    assert_eq!(
        sha256_hex_prefixed(msg_448),
        "sha256:248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );

    // 4. 1,000,000 repetitions of 'a'
    let million_a = vec![b'a'; 1_000_000];
    assert_eq!(
        encode_hex_lower(&sha256(&million_a)),
        "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
    );
    assert_eq!(
        sha256_hex_prefixed(&million_a),
        "sha256:cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
    );

    // Streaming 1,000,000 'a's across unaligned chunk boundaries
    let mut hasher = Sha256::new();
    let chunk = [b'a'; 37];
    let mut remaining = 1_000_000usize;
    while remaining > 0 {
        let take = remaining.min(chunk.len());
        hasher.update(&chunk[..take]);
        remaining -= take;
    }
    assert_eq!(
        encode_hex_lower(&hasher.finalize()),
        "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
    );
}

#[test]
fn jcs_primitives_no_whitespace_no_trailing_newline() {
    let val = JcsValue::Object(vec![
        ("z".into(), JcsValue::Null),
        ("a".into(), JcsValue::Bool(true)),
        ("b".into(), JcsValue::Bool(false)),
        ("neg".into(), JcsValue::Int(i64::MIN)),
        ("pos".into(), JcsValue::Int(i64::MAX)),
        ("u64".into(), JcsValue::UInt(u64::MAX)),
        ("zero".into(), JcsValue::Int(0)),
        (
            "arr".into(),
            JcsValue::Array(vec![
                JcsValue::Int(-1),
                JcsValue::Int(0),
                JcsValue::UInt(42),
                JcsValue::String("ok".into()),
            ]),
        ),
    ]);

    let bytes = to_jcs_bytes(&val).unwrap();
    assert!(!bytes.ends_with(b"\n"));
    assert_eq!(
        std::str::from_utf8(&bytes).unwrap(),
        r#"{"a":true,"arr":[-1,0,42,"ok"],"b":false,"neg":-9223372036854775808,"pos":9223372036854775807,"u64":18446744073709551615,"z":null,"zero":0}"#
    );
}

#[test]
fn jcs_utf16_key_order_surrogate_pairs_vs_bmp_high() {
    // U+10000  -> UTF-16 [0xD800, 0xDC00]
    // U+1F600  -> UTF-16 [0xD83D, 0xDE00]
    // U+E000   -> UTF-16 [0xE000]
    // U+FFFF   -> UTF-16 [0xFFFF]
    // Expected UTF-16 order: U+10000 < U+1F600 < U+E000 < U+FFFF
    // Prefix tie-break: "a\u{1F600}" < "a\u{E000}" < "a\u{E000}0"
    assert_eq!(cmp_utf16("\u{10000}", "\u{1F600}"), Ordering::Less);
    assert_eq!(cmp_utf16("\u{1F600}", "\u{E000}"), Ordering::Less);
    assert_eq!(cmp_utf16("\u{E000}", "\u{FFFF}"), Ordering::Less);

    let obj = JcsValue::Object(vec![
        ("\u{FFFF}".into(), JcsValue::Int(4)),
        ("a\u{E000}0".into(), JcsValue::Int(7)),
        ("\u{E000}".into(), JcsValue::Int(3)),
        ("a\u{1F600}".into(), JcsValue::Int(5)),
        ("\u{1F600}".into(), JcsValue::Int(2)),
        ("a\u{E000}".into(), JcsValue::Int(6)),
        ("\u{10000}".into(), JcsValue::Int(1)),
    ]);

    let out = to_jcs_string(&obj).unwrap();
    assert_eq!(
        out,
        "{\"a\u{1F600}\":5,\"a\u{E000}\":6,\"a\u{E000}0\":7,\"\u{10000}\":1,\"\u{1F600}\":2,\"\u{E000}\":3,\"\u{FFFF}\":4}"
    );
}

#[test]
fn jcs_string_escaping_all_control_and_utf8_chars() {
    let mut input = String::new();
    for b in 0x00u8..=0x1F {
        input.push(b as char);
    }
    input.push_str(r#""\/"#);
    input.push('\x7f');
    input.push_str("中文😀");

    let out = to_jcs_string(&JcsValue::String(input)).unwrap();
    let expected = concat!(
        "\"",
        r"\u0000\u0001\u0002\u0003\u0004\u0005\u0006\u0007",
        r"\b\t\n\u000b\f\r\u000e\u000f",
        r"\u0010\u0011\u0012\u0013\u0014\u0015\u0016\u0017",
        r"\u0018\u0019\u001a\u001b\u001c\u001d\u001e\u001f",
        r#"\"\\/"#,
        "\x7f中文😀",
        "\""
    );
    assert_eq!(out, expected);
}

#[test]
fn jcs_rejects_floats_duplicates_and_excess_depth() {
    assert_eq!(
        json_to_jcs_bytes(&serde_json::json!({"nested": [1, 2.5]})),
        Err(JcsError::FloatNotAllowed)
    );
    let parsed_whole_float: serde_json::Value = serde_json::from_str(r#"{"x": 0.0}"#).unwrap();
    assert_eq!(
        json_to_jcs_bytes(&parsed_whole_float),
        Err(JcsError::FloatNotAllowed)
    );

    assert_eq!(
        to_jcs_bytes(&JcsValue::Object(vec![
            ("k".into(), JcsValue::Int(1)),
            ("k".into(), JcsValue::Int(2)),
        ])),
        Err(JcsError::DuplicateKey("k".into()))
    );

    let mut deep = JcsValue::Null;
    for _ in 0..=MAX_JCS_DEPTH {
        deep = JcsValue::Array(vec![deep]);
    }
    assert_eq!(
        to_jcs_bytes(&deep),
        Err(JcsError::MaxDepthExceeded {
            max_depth: MAX_JCS_DEPTH
        })
    );
}

#[test]
fn ruleset_id_omits_only_top_level_ruleset_id_and_source() {
    let rules_a = serde_json::json!({
        "schema": "kindprobe-seedarc-rules/1",
        "source": {"kindprobe": "0.2.1", "commit": "1111111"},
        "ruleset_id": "sha256:placeholder",
        "budget": {
            "head": 65536,
            "tail": 65536,
            "extra_reads": 2,
            "extra_read_bytes": 4096,
            "zip_directory_bytes": 1048576
        },
        "formats": [
            {"id": "jpeg", "container": null, "payload": "compressed", "payload_from": null}
        ],
        "rules": [
            {
                "order": 0,
                "id": "jpeg-soi",
                "format": "jpeg",
                "match": [{"at": "head", "offset": 0, "hex": "ffd8ff", "mask": null}],
                "check": null
            }
        ],
        "checks": [
            {"name": "zip_central_directory", "version": 1}
        ]
    });

    // Different insertion order, different source metadata, no ruleset_id field
    let rules_b = serde_json::json!({
        "checks": [
            {"version": 1, "name": "zip_central_directory"}
        ],
        "rules": [
            {
                "check": null,
                "match": [{"mask": null, "hex": "ffd8ff", "offset": 0, "at": "head"}],
                "format": "jpeg",
                "id": "jpeg-soi",
                "order": 0
            }
        ],
        "formats": [
            {"payload_from": null, "payload": "compressed", "container": null, "id": "jpeg"}
        ],
        "budget": {
            "zip_directory_bytes": 1048576,
            "extra_read_bytes": 4096,
            "extra_reads": 2,
            "tail": 65536,
            "head": 65536
        },
        "source": {"commit": "9999999", "kindprobe": "0.2.2"},
        "schema": "kindprobe-seedarc-rules/1"
    });

    let id_a = compute_ruleset_id_json(&rules_a).unwrap();
    let id_b = compute_ruleset_id_json(&rules_b).unwrap();
    assert_eq!(id_a, id_b);
    assert!(id_a.starts_with("sha256:"));
    assert_eq!(id_a.len(), 71);

    // Stripped AST must match directly hashed canonical bytes
    let stripped = serde_json::json!({
        "schema": "kindprobe-seedarc-rules/1",
        "budget": {
            "head": 65536,
            "tail": 65536,
            "extra_reads": 2,
            "extra_read_bytes": 4096,
            "zip_directory_bytes": 1048576
        },
        "formats": [
            {"id": "jpeg", "container": null, "payload": "compressed", "payload_from": null}
        ],
        "rules": [
            {
                "order": 0,
                "id": "jpeg-soi",
                "format": "jpeg",
                "match": [{"at": "head", "offset": 0, "hex": "ffd8ff", "mask": null}],
                "check": null
            }
        ],
        "checks": [
            {"name": "zip_central_directory", "version": 1}
        ]
    });
    let canonical_bytes = json_to_jcs_bytes(&stripped).unwrap();
    let expected_canonical = r#"{"budget":{"extra_read_bytes":4096,"extra_reads":2,"head":65536,"tail":65536,"zip_directory_bytes":1048576},"checks":[{"name":"zip_central_directory","version":1}],"formats":[{"container":null,"id":"jpeg","payload":"compressed","payload_from":null}],"rules":[{"check":null,"format":"jpeg","id":"jpeg-soi","match":[{"at":"head","hex":"ffd8ff","mask":null,"offset":0}],"order":0}],"schema":"kindprobe-seedarc-rules/1"}"#;
    assert_eq!(
        std::str::from_utf8(&canonical_bytes).unwrap(),
        expected_canonical
    );
    assert_eq!(id_a, sha256_hex_prefixed(&canonical_bytes));
    // Cross-checked against Windows certutil -hashfile SHA256 (416 bytes)
    assert_eq!(
        id_a,
        "sha256:6c463f8825dc1afac857f58ce558a0266d38015ee23cedcfe03d6f3c29ffe087"
    );

    // Nested "source" key inside a nested object must NOT be stripped
    let with_nested_source = JcsValue::Object(vec![
        ("source".into(), JcsValue::String("top".into())),
        (
            "meta".into(),
            JcsValue::Object(vec![("source".into(), JcsValue::String("nested".into()))]),
        ),
    ]);
    let without_nested_source = JcsValue::Object(vec![
        ("source".into(), JcsValue::String("top".into())),
        ("meta".into(), JcsValue::Object(vec![])),
    ]);
    assert_ne!(
        compute_ruleset_id(&with_nested_source).unwrap(),
        compute_ruleset_id(&without_nested_source).unwrap()
    );

    // Non-object top level is rejected
    assert_eq!(
        compute_ruleset_id(&JcsValue::Array(vec![])),
        Err(JcsError::ExpectedObject)
    );
}
