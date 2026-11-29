use kindprobe::budget::DetectOptions;
use kindprobe::{detect_path, Identification, Inspection, Verification};
use std::path::Path;

#[test]
fn test_cfb_containers() {
    let options = DetectOptions::default();

    // Plain CFB
    let rep = detect_path(Path::new("fixtures/plain_cfb.cfb"), &options).unwrap();
    assert_eq!(rep.identification, Identification::Format);
    assert_eq!(rep.format_id.as_deref(), Some("cfb"));
    assert_eq!(rep.container_id.as_deref(), Some("cfb"));
    assert_eq!(rep.verification, Verification::Structure);
    assert_eq!(rep.inspection, Inspection::Complete);

    // Fake DOC in CFB -> valid CFB container, collapses to cfb
    let rep = detect_path(Path::new("fixtures/fake_doc_cfb.doc"), &options).unwrap();
    assert_eq!(rep.identification, Identification::Format);
    assert_eq!(rep.format_id.as_deref(), Some("cfb"));
    assert_eq!(rep.container_id.as_deref(), Some("cfb"));
    assert_eq!(rep.inspection, Inspection::Complete);

    // True Word 97+ DOC -> valid CFB container, collapses to cfb
    let rep = detect_path(Path::new("fixtures/true_doc.doc"), &options).unwrap();
    assert_eq!(rep.identification, Identification::Format);
    assert_eq!(rep.format_id.as_deref(), Some("cfb"));
    assert_eq!(rep.container_id.as_deref(), Some("cfb"));
    assert_eq!(rep.verification, Verification::Structure);
    assert_eq!(rep.inspection, Inspection::Complete);
    assert!(rep.evidence.iter().any(|e| e.code == "cfb.directory"));

    // Cyclic CFB chain -> rejected to ContainerOnly + Limited
    let rep = detect_path(Path::new("fixtures/cfb_cyclic_chain.doc"), &options).unwrap();
    assert_eq!(rep.identification, Identification::ContainerOnly);
    assert_eq!(rep.format_id, None);
    assert_eq!(rep.container_id.as_deref(), Some("cfb"));
    assert_eq!(rep.inspection, Inspection::Limited);
}
