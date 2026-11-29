use kindprobe::budget::DetectOptions;
use kindprobe::{detect_path, Identification, Inspection};
use std::path::Path;

#[test]
fn test_zip_container_collapse() {
    let options = DetectOptions::default();

    for path in [
        "fixtures/plain_zip.zip",
        "fixtures/true_docx.docx",
        "fixtures/true_docx_strict.docx",
        "fixtures/true_docx_rel_path.docx",
        "fixtures/fake_docx_zip.zip",
        "fixtures/partial_ooxml_missing_rels.zip",
        "fixtures/partial_ooxml_missing_main_part.zip",
    ] {
        let rep = detect_path(Path::new(path), &options).unwrap();
        assert_eq!(rep.identification, Identification::Format, "{path}");
        assert_eq!(rep.format_id.as_deref(), Some("zip"), "{path}");
        assert_eq!(rep.container_id.as_deref(), Some("zip"), "{path}");
        assert_eq!(rep.inspection, Inspection::Complete, "{path}");
    }
}
