pub mod cd_check;

use std::io::{Read, Seek};

use crate::budget::{BudgetReader, DetectOptions};
use crate::model::{
    DetectError, DetectionReport, EvidenceItem, Identification, Inspection, Verification,
};

use cd_check::precheck_zip_central_directory;

/// Detects ZIP containers via bounded End of Central Directory and Central Directory validation.
pub fn detect_zip_ooxml<R: Read + Seek>(
    reader: &mut BudgetReader<R>,
    options: &DetectOptions,
) -> Result<DetectionReport, DetectError> {
    let mut report = DetectionReport {
        schema_version: 1,
        format_id: None,
        category: "container".to_string(),
        container_id: Some("zip".to_string()),
        identification: Identification::ContainerOnly,
        verification: Verification::Structure,
        inspection: Inspection::Complete,
        evidence: Vec::new(),
        warnings: Vec::new(),
        stats: Default::default(),
        candidates: None,
    };

    let Some(cd_check) = precheck_zip_central_directory(reader, options, &mut report)? else {
        return Ok(report);
    };

    report.stats.entries_inspected = cd_check.cd_total_entries;
    report
        .evidence
        .push(EvidenceItem::new("zip.central_directory"));
    report.identification = Identification::Format;
    report.format_id = Some("zip".to_string());
    report.category = "archive".to_string();
    report.container_id = Some("zip".to_string());
    report.verification = Verification::Structure;
    report.inspection = Inspection::Complete;

    Ok(report)
}
