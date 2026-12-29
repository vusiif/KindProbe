pub mod apk_manifest;
pub mod cd_check;
mod direct_reader;
pub mod epub;
mod ooxml_fast;
pub mod opc;
pub mod packages;
pub mod schemas;
pub mod xml;

use std::io::{Cursor, Read, Seek, SeekFrom};
use zip::ZipArchive;

use crate::budget::{BudgetReader, DetectOptions};
use crate::model::{
    DetectError, DetectionReport, EvidenceItem, ExtensionStatus, Identification, Inspection,
    Verification, WarningItem,
};

use apk_manifest::ApkManifestStatus;
use cd_check::precheck_zip_central_directory;
use direct_reader::{
    stream_zip_xml_bounded, verify_apk_manifest_direct, DirectManifestOutcome, XmlPartSpec,
};
use epub::{check_epub_or_odf, check_epub_or_odf_direct};
use ooxml_fast::try_detect_ooxml_from_cd_cache;
use opc::{parse_content_types, parse_package_relationships, resolve_target_path};
use packages::{apply_apk, check_cd_packages, check_zip_packages_with_options};
use schemas::classify_ooxml_content_type;
use xml::{verify_main_part_xml, MainPartXmlOutcome};

fn finalize_zip_package(
    report: &mut DetectionReport,
    entries_inspected: usize,
    format_id: &str,
    category: &str,
    rec_ext: &str,
    accepted_exts: &[&str],
    evidence_code: &str,
) {
    report.stats.entries_inspected = entries_inspected;
    report
        .evidence
        .push(EvidenceItem::new("zip.central_directory"));
    report.identification = Identification::Format;
    report.format_id = Some(format_id.to_string());
    report.category = category.to_string();
    report.container_id = Some("zip".to_string());
    report.verification = Verification::Structure;
    report.inspection = Inspection::Complete;
    report.recommended_extension = Some(rec_ext.to_string());
    report.accepted_extensions = accepted_exts.iter().map(|s| s.to_string()).collect();
    report.evidence.push(EvidenceItem::new(evidence_code));
}

pub(super) fn finalize_ooxml_outcome(
    outcome: MainPartXmlOutcome,
    options: &DetectOptions,
    report: &mut DetectionReport,
) {
    match outcome {
        MainPartXmlOutcome::Valid(kind) => {
            report.identification = Identification::Format;
            report.format_id = Some(kind.format_id().to_string());
            report.category = "document".to_string();
            report.container_id = Some("zip".to_string());
            report.verification = Verification::Structure;
            report.inspection = Inspection::Complete;
            report.recommended_extension = Some(kind.recommended_extension().to_string());
            report.accepted_extensions = kind
                .accepted_extensions()
                .iter()
                .map(|s| (*s).to_string())
                .collect();
            report
                .evidence
                .push(EvidenceItem::new(kind.evidence_code()));
        }
        MainPartXmlOutcome::DepthExceededValidRoot(kind) => {
            report.identification = Identification::Format;
            report.format_id = Some(kind.format_id().to_string());
            report.category = "document".to_string();
            report.container_id = Some("zip".to_string());
            report.verification = Verification::Structure;
            report.inspection = Inspection::Limited;
            report.recommended_extension = Some(kind.recommended_extension().to_string());
            report.accepted_extensions = kind
                .accepted_extensions()
                .iter()
                .map(|s| (*s).to_string())
                .collect();
            report
                .evidence
                .push(EvidenceItem::new(kind.evidence_code()));
            report.warnings.push(WarningItem::new(
                "budget.xml_depth_exceeded",
                format!(
                    "XML element depth ({}) exceeded allowed maximum ({})",
                    options.max_xml_depth + 1,
                    options.max_xml_depth
                ),
            ));
        }
        MainPartXmlOutcome::DepthExceededInvalidRoot => {
            report.inspection = Inspection::Limited;
            report.warnings.push(WarningItem::new(
                "ooxml.invalid_root_element",
                "Main part XML does not have valid root element for the detected content type",
            ));
            report.warnings.push(WarningItem::new(
                "budget.xml_depth_exceeded",
                format!(
                    "XML element depth ({}) exceeded allowed maximum ({})",
                    options.max_xml_depth + 1,
                    options.max_xml_depth
                ),
            ));
        }
        MainPartXmlOutcome::InvalidRoot(msg) => {
            report
                .warnings
                .push(WarningItem::new("ooxml.invalid_root_element", msg));
        }
    }
}

pub(super) fn open_zip_archive_bounded<'a, R: Read + Seek>(
    reader: &'a mut BudgetReader<R>,
    options: &DetectOptions,
    report: &mut DetectionReport,
) -> Option<ZipArchive<&'a mut BudgetReader<R>>> {
    let budget_handle = reader.budget_exceeded_handle();
    let (window_read, window_exceeded, window_active) =
        reader.start_window(options.max_zip_directory_window);

    match ZipArchive::new(reader) {
        Ok(archive) => {
            window_active.store(false, std::sync::atomic::Ordering::Relaxed);
            let bytes_read = window_read.load(std::sync::atomic::Ordering::Relaxed);
            if window_exceeded.load(std::sync::atomic::Ordering::Relaxed)
                || bytes_read > options.max_zip_directory_window
            {
                report.inspection = Inspection::Limited;
                report.warnings.push(WarningItem::new(
                    "budget.zip_directory_window_exceeded",
                    format!(
                        "ZIP central directory read window exceeded budget limit ({})",
                        options.max_zip_directory_window
                    ),
                ));
                return None;
            }
            Some(archive)
        }
        Err(e) => {
            window_active.store(false, std::sync::atomic::Ordering::Relaxed);
            if window_exceeded.load(std::sync::atomic::Ordering::Relaxed) {
                report.inspection = Inspection::Limited;
                report.warnings.push(WarningItem::new(
                    "budget.zip_directory_window_exceeded",
                    format!(
                        "ZIP central directory read window exceeded budget limit ({})",
                        options.max_zip_directory_window
                    ),
                ));
                return None;
            }
            if budget_handle.load(std::sync::atomic::Ordering::Relaxed) {
                report.inspection = Inspection::Limited;
                report.warnings.push(WarningItem::new(
                    "budget.source_read_exceeded",
                    "Total source read budget exceeded during detection",
                ));
                return None;
            }
            report.inspection = Inspection::Limited;
            report.warnings.push(WarningItem::new(
                "zip.truncated_or_corrupted",
                format!("Failed to parse ZIP archive: {}", e),
            ));
            None
        }
    }
}

pub fn detect_zip_ooxml<R: Read + Seek>(
    reader: &mut BudgetReader<R>,
    options: &DetectOptions,
) -> Result<DetectionReport, DetectError> {
    detect_zip_ooxml_inner(reader, &[], options)
}

/// Detects ZIP/OOXML/EPUB/ODF while reusing the already-read initial header window.
/// When `reached_eof` is true, the entire archive is already in `initial_header`, so parsing
/// runs directly in memory with zero additional OS reads or seeks.
pub(crate) fn detect_zip_ooxml_with_header<R: Read + Seek>(
    reader: &mut BudgetReader<R>,
    initial_header: &[u8],
    reached_eof: bool,
    options: &DetectOptions,
) -> Result<DetectionReport, DetectError> {
    if reached_eof && !initial_header.is_empty() {
        let mut mem_reader = BudgetReader::new(Cursor::new(initial_header), usize::MAX)
            .with_max_seeks(options.max_entries.saturating_mul(8).max(4096));
        return detect_zip_ooxml_inner(&mut mem_reader, initial_header, options);
    }
    detect_zip_ooxml_inner(reader, initial_header, options)
}

fn detect_zip_ooxml_inner<R: Read + Seek>(
    reader: &mut BudgetReader<R>,
    initial_header: &[u8],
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
        recommended_extension: None,
        accepted_extensions: Vec::new(),
        extension_status: ExtensionStatus::Undetermined,
        evidence: Vec::new(),
        warnings: Vec::new(),
        stats: Default::default(),
        candidates: None,
    };

    // Pre-check ZIP End of Central Directory and Central Directory Headers
    let cd_check = match precheck_zip_central_directory(reader, options, &mut report)? {
        Some(res) => res,
        None => return Ok(report),
    };

    // Check for OOXML indicators (already collected during central directory pre-check)
    let has_content_types = cd_check.has_content_types;
    let has_rels = cd_check.has_rels;
    let has_ooxml_subdirs = cd_check.has_ooxml_subdirs;

    // OPC-based ZIP packages that legitimately contain [Content_Types].xml / _rels/.rels
    if cd_check.has_msix_manifest {
        finalize_zip_package(
            &mut report,
            cd_check.cd_total_entries,
            "msix",
            "package",
            "msix",
            &["msix", "appx"],
            "zip.msix.manifest",
        );
        return Ok(report);
    }
    if cd_check.has_vsix_manifest && !has_ooxml_subdirs {
        finalize_zip_package(
            &mut report,
            cd_check.cd_total_entries,
            "vsix",
            "package",
            "vsix",
            &["vsix"],
            "zip.vsix.manifest",
        );
        return Ok(report);
    }
    if cd_check.has_nupkg_nuspec && !has_ooxml_subdirs {
        finalize_zip_package(
            &mut report,
            cd_check.cd_total_entries,
            "nupkg",
            "package",
            "nupkg",
            &["nupkg"],
            "zip.nupkg.nuspec",
        );
        return Ok(report);
    }

    if !has_content_types && !has_rels && !has_ooxml_subdirs {
        if check_epub_or_odf_direct(reader, initial_header, &cd_check, options, &mut report) {
            return Ok(report);
        }
        if reader.is_budget_exceeded() {
            report.inspection = Inspection::Limited;
            report.warnings.push(WarningItem::new(
                "budget.source_read_exceeded",
                "Total source read budget exceeded during detection",
            ));
            return Ok(report);
        }
    }

    // Fast short-circuit: non-OOXML and non-EPUB/ODF archives (APK, IPA, JAR, KMZ, plain ZIP)
    // do not need ZipArchive instantiation, second EOCD search, or stream rewinding unless fallback is required.
    if !has_content_types && !has_rels && !has_ooxml_subdirs && !cd_check.has_mimetype {
        let mut defer_apk_to_archive = false;

        // 1. Android Package (APK): requires structural AndroidManifest.xml verification (DEX is optional)
        if cd_check.has_apk_manifest {
            if !cd_check.is_zip64 {
                if let Some(meta) = cd_check.apk_manifest_entry.as_ref() {
                    match verify_apk_manifest_direct(
                        reader,
                        meta,
                        cd_check.cd_offset,
                        options,
                        &mut report,
                    )? {
                        DirectManifestOutcome::Done(ApkManifestStatus::Valid) => {
                            report.stats.entries_inspected = cd_check.cd_total_entries;
                            report
                                .evidence
                                .push(EvidenceItem::new("zip.central_directory"));
                            apply_apk(&mut report, cd_check.has_apk_dex);
                            return Ok(report);
                        }
                        DirectManifestOutcome::Done(ApkManifestStatus::BudgetExceeded) => {
                            report.stats.entries_inspected = cd_check.cd_total_entries;
                            report
                                .evidence
                                .push(EvidenceItem::new("zip.central_directory"));
                            return Ok(report);
                        }
                        DirectManifestOutcome::Done(ApkManifestStatus::Invalid) => {}
                        DirectManifestOutcome::Fallback => {
                            defer_apk_to_archive = true;
                        }
                    }
                } else {
                    defer_apk_to_archive = true;
                }
            } else {
                defer_apk_to_archive = true;
            }
        }

        if !defer_apk_to_archive {
            report.stats.entries_inspected = cd_check.cd_total_entries;
            report
                .evidence
                .push(EvidenceItem::new("zip.central_directory"));

            if check_cd_packages(&cd_check, &mut report) {
                return Ok(report);
            }

            // 5. Plain ZIP archive
            report.identification = Identification::Format;
            report.format_id = Some("zip".to_string());
            report.category = "archive".to_string();
            report.container_id = Some("zip".to_string());
            report.recommended_extension = Some("zip".to_string());
            report.accepted_extensions = vec!["zip".to_string()];
            return Ok(report);
        }
    }

    // Incomplete OOXML short-circuit: OOXML indicators exist but [Content_Types].xml is absent
    if !has_content_types && (has_rels || has_ooxml_subdirs) && !cd_check.has_mimetype {
        report.stats.entries_inspected = cd_check.cd_total_entries;
        report
            .evidence
            .push(EvidenceItem::new("zip.central_directory"));
        report.warnings.push(WarningItem::new(
            "ooxml.content_types_missing",
            "OOXML package structure incomplete: [Content_Types].xml missing",
        ));
        return Ok(report);
    }

    // Fast path: reuse verified Central Directory metadata to stream OOXML XML parts directly,
    // skipping ZipArchive::new's duplicate EOCD seek and second Central Directory parse.
    if try_detect_ooxml_from_cd_cache(reader, &cd_check, options, &mut report)?.is_some() {
        return Ok(report);
    }

    // Rewind back to start before calling ZipArchive (fallback for ZIP64 / EPUB / edge cases)
    if let Err(e) = reader.seek(SeekFrom::Start(0)) {
        if reader.is_budget_exceeded() {
            report.inspection = Inspection::Limited;
            report.warnings.push(WarningItem::new(
                "budget.source_read_exceeded",
                "Total source read budget exceeded during detection",
            ));
            return Ok(report);
        }
        return Err(DetectError::Io(e));
    }

    let budget_handle = reader.budget_exceeded_handle();
    let Some(mut archive) = open_zip_archive_bounded(reader, options, &mut report) else {
        return Ok(report);
    };

    report.stats.entries_inspected = archive.len();
    report
        .evidence
        .push(EvidenceItem::new("zip.central_directory"));

    // Check for OOXML indicators (already collected during central directory pre-check)
    let has_content_types = cd_check.has_content_types;
    let has_rels = cd_check.has_rels;
    let has_ooxml_subdirs = cd_check.has_ooxml_subdirs;

    // Pure ZIP confirmation: no OOXML characteristics
    if !has_content_types && !has_rels && !has_ooxml_subdirs {
        if check_epub_or_odf(&mut archive, &mut report) {
            return Ok(report);
        }
        if check_zip_packages_with_options(&mut archive, options, &mut report) {
            return Ok(report);
        }
        if budget_handle.load(std::sync::atomic::Ordering::Relaxed) {
            report.inspection = Inspection::Limited;
            if !report
                .warnings
                .iter()
                .any(|w| w.code == "budget.source_read_exceeded")
            {
                report.warnings.push(WarningItem::new(
                    "budget.source_read_exceeded",
                    "Total source read budget exceeded during detection",
                ));
            }
            return Ok(report);
        }

        report.identification = Identification::Format;
        report.format_id = Some("zip".to_string());
        report.category = "archive".to_string();
        report.container_id = Some("zip".to_string());
        report.recommended_extension = Some("zip".to_string());
        report.accepted_extensions = vec!["zip".to_string()];
        return Ok(report);
    }

    // If OOXML indicators exist but [Content_Types].xml is absent -> incomplete OOXML
    if !has_content_types {
        report.warnings.push(WarningItem::new(
            "ooxml.content_types_missing",
            "OOXML package structure incomplete: [Content_Types].xml missing",
        ));
        return Ok(report);
    }

    // Parse _rels/.rels to locate main officeDocument part (streaming directly from compressed entry)
    let main_rel_target = {
        let rels_spec = XmlPartSpec {
            entry_name: "_rels/.rels",
            missing_code: "ooxml.required_relationship_missing",
            missing_msg: "Cannot open _rels/.rels entry in package",
            xml_limit_msg: "Decompressed size of _rels/.rels exceeded single XML limit",
        };
        let parsed =
            match stream_zip_xml_bounded(&mut archive, &rels_spec, options, &mut report, |r| {
                parse_package_relationships(r)
            }) {
                Some(p) => p,
                None => return Ok(report),
            };
        match parsed {
            Some(target) => target,
            None => {
                report.warnings.push(WarningItem::new(
                    "ooxml.required_relationship_missing",
                    "No officeDocument core relationship found in _rels/.rels",
                ));
                return Ok(report);
            }
        }
    };

    report
        .evidence
        .push(EvidenceItem::new("ooxml.package_relationships"));

    let normalized_target = match resolve_target_path("", &main_rel_target) {
        Some(t) => t,
        None => {
            report.warnings.push(WarningItem::new(
                "ooxml.invalid_target_path",
                format!(
                    "Relationship target path '{}' resolves outside package root",
                    main_rel_target
                ),
            ));
            return Ok(report);
        }
    };

    // Parse [Content_Types].xml to verify target part content type (streaming)
    let content_type = {
        let ct_spec = XmlPartSpec {
            entry_name: "[Content_Types].xml",
            missing_code: "ooxml.content_types_missing",
            missing_msg: "Cannot open [Content_Types].xml entry",
            xml_limit_msg: "Decompressed size of [Content_Types].xml exceeded single XML limit",
        };
        let parsed =
            match stream_zip_xml_bounded(&mut archive, &ct_spec, options, &mut report, |r| {
                parse_content_types(r, &normalized_target)
            }) {
                Some(p) => p,
                None => return Ok(report),
            };
        match parsed {
            Some(ct) => ct,
            None => {
                report.warnings.push(WarningItem::new(
                    "ooxml.content_type_not_found",
                    format!(
                        "No ContentType entry found for part '/{}'",
                        normalized_target
                    ),
                ));
                return Ok(report);
            }
        }
    };

    report
        .evidence
        .push(EvidenceItem::new("ooxml.content_types"));

    // Classify supported OOXML family
    let format_kind = match classify_ooxml_content_type(&content_type) {
        Some(k) => k,
        None => {
            report.warnings.push(WarningItem::new(
                "ooxml.unsupported_content_type",
                format!(
                    "Package target has unsupported OOXML content type: {}",
                    content_type
                ),
            ));
            return Ok(report);
        }
    };

    // Stream-decompress and parse main part XML, verifying root tag and depth budget
    let main_spec = XmlPartSpec {
        entry_name: &normalized_target,
        missing_code: "ooxml.main_part_missing",
        missing_msg: "Failed to open main document part in package",
        xml_limit_msg: "Decompressed size of main part exceeded single XML limit",
    };
    let outcome =
        match stream_zip_xml_bounded(&mut archive, &main_spec, options, &mut report, |r| {
            verify_main_part_xml(r, format_kind, options.max_xml_depth)
        }) {
            Some(o) => o,
            None => return Ok(report),
        };

    finalize_ooxml_outcome(outcome, options, &mut report);

    Ok(report)
}
