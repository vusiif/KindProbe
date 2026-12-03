pub mod apk_manifest;
pub mod cd_check;
mod direct_reader;
pub mod epub;
mod ooxml_fast;
pub mod opc;
pub mod packages;
pub mod schemas;
pub mod xml;

use std::io::{Read, Seek, SeekFrom};
use zip::ZipArchive;

use crate::budget::{BudgetReader, DetectOptions};
use crate::detectors::DetectionSink;
#[cfg(feature = "report")]
use crate::model::{DetectionReport, ExtensionStatus};
use crate::model::{DetectError, DetectionCore, Identification, Inspection, Verification};

use apk_manifest::ApkManifestStatus;
use cd_check::precheck_zip_central_directory_into;
use direct_reader::{
    read_direct_entry_prefix, stream_zip_xml_bounded, verify_apk_manifest_direct,
    DirectManifestOutcome, XmlPartSpec,
};
use epub::{check_epub_or_odf_into, classify_mimetype_into};
use ooxml_fast::try_detect_ooxml_from_cd_cache;
use opc::{parse_content_types_core, parse_package_relationships_core, resolve_target_path};
use packages::{apply_apk, check_cd_packages, check_zip_packages_with_options_into};
use schemas::{classify_ooxml_content_type, OoxmlFormatKind};
use xml::{verify_main_part_xml_core, MainPartXmlOutcome};

pub(super) struct ZipSink<'a, S: DetectionSink> {
    pub(super) sink: &'a mut S,
    pub(super) decompressed_bytes: usize,
    source_budget_warned: bool,
}

impl<'a, S: DetectionSink> ZipSink<'a, S> {
    pub(super) fn new(sink: &'a mut S) -> Self {
        Self {
            sink,
            decompressed_bytes: 0,
            source_budget_warned: false,
        }
    }

    pub(super) fn add_decompressed_bytes(&mut self, bytes: usize) {
        self.decompressed_bytes = self.decompressed_bytes.saturating_add(bytes);
        self.sink.add_decompressed_bytes(bytes);
    }

    pub(super) fn push_source_budget_warning_once(&mut self) {
        if !self.source_budget_warned {
            self.source_budget_warned = true;
            self.sink.push_warning("budget.source_read_exceeded", || {
                "Total source read budget exceeded during detection".to_string()
            });
        }
    }
}

fn ooxml_accepted_extensions(kind: OoxmlFormatKind) -> &'static [&'static str] {
    match kind {
        OoxmlFormatKind::Docx => &["docx"],
        OoxmlFormatKind::Docm => &["docm"],
        OoxmlFormatKind::Xlsx => &["xlsx"],
        OoxmlFormatKind::Xlsm => &["xlsm"],
        OoxmlFormatKind::Pptx => &["pptx"],
        OoxmlFormatKind::Pptm => &["pptm"],
    }
}

fn finalize_zip_package<S: DetectionSink>(
    sink: &mut S,
    entries_inspected: usize,
    format_id: &'static str,
    category: &'static str,
    rec_ext: &'static str,
    accepted_exts: &'static [&'static str],
    evidence_code: &'static str,
) {
    sink.set_entries_inspected(entries_inspected);
    sink.push_evidence("zip.central_directory");
    sink.set_format_confirmed(
        format_id,
        category,
        Some("zip"),
        Verification::Structure,
        Inspection::Complete,
        rec_ext,
        accepted_exts,
    );
    sink.push_evidence(evidence_code);
}

pub(super) fn finalize_ooxml_outcome<S: DetectionSink>(
    outcome: MainPartXmlOutcome,
    options: &DetectOptions,
    sink: &mut S,
) {
    match outcome {
        MainPartXmlOutcome::Valid(kind) => {
            sink.set_format_confirmed(
                kind.format_id(),
                "document",
                Some("zip"),
                Verification::Structure,
                Inspection::Complete,
                kind.recommended_extension(),
                ooxml_accepted_extensions(kind),
            );
            sink.push_evidence(kind.evidence_code());
        }
        MainPartXmlOutcome::DepthExceededValidRoot(kind) => {
            sink.set_format_confirmed(
                kind.format_id(),
                "document",
                Some("zip"),
                Verification::Structure,
                Inspection::Limited,
                kind.recommended_extension(),
                ooxml_accepted_extensions(kind),
            );
            sink.push_evidence(kind.evidence_code());
            sink.push_warning("budget.xml_depth_exceeded", || {
                format!(
                    "XML element depth ({}) exceeded allowed maximum ({})",
                    options.max_xml_depth + 1,
                    options.max_xml_depth
                )
            });
        }
        MainPartXmlOutcome::DepthExceededInvalidRoot => {
            sink.set_inspection(Inspection::Limited);
            sink.push_warning("ooxml.invalid_root_element", || {
                "Main part XML does not have valid root element for the detected content type"
                    .to_string()
            });
            sink.push_warning("budget.xml_depth_exceeded", || {
                format!(
                    "XML element depth ({}) exceeded allowed maximum ({})",
                    options.max_xml_depth + 1,
                    options.max_xml_depth
                )
            });
        }
        MainPartXmlOutcome::InvalidRoot(msg) => {
            sink.push_warning("ooxml.invalid_root_element", || msg);
        }
    }
}

pub fn detect_zip_ooxml_core<R: Read + Seek>(
    reader: &mut BudgetReader<R>,
    options: &DetectOptions,
) -> Result<DetectionCore, DetectError> {
    let mut core = DetectionCore {
        format_id: None,
        category: "container",
        container_id: Some("zip"),
        identification: Identification::ContainerOnly,
        verification: Verification::Structure,
        inspection: Inspection::Complete,
        recommended_extension: None,
        accepted_extensions: &[],
        primary_evidence: None,
        secondary_evidence: None,
        warning: None,
        candidate: None,
    };
    detect_zip_ooxml_into(reader, options, &mut core)?;
    Ok(core)
}

#[cfg(feature = "report")]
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
        recommended_extension: None,
        accepted_extensions: Vec::new(),
        extension_status: ExtensionStatus::Undetermined,
        evidence: Vec::new(),
        warnings: Vec::new(),
        stats: Default::default(),
        candidates: None,
    };
    detect_zip_ooxml_into(reader, options, &mut report)?;
    Ok(report)
}

fn detect_zip_ooxml_into<R: Read + Seek, S: DetectionSink>(
    reader: &mut BudgetReader<R>,
    options: &DetectOptions,
    sink: &mut S,
) -> Result<(), DetectError> {
    let mut zip_sink = ZipSink::new(sink);

    // Pre-check ZIP End of Central Directory and Central Directory Headers
    let cd_check = match precheck_zip_central_directory_into(reader, options, zip_sink.sink)? {
        Some(res) => res,
        None => return Ok(()),
    };

    // Check for OOXML indicators (already collected during central directory pre-check)
    let has_content_types = cd_check.has_content_types;
    let has_rels = cd_check.has_rels;
    let has_ooxml_subdirs = cd_check.has_ooxml_subdirs;

    // OPC-based ZIP packages that legitimately contain [Content_Types].xml / _rels/.rels
    if cd_check.has_msix_manifest {
        finalize_zip_package(
            zip_sink.sink,
            cd_check.cd_total_entries,
            "msix",
            "package",
            "msix",
            &["msix", "appx"],
            "zip.msix.manifest",
        );
        return Ok(());
    }
    if cd_check.has_vsix_manifest && !has_ooxml_subdirs {
        finalize_zip_package(
            zip_sink.sink,
            cd_check.cd_total_entries,
            "vsix",
            "package",
            "vsix",
            &["vsix"],
            "zip.vsix.manifest",
        );
        return Ok(());
    }
    if cd_check.has_nupkg_nuspec && !has_ooxml_subdirs {
        finalize_zip_package(
            zip_sink.sink,
            cd_check.cd_total_entries,
            "nupkg",
            "package",
            "nupkg",
            &["nupkg"],
            "zip.nupkg.nuspec",
        );
        return Ok(());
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
                        &mut zip_sink,
                    )? {
                        DirectManifestOutcome::Done(ApkManifestStatus::Valid) => {
                            zip_sink.sink.set_entries_inspected(cd_check.cd_total_entries);
                            zip_sink.sink.push_evidence("zip.central_directory");
                            apply_apk(zip_sink.sink, cd_check.has_apk_dex);
                            return Ok(());
                        }
                        DirectManifestOutcome::Done(ApkManifestStatus::BudgetExceeded) => {
                            zip_sink.sink.set_entries_inspected(cd_check.cd_total_entries);
                            zip_sink.sink.push_evidence("zip.central_directory");
                            return Ok(());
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
            zip_sink.sink.set_entries_inspected(cd_check.cd_total_entries);
            zip_sink.sink.push_evidence("zip.central_directory");

            if check_cd_packages(&cd_check, zip_sink.sink) {
                return Ok(());
            }

            // 5. Plain ZIP archive
            zip_sink.sink.set_format_confirmed(
                "zip",
                "archive",
                Some("zip"),
                Verification::Structure,
                Inspection::Complete,
                "zip",
                &["zip"],
            );
            return Ok(());
        }
    }

    // Incomplete OOXML short-circuit: OOXML indicators exist but [Content_Types].xml is absent
    if !has_content_types && (has_rels || has_ooxml_subdirs) && !cd_check.has_mimetype {
        zip_sink.sink.set_entries_inspected(cd_check.cd_total_entries);
        zip_sink.sink.push_evidence("zip.central_directory");
        zip_sink.sink.push_warning("ooxml.content_types_missing", || {
            "OOXML package structure incomplete: [Content_Types].xml missing".to_string()
        });
        return Ok(());
    }

    // Fast path: directly read `mimetype` from verified Central Directory offset for EPUB/ODF,
    // avoiding `ZipArchive::new` duplicate EOCD seek and second Central Directory parse.
    if !cd_check.is_zip64 && cd_check.has_mimetype {
        if let Some(meta) = cd_check.mimetype_entry.as_ref() {
            let mut buf = [0u8; 80];
            let read_len = read_direct_entry_prefix(reader, meta, cd_check.cd_offset, &mut buf)?;
            if reader.is_budget_exceeded() {
                zip_sink.sink.set_inspection(Inspection::Limited);
                zip_sink.push_source_budget_warning_once();
                return Ok(());
            }
            if let Some(n) = read_len {
                if let Ok(s) = std::str::from_utf8(&buf[..n]) {
                    let mime = s.trim().to_ascii_lowercase();
                    if matches!(
                        mime.as_str(),
                        "application/epub+zip"
                            | "application/vnd.oasis.opendocument.text"
                            | "application/vnd.oasis.opendocument.spreadsheet"
                            | "application/vnd.oasis.opendocument.presentation"
                            | "application/vnd.oasis.opendocument.graphics"
                    ) {
                        zip_sink.sink.set_entries_inspected(cd_check.cd_total_entries);
                        zip_sink.sink.push_evidence("zip.central_directory");
                        if classify_mimetype_into(&mime, cd_check.has_epub_container, zip_sink.sink)
                        {
                            return Ok(());
                        }
                    }
                }
            }
        }
    }

    // Fast path: reuse verified Central Directory metadata to stream OOXML XML parts directly,
    // skipping ZipArchive::new's duplicate EOCD seek and second Central Directory parse.
    if try_detect_ooxml_from_cd_cache(reader, &cd_check, options, &mut zip_sink)?.is_some() {
        return Ok(());
    }

    // Rewind back to start before calling ZipArchive (fallback for ZIP64 / EPUB / edge cases)
    if let Err(e) = reader.seek(SeekFrom::Start(0)) {
        if reader.is_budget_exceeded() {
            zip_sink.sink.set_inspection(Inspection::Limited);
            zip_sink.sink.push_warning("budget.source_read_exceeded", || {
                "Total source read budget exceeded during detection".to_string()
            });
            return Ok(());
        }
        return Err(DetectError::Io(e));
    }

    let budget_handle = reader.budget_exceeded_handle();
    let (window_read, window_exceeded, window_active) =
        reader.start_window(options.max_zip_directory_window);

    let mut archive = match ZipArchive::new(&mut *reader) {
        Ok(a) => {
            window_active.store(false, std::sync::atomic::Ordering::Relaxed);
            let bytes_read = window_read.load(std::sync::atomic::Ordering::Relaxed);
            if window_exceeded.load(std::sync::atomic::Ordering::Relaxed)
                || bytes_read > options.max_zip_directory_window
            {
                zip_sink.sink.set_inspection(Inspection::Limited);
                zip_sink.sink.push_warning("budget.zip_directory_window_exceeded", || {
                    format!(
                        "ZIP central directory read window exceeded budget limit ({})",
                        options.max_zip_directory_window
                    )
                });
                return Ok(());
            }
            a
        }
        Err(e) => {
            window_active.store(false, std::sync::atomic::Ordering::Relaxed);
            if window_exceeded.load(std::sync::atomic::Ordering::Relaxed) {
                zip_sink.sink.set_inspection(Inspection::Limited);
                zip_sink.sink.push_warning("budget.zip_directory_window_exceeded", || {
                    format!(
                        "ZIP central directory read window exceeded budget limit ({})",
                        options.max_zip_directory_window
                    )
                });
                return Ok(());
            }
            if budget_handle.load(std::sync::atomic::Ordering::Relaxed) {
                zip_sink.sink.set_inspection(Inspection::Limited);
                zip_sink.sink.push_warning("budget.source_read_exceeded", || {
                    "Total source read budget exceeded during detection".to_string()
                });
                return Ok(());
            }
            zip_sink.sink.set_inspection(Inspection::Limited);
            zip_sink.sink.push_warning("zip.truncated_or_corrupted", || {
                format!("Failed to parse ZIP archive: {}", e)
            });
            return Ok(());
        }
    };

    zip_sink.sink.set_entries_inspected(archive.len());
    zip_sink.sink.push_evidence("zip.central_directory");

    // Check for OOXML indicators (already collected during central directory pre-check)
    let has_content_types = cd_check.has_content_types;
    let has_rels = cd_check.has_rels;
    let has_ooxml_subdirs = cd_check.has_ooxml_subdirs;

    // Pure ZIP confirmation: no OOXML characteristics
    if !has_content_types && !has_rels && !has_ooxml_subdirs {
        if check_epub_or_odf_into(&mut archive, zip_sink.sink) {
            return Ok(());
        }
        if check_zip_packages_with_options_into(&mut archive, options, &mut zip_sink) {
            return Ok(());
        }

        zip_sink.sink.set_format_confirmed(
            "zip",
            "archive",
            Some("zip"),
            Verification::Structure,
            Inspection::Complete,
            "zip",
            &["zip"],
        );
        return Ok(());
    }

    // If OOXML indicators exist but [Content_Types].xml is absent -> incomplete OOXML
    if !has_content_types {
        zip_sink.sink.push_warning("ooxml.content_types_missing", || {
            "OOXML package structure incomplete: [Content_Types].xml missing".to_string()
        });
        return Ok(());
    }

    // Parse _rels/.rels to locate main officeDocument part (streaming directly from compressed entry)
    let main_rel_target = {
        let rels_spec = XmlPartSpec {
            entry_name: "_rels/.rels",
            missing_code: "ooxml.required_relationship_missing",
            missing_msg: "Cannot open _rels/.rels entry in package",
            xml_limit_msg: "Decompressed size of _rels/.rels exceeded single XML limit",
        };
        let parsed = match stream_zip_xml_bounded(&mut archive, &rels_spec, options, &mut zip_sink, |r| {
            parse_package_relationships_core(r)
        }) {
            Some(p) => p,
            None => return Ok(()),
        };
        match parsed {
            Some(target) => target,
            None => {
                zip_sink.sink.push_warning("ooxml.required_relationship_missing", || {
                    "No officeDocument core relationship found in _rels/.rels".to_string()
                });
                return Ok(());
            }
        }
    };

    zip_sink.sink.push_evidence("ooxml.package_relationships");

    let normalized_target = match resolve_target_path("", &main_rel_target) {
        Some(t) => t,
        None => {
            zip_sink.sink.push_warning("ooxml.invalid_target_path", || {
                format!(
                    "Relationship target path '{}' resolves outside package root",
                    main_rel_target
                )
            });
            return Ok(());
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
        let parsed = match stream_zip_xml_bounded(&mut archive, &ct_spec, options, &mut zip_sink, |r| {
            parse_content_types_core(r, &normalized_target)
        }) {
            Some(p) => p,
            None => return Ok(()),
        };
        match parsed {
            Some(ct) => ct,
            None => {
                zip_sink.sink.push_warning("ooxml.content_type_not_found", || {
                    format!(
                        "No ContentType entry found for part '/{}'",
                        normalized_target
                    )
                });
                return Ok(());
            }
        }
    };

    zip_sink.sink.push_evidence("ooxml.content_types");

    // Classify supported OOXML family
    let format_kind = match classify_ooxml_content_type(&content_type) {
        Some(k) => k,
        None => {
            zip_sink.sink.push_warning("ooxml.unsupported_content_type", || {
                format!(
                    "Package target has unsupported OOXML content type: {}",
                    content_type
                )
            });
            return Ok(());
        }
    };

    // Stream-decompress and parse main part XML, verifying root tag and depth budget
    let main_spec = XmlPartSpec {
        entry_name: &normalized_target,
        missing_code: "ooxml.main_part_missing",
        missing_msg: "Failed to open main document part in package",
        xml_limit_msg: "Decompressed size of main part exceeded single XML limit",
    };
    let outcome = match stream_zip_xml_bounded(&mut archive, &main_spec, options, &mut zip_sink, |r| {
        verify_main_part_xml_core(r, format_kind, options.max_xml_depth)
    }) {
        Some(o) => o,
        None => return Ok(()),
    };

    finalize_ooxml_outcome(outcome, options, zip_sink.sink);

    Ok(())
}
