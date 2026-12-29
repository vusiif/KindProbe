use std::io::{Read, Seek};
use zip::ZipArchive;

use crate::budget::DetectOptions;
use crate::model::{DetectionReport, EvidenceItem, Identification, Inspection, Verification};

use super::apk_manifest::{verify_apk_manifest_stream, ApkManifestStatus};
use super::cd_check::ZipCdPreCheckResult;

pub(super) fn apply_apk(report: &mut DetectionReport, has_dex: bool) {
    apply_pkg(report, "apk", "package", "apk", &["apk", "xapk"]);
    report.evidence.push(EvidenceItem::new("zip.apk.manifest"));
    if has_dex {
        report.evidence.push(EvidenceItem::new("zip.apk.dex"));
    }
}

type CdPkgSpec<'a> = (bool, &'a str, &'a str, &'a str, &'a [&'a str], &'a str);

pub(super) fn check_cd_packages(
    cd_check: &ZipCdPreCheckResult,
    report: &mut DetectionReport,
) -> bool {
    let specs: &[CdPkgSpec<'_>] = &[
        (
            cd_check.has_aab_bundle,
            "aab",
            "package",
            "aab",
            &["aab"],
            "zip.aab.bundle",
        ),
        (
            cd_check.has_ipa_payload,
            "ipa",
            "package",
            "ipa",
            &["ipa"],
            "zip.ipa.payload",
        ),
        (
            cd_check.has_jar_manifest,
            "jar",
            "package",
            "jar",
            &["jar", "war", "ear"],
            "zip.jar.manifest",
        ),
        (
            cd_check.has_kmz_kml,
            "kmz",
            "geospatial",
            "kmz",
            &["kmz", "kml"],
            "zip.kmz.kml",
        ),
        (
            cd_check.has_npz_array,
            "npz",
            "scientific",
            "npz",
            &["npz"],
            "zip.npz.array",
        ),
        (
            cd_check.has_whl_dist_info,
            "whl",
            "package",
            "whl",
            &["whl"],
            "zip.whl.wheel",
        ),
        (
            cd_check.has_vsix_manifest,
            "vsix",
            "package",
            "vsix",
            &["vsix"],
            "zip.vsix.manifest",
        ),
        (
            cd_check.has_nupkg_nuspec,
            "nupkg",
            "package",
            "nupkg",
            &["nupkg"],
            "zip.nupkg.nuspec",
        ),
        (
            cd_check.has_xpi_manifest,
            "xpi",
            "package",
            "xpi",
            &["xpi"],
            "zip.xpi.manifest",
        ),
        (
            cd_check.has_iwork_keynote,
            "keynote",
            "document",
            "key",
            &["key"],
            "zip.iwork.keynote",
        ),
        (
            cd_check.has_iwork_numbers,
            "numbers",
            "document",
            "numbers",
            &["numbers"],
            "zip.iwork.numbers",
        ),
        (
            cd_check.has_iwork_pages,
            "pages",
            "document",
            "pages",
            &["pages", "template"],
            "zip.iwork.pages",
        ),
    ];

    for &(matched, fid, cat, rec, exts, evidence) in specs {
        if matched {
            apply_pkg(report, fid, cat, rec, exts);
            report.evidence.push(EvidenceItem::new(evidence));
            return true;
        }
    }
    false
}

/// Inspects ZIP archive for package derivatives: APK, IPA, JAR, or KMZ using default budgets.
pub fn check_zip_packages<R: Read + Seek>(
    archive: &mut ZipArchive<R>,
    report: &mut DetectionReport,
) -> bool {
    check_zip_packages_with_options(archive, &DetectOptions::default(), report)
}

/// Inspects ZIP archive for package derivatives: APK, IPA, JAR, or KMZ under caller-supplied budgets.
pub fn check_zip_packages_with_options<R: Read + Seek>(
    archive: &mut ZipArchive<R>,
    options: &DetectOptions,
    report: &mut DetectionReport,
) -> bool {
    // 1. Android Package (APK): requires structurally valid AndroidManifest.xml (DEX is optional)
    let manifest_status = match archive.by_name("AndroidManifest.xml") {
        Ok(manifest) => Some(verify_apk_manifest_stream(manifest, options, report)),
        Err(_) => None,
    };
    match manifest_status {
        Some(ApkManifestStatus::Valid) => {
            let has_dex = archive.by_name("classes.dex").is_ok();
            apply_apk(report, has_dex);
            return true;
        }
        Some(ApkManifestStatus::BudgetExceeded) => {
            return true;
        }
        Some(ApkManifestStatus::Invalid) | None => {}
    }

    // 1b. Android App Bundle (AAB): BundleConfig.pb
    if archive.by_name("BundleConfig.pb").is_ok() {
        apply_pkg(report, "aab", "package", "aab", &["aab"]);
        report.evidence.push(EvidenceItem::new("zip.aab.bundle"));
        return true;
    }

    // 2. iOS Application Archive (IPA): Payload/*.app/Info.plist
    for i in 0..archive.len() {
        if let Ok(entry) = archive.by_index_raw(i) {
            if let Ok(name) = entry.name() {
                if name.starts_with("Payload/") && name.ends_with(".app/Info.plist") {
                    apply_pkg(report, "ipa", "package", "ipa", &["ipa"]);
                    report.evidence.push(EvidenceItem::new("zip.ipa.payload"));
                    return true;
                }
            }
        }
    }

    // 3. Java Archive (JAR): META-INF/MANIFEST.MF
    if archive.by_name("META-INF/MANIFEST.MF").is_ok() {
        apply_pkg(report, "jar", "package", "jar", &["jar", "war", "ear"]);
        report.evidence.push(EvidenceItem::new("zip.jar.manifest"));
        return true;
    }

    // 4. Keyhole Markup Zip (KMZ): doc.kml
    if archive.by_name("doc.kml").is_ok() {
        apply_pkg(report, "kmz", "geospatial", "kmz", &["kmz", "kml"]);
        report.evidence.push(EvidenceItem::new("zip.kmz.kml"));
        return true;
    }

    // 5. VS Code Extension (.vsix) & Firefox Add-on (.xpi) & Wheel (.whl) & NuGet (.nupkg)
    if archive.by_name("extension.vsixmanifest").is_ok() {
        apply_pkg(report, "vsix", "package", "vsix", &["vsix"]);
        report.evidence.push(EvidenceItem::new("zip.vsix.manifest"));
        return true;
    }
    if archive.by_name("install.rdf").is_ok() || archive.by_name("META-INF/mozilla.rsa").is_ok() {
        apply_pkg(report, "xpi", "package", "xpi", &["xpi"]);
        report.evidence.push(EvidenceItem::new("zip.xpi.manifest"));
        return true;
    }
    if archive.by_name("AppxManifest.xml").is_ok() {
        apply_pkg(report, "msix", "package", "msix", &["msix", "appx"]);
        report.evidence.push(EvidenceItem::new("zip.msix.manifest"));
        return true;
    }
    let mut has_keynote_apxl = false;
    let mut has_iwork_doc_iwa = false;
    let mut has_iwork_slide_iwa = false;
    let mut has_iwork_calc_iwa = false;
    let mut has_iwork_metadata = false;
    for i in 0..archive.len() {
        if let Ok(entry) = archive.by_index_raw(i) {
            if let Ok(name) = entry.name() {
                if name.ends_with(".dist-info/WHEEL") {
                    apply_pkg(report, "whl", "package", "whl", &["whl"]);
                    report.evidence.push(EvidenceItem::new("zip.whl.wheel"));
                    return true;
                }
                if name.ends_with(".nuspec") && !name.contains('/') {
                    apply_pkg(report, "nupkg", "package", "nupkg", &["nupkg"]);
                    report.evidence.push(EvidenceItem::new("zip.nupkg.nuspec"));
                    return true;
                }
                if name == "index.apxl" {
                    has_keynote_apxl = true;
                } else if name == "Index/Document.iwa" {
                    has_iwork_doc_iwa = true;
                } else if (name.starts_with("Index/Slide") || name.starts_with("Index/MasterSlide"))
                    && name.ends_with(".iwa")
                {
                    has_iwork_slide_iwa = true;
                } else if name.starts_with("Index/CalculationEngine") && name.ends_with(".iwa") {
                    has_iwork_calc_iwa = true;
                } else if name == "Metadata/Properties.plist"
                    || name == "Metadata/BuildVersionHistory.plist"
                {
                    has_iwork_metadata = true;
                }
            }
        }
    }

    if has_keynote_apxl || (has_iwork_doc_iwa && has_iwork_slide_iwa) {
        apply_pkg(report, "keynote", "document", "key", &["key"]);
        report.evidence.push(EvidenceItem::new("zip.iwork.keynote"));
        return true;
    }
    if has_iwork_calc_iwa && (has_iwork_doc_iwa || has_iwork_metadata) {
        apply_pkg(report, "numbers", "document", "numbers", &["numbers"]);
        report.evidence.push(EvidenceItem::new("zip.iwork.numbers"));
        return true;
    }
    if has_iwork_doc_iwa && has_iwork_metadata {
        apply_pkg(report, "pages", "document", "pages", &["pages", "template"]);
        report.evidence.push(EvidenceItem::new("zip.iwork.pages"));
        return true;
    }

    false
}

fn apply_pkg(rep: &mut DetectionReport, fid: &str, cat: &str, rec: &str, exts: &[&str]) {
    rep.identification = Identification::Format;
    rep.format_id = Some(fid.to_string());
    rep.category = cat.to_string();
    rep.container_id = Some("zip".to_string());
    rep.verification = Verification::Structure;
    rep.inspection = Inspection::Complete;
    rep.recommended_extension = Some(rec.to_string());
    rep.accepted_extensions = exts.iter().map(|s| s.to_string()).collect();
}
