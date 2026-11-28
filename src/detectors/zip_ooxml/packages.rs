use std::io::{Read, Seek};
use zip::ZipArchive;

use crate::budget::DetectOptions;
use crate::model::{DetectionReport, EvidenceItem, Identification, Inspection, Verification};

use super::apk_manifest::{verify_apk_manifest_stream, ApkManifestStatus};

pub(super) fn apply_apk(report: &mut DetectionReport, has_dex: bool) {
    apply_pkg(report, "apk", "package", "apk", &["apk", "xapk"]);
    report.evidence.push(EvidenceItem::new("zip.apk.manifest"));
    if has_dex {
        report.evidence.push(EvidenceItem::new("zip.apk.dex"));
    }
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
            }
        }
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
