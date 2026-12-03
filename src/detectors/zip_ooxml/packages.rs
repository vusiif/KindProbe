use std::io::{Read, Seek};
use zip::ZipArchive;

use crate::budget::DetectOptions;
use crate::detectors::DetectionSink;
#[cfg(feature = "report")]
use crate::model::DetectionReport;
use crate::model::{Inspection, Verification};

use super::apk_manifest::{verify_apk_manifest_stream_into, ApkManifestStatus};
use super::cd_check::ZipCdPreCheckResult;
use super::ZipSink;

pub(super) fn apply_apk<S: DetectionSink>(sink: &mut S, has_dex: bool) {
    apply_pkg(sink, "apk", "package", "apk", &["apk", "xapk"]);
    sink.push_evidence("zip.apk.manifest");
    if has_dex {
        sink.push_evidence("zip.apk.dex");
    }
}

type CdPkgSpec = (
    bool,
    &'static str,
    &'static str,
    &'static str,
    &'static [&'static str],
    &'static str,
);

pub(super) fn check_cd_packages<S: DetectionSink>(
    cd_check: &ZipCdPreCheckResult,
    sink: &mut S,
) -> bool {
    let specs: &[CdPkgSpec] = &[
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
    ];

    for &(matched, fid, cat, rec, exts, evidence) in specs {
        if matched {
            apply_pkg(sink, fid, cat, rec, exts);
            sink.push_evidence(evidence);
            return true;
        }
    }
    false
}

/// Inspects ZIP archive for package derivatives: APK, IPA, JAR, or KMZ using default budgets.
#[cfg(feature = "report")]
pub fn check_zip_packages<R: Read + Seek>(
    archive: &mut ZipArchive<R>,
    report: &mut DetectionReport,
) -> bool {
    check_zip_packages_with_options(archive, &DetectOptions::default(), report)
}

/// Inspects ZIP archive for package derivatives: APK, IPA, JAR, or KMZ under caller-supplied budgets.
#[cfg(feature = "report")]
pub fn check_zip_packages_with_options<R: Read + Seek>(
    archive: &mut ZipArchive<R>,
    options: &DetectOptions,
    report: &mut DetectionReport,
) -> bool {
    let mut zip_sink = ZipSink::new(report);
    check_zip_packages_with_options_into(archive, options, &mut zip_sink)
}

pub(super) fn check_zip_packages_with_options_into<R: Read + Seek, S: DetectionSink>(
    archive: &mut ZipArchive<R>,
    options: &DetectOptions,
    zip_sink: &mut ZipSink<'_, S>,
) -> bool {
    // 1. Android Package (APK): requires structurally valid AndroidManifest.xml (DEX is optional)
    let manifest_status = match archive.by_name("AndroidManifest.xml") {
        Ok(manifest) => Some(verify_apk_manifest_stream_into(manifest, options, zip_sink)),
        Err(_) => None,
    };
    match manifest_status {
        Some(ApkManifestStatus::Valid) => {
            let has_dex = archive.by_name("classes.dex").is_ok();
            apply_apk(zip_sink.sink, has_dex);
            return true;
        }
        Some(ApkManifestStatus::BudgetExceeded) => {
            return true;
        }
        Some(ApkManifestStatus::Invalid) | None => {}
    }

    // 1b. Android App Bundle (AAB): BundleConfig.pb
    if archive.by_name("BundleConfig.pb").is_ok() {
        apply_pkg(zip_sink.sink, "aab", "package", "aab", &["aab"]);
        zip_sink.sink.push_evidence("zip.aab.bundle");
        return true;
    }

    // 2. iOS Application Archive (IPA): Payload/*.app/Info.plist
    for i in 0..archive.len() {
        if let Ok(entry) = archive.by_index_raw(i) {
            if let Ok(name) = entry.name() {
                if name.starts_with("Payload/") && name.ends_with(".app/Info.plist") {
                    apply_pkg(zip_sink.sink, "ipa", "package", "ipa", &["ipa"]);
                    zip_sink.sink.push_evidence("zip.ipa.payload");
                    return true;
                }
            }
        }
    }

    // 3. Java Archive (JAR): META-INF/MANIFEST.MF
    if archive.by_name("META-INF/MANIFEST.MF").is_ok() {
        apply_pkg(
            zip_sink.sink,
            "jar",
            "package",
            "jar",
            &["jar", "war", "ear"],
        );
        zip_sink.sink.push_evidence("zip.jar.manifest");
        return true;
    }

    // 4. Keyhole Markup Zip (KMZ): doc.kml
    if archive.by_name("doc.kml").is_ok() {
        apply_pkg(zip_sink.sink, "kmz", "geospatial", "kmz", &["kmz", "kml"]);
        zip_sink.sink.push_evidence("zip.kmz.kml");
        return true;
    }

    // 5. VS Code Extension (.vsix) & Firefox Add-on (.xpi) & Wheel (.whl) & NuGet (.nupkg)
    if archive.by_name("extension.vsixmanifest").is_ok() {
        apply_pkg(zip_sink.sink, "vsix", "package", "vsix", &["vsix"]);
        zip_sink.sink.push_evidence("zip.vsix.manifest");
        return true;
    }
    if archive.by_name("install.rdf").is_ok() || archive.by_name("META-INF/mozilla.rsa").is_ok() {
        apply_pkg(zip_sink.sink, "xpi", "package", "xpi", &["xpi"]);
        zip_sink.sink.push_evidence("zip.xpi.manifest");
        return true;
    }
    if archive.by_name("AppxManifest.xml").is_ok() {
        apply_pkg(
            zip_sink.sink,
            "msix",
            "package",
            "msix",
            &["msix", "appx"],
        );
        zip_sink.sink.push_evidence("zip.msix.manifest");
        return true;
    }
    for i in 0..archive.len() {
        if let Ok(entry) = archive.by_index_raw(i) {
            if let Ok(name) = entry.name() {
                if name.ends_with(".dist-info/WHEEL") {
                    apply_pkg(zip_sink.sink, "whl", "package", "whl", &["whl"]);
                    zip_sink.sink.push_evidence("zip.whl.wheel");
                    return true;
                }
                if name.ends_with(".nuspec") && !name.contains('/') {
                    apply_pkg(zip_sink.sink, "nupkg", "package", "nupkg", &["nupkg"]);
                    zip_sink.sink.push_evidence("zip.nupkg.nuspec");
                    return true;
                }
            }
        }
    }

    false
}

fn apply_pkg<S: DetectionSink>(
    sink: &mut S,
    fid: &'static str,
    cat: &'static str,
    rec: &'static str,
    exts: &'static [&'static str],
) {
    sink.set_format_confirmed(
        fid,
        cat,
        Some("zip"),
        Verification::Structure,
        Inspection::Complete,
        rec,
        exts,
    );
}
