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

struct PackageFlags {
    has_aab_bundle: bool,
    has_ipa_payload: bool,
    has_jar_manifest: bool,
    has_kmz_kml: bool,
    has_npz_array: bool,
    has_whl_dist_info: bool,
    has_vsix_manifest: bool,
    has_nupkg_nuspec: bool,
    has_xpi_manifest: bool,
    has_iwork_keynote: bool,
    has_iwork_numbers: bool,
    has_iwork_pages: bool,
}

fn apply_package_flags(flags: &PackageFlags, report: &mut DetectionReport) -> bool {
    let specs: &[CdPkgSpec<'_>] = &[
        (
            flags.has_aab_bundle,
            "aab",
            "package",
            "aab",
            &["aab"],
            "zip.aab.bundle",
        ),
        (
            flags.has_ipa_payload,
            "ipa",
            "package",
            "ipa",
            &["ipa"],
            "zip.ipa.payload",
        ),
        (
            flags.has_jar_manifest,
            "jar",
            "package",
            "jar",
            &["jar", "war", "ear"],
            "zip.jar.manifest",
        ),
        (
            flags.has_kmz_kml,
            "kmz",
            "geospatial",
            "kmz",
            &["kmz", "kml"],
            "zip.kmz.kml",
        ),
        (
            flags.has_npz_array,
            "npz",
            "scientific",
            "npz",
            &["npz"],
            "zip.npz.array",
        ),
        (
            flags.has_whl_dist_info,
            "whl",
            "package",
            "whl",
            &["whl"],
            "zip.whl.wheel",
        ),
        (
            flags.has_vsix_manifest,
            "vsix",
            "package",
            "vsix",
            &["vsix"],
            "zip.vsix.manifest",
        ),
        (
            flags.has_nupkg_nuspec,
            "nupkg",
            "package",
            "nupkg",
            &["nupkg"],
            "zip.nupkg.nuspec",
        ),
        (
            flags.has_xpi_manifest,
            "xpi",
            "package",
            "xpi",
            &["xpi"],
            "zip.xpi.manifest",
        ),
        (
            flags.has_iwork_keynote,
            "keynote",
            "document",
            "key",
            &["key"],
            "zip.iwork.keynote",
        ),
        (
            flags.has_iwork_numbers,
            "numbers",
            "document",
            "numbers",
            &["numbers"],
            "zip.iwork.numbers",
        ),
        (
            flags.has_iwork_pages,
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

pub(super) fn check_cd_packages(
    cd_check: &ZipCdPreCheckResult,
    report: &mut DetectionReport,
) -> bool {
    let flags = PackageFlags {
        has_aab_bundle: cd_check.has_aab_bundle,
        has_ipa_payload: cd_check.has_ipa_payload,
        has_jar_manifest: cd_check.has_jar_manifest,
        has_kmz_kml: cd_check.has_kmz_kml,
        has_npz_array: cd_check.has_npz_array,
        has_whl_dist_info: cd_check.has_whl_dist_info,
        has_vsix_manifest: cd_check.has_vsix_manifest,
        has_nupkg_nuspec: cd_check.has_nupkg_nuspec,
        has_xpi_manifest: cd_check.has_xpi_manifest,
        has_iwork_keynote: cd_check.has_iwork_keynote,
        has_iwork_numbers: cd_check.has_iwork_numbers,
        has_iwork_pages: cd_check.has_iwork_pages,
    };
    apply_package_flags(&flags, report)
}

/// Inspects ZIP archive for package derivatives: APK, IPA, JAR, or KMZ using default budgets.
pub fn check_zip_packages<R: Read + Seek>(
    archive: &mut ZipArchive<R>,
    report: &mut DetectionReport,
) -> bool {
    check_zip_packages_with_options(archive, &DetectOptions::default(), report)
}

/// Inspects ZIP archive for package derivatives under caller-supplied budgets.
pub fn check_zip_packages_with_options<R: Read + Seek>(
    archive: &mut ZipArchive<R>,
    options: &DetectOptions,
    report: &mut DetectionReport,
) -> bool {
    let mut has_msix_manifest = false;
    let mut has_apk_manifest = false;
    let mut has_apk_dex = false;
    let mut has_aab_bundle = false;
    let mut has_ipa_payload = false;
    let mut has_jar_manifest = false;
    let mut has_kmz_kml = false;
    let mut has_npz_array = false;
    let mut has_whl_dist_info = false;
    let mut has_vsix_manifest = false;
    let mut has_nupkg_nuspec = false;
    let mut has_xpi_manifest = false;
    let mut has_keynote_apxl = false;
    let mut has_iwork_doc_iwa = false;
    let mut has_iwork_slide_iwa = false;
    let mut has_iwork_calc_iwa = false;
    let mut has_iwork_metadata = false;

    for i in 0..archive.len() {
        if let Ok(entry) = archive.by_index_raw(i) {
            if let Ok(name) = entry.name() {
                if name == "AppxManifest.xml" {
                    has_msix_manifest = true;
                } else if name == "AndroidManifest.xml" {
                    has_apk_manifest = true;
                } else if name == "classes.dex" {
                    has_apk_dex = true;
                } else if name == "BundleConfig.pb" {
                    has_aab_bundle = true;
                } else if name.starts_with("Payload/") && name.ends_with(".app/Info.plist") {
                    has_ipa_payload = true;
                } else if name == "META-INF/MANIFEST.MF" {
                    has_jar_manifest = true;
                } else if name == "doc.kml" {
                    has_kmz_kml = true;
                } else if name.ends_with(".npy") {
                    has_npz_array = true;
                } else if name.ends_with(".dist-info/WHEEL") {
                    has_whl_dist_info = true;
                } else if name == "extension.vsixmanifest" {
                    has_vsix_manifest = true;
                } else if name.ends_with(".nuspec") && !name.contains('/') {
                    has_nupkg_nuspec = true;
                } else if name == "install.rdf" || name == "META-INF/mozilla.rsa" {
                    has_xpi_manifest = true;
                } else if name == "index.apxl" {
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

    // Match mod.rs priority: MSIX precedes APK and other package derivatives.
    if has_msix_manifest {
        apply_pkg(report, "msix", "package", "msix", &["msix", "appx"]);
        report.evidence.push(EvidenceItem::new("zip.msix.manifest"));
        return true;
    }

    // Android Package (APK): requires structurally valid AndroidManifest.xml (DEX is optional).
    if has_apk_manifest {
        let manifest_status = match archive.by_name("AndroidManifest.xml") {
            Ok(manifest) => Some(verify_apk_manifest_stream(manifest, options, report)),
            Err(_) => None,
        };
        match manifest_status {
            Some(ApkManifestStatus::Valid) => {
                apply_apk(report, has_apk_dex);
                return true;
            }
            Some(ApkManifestStatus::BudgetExceeded) => {
                return true;
            }
            Some(ApkManifestStatus::Invalid) | None => {}
        }
    }

    let flags = PackageFlags {
        has_aab_bundle,
        has_ipa_payload,
        has_jar_manifest,
        has_kmz_kml,
        has_npz_array,
        has_whl_dist_info,
        has_vsix_manifest,
        has_nupkg_nuspec,
        has_xpi_manifest,
        has_iwork_keynote: has_keynote_apxl || (has_iwork_doc_iwa && has_iwork_slide_iwa),
        has_iwork_numbers: has_iwork_calc_iwa && (has_iwork_doc_iwa || has_iwork_metadata),
        has_iwork_pages: has_iwork_doc_iwa
            && has_iwork_metadata
            && !has_iwork_slide_iwa
            && !has_iwork_calc_iwa,
    };
    apply_package_flags(&flags, report)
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
