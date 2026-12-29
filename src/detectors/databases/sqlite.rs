use crate::model::{
    DetectionCore, DetectionReport, EvidenceItem, ExtensionStatus, Identification, Inspection,
    Verification,
};

pub const SQLITE3_MAGIC: &[u8] = b"SQLite format 3\0";

pub enum SqliteMatch {
    Confirmed(Box<DetectionReport>),
    Truncated(String),
    None,
}

#[derive(Clone, Copy)]
enum SqliteSubtype {
    Plain,
    GeoPackage,
    AudacityProject,
}

fn make_sqlite_subtype_core(subtype: SqliteSubtype, verification: Verification) -> DetectionCore {
    let secondary_evidence = if verification == Verification::Structure {
        Some("sig.sqlite.page_size")
    } else {
        None
    };
    match subtype {
        SqliteSubtype::GeoPackage => DetectionCore {
            format_id: Some("gpkg"),
            category: "database",
            container_id: Some("sqlite3"),
            identification: Identification::Format,
            verification,
            inspection: Inspection::Complete,
            recommended_extension: Some("gpkg"),
            accepted_extensions: &["gpkg", "sqlite3", "db"],
            primary_evidence: Some("sig.sqlite.header"),
            secondary_evidence,
            warning: None,
            candidate: None,
        },
        SqliteSubtype::AudacityProject => DetectionCore {
            format_id: Some("aup3"),
            category: "audio",
            container_id: Some("sqlite3"),
            identification: Identification::Format,
            verification,
            inspection: Inspection::Complete,
            recommended_extension: Some("aup3"),
            accepted_extensions: &["aup3", "sqlite3"],
            primary_evidence: Some("sig.sqlite.header"),
            secondary_evidence,
            warning: None,
            candidate: None,
        },
        SqliteSubtype::Plain => DetectionCore {
            format_id: Some("sqlite3"),
            category: "database",
            container_id: None,
            identification: Identification::Format,
            verification,
            inspection: Inspection::Complete,
            recommended_extension: Some("sqlite3"),
            accepted_extensions: &["sqlite3", "sqlite", "db", "db3"],
            primary_evidence: Some("sig.sqlite.header"),
            secondary_evidence,
            warning: None,
            candidate: None,
        },
    }
}

pub fn make_sqlite_core(is_gpkg: bool, verification: Verification) -> DetectionCore {
    make_sqlite_subtype_core(
        if is_gpkg {
            SqliteSubtype::GeoPackage
        } else {
            SqliteSubtype::Plain
        },
        verification,
    )
}

pub fn probe_sqlite_core(header: &[u8]) -> Option<DetectionCore> {
    if header.len() < 16 || !header.starts_with(SQLITE3_MAGIC) {
        return None;
    }

    let verification = if header.len() >= 20 {
        let raw_page_size = u16::from_be_bytes([header[16], header[17]]);
        let is_valid_page_size =
            raw_page_size == 1 || (raw_page_size >= 512 && raw_page_size.is_power_of_two());
        let write_ver = header[18];
        let read_ver = header[19];
        let is_valid_versions =
            (write_ver == 1 || write_ver == 2) && (read_ver == 1 || read_ver == 2);

        if is_valid_page_size && is_valid_versions {
            Verification::Structure
        } else {
            Verification::Signature
        }
    } else {
        Verification::Signature
    };

    let subtype = if header.len() >= 72 {
        match &header[68..72] {
            b"GPKG" | b"GP10" => SqliteSubtype::GeoPackage,
            b"AUDY" => SqliteSubtype::AudacityProject,
            _ => SqliteSubtype::Plain,
        }
    } else {
        SqliteSubtype::Plain
    };
    Some(make_sqlite_subtype_core(subtype, verification))
}

/// Probes SQLite 3 database header and page size configuration.
pub fn probe_sqlite(header: &[u8]) -> SqliteMatch {
    if header.len() < 16 {
        if !header.is_empty() && SQLITE3_MAGIC.starts_with(header) {
            return SqliteMatch::Truncated("sqlite3".to_string());
        }
        return SqliteMatch::None;
    }

    if !header.starts_with(SQLITE3_MAGIC) {
        return SqliteMatch::None;
    }

    let mut evidence = vec![EvidenceItem::new("sig.sqlite.header")];

    // Read page size (offset 16..18) and write/read versions (offsets 18, 19)
    let verification = if header.len() >= 20 {
        let raw_page_size = u16::from_be_bytes([header[16], header[17]]);
        let is_valid_page_size =
            raw_page_size == 1 || (raw_page_size >= 512 && raw_page_size.is_power_of_two());
        let write_ver = header[18];
        let read_ver = header[19];
        let is_valid_versions =
            (write_ver == 1 || write_ver == 2) && (read_ver == 1 || read_ver == 2);

        if is_valid_page_size && is_valid_versions {
            evidence.push(EvidenceItem::new("sig.sqlite.page_size"));
            Verification::Structure
        } else {
            Verification::Signature
        }
    } else {
        Verification::Signature
    };

    let (fmt_id, cat, container, rec_ext, accepted) =
        if header.len() >= 72 && (&header[68..72] == b"GPKG" || &header[68..72] == b"GP10") {
            evidence.push(EvidenceItem::with_desc(
                "sig.sqlite.geopackage",
                "OGC GeoPackage container",
            ));
            (
                "gpkg",
                "database",
                Some("sqlite3".to_string()),
                "gpkg",
                vec!["gpkg".to_string(), "sqlite3".to_string(), "db".to_string()],
            )
        } else if header.len() >= 72 && &header[68..72] == b"AUDY" {
            evidence.push(EvidenceItem::with_desc(
                "sig.sqlite.audacity",
                "Audacity 3.x SQLite project container",
            ));
            (
                "aup3",
                "audio",
                Some("sqlite3".to_string()),
                "aup3",
                vec!["aup3".to_string(), "sqlite3".to_string()],
            )
        } else {
            (
                "sqlite3",
                "database",
                None,
                "sqlite3",
                vec![
                    "sqlite3".to_string(),
                    "sqlite".to_string(),
                    "db".to_string(),
                    "db3".to_string(),
                ],
            )
        };

    SqliteMatch::Confirmed(Box::new(DetectionReport {
        schema_version: 1,
        format_id: Some(fmt_id.to_string()),
        category: cat.to_string(),
        container_id: container,
        identification: Identification::Format,
        verification,
        inspection: Inspection::Complete,
        recommended_extension: Some(rec_ext.to_string()),
        accepted_extensions: accepted,
        extension_status: ExtensionStatus::Undetermined,
        evidence,
        warnings: Vec::new(),
        stats: Default::default(),
        candidates: None,
    }))
}
