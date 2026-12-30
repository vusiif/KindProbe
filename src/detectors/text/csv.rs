use crate::model::{
    DetectionCore, DetectionReport, ExtensionStatus, Identification, Inspection, Verification,
};

const MAX_PROBE_RECORDS: usize = 5;

/// Probes whether the text represents a structured CSV or TSV tabular document, returning zero-allocation DetectionCore.
pub fn probe_csv_or_tsv_core(text: &str) -> Option<DetectionCore> {
    if has_consistent_fields(text, b'\t') {
        return Some(make_tabular_core("tsv", &["tsv", "tab"], "sig.text.tsv"));
    }
    if has_consistent_fields(text, b',') {
        return Some(make_tabular_core("csv", &["csv"], "sig.text.csv"));
    }
    None
}

/// Probes whether the text represents a structured CSV or TSV tabular document.
pub fn probe_csv_or_tsv(text: &str) -> Option<DetectionReport> {
    probe_csv_or_tsv_core(text)
        .map(|core| core.to_report(Default::default(), ExtensionStatus::Undetermined))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FieldState {
    Start,
    Unquoted,
    Quoted,
    AfterQuote,
}

fn has_consistent_fields(text: &str, delimiter: u8) -> bool {
    let mut records = 0;
    let mut columns = 0;
    let mut fields = 1;
    let mut state = FieldState::Start;

    for line in text.lines().map(str::trim).filter(|line| !line.is_empty()) {
        if state != FieldState::Quoted && !line.contains('"') {
            fields = line.split(char::from(delimiter)).count();
        } else {
            let mut bytes = line.bytes().peekable();
            while let Some(byte) = bytes.next() {
                state = match (state, byte) {
                    (FieldState::Quoted, b'"') => {
                        if bytes.next_if_eq(&b'"').is_some() {
                            FieldState::Quoted
                        } else {
                            FieldState::AfterQuote
                        }
                    }
                    (FieldState::Quoted, _) => FieldState::Quoted,
                    (_, byte) if byte == delimiter => {
                        fields += 1;
                        FieldState::Start
                    }
                    (FieldState::Start, b'"') => FieldState::Quoted,
                    (FieldState::Unquoted, b'"') => return false,
                    (FieldState::AfterQuote, byte) if byte.is_ascii_whitespace() => {
                        FieldState::AfterQuote
                    }
                    (FieldState::AfterQuote, _) => return false,
                    _ => FieldState::Unquoted,
                };
            }
        }

        // A physical newline inside quotes is part of the current record.
        if state == FieldState::Quoted {
            continue;
        }
        if fields < 2 || (records > 0 && fields != columns) {
            return false;
        }
        columns = fields;
        records += 1;
        if records == MAX_PROBE_RECORDS {
            return true;
        }
        fields = 1;
        state = FieldState::Start;
    }

    records >= 2 && state != FieldState::Quoted
}

fn make_tabular_core(
    fid: &'static str,
    exts: &'static [&'static str],
    ev: &'static str,
) -> DetectionCore {
    DetectionCore {
        format_id: Some(fid),
        category: "text",
        container_id: None,
        identification: Identification::Format,
        verification: Verification::Structure,
        inspection: Inspection::Complete,
        recommended_extension: Some(fid),
        accepted_extensions: exts,
        primary_evidence: Some(ev),
        secondary_evidence: None,
        warning: None,
        candidate: None,
    }
}
