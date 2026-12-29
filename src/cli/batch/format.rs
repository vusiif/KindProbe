use std::io::{self, Write};
use std::path::Path;

use kindprobe::facts::EncodingFactsReport;
use kindprobe::model::DetectError;
use kindprobe::{DetectionCore, DetectionReport, Identification};

use super::super::i18n::{format_category_cn, AppLanguage};

#[derive(serde::Serialize)]
struct BatchResultJson<'a> {
    path: &'a str,
    status: &'static str,
    format_id: Option<&'static str>,
    category: &'static str,
    container_id: Option<&'static str>,
    identification: Identification,
    recommended_extension: Option<&'static str>,
}

#[derive(serde::Serialize)]
struct BatchReportJson<'a> {
    path: &'a str,
    status: &'static str,
    report: &'a DetectionReport,
}

#[derive(serde::Serialize)]
struct BatchFactsJson<'a> {
    path: &'a str,
    status: &'static str,
    facts: &'a EncodingFactsReport,
}

#[derive(serde::Serialize)]
struct BatchErrorJson<'a> {
    path: &'a str,
    status: &'static str,
    error_code: &'static str,
    message: String,
}

pub(crate) fn error_code_for_detect_error(err: &DetectError) -> &'static str {
    match err {
        DetectError::NotRegularFile(_) => "io.not_regular_file",
        DetectError::InvalidParameter(_) => "arg.invalid_parameter",
        DetectError::Io(io_err) => error_code_for_io_error(io_err),
    }
}

pub(super) fn error_code_for_io_error(err: &io::Error) -> &'static str {
    match err.kind() {
        io::ErrorKind::NotFound => "io.not_found",
        io::ErrorKind::PermissionDenied => "io.permission_denied",
        _ => "io.read_error",
    }
}

pub(super) fn format_detect_result(
    path: &Path,
    result: Result<impl BatchReport, DetectError>,
    jsonl_mode: bool,
    lang: AppLanguage,
    out_buf: &mut Vec<u8>,
    err_buf: &mut Vec<u8>,
) -> io::Result<(usize, usize, usize)> {
    let path_str = path.to_string_lossy();
    match result {
        Ok(report) => {
            report.write(&path_str, jsonl_mode, lang, out_buf)?;
            if report.identification() == Identification::Format {
                Ok((1, 0, 0))
            } else {
                Ok((0, 1, 0))
            }
        }
        Err(err) => {
            let code = error_code_for_detect_error(&err);
            format_error_record(
                &path_str,
                code,
                &err.to_string(),
                jsonl_mode,
                lang,
                out_buf,
                err_buf,
            )?;
            Ok((0, 0, 1))
        }
    }
}

pub(super) trait BatchReport {
    fn identification(&self) -> Identification;

    fn write(
        &self,
        path: &str,
        jsonl_mode: bool,
        lang: AppLanguage,
        out: &mut Vec<u8>,
    ) -> io::Result<()>;
}

impl BatchReport for DetectionCore {
    fn identification(&self) -> Identification {
        self.identification
    }

    fn write(
        &self,
        path: &str,
        jsonl_mode: bool,
        lang: AppLanguage,
        out: &mut Vec<u8>,
    ) -> io::Result<()> {
        if jsonl_mode {
            write_jsonl(
                out,
                &BatchResultJson {
                    path,
                    status: "ok",
                    format_id: self.format_id,
                    category: self.category,
                    container_id: self.container_id,
                    identification: self.identification,
                    recommended_extension: self.recommended_extension,
                },
            )
        } else {
            let format = self.format_id.unwrap_or("unknown");
            let category = match lang {
                AppLanguage::Chinese => format_category_cn(self.category),
                AppLanguage::English => self.category,
            };
            writeln!(out, "{} -> {} ({})", path, format, category)
        }
    }
}

impl BatchReport for DetectionReport {
    fn identification(&self) -> Identification {
        self.identification
    }

    fn write(
        &self,
        path: &str,
        _jsonl_mode: bool,
        _lang: AppLanguage,
        out: &mut Vec<u8>,
    ) -> io::Result<()> {
        write_jsonl(
            out,
            &BatchReportJson {
                path,
                status: "ok",
                report: self,
            },
        )
    }
}

impl BatchReport for EncodingFactsReport {
    fn identification(&self) -> Identification {
        self.identification
    }

    fn write(
        &self,
        path: &str,
        jsonl_mode: bool,
        _lang: AppLanguage,
        out: &mut Vec<u8>,
    ) -> io::Result<()> {
        if jsonl_mode {
            write_jsonl(
                out,
                &BatchFactsJson {
                    path,
                    status: "ok",
                    facts: self,
                },
            )
        } else {
            let format = self.format_id.as_deref().unwrap_or("unknown");
            writeln!(out, "{} -> {} ({:?})", path, format, self.recompressibility)
        }
    }
}

fn write_jsonl(out: &mut Vec<u8>, value: &impl serde::Serialize) -> io::Result<()> {
    serde_json::to_writer(&mut *out, value).map_err(io::Error::other)?;
    out.write_all(b"\n")
}

pub(super) fn format_error_record(
    path_str: &str,
    code: &'static str,
    message: &str,
    jsonl_mode: bool,
    lang: AppLanguage,
    out_buf: &mut Vec<u8>,
    err_buf: &mut Vec<u8>,
) -> io::Result<()> {
    if jsonl_mode {
        write_jsonl(
            out_buf,
            &BatchErrorJson {
                path: path_str,
                status: "error",
                error_code: code,
                message: message.to_string(),
            },
        )?;
    } else {
        match lang {
            AppLanguage::Chinese => {
                writeln!(err_buf, "错误 [{}]: {} ({})", code, path_str, message)?
            }
            AppLanguage::English => {
                writeln!(err_buf, "Error [{}]: {} ({})", code, path_str, message)?
            }
        }
    }
    Ok(())
}

pub(super) fn report_write_error(err: &io::Error, lang: AppLanguage, err_out: &mut impl Write) {
    let _ = match lang {
        AppLanguage::Chinese => {
            writeln!(err_out, "错误 [io.write_error]: 写入批量输出失败 ({})", err)
        }
        AppLanguage::English => writeln!(
            err_out,
            "Error [io.write_error]: failed to write batch output ({})",
            err
        ),
    };
}
