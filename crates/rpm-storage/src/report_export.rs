#![forbid(unsafe_code)]
//! Offline reports contain sensitive paths. Publish them with private permissions.
use crate::{
    atomic_write_private, config::AppLanguage, recovery_sheet::escape_html, AuditReport,
    AuditStatus, StorageError,
};
use rpm_core::{FileManifestEntry, VaultDiff};
use serde::Serialize;
use std::{fmt::Write as _, io::Write as _, path::Path};
use zeroize::{Zeroize, Zeroizing};

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ReportFormat {
    Json,
    Csv,
    Html,
}

impl ReportFormat {
    pub fn extension(&self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::Csv => "csv",
            Self::Html => "html",
        }
    }
}

#[derive(Clone, Debug)]
pub struct DiffExportContext {
    pub label_a: String,
    pub label_b: String,
    pub ignore_mtime: bool,
    pub generated_at_utc: Option<String>,
    pub language: AppLanguage,
}

impl Drop for DiffExportContext {
    fn drop(&mut self) {
        self.label_a.zeroize();
        self.label_b.zeroize();
    }
}

fn csv_row(out: &mut String, fields: &[&str]) {
    for (i, value) in fields.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push('"');
        // Quoting alone does not prevent spreadsheet formula evaluation.
        if value
            .chars()
            .find(|&c| {
                matches!(c, '\t' | '\r')
                    || !(c.is_whitespace() || c.is_control() || c == '\u{feff}')
            })
            .is_some_and(|c| matches!(c, '=' | '+' | '-' | '@' | '\t' | '\r'))
        {
            out.push('\'');
        }
        for c in value.chars() {
            if c == '"' {
                out.push('"');
            }
            out.push(c);
        }
        out.push('"');
    }
    out.push_str("\r\n");
}

fn html_start(out: &mut String, tr: bool, title: &str) {
    let lang = if tr { "tr" } else { "en" };
    let title = escape_html(title);
    write!(
        out,
        r#"<!doctype html><html lang="{lang}"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline';">
<title>{title}</title><style>
body{{font:14px system-ui;color:#182638;margin:2rem}}table{{width:100%;border-collapse:collapse}}
th,td{{padding:.5rem;border-bottom:1px solid #cad4df;text-align:left}}
th{{background:#e6eef6}}td,p{{overflow-wrap:anywhere;white-space:pre-wrap}}tr{{break-inside:avoid}}
</style></head><body><h1>{title}</h1>"#
    )
    .unwrap();
}

fn html_row(out: &mut String, header: bool, fields: &[&str]) {
    let tag = if header { "th" } else { "td" };
    out.push_str("<tr>");
    for field in fields {
        let escaped = Zeroizing::new(escape_html(field));
        write!(out, "<{tag}>{}</{tag}>", escaped.as_str()).unwrap();
    }
    out.push_str("</tr>");
}

fn audit_status(status: AuditStatus, tr: bool) -> &'static str {
    use AuditStatus::*;
    let (en, turkish) = match status {
        HealthyStandard => ("Healthy", "Sağlam"),
        HealthyReedSolomon => ("Healthy (RS)", "Sağlam (RS)"),
        DegradedRepairable => ("Repairable", "Onarılabilir"),
        Repaired => ("Repaired", "Onarıldı"),
        OpaqueOrStealth => ("Opaque or Stealth", "Belirsiz veya Stealth"),
        MissingSplitPart => ("Missing part", "Eksik parça"),
        Corrupt => ("Corrupt", "Bozuk"),
        InterruptedSplitJournal => ("Interrupted split", "Kesintiye uğramış bölme"),
        LeftoverPlaintext => ("Leftover plaintext", "Kalmış açık veri"),
        LeftoverEncrypted => ("Leftover encrypted copy", "Kalmış şifreli kopya"),
        RepairFailed => ("Repair failed", "Onarım başarısız"),
        IoError => ("I/O error", "G/Ç hatası"),
    };
    if tr {
        turkish
    } else {
        en
    }
}

pub fn render_audit_report(
    report: &AuditReport,
    format: ReportFormat,
    language: AppLanguage,
) -> Result<Zeroizing<String>, StorageError> {
    let tr = language == AppLanguage::Tr;
    let mut out = Zeroizing::new(String::new());
    match format {
        ReportFormat::Json => return Ok(Zeroizing::new(serde_json::to_string_pretty(report)?)),
        ReportFormat::Csv => csv_row(
            &mut out,
            &[
                "path",
                "status",
                "file_size",
                "split_parts",
                "version",
                "has_reed_solomon",
                "rs_repaired_bytes",
                "header_repaired",
                "sha256_only",
                "sha256",
                "message",
            ],
        ),
        ReportFormat::Html => {
            html_start(
                &mut out,
                tr,
                if tr { "Kasa denetimi" } else { "Vault audit" },
            );
            let (count, skipped) = if tr {
                ("Taranan", "Atlanan sembolik bağlantılar")
            } else {
                ("Scanned", "Skipped symlinks")
            };
            write!(
                out,
                "<p>{count}: {} · {skipped}: {}</p><table>",
                report.scanned_count, report.skipped_symlinks
            )
            .unwrap();
            html_row(
                &mut out,
                true,
                if tr {
                    &["Yol", "Durum", "Bayt", "SHA-256", "Açıklama"]
                } else {
                    &["Path", "Status", "Bytes", "SHA-256", "Message"]
                },
            );
        }
    }
    for e in &report.entries {
        let path = e.path.to_string_lossy();
        let hash = e.sha256.as_deref().unwrap_or_default();
        if format == ReportFormat::Csv {
            csv_row(
                &mut out,
                &[
                    &path,
                    audit_status(e.status, false),
                    &e.file_size.to_string(),
                    &e.split_parts.map(|n| n.to_string()).unwrap_or_default(),
                    &e.version.to_string(),
                    &e.has_reed_solomon.to_string(),
                    &e.rs_repaired_bytes.to_string(),
                    &e.header_repaired.to_string(),
                    &e.sha256_only.to_string(),
                    hash,
                    &e.message,
                ],
            );
        } else {
            html_row(
                &mut out,
                false,
                &[
                    &path,
                    audit_status(e.status, tr),
                    &e.file_size.to_string(),
                    hash,
                    &e.message,
                ],
            );
        }
    }
    if format == ReportFormat::Html {
        out.push_str("</table></body></html>");
    }
    Ok(out)
}

pub fn render_diff_report(
    diff: &VaultDiff,
    ctx: &DiffExportContext,
    format: ReportFormat,
) -> Result<Zeroizing<String>, StorageError> {
    let tr = ctx.language == AppLanguage::Tr;
    let mut out = Zeroizing::new(String::new());
    let time = ctx.generated_at_utc.as_deref().unwrap_or_default();
    match format {
        ReportFormat::Json => {
            #[derive(Serialize)]
            struct Report<'a> {
                label_a: &'a str,
                label_b: &'a str,
                ignore_mtime: bool,
                generated_at_utc: Option<&'a str>,
                #[serde(flatten)]
                diff: &'a VaultDiff,
            }
            return Ok(Zeroizing::new(serde_json::to_string_pretty(&Report {
                label_a: &ctx.label_a,
                label_b: &ctx.label_b,
                ignore_mtime: ctx.ignore_mtime,
                generated_at_utc: ctx.generated_at_utc.as_deref(),
                diff,
            })?));
        }
        ReportFormat::Csv => csv_row(
            &mut out,
            &[
                "status",
                "path",
                "size_a",
                "size_b",
                "modified_unix_a",
                "modified_unix_b",
                "label_a",
                "label_b",
                "ignore_mtime",
                "generated_at_utc",
            ],
        ),
        ReportFormat::Html => {
            html_start(
                &mut out,
                tr,
                if tr {
                    "Kasa karşılaştırması"
                } else {
                    "Vault comparison"
                },
            );
            let mode = match (tr, ctx.ignore_mtime) {
                (true, true) => "Yol ve boyut",
                (true, false) => "Yol, boyut ve değişiklik zamanı",
                (false, true) => "Path and size",
                (false, false) => "Path, size and modification time",
            };
            let a = Zeroizing::new(escape_html(&ctx.label_a));
            let b = Zeroizing::new(escape_html(&ctx.label_b));
            write!(
                out,
                "<p>A: {}<br>B: {}<br>{mode}<br>{}</p><table>",
                a.as_str(),
                b.as_str(),
                escape_html(time)
            )
            .unwrap();
            html_row(
                &mut out,
                true,
                if tr {
                    &[
                        "Durum",
                        "Yol",
                        "Bayt A",
                        "Bayt B",
                        "Zaman A (Unix)",
                        "Zaman B (Unix)",
                    ]
                } else {
                    &[
                        "Status",
                        "Path",
                        "Bytes A",
                        "Bytes B",
                        "Time A (Unix)",
                        "Time B (Unix)",
                    ]
                },
            );
        }
    }
    let mut row =
        |en: &str, turkish: &str, a: Option<&FileManifestEntry>, b: Option<&FileManifestEntry>| {
            let path = b
                .or(a)
                .expect("a diff row has at least one side")
                .path
                .as_str();
            let size = |entry: Option<&FileManifestEntry>| {
                entry.map(|e| e.size.to_string()).unwrap_or_default()
            };
            let mtime = |entry: Option<&FileManifestEntry>| {
                entry
                    .map(|e| e.modified_unix.to_string())
                    .unwrap_or_default()
            };
            // Unchanged entries store only B. Ignored timestamps may differ.
            let time_a = if ctx.ignore_mtime && a == b {
                String::new()
            } else {
                mtime(a)
            };
            let fields = [
                if tr && format == ReportFormat::Html {
                    turkish
                } else {
                    en
                },
                path,
                &size(a),
                &size(b),
                &time_a,
                &mtime(b),
                &ctx.label_a,
                &ctx.label_b,
                &ctx.ignore_mtime.to_string(),
                time,
            ];
            if format == ReportFormat::Csv {
                csv_row(&mut out, &fields);
            } else {
                html_row(&mut out, false, &fields[..6]);
            }
        };
    for e in &diff.added {
        row("Added", "Eklenen", None, Some(e));
    }
    for e in &diff.removed {
        row("Removed", "Silinen", Some(e), None);
    }
    for e in &diff.changed {
        row("Changed", "Değişen", Some(&e.before), Some(&e.after));
    }
    for e in &diff.unchanged {
        row("Unchanged", "Değişmeyen", Some(e), Some(e));
    }
    if format == ReportFormat::Html {
        out.push_str("</table></body></html>");
    }
    Ok(out)
}

fn save(
    path: &Path,
    render: impl FnOnce() -> Result<Zeroizing<String>, StorageError>,
) -> Result<(), StorageError> {
    if path.as_os_str().is_empty() || path.file_name().is_none() || path.is_dir() {
        return Err(StorageError::InvalidInput(
            "report requires a file path".into(),
        ));
    }
    let text = render()?;
    atomic_write_private(path, |writer| {
        // Write once to the fresh file without copying private paths into the buffer.
        writer.get_mut().write_all(text.as_bytes())?;
        Ok(())
    })
}

pub fn write_audit_report(
    path: &Path,
    report: &AuditReport,
    format: ReportFormat,
    language: AppLanguage,
) -> Result<(), StorageError> {
    save(path, || render_audit_report(report, format, language))
}

pub fn write_diff_report(
    path: &Path,
    diff: &VaultDiff,
    ctx: &DiffExportContext,
    format: ReportFormat,
) -> Result<(), StorageError> {
    save(path, || render_diff_report(diff, ctx, format))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::AuditEntry;
    use ReportFormat::*;

    #[test]
    fn csv_escapes_quotes_newlines_and_formulas() {
        for value in [
            "=CMD()",
            "+1+1",
            "-2",
            "@SUM",
            "\t=1",
            "\rvalue",
            "  =2",
            " \tdata",
            "\n -2",
            "\x0b@SUM",
            "\u{feff}=CMD()",
            "\u{00a0}=HYPERLINK()",
            "\x01=1+1",
            "\u{feff}\u{2002}\x01@SUM",
        ] {
            let mut line = String::new();
            csv_row(&mut line, &[value, "a,\"b\"\r\nc"]);
            assert_eq!(line, format!("\"'{value}\",\"a,\"\"b\"\"\r\nc\"\r\n"));
        }
    }

    #[test]
    fn invalid_paths_fail_before_rendering_or_staging() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("nonexistent");
        for path in [Path::new(""), dir.path(), &missing.join("..")] {
            assert!(matches!(
                save(path, || panic!("unexpected render")),
                Err(StorageError::InvalidInput(_))
            ));
        }
        assert_eq!(dir.path().read_dir().unwrap().count(), 0);
    }

    #[test]
    fn writers_publish_rendered_reports_privately() {
        let dir = tempfile::tempdir().unwrap();
        let report = AuditReport::default();
        let diff = VaultDiff::default();
        let ctx = DiffExportContext {
            label_a: "A".into(),
            label_b: "B".into(),
            ignore_mtime: false,
            generated_at_utc: None,
            language: AppLanguage::En,
        };
        for format in [Json, Csv, Html] {
            let path = dir.path().join("report").with_extension(format.extension());
            write_audit_report(&path, &report, format, ctx.language).unwrap();
            assert_eq!(
                std::fs::read(&path).unwrap(),
                render_audit_report(&report, format, ctx.language)
                    .unwrap()
                    .as_bytes()
            );
            write_diff_report(&path, &diff, &ctx, format).unwrap();
            assert_eq!(
                std::fs::read(&path).unwrap(),
                render_diff_report(&diff, &ctx, format).unwrap().as_bytes()
            );
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                assert_eq!(path.metadata().unwrap().permissions().mode() & 0o777, 0o600);
            }
        }
    }

    #[test]
    fn reports_preserve_json_and_escape_display_fields() {
        let path = "=CMD()<script>";
        let audit = AuditReport {
            scanned_count: 1,
            entries: vec![AuditEntry {
                path: path.into(),
                status: AuditStatus::Corrupt,
                split_parts: None,
                file_size: 12,
                version: 5,
                has_reed_solomon: false,
                rs_repaired_bytes: 0,
                header_repaired: false,
                sha256_only: false,
                sha256: None,
                message: "<script>".into(),
            }],
            ..Default::default()
        };
        let entry = FileManifestEntry {
            path: path.into(),
            size: 12,
            modified_unix: 42,
        };
        let diff = VaultDiff {
            added: vec![entry.clone()],
            removed: vec![entry.clone()],
            changed: vec![rpm_core::ChangedEntry {
                before: entry.clone(),
                after: FileManifestEntry {
                    size: 14,
                    ..entry.clone()
                },
            }],
            unchanged: vec![entry],
        };
        for language in [AppLanguage::En, AppLanguage::Tr] {
            let ctx = DiffExportContext {
                label_a: "@SUM".into(),
                label_b: "<script>".into(),
                ignore_mtime: true,
                generated_at_utc: Some("<script>".into()),
                language,
            };
            let a = |format| render_audit_report(&audit, format, language).unwrap();
            let d = |format| render_diff_report(&diff, &ctx, format).unwrap();
            let parse = |s: &str| serde_json::from_str::<serde_json::Value>(s).unwrap();
            assert_eq!(parse(&a(Json))["entries"][0]["path"], path);
            assert_eq!(parse(&d(Json))["added"][0]["path"], path);
            assert_eq!(parse(&d(Json))["label_a"], "@SUM");
            assert!(d(Csv).contains("\"'@SUM\""));
            assert!(d(Csv).contains("\"12\",\"12\",\"\",\"42\""));
            for csv in [a(Csv), d(Csv)] {
                assert!(csv.contains("\"'=CMD()"));
            }
            for html in [a(Html), d(Html)] {
                assert!(html.contains("default-src 'none'; style-src 'unsafe-inline';"));
                assert!(!html.contains("<script>"));
                assert!(html.contains("&lt;script&gt;"));
            }
            assert!(a(Html).contains(if language == AppLanguage::Tr {
                "Bozuk"
            } else {
                "Corrupt"
            }));
            assert!(d(Html).contains(if language == AppLanguage::Tr {
                "Değişen"
            } else {
                "Changed"
            }));
        }
    }
}
