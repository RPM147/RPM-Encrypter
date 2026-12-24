//! The Tools page: the generators and everything that needs no open vault.

use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::{mpsc, Arc};

use eframe::egui::{self, vec2};
use rpm_storage::ReportFormat;
use zeroize::Zeroizing;

use crate::i18n::Strings;
use crate::icons::Icon;
use crate::progress::format_bytes;
use crate::state::{
    AppState, DiffFields, DiffTargetKind, SplitJoinFields, SplitSizeError, SplitSizePreset,
    WorkerUpdate,
};
use crate::worker::{DiffTargetB, VaultDiffTarget};
use crate::{theme, worker};

type Channel<'a> = (&'a mpsc::Sender<WorkerUpdate>, &'a Arc<AtomicBool>);

/// Menu that saves a report. Returns the chosen file and its format.
fn report_menu(
    ui: &mut egui::Ui,
    busy: bool,
    name: &str,
    s: &'static Strings,
) -> Option<(PathBuf, ReportFormat)> {
    let mut chosen = None;
    let button = ui
        .add_enabled_ui(!busy, |ui| {
            theme::menu_button(ui, s.export_report, s.export_report)
        })
        .inner;
    egui::Popup::menu(&button)
        .align(egui::RectAlign::BOTTOM_END)
        .gap(6.0)
        .width(160.0)
        .show(|ui| {
            for format in [ReportFormat::Html, ReportFormat::Csv, ReportFormat::Json] {
                let label = format.extension().to_ascii_uppercase();
                if theme::menu_item(ui, false, &label, None).0 {
                    chosen = Some(format);
                    ui.close();
                }
            }
        });
    let format = chosen?;
    let ext = format.extension();
    rfd::FileDialog::new()
        .add_filter(ext.to_ascii_uppercase(), &[ext])
        .set_file_name(format!("{name}.{ext}"))
        .save_file()
        .map(|path| (path, format))
}

/// Line above a result: what it says on the left, the menu for the report on the right.
fn result_head(
    ui: &mut egui::Ui,
    busy: bool,
    (text, full_text): (&str, &str),
    name: &str,
    s: &'static Strings,
) -> Option<(PathBuf, ReportFormat)> {
    let row = vec2(ui.available_width(), theme::form_control_height(ui));
    let layout = egui::Layout::right_to_left(egui::Align::Center);
    ui.allocate_ui_with_layout(row, layout, |ui| {
        let chosen = report_menu(ui, busy, name, s);
        theme::help(ui, s.report_hint);
        ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
            ui.add(egui::Label::new(text).truncate())
                .on_hover_text(full_text);
        });
        chosen
    })
    .inner
}

fn report_status(state: &mut AppState, result: Result<(), rpm_storage::StorageError>) {
    let s = state.strings();
    match result {
        Ok(()) => state.set_status(s.report_saved, false),
        Err(e) => state.set_status(format!("{}: {e}", s.report_failed), true),
    }
}

fn audit_form(ui: &mut egui::Ui, state: &mut AppState, s: &'static Strings) -> (bool, bool) {
    let a = &mut state.audit;
    let label = theme::PathLabel {
        name: s.audit_dir,
        help: Some(s.audit_note),
        link: None,
        hint: "",
    };
    theme::path_field(ui, "tool_audit", label, &mut a.target_dir, s, || {
        rfd::FileDialog::new().pick_folder()
    });
    theme::columns(
        ui,
        a,
        |ui, a| theme::switch_row(ui, &mut a.recursive, s.audit_recursive, None),
        |ui, a| {
            let help = Some(s.audit_all_help);
            theme::switch_row(ui, &mut a.include_all_files, s.audit_all, help)
        },
    );
    theme::action_row(ui, "", |ui| {
        let main = theme::primary_button(s.audit_scan, ui.visuals());
        let scan = super::tool_main(ui, !state.busy, main);
        let repair = theme::secondary_button(s.audit_repair);
        (scan, ui.add_enabled(!state.busy, repair).clicked())
    })
}

fn start_audit(
    ctx: &egui::Context,
    state: &mut AppState,
    (tx, cancel): Channel<'_>,
    auto_repair: bool,
) {
    let s = state.strings();
    let dir = PathBuf::from(state.audit.target_dir.trim());
    state.audit.report = None;
    state.audit.status = None;
    state.audit.status_is_error = false;
    if !rpm_storage::is_real_directory(&dir) {
        state.audit.status = Some(s.audit_invalid.into());
        state.audit.status_is_error = true;
        return;
    }
    let opts = rpm_storage::AuditOptions {
        recursive: state.audit.recursive,
        include_all_files: state.audit.include_all_files,
        auto_repair,
        threads: state.config.pipeline_threads.into(),
    };
    let (scope, job_cancel) = state.begin_transfer_job(s.audit_running, cancel);
    worker::spawn_audit_scoped(
        tx.clone(),
        ctx.clone(),
        Some(scope),
        vec![dir],
        opts,
        state.config.language,
        job_cancel,
    );
}

fn audit_card(
    ui: &mut egui::Ui,
    ctx: &egui::Context,
    state: &mut AppState,
    (tx, cancel): Channel<'_>,
) {
    let s = state.strings();
    let mut open = state.audit.open;
    let about = s.audit_about;
    theme::expander(ui, "tool_audit", &mut open, s.audit_heading, about, |ui| {
        let (scan, repair) = audit_form(ui, state, s);
        if scan || repair {
            start_audit(ctx, state, (tx, cancel), repair);
        }
        // The list below and the message at the bottom say the usual two already.
        let status = state.audit.status.as_deref().filter(|status| {
            state.audit.report.is_none() || ![s.audit_done, s.audit_issues].contains(status)
        });
        if let Some(status) = status {
            let color = if state.audit.status_is_error {
                theme::semantic_err(ui.visuals())
            } else {
                theme::palette(ui.visuals()).text
            };
            ui.add(egui::Label::new(egui::RichText::new(status).color(color)).wrap());
        }
        let Some(report) = &state.audit.report else {
            return;
        };
        ui.separator();
        let lang = state.config.language;
        let summary = crate::i18n::audit_summary(report, lang);
        let save = result_head(ui, state.busy, (&summary, &summary), "audit", s);
        let recover = audit_results(ui, report, state.busy, lang);
        if let Some((path, format)) = save {
            let result = rpm_storage::write_audit_report(&path, report, format, lang);
            report_status(state, result);
        }
        if let Some(journal) = recover {
            let (scope, job_cancel) = state.begin_transfer_job(s.status_split_recovering, cancel);
            worker::spawn_split_recover_scoped(
                ctx.clone(),
                tx.clone(),
                job_cancel,
                scope,
                journal,
                lang,
            );
        }
    });
    state.audit.open = open;
}

/// Returns the journal whose recovery button was clicked.
fn audit_results(
    ui: &mut egui::Ui,
    report: &rpm_storage::AuditReport,
    busy: bool,
    lang: rpm_storage::config::AppLanguage,
) -> Option<PathBuf> {
    use rpm_storage::AuditStatus::*;
    const ROW: f32 = 32.0;
    let mut recover = None;
    theme::dropzone_frame(ui.visuals()).show(ui, |ui| {
        ui.set_width(ui.available_width().floor());
        ui.spacing_mut().item_spacing.y = 0.0;
        egui::ScrollArea::vertical()
            .id_salt("audit_results")
            .max_height(ROW * 8.5)
            .min_scrolled_height(ROW * 8.5)
            .auto_shrink([false, true])
            .show_rows(ui, ROW, report.entries.len(), |ui, rows| {
                for i in rows {
                    let e = &report.entries[i];
                    let color = match e.status {
                        HealthyStandard | HealthyReedSolomon | Repaired => {
                            theme::semantic_ok(ui.visuals())
                        }
                        DegradedRepairable | OpaqueOrStealth | LeftoverEncrypted => {
                            theme::semantic_warn(ui.visuals())
                        }
                        _ => theme::semantic_err(ui.visuals()),
                    };
                    let detail = crate::i18n::audit_detail(e, lang);
                    let badge = crate::i18n::audit_badge(e.status, lang);
                    let badge = egui::RichText::new(badge).color(color);
                    let name = e.path.file_name().unwrap_or_default().to_string_lossy();
                    let hash = e.sha256.as_deref().unwrap_or_default();
                    let tip = format!("{}\n{detail}\n{hash}", e.path.display());
                    let size = if e.rs_repaired_bytes > 0 {
                        format!("RS {} B", e.rs_repaired_bytes)
                    } else {
                        format_bytes(e.file_size)
                    };
                    let row = vec2(ui.available_width(), ROW);
                    let layout = egui::Layout::right_to_left(egui::Align::Center);
                    ui.push_id(i, |ui| {
                        ui.allocate_ui_with_layout(row, layout, |ui| {
                            if e.status == InterruptedSplitJournal {
                                let text = crate::i18n::strings(lang).btn_split_recover;
                                let button = egui::Button::new(text);
                                if ui.add_enabled(!busy, button).clicked() {
                                    recover = Some(e.path.clone());
                                }
                            }
                            ui.weak(size);
                            ui.with_layout(
                                egui::Layout::left_to_right(egui::Align::Center),
                                |ui| {
                                    ui.add(theme::IconMark::new(Icon::Vault).color(color));
                                    let width = (ui.available_width() * 0.45).min(190.0);
                                    let layout = egui::Layout::left_to_right(egui::Align::Center);
                                    ui.allocate_ui_with_layout(vec2(width, ROW), layout, |ui| {
                                        ui.set_width(width);
                                        ui.add(egui::Label::new(badge).truncate())
                                            .on_hover_text(&detail);
                                    });
                                    ui.add(egui::Label::new(name.as_ref()).truncate())
                                        .on_hover_text(&tip);
                                },
                            );
                        });
                    });
                }
            });
    });
    recover
}

/// Overwriting needs a confirmation for this exact path. It is used up by one run, and
/// typing another path does not carry it over.
fn join_target(
    fields: &mut crate::state::SplitJoinFields,
) -> Result<(Option<PathBuf>, bool), PathBuf> {
    let confirmed = fields.join_overwrite.take();
    let text = fields.join_output_path.trim();
    if text.is_empty() {
        return Ok((None, false));
    }
    let path = PathBuf::from(text);
    let overwrite = confirmed.as_ref() == Some(&path);
    if path.is_file() && !overwrite {
        return Err(path);
    }
    Ok((Some(path), overwrite))
}

pub(crate) fn is_secret_missing(secret: &str, use_recovery: bool) -> bool {
    if use_recovery {
        secret.trim().is_empty()
    } else {
        secret.is_empty()
    }
}

/// One side of the comparison.
struct Side<'a> {
    path_group: &'static str,
    group: &'static str,
    name: &'a str,
    /// Text of the link that changes the kind of the side.
    link: Option<&'a str>,
    path: &'a mut String,
    password: &'a mut String,
    shown: &'a mut bool,
    keyfile: &'a mut Option<PathBuf>,
    use_words: &'a mut bool,
    words: &'a mut String,
    focus: &'a mut bool,
}

/// Returns whether the link was clicked.
fn vault_side(ui: &mut egui::Ui, side: Side<'_>, s: &'static Strings) -> bool {
    let label = theme::PathLabel {
        name: side.name,
        help: None,
        link: side.link,
        hint: "",
    };
    let (_, other) = theme::path_field(ui, side.path_group, label, side.path, s, super::pick_vault);
    ui.push_id(side.group, |ui| {
        let unlock = super::Unlock {
            group: side.group,
            name: s.lbl_password,
            password: side.password,
            shown: side.shown,
            keyfile: side.keyfile,
            words: Some((side.use_words, side.words)),
            focus: side.focus,
        };
        unlock.show(ui, s);
    });
    other
}

fn side_b(ui: &mut egui::Ui, d: &mut DiffFields, s: &'static Strings) {
    let other = if d.target_b_kind == DiffTargetKind::LocalFolder {
        let label = theme::PathLabel {
            name: s.folder_b,
            help: None,
            link: Some(s.diff_use_vault),
            hint: "",
        };
        let folder = &mut d.folder_b;
        let (_, other) = theme::path_field(ui, "diff_path_b", label, folder, s, || {
            rfd::FileDialog::new().pick_folder()
        });
        theme::switch_row(ui, &mut d.respect_rpmignore, s.enc_respect_ignore, None);
        other.then_some(DiffTargetKind::Vault)
    } else {
        let side = Side {
            path_group: "diff_path_b",
            group: "diff_vault_b",
            name: s.lbl_vault_b,
            link: Some(s.diff_use_folder),
            path: &mut d.vault_b_path,
            password: &mut d.password_b,
            shown: &mut d.show_password_b,
            keyfile: &mut d.keyfile_b,
            use_words: &mut d.use_recovery_b,
            words: &mut d.recovery_phrase_b,
            focus: &mut d.focus_b,
        };
        vault_side(ui, side, s).then_some(DiffTargetKind::LocalFolder)
    };
    if let Some(kind) = other {
        d.set_target_b_kind(kind);
    }
}

/// Take both sides if they are complete. Their secrets are gone from the form afterwards.
fn take_diff_request(state: &mut AppState) -> Result<(VaultDiffTarget, DiffTargetB), &'static str> {
    let s = state.strings();
    let d = &mut state.diff;
    let folder = d.target_b_kind == DiffTargetKind::LocalFolder;
    let path_a = PathBuf::from(d.vault_a_path.trim());
    let path_b = PathBuf::from(if folder {
        d.folder_b.trim()
    } else {
        d.vault_b_path.trim()
    });
    if folder && !rpm_storage::is_real_directory(&path_b) {
        return Err(s.audit_invalid);
    }
    if !path_a.is_file() || (!folder && !path_b.is_file()) {
        return Err(s.err_diff_select_vaults);
    }
    let missing = |use_words: bool, words: &str, password: &str| {
        is_secret_missing(if use_words { words } else { password }, use_words)
    };
    d.focus_a = missing(d.use_recovery_a, &d.recovery_phrase_a, &d.password_a);
    d.focus_b =
        !d.focus_a && !folder && missing(d.use_recovery_b, &d.recovery_phrase_b, &d.password_b);
    if d.focus_a || d.focus_b {
        return Err(s.err_diff_enter_creds);
    }
    let target = |path, use_recovery, words: &mut String, password: &mut String, keyfile| {
        let secret = std::mem::take(if use_recovery { words } else { password });
        VaultDiffTarget {
            path,
            use_recovery,
            secret: Zeroizing::new(secret),
            keyfile: if use_recovery { None } else { keyfile },
        }
    };
    let a = target(
        path_a,
        d.use_recovery_a,
        &mut d.recovery_phrase_a,
        &mut d.password_a,
        d.keyfile_a.clone(),
    );
    let b = if folder {
        DiffTargetB::LocalFolder {
            path: path_b,
            respect_rpmignore: d.respect_rpmignore,
        }
    } else {
        DiffTargetB::Vault(target(
            path_b,
            d.use_recovery_b,
            &mut d.recovery_phrase_b,
            &mut d.password_b,
            d.keyfile_b.clone(),
        ))
    };
    state.clear_diff_secrets();
    state.diff.clear();
    Ok((a, b))
}

fn start_diff(ctx: &egui::Context, state: &mut AppState, (tx, cancel): Channel<'_>) {
    let (a, b) = match take_diff_request(state) {
        Ok(sides) => sides,
        Err(err) => {
            state.set_status(err, true);
            return;
        }
    };
    let status = state.strings().status_comparing_vaults;
    let (scope, job_cancel) = state.begin_busy_job(status, cancel);
    worker::spawn_vault_diff_scoped_with_options(
        ctx.clone(),
        tx.clone(),
        job_cancel,
        Some(scope),
        a,
        b,
        state.diff.ignore_mtime,
        usize::from(state.config.pipeline_threads),
        Default::default(),
        state.config.language,
    );
}

fn diff_results(ui: &mut egui::Ui, state: &mut AppState, s: &'static Strings) {
    ui.separator();
    if let Some(data) = &state.diff.last_diff {
        let name = |path: &str| match std::path::Path::new(path).file_name() {
            Some(name) => name.to_string_lossy().into_owned(),
            None => path.to_owned(),
        };
        let text = format!("{}  →  {}", name(&data.label_a), name(&data.label_b));
        let full = format!("{}\n{}", data.label_a, data.label_b);
        if let Some((path, format)) = result_head(ui, state.busy, (&text, &full), "diff", s) {
            let context = rpm_storage::DiffExportContext {
                label_a: data.label_a.clone(),
                label_b: data.label_b.clone(),
                ignore_mtime: data.ignore_mtime,
                generated_at_utc: std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .ok()
                    .map(|t| rpm_storage::packager::format_unix_rfc3339(t.as_secs())),
                language: state.config.language,
            };
            let result = rpm_storage::write_diff_report(&path, &data.diff, &context, format);
            report_status(state, result);
        }
    }
    theme::dropzone_frame(ui.visuals()).show(ui, |ui| {
        ui.set_width(ui.available_width().floor());
        egui::ScrollArea::vertical()
            .id_salt("diff_results")
            .auto_shrink([false, true])
            .max_height(260.0)
            .min_scrolled_height(260.0)
            .show(ui, |ui| theme::mono_text(ui, &state.diff.results));
    });
}

fn diff_card(ui: &mut egui::Ui, ctx: &egui::Context, state: &mut AppState, channel: Channel<'_>) {
    let s = state.strings();
    let mut open = state.diff.open;
    let about = s.diff_about;
    theme::expander(ui, "tool_diff", &mut open, s.diff_heading, about, |ui| {
        theme::columns(
            ui,
            &mut state.diff,
            |ui, d| {
                let side = Side {
                    path_group: "diff_path_a",
                    group: "diff_vault_a",
                    name: s.lbl_vault_a,
                    link: None,
                    path: &mut d.vault_a_path,
                    password: &mut d.password_a,
                    shown: &mut d.show_password_a,
                    keyfile: &mut d.keyfile_a,
                    use_words: &mut d.use_recovery_a,
                    words: &mut d.recovery_phrase_a,
                    focus: &mut d.focus_a,
                };
                vault_side(ui, side, s);
            },
            |ui, d| side_b(ui, d, s),
        );
        theme::switch_row(ui, &mut state.diff.ignore_mtime, s.ignore_mtime, None);
        let note = egui::RichText::new(s.diff_subtitle).weak();
        let start = theme::action_row(ui, note, |ui| {
            let main = theme::primary_button(s.btn_compare_vaults, ui.visuals());
            super::tool_main(ui, !state.busy, main)
        });
        if start {
            start_diff(ctx, state, channel);
        }
        if !state.diff.results.is_empty() {
            diff_results(ui, state, s);
        }
    });
    state.diff.open = open;
}

fn split_form(ui: &mut egui::Ui, f: &mut SplitJoinFields, s: &'static Strings) {
    const GROUP: &str = "tool_split";
    let label = theme::PathLabel {
        name: s.lbl_split_source,
        help: None,
        link: None,
        hint: "",
    };
    let source = &mut f.split_source_path;
    theme::path_field(ui, GROUP, label, source, s, super::pick_vault);
    theme::columns(
        ui,
        f,
        |ui, f| {
            theme::named_field(ui, s.lbl_split_part_size, None, |ui, _| {
                theme::controls_row(ui, |ui| {
                    egui::ComboBox::from_id_salt("tool_split_preset")
                        .icon(theme::combo_arrow)
                        .selected_text(f.split_preset.localized_label(s))
                        .show_ui(ui, |ui| {
                            for preset in SplitSizePreset::STANDALONE_ALL {
                                let label = preset.localized_label(s);
                                ui.selectable_value(&mut f.split_preset, preset, label);
                            }
                        });
                    if f.split_preset == SplitSizePreset::Custom {
                        let row_h = theme::form_control_height(ui);
                        let size = &mut f.split_custom_mb;
                        let _edit = ui.add(theme::styled_singleline_edit(size, 80.0, row_h));
                        #[cfg(test)]
                        theme::record_form_metric("inline_inputs", false, _edit.rect);
                        ui.label("MiB");
                    }
                });
            });
        },
        |ui, f| {
            let folder = &mut f.split_output_dir;
            let (name, hint) = (s.opt_save_to, s.hint_own_folder);
            theme::folder_field(ui, "tool_split_to", name, hint, folder, s);
        },
    );
}

fn start_split(ctx: &egui::Context, state: &mut AppState, (tx, cancel): Channel<'_>) {
    let s = state.strings();
    let f = &state.split_join;
    let source = PathBuf::from(f.split_source_path.trim());
    let folder = f.split_output_dir.trim();
    let folder = (!folder.is_empty()).then(|| PathBuf::from(folder));
    let size = f.split_preset.resolve_bytes(&f.split_custom_mb);
    let part_bytes = match size {
        _ if !source.is_file() => Err(s.err_split_select_vault),
        Ok(None) | Err(SplitSizeError::InvalidCustomValue) => Err(s.err_split_invalid_mb),
        Err(SplitSizeError::OutOfRange) => Err(s.err_split_out_of_range),
        Err(SplitSizeError::TooManyParts) => Err(s.err_split_too_many_parts),
        Ok(Some(_)) if folder.as_ref().is_some_and(|dir| !dir.is_dir()) => {
            Err(s.err_invalid_out_dir)
        }
        Ok(Some(bytes)) => Ok(bytes),
    };
    let part_bytes = match part_bytes {
        Ok(bytes) => bytes,
        Err(err) => {
            state.set_status(err, true);
            return;
        }
    };
    let (scope, job_cancel) = state.begin_transfer_job(s.status_splitting, cancel);
    worker::spawn_split_vault_scoped(
        ctx.clone(),
        tx.clone(),
        job_cancel,
        Some(scope),
        source,
        folder,
        part_bytes,
        state.config.language,
    );
}

fn join_form(ui: &mut egui::Ui, f: &mut SplitJoinFields, s: &'static Strings) {
    const GROUP: &str = "tool_split";
    let label = theme::PathLabel {
        name: s.lbl_join_part,
        help: None,
        link: None,
        hint: "",
    };
    theme::path_field(ui, GROUP, label, &mut f.join_part_path, s, || {
        rfd::FileDialog::new()
            .add_filter("RPM Vault (.001)", &["001"])
            .add_filter("All Files", &["*"])
            .pick_file()
    });
    let label = theme::PathLabel {
        name: s.lbl_join_output,
        help: None,
        link: None,
        hint: s.join_output_hint,
    };
    let mut confirmed = None;
    theme::path_field(ui, GROUP, label, &mut f.join_output_path, s, || {
        confirmed = rfd::FileDialog::new()
            .add_filter("RPM Vault", &["vault"])
            .add_filter("All Files", &["*"])
            .save_file();
        confirmed.clone()
    });
    // The dialog asked before it returned the path of an existing file.
    if confirmed.is_some() {
        f.join_overwrite = confirmed;
    }
}

fn start_join(ctx: &egui::Context, state: &mut AppState, (tx, cancel): Channel<'_>) {
    let s = state.strings();
    let part = PathBuf::from(state.split_join.join_part_path.trim());
    if !part.is_file() {
        state.set_status(s.err_join_select_part, true);
        return;
    }
    let (output, overwrite) = match join_target(&mut state.split_join) {
        Ok(target) => target,
        Err(path) => {
            state.set_status(format!("{} {}", s.err_join_exists, path.display()), true);
            return;
        }
    };
    let (scope, job_cancel) = state.begin_transfer_job(s.status_joining, cancel);
    worker::spawn_join_vault_scoped(
        ctx.clone(),
        tx.clone(),
        job_cancel,
        Some(scope),
        part,
        output,
        overwrite,
        state.config.language,
    );
}

fn split_card(ui: &mut egui::Ui, ctx: &egui::Context, state: &mut AppState, channel: Channel<'_>) {
    let s = state.strings();
    let mut open = state.split_join.open;
    let title = s.split_tool_heading;
    theme::expander(ui, "tool_split", &mut open, title, s.split_about, |ui| {
        let f = &mut state.split_join;
        ui.horizontal(|ui| {
            let modes = [(false, s.split_mode_split), (true, s.split_mode_join)];
            theme::choices(ui, &mut f.joining, &modes);
        });
        let joining = f.joining;
        let text = if joining {
            join_form(ui, f, s);
            s.btn_join_now
        } else {
            split_form(ui, f, s);
            s.btn_split_now
        };
        let start = theme::action_row(ui, "", |ui| {
            let main = theme::primary_button(text, ui.visuals());
            super::tool_main(ui, !state.busy, main)
        });
        match (start, joining) {
            (true, false) => start_split(ctx, state, channel),
            (true, true) => start_join(ctx, state, channel),
            _ => {}
        }
    });
    state.split_join.open = open;
}

pub fn ui(
    ui: &mut egui::Ui,
    ctx: &egui::Context,
    state: &mut AppState,
    tx: &mpsc::Sender<WorkerUpdate>,
    cancel: &Arc<AtomicBool>,
) {
    const GAP: f32 = 12.0;
    theme::page_header(ui, state.strings().sec_tools);
    theme::section_card(ui, |ui| super::password::generator(ui, ctx, state));
    ui.add_space(GAP);
    super::password::keyfile(ui, state);
    ui.add_space(GAP);
    super::shamir::section(ui, state);
    ui.add_space(GAP);
    diff_card(ui, ctx, state, (tx, cancel));
    ui.add_space(GAP);
    audit_card(ui, ctx, state, (tx, cancel));
    ui.add_space(GAP);
    split_card(ui, ctx, state, (tx, cancel));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tabs::test_page::Page;

    fn page() -> Page {
        let state = AppState::from_config(Default::default(), None);
        Page::new(state, |ui, ctx, state, channel| {
            super::ui(ui, ctx, state, channel.0, channel.1)
        })
    }

    #[test]
    fn a_missing_secret_of_the_comparison_gets_the_cursor() {
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path().join("a.vault");
        std::fs::write(&vault, b"x").unwrap();
        let mut page = page();
        let s = page.state.strings();
        page.state.diff.open = true;
        page.click(s.btn_compare_vaults);
        assert_eq!(page.state.status, s.err_diff_select_vaults);

        page.state.diff.vault_a_path = vault.display().to_string();
        page.state.diff.vault_b_path = vault.display().to_string();
        for (a, b) in [("", ""), ("pw", ""), ("", "pw")] {
            page.state.diff.password_a = a.into();
            page.state.diff.password_b = b.into();
            page.click(s.btn_compare_vaults);
            assert_eq!(page.state.status, s.err_diff_enter_creds);
            page.settle();
            page.frame(vec![eframe::egui::Event::Text("Z".into())]);
            let d = &page.state.diff;
            let want = if a.is_empty() { ("Z", b) } else { (a, "Z") };
            assert_eq!((d.password_a.as_str(), d.password_b.as_str()), want);
            assert!(!page.state.busy);
        }

        // A folder needs no password. The other kind forgets the secret of side B.
        page.click(s.diff_use_folder);
        assert!(page.state.diff.password_b.is_empty());
        page.state.diff.folder_b = vault.display().to_string();
        page.click(s.btn_compare_vaults);
        assert_eq!(page.state.status, s.audit_invalid);
        page.state.diff.folder_b = dir.path().display().to_string();
        page.click(s.btn_compare_vaults);
        assert!(page.state.busy && page.state.diff.password_a.is_empty());
        page.click(s.diff_use_vault);
        assert_eq!(page.state.diff.target_b_kind, DiffTargetKind::Vault);
    }

    #[test]
    fn the_folder_check_says_only_what_happened() {
        let mut page = page();
        let s = page.state.strings();
        page.state.audit.open = true;
        page.state.audit.target_dir = "no/such/folder".into();
        page.click(s.audit_scan);
        assert!(page.shows(s.audit_invalid) && !page.state.busy);
        page.state.audit.report = Some(rpm_storage::AuditReport {
            scanned_count: 3,
            corrupt_count: 1,
            ..Default::default()
        });
        for (status, shown) in [(s.audit_issues, false), (s.audit_skipped_only, true)] {
            page.state.audit.status = Some(status.into());
            assert_eq!(page.shows(status), shown);
        }
        assert!(page.shows("Taranan 3  ·  Bozuk 1"));
    }

    #[test]
    fn a_result_offers_its_report_in_every_format() {
        let mut page = page();
        let s = page.state.strings();
        page.state.audit.open = true;
        page.state.diff.open = true;
        assert!(!page.shows(s.export_report));
        page.state.audit.report = Some(Default::default());
        assert!(!page.shows("CSV"));
        page.click(s.export_report);
        for format in ["HTML", "CSV", "JSON"] {
            assert!(page.shows(format), "{format}");
        }
    }

    #[test]
    fn splitting_and_joining_show_only_their_own_fields() {
        let mut page = page();
        let s = page.state.strings();
        page.state.split_join.open = true;
        assert!(page.shows(s.lbl_split_part_size) && !page.shows(s.btn_join_now));
        page.click(s.btn_split_now);
        assert_eq!(page.state.status, s.err_split_select_vault);
        page.click(s.split_mode_join);
        assert!(page.shows(s.lbl_join_part) && !page.shows(s.btn_split_now));
        page.click(s.btn_join_now);
        assert_eq!(page.state.status, s.err_join_select_part);
        assert!(!page.state.busy);
    }

    #[test]
    fn join_overwrites_only_the_exact_path_confirmed_in_the_save_dialog() {
        let dir = tempfile::tempdir().unwrap();
        let old = dir.path().join("old.vault");
        let other = dir.path().join("other.vault");
        std::fs::write(&old, b"old").unwrap();
        std::fs::write(&other, b"other").unwrap();
        let mut fields = crate::state::SplitJoinFields::default();
        assert_eq!(join_target(&mut fields), Ok((None, false)));

        fields.join_output_path = old.display().to_string();
        assert_eq!(join_target(&mut fields), Err(old.clone()));

        fields.join_overwrite = Some(old.clone());
        assert_eq!(join_target(&mut fields), Ok((Some(old.clone()), true)));
        // One confirmation covers one run.
        assert_eq!(join_target(&mut fields), Err(old.clone()));

        fields.join_overwrite = Some(old);
        fields.join_output_path = other.display().to_string();
        assert_eq!(join_target(&mut fields), Err(other));

        let fresh = dir.path().join("fresh.vault");
        fields.join_output_path = fresh.display().to_string();
        assert_eq!(join_target(&mut fields), Ok((Some(fresh), false)));
    }

    #[test]
    fn secret_missing_check_allows_whitespace_password_but_rejects_whitespace_recovery() {
        assert!(is_secret_missing("", false));
        assert!(!is_secret_missing("   ", false));
        assert!(!is_secret_missing("pw", false));
        assert!(is_secret_missing("", true));
        assert!(is_secret_missing("   \t\n ", true));
        assert!(!is_secret_missing("abandon", true));
    }
}
