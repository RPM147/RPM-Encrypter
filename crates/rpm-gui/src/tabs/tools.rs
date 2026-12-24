//! The Tools page: the generators and everything that needs no open vault.

use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::{mpsc, Arc};

use eframe::egui;
use rpm_storage::config::AppLanguage;
use rpm_storage::ReportFormat;
use zeroize::{Zeroize, Zeroizing};

use crate::i18n::Strings;
use crate::icons::Icon;
use crate::state::{AppState, DiffTargetKind, SplitSizeError, SplitSizePreset, WorkerUpdate};
use crate::worker::VaultDiffTarget;
use crate::{theme, worker};

fn format_size(bytes: u64) -> String {
    if bytes >= 1024 * 1024 {
        format!("{:.2} MiB", (bytes as f64) / (1024.0 * 1024.0))
    } else if bytes >= 1024 {
        format!("{:.1} KiB", (bytes as f64) / 1024.0)
    } else {
        format!("{bytes} B")
    }
}

#[allow(clippy::too_many_arguments)]
fn diff_vault_side_ui(
    ui: &mut egui::Ui,
    id_salt: &'static str,
    folder: bool,
    vault_label: &str,
    vault_path: &mut String,
    keyfile: &mut Option<PathBuf>,
    use_recovery: &mut bool,
    password: &mut String,
    show_password: &mut bool,
    recovery_phrase: &mut String,
    s: &'static Strings,
) {
    ui.push_id(id_salt, |ui| {
        theme::dropzone_frame(ui.visuals()).show(ui, |ui| {
            let inner = ui.available_width().floor().max(0.0);
            ui.set_min_width(inner);
            ui.set_max_width(inner);

            let row_h = theme::form_control_height(ui);
            let field_w = theme::form_field_width(
                inner,
                0.0,
                theme::FORM_MAX_FIELD_WIDTH,
                ui.spacing().item_spacing.x,
            );

            ui.strong(vault_label);
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                if folder {
                    ui.push_id("folder", |ui| {
                        folder_input(ui, id_salt, vault_path, field_w, row_h, s)
                    });
                } else {
                    theme::form_text_edit(ui, id_salt, vault_path, field_w, row_h, false);
                    if theme::form_action_button(ui, id_salt, Icon::Folder, s.btn_browse, row_h)
                        .clicked()
                    {
                        if let Some(p) = rfd::FileDialog::new()
                            .add_filter("RPM Vault", &["vault", "001"])
                            .add_filter("All Files", &["*"])
                            .pick_file()
                        {
                            *vault_path = p.display().to_string();
                        }
                    }
                }
            });
            if folder {
                return;
            }

            ui.add_space(4.0);
            theme::check(ui, use_recovery, s.chk_unlock_rec);
            if *use_recovery {
                ui.weak(s.lbl_rec_phrase);
                let rec_resp = ui.add(
                    egui::TextEdit::multiline(recovery_phrase)
                        .desired_width(f32::INFINITY)
                        .desired_rows(2)
                        .font(egui::TextStyle::Monospace),
                );
                theme::clear_text_edit_undoer(ui.ctx(), rec_resp.id);
            } else {
                ui.add_space(2.0);
                ui.weak(s.lbl_password);
                ui.horizontal(|ui| {
                    theme::form_secret_edit(ui, id_salt, password, field_w, row_h, !*show_password);
                    theme::reveal_button(ui, id_salt, show_password, s, row_h);
                });

                ui.add_space(4.0);
                theme::keyfile_row(
                    ui,
                    s.lbl_keyfile_opt,
                    true,
                    s.btn_select_keyfile,
                    s.btn_clear,
                    keyfile,
                );
            }
        });
    });
}

fn folder_input(
    ui: &mut egui::Ui,
    group: &'static str,
    path: &mut String,
    w: f32,
    h: f32,
    s: &Strings,
) {
    let response = theme::form_text_edit(ui, group, path, w, h, false);
    theme::clear_text_edit_undoer(ui.ctx(), response.id);
    if theme::form_action_button(ui, group, Icon::Folder, s.btn_browse, h)
        .on_hover_text(s.browse_folder)
        .clicked()
    {
        if let Some(dir) = rfd::FileDialog::new().pick_folder() {
            path.zeroize();
            *path = dir.display().to_string();
        }
    }
}

fn report_export_bar(
    ui: &mut egui::Ui,
    state: &AppState,
    name: &str,
) -> Option<(PathBuf, ReportFormat)> {
    let s = state.strings();
    ui.weak(s.report_hint);
    ui.horizontal_wrapped(|ui| {
        for format in [ReportFormat::Json, ReportFormat::Csv, ReportFormat::Html] {
            let ext = format.extension();
            let label = ext.to_ascii_uppercase();
            let button = egui::Button::new(match state.config.language {
                AppLanguage::Tr => format!("{label} {}", s.export_report),
                AppLanguage::En => format!("{} {label}", s.export_report),
            });
            if ui.add_enabled(!state.busy, button).clicked() {
                return rfd::FileDialog::new()
                    .add_filter(&label, &[ext])
                    .set_file_name(format!("{name}.{ext}"))
                    .save_file()
                    .map(|path| (path, format));
            }
        }
        None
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

fn audit_card(
    ui: &mut egui::Ui,
    ctx: &egui::Context,
    state: &mut AppState,
    tx: &mpsc::Sender<WorkerUpdate>,
    cancel: &Arc<AtomicBool>,
) {
    let s = state.strings();
    let mut open = state.audit.open;
    theme::expander(ui, "tool_audit", &mut open, s.audit_heading, "", |ui| {
        ui.weak(s.audit_note);
        ui.add_enabled_ui(!state.busy, |ui| {
            let form = theme::FormLayout::with_action_button(
                ui,
                ui.available_width(),
                &[s.audit_dir],
                120.0,
                theme::FORM_MAX_FIELD_WIDTH,
            );
            form.row(ui, s.audit_dir, |ui| {
                folder_input(
                    ui,
                    "inspect_audit",
                    &mut state.audit.target_dir,
                    form.field_w,
                    form.row_h,
                    s,
                )
            });
            ui.horizontal_wrapped(|ui| {
                theme::check(ui, &mut state.audit.recursive, s.audit_recursive);
                theme::check(ui, &mut state.audit.include_all_files, s.audit_all);
            });
            ui.horizontal_wrapped(|ui| {
                let scan = ui
                    .add(theme::primary_button(s.audit_scan, ui.visuals()))
                    .clicked();
                let repair = ui.add(theme::secondary_button(s.audit_repair)).clicked();
                if scan || repair {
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
                        auto_repair: repair,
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
            });
        });
        if let Some(status) = &state.audit.status {
            if state.audit.status_is_error {
                ui.colored_label(ui.visuals().error_fg_color, status);
            } else {
                ui.label(status);
            }
        }
        let mut recover = None;
        if let Some(report) = &state.audit.report {
            recover = audit_results(ui, report, state.busy, state.config.language);
            if let Some((path, format)) = report_export_bar(ui, state, "audit") {
                let result =
                    rpm_storage::write_audit_report(&path, report, format, state.config.language);
                report_status(state, result);
            }
        }
        if let Some(journal) = recover {
            let (scope, job_cancel) = state.begin_transfer_job(s.status_split_recovering, cancel);
            worker::spawn_split_recover_scoped(
                ctx.clone(),
                tx.clone(),
                job_cancel,
                scope,
                journal,
                state.config.language,
            );
        }
    });
    state.audit.open = open;
}

/// Returns the journal whose recovery button was clicked.
fn audit_results(
    ui: &mut egui::Ui,
    r: &rpm_storage::AuditReport,
    busy: bool,
    lang: AppLanguage,
) -> Option<PathBuf> {
    let mut recover = None;
    use rpm_storage::AuditStatus::*;
    ui.label(crate::i18n::audit_summary(r, lang));
    let h = ui.text_style_height(&egui::TextStyle::Body).max(22.0);
    egui::ScrollArea::vertical()
        .id_salt("audit_results")
        .max_height(240.0)
        .auto_shrink([false, true])
        .show_rows(ui, h, r.entries.len(), |ui, rows| {
            for i in rows {
                let e = &r.entries[i];
                ui.push_id(i, |ui| {
                    ui.allocate_ui_with_layout(
                        egui::vec2(ui.available_width(), h),
                        egui::Layout::left_to_right(egui::Align::Center),
                        |ui| {
                            let color = match e.status {
                                HealthyStandard | HealthyReedSolomon | Repaired => {
                                    theme::semantic_ok(ui.visuals())
                                }
                                DegradedRepairable | OpaqueOrStealth | LeftoverEncrypted => {
                                    ui.visuals().warn_fg_color
                                }
                                _ => ui.visuals().error_fg_color,
                            };
                            let badge = crate::i18n::audit_badge(e.status, lang);
                            let w = (ui.available_width() * 0.42).min(135.0);
                            ui.add_sized(
                                [w, h],
                                egui::Label::new(egui::RichText::new(badge).strong().color(color))
                                    .truncate(),
                            )
                            .on_hover_text(crate::i18n::audit_detail(e, lang));
                            if e.status == InterruptedSplitJournal
                                && ui
                                    .add_enabled(
                                        !busy,
                                        egui::Button::new(
                                            crate::i18n::strings(lang).btn_split_recover,
                                        ),
                                    )
                                    .clicked()
                            {
                                recover = Some(e.path.clone());
                            }
                            let name = e.path.file_name().unwrap_or_default().to_string_lossy();
                            let detail = if e.rs_repaired_bytes > 0 {
                                format!("RS {} B", e.rs_repaired_bytes)
                            } else {
                                format_size(e.file_size)
                            };
                            ui.add(egui::Label::new(format!("{detail} · {name}")).truncate())
                                .on_hover_text(format!(
                                    "{}\n{}\n{}",
                                    e.path.display(),
                                    crate::i18n::audit_detail(e, lang),
                                    e.sha256.as_deref().unwrap_or_default()
                                ));
                        },
                    );
                });
            }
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

fn diff_card(
    ui: &mut egui::Ui,
    ctx: &egui::Context,
    state: &mut AppState,
    tx: &mpsc::Sender<WorkerUpdate>,
    cancel: &Arc<AtomicBool>,
) {
    let s = state.strings();
    let mut open = state.diff.open;
    theme::expander(ui, "tool_diff", &mut open, s.diff_heading, "", |ui| {
        ui.weak(s.diff_subtitle);
        ui.add_space(6.0);

        ui.add_enabled_ui(!state.busy, |ui| {
            let mut kind = state.diff.target_b_kind;
            theme::controls_row(ui, |ui| {
                ui.label(s.diff_target_b);
                ui.selectable_value(&mut kind, DiffTargetKind::Vault, s.diff_vault);
                ui.selectable_value(&mut kind, DiffTargetKind::LocalFolder, s.diff_folder);
            });
            if kind != state.diff.target_b_kind {
                state.diff.set_target_b_kind(kind);
            }
            theme::check(ui, &mut state.diff.ignore_mtime, s.ignore_mtime);
            if kind == DiffTargetKind::LocalFolder {
                theme::check(ui, &mut state.diff.respect_rpmignore, s.enc_respect_ignore);
            }
        });
        let folder = state.diff.target_b_kind == DiffTargetKind::LocalFolder;
        let diff_w = ui.available_width().floor();
        if diff_w >= 760.0 {
            let gap = 16.0_f32;
            let col_w = ((diff_w - gap) * 0.5).floor();
            let orig_spacing_x = ui.spacing().item_spacing.x;
            ui.horizontal_top(|ui| {
                ui.spacing_mut().item_spacing.x = gap;
                ui.allocate_ui_with_layout(
                    egui::vec2(col_w, 0.0),
                    egui::Layout::top_down(egui::Align::Min),
                    |ui| {
                        ui.spacing_mut().item_spacing.x = orig_spacing_x;
                        ui.set_width(col_w);
                        ui.set_max_width(col_w);
                        diff_vault_side_ui(
                            ui,
                            "diff_vault_a",
                            false,
                            s.lbl_vault_a,
                            &mut state.diff.vault_a_path,
                            &mut state.diff.keyfile_a,
                            &mut state.diff.use_recovery_a,
                            &mut state.diff.password_a,
                            &mut state.diff.show_password_a,
                            &mut state.diff.recovery_phrase_a,
                            s,
                        );
                    },
                );
                ui.allocate_ui_with_layout(
                    egui::vec2(col_w, 0.0),
                    egui::Layout::top_down(egui::Align::Min),
                    |ui| {
                        ui.spacing_mut().item_spacing.x = orig_spacing_x;
                        ui.set_width(col_w);
                        ui.set_max_width(col_w);
                        diff_vault_side_ui(
                            ui,
                            "diff_vault_b",
                            folder,
                            if folder { s.folder_b } else { s.lbl_vault_b },
                            if folder {
                                &mut state.diff.folder_b
                            } else {
                                &mut state.diff.vault_b_path
                            },
                            &mut state.diff.keyfile_b,
                            &mut state.diff.use_recovery_b,
                            &mut state.diff.password_b,
                            &mut state.diff.show_password_b,
                            &mut state.diff.recovery_phrase_b,
                            s,
                        );
                    },
                );
            });
        } else {
            diff_vault_side_ui(
                ui,
                "diff_vault_a",
                false,
                s.lbl_vault_a,
                &mut state.diff.vault_a_path,
                &mut state.diff.keyfile_a,
                &mut state.diff.use_recovery_a,
                &mut state.diff.password_a,
                &mut state.diff.show_password_a,
                &mut state.diff.recovery_phrase_a,
                s,
            );
            ui.add_space(6.0);
            ui.separator();
            ui.add_space(6.0);
            diff_vault_side_ui(
                ui,
                "diff_vault_b",
                folder,
                if folder { s.folder_b } else { s.lbl_vault_b },
                if folder {
                    &mut state.diff.folder_b
                } else {
                    &mut state.diff.vault_b_path
                },
                &mut state.diff.keyfile_b,
                &mut state.diff.use_recovery_b,
                &mut state.diff.password_b,
                &mut state.diff.show_password_b,
                &mut state.diff.recovery_phrase_b,
                s,
            );
        }

        ui.add_space(8.0);
        if ui
            .add_enabled(
                !state.busy,
                theme::primary_button(s.btn_compare_vaults, ui.visuals()),
            )
            .clicked()
        {
            let path_a = PathBuf::from(state.diff.vault_a_path.trim());
            let path_b = PathBuf::from(if folder {
                state.diff.folder_b.trim()
            } else {
                state.diff.vault_b_path.trim()
            });
            let valid_b = if folder {
                rpm_storage::is_real_directory(&path_b)
            } else {
                path_b.is_file()
            };
            if !path_a.is_file() || !valid_b {
                state.set_status(
                    if folder && !valid_b {
                        s.audit_invalid
                    } else {
                        s.err_diff_select_vaults
                    },
                    true,
                );
            } else {
                let use_recovery_a = state.diff.use_recovery_a;
                let use_recovery_b = state.diff.use_recovery_b;
                let missing_a = if use_recovery_a {
                    is_secret_missing(&state.diff.recovery_phrase_a, true)
                } else {
                    is_secret_missing(&state.diff.password_a, false)
                };
                let missing_b = if use_recovery_b {
                    is_secret_missing(&state.diff.recovery_phrase_b, true)
                } else {
                    is_secret_missing(&state.diff.password_b, false)
                };

                if missing_a || (!folder && missing_b) {
                    state.set_status(s.err_diff_enter_creds, true);
                } else {
                    let sec_a = Zeroizing::new(if use_recovery_a {
                        std::mem::take(&mut state.diff.recovery_phrase_a)
                    } else {
                        std::mem::take(&mut state.diff.password_a)
                    });
                    let sec_b = Zeroizing::new(if use_recovery_b {
                        std::mem::take(&mut state.diff.recovery_phrase_b)
                    } else {
                        std::mem::take(&mut state.diff.password_b)
                    });
                    state.clear_diff_secrets();

                    let target_a = VaultDiffTarget {
                        path: path_a,
                        use_recovery: use_recovery_a,
                        secret: sec_a,
                        keyfile: (!use_recovery_a)
                            .then(|| state.diff.keyfile_a.clone())
                            .flatten(),
                    };
                    let target_b = if folder {
                        worker::DiffTargetB::LocalFolder {
                            path: path_b,
                            respect_rpmignore: state.diff.respect_rpmignore,
                        }
                    } else {
                        worker::DiffTargetB::Vault(VaultDiffTarget {
                            path: path_b,
                            use_recovery: use_recovery_b,
                            secret: sec_b,
                            keyfile: (!use_recovery_b)
                                .then(|| state.diff.keyfile_b.clone())
                                .flatten(),
                        })
                    };

                    state.diff.clear();
                    let (scope, job_cancel) =
                        state.begin_busy_job(s.status_comparing_vaults, cancel);
                    worker::spawn_vault_diff_scoped_with_options(
                        ctx.clone(),
                        tx.clone(),
                        job_cancel,
                        Some(scope),
                        target_a,
                        target_b,
                        state.diff.ignore_mtime,
                        usize::from(state.config.pipeline_threads),
                        Default::default(),
                        state.config.language,
                    );
                }
            }
        }

        ui.add_space(8.0);
        if let Some(data) = &state.diff.last_diff {
            if let Some((path, format)) = report_export_bar(ui, state, "diff") {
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
        egui::ScrollArea::vertical()
            .id_salt("inspect_diff_results")
            .auto_shrink([false, true])
            .max_height(210.0)
            .show(ui, |ui| {
                let mut view = state.diff.results.as_str();
                ui.add(
                    egui::TextEdit::multiline(&mut view)
                        .desired_width(f32::INFINITY)
                        .desired_rows(10)
                        .font(egui::TextStyle::Monospace),
                );
            });
    });
    state.diff.open = open;
}

fn split_card(
    ui: &mut egui::Ui,
    ctx: &egui::Context,
    state: &mut AppState,
    tx: &mpsc::Sender<WorkerUpdate>,
    cancel: &Arc<AtomicBool>,
) {
    let s = state.strings();
    let mut open = state.split_join.open;
    theme::expander(
        ui,
        "tool_split",
        &mut open,
        s.split_tool_heading,
        "",
        |ui| {
            ui.weak(s.split_tool_subtitle);
            ui.add_space(6.0);

            let sj_form = theme::FormLayout::with_action_button(
                ui,
                ui.available_width(),
                &[
                    s.lbl_split_source,
                    s.lbl_split_part_size,
                    s.lbl_output_folder,
                    s.lbl_join_part,
                    s.lbl_join_output,
                ],
                150.0,
                theme::FORM_MAX_FIELD_WIDTH,
            );

            sj_form.row(ui, s.lbl_split_source, |ui| {
                theme::form_text_edit(
                    ui,
                    "inspect_split_join",
                    &mut state.split_join.split_source_path,
                    sj_form.field_w,
                    sj_form.row_h,
                    false,
                );
                if theme::form_action_button(
                    ui,
                    "inspect_split_join",
                    Icon::Folder,
                    s.btn_browse,
                    sj_form.row_h,
                )
                .clicked()
                {
                    if let Some(p) = rfd::FileDialog::new()
                        .add_filter("RPM Vault", &["vault"])
                        .add_filter("All Files", &["*"])
                        .pick_file()
                    {
                        state.split_join.split_source_path = p.display().to_string();
                    }
                }
            });

            sj_form.row(ui, s.lbl_split_part_size, |ui| {
                ui.horizontal_wrapped(|ui| {
                    egui::ComboBox::from_id_salt("tool_split_preset")
                        .icon(theme::combo_arrow)
                        .selected_text(state.split_join.split_preset.localized_label(s))
                        .show_ui(ui, |ui| {
                            for preset in SplitSizePreset::STANDALONE_ALL {
                                ui.selectable_value(
                                    &mut state.split_join.split_preset,
                                    preset,
                                    preset.localized_label(s),
                                );
                            }
                        });
                    if state.split_join.split_preset == SplitSizePreset::Custom {
                        let resp = ui.add(theme::styled_singleline_edit(
                            &mut state.split_join.split_custom_mb,
                            80.0,
                            sj_form.row_h,
                        ));
                        #[cfg(test)]
                        theme::record_form_metric("inline_inputs", false, resp.rect);
                        let _ = resp;
                        ui.label("MiB");
                    }
                });
            });

            sj_form.row(ui, s.lbl_output_folder, |ui| {
                theme::form_text_edit(
                    ui,
                    "inspect_split_join",
                    &mut state.split_join.split_output_dir,
                    sj_form.field_w,
                    sj_form.row_h,
                    false,
                );
                if theme::form_action_button(
                    ui,
                    "inspect_split_join",
                    Icon::Folder,
                    s.btn_browse,
                    sj_form.row_h,
                )
                .clicked()
                {
                    if let Some(dir) = rfd::FileDialog::new().pick_folder() {
                        state.split_join.split_output_dir = dir.display().to_string();
                    }
                }
            });
            ui.add_space(4.0);
            if ui
                .add_enabled(!state.busy, egui::Button::new(s.btn_split_now))
                .clicked()
            {
                let src = PathBuf::from(state.split_join.split_source_path.trim());
                if !src.is_file() {
                    state.set_status(s.err_split_select_vault, true);
                } else {
                    let part_res = state
                        .split_join
                        .split_preset
                        .resolve_bytes(&state.split_join.split_custom_mb);
                    let out_dir_res = {
                        let trimmed = state.split_join.split_output_dir.trim();
                        if trimmed.is_empty() {
                            Ok(None)
                        } else {
                            let d = PathBuf::from(trimmed);
                            if d.is_dir() {
                                Ok(Some(d))
                            } else {
                                Err(s.err_invalid_out_dir)
                            }
                        }
                    };
                    match (part_res, out_dir_res) {
                        (Ok(Some(part_bytes)), Ok(out_dir)) => {
                            let (scope, job_cancel) =
                                state.begin_transfer_job(s.status_splitting, cancel);
                            worker::spawn_split_vault_scoped(
                                ctx.clone(),
                                tx.clone(),
                                job_cancel,
                                Some(scope),
                                src,
                                out_dir,
                                part_bytes,
                                state.config.language,
                            );
                        }
                        (Ok(None) | Err(SplitSizeError::InvalidCustomValue), _) => {
                            state.set_status(s.err_split_invalid_mb, true);
                        }
                        (Err(SplitSizeError::OutOfRange), _) => {
                            state.set_status(s.err_split_out_of_range, true);
                        }
                        (Err(SplitSizeError::TooManyParts), _) => {
                            state.set_status(s.err_split_too_many_parts, true);
                        }
                        (_, Err(msg)) => {
                            state.set_status(msg, true);
                        }
                    }
                }
            }

            ui.add_space(8.0);
            ui.separator();
            ui.add_space(8.0);

            sj_form.row(ui, s.lbl_join_part, |ui| {
                theme::form_text_edit(
                    ui,
                    "inspect_split_join",
                    &mut state.split_join.join_part_path,
                    sj_form.field_w,
                    sj_form.row_h,
                    false,
                );
                if theme::form_action_button(
                    ui,
                    "inspect_split_join",
                    Icon::Folder,
                    s.btn_browse,
                    sj_form.row_h,
                )
                .clicked()
                {
                    if let Some(p) = rfd::FileDialog::new()
                        .add_filter("Split Vault Part (.001)", &["001"])
                        .add_filter("All Files", &["*"])
                        .pick_file()
                    {
                        state.split_join.join_part_path = p.display().to_string();
                    }
                }
            });

            sj_form.row(ui, s.lbl_join_output, |ui| {
                theme::form_text_edit(
                    ui,
                    "inspect_split_join",
                    &mut state.split_join.join_output_path,
                    sj_form.field_w,
                    sj_form.row_h,
                    false,
                );
                if theme::form_action_button(
                    ui,
                    "inspect_split_join",
                    Icon::Folder,
                    s.btn_browse,
                    sj_form.row_h,
                )
                .clicked()
                {
                    if let Some(p) = rfd::FileDialog::new()
                        .add_filter("RPM Vault", &["vault"])
                        .add_filter("All Files", &["*"])
                        .save_file()
                    {
                        state.split_join.join_output_path = p.display().to_string();
                        state.split_join.join_overwrite = Some(p);
                    }
                }
            });
            ui.add_space(4.0);
            if ui
                .add_enabled(!state.busy, egui::Button::new(s.btn_join_now))
                .clicked()
            {
                let part = PathBuf::from(state.split_join.join_part_path.trim());
                if !part.is_file() {
                    state.set_status(s.err_join_select_part, true);
                } else {
                    let (out_opt, overwrite) = match join_target(&mut state.split_join) {
                        Ok(target) => target,
                        Err(path) => {
                            state.set_status(
                                format!("{} {}", s.err_join_exists, path.display()),
                                true,
                            );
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
                        out_opt,
                        overwrite,
                        state.config.language,
                    );
                }
            }
        },
    );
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
    super::password::ui(ui, ctx, state);
    ui.add_space(GAP);
    super::shamir::section(ui, state);
    ui.add_space(GAP);
    diff_card(ui, ctx, state, tx, cancel);
    ui.add_space(GAP);
    audit_card(ui, ctx, state, tx, cancel);
    ui.add_space(GAP);
    split_card(ui, ctx, state, tx, cancel);
}

#[cfg(test)]
mod tests {
    use super::{is_secret_missing, join_target};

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
