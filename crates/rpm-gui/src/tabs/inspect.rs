//! What is inside a vault: check it without a password, list its files, preview, extract and
//! change them.

use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::{mpsc, Arc};

use eframe::egui::{self, accesskit::Role, vec2, Sense, WidgetInfo};
use rpm_core::FileManifestEntry;
use rpm_storage::config::AppLanguage;
use rpm_storage::DEFAULT_PREVIEW_MAX_BYTES;
use zeroize::{Zeroize, Zeroizing};

use crate::explorer::{
    file_basename, FileCategory, FileCategoryFilter, ManifestViewMode, SizeFilter,
};
use crate::i18n::Strings;
use crate::icons::{self, Icon, IconButton};
use crate::progress::format_bytes;
use crate::queue::QueuedJobKind;
use crate::state::{AppState, InspectFields, WorkerUpdate};
use crate::worker::VaultDiffTarget;
use crate::{theme, worker};

type Channel<'a> = (&'a mpsc::Sender<WorkerUpdate>, &'a Arc<AtomicBool>);

fn category_color(cat: FileCategory, visuals: &egui::Visuals) -> egui::Color32 {
    let dark = visuals.dark_mode;
    match cat {
        FileCategory::Text => {
            if dark {
                egui::Color32::from_rgb(96, 165, 250)
            } else {
                egui::Color32::from_rgb(37, 99, 235)
            }
        }
        FileCategory::Image => {
            if dark {
                egui::Color32::from_rgb(125, 211, 252)
            } else {
                egui::Color32::from_rgb(2, 132, 199)
            }
        }
        FileCategory::Archive => {
            if dark {
                egui::Color32::from_rgb(252, 211, 77)
            } else {
                egui::Color32::from_rgb(180, 83, 9)
            }
        }
        FileCategory::Media => {
            if dark {
                egui::Color32::from_rgb(216, 180, 254)
            } else {
                egui::Color32::from_rgb(126, 34, 206)
            }
        }
        FileCategory::Other => visuals.weak_text_color(),
    }
}

/// Actions that need no password. They run on the chosen vault.
#[derive(Clone, Copy)]
enum VaultAction {
    Check,
    Repair,
}

fn run_action(
    ctx: &egui::Context,
    state: &mut AppState,
    (tx, cancel): Channel<'_>,
    action: VaultAction,
    queue: bool,
) {
    let s = state.strings();
    let path = PathBuf::from(state.inspect.vault_path.trim());
    if !path.is_file() {
        let msg = crate::i18n::missing_vault(&path, state.config.language);
        state.set_status(msg, true);
        return;
    }
    if queue {
        let _ = state.try_enqueue_job(match action {
            VaultAction::Check => QueuedJobKind::IntegrityCheck { path },
            VaultAction::Repair => QueuedJobKind::Repair { path },
        });
        return;
    }
    let status = match action {
        VaultAction::Check => s.status_checking_integrity,
        VaultAction::Repair => s.repair_running,
    };
    let (scope, job_cancel) = state.begin_busy_job(status, cancel);
    let (ctx, tx) = (ctx.clone(), tx.clone());
    let threads = usize::from(state.config.pipeline_threads);
    let lang = state.config.language;
    match action {
        VaultAction::Check => worker::spawn_integrity_check_scoped(
            ctx,
            tx,
            job_cancel,
            Some(scope),
            path,
            threads,
            lang,
        ),
        VaultAction::Repair => {
            worker::spawn_repair_scoped(ctx, tx, path, job_cancel, Some(scope), threads, lang)
        }
    }
}

/// Take what opens the vault. It is gone from the form afterwards.
fn take_unlock(state: &mut AppState, path: PathBuf) -> Option<VaultDiffTarget> {
    let s = state.strings();
    if state.inspect.secret_missing() {
        state.focus_secret = true;
        state.set_status(s.err_enter_pw_or_rec, true);
        return None;
    }
    let use_recovery = state.inspect.use_recovery;
    let secret = Zeroizing::new(std::mem::take(if use_recovery {
        &mut state.inspect.recovery_phrase
    } else {
        &mut state.inspect.password
    }));
    state.clear_inspect_secrets();
    Some(VaultDiffTarget {
        path,
        use_recovery,
        secret,
        keyfile: (!use_recovery)
            .then(|| state.inspect.keyfile.clone())
            .flatten(),
    })
}

fn open_vault(ctx: &egui::Context, state: &mut AppState, (tx, cancel): Channel<'_>) {
    let s = state.strings();
    let path = PathBuf::from(state.inspect.vault_path.trim());
    if !path.is_file() {
        let msg = crate::i18n::missing_vault(&path, state.config.language);
        state.set_status(msg, true);
        return;
    }
    let Some(target) = take_unlock(state, path) else {
        return;
    };
    let (scope, job_cancel) = state.begin_busy_job(s.status_inspecting, cancel);
    worker::spawn_inspect_scoped(
        ctx.clone(),
        tx.clone(),
        job_cancel,
        Some(scope),
        target.path,
        target.use_recovery,
        target.secret,
        target.keyfile,
        usize::from(state.config.pipeline_threads),
        state.config.language,
    );
}

fn preview(ctx: &egui::Context, state: &mut AppState, (tx, cancel): Channel<'_>, path: String) {
    let s = state.strings();
    state.inspect.clear_preview();
    let Some(target) = take_unlock(state, state.inspect.vault()) else {
        return;
    };
    let (gen, scope, preview_cancel) = state.begin_preview_job(s.preview_loading, cancel);
    worker::spawn_preview_scoped(
        ctx.clone(),
        tx.clone(),
        preview_cancel,
        Some(scope),
        gen,
        target,
        path,
        usize::from(state.config.pipeline_threads),
        state.config.language,
    );
}

fn extract(ctx: &egui::Context, state: &mut AppState, (tx, cancel): Channel<'_>) {
    let s = state.strings();
    let vault = state.inspect.vault();
    if !vault.is_file() {
        let msg = crate::i18n::missing_vault(&vault, state.config.language);
        state.set_status(msg, true);
        return;
    }
    let folder = state.inspect.extract_output_dir.trim();
    let folder = (!folder.is_empty()).then(|| PathBuf::from(folder));
    if folder.as_ref().is_some_and(|folder| !folder.is_dir()) {
        state.set_status(s.err_invalid_out_dir, true);
        return;
    }
    let Some(target) = take_unlock(state, vault) else {
        return;
    };
    let mut chosen: Vec<String> = state.inspect.selected_paths.iter().cloned().collect();
    chosen.sort();
    let (scope, job_cancel) = state.begin_transfer_job(s.status_extracting_selected, cancel);
    worker::spawn_selective_extract_scoped(
        ctx.clone(),
        tx.clone(),
        job_cancel,
        Some(scope),
        target.path,
        target.use_recovery,
        target.secret,
        target.keyfile,
        chosen,
        folder,
        usize::from(state.config.pipeline_threads),
        state.config.language,
    );
}

/// Check and the menu with the rarer actions, on the card of the vault.
fn vault_actions(
    ui: &mut egui::Ui,
    busy: bool,
    s: &'static Strings,
) -> Option<(VaultAction, bool)> {
    let mut chosen = None;
    let size = theme::form_control_height(ui);
    let more = IconButton::new(Icon::More, s.btn_more).size(size);
    let more = ui.add(more.framed());
    #[cfg(test)]
    theme::record_form_metric("vault_card", true, more.rect);
    egui::Popup::menu(&more)
        .align(egui::RectAlign::BOTTOM_END)
        .gap(6.0)
        .width(250.0)
        .show(|ui| {
            for (text, action, queue) in [
                (s.btn_queue_check, VaultAction::Check, true),
                (s.btn_repair, VaultAction::Repair, false),
                (s.btn_queue_repair, VaultAction::Repair, true),
            ] {
                let enabled = queue || !busy;
                ui.add_enabled_ui(enabled, |ui| {
                    if theme::menu_item(ui, false, text, None).0 {
                        chosen = Some((action, queue));
                        ui.close();
                    }
                });
            }
        });
    let check = theme::row_button(ui, s.btn_integrity_check);
    let check = ui.add_enabled(!busy, check);
    #[cfg(test)]
    theme::record_form_metric("vault_card", true, check.rect);
    if check.on_hover_text(s.ins_check_help).clicked() {
        chosen = Some((VaultAction::Check, false));
    }
    chosen
}

/// The lines "name : value" of a report as a table. Other lines stay as they are.
fn facts(ui: &mut egui::Ui, text: &str) {
    const MAX_NAME: usize = 24;
    let parse = |line: &str| -> Option<(String, String)> {
        let (name, value) = line.split_once(':')?;
        let (name, value) = (name.trim(), value.strip_prefix(' ')?.trim());
        let short = !name.is_empty() && name.chars().count() <= MAX_NAME;
        (short && !value.is_empty()).then(|| (name.to_owned(), value.to_owned()))
    };
    let name_w = (ui.available_width() * 0.4).min(170.0);
    ui.spacing_mut().item_spacing.y = 5.0;
    for line in text.lines() {
        if line.trim().is_empty() {
            ui.add_space(4.0);
        } else if let Some((name, value)) = parse(line) {
            ui.horizontal_top(|ui| {
                let layout = egui::Layout::left_to_right(egui::Align::Min);
                ui.allocate_ui_with_layout(vec2(name_w, 0.0), layout, |ui| {
                    ui.set_width(name_w);
                    ui.add(egui::Label::new(egui::RichText::new(name).weak()).wrap());
                });
                ui.add(egui::Label::new(value).wrap());
            });
        } else {
            ui.add(egui::Label::new(egui::RichText::new(line).weak()).wrap());
        }
    }
}

fn details(ui: &mut egui::Ui, inspect: &mut InspectFields, s: &'static Strings) {
    // A check from the queue can be about another vault.
    let other = inspect
        .results_vault
        .as_deref()
        .filter(|vault| *vault != Path::new(inspect.vault_path.trim()));
    let title = match other.and_then(Path::file_name) {
        Some(name) => format!("{}: {}", s.ins_details, name.to_string_lossy()),
        None => s.ins_details.to_owned(),
    };
    let mut open = inspect.show_results;
    let header = theme::expander(ui, "ins_details", &mut open, &title, "", |ui| {
        facts(ui, &inspect.results);
    });
    inspect.show_results = open;
    if std::mem::take(&mut inspect.scroll_to_results) {
        header.scroll_to_me(Some(egui::Align::Min));
    }
}

/// Search, filters and the kind of view.
fn filters(ui: &mut egui::Ui, inspect: &mut InspectFields, s: &'static Strings) {
    ui.horizontal_wrapped(|ui| {
        let row_h = theme::form_control_height(ui);
        let width = (ui.available_width() - 390.0).clamp(150.0, 420.0);
        let width = width.min(ui.available_width());
        let edit = theme::styled_singleline_edit(&mut inspect.filter_query, width, row_h);
        let _search = ui.add(edit.hint_text(s.ins_filter_hint));
        #[cfg(test)]
        theme::record_form_metric("inline_inputs", false, _search.rect);
        // Without a filter the list shows its name.
        let kind = match inspect.category_filter {
            FileCategoryFilter::All => s.lbl_filter_type,
            other => other.localized_label(s),
        };
        egui::ComboBox::from_id_salt("ins_category_filter")
            .icon(theme::combo_arrow)
            .selected_text(kind)
            .show_ui(ui, |ui| {
                for cat in FileCategoryFilter::ALL {
                    let label = cat.localized_label(s);
                    ui.selectable_value(&mut inspect.category_filter, cat, label);
                }
            });
        let size = match inspect.size_filter {
            SizeFilter::All => s.lbl_filter_size,
            other => other.localized_label(s),
        };
        egui::ComboBox::from_id_salt("ins_size_filter")
            .icon(theme::combo_arrow)
            .selected_text(size)
            .show_ui(ui, |ui| {
                for size in SizeFilter::ALL {
                    let label = size.localized_label(s);
                    ui.selectable_value(&mut inspect.size_filter, size, label);
                }
            });
        if inspect.has_active_filters() && theme::small_link(ui, s.btn_reset_filters) {
            inspect.reset_filters();
        }
    });
}

/// "2 of 5 files selected (4 MiB)" and what the filters hide.
fn selection_summary(inspect: &InspectFields, lang: AppLanguage) -> String {
    let total = inspect.manifest.len();
    let shown = inspect.explorer.indices.len();
    let selected = inspect.selected_paths.len();
    let bytes = format_bytes(inspect.explorer.selected_bytes);
    let mut text = match (lang, selected) {
        (AppLanguage::Tr, 0) => format!("{total} dosya"),
        (AppLanguage::En, 0) if total == 1 => "1 file".to_owned(),
        (AppLanguage::En, 0) => format!("{total} files"),
        (AppLanguage::Tr, _) => format!("{selected}/{total} dosya seçili ({bytes})"),
        (AppLanguage::En, _) => format!("{selected}/{total} files selected ({bytes})"),
    };
    if shown != total {
        text.push_str(&match lang {
            AppLanguage::Tr => format!("  ·  {shown} dosya gösteriliyor"),
            AppLanguage::En => format!("  ·  {shown} shown"),
        });
    }
    text
}

const ROW: f32 = 32.0;
const FOLD: f32 = 20.0;

/// Arrow that opens and closes a folder of the list.
fn fold_button(ui: &mut egui::Ui, open: bool, name: &str) -> bool {
    let (rect, response) = ui.allocate_exact_size(vec2(FOLD, ROW), Sense::click());
    response.widget_info(|| {
        WidgetInfo::selected(Role::DisclosureTriangle, ui.is_enabled(), open, name)
    });
    let p = theme::palette(ui.visuals());
    let color = if response.hovered() { p.text } else { p.muted };
    let arrow = egui::Rect::from_center_size(rect.center(), egui::Vec2::splat(16.0));
    let turn = if open { 1.0 } else { 0.0 };
    icons::paint_chevron(ui.painter(), arrow, turn, color);
    theme::focus_ring(ui, &response, rect.shrink2(vec2(0.0, 5.0)), 5);
    response.clicked()
}

/// Rest of a row: the icon and the name on the left, `end` on the right.
fn row_text(
    ui: &mut egui::Ui,
    mark: theme::IconMark,
    (name, tip): (&str, &str),
    end: impl FnOnce(&mut egui::Ui),
) {
    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
        end(ui);
        ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
            ui.add(mark);
            ui.add(egui::Label::new(name).truncate()).on_hover_text(tip);
        });
    });
}

fn file_row(
    ui: &mut egui::Ui,
    inspect: &mut InspectFields,
    i: usize,
    busy: bool,
    s: &'static Strings,
) -> Option<String> {
    let InspectFields {
        manifest,
        selected_paths,
        explorer,
        view_mode,
        ..
    } = inspect;
    let entry: &FileManifestEntry = &manifest[i];
    let name = if *view_mode == ManifestViewMode::Flat {
        entry.path.as_str()
    } else {
        file_basename(&entry.path)
    };
    let mut checked = selected_paths.contains(&entry.path);
    if theme::check(ui, &mut checked, "").changed() {
        if checked {
            selected_paths.insert(entry.path.clone());
        } else if let Some(mut path) = selected_paths.take(&entry.path) {
            path.zeroize();
        }
        explorer.selection_dirty = true;
    }
    let mut requested = None;
    let color = category_color(explorer.category(i), ui.visuals());
    let mark = theme::IconMark::new(Icon::File).color(color);
    row_text(ui, mark, (name, &entry.path), |ui| {
        let too_large = entry.size > DEFAULT_PREVIEW_MAX_BYTES as u64;
        let button = IconButton::new(Icon::Eye, s.btn_preview).size(28.0);
        let button = ui.add_enabled(!busy && !too_large, button.icon_size(17.0));
        let clicked = button.clicked();
        if too_large {
            button.on_disabled_hover_text(s.preview_too_large_tip);
        }
        if clicked {
            requested = Some(entry.path.clone());
        }
        ui.weak(format_bytes(entry.size));
    });
    requested
}

fn folder_row(ui: &mut egui::Ui, inspect: &mut InspectFields, i: usize) {
    let (path, count, selected, bytes, open) = inspect.explorer.folder(i, &inspect.manifest);
    let name = file_basename(path);
    let toggle = fold_button(ui, open, name);
    let mut all = selected == count;
    let partly = selected > 0 && selected < count;
    let check = ui.add(theme::Check::new(&mut all, "").indeterminate(partly));
    row_text(ui, theme::IconMark::new(Icon::Folder), (name, path), |ui| {
        ui.add_space(28.0 + ui.spacing().item_spacing.x);
        ui.weak(format!("{count}  ·  {}", format_bytes(bytes)));
    });
    if toggle {
        inspect.explorer.toggle(i);
    }
    if check.changed() {
        let InspectFields {
            explorer,
            manifest,
            selected_paths,
            ..
        } = inspect;
        explorer.select(i, manifest, selected_paths, all);
    }
}

/// Line above the rows: the box for all files, what is selected, and all folders at once.
fn list_head(ui: &mut egui::Ui, inspect: &mut InspectFields, s: &'static Strings, summary: &str) {
    let explorer = &inspect.explorer;
    let shown = explorer.indices.len();
    let mut all = shown > 0 && explorer.shown_selected() == shown;
    let partly = !all && !inspect.selected_paths.is_empty();
    let row = vec2(ui.available_width(), ROW);
    let layout = egui::Layout::right_to_left(egui::Align::Center);
    ui.allocate_ui_with_layout(row, layout, |ui| {
        let tree = inspect.view_mode == ManifestViewMode::Tree;
        if tree && !inspect.has_active_filters() {
            let open = inspect.tree_default_open;
            let text = if open {
                s.btn_collapse_all
            } else {
                s.btn_expand_all
            };
            if theme::small_link(ui, text) {
                if open {
                    inspect.collapse_all_tree();
                } else {
                    inspect.expand_all_tree();
                }
            }
        }
        ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
            let check = theme::Check::new(&mut all, s.btn_select_all).indeterminate(partly);
            if ui.add_enabled(shown > 0 || partly, check).changed() {
                if all {
                    inspect.select_all_filtered();
                } else {
                    inspect.clear_selection();
                }
            }
            ui.add_space(6.0);
            ui.add(egui::Label::new(egui::RichText::new(summary).weak()).truncate());
        });
    });
}

/// Returns the file to preview.
fn file_rows(
    ui: &mut egui::Ui,
    inspect: &mut InspectFields,
    busy: bool,
    s: &'static Strings,
) -> Option<String> {
    const LIST: f32 = ROW * 9.5;
    inspect.refresh_explorer();
    if inspect.explorer.rows.is_empty() {
        ui.weak(s.ins_no_matching_files);
        return None;
    }
    let mut requested = None;
    let tree = inspect.view_mode == ManifestViewMode::Tree;
    let rows = inspect.explorer.rows.len();
    egui::ScrollArea::vertical()
        .id_salt("inspect_manifest_list")
        .auto_shrink([false, true])
        .max_height(LIST)
        // Otherwise the list shrinks to two rows where the window ends.
        .min_scrolled_height(LIST)
        .show_rows(ui, ROW, rows, |ui, range| {
            let width = ui.available_width();
            for pos in range {
                // A click on a folder can shorten the list.
                let Some(row) = inspect.explorer.rows.get(pos).copied() else {
                    break;
                };
                ui.push_id((row.folder, row.index), |ui| {
                    let layout = egui::Layout::left_to_right(egui::Align::Center);
                    ui.allocate_ui_with_layout(vec2(width, ROW), layout, |ui| {
                        ui.set_height(ROW);
                        ui.spacing_mut().item_spacing.x = 8.0;
                        ui.add_space((row.depth as f32 * 18.0).min(width * 0.25));
                        if row.folder {
                            folder_row(ui, inspect, row.index);
                            return;
                        }
                        if tree {
                            ui.add_space(FOLD + ui.spacing().item_spacing.x);
                        }
                        if let Some(path) = file_row(ui, inspect, row.index, busy, s) {
                            requested = Some(path);
                        }
                    });
                });
            }
        });
    requested
}

enum FileAction {
    Preview(String),
    Extract,
    Delete,
}

fn files_card(ui: &mut egui::Ui, state: &mut AppState, s: &'static Strings) -> Option<FileAction> {
    let mut action = None;
    let busy = state.busy;
    let inspect = &mut state.inspect;
    ui.horizontal(|ui| {
        theme::section_title(ui, s.ins_selective_heading);
        theme::help(ui, s.ins_preview_limits_note);
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            // The first one stands on the right.
            let modes = [
                (ManifestViewMode::Flat, s.view_flat),
                (ManifestViewMode::Tree, s.view_tree),
            ];
            theme::choices(ui, &mut inspect.view_mode, &modes);
        });
    });
    ui.add_space(4.0);
    filters(ui, inspect, s);
    inspect.refresh_explorer();
    let summary = selection_summary(inspect, state.config.language);
    ui.add_space(4.0);
    theme::dropzone_frame(ui.visuals()).show(ui, |ui| {
        let inner = ui.available_width().floor().max(0.0);
        ui.set_width(inner);
        ui.spacing_mut().item_spacing.y = 0.0;
        list_head(ui, inspect, s, &summary);
        ui.separator();
        if let Some(path) = file_rows(ui, inspect, busy, s) {
            action = Some(FileAction::Preview(path));
        }
    });
    ui.add_space(6.0);
    let ready = !busy && !inspect.selected_paths.is_empty();
    let folder = &mut inspect.extract_output_dir;
    extract_row(ui, folder, ready, !state.update.open, s).or(action)
}

/// Where the selected files go, and the buttons for them. In a wide window they share one row, so
/// the main button stays near the list.
fn extract_row(
    ui: &mut egui::Ui,
    folder: &mut String,
    ready: bool,
    primary: bool,
    s: &'static Strings,
) -> Option<FileAction> {
    const WIDE: f32 = 640.0;
    const BUTTON: f32 = 40.0;
    const NAME: f32 = 22.0;
    let buttons = |ui: &mut egui::Ui| {
        let main = if primary {
            let main = ui.add_enabled(
                ready,
                theme::primary_button(s.btn_extract_selected, ui.visuals()),
            );
            #[cfg(test)]
            theme::record_form_metric("page_main", true, main.rect);
            main
        } else {
            ui.add_enabled(ready, theme::secondary_button(s.btn_extract_selected))
        };
        let delete = ui.add_enabled(ready, theme::secondary_button(s.upd_send));
        if main.clicked() {
            Some(FileAction::Extract)
        } else {
            delete.clicked().then_some(FileAction::Delete)
        }
    };
    let mut field = |ui: &mut egui::Ui| {
        let hint = s.hint_own_folder;
        theme::folder_field(ui, "inspect_extract", s.opt_save_to, hint, folder, s);
    };
    if ui.available_width() < WIDE {
        field(ui);
        ui.add_space(4.0);
        return theme::action_row(ui, "", buttons);
    }
    // The buttons stand at the bottom, level with the field below its name.
    let height = NAME + (theme::form_control_height(ui) + BUTTON) * 0.5;
    let row = vec2(ui.available_width(), height);
    let layout = egui::Layout::right_to_left(egui::Align::Max);
    ui.allocate_ui_with_layout(row, layout, |ui| {
        // A bottom-aligned layout would also push the texts inside the buttons down.
        let row = vec2(ui.available_width(), BUTTON);
        let layout = egui::Layout::right_to_left(egui::Align::Center);
        let action = ui.allocate_ui_with_layout(row, layout, buttons).inner;
        ui.add_space(8.0);
        ui.with_layout(egui::Layout::top_down(egui::Align::Min), field);
        action
    })
    .inner
}

pub fn ui(
    ui: &mut egui::Ui,
    ctx: &egui::Context,
    state: &mut AppState,
    tx: &mpsc::Sender<WorkerUpdate>,
    cancel: &Arc<AtomicBool>,
) {
    const GAP: f32 = 12.0;
    let s = state.strings();
    if state.inspect.vault_path.trim().is_empty() {
        let buttons = [s.btn_choose_vault];
        if super::empty_state(ui, s.hero_decrypt, false, false, &buttons).is_some() {
            if let Some(vault) = super::pick_vault() {
                state.set_inspect_vault(&vault);
            }
        }
        return;
    }

    let mut action = None;
    let change = super::vault_card(ui, &state.inspect.vault_path, s, |ui| {
        action = vault_actions(ui, state.busy, s);
    });
    if let Some((action, queue)) = action {
        run_action(ctx, state, (tx, cancel), action, queue);
    }
    if change {
        if let Some(vault) = super::pick_vault() {
            state.set_inspect_vault(&vault);
        }
    }

    ui.add_space(GAP);
    let listed = !state.inspect.manifest.is_empty();
    let open = theme::section_card(ui, |ui| {
        let i = &mut state.inspect;
        let unlock = super::Unlock {
            group: "inspect_top",
            name: s.lbl_password,
            password: &mut i.password,
            shown: &mut i.show_password,
            keyfile: &mut i.keyfile,
            words: Some((&mut i.use_recovery, &mut i.recovery_phrase)),
            focus: &mut state.focus_secret,
        };
        unlock.show(ui, s);
        ui.add_space(8.0);
        // The password is forgotten after every use.
        let again = listed && state.inspect.secret_missing();
        let text = if again { s.ins_reenter_creds_hint } else { "" };
        theme::action_row(ui, egui::RichText::new(text).weak(), |ui| {
            if listed || state.update.open {
                let button = theme::secondary_button(s.btn_inspect_meta);
                return ui.add_enabled(!state.busy, button).clicked();
            }
            let main = theme::primary_button(s.btn_inspect_meta, ui.visuals());
            let main = ui.add_enabled(!state.busy, main);
            #[cfg(test)]
            theme::record_form_metric("page_main", true, main.rect);
            main.clicked()
        })
    });
    if open {
        open_vault(ctx, state, (tx, cancel));
    }

    if !state.inspect.manifest.is_empty() {
        ui.add_space(GAP);
        match theme::section_card(ui, |ui| files_card(ui, state, s)) {
            Some(FileAction::Preview(path)) => preview(ctx, state, (tx, cancel), path),
            Some(FileAction::Extract) => extract(ctx, state, (tx, cancel)),
            Some(FileAction::Delete) => super::update::send_selected(state),
            None => {}
        }
    }
    if !state.inspect.results.is_empty() {
        ui.add_space(GAP);
        details(ui, &mut state.inspect, s);
    }
    ui.add_space(GAP);
    super::update::ui(ui, ctx, state, tx, cancel);

    if let Some(preview) = &mut state.inspect.preview {
        if preview.show(ctx, s) {
            state.inspect.clear_preview();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::preview_tests::{isolated_app, run_frame};
    use crate::app::RpmApp;

    fn entry(path: &str) -> FileManifestEntry {
        FileManifestEntry {
            path: path.into(),
            size: 5,
            modified_unix: 0,
        }
    }

    fn opened(app: &mut RpmApp, vault: &str, files: usize) {
        app.state.select_tab(crate::state::Tab::Inspect);
        app.state.set_inspect_vault(Path::new(vault));
        let files = (0..files).map(|i| entry(&format!("{i:03}.txt"))).collect();
        app.state.inspect.set_manifest(vault.into(), files);
    }

    #[test]
    fn another_vault_takes_nothing_over_from_the_last_one() {
        let mut app = isolated_app();
        let state = &mut app.state;
        state.set_inspect_vault(Path::new("a.vault"));
        state
            .inspect
            .set_results("a.vault".into(), "SHA-256: 00".into(), true);
        state.update.remove_paths_text = "all/**".into();
        state.update.output_path = "a-new.vault".into();
        state.update.add_sources = vec!["new.txt".into()];

        // The same vault again keeps what the user prepared.
        state.set_inspect_vault(Path::new("a.vault"));
        assert_eq!(state.update.remove_paths_text, "all/**");
        assert!(!state.inspect.results.is_empty());

        // This is how a vault arrives from the desktop.
        state.add_dropped_paths(vec!["b.vault".into()], Some(crate::state::Tab::Inspect));
        assert_eq!(state.inspect.vault(), Path::new("b.vault"));
        assert!(state.update.remove_paths_text.is_empty());
        assert!(state.update.output_path.is_empty() && state.update.add_sources.is_empty());
        assert!(state.inspect.results.is_empty() && state.inspect.results_vault.is_none());
    }

    #[test]
    fn a_missing_password_puts_the_cursor_into_its_field_and_keeps_the_form() {
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path().join("a.vault");
        std::fs::write(&vault, b"x").unwrap();
        let ctx = egui::Context::default();
        crate::fonts::configure_fonts(&ctx);
        let mut app = isolated_app();
        opened(&mut app, &vault.display().to_string(), 3);
        run_frame(&ctx, &mut app, vec![]);
        assert!(ctx.memory(|m| m.focused()).is_none());

        let (tx, cancel) = (app.tx.clone(), Arc::clone(&app.cancel));
        app.state.inspect.selected_paths.insert("000.txt".into());
        extract(&ctx, &mut app.state, (&tx, &cancel));
        assert!(app.state.is_error && !app.state.busy);
        assert_eq!(app.state.inspect.selected_paths.len(), 1);
        run_frame(&ctx, &mut app, vec![]);
        run_frame(&ctx, &mut app, vec![egui::Event::Text("pw".into())]);
        assert_eq!(app.state.inspect.password, "pw");

        // The update takes the same password. When it cannot start, the password stays.
        app.state.update.remove_paths_text = "000.txt".into();
        let password = std::mem::take(&mut app.state.inspect.password);
        let missing = crate::tabs::update::prepare(&mut app.state).err();
        assert_eq!(
            missing.as_deref(),
            Some(app.state.strings().err_enter_pw_or_rec)
        );
        assert!(app.state.focus_secret && app.state.update.recovery_prompt.is_none());
        app.state.inspect.password = password;
        app.state.update.keep_existing_recovery = true;
        app.state.update.keep_recovery_phrase = "wrong words".into();
        assert!(crate::tabs::update::prepare(&mut app.state).is_err());
        assert_eq!(app.state.inspect.password, "pw");
    }

    #[test]
    fn a_check_from_the_queue_names_its_vault_and_keeps_the_open_list() {
        let ctx = egui::Context::default();
        let done = |app: &mut RpmApp, vault: &str| {
            app.tx
                .send(WorkerUpdate::IntegrityDone {
                    text: "SHA-256: 00".into(),
                    ok: true,
                    sha256_only: false,
                    vault_path: vault.into(),
                })
                .unwrap();
            app.drain_updates(&ctx);
        };
        let mut app = isolated_app();
        opened(&mut app, "open.vault", 3);
        done(&mut app, "queued.vault");
        let inspect = &app.state.inspect;
        assert_eq!(inspect.vault(), Path::new("open.vault"));
        assert_eq!(inspect.manifest.len(), 3);
        assert_eq!(
            inspect.results_vault.as_deref(),
            Some(Path::new("queued.vault"))
        );
        let shown = shown_text(&mut app);
        assert!(shown.contains("queued.vault"), "{shown}");

        // Without a chosen vault the page would only show the dial.
        let mut app = isolated_app();
        done(&mut app, "queued.vault");
        assert_eq!(app.state.inspect.vault(), Path::new("queued.vault"));
        app.state.select_tab(crate::state::Tab::Inspect);
        assert!(shown_text(&mut app).contains("SHA-256"));
    }

    #[test]
    fn the_files_of_a_vault_that_is_no_longer_chosen_are_not_shown() {
        let ctx = egui::Context::default();
        let mut app = isolated_app();
        for (chosen, files) in [("b.vault", 0), ("a.vault", 1)] {
            app.state.set_inspect_vault(Path::new(chosen));
            app.tx
                .send(WorkerUpdate::InspectDone {
                    text: "Name : a".into(),
                    status: "opened".into(),
                    manifest: vec![entry("secret.txt")],
                    vault_path: "a.vault".into(),
                })
                .unwrap();
            app.drain_updates(&ctx);
            assert_eq!(app.state.inspect.manifest.len(), files, "{chosen}");
            assert_eq!(app.state.inspect.results.is_empty(), files == 0);
            assert_eq!(app.state.inspect.vault(), Path::new(chosen));
        }
    }

    #[test]
    fn the_main_button_needs_no_scrolling() {
        use crate::state::Tab;
        for lang in [AppLanguage::Tr, AppLanguage::En] {
            for tab in [Tab::Decrypt, Tab::Inspect, Tab::Rekey] {
                let ctx = egui::Context::default();
                crate::fonts::configure_fonts(&ctx);
                let mut app = isolated_app();
                app.state.set_language(lang);
                app.state.decrypt.vaults = vec!["a.vault".into()];
                app.state.inspect.vault_path = "a.vault".into();
                app.state.rekey.vault_path = "a.vault".into();
                app.state.select_tab(tab);
                let mut metrics = Vec::new();
                for _ in 0..4 {
                    let input = egui::RawInput {
                        screen_rect: Some(egui::Rect::from_min_size(
                            egui::Pos2::ZERO,
                            vec2(1080.0, 740.0),
                        )),
                        ..Default::default()
                    };
                    metrics = theme::capture_form_metrics(|| {
                        let mut out = ctx.run_ui(input, |ui| app.render_ui(ui));
                        out.textures_delta.clear();
                    })
                    .1;
                }
                let main: Vec<_> = metrics.iter().filter(|m| m.group == "page_main").collect();
                assert_eq!(main.len(), 1, "{tab:?} {lang:?}");
                assert!(
                    main[0].rect.bottom() < 720.0,
                    "{tab:?} {lang:?}: {:?}",
                    main[0]
                );
            }
        }
    }

    fn shown_text(app: &mut RpmApp) -> String {
        fn collect(shape: &egui::Shape, out: &mut String) {
            match shape {
                egui::Shape::Text(text) => {
                    out.push_str(text.galley.text());
                    out.push('\n');
                }
                egui::Shape::Vec(shapes) => shapes.iter().for_each(|s| collect(s, out)),
                _ => {}
            }
        }
        let ctx = egui::Context::default();
        crate::fonts::configure_fonts(&ctx);
        let mut text = String::new();
        for _ in 0..4 {
            let input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    vec2(1080.0, 1400.0),
                )),
                ..Default::default()
            };
            let mut out = ctx.run_ui(input, |ui| app.render_ui(ui));
            out.textures_delta.clear();
            text.clear();
            out.shapes.iter().for_each(|s| collect(&s.shape, &mut text));
        }
        text
    }

    #[test]
    fn a_missing_password_scrolls_to_its_field() {
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path().join("a.vault");
        std::fs::write(&vault, b"x").unwrap();
        let ctx = egui::Context::default();
        crate::fonts::configure_fonts(&ctx);
        let mut app = isolated_app();
        opened(&mut app, &vault.display().to_string(), 30);
        let mut time = 0.0;
        let mut frame = |app: &mut RpmApp, scroll: f32| {
            time += 0.05;
            let at = egui::pos2(500.0, 200.0);
            let input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    vec2(1080.0, 640.0),
                )),
                time: Some(time),
                events: vec![
                    egui::Event::PointerMoved(at),
                    egui::Event::MouseWheel {
                        unit: egui::MouseWheelUnit::Point,
                        delta: vec2(0.0, scroll),
                        phase: egui::TouchPhase::Move,
                        source: egui::MouseWheelSource::Wheel,
                        modifiers: Default::default(),
                    },
                ],
                ..Default::default()
            };
            theme::capture_form_metrics(|| {
                let mut out = ctx.run_ui(input, |ui| app.render_ui(ui));
                out.textures_delta.clear();
            })
            .1
            .into_iter()
            .find(|m| m.group == "inspect_top")
            .map(|m| m.rect.center().y)
            .unwrap()
        };
        for _ in 0..5 {
            frame(&mut app, 0.0);
        }
        let mut y = 0.0;
        for _ in 0..40 {
            y = frame(&mut app, -100.0);
        }
        assert!(y < 0.0, "{y}");
        for _ in 0..20 {
            frame(&mut app, 0.0);
        }
        let (tx, cancel) = (app.tx.clone(), Arc::clone(&app.cancel));
        app.state.inspect.selected_paths.insert("000.txt".into());
        extract(&ctx, &mut app.state, (&tx, &cancel));
        let mut ys = Vec::new();
        for _ in 0..30 {
            ys.push(frame(&mut app, 0.0));
        }
        assert!((0.0..600.0).contains(ys.last().unwrap()), "{ys:?}");
    }

    #[test]
    fn the_list_keeps_its_height_where_the_window_ends() {
        let ctx = egui::Context::default();
        crate::fonts::configure_fonts(&ctx);
        let mut inspect = InspectFields::default();
        inspect.set_manifest(
            "a.vault".into(),
            (0..50).map(|i| entry(&format!("{i:03}.txt"))).collect(),
        );
        for height in [200.0, 900.0] {
            let mut used = 0.0;
            let input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    vec2(900.0, height),
                )),
                ..Default::default()
            };
            let mut out = ctx.run_ui(input, |ui| {
                egui::ScrollArea::vertical().show(ui, |ui| {
                    let top = ui.cursor().top();
                    file_rows(ui, &mut inspect, false, &crate::i18n::EN);
                    used = ui.cursor().top() - top;
                });
            });
            out.textures_delta.clear();
            assert!(used > ROW * 9.0, "{used} in a window of {height}");
        }
    }

    #[test]
    fn a_report_becomes_a_table_without_losing_a_line() {
        let ctx = egui::Context::default();
        crate::fonts::configure_fonts(&ctx);
        let report = "TITLE (no password)\nFile Size : 5 bytes\nSHA-256: 00ff\n\nC:\\a: b";
        let mut out = ctx.run_ui(Default::default(), |ui| facts(ui, report));
        out.textures_delta.clear();
        let texts: Vec<String> = out
            .shapes
            .iter()
            .filter_map(|s| match &s.shape {
                egui::Shape::Text(text) => Some(text.galley.text().to_owned()),
                _ => None,
            })
            .collect();
        for part in [
            "TITLE (no password)",
            "File Size",
            "5 bytes",
            "SHA-256",
            "00ff",
            "C:\\a: b",
        ] {
            assert!(texts.iter().any(|t| t == part), "{part} in {texts:?}");
        }
    }
}
