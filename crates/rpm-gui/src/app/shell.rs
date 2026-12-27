//! Everything around the page: navigation rail, job card, activity panel and drop overlay.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use eframe::egui::{self, accesskit::Role, pos2, vec2, CornerRadius, Rect, Sense, WidgetInfo};

use super::RpmApp;
use crate::dial::{self, Dial};
use crate::i18n::{self, Strings};
use crate::icons::{self, Icon, IconButton};
use crate::progress::{format_transfer_summary, format_transfer_tooltip};
use crate::queue::QueuedJobKind;
use crate::state::{AppState, LastCompletedAction, Section, SessionClearReason, Tab};
use crate::tabs::DialPlace;
use crate::{reveal, theme, worker};

/// Notes disappear after this time. Errors and warnings stay until they are closed.
const NOTE_TIME: Duration = Duration::from_secs(6);
const CARD_HEIGHT: f32 = 56.0;
const TIMELINE_LINES: usize = 60;

pub(super) struct Shell {
    /// Tab that the vault entry of the rail opens.
    vault_tab: Tab,
    pub(super) activity_open: bool,
    /// Messages and log lines, oldest first.
    timeline: Vec<(String, bool)>,
    /// Lines of the log since the last message. Only these can tell the same as the next one.
    fresh_lines: usize,
    status_seen: u64,
    logs_seen: u64,
    note_since: Instant,
    note_visible: bool,
    /// The finished job that the current message belongs to.
    note_has_action: bool,
    action_seen: Option<(String, PathBuf)>,
    /// Content of the card while it slides out.
    last_card: Option<Card>,
    queue_waits: bool,
    /// The panel had to make room for a dialog and comes back after it.
    activity_waits: bool,
    drop_target: Option<(Vec<PathBuf>, Tab)>,
}

impl Default for Shell {
    fn default() -> Self {
        Self {
            vault_tab: Tab::Decrypt,
            activity_open: false,
            timeline: Vec::new(),
            fresh_lines: 0,
            status_seen: 0,
            logs_seen: 0,
            note_since: Instant::now(),
            note_visible: false,
            note_has_action: false,
            action_seen: None,
            last_card: None,
            queue_waits: false,
            activity_waits: false,
            drop_target: None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum CardKind {
    Busy,
    Note,
    Error,
    Done,
}

#[derive(Clone, Debug)]
pub(super) struct Card {
    pub(super) kind: CardKind,
    pub(super) text: String,
    pub(super) action: Option<LastCompletedAction>,
}

/// The message that is there when nothing happened yet, and the ones after the session was
/// cleared, which must not fill the timeline again.
fn is_silent(text: &str) -> bool {
    [&i18n::TR, &i18n::EN]
        .iter()
        .any(|s| text.is_empty() || text == s.status_ready)
}

fn is_cleared_note(text: &str) -> bool {
    [&i18n::TR, &i18n::EN]
        .iter()
        .any(|s| text == s.status_session_cleared_panic || text == s.status_session_cleared_idle)
}

impl Shell {
    pub(super) fn has_messages(&self) -> bool {
        !self.timeline.is_empty()
    }

    /// Names of files and vaults do not outlive the session.
    pub(super) fn forget_session(&mut self) {
        self.timeline.clear();
        self.last_card = None;
        self.action_seen = None;
        self.drop_target = None;
        self.activity_open = false;
        self.activity_waits = false;
    }

    /// Take over new messages, log lines and results from the state.
    pub(super) fn observe(&mut self, state: &AppState, now: Instant) {
        let new_lines = (state.log_seq - self.logs_seen).min(state.logs.len() as u64) as usize;
        self.logs_seen = state.log_seq;
        for line in &state.logs[state.logs.len() - new_lines..] {
            self.push_line(line, false);
            self.fresh_lines += 1;
        }

        let action = state
            .last_action
            .as_ref()
            .map(|a| (a.summary.clone(), a.reveal_path.clone()));
        let new_action = action.is_some() && action != self.action_seen;
        self.action_seen = action;
        if state.status_seq != self.status_seen {
            self.status_seen = state.status_seq;
            self.note_since = now;
            self.note_visible = !is_silent(&state.status);
            self.note_has_action = new_action;
            if is_cleared_note(&state.status) {
                self.timeline.clear();
            } else if self.note_visible && (state.is_error || !state.busy) {
                self.remember(&state.status, state.is_error);
            }
            self.fresh_lines = 0;
        } else if new_action {
            // The result says more than an older message.
            self.note_visible = false;
        }

        let waits = state.queue_paused && !state.job_queue.is_empty();
        if waits && !self.queue_waits {
            self.activity_open = true;
        }
        self.queue_waits = waits;

        if state.active_tab.section() == Section::Vault {
            self.vault_tab = state.active_tab;
        }
    }

    /// Most messages are written to the log too, with other words around them.
    fn remember(&mut self, text: &str, error: bool) {
        let recent = self.timeline.iter_mut().rev().take(self.fresh_lines);
        for (line, was_error) in recent {
            if line.contains(text) || text.contains(line.as_str()) {
                *was_error |= error;
                return;
            }
        }
        self.push_line(text, error);
    }

    fn push_line(&mut self, text: &str, error: bool) {
        self.timeline.push((text.to_owned(), error));
        if self.timeline.len() > TIMELINE_LINES {
            self.timeline.remove(0);
        }
    }

    /// What the card shows now, and when that changes without a new event.
    pub(super) fn card(&self, state: &AppState, now: Instant) -> (Option<Card>, Option<Duration>) {
        let card = |kind, text: &str, action| {
            Some(Card {
                kind,
                text: text.to_owned(),
                action,
            })
        };
        if state.busy {
            return (card(CardKind::Busy, &state.status, None), None);
        }
        let action = || state.last_action.clone();
        if self.note_visible {
            let own_action = if self.note_has_action { action() } else { None };
            if state.is_error {
                return (card(CardKind::Error, &state.status, own_action), None);
            }
            let left = NOTE_TIME.saturating_sub(now.saturating_duration_since(self.note_since));
            if !left.is_zero() {
                let kind = if own_action.is_some() {
                    CardKind::Done
                } else {
                    CardKind::Note
                };
                return (card(kind, &state.status, own_action), Some(left));
            }
        }
        match action() {
            Some(done) => {
                let text = done.summary.clone();
                (card(CardKind::Done, &text, Some(done)), None)
            }
            None => (None, None),
        }
    }

    /// Close the visible card. A result under an unrelated message stays.
    pub(super) fn dismiss(&mut self, state: &mut AppState, now: Instant) {
        let note = self.note_visible
            && (state.is_error || now.saturating_duration_since(self.note_since) < NOTE_TIME);
        if !note || self.note_has_action {
            state.last_action = None;
        }
        self.note_visible = false;
    }

    /// Tab for the hovered files. Reading them again in every frame would be slow.
    fn drop_target(&mut self, state: &AppState, paths: &[PathBuf]) -> Option<Tab> {
        if paths.is_empty() {
            return None;
        }
        if self.drop_target.as_ref().is_none_or(|(p, _)| p != paths) {
            self.drop_target = Some((paths.to_vec(), state.drop_target(paths)));
        }
        self.drop_target.as_ref().map(|(_, tab)| *tab)
    }
}

/// Text of the drop overlay and whether the lock in it is open.
pub(super) fn drop_text(target: Option<Tab>, s: &'static Strings) -> (&'static str, bool) {
    match target {
        None => (s.drop_any, true),
        Some(Tab::Decrypt) => (s.drop_decrypt, true),
        Some(Tab::Inspect) => (s.drop_inspect, false),
        Some(Tab::Rekey) => (s.drop_rekey, false),
        Some(_) => (s.drop_encrypt, false),
    }
}

/// Entry of the rail: icon with its name below.
fn rail_item(
    ui: &mut egui::Ui,
    icon: Icon,
    label: &str,
    selected: bool,
    height: f32,
) -> egui::Response {
    let size = vec2(ui.available_width(), height);
    let (rect, response) = ui.allocate_exact_size(size, Sense::click());
    response.widget_info(|| WidgetInfo::selected(Role::Tab, ui.is_enabled(), selected, label));
    if ui.is_rect_visible(rect) {
        let p = theme::palette(ui.visuals());
        let on = ui.ctx().animate_bool(response.id.with("on"), selected);
        let hover = ui.ctx().animate_bool(response.id, response.hovered());
        let painter = ui.painter();
        painter.rect_filled(
            rect,
            CornerRadius::same(14),
            p.hover.gamma_multiply(hover * (1.0 - on) * 0.7),
        );
        painter.rect_filled(
            rect,
            CornerRadius::same(14),
            p.accent_soft.gamma_multiply(on),
        );
        let color = theme::mix(theme::mix(p.muted, p.text, hover), p.accent, on);
        let icon_at = Rect::from_center_size(rect.center() - vec2(0.0, 9.0), vec2(22.0, 22.0));
        icons::paint(painter, icon, icon_at, color);
        painter.text(
            pos2(rect.center().x, rect.bottom() - 9.0),
            egui::Align2::CENTER_BOTTOM,
            label,
            egui::FontId::new(12.0, crate::fonts::semibold(ui.ctx())),
            color,
        );
        theme::focus_ring(ui, &response, rect, 14);
    }
    response
}

impl RpmApp {
    pub(super) fn show_rail(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let s = self.state.strings();
        let p = theme::palette(ui.visuals());
        let panel = egui::Panel::left("rail")
            .resizable(false)
            .show_separator_line(false)
            .exact_size(theme::RAIL_WIDTH)
            .frame(
                egui::Frame::NONE
                    .fill(p.surface)
                    .inner_margin(egui::Margin::symmetric(10, 14)),
            )
            .show(ui, |ui| {
                // A low or strongly scaled window has no room for the logo and big entries.
                let low = ui.available_height() < 440.0;
                ui.spacing_mut().item_spacing.y = 6.0;
                if !low {
                    let (rect, _) =
                        ui.allocate_exact_size(vec2(ui.available_width(), 52.0), Sense::hover());
                    dial::paint_logo(ui.painter(), rect.center() - vec2(0.0, 4.0), 34.0);
                }
                let height = if low { 50.0 } else { 62.0 };
                for (section, icon) in [
                    (Section::Encrypt, Icon::Lock),
                    (Section::Vault, Icon::Vault),
                    (Section::Tools, Icon::Toolbox),
                ] {
                    let selected = self.state.active_tab.section() == section;
                    if rail_item(ui, icon, section.label(s), selected, height).clicked() {
                        let tab = match section {
                            Section::Vault => self.shell.vault_tab,
                            other => other.tabs()[0],
                        };
                        self.select_tab_synced(tab);
                    }
                }
                ui.with_layout(egui::Layout::bottom_up(egui::Align::Center), |ui| {
                    self.rail_footer(ui, ctx, s, low);
                });
            });
        #[cfg(test)]
        {
            self.last_sidebar_width = panel.response.rect.width();
        }
        let _ = panel;
    }

    /// Activity, session, language and settings at the bottom of the rail.
    fn rail_footer(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, s: &Strings, low: bool) {
        let size = if low { 32.0 } else { 38.0 };
        let p = theme::palette(ui.visuals());
        ui.spacing_mut().item_spacing = vec2(2.0, 2.0);

        let settings = |app: &mut Self, ui: &mut egui::Ui| {
            let selected = app.state.active_tab == Tab::Settings;
            let mut button = IconButton::new(Icon::Gear, s.tab_settings).size(size);
            if selected {
                button = button.color(p.accent);
            }
            if ui.add(button.icon_size(20.0)).clicked() {
                app.select_tab_synced(Tab::Settings);
            }
        };
        let language = |app: &mut Self, ui: &mut egui::Ui| {
            let label = theme::semibold(ui.ctx(), s.lbl_lang_short, 12.0).color(p.muted);
            let button = egui::Button::new(label)
                .frame(false)
                .min_size(vec2(size, size));
            if ui.add(button).on_hover_text(s.lang_tip).clicked() {
                app.state.toggle_language();
                app.state.persist_config_best_effort();
            }
        };
        let clear = |app: &mut Self, ui: &mut egui::Ui| {
            let has_data = app.state.has_sensitive_session_data() || app.shell.has_messages();
            let button = IconButton::new(Icon::Erase, s.btn_clear_session).size(size);
            let response = ui
                .add_enabled(has_data, button.icon_size(20.0))
                .on_disabled_hover_text(s.btn_clear_session);
            if response.clicked() {
                app.clear_sensitive_session(SessionClearReason::ManualPanic);
            }
        };
        let activity = |app: &mut Self, ui: &mut egui::Ui| {
            let response = ui.add(
                IconButton::new(Icon::Activity, s.nav_activity)
                    .size(size)
                    .icon_size(20.0),
            );
            let waiting = app.state.job_queue.len();
            if waiting > 0 {
                let color = if app.state.queue_paused {
                    p.warn
                } else {
                    p.accent
                };
                let center = response.rect.right_top() + vec2(-8.0, 8.0);
                ui.painter().circle_filled(center, 8.0, color);
                ui.painter().text(
                    center,
                    egui::Align2::CENTER_CENTER,
                    waiting.min(99),
                    egui::FontId::new(10.0, crate::fonts::semibold(ctx)),
                    p.bg,
                );
            }
            if response.clicked() {
                app.shell.activity_open = !app.shell.activity_open;
            }
        };

        if low {
            ui.horizontal(|ui| {
                language(self, ui);
                settings(self, ui);
            });
            ui.horizontal(|ui| {
                activity(self, ui);
                clear(self, ui);
            });
        } else {
            settings(self, ui);
            language(self, ui);
            clear(self, ui);
            activity(self, ui);
        }
    }

    /// Title and choices above the three tabs that open a vault.
    pub(super) fn show_vault_header(&mut self, ui: &mut egui::Ui) {
        let s = self.state.strings();
        let tabs = Section::Vault.tabs();
        let Some(selected) = tabs.iter().position(|t| *t == self.state.active_tab) else {
            return;
        };
        let labels: Vec<&str> = tabs.iter().map(|t| t.localized_label(s)).collect();
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing.x = 20.0;
            let title = theme::semibold(ui.ctx(), s.sec_vault, 26.0);
            ui.label(title);
            if let Some(i) = theme::segmented(ui, &labels, selected) {
                self.select_tab_synced(tabs[i]);
            }
        });
        ui.add_space(14.0);
    }

    pub(super) fn show_card(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, now: Instant) {
        self.shell.observe(&self.state, now);
        let (card, changes_in) = self.shell.card(&self.state, now);
        if let Some(delay) = changes_in {
            ctx.request_repaint_after(delay);
        }
        let mut visible = card.is_some();
        if card.is_some() {
            self.shell.last_card = card;
        }
        let p = theme::palette(ui.visuals());
        let panel = egui::Panel::bottom("job_card")
            .resizable(false)
            .show_separator_line(false)
            .exact_size(CARD_HEIGHT + 16.0)
            .frame(egui::Frame::NONE.fill(p.bg).inner_margin(egui::Margin {
                left: 28,
                right: 28,
                top: 0,
                bottom: 16,
            }))
            .show_collapsible(ui, &mut visible, |ui| {
                let Some(card) = self.shell.last_card.clone() else {
                    return;
                };
                // Same column as the page.
                let avail = ui.available_width();
                let width = avail.min(theme::CONTENT_MAX_WIDTH);
                ui.horizontal(|ui| {
                    ui.add_space(((avail - width) * 0.5).floor());
                    theme::floating_frame(ui.visuals())
                        .inner_margin(egui::Margin::symmetric(12, 0))
                        .show(ui, |ui| {
                            let row = vec2(width - 26.0, CARD_HEIGHT - 2.0);
                            let layout = egui::Layout::right_to_left(egui::Align::Center);
                            ui.allocate_ui_with_layout(row, layout, |ui| {
                                ui.set_min_size(row);
                                self.card_content(ui, ctx, &card, now);
                            });
                        });
                });
            });
        if panel.is_none() {
            // Do not keep the path of a finished job longer than the card.
            self.shell.last_card = None;
        }
        #[cfg(test)]
        {
            let rect = panel.map_or(Rect::ZERO, |p| p.response.rect);
            self.last_status_bar_width = rect.width();
            self.last_status_bar_height = rect.height();
        }
    }

    fn card_content(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, card: &Card, now: Instant) {
        let s = self.state.strings();
        let p = theme::palette(ui.visuals());
        let lang = self.state.config.language;
        if card.kind == CardKind::Busy {
            if ui.button(s.btn_cancel).clicked() {
                self.request_cancel();
            }
            if let Some(snap) = self.state.transfer {
                let pct = (self.state.progress.clamp(0.0, 1.0) * 100.0).round();
                let mut text = format!("{pct:.0}%");
                if let Some(summary) = format_transfer_summary(&snap, lang) {
                    text = format!("{text}  ·  {summary}");
                }
                ui.add_space(4.0);
                ui.add(egui::Label::new(egui::RichText::new(text).small().weak()).extend())
                    .on_hover_text(format_transfer_tooltip(&snap, lang));
            }
        } else {
            let close = IconButton::new(Icon::Close, s.btn_dismiss).size(30.0);
            if ui.add(close.icon_size(15.0)).clicked() {
                self.shell.dismiss(&mut self.state, now);
            }
        }
        if let Some(action) = &card.action {
            // Beside two buttons with text a narrow window has no room for the name of the file.
            let narrow = ui.available_width() < 480.0;
            let reveal = if narrow {
                ui.add(IconButton::new(Icon::Folder, s.btn_reveal_folder).framed())
            } else {
                ui.button(s.btn_reveal_folder)
            };
            if reveal.clicked() {
                if let Err(err) = reveal::reveal_in_file_manager(&action.reveal_path) {
                    self.state.set_status(format!("Error: {err}"), true);
                }
            }
            if let Some(vault) = &action.verify_vault {
                let verify = if narrow {
                    ui.add(IconButton::new(Icon::ShieldCheck, s.btn_verify_now).framed())
                } else {
                    ui.button(s.btn_verify_now).on_hover_text(s.verify_tip)
                };
                if verify.clicked() && !self.state.busy {
                    self.verify_vault(ctx, vault.clone());
                }
            }
        }
        ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
            ui.spacing_mut().item_spacing.x = 12.0;
            let (rect, _) = ui.allocate_exact_size(vec2(36.0, 36.0), Sense::hover());
            let look = self.card_dial(ctx, card);
            dial::paint(ui.painter(), rect.center(), 18.0, p, look);
            // An error can also arrive while a job runs, for example from a button.
            let color = if card.kind == CardKind::Error || self.state.is_error {
                p.err
            } else {
                p.text
            };
            let line = |ui: &mut egui::Ui, text: egui::RichText| {
                ui.add(egui::Label::new(text.color(color)).truncate())
                    .on_hover_text(&card.text);
            };
            let Some((first, second)) = card.text.split_once('\n') else {
                return line(ui, egui::RichText::new(&card.text));
            };
            let gap = 2.0;
            let height = ui.text_style_height(&egui::TextStyle::Body)
                + ui.text_style_height(&egui::TextStyle::Small)
                + gap;
            let size = vec2(ui.available_width(), height);
            let layout = egui::Layout::top_down(egui::Align::Min);
            ui.allocate_ui_with_layout(size, layout, |ui| {
                ui.spacing_mut().item_spacing.y = gap;
                line(ui, egui::RichText::new(first));
                line(ui, egui::RichText::new(second).small());
            });
        });
    }

    fn card_dial(&self, ctx: &egui::Context, card: &Card) -> Dial {
        let p = theme::palette(&ctx.global_style().visuals);
        let id = egui::Id::unique("card_dial");
        let ease =
            |name: &str, to: f32, time: f32| ctx.animate_value_with_time(id.with(name), to, time);
        let encrypts = match &self.state.active_queue_job_kind {
            Some(kind) => matches!(kind, QueuedJobKind::Encrypt { .. }),
            None => self.state.active_tab == Tab::Encrypt,
        };
        let (progress, open, tone) = match card.kind {
            CardKind::Busy => (self.state.progress, f32::from(u8::from(encrypts)), None),
            CardKind::Done => {
                // A new vault is closed. Files that came out of a vault leave it open.
                let vault = card
                    .action
                    .as_ref()
                    .is_some_and(|a| a.verify_vault.is_some());
                (1.0, f32::from(u8::from(!vault)), Some(p.ok_mark))
            }
            CardKind::Error => (1.0, 0.0, Some(p.err_mark)),
            CardKind::Note => (0.0, 0.0, None),
        };
        let busy = card.kind == CardKind::Busy;
        let mut look = Dial {
            progress: ease("progress", progress, if busy { 0.25 } else { 0.18 }),
            open: ease("open", open, 0.25),
            tone,
            ..Dial::default()
        };
        if busy && progress <= 0.0 {
            // No length is known yet: a part of the ring runs around.
            look.progress = 0.25;
            look.spin = (ctx.input(|i| i.time) * 0.8).fract() as f32;
            ctx.request_repaint_after(Duration::from_millis(33));
        }
        look
    }

    fn verify_vault(&mut self, ctx: &egui::Context, vault: PathBuf) {
        let s = self.state.strings();
        self.state.select_tab(Tab::Inspect);
        self.state.set_inspect_vault(&vault);
        let (scope, job_cancel) = self
            .state
            .begin_busy_job(s.status_checking_integrity, &self.cancel);
        worker::spawn_integrity_check_scoped(
            ctx.clone(),
            self.tx.clone(),
            job_cancel,
            Some(scope),
            vault,
            usize::from(self.state.config.pipeline_threads),
            self.state.config.language,
        );
    }

    /// Queue and timeline, over the right side of the window.
    pub(super) fn show_activity(&mut self, ctx: &egui::Context) {
        // The last two are only visible on their own tab, and Ctrl+1..6 can leave it.
        let tab = self.state.active_tab;
        let has_dialog = self.state.expensive_kdf_prompt.is_some()
            || self.state.update.confirming()
            || (tab == Tab::Encrypt && self.state.encrypt.recovery_prompt.is_some())
            || (tab == Tab::Settings && self.state.show_shell_install_modal);
        if has_dialog {
            self.shell.activity_waits |= self.shell.activity_open;
            self.shell.activity_open = false;
        } else if std::mem::take(&mut self.shell.activity_waits) {
            self.shell.activity_open = self.shell.queue_waits;
        }
        let id = egui::Id::unique("activity");
        let shown = ctx.animate_bool(id, self.shell.activity_open);
        if !self.shell.activity_open {
            return;
        }
        let s = self.state.strings();
        let window = ctx.content_rect();
        let visuals = ctx.global_style().visuals.clone();
        let width = 360.0_f32.min(window.width() - 32.0);
        let slide = (1.0 - shown) * 32.0;
        let area =
            egui::Modal::default_area(id).anchor(egui::Align2::RIGHT_TOP, vec2(slide - 16.0, 16.0));
        let modal = egui::Modal::new(id)
            .area(area)
            .backdrop_color(theme::palette(&visuals).bg.gamma_multiply(0.6 * shown))
            .frame(theme::floating_frame(&visuals).inner_margin(egui::Margin::same(18)))
            .show(ctx, |ui| {
                ui.set_width(width - 36.0);
                ui.set_height(window.height() - 32.0 - 36.0);
                ui.horizontal(|ui| {
                    let title = theme::semibold(ui.ctx(), s.nav_activity, 18.0);
                    ui.label(title);
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui
                            .add(IconButton::new(Icon::Close, s.btn_dismiss))
                            .clicked()
                        {
                            self.shell.activity_open = false;
                        }
                    });
                });
                ui.add_space(8.0);
                egui::ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        self.queue_list(ui, s);
                        self.timeline_list(ui, s);
                    });
            });
        if modal.should_close() {
            self.shell.activity_open = false;
        }
    }

    fn queue_list(&mut self, ui: &mut egui::Ui, s: &'static Strings) {
        let p = theme::palette(ui.visuals());
        let waiting = self.state.job_queue.len();
        if self.state.busy {
            ui.horizontal(|ui| {
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button(s.btn_cancel).clicked() {
                        self.request_cancel();
                    }
                    let name = match &self.state.active_queue_job {
                        Some(label) => label.as_str(),
                        None => self.state.status.as_str(),
                    };
                    ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                        ui.add(egui::Label::new(name).truncate())
                            .on_hover_text(name);
                    });
                });
            });
            ui.add_space(8.0);
        }
        // The result of the queue stays after its last job.
        let (ok, failed) = (self.state.queue_completed, self.state.queue_failed);
        let running = waiting > 0 || self.state.active_queue_job.is_some();
        if !running && ok + failed == 0 {
            return;
        }

        ui.horizontal(|ui| {
            let title = match running {
                true => format!("{} ({waiting})", s.queue_heading),
                false => s.queue_heading.to_owned(),
            };
            ui.label(theme::semibold(ui.ctx(), title, 14.0));
            if ok > 0 {
                ui.add(theme::IconMark::new(Icon::Check).color(p.ok).size(14.0));
                ui.colored_label(p.ok, ok.to_string());
            }
            if failed > 0 {
                ui.add(theme::IconMark::new(Icon::Close).color(p.err).size(14.0));
                ui.colored_label(p.err, failed.to_string());
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if waiting > 0
                    && ui
                        .add(IconButton::new(Icon::Erase, s.btn_queue_clear))
                        .clicked()
                {
                    self.state.clear_pending_queue();
                }
                if running
                    && !self.state.queue_paused
                    && ui
                        .add(IconButton::new(Icon::Pause, s.btn_queue_pause))
                        .clicked()
                {
                    self.state.queue_paused = true;
                }
            });
        });
        if running && self.state.queue_paused {
            theme::controls_row(ui, |ui| {
                ui.colored_label(p.warn, s.queue_paused_label);
                if ui.button(s.btn_queue_resume).clicked() {
                    self.state.queue_paused = false;
                }
            });
        }

        let mut remove_id: Option<u64> = None;
        let mut move_up: Option<usize> = None;
        let mut move_down: Option<usize> = None;
        for (idx, job) in self.state.job_queue.iter().enumerate() {
            let small = |icon, tip| IconButton::new(icon, tip).size(26.0).icon_size(14.0);
            ui.push_id(job.id, |ui| {
                let row = vec2(ui.available_width(), 30.0);
                let layout = egui::Layout::right_to_left(egui::Align::Center);
                ui.allocate_ui_with_layout(row, layout, |ui| {
                    ui.spacing_mut().item_spacing.x = 2.0;
                    if ui.add(small(Icon::Close, s.btn_remove)).clicked() {
                        remove_id = Some(job.id);
                    }
                    let down = small(Icon::ArrowDown, s.btn_move_down);
                    if ui.add_enabled(idx + 1 < waiting, down).clicked() {
                        move_down = Some(idx);
                    }
                    let up = small(Icon::ArrowUp, s.btn_move_up);
                    if ui.add_enabled(idx > 0, up).clicked() {
                        move_up = Some(idx);
                    }
                    ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                        ui.add(egui::Label::new(&job.label).truncate())
                            .on_hover_text(&job.label);
                    });
                });
            });
        }
        if let Some(id) = remove_id {
            self.state.remove_queued_job(id);
        }
        if let Some(idx) = move_up {
            self.state.move_queued_job_up(idx);
        }
        if let Some(idx) = move_down {
            self.state.move_queued_job_down(idx);
        }
        ui.add_space(16.0);
    }

    fn timeline_list(&mut self, ui: &mut egui::Ui, s: &'static Strings) {
        if self.shell.timeline.is_empty() {
            if self.state.job_queue.is_empty() && !self.state.busy {
                ui.weak(s.activity_empty);
            }
            return;
        }
        let p = theme::palette(ui.visuals());
        for (text, error) in self.shell.timeline.iter().rev() {
            let color = if *error { p.err } else { p.muted };
            ui.add(egui::Label::new(egui::RichText::new(text).small().color(color)).wrap());
        }
        ui.add_space(8.0);
        if ui.button(s.btn_clear).clicked() {
            self.shell.timeline.clear();
            self.state.logs.clear();
        }
    }

    /// Covers the window while files are dragged over it and tells what a drop does.
    pub(super) fn show_drop_overlay(&mut self, ctx: &egui::Context) {
        let hovered = ctx.input(|i| {
            let files = &i.raw.hovered_files;
            (!files.is_empty()).then(|| files.iter().filter_map(|f| f.path.clone()).collect())
        });
        let hovering = hovered.is_some();
        let shown = ctx.animate_bool(egui::Id::unique("drop_overlay"), hovering);
        let target = match hovered {
            Some(paths) => {
                let paths: Vec<PathBuf> = paths;
                self.shell.drop_target(&self.state, &paths)
            }
            None => self.shell.drop_target.as_ref().map(|(_, tab)| *tab),
        };
        if shown <= 0.0 {
            self.shell.drop_target = None;
            return;
        }
        let p = theme::palette(&ctx.global_style().visuals);
        let layer = egui::LayerId::new(egui::Order::Tooltip, egui::Id::unique("drop_overlay"));
        let mut painter = ctx.layer_painter(layer);
        painter.multiply_opacity(shown);
        let window = ctx.content_rect();
        painter.rect_filled(window, 0.0, p.bg);
        let (text, open) = drop_text(target, self.state.strings());
        // The dial of the opening view grows. Without one it appears in the middle of the page.
        let (center, radius) = match DialPlace::current(ctx) {
            Some(place) => (place.center, place.radius),
            None => (
                window.center() + vec2(theme::RAIL_WIDTH * 0.5, -28.0),
                (window.height() * 0.2).min(132.0),
            ),
        };
        let radius = radius * (1.0 + 0.08 * shown);
        let look = Dial {
            progress: shown,
            open: f32::from(u8::from(open)),
            glow: shown,
            ..Dial::default()
        };
        dial::paint(&painter, center, radius, p, look);
        painter.text(
            pos2(center.x, center.y + radius + 22.0),
            egui::Align2::CENTER_TOP,
            text,
            egui::FontId::new(24.0, crate::fonts::semibold(ctx)),
            p.text,
        );
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::sync::atomic::Ordering;
    use std::sync::Arc;

    use eframe::egui::{output::OutputEvent, Event, Key};

    use rpm_storage::config::AppLanguage;

    use super::*;
    use crate::app::preview_tests::{isolated_app, run_frame};

    const LATER: Duration = Duration::from_secs(7);

    fn press(key: Key) -> Vec<Event> {
        vec![Event::Key {
            key,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: egui::Modifiers::NONE,
        }]
    }

    fn queue_one(app: &mut RpmApp) {
        app.state.enqueue_job(QueuedJobKind::IntegrityCheck {
            path: "waiting.vault".into(),
        });
    }

    fn finished(name: &str) -> LastCompletedAction {
        LastCompletedAction {
            tab: Tab::Encrypt,
            summary: format!("ready: {name}"),
            reveal_path: name.into(),
            verify_vault: Some(name.into()),
        }
    }

    /// The card now and seven seconds after the last change.
    fn cards(app: &mut RpmApp) -> [Option<(CardKind, String)>; 2] {
        let now = Instant::now();
        app.shell.observe(&app.state, now);
        [now, now + LATER].map(|t| app.shell.card(&app.state, t).0.map(|c| (c.kind, c.text)))
    }

    #[test]
    fn notes_disappear_but_errors_and_results_stay() {
        let mut app = isolated_app();
        assert_eq!(cards(&mut app), [None, None], "nothing to say yet");

        app.state.set_status("added", false);
        assert_eq!(
            cards(&mut app),
            [Some((CardKind::Note, "added".into())), None]
        );

        let error = Some((CardKind::Error, "wrong password".to_owned()));
        app.state.set_status("wrong password", true);
        assert_eq!(cards(&mut app), [error.clone(), error.clone()]);
        app.shell.dismiss(&mut app.state, Instant::now());
        assert_eq!(cards(&mut app), [None, None]);
        app.state.set_status("wrong password", true);
        assert_eq!(cards(&mut app)[1], error, "the same error must come back");

        // A warning of a finished job keeps the buttons of the result.
        app.state.last_action = Some(finished("a.vault"));
        app.state.set_status("ready, but sources are left", true);
        let now = Instant::now();
        app.shell.observe(&app.state, now);
        let card = app.shell.card(&app.state, now + LATER).0.unwrap();
        assert_eq!(card.kind, CardKind::Error);
        assert!(card.action.is_some());

        // An unrelated note covers an older result only for a while.
        app.state.last_action = Some(finished("b.vault"));
        app.state.set_status("ready: b.vault", false);
        cards(&mut app);
        app.state.set_status("copied", false);
        let done = Some((CardKind::Done, "ready: b.vault".to_owned()));
        assert_eq!(
            cards(&mut app),
            [Some((CardKind::Note, "copied".into())), done]
        );
        app.shell.dismiss(&mut app.state, Instant::now());
        assert!(app.state.last_action.is_some());
        app.shell.dismiss(&mut app.state, Instant::now());
        assert!(app.state.last_action.is_none());
    }

    #[test]
    fn a_running_job_always_shows_its_message_at_the_same_height() {
        let ctx = egui::Context::default();
        let mut app = isolated_app();
        run_frame(&ctx, &mut app, vec![]);
        assert_eq!(app.last_status_bar_height, 0.0);
        let _ = app.state.begin_transfer_job("working", &app.cancel.clone());
        let busy = Some((CardKind::Busy, "working".to_owned()));
        assert_eq!(cards(&mut app), [busy.clone(), busy]);
        let mut heights = Vec::new();
        for frame in 0..60 {
            app.state.progress = frame as f32 / 60.0;
            run_frame(&ctx, &mut app, vec![]);
            heights.push(app.last_status_bar_height);
        }
        assert!(heights[30..].iter().all(|h| *h == CARD_HEIGHT + 16.0));
    }

    #[test]
    fn the_second_line_of_a_message_is_readable_in_the_smallest_window() {
        for s in [&i18n::TR, &i18n::EN] {
            let ctx = egui::Context::default();
            crate::fonts::configure_test_fonts(&ctx, true);
            let mut app = isolated_app();
            let reason = "a reason that is far too long for the width of this window ".repeat(3);
            let text = format!("{reason}\n{}", s.upd_invalid_words);
            app.state.set_status(text, true);
            let mut seen = Vec::new();
            for frame in 0..60 {
                let input = egui::RawInput {
                    time: Some(f64::from(frame) / 60.0),
                    screen_rect: Some(Rect::from_min_size(pos2(0.0, 0.0), vec2(573.0, 373.0))),
                    ..Default::default()
                };
                let mut out = ctx.run_ui(input, |ui| app.render_ui(ui));
                out.textures_delta.clear();
                seen.clear();
                for shape in &out.shapes {
                    if let egui::Shape::Text(t) = &shape.shape {
                        let glyphs = t.galley.rows.iter().flat_map(|row| row.glyphs.iter());
                        let shown: String = glyphs.map(|g| g.chr).collect();
                        let bottom = t.pos.y + t.galley.rect.bottom();
                        seen.push((shown, bottom <= shape.clip_rect.bottom()));
                    }
                }
            }
            let (words, _) = s.upd_invalid_words.split_once(". ").unwrap();
            assert!(
                seen.iter().any(|(t, whole)| *whole && t.starts_with(words)),
                "{seen:?}"
            );
            assert_eq!(app.last_status_bar_height, CARD_HEIGHT + 16.0);
        }
    }

    #[test]
    fn every_message_stays_in_the_activity_list_until_the_session_is_cleared() {
        let ctx = egui::Context::default();
        let mut app = isolated_app();
        app.state.push_log("ERROR: disk full");
        app.state.set_status("disk full", true);
        run_frame(&ctx, &mut app, vec![]);
        app.state.set_status("added", false);
        run_frame(&ctx, &mut app, vec![]);
        app.state.push_log("one");
        app.state.push_log("two");
        run_frame(&ctx, &mut app, vec![]);
        let lines = |app: &RpmApp| -> Vec<(String, bool)> { app.shell.timeline.clone() };
        let ok = ("ok: verified".to_owned(), false);
        assert_eq!(
            lines(&app),
            [
                ("ERROR: disk full".to_owned(), true),
                ("added".to_owned(), false),
                ("one".to_owned(), false),
                ("two".to_owned(), false),
            ]
        );

        // Steps of a running job are not listed, but an error in between is.
        let before = lines(&app).len();
        app.state.busy = true;
        app.state.set_status("reading", false);
        run_frame(&ctx, &mut app, vec![]);
        app.state.set_status("name is missing", true);
        run_frame(&ctx, &mut app, vec![]);
        app.state.busy = false;
        assert_eq!(
            lines(&app)[before..],
            [("name is missing".to_owned(), true)]
        );
        app.shell.timeline.truncate(before);

        // Two jobs with the same result are two results.
        for _ in 0..2 {
            app.state.push_log("ok: verified");
            app.state.set_status("verified", false);
            run_frame(&ctx, &mut app, vec![]);
        }
        assert_eq!(lines(&app)[4..], [ok.clone(), ok]);

        app.clear_sensitive_session(SessionClearReason::ManualPanic);
        run_frame(&ctx, &mut app, vec![]);
        assert!(lines(&app).is_empty());
    }

    #[test]
    fn a_paused_queue_opens_the_activity_panel_and_escape_only_closes_it() {
        let ctx = egui::Context::default();
        let mut app = isolated_app();
        let (_, job) = app.state.begin_transfer_job("working", &app.cancel.clone());
        queue_one(&mut app);
        run_frame(&ctx, &mut app, vec![]);
        assert!(!app.shell.activity_open);

        app.state.queue_paused = true;
        run_frame(&ctx, &mut app, vec![]);
        assert!(app.shell.activity_open);
        run_frame(&ctx, &mut app, press(Key::Escape));
        assert!(!app.shell.activity_open);
        assert!(!job.load(Ordering::Relaxed), "the job must go on");

        // The panel is closed now, so the next key press belongs to the job.
        run_frame(&ctx, &mut app, press(Key::Escape));
        assert!(job.load(Ordering::Relaxed));
        assert!(!app.shell.activity_open, "it opens once per pause");
    }

    fn recovery_prompt() -> crate::state::RecoveryPrompt {
        crate::state::RecoveryPrompt {
            share_threshold: 2,
            share_total: 3,
            share_status: None,
            share_status_error: false,
            phrase: "abandon ".repeat(24),
            entropy: rpm_core::SecretKey::new([0x33; 32]),
            confirmed: false,
            queue_after_confirm: false,
            planned_output: None,
        }
    }

    fn kdf_prompt() -> crate::state::ExpensiveKdfPrompt {
        crate::state::ExpensiveKdfPrompt {
            approvals: Default::default(),
            memory_kib: 2 * 1024 * 1024,
            iterations: 32,
            parallelism: 4,
            is_padded: true,
            retry: crate::state::ExpensiveKdfRetry::Inspect {
                vault: PathBuf::from("a/very/long/path/to/a/big.vault"),
                secret: Default::default(),
                keyfile: None,
                use_recovery: false,
            },
        }
    }

    #[test]
    fn the_activity_panel_waits_until_a_dialog_is_answered() {
        let ctx = egui::Context::default();
        let mut app = isolated_app();
        app.state.encrypt.recovery_prompt = Some(recovery_prompt());
        run_frame(&ctx, &mut app, vec![]);
        queue_one(&mut app);
        app.state.queue_paused = true;
        for _ in 0..3 {
            run_frame(&ctx, &mut app, vec![]);
            assert!(!app.shell.activity_open, "the words must stay visible");
        }
        // Another tab hides the dialog, so the panel must not wait for it there.
        app.state.select_tab(Tab::Decrypt);
        run_frame(&ctx, &mut app, vec![]);
        assert!(app.shell.activity_open);
        app.state.select_tab(Tab::Encrypt);
        run_frame(&ctx, &mut app, vec![]);
        assert!(!app.shell.activity_open);
        app.state.encrypt.recovery_prompt = None;
        run_frame(&ctx, &mut app, vec![]);
        assert!(app.shell.activity_open);
    }

    #[test]
    fn dialog_buttons_stay_inside_every_window() {
        for lang in [AppLanguage::Tr, AppLanguage::En] {
            for (w, h) in [(573.0, 373.0), (860.0, 560.0), (1280.0, 800.0)] {
                for dialog in 0..4 {
                    let ctx = egui::Context::default();
                    crate::fonts::configure_test_fonts(&ctx, true);
                    let mut app = isolated_app();
                    app.state.set_language(lang);
                    match dialog {
                        0 => app.state.encrypt.recovery_prompt = Some(recovery_prompt()),
                        1 => {
                            // Saving cards adds a long line below the words.
                            let mut prompt = recovery_prompt();
                            prompt.share_status = Some("C:/a/very/long/path ".repeat(20));
                            app.state.encrypt.enable_hidden = true;
                            app.state.encrypt.recovery_prompt = Some(prompt);
                        }
                        2 => {
                            app.state.select_tab(Tab::Settings);
                            app.state.show_shell_install_modal = true;
                        }
                        _ => app.state.expensive_kdf_prompt = Some(kdf_prompt()),
                    }
                    let window = Rect::from_min_size(pos2(0.0, 0.0), vec2(w, h));
                    let mut buttons = Vec::new();
                    for _ in 0..3 {
                        let input = egui::RawInput {
                            screen_rect: Some(window),
                            ..Default::default()
                        };
                        buttons = theme::capture_form_metrics(|| {
                            ctx.run_ui(input, |ui| app.render_ui(ui))
                                .textures_delta
                                .clear();
                        })
                        .1;
                        buttons.retain(|m| m.group == "dialog_main");
                    }
                    let case = format!("{lang:?} {w}x{h} dialog {dialog}");
                    assert!(!buttons.is_empty(), "{case}: not shown");
                    let inside = window.shrink(8.0);
                    for button in buttons {
                        assert!(
                            inside.contains_rect(button.rect),
                            "{case}: {:?}",
                            button.rect
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn encryption_starts_only_after_the_words_are_confirmed() {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("note.txt");
        std::fs::write(&source, b"note").unwrap();
        let ctx = egui::Context::default();
        let mut app = isolated_app();
        app.state.encrypt.sources = vec![source];
        app.state.encrypt.password = "Correct-Horse!42".into();
        app.state.encrypt.confirm_password = "Correct-Horse!42".into();
        app.state.encrypt.recovery_prompt = Some(recovery_prompt());
        run_frame(&ctx, &mut app, vec![]);
        let (_, shown) = theme::capture_form_metrics(|| run_frame(&ctx, &mut app, vec![]));
        let button = shown.iter().rfind(|m| m.group == "dialog_main").unwrap();
        let pos = button.rect.center();
        for confirmed in [false, true] {
            if let Some(prompt) = &mut app.state.encrypt.recovery_prompt {
                prompt.confirmed = confirmed;
            }
            run_frame(&ctx, &mut app, vec![Event::PointerMoved(pos)]);
            for pressed in [true, false] {
                let click = Event::PointerButton {
                    pos,
                    button: egui::PointerButton::Primary,
                    pressed,
                    modifiers: egui::Modifiers::NONE,
                };
                run_frame(&ctx, &mut app, vec![click]);
            }
            assert_eq!(app.state.encrypt.recovery_prompt.is_none(), confirmed);
            assert_eq!(app.state.busy, confirmed);
        }
        app.request_cancel();
        let deadline = Instant::now() + Duration::from_secs(20);
        while app.state.busy && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
            run_frame(&ctx, &mut app, vec![]);
        }
        assert!(!app.state.busy);
    }

    #[test]
    fn the_opening_view_fits_above_the_card_in_the_smallest_window() {
        for tab in [Tab::Encrypt, Tab::Decrypt] {
            let ctx = egui::Context::default();
            crate::fonts::configure_test_fonts(&ctx, true);
            let mut app = isolated_app();
            app.state.select_tab(tab);
            app.state.set_status("note", false);
            let mut buttons = Vec::new();
            for frame in 0..60 {
                let input = egui::RawInput {
                    time: Some(f64::from(frame) / 60.0),
                    screen_rect: Some(Rect::from_min_size(pos2(0.0, 0.0), vec2(573.0, 373.0))),
                    ..Default::default()
                };
                buttons = theme::capture_form_metrics(|| {
                    ctx.run_ui(input, |ui| app.render_ui(ui))
                        .textures_delta
                        .clear();
                })
                .1;
            }
            let button = buttons.iter().rfind(|m| m.group == "opening_main").unwrap();
            let seen = button.rect;
            assert!(seen.height() >= 40.0, "{tab:?}: {seen:?}");
        }
    }

    #[test]
    fn the_opening_view_shows_only_results_of_its_own_tab() {
        let ctx = egui::Context::default();
        let mut app = isolated_app();
        let s = app.state.strings();
        for (tab, waiting, ready) in [
            (Tab::Encrypt, s.hero_encrypt, s.done_encrypt),
            (Tab::Decrypt, s.hero_decrypt, s.done_decrypt),
        ] {
            app.state.select_tab(tab);
            for job in [Tab::Encrypt, Tab::Decrypt, Tab::Rekey] {
                let mut done = finished("a.vault");
                done.tab = job;
                app.state.last_action = Some(done);
                let input = egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(pos2(0.0, 0.0), vec2(1080.0, 760.0))),
                    ..Default::default()
                };
                let mut out = ctx.run_ui(input, |ui| app.render_ui(ui));
                out.textures_delta.clear();
                let texts: Vec<String> = out
                    .shapes
                    .iter()
                    .filter_map(|s| match &s.shape {
                        egui::Shape::Text(t) => Some(t.galley.text().to_owned()),
                        _ => None,
                    })
                    .collect();
                let title = if job == tab { ready } else { waiting };
                assert!(
                    texts.iter().any(|t| t == title),
                    "{tab:?} {job:?}: {texts:?}"
                );
            }
        }
    }

    #[derive(Debug)]
    struct Dropped(PathBuf);

    impl egui::DroppedFile for Dropped {
        fn path(&self) -> &Path {
            &self.0
        }

        fn bytes(&self) -> Result<Vec<u8>, String> {
            unimplemented!()
        }
    }

    #[test]
    fn the_overlay_names_the_tab_that_receives_the_files() {
        let dir = tempfile::tempdir().unwrap();
        let (note, vault) = (dir.path().join("note.txt"), dir.path().join("a.vault"));
        std::fs::write(&note, b"note").unwrap();
        std::fs::write(&vault, b"vault").unwrap();
        let samples = [
            vec![note.clone()],
            vec![vault.clone()],
            vec![vault, note],
            vec![dir.path().to_path_buf()],
        ];
        let screen = Rect::from_min_size(pos2(0.0, 0.0), vec2(1080.0, 760.0));
        for tab in Tab::ALL {
            for paths in &samples {
                let ctx = egui::Context::default();
                let mut app = isolated_app();
                app.state.select_tab(tab);
                let hovered = paths.iter().map(|p| egui::HoveredFile {
                    path: Some(p.clone()),
                    ..Default::default()
                });
                let input = egui::RawInput {
                    screen_rect: Some(screen),
                    hovered_files: hovered.collect(),
                    ..Default::default()
                };
                ctx.run_ui(input, |ui| app.render_ui(ui))
                    .textures_delta
                    .clear();
                let shown = app.shell.drop_target.as_ref().map(|(_, tab)| *tab);

                let dropped = paths
                    .iter()
                    .map(|p| Arc::new(Dropped(p.clone())) as egui::DroppedFileHandle);
                let input = egui::RawInput {
                    screen_rect: Some(screen),
                    dropped_files: dropped.collect(),
                    ..Default::default()
                };
                ctx.run_ui(input, |ui| app.render_ui(ui))
                    .textures_delta
                    .clear();
                assert_eq!(shown, Some(app.state.active_tab), "{tab:?} {paths:?}");
                let s = app.state.strings();
                assert_ne!(drop_text(shown, s).0, s.drop_any);
            }
        }
    }

    #[test]
    fn every_tab_has_one_place_in_the_rail_and_the_vault_entry_remembers_its_tab() {
        let listed: Vec<Tab> = Section::ALL
            .iter()
            .flat_map(|s| s.tabs())
            .copied()
            .collect();
        assert_eq!(listed, Tab::ALL);
        for section in Section::ALL {
            assert!(section.tabs().iter().all(|t| t.section() == section));
        }

        let ctx = egui::Context::default();
        let mut app = isolated_app();
        for tab in [Tab::Rekey, Tab::Encrypt] {
            app.state.select_tab(tab);
            run_frame(&ctx, &mut app, vec![]);
        }
        let click = |pressed| Event::PointerButton {
            pos: pos2(44.0, 170.0),
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        let point = Event::PointerMoved(pos2(44.0, 170.0));
        run_frame(&ctx, &mut app, vec![point, click(true)]);
        run_frame(&ctx, &mut app, vec![click(false)]);
        assert_eq!(app.state.active_tab, Tab::Rekey);
    }

    #[test]
    fn the_keyboard_reaches_every_entry_and_each_one_has_a_name() {
        let ctx = egui::Context::default();
        let mut app = isolated_app();
        app.state.set_status("note", false);
        let mut names = Vec::new();
        for _ in 0..40 {
            let input = egui::RawInput {
                screen_rect: Some(Rect::from_min_size(pos2(0.0, 0.0), vec2(1080.0, 760.0))),
                events: press(Key::Tab),
                ..Default::default()
            };
            let mut out = ctx.run_ui(input, |ui| app.render_ui(ui));
            out.textures_delta.clear();
            for event in out.platform_output.events {
                if let OutputEvent::FocusGained(info) = event {
                    names.push(info.label.unwrap_or_default());
                }
            }
        }
        let s = app.state.strings();
        let sections = Section::ALL.map(|section| section.label(s));
        let others = [
            s.nav_activity,
            s.btn_clear_session,
            s.lbl_lang_short,
            s.btn_choose_files,
            s.btn_choose_folder,
            s.btn_dismiss,
        ];
        for name in sections.iter().chain(&others) {
            assert!(names.iter().any(|n| n == name), "{name} in {names:?}");
        }
        assert!(names.iter().all(|n| !n.is_empty()), "{names:?}");
    }

    #[test]
    fn an_idle_window_does_not_redraw_itself() {
        let mut app = isolated_app();
        let ctx = egui::Context::default();
        let mut delay = Duration::ZERO;
        for frame in 0..240 {
            let input = egui::RawInput {
                time: Some(f64::from(frame) / 60.0),
                screen_rect: Some(Rect::from_min_size(pos2(0.0, 0.0), vec2(1080.0, 760.0))),
                ..Default::default()
            };
            let mut out = ctx.run_ui(input, |ui| app.render_ui(ui));
            out.textures_delta.clear();
            delay = out.viewport_output[&egui::ViewportId::ROOT].repaint_delay;
        }
        assert_eq!(delay, Duration::MAX);
    }
}
