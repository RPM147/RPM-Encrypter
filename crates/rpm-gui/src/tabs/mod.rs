use std::path::PathBuf;

use eframe::egui::{self, accesskit::Role, vec2, Rect, Sense, WidgetInfo};

use rpm_storage::config::AppLanguage;

use crate::dial::{self, Dial};
use crate::i18n::Strings;
use crate::icons::{Icon, IconButton};
use crate::state::{strength_from_score, PasswordStrengthCache};
use crate::theme;

pub mod decrypt;
pub mod encrypt;
pub mod inspect;
pub mod password;
pub mod rekey;
pub mod settings;
mod shamir;
pub mod tools;
pub mod update;

/// Place of the dial of [`empty_state`], if it was visible in this or the last frame.
#[derive(Clone, Copy)]
pub(crate) struct DialPlace {
    pub center: egui::Pos2,
    pub radius: f32,
    frame: u64,
}

impl DialPlace {
    fn id() -> egui::Id {
        egui::Id::unique("empty_state_dial")
    }

    pub(crate) fn current(ctx: &egui::Context) -> Option<Self> {
        ctx.data(|d| d.get_temp::<Self>(Self::id()))
            .filter(|place| place.frame + 1 >= ctx.cumulative_frame_nr())
    }
}

/// First view of a tab that waits for files: the dial, one line and the buttons. After a job the
/// lock turns: a new vault is closed, an extracted one open. Returns the index of the clicked
/// button. The dial does the same as the first one.
pub(crate) fn empty_state(
    ui: &mut egui::Ui,
    title: &str,
    lock_open: bool,
    just_done: bool,
    buttons: &[&str],
) -> Option<usize> {
    const TITLE: f32 = 32.0;
    const BUTTON: f32 = 40.0;
    let ctx = ui.ctx().clone();
    let p = theme::palette(ui.visuals());
    let height = (ui.clip_rect().bottom() - ui.cursor().top()).max(0.0);
    let (title_gap, button_gap) = if height < 260.0 {
        (14.0, 12.0)
    } else {
        (26.0, 22.0)
    };
    let text_block = title_gap + TITLE + button_gap + BUTTON;
    let radius = ((height - text_block - 48.0) * 0.5).clamp(40.0, 132.0);
    ui.add_space(((height - text_block - radius * 2.0) * 0.42).max(8.0));

    let mut clicked = None;
    ui.vertical_centered(|ui| {
        ui.spacing_mut().item_spacing.y = 0.0;
        let (rect, response) = ui.allocate_exact_size(vec2(radius, radius) * 2.0, Sense::click());
        response.widget_info(|| WidgetInfo::labeled(Role::Button, true, title));
        if response.clicked() {
            clicked = Some(0);
        }
        let id = response.id;
        let hover = ctx.animate_bool_with_time(id, response.hovered(), 0.2);
        let done = ctx.animate_bool_with_time(id.with("done"), just_done, 0.3);
        let open = ctx.animate_bool_with_time(id.with("open"), lock_open != just_done, 0.25);

        // The ring lights up once when the view appears.
        const SWEEP: f64 = 1.1;
        let now = ui.input(|i| i.time);
        let start = ui.data_mut(|d| *d.get_temp_mut_or(id.with("start"), now));
        let t = ((now - start) / SWEEP).clamp(0.0, 1.0) as f32;
        if t < 1.0 {
            ctx.request_repaint();
        }
        let sweep = egui::emath::easing::cubic_out((t / 0.65).min(1.0));
        let fade = ((t - 0.55) / 0.45).clamp(0.0, 1.0);
        let look = Dial {
            progress: if done > 0.0 { done } else { sweep.max(hover) },
            fade: if done > 0.0 {
                0.0
            } else {
                fade * (1.0 - hover)
            },
            open,
            glow: 0.45 + 0.55 * hover.max(done),
            tone: (done > 0.0).then_some(p.ok_mark),
            ..Dial::default()
        };
        dial::paint(ui.painter(), rect.center(), radius, p, look);
        let place = DialPlace {
            center: rect.center(),
            radius,
            frame: ctx.cumulative_frame_nr(),
        };
        ui.data_mut(|d| d.insert_temp(DialPlace::id(), place));
        theme::focus_ring(ui, &response, rect, 132);

        ui.add_space(title_gap);
        let text = theme::semibold(&ctx, title, 24.0);
        ui.add(egui::Label::new(text).selectable(false));
        ui.add_space(button_gap);
        if let Some(i) = centered_buttons(ui, buttons, BUTTON) {
            clicked = Some(i);
        }
        ui.add_space(12.0);
    });
    clicked
}

/// One main button and further ones next to it, in the middle of the page.
fn centered_buttons(ui: &mut egui::Ui, labels: &[&str], height: f32) -> Option<usize> {
    let mut clicked = None;
    let id = ui.scope_id().with("centered_buttons");
    // The width of the row is known after the first frame.
    let known: Option<f32> = ui.data(|d| d.get_temp(id));
    let width = known.unwrap_or(ui.available_width());
    let row = ui.allocate_ui_with_layout(
        vec2(width.min(ui.available_width()), height),
        egui::Layout::left_to_right(egui::Align::Center),
        |ui| {
            ui.spacing_mut().item_spacing.x = 10.0;
            if known.is_none() {
                ui.set_invisible();
                ui.ctx().request_discard("center the buttons");
            }
            let mut used = Rect::NOTHING;
            for (i, label) in labels.iter().enumerate() {
                let response = if i == 0 {
                    ui.add(theme::primary_button(label, ui.visuals()))
                } else {
                    ui.add(theme::secondary_button(label))
                };
                #[cfg(test)]
                if i == 0 {
                    let visible = response.rect.intersect(ui.clip_rect());
                    theme::record_form_metric("opening_main", true, visible);
                }
                used = used.union(response.rect);
                if response.clicked() {
                    clicked = Some(i);
                }
            }
            used.width()
        },
    );
    if known != Some(row.inner) {
        ui.data_mut(|d| d.insert_temp(id, row.inner));
    }
    clicked
}

/// A new password and its repetition, next to each other where there is room.
pub(crate) struct NewPassword<'a> {
    pub group: &'static str,
    pub name: &'a str,
    pub password: &'a mut String,
    pub confirm: &'a mut String,
    pub shown: &'a mut bool,
    pub cache: &'a mut PasswordStrengthCache,
}

impl NewPassword<'_> {
    /// Returns whether the password changed, and its strength.
    pub fn show(
        self,
        ui: &mut egui::Ui,
        s: &'static Strings,
        lang: AppLanguage,
    ) -> (bool, Option<zxcvbn::Score>) {
        // Both columns keep the line below the field, so nothing moves while the user types.
        const NOTE: f32 = 18.0;
        let Self {
            group,
            name,
            password,
            confirm,
            shown,
            cache,
        } = self;
        let masked = !*shown;
        let mut texts = (password, confirm);
        let (out, ()) = theme::columns(
            ui,
            &mut texts,
            |ui, (password, _)| {
                let eye = Some((shown, s));
                let (field, _) = theme::secret_field(ui, group, name, None, password, masked, eye);
                let changed = field.changed();
                let score = cache.score(password);
                let (label, frac) = strength_from_score(score, lang);
                theme::strength_meter(ui, frac, label);
                (changed, score)
            },
            |ui, (password, confirm)| {
                theme::secret_field(ui, group, s.lbl_confirm, None, confirm, masked, None);
                let row = vec2(ui.available_width(), NOTE);
                let layout = egui::Layout::left_to_right(egui::Align::Center);
                ui.allocate_ui_with_layout(row, layout, |ui| {
                    ui.set_min_height(NOTE);
                    if confirm.is_empty() {
                        return;
                    }
                    let p = theme::palette(ui.visuals());
                    let (icon, color, text) = if *confirm == *password {
                        (Icon::Check, p.ok, s.pw_match)
                    } else {
                        (Icon::Close, p.err, s.pw_mismatch)
                    };
                    ui.spacing_mut().item_spacing.x = 5.0;
                    ui.add(theme::IconMark::new(icon).size(13.0).color(color));
                    ui.colored_label(color, egui::RichText::new(text).small());
                });
            },
        );
        out
    }
}

pub(crate) fn is_weak(score: Option<zxcvbn::Score>) -> bool {
    score.is_some_and(|score| score < zxcvbn::Score::Two)
}

/// Says that the password is weak. The box next to it accepts it.
pub(crate) fn weak_password_row(ui: &mut egui::Ui, allow: &mut bool, s: &'static Strings) {
    ui.horizontal_wrapped(|ui| {
        ui.colored_label(theme::semantic_warn(ui.visuals()), s.warn_weak_pw);
        ui.add_space(8.0);
        let _check = theme::check(ui, allow, s.chk_allow_weak_pw);
        #[cfg(test)]
        theme::record_form_metric("accept_weak", true, _check.rect);
    });
}

/// What opens a vault: a password with an optional keyfile, or the recovery words.
pub(crate) struct Unlock<'a> {
    pub group: &'static str,
    pub name: &'a str,
    pub password: &'a mut String,
    pub shown: &'a mut bool,
    pub keyfile: &'a mut Option<PathBuf>,
    /// Whether the words are used, and the words. None where only a password works.
    pub words: Option<(&'a mut bool, &'a mut String)>,
    /// Put the cursor into the field once.
    pub focus: &'a mut bool,
}

impl Unlock<'_> {
    pub fn show(self, ui: &mut egui::Ui, s: &'static Strings) {
        let Self {
            group,
            name,
            password,
            shown,
            keyfile,
            words,
            focus,
        } = self;
        let take_focus = |ui: &egui::Ui, focus: &mut bool, field: &egui::Response| {
            if std::mem::take(focus) {
                field.request_focus();
                // The name above the field shall be visible too.
                ui.scroll_to_rect(field.rect.expand2(vec2(0.0, 48.0)), None);
            }
        };
        let mut switch = None;
        if let Some((use_words, phrase)) = words {
            if *use_words {
                let help = Some(s.words_help);
                let link = Some(s.unlock_with_password);
                let (field, back) =
                    theme::linked_field(ui, s.words_name, help, link, |ui, label| {
                        let font = egui::TextStyle::Monospace;
                        theme::lines_field(ui, label, phrase, 3, font, s.words_hint)
                    });
                #[cfg(test)]
                theme::record_form_metric("words", false, field.rect);
                take_focus(ui, focus, &field);
                *use_words = !back;
                return;
            }
            switch = Some(use_words);
        }
        let link = switch.is_some().then_some(s.unlock_with_words);
        let mut state = (password, keyfile);
        let ((field, to_words), ()) = theme::columns(
            ui,
            &mut state,
            |ui, (password, _)| {
                let masked = !*shown;
                theme::secret_field(ui, group, name, link, password, masked, Some((shown, s)))
            },
            |ui, (_, keyfile)| {
                let help = Some(s.keyfile_help_unlock);
                theme::keyfile_field(ui, group, s.opt_keyfile, help, keyfile, s);
            },
        );
        take_focus(ui, focus, &field);
        if let Some(use_words) = switch {
            *use_words = to_words;
        }
    }
}

fn vault_dialog() -> rfd::FileDialog {
    rfd::FileDialog::new()
        .add_filter("RPM Vault", &["vault", "001"])
        .add_filter("All Files", &["*"])
}

pub(crate) fn pick_vault() -> Option<PathBuf> {
    vault_dialog().pick_file()
}

/// The vault that a page works on, with its actions on the right side. Returns whether another
/// one is wanted.
pub(crate) fn vault_card(
    ui: &mut egui::Ui,
    path: &str,
    s: &'static Strings,
    add_actions: impl FnOnce(&mut egui::Ui),
) -> bool {
    theme::section_card(ui, |ui| {
        let row = vec2(ui.available_width(), theme::form_control_height(ui));
        let layout = egui::Layout::right_to_left(egui::Align::Center);
        ui.allocate_ui_with_layout(row, layout, |ui| {
            let change = ui.add(theme::row_button(ui, s.btn_change_vault));
            #[cfg(test)]
            theme::record_form_metric("vault_card", true, change.rect);
            add_actions(ui);
            ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                path_line(ui, Icon::Vault, std::path::Path::new(path));
            });
            change.clicked()
        })
        .inner
    })
}

pub(crate) enum AddSources {
    Files,
    Folder,
}

/// Title with the buttons that fill the list, and the list below it.
pub(crate) fn sources(
    ui: &mut egui::Ui,
    s: &'static Strings,
    (id, title, help): (&'static str, &str, Option<&str>),
    paths: &mut Vec<PathBuf>,
) -> Option<AddSources> {
    let mut add = None;
    ui.horizontal(|ui| {
        let title = theme::semibold(ui.ctx(), title, 14.0);
        let _title = ui.label(title);
        #[cfg(test)]
        theme::record_form_metric("files_header", false, _title.rect);
        if let Some(help) = help {
            theme::help(ui, help);
        }
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if paths.len() > 1 && ui.button(s.btn_clear_list).clicked() {
                paths.clear();
            }
            if ui.button(s.btn_add_folder).clicked() {
                add = Some(AddSources::Folder);
            }
            let files = ui.button(s.btn_add_files);
            #[cfg(test)]
            theme::record_form_metric("files_header", true, files.rect);
            if files.clicked() {
                add = Some(AddSources::Files);
            }
        });
    });
    if !paths.is_empty() {
        ui.add_space(4.0);
        // Half of the next row shows that there are more.
        file_list(ui, id, 151.0, paths, s.btn_remove);
    }
    add
}

/// List of selected files: the name first, then its folder.
pub(crate) fn file_list(
    ui: &mut egui::Ui,
    id_salt: &str,
    max_height: f32,
    paths: &mut Vec<PathBuf>,
    remove_label: &str,
) {
    const ROW: f32 = 32.0;
    let mut remove_idx = None;
    theme::dropzone_frame(ui.visuals()).show(ui, |ui| {
        let inner = ui.available_width().floor().max(0.0);
        ui.set_min_width(inner);
        ui.set_max_width(inner);
        ui.spacing_mut().item_spacing.y = 2.0;
        egui::ScrollArea::vertical()
            .id_salt(id_salt)
            .auto_shrink([false, true])
            .max_height(max_height)
            .show_rows(ui, ROW, paths.len(), |ui, range| {
                for i in range {
                    let path = &paths[i];
                    ui.push_id(i, |ui| {
                        let row = vec2(ui.available_width(), ROW);
                        let layout = egui::Layout::right_to_left(egui::Align::Center);
                        ui.allocate_ui_with_layout(row, layout, |ui| {
                            let remove = IconButton::new(Icon::Close, remove_label);
                            if ui.add(remove.size(26.0).icon_size(14.0)).clicked() {
                                remove_idx = Some(i);
                            }
                            ui.with_layout(
                                egui::Layout::left_to_right(egui::Align::Center),
                                |ui| {
                                    file_name(ui, path);
                                },
                            );
                        });
                    });
                }
            });
    });
    if let Some(idx) = remove_idx {
        paths.remove(idx);
    }
}

fn file_name(ui: &mut egui::Ui, path: &std::path::Path) {
    let id = egui::Id::unique(("is_dir", path));
    // Ask the disk once. The answer decides only the icon.
    let is_dir = ui.data_mut(|d| *d.get_temp_mut_or_insert_with(id, || path.is_dir()));
    path_line(ui, if is_dir { Icon::Folder } else { Icon::File }, path);
}

/// Main button of a card on the Tools page. Returns whether it was clicked.
fn tool_main<'a>(ui: &mut egui::Ui, enabled: bool, button: impl egui::Widget + 'a) -> bool {
    let response = ui.add_enabled(enabled, button);
    #[cfg(test)]
    theme::record_form_metric("tool_main", true, response.rect);
    response.clicked()
}

/// One line for a path: an icon, the name and its folder.
fn path_line(ui: &mut egui::Ui, icon: Icon, path: &std::path::Path) {
    let full = path.to_string_lossy();
    ui.add(theme::IconMark::new(icon));
    let (Some(name), Some(folder)) = (path.file_name(), path.parent()) else {
        ui.add(egui::Label::new(full.as_ref()).truncate())
            .on_hover_text(full.as_ref());
        return;
    };
    let mut text = egui::text::LayoutJob::default();
    let body = egui::TextStyle::Body.resolve(ui.style());
    let small = egui::TextStyle::Small.resolve(ui.style());
    let format = |font, color| egui::TextFormat {
        valign: egui::Align::Center,
        ..egui::TextFormat::simple(font, color)
    };
    let p = theme::palette(ui.visuals());
    text.append(&name.to_string_lossy(), 0.0, format(body, p.text));
    text.append(&folder.to_string_lossy(), 10.0, format(small, p.muted));
    ui.add(egui::Label::new(text).truncate())
        .on_hover_text(full.as_ref());
}

/// One page without the rest of the window, for tests that click on it.
#[cfg(test)]
pub(crate) mod test_page {
    use std::sync::{atomic::AtomicBool, mpsc, Arc};

    use eframe::egui::{self, Event, Shape};

    use crate::state::{AppState, WorkerUpdate};
    use crate::theme::{self, FormWidgetMetric};

    type Draw = fn(&mut egui::Ui, &egui::Context, &mut AppState, Channel<'_>);
    pub(crate) type Channel<'a> = (&'a mpsc::Sender<WorkerUpdate>, &'a Arc<AtomicBool>);

    pub(crate) struct Page {
        pub state: AppState,
        pub ctx: egui::Context,
        /// Keeps the channel open for workers that a click starts.
        _updates: mpsc::Receiver<WorkerUpdate>,
        tx: mpsc::Sender<WorkerUpdate>,
        cancel: Arc<AtomicBool>,
        draw: Draw,
    }

    fn texts(shape: &Shape, out: &mut Vec<(String, egui::Pos2)>) {
        match shape {
            Shape::Text(t) => out.push((
                t.galley.text().to_owned(),
                t.visual_bounding_rect().center(),
            )),
            Shape::Vec(shapes) => shapes.iter().for_each(|shape| texts(shape, out)),
            _ => {}
        }
    }

    impl Page {
        pub(crate) fn new(state: AppState, draw: Draw) -> Self {
            let (tx, _updates) = mpsc::channel();
            Self {
                state,
                ctx: egui::Context::default(),
                _updates,
                tx,
                cancel: Arc::new(AtomicBool::new(false)),
                draw,
            }
        }

        /// Every text of the next frame with its place, and the recorded parts of the forms.
        pub(crate) fn frame(
            &mut self,
            events: Vec<Event>,
        ) -> (Vec<(String, egui::Pos2)>, Vec<FormWidgetMetric>) {
            let size = egui::vec2(1000.0, 3000.0);
            let input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, size)),
                events,
                ..Default::default()
            };
            let ctx = self.ctx.clone();
            let (mut out, metrics) = theme::capture_form_metrics(|| {
                ctx.run_ui(input, |ui| {
                    let channel = (&self.tx, &self.cancel);
                    (self.draw)(ui, &ctx, &mut self.state, channel);
                })
            });
            out.textures_delta.clear();
            let mut found = Vec::new();
            for shape in &out.shapes {
                texts(&shape.shape, &mut found);
            }
            (found, metrics)
        }

        /// Frames until opened cards are fully open.
        pub(crate) fn settle(&mut self) -> Vec<(String, egui::Pos2)> {
            for _ in 0..30 {
                self.frame(vec![]);
            }
            self.frame(vec![]).0
        }

        pub(crate) fn click_at(&mut self, pos: egui::Pos2) {
            self.frame(vec![Event::PointerMoved(pos)]);
            for pressed in [true, false] {
                self.frame(vec![Event::PointerButton {
                    pos,
                    button: egui::PointerButton::Primary,
                    pressed,
                    modifiers: egui::Modifiers::NONE,
                }]);
            }
        }

        /// Click on the only text that reads like this.
        pub(crate) fn click(&mut self, text: &str) {
            let all = self.settle();
            let found: Vec<_> = all.iter().filter(|(t, _)| t == text).collect();
            assert_eq!(found.len(), 1, "{text}: {all:?}");
            self.click_at(found[0].1);
        }

        pub(crate) fn shows(&mut self, text: &str) -> bool {
            self.settle().iter().any(|(t, _)| t == text)
        }
    }
}
