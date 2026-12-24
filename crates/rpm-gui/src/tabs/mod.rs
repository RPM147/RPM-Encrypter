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
                let changed =
                    theme::secret_field(ui, group, name, password, masked, Some((shown, s)));
                let score = cache.score(password);
                let (label, frac) = strength_from_score(score, lang);
                theme::strength_meter(ui, frac, label);
                (changed, score)
            },
            |ui, (password, confirm)| {
                theme::secret_field(ui, group, s.lbl_confirm, confirm, masked, None);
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
    let full = path.to_string_lossy();
    let id = egui::Id::unique(("is_dir", path));
    // Ask the disk once. The answer decides only the icon.
    let is_dir = ui.data_mut(|d| *d.get_temp_mut_or_insert_with(id, || path.is_dir()));
    let icon = if is_dir { Icon::Folder } else { Icon::File };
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
