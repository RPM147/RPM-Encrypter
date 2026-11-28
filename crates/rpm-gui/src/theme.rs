//! Refined Black–Graphite Grey–Cobalt Blue Dark/Light palette and reusable UI components.

use eframe::egui::{self, Color32, CornerRadius, Sense, Stroke, Visuals};
use rpm_storage::config::ThemeMode;

pub const ACCENT_DARK: Color32 = Color32::from_rgb(59, 130, 246);
pub const ACCENT_LIGHT: Color32 = Color32::from_rgb(37, 99, 235);

pub fn apply_theme(ctx: &egui::Context, mode: ThemeMode) {
    let mut visuals = match mode {
        ThemeMode::Dark => {
            let mut v = Visuals::dark();
            v.panel_fill = Color32::from_rgb(11, 13, 16);
            v.window_fill = Color32::from_rgb(20, 24, 31);
            v.extreme_bg_color = Color32::from_rgb(13, 16, 21);
            v.faint_bg_color = Color32::from_rgb(18, 22, 29);
            v.override_text_color = Some(Color32::from_rgb(230, 234, 240));
            v.weak_text_color = Some(Color32::from_rgb(138, 148, 166));
            v.window_stroke = Stroke::new(1.0_f32, Color32::from_rgb(40, 48, 62));

            v.widgets.noninteractive.bg_fill = Color32::from_rgb(22, 26, 34);
            v.widgets.noninteractive.weak_bg_fill = Color32::from_rgb(18, 22, 29);
            v.widgets.noninteractive.bg_stroke =
                Stroke::new(1.0_f32, Color32::from_rgb(37, 44, 56));
            v.widgets.noninteractive.fg_stroke =
                Stroke::new(1.0_f32, Color32::from_rgb(218, 224, 234));

            v.widgets.inactive.bg_fill = Color32::from_rgb(29, 34, 44);
            v.widgets.inactive.weak_bg_fill = Color32::from_rgb(29, 34, 44);
            v.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, Color32::from_rgb(46, 54, 68));
            v.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, Color32::from_rgb(220, 226, 236));

            v.widgets.hovered.bg_fill = Color32::from_rgb(39, 46, 60);
            v.widgets.hovered.weak_bg_fill = Color32::from_rgb(39, 46, 60);
            v.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, Color32::from_rgb(70, 84, 108));
            v.widgets.hovered.fg_stroke = Stroke::new(1.5_f32, Color32::WHITE);

            v.widgets.active.bg_fill = Color32::from_rgb(48, 58, 76);
            v.widgets.active.weak_bg_fill = Color32::from_rgb(48, 58, 76);
            v.widgets.active.bg_stroke = Stroke::new(1.0_f32, ACCENT_DARK);
            v.widgets.active.fg_stroke = Stroke::new(1.5_f32, Color32::WHITE);

            v.widgets.open.bg_fill = Color32::from_rgb(34, 41, 54);
            v.widgets.open.weak_bg_fill = Color32::from_rgb(34, 41, 54);
            v.widgets.open.bg_stroke = Stroke::new(1.0_f32, ACCENT_DARK);
            v.widgets.open.fg_stroke = Stroke::new(1.0_f32, Color32::WHITE);

            v.selection.bg_fill = Color32::from_rgb(30, 64, 138);
            v.selection.stroke = Stroke::new(1.0_f32, ACCENT_DARK);

            v.widgets.noninteractive.corner_radius = CornerRadius::same(6);
            v.widgets.inactive.corner_radius = CornerRadius::same(6);
            v.widgets.hovered.corner_radius = CornerRadius::same(6);
            v.widgets.active.corner_radius = CornerRadius::same(6);
            v.widgets.open.corner_radius = CornerRadius::same(6);
            v
        }
        ThemeMode::Light => {
            let mut v = Visuals::light();
            v.panel_fill = Color32::from_rgb(244, 246, 249);
            v.window_fill = Color32::from_rgb(255, 255, 255);
            v.extreme_bg_color = Color32::from_rgb(255, 255, 255);
            v.faint_bg_color = Color32::from_rgb(236, 240, 246);
            v.override_text_color = Some(Color32::from_rgb(17, 24, 39));
            v.weak_text_color = Some(Color32::from_rgb(100, 112, 130));
            v.window_stroke = Stroke::new(1.0_f32, Color32::from_rgb(212, 220, 232));

            v.widgets.noninteractive.bg_fill = Color32::from_rgb(255, 255, 255);
            v.widgets.noninteractive.weak_bg_fill = Color32::from_rgb(248, 250, 252);
            v.widgets.noninteractive.bg_stroke =
                Stroke::new(1.0_f32, Color32::from_rgb(216, 223, 233));

            v.widgets.inactive.bg_fill = Color32::from_rgb(236, 240, 246);
            v.widgets.inactive.weak_bg_fill = Color32::from_rgb(236, 240, 246);
            v.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, Color32::from_rgb(203, 213, 225));

            v.widgets.hovered.bg_fill = Color32::from_rgb(226, 232, 240);
            v.widgets.hovered.weak_bg_fill = Color32::from_rgb(226, 232, 240);
            v.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, Color32::from_rgb(148, 163, 184));

            v.widgets.active.bg_fill = Color32::from_rgb(212, 222, 238);
            v.widgets.active.weak_bg_fill = Color32::from_rgb(212, 222, 238);
            v.widgets.active.bg_stroke = Stroke::new(1.0_f32, ACCENT_LIGHT);

            v.selection.bg_fill = Color32::from_rgb(219, 234, 254);
            v.selection.stroke = Stroke::new(1.0_f32, ACCENT_LIGHT);

            v.widgets.noninteractive.corner_radius = CornerRadius::same(6);
            v.widgets.inactive.corner_radius = CornerRadius::same(6);
            v.widgets.hovered.corner_radius = CornerRadius::same(6);
            v.widgets.active.corner_radius = CornerRadius::same(6);
            v.widgets.open.corner_radius = CornerRadius::same(6);
            v
        }
    };
    visuals.window_corner_radius = CornerRadius::same(8);
    let egui_theme = match mode {
        ThemeMode::Dark => egui::Theme::Dark,
        ThemeMode::Light => egui::Theme::Light,
    };
    ctx.set_theme(egui_theme);
    ctx.set_visuals_of(egui_theme, visuals);

    ctx.style_mut_of(egui_theme, |style| {
        style.spacing.item_spacing = egui::vec2(8.0, 8.0);
        style.spacing.button_padding = egui::vec2(12.0, 6.0);
        style.spacing.window_margin = egui::Margin::same(16);
        let mut scroll = egui::style::ScrollStyle::floating();
        scroll.bar_width = 6.0;
        scroll.floating_width = 3.0;
        scroll.bar_inner_margin = 4.0;
        scroll.bar_outer_margin = 2.0;
        style.spacing.scroll = scroll;
    });
}

pub fn sidebar_fill(visuals: &Visuals) -> Color32 {
    if visuals.dark_mode {
        Color32::from_rgb(16, 19, 24)
    } else {
        Color32::from_rgb(255, 255, 255)
    }
}

pub fn sidebar_stroke(visuals: &Visuals) -> Stroke {
    if visuals.dark_mode {
        Stroke::new(1.0_f32, Color32::from_rgb(30, 36, 46))
    } else {
        Stroke::new(1.0_f32, Color32::from_rgb(218, 224, 234))
    }
}

pub fn card_frame(visuals: &Visuals) -> egui::Frame {
    let (fill, stroke) = if visuals.dark_mode {
        (
            Color32::from_rgb(22, 26, 34),
            Stroke::new(1.0_f32, Color32::from_rgb(37, 44, 56)),
        )
    } else {
        (
            Color32::from_rgb(255, 255, 255),
            Stroke::new(1.0_f32, Color32::from_rgb(216, 223, 233)),
        )
    };

    egui::Frame::NONE
        .fill(fill)
        .stroke(stroke)
        .corner_radius(CornerRadius::same(8))
        .inner_margin(egui::Margin::same(14))
}

/// Render a full-width card whose right edge stays flush with the parent column/container.
pub fn section_card<R>(ui: &mut egui::Ui, add_contents: impl FnOnce(&mut egui::Ui) -> R) -> R {
    card_frame(ui.visuals())
        .show(ui, |ui| {
            let inner = ui.available_width().floor().max(0.0);
            ui.set_min_width(inner);
            ui.set_max_width(inner);
            add_contents(ui)
        })
        .inner
}

/// Recessed surface for empty drag-and-drop zones and file lists.
pub fn dropzone_frame(visuals: &Visuals) -> egui::Frame {
    let (fill, stroke) = if visuals.dark_mode {
        (
            Color32::from_rgb(15, 18, 24),
            Stroke::new(1.0_f32, Color32::from_rgb(44, 53, 68)),
        )
    } else {
        (
            Color32::from_rgb(248, 250, 252),
            Stroke::new(1.0_f32, Color32::from_rgb(203, 213, 225)),
        )
    };

    egui::Frame::NONE
        .fill(fill)
        .stroke(stroke)
        .corner_radius(CornerRadius::same(6))
        .inner_margin(egui::Margin::same(10))
}

pub fn page_header(ui: &mut egui::Ui, title: &str, subtitle: Option<&str>) {
    ui.label(egui::RichText::new(title).size(19.0).strong());
    if let Some(sub) = subtitle {
        ui.add_space(2.0);
        ui.weak(sub);
    }
    ui.add_space(10.0);
}

pub fn section_title(ui: &mut egui::Ui, title: &str) {
    ui.label(egui::RichText::new(title).size(13.5).strong());
    ui.add_space(4.0);
}

pub fn accent_color(visuals: &Visuals) -> Color32 {
    if visuals.dark_mode {
        ACCENT_DARK
    } else {
        ACCENT_LIGHT
    }
}

pub fn semantic_ok(visuals: &Visuals) -> Color32 {
    if visuals.dark_mode {
        Color32::from_rgb(34, 197, 94)
    } else {
        Color32::from_rgb(22, 163, 74)
    }
}

pub fn semantic_warn(visuals: &Visuals) -> Color32 {
    if visuals.dark_mode {
        Color32::from_rgb(245, 158, 11)
    } else {
        Color32::from_rgb(217, 119, 6)
    }
}

pub fn semantic_err(visuals: &Visuals) -> Color32 {
    if visuals.dark_mode {
        Color32::from_rgb(239, 68, 68)
    } else {
        Color32::from_rgb(220, 38, 38)
    }
}

pub fn primary_button<'a>(text: &'a str, visuals: &Visuals) -> egui::Button<'a> {
    let fill = if visuals.dark_mode {
        Color32::from_rgb(37, 99, 235)
    } else {
        ACCENT_LIGHT
    };
    egui::Button::new(egui::RichText::new(text).strong().color(Color32::WHITE))
        .fill(fill)
        .stroke(Stroke::new(1.0_f32, Color32::from_rgb(59, 130, 246)))
        .corner_radius(CornerRadius::same(6))
        .min_size(egui::vec2(140.0, 34.0))
}

/// Flat sidebar navigation row with crisp cobalt-blue active indicator bar and right-aligned shortcut hint.
pub fn nav_button(
    ui: &mut egui::Ui,
    label: &str,
    shortcut_num: usize,
    selected: bool,
) -> egui::Response {
    let desired = egui::vec2(ui.available_width().floor().max(0.0), 34.0);
    let (rect, response) = ui.allocate_exact_size(desired, Sense::click());
    if ui.is_rect_visible(rect) {
        let dark = ui.visuals().dark_mode;
        let accent = accent_color(ui.visuals());
        let bg = if selected {
            if dark {
                Color32::from_rgba_unmultiplied(59, 130, 246, 36)
            } else {
                Color32::from_rgba_unmultiplied(37, 99, 235, 24)
            }
        } else if response.hovered() {
            if dark {
                Color32::from_rgb(26, 31, 40)
            } else {
                Color32::from_rgb(238, 242, 248)
            }
        } else {
            Color32::TRANSPARENT
        };

        let painter = ui.painter();
        if bg != Color32::TRANSPARENT {
            painter.rect_filled(rect, CornerRadius::same(6), bg);
        }
        if selected {
            let bar = egui::Rect::from_min_max(
                egui::pos2(rect.left() + 1.0, rect.top() + 6.0),
                egui::pos2(rect.left() + 4.0, rect.bottom() - 6.0),
            );
            painter.rect_filled(bar, CornerRadius::same(2), accent);
        }

        let text_color = if selected {
            if dark {
                Color32::WHITE
            } else {
                Color32::from_rgb(29, 78, 216)
            }
        } else if response.hovered() {
            ui.visuals().text_color()
        } else {
            ui.visuals().weak_text_color()
        };

        let label_font = egui::FontId::proportional(13.5);
        painter.text(
            egui::pos2(rect.left() + 14.0, rect.center().y),
            egui::Align2::LEFT_CENTER,
            label,
            label_font,
            text_color,
        );

        let key_color = if selected {
            accent
        } else {
            ui.visuals().weak_text_color().gamma_multiply(0.7)
        };
        painter.text(
            egui::pos2(rect.right() - 10.0, rect.center().y),
            egui::Align2::RIGHT_CENTER,
            format!("{shortcut_num}"),
            egui::FontId::monospace(11.0),
            key_color,
        );
    }
    response
}

/// Clean 4-segment password strength indicator (no oversized pill artifact when empty).
pub fn strength_meter(ui: &mut egui::Ui, frac: f32, color: Color32, label: &str) {
    let dark = ui.visuals().dark_mode;
    let empty_slot = if dark {
        Color32::from_rgb(35, 42, 54)
    } else {
        Color32::from_rgb(220, 226, 236)
    };
    let filled_count = if frac <= 0.0 {
        0
    } else if frac < 0.30 {
        1
    } else if frac < 0.65 {
        2
    } else if frac < 0.90 {
        3
    } else {
        4
    };

    ui.horizontal(|ui| {
        let total_w = (ui.available_width() - 76.0).clamp(96.0, 160.0);
        let height = 6.0_f32;
        let gap = 4.0_f32;
        let (rect, _) = ui.allocate_exact_size(egui::vec2(total_w, 14.0), Sense::hover());
        if ui.is_rect_visible(rect) {
            let seg_w = (total_w - gap * 3.0) / 4.0;
            let top = rect.center().y - height * 0.5;
            let painter = ui.painter();
            for i in 0..4 {
                let x = rect.left() + (i as f32) * (seg_w + gap);
                let seg = egui::Rect::from_min_size(egui::pos2(x, top), egui::vec2(seg_w, height));
                let seg_color = if i < filled_count { color } else { empty_slot };
                painter.rect_filled(seg, CornerRadius::same(3), seg_color);
            }
        }
        if frac > 0.0 {
            ui.colored_label(color, egui::RichText::new(label).small().strong());
        } else {
            ui.weak(egui::RichText::new(label).small());
        }
    });
}

/// Sleek horizontal progress bar without egui's oversized rounded capsule artifact at 0%.
pub fn slim_progress_bar(
    ui: &mut egui::Ui,
    frac: f32,
    width: f32,
    fill: Color32,
    show_pct: bool,
) -> egui::Response {
    let clamped = frac.clamp(0.0, 1.0);
    let dark = ui.visuals().dark_mode;
    let track_color = if dark {
        Color32::from_rgb(32, 39, 51)
    } else {
        Color32::from_rgb(220, 226, 236)
    };
    let bar_h = 8.0_f32;
    let total_w = if show_pct { width + 40.0 } else { width };
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(total_w, 18.0), Sense::hover());
    if ui.is_rect_visible(rect) {
        let track = egui::Rect::from_min_size(
            egui::pos2(rect.left(), rect.center().y - bar_h * 0.5),
            egui::vec2(width, bar_h),
        );
        let painter = ui.painter();
        painter.rect_filled(track, CornerRadius::same(4), track_color);
        let fill_w = width * clamped;
        if fill_w >= 2.0 {
            let filled = egui::Rect::from_min_size(track.min, egui::vec2(fill_w, bar_h));
            painter.rect_filled(filled, CornerRadius::same(4), fill);
        }
        if show_pct {
            let pct = (clamped * 100.0).round() as u8;
            painter.text(
                egui::pos2(track.right() + 8.0, rect.center().y),
                egui::Align2::LEFT_CENTER,
                format!("{pct}%"),
                egui::FontId::monospace(11.5),
                ui.visuals().weak_text_color(),
            );
        }
    }
    resp
}

/// Uniform horizontal gap between a form row's label cell and its input control.
pub const FORM_COL_GAP: f32 = 12.0;
/// Uniform width for trailing form action buttons (`Browse...`, `Show`/`Hide`, `Gözat...`, `Göster`/`Gizle`).
pub const FORM_ACTION_BTN_WIDTH: f32 = 96.0;
/// Standard maximum width for single-line form input fields.
pub const FORM_MAX_FIELD_WIDTH: f32 = 440.0;

#[cfg(test)]
#[derive(Clone, Debug)]
pub struct FormWidgetMetric {
    pub group: &'static str,
    pub is_button: bool,
    pub rect: egui::Rect,
}

#[cfg(test)]
thread_local! {
    static FORM_METRICS: std::cell::RefCell<Option<Vec<FormWidgetMetric>>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
pub fn capture_form_metrics<R>(f: impl FnOnce() -> R) -> (R, Vec<FormWidgetMetric>) {
    FORM_METRICS.with(|slot| *slot.borrow_mut() = Some(Vec::new()));
    let res = f();
    let metrics = FORM_METRICS.with(|slot| slot.borrow_mut().take().unwrap_or_default());
    (res, metrics)
}

#[cfg(test)]
fn record_form_metric(group: &'static str, is_button: bool, rect: egui::Rect) {
    FORM_METRICS.with(|slot| {
        if let Some(ref mut vec) = *slot.borrow_mut() {
            vec.push(FormWidgetMetric {
                group,
                is_button,
                rect,
            });
        }
    });
}

/// Consistent height for paired single-line inputs and trailing action buttons.
pub fn form_control_height(ui: &egui::Ui) -> f32 {
    let text_h = ui.text_style_height(&egui::TextStyle::Body);
    (text_h + ui.spacing().button_padding.y * 2.0)
        .ceil()
        .max(28.0)
}

/// Compute a uniform label-column width that fits all `labels` in the active font without wrapping.
pub fn form_label_width(ui: &egui::Ui, labels: &[&str], min_width: f32) -> f32 {
    let font = egui::TextStyle::Body.resolve(ui.style());
    let max_w = labels
        .iter()
        .map(|text| {
            ui.painter()
                .layout_no_wrap((*text).to_owned(), font.clone(), Color32::WHITE)
                .size()
                .x
        })
        .fold(0.0_f32, f32::max);
    (max_w + 14.0).ceil().max(min_width)
}

/// Compute a uniform single-line input width for a container of width `avail_w`, reserving space
/// for the label column (when `label_w > 0.0`) and a trailing action button so rows with and
/// without trailing buttons share identical left/right edges without overflowing narrow widths.
pub fn form_field_width(avail_w: f32, label_w: f32, max_field_w: f32, item_spacing_x: f32) -> f32 {
    let reserved = if label_w > 0.0 {
        label_w + FORM_COL_GAP + item_spacing_x + FORM_ACTION_BTN_WIDTH
    } else {
        item_spacing_x + FORM_ACTION_BTN_WIDTH
    };
    let available = (avail_w - reserved).floor().max(0.0);
    if available <= 60.0 {
        available.max(48.0)
    } else {
        available.min(max_field_w)
    }
}

/// Render a form row with a fixed-width, vertically centered label cell followed by `add_control`.
pub fn form_row<R>(
    ui: &mut egui::Ui,
    label: &str,
    label_w: f32,
    row_h: f32,
    add_control: impl FnOnce(&mut egui::Ui) -> R,
) -> R {
    let orig_spacing_x = ui.spacing().item_spacing.x;
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 0.0;
        ui.allocate_ui_with_layout(
            egui::vec2(label_w, row_h),
            egui::Layout::left_to_right(egui::Align::Center),
            |ui| {
                ui.set_min_size(egui::vec2(label_w, row_h));
                ui.set_max_width(label_w);
                ui.add(egui::Label::new(label).extend());
            },
        );
        ui.add_space(FORM_COL_GAP);
        ui.spacing_mut().item_spacing.x = orig_spacing_x;
        add_control(ui)
    })
    .inner
}

/// Single-line form text input sized to exact `(field_w, row_h)` and vertically centered.
pub fn form_text_edit(
    ui: &mut egui::Ui,
    _group: &'static str,
    text: &mut String,
    field_w: f32,
    row_h: f32,
    password: bool,
) -> egui::Response {
    let resp = ui.add(
        egui::TextEdit::singleline(text)
            .password(password)
            .desired_width(field_w)
            .min_size(egui::vec2(field_w, row_h))
            .align(egui::Align2::LEFT_CENTER),
    );
    #[cfg(test)]
    record_form_metric(_group, false, resp.rect);
    resp
}

/// Trailing form action button (`Browse...`, `Show`/`Hide`, etc.) matching the paired input height.
pub fn form_action_button(
    ui: &mut egui::Ui,
    _group: &'static str,
    label: &str,
    row_h: f32,
) -> egui::Response {
    let resp = ui.add(egui::Button::new(label).min_size(egui::vec2(FORM_ACTION_BTN_WIDTH, row_h)));
    #[cfg(test)]
    record_form_metric(_group, true, resp.rect);
    resp
}
