//! Colours, spacing and the shared widgets of every screen.

use eframe::egui::{
    self, accesskit::Role, Color32, CornerRadius, Mesh, Pos2, Rect, Sense, Shape, Stroke, Visuals,
    WidgetInfo,
};
use rpm_storage::config::ThemeMode;
use zeroize::Zeroize;

use crate::i18n::Strings;
use crate::icons::{self, Icon, IconButton};

/// Every colour of one theme. The blue of the logo is the only accent: it marks the main
/// action, the current selection and the dial.
#[derive(Debug)]
pub struct Palette {
    /// Window background.
    pub bg: Color32,
    /// Sections on the background.
    pub surface: Color32,
    /// Buttons and floating cards.
    pub raised: Color32,
    pub hover: Color32,
    pub pressed: Color32,
    /// Text fields and lists.
    pub field: Color32,
    pub line: Color32,
    pub line_strong: Color32,
    pub text: Color32,
    pub muted: Color32,
    pub accent: Color32,
    /// Background of a selected item.
    pub accent_soft: Color32,
    /// Gradient of the main button and the dial, from top to bottom.
    pub blue_top: Color32,
    pub blue_bottom: Color32,
    pub on_blue: Color32,
    pub ok: Color32,
    pub warn: Color32,
    pub err: Color32,
    /// Marks of the dial after a job. On a light background the text colours look muddy.
    pub ok_mark: Color32,
    pub err_mark: Color32,
    pub shadow: Color32,
}

const fn rgb(hex: u32) -> Color32 {
    Color32::from_rgb((hex >> 16) as u8, (hex >> 8) as u8, hex as u8)
}

pub static DARK: Palette = Palette {
    bg: rgb(0x0B0D12),
    surface: rgb(0x12151C),
    raised: rgb(0x1C212B),
    hover: rgb(0x262D3A),
    pressed: rgb(0x303949),
    field: rgb(0x0B0E13),
    line: rgb(0x232935),
    line_strong: rgb(0x3A4456),
    text: rgb(0xEDF0F5),
    muted: rgb(0x98A2B3),
    accent: rgb(0x6AA6FF),
    accent_soft: rgb(0x14274A),
    blue_top: rgb(0x1F6FF5),
    blue_bottom: rgb(0x1648E8),
    on_blue: Color32::WHITE,
    ok: rgb(0x43D391),
    warn: rgb(0xF2B04B),
    err: rgb(0xFF7A7A),
    ok_mark: rgb(0x43D391),
    err_mark: rgb(0xFF7A7A),
    shadow: Color32::from_black_alpha(140),
};

pub static LIGHT: Palette = Palette {
    bg: rgb(0xF3F5F9),
    surface: rgb(0xFFFFFF),
    raised: rgb(0xEBEFF5),
    hover: rgb(0xDFE5EE),
    pressed: rgb(0xD0D8E5),
    field: rgb(0xF7F9FC),
    line: rgb(0xDDE3EC),
    line_strong: rgb(0xB4BFCE),
    text: rgb(0x11151C),
    muted: rgb(0x566072),
    accent: rgb(0x1A55E3),
    accent_soft: rgb(0xDDE8FF),
    blue_top: rgb(0x1F6FF5),
    blue_bottom: rgb(0x1648E8),
    on_blue: Color32::WHITE,
    ok: rgb(0x0B6E40),
    warn: rgb(0x875200),
    err: rgb(0xBE2329),
    ok_mark: rgb(0x1FB573),
    err_mark: rgb(0xEB4D52),
    shadow: Color32::from_black_alpha(36),
};

pub fn palette(visuals: &Visuals) -> &'static Palette {
    if visuals.dark_mode {
        &DARK
    } else {
        &LIGHT
    }
}

/// Width of the navigation rail.
pub const RAIL_WIDTH: f32 = 88.0;
/// Wider windows keep the content at this width, in the middle.
pub const CONTENT_MAX_WIDTH: f32 = 1040.0;
/// Inner margin of [`section_card`].
pub const CARD_PADDING: f32 = 18.0;
const RADIUS: u8 = 8;
const CARD_RADIUS: u8 = 12;

pub fn apply_theme(ctx: &egui::Context, mode: ThemeMode) {
    let (mut v, p, egui_theme) = match mode {
        ThemeMode::Dark => (Visuals::dark(), &DARK, egui::Theme::Dark),
        ThemeMode::Light => (Visuals::light(), &LIGHT, egui::Theme::Light),
    };
    v.panel_fill = p.bg;
    v.window_fill = p.surface;
    v.window_stroke = Stroke::new(1.0_f32, p.line);
    v.window_corner_radius = CornerRadius::same(16);
    v.menu_corner_radius = CornerRadius::same(10);
    v.extreme_bg_color = p.field;
    v.faint_bg_color = p.surface;
    v.code_bg_color = p.raised;
    v.override_text_color = Some(p.text);
    v.weak_text_color = Some(p.muted);
    v.warn_fg_color = p.warn;
    v.error_fg_color = p.err;
    v.hyperlink_color = p.accent;
    v.selection.bg_fill = p.accent_soft;
    v.selection.stroke = Stroke::new(1.0_f32, p.accent);
    v.window_shadow = egui::Shadow {
        offset: [0, 16],
        blur: 48,
        spread: 0,
        color: p.shadow,
    };
    v.popup_shadow = egui::Shadow {
        offset: [0, 8],
        blur: 24,
        spread: 0,
        color: p.shadow,
    };
    v.slider_trailing_fill = true;
    v.collapsing_header_frame = false;
    v.indent_has_left_vline = false;

    let w = &mut v.widgets;
    for (state, fill, line) in [
        (&mut w.noninteractive, p.surface, p.line),
        (&mut w.inactive, p.raised, p.line),
        (&mut w.hovered, p.hover, p.line_strong),
        (&mut w.active, p.pressed, p.line_strong),
        (&mut w.open, p.hover, p.line_strong),
    ] {
        state.bg_fill = fill;
        state.weak_bg_fill = fill;
        state.bg_stroke = Stroke::new(1.0_f32, line);
        state.fg_stroke = Stroke::new(1.25_f32, p.text);
        state.corner_radius = CornerRadius::same(RADIUS);
        state.expansion = 0.0;
    }

    ctx.set_theme(egui_theme);
    ctx.set_visuals_of(egui_theme, v);
    ctx.style_mut_of(egui_theme, |style| {
        use egui::{FontId, TextStyle};
        style
            .text_styles
            .insert(TextStyle::Body, FontId::proportional(14.0));
        style
            .text_styles
            .insert(TextStyle::Button, FontId::proportional(14.0));
        style
            .text_styles
            .insert(TextStyle::Small, FontId::proportional(12.0));
        style
            .text_styles
            .insert(TextStyle::Monospace, FontId::monospace(13.0));
        style
            .text_styles
            .insert(TextStyle::Heading, FontId::proportional(18.0));
        style.animation_time = 0.14;
        style.spacing.item_spacing = egui::vec2(8.0, 8.0);
        style.spacing.button_padding = egui::vec2(14.0, 7.0);
        style.spacing.interact_size.y = 28.0;
        style.spacing.combo_width = 120.0;
        style.spacing.window_margin = egui::Margin::same(24);
        style.spacing.menu_margin = egui::Margin::same(6);
        let mut scroll = egui::style::ScrollStyle::floating();
        scroll.bar_width = 6.0;
        scroll.floating_width = 3.0;
        scroll.bar_inner_margin = 4.0;
        scroll.bar_outer_margin = 2.0;
        style.spacing.scroll = scroll;
    });
}

/// Text in the heavier family, for headings and buttons.
pub fn semibold(ctx: &egui::Context, text: impl Into<String>, size: f32) -> egui::RichText {
    egui::RichText::new(text).font(egui::FontId::new(size, crate::fonts::semibold(ctx)))
}

/// Top of a line of text that looks centred at `y`. The letters sit low in their line.
fn centered_text_top(y: f32, galley: &egui::Galley) -> f32 {
    y - galley.size().y * 0.5 - 1.0
}

/// Mix two opaque colours.
pub fn mix(a: Color32, b: Color32, t: f32) -> Color32 {
    a.lerp_to_gamma(b, t.clamp(0.0, 1.0))
}

/// Rounded rectangle with a vertical gradient. `egui` has only plain gradient rectangles.
pub fn gradient_rect(rect: Rect, radius: f32, top: Color32, bottom: Color32, px: f32) -> Shape {
    const STEPS: usize = 8;
    let radius = radius.min(rect.width() * 0.5).min(rect.height() * 0.5);
    let color = |y: f32| mix(top, bottom, (y - rect.top()) / rect.height().max(1.0));
    let inner = rect.shrink(radius);
    let mut mesh = Mesh::default();
    mesh.colored_vertex(rect.center(), color(rect.center().y));
    let corners = [
        (inner.right_bottom(), 0.0_f32),
        (inner.left_bottom(), 90.0),
        (inner.left_top(), 180.0),
        (inner.right_top(), 270.0),
    ];
    for (center, start) in corners {
        for i in 0..=STEPS {
            let angle = (start + 90.0 * i as f32 / STEPS as f32).to_radians();
            let dir = egui::vec2(angle.cos(), angle.sin());
            let edge = center + dir * radius;
            // The outer ring fades out over one pixel, so the edge is smooth.
            mesh.colored_vertex(edge - dir * (px * 0.5), color(edge.y));
            mesh.colored_vertex(edge + dir * (px * 0.5), Color32::TRANSPARENT);
        }
    }
    let n = ((STEPS + 1) * 4) as u32;
    for i in 0..n {
        let (a, b) = (1 + i * 2, 1 + (i + 1) % n * 2);
        mesh.add_triangle(0, a, b);
        mesh.add_triangle(a, a + 1, b);
        mesh.add_triangle(b, a + 1, b + 1);
    }
    Shape::mesh(mesh)
}

/// Soft light around a point.
pub fn glow(center: Pos2, radius: f32, color: Color32) -> Shape {
    const STEPS: u32 = 48;
    let mut mesh = Mesh::default();
    mesh.colored_vertex(center, color);
    let rings = [(0.35, 0.62), (0.65, 0.2), (1.0, 0.0)];
    for (dist, strength) in rings {
        for i in 0..STEPS {
            let angle = std::f32::consts::TAU * i as f32 / STEPS as f32;
            let dir = egui::vec2(angle.cos(), angle.sin());
            mesh.colored_vertex(
                center + dir * (radius * dist),
                color.gamma_multiply(strength),
            );
        }
    }
    for i in 0..STEPS {
        let j = (i + 1) % STEPS;
        mesh.add_triangle(0, 1 + i, 1 + j);
        for ring in 0..rings.len() as u32 - 1 {
            let (a, b) = (1 + ring * STEPS, 1 + (ring + 1) * STEPS);
            mesh.add_triangle(a + i, b + i, a + j);
            mesh.add_triangle(a + j, b + i, b + j);
        }
    }
    Shape::mesh(mesh)
}

/// Ring around the widget that has the keyboard focus.
pub fn focus_ring(ui: &egui::Ui, response: &egui::Response, rect: Rect, radius: u8) {
    if response.has_focus() {
        ui.painter().rect_stroke(
            rect.expand(2.0),
            CornerRadius::same(radius + 2),
            Stroke::new(1.5_f32, palette(ui.visuals()).accent),
            egui::StrokeKind::Outside,
        );
    }
}

pub fn card_frame(visuals: &Visuals) -> egui::Frame {
    egui::Frame::NONE
        .fill(palette(visuals).surface)
        .corner_radius(CornerRadius::same(CARD_RADIUS))
        .inner_margin(egui::Margin::same(CARD_PADDING as i8))
}

/// Card above the page: the job card and the activity panel.
pub fn floating_frame(visuals: &Visuals) -> egui::Frame {
    let p = palette(visuals);
    egui::Frame::NONE
        .fill(p.surface)
        .stroke(Stroke::new(1.0_f32, p.line))
        .corner_radius(CornerRadius::same(CARD_RADIUS))
        .shadow(visuals.popup_shadow)
}

/// Dialog over a dimmed window. Only the body scrolls, so the buttons in the footer are always
/// visible. A click outside does not close it: the answer may be the only copy of a secret.
pub fn dialog<S>(
    ctx: &egui::Context,
    id: &'static str,
    title: &str,
    state: &mut S,
    body: impl FnOnce(&mut egui::Ui, &mut S),
    footer: impl FnOnce(&mut egui::Ui, &mut S),
) {
    const MARGIN: f32 = 24.0;
    const WIDTH: f32 = 500.0;
    let window = ctx.content_rect();
    let visuals = ctx.global_style().visuals.clone();
    let id = egui::Id::unique(id);
    let frame = floating_frame(&visuals)
        .corner_radius(CornerRadius::same(16))
        .shadow(visuals.window_shadow)
        .inner_margin(egui::Margin::same(MARGIN as i8));
    egui::Modal::new(id)
        .backdrop_color(palette(&visuals).bg.gamma_multiply(0.7))
        .frame(frame)
        .show(ctx, |ui| {
            ui.set_width(WIDTH.min(window.width() - MARGIN * 4.0));
            let text = semibold(ctx, title, 18.0);
            let head = ui.add(egui::Label::new(text).wrap()).rect.height();
            ui.add_space(8.0);
            // The height of the footer is known after the first pass.
            let known: Option<f32> = ui.data(|d| d.get_temp(id));
            let rest = head + known.unwrap_or(80.0) + 40.0 + MARGIN * 3.0;
            egui::ScrollArea::vertical()
                .max_height((window.height() - rest).max(48.0))
                .auto_shrink([false, true])
                .show(ui, |ui| body(ui, state));
            ui.add_space(8.0);
            let height = ui.scope(|ui| footer(ui, state)).response.rect.height();
            if known != Some(height) {
                ui.data_mut(|d| d.insert_temp(id, height));
                ctx.request_discard("height of the dialog buttons");
            }
        });
}

/// Main button of a dialog on the right side, with "cancel" next to it. Returns the clicks on
/// the main button and on "cancel".
pub fn dialog_buttons(ui: &mut egui::Ui, main: &str, enabled: bool, cancel: &str) -> (bool, bool) {
    let row = egui::vec2(ui.available_width(), 40.0);
    let layout = egui::Layout::right_to_left(egui::Align::Center);
    ui.allocate_ui_with_layout(row, layout, |ui| {
        let button = primary_button(main, ui.visuals());
        let main = ui.add_enabled(enabled, button);
        #[cfg(test)]
        record_form_metric("dialog_main", true, main.rect);
        (main.clicked(), ui.add(secondary_button(cancel)).clicked())
    })
    .inner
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

/// Recessed surface for file lists.
pub fn dropzone_frame(visuals: &Visuals) -> egui::Frame {
    let p = palette(visuals);
    egui::Frame::NONE
        .fill(p.field)
        .stroke(Stroke::new(1.0_f32, p.line))
        .corner_radius(CornerRadius::same(RADIUS))
        .inner_margin(egui::Margin::same(10))
}

pub fn page_header(ui: &mut egui::Ui, title: &str) {
    page_header_with(ui, title, |_| {});
}

/// Page title with controls on the right side.
pub fn page_header_with(ui: &mut egui::Ui, title: &str, add_controls: impl FnOnce(&mut egui::Ui)) {
    ui.horizontal(|ui| {
        let text = semibold(ui.ctx(), title, 26.0);
        ui.label(text);
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            add_controls(ui);
        });
    });
    ui.add_space(12.0);
}

pub fn section_title(ui: &mut egui::Ui, title: &str) -> egui::Response {
    let text = semibold(ui.ctx(), title, 14.0);
    let response = ui.label(text);
    ui.add_space(4.0);
    response
}

pub fn semantic_ok(visuals: &Visuals) -> Color32 {
    palette(visuals).ok
}

pub fn semantic_warn(visuals: &Visuals) -> Color32 {
    palette(visuals).warn
}

pub fn semantic_err(visuals: &Visuals) -> Color32 {
    palette(visuals).err
}

/// The one main action of a screen.
pub fn primary_button<'a>(text: &'a str, _visuals: &Visuals) -> PrimaryButton<'a> {
    PrimaryButton { text }
}

#[must_use = "Add it with ui.add"]
pub struct PrimaryButton<'a> {
    text: &'a str,
}

impl egui::Widget for PrimaryButton<'_> {
    fn ui(self, ui: &mut egui::Ui) -> egui::Response {
        const HEIGHT: f32 = 40.0;
        let font = egui::FontId::new(14.0, crate::fonts::semibold(ui.ctx()));
        let p = palette(ui.visuals());
        let max_w = (ui.available_width() - 40.0).max(40.0);
        let galley = ui
            .painter()
            .layout(self.text.to_owned(), font, p.on_blue, max_w);
        let size = egui::vec2(
            (galley.size().x + 40.0).max(140.0),
            HEIGHT.max(galley.size().y + 16.0),
        );
        let (rect, response) = ui.allocate_exact_size(size, Sense::click());
        response.widget_info(|| WidgetInfo::labeled(Role::Button, ui.is_enabled(), self.text));
        if ui.is_rect_visible(rect) {
            let hover = ui.ctx().animate_bool(response.id, response.hovered());
            let down = response.is_pointer_button_down_on();
            let painter = ui.painter();
            if hover > 0.0 {
                let shadow = egui::Shadow {
                    offset: [0, 4],
                    blur: 18,
                    spread: 0,
                    color: p.blue_top.gamma_multiply(0.45 * hover),
                };
                painter.add(shadow.as_shape(rect, CornerRadius::same(10)));
            }
            let (top, bottom) = if down {
                (p.blue_bottom, p.blue_bottom)
            } else {
                (p.blue_top, p.blue_bottom)
            };
            let px = ui.ctx().pixels_per_point().recip();
            painter.add(gradient_rect(rect, 10.0, top, bottom, px));
            painter.galley(
                egui::pos2(
                    rect.center().x - galley.size().x * 0.5,
                    centered_text_top(rect.center().y, &galley),
                ),
                galley,
                p.on_blue,
            );
            focus_ring(ui, &response, rect, 10);
        }
        response
    }
}

/// Second action next to a [`primary_button`], with the same height.
pub fn secondary_button(text: &str) -> egui::Button<'_> {
    egui::Button::new(text)
        .min_size(egui::vec2(0.0, 40.0))
        .corner_radius(CornerRadius::same(10))
}

/// Check box that fills with the accent colour.
pub fn check(ui: &mut egui::Ui, checked: &mut bool, text: &str) -> egui::Response {
    ui.add(Check::new(checked, text))
}

pub struct Check<'a> {
    checked: &'a mut bool,
    text: &'a str,
    partly: bool,
}

impl<'a> Check<'a> {
    pub fn new(checked: &'a mut bool, text: &'a str) -> Self {
        Self {
            checked,
            text,
            partly: false,
        }
    }

    /// Only a part of the items behind this box is selected.
    pub fn indeterminate(mut self, partly: bool) -> Self {
        self.partly = partly;
        self
    }
}

impl egui::Widget for Check<'_> {
    fn ui(self, ui: &mut egui::Ui) -> egui::Response {
        const BOX: f32 = 18.0;
        const GAP: f32 = 9.0;
        let p = palette(ui.visuals());
        let font = egui::TextStyle::Body.resolve(ui.style());
        let gap = if self.text.is_empty() { 0.0 } else { GAP };
        let max_w = (ui.available_width() - BOX - gap).max(24.0);
        let galley = ui
            .painter()
            .layout(self.text.to_owned(), font, p.text, max_w);
        let size = egui::vec2(
            BOX + gap + galley.size().x,
            galley.size().y.max(BOX).max(ui.spacing().interact_size.y),
        );
        let (rect, mut response) = ui.allocate_exact_size(size, Sense::click());
        if response.clicked() {
            *self.checked = !*self.checked;
            response.mark_changed();
        }
        response.widget_info(|| {
            WidgetInfo::selected(Role::CheckBox, ui.is_enabled(), *self.checked, self.text)
        });
        if ui.is_rect_visible(rect) {
            let on = ui
                .ctx()
                .animate_bool(response.id, *self.checked || self.partly);
            let square = Rect::from_center_size(
                egui::pos2(rect.left() + BOX * 0.5, rect.center().y),
                egui::Vec2::splat(BOX),
            );
            let painter = ui.painter();
            let line = if response.hovered() {
                p.accent
            } else {
                p.line_strong
            };
            painter.rect(
                square,
                CornerRadius::same(5),
                mix(p.field, p.blue_top, on),
                Stroke::new(1.25_f32, mix(line, p.blue_top, on)),
                egui::StrokeKind::Inside,
            );
            if on > 0.0 {
                let mark = Rect::from_center_size(square.center(), egui::Vec2::splat(14.0 * on));
                if self.partly {
                    let line = Stroke::new(2.0_f32, p.on_blue);
                    painter.hline(mark.shrink(2.0).x_range(), mark.center().y, line);
                } else {
                    icons::paint_with(painter, Icon::Check, mark, p.on_blue, 3.0);
                }
            }
            painter.galley(
                egui::pos2(
                    square.right() + gap,
                    centered_text_top(rect.center().y, &galley),
                ),
                galley,
                p.text,
            );
            focus_ring(ui, &response, square, 5);
        }
        response
    }
}

const HELP_SIZE: f32 = 24.0;

/// Small "?" that shows a longer explanation on demand.
pub fn help(ui: &mut egui::Ui, text: &str) -> egui::Response {
    let button = IconButton::new(Icon::Help, text);
    ui.add(button.size(HELP_SIZE).icon_size(16.0))
}

/// Widget with a [`help`] behind it. A long text wraps, so the "?" always has its place.
pub fn with_help<R>(
    ui: &mut egui::Ui,
    text: &str,
    add_contents: impl FnOnce(&mut egui::Ui) -> R,
) -> R {
    ui.horizontal(|ui| {
        let width = ui.available_width() - HELP_SIZE - ui.spacing().item_spacing.x;
        let inner = ui
            .scope(|ui| {
                ui.set_max_width(width.max(0.0));
                add_contents(ui)
            })
            .inner;
        help(ui, text);
        inner
    })
    .inner
}

/// Small button on top of a widget that is already there. Nothing else moves.
fn overlay(ui: &mut egui::Ui, center: Pos2, button: IconButton<'_>, size: f32) -> egui::Response {
    let place = Rect::from_center_size(center, egui::Vec2::splat(size));
    ui.new_child(egui::UiBuilder::new().max_rect(place))
        .add(button.size(size))
}

const SWITCH: egui::Vec2 = egui::vec2(38.0, 22.0);
/// Height of [`switch_row`] and [`option_row`].
const OPTION_HEIGHT: f32 = 38.0;

/// Row of an option that is on or off: the name on the left, the switch on the right. The whole
/// row reacts to a click.
pub fn switch_row(
    ui: &mut egui::Ui,
    on: &mut bool,
    text: &str,
    help_text: Option<&str>,
) -> egui::Response {
    let p = palette(ui.visuals());
    let gap = ui.spacing().item_spacing.x;
    let help_w = help_text.map_or(0.0, |_| HELP_SIZE + gap);
    let width = ui.available_width();
    let font = egui::TextStyle::Body.resolve(ui.style());
    let text_w = (width - SWITCH.x - gap * 2.0 - help_w).max(24.0);
    let galley = ui.painter().layout(text.to_owned(), font, p.text, text_w);
    let height = OPTION_HEIGHT.max(galley.size().y + 12.0);
    let (rect, mut response) = ui.allocate_exact_size(egui::vec2(width, height), Sense::click());
    if response.clicked() {
        *on = !*on;
        response.mark_changed();
    }
    response.widget_info(|| WidgetInfo::selected(Role::Switch, ui.is_enabled(), *on, text));
    let end = rect.left() + galley.size().x;
    if ui.is_rect_visible(rect) {
        let t = ui.ctx().animate_bool(response.id, *on);
        let pill = Rect::from_center_size(
            egui::pos2(rect.right() - SWITCH.x * 0.5, rect.center().y),
            SWITCH,
        );
        let line = if response.hovered() {
            p.accent
        } else {
            p.line_strong
        };
        let painter = ui.painter();
        painter.rect(
            pill,
            CornerRadius::same(11),
            mix(p.field, p.blue_top, t),
            Stroke::new(1.25_f32, mix(line, p.blue_top, t)),
            egui::StrokeKind::Inside,
        );
        let travel = SWITCH.x - SWITCH.y;
        let knob = egui::pos2(pill.left() + SWITCH.y * 0.5 + travel * t, pill.center().y);
        painter.circle_filled(knob, 6.0 + t, mix(p.muted, p.on_blue, t));
        painter.galley(
            egui::pos2(rect.left(), centered_text_top(rect.center().y, &galley)),
            galley,
            p.text,
        );
        focus_ring(ui, &response, pill, 11);
    }
    if let Some(help_text) = help_text {
        let at = egui::pos2(end + gap + HELP_SIZE * 0.5, rect.center().y);
        let button = IconButton::new(Icon::Help, help_text).icon_size(16.0);
        overlay(ui, at, button, HELP_SIZE);
    }
    response
}

/// Row of an option with a control on the right side, as high as a [`switch_row`].
pub fn option_row<R>(
    ui: &mut egui::Ui,
    text: &str,
    help_text: &str,
    add_control: impl FnOnce(&mut egui::Ui) -> R,
) -> R {
    let row = egui::vec2(ui.available_width(), OPTION_HEIGHT);
    let layout = egui::Layout::right_to_left(egui::Align::Center);
    ui.allocate_ui_with_layout(row, layout, |ui| {
        let out = add_control(ui);
        let left = egui::Layout::left_to_right(egui::Align::Center);
        ui.with_layout(left, |ui| {
            let width = ui.available_width() - HELP_SIZE - ui.spacing().item_spacing.x;
            ui.scope(|ui| {
                ui.set_max_width(width.max(0.0));
                ui.add(egui::Label::new(text).wrap());
            });
            help(ui, help_text);
        });
        out
    })
    .inner
}

/// Field with its name above it. Two of them stand side by side in [`columns`].
pub fn named_field<R>(
    ui: &mut egui::Ui,
    name: &str,
    help_text: Option<&str>,
    add_field: impl FnOnce(&mut egui::Ui, egui::Id) -> R,
) -> R {
    linked_field(ui, name, help_text, None, add_field).0
}

/// Small text that acts like a button. Returns whether it was clicked.
pub fn small_link(ui: &mut egui::Ui, text: &str) -> bool {
    let color = palette(ui.visuals()).accent;
    let text = egui::RichText::new(text).small().color(color);
    ui.link(text).clicked()
}

/// Button as high as the fields, for a card without fields.
pub fn row_button<'a>(ui: &egui::Ui, text: &'a str) -> egui::Button<'a> {
    egui::Button::new(text).min_size(egui::vec2(0.0, form_control_height(ui)))
}

/// [`named_field`] with a link at the end of its name. The second value tells whether the link
/// was clicked.
pub fn linked_field<R>(
    ui: &mut egui::Ui,
    name: &str,
    help_text: Option<&str>,
    link: Option<&str>,
    add_field: impl FnOnce(&mut egui::Ui, egui::Id) -> R,
) -> (R, bool) {
    const NAME: f32 = 20.0;
    ui.vertical(|ui| {
        ui.spacing_mut().item_spacing.y = 2.0;
        let row = egui::vec2(ui.available_width(), NAME);
        let layout = egui::Layout::left_to_right(egui::Align::Center);
        let (label, clicked) = ui
            .allocate_ui_with_layout(row, layout, |ui| {
                ui.set_min_height(NAME);
                let text = egui::RichText::new(name.trim_end_matches(':')).small();
                let label = ui.weak(text);
                if let Some(help_text) = help_text {
                    let button = IconButton::new(Icon::Help, help_text);
                    ui.add(button.size(NAME).icon_size(15.0));
                }
                let clicked = link.is_some_and(|link| {
                    let end = egui::Layout::right_to_left(egui::Align::Center);
                    ui.with_layout(end, |ui| small_link(ui, link)).inner
                });
                (label.id, clicked)
            })
            .inner;
        (add_field(ui, label), clicked)
    })
    .inner
}

/// Narrowest column of [`columns`], and the space between the two.
const MIN_COLUMN: f32 = 270.0;
const COLUMN_GAP: f32 = 24.0;

/// Two equal columns, or one below the other in a narrow window.
pub fn columns<S, A, B>(
    ui: &mut egui::Ui,
    state: &mut S,
    left: impl FnOnce(&mut egui::Ui, &mut S) -> A,
    right: impl FnOnce(&mut egui::Ui, &mut S) -> B,
) -> (A, B) {
    let avail = ui.available_width().floor();
    let width = ((avail - COLUMN_GAP) * 0.5).floor();
    if width < MIN_COLUMN {
        return (left(ui, state), right(ui, state));
    }
    let spacing = ui.spacing().item_spacing.x;
    let layout = egui::Layout::top_down(egui::Align::Min);
    ui.horizontal_top(|ui| {
        ui.spacing_mut().item_spacing.x = COLUMN_GAP;
        let a = ui.allocate_ui_with_layout(egui::vec2(width, 0.0), layout, |ui| {
            ui.spacing_mut().item_spacing.x = spacing;
            ui.set_width(width);
            left(ui, state)
        });
        let b = ui.allocate_ui_with_layout(egui::vec2(width, 0.0), layout, |ui| {
            ui.spacing_mut().item_spacing.x = spacing;
            ui.set_width(width);
            right(ui, state)
        });
        (a.inner, b.inner)
    })
    .inner
}

/// Card that opens on a click. While it is closed, `summary` tells what is set inside. Returns the
/// line that opens it.
pub fn expander(
    ui: &mut egui::Ui,
    id: &'static str,
    open: &mut bool,
    title: &str,
    summary: &str,
    add_contents: impl FnOnce(&mut egui::Ui),
) -> egui::Response {
    let id = egui::Id::unique(id);
    let p = palette(ui.visuals());
    card_frame(ui.visuals())
        .inner_margin(egui::Margin::ZERO)
        .show(ui, |ui| {
            let width = ui.available_width().floor();
            ui.set_width(width);
            ui.spacing_mut().item_spacing.y = 0.0;
            let (rect, response) = ui.allocate_exact_size(egui::vec2(width, 54.0), Sense::click());
            if response.clicked() {
                *open = !*open;
            }
            response.widget_info(|| {
                WidgetInfo::selected(Role::DisclosureTriangle, ui.is_enabled(), *open, title)
            });
            use egui::collapsing_header::CollapsingState;
            let mut body = CollapsingState::load_with_default_open(ui.ctx(), id, *open);
            body.set_open(*open);
            let shown = body.openness(ui.ctx());
            if ui.is_rect_visible(rect) {
                let hover = ui.ctx().animate_bool(response.id, response.hovered());
                let painter = ui.painter();
                let fill = mix(p.surface, p.raised, hover * (1.0 - shown));
                painter.rect_filled(rect, CornerRadius::same(CARD_RADIUS), fill);
                let inner = rect.shrink2(egui::vec2(CARD_PADDING, 0.0));
                let font = egui::FontId::new(14.0, crate::fonts::semibold(ui.ctx()));
                let name = painter.layout_no_wrap(title.to_owned(), font, p.text);
                let arrow = Rect::from_center_size(
                    egui::pos2(inner.right() - 9.0, inner.center().y),
                    egui::Vec2::splat(18.0),
                );
                icons::paint_chevron(painter, arrow, shown, mix(p.muted, p.text, hover));
                let left = inner.left() + name.size().x + 16.0;
                let room = arrow.left() - 12.0 - left;
                painter.galley(
                    egui::pos2(inner.left(), centered_text_top(rect.center().y, &name)),
                    name,
                    p.text,
                );
                if shown < 1.0 && room > 24.0 {
                    let color = p.muted.gamma_multiply(1.0 - shown);
                    let mut job = egui::text::LayoutJob::simple_singleline(
                        summary.to_owned(),
                        egui::FontId::proportional(12.0),
                        color,
                    );
                    job.wrap = egui::text::TextWrapping::truncate_at_width(room);
                    let text = painter.layout_job(job);
                    let y = centered_text_top(rect.center().y, &text);
                    let x = arrow.left() - 12.0 - text.size().x;
                    painter.galley(egui::pos2(x, y), text, color);
                }
                focus_ring(ui, &response, rect.shrink(3.0), CARD_RADIUS - 3);
            }
            let response = if !*open && !summary.is_empty() {
                response.on_hover_text(summary)
            } else {
                response
            };
            body.show_body_unindented(ui, |ui| {
                let margin = egui::Margin {
                    left: CARD_PADDING as i8,
                    right: CARD_PADDING as i8,
                    top: 4,
                    bottom: CARD_PADDING as i8,
                };
                egui::Frame::NONE.inner_margin(margin).show(ui, |ui| {
                    ui.spacing_mut().item_spacing.y = 8.0;
                    ui.set_width(ui.available_width().floor());
                    add_contents(ui);
                });
            });
            response
        })
        .inner
}

/// Last row of a form: one line of text on the left, the buttons on the right, the main one first.
/// Where both do not fit next to each other, the text goes above.
pub fn action_row<R>(
    ui: &mut egui::Ui,
    text: impl Into<egui::WidgetText>,
    add_buttons: impl FnOnce(&mut egui::Ui) -> R,
) -> R {
    const HEIGHT: f32 = 40.0;
    const MIN_TEXT: f32 = 200.0;
    let text = text.into();
    let id = ui.scope_id().with("action_row");
    // The width of the buttons is known after the first frame.
    let buttons: f32 = ui.data(|d| d.get_temp(id)).unwrap_or(300.0);
    let narrow = ui.available_width() < buttons + MIN_TEXT;
    if narrow && !text.is_empty() {
        ui.add(egui::Label::new(text.clone()).wrap());
    }
    let row = egui::vec2(ui.available_width(), HEIGHT);
    let layout = egui::Layout::right_to_left(egui::Align::Center);
    ui.allocate_ui_with_layout(row, layout, |ui| {
        let end = ui.max_rect().right();
        let out = add_buttons(ui);
        let used = end - ui.cursor().right();
        if used != buttons {
            ui.data_mut(|d| d.insert_temp(id, used));
            ui.ctx().request_repaint();
        }
        if !narrow && !text.is_empty() {
            ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                ui.add(egui::Label::new(text).truncate());
            });
        }
        out
    })
    .inner
}

/// What the user has to know before the start, above an [`action_row`].
pub fn notes(ui: &mut egui::Ui, notes: &[(Color32, String)]) {
    for (color, text) in notes {
        ui.colored_label(*color, text);
    }
    if !notes.is_empty() {
        ui.add_space(4.0);
    }
}

/// Arrow of a drop-down list, in the style of the other icons.
pub fn combo_arrow(ui: &egui::Ui, rect: Rect, _: &egui::style::WidgetVisuals, open: bool) {
    let rect = Rect::from_center_size(rect.center(), egui::Vec2::splat(16.0));
    let turn = if open { 1.0 } else { 0.0 };
    icons::paint_chevron(ui.painter(), rect, turn, palette(ui.visuals()).muted);
}

/// Row of exclusive choices. Returns the index that was clicked.
pub fn segmented(ui: &mut egui::Ui, labels: &[&str], selected: usize) -> Option<usize> {
    const HEIGHT: f32 = 38.0;
    const PAD: f32 = 4.0;
    let p = palette(ui.visuals());
    let font = egui::FontId::new(13.5, crate::fonts::semibold(ui.ctx()));
    let galleys: Vec<_> = labels
        .iter()
        .map(|text| {
            ui.painter()
                .layout_no_wrap((*text).to_owned(), font.clone(), p.text)
        })
        .collect();
    let natural: f32 = galleys.iter().map(|g| g.size().x + 32.0).sum::<f32>() + PAD * 2.0;
    let total = natural.min(ui.available_width());
    // A narrow window shortens the space around the labels, not the labels.
    let slack = (natural - total) / labels.len() as f32;
    let (rect, _) = ui.allocate_exact_size(egui::vec2(total, HEIGHT), Sense::hover());
    ui.painter()
        .rect_filled(rect, CornerRadius::same(12), p.surface);
    let mut clicked = None;
    let mut x = rect.left() + PAD;
    let mut cells = Vec::with_capacity(labels.len());
    for galley in &galleys {
        let w = (galley.size().x + 32.0 - slack).max(1.0);
        cells.push(Rect::from_min_size(
            egui::pos2(x, rect.top() + PAD),
            egui::vec2(w, HEIGHT - PAD * 2.0),
        ));
        x += w;
    }
    let base = ui.scope_id().with("segmented");
    if let Some(cell) = cells.get(selected) {
        // The marker slides to the new choice.
        let left = ui
            .ctx()
            .animate_value_with_time(base.with("x"), cell.left(), 0.14);
        let width = ui
            .ctx()
            .animate_value_with_time(base.with("w"), cell.width(), 0.14);
        let marker = Rect::from_min_size(
            egui::pos2(left, cell.top()),
            egui::vec2(width, cell.height()),
        );
        ui.painter()
            .rect_filled(marker, CornerRadius::same(9), p.accent_soft);
    }
    for (i, (cell, galley)) in cells.into_iter().zip(galleys).enumerate() {
        let response = ui.interact(cell, base.with(i), Sense::click());
        response.widget_info(|| {
            WidgetInfo::selected(Role::Tab, ui.is_enabled(), i == selected, labels[i])
        });
        let color = if i == selected {
            p.accent
        } else if response.hovered() {
            p.text
        } else {
            p.muted
        };
        let pos = cell.center() - galley.size() * 0.5;
        ui.painter()
            .with_clip_rect(cell.intersect(ui.clip_rect()))
            .galley_with_override_text_color(pos, galley, color);
        focus_ring(ui, &response, cell, 9);
        if response.clicked() {
            clicked = Some(i);
        }
    }
    clicked
}

/// Clean 4-segment password strength indicator (no oversized pill artifact when empty).
pub fn strength_meter(ui: &mut egui::Ui, frac: f32, label: &str) {
    let p = palette(ui.visuals());
    let empty_slot = p.line;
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
    let color = [p.muted, p.err, p.warn, p.accent, p.ok][filled_count];

    const HEIGHT: f32 = 18.0;
    let row = egui::vec2(ui.available_width(), HEIGHT);
    let layout = egui::Layout::left_to_right(egui::Align::Center);
    ui.allocate_ui_with_layout(row, layout, |ui| {
        ui.set_min_height(HEIGHT);
        let total_w = (ui.available_width() - 76.0).clamp(96.0, 160.0);
        let height = 4.0_f32;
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
                painter.rect_filled(seg, CornerRadius::same(2), seg_color);
            }
        }
        if frac > 0.0 {
            ui.colored_label(color, egui::RichText::new(label).small());
        }
    });
}

/// Sleek horizontal progress bar without egui's oversized rounded capsule artifact at 0%.
pub fn slim_progress_bar(ui: &mut egui::Ui, frac: f32, width: f32, fill: Color32) {
    let clamped = frac.clamp(0.0, 1.0);
    let track_color = palette(ui.visuals()).line;
    let bar_h = 6.0_f32;
    let (rect, _) = ui.allocate_exact_size(egui::vec2(width, 18.0), Sense::hover());
    if ui.is_rect_visible(rect) {
        let track = egui::Rect::from_min_size(
            egui::pos2(rect.left(), rect.center().y - bar_h * 0.5),
            egui::vec2(width, bar_h),
        );
        let painter = ui.painter();
        painter.rect_filled(track, CornerRadius::same(3), track_color);
        let fill_w = width * clamped;
        if fill_w >= 2.0 {
            let filled = egui::Rect::from_min_size(track.min, egui::vec2(fill_w, bar_h));
            painter.rect_filled(filled, CornerRadius::same(3), fill);
        }
    }
}

/// Uniform horizontal gap between a form row's label cell and its input control.
pub const FORM_COL_GAP: f32 = 12.0;
/// Uniform width for trailing form action buttons (browse, show/hide).
pub const FORM_ACTION_BTN_WIDTH: f32 = 40.0;
/// Standard maximum width for single-line form input fields.
pub const FORM_MAX_FIELD_WIDTH: f32 = 440.0;
/// Minimum inline single-line input width before a form group cleanly stacks labels above controls.
pub const FORM_MIN_INLINE_FIELD_WIDTH: f32 = 90.0;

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
pub(crate) fn record_form_metric(group: &'static str, is_button: bool, rect: egui::Rect) {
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
        .max(36.0)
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
    let available = (avail_w - reserved).floor().max(24.0);
    available.min(max_field_w)
}

/// Adaptive form geometry that keeps every row in a form group aligned on identical left/right
/// edges at normal widths and stacks labels cleanly above controls on narrow/scaled viewports so
/// inputs never overflow or collapse below a usable width.
#[derive(Clone, Copy, Debug)]
pub struct FormLayout {
    pub label_w: f32,
    pub field_w: f32,
    pub row_h: f32,
    pub stacked: bool,
}

impl FormLayout {
    /// Compute uniform geometry for a group of text-input rows paired with a trailing action button.
    pub fn with_action_button(
        ui: &egui::Ui,
        avail_w: f32,
        labels: &[&str],
        min_label_w: f32,
        max_field_w: f32,
    ) -> Self {
        let row_h = form_control_height(ui);
        let label_w = form_label_width(ui, labels, min_label_w);
        let spacing_x = ui.spacing().item_spacing.x;
        let inline_avail =
            (avail_w - (label_w + FORM_COL_GAP + spacing_x + FORM_ACTION_BTN_WIDTH)).floor();
        if inline_avail >= FORM_MIN_INLINE_FIELD_WIDTH {
            Self {
                label_w,
                field_w: inline_avail.min(max_field_w),
                row_h,
                stacked: false,
            }
        } else {
            let stacked_field = (avail_w - (spacing_x + FORM_ACTION_BTN_WIDTH))
                .floor()
                .max(24.0)
                .min(max_field_w);
            Self {
                label_w,
                field_w: stacked_field,
                row_h,
                stacked: true,
            }
        }
    }

    /// Compute uniform geometry for a group of labeled control rows (e.g. ComboBox/Slider/Radio)
    /// without a fixed-width trailing action button.
    pub fn for_controls(
        ui: &egui::Ui,
        avail_w: f32,
        labels: &[&str],
        min_label_w: f32,
        min_control_w: f32,
    ) -> Self {
        let row_h = form_control_height(ui);
        let label_w = form_label_width(ui, labels, min_label_w);
        let inline_avail = (avail_w - (label_w + FORM_COL_GAP)).floor();
        if inline_avail >= min_control_w {
            Self {
                label_w,
                field_w: inline_avail,
                row_h,
                stacked: false,
            }
        } else {
            Self {
                label_w,
                field_w: avail_w.floor().max(80.0),
                row_h,
                stacked: true,
            }
        }
    }

    /// Render a single labeled row using this group's inline or stacked geometry.
    pub fn row<R>(
        self,
        ui: &mut egui::Ui,
        label: &str,
        add_control: impl FnOnce(&mut egui::Ui) -> R,
    ) -> R {
        self.row_with_height(ui, label, self.row_h, add_control)
    }

    /// Render a single labeled row with an explicit row height (e.g. `18.0` for strength meter).
    pub fn row_with_height<R>(
        self,
        ui: &mut egui::Ui,
        label: &str,
        row_h: f32,
        add_control: impl FnOnce(&mut egui::Ui) -> R,
    ) -> R {
        if !self.stacked {
            form_row(ui, label, self.label_w, row_h, add_control)
        } else {
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 3.0;
                ui.weak(label);
                let out = ui.horizontal(|ui| add_control(ui)).inner;
                ui.add_space(2.0);
                out
            })
            .inner
        }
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

/// Single-line inline text input styled to match standard form control height and vertical centering.
pub fn styled_singleline_edit<'a>(
    text: &'a mut String,
    width: f32,
    row_h: f32,
) -> egui::TextEdit<'a> {
    egui::TextEdit::singleline(text)
        .desired_width(width)
        .min_size(egui::vec2(width, row_h))
        .align(egui::Align2::LEFT_CENTER)
}

/// Clear `egui::TextEdit`'s internal undo/redo history for a secret input widget so
/// plaintext password/recovery snapshots do not linger in egui's per-widget state (#20.13).
pub fn clear_text_edit_undoer(ctx: &egui::Context, id: egui::Id) {
    if let Some(mut state) = egui::TextEdit::load_state(ctx, id) {
        state.clear_undoer();
        state.store(ctx, id);
    }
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
    let resp = ui.add(styled_singleline_edit(text, field_w, row_h).password(password));
    if password {
        clear_text_edit_undoer(ui.ctx(), resp.id);
    }
    #[cfg(test)]
    record_form_metric(_group, false, resp.rect);
    resp
}

/// Output folder field. The hint tells where the files go while it is empty.
pub fn form_folder_edit(
    ui: &mut egui::Ui,
    _group: &'static str,
    text: &mut String,
    hint: &'static str,
    field_w: f32,
    row_h: f32,
) -> egui::Response {
    let resp = ui.add(styled_singleline_edit(text, field_w, row_h).hint_text(hint));
    #[cfg(test)]
    record_form_metric(_group, false, resp.rect);
    resp
}

/// Single-line secret input (password/passphrase) that ALWAYS clears egui's internal undoer
/// even when the user temporarily toggles "Show" visibility (#20.13).
pub fn form_secret_edit(
    ui: &mut egui::Ui,
    group: &'static str,
    text: &mut String,
    field_w: f32,
    row_h: f32,
    mask: bool,
) -> egui::Response {
    let resp = form_text_edit(ui, group, text, field_w, row_h, mask);
    if !mask {
        clear_text_edit_undoer(ui.ctx(), resp.id);
    }
    resp
}

/// Trailing icon button of a form row, as high as the paired input.
pub fn form_action_button(
    ui: &mut egui::Ui,
    _group: &'static str,
    icon: Icon,
    tip: &str,
    row_h: f32,
) -> egui::Response {
    let resp = ui.add(
        IconButton::new(icon, tip)
            .framed()
            .min_size(egui::vec2(FORM_ACTION_BTN_WIDTH, row_h)),
    );
    #[cfg(test)]
    record_form_metric(_group, true, resp.rect);
    resp
}

/// Eye button that shows or hides the secret of the same row.
pub fn reveal_button(
    ui: &mut egui::Ui,
    group: &'static str,
    shown: &mut bool,
    s: &Strings,
    row_h: f32,
) {
    let (icon, tip) = if *shown {
        (Icon::EyeOff, s.btn_hide)
    } else {
        (Icon::Eye, s.btn_show)
    };
    if form_action_button(ui, group, icon, tip, row_h).clicked() {
        *shown = !*shown;
    }
}

/// Wrapping row whose texts are centred next to fields and buttons.
pub fn controls_row<R>(ui: &mut egui::Ui, add_contents: impl FnOnce(&mut egui::Ui) -> R) -> R {
    let row_h = form_control_height(ui);
    ui.scope(|ui| {
        ui.spacing_mut().interact_size.y = row_h;
        ui.horizontal_wrapped(add_contents).inner
    })
    .inner
}

/// Password field with its name above it. The eye inside the field shows or hides the text.
/// Returns the field, and whether the link was clicked.
pub fn secret_field(
    ui: &mut egui::Ui,
    _group: &'static str,
    name: &str,
    link: Option<&str>,
    text: &mut String,
    masked: bool,
    eye: Option<(&mut bool, &Strings)>,
) -> (egui::Response, bool) {
    linked_field(ui, name, None, link, |ui, label| {
        let row_h = form_control_height(ui);
        let width = ui.available_width().floor();
        let mut edit = styled_singleline_edit(text, width, row_h).password(masked);
        if eye.is_some() {
            let pad = ui.spacing().button_padding;
            edit = edit.margin(egui::Margin {
                left: pad.x as i8,
                right: 40,
                top: pad.y as i8,
                bottom: pad.y as i8,
            });
        }
        let resp = ui.add(edit).labelled_by(label);
        clear_text_edit_undoer(ui.ctx(), resp.id);
        #[cfg(test)]
        record_form_metric(_group, false, resp.rect);
        if let Some((shown, s)) = eye {
            let (icon, tip) = if *shown {
                (Icon::EyeOff, s.btn_hide)
            } else {
                (Icon::Eye, s.btn_show)
            };
            let at = egui::pos2(resp.rect.right() - 20.0, resp.rect.center().y);
            let button = overlay(ui, at, IconButton::new(icon, tip), 28.0);
            #[cfg(test)]
            record_form_metric(_group, true, button.rect);
            if button.clicked() {
                *shown = !*shown;
            }
        }
        resp
    })
}

/// Recovery words, codes or patterns: a field with several lines that keeps no undo history.
pub fn lines_field(
    ui: &mut egui::Ui,
    label: egui::Id,
    text: &mut String,
    rows: usize,
    font: egui::TextStyle,
    hint: &str,
) -> egui::Response {
    let resp = ui
        .add(
            egui::TextEdit::multiline(text)
                .desired_rows(rows)
                .desired_width(f32::INFINITY)
                .font(font)
                .hint_text(hint),
        )
        .labelled_by(label);
    clear_text_edit_undoer(ui.ctx(), resp.id);
    resp
}

/// Name, explanation and placeholder of a [`path_field`].
pub struct PathLabel<'a> {
    pub name: &'a str,
    pub help: Option<&'a str>,
    pub hint: &'static str,
}

/// Path with its name above the field and a button that opens a dialog for it. Returns whether it
/// changed.
pub fn path_field(
    ui: &mut egui::Ui,
    group: &'static str,
    label: PathLabel<'_>,
    path: &mut String,
    s: &Strings,
    choose: impl FnOnce() -> Option<std::path::PathBuf>,
) -> bool {
    named_field(ui, label.name, label.help, |ui, id| {
        ui.horizontal(|ui| {
            let row_h = form_control_height(ui);
            let gap = ui.spacing().item_spacing.x;
            let width = (ui.available_width() - gap - FORM_ACTION_BTN_WIDTH).floor();
            let edit = form_folder_edit(ui, group, path, label.hint, width, row_h);
            let mut changed = edit.labelled_by(id).changed();
            if form_action_button(ui, group, Icon::Folder, s.btn_browse, row_h).clicked() {
                if let Some(chosen) = choose() {
                    path.zeroize();
                    *path = chosen.display().to_string();
                    changed = true;
                }
            }
            changed
        })
        .inner
    })
}

/// [`path_field`] for a folder.
pub fn folder_field(
    ui: &mut egui::Ui,
    group: &'static str,
    name: &str,
    hint: &'static str,
    folder: &mut String,
    s: &Strings,
) -> bool {
    let label = PathLabel {
        name,
        help: None,
        hint,
    };
    path_field(ui, group, label, folder, s, || {
        rfd::FileDialog::new().pick_folder()
    })
}

/// Optional keyfile with its name above the field. A click chooses the file.
pub fn keyfile_field(
    ui: &mut egui::Ui,
    group: &'static str,
    name: &str,
    help_text: Option<&str>,
    keyfile: &mut Option<std::path::PathBuf>,
    s: &Strings,
) {
    named_field(ui, name, help_text, |ui, _| {
        ui.horizontal(|ui| {
            let p = palette(ui.visuals());
            let row_h = form_control_height(ui);
            let gap = ui.spacing().item_spacing.x;
            let width = (ui.available_width() - gap - FORM_ACTION_BTN_WIDTH).floor();
            let path = keyfile.as_ref().map(|path| path.display().to_string());
            let file = keyfile.as_deref().map(|path| {
                let name = path.file_name().unwrap_or(path.as_os_str());
                name.to_string_lossy().into_owned()
            });
            let (text, color) = match &file {
                Some(file) => (file.as_str(), p.text),
                None => (s.keyfile_none, p.muted),
            };
            let (rect, field) = ui.allocate_exact_size(egui::vec2(width, row_h), Sense::click());
            field.widget_info(|| {
                let text = format!("{name}: {text}");
                WidgetInfo::labeled(Role::Button, ui.is_enabled(), text)
            });
            #[cfg(test)]
            record_form_metric(group, false, rect);
            if ui.is_rect_visible(rect) {
                let line = if field.hovered() {
                    p.line_strong
                } else {
                    p.line
                };
                let painter = ui.painter();
                painter.rect(
                    rect,
                    CornerRadius::same(RADIUS),
                    p.field,
                    Stroke::new(1.0_f32, line),
                    egui::StrokeKind::Inside,
                );
                let pad = ui.spacing().button_padding.x;
                let mut job = egui::text::LayoutJob::simple_singleline(
                    text.to_owned(),
                    egui::TextStyle::Body.resolve(ui.style()),
                    color,
                );
                job.wrap = egui::text::TextWrapping::truncate_at_width(width - pad * 2.0);
                let galley = painter.layout_job(job);
                let y = centered_text_top(rect.center().y, &galley);
                painter.galley(egui::pos2(rect.left() + pad, y), galley, color);
                focus_ring(ui, &field, rect, RADIUS);
            }
            let mut choose = field.clicked();
            if let Some(path) = &path {
                field.on_hover_text(path);
                let clear = form_action_button(ui, group, Icon::Close, s.btn_clear, row_h);
                if clear.clicked() {
                    *keyfile = None;
                }
            } else {
                let tip = s.btn_select_keyfile;
                choose |= form_action_button(ui, group, Icon::Key, tip, row_h).clicked();
            }
            if choose {
                if let Some(file) = rfd::FileDialog::new().pick_file() {
                    *keyfile = Some(file);
                }
            }
        });
    });
}

/// Button that opens a menu. It shows the current choice.
pub fn menu_button(ui: &mut egui::Ui, text: &str, name: &str) -> egui::Response {
    let p = palette(ui.visuals());
    let font = egui::TextStyle::Button.resolve(ui.style());
    let mut job = egui::text::LayoutJob::simple_singleline(text.to_owned(), font, p.text);
    let room = (ui.available_width() - 60.0).clamp(24.0, 220.0);
    job.wrap = egui::text::TextWrapping::truncate_at_width(room);
    let galley = ui.painter().layout_job(job);
    let size = egui::vec2(galley.size().x + 50.0, form_control_height(ui));
    let (rect, response) = ui.allocate_exact_size(size, Sense::click());
    response.widget_info(|| {
        let mut info = WidgetInfo::labeled(Role::ComboBox, ui.is_enabled(), name);
        info.current_text_value = Some(text.to_owned());
        info
    });
    if ui.is_rect_visible(rect) {
        let open = egui::Popup::is_id_open(ui.ctx(), egui::Popup::default_response_id(&response));
        let turn = ui.ctx().animate_bool(response.id.with("open"), open);
        let hover = ui.ctx().animate_bool(response.id, response.hovered());
        let painter = ui.painter();
        painter.rect(
            rect,
            CornerRadius::same(RADIUS),
            mix(p.raised, p.hover, hover),
            Stroke::new(1.0_f32, mix(p.line, p.line_strong, hover)),
            egui::StrokeKind::Inside,
        );
        let y = centered_text_top(rect.center().y, &galley);
        painter.galley(egui::pos2(rect.left() + 14.0, y), galley, p.text);
        let at = egui::pos2(rect.right() - 20.0, rect.center().y);
        let arrow = Rect::from_center_size(at, egui::Vec2::splat(16.0));
        icons::paint_chevron(painter, arrow, turn, p.muted);
        focus_ring(ui, &response, rect, RADIUS);
    }
    response
}

/// Line of a menu, with a button to remove it where `remove` names one. Returns the clicks on
/// the line and on that button.
pub fn menu_item(
    ui: &mut egui::Ui,
    chosen: bool,
    text: &str,
    remove: Option<&str>,
) -> (bool, bool) {
    let row = egui::vec2(ui.available_width(), 34.0);
    let layout = egui::Layout::right_to_left(egui::Align::Center);
    ui.allocate_ui_with_layout(row, layout, |ui| {
        let removed = remove.is_some_and(|tip| {
            let button = IconButton::new(Icon::Close, tip);
            ui.add(button.size(28.0).icon_size(14.0)).clicked()
        });
        let p = palette(ui.visuals());
        let size = egui::vec2(ui.available_width(), row.y);
        let (rect, response) = ui.allocate_exact_size(size, Sense::click());
        response.widget_info(|| {
            WidgetInfo::selected(Role::MenuItemRadio, ui.is_enabled(), chosen, text)
        });
        if ui.is_rect_visible(rect) {
            let hover = ui.ctx().animate_bool(response.id, response.hovered());
            let painter = ui.painter();
            let (fill, color) = if chosen {
                (p.accent_soft, p.accent)
            } else {
                (p.hover.gamma_multiply(hover), p.text)
            };
            painter.rect_filled(rect, CornerRadius::same(RADIUS), fill);
            let font = egui::TextStyle::Body.resolve(ui.style());
            let mut job = egui::text::LayoutJob::simple_singleline(text.to_owned(), font, color);
            job.wrap = egui::text::TextWrapping::truncate_at_width(rect.width() - 24.0);
            let galley = painter.layout_job(job);
            let y = centered_text_top(rect.center().y, &galley);
            painter.galley(egui::pos2(rect.left() + 12.0, y), galley, color);
            focus_ring(ui, &response, rect.shrink(2.0), RADIUS - 2);
        }
        (response.clicked(), removed)
    })
    .inner
}

/// Compact, overflow-safe optional keyfile selector row with truncated hover-tooltip display.
pub fn keyfile_row(
    ui: &mut egui::Ui,
    label: &str,
    weak_label: bool,
    select_label: &str,
    clear_label: &str,
    keyfile: &mut Option<std::path::PathBuf>,
) {
    let row_h = form_control_height(ui);
    let color = if weak_label {
        ui.visuals().weak_text_color()
    } else {
        ui.visuals().text_color()
    };
    let Some(kf_display) = keyfile.as_ref().map(|p| p.display().to_string()) else {
        controls_row(ui, |ui| {
            ui.colored_label(color, label);
            let button = egui::Button::new(select_label).min_size(egui::vec2(0.0, row_h));
            if ui.add(button).clicked() {
                if let Some(kf) = rfd::FileDialog::new().pick_file() {
                    *keyfile = Some(kf);
                }
            }
        });
        return;
    };
    ui.horizontal_wrapped(|ui| ui.colored_label(color, label));
    let row = egui::vec2(ui.available_width(), row_h);
    ui.allocate_ui_with_layout(
        row,
        egui::Layout::right_to_left(egui::Align::Center),
        |ui| {
            if ui.add(IconButton::new(Icon::Close, clear_label)).clicked() {
                *keyfile = None;
            }
            ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                ui.add(IconMark::new(Icon::Key));
                ui.add(egui::Label::new(&kf_display).truncate())
                    .on_hover_text(&kf_display);
            });
        },
    );
}

/// Icon without an action, next to a text.
#[must_use = "Add it with ui.add"]
pub struct IconMark {
    icon: Icon,
    size: f32,
    color: Option<Color32>,
}

impl IconMark {
    pub fn new(icon: Icon) -> Self {
        Self {
            icon,
            size: 18.0,
            color: None,
        }
    }

    pub fn size(mut self, size: f32) -> Self {
        self.size = size;
        self
    }

    pub fn color(mut self, color: Color32) -> Self {
        self.color = Some(color);
        self
    }
}

impl egui::Widget for IconMark {
    fn ui(self, ui: &mut egui::Ui) -> egui::Response {
        let (rect, response) = ui.allocate_exact_size(egui::Vec2::splat(self.size), Sense::hover());
        let color = self.color.unwrap_or(palette(ui.visuals()).muted);
        icons::paint(ui.painter(), self.icon, rect, color);
        response
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn contrast(a: Color32, b: Color32) -> f32 {
        let light = |c: Color32| {
            let [r, g, b] = [c.r(), c.g(), c.b()].map(|v| {
                let v = f32::from(v) / 255.0;
                if v <= 0.04045 {
                    v / 12.92
                } else {
                    ((v + 0.055) / 1.055).powf(2.4)
                }
            });
            0.2126 * r + 0.7152 * g + 0.0722 * b
        };
        let (a, b) = (light(a), light(b));
        (a.max(b) + 0.05) / (a.min(b) + 0.05)
    }

    #[test]
    fn every_text_is_readable_in_both_themes() {
        assert!((contrast(Color32::BLACK, Color32::WHITE) - 21.0).abs() < 0.01);
        for (name, p) in [("dark", &DARK), ("light", &LIGHT)] {
            let grounds = [
                ("bg", p.bg),
                ("surface", p.surface),
                ("raised", p.raised),
                ("field", p.field),
                ("accent_soft", p.accent_soft),
            ];
            let texts = [("text", p.text), ("muted", p.muted), ("accent", p.accent)];
            let states = [("ok", p.ok), ("warn", p.warn), ("err", p.err)];
            for (ground, back) in grounds {
                for (text, front) in texts.into_iter().chain(states) {
                    let c = contrast(front, back);
                    assert!(c >= 4.5, "{name}: {text} on {ground} is {c:.2}");
                }
            }
            for (ground, back) in [("hover", p.hover), ("pressed", p.pressed), ("bg", p.bg)] {
                let c = contrast(p.text, back);
                assert!(c >= 4.5, "{name}: text on {ground} is {c:.2}");
            }
            for back in [p.blue_top, p.blue_bottom] {
                let c = contrast(p.on_blue, back);
                assert!(c >= 4.5, "{name}: text on the main button is {c:.2}");
            }
        }
    }
}
