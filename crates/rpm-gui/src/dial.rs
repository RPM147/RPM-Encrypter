//! The vault dial: the lock of the logo inside a ring of 60 marks. It shows what the program
//! does: an open lock waits for files, the marks light up with the progress, and the lock
//! closes when the vault is ready.

use eframe::egui::{vec2, Color32, CornerRadius, Painter, Pos2, Rect, Shape, Stroke};

use crate::theme::{self, Palette};

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Dial {
    /// Part of the ring that is lit, 0 to 1.
    pub progress: f32,
    /// 0: the lock is closed, 1: it is open.
    pub open: f32,
    /// Light behind the dial, 0 to 1.
    pub glow: f32,
    /// Turns of the ring, for work without a known length.
    pub spin: f32,
    /// 1 turns the lit marks off again, without moving them.
    pub fade: f32,
    /// Colour of the lit marks. The default is the blue of the logo.
    pub tone: Option<Color32>,
}

const SKY: Color32 = Color32::from_rgb(0x3F, 0xB4, 0xFF);

pub fn paint(painter: &Painter, center: Pos2, radius: f32, p: &Palette, dial: Dial) {
    let px = painter.ctx().pixels_per_point().recip();
    if dial.glow > 0.0 {
        let color = dial.tone.unwrap_or(p.blue_top);
        painter.add(theme::glow(
            center,
            radius * 1.7,
            color.gamma_multiply(0.38 * dial.glow),
        ));
    }

    // A small ring has fewer marks, otherwise they melt into a circle.
    let small = radius < 40.0;
    let marks: usize = if small { 24 } else { 60 };
    let lit = dial.progress.clamp(0.0, 1.0) * marks as f32;
    for i in 0..marks {
        let turn = i as f32 / marks as f32;
        let angle = (turn + dial.spin) * std::f32::consts::TAU - std::f32::consts::FRAC_PI_2;
        let dir = vec2(angle.cos(), angle.sin());
        let long = !small && i % 5 == 0;
        let inner = if long { 0.86 } else { 0.91 };
        let inner = if small { 0.8 } else { inner };
        let on = (lit - i as f32).clamp(0.0, 1.0) * (1.0 - dial.fade);
        let color = match dial.tone {
            Some(tone) => tone,
            None => theme::mix(SKY, p.blue_top, (turn * 2.0 - 1.0).abs()),
        };
        let idle = if long { p.line_strong } else { p.line };
        let idle = if small { p.line_strong } else { idle };
        let width = if small {
            1.5
        } else {
            (radius * 0.017).max(1.5)
        };
        painter.line_segment(
            [center + dir * (radius * inner), center + dir * radius],
            Stroke::new(width, theme::mix(idle, color, on)),
        );
    }

    if !small {
        // The knob of the dial, lit from above, and the mark that the ring turns under.
        let knob = radius * 0.72;
        let rect = Rect::from_center_size(center, vec2(knob, knob) * 2.0);
        let (top, bottom) = (theme::mix(p.surface, p.raised, 0.9), p.surface);
        painter.add(theme::gradient_rect(rect, knob, top, bottom, px));
        painter.circle_stroke(center, knob, Stroke::new(1.0_f32, p.line));
        let tip = center - vec2(0.0, radius * 0.775);
        let w = radius * 0.035;
        painter.add(Shape::convex_polygon(
            vec![tip + vec2(-w, w * 1.6), tip, tip + vec2(w, w * 1.6)],
            dial.tone.unwrap_or(p.accent),
            Stroke::NONE,
        ));
    }
    let lock = if small { 1.25 } else { 0.78 };
    paint_lock(painter, center, radius * lock, dial.open);
}

/// The logo, `height` points high. Its shackle floats a little above the body.
pub fn paint_logo(painter: &Painter, center: Pos2, height: f32) {
    draw_lock(painter, center, height, 0.0, 196.0);
}

/// The lock of the logo as a sign: closed at 0, open at 1.
fn paint_lock(painter: &Painter, center: Pos2, height: f32, open: f32) {
    // Closed, both ends of the shackle are inside the body. Open, only the left one is.
    let lift = 82.0 * open.clamp(0.0, 1.0) - 30.0;
    draw_lock(painter, center, height, lift, 215.0);
}

fn draw_lock(painter: &Painter, center: Pos2, height: f32, lift: f32, left_end: f32) {
    let px = painter.ctx().pixels_per_point().recip();
    // Shape and colours of `assets/icon.png`.
    let unit = height / 480.0;
    let at = |x: f32, y: f32| center + vec2(x - 256.0, y - 256.0) * unit;
    let (light, middle, deep) = (
        Color32::from_rgb(0x17, 0x9B, 0xFF),
        Color32::from_rgb(0x18, 0x7F, 0xFF),
        Color32::from_rgb(0x16, 0x50, 0xFF),
    );
    let width = 52.0 * unit;
    let (left, right, top) = (163.0, 349.0, 135.0 - lift);
    let mut points = vec![at(left, left_end)];
    let r = (right - left) * 0.5;
    points.extend((0..=24).map(|i| {
        let angle = std::f32::consts::PI * (1.0 + i as f32 / 24.0);
        at(256.0 + r * angle.cos(), top + r * angle.sin())
    }));
    // The free end leaves the body when the lock opens.
    points.push(at(right, 184.0 - lift * 0.9));
    painter.add(Shape::line(
        points,
        Stroke::new(width, theme::mix(light, middle, 0.45)),
    ));
    let body = Rect::from_min_max(at(71.0, 209.0), at(441.0, 496.0));
    painter.add(theme::gradient_rect(body, 42.0 * unit, middle, deep, px));
    painter.circle_filled(at(256.0, 321.0), 35.0 * unit, Color32::WHITE);
    painter.rect_filled(
        Rect::from_min_max(at(236.0, 330.0), at(276.0, 419.0)),
        CornerRadius::same((20.0 * unit).round() as u8),
        Color32::WHITE,
    );
}

#[cfg(test)]
mod tests {
    use eframe::egui;

    use super::*;

    #[test]
    fn a_closed_lock_has_no_gap_and_an_open_one_has() {
        let ctx = egui::Context::default();
        for (open, gap) in [(0.0, false), (1.0, true)] {
            let mut out = ctx.run_ui(Default::default(), |ui| {
                paint_lock(ui.painter(), Pos2::new(256.0, 256.0), 480.0, open);
            });
            out.textures_delta.clear();
            let ends = out.shapes.iter().find_map(|s| match &s.shape {
                Shape::Path(path) => Some((path.points[0].y, path.points[path.points.len() - 1].y)),
                _ => None,
            });
            let (left, right) = ends.unwrap();
            let body_top = 209.0;
            assert!(left >= body_top);
            assert_eq!(right < body_top, gap);
        }
    }
}
