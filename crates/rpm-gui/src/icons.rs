//! Line icons, drawn in code on a 24 x 24 grid so they stay sharp at every scale.

use eframe::egui::{
    self, accesskit::Role, pos2, vec2, Color32, CornerRadius, Painter, Pos2, Rect, Sense, Shape,
    Stroke, Vec2, WidgetInfo,
};

use crate::theme;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Icon {
    Activity,
    ArrowDown,
    ArrowUp,
    Check,
    Close,
    Copy,
    Erase,
    Eye,
    EyeOff,
    File,
    Folder,
    Gear,
    Help,
    Key,
    Lock,
    More,
    Pause,
    ShieldCheck,
    Toolbox,
    Unlock,
    Vault,
}

impl Icon {
    pub const ALL: [Icon; 21] = [
        Icon::Activity,
        Icon::ArrowDown,
        Icon::ArrowUp,
        Icon::Check,
        Icon::Close,
        Icon::Copy,
        Icon::Erase,
        Icon::Eye,
        Icon::EyeOff,
        Icon::File,
        Icon::Folder,
        Icon::Gear,
        Icon::Help,
        Icon::Key,
        Icon::Lock,
        Icon::More,
        Icon::Pause,
        Icon::ShieldCheck,
        Icon::Toolbox,
        Icon::Unlock,
        Icon::Vault,
    ];
}

/// Pen that maps the 24 x 24 grid to the target rectangle.
struct Pen<'a> {
    painter: &'a Painter,
    origin: Pos2,
    scale: f32,
    stroke: Stroke,
}

impl Pen<'_> {
    fn at(&self, x: f32, y: f32) -> Pos2 {
        self.origin + vec2(x, y) * self.scale
    }

    /// Open line with round ends. `egui` cuts line ends off flat.
    fn line(&self, points: &[(f32, f32)]) {
        self.path(points.iter().map(|&(x, y)| pos2(x, y)).collect());
    }

    fn path(&self, grid: Vec<Pos2>) {
        let points: Vec<Pos2> = grid.iter().map(|p| self.at(p.x, p.y)).collect();
        for end in [points[0], points[points.len() - 1]] {
            self.painter
                .circle_filled(end, self.stroke.width * 0.5, self.stroke.color);
        }
        self.painter.add(Shape::line(points, self.stroke));
    }

    fn closed(&self, corners: &[(f32, f32)], radius: f32) {
        let points = rounded(corners, radius)
            .into_iter()
            .map(|p| self.at(p.x, p.y))
            .collect();
        self.painter.add(Shape::closed_line(points, self.stroke));
    }

    fn rect(&self, x0: f32, y0: f32, x1: f32, y1: f32, radius: f32) {
        self.closed(&[(x0, y0), (x1, y0), (x1, y1), (x0, y1)], radius);
    }

    fn circle(&self, x: f32, y: f32, radius: f32) {
        self.painter
            .circle_stroke(self.at(x, y), radius * self.scale, self.stroke);
    }

    fn dot(&self, x: f32, y: f32, radius: f32) {
        self.painter
            .circle_filled(self.at(x, y), radius * self.scale, self.stroke.color);
    }
}

/// Points of an arc on the grid. Angles are in degrees and run clockwise from the right.
fn arc(x: f32, y: f32, radius: f32, from: f32, to: f32) -> Vec<Pos2> {
    const STEPS: usize = 14;
    (0..=STEPS)
        .map(|i| {
            let angle = (from + (to - from) * i as f32 / STEPS as f32).to_radians();
            pos2(x + radius * angle.cos(), y + radius * angle.sin())
        })
        .collect()
}

/// Closed outline whose corners are rounded.
fn rounded(corners: &[(f32, f32)], radius: f32) -> Vec<Pos2> {
    const STEPS: usize = 5;
    let n = corners.len();
    let point = |i: usize| pos2(corners[i % n].0, corners[i % n].1);
    let mut out = Vec::with_capacity(n * (STEPS + 1));
    for i in 0..n {
        let (prev, here, next) = (point(i + n - 1), point(i), point(i + 1));
        let toward = |other: Pos2| {
            let side = other - here;
            here + side.normalized() * radius.min(side.length() * 0.5)
        };
        let (a, b) = (toward(prev), toward(next));
        for step in 0..=STEPS {
            let t = step as f32 / STEPS as f32;
            out.push(a.lerp(here, t).lerp(here.lerp(b, t), t));
        }
    }
    out
}

/// Icon in the middle of `rect` with the standard line width.
pub fn paint(painter: &Painter, icon: Icon, rect: Rect, color: Color32) {
    paint_with(painter, icon, rect, color, 1.75);
}

/// Arrow of a part that can be opened. It turns from down (0) to up (1).
pub fn paint_chevron(painter: &Painter, rect: Rect, open: f32, color: Color32) {
    let size = rect.width().min(rect.height());
    let pen = Pen {
        painter,
        origin: rect.center() - Vec2::splat(size * 0.5),
        scale: size / 24.0,
        stroke: Stroke::new((2.0 * size / 24.0).max(1.2), color),
    };
    let bend = 3.0 * (1.0 - 2.0 * open.clamp(0.0, 1.0));
    pen.line(&[(6.0, 12.0 - bend), (12.0, 12.0 + bend), (18.0, 12.0 - bend)]);
}

/// Like [`paint`], with a line width in grid units.
pub fn paint_with(painter: &Painter, icon: Icon, rect: Rect, color: Color32, width: f32) {
    let size = rect.width().min(rect.height());
    if size < 1.0 {
        return;
    }
    let scale = size / 24.0;
    let p = Pen {
        painter,
        origin: rect.center() - Vec2::splat(size * 0.5),
        scale,
        stroke: Stroke::new((width * scale).max(1.2), color),
    };
    match icon {
        Icon::Activity => p.line(&[
            (2.5, 12.0),
            (7.0, 12.0),
            (10.0, 4.5),
            (14.0, 19.5),
            (17.0, 12.0),
            (21.5, 12.0),
        ]),
        Icon::ArrowDown => {
            p.line(&[(12.0, 5.0), (12.0, 19.0)]);
            p.line(&[(6.0, 13.0), (12.0, 19.0), (18.0, 13.0)]);
        }
        Icon::ArrowUp => {
            p.line(&[(12.0, 19.0), (12.0, 5.0)]);
            p.line(&[(6.0, 11.0), (12.0, 5.0), (18.0, 11.0)]);
        }
        Icon::Check => p.line(&[(4.5, 12.5), (9.5, 17.5), (19.5, 7.0)]),
        Icon::Close => {
            p.line(&[(6.0, 6.0), (18.0, 18.0)]);
            p.line(&[(18.0, 6.0), (6.0, 18.0)]);
        }
        Icon::Copy => {
            p.rect(8.6, 8.6, 20.6, 20.6, 2.4);
            p.line(&[
                (5.6, 15.4),
                (3.4, 15.4),
                (3.4, 3.4),
                (15.4, 3.4),
                (15.4, 5.6),
            ]);
        }
        Icon::Erase => {
            p.closed(
                &[
                    (2.8, 14.7),
                    (13.2, 4.0),
                    (20.8, 11.4),
                    (12.0, 20.5),
                    (8.4, 20.5),
                ],
                2.0,
            );
            p.line(&[(7.8, 9.6), (15.4, 17.0)]);
            p.line(&[(12.0, 20.5), (21.0, 20.5)]);
        }
        Icon::Eye | Icon::EyeOff => {
            let lid = |up: f32| {
                let curve = egui::epaint::CubicBezierShape::from_points_stroke(
                    [
                        pos2(2.5, 12.0),
                        pos2(6.5, 12.0 + up),
                        pos2(17.5, 12.0 + up),
                        pos2(21.5, 12.0),
                    ],
                    false,
                    Color32::TRANSPARENT,
                    Stroke::NONE,
                );
                p.path((0..=16).map(|i| curve.sample(i as f32 / 16.0)).collect());
            };
            lid(-9.0);
            lid(9.0);
            p.circle(12.0, 12.0, 2.9);
            if icon == Icon::EyeOff {
                p.line(&[(4.5, 20.0), (19.5, 4.0)]);
            }
        }
        Icon::File => {
            p.closed(
                &[
                    (5.0, 2.8),
                    (13.6, 2.8),
                    (19.0, 8.2),
                    (19.0, 21.2),
                    (5.0, 21.2),
                ],
                2.0,
            );
            p.line(&[(13.4, 3.2), (13.4, 8.4), (18.6, 8.4)]);
        }
        Icon::Folder => p.closed(
            &[
                (2.8, 4.8),
                (9.4, 4.8),
                (11.8, 7.6),
                (21.2, 7.6),
                (21.2, 19.4),
                (2.8, 19.4),
            ],
            1.9,
        ),
        Icon::Gear => {
            const TEETH: usize = 8;
            let mut corners = Vec::with_capacity(TEETH * 4);
            for tooth in 0..TEETH {
                let mid = 360.0 / TEETH as f32 * tooth as f32 - 90.0;
                for (offset, radius) in [(-14.0, 7.2), (-9.0, 9.8), (9.0, 9.8), (14.0, 7.2)] {
                    let angle = (mid + offset as f32).to_radians();
                    corners.push((12.0 + radius * angle.cos(), 12.0 + radius * angle.sin()));
                }
            }
            p.closed(&corners, 0.8);
            p.circle(12.0, 12.0, 3.0);
        }
        Icon::Help => {
            p.circle(12.0, 12.0, 9.3);
            let mut hook = arc(12.0, 9.6, 2.7, 190.0, 400.0);
            hook.push(pos2(12.0, 13.6));
            p.path(hook);
            p.dot(12.0, 16.9, 1.1);
        }
        Icon::Key => {
            p.circle(8.0, 16.0, 4.6);
            p.line(&[(11.3, 12.7), (20.5, 3.5)]);
            p.line(&[(16.2, 7.8), (19.0, 10.6)]);
        }
        Icon::Lock | Icon::Unlock => {
            p.rect(4.5, 10.5, 19.5, 21.0, 2.6);
            let mut shackle = vec![pos2(8.0, 10.5)];
            shackle.extend(arc(12.0, 7.4, 4.0, 180.0, 360.0));
            if icon == Icon::Lock {
                shackle.push(pos2(16.0, 10.5));
            }
            p.path(shackle);
            p.dot(12.0, 15.7, 1.4);
        }
        Icon::More => {
            for x in [5.5, 12.0, 18.5] {
                p.dot(x, 12.0, 1.7);
            }
        }
        Icon::Pause => {
            p.line(&[(8.5, 6.0), (8.5, 18.0)]);
            p.line(&[(15.5, 6.0), (15.5, 18.0)]);
        }
        Icon::ShieldCheck => {
            p.closed(
                &[
                    (12.0, 2.4),
                    (20.0, 5.4),
                    (20.0, 12.0),
                    (17.2, 18.0),
                    (12.0, 21.8),
                    (6.8, 18.0),
                    (4.0, 12.0),
                    (4.0, 5.4),
                ],
                2.0,
            );
            p.line(&[(8.4, 12.0), (11.0, 14.6), (15.8, 9.4)]);
        }
        Icon::Toolbox => {
            p.rect(2.8, 8.0, 21.2, 20.0, 2.4);
            p.line(&[(8.4, 8.0), (8.4, 4.6), (15.6, 4.6), (15.6, 8.0)]);
            p.line(&[(2.8, 13.4), (21.2, 13.4)]);
            p.line(&[(9.0, 11.8), (9.0, 15.2)]);
            p.line(&[(15.0, 11.8), (15.0, 15.2)]);
        }
        Icon::Vault => {
            p.rect(2.8, 3.4, 21.2, 19.2, 2.6);
            p.circle(12.0, 11.3, 4.2);
            p.dot(12.0, 11.3, 1.2);
            for angle in [0.0_f32, 90.0, 180.0, 270.0] {
                let (sin, cos) = (angle - 45.0).to_radians().sin_cos();
                p.line(&[
                    (12.0 + 4.2 * cos, 11.3 + 4.2 * sin),
                    (12.0 + 5.6 * cos, 11.3 + 5.6 * sin),
                ]);
            }
            p.line(&[(6.5, 19.4), (6.5, 21.4)]);
            p.line(&[(17.5, 19.4), (17.5, 21.4)]);
        }
    }
}

/// Button that shows only an icon. Its text appears as a tooltip and for screen readers.
#[must_use = "Add it with ui.add"]
pub struct IconButton<'a> {
    icon: Icon,
    tip: &'a str,
    size: Vec2,
    icon_size: f32,
    framed: bool,
    color: Option<Color32>,
}

impl<'a> IconButton<'a> {
    pub fn new(icon: Icon, tip: &'a str) -> Self {
        Self {
            icon,
            tip,
            size: Vec2::splat(32.0),
            icon_size: 18.0,
            framed: false,
            color: None,
        }
    }

    pub fn size(mut self, size: f32) -> Self {
        self.size = Vec2::splat(size);
        self
    }

    pub fn min_size(mut self, size: Vec2) -> Self {
        self.size = size;
        self
    }

    pub fn icon_size(mut self, size: f32) -> Self {
        self.icon_size = size;
        self
    }

    /// Give it the look of a normal button.
    pub fn framed(mut self) -> Self {
        self.framed = true;
        self
    }

    pub fn color(mut self, color: Color32) -> Self {
        self.color = Some(color);
        self
    }
}

impl egui::Widget for IconButton<'_> {
    fn ui(self, ui: &mut egui::Ui) -> egui::Response {
        let (rect, response) = ui.allocate_exact_size(self.size, Sense::click());
        response.widget_info(|| WidgetInfo::labeled(Role::Button, ui.is_enabled(), self.tip));
        if ui.is_rect_visible(rect) {
            let p = theme::palette(ui.visuals());
            let hover = ui.ctx().animate_bool(response.id, response.hovered());
            let base = if self.framed { p.raised } else { p.hover };
            let fill = if response.is_pointer_button_down_on() {
                p.pressed
            } else if self.framed {
                theme::mix(base, p.hover, hover)
            } else {
                base.gamma_multiply(hover)
            };
            let painter = ui.painter();
            painter.rect_filled(rect, CornerRadius::same(8), fill);
            if self.framed {
                painter.rect_stroke(
                    rect,
                    CornerRadius::same(8),
                    Stroke::new(1.0_f32, theme::mix(p.line, p.line_strong, hover)),
                    egui::StrokeKind::Inside,
                );
            }
            let color = self
                .color
                .unwrap_or_else(|| theme::mix(p.muted, p.text, hover));
            let at = Rect::from_center_size(rect.center(), Vec2::splat(self.icon_size));
            paint(painter, self.icon, at, color);
            theme::focus_ring(ui, &response, rect, 8);
        }
        response.on_hover_text(self.tip)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_icon_draws_inside_its_rectangle() {
        let ctx = egui::Context::default();
        for icon in Icon::ALL {
            let rect = Rect::from_min_size(pos2(40.0, 40.0), Vec2::splat(24.0));
            let mut out = ctx.run_ui(Default::default(), |ui| {
                paint(ui.painter(), icon, rect, Color32::WHITE);
            });
            out.textures_delta.clear();
            let drawn = out
                .shapes
                .iter()
                .map(|s| s.shape.visual_bounding_rect())
                .filter(|r| r.is_positive())
                .fold(Rect::NOTHING, Rect::union);
            // Three dots in a row are flat.
            let min_height = if icon == Icon::More { 3.0 } else { 6.0 };
            assert!(
                drawn.width() > 6.0 && drawn.height() > min_height,
                "{icon:?}"
            );
            assert!(rect.expand(0.5).contains_rect(drawn), "{icon:?}: {drawn:?}");
        }
    }
}
