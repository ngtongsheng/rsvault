use eframe::egui::{Color32, Painter, Pos2, Shape, Stroke, Vec2, vec2};

const THIN: f32 = 1.25;
const THICK: f32 = 1.5;

/// A small picture, painted as shapes so that it needs no font.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Icon {
    Info,
    Minimize,
    Close,
    More,
    Folder,
}

impl Icon {
    /// The space an icon takes at most.
    pub const SIZE: f32 = 14.0;

    pub fn paint(self, painter: &Painter, center: Pos2, color: Color32) {
        let line = |from: Vec2, to: Vec2, width: f32| {
            painter.line_segment([center + from, center + to], Stroke::new(width, color));
        };
        match self {
            Self::Info => {
                painter.circle_stroke(center, 6.5, Stroke::new(THICK, color));
                line(vec2(0.0, -0.8), vec2(0.0, 3.2), THICK);
                line(vec2(0.0, -3.5), vec2(0.0, -2.3), THICK);
            }
            Self::Minimize => line(vec2(-3.5, 0.0), vec2(3.5, 0.0), THIN),
            Self::Close => {
                line(vec2(-4.0, -4.0), vec2(4.0, 4.0), THIN);
                line(vec2(-4.0, 4.0), vec2(4.0, -4.0), THIN);
            }
            Self::More => {
                for offset in [-5.0, 0.0, 5.0] {
                    painter.circle_filled(center + vec2(offset, 0.0), 1.5, color);
                }
            }
            Self::Folder => {
                let outline = [
                    (-5.7, -3.9),
                    (-1.75, -3.9),
                    (-0.45, -2.2),
                    (5.7, -2.2),
                    (5.7, 3.9),
                    (-5.7, 3.9),
                ];
                let points = outline.map(|(x, y)| center + vec2(x, y)).to_vec();
                painter.add(Shape::closed_line(points, Stroke::new(THIN, color)));
            }
        }
    }
}
