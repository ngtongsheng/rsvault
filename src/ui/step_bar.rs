use eframe::egui::accesskit::Role;
use eframe::egui::{Rect, Response, StrokeKind, Ui, Widget, vec2};

use super::interaction::{allocate, describe};
use super::{sizes, theme};

const HEIGHT: f32 = 8.0;
const GAP: f32 = 4.0;

/// One segment for each step: black up to the current one, else outlined. Screen readers get "Step n of m".
#[must_use = "add it with `ui.add`"]
pub struct StepBar {
    current: usize,
    total: usize,
}

impl StepBar {
    /// `current` counts from 1 to `total`.
    pub fn new(current: usize, total: usize) -> Self {
        Self { current, total }
    }
}

impl Widget for StepBar {
    fn ui(self, ui: &mut Ui) -> Response {
        let rect = allocate(ui, vec2(ui.available_width(), HEIGHT));
        let gaps = self.total.saturating_sub(1) as f32 * GAP;
        let width = (rect.width() - gaps) / self.total as f32;
        for index in 0..self.total {
            let min = rect.min + vec2(index as f32 * (width + GAP), 0.0);
            let segment = Rect::from_min_size(min, vec2(width, rect.height()));
            let (fill, line) = if index < self.current {
                (theme::BLACK, theme::BLACK)
            } else {
                (theme::WHITE, theme::INK)
            };
            ui.painter()
                .rect(segment, 0.0, fill, (sizes::LINE, line), StrokeKind::Inside);
        }
        let name = format!("Step {} of {}", self.current, self.total);
        describe(ui, rect, Role::Image, &name)
    }
}
