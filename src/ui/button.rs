use eframe::egui::accesskit::Role;
use eframe::egui::{
    Align2, Color32, Painter, Rect, Response, Stroke, StrokeKind, Ui, Widget, vec2,
};

use super::interaction::{allocate, click_area, focus_ring};
use super::{sizes, theme};

/// How much of a filled button's colour is left under the pointer.
const HOVER_STRENGTH: f32 = 0.85;

/// A text button.
#[must_use = "add it with `ui.add`"]
pub struct Button<'a> {
    label: &'a str,
    fill: Color32,
    text: Color32,
    line: Color32,
}

impl<'a> Button<'a> {
    /// The main action of a dialog.
    pub fn red(label: &'a str) -> Self {
        Self::filled(label, theme::RED)
    }

    /// The main action of a screen without a dialog, or the selected one of several options.
    pub fn black(label: &'a str) -> Self {
        Self::filled(label, theme::BLACK)
    }

    /// Everything else.
    pub fn outlined(label: &'a str) -> Self {
        Self {
            label,
            fill: theme::WHITE,
            text: theme::BLACK,
            line: theme::INK,
        }
    }

    fn filled(label: &'a str, color: Color32) -> Self {
        Self {
            label,
            fill: color,
            text: theme::WHITE,
            line: color,
        }
    }
}

impl Widget for Button<'_> {
    fn ui(self, ui: &mut Ui) -> Response {
        let rect = allocate(ui, vec2(ui.available_width(), sizes::ACTION_HEIGHT));
        let id = ui.scope_id().with(self.label);
        let response = click_area(ui, rect, id, Role::Button, self.label);
        self.paint(ui.painter(), rect, &response);
        response
    }
}

impl Button<'_> {
    pub(super) fn paint(&self, painter: &Painter, rect: Rect, response: &Response) {
        let is_filled = self.fill == self.line;
        let (fill, line) = match (response.hovered(), is_filled) {
            (true, true) => {
                let faded = self.fill.gamma_multiply(HOVER_STRENGTH);
                (faded, Stroke::NONE)
            }
            (true, false) => (self.fill, Stroke::new(sizes::STRONG_LINE, self.line)),
            (false, _) => (self.fill, Stroke::new(sizes::LINE, self.line)),
        };
        painter.rect(rect, 0.0, fill, line, StrokeKind::Inside);
        let width = rect.width() - 2.0 * sizes::PART_GAP;
        let galley = theme::BUTTON.layout_line(painter, self.label, self.text, width);
        let text = Align2::CENTER_CENTER.anchor_size(rect.center(), galley.size());
        painter.galley(text.min, galley, self.text);
        focus_ring(painter, rect, response, theme::RED);
    }
}
