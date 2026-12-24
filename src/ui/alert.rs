use eframe::egui::accesskit::Role;
use eframe::egui::{Response, Stroke, StrokeKind, Ui, Widget, vec2};

use super::interaction::{allocate, describe};
use super::{sizes, theme};

const PADDING_X: f32 = 14.0;
const PADDING_Y: f32 = 12.0;

/// A warning in a red outline.
#[must_use = "add it with `ui.add`"]
pub struct Alert<'a> {
    text: &'a str,
}

impl<'a> Alert<'a> {
    pub fn new(text: &'a str) -> Self {
        Self { text }
    }
}

impl Widget for Alert<'_> {
    fn ui(self, ui: &mut Ui) -> Response {
        let width = ui.available_width();
        let inset = vec2(PADDING_X + sizes::LINE, PADDING_Y + sizes::LINE);
        let text_width = width - 2.0 * inset.x;
        let galley = theme::DIALOG_BODY.layout(ui.painter(), self.text, theme::RED, text_width);
        let rect = allocate(ui, vec2(width, galley.size().y + 2.0 * inset.y));
        let line = Stroke::new(sizes::LINE, theme::RED);
        ui.painter()
            .rect_stroke(rect, 0.0, line, StrokeKind::Inside);
        ui.painter().galley(rect.min + inset, galley, theme::RED);
        describe(ui, rect, Role::Note, self.text)
    }
}
