use eframe::egui::accesskit::Role;
use eframe::egui::{Response, Ui, Widget, vec2};

use super::interaction::{allocate, describe};
use super::theme;

/// Why something was refused or failed, in red.
#[must_use = "add it with `ui.add`"]
pub struct ErrorText<'a> {
    text: &'a str,
}

impl<'a> ErrorText<'a> {
    pub fn new(text: &'a str) -> Self {
        Self { text }
    }
}

impl Widget for ErrorText<'_> {
    fn ui(self, ui: &mut Ui) -> Response {
        let width = ui.available_width();
        let galley = theme::ERROR.layout(ui.painter(), self.text, theme::RED, width);
        let rect = allocate(ui, vec2(width, galley.size().y));
        ui.painter().galley(rect.min, galley, theme::RED);
        describe(ui, rect, Role::Alert, self.text)
    }
}
