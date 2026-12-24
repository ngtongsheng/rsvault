use eframe::egui::accesskit::Role;
use eframe::egui::{Response, Ui, Widget};

use super::interaction::text_block;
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
        text_block(ui, theme::ERROR, self.text, theme::RED, Role::Alert)
    }
}
