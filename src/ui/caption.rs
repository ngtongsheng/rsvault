use eframe::egui::accesskit::Role;
use eframe::egui::{Response, Ui, Widget};

use super::interaction::text_block;
use super::theme;

/// The caption of a control that draws none itself, such as a [`Segmented`](super::Segmented) switch.
#[must_use = "add it with `ui.add`"]
pub struct Caption<'a> {
    text: &'a str,
}

impl<'a> Caption<'a> {
    pub fn new(text: &'a str) -> Self {
        Self { text }
    }
}

impl Widget for Caption<'_> {
    fn ui(self, ui: &mut Ui) -> Response {
        text_block(ui, theme::LABEL, self.text, theme::BLACK, Role::Label)
    }
}
