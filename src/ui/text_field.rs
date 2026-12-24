use std::sync::Arc;

use eframe::egui::{Galley, Id, Response, TextBuffer, TextEdit, Ui, Widget};

use super::{field, theme};

/// A one-line text input under its label, shown in upper case while the typed text keeps its case.
#[must_use = "add it with `ui.add`"]
pub struct TextField<'a> {
    label: &'a str,
    text: &'a mut String,
    id: Option<Id>,
}

impl<'a> TextField<'a> {
    pub fn new(label: &'a str, text: &'a mut String) -> Self {
        Self {
            label,
            text,
            id: None,
        }
    }

    /// A known id, for [`forget_input`](super::forget_input).
    pub fn id(mut self, id: Id) -> Self {
        self.id = Some(id);
        self
    }
}

impl Widget for TextField<'_> {
    fn ui(self, ui: &mut Ui) -> Response {
        let mut upper = |ui: &Ui, typed: &dyn TextBuffer, _width: f32| -> Arc<Galley> {
            // One character for each typed one, or the cursor would land in the wrong place.
            let shown = typed
                .as_str()
                .chars()
                .map(|c| c.to_ascii_uppercase())
                .collect();
            ui.painter()
                .layout_no_wrap(shown, theme::INPUT.font(), theme::BLACK)
        };
        let edit = TextEdit::singleline(self.text).layouter(&mut upper);
        field::show(ui, self.label, self.id, edit)
    }
}
