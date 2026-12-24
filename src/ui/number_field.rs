use std::any::TypeId;
use std::ops::Range;

use eframe::egui::text::CharIndex;
use eframe::egui::{Id, Response, TextBuffer, TextEdit, Ui, Widget};

use super::field;

/// A one-line input under its label that takes only the digits 0 to 9, typed or pasted. The caller keeps the text,
/// parses it and applies its own limits.
#[must_use = "add it with `ui.add`"]
pub struct NumberField<'a> {
    label: &'a str,
    digits: Digits<'a>,
    id: Option<Id>,
}

impl<'a> NumberField<'a> {
    pub fn new(label: &'a str, text: &'a mut String) -> Self {
        Self {
            label,
            digits: Digits(text),
            id: None,
        }
    }

    /// A known id, for [`forget_input`](super::forget_input).
    pub fn id(mut self, id: Id) -> Self {
        self.id = Some(id);
        self
    }
}

impl Widget for NumberField<'_> {
    fn ui(mut self, ui: &mut Ui) -> Response {
        let edit = TextEdit::singleline(&mut self.digits);
        field::show(ui, self.label, self.id, edit)
    }
}

/// The caller's text, refusing everything but digits on the way in.
struct Digits<'a>(&'a mut String);

impl TextBuffer for Digits<'_> {
    fn is_mutable(&self) -> bool {
        true
    }

    fn as_str(&self) -> &str {
        self.0
    }

    fn insert_text(&mut self, text: &str, char_index: CharIndex) -> usize {
        let digits: String = text.chars().filter(char::is_ascii_digit).collect();
        self.0.insert_text(&digits, char_index)
    }

    fn delete_char_range(&mut self, char_range: Range<CharIndex>) {
        self.0.delete_char_range(char_range);
    }

    fn type_id(&self) -> TypeId {
        TypeId::of::<Digits<'static>>()
    }
}

#[cfg(test)]
mod tests {
    use eframe::egui::{Context, Event, RawInput};

    use super::*;
    use crate::ui::theme;

    fn typed(enabled: bool, events: [Event; 2]) -> String {
        let ctx = Context::default();
        theme::install(&ctx);
        let mut text = String::new();
        for events in [vec![], events.to_vec()] {
            let input = RawInput {
                events,
                ..Default::default()
            };
            ctx.run_ui(input, |ui| {
                let field = NumberField::new("Size", &mut text);
                ui.add_enabled(enabled, field).request_focus();
            })
            .drop_without_applying_deltas();
        }
        text
    }

    fn events() -> [Event; 2] {
        [
            Event::Text("1a-.\u{663}2".to_owned()),
            Event::Paste(" 3 GB\n4,5".to_owned()),
        ]
    }

    #[test]
    fn keeps_only_the_digits_typed_or_pasted() {
        assert_eq!(typed(true, events()), "12345");
    }

    #[test]
    fn takes_nothing_while_disabled() {
        assert_eq!(typed(false, events()), "");
    }
}
