use std::any::TypeId;
use std::ops::Range;

use eframe::egui::text::CharIndex;
use eframe::egui::{Id, Response, TextBuffer, TextEdit, Ui, Widget};

use super::{Password, field};

// egui's `TextEdit` copies its text every frame and keeps an undo history, so it gets the mask to work on and only
// the edits reach the password.
impl TextBuffer for Password {
    fn is_mutable(&self) -> bool {
        true
    }

    fn as_str(&self) -> &str {
        self.mask()
    }

    fn insert_text(&mut self, text: &str, char_index: CharIndex) -> usize {
        self.insert(text, char_index.0)
    }

    fn delete_char_range(&mut self, char_range: Range<CharIndex>) {
        self.delete(char_range.start.0..char_range.end.0);
    }

    /// Only undo and redo call this, with a mask from the history. There is no password to restore from it.
    fn replace_with(&mut self, _mask: &str) {}

    fn type_id(&self) -> TypeId {
        TypeId::of::<Self>()
    }
}

/// A one-line password input under its label. It shows only bullets.
#[must_use = "add it with `ui.add`"]
pub struct PasswordField<'a> {
    label: &'a str,
    password: &'a mut Password,
    id: Option<Id>,
}

impl<'a> PasswordField<'a> {
    pub fn new(label: &'a str, password: &'a mut Password) -> Self {
        Self {
            label,
            password,
            id: None,
        }
    }

    /// A known id, for [`forget_input`](super::forget_input).
    pub fn id(mut self, id: Id) -> Self {
        self.id = Some(id);
        self
    }
}

impl Widget for PasswordField<'_> {
    fn ui(self, ui: &mut Ui) -> Response {
        let edit = TextEdit::singleline(self.password).password(true);
        field::show(ui, self.label, self.id, edit)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::{forget_input, theme};
    use eframe::egui::text_edit::TextEditState;
    use eframe::egui::{Context, Event, Key, Modifiers, RawInput, Rect, pos2, vec2};

    fn frame(ctx: &Context, password: &mut Password, events: Vec<Event>) {
        let input = RawInput {
            events,
            ..Default::default()
        };
        let rect = Rect::from_min_size(pos2(0.0, 0.0), vec2(200.0, 54.0));
        let mut output = ctx.run_ui(input, |ui| {
            let field = PasswordField::new("Password", password).id(Id::unique("test"));
            ui.place(rect, field).request_focus();
        });
        // Nothing is painted, and egui insists that texture updates are handled.
        output.textures_delta.clear();
    }

    fn command_key(key: Key) -> Event {
        Event::Key {
            key,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: Modifiers::COMMAND,
        }
    }

    #[test]
    fn typing_reaches_the_password_and_undo_history_holds_only_the_mask() {
        let ctx = Context::default();
        theme::install(&ctx);
        let mut password = Password::default();
        frame(&ctx, &mut password, vec![]);
        for text in ["d", "ummy"] {
            frame(&ctx, &mut password, vec![Event::Text(text.to_owned())]);
        }
        assert_eq!(password.mask(), "•••••");

        let id = Id::unique("test");
        let history = TextEditState::load(&ctx, id).expect("state").undoer();
        assert!(!format!("{history:?}").contains("ummy"));

        frame(&ctx, &mut password, vec![command_key(Key::Z)]);
        assert_eq!(password.mask(), "•••••");
        frame(
            &ctx,
            &mut password,
            vec![command_key(Key::A), Event::Text("new".to_owned())],
        );
        assert_eq!(*password.take(), "new");

        forget_input(&ctx, id);
        assert!(TextEditState::load(&ctx, id).is_none());
    }
}
