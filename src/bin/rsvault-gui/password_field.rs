//! A one-line password input. egui's `TextEdit` copies its text every frame and keeps an undo history, so it gets
//! the mask to work on and only the edits reach the password.

use std::any::TypeId;
use std::ops::Range;

use eframe::egui::text::CharIndex;
use eframe::egui::text_edit::TextEditState;
use eframe::egui::{self, Align2, Frame, Id, Rect, Response, TextBuffer, TextEdit, Ui};

use crate::password::Password;
use crate::theme;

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

/// Draws the input in `rect`. `label` names it for screen readers.
pub fn show(ui: &mut Ui, rect: Rect, id: Id, label: &str, password: &mut Password) -> Response {
    let edit = TextEdit::singleline(password)
        .id(id)
        .password(true)
        .frame(Frame::NONE)
        .font(theme::INPUT.font())
        .text_color(theme::BLACK)
        .align(Align2::LEFT_CENTER)
        .desired_width(f32::INFINITY);
    let response = ui.put(rect.shrink2(egui::vec2(10.0, 1.0)), edit);
    let border = if response.has_focus() {
        egui::Stroke::new(2.0, theme::BLACK)
    } else {
        theme::ink_line()
    };
    ui.painter()
        .rect_stroke(rect, 0.0, border, egui::StrokeKind::Inside);
    response.accessible_name(label)
}

/// Drops what egui remembers about the input: cursor and undo history.
pub fn forget(ctx: &egui::Context, id: Id) {
    ctx.data_mut(|data| data.remove::<TextEditState>(id));
}

#[cfg(test)]
mod tests {
    use super::*;
    use eframe::egui::{Context, Event, Key, Modifiers, RawInput, pos2, vec2};

    fn frame(ctx: &Context, password: &mut Password, events: Vec<Event>) {
        let input = RawInput {
            events,
            ..Default::default()
        };
        let rect = Rect::from_min_size(pos2(0.0, 0.0), vec2(200.0, 36.0));
        let mut output = ctx.run_ui(input, |ui| {
            show(ui, rect, Id::unique("test"), "Password", password).request_focus();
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

        forget(&ctx, id);
        assert!(TextEditState::load(&ctx, id).is_none());
    }
}
