//! A one-line text input, shown in upper case while the typed text keeps its case.

use std::sync::Arc;

use eframe::egui::{
    self, Align2, Frame, Galley, Id, Rect, Response, Stroke, StrokeKind, TextBuffer, TextEdit, Ui,
};
use rsvault::ui::{sizes, theme};

/// Draws the input in `rect`. `label` names it for screen readers.
pub fn show(ui: &mut Ui, rect: Rect, id: Id, label: &str, text: &mut String) -> Response {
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
    let edit = TextEdit::singleline(text).layouter(&mut upper);
    place(ui, rect, id, label, edit)
}

/// The input's look, shared with the password field.
pub fn place(ui: &mut Ui, rect: Rect, id: Id, label: &str, edit: TextEdit<'_>) -> Response {
    let edit = edit
        .id(id)
        .frame(Frame::NONE)
        .font(theme::INPUT.font())
        .text_color(theme::BLACK)
        .align(Align2::LEFT_CENTER)
        .desired_width(f32::INFINITY);
    let response = ui.put(
        rect.shrink2(egui::vec2(sizes::FIELD_PADDING, sizes::LINE)),
        edit,
    );
    let border = if response.has_focus() {
        Stroke::new(sizes::STRONG_LINE, theme::BLACK)
    } else {
        theme::ink_line()
    };
    ui.painter()
        .rect_stroke(rect, 0.0, border, StrokeKind::Inside);
    response.accessible_name(label)
}
