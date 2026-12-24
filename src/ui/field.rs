//! What the typed fields share: the caption above and the box around egui's `TextEdit`.

use eframe::egui::text_edit::TextEditState;
use eframe::egui::{
    Align2, Context, Frame, Id, Rect, Response, Stroke, StrokeKind, TextEdit, Ui, vec2,
};

use super::interaction::allocate;
use super::{sizes, theme};

/// Drops what egui remembers about a typed field: cursor and undo history. `id` is the one given to the field.
pub fn forget_input(ctx: &Context, id: Id) {
    ctx.data_mut(|data| data.remove::<TextEditState>(id));
}

pub(super) fn show(ui: &mut Ui, label: &str, id: Option<Id>, edit: TextEdit<'_>) -> Response {
    let id = id.unwrap_or_else(|| ui.scope_id().with(label));
    let width = ui.available_width();
    let caption = theme::LABEL.layout(ui.painter(), label, theme::BLACK, width);
    let box_top = caption.size().y + sizes::LABEL_GAP;
    let area = allocate(ui, vec2(width, box_top + sizes::FIELD_HEIGHT));
    ui.painter().galley(area.min, caption, theme::BLACK);
    let rect = Rect::from_min_max(area.min + vec2(0.0, box_top), area.max);

    // egui's `TextEdit` still takes keys while its `Ui` is disabled if it has the focus.
    let edit = edit
        .interactive(ui.is_enabled())
        .id(id)
        .frame(Frame::NONE)
        .font(theme::INPUT.font())
        .text_color(theme::BLACK)
        .align(Align2::LEFT_CENTER)
        .desired_width(f32::INFINITY);
    let response = ui.place(rect.shrink2(vec2(sizes::FIELD_PADDING, sizes::LINE)), edit);
    let border = if response.has_focus() {
        Stroke::new(sizes::STRONG_LINE, theme::BLACK)
    } else {
        theme::ink_line()
    };
    ui.painter()
        .rect_stroke(rect, 0.0, border, StrokeKind::Inside);
    response.accessible_name(label)
}
