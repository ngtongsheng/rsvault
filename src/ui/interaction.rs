//! What every clickable thing shares. Apps use it for controls of their own.

use eframe::egui::accesskit::Role;
use eframe::egui::{
    Color32, CursorIcon, Id, Painter, Rect, Response, Sense, Stroke, StrokeKind, Ui, Vec2,
    WidgetInfo, vec2,
};

use super::sizes;
use super::theme::TextStyle;

/// Between a control and its focus ring.
const RING_GAP: f32 = 2.0;

/// A clickable area with a role and a name for screen readers. The caller draws it.
pub fn click_area(ui: &Ui, rect: Rect, id: Id, role: Role, label: &str) -> Response {
    let response = ui.interact(rect, id, Sense::click());
    response.widget_info(|| WidgetInfo::labeled(role, ui.is_enabled(), label));
    response.on_hover_cursor(CursorIcon::PointingHand)
}

/// Gives screen readers content that is only read, never used. The id comes from the drawing order, so the same text
/// may stand twice.
pub(super) fn describe(ui: &mut Ui, rect: Rect, role: Role, label: &str) -> Response {
    let id = ui.next_auto_id();
    ui.skip_ahead_auto_ids(1);
    let response = ui.interact(rect, id, Sense::hover());
    response.widget_info(|| WidgetInfo::labeled(role, ui.is_enabled(), label));
    response
}

/// A wrapped block of text that fills the width and is only read.
pub(super) fn text_block(
    ui: &mut Ui,
    style: TextStyle,
    text: &str,
    color: Color32,
    role: Role,
) -> Response {
    let width = ui.available_width();
    let galley = style.layout(ui.painter(), text, color, width);
    let rect = allocate(ui, vec2(width, galley.size().y));
    ui.painter().galley(rect.min, galley, color);
    describe(ui, rect, role, text)
}

/// The keyboard focus outline, just outside `rect`.
pub fn focus_ring(painter: &Painter, rect: Rect, response: &Response, color: Color32) {
    if response.has_focus() {
        painter.rect_stroke(
            rect.expand(RING_GAP),
            0.0,
            Stroke::new(sizes::STRONG_LINE, color),
            StrokeKind::Outside,
        );
    }
}

/// Takes the space of a component: `natural`, or everything when the caller placed it in a rect of its own.
pub(super) fn allocate(ui: &mut Ui, natural: Vec2) -> Rect {
    let layout = ui.layout();
    let size = if layout.horizontal_justify() && layout.vertical_justify() {
        ui.available_size()
    } else {
        natural
    };
    ui.allocate_space(size).1
}
