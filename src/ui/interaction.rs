//! What every clickable thing shares. Apps use it for controls of their own.

use eframe::egui::accesskit::Role;
use eframe::egui::{
    Color32, CursorIcon, Id, Painter, Rect, Response, Sense, Stroke, StrokeKind, Ui, Vec2,
    WidgetInfo,
};

use super::sizes;

/// Between a control and its focus ring.
const RING_GAP: f32 = 2.0;

/// A clickable area with a role and a name for screen readers. The caller draws it.
pub fn click_area(ui: &Ui, rect: Rect, id: Id, role: Role, label: &str) -> Response {
    let response = ui.interact(rect, id, Sense::click());
    response.widget_info(|| WidgetInfo::labeled(role, ui.is_enabled(), label));
    response.on_hover_cursor(CursorIcon::PointingHand)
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
