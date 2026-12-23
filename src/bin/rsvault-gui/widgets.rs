//! Square, flat controls shared by the screens.

use eframe::egui::accesskit::Role;
use eframe::egui::{
    Align2, Color32, CursorIcon, Id, Painter, Rect, Response, Sense, Stroke, StrokeKind, Ui,
    WidgetInfo,
};

use crate::theme;

pub struct ButtonColors {
    pub fill: Color32,
    pub text: Color32,
    pub line: Color32,
}

pub const OUTLINED: ButtonColors = ButtonColors {
    fill: theme::WHITE,
    text: theme::BLACK,
    line: theme::INK,
};

pub const SOLID_RED: ButtonColors = ButtonColors {
    fill: theme::RED,
    text: theme::WHITE,
    line: theme::RED,
};

pub const SOLID_BLACK: ButtonColors = ButtonColors {
    fill: theme::BLACK,
    text: theme::WHITE,
    line: theme::BLACK,
};

/// A clickable area named `label` for screen readers. The caller draws it.
pub fn click_area(ui: &Ui, rect: Rect, id: Id, label: &str, enabled: bool) -> Response {
    let sense = if enabled {
        Sense::click()
    } else {
        Sense::hover()
    };
    let response = ui.interact(rect, id, sense);
    response.widget_info(|| WidgetInfo::labeled(Role::Button, enabled, label));
    if enabled {
        response.on_hover_cursor(CursorIcon::PointingHand)
    } else {
        response
    }
}

/// The keyboard focus outline, 2px outside the control.
pub fn focus_ring(painter: &Painter, rect: Rect, response: &Response, color: Color32) {
    if response.has_focus() {
        painter.rect_stroke(
            rect.expand(2.0),
            0.0,
            Stroke::new(2.0, color),
            StrokeKind::Outside,
        );
    }
}

pub fn button(ui: &Ui, rect: Rect, label: &str, colors: &ButtonColors, enabled: bool) -> Response {
    let response = click_area(ui, rect, ui.scope_id().with(label), label, enabled);
    let painter = ui.painter();
    let line = if enabled && response.hovered() {
        2.0
    } else {
        1.0
    };
    painter.rect(
        rect,
        0.0,
        colors.fill,
        Stroke::new(line, colors.line),
        StrokeKind::Inside,
    );
    let galley = theme::BUTTON.layout(painter, label, colors.text, f32::INFINITY);
    let text = Align2::CENTER_CENTER.anchor_size(rect.center(), galley.size());
    painter.galley(text.min, galley, colors.text);
    focus_ring(painter, rect, &response, theme::RED);
    response
}
