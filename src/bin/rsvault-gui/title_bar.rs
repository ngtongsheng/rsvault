//! The window has no OS frame: this bar moves, minimizes and closes it.

use eframe::egui::{
    Color32, Id, Painter, Pos2, Rect, Response, Sense, Stroke, Ui, ViewportCommand,
};
use eframe::egui::{pos2, vec2};

use crate::{theme, widgets};

pub const HEIGHT: f32 = 40.0;
const BUTTON_WIDTH: f32 = 34.0;
const EDGE: f32 = 6.0;

/// Returns true when the info icon was clicked.
pub fn show(ui: &Ui) -> bool {
    let bar = Rect::from_min_size(ui.max_rect().min, vec2(ui.max_rect().width(), HEIGHT));
    // Not `Sense::drag()`: that also takes keyboard focus. Buttons added later lie on top.
    let drag = ui.interact(bar, Id::unique("title-bar"), Sense::DRAG);
    if drag.drag_started() {
        ui.ctx().send_viewport_cmd(ViewportCommand::StartDrag);
    }

    let button = |from_right: f32, label: &str| {
        let right = bar.right() - EDGE - from_right * BUTTON_WIDTH;
        let rect = Rect::from_min_max(
            pos2(right - BUTTON_WIDTH, bar.top() + 2.0),
            pos2(right, bar.bottom() - 2.0),
        );
        let response = widgets::click_area(ui, rect, Id::unique(label), label, true);
        widgets::focus_ring(ui.painter(), rect.shrink(4.0), &response, theme::RED);
        (rect.center(), response)
    };

    let (center, about) = button(2.0, "About");
    draw_info(ui.painter(), center, hover_color(&about, theme::BLACK));

    let (center, minimize) = button(1.0, "Minimize");
    let color = hover_color(&minimize, theme::BLACK);
    ui.painter().line_segment(
        [center - vec2(3.5, 0.0), center + vec2(3.5, 0.0)],
        Stroke::new(1.25, color),
    );
    if minimize.clicked() {
        ui.ctx().send_viewport_cmd(ViewportCommand::Minimized(true));
    }

    let (center, close) = button(0.0, "Close");
    draw_cross(ui.painter(), center, hover_color(&close, theme::RED));
    if close.clicked() {
        ui.ctx().send_viewport_cmd(ViewportCommand::Close);
    }
    about.clicked()
}

fn hover_color(response: &Response, hovered: Color32) -> Color32 {
    if response.hovered() {
        hovered
    } else {
        theme::INK
    }
}

fn draw_info(painter: &Painter, center: Pos2, color: Color32) {
    let stroke = Stroke::new(1.5, color);
    painter.circle_stroke(center, 6.5, stroke);
    painter.line_segment([center + vec2(0.0, -0.8), center + vec2(0.0, 3.2)], stroke);
    painter.line_segment([center + vec2(0.0, -3.5), center + vec2(0.0, -2.3)], stroke);
}

fn draw_cross(painter: &Painter, center: Pos2, color: Color32) {
    let stroke = Stroke::new(1.25, color);
    painter.line_segment([center + vec2(-4.0, -4.0), center + vec2(4.0, 4.0)], stroke);
    painter.line_segment([center + vec2(-4.0, 4.0), center + vec2(4.0, -4.0)], stroke);
}
