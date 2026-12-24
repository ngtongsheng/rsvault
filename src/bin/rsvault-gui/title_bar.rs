//! The window has no OS frame: this bar moves, minimizes and closes it.

use eframe::egui::{Id, Rect, Sense, Ui, ViewportCommand, pos2, vec2};
use rsvault::ui::theme::Tone;
use rsvault::ui::{Icon, IconButton, sizes};

const EDGE: f32 = 6.0;

/// Returns true when the info icon was clicked.
pub fn show(ui: &mut Ui) -> bool {
    let window = ui.max_rect();
    let bar = Rect::from_min_size(window.min, vec2(window.width(), sizes::TITLE_BAR_HEIGHT));
    // Not `Sense::drag()`: that also takes keyboard focus. Buttons added later lie on top.
    let drag = ui.interact(bar, Id::unique("title-bar"), Sense::DRAG);
    if drag.drag_started() {
        ui.ctx().send_viewport_cmd(ViewportCommand::StartDrag);
    }

    let mut clicked = |from_right: f32, button: IconButton| {
        let x = bar.right() - EDGE - (from_right + 0.5) * sizes::ICON_BUTTON.x;
        let rect = Rect::from_center_size(pos2(x, bar.center().y), sizes::ICON_BUTTON);
        ui.place(rect, button).clicked()
    };
    let about = clicked(2.0, IconButton::new(Icon::Info, "About"));
    let minimize = clicked(1.0, IconButton::new(Icon::Minimize, "Minimize"));
    let close = clicked(
        0.0,
        IconButton::new(Icon::Close, "Close").tone(Tone::Danger),
    );
    if minimize {
        ui.ctx().send_viewport_cmd(ViewportCommand::Minimized(true));
    }
    if close {
        ui.ctx().send_viewport_cmd(ViewportCommand::Close);
    }
    about
}
