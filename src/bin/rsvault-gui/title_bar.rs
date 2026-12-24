//! The window has no OS frame: this bar moves, minimizes and closes it.

use eframe::egui::{Ui, ViewportCommand};
use rsvault::ui::theme::Tone;
use rsvault::ui::{Icon, IconButton, TitleBar, TitleBarEvent};

#[derive(Clone, Copy)]
enum Item {
    About,
    Minimize,
    Close,
}

/// Returns true when the info icon was clicked.
pub fn show(ui: &mut Ui) -> bool {
    let close = IconButton::new(Icon::Close, "Close").tone(Tone::Danger);
    let event = TitleBar::new()
        .button(Item::About, IconButton::new(Icon::Info, "About"))
        .button(Item::Minimize, IconButton::new(Icon::Minimize, "Minimize"))
        .button(Item::Close, close)
        .show(ui);
    let command = match event {
        Some(TitleBarEvent::Picked(Item::About)) => return true,
        Some(TitleBarEvent::Picked(Item::Minimize)) => ViewportCommand::Minimized(true),
        Some(TitleBarEvent::Picked(Item::Close)) => ViewportCommand::Close,
        Some(TitleBarEvent::DragStarted) => ViewportCommand::StartDrag,
        None => return false,
    };
    ui.ctx().send_viewport_cmd(command);
    false
}
