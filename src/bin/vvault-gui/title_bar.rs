//! The window has no OS frame: this bar moves, minimizes and closes it.

use eframe::egui::{Ui, ViewportCommand};
use vvault::ui::theme::Tone;
use vvault::ui::{Icon, IconButton, TitleBar, TitleBarEvent};

use crate::ON_A_MAC;

#[derive(Clone, Copy)]
enum Item {
    AddFile,
    About,
    Minimize,
    Close,
}

/// What a click on the bar asks of the window itself; moving, minimizing and closing are done here.
pub enum Asked {
    /// Add a vault file that is already there to the list.
    AddFile,
    About,
}

pub fn show(ui: &mut Ui) -> Option<Asked> {
    let close = IconButton::new(Icon::Close, "Close").tone(Tone::Danger);
    let minimize = IconButton::new(Icon::Minimize, "Minimize");
    let bar = TitleBar::new()
        .button(
            Item::AddFile,
            IconButton::new(Icon::Folder, "Add vault file"),
        )
        .button(Item::About, IconButton::new(Icon::Info, "About"));
    let bar = if ON_A_MAC {
        bar.leading(Item::Close, close)
            .leading(Item::Minimize, minimize)
    } else {
        bar.button(Item::Minimize, minimize)
            .button(Item::Close, close)
    };
    let command = match bar.show(ui)? {
        TitleBarEvent::Picked(Item::AddFile) => return Some(Asked::AddFile),
        TitleBarEvent::Picked(Item::About) => return Some(Asked::About),
        TitleBarEvent::Picked(Item::Minimize) => ViewportCommand::Minimized(true),
        TitleBarEvent::Picked(Item::Close) => ViewportCommand::Close,
        TitleBarEvent::DragStarted => ViewportCommand::StartDrag,
    };
    ui.ctx().send_viewport_cmd(command);
    None
}
