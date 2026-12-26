//! The Mac's window shortcuts. Quit and Hide come with the system's menu, and the text fields take the editing ones.

use eframe::egui::{Context, ViewportCommand};

/// What the keys pressed just now ask of the window.
#[cfg(target_os = "macos")]
pub fn window_command(ctx: &Context) -> Option<ViewportCommand> {
    use eframe::egui::{Key, Modifiers};

    ctx.input_mut(|input| {
        if input.consume_key(Modifiers::COMMAND, Key::W) {
            Some(ViewportCommand::Close)
        } else if input.consume_key(Modifiers::COMMAND, Key::M) {
            Some(ViewportCommand::Minimized(true))
        } else {
            None
        }
    })
}

#[cfg(not(target_os = "macos"))]
pub fn window_command(_ctx: &Context) -> Option<ViewportCommand> {
    None
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use eframe::egui::{Event, Key, Modifiers, RawInput};

    use super::*;

    fn pressed(key: Key, modifiers: Modifiers) -> Option<ViewportCommand> {
        let ctx = Context::default();
        let event = Event::Key {
            key,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers,
        };
        let input = RawInput {
            events: vec![event],
            ..Default::default()
        };
        let mut command = None;
        let output = ctx.run_ui(input, |ui| command = window_command(ui.ctx()));
        output.drop_without_applying_deltas();
        command
    }

    #[test]
    fn command_w_closes_and_command_m_minimizes() {
        let cmd = Modifiers::MAC_CMD | Modifiers::COMMAND;
        assert_eq!(pressed(Key::W, cmd), Some(ViewportCommand::Close));
        assert_eq!(pressed(Key::M, cmd), Some(ViewportCommand::Minimized(true)));
        assert_eq!(pressed(Key::W, Modifiers::NONE), None);
    }
}
