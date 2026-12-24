//! The "Turn on" and "Delete" dialogs: one vault, its password, go or cancel.

use eframe::egui::Ui;
use rsvault::ui::{Alert, Dialog, PasswordField, sizes};

use crate::dialog::{self, Choice};
use crate::state::Prompt;
use crate::worker::Action;

pub fn show(ui: &mut Ui, prompt: &mut Prompt) -> Option<Choice> {
    let name = &prompt.vault;
    let (action, title, warning) = match (prompt.action, &prompt.password) {
        (Action::Delete, password) => (
            "Delete",
            format!("Delete {name}?"),
            Some(if password.is_some() {
                "The vault file and everything in it are removed. This cannot be undone."
            } else {
                "The vault file is already missing. The vault is removed from the list."
            }),
        ),
        _ => ("Turn on", format!("Turn on {name}"), None),
    };
    Dialog::new(&title, "Cancel", action)
        .show(ui, |ui| {
            let input = prompt.password.as_mut().map(|password| {
                let id = dialog::input_id("password");
                let input = ui.add(PasswordField::new("Password", password).id(id));
                ui.add_space(sizes::FIELD_GAP);
                input
            });
            Dialog::error(ui, prompt.error.as_deref());
            if let Some(warning) = warning {
                ui.add(Alert::new(warning));
            }
            input
        })
        .map(Choice::from)
}
