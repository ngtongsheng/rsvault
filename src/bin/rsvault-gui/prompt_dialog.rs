//! The "Turn on" and "Delete" dialogs: one vault, its password, go or cancel.

use eframe::egui::Ui;
use rsvault::ui::PasswordField;

use crate::dialog::{self, Choice, Inputs};
use crate::state::Prompt;
use crate::worker::Action;

pub fn show(ui: &mut Ui, prompt: &mut Prompt) -> Option<Choice> {
    let name = &prompt.vault;
    let (action, title, body) = match (prompt.action, &prompt.password) {
        (Action::Delete, Some(_)) => (
            "Delete",
            format!("Delete {name}?"),
            "The vault file and everything in it are removed. This cannot be undone.",
        ),
        (Action::Delete, None) => (
            "Delete",
            format!("Delete {name}?"),
            "The vault file is already missing. The vault is removed from the list.",
        ),
        _ => (
            "Turn on",
            format!("Turn on {name}"),
            "Enter the vault password.",
        ),
    };
    dialog::show(ui, action, |ui| {
        let mut inputs = Inputs::default();
        dialog::heading(ui, &title, body);
        if let Some(password) = &mut prompt.password {
            let id = dialog::input_id("password");
            let input = ui.add(PasswordField::new("Password", password).id(id));
            inputs.add(ui, input);
            dialog::gap(ui);
        }
        dialog::error(ui, prompt.error.as_deref());
        inputs
    })
}
