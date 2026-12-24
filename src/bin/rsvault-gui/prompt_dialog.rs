//! The "Turn on" and "Delete" dialogs: one vault, its password, go or cancel.

use eframe::egui::Ui;
use rsvault::ui::sizes;

use crate::dialog::{self, Choice, Inputs};
use crate::password_field;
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
            dialog::label(ui, "Password");
            let field = dialog::row(ui, sizes::FIELD_HEIGHT);
            let id = dialog::input_id("password");
            let input = password_field::show(ui, field, id, "Password", password);
            inputs.add(ui, input);
            dialog::gap(ui);
        }
        dialog::error(ui, prompt.error.as_deref());
        inputs
    })
}
