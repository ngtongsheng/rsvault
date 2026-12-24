//! What the dialogs of this window share: what the user chose, and the ids of their inputs.

use eframe::egui::{self, Id};
use rsvault::ui::{DialogEvent, forget_input};

/// The names of every text input a dialog can have.
const INPUTS: [&str; 5] = ["password", "new-password", "repeat", "name", "size"];

pub enum Choice {
    Confirm,
    Cancel,
    /// Pick the folder of a new vault.
    Browse,
}

impl From<DialogEvent> for Choice {
    fn from(event: DialogEvent) -> Self {
        match event {
            DialogEvent::Confirmed => Self::Confirm,
            DialogEvent::Dismissed => Self::Cancel,
        }
    }
}

pub fn input_id(name: &str) -> Id {
    Id::unique(("dialog-input", name))
}

/// Drops the cursor and undo history of every input, once the dialog is closed.
pub fn forget_inputs(ctx: &egui::Context) {
    for name in INPUTS {
        forget_input(ctx, input_id(name));
    }
}
