//! The "New vault" dialog.

use eframe::egui::Ui;
use rsvault::ui::{PasswordField, TextField};

use crate::create_form::CreateForm;
use crate::dialog::{self, Choice, Inputs};
use crate::location_field;

pub fn show(ui: &mut Ui, form: &mut CreateForm) -> Option<Choice> {
    let mut browse = false;
    let choice = dialog::show(ui, "Create", |ui| {
        let mut inputs = Inputs::default();
        dialog::heading(ui, "New vault", "A lost password cannot be recovered.");

        for (label, id, text) in [
            ("Name", "name", &mut form.name),
            ("Size", "size", &mut form.size),
        ] {
            let input = ui.add(TextField::new(label, text).id(dialog::input_id(id)));
            inputs.add(ui, input);
            dialog::gap(ui);
        }

        browse = location_field::show(ui, form);
        dialog::gap(ui);

        for (label, id, password) in [
            ("Password", "new-password", &mut form.password),
            ("Repeat password", "repeat", &mut form.repeat),
        ] {
            let input = ui.add(PasswordField::new(label, password).id(dialog::input_id(id)));
            inputs.add(ui, input);
            dialog::gap(ui);
        }

        dialog::error(ui, form.error.as_deref());
        inputs
    });
    if browse { Some(Choice::Browse) } else { choice }
}
