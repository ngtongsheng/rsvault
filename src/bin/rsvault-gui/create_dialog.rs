//! The "New vault" dialog.

use eframe::egui::Ui;
use rsvault::ui::sizes;

use crate::create_form::CreateForm;
use crate::dialog::{self, Choice, Inputs};
use crate::{location_field, password_field, text_field};

pub fn show(ui: &mut Ui, form: &mut CreateForm) -> Option<Choice> {
    let mut browse = false;
    let choice = dialog::show(ui, "Create", |ui| {
        let mut inputs = Inputs::default();
        dialog::heading(ui, "New vault", "A lost password cannot be recovered.");

        for (label, id, text) in [
            ("Name", "name", &mut form.name),
            ("Size", "size", &mut form.size),
        ] {
            dialog::label(ui, label);
            let field = dialog::row(ui, sizes::FIELD_HEIGHT);
            let input = text_field::show(ui, field, dialog::input_id(id), label, text);
            inputs.add(ui, input);
            dialog::gap(ui);
        }

        browse = location_field::show(ui, form);
        dialog::gap(ui);

        for (label, id, password) in [
            ("Password", "new-password", &mut form.password),
            ("Repeat password", "repeat", &mut form.repeat),
        ] {
            dialog::label(ui, label);
            let field = dialog::row(ui, sizes::FIELD_HEIGHT);
            let input = password_field::show(ui, field, dialog::input_id(id), label, password);
            inputs.add(ui, input);
            dialog::gap(ui);
        }

        dialog::error(ui, form.error.as_deref());
        inputs
    });
    if browse { Some(Choice::Browse) } else { choice }
}
