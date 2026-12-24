//! The "New vault" dialog.

use eframe::egui::Ui;
use rsvault::ui::{Alert, Dialog, PasswordField, TextField, sizes};

use crate::create_form::CreateForm;
use crate::dialog::{self, Choice};
use crate::location_field;

pub fn show(ui: &mut Ui, form: &mut CreateForm) -> Option<Choice> {
    let mut browse = false;
    let event = Dialog::new("New vault", "Cancel", "Create").show(ui, |ui| {
        let mut first = None;
        for (label, id, text) in [
            ("Name", "name", &mut form.name),
            ("Size", "size", &mut form.size),
        ] {
            let input = ui.add(TextField::new(label, text).id(dialog::input_id(id)));
            first.get_or_insert(input);
            ui.add_space(sizes::FIELD_GAP);
        }

        browse = location_field::show(ui, form);
        ui.add_space(sizes::FIELD_GAP);

        for (label, id, password) in [
            ("Password", "new-password", &mut form.password),
            ("Repeat password", "repeat", &mut form.repeat),
        ] {
            ui.add(PasswordField::new(label, password).id(dialog::input_id(id)));
            ui.add_space(sizes::FIELD_GAP);
        }

        Dialog::error(ui, form.error.as_deref());
        ui.add(Alert::new("A lost password cannot be recovered."));
        first
    });
    if browse {
        Some(Choice::Browse)
    } else {
        event.map(Choice::from)
    }
}
