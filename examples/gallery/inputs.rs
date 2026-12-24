//! Typed fields and the location field.

use std::path::Path;

use eframe::egui::{Id, Ui};
use rsvault::ui::{
    Button, Caption, ErrorText, NumberField, Password, PasswordField, PathField, TextField,
    forget_input, sizes,
};

use crate::{live_and_disabled, side_by_side};

const PLACES: [&str; 2] = [
    "Projects/Samples",
    "Archive/Reports/2026/Quarterly summaries/Drafts waiting for a second reading",
];
const MAX_COUNT: u32 = 100;

pub struct Inputs {
    name: String,
    password: Password,
    count: String,
    place: usize,
    long: String,
    too_large: String,
}

impl Default for Inputs {
    fn default() -> Self {
        Self {
            name: "Holiday photos".to_owned(),
            password: Password::default(),
            count: "12".to_owned(),
            place: 0,
            long: "A name that goes on well past the right edge of its field".to_owned(),
            too_large: "500".to_owned(),
        }
    }
}

impl Inputs {
    pub fn show(&mut self, ui: &mut Ui) {
        live_and_disabled(ui, |ui| {
            ui.add(TextField::new("Name", &mut self.name));
            ui.add(PasswordField::new("Password", &mut self.password).id(password_id(ui)));
            ui.add(NumberField::new("Count, digits only", &mut self.count));
            let place = Path::new(PLACES[self.place]);
            if ui.add(PathField::new("Choose folder", place)).clicked() {
                self.place = (self.place + 1) % PLACES.len();
            }
        });
        ui.add_space(sizes::FIELD_GAP);
        side_by_side(
            ui,
            |ui| long_text(ui, &mut self.long, &mut self.password),
            |ui| error(ui, &mut self.too_large),
        );
    }
}

fn long_text(ui: &mut Ui, long: &mut String, password: &mut Password) {
    ui.add(Caption::new("Long text"));
    ui.add(TextField::new("Long name", long));
    ui.add(PathField::new(
        "Choose another folder",
        Path::new(PLACES[1]),
    ));
    if ui.add(Button::outlined("Clear the password")).clicked() {
        password.wipe();
        // The cursor and undo history, which egui keeps by id.
        forget_input(ui.ctx(), Id::unique(("gallery-password", true)));
    }
}

fn error(ui: &mut Ui, copies: &mut String) {
    ui.add(Caption::new("Error"));
    ui.add(NumberField::new("Copies", copies));
    let fits = copies
        .parse::<u32>()
        .is_ok_and(|copies| (1..=MAX_COUNT).contains(&copies));
    if !fits {
        ui.add(ErrorText::new("Enter a number from 1 to 100."));
    }
}

/// One id for the live field and another for the disabled copy of it.
fn password_id(ui: &Ui) -> Id {
    Id::unique(("gallery-password", ui.is_enabled()))
}
