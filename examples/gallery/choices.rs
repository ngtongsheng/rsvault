//! The switch and the grid of options.

use eframe::egui::Ui;
use rsvault::ui::{Caption, OptionGrid, Segmented, sizes};

use crate::live_and_disabled;

#[derive(Default)]
pub struct Choices {
    view: usize,
    unit: usize,
    when: usize,
    letter: Option<char>,
    day: Option<&'static str>,
}

impl Choices {
    pub fn show(&mut self, ui: &mut Ui) {
        live_and_disabled(ui, |ui| {
            ui.add(Caption::new("Two options"));
            let view = Segmented::new("View", self.view)
                .option(0, "List")
                .option(1, "Grid");
            self.view = view.show(ui).unwrap_or(self.view);

            ui.add(Caption::new("Three options"));
            let unit = Segmented::new("Unit", self.unit)
                .option(0, "Days")
                .option(1, "Weeks")
                .option(2, "Months");
            self.unit = unit.show(ui).unwrap_or(self.unit);

            ui.add(Caption::new("Long labels"));
            let when = Segmented::new("When", self.when)
                .option(0, "As soon as it can possibly be done")
                .option(1, "Later");
            self.when = when.show(ui).unwrap_or(self.when);
            ui.add_space(sizes::FIELD_GAP);

            ui.add(Caption::new("Grid, one selected"));
            let empty = OptionGrid::new("Letter", 7, self.letter.or(Some('C')));
            let letters = ('A'..='P').fold(empty, |grid, letter| {
                grid.option(letter, letter.to_string())
            });
            self.letter = letters.show(ui).or(self.letter);
            ui.add_space(sizes::FIELD_GAP);

            ui.add(Caption::new("Grid, nothing selected yet"));
            let days = OptionGrid::new("Day", 4, self.day);
            let days = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"]
                .into_iter()
                .fold(days, |grid, day| grid.option(day, day));
            self.day = days.show(ui).or(self.day);
        });
    }
}
