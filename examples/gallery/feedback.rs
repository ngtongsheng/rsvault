//! Warnings, errors, captions and the step bar.

use eframe::egui::Ui;
use rsvault::ui::{Alert, Button, Caption, ErrorText, StepBar, sizes};

use crate::{live_and_disabled, side_by_side};

const STEPS: usize = 3;

pub struct Feedback {
    step: usize,
}

impl Default for Feedback {
    fn default() -> Self {
        Self { step: 2 }
    }
}

impl Feedback {
    pub fn show(&mut self, ui: &mut Ui) {
        // Nothing here takes input, so "disabled" only shows the faded look.
        live_and_disabled(ui, |ui| {
            ui.add(Caption::new("Alert"));
            ui.add(Alert::new("This cannot be undone."));
            ui.add(Alert::new(
                "A longer warning wraps onto as many lines as it needs, and the red outline grows with it.",
            ));
            ui.add(Caption::new("Error text"));
            ui.add(ErrorText::new("The name is already taken."));
            ui.add(ErrorText::new(
                "A longer reason wraps too: the file could not be written because the disk it is on is full.",
            ));
            ui.add(Caption::new("Step bar"));
            ui.add(StepBar::new(2, STEPS));
        });
        ui.add_space(sizes::FIELD_GAP);
        side_by_side(ui, |ui| self.steps(ui), every_step);
    }

    fn steps(&mut self, ui: &mut Ui) {
        ui.add(Caption::new("Try it"));
        ui.add(StepBar::new(self.step, STEPS));
        if ui.add(Button::outlined("Next step")).clicked() {
            self.step = self.step % STEPS + 1;
        }
    }
}

fn every_step(ui: &mut Ui) {
    ui.add(Caption::new("First, last, and many steps"));
    ui.add(StepBar::new(1, STEPS));
    ui.add(StepBar::new(STEPS, STEPS));
    ui.add(StepBar::new(4, 12));
}
