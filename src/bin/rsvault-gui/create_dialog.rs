//! The "New vault" dialog, one step at a time.

use eframe::egui::{Context, Response, Ui};
use rsvault::ui::{Alert, Dialog, PasswordField, StepBar, TextField, sizes};

use crate::create_form::{CreateForm, STEPS, Step};
use crate::dialog::{self, Choice};
use crate::location_field;

pub fn show(ui: &mut Ui, form: &mut CreateForm) -> Option<Choice> {
    if form.take_step_change() {
        drop_focus(ui.ctx());
    }
    let secondary = match form.step {
        Step::Name => "Cancel",
        Step::Place | Step::Password => "Back",
    };
    let action = match form.step {
        Step::Name | Step::Place => "Next",
        Step::Password => "Create",
    };
    let mut browse = false;
    let steps = StepBar::new(form.step.number(), STEPS);
    let event = Dialog::new("New vault", secondary, action)
        .strip(steps)
        .show(ui, |ui| {
            let first = match form.step {
                Step::Name => Some(name_and_size(ui, form)),
                Step::Place => {
                    browse = location_field::show(ui, form);
                    ui.add_space(sizes::FIELD_GAP);
                    None
                }
                Step::Password => Some(passwords(ui, form)),
            };
            Dialog::error(ui, form.error.as_deref());
            if form.step == Step::Password {
                ui.add(Alert::new("A lost password cannot be recovered."));
            }
            first
        });
    if browse {
        Some(Choice::Browse)
    } else {
        event.map(Choice::from)
    }
}

/// Lets go of what the last step had focused, so that the new one's first field takes the typing.
fn drop_focus(ctx: &Context) {
    ctx.memory_mut(|memory| {
        if let Some(focused) = memory.focused() {
            memory.surrender_focus(focused);
        }
    });
    // The field takes the focus during the next frame, which has to be drawn without waiting for input.
    ctx.request_repaint();
}

/// Returns the first field.
fn name_and_size(ui: &mut Ui, form: &mut CreateForm) -> Response {
    let field = TextField::new("Name", &mut form.name).id(dialog::input_id("name"));
    let name = ui.add(field);
    ui.add_space(sizes::FIELD_GAP);
    ui.add(TextField::new("Size", &mut form.size).id(dialog::input_id("size")));
    ui.add_space(sizes::FIELD_GAP);
    name
}

/// Returns the first field.
fn passwords(ui: &mut Ui, form: &mut CreateForm) -> Response {
    let id = dialog::input_id("new-password");
    let password = ui.add(PasswordField::new("Password", &mut form.password).id(id));
    ui.add_space(sizes::FIELD_GAP);
    let id = dialog::input_id("repeat");
    ui.add(PasswordField::new("Repeat password", &mut form.repeat).id(id));
    ui.add_space(sizes::FIELD_GAP);
    password
}

#[cfg(test)]
mod tests;
