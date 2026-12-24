//! Every component of `rsvault::ui` in every state: `cargo run --example gallery`. Controls are live; try hover and
//! keyboard focus by hand. All text in it is made up.

mod actions;
mod choices;
mod feedback;
mod inputs;
mod layout;
mod tokens;

use eframe::egui::{self, ScrollArea, Ui, vec2};
use rsvault::ui::{Caption, Segmented, sizes, theme};

const WINDOW_SIZE: [f32; 2] = [760.0, 700.0];

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Section {
    #[default]
    Tokens,
    Actions,
    Inputs,
    Choices,
    Feedback,
    Layout,
}

#[derive(Default)]
struct Gallery {
    section: Section,
    actions: actions::Actions,
    inputs: inputs::Inputs,
    choices: choices::Choices,
    feedback: feedback::Feedback,
    layout: layout::Screens,
}

impl eframe::App for Gallery {
    fn ui(&mut self, ui: &mut Ui, _frame: &mut eframe::Frame) {
        ui.painter().rect_filled(ui.max_rect(), 0.0, theme::WHITE);
        egui::Frame::NONE
            .inner_margin(sizes::EDGE_MARGIN)
            .show(ui, |ui| {
                ui.spacing_mut().item_spacing = vec2(sizes::EDGE_MARGIN, sizes::PART_GAP);
                let switch = Segmented::new("Section", self.section)
                    .option(Section::Tokens, "Tokens")
                    .option(Section::Actions, "Actions")
                    .option(Section::Inputs, "Inputs")
                    .option(Section::Choices, "Choices")
                    .option(Section::Feedback, "Feedback")
                    .option(Section::Layout, "Layout");
                if let Some(picked) = switch.show(ui) {
                    self.section = picked;
                }
                ui.add_space(sizes::FIELD_GAP);
                ScrollArea::vertical()
                    .auto_shrink(false)
                    .show(ui, |ui| match self.section {
                        Section::Tokens => tokens::show(ui),
                        Section::Actions => self.actions.show(ui),
                        Section::Inputs => self.inputs.show(ui),
                        Section::Choices => self.choices.show(ui),
                        Section::Feedback => self.feedback.show(ui),
                        Section::Layout => self.layout.show(ui),
                    });
            });
    }
}

/// Two columns, each about as wide as the vault window's content, with ids of their own.
fn side_by_side(ui: &mut Ui, left: impl FnOnce(&mut Ui), right: impl FnOnce(&mut Ui)) {
    ui.columns(2, |columns| {
        columns[0].push_id("left", left);
        columns[1].push_id("right", right);
    });
}

/// The same controls twice: live on the left, disabled on the right.
fn live_and_disabled(ui: &mut Ui, mut add: impl FnMut(&mut Ui)) {
    ui.columns(2, |columns| {
        for (column, enabled) in columns.iter_mut().zip([true, false]) {
            column.push_id(enabled, |ui| {
                ui.add(Caption::new(if enabled { "Live" } else { "Disabled" }));
                ui.add_enabled_ui(enabled, &mut add);
            });
        }
    });
}

fn main() -> eframe::Result {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("Component gallery")
            .with_inner_size(WINDOW_SIZE),
        centered: true,
        ..Default::default()
    };
    eframe::run_native(
        "Component gallery",
        options,
        Box::new(|creation| {
            theme::install(&creation.egui_ctx);
            Ok(Box::new(Gallery::default()))
        }),
    )
}
