//! Connects the window's parts: worker events into the view state, clicks into worker commands.

use eframe::egui;

use crate::state::ViewState;
use crate::turn_on_dialog::Choice;
use crate::worker::{Command, Worker};
use crate::{main_screen, theme, title_bar, turn_on_dialog};

pub struct VaultApp {
    state: ViewState,
    worker: Worker,
    was_focused: bool,
}

impl VaultApp {
    pub fn new(ctx: &egui::Context) -> Self {
        let ctx = ctx.clone();
        let worker = Worker::start(move || ctx.request_repaint());
        worker.send(Command::Refresh);
        Self {
            state: ViewState::default(),
            worker,
            was_focused: true,
        }
    }

    /// The CLI may have changed something while the user was in another window.
    fn refresh_on_focus(&mut self, ctx: &egui::Context) {
        let focused = ctx.input(|input| input.focused);
        if focused && !self.was_focused {
            self.worker.send(Command::Refresh);
        }
        self.was_focused = focused;
    }

    fn show_dialog(&mut self, ui: &mut egui::Ui) {
        let choice = turn_on_dialog::show(ui, &mut self.state);
        match choice {
            Some(Choice::TurnOn) => {
                if let Some(command) = self.state.submit() {
                    self.worker.send(command);
                }
            }
            Some(Choice::Cancel) => self.state.cancel(),
            None => {}
        }
    }
}

impl eframe::App for VaultApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        while let Some(event) = self.worker.next_event() {
            self.state.apply(event);
        }
        self.refresh_on_focus(ui.ctx());

        ui.painter().rect_filled(ui.max_rect(), 0.0, theme::WHITE);
        title_bar::show(ui);
        if let Some(name) = main_screen::show(ui, &self.state)
            && let Some(command) = self.state.click_box(&name)
        {
            self.worker.send(command);
        }
        if self.state.dialog().is_some() {
            self.show_dialog(ui);
        }
    }

    fn clear_color(&self, _visuals: &egui::Visuals) -> [f32; 4] {
        theme::WHITE.to_normalized_gamma_f32()
    }
}
