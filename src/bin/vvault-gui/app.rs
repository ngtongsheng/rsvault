//! Connects the window's parts: worker events into the view state, clicks into worker commands.

use eframe::egui::{self, ViewportCommand};
use vvault::ops;
use vvault::ui::theme;

use crate::dialog::{self, Choice};
use crate::main_screen::{self, Click};
use crate::state::{Overlay, ViewState};
use crate::worker::{Command, Worker};
use crate::{about_screen, create_dialog, drive_letters, prompt_dialog, shortcuts, title_bar};

pub struct VaultApp {
    state: ViewState,
    worker: Worker,
    was_focused: bool,
    had_dialog: bool,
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
            had_dialog: false,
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

    fn keep_open_while_creating(&mut self, ctx: &egui::Context) {
        let closing = ctx.input(|input| input.viewport().close_requested());
        if closing && !self.state.may_close() {
            ctx.send_viewport_cmd(ViewportCommand::CancelClose);
        }
    }

    fn handle(&mut self, click: Click) {
        match click {
            Click::Vault(name) => {
                if let Some(command) = self.state.click_box(&name) {
                    self.worker.send(command);
                }
            }
            Click::Menu(name) => self.state.toggle_menu(&name),
            Click::DismissMenu => self.state.close_menu(),
            Click::OpenFolder(name) => {
                let opened = ops::open_folder(&name);
                self.state.folder_opened(&name, opened);
            }
            Click::Delete(name) => self.state.open_delete(&name),
            Click::NewVault => self.new_vault(),
        }
    }

    fn new_vault(&mut self) {
        match ops::default_folder() {
            Ok(folder) => {
                let used = self.state.vault_letters();
                let free = drive_letters::free(drive_letters::is_present, &used);
                self.state.open_create(folder, free);
            }
            Err(e) => self.state.fail(&e),
        }
    }

    fn show_dialog(&mut self, ui: &mut egui::Ui, frame: &eframe::Frame) {
        let choice = match self.state.overlay_mut() {
            Some(Overlay::Prompt(prompt)) => prompt_dialog::show(ui, prompt),
            Some(Overlay::Create(form)) => create_dialog::show(ui, form),
            Some(Overlay::About) | None => None,
        };
        match choice {
            Some(Choice::Confirm) => {
                if let Some(command) = self.state.confirm() {
                    self.worker.send(command);
                }
            }
            Some(Choice::Cancel) => self.state.cancel(),
            Some(Choice::Browse) => self.pick_folder(frame),
            None => {}
        }
    }

    /// Picks a vault file and adds it to the list: how a vault from another computer gets there.
    fn add_file(&mut self, frame: &eframe::Frame) {
        let picker = rfd::FileDialog::new()
            .set_parent(frame)
            .add_filter("Vault file", &["rsv"]);
        if let Some(file) = picker.pick_file() {
            let added = ops::add(&file, None).map(|added| added.name);
            self.state.added(added);
            self.worker.send(Command::Refresh);
        }
    }

    /// The system's folder picker, on top of this window until the user is done with it.
    fn pick_folder(&mut self, frame: &eframe::Frame) {
        let Some(Overlay::Create(form)) = self.state.overlay_mut() else {
            return;
        };
        // The default folder does not exist before the first vault, and the picker ignores a missing one.
        let start = form.folder.ancestors().find(|folder| folder.is_dir());
        let mut picker = rfd::FileDialog::new().set_parent(frame);
        if let Some(start) = start {
            picker = picker.set_directory(start);
        }
        let picked = picker.pick_folder();
        if let Some(folder) = picked {
            form.folder = folder;
        }
    }
}

impl eframe::App for VaultApp {
    fn ui(&mut self, ui: &mut egui::Ui, frame: &mut eframe::Frame) {
        while let Some(event) = self.worker.next_event() {
            self.state.apply(event);
        }
        self.refresh_on_focus(ui.ctx());
        if let Some(command) = shortcuts::window_command(ui.ctx()) {
            ui.ctx().send_viewport_cmd(command);
        }
        self.keep_open_while_creating(ui.ctx());

        ui.painter().rect_filled(ui.max_rect(), 0.0, theme::WHITE);
        match title_bar::show(ui) {
            Some(title_bar::Asked::About) => self.state.open_about(),
            Some(title_bar::Asked::AddFile) => self.add_file(frame),
            None => {}
        }
        if matches!(self.state.overlay(), Some(Overlay::About)) {
            if about_screen::show(ui) {
                self.state.cancel();
            }
        } else {
            if let Some(click) = main_screen::show(ui, &self.state) {
                self.handle(click);
            }
            self.show_dialog(ui, frame);
        }

        let has_dialog = self.state.has_dialog();
        if self.had_dialog && !has_dialog {
            dialog::forget_inputs(ui.ctx());
        }
        self.had_dialog = has_dialog;
    }

    fn clear_color(&self, _visuals: &egui::Visuals) -> [f32; 4] {
        theme::WHITE.to_normalized_gamma_f32()
    }
}
