//! The Vault window: every registered vault as a box to click on or off. The work happens in `rsvault::ops`.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod about_screen;
mod app;
mod box_menu;
mod create_dialog;
mod create_form;
mod dialog;
mod drive_letters;
mod location_field;
mod main_screen;
mod password;
mod password_field;
mod prompt_dialog;
mod state;
mod text_field;
mod theme;
mod title_bar;
mod vault_box;
mod widgets;
mod worker;

use eframe::egui;

const TITLE: &str = "Vault";
const WINDOW_SIZE: [f32; 2] = [378.0, 672.0];

fn main() -> eframe::Result {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title(TITLE)
            .with_inner_size(WINDOW_SIZE)
            .with_resizable(false)
            .with_maximize_button(false)
            .with_decorations(false)
            // Empty, or the taskbar shows egui's logo.
            .with_icon(egui::IconData::default()),
        centered: true,
        ..Default::default()
    };
    eframe::run_native(
        TITLE,
        options,
        Box::new(|creation| {
            theme::install(&creation.egui_ctx);
            Ok(Box::new(app::VaultApp::new(&creation.egui_ctx)))
        }),
    )
}
