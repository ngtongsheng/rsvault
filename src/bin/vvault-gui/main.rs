//! The Vault window: every registered vault as a box to click on or off. The work happens in `vvault::ops`.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod about_screen;
mod app;
mod create_dialog;
mod create_form;
mod dialog;
mod drive_letters;
mod location_field;
mod main_screen;
mod prompt_dialog;
mod shortcuts;
mod size_field;
mod state;
mod title_bar;
mod vault_box;
mod worker;

use eframe::egui;
use vvault::ui::theme;

const TITLE: &str = "Vault";
/// A Mac has no drive letters, keeps the window buttons on the left and calls its file manager Finder.
const ON_A_MAC: bool = cfg!(target_os = "macos");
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
