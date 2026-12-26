//! About: what this is, its version and license.

use eframe::egui::{Key, Rect, Ui, UiBuilder, pos2, vec2};
use vvault::ui::{Button, InfoRow, PageTitle, sizes, theme};

use crate::main_screen::{action_rect, content_rect};

/// The heading under the rows, with the space above it.
const MADE_HEIGHT: f32 = 38.0;
/// From the end of the text to the button.
const BOTTOM_SPACE: f32 = 40.0;

/// Returns true when the user goes back.
pub fn show(ui: &mut Ui) -> bool {
    let content = content_rect(ui.max_rect());
    let (left, width) = (content.left(), content.width());

    let title = ui
        .scope_builder(UiBuilder::new().max_rect(content), |ui| {
            ui.add(PageTitle::large("Vault"))
        })
        .inner;
    theme::LEAD.paint(
        ui.painter(),
        pos2(left, title.rect.bottom() + 10.0),
        "Password-locked vault files for Windows and Mac.",
        theme::BLACK,
        width,
    );

    let back = action_rect(ui.max_rect());
    let rows = [
        ("Version", env!("CARGO_PKG_VERSION")),
        ("License", "MIT OR Apache-2.0"),
    ];
    let mut y =
        back.top() - BOTTOM_SPACE - MADE_HEIGHT - rows.len() as f32 * sizes::INFO_ROW_HEIGHT;
    for (index, (name, value)) in rows.into_iter().enumerate() {
        let row = Rect::from_min_size(pos2(left, y), vec2(width, sizes::INFO_ROW_HEIGHT));
        ui.place(row, InfoRow::new(name, value).first(index == 0));
        y = row.bottom();
    }
    theme::SUBTITLE.paint(
        ui.painter(),
        pos2(left, y + 16.0),
        "Made with Rust",
        theme::BLACK,
        width,
    );

    ui.place(back, Button::black("Back")).clicked()
        || ui.input(|input| input.key_pressed(Key::Escape))
}
