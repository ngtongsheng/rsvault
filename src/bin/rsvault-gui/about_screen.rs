//! About: what this is, its version and license.

use eframe::egui::{Key, Rect, Ui, pos2, vec2};
use rsvault::ui::{Button, sizes, theme};

const ROW_HEIGHT: f32 = 40.0;
const MADE_HEIGHT: f32 = 38.0;

/// Returns true when the user goes back.
pub fn show(ui: &mut Ui) -> bool {
    let window = ui.max_rect();
    let left = window.left() + sizes::EDGE_MARGIN;
    let width = window.width() - 2.0 * sizes::EDGE_MARGIN;
    let painter = ui.painter();

    let top = pos2(left, window.top() + sizes::TITLE_BAR_HEIGHT + 40.0);
    let title = theme::DISPLAY.paint(painter, top, "Vault", theme::BLACK, width);
    theme::LEAD.paint(
        painter,
        pos2(left, title + 10.0),
        "Password-locked vault files for Windows.",
        theme::BLACK,
        width,
    );

    let back = Rect::from_min_size(
        pos2(
            left,
            window.bottom() - sizes::ACTION_MARGIN - sizes::ACTION_HEIGHT,
        ),
        vec2(width, sizes::ACTION_HEIGHT),
    );
    let rows = [
        ("Version", env!("CARGO_PKG_VERSION")),
        ("License", "MIT OR Apache-2.0"),
    ];
    let mut y = back.top() - 40.0 - MADE_HEIGHT - rows.len() as f32 * ROW_HEIGHT;
    painter.hline(left..=left + width, y, theme::ink_line());
    for (name, value) in rows {
        theme::ROW.paint(painter, pos2(left, y + 13.0), name, theme::BLACK, width);
        let value = theme::ROW.layout(painter, value, theme::BLACK, width);
        let right = pos2(left + width - value.size().x, y + 13.0);
        painter.galley(right, value, theme::BLACK);
        y += ROW_HEIGHT;
        painter.hline(left..=left + width, y, theme::ink_line());
    }
    theme::SUBTITLE.paint(
        painter,
        pos2(left, y + 16.0),
        "Made with Rust",
        theme::BLACK,
        width,
    );

    ui.place(back, Button::black("Back")).clicked()
        || ui.input(|input| input.key_pressed(Key::Escape))
}
