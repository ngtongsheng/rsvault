//! Headline, status line and the grid of vault boxes.

use eframe::egui::{Rect, ScrollArea, Sense, Ui, UiBuilder, pos2, vec2};

use crate::state::ViewState;
use crate::{theme, title_bar, vault_box, widgets};

const MARGIN: f32 = 20.0;
const GAP: f32 = 12.0;
const COLUMNS: usize = 2;
const FOOTER_BUTTON: f32 = 44.0;
const FOOTER_MARGIN: f32 = 14.0;

/// Returns the name of the vault whose box was clicked. The screen ignores input while a dialog covers it.
pub fn show(ui: &mut Ui, view: &ViewState) -> Option<String> {
    let enabled = view.dialog().is_none();
    let window = ui.max_rect();
    let left = window.left() + MARGIN;
    let width = window.width() - 2.0 * MARGIN;

    let top = pos2(left, window.top() + title_bar::HEIGHT + 18.0);
    let headline = theme::HEADLINE.paint(ui.painter(), top, &view.headline(), theme::BLACK, width);
    let note = view.status_line();
    let color = if note.is_error {
        theme::RED
    } else {
        theme::MUTED
    };
    let status_top = pos2(left, headline + 4.0);
    let status = theme::STATUS.paint(ui.painter(), status_top, &note.text, color, width);

    let new_vault = Rect::from_min_size(
        pos2(left, window.bottom() - FOOTER_MARGIN - FOOTER_BUTTON),
        vec2(width, FOOTER_BUTTON),
    );
    widgets::button(ui, new_vault, "+ New vault", &widgets::OUTLINED, enabled);

    let body = Rect::from_min_max(
        pos2(window.left(), status + 14.0),
        pos2(window.right(), new_vault.top() - FOOTER_MARGIN),
    );
    if view.has_no_vaults() {
        let text = "A vault is one locked file.\nTurn it on to use it as a folder.";
        let top = pos2(left, body.top() + 30.0);
        theme::EMPTY.paint(ui.painter(), top, text, theme::BLACK, width);
        return None;
    }
    let mut body_ui = ui.new_child(UiBuilder::new().max_rect(body));
    ScrollArea::vertical()
        .auto_shrink(false)
        .show(&mut body_ui, |ui| show_grid(ui, view, enabled))
        .inner
}

fn show_grid(ui: &mut Ui, view: &ViewState, enabled: bool) -> Option<String> {
    ui.spacing_mut().item_spacing = vec2(0.0, 0.0);
    let mut clicked = None;
    let width = (ui.max_rect().width() - 2.0 * MARGIN - GAP) / COLUMNS as f32;
    ui.add_space(FOOTER_MARGIN);
    for row in view.vaults().chunks(COLUMNS) {
        let height = row
            .iter()
            .map(|vault| vault_box::height(ui.painter(), vault, width))
            .fold(0.0, f32::max);
        let (area, _) = ui.allocate_exact_size(vec2(ui.available_width(), height), Sense::hover());
        for (column, vault) in row.iter().enumerate() {
            let left = area.left() + MARGIN + column as f32 * (width + GAP);
            let rect = Rect::from_min_size(pos2(left, area.top()), vec2(width, height));
            let response = vault_box::show(ui, rect, view, vault, enabled);
            if response.gained_focus() {
                response.scroll_to_me(None);
            }
            if response.clicked() {
                clicked = Some(vault.name.clone());
            }
        }
        ui.add_space(GAP);
    }
    clicked
}
