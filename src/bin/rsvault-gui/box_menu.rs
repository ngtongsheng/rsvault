//! The `···` dropdown of a vault's box.

use eframe::egui::{Area, Context, Id, Key, Order, Rect, Sense, Stroke, StrokeKind, pos2, vec2};

use crate::{theme, widgets};

const WIDTH: f32 = 156.0;
const BORDER: f32 = 3.0;
const ITEM_HEIGHT: f32 = 48.0;

#[derive(Clone, Copy)]
pub enum Item {
    OpenFolder,
    Delete,
    /// Escape or a click elsewhere.
    Dismiss,
}

/// Draws the dropdown under the button of `vault_box`. Only a vault that is on has a folder to open.
pub fn show(ctx: &Context, vault_box: Rect, on: bool) -> Option<Item> {
    let mut items = Vec::new();
    if on {
        items.push((Item::OpenFolder, "Open folder", theme::BLACK));
    }
    items.push((Item::Delete, "Delete", theme::RED));

    let corner = pos2(vault_box.right() - 6.0 - WIDTH, vault_box.top() + 32.0);
    let area = Area::new(Id::unique("box-menu"))
        .order(Order::Foreground)
        .fixed_pos(corner)
        .show(ctx, |ui| {
            let height = items.len() as f32 * ITEM_HEIGHT + 2.0 * BORDER;
            let (frame, _) = ui.allocate_exact_size(vec2(WIDTH, height), Sense::hover());
            ui.painter().rect(
                frame,
                0.0,
                theme::WHITE,
                Stroke::new(BORDER, theme::BLACK),
                StrokeKind::Inside,
            );
            let mut picked = None;
            for (index, &(item, label, color)) in items.iter().enumerate() {
                let inner = frame.shrink(BORDER);
                let rect = Rect::from_min_size(
                    inner.min + vec2(0.0, index as f32 * ITEM_HEIGHT),
                    vec2(inner.width(), ITEM_HEIGHT),
                );
                let response =
                    widgets::click_area(ui, rect, ui.scope_id().with(label), label, true);
                let galley = theme::BUTTON.layout(ui.painter(), label, color, rect.width());
                let top = rect.center().y - galley.size().y / 2.0;
                ui.painter()
                    .galley(pos2(rect.left() + 12.0, top), galley, color);
                if response.hovered() {
                    let bar = Rect::from_min_size(rect.min, vec2(2.0, rect.height()));
                    ui.painter().rect_filled(bar, 0.0, color);
                }
                widgets::focus_ring(ui.painter(), rect.shrink(4.0), &response, theme::RED);
                if response.clicked() {
                    picked = Some(item);
                }
            }
            picked
        });
    let dismissed =
        area.response.clicked_elsewhere() || ctx.input(|input| input.key_pressed(Key::Escape));
    area.inner.or(dismissed.then_some(Item::Dismiss))
}
