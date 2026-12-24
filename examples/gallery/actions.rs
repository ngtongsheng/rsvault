//! Buttons, icon buttons, the menu and controls of an app's own.

use eframe::egui::accesskit::Role;
use eframe::egui::{Align2, Id, Rect, StrokeKind, Ui, pos2, vec2};
use rsvault::ui::theme::{self, Tone};
use rsvault::ui::{
    Button, Caption, Icon, IconButton, Menu, MenuEvent, click_area, focus_ring, sizes,
};

use crate::{live_and_disabled, side_by_side};

#[derive(Default)]
pub struct Actions {
    clicks: u32,
    menu_open: bool,
    picked: Option<&'static str>,
}

impl Actions {
    pub fn show(&mut self, ui: &mut Ui) {
        live_and_disabled(ui, |ui| {
            ui.add(Button::red("Red"));
            ui.add(Button::black("Black"));
            ui.add(Button::outlined("Outlined"));
            ui.add(Button::outlined(
                "A label that is much longer than the button it has to fit into",
            ));
            icons(ui);
            self.own_control(ui);
        });
        ui.add_space(sizes::FIELD_GAP);
        side_by_side(ui, |ui| self.menu(ui), tinted);
    }

    /// What `click_area` and `focus_ring` are for.
    fn own_control(&mut self, ui: &mut Ui) {
        let size = vec2(ui.available_width(), sizes::FIELD_HEIGHT);
        let rect = ui.allocate_space(size).1;
        let id = ui.scope_id().with("own-control");
        let response = click_area(ui, rect, id, Role::Button, "A control of your own");
        if response.clicked() {
            self.clicks += 1;
        }
        let painter = ui.painter();
        painter.rect_stroke(rect, 0.0, theme::ink_line(), StrokeKind::Inside);
        let text = format!("A control of your own, clicked {}", self.clicks);
        let galley = theme::BUTTON.layout_line(painter, &text, theme::BLACK, rect.width());
        let at = Align2::CENTER_CENTER.anchor_size(rect.center(), galley.size());
        painter.galley(at.min, galley, theme::BLACK);
        focus_ring(painter, rect, &response, theme::RED);
    }

    fn menu(&mut self, ui: &mut Ui) {
        ui.add(Caption::new("Menu"));
        let button = ui.add(IconButton::new(Icon::More, "More actions"));
        ui.add(Caption::new(self.picked.unwrap_or("Nothing picked")));
        let height = 3.0 * sizes::MENU_ITEM_HEIGHT + 2.0 * sizes::RAISED_BORDER;
        ui.add_space(height);

        let event = self.menu_open.then(|| {
            let right_top = pos2(button.rect.left() + sizes::MENU_WIDTH, button.rect.bottom());
            Menu::new(Id::unique("gallery-menu"))
                .item("Picked: open", "Open", Tone::Normal)
                .item("Picked: rename", "Rename and move elsewhere", Tone::Normal)
                .item("Picked: remove", "Remove", Tone::Danger)
                .show(ui.ctx(), right_top + vec2(0.0, 2.0 * sizes::FIELD_GAP))
        });
        // The button's own click is also a click outside the menu.
        if button.clicked() {
            self.menu_open = !self.menu_open;
        } else if let Some(event) = event.flatten() {
            if let MenuEvent::Picked(picked) = event {
                self.picked = Some(picked);
            }
            self.menu_open = false;
        }
    }
}

fn icons(ui: &mut Ui) {
    ui.horizontal(|ui| {
        ui.add(IconButton::new(Icon::Info, "Info"));
        ui.add(IconButton::new(Icon::Minimize, "Minimize"));
        ui.add(IconButton::new(Icon::Close, "Close").tone(Tone::Danger));
        ui.add(IconButton::new(Icon::More, "More"));
        ui.add(IconButton::new(Icon::Folder, "Folder"));
    });
}

/// An icon on a coloured surface.
fn tinted(ui: &mut Ui) {
    ui.add(Caption::new("Tinted, on a coloured surface"));
    let size = vec2(ui.available_width(), sizes::ACTION_HEIGHT);
    let rect = ui.allocate_space(size).1;
    ui.painter().rect_filled(rect, 0.0, theme::RED);
    let spot = Rect::from_center_size(rect.center(), sizes::ICON_BUTTON);
    ui.place(
        spot,
        IconButton::new(Icon::More, "More, on red").tint(theme::WHITE),
    );
}
