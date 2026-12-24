use std::path::Path;

use eframe::egui::accesskit::Role;
use eframe::egui::{Response, Stroke, StrokeKind, Ui, Widget, pos2, vec2};

use super::interaction::{allocate, click_area, focus_ring};
use super::{Icon, sizes, theme};

/// A location with a folder icon, in a box like an input. It only reports the click: the caller opens the picker.
#[must_use = "add it with `ui.add`"]
pub struct PathField<'a> {
    label: &'a str,
    path: &'a Path,
}

impl<'a> PathField<'a> {
    /// `label` says what a click does; screen readers get it.
    pub fn new(label: &'a str, path: &'a Path) -> Self {
        Self { label, path }
    }
}

impl Widget for PathField<'_> {
    fn ui(self, ui: &mut Ui) -> Response {
        let rect = allocate(ui, vec2(ui.available_width(), sizes::FIELD_HEIGHT));
        let id = ui.scope_id().with(self.label);
        let response = click_area(ui, rect, id, Role::Button, self.label);

        let painter = ui.painter();
        let line = if response.hovered() {
            Stroke::new(sizes::STRONG_LINE, theme::BLACK)
        } else {
            theme::ink_line()
        };
        painter.rect_stroke(rect, 0.0, line, StrokeKind::Inside);
        let path = self.path.display().to_string();
        let width = rect.width() - Icon::SIZE - 3.0 * sizes::FIELD_PADDING;
        let galley = theme::BUTTON.layout_line(painter, &path, theme::BLACK, width);
        let top = rect.center().y - galley.size().y / 2.0;
        painter.galley(
            pos2(rect.left() + sizes::FIELD_PADDING, top),
            galley,
            theme::BLACK,
        );
        let icon = rect.right() - sizes::FIELD_PADDING - Icon::SIZE / 2.0;
        Icon::Folder.paint(painter, pos2(icon, rect.center().y), theme::BLACK);
        focus_ring(painter, rect, &response, theme::RED);
        response
    }
}
