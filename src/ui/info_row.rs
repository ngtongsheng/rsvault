use eframe::egui::accesskit::Role;
use eframe::egui::{Response, Ui, Widget, pos2, vec2};

use super::interaction::{allocate, describe};
use super::{sizes, theme};

const TEXT_TOP: f32 = 13.0;

/// A label on the left and its value on the right, over a line. Rows are stacked without a gap.
#[must_use = "add it with `ui.add`"]
pub struct InfoRow<'a> {
    label: &'a str,
    value: &'a str,
    first: bool,
}

impl<'a> InfoRow<'a> {
    pub fn new(label: &'a str, value: &'a str) -> Self {
        Self {
            label,
            value,
            first: false,
        }
    }

    /// The top row of a stack, or one that stands alone, also has a line above it.
    pub fn first(mut self, first: bool) -> Self {
        self.first = first;
        self
    }
}

impl Widget for InfoRow<'_> {
    fn ui(self, ui: &mut Ui) -> Response {
        let width = ui.available_width();
        let rect = allocate(ui, vec2(width, sizes::INFO_ROW_HEIGHT));
        let painter = ui.painter();
        if self.first {
            painter.hline(rect.x_range(), rect.top(), theme::ink_line());
        }
        painter.hline(rect.x_range(), rect.bottom(), theme::ink_line());
        let top = rect.top() + TEXT_TOP;
        let label = theme::ROW.layout(painter, self.label, theme::BLACK, width);
        let room = width - label.size().x - sizes::CONTROL_GAP;
        let value = theme::ROW.layout_line(painter, self.value, theme::BLACK, room);
        painter.galley(pos2(rect.left(), top), label, theme::BLACK);
        let right = pos2(rect.right() - value.size().x, top);
        painter.galley(right, value, theme::BLACK);
        let name = format!("{}: {}", self.label, self.value);
        describe(ui, rect, Role::Label, &name)
    }
}
