use eframe::egui::{Rect, Stroke, StrokeKind, Ui, vec2};

use super::interaction::focus_ring;
use super::{choice, sizes, theme};

/// A switch: two or more options side by side, one of them selected.
#[must_use = "call `show`"]
pub struct Segmented<'a, T> {
    label: &'a str,
    selected: T,
    options: Vec<(T, &'a str)>,
}

impl<'a, T: Copy + PartialEq> Segmented<'a, T> {
    /// `label` is what screen readers call the switch; no text is drawn for it.
    pub fn new(label: &'a str, selected: T) -> Self {
        Self {
            label,
            selected,
            options: Vec::new(),
        }
    }

    /// Adds an option that reports `value` when picked.
    pub fn option(mut self, value: T, label: &'a str) -> Self {
        self.options.push((value, label));
        self
    }

    /// Returns the option the user picked in this frame.
    pub fn show(self, ui: &mut Ui) -> Option<T> {
        let size = vec2(ui.available_width(), sizes::SWITCH_HEIGHT);
        choice::group(ui, self.label, size, |ui, area, id| {
            // A cell reaches over its neighbour by a line, rounded up to whole pixels, and paints nothing there: the
            // one line between two cells is the neighbour's. Painting under it would show through a disabled cell.
            let scale = ui.pixels_per_point();
            let line = (sizes::LINE * scale).ceil() / scale;
            let count = self.options.len();
            let step = (area.width() - line) / count as f32;
            let edge = |index: usize| ((area.left() + index as f32 * step) * scale).round() / scale;
            let mut picked = None;
            let mut hovered = None;
            let mut focused = None;
            for (index, &(value, label)) in self.options.iter().enumerate() {
                let across = edge(index)..=edge(index + 1) + line;
                let rect = Rect::from_x_y_ranges(across, area.y_range());
                let mut shown = Rect::EVERYTHING;
                if index + 1 < count {
                    shown.max.x = edge(index + 1);
                }
                let selected = value == self.selected;
                let response = choice::cell(ui, rect, shown, id.with(label), label, selected);
                if response.clicked() {
                    picked = Some(value);
                }
                // A selected cell has no outline under the pointer: it fades.
                if response.hovered() && !selected {
                    hovered = Some(rect);
                }
                if response.has_focus() {
                    focused = Some((rect, response));
                }
            }
            // The cell to the right covers one side of the outline under the pointer and of the focus ring, so both
            // are drawn again on top.
            if let Some(rect) = hovered {
                let outline = Stroke::new(sizes::STRONG_LINE, theme::INK);
                ui.painter()
                    .rect_stroke(rect, 0.0, outline, StrokeKind::Inside);
            }
            if let Some((rect, response)) = focused {
                focus_ring(ui.painter(), rect, &response, theme::RED);
            }
            picked
        })
    }
}
