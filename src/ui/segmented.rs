use eframe::egui::{Rect, Ui, vec2};

use super::{choice, sizes};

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
            let cell = vec2(area.width() / self.options.len() as f32, area.height());
            let mut picked = None;
            for (index, &(value, label)) in self.options.iter().enumerate() {
                let min = area.min + vec2(index as f32 * cell.x, 0.0);
                let rect = Rect::from_min_size(min, cell);
                let selected = value == self.selected;
                if choice::cell(ui, rect, id.with(label), label, selected).clicked() {
                    picked = Some(value);
                }
            }
            picked
        })
    }
}
