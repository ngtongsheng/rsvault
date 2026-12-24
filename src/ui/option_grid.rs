use std::borrow::Cow;

use eframe::egui::{Rect, Ui, vec2};

use super::{choice, sizes};

/// Short options in rows of equal cells, at most one of them selected.
#[must_use = "call `show`"]
pub struct OptionGrid<'a, T> {
    label: &'a str,
    columns: usize,
    selected: Option<T>,
    options: Vec<(T, Cow<'a, str>)>,
}

impl<'a, T: Copy + PartialEq> OptionGrid<'a, T> {
    /// `label` is what screen readers call the grid; no text is drawn for it. `columns` is at least 1.
    pub fn new(label: &'a str, columns: usize, selected: Option<T>) -> Self {
        Self {
            label,
            columns,
            selected,
            options: Vec::new(),
        }
    }

    /// Adds an option that reports `value` when picked.
    pub fn option(mut self, value: T, label: impl Into<Cow<'a, str>>) -> Self {
        self.options.push((value, label.into()));
        self
    }

    /// Returns the option the user picked in this frame.
    pub fn show(self, ui: &mut Ui) -> Option<T> {
        let rows = self.options.len().div_ceil(self.columns) as f32;
        let height =
            (rows * (sizes::OPTION_HEIGHT + sizes::OPTION_GAP) - sizes::OPTION_GAP).max(0.0);
        let size = vec2(ui.available_width(), height);
        choice::group(ui, self.label, size, |ui, area, id| {
            let gaps = (self.columns - 1) as f32 * sizes::OPTION_GAP;
            let cell = vec2(
                (area.width() - gaps) / self.columns as f32,
                sizes::OPTION_HEIGHT,
            );
            let step = cell + vec2(sizes::OPTION_GAP, sizes::OPTION_GAP);
            let mut picked = None;
            for (index, (value, label)) in self.options.iter().enumerate() {
                let column = (index % self.columns) as f32;
                let row = (index / self.columns) as f32;
                let rect = Rect::from_min_size(area.min + vec2(column, row) * step, cell);
                let selected = self.selected == Some(*value);
                let response =
                    choice::cell(ui, rect, Rect::EVERYTHING, id.with(label), label, selected);
                if response.clicked() {
                    picked = Some(*value);
                }
            }
            picked
        })
    }
}
