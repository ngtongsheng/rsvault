use eframe::egui::{Rect, Sense, Ui, pos2, vec2};

use super::{IconButton, sizes};

/// From the right edge of the screen to the last button.
const EDGE: f32 = 6.0;

/// The bar at the top of a window without an OS frame, with the caller's buttons on the right, and on the left those
/// that a system keeps there.
#[must_use = "call `show`"]
pub struct TitleBar<'a, T> {
    leading: Vec<(T, IconButton<'a>)>,
    buttons: Vec<(T, IconButton<'a>)>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TitleBarEvent<T> {
    Picked(T),
    /// The user began to drag the bar; the caller moves the window.
    DragStarted,
}

impl<T> Default for TitleBar<'_, T> {
    fn default() -> Self {
        Self {
            leading: Vec::new(),
            buttons: Vec::new(),
        }
    }
}

impl<'a, T> TitleBar<'a, T> {
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a button, to the right of those before it, that reports `value` when clicked.
    pub fn button(mut self, value: T, button: IconButton<'a>) -> Self {
        self.buttons.push((value, button));
        self
    }

    /// Adds a button at the left end, to the right of those added there before it.
    pub fn leading(mut self, value: T, button: IconButton<'a>) -> Self {
        self.leading.push((value, button));
        self
    }

    /// Draws the bar across the top of `ui`.
    pub fn show(self, ui: &mut Ui) -> Option<TitleBarEvent<T>> {
        let screen = ui.max_rect();
        let bar = Rect::from_min_size(screen.min, vec2(screen.width(), sizes::TITLE_BAR_HEIGHT));
        // Not `Sense::drag()`: that also takes keyboard focus. Buttons added later lie on top.
        let drag = ui.interact(bar, ui.scope_id().with("title-bar"), Sense::DRAG);
        let mut event = drag.drag_started().then_some(TitleBarEvent::DragStarted);

        let count = self.buttons.len();
        let left = self.leading.into_iter().enumerate().map(|(index, placed)| {
            let x = bar.left() + EDGE + (index as f32 + 0.5) * sizes::ICON_BUTTON.x;
            (x, placed)
        });
        let right = self.buttons.into_iter().enumerate().map(|(index, placed)| {
            let from_right = (count - index) as f32 - 0.5;
            (
                bar.right() - EDGE - from_right * sizes::ICON_BUTTON.x,
                placed,
            )
        });
        for (x, (value, button)) in left.chain(right) {
            let rect = Rect::from_center_size(pos2(x, bar.center().y), sizes::ICON_BUTTON);
            if ui.place(rect, button).clicked() {
                event = Some(TitleBarEvent::Picked(value));
            }
        }
        event
    }
}
