use eframe::egui::accesskit::Role;
use eframe::egui::{Color32, Response, Ui, Widget};

use super::interaction::{allocate, click_area, focus_ring};
use super::theme::{self, Tone};
use super::{Icon, sizes};

/// Keeps the focus ring within the button's own space.
const RING_INSET: f32 = 4.0;

/// A button that is only an [`Icon`].
#[must_use = "add it with `ui.add`"]
pub struct IconButton<'a> {
    icon: Icon,
    label: &'a str,
    tone: Tone,
    tint: Option<Color32>,
}

impl<'a> IconButton<'a> {
    /// `label` is what screen readers say.
    pub fn new(icon: Icon, label: &'a str) -> Self {
        Self {
            icon,
            label,
            tone: Tone::Normal,
            tint: None,
        }
    }

    /// The colour under the pointer.
    pub fn tone(mut self, tone: Tone) -> Self {
        self.tone = tone;
        self
    }

    /// One colour for the icon in every state and for the focus ring, to stand out on a coloured surface.
    pub fn tint(mut self, color: Color32) -> Self {
        self.tint = Some(color);
        self
    }
}

impl Widget for IconButton<'_> {
    fn ui(self, ui: &mut Ui) -> Response {
        let rect = allocate(ui, sizes::ICON_BUTTON);
        let id = ui.scope_id().with(self.label);
        let response = click_area(ui, rect, id, Role::Button, self.label);

        let color = self.tint.unwrap_or(if response.hovered() {
            self.tone.color()
        } else {
            theme::INK
        });
        self.icon.paint(ui.painter(), rect.center(), color);
        let ring = self.tint.unwrap_or(theme::RED);
        focus_ring(ui.painter(), rect.shrink(RING_INSET), &response, ring);
        response
    }
}
