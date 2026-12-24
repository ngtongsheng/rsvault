use eframe::egui::accesskit::Role;
use eframe::egui::{Rect, Response, Ui, Widget, vec2};

use super::interaction::{allocate, describe};
use super::theme::{self, Tone};

const STATUS_GAP: f32 = 4.0;
/// How far a large title is raised, so that its capitals start level with those of an ordinary one.
const LARGE_LIFT: f32 = 5.0;

/// The headline of a screen, with an optional line about its state.
#[must_use = "add it with `ui.add`"]
pub struct PageTitle<'a> {
    title: &'a str,
    large: bool,
    status: Option<(&'a str, Tone)>,
}

impl<'a> PageTitle<'a> {
    pub fn new(title: &'a str) -> Self {
        Self {
            title,
            large: false,
            status: None,
        }
    }

    /// For a screen that is about one name.
    pub fn large(title: &'a str) -> Self {
        Self {
            large: true,
            ..Self::new(title)
        }
    }

    /// The line below the title: muted, or red for [`Tone::Danger`].
    pub fn status(mut self, text: &'a str, tone: Tone) -> Self {
        self.status = Some((text, tone));
        self
    }
}

impl Widget for PageTitle<'_> {
    fn ui(self, ui: &mut Ui) -> Response {
        let width = ui.available_width();
        let (style, lift) = if self.large {
            (theme::DISPLAY, LARGE_LIFT)
        } else {
            (theme::HEADLINE, 0.0)
        };
        let title = style.layout(ui.painter(), self.title, theme::BLACK, width);
        let title_height = title.size().y - lift;
        let status = self.status.map(|(text, tone)| {
            let color = match tone {
                Tone::Normal => theme::MUTED,
                Tone::Danger => theme::RED,
            };
            let galley = theme::STATUS.layout(ui.painter(), text, color, width);
            (text, color, galley)
        });
        let below = status
            .as_ref()
            .map_or(0.0, |(_, _, galley)| STATUS_GAP + galley.size().y);
        let rect = allocate(ui, vec2(width, title_height + below));

        ui.painter()
            .galley(rect.min - vec2(0.0, lift), title, theme::BLACK);
        let heading = Rect::from_min_size(rect.min, vec2(width, title_height));
        let response = describe(ui, heading, Role::Heading, self.title);
        if let Some((text, color, galley)) = status {
            let top_left = rect.min + vec2(0.0, title_height + STATUS_GAP);
            let line = Rect::from_min_size(top_left, galley.size());
            ui.painter().galley(top_left, galley, color);
            describe(ui, line, Role::Status, text);
        }
        response.with_new_rect(rect)
    }
}
