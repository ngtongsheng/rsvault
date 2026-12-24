use eframe::egui::accesskit::Role;
use eframe::egui::{
    Align, Event, Frame, Id, InputState, Key, Layout, Margin, Rect, Response, ScrollArea, Stroke,
    StrokeKind, Ui, UiBuilder, Widget, pos2, vec2,
};

use super::interaction::text_block;
use super::{Button, ErrorText, sizes, theme};

/// From the edges of the screen to the dialog.
const OUTSET: f32 = 12.0;
/// From the title bar to the dialog.
const TOP_GAP: f32 = 8.0;
/// Above and below the body.
const BODY_PADDING: f32 = 22.0;
const TITLE_GAP: f32 = 20.0;

/// The strip, kept until the dialog knows where it goes.
type Strip<'a> = Box<dyn FnOnce(&mut Ui) + 'a>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DialogEvent {
    /// The main button, or Enter.
    Confirmed,
    /// The secondary button, or Escape.
    Dismissed,
}

/// A raised frame over the screen, below the title bar: a title and a body that scrolls, an optional strip that stays
/// in place, and two buttons. It is open for as long as the caller shows it.
#[must_use = "call `show`"]
pub struct Dialog<'a> {
    title: &'a str,
    secondary: &'a str,
    action: &'a str,
    strip: Option<Strip<'a>>,
}

impl<'a> Dialog<'a> {
    /// `secondary` and `action` are the labels of the two buttons; `action` is the main one.
    pub fn new(title: &'a str, secondary: &'a str, action: &'a str) -> Self {
        Self {
            title,
            secondary,
            action,
            strip: None,
        }
    }

    /// What stands between the body and the buttons, such as a [`StepBar`](super::StepBar).
    pub fn strip(mut self, strip: impl Widget + 'a) -> Self {
        self.strip = Some(Box::new(move |ui| {
            ui.add(strip);
        }));
        self
    }

    /// For the body: why the action was refused or failed, scrolled into view after the action is chosen, and the
    /// space after it. Nothing when there is no `error`.
    pub fn error(ui: &mut Ui, error: Option<&str>) {
        let Some(error) = error else {
            return;
        };
        let shown = ui.add(ErrorText::new(error));
        // It can be below what the dialog shows of a long body.
        if ui
            .data_mut(|data| data.remove_temp::<()>(reveal_id()))
            .is_some()
        {
            shown.scroll_to_me(None);
        }
        ui.add_space(sizes::FIELD_GAP);
    }

    /// Draws the dialog. `body` returns the field that typing goes to when nothing else has the focus.
    pub fn show(
        self,
        ui: &mut Ui,
        body: impl FnOnce(&mut Ui) -> Option<Response>,
    ) -> Option<DialogEvent> {
        let screen = ui.max_rect();
        let frame = Rect::from_min_max(
            screen.min + vec2(OUTSET, sizes::TITLE_BAR_HEIGHT + TOP_GAP),
            screen.max - vec2(OUTSET, OUTSET),
        );
        let builder = UiBuilder::new()
            .id_salt(("dialog", self.title))
            .max_rect(frame);
        let ui = &mut ui.new_child(builder);
        ui.painter().rect(
            frame,
            0.0,
            theme::WHITE,
            Stroke::new(sizes::RAISED_BORDER, theme::BLACK),
            StrokeKind::Inside,
        );
        let inner = frame.shrink(sizes::RAISED_BORDER);
        let footer_top =
            inner.bottom() - 2.0 * sizes::ACTION_MARGIN - sizes::ACTION_HEIGHT - sizes::LINE;

        let mut area = Rect::from_min_max(inner.min, pos2(inner.right(), footer_top));
        if let Some(strip) = self.strip {
            area.max.y = show_strip(ui, area, strip);
        }
        let first = show_body(ui, area, self.title, body);
        let chosen = show_footer(ui, inner, footer_top, self.secondary, self.action);

        let escaped = ui.input(|input| newly_pressed(input, Key::Escape));
        // A focused button keeps the focus and takes Enter itself; a text field lets go of it.
        let entered = ui.input(|input| newly_pressed(input, Key::Enter))
            && ui.memory(|memory| memory.focused().is_none());
        let event = chosen
            .or(escaped.then_some(DialogEvent::Dismissed))
            .or(entered.then_some(DialogEvent::Confirmed));
        if event == Some(DialogEvent::Confirmed) {
            ui.data_mut(|data| data.insert_temp(reveal_id(), ()));
        }
        // Typing goes to the field when the dialog opens and after an Enter that was refused.
        if let Some(first) = first
            && ui.memory(|memory| memory.focused().is_none())
        {
            first.request_focus();
        }
        event
    }
}

/// Set when the action is chosen, until the reason for a refusal has been scrolled into view.
fn reveal_id() -> Id {
    Id::unique("dialog-reveal-error")
}

/// A new press of `wanted`, not the repeats of a held key: one press must not confirm the dialog that it has just
/// opened, nor go on from one step back to closing the dialog.
fn newly_pressed(input: &InputState, wanted: Key) -> bool {
    input.events.iter().any(|event| {
        matches!(
            event,
            Event::Key {
                key,
                pressed: true,
                repeat: false,
                ..
            } if *key == wanted
        )
    })
}

/// Draws the strip at the bottom of `area` and returns its top.
fn show_strip(ui: &mut Ui, area: Rect, strip: Strip<'_>) -> f32 {
    let builder = UiBuilder::new()
        .max_rect(area.shrink2(vec2(sizes::EDGE_MARGIN, 0.0)))
        .layout(Layout::bottom_up(Align::Min));
    let mut below = ui.new_child(builder);
    below.add_space(BODY_PADDING);
    strip(&mut below);
    below.min_rect().top()
}

fn show_body(
    ui: &mut Ui,
    area: Rect,
    title: &str,
    body: impl FnOnce(&mut Ui) -> Option<Response>,
) -> Option<Response> {
    let mut body_ui = ui.new_child(UiBuilder::new().max_rect(area));
    ScrollArea::vertical()
        .id_salt(title)
        .auto_shrink(false)
        .show(&mut body_ui, |ui| {
            ui.spacing_mut().item_spacing = vec2(0.0, 0.0);
            ui.add_space(BODY_PADDING);
            let margin = Margin::symmetric(sizes::EDGE_MARGIN as i8, 0);
            let first = Frame::NONE
                .inner_margin(margin)
                .show(ui, |ui| {
                    text_block(ui, theme::DIALOG_TITLE, title, theme::BLACK, Role::Heading);
                    ui.add_space(TITLE_GAP);
                    body(ui)
                })
                .inner;
            ui.add_space(BODY_PADDING);
            first
        })
        .inner
}

fn show_footer(
    ui: &mut Ui,
    inner: Rect,
    top: f32,
    secondary: &str,
    action: &str,
) -> Option<DialogEvent> {
    // The line takes the first point of the footer.
    ui.painter()
        .hline(inner.x_range(), top + sizes::LINE / 2.0, theme::ink_line());

    let left = inner.left() + sizes::EDGE_MARGIN;
    let third = (inner.width() - 2.0 * sizes::EDGE_MARGIN - sizes::CONTROL_GAP) / 3.0;
    let back = Rect::from_min_size(
        pos2(left, top + sizes::LINE + sizes::ACTION_MARGIN),
        vec2(third, sizes::ACTION_HEIGHT),
    );
    let go = Rect::from_min_size(
        pos2(back.right() + sizes::CONTROL_GAP, back.top()),
        vec2(2.0 * third, sizes::ACTION_HEIGHT),
    );
    if ui.place(back, Button::outlined(secondary)).clicked() {
        return Some(DialogEvent::Dismissed);
    }
    if ui.place(go, Button::red(action)).clicked() {
        return Some(DialogEvent::Confirmed);
    }
    None
}

#[cfg(test)]
mod tests {
    use eframe::egui::{Context, Modifiers, RawInput};

    use super::*;
    use crate::ui::TextField;

    fn key(key: Key, pressed: bool) -> Event {
        Event::Key {
            key,
            physical_key: None,
            pressed,
            repeat: false,
            modifiers: Modifiers::NONE,
        }
    }

    /// Lets the dialog settle, presses and releases each key in turn, and returns every event it reported.
    fn events(keys: &[Key], mut body: impl FnMut(&mut Ui) -> Option<Response>) -> Vec<DialogEvent> {
        let ctx = Context::default();
        theme::install(&ctx);
        let mut seen = Vec::new();
        let presses = keys.iter().flat_map(|&k| [key(k, true), key(k, false)]);
        let frames = [None, None].into_iter().chain(presses.map(Some));
        for event in frames {
            let input = RawInput {
                events: event.into_iter().collect(),
                ..Default::default()
            };
            ctx.run_ui(input, |ui| {
                let dialog = Dialog::new("Title", "Cancel", "Go");
                seen.extend(dialog.show(ui, &mut body));
            })
            .drop_without_applying_deltas();
        }
        seen
    }

    #[test]
    fn enter_in_a_field_confirms_and_escape_dismisses() {
        let mut text = String::new();
        let field = |ui: &mut Ui| Some(ui.add(TextField::new("Name", &mut text)));
        let seen = events(&[Key::Enter, Key::Enter, Key::Escape], field);
        let expected = [
            DialogEvent::Confirmed,
            DialogEvent::Confirmed,
            DialogEvent::Dismissed,
        ];
        assert_eq!(seen, expected);
    }

    #[test]
    fn enter_on_a_focused_button_is_that_button() {
        let mut clicks = 0;
        let body = |ui: &mut Ui| {
            clicks += usize::from(ui.add(Button::outlined("Other")).clicked());
            None
        };
        assert_eq!(events(&[Key::Tab, Key::Enter], body), []);
        assert_eq!(clicks, 1);
        let cancel = events(&[Key::Tab, Key::Enter], |_| None);
        assert_eq!(cancel, [DialogEvent::Dismissed]);
    }
}
