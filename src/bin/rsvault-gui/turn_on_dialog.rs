//! The "Turn on" dialog: asks for the vault's password.

use eframe::egui::{Id, Key, Rect, Stroke, StrokeKind, Ui, UiBuilder, pos2, vec2};

use crate::state::ViewState;
use crate::{password_field, theme, widgets};

const PADDING: f32 = 20.0;
const BORDER: f32 = 3.0;
const FOOTER_PADDING: f32 = 14.0;
const FOOTER_BUTTON: f32 = 44.0;
const FOOTER_GAP: f32 = 12.0;

pub enum Choice {
    TurnOn,
    Cancel,
}

pub fn show(ui: &mut Ui, view: &mut ViewState) -> Option<Choice> {
    let dialog = view.dialog()?;
    let title = format!("Turn on {}", dialog.vault);
    let error = dialog.error.clone();

    let window = ui.max_rect();
    let frame = Rect::from_min_max(window.min + vec2(12.0, 48.0), window.max - vec2(12.0, 12.0));
    let ui = &mut ui.new_child(UiBuilder::new().id_salt("turn-on").max_rect(frame));
    ui.painter().rect(
        frame,
        0.0,
        theme::WHITE,
        Stroke::new(BORDER, theme::BLACK),
        StrokeKind::Inside,
    );
    let inner = frame.shrink(BORDER);
    let left = inner.left() + PADDING;
    let width = inner.width() - 2.0 * PADDING;

    let y = theme::DIALOG_TITLE.paint(
        ui.painter(),
        pos2(left, inner.top() + 22.0),
        &title,
        theme::BLACK,
        width,
    );
    let y = theme::DIALOG_BODY.paint(
        ui.painter(),
        pos2(left, y + 8.0),
        "Enter the vault password.",
        theme::MUTED,
        width,
    );
    let y = theme::LABEL.paint(
        ui.painter(),
        pos2(left, y + 20.0),
        "Password",
        theme::BLACK,
        width,
    );
    let field = Rect::from_min_size(pos2(left, y + 6.0), vec2(width, 36.0));
    let id = Id::unique("turn-on-password");
    let input = password_field::show(ui, field, id, "Password", &mut view.password);
    if let Some(error) = error {
        let top = pos2(left, field.bottom() + 14.0);
        theme::ERROR.paint(ui.painter(), top, &error, theme::RED, width);
    }

    let submitted = input.lost_focus() && ui.input(|input| input.key_pressed(Key::Enter));
    let cancelled = ui.input(|input| input.key_pressed(Key::Escape));
    let choice = show_footer(ui, inner).or(if cancelled {
        Some(Choice::Cancel)
    } else if submitted {
        Some(Choice::TurnOn)
    } else {
        None
    });
    if choice.is_some() {
        password_field::forget(ui.ctx(), id);
    }
    // Typing goes to the field when the dialog opens and after an Enter that was refused.
    if submitted || ui.memory(|memory| memory.focused().is_none()) {
        input.request_focus();
    }
    choice
}

fn show_footer(ui: &Ui, inner: Rect) -> Option<Choice> {
    let top = inner.bottom() - FOOTER_PADDING - FOOTER_BUTTON;
    ui.painter()
        .hline(inner.x_range(), top - FOOTER_PADDING, theme::ink_line());

    let left = inner.left() + PADDING;
    let third = (inner.width() - 2.0 * PADDING - FOOTER_GAP) / 3.0;
    let cancel = Rect::from_min_size(pos2(left, top), vec2(third, FOOTER_BUTTON));
    let turn_on = Rect::from_min_size(
        pos2(cancel.right() + FOOTER_GAP, top),
        vec2(2.0 * third, FOOTER_BUTTON),
    );
    if widgets::button(ui, cancel, "Cancel", &widgets::OUTLINED, true).clicked() {
        return Some(Choice::Cancel);
    }
    if widgets::button(ui, turn_on, "Turn on", &widgets::SOLID_RED, true).clicked() {
        return Some(Choice::TurnOn);
    }
    None
}
