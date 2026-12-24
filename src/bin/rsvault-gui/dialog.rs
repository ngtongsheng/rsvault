//! The frame every dialog shares: a scrolling body over `CANCEL` and the action.

use eframe::egui::{
    self, Color32, Id, Key, Margin, Rect, Response, ScrollArea, Sense, Stroke, StrokeKind, Ui,
    UiBuilder, pos2, vec2,
};
use rsvault::ui::{Button, ErrorText, forget_input, sizes, theme};

const BODY_PADDING: f32 = 22.0;
/// The names of every text input a dialog can have.
const INPUTS: [&str; 5] = ["password", "new-password", "repeat", "name", "size"];

pub enum Choice {
    Confirm,
    Cancel,
    /// Pick the folder of a new vault.
    Browse,
}

/// What the body tells the frame about its inputs.
#[derive(Default)]
pub struct Inputs {
    /// Where typing goes when nothing else has the focus.
    pub first: Option<Response>,
    /// Enter was pressed in one of them.
    pub submitted: bool,
}

impl Inputs {
    pub fn add(&mut self, ui: &Ui, input: Response) {
        self.submitted |= input.lost_focus() && ui.input(|input| input.key_pressed(Key::Enter));
        self.first.get_or_insert(input);
    }
}

pub fn input_id(name: &str) -> Id {
    Id::unique(("dialog-input", name))
}

/// Set when the action is chosen, until the reason for a refusal has been scrolled into view.
fn reveal_id() -> Id {
    Id::unique("dialog-reveal-error")
}

/// Drops the cursor and undo history of every input, once the dialog is closed.
pub fn forget_inputs(ctx: &egui::Context) {
    for name in INPUTS {
        forget_input(ctx, input_id(name));
    }
}

/// Draws a dialog 12px inside the window, below the title bar.
pub fn show(ui: &mut Ui, action: &str, body: impl FnOnce(&mut Ui) -> Inputs) -> Option<Choice> {
    let window = ui.max_rect();
    let frame = Rect::from_min_max(window.min + vec2(12.0, 48.0), window.max - vec2(12.0, 12.0));
    let ui = &mut ui.new_child(UiBuilder::new().id_salt(("dialog", action)).max_rect(frame));
    ui.painter().rect(
        frame,
        0.0,
        theme::WHITE,
        Stroke::new(sizes::RAISED_BORDER, theme::BLACK),
        StrokeKind::Inside,
    );
    let inner = frame.shrink(sizes::RAISED_BORDER);
    let footer_top = inner.bottom() - 2.0 * sizes::ACTION_MARGIN - sizes::ACTION_HEIGHT;

    let area = Rect::from_min_max(inner.min, pos2(inner.right(), footer_top));
    let mut body_ui = ui.new_child(UiBuilder::new().max_rect(area));
    let inputs = ScrollArea::vertical()
        .id_salt(action)
        .auto_shrink(false)
        .show(&mut body_ui, |ui| {
            ui.spacing_mut().item_spacing = vec2(0.0, 0.0);
            ui.add_space(BODY_PADDING);
            let margin = Margin::symmetric(sizes::EDGE_MARGIN as i8, 0);
            let inputs = egui::Frame::NONE.inner_margin(margin).show(ui, body).inner;
            ui.add_space(BODY_PADDING);
            inputs
        })
        .inner;

    let cancelled = ui.input(|input| input.key_pressed(Key::Escape));
    let choice = show_footer(ui, inner, footer_top, action).or(if cancelled {
        Some(Choice::Cancel)
    } else if inputs.submitted {
        Some(Choice::Confirm)
    } else {
        None
    });
    if matches!(choice, Some(Choice::Confirm)) {
        ui.data_mut(|data| data.insert_temp(reveal_id(), ()));
    }
    // Typing goes to the field when the dialog opens and after an Enter that was refused.
    if let Some(first) = inputs.first
        && (inputs.submitted || ui.memory(|memory| memory.focused().is_none()))
    {
        first.request_focus();
    }
    choice
}

fn show_footer(ui: &mut Ui, inner: Rect, top: f32, action: &str) -> Option<Choice> {
    ui.painter().hline(inner.x_range(), top, theme::ink_line());

    let left = inner.left() + sizes::EDGE_MARGIN;
    let third = (inner.width() - 2.0 * sizes::EDGE_MARGIN - sizes::CONTROL_GAP) / 3.0;
    let cancel = Rect::from_min_size(
        pos2(left, top + sizes::ACTION_MARGIN),
        vec2(third, sizes::ACTION_HEIGHT),
    );
    let confirm = Rect::from_min_size(
        pos2(cancel.right() + sizes::CONTROL_GAP, cancel.top()),
        vec2(2.0 * third, sizes::ACTION_HEIGHT),
    );
    if ui.place(cancel, Button::outlined("Cancel")).clicked() {
        return Some(Choice::Cancel);
    }
    if ui.place(confirm, Button::red(action)).clicked() {
        return Some(Choice::Confirm);
    }
    None
}

/// Takes a full-width strip of the body.
fn row(ui: &mut Ui, height: f32) -> Rect {
    ui.allocate_exact_size(vec2(ui.available_width(), height), Sense::hover())
        .0
}

fn text(ui: &mut Ui, style: theme::TextStyle, text: &str, color: Color32) {
    let galley = style.layout(ui.painter(), text, color, ui.available_width());
    let area = row(ui, galley.size().y);
    ui.painter().galley(area.min, galley, color);
}

/// The dialog's title and the sentence that may stand under it.
pub fn heading(ui: &mut Ui, title: &str, caption: Option<&str>) {
    text(ui, theme::DIALOG_TITLE, title, theme::BLACK);
    if let Some(caption) = caption {
        ui.add_space(8.0);
        text(ui, theme::DIALOG_BODY, caption, theme::MUTED);
    }
    ui.add_space(20.0);
}

pub fn label(ui: &mut Ui, label: &str) {
    text(ui, theme::LABEL, label, theme::BLACK);
    ui.add_space(sizes::LABEL_GAP);
}

/// The space between one field and the next.
pub fn gap(ui: &mut Ui) {
    ui.add_space(sizes::FIELD_GAP);
}

/// Why the action was refused or failed, and the space after it.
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
    gap(ui);
}
