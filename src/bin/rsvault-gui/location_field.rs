//! "Show as": a folder, with the place it goes, or a drive letter.

use eframe::egui::accesskit::Role;
use eframe::egui::{Id, Key, Modifiers, Rect, Response, Shape, Stroke, StrokeKind, Ui, pos2, vec2};
use rsvault::ui::{Button, Icon, click_area, focus_ring, sizes, theme};

use crate::create_form::{CreateForm, ShowAs};
use crate::dialog;

const COLUMNS: usize = 7;
const LETTER_GAP: f32 = 4.0;
const GRID_BORDER: f32 = 3.0;
const GRID_PADDING: f32 = 8.0;

/// Returns true when the user asks for the folder picker.
pub fn show(ui: &mut Ui, form: &mut CreateForm) -> bool {
    dialog::label(ui, "Show as");
    show_switch(ui, form);
    ui.add_space(sizes::PART_GAP);
    match form.show_as {
        ShowAs::Folder => show_folder(ui, form),
        ShowAs::Drive => {
            show_drive(ui, form);
            false
        }
    }
}

fn show_switch(ui: &mut Ui, form: &mut CreateForm) {
    let row = dialog::row(ui, sizes::SWITCH_HEIGHT);
    let half = vec2(row.width() / 2.0, row.height());
    let sides = [
        ("Folder", ShowAs::Folder, row.min),
        ("Drive", ShowAs::Drive, row.min + vec2(half.x, 0.0)),
    ];
    for (label, side, min) in sides {
        let button = if form.show_as == side {
            Button::black(label)
        } else {
            Button::outlined(label)
        };
        let rect = Rect::from_min_size(min, half);
        if ui.place(rect, button).clicked() {
            form.show_as = side;
            form.letters_open = false;
        }
    }
}

fn show_folder(ui: &mut Ui, form: &CreateForm) -> bool {
    let rect = dialog::row(ui, sizes::FIELD_HEIGHT);
    let response = field(ui, rect, "Choose folder");
    let icon = rect.right() - sizes::FIELD_PADDING - Icon::SIZE / 2.0;
    let folder = form.folder.display().to_string();
    let width = rect.width() - Icon::SIZE - 3.0 * sizes::FIELD_PADDING;
    let galley = theme::BUTTON.layout_line(ui.painter(), &folder, theme::BLACK, width);
    let top = rect.center().y - galley.size().y / 2.0;
    ui.painter().galley(
        pos2(rect.left() + sizes::FIELD_PADDING, top),
        galley,
        theme::BLACK,
    );
    Icon::Folder.paint(ui.painter(), pos2(icon, rect.center().y), theme::BLACK);
    response.clicked()
}

fn show_drive(ui: &mut Ui, form: &mut CreateForm) {
    let rect = dialog::row(ui, sizes::FIELD_HEIGHT);
    let response = field(ui, rect, "Choose drive letter");
    let text = form.letter.map_or_else(
        || "No free letter".to_owned(),
        |letter| format!("{letter}:"),
    );
    let galley = theme::BUTTON.layout(ui.painter(), &text, theme::BLACK, f32::INFINITY);
    let top = rect.center().y - galley.size().y / 2.0;
    ui.painter().galley(
        pos2(rect.left() + sizes::FIELD_PADDING, top),
        galley,
        theme::BLACK,
    );
    let tip = pos2(rect.right() - 14.0, rect.center().y + 2.5);
    ui.painter().add(Shape::convex_polygon(
        vec![tip + vec2(-4.0, -5.0), tip + vec2(4.0, -5.0), tip],
        theme::BLACK,
        Stroke::NONE,
    ));
    if response.clicked() {
        form.letters_open = !form.letters_open;
    }
    if form.letters_open {
        // Escape closes the grid, not the whole dialog.
        if ui.input_mut(|input| input.consume_key(Modifiers::NONE, Key::Escape)) {
            form.letters_open = false;
        }
        show_letters(ui, form);
    }
}

fn show_letters(ui: &mut Ui, form: &mut CreateForm) {
    ui.add_space(LETTER_GAP);
    let rows = form.free_letters.len().div_ceil(COLUMNS).max(1) as f32;
    let height = rows * (sizes::OPTION_HEIGHT + LETTER_GAP) - LETTER_GAP
        + 2.0 * (GRID_PADDING + GRID_BORDER);
    let grid = dialog::row(ui, height);
    ui.painter().rect_stroke(
        grid,
        0.0,
        Stroke::new(GRID_BORDER, theme::BLACK),
        StrokeKind::Inside,
    );
    let inner = grid.shrink(GRID_PADDING + GRID_BORDER);
    let width = (inner.width() - (COLUMNS - 1) as f32 * LETTER_GAP) / COLUMNS as f32;
    let mut picked = None;
    for (index, &letter) in form.free_letters.iter().enumerate() {
        let column = (index % COLUMNS) as f32;
        let row = (index / COLUMNS) as f32;
        let min = inner.min
            + vec2(
                column * (width + LETTER_GAP),
                row * (sizes::OPTION_HEIGHT + LETTER_GAP),
            );
        let rect = Rect::from_min_size(min, vec2(width, sizes::OPTION_HEIGHT));
        let label = letter.to_string();
        let button = if form.letter == Some(letter) {
            Button::black(&label)
        } else {
            Button::outlined(&label)
        };
        if ui.place(rect, button).clicked() {
            picked = Some(letter);
        }
    }
    if picked.is_some() {
        form.letter = picked;
        form.letters_open = false;
    }
}

/// A clickable box that looks like an input.
fn field(ui: &Ui, rect: Rect, label: &str) -> Response {
    let response = click_area(ui, rect, Id::unique(label), Role::Button, label);
    let line = if response.hovered() {
        Stroke::new(sizes::STRONG_LINE, theme::BLACK)
    } else {
        theme::ink_line()
    };
    ui.painter()
        .rect_stroke(rect, 0.0, line, StrokeKind::Inside);
    focus_ring(ui.painter(), rect, &response, theme::RED);
    response
}
