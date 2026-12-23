//! "Show as": a folder, with the place it goes, or a drive letter.

use eframe::egui::{
    Id, Key, Modifiers, Pos2, Rect, Response, Shape, Stroke, StrokeKind, Ui, pos2, vec2,
};

use crate::create_form::{CreateForm, ShowAs};
use crate::{dialog, theme, widgets};

const SWITCH_HEIGHT: f32 = 34.0;
const COLUMNS: usize = 7;
const LETTER_HEIGHT: f32 = 32.0;
const LETTER_GAP: f32 = 4.0;
const GRID_BORDER: f32 = 3.0;
const GRID_PADDING: f32 = 8.0;
const ICON: f32 = 14.0;

/// Returns true when the user asks for the folder picker.
pub fn show(ui: &mut Ui, form: &mut CreateForm) -> bool {
    dialog::label(ui, "Show as");
    show_switch(ui, form);
    ui.add_space(8.0);
    match form.show_as {
        ShowAs::Folder => show_folder(ui, form),
        ShowAs::Drive => {
            show_drive(ui, form);
            false
        }
    }
}

fn show_switch(ui: &mut Ui, form: &mut CreateForm) {
    let row = dialog::row(ui, SWITCH_HEIGHT);
    let half = vec2(row.width() / 2.0, row.height());
    let sides = [
        ("Folder", ShowAs::Folder, row.min),
        ("Drive", ShowAs::Drive, row.min + vec2(half.x, 0.0)),
    ];
    for (label, side, min) in sides {
        let colors = if form.show_as == side {
            &widgets::SOLID_BLACK
        } else {
            &widgets::OUTLINED
        };
        let rect = Rect::from_min_size(min, half);
        if widgets::button(ui, rect, label, colors, true).clicked() {
            form.show_as = side;
            form.letters_open = false;
        }
    }
}

fn show_folder(ui: &mut Ui, form: &CreateForm) -> bool {
    let rect = dialog::row(ui, dialog::INPUT_HEIGHT);
    let response = field(ui, rect, "Choose folder");
    let icon = Rect::from_min_size(
        pos2(rect.right() - 10.0 - ICON, rect.center().y - ICON / 2.0),
        vec2(ICON, ICON),
    );
    let folder = form.folder.display().to_string();
    let width = icon.left() - rect.left() - 20.0;
    let galley = theme::BUTTON.layout_line(ui.painter(), &folder, theme::BLACK, width);
    let top = rect.center().y - galley.size().y / 2.0;
    ui.painter()
        .galley(pos2(rect.left() + 10.0, top), galley, theme::BLACK);
    draw_folder(ui, icon);
    response.clicked()
}

fn show_drive(ui: &mut Ui, form: &mut CreateForm) {
    let rect = dialog::row(ui, dialog::INPUT_HEIGHT);
    let response = field(ui, rect, "Choose drive letter");
    let text = form.letter.map_or_else(
        || "No free letter".to_owned(),
        |letter| format!("{letter}:"),
    );
    let galley = theme::BUTTON.layout(ui.painter(), &text, theme::BLACK, f32::INFINITY);
    let top = rect.center().y - galley.size().y / 2.0;
    ui.painter()
        .galley(pos2(rect.left() + 10.0, top), galley, theme::BLACK);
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
    let height =
        rows * (LETTER_HEIGHT + LETTER_GAP) - LETTER_GAP + 2.0 * (GRID_PADDING + GRID_BORDER);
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
                row * (LETTER_HEIGHT + LETTER_GAP),
            );
        let rect = Rect::from_min_size(min, vec2(width, LETTER_HEIGHT));
        let colors = if form.letter == Some(letter) {
            &widgets::SOLID_BLACK
        } else {
            &widgets::OUTLINED
        };
        if widgets::button(ui, rect, &letter.to_string(), colors, true).clicked() {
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
    let response = widgets::click_area(ui, rect, Id::unique(label), label, true);
    let line = if response.hovered() {
        Stroke::new(2.0, theme::BLACK)
    } else {
        theme::ink_line()
    };
    ui.painter()
        .rect_stroke(rect, 0.0, line, StrokeKind::Inside);
    widgets::focus_ring(ui.painter(), rect, &response, theme::RED);
    response
}

fn draw_folder(ui: &Ui, icon: Rect) {
    let at = |x: f32, y: f32| -> Pos2 { icon.min + vec2(x, y) * (ICON / 16.0) };
    let outline = vec![
        at(1.5, 3.5),
        at(6.0, 3.5),
        at(7.5, 5.5),
        at(14.5, 5.5),
        at(14.5, 12.5),
        at(1.5, 12.5),
    ];
    ui.painter()
        .add(Shape::closed_line(outline, Stroke::new(1.25, theme::BLACK)));
}
