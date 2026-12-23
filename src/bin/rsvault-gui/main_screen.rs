//! Headline, status line, the grid of vault boxes and the dropdown of one of them.

use eframe::egui::{Rect, ScrollArea, Sense, Ui, UiBuilder, pos2, vec2};

use crate::box_menu::{self, Item};
use crate::state::{ViewState, is_on};
use crate::vault_box::Face;
use crate::{theme, title_bar, vault_box, widgets};

const MARGIN: f32 = 20.0;
const GAP: f32 = 12.0;
const COLUMNS: usize = 2;
const FOOTER_BUTTON: f32 = 44.0;
const FOOTER_MARGIN: f32 = 14.0;

pub enum Click {
    Vault(String),
    /// The `···` button.
    Menu(String),
    DismissMenu,
    OpenFolder(String),
    Delete(String),
    NewVault,
}

/// The screen ignores input while a dialog covers it.
pub fn show(ui: &mut Ui, view: &ViewState) -> Option<Click> {
    let enabled = !view.has_dialog();
    let window = ui.max_rect();
    let left = window.left() + MARGIN;
    let width = window.width() - 2.0 * MARGIN;

    let top = pos2(left, window.top() + title_bar::HEIGHT + 18.0);
    let headline = theme::HEADLINE.paint(ui.painter(), top, &view.headline(), theme::BLACK, width);
    let note = view.status_line();
    let color = if note.is_error {
        theme::RED
    } else {
        theme::MUTED
    };
    let status_top = pos2(left, headline + 4.0);
    let status = theme::STATUS.paint(ui.painter(), status_top, &note.text, color, width);

    let new_vault = Rect::from_min_size(
        pos2(left, window.bottom() - FOOTER_MARGIN - FOOTER_BUTTON),
        vec2(width, FOOTER_BUTTON),
    );
    let new_vault_clicked =
        widgets::button(ui, new_vault, "+ New vault", &widgets::OUTLINED, enabled).clicked();

    let body = Rect::from_min_max(
        pos2(window.left(), status + 14.0),
        pos2(window.right(), new_vault.top() - FOOTER_MARGIN),
    );
    let click = if view.has_no_vaults() && view.creating().is_none() {
        let text = "A vault is one locked file.\nTurn it on to use it as a folder.";
        let top = pos2(left, body.top() + 30.0);
        theme::EMPTY.paint(ui.painter(), top, text, theme::BLACK, width);
        None
    } else {
        show_vaults(ui, body, view, enabled)
    };
    click.or(new_vault_clicked.then_some(Click::NewVault))
}

fn show_vaults(ui: &mut Ui, body: Rect, view: &ViewState, enabled: bool) -> Option<Click> {
    let mut body_ui = ui.new_child(UiBuilder::new().max_rect(body));
    let grid = ScrollArea::vertical()
        .auto_shrink(false)
        .show(&mut body_ui, |ui| show_grid(ui, view, enabled))
        .inner;

    let open = view.menu().zip(grid.menu_at);
    let Some((name, (vault_box, on))) = open.filter(|(_, (at, _))| body.intersects(*at)) else {
        return grid.click;
    };
    // A click on a button of the grid counts before "a click elsewhere".
    match box_menu::show(ui.ctx(), vault_box, on) {
        Some(Item::OpenFolder) => Some(Click::OpenFolder(name.to_owned())),
        Some(Item::Delete) => Some(Click::Delete(name.to_owned())),
        Some(Item::Dismiss) => grid.click.or(Some(Click::DismissMenu)),
        None => grid.click,
    }
}

#[derive(Default)]
struct Grid {
    click: Option<Click>,
    /// The box whose dropdown is open, and whether its vault is on.
    menu_at: Option<(Rect, bool)>,
}

fn show_grid(ui: &mut Ui, view: &ViewState, enabled: bool) -> Grid {
    ui.spacing_mut().item_spacing = vec2(0.0, 0.0);
    let mut grid = Grid::default();
    let width = (ui.max_rect().width() - 2.0 * MARGIN - GAP) / COLUMNS as f32;
    ui.add_space(FOOTER_MARGIN);

    let mut faces: Vec<(Face, bool)> = view
        .vaults()
        .iter()
        .map(|vault| {
            let face = Face {
                name: &vault.name,
                line: view.box_line(vault),
                on: is_on(vault),
            };
            (face, !view.is_busy(&vault.name))
        })
        .collect();
    let creating = view.creating().map(|form| form.vault_name());
    if let Some(name) = &creating {
        let face = Face {
            name,
            line: "CREATING".to_owned(),
            on: false,
        };
        faces.push((face, false));
    }

    for row in faces.chunks(COLUMNS) {
        let height = row
            .iter()
            .map(|(face, _)| vault_box::height(ui.painter(), face.name, width))
            .fold(0.0, f32::max);
        let (area, _) = ui.allocate_exact_size(vec2(ui.available_width(), height), Sense::hover());
        for (column, (face, idle)) in row.iter().enumerate() {
            let left = area.left() + MARGIN + column as f32 * (width + GAP);
            let rect = Rect::from_min_size(pos2(left, area.top()), vec2(width, height));
            let responses = vault_box::show(ui, rect, face, enabled && *idle, *idle);
            if responses.vault.gained_focus() {
                responses.vault.scroll_to_me(None);
            }
            if responses.vault.clicked() {
                grid.click = Some(Click::Vault(face.name.to_owned()));
            }
            if responses.menu.clicked() {
                grid.click = Some(Click::Menu(face.name.to_owned()));
            }
            if view.menu() == Some(face.name) {
                grid.menu_at = Some((rect, face.on));
            }
        }
        ui.add_space(GAP);
    }
    grid
}
