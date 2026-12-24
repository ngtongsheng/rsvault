//! Headline, status line, the grid of vault boxes and the dropdown of one of them.

use eframe::egui::{Context, Id, Rect, ScrollArea, Sense, Ui, UiBuilder, Vec2, pos2, vec2};
use rsvault::ui::theme::Tone;
use rsvault::ui::{Button, Menu, MenuEvent, PageTitle, sizes};

use crate::state::{ViewState, is_on};
use crate::vault_box;
use crate::vault_box::Face;

const COLUMNS: usize = 2;
/// From the top right corner of a box to that of its menu.
const MENU_OFFSET: Vec2 = vec2(-7.0, 33.0);

pub enum Click {
    Vault(String),
    /// The `···` button.
    Menu(String),
    DismissMenu,
    OpenFolder(String),
    Delete(String),
    NewVault,
}

/// Where the text of a screen goes: below the title bar, inside the side margins.
pub fn content_rect(window: Rect) -> Rect {
    Rect::from_min_max(
        window.min
            + vec2(
                sizes::EDGE_MARGIN,
                sizes::TITLE_BAR_HEIGHT + sizes::PAGE_TOP,
            ),
        window.max - vec2(sizes::EDGE_MARGIN, 0.0),
    )
}

/// The main button at the bottom of a screen.
pub fn action_rect(window: Rect) -> Rect {
    Rect::from_min_max(
        pos2(
            window.left() + sizes::EDGE_MARGIN,
            window.bottom() - sizes::ACTION_MARGIN - sizes::ACTION_HEIGHT,
        ),
        window.max - vec2(sizes::EDGE_MARGIN, sizes::ACTION_MARGIN),
    )
}

/// The screen ignores input while a dialog covers it.
pub fn show(ui: &mut Ui, view: &ViewState) -> Option<Click> {
    let enabled = !view.has_dialog();
    let window = ui.max_rect();
    let headline = view.headline();
    let note = view.status_line();
    let tone = if note.is_error {
        Tone::Danger
    } else {
        Tone::Normal
    };
    let title = ui
        .scope_builder(UiBuilder::new().max_rect(content_rect(window)), |ui| {
            ui.add(PageTitle::new(&headline).status(&note.text, tone))
        })
        .inner;

    let new_vault = action_rect(window);
    let new_vault_clicked = ui
        .place(new_vault, |ui: &mut Ui| {
            ui.add_enabled(enabled, Button::black("+ New vault"))
        })
        .clicked();

    let body = Rect::from_min_max(
        pos2(window.left(), title.rect.bottom() + sizes::ACTION_MARGIN),
        pos2(window.right(), new_vault.top() - sizes::ACTION_MARGIN),
    );
    let click = show_vaults(ui, body, view, enabled);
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
    match show_menu(ui.ctx(), vault_box, on) {
        Some(MenuEvent::Picked(Item::OpenFolder)) => Some(Click::OpenFolder(name.to_owned())),
        Some(MenuEvent::Picked(Item::Delete)) => Some(Click::Delete(name.to_owned())),
        Some(MenuEvent::Dismissed) => grid.click.or(Some(Click::DismissMenu)),
        None => grid.click,
    }
}

#[derive(Clone, Copy)]
enum Item {
    OpenFolder,
    Delete,
}

/// The `···` menu of a vault's box. Only a vault that is on has a folder to open.
fn show_menu(ctx: &Context, vault_box: Rect, on: bool) -> Option<MenuEvent<Item>> {
    let mut menu = Menu::new(Id::unique("box-menu"));
    if on {
        menu = menu.item(Item::OpenFolder, "Open folder", Tone::Normal);
    }
    menu.item(Item::Delete, "Delete", Tone::Danger)
        .show(ctx, vault_box.right_top() + MENU_OFFSET)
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
    let width =
        (ui.max_rect().width() - 2.0 * sizes::EDGE_MARGIN - sizes::CONTROL_GAP) / COLUMNS as f32;
    ui.add_space(sizes::ACTION_MARGIN);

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
            .map(|(face, _)| vault_box::height(ui.painter(), face, width))
            .fold(0.0, f32::max);
        let (area, _) = ui.allocate_exact_size(vec2(ui.available_width(), height), Sense::hover());
        for (column, (face, idle)) in row.iter().enumerate() {
            let left =
                area.left() + sizes::EDGE_MARGIN + column as f32 * (width + sizes::CONTROL_GAP);
            let rect = Rect::from_min_size(pos2(left, area.top()), vec2(width, height));
            let responses = vault_box::show(ui, rect, face, enabled && *idle, *idle);
            if responses.vault.gained_focus() {
                responses.vault.scroll_to_me(None);
            }
            if responses.vault.clicked() {
                grid.click = Some(Click::Vault(face.name.to_owned()));
            }
            if responses.menu.is_some_and(|menu| menu.clicked()) {
                grid.click = Some(Click::Menu(face.name.to_owned()));
            }
            if view.menu() == Some(face.name) {
                grid.menu_at = Some((rect, face.on));
            }
        }
        ui.add_space(sizes::CONTROL_GAP);
    }
    grid
}
