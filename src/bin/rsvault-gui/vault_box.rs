//! One vault in the grid: a red box when on, a white one when off.

use eframe::egui::accesskit::Role;
use eframe::egui::{Align2, Id, Painter, Pos2, Rect, Response, Stroke, StrokeKind, Ui, vec2};
use rsvault::ui::{Icon, IconButton, click_area, focus_ring, sizes, theme};

const MIN_HEIGHT: f32 = 130.0;
/// From the outside of the box to its text.
const PADDING: f32 = 15.0;
/// From the top right corner of the box to the `···` button.
const MENU_INSET: f32 = 5.0;
const LINE_GAP: f32 = 4.0;
/// Space kept free above the name for the `···` button.
const MENU_HEIGHT: f32 = 32.0;

pub struct Face<'a> {
    pub name: &'a str,
    /// The second line: state, drive and size.
    pub line: String,
    pub on: bool,
}

pub struct Responses {
    /// The click on the vault itself.
    pub vault: Response,
    /// The `···` button, when there is one.
    pub menu: Option<Response>,
}

pub fn height(painter: &Painter, face: &Face, width: f32) -> f32 {
    let inner = width - 2.0 * PADDING;
    let name = theme::TILE_TITLE.layout(painter, face.name, theme::BLACK, inner);
    let line = theme::TILE_LINE.layout(painter, &face.line, theme::BLACK, inner);
    let text = name.size().y + LINE_GAP + line.size().y;
    (MENU_HEIGHT + text + PADDING).max(MIN_HEIGHT)
}

/// Draws the box in `rect`. `menu` shows the `···` button, which a vault still being created has not.
pub fn show(ui: &mut Ui, rect: Rect, face: &Face, enabled: bool, menu: bool) -> Responses {
    let (fill, text, line, hover) = if face.on {
        (theme::RED, theme::WHITE, theme::RED, theme::WHITE)
    } else {
        (theme::WHITE, theme::BLACK, theme::INK, theme::RED)
    };
    let id = Id::unique(("vault", face.name));
    let action = if face.on { "Turn off" } else { "Turn on" };
    let label = format!("{action} {}, {}", face.name, face.line);
    // Only the click is disabled: a busy box keeps its colours.
    let response = ui.add_enabled(enabled, |ui: &mut Ui| {
        click_area(ui, rect, id, Role::Button, &label)
    });

    let painter = ui.painter();
    painter.rect(
        rect,
        0.0,
        fill,
        Stroke::new(sizes::LINE, line),
        StrokeKind::Inside,
    );
    if response.hovered() {
        painter.rect_stroke(
            rect.shrink(sizes::LINE),
            0.0,
            Stroke::new(sizes::STRONG_LINE - sizes::LINE, hover),
            StrokeKind::Inside,
        );
    }
    focus_ring(painter, rect, &response, theme::BLACK);

    let inner = rect.shrink(PADDING);
    let state = theme::TILE_LINE.layout(painter, &face.line, text, inner.width());
    let name = theme::TILE_TITLE.layout(painter, face.name, text, inner.width());
    let state_top = inner.bottom() - state.size().y;
    let name_top = state_top - LINE_GAP - name.size().y;
    painter.galley(Pos2::new(inner.left(), name_top), name, text);
    painter.galley(Pos2::new(inner.left(), state_top), state, text);

    let menu = (enabled && menu).then(|| {
        let corner = rect.right_top() + vec2(-MENU_INSET, MENU_INSET);
        let button = Align2::RIGHT_TOP.anchor_size(corner, vec2(32.0, 28.0));
        let label = format!("Details of {}", face.name);
        ui.place(button, IconButton::new(Icon::More, &label).tint(text))
    });
    Responses {
        vault: response,
        menu,
    }
}
