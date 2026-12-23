//! One vault in the grid: a red box when on, a white one when off.

use eframe::egui::{
    Align2, Color32, Id, Painter, Pos2, Rect, Response, Stroke, StrokeKind, Ui, vec2,
};

use crate::{theme, widgets};

const MIN_HEIGHT: f32 = 128.0;
const PADDING: f32 = 14.0;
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
    pub menu: Response,
}

pub fn height(painter: &Painter, name: &str, width: f32) -> f32 {
    let name = theme::BOX_NAME.layout(painter, name, theme::BLACK, width - 2.0 * PADDING);
    let text = name.size().y + LINE_GAP + 15.0;
    (MENU_HEIGHT + text + PADDING).max(MIN_HEIGHT)
}

/// Draws the box in `rect`. `menu` shows the `···` button, which a vault still being created has not.
pub fn show(ui: &Ui, rect: Rect, face: &Face, enabled: bool, menu: bool) -> Responses {
    let (fill, text, line, hover) = if face.on {
        (theme::RED, theme::WHITE, theme::RED, theme::WHITE)
    } else {
        (theme::WHITE, theme::BLACK, theme::INK, theme::RED)
    };
    let id = Id::unique(("vault", face.name));
    let action = if face.on { "Turn off" } else { "Turn on" };
    let label = format!("{action} {}, {}", face.name, face.line);
    let response = widgets::click_area(ui, rect, id, &label, enabled);

    let painter = ui.painter();
    painter.rect(rect, 0.0, fill, Stroke::new(1.0, line), StrokeKind::Inside);
    if enabled && response.hovered() {
        painter.rect_stroke(
            rect.shrink(1.0),
            0.0,
            Stroke::new(1.0, hover),
            StrokeKind::Inside,
        );
    }
    widgets::focus_ring(painter, rect, &response, theme::BLACK);

    let inner = rect.shrink(PADDING);
    let state = theme::BOX_LINE.layout(painter, &face.line, text, inner.width());
    let name = theme::BOX_NAME.layout(painter, face.name, text, inner.width());
    let state_top = inner.bottom() - state.size().y;
    let name_top = state_top - LINE_GAP - name.size().y;
    painter.galley(Pos2::new(inner.left(), name_top), name, text);
    painter.galley(Pos2::new(inner.left(), state_top), state, text);

    let button =
        Align2::RIGHT_TOP.anchor_size(rect.right_top() + vec2(-4.0, 4.0), vec2(32.0, 28.0));
    let menu = show_menu_button(ui, button, id, face.name, text, enabled && menu);
    Responses {
        vault: response,
        menu,
    }
}

fn show_menu_button(
    ui: &Ui,
    rect: Rect,
    id: Id,
    name: &str,
    color: Color32,
    enabled: bool,
) -> Response {
    let label = format!("Details of {name}");
    let response = widgets::click_area(ui, rect, id.with("menu"), &label, enabled);
    if enabled {
        for offset in [-5.0, 0.0, 5.0] {
            ui.painter()
                .circle_filled(rect.center() + vec2(offset, 0.0), 1.5, color);
        }
        widgets::focus_ring(ui.painter(), rect.shrink(4.0), &response, color);
    }
    response
}
