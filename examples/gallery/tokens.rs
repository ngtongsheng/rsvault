//! Colours, text styles and measures.

use eframe::egui::{Color32, Rect, StrokeKind, Ui, pos2, vec2};
use rsvault::ui::{Caption, sizes, theme};

use crate::side_by_side;

const SWATCH_HEIGHT: f32 = 34.0;
const MEASURE_HEIGHT: f32 = 20.0;
/// Where the bar of a measure starts, after its name.
const BAR_LEFT: f32 = 160.0;

pub fn show(ui: &mut Ui) {
    side_by_side(
        ui,
        |ui| {
            colors(ui);
            ui.add_space(sizes::FIELD_GAP);
            text_styles(ui);
        },
        measures,
    );
}

fn colors(ui: &mut Ui) {
    ui.add(Caption::new("Colours"));
    let colors = [
        ("White", theme::WHITE),
        ("Black", theme::BLACK),
        ("Ink", theme::INK),
        ("Muted", theme::MUTED),
        ("Red", theme::RED),
    ];
    let height = SWATCH_HEIGHT + 2.0 * sizes::PART_GAP + 24.0;
    let area = ui.allocate_space(vec2(ui.available_width(), height)).1;
    let width = (area.width() - 4.0 * sizes::PART_GAP) / colors.len() as f32;
    for (index, (name, color)) in colors.into_iter().enumerate() {
        let min = area.min + vec2(index as f32 * (width + sizes::PART_GAP), 0.0);
        let swatch = Rect::from_min_size(min, vec2(width, SWATCH_HEIGHT));
        ui.painter()
            .rect(swatch, 0.0, color, theme::ink_line(), StrokeKind::Inside);
        let below = swatch.left_bottom() + vec2(0.0, sizes::PART_GAP);
        let hex = theme::LABEL.paint(ui.painter(), below, name, theme::BLACK, width);
        let value = hex_of(color);
        theme::LABEL.paint(ui.painter(), pos2(min.x, hex), &value, theme::MUTED, width);
    }
}

fn hex_of(color: Color32) -> String {
    format!("#{:02X}{:02X}{:02X}", color.r(), color.g(), color.b())
}

fn text_styles(ui: &mut Ui) {
    ui.add(Caption::new("Text styles"));
    let styles = [
        ("Display", theme::DISPLAY),
        ("Headline", theme::HEADLINE),
        ("Dialog title", theme::DIALOG_TITLE),
        ("Subtitle", theme::SUBTITLE),
        ("Tile title", theme::TILE_TITLE),
        ("Lead", theme::LEAD),
        ("Input", theme::INPUT),
        ("Status", theme::STATUS),
        ("Button", theme::BUTTON),
        ("Dialog body", theme::DIALOG_BODY),
        ("Error", theme::ERROR),
        ("Row", theme::ROW),
        ("Tile line", theme::TILE_LINE),
        ("Label", theme::LABEL),
    ];
    for (name, style) in styles {
        let size = style.font().size;
        let text = format!("{name} {size}");
        let width = ui.available_width();
        let galley = style.layout_line(ui.painter(), &text, theme::BLACK, width);
        let rect = ui.allocate_space(vec2(width, galley.size().y)).1;
        ui.painter().galley(rect.min, galley, theme::BLACK);
    }
}

fn measures(ui: &mut Ui) {
    ui.add(Caption::new("Measures, in points"));
    let measures = [
        ("Line", sizes::LINE),
        ("Strong line", sizes::STRONG_LINE),
        ("Raised border", sizes::RAISED_BORDER),
        ("Option gap", sizes::OPTION_GAP),
        ("Label gap", sizes::LABEL_GAP),
        ("Part gap", sizes::PART_GAP),
        ("Field padding", sizes::FIELD_PADDING),
        ("Control gap", sizes::CONTROL_GAP),
        ("Action margin", sizes::ACTION_MARGIN),
        ("Field gap", sizes::FIELD_GAP),
        ("Page top", sizes::PAGE_TOP),
        ("Edge margin", sizes::EDGE_MARGIN),
        ("Option height", sizes::OPTION_HEIGHT),
        ("Switch height", sizes::SWITCH_HEIGHT),
        ("Field height", sizes::FIELD_HEIGHT),
        ("Title bar height", sizes::TITLE_BAR_HEIGHT),
        ("Info row height", sizes::INFO_ROW_HEIGHT),
        ("Action height", sizes::ACTION_HEIGHT),
        ("Menu item height", sizes::MENU_ITEM_HEIGHT),
        ("Menu width", sizes::MENU_WIDTH),
        ("Icon button width", sizes::ICON_BUTTON.x),
    ];
    for (name, value) in measures {
        let rect = ui
            .allocate_space(vec2(ui.available_width(), MEASURE_HEIGHT))
            .1;
        let text = format!("{name} {value}");
        theme::LABEL.paint(ui.painter(), rect.min, &text, theme::BLACK, BAR_LEFT);
        let bar = Rect::from_min_size(rect.min + vec2(BAR_LEFT, 0.0), vec2(value, 12.0));
        ui.painter().rect_filled(bar, 0.0, theme::INK);
    }
}
