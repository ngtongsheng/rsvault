//! "Size": a whole number and the switch for its unit, side by side.

use eframe::egui::{Direction, Layout, Rect, Ui, UiBuilder, pos2};
use rsvault::ui::{NumberField, Segmented, sizes};

use crate::create_form::{CreateForm, SizeUnit};
use crate::dialog;

const SWITCH_WIDTH: f32 = 168.0;

pub fn show(ui: &mut Ui, form: &mut CreateForm) {
    let row = ui.available_rect_before_wrap();
    let switch_left = row.right() - SWITCH_WIDTH;
    let mut left = row;
    left.max.x = switch_left - sizes::PART_GAP;
    let mut number = ui.new_child(UiBuilder::new().max_rect(left));
    number.add(NumberField::new("Size", &mut form.size).id(dialog::input_id("size")));

    // The switch is level with the input box, which ends the number field, not with its label.
    let bottom = number.min_rect().bottom();
    let area = Rect::from_min_max(
        pos2(switch_left, bottom - sizes::FIELD_HEIGHT),
        pos2(row.right(), bottom),
    );
    // A centered and justified layout makes the switch fill the rect, as `Ui::place` does for a widget.
    let layout = Layout::centered_and_justified(Direction::TopDown);
    let mut switch = ui.new_child(UiBuilder::new().max_rect(area).layout(layout));
    let units = Segmented::new("Size unit", form.unit)
        .option(SizeUnit::Mb, "MB")
        .option(SizeUnit::Gb, "GB")
        .option(SizeUnit::Tb, "TB");
    if let Some(picked) = units.show(&mut switch) {
        form.unit = picked;
        form.error = None;
    }
    ui.advance_cursor_after_rect(Rect::from_min_max(row.min, area.max));
}
