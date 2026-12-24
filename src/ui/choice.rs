//! What the choice components share: a named group of radio buttons drawn as cells.

use eframe::egui::accesskit::Role;
use eframe::egui::{CursorIcon, Id, Rect, Response, Sense, Ui, UiBuilder, Vec2, WidgetInfo};

use super::Button;
use super::interaction::allocate;

/// Takes the space of a choice and names it for screen readers. `add` gets the group, its area and the id its cells
/// start from.
pub(super) fn group<R>(
    ui: &mut Ui,
    label: &str,
    size: Vec2,
    add: impl FnOnce(&Ui, Rect, Id) -> R,
) -> R {
    let id = ui.scope_id().with(label);
    let rect = allocate(ui, size);
    let group = ui.new_child(UiBuilder::new().id_salt(label).max_rect(rect));
    group
        .ctx()
        .accesskit_node_builder(group.unique_id(), |node| {
            node.set_role(Role::RadioGroup);
            node.set_label(label);
        });
    add(&group, rect, id)
}

/// One option: black when selected, else outlined. Only what is inside `shown` is painted.
pub(super) fn cell(
    ui: &Ui,
    rect: Rect,
    shown: Rect,
    id: Id,
    label: &str,
    selected: bool,
) -> Response {
    let response = ui.interact(rect, id, Sense::click());
    response
        .widget_info(|| WidgetInfo::selected(Role::RadioButton, ui.is_enabled(), selected, label));
    let response = response.on_hover_cursor(CursorIcon::PointingHand);
    let button = if selected {
        Button::black(label)
    } else {
        Button::outlined(label)
    };
    button.paint(&ui.painter().with_clip_rect(shown), rect, &response);
    response
}

#[cfg(test)]
mod tests {
    use eframe::egui::accesskit::Toggled;
    use eframe::egui::{Context, Event, Key, Modifiers, RawInput};

    use super::*;
    use crate::ui::{OptionGrid, Segmented, theme};

    /// Runs one frame per key press and returns what was picked and the radio buttons that screen readers got.
    fn pressed(
        keys: &[Key],
        mut show: impl FnMut(&mut Ui) -> Option<u8>,
    ) -> (Option<u8>, Vec<(String, Toggled)>) {
        let ctx = Context::default();
        theme::install(&ctx);
        ctx.enable_accesskit();
        let mut picked = None;
        let mut radios = Vec::new();
        for key in [None].into_iter().chain(keys.iter().map(Some)) {
            let events = key.map(|&key| Event::Key {
                key,
                physical_key: None,
                pressed: true,
                repeat: false,
                modifiers: Modifiers::NONE,
            });
            let input = RawInput {
                events: events.into_iter().collect(),
                ..Default::default()
            };
            let mut output = ctx.run_ui(input, |ui| picked = picked.or(show(ui)));
            let update = output.platform_output.accesskit_update.take();
            output.drop_without_applying_deltas();
            radios = update
                .into_iter()
                .flat_map(|update| update.nodes)
                .filter(|(_, node)| node.role() == Role::RadioButton)
                .filter_map(|(_, node)| Some((node.label()?.to_owned(), node.toggled()?)))
                .collect();
        }
        radios.sort_by(|a, b| a.0.cmp(&b.0));
        (picked, radios)
    }

    fn radios() -> Vec<(String, Toggled)> {
        vec![
            ("A".to_owned(), Toggled::True),
            ("B".to_owned(), Toggled::False),
        ]
    }

    #[test]
    fn a_switch_reports_its_selection_and_takes_keys() {
        let (picked, told) = pressed(&[Key::Tab, Key::Tab, Key::Space], |ui| {
            let switch = Segmented::new("Letters", 1).option(1, "A").option(2, "B");
            switch.show(ui)
        });
        assert_eq!(picked, Some(2));
        assert_eq!(told, radios());
    }

    #[test]
    fn a_grid_reports_its_selection_and_takes_keys() {
        let (picked, told) = pressed(&[Key::Tab, Key::Tab, Key::Enter], |ui| {
            let grid = OptionGrid::new("Letters", 1, Some(1));
            grid.option(1, "A").option(2, "B").show(ui)
        });
        assert_eq!(picked, Some(2));
        assert_eq!(told, radios());
    }
}
