//! The dialog, the title bar, page titles and info rows.

use eframe::egui::{Id, StrokeKind, Ui, UiBuilder, vec2};
use vvault::ui::theme::{self, Tone};
use vvault::ui::{
    Alert, Caption, Dialog, DialogEvent, Icon, IconButton, InfoRow, PageTitle, StepBar, TextField,
    TitleBar, TitleBarEvent, forget_input, sizes,
};

use crate::side_by_side;

/// The height of the small screen that holds the title bar and the dialog.
const SCREEN_HEIGHT: f32 = 500.0;
const STEPS: usize = 3;

pub struct Screens {
    step: usize,
    name: String,
    error: Option<&'static str>,
    last_event: &'static str,
}

impl Default for Screens {
    fn default() -> Self {
        Self {
            step: 1,
            name: String::new(),
            error: Some("Enter a name."),
            last_event: "Nothing happened yet",
        }
    }
}

impl Screens {
    pub fn show(&mut self, ui: &mut Ui) {
        side_by_side(
            ui,
            |ui| self.screen(ui),
            |ui| {
                page_titles(ui);
                info_rows(ui);
            },
        );
    }

    /// A small window: the title bar, and below it a dialog with a strip.
    fn screen(&mut self, ui: &mut Ui) {
        ui.add(Caption::new("Title bar and dialog"));
        ui.add(Caption::new(self.last_event));
        let size = vec2(ui.available_width(), SCREEN_HEIGHT);
        let screen = ui.allocate_space(size).1;
        ui.painter()
            .rect_stroke(screen, 0.0, theme::ink_line(), StrokeKind::Inside);
        ui.scope_builder(UiBuilder::new().max_rect(screen), |ui| {
            self.title_bar(ui);
            self.dialog(ui);
        });
    }

    fn title_bar(&mut self, ui: &mut Ui) {
        let close = IconButton::new(Icon::Close, "Close window").tone(Tone::Danger);
        let event = TitleBar::new()
            .leading(
                "Picked: folder",
                IconButton::new(Icon::Folder, "Open a file"),
            )
            .button("Picked: about", IconButton::new(Icon::Info, "About"))
            .button(
                "Picked: minimize",
                IconButton::new(Icon::Minimize, "Minimize window"),
            )
            .button("Picked: close", close)
            .show(ui);
        match event {
            Some(TitleBarEvent::Picked(picked)) => self.last_event = picked,
            Some(TitleBarEvent::DragStarted) => self.last_event = "Drag started",
            None => {}
        }
    }

    fn dialog(&mut self, ui: &mut Ui) {
        let back = if self.step == 1 { "Cancel" } else { "Back" };
        let action = if self.step == STEPS { "Create" } else { "Next" };
        let id = Id::unique("gallery-dialog-name");
        let event = Dialog::new("New item", back, action)
            .strip(StepBar::new(self.step, STEPS))
            .show(ui, |ui| {
                let field = ui.add(TextField::new("Item name", &mut self.name).id(id));
                if field.changed() {
                    self.error = None;
                }
                ui.add_space(sizes::FIELD_GAP);
                Dialog::error(ui, self.error);
                ui.add(Alert::new("Items are removed after 30 days."));
                // A dialog that is always open must not take the focus: an app returns its first field here.
                None
            });
        match event {
            Some(DialogEvent::Confirmed) if self.name.is_empty() => {
                self.error = Some("Enter a name.");
                self.last_event = "Confirmed, refused";
            }
            Some(DialogEvent::Confirmed) => {
                self.step = self.step % STEPS + 1;
                self.last_event = "Confirmed";
            }
            Some(DialogEvent::Dismissed) => {
                self.step = (self.step - 1).max(1);
                self.name.clear();
                forget_input(ui.ctx(), id);
                self.last_event = "Dismissed";
            }
            None => {}
        }
    }
}

fn page_titles(ui: &mut Ui) {
    ui.add(Caption::new("Page titles"));
    ui.add(PageTitle::new("3 items").status("All saved", Tone::Normal));
    ui.add(PageTitle::new("1 problem").status("The last change was not saved", Tone::Danger));
    ui.add(PageTitle::large("About"));
    ui.add(PageTitle::new("A title that is long enough to wrap"));
    ui.add_space(sizes::FIELD_GAP);
}

fn info_rows(ui: &mut Ui) {
    ui.add(Caption::new("Info rows"));
    ui.scope(|ui| {
        ui.spacing_mut().item_spacing = vec2(0.0, 0.0);
        ui.add(InfoRow::new("Version", "1.0.0").first(true));
        ui.add(InfoRow::new("Items", "3"));
        ui.add(InfoRow::new(
            "Location",
            "A value too long to stand beside its label",
        ));
    });
}
