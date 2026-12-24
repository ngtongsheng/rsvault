//! "Show as": a folder, with the place it goes, or a drive letter.

use eframe::egui::Ui;
use rsvault::ui::{Caption, ErrorText, OptionGrid, PathField, Segmented, sizes};

use crate::create_form::{CreateForm, NO_FREE_LETTER, ShowAs};

const COLUMNS: usize = 7;

/// Returns true when the user asks for the folder picker.
pub fn show(ui: &mut Ui, form: &mut CreateForm) -> bool {
    ui.add(Caption::new("Show as"));
    ui.add_space(sizes::LABEL_GAP);
    let switch = Segmented::new("Show as", form.show_as)
        .option(ShowAs::Folder, "Folder")
        .option(ShowAs::Drive, "Drive");
    if let Some(picked) = switch.show(ui) {
        form.show_as = picked;
        form.error = None;
    }
    ui.add_space(sizes::PART_GAP);
    match form.show_as {
        ShowAs::Folder => ui
            .add(PathField::new("Choose folder", &form.folder))
            .clicked(),
        ShowAs::Drive => {
            show_drive(ui, form);
            false
        }
    }
}

fn show_drive(ui: &mut Ui, form: &mut CreateForm) {
    if form.free_letters.is_empty() {
        ui.add(ErrorText::new(NO_FREE_LETTER));
        return;
    }
    let empty = OptionGrid::new("Drive letter", COLUMNS, form.letter);
    let grid = form.free_letters.iter().fold(empty, |grid, &letter| {
        grid.option(letter, letter.to_string())
    });
    if let Some(picked) = grid.show(ui) {
        form.letter = Some(picked);
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use eframe::egui::Context;
    use eframe::egui::accesskit::Role;
    use rsvault::ui::theme;

    use super::*;

    #[test]
    fn says_so_when_no_drive_letter_is_free() {
        let ctx = Context::default();
        theme::install(&ctx);
        ctx.enable_accesskit();
        let mut form = CreateForm::new(PathBuf::from(r"C:\vaults"), vec![]);
        form.show_as = ShowAs::Drive;
        let mut output = ctx.run_ui(Default::default(), |ui| {
            show(ui, &mut form);
        });
        let update = output.platform_output.accesskit_update.take();
        output.drop_without_applying_deltas();
        let told = update.expect("accessibility tree").nodes;
        assert!(told.iter().any(|(_, node)| {
            node.role() == Role::Alert && node.label() == Some(NO_FREE_LETTER)
        }));
    }
}
