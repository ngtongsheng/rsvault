//! "Show as": a folder, with the place it goes, or a drive letter.

use eframe::egui::Ui;
use vvault::ui::{Caption, ErrorText, OptionGrid, PathField, Segmented, sizes};

use crate::create_form::{CreateForm, NO_FREE_LETTER, OpensOn, ShowAs};

const COLUMNS: usize = 7;

/// Returns true when the user asks for the folder picker.
pub fn show(ui: &mut Ui, form: &mut CreateForm) -> bool {
    if form.mac {
        ui.add(Caption::new("Folder"));
        ui.add_space(sizes::LABEL_GAP);
        return show_folder(ui, form);
    }
    let browse = show_place(ui, form);
    ui.add_space(sizes::PART_GAP);
    show_opens_on(ui, form);
    browse
}

fn show_folder(ui: &mut Ui, form: &CreateForm) -> bool {
    ui.add(PathField::new("Choose folder", &form.folder))
        .clicked()
}

/// A folder or a drive letter. Returns true when the user asks for the folder picker.
fn show_place(ui: &mut Ui, form: &mut CreateForm) -> bool {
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
        ShowAs::Folder => show_folder(ui, form),
        ShowAs::Drive => {
            show_drive(ui, form);
            false
        }
    }
}

fn show_opens_on(ui: &mut Ui, form: &mut CreateForm) {
    ui.add(Caption::new("Opens on"));
    ui.add_space(sizes::LABEL_GAP);
    let switch = Segmented::new("Opens on", form.opens_on)
        .option(OpensOn::Windows, "Windows only")
        .option(OpensOn::WindowsAndMac, "Windows and Mac");
    if let Some(picked) = switch.show(ui) {
        form.opens_on = picked;
        form.error = None;
    }
    ui.add_space(sizes::LABEL_GAP);
    ui.add(Caption::new(
        "For Mac too: a crash can damage files more easily",
    ));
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
    use vvault::ui::theme;

    use super::*;

    #[test]
    fn says_so_when_no_drive_letter_is_free() {
        let ctx = Context::default();
        theme::install(&ctx);
        ctx.enable_accesskit();
        let mut form = CreateForm::new(PathBuf::from(r"C:\vaults"), vec![]);
        form.mac = false;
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
