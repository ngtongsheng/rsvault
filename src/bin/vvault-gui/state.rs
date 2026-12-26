//! What the window shows and how clicks and finished work change it. Knows nothing about drawing.

use std::collections::BTreeMap;
use std::path::PathBuf;

use vvault::Error;
use vvault::ops::{State, VaultStatus};
use vvault::ui::Password;
use vvault::vault::VaultKind;

use crate::ON_A_MAC;
use crate::create_form::CreateForm;
use crate::worker::{Action, Command, Event};

const FILE_MANAGER: &str = if ON_A_MAC { "Finder" } else { "Explorer" };

#[derive(Default)]
enum List {
    #[default]
    Loading,
    Loaded(Vec<VaultStatus>),
    Failed(String),
}

/// A dialog that asks to go ahead with one vault.
pub struct Prompt {
    /// [`Action::TurnOn`] or [`Action::Delete`].
    pub action: Action,
    pub vault: String,
    /// `None` when there is no file left to check a password against.
    pub password: Option<Password>,
    pub error: Option<String>,
}

/// What lies on top of the box grid.
pub enum Overlay {
    Prompt(Prompt),
    Create(CreateForm),
    About,
}

/// One line of feedback under the headline.
#[derive(Debug, PartialEq, Eq)]
pub struct Note {
    pub text: String,
    pub is_error: bool,
}

impl Note {
    fn plain(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            is_error: false,
        }
    }

    fn error(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            is_error: true,
        }
    }
}

#[derive(Default)]
pub struct ViewState {
    list: List,
    /// Vaults being worked on; clicks on them are ignored.
    busy: BTreeMap<String, Action>,
    overlay: Option<Overlay>,
    /// The vault whose `···` dropdown is open.
    menu: Option<String>,
    /// The form of the vault being created, kept to return to when that fails.
    creating: Option<CreateForm>,
    note: Option<Note>,
}

impl ViewState {
    pub fn vaults(&self) -> &[VaultStatus] {
        match &self.list {
            List::Loaded(vaults) => vaults,
            List::Loading | List::Failed(_) => &[],
        }
    }

    pub fn overlay(&self) -> Option<&Overlay> {
        self.overlay.as_ref()
    }

    pub fn overlay_mut(&mut self) -> Option<&mut Overlay> {
        self.overlay.as_mut()
    }

    pub fn has_dialog(&self) -> bool {
        matches!(self.overlay, Some(Overlay::Prompt(_) | Overlay::Create(_)))
    }

    pub fn menu(&self) -> Option<&str> {
        self.menu.as_deref()
    }

    /// The vault being created; it is not in the list yet.
    pub fn creating(&self) -> Option<&CreateForm> {
        self.creating.as_ref()
    }

    pub fn headline(&self) -> String {
        let vaults = match &self.list {
            List::Loading => return String::new(),
            List::Failed(_) => return "LIST UNREADABLE".to_owned(),
            List::Loaded(vaults) => vaults,
        };
        if vaults.is_empty() {
            // The first vault has its box before it is in the list.
            return match self.creating {
                Some(_) => "ALL LOCKED",
                None => "NO VAULTS",
            }
            .to_owned();
        }
        if self.unknown_reason().is_some() {
            return "STATE UNKNOWN".to_owned();
        }
        match vaults.iter().filter(|vault| is_on(vault)).count() {
            0 => "ALL LOCKED".to_owned(),
            on => format!("{on} OPEN"),
        }
    }

    pub fn status_line(&self) -> Note {
        if let Some(note) = &self.note {
            return Note {
                text: note.text.clone(),
                is_error: note.is_error,
            };
        }
        if let Some(form) = &self.creating {
            let name = form.vault_name();
            return Note::plain(format!("Creating {name}. This can take a while."));
        }
        if let Some(reason) = self.unknown_reason() {
            return Note::error(reason);
        }
        match &self.list {
            List::Loading => Note::plain(""),
            List::Failed(why) => Note::error(why),
            List::Loaded(vaults) if vaults.len() == 1 => Note::plain("1 vault"),
            List::Loaded(vaults) => Note::plain(format!("{} vaults", vaults.len())),
        }
    }

    /// The second line of a vault's box.
    pub fn box_line(&self, vault: &VaultStatus) -> String {
        match self.busy.get(&vault.name) {
            Some(Action::TurnOn) => return "TURNING ON".to_owned(),
            Some(Action::TurnOff) => return "TURNING OFF".to_owned(),
            Some(Action::Delete) => return "DELETING".to_owned(),
            Some(Action::Create) | None => {}
        }
        if vault.file_missing {
            return "FILE MISSING".to_owned();
        }
        if !opens_here(vault) {
            let size = vault.size_bytes.map(format_size);
            return ["WINDOWS ONLY".to_owned()]
                .into_iter()
                .chain(size)
                .collect::<Vec<_>>()
                .join(" · ");
        }
        let mut parts = vec![match vault.state {
            State::On { .. } => "ON".to_owned(),
            State::Off => "LOCKED".to_owned(),
            State::Unknown(_) => "UNKNOWN".to_owned(),
        }];
        if is_on(vault) {
            parts.extend(vault.drive.map(|letter| format!("{letter}:")));
        }
        parts.extend(vault.size_bytes.map(format_size));
        parts.join(" · ")
    }

    pub fn is_busy(&self, name: &str) -> bool {
        self.busy.contains_key(name)
    }

    /// An off vault asks for its password; an on vault turns off. With a dropdown open the click only closes it.
    pub fn click_box(&mut self, name: &str) -> Option<Command> {
        if self.menu.take().is_some() || self.overlay.is_some() || self.is_busy(name) {
            return None;
        }
        let vault = self.vaults().iter().find(|vault| vault.name == name)?;
        let file_missing = vault.file_missing;
        if !opens_here(vault) {
            self.refuse_here(name);
            return None;
        }
        match vault.state {
            State::On { .. } => {
                self.note = None;
                self.busy.insert(name.to_owned(), Action::TurnOff);
                Some(Command::TurnOff {
                    name: name.to_owned(),
                })
            }
            State::Off if file_missing => {
                self.note = Some(Note::error(format!("{name}: the vault file is missing")));
                None
            }
            State::Off => {
                self.note = None;
                self.open_prompt(Action::TurnOn, name.to_owned(), None);
                None
            }
            State::Unknown(_) => {
                self.note = None;
                Some(Command::Refresh)
            }
        }
    }

    pub fn toggle_menu(&mut self, name: &str) {
        let was_open = self.menu.take().is_some_and(|open| open == name);
        if !was_open && !self.is_busy(name) {
            self.menu = Some(name.to_owned());
        }
    }

    pub fn close_menu(&mut self) {
        self.menu = None;
    }

    pub fn open_delete(&mut self, name: &str) {
        self.menu = None;
        self.note = None;
        if self
            .vaults()
            .iter()
            .any(|vault| vault.name == name && !opens_here(vault))
        {
            self.refuse_here(name);
            return;
        }
        self.open_prompt(Action::Delete, name.to_owned(), None);
    }

    /// Said instead of asking for a password that could not open anything here.
    fn refuse_here(&mut self, name: &str) {
        self.note = Some(Note::error(format!("{name} opens only on Windows")));
    }

    /// What came of adding a vault file: its name, or why not.
    pub fn added(&mut self, result: Result<String, Error>) {
        self.menu = None;
        self.note = Some(match result {
            Ok(name) => Note::plain(format!("{name} added")),
            Err(e) => Note::error(e.message),
        });
    }

    pub fn open_about(&mut self) {
        self.menu = None;
        self.overlay = Some(Overlay::About);
    }

    /// Opens the "New vault" dialog. One vault is created at a time.
    pub fn open_create(&mut self, folder: PathBuf, free_letters: Vec<char>) {
        self.menu = None;
        if let Some(form) = &self.creating {
            let name = form.vault_name();
            self.note = Some(Note::plain(format!("Wait until {name} is created.")));
            return;
        }
        self.note = None;
        self.overlay = Some(Overlay::Create(CreateForm::new(folder, free_letters)));
    }

    /// The letters that vaults will take when they are on.
    pub fn vault_letters(&self) -> Vec<char> {
        self.vaults()
            .iter()
            .filter_map(|vault| vault.drive)
            .collect()
    }

    /// The dialog's main button. The new vault dialog goes through its steps first; then the dialog closes and the
    /// box shows the progress.
    pub fn confirm(&mut self) -> Option<Command> {
        match self.overlay.take()? {
            Overlay::Prompt(prompt) => self.confirm_prompt(prompt),
            Overlay::Create(form) => self.confirm_create(form),
            Overlay::About => None,
        }
    }

    fn confirm_prompt(&mut self, mut prompt: Prompt) -> Option<Command> {
        if prompt.password.as_ref().is_some_and(Password::is_empty) {
            prompt.error = Some("Enter the password.".to_owned());
            self.overlay = Some(Overlay::Prompt(prompt));
            return None;
        }
        let name = prompt.vault;
        let password = prompt.password.map(|mut password| password.take());
        self.busy.insert(name.clone(), prompt.action);
        self.note = None;
        match prompt.action {
            Action::Delete => Some(Command::Delete { name, password }),
            _ => password.map(|password| Command::TurnOn { name, password }),
        }
    }

    fn confirm_create(&mut self, mut form: CreateForm) -> Option<Command> {
        let taken: Vec<&str> = self.vaults().iter().map(|vault| &*vault.name).collect();
        let Some((new, password)) = form.advance(&taken) else {
            self.overlay = Some(Overlay::Create(form));
            return None;
        };
        self.busy.insert(new.name.clone(), Action::Create);
        self.note = None;
        self.creating = Some(form);
        Some(Command::Create { new, password })
    }

    /// Cancel, Back and Escape. The new vault dialog goes back one step; on its first step, as everything else on
    /// top, it closes and drops what was typed.
    pub fn cancel(&mut self) {
        if let Some(Overlay::Create(form)) = &mut self.overlay
            && form.back()
        {
            return;
        }
        self.overlay = None;
    }

    /// False while a vault file is being written: closing would leave half a file behind.
    pub fn may_close(&mut self) -> bool {
        let Some(form) = &self.creating else {
            return true;
        };
        let name = form.vault_name();
        self.note = Some(Note::error(format!(
            "Still creating {name}. Close when it is done."
        )));
        false
    }

    pub fn folder_opened(&mut self, name: &str, result: Result<(), Error>) {
        self.menu = None;
        self.note = Some(match result {
            Ok(()) => Note::plain(format!("{name} opened in {FILE_MANAGER}")),
            Err(e) => Note::error(format!("{name}: {}", e.message)),
        });
    }

    pub fn fail(&mut self, error: &Error) {
        self.note = Some(Note::error(&*error.message));
    }

    pub fn apply(&mut self, event: Event) {
        match event {
            Event::Listed(vaults) => self.set_list(vaults),
            Event::Finished {
                name,
                action,
                result,
                warning,
                vaults,
            } => {
                self.busy.remove(&name);
                self.set_list(vaults);
                match warning {
                    // Only a success carries one, so it takes the place of "<name> is on".
                    Some(warning) => {
                        self.note = Some(Note::error(format!("{name}: {warning}")));
                    }
                    None => self.report(name, action, result),
                }
            }
        }
    }

    fn report(&mut self, name: String, action: Action, result: Result<(), Error>) {
        let form = match action {
            Action::Create => self.creating.take(),
            _ => None,
        };
        let Err(error) = result else {
            let done = match action {
                Action::TurnOn => "is on",
                Action::TurnOff => "is off",
                Action::Delete => "deleted",
                Action::Create => "created",
            };
            self.note = Some(Note::plain(format!("{name} {done}")));
            return;
        };
        // Back to the dialog to try again, unless the user has moved on to something else.
        if self.overlay.is_none() {
            match (action, form) {
                (Action::TurnOn | Action::Delete, _) => {
                    self.note = None;
                    self.open_prompt(action, name, Some(error.message));
                    return;
                }
                (Action::Create, Some(mut form)) => {
                    self.note = None;
                    form.error = Some(error.message);
                    self.overlay = Some(Overlay::Create(form));
                    return;
                }
                _ => {}
            }
        }
        self.note = Some(Note::error(format!("{name}: {}", error.message)));
    }

    fn open_prompt(&mut self, action: Action, vault: String, error: Option<String>) {
        let file_missing = self
            .vaults()
            .iter()
            .any(|listed| listed.name == vault && listed.file_missing);
        self.overlay = Some(Overlay::Prompt(Prompt {
            action,
            vault,
            password: (!file_missing).then(Password::default),
            error,
        }));
    }

    fn set_list(&mut self, vaults: Result<Vec<VaultStatus>, Error>) {
        self.list = match vaults {
            Ok(vaults) => List::Loaded(vaults),
            Err(e) => List::Failed(e.message),
        };
    }

    fn unknown_reason(&self) -> Option<&str> {
        self.vaults().iter().find_map(|vault| match &vault.state {
            State::Unknown(e) => Some(e.message.as_str()),
            State::On { .. } | State::Off => None,
        })
    }
}

/// False for an NTFS vault on a Mac.
fn opens_here(vault: &VaultStatus) -> bool {
    vault.kind.is_none_or(VaultKind::opens_here)
}

pub fn is_on(vault: &VaultStatus) -> bool {
    matches!(vault.state, State::On { .. })
}

/// Binary units under their everyday names, as sizes are typed at creation: `1 GB` is 1024 MB.
fn format_size(bytes: u64) -> String {
    let (unit, shift) = [("TB", 40), ("GB", 30), ("MB", 20)]
        .into_iter()
        .find(|&(_, shift)| bytes >> shift > 0)
        .unwrap_or(("KB", 10));
    let tenths = (u128::from(bytes) * 10) >> shift;
    match tenths % 10 {
        0 => format!("{} {unit}", tenths / 10),
        tenth => format!("{}.{tenth} {unit}", tenths / 10),
    }
}

#[cfg(test)]
mod tests;
