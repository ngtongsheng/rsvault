//! What the window shows and how clicks and finished work change it. Knows nothing about drawing.

use std::collections::BTreeMap;

use rsvault::Error;
use rsvault::ops::{State, VaultStatus};

use crate::password::Password;
use crate::worker::{Command, Event, Switch};

#[derive(Default)]
enum List {
    #[default]
    Loading,
    Loaded(Vec<VaultStatus>),
    Failed(String),
}

/// The open "Turn on" dialog.
pub struct TurnOnDialog {
    pub vault: String,
    pub error: Option<String>,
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
    /// Vaults being switched; clicks on them are ignored.
    switching: BTreeMap<String, Switch>,
    dialog: Option<TurnOnDialog>,
    pub password: Password,
    note: Option<Note>,
}

impl ViewState {
    pub fn vaults(&self) -> &[VaultStatus] {
        match &self.list {
            List::Loaded(vaults) => vaults,
            List::Loading | List::Failed(_) => &[],
        }
    }

    pub fn has_no_vaults(&self) -> bool {
        matches!(&self.list, List::Loaded(vaults) if vaults.is_empty())
    }

    pub fn dialog(&self) -> Option<&TurnOnDialog> {
        self.dialog.as_ref()
    }

    pub fn headline(&self) -> String {
        let vaults = match &self.list {
            List::Loading => return String::new(),
            List::Failed(_) => return "LIST UNREADABLE".to_owned(),
            List::Loaded(vaults) => vaults,
        };
        if vaults.is_empty() {
            return "NO VAULTS".to_owned();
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
        match self.switching.get(&vault.name) {
            Some(Switch::On) => return "TURNING ON".to_owned(),
            Some(Switch::Off) => return "TURNING OFF".to_owned(),
            None => {}
        }
        if vault.file_missing {
            return "FILE MISSING".to_owned();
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

    /// An off vault asks for its password; an on vault turns off.
    pub fn click_box(&mut self, name: &str) -> Option<Command> {
        if self.dialog.is_some() || self.switching.contains_key(name) {
            return None;
        }
        let vault = self.vaults().iter().find(|vault| vault.name == name)?;
        let file_missing = vault.file_missing;
        match vault.state {
            State::On { .. } => {
                self.note = None;
                self.switching.insert(name.to_owned(), Switch::Off);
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
                self.open_dialog(name.to_owned(), None);
                None
            }
            State::Unknown(_) => {
                self.note = None;
                Some(Command::Refresh)
            }
        }
    }

    /// The dialog's action. The dialog closes and the box shows the progress.
    pub fn submit(&mut self) -> Option<Command> {
        let dialog = self.dialog.as_mut()?;
        if self.password.is_empty() {
            dialog.error = Some("Enter the password.".to_owned());
            return None;
        }
        let name = self.dialog.take()?.vault;
        self.switching.insert(name.clone(), Switch::On);
        Some(Command::TurnOn {
            name,
            password: self.password.take(),
        })
    }

    pub fn cancel(&mut self) {
        self.dialog = None;
        self.password.wipe();
    }

    pub fn apply(&mut self, event: Event) {
        match event {
            Event::Listed(vaults) => self.set_list(vaults),
            Event::Switched {
                name,
                switch,
                result,
                vaults,
            } => {
                self.switching.remove(&name);
                self.set_list(vaults);
                self.report(name, switch, result);
            }
        }
    }

    fn report(&mut self, name: String, switch: Switch, result: Result<(), Error>) {
        match (switch, result) {
            (Switch::On, Ok(())) => self.note = Some(Note::plain(format!("{name} is on"))),
            (Switch::Off, Ok(())) => self.note = Some(Note::plain(format!("{name} is off"))),
            // Back to the dialog to try again, unless the user has moved on to another vault.
            (Switch::On, Err(e)) if self.dialog.is_none() => {
                self.open_dialog(name, Some(e.message));
            }
            (_, Err(e)) => self.note = Some(Note::error(format!("{name}: {}", e.message))),
        }
    }

    fn open_dialog(&mut self, vault: String, error: Option<String>) {
        self.password.wipe();
        self.dialog = Some(TurnOnDialog { vault, error });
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
mod tests {
    use super::*;
    use rsvault::ErrorKind;

    const ON: State = State::On { free_bytes: None };

    fn vault(name: &str, state: State) -> VaultStatus {
        VaultStatus {
            name: name.to_owned(),
            file: format!("C:\\vaults\\{name}.rsv").into(),
            file_missing: false,
            size_bytes: Some(8 << 30),
            drive: None,
            access_path: format!("C:\\vaults\\{name}\\"),
            state,
        }
    }

    fn showing(vaults: Vec<VaultStatus>) -> ViewState {
        let mut view = ViewState::default();
        view.apply(Event::Listed(Ok(vaults)));
        view
    }

    fn switched(name: &str, switch: Switch, result: Result<(), Error>, state: State) -> Event {
        Event::Switched {
            name: name.to_owned(),
            switch,
            result,
            vaults: Ok(vec![vault(name, state)]),
        }
    }

    fn line(view: &ViewState) -> String {
        view.box_line(&view.vaults()[0])
    }

    /// Opens the dialog for the first vault and types a password.
    fn typed(view: &mut ViewState) {
        let name = view.vaults()[0].name.clone();
        assert!(view.click_box(&name).is_none());
        view.password.insert("dummy", 0);
    }

    #[test]
    fn headline_counts_open_vaults() {
        assert_eq!(ViewState::default().headline(), "");
        assert_eq!(showing(vec![]).headline(), "NO VAULTS");
        let view = showing(vec![vault("a", State::Off), vault("b", State::Off)]);
        assert_eq!(view.headline(), "ALL LOCKED");
        assert_eq!(view.status_line(), Note::plain("2 vaults"));
        let view = showing(vec![vault("a", ON), vault("b", State::Off), vault("c", ON)]);
        assert_eq!(view.headline(), "2 OPEN");
    }

    #[test]
    fn headline_never_claims_locked_when_the_state_is_unknown() {
        let error = Error::new(ErrorKind::ServiceUnavailable, "no service");
        let mut view = showing(vec![vault("a", State::Unknown(error.clone()))]);
        assert_eq!(view.headline(), "STATE UNKNOWN");
        assert_eq!(view.status_line(), Note::error("no service"));
        assert!(matches!(view.click_box("a"), Some(Command::Refresh)));

        view.apply(Event::Listed(Err(error)));
        assert_eq!(view.headline(), "LIST UNREADABLE");
        assert!(!view.has_no_vaults());
    }

    #[test]
    fn box_line_shows_state_drive_and_size() {
        let on_drive = |state| VaultStatus {
            drive: Some('R'),
            ..vault("a", state)
        };
        assert_eq!(line(&showing(vec![vault("a", ON)])), "ON · 8 GB");
        assert_eq!(line(&showing(vec![on_drive(ON)])), "ON · R: · 8 GB");
        assert_eq!(line(&showing(vec![on_drive(State::Off)])), "LOCKED · 8 GB");
    }

    #[test]
    fn turning_on_goes_through_the_password_dialog() {
        let mut view = showing(vec![vault("a", State::Off)]);
        typed(&mut view);
        assert_eq!(view.dialog().map(|dialog| dialog.vault.as_str()), Some("a"));

        let Some(Command::TurnOn { name, password }) = view.submit() else {
            panic!("submit should turn the vault on");
        };
        assert_eq!((name.as_str(), password.as_str()), ("a", "dummy"));
        assert!(view.dialog().is_none());
        assert_eq!(line(&view), "TURNING ON");
        assert!(view.click_box("a").is_none());
        assert!(view.dialog().is_none(), "clicks while switching do nothing");

        view.apply(switched("a", Switch::On, Ok(()), ON));
        assert_eq!(view.headline(), "1 OPEN");
        assert_eq!(view.status_line(), Note::plain("a is on"));
    }

    #[test]
    fn turning_off_needs_no_dialog() {
        let mut view = showing(vec![vault("a", ON)]);
        assert!(matches!(view.click_box("a"), Some(Command::TurnOff { name }) if name == "a"));
        assert_eq!(line(&view), "TURNING OFF");
        assert!(view.click_box("a").is_none());

        view.apply(switched("a", Switch::Off, Ok(()), State::Off));
        assert_eq!(line(&view), "LOCKED · 8 GB");
        assert_eq!(view.status_line(), Note::plain("a is off"));
    }

    #[test]
    fn a_refresh_does_not_end_a_switch() {
        let mut view = showing(vec![vault("a", ON)]);
        view.click_box("a");
        view.apply(Event::Listed(Ok(vec![vault("a", ON)])));
        assert_eq!(line(&view), "TURNING OFF");
    }

    #[test]
    fn a_failed_turn_on_returns_to_the_dialog() {
        let mut view = showing(vec![vault("a", State::Off)]);
        typed(&mut view);
        view.submit();
        let wrong = Error::new(ErrorKind::WrongPassword, "wrong password");
        view.apply(switched("a", Switch::On, Err(wrong), State::Off));
        let dialog = view.dialog().expect("the dialog is open again");
        assert_eq!(dialog.error.as_deref(), Some("wrong password"));
        assert!(view.password.is_empty());
    }

    #[test]
    fn a_failure_does_not_replace_another_vaults_dialog() {
        let mut view = showing(vec![vault("a", State::Off), vault("b", State::Off)]);
        typed(&mut view);
        view.submit();
        view.click_box("b");
        view.password.insert("other", 0);
        view.apply(Event::Switched {
            name: "a".to_owned(),
            switch: Switch::On,
            result: Err(Error::other("failed")),
            vaults: Ok(vec![vault("a", State::Off), vault("b", State::Off)]),
        });
        assert_eq!(view.dialog().map(|dialog| dialog.vault.as_str()), Some("b"));
        assert!(!view.password.is_empty());
        assert_eq!(view.status_line(), Note::error("a: failed"));
    }

    #[test]
    fn the_password_buffer_is_empty_after_submit_and_cancel() {
        let mut view = showing(vec![vault("a", State::Off)]);
        typed(&mut view);
        view.submit();
        assert!(view.password.is_empty());

        let mut view = showing(vec![vault("a", State::Off)]);
        typed(&mut view);
        view.cancel();
        assert!(view.password.is_empty());
        assert!(view.dialog().is_none());
    }

    #[test]
    fn an_empty_password_is_not_submitted() {
        let mut view = showing(vec![vault("a", State::Off)]);
        view.click_box("a");
        assert!(view.submit().is_none());
        assert!(view.dialog().is_some_and(|dialog| dialog.error.is_some()));
    }

    #[test]
    fn a_missing_file_is_reported_instead_of_asking_for_a_password() {
        let mut view = showing(vec![VaultStatus {
            file_missing: true,
            size_bytes: None,
            ..vault("a", State::Off)
        }]);
        assert_eq!(line(&view), "FILE MISSING");
        assert!(view.click_box("a").is_none());
        assert!(view.dialog().is_none());
        assert!(view.status_line().is_error);
    }

    #[test]
    fn formats_sizes() {
        assert_eq!(format_size(1 << 30), "1 GB");
        assert_eq!(format_size(256 << 20), "256 MB");
        assert_eq!(format_size(3 << 29), "1.5 GB");
        assert_eq!(format_size(2 << 40), "2 TB");
        assert_eq!(format_size(512), "0.5 KB");
    }
}
