use super::*;
use crate::create_form::{ShowAs, SizeUnit, Step};
use vvault::ErrorKind;
use vvault::vault::VaultKind;

const ON: State = State::On { free_bytes: None };

fn vault(name: &str, state: State) -> VaultStatus {
    VaultStatus {
        name: name.to_owned(),
        file: format!("C:\\vaults\\{name}.rsv").into(),
        file_missing: false,
        size_bytes: Some(8 << 30),
        kind: Some(VaultKind::NATIVE),
        drive: None,
        access_path: format!("C:\\vaults\\{name}\\"),
        state,
    }
}

fn missing(name: &str) -> VaultStatus {
    VaultStatus {
        file_missing: true,
        size_bytes: None,
        ..vault(name, State::Off)
    }
}

fn showing(vaults: Vec<VaultStatus>) -> ViewState {
    let mut view = ViewState::default();
    view.apply(Event::Listed(Ok(vaults)));
    view
}

fn finished(
    name: &str,
    action: Action,
    result: Result<(), Error>,
    vaults: Vec<VaultStatus>,
) -> Event {
    Event::Finished {
        name: name.to_owned(),
        action,
        result,
        warning: None,
        vaults: Ok(vaults),
    }
}

fn line(view: &ViewState) -> String {
    view.box_line(&view.vaults()[0])
}

fn prompt(view: &ViewState) -> &Prompt {
    match view.overlay() {
        Some(Overlay::Prompt(prompt)) => prompt,
        _ => panic!("no prompt is open"),
    }
}

fn form(view: &mut ViewState) -> &mut CreateForm {
    match view.overlay_mut() {
        Some(Overlay::Create(form)) => form,
        _ => panic!("the new vault dialog is not open"),
    }
}

fn type_password(view: &mut ViewState, text: &str) {
    let Some(Overlay::Prompt(prompt)) = view.overlay_mut() else {
        panic!("no prompt is open");
    };
    prompt
        .password
        .as_mut()
        .expect("asks a password")
        .insert(text, 0);
}

/// Opens the dialog for the first vault and types a password.
fn typed(view: &mut ViewState) {
    let name = view.vaults()[0].name.clone();
    assert!(view.click_box(&name).is_none());
    type_password(view, "dummy");
}

/// Fills in the new vault dialog for a vault named `name` and goes to its last step.
fn filled(view: &mut ViewState, name: &str) {
    view.open_create(PathBuf::from("C:\\vaults"), vec!['R']);
    let filled = form(view);
    filled.name = name.to_owned();
    filled.password.insert("dummy", 0);
    filled.repeat.insert("dummy", 0);
    assert!(view.confirm().is_none());
    assert!(view.confirm().is_none());
    assert_eq!(form(view).step, Step::Password);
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
fn headline_while_the_first_vault_is_being_created() {
    let mut view = showing(vec![]);
    filled(&mut view, "new");
    assert!(view.confirm().is_some());
    assert_eq!(view.headline(), "ALL LOCKED");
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
    assert_eq!(prompt(&view).vault, "a");

    let Some(Command::TurnOn { name, password }) = view.confirm() else {
        panic!("confirm should turn the vault on");
    };
    assert_eq!((name.as_str(), password.as_str()), ("a", "dummy"));
    assert!(view.overlay().is_none());
    assert_eq!(line(&view), "TURNING ON");
    assert!(view.click_box("a").is_none());
    assert!(
        view.overlay().is_none(),
        "clicks while switching do nothing"
    );

    view.apply(finished("a", Action::TurnOn, Ok(()), vec![vault("a", ON)]));
    assert_eq!(view.headline(), "1 OPEN");
    assert_eq!(view.status_line(), Note::plain("a is on"));
}

#[test]
fn a_damaged_header_warning_is_red_and_stays_after_a_refresh() {
    let mut view = showing(vec![vault("a", State::Off)]);
    typed(&mut view);
    view.confirm();
    view.apply(Event::Finished {
        name: "a".to_owned(),
        action: Action::TurnOn,
        result: Ok(()),
        warning: Some("the header is damaged".to_owned()),
        vaults: Ok(vec![vault("a", ON)]),
    });
    view.apply(Event::Listed(Ok(vec![vault("a", ON)])));
    assert_eq!(view.status_line(), Note::error("a: the header is damaged"));
}

#[test]
fn turning_off_needs_no_dialog() {
    let mut view = showing(vec![vault("a", ON)]);
    assert!(matches!(view.click_box("a"), Some(Command::TurnOff { name }) if name == "a"));
    assert_eq!(line(&view), "TURNING OFF");
    assert!(view.click_box("a").is_none());

    view.apply(finished(
        "a",
        Action::TurnOff,
        Ok(()),
        vec![vault("a", State::Off)],
    ));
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
    view.confirm();
    let wrong = Error::new(ErrorKind::WrongPassword, "wrong password");
    view.apply(finished(
        "a",
        Action::TurnOn,
        Err(wrong),
        vec![vault("a", State::Off)],
    ));
    assert_eq!(prompt(&view).error.as_deref(), Some("wrong password"));
    assert!(
        prompt(&view)
            .password
            .as_ref()
            .is_some_and(Password::is_empty)
    );
}

#[test]
fn a_failure_does_not_replace_another_vaults_dialog() {
    let both = || vec![vault("a", State::Off), vault("b", State::Off)];
    let mut view = showing(both());
    typed(&mut view);
    view.confirm();
    view.click_box("b");
    type_password(&mut view, "other");
    view.apply(finished(
        "a",
        Action::TurnOn,
        Err(Error::other("failed")),
        both(),
    ));
    assert_eq!(prompt(&view).vault, "b");
    assert_eq!(view.status_line(), Note::error("a: failed"));
}

#[test]
fn deleting_needs_a_password() {
    let mut view = showing(vec![vault("a", State::Off)]);
    view.toggle_menu("a");
    view.open_delete("a");
    assert!(view.menu().is_none());
    assert!(view.confirm().is_none());
    assert_eq!(prompt(&view).error.as_deref(), Some("Enter the password."));

    type_password(&mut view, "dummy");
    let Some(Command::Delete { name, password }) = view.confirm() else {
        panic!("confirm should delete the vault");
    };
    assert_eq!(name, "a");
    assert_eq!(password.as_ref().map(|p| p.as_str()), Some("dummy"));
    assert_eq!(line(&view), "DELETING");

    view.apply(finished("a", Action::Delete, Ok(()), vec![]));
    assert_eq!(view.headline(), "NO VAULTS");
    assert_eq!(view.status_line(), Note::plain("a deleted"));
}

#[test]
fn a_failed_delete_returns_to_the_dialog() {
    let mut view = showing(vec![vault("a", ON)]);
    view.open_delete("a");
    type_password(&mut view, "typo");
    view.confirm();
    view.apply(finished(
        "a",
        Action::Delete,
        Err(Error::new(ErrorKind::WrongPassword, "wrong password")),
        vec![vault("a", State::Off)],
    ));
    assert_eq!(prompt(&view).action, Action::Delete);
    assert_eq!(prompt(&view).error.as_deref(), Some("wrong password"));
}

#[test]
fn a_vault_without_a_file_is_deleted_without_a_password() {
    let mut view = showing(vec![missing("a")]);
    view.open_delete("a");
    assert!(prompt(&view).password.is_none());
    assert!(matches!(
        view.confirm(),
        Some(Command::Delete { password: None, .. })
    ));
}

#[test]
fn a_missing_file_is_reported_instead_of_asking_for_a_password() {
    let mut view = showing(vec![missing("a")]);
    assert_eq!(line(&view), "FILE MISSING");
    assert!(view.click_box("a").is_none());
    assert!(view.overlay().is_none());
    assert!(view.status_line().is_error);
}

#[test]
fn an_empty_password_is_not_submitted() {
    let mut view = showing(vec![vault("a", State::Off)]);
    view.click_box("a");
    assert!(view.confirm().is_none());
    assert!(prompt(&view).error.is_some());
}

#[test]
fn a_click_with_a_dropdown_open_only_closes_it() {
    let mut view = showing(vec![vault("a", ON), vault("b", State::Off)]);
    view.toggle_menu("a");
    assert_eq!(view.menu(), Some("a"));
    view.toggle_menu("b");
    assert_eq!(view.menu(), Some("b"));
    view.toggle_menu("b");
    assert!(view.menu().is_none());

    view.toggle_menu("b");
    assert!(view.click_box("a").is_none());
    assert!(view.menu().is_none());
    assert_eq!(line(&view), "ON · 8 GB");
}

#[test]
fn creating_leaves_the_other_vaults_usable() {
    let mut view = showing(vec![vault("a", ON)]);
    filled(&mut view, "new");
    let Some(Command::Create { new, .. }) = view.confirm() else {
        panic!("confirm should create the vault");
    };
    assert_eq!(new.name, "new");
    assert!(view.overlay().is_none());
    assert!(view.creating().is_some());
    assert!(view.status_line().text.starts_with("Creating new."));
    assert!(matches!(view.click_box("a"), Some(Command::TurnOff { .. })));
    assert!(!view.may_close());

    view.open_create(PathBuf::from("C:\\vaults"), vec!['R']);
    assert!(view.overlay().is_none(), "one vault at a time");

    view.apply(finished(
        "new",
        Action::Create,
        Ok(()),
        vec![vault("a", State::Off), vault("new", State::Off)],
    ));
    assert!(view.creating().is_none());
    assert_eq!(view.status_line(), Note::plain("new created"));
    assert!(view.may_close());
}

#[test]
fn a_failed_creation_reopens_the_last_step() {
    let mut view = showing(vec![]);
    filled(&mut view, "new");
    form(&mut view).size = "64".to_owned();
    form(&mut view).unit = SizeUnit::Mb;
    form(&mut view).show_as = ShowAs::Drive;
    view.confirm();
    view.apply(finished(
        "new",
        Action::Create,
        Err(Error::other("disk full")),
        vec![],
    ));
    let form = form(&mut view);
    assert_eq!(form.step, Step::Password);
    assert_eq!((form.name.as_str(), form.size.as_str()), ("new", "64"));
    assert_eq!(form.unit, SizeUnit::Mb);
    assert_eq!((form.show_as, form.letter), (ShowAs::Drive, Some('R')));
    assert_eq!(form.error.as_deref(), Some("disk full"));
    assert!(form.password.is_empty() && form.repeat.is_empty());
}

#[test]
fn a_refused_step_stays_and_shows_its_own_error() {
    let mut view = showing(vec![vault("a", State::Off)]);
    view.open_create(PathBuf::from("C:\\vaults"), vec!['R']);
    form(&mut view).name = "A".to_owned();
    assert!(view.confirm().is_none());
    assert_eq!(form(&mut view).step, Step::Name);
    assert_eq!(
        form(&mut view).error.as_deref(),
        Some("That name is taken.")
    );

    form(&mut view).name = "new".to_owned();
    view.confirm();
    assert_eq!(form(&mut view).step, Step::Place);
    assert_eq!(form(&mut view).error, None);
    view.confirm();
    assert!(view.confirm().is_none());
    assert_eq!(form(&mut view).step, Step::Password);
    assert_eq!(form(&mut view).error.as_deref(), Some("Enter a password."));

    view.cancel();
    assert_eq!(form(&mut view).error, None, "a step change clears it");
}

#[test]
fn going_back_keeps_what_was_typed() {
    let mut view = showing(vec![]);
    filled(&mut view, "new");
    view.cancel();
    assert_eq!(form(&mut view).step, Step::Place);
    view.cancel();
    let form = form(&mut view);
    assert_eq!(form.step, Step::Name);
    assert_eq!(form.name, "new");
    assert!(!form.password.is_empty() && form.password.matches(&form.repeat));
}

#[test]
fn cancel_on_the_first_step_closes() {
    let mut view = showing(vec![]);
    view.open_create(PathBuf::from("C:\\vaults"), vec!['R']);
    view.cancel();
    assert!(view.overlay().is_none());
}

#[test]
fn a_name_taken_meanwhile_leads_back_to_the_first_step() {
    let mut view = showing(vec![]);
    filled(&mut view, "new");
    view.apply(Event::Listed(Ok(vec![vault("new", State::Off)])));
    assert!(view.confirm().is_none());
    let form = form(&mut view);
    assert_eq!(form.step, Step::Name);
    assert_eq!(form.error.as_deref(), Some("That name is taken."));
    assert!(!form.password.is_empty(), "the password stays for a retry");
}

#[test]
fn no_free_letter_stops_the_second_step() {
    let mut view = showing(vec![]);
    view.open_create(PathBuf::from("C:\\vaults"), vec![]);
    // Drive letters are a Windows choice, so the Windows form is tested everywhere.
    form(&mut view).mac = false;
    form(&mut view).name = "new".to_owned();
    view.confirm();
    form(&mut view).show_as = ShowAs::Drive;
    assert!(view.confirm().is_none());
    assert_eq!(form(&mut view).step, Step::Place);
    assert_eq!(form(&mut view).error, None, "the step itself says why");
}

#[test]
fn formats_sizes() {
    assert_eq!(format_size(1 << 30), "1 GB");
    assert_eq!(format_size(256 << 20), "256 MB");
    assert_eq!(format_size(3 << 29), "1.5 GB");
    assert_eq!(format_size(2 << 40), "2 TB");
    assert_eq!(format_size(512), "0.5 KB");
}

#[test]
fn an_added_vault_is_told_and_a_refused_file_says_why() {
    let mut view = showing(vec![]);
    view.added(Ok("photos".to_owned()));
    assert_eq!(view.status_line().text, "photos added");
    assert!(!view.status_line().is_error);
    view.added(Err(Error::other("not a vvault file")));
    assert_eq!(view.status_line().text, "not a vvault file");
    assert!(view.status_line().is_error);
}

/// Only there can a vault be one that does not open.
#[cfg(not(windows))]
#[test]
fn an_ntfs_vault_asks_for_no_password() {
    let ntfs = VaultStatus {
        kind: Some(VaultKind::Ntfs),
        ..vault("old", State::Off)
    };
    let mut view = showing(vec![ntfs]);
    assert_eq!(line(&view), "WINDOWS ONLY · 8 GB");
    assert!(view.click_box("old").is_none());
    assert!(view.overlay().is_none());
    assert_eq!(view.status_line().text, "old opens only on Windows");
    view.toggle_menu("old");
    view.open_delete("old");
    assert!(view.overlay().is_none());
    assert!(view.status_line().is_error);
}
