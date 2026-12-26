use std::path::PathBuf;

use eframe::egui::accesskit::Role;
use eframe::egui::{Context, Event, Id, Key, Modifiers, RawInput};
use vvault::ui::theme;

use super::*;
use crate::create_form::{NO_FREE_LETTER, ShowAs};
use crate::state::{Overlay, ViewState};

/// The dialog on its own, wired to the view state as the window wires it.
struct Window {
    ctx: Context,
    view: ViewState,
    /// What screen readers got as alerts in the last frame.
    alerts: Vec<String>,
}

impl Window {
    fn open(free_letters: Vec<char>) -> Self {
        let ctx = Context::default();
        theme::install(&ctx);
        ctx.enable_accesskit();
        let mut view = ViewState::default();
        view.open_create(PathBuf::from(r"C:\vaults"), free_letters);
        // The drive grid is a Windows choice, so the Windows form is tested everywhere.
        if let Some(Overlay::Create(form)) = view.overlay_mut() {
            form.mac = false;
        }
        let mut window = Self {
            ctx,
            view,
            alerts: Vec::new(),
        };
        window.settle();
        window
    }

    fn frame(&mut self, events: Vec<Event>) {
        let input = RawInput {
            events,
            ..Default::default()
        };
        let mut choice = None;
        let mut output = self.ctx.run_ui(input, |ui| {
            if let Some(Overlay::Create(form)) = self.view.overlay_mut() {
                choice = show(ui, form);
            }
        });
        let update = output.platform_output.accesskit_update.take();
        output.drop_without_applying_deltas();
        self.alerts = update
            .into_iter()
            .flat_map(|update| update.nodes)
            .filter(|(_, node)| node.role() == Role::Alert)
            .filter_map(|(_, node)| Some(node.label()?.to_owned()))
            .collect();
        match choice {
            Some(Choice::Confirm) => assert!(self.view.confirm().is_none()),
            Some(Choice::Cancel) => self.view.cancel(),
            Some(Choice::Browse) | None => {}
        }
    }

    /// Frames without input, as long as a new step needs to take the focus.
    fn settle(&mut self) {
        for _ in 0..3 {
            self.frame(vec![]);
        }
    }

    /// The key goes down and stays down; a second call without a release is what a held key repeats.
    fn down(&mut self, key: Key) {
        self.frame(vec![key_event(key, true)]);
        self.settle();
    }

    fn press(&mut self, key: Key) {
        self.down(key);
        self.frame(vec![key_event(key, false)]);
        self.settle();
    }

    fn write(&mut self, text: &str) {
        self.frame(vec![Event::Text(text.to_owned())]);
    }

    fn form(&mut self) -> &mut CreateForm {
        match self.view.overlay_mut() {
            Some(Overlay::Create(form)) => form,
            _ => panic!("the new vault dialog is not open"),
        }
    }

    fn focused(&self) -> Option<Id> {
        self.ctx.memory(|memory| memory.focused())
    }
}

fn key_event(key: Key, pressed: bool) -> Event {
    Event::Key {
        key,
        physical_key: None,
        pressed,
        repeat: false,
        modifiers: Modifiers::NONE,
    }
}

#[test]
fn enter_goes_through_the_steps_and_a_held_enter_does_not() {
    let mut window = Window::open(vec!['R']);
    assert_eq!(window.focused(), Some(dialog::input_id("name")));
    window.write("new");

    window.down(Key::Enter);
    for _ in 0..3 {
        window.down(Key::Enter);
    }
    assert_eq!(window.form().step, Step::Place);
    assert_eq!(window.focused(), None);

    window.frame(vec![key_event(Key::Enter, false)]);
    window.press(Key::Enter);
    assert_eq!(window.form().step, Step::Password);
    assert_eq!(window.focused(), Some(dialog::input_id("new-password")));

    window.down(Key::Enter);
    window.down(Key::Enter);
    assert_eq!(window.form().step, Step::Password);
}

#[test]
fn escape_goes_back_to_the_first_field() {
    let mut window = Window::open(vec!['R']);
    window.write("new");
    window.press(Key::Enter);
    window.press(Key::Escape);
    assert_eq!(window.form().step, Step::Name);
    assert_eq!(window.focused(), Some(dialog::input_id("name")));
}

#[test]
fn a_held_escape_takes_one_step_back() {
    let mut window = Window::open(vec!['R']);
    window.write("new");
    window.press(Key::Enter);
    window.press(Key::Enter);
    for _ in 0..3 {
        window.down(Key::Escape);
    }
    assert_eq!(window.form().step, Step::Place);
}

#[test]
fn a_held_enter_on_the_next_button_takes_one_step() {
    let mut window = Window::open(vec!['R']);
    window.write("new");
    // Name, size, MB, GB, TB, Cancel, Next.
    for _ in 0..6 {
        window.press(Key::Tab);
    }
    window.down(Key::Enter);
    window.down(Key::Enter);
    window.down(Key::Enter);
    assert_eq!(window.form().step, Step::Place);
}

#[test]
fn no_free_letter_is_said_once() {
    let mut window = Window::open(vec![]);
    window.write("new");
    window.press(Key::Enter);
    window.form().show_as = ShowAs::Drive;
    window.press(Key::Enter);
    assert_eq!(window.form().step, Step::Place);
    assert_eq!(window.alerts, [NO_FREE_LETTER]);
}
