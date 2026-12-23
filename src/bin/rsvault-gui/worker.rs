//! Runs vault operations off the UI thread: unlocking and mounting take seconds. One thread takes the commands in
//! order, so a vault list read before a change can never arrive after it.

use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;

use rsvault::Error;
use rsvault::ops::{self, VaultStatus};
use zeroize::Zeroizing;

pub enum Command {
    Refresh,
    TurnOn {
        name: String,
        password: Zeroizing<String>,
    },
    TurnOff {
        name: String,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Switch {
    On,
    Off,
}

pub enum Event {
    Listed(Result<Vec<VaultStatus>, Error>),
    Switched {
        name: String,
        switch: Switch,
        result: Result<(), Error>,
        /// The vaults as they are after the switch.
        vaults: Result<Vec<VaultStatus>, Error>,
    },
}

pub struct Worker {
    commands: Sender<Command>,
    events: Receiver<Event>,
}

impl Worker {
    /// `wake` is called after each event, to have the window read it.
    pub fn start(wake: impl Fn() + Send + 'static) -> Self {
        let (commands, incoming) = mpsc::channel();
        let (outgoing, events) = mpsc::channel();
        thread::spawn(move || {
            for command in incoming {
                if outgoing.send(run(command)).is_err() {
                    break;
                }
                wake();
            }
        });
        Self { commands, events }
    }

    pub fn send(&self, command: Command) {
        self.commands
            .send(command)
            .expect("the worker runs as long as the window");
    }

    pub fn next_event(&self) -> Option<Event> {
        self.events.try_recv().ok()
    }
}

fn run(command: Command) -> Event {
    match command {
        Command::Refresh => Event::Listed(ops::status()),
        Command::TurnOn { name, password } => {
            let result = turn_on(&name, password);
            switched(name, Switch::On, result)
        }
        Command::TurnOff { name } => {
            let result = ops::off(&name, true).map(|_| ());
            switched(name, Switch::Off, result)
        }
    }
}

fn turn_on(name: &str, password: Zeroizing<String>) -> Result<(), Error> {
    ops::check_on(name)?.turn_on(password, true)??;
    Ok(())
}

fn switched(name: String, switch: Switch, result: Result<(), Error>) -> Event {
    Event::Switched {
        name,
        switch,
        result,
        vaults: ops::status(),
    }
}
