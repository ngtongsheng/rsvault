//! Runs vault operations off the UI thread: unlocking and mounting take seconds. One thread takes the commands in
//! order, so a vault list read before a change can never arrive after it. Writing a new vault file takes far longer,
//! so it has a thread of its own and reports back through the same queue.

use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;

use rsvault::Error;
use rsvault::ops::{self, NewVault, VaultStatus};
use rsvault::vault::Fill;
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
    Delete {
        name: String,
        /// `None` only when the vault file is already gone.
        password: Option<Zeroizing<String>>,
    },
    Create {
        new: NewVault,
        password: Zeroizing<String>,
    },
    /// Sent by the thread that wrote the vault file.
    CreateFinished {
        name: String,
        result: Result<(), Error>,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    TurnOn,
    TurnOff,
    Delete,
    Create,
}

pub enum Event {
    Listed(Result<Vec<VaultStatus>, Error>),
    Finished {
        name: String,
        action: Action,
        result: Result<(), Error>,
        /// The vaults as they are afterwards.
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
        let own = commands.clone();
        thread::spawn(move || {
            for command in incoming {
                let Some(event) = run(command, &own) else {
                    continue;
                };
                if outgoing.send(event).is_err() {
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

/// `None` when the work goes on in another thread.
fn run(command: Command, own: &Sender<Command>) -> Option<Event> {
    let event = match command {
        Command::Refresh => Event::Listed(ops::status()),
        Command::TurnOn { name, password } => {
            let result = turn_on(&name, password);
            finished(name, Action::TurnOn, result)
        }
        Command::TurnOff { name } => {
            let result = ops::off(&name, true).map(|_| ());
            finished(name, Action::TurnOff, result)
        }
        Command::Delete { name, password } => {
            let result = delete(&name, password);
            finished(name, Action::Delete, result)
        }
        Command::Create { new, password } => {
            let name = new.name.clone();
            match ops::check_create(new) {
                Ok(plan) => {
                    let done = own.clone();
                    thread::spawn(move || {
                        let result = plan.create(password, Fill::Random).map(|_| ());
                        // Fails only when the window is gone, and then nobody is left to tell.
                        let _ = done.send(Command::CreateFinished { name, result });
                    });
                    return None;
                }
                Err(e) => finished(name, Action::Create, Err(e)),
            }
        }
        Command::CreateFinished { name, result } => finished(name, Action::Create, result),
    };
    Some(event)
}

fn turn_on(name: &str, password: Zeroizing<String>) -> Result<(), Error> {
    ops::check_on(name)?.turn_on(password, true)??;
    Ok(())
}

fn delete(name: &str, password: Option<Zeroizing<String>>) -> Result<(), Error> {
    ops::begin_delete(name)?.verify(password)?.remove(true)?;
    Ok(())
}

fn finished(name: String, action: Action, result: Result<(), Error>) -> Event {
    Event::Finished {
        name,
        action,
        result,
        vaults: ops::status(),
    }
}
