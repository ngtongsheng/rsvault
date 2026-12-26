mod cli;
mod console;
mod output;

use std::io;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;
use zeroize::Zeroizing;

use cli::{Cli, Command};
use output::{Outcome, StatusResult, VaultState, VaultSummary};
use vvault::ops::{self, NewVault, State};
use vvault::vault::{Fill, VaultKind};
use vvault::{Error, ErrorKind};

fn main() -> ExitCode {
    let cli = Cli::parse();
    let json = cli.json;
    let interactive = console::Interactive::detect(json);
    let outcome = match cli.command {
        Command::Create {
            name,
            size,
            path,
            mount,
            drive,
            shared,
            quick,
            password_stdin,
        } => create(CreateOptions {
            name,
            size,
            path,
            mount,
            drive,
            shared,
            quick,
            password_stdin,
            interactive,
            json,
        }),
        Command::Add { file, name } => add(file, name),
        Command::On {
            name,
            password_stdin,
        } => on(name, password_stdin, interactive),
        Command::Off { name } => off(name, interactive),
        Command::Delete {
            name,
            yes,
            password_stdin,
        } => delete(name, yes, password_stdin, interactive),
        Command::Status => status(interactive),
        Command::Service {
            group_sid,
            user_sid,
        } => {
            return hidden(vvault::run_service(&group_sid, user_sid.as_deref()));
        }
        #[cfg(target_os = "macos")]
        Command::Serve => return hidden(vvault::serve()),
    };
    match outcome {
        Ok(outcome) => match output::print(&outcome, json) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => output::report_error(&error, json),
        },
        Err(error) => output::report_error(&error, json),
    }
}

fn password_from_stdin() -> Result<Zeroizing<String>, Error> {
    let password = console::read_password_stdin()?;
    if password.is_empty() {
        return Err(Error::new(
            ErrorKind::InputNeeded,
            "password from --password-stdin must not be empty",
        ));
    }
    Ok(password)
}

fn choose_password(
    prompt: &str,
    password_stdin: bool,
    interactive: console::Interactive,
) -> Result<Zeroizing<String>, Error> {
    if password_stdin {
        password_from_stdin()
    } else if interactive.is_interactive() {
        Ok(console::prompt_password(prompt)?)
    } else {
        Err(Error::new(
            ErrorKind::InputNeeded,
            "missing password: pass --password-stdin",
        ))
    }
}

fn pick_registry_vault(
    name: Option<String>,
    title: &str,
    interactive: console::Interactive,
) -> Result<String, Error> {
    let vaults = ops::vaults()?;
    if let Some(name) = name {
        ops::vault(&name)?;
        return Ok(name);
    }
    if !interactive.is_interactive() {
        return Err(Error::new(
            ErrorKind::InputNeeded,
            "missing vault name argument: pass <name>",
        ));
    }
    if vaults.is_empty() {
        return Err(Error::other(
            "no vaults; create one with: vvault create <name>",
        ));
    }
    let labels: Vec<String> = vaults
        .iter()
        .map(|entry| format!("{}  {}", entry.name, entry.file.display()))
        .collect();
    let index = console::select(title, &labels)?;
    Ok(vaults[index].name.clone())
}

fn pick_on_vault(
    name: Option<String>,
    title: &str,
    interactive: console::Interactive,
) -> Result<String, Error> {
    if let Some(name) = name {
        ops::vault(&name)?;
        return Ok(name);
    }
    ops::vaults()?;
    if !interactive.is_interactive() {
        return Err(Error::new(
            ErrorKind::InputNeeded,
            "missing vault name argument: pass <name>",
        ));
    }
    let mut on = ops::on_vault_names()?;
    if on.is_empty() {
        return Err(Error::other("no vaults are on"));
    }
    let index = console::select(title, &on)?;
    Ok(on.swap_remove(index))
}

struct CreateOptions {
    name: Option<String>,
    size: Option<u64>,
    path: Option<PathBuf>,
    mount: Option<PathBuf>,
    drive: Option<char>,
    shared: bool,
    quick: bool,
    password_stdin: bool,
    interactive: console::Interactive,
    json: bool,
}

fn create(options: CreateOptions) -> Result<Outcome, Error> {
    let CreateOptions {
        name,
        size,
        path,
        mount,
        drive,
        shared,
        quick,
        password_stdin,
        interactive,
        json,
    } = options;
    if interactive.is_interactive() {
        console::intro("Create a vault")?;
    }
    let name = match name {
        Some(name) => {
            ops::validate_name(&name)?;
            name
        }
        None if interactive.is_interactive() => console::prompt_name()?,
        None => {
            return Err(Error::new(
                ErrorKind::InputNeeded,
                "missing vault name argument: pass <name>",
            ));
        }
    };
    let size = match size {
        Some(size) => size,
        None if interactive.is_interactive() => console::prompt_size()?,
        None => {
            return Err(Error::new(
                ErrorKind::InputNeeded,
                "missing --size (for example --size 8M)",
            ));
        }
    };
    let (mut file, mut mount) = (path, mount);
    if file.is_none() && mount.is_none() && interactive.is_interactive() {
        let folder = console::prompt_folder(&ops::default_folder()?)?;
        file = Some(folder.join(format!("{name}.rsv")));
        mount = Some(folder.join(&name));
    }
    let plan = ops::check_create(NewVault {
        name,
        size,
        file,
        mount,
        drive,
        shared,
    })?;

    let password = if password_stdin {
        password_from_stdin()?
    } else if interactive.is_interactive() {
        console::prompt_new_password()?
    } else {
        return Err(Error::new(
            ErrorKind::InputNeeded,
            "missing password: pass --password-stdin",
        ));
    };
    plan.create_parent_folder()?;
    let fill = if quick { Fill::Sparse } else { Fill::Random };
    let create = || plan.create(password, fill);
    let result = if fill == Fill::Random && interactive.is_interactive() {
        console::spin(
            &format!("filling {} MiB with random-looking data", size >> 20),
            create,
        )?
    } else {
        if fill == Fill::Random && !json {
            println!("filling {} MiB with random-looking data ...", size >> 20);
        }
        create()?
    };
    Ok(Outcome::Create(result))
}

fn add(file: Option<PathBuf>, name: Option<String>) -> Result<Outcome, Error> {
    let file = file
        .ok_or_else(|| Error::new(ErrorKind::InputNeeded, "missing file argument: pass <file>"))?;
    Ok(Outcome::Add(ops::add(&file, name)?))
}

fn on(
    name: Option<String>,
    password_stdin: bool,
    interactive: console::Interactive,
) -> Result<Outcome, Error> {
    let name = pick_registry_vault(name, "Choose a vault to turn on:", interactive)?;
    if !password_stdin && !interactive.is_interactive() {
        return Err(Error::new(
            ErrorKind::InputNeeded,
            "missing password: pass --password-stdin",
        ));
    }
    let plan = ops::check_on(&name)?;
    let password = choose_password(
        &format!("Password for {name}: "),
        password_stdin,
        interactive,
    )?;
    let turn_on = || plan.turn_on(password, interactive.is_interactive());
    let result = if interactive.is_interactive() {
        console::spin(&format!("unlocking {name}"), turn_on)??
    } else {
        turn_on()??
    };
    Ok(Outcome::On(result))
}

fn off(name: Option<String>, interactive: console::Interactive) -> Result<Outcome, Error> {
    let name = pick_on_vault(name, "Choose a vault to turn off:", interactive)?;
    Ok(Outcome::Off(ops::off(&name, interactive.is_interactive())?))
}

fn delete(
    name: Option<String>,
    yes: bool,
    password_stdin: bool,
    interactive: console::Interactive,
) -> Result<Outcome, Error> {
    let name = pick_registry_vault(name, "Choose a vault to delete:", interactive)?;
    if !interactive.is_interactive() {
        if !yes {
            return Err(Error::new(
                ErrorKind::InputNeeded,
                "missing --yes: deleting without a TTY needs --yes",
            ));
        }
        if ops::vault(&name)?.file.exists() && !password_stdin {
            return Err(Error::new(
                ErrorKind::InputNeeded,
                "missing --password-stdin: deleting without a TTY needs --password-stdin",
            ));
        }
    }
    let pending = ops::begin_delete(&name)?;
    let password = if pending.needs_password() {
        Some(choose_password(
            &format!("Password for {name}: "),
            password_stdin,
            interactive,
        )?)
    } else {
        None
    };
    let verified = if password.is_some() && interactive.is_interactive() {
        console::spin(&format!("verifying password for {name}"), || {
            pending.verify(password)
        })?
    } else {
        pending.verify(password)?
    };
    Ok(Outcome::Delete(
        verified.remove(interactive.is_interactive())?,
    ))
}

fn status(interactive: console::Interactive) -> Result<Outcome, Error> {
    let statuses = ops::status()?;
    if statuses.is_empty() {
        return Ok(Outcome::Status(StatusResult {
            vaults: Vec::new(),
            human: "no vaults; create one with: vvault create <name>\n".to_owned(),
        }));
    }
    let mut vaults = Vec::new();
    let mut rows = Vec::new();
    for vault in statuses {
        let path = vault.file.display().to_string();
        let file = if vault.file_missing {
            format!("{path} (missing)")
        } else {
            path.clone()
        };
        let (state, free_bytes, state_text, free) = match vault.state {
            State::Unknown(error) => (
                VaultState::Unknown,
                None,
                format!("unknown ({error})"),
                "-".to_owned(),
            ),
            State::Off => (VaultState::Off, None, "off".to_owned(), "-".to_owned()),
            State::On { free_bytes } => {
                let free = free_bytes.map_or_else(
                    || "unknown".to_owned(),
                    |bytes| format!("{:.1} MiB", bytes as f64 / f64::from(1 << 20)),
                );
                (VaultState::On, free_bytes, "on".to_owned(), free)
            }
        };
        vaults.push(VaultSummary {
            name: vault.name.clone(),
            state,
            free_bytes,
            file: path,
            file_missing: vault.file_missing,
            mount: vault.access_path.clone(),
            kind: vault.kind,
        });
        let kind = match vault.kind {
            Some(VaultKind::Ntfs) => "ntfs",
            Some(VaultKind::Shared) => "shared",
            None => "-",
        };
        rows.push(vec![
            vault.name,
            state_text,
            free,
            file,
            vault.access_path,
            kind.to_owned(),
        ]);
    }
    let headers = ["NAME", "STATE", "FREE", "FILE", "MOUNT", "KIND"];
    let human = if interactive.is_interactive() {
        console::styled_status_table(&headers, &rows)
    } else {
        console::table(&headers, &rows)
    };
    Ok(Outcome::Status(StatusResult { vaults, human }))
}

/// Hidden internal commands keep their plain error text and generic exit code.
fn hidden(result: io::Result<()>) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
