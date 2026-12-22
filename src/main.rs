mod automount;
mod cli;
mod console;
mod explorer;
mod ipc;
mod mount;
mod output;
mod registry;
mod server;
mod service;
mod storage;
mod volume_acl;

use std::fs::{self, OpenOptions};
use std::io;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;
use zeroize::Zeroizing;

use cli::{Cli, Command};
use ipc::{OnVault, Request, Response};
use mount::AccessPath;
use output::{
    CreateResult, DeleteResult, Error, ErrorKind, OffResult, OnResult, Outcome, StatusResult,
    VaultState, VaultSummary,
};
use registry::{Registry, VaultEntry};
use rsvault::block::BLOCK_SIZE;
use rsvault::vault::{self, Fill, KdfParams};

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
            quick,
            password_stdin,
        } => create(CreateOptions {
            name,
            size,
            path,
            mount,
            drive,
            quick,
            password_stdin,
            interactive,
            json,
        }),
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
            return hidden(service::run(&group_sid, user_sid.as_deref()));
        }
    };
    match outcome {
        Ok(outcome) => match output::print(&outcome, json) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => output::report_error(&error, json),
        },
        Err(error) => output::report_error(&error, json),
    }
}

/// `%USERPROFILE%\rsvault`: default folder for vault files and mount folders.
fn vault_root() -> io::Result<PathBuf> {
    let home = std::env::var_os("USERPROFILE")
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "USERPROFILE is not set"))?;
    Ok(PathBuf::from(home).join("rsvault"))
}

fn home_default(leaf: String) -> io::Result<PathBuf> {
    Ok(vault_root()?.join(leaf))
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

fn on_vaults() -> Result<Vec<OnVault>, Error> {
    match ipc::request(&Request::Status)? {
        Response::Status(on) => Ok(on),
        Response::Failed { kind, message } => Err(Error::new(kind, message)),
        Response::Done(_) => Err(Error::other("unexpected reply from the service")),
    }
}

fn reply_message(response: Response) -> Result<String, Error> {
    match response {
        Response::Done(message) => Ok(message),
        Response::Failed { kind, message } => Err(Error::new(kind, message)),
        Response::Status(_) => Err(Error::other("the service sent a status reply to a command")),
    }
}

fn pick_registry_vault(
    registry: &Registry,
    name: Option<String>,
    title: &str,
    interactive: console::Interactive,
) -> Result<String, Error> {
    if let Some(name) = name {
        registry.get(&name)?;
        return Ok(name);
    }
    if !interactive.is_interactive() {
        return Err(Error::new(
            ErrorKind::InputNeeded,
            "missing vault name argument: pass <name>",
        ));
    }
    if registry.vaults.is_empty() {
        return Err(Error::other(
            "no vaults; create one with: rsvault create <name>",
        ));
    }
    let labels: Vec<String> = registry
        .vaults
        .iter()
        .map(|entry| format!("{}  {}", entry.name, entry.file.display()))
        .collect();
    let index = console::select(title, &labels)?;
    Ok(registry.vaults[index].name.clone())
}

fn pick_on_vault(
    name: Option<String>,
    title: &str,
    interactive: console::Interactive,
) -> Result<String, Error> {
    let registry = Registry::load()?;
    if let Some(name) = name {
        registry.get(&name)?;
        return Ok(name);
    }
    if !interactive.is_interactive() {
        return Err(Error::new(
            ErrorKind::InputNeeded,
            "missing vault name argument: pass <name>",
        ));
    }
    let on = on_vaults()?;
    if on.is_empty() {
        return Err(Error::other("no vaults are on"));
    }
    let labels: Vec<String> = on.iter().map(|vault| vault.name.clone()).collect();
    let index = console::select(title, &labels)?;
    Ok(on[index].name.clone())
}

fn explorer_path(entry: &VaultEntry) -> PathBuf {
    match entry.drive {
        Some(letter) => PathBuf::from(format!("{letter}:\\")),
        None => entry.mount.clone(),
    }
}

struct CreateOptions {
    name: Option<String>,
    size: Option<u64>,
    path: Option<PathBuf>,
    mount: Option<PathBuf>,
    drive: Option<char>,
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
            registry::validate_name(&name)?;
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
    let default_root = vault_root()?;
    let selected_folder = if path.is_none() && mount.is_none() {
        if interactive.is_interactive() {
            Some(console::prompt_folder(&default_root)?)
        } else {
            Some(default_root)
        }
    } else {
        None
    };
    let file = match path {
        Some(path) => path,
        None => match &selected_folder {
            Some(folder) => folder.join(format!("{name}.rsv")),
            None => home_default(format!("{name}.rsv"))?,
        },
    };
    let mount = match mount {
        Some(mount) => mount,
        None => match &selected_folder {
            Some(folder) => folder.join(&name),
            None => home_default(name.clone())?,
        },
    };
    let entry = VaultEntry {
        file: std::path::absolute(file)?,
        mount: std::path::absolute(mount)?,
        name,
        drive,
    };
    let mut registry = Registry::load()?;
    registry.add(entry.clone())?;
    if entry.file.exists() {
        return Err(Error::new(
            ErrorKind::Conflict,
            format!("{} already exists", entry.file.display()),
        ));
    }
    mount::check_absent_or_empty_folder(&entry.mount)?;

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
    if let Some(parent) = entry.file.parent() {
        fs::create_dir_all(parent)?;
    }
    let fill = if quick { Fill::Sparse } else { Fill::Random };
    let create = || {
        vault::create(
            &entry.file,
            password.as_bytes(),
            size / BLOCK_SIZE as u64,
            KdfParams::default(),
            fill,
        )
    };
    if fill == Fill::Random && interactive.is_interactive() {
        console::spin(
            &format!("filling {} MiB with random-looking data", size >> 20),
            create,
        )?;
    } else {
        if fill == Fill::Random && !json {
            println!("filling {} MiB with random-looking data ...", size >> 20);
        }
        create()?;
    }
    if let Err(e) = registry.save() {
        fs::remove_file(&entry.file)?;
        return Err(e.into());
    }
    Ok(Outcome::Create(CreateResult {
        name: entry.name,
        file: entry.file.display().to_string(),
        mount: entry.mount.display().to_string(),
        drive: entry.drive,
        size_bytes: size,
    }))
}

fn on(
    name: Option<String>,
    password_stdin: bool,
    interactive: console::Interactive,
) -> Result<Outcome, Error> {
    let registry = Registry::load()?;
    let name = pick_registry_vault(&registry, name, "Choose a vault to turn on:", interactive)?;
    let entry = registry.get(&name)?.clone();
    if !password_stdin && !interactive.is_interactive() {
        return Err(Error::new(
            ErrorKind::InputNeeded,
            "missing password: pass --password-stdin",
        ));
    }
    if service::service_pid()?.is_none() {
        return Err(Error::new(
            ErrorKind::ServiceUnavailable,
            "the rsvault service is not running; install rsvault with the MSI installer",
        ));
    }
    if entry.drive.is_none() {
        // Created here, as the user, so the folder is the user's; the service only checks it.
        mount::ensure_empty_folder(&entry.mount)?;
    }
    let password = choose_password(
        &format!("Password for {name}: "),
        password_stdin,
        interactive,
    )?;
    let app_dir = registry::app_dir()?;
    let request = Request::On {
        name: name.clone(),
        app_dir,
        password,
    };
    let response = if interactive.is_interactive() {
        console::spin(&format!("unlocking {name}"), || ipc::request(&request))?
    } else {
        ipc::request(&request)?
    };
    let message = reply_message(response)?;
    if interactive.is_interactive() {
        explorer::open(&explorer_path(&entry))?;
    }
    Ok(Outcome::On(OnResult {
        name,
        path: AccessPath::of(&entry).display(),
        message,
    }))
}

fn off(name: Option<String>, interactive: console::Interactive) -> Result<Outcome, Error> {
    let name = pick_on_vault(name, "Choose a vault to turn off:", interactive)?;
    let registry = Registry::load()?;
    let entry = registry.get(&name)?.clone();
    let message = reply_message(ipc::request(&Request::Off { name: name.clone() })?)?;
    if interactive.is_interactive() {
        explorer::close(&explorer_path(&entry));
    }
    if entry.drive.is_none() && entry.mount.exists() {
        let _ = fs::remove_dir(&entry.mount);
    }
    Ok(Outcome::Off(OffResult { name, message }))
}

fn delete(
    name: Option<String>,
    yes: bool,
    password_stdin: bool,
    interactive: console::Interactive,
) -> Result<Outcome, Error> {
    let mut registry = Registry::load()?;
    let name = pick_registry_vault(&registry, name, "Choose a vault to delete:", interactive)?;
    let entry = registry.get(&name)?.clone();
    if !interactive.is_interactive() {
        if !yes {
            return Err(Error::new(
                ErrorKind::InputNeeded,
                "missing --yes: deleting without a TTY needs --yes",
            ));
        }
        if entry.file.exists() && !password_stdin {
            return Err(Error::new(
                ErrorKind::InputNeeded,
                "missing --password-stdin: deleting without a TTY needs --password-stdin",
            ));
        }
    }
    let is_on = on_vaults()
        .unwrap_or_default()
        .iter()
        .any(|vault| vault.name == name);
    let mut off_message = None;
    if is_on {
        off_message = Some(reply_message(ipc::request(&Request::Off {
            name: name.clone(),
        })?)?);
    }
    if entry.file.exists() {
        let password = choose_password(
            &format!("Password for {name}: "),
            password_stdin,
            interactive,
        )?;
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&entry.file)
            .map_err(|e| Error::other(format!("vault file {}: {e}", entry.file.display())))?;
        if interactive.is_interactive() {
            console::spin(&format!("verifying password for {name}"), || {
                vault::unlock(file, password.as_bytes())
            })?;
        } else {
            vault::unlock(file, password.as_bytes())?;
        }
        fs::remove_file(&entry.file)?;
    }
    if interactive.is_interactive() {
        explorer::close(&explorer_path(&entry));
    }
    if entry.mount.exists() {
        fs::remove_dir(&entry.mount)
            .map_err(|e| Error::other(format!("mount folder {}: {e}", entry.mount.display())))?;
    }
    registry.remove(&name)?;
    registry.save()?;
    Ok(Outcome::Delete(DeleteResult { name, off_message }))
}

fn status(interactive: console::Interactive) -> Result<Outcome, Error> {
    let registry = Registry::load()?;
    if registry.vaults.is_empty() {
        return Ok(Outcome::Status(StatusResult {
            vaults: Vec::new(),
            human: "no vaults; create one with: rsvault create <name>\n".to_owned(),
        }));
    }
    let on = on_vaults();
    let mut vaults = Vec::new();
    let mut rows = Vec::new();
    for entry in &registry.vaults {
        let file_missing = !entry.file.exists();
        let file = if file_missing {
            format!("{} (missing)", entry.file.display())
        } else {
            entry.file.display().to_string()
        };
        let mount = AccessPath::of(entry).display();
        let (state, free_bytes, state_text, free) = match &on {
            Err(error) => (
                VaultState::Unknown,
                None,
                format!("unknown ({error})"),
                "-".to_owned(),
            ),
            Ok(on_vaults) => match on_vaults.iter().find(|vault| vault.name == entry.name) {
                None => (VaultState::Off, None, "off".to_owned(), "-".to_owned()),
                Some(vault) => {
                    let free = vault.free_bytes.map_or_else(
                        || "unknown".to_owned(),
                        |bytes| format!("{:.1} MiB", bytes as f64 / f64::from(1 << 20)),
                    );
                    (VaultState::On, vault.free_bytes, "on".to_owned(), free)
                }
            },
        };
        vaults.push(VaultSummary {
            name: entry.name.clone(),
            state,
            free_bytes,
            file: entry.file.display().to_string(),
            file_missing,
            mount: mount.clone(),
        });
        rows.push(vec![entry.name.clone(), state_text, free, file, mount]);
    }
    let headers = ["NAME", "STATE", "FREE", "FILE", "MOUNT"];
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
