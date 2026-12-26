//! CLI integration tests: non-interactive JSON contract against the built binary in isolated temp envs.

use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

use serde_json::Value;
use vvault::vault::{self, Fill, KdfParams, VaultKind};

const BIN: &str = env!("CARGO_BIN_EXE_vvault");
const PASSWORD: &str = "dummy-pass";
const NAME: &str = "t1";
/// Small, but what this system accepts: a new vault on a Mac is a shared one, at least 32 MiB.
#[cfg(windows)]
const SIZE_MIB: u64 = 8;
#[cfg(not(windows))]
const SIZE_MIB: u64 = 32;
#[cfg(windows)]
const SIZE: &str = "8M";
#[cfg(not(windows))]
const SIZE: &str = "32M";
const CREATE_ARGS: &[&str] = &[
    "create",
    NAME,
    "--size",
    SIZE,
    "--quick",
    "--password-stdin",
    "--json",
];

/// What `status` puts after the mount folder.
#[cfg(windows)]
const FOLDER_END: &str = "\\";
#[cfg(not(windows))]
const FOLDER_END: &str = "";

struct TempEnv {
    dir: PathBuf,
}

impl TempEnv {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("vvault-cli-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp env");
        Self { dir }
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(BIN);
        command
            .args(args)
            .env("APPDATA", &self.dir)
            .env("USERPROFILE", &self.dir)
            .env("HOME", &self.dir)
            .stdin(Stdio::null());
        command
    }

    fn run(&self, args: &[&str]) -> Output {
        self.command(args).output().expect("run vvault")
    }

    fn run_with_stdin(&self, args: &[&str], input: &str) -> Output {
        let mut child = self
            .command(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn vvault");
        child
            .stdin
            .take()
            .expect("piped stdin")
            .write_all(input.as_bytes())
            .expect("write stdin");
        child.wait_with_output().expect("wait for vvault")
    }

    fn vault_file(&self, name: &str) -> PathBuf {
        self.dir.join("vvault").join(format!("{name}.rsv"))
    }

    fn create(&self) -> Output {
        self.run_with_stdin(CREATE_ARGS, &format!("{PASSWORD}\n"))
    }
}

impl Drop for TempEnv {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn json_stdout(output: &Output) -> Value {
    assert!(
        output.status.success(),
        "exit {:?}, stderr: {}",
        output.status.code(),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.stderr.is_empty(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let text = String::from_utf8(output.stdout.clone()).expect("stdout utf-8");
    assert_eq!(text.lines().count(), 1, "stdout is one line: {text:?}");
    serde_json::from_str(&text).expect("stdout is JSON")
}

fn assert_error_json(output: &Output, exit: i32, code: &str) -> String {
    assert_eq!(output.status.code(), Some(exit));
    assert!(
        output.stdout.is_empty(),
        "stdout should be empty: {}",
        String::from_utf8_lossy(&output.stdout)
    );
    let text = String::from_utf8(output.stderr.clone()).expect("stderr utf-8");
    assert_eq!(text.lines().count(), 1, "stderr is one line: {text:?}");
    let doc: Value = serde_json::from_str(&text).expect("stderr is JSON");
    assert_eq!(doc["ok"], Value::Bool(false));
    assert_eq!(doc["error"]["code"], code);
    let message = doc["error"]["message"].as_str().expect("error message");
    assert!(!message.is_empty());
    message.to_owned()
}

#[test]
fn create_status_and_delete_lifecycle() {
    let env = TempEnv::new("lifecycle");

    let created = json_stdout(&env.create());
    assert_eq!(created["ok"], Value::Bool(true));
    assert_eq!(created["command"], "create");
    assert_eq!(created["name"], NAME);
    assert_eq!(created["size_bytes"], SIZE_MIB << 20);
    assert_eq!(created["drive"], Value::Null);
    let file = env.vault_file(NAME);
    assert_eq!(created["file"], file.display().to_string());
    assert_eq!(
        created["mount"],
        env.dir.join("vvault").join(NAME).display().to_string()
    );
    assert!(file.is_file(), "vault file exists at {}", file.display());

    let status = json_stdout(&env.run(&["status", "--json"]));
    assert_eq!(status["ok"], Value::Bool(true));
    assert_eq!(status["command"], "status");
    let vaults = status["vaults"].as_array().expect("vaults array");
    assert_eq!(vaults.len(), 1);
    let vault = &vaults[0];
    assert_eq!(vault["name"], NAME);
    assert_eq!(vault["file_missing"], Value::Bool(false));
    assert_eq!(vault["file"], file.display().to_string());
    assert_eq!(
        vault["mount"],
        format!(
            "{}{FOLDER_END}",
            env.dir.join("vvault").join(NAME).display()
        )
    );
    assert!(vault.get("state").is_some());
    assert!(vault.get("free_bytes").is_some());

    let missing_password = env.run(&["on", NAME, "--json"]);
    let message = assert_error_json(&missing_password, 7, "input_needed");
    assert!(message.contains("--password-stdin"), "{message}");

    let no_yes = env.run(&["delete", NAME, "--json"]);
    let message = assert_error_json(&no_yes, 7, "input_needed");
    assert!(message.contains("--yes"), "{message}");
    assert!(file.is_file(), "file kept after missing --yes");

    let wrong = env.run_with_stdin(
        &["delete", NAME, "--yes", "--password-stdin", "--json"],
        "wrong-pass\n",
    );
    let message = assert_error_json(&wrong, 4, "wrong_password");
    assert!(!message.is_empty());
    assert!(file.is_file(), "file kept after wrong password");

    let deleted = json_stdout(&env.run_with_stdin(
        &["delete", NAME, "--yes", "--password-stdin", "--json"],
        &format!("{PASSWORD}\n"),
    ));
    assert_eq!(deleted["ok"], Value::Bool(true));
    assert_eq!(deleted["command"], "delete");
    assert_eq!(deleted["name"], NAME);
    assert!(!file.exists(), "file removed after delete");

    let status = json_stdout(&env.run(&["status", "--json"]));
    assert_eq!(status["vaults"], Value::Array(Vec::new()));
}

#[test]
fn delete_keeps_everything_when_the_mount_folder_has_files() {
    let env = TempEnv::new("mount-not-empty");
    drop(json_stdout(&env.create()));
    let file = env.vault_file(NAME);
    let mount = env.dir.join("vvault").join(NAME);
    fs::create_dir_all(&mount).expect("create mount folder");
    let foreign = mount.join("mine.txt");
    fs::write(&foreign, "mine").expect("write foreign file");
    let args = ["delete", NAME, "--yes", "--password-stdin", "--json"];
    let line = format!("{PASSWORD}\n");

    let refused = env.run_with_stdin(&args, &line);
    let message = assert_error_json(&refused, 6, "conflict");
    assert!(message.contains("not empty"), "{message}");
    assert!(file.is_file(), "vault file kept");
    assert!(foreign.is_file(), "foreign file kept");
    let status = json_stdout(&env.run(&["status", "--json"]));
    assert_eq!(status["vaults"][0]["name"], NAME);

    fs::remove_file(&foreign).expect("remove foreign file");
    drop(json_stdout(&env.run_with_stdin(&args, &line)));
    assert!(!file.exists(), "vault file removed");
    assert!(!mount.exists(), "mount folder removed");
    let status = json_stdout(&env.run(&["status", "--json"]));
    assert_eq!(status["vaults"], Value::Array(Vec::new()));
}

#[test]
fn a_password_over_8192_bytes_creates_nothing() {
    let env = TempEnv::new("long-password");
    let output = env.run_with_stdin(CREATE_ARGS, &format!("{}\n", "p".repeat(8193)));
    let message = assert_error_json(&output, 1, "other");
    assert!(message.contains("8192"), "{message}");
    assert!(!message.contains("ppp"), "message quotes the password");
    assert!(!env.vault_file(NAME).exists());
    let status = json_stdout(&env.run(&["status", "--json"]));
    assert_eq!(status["vaults"], Value::Array(Vec::new()));
}

#[test]
fn a_password_of_8192_bytes_creates_and_deletes() {
    let env = TempEnv::new("longest-password");
    let line = format!("{}\n", "p".repeat(8192));
    drop(json_stdout(&env.run_with_stdin(CREATE_ARGS, &line)));
    let args = ["delete", NAME, "--yes", "--password-stdin", "--json"];
    drop(json_stdout(&env.run_with_stdin(&args, &line)));
    assert!(!env.vault_file(NAME).exists());
}

#[test]
fn duplicate_name_is_conflict() {
    let env = TempEnv::new("duplicate");
    drop(json_stdout(&env.create()));
    let duplicate = env.create();
    assert_error_json(&duplicate, 6, "conflict");
    assert!(env.vault_file(NAME).is_file());
}

#[test]
fn unknown_vault_is_not_found() {
    let env = TempEnv::new("unknown");
    for args in [
        ["on", "nosuch", "--json"],
        ["off", "nosuch", "--json"],
        ["delete", "nosuch", "--json"],
    ] {
        let output = env.run(&args);
        assert_error_json(&output, 3, "not_found");
    }
}

#[test]
fn non_tty_human_output_has_no_terminal_styles() {
    let env = TempEnv::new("human");
    let file = env.vault_file(NAME);
    let mount = env.dir.join("vvault").join(NAME);

    let create_args = [
        "create",
        NAME,
        "--size",
        SIZE,
        "--quick",
        "--password-stdin",
    ];
    let created = env.run_with_stdin(&create_args, &format!("{PASSWORD}\n"));
    assert_eq!(created.status.code(), Some(0));
    assert!(
        created.stderr.is_empty(),
        "stderr: {}",
        String::from_utf8_lossy(&created.stderr)
    );
    let stdout = String::from_utf8(created.stdout).expect("stdout utf-8");
    assert_eq!(
        stdout,
        format!(
            "created {NAME}: {} ({SIZE_MIB} MiB), mount folder {}\n",
            file.display(),
            mount.display()
        )
    );
    assert!(!stdout.contains('\u{1b}'), "stdout has ANSI: {stdout:?}");

    let status = env.run(&["status"]);
    assert_eq!(status.status.code(), Some(0));
    assert!(status.stderr.is_empty());
    let stdout = String::from_utf8(status.stdout).expect("stdout utf-8");
    assert!(!stdout.contains('\u{1b}'), "stdout has ANSI: {stdout:?}");
    let header = stdout.lines().next().expect("status header line");
    assert_eq!(
        header.split_whitespace().collect::<Vec<_>>(),
        ["NAME", "STATE", "FREE", "FILE", "MOUNT", "KIND"]
    );
    assert!(
        header.contains("  "),
        "header not column-spaced: {header:?}"
    );
    assert!(header.starts_with("NAME"), "header: {header:?}");

    let delete_args = ["delete", NAME, "--yes", "--password-stdin"];
    let deleted = env.run_with_stdin(&delete_args, &format!("{PASSWORD}\n"));
    assert_eq!(deleted.status.code(), Some(0));
    assert!(deleted.stderr.is_empty());
    let stdout = String::from_utf8(deleted.stdout).expect("stdout utf-8");
    assert_eq!(stdout, format!("deleted {NAME}\n"));
    assert!(!stdout.contains('\u{1b}'), "stdout has ANSI: {stdout:?}");
    assert!(!file.exists());
}

#[test]
fn non_tty_human_errors_are_plain_and_exit_7() {
    let env = TempEnv::new("human-errors");
    for args in [
        vec!["create", "--size", SIZE, "--quick"],
        vec!["create", NAME, "--size", SIZE, "--quick"],
    ] {
        let output = env.run(&args);
        assert_eq!(output.status.code(), Some(7), "args: {args:?}");
        assert!(
            output.stdout.is_empty(),
            "stdout: {}",
            String::from_utf8_lossy(&output.stdout)
        );
        let stderr = String::from_utf8(output.stderr).expect("stderr utf-8");
        assert!(stderr.starts_with("error: "), "stderr: {stderr:?}");
        assert!(!stderr.contains('\u{1b}'), "stderr has ANSI: {stderr:?}");
        assert!(!stderr.trim_start().starts_with('{'), "stderr: {stderr:?}");
        assert_eq!(stderr.lines().count(), 1, "stderr: {stderr:?}");
    }
}

#[test]
fn missing_name_with_closed_stdin_is_input_needed() {
    let env = TempEnv::new("missing-name");
    let create = env.run(&["create", "--json"]);
    let message = assert_error_json(&create, 7, "input_needed");
    assert!(message.contains("vault name"), "{message}");
    assert!(message.contains("<name>"), "{message}");

    for args in [["on", "--json"], ["off", "--json"], ["delete", "--json"]] {
        let output = env.run(&args);
        let message = assert_error_json(&output, 7, "input_needed");
        assert!(message.contains("vault name"), "{message}");
    }
}

/// Real mounts are in `mac_mount.rs`. This is refused before anything is mounted.
#[cfg(target_os = "macos")]
#[test]
fn a_mount_folder_that_others_can_reach_is_refused() {
    use std::os::unix::fs::PermissionsExt;
    let open = |folder: &std::path::Path, mode| {
        fs::set_permissions(folder, fs::Permissions::from_mode(mode)).expect("set the mode");
    };
    let env = TempEnv::new("mac-open-folder");
    let shared = env.dir.join("shared");
    fs::create_dir(&shared).expect("create a folder");
    open(&shared, 0o755);
    let mount = shared.join("photos").display().to_string();
    let args = [CREATE_ARGS, &["--mount", &mount]].concat();
    let message = assert_error_json(
        &env.run_with_stdin(&args, &format!("{PASSWORD}\n")),
        1,
        "other",
    );
    assert!(message.contains("chmod 700"), "{message}");
    assert!(!env.vault_file(NAME).exists());

    // Vault makes its own folder closed. Opened later, it holds up `on`.
    drop(json_stdout(&env.create()));
    let folder = env.dir.join("vvault");
    let mode = fs::metadata(&folder)
        .expect("the folder")
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o700);
    open(&folder, 0o755);
    let on = env.run_with_stdin(
        &["on", NAME, "--password-stdin", "--json"],
        &format!("{PASSWORD}\n"),
    );
    let message = assert_error_json(&on, 1, "other");
    assert!(message.contains("chmod 700"), "{message}");
    let status = json_stdout(&env.run(&["status", "--json"]));
    assert_eq!(status["vaults"][0]["state"], "off");
}

/// The kind of a vault that nobody asked anything about.
const NATIVE: &str = if cfg!(windows) { "ntfs" } else { "shared" };

/// A vault file made elsewhere, outside the folder that new vaults go to. Cheap to unlock and never turned on.
fn made_elsewhere(env: &TempEnv, file_name: &str, kind: VaultKind) -> PathBuf {
    let path = env.dir.join(file_name);
    let kdf = KdfParams {
        m_cost_kib: 64,
        t_cost: 1,
        p_cost: 1,
    };
    vault::create(&path, b"dummy-pass", 64, kind, kdf, Fill::Sparse).expect("create a vault");
    path
}

#[test]
fn a_shared_vault_is_made_on_request_and_status_names_the_kind() {
    let env = TempEnv::new("shared");
    let args = [
        "create",
        NAME,
        "--size",
        "32M",
        "--shared",
        "--quick",
        "--password-stdin",
        "--json",
    ];
    drop(json_stdout(
        &env.run_with_stdin(&args, &format!("{PASSWORD}\n")),
    ));
    let status = json_stdout(&env.run(&["status", "--json"]));
    assert_eq!(status["vaults"][0]["kind"], "shared");

    fs::write(env.vault_file(NAME), "no longer a vault").expect("overwrite");
    let status = json_stdout(&env.run(&["status", "--json"]));
    assert_eq!(status["vaults"][0]["kind"], Value::Null);
}

#[test]
fn a_vault_without_the_option_has_the_kind_of_the_system() {
    let env = TempEnv::new("native-kind");
    drop(json_stdout(&env.create()));
    let status = json_stdout(&env.run(&["status", "--json"]));
    assert_eq!(status["vaults"][0]["kind"], NATIVE);
}

#[test]
fn a_shared_vault_under_32_mib_is_refused() {
    let env = TempEnv::new("shared-small");
    let args = [
        "create",
        NAME,
        "--size",
        "31M",
        "--shared",
        "--password-stdin",
        "--json",
    ];
    let output = env.run_with_stdin(&args, &format!("{PASSWORD}\n"));
    let message = assert_error_json(&output, 1, "other");
    assert!(message.contains("32 MiB"), "{message}");
    assert!(!env.vault_file(NAME).exists());
}

#[cfg(not(windows))]
#[test]
fn a_drive_letter_is_refused_where_there_are_none() {
    let env = TempEnv::new("drive");
    let args = [CREATE_ARGS, &["--drive", "R"]].concat();
    let output = env.run_with_stdin(&args, &format!("{PASSWORD}\n"));
    let message = assert_error_json(&output, 1, "other");
    assert!(message.contains("--drive"), "{message}");
    assert!(!env.vault_file(NAME).exists());
}

#[test]
fn add_lists_a_shared_vault_without_its_password() {
    let env = TempEnv::new("add-shared");
    let file = made_elsewhere(&env, "Photos.rsv", VaultKind::Shared);
    let path = file.display().to_string();

    let added = json_stdout(&env.run(&["add", &path, "--json"]));
    assert_eq!(added["command"], "add");
    assert_eq!(added["name"], "photos");
    assert_eq!(added["file"], path);
    assert_eq!(added["kind"], "shared");
    assert_eq!(added["size_bytes"], 64 * 512);
    let mount = env.dir.join("vvault").join("photos");
    assert_eq!(added["mount"], mount.display().to_string());
    let status = json_stdout(&env.run(&["status", "--json"]));
    assert_eq!(status["vaults"][0]["name"], "photos");
    assert_eq!(status["vaults"][0]["kind"], "shared");

    let again = env.run(&["add", &path, "--name", "other", "--json"]);
    assert_error_json(&again, 6, "conflict");

    // It is a vault of this list like any other.
    let args = ["delete", "photos", "--yes", "--password-stdin", "--json"];
    drop(json_stdout(
        &env.run_with_stdin(&args, &format!("{PASSWORD}\n")),
    ));
    assert!(!file.exists());
}

#[test]
fn add_takes_a_name_when_the_file_name_cannot_be_one() {
    let env = TempEnv::new("add-name");
    let path = made_elsewhere(&env, "My Photos.rsv", VaultKind::Shared)
        .display()
        .to_string();
    let message = assert_error_json(&env.run(&["add", &path, "--json"]), 1, "other");
    assert!(message.contains("--name"), "{message}");
    let added = json_stdout(&env.run(&["add", &path, "--name", "mine", "--json"]));
    assert_eq!(added["name"], "mine");
}

#[cfg(windows)]
#[test]
fn add_lists_an_ntfs_vault_on_windows() {
    let env = TempEnv::new("add-ntfs");
    let path = made_elsewhere(&env, "old.rsv", VaultKind::Ntfs);
    let added = json_stdout(&env.run(&["add", &path.display().to_string(), "--json"]));
    assert_eq!(added["kind"], "ntfs");
}

#[cfg(not(windows))]
#[test]
fn add_refuses_an_ntfs_vault_where_it_cannot_open() {
    let env = TempEnv::new("add-ntfs");
    let path = made_elsewhere(&env, "old.rsv", VaultKind::Ntfs);
    let output = env.run(&["add", &path.display().to_string(), "--json"]);
    let message = assert_error_json(&output, 1, "other");
    assert!(message.contains("only on Windows"), "{message}");
    let status = json_stdout(&env.run(&["status", "--json"]));
    assert_eq!(status["vaults"], Value::Array(Vec::new()));
}

/// Registered by hand, as this system does not add one.
#[cfg(not(windows))]
#[test]
fn a_listed_ntfs_vault_is_refused_before_the_password() {
    let env = TempEnv::new("listed-ntfs");
    let file = made_elsewhere(&env, "old.rsv", VaultKind::Ntfs);
    let app = env.dir.join("Library/Application Support/vvault");
    fs::create_dir_all(&app).expect("app folder");
    let entry = format!(
        "[[vault]]\nname = \"old\"\nfile = '{}'\nmount = '{}'\n",
        file.display(),
        env.dir.join("old").display()
    );
    fs::write(app.join("vaults.toml"), entry).expect("write the list");

    for args in [
        &["on", "old", "--password-stdin", "--json"][..],
        &["delete", "old", "--yes", "--password-stdin", "--json"],
    ] {
        // No password is given: the refusal comes first.
        let message = assert_error_json(&env.run_with_stdin(args, ""), 1, "other");
        assert!(message.contains("only on Windows"), "{message}");
    }
    assert!(file.is_file());
}

#[test]
fn add_refuses_what_is_not_a_whole_vault() {
    let env = TempEnv::new("add-broken");
    let text = env.dir.join("notes.rsv");
    fs::write(&text, "not a vault").expect("write");
    let cut = made_elsewhere(&env, "cut.rsv", VaultKind::Shared);
    fs::OpenOptions::new()
        .write(true)
        .open(&cut)
        .and_then(|file| file.set_len(1 << 20))
        .expect("cut the file short");
    for path in [text, cut] {
        let output = env.run(&["add", &path.display().to_string(), "--json"]);
        assert_error_json(&output, 1, "other");
    }

    let missing = env.dir.join("none.rsv").display().to_string();
    assert_error_json(&env.run(&["add", &missing, "--json"]), 3, "not_found");
    let message = assert_error_json(&env.run(&["add", "--json"]), 7, "input_needed");
    assert!(message.contains("<file>"), "{message}");
    let status = json_stdout(&env.run(&["status", "--json"]));
    assert_eq!(status["vaults"], Value::Array(Vec::new()));
}
