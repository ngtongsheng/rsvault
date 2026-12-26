//! CLI integration tests: non-interactive JSON contract against the built binary in isolated temp envs.

use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

use serde_json::Value;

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
        ["NAME", "STATE", "FREE", "FILE", "MOUNT"]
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
