//! Vaults that are really turned on, on a Mac: `cargo test --test mac_mount -- --ignored`. Needs macOS 27 and somebody
//! logged in at the screen. Every test has a home folder of its own, so no vault of the user is touched.
#![cfg(target_os = "macos")]

use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use vvault::block::{BLOCK_SIZE, BlockDevice};

const BIN: &str = env!("CARGO_BIN_EXE_vvault");
const PASSWORD: &str = "dummy-pass-of-mac-mount";

/// Vaults of different home folders do not wait for each other, and a guard refuses what may be its disk.
static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

struct Home {
    dir: PathBuf,
    _turn: MutexGuard<'static, ()>,
}

impl Home {
    fn new(name: &str) -> Self {
        let turn = ONE_AT_A_TIME.lock().unwrap_or_else(PoisonError::into_inner);
        let dir = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("vvault-mount-{}-{name}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        Self { dir, _turn: turn }
    }

    fn start(&self, args: &[&str]) -> Child {
        let mut child = Command::new(BIN)
            .args(args)
            .env("HOME", &self.dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // A command that does not read it may have ended.
        let _ = writeln!(child.stdin.take().unwrap(), "{PASSWORD}");
        child
    }

    fn run(&self, args: &[&str]) -> Output {
        self.start(args).wait_with_output().unwrap()
    }

    fn ok(&self, args: &[&str]) -> String {
        let output = self.run(args);
        let errors = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{args:?}: {errors}");
        String::from_utf8(output.stdout).unwrap()
    }

    fn fails(&self, args: &[&str]) -> String {
        let output = self.run(args);
        assert!(!output.status.success(), "{args:?} worked");
        String::from_utf8(output.stderr).unwrap()
    }

    fn create(&self, name: &str) {
        self.ok(&[
            "create",
            name,
            "--size",
            "32M",
            "--quick",
            "--password-stdin",
        ]);
    }

    fn on(&self, name: &str) {
        self.ok(&["on", name, "--password-stdin"]);
        assert!(is_mounted(&self.folder(name)), "{name} is not mounted");
    }

    fn off(&self, name: &str) {
        assert_eq!(self.ok(&["off", name]), format!("{name} is off\n"));
        assert!(!self.folder(name).exists(), "the mount folder stays");
    }

    fn folder(&self, name: &str) -> PathBuf {
        self.dir.join("vvault").join(name)
    }

    fn file(&self, name: &str) -> PathBuf {
        self.dir.join("vvault").join(format!("{name}.rsv"))
    }

    fn is_on(&self, name: &str) -> bool {
        let status = self.ok(&["status"]);
        let line = status.lines().find(|line| line.starts_with(name)).unwrap();
        line.split_whitespace().nth(1) == Some("on")
    }

    /// The run folders of the vaults that are on.
    fn runs(&self) -> Vec<PathBuf> {
        let all = self
            .dir
            .join("Library/Application Support/vvault/on.noindex");
        let entries = fs::read_dir(all)
            .unwrap()
            .map(|entry| entry.unwrap().path());
        entries.filter(|path| path.is_dir()).collect()
    }

    /// The processes that this home's vaults left, and what they mounted or attached.
    fn left(&self) -> Vec<String> {
        let ours = self.dir.display().to_string();
        let mut left: Vec<String> = [
            printed("/sbin/mount", &[]),
            printed("/usr/bin/hdiutil", &["info"]),
            printed("/bin/ps", &["-axo", "command"]),
        ]
        .iter()
        .flat_map(|text| text.lines())
        .filter(|line| line.contains(&ours))
        .map(str::to_owned)
        .collect();
        left.extend(self.runs().iter().map(|path| path.display().to_string()));
        left
    }

    fn assert_nothing_left(&self) {
        assert_eq!(self.left(), [""; 0]);
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        for vault in fs::read_dir(self.dir.join("vvault")).into_iter().flatten() {
            let vault = vault.unwrap().path();
            if vault.extension().is_some() {
                let name = vault.file_stem().unwrap().to_str().unwrap();
                self.run(&["off", name]);
            }
        }
        // Never through a mount that is still there.
        if self.left().is_empty() {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }
}

fn printed(program: &str, args: &[&str]) -> String {
    let output = Command::new(program).args(args).output().unwrap();
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn is_mounted(folder: &Path) -> bool {
    printed("/sbin/mount", &[]).contains(&format!(" on {} (exfat", folder.display()))
}

fn content(length: usize, seed: usize) -> Vec<u8> {
    (0..length).map(|i| ((i * 31 + seed) % 251) as u8).collect()
}

/// The unlocked disk of a vault that is off.
fn disk_of(vault: &Path) -> impl BlockDevice {
    let file = File::options().read(true).write(true).open(vault).unwrap();
    vvault::vault::unlock(file, PASSWORD.as_bytes()).unwrap()
}

#[test]
#[ignore = "mounts a real volume"]
fn files_are_there_again_after_off_and_on() {
    let home = Home::new("round-trip");
    home.create("holiday-pictures");
    home.on("holiday-pictures");
    let folder = home.folder("holiday-pictures");
    let files = [
        ("note.txt", content(12, 1)),
        ("sub/内层/naïve résumé.bin", content(5 << 20, 2)),
        ("empty", Vec::new()),
    ];
    fs::create_dir_all(folder.join("sub/内层")).unwrap();
    for (name, bytes) in &files {
        fs::write(folder.join(name), bytes).unwrap();
    }
    fs::write(folder.join("gone.txt"), "x").unwrap();
    fs::remove_file(folder.join("gone.txt")).unwrap();
    assert!(home.is_on("holiday-pictures"));
    let refused = home.fails(&["on", "holiday-pictures", "--password-stdin"]);
    assert!(refused.contains("already on"), "{refused}");
    home.off("holiday-pictures");
    home.assert_nothing_left();
    assert!(!home.is_on("holiday-pictures"));

    let vault = fs::read(home.file("holiday-pictures")).unwrap();
    let piece = &files[1].1[..64];
    assert!(!vault.windows(piece.len()).any(|bytes| bytes == piece));

    home.on("holiday-pictures");
    for (name, bytes) in &files {
        assert!(fs::read(folder.join(name)).unwrap() == *bytes, "{name}");
    }
    assert!(!folder.join("gone.txt").exists());
    // Deleting turns it off, but not before the password was right.
    let wrong = home.dir.join("wrong");
    fs::write(&wrong, "wrong\n").unwrap();
    let delete = ["delete", "holiday-pictures", "--yes", "--password-stdin"];
    let refused = Command::new(BIN)
        .args(delete)
        .env("HOME", &home.dir)
        .stdin(File::open(&wrong).unwrap())
        .output()
        .unwrap();
    assert_eq!(refused.status.code(), Some(4));
    assert!(home.is_on("holiday-pictures"));
    home.ok(&delete);
    assert!(!folder.exists() && !home.file("holiday-pictures").exists());
    home.assert_nothing_left();
}

#[test]
#[ignore = "mounts a real volume"]
fn two_vaults_are_on_at_once_and_one_file_only_once() {
    let home = Home::new("two");
    home.create("a");
    home.create("b");
    // The same file by another path.
    let alias = home.dir.join("alias.rsv");
    let other = home.dir.join("vvault/c").display().to_string();
    home.ok(&[
        "create",
        "c",
        "--size",
        "32M",
        "--quick",
        "--password-stdin",
        "--path",
        alias.to_str().unwrap(),
        "--mount",
        &other,
    ]);
    fs::remove_file(&alias).unwrap();
    std::os::unix::fs::symlink(home.file("a"), &alias).unwrap();

    // Both at the same time: one waits for the other.
    let opening = ["a", "b"].map(|name| home.start(&["on", name, "--password-stdin"]));
    for child in opening {
        let output = child.wait_with_output().unwrap();
        let errors = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{errors}");
    }
    let refused = home.fails(&["on", "c", "--password-stdin"]);
    assert!(refused.contains("already on"), "{refused}");
    assert!(!home.is_on("c"));
    for (name, seed) in [("a", 1), ("b", 2)] {
        fs::write(home.folder(name).join("x"), content(100_000, seed)).unwrap();
    }
    home.off("a");
    assert!(home.is_on("b") && !home.is_on("a"));
    assert!(fs::read(home.folder("b").join("x")).unwrap() == content(100_000, 2));
    // With another guard at work.
    home.on("a");
    assert!(fs::read(home.folder("a").join("x")).unwrap() == content(100_000, 1));
    home.off("b");
    home.off("a");
    home.assert_nothing_left();
}

#[test]
#[ignore = "mounts a real volume"]
fn the_owner_is_told_when_a_file_was_replaced_or_a_volume_taken_away() {
    let home = Home::new("told");
    home.create("a");
    let older = fs::read(home.file("a")).unwrap();
    home.on("a");
    fs::write(home.folder("a").join("new.txt"), "new").unwrap();
    fs::remove_file(home.file("a")).unwrap();
    fs::write(home.file("a"), &older).unwrap();
    let told = home.fails(&["off", "a"]);
    let saved = told
        .split_once("is saved as ")
        .and_then(|(_, rest)| rest.split_once(". Add it"))
        .expect(&told)
        .0;
    assert_eq!(home.ok(&["off", "a"]), "a is not on\n");
    home.assert_nothing_left();
    assert!(fs::read(home.file("a")).unwrap() == older);
    home.ok(&["add", saved, "--name", "b"]);
    home.on("b");
    assert_eq!(fs::read(home.folder("b").join("new.txt")).unwrap(), b"new");

    let folder = home.folder("b").display().to_string();
    printed("/sbin/umount", &["-f", &folder]);
    let deadline = Instant::now() + Duration::from_secs(30);
    while !home.left().is_empty() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(100));
    }
    let said = home.run(&["on", "b", "--password-stdin"]);
    let said = String::from_utf8([said.stdout, said.stderr].concat()).unwrap();
    assert!(said.contains("took its volume away"), "{said}");
    assert_eq!(fs::read(home.folder("b").join("new.txt")).unwrap(), b"new");
    home.off("b");
    home.assert_nothing_left();
}

#[test]
#[ignore = "mounts a real volume"]
fn a_vault_in_use_stays_on() {
    let home = Home::new("busy");
    home.create("a");
    home.on("a");
    let file = home.folder("a").join("open.txt");
    let mut open = File::create(&file).unwrap();
    let refused = home.fails(&["off", "a"]);
    assert!(refused.contains("in use"), "{refused}");
    // Not through Vault either.
    let folder = home.folder("a").display().to_string();
    for _ in 0..20 {
        let unmount = Command::new("/sbin/umount").arg(&folder).output().unwrap();
        assert!(!unmount.status.success());
    }
    // Longer than the server takes to close a vault that it believes gone.
    thread::sleep(Duration::from_secs(1));
    assert!(home.is_on("a"));
    open.write_all(b"still works").unwrap();
    assert_eq!(fs::read(&file).unwrap(), b"still works");
    drop(open);
    home.off("a");
    home.on("a");
    assert_eq!(fs::read(&file).unwrap(), b"still works");
    home.off("a");
    home.assert_nothing_left();
}

/// Kills the process that serves the only vault that is on, by the number it left, and if asked its guard too.
fn kill_server(home: &Home, with_guard: bool) {
    let run = home.runs().pop().expect("a vault is on");
    let server = fs::read_to_string(run.join("lock")).unwrap();
    let mut pids = vec![server.clone()];
    if with_guard {
        pids.push(
            printed("/usr/bin/pgrep", &["-P", &server])
                .trim()
                .to_owned(),
        );
    }
    let status = Command::new("/bin/kill").arg("-9").args(&pids).status();
    assert!(status.unwrap().success());
}

#[test]
#[ignore = "mounts a real volume and kills two servers"]
fn a_killed_server_is_cleaned_up_after() {
    let home = Home::new("killed");
    home.create("a");
    home.on("a");
    let file = home.folder("a").join("saved.bin");
    let saved = content(300_000, 3);
    let write = |bytes: &[u8]| {
        let mut out = File::create(&file).unwrap();
        out.write_all(bytes).unwrap();
        out.sync_all().unwrap();
    };
    write(&saved);

    kill_server(&home, false);
    assert!(!home.is_on("a"));
    let cleaned = home.ok(&["off", "a"]);
    assert!(cleaned.contains("cleaned up"), "{cleaned}");
    // The guard outlived the server, and what it started may still be ending.
    let deadline = Instant::now() + Duration::from_secs(10);
    while !home.left().is_empty() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(100));
    }
    home.assert_nothing_left();
    // Marked as in use, so it is repaired first.
    home.on("a");
    assert!(fs::read(&file).unwrap() == saved);
    let saved = content(400_000, 4);
    write(&saved);

    // As after a logout, which ends the guard too. The next `on` cleans up by itself.
    kill_server(&home, true);
    assert!(!home.is_on("a"));
    home.on("a");
    assert!(fs::read(&file).unwrap() == saved);
    home.off("a");
    home.assert_nothing_left();
}

#[test]
#[ignore = "starts the process that serves a vault"]
fn a_disk_with_something_else_is_not_formatted() {
    let home = Home::new("foreign");
    // Not a partition table; a table without a volume; and a volume that lost its first sectors.
    home.create("a");
    home.on("a");
    home.off("a");
    let good = fs::read(home.file("a")).unwrap();
    let changes: [(u64, u8); 3] = [(0, 0x41), (128, 0x41), (128, 0)];
    for (sector, byte) in changes {
        fs::write(home.file("a"), &good).unwrap();
        disk_of(&home.file("a"))
            .write_blocks(sector, &[byte; BLOCK_SIZE])
            .unwrap();
        let before = fs::read(home.file("a")).unwrap();
        let refused = home.fails(&["on", "a", "--password-stdin"]);
        assert!(refused.contains("nothing was changed"), "{refused}");
        assert!(fs::read(home.file("a")).unwrap() == before, "{sector}");
        home.assert_nothing_left();
    }
}

#[test]
#[ignore = "mounts a real volume"]
fn the_password_is_in_no_argument_or_environment() {
    let home = Home::new("ps");
    home.create("a");
    let mut on = home.start(&["on", "a", "--password-stdin"]);
    let (mut looks, mut saw_server) = (0, false);
    let started = Instant::now();
    while on.try_wait().unwrap().is_none() && started.elapsed() < Duration::from_secs(120) {
        // With the environment of our own processes.
        let processes = printed("/bin/ps", &["-axEww", "-o", "command"]);
        assert!(!processes.contains(PASSWORD));
        saw_server |= processes.contains("vvault serve");
        looks += 1;
        thread::sleep(Duration::from_millis(20));
    }
    assert!(on.wait().unwrap().success());
    assert!(
        looks > 5 && saw_server,
        "{looks} looks, server {saw_server}"
    );
    let log = fs::read_to_string(home.runs()[0].join("log")).unwrap();
    assert!(!log.is_empty() && !log.contains(PASSWORD));
    home.off("a");
}
