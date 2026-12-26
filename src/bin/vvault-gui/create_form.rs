//! What is typed into the "New vault" dialog, and the checks before it becomes a request.

use std::path::PathBuf;

use vvault::ops::{self, NewVault};
use vvault::ui::Password;
use zeroize::Zeroizing;

use crate::{ON_A_MAC, drive_letters};

const DEFAULT_SIZE: &str = "1";
pub const NO_FREE_LETTER: &str = "No drive letter is free.";
pub const STEPS: usize = 3;

/// The vault file, mount folder and drive letter of a new vault.
type Location = (Option<PathBuf>, Option<PathBuf>, Option<char>);

/// The pages of the dialog, in order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// Name and size.
    Name,
    /// Folder or drive.
    Place,
    Password,
}

impl Step {
    /// Counted from 1.
    pub fn number(self) -> usize {
        self as usize + 1
    }

    fn previous(self) -> Option<Self> {
        match self {
            Self::Name => None,
            Self::Place => Some(Self::Name),
            Self::Password => Some(Self::Place),
        }
    }
}

/// The binary units the CLI calls M, G and T.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SizeUnit {
    Mb,
    Gb,
    Tb,
}

impl SizeUnit {
    /// One unit is `1 << shift` bytes.
    fn shift(self) -> u32 {
        match self {
            Self::Mb => 20,
            Self::Gb => 30,
            Self::Tb => 40,
        }
    }
}

/// Which systems can turn the new vault on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpensOn {
    Windows,
    WindowsAndMac,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShowAs {
    Folder,
    Drive,
}

pub struct CreateForm {
    pub step: Step,
    /// Set when the step changes, until the dialog has seen it.
    step_changed: bool,
    pub name: String,
    /// The digits of the size, counted in `unit`.
    pub size: String,
    pub unit: SizeUnit,
    /// Made on a Mac: there is no drive letter to pick, and every vault opens on Windows too.
    pub mac: bool,
    /// The choice on Windows.
    pub opens_on: OpensOn,
    pub show_as: ShowAs,
    /// Where the vault file and the mount folder go when the vault appears as a folder.
    pub folder: PathBuf,
    pub free_letters: Vec<char>,
    pub letter: Option<char>,
    pub password: Password,
    pub repeat: Password,
    pub error: Option<String>,
}

impl CreateForm {
    pub fn new(folder: PathBuf, free_letters: Vec<char>) -> Self {
        Self {
            step: Step::Name,
            step_changed: false,
            name: String::new(),
            size: DEFAULT_SIZE.to_owned(),
            unit: SizeUnit::Gb,
            mac: ON_A_MAC,
            opens_on: OpensOn::Windows,
            show_as: ShowAs::Folder,
            folder,
            letter: drive_letters::preselect(&free_letters),
            free_letters,
            password: Password::default(),
            repeat: Password::default(),
            error: None,
        }
    }

    fn shared(&self) -> bool {
        self.mac || self.opens_on == OpensOn::WindowsAndMac
    }

    /// The name as it will be stored.
    pub fn vault_name(&self) -> String {
        self.name.trim().to_lowercase()
    }

    /// The main button. A step that passes its check opens the next one. The last step checks all of them, opens
    /// the first that fails, and else hands over the vault to create and its password.
    pub fn advance(&mut self, taken: &[&str]) -> Option<(NewVault, Zeroizing<String>)> {
        match self.step {
            Step::Name => match self.name_and_size(taken) {
                Ok(_) => self.open(Step::Place),
                Err(why) => self.refuse(Step::Name, why),
            },
            Step::Place => match self.place(&self.vault_name()) {
                Ok(_) => self.open(Step::Password),
                Err(why) => self.refuse(Step::Place, why),
            },
            Step::Password => match self.request(taken) {
                Ok(request) => {
                    self.error = None;
                    return Some(request);
                }
                Err((step, why)) => self.refuse(step, why),
            },
        }
        None
    }

    /// One step back, keeping what was typed. False on the first step, which has nothing before it.
    pub fn back(&mut self) -> bool {
        let Some(step) = self.step.previous() else {
            return false;
        };
        self.open(step);
        true
    }

    /// True once after the step has changed.
    pub fn take_step_change(&mut self) -> bool {
        std::mem::take(&mut self.step_changed)
    }

    fn open(&mut self, step: Step) {
        self.step_changed |= step != self.step;
        self.step = step;
        self.error = None;
    }

    fn refuse(&mut self, step: Step, why: String) {
        self.open(step);
        // The place for the drive grid already says that no letter is free.
        self.error = (why != NO_FREE_LETTER).then_some(why);
    }

    /// The vault to create and its password. The password fields are emptied only when every step passes.
    fn request(&mut self, taken: &[&str]) -> Result<(NewVault, Zeroizing<String>), (Step, String)> {
        let (name, size) = self.name_and_size(taken).map_err(|why| (Step::Name, why))?;
        let (file, mount, drive) = self.place(&name).map_err(|why| (Step::Place, why))?;
        self.check_password().map_err(|why| (Step::Password, why))?;
        self.repeat.wipe();
        let new = NewVault {
            name,
            size,
            file,
            mount,
            drive,
            shared: self.shared(),
        };
        Ok((new, self.password.take()))
    }

    /// The first step's check: the CLI's rules for names and sizes, in the window's words.
    fn name_and_size(&self, taken: &[&str]) -> Result<(String, u64), String> {
        let name = self.vault_name();
        if name.is_empty() {
            return Err("Enter a name.".to_owned());
        }
        if ops::validate_name(&name).is_err() {
            return Err("Use A-Z, 0-9 and inner -, at most 32 characters.".to_owned());
        }
        if taken.contains(&name.as_str()) {
            return Err("That name is taken.".to_owned());
        }
        let size = self.size_bytes()?;
        // On Windows the choice comes on the next step, which checks the size for it.
        if self.mac {
            self.check_shared_size(size)?;
        }
        Ok((name, size))
    }

    fn size_bytes(&self) -> Result<u64, String> {
        if self.size.is_empty() {
            return Err("Enter a size.".to_owned());
        }
        // The field takes only digits, so a number fails to parse only when it is too large.
        let bytes = self
            .size
            .parse::<u64>()
            .ok()
            .and_then(|count| count.checked_mul(1 << self.unit.shift()))
            .ok_or("That size is too large.")?;
        if bytes < ops::MIN_SIZE {
            return Err(format!("The smallest vault is {} MB.", ops::MIN_SIZE >> 20));
        }
        Ok(bytes)
    }

    fn check_shared_size(&self, size: u64) -> Result<(), String> {
        if size > ops::MAX_SHARED_SIZE {
            return Err("That size is too large.".to_owned());
        }
        if size < ops::MIN_SHARED_SIZE {
            let smallest = ops::MIN_SHARED_SIZE >> 20;
            return Err(match self.mac {
                true => format!("The smallest vault is {smallest} MB."),
                false => format!("A vault for Windows and Mac is at least {smallest} MB."),
            });
        }
        Ok(())
    }

    /// The second step's check: the vault file, mount folder and drive letter of a vault called `name`, and on Windows
    /// whether its size goes with the systems it is for.
    fn place(&self, name: &str) -> Result<Location, String> {
        if self.shared() {
            self.check_shared_size(self.size_bytes()?)?;
        }
        let show_as = if self.mac {
            ShowAs::Folder
        } else {
            self.show_as
        };
        match show_as {
            ShowAs::Folder => Ok((
                Some(self.folder.join(format!("{name}.rsv"))),
                Some(self.folder.join(name)),
                None,
            )),
            ShowAs::Drive => {
                let letter = self.letter.ok_or(NO_FREE_LETTER)?;
                Ok((None, None, Some(letter)))
            }
        }
    }

    fn check_password(&self) -> Result<(), String> {
        if self.password.is_empty() {
            return Err("Enter a password.".to_owned());
        }
        if !self.password.matches(&self.repeat) {
            return Err("The passwords do not match.".to_owned());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A filled form for a vault of `size` MB.
    fn form(name: &str, size: &str) -> CreateForm {
        let mut form = CreateForm::new(PathBuf::from(r"C:\vaults"), vec!['D', 'R']);
        form.mac = false;
        form.name = name.to_owned();
        form.size = size.to_owned();
        form.unit = SizeUnit::Mb;
        form.password.insert("dummy", 0);
        form.repeat.insert("dummy", 0);
        form
    }

    /// Presses the last step's button and returns the step and the reason it lands on.
    fn refusal(mut form: CreateForm) -> (Step, String) {
        form.step = Step::Password;
        assert!(form.advance(&["taken"]).is_none());
        assert!(!form.password.is_empty(), "the password stays for a retry");
        (form.step, form.error.expect("told why"))
    }

    fn accepted(form: &mut CreateForm) -> (NewVault, Zeroizing<String>) {
        form.step = Step::Password;
        form.advance(&[]).expect("accepted")
    }

    #[test]
    fn refuses_bad_names() {
        let told = |name: &str| refusal(form(name, "8"));
        let name_step = |why: &str| (Step::Name, why.to_owned());
        for name in ["", "  "] {
            assert_eq!(told(name), name_step("Enter a name."), "{name:?}");
        }
        let rule = name_step("Use A-Z, 0-9 and inner -, at most 32 characters.");
        for name in ["-a", "a-", "a b", "a_b", &"x".repeat(33)] {
            assert_eq!(told(name), rule, "{name:?}");
        }
        assert_eq!(told("TAKEN"), name_step("That name is taken."));
    }

    #[test]
    fn counts_the_size_in_the_chosen_unit() {
        for (size, unit, bytes) in [
            ("8", SizeUnit::Mb, 8 << 20),
            ("1", SizeUnit::Gb, 1 << 30),
            ("2", SizeUnit::Tb, 2 << 40),
        ] {
            let mut form = form("a", size);
            form.unit = unit;
            assert_eq!(accepted(&mut form).0.size, bytes, "{size} {unit:?}");
        }
    }

    #[test]
    fn starts_at_one_gigabyte() {
        let form = CreateForm::new(PathBuf::from(r"C:\vaults"), vec![]);
        assert_eq!((form.size.as_str(), form.unit), ("1", SizeUnit::Gb));
        assert_eq!(form.size_bytes(), Ok(1 << 30));
    }

    #[test]
    fn refuses_bad_sizes() {
        let smallest = "The smallest vault is 8 MB.";
        let too_large = "That size is too large.";
        for (size, unit, why) in [
            ("", SizeUnit::Gb, "Enter a size."),
            ("7", SizeUnit::Mb, smallest),
            ("0", SizeUnit::Gb, smallest),
            // Too large for the number itself, then only once counted in bytes.
            ("99999999999999999999", SizeUnit::Mb, too_large),
            ("99999999999999999", SizeUnit::Tb, too_large),
        ] {
            let mut form = form("a", size);
            form.unit = unit;
            let told = refusal(form);
            assert_eq!(told, (Step::Name, why.to_owned()), "{size:?} {unit:?}");
        }
    }

    #[test]
    fn refuses_an_empty_or_unrepeated_password() {
        let mut typo = form("a", "8");
        typo.repeat.insert("x", 0);
        let mismatch = "The passwords do not match.".to_owned();
        assert_eq!(refusal(typo), (Step::Password, mismatch));

        let mut empty = form("a", "8");
        empty.password.wipe();
        empty.repeat.wipe();
        empty.step = Step::Password;
        assert!(empty.advance(&[]).is_none());
        assert_eq!(empty.error.as_deref(), Some("Enter a password."));
    }

    #[test]
    fn each_step_checks_only_its_own_fields() {
        let mut form = CreateForm::new(PathBuf::from(r"C:\vaults"), vec!['R']);
        form.mac = false;
        form.name = "a".to_owned();
        assert!(form.advance(&[]).is_none());
        assert_eq!((form.step, &form.error), (Step::Place, &None));
        assert!(form.advance(&[]).is_none());
        assert_eq!((form.step, &form.error), (Step::Password, &None));
    }

    #[test]
    fn a_folder_vault_puts_file_and_mount_folder_together() {
        let mut form = form(" My-Vault ", "8");
        let (new, password) = accepted(&mut form);
        assert_eq!((new.name.as_str(), new.size), ("my-vault", 8 << 20));
        let folder = PathBuf::from(r"C:\vaults");
        assert_eq!(new.file, Some(folder.join("my-vault.rsv")));
        assert_eq!(new.mount, Some(folder.join("my-vault")));
        assert_eq!(new.drive, None);
        assert_eq!(password.as_str(), "dummy");
        assert!(form.password.is_empty() && form.repeat.is_empty());
    }

    #[test]
    fn a_drive_vault_cannot_be_made_without_a_free_letter() {
        let mut form = form("a", "8");
        form.free_letters.clear();
        form.letter = None;
        form.show_as = ShowAs::Drive;
        form.step = Step::Password;
        assert!(form.advance(&[]).is_none());
        assert_eq!((form.step, form.error), (Step::Place, None));
    }

    #[test]
    fn a_vault_is_for_windows_only_until_the_other_choice_is_taken() {
        let mut form = form("a", "32");
        assert_eq!(form.opens_on, OpensOn::Windows);
        assert!(!accepted(&mut form).0.shared);

        let mut form = self::form("a", "32");
        form.opens_on = OpensOn::WindowsAndMac;
        assert!(accepted(&mut form).0.shared);
    }

    #[test]
    fn a_small_vault_is_refused_on_the_step_where_it_becomes_one_for_both() {
        let mut small = form("a", "31");
        assert!(small.advance(&[]).is_none());
        assert_eq!(small.step, Step::Place);
        small.opens_on = OpensOn::WindowsAndMac;
        assert!(small.advance(&[]).is_none());
        let why = "A vault for Windows and Mac is at least 32 MB.";
        assert_eq!(
            (small.step, small.error.as_deref()),
            (Step::Place, Some(why))
        );
        small.opens_on = OpensOn::Windows;
        assert!(small.advance(&[]).is_none());
        assert_eq!(small.step, Step::Password);
    }

    #[test]
    fn a_vault_for_both_has_a_largest_size() {
        let mut form = form("a", "2");
        form.unit = SizeUnit::Tb;
        form.opens_on = OpensOn::WindowsAndMac;
        let why = "That size is too large.".to_owned();
        assert_eq!(refusal(form), (Step::Place, why));
    }

    #[test]
    fn on_a_mac_every_vault_is_for_both_and_has_no_drive() {
        let mut small = form("a", "31");
        small.mac = true;
        let why = "The smallest vault is 32 MB.".to_owned();
        assert_eq!(refusal(small), (Step::Name, why));

        let mut form = form("a", "32");
        form.mac = true;
        // Whatever the fields that the Mac does not show say.
        form.show_as = ShowAs::Drive;
        let (new, _) = accepted(&mut form);
        assert!(new.shared);
        assert_eq!(new.drive, None);
        assert_eq!(new.mount, Some(PathBuf::from(r"C:\vaults").join("a")));
    }

    #[test]
    fn a_drive_vault_takes_the_letter_and_the_default_paths() {
        let mut form = form("a", "8");
        form.show_as = ShowAs::Drive;
        let (new, _) = accepted(&mut form);
        assert_eq!((new.file, new.mount, new.drive), (None, None, Some('R')));
    }
}
