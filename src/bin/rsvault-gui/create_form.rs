//! What is typed into the "New vault" dialog, and the checks before it becomes a request.

use std::path::PathBuf;

use rsvault::ops::{self, NewVault};
use rsvault::ui::Password;
use zeroize::Zeroizing;

use crate::drive_letters;

const DEFAULT_SIZE: &str = "1G";
pub const NO_FREE_LETTER: &str = "No drive letter is free.";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShowAs {
    Folder,
    Drive,
}

pub struct CreateForm {
    pub name: String,
    pub size: String,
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
            name: String::new(),
            size: DEFAULT_SIZE.to_owned(),
            show_as: ShowAs::Folder,
            folder,
            letter: drive_letters::preselect(&free_letters),
            free_letters,
            password: Password::default(),
            repeat: Password::default(),
            error: None,
        }
    }

    /// The name as it will be stored.
    pub fn vault_name(&self) -> String {
        self.name.trim().to_lowercase()
    }

    /// The vault to create and its password, with the CLI's rules for names and sizes. The password fields are
    /// emptied only when everything passes.
    pub fn request(&mut self, taken: &[&str]) -> Result<(NewVault, Zeroizing<String>), String> {
        let name = self.vault_name();
        ops::validate_name(&name).map_err(|e| e.message)?;
        if taken.contains(&name.as_str()) {
            return Err("That name is taken.".to_owned());
        }
        let size = ops::parse_size(&self.size)?;
        let (file, mount, drive) = match self.show_as {
            ShowAs::Folder => (
                Some(self.folder.join(format!("{name}.rsv"))),
                Some(self.folder.join(&name)),
                None,
            ),
            ShowAs::Drive => {
                let letter = self.letter.ok_or(NO_FREE_LETTER)?;
                (None, None, Some(letter))
            }
        };
        if self.password.is_empty() {
            return Err("Enter a password.".to_owned());
        }
        if !self.password.matches(&self.repeat) {
            return Err("The passwords do not match.".to_owned());
        }
        self.repeat.wipe();
        let new = NewVault {
            name,
            size,
            file,
            mount,
            drive,
        };
        Ok((new, self.password.take()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn form(name: &str, size: &str) -> CreateForm {
        let mut form = CreateForm::new(PathBuf::from(r"C:\vaults"), vec!['D', 'R']);
        form.name = name.to_owned();
        form.size = size.to_owned();
        form.password.insert("dummy", 0);
        form.repeat.insert("dummy", 0);
        form
    }

    fn refusal(mut form: CreateForm) -> String {
        let why = form.request(&["taken"]).err().expect("refused");
        assert!(!form.password.is_empty(), "the password stays for a retry");
        why
    }

    #[test]
    fn refuses_bad_names_and_sizes() {
        for name in ["", "-a", "a-", "a b", "a_b", &"x".repeat(33)] {
            assert!(refusal(form(name, "8M")).contains("vault name"), "{name:?}");
        }
        assert_eq!(refusal(form("TAKEN", "8M")), "That name is taken.");
        for size in ["", "big", "1.5G"] {
            assert!(refusal(form("a", size)).contains("not a size"), "{size:?}");
        }
        assert!(refusal(form("a", "4M")).contains("at least 8 MiB"));
    }

    #[test]
    fn refuses_an_empty_or_unrepeated_password() {
        let mut typo = form("a", "8M");
        typo.repeat.insert("x", 0);
        assert_eq!(refusal(typo), "The passwords do not match.");

        let mut empty = form("a", "8M");
        empty.password.wipe();
        empty.repeat.wipe();
        assert_eq!(
            empty.request(&[]).err().as_deref(),
            Some("Enter a password.")
        );
    }

    #[test]
    fn a_folder_vault_puts_file_and_mount_folder_together() {
        let mut form = form(" My-Vault ", "8m");
        let (new, password) = form.request(&[]).expect("accepted");
        assert_eq!((new.name.as_str(), new.size), ("my-vault", 8 << 20));
        assert_eq!(new.file, Some(PathBuf::from(r"C:\vaults\my-vault.rsv")));
        assert_eq!(new.mount, Some(PathBuf::from(r"C:\vaults\my-vault")));
        assert_eq!(new.drive, None);
        assert_eq!(password.as_str(), "dummy");
        assert!(form.password.is_empty() && form.repeat.is_empty());
    }

    #[test]
    fn a_drive_vault_cannot_be_made_without_a_free_letter() {
        let mut form = form("a", "8M");
        form.free_letters.clear();
        form.letter = None;
        form.show_as = ShowAs::Drive;
        assert_eq!(refusal(form), NO_FREE_LETTER);
    }

    #[test]
    fn a_drive_vault_takes_the_letter_and_the_default_paths() {
        let mut form = form("a", "1G");
        form.show_as = ShowAs::Drive;
        let (new, _) = form.request(&[]).expect("accepted");
        assert_eq!((new.file, new.mount, new.drive), (None, None, Some('R')));
    }
}
