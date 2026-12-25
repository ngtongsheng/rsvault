//! The typed password. The characters live in one wiped-on-drop allocation that never grows, so no stray copy is
//! left in freed memory; everything that draws or edits the field sees only the mask.

use std::ops::Range;

use zeroize::{Zeroize, Zeroizing};

use crate::ops::MAX_NEW_PASSWORD;

const MASK: char = '•';

pub struct Password {
    text: Zeroizing<String>,
    mask: String,
}

impl Default for Password {
    fn default() -> Self {
        Self {
            text: Zeroizing::new(String::with_capacity(MAX_NEW_PASSWORD)),
            mask: String::new(),
        }
    }
}

impl Password {
    /// One mask character for each typed character.
    pub fn mask(&self) -> &str {
        &self.mask
    }

    pub fn is_empty(&self) -> bool {
        self.text.is_empty()
    }

    pub fn matches(&self, other: &Self) -> bool {
        *self.text == *other.text
    }

    /// Inserts `text` before the character at `index` and returns the number of characters inserted: all of them,
    /// or none when the password would get too long.
    pub fn insert(&mut self, text: &str, index: usize) -> usize {
        if self.text.len() + text.len() > MAX_NEW_PASSWORD {
            return 0;
        }
        let at = self.byte_index(index);
        self.text.insert_str(at, text);
        self.update_mask();
        text.chars().count()
    }

    pub fn delete(&mut self, chars: Range<usize>) {
        let bytes = self.byte_index(chars.start)..self.byte_index(chars.end);
        self.text.drain(bytes);
        self.update_mask();
    }

    /// Hands the password over and leaves this one empty.
    pub fn take(&mut self) -> Zeroizing<String> {
        std::mem::take(self).text
    }

    pub fn wipe(&mut self) {
        self.text.zeroize();
        self.update_mask();
    }

    fn byte_index(&self, char_index: usize) -> usize {
        self.text
            .char_indices()
            .nth(char_index)
            .map_or(self.text.len(), |(at, _)| at)
    }

    fn update_mask(&mut self) {
        self.mask.clear();
        self.mask.extend(self.text.chars().map(|_| MASK));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn typed(text: &str) -> Password {
        let mut password = Password::default();
        password.insert(text, 0);
        password
    }

    #[test]
    fn edits_by_character_and_shows_only_the_mask() {
        let mut password = typed("påss");
        assert_eq!(password.insert("é", 2), 1);
        assert_eq!(password.mask(), "•••••");
        password.delete(1..2);
        assert_eq!(password.mask(), "••••");
        assert_eq!(*password.take(), "péss");
    }

    #[test]
    fn take_and_wipe_leave_nothing() {
        let mut password = typed("dummy");
        assert_eq!(*password.take(), "dummy");
        assert!(password.is_empty());
        assert_eq!(password.mask(), "");

        let mut password = typed("dummy");
        password.wipe();
        assert!(password.is_empty());
        assert_eq!(password.mask(), "");
    }

    #[test]
    fn never_moves_to_a_new_allocation() {
        let mut password = Password::default();
        let before = password.text.as_ptr();
        assert_eq!(
            password.insert(&"x".repeat(MAX_NEW_PASSWORD), 0),
            MAX_NEW_PASSWORD
        );
        assert_eq!(password.insert("y", 0), 0);
        password.wipe();
        password.insert("dummy", 0);
        assert_eq!(password.text.as_ptr(), before);
    }
}
