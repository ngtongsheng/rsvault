//! Drive letters a new vault can take.

#[cfg(windows)]
use std::{fs, io};

const PREFERRED: char = 'R';

/// D to Z, without what Windows has now and what another vault will take when it is on.
pub fn free(present: impl Fn(char) -> bool, used: &[char]) -> Vec<char> {
    ('D'..='Z')
        .filter(|&letter| !used.contains(&letter) && !present(letter))
        .collect()
}

/// `R` when it is free, else the first free letter.
pub fn preselect(free: &[char]) -> Option<char> {
    free.contains(&PREFERRED)
        .then_some(PREFERRED)
        .or_else(|| free.first().copied())
}

/// A Mac has no drive letters to give away.
#[cfg(not(windows))]
pub fn is_present(_letter: char) -> bool {
    true
}

/// True when Windows has a drive at `letter`. An empty card reader answers "not ready", which still counts.
#[cfg(windows)]
pub fn is_present(letter: char) -> bool {
    !matches!(
        fs::metadata(format!("{letter}:\\")),
        Err(e) if e.kind() == io::ErrorKind::NotFound
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn leaves_out_drives_of_the_system_and_of_other_vaults() {
        let free = free(|letter| matches!(letter, 'C' | 'D' | 'G'), &['E', 'R']);
        assert_eq!(free.first(), Some(&'F'));
        assert_eq!(free.len(), 19);
        assert!(!['C', 'D', 'E', 'G', 'R'].iter().any(|l| free.contains(l)));
        assert_eq!(preselect(&free), Some('F'));
        assert_eq!(preselect(&['D', 'R']), Some('R'));
        assert_eq!(preselect(&[]), None);
    }

    #[test]
    fn finds_the_system_drive() {
        assert!(is_present('C'));
    }
}
