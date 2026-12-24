//! The vaults that are on, by account and name, so two accounts may use one name. A vault being turned on holds a
//! reservation, and the table's lock is held only to look or change, never while a vault unlocks or mounts.

use std::collections::BTreeMap;
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};

use crate::{Error, ErrorKind};

/// Vaults one account may have on at once, those being turned on included.
const MAX_PER_ACCOUNT: usize = 10;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct VaultKey {
    /// The SID of the account that turned the vault on.
    pub account: String,
    pub name: String,
}

struct Table<T> {
    /// `None` is a reservation.
    vaults: BTreeMap<VaultKey, Option<T>>,
    stopping: bool,
}

pub struct MountedVaults<T> {
    table: Mutex<Table<T>>,
    /// A reservation ended, or the service is stopping.
    changed: Condvar,
}

/// The right to turn one vault on. Dropped without [`Reservation::fill`], it frees the name again.
pub struct Reservation<'a, T> {
    vaults: &'a MountedVaults<T>,
    key: VaultKey,
    filled: bool,
}

impl<T> MountedVaults<T> {
    pub fn new() -> Self {
        Self {
            table: Mutex::new(Table {
                vaults: BTreeMap::new(),
                stopping: false,
            }),
            changed: Condvar::new(),
        }
    }

    fn table(&self) -> MutexGuard<'_, Table<T>> {
        self.table.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Reserves `name` for `account`. An account turns on one vault at a time: this waits for its `on` of another
    /// vault to end, so one account cannot queue up work ahead of the others.
    pub fn reserve(&self, account: &str, name: &str) -> Result<Reservation<'_, T>, Error> {
        let key = VaultKey {
            account: account.to_owned(),
            name: name.to_owned(),
        };
        let mut table = self.table();
        loop {
            if table.stopping {
                return Err(stopping());
            }
            if table.vaults.contains_key(&key) {
                return Err(Error::new(
                    ErrorKind::Conflict,
                    format!("{name} is already on"),
                ));
            }
            let own = || {
                table
                    .vaults
                    .iter()
                    .filter(|(key, _)| key.account == account)
            };
            if own().any(|(_, vault)| vault.is_none()) {
                table = self
                    .changed
                    .wait(table)
                    .unwrap_or_else(PoisonError::into_inner);
                continue;
            }
            let count = own().count();
            if count >= MAX_PER_ACCOUNT {
                return Err(Error::other(format!(
                    "{count} vaults are on; turn one off first"
                )));
            }
            table.vaults.insert(key.clone(), None);
            return Ok(Reservation {
                vaults: self,
                key,
                filled: false,
            });
        }
    }

    /// What `read` takes from each vault that is on. Reservations are left out.
    pub fn read<R>(&self, mut read: impl FnMut(&VaultKey, &T) -> R) -> Vec<R> {
        self.table()
            .vaults
            .iter()
            .filter_map(|(key, vault)| Some(read(key, vault.as_ref()?)))
            .collect()
    }

    /// Takes a vault that is on out of the table.
    pub fn remove(&self, key: &VaultKey) -> Option<T> {
        let mut table = self.table();
        table.vaults.get(key)?.as_ref()?;
        table.vaults.remove(key).flatten()
    }

    /// Refuses every `on` from now, waiting ones included.
    pub fn stop(&self) {
        self.table().stopping = true;
        self.changed.notify_all();
    }

    /// Fails once [`MountedVaults::stop`] was called: an `on` that is under way must not mount any more.
    pub fn check_not_stopping(&self) -> Result<(), Error> {
        if self.table().stopping {
            Err(stopping())
        } else {
            Ok(())
        }
    }
}

fn stopping() -> Error {
    Error::new(
        ErrorKind::ServiceUnavailable,
        "the rsvault service is stopping",
    )
}

impl<T> Reservation<'_, T> {
    /// The vault is on.
    pub fn fill(mut self, vault: T) {
        self.filled = true;
        self.vaults
            .table()
            .vaults
            .insert(self.key.clone(), Some(vault));
    }
}

impl<T> Drop for Reservation<'_, T> {
    fn drop(&mut self) {
        if !self.filled {
            self.vaults.table().vaults.remove(&self.key);
        }
        self.vaults.changed.notify_all();
    }
}

/// Which of the vaults of one name that the caller may turn off is meant: the caller's own. An administrator may see
/// several of other accounts, and then none is picked.
pub fn pick_to_turn_off(visible: Vec<VaultKey>, account: &str) -> Result<Option<VaultKey>, Error> {
    if let Some(own) = visible.iter().find(|key| key.account == account) {
        return Ok(Some(own.clone()));
    }
    match &visible[..] {
        [] => Ok(None),
        [only] => Ok(Some(only.clone())),
        [first, ..] => Err(Error::other(format!(
            "{} accounts have a vault named {} on; its owner must turn it off",
            visible.len(),
            first.name
        ))),
    }
}

/// Each name once, the caller's own vault before another account's.
pub fn one_per_name<V>(visible: Vec<(VaultKey, V)>, account: &str) -> Vec<(VaultKey, V)> {
    let mut by_name: BTreeMap<String, (VaultKey, V)> = BTreeMap::new();
    for (key, vault) in visible {
        if key.account == account || !by_name.contains_key(&key.name) {
            by_name.insert(key.name.clone(), (key, vault));
        }
    }
    by_name.into_values().collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;
    use std::time::Duration;

    fn key(account: &str, name: &str) -> VaultKey {
        VaultKey {
            account: account.to_owned(),
            name: name.to_owned(),
        }
    }

    fn keys<T>(vaults: &MountedVaults<T>) -> Vec<VaultKey> {
        vaults.read(|key, _| key.clone())
    }

    #[test]
    fn rt_07_two_accounts_may_use_one_name() {
        let vaults = MountedVaults::new();
        vaults.reserve("alice", "photos").unwrap().fill(1);
        vaults.reserve("bob", "photos").unwrap().fill(2);
        assert_eq!(vaults.remove(&key("bob", "photos")), Some(2));
        assert_eq!(keys(&vaults), [key("alice", "photos")]);
    }

    #[test]
    fn rt_07_off_with_several_matches_prefers_the_callers() {
        let several = vec![key("alice", "photos"), key("bob", "photos")];
        assert_eq!(
            pick_to_turn_off(several.clone(), "bob").unwrap(),
            Some(key("bob", "photos"))
        );
        pick_to_turn_off(several.clone(), "admin").unwrap_err();
        let one = vec![key("alice", "photos")];
        assert_eq!(
            pick_to_turn_off(one, "admin").unwrap(),
            Some(key("alice", "photos"))
        );
        assert_eq!(pick_to_turn_off(Vec::new(), "bob").unwrap(), None);

        let listed = several.into_iter().map(|key| (key, ())).collect();
        assert_eq!(one_per_name(listed, "bob"), [(key("bob", "photos"), ())]);
    }

    #[test]
    fn rt_04_a_second_on_of_one_vault_is_refused() {
        let vaults = MountedVaults::new();
        let first = vaults.reserve("alice", "photos").unwrap();
        for _ in 0..2 {
            let error = vaults.reserve("alice", "photos").err().unwrap();
            assert_eq!(error.kind, ErrorKind::Conflict);
            assert_eq!(error.message, "photos is already on");
        }
        first.fill(());
        assert!(vaults.reserve("alice", "photos").is_err());
    }

    #[test]
    fn rt_04_a_failed_on_frees_its_reservation() {
        let vaults: MountedVaults<()> = MountedVaults::new();
        drop(vaults.reserve("alice", "photos").unwrap());
        assert!(vaults.reserve("alice", "photos").is_ok());
        assert!(keys(&vaults).is_empty());
    }

    /// While one account's vault unlocks, the others can look, and turn on and off.
    #[test]
    fn rt_04_the_table_is_free_while_a_vault_unlocks() {
        let vaults = MountedVaults::new();
        let _unlocking = vaults.reserve("alice", "slow").unwrap();
        vaults.reserve("bob", "photos").unwrap().fill(());
        assert_eq!(keys(&vaults), [key("bob", "photos")]);
        assert_eq!(vaults.remove(&key("bob", "photos")), Some(()));
        assert_eq!(vaults.remove(&key("alice", "slow")), None);
    }

    #[test]
    fn rt_04_an_account_turns_on_one_vault_at_a_time() {
        let vaults = MountedVaults::new();
        let first = vaults.reserve("alice", "a").unwrap();
        thread::scope(|scope| {
            let second = scope.spawn(|| vaults.reserve("alice", "b").unwrap().fill(2));
            thread::sleep(Duration::from_millis(100));
            assert!(!second.is_finished());
            first.fill(1);
            second.join().unwrap();
        });
        assert_eq!(keys(&vaults), [key("alice", "a"), key("alice", "b")]);
    }

    #[test]
    fn stopping_ends_waiting_and_new_requests() {
        let vaults = MountedVaults::new();
        let first = vaults.reserve("alice", "a").unwrap();
        thread::scope(|scope| {
            let waiting = scope.spawn(|| vaults.reserve("alice", "b").is_err());
            thread::sleep(Duration::from_millis(50));
            vaults.stop();
            assert!(waiting.join().unwrap());
        });
        first.fill(());
        assert!(vaults.reserve("bob", "a").is_err());
        assert!(vaults.check_not_stopping().is_err());
    }

    #[test]
    fn rt_02_the_limit_counts_one_account() {
        let vaults = MountedVaults::new();
        for n in 0..MAX_PER_ACCOUNT {
            vaults.reserve("alice", &format!("v{n}")).unwrap().fill(());
        }
        let error = vaults.reserve("alice", "more").err().unwrap();
        assert_eq!(error.message, "10 vaults are on; turn one off first");
        assert!(vaults.reserve("bob", "first").is_ok());
        vaults.remove(&key("alice", "v0")).unwrap();
        assert!(vaults.reserve("alice", "more").is_ok());
    }
}
