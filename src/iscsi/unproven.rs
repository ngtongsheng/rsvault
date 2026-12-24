//! Connections that have not proved the CHAP secret yet. Any local account can open them, so when the list is
//! full the oldest one makes room: a new login, the service's own among them, is never turned away.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

/// Each one costs a thread. A login is pushed out only if this many newer connections arrive before it is over, so
/// the number also sets how fast, and for how long, a flood has to run to keep a login out.
pub(super) const MAX_UNPROVEN: usize = 256;

/// The places taken, oldest first. Each flag tells its connection to give up.
#[derive(Default)]
pub(super) struct Unproven(Mutex<VecDeque<Arc<AtomicBool>>>);

impl Unproven {
    pub fn admit(self: &Arc<Self>) -> Place {
        let evicted = Arc::new(AtomicBool::new(false));
        let mut open = self.open();
        if open.len() == MAX_UNPROVEN
            && let Some(oldest) = open.pop_front()
        {
            oldest.store(true, Ordering::Relaxed);
        }
        open.push_back(Arc::clone(&evicted));
        Place {
            list: Arc::clone(self),
            evicted,
        }
    }

    fn open(&self) -> MutexGuard<'_, VecDeque<Arc<AtomicBool>>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// One connection's place in the list, given up when dropped.
pub(super) struct Place {
    list: Arc<Unproven>,
    evicted: Arc<AtomicBool>,
}

impl Place {
    /// Whether a newer connection has taken this place.
    pub fn is_evicted(&self) -> bool {
        self.evicted.load(Ordering::Relaxed)
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        self.list
            .open()
            .retain(|flag| !Arc::ptr_eq(flag, &self.evicted));
    }
}
