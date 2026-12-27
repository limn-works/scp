//! One record lock per identifier (`03-identity.md` §3.10.10: `observe`
//! "holds the identity's record lock from reading the stored log to writing
//! it back"; §17.3 of the persistence spec: one write commits a
//! resolution).
//!
//! A verifier record and a retained log are each one store key per
//! identifier, so a read-modify-write of one identifier never needs another
//! identifier's lock, and validation and classification under one
//! identifier's lock hold up no other identifier's `resolve`, `observe` or
//! fork report.

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::sync::{Arc, Mutex, PoisonError};

use scp_did::Identifier;
use tokio::sync::OwnedMutexGuard;

/// One entry: the identifier's mutex and how many tasks hold or await it.
#[derive(Debug, Default)]
struct LockEntry {
    mutex: Arc<tokio::sync::Mutex<()>>,
    users: usize,
}

/// One async mutex per identifier in use. An entry lives while a task holds
/// or awaits its lock and is removed when the last one lets go, so the
/// table holds no more entries than record writes in flight.
#[derive(Debug, Default)]
pub(super) struct RecordLocks {
    table: Mutex<HashMap<Identifier, LockEntry>>,
}

impl RecordLocks {
    /// Holds `identifier`'s record lock until the guard drops.
    pub(super) async fn lock(&self, identifier: &Identifier) -> RecordGuard<'_> {
        let mutex = {
            let mut table = self.table.lock().unwrap_or_else(PoisonError::into_inner);
            let entry = table.entry(*identifier).or_default();
            entry.users = entry.users.saturating_add(1);
            Arc::clone(&entry.mutex)
        };
        // The guard exists before the wait, so a wait cancelled before it
        // takes the lock still counts its user out.
        let mut guard = RecordGuard {
            locks: self,
            identifier: *identifier,
            held: None,
        };
        guard.held = Some(mutex.lock_owned().await);
        guard
    }

    /// Counts one user of `identifier` out, and removes its entry with the
    /// last.
    fn release(&self, identifier: &Identifier) {
        let mut table = self.table.lock().unwrap_or_else(PoisonError::into_inner);
        if let Entry::Occupied(mut entry) = table.entry(*identifier) {
            entry.get_mut().users = entry.get().users.saturating_sub(1);
            if entry.get().users == 0 {
                entry.remove();
            }
        }
    }

    /// The identifiers whose lock a task holds or awaits.
    #[cfg(test)]
    pub(super) fn in_use(&self) -> usize {
        self.table
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }
}

/// One user of a [`RecordLocks`] entry, from before its wait until it drops.
pub(super) struct RecordGuard<'a> {
    locks: &'a RecordLocks,
    identifier: Identifier,
    /// The lock once held; `None` while the wait is pending.
    held: Option<OwnedMutexGuard<()>>,
}

impl Drop for RecordGuard<'_> {
    fn drop(&mut self) {
        drop(self.held.take());
        self.locks.release(&self.identifier);
    }
}
