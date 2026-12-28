//! Storage abstraction for the participant driver.
//!
//! The [`Storage`] trait is a minimal synchronous key/value interface the
//! driver uses to persist per-context participant snapshots (the in-memory MLS
//! provider snapshot plus the sender-key / event-log / membership state, per
//! ADR-057 component 3 and §17.9.1, which a browser backs with `IndexedDB`/OPFS).
//! It is deliberately tiny and synchronous so it compiles to wasm32 and a
//! browser backend can wrap an `IndexedDB`/OPFS shim.
//!
//! The driver writes a snapshot here after every state-mutating op and reads it
//! all back in [`crate::ScpClient::new`] — the single restore path — when a tab
//! reopens (ADR-057 T2). [`MemoryStorage`] is an in-memory backend: a valid
//! production choice for ephemeral (no-persistence) clients, and also convenient
//! in tests; a browser supplies an `IndexedDB`/OPFS-backed implementation of the
//! same seven methods.
//!
//! A store has one holder at a time (`17-persistence-and-storage.md` §17.6,
//! "Browser Clients Run Storage In-Process"): a client takes the store with
//! [`Storage::claim`] when it is built and gives it back with
//! [`Storage::release`], and a second client over the store fails to build.
//! Every record a later value supersedes (a context snapshot, its read marks,
//! a pending join, the node-list state) is written and deleted only through
//! [`Storage::put_if`].

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use sha2::{Digest, Sha256};

use crate::error::ClientError;

/// The revision of a stored value: the SHA-256 of its bytes.
///
/// A conditional write ([`Storage::put_if`]) names the revision of the value
/// its writer last read or wrote under the key (`17-persistence-and-storage.md`
/// §17.6, "Browser Clients Run Storage In-Process", several holders of one
/// store).
#[must_use]
pub fn revision(value: &[u8]) -> [u8; 32] {
    Sha256::digest(value).into()
}

/// What a conditional write ([`Storage::put_if`]) did.
#[derive(Debug, PartialEq, Eq)]
pub enum PutIf {
    /// The store held the value the writer named, and now holds the new one.
    Written,
    /// Another holder of the store wrote the key after the writer read it;
    /// the store is unchanged.
    Refused {
        /// The value the store holds under the key, `None` where it holds
        /// none.
        stored: Option<Vec<u8>>,
    },
}

/// What a claim of a store ([`Storage::claim`]) found.
#[derive(Debug, PartialEq, Eq)]
pub enum Claim {
    /// The store had no holder; the claimant now holds it.
    Taken,
    /// Another holder holds the store; nothing changed.
    Held,
}

/// A minimal synchronous key/value store.
///
/// Keys and values are opaque byte strings. Implementations must be
/// thread-safe (`Send + Sync`) so the driver can hold one behind an `Arc`.
///
/// Every method is **fallible** — a browser `IndexedDB`/OPFS backend can fail on
/// any access (quota, transaction abort, corruption), and the driver must be
/// able to surface that as a `SCP-STORAGE-8010` rather than mistaking a backend
/// fault for "absent" (which would silently drop durable state). `get` returns
/// `Ok(None)` only for a genuinely-missing key; a backend error is `Err`.
pub trait Storage: Send + Sync {
    /// Returns the value stored under `key`, `Ok(None)` if the key is genuinely
    /// absent, or `Err` if the backend read itself failed.
    ///
    /// # Errors
    ///
    /// Returns a backend-specific error string if the read fails (distinct from
    /// a missing key, which is `Ok(None)`).
    fn get(&self, key: &str) -> Result<Option<Vec<u8>>, String>;

    /// Stores `value` under `key`, overwriting any prior value.
    ///
    /// # Errors
    ///
    /// Returns a backend-specific error string if the write fails.
    fn put(&self, key: &str, value: Vec<u8>) -> Result<(), String>;

    /// Replaces the value under `key` with `value`, or deletes it where
    /// `value` is `None`, only while the value stored there has the revision
    /// `expected` ([`revision`]), or the key is absent where `expected` is
    /// `None`. It reads, compares and writes in one step, and answers from
    /// the store itself, never from a copy another holder can outdate. A
    /// refused write changes nothing and returns the stored value.
    ///
    /// The client writes and deletes every record a later value supersedes
    /// (a context's snapshot, its read marks, a pending join, the node-list
    /// state) through this method alone (`17-persistence-and-storage.md`
    /// §17.6, "Browser Clients Run Storage In-Process").
    ///
    /// # Errors
    ///
    /// Returns a backend-specific error string if the read or the write
    /// fails.
    fn put_if(
        &self,
        key: &str,
        expected: Option<&[u8; 32]>,
        value: Option<Vec<u8>>,
    ) -> Result<PutIf, String>;

    /// Takes the store for one holder, and answers [`Claim::Held`] while
    /// another holder holds it. A holder is anything that can reach the
    /// store's data: another client over this object, and, for a durable
    /// store, another tab, worker or process over the same data. The client
    /// claims its store when it is built and builds no client over a store
    /// it could not take (`17-persistence-and-storage.md` §17.6, "Browser
    /// Clients Run Storage In-Process"), so no two holders consume one
    /// single-use state.
    ///
    /// # Errors
    ///
    /// Returns a backend-specific error string if the store cannot be
    /// reached; the client then builds no client.
    fn claim(&self) -> Result<Claim, String>;

    /// Gives back the hold a [`Self::claim`] took, so a later claim can
    /// take the store. Releasing a store nobody holds changes nothing.
    fn release(&self);

    /// Deletes the value stored under `key`. A no-op if the key is absent.
    ///
    /// # Errors
    ///
    /// Returns a backend-specific error string if the delete fails.
    fn delete(&self, key: &str) -> Result<(), String>;

    /// Returns every key that starts with `prefix`, in unspecified order.
    ///
    /// The driver uses this to enumerate its persisted contexts on reopen
    /// (there is no separate index to keep consistent). A browser backend maps
    /// this to an `IndexedDB` key-range / cursor scan.
    ///
    /// # Errors
    ///
    /// Returns a backend-specific error string if the enumeration fails.
    fn list_keys(&self, prefix: &str) -> Result<Vec<String>, String>;
}

/// In-memory [`Storage`] for the participant driver.
///
/// Backs the key/value store with a `HashMap` behind a `Mutex`. This is a valid
/// production backend for an ephemeral (no-persistence) client — one that does
/// not need its contexts to survive a process restart — and is also the
/// convenient backend in tests. A browser client that DOES need durability
/// supplies an `IndexedDB`/OPFS-backed backend instead (ADR-057 component 3).
#[derive(Debug, Default)]
pub struct MemoryStorage {
    map: Mutex<HashMap<String, Vec<u8>>>,
    /// Whether a holder holds the store ([`Storage::claim`]).
    claimed: AtomicBool,
}

impl MemoryStorage {
    /// Creates a new, empty in-memory store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

impl Storage for MemoryStorage {
    fn get(&self, key: &str) -> Result<Option<Vec<u8>>, String> {
        // A poisoned lock cannot corrupt a plain byte map; recover the guard.
        let map = self
            .map
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Ok(map.get(key).cloned())
    }

    fn put(&self, key: &str, value: Vec<u8>) -> Result<(), String> {
        self.map
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(key.to_owned(), value);
        Ok(())
    }

    fn put_if(
        &self,
        key: &str,
        expected: Option<&[u8; 32]>,
        value: Option<Vec<u8>>,
    ) -> Result<PutIf, String> {
        // One lock spans the read, the compare and the write, so every
        // caller of this store sees them as one step.
        let mut map = self
            .map
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let stored = map.get(key);
        if stored.map(|bytes| revision(bytes)).as_ref() != expected {
            return Ok(PutIf::Refused {
                stored: stored.cloned(),
            });
        }
        match value {
            Some(value) => map.insert(key.to_owned(), value),
            None => map.remove(key),
        };
        drop(map);
        Ok(PutIf::Written)
    }

    fn claim(&self) -> Result<Claim, String> {
        // The store is this object: every holder reaches its data through
        // it, so one flag admits one holder.
        Ok(
            match self
                .claimed
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => Claim::Taken,
                Err(_) => Claim::Held,
            },
        )
    }

    fn release(&self) {
        self.claimed.store(false, Ordering::Release);
    }

    fn delete(&self, key: &str) -> Result<(), String> {
        self.map
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(key);
        Ok(())
    }

    fn list_keys(&self, prefix: &str) -> Result<Vec<String>, String> {
        let map = self
            .map
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Ok(map
            .keys()
            .filter(|k| k.starts_with(prefix))
            .cloned()
            .collect())
    }
}

/// A client's hold of its store (`17-persistence-and-storage.md` §17.6,
/// "Browser Clients Run Storage In-Process"): taken with [`Storage::claim`]
/// when the client is built, and given back when the client closes or
/// drops. Every storage access of the client goes through [`Self::held`],
/// or through a [`Self::view`] that checks the same hold on every call, so
/// a closed client reads and writes nothing.
pub struct StoreHold {
    storage: Arc<dyn Storage>,
    /// Whether this client still holds the store, shared with every view.
    held: Arc<AtomicBool>,
}

impl StoreHold {
    /// Takes `storage` for one client.
    ///
    /// # Errors
    ///
    /// [`ClientError::StoreHeld`] when another holder holds it, and
    /// [`ClientError::StorageBackend`] when the store cannot be reached.
    pub fn take(storage: Arc<dyn Storage>) -> Result<Self, ClientError> {
        match storage
            .claim()
            .map_err(|e| ClientError::StorageBackend(format!("claiming the store: {e}")))?
        {
            Claim::Taken => Ok(Self {
                storage,
                held: Arc::new(AtomicBool::new(true)),
            }),
            Claim::Held => Err(ClientError::StoreHeld),
        }
    }

    /// The store, while this client holds it.
    ///
    /// # Errors
    ///
    /// [`ClientError::ClientClosed`] once the client gave the store back.
    pub fn held(&self) -> Result<&dyn Storage, ClientError> {
        if self.held.load(Ordering::Acquire) {
            Ok(self.storage.as_ref())
        } else {
            Err(ClientError::ClientClosed)
        }
    }

    /// A handle to the store for a part of the client that outlives one
    /// call, such as the node-list reader: every read and write through it
    /// goes through this hold and fails once the client gave the store
    /// back, and it neither claims nor releases the store.
    pub fn view(&self) -> Arc<dyn Storage> {
        Arc::new(HeldView {
            storage: Arc::clone(&self.storage),
            held: Arc::clone(&self.held),
        })
    }

    /// Gives the store back; the first call releases it, later ones change
    /// nothing.
    pub fn release(&self) {
        if self.held.swap(false, Ordering::AcqRel) {
            self.storage.release();
        }
    }
}

impl Drop for StoreHold {
    fn drop(&mut self) {
        self.release();
    }
}

/// A [`StoreHold::view`]: the store, reachable only while the hold stands.
struct HeldView {
    storage: Arc<dyn Storage>,
    held: Arc<AtomicBool>,
}

impl HeldView {
    /// The store while the client holds it.
    fn held(&self) -> Result<&dyn Storage, String> {
        if self.held.load(Ordering::Acquire) {
            Ok(self.storage.as_ref())
        } else {
            Err(ClientError::ClientClosed.to_string())
        }
    }
}

impl Storage for HeldView {
    fn get(&self, key: &str) -> Result<Option<Vec<u8>>, String> {
        self.held()?.get(key)
    }

    fn put(&self, key: &str, value: Vec<u8>) -> Result<(), String> {
        self.held()?.put(key, value)
    }

    fn put_if(
        &self,
        key: &str,
        expected: Option<&[u8; 32]>,
        value: Option<Vec<u8>>,
    ) -> Result<PutIf, String> {
        self.held()?.put_if(key, expected, value)
    }

    /// The client already holds the store, so a view takes nothing.
    fn claim(&self) -> Result<Claim, String> {
        self.held().map(|_| Claim::Held)
    }

    /// Only the hold gives the store back.
    fn release(&self) {}

    fn delete(&self, key: &str) -> Result<(), String> {
        self.held()?.delete(key)
    }

    fn list_keys(&self, prefix: &str) -> Result<Vec<String>, String> {
        self.held()?.list_keys(prefix)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A conditional write lands only over the revision it names: over an
    /// absent key with `None`, over the stored value with its revision, and
    /// never over a value another holder wrote since.
    ///
    /// Mutant: `put_if` skips the compare; the third write replaces the
    /// newer value.
    #[test]
    fn put_if_writes_only_over_the_named_revision() -> Result<(), String> {
        let store = MemoryStorage::new();
        assert_eq!(
            store.put_if("k", None, Some(b"one".to_vec()))?,
            PutIf::Written
        );
        assert_eq!(
            store.put_if("k", None, Some(b"stale".to_vec()))?,
            PutIf::Refused {
                stored: Some(b"one".to_vec())
            }
        );
        assert_eq!(
            store.put_if("k", Some(&revision(b"one")), Some(b"two".to_vec()))?,
            PutIf::Written
        );
        assert_eq!(
            store.put_if("k", Some(&revision(b"one")), Some(b"older".to_vec()))?,
            PutIf::Refused {
                stored: Some(b"two".to_vec())
            }
        );
        assert_eq!(store.get("k")?, Some(b"two".to_vec()));
        // A conditional delete lands only over the revision it names too.
        assert_eq!(
            store.put_if("k", Some(&revision(b"one")), None)?,
            PutIf::Refused {
                stored: Some(b"two".to_vec())
            }
        );
        assert_eq!(
            store.put_if("k", Some(&revision(b"two")), None)?,
            PutIf::Written
        );
        assert_eq!(store.get("k")?, None);
        assert_eq!(store.put_if("k", None, None)?, PutIf::Written);
        assert_eq!(
            store.put_if("k", Some(&revision(b"two")), Some(b"three".to_vec()))?,
            PutIf::Refused { stored: None }
        );
        Ok(())
    }

    /// A view of a hold reads and writes the store while the hold stands,
    /// and nothing once it is released; it never releases the store itself.
    ///
    /// Mutant: `HeldView::held` skips the flag; the write after release
    /// lands.
    #[test]
    fn a_view_reaches_the_store_only_while_the_hold_stands() -> Result<(), String> {
        let store = Arc::new(MemoryStorage::new());
        let hold =
            StoreHold::take(Arc::clone(&store) as Arc<dyn Storage>).map_err(|e| e.to_string())?;
        let view = hold.view();
        view.put("k", b"one".to_vec())?;
        view.release();
        assert_eq!(store.claim()?, Claim::Held);
        assert_eq!(view.get("k")?, Some(b"one".to_vec()));
        hold.release();
        assert!(view.put("k", b"two".to_vec()).is_err());
        assert!(view.get("k").is_err());
        assert_eq!(store.get("k")?, Some(b"one".to_vec()));
        Ok(())
    }

    /// A store admits one holder at a time: a second claim finds it held
    /// until the first holder releases it.
    ///
    /// Mutant: `claim` answers `Taken` without reading the flag; the second
    /// claim takes a held store.
    #[test]
    fn claim_admits_one_holder_until_it_releases() -> Result<(), String> {
        let store = MemoryStorage::new();
        assert_eq!(store.claim()?, Claim::Taken);
        assert_eq!(store.claim()?, Claim::Held);
        store.release();
        assert_eq!(store.claim()?, Claim::Taken);
        Ok(())
    }
}
