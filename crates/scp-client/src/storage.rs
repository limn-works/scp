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
//! same five methods. A record a later value supersedes (a context snapshot,
//! its read marks, the node-list state) is written only through
//! [`Storage::put_if`], because several holders can share one store (two tabs
//! over one `IndexedDB` database; `17-persistence-and-storage.md` §17.6).

use std::collections::HashMap;
use std::sync::Mutex;

use sha2::{Digest, Sha256};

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

    /// Stores `value` under `key` only while the value stored there has the
    /// revision `expected` ([`revision`]), or the key is absent where
    /// `expected` is `None`; reads, compares and writes in one step against
    /// every holder of the store. A refused write changes nothing and
    /// returns the stored value.
    ///
    /// The client writes every record a later value supersedes (a context's
    /// snapshot, a context's read marks, the node-list state) through this
    /// method alone (`17-persistence-and-storage.md` §17.6, "Browser Clients
    /// Run Storage In-Process").
    ///
    /// # Errors
    ///
    /// Returns a backend-specific error string if the read or the write
    /// fails.
    fn put_if(
        &self,
        key: &str,
        expected: Option<&[u8; 32]>,
        value: Vec<u8>,
    ) -> Result<PutIf, String>;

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
        value: Vec<u8>,
    ) -> Result<PutIf, String> {
        // One lock spans the read, the compare and the write, so every
        // holder of this store sees them as one step.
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
        map.insert(key.to_owned(), value);
        drop(map);
        Ok(PutIf::Written)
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
        assert_eq!(store.put_if("k", None, b"one".to_vec())?, PutIf::Written);
        assert_eq!(
            store.put_if("k", None, b"stale".to_vec())?,
            PutIf::Refused {
                stored: Some(b"one".to_vec())
            }
        );
        assert_eq!(
            store.put_if("k", Some(&revision(b"one")), b"two".to_vec())?,
            PutIf::Written
        );
        assert_eq!(
            store.put_if("k", Some(&revision(b"one")), b"older".to_vec())?,
            PutIf::Refused {
                stored: Some(b"two".to_vec())
            }
        );
        assert_eq!(store.get("k")?, Some(b"two".to_vec()));
        store.delete("k")?;
        assert_eq!(
            store.put_if("k", Some(&revision(b"two")), b"three".to_vec())?,
            PutIf::Refused { stored: None }
        );
        Ok(())
    }
}
