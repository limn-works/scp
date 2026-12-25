//! What `Identity::create` and `Identity::abandon_pending` take
//! (`03-identity.md` §3.10.10; `.docs/standards/construction.md`).

use std::sync::Arc;

use scp_did::CustodyProfile;
use scp_platform::EncryptedStorage;

use super::slot::{KeyCustodySlot, NextSetCustodySlot};

/// The config the KERI identity operations take.
///
/// [`Identity::create`](super::Identity::create),
/// [`Identity::abandon_pending`](super::Identity::abandon_pending),
/// [`Identity::unfinished`](super::Identity::unfinished) and
/// [`Identity::abandon_unfinished`](super::Identity::abandon_unfinished)
/// take it.
///
/// Every field is required, and none has a default
/// (`.docs/standards/construction.md`).
///
/// A config without its next set does not compile (`09-security-model.md`
/// §9.7.4.1 item 3):
///
/// ```compile_fail,E0063
/// use scp_did::CustodyProfile;
/// use scp_identity::{IdentityConfig, KeyCustodySlot, RecordLock};
/// use scp_platform::EncryptedStorage;
///
/// fn config<S: EncryptedStorage + Clone>(
///     custody: KeyCustodySlot,
///     persistence: S,
/// ) -> IdentityConfig<S> {
///     IdentityConfig {
///         custody,
///         next_threshold: 1,
///         persistence,
///         profile: CustodyProfile::Desktop,
///         record_lock: RecordLock::new(),
///     }
/// }
/// ```
///
/// The positive control:
///
/// ```
/// use scp_did::CustodyProfile;
/// use scp_identity::{IdentityConfig, KeyCustodySlot, NextSetCustodySlot, RecordLock};
/// use scp_platform::EncryptedStorage;
///
/// fn config<S: EncryptedStorage + Clone>(
///     custody: KeyCustodySlot,
///     member: NextSetCustodySlot,
///     persistence: S,
/// ) -> IdentityConfig<S> {
///     IdentityConfig {
///         custody,
///         next_set: vec![member],
///         next_threshold: 1,
///         persistence,
///         profile: CustodyProfile::Desktop,
///         record_lock: RecordLock::new(),
///     }
/// }
/// ```
#[derive(Clone)]
pub struct IdentityConfig<S: EncryptedStorage + Clone> {
    /// Holds the root members and `#active`.
    pub custody: KeyCustodySlot,
    /// One custody per next-set member, in the order of the inception's
    /// commitment list, each apart from `custody` (`09-security-model.md`
    /// §9.7.4.1 item 3). It holds between 1 and `MAX_NEXT_SET_SIZE` entries,
    /// and two entries may hold one custody; `create` refuses any other
    /// count before any key exists (`03-identity.md` §3.10.10).
    pub next_set: Vec<NextSetCustodySlot>,
    /// The next threshold n over `next_set` (`09-security-model.md` §9.7.4.2
    /// definitions), which `create` writes into the inception's commitment
    /// list after the next-set check reads it.
    pub next_threshold: u32,
    /// The device's encrypted store, which holds its device record
    /// (`17-persistence-and-storage.md` §17.3). Required, because `create`
    /// persists the `KeptComposition` before it returns (R10).
    pub persistence: S,
    /// The `CustodyProfile` `09-security-model.md` §9.7.4.1 states, against
    /// which `create` checks each next-set member's method and, on
    /// `Headless`, the floor rule of §9.7.4.1 item 4.
    pub profile: CustodyProfile,
    /// Serializes this process's read-modify-writes of the device and
    /// creation records (`17-persistence-and-storage.md` §17.3). Two configs
    /// over one store share it by copying it.
    pub record_lock: RecordLock,
}

/// The lock every read-modify-write of a device or creation record holds.
///
/// `17-persistence-and-storage.md` §17.3, "Record lock". Clones
/// share one lock. `Storage` offers no compare-and-swap, so it serializes
/// the writers of one process and no others.
#[derive(Debug, Clone)]
pub struct RecordLock(Arc<tokio::sync::Mutex<()>>);

impl RecordLock {
    /// A lock no other config shares yet.
    #[must_use]
    pub fn new() -> Self {
        Self(Arc::new(tokio::sync::Mutex::new(())))
    }

    /// Waits for the lock.
    pub(super) async fn hold(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.0.lock().await
    }
}

impl Default for RecordLock {
    /// [`RecordLock::new`]: a lock no other config shares yet.
    fn default() -> Self {
        Self::new()
    }
}
