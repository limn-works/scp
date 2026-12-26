//! `Identity::abandon_pending` (`03-identity.md` §3.10.10;
//! `09-security-model.md` §9.7.4.2 R10): a device discards its own
//! `PendingSignatureRecord` and, on the composing device, its
//! `KeptComposition` for one event.

use std::future::Future;

use scp_did::Identifier;
use scp_platform::{
    EncryptedStorage, KeyHandle, NextSetCustodyError, NextSetKeyHandle, PlatformError,
};

use super::create::PendingEvent;
use scp_kel::prerotation_commitment;

use super::device_record::{
    DeviceRecord, EventRef, NextSetEntry, delete_device_record, read_device_record,
    write_device_record,
};
use super::error::UndestroyedKey;
use super::{Identity, IdentityConfig, IdentityError, NextSetCustodySlot};

impl<S: EncryptedStorage + Clone + 'static> Identity<S> {
    /// Discards this device's `PendingSignatureRecord` for `pending` and, on
    /// the composing device, its `KeptComposition`. No other device's state
    /// changes.
    ///
    /// On the composing device of an inception, where the record holds no
    /// `PendingSignatureRecord`, the inception's own included, and no other
    /// `KeptComposition`, it first destroys the keys that composition
    /// minted, each next-set member, `#0` and `#active`, then removes the
    /// device record, because an inception never published installs those
    /// keys on no chain. Otherwise it removes only this event's entries and
    /// destroys no key, because a `PendingSignatureRecord` records a
    /// signature this device released, which can complete the event
    /// (§9.7.4.1 item 8; `17-persistence-and-storage.md` §17.3).
    ///
    /// Must be awaited inside a Tokio runtime: the work runs in a spawned
    /// task, so dropping the returned future leaves no key destroyed and the
    /// record still naming it.
    ///
    /// # Errors
    ///
    /// - [`IdentityError::NoPendingSignature`] where this device holds
    ///   neither a `PendingSignatureRecord` nor a `KeptComposition` for the
    ///   event.
    /// - [`IdentityError::NextSetConfigMismatch`] where, on an inception, the
    ///   config has no slot at a next-set entry's member index, the slot's
    ///   custody id differs from the entry's, or the slot reveals a key with
    ///   another commitment; no key is destroyed and the record stays as it
    ///   was.
    /// - [`IdentityError::CustodySigningFailed`] where a custody fails to
    ///   reveal or destroy a key; the record then still names every key left
    ///   live.
    /// - [`IdentityError::PersistFailed`] where the device record cannot be
    ///   read or written, or the runtime cancelled the task.
    pub fn abandon_pending(
        config: &IdentityConfig<S>,
        pending: &PendingEvent,
    ) -> impl Future<Output = Result<(), IdentityError>> + Send + 'static {
        let config = config.clone();
        let identifier = pending.identifier;
        let event_digest = pending.event_digest;
        async move {
            let task = tokio::spawn(async move {
                all_destroyed(abandon_composition(&config, &identifier, &event_digest).await)
            });
            match task.await {
                Ok(result) => result,
                Err(join) if join.is_panic() => std::panic::resume_unwind(join.into_panic()),
                Err(join) => {
                    tracing::error!(%join, "the runtime cancelled abandon_pending");
                    Err(IdentityError::PersistFailed)
                }
            }
        }
    }
}

/// Maps a destroy pass that left keys live to SCP-IDENT-1111.
pub(super) fn all_destroyed(
    result: Result<Vec<UndestroyedKey>, IdentityError>,
) -> Result<(), IdentityError> {
    let undestroyed = result?;
    if undestroyed.is_empty() {
        Ok(())
    } else {
        Err(IdentityError::CustodySigningFailed)
    }
}

/// The body of `abandon_pending`, which the `create` guard, `create`'s
/// cleanup and `abandon_unfinished` also run. Returns every key it failed
/// to destroy; where that list is not empty the record still names every
/// key left live.
///
/// Holds the config's record lock across the read, the destroys and the
/// write, so two abandons in one process lose no update (§17.3). Destroys
/// before it writes.
///
/// # Errors
///
/// - [`IdentityError::NoPendingSignature`] where the record holds no entry
///   for `event_digest`.
/// - [`IdentityError::PersistFailed`] where the record cannot be read,
///   written or removed.
pub(super) async fn abandon_composition<S: EncryptedStorage + Clone>(
    config: &IdentityConfig<S>,
    identifier: &Identifier,
    event_digest: &[u8; 32],
) -> Result<Vec<UndestroyedKey>, IdentityError> {
    let not_held = IdentityError::NoPendingSignature {
        event_digest: *event_digest,
    };
    let _held = config.record_lock.hold().await;
    let Some(stored) = read_device_record(&config.persistence, identifier).await? else {
        return Err(not_held);
    };
    let mut record = stored.clone();
    let names = |entry: &EventRef| entry.event_digest == *event_digest;
    let kept = record.kept.iter().position(names);
    let signed = record.pending.iter().position(names);
    if kept.is_none() && signed.is_none() {
        return Err(not_held);
    }
    // A `PendingSignatureRecord`, this event's own included, records a
    // signature this device released, which can complete its event and
    // forbids destroying a standing next-set key (§9.7.4.1 item 8).
    let released = !record.pending.is_empty();
    if let Some(index) = signed {
        record.pending.remove(index);
    }
    let composition = kept.map(|index| record.kept.remove(index));
    // An unsigned, unpublished inception installs its keys on no chain:
    // destroy them, then remove the record that names them. Otherwise only
    // this event's entries go, and the record keeps naming every key.
    let unsigned_inception =
        !released && record.kept.is_empty() && composition.is_some_and(|entry| entry.sequence == 0);
    if unsigned_inception {
        return destroy_inception(config, identifier, stored).await;
    }
    write_device_record(&config.persistence, identifier, &record).await?;
    Ok(vec![])
}

/// Destroys the keys an unsigned inception's device record names and then
/// deletes the record (§17.3). `stored` is the record as the store holds it.
///
/// [`destroy_next_keys`] checks every next-set entry before it destroys any
/// key. Where a member's destroy fails, the record is rewritten keeping only
/// the entries of the members left live; `#0` and `#active` are destroyed
/// either way, and the record is deleted only once every key is gone.
///
/// # Errors
///
/// - [`IdentityError::NextSetConfigMismatch`] or
///   [`IdentityError::CustodySigningFailed`] from [`destroy_next_keys`]'s
///   check; no key is destroyed and the record stays as it was.
/// - [`IdentityError::PersistFailed`] where the rewrite or the delete fails.
async fn destroy_inception<S: EncryptedStorage + Clone>(
    config: &IdentityConfig<S>,
    identifier: &Identifier,
    mut stored: DeviceRecord,
) -> Result<Vec<UndestroyedKey>, IdentityError> {
    let named: Vec<NamedNextKey> = stored.next.iter().map(NamedNextKey::from).collect();
    let mut undestroyed = destroy_next_keys(config, &named).await?;
    if !undestroyed.is_empty() {
        stored.next.retain(|entry| {
            undestroyed.iter().any(|left| {
                *left
                    == UndestroyedKey::NextSetMember {
                        member: entry.member,
                        handle: entry.handle,
                    }
            })
        });
        write_device_record(&config.persistence, identifier, &stored).await?;
    }
    let keys: Vec<KeyHandle> = stored
        .root
        .iter()
        .map(|(_, handle)| *handle)
        .chain(stored.active)
        .collect();
    undestroyed.extend(destroy_root_keys(config, &keys).await);
    if !undestroyed.is_empty() {
        return Ok(undestroyed);
    }
    delete_device_record(&config.persistence, identifier).await?;
    Ok(vec![])
}

/// One next-set key a record names: its member index, the id of the custody
/// that issued its handle, the handle, and, for a device-record entry, the
/// commitment the inception fixed (§17.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct NamedNextKey {
    pub(super) member: u8,
    pub(super) custody_id: [u8; 16],
    pub(super) handle: NextSetKeyHandle,
    /// `None` for a creation-record entry, which carries no commitment.
    pub(super) commitment: Option<[u8; 32]>,
}

impl From<&NextSetEntry> for NamedNextKey {
    fn from(entry: &NextSetEntry) -> Self {
        Self {
            member: entry.member,
            custody_id: entry.custody_id,
            handle: entry.handle,
            commitment: Some(entry.commitment),
        }
    }
}

/// The one path that destroys a recorded next-set key (`03-identity.md`
/// §3.10.10; `09-security-model.md` §9.7.4.1, "Handles and the custody id").
///
/// It first checks every key, and destroys none where one fails: the
/// config's slot at the key's member index must exist, its custody id must
/// equal the recorded one, and where the key carries a commitment and the
/// slot reveals a key under the handle, that key's commitment must equal it.
/// It then destroys every key through its slot, attempting each, and returns
/// every one left live. A handle the custody no longer holds counts as
/// destroyed, which the equal custody id and the never-reissue contract make
/// true.
///
/// # Errors
///
/// - [`IdentityError::NextSetConfigMismatch`] for the first key whose slot is
///   missing, carries another custody id, or reveals another commitment.
/// - [`IdentityError::CustodySigningFailed`] where a reveal fails with a
///   custody error other than `HandleNotFound`.
pub(super) async fn destroy_next_keys<S: EncryptedStorage + Clone>(
    config: &IdentityConfig<S>,
    keys: &[NamedNextKey],
) -> Result<Vec<UndestroyedKey>, IdentityError> {
    let mut slots = Vec::with_capacity(keys.len());
    for key in keys {
        slots.push(checked_slot(config, key).await?);
    }
    let mut undestroyed = Vec::new();
    for (slot, key) in slots.into_iter().zip(keys) {
        match slot.destroy(&key.handle).await {
            Ok(()) | Err(NextSetCustodyError::HandleNotFound) => {}
            Err(error) => {
                tracing::error!(%error, member = key.member, handle = key.handle.id(), "destroying a next-set member failed");
                undestroyed.push(UndestroyedKey::NextSetMember {
                    member: key.member,
                    handle: key.handle,
                });
            }
        }
    }
    Ok(undestroyed)
}

/// The slot that issued `key`, refusing as [`destroy_next_keys`] states.
async fn checked_slot<'a, S: EncryptedStorage + Clone>(
    config: &'a IdentityConfig<S>,
    key: &NamedNextKey,
) -> Result<&'a NextSetCustodySlot, IdentityError> {
    let member = key.member;
    let mismatch = IdentityError::NextSetConfigMismatch { member };
    let Some(slot) = config.next_set.get(usize::from(member)) else {
        tracing::error!(member, "no slot holds a next-set member's index");
        return Err(mismatch);
    };
    if slot.custody_id() != key.custody_id {
        tracing::error!(
            member,
            "a next-set slot's custody did not issue the record's handle"
        );
        return Err(mismatch);
    }
    let Some(commitment) = key.commitment else {
        return Ok(slot);
    };
    match slot.reveal_public_key(&key.handle).await {
        Ok(point) if prerotation_commitment(&point) == commitment => Ok(slot),
        Ok(_) => {
            tracing::error!(
                member,
                "a next-set slot holds a key the record's commitment does not name"
            );
            Err(mismatch)
        }
        // The custody that issued the handle no longer holds it, so the key
        // is destroyed (§9.7.4.1, "Handles and the custody id").
        Err(NextSetCustodyError::HandleNotFound) => Ok(slot),
        Err(error) => {
            tracing::error!(%error, member, handle = key.handle.id(), "revealing a next-set member failed");
            Err(IdentityError::CustodySigningFailed)
        }
    }
}

/// Destroys every recorded next-set key through [`destroy_next_keys`], then
/// each root and `#active` key, and returns every key left live.
///
/// # Errors
///
/// [`destroy_next_keys`]'s refusals, before any key is destroyed.
pub(super) async fn destroy_keys<S: EncryptedStorage + Clone>(
    config: &IdentityConfig<S>,
    next: &[NamedNextKey],
    keys: &[KeyHandle],
) -> Result<Vec<UndestroyedKey>, IdentityError> {
    let mut undestroyed = destroy_next_keys(config, next).await?;
    undestroyed.extend(destroy_root_keys(config, keys).await);
    Ok(undestroyed)
}

/// Destroys each root and `#active` key, returning every one left live. A
/// key the custody no longer holds counts as destroyed.
async fn destroy_root_keys<S: EncryptedStorage + Clone>(
    config: &IdentityConfig<S>,
    keys: &[KeyHandle],
) -> Vec<UndestroyedKey> {
    let mut undestroyed = Vec::new();
    for key in keys {
        match config.custody.destroy_key(key).await {
            Ok(()) | Err(PlatformError::KeyNotFound) => {}
            Err(error) => {
                tracing::error!(%error, handle = key.id(), "destroying a root or #active key failed");
                undestroyed.push(UndestroyedKey::Key(*key));
            }
        }
    }
    undestroyed
}
