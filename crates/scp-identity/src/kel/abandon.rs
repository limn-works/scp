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
use super::{Identity, IdentityConfig, IdentityError};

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
    ///   config's slot at a next-set entry's member index does not hold the
    ///   key the entry names; no key is destroyed and the record stays as it
    ///   was.
    /// - [`IdentityError::CustodySigningFailed`] where a custody fails to
    ///   destroy a key; the record then still names every key left live.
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
/// Before any destroy it checks every next-set entry: the config's slot at
/// the entry's member index must reveal, for the entry's handle, a key whose
/// pre-rotation commitment is the entry's (`03-identity.md` §3.10.10). It
/// then destroys each member and rewrites the record without that member's
/// entry before it destroys the next, then destroys `#0` and `#active`.
///
/// # Errors
///
/// - [`IdentityError::NextSetConfigMismatch`] for the first entry whose slot
///   is missing, holds no key under the handle, fails to reveal it, or
///   reveals another commitment; no key is destroyed and the record stays
///   as it was.
/// - [`IdentityError::PersistFailed`] where a rewrite or the delete fails.
async fn destroy_inception<S: EncryptedStorage + Clone>(
    config: &IdentityConfig<S>,
    identifier: &Identifier,
    mut stored: DeviceRecord,
) -> Result<Vec<UndestroyedKey>, IdentityError> {
    for entry in &stored.next {
        check_next_entry(config, entry).await?;
    }
    let mut undestroyed = Vec::new();
    // Each destroyed member's entry leaves the record before the next
    // member's destroy, so a crash leaves at most one entry naming a
    // destroyed key, which the retry's check refuses (§17.3).
    let entries = stored.next.clone();
    for entry in entries {
        if let Some(left) = destroy_member(config, entry.member, entry.handle).await {
            undestroyed.push(left);
            continue;
        }
        stored.next.retain(|kept| kept.member != entry.member);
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

/// Refuses an entry whose slot does not hold the key the entry names.
async fn check_next_entry<S: EncryptedStorage + Clone>(
    config: &IdentityConfig<S>,
    entry: &NextSetEntry,
) -> Result<(), IdentityError> {
    let member = entry.member;
    let mismatch = IdentityError::NextSetConfigMismatch { member };
    let Some(slot) = config.next_set.get(usize::from(member)) else {
        tracing::error!(member, "no slot holds a next-set member's index");
        return Err(mismatch);
    };
    // A custody's answer that it holds no key under a handle is never proof
    // that the key was destroyed, so it is a mismatch too (§3.10.10).
    let point = slot.reveal_public_key(&entry.handle).await.map_err(|error| {
        tracing::error!(%error, member, handle = entry.handle.id(), "a next-set slot revealed no key for the record's handle");
        mismatch
    })?;
    if prerotation_commitment(&point) != entry.commitment {
        tracing::error!(
            member,
            "a next-set slot holds a key the record's commitment does not name"
        );
        return Err(mismatch);
    }
    Ok(())
}

/// Destroys each next-set handle through the config's slot at its member
/// index, and each key, attempting every handle, and returns every one it
/// failed to destroy. A handle the custody no longer holds counts as
/// destroyed, which a custody that never reissues an id makes safe
/// (`16-test-infrastructure.md` §16.12.3, §16.12.3a).
pub(super) async fn destroy_keys<S: EncryptedStorage + Clone>(
    config: &IdentityConfig<S>,
    next: &[(u8, NextSetKeyHandle)],
    keys: &[KeyHandle],
) -> Vec<UndestroyedKey> {
    let mut undestroyed = Vec::new();
    for &(member, handle) in next {
        undestroyed.extend(destroy_member(config, member, handle).await);
    }
    undestroyed.extend(destroy_root_keys(config, keys).await);
    undestroyed
}

/// Destroys `handle` through the config's slot at `member`, returning it
/// where it stays live. A member index with no slot destroys nothing.
async fn destroy_member<S: EncryptedStorage + Clone>(
    config: &IdentityConfig<S>,
    member: u8,
    handle: NextSetKeyHandle,
) -> Option<UndestroyedKey> {
    let left = UndestroyedKey::NextSetMember { member, handle };
    let Some(slot) = config.next_set.get(usize::from(member)) else {
        tracing::error!(
            member,
            handle = handle.id(),
            "no slot holds a next-set member's index"
        );
        return Some(left);
    };
    match slot.destroy(&handle).await {
        Ok(()) | Err(NextSetCustodyError::HandleNotFound) => None,
        Err(error) => {
            tracing::error!(%error, member, handle = handle.id(), "destroying a next-set member failed");
            Some(left)
        }
    }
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
