//! `Identity::unfinished` and `Identity::abandon_unfinished`
//! (`03-identity.md` §3.10.10; `17-persistence-and-storage.md` §17.3): the
//! listing that reaches every key a creation or a composition left, and the
//! call that abandons one.

use std::future::Future;

use scp_did::Identifier;
use scp_platform::EncryptedStorage;

use super::abandon::{NamedNextKey, abandon_composition, all_destroyed, destroy_keys};
use super::creation_record::{
    CreationId, CreationRecord, delete_creation_record, list_creations, read_creation_record,
};
use super::device_record::{DEVICE_RECORD_PREFIX, DEVICE_RECORD_SUFFIX, read_device_record};
use super::{Identity, IdentityConfig, IdentityError, parse_identifier};

/// An event that is not reveal-authorized, which this device composed and
/// returned as awaiting signatures and has not published
/// (`09-security-model.md` §9.7.4.2 R10, §9.18.17).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeptComposition {
    /// The identity the event creates or extends.
    pub identifier: Identifier,
    /// The event's sequence.
    pub sequence: u64,
    /// SHA-256 of the event's signed preimage.
    pub event_digest: [u8; 32],
}

/// One item [`Identity::unfinished`] lists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unfinished {
    /// A creation record a crash, a runtime shutdown or a failed cleanup
    /// left behind (§17.3).
    Creation(CreationId),
    /// A composition this device kept and has neither published nor
    /// abandoned.
    Composition(KeptComposition),
}

impl<S: EncryptedStorage + Clone + 'static> Identity<S> {
    /// Lists every creation record and every `KeptComposition` the config's
    /// store holds (§17.3): creations first, in key order, then each
    /// identity's compositions. A creation record that names an identifier
    /// whose device record exists is deleted and not listed, because that
    /// creation finished and its device record owns the keys (§17.3, "One
    /// record owns a key").
    ///
    /// # Errors
    ///
    /// [`IdentityError::PersistFailed`] where the store cannot be listed,
    /// read or written, or a key under a record prefix is not one `create`
    /// writes.
    pub fn unfinished(
        config: &IdentityConfig<S>,
    ) -> impl Future<Output = Result<Vec<Unfinished>, IdentityError>> + Send + 'static {
        let config = config.clone();
        async move {
            let store = &config.persistence;
            let mut items: Vec<Unfinished> = Vec::new();
            for creation in list_creations(store).await? {
                let _held = config.record_lock.hold().await;
                let Some(record) = read_creation_record(store, creation).await? else {
                    continue;
                };
                if finished(store, &record).await? {
                    delete_creation_record(store, creation).await?;
                    continue;
                }
                items.push(Unfinished::Creation(creation));
            }
            let keys = store
                .list_keys(DEVICE_RECORD_PREFIX)
                .await
                .map_err(|error| {
                    tracing::error!(%error, "listing device records failed");
                    IdentityError::PersistFailed
                })?;
            for key in &keys {
                let Some(component) = key
                    .strip_prefix(DEVICE_RECORD_PREFIX)
                    .and_then(|rest| rest.strip_suffix(DEVICE_RECORD_SUFFIX))
                    .filter(|component| !component.contains('/'))
                else {
                    // Another record under `identity/`, such as a creation
                    // record or a DID document (§17.3).
                    continue;
                };
                let identifier = parse_identifier(component).map_err(|error| {
                    tracing::error!(key, %error, "a device-record key names no identifier");
                    IdentityError::PersistFailed
                })?;
                let Some(record) = read_device_record(store, &identifier).await? else {
                    continue;
                };
                items.extend(record.kept.iter().map(|entry| {
                    Unfinished::Composition(KeptComposition {
                        identifier: entry.identifier,
                        sequence: entry.sequence,
                        event_digest: entry.event_digest,
                    })
                }));
            }
            Ok(items)
        }
    }

    /// Abandons one listed item. For a creation it checks every next-set
    /// entry's slot, destroys every key the record names, treating a handle
    /// the issuing custody no longer holds as destroyed, then deletes the
    /// record; for a composition it runs
    /// [`abandon_pending`](Self::abandon_pending)'s body.
    ///
    /// Must be awaited inside a Tokio runtime: the work runs in a spawned
    /// task, so dropping the returned future leaves the record naming every
    /// key it did not destroy.
    ///
    /// # Errors
    ///
    /// - [`IdentityError::NoUnfinishedCreation`] where the store holds no
    ///   record for the creation, or holds one that names an identifier whose
    ///   device record exists, which it deletes; nothing was destroyed.
    /// - [`IdentityError::NoPendingSignature`] where the device record holds
    ///   no entry for the composition.
    /// - [`IdentityError::NextSetConfigMismatch`] where a record names a
    ///   next-set member the config has no slot for, or one whose slot's
    ///   custody id differs from the recorded one, or, for a composition, a
    ///   slot that reveals a key with another commitment; no key is
    ///   destroyed.
    /// - [`IdentityError::CustodySigningFailed`] where a custody fails to
    ///   reveal or destroy a key; the record then stays, naming every key
    ///   left live.
    /// - [`IdentityError::PersistFailed`] where a record cannot be read,
    ///   written or removed, or the runtime cancelled the task.
    pub fn abandon_unfinished(
        config: &IdentityConfig<S>,
        item: &Unfinished,
    ) -> impl Future<Output = Result<(), IdentityError>> + Send + 'static {
        let config = config.clone();
        let item = *item;
        async move {
            let task = tokio::spawn(async move {
                match item {
                    Unfinished::Creation(creation) => abandon_creation(&config, creation).await,
                    Unfinished::Composition(kept) => all_destroyed(
                        abandon_composition(&config, &kept.identifier, &kept.event_digest).await,
                    ),
                }
            });
            match task.await {
                Ok(result) => result,
                Err(join) if join.is_panic() => std::panic::resume_unwind(join.into_panic()),
                Err(join) => {
                    tracing::error!(%join, "the runtime cancelled abandon_unfinished");
                    Err(IdentityError::PersistFailed)
                }
            }
        }
    }
}

/// Destroys every key `creation`'s record names, then deletes the record,
/// all under the record lock, so a `create` still running finds the record
/// gone at its next rewrite and cleans up after itself (§17.3). The next-set
/// keys go through `destroy_next_keys`, which refuses a missing slot or a
/// slot of another custody before any destroy. A record whose creation
/// finished destroys nothing: it is deleted, and the call refuses.
async fn abandon_creation<S: EncryptedStorage + Clone>(
    config: &IdentityConfig<S>,
    creation: CreationId,
) -> Result<(), IdentityError> {
    let _held = config.record_lock.hold().await;
    let store = &config.persistence;
    let Some(record) = read_creation_record(store, creation).await? else {
        return Err(IdentityError::NoUnfinishedCreation);
    };
    if finished(store, &record).await? {
        return drop_finished(store, creation).await;
    }
    let next: Vec<NamedNextKey> = record
        .next
        .iter()
        .flat_map(|entry| {
            entry.handles().map(|(member, handle)| NamedNextKey {
                member,
                custody_id: entry.custody_id,
                handle,
                commitment: None,
            })
        })
        .collect();
    let undestroyed = destroy_keys(config, &next, &record.keys).await?;
    if !undestroyed.is_empty() {
        return Err(IdentityError::CustodySigningFailed);
    }
    delete_creation_record(store, creation).await
}

/// Deletes the creation record of a finished creation, whose device record
/// owns every key, destroys no key, and refuses with
/// `NoUnfinishedCreation` (§17.3, "One record owns a key").
///
/// # Errors
///
/// [`IdentityError::NoUnfinishedCreation`] once the record is gone;
/// [`IdentityError::PersistFailed`] where the delete fails.
async fn drop_finished<S: EncryptedStorage>(
    store: &S,
    creation: CreationId,
) -> Result<(), IdentityError> {
    delete_creation_record(store, creation).await?;
    Err(IdentityError::NoUnfinishedCreation)
}

/// Whether `record` names an identifier whose device record exists: the
/// creation finished, its delete was interrupted, and the device record owns
/// every key (§17.3, "One record owns a key").
///
/// # Errors
///
/// [`IdentityError::PersistFailed`] where the device record cannot be read.
async fn finished<S: EncryptedStorage>(
    store: &S,
    record: &CreationRecord,
) -> Result<bool, IdentityError> {
    match &record.identifier {
        Some(identifier) => Ok(read_device_record(store, identifier).await?.is_some()),
        None => Ok(false),
    }
}
