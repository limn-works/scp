//! Serializable snapshot of an [`ScpMlsGroup`]'s in-memory state.
//!
//! The native runtime persists MLS crypto state by snapshotting the in-memory
//! `OpenMLS` provider out-of-band (§17.9.1); an in-browser client does the same,
//! backing the blob with `IndexedDB`/OPFS (ADR-057 component 3). Both need one
//! operation to serialize an `ScpMlsGroup` — the `OpenMLS` `MemoryStorage`
//! contents (group tree, epoch secrets, key schedule), the group id required to
//! reload it, the P-256 MLS signer and the group's pending leaf signers — into
//! a single opaque blob, and one to
//! reconstruct a live group from it.
//!
//! This module owns exactly that primitive. It lives in `scp-mls` (not the
//! callers) because the `OpenMLS` provider internals — `provider().storage()`,
//! `MlsGroup::load`, [`ScpMlsGroup::from_parts`] — are this crate's concern; a
//! caller should serialize a group without reaching into openmls. The mechanics
//! mirror the proven native-runtime `export_crypto_state` / `restore_crypto_state`
//! path (`scp-runtime/src/crypto/mls/provider.rs`, §17.9.1) so both targets
//! round-trip identically.
//!
//! # Security — this blob contains raw private key material
//!
//! `MlsGroupSnapshot` carries the P-256 signer private key and the `OpenMLS`
//! `MemoryStorage` dump (which includes MLS epoch secrets and HPKE private
//! keys). It is NOT self-encrypting: the `Storage` backend that persists it MUST
//! provide encryption at rest (§17.5, and the ADR-057 tab-boundary consequence —
//! the browser tab is the plaintext/custody boundary). The intermediate snapshot
//! structs hold their key-bearing fields in `Zeroizing` types, so a struct
//! wipes its key material when it drops, on success and on an early return.
//! Buffers that serde allocates and frees while decoding a blob are wiped as
//! they are freed by the wiping global allocator every shipped artifact
//! installs (security model spec §9.15, freed heap memory), and by nothing in
//! an application that links this crate without `scp-alloc`.
//!
//! # Relationship to the native runtime snapshot (do NOT unify blindly)
//!
//! The native runtime has its own crypto-state snapshot
//! (`MlsCryptoSnapshot` in `scp-runtime/src/crypto/mls/provider.rs`) with a
//! **different, flat byte layout** — it folds provider storage, signer, sender
//! keys, wrapping keypair, and sequence counters into one struct. This crate's snapshots
//! deliberately keep their own, smaller byte format (group state + signer, or
//! pending material + signer): they are not byte-compatible with the runtime's,
//! and are not meant to be. A future refactor MUST NOT "unify" the two formats
//! on the assumption they are the same shape — they are not.
//!
//! # Restore checks
//!
//! A group restore runs `MlsGroup::load`, then
//! [`ScpMlsGroup::from_parts`](crate::ScpMlsGroup::from_parts), which checks
//! the ciphersuite, the signer, and that the signer is the own leaf's key. A
//! pending-join restore loads no group, so it runs only
//! [`check_p256_signer`](crate::group::check_p256_signer). No older snapshot
//! is migrated.

use openmls::prelude::{GroupId, MlsGroup};
use openmls_basic_credential::SignatureKeyPair;
use openmls_traits::OpenMlsProvider;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::InMemoryMlsProvider;
use crate::error::MlsError;
use crate::group::{PendingSigners, ScpMlsGroup};
use crate::provider::is_signer_storage_key;

/// The shared secret-bearing core of both snapshot types: the `OpenMLS`
/// `MemoryStorage` dump plus the MLS signer.
///
/// Both [`MlsGroupSnapshot`] and [`PendingJoinSnapshot`] carry exactly this pair
/// of key-bearing fields and need identical machinery over them — `Debug`
/// redaction, zeroization, the capture-from-`(provider, signer)` dump, and the
/// rebuild-into-`(provider, signer)`. Factoring it here means a future
/// zeroize/Debug/format change is made once and cannot silently miss one of the
/// two snapshot types.
///
/// Serialized with `MessagePack` (`rmp_serde`), the codebase's name-tagged,
/// width-/endianness-independent wire form (ADR-057), so a native and a wasm32
/// build produce a byte-compatible encoding.
///
/// Both fields are `Zeroizing`, so a dump wipes its key material when it
/// drops; `Zeroizing`'s serde impls delegate to the inner value, so the
/// encoding is that of the plain fields.
#[derive(Serialize, Deserialize)]
struct ProviderSignerDump {
    /// The raw key-value pairs from the `OpenMLS` `MemoryStorage`. Each pair is
    /// `(key_bytes, value_bytes)`. Includes MLS epoch secrets, HPKE private keys,
    /// and the key schedule; the signer travels only in `signer_bytes`.
    mls_storage_entries: ProviderStorageEntries,
    /// The MLS signer (`SignatureKeyPair`) serialized to bytes via serde.
    /// `SignatureKeyPair` does not derive `Clone` without the `clonable`
    /// feature, so it is serialized separately and stored here.
    signer_bytes: Zeroizing<Vec<u8>>,
    /// The group's pending leaf signers (`17-persistence-and-storage.md`
    /// §17.9.1), each encoded as `signer_bytes` is. Absent from the encoding
    /// when there are none, so a dump without pending signers encodes as
    /// one written before the field existed; a pending-join dump has none.
    #[serde(default, skip_serializing_if = "no_pending_signers")]
    pending_signer_bytes: PendingSignerBytes,
}

/// Whether a dump holds no pending leaf signer.
fn no_pending_signers(pending: &PendingSignerBytes) -> bool {
    pending.is_empty()
}

// SECURITY: manual `Debug` redacts both key-bearing fields. `Clone` is
// intentionally NOT derived — this holds the P-256 signer private key and the
// MLS epoch/HPKE secrets in `mls_storage_entries`, and must not be freely
// duplicated.
impl std::fmt::Debug for ProviderSignerDump {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProviderSignerDump")
            .field(
                "mls_storage_entries",
                &format_args!("[{} entries, REDACTED]", self.mls_storage_entries.len()),
            )
            .field("signer_bytes", &"[REDACTED]")
            .field(
                "pending_signer_bytes",
                &format_args!("[{} signers, REDACTED]", self.pending_signer_bytes.len()),
            )
            .finish()
    }
}

impl ProviderSignerDump {
    /// Captures `group`'s provider, signer and pending leaf signers into a
    /// serializable dump.
    ///
    /// # Errors
    ///
    /// The errors of [`ScpMlsGroup::capture_signers_and_storage`].
    fn of_group(group: &ScpMlsGroup) -> Result<Self, MlsError> {
        let CapturedGroupSigners {
            signer_bytes,
            pending_signer_bytes,
            mls_storage_entries,
        } = group.capture_signers_and_storage()?;
        Ok(Self {
            mls_storage_entries,
            signer_bytes,
            pending_signer_bytes,
        })
    }

    /// Captures a pending join's `(provider, signer)` pair, which has no
    /// group and so no pending leaf signer, into a serializable dump.
    ///
    /// # Errors
    ///
    /// The errors of [`capture_signer_and_storage`].
    fn pre_join(
        provider: &InMemoryMlsProvider,
        signer: &SignatureKeyPair,
    ) -> Result<Self, MlsError> {
        let (signer_bytes, mls_storage_entries) = capture_signer_and_storage(provider, signer)?;
        Ok(Self {
            mls_storage_entries,
            signer_bytes,
            pending_signer_bytes: Zeroizing::default(),
        })
    }

    /// Rebuilds a fresh in-memory provider (with the persisted storage entries
    /// re-injected) and deserializes the signer.
    ///
    /// Drains `mls_storage_entries` into the new provider through
    /// [`InMemoryMlsProvider::from_storage_entries`], whose storage's `Drop`
    /// wipes them; the signer bytes are wiped when the consumed dump drops. The
    /// signer is never written into the provider's storage: every openmls
    /// operation SCP calls takes it as an argument (persistence spec §17.9).
    ///
    /// # Errors
    ///
    /// Returns [`MlsError::SignerStorageForbidden`] if a storage entry carries
    /// openmls's signature-key-pair label (§17.9.1), and [`MlsError::Snapshot`]
    /// if the provider-storage lock is poisoned or the signer cannot be
    /// reconstructed.
    fn rebuild(mut self) -> Result<RebuiltDump, MlsError> {
        let provider = InMemoryMlsProvider::from_storage_entries(&mut self.mls_storage_entries)?;
        let (signer, pending) = decode_signers(&self.signer_bytes, &self.pending_signer_bytes)?;
        Ok((provider, signer, pending))
    }
}

/// A rebuilt dump: the provider, the signer and the pending leaf signers.
type RebuiltDump = (InMemoryMlsProvider, SignatureKeyPair, PendingSigners);

/// The pending leaf signers' encodings, each the named `MessagePack`
/// encoding of one `SignatureKeyPair`, as the signer's is. Wiped on drop;
/// encodes as the plain `Vec` it wraps.
pub type PendingSignerBytes = Zeroizing<Vec<Vec<u8>>>;

/// A group's signer and pending leaf signers, encoded for a snapshot, with
/// its provider's storage entries.
///
/// Each field has a type that wipes on drop (`17-persistence-and-storage.md`
/// §17.9.1).
///
/// [`ScpMlsGroup::capture_signers_and_storage`] is the only way to read a
/// group's signer for storage, and it returns the pending leaf signers with
/// it, so no stored form of a group can leave them out.
/// [`decode_signers`] is its inverse for the two signer fields.
pub struct CapturedGroupSigners {
    /// The signer's named `MessagePack` encoding.
    pub signer_bytes: Zeroizing<Vec<u8>>,
    /// The pending leaf signers' encodings.
    pub pending_signer_bytes: PendingSignerBytes,
    /// The provider's storage entries.
    pub mls_storage_entries: ProviderStorageEntries,
}

// SECURITY: manual `Debug` redacts every field; `Clone` is not derived.
impl std::fmt::Debug for CapturedGroupSigners {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CapturedGroupSigners")
            .field("signer_bytes", &"[REDACTED]")
            .field(
                "pending_signer_bytes",
                &format_args!("[{} signers, REDACTED]", self.pending_signer_bytes.len()),
            )
            .field(
                "mls_storage_entries",
                &format_args!("[{} entries, REDACTED]", self.mls_storage_entries.len()),
            )
            .finish()
    }
}

/// Decodes the signer and the pending leaf signers that
/// [`ScpMlsGroup::capture_signers_and_storage`] encoded, for
/// [`ScpMlsGroup::from_parts`], which checks each one.
///
/// # Errors
///
/// [`MlsError::Snapshot`] if an encoding does not decode to a
/// `SignatureKeyPair`.
pub fn decode_signers(
    signer_bytes: &[u8],
    pending_signer_bytes: &[Vec<u8>],
) -> Result<(SignatureKeyPair, PendingSigners), MlsError> {
    let signer: SignatureKeyPair = rmp_serde::from_slice(signer_bytes)
        .map_err(|e| MlsError::Snapshot(format!("signer deserialization: {e}")))?;
    let mut pending = Vec::with_capacity(pending_signer_bytes.len());
    for bytes in pending_signer_bytes {
        let pending_signer: SignatureKeyPair = rmp_serde::from_slice(bytes)
            .map_err(|e| MlsError::Snapshot(format!("pending signer deserialization: {e}")))?;
        pending.push(pending_signer);
    }
    Ok((signer, PendingSigners::from_restored(pending)))
}

/// The `(key, value)` pairs of an in-memory provider's storage, the form
/// [`capture_signer_and_storage`] returns them in. Wiped on drop, keys and
/// values both; encodes as the plain `Vec` it wraps.
pub type ProviderStorageEntries = Zeroizing<Vec<(Vec<u8>, Vec<u8>)>>;

/// Captures `signer`'s named `MessagePack` encoding and a clone of
/// `provider`'s storage entries, returned as `(signer_bytes,
/// mls_storage_entries)`, both in types that wipe on drop.
///
/// The signer is encoded first, into a `Zeroizing` buffer. The storage lock
/// is read next, and the entries are cloned into a `Zeroizing` vector. No
/// plain copy of a secret is live across a fallible step, so an early return
/// drops only wiping types (security model spec §9.15 step 2; buffers freed on
/// the way are covered by §9.15, freed heap memory).
///
/// A storage key that carries openmls's signature-key-pair label fails the
/// capture with [`MlsError::SignerStorageForbidden`] and no entries, so a
/// signer that reached provider storage never enters a snapshot (persistence
/// spec §17.9.1).
///
/// # Errors
///
/// [`MlsError::SignerStorageForbidden`] if any storage key is a signer key, and
/// [`MlsError::Snapshot`] if the signer cannot be encoded or the
/// provider-storage lock is poisoned.
pub fn capture_signer_and_storage(
    provider: &InMemoryMlsProvider,
    signer: &SignatureKeyPair,
) -> Result<(Zeroizing<Vec<u8>>, ProviderStorageEntries), MlsError> {
    let signer_bytes = rmp_serde::to_vec_named(signer)
        .map(Zeroizing::new)
        .map_err(|e| MlsError::Snapshot(format!("signer serialization: {e}")))?;
    let values = provider
        .storage()
        .values()
        .read()
        .map_err(|e| MlsError::Snapshot(format!("provider storage lock poisoned: {e}")))?;
    if values.keys().any(|k| is_signer_storage_key(k)) {
        return Err(MlsError::SignerStorageForbidden);
    }
    let mut mls_storage_entries = Zeroizing::new(Vec::with_capacity(values.len()));
    for (k, v) in values.iter() {
        mls_storage_entries.push((k.clone(), v.clone()));
    }
    drop(values);
    Ok((signer_bytes, mls_storage_entries))
}

/// A serializable snapshot of an [`ScpMlsGroup`]'s in-memory state.
///
/// Round-trips through [`ScpMlsGroup::serialize_state`] /
/// [`ScpMlsGroup::deserialize_state`]. See the module docs for the security
/// contract (raw private key material; storage-layer encryption-at-rest is
/// required). Its secret material lives entirely in the embedded
/// [`ProviderSignerDump`], whose fields wipe on drop.
#[derive(Serialize, Deserialize)]
pub(crate) struct MlsGroupSnapshot {
    /// The provider dump + MLS signer (the shared secret-bearing core).
    provider_signer: ProviderSignerDump,
    /// The MLS group id bytes. Required to call `MlsGroup::load` on restore.
    group_id: Vec<u8>,
}

// SECURITY: manual `Debug`. The secret fields are inside `provider_signer`, whose
// own `Debug` redacts them. `Clone` is intentionally NOT derived (holds private
// keys via the embedded dump).
impl std::fmt::Debug for MlsGroupSnapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MlsGroupSnapshot")
            .field("provider_signer", &self.provider_signer)
            .field("group_id", &format_args!("[{} bytes]", self.group_id.len()))
            .finish()
    }
}

impl ScpMlsGroup {
    /// Captures this group's signer and pending leaf signers, each in the
    /// encoding a snapshot stores, and a clone of its provider's storage
    /// entries (§17.9.1). Both snapshots of a group read the signer only
    /// here: [`Self::serialize_state`] and the native runtime's MLS crypto
    /// snapshot.
    ///
    /// # Errors
    ///
    /// [`MlsError::GroupDestroyed`] if the group has been destroyed, and the
    /// errors of [`capture_signer_and_storage`]; [`MlsError::Snapshot`] if a
    /// pending signer cannot be encoded.
    pub fn capture_signers_and_storage(&self) -> Result<CapturedGroupSigners, MlsError> {
        let (signer_bytes, mls_storage_entries) =
            capture_signer_and_storage(self.provider(), self.signer_key_pair()?)?;
        let mut pending_signer_bytes =
            Zeroizing::new(Vec::with_capacity(self.pending_signers.as_slice().len()));
        for pending_signer in self.pending_signers.as_slice() {
            let bytes = rmp_serde::to_vec_named(pending_signer)
                .map_err(|e| MlsError::Snapshot(format!("pending signer serialization: {e}")))?;
            pending_signer_bytes.push(bytes);
        }
        Ok(CapturedGroupSigners {
            signer_bytes,
            pending_signer_bytes,
            mls_storage_entries,
        })
    }

    /// Serializes this group's full in-memory state into an opaque `MessagePack`
    /// blob for out-of-band persistence (§17.9.1, ADR-057 component 3).
    ///
    /// Captures the `OpenMLS` provider storage, the group id, and the MLS signer —
    /// everything [`Self::deserialize_state`] needs to reconstruct a live group.
    /// The intermediate snapshot's key material is zeroized before returning.
    ///
    /// # Errors
    ///
    /// Returns [`MlsError::GroupDestroyed`] if the group or signer has already
    /// been destroyed, [`MlsError::SignerStorageForbidden`] if a provider
    /// storage key carries openmls's signature-key-pair label (§17.9.1), or
    /// [`MlsError::Snapshot`] if the provider-storage lock is poisoned or
    /// `MessagePack` serialization fails.
    ///
    /// The blob carries the signer and the provider's secrets, so it is
    /// returned in a buffer wiped on drop (security model spec §9.15).
    pub fn serialize_state(&self) -> Result<Zeroizing<Vec<u8>>, MlsError> {
        let group_id = self.group_id()?.to_vec();
        let provider_signer = ProviderSignerDump::of_group(self)?;

        let snapshot = MlsGroupSnapshot {
            provider_signer,
            group_id,
        };

        // The dump's `Zeroizing` fields wipe the intermediate key material when
        // `snapshot` drops, on success and on error.
        rmp_serde::to_vec_named(&snapshot)
            .map(Zeroizing::new)
            .map_err(|e| MlsError::Snapshot(format!("snapshot serialization: {e}")))
    }

    /// Reconstructs a live [`ScpMlsGroup`] from a blob produced by
    /// [`Self::serialize_state`].
    ///
    /// Rebuilds a fresh in-memory provider, re-injects the persisted storage
    /// entries, deserializes the signer, reloads the
    /// group via `MlsGroup::load`, and reassembles via [`Self::from_parts`]. The
    /// intermediate snapshot's key material is zeroized before returning.
    ///
    /// # Errors
    ///
    /// Returns [`MlsError::SignerStorageForbidden`] if a storage entry in the
    /// blob carries openmls's signature-key-pair label (§17.9.1), and
    /// [`MlsError::Snapshot`] if the blob cannot be deserialized, the
    /// provider-storage lock is poisoned, the signer cannot be deserialized, or
    /// the group cannot be reloaded (`MlsGroup::load` errored or returned `None` —
    /// the blob does not contain a group under the recorded id).
    /// Returns [`MlsError::UnsupportedCiphersuite`] if the reloaded group is not
    /// on `SCP_CIPHERSUITE`, and [`MlsError::InvalidSigner`] if the signer is not
    /// a valid P-256 key pair.
    pub fn deserialize_state(blob: &[u8]) -> Result<Self, MlsError> {
        let MlsGroupSnapshot {
            provider_signer,
            group_id,
        } = rmp_serde::from_slice(blob)
            .map_err(|e| MlsError::Snapshot(format!("snapshot deserialization: {e}")))?;

        // Rebuild the provider + signer from the shared dump (drains storage
        // entries into a fresh provider; the dump's signer bytes are wiped as
        // it drops).
        let (provider, signer, pending) = provider_signer.rebuild()?;

        let group_id = GroupId::from_slice(&group_id);
        let mls_group = MlsGroup::load(provider.storage(), &group_id)
            .map_err(|e| MlsError::Snapshot(format!("MlsGroup::load storage error: {e}")))?
            .ok_or_else(|| {
                MlsError::Snapshot(
                    "MlsGroup::load returned None — group not found in restored storage".to_owned(),
                )
            })?;

        // Restore order: load, then `from_parts` checks the ciphersuite, the
        // signer and each pending leaf signer, and that the signer is the own
        // leaf's key, and drops any pending signer that no pending own Commit
        // or Update proposal carries.
        Self::from_parts(mls_group, provider, signer, pending)
    }
}

/// A serializable snapshot of unconsumed pending-join material, bound to the
/// identity and context it belongs to.
///
/// Between generating a `KeyPackage` ([`crate::group::generate_key_package`]) and
/// processing the resulting Welcome, a prospective member must retain the private
/// half of that key package — the `OpenMLS` provider storage entries holding the
/// HPKE init/encryption private keys, plus the MLS signer. Unlike
/// [`MlsGroupSnapshot`] there is **no group yet**: this captures a bare
/// `(provider, signer)` pair so an in-browser driver can persist it across a tab
/// close and resume the join on reopen (ADR-057 T2, §17.9.1).
///
/// # Identity / context binding
///
/// The blob also records the `owner_did` (the identity that generated the key
/// package) and the `context_id` it is for. Without these a swapped pending blob
/// would silently drive a *different* identity into a group under this leaf
/// credential, or bind this key package to the wrong context. [`restore_pending_join`]
/// returns both so the caller (the `scp-client` driver) verifies them against the
/// restoring identity and the storage-key-derived context id, failing closed.
///
/// # Security — this blob contains raw private key material
///
/// Carries the P-256 signer private key and the `OpenMLS` `MemoryStorage` dump
/// (HPKE private keys) via the embedded [`ProviderSignerDump`]. It is NOT
/// self-encrypting: the `Storage` backend that persists it MUST provide
/// encryption at rest (§17.5, ADR-057 tab boundary). Its secret material sits
/// in the dump's `Zeroizing` fields, wiped whenever the snapshot drops.
#[derive(Serialize, Deserialize)]
pub(crate) struct PendingJoinSnapshot {
    /// The provider dump + MLS signer (the shared secret-bearing core).
    provider_signer: ProviderSignerDump,
    /// The DID of the identity that generated this key package. Verified on
    /// restore against the restoring client's DID.
    owner_did: String,
    /// The context id this pending join is for. Verified on restore against the
    /// storage-key-derived context id.
    context_id: String,
}

// SECURITY: manual `Debug`. The secret fields are inside `provider_signer`, whose
// own `Debug` redacts them; `owner_did` / `context_id` are non-secret bindings.
// `Clone` is intentionally NOT derived (holds private keys via the embedded dump).
impl std::fmt::Debug for PendingJoinSnapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PendingJoinSnapshot")
            .field("provider_signer", &self.provider_signer)
            .field("owner_did", &self.owner_did)
            .field("context_id", &self.context_id)
            .finish()
    }
}

/// Serializes unconsumed pending-join material for out-of-band persistence,
/// bound to `owner_did` and `context_id`.
///
/// Captures a bare `(provider, signer)` pair from
/// [`crate::group::generate_key_package`] into an opaque `MessagePack` blob
/// (§17.9.1, ADR-057 component 3), tagged with the owning identity and context so
/// a swapped blob is detectable on restore. The inverse is [`restore_pending_join`].
/// The intermediate snapshot's key material is zeroized before returning.
///
/// # Errors
///
/// Returns [`MlsError::SignerStorageForbidden`] if a provider storage key
/// carries openmls's signature-key-pair label (§17.9.1), and
/// [`MlsError::Snapshot`] if the provider-storage lock is poisoned or
/// `MessagePack` serialization fails.
///
/// The blob is returned in a buffer wiped on drop, as
/// [`ScpMlsGroup::serialize_state`] returns its blob.
pub fn serialize_pending_join(
    provider: &InMemoryMlsProvider,
    signer: &SignatureKeyPair,
    owner_did: &str,
    context_id: &str,
) -> Result<Zeroizing<Vec<u8>>, MlsError> {
    let provider_signer = ProviderSignerDump::pre_join(provider, signer)?;

    let snapshot = PendingJoinSnapshot {
        provider_signer,
        owner_did: owner_did.to_owned(),
        context_id: context_id.to_owned(),
    };

    // The dump's `Zeroizing` fields wipe the intermediate key material when
    // `snapshot` drops, on success and on error.
    rmp_serde::to_vec_named(&snapshot)
        .map(Zeroizing::new)
        .map_err(|e| MlsError::Snapshot(format!("pending snapshot serialization: {e}")))
}

/// Reconstructs the `(provider, signer)` pair plus the recorded `(owner_did,
/// context_id)` binding from a pending-join blob.
///
/// Produced by [`serialize_pending_join`]; the returned provider/signer pair is
/// ready to hand to [`crate::group::join_group_from_bytes`] when the Welcome
/// arrives, and the returned `owner_did` / `context_id` let the caller verify the
/// blob was not swapped (identity confusion / mislabeled context) before using
/// it. Returns `(provider, signer, owner_did, context_id)` in that order. Rebuilds
/// a fresh in-memory provider and re-injects the persisted storage entries, then
/// deserializes the signer; the intermediate snapshot's key material is zeroized
/// before returning.
///
/// # Errors
///
/// Returns [`MlsError::SignerStorageForbidden`] if a storage entry in the blob
/// carries openmls's signature-key-pair label (§17.9.1), and
/// [`MlsError::Snapshot`] if the blob cannot be deserialized, the
/// provider-storage lock is poisoned, or the signer cannot be reconstructed.
/// Returns [`MlsError::InvalidSigner`] if the signer is not a valid P-256 key
/// pair (no group exists yet, so no ciphersuite check runs).
pub fn restore_pending_join(
    blob: &[u8],
) -> Result<(InMemoryMlsProvider, SignatureKeyPair, String, String), MlsError> {
    let PendingJoinSnapshot {
        provider_signer,
        owner_did,
        context_id,
    } = rmp_serde::from_slice(blob)
        .map_err(|e| MlsError::Snapshot(format!("pending snapshot deserialization: {e}")))?;

    let (provider, signer, pending) = provider_signer.rebuild()?;
    if !pending.is_empty() {
        return Err(MlsError::Snapshot(
            "a pending-join snapshot carries pending leaf signers".to_owned(),
        ));
    }
    crate::group::check_p256_signer(&signer)?;
    Ok((provider, signer, owner_did, context_id))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic, clippy::similar_names)]
mod tests {
    use super::*;
    use crate::ScpCredential;
    use crate::error::SignerDefect;
    use crate::group::{add_member, create_group, generate_key_package, join_group};

    use scp_clock::SystemClock;
    use scp_did::SigningKeyId;
    use tls_codec::Serialize as TlsSerialize;

    /// The empty governance leaf block every test Commit here carries.
    const EMPTY_BLOCK: crate::GovernanceLeafBlockInput<'static> =
        crate::GovernanceLeafBlockInput::empty("test-context");

    const ALICE: &str = "did:key:z6MkAliceMlsSnapshotFixtureAAAAAAAAAAAAAAA";
    const BOB: &str = "did:key:z6MkBobMlsSnapshotFixtureBBBBBBBBBBBBBBBBBB";

    fn credential(did: &str) -> ScpCredential {
        ScpCredential::new(did.to_owned(), None, SigningKeyId::Active).unwrap()
    }

    #[test]
    fn round_trip_preserves_group_identity_and_epoch() {
        let group = create_group(
            &credential(ALICE),
            &scp_crypto::p256::testing::uncompressed_point_for(&credential(ALICE).did),
            &SystemClock,
        )
        .unwrap();
        let original_epoch = group.epoch().unwrap();
        let original_group_id = group.group_id().unwrap().to_vec();

        let blob = group.serialize_state().unwrap();
        let restored = ScpMlsGroup::deserialize_state(&blob).unwrap();

        assert_eq!(
            restored.epoch().unwrap(),
            original_epoch,
            "restored group is on the same MLS epoch"
        );
        assert_eq!(
            restored.group_id().unwrap().to_vec(),
            original_group_id,
            "restored group id is byte-identical"
        );
    }

    #[test]
    fn restored_group_still_encrypts_and_decrypts() {
        use crate::encrypt::{decrypt_with_membership_changes, encrypt, serialize_ciphertext};

        // Alice creates a two-member group so the restored group can decrypt a
        // message a peer sent — proving the epoch secrets survived the snapshot.
        let mut alice = create_group(
            &credential(ALICE),
            &scp_crypto::p256::testing::uncompressed_point_for(&credential(ALICE).did),
            &SystemClock,
        )
        .unwrap();
        let (bundle, bob_signer, bob_provider) = generate_key_package(
            &credential(BOB),
            &scp_crypto::p256::testing::uncompressed_point_for(&credential(BOB).did),
            &SystemClock,
        )
        .unwrap();
        let kp_in = crate::wire::parse_key_package_in(
            &bundle.key_package().tls_serialize_detached().unwrap(),
        )
        .unwrap();
        let add = add_member(&mut alice, kp_in, &EMPTY_BLOCK, &SystemClock).unwrap();
        let bob = join_group(&add.welcome, bob_provider, bob_signer, &SystemClock).unwrap();

        // Snapshot Bob, then restore into a fresh group.
        let blob = bob.serialize_state().unwrap();
        let mut restored_bob = ScpMlsGroup::deserialize_state(&blob).unwrap();

        // Alice sends a plain application message (ADR-011: `MessageSent` is not a
        // convergent leaf, so it binds no AAD); the RESTORED Bob must decrypt it.
        let ct = serialize_ciphertext(&encrypt(&mut alice, b"after restore").unwrap()).unwrap();
        match decrypt_with_membership_changes(&mut restored_bob, &ct).unwrap() {
            crate::InboundChange::Application { plaintext, .. } => {
                assert_eq!(plaintext, b"after restore");
            }
            other => panic!("expected an application message, got {other:?}"),
        }

        // Bob (the pre-snapshot original) must NOT be advanced by the restore.
        assert_eq!(bob.epoch().unwrap(), restored_bob.epoch().unwrap());
    }

    /// Capture returns the signer's named `MessagePack` encoding and the
    /// provider's storage entries.
    #[test]
    fn capture_returns_signer_encoding_and_storage_entries() {
        let (_bundle, signer, provider) = generate_key_package(
            &credential(BOB),
            &scp_crypto::p256::testing::uncompressed_point_for(&credential(BOB).did),
            &SystemClock,
        )
        .unwrap();
        let (signer_bytes, entries) = capture_signer_and_storage(&provider, &signer).unwrap();
        assert_eq!(*signer_bytes, rmp_serde::to_vec_named(&signer).unwrap());
        let values = provider.storage().values().read().unwrap();
        assert!(!entries.is_empty());
        assert_eq!(entries.len(), values.len());
        assert!(entries.iter().all(|(k, v)| values.get(k) == Some(v)));
    }

    /// The dump's `Zeroizing` fields encode exactly as the plain `Vec` fields
    /// they replaced, so blobs written before the change still restore and
    /// blobs written after it still read as the plain layout.
    #[test]
    fn provider_signer_dump_encodes_like_plain_fields() {
        #[derive(Serialize, Deserialize)]
        struct Plain {
            mls_storage_entries: Vec<(Vec<u8>, Vec<u8>)>,
            signer_bytes: Vec<u8>,
        }
        let (_bundle, signer, provider) = generate_key_package(
            &credential(BOB),
            &scp_crypto::p256::testing::uncompressed_point_for(&credential(BOB).did),
            &SystemClock,
        )
        .unwrap();
        let dump = ProviderSignerDump::pre_join(&provider, &signer).unwrap();
        let plain = Plain {
            mls_storage_entries: dump.mls_storage_entries.to_vec(),
            signer_bytes: dump.signer_bytes.to_vec(),
        };
        let wiping = rmp_serde::to_vec_named(&dump).unwrap();
        assert_eq!(wiping, rmp_serde::to_vec_named(&plain).unwrap());
        let back: ProviderSignerDump =
            rmp_serde::from_slice(&rmp_serde::to_vec_named(&plain).unwrap()).unwrap();
        assert_eq!(*back.signer_bytes, plain.signer_bytes);
        assert_eq!(*back.mls_storage_entries, plain.mls_storage_entries);
    }

    /// A storage key under openmls's signature-key-pair label, as
    /// `MemoryStorage::write_signature_key_pair` would build it (label, then the
    /// JSON key, then the version).
    fn signer_entry() -> (Vec<u8>, Vec<u8>) {
        let mut key = crate::provider::SIGNER_STORAGE_LABEL.to_vec();
        key.extend_from_slice(b"[1,2,3]");
        key.extend_from_slice(&1u16.to_be_bytes());
        (key, b"signer private key".to_vec())
    }

    /// Capture fails with `SignerStorageForbidden` when provider storage holds
    /// a signer-labelled entry (§17.9.1).
    #[test]
    fn capture_refuses_stored_signer_entry() {
        let (_bundle, signer, provider) = generate_key_package(
            &credential(BOB),
            &scp_crypto::p256::testing::uncompressed_point_for(&credential(BOB).did),
            &SystemClock,
        )
        .unwrap();
        let (key, value) = signer_entry();
        provider
            .storage()
            .values()
            .write()
            .unwrap()
            .insert(key, value);
        let result = capture_signer_and_storage(&provider, &signer);
        assert!(matches!(result, Err(MlsError::SignerStorageForbidden)));
    }

    /// Restoring a group blob whose storage entries include a signer-labelled
    /// entry fails with `SignerStorageForbidden` (§17.9.1).
    #[test]
    fn deserialize_state_refuses_signer_entry() {
        let (bundle, bob_signer, bob_provider) = generate_key_package(
            &credential(BOB),
            &scp_crypto::p256::testing::uncompressed_point_for(&credential(BOB).did),
            &SystemClock,
        )
        .unwrap();
        let mut alice = create_group(
            &credential(ALICE),
            &scp_crypto::p256::testing::uncompressed_point_for(&credential(ALICE).did),
            &SystemClock,
        )
        .unwrap();
        let kp_in = crate::wire::parse_key_package_in(
            &bundle.key_package().tls_serialize_detached().unwrap(),
        )
        .unwrap();
        let add = add_member(&mut alice, kp_in, &EMPTY_BLOCK, &SystemClock).unwrap();
        let bob = join_group(&add.welcome, bob_provider, bob_signer, &SystemClock).unwrap();
        let blob = bob.serialize_state().unwrap();

        // Control: the unmodified blob restores.
        ScpMlsGroup::deserialize_state(&blob).unwrap();

        let mut snapshot: MlsGroupSnapshot = rmp_serde::from_slice(&blob).unwrap();
        snapshot
            .provider_signer
            .mls_storage_entries
            .push(signer_entry());
        let crafted = rmp_serde::to_vec_named(&snapshot).unwrap();
        let result = ScpMlsGroup::deserialize_state(&crafted);
        assert!(matches!(result, Err(MlsError::SignerStorageForbidden)));
    }

    #[test]
    fn deserialize_rejects_garbage() {
        let result = ScpMlsGroup::deserialize_state(b"not a messagepack snapshot");
        assert!(matches!(result, Err(MlsError::Snapshot(_))));
    }

    #[test]
    fn pending_join_round_trip_completes_a_welcome() {
        // Bob generates a key package (retaining its private provider + signer),
        // snapshots that pending material, then RESTORES it and uses the restored
        // pair to join a group Alice adds him to — proving the persisted pending
        // material carries the HPKE private keys the Welcome needs.
        let (bundle, bob_signer, bob_provider) = generate_key_package(
            &credential(BOB),
            &scp_crypto::p256::testing::uncompressed_point_for(&credential(BOB).did),
            &SystemClock,
        )
        .unwrap();

        // Persist and restore Bob's pending-join material (bound to his DID + ctx).
        let blob =
            serialize_pending_join(&bob_provider, &bob_signer, BOB, "ctx-pending-rt").unwrap();
        let (restored_provider, restored_signer, owner_did, context_id) =
            restore_pending_join(&blob).unwrap();
        assert_eq!(owner_did, BOB, "restored blob carries the owning DID");
        assert_eq!(
            context_id, "ctx-pending-rt",
            "restored blob carries the context id"
        );

        // Alice creates a group and adds Bob from his published key package.
        let mut alice = create_group(
            &credential(ALICE),
            &scp_crypto::p256::testing::uncompressed_point_for(&credential(ALICE).did),
            &SystemClock,
        )
        .unwrap();
        let kp_in = crate::wire::parse_key_package_in(
            &bundle.key_package().tls_serialize_detached().unwrap(),
        )
        .unwrap();
        let add = add_member(&mut alice, kp_in, &EMPTY_BLOCK, &SystemClock).unwrap();

        // The RESTORED pending pair must process the Welcome into a live group.
        let bob = join_group(
            &add.welcome,
            restored_provider,
            restored_signer,
            &SystemClock,
        )
        .unwrap();
        assert_eq!(
            bob.epoch().unwrap(),
            alice.epoch().unwrap(),
            "restored joiner lands on the committer's epoch"
        );
    }

    #[test]
    fn restore_pending_join_rejects_garbage() {
        let result = restore_pending_join(b"not a messagepack pending snapshot");
        assert!(matches!(result, Err(MlsError::Snapshot(_))));
    }

    /// A live group on ciphersuite 1 (X25519 / Ed25519), built the way
    /// `create_group` builds one but without `SCP_CIPHERSUITE`. Deliberate
    /// negative fixture: SCP never creates such a group.
    fn cs1_group() -> ScpMlsGroup {
        use openmls::prelude::{
            BasicCredential, Ciphersuite, CredentialWithKey, MlsGroupCreateConfig,
        };
        let cs1 = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;
        let provider = InMemoryMlsProvider::default();
        let signer = SignatureKeyPair::new(cs1.signature_algorithm()).unwrap();
        let credential_with_key = CredentialWithKey {
            credential: BasicCredential::new(credential(ALICE).to_bytes().unwrap()).into(),
            signature_key: signer.to_public_vec().into(),
        };
        let config = MlsGroupCreateConfig::builder()
            .ciphersuite(cs1)
            .use_ratchet_tree_extension(true)
            .build();
        let group = MlsGroup::new(&provider, &signer, &config, credential_with_key).unwrap();
        ScpMlsGroup::from_parts_unchecked(group, provider, signer)
    }

    /// A P-256 signer whose public key is a valid point that is not
    /// `scalar·G`.
    fn tampered_p256_signer() -> SignatureKeyPair {
        use scp_crypto::p256::P256SecretKey;
        let key = P256SecretKey::from_seed(scp_crypto::p256::SeedLabel::TestVectorKey, &[3; 32]);
        let other = P256SecretKey::from_seed(scp_crypto::p256::SeedLabel::TestVectorKey, &[4; 32]);
        SignatureKeyPair::from_raw(
            crate::group::SCP_CIPHERSUITE.signature_algorithm(),
            key.to_scalar_bytes().to_vec(),
            other.public_key().to_uncompressed().to_vec(),
        )
    }

    /// A snapshot of a ciphersuite-1 group fails closed on restore with
    /// `UnsupportedCiphersuite { expected: 2, got: 1 }`. The ciphersuite check
    /// runs before the signer check; without it the Ed25519 signer
    /// would surface as `InvalidSigner` instead, and this test fails.
    #[test]
    fn deserialize_state_rejects_cs1_group() {
        let blob = cs1_group().serialize_state().unwrap();
        let result = ScpMlsGroup::deserialize_state(&blob);
        assert!(
            matches!(
                result,
                Err(MlsError::UnsupportedCiphersuite {
                    expected: 2,
                    got: 1
                })
            ),
            "got {:?}",
            result.err()
        );
    }

    /// A pending join loads no group, so an Ed25519 signer fails the
    /// signer check with `WrongScheme`.
    #[test]
    fn restore_pending_join_rejects_ed25519_signer() {
        let signer = SignatureKeyPair::new(openmls::prelude::SignatureScheme::ED25519).unwrap();
        let blob =
            serialize_pending_join(&InMemoryMlsProvider::default(), &signer, ALICE, "ctx").unwrap();
        let result = restore_pending_join(&blob);
        assert!(
            matches!(
                result,
                Err(MlsError::InvalidSigner(SignerDefect::WrongScheme { .. }))
            ),
            "got {:?}",
            result.err().map(|e| e.to_string())
        );
    }

    /// A pending join whose P-256 signer carries a public key that does not
    /// match its scalar fails `check_keypair` on restore.
    #[test]
    fn restore_pending_join_rejects_mismatched_signer() {
        let blob = serialize_pending_join(
            &InMemoryMlsProvider::default(),
            &tampered_p256_signer(),
            ALICE,
            "ctx",
        )
        .unwrap();
        let result = restore_pending_join(&blob);
        assert!(
            matches!(
                result,
                Err(MlsError::InvalidSigner(SignerDefect::KeyPair(
                    scp_crypto::p256::P256Error::VerificationFailed
                )))
            ),
            "got {:?}",
            result.err().map(|e| e.to_string())
        );
    }

    /// A cs2 group snapshot whose signer bytes are swapped for a
    /// mismatched P-256 pair fails `check_keypair` in `deserialize_state`.
    #[test]
    fn deserialize_state_rejects_mismatched_signer() {
        let blob = create_group(
            &credential(ALICE),
            &scp_crypto::p256::testing::uncompressed_point_for(&credential(ALICE).did),
            &SystemClock,
        )
        .unwrap()
        .serialize_state()
        .unwrap();
        let mut snapshot: MlsGroupSnapshot = rmp_serde::from_slice(&blob).unwrap();
        snapshot.provider_signer.signer_bytes =
            zeroize::Zeroizing::new(rmp_serde::to_vec_named(&tampered_p256_signer()).unwrap());
        let tampered = rmp_serde::to_vec_named(&snapshot).unwrap();
        let result = ScpMlsGroup::deserialize_state(&tampered);
        assert!(
            matches!(
                result,
                Err(MlsError::InvalidSigner(SignerDefect::KeyPair(
                    scp_crypto::p256::P256Error::VerificationFailed
                )))
            ),
            "got {:?}",
            result.err()
        );
    }
}
