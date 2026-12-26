//! The headless copyable next-set custody (`09-security-model.md` §9.7.4.1
//! item 4, "Headless methods", "The sealing window" and "Restore").
//!
//! [`HeadlessBackupCustody`] is the [`NextSetCustody`] of the copyable
//! methods the headless profile admits beside its floor member: the
//! encrypted offline backup, the 3-of-5 Shamir split and the 24-word BIP39
//! paper backup. One type serves every
//! method, because the method decides only the codec and the declaration
//! [`HeadlessBackupConfig::method`] carries.
//!
//! A key's scalar leaves the custody only as its method's artifact, through
//! [`NextSetCustody::seal_backup`], and comes back only through
//! [`NextSetCustody::restore`], which returns a handle. The codecs are
//! private to this crate, so no public item returns a scalar:
//!
//! ```compile_fail,E0603
//! use scp_platform::headless_backup::encrypted::open;
//! ```
//!
//! ```compile_fail,E0603
//! use scp_platform::headless_backup::shamir::combine;
//! ```
//!
//! ```compile_fail,E0603
//! use scp_platform::headless_backup::bip39::decode_24;
//! ```
//!
//! Each beside the public call that reconstructs the same key inside the
//! custody and returns its handle:
//!
//! ```no_run
//! use scp_platform::headless_backup::HeadlessBackupCustody;
//! use scp_platform::{
//!     EncryptedStorage, NextSetCustody, NextSetCustodyError, NextSetKeyHandle, RestoreMaterial,
//!     RestorePurpose, SHAMIR_SHARE_BYTES,
//! };
//! use zeroize::Zeroizing;
//!
//! async fn encrypted<S: EncryptedStorage + 'static>(
//!     custody: &HeadlessBackupCustody<S>,
//!     backup: [u8; scp_platform::ENCRYPTED_BACKUP_BYTES],
//!     passphrase: Zeroizing<String>,
//!     commitment: [u8; 32],
//! ) -> Result<NextSetKeyHandle, NextSetCustodyError> {
//!     let material = RestoreMaterial::Encrypted { backup, passphrase };
//!     custody.restore(material, commitment, RestorePurpose::Rotation).await
//! }
//!
//! async fn shamir<S: EncryptedStorage + 'static>(
//!     custody: &HeadlessBackupCustody<S>,
//!     shares: [Zeroizing<[u8; SHAMIR_SHARE_BYTES]>; 3],
//!     commitment: [u8; 32],
//! ) -> Result<NextSetKeyHandle, NextSetCustodyError> {
//!     let material = RestoreMaterial::Shamir { shares };
//!     custody.restore(material, commitment, RestorePurpose::Probe).await
//! }
//!
//! async fn paper<S: EncryptedStorage + 'static>(
//!     custody: &HeadlessBackupCustody<S>,
//!     words: Zeroizing<String>,
//!     commitment: [u8; 32],
//! ) -> Result<NextSetKeyHandle, NextSetCustodyError> {
//!     let material = RestoreMaterial::Paper { words };
//!     custody.restore(material, commitment, RestorePurpose::Rotation).await
//! }
//! ```
//!
//! **Where the key lives.** [`generate`](NextSetCustody::generate) draws
//! the scalar from the operating system's CSPRNG into a `P256SecretKey`,
//! whose scalar wipes on drop, and keeps it in process memory. The seal
//! copies the scalar once into a `Zeroizing` buffer that moves into the
//! codec task and drops there, then drops the key when it records the
//! sealed public key. A restore decodes into a `Zeroizing` buffer, builds
//! a `P256SecretKey` from it, and drops the buffer; that key lives in
//! process memory until the caller destroys its handle, the custody drops,
//! or, for a probe, its one probe signature returns. The custody never
//! clones a `P256SecretKey`.
//!
//! **The durable record.** The custody keeps its custody id and each sealed
//! key's handle and public key under `custody/next_set/{custody_id_hex}`
//! in the instance store (`17-persistence-and-storage.md` §17.3). It holds
//! no scalar and no artifact. Reopening the custody over that record returns
//! the same custody id and still reveals each sealed key, so a holder that
//! recorded the custody id reads [`NextSetCustodyError::HandleNotFound`]
//! from this custody as proof of destruction across a restart.
//!
//! **Handle ids.** Each `generate` and `restore` draws 64 bits from the
//! operating system's CSPRNG and draws again on 0 or on an id the custody
//! holds or records (see [`NextSetKeyHandle`]).
//!
//! **One lock, one unit per record write.** One `tokio::sync::Mutex` guards
//! the key slots. A seal and a destroy each run in one task spawned on the
//! config's runtime, which owns the lock guard from the window check through
//! the record write and the slot change, and the caller awaits that task. A
//! concurrent seal, destroy or signature of the same custody waits, and a
//! caller that stops waiting leaves the task to finish both the write and the
//! slot change, so the record and memory name the same sealed keys
//! (`17-persistence-and-storage.md` §17.3). A sealed key whose caller stopped
//! waiting has lost its artifact; destroying it rewrites the record.
//!
//! **One live custody per custody id.** [`HeadlessBackupCustody::open`]
//! claims the custody id in the [`NextSetCustodyClaims`] table the instance
//! injects and refuses an id a live custody of that table holds; the claim
//! releases when the custody drops.

mod bip39;
mod encrypted;
mod shamir;

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use rand::RngCore as _;
use scp_crypto::p256::{P256PublicKey, P256SecretKey};
use scp_did::{
    CopyableDeclaration, CopyableMethod, CopyableRefusal, CustodyProfile,
    check_copyable_declaration,
};
use scp_kel::{
    CustodyProbe, IndexedSignature, KeyEventSignError, KeyEventSigner, ProbeSignature,
    SigningChange, prerotation_commitment,
};
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;
use zeroize::Zeroizing;

use crate::encrypted::EncryptedStorage;
use crate::store_value::{from_stored_value_bytes, sanitize_key_component, to_stored_value_bytes};
use crate::traits::{
    ArtifactRefusal, BackupArtifact, BackupRequest, NextSetCustody, NextSetCustodyError,
    NextSetKeyHandle, PassphraseSource, PreRotationCustodyKind, RestoreMaterial, RestorePurpose,
    generate_p256_os_rng, sign_key_event_digest,
};

/// How many times one handle draw retries a CSPRNG value that is 0 or held.
const HANDLE_DRAWS: usize = 8;

/// What [`HeadlessBackupCustody::open`] builds a custody from
/// (`.docs/standards/construction.md`: one flat config, every consequential
/// choice a required field).
pub struct HeadlessBackupConfig<S: EncryptedStorage> {
    /// The running SDK's custody profile. [`HeadlessBackupCustody::open`]
    /// refuses every profile but [`CustodyProfile::Headless`], the one profile
    /// `09-security-model.md` §9.7.4.1 item 4 offers the copyable methods on.
    pub profile: CustodyProfile,
    /// The method and the caller's statement of where its artifact lives,
    /// which [`check_copyable_declaration`] decides.
    pub method: CopyableMethod,
    /// The instance's encrypted store, which holds the durable record.
    pub store: S,
    /// The instance's table of live custody ids for `store`
    /// (`17-persistence-and-storage.md` §17.3, next-set custody record).
    pub claims: NextSetCustodyClaims,
    /// Whether to create the custody's record or reopen an existing one.
    pub record: HeadlessRecord,
    /// The runtime that runs the codecs and each record write's unit.
    pub runtime: tokio::runtime::Handle,
}

/// Whether [`HeadlessBackupCustody::open`] creates the custody's record or
/// reopens it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HeadlessRecord {
    /// Draw a fresh custody id and write its record.
    Create,
    /// Read the record of the custody whose [`custody_id`] a holder recorded.
    ///
    /// [`custody_id`]: NextSetCustody::custody_id
    Reopen {
        /// The custody id the holder recorded beside its handles.
        custody_id: [u8; 16],
    },
}

/// The custody kind `method` declares.
const fn method_kind(method: CopyableMethod) -> PreRotationCustodyKind {
    match method {
        CopyableMethod::Encrypted { .. } => PreRotationCustodyKind::EncryptedOfflineBackup,
        CopyableMethod::Shamir { .. } => PreRotationCustodyKind::ShamirSecretSharing,
        CopyableMethod::Paper { .. } => PreRotationCustodyKind::PaperBackupBip39,
    }
}

/// The custody ids the live [`HeadlessBackupCustody`] values of one instance
/// store hold (`17-persistence-and-storage.md` §17.3, next-set custody
/// record).
///
/// The instance that owns a store keeps one table for it and passes a clone
/// into every [`HeadlessBackupConfig`] over that store. Each custody writes
/// its record from its own memory, so two live custodies of one id would
/// drop each other's sealed entries; [`HeadlessBackupCustody::open`] refuses
/// the second with [`HeadlessBackupError::CustodyLive`]. The same design as
/// the callback custody's namespace table in `scp-ffi-common`: a value the
/// instance injects, never a process-wide one. Clones share one table.
#[derive(Clone, Debug, Default)]
pub struct NextSetCustodyClaims {
    // A std lock, never held across an await, because the claim's `Drop`
    // releases it synchronously.
    live: Arc<std::sync::Mutex<HashSet<[u8; 16]>>>,
}

impl NextSetCustodyClaims {
    /// A table with no live custody id.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn live(&self) -> std::sync::MutexGuard<'_, HashSet<[u8; 16]>> {
        // A poisoned table is still consistent: the lock guards a plain set
        // that no panic leaves half-written.
        self.live
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Claims `custody_id` until the returned claim drops.
    fn claim(&self, custody_id: [u8; 16]) -> Result<Claim, HeadlessBackupError> {
        if !self.live().insert(custody_id) {
            return Err(HeadlessBackupError::CustodyLive);
        }
        Ok(Claim {
            table: self.clone(),
            custody_id,
        })
    }
}

/// Holds one custody id in its table until it drops.
struct Claim {
    table: NextSetCustodyClaims,
    custody_id: [u8; 16],
}

impl Drop for Claim {
    fn drop(&mut self) {
        self.table.live().remove(&self.custody_id);
    }
}

/// Why [`HeadlessBackupCustody::open`] built no custody.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum HeadlessBackupError {
    /// The profile is not `Headless`, the one profile that offers a copyable
    /// method.
    #[error("the copyable next-set methods are offered on the Headless profile only")]
    NotHeadless,
    /// The method's declaration does not conform on `Headless`.
    #[error("the copyable method is not offered: {0}")]
    NotOffered(#[from] CopyableRefusal),
    /// Another live custody over the same store's claim table holds the
    /// custody id.
    #[error("a live next-set custody already holds this custody id")]
    CustodyLive,
    /// `Create` found a record under the drawn custody id.
    #[error("a next-set custody record already exists under the drawn id")]
    RecordExists,
    /// `Reopen` found no record under the custody id.
    #[error("no next-set custody record exists under the custody id")]
    RecordMissing,
    /// `Reopen` found a record that does not decode, names another custody
    /// id, or holds a malformed entry.
    #[error("the next-set custody record is malformed")]
    RecordMalformed,
    /// `Reopen` found a record of another custody kind than the config's
    /// method declares.
    #[error("the next-set custody record names another custody kind")]
    RecordMethodMismatch,
    /// The operating system's CSPRNG failed.
    #[error("the operating system's CSPRNG failed: {0}")]
    Unavailable(String),
    /// The instance store failed. The message carries no key material.
    #[error("the instance store failed: {0}")]
    Storage(String),
}

/// One key the custody holds, by its state in the sealing window.
enum Slot {
    /// Generated, not yet sealed: the scalar, in process memory only.
    Generated(P256SecretKey),
    /// Sealed: the public key, in memory and in the record.
    Sealed([u8; 33]),
    /// Restored under `RestorePurpose::Rotation`: signs both kinds.
    Restored(P256SecretKey),
    /// Restored under `RestorePurpose::Probe`: signs one probe.
    RestoredProbe(P256SecretKey),
    /// A probe handle whose one signature returned: the public key only.
    ProbeSpent([u8; 33]),
}

impl Slot {
    /// The key's 33-byte compressed point.
    fn point(&self) -> [u8; 33] {
        match self {
            Self::Generated(key) | Self::Restored(key) | Self::RestoredProbe(key) => {
                key.public_key().to_compressed()
            }
            Self::Sealed(point) | Self::ProbeSpent(point) => *point,
        }
    }
}

/// The value under `custody/next_set/{custody_id_hex}`
/// (`17-persistence-and-storage.md` §17.3).
#[derive(Serialize, Deserialize)]
struct RecordValue {
    custody_id: [u8; 16],
    kind: PreRotationCustodyKind,
    sealed: Vec<SealedEntry>,
}

/// One sealed key of the record.
#[derive(Serialize, Deserialize)]
struct SealedEntry {
    handle: u64,
    public_key: Vec<u8>,
}

/// What a record write's unit needs, shared with the spawned task.
struct Record<S> {
    store: S,
    custody_id: [u8; 16],
    kind: PreRotationCustodyKind,
    key: String,
}

impl<S: EncryptedStorage> Record<S> {
    /// Writes the record: every sealed slot of `slots`, with `sealing`
    /// added and `removing` left out.
    async fn write(
        &self,
        slots: &HashMap<u64, Slot>,
        sealing: Option<(u64, [u8; 33])>,
        removing: Option<u64>,
    ) -> Result<(), NextSetCustodyError> {
        let mut sealed: HashMap<u64, Slot> = HashMap::new();
        for (&id, slot) in slots {
            if let Slot::Sealed(point) = slot
                && Some(id) != removing
            {
                sealed.insert(id, Slot::Sealed(*point));
            }
        }
        if let Some((id, point)) = sealing {
            sealed.insert(id, Slot::Sealed(point));
        }
        let bytes = encode_record(self.custody_id, self.kind, &sealed)
            .map_err(NextSetCustodyError::Storage)?;
        self.store.store(&self.key, &bytes).await.map_err(|e| {
            tracing::error!(error = %e, "writing the next-set custody record failed");
            NextSetCustodyError::Storage(e.to_string())
        })
    }
}

/// The key slots, shared with each spawned unit that changes one.
type Slots = Arc<Mutex<HashMap<u64, Slot>>>;

/// The headless copyable next-set custody (`09-security-model.md` §9.7.4.1
/// item 4). [`open`](Self::open) builds it; the module docs state where each
/// copy of a key lives.
pub struct HeadlessBackupCustody<S: EncryptedStorage> {
    record: Arc<Record<S>>,
    runtime: tokio::runtime::Handle,
    method: CopyableMethod,
    slots: Slots,
    // Declared last, so the slots and the record drop before the custody id
    // is released and a later open builds the only live custody.
    _claim: Claim,
}

impl<S: EncryptedStorage> std::fmt::Debug for HeadlessBackupCustody<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HeadlessBackupCustody")
            .field("method", &self.method)
            .field("custody_id", &lower_hex(&self.record.custody_id))
            .finish_non_exhaustive()
    }
}

impl<S: EncryptedStorage + 'static> HeadlessBackupCustody<S> {
    /// Builds the custody, after checking the profile and the method's
    /// declaration, claims its custody id, and creates or reopens its
    /// durable record.
    ///
    /// # Errors
    ///
    /// - [`HeadlessBackupError::NotHeadless`] off the `Headless` profile.
    /// - [`HeadlessBackupError::NotOffered`] for a declaration under which
    ///   the method does not conform ([`check_copyable_declaration`]).
    /// - [`HeadlessBackupError::CustodyLive`] while another live custody of
    ///   `claims` holds the custody id.
    /// - [`HeadlessBackupError::RecordExists`] when `Create` finds a record;
    ///   [`HeadlessBackupError::RecordMissing`],
    ///   [`HeadlessBackupError::RecordMalformed`] and
    ///   [`HeadlessBackupError::RecordMethodMismatch`] when `Reopen` finds
    ///   none, a malformed one, or one of another kind.
    /// - [`HeadlessBackupError::Storage`] and
    ///   [`HeadlessBackupError::Unavailable`] when the store or the CSPRNG
    ///   fails.
    pub async fn open(config: HeadlessBackupConfig<S>) -> Result<Self, HeadlessBackupError> {
        let HeadlessBackupConfig {
            profile,
            method,
            store,
            claims,
            record,
            runtime,
        } = config;
        if profile != CustodyProfile::Headless {
            tracing::error!(%profile, "a headless next-set custody was opened off Headless");
            return Err(HeadlessBackupError::NotHeadless);
        }
        check_copyable_declaration(
            Some(method.custody_type()),
            CopyableDeclaration::Copyable(method),
        )?;
        let kind = method_kind(method);
        let custody_id = match record {
            HeadlessRecord::Create => {
                let mut custody_id = [0u8; 16];
                rand::rngs::OsRng
                    .try_fill_bytes(&mut custody_id)
                    .map_err(|e| HeadlessBackupError::Unavailable(e.to_string()))?;
                custody_id
            }
            HeadlessRecord::Reopen { custody_id } => custody_id,
        };
        let claim = claims.claim(custody_id)?;
        let key = record_key(&custody_id).map_err(HeadlessBackupError::Storage)?;
        let record_store = Arc::new(Record {
            store,
            custody_id,
            kind,
            key,
        });
        let slots = match record {
            HeadlessRecord::Create => {
                // The existence check and the write run as one unit, so a
                // caller that stops waiting leaves a record or none, never a
                // write still pending against a released claim.
                let unit = Arc::clone(&record_store);
                runtime
                    .spawn(async move {
                        if unit
                            .store
                            .exists(&unit.key)
                            .await
                            .map_err(|e| open_storage(&e))?
                        {
                            return Err(HeadlessBackupError::RecordExists);
                        }
                        let bytes = encode_record(unit.custody_id, unit.kind, &HashMap::new())
                            .map_err(HeadlessBackupError::Storage)?;
                        unit.store
                            .store(&unit.key, &bytes)
                            .await
                            .map_err(|e| open_storage(&e))
                    })
                    .await
                    .map_err(|e| {
                        tracing::error!(error = %e, "the next-set record task did not finish");
                        HeadlessBackupError::Unavailable("the record task did not finish".into())
                    })??;
                HashMap::new()
            }
            HeadlessRecord::Reopen { custody_id } => {
                let bytes = record_store
                    .store
                    .retrieve(&record_store.key)
                    .await
                    .map_err(|e| open_storage(&e))?
                    .ok_or(HeadlessBackupError::RecordMissing)?;
                decode_record(&bytes, custody_id, kind)?
            }
        };
        Ok(Self {
            record: record_store,
            runtime,
            method,
            slots: Arc::new(Mutex::new(slots)),
            _claim: claim,
        })
    }
}

impl<S: EncryptedStorage> HeadlessBackupCustody<S> {
    /// Signs `digest` with the key under `member`: a `Rotation` restore
    /// signs both kinds; a `Probe` restore signs one probe, giving up its
    /// scalar before it signs and dropping it once the signature exists.
    async fn sign_digest(
        &self,
        member: &NextSetKeyHandle,
        digest: &[u8; 32],
        probe: bool,
    ) -> Result<[u8; 64], KeyEventSignError> {
        let mut slots = self.slots.lock().await;
        let slot = slots
            .get_mut(&member.id())
            .ok_or(KeyEventSignError::MemberNotFound)?;
        match slot {
            Slot::Restored(key) => Ok(sign_key_event_digest(key, digest)?),
            Slot::RestoredProbe(_) if probe => {
                let spent = Slot::ProbeSpent(slot.point());
                let Slot::RestoredProbe(key) = std::mem::replace(slot, spent) else {
                    return Err(KeyEventSignError::NotRestored);
                };
                drop(slots);
                let signature = sign_key_event_digest(&key, digest);
                drop(key);
                Ok(signature?)
            }
            Slot::Generated(_) | Slot::Sealed(_) | Slot::RestoredProbe(_) | Slot::ProbeSpent(_) => {
                Err(KeyEventSignError::NotRestored)
            }
        }
    }
}

/// A store failure while opening.
fn open_storage(error: &crate::PlatformError) -> HeadlessBackupError {
    tracing::error!(%error, "the next-set custody record could not be read or written");
    HeadlessBackupError::Storage(error.to_string())
}

/// `custody/next_set/{custody_id_hex}` (`17-persistence-and-storage.md`
/// §17.3).
fn record_key(custody_id: &[u8; 16]) -> Result<String, String> {
    let hex = lower_hex(custody_id);
    let component = sanitize_key_component(&hex).map_err(|e| e.to_string())?;
    Ok(format!("custody/next_set/{component}"))
}

/// Lowercase hexadecimal of `bytes`.
fn lower_hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        for nibble in [byte >> 4, byte & 0x0F] {
            out.push(char::from(
                DIGITS.get(usize::from(nibble)).copied().unwrap_or(b'0'),
            ));
        }
    }
    out
}

/// The record's bytes for the sealed slots of `slots`.
fn encode_record(
    custody_id: [u8; 16],
    kind: PreRotationCustodyKind,
    slots: &HashMap<u64, Slot>,
) -> Result<Vec<u8>, String> {
    let mut sealed: Vec<SealedEntry> = slots
        .iter()
        .filter_map(|(&handle, slot)| match slot {
            Slot::Sealed(point) => Some(SealedEntry {
                handle,
                public_key: point.to_vec(),
            }),
            _ => None,
        })
        .collect();
    sealed.sort_by_key(|entry| entry.handle);
    to_stored_value_bytes(&RecordValue {
        custody_id,
        kind,
        sealed,
    })
    .map_err(|e| e.to_string())
}

/// The sealed slots of a record, refusing a record that names another
/// custody id or kind, or holds an entry with handle 0, a repeated handle,
/// or a public key that is not a valid compressed P-256 point.
fn decode_record(
    bytes: &[u8],
    custody_id: [u8; 16],
    kind: PreRotationCustodyKind,
) -> Result<HashMap<u64, Slot>, HeadlessBackupError> {
    let value: RecordValue =
        from_stored_value_bytes(bytes).map_err(|_| HeadlessBackupError::RecordMalformed)?;
    if value.custody_id != custody_id {
        return Err(HeadlessBackupError::RecordMalformed);
    }
    if value.kind != kind {
        return Err(HeadlessBackupError::RecordMethodMismatch);
    }
    let mut slots = HashMap::with_capacity(value.sealed.len());
    for entry in value.sealed {
        let point = <[u8; 33]>::try_from(entry.public_key.as_slice())
            .map_err(|_| HeadlessBackupError::RecordMalformed)?;
        if entry.handle == 0 || P256PublicKey::from_sec1(&point).is_err() {
            return Err(HeadlessBackupError::RecordMalformed);
        }
        if slots.insert(entry.handle, Slot::Sealed(point)).is_some() {
            return Err(HeadlessBackupError::RecordMalformed);
        }
    }
    Ok(slots)
}

/// A fresh handle id: 64 CSPRNG bits, redrawn on 0 or on an id `slots`
/// holds, which includes every recorded id.
fn fresh_id(slots: &HashMap<u64, Slot>) -> Result<u64, NextSetCustodyError> {
    for _ in 0..HANDLE_DRAWS {
        let mut bytes = [0u8; 8];
        rand::rngs::OsRng
            .try_fill_bytes(&mut bytes)
            .map_err(|e| NextSetCustodyError::Unavailable(e.to_string()))?;
        let id = u64::from_be_bytes(bytes);
        if id != 0 && !slots.contains_key(&id) {
            return Ok(id);
        }
    }
    Err(NextSetCustodyError::Unavailable(
        "the CSPRNG drew no fresh handle id".into(),
    ))
}

/// The artifact of `scalar` under `request`, on the blocking pool.
fn seal_artifact(
    request: &BackupRequest,
    scalar: &[u8; 32],
    commitment: &[u8; 32],
) -> Result<BackupArtifact, NextSetCustodyError> {
    match request {
        BackupRequest::Shamir => shamir::split(scalar)
            .map(|shares| BackupArtifact::Shamir { shares })
            .map_err(|e| NextSetCustodyError::Unavailable(e.to_string())),
        BackupRequest::Paper => bip39::encode_32(scalar)
            .map(|words| BackupArtifact::Paper { words })
            .ok_or_else(|| NextSetCustodyError::Unavailable("the BIP39 word list".into())),
        BackupRequest::Encrypted { passphrase } => {
            let passphrase = match passphrase {
                PassphraseSource::Generate => encrypted::generate_passphrase()?,
                PassphraseSource::Supplied(passphrase) => passphrase.clone(),
            };
            let backup = encrypted::seal(scalar, &passphrase, commitment)?;
            Ok(BackupArtifact::Encrypted { backup, passphrase })
        }
    }
}

/// The scalar `material` carries, on the blocking pool. The encrypted
/// backup opens only under `commitment`, which its associated data binds.
fn open_material(
    material: &RestoreMaterial,
    commitment: &[u8; 32],
) -> Result<Zeroizing<[u8; 32]>, NextSetCustodyError> {
    match material {
        RestoreMaterial::Shamir { shares } => {
            shamir::combine(shares).map_err(NextSetCustodyError::ArtifactRefused)
        }
        RestoreMaterial::Paper { words } => {
            bip39::decode_24(words).map_err(NextSetCustodyError::ArtifactRefused)
        }
        RestoreMaterial::Encrypted { backup, passphrase } => {
            encrypted::open(backup, passphrase, commitment)
        }
    }
}

/// A codec or record task that did not finish.
fn join_failed(error: &tokio::task::JoinError) -> NextSetCustodyError {
    tracing::error!(%error, "a next-set custody task did not finish");
    NextSetCustodyError::Unavailable("the custody task did not finish".into())
}

impl<S: EncryptedStorage> KeyEventSigner for HeadlessBackupCustody<S> {
    type Member = NextSetKeyHandle;

    /// Signs the change's digest `D` (the raw arm) with a `Rotation`
    /// restore's key.
    async fn sign_change(
        &self,
        member: &NextSetKeyHandle,
        change: &SigningChange,
    ) -> Result<IndexedSignature, KeyEventSignError> {
        let signature = self.sign_digest(member, &change.digest(), false).await?;
        Ok(IndexedSignature::Raw { signature })
    }

    /// Signs the probe's raw digest (§9.7.4.1 item 5, step d) with a
    /// restored key, once for a `Probe` restore.
    async fn sign_probe(
        &self,
        member: &NextSetKeyHandle,
        probe: &CustodyProbe,
    ) -> Result<ProbeSignature, KeyEventSignError> {
        let signature = self.sign_digest(member, &probe.raw_digest(), true).await?;
        Ok(ProbeSignature::raw(signature))
    }
}

impl<S: EncryptedStorage + 'static> NextSetCustody for HeadlessBackupCustody<S> {
    async fn generate(&self) -> Result<NextSetKeyHandle, NextSetCustodyError> {
        let key =
            generate_p256_os_rng().map_err(|e| NextSetCustodyError::Unavailable(e.to_string()))?;
        let mut slots = self.slots.lock().await;
        let id = fresh_id(&slots)?;
        slots.insert(id, Slot::Generated(key));
        drop(slots);
        Ok(NextSetKeyHandle::new(id))
    }

    async fn reveal_public_key(
        &self,
        handle: &NextSetKeyHandle,
    ) -> Result<[u8; 33], NextSetCustodyError> {
        match self.slots.lock().await.get(&handle.id()) {
            None => Err(NextSetCustodyError::HandleNotFound),
            Some(Slot::Generated(_)) => Err(NextSetCustodyError::BackupNotSealed),
            Some(slot) => Ok(slot.point()),
        }
    }

    async fn destroy(&self, handle: &NextSetKeyHandle) -> Result<(), NextSetCustodyError> {
        let id = handle.id();
        let slots = Arc::clone(&self.slots);
        let record = Arc::clone(&self.record);
        // One unit: a caller that stops waiting leaves the task to rewrite
        // the record and remove the slot, or to do neither.
        self.runtime
            .spawn(async move {
                let mut slots = slots.lock_owned().await;
                match slots.get(&id) {
                    None => return Err(NextSetCustodyError::HandleNotFound),
                    Some(Slot::Sealed(_)) => record.write(&slots, None, Some(id)).await?,
                    Some(_) => {}
                }
                slots.remove(&id);
                drop(slots);
                Ok(())
            })
            .await
            .map_err(|e| join_failed(&e))?
    }

    async fn seal_backup(
        &self,
        handle: &NextSetKeyHandle,
        request: BackupRequest,
    ) -> Result<BackupArtifact, NextSetCustodyError> {
        if request.custody_kind() != method_kind(self.method) {
            return Err(NextSetCustodyError::MethodNotOffered);
        }
        let id = handle.id();
        let slots = Arc::clone(&self.slots);
        let record = Arc::clone(&self.record);
        let runtime = self.runtime.clone();
        // One unit from the window check to the slot change: a caller that
        // stops waiting leaves the task to seal the key and record it, or to
        // do neither, and the artifact it emits then drops unreturned.
        self.runtime
            .spawn(async move {
                let mut slots = slots.lock_owned().await;
                let (scalar, point) = match slots.get(&id) {
                    None => return Err(NextSetCustodyError::HandleNotFound),
                    Some(Slot::Generated(key)) => {
                        (key.to_scalar_bytes(), key.public_key().to_compressed())
                    }
                    Some(_) => return Err(NextSetCustodyError::BackupWindowClosed),
                };
                let artifact = runtime
                    .spawn_blocking(move || {
                        seal_artifact(&request, &scalar, &prerotation_commitment(&point))
                    })
                    .await
                    .map_err(|e| join_failed(&e))??;
                // The key stays `Generated` until the record names it sealed,
                // so a failed write leaves it sealable and drops the artifact.
                record.write(&slots, Some((id, point)), None).await?;
                slots.insert(id, Slot::Sealed(point));
                drop(slots);
                Ok(artifact)
            })
            .await
            .map_err(|e| join_failed(&e))?
    }

    async fn restore(
        &self,
        material: RestoreMaterial,
        expected_commitment: [u8; 32],
        purpose: RestorePurpose,
    ) -> Result<NextSetKeyHandle, NextSetCustodyError> {
        if material.custody_kind() != method_kind(self.method) {
            return Err(NextSetCustodyError::MethodNotOffered);
        }
        let scalar = self
            .runtime
            .spawn_blocking(move || open_material(&material, &expected_commitment))
            .await
            .map_err(|e| join_failed(&e))??;
        let key = P256SecretKey::from_scalar_bytes(&scalar)
            .map_err(|_| NextSetCustodyError::ArtifactRefused(ArtifactRefusal::ScalarOutOfRange))?;
        drop(scalar);
        if prerotation_commitment(&key.public_key().to_compressed()) != expected_commitment {
            return Err(NextSetCustodyError::CommitmentMismatch);
        }
        let mut slots = self.slots.lock().await;
        let id = fresh_id(&slots)?;
        slots.insert(
            id,
            match purpose {
                RestorePurpose::Rotation => Slot::Restored(key),
                RestorePurpose::Probe => Slot::RestoredProbe(key),
            },
        );
        drop(slots);
        Ok(NextSetKeyHandle::new(id))
    }

    fn custody_kind(&self) -> PreRotationCustodyKind {
        method_kind(self.method)
    }

    fn copyable_declaration(&self) -> CopyableDeclaration {
        CopyableDeclaration::Copyable(self.method)
    }

    fn custody_id(&self) -> [u8; 16] {
        self.record.custody_id
    }
}

#[cfg(test)]
#[path = "headless_backup/tests.rs"]
mod tests;
