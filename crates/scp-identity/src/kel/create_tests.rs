//! Tests for `Identity::create`, `Identity::abandon_pending`,
//! `Identity::unfinished` and `Identity::abandon_unfinished`
//! (`03-identity.md` §3.10.10; SCP-006 AC1–5, 7, 13 and 15–19).

#![cfg(test)]

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use rand::RngCore;
use scp_crypto::SignatureContext;
use scp_crypto::composite::CompositePublicKey;
use scp_crypto::key_id::SigningAlgorithm;
use scp_crypto::seed::RecoverySeed;
use scp_crypto::signature_field::ScpSignature;
use scp_crypto::slh_dsa::SlhDsaPublicKey;
use scp_did::{
    CopyableDeclaration, CopyableMethod, CustodyProfile, CustodyType, EntryRole, FixedCommitment,
    Identifier, IsolationDomain, KeyCondition, KeyRole, PaperCustodian, PassphraseResidence,
    ShareDomain,
};
use scp_kel::{
    Continuation, CustodyProbe, EventKind, IndexedSignature, KeyEventSignError, KeyEventSigner,
    ProbeSignature, SigningChange, decode_preimage,
};
use scp_platform::encrypting_adapter::EncryptingAdapter;
use scp_platform::in_memory::InMemoryStorage;
use scp_platform::sqlite::SqliteStorage;
use scp_platform::testing::{InMemoryKeyCustody, InMemoryNextSetCustody};
use scp_platform::{
    BackupArtifact, BackupCeremony, BackupCeremonyError, BackupRequest,
    CustodyType as PlatformCustodyType, KeyCustody, KeyHandle, KeyType, NextSetCustody,
    NextSetCustodyError, NextSetKeyHandle, PassphraseSource, PlatformError, PreRotationCustodyKind,
    Pseudonym, PublicKey, RestoreMaterial, RestorePurpose, Signature, Storage,
};
use sha2::{Digest, Sha256};
use tokio::sync::Notify;
use zeroize::Zeroizing;

use super::super::creation_record::{
    CREATION_PREFIX, CreationRecord, MemberHandles, list_creations, read_creation_record,
    write_creation_record,
};
use super::super::device_record::{
    DEVICE_RECORD_SUFFIX, EventRef, read_device_record, write_device_record,
};
use super::*;
use crate::kel::{
    KeptComposition, KeyCustodySlot, NextSetCustodySlot, RecordLock, UndestroyedKey, Unfinished,
    verify_did,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;
type Store = Arc<EncryptingAdapter<InMemoryStorage>>;

const SEPARATOR: &[u8] = b"SCP-KEL-EVENT-V1:";

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What the recording custodies saw, and the faults a test injects.
#[derive(Default)]
struct Rec {
    calls: Mutex<Vec<&'static str>>,
    keys: Mutex<Vec<KeyHandle>>,
    keys_destroyed: Mutex<Vec<KeyHandle>>,
    next: Mutex<Vec<NextSetKeyHandle>>,
    next_destroyed: Mutex<Vec<NextSetKeyHandle>>,
    revealed: Mutex<Option<SlhDsaPublicKey>>,
    key_types: Mutex<Vec<KeyType>>,
    fail_key_event_generate: AtomicBool,
    fail_active_generate: AtomicBool,
    panic_active_generate: AtomicBool,
    fail_key_destroy: AtomicBool,
    fail_next_destroy: AtomicBool,
    /// `#0` reports `PlatformCustodyType::Hardware` while set.
    hardware_root: AtomicBool,
    hardware: Mutex<Vec<KeyHandle>>,
    probe_with_other_key: AtomicBool,
    hold_generate: AtomicBool,
    generated: Notify,
    release: Notify,
    /// `#active`'s generation never returns while set, and notifies
    /// `active_held` before it mints anything.
    hold_active_generate: AtomicBool,
    active_held: Notify,
    /// A copyable custody's `sign_probe` never returns while set, and
    /// notifies `probe_held` first.
    hold_probe: AtomicBool,
    probe_held: Notify,
    /// The purpose and expected commitment of each `restore` call.
    restores: Mutex<Vec<(RestorePurpose, [u8; 32])>>,
    /// A copyable custody's `seal_backup` fails while set.
    fail_seal: AtomicBool,
    /// A copyable custody's `reveal_public_key` fails with a custody error
    /// while set.
    fail_reveal: AtomicBool,
    /// A copyable custody's `restore` returns the sealed key's own handle
    /// while set.
    restore_returns_sealed: AtomicBool,
    /// A copyable custody holding two sealed keys stores a probe restore
    /// under the earlier key's handle, replacing that key, while set.
    restore_takes_earlier_handle: AtomicBool,
    /// A custom member's custody destroys the member's key once its probe
    /// is signed, while set.
    probe_forgets_key: AtomicBool,
    /// A copyable custody's destroy of a probe handle also destroys the
    /// sealed key while set.
    probe_destroy_takes_sealed: AtomicBool,
    /// A copyable custody's destroy of a probe handle replaces the sealed
    /// key's public key with another while set.
    probe_destroy_swaps_sealed: AtomicBool,
}

impl Rec {
    fn call(&self, name: &'static str) {
        lock(&self.calls).push(name);
    }

    fn calls(&self) -> Vec<&'static str> {
        lock(&self.calls).clone()
    }

    fn count(&self, name: &str) -> usize {
        lock(&self.calls)
            .iter()
            .filter(|call| **call == name)
            .count()
    }

    fn generate_calls(&self) -> usize {
        self.count("generate")
            + self.count("generate_keypair")
            + self.count("generate_key_event_keypair")
    }

    fn live_keys(&self) -> usize {
        let destroyed = lock(&self.keys_destroyed);
        lock(&self.keys)
            .iter()
            .filter(|key| !destroyed.contains(key))
            .count()
    }

    fn live_next(&self) -> usize {
        let destroyed = lock(&self.next_destroyed);
        lock(&self.next)
            .iter()
            .filter(|key| !destroyed.contains(key))
            .count()
    }

    fn live(&self) -> usize {
        self.live_keys() + self.live_next()
    }
}

/// An in-memory key custody that records each call.
struct RecordingKeyCustody {
    /// Shared, so a test can sign the inception `create` composes with the
    /// keys it minted.
    inner: Arc<InMemoryKeyCustody>,
    rec: Arc<Rec>,
}

impl KeyEventSigner for RecordingKeyCustody {
    type Member = KeyHandle;

    async fn sign_change(
        &self,
        member: &KeyHandle,
        change: &SigningChange,
        context: SignatureContext,
    ) -> Result<IndexedSignature, KeyEventSignError> {
        self.inner.sign_change(member, change, context).await
    }

    async fn sign_probe(
        &self,
        member: &KeyHandle,
        probe: &CustodyProbe,
    ) -> Result<ProbeSignature, KeyEventSignError> {
        self.inner.sign_probe(member, probe).await
    }
}

impl KeyCustody for RecordingKeyCustody {
    async fn generate_keypair(&self, key_type: KeyType) -> Result<KeyHandle, PlatformError> {
        self.rec.call("generate_keypair");
        lock(&self.rec.key_types).push(key_type);
        assert!(
            !self.rec.panic_active_generate.load(Ordering::SeqCst),
            "injected panic generating #active"
        );
        if self.rec.fail_active_generate.load(Ordering::SeqCst) {
            return Err(PlatformError::StorageError("injected".to_owned()));
        }
        if self.rec.hold_active_generate.load(Ordering::SeqCst) {
            self.rec.active_held.notify_one();
            std::future::pending::<()>().await;
        }
        let key = self.inner.generate_keypair(key_type).await?;
        lock(&self.rec.keys).push(key);
        Ok(key)
    }

    async fn generate_key_event_keypair(&self) -> Result<KeyHandle, PlatformError> {
        self.rec.call("generate_key_event_keypair");
        if self.rec.fail_key_event_generate.load(Ordering::SeqCst) {
            return Err(PlatformError::StorageError("injected".to_owned()));
        }
        let key = self.inner.generate_key_event_keypair().await?;
        lock(&self.rec.keys).push(key);
        if self.rec.hardware_root.load(Ordering::SeqCst) {
            lock(&self.rec.hardware).push(key);
        }
        Ok(key)
    }

    async fn generate_identity_keypair(&self) -> Result<KeyHandle, PlatformError> {
        self.rec.call("generate_identity_keypair");
        self.inner.generate_identity_keypair().await
    }

    async fn sign(&self, key: &KeyHandle, data: &[u8]) -> Result<Signature, PlatformError> {
        self.inner.sign(key, data).await
    }

    async fn sign_composite(
        &self,
        key: &KeyHandle,
        preimage: &[u8],
        context: SignatureContext,
    ) -> Result<ScpSignature, PlatformError> {
        self.inner.sign_composite(key, preimage, context).await
    }

    async fn public_key(&self, key: &KeyHandle) -> Result<PublicKey, PlatformError> {
        self.inner.public_key(key).await
    }

    async fn destroy_key(&self, key: &KeyHandle) -> Result<(), PlatformError> {
        self.rec.call("destroy_key");
        if self.rec.fail_key_destroy.load(Ordering::SeqCst) {
            return Err(PlatformError::StorageError("injected".to_owned()));
        }
        self.inner.destroy_key(key).await?;
        lock(&self.rec.keys_destroyed).push(*key);
        Ok(())
    }

    async fn decapsulate(
        &self,
        key: &KeyHandle,
        enc: &[u8],
    ) -> Result<scp_crypto::mlkem1024p384::KemSharedSecret, PlatformError> {
        self.inner.decapsulate(key, enc).await
    }

    async fn derive_pseudonym(
        &self,
        key: &KeyHandle,
        context_id: &[u8],
    ) -> Result<Pseudonym, PlatformError> {
        self.inner.derive_pseudonym(key, context_id).await
    }

    async fn derive_rotatable_pseudonym(
        &self,
        key: &KeyHandle,
        context_id: &[u8],
        pseudonym_epoch: u64,
    ) -> Result<Pseudonym, PlatformError> {
        self.inner
            .derive_rotatable_pseudonym(key, context_id, pseudonym_epoch)
            .await
    }

    fn custody_type(&self, key: &KeyHandle) -> PlatformCustodyType {
        if lock(&self.rec.hardware).contains(key) {
            return PlatformCustodyType::Hardware;
        }
        self.inner.custody_type(key)
    }
}

/// An in-memory next-set custody that records each call and reports
/// `kind`.
struct RecordingNextSetCustody {
    inner: InMemoryNextSetCustody,
    rec: Arc<Rec>,
    kind: PreRotationCustodyKind,
}

impl KeyEventSigner for RecordingNextSetCustody {
    type Member = NextSetKeyHandle;

    async fn sign_change(
        &self,
        member: &NextSetKeyHandle,
        change: &SigningChange,
        context: SignatureContext,
    ) -> Result<IndexedSignature, KeyEventSignError> {
        self.inner.sign_change(member, change, context).await
    }

    async fn sign_probe(
        &self,
        member: &NextSetKeyHandle,
        probe: &CustodyProbe,
    ) -> Result<ProbeSignature, KeyEventSignError> {
        self.rec.call("sign_probe");
        if self.rec.probe_with_other_key.load(Ordering::SeqCst) {
            let other = self
                .inner
                .generate()
                .await
                .map_err(|_| KeyEventSignError::MemberNotFound)?;
            let signature = self.inner.sign_probe(&other, probe).await;
            let _destroyed = self.inner.destroy(&other).await;
            return signature;
        }
        let signature = self.inner.sign_probe(member, probe).await;
        if self.rec.probe_forgets_key.load(Ordering::SeqCst) {
            self.inner
                .destroy(member)
                .await
                .map_err(|_| KeyEventSignError::MemberNotFound)?;
            lock(&self.rec.next_destroyed).push(*member);
        }
        signature
    }
}

impl NextSetCustody for RecordingNextSetCustody {
    async fn generate(&self) -> Result<NextSetKeyHandle, NextSetCustodyError> {
        self.rec.call("generate");
        let handle = self.inner.generate().await?;
        lock(&self.rec.next).push(handle);
        self.rec.generated.notify_one();
        if self.rec.hold_generate.load(Ordering::SeqCst) {
            self.rec.release.notified().await;
        }
        Ok(handle)
    }

    async fn reveal_public_key(
        &self,
        handle: &NextSetKeyHandle,
    ) -> Result<SlhDsaPublicKey, NextSetCustodyError> {
        self.rec.call("reveal_public_key");
        let key = self.inner.reveal_public_key(handle).await?;
        *lock(&self.rec.revealed) = Some(key);
        Ok(key)
    }

    async fn destroy(&self, handle: &NextSetKeyHandle) -> Result<(), NextSetCustodyError> {
        self.rec.call("destroy");
        if self.rec.fail_next_destroy.load(Ordering::SeqCst) {
            return Err(NextSetCustodyError::Unavailable("injected".to_owned()));
        }
        self.inner.destroy(handle).await?;
        lock(&self.rec.next_destroyed).push(*handle);
        Ok(())
    }

    async fn seal_backup(
        &self,
        handle: &NextSetKeyHandle,
        request: BackupRequest,
    ) -> Result<BackupArtifact, NextSetCustodyError> {
        self.inner.seal_backup(handle, request).await
    }

    async fn restore(
        &self,
        material: RestoreMaterial,
        expected_commitment: [u8; 32],
        purpose: RestorePurpose,
    ) -> Result<NextSetKeyHandle, NextSetCustodyError> {
        self.inner
            .restore(material, expected_commitment, purpose)
            .await
    }

    fn custody_kind(&self) -> PreRotationCustodyKind {
        self.kind
    }

    fn copyable_declaration(&self) -> CopyableDeclaration {
        conforming(self.kind)
    }

    fn custody_id(&self) -> [u8; 16] {
        self.inner.custody_id()
    }
}

fn store() -> Store {
    Arc::new(EncryptingAdapter::new(
        InMemoryStorage::new(),
        Zeroizing::new([3; 32]),
    ))
}

fn config_over<S: scp_platform::EncryptedStorage + Clone>(
    rec: &Arc<Rec>,
    kind: PreRotationCustodyKind,
    profile: CustodyProfile,
    persistence: S,
) -> IdentityConfig<S> {
    IdentityConfig {
        custody: KeyCustodySlot::custom(RecordingKeyCustody {
            inner: Arc::new(InMemoryKeyCustody::new()),
            rec: Arc::clone(rec),
        }),
        next_set: vec![member(rec, kind)],
        next_threshold: 1,
        persistence,
        profile,
        record_lock: RecordLock::new(),
    }
}

/// The slot arm `create` admits for `kind`: a `Copyable` slot with a
/// ceremony that returns the sealed material for a copyable kind, and a
/// `Custom` slot otherwise, each over a recording custody that reports
/// `kind`.
fn member(rec: &Arc<Rec>, kind: PreRotationCustodyKind) -> NextSetCustodySlot {
    if copyable(kind) {
        copyable_slot(rec, kind, CeremonyMode::Returns)
    } else {
        custom_slot(rec, kind)
    }
}

/// A `Custom` slot over a recording in-memory custody that reports `kind`.
fn custom_slot(rec: &Arc<Rec>, kind: PreRotationCustodyKind) -> NextSetCustodySlot {
    NextSetCustodySlot::custom(RecordingNextSetCustody {
        inner: InMemoryNextSetCustody::new(),
        rec: Arc::clone(rec),
        kind,
    })
}

/// A conforming declaration of `kind`'s method on `Headless`, or
/// `NotCopyable` for a kind that is not copyable.
const fn conforming(kind: PreRotationCustodyKind) -> CopyableDeclaration {
    match kind {
        PreRotationCustodyKind::EncryptedOfflineBackup => {
            CopyableDeclaration::Copyable(CopyableMethod::Encrypted {
                passphrase: PassphraseResidence::EnteredAtEachRecovery,
            })
        }
        PreRotationCustodyKind::ShamirSecretSharing => {
            CopyableDeclaration::Copyable(CopyableMethod::Shamir {
                shares: [ShareDomain::Independent; 5],
            })
        }
        PreRotationCustodyKind::PaperBackupBip39 => {
            CopyableDeclaration::Copyable(CopyableMethod::Paper {
                custodian: PaperCustodian::Human,
            })
        }
        PreRotationCustodyKind::InMemory
        | PreRotationCustodyKind::HardwareSecurityKey
        | PreRotationCustodyKind::SecondaryDeviceEnclave
        | PreRotationCustodyKind::PlatformCloudKeyStore
        | PreRotationCustodyKind::Callback
        | PreRotationCustodyKind::IndependentPrincipalBackend => CopyableDeclaration::NotCopyable,
    }
}

/// A `Copyable` slot over a [`CopyableCustody`] that reports `kind`, with a
/// ceremony that answers by `mode`.
fn copyable_slot(
    rec: &Arc<Rec>,
    kind: PreRotationCustodyKind,
    mode: CeremonyMode,
) -> NextSetCustodySlot {
    NextSetCustodySlot::copyable(
        CopyableCustody::new(rec, kind),
        TestCeremony {
            mode,
            kind,
            rec: Arc::clone(rec),
        },
    )
}

/// One key a [`CopyableCustody`] holds.
enum CopyEntry {
    /// Generated and not sealed: it neither reveals nor signs.
    Generated(RecoverySeed),
    /// Sealed: the seed is wiped and the SLH-DSA public key kept.
    Sealed(SlhDsaPublicKey),
    /// Restored under `RestorePurpose::Probe`, and whether its one probe
    /// signature is spent.
    Probe(RecoverySeed, bool),
}

/// A copyable next-set custody under the sealing window of
/// `09-security-model.md` §9.7.4.1: `seal_backup` emits the 32-byte recovery
/// seed as paper words in hexadecimal and wipes it, `reveal_public_key` before the seal is
/// refused, and `restore` refuses material whose key's commitment is not
/// the expected one, unless `ignore_commitment` is set.
struct CopyableCustody {
    keys: Mutex<HashMap<u64, CopyEntry>>,
    next_id: AtomicU64,
    rec: Arc<Rec>,
    kind: PreRotationCustodyKind,
    /// What the custody states about its method; [`conforming`] of `kind`
    /// unless a test sets another.
    declaration: CopyableDeclaration,
    ignore_commitment: bool,
    custody_id: [u8; 16],
}

impl CopyableCustody {
    fn new(rec: &Arc<Rec>, kind: PreRotationCustodyKind) -> Self {
        let mut custody_id = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut custody_id);
        Self {
            keys: Mutex::new(HashMap::new()),
            next_id: AtomicU64::new(0),
            rec: Arc::clone(rec),
            kind,
            declaration: conforming(kind),
            ignore_commitment: false,
            custody_id,
        }
    }

    /// The handle of the one sealed key, if any.
    fn sealed(&self) -> Option<NextSetKeyHandle> {
        lock(&self.keys)
            .iter()
            .find(|(_, entry)| matches!(entry, CopyEntry::Sealed(_)))
            .map(|(id, _)| NextSetKeyHandle::new(*id))
    }

    fn insert(&self, entry: CopyEntry) -> NextSetKeyHandle {
        let id = self.next_id.fetch_add(1, Ordering::SeqCst);
        lock(&self.keys).insert(id, entry);
        let handle = NextSetKeyHandle::new(id);
        lock(&self.rec.next).push(handle);
        handle
    }
}

/// A fresh recovery seed (§9.5 "Keys from seeds").
fn fresh_key() -> Result<RecoverySeed, NextSetCustodyError> {
    RecoverySeed::generate().map_err(|error| NextSetCustodyError::Unavailable(error.to_string()))
}

/// The SLH-DSA-SHA2-192s public key `seed` derives.
fn public_of(seed: &RecoverySeed) -> SlhDsaPublicKey {
    seed.signing_key().public_key()
}

/// Paper words carrying `seed` in hexadecimal.
fn words_of(seed: &RecoverySeed) -> Zeroizing<String> {
    Zeroizing::new(hex::encode(seed.as_bytes()))
}

impl KeyEventSigner for CopyableCustody {
    type Member = NextSetKeyHandle;

    async fn sign_change(
        &self,
        _member: &NextSetKeyHandle,
        _change: &SigningChange,
        _context: SignatureContext,
    ) -> Result<IndexedSignature, KeyEventSignError> {
        Err(KeyEventSignError::Unsupported(
            "the test copyable custody signs probes only",
        ))
    }

    async fn sign_probe(
        &self,
        member: &NextSetKeyHandle,
        probe: &CustodyProbe,
    ) -> Result<ProbeSignature, KeyEventSignError> {
        self.rec.call("sign_probe");
        if self.rec.hold_probe.load(Ordering::SeqCst) {
            self.rec.probe_held.notify_one();
            std::future::pending::<()>().await;
        }
        let signed = match lock(&self.keys).get_mut(&member.id()) {
            Some(CopyEntry::Probe(seed, spent)) if !*spent => {
                *spent = true;
                seed.signing_key()
                    .sign(&probe.message(), SignatureContext::Recovery)
            }
            _ => return Err(KeyEventSignError::MemberNotFound),
        };
        let signature = signed.map_err(|_| KeyEventSignError::Unsupported("signing failed"))?;
        Ok(ProbeSignature::slh_dsa(&signature))
    }
}

impl NextSetCustody for CopyableCustody {
    async fn generate(&self) -> Result<NextSetKeyHandle, NextSetCustodyError> {
        self.rec.call("generate");
        let handle = self.insert(CopyEntry::Generated(fresh_key()?));
        self.rec.generated.notify_one();
        if self.rec.hold_generate.load(Ordering::SeqCst) {
            self.rec.release.notified().await;
        }
        Ok(handle)
    }

    async fn reveal_public_key(
        &self,
        handle: &NextSetKeyHandle,
    ) -> Result<SlhDsaPublicKey, NextSetCustodyError> {
        self.rec.call("reveal_public_key");
        if self.rec.fail_reveal.load(Ordering::SeqCst) {
            return Err(NextSetCustodyError::Unavailable("injected".to_owned()));
        }
        match lock(&self.keys).get(&handle.id()) {
            Some(CopyEntry::Sealed(key)) => {
                *lock(&self.rec.revealed) = Some(*key);
                Ok(*key)
            }
            Some(CopyEntry::Probe(seed, _)) => Ok(public_of(seed)),
            Some(CopyEntry::Generated(_)) => {
                Err(NextSetCustodyError::Unavailable("not sealed".to_owned()))
            }
            None => Err(NextSetCustodyError::HandleNotFound),
        }
    }

    async fn destroy(&self, handle: &NextSetKeyHandle) -> Result<(), NextSetCustodyError> {
        self.rec.call("destroy");
        if self.rec.fail_next_destroy.load(Ordering::SeqCst) {
            return Err(NextSetCustodyError::Unavailable("injected".to_owned()));
        }
        let removed = lock(&self.keys)
            .remove(&handle.id())
            .ok_or(NextSetCustodyError::HandleNotFound)?;
        lock(&self.rec.next_destroyed).push(*handle);
        if matches!(removed, CopyEntry::Probe(..))
            && let Some(sealed) = self.sealed()
        {
            if self.rec.probe_destroy_takes_sealed.load(Ordering::SeqCst) {
                lock(&self.keys).remove(&sealed.id());
                lock(&self.rec.next_destroyed).push(sealed);
            } else if self.rec.probe_destroy_swaps_sealed.load(Ordering::SeqCst) {
                let other = public_of(&fresh_key()?);
                lock(&self.keys).insert(sealed.id(), CopyEntry::Sealed(other));
            }
        }
        Ok(())
    }

    async fn seal_backup(
        &self,
        handle: &NextSetKeyHandle,
        request: BackupRequest,
    ) -> Result<BackupArtifact, NextSetCustodyError> {
        self.rec.call("seal_backup");
        if self.rec.fail_seal.load(Ordering::SeqCst) {
            return Err(NextSetCustodyError::Unavailable("injected".to_owned()));
        }
        // The double seals every method as paper words.
        if request.custody_kind() != self.kind {
            return Err(NextSetCustodyError::MethodNotOffered);
        }
        let (key, words) = match lock(&self.keys).get(&handle.id()) {
            Some(CopyEntry::Generated(seed)) => (public_of(seed), words_of(seed)),
            Some(_) => {
                return Err(NextSetCustodyError::Unavailable(
                    "sealed already".to_owned(),
                ));
            }
            None => return Err(NextSetCustodyError::HandleNotFound),
        };
        // The seal wipes the seed and keeps the public key.
        lock(&self.keys).insert(handle.id(), CopyEntry::Sealed(key));
        Ok(BackupArtifact::Paper { words })
    }

    async fn restore(
        &self,
        material: RestoreMaterial,
        expected_commitment: [u8; 32],
        purpose: RestorePurpose,
    ) -> Result<NextSetKeyHandle, NextSetCustodyError> {
        self.rec.call("restore");
        lock(&self.rec.restores).push((purpose, expected_commitment));
        let RestoreMaterial::Paper { words } = material else {
            return Err(NextSetCustodyError::MethodNotOffered);
        };
        let mut seed = Zeroizing::new([0u8; 32]);
        hex::decode_to_slice(words.as_bytes(), seed.as_mut())
            .map_err(|_| NextSetCustodyError::Unavailable("words".to_owned()))?;
        let key = RecoverySeed::from_bytes(&seed)
            .map_err(|_| NextSetCustodyError::Unavailable("seed".to_owned()))?;
        if !self.ignore_commitment
            && prerotation_commitment(&public_of(&key)) != expected_commitment
        {
            return Err(NextSetCustodyError::Unavailable("commitment".to_owned()));
        }
        if self.rec.restore_returns_sealed.load(Ordering::SeqCst)
            && let Some(sealed) = self.sealed()
        {
            return Ok(sealed);
        }
        if self.rec.restore_takes_earlier_handle.load(Ordering::SeqCst) {
            let mut sealed: Vec<u64> = lock(&self.keys)
                .iter()
                .filter(|(_, entry)| matches!(entry, CopyEntry::Sealed(_)))
                .map(|(id, _)| *id)
                .collect();
            sealed.sort_unstable();
            if let [earlier, _, ..] = sealed[..] {
                lock(&self.keys).insert(earlier, CopyEntry::Probe(key, false));
                return Ok(NextSetKeyHandle::new(earlier));
            }
        }
        Ok(self.insert(CopyEntry::Probe(key, false)))
    }

    fn custody_kind(&self) -> PreRotationCustodyKind {
        self.kind
    }

    fn copyable_declaration(&self) -> CopyableDeclaration {
        self.declaration
    }

    fn custody_id(&self) -> [u8; 16] {
        self.custody_id
    }
}

/// How a [`TestCeremony`] answers `hand_over`.
#[derive(Clone)]
enum CeremonyMode {
    /// Returns the material the artifact carries.
    Returns,
    /// The host's user declines.
    Declines,
    /// Returns the paper words of another key.
    OtherKey,
    /// Requests a Shamir split, which a paper custody does not seal.
    RequestsShamir,
}

/// A host ceremony that keeps the paper words the custody sealed, and
/// records its `hand_over` call.
struct TestCeremony {
    mode: CeremonyMode,
    /// The method its custody declares, which `request` names unless the
    /// mode says otherwise.
    kind: PreRotationCustodyKind,
    rec: Arc<Rec>,
}

impl BackupCeremony for TestCeremony {
    fn request(&self) -> BackupRequest {
        self.rec.call("request");
        match (&self.mode, self.kind) {
            (CeremonyMode::RequestsShamir, _)
            | (_, PreRotationCustodyKind::ShamirSecretSharing) => BackupRequest::Shamir,
            (_, PreRotationCustodyKind::EncryptedOfflineBackup) => BackupRequest::Encrypted {
                passphrase: PassphraseSource::Generate,
            },
            _ => BackupRequest::Paper,
        }
    }

    async fn hand_over(
        &self,
        artifact: BackupArtifact,
    ) -> Result<RestoreMaterial, BackupCeremonyError> {
        self.rec.call("hand_over");
        match (&self.mode, artifact) {
            (CeremonyMode::Declines, _) => Err(BackupCeremonyError::Declined),
            (CeremonyMode::OtherKey, _) => {
                let other =
                    fresh_key().map_err(|error| BackupCeremonyError::Failed(error.to_string()))?;
                Ok(RestoreMaterial::Paper {
                    words: words_of(&other),
                })
            }
            (CeremonyMode::Returns, BackupArtifact::Paper { words }) => {
                Ok(RestoreMaterial::Paper { words })
            }
            (CeremonyMode::Returns | CeremonyMode::RequestsShamir, other) => Err(
                BackupCeremonyError::Failed(format!("a paper ceremony received {other:?}")),
            ),
        }
    }
}

/// Generate calls summed over every recorder.
fn generate_calls(recs: &[&Arc<Rec>]) -> usize {
    recs.iter().map(|rec| rec.generate_calls()).sum()
}

/// A config over `next_set` at `next_threshold`, whose key custody records
/// into `keys`.
fn set_config(
    keys: &Arc<Rec>,
    next_set: Vec<NextSetCustodySlot>,
    next_threshold: u32,
    profile: CustodyProfile,
) -> IdentityConfig<Store> {
    IdentityConfig {
        custody: KeyCustodySlot::custom(RecordingKeyCustody {
            inner: Arc::new(InMemoryKeyCustody::new()),
            rec: Arc::clone(keys),
        }),
        next_set,
        next_threshold,
        persistence: store(),
        profile,
        record_lock: RecordLock::new(),
    }
}

/// A config whose next-set custody declares `Passkey` on `Desktop`, which
/// the profile offers.
fn desktop(rec: &Arc<Rec>) -> IdentityConfig<Store> {
    config_over(
        rec,
        PreRotationCustodyKind::PlatformCloudKeyStore,
        CustodyProfile::Desktop,
        store(),
    )
}

/// The algorithm a root member signs with (§9.7.4.2 definitions).
const COMPOSITE: SigningAlgorithm = SigningAlgorithm::MlDsa87EcdsaP384Sha512;

fn plan(members: Vec<(u8, SigningAlgorithm)>) -> SignerPlan {
    SignerPlan::Groups {
        reveal: GroupSigners { members: vec![] },
        installed_root: GroupSigners { members },
        standing_root: GroupSigners { members: vec![] },
    }
}

fn one_root() -> SignerPlan {
    plan(vec![(0, COMPOSITE)])
}

fn pending_of(outcome: EventOutcome) -> PendingEvent {
    match outcome {
        EventOutcome::AwaitingSignatures(pending) => pending,
    }
}

async fn created<S: scp_platform::EncryptedStorage + Clone + 'static>(
    config: IdentityConfig<S>,
) -> Result<(Identity<S>, PendingEvent), Box<dyn std::error::Error>> {
    let Created {
        identity, outcome, ..
    } = Identity::create(config, one_root()).await?;
    Ok((identity, pending_of(outcome)))
}

async fn eventually(what: &str, done: impl Fn() -> bool + Send + Sync) -> TestResult {
    tokio::time::timeout(Duration::from_secs(10), async {
        while !done() {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await
    .map_err(|_| format!("timed out waiting for {what}"))?;
    Ok(())
}

async fn records<S: Storage>(store: &S) -> Result<Vec<String>, PlatformError> {
    store.list_keys("identity/").await
}

/// Waits until `store` holds `count` identity records.
async fn records_reach<S: Storage>(store: &S, count: usize) -> TestResult {
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            match records(store).await {
                Ok(keys) if keys.len() == count => return Ok(()),
                Ok(_) => tokio::time::sleep(Duration::from_millis(2)).await,
                Err(error) => return Err(error),
            }
        }
    })
    .await
    .map_err(|_| format!("timed out waiting for {count} records"))??;
    Ok(())
}

/// Waits until `store` holds one device record and no creation record.
async fn device_record_alone<S: Storage>(store: &S) -> TestResult {
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            match records(store).await {
                Ok(keys) if keys.len() == 1 && keys[0].ends_with("/device_state") => {
                    return Ok(());
                }
                Ok(_) => tokio::time::sleep(Duration::from_millis(2)).await,
                Err(error) => return Err(error),
            }
        }
    })
    .await
    .map_err(|_| "timed out waiting for the device record alone")??;
    Ok(())
}

// AC1, AC2. The member is revealed again, after the last member and before
// the root keys (03-identity.md §3.10.10).
#[tokio::test]
async fn create_groups_returns_awaiting_signatures() -> TestResult {
    let rec = Arc::new(Rec::default());
    let (identity, pending) = created(desktop(&rec)).await?;
    assert_eq!(
        rec.calls(),
        [
            "generate",
            "reveal_public_key",
            "sign_probe",
            "reveal_public_key",
            "generate_key_event_keypair",
            "generate_keypair",
        ]
    );
    assert_eq!(
        *lock(&rec.key_types),
        [KeyType::CompositeSigning],
        "#active"
    );
    assert_eq!(rec.live_keys(), 2, "#0 and #active");
    assert_eq!(rec.live_next(), 1, "one next-set member");
    assert_eq!(pending.identifier, *identity.identifier());
    assert_eq!(pending.chain, [] as [Vec<u8>; 0]);
    assert_eq!(pending.event_digest, sha256(&[&pending.preimage]));
    Ok(())
}

// AC1: a failure after the next-set member exists destroys it.
#[tokio::test]
async fn a_root_generation_failure_destroys_the_next_set_member() -> TestResult {
    let rec = Arc::new(Rec::default());
    rec.fail_key_event_generate.store(true, Ordering::SeqCst);
    let config = desktop(&rec);
    let store = config.persistence.clone();
    let error = Identity::create(config, one_root())
        .await
        .err()
        .ok_or("create succeeded")?
        .error;
    assert_eq!(error, IdentityError::CustodySigningFailed);
    assert_eq!(rec.count("destroy"), 1);
    assert_eq!(rec.live(), 0);
    assert_eq!(records(&store).await?, [] as [String; 0]);
    Ok(())
}

fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().into()
}

// AC3.
#[tokio::test]
async fn the_commitment_hashes_the_revealed_recovery_key() -> TestResult {
    let rec = Arc::new(Rec::default());
    let (identity, pending) = created(desktop(&rec)).await?;
    let key = lock(&rec.revealed).ok_or("nothing revealed")?;
    let expected = sha256(&[b"SCP-PREROTATION-COMMITMENT-V1:", key.as_bytes()]);
    let standing = &identity.scp_identity().pre_rotation_commitment;
    assert_eq!(standing.commitments.len(), 1);
    assert_eq!(standing.commitments[0].commitment, expected);
    assert_eq!(standing.commitments[0].custody_type, CustodyType::Passkey);
    assert_eq!(
        standing.commitments[0].key_algorithm,
        scp_did::KeyAlgorithm::SlhDsaSha2_192s
    );
    assert_eq!(standing.next_threshold, 1);
    let fields = pending
        .preimage
        .strip_prefix(SEPARATOR)
        .ok_or("no separator")?;
    let decoded = decode_preimage(fields)?;
    assert_eq!(
        decoded.preimage().continuation,
        Some(Continuation::FixesCommitment(standing.clone()))
    );
    Ok(())
}

// AC4.
#[tokio::test]
async fn the_identifier_hashes_the_signed_preimage() -> TestResult {
    let rec = Arc::new(Rec::default());
    let (identity, pending) = created(desktop(&rec)).await?;
    let expected = Identifier::from_bytes(sha256(&[b"SCP-KEL-ID-V1:", &pending.preimage]));
    assert_eq!(*identity.identifier(), expected);
    // A verifier derives the same identifier from the bytes it decodes.
    let fields = pending
        .preimage
        .strip_prefix(SEPARATOR)
        .ok_or("no separator")?;
    assert_eq!(
        scp_kel::derive_identifier(decode_preimage(fields)?.preimage())?,
        expected
    );
    Ok(())
}

// AC5.
#[tokio::test]
async fn the_inception_carries_the_snapshot() -> TestResult {
    let rec = Arc::new(Rec::default());
    let config = desktop(&rec);
    let (identity, pending) = created(config.clone()).await?;
    let keys = identity.scp_identity();
    let root_key = CompositePublicKey::from_bytes(
        config
            .custody
            .public_key(&keys.identity_key)
            .await?
            .as_bytes(),
    )?;
    let active_key = CompositePublicKey::from_bytes(
        config
            .custody
            .public_key(&keys.active_signing_key)
            .await?
            .as_bytes(),
    )?;
    let software = PlatformCustodyType::InMemory.key_entry_custody_type();
    let root_entry = current_entry(&root_key, EntryRole::RootMember, software);
    let active_entry = current_entry(&active_key, EntryRole::Active, software);
    let fields = pending
        .preimage
        .strip_prefix(SEPARATOR)
        .ok_or("no separator")?;
    let decoded = decode_preimage(fields)?;
    let event = decoded.preimage();
    assert_eq!(event.kind, EventKind::Inception);
    assert_eq!(event.identifier, Identifier::ZERO);
    assert_eq!(event.sequence, 0);
    assert_eq!(event.predecessor_digest, [0; 32]);
    assert_eq!(event.standing_root, None);
    assert_eq!(
        event.signer_groups,
        [scp_kel::SignerGroup {
            indices: vec![0],
            algorithms: vec![COMPOSITE],
        }]
    );
    assert_eq!(
        event.revealed_keys,
        [] as [scp_crypto::slh_dsa::SlhDsaPublicKey; 0]
    );
    let root_set = event.installed_root_set.as_ref().ok_or("no root set")?;
    assert_eq!(root_set.members, [root_entry.key_id]);
    assert_eq!(root_set.threshold, 1);
    assert_eq!(event.seals, [] as [[u8; 32]; 0]);
    let state = event.key_state.as_ref().ok_or("no key state")?;
    assert_eq!(state.root_threshold, 1);
    assert_eq!(state.service_key_role, KeyRole::Active);
    assert_eq!(state.delegator, Identifier::ZERO);
    assert_eq!(state.keys, [root_entry, active_entry]);
    // Field 13 carries both composite keys, in snapshot order.
    assert_eq!(
        event.installed_keys,
        [
            scp_kel::InstalledKey::from(&root_key),
            scp_kel::InstalledKey::from(&active_key)
        ]
    );
    assert!(
        state
            .keys
            .iter()
            .all(|key| key.condition == KeyCondition::Current)
    );
    Ok(())
}

/// `From<InceptionRefusal> for IdentityError` keeps the stage R3 refused
/// at: one key as both the root member and `#active` is refused at
/// `Content` (`09-security-model.md` §9.7.4.2 R3, R10), SCP-IDENT-1117.
///
/// Mutant (run, then restored): the mapping reports `CheckStep::Header`
/// whatever the refusal's stage.
#[test]
fn one_key_as_root_and_active_is_refused_at_content() -> TestResult {
    let key = scp_crypto::seed::CompositeSeed::from_bytes(&Zeroizing::new([7; 32]))?
        .signing_key()?
        .public_key();
    let encoded = inception_preimage(&InceptionDraft {
        root: current_entry(&key, EntryRole::RootMember, CustodyType::Software),
        active: current_entry(&key, EntryRole::Active, CustodyType::Software),
        root_key: key.clone(),
        active_key: key.clone(),
        root_algorithm: COMPOSITE,
        commitment: FixedCommitment {
            commitments: vec![scp_did::CommitmentEntry {
                commitment: [1; 32],
                custody_type: CustodyType::Passkey,
                key_algorithm: scp_did::KeyAlgorithm::SlhDsaSha2_192s,
            }],
            next_threshold: 1,
        },
    })?;
    let refusal = SigningChange::inception(&encoded.signed_preimage())
        .err()
        .ok_or("one key as root and active passed")?;
    assert_eq!(refusal.stage(), CheckStep::Content);
    assert_eq!(
        IdentityError::from(refusal),
        IdentityError::IllegalKeyEvent {
            stage: CheckStep::Content
        }
    );
    Ok(())
}

// PQ-013 criterion: an identity the testing custodies create composes an
// inception that §9.7.4.2's checks admit, and its root member signs the
// whole signed preimage under `SCP-ROOT-SIGNATURE-V1` (§9.5) into a unit
// `verify_did` accepts for the identifier the inception derives.
#[tokio::test]
async fn an_inception_from_the_testing_custodies_validates_and_verifies() -> TestResult {
    let rec = Arc::new(Rec::default());
    let custody = Arc::new(InMemoryKeyCustody::new());
    let mut config = desktop(&rec);
    config.custody = KeyCustodySlot::custom(RecordingKeyCustody {
        inner: Arc::clone(&custody),
        rec: Arc::clone(&rec),
    });
    let (identity, pending) = created(config).await?;
    scp_kel::validate_inception(&pending.preimage).map_err(|refusal| format!("{refusal:?}"))?;
    let change =
        SigningChange::inception(&pending.preimage).map_err(|refusal| format!("{refusal:?}"))?;
    assert_eq!(change.signed_preimage(), pending.preimage.as_slice());
    let root = identity.scp_identity().identity_key;
    let IndexedSignature::Composite(signature) = custody
        .sign_change(&root, &change, SignatureContext::Root)
        .await?
    else {
        return Err("the root member signed with another algorithm".into());
    };
    let mut unit = u32::try_from(pending.preimage.len())?
        .to_be_bytes()
        .to_vec();
    unit.extend_from_slice(&pending.preimage);
    unit.extend_from_slice(signature.as_bytes());
    assert!(verify_did(&pending.identifier, &unit));
    Ok(())
}

// PQ-013 criterion 11: an identity `create` composes over custodies that hold
// key-event seeds extends past its inception, and validation accepts the
// whole chain. `scp-identity` has no composer of a later event yet (SCP-008
// composes the `KeyState`, SCP-400 the `CommitmentRollover`), so these tests
// assemble each later preimage with `scp-kel`'s constructors. Every
// signature still comes from a custody's `sign_change`, over the
// `SigningChange` that R10's signing rule hands out at the head the device
// holds (`09-security-model.md` §9.7.4.2 R10).

/// A next-set custody a test still reaches after `create` takes its slot.
/// Every call goes to `inner`, and the custody reports `kind`.
struct SharedNextSet<N> {
    inner: Arc<N>,
    kind: PreRotationCustodyKind,
}

impl<N: NextSetCustody + 'static> KeyEventSigner for SharedNextSet<N> {
    type Member = NextSetKeyHandle;

    async fn sign_change(
        &self,
        member: &NextSetKeyHandle,
        change: &SigningChange,
        context: SignatureContext,
    ) -> Result<IndexedSignature, KeyEventSignError> {
        self.inner.sign_change(member, change, context).await
    }

    async fn sign_probe(
        &self,
        member: &NextSetKeyHandle,
        probe: &CustodyProbe,
    ) -> Result<ProbeSignature, KeyEventSignError> {
        self.inner.sign_probe(member, probe).await
    }
}

impl<N: NextSetCustody + 'static> NextSetCustody for SharedNextSet<N> {
    async fn generate(&self) -> Result<NextSetKeyHandle, NextSetCustodyError> {
        self.inner.generate().await
    }

    async fn reveal_public_key(
        &self,
        handle: &NextSetKeyHandle,
    ) -> Result<SlhDsaPublicKey, NextSetCustodyError> {
        self.inner.reveal_public_key(handle).await
    }

    async fn destroy(&self, handle: &NextSetKeyHandle) -> Result<(), NextSetCustodyError> {
        self.inner.destroy(handle).await
    }

    async fn seal_backup(
        &self,
        handle: &NextSetKeyHandle,
        request: BackupRequest,
    ) -> Result<BackupArtifact, NextSetCustodyError> {
        self.inner.seal_backup(handle, request).await
    }

    async fn restore(
        &self,
        material: RestoreMaterial,
        expected_commitment: [u8; 32],
        purpose: RestorePurpose,
    ) -> Result<NextSetKeyHandle, NextSetCustodyError> {
        self.inner
            .restore(material, expected_commitment, purpose)
            .await
    }

    fn custody_kind(&self) -> PreRotationCustodyKind {
        self.kind
    }

    fn copyable_declaration(&self) -> CopyableDeclaration {
        self.inner.copyable_declaration()
    }

    fn custody_id(&self) -> [u8; 16] {
        self.inner.custody_id()
    }
}

/// A paper ceremony that keeps a copy of each word list it hands back, so a
/// test can restore the sealed member for a reveal.
struct KeepingCeremony {
    words: Arc<Mutex<Vec<Zeroizing<String>>>>,
}

impl BackupCeremony for KeepingCeremony {
    fn request(&self) -> BackupRequest {
        BackupRequest::Paper
    }

    async fn hand_over(
        &self,
        artifact: BackupArtifact,
    ) -> Result<RestoreMaterial, BackupCeremonyError> {
        match artifact {
            BackupArtifact::Paper { words } => {
                lock(&self.words).push(words.clone());
                Ok(RestoreMaterial::Paper { words })
            }
            other => Err(BackupCeremonyError::Failed(format!(
                "a paper ceremony received {other:?}"
            ))),
        }
    }
}

/// Root index 0 alone, at the composite (§9.7.4.2 definitions).
fn root_signer() -> scp_kel::SignerGroup {
    scp_kel::SignerGroup {
        indices: vec![0],
        algorithms: vec![COMPOSITE],
    }
}

/// The reveal group over commitment indices `0..count`, each at
/// SLH-DSA-SHA2-192s (§9.7.4.2 definitions).
fn reveal_signers(count: u8) -> scp_kel::SignerGroup {
    scp_kel::SignerGroup {
        indices: (0..count).collect(),
        algorithms: vec![SigningAlgorithm::SlhDsaSha2_192s; usize::from(count)],
    }
}

/// `BE32(len) ‖ signed preimage ‖ each indexed signature in group order`
/// (§9.7.4.2, "Indexed signature").
fn event_unit(
    signed: &[u8],
    signatures: &[IndexedSignature],
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut unit = u32::try_from(signed.len())?.to_be_bytes().to_vec();
    unit.extend_from_slice(signed);
    for signature in signatures {
        unit.extend_from_slice(signature.as_bytes());
    }
    Ok(unit)
}

/// R10's signing rule for `signed` at `chain`'s head, held as a device that
/// adopted that head holds it.
fn change_at(chain: &scp_kel::ValidatedChain, signed: &[u8]) -> Result<SigningChange, String> {
    let marker = scp_kel::HeldHeadMarker::adopt(chain, scp_kel::MarkerMode::Any);
    scp_kel::HeldHead::from_marker(&marker)
        .check_next(chain, signed)
        .map_err(|refusal| format!("{refusal:?}"))
}

/// The one chain `validate_entry` accepts over `units`, which discards none
/// of them.
fn accepted(identifier: &Identifier, units: &[&[u8]]) -> Result<scp_kel::ValidatedChain, String> {
    let validation = scp_kel::validate_entry(identifier, units);
    if !validation.discarded.is_empty() {
        return Err(format!("discarded: {:?}", validation.discarded));
    }
    match validation.verdict {
        scp_kel::EntryVerdict::Valid { chains } => chains
            .single()
            .cloned()
            .ok_or_else(|| "the log forks".to_owned()),
        other => Err(format!("{other:?}")),
    }
}

/// The inception `create` composed, signed by root member `root` through
/// `custody`'s `sign_change`, with the chain validation accepts over it and
/// the decoded preimage.
async fn signed_inception(
    custody: &InMemoryKeyCustody,
    root: &KeyHandle,
    pending: &PendingEvent,
) -> Result<(Vec<u8>, scp_kel::ValidatedChain, scp_kel::EventPreimage), Box<dyn std::error::Error>>
{
    let change =
        SigningChange::inception(&pending.preimage).map_err(|refusal| format!("{refusal:?}"))?;
    let signature = custody
        .sign_change(root, &change, SignatureContext::Root)
        .await?;
    let unit = event_unit(change.signed_preimage(), &[signature])?;
    let chain = accepted(&pending.identifier, &[unit.as_slice()])?;
    let fields = pending
        .preimage
        .strip_prefix(SEPARATOR)
        .ok_or("no separator")?;
    Ok((unit, chain, decode_preimage(fields)?.into_preimage()))
}

/// The commitment list `inception` fixes.
fn fixed_by(inception: &scp_kel::EventPreimage) -> Result<FixedCommitment, String> {
    match &inception.continuation {
        Some(Continuation::FixesCommitment(fixed)) => Ok(fixed.clone()),
        other => Err(format!("the inception fixes no commitment: {other:?}")),
    }
}

/// `entry` with its commitment moved to `public`'s, the entry of a fresh key
/// in the same custody.
fn recommitted(
    entry: Option<&scp_did::CommitmentEntry>,
    public: &SlhDsaPublicKey,
) -> Result<scp_did::CommitmentEntry, String> {
    let entry = entry.ok_or("the inception commits fewer members")?;
    Ok(scp_did::CommitmentEntry {
        commitment: scp_kel::prerotation_commitment(public),
        ..*entry
    })
}

/// `standing` after a rotation of `#active`: the entries it keeps `Current`
/// in their order, then `key` `Current` as `#active` at `custody_type`, then
/// each replaced `#active` entry `Superseded` (§9.7.4.2 definitions).
fn rotated(
    standing: scp_kel::KeyStateSnapshot,
    key: &CompositePublicKey,
    custody_type: CustodyType,
) -> scp_kel::KeyStateSnapshot {
    let (replaced, mut keys): (Vec<_>, Vec<_>) = standing
        .keys
        .into_iter()
        .partition(|entry| entry.role == EntryRole::Active);
    keys.push(current_entry(key, EntryRole::Active, custody_type));
    keys.extend(replaced.into_iter().map(|entry| scp_kel::SnapshotEntry {
        condition: KeyCondition::Superseded,
        ..entry
    }));
    scp_kel::KeyStateSnapshot { keys, ..standing }
}

/// The `CommitmentRollover` after `chain`'s head that reveals
/// `revealed_keys` at commitment indices `0..len`, co-signed by root index 0,
/// and continues with `continuation`.
fn rollover_after(
    chain: &scp_kel::ValidatedChain,
    revealed_keys: Vec<SlhDsaPublicKey>,
    continuation: Continuation,
) -> Result<scp_kel::EncodedPreimage, Box<dyn std::error::Error>> {
    let reveal_group = reveal_signers(u8::try_from(revealed_keys.len())?);
    Ok(scp_kel::encode_preimage(
        &scp_kel::EventPreimage::commitment_rollover(scp_kel::CommitmentRolloverFields {
            identifier: chain.identifier(),
            sequence: chain.head_sequence() + 1,
            predecessor_digest: chain.head_digest(),
            reveal_group,
            standing_root_group: root_signer(),
            revealed_keys,
            continuation,
        }),
    )?)
}

/// A config over `next_set` at `next_threshold` on `profile` whose key
/// custody records into `rec` and signs with `custody`.
fn shared_config(
    rec: &Arc<Rec>,
    custody: &Arc<InMemoryKeyCustody>,
    next_set: Vec<NextSetCustodySlot>,
    next_threshold: u32,
    profile: CustodyProfile,
) -> IdentityConfig<Store> {
    let mut config = set_config(rec, next_set, next_threshold, profile);
    config.custody = KeyCustodySlot::custom(RecordingKeyCustody {
        inner: Arc::clone(custody),
        rec: Arc::clone(rec),
    });
    config
}

/// The next-set member at `index` the device record holds.
fn held_member(
    device: &super::super::device_record::DeviceRecord,
    index: u8,
) -> Result<super::super::device_record::NextSetEntry, String> {
    device
        .next
        .iter()
        .find(|entry| entry.member == index)
        .copied()
        .ok_or_else(|| format!("the device holds no member {index}"))
}

/// A headless-backup custody of the paper method over a fresh store.
async fn paper_custody() -> Result<
    Arc<scp_platform::headless_backup::HeadlessBackupCustody<Store>>,
    scp_platform::headless_backup::HeadlessBackupError,
> {
    use scp_platform::headless_backup::{
        HeadlessBackupConfig, HeadlessBackupCustody, HeadlessRecord, NextSetCustodyClaims,
    };
    let custody = HeadlessBackupCustody::open(HeadlessBackupConfig {
        profile: CustodyProfile::Headless,
        method: CopyableMethod::Paper {
            custodian: PaperCustodian::Human,
        },
        store: store(),
        claims: NextSetCustodyClaims::new(),
        record: HeadlessRecord::Create,
        runtime: tokio::runtime::Handle::current(),
    })
    .await?;
    Ok(Arc::new(custody))
}

// PQ-013 criterion 11: over the testing key custody and the testing next-set
// custody, `create`'s inception extends by a `KeyState` that rotates
// `#active` (the root member signs) and a `CommitmentRollover` (the next-set
// member reveals and signs, and the root co-signs), and `validate_entry`
// accepts the three units as one chain ending at the rollover.
#[tokio::test]
async fn the_testing_custodies_sign_a_key_state_and_a_rollover_that_validate() -> TestResult {
    let rec = Arc::new(Rec::default());
    let custody = Arc::new(InMemoryKeyCustody::new());
    let next = Arc::new(InMemoryNextSetCustody::new());
    let slot = NextSetCustodySlot::custom(SharedNextSet {
        inner: Arc::clone(&next),
        kind: PreRotationCustodyKind::PlatformCloudKeyStore,
    });
    let config = shared_config(&rec, &custody, vec![slot], 1, CustodyProfile::Desktop);
    let persistence = config.persistence.clone();
    let (identity, pending) = created(config).await?;
    let identifier = pending.identifier;
    let root = identity.scp_identity().identity_key;
    let (inception_unit, chain, inception) = signed_inception(&custody, &root, &pending).await?;
    let fixed = fixed_by(&inception)?;
    let standing = inception
        .key_state
        .ok_or("the inception carries no key state")?;

    // Sequence 1: a `KeyState` that installs a fresh `#active` and lists the
    // replaced one `Superseded`.
    let fresh_active = custody.generate_keypair(KeyType::CompositeSigning).await?;
    let active_key =
        CompositePublicKey::from_bytes(custody.public_key(&fresh_active).await?.as_bytes())?;
    let active_custody = KeyCustody::custody_type(custody.as_ref(), &fresh_active);
    let key_state = scp_kel::encode_preimage(&scp_kel::EventPreimage::key_state(
        scp_kel::KeyStateFields {
            identifier,
            sequence: 1,
            predecessor_digest: chain.head_digest(),
            root_group: root_signer(),
            key_state: rotated(
                standing,
                &active_key,
                active_custody.key_entry_custody_type(),
            ),
            seals: Vec::new(),
            installed_keys: vec![active_key],
        },
    ))?;
    let signed = key_state.signed_preimage();
    let change = change_at(&chain, &signed)?;
    let by_root = custody
        .sign_change(&root, &change, SignatureContext::Root)
        .await?;
    let key_state_unit = event_unit(&signed, &[by_root])?;
    let chain = chain
        .extend(&key_state_unit)
        .map_err(|(_, discarded)| format!("{discarded:?}"))?;

    // Sequence 2: a `CommitmentRollover` that reveals the member `create`
    // committed and commits a fresh key in the same custody.
    let device = read_device_record(&persistence, &identifier)
        .await?
        .ok_or("no device record")?;
    let member = held_member(&device, 0)?.handle;
    let fresh = next.generate().await?;
    let continuation = Continuation::FixesCommitment(FixedCommitment {
        commitments: vec![recommitted(
            fixed.commitments.first(),
            &next.reveal_public_key(&fresh).await?,
        )?],
        next_threshold: 1,
    });
    let revealed_keys = vec![next.reveal_public_key(&member).await?];
    let rollover = rollover_after(&chain, revealed_keys, continuation)?;
    let signed = rollover.signed_preimage();
    let change = change_at(&chain, &signed)?;
    let revealed = next
        .sign_change(&member, &change, SignatureContext::Recovery)
        .await?;
    assert_eq!(revealed.algorithm(), SigningAlgorithm::SlhDsaSha2_192s);
    let by_root = custody
        .sign_change(&root, &change, SignatureContext::Root)
        .await?;
    let rollover_unit = event_unit(&signed, &[revealed, by_root])?;

    let units = [
        inception_unit.as_slice(),
        key_state_unit.as_slice(),
        rollover_unit.as_slice(),
    ];
    let validated = accepted(&identifier, &units)?;
    assert_eq!(validated.identifier(), identifier);
    assert_eq!(validated.head_sequence(), 2);
    assert_eq!(validated.head_digest(), rollover.event_digest());
    assert_eq!(validated.digest_at(1), Some(key_state.event_digest()));
    Ok(())
}

// PQ-013 criterion 11: on `Headless`, over the testing key custody, the floor
// in the testing next-set custody and a paper member in the headless-backup
// custody at 2-of-2, `create`'s inception extends by a `CommitmentRollover`
// that both members reveal and sign (the paper member from a `Rotation`
// restore of its words) and the root co-signs, and `validate_entry` accepts
// the two units as one chain.
#[tokio::test]
async fn the_headless_backup_custody_signs_a_rollover_that_validates() -> TestResult {
    let rec = Arc::new(Rec::default());
    let custody = Arc::new(InMemoryKeyCustody::new());
    let floor = Arc::new(InMemoryNextSetCustody::new());
    let paper = paper_custody().await?;
    let words = Arc::new(Mutex::new(Vec::new()));
    let set = vec![
        NextSetCustodySlot::custom(SharedNextSet {
            inner: Arc::clone(&floor),
            kind: PreRotationCustodyKind::IndependentPrincipalBackend,
        }),
        NextSetCustodySlot::copyable(
            SharedNextSet {
                inner: Arc::clone(&paper),
                kind: PreRotationCustodyKind::PaperBackupBip39,
            },
            KeepingCeremony {
                words: Arc::clone(&words),
            },
        ),
    ];
    let config = shared_config(&rec, &custody, set, 2, CustodyProfile::Headless);
    let persistence = config.persistence.clone();
    let (identity, pending) = created(config).await?;
    let identifier = pending.identifier;
    let root = identity.scp_identity().identity_key;
    let (inception_unit, chain, inception) = signed_inception(&custody, &root, &pending).await?;
    let fixed = fixed_by(&inception)?;

    let device = read_device_record(&persistence, &identifier)
        .await?
        .ok_or("no device record")?;
    let (floor_member, paper_member) = (held_member(&device, 0)?, held_member(&device, 1)?);
    let kept = lock(&words)
        .first()
        .cloned()
        .ok_or("the ceremony kept no words")?;
    let restored = paper
        .restore(
            RestoreMaterial::Paper { words: kept },
            paper_member.commitment,
            RestorePurpose::Rotation,
        )
        .await?;
    let fresh_floor = floor.generate().await?;
    let fresh_paper = paper.generate().await?;
    // A headless key reveals its public key only once sealed (§9.7.4.1).
    let _sealed = paper
        .seal_backup(&fresh_paper, BackupRequest::Paper)
        .await?;
    let continuation = Continuation::FixesCommitment(FixedCommitment {
        commitments: vec![
            recommitted(
                fixed.commitments.first(),
                &floor.reveal_public_key(&fresh_floor).await?,
            )?,
            recommitted(
                fixed.commitments.get(1),
                &paper.reveal_public_key(&fresh_paper).await?,
            )?,
        ],
        next_threshold: 2,
    });
    let revealed_keys = vec![
        floor.reveal_public_key(&floor_member.handle).await?,
        paper.reveal_public_key(&paper_member.handle).await?,
    ];
    let rollover = rollover_after(&chain, revealed_keys, continuation)?;
    let signed = rollover.signed_preimage();
    let change = change_at(&chain, &signed)?;
    let by_floor = floor
        .sign_change(&floor_member.handle, &change, SignatureContext::Recovery)
        .await?;
    let by_paper = paper
        .sign_change(&restored, &change, SignatureContext::Recovery)
        .await?;
    let by_root = custody
        .sign_change(&root, &change, SignatureContext::Root)
        .await?;
    let rollover_unit = event_unit(&signed, &[by_floor, by_paper, by_root])?;

    let units = [inception_unit.as_slice(), rollover_unit.as_slice()];
    let validated = accepted(&identifier, &units)?;
    assert_eq!(validated.head_sequence(), 1);
    assert_eq!(validated.head_digest(), rollover.event_digest());
    Ok(())
}

// PQ-013 criterion: a key file holds no key-event key (§17.8), so creation
// over `FileKeyCustody` stops at `#0` with the custody's refusal.
#[tokio::test]
async fn creation_over_the_key_file_custody_is_refused() -> TestResult {
    let dir = TempDir::new("file-custody");
    std::fs::create_dir_all(&dir.0)?;
    let file = scp_platform::file::FileKeyCustody::open(
        &dir.0.join("keys.scp"),
        "a passphrase for the test key file",
        tokio::runtime::Handle::current(),
    )
    .await?;
    let rec = Arc::new(Rec::default());
    let mut config = desktop(&rec);
    config.custody = KeyCustodySlot::EncryptedFile(Arc::new(file));
    let error = Identity::create(config, one_root())
        .await
        .err()
        .ok_or("create succeeded over the key file")?
        .error;
    assert_eq!(error, IdentityError::CustodySigningFailed);
    Ok(())
}

// PQ-013 criterion: SQLite custody holds no key-event key until PQ-012
// lands its store, so creation over it stops at `#0` with its refusal.
#[tokio::test]
async fn creation_over_the_sqlite_custody_is_refused() -> TestResult {
    let dir = TempDir::new("sqlite-custody");
    let storage = SqliteStorage::new(
        &scp_sqlite_pools::ConnectionFence::new().map_err(|e| e.to_string())?,
        &dir.0,
        &[9; 32],
    )?;
    let sqlite = scp_platform::sqlite::SqliteKeyCustody::new(storage).await?;
    let rec = Arc::new(Rec::default());
    let mut config = desktop(&rec);
    config.custody = KeyCustodySlot::custom(sqlite);
    let error = Identity::create(config, one_root())
        .await
        .err()
        .ok_or("create succeeded over SQLite custody")?
        .error;
    assert_eq!(error, IdentityError::CustodySigningFailed);
    Ok(())
}

// Each plan refusal comes before any key.
#[tokio::test]
async fn plan_refusals_mint_no_key() -> TestResult {
    let raw = COMPOSITE;
    let cases = [
        (SignerPlan::ThisSdk, IdentityError::SignatureSetIncomplete),
        (plan(vec![]), IdentityError::SignatureSetIncomplete),
        (plan(vec![(1, raw)]), IdentityError::SignatureSetIncomplete),
        (
            SignerPlan::Groups {
                reveal: GroupSigners {
                    members: vec![(0, raw)],
                },
                installed_root: GroupSigners {
                    members: vec![(0, raw)],
                },
                standing_root: GroupSigners { members: vec![] },
            },
            IdentityError::SignatureSetIncomplete,
        ),
        (
            SignerPlan::Groups {
                reveal: GroupSigners { members: vec![] },
                installed_root: GroupSigners {
                    members: vec![(0, raw)],
                },
                standing_root: GroupSigners {
                    members: vec![(0, raw)],
                },
            },
            IdentityError::SignatureSetIncomplete,
        ),
        (
            plan(vec![(0, raw), (1, raw)]),
            IdentityError::ThresholdAdmitsDisjointQuorums,
        ),
        // A root group admits the composite alone (§9.7.4.2 definitions).
        (
            plan(vec![(0, SigningAlgorithm::SlhDsaSha2_192s)]),
            IdentityError::IllegalKeyEvent {
                stage: CheckStep::Header,
            },
        ),
    ];
    for (signers, expected) in cases {
        let rec = Arc::new(Rec::default());
        let error = Identity::create(desktop(&rec), signers.clone())
            .await
            .err()
            .ok_or("create succeeded")?
            .error;
        assert_eq!(error, expected, "{signers:?}");
        assert_eq!(rec.generate_calls(), 0, "{signers:?}");
    }
    assert_eq!(
        IdentityError::ThresholdAdmitsDisjointQuorums.code(),
        "SCP-IDENT-1115"
    );
    Ok(())
}

/// The profiles `create_fails_closed_without_independent_substrate` runs on:
/// each `CustodyProfile` variant, and a Browser origin on each side of the
/// relying-party suffix, which decides whether a passkey conforms there.
#[derive(Clone, Copy, Debug)]
enum ProfileCase {
    Headless,
    Desktop,
    Mobile,
    BrowserInsideRpSuffix,
    BrowserOutsideRpSuffix,
}

impl ProfileCase {
    const ALL: [Self; 5] = [
        Self::Headless,
        Self::Desktop,
        Self::Mobile,
        Self::BrowserInsideRpSuffix,
        Self::BrowserOutsideRpSuffix,
    ];

    fn profile(self) -> Result<CustodyProfile, scp_did::RpOriginError> {
        let browser = |effective_domain: &str| {
            Ok(CustodyProfile::Browser {
                origin: scp_did::RpOrigin::new(scp_did::RpOriginConfig {
                    effective_domain: effective_domain.to_owned(),
                    rp_id: "example.com".to_owned(),
                })?,
            })
        };
        match self {
            Self::Headless => Ok(CustodyProfile::Headless),
            Self::Desktop => Ok(CustodyProfile::Desktop),
            Self::Mobile => Ok(CustodyProfile::Mobile),
            Self::BrowserInsideRpSuffix => browser("login.example.com"),
            Self::BrowserOutsideRpSuffix => browser("evil.com"),
        }
    }
}

/// The code the shipped build's `create` refuses a next-set custody of
/// `kind` with on `case`, or `None` where the profile admits it. The rows
/// are the spec's, not the code's: the method-by-profile table and "The
/// headless floor in a set" of `09-security-model.md` §9.7.4.1 item 4, and
/// SCP-IDENT-1121 of `03-identity.md` §3.10.10. Every arm names its kinds,
/// so a kind added to the enum fails to compile here until it has rows.
fn refusal_of(case: ProfileCase, kind: PreRotationCustodyKind) -> Option<&'static str> {
    use PreRotationCustodyKind as Kind;
    use ProfileCase as Case;
    const NOT_OFFERED: Option<&str> = Some("SCP-IDENT-1121");
    const NO_FLOOR: Option<&str> = Some("SCP-IDENT-1100");
    match (case, kind) {
        // Admitted: the `Hsm` floor on Headless; off Headless, `Hsm` outside
        // a browser, `Passkey` where it conforms, and a caller-supplied
        // `Fido2Token` on every profile.
        (Case::Headless, Kind::IndependentPrincipalBackend)
        | (
            Case::Desktop | Case::Mobile,
            Kind::IndependentPrincipalBackend
            | Kind::PlatformCloudKeyStore
            | Kind::HardwareSecurityKey,
        )
        | (Case::BrowserInsideRpSuffix, Kind::PlatformCloudKeyStore | Kind::HardwareSecurityKey)
        | (Case::BrowserOutsideRpSuffix, Kind::HardwareSecurityKey) => None,
        // On Headless the methods offered there only beside the floor leave
        // a one-member set with no `Hsm` member.
        (
            Case::Headless,
            Kind::HardwareSecurityKey
            | Kind::EncryptedOfflineBackup
            | Kind::ShamirSecretSharing
            | Kind::PaperBackupBip39,
        ) => NO_FLOOR,
        // Not offered on the profile while another method is admitted there:
        // `Software` conforms nowhere, two kinds declare no method, the
        // copyable methods conform only on Headless, `Passkey` not on Headless
        // nor outside the relying-party suffix, and `Hsm` not in a browser.
        (
            _,
            Kind::InMemory
            | Kind::SecondaryDeviceEnclave
            | Kind::Callback
            | Kind::EncryptedOfflineBackup
            | Kind::ShamirSecretSharing
            | Kind::PaperBackupBip39
            | Kind::PlatformCloudKeyStore
            | Kind::IndependentPrincipalBackend,
        ) => NOT_OFFERED,
    }
}

// The shipped build fails closed (SCP-311 criteria 2 and 3; CI's
// "scp-identity create paths fail closed" step runs this test without
// `testing`). On every profile, `create` refuses each next-set custody whose
// method has no independent residence there with the code `refusal_of`
// gives, before either custody is called and before any record is written,
// and admits every other kind. On Headless exactly one kind, the floor, is
// admitted.
#[tokio::test]
async fn create_fails_closed_without_independent_substrate() -> TestResult {
    for case in ProfileCase::ALL {
        let profile = case.profile()?;
        let mut admitted = 0;
        for &kind in PreRotationCustodyKind::ALL {
            let rec = Arc::new(Rec::default());
            let config = config_over(&rec, kind, profile.clone(), store());
            let persistence = config.persistence.clone();
            let Some(code) = refusal_of(case, kind) else {
                created(config)
                    .await
                    .map_err(|error| format!("{case:?} {kind:?}: {error}"))?;
                admitted += 1;
                continue;
            };
            let error = Identity::create(config, one_root())
                .await
                .err()
                .ok_or_else(|| format!("{case:?} {kind:?}: create succeeded"))?
                .error;
            assert_eq!(error.code(), code, "{case:?} {kind:?}: {error:?}");
            assert!(
                rec.calls().is_empty(),
                "{case:?} {kind:?}: {:?}",
                rec.calls()
            );
            assert!(records(&persistence).await?.is_empty(), "{case:?} {kind:?}");
        }
        if matches!(case, ProfileCase::Headless) {
            assert_eq!(admitted, 1, "exactly one kind is the floor");
        }
    }
    Ok(())
}

// SCP-311 criterion 2: a caller-supplied custody declaring the floor kind is
// admitted on Headless, and `create` runs through the probe and the reveal
// of every member (03-identity.md §3.10.10) to the device record.
#[tokio::test]
async fn create_on_headless_admits_the_floor_kind() -> TestResult {
    let rec = Arc::new(Rec::default());
    let config = config_over(
        &rec,
        PreRotationCustodyKind::IndependentPrincipalBackend,
        CustodyProfile::Headless,
        store(),
    );
    let persistence = config.persistence.clone();
    let (identity, _) = created(config).await?;
    assert_eq!(
        rec.calls(),
        [
            "generate",
            "reveal_public_key",
            "sign_probe",
            "reveal_public_key",
            "generate_key_event_keypair",
            "generate_keypair",
        ]
    );
    let device = read_device_record(&persistence, identity.identifier())
        .await?
        .ok_or("no device record")?;
    assert_eq!(device.next.len(), 1);
    Ok(())
}

// SCP-311 criterion 2: the commitment entry of a Headless floor carries
// custody byte 0x03, `Hsm` (`09-security-model.md` §9.7.4.2 definitions).
#[tokio::test]
async fn headless_floor_commitment_entry_carries_hsm_byte() -> TestResult {
    let rec = Arc::new(Rec::default());
    let config = config_over(
        &rec,
        PreRotationCustodyKind::IndependentPrincipalBackend,
        CustodyProfile::Headless,
        store(),
    );
    let (_, pending) = created(config).await?;
    let fields = pending
        .preimage
        .strip_prefix(SEPARATOR)
        .ok_or("no separator")?;
    let decoded = decode_preimage(fields)?;
    let Some(Continuation::FixesCommitment(fixed)) = &decoded.preimage().continuation else {
        return Err("the inception fixes no commitment".into());
    };
    assert_eq!(fixed.commitments.len(), 1);
    assert_eq!(fixed.commitments[0].custody_type.to_byte(), 0x03);
    assert_eq!(fixed.next_threshold, 1);
    Ok(())
}

// Each refusal of the headless floor rule maps to the code the spec names
// for it (`09-security-model.md` §9.7.4.1 item 4, "The headless floor in a
// set"); the threshold refusal is the quorum shape `create` checks as
// content.
#[test]
fn headless_refusals_map_to_their_codes() {
    use scp_did::HeadlessNextSetError as Refusal;
    for (refusal, code) in [
        (
            Refusal::NotOffered {
                custody: CustodyType::Passkey,
            },
            "SCP-IDENT-1121",
        ),
        (Refusal::NoFloorMember, "SCP-IDENT-1100"),
        (
            Refusal::NonFloorMembersMeetThreshold {
                non_floor: 2,
                next_threshold: 2,
            },
            "SCP-IDENT-1100",
        ),
        (
            Refusal::QuorumsCanBeDisjoint {
                next_threshold: 1,
                member_count: 2,
            },
            "SCP-IDENT-1115",
        ),
    ] {
        assert_eq!(headless_refusal(refusal).code(), code, "{refusal:?}");
    }
    assert_eq!(
        headless_refusal(Refusal::ThresholdOutOfRange {
            next_threshold: 0,
            member_count: 1,
        }),
        IdentityError::IllegalKeyEvent {
            stage: CheckStep::Content
        }
    );
}

// Q-A1: a method the profile does not admit, where another method is
// offered there, gives 1121 before any key.
#[tokio::test]
async fn a_method_not_offered_where_another_is_gives_1121() -> TestResult {
    for kind in [
        PreRotationCustodyKind::InMemory,
        PreRotationCustodyKind::Callback,
        PreRotationCustodyKind::SecondaryDeviceEnclave,
        PreRotationCustodyKind::PaperBackupBip39,
    ] {
        let rec = Arc::new(Rec::default());
        let config = config_over(&rec, kind, CustodyProfile::Desktop, store());
        let error = Identity::create(config, one_root())
            .await
            .err()
            .ok_or("create succeeded")?
            .error;
        assert_eq!(error, IdentityError::MethodNotOfferedOnProfile, "{kind:?}");
        assert_eq!(error.code(), "SCP-IDENT-1121");
        assert_eq!(rec.generate_calls(), 0, "{kind:?}");
    }
    Ok(())
}

/// The next-set check over one member of `kind` at threshold 1 on
/// `profile`, giving the member's declared method.
fn offer_of(
    kind: PreRotationCustodyKind,
    profile: &CustodyProfile,
) -> Result<CustodyType, IdentityError> {
    let slot = member(&Arc::new(Rec::default()), kind);
    let members = super::check_offer(&[slot], 1, profile)?;
    Ok(members[0])
}

// The offer check reads the profile: Passkey on Headless is never the floor.
#[test]
fn the_offer_check_follows_the_profile() {
    let passkey = PreRotationCustodyKind::PlatformCloudKeyStore;
    assert_eq!(
        offer_of(passkey, &CustodyProfile::Desktop),
        Ok(CustodyType::Passkey)
    );
    assert_eq!(
        offer_of(passkey, &CustodyProfile::Mobile),
        Ok(CustodyType::Passkey)
    );
    assert_eq!(
        offer_of(passkey, &CustodyProfile::Headless),
        Err(IdentityError::MethodNotOfferedOnProfile)
    );
    // On Headless the floor kind is admitted and declares `Hsm`, whatever
    // this build ships, because the caller supplied the custody.
    assert_eq!(
        offer_of(
            PreRotationCustodyKind::IndependentPrincipalBackend,
            &CustodyProfile::Headless
        ),
        Ok(CustodyType::Hsm)
    );
    // A conforming hardware token is admitted while this build ships none,
    // because the caller supplied the custody.
    assert_eq!(
        offer_of(
            PreRotationCustodyKind::HardwareSecurityKey,
            &CustodyProfile::Desktop
        ),
        Ok(CustodyType::Fido2Token)
    );
}

// Off Headless, a refused method gives 1121 where the profile admits
// another method, shipped or caller-supplied (`03-identity.md` §3.10.10,
// SCP-IDENT-1121). A Browser origin outside the relying-party suffix offers
// no passkey, and still admits a FIDO2 token the caller supplies, so the
// code is 1121 there too.
#[test]
fn off_headless_the_refusal_reads_what_the_profile_offers() -> TestResult {
    let browser = |effective_domain: &str| -> Result<CustodyProfile, scp_did::RpOriginError> {
        Ok(CustodyProfile::Browser {
            origin: scp_did::RpOrigin::new(scp_did::RpOriginConfig {
                effective_domain: effective_domain.to_owned(),
                rp_id: "example.com".to_owned(),
            })?,
        })
    };
    let software = PreRotationCustodyKind::InMemory;
    assert_eq!(
        offer_of(software, &browser("login.example.com")?),
        Err(IdentityError::MethodNotOfferedOnProfile)
    );
    let outside = browser("evil.com")?;
    assert_eq!(
        offer_of(PreRotationCustodyKind::HardwareSecurityKey, &outside),
        Ok(CustodyType::Fido2Token)
    );
    assert_eq!(
        offer_of(software, &outside),
        Err(IdentityError::MethodNotOfferedOnProfile)
    );
    Ok(())
}

// Off Headless, the refusal code reads the admission table: 1121 where it
// admits another method, 1100 where it admits none (`03-identity.md`
// §3.10.10). This build's table admits a caller-supplied FIDO2 token on
// every profile, so the 1100 answer is reached through tables passed as
// data.
#[test]
fn off_headless_a_table_that_admits_nothing_gives_1100() {
    let software = PreRotationCustodyKind::InMemory;
    for profile in [CustodyProfile::Desktop, CustodyProfile::Mobile] {
        assert_eq!(
            check_offer_off_headless(software, &profile, |_, _| false),
            Err(IdentityError::NoIndependentSubstrate),
            "{profile}"
        );
        assert_eq!(
            check_offer_off_headless(software, &profile, |custody, _| {
                custody == CustodyType::Passkey
            }),
            Err(IdentityError::MethodNotOfferedOnProfile),
            "{profile}"
        );
        assert_eq!(
            check_offer_off_headless(software, &profile, |custody, _| {
                custody == CustodyType::Software
            }),
            Ok(CustodyType::Software),
            "{profile}"
        );
        // A kind that declares no method is refused under every table.
        assert_eq!(
            check_offer_off_headless(PreRotationCustodyKind::Callback, &profile, |_, _| true),
            Err(IdentityError::MethodNotOfferedOnProfile),
            "{profile}"
        );
    }
}

// AC7.
#[tokio::test]
async fn scp_identity_holds_handles_and_the_commitment_list() -> TestResult {
    let rec = Arc::new(Rec::default());
    let (identity, _) = created(desktop(&rec)).await?;
    let ScpIdentity {
        identity_key,
        active_signing_key,
        pre_rotation_commitment,
        identifier,
    } = identity.scp_identity().clone();
    let pre_rotation_commitment: FixedCommitment = pre_rotation_commitment;
    assert_ne!(identity_key, active_signing_key);
    assert_eq!(pre_rotation_commitment.commitments.len(), 1);
    assert_eq!(identifier, *identity.identifier());
    Ok(())
}

// AC15.
#[tokio::test]
async fn a_probe_signed_by_another_key_gives_1111() -> TestResult {
    let rec = Arc::new(Rec::default());
    rec.probe_with_other_key.store(true, Ordering::SeqCst);
    let config = desktop(&rec);
    let store = config.persistence.clone();
    let error = Identity::create(config, one_root())
        .await
        .err()
        .ok_or("create succeeded")?
        .error;
    assert_eq!(error, IdentityError::CustodySigningFailed);
    assert_eq!(rec.count("generate_key_event_keypair"), 0);
    assert_eq!(rec.count("generate_keypair"), 0);
    assert_eq!(rec.live_next(), 0, "the member is destroyed");
    assert_eq!(records(&store).await?, [] as [String; 0]);
    Ok(())
}

// AC16.
#[tokio::test]
async fn create_persists_kept_composition_before_returning() -> TestResult {
    let rec = Arc::new(Rec::default());
    let config = desktop(&rec);
    let store = config.persistence.clone();
    let (identity, pending) = created(config).await?;
    let record = read_device_record(&store, identity.identifier())
        .await?
        .ok_or("no device record")?;
    let keys = identity.scp_identity();
    assert_eq!(record.root, [(0, keys.identity_key)]);
    assert_eq!(record.active, Some(keys.active_signing_key));
    let handles: Vec<NextSetKeyHandle> = record.next.iter().map(|entry| entry.handle).collect();
    assert_eq!(handles, lock(&rec.next).clone());
    let key = (*lock(&rec.revealed)).ok_or("no key revealed")?;
    assert_eq!(record.next[0].member, 0);
    assert_eq!(record.next[0].commitment, prerotation_commitment(&key));
    assert_eq!(
        record.kept,
        [EventRef {
            identifier: pending.identifier,
            sequence: 0,
            event_digest: pending.event_digest,
        }]
    );
    assert_eq!(record.pending, [] as [EventRef; 0]);
    Ok(())
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_nanos());
        Self(std::env::temp_dir().join(format!(
            "scp-identity-{name}-{}-{nanos}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::SeqCst)
        )))
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _removed = std::fs::remove_dir_all(&self.0);
    }
}

fn sqlite(dir: &TempDir) -> Result<Arc<EncryptingAdapter<SqliteStorage>>, PlatformError> {
    Ok(Arc::new(EncryptingAdapter::new(
        SqliteStorage::new(
            &scp_sqlite_pools::ConnectionFence::new()
                .map_err(|e| PlatformError::StorageError(e.to_string()))?,
            &dir.0,
            &[9; 32],
        )?,
        Zeroizing::new([4; 32]),
    )))
}

// AC16.
#[tokio::test]
async fn device_record_written_by_create_is_read_by_a_second_writer() -> TestResult {
    let dir = TempDir::new("two-writer");
    let rec = Arc::new(Rec::default());
    let a = config_over(
        &rec,
        PreRotationCustodyKind::PlatformCloudKeyStore,
        CustodyProfile::Desktop,
        sqlite(&dir)?,
    );
    let custody = a.custody.clone();
    let next_set = a.next_set.clone();
    let record_lock = a.record_lock.clone();
    let Created {
        identity, outcome, ..
    } = Identity::create(a, one_root()).await?;
    let pending = pending_of(outcome);
    drop(identity);

    let b = IdentityConfig {
        custody: custody.clone(),
        next_set: next_set.clone(),
        next_threshold: 1,
        persistence: sqlite(&dir)?,
        profile: CustodyProfile::Desktop,
        record_lock,
    };
    Identity::abandon_pending(&b, &pending).await?;
    assert_eq!(rec.live(), 0);
    drop(b);

    let c = sqlite(&dir)?;
    assert!(read_device_record(&c, &pending.identifier).await?.is_none());
    assert_eq!(records(&c).await?, [] as [String; 0]);
    Ok(())
}

// AC17.
#[tokio::test]
async fn abandon_pending_destroys_every_key_then_refuses() -> TestResult {
    let rec = Arc::new(Rec::default());
    let config = desktop(&rec);
    let (_identity, pending) = created(config.clone()).await?;
    assert_eq!(rec.live(), 3);
    Identity::abandon_pending(&config, &pending).await?;
    assert_eq!(rec.count("destroy"), 1);
    assert_eq!(rec.count("destroy_key"), 2);
    assert_eq!(rec.live(), 0);
    assert_eq!(records(&config.persistence).await?, [] as [String; 0]);
    let again = Identity::abandon_pending(&config, &pending)
        .await
        .err()
        .ok_or("second abandon succeeded")?;
    assert_eq!(
        again,
        IdentityError::NoPendingSignature {
            event_digest: pending.event_digest
        }
    );
    assert_eq!(again.code(), "SCP-IDENT-1120");
    Ok(())
}

// AC17.
#[tokio::test]
async fn a_failed_destroy_keeps_the_record() -> TestResult {
    let rec = Arc::new(Rec::default());
    let config = desktop(&rec);
    let (identity, pending) = created(config.clone()).await?;
    rec.fail_key_destroy.store(true, Ordering::SeqCst);
    let error = Identity::abandon_pending(&config, &pending)
        .await
        .err()
        .ok_or("abandon succeeded")?;
    assert_eq!(error, IdentityError::CustodySigningFailed);
    let record = read_device_record(&config.persistence, identity.identifier())
        .await?
        .ok_or("the record is gone")?;
    assert_eq!(record.kept.len(), 1);
    rec.fail_key_destroy.store(false, Ordering::SeqCst);
    Identity::abandon_pending(&config, &pending).await?;
    assert_eq!(rec.live(), 0);
    Ok(())
}

// AC17.
#[tokio::test]
async fn an_unknown_digest_gives_1120() -> TestResult {
    let rec = Arc::new(Rec::default());
    let config = desktop(&rec);
    let (_identity, pending) = created(config.clone()).await?;
    let mut unknown = pending.clone();
    unknown.event_digest[0] ^= 0x01;
    let error = Identity::abandon_pending(&config, &unknown)
        .await
        .err()
        .ok_or("abandon succeeded")?;
    assert_eq!(
        error,
        IdentityError::NoPendingSignature {
            event_digest: unknown.event_digest
        }
    );
    assert_eq!(rec.count("destroy") + rec.count("destroy_key"), 0);
    assert_eq!(rec.live(), 3);
    let mut other = pending;
    other.identifier = Identifier::from_bytes([5; 32]);
    assert!(matches!(
        Identity::abandon_pending(&config, &other).await,
        Err(IdentityError::NoPendingSignature { .. })
    ));
    Ok(())
}

// AC18: a caller that drops `create` while the next-set member is being
// generated leaves no key and no record.
#[tokio::test]
async fn dropping_create_during_generate_destroys_every_key() -> TestResult {
    let rec = Arc::new(Rec::default());
    rec.hold_generate.store(true, Ordering::SeqCst);
    let config = desktop(&rec);
    let store = config.persistence.clone();
    let mut create = Box::pin(Identity::create(config, one_root()));
    tokio::select! {
        biased;
        () = rec.generated.notified() => {}
        _ = &mut create => return Err("create finished before generate returned".into()),
    }
    drop(create);
    rec.release.notify_one();
    eventually("the composition to be abandoned", || {
        rec.count("destroy_key") == 2 && rec.live() == 0
    })
    .await?;
    records_reach(&store, 0).await?;
    assert_eq!(rec.count("destroy"), 1);
    Ok(())
}

// AC18 (call A): a result the task sent but nobody took is abandoned too.
#[tokio::test]
async fn dropping_create_after_the_send_destroys_every_key() -> TestResult {
    let rec = Arc::new(Rec::default());
    rec.hold_generate.store(true, Ordering::SeqCst);
    let config = desktop(&rec);
    let store = config.persistence.clone();
    let mut create = Box::pin(Identity::create(config, one_root()));
    tokio::select! {
        biased;
        () = rec.generated.notified() => {}
        _ = &mut create => return Err("create finished before generate returned".into()),
    }
    rec.release.notify_one();
    // The in-memory store never yields, so once the device record alone
    // remains the task has run past its last await and sent its result into
    // the join handle.
    device_record_alone(&store).await?;
    assert_eq!(rec.live(), 3);
    drop(create);
    eventually("the composition to be abandoned", || rec.live() == 0).await?;
    records_reach(&store, 0).await?;
    assert_eq!(rec.count("destroy"), 1);
    assert_eq!(rec.count("destroy_key"), 2);
    Ok(())
}

// AC17: a `PendingSignatureRecord`, or a `KeptComposition` past the
// inception, is removed from the record and destroys no key.
#[tokio::test]
async fn abandoning_a_signed_or_later_event_rewrites_the_record() -> TestResult {
    let rec = Arc::new(Rec::default());
    let config = desktop(&rec);
    let (identity, inception) = created(config.clone()).await?;
    let id = *identity.identifier();
    let signed = EventRef {
        identifier: id,
        sequence: 1,
        event_digest: [0x51; 32],
    };
    let later = EventRef {
        identifier: id,
        sequence: 2,
        event_digest: [0x52; 32],
    };
    let mut record = read_device_record(&config.persistence, &id)
        .await?
        .ok_or("no device record")?;
    record.pending.push(signed);
    record.kept.push(later);
    write_device_record(&config.persistence, &id, &record).await?;

    for target in [signed, later] {
        let event = PendingEvent {
            identifier: id,
            preimage: vec![],
            event_digest: target.event_digest,
            chain: vec![],
        };
        Identity::abandon_pending(&config, &event).await?;
    }
    let left = read_device_record(&config.persistence, &id)
        .await?
        .ok_or("the record is gone")?;
    assert_eq!(left.pending, [] as [EventRef; 0]);
    assert_eq!(left.kept.len(), 1);
    assert_eq!(left.kept[0].event_digest, inception.event_digest);
    assert_eq!(rec.count("destroy") + rec.count("destroy_key"), 0);
    assert_eq!(rec.live(), 3);
    Ok(())
}

// AC17: a device that signed its own inception holds a
// `PendingSignatureRecord` for it; abandoning the inception then removes
// both entries and destroys no key, because the released signature can
// complete the event (`17-persistence-and-storage.md` §17.3).
#[tokio::test]
async fn abandoning_a_signed_inception_destroys_no_key() -> TestResult {
    let rec = Arc::new(Rec::default());
    let config = desktop(&rec);
    let (identity, inception) = created(config.clone()).await?;
    let id = *identity.identifier();
    let mut record = read_device_record(&config.persistence, &id)
        .await?
        .ok_or("no device record")?;
    record.pending.push(EventRef {
        identifier: id,
        sequence: 0,
        event_digest: inception.event_digest,
    });
    write_device_record(&config.persistence, &id, &record).await?;

    Identity::abandon_pending(&config, &inception).await?;
    assert_eq!(rec.count("destroy") + rec.count("destroy_key"), 0);
    assert_eq!(rec.live(), 3);
    let left = read_device_record(&config.persistence, &id)
        .await?
        .ok_or("the record naming the keys is gone")?;
    assert!(left.kept.is_empty() && left.pending.is_empty());
    assert_eq!(left.next, record.next);
    assert_eq!(left.root, record.root);
    assert_eq!(left.active, record.active);
    assert!(matches!(
        Identity::abandon_pending(&config, &inception).await,
        Err(IdentityError::NoPendingSignature { .. })
    ));
    assert_eq!(rec.live(), 3);
    Ok(())
}

// The offer check runs before the plan check: Headless with `ThisSdk`
// and a method offered there only beside the floor gives 1100, not the
// plan's refusal.
#[tokio::test]
async fn the_offer_check_runs_before_the_plan_check() -> TestResult {
    let rec = Arc::new(Rec::default());
    let config = config_over(
        &rec,
        PreRotationCustodyKind::EncryptedOfflineBackup,
        CustodyProfile::Headless,
        store(),
    );
    let error = Identity::create(config, SignerPlan::ThisSdk)
        .await
        .err()
        .ok_or("create succeeded")?;
    assert_eq!(error.error, IdentityError::NoIndependentSubstrate);
    assert_eq!(error.cleanup, None);
    assert_eq!(rec.generate_calls(), 0);
    Ok(())
}

/// A store that yields on every call, so tasks interleave between a read and
/// a write, and fails the put whose ordinal `fail_put` names, once.
#[derive(Clone)]
struct FaultStore {
    inner: Arc<InMemoryStorage>,
    puts: Arc<AtomicUsize>,
    fail_put: Arc<AtomicUsize>,
    /// The raw creation-record entries the store held when a device record
    /// was put.
    creation_at_device_put: Arc<Mutex<Vec<RawEntry>>>,
}

/// One stored key and its raw value.
type RawEntry = (String, Vec<u8>);

impl Storage for FaultStore {
    async fn store(&self, key: &str, data: &[u8]) -> Result<(), PlatformError> {
        let put = self.puts.fetch_add(1, Ordering::SeqCst) + 1;
        tokio::task::yield_now().await;
        if put == self.fail_put.load(Ordering::SeqCst) {
            return Err(PlatformError::StorageError("injected".to_owned()));
        }
        if key.ends_with(DEVICE_RECORD_SUFFIX) {
            let mut held = Vec::new();
            for creation in self.inner.list_keys(CREATION_PREFIX).await? {
                if let Some(bytes) = self.inner.retrieve(&creation).await? {
                    held.push((creation, bytes));
                }
            }
            *lock(&self.creation_at_device_put) = held;
        }
        self.inner.store(key, data).await
    }

    async fn retrieve(&self, key: &str) -> Result<Option<Vec<u8>>, PlatformError> {
        tokio::task::yield_now().await;
        self.inner.retrieve(key).await
    }

    async fn delete(&self, key: &str) -> Result<(), PlatformError> {
        tokio::task::yield_now().await;
        self.inner.delete(key).await
    }

    async fn list_keys(&self, prefix: &str) -> Result<Vec<String>, PlatformError> {
        self.inner.list_keys(prefix).await
    }

    async fn delete_prefix(&self, prefix: &str) -> Result<u64, PlatformError> {
        self.inner.delete_prefix(prefix).await
    }

    async fn exists(&self, key: &str) -> Result<bool, PlatformError> {
        self.inner.exists(key).await
    }
}

type FaultStored = Arc<EncryptingAdapter<FaultStore>>;

fn fault_store() -> (FaultStore, FaultStored) {
    let faults = FaultStore {
        inner: Arc::new(InMemoryStorage::new()),
        puts: Arc::new(AtomicUsize::new(0)),
        fail_put: Arc::new(AtomicUsize::new(0)),
        creation_at_device_put: Arc::new(Mutex::new(Vec::new())),
    };
    let store = Arc::new(EncryptingAdapter::new(
        faults.clone(),
        Zeroizing::new([3; 32]),
    ));
    (faults, store)
}

fn desktop_over<S: scp_platform::EncryptedStorage + Clone>(
    rec: &Arc<Rec>,
    persistence: S,
) -> IdentityConfig<S> {
    config_over(
        rec,
        PreRotationCustodyKind::PlatformCloudKeyStore,
        CustodyProfile::Desktop,
        persistence,
    )
}

// AC19: the creation record exists before the first key, and `unfinished`
// lists it while the composition runs.
#[tokio::test]
async fn the_creation_record_precedes_the_first_key() -> TestResult {
    let rec = Arc::new(Rec::default());
    rec.hold_generate.store(true, Ordering::SeqCst);
    let config = desktop(&rec);
    let store = config.persistence.clone();
    let task = tokio::spawn(Identity::create(config.clone(), one_root()));
    rec.generated.notified().await;
    let listed = Identity::unfinished(&config).await?;
    assert_eq!(listed.len(), 1, "{listed:?}");
    assert!(matches!(listed[0], Unfinished::Creation(_)), "{listed:?}");
    assert_eq!(records(&store).await?.len(), 1);
    rec.release.notify_one();
    let Created { identity, .. } = task.await??;
    // The device record supersedes the creation record.
    assert_eq!(records(&store).await?.len(), 1);
    assert_eq!(
        Identity::unfinished(&config).await?,
        [Unfinished::Composition(KeptComposition {
            identifier: *identity.identifier(),
            sequence: 0,
            event_digest: read_device_record(&store, identity.identifier())
                .await?
                .ok_or("no device record")?
                .kept[0]
                .event_digest,
        })]
    );
    Ok(())
}

// AC19: a put that fails at any step leaves no key and no record.
#[tokio::test]
async fn a_failed_put_at_each_step_leaves_no_key_and_no_record() -> TestResult {
    // A clean create puts the empty creation record, one rewrite per key,
    // the rewrite naming the identifier, and the device record.
    let rec = Arc::new(Rec::default());
    let (faults, store) = fault_store();
    created(desktop_over(&rec, store)).await?;
    assert_eq!(faults.puts.load(Ordering::SeqCst), 6);

    for put in 1..=6 {
        let rec = Arc::new(Rec::default());
        let (faults, store) = fault_store();
        faults.fail_put.store(put, Ordering::SeqCst);
        let error = Identity::create(desktop_over(&rec, store.clone()), one_root())
            .await
            .err()
            .ok_or("create succeeded")?;
        assert_eq!(error.error, IdentityError::PersistFailed, "put {put}");
        assert_eq!(error.cleanup, None, "put {put}");
        assert_eq!(rec.live(), 0, "put {put}");
        assert!(records(&store).await?.is_empty(), "put {put}");
    }
    Ok(())
}

// AC19: `abandon_unfinished` on a creation still running makes it clean up
// after itself.
#[tokio::test]
async fn abandoning_a_running_creation_stops_it() -> TestResult {
    let rec = Arc::new(Rec::default());
    rec.hold_generate.store(true, Ordering::SeqCst);
    let config = desktop(&rec);
    let store = config.persistence.clone();
    let task = tokio::spawn(Identity::create(config.clone(), one_root()));
    rec.generated.notified().await;
    let listed = Identity::unfinished(&config).await?;
    let [creation] = listed.as_slice() else {
        return Err(format!("{listed:?}").into());
    };
    Identity::abandon_unfinished(&config, creation).await?;
    rec.release.notify_one();
    let error = task.await?.err().ok_or("create succeeded")?;
    assert_eq!(error.error, IdentityError::PersistFailed);
    assert_eq!(error.cleanup, None);
    assert_eq!(rec.live(), 0);
    assert_eq!(records(&store).await?, [] as [String; 0]);
    let again = Identity::abandon_unfinished(&config, creation)
        .await
        .err()
        .ok_or("a second abandon succeeded")?;
    assert_eq!(again, IdentityError::NoUnfinishedCreation);
    assert_eq!(again.code(), "SCP-IDENT-1122");
    Ok(())
}

// AC19: a cleanup that fails to destroy keys reports every one, the creation
// record names them, and `abandon_unfinished` destroys them.
#[tokio::test]
async fn a_failed_cleanup_is_listed_and_abandoned() -> TestResult {
    let rec = Arc::new(Rec::default());
    rec.fail_active_generate.store(true, Ordering::SeqCst);
    rec.fail_next_destroy.store(true, Ordering::SeqCst);
    rec.fail_key_destroy.store(true, Ordering::SeqCst);
    let config = desktop(&rec);
    let error = Identity::create(config.clone(), one_root())
        .await
        .err()
        .ok_or("create succeeded")?;
    assert_eq!(error.error, IdentityError::CustodySigningFailed);
    let Some(CleanupFailure::Incomplete {
        creation,
        undestroyed,
    }) = error.cleanup.map(|cleanup| *cleanup)
    else {
        return Err("the cleanup reported no incomplete cleanup".into());
    };
    let next = *lock(&rec.next).first().ok_or("no next-set member")?;
    let root = *lock(&rec.keys).first().ok_or("no #0")?;
    assert_eq!(
        undestroyed,
        [
            UndestroyedKey::NextSetMember {
                member: 0,
                handle: next,
            },
            UndestroyedKey::Key(root)
        ]
    );
    let creation = Unfinished::Creation(creation);
    assert_eq!(Identity::unfinished(&config).await?, [creation]);

    rec.fail_next_destroy.store(false, Ordering::SeqCst);
    let partial = Identity::abandon_unfinished(&config, &creation)
        .await
        .err()
        .ok_or("abandon succeeded")?;
    assert_eq!(partial, IdentityError::CustodySigningFailed);
    assert_eq!(rec.live_next(), 0, "every handle is attempted");
    assert_eq!(Identity::unfinished(&config).await?, [creation]);

    rec.fail_key_destroy.store(false, Ordering::SeqCst);
    Identity::abandon_unfinished(&config, &creation).await?;
    assert_eq!(rec.live(), 0);
    assert_eq!(records(&config.persistence).await?, [] as [String; 0]);
    assert_eq!(Identity::unfinished(&config).await?, [] as [Unfinished; 0]);
    Ok(())
}

/// Polls `F` with `handle` entered, so every task `F` spawns lands on that
/// runtime while the test's own runtime drives `F`.
struct SpawnOn<F> {
    handle: tokio::runtime::Handle,
    future: std::pin::Pin<Box<F>>,
}

impl<F: Future> Future for SpawnOn<F> {
    type Output = F::Output;

    fn poll(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<F::Output> {
        let _entered = self.handle.clone().enter();
        self.future.as_mut().poll(cx)
    }
}

// AC19: a runtime that shuts down mid-create cancels the task before any
// cleanup runs. `create` then reports every minted key as possibly live,
// never an empty list, and `unfinished` lists the creation that names them.
#[tokio::test]
async fn a_cancelled_create_reports_every_minted_key() -> TestResult {
    let rec = Arc::new(Rec::default());
    rec.hold_active_generate.store(true, Ordering::SeqCst);
    let config = desktop(&rec);
    // `create` spawns its composition onto `doomed`, which shuts down while
    // `#active`'s generation is held, so the composition is cancelled.
    let doomed = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()?;
    let mut create = SpawnOn {
        handle: doomed.handle().clone(),
        future: Box::pin(Identity::create(config.clone(), one_root())),
    };
    tokio::select! {
        biased;
        () = rec.active_held.notified() => {}
        _ = &mut create => return Err("create finished before #active".into()),
    }
    doomed.shutdown_background();

    let error = create.await.err().ok_or("create succeeded")?;
    assert_eq!(error.error, IdentityError::PersistFailed);
    let Some(CleanupFailure::NotAttempted {
        creation,
        composition,
        minted,
    }) = error.cleanup.map(|cleanup| *cleanup)
    else {
        return Err("the cancelled create did not report NotAttempted".into());
    };
    let next = *lock(&rec.next).first().ok_or("no next-set member")?;
    let root = *lock(&rec.keys).first().ok_or("no #0")?;
    assert_eq!(composition, None);
    assert_eq!(
        minted,
        [
            UndestroyedKey::NextSetMember {
                member: 0,
                handle: next,
            },
            UndestroyedKey::Key(root)
        ]
    );
    assert_eq!(rec.live(), 2);
    let listed = Unfinished::Creation(creation);
    assert_eq!(Identity::unfinished(&config).await?, [listed]);
    Identity::abandon_unfinished(&config, &listed).await?;
    assert_eq!(rec.live(), 0);
    assert_eq!(records(&config.persistence).await?, [] as [String; 0]);
    Ok(())
}

// AC19: a composition whose abandon failed is listed, and
// `abandon_unfinished` finishes it.
#[tokio::test]
async fn a_kept_composition_is_listed_and_abandoned() -> TestResult {
    let rec = Arc::new(Rec::default());
    let config = desktop(&rec);
    let (identity, pending) = created(config.clone()).await?;
    rec.fail_key_destroy.store(true, Ordering::SeqCst);
    assert!(Identity::abandon_pending(&config, &pending).await.is_err());
    let kept = Unfinished::Composition(KeptComposition {
        identifier: *identity.identifier(),
        sequence: 0,
        event_digest: pending.event_digest,
    });
    assert_eq!(Identity::unfinished(&config).await?, [kept]);
    rec.fail_key_destroy.store(false, Ordering::SeqCst);
    Identity::abandon_unfinished(&config, &kept).await?;
    assert_eq!(rec.live(), 0);
    assert_eq!(records(&config.persistence).await?, [] as [String; 0]);
    Ok(())
}

// A panic in the composition destroys every minted key, then resumes.
#[tokio::test]
async fn a_panic_in_the_composition_destroys_every_key() -> TestResult {
    let rec = Arc::new(Rec::default());
    rec.panic_active_generate.store(true, Ordering::SeqCst);
    let config = desktop(&rec);
    let store = config.persistence.clone();
    let join = tokio::spawn(Identity::create(config, one_root()))
        .await
        .err()
        .ok_or("create returned")?;
    assert!(join.is_panic());
    assert_eq!(rec.count("destroy"), 1);
    assert_eq!(rec.count("destroy_key"), 1);
    assert_eq!(rec.live(), 0);
    assert_eq!(records(&store).await?, [] as [String; 0]);
    Ok(())
}

// A FIDO2 next-set custody's commitment entry declares `Fido2Token`.
#[tokio::test]
async fn a_fido2_commitment_declares_fido2_token() -> TestResult {
    let rec = Arc::new(Rec::default());
    let config = config_over(
        &rec,
        PreRotationCustodyKind::HardwareSecurityKey,
        CustodyProfile::Desktop,
        store(),
    );
    let (identity, pending) = created(config).await?;
    let standing = &identity.scp_identity().pre_rotation_commitment;
    assert_eq!(
        standing.commitments[0].custody_type,
        CustodyType::Fido2Token
    );
    let fields = pending
        .preimage
        .strip_prefix(SEPARATOR)
        .ok_or("no separator")?;
    assert_eq!(
        decode_preimage(fields)?.preimage().continuation,
        Some(Continuation::FixesCommitment(standing.clone()))
    );
    Ok(())
}

// Each key entry declares its own key's custody type.
#[tokio::test]
async fn each_key_entry_declares_its_own_custody_type() -> TestResult {
    let rec = Arc::new(Rec::default());
    rec.hardware_root.store(true, Ordering::SeqCst);
    let (_identity, pending) = created(desktop(&rec)).await?;
    let fields = pending
        .preimage
        .strip_prefix(SEPARATOR)
        .ok_or("no separator")?;
    let decoded = decode_preimage(fields)?;
    let state = decoded
        .preimage()
        .key_state
        .as_ref()
        .ok_or("no key state")?;
    assert_eq!(
        state.keys[0].custody_type,
        PlatformCustodyType::Hardware.key_entry_custody_type()
    );
    assert_eq!(state.keys[1].custody_type, CustodyType::Software);
    Ok(())
}

// AC17: a next-set destroy that fails still lets every other key go, and a
// retry counts the keys already destroyed as destroyed.
#[tokio::test]
async fn a_partial_destroy_failure_then_a_retry_destroys_every_key() -> TestResult {
    let rec = Arc::new(Rec::default());
    let config = desktop(&rec);
    let (identity, pending) = created(config.clone()).await?;
    rec.fail_next_destroy.store(true, Ordering::SeqCst);
    let error = Identity::abandon_pending(&config, &pending)
        .await
        .err()
        .ok_or("abandon succeeded")?;
    assert_eq!(error, IdentityError::CustodySigningFailed);
    assert_eq!(rec.live_keys(), 0, "#0 and #active are destroyed");
    assert_eq!(rec.live_next(), 1);
    assert!(
        read_device_record(&config.persistence, identity.identifier())
            .await?
            .is_some()
    );
    rec.fail_next_destroy.store(false, Ordering::SeqCst);
    Identity::abandon_pending(&config, &pending).await?;
    assert_eq!(rec.live(), 0);
    assert_eq!(records(&config.persistence).await?, [] as [String; 0]);
    Ok(())
}

// A root key its custody no longer holds counts as destroyed.
#[tokio::test]
async fn a_key_destroyed_beforehand_counts_as_destroyed() -> TestResult {
    let rec = Arc::new(Rec::default());
    let config = desktop(&rec);
    let (identity, pending) = created(config.clone()).await?;
    config
        .custody
        .destroy_key(&identity.scp_identity().identity_key)
        .await?;
    Identity::abandon_pending(&config, &pending).await?;
    assert_eq!(rec.live(), 0);
    assert_eq!(records(&config.persistence).await?, [] as [String; 0]);
    Ok(())
}

// SCP-391 criterion 9: an abandonment interrupted after a member's destroy
// leaves the entry naming a destroyed key; the retry finds the custody id
// equal and the handle gone, counts the key destroyed, and finishes
// (§17.3; §9.7.4.1, "Handles and the custody id").
#[tokio::test]
async fn an_interrupted_member_destroy_is_finished_by_the_retry() -> TestResult {
    let keys = Arc::new(Rec::default());
    let first = Arc::new(Rec::default());
    let second = Arc::new(Rec::default());
    let config = two_floor_members(&keys, &first, &second);
    let (_, pending) = created(config.clone()).await?;
    // The crash: member 0's key is destroyed, and the record still names it.
    let next = *lock(&first.next).first().ok_or("no member 0")?;
    config.next_set[0].destroy(&next).await?;
    Identity::abandon_pending(&config, &pending).await?;
    assert_eq!(first.live() + second.live() + keys.live(), 0);
    assert_eq!(records(&config.persistence).await?, [] as [String; 0]);
    Ok(())
}

// SCP-391 criterion 9: a slot over another custody, whose handle space also
// holds a key under the record's handle, gives 1135 before any destroy, so
// neither that custody's key nor any recorded key is destroyed.
#[tokio::test]
async fn a_slot_of_another_custody_destroys_nothing_and_gives_1135() -> TestResult {
    let rec = Arc::new(Rec::default());
    let config = desktop(&rec);
    let (identity, pending) = created(config.clone()).await?;
    let stranger = Arc::new(Rec::default());
    let mut other = config.clone();
    other.next_set[0] = custom_slot(&stranger, PreRotationCustodyKind::PlatformCloudKeyStore);
    // The stranger issues the same id the record names, for its own key.
    let foreign = other.next_set[0].generate().await?;
    assert_eq!(Some(&foreign), lock(&rec.next).first());
    let before = read_device_record(&config.persistence, identity.identifier()).await?;
    let error = Identity::abandon_pending(&other, &pending)
        .await
        .err()
        .ok_or("abandon over another custody succeeded")?;
    assert_eq!(error, IdentityError::NextSetConfigMismatch { member: 0 });
    assert_eq!(error.code(), "SCP-IDENT-1135");
    assert_eq!(
        stranger.count("destroy") + stranger.count("reveal_public_key"),
        0
    );
    assert_eq!(stranger.live_next(), 1);
    assert_eq!(rec.count("destroy_key") + rec.count("destroy"), 0);
    let after = read_device_record(&config.persistence, identity.identifier()).await?;
    assert_eq!(after, before);
    Ok(())
}

// SCP-391 criterion 9: with the custody id equal, a slot that reveals a key
// whose commitment differs from the record's still gives 1135 before any
// destroy.
#[tokio::test]
async fn a_record_commitment_the_slot_does_not_hold_gives_1135() -> TestResult {
    let keys = Arc::new(Rec::default());
    let first = Arc::new(Rec::default());
    let second = Arc::new(Rec::default());
    let config = two_floor_members(&keys, &first, &second);
    let (identity, pending) = created(config.clone()).await?;
    let mut record = read_device_record(&config.persistence, identity.identifier())
        .await?
        .ok_or("no device record")?;
    record.next[1].commitment = [0; 32];
    write_device_record(&config.persistence, identity.identifier(), &record).await?;
    let error = Identity::abandon_pending(&config, &pending)
        .await
        .err()
        .ok_or("abandon succeeded")?;
    assert_eq!(error, IdentityError::NextSetConfigMismatch { member: 1 });
    assert_eq!(first.count("destroy") + second.count("destroy"), 0);
    assert_eq!(keys.count("destroy_key"), 0);
    Ok(())
}

// SCP-391 criterion 9: a reveal that fails with a custody error other than
// `HandleNotFound` gives 1111 before any destroy.
#[tokio::test]
async fn a_failed_reveal_during_abandonment_gives_1111_and_destroys_nothing() -> TestResult {
    let keys = Arc::new(Rec::default());
    let floor = Arc::new(Rec::default());
    let copy = Arc::new(Rec::default());
    let slot = copyable_slot(
        &copy,
        PreRotationCustodyKind::PaperBackupBip39,
        CeremonyMode::Returns,
    );
    let config = floor_and_copyable(&keys, &floor, slot);
    let (identity, pending) = created(config.clone()).await?;
    copy.fail_reveal.store(true, Ordering::SeqCst);
    let before = read_device_record(&config.persistence, identity.identifier()).await?;
    let error = Identity::abandon_pending(&config, &pending)
        .await
        .err()
        .ok_or("abandon succeeded")?;
    assert_eq!(error, IdentityError::CustodySigningFailed);
    assert_eq!(
        floor.count("destroy") + copy.count("destroy"),
        1,
        "the probe handle only"
    );
    assert_eq!(keys.count("destroy_key"), 0);
    let after = read_device_record(&config.persistence, identity.identifier()).await?;
    assert_eq!(after, before);
    copy.fail_reveal.store(false, Ordering::SeqCst);
    Identity::abandon_pending(&config, &pending).await?;
    assert_eq!(floor.live() + copy.live() + keys.live(), 0);
    Ok(())
}

/// A Headless config over two floor members, each in its own in-memory
/// custody recording into its own recorder, at threshold 2.
fn two_floor_members(
    keys: &Arc<Rec>,
    first: &Arc<Rec>,
    second: &Arc<Rec>,
) -> IdentityConfig<Store> {
    let floor = PreRotationCustodyKind::IndependentPrincipalBackend;
    let set = vec![member(first, floor), member(second, floor)];
    set_config(keys, set, 2, CustodyProfile::Headless)
}

// SCP-391 criterion 9: two custodies issue handles from separate spaces, so
// a config whose slots are swapped holds another key under each record
// handle; abandonment checks every commitment before any destroy, destroys
// nothing, and leaves the record as it was. In the original order each
// custody destroys exactly its own member.
#[tokio::test]
async fn swapped_slots_destroy_nothing_and_give_1135() -> TestResult {
    let keys = Arc::new(Rec::default());
    let first = Arc::new(Rec::default());
    let second = Arc::new(Rec::default());
    let config = two_floor_members(&keys, &first, &second);
    let (identity, pending) = created(config.clone()).await?;
    let before = read_device_record(&config.persistence, identity.identifier()).await?;
    let mut swapped = config.clone();
    swapped.next_set.swap(0, 1);
    let error = Identity::abandon_pending(&swapped, &pending)
        .await
        .err()
        .ok_or("abandon over swapped slots succeeded")?;
    assert_eq!(error, IdentityError::NextSetConfigMismatch { member: 0 });
    assert_eq!(first.count("destroy") + second.count("destroy"), 0);
    assert_eq!(keys.count("destroy_key"), 0);
    let after = read_device_record(&config.persistence, identity.identifier()).await?;
    assert_eq!(after, before);
    Identity::abandon_pending(&config, &pending).await?;
    assert_eq!(first.count("destroy"), 1);
    assert_eq!(second.count("destroy"), 1);
    assert_eq!(*lock(&first.next_destroyed), *lock(&first.next));
    assert_eq!(*lock(&second.next_destroyed), *lock(&second.next));
    assert_eq!(first.live() + second.live() + keys.live(), 0);
    assert_eq!(records(&config.persistence).await?, [] as [String; 0]);
    Ok(())
}

// SCP-391 criterion 9: where a member's destroy fails, the record keeps
// only that member's entry beside the composition, and a retry finishes.
#[tokio::test]
async fn a_failed_member_destroy_leaves_only_its_entry() -> TestResult {
    let keys = Arc::new(Rec::default());
    let first = Arc::new(Rec::default());
    let second = Arc::new(Rec::default());
    let config = two_floor_members(&keys, &first, &second);
    let (identity, pending) = created(config.clone()).await?;
    second.fail_next_destroy.store(true, Ordering::SeqCst);
    let error = Identity::abandon_pending(&config, &pending)
        .await
        .err()
        .ok_or("abandon succeeded")?;
    assert_eq!(error, IdentityError::CustodySigningFailed);
    let left = read_device_record(&config.persistence, identity.identifier())
        .await?
        .ok_or("the record is gone")?;
    let members: Vec<u8> = left.next.iter().map(|entry| entry.member).collect();
    assert_eq!(members, [1]);
    assert_eq!(left.kept.len(), 1, "the composition stays for the retry");
    assert_eq!(first.live_next(), 0);
    second.fail_next_destroy.store(false, Ordering::SeqCst);
    Identity::abandon_pending(&config, &pending).await?;
    assert_eq!(first.live() + second.live() + keys.live(), 0);
    assert_eq!(records(&config.persistence).await?, [] as [String; 0]);
    Ok(())
}

// SCP-391 criterion 9: a creation record naming a member the config has no
// slot for destroys no key.
#[tokio::test]
async fn abandoning_a_creation_without_its_member_slot_gives_1135() -> TestResult {
    let keys = Arc::new(Rec::default());
    let first = Arc::new(Rec::default());
    let second = Arc::new(Rec::default());
    let config = two_floor_members(&keys, &first, &second);
    let store = config.persistence.clone();
    // A creation that minted both members and stopped, as a crash leaves it.
    let creation = CreationId::fresh()?;
    let mut record = CreationRecord::default();
    for (slot, member) in config.next_set.iter().zip(0u8..) {
        record.next.push(MemberHandles {
            member,
            custody_id: slot.custody_id(),
            generated: slot.generate().await?,
            probe: None,
        });
    }
    write_creation_record(&store, creation, &record).await?;
    let mut short = config.clone();
    short.next_set.truncate(1);
    assert_eq!(
        Identity::unfinished(&short).await?,
        [Unfinished::Creation(creation)]
    );
    let error = Identity::abandon_unfinished(&short, &Unfinished::Creation(creation))
        .await
        .err()
        .ok_or("abandon succeeded")?;
    assert_eq!(error, IdentityError::NextSetConfigMismatch { member: 1 });
    assert_eq!(first.count("destroy") + second.count("destroy"), 0);
    assert_eq!(records(&store).await?.len(), 1);
    Identity::abandon_unfinished(&config, &Unfinished::Creation(creation)).await?;
    assert_eq!(first.live_next() + second.live_next(), 0);
    assert_eq!(records(&store).await?, [] as [String; 0]);
    Ok(())
}

// SCP-391 criterion 9: a creation record read under a reordered config
// meets a slot whose custody id differs from the entry's, so nothing is
// destroyed and the record stays; under the original config each custody
// destroys exactly its own member.
#[tokio::test]
async fn a_reordered_config_over_a_creation_record_gives_1135() -> TestResult {
    let keys = Arc::new(Rec::default());
    let first = Arc::new(Rec::default());
    let second = Arc::new(Rec::default());
    let config = two_floor_members(&keys, &first, &second);
    let store = config.persistence.clone();
    let creation = CreationId::fresh()?;
    let mut record = CreationRecord::default();
    for (slot, member) in config.next_set.iter().zip(0u8..) {
        record.next.push(MemberHandles {
            member,
            custody_id: slot.custody_id(),
            generated: slot.generate().await?,
            probe: None,
        });
    }
    // Both custodies issued id 0, so a reordered slot holds a key under it.
    assert_eq!(record.next[0].generated, record.next[1].generated);
    write_creation_record(&store, creation, &record).await?;
    let mut reordered = config.clone();
    reordered.next_set.swap(0, 1);
    let error = Identity::abandon_unfinished(&reordered, &Unfinished::Creation(creation))
        .await
        .err()
        .ok_or("abandon over a reordered config succeeded")?;
    assert_eq!(error, IdentityError::NextSetConfigMismatch { member: 0 });
    assert_eq!(first.count("destroy") + second.count("destroy"), 0);
    assert_eq!(first.live_next() + second.live_next(), 2);
    assert_eq!(
        read_creation_record(&store, creation).await?,
        Some(record.clone())
    );
    Identity::abandon_unfinished(&config, &Unfinished::Creation(creation)).await?;
    assert_eq!(*lock(&first.next_destroyed), *lock(&first.next));
    assert_eq!(*lock(&second.next_destroyed), *lock(&second.next));
    assert_eq!(records(&store).await?, [] as [String; 0]);
    Ok(())
}

// SCP-391 criterion 9: a creation abandonment interrupted after a destroy
// leaves the record naming a destroyed key, and the retry counts it
// destroyed and finishes.
#[tokio::test]
async fn an_interrupted_creation_abandonment_is_finished_by_the_retry() -> TestResult {
    let keys = Arc::new(Rec::default());
    let first = Arc::new(Rec::default());
    let second = Arc::new(Rec::default());
    let config = two_floor_members(&keys, &first, &second);
    let store = config.persistence.clone();
    let creation = CreationId::fresh()?;
    let mut record = CreationRecord::default();
    for (slot, member) in config.next_set.iter().zip(0u8..) {
        record.next.push(MemberHandles {
            member,
            custody_id: slot.custody_id(),
            generated: slot.generate().await?,
            probe: None,
        });
    }
    write_creation_record(&store, creation, &record).await?;
    config.next_set[0]
        .destroy(&record.next[0].generated)
        .await?;
    Identity::abandon_unfinished(&config, &Unfinished::Creation(creation)).await?;
    assert_eq!(first.live_next() + second.live_next(), 0);
    assert_eq!(records(&store).await?, [] as [String; 0]);
    Ok(())
}

// SCP-391 criterion 10 (§17.3, "One record owns a key"): a creation record
// that names an identifier whose device record exists is a finished
// creation; `unfinished` deletes it and lists only the composition, and
// `abandon_unfinished` handed it destroys nothing and gives 1122.
#[tokio::test]
async fn a_creation_record_beside_its_device_record_is_deleted_not_abandoned() -> TestResult {
    let set = TwoMembers::new();
    let config = set.config();
    let store = config.persistence.clone();
    let (identity, pending) = created(config.clone()).await?;
    let device = read_device_record(&store, identity.identifier())
        .await?
        .ok_or("no device record")?;
    // The record `create` wrote before its device record, left by a crash
    // before the delete.
    let copy = lock(&set.copy.next).clone();
    let record = CreationRecord {
        identifier: Some(*identity.identifier()),
        next: device
            .next
            .iter()
            .map(|entry| MemberHandles {
                member: entry.member,
                custody_id: entry.custody_id,
                generated: entry.handle,
                probe: (entry.member == 1).then(|| copy[1]),
            })
            .collect(),
        keys: device
            .root
            .iter()
            .map(|(_, key)| *key)
            .chain(device.active)
            .collect(),
    };
    let stale = CreationId::fresh()?;
    write_creation_record(&store, stale, &record).await?;
    let handed = CreationId::fresh()?;
    write_creation_record(&store, handed, &record).await?;

    let error = Identity::abandon_unfinished(&config, &Unfinished::Creation(handed))
        .await
        .err()
        .ok_or("abandoning a finished creation succeeded")?;
    assert_eq!(error, IdentityError::NoUnfinishedCreation);
    assert_eq!(read_creation_record(&store, handed).await?, None);
    assert_eq!(
        Identity::unfinished(&config).await?,
        [Unfinished::Composition(KeptComposition {
            identifier: *identity.identifier(),
            sequence: 0,
            event_digest: pending.event_digest,
        })]
    );
    assert_eq!(read_creation_record(&store, stale).await?, None);
    assert_eq!(
        set.floor.count("destroy") + set.keys.count("destroy_key"),
        0
    );
    assert_eq!(set.copy.count("destroy"), 1, "the probe handle only");
    assert_eq!(set.floor.live_next() + set.copy.live_next(), 2);
    Identity::abandon_pending(&config, &pending).await?;
    assert_eq!(set.live(), 0);
    Ok(())
}

// SCP-391 criterion 10: a creation record that names an identifier with no
// device record is listed and abandoned as a creation.
#[tokio::test]
async fn a_creation_record_naming_an_unwritten_identifier_is_a_creation() -> TestResult {
    let keys = Arc::new(Rec::default());
    let first = Arc::new(Rec::default());
    let second = Arc::new(Rec::default());
    let config = two_floor_members(&keys, &first, &second);
    let store = config.persistence.clone();
    let creation = CreationId::fresh()?;
    let mut record = CreationRecord {
        identifier: Some(scp_did::Identifier::from_bytes([0x5c; 32])),
        ..CreationRecord::default()
    };
    for (slot, member) in config.next_set.iter().zip(0u8..) {
        record.next.push(MemberHandles {
            member,
            custody_id: slot.custody_id(),
            generated: slot.generate().await?,
            probe: None,
        });
    }
    write_creation_record(&store, creation, &record).await?;
    let listed = Identity::unfinished(&config).await?;
    assert_eq!(listed, [Unfinished::Creation(creation)]);
    Identity::abandon_unfinished(&config, &listed[0]).await?;
    assert_eq!(first.live_next() + second.live_next(), 0);
    assert_eq!(records(&store).await?, [] as [String; 0]);
    Ok(())
}

// SCP-391 criterion 10: `create` names the identifier in the creation record
// before it writes the device record: the creation record the store holds at
// the device record's put already names it.
#[tokio::test]
async fn the_creation_record_names_the_identifier_before_the_device_record() -> TestResult {
    let rec = Arc::new(Rec::default());
    let (faults, store) = fault_store();
    let (identity, _) = created(desktop_over(&rec, store)).await?;
    let snapshot = lock(&faults.creation_at_device_put).clone();
    assert_eq!(snapshot.len(), 1, "one creation record at the device put");
    let held = InMemoryStorage::new();
    for (key, bytes) in &snapshot {
        held.store(key, bytes).await?;
    }
    let held = EncryptingAdapter::new(held, Zeroizing::new([3; 32]));
    let [creation] = list_creations(&held).await?[..] else {
        return Err("no creation record".into());
    };
    let record = read_creation_record(&held, creation)
        .await?
        .ok_or("no creation record")?;
    assert_eq!(record.identifier, Some(*identity.identifier()));
    Ok(())
}

/// The state two `TwinNextSet` custodies share: every handle either issues
/// is an alias of one key, so two creates over seeded key custodies derive
/// one identifier.
#[derive(Default)]
struct Twins {
    inner: InMemoryNextSetCustody,
    source: tokio::sync::Mutex<Option<NextSetKeyHandle>>,
    aliases: Mutex<Vec<u64>>,
    next_alias: AtomicU64,
}

struct TwinNextSet(Arc<Twins>);

impl TwinNextSet {
    async fn source(&self, handle: &NextSetKeyHandle) -> Option<NextSetKeyHandle> {
        if !lock(&self.0.aliases).contains(&handle.id()) {
            return None;
        }
        *self.0.source.lock().await
    }
}

impl KeyEventSigner for TwinNextSet {
    type Member = NextSetKeyHandle;

    async fn sign_change(
        &self,
        member: &NextSetKeyHandle,
        change: &SigningChange,
        context: SignatureContext,
    ) -> Result<IndexedSignature, KeyEventSignError> {
        let source = self
            .source(member)
            .await
            .ok_or(KeyEventSignError::MemberNotFound)?;
        self.0.inner.sign_change(&source, change, context).await
    }

    async fn sign_probe(
        &self,
        member: &NextSetKeyHandle,
        probe: &CustodyProbe,
    ) -> Result<ProbeSignature, KeyEventSignError> {
        let source = self
            .source(member)
            .await
            .ok_or(KeyEventSignError::MemberNotFound)?;
        self.0.inner.sign_probe(&source, probe).await
    }
}

impl NextSetCustody for TwinNextSet {
    async fn generate(&self) -> Result<NextSetKeyHandle, NextSetCustodyError> {
        let mut source = self.0.source.lock().await;
        if source.is_none() {
            *source = Some(self.0.inner.generate().await?);
        }
        drop(source);
        let alias = 1000 + self.0.next_alias.fetch_add(1, Ordering::SeqCst);
        lock(&self.0.aliases).push(alias);
        Ok(NextSetKeyHandle::new(alias))
    }

    async fn reveal_public_key(
        &self,
        handle: &NextSetKeyHandle,
    ) -> Result<SlhDsaPublicKey, NextSetCustodyError> {
        let source = self
            .source(handle)
            .await
            .ok_or(NextSetCustodyError::HandleNotFound)?;
        self.0.inner.reveal_public_key(&source).await
    }

    async fn destroy(&self, handle: &NextSetKeyHandle) -> Result<(), NextSetCustodyError> {
        let mut aliases = lock(&self.0.aliases);
        let index = aliases
            .iter()
            .position(|alias| *alias == handle.id())
            .ok_or(NextSetCustodyError::HandleNotFound)?;
        aliases.remove(index);
        drop(aliases);
        Ok(())
    }

    async fn seal_backup(
        &self,
        _handle: &NextSetKeyHandle,
        _request: BackupRequest,
    ) -> Result<BackupArtifact, NextSetCustodyError> {
        Err(NextSetCustodyError::Unavailable("twin".to_owned()))
    }

    async fn restore(
        &self,
        _material: RestoreMaterial,
        _expected_commitment: [u8; 32],
        _purpose: RestorePurpose,
    ) -> Result<NextSetKeyHandle, NextSetCustodyError> {
        Err(NextSetCustodyError::Unavailable("twin".to_owned()))
    }

    fn custody_kind(&self) -> PreRotationCustodyKind {
        PreRotationCustodyKind::PlatformCloudKeyStore
    }

    fn copyable_declaration(&self) -> CopyableDeclaration {
        CopyableDeclaration::NotCopyable
    }

    fn custody_id(&self) -> [u8; 16] {
        self.0.inner.custody_id()
    }
}

fn twin_config(
    rec: &Arc<Rec>,
    twins: &Arc<Twins>,
    persistence: Store,
    record_lock: RecordLock,
) -> IdentityConfig<Store> {
    IdentityConfig {
        custody: KeyCustodySlot::custom(RecordingKeyCustody {
            inner: Arc::new(InMemoryKeyCustody::from_seed_bytes([8; 32])),
            rec: Arc::clone(rec),
        }),
        next_set: vec![NextSetCustodySlot::custom(TwinNextSet(Arc::clone(twins)))],
        next_threshold: 1,
        persistence,
        profile: CustodyProfile::Desktop,
        record_lock,
    }
}

// A create that derives an identifier a device record already names never
// overwrites that record, and destroys its own keys.
#[tokio::test]
async fn create_never_overwrites_an_existing_device_record() -> TestResult {
    let twins = Arc::new(Twins::default());
    let store = store();
    let record_lock = RecordLock::new();
    let first = Arc::new(Rec::default());
    let (identity, _) = created(twin_config(
        &first,
        &twins,
        store.clone(),
        record_lock.clone(),
    ))
    .await?;
    let before = read_device_record(&store, identity.identifier()).await?;

    let second = Arc::new(Rec::default());
    let error = Identity::create(
        twin_config(&second, &twins, store.clone(), record_lock),
        one_root(),
    )
    .await
    .err()
    .ok_or("the second create succeeded")?;
    assert_eq!(error.error, IdentityError::PersistFailed);
    assert_eq!(error.cleanup, None);
    assert_eq!(
        read_device_record(&store, identity.identifier()).await?,
        before
    );
    assert_eq!(second.live_keys(), 0);
    assert_eq!(first.live_keys(), 2);
    assert_eq!(records(&store).await?.len(), 1);
    Ok(())
}

// Two abandons of one identity's events in one process lose no update.
#[tokio::test]
async fn concurrent_abandons_lose_no_update() -> TestResult {
    let rec = Arc::new(Rec::default());
    let (_faults, store) = fault_store();
    let config = desktop_over(&rec, store);
    let (identity, inception) = created(config.clone()).await?;
    let id = *identity.identifier();
    let mut record = read_device_record(&config.persistence, &id)
        .await?
        .ok_or("no device record")?;
    let events: Vec<PendingEvent> = [0x61, 0x62]
        .into_iter()
        .zip(1..)
        .map(|(byte, sequence)| {
            record.kept.push(EventRef {
                identifier: id,
                sequence,
                event_digest: [byte; 32],
            });
            PendingEvent {
                identifier: id,
                preimage: vec![],
                event_digest: [byte; 32],
                chain: vec![],
            }
        })
        .collect();
    write_device_record(&config.persistence, &id, &record).await?;
    let (a, b) = tokio::join!(
        Identity::abandon_pending(&config, &events[0]),
        Identity::abandon_pending(&config, &events[1]),
    );
    a?;
    b?;
    let left = read_device_record(&config.persistence, &id)
        .await?
        .ok_or("the record is gone")?;
    assert_eq!(left.kept.len(), 1, "{:?}", left.kept);
    assert_eq!(left.kept[0].event_digest, inception.event_digest);
    Ok(())
}

// Abandoning the inception while another entry remains removes only the
// inception's entries and destroys no key.
#[tokio::test]
async fn abandoning_the_inception_beside_another_entry_keeps_that_entry() -> TestResult {
    let rec = Arc::new(Rec::default());
    let config = desktop(&rec);
    let (identity, inception) = created(config.clone()).await?;
    let id = *identity.identifier();
    let other = EventRef {
        identifier: id,
        sequence: 1,
        event_digest: [0x71; 32],
    };
    let mut record = read_device_record(&config.persistence, &id)
        .await?
        .ok_or("no device record")?;
    record.pending.push(other);
    let signed_inception = record.kept[0];
    record.pending.push(signed_inception);
    write_device_record(&config.persistence, &id, &record).await?;
    Identity::abandon_pending(&config, &inception).await?;
    let left = read_device_record(&config.persistence, &id)
        .await?
        .ok_or("the record is gone")?;
    assert_eq!(left.kept, [] as [EventRef; 0]);
    assert_eq!(left.pending, [other]);
    assert_eq!(rec.count("destroy") + rec.count("destroy_key"), 0);
    assert_eq!(rec.live(), 3);
    Ok(())
}

// SCP-391 criterion 1: every field is named, so a field added or removed
// breaks this destructure.
#[test]
fn identity_config_destructures_exhaustively() {
    let rec = Arc::new(Rec::default());
    let IdentityConfig {
        custody: _,
        next_set,
        next_threshold,
        persistence: _,
        profile,
        record_lock: _,
    } = desktop(&rec);
    assert_eq!(next_set.len(), 1);
    assert_eq!(next_threshold, 1);
    assert_eq!(profile, CustodyProfile::Desktop);
}

/// The refusal of `create` over `config`, run over a fault store in place
/// of the config's store, with the recorders it must leave untouched; the
/// store must see zero writes.
async fn refused(
    config: IdentityConfig<Store>,
    recs: &[&Arc<Rec>],
) -> Result<IdentityError, Box<dyn std::error::Error>> {
    let (faults, persistence) = fault_store();
    let IdentityConfig {
        custody,
        next_set,
        next_threshold,
        persistence: _,
        profile,
        record_lock,
    } = config;
    let config = IdentityConfig {
        custody,
        next_set,
        next_threshold,
        persistence: persistence.clone(),
        profile,
        record_lock,
    };
    let error = Identity::create(config, one_root())
        .await
        .err()
        .ok_or("create succeeded")?
        .error;
    assert_eq!(generate_calls(recs), 0, "{error:?}");
    assert_eq!(faults.puts.load(Ordering::SeqCst), 0, "{error:?}");
    assert!(records(&persistence).await?.is_empty(), "{error:?}");
    Ok(error)
}

// SCP-391 criterion 2: an empty or oversized set and a threshold outside 1
// to the member count are content refusals before any key.
#[tokio::test]
async fn next_set_size_and_threshold_refusals_mint_no_key() -> TestResult {
    let floor = PreRotationCustodyKind::IndependentPrincipalBackend;
    let content = IdentityError::IllegalKeyEvent {
        stage: CheckStep::Content,
    };
    // The headless floor rule also refuses an empty set, so the empty set
    // runs on Desktop too, where no later check would.
    let cases = [
        (0, 1, CustodyProfile::Headless),
        (0, 1, CustodyProfile::Desktop),
        (17, 9, CustodyProfile::Headless),
        (1, 0, CustodyProfile::Headless),
        (2, 3, CustodyProfile::Headless),
    ];
    for (count, threshold, profile) in cases {
        let keys = Arc::new(Rec::default());
        let next = Arc::new(Rec::default());
        let set = (0..count).map(|_| member(&next, floor)).collect();
        let config = set_config(&keys, set, threshold, profile.clone());
        let error = refused(config, &[&keys, &next]).await?;
        assert_eq!(
            error, content,
            "{count} members at {threshold} on {profile:?}"
        );
    }
    Ok(())
}

// SCP-391 criterion 2: a full next set (`MAX_NEXT_SET_SIZE` floor members)
// at the smallest threshold above half passes the check and reaches
// generation, one member at a time.
#[tokio::test]
async fn a_full_next_set_reaches_generation() -> TestResult {
    let size = scp_kel::constants::MAX_NEXT_SET_SIZE;
    let threshold = size / 2 + 1;
    let keys = Arc::new(Rec::default());
    let next = Arc::new(Rec::default());
    let set = (0..size)
        .map(|_| member(&next, PreRotationCustodyKind::IndependentPrincipalBackend))
        .collect();
    let config = set_config(&keys, set, threshold, CustodyProfile::Headless);
    let (_, pending) = created(config).await?;
    assert_eq!(next.count("generate"), usize::try_from(size)?);
    let fields = pending
        .preimage
        .strip_prefix(SEPARATOR)
        .ok_or("no separator")?;
    let decoded = decode_preimage(fields)?;
    let Some(Continuation::FixesCommitment(fixed)) = &decoded.preimage().continuation else {
        return Err("the inception fixes no commitment".into());
    };
    assert_eq!(fixed.commitments.len(), usize::try_from(size)?);
    assert_eq!(fixed.next_threshold, threshold);
    Ok(())
}

// SCP-391 criterion 2: off Headless, every member's method is checked, so a
// refused second member stops `create` before any key.
#[tokio::test]
async fn a_member_the_profile_does_not_admit_mints_no_key() -> TestResult {
    let keys = Arc::new(Rec::default());
    let first = Arc::new(Rec::default());
    let second = Arc::new(Rec::default());
    let set = vec![
        member(&first, PreRotationCustodyKind::PlatformCloudKeyStore),
        member(&second, PreRotationCustodyKind::InMemory),
    ];
    let config = set_config(&keys, set, 2, CustodyProfile::Desktop);
    let error = refused(config, &[&keys, &first, &second]).await?;
    assert_eq!(error, IdentityError::MethodNotOfferedOnProfile);
    assert_eq!(error.code(), "SCP-IDENT-1121");
    Ok(())
}

// SCP-391 criterion 2: two of four admits two disjoint quorums.
#[tokio::test]
async fn two_of_four_admits_disjoint_quorums() -> TestResult {
    let keys = Arc::new(Rec::default());
    let next = Arc::new(Rec::default());
    let set = (0..4)
        .map(|_| member(&next, PreRotationCustodyKind::PlatformCloudKeyStore))
        .collect();
    let config = set_config(&keys, set, 2, CustodyProfile::Desktop);
    let error = refused(config, &[&keys, &next]).await?;
    assert_eq!(error, IdentityError::ThresholdAdmitsDisjointQuorums);
    Ok(())
}

// SCP-391 criterion 3: the floor rule over the members' methods on
// Headless, one case per set the criterion lists.
#[tokio::test]
async fn headless_next_set_cases() -> TestResult {
    use PreRotationCustodyKind as Kind;
    let cases: [(&[Kind], u32, Option<IdentityError>); 5] = [
        (&[Kind::IndependentPrincipalBackend], 1, None),
        (
            &[
                Kind::IndependentPrincipalBackend,
                Kind::IndependentPrincipalBackend,
                Kind::EncryptedOfflineBackup,
            ],
            2,
            None,
        ),
        (
            &[Kind::EncryptedOfflineBackup],
            1,
            Some(IdentityError::NoIndependentSubstrate),
        ),
        (
            &[
                Kind::IndependentPrincipalBackend,
                Kind::EncryptedOfflineBackup,
                Kind::ShamirSecretSharing,
            ],
            2,
            Some(IdentityError::NoIndependentSubstrate),
        ),
        (
            &[
                Kind::IndependentPrincipalBackend,
                Kind::PlatformCloudKeyStore,
            ],
            2,
            Some(IdentityError::MethodNotOfferedOnProfile),
        ),
    ];
    for (kinds, threshold, expected) in cases {
        let keys = Arc::new(Rec::default());
        let next = Arc::new(Rec::default());
        let set = kinds.iter().map(|&kind| member(&next, kind)).collect();
        let config = set_config(&keys, set, threshold, CustodyProfile::Headless);
        match expected {
            None => {
                created(config)
                    .await
                    .map_err(|error| format!("{kinds:?} at {threshold}: {error}"))?;
                assert_eq!(next.count("generate"), kinds.len(), "{kinds:?}");
            }
            Some(expected) => {
                let error = refused(config, &[&keys, &next]).await?;
                assert_eq!(error, expected, "{kinds:?} at {threshold}");
            }
        }
    }
    Ok(())
}

// SCP-391 criterion 4: a copyable method outside a `Copyable` slot is
// refused, after every earlier check passes.
#[tokio::test]
async fn a_copyable_member_in_a_custom_slot_is_refused() -> TestResult {
    let keys = Arc::new(Rec::default());
    let next = Arc::new(Rec::default());
    let set = vec![
        member(&next, PreRotationCustodyKind::IndependentPrincipalBackend),
        custom_slot(&next, PreRotationCustodyKind::EncryptedOfflineBackup),
    ];
    let config = set_config(&keys, set, 2, CustodyProfile::Headless);
    let error = refused(config, &[&keys, &next]).await?;
    assert_eq!(error, IdentityError::BackupCeremonyMismatch { member: 1 });
    assert_eq!(error.code(), "SCP-IDENT-1133");
    Ok(())
}

// SCP-391 criterion 4: a method that is not copyable inside a `Copyable`
// slot is refused.
#[tokio::test]
async fn a_floor_member_in_a_copyable_slot_is_refused() -> TestResult {
    let keys = Arc::new(Rec::default());
    let next = Arc::new(Rec::default());
    let set = vec![
        member(&next, PreRotationCustodyKind::IndependentPrincipalBackend),
        copyable_slot(
            &next,
            PreRotationCustodyKind::IndependentPrincipalBackend,
            CeremonyMode::Returns,
        ),
    ];
    let config = set_config(&keys, set, 2, CustodyProfile::Headless);
    let error = refused(config, &[&keys, &next]).await?;
    assert_eq!(error, IdentityError::BackupCeremonyMismatch { member: 1 });
    Ok(())
}

// SCP-391 criterion 6: member 0 confirms it signs before member 1 is
// generated, and member 1's failed probe destroys both members before any
// operational key exists.
#[tokio::test]
async fn a_second_member_probe_failure_destroys_both_members() -> TestResult {
    let keys = Arc::new(Rec::default());
    let first = Arc::new(Rec::default());
    let second = Arc::new(Rec::default());
    second.probe_with_other_key.store(true, Ordering::SeqCst);
    second.hold_generate.store(true, Ordering::SeqCst);
    let floor = PreRotationCustodyKind::IndependentPrincipalBackend;
    let set = vec![member(&first, floor), member(&second, floor)];
    let config = set_config(&keys, set, 2, CustodyProfile::Headless);
    let task = tokio::spawn(Identity::create(config, one_root()));
    second.generated.notified().await;
    assert_eq!(
        first.calls(),
        ["generate", "reveal_public_key", "sign_probe"]
    );
    second.release.notify_one();
    let error = task.await?.err().ok_or("create succeeded")?;
    assert_eq!(error.error, IdentityError::CustodySigningFailed);
    assert_eq!(first.count("generate") + second.count("generate"), 2);
    assert_eq!(*lock(&first.next_destroyed), *lock(&first.next));
    assert_eq!(*lock(&second.next_destroyed), *lock(&second.next));
    assert_eq!(first.live_next() + second.live_next(), 0);
    assert_eq!(keys.count("generate_key_event_keypair"), 0);
    assert_eq!(keys.count("generate_keypair"), 0);
    Ok(())
}

/// The commitment list of `pending`'s inception.
fn commitment_list(pending: &PendingEvent) -> Result<FixedCommitment, Box<dyn std::error::Error>> {
    let fields = pending
        .preimage
        .strip_prefix(SEPARATOR)
        .ok_or("no separator")?;
    let decoded = decode_preimage(fields)?;
    let Some(Continuation::FixesCommitment(fixed)) = &decoded.preimage().continuation else {
        return Err("the inception fixes no commitment".into());
    };
    Ok(fixed.clone())
}

// SCP-391 criterion 7: one entry per member in list order, each with its
// own method and its own key's commitment, under the configured threshold.
#[tokio::test]
async fn the_commitment_list_follows_the_next_set() -> TestResult {
    use PreRotationCustodyKind as Kind;
    let keys = Arc::new(Rec::default());
    let recs: Vec<Arc<Rec>> = (0..3).map(|_| Arc::new(Rec::default())).collect();
    let kinds = [
        Kind::IndependentPrincipalBackend,
        Kind::EncryptedOfflineBackup,
        Kind::IndependentPrincipalBackend,
    ];
    let set = recs
        .iter()
        .zip(kinds)
        .map(|(rec, kind)| member(rec, kind))
        .collect();
    let config = set_config(&keys, set, 2, CustodyProfile::Headless);
    let (_, pending) = created(config).await?;
    let fixed = commitment_list(&pending)?;
    assert_eq!(fixed.next_threshold, 2);
    let types: Vec<CustodyType> = fixed
        .commitments
        .iter()
        .map(|entry| entry.custody_type)
        .collect();
    assert_eq!(
        types,
        [
            CustodyType::Hsm,
            CustodyType::EncryptedOfflineBackup,
            CustodyType::Hsm
        ]
    );
    for (entry, rec) in fixed.commitments.iter().zip(&recs) {
        let key = (*lock(&rec.revealed)).ok_or("a member revealed no key")?;
        assert_eq!(entry.commitment, prerotation_commitment(&key));
    }
    Ok(())
}

// SCP-391 criterion 11: the threshold the check read is the one the
// inception carries.
#[tokio::test]
async fn a_threshold_of_two_over_three_reaches_the_preimage() -> TestResult {
    let keys = Arc::new(Rec::default());
    let next = Arc::new(Rec::default());
    let set = (0..3)
        .map(|_| member(&next, PreRotationCustodyKind::IndependentPrincipalBackend))
        .collect();
    let config = set_config(&keys, set, 2, CustodyProfile::Headless);
    let (_, pending) = created(config).await?;
    let fixed = commitment_list(&pending)?;
    assert_eq!(fixed.commitments.len(), 3);
    assert_eq!(fixed.next_threshold, 2);
    Ok(())
}

/// A Headless config over a floor member recording into `floor` and a
/// copyable member, kind `EncryptedOfflineBackup`, in slot `copyable`, at
/// threshold 2.
fn floor_and_copyable(
    keys: &Arc<Rec>,
    floor: &Arc<Rec>,
    copyable: NextSetCustodySlot,
) -> IdentityConfig<Store> {
    let set = vec![
        member(floor, PreRotationCustodyKind::IndependentPrincipalBackend),
        copyable,
    ];
    set_config(keys, set, 2, CustodyProfile::Headless)
}

// SCP-391 criteria 4 and 5: the next-set check reads the ceremony's request
// once; the copyable member seals, reveals its sealed key, hands the
// artifact to the host, restores it under `Probe` against the sealed key's
// commitment, probes the restored handle, destroys it, and reveals the
// generated key again.
#[tokio::test]
async fn a_copyable_member_runs_the_ceremony_in_order() -> TestResult {
    let keys = Arc::new(Rec::default());
    let floor = Arc::new(Rec::default());
    let copy = Arc::new(Rec::default());
    let slot = copyable_slot(
        &copy,
        PreRotationCustodyKind::EncryptedOfflineBackup,
        CeremonyMode::Returns,
    );
    let config = floor_and_copyable(&keys, &floor, slot);
    let store = config.persistence.clone();
    let (identity, pending) = created(config).await?;
    assert_eq!(
        copy.calls(),
        [
            "request",
            "generate",
            "seal_backup",
            "reveal_public_key",
            "hand_over",
            "restore",
            "sign_probe",
            "destroy",
            "reveal_public_key",
        ]
    );
    let fixed = commitment_list(&pending)?;
    assert_eq!(
        *lock(&copy.restores),
        [(RestorePurpose::Probe, fixed.commitments[1].commitment)]
    );
    let minted = lock(&copy.next).clone();
    assert_eq!(minted.len(), 2, "the generated and the probe handle");
    assert_eq!(*lock(&copy.next_destroyed), [minted[1]]);
    assert_eq!(copy.live_next(), 1, "the generated key alone stays live");
    let record = read_device_record(&store, identity.identifier())
        .await?
        .ok_or("no device record")?;
    assert_eq!(record.next[1].member, 1);
    assert_eq!(record.next[1].handle, minted[0]);
    assert_eq!(record.next[1].commitment, fixed.commitments[1].commitment);
    Ok(())
}

/// A `Copyable` slot whose custody reports the kind `method` declares and
/// states `declaration`, with a ceremony that returns the artifact.
fn declared_slot(
    rec: &Arc<Rec>,
    method: CopyableMethod,
    declaration: CopyableDeclaration,
) -> NextSetCustodySlot {
    let kind = match method {
        CopyableMethod::Encrypted { .. } => PreRotationCustodyKind::EncryptedOfflineBackup,
        CopyableMethod::Shamir { .. } => PreRotationCustodyKind::ShamirSecretSharing,
        CopyableMethod::Paper { .. } => PreRotationCustodyKind::PaperBackupBip39,
    };
    let mut custody = CopyableCustody::new(rec, kind);
    custody.declaration = declaration;
    NextSetCustodySlot::copyable(
        custody,
        TestCeremony {
            mode: CeremonyMode::Returns,
            kind,
            rec: Arc::clone(rec),
        },
    )
}

/// Spec 09 §9.7.4.1 item 4 and spec 03 §3.10.10: `create` on `Headless`
/// refuses a caller-supplied copyable custody whose declaration does not
/// conform, before any key, and admits each conforming declaration.
#[tokio::test]
async fn create_decides_each_copyable_declaration() -> TestResult {
    use ShareDomain::{Independent, OperationalHost};
    let two_independent = CopyableMethod::Shamir {
        shares: [
            Independent,
            Independent,
            OperationalHost,
            OperationalHost,
            OperationalHost,
        ],
    };
    let server_reachable = CopyableMethod::Encrypted {
        passphrase: PassphraseResidence::ServerReachable,
    };
    let unattended = CopyableMethod::Paper {
        custodian: PaperCustodian::UnattendedServer,
    };
    let refused = [
        (
            two_independent,
            CopyableDeclaration::Copyable(two_independent),
        ),
        (
            server_reachable,
            CopyableDeclaration::Copyable(server_reachable),
        ),
        (unattended, CopyableDeclaration::Copyable(unattended)),
        (two_independent, CopyableDeclaration::NotCopyable),
        (
            unattended,
            CopyableDeclaration::Copyable(CopyableMethod::Encrypted {
                passphrase: PassphraseResidence::EnteredAtEachRecovery,
            }),
        ),
    ];
    for (method, declaration) in refused {
        let (keys, floor, copy) = (
            Arc::new(Rec::default()),
            Arc::new(Rec::default()),
            Arc::new(Rec::default()),
        );
        let config = floor_and_copyable(&keys, &floor, declared_slot(&copy, method, declaration));
        let error = Identity::create(config, one_root())
            .await
            .err()
            .ok_or("create succeeded")?;
        assert_eq!(
            error.error,
            IdentityError::MethodNotOfferedOnProfile,
            "{declaration:?}"
        );
        assert_eq!(floor.count("generate") + copy.count("generate"), 0);
    }
    for method in [
        CopyableMethod::Encrypted {
            passphrase: PassphraseResidence::KekIsolated {
                domain: IsolationDomain::SecondDevice,
            },
        },
        CopyableMethod::Shamir {
            shares: [
                Independent,
                Independent,
                Independent,
                OperationalHost,
                OperationalHost,
            ],
        },
        CopyableMethod::Paper {
            custodian: PaperCustodian::Human,
        },
    ] {
        let (keys, floor, copy) = (
            Arc::new(Rec::default()),
            Arc::new(Rec::default()),
            Arc::new(Rec::default()),
        );
        let slot = declared_slot(&copy, method, CopyableDeclaration::Copyable(method));
        created(floor_and_copyable(&keys, &floor, slot)).await?;
        assert_eq!(copy.live_next(), 1, "{method:?}");
    }
    Ok(())
}

/// Runs `create` over a floor member and the copyable `slot`, expecting
/// `expected` with no key left live and no record left behind.
async fn copyable_refusal(
    copy: &Arc<Rec>,
    slot: NextSetCustodySlot,
    expected: IdentityError,
) -> TestResult {
    let keys = Arc::new(Rec::default());
    let floor = Arc::new(Rec::default());
    let config = floor_and_copyable(&keys, &floor, slot);
    let store = config.persistence.clone();
    let error = Identity::create(config, one_root())
        .await
        .err()
        .ok_or("create succeeded")?;
    assert_eq!(error.error, expected);
    assert!(error.cleanup.is_none(), "{:?}", error.cleanup);
    assert_eq!(floor.live_next() + copy.live_next() + keys.live(), 0);
    assert_eq!(floor.count("generate"), 1);
    assert_eq!(keys.generate_calls(), 0);
    assert_eq!(records(&store).await?, [] as [String; 0]);
    Ok(())
}

// SCP-391 criterion 5: a declined ceremony gives 1134 and destroys both
// members.
#[tokio::test]
async fn a_declined_ceremony_gives_1134_and_no_live_key() -> TestResult {
    let copy = Arc::new(Rec::default());
    let slot = copyable_slot(
        &copy,
        PreRotationCustodyKind::PaperBackupBip39,
        CeremonyMode::Declines,
    );
    copyable_refusal(&copy, slot, IdentityError::BackupNotConfirmed { member: 1 }).await?;
    assert_eq!(copy.count("restore"), 0);
    assert_eq!(
        IdentityError::BackupNotConfirmed { member: 1 }.code(),
        "SCP-IDENT-1134"
    );
    Ok(())
}

// SCP-391 criterion 5: material of another key fails the commitment check
// in `restore`, which gives 1134.
#[tokio::test]
async fn material_of_another_key_gives_1134_and_no_live_key() -> TestResult {
    let copy = Arc::new(Rec::default());
    let slot = copyable_slot(
        &copy,
        PreRotationCustodyKind::ShamirSecretSharing,
        CeremonyMode::OtherKey,
    );
    copyable_refusal(&copy, slot, IdentityError::BackupNotConfirmed { member: 1 }).await?;
    assert_eq!(copy.count("restore"), 1);
    assert_eq!(copy.count("sign_probe"), 0);
    Ok(())
}

// SCP-391 criterion 4: a ceremony whose request names a method other than
// its custody's kind is refused before any key, its request read once.
#[tokio::test]
async fn a_ceremony_requesting_another_method_is_refused() -> TestResult {
    let keys = Arc::new(Rec::default());
    let floor = Arc::new(Rec::default());
    let copy = Arc::new(Rec::default());
    let slot = copyable_slot(
        &copy,
        PreRotationCustodyKind::PaperBackupBip39,
        CeremonyMode::RequestsShamir,
    );
    let config = floor_and_copyable(&keys, &floor, slot);
    let error = refused(config, &[&keys, &floor, &copy]).await?;
    assert_eq!(error, IdentityError::BackupCeremonyMismatch { member: 1 });
    assert_eq!(error.code(), "SCP-IDENT-1133");
    assert_eq!(copy.count("request"), 1);
    Ok(())
}

// SCP-391 criterion 5: a `restore` that hands back the generated handle is
// refused before any probe, because destroying it would destroy the
// committed key.
#[tokio::test]
async fn a_restore_returning_the_generated_handle_gives_1134() -> TestResult {
    let copy = Arc::new(Rec::default());
    copy.restore_returns_sealed.store(true, Ordering::SeqCst);
    let slot = copyable_slot(
        &copy,
        PreRotationCustodyKind::PaperBackupBip39,
        CeremonyMode::Returns,
    );
    copyable_refusal(&copy, slot, IdentityError::BackupNotConfirmed { member: 1 }).await?;
    assert_eq!(copy.count("sign_probe"), 0);
    assert_eq!(lock(&copy.next).len(), 1, "no probe handle was minted");
    Ok(())
}

// SCP-391 criterion 5: a probe-handle destroy that destroyed the generated
// key fails the post-probe reveal with 1134.
#[tokio::test]
async fn a_probe_destroy_that_takes_the_generated_key_gives_1134() -> TestResult {
    let copy = Arc::new(Rec::default());
    copy.probe_destroy_takes_sealed
        .store(true, Ordering::SeqCst);
    let slot = copyable_slot(
        &copy,
        PreRotationCustodyKind::PaperBackupBip39,
        CeremonyMode::Returns,
    );
    copyable_refusal(&copy, slot, IdentityError::BackupNotConfirmed { member: 1 }).await?;
    assert_eq!(copy.count("sign_probe"), 1);
    Ok(())
}

// SCP-391 criterion 5: two copyable members share one custody, and that
// custody's `restore` for the second member returns the first member's
// handle. The second member's probe verifies and its destroy takes the
// first member's committed key, which only the reveal of every member
// before the preimage finds: 1134 for the first member, and every minted
// key destroyed.
#[tokio::test]
async fn a_shared_custody_restoring_an_earlier_members_handle_gives_1134() -> TestResult {
    let keys = Arc::new(Rec::default());
    let floor = Arc::new(Rec::default());
    let copy = Arc::new(Rec::default());
    copy.restore_takes_earlier_handle
        .store(true, Ordering::SeqCst);
    let kind = PreRotationCustodyKind::PaperBackupBip39;
    let first = copyable_slot(&copy, kind, CeremonyMode::Returns);
    let NextSetCustodySlot::Copyable { custody, .. } = &first else {
        return Err("copyable_slot built another arm".into());
    };
    let second = NextSetCustodySlot::Copyable {
        custody: custody.clone(),
        ceremony: ErasedBackupCeremony::new(TestCeremony {
            mode: CeremonyMode::Returns,
            kind,
            rec: Arc::clone(&copy),
        }),
    };
    let set = vec![
        member(&floor, PreRotationCustodyKind::IndependentPrincipalBackend),
        first,
        second,
    ];
    let config = set_config(&keys, set, 3, CustodyProfile::Headless);
    let store = config.persistence.clone();
    let error = Identity::create(config, one_root())
        .await
        .err()
        .ok_or("create succeeded")?;
    assert_eq!(error.error, IdentityError::BackupNotConfirmed { member: 1 });
    assert!(error.cleanup.is_none(), "{:?}", error.cleanup);
    assert_eq!(copy.count("sign_probe"), 2, "both probes verified");
    assert_eq!(floor.live_next() + copy.live_next() + keys.live(), 0);
    assert_eq!(records(&store).await?, [] as [String; 0]);
    Ok(())
}

// SCP-391 criterion 5: a `Custom` member whose key its custody loses after
// the probe is found by the reveal before the preimage and gets 1111,
// because no ceremony ran against that custody; every minted key is
// destroyed.
#[tokio::test]
async fn a_custom_member_lost_before_the_preimage_gives_1111() -> TestResult {
    let keys = Arc::new(Rec::default());
    let first = Arc::new(Rec::default());
    let second = Arc::new(Rec::default());
    second.probe_forgets_key.store(true, Ordering::SeqCst);
    let config = two_floor_members(&keys, &first, &second);
    let store = config.persistence.clone();
    let error = Identity::create(config, one_root())
        .await
        .err()
        .ok_or("create succeeded")?;
    assert_eq!(error.error, IdentityError::CustodySigningFailed);
    assert!(error.cleanup.is_none(), "{:?}", error.cleanup);
    assert_eq!(first.live_next() + second.live_next() + keys.live(), 0);
    assert_eq!(records(&store).await?, [] as [String; 0]);
    Ok(())
}

// SCP-391 criterion 5: a generated handle that reveals another key after
// the probe handle's destroy fails `create` with 1134 at the reveal before
// the preimage.
#[tokio::test]
async fn a_generated_key_that_changes_after_the_probe_gives_1134() -> TestResult {
    let copy = Arc::new(Rec::default());
    copy.probe_destroy_swaps_sealed
        .store(true, Ordering::SeqCst);
    let slot = copyable_slot(
        &copy,
        PreRotationCustodyKind::PaperBackupBip39,
        CeremonyMode::Returns,
    );
    copyable_refusal(&copy, slot, IdentityError::BackupNotConfirmed { member: 1 }).await?;
    Ok(())
}

// SCP-391 criterion 5: a seal failure is a custody failure, 1111, and the
// ceremony is never reached.
#[tokio::test]
async fn a_failed_seal_gives_1111() -> TestResult {
    let copy = Arc::new(Rec::default());
    copy.fail_seal.store(true, Ordering::SeqCst);
    let slot = copyable_slot(
        &copy,
        PreRotationCustodyKind::PaperBackupBip39,
        CeremonyMode::Returns,
    );
    copyable_refusal(&copy, slot, IdentityError::CustodySigningFailed).await?;
    assert_eq!(copy.count("hand_over"), 0);
    Ok(())
}

// SCP-391 criterion 6: a copyable member at index 0 whose ceremony passed is
// destroyed, its probe handle included, when a later member's probe fails.
#[tokio::test]
async fn a_copyable_first_member_is_destroyed_when_a_later_member_fails() -> TestResult {
    let keys = Arc::new(Rec::default());
    let copy = Arc::new(Rec::default());
    let floor = Arc::new(Rec::default());
    floor.probe_with_other_key.store(true, Ordering::SeqCst);
    let set = vec![
        copyable_slot(
            &copy,
            PreRotationCustodyKind::PaperBackupBip39,
            CeremonyMode::Returns,
        ),
        member(&floor, PreRotationCustodyKind::IndependentPrincipalBackend),
    ];
    let config = set_config(&keys, set, 2, CustodyProfile::Headless);
    let store = config.persistence.clone();
    let error = Identity::create(config, one_root())
        .await
        .err()
        .ok_or("create succeeded")?;
    assert_eq!(error.error, IdentityError::CustodySigningFailed);
    assert!(error.cleanup.is_none(), "{:?}", error.cleanup);
    assert_eq!(
        lock(&copy.next).len(),
        2,
        "the generated and the probe handle"
    );
    assert_eq!(copy.live_next() + floor.live_next() + keys.live(), 0);
    assert_eq!(keys.generate_calls(), 0);
    assert_eq!(records(&store).await?, [] as [String; 0]);
    Ok(())
}

// SCP-391 criterion 5: a custody whose `restore` skips the commitment check
// returns another key, and the probe, verified against the member's own
// public key, catches it.
#[tokio::test]
async fn a_restore_that_ignores_the_commitment_is_caught_by_the_probe() -> TestResult {
    let copy = Arc::new(Rec::default());
    let mut custody = CopyableCustody::new(&copy, PreRotationCustodyKind::EncryptedOfflineBackup);
    custody.ignore_commitment = true;
    let slot = NextSetCustodySlot::copyable(
        custody,
        TestCeremony {
            mode: CeremonyMode::OtherKey,
            kind: PreRotationCustodyKind::EncryptedOfflineBackup,
            rec: Arc::clone(&copy),
        },
    );
    copyable_refusal(&copy, slot, IdentityError::CustodySigningFailed).await?;
    assert_eq!(copy.count("sign_probe"), 1);
    assert_eq!(lock(&copy.next).len(), 2, "the probe handle was minted");
    Ok(())
}

/// The recorders of a two-member set: the key custody's, the floor
/// member's and the copyable member's.
struct TwoMembers {
    keys: Arc<Rec>,
    floor: Arc<Rec>,
    copy: Arc<Rec>,
}

impl TwoMembers {
    fn new() -> Self {
        Self {
            keys: Arc::new(Rec::default()),
            floor: Arc::new(Rec::default()),
            copy: Arc::new(Rec::default()),
        }
    }

    /// A Headless config over a floor member and a copyable member at
    /// threshold 2, persisting into `persistence`.
    fn config_over<S: scp_platform::EncryptedStorage + Clone>(
        &self,
        persistence: S,
    ) -> IdentityConfig<S> {
        IdentityConfig {
            custody: KeyCustodySlot::custom(RecordingKeyCustody {
                inner: Arc::new(InMemoryKeyCustody::new()),
                rec: Arc::clone(&self.keys),
            }),
            next_set: vec![
                member(
                    &self.floor,
                    PreRotationCustodyKind::IndependentPrincipalBackend,
                ),
                member(&self.copy, PreRotationCustodyKind::EncryptedOfflineBackup),
            ],
            next_threshold: 2,
            persistence,
            profile: CustodyProfile::Headless,
            record_lock: RecordLock::new(),
        }
    }

    fn config(&self) -> IdentityConfig<Store> {
        self.config_over(store())
    }

    /// Every key left live across the three custodies.
    fn live(&self) -> usize {
        self.keys.live() + self.floor.live() + self.copy.live()
    }

    /// The floor member's handle, and the copyable member's generated and
    /// probe handles, as far as each was minted.
    fn next_minted(&self) -> Vec<UndestroyedKey> {
        let floor = lock(&self.floor.next).clone();
        let copy = lock(&self.copy.next).clone();
        floor
            .into_iter()
            .map(|handle| UndestroyedKey::NextSetMember { member: 0, handle })
            .chain(
                copy.into_iter()
                    .map(|handle| UndestroyedKey::NextSetMember { member: 1, handle }),
            )
            .collect()
    }
}

// SCP-391 criterion 10, with SCP-006 AC18: dropping `create` while the
// copyable member is being generated leaves no key and no record.
#[tokio::test]
async fn dropping_create_during_generate_destroys_every_key_two_members() -> TestResult {
    let set = TwoMembers::new();
    set.copy.hold_generate.store(true, Ordering::SeqCst);
    let config = set.config();
    let store = config.persistence.clone();
    let mut create = Box::pin(Identity::create(config, one_root()));
    tokio::select! {
        biased;
        () = set.copy.generated.notified() => {}
        _ = &mut create => return Err("create finished before generate returned".into()),
    }
    drop(create);
    set.copy.release.notify_one();
    eventually("the composition to be abandoned", || {
        set.keys.count("destroy_key") == 2 && set.live() == 0
    })
    .await?;
    records_reach(&store, 0).await?;
    assert_eq!(set.floor.count("destroy"), 1);
    assert_eq!(
        set.copy.count("destroy"),
        2,
        "the probe and the generated key"
    );
    Ok(())
}

// SCP-391 criterion 10, with SCP-006 AC18: a result the task sent but nobody
// took is abandoned too.
#[tokio::test]
async fn dropping_create_after_the_send_destroys_every_key_two_members() -> TestResult {
    let set = TwoMembers::new();
    set.copy.hold_generate.store(true, Ordering::SeqCst);
    let config = set.config();
    let store = config.persistence.clone();
    let mut create = Box::pin(Identity::create(config, one_root()));
    tokio::select! {
        biased;
        () = set.copy.generated.notified() => {}
        _ = &mut create => return Err("create finished before generate returned".into()),
    }
    set.copy.release.notify_one();
    device_record_alone(&store).await?;
    assert_eq!(set.live(), 4, "two members and two root keys");
    drop(create);
    eventually("the composition to be abandoned", || set.live() == 0).await?;
    records_reach(&store, 0).await?;
    assert_eq!(set.keys.count("destroy_key"), 2);
    Ok(())
}

// SCP-391 criterion 10, with SCP-006 AC19: the creation record exists before
// the first member, and `unfinished` lists it while the composition runs.
#[tokio::test]
async fn the_creation_record_precedes_the_first_key_two_members() -> TestResult {
    let set = TwoMembers::new();
    set.floor.hold_generate.store(true, Ordering::SeqCst);
    let config = set.config();
    let store = config.persistence.clone();
    let task = tokio::spawn(Identity::create(config.clone(), one_root()));
    set.floor.generated.notified().await;
    let listed = Identity::unfinished(&config).await?;
    assert!(
        matches!(listed.as_slice(), [Unfinished::Creation(_)]),
        "{listed:?}"
    );
    assert_eq!(set.copy.generate_calls(), 0);
    set.floor.release.notify_one();
    let Created { identity, .. } = task.await??;
    assert_eq!(records(&store).await?.len(), 1);
    let record = read_device_record(&store, identity.identifier())
        .await?
        .ok_or("no device record")?;
    assert_eq!(
        Identity::unfinished(&config).await?,
        [Unfinished::Composition(KeptComposition {
            identifier: *identity.identifier(),
            sequence: 0,
            event_digest: record.kept[0].event_digest,
        })]
    );
    Ok(())
}

// SCP-391 criterion 10, with SCP-006 AC19: a put that fails at any step,
// the copyable member's probe-handle rewrite included, leaves no key and no
// record.
#[tokio::test]
async fn a_failed_put_at_each_step_leaves_no_key_and_no_record_two_members() -> TestResult {
    // A clean create puts the empty creation record, one rewrite per key
    // (each member, the probe handle, `#0` and `#active`), the rewrite
    // naming the identifier, and the device record.
    let set = TwoMembers::new();
    let (faults, store) = fault_store();
    created(set.config_over(store)).await?;
    assert_eq!(faults.puts.load(Ordering::SeqCst), 8);

    for put in 1..=8 {
        let set = TwoMembers::new();
        let (faults, store) = fault_store();
        faults.fail_put.store(put, Ordering::SeqCst);
        let error = Identity::create(set.config_over(store.clone()), one_root())
            .await
            .err()
            .ok_or("create succeeded")?;
        assert_eq!(error.error, IdentityError::PersistFailed, "put {put}");
        assert_eq!(error.cleanup, None, "put {put}");
        assert_eq!(set.live(), 0, "put {put}");
        assert!(records(&store).await?.is_empty(), "put {put}");
    }
    Ok(())
}

// SCP-391 criterion 10, with SCP-006 AC19: `abandon_unfinished` on a
// creation still running destroys each member through its own slot, and the
// creation cleans up after itself.
#[tokio::test]
async fn abandoning_a_running_creation_stops_it_two_members() -> TestResult {
    let set = TwoMembers::new();
    set.copy.hold_generate.store(true, Ordering::SeqCst);
    let config = set.config();
    let store = config.persistence.clone();
    let task = tokio::spawn(Identity::create(config.clone(), one_root()));
    set.copy.generated.notified().await;
    let listed = Identity::unfinished(&config).await?;
    let [creation] = listed.as_slice() else {
        return Err(format!("{listed:?}").into());
    };
    Identity::abandon_unfinished(&config, creation).await?;
    // Member 0 was named, so the abandon destroyed it through slot 0;
    // member 1's `generate` has not returned, so no record names it yet and
    // the creation's own cleanup destroys it (§17.3).
    assert_eq!(set.floor.live_next(), 0);
    assert_eq!(set.copy.count("destroy"), 0);
    set.copy.release.notify_one();
    let error = task.await?.err().ok_or("create succeeded")?;
    assert_eq!(error.error, IdentityError::PersistFailed);
    assert_eq!(error.cleanup, None);
    assert_eq!(set.live(), 0);
    assert_eq!(records(&store).await?, [] as [String; 0]);
    Ok(())
}

// SCP-391 criterion 10, with SCP-006 AC19: a cleanup that fails to destroy
// keys reports every one, the creation record names each member's handles,
// the copyable member's probe handle included, and `abandon_unfinished`
// destroys them.
#[tokio::test]
async fn a_failed_cleanup_is_listed_and_abandoned_two_members() -> TestResult {
    let set = TwoMembers::new();
    set.keys.fail_active_generate.store(true, Ordering::SeqCst);
    set.floor.fail_next_destroy.store(true, Ordering::SeqCst);
    set.keys.fail_key_destroy.store(true, Ordering::SeqCst);
    let config = set.config();
    let error = Identity::create(config.clone(), one_root())
        .await
        .err()
        .ok_or("create succeeded")?;
    assert_eq!(error.error, IdentityError::CustodySigningFailed);
    let Some(CleanupFailure::Incomplete {
        creation,
        undestroyed,
    }) = error.cleanup.map(|cleanup| *cleanup)
    else {
        return Err("the cleanup reported no incomplete cleanup".into());
    };
    let floor = *lock(&set.floor.next).first().ok_or("no member 0")?;
    let root = *lock(&set.keys.keys).first().ok_or("no #0")?;
    assert_eq!(
        undestroyed,
        [
            UndestroyedKey::NextSetMember {
                member: 0,
                handle: floor,
            },
            UndestroyedKey::Key(root)
        ]
    );
    let copy = lock(&set.copy.next).clone();
    let record = read_creation_record(&config.persistence, creation)
        .await?
        .ok_or("no creation record")?;
    assert_eq!(
        record.next,
        [
            MemberHandles {
                member: 0,
                custody_id: config.next_set[0].custody_id(),
                generated: floor,
                probe: None,
            },
            MemberHandles {
                member: 1,
                custody_id: config.next_set[1].custody_id(),
                generated: copy[0],
                probe: Some(copy[1]),
            }
        ]
    );
    let listed = Unfinished::Creation(creation);
    assert_eq!(Identity::unfinished(&config).await?, [listed]);

    set.floor.fail_next_destroy.store(false, Ordering::SeqCst);
    set.keys.fail_key_destroy.store(false, Ordering::SeqCst);
    Identity::abandon_unfinished(&config, &listed).await?;
    assert_eq!(set.live(), 0);
    assert_eq!(records(&config.persistence).await?, [] as [String; 0]);
    Ok(())
}

// SCP-391 criterion 10, with SCP-006 AC19: a runtime that shuts down
// mid-create cancels the task before any cleanup runs, held at `#active`
// and held inside the copyable member's `sign_probe`. `create` reports every
// minted key, the copyable member's generated and probe handles included,
// and `unfinished` lists the creation that names them.
#[tokio::test]
async fn a_cancelled_create_reports_every_minted_key_two_members() -> TestResult {
    for inside_the_probe in [false, true] {
        let set = TwoMembers::new();
        let held = if inside_the_probe {
            set.copy.hold_probe.store(true, Ordering::SeqCst);
            &set.copy.probe_held
        } else {
            set.keys.hold_active_generate.store(true, Ordering::SeqCst);
            &set.keys.active_held
        };
        let config = set.config();
        let doomed = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()?;
        let mut create = SpawnOn {
            handle: doomed.handle().clone(),
            future: Box::pin(Identity::create(config.clone(), one_root())),
        };
        tokio::select! {
            biased;
            () = held.notified() => {}
            _ = &mut create => return Err("create finished before the hold".into()),
        }
        doomed.shutdown_background();

        let error = create.await.err().ok_or("create succeeded")?;
        assert_eq!(error.error, IdentityError::PersistFailed);
        let Some(CleanupFailure::NotAttempted {
            creation,
            composition,
            minted,
        }) = error.cleanup.map(|cleanup| *cleanup)
        else {
            return Err("the cancelled create did not report NotAttempted".into());
        };
        assert_eq!(composition, None);
        let mut expected = set.next_minted();
        assert_eq!(expected.len(), 3, "member 0, and member 1's two handles");
        let roots: Vec<KeyHandle> = lock(&set.keys.keys).clone();
        expected.extend(roots.into_iter().map(UndestroyedKey::Key));
        assert_eq!(minted, expected, "inside the probe: {inside_the_probe}");
        let listed = Unfinished::Creation(creation);
        assert_eq!(Identity::unfinished(&config).await?, [listed]);
        Identity::abandon_unfinished(&config, &listed).await?;
        assert_eq!(set.live(), 0, "inside the probe: {inside_the_probe}");
        assert_eq!(records(&config.persistence).await?, [] as [String; 0]);
    }
    Ok(())
}
