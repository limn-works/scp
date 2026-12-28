//! Test custody that counts its calls.
//!
//! It counts `decapsulate` and `generate_keypair` calls separately, so a
//! round-trip test can prove an open path performs exactly one decapsulation
//! (`09-security-model.md` §9.5, ADR-073 decision 7), and a restart test can
//! prove a wrapping key is generated once. It records every handle it
//! generates and can be told to refuse `public_key`, to report a substitute
//! public key, never to answer `public_key` or `decapsulate`, or to flip one
//! bit of the next `decapsulate` output.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, PoisonError, RwLock};

use tokio::sync::Notify;

use scp_crypto::SignatureContext;
use scp_crypto::mlkem1024p384::KemSharedSecret;
use scp_crypto::signature_field::ScpSignature;
use scp_platform::testing::InMemoryKeyCustody;
use scp_platform::traits::{
    CustodyType, KeyCustody, KeyHandle, KeyType, Pseudonym, PublicKey, Signature,
};
use scp_platform::{
    CustodyProbe, IndexedSignature, KeyEventSignError, KeyEventSigner, PlatformError,
    ProbeSignature, SigningChange,
};
use zeroize::Zeroizing;

/// [`InMemoryKeyCustody`] that counts [`KeyCustody::decapsulate`] and
/// [`KeyCustody::generate_keypair`] calls and otherwise delegates every call
/// unchanged.
pub struct KemCountingCustody {
    /// The custody every call delegates to.
    pub inner: InMemoryKeyCustody,
    calls: AtomicUsize,
    decapsulate_calls: AtomicUsize,
    generate_calls: AtomicUsize,
    generate_gate: Option<GenerateGate>,
    generated: RwLock<Vec<KeyHandle>>,
    public_key_fault: RwLock<Option<PublicKeyFault>>,
    decapsulate_hang: AtomicBool,
    corrupt_next_decapsulate: AtomicBool,
    hang_entered: Arc<Notify>,
}

/// What `public_key` answers instead of the key's public key.
#[derive(Clone)]
pub enum PublicKeyFault {
    /// Refuses with `PlatformError::CustodyError` carrying this text.
    Refuse(String),
    /// Reports these bytes as the public key.
    Bytes(Vec<u8>),
    /// Never answers, after signalling [`KemCountingCustody::hang_entered`].
    Hang,
}

/// Holds `generate_keypair` open: the call signals `entered`, then waits for
/// `release` before generating.
#[derive(Clone, Default)]
pub struct GenerateGate {
    /// Signalled when `generate_keypair` reaches the gate.
    pub entered: Arc<Notify>,
    /// Notified to let the gated `generate_keypair` proceed.
    pub release: Arc<Notify>,
}

impl Default for KemCountingCustody {
    fn default() -> Self {
        Self::new()
    }
}

impl KemCountingCustody {
    /// A counting custody over a fresh [`InMemoryKeyCustody`], with every
    /// count at zero and no fault, gate or hang set.
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: InMemoryKeyCustody::new(),
            calls: AtomicUsize::new(0),
            decapsulate_calls: AtomicUsize::new(0),
            generate_calls: AtomicUsize::new(0),
            generate_gate: None,
            generated: RwLock::new(Vec::new()),
            public_key_fault: RwLock::new(None),
            decapsulate_hang: AtomicBool::new(false),
            corrupt_next_decapsulate: AtomicBool::new(false),
            hang_entered: Arc::new(Notify::new()),
        }
    }

    /// A custody whose every `generate_keypair` waits on the returned gate.
    #[must_use]
    pub fn with_generate_gate() -> (Self, GenerateGate) {
        let gate = GenerateGate::default();
        let custody = Self {
            generate_gate: Some(gate.clone()),
            ..Self::new()
        };
        (custody, gate)
    }

    /// The number of calls of every [`KeyCustody`] method so far, whatever
    /// their outcome.
    pub fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }

    /// The number of `decapsulate` calls so far, whatever their outcome.
    pub fn decapsulate_calls(&self) -> usize {
        self.decapsulate_calls.load(Ordering::SeqCst)
    }

    /// The number of `generate_keypair` calls so far, whatever their outcome.
    pub fn generate_calls(&self) -> usize {
        self.generate_calls.load(Ordering::SeqCst)
    }

    /// Every handle `generate_keypair` returned, oldest first.
    pub fn generated_handles(&self) -> Vec<KeyHandle> {
        self.generated
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Makes every later `public_key` call answer `fault`; `None` restores
    /// the real answer.
    pub fn set_public_key_fault(&self, fault: Option<PublicKeyFault>) {
        *self
            .public_key_fault
            .write()
            .unwrap_or_else(PoisonError::into_inner) = fault;
    }

    /// Makes every later `decapsulate` call never answer (`true`), or answer
    /// again (`false`).
    pub fn set_decapsulate_hang(&self, hang: bool) {
        self.decapsulate_hang.store(hang, Ordering::SeqCst);
    }

    /// Makes the next `decapsulate` call return its shared secret with the
    /// low bit of the first byte flipped; later calls answer correctly.
    pub fn corrupt_next_decapsulate(&self) {
        self.corrupt_next_decapsulate.store(true, Ordering::SeqCst);
    }

    /// Notified each time a hanging `public_key` or `decapsulate` call starts.
    pub fn hang_entered(&self) -> Arc<Notify> {
        Arc::clone(&self.hang_entered)
    }
}

impl KeyEventSigner for KemCountingCustody {
    type Member = KeyHandle;

    async fn sign_change(
        &self,
        member: &KeyHandle,
        change: &SigningChange,
        context: SignatureContext,
    ) -> Result<IndexedSignature, KeyEventSignError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.inner.sign_change(member, change, context).await
    }

    async fn sign_probe(
        &self,
        member: &KeyHandle,
        probe: &CustodyProbe,
    ) -> Result<ProbeSignature, KeyEventSignError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.inner.sign_probe(member, probe).await
    }
}

impl KeyCustody for KemCountingCustody {
    async fn generate_key_event_keypair(&self) -> Result<KeyHandle, PlatformError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.inner.generate_key_event_keypair().await
    }

    async fn generate_keypair(&self, key_type: KeyType) -> Result<KeyHandle, PlatformError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.generate_calls.fetch_add(1, Ordering::SeqCst);
        if let Some(gate) = &self.generate_gate {
            gate.entered.notify_one();
            gate.release.notified().await;
        }
        let handle = self.inner.generate_keypair(key_type).await?;
        self.generated
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .push(handle);
        Ok(handle)
    }

    async fn generate_identity_keypair(&self) -> Result<KeyHandle, PlatformError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.inner.generate_identity_keypair().await
    }

    async fn sign(&self, key: &KeyHandle, data: &[u8]) -> Result<Signature, PlatformError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.inner.sign(key, data).await
    }

    async fn sign_composite(
        &self,
        key: &KeyHandle,
        preimage: &[u8],
        context: SignatureContext,
    ) -> Result<ScpSignature, PlatformError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.inner.sign_composite(key, preimage, context).await
    }

    async fn public_key(&self, key: &KeyHandle) -> Result<PublicKey, PlatformError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let fault = self
            .public_key_fault
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        match fault {
            None => self.inner.public_key(key).await,
            Some(PublicKeyFault::Refuse(detail)) => Err(PlatformError::CustodyError(detail)),
            Some(PublicKeyFault::Bytes(bytes)) => Ok(PublicKey::new(bytes)),
            Some(PublicKeyFault::Hang) => {
                self.hang_entered.notify_one();
                std::future::pending().await
            }
        }
    }

    async fn destroy_key(&self, key: &KeyHandle) -> Result<(), PlatformError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.inner.destroy_key(key).await
    }

    /// Counts, then hangs, corrupts or delegates as configured.
    async fn decapsulate(
        &self,
        key: &KeyHandle,
        enc: &[u8],
    ) -> Result<KemSharedSecret, PlatformError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.decapsulate_calls.fetch_add(1, Ordering::SeqCst);
        if self.decapsulate_hang.load(Ordering::SeqCst) {
            self.hang_entered.notify_one();
            return std::future::pending().await;
        }
        let shared = self.inner.decapsulate(key, enc).await?;
        if self.corrupt_next_decapsulate.swap(false, Ordering::SeqCst) {
            let mut bytes = Zeroizing::new(*shared.as_bytes());
            bytes[0] ^= 1;
            return Ok(KemSharedSecret::from_bytes(bytes));
        }
        Ok(shared)
    }

    async fn derive_pseudonym(
        &self,
        key: &KeyHandle,
        context_id: &[u8],
    ) -> Result<Pseudonym, PlatformError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.inner.derive_pseudonym(key, context_id).await
    }

    async fn derive_rotatable_pseudonym(
        &self,
        key: &KeyHandle,
        context_id: &[u8],
        pseudonym_epoch: u64,
    ) -> Result<Pseudonym, PlatformError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.inner
            .derive_rotatable_pseudonym(key, context_id, pseudonym_epoch)
            .await
    }

    fn custody_type(&self, key: &KeyHandle) -> CustodyType {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.inner.custody_type(key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `decapsulate` delegates and moves its own counter once per call, and
    /// a corrupted call flips exactly the next shared secret.
    #[tokio::test]
    async fn decapsulate_is_counted_and_corrupts_only_the_next_secret() -> Result<(), PlatformError>
    {
        let custody = KemCountingCustody::new();
        let kem = custody.generate_keypair(KeyType::HpkeMlKem1024P384).await?;
        let public = scp_crypto::mlkem1024p384::MlKem1024P384PublicKey::from_bytes(
            custody.public_key(&kem).await?.as_bytes(),
        )
        .map_err(PlatformError::InvalidEnc)?;
        let (enc, sent) =
            scp_crypto::mlkem1024p384::encapsulate(&public).map_err(PlatformError::InvalidEnc)?;
        let opened = custody.decapsulate(&kem, enc.as_bytes()).await?;
        assert!(
            opened.as_bytes() == sent.as_bytes(),
            "decapsulate delegates"
        );
        assert_eq!(custody.decapsulate_calls(), 1);

        custody.corrupt_next_decapsulate();
        let corrupted = custody.decapsulate(&kem, enc.as_bytes()).await?;
        assert!(
            corrupted.as_bytes() != sent.as_bytes(),
            "the next secret is flipped"
        );
        let again = custody.decapsulate(&kem, enc.as_bytes()).await?;
        assert!(
            again.as_bytes() == sent.as_bytes(),
            "only the next secret is flipped"
        );
        assert_eq!(custody.decapsulate_calls(), 3);
        Ok(())
    }
}
