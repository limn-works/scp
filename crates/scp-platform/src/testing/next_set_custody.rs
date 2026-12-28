//! In-memory [`NextSetCustody`] for tests (SCP-345).
//!
//! Holds next-set keys as their SLH-DSA-SHA2-192s seeds
//! (`09-security-model.md` §9.5, "Keys from seeds") in a `HashMap` keyed by
//! an opaque
//! [`NextSetKeyHandle`], with no state shared with
//! [`InMemoryKeyCustody`](crate::testing::InMemoryKeyCustody) or
//! [`InMemoryPreRotationCustody`](crate::testing::InMemoryPreRotationCustody).
//!
//! **Not suitable for production.** The keys sit in process memory beside the
//! operational keys, so the §9.7.4.1 §3 substrate isolation does not hold. A
//! shipped build compiles this module out. The next-set custody SCP ships is
//! [`HeadlessBackupCustody`](crate::headless_backup::HeadlessBackupCustody),
//! the headless copyable custody (`09-security-model.md` §9.7.4.1 item 4).
//! No production path builds it yet: a Rust caller can, and SCP-392's
//! bridges will.

// The module declaration in `testing/mod.rs` carries the same gate; this
// file repeats it because scp-testing's `test_double_gating` test parses each
// file alone.
#![cfg(feature = "testing")]

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};

use scp_crypto::SignatureContext;
use scp_crypto::seed::RecoverySeed;
use scp_crypto::slh_dsa::SlhDsaPublicKey;
use scp_kel::{
    CustodyProbe, IndexedSignature, KeyEventSignError, KeyEventSigner, ProbeSignature,
    SigningChange,
};
use tokio::sync::Mutex;

use crate::traits::{
    BackupArtifact, BackupRequest, NextSetCustody, NextSetCustodyError, NextSetKeyHandle,
    PreRotationCustodyKind, RestoreMaterial, RestorePurpose, sign_recovery_key_event,
};

/// One next-set key: its seed and the public key the seed derives, kept so a
/// reveal derives no key.
struct HeldKey {
    seed: RecoverySeed,
    public: SlhDsaPublicKey,
}

/// In-memory [`NextSetCustody`] for tests: software SLH-DSA-SHA2-192s keys,
/// [`PreRotationCustodyKind::InMemory`].
pub struct InMemoryNextSetCustody {
    keys: Mutex<HashMap<u64, HeldKey>>,
    next_id: AtomicU64,
    /// Drawn at construction, because the custody keeps no durable store
    /// (`09-security-model.md` §9.7.4.1, "Handles and the custody id").
    custody_id: [u8; 16],
}

impl Default for InMemoryNextSetCustody {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for InMemoryNextSetCustody {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InMemoryNextSetCustody")
            .field("next_id", &self.next_id)
            .field("custody_id", &self.custody_id)
            .finish_non_exhaustive()
    }
}

impl InMemoryNextSetCustody {
    /// An empty custody with a fresh custody id from the operating system's
    /// CSPRNG.
    #[must_use]
    pub fn new() -> Self {
        use rand::RngCore as _;
        let mut custody_id = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut custody_id);
        Self {
            keys: Mutex::new(HashMap::new()),
            next_id: AtomicU64::new(0),
            custody_id,
        }
    }

    /// Signs `message` under `context` with the key under `member`.
    async fn sign_message(
        &self,
        member: &NextSetKeyHandle,
        message: &[u8],
        context: SignatureContext,
    ) -> Result<scp_crypto::slh_dsa::SlhDsaSignature, KeyEventSignError> {
        // One statement, so the guard drops as soon as the signature exists.
        let signed = self
            .keys
            .lock()
            .await
            .get(&member.id())
            .map(|key| sign_recovery_key_event(&key.seed, message, context));
        signed.ok_or(KeyEventSignError::MemberNotFound)?
    }
}

impl KeyEventSigner for InMemoryNextSetCustody {
    type Member = NextSetKeyHandle;

    /// Signs the change's signed preimage under `context`, which must be
    /// `SignatureContext::Recovery` (§9.5 "Recovery signature").
    async fn sign_change(
        &self,
        member: &NextSetKeyHandle,
        change: &SigningChange,
        context: SignatureContext,
    ) -> Result<IndexedSignature, KeyEventSignError> {
        let signature = self
            .sign_message(member, change.signed_preimage(), context)
            .await?;
        Ok(IndexedSignature::SlhDsa(signature))
    }

    /// Signs the probe's message under `SignatureContext::Recovery`
    /// (§9.7.4.1 item 5, step d).
    async fn sign_probe(
        &self,
        member: &NextSetKeyHandle,
        probe: &CustodyProbe,
    ) -> Result<ProbeSignature, KeyEventSignError> {
        let signature = self
            .sign_message(member, &probe.message(), SignatureContext::Recovery)
            .await?;
        Ok(ProbeSignature::slh_dsa(&signature))
    }
}

impl NextSetCustody for InMemoryNextSetCustody {
    async fn generate(&self) -> Result<NextSetKeyHandle, NextSetCustodyError> {
        let seed = RecoverySeed::generate()
            .map_err(|e| NextSetCustodyError::Unavailable(e.to_string()))?;
        let public = seed.signing_key().public_key();
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        self.keys.lock().await.insert(id, HeldKey { seed, public });
        Ok(NextSetKeyHandle::new(id))
    }

    async fn reveal_public_key(
        &self,
        handle: &NextSetKeyHandle,
    ) -> Result<SlhDsaPublicKey, NextSetCustodyError> {
        self.keys
            .lock()
            .await
            .get(&handle.id())
            .map(|key| key.public)
            .ok_or(NextSetCustodyError::HandleNotFound)
    }

    async fn destroy(&self, handle: &NextSetKeyHandle) -> Result<(), NextSetCustodyError> {
        self.keys
            .lock()
            .await
            .remove(&handle.id())
            .map(drop)
            .ok_or(NextSetCustodyError::HandleNotFound)
    }

    /// Refused: an in-memory custody is not the headless custody §9.7.4.1
    /// item 4 lets seal a copyable artifact.
    async fn seal_backup(
        &self,
        _handle: &NextSetKeyHandle,
        _request: BackupRequest,
    ) -> Result<BackupArtifact, NextSetCustodyError> {
        Err(NextSetCustodyError::MethodNotOffered)
    }

    /// Refused for the reason [`seal_backup`](Self::seal_backup) is.
    async fn restore(
        &self,
        _material: RestoreMaterial,
        _expected_commitment: [u8; 32],
        _purpose: RestorePurpose,
    ) -> Result<NextSetKeyHandle, NextSetCustodyError> {
        Err(NextSetCustodyError::MethodNotOffered)
    }

    fn custody_kind(&self) -> PreRotationCustodyKind {
        PreRotationCustodyKind::InMemory
    }

    fn copyable_declaration(&self) -> scp_did::CopyableDeclaration {
        scp_did::CopyableDeclaration::NotCopyable
    }

    fn custody_id(&self) -> [u8; 16] {
        self.custody_id
    }
}

// `scp_testing::next_set_custody_conformance!` runs the spec 16 §16.12.3a
// suite against this custody (`crates/scp-testing/src/conformance/next_set_custody.rs`).

#[cfg(test)]
mod tests {
    use super::InMemoryNextSetCustody;
    use crate::traits::{NextSetCustody, PreRotationCustodyKind};

    #[test]
    fn declares_the_in_memory_kind() {
        assert_eq!(
            InMemoryNextSetCustody::new().custody_kind(),
            PreRotationCustodyKind::InMemory
        );
    }

    #[test]
    fn each_custody_draws_its_own_id() {
        let first = InMemoryNextSetCustody::new();
        assert_eq!(first.custody_id(), first.custody_id());
        assert_ne!(
            first.custody_id(),
            InMemoryNextSetCustody::new().custody_id()
        );
    }
}
