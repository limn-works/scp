//! The erased signer a runtime command carries (ADR-049 Decision 7a).
//!
//! The actor holds no key material. A command that needs a signature carries
//! a [`CommandSigner`], an `Arc<dyn DynScpSigner>`; in production it wraps a
//! [`CustodySigner`] over the identity's `KeyCustody`. A handler runs its sync
//! prechecks, awaits [`CommandSigner::sign_bounded_ed25519`] once, and applies
//! the signed result in the same actor turn. A sign that does not answer
//! within [`SIGN_TIMEOUT`] is a custody failure of kind
//! [`CustodyFailureKind::TimedOut`] (`SCP-CRYPTO-4062`), never a transport
//! timeout.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use scp_crypto::{CustodyFailure, CustodyFailureKind, DynScpSigner, SigAlg, SignError};
use scp_platform::signer::CustodySigner;
use scp_platform::traits::KeyCustody;
use scp_protocol::context::ContextError;
use scp_protocol::crypto::canonical::PreimageDigest;

/// The signing budget of ADR-049 Decision 7a: the longest a handler waits on
/// custody for one signature before the turn fails with
/// [`CustodyFailureKind::TimedOut`].
pub const SIGN_TIMEOUT: Duration = Duration::from_secs(30);

/// The turn budget of an actor handler that signs through
/// [`CommandSigner::sign_bounded_ed25519`]:
/// the 30-second handler work budget plus [`SIGN_TIMEOUT`].
///
/// A plain 30-second handler budget would expire with the signing budget, so a
/// stalled custody would surface as the handler's `TransportTimeout` instead of
/// [`CustodyFailureKind::TimedOut`]. With this budget a single stalled sign
/// always fails first, as `SCP-CRYPTO-4062`. A turn whose several signs each
/// answer within [`SIGN_TIMEOUT`] but together outlast this budget still
/// reports the handler timeout. The budget stays below the caller's
/// [`REPLY_TIMEOUT`](crate::context::actor::REPLY_TIMEOUT), so the handler's
/// typed error reaches the caller before the caller stops waiting.
pub const SIGNING_HANDLER_TIMEOUT: Duration = Duration::from_secs(30 + SIGN_TIMEOUT.as_secs());

const _: () = assert!(SIGNING_HANDLER_TIMEOUT.as_secs() > SIGN_TIMEOUT.as_secs());
const _: () =
    assert!(SIGNING_HANDLER_TIMEOUT.as_secs() < crate::context::actor::REPLY_TIMEOUT.as_secs());

/// The signer a runtime command carries into the actor turn.
///
/// Cloning shares the underlying signer. `Debug` prints only the algorithm
/// and public key, never key material.
#[derive(Clone)]
pub struct CommandSigner(Arc<dyn DynScpSigner>);

impl CommandSigner {
    /// Wraps an erased signer.
    #[must_use]
    pub fn new(signer: Arc<dyn DynScpSigner>) -> Self {
        Self(signer)
    }

    /// Wraps a custody-backed signer, the production signer.
    #[must_use]
    pub fn from_custody<C: KeyCustody + 'static>(signer: CustodySigner<C>) -> Self {
        Self(Arc::new(signer))
    }

    /// A signer over a local Ed25519 key, for tests.
    #[cfg(any(test, feature = "testing"))]
    #[must_use]
    pub fn local_ed25519(key: ed25519_dalek::SigningKey) -> Self {
        Self(Arc::new(scp_crypto::LocalEd25519Signer::new(key)))
    }

    /// The signature algorithm the signer produces.
    #[must_use]
    pub fn algorithm(&self) -> SigAlg {
        self.0.algorithm()
    }

    /// The signer's public key bytes.
    #[must_use]
    pub fn public_key(&self) -> Vec<u8> {
        self.0.public_key()
    }

    /// The signer's public key as an Ed25519 verifying key.
    ///
    /// # Errors
    ///
    /// [`ContextError::CryptoFailed`] when the signer is not Ed25519 or its
    /// public key is not a valid Ed25519 point.
    pub fn verifying_key(&self) -> Result<ed25519_dalek::VerifyingKey, ContextError> {
        self.require_ed25519()?;
        let public_key = self.0.public_key();
        let bytes: [u8; 32] = public_key.as_slice().try_into().map_err(|_| {
            ContextError::CryptoFailed(format!(
                "Ed25519 signer public key is {} bytes, not 32",
                public_key.len()
            ))
        })?;
        ed25519_dalek::VerifyingKey::from_bytes(&bytes)
            .map_err(|e| ContextError::CryptoFailed(format!("invalid Ed25519 public key: {e}")))
    }
}

impl CommandSigner {
    /// Signs the 32-byte `digest` of an Ed25519-format artifact, waiting at
    /// most [`SIGN_TIMEOUT`].
    ///
    /// The key-type check and the bounded wait are one call, so no site can
    /// ask custody for a signature that the artifact's format cannot carry.
    /// The artifacts signed here (a vote, a checkpoint, a broadcast or inner
    /// envelope, a saga receipt, a divergence marker, a challenge record)
    /// fix Ed25519; an in-group artifact under the tree-key arm is signed
    /// with P-256 through [`CommandSigner::sign_bounded_p256`].
    ///
    /// # Errors
    ///
    /// - [`ContextError::CryptoFailed`] naming the algorithm when the signer
    ///   is not Ed25519; custody is not called.
    /// - [`ContextError::Custody`] with the custody's own kind when custody
    ///   refuses the sign.
    /// - [`ContextError::Custody`] with kind [`CustodyFailureKind::TimedOut`]
    ///   when custody does not answer within [`SIGN_TIMEOUT`].
    /// - [`ContextError::CryptoFailed`] for any other signer failure.
    pub async fn sign_bounded_ed25519(&self, digest: &[u8; 32]) -> Result<[u8; 64], ContextError> {
        self.require_ed25519()?;
        sign_bounded(self, digest).await
    }

    /// Signs the §9.5.1 canonical `digest` of a P-256 artifact as a
    /// prehash, waiting at most [`SIGN_TIMEOUT`], the budget
    /// [`Self::sign_bounded_ed25519`] has (`09-security-model.md` §9.5).
    ///
    /// `digest` is a [`PreimageDigest`], which only scp-protocol's §9.5.2
    /// preimage builders construct, so no caller hands custody 32 bytes of
    /// its own choosing. The signer hashes nothing: the digest's bytes are
    /// the value ECDSA signs, so the signature verifies under
    /// `scp_crypto::p256::verify_prehash_strict` over them.
    ///
    /// # Errors
    ///
    /// - [`ContextError::CryptoFailed`] naming the algorithm when the signer
    ///   is not ECDSA P-256; custody is not called.
    /// - [`ContextError::Custody`] with the custody's own kind when custody
    ///   refuses the sign.
    /// - [`ContextError::Custody`] with kind [`CustodyFailureKind::TimedOut`]
    ///   when custody does not answer within [`SIGN_TIMEOUT`]
    ///   (`SCP-CRYPTO-4062`).
    /// - [`ContextError::CryptoFailed`] for any other signer failure.
    pub async fn sign_bounded_p256(
        &self,
        digest: &PreimageDigest,
    ) -> Result<[u8; 64], ContextError> {
        self.require_p256()?;
        sign_bounded(self, digest.as_bytes()).await
    }

    /// Fails unless this signer makes ECDSA P-256 signatures.
    fn require_p256(&self) -> Result<(), ContextError> {
        if self.0.algorithm() == SigAlg::EcdsaP256Sha256 {
            Ok(())
        } else {
            Err(ContextError::CryptoFailed(format!(
                "signer algorithm is {:?}, not ECDSA P-256",
                self.0.algorithm()
            )))
        }
    }

    /// Fails unless this signer makes Ed25519 signatures.
    /// [`Self::sign_bounded_ed25519`] runs it before every sign; a site calls
    /// it directly only to reject a signer before work that precedes the sign.
    ///
    /// # Errors
    ///
    /// [`ContextError::CryptoFailed`] naming the signer's algorithm.
    pub fn require_ed25519(&self) -> Result<(), ContextError> {
        if self.0.algorithm() == SigAlg::Ed25519 {
            Ok(())
        } else {
            Err(ContextError::CryptoFailed(format!(
                "signer algorithm is {:?}, not Ed25519",
                self.0.algorithm()
            )))
        }
    }
}

/// A checkpoint signed outside an actor turn (the bridges'
/// `event_log_checkpoint`) signs through the same bounded, key-type-checked
/// call as every actor-path sign, so a custody that never answers fails with
/// `SCP-CRYPTO-4062` after [`SIGN_TIMEOUT`].
#[async_trait::async_trait]
impl scp_event_log::EventLogSigner for CommandSigner {
    async fn sign(&self, message: &[u8]) -> Result<Vec<u8>, CustodyFailure> {
        let digest: &[u8; 32] = message.try_into().map_err(|_| CustodyFailure {
            kind: CustodyFailureKind::Failed,
            detail: format!(
                "checkpoint signing input is {} bytes, not a 32-byte digest",
                message.len()
            ),
        })?;
        match self.sign_bounded_ed25519(digest).await {
            Ok(signature) => Ok(signature.to_vec()),
            Err(ContextError::Custody(failure)) => Err(failure),
            Err(other) => Err(CustodyFailure {
                kind: CustodyFailureKind::Failed,
                detail: other.to_string(),
            }),
        }
    }
}

impl fmt::Debug for CommandSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CommandSigner")
            .field("algorithm", &self.0.algorithm())
            .field("public_key", &hex::encode(self.0.public_key()))
            .finish_non_exhaustive()
    }
}

/// Signs `digest` through `signer`, waiting at most [`SIGN_TIMEOUT`]. Private:
/// every caller goes through [`CommandSigner::sign_bounded_ed25519`] or
/// [`CommandSigner::sign_bounded_p256`], each of which checks the key type
/// first.
///
/// # Errors
///
/// - [`ContextError::Custody`] with the custody's own kind when custody
///   refuses the sign.
/// - [`ContextError::Custody`] with kind [`CustodyFailureKind::TimedOut`]
///   when custody does not answer within [`SIGN_TIMEOUT`].
/// - [`ContextError::CryptoFailed`] for any other signer failure.
async fn sign_bounded(signer: &CommandSigner, digest: &[u8; 32]) -> Result<[u8; 64], ContextError> {
    match tokio::time::timeout(SIGN_TIMEOUT, signer.0.sign_boxed(digest)).await {
        Ok(Ok(signature)) => Ok(signature),
        Ok(Err(SignError::Custody(failure))) => Err(ContextError::Custody(failure)),
        Ok(Err(e)) => Err(ContextError::CryptoFailed(e.to_string())),
        Err(_) => Err(custody_timed_out("sign")),
    }
}

/// Test-only reach into [`custody_timed_out`] for tests outside this crate.
/// Compiled only under `testing`, so no production or bridge build
/// reaches it (ADR-070 §4).
#[cfg(any(test, feature = "testing"))]
#[must_use]
pub fn custody_timed_out_for_test(operation: &'static str) -> ContextError {
    custody_timed_out(operation)
}

/// The failure of a custody call that did not answer within [`SIGN_TIMEOUT`]:
/// [`ContextError::Custody`] of kind [`CustodyFailureKind::TimedOut`]
/// (`SCP-CRYPTO-4062`). `operation` names the call in the detail. Every
/// custody budget in the runtime builds its timeout through this function.
#[must_use]
pub(crate) fn custody_timed_out(operation: &'static str) -> ContextError {
    ContextError::Custody(CustodyFailure {
        kind: CustodyFailureKind::TimedOut,
        detail: format!("custody did not answer {operation} within {SIGN_TIMEOUT:?}"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey, Verifier};
    use scp_crypto::{ScpSigner, SignFuture};
    use std::future::Future;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    /// The digest of an epoch advance to `epoch`, a §9.5.2 preimage, the
    /// only kind of value `sign_bounded_p256` takes.
    fn advance_digest(
        epoch: u64,
    ) -> Result<PreimageDigest, scp_protocol::crypto::sender_keys::SenderKeyError> {
        use scp_protocol::crypto::sender_keys::in_group::{
            EpochAdvancePreimage, epoch_advance_digest,
        };
        epoch_advance_digest(&EpochAdvancePreimage {
            context_id: "ctx:signer",
            sender_did: "scp:signer",
            epoch,
            signer_key_ref: scp_did::SigningKeyId::Active,
        })
    }

    /// A signer whose sign never completes, of algorithm `.0`.
    struct NeverReadySigner(SigAlg);

    impl ScpSigner for NeverReadySigner {
        fn algorithm(&self) -> SigAlg {
            self.0
        }

        fn public_key(&self) -> Vec<u8> {
            vec![0; 32]
        }

        fn sign(
            &self,
            _digest: &[u8; 32],
        ) -> impl Future<Output = Result<[u8; 64], SignError>> + Send {
            std::future::pending()
        }
    }

    /// A signer that refuses with a fixed custody kind, or with a backend
    /// error when the kind is `None`.
    struct RefusingSigner(Option<CustodyFailureKind>);

    impl DynScpSigner for RefusingSigner {
        fn algorithm(&self) -> SigAlg {
            SigAlg::Ed25519
        }

        fn public_key(&self) -> Vec<u8> {
            vec![0; 32]
        }

        fn sign_boxed<'a>(&'a self, _digest: &'a [u8; 32]) -> SignFuture<'a> {
            let error = self.0.map_or_else(
                || SignError::Backend("backend down".to_owned()),
                |kind| {
                    SignError::Custody(CustodyFailure {
                        kind,
                        detail: "refused".to_owned(),
                    })
                },
            );
            Box::pin(async move { Err(error) })
        }
    }

    /// A signer whose public key is not 32 bytes.
    struct ShortKeySigner;

    impl DynScpSigner for ShortKeySigner {
        fn algorithm(&self) -> SigAlg {
            SigAlg::Ed25519
        }

        fn public_key(&self) -> Vec<u8> {
            vec![1; 31]
        }

        fn sign_boxed<'a>(&'a self, _digest: &'a [u8; 32]) -> SignFuture<'a> {
            Box::pin(async { Err(SignError::Backend("unused".to_owned())) })
        }
    }

    /// A sign past the budget is a custody failure of kind `TimedOut`, not a
    /// transport timeout.
    #[tokio::test(start_paused = true)]
    async fn sign_bounded_times_out() {
        let signer = CommandSigner::new(Arc::new(NeverReadySigner(SigAlg::Ed25519)));
        let started = tokio::time::Instant::now();
        let result = signer.sign_bounded_ed25519(&[1; 32]).await;
        assert!(started.elapsed() >= SIGN_TIMEOUT);
        assert!(
            matches!(
                &result,
                Err(ContextError::Custody(CustodyFailure { kind: CustodyFailureKind::TimedOut, detail }))
                    if detail == "custody did not answer sign within 30s"
            ),
            "{result:?}"
        );
    }

    /// A custody refusal keeps its kind and detail; any other signer failure
    /// is `CryptoFailed`.
    #[tokio::test]
    async fn sign_bounded_keeps_custody_kind() {
        for kind in [
            CustodyFailureKind::KeyNotFound,
            CustodyFailureKind::PseudonymRejected,
            CustodyFailureKind::StorageClosed,
            CustodyFailureKind::StorageLockHeld,
            CustodyFailureKind::Failed,
        ] {
            let signer = CommandSigner::new(Arc::new(RefusingSigner(Some(kind))));
            let result = signer.sign_bounded_ed25519(&[2; 32]).await;
            assert!(
                matches!(
                    &result,
                    Err(ContextError::Custody(failure))
                        if failure.kind == kind && failure.detail == "refused"
                ),
                "{result:?}"
            );
        }
        let signer = CommandSigner::new(Arc::new(RefusingSigner(None)));
        let result = signer.sign_bounded_ed25519(&[2; 32]).await;
        assert!(
            matches!(
                &result,
                Err(ContextError::CryptoFailed(detail))
                    if detail == "signing backend failed: backend down"
            ),
            "{result:?}"
        );
    }

    #[tokio::test]
    async fn sign_bounded_signs_through_local_signer() -> TestResult {
        let key = SigningKey::from_bytes(&[9; 32]);
        let signer = CommandSigner::local_ed25519(key.clone());
        let digest = [3u8; 32];
        let signature = signer.sign_bounded_ed25519(&digest).await?;
        assert_eq!(signature, key.sign(&digest).to_bytes());
        let verifying_key = signer.verifying_key()?;
        assert_eq!(verifying_key, key.verifying_key());
        verifying_key.verify(&digest, &ed25519_dalek::Signature::from_bytes(&signature))?;
        Ok(())
    }

    #[test]
    fn command_signer_debug_redacts() {
        let key = SigningKey::from_bytes(&[0x5A; 32]);
        let signer = CommandSigner::local_ed25519(key.clone());
        let rendered = format!("{signer:?}");
        assert!(rendered.contains(&hex::encode(key.verifying_key().to_bytes())));
        assert!(!rendered.contains(&hex::encode(key.to_bytes())));
        assert!(!rendered.contains(&format!("{:?}", key.to_bytes())));
    }

    /// A checkpoint signed through a destroyed key fails with a typed
    /// key-not-found custody failure, which every bridge reports as
    /// `SCP-CRYPTO-4006`.
    #[tokio::test]
    async fn checkpoint_with_a_destroyed_key_is_custody_key_not_found() -> TestResult {
        use scp_platform::testing::InMemoryKeyCustody;
        use scp_platform::traits::KeyType;

        let custody = Arc::new(InMemoryKeyCustody::new());
        let key = custody.generate_keypair(KeyType::Ed25519).await?;
        let signer = CommandSigner::from_custody(
            CustodySigner::new(Arc::clone(&custody), key, SigAlg::Ed25519).await?,
        );
        custody.destroy_key(&key).await?;
        let log = scp_event_log::EventLog::new("ctx-checkpoint-custody".to_owned());
        let result = scp_event_log::checkpoint::generate_checkpoint(
            &log,
            &scp_did::DID::from("did:dht:alice"),
            1,
            &signer,
        )
        .await;
        assert!(
            matches!(&result, Err(scp_event_log::EventLogError::Custody(failure)) if failure.is_key_not_found()),
            "expected EventLogError::Custody key-not-found, got {result:?}"
        );
        Ok(())
    }

    /// A checkpoint whose custody never answers fails with kind `TimedOut`
    /// (`SCP-CRYPTO-4062`) at [`SIGN_TIMEOUT`], not after an unbounded wait.
    #[tokio::test(start_paused = true)]
    async fn checkpoint_with_a_stalled_custody_times_out() {
        let signer = CommandSigner::new(Arc::new(NeverReadySigner(SigAlg::Ed25519)));
        let log = scp_event_log::EventLog::new("ctx-checkpoint-stall".to_owned());
        let started = tokio::time::Instant::now();
        let result = scp_event_log::checkpoint::generate_checkpoint(
            &log,
            &scp_did::DID::from("did:dht:alice"),
            1,
            &signer,
        )
        .await;
        assert!(
            matches!(
                &result,
                Err(scp_event_log::EventLogError::Custody(CustodyFailure {
                    kind: CustodyFailureKind::TimedOut,
                    ..
                }))
            ),
            "{result:?}"
        );
        assert!(started.elapsed() >= SIGN_TIMEOUT);
        assert!(started.elapsed() < SIGN_TIMEOUT + Duration::from_secs(1));
    }

    /// A checkpoint signing input that is not a 32-byte digest is refused
    /// before custody is asked.
    #[tokio::test]
    async fn event_log_sign_refuses_a_non_digest_input() {
        let signer = CommandSigner::new(Arc::new(RefusingSigner(None)));
        let result = scp_event_log::EventLogSigner::sign(&signer, &[0; 31]).await;
        assert!(
            matches!(
                &result,
                Err(CustodyFailure { kind: CustodyFailureKind::Failed, detail }) if detail.contains("31 bytes")
            ),
            "{result:?}"
        );
    }

    /// A P-256 custody key signs the digest as a prehash: the signature
    /// verifies under the custody's public key over the digest itself, and
    /// not over a second digest.
    #[tokio::test]
    async fn sign_bounded_p256_verifies_under_custody_key() -> TestResult {
        use scp_crypto::p256::{P256PublicKey, verify_prehash_strict};
        use scp_platform::testing::InMemoryKeyCustody;
        use scp_platform::traits::KeyType;

        let custody = Arc::new(InMemoryKeyCustody::new());
        let handle = custody.generate_keypair(KeyType::P256Signing).await?;
        let public_key = custody.public_key(&handle).await?;
        let signer = CommandSigner::from_custody(
            CustodySigner::new(Arc::clone(&custody), handle, SigAlg::EcdsaP256Sha256).await?,
        );
        let digest = advance_digest(1)?;
        let signature = signer.sign_bounded_p256(&digest).await?;
        let point = P256PublicKey::from_sec1(public_key.as_bytes())?;
        verify_prehash_strict(&point, digest.as_bytes(), &signature)?;
        assert!(verify_prehash_strict(&point, advance_digest(2)?.as_bytes(), &signature).is_err());
        Ok(())
    }

    /// A P-256 sign past the budget is a custody failure of kind `TimedOut`
    /// (`SCP-CRYPTO-4062`) at [`SIGN_TIMEOUT`], the Ed25519 budget.
    #[tokio::test(start_paused = true)]
    async fn sign_bounded_p256_times_out() {
        let signer = CommandSigner::new(Arc::new(NeverReadySigner(SigAlg::EcdsaP256Sha256)));
        let digest = advance_digest(1).map_err(|e| e.to_string());
        let started = tokio::time::Instant::now();
        let result = match digest {
            Ok(digest) => signer.sign_bounded_p256(&digest).await,
            Err(e) => Err(ContextError::CryptoFailed(e)),
        };
        assert!(started.elapsed() >= SIGN_TIMEOUT);
        assert!(started.elapsed() < SIGN_TIMEOUT + Duration::from_secs(1));
        assert!(
            matches!(
                &result,
                Err(ContextError::Custody(CustodyFailure { kind: CustodyFailureKind::TimedOut, detail }))
                    if detail == "custody did not answer sign within 30s"
            ),
            "{result:?}"
        );
    }

    /// An Ed25519 signer is refused before custody is asked: the signer
    /// below never answers, so a call that reached it would time out.
    #[tokio::test(start_paused = true)]
    async fn sign_bounded_p256_refuses_ed25519_signer() {
        let signer = CommandSigner::new(Arc::new(NeverReadySigner(SigAlg::Ed25519)));
        let result = match advance_digest(1) {
            Ok(digest) => signer.sign_bounded_p256(&digest).await,
            Err(e) => Err(ContextError::CryptoFailed(e.to_string())),
        };
        assert!(
            matches!(
                &result,
                Err(ContextError::CryptoFailed(detail))
                    if detail == "signer algorithm is Ed25519, not ECDSA P-256"
            ),
            "{result:?}"
        );
    }

    #[test]
    fn verifying_key_rejects_wrong_length() {
        let result = CommandSigner::new(Arc::new(ShortKeySigner)).verifying_key();
        assert!(
            matches!(result, Err(ContextError::CryptoFailed(ref detail)) if detail == "Ed25519 signer public key is 31 bytes, not 32"),
            "{result:?}"
        );
    }
}
