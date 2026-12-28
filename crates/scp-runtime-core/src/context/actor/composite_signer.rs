//! The composite signer a runtime path carries (ADR-049 Decision 7a,
//! `09-security-model.md` §9.5).
//!
//! A [`CompositeCommandSigner`] wraps an `Arc<dyn DynCompositeSigner>`: the
//! identity's `id-MLDSA87-ECDSA-P384-SHA512` key, in production a
//! [`CompositeCustodySigner`] over its `KeyCustody`. It signs the whole
//! §9.5.1 preimage under the context string of its role and waits at most
//! [`SIGN_TIMEOUT`]; a sign that does not answer in time is a custody failure
//! of kind [`CustodyFailureKind::TimedOut`](scp_crypto::CustodyFailureKind::TimedOut)
//! (`SCP-CRYPTO-4062`).
//!
//! It is its own type beside the Ed25519 [`CommandSigner`], which main's
//! production paths carry until SCP-406 swaps them; no signer carries both
//! algorithms.
//!
//! [`CommandSigner`]: super::signer::CommandSigner

use std::fmt;
use std::sync::Arc;

use scp_crypto::composite::CompositePublicKey;
use scp_crypto::signature_field::ScpSignature;
use scp_crypto::{DynCompositeSigner, SignError, SignatureContext};
use scp_platform::signer::CompositeCustodySigner;
use scp_platform::traits::KeyCustody;
use scp_protocol::context::ContextError;
use scp_protocol::crypto::canonical::SignedPreimage;

use super::signer::{SIGN_TIMEOUT, custody_timed_out};

/// The composite signer a runtime path carries: the identity's composite
/// key (`09-security-model.md` §9.5).
///
/// Cloning shares the underlying signer. `Debug` prints only the public
/// key's `key_id`, never key material.
#[derive(Clone)]
pub struct CompositeCommandSigner(Arc<dyn DynCompositeSigner>);

impl CompositeCommandSigner {
    /// Wraps an erased signer.
    #[must_use]
    pub fn new(signer: Arc<dyn DynCompositeSigner>) -> Self {
        Self(signer)
    }

    /// Wraps a custody-backed signer, the production signer.
    #[must_use]
    pub fn from_custody<C: KeyCustody + 'static>(signer: CompositeCustodySigner<C>) -> Self {
        Self(Arc::new(signer))
    }

    /// The composite public key every signature of this signer verifies
    /// under.
    #[must_use]
    pub fn public_key(&self) -> &CompositePublicKey {
        self.0.public_key()
    }

    /// Signs the §9.5.1 `preimage` of an `#active`-signed artifact under
    /// `SCP-ACTIVE-SIGNATURE-V1`, waiting at most [`SIGN_TIMEOUT`].
    ///
    /// `preimage` is a [`SignedPreimage`], which only scp-protocol's §9.5.2
    /// preimage builders construct, so no caller hands custody a digest or
    /// bytes of its own choosing: the composite signs the whole preimage
    /// (§9.5, "the signature adds no SHA-256 step of its own").
    ///
    /// # Errors
    ///
    /// As [`Self::sign_bounded_message`].
    pub async fn sign_bounded(
        &self,
        preimage: &SignedPreimage,
    ) -> Result<ScpSignature, ContextError> {
        self.sign_bounded_message(preimage.as_bytes(), SignatureContext::Active)
            .await
    }

    /// Signs `message` under `context`, waiting at most [`SIGN_TIMEOUT`].
    ///
    /// For a message no scp-protocol builder produces: a preimage another
    /// crate defines (a KeyPackage attestation's), or one signed under a
    /// context other than `#active` (a host record's).
    /// A §9.5.2 artifact signs through [`Self::sign_bounded`].
    ///
    /// # Errors
    ///
    /// - [`ContextError::Custody`] with the custody's own kind when custody
    ///   refuses the sign.
    /// - [`ContextError::Custody`] with kind [`scp_crypto::CustodyFailureKind::TimedOut`]
    ///   when custody does not answer within [`SIGN_TIMEOUT`]
    ///   (`SCP-CRYPTO-4062`).
    /// - [`ContextError::CryptoFailed`] for any other signer failure.
    pub async fn sign_bounded_message(
        &self,
        message: &[u8],
        context: SignatureContext,
    ) -> Result<ScpSignature, ContextError> {
        match tokio::time::timeout(SIGN_TIMEOUT, self.0.sign_boxed(message, context)).await {
            Ok(Ok(signature)) => Ok(signature),
            Ok(Err(SignError::Custody(failure))) => Err(ContextError::Custody(failure)),
            Ok(Err(e)) => Err(ContextError::CryptoFailed(e.to_string())),
            Err(_) => Err(custody_timed_out("sign")),
        }
    }
}

impl fmt::Debug for CompositeCommandSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let key_id = self.0.public_key().key_id();
        f.debug_struct("CompositeCommandSigner")
            .field("key_id", &hex::encode(key_id.as_bytes()))
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use scp_crypto::composite::CompositeSigningKey;
    use scp_crypto::seed::CompositeSeed;
    use std::time::Duration;

    use scp_crypto::{CompositeSignFuture, CustodyFailure, CustodyFailureKind};
    use zeroize::Zeroizing;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    /// The composite key of a fixed seed.
    fn key(byte: u8) -> Result<CompositeSigningKey, Box<dyn std::error::Error>> {
        Ok(CompositeSeed::from_bytes(&Zeroizing::new([byte; 32]))?.signing_key()?)
    }

    /// The preimage of an epoch advance to `epoch`, a §9.5.2 preimage, the
    /// only kind of value `sign_bounded` takes.
    fn advance_preimage(
        epoch: u64,
    ) -> Result<SignedPreimage, scp_protocol::crypto::sender_keys::SenderKeyError> {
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

    /// A signer whose sign never completes.
    struct NeverReadySigner(CompositePublicKey);

    impl DynCompositeSigner for NeverReadySigner {
        fn public_key(&self) -> &CompositePublicKey {
            &self.0
        }

        fn sign_boxed<'a>(
            &'a self,
            _preimage: &'a [u8],
            _context: SignatureContext,
        ) -> CompositeSignFuture<'a> {
            Box::pin(std::future::pending())
        }
    }

    /// A signer that refuses with a fixed custody kind, or with a backend
    /// error when the kind is `None`.
    struct RefusingSigner(CompositePublicKey, Option<CustodyFailureKind>);

    impl DynCompositeSigner for RefusingSigner {
        fn public_key(&self) -> &CompositePublicKey {
            &self.0
        }

        fn sign_boxed<'a>(
            &'a self,
            _preimage: &'a [u8],
            _context: SignatureContext,
        ) -> CompositeSignFuture<'a> {
            let error = self.1.map_or_else(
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

    /// A sign past the budget is a custody failure of kind `TimedOut`, not a
    /// transport timeout.
    #[tokio::test(start_paused = true)]
    async fn sign_bounded_times_out() -> TestResult {
        let signer = CompositeCommandSigner::new(Arc::new(NeverReadySigner(key(1)?.public_key())));
        let preimage = advance_preimage(1)?;
        let started = tokio::time::Instant::now();
        let result = signer.sign_bounded(&preimage).await;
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
        Ok(())
    }

    /// A custody refusal keeps its kind and detail; any other signer failure
    /// is `CryptoFailed`.
    #[tokio::test]
    async fn sign_bounded_keeps_custody_kind() -> TestResult {
        let public_key = key(2)?.public_key();
        let preimage = advance_preimage(2)?;
        for kind in [
            CustodyFailureKind::KeyNotFound,
            CustodyFailureKind::PseudonymRejected,
            CustodyFailureKind::StorageClosed,
            CustodyFailureKind::StorageLockHeld,
            CustodyFailureKind::Failed,
        ] {
            let signer = CompositeCommandSigner::new(Arc::new(RefusingSigner(
                public_key.clone(),
                Some(kind),
            )));
            let result = signer.sign_bounded(&preimage).await;
            assert!(
                matches!(
                    &result,
                    Err(ContextError::Custody(failure))
                        if failure.kind == kind && failure.detail == "refused"
                ),
                "{result:?}"
            );
        }
        let signer = CompositeCommandSigner::new(Arc::new(RefusingSigner(public_key, None)));
        let result = signer.sign_bounded(&preimage).await;
        assert!(
            matches!(
                &result,
                Err(ContextError::CryptoFailed(detail))
                    if detail == "signing backend failed: backend down"
            ),
            "{result:?}"
        );
        Ok(())
    }

    /// `sign_bounded` signs the whole preimage under the `#active` context:
    /// the signature verifies there, and not over the preimage's SHA-256, not
    /// under the host context, and not over another preimage.
    #[tokio::test]
    async fn sign_bounded_signs_the_whole_preimage_under_active() -> TestResult {
        use sha2::{Digest, Sha256};
        let key = key(9)?;
        let public_key = key.public_key();
        let signer = CompositeCommandSigner::new(Arc::new(key));
        assert_eq!(signer.public_key(), &public_key);
        let preimage = advance_preimage(3)?;
        let signature = signer.sign_bounded(&preimage).await?;
        scp_crypto::composite::verify(
            &public_key,
            preimage.as_bytes(),
            SignatureContext::Active,
            signature.signature(),
        )?;
        let digest = Sha256::digest(preimage.as_bytes());
        assert!(
            scp_crypto::composite::verify(
                &public_key,
                &digest,
                SignatureContext::Active,
                signature.signature()
            )
            .is_err()
        );
        assert!(
            scp_crypto::composite::verify(
                &public_key,
                preimage.as_bytes(),
                SignatureContext::Host,
                signature.signature()
            )
            .is_err()
        );
        assert!(
            scp_crypto::composite::verify(
                &public_key,
                advance_preimage(4)?.as_bytes(),
                SignatureContext::Active,
                signature.signature()
            )
            .is_err()
        );
        Ok(())
    }

    /// `sign_bounded_message` passes the context it is given to the signer.
    #[tokio::test]
    async fn sign_bounded_message_signs_under_the_named_context() -> TestResult {
        let key = key(10)?;
        let public_key = key.public_key();
        let signer = CompositeCommandSigner::new(Arc::new(key));
        let signature = signer
            .sign_bounded_message(b"a message", SignatureContext::Host)
            .await?;
        scp_crypto::composite::verify(
            &public_key,
            b"a message",
            SignatureContext::Host,
            signature.signature(),
        )?;
        assert!(
            scp_crypto::composite::verify(
                &public_key,
                b"a message",
                SignatureContext::Active,
                signature.signature()
            )
            .is_err()
        );
        Ok(())
    }

    /// `Debug` prints the key id, never seed or key bytes.
    #[test]
    fn command_signer_debug_redacts() -> TestResult {
        let seed = Zeroizing::new([0x5A; 32]);
        let key = CompositeSeed::from_bytes(&seed)?.signing_key()?;
        let key_id = key.public_key().key_id();
        let signer = CompositeCommandSigner::new(Arc::new(key));
        let rendered = format!("{signer:?}");
        assert!(rendered.contains(&hex::encode(key_id.as_bytes())));
        assert!(!rendered.contains(&hex::encode(seed.as_slice())));
        assert!(!rendered.contains(&hex::encode(&signer.public_key().as_bytes()[..64])));
        Ok(())
    }

    /// A custody composite key signs through `CompositeCustodySigner`: the signature
    /// verifies under the custody's composite public key over the preimage.
    #[tokio::test]
    async fn sign_bounded_verifies_under_custody_key() -> TestResult {
        use scp_platform::testing::InMemoryKeyCustody;
        use scp_platform::traits::KeyType;

        let custody = Arc::new(InMemoryKeyCustody::new());
        let handle = custody.generate_keypair(KeyType::CompositeSigning).await?;
        let public_key =
            CompositePublicKey::from_bytes(custody.public_key(&handle).await?.as_bytes())?;
        let signer = CompositeCommandSigner::from_custody(
            CompositeCustodySigner::new(Arc::clone(&custody), handle).await?,
        );
        let preimage = advance_preimage(1)?;
        let signature = signer.sign_bounded(&preimage).await?;
        scp_crypto::composite::verify(
            &public_key,
            preimage.as_bytes(),
            SignatureContext::Active,
            signature.signature(),
        )?;
        assert!(
            scp_crypto::composite::verify(
                &public_key,
                advance_preimage(2)?.as_bytes(),
                SignatureContext::Active,
                signature.signature()
            )
            .is_err()
        );
        Ok(())
    }
}
