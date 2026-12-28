//! The one signer contract every key-event member signs through: a root
//! member, a K′ member or a next-set member (§9.7.4.2 R10, "A device signs
//! only a legal event at the head it holds").
//!
//! [`KeyEventSigner`] hands a substrate one of two messages, each computed
//! here in Rust, with the context string it signs under: a checked change's
//! whole signed preimage, `"SCP-KEL-EVENT-V1:"` included (§9.7.4.2 R13), or a
//! [`CustodyProbe`]'s 53-byte message (§9.7.4.1 item 5, step d). Its one
//! change input is a [`SigningChange`], which only
//! [`HeldHead::check_next`](crate::HeldHead::check_next) and
//! [`SigningChange::inception`] construct, so no signer receives bytes a
//! caller assembled.
//!
//! The contract lives in this crate, which depends on no platform crate, so
//! the ADR-057 in-browser client implements it directly.

use core::future::Future;

use rand_core::RngCore;
use scp_crypto::SignatureContext;
use scp_crypto::key_id::{SigningAlgorithm, SigningPublicKey};
use scp_crypto::signature_field::ScpSignature;
use scp_crypto::slh_dsa::SlhDsaSignature;

use crate::constants::CUSTODY_PROBE_SEPARATOR;
use crate::signature::verify_under;
use crate::validate::SigningChange;
use crate::{IndexedSignature, IndexedSignatureError};

/// The bytes of a [`CustodyProbe`]'s message: `"SCP-CUSTODY-PROBE-V1:"`
/// followed by the 32-byte nonce, 53 bytes (§9.7.4.1 item 5, step d).
pub const CUSTODY_PROBE_MESSAGE_LEN: usize = CUSTODY_PROBE_SEPARATOR.len() + 32;

/// `Send` on every target but `wasm32`, and no bound on `wasm32`.
///
/// A [`KeyEventSigner`]'s futures carry this bound. A native signer's future
/// crosses threads on a multi-threaded runtime, so it must be `Send`. The
/// browser client's signer awaits a wasm-bindgen `JsFuture`, which is not
/// `Send`, and wasm32 runs on one thread.
#[cfg(not(target_arch = "wasm32"))]
pub trait MaybeSend: Send {}
#[cfg(not(target_arch = "wasm32"))]
impl<T: Send + ?Sized> MaybeSend for T {}

/// `Send` on every target but `wasm32`, and no bound on `wasm32`.
///
/// A [`KeyEventSigner`]'s futures carry this bound. A native signer's future
/// crosses threads on a multi-threaded runtime, so it must be `Send`. The
/// browser client's signer awaits a wasm-bindgen `JsFuture`, which is not
/// `Send`, and wasm32 runs on one thread.
#[cfg(target_arch = "wasm32")]
pub trait MaybeSend {}
#[cfg(target_arch = "wasm32")]
impl<T: ?Sized> MaybeSend for T {}

/// A custody that signs as a key-event member (§9.7.4.2 R10).
///
/// `Member` names one key the custody holds. Neither method has a default
/// body, so an implementor that omits one does not compile.
pub trait KeyEventSigner {
    /// The custody's name for one of its key-event keys.
    type Member;

    /// Signs `change` with `member` under `context`.
    ///
    /// The message is [`SigningChange::signed_preimage`], the change's whole
    /// signed preimage. `context` is `SignatureContext::Root` for a root,
    /// K′ or standing-root member's composite key and
    /// `SignatureContext::Recovery` for a pre-rotation key's SLH-DSA
    /// signature (§9.5), the context
    /// [`key_event_context`](crate::key_event_context) gives the algorithm
    /// field 7 names for the member's index. A member whose key cannot sign
    /// under `context` refuses with [`KeyEventSignError::WrongKeyType`].
    ///
    /// # Errors
    ///
    /// [`KeyEventSignError`] naming why `member` did not sign.
    fn sign_change(
        &self,
        member: &Self::Member,
        change: &SigningChange,
        context: SignatureContext,
    ) -> impl Future<Output = Result<IndexedSignature, KeyEventSignError>> + MaybeSend;

    /// Signs `probe` with `member`: §9.7.4.1 item 5's reachability
    /// confirmation.
    ///
    /// The message is [`CustodyProbe::message`], signed under
    /// `SignatureContext::Root` by a composite key and under
    /// `SignatureContext::Recovery` by an SLH-DSA key
    /// ([`CustodyProbe::context`]).
    ///
    /// # Errors
    ///
    /// [`KeyEventSignError`] naming why `member` did not sign.
    fn sign_probe(
        &self,
        member: &Self::Member,
        probe: &CustodyProbe,
    ) -> impl Future<Output = Result<ProbeSignature, KeyEventSignError>> + MaybeSend;
}

/// The custody-reachability probe of §9.7.4.1 item 5, step d: one test
/// signature over bytes no key-event signature covers.
///
/// Its separator `"SCP-CUSTODY-PROBE-V1:"` differs from the key-event
/// preimage separator, so no probe message equals a key event's signed
/// preimage, and a probe signature is never a key-event signature.
///
/// [`fresh`](Self::fresh) draws the nonce from the operating system's random
/// source and is the only constructor production code can reach, because
/// step d requires "32 fresh random bytes". `new`, which takes the nonce from
/// its caller for known-answer tests, compiles only under `cfg(test)` or the
/// `testing` feature. A probe is neither `Clone` nor `Copy`, so each probe a
/// ceremony signs comes from its own `fresh` call.
///
/// Without the `testing` feature no caller picks the nonce. A build that
/// unifies `testing` in, as a test build whose dev-dependencies enable it
/// does, compiles the same lines as the positive control.
///
#[cfg_attr(not(feature = "testing"), doc = "```compile_fail,E0599")]
#[cfg_attr(feature = "testing", doc = "```")]
/// let probe = scp_kel::CustodyProbe::new([0; 32]);
/// assert_eq!(probe.message().len(), 53);
/// ```
///
/// ```compile_fail,E0599
/// // A probe cannot be duplicated and signed twice.
/// let probe = scp_kel::CustodyProbe::fresh()?;
/// let again = probe.clone();
/// # Ok::<(), scp_kel::ProbeNonceError>(())
/// ```
#[derive(Debug, PartialEq, Eq)]
pub struct CustodyProbe {
    nonce: [u8; 32],
}

impl CustodyProbe {
    /// A probe over 32 bytes drawn from the operating system's random source.
    ///
    /// # Errors
    ///
    /// [`ProbeNonceError`] when the random source fails. The probe is never
    /// built from a fallback nonce.
    pub fn fresh() -> Result<Self, ProbeNonceError> {
        let mut nonce = [0u8; 32];
        rand_core::OsRng
            .try_fill_bytes(&mut nonce)
            .map_err(|error| ProbeNonceError(error.to_string()))?;
        Ok(Self { nonce })
    }

    /// A probe over `nonce`, for tests that fix the probe's message.
    ///
    /// A ceremony calls [`fresh`](Self::fresh): a repeated nonce yields a
    /// message the key has already signed, and a stored signature over that
    /// message shows only that the key was reachable once.
    #[cfg(any(test, feature = "testing"))]
    #[must_use]
    pub const fn new(nonce: [u8; 32]) -> Self {
        Self { nonce }
    }

    /// The message a member signs: the 53 bytes
    /// `"SCP-CUSTODY-PROBE-V1:" ‖ nonce` (§9.7.4.1 item 5, step d).
    #[must_use]
    pub const fn message(&self) -> [u8; CUSTODY_PROBE_MESSAGE_LEN] {
        let mut message = [0u8; CUSTODY_PROBE_MESSAGE_LEN];
        let (separator, nonce) = message.split_at_mut(CUSTODY_PROBE_SEPARATOR.len());
        separator.copy_from_slice(CUSTODY_PROBE_SEPARATOR);
        nonce.copy_from_slice(&self.nonce);
        message
    }

    /// The context a key of `algorithm` signs the probe under: the context
    /// that key signs a key event under, `SignatureContext::Root` for a
    /// composite key and `SignatureContext::Recovery` for an SLH-DSA key
    /// (§9.5).
    #[must_use]
    pub const fn context(algorithm: SigningAlgorithm) -> SignatureContext {
        crate::signature::key_event_context(algorithm)
    }
}

/// The operating system's random source failed, so
/// [`CustodyProbe::fresh`] built no probe.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("the operating system's random source failed: {0}")]
pub struct ProbeNonceError(String);

/// A signature over a [`CustodyProbe`]: a composite signature or an
/// SLH-DSA-SHA2-192s signature over [`CustodyProbe::message`].
///
/// It is a type of its own, with no conversion to or from
/// [`IndexedSignature`], so a probe signature cannot be placed in a key
/// event's signature field. [`verify`](Self::verify) is its only check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeSignature(IndexedSignature);

impl ProbeSignature {
    /// A composite probe signature in its 4,732-byte field.
    #[must_use]
    pub const fn composite(signature: ScpSignature) -> Self {
        Self(IndexedSignature::Composite(signature))
    }

    /// An SLH-DSA-SHA2-192s probe signature.
    #[must_use]
    pub fn slh_dsa(signature: &SlhDsaSignature) -> Self {
        Self(IndexedSignature::from(signature))
    }

    /// The algorithm this signature is of.
    #[must_use]
    pub const fn algorithm(&self) -> SigningAlgorithm {
        self.0.algorithm()
    }

    /// Checks this signature against `probe` and `key`, the public key the
    /// commitment covers or the root member's key (§9.7.4.1 item 5, step d:
    /// "verified against the public key the commitment covers").
    ///
    /// The message is recomputed from `probe`, and the signature verifies
    /// under the context [`CustodyProbe::context`] gives `key`'s algorithm,
    /// so a signature over a key event, or under another context, fails.
    ///
    /// # Errors
    ///
    /// The [`IndexedSignatureError`] naming the first check that fails.
    pub fn verify(
        &self,
        probe: &CustodyProbe,
        key: &SigningPublicKey,
    ) -> Result<(), IndexedSignatureError> {
        verify_under(key, &probe.message(), key.algorithm(), &self.0)
    }
}

/// Why a [`KeyEventSigner`] did not sign.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum KeyEventSignError {
    /// The member is not a key-event key, so it signs no change and no probe.
    #[error("the member is not a key-event key")]
    WrongKeyType,
    /// The custody holds no member by that name.
    #[error("the custody holds no such member")]
    MemberNotFound,
    /// The member exists but holds no scalar it may sign with: a headless
    /// next-set key before its seal, a sealed key's own handle, a handle a
    /// `Probe` restore returned asked for a change, or that handle after its
    /// one probe signature (`09-security-model.md` §9.7.4.1 item 4, the
    /// sealing window and restore).
    #[error("the member's key is not restored for signing")]
    NotRestored,
    /// The custody does not offer key-event signing.
    #[error("unsupported: {0}")]
    Unsupported(&'static str),
    /// The substrate failed: closed or locked storage, a failed decrypt, or a
    /// host error. The [`CustodyFailure`](scp_crypto::CustodyFailure) carries
    /// the failure's kind and the substrate's description. A bridge reports
    /// the code `scp_protocol::error_codes::custody_failure_code` assigns to
    /// that kind, the one table every custody failure's code comes from.
    #[error("the custody substrate failed ({kind:?}): {detail}", kind = .0.kind, detail = .0.detail)]
    Substrate(scp_crypto::CustodyFailure),
}

#[cfg(test)]
mod tests {
    //! The probe message's bytes, and the probe check against both key
    //! algorithms (§9.7.4.1 item 5, step d; §9.5).

    use scp_crypto::SignatureContext;
    use scp_crypto::key_id::SigningPublicKey;
    use scp_crypto::seed::{CompositeSeed, RecoverySeed};
    use scp_crypto::signature_field::ScpSignature;
    use zeroize::Zeroizing;

    use super::{CUSTODY_PROBE_MESSAGE_LEN, CustodyProbe, KeyEventSignError, ProbeSignature};
    use crate::IndexedSignatureError;

    /// A nonce of `00 01 … 1f`.
    const COUNTING_NONCE: [u8; 32] = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
        0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d,
        0x1e, 0x1f,
    ];

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    /// Spec 25 §25.34 Vector 83a: the probe message over the counting nonce.
    #[test]
    fn custody_probe_message_is_the_separator_then_the_nonce() -> TestResult {
        let message = CustodyProbe::new(COUNTING_NONCE).message();
        assert_eq!(CUSTODY_PROBE_MESSAGE_LEN, 53);
        let expected = hex::decode(
            "5343502d435553544f44592d50524f42452d56313a\
             000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        )?;
        assert_eq!(message.as_slice(), expected.as_slice());
        Ok(())
    }

    #[test]
    fn fresh_probes_draw_distinct_nonces() -> Result<(), String> {
        let first = CustodyProbe::fresh().map_err(|e| e.to_string())?;
        let second = CustodyProbe::fresh().map_err(|e| e.to_string())?;
        assert_ne!(first, second);
        assert_ne!(first.message(), CustodyProbe::new([0; 32]).message());
        Ok(())
    }

    #[test]
    fn a_composite_signature_over_the_probe_under_root_verifies() -> TestResult {
        let probe = CustodyProbe::new(COUNTING_NONCE);
        let signing = CompositeSeed::from_bytes(&Zeroizing::new([0x11; 32]))?.signing_key()?;
        let key = SigningPublicKey::MlDsa87EcdsaP384Sha512(signing.public_key());
        let signature = signing.sign(&probe.message(), SignatureContext::Root)?;
        ProbeSignature::composite(ScpSignature::from_composite(&signature)?)
            .verify(&probe, &key)?;
        Ok(())
    }

    #[test]
    fn a_composite_signature_under_another_context_does_not_verify_as_a_probe() -> TestResult {
        let probe = CustodyProbe::new(COUNTING_NONCE);
        let signing = CompositeSeed::from_bytes(&Zeroizing::new([0x11; 32]))?.signing_key()?;
        let key = SigningPublicKey::MlDsa87EcdsaP384Sha512(signing.public_key());
        let signature = signing.sign(&probe.message(), SignatureContext::Active)?;
        assert!(matches!(
            ProbeSignature::composite(ScpSignature::from_composite(&signature)?)
                .verify(&probe, &key),
            Err(IndexedSignatureError::Composite(_))
        ));
        Ok(())
    }

    #[test]
    fn a_composite_signature_over_another_nonce_does_not_verify_as_a_probe() -> TestResult {
        let probe = CustodyProbe::new(COUNTING_NONCE);
        let signing = CompositeSeed::from_bytes(&Zeroizing::new([0x11; 32]))?.signing_key()?;
        let key = SigningPublicKey::MlDsa87EcdsaP384Sha512(signing.public_key());
        let other = CustodyProbe::new([0x5a; 32]).message();
        let signature = signing.sign(&other, SignatureContext::Root)?;
        assert!(matches!(
            ProbeSignature::composite(ScpSignature::from_composite(&signature)?)
                .verify(&probe, &key),
            Err(IndexedSignatureError::Composite(_))
        ));
        Ok(())
    }

    #[test]
    fn an_slh_dsa_signature_over_the_probe_under_recovery_verifies() -> TestResult {
        let probe = CustodyProbe::new(COUNTING_NONCE);
        let signing = RecoverySeed::from_bytes(&Zeroizing::new([0x22; 32]))?.signing_key();
        let key = SigningPublicKey::SlhDsaSha2_192s(signing.public_key());
        let signature = signing.sign(&probe.message(), SignatureContext::Recovery)?;
        ProbeSignature::slh_dsa(&signature).verify(&probe, &key)?;
        Ok(())
    }

    #[test]
    fn a_probe_signature_of_the_other_algorithm_than_the_key_does_not_verify() -> TestResult {
        let probe = CustodyProbe::new(COUNTING_NONCE);
        let recovery = RecoverySeed::from_bytes(&Zeroizing::new([0x22; 32]))?.signing_key();
        let composite_key = SigningPublicKey::MlDsa87EcdsaP384Sha512(
            CompositeSeed::from_bytes(&Zeroizing::new([0x11; 32]))?
                .signing_key()?
                .public_key(),
        );
        let signature = recovery.sign(&probe.message(), SignatureContext::Recovery)?;
        assert!(matches!(
            ProbeSignature::slh_dsa(&signature).verify(&probe, &composite_key),
            Err(IndexedSignatureError::AlgorithmMismatch { .. })
        ));
        Ok(())
    }

    #[test]
    fn a_substrate_failure_names_its_failure_kind() {
        let error = KeyEventSignError::Substrate(scp_crypto::CustodyFailure {
            kind: scp_crypto::CustodyFailureKind::StorageLockHeld,
            detail: "storage is locked".to_owned(),
        });
        assert_eq!(
            error.to_string(),
            "the custody substrate failed (StorageLockHeld): storage is locked"
        );
    }
}
