//! The push signature verifier seam (§10.7.1 step 3).
//!
//! A relay that offers push verifies each `PushRegistration` and
//! `PushDeregistration` (`22-human-readable-addressing.md` §22.11.4) against
//! the key the registrant's key state lists `Current` in the `#active` role,
//! resolved by replaying the registrant's key-event log
//! (`09-security-model.md` §9.7.4.2 R2, R3, R8). The relay receives the
//! verifier by injection as `Arc<dyn PushSignatureVerifier>` (ADR-062,
//! capability injection) and never reaches it through a global.
//!
//! A verifier takes the typed message and the [`PushRelay`] whose push
//! routing ID the PUBLISH arrived at, which holds the relay's own canonical
//! URL and its tier 3 `bridge_target` together, and computes the signature preimage only through
//! [`push_registration_signing_bytes`] and
//! [`push_deregistration_signing_bytes`], the two functions that own the
//! §9.5.2 push preimages. It never takes raw signed bytes, so no caller can
//! hand it a preimage that differs from the message it stores.
//!
//! Two implementations exist:
//!
//! - [`KelPushVerifier`], the production verifier. SCP-315 builds its body
//!   on the §9.7.4.2 R2, R3 and R8 key-state resolution that SCP-309's chain
//!   validation and replay and SCP-007's `resolve` provide. Until then it
//!   refuses every message with
//!   [`PushVerifyError::VerifierUnavailable`], so a push-enabled relay answers
//!   `5003` and accepts nothing unverified.
//! - `TestPushVerifier`, compiled only under `cfg(test)` or the `testing`
//!   feature, which checks a real composite signature against a key the test
//!   supplies.
//!
//! No verifier that returns `Ok` without checking a signature exists in any
//! build, `testing` included.

use std::fmt::Debug;

use scp_crypto::signature_field::ScpSignature;
use scp_did::DID;
use scp_protocol::discovery::push::{
    PushDeregistration, PushMessageError, PushRegistration, PushRelay,
    push_deregistration_signing_bytes, push_registration_signing_bytes,
};
use scp_relay_client::code;

/// The push message a [`PushSignatureVerifier`] checks.
#[derive(Debug, Clone, Copy)]
pub enum PushMessage<'a> {
    /// A `PushRegistration` (§22.11.4), signed under `"SCP-PUSH-REGISTER-V1:"`.
    Registration(&'a PushRegistration),
    /// A `PushDeregistration` (§22.11.4), signed under
    /// `"SCP-PUSH-DEREGISTER-V1:"`.
    Deregistration(&'a PushDeregistration),
}

impl PushMessage<'_> {
    /// The identifier that claims to have signed the message.
    #[must_use]
    pub const fn registrant(&self) -> &DID {
        match self {
            Self::Registration(m) => &m.registrant,
            Self::Deregistration(m) => &m.registrant,
        }
    }

    /// The message's composite signature by the registrant's `#active` key,
    /// in its 4,732-byte field (`09-security-model.md` §9.5).
    #[must_use]
    pub const fn signature(&self) -> &ScpSignature {
        match self {
            Self::Registration(m) => &m.signature,
            Self::Deregistration(m) => &m.signature,
        }
    }

    /// Builds the message's §9.5.2 signature preimage for `relay`, through
    /// the one signing-bytes function of its type. A relay with no tier 3
    /// target writes the absent sentinel.
    ///
    /// # Errors
    ///
    /// Returns [`PushVerifyError::Malformed`] carrying the
    /// [`PushMessageError`] of the signing-bytes function.
    pub fn signing_bytes(&self, relay: &PushRelay) -> Result<Vec<u8>, PushVerifyError> {
        match self {
            Self::Registration(m) => push_registration_signing_bytes(m, relay),
            Self::Deregistration(m) => push_deregistration_signing_bytes(m, relay),
        }
        .map_err(PushVerifyError::Malformed)
    }
}

/// Why a [`PushSignatureVerifier`] refused a push message.
///
/// Every variant maps to one ADR-004 wire code through
/// [`PushVerifyError::wire_code`]. A relay that receives any variant stores
/// nothing and changes no registration (§10.7.1, ADR-004).
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum PushVerifyError {
    /// The registrant's identifier does not resolve to a key-event log.
    #[error("push registrant identifier does not resolve")]
    IdentifierUnresolvable,
    /// The registrant's key-state resolution was inconclusive. The condition
    /// is transient, and the client may retry.
    #[error("push registrant key state is unavailable")]
    KeyStateUnavailable,
    /// The signature does not verify against the key that verification
    /// selected, including a signature over another relay's canonical URL or
    /// another tier 3 entry's target.
    #[error("push message signature does not verify")]
    SignatureInvalid,
    /// The key that verifies the signature is not `Current` in the `#active`
    /// role at the latest state-carrying event (§9.7.4.2 R8).
    #[error("push message signing key is not Current in #active")]
    NotCurrentActive,
    /// The message breaks a §22.11.4 field rule, so no preimage exists for it.
    #[error("push message is malformed: {0}")]
    Malformed(#[source] PushMessageError),
    /// No verifier that can check a push signature against a key state is
    /// available. Only [`KelPushVerifier`] returns it, before the keri
    /// workstream replaces its body; that body never returns it.
    #[error("push signature verifier is unavailable")]
    VerifierUnavailable,
}

impl PushVerifyError {
    /// The ADR-004 wire code a relay answers this rejection with.
    ///
    /// `4060` `PUSH_REGISTRATION_REJECTED` for an unresolvable identifier, an
    /// invalid signature, a key not `Current` in `#active`, and a malformed
    /// message; `5004` `PUSH_KEY_STATE_UNAVAILABLE` for unavailable key state;
    /// `5003` `PUSH_VERIFIER_UNAVAILABLE` for an unavailable verifier. A relay
    /// also answers `5004` when a verifier call exceeds its timeout, which
    /// produces no `PushVerifyError`.
    #[must_use]
    pub const fn wire_code(&self) -> u16 {
        match self {
            Self::IdentifierUnresolvable
            | Self::SignatureInvalid
            | Self::NotCurrentActive
            | Self::Malformed(_) => code::PUSH_REGISTRATION_REJECTED,
            Self::KeyStateUnavailable => code::PUSH_KEY_STATE_UNAVAILABLE,
            Self::VerifierUnavailable => code::PUSH_VERIFIER_UNAVAILABLE,
        }
    }
}

/// Seals [`PushSignatureVerifier`]: `Sealed` is nameable only inside this
/// module, so only the types this module implements it for can implement the
/// verifier trait.
mod sealed {
    pub trait Sealed {}
}

/// Verifies the signature of a push message for one relay (§10.7.1 step 3).
///
/// The relay holds an `Arc<dyn PushSignatureVerifier>` (ADR-062).
///
/// The trait is sealed: [`KelPushVerifier`] and the `testing`-gated
/// `TestPushVerifier` are its only implementors, and no other crate can add
/// one. A third implementor needs an edit to this module.
///
/// ```compile_fail,E0277
/// use scp_did::DID;
/// use scp_identity::push_verify::{PushMessage, PushSignatureVerifier, PushVerifyError};
/// use scp_protocol::discovery::push::PushRelay;
///
/// #[derive(Debug)]
/// struct AllowAll;
///
/// #[async_trait::async_trait]
/// impl PushSignatureVerifier for AllowAll {
///     async fn verify(
///         &self,
///         message: PushMessage<'_>,
///         _relay: &PushRelay,
///     ) -> Result<DID, PushVerifyError> {
///         Ok(message.registrant().clone())
///     }
/// }
/// ```
///
/// Another crate still holds the sealed trait as a trait object:
///
/// ```
/// use std::sync::Arc;
///
/// use scp_identity::push_verify::{KelPushVerifier, PushSignatureVerifier};
///
/// let verifier: Arc<dyn PushSignatureVerifier> = Arc::new(KelPushVerifier);
/// assert!(format!("{verifier:?}").contains("KelPushVerifier"));
/// ```
#[async_trait::async_trait]
pub trait PushSignatureVerifier: sealed::Sealed + Debug + Send + Sync {
    /// Verifies `message`'s signature for the relay entry `relay`.
    ///
    /// `relay` holds the URL and target from which the relay derived the
    /// reserved push routing ID the PUBLISH arrived at, never values the
    /// client supplied (§10.7.1 step 3). Its target is `None` when that ID is
    /// the `"scp-push-registration"` form, and the preimage then ends with the
    /// absent sentinel. An implementation builds
    /// the preimage with [`PushMessage::signing_bytes`] and checks the
    /// composite signature over those whole bytes under
    /// `SCP-ACTIVE-SIGNATURE-V1`, never over their SHA-256
    /// (`09-security-model.md` §9.5, "Composite signature").
    ///
    /// # Errors
    ///
    /// Returns the [`PushVerifyError`] that names the rejection. `Ok` means
    /// the signature verifies against the key the registrant's key state lists
    /// `Current` in the `#active` role.
    async fn verify(
        &self,
        message: PushMessage<'_>,
        relay: &PushRelay,
    ) -> Result<DID, PushVerifyError>;
}

/// The production push signature verifier, which resolves the registrant's
/// key state from its key-event log (§9.7.4.2 R2, R3, R8).
///
/// Startup wires this verifier whenever push is enabled. Until the keri
/// workstream builds its body, it refuses every message with
/// [`PushVerifyError::VerifierUnavailable`], so the relay answers `5003` and
/// accepts no push message.
#[derive(Debug, Clone, Copy, Default)]
pub struct KelPushVerifier;

impl sealed::Sealed for KelPushVerifier {}

#[async_trait::async_trait]
impl PushSignatureVerifier for KelPushVerifier {
    async fn verify(
        &self,
        _message: PushMessage<'_>,
        _relay: &PushRelay,
    ) -> Result<DID, PushVerifyError> {
        // Stub — see PUSH-005. SCP-315 replaces this body with key-state
        // resolution through SCP-309's chain validation and replay and
        // SCP-007's `resolve`; until then the verifier refuses every message
        // and never accepts one.
        Err(PushVerifyError::VerifierUnavailable)
    }
}

#[cfg(any(test, feature = "testing"))]
pub use test_verifier::TestPushVerifier;

#[cfg(any(test, feature = "testing"))]
mod test_verifier {
    use std::collections::HashMap;

    use scp_crypto::SignatureContext;
    use scp_crypto::composite::{CompositePublicKey, verify};
    use scp_did::DID;
    use scp_protocol::discovery::push::PushRelay;

    use super::{PushMessage, PushSignatureVerifier, PushVerifyError, sealed};

    /// A test verifier that checks a real composite signature against the
    /// key the test supplies for each registrant.
    ///
    /// Compiled only under `cfg(test)` or the `testing` feature, so no shipped
    /// build contains it. It never accepts a message whose signature it has
    /// not verified: a registrant it holds no key for is
    /// [`PushVerifyError::IdentifierUnresolvable`], and a signature that does
    /// not verify over the whole §9.5.2 preimage under
    /// `SCP-ACTIVE-SIGNATURE-V1`, with both parts and the low-`s` rule of
    /// §9.5, is [`PushVerifyError::SignatureInvalid`].
    #[derive(Clone)]
    pub struct TestPushVerifier {
        keys: HashMap<DID, CompositePublicKey>,
    }

    impl std::fmt::Debug for TestPushVerifier {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("TestPushVerifier")
                .field("registrants", &self.keys.len())
                .finish()
        }
    }

    impl TestPushVerifier {
        /// Builds a verifier that holds `keys`, each the `Current` `#active`
        /// key of its registrant.
        #[must_use]
        pub fn new(keys: impl IntoIterator<Item = (DID, CompositePublicKey)>) -> Self {
            Self {
                keys: keys.into_iter().collect(),
            }
        }
    }

    impl sealed::Sealed for TestPushVerifier {}

    #[async_trait::async_trait]
    impl PushSignatureVerifier for TestPushVerifier {
        async fn verify(
            &self,
            message: PushMessage<'_>,
            relay: &PushRelay,
        ) -> Result<DID, PushVerifyError> {
            let preimage = message.signing_bytes(relay)?;
            let registrant = message.registrant();
            let key = self
                .keys
                .get(registrant)
                .ok_or(PushVerifyError::IdentifierUnresolvable)?;
            verify(
                key,
                &preimage,
                SignatureContext::Active,
                message.signature().signature(),
            )
            .map_err(|_| PushVerifyError::SignatureInvalid)?;
            Ok(registrant.clone())
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use scp_crypto::SignatureContext;
    use scp_crypto::composite::{CompositeSigningKey, MLDSA87_SIGNATURE_LEN};
    use scp_crypto::seed::CompositeSeed;
    use scp_crypto::signature_field::SCP_SIGNATURE_BYTES;
    use scp_did::{BridgeEndpoint, BridgeTarget, RelayService};
    use scp_protocol::discovery::push::PushPlatform;
    use sha2::{Digest, Sha256};
    use zeroize::Zeroizing;

    use super::*;

    type TestError = Box<dyn std::error::Error>;
    type TestResult = Result<(), TestError>;

    const RELAY: &str = "wss://relay.example";
    const OTHER_RELAY: &str = "wss://other.example";
    const REGISTRANT: &str = "did:dht:z6Mkp5HpCyHSafDFTtqRzbKWJsxVLaGz1sQojsLVQfHQ9u8m";

    /// The composite `#active` key whose seed is `SHA-256(label)`.
    fn secret(label: &str) -> Result<CompositeSigningKey, TestError> {
        let seed = Zeroizing::new(Sha256::digest(label.as_bytes()).into());
        Ok(CompositeSeed::from_bytes(&seed)?.signing_key()?)
    }

    /// `key`'s `#active` signature over the whole `preimage`, in its field.
    fn sign(key: &CompositeSigningKey, preimage: &[u8]) -> Result<ScpSignature, TestError> {
        Ok(ScpSignature::from_composite(
            &key.sign(preimage, SignatureContext::Active)?,
        )?)
    }

    /// The field `signature` with byte `at` of the RFC 10073 signature
    /// flipped.
    fn flipped(signature: &ScpSignature, at: usize) -> Result<ScpSignature, TestError> {
        let mut bytes = *signature.as_bytes();
        *bytes.get_mut(2 + at).ok_or("a signature byte")? ^= 0x01;
        Ok(ScpSignature::decode(&bytes)?)
    }

    /// A field holding `signature`, `BE16(len) ‖ signature ‖ zero bytes`
    /// (`09-security-model.md` §9.5, "The signature field").
    fn field_of(signature: &[u8]) -> Result<ScpSignature, TestError> {
        let mut bytes = vec![0u8; SCP_SIGNATURE_BYTES];
        bytes[..2].copy_from_slice(&u16::try_from(signature.len())?.to_be_bytes());
        bytes
            .get_mut(2..2 + signature.len())
            .ok_or("a signature longer than the field")?
            .copy_from_slice(signature);
        Ok(ScpSignature::decode(&bytes)?)
    }

    /// The [`PushRelay`] of a relay reached at its `"scp-push-registration"` ID.
    fn relay(url: &str) -> Result<PushRelay, TestError> {
        Ok(PushRelay::direct(url)?)
    }

    fn unsigned_registration() -> Result<PushRegistration, TestError> {
        Ok(PushRegistration {
            registrant: DID::from(REGISTRANT),
            platform: PushPlatform::Apns,
            token: vec![0xA1, 0xB2, 0xC3],
            routing_ids: vec![[0x11; 32], [0x22; 32]],
            timestamp: 1_700_000_000,
            signature: field_of(&[])?,
        })
    }

    fn unsigned_deregistration() -> Result<PushDeregistration, TestError> {
        Ok(PushDeregistration {
            registrant: DID::from(REGISTRANT),
            platform: PushPlatform::Fcm,
            token: vec![0xD4, 0xE5],
            timestamp: 1_700_000_100,
            signature: field_of(&[])?,
        })
    }

    fn registration(
        key: &CompositeSigningKey,
        relay_url: &str,
    ) -> Result<PushRegistration, TestError> {
        registration_for(key, &relay(relay_url)?)
    }

    fn registration_for(
        key: &CompositeSigningKey,
        relay: &PushRelay,
    ) -> Result<PushRegistration, TestError> {
        let mut msg = unsigned_registration()?;
        msg.signature = sign(key, &push_registration_signing_bytes(&msg, relay)?)?;
        Ok(msg)
    }

    fn deregistration(
        key: &CompositeSigningKey,
        relay_url: &str,
    ) -> Result<PushDeregistration, TestError> {
        deregistration_for(key, &relay(relay_url)?)
    }

    fn deregistration_for(
        key: &CompositeSigningKey,
        relay: &PushRelay,
    ) -> Result<PushDeregistration, TestError> {
        let mut msg = unsigned_deregistration()?;
        msg.signature = sign(key, &push_deregistration_signing_bytes(&msg, relay)?)?;
        Ok(msg)
    }

    /// The verifier the relay holds: a trait object behind `Arc` (ADR-062).
    fn test_verifier(key: &CompositeSigningKey) -> Arc<dyn PushSignatureVerifier> {
        Arc::new(TestPushVerifier::new([(
            DID::from(REGISTRANT),
            key.public_key(),
        )]))
    }

    #[tokio::test]
    async fn stub_rejects_validly_signed_messages_with_5003() -> TestResult {
        let key = secret("push-registrant")?;
        let reg = registration(&key, RELAY)?;
        let dereg = deregistration(&key, RELAY)?;
        // Control: the test verifier accepts both, so the stub's refusal is
        // not caused by a bad signature.
        let control = test_verifier(&key);
        assert!(
            control
                .verify(PushMessage::Registration(&reg), &relay(RELAY)?)
                .await
                .is_ok()
        );
        assert!(
            control
                .verify(PushMessage::Deregistration(&dereg), &relay(RELAY)?)
                .await
                .is_ok()
        );

        let stub: Arc<dyn PushSignatureVerifier> = Arc::new(KelPushVerifier);
        for message in [
            PushMessage::Registration(&reg),
            PushMessage::Deregistration(&dereg),
        ] {
            let err = stub
                .verify(message, &relay(RELAY)?)
                .await
                .err()
                .ok_or("the stub accepted a message")?;
            assert_eq!(err, PushVerifyError::VerifierUnavailable);
            assert_eq!(err.wire_code(), 5003);
        }
        Ok(())
    }

    #[tokio::test]
    async fn stub_rejects_malformed_and_unsigned_messages_with_verifier_unavailable() -> TestResult
    {
        let key = secret("push-registrant")?;
        let mut empty_routes = registration(&key, RELAY)?;
        empty_routes.routing_ids.clear();
        let unsigned = unsigned_registration()?;
        let stub = KelPushVerifier;
        for message in [
            PushMessage::Registration(&empty_routes),
            PushMessage::Registration(&unsigned),
        ] {
            assert_eq!(
                stub.verify(message, &relay(RELAY)?).await,
                Err(PushVerifyError::VerifierUnavailable)
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn test_verifier_accepts_messages_signed_by_the_supplied_key() -> TestResult {
        let key = secret("push-registrant")?;
        let verifier = test_verifier(&key);
        let reg = registration(&key, RELAY)?;
        let dereg = deregistration(&key, RELAY)?;
        assert_eq!(
            verifier
                .verify(PushMessage::Registration(&reg), &relay(RELAY)?)
                .await,
            Ok(DID::from(REGISTRANT))
        );
        // Every spelling of the relay URL canonicalizes to one preimage.
        assert_eq!(
            verifier
                .verify(
                    PushMessage::Deregistration(&dereg),
                    &relay("WSS://Relay.Example:443/")?
                )
                .await,
            Ok(DID::from(REGISTRANT))
        );
        Ok(())
    }

    /// PQ-014 criterion 1's three refusals, for both push families: a
    /// signature over the SHA-256 of the preimage, one made under another
    /// context string, and one whose P-384 part alone verifies
    /// (`09-security-model.md` §9.5, "Composite signature").
    #[tokio::test]
    async fn test_verifier_refuses_a_signature_over_the_preimage_digest() -> TestResult {
        let key = secret("push-registrant")?;
        let verifier = test_verifier(&key);
        let held = relay(RELAY)?;
        let mut reg = unsigned_registration()?;
        let digest = Sha256::digest(push_registration_signing_bytes(&reg, &held)?);
        reg.signature = sign(&key, &digest)?;
        let mut dereg = unsigned_deregistration()?;
        let digest = Sha256::digest(push_deregistration_signing_bytes(&dereg, &held)?);
        dereg.signature = sign(&key, &digest)?;
        for message in [
            PushMessage::Registration(&reg),
            PushMessage::Deregistration(&dereg),
        ] {
            assert_eq!(
                verifier.verify(message, &held).await,
                Err(PushVerifyError::SignatureInvalid)
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn test_verifier_refuses_a_signature_under_another_context() -> TestResult {
        let key = secret("push-registrant")?;
        let verifier = test_verifier(&key);
        let held = relay(RELAY)?;
        for context in [
            SignatureContext::Root,
            SignatureContext::Host,
            SignatureContext::Participation,
        ] {
            let mut reg = unsigned_registration()?;
            reg.signature = ScpSignature::from_composite(
                &key.sign(&push_registration_signing_bytes(&reg, &held)?, context)?,
            )?;
            let mut dereg = unsigned_deregistration()?;
            dereg.signature = ScpSignature::from_composite(
                &key.sign(&push_deregistration_signing_bytes(&dereg, &held)?, context)?,
            )?;
            for message in [
                PushMessage::Registration(&reg),
                PushMessage::Deregistration(&dereg),
            ] {
                assert_eq!(
                    verifier.verify(message, &held).await,
                    Err(PushVerifyError::SignatureInvalid),
                    "{context:?}"
                );
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn test_verifier_refuses_a_signature_whose_p384_part_alone_verifies() -> TestResult {
        let key = secret("push-registrant")?;
        let verifier = test_verifier(&key);
        let held = relay(RELAY)?;
        // The ML-DSA-87 part of a signature over another message, then the
        // P-384 part of the genuine signature over this preimage.
        let splice = |preimage: &[u8]| -> Result<ScpSignature, TestError> {
            let genuine = key.sign(preimage, SignatureContext::Active)?;
            let other = key.sign(b"another message", SignatureContext::Active)?;
            let mut spliced = other.as_bytes()[..MLDSA87_SIGNATURE_LEN].to_vec();
            spliced.extend_from_slice(&genuine.as_bytes()[MLDSA87_SIGNATURE_LEN..]);
            field_of(&spliced)
        };
        let mut reg = unsigned_registration()?;
        reg.signature = splice(&push_registration_signing_bytes(&reg, &held)?)?;
        let mut dereg = unsigned_deregistration()?;
        dereg.signature = splice(&push_deregistration_signing_bytes(&dereg, &held)?)?;
        for message in [
            PushMessage::Registration(&reg),
            PushMessage::Deregistration(&dereg),
        ] {
            assert_eq!(
                verifier.verify(message, &held).await,
                Err(PushVerifyError::SignatureInvalid)
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn test_verifier_rejects_a_signature_made_for_another_relay_url() -> TestResult {
        let key = secret("push-registrant")?;
        let verifier = test_verifier(&key);
        let reg = registration(&key, OTHER_RELAY)?;
        let dereg = deregistration(&key, OTHER_RELAY)?;
        assert_eq!(
            verifier
                .verify(PushMessage::Registration(&reg), &relay(RELAY)?)
                .await,
            Err(PushVerifyError::SignatureInvalid)
        );
        assert_eq!(
            verifier
                .verify(PushMessage::Deregistration(&dereg), &relay(RELAY)?)
                .await,
            Err(PushVerifyError::SignatureInvalid)
        );
        Ok(())
    }

    /// §10.7.1 step 3: the relay rebuilds the preimage with the target of the
    /// entry whose routing ID the PUBLISH arrived at, so a message signed for
    /// one tier 3 entry fails at another entry behind the same bridge URL, at
    /// the bridge URL with no target, and a sentinel-signed message fails at a
    /// tier 3 entry.
    #[tokio::test]
    async fn test_verifier_binds_the_bridge_target() -> TestResult {
        const BRIDGE: &str = "wss://bridge.example.com/scp/v1";
        let key = secret("push-registrant")?;
        let verifier = test_verifier(&key);
        let entry = |t: u8| -> Result<PushRelay, TestError> {
            Ok(PushRelay::from(&RelayService::bridge(
                BridgeEndpoint::new(BRIDGE)?,
                BridgeTarget::new([t; 32])?,
            )))
        };
        let held_a = entry(0xA1)?;
        let held_b = entry(0xB2)?;
        let held_none = relay(BRIDGE)?;

        let reg = registration_for(&key, &held_a)?;
        let dereg = deregistration_for(&key, &held_a)?;
        for message in [
            PushMessage::Registration(&reg),
            PushMessage::Deregistration(&dereg),
        ] {
            assert_eq!(
                verifier.verify(message, &held_a).await,
                Ok(DID::from(REGISTRANT))
            );
            for held in [&held_b, &held_none] {
                assert_eq!(
                    verifier.verify(message, held).await,
                    Err(PushVerifyError::SignatureInvalid),
                    "held target {held:?}"
                );
            }
        }

        let reg = registration_for(&key, &held_none)?;
        let dereg = deregistration_for(&key, &held_none)?;
        for message in [
            PushMessage::Registration(&reg),
            PushMessage::Deregistration(&dereg),
        ] {
            assert_eq!(
                verifier.verify(message, &held_none).await,
                Ok(DID::from(REGISTRANT))
            );
            assert_eq!(
                verifier.verify(message, &held_a).await,
                Err(PushVerifyError::SignatureInvalid)
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn test_verifier_rejects_each_tampered_field() -> TestResult {
        let key = secret("push-registrant")?;
        let verifier = test_verifier(&key);
        let signed = registration(&key, RELAY)?;
        let tampers: [fn(&mut PushRegistration); 4] = [
            |m| m.platform = PushPlatform::Fcm,
            |m| m.token.push(0x00),
            |m| m.routing_ids[1][0] ^= 1,
            |m| m.timestamp += 1,
        ];
        let mut flipped_signature = signed.clone();
        flipped_signature.signature = flipped(&signed.signature, 10)?;
        let mut cases: Vec<PushRegistration> = tampers
            .iter()
            .map(|tamper| {
                let mut msg = signed.clone();
                tamper(&mut msg);
                msg
            })
            .collect();
        cases.push(flipped_signature);
        for msg in &cases {
            assert_eq!(
                verifier
                    .verify(PushMessage::Registration(msg), &relay(RELAY)?)
                    .await,
                Err(PushVerifyError::SignatureInvalid)
            );
        }

        let signed = deregistration(&key, RELAY)?;
        let tampers: [fn(&mut PushDeregistration); 3] = [
            |m| m.platform = PushPlatform::Apns,
            |m| m.token[0] ^= 1,
            |m| m.timestamp -= 1,
        ];
        for tamper in tampers {
            let mut msg = signed.clone();
            tamper(&mut msg);
            assert_eq!(
                verifier
                    .verify(PushMessage::Deregistration(&msg), &relay(RELAY)?)
                    .await,
                Err(PushVerifyError::SignatureInvalid)
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn test_verifier_rejects_a_message_signed_by_another_key() -> TestResult {
        let verifier = test_verifier(&secret("push-registrant")?);
        let wrong = secret("push-another-key")?;
        assert_eq!(
            verifier
                .verify(
                    PushMessage::Registration(&registration(&wrong, RELAY)?),
                    &relay(RELAY)?
                )
                .await,
            Err(PushVerifyError::SignatureInvalid)
        );
        assert_eq!(
            verifier
                .verify(
                    PushMessage::Deregistration(&deregistration(&wrong, RELAY)?),
                    &relay(RELAY)?
                )
                .await,
            Err(PushVerifyError::SignatureInvalid)
        );
        Ok(())
    }

    /// A field that carries no signature, `len` 0 and only filling, decodes
    /// and is refused at verification.
    #[tokio::test]
    async fn test_verifier_rejects_an_empty_signature() -> TestResult {
        let key = secret("push-registrant")?;
        let verifier = test_verifier(&key);
        assert_eq!(
            verifier
                .verify(
                    PushMessage::Registration(&unsigned_registration()?),
                    &relay(RELAY)?
                )
                .await,
            Err(PushVerifyError::SignatureInvalid)
        );
        Ok(())
    }

    #[tokio::test]
    async fn test_verifier_rejects_an_unknown_registrant_as_unresolvable() -> TestResult {
        let key = secret("push-registrant")?;
        let verifier =
            TestPushVerifier::new([(DID::from("did:dht:someone-else"), key.public_key())]);
        assert_eq!(
            verifier
                .verify(
                    PushMessage::Registration(&registration(&key, RELAY)?),
                    &relay(RELAY)?
                )
                .await,
            Err(PushVerifyError::IdentifierUnresolvable)
        );
        Ok(())
    }

    #[tokio::test]
    async fn test_verifier_rejects_malformed_messages_before_any_key_lookup() -> TestResult {
        let key = secret("push-registrant")?;
        let verifier = test_verifier(&key);
        let mut msg = registration(&key, RELAY)?;
        msg.routing_ids.clear();
        assert_eq!(
            verifier
                .verify(PushMessage::Registration(&msg), &relay(RELAY)?)
                .await,
            Err(PushVerifyError::Malformed(
                PushMessageError::EmptyRoutingIds
            ))
        );
        let mut msg = deregistration(&key, RELAY)?;
        msg.token.clear();
        assert_eq!(
            verifier
                .verify(PushMessage::Deregistration(&msg), &relay(RELAY)?)
                .await,
            Err(PushVerifyError::Malformed(PushMessageError::EmptyToken))
        );
        Ok(())
    }

    #[test]
    fn wire_code_maps_every_variant_to_its_adr_004_code() {
        let cases = [
            (PushVerifyError::IdentifierUnresolvable, 4060),
            (PushVerifyError::KeyStateUnavailable, 5004),
            (PushVerifyError::SignatureInvalid, 4060),
            (PushVerifyError::NotCurrentActive, 4060),
            (
                PushVerifyError::Malformed(PushMessageError::EmptyRoutingIds),
                4060,
            ),
            (PushVerifyError::VerifierUnavailable, 5003),
        ];
        for (err, expected) in cases {
            // Exhaustive match: a new variant fails to compile here until it
            // gets a row above.
            match err {
                PushVerifyError::IdentifierUnresolvable
                | PushVerifyError::KeyStateUnavailable
                | PushVerifyError::SignatureInvalid
                | PushVerifyError::NotCurrentActive
                | PushVerifyError::Malformed(_)
                | PushVerifyError::VerifierUnavailable => {}
            }
            assert_eq!(err.wire_code(), expected, "{err:?}");
        }
    }
}
