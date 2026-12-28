//! The two custody signers: [`CustodySigner`] and [`CompositeCustodySigner`].
//!
//! [`CustodySigner`] is the production Ed25519 [`ScpSigner`], which signs
//! through a [`KeyCustody`] handle (ADR-049 Decision 7a, signing through an
//! erased signer). [`CompositeCustodySigner`] is the [`CompositeSigner`] over
//! a [`KeyType::CompositeSigning`] handle (`09-security-model.md` §9.5,
//! ADR-073 decision 12); no production path calls it yet.
//!
//! The signer owns an `Arc` of its custody, so a runtime command can carry it
//! across the actor mailbox as `Arc<dyn scp_crypto::DynScpSigner>`. The private
//! key stays inside the custody: the signer holds the handle, the algorithm and
//! the public key, and nothing else.

use std::fmt;
use std::sync::Arc;

use scp_crypto::composite::CompositePublicKey;
use scp_crypto::signature_field::ScpSignature;
use scp_crypto::{CompositeSigner, CustodyFailure, ScpSigner, SigAlg, SignError, SignatureContext};

use crate::error::PlatformError;
use crate::traits::{KeyCustody, KeyHandle, KeyType};

/// An [`ScpSigner`] over one key held by a [`KeyCustody`].
///
/// [`ScpSigner::public_key`] is synchronous and [`KeyCustody::public_key`] is
/// not, so [`CustodySigner::new`] reads the public key once and caches it.
pub struct CustodySigner<C: KeyCustody> {
    custody: Arc<C>,
    handle: KeyHandle,
    alg: SigAlg,
    public_key: Vec<u8>,
}

impl<C: KeyCustody> CustodySigner<C> {
    /// Builds the signer for `handle` in `custody`, signing with `alg`.
    ///
    /// [`KeyCustody`] has no key-type query, so the caller names `alg`, and
    /// this constructor checks it against the length of the public key the
    /// custody reports: 32 bytes for [`SigAlg::Ed25519`]. A 65-byte HPKE
    /// P-256 key, a 1,665-byte MLKEM1024-P384 key and a 2,689-byte composite
    /// key fail the check; [`CompositeCustodySigner`] signs with a composite
    /// signing key.
    ///
    /// # Errors
    ///
    /// - [`PlatformError::KeyNotFound`] when `handle` is unknown or its key was
    ///   destroyed, and any other error [`KeyCustody::public_key`] returns.
    /// - [`PlatformError::WrongKeyType`] when the public key's length belongs
    ///   to a key type other than the one `alg` signs with.
    /// - [`PlatformError::CustodyError`] when the public key's length belongs
    ///   to no key type.
    /// - [`PlatformError::Unsupported`] when `alg` is an algorithm this
    ///   signer does not implement.
    pub async fn new(
        custody: Arc<C>,
        handle: KeyHandle,
        alg: SigAlg,
    ) -> Result<Self, PlatformError> {
        let expected = signing_key_type(alg)?;
        let public_key = custody.public_key(&handle).await?.into_bytes();
        if public_key.len() != public_key_len(expected) {
            let actual = key_type_of_len(public_key.len()).ok_or_else(|| {
                PlatformError::CustodyError(format!(
                    "custody reported a {}-byte public key, which matches no key type",
                    public_key.len()
                ))
            })?;
            return Err(PlatformError::WrongKeyType { expected, actual });
        }
        Ok(Self {
            custody,
            handle,
            alg,
            public_key,
        })
    }

    /// The custody handle of the key this signer signs with.
    #[must_use]
    pub const fn handle(&self) -> KeyHandle {
        self.handle
    }
}

/// The custody key type that signs with `alg`.
const fn signing_key_type(alg: SigAlg) -> Result<KeyType, PlatformError> {
    match alg {
        SigAlg::Ed25519 => Ok(KeyType::Ed25519),
        _ => Err(PlatformError::Unsupported(
            "CustodySigner supports only Ed25519 signing",
        )),
    }
}

/// The length of the public key [`KeyCustody::public_key`] returns for
/// `key_type`.
const fn public_key_len(key_type: KeyType) -> usize {
    match key_type {
        KeyType::Ed25519 => 32,
        KeyType::CompositeSigning | KeyType::CompositeKeyEvent => {
            scp_crypto::composite::PUBLIC_KEY_LEN
        }
        KeyType::HpkeMlKem1024P384 => scp_crypto::mlkem1024p384::PUBLIC_KEY_LEN,
    }
}

/// The key type a public key of `len` bytes belongs to. A key-event key's
/// 2,689 bytes read as [`KeyType::CompositeSigning`], the one signing type
/// of that length.
const fn key_type_of_len(len: usize) -> Option<KeyType> {
    match len {
        32 => Some(KeyType::Ed25519),
        scp_crypto::composite::PUBLIC_KEY_LEN => Some(KeyType::CompositeSigning),
        scp_crypto::mlkem1024p384::PUBLIC_KEY_LEN => Some(KeyType::HpkeMlKem1024P384),
        _ => None,
    }
}

impl<C: KeyCustody + 'static> ScpSigner for CustodySigner<C> {
    fn algorithm(&self) -> SigAlg {
        self.alg
    }

    fn public_key(&self) -> Vec<u8> {
        self.public_key.clone()
    }

    /// Signs `digest` through [`KeyCustody::sign`]. A custody error becomes
    /// [`SignError::Custody`] with the kind `CustodyFailure::from` assigns, so
    /// a destroyed key stays key-not-found (`SCP-CRYPTO-4006`).
    async fn sign(&self, digest: &[u8; 32]) -> Result<[u8; 64], SignError> {
        let signature = self
            .custody
            .sign(&self.handle, digest)
            .await
            .map_err(|e| SignError::Custody(CustodyFailure::from(&e)))?
            .into_bytes();
        <[u8; 64]>::try_from(signature.as_slice()).map_err(|_| {
            SignError::Backend(format!(
                "custody returned a {}-byte signature, expected 64",
                signature.len()
            ))
        })
    }
}

/// A [`CompositeSigner`] over one [`KeyType::CompositeSigning`] key held by
/// a [`KeyCustody`].
///
/// [`CompositeSigner::public_key`] is synchronous and [`KeyCustody::public_key`]
/// is not, so [`CompositeCustodySigner::new`] reads the public key once and caches it.
pub struct CompositeCustodySigner<C: KeyCustody> {
    custody: Arc<C>,
    handle: KeyHandle,
    public_key: CompositePublicKey,
}

impl<C: KeyCustody> CompositeCustodySigner<C> {
    /// Builds the signer for `handle` in `custody`.
    ///
    /// The public key the custody reports must be a valid 2,689-byte
    /// composite key (§9.5 "Key validation"), so an Ed25519, HPKE P-256 or
    /// MLKEM1024-P384 handle fails here. A key-event key's public key has the
    /// same form; [`KeyCustody::sign_composite`] refuses that handle with
    /// [`PlatformError::WrongKeyType`] on every call, so no `CompositeCustodySigner`
    /// signs with a key-event key (spec 09 §9.7.4.2 R10).
    ///
    /// # Errors
    ///
    /// - [`PlatformError::KeyNotFound`] when `handle` is unknown or its key was
    ///   destroyed, and any other error [`KeyCustody::public_key`] returns.
    /// - [`PlatformError::CustodyError`] when the public key is not a valid
    ///   composite public key.
    pub async fn new(custody: Arc<C>, handle: KeyHandle) -> Result<Self, PlatformError> {
        let reported = custody.public_key(&handle).await?;
        let public_key = CompositePublicKey::from_bytes(reported.as_bytes()).map_err(|e| {
            PlatformError::CustodyError(format!(
                "custody reported a public key that is not a composite signing key: {e}"
            ))
        })?;
        Ok(Self {
            custody,
            handle,
            public_key,
        })
    }

    /// The custody handle of the key this signer signs with.
    #[must_use]
    pub const fn handle(&self) -> KeyHandle {
        self.handle
    }
}

impl<C: KeyCustody + 'static> CompositeSigner for CompositeCustodySigner<C> {
    fn public_key(&self) -> &CompositePublicKey {
        &self.public_key
    }

    /// Signs `preimage` under `context` through [`KeyCustody::sign_composite`]. A
    /// custody error becomes [`SignError::Custody`] with the kind
    /// `CustodyFailure::from` assigns, so a destroyed key stays key-not-found
    /// (`SCP-CRYPTO-4006`).
    async fn sign(
        &self,
        preimage: &[u8],
        context: SignatureContext,
    ) -> Result<ScpSignature, SignError> {
        self.custody
            .sign_composite(&self.handle, preimage, context)
            .await
            .map_err(|e| SignError::Custody(CustodyFailure::from(&e)))
    }
}

/// Shows the handle only.
impl<C: KeyCustody> fmt::Debug for CompositeCustodySigner<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CompositeCustodySigner")
            .field("handle", &self.handle)
            .finish_non_exhaustive()
    }
}

/// Shows the handle and the algorithm only.
impl<C: KeyCustody> fmt::Debug for CustodySigner<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CustodySigner")
            .field("handle", &self.handle)
            .field("alg", &self.alg)
            .finish_non_exhaustive()
    }
}

#[cfg(all(test, feature = "testing"))]
mod tests {
    use super::*;
    use crate::KeyRole;
    use crate::testing::InMemoryKeyCustody;
    use ed25519_dalek::{Signature, VerifyingKey};
    use scp_crypto::composite::verify;
    use scp_crypto::{CustodyFailureKind, LocalEd25519Signer};
    use sha2::{Digest, Sha256};
    use zeroize::Zeroizing;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    /// A `CustodySigner` over an in-memory custody key imported from a seed
    /// signs exactly as `LocalEd25519Signer` over that seed, so moving a
    /// caller from a raw key to custody changes no signed byte.
    #[tokio::test]
    async fn custody_signer_output_equals_local_ed25519_signer() -> TestResult {
        let digests: [[u8; 32]; 3] = [[0; 32], [0xFF; 32], Sha256::digest(b"scp").into()];
        for seed in [[7u8; 32], [0xA5u8; 32]] {
            let custody = Arc::new(InMemoryKeyCustody::new());
            let handle = custody.import_ed25519_key(&seed).await;
            let signer = CustodySigner::new(custody, handle, SigAlg::Ed25519).await?;
            let local = LocalEd25519Signer::from_seed(&seed);
            assert_eq!(signer.handle(), handle);
            assert_eq!(ScpSigner::algorithm(&signer), SigAlg::Ed25519);
            assert_eq!(
                ScpSigner::public_key(&signer),
                ScpSigner::public_key(&local)
            );
            let verifying_key = VerifyingKey::from_bytes(&<[u8; 32]>::try_from(
                ScpSigner::public_key(&signer).as_slice(),
            )?)?;
            for digest in &digests {
                let via_custody = ScpSigner::sign(&signer, digest).await?;
                let via_local = ScpSigner::sign(&local, digest).await?;
                assert_eq!(via_custody, via_local);
                verifying_key.verify_strict(digest, &Signature::from_bytes(&via_custody))?;
            }
        }
        Ok(())
    }

    /// After the custody destroys the key, a sign fails with
    /// `SignError::Custody` of kind `KeyNotFound`, and building a new signer
    /// for the handle fails with `PlatformError::KeyNotFound`.
    #[tokio::test]
    async fn custody_signer_destroyed_key_is_custody_key_not_found() -> TestResult {
        let custody = Arc::new(InMemoryKeyCustody::new());
        let handle = custody.generate_keypair(KeyType::Ed25519).await?;
        let signer = CustodySigner::new(Arc::clone(&custody), handle, SigAlg::Ed25519).await?;
        custody.destroy_key(&handle).await?;

        let err = ScpSigner::sign(&signer, &[1; 32]).await;
        assert!(
            matches!(
                &err,
                Err(SignError::Custody(failure)) if failure.kind == CustodyFailureKind::KeyNotFound
            ),
            "{err:?}"
        );
        let rebuilt = CustodySigner::new(custody, handle, SigAlg::Ed25519).await;
        assert!(
            matches!(rebuilt, Err(PlatformError::KeyNotFound)),
            "{rebuilt:?}"
        );
        Ok(())
    }

    /// A handle whose public key length belongs to another key type than the
    /// one `alg` signs with fails construction with `WrongKeyType`, naming the
    /// expected type and the type the length belongs to.
    #[tokio::test]
    async fn custody_signer_rejects_alg_key_length_mismatch() -> TestResult {
        let custody = Arc::new(InMemoryKeyCustody::new());
        let cases = [
            (
                KeyType::CompositeSigning,
                SigAlg::Ed25519,
                KeyType::Ed25519,
                KeyType::CompositeSigning,
            ),
            (
                KeyType::HpkeMlKem1024P384,
                SigAlg::Ed25519,
                KeyType::Ed25519,
                KeyType::HpkeMlKem1024P384,
            ),
        ];
        for (key_type, alg, want_expected, want_actual) in cases {
            let handle = custody.generate_keypair(key_type).await?;
            let result = CustodySigner::new(Arc::clone(&custody), handle, alg).await;
            assert!(
                matches!(
                    result,
                    Err(PlatformError::WrongKeyType { expected, actual })
                        if expected == want_expected && actual == want_actual
                ),
                "{key_type:?} with {alg:?}: {result:?}"
            );
        }
        Ok(())
    }

    /// A key-event key fails Ed25519 construction: its 2,689-byte public key
    /// reads as a composite signing key.
    #[tokio::test]
    async fn custody_signer_refuses_a_key_event_key() -> TestResult {
        let custody = Arc::new(InMemoryKeyCustody::new());
        let handle = custody.generate_key_event_keypair().await?;
        let result = CustodySigner::new(custody, handle, SigAlg::Ed25519).await;
        assert!(
            matches!(
                result,
                Err(PlatformError::WrongKeyType {
                    expected: KeyType::Ed25519,
                    actual: KeyType::CompositeSigning
                })
            ),
            "{result:?}"
        );
        Ok(())
    }

    /// The `Debug` output names the handle and the algorithm, and carries
    /// neither the seed nor the public key.
    #[tokio::test]
    async fn custody_signer_debug_has_no_key_material() -> TestResult {
        let seed = [0xA5u8; 32];
        let custody = Arc::new(InMemoryKeyCustody::new());
        let handle = custody.import_ed25519_key(&seed).await;
        let signer = CustodySigner::new(custody, handle, SigAlg::Ed25519).await?;
        let shown = format!("{signer:?}");
        assert_eq!(
            shown,
            format!("CustodySigner {{ handle: {handle:?}, alg: Ed25519, .. }}")
        );
        assert!(!shown.contains(&format!("{seed:?}")), "{shown}");
        assert!(
            !shown.contains(&format!("{:?}", ScpSigner::public_key(&signer))),
            "{shown}"
        );
        Ok(())
    }

    /// A `CompositeCustodySigner` over a custody key imported from a seed reports the
    /// public key that seed derives, and its signatures verify over the
    /// preimage under the context given and under no other.
    #[tokio::test]
    async fn composite_custody_signer_signs_with_the_seed_key() -> TestResult {
        for seed in [[7u8; 32], [0xA5u8; 32]] {
            let custody = Arc::new(InMemoryKeyCustody::new());
            let handle = custody
                .import_composite_seed(&Zeroizing::new(seed), KeyRole::Operational)
                .await?;
            let signer = CompositeCustodySigner::new(custody, handle).await?;
            let expected = crate::traits::composite_public_key(&crate::traits::composite_seed(
                &Zeroizing::new(seed),
            )?)?;
            assert_eq!(signer.handle(), handle);
            assert_eq!(
                CompositeSigner::public_key(&signer).as_bytes().as_slice(),
                expected.as_bytes()
            );
            for preimage in [&b""[..], b"scp", &[0xFF; 300]] {
                let signature =
                    CompositeSigner::sign(&signer, preimage, SignatureContext::Active).await?;
                verify(
                    CompositeSigner::public_key(&signer),
                    preimage,
                    SignatureContext::Active,
                    signature.signature(),
                )?;
                assert!(
                    verify(
                        CompositeSigner::public_key(&signer),
                        preimage,
                        SignatureContext::Host,
                        signature.signature(),
                    )
                    .is_err()
                );
            }
        }
        Ok(())
    }

    /// After the custody destroys the key, a sign fails with
    /// `SignError::Custody` of kind `KeyNotFound`, and building a new signer
    /// for the handle fails with `PlatformError::KeyNotFound`.
    #[tokio::test]
    async fn composite_custody_signer_destroyed_key_is_custody_key_not_found() -> TestResult {
        let custody = Arc::new(InMemoryKeyCustody::new());
        let handle = custody.generate_keypair(KeyType::CompositeSigning).await?;
        let signer = CompositeCustodySigner::new(Arc::clone(&custody), handle).await?;
        custody.destroy_key(&handle).await?;

        let err = CompositeSigner::sign(&signer, &[1; 32], SignatureContext::Active).await;
        assert!(
            matches!(
                &err,
                Err(SignError::Custody(failure)) if failure.kind == CustodyFailureKind::KeyNotFound
            ),
            "{err:?}"
        );
        let rebuilt = CompositeCustodySigner::new(custody, handle).await;
        assert!(
            matches!(rebuilt, Err(PlatformError::KeyNotFound)),
            "{rebuilt:?}"
        );
        Ok(())
    }

    /// A handle whose public key is not a composite key fails construction.
    #[tokio::test]
    async fn composite_custody_signer_rejects_a_non_composite_key() -> TestResult {
        let custody = Arc::new(InMemoryKeyCustody::new());
        for key_type in [KeyType::Ed25519, KeyType::HpkeMlKem1024P384] {
            let handle = custody.generate_keypair(key_type).await?;
            let result = CompositeCustodySigner::new(Arc::clone(&custody), handle).await;
            assert!(
                matches!(result, Err(PlatformError::CustodyError(_))),
                "{key_type:?}: {result:?}"
            );
        }
        Ok(())
    }

    /// A signer over a key-event key signs nothing: the custody refuses the
    /// handle with the wrong-key-type error, so `CompositeCustodySigner` is no path
    /// around R10's refusal of raw signing by a key-event key.
    #[tokio::test]
    async fn composite_custody_signer_over_key_event_key_signs_nothing() -> TestResult {
        let custody = Arc::new(InMemoryKeyCustody::new());
        let handle = custody.generate_key_event_keypair().await?;
        let signer = CompositeCustodySigner::new(Arc::clone(&custody), handle).await?;
        let result = CompositeSigner::sign(&signer, b"m", SignatureContext::Root).await;
        assert!(
            matches!(
                &result,
                Err(SignError::Custody(failure))
                    if failure.kind == CustodyFailureKind::Failed
                        && failure.detail.contains("CompositeKeyEvent")
            ),
            "{result:?}"
        );
        Ok(())
    }

    /// The `Debug` output names the handle, and carries neither the seed nor
    /// the public key.
    #[tokio::test]
    async fn composite_custody_signer_debug_has_no_key_material() -> TestResult {
        let seed = [0xA5u8; 32];
        let custody = Arc::new(InMemoryKeyCustody::new());
        let handle = custody
            .import_composite_seed(&Zeroizing::new(seed), KeyRole::Operational)
            .await?;
        let signer = CompositeCustodySigner::new(custody, handle).await?;
        let shown = format!("{signer:?}");
        assert_eq!(
            shown,
            format!("CompositeCustodySigner {{ handle: {handle:?}, .. }}")
        );
        assert!(!shown.contains(&format!("{seed:?}")), "{shown}");
        Ok(())
    }
}
