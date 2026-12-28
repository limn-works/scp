use core::future::Future;

use zeroize::Zeroizing;

use super::{
    CompositeSignFuture, CompositeSigner, DynCompositeSigner, DynScpSigner, LocalEd25519Signer,
    ScpSigner, SigAlg, SignError,
};
use crate::SignatureContext;
use crate::composite::{self, CompositePublicKey, CompositeSigningKey};
use crate::custody::{CustodyFailure, CustodyFailureKind};
use crate::seed::CompositeSeed;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn block_on<F: Future>(future: F) -> Result<F::Output, &'static str> {
    use core::pin::pin;
    use core::task::{Context, Poll, Waker};
    let mut future = pin!(future);
    let mut cx = Context::from_waker(Waker::noop());
    match future.as_mut().poll(&mut cx) {
        Poll::Ready(value) => Ok(value),
        Poll::Pending => Err("an in-process signer's future is ready on first poll"),
    }
}

fn key(byte: u8) -> Result<CompositeSigningKey, Box<dyn std::error::Error>> {
    let seed = CompositeSeed::from_bytes(&Zeroizing::new([byte; 32]))?;
    Ok(seed.signing_key()?)
}

/// A composite key signs the full preimage under the context given: the
/// field verifies over that preimage and context, and fails under another
/// context and over another preimage.
#[test]
fn composite_key_signs_the_preimage_under_its_context() -> TestResult {
    let key = key(0x11)?;
    let preimage = b"SCP-TEST-PREIMAGE-V1:payload";
    let field = block_on(CompositeSigner::sign(
        &key,
        preimage,
        SignatureContext::Active,
    ))??;
    let signature = field.signature();
    let public = CompositeSigner::public_key(&key);
    composite::verify(public, preimage, SignatureContext::Active, signature)?;
    assert!(composite::verify(public, preimage, SignatureContext::Root, signature).is_err());
    assert!(composite::verify(public, b"another", SignatureContext::Active, signature).is_err());
    assert_eq!(public, &key.public_key());
    Ok(())
}

/// The composite refuses the recovery context, which only SLH-DSA takes.
#[test]
fn composite_key_refuses_the_recovery_context() -> TestResult {
    let key = key(0x12)?;
    let result = block_on(CompositeSigner::sign(
        &key,
        b"m",
        SignatureContext::Recovery,
    ))?;
    assert!(matches!(result, Err(SignError::Backend(_))));
    Ok(())
}

/// The erased signer forwards the public key and the signature.
#[test]
fn dyn_signer_forwards() -> TestResult {
    let key = key(0x13)?;
    let public = key.public_key();
    let signer: Box<dyn DynCompositeSigner> = Box::new(key);
    assert_eq!(signer.public_key(), &public);
    let field = block_on(signer.sign_boxed(b"m", SignatureContext::Active))??;
    composite::verify(&public, b"m", SignatureContext::Active, field.signature())?;
    Ok(())
}

struct RefusingSigner {
    kind: CustodyFailureKind,
    public: CompositePublicKey,
}

impl CompositeSigner for RefusingSigner {
    fn public_key(&self) -> &CompositePublicKey {
        &self.public
    }

    async fn sign(
        &self,
        _preimage: &[u8],
        _context: SignatureContext,
    ) -> Result<crate::signature_field::ScpSignature, SignError> {
        Err(SignError::Custody(CustodyFailure {
            kind: self.kind,
            detail: "refused by the test custody".to_owned(),
        }))
    }
}

/// `SignError::Custody` carries the custody's failure kind and detail
/// unchanged through the erased signer, so a caller can map the kind to its
/// error code.
#[test]
fn sign_error_custody_carries_kind() -> TestResult {
    for kind in [
        CustodyFailureKind::KeyNotFound,
        CustodyFailureKind::PseudonymRejected,
        CustodyFailureKind::StorageClosed,
        CustodyFailureKind::StorageLockHeld,
        CustodyFailureKind::TimedOut,
        CustodyFailureKind::Failed,
    ] {
        let signer: Box<dyn DynCompositeSigner> = Box::new(RefusingSigner {
            kind,
            public: key(0x14)?.public_key(),
        });
        let future: CompositeSignFuture<'_> = signer.sign_boxed(b"m", SignatureContext::Active);
        let Err(error) = block_on(future)? else {
            return Err("a refusing signer signed".into());
        };
        let SignError::Custody(failure) = &error else {
            return Err(format!("expected SignError::Custody, got {error:?}").into());
        };
        assert_eq!(failure.kind, kind);
        assert_eq!(failure.detail, "refused by the test custody");
        assert_eq!(
            error.to_string(),
            "custody refused to sign: key custody failed: refused by the test custody"
        );
    }
    Ok(())
}

/// `LocalEd25519Signer` signs the 32-byte digest as the RFC 8032 message, so
/// its output equals `ed25519_dalek::SigningKey::sign` over the same bytes,
/// and the signature passes `verify_strict`; the erased form forwards all
/// three.
#[test]
fn local_ed25519_signer_matches_dalek() -> TestResult {
    use ed25519_dalek::{Signer as _, SigningKey};

    for seed in [[7u8; 32], [0xA5u8; 32]] {
        let dalek = SigningKey::from_bytes(&seed);
        let signer = LocalEd25519Signer::from_seed(&seed);
        assert_eq!(ScpSigner::algorithm(&signer), SigAlg::Ed25519);
        assert_eq!(
            ScpSigner::public_key(&signer),
            dalek.verifying_key().to_bytes().to_vec()
        );
        for digest in [[0u8; 32], [0xFFu8; 32], [0x3Cu8; 32]] {
            let signature = block_on(ScpSigner::sign(&signer, &digest))??;
            assert_eq!(signature, dalek.sign(&digest).to_bytes());
            dalek
                .verifying_key()
                .verify_strict(&digest, &ed25519_dalek::Signature::from_bytes(&signature))?;
        }
        let erased: Box<dyn DynScpSigner> = Box::new(LocalEd25519Signer::from_seed(&seed));
        assert_eq!(erased.algorithm(), SigAlg::Ed25519);
        assert_eq!(
            erased.public_key(),
            dalek.verifying_key().to_bytes().to_vec()
        );
        assert_eq!(
            block_on(erased.sign_boxed(&[0x42; 32]))??,
            dalek.sign(&[0x42; 32]).to_bytes()
        );
    }
    Ok(())
}

/// `LocalEd25519Signer`'s `Debug` output carries the public key and no byte
/// sequence of the private key.
#[test]
fn local_ed25519_signer_debug_redacts_private_key() {
    let signer = LocalEd25519Signer::from_seed(&[0xA5u8; 32]);
    let shown = format!("{signer:?}");
    assert!(!shown.contains("165, 165, 165"), "{shown}");
    assert!(shown.starts_with("LocalEd25519Signer"), "{shown}");
}
