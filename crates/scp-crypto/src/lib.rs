#![doc = include_str!("../README.md")]
#![warn(missing_docs)]
#![forbid(unsafe_code)]

//! Crate contents:
//! - [`verify_ed25519_signature`]: strict Ed25519 verification (cofactorless,
//!   rejects small-order points).
//! - [`p256`]: the P-256 primitives (§9.5).
//! - [`p384`]: P-384 verification of Apple's App Attest issuer signatures
//!   (§9.3.1).
//! - [`pseudonym`]: the software-custody pseudonym derivation (§9.10.4).
//! - [`custody`]: the typed [`CustodyFailure`] a failed custody call carries.
//! - [`signer`]: the curve-neutral [`ScpSigner`] trait and its object-safe
//!   form [`DynScpSigner`].
//! - [`webpush`]: the RFC 8291 `WebPush` message encryption the relay's `WebPush`
//!   sender seals every wake body with.

pub mod custody;
pub mod p256;
pub mod p384;
pub mod pseudonym;
pub mod signer;
pub mod webpush;

pub use custody::{CustodyFailure, CustodyFailureKind};
#[cfg(any(test, feature = "testing"))]
pub use signer::LocalEd25519Signer;
pub use signer::{DynScpSigner, ScpSigner, SigAlg, SignError, SignFuture};

/// Verifies an Ed25519 signature against a public key and message bytes.
///
/// Ed25519 verification paths across the workspace call this and map the
/// `Err(String)` to their local error type, rather than re-inlining
/// `VerifyingKey::from_bytes` + `Signature::from_bytes` + `verify_strict`.
///
/// Uses strict verification (`verify_strict`), which rejects signatures
/// involving small-order points — the strongest verification mode provided
/// by ed25519-dalek.
///
/// # Errors
///
/// Returns `Err(String)` describing the failure if:
/// - `public_key` is not exactly 32 bytes
/// - `signature` is not exactly 64 bytes
/// - The signature does not verify against the message
pub fn verify_ed25519_signature(
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), String> {
    let (verifying_key, sig) = parse_key_and_signature(public_key, signature)?;

    verifying_key
        .verify_strict(message, &sig)
        .map_err(|e| format!("signature verification failed: {e}"))
}

/// Parses a public key and signature from raw byte slices into typed values.
///
/// Internal helper for [`verify_ed25519_signature`].
fn parse_key_and_signature(
    public_key: &[u8],
    signature: &[u8],
) -> Result<(ed25519_dalek::VerifyingKey, ed25519_dalek::Signature), String> {
    let pk_bytes: [u8; 32] = public_key
        .try_into()
        .map_err(|_| format!("public key must be 32 bytes, got {}", public_key.len()))?;

    let verifying_key = ed25519_dalek::VerifyingKey::from_bytes(&pk_bytes)
        .map_err(|e| format!("invalid public key: {e}"))?;

    let sig_bytes: [u8; 64] = signature
        .try_into()
        .map_err(|_| format!("signature must be 64 bytes, got {}", signature.len()))?;

    let sig = ed25519_dalek::Signature::from_bytes(&sig_bytes);

    Ok((verifying_key, sig))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use ed25519_dalek::Signer;

    use super::*;

    fn test_keypair() -> (ed25519_dalek::VerifyingKey, ed25519_dalek::SigningKey) {
        let mut rng = rand::thread_rng();
        let signing_key = ed25519_dalek::SigningKey::generate(&mut rng);
        let verifying_key = signing_key.verifying_key();
        (verifying_key, signing_key)
    }

    #[test]
    fn valid_signature_verifies() {
        let (vk, sk) = test_keypair();
        let message = b"hello SCP";
        let sig = sk.sign(message);

        let result = verify_ed25519_signature(vk.as_bytes(), message, &sig.to_bytes());
        assert!(result.is_ok(), "expected Ok, got {result:?}");
    }

    #[test]
    fn tampered_signature_fails() {
        let (vk, sk) = test_keypair();
        let message = b"hello SCP";
        let sig = sk.sign(message);
        let mut sig_bytes = sig.to_bytes();
        sig_bytes[0] ^= 0xff;

        let result = verify_ed25519_signature(vk.as_bytes(), message, &sig_bytes);
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .contains("signature verification failed"),
            "unexpected error message"
        );
    }

    #[test]
    fn wrong_key_fails() {
        let (_, sk) = test_keypair();
        let (other_vk, _) = test_keypair();
        let message = b"hello SCP";
        let sig = sk.sign(message);

        let result = verify_ed25519_signature(other_vk.as_bytes(), message, &sig.to_bytes());
        assert!(result.is_err());
    }

    #[test]
    fn wrong_message_fails() {
        let (vk, sk) = test_keypair();
        let sig = sk.sign(b"original message");

        let result = verify_ed25519_signature(vk.as_bytes(), b"different message", &sig.to_bytes());
        assert!(result.is_err());
    }

    #[test]
    fn short_public_key_fails() {
        let result = verify_ed25519_signature(&[0u8; 16], b"msg", &[0u8; 64]);
        assert!(result.is_err());
        assert!(
            result.unwrap_err().contains("public key must be 32 bytes"),
            "unexpected error message"
        );
    }

    #[test]
    fn short_signature_fails() {
        let (vk, _) = test_keypair();
        let result = verify_ed25519_signature(vk.as_bytes(), b"msg", &[0u8; 32]);
        assert!(result.is_err());
        assert!(
            result.unwrap_err().contains("signature must be 64 bytes"),
            "unexpected error message"
        );
    }

    #[test]
    fn empty_public_key_fails() {
        let result = verify_ed25519_signature(&[], b"msg", &[0u8; 64]);
        assert!(result.is_err());
        assert!(
            result.unwrap_err().contains("public key must be 32 bytes"),
            "unexpected error message"
        );
    }

    #[test]
    fn empty_signature_fails() {
        let (vk, _) = test_keypair();
        let result = verify_ed25519_signature(vk.as_bytes(), b"msg", &[]);
        assert!(result.is_err());
        assert!(
            result.unwrap_err().contains("signature must be 64 bytes"),
            "unexpected error message"
        );
    }

    #[test]
    fn empty_message_works() {
        let (vk, sk) = test_keypair();
        let sig = sk.sign(b"");

        let result = verify_ed25519_signature(vk.as_bytes(), b"", &sig.to_bytes());
        assert!(result.is_ok());
    }

    /// RFC 8032 §7.1 TEST 1: the secret key, public key and signature of the
    /// empty message, copied from the RFC. Pins the bytes ed25519-dalek
    /// produces, so a dependency upgrade that changed signing output fails here.
    const RFC8032_TEST1_SECRET: &str =
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
    const RFC8032_TEST1_PUBLIC: &str =
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
    const RFC8032_TEST1_SIGNATURE: &str = "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065\
         224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b";

    /// The Ed25519 group order L = 2^252 + 27742317777372353535851937790883648493,
    /// little-endian.
    const GROUP_ORDER_L: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x10,
    ];

    #[test]
    fn rfc8032_test1_signature_is_byte_identical() {
        let secret: [u8; 32] = hex::decode(RFC8032_TEST1_SECRET)
            .unwrap()
            .try_into()
            .unwrap();
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&secret);

        assert_eq!(
            hex::encode(signing_key.verifying_key().as_bytes()),
            RFC8032_TEST1_PUBLIC
        );
        let sig = signing_key.sign(b"");
        assert_eq!(hex::encode(sig.to_bytes()), RFC8032_TEST1_SIGNATURE);

        let public = hex::decode(RFC8032_TEST1_PUBLIC).unwrap();
        assert!(verify_ed25519_signature(&public, b"", &sig.to_bytes()).is_ok());
    }

    #[test]
    fn verify_strict_rejects_s_plus_l() {
        let (vk, sk) = test_keypair();
        let message = b"malleability";
        let mut sig_bytes = sk.sign(message).to_bytes();
        assert!(verify_ed25519_signature(vk.as_bytes(), message, &sig_bytes).is_ok());

        // s occupies bytes 32..64, little-endian. s < L < 2^253, so s + L fits
        // in 32 bytes and the final carry is zero.
        let mut carry = 0u16;
        for (byte, l) in sig_bytes[32..].iter_mut().zip(GROUP_ORDER_L) {
            let sum = u16::from(*byte) + u16::from(l) + carry;
            *byte = sum.to_le_bytes()[0];
            carry = sum >> 8;
        }
        assert_eq!(carry, 0);

        let result = verify_ed25519_signature(vk.as_bytes(), message, &sig_bytes);
        assert!(result.is_err(), "s + L must not verify, got {result:?}");
    }

    #[test]
    fn verify_strict_rejects_small_order_key() {
        // The identity point as the public key, and R = identity, s = 0 as the
        // signature: R == [s]B - [k]A holds for every message.
        let mut identity = [0u8; 32];
        identity[0] = 1;
        let mut sig_bytes = [0u8; 64];
        sig_bytes[..32].copy_from_slice(&identity);
        let message = b"any message";

        // Cofactorless non-strict verification accepts the pair, so this test
        // fails if verify_ed25519_signature stops using verify_strict.
        let vk = ed25519_dalek::VerifyingKey::from_bytes(&identity).unwrap();
        let sig = ed25519_dalek::Signature::from_bytes(&sig_bytes);
        assert!(ed25519_dalek::Verifier::verify(&vk, message, &sig).is_ok());

        let result = verify_ed25519_signature(&identity, message, &sig_bytes);
        assert!(
            result.is_err(),
            "small-order key must not verify, got {result:?}"
        );
    }
}
