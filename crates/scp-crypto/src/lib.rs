#![doc = include_str!("../README.md")]
#![warn(missing_docs)]
#![forbid(unsafe_code)]

//! Crate contents:
//! - [`verify_ed25519_signature`]: strict Ed25519 verification (cofactorless,
//!   rejects small-order points).
//! - [`p256`]: the P-256 primitives standards outside SCP fix: ES256 push
//!   provider tokens, Web Push ECDH, and the pseudonym's seed-to-point step
//!   (§9.5, §9.10.4.A).
//! - [`p384`]: P-384 verification of Apple's App Attest issuer signatures
//!   (§9.3.1), and the P-384 arithmetic of the two modules below.
//! - [`composite`]: the composite signature `id-MLDSA87-ECDSA-P384-SHA512` of
//!   RFC 10073 (§9.5 "Composite signature").
//! - [`mlkem1024p384`]: the MLKEM1024-P384 KEM of draft-ietf-hpke-pq-05
//!   (§9.5 "HPKE").
//! - [`slh_dsa`]: SLH-DSA-SHA2-192s (FIPS 205), the recovery-key signature
//!   (§9.5 "Recovery signature").
//! - [`signature_context`]: the [`SignatureContext`] every signing function
//!   takes, one per kind of signing key (§9.5).
//! - [`seed`]: the 32-byte seeds identity keys derive from (§9.5 "Keys from
//!   seeds").
//! - [`key_id`]: the `key_id` that names a signing key (§9.5 "`key_id`").
//! - [`signature_field`]: the 4,732-byte signature field (§9.5 "The
//!   signature field").
//! - [`pseudonym`]: the software-custody pseudonym derivation (§9.10.4).
//! - [`custody`]: the typed [`CustodyFailure`] a failed custody call carries.
//! - [`signer`]: the Ed25519 [`ScpSigner`] and composite [`CompositeSigner`]
//!   traits and their object-safe forms.
//! - [`mlkem768`]: ML-KEM-768, the post-quantum half of the TLS key exchange
//!   X25519MLKEM768 that every node connection uses (§9.13).
//! - [`webpush`]: the RFC 8291 `WebPush` message encryption the relay's `WebPush`
//!   sender seals every wake body with.

pub mod composite;
pub mod custody;
pub mod kdf;
pub mod key_id;
pub mod mlkem1024p384;
pub mod mlkem768;
pub mod p256;
pub mod p384;
pub mod pseudonym;
pub mod seed;
pub mod signature_context;
pub mod signature_field;
pub mod signer;
pub mod slh_dsa;
pub mod webpush;

pub use custody::{CustodyFailure, CustodyFailureKind};
pub use signature_context::SignatureContext;
#[cfg(any(test, feature = "testing"))]
pub use signer::LocalEd25519Signer;
pub use signer::{
    CompositeSignFuture, CompositeSigner, DynCompositeSigner, DynScpSigner, ScpSigner, SigAlg,
    SignError, SignFuture,
};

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
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&rand::random());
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
    ///
    /// Spec 25 (`.docs/specs/25-test-vectors.md` §25.2) uses this seed as its
    /// P-256 reference seed, so `scripts/check-test-vectors-p256.py` scans this
    /// file; the public key and signature are declared there as RFC 8032 values.
    const RFC8032_TEST1_SECRET: &str =
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
    const RFC8032_TEST1_PUBLIC: &str =
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
    const RFC8032_TEST1_SIGNATURE: &str = "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065\
         224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b";

    /// RFC 8032 §7.1 TEST 2: the one-byte message `72`. TEST 1 signs the empty
    /// message, which leaves the hash nothing to drop, duplicate or
    /// length-prefix; this vector pins how the message reaches SHA-512.
    ///
    /// Spec 25 §25.2 uses this seed as its P-256 secondary seed.
    const RFC8032_TEST2_SECRET: &str =
        "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb";
    const RFC8032_TEST2_PUBLIC: &str =
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c";
    const RFC8032_TEST2_MESSAGE: [u8; 1] = [0x72];
    const RFC8032_TEST2_SIGNATURE: &str = "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223\
         ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00";

    /// The encoding of the Ed25519 identity point, which has order 1.
    const IDENTITY: [u8; 32] = {
        let mut bytes = [0u8; 32];
        bytes[0] = 1;
        bytes
    };

    /// The compressed Ed25519 basepoint B (RFC 8032 §5.1), which has order L.
    const BASEPOINT: [u8; 32] = {
        let mut bytes = [0x66u8; 32];
        bytes[0] = 0x58;
        bytes
    };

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
    fn rfc8032_test2_signature_is_byte_identical() {
        let secret: [u8; 32] = hex::decode(RFC8032_TEST2_SECRET)
            .unwrap()
            .try_into()
            .unwrap();
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&secret);

        assert_eq!(
            hex::encode(signing_key.verifying_key().as_bytes()),
            RFC8032_TEST2_PUBLIC
        );
        let sig = signing_key.sign(&RFC8032_TEST2_MESSAGE);
        assert_eq!(hex::encode(sig.to_bytes()), RFC8032_TEST2_SIGNATURE);

        let public = hex::decode(RFC8032_TEST2_PUBLIC).unwrap();
        let signature = hex::decode(RFC8032_TEST2_SIGNATURE).unwrap();
        assert!(verify_ed25519_signature(&public, &RFC8032_TEST2_MESSAGE, &signature).is_ok());
        // The same signature over a different one-byte message must not verify,
        // so the message bytes reach the verification hash.
        assert!(verify_ed25519_signature(&public, &[0x73], &signature).is_err());
    }

    /// Reduces a 512-bit little-endian integer modulo the group order L, as
    /// RFC 8032 §5.1.7 step 2 reduces SHA-512(R || A || M) to k.
    fn reduce_mod_l(wide: &[u8; 64]) -> [u8; 32] {
        let order: [u64; 4] =
            core::array::from_fn(|i| u64::from_le_bytes(GROUP_ORDER_L.as_chunks::<8>().0[i]));
        // r < L < 2^253 throughout, so 2r + 1 fits in four limbs.
        let mut r = [0u64; 4];
        for bit in (0..512).rev() {
            let mut carry = u64::from((wide[bit / 8] >> (bit % 8)) & 1);
            for limb in &mut r {
                let next = *limb >> 63;
                *limb = (*limb << 1) | carry;
                carry = next;
            }
            if r.iter().rev().cmp(order.iter().rev()) != core::cmp::Ordering::Less {
                let mut borrow = false;
                for (limb, l) in r.iter_mut().zip(order) {
                    let (diff, b1) = limb.overflowing_sub(l);
                    let (diff, b2) = diff.overflowing_sub(u64::from(borrow));
                    *limb = diff;
                    borrow = b1 || b2;
                }
            }
        }
        let mut out = [0u8; 32];
        for (chunk, limb) in out.as_chunks_mut::<8>().0.iter_mut().zip(r) {
            *chunk = limb.to_le_bytes();
        }
        out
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
        // A = identity, R = B, s = 1: [s]B - [k]A = B - O = B = R for every
        // message. R has order L, so only verify_strict's small-order check on
        // the key can reject the pair.
        let mut sig_bytes = [0u8; 64];
        sig_bytes[..32].copy_from_slice(&BASEPOINT);
        sig_bytes[32] = 1;
        let message = b"any message";

        // Cofactorless non-strict verification accepts the pair.
        let vk = ed25519_dalek::VerifyingKey::from_bytes(&IDENTITY).unwrap();
        let sig = ed25519_dalek::Signature::from_bytes(&sig_bytes);
        assert!(ed25519_dalek::Verifier::verify(&vk, message, &sig).is_ok());

        let result = verify_ed25519_signature(&IDENTITY, message, &sig_bytes);
        assert!(
            result.is_err(),
            "small-order key must not verify, got {result:?}"
        );
    }

    #[test]
    fn verify_strict_rejects_small_order_r() {
        // A = B (secret scalar 1), R = identity, s = k mod L with
        // k = SHA-512(R || A || M): [s]B - [k]A = [k]B - [k]B = O = R. A has
        // order L, so only verify_strict's small-order check on R can reject
        // the pair.
        use sha2::Digest;
        let message = b"any message";
        let mut hasher = sha2::Sha512::new();
        hasher.update(IDENTITY);
        hasher.update(BASEPOINT);
        hasher.update(message);
        let wide: [u8; 64] = hasher.finalize().into();
        let mut sig_bytes = [0u8; 64];
        sig_bytes[..32].copy_from_slice(&IDENTITY);
        sig_bytes[32..].copy_from_slice(&reduce_mod_l(&wide));

        // Cofactorless non-strict verification accepts the pair.
        let vk = ed25519_dalek::VerifyingKey::from_bytes(&BASEPOINT).unwrap();
        let sig = ed25519_dalek::Signature::from_bytes(&sig_bytes);
        assert!(ed25519_dalek::Verifier::verify(&vk, message, &sig).is_ok());

        let result = verify_ed25519_signature(&BASEPOINT, message, &sig_bytes);
        assert!(
            result.is_err(),
            "small-order R must not verify, got {result:?}"
        );
    }
}
