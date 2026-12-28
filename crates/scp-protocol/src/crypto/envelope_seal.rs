//! RFC 9180 HPKE envelope seal/open for arbitrary-length payloads.
//!
//! Used for invitation bundle encryption (spec §5.12.3.1), over the
//! MLKEM1024-P384 suite of the shared [`crate::crypto::hpke`] core
//! (`09-security-model.md` §9.5, Base mode). The recipient key is the invitee
//! `KeyPackage`'s `0xFF01` `scp_wrapping_key` (§9.16.1), held in the invitee's
//! `KeyCustody`. The invitation-specific `info`/`aad` domain separators
//! distinguish these ciphertexts from sender-key, access-key, broadcast-key,
//! and private-state HPKE.

use scp_crypto::mlkem1024p384::{KemSharedSecret, MlKem1024P384Enc, MlKem1024P384PublicKey};
use sha2::{Digest, Sha256};

use zeroize::Zeroizing;

use crate::crypto::hpke::mlkem1024p384;

/// Errors from envelope seal/open operations.
#[derive(Debug, thiserror::Error)]
pub enum EnvelopeSealError {
    /// HPKE encryption failed.
    #[error("HPKE encryption failed: {0}")]
    SealFailed(String),
    /// HPKE decryption failed.
    #[error("HPKE decryption failed: {0}")]
    OpenFailed(String),
}

/// Appends `data` to `buf` with a 4-byte big-endian length prefix.
///
/// Used by `build_invitation_info` and `build_invitation_aad` to enforce
/// unambiguous field boundaries (§9.5.1).
///
/// # Errors
///
/// [`EnvelopeSealError::SealFailed`] for a field of 2^32 bytes or more, which
/// a BE32 prefix cannot name, so no two inputs share one encoding.
fn append_length_prefixed(buf: &mut Vec<u8>, data: &[u8]) -> Result<(), EnvelopeSealError> {
    let len = u32::try_from(data.len())
        .map_err(|_| EnvelopeSealError::SealFailed("field exceeds 2^32 - 1 bytes".to_owned()))?;
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(data);
    Ok(())
}

/// Derives a routing ID by hashing a DID with a domain separator.
/// Format: `SHA-256(len(did) || did || domain)` where `len` is a 4-byte
/// big-endian length prefix, preventing boundary-shift attacks where a DID
/// suffix could be confused with the domain prefix.
fn derive_routing_id(did: &str, domain: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    let did_bytes = did.as_bytes();
    // A DID is bounded far below 2^32 bytes by every decoder that yields one
    // (`03-identity.md`), so the prefix names its length exactly.
    hasher.update(
        u32::try_from(did_bytes.len())
            .unwrap_or(u32::MAX)
            .to_be_bytes(),
    );
    hasher.update(did_bytes);
    hasher.update(domain);
    let result = hasher.finalize();
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(&result);
    bytes
}

/// Derives a personal invitation routing ID for a DID.
/// `SHA-256(len(did) || did || b"scp-invitations")` per spec §5.12.3.
#[must_use]
pub fn derive_invitation_routing_id(did: &str) -> [u8; 32] {
    derive_routing_id(did, b"scp-invitations")
}

/// Derives a key package routing ID for a DID.
/// `SHA-256(len(did) || did || b"scp-key-packages")`.
#[must_use]
pub fn derive_key_package_routing_id(did: &str) -> [u8; 32] {
    derive_routing_id(did, b"scp-key-packages")
}

/// Builds the HPKE `info` string for invitation HPKE (§5.12.3.1).
/// Format: `"scp-invitation-v1" || len(context_id) || context_id || len(creator_did) || creator_did`
fn build_invitation_info(
    context_id: &str,
    creator_did: &str,
) -> Result<Vec<u8>, EnvelopeSealError> {
    let mut info = Vec::new();
    info.extend_from_slice(b"scp-invitation-v1");
    append_length_prefixed(&mut info, context_id.as_bytes())?;
    append_length_prefixed(&mut info, creator_did.as_bytes())?;
    Ok(info)
}

/// Builds the AEAD AAD for invitation HPKE (distinct from the HPKE `info`).
/// Format: `"scp-invitation-aad-v1" || len(context_id) || context_id || len(creator_did) || creator_did`
///
/// The ephemeral public key (`enc`) is NOT carried in the AAD: RFC 9180 binds
/// `enc` into the key schedule via `kem_context = enc || pkRm` (§4.1), so an
/// ephemeral-key substitution already produces a different derived key and
/// fails AEAD verification. Including `enc` in the AAD would be redundant (and
/// caused a build-AAD-before-enc-exists ordering wart). See spec §5.12.3.1.
fn build_invitation_aad(context_id: &str, creator_did: &str) -> Result<Vec<u8>, EnvelopeSealError> {
    let mut aad = Vec::new();
    aad.extend_from_slice(b"scp-invitation-aad-v1");
    append_length_prefixed(&mut aad, context_id.as_bytes())?;
    append_length_prefixed(&mut aad, creator_did.as_bytes())?;
    Ok(aad)
}

/// HPKE-seals an arbitrary-length payload to a recipient's MLKEM1024-P384
/// public key (`09-security-model.md` §9.5 Base mode, §5.12.3.1).
///
/// `recipient` is the invitee `KeyPackage`'s `0xFF01` `scp_wrapping_key`, taken
/// only after the `KeyPackage`'s §9.7.1 attestation verifies; its type means
/// §9.5 key validation ran when it was decoded. Returns `(sealed, enc)`:
/// `sealed` is the HPKE ciphertext (`ciphertext || tag`, the payload plus 16
/// bytes) and `enc` is the 1,665-byte encapsulated key. There is no external
/// nonce; RFC 9180 derives the AEAD nonce.
///
/// # Errors
///
/// Returns [`EnvelopeSealError::SealFailed`] if HPKE sealing fails.
pub fn hpke_seal_invitation(
    plaintext: &[u8],
    recipient: &MlKem1024P384PublicKey,
    context_id: &str,
    creator_did: &str,
) -> Result<(Vec<u8>, MlKem1024P384Enc), EnvelopeSealError> {
    let info = build_invitation_info(context_id, creator_did)?;
    let aad = build_invitation_aad(context_id, creator_did)?;

    let (enc, ct) = mlkem1024p384::seal(recipient, &info, &aad, plaintext)
        .map_err(|e| EnvelopeSealError::SealFailed(e.to_string()))?;

    Ok((ct, enc))
}

/// HPKE-opens a sealed invitation whose KEM shared secret came from
/// `KeyCustody::decapsulate` (spec §5.12.3.1, §9.16.2 Open, ADR-073 decision
/// 7).
///
/// This is the only invitation open. The recipient key is the joiner's
/// MLKEM1024-P384 wrapping key (§9.16.1), held in custody; the runtime holds
/// no wrapping private key. `KeyCustody::decapsulate(h, wire_enc)` checks
/// `enc` (1,665 bytes, its last 97 bytes a P-384 point, §9.5) and runs the
/// KEM inside custody; this function runs `KeySchedule_base` and the AEAD open
/// over its output. The `info` and `aad` come from the same builders as the
/// seal side.
///
/// A shared secret from another key or another `enc`, or a wrong `info` or
/// `aad`, fails closed as an AEAD tag mismatch, indistinguishable from a
/// wrong-key error.
///
/// `context_id` and `creator_did` are the binding hints that build `info` and
/// `aad`; a successful open proves the sealer used the same values. The caller
/// still cross-checks them against the decrypted, signature-verified bundle
/// before deriving any authority.
///
/// The plaintext is returned in [`Zeroizing`], so it is wiped when dropped.
///
/// # Errors
///
/// Returns [`EnvelopeSealError::OpenFailed`] if HPKE open fails (wrong shared
/// secret, wrong context or DID binding, or tampered `sealed`).
pub fn hpke_open_invitation(
    sealed: &[u8],
    shared: &KemSharedSecret,
    context_id: &str,
    creator_did: &str,
) -> Result<Zeroizing<Vec<u8>>, EnvelopeSealError> {
    let info = build_invitation_info(context_id, creator_did)?;
    let aad = build_invitation_aad(context_id, creator_did)?;

    mlkem1024p384::custody::open_with_shared_secret(shared, &info, &aad, sealed)
        .map_err(|e| EnvelopeSealError::OpenFailed(e.to_string()))
}

#[cfg(test)]
mod tests {
    use scp_crypto::mlkem1024p384::{ENC_LEN, MlKem1024P384PrivateKey, decapsulate};

    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    /// The joiner's open as custody runs it: check the wire `enc`, decapsulate
    /// it under the recipient key (the software custody's
    /// `KeyCustody::decapsulate` path, `scp_platform::traits::
    /// mlkem1024p384_decapsulate`), then open with the shared secret.
    fn open_as_custody(
        key: &MlKem1024P384PrivateKey,
        sealed: &[u8],
        wire_enc: &[u8],
        context_id: &str,
        creator_did: &str,
    ) -> Result<Zeroizing<Vec<u8>>, Box<dyn std::error::Error>> {
        let enc = MlKem1024P384Enc::from_bytes(wire_enc)?;
        let shared = decapsulate(key, &enc);
        Ok(hpke_open_invitation(
            sealed,
            &shared,
            context_id,
            creator_did,
        )?)
    }

    /// PQ-007 criterion 1, the invitation bundle: a seal to a generated key
    /// opens through custody decapsulation under MLKEM1024-P384.
    #[test]
    fn invitation_hpke_round_trips_mlkem1024p384() -> TestResult {
        let key = MlKem1024P384PrivateKey::generate()?;
        let plaintext = b"hello world, this is an invitation bundle";
        let (sealed, enc) =
            hpke_seal_invitation(plaintext, &key.public_key(), "ctx-123", "did:dht:alice")?;
        let recovered = open_as_custody(&key, &sealed, enc.as_bytes(), "ctx-123", "did:dht:alice")?;
        assert_eq!(recovered.as_slice(), plaintext);
        Ok(())
    }

    /// §9.5: `enc` is 1,665 bytes, and the seal is the payload plus 16.
    #[test]
    fn seal_emits_a_1665_byte_enc() -> TestResult {
        let key = MlKem1024P384PrivateKey::generate()?;
        let (sealed, enc) =
            hpke_seal_invitation(b"payload", &key.public_key(), "ctx-123", "did:dht:alice")?;
        assert_eq!(enc.as_bytes().len(), ENC_LEN);
        assert_eq!(ENC_LEN, 1665);
        assert_eq!(sealed.len(), b"payload".len() + 16);
        Ok(())
    }

    /// A wrong `context_id` or `creator_did` on open, another recipient's key,
    /// or a tampered ciphertext each fail the AEAD.
    #[test]
    fn open_fails_on_every_binding_change() -> TestResult {
        let key = MlKem1024P384PrivateKey::generate()?;
        let other = MlKem1024P384PrivateKey::generate()?;
        let (sealed, enc) =
            hpke_seal_invitation(b"payload", &key.public_key(), "ctx-123", "did:dht:alice")?;
        let mut tampered = sealed.clone();
        *tampered.first_mut().ok_or("empty")? ^= 0x01;
        for (what, recipient, ct, ctx, creator) in [
            ("context", &key, &sealed, "ctx-WRONG", "did:dht:alice"),
            ("creator", &key, &sealed, "ctx-123", "did:dht:mallory"),
            ("recipient", &other, &sealed, "ctx-123", "did:dht:alice"),
            ("ciphertext", &key, &tampered, "ctx-123", "did:dht:alice"),
        ] {
            let shared = decapsulate(recipient, &enc);
            assert!(
                matches!(
                    hpke_open_invitation(ct, &shared, ctx, creator),
                    Err(EnvelopeSealError::OpenFailed(_))
                ),
                "{what}"
            );
        }
        Ok(())
    }

    /// §9.5: an `enc` of another length, or whose P-384 part is off the curve,
    /// fails the check that precedes decapsulation.
    #[test]
    fn malformed_enc_fails_before_decapsulation() -> TestResult {
        let key = MlKem1024P384PrivateKey::generate()?;
        let (_, enc) =
            hpke_seal_invitation(b"payload", &key.public_key(), "ctx-123", "did:dht:alice")?;
        let wire = enc.as_bytes();
        let mut off_curve = wire.to_vec();
        *off_curve.last_mut().ok_or("empty")? ^= 0x01;
        for (what, bytes) in [
            ("1,664 bytes", wire[..ENC_LEN - 1].to_vec()),
            ("1,666 bytes", [wire.as_slice(), &[0]].concat()),
            ("65 bytes", wire[..65].to_vec()),
            ("off the curve", off_curve),
        ] {
            assert!(MlKem1024P384Enc::from_bytes(&bytes).is_err(), "{what}");
        }
        Ok(())
    }

    #[test]
    fn routing_id_derivation() {
        let id1 = derive_invitation_routing_id("did:dht:alice");
        let id2 = derive_invitation_routing_id("did:dht:alice");
        let id3 = derive_invitation_routing_id("did:dht:bob");

        assert_eq!(id1, id2); // Deterministic
        assert_ne!(id1, id3); // Different for different DIDs
    }

    #[test]
    fn large_payload_round_trips() -> TestResult {
        let key = MlKem1024P384PrivateKey::generate()?;
        // 10 KB, larger than a typical Welcome.
        let plaintext = vec![0x42u8; 10_000];
        let (sealed, enc) =
            hpke_seal_invitation(&plaintext, &key.public_key(), "ctx-large", "did:dht:alice")?;
        let recovered =
            open_as_custody(&key, &sealed, enc.as_bytes(), "ctx-large", "did:dht:alice")?;
        assert_eq!(recovered.as_slice(), plaintext.as_slice());
        Ok(())
    }
}
