//! A UCAN's ES256 signature under the attestation arm
//! (`09-security-model.md` §9.5, "UCAN signing", and §9.7.1, where UCAN
//! tokens take the attestation class; SCP-407 criterion 6).
//!
//! The verifier reads the header, the payload and the signature from the
//! token's encoded JWT, never from its decoded fields, so it judges exactly
//! the bytes on the wire: the header must name `alg` `"ES256"` and `kid`
//! `"#active"`, and the signature verifies over
//! `SHA-256(header_b64 ‖ "." ‖ payload_b64)` under the `Current` `#active`
//! key of the issuer the payload's `iss` names.
//!
//! The signature must be the low-`s` form, as every SCP signature is
//! (§9.5): this verifier reads the issuer's key from an SCP key state, so
//! it only ever judges a token an SCP identity issued, and §9.5's exemption
//! for a JOSE ES256 signature an outside party issued does not reach it. A
//! second encoding would let a holder of a revoked token re-encode its
//! signature and give the copy a new revocation identifier. It returns the
//! payload it decoded from the signed bytes, the only payload a caller reads
//! capabilities from.
//!
//! [`es256_signing_digest`] is the one public function that gives a signer
//! the digest an ES256 UCAN signature covers. It takes the unsigned UCAN as
//! types, a [`UcanHeader`] naming ES256 under `#active` and a
//! [`UcanPayload`], and encodes both here, so the `#active` key signs only
//! the signing input of a UCAN, never bytes a caller chose. The digest is
//! never the SHA-256 of another SCP preimage either: every registered
//! separator carries a `:`, which no base64url segment holds.

use std::str::FromStr;
use std::time::SystemTime;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use scp_did::Identifier;
use scp_kel::ResolvedState;

use sha2::{Digest as _, Sha256};

use super::{ES256_KID, UcanHeader, UcanPayload, UcanToken};
use crate::crypto::anchored_key::AnchoredKeyError;
use crate::crypto::canonical::PreimageDigest;
use crate::crypto::class_arm::{ClassArmError, verify_attestation_arm};

/// The digest an ES256 UCAN signature covers, `SHA-256(base64url(header)
/// "." base64url(payload))`, for the unsigned UCAN `header` and `payload`,
/// each JSON-encoded here as the token's segments encode it.
///
/// It takes no signing input or payload bytes, so a signer never signs
/// bytes its caller chose under the ES256 header:
///
/// ```compile_fail,E0061
/// let _ = scp_protocol::crypto::ucan::es256::es256_signing_digest("e30.e30");
/// ```
///
/// # Errors
///
/// [`ClassArmError::SignatureInvalid`] when `header` does not name `alg`
/// `"ES256"` and `kid` `"#active"`;
/// [`ClassArmError::PreimageUnencodable`] when either cannot be encoded.
pub fn es256_signing_digest(
    header: &UcanHeader,
    payload: &UcanPayload,
) -> Result<PreimageDigest, ClassArmError> {
    if !names_es256(header) {
        return Err(ClassArmError::SignatureInvalid);
    }
    let segment = |json: Result<Vec<u8>, serde_json::Error>| {
        json.map(|bytes| URL_SAFE_NO_PAD.encode(bytes))
            .map_err(|_| ClassArmError::PreimageUnencodable)
    };
    let signing_input = format!(
        "{}.{}",
        segment(serde_json::to_vec(header))?,
        segment(serde_json::to_vec(payload))?
    );
    Ok(digest_of(&signing_input))
}

/// Whether `header` names `alg` `"ES256"` under `kid` `"#active"`.
fn names_es256(header: &UcanHeader) -> bool {
    header.alg == scp_crypto::p256::jose::ES256_ALG && header.kid.as_deref() == Some(ES256_KID)
}

/// `SHA-256(signing_input)` as the digest the attestation arm verifies.
fn digest_of(signing_input: &str) -> PreimageDigest {
    PreimageDigest::from_canonical_hash(Sha256::digest(signing_input.as_bytes()).into())
}

/// The digest of a signing input read from a token on the wire, when it is
/// two base64url segments whose header names ES256 under `#active`.
fn wire_signing_digest(signing_input: &str) -> Result<PreimageDigest, ClassArmError> {
    let Some((header, payload)) = signing_input.split_once('.') else {
        return Err(ClassArmError::SignatureInvalid);
    };
    if payload.contains('.') || URL_SAFE_NO_PAD.decode(payload).is_err() {
        return Err(ClassArmError::SignatureInvalid);
    }
    let header: UcanHeader = decode_json(header)?;
    if !names_es256(&header) {
        return Err(ClassArmError::SignatureInvalid);
    }
    Ok(digest_of(signing_input))
}

/// The three segments of a JWS compact serialization.
struct Segments<'a> {
    signing_input: &'a str,
    payload: &'a str,
    signature: &'a str,
}

fn segments(encoded: &str) -> Result<Segments<'_>, ClassArmError> {
    let mut parts = encoded.split('.');
    let (Some(header), Some(payload), Some(signature), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(ClassArmError::SignatureInvalid);
    };
    Ok(Segments {
        signing_input: &encoded[..header.len() + 1 + payload.len()],
        payload,
        signature,
    })
}

/// Verifies `token`'s ES256 signature under the attestation arm and returns
/// the payload decoded from the signed bytes of `token.encoded`.
///
/// The key is `issuer`'s, read from its resolved key state, fresh at `now`.
///
/// `token.payload` is not read: a caller reads capabilities from the
/// returned payload, which the signature covers.
///
/// # Errors
///
/// [`ClassArmError::SignatureInvalid`] when the encoded token is not three
/// base64url segments, when its header does not name `alg` `"ES256"` and
/// `kid` `"#active"`, when the signature is not a 64-byte low-`s` `r ‖ s`,
/// or when it does not verify under the issuer's current `#active` key; [`ClassArmError::Key`]
/// (`IdentityMismatch`) when `issuer` is not the identifier the encoded
/// payload's `iss` names; [`ClassArmError::StaleKeyState`] when `issuer` is
/// not fresh at `now`.
pub fn verify_signature_es256(
    token: &UcanToken,
    issuer: &ResolvedState,
    now: SystemTime,
) -> Result<UcanPayload, ClassArmError> {
    let segments = segments(&token.encoded)?;
    let digest = wire_signing_digest(segments.signing_input)?;
    let payload: UcanPayload = decode_json(segments.payload)?;
    let named = Identifier::from_str(&payload.iss)
        .map_err(|_| ClassArmError::Key(AnchoredKeyError::IdentityMismatch))?;
    let signature: [u8; 64] = URL_SAFE_NO_PAD
        .decode(segments.signature)
        .map_err(|_| ClassArmError::SignatureInvalid)?
        .try_into()
        .map_err(|_| ClassArmError::SignatureInvalid)?;
    verify_attestation_arm(&named, issuer, now, &digest, &signature)?;
    Ok(payload)
}

fn decode_json<T: serde::de::DeserializeOwned>(segment: &str) -> Result<T, ClassArmError> {
    let bytes = URL_SAFE_NO_PAD
        .decode(segment)
        .map_err(|_| ClassArmError::SignatureInvalid)?;
    serde_json::from_slice(&bytes).map_err(|_| ClassArmError::SignatureInvalid)
}

#[cfg(test)]
mod tests;
