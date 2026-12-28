//! A UCAN's composite signature under the attestation arm
//! (`09-security-model.md` §9.5.2, "UCAN signing", and §9.7.1, where UCAN
//! tokens take the attestation class; PQ-014 criteria 1 and 2).
//!
//! §9.5.2: "the composite signature of §9.5 over the JWS signing input, with
//! the context string `SCP-ACTIVE-SIGNATURE-V1`. The JOSE header's `alg` is
//! `SCP-MLDSA87-ES384` ... and the JWS signature is the RFC 10073 signature
//! itself, with no filling. The header's `kid` is `"#active"` ... A verifier
//! refuses every other `alg`, ES256 included, and every other `kid`."
//!
//! The verifier reads the header, the payload and the signature from the
//! token's encoded JWT, never from its decoded fields, so it judges exactly
//! the bytes on the wire. It reads the header first and refuses any `alg`
//! but [`COMPOSITE_ALG`] and any `kid` but [`ACTIVE_KID`] before it decodes
//! the payload or reads the signature segment. The signature then verifies
//! over the whole signing input `header_b64 ‖ "." ‖ payload_b64`, with no
//! SHA-256 step of its own (§9.5), under the `Current` `#active` key of the
//! issuer the payload's `iss` names. It returns the payload it decoded from
//! the signed bytes, the only payload a caller reads capabilities from.
//!
//! [`composite_signing_input`] is the one public function that gives a
//! signer the message a UCAN signature covers. It takes the unsigned UCAN as
//! types, a [`UcanHeader`] naming the composite under `#active` and a
//! [`UcanPayload`], and encodes both here, so the `#active` key signs only
//! the signing input of a UCAN, never bytes a caller chose. The signing
//! input is never another SCP preimage either: every registered separator
//! carries a `:`, which no base64url segment holds.

use std::str::FromStr;
use std::time::SystemTime;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use scp_crypto::composite::MAX_SIGNATURE_LEN;
use scp_crypto::signature_field::{SCP_SIGNATURE_BYTES, ScpSignature};
use scp_did::Identifier;
use scp_kel::ResolvedState;

use super::{UcanHeader, UcanPayload, UcanToken};
use crate::crypto::anchored_key::AnchoredKeyError;
use crate::crypto::canonical::SignedPreimage;
use crate::crypto::class_arm::{ClassArmError, verify_attestation_arm};

/// The JOSE `alg` of a UCAN an SCP identity signs (§9.5.2, "UCAN signing").
pub const COMPOSITE_ALG: &str = "SCP-MLDSA87-ES384";

/// The `kid` of every UCAN header, the issuer's `#active` key (§9.5.2: under
/// ADR-063 an identity has no agent key).
pub const ACTIVE_KID: &str = "#active";

/// The message a UCAN signature covers, the JWS signing input.
///
/// The input is `base64url(header) "." base64url(payload)` for the unsigned
/// UCAN `header` and `payload`, each JSON-encoded here as the token's
/// segments encode it.
///
/// A custody signs its bytes whole under `SignatureContext::Active` (§9.5.2).
///
/// It takes no signing input or payload bytes, so a signer never signs
/// bytes its caller chose under the composite header:
///
/// ```compile_fail,E0061
/// let _ = scp_protocol::crypto::ucan::composite::composite_signing_input("e30.e30");
/// ```
///
/// # Errors
///
/// [`ClassArmError::SignatureInvalid`] when `header` does not name `alg`
/// `SCP-MLDSA87-ES384` and `kid` `"#active"`;
/// [`ClassArmError::PreimageUnencodable`] when either cannot be encoded.
pub fn composite_signing_input(
    header: &UcanHeader,
    payload: &UcanPayload,
) -> Result<SignedPreimage, ClassArmError> {
    if !names_composite(header) {
        return Err(ClassArmError::SignatureInvalid);
    }
    Ok(SignedPreimage::from_preimage_bytes(
        signing_input_of(header, payload)?.into_bytes(),
    ))
}

/// The token `header` and `payload` make with `signature`, the custody's
/// signature over [`composite_signing_input`].
///
/// It is the JWS compact form whose third segment is the RFC 10073
/// signature the field holds, with no filling (§9.5.2).
///
/// # Errors
///
/// As [`composite_signing_input`].
pub fn assemble_composite_token(
    header: &UcanHeader,
    payload: &UcanPayload,
    signature: &ScpSignature,
) -> Result<UcanToken, ClassArmError> {
    if !names_composite(header) {
        return Err(ClassArmError::SignatureInvalid);
    }
    let signing_input = signing_input_of(header, payload)?;
    let raw = signature.signature().to_vec();
    let encoded = format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(&raw));
    Ok(UcanToken {
        header: header.clone(),
        payload: payload.clone(),
        signature: raw,
        encoded,
    })
}

/// `base64url(header) "." base64url(payload)`.
fn signing_input_of(header: &UcanHeader, payload: &UcanPayload) -> Result<String, ClassArmError> {
    let segment = |json: Result<Vec<u8>, serde_json::Error>| {
        json.map(|bytes| URL_SAFE_NO_PAD.encode(bytes))
            .map_err(|_| ClassArmError::PreimageUnencodable)
    };
    Ok(format!(
        "{}.{}",
        segment(serde_json::to_vec(header))?,
        segment(serde_json::to_vec(payload))?
    ))
}

/// Whether `header` names `alg` `SCP-MLDSA87-ES384` under `kid` `"#active"`.
fn names_composite(header: &UcanHeader) -> bool {
    header.alg == COMPOSITE_ALG && header.kid.as_deref() == Some(ACTIVE_KID)
}

/// The signing input read from a token on the wire, when it is two
/// base64url segments whose header names the composite under `#active`.
/// The header is read before anything else, so a token under another `alg`
/// is refused before its payload is decoded or its signature read.
fn wire_signing_input(signing_input: &str) -> Result<SignedPreimage, ClassArmError> {
    let Some((header, payload)) = signing_input.split_once('.') else {
        return Err(ClassArmError::SignatureInvalid);
    };
    let header: UcanHeader = decode_json(header)?;
    if !names_composite(&header) {
        return Err(ClassArmError::SignatureInvalid);
    }
    if payload.contains('.') || URL_SAFE_NO_PAD.decode(payload).is_err() {
        return Err(ClassArmError::SignatureInvalid);
    }
    Ok(SignedPreimage::from_preimage_bytes(
        signing_input.as_bytes().to_vec(),
    ))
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

/// The 4,732-byte field holding the RFC 10073 signature a JWS segment
/// carries, refused above 4,730 bytes (§9.5, "The signature field"). The
/// field's own decoder applies §9.5's checks.
fn field_of(raw: &[u8]) -> Result<ScpSignature, ClassArmError> {
    let len = u16::try_from(raw.len())
        .ok()
        .filter(|len| usize::from(*len) <= MAX_SIGNATURE_LEN)
        .ok_or(ClassArmError::SignatureInvalid)?;
    let mut field = vec![0u8; SCP_SIGNATURE_BYTES];
    let (prefix, rest) = field.split_at_mut(2);
    prefix.copy_from_slice(&len.to_be_bytes());
    let body = rest
        .get_mut(..raw.len())
        .ok_or(ClassArmError::SignatureInvalid)?;
    body.copy_from_slice(raw);
    ScpSignature::decode(&field).map_err(|_| ClassArmError::SignatureInvalid)
}

/// Verifies `token`'s composite signature under the attestation arm and
/// returns the payload decoded from the signed bytes of `token.encoded`.
///
/// The key is `issuer`'s current `#active` key, read from its resolved key
/// state, fresh at `now` (§9.7.1).
///
/// `token.payload` and `token.signature` are not read: a caller reads
/// capabilities from the returned payload, which the signature covers.
///
/// # Errors
///
/// [`ClassArmError::SignatureInvalid`] when the encoded token is not three
/// base64url segments, when its header does not name `alg`
/// `SCP-MLDSA87-ES384` and `kid` `"#active"` (`ES256` and `EdDSA` included),
/// when the signature is above 4,730 bytes, or when it does not verify under
/// the issuer's current `#active` key; [`ClassArmError::Key`]
/// (`IdentityMismatch`) when `issuer` is not the identifier the encoded
/// payload's `iss` names; [`ClassArmError::StaleKeyState`] when `issuer` is
/// not fresh at `now`.
pub fn verify_signature_composite(
    token: &UcanToken,
    issuer: &ResolvedState,
    now: SystemTime,
) -> Result<UcanPayload, ClassArmError> {
    let segments = segments(&token.encoded)?;
    let preimage = wire_signing_input(segments.signing_input)?;
    let payload: UcanPayload = decode_json(segments.payload)?;
    let named = Identifier::from_str(&payload.iss)
        .map_err(|_| ClassArmError::Key(AnchoredKeyError::IdentityMismatch))?;
    let raw = URL_SAFE_NO_PAD
        .decode(segments.signature)
        .map_err(|_| ClassArmError::SignatureInvalid)?;
    verify_attestation_arm(&named, issuer, now, &preimage, &field_of(&raw)?)?;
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
