//! The access-key request under the attestation arm (`09-security-model.md`
//! §9.17.1 and §9.7.1, where `"SCP-ACCESS-KEY-REQUEST-V1:"` is an
//! attestation-class separator; SCP-407 criterion 6).
//!
//! A request verifies under the requester's current `#active` key, read from
//! the requester's [`ResolvedState`]; a retired key's signature never
//! verifies.

use std::str::FromStr;
use std::time::SystemTime;

use scp_did::Identifier;
use scp_kel::ResolvedState;
use scp_protocol::crypto::access_keys::AccessKeyError;
use scp_protocol::crypto::anchored_key::AnchoredKeyError;
use scp_protocol::crypto::canonical::PreimageDigest;
use scp_protocol::crypto::class_arm::{ClassArmError, verify_attestation_arm};

use super::wire::{AccessKeyRequest, compute_request_hash};

/// The request's §9.5.2 preimage digest, which a P-256 requester signs.
///
/// # Errors
///
/// [`AccessKeyError::VerificationFailed`] when the preimage cannot be built.
pub fn access_key_request_digest(
    request: &AccessKeyRequest,
) -> Result<PreimageDigest, AccessKeyError> {
    compute_request_hash(
        &request.context_id,
        &request.requester_did,
        request.timestamp,
        &request.wrapping_pubkey,
        &request.nonce,
    )
}

/// Verifies `request`'s P-256 signature under the attestation arm, against
/// `requester`, the requester's resolved key state, fresh at `now`.
///
/// The freshness window of §9.17.1 is a separate check,
/// [`super::wire::validate_request_freshness`].
///
/// # Errors
///
/// [`ClassArmError::Key`] (`IdentityMismatch`) when `requester` is not the
/// identifier the request names; [`ClassArmError::PreimageUnencodable`] when
/// the preimage cannot be built; [`ClassArmError::StaleKeyState`] when
/// `requester` is not fresh at `now`; [`ClassArmError::SignatureInvalid`]
/// when the signature is not 64 bytes or does not verify under the
/// requester's current `#active` key.
pub fn verify_access_key_request_p256(
    request: &AccessKeyRequest,
    requester: &ResolvedState,
    now: SystemTime,
) -> Result<(), ClassArmError> {
    let named = Identifier::from_str(&request.requester_did)
        .map_err(|_| ClassArmError::Key(AnchoredKeyError::IdentityMismatch))?;
    let digest =
        access_key_request_digest(request).map_err(|_| ClassArmError::PreimageUnencodable)?;
    let signature: &[u8; 64] = request
        .signature
        .as_slice()
        .try_into()
        .map_err(|_| ClassArmError::SignatureInvalid)?;
    verify_attestation_arm(&named, requester, now, &digest, signature)
}

#[cfg(test)]
mod tests;
