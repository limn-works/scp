//! The composite access-key request (`09-security-model.md` §9.5, §9.17.1;
//! PQ-014).
//!
//! The requester signs the request's whole `"SCP-ACCESS-KEY-REQUEST-V1:"`
//! preimage under its `#active` composite key and `SCP-ACTIVE-SIGNATURE-V1`,
//! and a key holder verifies it under the attestation arm (§9.7.1). It has
//! no production caller: the production request is the Ed25519
//! [`AccessKeyRequest`](super::wire::AccessKeyRequest) until SCP-406 moves
//! its call sites. Both forms share the preimage, the MLKEM1024-P384
//! wrapping key and the freshness window of [`super::wire`].

use std::str::FromStr;
use std::time::SystemTime;

use serde::{Deserialize, Serialize};

use scp_crypto::mlkem1024p384::MlKem1024P384PublicKey;
use scp_crypto::signature_field::ScpSignature;
use scp_did::Identifier;
use scp_kel::ResolvedState;
use scp_protocol::crypto::access_keys::AccessKeyError;
use scp_protocol::crypto::anchored_key::AnchoredKeyError;
use scp_protocol::crypto::canonical::SignedPreimage;
use scp_protocol::crypto::class_arm::{ClassArmError, verify_attestation_arm};
use scp_protocol::crypto::hpke::mlkem1024p384::serde_public_key;

use super::wire::{ACCESS_KEY_NONCE_SIZE, request_preimage, validate_timestamp_freshness};

/// The fields of a composite access-key request that its signature covers,
/// before the requester signs them (§9.5.2 `AccessKeyRequest`).
#[derive(Debug, Clone)]
pub struct UnsignedCompositeAccessKeyRequest {
    /// The requester's identifier text.
    pub requester_did: String,
    /// The context the requester asks a key for.
    pub context_id: String,
    /// The requester's fresh 1,665-byte MLKEM1024-P384 wrapping key (§9.5).
    pub wrapping_pubkey: MlKem1024P384PublicKey,
    /// The request's 16-byte nonce.
    pub nonce: [u8; ACCESS_KEY_NONCE_SIZE],
    /// The request's Unix timestamp in seconds.
    pub timestamp: u64,
}

impl UnsignedCompositeAccessKeyRequest {
    /// The request's `"SCP-ACCESS-KEY-REQUEST-V1:"` preimage (§9.5.2), the
    /// message the requester's `#active` key signs whole (§9.5).
    ///
    /// # Errors
    ///
    /// [`AccessKeyError::VerificationFailed`] when a field exceeds its length
    /// prefix.
    pub fn preimage(&self) -> Result<SignedPreimage, AccessKeyError> {
        request_preimage(
            &self.context_id,
            &self.requester_did,
            self.timestamp,
            &self.wrapping_pubkey,
            &self.nonce,
        )
    }

    /// The signed request carrying `signature`.
    #[must_use]
    pub fn signed(self, signature: ScpSignature) -> CompositeAccessKeyRequest {
        CompositeAccessKeyRequest {
            requester_did: self.requester_did,
            context_id: self.context_id,
            wrapping_pubkey: self.wrapping_pubkey,
            nonce: self.nonce,
            timestamp: self.timestamp,
            signature,
        }
    }
}

/// A request for an access key signed by the requester's `#active`
/// composite key.
///
/// The wrapping public key is decoded under §9.5 key validation, so a request
/// carrying a key of another length, or one whose ML-KEM-1024 or P-384 part
/// fails validation, never decodes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompositeAccessKeyRequest {
    /// The requester's identifier text.
    pub requester_did: String,
    /// The context the requester asks a key for.
    pub context_id: String,
    /// The requester's 1,665-byte MLKEM1024-P384 wrapping key (§9.5).
    #[serde(with = "serde_public_key")]
    pub wrapping_pubkey: MlKem1024P384PublicKey,
    /// The request's 16-byte nonce.
    #[serde(with = "serde_bytes")]
    pub nonce: [u8; ACCESS_KEY_NONCE_SIZE],
    /// The request's Unix timestamp in seconds.
    pub timestamp: u64,
    /// The requester's `#active` composite signature over the request's
    /// preimage, in JSON its 6,310-character base64url text (§9.5).
    #[serde(with = "scp_protocol::crypto::signature_serde::text")]
    pub signature: ScpSignature,
}

impl CompositeAccessKeyRequest {
    /// The request's `"SCP-ACCESS-KEY-REQUEST-V1:"` preimage (§9.5.2).
    ///
    /// # Errors
    ///
    /// As [`UnsignedCompositeAccessKeyRequest::preimage`].
    pub fn preimage(&self) -> Result<SignedPreimage, AccessKeyError> {
        request_preimage(
            &self.context_id,
            &self.requester_did,
            self.timestamp,
            &self.wrapping_pubkey,
            &self.nonce,
        )
    }

    /// Rejects the request when its timestamp lies outside the §9.17.1
    /// freshness window of [`super::wire::validate_request_freshness`].
    ///
    /// # Errors
    ///
    /// [`AccessKeyError::StaleRequest`] when outside the window.
    pub const fn validate_freshness(&self, now_secs: u64) -> Result<(), AccessKeyError> {
        validate_timestamp_freshness(self.timestamp, now_secs)
    }
}

/// Verifies `request`'s composite signature under the attestation arm.
///
/// `"SCP-ACCESS-KEY-REQUEST-V1:"` is an attestation-class separator
/// (§9.7.1). The signature verifies against `requester`, the requester's
/// resolved key state, fresh at `now`. A retired key's signature never
/// verifies.
///
/// # Errors
///
/// [`ClassArmError::Key`] (`IdentityMismatch`) when the request names no
/// identifier or not `requester`'s; [`ClassArmError::PreimageUnencodable`]
/// when the preimage cannot be built; [`ClassArmError::StaleKeyState`] when
/// `requester` is not fresh at `now`; [`ClassArmError::SignatureInvalid`]
/// when the signature does not verify under the requester's current
/// `#active` key over the whole preimage under `SCP-ACTIVE-SIGNATURE-V1`.
pub fn verify_composite_access_key_request(
    request: &CompositeAccessKeyRequest,
    requester: &ResolvedState,
    now: SystemTime,
) -> Result<(), ClassArmError> {
    let named = Identifier::from_str(&request.requester_did)
        .map_err(|_| ClassArmError::Key(AnchoredKeyError::IdentityMismatch))?;
    let preimage = request
        .preimage()
        .map_err(|_| ClassArmError::PreimageUnencodable)?;
    verify_attestation_arm(&named, requester, now, &preimage, &request.signature)
}

#[cfg(test)]
mod tests;
