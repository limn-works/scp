//! The identity link attestation under the attestation arm, signed with the
//! composite (SCP-407 criterion 6; PQ-014).
//!
//! `03-identity.md` §3.5.2; `09-security-model.md` §9.7.1, where
//! `"SCP-IDENTITY-LINK-ATTESTATION-V1:"` takes the class table's default.
//!
//! The issuer's `#active` composite key signs the whole preimage under
//! `SCP-ACTIVE-SIGNATURE-V1` (§9.5), and the attestation verifies under the
//! issuer's current `#active` key, read from the issuer's [`ResolvedState`];
//! a retired key's signature never verifies.
//!
//! [`CompositeIdentityLinkAttestation`] is the spec's final attestation, with
//! the 4,732-byte signature field, built beside the production
//! [`IdentityLinkAttestation`], whose `signature` keeps main's Ed25519
//! signature. It has no production caller until SCP-406 swaps the call site
//! and deletes the Ed25519 form.

use std::borrow::Cow;
use std::str::FromStr;
use std::time::SystemTime;

use scp_crypto::signature_field::ScpSignature;
use scp_did::{DID, Identifier};
use scp_kel::ResolvedState;
use serde::{Deserialize, Serialize};

use super::attestation::{
    AttestationClaim, AttestationEvidence, AttestationSignatureError, IdentityLinkAttestation,
};
use crate::crypto::anchored_key::AnchoredKeyError;
use crate::crypto::canonical::SignedPreimage;
use crate::crypto::class_arm::{ClassArmError, verify_attestation_arm};
use crate::trust::attestation::RevocationStatus;

/// An identity link attestation (§3.5.1) whose issuer signed it with the
/// composite: the fields of [`IdentityLinkAttestation`], with `signature`
/// the §9.5 signature field over [`Self::signing_preimage`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompositeIdentityLinkAttestation {
    /// Deterministic ID: `hex(SHA-256(issuer || platform || handle || issued_at))`.
    pub id: String,

    /// Attestation type. Always `"identity_link"`.
    #[serde(rename = "type")]
    pub attestation_type: Cow<'static, str>,

    /// The identifier claiming the external identity (self-attestation
    /// issuer).
    pub issuer: DID,

    /// Same as `issuer` for self-attestations.
    pub subject: DID,

    /// Unix timestamp (seconds) when the attestation was created.
    pub issued_at: u64,

    /// Optional expiry timestamp (seconds). If absent, valid until revoked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,

    /// The platform identity being claimed.
    pub claim: AttestationClaim,

    /// Evidence supporting the claim.
    pub evidence: AttestationEvidence,

    /// Revocation status, inside the signed scope (§7.4.1).
    pub revocation_status: RevocationStatus,

    /// The issuer's 4,732-byte signature field over
    /// [`Self::signing_preimage`] (§9.5), one `bin`; decoding refuses every
    /// other length and form.
    #[serde(with = "crate::crypto::signature_serde::bytes")]
    pub signature: ScpSignature,
}

impl CompositeIdentityLinkAttestation {
    /// `unsigned`'s fields with `signature`, which the issuer made over
    /// [`identity_link_preimage`] of `unsigned`. `unsigned.signature` lies
    /// outside the preimage and is dropped.
    #[must_use]
    pub fn new(unsigned: IdentityLinkAttestation, signature: ScpSignature) -> Self {
        let IdentityLinkAttestation {
            id,
            attestation_type,
            issuer,
            subject,
            issued_at,
            expires_at,
            claim,
            evidence,
            revocation_status,
            signature: _,
        } = unsigned;
        Self {
            id,
            attestation_type,
            issuer,
            subject,
            issued_at,
            expires_at,
            claim,
            evidence,
            revocation_status,
            signature,
        }
    }

    /// The fields the preimage covers, as the production struct with an
    /// empty signature, so both forms build their preimage in one place.
    fn unsigned(&self) -> IdentityLinkAttestation {
        IdentityLinkAttestation {
            id: self.id.clone(),
            attestation_type: self.attestation_type.clone(),
            issuer: self.issuer.clone(),
            subject: self.subject.clone(),
            issued_at: self.issued_at,
            expires_at: self.expires_at,
            claim: self.claim.clone(),
            evidence: self.evidence.clone(),
            revocation_status: self.revocation_status.clone(),
            signature: Vec::new(),
        }
    }

    /// The `"SCP-IDENTITY-LINK-ATTESTATION-V1:"` preimage over every field
    /// but `signature` (§3.5.2, §9.5.1), the bytes the issuer signs whole.
    ///
    /// # Errors
    ///
    /// [`AttestationSignatureError::SerializationFailed`] when the preimage
    /// cannot be built.
    pub fn signing_preimage(&self) -> Result<SignedPreimage, AttestationSignatureError> {
        self.unsigned().signing_preimage()
    }

    /// Whether the attestation has expired at `now_secs`, by the one
    /// comparison of `03-identity.md` §3.5.4 step 4
    /// ([`IdentityLinkAttestation::is_time_expired`]).
    #[must_use]
    pub fn is_time_expired(&self, now_secs: u64) -> bool {
        self.expires_at
            .is_some_and(|expires_at| now_secs >= expires_at)
    }
}

/// The §3.5.2 preimage of `attestation`'s fields, which the issuer's
/// composite key signs whole; `attestation.signature` lies outside it.
///
/// # Errors
///
/// [`AttestationSignatureError::SerializationFailed`] when the preimage
/// cannot be built.
pub fn identity_link_preimage(
    attestation: &IdentityLinkAttestation,
) -> Result<SignedPreimage, AttestationSignatureError> {
    attestation.signing_preimage()
}

/// Verifies `attestation`'s composite signature under the attestation arm,
/// against `issuer`, the issuer's resolved key state, fresh at `now`.
///
/// # Errors
///
/// [`ClassArmError::Key`] (`IdentityMismatch`) when `issuer` is not the
/// identifier the attestation names as its issuer;
/// [`ClassArmError::PreimageUnencodable`] when the preimage cannot be built;
/// [`ClassArmError::StaleKeyState`] when `issuer` is not fresh at `now`;
/// [`ClassArmError::SignatureInvalid`] when the signature does not verify
/// under the issuer's current `#active` key.
pub fn verify_identity_link_composite(
    attestation: &CompositeIdentityLinkAttestation,
    issuer: &ResolvedState,
    now: SystemTime,
) -> Result<(), ClassArmError> {
    let named = Identifier::from_str(attestation.issuer.as_ref())
        .map_err(|_| ClassArmError::Key(AnchoredKeyError::IdentityMismatch))?;
    let preimage = attestation
        .signing_preimage()
        .map_err(|_| ClassArmError::PreimageUnencodable)?;
    verify_attestation_arm(&named, issuer, now, &preimage, &attestation.signature)
}

#[cfg(test)]
mod tests;
