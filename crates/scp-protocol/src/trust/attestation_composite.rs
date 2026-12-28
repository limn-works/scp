//! The trust attestation under the attestation arm, signed with the
//! composite (`09-security-model.md` §9.5, §9.5.2 `Attestation`, §9.7.1;
//! PQ-014).
//!
//! An issuer's `#active` key signs the whole `"SCP-ATTESTATION-V1:"`
//! preimage, [`attestation_preimage`], under `SCP-ACTIVE-SIGNATURE-V1`.
//! [`CompositeAttestation`] is the spec's final envelope (§7.4.1), with the
//! 4,732-byte signature field, built beside the production [`Attestation`],
//! whose `signature` keeps main's Ed25519 signature. It has no production
//! caller until SCP-406 swaps the call site and deletes the Ed25519 form.
//! [`verify_attestation_composite`] verifies it under the issuer's current
//! `#active` key, read from the issuer's [`ResolvedState`].

use std::str::FromStr;
use std::time::{Duration, SystemTime};

use scp_crypto::signature_field::ScpSignature;
use scp_did::{DID, Identifier};
use scp_kel::ResolvedState;
use serde::{Deserialize, Serialize};

use super::attestation::{
    Attestation, AttestationEvidence, RevocationStatus, attestation_preimage_bytes,
};
use super::{AttestationType, TrustError};
use crate::crypto::anchored_key::AnchoredKeyError;
use crate::crypto::canonical::SignedPreimage;
use crate::crypto::class_arm::{ClassArmError, verify_attestation_arm};

/// An attestation (§7.4.1) whose issuer signed it with the composite.
///
/// It holds the fields of [`Attestation`], with `signature` the §9.5
/// signature field over [`CompositeAttestation::signing_preimage`].
/// `renewal_interval` and
/// `renewed_at` lie outside the preimage, as in [`Attestation`], and are
/// advisory only.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompositeAttestation {
    /// Unique attestation identifier.
    pub id: String,
    /// The type of attestation.
    pub attestation_type: AttestationType,
    /// The attestation issuer.
    pub issuer: DID,
    /// The attestation subject.
    pub subject: DID,
    /// Type-specific claim data, under [`Attestation::claim`]'s I-JSON
    /// numeric constraint.
    pub claim: serde_json::Value,
    /// Optional evidence supporting the attestation.
    pub evidence: Option<AttestationEvidence>,
    /// Unix timestamp (seconds) when the attestation was issued.
    pub issued_at: u64,
    /// Optional expiry timestamp (seconds).
    pub expires_at: Option<u64>,
    /// Optional renewal interval; advisory and unauthenticated, as
    /// [`Attestation::renewal_interval`].
    pub renewal_interval: Option<Duration>,
    /// Timestamp (seconds) of the last renewal; advisory and
    /// unauthenticated, as [`Attestation::renewed_at`].
    pub renewed_at: Option<u64>,
    /// Current revocation status.
    pub revocation_status: RevocationStatus,
    /// The issuer's 4,732-byte signature field over the preimage (§9.5),
    /// one `bin`; decoding refuses every other length and form.
    #[serde(with = "crate::crypto::signature_serde::bytes")]
    pub signature: ScpSignature,
}

impl CompositeAttestation {
    /// `unsigned`'s fields with `signature`, which the issuer made over
    /// [`attestation_preimage`] of `unsigned`. `unsigned.signature` lies
    /// outside the preimage and is dropped.
    #[must_use]
    pub fn new(unsigned: Attestation, signature: ScpSignature) -> Self {
        let Attestation {
            id,
            attestation_type,
            issuer,
            subject,
            claim,
            evidence,
            issued_at,
            expires_at,
            renewal_interval,
            renewed_at,
            revocation_status,
            signature: _,
        } = unsigned;
        Self {
            id,
            attestation_type,
            issuer,
            subject,
            claim,
            evidence,
            issued_at,
            expires_at,
            renewal_interval,
            renewed_at,
            revocation_status,
            signature,
        }
    }

    /// The fields the preimage covers, as the production struct with an
    /// empty signature, so both forms build their preimage in one place.
    fn unsigned(&self) -> Attestation {
        Attestation {
            id: self.id.clone(),
            attestation_type: self.attestation_type.clone(),
            issuer: self.issuer.clone(),
            subject: self.subject.clone(),
            claim: self.claim.clone(),
            evidence: self.evidence.clone(),
            issued_at: self.issued_at,
            expires_at: self.expires_at,
            renewal_interval: self.renewal_interval,
            renewed_at: self.renewed_at,
            revocation_status: self.revocation_status.clone(),
            signature: Vec::new(),
        }
    }

    /// The whole §9.5.2 preimage the issuer signs.
    ///
    /// # Errors
    ///
    /// [`TrustError::CanonicalizationFailed`] when the preimage cannot be
    /// built.
    pub fn signing_preimage(&self) -> Result<SignedPreimage, TrustError> {
        attestation_preimage(&self.unsigned())
    }
}

/// The whole §9.5.2 preimage of `attestation`'s fields, which the issuer's
/// `#active` key signs; `attestation.signature` lies outside it.
///
/// # Errors
///
/// [`TrustError::CanonicalizationFailed`] when the preimage cannot be built.
pub fn attestation_preimage(attestation: &Attestation) -> Result<SignedPreimage, TrustError> {
    attestation_preimage_bytes(attestation).map(SignedPreimage::from_preimage_bytes)
}

/// Verifies `attestation`'s composite signature under the attestation arm,
/// against `issuer`, the issuer's resolved key state, fresh at `now`.
///
/// # Errors
///
/// [`ClassArmError::Key`] (`IdentityMismatch`) when `issuer` is not the
/// identifier the attestation names; [`ClassArmError::PreimageUnencodable`]
/// when the preimage cannot be built; [`ClassArmError::StaleKeyState`] when
/// `issuer` is not fresh at `now`; [`ClassArmError::SignatureInvalid`] when
/// the signature does not verify under the issuer's current `#active` key.
pub fn verify_attestation_composite(
    attestation: &CompositeAttestation,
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
