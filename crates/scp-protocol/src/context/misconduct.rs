//! The context misconduct attestation (`07-trust-validation-and-capabilities.md`
//! §7.4.2, "Context misconduct: bytes and signature").
//!
//! A member that re-founds a context posts one attestation per operator its
//! evidence names (`09-security-model.md` §9.9.3, "Re-founding" step 1). The
//! attestation is 4,900 bytes at fixed widths, signed by the issuer's
//! `#active` key with the composite signature of `09-security-model.md` §9.5
//! under `SCP-ACTIVE-SIGNATURE-V1`, in the log-anchored class (§9.7.1).
//! A verifier takes it as naming its operator only after its signature
//! verifies ([`ContextMisconductAttestation::verify`]) and only beside
//! evidence the evidence verifier accepted
//! ([`VerifiedMisconductAttestation::names_evidence`]).

use std::time::SystemTime;

use scp_crypto::SignatureContext;
use scp_crypto::composite;
use scp_crypto::signature_field::{SCP_SIGNATURE_BYTES, ScpSignature};
use scp_did::Identifier;
use scp_kel::ResolvedState;
use sha2::{Digest, Sha256};

use super::evidence::{ActId, VerifiedEvidence};
use super::first_seen::{FirstSeenMark, FirstSeenSet};
use super::submission::FirstSeen;
use crate::crypto::anchored_key::{AnchoredKey, AnchoredKeyError, FreshState, active_at};

/// The separator of `misconduct_digest` (`09-security-model.md` §9.18.2).
pub const MISCONDUCT_TAG: &[u8] = b"SCP-CONTEXT-MISCONDUCT-V1:";

/// The length of the signed fields: five 32-byte fields and
/// `BE64(issued_at)`.
const SIGNED_FIELDS_LEN: usize = 32 * 5 + 8;

/// The attestation's length: the signed fields and the 4,732-byte signature
/// field, 4,900 bytes (§7.4.2).
pub const MISCONDUCT_ATTESTATION_LEN: usize = SIGNED_FIELDS_LEN + SCP_SIGNATURE_BYTES;

/// The signed fields of a context misconduct attestation, every field but
/// `signature`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MisconductAttestationFields {
    /// The re-founding member's identifier.
    pub issuer: Identifier,
    /// The issuer's key-state head at signing.
    pub key_state_head: [u8; 32],
    /// The old context's `genesis_hash`, `subject`'s first 32 bytes.
    pub genesis_hash: [u8; 32],
    /// The operator the evidence names, `subject`'s last 32 bytes.
    pub operator: Identifier,
    /// The evidence's `evidence_hash`, the attestation's `claim`.
    pub evidence_hash: [u8; 32],
    /// Unix seconds, read by no check.
    pub issued_at: u64,
}

impl MisconductAttestationFields {
    /// The signed preimage: [`MISCONDUCT_TAG`] ‖ `issuer` ‖ `key_state_head`
    /// ‖ `genesis_hash` ‖ `operator` ‖ `evidence_hash` ‖ `BE64(issued_at)`,
    /// the message the issuer's `#active` key signs whole (§7.4.2;
    /// `09-security-model.md` §9.5).
    #[must_use]
    pub fn preimage(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(MISCONDUCT_TAG.len() + SIGNED_FIELDS_LEN);
        out.extend_from_slice(MISCONDUCT_TAG);
        out.extend_from_slice(self.issuer.as_bytes());
        out.extend_from_slice(&self.key_state_head);
        out.extend_from_slice(&self.genesis_hash);
        out.extend_from_slice(self.operator.as_bytes());
        out.extend_from_slice(&self.evidence_hash);
        out.extend_from_slice(&self.issued_at.to_be_bytes());
        out
    }

    /// `misconduct_digest`, the SHA-256 of [`Self::preimage`], which names
    /// the attestation and keys its first-seen mark. No signature covers it.
    #[must_use]
    pub fn misconduct_digest(&self) -> [u8; 32] {
        Sha256::digest(self.preimage()).into()
    }
}

/// Why attestation bytes were refused. No variant carries input bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum MisconductDecodeError {
    /// The bytes are not [`MISCONDUCT_ATTESTATION_LEN`] long.
    #[error("a context misconduct attestation is 4,900 bytes, not {got}")]
    Length {
        /// The length received.
        got: usize,
    },
    /// The signature field breaks §9.5's rules: a `len` above 4,730 or a
    /// nonzero fill byte.
    #[error("the attestation's signature field is malformed")]
    SignatureField,
}

/// Why an attestation's signature was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum MisconductVerifyError {
    /// The issuer's key could not be read at `key_state_head`: the state is
    /// another identity's, the head is not on its chain, or the state lists
    /// no single `#active` key there.
    #[error("the issuer's #active key at key_state_head: {0}")]
    Key(AnchoredKeyError),
    /// The issuer's log marks that `#active` key `Compromised`, and the
    /// verifier holds no first-seen record of this attestation.
    #[error(
        "the issuer's #active key is Compromised from {from} and the attestation is not first-seen"
    )]
    CompromisedUnrecorded {
        /// The position the `Compromised` entry names.
        from: u64,
    },
    /// The composite signature does not verify under that key, over the
    /// preimage and under `SCP-ACTIVE-SIGNATURE-V1`.
    #[error("the attestation's signature does not verify under the issuer's #active key")]
    Signature,
}

/// Why a verified attestation names no operator beside the evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum NamesEvidenceError {
    /// `claim` is not the evidence's `evidence_hash`.
    #[error("the attestation's claim is not the evidence's evidence_hash")]
    ClaimMismatch,
    /// `subject`'s `genesis_hash` is not the evidence's.
    #[error("the attestation's subject names another context than the evidence")]
    ContextMismatch,
    /// The evidence does not attribute misconduct to `subject`'s operator.
    #[error("the evidence names no misconduct by the attestation's operator")]
    OperatorNotNamed,
}

/// A context misconduct attestation, read from or built as its 4,900 bytes.
///
/// It has no conversion from any other attestation type; the bytes and the
/// signed fields are its only inputs:
///
/// ```compile_fail,E0277
/// fn convert(
///     other: scp_protocol::trust::Attestation,
/// ) -> scp_protocol::context::misconduct::ContextMisconductAttestation {
///     other.into()
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContextMisconductAttestation {
    fields: MisconductAttestationFields,
    signature: ScpSignature,
}

impl ContextMisconductAttestation {
    /// The attestation of `fields` with the issuer's `signature` over their
    /// preimage. Nothing is checked until [`Self::verify`].
    #[must_use]
    pub const fn from_parts(fields: MisconductAttestationFields, signature: ScpSignature) -> Self {
        Self { fields, signature }
    }

    /// Reads the 4,900 bytes of §7.4.2.
    ///
    /// # Errors
    ///
    /// [`MisconductDecodeError::Length`] for any other length, and
    /// [`MisconductDecodeError::SignatureField`] for a signature field §9.5
    /// refuses.
    pub fn decode(bytes: &[u8]) -> Result<Self, MisconductDecodeError> {
        let Ok(bytes) = <&[u8; MISCONDUCT_ATTESTATION_LEN]>::try_from(bytes) else {
            return Err(MisconductDecodeError::Length { got: bytes.len() });
        };
        let (head, signature) = bytes.split_at(SIGNED_FIELDS_LEN);
        let (fields32, issued_at) = head.split_at(32 * 5);
        let (chunks, _) = fields32.as_chunks::<32>();
        let [
            issuer,
            key_state_head,
            genesis_hash,
            operator,
            evidence_hash,
        ] = chunks
        else {
            return Err(MisconductDecodeError::Length { got: bytes.len() });
        };
        let mut at = [0u8; 8];
        at.copy_from_slice(issued_at);
        let sig =
            ScpSignature::decode(signature).map_err(|_| MisconductDecodeError::SignatureField)?;
        Ok(Self {
            fields: MisconductAttestationFields {
                issuer: Identifier::from_bytes(*issuer),
                key_state_head: *key_state_head,
                genesis_hash: *genesis_hash,
                operator: Identifier::from_bytes(*operator),
                evidence_hash: *evidence_hash,
                issued_at: u64::from_be_bytes(at),
            },
            signature: sig,
        })
    }

    /// The 4,900 bytes of §7.4.2.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let fields = &self.fields;
        let mut out = Vec::with_capacity(MISCONDUCT_ATTESTATION_LEN);
        out.extend_from_slice(fields.issuer.as_bytes());
        out.extend_from_slice(&fields.key_state_head);
        out.extend_from_slice(&fields.genesis_hash);
        out.extend_from_slice(fields.operator.as_bytes());
        out.extend_from_slice(&fields.evidence_hash);
        out.extend_from_slice(&fields.issued_at.to_be_bytes());
        out.extend_from_slice(self.signature.as_bytes());
        out
    }

    /// The signed fields.
    #[must_use]
    pub const fn fields(&self) -> &MisconductAttestationFields {
        &self.fields
    }

    /// The issuer's signature.
    #[must_use]
    pub const fn signature(&self) -> &ScpSignature {
        &self.signature
    }

    /// Verifies the signature in the log-anchored class (§9.7.1): under the
    /// `#active` key `issuer_state` lists `Current` at `key_state_head`, the
    /// composite signature over the preimage under `SCP-ACTIVE-SIGNATURE-V1`
    /// (§7.4.2). Where the issuer's log marks
    /// that key `Compromised`, the signature verifies only when
    /// `first_seen` holds this attestation's mark.
    ///
    /// # Errors
    ///
    /// [`MisconductVerifyError::Key`] when `issuer_state` is another
    /// identity's or does not list one `#active` key at `key_state_head`;
    /// [`MisconductVerifyError::CompromisedUnrecorded`];
    /// [`MisconductVerifyError::Signature`].
    pub fn verify(
        &self,
        issuer_state: &ResolvedState,
        now: SystemTime,
        first_seen: &FirstSeenSet,
    ) -> Result<VerifiedMisconductAttestation, MisconductVerifyError> {
        let preimage = self.fields.preimage();
        let digest: [u8; 32] = Sha256::digest(&preimage).into();
        let (key, uncompromised) = match FreshState::check(issuer_state, now)
            .and_then(|fresh| active_at(&fresh, &self.fields.issuer, &self.fields.key_state_head))
            .map_err(MisconductVerifyError::Key)?
        {
            AnchoredKey::Uncompromised(key) => (key, true),
            AnchoredKey::Compromised { key, from } => {
                if first_seen.standing(&digest) == FirstSeen::Unrecorded {
                    return Err(MisconductVerifyError::CompromisedUnrecorded { from });
                }
                (key, false)
            }
        };
        composite::verify(
            &key,
            &preimage,
            SignatureContext::Active,
            self.signature.signature(),
        )
        .map_err(|_| MisconductVerifyError::Signature)?;
        Ok(VerifiedMisconductAttestation {
            attestation: self.clone(),
            mark: uncompromised.then(|| FirstSeenMark::verified(digest)),
        })
    }
}

/// An attestation whose signature verified under the issuer's key state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedMisconductAttestation {
    attestation: ContextMisconductAttestation,
    mark: Option<FirstSeenMark>,
}

impl VerifiedMisconductAttestation {
    /// The verified attestation.
    #[must_use]
    pub const fn attestation(&self) -> &ContextMisconductAttestation {
        &self.attestation
    }

    /// The first-seen mark of this attestation, its `misconduct_digest`,
    /// when it verified under a key the issuer's log does not list
    /// `Compromised`; a member that verifies it at first sight records the
    /// mark in its [`FirstSeenSet`].
    #[must_use]
    pub const fn first_seen_mark(&self) -> Option<FirstSeenMark> {
        self.mark
    }

    /// The count key of the attestation, which names its operator, when it
    /// stands beside `evidence` (§7.4.2): `claim` is the evidence's `evidence_hash`, `subject`'s
    /// `genesis_hash` is the evidence's, and the evidence attributes
    /// misconduct to `subject`'s operator, which
    /// [`VerifiedEvidence::named`] lists only for record signatures under a
    /// host key outside a `Compromised` mark or inside the verifier's own
    /// first-seen record. The key holds the evidence's act identity, not its
    /// `evidence_hash`, so attestations of one act over evidence carrying
    /// other signatures share it.
    ///
    /// # Errors
    ///
    /// [`NamesEvidenceError::ClaimMismatch`],
    /// [`NamesEvidenceError::ContextMismatch`] and
    /// [`NamesEvidenceError::OperatorNotNamed`], in that order.
    pub fn names_evidence(
        &self,
        evidence: &VerifiedEvidence,
    ) -> Result<MisconductCountKey, NamesEvidenceError> {
        let fields = &self.attestation.fields;
        if fields.evidence_hash != *evidence.evidence_hash() {
            return Err(NamesEvidenceError::ClaimMismatch);
        }
        if fields.genesis_hash != *evidence.genesis_hash() {
            return Err(NamesEvidenceError::ContextMismatch);
        }
        if !evidence.named().contains(&fields.operator) {
            return Err(NamesEvidenceError::OperatorNotNamed);
        }
        Ok(MisconductCountKey {
            issuer: fields.issuer,
            genesis_hash: fields.genesis_hash,
            operator: fields.operator,
            act_id: *evidence.act_id(),
        })
    }
}

/// What a verifier counts one attestation per (§7.4.2): the issuer, the
/// context, the operator and the act identity of the evidence beside it.
///
/// Only [`VerifiedMisconductAttestation::names_evidence`] builds one, so a
/// counter keyed by it counts only named operators and one attestation per
/// issuer of one act, whatever `issued_at`, `key_state_head` or evidence
/// signatures the attestations carry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct MisconductCountKey {
    issuer: Identifier,
    genesis_hash: [u8; 32],
    operator: Identifier,
    act_id: ActId,
}

impl MisconductCountKey {
    /// The attestation's issuer.
    #[must_use]
    pub const fn issuer(&self) -> &Identifier {
        &self.issuer
    }

    /// The old context's `genesis_hash`.
    #[must_use]
    pub const fn genesis_hash(&self) -> &[u8; 32] {
        &self.genesis_hash
    }

    /// The operator the evidence names.
    #[must_use]
    pub const fn operator(&self) -> &Identifier {
        &self.operator
    }

    /// The evidence's act identity.
    #[must_use]
    pub const fn act_id(&self) -> &ActId {
        &self.act_id
    }
}

#[cfg(test)]
mod tests;
