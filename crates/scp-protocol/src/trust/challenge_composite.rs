//! Challenge requests, responses, verification records and capability
//! definitions under the attestation arm, signed with the composite.
//!
//! The sources are `07-trust-validation-and-capabilities.md` §7.3.4 and
//! §7.3.4.6, `09-security-model.md` §9.5 and §9.7.1, and PQ-014.
//!
//! The challenger's `#active` key signs a request (`"SCP-CHALLENGE-REQ-V1:"`)
//! and a verification record (`"SCP-CHALLENGE-VERIFY-V1:"`), the subject's
//! signs a response (`"SCP-CHALLENGE-RESP-V1:"`), and a definer's signs an
//! identifier-scoped capability definition (`"SCP-CAPABILITY-DEFINITION-V1:"`).
//! Each signs the whole preimage, `R`, `P`, `R_v` or `Def`, under
//! `SCP-ACTIVE-SIGNATURE-V1`, never its SHA-256 (§9.5: "Where a section
//! writes `Sign(key, SHA-256(x))` ... the signed message is `x`"). The
//! digests `D`, `D_r`, `D_v` and `definition_digest` stay the records' names
//! wherever a record carries or compares them.
//!
//! Each verifier here checks the signature only: the other checks of
//! `authenticate_challenge_response` and `verify_challenge_verification` stay
//! where they are.

use std::str::FromStr;
use std::time::SystemTime;

use scp_crypto::signature_field::ScpSignature;
use scp_did::{DID, Identifier};
use scp_kel::ResolvedState;
use serde::{Deserialize, Serialize};

use scp_clock::Clock;

use super::TrustError;
use super::capability_definition::CapabilityDefinition;
#[cfg(doc)]
use super::capability_definition::SignedCapabilityDefinition;
use super::capability_uri::CapabilityUri;
use super::challenge::{
    ChallengeCase, ChallengeRequest, ChallengeResponse, ChallengeVerification, TestOutput,
    UnsignedChallengeResponse, canonical_challenge_request_bytes,
    canonical_challenge_response_bytes, canonical_challenge_verification_bytes,
    challenge_request_signing_digest, response_unsigned_for,
};
use super::identifier::CanonicalIdentifier;
use crate::crypto::anchored_key::AnchoredKeyError;
use crate::crypto::canonical::SignedPreimage;
use crate::crypto::class_arm::{ClassArmError, verify_attestation_arm};

/// The request preimage `R` a challenger signs.
///
/// # Errors
///
/// The [`canonical_challenge_request_bytes`] errors.
pub fn challenge_request_preimage(
    request: &ChallengeRequest,
) -> Result<SignedPreimage, TrustError> {
    canonical_challenge_request_bytes(request).map(SignedPreimage::from_preimage_bytes)
}

/// The response preimage `P` a subject signs.
///
/// # Errors
///
/// The [`canonical_challenge_response_bytes`] errors.
pub fn challenge_response_preimage(
    response: &ChallengeResponse,
) -> Result<SignedPreimage, TrustError> {
    canonical_challenge_response_bytes(response).map(SignedPreimage::from_preimage_bytes)
}

/// The record preimage `R_v` a challenger signs.
///
/// # Errors
///
/// The [`canonical_challenge_verification_bytes`] errors.
pub fn challenge_verification_preimage(
    verification: &ChallengeVerification,
) -> Result<SignedPreimage, TrustError> {
    canonical_challenge_verification_bytes(verification).map(SignedPreimage::from_preimage_bytes)
}

/// The definition preimage `Def` a definer signs (§7.3.4.6).
///
/// # Errors
///
/// The [`CapabilityDefinition::canonical_bytes`] errors.
pub fn capability_definition_preimage(
    definition: &CapabilityDefinition,
) -> Result<SignedPreimage, TrustError> {
    definition
        .canonical_bytes()
        .map(SignedPreimage::from_preimage_bytes)
}

/// A challenge request its challenger signed with the composite (§7.3.4).
///
/// It is the spec's final request, built beside the production
/// [`ChallengeRequest`], whose `verifier_signature` keeps main's Ed25519
/// signature. It has no production caller until SCP-406 swaps the call
/// site. `verifier_signature` is the §9.5 signature field over
/// [`challenge_request_preimage`] of the same fields, `R`, the bytes whose
/// SHA-256 is the request digest `D`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompositeChallengeRequest {
    /// As [`ChallengeRequest::challenge_id`].
    #[serde(with = "crate::identity::scpid::hex_serde_32")]
    pub challenge_id: [u8; 32],
    /// As [`ChallengeRequest::capability_uri`].
    pub capability_uri: String,
    /// As [`ChallengeRequest::definition_digest`].
    #[serde(with = "crate::identity::scpid::hex_serde_32")]
    pub definition_digest: [u8; 32],
    /// As [`ChallengeRequest::test_cases`].
    pub test_cases: Vec<ChallengeCase>,
    /// As [`ChallengeRequest::created_at`].
    pub created_at: u64,
    /// As [`ChallengeRequest::expires_at`].
    pub expires_at: u64,
    /// As [`ChallengeRequest::max_retries`].
    pub max_retries: u32,
    /// As [`ChallengeRequest::cooldown_secs`].
    pub cooldown_secs: u32,
    /// As [`ChallengeRequest::pass_threshold_bps`].
    pub pass_threshold_bps: u32,
    /// As [`ChallengeRequest::context_id`].
    pub context_id: String,
    /// The challenger.
    pub verifier: DID,
    /// The subject.
    pub subject: DID,
    /// The challenger's 4,732-byte signature field over `R`, as its
    /// 6,310-character text; decoding refuses every other text and length.
    #[serde(with = "crate::crypto::signature_serde::text")]
    pub verifier_signature: ScpSignature,
}

impl CompositeChallengeRequest {
    /// `unsigned`'s fields with `verifier_signature`, which the challenger
    /// made over [`challenge_request_preimage`] of `unsigned`.
    /// `unsigned.verifier_signature` lies outside the preimage and is
    /// dropped.
    #[must_use]
    pub fn new(unsigned: ChallengeRequest, verifier_signature: ScpSignature) -> Self {
        let ChallengeRequest {
            challenge_id,
            capability_uri,
            definition_digest,
            test_cases,
            created_at,
            expires_at,
            max_retries,
            cooldown_secs,
            pass_threshold_bps,
            context_id,
            verifier,
            subject,
            verifier_signature: _,
        } = unsigned;
        Self {
            challenge_id,
            capability_uri,
            definition_digest,
            test_cases,
            created_at,
            expires_at,
            max_retries,
            cooldown_secs,
            pass_threshold_bps,
            context_id,
            verifier,
            subject,
            verifier_signature,
        }
    }

    /// The fields as the production request with an empty signature, the
    /// input of main's preimage builder.
    #[must_use]
    pub fn unsigned(&self) -> ChallengeRequest {
        ChallengeRequest {
            challenge_id: self.challenge_id,
            capability_uri: self.capability_uri.clone(),
            definition_digest: self.definition_digest,
            test_cases: self.test_cases.clone(),
            created_at: self.created_at,
            expires_at: self.expires_at,
            max_retries: self.max_retries,
            cooldown_secs: self.cooldown_secs,
            pass_threshold_bps: self.pass_threshold_bps,
            context_id: self.context_id.clone(),
            verifier: self.verifier.clone(),
            subject: self.subject.clone(),
            verifier_signature: Vec::new(),
        }
    }

    /// The preimage `R` the challenger signs.
    ///
    /// # Errors
    ///
    /// The [`canonical_challenge_request_bytes`] errors.
    pub fn signing_preimage(&self) -> Result<SignedPreimage, TrustError> {
        challenge_request_preimage(&self.unsigned())
    }
}

/// A challenge response its subject signed with the composite (§7.3.4).
///
/// It is the spec's final response, built beside the production
/// [`ChallengeResponse`], whose `subject_signature` keeps main's Ed25519
/// signature, with no production caller until SCP-406.
/// `subject_signature` is the §9.5 signature field over
/// [`challenge_response_preimage`] of the same fields, `P`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompositeChallengeResponse {
    /// As [`ChallengeResponse::challenge_id`].
    #[serde(with = "crate::identity::scpid::hex_serde_32")]
    pub challenge_id: [u8; 32],
    /// As [`ChallengeResponse::request_digest`].
    #[serde(with = "crate::identity::scpid::hex_serde_32")]
    pub request_digest: [u8; 32],
    /// The subject, as named in the request.
    pub subject: DID,
    /// 1-based attempt number.
    pub attempt: u32,
    /// One output per case, in case order.
    pub outputs: Vec<TestOutput>,
    /// The subject's 4,732-byte signature field over `P`, as its
    /// 6,310-character text; decoding refuses every other text and length.
    #[serde(with = "crate::crypto::signature_serde::text")]
    pub subject_signature: ScpSignature,
}

impl CompositeChallengeResponse {
    /// `unsigned`'s fields with `subject_signature`, which the subject made
    /// over [`challenge_response_preimage`] of `unsigned`.
    /// `unsigned.subject_signature` lies outside the preimage and is dropped.
    #[must_use]
    pub fn new(unsigned: ChallengeResponse, subject_signature: ScpSignature) -> Self {
        let ChallengeResponse {
            challenge_id,
            request_digest,
            subject,
            attempt,
            outputs,
            subject_signature: _,
        } = unsigned;
        Self {
            challenge_id,
            request_digest,
            subject,
            attempt,
            outputs,
            subject_signature,
        }
    }

    /// The fields as the production response with an empty signature, the
    /// input of main's preimage builder.
    #[must_use]
    pub fn unsigned(&self) -> ChallengeResponse {
        ChallengeResponse {
            challenge_id: self.challenge_id,
            request_digest: self.request_digest,
            subject: self.subject.clone(),
            attempt: self.attempt,
            outputs: self.outputs.clone(),
            subject_signature: Vec::new(),
        }
    }

    /// The preimage `P` the subject signs.
    ///
    /// # Errors
    ///
    /// The [`canonical_challenge_response_bytes`] errors.
    pub fn signing_preimage(&self) -> Result<SignedPreimage, TrustError> {
        challenge_response_preimage(&self.unsigned())
    }
}

/// A verification record its challenger signed with the composite
/// (§7.3.4).
///
/// It is the spec's final record, built beside the production
/// [`ChallengeVerification`], whose `verifier_signature` keeps main's
/// Ed25519 signature, with no production caller until SCP-406.
/// `verifier_signature` is the §9.5 signature field over
/// [`challenge_verification_preimage`] of the same fields, `R_v`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompositeChallengeVerification {
    /// As [`ChallengeVerification::verification_id`].
    #[serde(with = "crate::identity::scpid::hex_serde_32")]
    pub verification_id: [u8; 32],
    /// The challenger.
    pub verifier: DID,
    /// The subject.
    pub subject: DID,
    /// The capability URI tested.
    pub capability_uri: String,
    /// As [`ChallengeVerification::definition_digest`].
    #[serde(with = "crate::identity::scpid::hex_serde_32")]
    pub definition_digest: [u8; 32],
    /// As [`ChallengeVerification::suite_digest`].
    #[serde(with = "crate::identity::scpid::hex_serde_32")]
    pub suite_digest: [u8; 32],
    /// As [`ChallengeVerification::challenge_id`].
    #[serde(with = "crate::identity::scpid::hex_serde_32")]
    pub challenge_id: [u8; 32],
    /// The graded attempt.
    pub attempt: u32,
    /// As [`ChallengeVerification::response_digest`].
    #[serde(with = "crate::identity::scpid::hex_serde_32")]
    pub response_digest: [u8; 32],
    /// The request's retry count.
    pub max_retries: u32,
    /// The request's cooldown.
    pub cooldown_secs: u32,
    /// The request's pass threshold.
    pub pass_threshold_bps: u32,
    /// As [`ChallengeVerification::min_category_cases`].
    pub min_category_cases: u32,
    /// `score >= pass_threshold_bps`.
    pub passed: bool,
    /// Sum of the weights of passed cases, in basis points.
    pub score: u32,
    /// Number of cases.
    pub test_count: u32,
    /// Number of passed cases.
    pub pass_count: u32,
    /// The request's `created_at`.
    pub challenge_created_at: u64,
    /// The request's `expires_at`.
    pub challenge_expires_at: u64,
    /// When the challenger graded, on its clock.
    pub timestamp: u64,
    /// When the record stops counting.
    pub expires_at: u64,
    /// The request's context.
    pub context_id: String,
    /// The challenger's 4,732-byte signature field over `R_v`, as its
    /// 6,310-character text; decoding refuses every other text and length.
    #[serde(with = "crate::crypto::signature_serde::text")]
    pub verifier_signature: ScpSignature,
}

impl CompositeChallengeVerification {
    /// `unsigned`'s fields with `verifier_signature`, which the challenger
    /// made over [`challenge_verification_preimage`] of `unsigned`.
    /// `unsigned.verifier_signature` lies outside the preimage and is
    /// dropped.
    #[must_use]
    pub fn new(unsigned: ChallengeVerification, verifier_signature: ScpSignature) -> Self {
        let ChallengeVerification {
            verification_id,
            verifier,
            subject,
            capability_uri,
            definition_digest,
            suite_digest,
            challenge_id,
            attempt,
            response_digest,
            max_retries,
            cooldown_secs,
            pass_threshold_bps,
            min_category_cases,
            passed,
            score,
            test_count,
            pass_count,
            challenge_created_at,
            challenge_expires_at,
            timestamp,
            expires_at,
            context_id,
            verifier_signature: _,
        } = unsigned;
        Self {
            verification_id,
            verifier,
            subject,
            capability_uri,
            definition_digest,
            suite_digest,
            challenge_id,
            attempt,
            response_digest,
            max_retries,
            cooldown_secs,
            pass_threshold_bps,
            min_category_cases,
            passed,
            score,
            test_count,
            pass_count,
            challenge_created_at,
            challenge_expires_at,
            timestamp,
            expires_at,
            context_id,
            verifier_signature,
        }
    }

    /// The fields as the production record with an empty signature, the
    /// input of main's preimage builder.
    #[must_use]
    pub fn unsigned(&self) -> ChallengeVerification {
        ChallengeVerification {
            verification_id: self.verification_id,
            verifier: self.verifier.clone(),
            subject: self.subject.clone(),
            capability_uri: self.capability_uri.clone(),
            definition_digest: self.definition_digest,
            suite_digest: self.suite_digest,
            challenge_id: self.challenge_id,
            attempt: self.attempt,
            response_digest: self.response_digest,
            max_retries: self.max_retries,
            cooldown_secs: self.cooldown_secs,
            pass_threshold_bps: self.pass_threshold_bps,
            min_category_cases: self.min_category_cases,
            passed: self.passed,
            score: self.score,
            test_count: self.test_count,
            pass_count: self.pass_count,
            challenge_created_at: self.challenge_created_at,
            challenge_expires_at: self.challenge_expires_at,
            timestamp: self.timestamp,
            expires_at: self.expires_at,
            context_id: self.context_id.clone(),
            verifier_signature: Vec::new(),
        }
    }

    /// The preimage `R_v` the challenger signs.
    ///
    /// # Errors
    ///
    /// The [`canonical_challenge_verification_bytes`] errors.
    pub fn signing_preimage(&self) -> Result<SignedPreimage, TrustError> {
        challenge_verification_preimage(&self.unsigned())
    }
}

/// A capability definition its definer signed with the composite
/// (§7.3.4.6, `09-security-model.md` §9.5).
///
/// It is the spec's final signed definition, built beside the production
/// [`SignedCapabilityDefinition`], whose `definer_signature` keeps main's
/// Ed25519 signature. It has no production caller until SCP-406 swaps the
/// call site and deletes the Ed25519 form. The definer's composite key signs
/// [`capability_definition_preimage`], the bytes whose SHA-256 is
/// [`CapabilityDefinition::digest`], the production form's digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompositeSignedCapabilityDefinition {
    /// The signed definition.
    pub definition: CapabilityDefinition,
    /// The definer's 4,732-byte signature field over
    /// [`capability_definition_preimage`] (§9.5), as its 6,310-character
    /// text; decoding refuses every other text and length.
    #[serde(with = "crate::crypto::signature_serde::text")]
    pub definer_signature: ScpSignature,
}

impl CompositeSignedCapabilityDefinition {
    /// `definition` with `definer_signature`, which the definer made over
    /// [`capability_definition_preimage`] of `definition`.
    #[must_use]
    pub const fn new(definition: CapabilityDefinition, definer_signature: ScpSignature) -> Self {
        Self {
            definition,
            definer_signature,
        }
    }
}

/// Verifies `signature`, a §9.5 signature field, over `preimage` under the
/// current `#active` key of `signer`, read from `state`, fresh at `now`.
fn verify(
    signer: &Identifier,
    state: &ResolvedState,
    now: SystemTime,
    preimage: Result<SignedPreimage, TrustError>,
    signature: &ScpSignature,
) -> Result<(), ClassArmError> {
    let preimage = preimage.map_err(|_| ClassArmError::PreimageUnencodable)?;
    verify_attestation_arm(signer, state, now, &preimage, signature)
}

/// The identifier `named` writes, or the arm's identity refusal.
fn named(named: &DID) -> Result<Identifier, ClassArmError> {
    Identifier::from_str(named.as_ref())
        .map_err(|_| ClassArmError::Key(AnchoredKeyError::IdentityMismatch))
}

/// Verifies the request's composite signature under the challenger's
/// current `#active` key, read from `verifier`, fresh at `now`.
///
/// # Errors
///
/// [`ClassArmError::Key`] (`IdentityMismatch`) when `verifier` is not the
/// identity the request names; [`ClassArmError::PreimageUnencodable`];
/// the [`verify_attestation_arm`] errors, [`ClassArmError::SignatureInvalid`]
/// among them for a signature that does not verify.
pub fn verify_challenge_request_composite(
    request: &CompositeChallengeRequest,
    verifier: &ResolvedState,
    now: SystemTime,
) -> Result<(), ClassArmError> {
    verify(
        &named(&request.verifier)?,
        verifier,
        now,
        request.signing_preimage(),
        &request.verifier_signature,
    )
}

/// Verifies the response's composite signature under the subject's current
/// `#active` key, read from `subject`, fresh at `now`.
///
/// # Errors
///
/// As [`verify_challenge_request_composite`], for the subject.
pub fn verify_challenge_response_composite(
    response: &CompositeChallengeResponse,
    subject: &ResolvedState,
    now: SystemTime,
) -> Result<(), ClassArmError> {
    verify(
        &named(&response.subject)?,
        subject,
        now,
        response.signing_preimage(),
        &response.subject_signature,
    )
}

/// Verifies the record's composite signature under the challenger's current
/// `#active` key, read from `verifier`, fresh at `now`.
///
/// # Errors
///
/// As [`verify_challenge_request_composite`].
pub fn verify_challenge_verification_composite(
    verification: &CompositeChallengeVerification,
    verifier: &ResolvedState,
    now: SystemTime,
) -> Result<(), ClassArmError> {
    verify(
        &named(&verification.verifier)?,
        verifier,
        now,
        verification.signing_preimage(),
        &verification.verifier_signature,
    )
}

/// Verifies a signed capability definition's composite signature under its
/// definer's current `#active` key, read from `definer`, fresh at `now`.
///
/// §7.3.4.6 defines the record; §9.7.1 lists the separator in the
/// attestation class.
///
/// The definer is the identifier the definition's `capability_uri` names.
///
/// # Errors
///
/// [`ClassArmError::Key`] (`IdentityMismatch`) when the URI does not parse,
/// is a protocol URI, which no definer signs, or names another identity than
/// `definer`'s; [`ClassArmError::PreimageUnencodable`];
/// the [`verify_attestation_arm`] errors, [`ClassArmError::SignatureInvalid`]
/// among them for a signature that does not verify.
pub fn verify_capability_definition_composite(
    signed: &CompositeSignedCapabilityDefinition,
    definer: &ResolvedState,
    now: SystemTime,
) -> Result<(), ClassArmError> {
    let mismatch = ClassArmError::Key(AnchoredKeyError::IdentityMismatch);
    let CapabilityUri::IdentifierScoped {
        definer: named_definer,
        ..
    } = CapabilityUri::from_str(&signed.definition.capability_uri).map_err(|_| mismatch)?
    else {
        return Err(mismatch);
    };
    let named = Identifier::from_str(&named_definer).map_err(|_| mismatch)?;
    verify(
        &named,
        definer,
        now,
        capability_definition_preimage(&signed.definition),
        &signed.definer_signature,
    )
}

/// The subject's response to `request` for signing, once the request's
/// signature verifies.
///
/// The request's composite signature verifies under the challenger's
/// current `#active` key, read from `verifier` and fresh at `now`; then the
/// same checks 2 to 6 as `challenge_response_unsigned` run.
///
/// # Errors
///
/// [`TrustError::ChallengeRequestClassArm`] when the request's signature
/// is refused under the attestation arm, carrying the arm's typed reason;
/// every other error of `challenge_response_unsigned`.
pub fn challenge_response_unsigned_composite(
    request: &CompositeChallengeRequest,
    own_identifier: &str,
    attempt: u32,
    outputs: Vec<TestOutput>,
    verifier: &ResolvedState,
    now: SystemTime,
    clock: &dyn Clock,
) -> Result<UnsignedChallengeResponse, TrustError> {
    let own = CanonicalIdentifier::parse(own_identifier)?;
    CanonicalIdentifier::parse(&request.verifier)?;
    verify_challenge_request_composite(request, verifier, now)
        .map_err(TrustError::ChallengeRequestClassArm)?;
    let request = request.unsigned();
    let request_digest = challenge_request_signing_digest(&request)?;
    response_unsigned_for(
        &request,
        request_digest,
        &own,
        own_identifier,
        attempt,
        outputs,
        clock,
    )
}

#[cfg(test)]
mod tests;
