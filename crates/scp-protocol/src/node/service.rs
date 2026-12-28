//! The service record and the `ServiceRecordFrameV5` frame it travels in at
//! `scp:svc:` (`03-identity.md` §3.10.13, `09-security-model.md` §9.10.12).
//!
//! ```text
//! frame     := 0x05 ‖ identifier (32) ‖ value
//! value     := fields ‖ signature (4,732)
//! fields    := identifier (32) ‖ BE64(sequence) ‖ entries
//! entries   := BE32(count) ‖ entry*
//! entry     := str(id) ‖ str(type) ‖ str(serviceEndpoint)
//! str       := BE32(len) ‖ bytes
//! signature := the §9.5 signature field of the composite signature over
//!              "SCP-SERVICE-RECORD-V1:" ‖ fields, under the context
//!              SCP-ACTIVE-SIGNATURE-V1 (the designated role is `#active`)
//! ```
//!
//! A writer builds a [`ServiceRecord`], encodes it with
//! [`encode_service_record`], the one encoder of the §3.10.13 preimage, signs
//! the whole [`EncodedServiceRecord::signed_preimage`] (§9.5: no SHA-256 step
//! of its own), and joins the two with
//! [`encode_service_record_frame`], which checks the record under the
//! writer's own [`RetainedChain`], the log it authored, and returns a
//! [`SignedServiceRecord`]: the frame to publish, with no entries
//! (`03-identity.md` §3.10.13 "Who signs it"). A party decodes a
//! frame with [`decode_service_record_frame`] and reads the record only from
//! the [`VerifiedServiceRecord`] that [`ServiceRecordFrame::verify`] returns.
//! A party verifies under the [`ResolvedState`] of the identifier it read,
//! which carries that identifier and the key state of the log the resolution
//! accepted (`03-identity.md` §3.10.10: a party's verifier "takes a
//! `ResolvedState` only"), or, holding a `Contested` verdict, re-verifies the
//! record it holds through [`ServiceRecordFrame::verify_contested`] under the
//! [`ContestedBasis`] that verdict's retention set alone builds (§3.10.13).
//! A node admits a record under a [`RetainedChain`] it holds through
//! [`ServiceRecordFrame::admit`], which returns an
//! [`AdmittedServiceRecord`], a type no party consumer takes (§3.10.10's
//! store admission). All four refuse a record naming another identifier
//! before any signature work and read the designated key through
//! [`designated_service_key`]. No other function builds a
//! `VerifiedServiceRecord`, and the field-bytes parser is private to this
//! module, so no code reads an entry, the sequence or a node URL of a record
//! whose signature it has not checked.
//!
//! Every entry type, `IdentityPrivateState` included, carries its three
//! strings and nothing after them: a device derives a private-state target's
//! id from the entry's URL (§3.7 "Derivation id", §3.10.13). The entry count
//! is at most `MAX_SERVICE_RECORD_ENTRIES`, and every count and length is
//! bounded by the bytes that remain before any allocation (§9.10.12). A
//! decoder rejects a `value` that does not end exactly where the signature
//! ends, a record whose signed identifier is not the frame's, and a record at
//! sequence `u64::MAX` (§3.10.13: "A reader rejects a record at the maximum
//! representable value"); the encoder refuses to write that sequence.

use scp_crypto::SignatureContext;
use scp_crypto::composite::{CompositeError, CompositePublicKey, verify};
use scp_crypto::signature_field::{SCP_SIGNATURE_BYTES, ScpSignature, SignatureFieldError};
use scp_did::{Identifier, NodeUrl, ServiceKeyDesignationError, designated_service_key};
use scp_kel::constants::MAX_SERVICE_RECORD_ENTRIES;
use scp_kel::{ContestedBasis, ResolvedState, RetainedChain};
use sha2::{Digest, Sha256};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::crypto::class_arm::ClassArmError;
use crate::identity::attestation::{
    AttestationClass, IdentityLinkAttestation, registry_verification_method,
};
use crate::identity::attestation_composite::{
    CompositeIdentityLinkAttestation, verify_identity_link_composite,
};
use crate::trust::attestation::RevocationStatus;

use super::frame::{FramePrefixError, MAX_RECORD_FRAME_VALUE_LEN, join_frame, split_frame};
use crate::bytes::{Reader, put_var};
use crate::crypto::canonical::SignedPreimage;

/// The signature field's length, which ends every frame's `value` (§9.5,
/// §9.10.12).
const SIGNATURE_LEN: usize = SCP_SIGNATURE_BYTES;

/// The frame's version byte (§9.10.12).
pub const SERVICE_RECORD_FRAME_VERSION: u8 = 5;

/// `"SCP-SERVICE-RECORD-V1:"`, §9.18.2's separator for the record. Private:
/// [`EncodedServiceRecord`] is the one place that applies it.
const SERVICE_RECORD_SEPARATOR: &str = "SCP-SERVICE-RECORD-V1:";

/// The entry type naming one node that holds the identity's public records
/// (`18-addressability-and-deployment.md` §18.2.1).
pub const SCP_NODE_TYPE: &str = "SCPNode";

/// The entry type naming a node that holds the identity's private state
/// (§3.7, §3.10.13).
pub const IDENTITY_PRIVATE_STATE_TYPE: &str = "IdentityPrivateState";

/// The entry type naming one identity link attestation of the identity
/// (§3.5.3).
pub const IDENTITY_LINK_ATTESTATION_TYPE: &str = "ScpIdentityLinkAttestation";

/// The most `ScpIdentityLinkAttestation` entries one record carries
/// (§3.5.3), the bound a bridge's attestation store shares.
pub const MAX_IDENTITY_LINK_ENTRIES: usize = 64;

/// `identifier` (32), `sequence` (8) and the entry count (4).
const RECORD_HEADER_LEN: usize = 44;

/// The fewest bytes one entry occupies: three empty strings.
const MIN_ENTRY_LEN: usize = 12;

/// One entry of a service record: three strings and nothing else
/// (§3.10.13).
///
/// The fields stay public and `entry_type` stays a `String`: the signature
/// covers the type's bytes, so a reader re-carries a type it does not know
/// byte for byte, which a closed enum cannot. A writer builds a node entry
/// with [`Self::scp_node`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceEntry {
    /// The entry's `id`.
    pub id: String,
    /// The entry's `type`.
    pub entry_type: String,
    /// The entry's `serviceEndpoint`.
    pub service_endpoint: String,
}

impl ServiceEntry {
    /// An `SCPNode` entry naming `url` in its canonical form, so every reader
    /// reads the URL the writer meant (`18-addressability-and-deployment.md`
    /// §18.2.1).
    #[must_use]
    pub fn scp_node(id: String, url: &NodeUrl) -> Self {
        Self {
            id,
            entry_type: SCP_NODE_TYPE.to_owned(),
            service_endpoint: url.as_str().to_owned(),
        }
    }
}

/// Why an identity link attestation does not hold as the identity's own
/// claim (`03-identity.md` §3.5.3, §3.5.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum IdentityLinkError {
    /// The attestation names another issuer than the record's identifier.
    #[error("the attestation names another issuer than the record's identifier")]
    ForeignIssuer,
    /// The subject is not the issuer: an identity link is a self-attestation.
    #[error("the attestation's subject is not its issuer")]
    SubjectNotIssuer,
    /// `id` is not hex(SHA-256(issuer ‖ platform ‖ handle ‖ `issued_at`)).
    #[error("the attestation's id is not the one its fields derive")]
    IdMismatch,
    /// `platform` names no §3.5.1 registry row, or carries a byte other than
    /// an ASCII letter or digit, `.`, `-`, `_` or `:`.
    #[error("the attestation's platform is not a registered platform")]
    PlatformUnregistered,
    /// `evidence.method` is not the method the platform's registry row names.
    #[error("the attestation's method is not its platform's")]
    MethodMismatch,
    /// The attestation is revoked.
    #[error("the attestation is revoked")]
    Revoked,
    /// The attestation's `expires_at` has passed.
    #[error("the attestation expired")]
    Expired,
    /// The signature does not verify under the issuer's current `#active`
    /// key in the resolved key state.
    #[error("the attestation's signature does not verify: {0}")]
    Signature(ClassArmError),
    /// The entry is not of type `ScpIdentityLinkAttestation`.
    #[error("the entry is not an identity link entry")]
    NotIdentityLinkEntry,
    /// The entry is not in the record, its fragment names another
    /// identifier or platform, or its `serviceEndpoint` is not the
    /// attestation's `id`.
    #[error("the entry is not bound to the record and the attestation")]
    EntryUnbound,
    /// No attestation store holds the attestation the entry names: the
    /// store on the identity's `SCPNode` nodes is not built.
    #[error("no attestation store serves identity link attestations")]
    AttestationStoreAbsent,
}

/// Why [`identity_link_entries`] builds no entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum IdentityLinkEntryError {
    /// The attestation at `index` fails a §3.5.3 builder check.
    #[error("the attestation at {index} is refused: {error}")]
    Refused {
        /// Its position in the list handed in.
        index: usize,
        /// The check it fails.
        error: IdentityLinkError,
    },
    /// More active attestations than [`MAX_IDENTITY_LINK_ENTRIES`]; it
    /// carries the count.
    #[error("{0} active identity link attestations, more than the cap")]
    TooMany(usize),
}

/// Whether `platform` can stand in an entry's fragment: ASCII letters,
/// digits, `.`, `-`, `_` and `:` only, so the fragment parses as one
/// DID-URL fragment (§3.5.3).
fn fragment_safe(platform: &str) -> bool {
    !platform.is_empty()
        && platform
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-:".contains(&byte))
}

/// Runs the §3.5.3 builder checks on `attestation` as a claim of
/// `identifier`.
///
/// It checks under `issuer_state`, the identifier's resolved key state,
/// at `now`: issuer, subject, derived `id`, registered platform and its
/// method, revocation, expiry, then the signature under the `#active` key
/// (§3.5.4 Class 1 steps 1 to 4). Freshness of `evidence.verified_at`
/// degrades trust and refuses nothing (§3.5.4 step 5).
///
/// # Errors
///
/// The [`IdentityLinkError`] of the first check that fails.
pub fn verify_identity_link(
    identifier: &Identifier,
    attestation: &CompositeIdentityLinkAttestation,
    issuer_state: &ResolvedState,
    now: SystemTime,
) -> Result<(), IdentityLinkError> {
    let issuer: &str = attestation.issuer.as_ref();
    if issuer != identifier.to_string() {
        return Err(IdentityLinkError::ForeignIssuer);
    }
    if attestation.subject != attestation.issuer {
        return Err(IdentityLinkError::SubjectNotIssuer);
    }
    let claim = &attestation.claim;
    if !fragment_safe(&claim.platform) {
        return Err(IdentityLinkError::PlatformUnregistered);
    }
    let method = registry_verification_method(&claim.platform)
        .ok_or(IdentityLinkError::PlatformUnregistered)?;
    if attestation.evidence.method != method {
        return Err(IdentityLinkError::MethodMismatch);
    }
    let derived = IdentityLinkAttestation::compute_id(
        &attestation.issuer,
        &claim.platform,
        &claim.platform_handle,
        attestation.issued_at,
    );
    if attestation.id != derived {
        return Err(IdentityLinkError::IdMismatch);
    }
    if !matches!(attestation.revocation_status, RevocationStatus::Active) {
        return Err(IdentityLinkError::Revoked);
    }
    let now_secs = now
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    if attestation.is_time_expired(now_secs) {
        return Err(IdentityLinkError::Expired);
    }
    verify_identity_link_composite(attestation, issuer_state, now)
        .map_err(IdentityLinkError::Signature)
}

/// One `ScpIdentityLinkAttestation` entry for each of `attestations` that
/// is not revoked, in the order given, each verified first (§3.5.3).
///
/// Each attestation passes [`verify_identity_link`] as a claim of
/// `identifier` under `issuer_state` at `now` before it gets an entry. Each
/// entry's `id` is `<identifier>#attestation-<platform>--<index>`, where
/// `<index>` counts from zero the earlier attestations of that platform,
/// and `serviceEndpoint` is the attestation's `id`. A revoked attestation of
/// `identifier` gets no entry, because §3.5.3's lifecycle removes it from
/// the record.
///
/// # Errors
///
/// [`IdentityLinkEntryError::Refused`] for the first attestation that fails
/// a check, and [`IdentityLinkEntryError::TooMany`] for more than
/// [`MAX_IDENTITY_LINK_ENTRIES`] active attestations.
pub fn identity_link_entries(
    identifier: &Identifier,
    issuer_state: &ResolvedState,
    attestations: &[CompositeIdentityLinkAttestation],
    now: SystemTime,
) -> Result<Vec<ServiceEntry>, IdentityLinkEntryError> {
    let text = identifier.to_string();
    let mut per_platform: std::collections::BTreeMap<&str, usize> =
        std::collections::BTreeMap::new();
    let mut entries = Vec::new();
    for (index, attestation) in attestations.iter().enumerate() {
        match verify_identity_link(identifier, attestation, issuer_state, now) {
            Ok(()) => {}
            Err(IdentityLinkError::Revoked) => continue,
            Err(error) => return Err(IdentityLinkEntryError::Refused { index, error }),
        }
        let platform = attestation.claim.platform.as_str();
        let seen = per_platform.entry(platform).or_insert(0);
        entries.push(ServiceEntry {
            id: format!("{text}#attestation-{platform}--{seen}"),
            entry_type: IDENTITY_LINK_ATTESTATION_TYPE.to_owned(),
            service_endpoint: attestation.id.clone(),
        });
        *seen += 1;
    }
    if entries.len() > MAX_IDENTITY_LINK_ENTRIES {
        return Err(IdentityLinkEntryError::TooMany(entries.len()));
    }
    Ok(entries)
}

/// What a bound identity-link entry is (§3.5.3, §3.5.0).
///
/// Only a Class 1 method's link is verified; a Class 2 method's link waits on the
/// consumer's fetch of its proof resource and carries zero trust until then.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdentityLinkVerdict {
    /// Bound to the identity, and its method (`Oauth`, `ChallengeResponse`)
    /// is Class 1: the `#active` signature is the whole proof (§3.5.4
    /// Class 1 step 6).
    Verified,
    /// Bound to the identity, and its method (`SignedPost`, `DnsRecord`) is
    /// Class 2: §3.5.4 step 3's unverified state, which a consumer treats as
    /// no attestation until its own fetch of the proof resource confirms it.
    Unverified,
}

/// Verifies `entry` of `record` as the identity's claim to `attestation`.
///
/// `attestation` is the one the entry's `serviceEndpoint` names (§3.5.3 "A
/// reader binds each entry to the record"), and the verdict says whether
/// the bound link is verified or, for a Class 2 method, unverified.
///
/// The entry must be an `ScpIdentityLinkAttestation` entry the record
/// carries, its fragment must name the record's identifier and the
/// attestation's platform, its `serviceEndpoint` must be the attestation's
/// `id`, and the attestation must pass [`verify_identity_link`] as a claim
/// of the record's identifier under `issuer_state` at `now`, a revoked
/// attestation refused.
///
/// # Errors
///
/// The [`IdentityLinkError`] of the first check that fails.
pub fn verify_identity_link_entry(
    record: &VerifiedServiceRecord,
    entry: &ServiceEntry,
    attestation: &CompositeIdentityLinkAttestation,
    issuer_state: &ResolvedState,
    now: SystemTime,
) -> Result<IdentityLinkVerdict, IdentityLinkError> {
    if entry.entry_type != IDENTITY_LINK_ATTESTATION_TYPE {
        return Err(IdentityLinkError::NotIdentityLinkEntry);
    }
    if !record.entries().contains(entry) {
        return Err(IdentityLinkError::EntryUnbound);
    }
    let identifier = record.identifier();
    let fragment_platform = entry
        .id
        .strip_prefix(&format!("{identifier}#attestation-"))
        .and_then(|rest| rest.rsplit_once("--"))
        .filter(|(_, index)| !index.is_empty() && index.bytes().all(|b| b.is_ascii_digit()))
        .map(|(platform, _)| platform);
    if fragment_platform != Some(attestation.claim.platform.as_str())
        || entry.service_endpoint != attestation.id
    {
        return Err(IdentityLinkError::EntryUnbound);
    }
    verify_identity_link(&identifier, attestation, issuer_state, now)?;
    Ok(match attestation.evidence.method.attestation_class() {
        AttestationClass::Cryptographic => IdentityLinkVerdict::Verified,
        AttestationClass::Reference => IdentityLinkVerdict::Unverified,
    })
}

/// The record a writer encodes, `(identifier, sequence, entries)`
/// (§3.10.13). A reader never holds one: it reads a decoded record through
/// [`VerifiedServiceRecord`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceRecord {
    /// The identifier the record names.
    pub identifier: Identifier,
    /// The record's own sequence, unrelated to the key-event log's.
    pub sequence: u64,
    /// The entries, in record order.
    pub entries: Vec<ServiceEntry>,
}

/// A record and its field bytes `identifier ‖ BE64(sequence) ‖ entries`.
///
/// Only [`encode_service_record`] and this module's field-bytes parser build
/// one, so the bytes are always the record's, and the separator is applied
/// only here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncodedServiceRecord {
    record: ServiceRecord,
    fields: Vec<u8>,
}

impl EncodedServiceRecord {
    /// `identifier ‖ BE64(sequence) ‖ entries`, the frame's `value` before
    /// the signature.
    #[must_use]
    pub fn fields(&self) -> &[u8] {
        &self.fields
    }

    /// `"SCP-SERVICE-RECORD-V1:" ‖ fields`, the §3.10.13 signature preimage
    /// the designated key signs whole, under `SCP-ACTIVE-SIGNATURE-V1`
    /// (§9.5).
    #[must_use]
    pub fn signed_preimage(&self) -> SignedPreimage {
        let mut out = Vec::with_capacity(SERVICE_RECORD_SEPARATOR.len() + self.fields.len());
        out.extend_from_slice(SERVICE_RECORD_SEPARATOR.as_bytes());
        out.extend_from_slice(&self.fields);
        SignedPreimage::from_preimage_bytes(out)
    }

    /// `SHA-256(signed_preimage)`, the record's name: two frames share it
    /// exactly where they carry the same signed bytes. No signature covers
    /// it.
    fn preimage_digest(&self) -> [u8; 32] {
        Sha256::new()
            .chain_update(SERVICE_RECORD_SEPARATOR.as_bytes())
            .chain_update(&self.fields)
            .finalize()
            .into()
    }
}

/// A service record frame that passed every decoder rule.
///
/// Its signature is unverified, so it exposes the identifier a reader needs
/// to find the identity's log and nothing else of the signed content; the
/// record comes only out of [`Self::verify`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceRecordFrame {
    encoded: EncodedServiceRecord,
    signing_digest: [u8; 32],
    signature: ScpSignature,
    frame: Vec<u8>,
}

/// A service record whose signature verified under the key its identity's
/// key state designates, for the identifier the reader read (§3.10.13).
///
/// Only [`ServiceRecordFrame::verify`] builds one, and, on §3.10.13's
/// contested arm, [`ServiceRecordFrame::verify_contested`], so holding one
/// proves a reader's check ran. It is the only value
/// from which code outside this module reads a decoded record's entries,
/// sequence or node URLs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedServiceRecord {
    record: ServiceRecord,
    designated_key_id: [u8; 32],
    frame: Vec<u8>,
}

impl VerifiedServiceRecord {
    /// The identifier the record names, which is the identifier the reader
    /// read.
    #[must_use]
    pub const fn identifier(&self) -> Identifier {
        self.record.identifier
    }

    /// The record's own sequence, unrelated to the log's.
    #[must_use]
    pub const fn sequence(&self) -> u64 {
        self.record.sequence
    }

    /// The entries, in record order, every type included.
    #[must_use]
    pub fn entries(&self) -> &[ServiceEntry] {
        &self.record.entries
    }

    /// The `key_id` of the key the record verified under. §3.10.13 keys a
    /// reader's high-water mark to the pair (identifier, this `key_id`).
    #[must_use]
    pub const fn designated_key_id(&self) -> &[u8; 32] {
        &self.designated_key_id
    }

    /// The signed frame `0x05 ‖ identifier ‖ fields ‖ signature`: the bytes a
    /// node stores and a publisher sends.
    #[must_use]
    pub fn frame(&self) -> &[u8] {
        &self.frame
    }

    /// The node URLs the record names (`18-addressability-and-deployment.md`
    /// §18.2.1): the canonical URL of every `SCPNode` entry that
    /// [`NodeUrl::new`] accepts, once, at the position of its first entry.
    /// An entry whose URL has no §9.18.2 canonical form, whose canonical path
    /// does not end in `/scp/v1`, or whose `ws` host is not an address
    /// literal is skipped, and no entry of another type is read: the
    /// rejection "reaches the entry and not the record".
    #[must_use]
    pub fn node_urls(&self) -> Vec<NodeUrl> {
        let mut urls: Vec<NodeUrl> = Vec::new();
        let named = self
            .record
            .entries
            .iter()
            .filter(|entry| entry.entry_type == SCP_NODE_TYPE)
            .filter_map(|entry| NodeUrl::new(&entry.service_endpoint).ok());
        for url in named {
            // At most `MAX_SERVICE_RECORD_ENTRIES` entries, so the linear
            // search is bounded.
            if !urls.contains(&url) {
                urls.push(url);
            }
        }
        urls
    }
}

/// A service record its writer signed and checked under its own retained
/// chain before it publishes.
///
/// It holds the frame `publish_service_record` sends, and the identifier and
/// sequence it names (`03-identity.md` §3.10.13 "Who signs it").
///
/// Only [`encode_service_record_frame`] builds one. It is not a
/// [`VerifiedServiceRecord`] and exposes no entries, so no reader takes a
/// writer's value as a record it verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedServiceRecord {
    identifier: Identifier,
    sequence: u64,
    frame: Vec<u8>,
}

impl SignedServiceRecord {
    /// The identifier the signed record names.
    #[must_use]
    pub const fn identifier(&self) -> Identifier {
        self.identifier
    }

    /// The record's own sequence.
    #[must_use]
    pub const fn sequence(&self) -> u64 {
        self.sequence
    }

    /// The signed frame bytes every publication-set entry receives
    /// (§9.10.12).
    #[must_use]
    pub fn frame(&self) -> &[u8] {
        &self.frame
    }
}

/// A service record a node admitted for availability: its signature verified
/// under the key a retained chain of its identity designates (§9.10.12).
///
/// Only [`ServiceRecordFrame::admit`] builds one. It is not a
/// [`VerifiedServiceRecord`] and carries no entry, so no party consumer
/// accepts a value a store verified (`03-identity.md` §3.10.10).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdmittedServiceRecord {
    sequence: u64,
    designated_key_id: [u8; 32],
}

impl AdmittedServiceRecord {
    /// The record's own sequence, which the node's selection compares.
    #[must_use]
    pub const fn sequence(&self) -> u64 {
        self.sequence
    }

    /// The `key_id` of the key the record verified under, which the node's
    /// selection keys on.
    #[must_use]
    pub const fn designated_key_id(&self) -> &[u8; 32] {
        &self.designated_key_id
    }
}

/// Why [`encode_service_record`] cannot encode a record.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ServiceRecordEncodeError {
    /// The record's sequence is `u64::MAX`.
    #[error("service record sequence is the maximum value")]
    SequenceExhausted,
    /// The record carries more than `MAX_SERVICE_RECORD_ENTRIES` entries; it
    /// carries the count, saturating at `u32::MAX`.
    #[error("service record carries {0} entries, more than the cap")]
    TooManyEntries(u32),
    /// An entry's string is longer than `u32::MAX` bytes.
    #[error("service record entry {0} has a string longer than u32::MAX bytes")]
    EntryMalformed(u32),
    /// The fields and the signature, this many bytes, pass the frame's
    /// `value` bound, `Max blob size − 33` (§9.10.12).
    #[error("service record value of {0} bytes passes the frame bound")]
    ValueTooLarge(usize),
}

/// Why bytes are not a service record frame.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ServiceRecordDecodeError {
    /// A frame prefix rule.
    #[error(transparent)]
    Prefix(#[from] FramePrefixError),
    /// `value` ends before the record header or the signature.
    #[error("service record value ends before its fields and signature")]
    Truncated,
    /// The signed identifier is not the frame's identifier field.
    #[error("service record names an identifier other than its frame's")]
    FrameIdentifierMismatch,
    /// The record's sequence is `u64::MAX`.
    #[error("service record sequence is the maximum value")]
    SequenceExhausted,
    /// The entry count exceeds `MAX_SERVICE_RECORD_ENTRIES`.
    #[error("service record declares {0} entries, more than the cap")]
    TooManyEntries(u32),
    /// The entry count is within the cap, but its entries' minimum bytes
    /// pass the bytes that remain.
    #[error("service record declares {0} entries, more than its bytes hold")]
    CountPastEnd(u32),
    /// An entry's bytes do not parse: a length past the bytes that remain,
    /// or a string that is not UTF-8.
    #[error("service record entry {0} does not parse")]
    EntryMalformed(u32),
    /// Bytes remain between the last entry and the signature.
    #[error("service record value does not end where its signature ends")]
    TrailingBytes,
    /// The signature field breaks a §9.5 field rule: a `len` above 4,730 or
    /// a nonzero fill byte.
    #[error("service record signature field: {0}")]
    SignatureField(SignatureFieldError),
}

/// Why a decoded record, or a record a writer joined to its signature, does
/// not verify or is not admitted (§3.10.13).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ServiceRecordVerifyError {
    /// The record names an identifier other than the one read; refused
    /// before any signature work (§3.10.13 "Where the record lives").
    #[error("service record names an identifier other than the one read")]
    IdentifierMismatch,
    /// The key state designates no service-record key. R3 discards such a
    /// state, so a resolved or retained chain never yields this; it stays a
    /// typed refusal, never a panic.
    #[error("service record key state: {0}")]
    NoDesignatedKey(ServiceKeyDesignationError),
    /// The signature does not verify under the designated key.
    #[error("service record signature: {0}")]
    Signature(CompositeError),
}

/// Encodes `record` as the §3.10.13 field bytes; the one encoder of the
/// service-record preimage.
///
/// # Errors
///
/// [`ServiceRecordEncodeError::SequenceExhausted`] for sequence `u64::MAX`,
/// [`ServiceRecordEncodeError::TooManyEntries`] past the cap,
/// [`ServiceRecordEncodeError::EntryMalformed`] for a string longer than
/// `u32::MAX` bytes, and [`ServiceRecordEncodeError::ValueTooLarge`] when the
/// fields and the signature would pass the frame's `value` bound.
pub fn encode_service_record(
    record: &ServiceRecord,
) -> Result<EncodedServiceRecord, ServiceRecordEncodeError> {
    if record.sequence == u64::MAX {
        return Err(ServiceRecordEncodeError::SequenceExhausted);
    }
    let count = u32::try_from(record.entries.len()).unwrap_or(u32::MAX);
    if count > MAX_SERVICE_RECORD_ENTRIES {
        return Err(ServiceRecordEncodeError::TooManyEntries(count));
    }
    let mut fields = Vec::new();
    fields.extend_from_slice(record.identifier.as_bytes());
    fields.extend_from_slice(&record.sequence.to_be_bytes());
    fields.extend_from_slice(&count.to_be_bytes());
    for (index, entry) in (0u32..).zip(&record.entries) {
        for text in [&entry.id, &entry.entry_type, &entry.service_endpoint] {
            put_var(&mut fields, text.as_bytes())
                .ok_or(ServiceRecordEncodeError::EntryMalformed(index))?;
        }
    }
    let value_len = fields.len() + SIGNATURE_LEN;
    if value_len > MAX_RECORD_FRAME_VALUE_LEN {
        return Err(ServiceRecordEncodeError::ValueTooLarge(value_len));
    }
    Ok(EncodedServiceRecord {
        record: record.clone(),
        fields,
    })
}

/// `str := BE32(len) ‖ bytes`, read as UTF-8.
fn read_string(reader: &mut Reader<'_>) -> Option<String> {
    String::from_utf8(reader.var()?.to_vec()).ok()
}

fn read_entry(reader: &mut Reader<'_>) -> Option<ServiceEntry> {
    let id = read_string(reader)?;
    let entry_type = read_string(reader)?;
    let service_endpoint = read_string(reader)?;
    Some(ServiceEntry {
        id,
        entry_type,
        service_endpoint,
    })
}

/// Parses §3.10.13 field bytes into the record they encode. Private: only
/// the frame decoder calls it, so a decoded record leaves this module only
/// through verification.
///
/// # Errors
///
/// [`ServiceRecordDecodeError`] names the first rule the bytes break, in this
/// order: [`Truncated`](ServiceRecordDecodeError::Truncated) before the
/// header ends, [`SequenceExhausted`](ServiceRecordDecodeError::SequenceExhausted),
/// [`TooManyEntries`](ServiceRecordDecodeError::TooManyEntries) and
/// [`CountPastEnd`](ServiceRecordDecodeError::CountPastEnd) before any
/// allocation, [`EntryMalformed`](ServiceRecordDecodeError::EntryMalformed),
/// and [`TrailingBytes`](ServiceRecordDecodeError::TrailingBytes).
fn decode_service_record(fields: &[u8]) -> Result<EncodedServiceRecord, ServiceRecordDecodeError> {
    let mut reader = Reader::new(fields);
    let identifier = reader
        .array::<32>()
        .map(Identifier::from_bytes)
        .ok_or(ServiceRecordDecodeError::Truncated)?;
    let sequence = reader.be64().ok_or(ServiceRecordDecodeError::Truncated)?;
    if sequence == u64::MAX {
        return Err(ServiceRecordDecodeError::SequenceExhausted);
    }
    let count = reader.be32().ok_or(ServiceRecordDecodeError::Truncated)?;
    if count > MAX_SERVICE_RECORD_ENTRIES {
        return Err(ServiceRecordDecodeError::TooManyEntries(count));
    }
    let fits = usize::try_from(count)
        .ok()
        .and_then(|count| count.checked_mul(MIN_ENTRY_LEN))
        .is_some_and(|min| min <= reader.remaining());
    if !fits {
        return Err(ServiceRecordDecodeError::CountPastEnd(count));
    }
    let mut entries = Vec::new();
    for index in 0..count {
        entries
            .push(read_entry(&mut reader).ok_or(ServiceRecordDecodeError::EntryMalformed(index))?);
    }
    if reader.remaining() != 0 {
        return Err(ServiceRecordDecodeError::TrailingBytes);
    }
    Ok(EncodedServiceRecord {
        record: ServiceRecord {
            identifier,
            sequence,
            entries,
        },
        fields: fields.to_vec(),
    })
}

impl ServiceRecordFrame {
    /// The identifier the record names, equal to the frame's field. A reader
    /// reads it to find the identity's key-event log; it says nothing about
    /// which identifier the reader asked for.
    #[must_use]
    pub const fn identifier(&self) -> Identifier {
        self.encoded.record.identifier
    }

    /// The record's own sequence, read before the signature is checked: a
    /// stored mark's index, never a value a reader routes on.
    pub(in crate::node) const fn sequence(&self) -> u64 {
        self.encoded.record.sequence
    }

    /// The frame bytes this value decoded from.
    pub(in crate::node) fn bytes(&self) -> &[u8] {
        &self.frame
    }

    /// `SHA-256("SCP-SERVICE-RECORD-V1:" ‖ fields)`: two frames share it
    /// exactly where they carry the same signed bytes, whatever their
    /// signatures.
    pub(in crate::node) const fn signing_digest(&self) -> &[u8; 32] {
        &self.signing_digest
    }

    /// Verifies the record for a party under `resolved`, the state its
    /// resolution of the identifier it read accepted, and returns the
    /// verified record (§3.10.13 "Who signs it", "Where the record lives").
    ///
    /// # Errors
    ///
    /// [`ServiceRecordVerifyError::IdentifierMismatch`] when the record names
    /// an identifier other than `resolved`'s, before any signature work;
    /// [`ServiceRecordVerifyError::NoDesignatedKey`] when the state
    /// designates no key; [`ServiceRecordVerifyError::Signature`] for a
    /// composite signature that does not verify over the whole preimage
    /// under `SCP-ACTIVE-SIGNATURE-V1`, a high `s` or a second DER encoding
    /// included (§9.5).
    pub fn verify(
        &self,
        resolved: &ResolvedState,
    ) -> Result<VerifiedServiceRecord, ServiceRecordVerifyError> {
        let designated_key_id = self.check(
            resolved.identifier(),
            designated_service_key(
                resolved.key_state().service_key_role,
                &resolved.key_state().keys,
            ),
        )?;
        Ok(VerifiedServiceRecord {
            record: self.encoded.record.clone(),
            designated_key_id,
            frame: self.frame.clone(),
        })
    }

    /// Verifies the record for a party holding a `Contested` resolution
    /// verdict under `basis`, that verdict's shared prefix, with the checks
    /// and the order of [`Self::verify`] (§3.10.13, the contested paragraph:
    /// the held record qualifies only where the shared prefix's key state
    /// designates the key it verifies under).
    ///
    /// # Errors
    ///
    /// Every error of [`Self::verify`], read against `basis`.
    pub fn verify_contested(
        &self,
        basis: &ContestedBasis,
    ) -> Result<VerifiedServiceRecord, ServiceRecordVerifyError> {
        let designated_key_id = self.check(basis.identifier(), basis.designated_service_key())?;
        Ok(VerifiedServiceRecord {
            record: self.encoded.record.clone(),
            designated_key_id,
            frame: self.frame.clone(),
        })
    }

    /// Admits the record at a node under `chain`, a chain the node retains
    /// for the record's identity (§9.10.12), with the checks of
    /// [`Self::verify`].
    ///
    /// # Errors
    ///
    /// Every error of [`Self::verify`], read against `chain`.
    pub fn admit(
        &self,
        chain: &RetainedChain,
    ) -> Result<AdmittedServiceRecord, ServiceRecordVerifyError> {
        let designated_key_id = self.check(
            chain.identifier(),
            designated_service_key(chain.key_state().service_key_role, &chain.key_state().keys),
        )?;
        Ok(AdmittedServiceRecord {
            sequence: self.encoded.record.sequence,
            designated_key_id,
        })
    }

    /// Refuses a record naming another identifier than `owner`, then checks
    /// the composite signature over the whole preimage under the designated
    /// key and `SCP-ACTIVE-SIGNATURE-V1` (§9.5; the designated role is
    /// `#active`, §3.10.13), and returns that key's `key_id`.
    fn check(
        &self,
        owner: &Identifier,
        designation: Result<&CompositePublicKey, ServiceKeyDesignationError>,
    ) -> Result<[u8; 32], ServiceRecordVerifyError> {
        if self.encoded.record.identifier != *owner {
            return Err(ServiceRecordVerifyError::IdentifierMismatch);
        }
        let key = designation.map_err(ServiceRecordVerifyError::NoDesignatedKey)?;
        verify(
            key,
            self.encoded.signed_preimage().as_bytes(),
            SignatureContext::Active,
            self.signature.signature(),
        )
        .map_err(ServiceRecordVerifyError::Signature)?;
        Ok(*key.key_id().as_bytes())
    }
}

/// Decodes a service record frame under every decoder rule. The signature is
/// not checked; [`ServiceRecordFrame::verify`] checks it.
///
/// # Errors
///
/// [`ServiceRecordDecodeError`] names the first rule the bytes break: the
/// prefix rules, [`Truncated`](ServiceRecordDecodeError::Truncated),
/// [`FrameIdentifierMismatch`](ServiceRecordDecodeError::FrameIdentifierMismatch)
/// before the rest of the record is read, then every rule of the field-bytes
/// parser in the order its documentation gives.
pub fn decode_service_record_frame(
    bytes: &[u8],
) -> Result<ServiceRecordFrame, ServiceRecordDecodeError> {
    let (field, value) = split_frame(bytes, SERVICE_RECORD_FRAME_VERSION)?;
    let Some((fields, signature)) = value
        .len()
        .checked_sub(SIGNATURE_LEN)
        .filter(|at| *at >= RECORD_HEADER_LEN)
        .map(|at| value.split_at(at))
    else {
        return Err(ServiceRecordDecodeError::Truncated);
    };
    if fields.first_chunk::<32>() != Some(&field) {
        return Err(ServiceRecordDecodeError::FrameIdentifierMismatch);
    }
    let encoded = decode_service_record(fields)?;
    let signature =
        ScpSignature::decode(signature).map_err(ServiceRecordDecodeError::SignatureField)?;
    Ok(ServiceRecordFrame {
        signing_digest: encoded.preimage_digest(),
        encoded,
        signature,
        frame: bytes.to_vec(),
    })
}

/// Joins an encoded record and the designated key's signature over its
/// whole preimage into the frame its writer publishes.
///
/// The frame is `0x05 ‖ identifier ‖ fields ‖ signature`, checked under
/// `chain`, the writer's own retained chain, with the checks and the order
/// a reader's verification runs: the record names the chain's identifier,
/// then the chain's designated key verifies the signature strictly. No
/// network resolution is needed, so a new identity signs its first record.
///
/// [`encode_service_record`] already refused a record whose `value` would
/// pass the frame bound, so the frame always decodes.
///
/// # Errors
///
/// Every error of [`ServiceRecordFrame::verify`], read against `chain`: a
/// record for another identifier, a signature by a key other than the
/// designated one, and a signature over another record, a stale one from an
/// earlier sequence among them, never yield frame bytes.
pub fn encode_service_record_frame(
    encoded: EncodedServiceRecord,
    signature: &ScpSignature,
    chain: &RetainedChain,
) -> Result<SignedServiceRecord, ServiceRecordVerifyError> {
    let mut value = Vec::with_capacity(encoded.fields.len() + SIGNATURE_LEN);
    value.extend_from_slice(&encoded.fields);
    value.extend_from_slice(signature.as_bytes());
    let frame = ServiceRecordFrame {
        signing_digest: encoded.preimage_digest(),
        frame: join_frame(
            SERVICE_RECORD_FRAME_VERSION,
            encoded.record.identifier.as_bytes(),
            &value,
        ),
        encoded,
        signature: signature.clone(),
    };
    frame.check(
        chain.identifier(),
        designated_service_key(chain.key_state().service_key_role, &chain.key_state().keys),
    )?;
    Ok(SignedServiceRecord {
        identifier: frame.encoded.record.identifier,
        sequence: frame.encoded.record.sequence,
        frame: frame.frame,
    })
}

#[cfg(test)]
mod tests {
    use scp_crypto::SignatureContext;
    use scp_did::{EntryRole, KeyRole, KeyState};

    use super::*;
    use crate::crypto::forgeries::{Forgery, sign_active};
    use crate::test_kel::{Identity, incept, key, key_id};

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    /// The identifier the decoder-only tests name, which no key state lists.
    const IDENTIFIER: Identifier = Identifier::from_bytes([0x5c; 32]);

    /// A composite signature that does not verify under a key that does not
    /// sign: `ML-DSA-87`'s part fails first (§9.5).
    const REFUSED: ServiceRecordVerifyError =
        ServiceRecordVerifyError::Signature(CompositeError::MlDsaRejected);

    /// The seeds of the keys [`identity`] lists: a root member, `#active`, a
    /// host key, and the key its commitment names.
    const ROOT: u8 = 1;
    const ACTIVE: u8 = 2;
    const HOST: u8 = 3;
    const NEXT: u8 = 5;

    /// An identity whose root member is `root`'s key, whose `#active` key
    /// is `ACTIVE`'s and whose host key is `HOST`'s, each `Current`.
    fn identity_rooted_at(root: u8) -> Result<Identity, Box<dyn std::error::Error>> {
        incept(root, ACTIVE, NEXT)?.install_hosts(&[(HOST, HOST + 10)])
    }

    /// The `key_id` of `ACTIVE`'s key, the one [`identity`] designates.
    fn active_key_id() -> Result<[u8; 32], Box<dyn std::error::Error>> {
        key_id(ACTIVE)
    }

    fn identity() -> Result<Identity, Box<dyn std::error::Error>> {
        identity_rooted_at(ROOT)
    }

    /// The state a resolution of [`identity`]'s log accepts.
    fn resolved() -> Result<ResolvedState, Box<dyn std::error::Error>> {
        identity()?.resolved()
    }

    /// [`identity`]'s accepted key state, for the tests that reach the
    /// designation step with a state R3 would discard.
    fn key_state() -> Result<KeyState, Box<dyn std::error::Error>> {
        Ok(resolved()?.key_state().clone())
    }

    fn entry(id: &str, entry_type: &str, endpoint: &str) -> ServiceEntry {
        ServiceEntry {
            id: id.into(),
            entry_type: entry_type.into(),
            service_endpoint: endpoint.into(),
        }
    }

    fn entries() -> Vec<ServiceEntry> {
        vec![
            entry("#node-1", SCP_NODE_TYPE, "wss://node.example/scp/v1"),
            entry(
                "#private-state-1",
                IDENTITY_PRIVATE_STATE_TYPE,
                "wss://node.example/scp/v1",
            ),
        ]
    }

    fn record_of(
        identifier: Identifier,
        sequence: u64,
        entries: Vec<ServiceEntry>,
    ) -> ServiceRecord {
        ServiceRecord {
            identifier,
            sequence,
            entries,
        }
    }

    /// A record naming [`identity`]'s identifier.
    fn record(
        sequence: u64,
        entries: Vec<ServiceEntry>,
    ) -> Result<ServiceRecord, Box<dyn std::error::Error>> {
        Ok(record_of(identity()?.identifier, sequence, entries))
    }

    /// The signature of `signer` over `record`'s whole preimage under
    /// `SCP-ACTIVE-SIGNATURE-V1` (§9.5).
    fn signature(
        signer: u8,
        record: &ServiceRecord,
    ) -> Result<ScpSignature, Box<dyn std::error::Error>> {
        let encoded = encode_service_record(record)?;
        sign_active(&key(signer)?, encoded.signed_preimage().as_bytes())
    }

    /// `record`'s fields joined to `signature` without the writer's check, as
    /// a node or an attacker can serve them.
    fn served_with(
        record: &ServiceRecord,
        signature: &ScpSignature,
    ) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        let mut value = encode_service_record(record)?.fields().to_vec();
        value.extend_from_slice(signature.as_bytes());
        Ok(join_frame(
            SERVICE_RECORD_FRAME_VERSION,
            record.identifier.as_bytes(),
            &value,
        ))
    }

    /// The frame bytes of `record` signed by `signer`, joined without the
    /// writer's check, as a node or an attacker can serve them.
    fn served_frame(
        signer: u8,
        record: &ServiceRecord,
    ) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        served_with(record, &signature(signer, record)?)
    }

    /// `record` signed by `#active` and joined under [`identity`]'s retained
    /// chain, as its writer publishes it.
    fn signed(record: &ServiceRecord) -> Result<SignedServiceRecord, Box<dyn std::error::Error>> {
        let encoded = encode_service_record(record)?;
        let signature = signature(ACTIVE, record)?;
        Ok(encode_service_record_frame(
            encoded,
            &signature,
            &identity()?.retained()?,
        )?)
    }

    /// [`signed`]'s frame, decoded and verified by a reader under
    /// [`resolved`].
    fn verified(
        record: &ServiceRecord,
    ) -> Result<VerifiedServiceRecord, Box<dyn std::error::Error>> {
        Ok(decode_service_record_frame(signed(record)?.frame())?.verify(&resolved()?)?)
    }

    /// A frame over hand-built field bytes, which no encoder would write,
    /// with a well-formed signature field that signs nothing.
    fn raw_frame(fields: &[u8]) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        let mut value = fields.to_vec();
        value.extend_from_slice(sign_active(&key(ACTIVE)?, b"no record")?.as_bytes());
        Ok(join_frame(
            SERVICE_RECORD_FRAME_VERSION,
            IDENTIFIER.as_bytes(),
            &value,
        ))
    }

    /// `IDENTIFIER ‖ BE64(1) ‖ BE32(count)`.
    fn header(count: u32) -> Vec<u8> {
        header_of(IDENTIFIER, count)
    }

    /// `identifier ‖ BE64(1) ‖ BE32(count)`.
    fn header_of(identifier: Identifier, count: u32) -> Vec<u8> {
        let mut fields = identifier.as_bytes().to_vec();
        fields.extend_from_slice(&1u64.to_be_bytes());
        fields.extend_from_slice(&count.to_be_bytes());
        fields
    }

    fn node_urls_of_entries(
        entries: Vec<ServiceEntry>,
    ) -> Result<Vec<String>, Box<dyn std::error::Error>> {
        Ok(verified(&record(1, entries)?)?
            .node_urls()
            .iter()
            .map(|url| url.as_str().to_owned())
            .collect())
    }

    fn node_urls_of(endpoints: &[&str]) -> Result<Vec<String>, Box<dyn std::error::Error>> {
        node_urls_of_entries(
            endpoints
                .iter()
                .enumerate()
                .map(|(i, url)| entry(&format!("#node-{i}"), SCP_NODE_TYPE, url))
                .collect(),
        )
    }

    #[test]
    fn the_decoder_identifier_is_no_identitys() -> TestResult {
        assert_ne!(identity()?.identifier, IDENTIFIER);
        Ok(())
    }

    #[test]
    fn a_record_round_trips_and_verify_yields_it_only_under_its_key() -> TestResult {
        let original = record(4, entries())?;
        let bytes = served_frame(ACTIVE, &original)?;
        let decoded = decode_service_record_frame(&bytes)?;
        assert_eq!(decoded.identifier(), original.identifier);
        let read = decoded.verify(&resolved()?)?;
        assert_eq!(read.identifier(), original.identifier);
        assert_eq!(read.sequence(), 4);
        assert_eq!(read.entries(), original.entries.as_slice());
        assert_eq!(read.designated_key_id(), &active_key_id()?);
        assert_eq!(read.frame(), bytes.as_slice());
        assert_eq!(
            decoded.verify(&identity()?.rotate(4)?.resolved()?),
            Err(REFUSED)
        );
        Ok(())
    }

    /// The writer's join builds the frame a reader decodes and verifies to
    /// the record the writer signed.
    #[test]
    fn the_writers_frame_verifies_for_a_reader() -> TestResult {
        let original = record(4, entries())?;
        let written = signed(&original)?;
        assert_eq!(written.identifier(), original.identifier);
        assert_eq!(written.sequence(), 4);
        let read = decode_service_record_frame(written.frame())?.verify(&resolved()?)?;
        assert_eq!(read.frame(), written.frame());
        assert_eq!(read.entries(), original.entries.as_slice());
        assert_eq!(read.designated_key_id(), &active_key_id()?);
        Ok(())
    }

    /// A newly created identity signs its first record under the chain its
    /// own log holds: the join reads no network and needs no resolution, and
    /// its frame is the one a reader is served.
    #[test]
    fn a_fresh_identity_signs_its_record_with_no_network_read() -> TestResult {
        let original = record(1, entries())?;
        // One signature: composite signing is hedged, so a second signing
        // gives other bytes.
        let signature = signature(ACTIVE, &original)?;
        let written = encode_service_record_frame(
            encode_service_record(&original)?,
            &signature,
            &identity()?.retained()?,
        )?;
        assert_eq!(
            written.frame(),
            served_with(&original, &signature)?.as_slice()
        );
        decode_service_record_frame(written.frame())?.verify(&resolved()?)?;
        Ok(())
    }

    /// The writer's join refuses a record naming another identifier than
    /// its chain's, a signature by a listed key other than the designated
    /// one, and a record changed after it was signed.
    #[test]
    fn the_writers_join_refuses_another_identifier_key_or_record() -> TestResult {
        let chain = identity()?.retained()?;
        let other = identity_rooted_at(ROOT + 10)?.identifier;
        let foreign = record_of(other, 4, entries());
        assert_eq!(
            encode_service_record_frame(
                encode_service_record(&foreign)?,
                &signature(ACTIVE, &foreign)?,
                &chain,
            ),
            Err(ServiceRecordVerifyError::IdentifierMismatch)
        );
        let original = record(4, entries())?;
        for signer in [ROOT, HOST] {
            assert_eq!(
                encode_service_record_frame(
                    encode_service_record(&original)?,
                    &signature(signer, &original)?,
                    &chain,
                ),
                Err(REFUSED),
                "signer {signer}"
            );
        }
        let mut tampered = original.clone();
        tampered.entries[0].service_endpoint = "wss://other.example/scp/v1".into();
        assert_eq!(
            encode_service_record_frame(
                encode_service_record(&tampered)?,
                &signature(ACTIVE, &original)?,
                &chain,
            ),
            Err(REFUSED)
        );
        Ok(())
    }

    #[test]
    fn a_frame_whose_field_names_another_identifier_is_refused() -> TestResult {
        let mut bytes = served_frame(ACTIVE, &record(4, entries())?)?;
        bytes[1] ^= 1;
        assert_eq!(
            decode_service_record_frame(&bytes),
            Err(ServiceRecordDecodeError::FrameIdentifierMismatch)
        );
        Ok(())
    }

    /// A record naming another identifier is refused before any signature
    /// work: the designation here is a refusal, and the identifier check
    /// still answers first.
    #[test]
    fn a_record_naming_another_identifier_is_refused_before_the_signature() -> TestResult {
        let decoded = decode_service_record_frame(&served_frame(ACTIVE, &record(4, entries())?)?)?;
        assert_eq!(
            decoded.check(
                &Identifier::from_bytes([8; 32]),
                Err(ServiceKeyDesignationError::NoCurrentKey)
            ),
            Err(ServiceRecordVerifyError::IdentifierMismatch)
        );
        Ok(())
    }

    /// Identities J and I designate the same key bytes. J's genuine record,
    /// served to a reader of I or admitted under I's chain, is refused; read
    /// or admitted for J it passes.
    #[test]
    fn a_record_for_another_identity_sharing_the_key_is_refused() -> TestResult {
        let j = identity_rooted_at(ROOT + 10)?;
        let i = identity()?;
        assert_ne!(j.identifier, i.identifier);
        let decoded = decode_service_record_frame(&served_frame(
            ACTIVE,
            &record_of(j.identifier, 4, entries()),
        )?)?;
        assert_eq!(
            decoded.verify(&i.resolved()?),
            Err(ServiceRecordVerifyError::IdentifierMismatch)
        );
        assert_eq!(
            decoded.admit(&i.retained()?),
            Err(ServiceRecordVerifyError::IdentifierMismatch)
        );
        assert_eq!(decoded.verify(&j.resolved()?)?.identifier(), j.identifier);
        assert_eq!(decoded.admit(&j.retained()?)?.sequence(), 4);
        Ok(())
    }

    /// A node admits a record under the chain it retains with the checks a
    /// reader runs, and learns only its sequence and designated key.
    #[test]
    fn a_node_admits_a_record_under_its_retained_chain() -> TestResult {
        let identity = identity()?;
        let decoded = decode_service_record_frame(&served_frame(ACTIVE, &record(4, entries())?)?)?;
        let admitted = decoded.admit(&identity.retained()?)?;
        assert_eq!(admitted.sequence(), 4);
        assert_eq!(admitted.designated_key_id(), &active_key_id()?);
        assert_eq!(
            decoded.admit(&identity.rotate(4)?.retained()?),
            Err(REFUSED)
        );
        Ok(())
    }

    /// A root member and a host key of the same state are listed `Current`,
    /// and neither signs the record.
    #[test]
    fn a_record_signed_by_a_root_member_or_a_host_key_is_refused() -> TestResult {
        for signer in [ROOT, HOST] {
            let decoded =
                decode_service_record_frame(&served_frame(signer, &record(4, entries())?)?)?;
            assert_eq!(
                decoded.verify(&resolved()?),
                Err(REFUSED),
                "signer {signer}"
            );
        }
        Ok(())
    }

    #[test]
    fn a_state_designating_no_key_is_refused() -> TestResult {
        let original = record(4, entries())?;
        let decoded = decode_service_record_frame(&served_frame(ACTIVE, &original)?)?;
        let mut no_active = key_state()?;
        no_active
            .keys
            .retain(|entry| entry.role != EntryRole::Active);
        assert_eq!(
            decoded.check(
                &original.identifier,
                designated_service_key(no_active.service_key_role, &no_active.keys)
            ),
            Err(ServiceRecordVerifyError::NoDesignatedKey(
                ServiceKeyDesignationError::NoCurrentKey
            ))
        );
        let mut host_role = key_state()?;
        host_role.service_key_role = KeyRole::Host;
        assert_eq!(
            decoded.check(
                &original.identifier,
                designated_service_key(host_role.service_key_role, &host_role.keys)
            ),
            Err(ServiceRecordVerifyError::NoDesignatedKey(
                ServiceKeyDesignationError::RoleNotActive(KeyRole::Host)
            ))
        );
        Ok(())
    }

    /// A signature over sequence n joined to the record at n + 1 is refused,
    /// and no frame bytes come back.
    #[test]
    fn a_stale_signature_is_refused_by_the_writers_join() -> TestResult {
        let stale = signature(ACTIVE, &record(4, entries())?)?;
        let next = encode_service_record(&record(5, entries())?)?;
        assert_eq!(
            encode_service_record_frame(next, &stale, &identity()?.retained()?),
            Err(REFUSED)
        );
        Ok(())
    }

    #[test]
    fn the_maximum_sequence_is_refused_by_the_decoder() -> TestResult {
        let mut fields = IDENTIFIER.as_bytes().to_vec();
        fields.extend_from_slice(&u64::MAX.to_be_bytes());
        fields.extend_from_slice(&0u32.to_be_bytes());
        assert_eq!(
            decode_service_record_frame(&raw_frame(&fields)?),
            Err(ServiceRecordDecodeError::SequenceExhausted)
        );
        Ok(())
    }

    #[test]
    fn the_maximum_sequence_is_refused_by_the_encoder() {
        assert_eq!(
            encode_service_record(&record_of(IDENTIFIER, u64::MAX, entries())),
            Err(ServiceRecordEncodeError::SequenceExhausted)
        );
        assert!(encode_service_record(&record_of(IDENTIFIER, u64::MAX - 1, entries())).is_ok());
    }

    #[test]
    fn a_value_with_bytes_before_the_signature_is_refused() -> TestResult {
        let mut fields = encode_service_record(&record_of(IDENTIFIER, 1, entries()))?
            .fields()
            .to_vec();
        fields.push(0);
        assert_eq!(
            decode_service_record_frame(&raw_frame(&fields)?),
            Err(ServiceRecordDecodeError::TrailingBytes)
        );
        Ok(())
    }

    #[test]
    fn sixty_four_entries_encode_and_decode() -> TestResult {
        let many: Vec<ServiceEntry> = (0..64)
            .map(|i| {
                entry(
                    &format!("#node-{i}"),
                    SCP_NODE_TYPE,
                    "wss://node.example/scp/v1",
                )
            })
            .collect();
        let original = record(1, many)?;
        let decoded = decode_service_record_frame(&served_frame(ACTIVE, &original)?)?;
        assert_eq!(
            decoded.verify(&resolved()?)?.entries(),
            original.entries.as_slice()
        );
        Ok(())
    }

    #[test]
    fn sixty_five_entries_refused_by_the_encoder_with_their_count() {
        let many = (0..65)
            .map(|i| {
                entry(
                    &format!("#node-{i}"),
                    SCP_NODE_TYPE,
                    "wss://node.example/scp/v1",
                )
            })
            .collect();
        assert_eq!(
            encode_service_record(&record_of(IDENTIFIER, 1, many)),
            Err(ServiceRecordEncodeError::TooManyEntries(65))
        );
    }

    /// A count of 65 over 65 well-formed empty entries: the cap alone refuses
    /// it, before the byte check and before any allocation.
    #[test]
    fn a_count_of_65_refused_as_too_many_entries() -> TestResult {
        let mut fields = header(65);
        fields.extend_from_slice(&[0; 65 * MIN_ENTRY_LEN]);
        assert_eq!(
            decode_service_record_frame(&raw_frame(&fields)?),
            Err(ServiceRecordDecodeError::TooManyEntries(65))
        );
        Ok(())
    }

    /// The `CountPastEnd` bound at its edge: a count of 2 over 23 bytes is
    /// past the bytes, over 24 zero bytes it is two entries of three empty
    /// strings.
    #[test]
    fn a_count_past_the_bytes_is_refused_at_the_exact_bound() -> TestResult {
        let mut short = header(2);
        short.extend_from_slice(&[0; 2 * MIN_ENTRY_LEN - 1]);
        assert_eq!(
            decode_service_record_frame(&raw_frame(&short)?),
            Err(ServiceRecordDecodeError::CountPastEnd(2))
        );
        let empty = record(1, vec![entry("", "", ""), entry("", "", "")])?;
        let encoded = encode_service_record(&empty)?;
        let mut exact = header_of(identity()?.identifier, 2);
        exact.extend_from_slice(&[0; 2 * MIN_ENTRY_LEN]);
        assert_eq!(encoded.fields(), exact.as_slice());
        let decoded = decode_service_record_frame(&served_frame(ACTIVE, &empty)?)?;
        assert_eq!(
            decoded.verify(&resolved()?)?.entries(),
            empty.entries.as_slice()
        );
        Ok(())
    }

    #[test]
    fn a_record_with_no_entries_signs_decodes_and_verifies() -> TestResult {
        let none = record(1, Vec::new())?;
        assert_eq!(
            encode_service_record(&none)?.fields(),
            header_of(identity()?.identifier, 0).as_slice()
        );
        let read = verified(&none)?;
        assert_eq!(read.entries(), []);
        assert_eq!(read.node_urls(), [] as [NodeUrl; 0]);
        Ok(())
    }

    #[test]
    fn a_string_length_past_the_bytes_is_refused() -> TestResult {
        let mut fields = header(1);
        fields.extend_from_slice(&u32::MAX.to_be_bytes());
        fields.extend_from_slice(&[0; 8]);
        assert_eq!(
            decode_service_record_frame(&raw_frame(&fields)?),
            Err(ServiceRecordDecodeError::EntryMalformed(0))
        );
        Ok(())
    }

    #[test]
    fn a_string_that_is_not_utf8_is_refused() -> TestResult {
        let mut fields = header(1);
        fields.extend_from_slice(&1u32.to_be_bytes());
        fields.push(0xff);
        fields.extend_from_slice(&[0; 8]);
        assert_eq!(
            decode_service_record_frame(&raw_frame(&fields)?),
            Err(ServiceRecordDecodeError::EntryMalformed(0))
        );
        Ok(())
    }

    /// An `IdentityPrivateState` entry ends at its endpoint string (§3.10.13):
    /// the encoding carries no derivation id, and 32 bytes after the endpoint
    /// are bytes past the last entry.
    #[test]
    fn a_private_state_entry_carries_no_derivation_id() -> TestResult {
        let only = entries().remove(1);
        let strings: usize = [&only.id, &only.entry_type, &only.service_endpoint]
            .iter()
            .map(|text| 4 + text.len())
            .sum();
        let mut fields = encode_service_record(&record_of(IDENTIFIER, 1, vec![only]))?
            .fields()
            .to_vec();
        assert_eq!(fields.len(), RECORD_HEADER_LEN + strings);
        fields.extend_from_slice(&[3; 32]);
        assert_eq!(
            decode_service_record_frame(&raw_frame(&fields)?),
            Err(ServiceRecordDecodeError::TrailingBytes)
        );
        Ok(())
    }

    #[test]
    fn a_value_shorter_than_header_and_signature_is_refused() {
        let bytes = join_frame(
            SERVICE_RECORD_FRAME_VERSION,
            &[0; 32],
            &[0; RECORD_HEADER_LEN + SIGNATURE_LEN - 1],
        );
        assert_eq!(
            decode_service_record_frame(&bytes),
            Err(ServiceRecordDecodeError::Truncated)
        );
    }

    /// A signature field whose fill after the signature is not zero breaks
    /// §9.5 "The signature field": the decoder refuses it before any key is
    /// read.
    #[test]
    fn a_signature_field_with_nonzero_fill_is_refused() -> TestResult {
        let original = record(4, entries())?;
        let mut bytes = served_frame(ACTIVE, &original)?;
        // A composite signature fills all 4,730 bytes, so the field becomes
        // a `len` of 0, which reads, and then that field with its last fill
        // byte set.
        let at = bytes.len() - SIGNATURE_LEN;
        bytes[at..].fill(0);
        assert!(decode_service_record_frame(&bytes).is_ok());
        let last = bytes.len() - 1;
        bytes[last] = 1;
        assert!(matches!(
            decode_service_record_frame(&bytes),
            Err(ServiceRecordDecodeError::SignatureField(_))
        ));
        Ok(())
    }

    /// A designated entry that carries no composite key designates nothing
    /// the record can verify under.
    #[test]
    fn a_designated_entry_with_no_composite_key_is_refused() -> TestResult {
        let original = record(4, entries())?;
        let decoded = decode_service_record_frame(&served_frame(ACTIVE, &original)?)?;
        let mut state = key_state()?;
        for entry in &mut state.keys {
            if entry.role == EntryRole::Active {
                entry.public_key = None;
            }
        }
        assert_eq!(
            decoded.check(
                &original.identifier,
                designated_service_key(state.service_key_role, &state.keys)
            ),
            Err(ServiceRecordVerifyError::NoDesignatedKey(
                ServiceKeyDesignationError::NotComposite
            ))
        );
        Ok(())
    }

    /// Each forgery of `#active`'s signature, served to a reader and to a
    /// node and handed to the writer's join, is refused with the composite
    /// refusal.
    fn refuses_forgery(forgery: Forgery) -> TestResult {
        let identity = identity()?;
        let original = record(4, entries())?;
        let encoded = encode_service_record(&original)?;
        let forged = forgery.sign(
            &key(ACTIVE)?,
            encoded.signed_preimage().as_bytes(),
            SignatureContext::Active,
        )?;
        let decoded = decode_service_record_frame(&served_with(&original, &forged)?)?;
        assert_eq!(decoded.verify(&identity.resolved()?), Err(REFUSED));
        assert_eq!(decoded.admit(&identity.retained()?), Err(REFUSED));
        assert_eq!(
            encode_service_record_frame(encoded, &forged, &identity.retained()?),
            Err(REFUSED)
        );
        Ok(())
    }

    /// PQ-014 criterion 1: `#active`'s signature over the SHA-256 of the
    /// service record's preimage is refused.
    #[test]
    fn a_service_record_signed_over_its_digest_is_refused() -> TestResult {
        refuses_forgery(Forgery::OverDigest)
    }

    /// PQ-014 criterion 1: `#active`'s signature over the service record's
    /// preimage under another context string is refused.
    #[test]
    fn a_service_record_signed_under_another_context_is_refused() -> TestResult {
        refuses_forgery(Forgery::OtherContext)
    }

    /// PQ-014 criterion 1: a service-record signature whose P-384 part alone
    /// verifies is refused.
    #[test]
    fn a_service_record_whose_p384_part_alone_verifies_is_refused() -> TestResult {
        refuses_forgery(Forgery::P384Only)
    }

    /// The encoder's bound is the frame decoder's: a record whose `value` is
    /// exactly `MAX_RECORD_FRAME_VALUE_LEN` encodes, signs and round-trips
    /// through the frame decoder, and one more endpoint byte is refused.
    #[test]
    fn the_encoders_frame_bound_is_the_decoders() -> TestResult {
        let (id, entry_type) = ("#e", SCP_NODE_TYPE);
        let endpoint_len = MAX_RECORD_FRAME_VALUE_LEN
            - SIGNATURE_LEN
            - RECORD_HEADER_LEN
            - MIN_ENTRY_LEN
            - id.len()
            - entry_type.len();
        let at_bound = record(1, vec![entry(id, entry_type, &"x".repeat(endpoint_len))])?;
        let encoded = encode_service_record(&at_bound)?;
        assert_eq!(
            encoded.fields().len() + SIGNATURE_LEN,
            MAX_RECORD_FRAME_VALUE_LEN
        );
        let written = signed(&at_bound)?;
        let read = decode_service_record_frame(written.frame())?.verify(&resolved()?)?;
        assert_eq!(read.frame(), written.frame());
        assert_eq!(read.entries(), at_bound.entries.as_slice());
        let past = record(
            1,
            vec![entry(id, entry_type, &"x".repeat(endpoint_len + 1))],
        )?;
        assert_eq!(
            encode_service_record(&past),
            Err(ServiceRecordEncodeError::ValueTooLarge(
                MAX_RECORD_FRAME_VALUE_LEN + 1
            ))
        );
        Ok(())
    }

    #[test]
    fn a_node_entry_built_from_a_node_url_carries_its_canonical_form() -> TestResult {
        let url = NodeUrl::new("WSS://Node.Example:443/scp/v1/")?;
        let built = ServiceEntry::scp_node("#node-1".to_owned(), &url);
        assert_eq!(
            built,
            entry("#node-1", SCP_NODE_TYPE, "wss://node.example/scp/v1")
        );
        assert_eq!(
            node_urls_of_entries(vec![built])?,
            ["wss://node.example/scp/v1"]
        );
        Ok(())
    }

    #[test]
    fn node_urls_skip_a_query() -> TestResult {
        assert_eq!(
            node_urls_of(&["wss://a.example/scp/v1?region=eu", "wss://b.example/scp/v1"])?,
            ["wss://b.example/scp/v1"]
        );
        Ok(())
    }

    #[test]
    fn node_urls_skip_a_fragment() -> TestResult {
        assert_eq!(
            node_urls_of(&["wss://a.example/scp/v1#top", "wss://b.example/scp/v1"])?,
            ["wss://b.example/scp/v1"]
        );
        Ok(())
    }

    #[test]
    fn node_urls_skip_user_information() -> TestResult {
        assert_eq!(
            node_urls_of(&["wss://user@a.example/scp/v1", "wss://b.example/scp/v1"])?,
            ["wss://b.example/scp/v1"]
        );
        Ok(())
    }

    #[test]
    fn node_urls_skip_a_path_other_than_scp_v1() -> TestResult {
        assert_eq!(
            node_urls_of(&["wss://a.example/scp/v2", "wss://b.example/scp/v1"])?,
            ["wss://b.example/scp/v1"]
        );
        Ok(())
    }

    /// §18.2.1: a `ws` URL names an address literal, parsed strictly.
    #[test]
    fn node_urls_skip_a_ws_url_naming_a_host_name() -> TestResult {
        assert_eq!(
            node_urls_of(&[
                "ws://a.example/scp/v1",
                "ws://2130706433/scp/v1",
                "ws://0x7f.1/scp/v1",
                "ws://203.0.113.42:8443/scp/v1",
                "ws://[2001:db8::1]/scp/v1",
                "wss://a.example/scp/v1",
            ])?,
            [
                "ws://203.0.113.42:8443/scp/v1",
                "ws://[2001:db8::1]/scp/v1",
                "wss://a.example/scp/v1",
            ]
        );
        Ok(())
    }

    #[test]
    fn node_urls_return_the_canonical_form() -> TestResult {
        assert_eq!(
            node_urls_of(&["WSS://Node.Example:443/scp/v1/"])?,
            ["wss://node.example/scp/v1"]
        );
        Ok(())
    }

    /// Two spellings of one URL name one node, kept at the first entry's
    /// position.
    #[test]
    fn node_urls_return_each_canonical_url_once_at_its_first_position() -> TestResult {
        assert_eq!(
            node_urls_of(&[
                "wss://b.example/scp/v1",
                "WSS://A.example:443/scp/v1/",
                "wss://c.example/scp/v1",
                "wss://a.example/scp/v1",
            ])?,
            [
                "wss://b.example/scp/v1",
                "wss://a.example/scp/v1",
                "wss://c.example/scp/v1",
            ]
        );
        Ok(())
    }

    /// Record order is kept across a skipped entry; an `IdentityPrivateState`
    /// entry whose URL passes every rule is not a node URL, and the type
    /// match is exact, so `scpnode` is another type.
    #[test]
    fn node_urls_keep_record_order_and_read_no_other_type() -> TestResult {
        assert_eq!(
            node_urls_of_entries(vec![
                entry("#c", SCP_NODE_TYPE, "wss://c.example/scp/v1"),
                entry("#p", IDENTITY_PRIVATE_STATE_TYPE, "wss://p.example/scp/v1"),
                entry("#lower", "scpnode", "wss://l.example/scp/v1"),
                entry("#bad", SCP_NODE_TYPE, "wss://bad.example/x"),
                entry("#a", SCP_NODE_TYPE, "wss://a.example/scp/v1"),
            ])?,
            ["wss://c.example/scp/v1", "wss://a.example/scp/v1"]
        );
        Ok(())
    }
}
