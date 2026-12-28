//! The governance wire layer of ADR-066.
//!
//! It holds the proposal, block proposal, vote and reset-request records,
//! the governance leaf block's body, the plaintext of the `signatures` field
//! beside the block, the `GovernanceAction` bytes check, and the four §9.5.2
//! preimages the records sign.
//!
//! - `05-contexts.md` §5.9.1 defines the proposal record, the block proposal
//!   record, the vote record, the `GovernanceVote` message payload, and the
//!   checks on `action_bytes`.
//! - `07-trust-validation-and-capabilities.md` §7.3.1.1 defines the body, the
//!   reset-request record, the `signatures` field ("Signatures beside the
//!   block"), and the canonical-encoding rules a receiver applies.
//! - `09-security-model.md` §9.5 defines the composite signature a leaf key
//!   makes over the whole §9.5.1 preimage under `SCP-LEAF-SIGNATURE-V1`, and
//!   the 4,732-byte signature field whose SHA-256 a digest names.
//! - `09-security-model.md` §9.5.2 defines the `"SCP-PROPOSAL-V2:"` proposal
//!   ID and the `"SCP-GOVERNANCE-PROPOSAL-V1:"`, `"SCP-VOTE-V2:"` and
//!   `"SCP-RESET-REQUEST-V2:"` preimages, and the reset reason's two text
//!   forms.
//!
//! Every record is a `MessagePack` array whose items each carry the shortest
//! header that holds them. This module writes those headers itself and its
//! decoder refuses any other header, so each record has exactly one encoding.
//! The block encryption (SCP-328) treats an encoded body as opaque bytes, and
//! so does the `signatures` field's encryption (`scp_mls::governance_signatures`);
//! the engine intake (SCP-332) runs the checks that read context state.

use std::fmt;
use std::str::FromStr;

use scp_crypto::composite::{CompositeSignature, MAX_SIGNATURE_LEN, MIN_SIGNATURE_LEN};
use scp_crypto::signature_field::{SCP_SIGNATURE_BYTES, ScpSignature, SignatureFieldError};
use scp_did::{DID, Identifier, IdentifierError};
use scp_event_log::EventType;
use scp_event_log::leaf::{LeafError, ReceivedLeaf};
use scp_event_log::payload::{CheckpointPayload, decode_payload};
use sha2::{Digest, Sha256};

use super::child_params::{ChildParams, ChildParamsError};
use super::{
    DeadlockJustification, GovernanceAction, GovernanceModelConfig, GovernanceReconfigAction,
    ProposalId,
};
use crate::context::outlets::OutletRegistrationTerms;
use crate::context::outlets::interface::{OutboundPolicy, OutletInterface, PerCallerRateLimit};
use crate::context::outlets::registry::OutletCost;
use crate::context::params::{ContextParams, ProjectionOverride, ProjectionPolicy};
use crate::crypto::canonical::{
    CanonicalError, CanonicalField, canonical_hash, canonical_hash_bytes,
};
use crate::economy::types::EconomicPolicy;
use crate::jcs::{self, IJsonViolation, IntegerBound};
use crate::trust::consequence::{ConsequenceAction, ConsequenceRule, EnforcementSeverity};

// ---------------------------------------------------------------------------
// Limits and separators
// ---------------------------------------------------------------------------

/// The largest `action_bytes`, in bytes (`05-contexts.md` §5.9.1).
pub const MAX_GOVERNANCE_ACTION_BYTES: usize = 8_192;

/// The most vote records one body carries (`07-trust-validation-and-capabilities.md`
/// §7.3.1.1, "The approval cap").
pub const MAX_GOVERNANCE_APPROVALS: usize = 96;

/// The most orphan votes, votes whose proposal has not arrived, one party's
/// intake holds per context; the oldest drops first (`05-contexts.md`
/// §5.9.1, "Receive path").
pub const MAX_GOVERNANCE_ORPHAN_VOTES: usize = 256;

/// The most leaves one body carries (`07-trust-validation-and-capabilities.md`
/// §7.3.1.1, "Body" item 3).
pub const MAX_GOVERNANCE_LEAVES_PER_COMMIT: usize = 16;

/// The largest encoding of a body's leaves array, its array header included
/// (`07-trust-validation-and-capabilities.md` §7.3.1.1, "Body" item 3).
pub const MAX_GOVERNANCE_LEAF_BYTES: usize = 15_616;

/// The largest body: the 32,768-byte padded plaintext less its 4-byte
/// `body_len` header (`07-trust-validation-and-capabilities.md` §7.3.1.1,
/// "Padded plaintext").
pub const MAX_GOVERNANCE_BODY_BYTES: usize = 32_764;

/// The longest reset `reason`, in bytes (`09-security-model.md` §9.5.2
/// `ResetRequest` field 8).
pub const MAX_RESET_REASON_BYTES: usize = 256;

/// The largest `child_params` (`05-contexts.md` §5.9.1, "Proposal record").
///
/// It is `c_child` of 65,536 bytes, 16 operators with 64-byte roles, and the
/// fixed fields: 67,164 bytes. [`ChildParams::new`] cannot exceed it, because
/// it bounds `c_child`, the operator count and each role; the decoder
/// compares a record's item 7 with it before [`ChildParams::decode`] runs.
pub const MAX_CHILD_PARAMS_BYTES: usize = 67_164;

/// Domain separator of the proposal ID (`09-security-model.md` §9.5.2).
pub const PROPOSAL_ID_SEPARATOR: &str = "SCP-PROPOSAL-V2:";

/// Domain separator of the preimage a proposer's leaf key signs
/// (`09-security-model.md` §9.5.2 `GovernanceProposal`).
pub const GOVERNANCE_PROPOSAL_SEPARATOR: &str = "SCP-GOVERNANCE-PROPOSAL-V1:";

/// Domain separator of the preimage a voter's leaf key signs
/// (`09-security-model.md` §9.5.2 `SignedVote`).
pub const VOTE_SEPARATOR: &str = "SCP-VOTE-V2:";

/// Domain separator of the preimage a member's `#active` key signs to request
/// its own reset (`09-security-model.md` §9.5.2 `ResetRequest`).
pub const RESET_REQUEST_SEPARATOR: &str = "SCP-RESET-REQUEST-V2:";

/// The largest `signatures` field of a Commit's `side`
/// (`07-trust-validation-and-capabilities.md` §7.3.1.1, "Signatures beside
/// the block").
///
/// It is a 12-byte nonce, 96 vote records of at most 4,836 bytes behind
/// their 4-byte lengths, 8 signature fields of 4,732 bytes, both 4-byte
/// counts and the 16-byte tag. A receiver refuses a longer field before it
/// decrypts.
pub const MAX_SIGNATURES_FIELD_BYTES: usize = 502_532;

/// The largest vote record (`05-contexts.md` §5.9.1, "Vote record").
pub const MAX_VOTE_RECORD_BYTES: usize = 4_836;

const _: () = assert!(
    MAX_SIGNATURES_FIELD_BYTES
        == 12
            + 4
            + MAX_GOVERNANCE_APPROVALS * (4 + MAX_VOTE_RECORD_BYTES)
            + 4
            + 8 * SCP_SIGNATURE_BYTES
            + 16
);

/// The integer range of every number in a `GovernanceAction`
/// (`05-contexts.md` §5.9.1, "The I-JSON bound on `action_bytes`").
const ACTION_INTEGER_BOUND: IntegerBound = IntegerBound::Safe;

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// A `MessagePack` item kind the decoder reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Item {
    /// A UTF-8 string.
    String,
    /// A binary string.
    Binary,
    /// An array.
    Array,
    /// An unsigned integer.
    Integer,
}

impl fmt::Display for Item {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::String => "string",
            Self::Binary => "binary string",
            Self::Array => "array",
            Self::Integer => "unsigned integer",
        })
    }
}

/// A record this module encodes and decodes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Record {
    /// [`ProposalRecord`].
    Proposal,
    /// [`BlockProposalRecord`].
    BlockProposal,
    /// [`VoteRecord`].
    Vote,
    /// [`VoteMessage`].
    VoteMessage,
    /// [`ResetRequestRecord`].
    ResetRequest,
    /// [`GovernanceBody`].
    Body,
    /// [`CommitSignatures`], the plaintext of the `signatures` field.
    Signatures,
}

impl fmt::Display for Record {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Proposal => "proposal record",
            Self::BlockProposal => "block proposal record",
            Self::Vote => "vote record",
            Self::VoteMessage => "vote message",
            Self::ResetRequest => "reset-request record",
            Self::Body => "body",
            Self::Signatures => "signatures plaintext",
        })
    }
}

/// A record field whose bytes the decoder checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Field {
    /// A proposal record's `proposer_did`.
    ProposerDid,
    /// A vote record's `voter_did`.
    VoterDid,
    /// A reset-request record's `member_did`.
    MemberDid,
    /// A `leaf_key_hash`.
    LeafKeyHash,
    /// A `signature`.
    Signature,
    /// A reset-request record's `signature_digest`.
    SignatureDigest,
    /// A body's vote digest.
    VoteDigest,
    /// A vote message's `proposal_id`.
    ProposalId,
    /// A reset-request record's `key_package_hash`.
    KeyPackageHash,
    /// A reset-request record's `replaced_leaf_key_hash`.
    ReplacedLeafKeyHash,
    /// A reset-request record's `nonce`.
    Nonce,
    /// A reset-request record's `reason`.
    Reason,
}

impl fmt::Display for Field {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::ProposerDid => "proposer_did",
            Self::VoterDid => "voter_did",
            Self::MemberDid => "member_did",
            Self::LeafKeyHash => "leaf_key_hash",
            Self::Signature => "signature",
            Self::SignatureDigest => "signature_digest",
            Self::VoteDigest => "vote digest",
            Self::ProposalId => "proposal_id",
            Self::KeyPackageHash => "key_package_hash",
            Self::ReplacedLeafKeyHash => "replaced_leaf_key_hash",
            Self::Nonce => "nonce",
            Self::Reason => "reason",
        })
    }
}

/// Why bytes are not a governance record, or a value cannot be encoded as one.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum GovernanceWireError {
    /// The bytes end inside an item.
    #[error("the bytes end inside a {item}")]
    Truncated {
        /// The item being read.
        item: Item,
    },
    /// An item has another `MessagePack` type than the record's layout names.
    #[error("expected a {expected}, found MessagePack marker {marker:#04x}")]
    UnexpectedItem {
        /// The item the layout names.
        expected: Item,
        /// The marker byte found.
        marker: u8,
    },
    /// An item carries a longer header than its length or value needs.
    #[error("a {item} carries a longer MessagePack header than it needs")]
    NonMinimalHeader {
        /// The item whose header is too long.
        item: Item,
    },
    /// Bytes follow a complete record.
    #[error("{count} bytes follow the {record}")]
    TrailingBytes {
        /// The record that ended.
        record: Record,
        /// How many bytes follow it.
        count: usize,
    },
    /// A record's array holds another number of items than its layout. A
    /// proposal record holds six or seven items.
    #[error("a {record} holds {found} items")]
    ItemCount {
        /// The record.
        record: Record,
        /// The number of items the array holds.
        found: usize,
    },
    /// A fixed-length field holds another number of bytes.
    #[error("{field} holds {found} bytes, not {expected}")]
    FieldLength {
        /// The field.
        field: Field,
        /// The length the layout fixes.
        expected: usize,
        /// The length found.
        found: usize,
    },
    /// A string field is not UTF-8.
    #[error("{field} is not UTF-8")]
    NotUtf8 {
        /// The field.
        field: Field,
    },
    /// A record's identifier field is not an identifier in its 56-byte text
    /// form (`03-identity.md` §3.1).
    #[error("{field} is not an identifier in text form: {source}")]
    InvalidIdentifier {
        /// The field.
        field: Field,
        /// The rule the text breaks.
        source: IdentifierError,
    },
    /// A record's composite signature is longer than the 4,730 bytes a
    /// composite signature takes at most (`09-security-model.md` §9.5).
    #[error("the signature takes {size} bytes, above {max}")]
    SignatureTooLong {
        /// The signature's length.
        size: usize,
        /// [`MAX_SIGNATURE_LEN`].
        max: usize,
    },
    /// A record's composite signature is shorter than the 4,635 bytes a
    /// composite signature takes at least: the ML-DSA-87 part and the
    /// shortest strict DER (`09-security-model.md` §9.5).
    #[error("the signature takes {size} bytes, below {min}")]
    SignatureTooShort {
        /// The signature's length.
        size: usize,
        /// [`MIN_SIGNATURE_LEN`].
        min: usize,
    },
    /// The `signatures` plaintext holds another number of vote records than
    /// the body names vote digests.
    #[error("the signatures field holds {found} vote records, the body names {named}")]
    VoteRecordCount {
        /// The count the field states.
        found: usize,
        /// The number of vote digests the body names.
        named: usize,
    },
    /// The `signatures` plaintext holds another number of signature fields
    /// than the body names signature digests.
    #[error("the signatures field holds {found} signatures, the body names {named}")]
    SignatureCount {
        /// The count the field states.
        found: usize,
        /// The number of signature digests the body names.
        named: usize,
    },
    /// A vote record's SHA-256 is not the vote digest at its position.
    #[error("vote record {index} does not hash to the body's vote digest")]
    VoteDigestMismatch {
        /// The record's position in the field.
        index: usize,
    },
    /// A signature field's SHA-256 is not the signature digest at its
    /// position.
    #[error("signature {index} does not hash to the digest that names it")]
    SignatureDigestMismatch {
        /// The signature's position in the field.
        index: usize,
    },
    /// A vote record in the `signatures` plaintext is longer than
    /// [`MAX_VOTE_RECORD_BYTES`].
    #[error("a vote record of {size} bytes is above {max}")]
    VoteRecordTooLong {
        /// The record length the field states.
        size: usize,
        /// [`MAX_VOTE_RECORD_BYTES`].
        max: usize,
    },
    /// The `signatures` plaintext ends inside a count, a length, a record or
    /// a signature field.
    #[error("the signatures plaintext ends inside an item")]
    SignaturesTruncated,
    /// A 4,732-byte field of the `signatures` plaintext is not a signature
    /// field under §9.5's rules.
    #[error("a signature field is malformed: {0}")]
    SignatureField(SignatureFieldError),
    /// A leaf of the body is not a §9.5.2 leaf, so the digests it names
    /// cannot be read.
    #[error("a body leaf does not decode: {0}")]
    Leaf(LeafError),
    /// A `Checkpoint` leaf's payload is not a `CheckpointPayload`.
    #[error("a Checkpoint leaf's payload is not a CheckpointPayload")]
    CheckpointPayloadUndecodable,
    /// A vote choice other than `0` Approve, `1` Reject or `2` Withdraw.
    #[error("vote choice {value} is not 0, 1 or 2")]
    VoteChoice {
        /// The integer found.
        value: u64,
    },
    /// A body holds more vote digests than [`MAX_GOVERNANCE_APPROVALS`].
    #[error("{count} votes exceed MAX_GOVERNANCE_APPROVALS ({max})")]
    TooManyVotes {
        /// The number of votes.
        count: usize,
        /// [`MAX_GOVERNANCE_APPROVALS`].
        max: usize,
    },
    /// A body holds more leaves than [`MAX_GOVERNANCE_LEAVES_PER_COMMIT`].
    #[error("{count} leaves exceed MAX_GOVERNANCE_LEAVES_PER_COMMIT ({max})")]
    TooManyLeaves {
        /// The number of leaves.
        count: usize,
        /// [`MAX_GOVERNANCE_LEAVES_PER_COMMIT`].
        max: usize,
    },
    /// A body's leaves array encodes in more than
    /// [`MAX_GOVERNANCE_LEAF_BYTES`] bytes.
    #[error("the leaves array takes {size} bytes, above MAX_GOVERNANCE_LEAF_BYTES ({max})")]
    LeavesTooLarge {
        /// The encoded size of the leaves array.
        size: usize,
        /// [`MAX_GOVERNANCE_LEAF_BYTES`].
        max: usize,
    },
    /// `action_bytes` longer than [`MAX_GOVERNANCE_ACTION_BYTES`].
    #[error("action_bytes take {size} bytes, above MAX_GOVERNANCE_ACTION_BYTES ({max})")]
    ActionTooLarge {
        /// The length of `action_bytes`.
        size: usize,
        /// [`MAX_GOVERNANCE_ACTION_BYTES`].
        max: usize,
    },
    /// `child_params` longer than [`MAX_CHILD_PARAMS_BYTES`].
    #[error("child_params take {size} bytes, above MAX_CHILD_PARAMS_BYTES ({max})")]
    ChildParamsTooLarge {
        /// The length of `child_params`.
        size: usize,
        /// [`MAX_CHILD_PARAMS_BYTES`].
        max: usize,
    },
    /// A proposal record carries `child_params` for an action other than
    /// `CreateChildContext`, or carries none for a `CreateChildContext`
    /// (`05-contexts.md` §5.9.1, "Proposal record").
    #[error(
        "child_params are present exactly for a CreateChildContext action; this action is {}a CreateChildContext",
        if *create_child_context { "" } else { "not " }
    )]
    ChildParamsMismatch {
        /// Whether the record's action is a `CreateChildContext`.
        create_child_context: bool,
    },
    /// A `CreateChildContext` record's `child_params` fail `05-contexts.md`
    /// §5.9.1 check 3.
    #[error("child_params: {0}")]
    ChildParams(ChildParamsError),
    /// SHA-256("SCP-CHILD-MATCH-V1:" ‖ `child_params`) is not the action's
    /// `match_hash` (`05-contexts.md` §5.9.1 check 3).
    #[error("child_params do not hash to the action's match_hash")]
    MatchHashMismatch,
    /// A reset `reason` longer than [`MAX_RESET_REASON_BYTES`].
    #[error("reason takes {size} bytes, above {max}")]
    ResetReasonTooLong {
        /// The length of the reason.
        size: usize,
        /// [`MAX_RESET_REASON_BYTES`].
        max: usize,
    },
    /// A reset `reason` of at most [`MAX_RESET_REASON_BYTES`] that is not one
    /// of the two text forms of `09-security-model.md` §9.5.2.
    #[error("reason is not a reset reason's text form: {0}")]
    InvalidReason(ResetReasonError),
    /// A body with a nil proposal carries vote digests.
    #[error("a body with a nil proposal carries votes")]
    VotesWithoutProposal,
    /// A Commit carries a vote record whose choice is not `Approve`
    /// (`07-trust-validation-and-capabilities.md` §7.3.1.1, step 1.4).
    #[error("a Commit carries a {choice:?} vote; every carried vote approves")]
    VoteNotApprove {
        /// The choice found.
        choice: VoteChoice,
    },
    /// A body with a proposal carries reset-request records.
    #[error("a body with a proposal carries reset requests")]
    ResetRequestsWithProposal,
    /// A body with a nil proposal, no votes, no leaves and no reset requests:
    /// the Commit carries an empty block instead
    /// (`07-trust-validation-and-capabilities.md` §7.3.1.1, "Body").
    #[error("an empty body is not sent; the Commit carries an empty block")]
    EmptyBody,
    /// A body longer than [`MAX_GOVERNANCE_BODY_BYTES`].
    #[error("the body takes {size} bytes, above the {max}-byte body limit")]
    BodyTooLarge {
        /// The encoded size of the body.
        size: usize,
        /// [`MAX_GOVERNANCE_BODY_BYTES`].
        max: usize,
    },
    /// `action_bytes` do not decode as one `GovernanceAction`. The error keeps
    /// only where the decoder stopped, never text from the bytes.
    #[error("action_bytes do not decode as a GovernanceAction (line {line}, column {column})")]
    ActionUndecodable {
        /// The 1-based line where decoding stopped.
        line: usize,
        /// The 1-based column where decoding stopped.
        column: usize,
    },
    /// A `GovernanceAction` cannot be serialized to JSON.
    #[error("the action does not serialize: {0}")]
    ActionUnserializable(String),
    /// A `GovernanceAction` holds a number outside −(2^53 − 1) to 2^53 − 1
    /// (`05-contexts.md` §5.9.1, "The I-JSON bound on `action_bytes`").
    #[error("the action holds a number outside the I-JSON range: {0}")]
    ActionNotIJson(IJsonViolation),
    /// `action_bytes` decode to an action whose RFC 8785 bytes differ from
    /// them.
    #[error("action_bytes are not the RFC 8785 form of the action they decode to")]
    ActionNotCanonical,
    /// The RFC 8785 bytes of the action to encode decode to another action,
    /// or to none: JSON writes a non-finite float as `null`, so a NaN or an
    /// infinity does not survive its own bytes.
    #[error("the action's RFC 8785 bytes do not decode to the same action")]
    ActionChangedByEncoding,
    /// The operating system's CSPRNG gave no bytes for a reset request's
    /// nonce.
    #[error("no random bytes are available for the reset request nonce")]
    NonceUnavailable,
    /// An identifier field of a `GovernanceAction` is not an identifier in its
    /// 56-byte text form (`05-contexts.md` §5.9.1 check 3).
    #[error("the action's {member} is not an identifier in text form: {source}")]
    InvalidActionIdentifier {
        /// The JSON member of the action that holds the string.
        member: &'static str,
        /// The rule the text breaks.
        source: IdentifierError,
    },
    /// A preimage field is longer than its 4-byte length prefix can state.
    #[error(transparent)]
    Canonical(#[from] CanonicalError),
}

// ---------------------------------------------------------------------------
// Leaf key hash and vote choice
// ---------------------------------------------------------------------------

/// The `leaf_key_hash` of a proposal or vote: SHA-256 of the 2,689-byte
/// composite `signature_key` of the signer's MLS leaf (`05-contexts.md`
/// §5.9.1).
///
/// It names an MLS leaf key. It is not a `signing_key_id`, which names an
/// identity-key role such as `#active`.
#[must_use]
pub fn leaf_key_hash(
    signature_key: &[u8; crate::context::tree_key::LEAF_SIGNATURE_KEY_LEN],
) -> [u8; 32] {
    Sha256::digest(signature_key).into()
}

/// A vote record's choice (`05-contexts.md` §5.9.1, vote record item 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize)]
pub enum VoteChoice {
    /// `0`: approve the proposal.
    Approve,
    /// `1`: reject the proposal.
    Reject,
    /// `2`: withdraw an earlier approval.
    Withdraw,
}

impl VoteChoice {
    /// The choice's integer on the wire and its byte in the `"SCP-VOTE-V2:"`
    /// preimage.
    #[must_use]
    pub const fn as_byte(self) -> u8 {
        match self {
            Self::Approve => 0,
            Self::Reject => 1,
            Self::Withdraw => 2,
        }
    }
}

impl fmt::Display for VoteChoice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Approve => "Approve",
            Self::Reject => "Reject",
            Self::Withdraw => "Withdraw",
        })
    }
}

impl TryFrom<u64> for VoteChoice {
    type Error = GovernanceWireError;

    fn try_from(value: u64) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Approve),
            1 => Ok(Self::Reject),
            2 => Ok(Self::Withdraw),
            _ => Err(GovernanceWireError::VoteChoice { value }),
        }
    }
}

// ---------------------------------------------------------------------------
// Preimages (09-security-model.md §9.5.2)
// ---------------------------------------------------------------------------

/// The fields a proposer signs (`09-security-model.md` §9.5.2), from which
/// both proposal hashes follow.
///
/// [`proposal_id`](Self::proposal_id) is the `"SCP-PROPOSAL-V2:"` proposal ID
/// over the context, the proposer, the action, `anchor_seq` and
/// `expires_epoch` (`GovernanceProposal ID`).
/// [`signed_preimage`](Self::signed_preimage) is the
/// `"SCP-GOVERNANCE-PROPOSAL-V1:"` preimage the proposer's MLS leaf key signs
/// whole, over the context, that proposal ID and `leaf_key_hash`
/// (`GovernanceProposal`), and [`digest`](Self::digest) is its SHA-256, the
/// structure's name.
/// A caller never passes a proposal ID, so no caller can pass one that does
/// not follow from the other fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProposalPreimage<'a> {
    /// The context the proposal is for. A receiver supplies it from its own
    /// state.
    pub context_id: &'a str,
    /// The proposer.
    pub proposer_did: &'a Identifier,
    /// The action, as the bytes [`encode_action`] or [`decode_action`]
    /// produced.
    pub action: &'a ActionBytes,
    /// The commit-ordered leaf count the proposer held.
    pub anchor_seq: u64,
    /// The last `governance_epoch` whose Commit may execute the proposal.
    pub expires_epoch: u64,
    /// SHA-256 of the proposer's leaf `signature_key` ([`leaf_key_hash`]).
    pub leaf_key_hash: &'a [u8; 32],
}

impl ProposalPreimage<'_> {
    /// The `"SCP-PROPOSAL-V2:"` proposal ID.
    ///
    /// # Errors
    ///
    /// [`GovernanceWireError::Canonical`] when `context_id` exceeds the 4-byte
    /// length prefix.
    pub fn proposal_id(&self) -> Result<ProposalId, GovernanceWireError> {
        let proposer = self.proposer_did.to_string();
        Ok(canonical_hash(
            PROPOSAL_ID_SEPARATOR,
            &[
                CanonicalField::VarBytes(self.context_id.as_bytes()),
                CanonicalField::VarBytes(proposer.as_bytes()),
                CanonicalField::VarBytes(self.action.as_bytes()),
                CanonicalField::U64(self.anchor_seq),
                CanonicalField::U64(self.expires_epoch),
            ],
        )?)
    }

    /// The `"SCP-GOVERNANCE-PROPOSAL-V1:"` preimage the proposer's MLS leaf
    /// key signs whole (`09-security-model.md` §9.5).
    ///
    /// # Errors
    ///
    /// [`GovernanceWireError::Canonical`] when `context_id` exceeds the 4-byte
    /// length prefix.
    pub fn signed_preimage(&self) -> Result<LeafPreimage, GovernanceWireError> {
        let proposal_id = self.proposal_id()?;
        Ok(LeafPreimage(canonical_hash_bytes(
            GOVERNANCE_PROPOSAL_SEPARATOR.as_bytes(),
            &[
                CanonicalField::VarBytes(self.context_id.as_bytes()),
                CanonicalField::Fixed32(&proposal_id),
                CanonicalField::Fixed32(self.leaf_key_hash),
            ],
        )?))
    }

    /// SHA-256 of [`Self::signed_preimage`]: the `"SCP-GOVERNANCE-PROPOSAL-V1:"`
    /// canonical hash, which names the structure and which no key signs.
    ///
    /// # Errors
    ///
    /// As [`Self::signed_preimage`].
    pub fn digest(&self) -> Result<[u8; 32], GovernanceWireError> {
        self.signed_preimage().map(|preimage| preimage.sha256())
    }
}

/// The six fields of the `"SCP-VOTE-V2:"` preimage, in its order
/// (`09-security-model.md` §9.5.2 `SignedVote`).
///
/// A verifier takes `proposal_id` from the proposal it holds, never from the
/// vote (§9.5.2 `SignedVote` note).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VotePreimage<'a> {
    /// The context the vote is for. A receiver supplies it from its own
    /// state.
    pub context_id: &'a str,
    /// The proposal the vote is for.
    pub proposal_id: &'a ProposalId,
    /// The choice.
    pub vote: VoteChoice,
    /// The voter.
    pub voter_did: &'a Identifier,
    /// SHA-256 of the voter's leaf `signature_key` ([`leaf_key_hash`]).
    pub leaf_key_hash: &'a [u8; 32],
    /// The last `governance_epoch` whose Commit may carry the vote.
    pub expires_epoch: u64,
}

impl VotePreimage<'_> {
    /// The `"SCP-VOTE-V2:"` preimage the voter's MLS leaf key signs whole
    /// (`09-security-model.md` §9.5).
    ///
    /// # Errors
    ///
    /// [`GovernanceWireError::Canonical`] when `context_id` exceeds the 4-byte
    /// length prefix.
    pub fn signed_preimage(&self) -> Result<LeafPreimage, GovernanceWireError> {
        let voter = self.voter_did.to_string();
        Ok(LeafPreimage(canonical_hash_bytes(
            VOTE_SEPARATOR.as_bytes(),
            &[
                CanonicalField::VarBytes(self.context_id.as_bytes()),
                CanonicalField::Fixed32(self.proposal_id),
                CanonicalField::U8(self.vote.as_byte()),
                CanonicalField::VarBytes(voter.as_bytes()),
                CanonicalField::Fixed32(self.leaf_key_hash),
                CanonicalField::U64(self.expires_epoch),
            ],
        )?))
    }

    /// SHA-256 of [`Self::signed_preimage`]: the `"SCP-VOTE-V2:"` canonical
    /// hash, which names the structure and which no key signs.
    ///
    /// # Errors
    ///
    /// As [`Self::signed_preimage`].
    pub fn digest(&self) -> Result<[u8; 32], GovernanceWireError> {
        self.signed_preimage().map(|preimage| preimage.sha256())
    }
}

/// The whole §9.5.1 preimage a member's MLS leaf key signs for a proposal or
/// a vote (`05-contexts.md` §5.9.1; `09-security-model.md` §9.5).
///
/// The composite signature signs these bytes under `SCP-LEAF-SIGNATURE-V1`,
/// never their SHA-256. Only [`ProposalPreimage::signed_preimage`] and
/// [`VotePreimage::signed_preimage`] build one, so a leaf signer that takes a
/// `LeafPreimage` signs no bytes a caller chose:
///
/// ```compile_fail,E0423
/// use scp_protocol::context::governance::wire::LeafPreimage;
/// let _ = LeafPreimage(vec![0; 32]);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeafPreimage(Vec<u8>);

impl LeafPreimage {
    /// The preimage's bytes, which the composite signature signs.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// The preimage's SHA-256, the structure's canonical hash.
    #[must_use]
    pub fn sha256(&self) -> [u8; 32] {
        Sha256::digest(&self.0).into()
    }
}

/// A leaf key's composite signature as a proposal or vote record carries it:
/// [`MIN_SIGNATURE_LEN`] (4,635) to [`MAX_SIGNATURE_LEN`] (4,730) bytes
/// (`05-contexts.md` §5.9.1; `09-security-model.md` §9.5).
///
/// A value holds a length in that range, so every record encodes; it is not known
/// to verify until `in_group` verifies it under the signer's leaf key.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct LeafSignature(Vec<u8>);

impl LeafSignature {
    /// Wraps `bytes`.
    ///
    /// # Errors
    ///
    /// [`GovernanceWireError::SignatureTooLong`] above [`MAX_SIGNATURE_LEN`],
    /// and [`GovernanceWireError::SignatureTooShort`] below
    /// [`MIN_SIGNATURE_LEN`].
    pub fn new(bytes: Vec<u8>) -> Result<Self, GovernanceWireError> {
        check_signature_len(bytes.len())?;
        Ok(Self(bytes))
    }

    /// The signature's bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl TryFrom<CompositeSignature> for LeafSignature {
    type Error = GovernanceWireError;

    /// # Errors
    ///
    /// [`GovernanceWireError::SignatureTooLong`], which no signer's output
    /// reaches.
    fn try_from(signature: CompositeSignature) -> Result<Self, Self::Error> {
        Self::new(signature.into_bytes())
    }
}

const fn check_signature_len(size: usize) -> Result<(), GovernanceWireError> {
    if size < MIN_SIGNATURE_LEN {
        return Err(GovernanceWireError::SignatureTooShort {
            size,
            min: MIN_SIGNATURE_LEN,
        });
    }
    if size > MAX_SIGNATURE_LEN {
        return Err(GovernanceWireError::SignatureTooLong {
            size,
            max: MAX_SIGNATURE_LEN,
        });
    }
    Ok(())
}

/// The ten fields of the `"SCP-RESET-REQUEST-V2:"` preimage, in its order
/// (`09-security-model.md` §9.5.2 `ResetRequest`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResetRequestPreimage<'a> {
    /// The context the member asks to be reset in. A receiver supplies it from
    /// its own state.
    pub context_id: &'a str,
    /// The requesting member.
    pub member_did: &'a Identifier,
    /// The last MLS epoch the member holds state for.
    pub last_known_epoch: u64,
    /// Greater than every counter the member signed before in this
    /// membership.
    pub reset_counter: u64,
    /// The member's join point (`07-trust-validation-and-capabilities.md`
    /// §7.3.1.1).
    pub member_since: u64,
    /// SHA-256 of the TLS-serialized MLS `KeyPackage` the reset re-adds.
    pub key_package_hash: &'a [u8; 32],
    /// SHA-256 of the removed leaf's `signature_key`, or `SHA-256(0x00)`.
    pub replaced_leaf_key_hash: &'a [u8; 32],
    /// The reason, signed as its text form. Every text form is at most 75
    /// bytes, so no reason reaches [`MAX_RESET_REASON_BYTES`].
    pub reason: ResetReason,
    /// 16 random bytes from the CSPRNG.
    pub nonce: &'a [u8; 16],
    /// Unix seconds.
    pub timestamp: u64,
}

impl ResetRequestPreimage<'_> {
    /// The `"SCP-RESET-REQUEST-V2:"` preimage the member's `#active` key
    /// signs whole (`09-security-model.md` §9.5).
    ///
    /// # Errors
    ///
    /// [`GovernanceWireError::Canonical`] when `context_id` exceeds the 4-byte
    /// length prefix.
    pub fn signed_preimage(&self) -> Result<ActivePreimage, GovernanceWireError> {
        let member = self.member_did.to_string();
        let reason = self.reason.to_string();
        Ok(ActivePreimage(canonical_hash_bytes(
            RESET_REQUEST_SEPARATOR.as_bytes(),
            &[
                CanonicalField::VarBytes(self.context_id.as_bytes()),
                CanonicalField::VarBytes(member.as_bytes()),
                CanonicalField::U64(self.last_known_epoch),
                CanonicalField::U64(self.reset_counter),
                CanonicalField::U64(self.member_since),
                CanonicalField::Fixed32(self.key_package_hash),
                CanonicalField::Fixed32(self.replaced_leaf_key_hash),
                CanonicalField::VarBytes(reason.as_bytes()),
                CanonicalField::RawBytes(self.nonce),
                CanonicalField::U64(self.timestamp),
            ],
        )?))
    }

    /// SHA-256 of [`Self::signed_preimage`]: the `"SCP-RESET-REQUEST-V2:"`
    /// canonical hash, which names the request and which no key signs.
    ///
    /// # Errors
    ///
    /// As [`Self::signed_preimage`].
    pub fn digest(&self) -> Result<[u8; 32], GovernanceWireError> {
        self.signed_preimage().map(|preimage| preimage.sha256())
    }
}

/// The whole §9.5.2 preimage a member's `#active` key signs for a reset
/// request (`09-security-model.md` §9.5).
///
/// The composite signature signs these bytes under `SCP-ACTIVE-SIGNATURE-V1`,
/// never their SHA-256. Only [`ResetRequestPreimage::signed_preimage`] builds
/// one, so a signer that takes an `ActivePreimage` signs no bytes a caller
/// chose:
///
/// ```compile_fail,E0423
/// use scp_protocol::context::governance::wire::ActivePreimage;
/// let _ = ActivePreimage(vec![0; 32]);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActivePreimage(Vec<u8>);

impl ActivePreimage {
    /// The preimage's bytes, which the composite signature signs.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// The preimage's SHA-256, the request's canonical hash.
    #[must_use]
    pub fn sha256(&self) -> [u8; 32] {
        Sha256::digest(&self.0).into()
    }
}

// ---------------------------------------------------------------------------
// GovernanceAction bytes (05-contexts.md §5.9.1 check 3)
// ---------------------------------------------------------------------------

/// The RFC 8785 `action_bytes` of one `GovernanceAction` that passed the
/// checks of `05-contexts.md` §5.9.1 check 3.
///
/// Only [`encode_action`] and [`decode_action`] produce one, so a proposal
/// record and every V2 preimage that takes an `ActionBytes` hold bytes in
/// which every identifier field is a 56-byte text-form identifier, every
/// number lies in −(2^53 − 1) to 2^53 − 1, the length is at most
/// [`MAX_GOVERNANCE_ACTION_BYTES`], and the bytes are the one RFC 8785 form of
/// the action they decode to.
#[derive(Debug, Clone)]
pub struct ActionBytes {
    bytes: Vec<u8>,
    action: GovernanceAction,
}

impl ActionBytes {
    /// The RFC 8785 bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The action the bytes encode.
    #[must_use]
    pub const fn action(&self) -> &GovernanceAction {
        &self.action
    }

    /// The action the bytes encode, by value.
    #[must_use]
    pub fn into_action(self) -> GovernanceAction {
        self.action
    }

    /// Whether the action is a `CreateChildContext`, the one action whose
    /// proposal record carries `child_params`.
    #[must_use]
    pub const fn is_create_child_context(&self) -> bool {
        matches!(self.action, GovernanceAction::CreateChildContext { .. })
    }
}

/// Two `ActionBytes` are equal when their bytes are: each holds the action
/// its bytes decode to, so equal bytes hold equal actions.
/// `GovernanceAction` has no `Eq` of its own, because some actions hold a
/// float.
impl PartialEq for ActionBytes {
    fn eq(&self, other: &Self) -> bool {
        self.bytes == other.bytes
    }
}

impl Eq for ActionBytes {}

/// The [`ActionBytes`] of `action`, after the checks of `05-contexts.md`
/// §5.9.1 check 3.
///
/// # Errors
///
/// [`GovernanceWireError::InvalidActionIdentifier`],
/// [`GovernanceWireError::ActionNotIJson`],
/// [`GovernanceWireError::ActionTooLarge`],
/// [`GovernanceWireError::ActionUnserializable`], or
/// [`GovernanceWireError::ActionChangedByEncoding`] when the bytes do not
/// decode to `action`.
///
/// The returned value holds the action every receiver decodes from the
/// bytes, so equal bytes hold equal actions. A `-0.0` encodes as `0` and
/// compares equal, so the returned action holds `0.0`.
pub fn encode_action(action: &GovernanceAction) -> Result<ActionBytes, GovernanceWireError> {
    let bytes = canonical_action_bytes(action)?;
    let decoded =
        decode_action(&bytes).map_err(|_| GovernanceWireError::ActionChangedByEncoding)?;
    if decoded.action != *action {
        return Err(GovernanceWireError::ActionChangedByEncoding);
    }
    Ok(decoded)
}

/// Decodes `action_bytes` as one `GovernanceAction` and accepts them only when
/// they are exactly the bytes [`encode_action`] writes for that action
/// (`05-contexts.md` §5.9.1 check 3).
///
/// # Errors
///
/// [`GovernanceWireError::ActionTooLarge`],
/// [`GovernanceWireError::ActionUndecodable`],
/// [`GovernanceWireError::ActionNotCanonical`], or an error of
/// [`encode_action`].
pub fn decode_action(action_bytes: &[u8]) -> Result<ActionBytes, GovernanceWireError> {
    check_action_len(action_bytes.len())?;
    let action: GovernanceAction = serde_json::from_slice(action_bytes).map_err(|e| {
        GovernanceWireError::ActionUndecodable {
            line: e.line(),
            column: e.column(),
        }
    })?;
    if canonical_action_bytes(&action)? != action_bytes {
        return Err(GovernanceWireError::ActionNotCanonical);
    }
    Ok(ActionBytes {
        bytes: action_bytes.to_vec(),
        action,
    })
}

/// The checks of §5.9.1 check 3 on `action`, and its RFC 8785 bytes.
fn canonical_action_bytes(action: &GovernanceAction) -> Result<Vec<u8>, GovernanceWireError> {
    check_action_identifiers(action)?;
    let value = serde_json::to_value(action)
        .map_err(|e| GovernanceWireError::ActionUnserializable(e.to_string()))?;
    jcs::require_i_json(&value, ACTION_INTEGER_BOUND)
        .map_err(GovernanceWireError::ActionNotIJson)?;
    let bytes = jcs::to_vec(&value, ACTION_INTEGER_BOUND)
        .map_err(GovernanceWireError::ActionUnserializable)?;
    check_action_len(bytes.len())?;
    Ok(bytes)
}

/// Fails unless every identifier field of `action` holds an identifier in its
/// 56-byte text form.
///
/// `05-contexts.md` §5.9.1 check 3 and "The identifier form in
/// `action_bytes`" say "Every identifier a `GovernanceAction` holds".
///
/// The fields are every `DID`-typed field the action holds, nested ones
/// included: the subject (`did`, `new_admin`, `spender`); an outlet
/// registration's `operator_did` and its cost's `payee`; an economic policy's
/// `payee`; an outlet interface's `allowed_callers` and the keys of its
/// per-caller rate limit's `callers`; a deadlock recovery's removed signer,
/// `unavailable_dids` and `missed_windows`; and in a `ContextParams` its
/// governance `signers` or `eligible_voters`, its projection overrides, its
/// outlets, its economic policy and its consequence rules. Each struct the
/// walk enters is destructured with every field named and no `..` rest, so a
/// field added to one of them does not compile until it is given a row or a
/// `_`.
///
/// Not covered: the `trusted_verifiers` of a `CapabilityRequirement`, which
/// a `ContextParams`'s `capability_requirements` holds. They are
/// `CanonicalIdentifier`s, whose parser (`trust/identifier.rs`) accepts only
/// `did:dht:`, so a requirement that names a verifier carries an identifier
/// outside the 56-byte form check 3 requires. Story SCP-315 moves that type to the `03-identity.md` §3.1 form;
/// until then the walk does not read them.
///
/// # Errors
///
/// [`GovernanceWireError::InvalidActionIdentifier`] naming the first field
/// that fails.
fn check_action_identifiers(action: &GovernanceAction) -> Result<(), GovernanceWireError> {
    let mut found = Vec::new();
    action_identifiers(action, &mut found);
    for (member, did) in found {
        Identifier::from_str(did.as_ref())
            .map_err(|source| GovernanceWireError::InvalidActionIdentifier { member, source })?;
    }
    Ok(())
}

/// A `DID`-typed field found in an action, with its JSON member name.
type Found<'a> = Vec<(&'static str, &'a DID)>;

/// Every identifier field of `action`. The match lists every variant with
/// every field and no wildcard arm or `..` rest, so a new variant or field
/// does not compile until it is given a row or a `_`.
fn action_identifiers<'a>(action: &'a GovernanceAction, out: &mut Found<'a>) {
    use GovernanceAction as A;
    match action {
        A::AddMember { did, role: _ }
        | A::RemoveMember { did, reason: _ }
        | A::ChangeRole { did, new_role: _ }
        | A::SuspendCapability {
            did,
            capabilities: _,
        }
        | A::SuspendAccess { did }
        | A::RevokeAccess { did, access: _ }
        | A::RestoreAccess {
            did,
            capabilities: _,
        }
        | A::AddSigner { did }
        | A::RemoveSigner { did }
        | A::ResetMember { did, reason: _ } => out.push(("did", did)),
        A::TransferAdmin { new_admin } => out.push(("new_admin", new_admin)),
        A::ApproveSpend {
            spender,
            amount: _,
            purpose: _,
        } => out.push(("spender", spender)),
        A::RegisterOutlet { registration } => registration_identifiers(registration, out),
        A::SetEconomicPolicy { policy } => economic_policy_identifiers(policy, out),
        A::EstablishOutletInterface { interface } => interface_identifiers(interface, out),
        A::ProposeContextMigration {
            new_context_params,
            reason: _,
            grace_period_secs: _,
            auto_invite: _,
        } => params_identifiers(new_context_params, out),
        A::ReconfigureGovernance {
            changes,
            justification:
                DeadlockJustification {
                    unavailable_dids,
                    missed_windows,
                    detected_at: _,
                },
        } => {
            for change in changes {
                match change {
                    GovernanceReconfigAction::RemoveInactiveSigner { did } => {
                        out.push(("did", did));
                    }
                    GovernanceReconfigAction::ReduceThreshold { new_threshold: _ } => {}
                }
            }
            out.extend(unavailable_dids.iter().map(|did| ("unavailable_dids", did)));
            out.extend(
                missed_windows
                    .iter()
                    .map(|(did, _)| ("missed_windows", did)),
            );
        }
        A::RemoveOutlet { outlet_id: _ }
        | A::CreateChildContext { match_hash: _ }
        | A::ModifyCeiling { new_ceiling: _ }
        | A::CloseContext { reason: _ }
        | A::ExtendTtl { additional_secs: _ }
        | A::ModifyPruningPolicy { new_policy: _ }
        | A::ModifyThreshold { new_threshold: _ }
        | A::ResolveConflict {
            proposal_a: _,
            proposal_b: _,
            resolution: _,
        }
        | A::PromoteContext
        | A::RotateContentKeys { reason: _ }
        | A::LockEconomicPolicy
        | A::CancelContextMigration
        | A::ModifyHardRateLimit { new_config: _ }
        | A::ModifyPseudonymRotationPolicy { new_policy: _ } => {}
    }
}

/// The identifier fields of an outlet registration: its `operator_did` and
/// its cost's `payee`.
fn registration_identifiers<'a>(registration: &'a OutletRegistrationTerms, out: &mut Found<'a>) {
    let OutletRegistrationTerms {
        outlet_id: _,
        kind: _,
        reads_context: _,
        declared_capabilities: _,
        name: _,
        description: _,
        schema: _,
        implementation_hash: _,
        test_vectors: _,
        operator_did,
        cost,
        message_catalog: _,
        registered_at: _,
    } = registration;
    out.push(("operator_did", operator_did));
    if let Some(OutletCost {
        amount: _,
        currency: _,
        payee,
        cost_formula: _,
    }) = cost
    {
        out.push(("payee", payee));
    }
}

/// The identifier field of an economic policy: its `payee`.
fn economic_policy_identifiers<'a>(policy: &'a EconomicPolicy, out: &mut Found<'a>) {
    let EconomicPolicy {
        locked: _,
        cost_schedule: _,
        payment_adapters: _,
        pricing_formula: _,
        payee,
    } = policy;
    out.push(("payee", payee));
}

/// The identifier fields of an outlet interface: its outbound policy's
/// `allowed_callers` and the keys of its per-caller rate limit's `callers`.
fn interface_identifiers<'a>(interface: &'a OutletInterface, out: &mut Found<'a>) {
    let OutletInterface {
        source_context: _,
        target_context: _,
        outlet_id: _,
        rate_limit: _,
        inbound_rate_limit: _,
        per_caller_rate_limit,
        approved_by_source: _,
        approved_by_target: _,
        outbound_policy,
        inbound_policy: _,
    } = interface;
    if let Some(OutboundPolicy {
        allowed_callers,
        max_calls_per_minute: _,
        max_payload_bytes: _,
        require_provenance: _,
    }) = outbound_policy
    {
        out.extend(allowed_callers.iter().map(|did| ("allowed_callers", did)));
    }
    if let Some(PerCallerRateLimit {
        max_calls_per_caller: _,
        window: _,
        burst_allowance: _,
        burst_window: _,
        callers,
    }) = per_caller_rate_limit
    {
        out.extend(callers.keys().map(|did| ("callers", did)));
    }
}

/// Every identifier field of a `ContextParams` an action carries.
fn params_identifiers<'a>(params: &'a ContextParams, out: &mut Found<'a>) {
    let ContextParams {
        mode: _,
        ceiling: _,
        ceiling_policy: _,
        promotion_policy: _,
        roles: _,
        outlets,
        ttl: _,
        memory_scope: _,
        governance,
        template_id: _,
        economic_policy,
        metadata_visibility: _,
        projection_policy,
        max_chain_depth: _,
        max_nesting_depth: _,
        session_cap: _,
        counterparty_policy: _,
        participation_requirements: _,
        // Stub — see SCP-315
        // The walk does not read a requirement's `trusted_verifiers` until
        // `CanonicalIdentifier` takes the `03-identity.md` §3.1 form.
        capability_requirements: _,
        min_protocol_version: _,
        consequence_rules,
        allow_automatic_access_revocation: _,
        stream_window_default: _,
        stream_credit_stall_secs: _,
        stream_cancel_ack_secs: _,
        stream_ucan_recheck_secs: _,
        max_concurrent_inbound_streams_per_invoker: _,
        max_concurrent_inbound_streams_per_origin_invoker: _,
        max_concurrent_inbound_streams_per_outlet: _,
        pseudonym_rotation: _,
        // `operator_not_in` holds `scp_did::Identifier` values, which
        // parse in the §3.1 form already.
        outlet_registration_policy: _,
        // A node URL names a node, never an identity.
        node_list: _,
        extensions: _,
        stream_seal_idle_secs: _,
        stream_max_duration_secs: _,
        epoch_retention: _,
        context_metadata_key: _,
        predecessor_root: _,
        parents: _,
    } = params;
    match governance {
        GovernanceModelConfig::SingleAdmin { admin_did } => out.push(("admin_did", admin_did)),
        GovernanceModelConfig::Threshold {
            signers,
            threshold: _,
            voting_window_secs: _,
        } => out.extend(signers.iter().map(|did| ("signers", did))),
        GovernanceModelConfig::Majority { .. } | GovernanceModelConfig::Unanimity { .. } => {}
    }
    if let Some(ProjectionPolicy {
        default_rule: _,
        overrides,
    }) = projection_policy
    {
        for ProjectionOverride { did, rule: _ } in overrides {
            out.push(("did", did));
        }
    }
    for header in outlets {
        out.push(("operator_did", header.operator_did()));
        if let Some(cost) = header.cost() {
            out.push(("payee", &cost.payee));
        }
    }
    if let Some(policy) = economic_policy {
        economic_policy_identifiers(policy, out);
    }
    for ConsequenceRule {
        trigger: _,
        action,
        threshold: _,
        window: _,
    } in consequence_rules
    {
        match action {
            ConsequenceAction::Enforcement(
                EnforcementSeverity::RevokeAccess { did, access: _ }
                | EnforcementSeverity::RemoveMember { did, reason: _ },
            ) => out.push(("did", did)),
            ConsequenceAction::Enforcement(
                EnforcementSeverity::SuspendCapability { capabilities: _ }
                | EnforcementSeverity::SuspendAccess,
            )
            | ConsequenceAction::AssignRole { to_role: _ } => {}
        }
    }
}

const fn check_action_len(size: usize) -> Result<(), GovernanceWireError> {
    if size > MAX_GOVERNANCE_ACTION_BYTES {
        return Err(GovernanceWireError::ActionTooLarge {
            size,
            max: MAX_GOVERNANCE_ACTION_BYTES,
        });
    }
    Ok(())
}

const fn check_reason_len(size: usize) -> Result<(), GovernanceWireError> {
    if size > MAX_RESET_REASON_BYTES {
        return Err(GovernanceWireError::ResetReasonTooLong {
            size,
            max: MAX_RESET_REASON_BYTES,
        });
    }
    Ok(())
}

const fn check_child_params_len(size: usize) -> Result<(), GovernanceWireError> {
    if size > MAX_CHILD_PARAMS_BYTES {
        return Err(GovernanceWireError::ChildParamsTooLarge {
            size,
            max: MAX_CHILD_PARAMS_BYTES,
        });
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Reset reason (09-security-model.md §9.5.2, ResetRequest note)
// ---------------------------------------------------------------------------

/// A recovery source a member tried before it asked for a reset, in
/// `23-sync-and-offline-strategy.md` §23.4.1 order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CatchUpSource {
    /// §23.4.1 source 1, running-context catch-up; text name `relay-backfill`.
    RunningContextCatchUp,
    /// The name of the deleted §23.4.1 source 2, peer request, which the text
    /// form still admits (`23-sync-and-offline-strategy.md` §23.16.7) until
    /// `00-open-questions.md` "`ResetRequest` delivery" settles the text forms;
    /// text name `peer-request`.
    PeerRequest,
    /// §23.4.1 source 3, Welcome-based fast-forward; text name
    /// `welcome-fast-forward`.
    WelcomeFastForward,
}

impl CatchUpSource {
    /// Every source, in §23.4.1 order.
    pub const ALL: [Self; 3] = [
        Self::RunningContextCatchUp,
        Self::PeerRequest,
        Self::WelcomeFastForward,
    ];

    /// The source's name in the reason text form.
    #[must_use]
    pub const fn text_name(self) -> &'static str {
        match self {
            Self::RunningContextCatchUp => "relay-backfill",
            Self::PeerRequest => "peer-request",
            Self::WelcomeFastForward => "welcome-fast-forward",
        }
    }

    const fn index(self) -> usize {
        match self {
            Self::RunningContextCatchUp => 0,
            Self::PeerRequest => 1,
            Self::WelcomeFastForward => 2,
        }
    }
}

/// A non-empty set of [`CatchUpSource`]s, written in §23.4.1 order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CatchUpSources {
    tried: [bool; 3],
}

impl CatchUpSources {
    /// The set of `tried`, in any order.
    ///
    /// # Errors
    ///
    /// [`ResetReasonError::NoSources`] for an empty list and
    /// [`ResetReasonError::RepeatedSource`] when a source appears twice.
    pub fn new(tried: &[CatchUpSource]) -> Result<Self, ResetReasonError> {
        if tried.is_empty() {
            return Err(ResetReasonError::NoSources);
        }
        let mut set = [false; 3];
        for &catch_up_source in tried {
            let slot = &mut set[catch_up_source.index()];
            if *slot {
                return Err(ResetReasonError::RepeatedSource { catch_up_source });
            }
            *slot = true;
        }
        Ok(Self { tried: set })
    }

    /// Whether the set holds `catch_up_source`.
    #[must_use]
    pub const fn contains(&self, catch_up_source: CatchUpSource) -> bool {
        self.tried[catch_up_source.index()]
    }

    /// The sources in §23.4.1 order.
    pub fn iter(&self) -> impl Iterator<Item = CatchUpSource> + '_ {
        CatchUpSource::ALL
            .into_iter()
            .filter(|&catch_up_source| self.contains(catch_up_source))
    }
}

/// Whole days offline: seconds divided by 86,400, rounded down. A reason
/// carries the days, not the seconds, because its text form holds only the
/// days (`23-sync-and-offline-strategy.md` §23.16.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OfflineDays(u64);

impl OfflineDays {
    /// The most days any `u64` number of seconds gives.
    pub const MAX: u64 = u64::MAX / SECONDS_PER_DAY;

    /// The days in `offline_duration_secs`, rounded down.
    #[must_use]
    pub const fn from_duration_secs(offline_duration_secs: u64) -> Self {
        Self(offline_duration_secs / SECONDS_PER_DAY)
    }

    /// The number of days.
    #[must_use]
    pub const fn days(self) -> u64 {
        self.0
    }
}

const SECONDS_PER_DAY: u64 = 86_400;

/// Why a member asks for its own reset (`09-security-model.md` §9.5.2,
/// `ResetRequest` note).
///
/// A request carries the reason as its text form, which [`fmt::Display`]
/// writes and [`FromStr`] parses; no other string is a reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ResetReason {
    /// The member was offline longer than the Tier 2 threshold:
    /// `extended offline (D days)`.
    ExtendedOffline {
        /// Whole days offline.
        offline_days: OfflineDays,
    },
    /// Every catch-up source the member tried failed:
    /// `catch-up failed (tried: S)`.
    CatchUpFailed {
        /// The sources the member tried.
        sources: CatchUpSources,
    },
}

const EXTENDED_OFFLINE_PREFIX: &str = "extended offline (";
const EXTENDED_OFFLINE_SUFFIX: &str = " days)";
const CATCH_UP_FAILED_PREFIX: &str = "catch-up failed (tried: ";
const CATCH_UP_FAILED_SUFFIX: &str = ")";
const SOURCE_SEPARATOR: &str = ", ";

impl ResetReason {
    /// `ExtendedOffline` for `offline_duration_secs` seconds offline.
    #[must_use]
    pub const fn extended_offline(offline_duration_secs: u64) -> Self {
        Self::ExtendedOffline {
            offline_days: OfflineDays::from_duration_secs(offline_duration_secs),
        }
    }
}

impl fmt::Display for ResetReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ExtendedOffline { offline_days } => write!(
                f,
                "{EXTENDED_OFFLINE_PREFIX}{}{EXTENDED_OFFLINE_SUFFIX}",
                offline_days.days()
            ),
            Self::CatchUpFailed { sources } => {
                f.write_str(CATCH_UP_FAILED_PREFIX)?;
                for (i, catch_up_source) in sources.iter().enumerate() {
                    if i > 0 {
                        f.write_str(SOURCE_SEPARATOR)?;
                    }
                    f.write_str(catch_up_source.text_name())?;
                }
                f.write_str(CATCH_UP_FAILED_SUFFIX)
            }
        }
    }
}

/// Why a string is not a reset reason's text form.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ResetReasonError {
    /// The string is neither `extended offline (D days)` nor
    /// `catch-up failed (tried: S)`, or `D` is not a decimal number without
    /// leading zeros.
    #[error("the reason is neither text form")]
    NotATextForm,
    /// `D` is larger than any number of seconds gives
    /// (`09-security-model.md` §9.5.2: at most 213,503,982,334,601).
    #[error("a {digits}-digit day count exceeds the {max} days a u64 of seconds holds")]
    OfflineDaysOutOfRange {
        /// How many decimal digits the day count has.
        digits: usize,
        /// [`OfflineDays::MAX`].
        max: u64,
    },
    /// `catch-up failed (tried: )` names no source.
    #[error("the reason names no catch-up source")]
    NoSources,
    /// A name that is not one of the three source names.
    #[error("source name {position} is not a catch-up source name")]
    UnknownSource {
        /// The 0-based position of the name in the reason's source list.
        position: usize,
    },
    /// A source appears twice.
    #[error("{catch_up_source:?} appears twice")]
    RepeatedSource {
        /// The repeated source.
        catch_up_source: CatchUpSource,
    },
    /// The sources are not in §23.4.1 order.
    #[error("the catch-up sources are out of §23.4.1 order")]
    SourcesOutOfOrder,
}

impl FromStr for ResetReason {
    type Err = ResetReasonError;

    /// Parses exactly the two text forms the `Display` impl writes.
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        if let Some(days) = text
            .strip_prefix(EXTENDED_OFFLINE_PREFIX)
            .and_then(|rest| rest.strip_suffix(EXTENDED_OFFLINE_SUFFIX))
        {
            return parse_offline_days(days)
                .map(|offline_days| Self::ExtendedOffline { offline_days });
        }
        if let Some(names) = text
            .strip_prefix(CATCH_UP_FAILED_PREFIX)
            .and_then(|rest| rest.strip_suffix(CATCH_UP_FAILED_SUFFIX))
        {
            return parse_sources(names).map(|sources| Self::CatchUpFailed { sources });
        }
        Err(ResetReasonError::NotATextForm)
    }
}

fn parse_offline_days(days: &str) -> Result<OfflineDays, ResetReasonError> {
    let canonical_digits = !days.is_empty()
        && days.bytes().all(|b| b.is_ascii_digit())
        && (days == "0" || !days.starts_with('0'));
    if !canonical_digits {
        return Err(ResetReasonError::NotATextForm);
    }
    let out_of_range = || ResetReasonError::OfflineDaysOutOfRange {
        digits: days.len(),
        max: OfflineDays::MAX,
    };
    let value: u64 = days.parse().map_err(|_| out_of_range())?;
    if value > OfflineDays::MAX {
        return Err(out_of_range());
    }
    Ok(OfflineDays(value))
}

fn parse_sources(names: &str) -> Result<CatchUpSources, ResetReasonError> {
    if names.is_empty() {
        return Err(ResetReasonError::NoSources);
    }
    let mut tried = Vec::with_capacity(CatchUpSource::ALL.len());
    for (position, name) in names.split(SOURCE_SEPARATOR).enumerate() {
        let catch_up_source = CatchUpSource::ALL
            .into_iter()
            .find(|s| s.text_name() == name)
            .ok_or(ResetReasonError::UnknownSource { position })?;
        if tried.contains(&catch_up_source) {
            return Err(ResetReasonError::RepeatedSource { catch_up_source });
        }
        if tried.last().is_some_and(|&last| last > catch_up_source) {
            return Err(ResetReasonError::SourcesOutOfOrder);
        }
        tried.push(catch_up_source);
    }
    CatchUpSources::new(&tried)
}

/// A reason travels as its text form, so a deserialized reason is one the
/// parser accepted.
impl serde::Serialize for ResetReason {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> serde::Deserialize<'de> for ResetReason {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = <std::borrow::Cow<'de, str>>::deserialize(deserializer)?;
        text.parse().map_err(serde::de::Error::custom)
    }
}

// ---------------------------------------------------------------------------
// MessagePack writer and reader with minimal headers
// ---------------------------------------------------------------------------

fn put_array_header(out: &mut Vec<u8>, len: usize) -> Result<(), GovernanceWireError> {
    put_header(out, len, Some((0x90, 15)), None, 0xdc, 0xdd)
}

fn put_str(out: &mut Vec<u8>, text: &str) -> Result<(), GovernanceWireError> {
    put_header(out, text.len(), Some((0xa0, 31)), Some(0xd9), 0xda, 0xdb)?;
    out.extend_from_slice(text.as_bytes());
    Ok(())
}

fn put_bin(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), GovernanceWireError> {
    put_header(out, bytes.len(), None, Some(0xc4), 0xc5, 0xc6)?;
    out.extend_from_slice(bytes);
    Ok(())
}

/// Writes the shortest of a fixed-size header (`fix`, its base marker and
/// largest length), an 8-bit, a 16-bit and a 32-bit length header.
fn put_header(
    out: &mut Vec<u8>,
    len: usize,
    fix: Option<(u8, u8)>,
    marker8: Option<u8>,
    marker16: u8,
    marker32: u8,
) -> Result<(), GovernanceWireError> {
    if let (Some((base, max)), Ok(short)) = (fix, u8::try_from(len))
        && short <= max
    {
        out.push(base | short);
        return Ok(());
    }
    if let (Some(marker), Ok(short)) = (marker8, u8::try_from(len)) {
        out.extend_from_slice(&[marker, short]);
        return Ok(());
    }
    if let Ok(medium) = u16::try_from(len) {
        out.push(marker16);
        out.extend_from_slice(&medium.to_be_bytes());
        return Ok(());
    }
    let long = u32::try_from(len).map_err(|_| CanonicalError::FieldTooLarge {
        size: len,
        max: crate::crypto::canonical::MAX_VAR_BYTES_LEN,
    })?;
    out.push(marker32);
    out.extend_from_slice(&long.to_be_bytes());
    Ok(())
}

fn put_uint(out: &mut Vec<u8>, value: u64) {
    if let Ok(byte) = u8::try_from(value) {
        if byte <= 0x7f {
            out.push(byte);
        } else {
            out.extend_from_slice(&[0xcc, byte]);
        }
    } else if let Ok(short) = u16::try_from(value) {
        out.push(0xcd);
        out.extend_from_slice(&short.to_be_bytes());
    } else if let Ok(word) = u32::try_from(value) {
        out.push(0xce);
        out.extend_from_slice(&word.to_be_bytes());
    } else {
        out.push(0xcf);
        out.extend_from_slice(&value.to_be_bytes());
    }
}

const NIL: u8 = 0xc0;

/// A cursor over untrusted bytes that accepts only minimal headers.
struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn take(&mut self, len: usize, item: Item) -> Result<&'a [u8], GovernanceWireError> {
        let end = self
            .pos
            .checked_add(len)
            .filter(|&end| end <= self.bytes.len())
            .ok_or(GovernanceWireError::Truncated { item })?;
        let slice = &self.bytes[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn marker(&mut self, item: Item) -> Result<u8, GovernanceWireError> {
        Ok(self.take(1, item)?[0])
    }

    /// Reads a `width`-byte big-endian length or value, and fails when the
    /// value is below `min`, the least value that needs this width.
    fn big_endian(
        &mut self,
        width: usize,
        min: u64,
        item: Item,
    ) -> Result<u64, GovernanceWireError> {
        let value = self
            .take(width, item)?
            .iter()
            .fold(0u64, |acc, &b| (acc << 8) | u64::from(b));
        if value < min {
            return Err(GovernanceWireError::NonMinimalHeader { item });
        }
        Ok(value)
    }

    fn length(&mut self, width: usize, min: u64, item: Item) -> Result<usize, GovernanceWireError> {
        let len = self.big_endian(width, min, item)?;
        usize::try_from(len).map_err(|_| GovernanceWireError::Truncated { item })
    }

    fn array(&mut self) -> Result<usize, GovernanceWireError> {
        let item = Item::Array;
        match self.marker(item)? {
            marker @ 0x90..=0x9f => Ok(usize::from(marker & 0x0f)),
            0xdc => self.length(2, 16, item),
            0xdd => self.length(4, 1 << 16, item),
            marker => Err(GovernanceWireError::UnexpectedItem {
                expected: item,
                marker,
            }),
        }
    }

    fn uint(&mut self) -> Result<u64, GovernanceWireError> {
        let item = Item::Integer;
        match self.marker(item)? {
            marker @ 0x00..=0x7f => Ok(u64::from(marker)),
            0xcc => self.big_endian(1, 1 << 7, item),
            0xcd => self.big_endian(2, 1 << 8, item),
            0xce => self.big_endian(4, 1 << 16, item),
            0xcf => self.big_endian(8, 1 << 32, item),
            marker => Err(GovernanceWireError::UnexpectedItem {
                expected: item,
                marker,
            }),
        }
    }

    fn bin(&mut self) -> Result<&'a [u8], GovernanceWireError> {
        let item = Item::Binary;
        let len = match self.marker(item)? {
            0xc4 => self.length(1, 0, item)?,
            0xc5 => self.length(2, 1 << 8, item)?,
            0xc6 => self.length(4, 1 << 16, item)?,
            marker => {
                return Err(GovernanceWireError::UnexpectedItem {
                    expected: item,
                    marker,
                });
            }
        };
        self.take(len, item)
    }

    fn fixed<const N: usize>(&mut self, field: Field) -> Result<[u8; N], GovernanceWireError> {
        let bytes = self.bin()?;
        bytes
            .try_into()
            .map_err(|_| GovernanceWireError::FieldLength {
                field,
                expected: N,
                found: bytes.len(),
            })
    }

    fn str(&mut self, field: Field) -> Result<&'a str, GovernanceWireError> {
        let item = Item::String;
        let len = match self.marker(item)? {
            marker @ 0xa0..=0xbf => usize::from(marker & 0x1f),
            0xd9 => self.length(1, 32, item)?,
            0xda => self.length(2, 1 << 8, item)?,
            0xdb => self.length(4, 1 << 16, item)?,
            marker => {
                return Err(GovernanceWireError::UnexpectedItem {
                    expected: item,
                    marker,
                });
            }
        };
        std::str::from_utf8(self.take(len, item)?)
            .map_err(|_| GovernanceWireError::NotUtf8 { field })
    }

    fn signature(&mut self) -> Result<LeafSignature, GovernanceWireError> {
        let bytes = self.bin()?;
        check_signature_len(bytes.len())?;
        Ok(LeafSignature(bytes.to_vec()))
    }

    fn identifier(&mut self, field: Field) -> Result<Identifier, GovernanceWireError> {
        Identifier::from_str(self.str(field)?)
            .map_err(|source| GovernanceWireError::InvalidIdentifier { field, source })
    }

    /// Consumes a nil and returns `true`, or returns `false` and consumes
    /// nothing.
    fn nil(&mut self) -> bool {
        if self.bytes.get(self.pos) == Some(&NIL) {
            self.pos += 1;
            return true;
        }
        false
    }

    fn expect_items(&mut self, record: Record, items: usize) -> Result<(), GovernanceWireError> {
        let found = self.array()?;
        if found != items {
            return Err(GovernanceWireError::ItemCount { record, found });
        }
        Ok(())
    }

    const fn finish(&self, record: Record) -> Result<(), GovernanceWireError> {
        let count = self.bytes.len() - self.pos;
        if count > 0 {
            return Err(GovernanceWireError::TrailingBytes { record, count });
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Records
// ---------------------------------------------------------------------------

/// The proposal record a `GovernanceProposal` message (`0x06`) carries
/// (`05-contexts.md` §5.9.1, "Proposal record"): six items, or seven with
/// `child_params` for a `CreateChildContext` action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProposalRecord {
    /// The proposer's identifier.
    pub proposer_did: Identifier,
    /// The action and its RFC 8785 bytes.
    pub action: ActionBytes,
    /// The commit-ordered leaf count the proposer held.
    pub anchor_seq: u64,
    /// The last `governance_epoch` whose Commit may execute the proposal.
    pub expires_epoch: u64,
    /// SHA-256 of the proposer's leaf `signature_key` ([`leaf_key_hash`]).
    pub leaf_key_hash: [u8; 32],
    /// The leaf key's composite signature over
    /// [`ProposalPreimage::signed_preimage`].
    pub signature: LeafSignature,
    /// The child's genesis parameters and founding operators, present exactly
    /// when the action is a `CreateChildContext`, whose `match_hash` they
    /// hash to.
    pub child_params: Option<ChildParams>,
}

impl ProposalRecord {
    /// The preimage this record's signature covers, with the receiver's
    /// `context_id`.
    #[must_use]
    pub const fn preimage<'a>(&'a self, context_id: &'a str) -> ProposalPreimage<'a> {
        ProposalPreimage {
            context_id,
            proposer_did: &self.proposer_did,
            action: &self.action,
            anchor_seq: self.anchor_seq,
            expires_epoch: self.expires_epoch,
            leaf_key_hash: &self.leaf_key_hash,
        }
    }

    /// The record's bytes.
    ///
    /// # Errors
    ///
    /// [`GovernanceWireError::ChildParamsMismatch`] when `child_params` is
    /// present for an action other than `CreateChildContext` or absent for
    /// one, [`GovernanceWireError::MatchHashMismatch`] when they do not hash
    /// to the action's `match_hash`, and
    /// [`GovernanceWireError::ChildParamsTooLarge`] for oversize
    /// `child_params`.
    pub fn encode(&self) -> Result<Vec<u8>, GovernanceWireError> {
        let items = self.check_child_params()?;
        let mut out = Vec::with_capacity(
            4_847
                + self.action.as_bytes().len()
                + self
                    .child_params
                    .as_ref()
                    .map_or(0, |c| 5 + c.as_bytes().len()),
        );
        put_array_header(&mut out, items)?;
        put_str(&mut out, &self.proposer_did.to_string())?;
        put_bin(&mut out, self.action.as_bytes())?;
        put_uint(&mut out, self.anchor_seq);
        put_uint(&mut out, self.expires_epoch);
        put_bin(&mut out, &self.leaf_key_hash)?;
        put_bin(&mut out, self.signature.as_bytes())?;
        if let Some(child_params) = &self.child_params {
            put_bin(&mut out, child_params.as_bytes())?;
        }
        Ok(out)
    }

    /// Decodes one proposal record and refuses trailing bytes. A seventh
    /// item is compared with [`MAX_CHILD_PARAMS_BYTES`] before
    /// [`ChildParams::decode`] reads it, and the record is accepted only when
    /// it holds `child_params` exactly for a `CreateChildContext` whose
    /// `match_hash` they hash to (`05-contexts.md` §5.9.1 check 3).
    ///
    /// # Errors
    ///
    /// A [`GovernanceWireError`] naming the first rule the bytes break.
    pub fn decode(bytes: &[u8]) -> Result<Self, GovernanceWireError> {
        let mut reader = Reader::new(bytes);
        let record = Self::read(&mut reader)?;
        reader.finish(Record::Proposal)?;
        Ok(record)
    }

    fn read(reader: &mut Reader<'_>) -> Result<Self, GovernanceWireError> {
        let found = reader.array()?;
        if found != 6 && found != 7 {
            return Err(GovernanceWireError::ItemCount {
                record: Record::Proposal,
                found,
            });
        }
        let proposer_did = reader.identifier(Field::ProposerDid)?;
        let action = decode_action(reader.bin()?)?;
        let anchor_seq = reader.uint()?;
        let expires_epoch = reader.uint()?;
        let leaf_key_hash = reader.fixed(Field::LeafKeyHash)?;
        let signature = reader.signature()?;
        let child_params = if found == 7 {
            let child_params = reader.bin()?;
            check_child_params_len(child_params.len())?;
            if !action.is_create_child_context() {
                return Err(GovernanceWireError::ChildParamsMismatch {
                    create_child_context: false,
                });
            }
            Some(ChildParams::decode(child_params).map_err(GovernanceWireError::ChildParams)?)
        } else {
            None
        };
        let record = Self {
            proposer_did,
            action,
            anchor_seq,
            expires_epoch,
            leaf_key_hash,
            signature,
            child_params,
        };
        record.check_child_params()?;
        Ok(record)
    }

    /// Checks that `child_params` is present exactly for a
    /// `CreateChildContext`, within its limit and hashing to the action's
    /// `match_hash`, and returns the record's item count.
    fn check_child_params(&self) -> Result<usize, GovernanceWireError> {
        match (self.action.action(), &self.child_params) {
            (GovernanceAction::CreateChildContext { match_hash }, Some(child_params)) => {
                check_child_params_len(child_params.as_bytes().len())?;
                if child_params.match_hash() != *match_hash {
                    return Err(GovernanceWireError::MatchHashMismatch);
                }
                Ok(7)
            }
            (GovernanceAction::CreateChildContext { .. }, None) => {
                Err(GovernanceWireError::ChildParamsMismatch {
                    create_child_context: true,
                })
            }
            (_, Some(_)) => Err(GovernanceWireError::ChildParamsMismatch {
                create_child_context: false,
            }),
            (_, None) => Ok(6),
        }
    }

    /// The block proposal record a Commit that executes or records this
    /// proposal carries (`05-contexts.md` §5.9.1, "Block proposal record").
    #[must_use]
    pub fn to_block_record(&self) -> BlockProposalRecord {
        BlockProposalRecord {
            proposer_did: self.proposer_did,
            anchor_seq: self.anchor_seq,
            expires_epoch: self.expires_epoch,
            leaf_key_hash: self.leaf_key_hash,
            signature: self.signature.clone(),
        }
    }
}

/// The block proposal record a Commit's body carries: the proposal record
/// without `action_bytes` and `child_params` (`05-contexts.md` §5.9.1,
/// "Block proposal record").
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockProposalRecord {
    /// The proposer's identifier.
    pub proposer_did: Identifier,
    /// The commit-ordered leaf count the proposer held.
    pub anchor_seq: u64,
    /// The last `governance_epoch` whose Commit may execute the proposal.
    pub expires_epoch: u64,
    /// SHA-256 of the proposer's leaf `signature_key`.
    pub leaf_key_hash: [u8; 32],
    /// The proposal record's signature.
    pub signature: LeafSignature,
}

impl BlockProposalRecord {
    /// The preimage this record's signature covers, with the receiver's
    /// `context_id` and the action the Commit's leaf carries.
    #[must_use]
    pub const fn preimage<'a>(
        &'a self,
        context_id: &'a str,
        action: &'a ActionBytes,
    ) -> ProposalPreimage<'a> {
        ProposalPreimage {
            context_id,
            proposer_did: &self.proposer_did,
            action,
            anchor_seq: self.anchor_seq,
            expires_epoch: self.expires_epoch,
            leaf_key_hash: &self.leaf_key_hash,
        }
    }

    fn write(&self, out: &mut Vec<u8>) -> Result<(), GovernanceWireError> {
        put_array_header(out, 5)?;
        put_str(out, &self.proposer_did.to_string())?;
        put_uint(out, self.anchor_seq);
        put_uint(out, self.expires_epoch);
        put_bin(out, &self.leaf_key_hash)?;
        put_bin(out, self.signature.as_bytes())
    }

    fn read(reader: &mut Reader<'_>) -> Result<Self, GovernanceWireError> {
        reader.expect_items(Record::BlockProposal, 5)?;
        Ok(Self {
            proposer_did: reader.identifier(Field::ProposerDid)?,
            anchor_seq: reader.uint()?,
            expires_epoch: reader.uint()?,
            leaf_key_hash: reader.fixed(Field::LeafKeyHash)?,
            signature: reader.signature()?,
        })
    }
}

/// A vote record (`05-contexts.md` §5.9.1, "Vote record").
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VoteRecord {
    /// The voter's identifier.
    pub voter_did: Identifier,
    /// The choice.
    pub vote: VoteChoice,
    /// SHA-256 of the voter's leaf `signature_key`.
    pub leaf_key_hash: [u8; 32],
    /// The last `governance_epoch` whose Commit may carry the vote.
    pub expires_epoch: u64,
    /// The leaf key's composite signature over
    /// [`VotePreimage::signed_preimage`].
    pub signature: LeafSignature,
}

impl VoteRecord {
    /// The record's bytes, at most [`MAX_VOTE_RECORD_BYTES`].
    ///
    /// # Errors
    ///
    /// Only [`GovernanceWireError::Canonical`], which no field reaches.
    pub fn encode(&self) -> Result<Vec<u8>, GovernanceWireError> {
        let mut out = Vec::with_capacity(MAX_VOTE_RECORD_BYTES);
        self.write(&mut out)?;
        Ok(out)
    }

    /// Decodes one vote record and refuses trailing bytes.
    ///
    /// # Errors
    ///
    /// A [`GovernanceWireError`] naming the first rule the bytes break.
    pub fn decode(bytes: &[u8]) -> Result<Self, GovernanceWireError> {
        let mut reader = Reader::new(bytes);
        let record = Self::read(&mut reader)?;
        reader.finish(Record::Vote)?;
        Ok(record)
    }

    /// SHA-256 of the record's bytes: the digest a body names it by
    /// (`07-trust-validation-and-capabilities.md` §7.3.1.1, "Body" item 2).
    ///
    /// # Errors
    ///
    /// As [`Self::encode`].
    pub fn digest(&self) -> Result<[u8; 32], GovernanceWireError> {
        Ok(Sha256::digest(self.encode()?).into())
    }

    /// The preimage this record's signature covers, with the receiver's
    /// `context_id` and the ID of the proposal the receiver holds.
    #[must_use]
    pub const fn preimage<'a>(
        &'a self,
        context_id: &'a str,
        proposal_id: &'a ProposalId,
    ) -> VotePreimage<'a> {
        VotePreimage {
            context_id,
            proposal_id,
            vote: self.vote,
            voter_did: &self.voter_did,
            leaf_key_hash: &self.leaf_key_hash,
            expires_epoch: self.expires_epoch,
        }
    }

    fn write(&self, out: &mut Vec<u8>) -> Result<(), GovernanceWireError> {
        put_array_header(out, 5)?;
        put_str(out, &self.voter_did.to_string())?;
        put_uint(out, u64::from(self.vote.as_byte()));
        put_bin(out, &self.leaf_key_hash)?;
        put_uint(out, self.expires_epoch);
        put_bin(out, self.signature.as_bytes())
    }

    fn read(reader: &mut Reader<'_>) -> Result<Self, GovernanceWireError> {
        reader.expect_items(Record::Vote, 5)?;
        Ok(Self {
            voter_did: reader.identifier(Field::VoterDid)?,
            vote: VoteChoice::try_from(reader.uint()?)?,
            leaf_key_hash: reader.fixed(Field::LeafKeyHash)?,
            expires_epoch: reader.uint()?,
            signature: reader.signature()?,
        })
    }
}

/// A vote record whose choice is `Approve`, the only vote a Commit carries
/// (`07-trust-validation-and-capabilities.md` §7.3.1.1, step 1.4). It
/// encodes as a vote record with choice `0`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalRecord {
    /// The voter's identifier.
    pub voter_did: Identifier,
    /// SHA-256 of the voter's leaf `signature_key`.
    pub leaf_key_hash: [u8; 32],
    /// The last `governance_epoch` whose Commit may carry the vote.
    pub expires_epoch: u64,
    /// The leaf key's composite signature over
    /// [`VotePreimage::signed_preimage`] with the choice `Approve`.
    pub signature: LeafSignature,
}

impl ApprovalRecord {
    /// The record's bytes: the vote record with choice `0`.
    ///
    /// # Errors
    ///
    /// As [`VoteRecord::encode`].
    pub fn encode(&self) -> Result<Vec<u8>, GovernanceWireError> {
        VoteRecord::from(self.clone()).encode()
    }

    /// SHA-256 of [`Self::encode`], the vote digest a body names.
    ///
    /// # Errors
    ///
    /// As [`VoteRecord::encode`].
    pub fn digest(&self) -> Result<[u8; 32], GovernanceWireError> {
        Ok(Sha256::digest(self.encode()?).into())
    }

    /// The preimage this record's signature covers, with the receiver's
    /// `context_id` and the ID of the proposal the receiver holds.
    #[must_use]
    pub const fn preimage<'a>(
        &'a self,
        context_id: &'a str,
        proposal_id: &'a ProposalId,
    ) -> VotePreimage<'a> {
        VotePreimage {
            context_id,
            proposal_id,
            vote: VoteChoice::Approve,
            voter_did: &self.voter_did,
            leaf_key_hash: &self.leaf_key_hash,
            expires_epoch: self.expires_epoch,
        }
    }
}

impl From<ApprovalRecord> for VoteRecord {
    fn from(approval: ApprovalRecord) -> Self {
        Self {
            voter_did: approval.voter_did,
            vote: VoteChoice::Approve,
            leaf_key_hash: approval.leaf_key_hash,
            expires_epoch: approval.expires_epoch,
            signature: approval.signature,
        }
    }
}

impl TryFrom<VoteRecord> for ApprovalRecord {
    type Error = GovernanceWireError;

    /// # Errors
    ///
    /// [`GovernanceWireError::VoteNotApprove`] for a `Reject` or `Withdraw`.
    fn try_from(vote: VoteRecord) -> Result<Self, Self::Error> {
        match vote.vote {
            VoteChoice::Approve => Ok(Self {
                voter_did: vote.voter_did,
                leaf_key_hash: vote.leaf_key_hash,
                expires_epoch: vote.expires_epoch,
                signature: vote.signature,
            }),
            choice @ (VoteChoice::Reject | VoteChoice::Withdraw) => {
                Err(GovernanceWireError::VoteNotApprove { choice })
            }
        }
    }
}

/// The `GovernanceVote` message (`0x07`) payload: the proposal ID and one
/// vote record (`05-contexts.md` §5.9.1, "Message types").
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VoteMessage {
    /// The proposal the vote is for.
    pub proposal_id: ProposalId,
    /// The vote.
    pub vote: VoteRecord,
}

impl VoteMessage {
    /// The message payload's bytes.
    ///
    /// # Errors
    ///
    /// Only [`GovernanceWireError::Canonical`], which no field of fixed size
    /// reaches.
    pub fn encode(&self) -> Result<Vec<u8>, GovernanceWireError> {
        let mut out = Vec::with_capacity(1 + 34 + MAX_VOTE_RECORD_BYTES);
        put_array_header(&mut out, 2)?;
        put_bin(&mut out, &self.proposal_id)?;
        self.vote.write(&mut out)?;
        Ok(out)
    }

    /// Decodes one message payload and refuses trailing bytes.
    ///
    /// # Errors
    ///
    /// A [`GovernanceWireError`] naming the first rule the bytes break.
    pub fn decode(bytes: &[u8]) -> Result<Self, GovernanceWireError> {
        let mut reader = Reader::new(bytes);
        reader.expect_items(Record::VoteMessage, 2)?;
        let message = Self {
            proposal_id: reader.fixed(Field::ProposalId)?,
            vote: VoteRecord::read(&mut reader)?,
        };
        reader.finish(Record::VoteMessage)?;
        Ok(message)
    }
}

/// A reset-request record (`07-trust-validation-and-capabilities.md`
/// §7.3.1.1, "Reset-request record").
///
/// It is the one type of a member's reset request (`09-security-model.md`
/// §9.5.2 `ResetRequest`, `23-sync-and-offline-strategy.md` §23.16.7).
///
/// It holds the fields of the `"SCP-RESET-REQUEST-V2:"` preimage except
/// `context_id`, which a receiver supplies from its own state, and the digest
/// of the member's signature field, which travels beside the block in the
/// Commit's `signatures` field. The reason is a [`ResetReason`], so a record
/// holds one of the two §9.5.2 text forms and nothing else.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResetRequestRecord {
    /// The reset member.
    pub member_did: Identifier,
    /// The last MLS epoch the member holds state for.
    pub last_known_epoch: u64,
    /// The member's reset counter.
    pub reset_counter: u64,
    /// The member's join point.
    pub member_since: u64,
    /// SHA-256 of the `KeyPackage` the reset re-adds.
    pub key_package_hash: [u8; 32],
    /// SHA-256 of the removed leaf's `signature_key`, or `SHA-256(0x00)`.
    pub replaced_leaf_key_hash: [u8; 32],
    /// The reason.
    pub reason: ResetReason,
    /// 16 random bytes from the CSPRNG, which a receiver checks for
    /// uniqueness. Only [`UnsignedResetRequest::create`] and
    /// [`ResetRequestRecord::decode`] write it.
    nonce: [u8; 16],
    /// Unix seconds.
    pub timestamp: u64,
    /// SHA-256 of the 4,732-byte field of the member's signature over the
    /// `"SCP-RESET-REQUEST-V2:"` preimage.
    pub signature_digest: [u8; 32],
}

/// The fields a member chooses for a reset request (`09-security-model.md`
/// §9.5.2 `ResetRequest`).
///
/// They are every field of the `"SCP-RESET-REQUEST-V2:"` preimage except
/// `nonce`, which [`UnsignedResetRequest::create`] draws. The request is
/// signed for `context_id` alone; the record does not carry it, because the
/// receiver supplies its own (`07-trust-validation-and-capabilities.md`
/// §7.3.1.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResetRequestConfig<'a> {
    /// The context whose reset the request asks for.
    pub context_id: &'a str,
    /// The requesting member.
    pub member_did: Identifier,
    /// The last MLS epoch the member holds state for.
    pub last_known_epoch: u64,
    /// Greater than every counter the member signed before in this
    /// membership.
    pub reset_counter: u64,
    /// The member's join point.
    pub member_since: u64,
    /// SHA-256 of the TLS-serialized MLS `KeyPackage` the reset re-adds.
    pub key_package_hash: [u8; 32],
    /// SHA-256 of the removed leaf's `signature_key`, or `SHA-256(0x00)`.
    pub replaced_leaf_key_hash: [u8; 32],
    /// The reason.
    pub reason: ResetReason,
    /// Unix seconds.
    pub timestamp: u64,
}

/// A reset request whose nonce is drawn and whose signature is not yet made:
/// the one way a signer builds a [`ResetRequestRecord`].
///
/// One draw is signed for one context, once: the context is fixed at
/// [`UnsignedResetRequest::create`], and the value is neither `Clone` nor
/// `Copy`, so [`UnsignedResetRequest::signed`] consumes the only copy.
///
/// ```compile_fail,E0382
/// # use std::str::FromStr;
/// # use scp_protocol::context::governance::wire::{
/// #     ResetReason, ResetRequestConfig, UnsignedResetRequest,
/// # };
/// # let member_did = scp_did::Identifier::from_str(
/// #     "scp:ufveadjgygwpujfense3z6e6jwthxmug26owvhrjnvzdfjkjrq5q",
/// # ).unwrap();
/// let unsigned = UnsignedResetRequest::create(ResetRequestConfig {
///     context_id: "ctx",
///     member_did,
///     last_known_epoch: 1,
///     reset_counter: 1,
///     member_since: 0,
///     key_package_hash: [0; 32],
///     replaced_leaf_key_hash: [0; 32],
///     reason: ResetReason::extended_offline(691_200),
///     timestamp: 0,
/// })
/// .unwrap();
/// # let field = scp_crypto::signature_field::ScpSignature::decode(&[0; 4732]).unwrap();
/// let first = unsigned.signed(&field);
/// let second = unsigned.signed(&field); // used after `signed` consumed it
/// ```
///
/// ```compile_fail,E0599
/// # use std::str::FromStr;
/// # use scp_protocol::context::governance::wire::{
/// #     ResetReason, ResetRequestConfig, UnsignedResetRequest,
/// # };
/// # let member_did = scp_did::Identifier::from_str(
/// #     "scp:ufveadjgygwpujfense3z6e6jwthxmug26owvhrjnvzdfjkjrq5q",
/// # ).unwrap();
/// let unsigned = UnsignedResetRequest::create(ResetRequestConfig {
///     context_id: "ctx",
///     member_did,
///     last_known_epoch: 1,
///     reset_counter: 1,
///     member_since: 0,
///     key_package_hash: [0; 32],
///     replaced_leaf_key_hash: [0; 32],
///     reason: ResetReason::extended_offline(691_200),
///     timestamp: 0,
/// })
/// .unwrap();
/// let copy = unsigned.clone(); // no `Clone`
/// ```
#[derive(Debug, PartialEq, Eq)]
pub struct UnsignedResetRequest<'a> {
    context_id: &'a str,
    record: ResetRequestRecord,
}

impl<'a> UnsignedResetRequest<'a> {
    /// The request of `config`, with 16 nonce bytes from the operating
    /// system's CSPRNG (`09-security-model.md` §9.5.2: "random, from the
    /// CSPRNG").
    ///
    /// # Errors
    ///
    /// [`GovernanceWireError::NonceUnavailable`] when the operating system
    /// gives no random bytes.
    pub fn create(config: ResetRequestConfig<'a>) -> Result<Self, GovernanceWireError> {
        let ResetRequestConfig {
            context_id,
            member_did,
            last_known_epoch,
            reset_counter,
            member_since,
            key_package_hash,
            replaced_leaf_key_hash,
            reason,
            timestamp,
        } = config;
        let mut nonce = [0u8; 16];
        rand::RngCore::try_fill_bytes(&mut rand::rngs::OsRng, &mut nonce)
            .map_err(|_| GovernanceWireError::NonceUnavailable)?;
        Ok(Self {
            context_id,
            record: ResetRequestRecord {
                member_did,
                last_known_epoch,
                reset_counter,
                member_since,
                key_package_hash,
                replaced_leaf_key_hash,
                reason,
                nonce,
                timestamp,
                signature_digest: [0; 32],
            },
        })
    }

    /// The drawn nonce.
    #[must_use]
    pub const fn nonce(&self) -> &[u8; 16] {
        &self.record.nonce
    }

    /// The context the request is signed for.
    #[must_use]
    pub const fn context_id(&self) -> &'a str {
        self.context_id
    }

    /// The `"SCP-RESET-REQUEST-V2:"` preimage the member's `#active` key
    /// signs whole under `SCP-ACTIVE-SIGNATURE-V1`, over the context the
    /// config named.
    ///
    /// # Errors
    ///
    /// [`GovernanceWireError::Canonical`] when the context identifier exceeds
    /// the 4-byte length prefix.
    pub fn signed_preimage(&self) -> Result<ActivePreimage, GovernanceWireError> {
        self.record.preimage(self.context_id).signed_preimage()
    }

    /// SHA-256 of [`Self::signed_preimage`], the request's canonical hash,
    /// which no key signs.
    ///
    /// # Errors
    ///
    /// As [`Self::signed_preimage`].
    pub fn digest(&self) -> Result<[u8; 32], GovernanceWireError> {
        self.record.preimage(self.context_id).digest()
    }

    /// The record naming `signature`, the field of the member's signature
    /// over the request's preimage, by its SHA-256; the field itself travels
    /// in the Commit's `signatures` field.
    #[must_use]
    pub fn signed(self, signature: &ScpSignature) -> ResetRequestRecord {
        let mut record = self.record;
        record.signature_digest = Sha256::digest(signature.as_bytes()).into();
        record
    }
}

impl ResetRequestRecord {
    /// The nonce, which a receiver checks for uniqueness.
    #[must_use]
    pub const fn nonce(&self) -> &[u8; 16] {
        &self.nonce
    }

    /// The preimage this record's signature covers, with the receiver's
    /// `context_id`.
    #[must_use]
    pub const fn preimage<'a>(&'a self, context_id: &'a str) -> ResetRequestPreimage<'a> {
        ResetRequestPreimage {
            context_id,
            member_did: &self.member_did,
            last_known_epoch: self.last_known_epoch,
            reset_counter: self.reset_counter,
            member_since: self.member_since,
            key_package_hash: &self.key_package_hash,
            replaced_leaf_key_hash: &self.replaced_leaf_key_hash,
            reason: self.reason,
            nonce: &self.nonce,
            timestamp: self.timestamp,
        }
    }

    /// The record's bytes.
    ///
    /// # Errors
    ///
    /// Only [`GovernanceWireError::Canonical`], which no field of the record
    /// reaches.
    pub fn encode(&self) -> Result<Vec<u8>, GovernanceWireError> {
        let mut out = Vec::new();
        self.write(&mut out)?;
        Ok(out)
    }

    /// Decodes one reset-request record and refuses trailing bytes.
    ///
    /// # Errors
    ///
    /// A [`GovernanceWireError`] naming the first rule the bytes break.
    pub fn decode(bytes: &[u8]) -> Result<Self, GovernanceWireError> {
        let mut reader = Reader::new(bytes);
        let record = Self::read(&mut reader)?;
        reader.finish(Record::ResetRequest)?;
        Ok(record)
    }

    fn write(&self, out: &mut Vec<u8>) -> Result<(), GovernanceWireError> {
        put_array_header(out, 10)?;
        put_str(out, &self.member_did.to_string())?;
        put_uint(out, self.last_known_epoch);
        put_uint(out, self.reset_counter);
        put_uint(out, self.member_since);
        put_bin(out, &self.key_package_hash)?;
        put_bin(out, &self.replaced_leaf_key_hash)?;
        put_str(out, &self.reason.to_string())?;
        put_bin(out, &self.nonce)?;
        put_uint(out, self.timestamp);
        put_bin(out, &self.signature_digest)
    }

    fn read(reader: &mut Reader<'_>) -> Result<Self, GovernanceWireError> {
        reader.expect_items(Record::ResetRequest, 10)?;
        Ok(Self {
            member_did: reader.identifier(Field::MemberDid)?,
            last_known_epoch: reader.uint()?,
            reset_counter: reader.uint()?,
            member_since: reader.uint()?,
            key_package_hash: reader.fixed(Field::KeyPackageHash)?,
            replaced_leaf_key_hash: reader.fixed(Field::ReplacedLeafKeyHash)?,
            reason: {
                let reason = reader.str(Field::Reason)?;
                check_reason_len(reason.len())?;
                reason.parse().map_err(GovernanceWireError::InvalidReason)?
            },
            nonce: reader.fixed(Field::Nonce)?,
            timestamp: reader.uint()?,
            signature_digest: reader.fixed(Field::SignatureDigest)?,
        })
    }
}

/// The body of a governance leaf block
/// (`07-trust-validation-and-capabilities.md` §7.3.1.1, "Body").
///
/// It encodes as a four-item array of the block proposal record or nil, the
/// SHA-256 digests of the approving vote records, the leaves, and the
/// reset-request records. The two variants are the bodies the section admits:
/// vote digests only beside a proposal, and reset requests only without a
/// proposal. The vote records themselves, and every signature a leaf or a
/// reset-request record names, travel in the Commit's `signatures` field
/// ([`CommitSignatures`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GovernanceBody {
    /// A body whose Commit executes or records a proposal.
    Proposal {
        /// The block proposal record.
        proposal: BlockProposalRecord,
        /// At most [`MAX_GOVERNANCE_APPROVALS`] vote digests, each the
        /// SHA-256 of one approving vote record ([`ApprovalRecord::digest`]).
        vote_digests: Vec<[u8; 32]>,
        /// At most [`MAX_GOVERNANCE_LEAVES_PER_COMMIT`] leaves, each the exact
        /// `rmp_serde(Event)` bytes of one leaf, in append order, whose array
        /// encodes in at most [`MAX_GOVERNANCE_LEAF_BYTES`] bytes.
        leaves: Vec<Vec<u8>>,
    },
    /// A body with a nil proposal. At least one of its two lists is not empty:
    /// a Commit with nothing to carry carries an empty block instead.
    NoProposal {
        /// The leaves, under the same limits as in
        /// [`Proposal`](Self::Proposal).
        leaves: Vec<Vec<u8>>,
        /// The reset-request records.
        reset_requests: Vec<ResetRequestRecord>,
    },
}

impl GovernanceBody {
    /// The leaves the body carries.
    #[must_use]
    pub fn leaves(&self) -> &[Vec<u8>] {
        match self {
            Self::Proposal { leaves, .. } | Self::NoProposal { leaves, .. } => leaves,
        }
    }

    /// The body's canonical bytes.
    ///
    /// # Errors
    ///
    /// [`GovernanceWireError::EmptyBody`] for a body with nothing in it,
    /// which is never sent; [`GovernanceWireError::BodyTooLarge`] naming
    /// [`MAX_GOVERNANCE_BODY_BYTES`] for a body above it; and every error
    /// [`decode`](Self::decode) returns for a list that breaks a limit.
    pub fn encode(&self) -> Result<Vec<u8>, GovernanceWireError> {
        let mut out = Vec::with_capacity(MAX_GOVERNANCE_BODY_BYTES);
        put_array_header(&mut out, 4)?;
        match self {
            Self::Proposal {
                proposal,
                vote_digests,
                leaves,
            } => {
                check_votes(true, vote_digests.len())?;
                check_leaf_count(leaves.len())?;
                proposal.write(&mut out)?;
                put_array_header(&mut out, vote_digests.len())?;
                for digest in vote_digests {
                    put_bin(&mut out, digest)?;
                }
                write_leaves(&mut out, leaves)?;
                put_array_header(&mut out, 0)?;
            }
            Self::NoProposal {
                leaves,
                reset_requests,
            } => {
                if leaves.is_empty() && reset_requests.is_empty() {
                    return Err(GovernanceWireError::EmptyBody);
                }
                check_leaf_count(leaves.len())?;
                out.push(NIL);
                put_array_header(&mut out, 0)?;
                write_leaves(&mut out, leaves)?;
                put_array_header(&mut out, reset_requests.len())?;
                for request in reset_requests {
                    request.write(&mut out)?;
                }
            }
        }
        check_body_len(out.len())?;
        Ok(out)
    }

    /// Decodes one body under the canonical-encoding rules of
    /// `07-trust-validation-and-capabilities.md` §7.3.1.1.
    ///
    /// # Errors
    ///
    /// A [`GovernanceWireError`] naming the first rule the bytes break.
    pub fn decode(bytes: &[u8]) -> Result<Self, GovernanceWireError> {
        check_body_len(bytes.len())?;
        let mut reader = Reader::new(bytes);
        reader.expect_items(Record::Body, 4)?;

        let proposal = if reader.nil() {
            None
        } else {
            Some(BlockProposalRecord::read(&mut reader)?)
        };

        let vote_count = reader.array()?;
        check_votes(proposal.is_some(), vote_count)?;
        let vote_digests = (0..vote_count)
            .map(|_| reader.fixed(Field::VoteDigest))
            .collect::<Result<Vec<_>, GovernanceWireError>>()?;

        let leaves_start = reader.pos;
        let leaf_count = reader.array()?;
        check_leaf_count(leaf_count)?;
        let leaves = (0..leaf_count)
            .map(|_| reader.bin().map(<[u8]>::to_vec))
            .collect::<Result<Vec<_>, _>>()?;
        check_leaf_bytes(reader.pos - leaves_start)?;

        let request_count = reader.array()?;
        check_reset_requests(proposal.is_some(), request_count)?;
        let reset_requests = (0..request_count)
            .map(|_| ResetRequestRecord::read(&mut reader))
            .collect::<Result<Vec<_>, _>>()?;

        reader.finish(Record::Body)?;
        match proposal {
            Some(proposal) => Ok(Self::Proposal {
                proposal,
                vote_digests,
                leaves,
            }),
            None if leaves.is_empty() && reset_requests.is_empty() => {
                Err(GovernanceWireError::EmptyBody)
            }
            None => Ok(Self::NoProposal {
                leaves,
                reset_requests,
            }),
        }
    }
}

impl GovernanceBody {
    /// The vote digests the body names, in body order; none without a
    /// proposal.
    #[must_use]
    pub fn vote_digests(&self) -> &[[u8; 32]] {
        match self {
            Self::Proposal { vote_digests, .. } => vote_digests,
            Self::NoProposal { .. } => &[],
        }
    }

    /// The signature digests the body names, in the order the `signatures`
    /// field carries their signatures (`07-trust-validation-and-capabilities.md`
    /// §7.3.1.1, "Signatures beside the block"): the leaves in order, each
    /// leaf's own `signature_digest` first, which an all-zero digest leaves
    /// out because it names no signature, and then the digests its payload
    /// holds in payload order (a `Checkpoint` leaf's own `signature_digest`,
    /// then each cosignature's); then the reset-request records in order.
    ///
    /// An outlet header's `signature_digest` is not counted, because the
    /// registration body carries that signature (`05-contexts.md` §5.4).
    ///
    /// # Errors
    ///
    /// [`GovernanceWireError::Leaf`] for a leaf that does not decode, and
    /// [`GovernanceWireError::CheckpointPayloadUndecodable`] for a
    /// `Checkpoint` leaf whose payload is not a [`CheckpointPayload`].
    pub fn signature_digests(&self) -> Result<Vec<[u8; 32]>, GovernanceWireError> {
        let (leaves, reset_requests) = match self {
            Self::Proposal { leaves, .. } => (leaves, &[][..]),
            Self::NoProposal {
                leaves,
                reset_requests,
            } => (leaves, reset_requests.as_slice()),
        };
        let mut named = Vec::new();
        for bytes in leaves {
            let leaf = ReceivedLeaf::decode(bytes).map_err(GovernanceWireError::Leaf)?;
            if *leaf.signature_digest() != [0u8; 32] {
                named.push(*leaf.signature_digest());
            }
            payload_signature_digests(leaf.event_type(), leaf.payload(), &mut named)?;
        }
        named.extend(reset_requests.iter().map(|r| r.signature_digest));
        Ok(named)
    }
}

/// Appends to `named` the signature digests a leaf's payload holds, in
/// payload order (`07-trust-validation-and-capabilities.md` §7.3.1.1,
/// "Signatures beside the block").
///
/// The match names every [`EventType`] with no wildcard arm, so an event
/// type added later fails to compile here until its payload's digests are
/// listed or it is placed among the types whose payload holds none.
fn payload_signature_digests(
    event_type: EventType,
    payload: &scp_event_log::EventPayload,
    named: &mut Vec<[u8; 32]>,
) -> Result<(), GovernanceWireError> {
    match event_type {
        EventType::Checkpoint => {
            let payload: CheckpointPayload = decode_payload(payload)
                .map_err(|_| GovernanceWireError::CheckpointPayloadUndecodable)?;
            named.push(payload.signature_digest);
            named.extend(payload.cosignatures.iter().map(|c| c.signature_digest));
        }
        EventType::ContextCreated
        | EventType::ContextClosing
        | EventType::ContextClosed
        | EventType::ContextExpired
        | EventType::MemberJoined
        | EventType::MemberLeft
        | EventType::RoleAssigned
        | EventType::TokenRevoked
        | EventType::MessageSent
        | EventType::OutletRegistered
        | EventType::OutletUpdated
        | EventType::OutletInvoked
        | EventType::OutletVerified
        | EventType::OutletInterfaceEstablished
        | EventType::GovernanceAction
        | EventType::ConsistencyCheckpoint
        | EventType::MemberBlocked
        | EventType::KeyEpochAdvance
        | EventType::MediaSessionStarted
        | EventType::MediaSessionEnded
        | EventType::PaymentReceived
        | EventType::EconomicPolicyChanged
        | EventType::EconomicPolicyApplied
        | EventType::SpendingUcanGranted
        | EventType::SpendingUcanRevoked
        | EventType::GovernanceProposalCreated
        | EventType::GovernanceVoteCast
        | EventType::GovernanceVoteWithdrawn
        | EventType::GovernanceProposalResolved
        | EventType::GovernanceConflictDetected
        | EventType::GovernanceConflictResolved
        | EventType::GovernanceDeadlockRecovery
        | EventType::GovernanceActionExecuted
        | EventType::ProvenanceAttached
        | EventType::ProvenanceReceived
        | EventType::AdminTransferred
        | EventType::CeilingModified
        | EventType::CeilingModificationPending
        | EventType::ThresholdModified
        | EventType::SignerAdded
        | EventType::SignerRemoved
        | EventType::ChildContextCreated
        | EventType::ContextPromoted
        | EventType::ContentKeysRotated
        | EventType::MemberReset
        | EventType::MemberSuspended
        | EventType::MemberSuspendedAll
        | EventType::MemberUnblocked
        | EventType::AccessRestored
        | EventType::GovernanceReconfigured
        | EventType::GovernanceFreezeExpired
        | EventType::HardRateLimitModified
        | EventType::EconomicPolicyLocked
        | EventType::ContextMigrationStarted
        | EventType::OutletRemoved
        | EventType::PruningPolicyModified
        | EventType::CommitBroadcasted
        | EventType::CommitBroadcastPending
        | EventType::ContextTombstoned
        | EventType::ContextMigrationCancelled
        | EventType::TtlExtended
        | EventType::TtlExtensionRejected
        | EventType::AccessRevoked
        | EventType::SpendApproved
        | EventType::PaymentCaptureFailed
        | EventType::ConsequenceTriggered
        | EventType::ConsequenceEnforced
        | EventType::ConsequenceEnforcementFailed
        | EventType::ConsequenceEscalatedToSuspendAll
        | EventType::CommitBroadcastSucceeded
        | EventType::CommitBroadcastFailed
        | EventType::RecoveryEpochAdvanced
        | EventType::AppBound
        | EventType::AppUnbound
        | EventType::CrossContextOutletInvoked
        | EventType::CrossContextDivergenceMarker
        | EventType::PseudonymRotationPolicyModified
        | EventType::KeyPositionRecorded => {}
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// The `signatures` field beside the block
// ---------------------------------------------------------------------------

/// The plaintext of a Commit's `signatures` field
/// (`07-trust-validation-and-capabilities.md` §7.3.1.1, "Signatures beside
/// the block"):
///
/// ```text
/// BE32(n) ‖ n × (BE32(len(record)) ‖ record) ‖ BE32(s) ‖ s × signature (4,732)
/// ```
///
/// The vote records stand in the order of their digests in the body, and the
/// signature fields in the order [`GovernanceBody::signature_digests`] gives.
/// `scp_mls::governance_signatures` seals and opens it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitSignatures {
    /// The approving vote records, in the order of the body's vote digests.
    pub votes: Vec<ApprovalRecord>,
    /// The signature fields, in the order the body names their digests.
    pub signatures: Vec<ScpSignature>,
}

/// The digests a body names, which the `signatures` field must match one for
/// one ([`GovernanceBody::vote_digests`],
/// [`GovernanceBody::signature_digests`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NamedDigests<'a> {
    /// The vote digests, in body order.
    pub votes: &'a [[u8; 32]],
    /// The signature digests, in body order.
    pub signatures: &'a [[u8; 32]],
}

impl NamedDigests<'_> {
    /// Whether the body names no digest, so its Commit's `signatures` field
    /// is empty.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.votes.is_empty() && self.signatures.is_empty()
    }
}

impl CommitSignatures {
    /// Whether the field carries nothing, so it is sent empty.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.votes.is_empty() && self.signatures.is_empty()
    }

    /// The vote digests a body names for these records, in order.
    ///
    /// # Errors
    ///
    /// As [`VoteRecord::encode`].
    pub fn vote_digests(&self) -> Result<Vec<[u8; 32]>, GovernanceWireError> {
        self.votes.iter().map(ApprovalRecord::digest).collect()
    }

    /// The signature digests a body names for these fields, in order.
    #[must_use]
    pub fn signature_digests(&self) -> Vec<[u8; 32]> {
        self.signatures
            .iter()
            .map(|field| Sha256::digest(field.as_bytes()).into())
            .collect()
    }

    /// The plaintext's bytes.
    ///
    /// # Errors
    ///
    /// [`GovernanceWireError::TooManyVotes`] above
    /// [`MAX_GOVERNANCE_APPROVALS`] records, and
    /// [`GovernanceWireError::Canonical`] for a count beyond 32 bits.
    pub fn encode_plaintext(&self) -> Result<Vec<u8>, GovernanceWireError> {
        check_votes(true, self.votes.len())?;
        let mut out = Vec::with_capacity(
            8 + self.votes.len() * (4 + MAX_VOTE_RECORD_BYTES)
                + self.signatures.len() * SCP_SIGNATURE_BYTES,
        );
        out.extend_from_slice(&be32(self.votes.len())?);
        for vote in &self.votes {
            let record = vote.encode()?;
            out.extend_from_slice(&be32(record.len())?);
            out.extend_from_slice(&record);
        }
        out.extend_from_slice(&be32(self.signatures.len())?);
        for field in &self.signatures {
            out.extend_from_slice(field.as_bytes());
        }
        Ok(out)
    }

    /// Decodes a plaintext against the digests its body names: as many vote
    /// records as `named.votes`, each a canonical `Approve` record whose
    /// SHA-256 is the digest at its position, then as many signature fields
    /// as `named.signatures`, each a §9.5 field whose SHA-256 is the digest at
    /// its position, and no byte after them. Each count is compared with its
    /// named count before any item is read.
    ///
    /// # Errors
    ///
    /// [`GovernanceWireError::VoteRecordCount`],
    /// [`GovernanceWireError::SignatureCount`],
    /// [`GovernanceWireError::VoteRecordTooLong`],
    /// [`GovernanceWireError::SignaturesTruncated`], every
    /// [`VoteRecord::decode`] error, [`GovernanceWireError::VoteNotApprove`],
    /// [`GovernanceWireError::VoteDigestMismatch`],
    /// [`GovernanceWireError::SignatureField`],
    /// [`GovernanceWireError::SignatureDigestMismatch`], and
    /// [`GovernanceWireError::TrailingBytes`].
    pub fn decode_plaintext(
        bytes: &[u8],
        named: NamedDigests<'_>,
    ) -> Result<Self, GovernanceWireError> {
        let mut rest = bytes;
        let found = take_be32(&mut rest)?;
        if found != named.votes.len() {
            return Err(GovernanceWireError::VoteRecordCount {
                found,
                named: named.votes.len(),
            });
        }
        let mut votes = Vec::with_capacity(found);
        for (index, digest) in named.votes.iter().enumerate() {
            let len = take_be32(&mut rest)?;
            if len > MAX_VOTE_RECORD_BYTES {
                return Err(GovernanceWireError::VoteRecordTooLong {
                    size: len,
                    max: MAX_VOTE_RECORD_BYTES,
                });
            }
            let record = take(&mut rest, len)?;
            let vote = ApprovalRecord::try_from(VoteRecord::decode(record)?)?;
            if Sha256::digest(record).as_slice() != digest {
                return Err(GovernanceWireError::VoteDigestMismatch { index });
            }
            votes.push(vote);
        }
        let found = take_be32(&mut rest)?;
        if found != named.signatures.len() {
            return Err(GovernanceWireError::SignatureCount {
                found,
                named: named.signatures.len(),
            });
        }
        let mut signatures = Vec::with_capacity(found);
        for (index, digest) in named.signatures.iter().enumerate() {
            let field = take(&mut rest, SCP_SIGNATURE_BYTES)?;
            let signature =
                ScpSignature::decode(field).map_err(GovernanceWireError::SignatureField)?;
            if Sha256::digest(field).as_slice() != digest {
                return Err(GovernanceWireError::SignatureDigestMismatch { index });
            }
            signatures.push(signature);
        }
        if !rest.is_empty() {
            return Err(GovernanceWireError::TrailingBytes {
                record: Record::Signatures,
                count: rest.len(),
            });
        }
        Ok(Self { votes, signatures })
    }
}

/// `len` as four big-endian bytes.
fn be32(len: usize) -> Result<[u8; 4], GovernanceWireError> {
    u32::try_from(len).map(u32::to_be_bytes).map_err(|_| {
        GovernanceWireError::Canonical(CanonicalError::FieldTooLarge {
            size: len,
            max: crate::crypto::canonical::MAX_VAR_BYTES_LEN,
        })
    })
}

/// Takes `len` bytes off the front of `rest`.
const fn take<'a>(rest: &mut &'a [u8], len: usize) -> Result<&'a [u8], GovernanceWireError> {
    if rest.len() < len {
        return Err(GovernanceWireError::SignaturesTruncated);
    }
    let (head, tail) = rest.split_at(len);
    *rest = tail;
    Ok(head)
}

/// Takes a big-endian 32-bit count or length off the front of `rest`.
fn take_be32(rest: &mut &[u8]) -> Result<usize, GovernanceWireError> {
    let bytes: [u8; 4] = take(rest, 4)?
        .try_into()
        .map_err(|_| GovernanceWireError::SignaturesTruncated)?;
    usize::try_from(u32::from_be_bytes(bytes)).map_err(|_| GovernanceWireError::SignaturesTruncated)
}

/// Writes the leaves array and checks its encoded size.
fn write_leaves(out: &mut Vec<u8>, leaves: &[Vec<u8>]) -> Result<(), GovernanceWireError> {
    let leaves_start = out.len();
    put_array_header(out, leaves.len())?;
    for leaf in leaves {
        put_bin(out, leaf)?;
    }
    check_leaf_bytes(out.len() - leaves_start)
}

const fn check_votes(has_proposal: bool, count: usize) -> Result<(), GovernanceWireError> {
    if count > MAX_GOVERNANCE_APPROVALS {
        return Err(GovernanceWireError::TooManyVotes {
            count,
            max: MAX_GOVERNANCE_APPROVALS,
        });
    }
    if !has_proposal && count > 0 {
        return Err(GovernanceWireError::VotesWithoutProposal);
    }
    Ok(())
}

const fn check_leaf_count(count: usize) -> Result<(), GovernanceWireError> {
    if count > MAX_GOVERNANCE_LEAVES_PER_COMMIT {
        return Err(GovernanceWireError::TooManyLeaves {
            count,
            max: MAX_GOVERNANCE_LEAVES_PER_COMMIT,
        });
    }
    Ok(())
}

const fn check_leaf_bytes(size: usize) -> Result<(), GovernanceWireError> {
    if size > MAX_GOVERNANCE_LEAF_BYTES {
        return Err(GovernanceWireError::LeavesTooLarge {
            size,
            max: MAX_GOVERNANCE_LEAF_BYTES,
        });
    }
    Ok(())
}

const fn check_reset_requests(has_proposal: bool, count: usize) -> Result<(), GovernanceWireError> {
    if has_proposal && count > 0 {
        return Err(GovernanceWireError::ResetRequestsWithProposal);
    }
    Ok(())
}

const fn check_body_len(size: usize) -> Result<(), GovernanceWireError> {
    if size > MAX_GOVERNANCE_BODY_BYTES {
        return Err(GovernanceWireError::BodyTooLarge {
            size,
            max: MAX_GOVERNANCE_BODY_BYTES,
        });
    }
    Ok(())
}

#[cfg(test)]
#[path = "tests/wire.rs"]
mod tests;
