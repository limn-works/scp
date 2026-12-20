//! The governance wire layer of ADR-066.
//!
//! It holds the proposal, block proposal, vote and reset-request records,
//! the governance leaf block's body, the `GovernanceAction` bytes check, and
//! the four §9.5.2 preimages the records sign.
//!
//! - `05-contexts.md` §5.9.1 defines the proposal record, the block proposal
//!   record, the vote record, the `GovernanceVote` message payload, and the
//!   checks on `action_bytes`.
//! - `07-trust-validation-and-capabilities.md` §7.3.1.1 defines the body, the
//!   reset-request record, and the canonical-encoding rules a receiver applies.
//! - `09-security-model.md` §9.5.2 defines the `"SCP-PROPOSAL-V2:"` proposal
//!   ID and the `"SCP-GOVERNANCE-PROPOSAL-V1:"`, `"SCP-VOTE-V2:"` and
//!   `"SCP-RESET-REQUEST-V2:"` preimages, and the reset reason's two text
//!   forms.
//!
//! Every record is a `MessagePack` array whose items each carry the shortest
//! header that holds them. This module writes those headers itself and its
//! decoder refuses any other header, so each record has exactly one encoding.
//! The block encryption (SCP-328) treats an encoded body as opaque bytes, and
//! the engine intake (SCP-332) runs the checks that read context state.

use std::fmt;
use std::str::FromStr;

use scp_did::{DID, Identifier, IdentifierError};
use sha2::{Digest, Sha256};

use super::{GovernanceAction, GovernanceReconfigAction, ProposalId};
use crate::context::params::{ContextParams, GovernanceModel};
use crate::crypto::canonical::{CanonicalError, CanonicalField, canonical_hash};
use crate::jcs::{self, IJsonViolation, IntegerBound};
use crate::trust::consequence::{ConsequenceAction, EnforcementSeverity};

// ---------------------------------------------------------------------------
// Limits and separators
// ---------------------------------------------------------------------------

/// The largest `action_bytes`, in bytes (`05-contexts.md` §5.9.1).
pub const MAX_GOVERNANCE_ACTION_BYTES: usize = 8_192;

/// The most vote records one body carries (`07-trust-validation-and-capabilities.md`
/// §7.3.1.1, "The approval cap").
pub const MAX_GOVERNANCE_APPROVALS: usize = 96;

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
/// fixed fields: 67,164 bytes.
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
    /// proposal record holds six items, or seven exactly when its action is a
    /// `CreateChildContext`.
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
    /// A vote choice other than `0` Approve, `1` Reject or `2` Withdraw.
    #[error("vote choice {value} is not 0, 1 or 2")]
    VoteChoice {
        /// The integer found.
        value: u64,
    },
    /// A body holds more vote records than [`MAX_GOVERNANCE_APPROVALS`].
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
    /// A reset `reason` longer than [`MAX_RESET_REASON_BYTES`].
    #[error("reason takes {size} bytes, above {max}")]
    ResetReasonTooLong {
        /// The length of the reason.
        size: usize,
        /// [`MAX_RESET_REASON_BYTES`].
        max: usize,
    },
    /// A body with a nil proposal carries vote records.
    #[error("a body with a nil proposal carries votes")]
    VotesWithoutProposal,
    /// A body carries a vote record whose choice is not `Approve`
    /// (`07-trust-validation-and-capabilities.md` §7.3.1.1, "Body" item 2).
    #[error("a body carries a {choice:?} vote; every body vote approves")]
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
    /// `action_bytes` do not decode as one `GovernanceAction`.
    #[error("action_bytes do not decode as a GovernanceAction: {0}")]
    ActionUndecodable(String),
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

/// The `leaf_key_hash` of a proposal or vote: SHA-256 of the 65-byte
/// uncompressed SEC1 `signature_key` of the signer's MLS leaf
/// (`05-contexts.md` §5.9.1).
///
/// It names an MLS leaf key. It is not a `signing_key_id`, which names an
/// identity-key role such as `#active`.
#[must_use]
pub fn leaf_key_hash(signature_key: &[u8; 65]) -> [u8; 32] {
    Sha256::digest(signature_key).into()
}

/// A vote record's choice (`05-contexts.md` §5.9.1, vote record item 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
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

/// The `"SCP-PROPOSAL-V2:"` proposal ID over the context, the proposer, the
/// action, `anchor_seq` and `expires_epoch` (`09-security-model.md` §9.5.2
/// `GovernanceProposal ID`).
///
/// # Errors
///
/// [`GovernanceWireError::ActionTooLarge`] when `action_bytes` exceed
/// [`MAX_GOVERNANCE_ACTION_BYTES`]; [`GovernanceWireError::Canonical`] when
/// `context_id` exceeds the 4-byte length prefix.
pub fn proposal_id(
    context_id: &str,
    proposer_did: &Identifier,
    action_bytes: &[u8],
    anchor_seq: u64,
    expires_epoch: u64,
) -> Result<ProposalId, GovernanceWireError> {
    check_action_len(action_bytes.len())?;
    let proposer = proposer_did.to_string();
    Ok(canonical_hash(
        PROPOSAL_ID_SEPARATOR,
        &[
            CanonicalField::VarBytes(context_id.as_bytes()),
            CanonicalField::VarBytes(proposer.as_bytes()),
            CanonicalField::VarBytes(action_bytes),
            CanonicalField::U64(anchor_seq),
            CanonicalField::U64(expires_epoch),
        ],
    )?)
}

/// The canonical hash a proposer's MLS leaf key signs.
///
/// It is the `"SCP-GOVERNANCE-PROPOSAL-V1:"` preimage over the context, the
/// proposal ID and the proposer's `leaf_key_hash` (`09-security-model.md`
/// §9.5.2 `GovernanceProposal`).
///
/// # Errors
///
/// [`GovernanceWireError::Canonical`] when `context_id` exceeds the 4-byte
/// length prefix.
pub fn governance_proposal_digest(
    context_id: &str,
    proposal_id: &ProposalId,
    leaf_key_hash: &[u8; 32],
) -> Result<[u8; 32], GovernanceWireError> {
    Ok(canonical_hash(
        GOVERNANCE_PROPOSAL_SEPARATOR,
        &[
            CanonicalField::VarBytes(context_id.as_bytes()),
            CanonicalField::Fixed32(proposal_id),
            CanonicalField::Fixed32(leaf_key_hash),
        ],
    )?)
}

/// The canonical hash a voter's MLS leaf key signs.
///
/// It is the `"SCP-VOTE-V2:"` preimage over the context, the proposal ID, the
/// choice, the voter, the voter's `leaf_key_hash` and `expires_epoch`
/// (`09-security-model.md` §9.5.2 `SignedVote`).
///
/// # Errors
///
/// [`GovernanceWireError::Canonical`] when `context_id` exceeds the 4-byte
/// length prefix.
pub fn vote_digest(
    context_id: &str,
    proposal_id: &ProposalId,
    vote: VoteChoice,
    voter_did: &Identifier,
    leaf_key_hash: &[u8; 32],
    expires_epoch: u64,
) -> Result<[u8; 32], GovernanceWireError> {
    let voter = voter_did.to_string();
    Ok(canonical_hash(
        VOTE_SEPARATOR,
        &[
            CanonicalField::VarBytes(context_id.as_bytes()),
            CanonicalField::Fixed32(proposal_id),
            CanonicalField::U8(vote.as_byte()),
            CanonicalField::VarBytes(voter.as_bytes()),
            CanonicalField::Fixed32(leaf_key_hash),
            CanonicalField::U64(expires_epoch),
        ],
    )?)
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
    /// The reason's text form, at most [`MAX_RESET_REASON_BYTES`] bytes.
    pub reason: &'a str,
    /// 16 random bytes from the CSPRNG.
    pub nonce: &'a [u8; 16],
    /// Unix seconds.
    pub timestamp: u64,
}

impl ResetRequestPreimage<'_> {
    /// The canonical hash the member's `#active` key signs.
    ///
    /// # Errors
    ///
    /// [`GovernanceWireError::ResetReasonTooLong`] when `reason` exceeds
    /// [`MAX_RESET_REASON_BYTES`], because a member never signs such a
    /// reason; [`GovernanceWireError::Canonical`] when `context_id` exceeds
    /// the 4-byte length prefix.
    pub fn digest(&self) -> Result<[u8; 32], GovernanceWireError> {
        check_reason_len(self.reason.len())?;
        let member = self.member_did.to_string();
        Ok(canonical_hash(
            RESET_REQUEST_SEPARATOR,
            &[
                CanonicalField::VarBytes(self.context_id.as_bytes()),
                CanonicalField::VarBytes(member.as_bytes()),
                CanonicalField::U64(self.last_known_epoch),
                CanonicalField::U64(self.reset_counter),
                CanonicalField::U64(self.member_since),
                CanonicalField::Fixed32(self.key_package_hash),
                CanonicalField::Fixed32(self.replaced_leaf_key_hash),
                CanonicalField::VarBytes(self.reason.as_bytes()),
                CanonicalField::RawBytes(self.nonce),
                CanonicalField::U64(self.timestamp),
            ],
        )?)
    }
}

// ---------------------------------------------------------------------------
// GovernanceAction bytes (05-contexts.md §5.9.1 check 3)
// ---------------------------------------------------------------------------

/// The RFC 8785 `action_bytes` of `action`, after the checks of
/// `05-contexts.md` §5.9.1 check 3.
///
/// Every identifier field holds a 56-byte text-form identifier, every number
/// lies in −(2^53 − 1) to 2^53 − 1, and the bytes are at most
/// [`MAX_GOVERNANCE_ACTION_BYTES`].
///
/// # Errors
///
/// [`GovernanceWireError::InvalidActionIdentifier`],
/// [`GovernanceWireError::ActionNotIJson`],
/// [`GovernanceWireError::ActionTooLarge`], or
/// [`GovernanceWireError::ActionUnserializable`].
pub fn encode_action(action: &GovernanceAction) -> Result<Vec<u8>, GovernanceWireError> {
    check_action_identifiers(action)?;
    let value = serde_json::to_value(action)
        .map_err(|e| GovernanceWireError::ActionUnserializable(e.to_string()))?;
    jcs::require_i_json_within(&value, ACTION_INTEGER_BOUND)
        .map_err(GovernanceWireError::ActionNotIJson)?;
    let bytes = jcs::to_vec(&value).map_err(GovernanceWireError::ActionUnserializable)?;
    check_action_len(bytes.len())?;
    Ok(bytes)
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
pub fn decode_action(action_bytes: &[u8]) -> Result<GovernanceAction, GovernanceWireError> {
    check_action_len(action_bytes.len())?;
    let action: GovernanceAction = serde_json::from_slice(action_bytes)
        .map_err(|e| GovernanceWireError::ActionUndecodable(e.to_string()))?;
    if encode_action(&action)? != action_bytes {
        return Err(GovernanceWireError::ActionNotCanonical);
    }
    Ok(action)
}

/// Fails unless every identifier field of `action` holds an identifier in its
/// 56-byte text form.
///
/// `05-contexts.md` §5.9.1 check 3 and "The identifier form in
/// `action_bytes`" say "Every identifier a `GovernanceAction` holds".
///
/// The fields are every `DID`-typed field the action holds, nested ones
/// included: the subject (`did`, `new_admin`, `spender`), an outlet
/// registration's `operator_did`, an economic policy's `payee`, a deadlock
/// recovery's signers, an outlet interface's `allowed_callers`, and in a
/// `ContextParams` its governance signers or voters, projection overrides,
/// outlets, economic policy and consequence rules.
/// `ModifyCapabilityRequirements` holds `CanonicalIdentifier`s, a type whose
/// own parser already refuses any other form.
///
/// # Errors
///
/// [`GovernanceWireError::InvalidActionIdentifier`] naming the first field
/// that fails.
pub fn check_action_identifiers(action: &GovernanceAction) -> Result<(), GovernanceWireError> {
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

/// Every identifier field of `action`. Each match lists every variant with no
/// wildcard arm, so a new variant does not compile until it is given a row.
fn action_identifiers<'a>(action: &'a GovernanceAction, out: &mut Found<'a>) {
    use GovernanceAction as A;
    match action {
        A::AddMember { did, .. }
        | A::RemoveMember { did, .. }
        | A::ChangeRole { did, .. }
        | A::SuspendCapability { did, .. }
        | A::SuspendAccess { did }
        | A::RevokeAccess { did, .. }
        | A::RestoreAccess { did, .. }
        | A::AddSigner { did }
        | A::RemoveSigner { did }
        | A::ResetMember { did, .. } => out.push(("did", did)),
        A::TransferAdmin { new_admin } => out.push(("new_admin", new_admin)),
        A::ApproveSpend { spender, .. } => out.push(("spender", spender)),
        A::RegisterOutlet { registration } => {
            out.push(("operator_did", &registration.operator_did));
        }
        A::SetEconomicPolicy { policy } => out.push(("payee", &policy.payee)),
        A::EstablishOutletInterface { interface } => {
            if let Some(policy) = &interface.outbound_policy {
                out.extend(
                    policy
                        .allowed_callers
                        .iter()
                        .map(|did| ("allowed_callers", did)),
                );
            }
        }
        A::CreateChildContext { params } => params_identifiers(params, out),
        A::ProposeContextMigration {
            new_context_params, ..
        } => params_identifiers(new_context_params, out),
        A::ReconfigureGovernance {
            changes,
            justification,
        } => {
            for change in changes {
                match change {
                    GovernanceReconfigAction::RemoveInactiveSigner { did } => {
                        out.push(("did", did));
                    }
                    GovernanceReconfigAction::ReduceThreshold { .. } => {}
                }
            }
            out.extend(
                justification
                    .unavailable_dids
                    .iter()
                    .map(|did| ("unavailable_dids", did)),
            );
            out.extend(
                justification
                    .missed_windows
                    .iter()
                    .map(|(did, _)| ("missed_windows", did)),
            );
        }
        A::RemoveOutlet { .. }
        | A::ModifyCeiling { .. }
        | A::CloseContext { .. }
        | A::ExtendTtl { .. }
        | A::ModifyPruningPolicy { .. }
        | A::ModifyThreshold { .. }
        | A::ResolveConflict { .. }
        | A::PromoteContext
        | A::RotateContentKeys { .. }
        | A::LockEconomicPolicy
        | A::CancelContextMigration
        | A::ModifyHardRateLimit { .. }
        | A::ModifyCapabilityRequirements { .. }
        | A::ModifyPseudonymRotationPolicy { .. } => {}
    }
}

/// Every identifier field of a `ContextParams` an action carries.
fn params_identifiers<'a>(params: &'a ContextParams, out: &mut Found<'a>) {
    match &params.governance {
        GovernanceModel::SingleAdmin => {}
        GovernanceModel::Threshold { signers, .. } => {
            out.extend(signers.iter().map(|did| ("signers", did)));
        }
        GovernanceModel::Majority { eligible_voters }
        | GovernanceModel::Unanimity { eligible_voters } => {
            out.extend(eligible_voters.iter().map(|did| ("eligible_voters", did)));
        }
    }
    if let Some(projection) = &params.projection_policy {
        out.extend(projection.overrides.iter().map(|o| ("did", &o.did)));
    }
    out.extend(
        params
            .outlets
            .iter()
            .map(|o| ("operator_did", &o.operator_did)),
    );
    if let Some(policy) = &params.economic_policy {
        out.push(("payee", &policy.payee));
    }
    for rule in &params.consequence_rules {
        match &rule.action {
            ConsequenceAction::Enforcement(
                EnforcementSeverity::RevokeAccess { did, .. }
                | EnforcementSeverity::RemoveMember { did, .. },
            ) => out.push(("did", did)),
            ConsequenceAction::Enforcement(
                EnforcementSeverity::SuspendCapability { .. } | EnforcementSeverity::SuspendAccess,
            )
            | ConsequenceAction::AssignRole { .. } => {}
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
    /// §23.4.1 source 2; text name `peer-request`.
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

/// Whole days offline: seconds divided by 86,400, rounded down.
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
    /// `D` is larger than any number of seconds gives.
    #[error("{days} days exceed the {max} days a u64 of seconds holds")]
    OfflineDaysOutOfRange {
        /// The days the text names.
        days: String,
        /// [`OfflineDays::MAX`].
        max: u64,
    },
    /// `catch-up failed (tried: )` names no source.
    #[error("the reason names no catch-up source")]
    NoSources,
    /// A name that is not one of the three source names.
    #[error("{name:?} is not a catch-up source name")]
    UnknownSource {
        /// The name found.
        name: String,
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
        days: days.to_owned(),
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
    for name in names.split(SOURCE_SEPARATOR) {
        let catch_up_source = CatchUpSource::ALL
            .into_iter()
            .find(|s| s.text_name() == name)
            .ok_or_else(|| ResetReasonError::UnknownSource {
                name: name.to_owned(),
            })?;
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
    /// The RFC 8785 bytes of the `GovernanceAction`.
    pub action_bytes: Vec<u8>,
    /// The commit-ordered leaf count the proposer held.
    pub anchor_seq: u64,
    /// The last `governance_epoch` whose Commit may execute the proposal.
    pub expires_epoch: u64,
    /// SHA-256 of the proposer's leaf `signature_key` ([`leaf_key_hash`]).
    pub leaf_key_hash: [u8; 32],
    /// The `r ‖ s` P-256 signature over [`governance_proposal_digest`].
    pub signature: [u8; 64],
    /// The child's genesis parameters and founding operators, present exactly
    /// when the action is a `CreateChildContext`.
    pub child_params: Option<Vec<u8>>,
}

impl ProposalRecord {
    /// The record's bytes.
    ///
    /// # Errors
    ///
    /// The errors [`decode`](Self::decode) returns for the same fields:
    /// `action_bytes` that [`decode_action`] refuses, oversize
    /// `child_params`, or `child_params` present for an action other than
    /// `CreateChildContext` or absent for one
    /// ([`GovernanceWireError::ItemCount`]).
    pub fn encode(&self) -> Result<Vec<u8>, GovernanceWireError> {
        let items = self.check_shape()?;
        let mut out = Vec::with_capacity(180 + self.action_bytes.len());
        put_array_header(&mut out, items)?;
        put_str(&mut out, &self.proposer_did.to_string())?;
        put_bin(&mut out, &self.action_bytes)?;
        put_uint(&mut out, self.anchor_seq);
        put_uint(&mut out, self.expires_epoch);
        put_bin(&mut out, &self.leaf_key_hash)?;
        put_bin(&mut out, &self.signature)?;
        if let Some(child_params) = &self.child_params {
            put_bin(&mut out, child_params)?;
        }
        Ok(out)
    }

    /// Decodes one proposal record and refuses trailing bytes.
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
        let action_bytes = reader.bin()?;
        check_action_len(action_bytes.len())?;
        let record = Self {
            proposer_did,
            action_bytes: action_bytes.to_vec(),
            anchor_seq: reader.uint()?,
            expires_epoch: reader.uint()?,
            leaf_key_hash: reader.fixed(Field::LeafKeyHash)?,
            signature: reader.fixed(Field::Signature)?,
            child_params: if found == 7 {
                let child_params = reader.bin()?;
                check_child_params_len(child_params.len())?;
                Some(child_params.to_vec())
            } else {
                None
            },
        };
        record.check_shape()?;
        Ok(record)
    }

    /// Checks the action and the `child_params` it needs, and returns the
    /// record's item count.
    fn check_shape(&self) -> Result<usize, GovernanceWireError> {
        let action = decode_action(&self.action_bytes)?;
        let items = if self.child_params.is_some() { 7 } else { 6 };
        if let Some(child_params) = &self.child_params {
            check_child_params_len(child_params.len())?;
        }
        let is_child = matches!(action, GovernanceAction::CreateChildContext { .. });
        if is_child != self.child_params.is_some() {
            return Err(GovernanceWireError::ItemCount {
                record: Record::Proposal,
                found: items,
            });
        }
        Ok(items)
    }

    /// The block proposal record a Commit that executes or records this
    /// proposal carries (`05-contexts.md` §5.9.1, "Block proposal record").
    #[must_use]
    pub const fn to_block_record(&self) -> BlockProposalRecord {
        BlockProposalRecord {
            proposer_did: self.proposer_did,
            anchor_seq: self.anchor_seq,
            expires_epoch: self.expires_epoch,
            leaf_key_hash: self.leaf_key_hash,
            signature: self.signature,
        }
    }
}

/// The block proposal record a Commit's body carries: the proposal record
/// without `action_bytes` and `child_params` (`05-contexts.md` §5.9.1,
/// "Block proposal record").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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
    pub signature: [u8; 64],
}

impl BlockProposalRecord {
    fn write(&self, out: &mut Vec<u8>) -> Result<(), GovernanceWireError> {
        put_array_header(out, 5)?;
        put_str(out, &self.proposer_did.to_string())?;
        put_uint(out, self.anchor_seq);
        put_uint(out, self.expires_epoch);
        put_bin(out, &self.leaf_key_hash)?;
        put_bin(out, &self.signature)
    }

    fn read(reader: &mut Reader<'_>) -> Result<Self, GovernanceWireError> {
        reader.expect_items(Record::BlockProposal, 5)?;
        Ok(Self {
            proposer_did: reader.identifier(Field::ProposerDid)?,
            anchor_seq: reader.uint()?,
            expires_epoch: reader.uint()?,
            leaf_key_hash: reader.fixed(Field::LeafKeyHash)?,
            signature: reader.fixed(Field::Signature)?,
        })
    }
}

/// A vote record (`05-contexts.md` §5.9.1, "Vote record").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VoteRecord {
    /// The voter's identifier.
    pub voter_did: Identifier,
    /// The choice.
    pub vote: VoteChoice,
    /// SHA-256 of the voter's leaf `signature_key`.
    pub leaf_key_hash: [u8; 32],
    /// The last `governance_epoch` whose Commit may carry the vote.
    pub expires_epoch: u64,
    /// The `r ‖ s` P-256 signature over [`vote_digest`].
    pub signature: [u8; 64],
}

impl VoteRecord {
    fn write(&self, out: &mut Vec<u8>) -> Result<(), GovernanceWireError> {
        put_array_header(out, 5)?;
        put_str(out, &self.voter_did.to_string())?;
        put_uint(out, u64::from(self.vote.as_byte()));
        put_bin(out, &self.leaf_key_hash)?;
        put_uint(out, self.expires_epoch);
        put_bin(out, &self.signature)
    }

    fn read(reader: &mut Reader<'_>) -> Result<Self, GovernanceWireError> {
        reader.expect_items(Record::Vote, 5)?;
        Ok(Self {
            voter_did: reader.identifier(Field::VoterDid)?,
            vote: VoteChoice::try_from(reader.uint()?)?,
            leaf_key_hash: reader.fixed(Field::LeafKeyHash)?,
            expires_epoch: reader.uint()?,
            signature: reader.fixed(Field::Signature)?,
        })
    }
}

/// The `GovernanceVote` message (`0x07`) payload: the proposal ID and one
/// vote record (`05-contexts.md` §5.9.1, "Message types").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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
        let mut out = Vec::with_capacity(204);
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
/// It holds the fields of the `"SCP-RESET-REQUEST-V2:"` preimage except
/// `context_id`, and the member's signature.
///
/// `reason` is the text the member signed, at most
/// [`MAX_RESET_REASON_BYTES`] bytes. Whether it is one of the two
/// [`ResetReason`] text forms is a receiver check (§7.3.1.1 step 1.7).
#[derive(Debug, Clone, PartialEq, Eq)]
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
    /// The reason's text.
    pub reason: String,
    /// The request's nonce.
    pub nonce: [u8; 16],
    /// Unix seconds.
    pub timestamp: u64,
    /// The `r ‖ s` P-256 signature over [`ResetRequestPreimage::digest`].
    pub signature: [u8; 64],
}

impl ResetRequestRecord {
    /// The preimage this record's signature covers, with the receiver's
    /// `context_id`.
    #[must_use]
    pub fn preimage<'a>(&'a self, context_id: &'a str) -> ResetRequestPreimage<'a> {
        ResetRequestPreimage {
            context_id,
            member_did: &self.member_did,
            last_known_epoch: self.last_known_epoch,
            reset_counter: self.reset_counter,
            member_since: self.member_since,
            key_package_hash: &self.key_package_hash,
            replaced_leaf_key_hash: &self.replaced_leaf_key_hash,
            reason: &self.reason,
            nonce: &self.nonce,
            timestamp: self.timestamp,
        }
    }

    fn write(&self, out: &mut Vec<u8>) -> Result<(), GovernanceWireError> {
        check_reason_len(self.reason.len())?;
        put_array_header(out, 10)?;
        put_str(out, &self.member_did.to_string())?;
        put_uint(out, self.last_known_epoch);
        put_uint(out, self.reset_counter);
        put_uint(out, self.member_since);
        put_bin(out, &self.key_package_hash)?;
        put_bin(out, &self.replaced_leaf_key_hash)?;
        put_str(out, &self.reason)?;
        put_bin(out, &self.nonce)?;
        put_uint(out, self.timestamp);
        put_bin(out, &self.signature)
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
                reason.to_owned()
            },
            nonce: reader.fixed(Field::Nonce)?,
            timestamp: reader.uint()?,
            signature: reader.fixed(Field::Signature)?,
        })
    }
}

/// The body of a governance leaf block
/// (`07-trust-validation-and-capabilities.md` §7.3.1.1, "Body").
///
/// It is a four-item array of the block proposal record or nil, the vote
/// records, the leaves, and the reset-request records.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GovernanceBody {
    /// The block proposal record, or `None` for nil.
    pub proposal: Option<BlockProposalRecord>,
    /// At most [`MAX_GOVERNANCE_APPROVALS`] vote records, each an `Approve`;
    /// none when `proposal` is `None`.
    pub votes: Vec<VoteRecord>,
    /// At most [`MAX_GOVERNANCE_LEAVES_PER_COMMIT`] leaves, each the exact
    /// `rmp_serde(Event)` bytes of one leaf, in append order, whose array
    /// encodes in at most [`MAX_GOVERNANCE_LEAF_BYTES`] bytes.
    pub leaves: Vec<Vec<u8>>,
    /// The reset-request records; none when `proposal` is `Some`.
    pub reset_requests: Vec<ResetRequestRecord>,
}

impl GovernanceBody {
    /// The body's canonical bytes.
    ///
    /// # Errors
    ///
    /// [`GovernanceWireError::EmptyBody`] for a body with nothing in it,
    /// which is never sent; [`GovernanceWireError::BodyTooLarge`] naming
    /// [`MAX_GOVERNANCE_BODY_BYTES`] for a body above it; and every error
    /// [`decode`](Self::decode) returns for a field that breaks a limit.
    pub fn encode(&self) -> Result<Vec<u8>, GovernanceWireError> {
        if self.proposal.is_none()
            && self.votes.is_empty()
            && self.leaves.is_empty()
            && self.reset_requests.is_empty()
        {
            return Err(GovernanceWireError::EmptyBody);
        }
        check_votes(self.proposal.is_some(), self.votes.len())?;
        self.votes.iter().try_for_each(check_approve)?;
        check_leaf_count(self.leaves.len())?;
        check_reset_requests(self.proposal.is_some(), self.reset_requests.len())?;

        let mut out = Vec::with_capacity(MAX_GOVERNANCE_BODY_BYTES);
        put_array_header(&mut out, 4)?;
        match &self.proposal {
            Some(proposal) => proposal.write(&mut out)?,
            None => out.push(NIL),
        }
        put_array_header(&mut out, self.votes.len())?;
        for vote in &self.votes {
            vote.write(&mut out)?;
        }
        let leaves_start = out.len();
        put_array_header(&mut out, self.leaves.len())?;
        for leaf in &self.leaves {
            put_bin(&mut out, leaf)?;
        }
        check_leaf_bytes(out.len() - leaves_start)?;
        put_array_header(&mut out, self.reset_requests.len())?;
        for request in &self.reset_requests {
            request.write(&mut out)?;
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
        let votes = (0..vote_count)
            .map(|_| {
                let vote = VoteRecord::read(&mut reader)?;
                check_approve(&vote)?;
                Ok(vote)
            })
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
        let body = Self {
            proposal,
            votes,
            leaves,
            reset_requests,
        };
        if body == Self::default() {
            return Err(GovernanceWireError::EmptyBody);
        }
        Ok(body)
    }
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

const fn check_approve(vote: &VoteRecord) -> Result<(), GovernanceWireError> {
    match vote.vote {
        VoteChoice::Approve => Ok(()),
        choice @ (VoteChoice::Reject | VoteChoice::Withdraw) => {
            Err(GovernanceWireError::VoteNotApprove { choice })
        }
    }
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
