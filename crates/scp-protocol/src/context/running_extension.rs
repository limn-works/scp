//! The `0xFF02` extension with every member `05-contexts.md` §5.13.3 lists,
//! and the running-context fields rule 11 derives.
//!
//! [`ScpContextExtension`] is the spec type: the 24 members of §5.13.3 in
//! their "Serialization" forms. The shipped member creator still writes the
//! twelve-member [`ActorContextExtension`](super::group_context_extension::ActorContextExtension)
//! until RCTX-043 deletes it. Both compute every member they share through
//! the per-field value functions of
//! [`group_context_extension`](super::group_context_extension).
//!
//! [`expected_running_fields`] derives, for one Commit, the eight members a
//! running context owns (§5.16.3 "Group context fields", §5.13.3 "Governance
//! epoch" and "Context update run", rule 11), and [`check_running_fields`]
//! compares a Commit's committed values with them. Its error maps to refusal
//! reason 6 for a reserved field (§5.16.3 "Reserved fields") and to reason 11
//! for every other field (rule 11), and the member's check in `scp-mls`
//! wraps it in a typed rejection.

use std::fmt;

use scp_did::Identifier;
use serde::de::{self, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use super::genesis::{GenesisRecordError, OperatorSet, operator_set_hash};
use super::group_context_extension::{
    MAX_TTL_SECS, ScpContextBindingError, check_creation_timestamp_range, check_parent_structure,
};
use super::host_assignment::{AssignmentInForce, CompressedPoint};
use super::nesting::ContextId;
use super::refusal_reason::RefusalReason;

/// The `context_leaf_key` member: what names the context leaf's attesting
/// host key (§5.16.3 "Group context fields").
///
/// §5.16.3 makes it the 32-byte `key_id` of that host key
/// (`09-security-model.md` §9.5). The code still holds host keys in their
/// P-256 form, as spec 25 prints them until the code changes, so the member
/// is the 33-byte compressed point. One alias, so the change to the key id
/// changes one type.
// Stub — see PQ-015
pub type ContextLeafKey = CompressedPoint;

/// The largest `binding_epoch` or `governance_epoch` an extension may carry.
///
/// The value is 2^53 − 1 (§5.13.3 "Serialization"): RFC 8785 writes every
/// number as an IEEE 754 double, which holds every integer up to it exactly.
pub const MAX_EXTENSION_EPOCH: u64 = (1 << 53) - 1;

// ---------------------------------------------------------------------------
// ScpContextExtension
// ---------------------------------------------------------------------------

/// The `0xFF02` extension (§5.13.3), every member in the form
/// "Serialization" gives it.
///
/// The declaration order is the spec's; RFC 8785 sorts the members of the
/// written object, so the wire order is independent of it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScpContextExtension {
    /// The context's identifier in its text form (§5.16.6).
    pub context_id: ContextId,
    /// The context's `genesis_hash` (§5.16.6), a genesis fact.
    #[serde(with = "crate::serde_util::lower_hex_32")]
    pub genesis_hash: [u8; 32],
    /// The context leaf's leaf index (§5.16.3).
    pub context_leaf_index: u32,
    /// The context leaf's attesting host key (§5.16.3) in its P-256 form,
    /// written as 66 lowercase hexadecimal characters; PQ-015 makes it the
    /// key's 32-byte `key_id`.
    #[serde(with = "context_leaf_key_hex")]
    pub context_leaf_key: ContextLeafKey,
    /// The join-time key's hash (§5.16.7, "Join-time key").
    #[serde(with = "crate::serde_util::lower_hex_32")]
    pub join_key_hash: [u8; 32],
    /// `operator_set_hash` over the operator set and the host assignments in
    /// force (§5.16.4).
    #[serde(with = "crate::serde_util::lower_hex_32")]
    pub operator_set_hash: [u8; 32],
    /// The genesis record's `creator` in its text form.
    #[serde(with = "crate::serde_util::identifier_text")]
    pub creator_did: Identifier,
    /// The genesis record's `created_at_secs`, at most 2^53 − 1.
    pub creation_timestamp_secs: u64,
    /// The genesis `ttl` in whole seconds, `null` for none; required on the
    /// wire.
    #[serde(deserialize_with = "required_option_u64")]
    pub ttl_secs: Option<u64>,
    /// 0 = `NoPromotion`, 1 = `Promotable`.
    pub promotion_policy: u8,
    /// 0 = `Encrypted`, 1 = `Broadcast`.
    pub context_mode: u8,
    /// SHA-256 of the RFC 8785 form of the governance policy in effect.
    #[serde(with = "crate::serde_util::lower_hex_32")]
    pub governance_policy_hash: [u8; 32],
    /// 0 = `Immutable`, 1 = `Governed`.
    pub ceiling_policy: u8,
    /// SHA-256 of the RFC 8785 form of the capability ceiling in effect.
    #[serde(with = "crate::serde_util::lower_hex_32")]
    pub ceiling_hash: [u8; 32],
    /// SHA-256 of the RFC 8785 form of the economic policy in effect, or of
    /// `null`.
    #[serde(with = "crate::serde_util::lower_hex_32")]
    pub economic_policy_hash: [u8; 32],
    /// SHA-256 of the RFC 8785 form of the ten-member governance state.
    #[serde(with = "crate::serde_util::lower_hex_32")]
    pub governance_state_hash: [u8; 32],
    /// SHA-256 of the 72-byte log head body.
    #[serde(with = "crate::serde_util::lower_hex_32")]
    pub log_head_hash: [u8; 32],
    /// The epoch the latest binding Commit created, 0 when none has.
    pub binding_epoch: u64,
    /// "Governance epoch": advances when a Commit's acting identity differs
    /// from `governance_actor`.
    pub governance_epoch: u64,
    /// The acting identity of the Commit that last advanced
    /// `governance_epoch`, `null` before any has; required on the wire.
    #[serde(with = "crate::serde_util::identifier_text_option")]
    pub governance_actor: Option<Identifier>,
    /// 1 after an Update of the context leaf alone, 0 after every other
    /// Commit.
    pub context_update_run: u8,
    /// SHA-256 of the RFC 8785 form of the key positions.
    #[serde(with = "crate::serde_util::lower_hex_32")]
    pub key_positions_hash: [u8; 32],
    /// The parents' context identifiers in ascending byte order; empty for a
    /// root context.
    pub parent_context_ids: Vec<ContextId>,
    /// SHA-256 of the RFC 8785 form of the genesis `c`'s `parents`, `null`
    /// for a root context; the shared
    /// [`parent_governance_hash`](super::group_context_extension::parent_governance_hash)
    /// computes it.
    #[serde(with = "crate::serde_util::option_lower_hex_32")]
    pub parent_governance_hash: Option<[u8; 32]>,
}

impl ScpContextExtension {
    /// The extension's RFC 8785 bytes, the `0xFF02` `ExtensionData`.
    ///
    /// # Errors
    ///
    /// [`ScpContextBindingError::SerializationFailed`] when a member has no
    /// RFC 8785 form, an integer above 2^53 − 1 included.
    pub fn to_canonical_bytes(&self) -> Result<Vec<u8>, ScpContextBindingError> {
        crate::jcs::to_vec(self, crate::jcs::IntegerBound::Safe)
            .map_err(ScpContextBindingError::SerializationFailed)
    }

    /// Decodes `bytes`, refusing any member out of range and any bytes that
    /// are not the RFC 8785 form of the value they decode to ("Serialization":
    /// "A member rejects an extension that writes any member in another
    /// form").
    ///
    /// # Errors
    ///
    /// [`ScpContextBindingError::DeserializationFailed`] for bytes that omit
    /// a member or write one in another type or form, the error of
    /// [`Self::check_value_ranges`], or
    /// [`ScpContextBindingError::NotCanonicalForm`].
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, ScpContextBindingError> {
        let extension: Self = serde_json::from_slice(bytes)
            .map_err(|e| ScpContextBindingError::DeserializationFailed(e.to_string()))?;
        extension.check_value_ranges()?;
        if extension.to_canonical_bytes()? != bytes {
            return Err(ScpContextBindingError::NotCanonicalForm);
        }
        Ok(extension)
    }

    /// Checks every member whose value "Serialization" bounds beyond its
    /// JSON type: `creation_timestamp_secs`, `ttl_secs`, `binding_epoch` and
    /// `governance_epoch` at most 2^53 − 1; `promotion_policy`,
    /// `context_mode`, `ceiling_policy` and `context_update_run` 0 or 1;
    /// `context_id` and each of `parent_context_ids` in the context
    /// identifier's text form (§5.16.6); and `parent_context_ids` in
    /// ascending byte order with no repeat, empty exactly when
    /// `parent_governance_hash` is `null` (rules 5 and 6).
    ///
    /// # Errors
    ///
    /// The variant of [`ScpContextBindingError`] naming the first member
    /// that breaks its rule, in that order:
    /// [`ScpContextBindingError::ContextIdNotTextForm`] for an identifier and
    /// [`ScpContextBindingError::ParentStructureInvalid`] for the order or
    /// the root and child pairing.
    pub fn check_value_ranges(&self) -> Result<(), ScpContextBindingError> {
        check_creation_timestamp_range(self.creation_timestamp_secs)?;
        if let Some(value) = self.ttl_secs
            && value > MAX_TTL_SECS
        {
            return Err(ScpContextBindingError::TtlOutOfRange { value });
        }
        for (member, value) in [
            ("binding_epoch", self.binding_epoch),
            ("governance_epoch", self.governance_epoch),
        ] {
            if value > MAX_EXTENSION_EPOCH {
                return Err(ScpContextBindingError::EpochOutOfRange { member, value });
            }
        }
        if self.promotion_policy > 1 {
            return Err(ScpContextBindingError::PromotionPolicyOutOfRange {
                value: self.promotion_policy,
            });
        }
        if self.context_mode > 1 {
            return Err(ScpContextBindingError::ContextModeOutOfRange {
                value: self.context_mode,
            });
        }
        for (member, value) in [
            ("ceiling_policy", self.ceiling_policy),
            ("context_update_run", self.context_update_run),
        ] {
            if value > 1 {
                return Err(ScpContextBindingError::FlagOutOfRange { member, value });
            }
        }
        if !is_context_id_text_form(&self.context_id) {
            return Err(ScpContextBindingError::ContextIdNotTextForm {
                member: "context_id",
            });
        }
        if !self
            .parent_context_ids
            .iter()
            .all(|id| is_context_id_text_form(id))
        {
            return Err(ScpContextBindingError::ContextIdNotTextForm {
                member: "parent_context_ids",
            });
        }
        check_parent_structure(
            &self.parent_context_ids,
            self.parent_governance_hash.as_ref(),
        )
    }

    /// The eight members a running context owns.
    #[must_use]
    pub const fn running_fields(&self) -> RunningFields {
        RunningFields {
            genesis_hash: self.genesis_hash,
            context_leaf_index: self.context_leaf_index,
            context_leaf_key: self.context_leaf_key,
            join_key_hash: self.join_key_hash,
            operator_set_hash: self.operator_set_hash,
            governance_epoch: self.governance_epoch,
            governance_actor: self.governance_actor,
            context_update_run: self.context_update_run,
        }
    }
}

/// Whether `id` is a context identifier's text form, `"ctx-"` followed by 64
/// lowercase hexadecimal characters (§5.16.6 "Context identifier").
fn is_context_id_text_form(id: &str) -> bool {
    id.strip_prefix("ctx-").is_some_and(|digest| {
        digest.len() == 64
            && digest
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    })
}

/// Deserializes an `Option<u64>` member with no default, so bytes that omit
/// it do not decode (rule 1); `null` reads as `None`.
fn required_option_u64<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<u64>, D::Error> {
    Option::<u64>::deserialize(deserializer)
}

/// A [`ContextLeafKey`] as a JSON string of 66 lowercase hexadecimal
/// characters, read only from that form and only when the bytes are a
/// compressed P-256 point.
mod context_leaf_key_hex {
    use super::{ContextLeafKey, Deserializer, Serializer, Visitor, de, fmt};

    /// The length of the hexadecimal form of 33 bytes.
    const HEX_LEN: usize = 66;

    pub(super) fn serialize<S: Serializer>(
        key: &ContextLeafKey,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&hex::encode(key.as_bytes()))
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<ContextLeafKey, D::Error> {
        deserializer.deserialize_str(LowerHexPoint)
    }

    struct LowerHexPoint;

    impl Visitor<'_> for LowerHexPoint {
        type Value = ContextLeafKey;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("66 lowercase hexadecimal characters of a compressed P-256 point")
        }

        fn visit_str<E: de::Error>(self, text: &str) -> Result<ContextLeafKey, E> {
            if text.len() != HEX_LEN {
                return Err(E::invalid_length(text.len(), &self));
            }
            if !text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
                return Err(E::invalid_value(de::Unexpected::Str(text), &self));
            }
            let mut bytes = [0u8; 33];
            hex::decode_to_slice(text, &mut bytes).map_err(E::custom)?;
            ContextLeafKey::new(bytes).map_err(E::custom)
        }
    }
}

// ---------------------------------------------------------------------------
// Running-context fields
// ---------------------------------------------------------------------------

/// The eight members of the `0xFF02` extension a running context owns
/// (§5.16.3 "Group context fields", §5.13.3 "Governance epoch" and "Context
/// update run").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RunningFields {
    /// `genesis_hash`, which no Commit changes.
    pub genesis_hash: [u8; 32],
    /// `context_leaf_index`.
    pub context_leaf_index: u32,
    /// `context_leaf_key`.
    pub context_leaf_key: ContextLeafKey,
    /// `join_key_hash`, which no Commit changes (§5.16.7, "Join-time key").
    pub join_key_hash: [u8; 32],
    /// `operator_set_hash`.
    pub operator_set_hash: [u8; 32],
    /// `governance_epoch`.
    pub governance_epoch: u64,
    /// `governance_actor`.
    pub governance_actor: Option<Identifier>,
    /// `context_update_run`, 0 or 1.
    pub context_update_run: u8,
}

/// What a context-leaf replacement sets (§5.16.3 "Replacement"): the host
/// key that attests the new context leaf.
///
/// It carries no leaf index. The replacement is the context leaf's own
/// `UpdatePath`, which replaces the committer's leaf in place (RFC 9420
/// §12.4), so `context_leaf_index` keeps its value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContextLeafReplacement {
    /// The host key that attests the new context leaf.
    pub context_leaf_key: ContextLeafKey,
}

/// Whether the chain holds a move record or a host-change record after the
/// Commit that set `context_update_run` to 1 (§5.13.3 "Context update
/// run").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordAfterUpdate {
    /// No such record.
    NoneHeld,
    /// A move record or a host-change record.
    MoveOrHostChange,
}

/// The kind of a Commit a context leaf authors (§5.16.3 "What it authors").
///
/// Every kind but the founding Commit may carry a context-leaf replacement
/// (§5.16.3 "Replacement"); an Update of the context leaf alone always
/// carries one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContextLeafCommitKind {
    /// The founding Commit at position 2, which replaces no context leaf.
    Founding,
    /// The executing Commit of an approved governance action; it acts as
    /// `proposer` ("Governance epoch").
    Executing {
        /// The approved proposal's proposer.
        proposer: Identifier,
        /// The replacement the Commit's `UpdatePath` carries, if any.
        replacement: Option<ContextLeafReplacement>,
    },
    /// A consequence Commit.
    Consequence {
        /// The replacement the Commit's `UpdatePath` carries, if any.
        replacement: Option<ContextLeafReplacement>,
    },
    /// The TTL-close Commit.
    TtlClose {
        /// The replacement the Commit's `UpdatePath` carries, if any.
        replacement: Option<ContextLeafReplacement>,
    },
    /// An Update of the context leaf alone, which replaces it (§5.16.3
    /// "Replacement").
    UpdateAlone {
        /// What the replacement sets.
        replacement: ContextLeafReplacement,
        /// Whether a move or host-change record lies after the Commit that
        /// set `context_update_run` to 1.
        record_after_update: RecordAfterUpdate,
    },
    /// A re-seat Commit on a recovered identity's signed request.
    Reseat {
        /// The replacement the Commit's `UpdatePath` carries, if any.
        replacement: Option<ContextLeafReplacement>,
    },
}

/// A Commit a context leaf authors, with what rule 11 reads to derive its
/// `operator_set_hash`.
#[derive(Debug, Clone, Copy)]
pub struct ContextLeafCommit<'a> {
    /// The Commit's kind.
    pub kind: ContextLeafCommitKind,
    /// The Commit's chain position.
    pub position: u64,
    /// The context's operator set. An operator change, the one Commit that
    /// would change it, is held (§5.16.3, §5.16.4).
    pub operator_set: &'a OperatorSet,
    /// The host assignments in force at `position`, one per operator in
    /// operator order.
    pub assignments_in_force: &'a [AssignmentInForce],
}

/// Who authors a Commit, which decides what rule 11 derives for it.
#[derive(Debug, Clone, Copy)]
pub enum CommitAuthor<'a> {
    /// A member's Commit; it acts as the identity its committer's leaf binds.
    Member {
        /// The identity the committer's leaf binds.
        acting: Identifier,
    },
    /// A Commit the context leaf authors.
    ContextLeaf(ContextLeafCommit<'a>),
}

/// Why [`expected_running_fields`] derives no value. No variant carries
/// bytes from the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RunningFieldsDerivationError {
    /// An Update of the context leaf alone follows another with no move
    /// record or host-change record between them (§5.13.3 "Context update
    /// run"); every member rejects it.
    #[error(
        "an Update of the context leaf alone follows another with no move or host change between"
    )]
    ConsecutiveContextUpdate,
    /// The Commit's acting identity would advance `governance_epoch` past
    /// [`MAX_EXTENSION_EPOCH`], a value no extension carries.
    #[error("governance_epoch is at 2^53 - 1 and cannot advance")]
    GovernanceEpochExhausted,
    /// The assignments in force are of another context than `genesis_hash`.
    #[error("the assignments in force are of another context")]
    AssignmentsOfAnotherContext,
    /// The assignments in force are for another position than the Commit's.
    #[error("the assignments in force are for position {assignments}, the Commit is at {commit}")]
    AssignmentsAtAnotherPosition {
        /// The Commit's position.
        commit: u64,
        /// The position the assignments are in force at.
        assignments: u64,
    },
    /// `operator_set_hash` refuses the operator set and assignments.
    #[error("operator_set_hash: {0}")]
    OperatorSet(GenesisRecordError),
}

/// Derives the running-context fields of the extension a Commit must
/// carry, from `pre`, those of the group context it replaces (rule 11).
///
/// - `genesis_hash` and `join_key_hash` are unchanged: no Commit changes
///   either (rule 11; §5.16.7, "Join-time key").
/// - `context_leaf_index` is unchanged: a replacement replaces the context
///   leaf in place. `context_leaf_key` is unchanged except as a Commit's
///   context-leaf replacement sets it (§5.16.3 "Replacement").
/// - `operator_set_hash` is unchanged for a member's Commit, and for a
///   Commit the context leaf authors is computed over the operator set and
///   the assignments in force at that Commit's position (§5.16.4).
/// - A Commit whose acting identity differs from `governance_actor` adds one
///   to `governance_epoch` and sets `governance_actor` to it; every other
///   Commit leaves both ("Governance epoch").
/// - `context_update_run` is 1 after an Update of the context leaf alone and
///   0 after every other Commit ("Context update run").
///
/// # Errors
///
/// [`RunningFieldsDerivationError::ConsecutiveContextUpdate`] for an Update
/// of the context leaf alone while `pre.context_update_run` is 1 and no
/// move or host-change record lies after the Commit that set it;
/// [`RunningFieldsDerivationError::GovernanceEpochExhausted`],
/// [`RunningFieldsDerivationError::AssignmentsOfAnotherContext`],
/// [`RunningFieldsDerivationError::AssignmentsAtAnotherPosition`], or
/// [`RunningFieldsDerivationError::OperatorSet`].
pub fn expected_running_fields(
    pre: &RunningFields,
    commit: &CommitAuthor<'_>,
) -> Result<RunningFields, RunningFieldsDerivationError> {
    let mut next = *pre;
    next.context_update_run = 0;
    let acting = match commit {
        CommitAuthor::Member { acting } => Some(*acting),
        CommitAuthor::ContextLeaf(leaf) => {
            next.operator_set_hash = in_force_hash(pre, leaf)?;
            let (acting, replacement) = match leaf.kind {
                ContextLeafCommitKind::Founding => (None, None),
                ContextLeafCommitKind::Executing {
                    proposer,
                    replacement,
                } => (Some(proposer), replacement),
                ContextLeafCommitKind::Consequence { replacement }
                | ContextLeafCommitKind::TtlClose { replacement }
                | ContextLeafCommitKind::Reseat { replacement } => (None, replacement),
                ContextLeafCommitKind::UpdateAlone {
                    replacement,
                    record_after_update,
                } => {
                    if pre.context_update_run == 1
                        && record_after_update == RecordAfterUpdate::NoneHeld
                    {
                        return Err(RunningFieldsDerivationError::ConsecutiveContextUpdate);
                    }
                    next.context_update_run = 1;
                    (None, Some(replacement))
                }
            };
            if let Some(replacement) = replacement {
                next.context_leaf_key = replacement.context_leaf_key;
            }
            acting
        }
    };
    if let Some(acting) = acting
        && pre.governance_actor != Some(acting)
    {
        if pre.governance_epoch >= MAX_EXTENSION_EPOCH {
            return Err(RunningFieldsDerivationError::GovernanceEpochExhausted);
        }
        next.governance_epoch = pre.governance_epoch + 1;
        next.governance_actor = Some(acting);
    }
    Ok(next)
}

/// `operator_set_hash` over `leaf`'s operator set and assignments in force,
/// after checking that they are `pre`'s context's at `leaf`'s position.
fn in_force_hash(
    pre: &RunningFields,
    leaf: &ContextLeafCommit<'_>,
) -> Result<[u8; 32], RunningFieldsDerivationError> {
    if let Some(first) = leaf.assignments_in_force.first() {
        if first.genesis_hash() != &pre.genesis_hash {
            return Err(RunningFieldsDerivationError::AssignmentsOfAnotherContext);
        }
        if first.position() != leaf.position {
            return Err(RunningFieldsDerivationError::AssignmentsAtAnotherPosition {
                commit: leaf.position,
                assignments: first.position(),
            });
        }
    }
    operator_set_hash(leaf.operator_set, leaf.assignments_in_force)
        .map_err(RunningFieldsDerivationError::OperatorSet)
}

/// One running-context member of the `0xFF02` extension.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunningField {
    /// `genesis_hash`.
    GenesisHash,
    /// `context_leaf_index`.
    ContextLeafIndex,
    /// `context_leaf_key`.
    ContextLeafKey,
    /// `join_key_hash`.
    JoinKeyHash,
    /// `operator_set_hash`.
    OperatorSetHash,
    /// `governance_epoch`.
    GovernanceEpoch,
    /// `governance_actor`.
    GovernanceActor,
    /// `context_update_run`.
    ContextUpdateRun,
}

impl RunningField {
    /// The member's name in the extension.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::GenesisHash => "genesis_hash",
            Self::ContextLeafIndex => "context_leaf_index",
            Self::ContextLeafKey => "context_leaf_key",
            Self::JoinKeyHash => "join_key_hash",
            Self::OperatorSetHash => "operator_set_hash",
            Self::GovernanceEpoch => "governance_epoch",
            Self::GovernanceActor => "governance_actor",
            Self::ContextUpdateRun => "context_update_run",
        }
    }
}

impl fmt::Display for RunningField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// A Commit commits a running-context member other than rule 11 derives.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the Commit sets {field} to a value rule 11 does not derive")]
pub struct RunningFieldError {
    /// The first differing member in the order [`check_running_fields`]
    /// compares them.
    pub field: RunningField,
}

impl RunningFieldError {
    /// The reason a running context refuses a member Commit with this
    /// error: 6 for `context_leaf_index`, `context_leaf_key`,
    /// `join_key_hash` and `operator_set_hash`, the reserved fields of
    /// §5.16.3, and 11 for every other member, under rule 11's "a running
    /// context refuses one with reason 11".
    #[must_use]
    pub const fn refusal_reason(&self) -> RefusalReason {
        match self.field {
            RunningField::ContextLeafIndex
            | RunningField::ContextLeafKey
            | RunningField::JoinKeyHash
            | RunningField::OperatorSetHash => RefusalReason::ContextLeaf,
            RunningField::GenesisHash
            | RunningField::GovernanceEpoch
            | RunningField::GovernanceActor
            | RunningField::ContextUpdateRun => RefusalReason::Malformed,
        }
    }
}

/// Checks that `committed`, the running-context members of the extension a
/// Commit's `GroupContextExtensions` proposal carries, equal `expected`,
/// those [`expected_running_fields`] derives (rule 11).
///
/// It compares the four reserved fields of §5.16.3 first and then the
/// others, each group in the order §5.13.3 lists them, so a Commit that
/// changes members of both groups gets reason 6, the lowest that applies
/// (§5.16.3 "Reserved fields").
///
/// # Errors
///
/// [`RunningFieldError`] naming the first differing member in that order.
pub fn check_running_fields(
    expected: &RunningFields,
    committed: &RunningFields,
) -> Result<(), RunningFieldError> {
    let differs = [
        (
            RunningField::ContextLeafIndex,
            expected.context_leaf_index != committed.context_leaf_index,
        ),
        (
            RunningField::ContextLeafKey,
            expected.context_leaf_key != committed.context_leaf_key,
        ),
        (
            RunningField::JoinKeyHash,
            expected.join_key_hash != committed.join_key_hash,
        ),
        (
            RunningField::OperatorSetHash,
            expected.operator_set_hash != committed.operator_set_hash,
        ),
        (
            RunningField::GenesisHash,
            expected.genesis_hash != committed.genesis_hash,
        ),
        (
            RunningField::GovernanceEpoch,
            expected.governance_epoch != committed.governance_epoch,
        ),
        (
            RunningField::GovernanceActor,
            expected.governance_actor != committed.governance_actor,
        ),
        (
            RunningField::ContextUpdateRun,
            expected.context_update_run != committed.context_update_run,
        ),
    ];
    differs
        .into_iter()
        .find_map(|(field, differs)| differs.then_some(RunningFieldError { field }))
        .map_or(Ok(()), Err)
}

#[cfg(test)]
mod tests;
