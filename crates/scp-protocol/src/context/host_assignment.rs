//! A host assignment: an operator's `#active`-signed statement of the host
//! key and host wrapping key one context runs under.
//!
//! Source: `05-contexts.md` §5.16.5 "Host assignment":
//!
//! ```text
//! assignment_digest = SHA-256("SCP-CONTEXT-HOST-ASSIGN-V1:" ‖ genesis_hash (32) ‖ operator (32) ‖ BE64(assign_seq)
//!                             ‖ host_key (33) ‖ host_wrap_key (33) ‖ key_state_head (32))
//! assignment        = operator ‖ BE64(assign_seq) ‖ host_key ‖ host_wrap_key ‖ key_state_head ‖ signature (64)
//! ```

use std::time::SystemTime;

use scp_crypto::p256::{P256Error, P256PublicKey, SIGNATURE_LEN, verify_prehash_strict};
use scp_did::{EntryRole, Identifier, KeyCondition};
use scp_kel::{ChainView, ResolvedState};
use sha2::{Digest, Sha256};

use super::acceptance::OperatorStates;
use super::context_record::ContextRecord;
use super::genesis::{MAX_OPERATORS, OperatorSet, ReaderGenesis};
use super::submission::HeldGenesis;
use crate::bytes::Reader;
use crate::crypto::anchored_key::{
    AnchoredKey, AnchoredKeyError, FreshState, active_at, current_active, listed_host_wrap_key,
};

/// The domain separator of `assignment_digest`.
pub const HOST_ASSIGN_TAG: &[u8; 27] = b"SCP-CONTEXT-HOST-ASSIGN-V1:";

/// The length of an `assignment`: `operator`, `BE64(assign_seq)`,
/// `host_key`, `host_wrap_key`, `key_state_head` and `signature`.
pub const HOST_ASSIGNMENT_LEN: usize = 202;

const _: () = assert!(32 + 8 + 33 + 33 + 32 + SIGNATURE_LEN == HOST_ASSIGNMENT_LEN);

/// A SEC1 compressed P-256 point.
///
/// Only [`Self::new`], which runs [`P256PublicKey::from_sec1`] on the 33
/// bytes, and the conversion from a [`P256PublicKey`] build one, so a host
/// assignment's two keys are points whatever code builds it:
///
/// ```compile_fail,E0308
/// use scp_protocol::context::HostAssignment;
/// fn with_raw_key(mut assignment: HostAssignment, raw: [u8; 33]) -> HostAssignment {
///     assignment.host_key = raw;
///     assignment
/// }
/// ```
///
/// ```
/// use scp_protocol::context::{CompressedPoint, HostAssignment, NotACompressedPoint};
/// fn with_key(mut assignment: HostAssignment, raw: [u8; 33]) -> Result<HostAssignment, NotACompressedPoint> {
///     assignment.host_key = CompressedPoint::new(raw)?;
///     Ok(assignment)
/// }
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CompressedPoint([u8; 33]);

/// Bytes that are no SEC1 compressed P-256 point.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
#[error("the bytes are not a SEC1 compressed P-256 point")]
pub struct NotACompressedPoint;

impl CompressedPoint {
    /// `bytes` as a point.
    ///
    /// # Errors
    ///
    /// [`NotACompressedPoint`] when `bytes` is no SEC1 compressed P-256
    /// point.
    pub fn new(bytes: [u8; 33]) -> Result<Self, NotACompressedPoint> {
        P256PublicKey::from_sec1(&bytes).map_err(|_| NotACompressedPoint)?;
        Ok(Self(bytes))
    }

    /// The point's 33 bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 33] {
        &self.0
    }
}

impl From<&P256PublicKey> for CompressedPoint {
    fn from(key: &P256PublicKey) -> Self {
        Self(key.to_compressed())
    }
}

impl std::ops::Deref for CompressedPoint {
    type Target = [u8; 33];

    fn deref(&self) -> &[u8; 33] {
        &self.0
    }
}

impl AsRef<[u8]> for CompressedPoint {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl PartialEq<[u8; 33]> for CompressedPoint {
    fn eq(&self, other: &[u8; 33]) -> bool {
        self.0 == *other
    }
}

impl PartialEq<CompressedPoint> for [u8; 33] {
    fn eq(&self, other: &CompressedPoint) -> bool {
        *self == other.0
    }
}

/// A host assignment as its bytes carry it.
///
/// Its fields are public because every value of them is a well-formed
/// assignment, its two keys points by their type; whether one counts is
/// what a reader's check decides.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct HostAssignment {
    /// The operator whose `#active` key signs the assignment.
    pub operator: Identifier,
    /// The operator's sequence for its assignments in this context.
    pub assign_seq: u64,
    /// The host key.
    pub host_key: CompressedPoint,
    /// The host wrapping key listed beside `host_key`.
    pub host_wrap_key: CompressedPoint,
    /// The preimage digest of the operator's key-event log event whose
    /// `#active` key signs.
    pub key_state_head: [u8; 32],
    /// The signature over `assignment_digest`.
    pub signature: [u8; SIGNATURE_LEN],
}

/// The key field of an assignment that does not decode as a P-256 point.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AssignmentKeyField {
    /// `host_key`.
    HostKey,
    /// `host_wrap_key`.
    HostWrapKey,
}

/// Why an assignment is void for a reader (`05-contexts.md` §5.16.5 "Host
/// assignment").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VoidCause {
    /// `key_state_head` is not an event on the reader's adopted key-event
    /// log.
    HeadNotOnChain,
    /// The event at sequence `at`, after `key_state_head`, lists the signing
    /// `#active` key in a condition other than `Current`.
    ActiveKeyDropped {
        /// The event's sequence.
        at: u64,
    },
    /// The `RootRecovery` at sequence `at` follows `key_state_head`.
    RootRecovered {
        /// The recovery's sequence.
        at: u64,
    },
}

/// Why bytes are not an assignment, or why an assignment does not count for
/// a reader.
///
/// No variant carries bytes from the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum HostAssignmentError {
    /// The bytes are not 202 long.
    #[error("an assignment is 202 bytes, not {0}")]
    Length(usize),
    /// A key field does not decode as a P-256 point.
    #[error("{0:?} is not a P-256 point")]
    NotAPoint(AssignmentKeyField),
    /// The operator's key could not be read from the key state handed in.
    #[error("operator key: {0}")]
    Key(#[from] AnchoredKeyError),
    /// The signature does not verify under the operator's `#active` key.
    #[error("assignment signature: {0}")]
    Signature(#[from] P256Error),
    /// The operator's key state at `key_state_head` lists `host_key` in a
    /// `Host` entry whose host wrapping key is not `host_wrap_key`.
    #[error("the operator's host entry lists another host wrapping key")]
    HostPairNotListed,
    /// The assignment is void for this reader.
    #[error("the assignment is void: {0:?}")]
    Void(VoidCause),
}

impl HostAssignment {
    /// The assignment's 202 bytes.
    #[must_use]
    pub const fn encode(&self) -> [u8; HOST_ASSIGNMENT_LEN] {
        let mut out = [0u8; HOST_ASSIGNMENT_LEN];
        let (operator, rest) = out.split_at_mut(32);
        operator.copy_from_slice(self.operator.as_bytes());
        let (assign_seq, rest) = rest.split_at_mut(8);
        assign_seq.copy_from_slice(&self.assign_seq.to_be_bytes());
        let (host_key, rest) = rest.split_at_mut(33);
        host_key.copy_from_slice(self.host_key.as_bytes());
        let (host_wrap_key, rest) = rest.split_at_mut(33);
        host_wrap_key.copy_from_slice(self.host_wrap_key.as_bytes());
        let (key_state_head, signature) = rest.split_at_mut(32);
        key_state_head.copy_from_slice(&self.key_state_head);
        signature.copy_from_slice(&self.signature);
        out
    }

    /// Reads an assignment from exactly 202 bytes whose two keys decode as
    /// P-256 points.
    ///
    /// # Errors
    ///
    /// [`HostAssignmentError::Length`] for any other length, and
    /// [`HostAssignmentError::NotAPoint`] naming the first key field that
    /// is no point.
    pub fn decode(bytes: &[u8]) -> Result<Self, HostAssignmentError> {
        let exact: &[u8; HOST_ASSIGNMENT_LEN] = bytes
            .try_into()
            .map_err(|_| HostAssignmentError::Length(bytes.len()))?;
        let mut reader = Reader::new(exact);
        let length = || HostAssignmentError::Length(bytes.len());
        Ok(Self {
            operator: Identifier::from_bytes(reader.array().ok_or_else(length)?),
            assign_seq: reader.be64().ok_or_else(length)?,
            host_key: CompressedPoint::new(reader.array().ok_or_else(length)?)
                .map_err(|_| HostAssignmentError::NotAPoint(AssignmentKeyField::HostKey))?,
            host_wrap_key: CompressedPoint::new(reader.array().ok_or_else(length)?)
                .map_err(|_| HostAssignmentError::NotAPoint(AssignmentKeyField::HostWrapKey))?,
            key_state_head: reader.array().ok_or_else(length)?,
            signature: reader.array().ok_or_else(length)?,
        })
    }

    /// Whether `other` is this assignment: their `assignment_digest` values
    /// for `genesis_hash` are equal, since the digest covers every field
    /// but the signature (`05-contexts.md` §5.16.5 "Host assignment"). An
    /// assignment signed again over the same fields is the same assignment.
    #[must_use]
    pub fn is_same_assignment(&self, other: &Self, genesis_hash: &[u8; 32]) -> bool {
        self.assignment_digest(genesis_hash) == other.assignment_digest(genesis_hash)
    }

    /// `assignment_digest` for the context `genesis_hash`, which the
    /// operator's `#active` key signs.
    ///
    /// `05-contexts.md` §5.16.5 hashes the 32-byte `host_key_id` and
    /// `host_wrap_key_id`. The code still holds both keys in their P-256
    /// form, as spec 25 prints them until the code changes, so the digest
    /// hashes the 33-byte compressed host key and host wrapping key.
    // Stub — see PQ-015
    #[must_use]
    pub fn assignment_digest(&self, genesis_hash: &[u8; 32]) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(HOST_ASSIGN_TAG);
        hasher.update(genesis_hash);
        hasher.update(self.operator.as_bytes());
        hasher.update(self.assign_seq.to_be_bytes());
        hasher.update(self.host_key);
        hasher.update(self.host_wrap_key);
        hasher.update(self.key_state_head);
        hasher.finalize().into()
    }

    /// Accepts this assignment as its operator's current assignment in the
    /// context `genesis`: the assignment is not void, its signing `#active`
    /// key is the one `Current` at `operator_state`'s head and its signature
    /// verifies in low-S form, and `host_key` and `host_wrap_key` are one
    /// `Current` host-role entry of the operator's key state at
    /// `key_state_head` (`05-contexts.md` §5.16.5 "Host assignment").
    /// `operator_state` passed the freshness check (§9.7.1), so a key a
    /// later event dropped is not read as `Current` from an old state.
    ///
    /// The void test runs before the signature, so an assignment whose head
    /// is off the reader's log, or whose signing `#active` key a later event
    /// dropped, reports why it is void and not a failed signature.
    ///
    /// # Errors
    ///
    /// [`HostAssignmentError::Key`] when `operator_state` is another
    /// identity's or lists no single `#active` key on P-256 at its head, or
    /// when the host key is not `Current` in a host role at `key_state_head`;
    /// [`HostAssignmentError::Void`] naming why the assignment is void;
    /// [`HostAssignmentError::Signature`] when the signature fails under the
    /// current `#active` key; and [`HostAssignmentError::HostPairNotListed`]
    /// when the host entry lists another host wrapping key.
    pub fn accept_current(
        &self,
        genesis: ReaderGenesis<'_>,
        operator_state: &FreshState<'_, ResolvedState>,
    ) -> Result<VerifiedAssignment, HostAssignmentError> {
        self.accept_current_in(genesis.genesis_hash(), operator_state)
    }

    /// [`Self::accept_current`] for the context `genesis_hash` over any
    /// chain a [`ChainView`] reads, checked fresh: the one body a reader's
    /// acceptance and a node's admission of a node-list record both run
    /// (`09-security-model.md` §9.6.3 step 2).
    pub(crate) fn accept_current_in<S: ChainView + ?Sized>(
        &self,
        genesis_hash: &[u8; 32],
        fresh: &FreshState<'_, S>,
    ) -> Result<VerifiedAssignment, HostAssignmentError> {
        let key = current_active(fresh, &self.operator)?;
        let operator_state = fresh.state();
        let order = self
            .order(operator_state)
            .ok_or(HostAssignmentError::Void(VoidCause::HeadNotOnChain))?;
        if let Some(cause) = void_cause(self, operator_state)? {
            return Err(HostAssignmentError::Void(cause));
        }
        self.check_signature(&key, genesis_hash)?;
        self.listed_pair(operator_state)?;
        Ok(VerifiedAssignment {
            assignment: *self,
            order,
            genesis_hash: *genesis_hash,
        })
    }

    /// Verifies this assignment as log-anchored evidence that a start,
    /// host-change or move record, founding evidence, or an equivocation or
    /// drop proof carries: its signing `#active` key is the one `Current` at
    /// `key_state_head`, whether or not a later event marks that key
    /// `Compromised`, its signature verifies in low-S form, and its host pair
    /// is one host-role entry there. A later event that voids the assignment
    /// leaves it in force at the carrying record's position, so no void test
    /// runs (`05-contexts.md` §5.16.5 "Host assignment").
    ///
    /// # Errors
    ///
    /// [`HostAssignmentError::Key`], [`HostAssignmentError::Signature`] and
    /// [`HostAssignmentError::HostPairNotListed`], as for
    /// [`Self::accept_current`], read at `key_state_head`.
    pub fn verify_anchored(
        &self,
        genesis: &HeldGenesis,
        operator_state: &ResolvedState,
        now: SystemTime,
    ) -> Result<AnchoredAssignment, HostAssignmentError> {
        let key = match FreshState::check(operator_state, now)
            .and_then(|fresh| active_at(&fresh, &self.operator, &self.key_state_head))?
        {
            AnchoredKey::Uncompromised(key) | AnchoredKey::Compromised { key, .. } => key,
        };
        self.check_signature(&key, genesis.genesis_hash())?;
        self.listed_pair(operator_state)?;
        Ok(AnchoredAssignment {
            assignment: *self,
            genesis_hash: *genesis.genesis_hash(),
        })
    }

    /// The assignment's order for a reader of `operator_state`: the position
    /// of its `key_state_head` on that log first, and `assign_seq` second
    /// (`05-contexts.md` §5.16.5 "Host assignment"), or `None` when the head
    /// is not on the log. Every comparison of two assignments' order reads
    /// it.
    pub(crate) fn order<S: ChainView + ?Sized>(&self, operator_state: &S) -> Option<(u64, u64)> {
        operator_state
            .sequence_of(&self.key_state_head)
            .ok()
            .map(|sequence| (sequence, self.assign_seq))
    }

    /// The one signature check of every verifier: the signature verifies in
    /// low-S form over `assignment_digest` of `genesis_hash` under `key`.
    fn check_signature(
        &self,
        key: &P256PublicKey,
        genesis_hash: &[u8; 32],
    ) -> Result<(), HostAssignmentError> {
        verify_prehash_strict(key, &self.assignment_digest(genesis_hash), &self.signature)?;
        Ok(())
    }

    /// The host-role entry of `host_key` at `key_state_head`, when it lists
    /// `host_wrap_key`. A later `Compromised` mark on the host key does not
    /// bear on the assignment; record signatures under that key read it.
    fn listed_pair<S: ChainView + ?Sized>(
        &self,
        operator_state: &S,
    ) -> Result<(), HostAssignmentError> {
        let wrap_key = listed_host_wrap_key(
            operator_state,
            &self.operator,
            &self.key_state_head,
            &self.host_key,
        )?;
        if wrap_key != self.host_wrap_key {
            return Err(HostAssignmentError::HostPairNotListed);
        }
        Ok(())
    }
}

/// Why `assignment` is void for a reader, or `None` when it is not.
///
/// `operator_state` is the reader's adopted key-event log for the operator
/// (`05-contexts.md` §5.16.5 "Host assignment"). The assignment is void when
/// its `key_state_head` is not on the log, when an event after
/// `key_state_head` lists the signing `#active` key (the one the key state
/// at `key_state_head` lists `Current`) in a condition other than `Current`,
/// or when a `RootRecovery` follows `key_state_head`. A key's drop is final
/// (`09-security-model.md` §9.7.4.2 R3), so an assignment void because a
/// later event dropped its signing `#active` key stays void.
///
/// This function is the one reader of the two key-event-log lookups the
/// void rule needs; `crates/scp-testing/tests/void_reader_callers.rs`
/// fails on any other caller outside scp-kel's tests.
///
/// # Errors
///
/// [`AnchoredKeyError::IdentityMismatch`] when `operator_state` is another
/// identity's, checked before any read; it is the only error.
pub fn void_cause<S: ChainView + ?Sized>(
    assignment: &HostAssignment,
    operator_state: &S,
) -> Result<Option<VoidCause>, AnchoredKeyError> {
    if operator_state.identifier() != &assignment.operator {
        return Err(AnchoredKeyError::IdentityMismatch);
    }
    let head = &assignment.key_state_head;
    let (Ok(sequence), Ok(keys)) = (
        operator_state.sequence_of(head),
        operator_state.keys_at(head),
    ) else {
        return Ok(Some(VoidCause::HeadNotOnChain));
    };
    // R3 lets a resolved snapshot list one `Current` `#active` key; the
    // earliest drop of any such key voids the assignment.
    let dropped = keys
        .iter()
        .filter(|entry| entry.role == EntryRole::Active && entry.condition == KeyCondition::Current)
        .filter_map(|entry| operator_state.first_non_current_after(&entry.key, sequence))
        .min();
    if let Some(at) = dropped {
        return Ok(Some(VoidCause::ActiveKeyDropped { at }));
    }
    if let Some(at) = operator_state
        .latest_root_recovery()
        .filter(|at| *at > sequence)
    {
        return Ok(Some(VoidCause::RootRecovered { at }));
    }
    Ok(None)
}

/// An assignment [`HostAssignment::accept_current`] accepted, with its order:
/// the position of its `key_state_head` on its operator's log first, and
/// `assign_seq` second.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedAssignment {
    assignment: HostAssignment,
    order: (u64, u64),
    genesis_hash: [u8; 32],
}

impl VerifiedAssignment {
    /// The accepted assignment.
    #[must_use]
    pub const fn assignment(&self) -> &HostAssignment {
        &self.assignment
    }

    /// The host key the assignment names.
    #[must_use]
    pub const fn host_key(&self) -> &[u8; 33] {
        self.assignment.host_key.as_bytes()
    }

    /// The host wrapping key the assignment names.
    #[must_use]
    pub const fn host_wrap_key(&self) -> &[u8; 33] {
        self.assignment.host_wrap_key.as_bytes()
    }

    /// The assignment's order: the position of its `key_state_head`, then
    /// `assign_seq`.
    #[must_use]
    pub const fn order(&self) -> (u64, u64) {
        self.order
    }

    /// The `genesis_hash` of the context whose `assignment_digest` the
    /// signature verified under.
    #[must_use]
    pub const fn genesis_hash(&self) -> &[u8; 32] {
        &self.genesis_hash
    }
}

/// An assignment verified as log-anchored evidence at its `key_state_head`
/// for one context.
///
/// [`HostAssignment::verify_anchored`] builds it. It is not a current
/// assignment, and no function that decides a current assignment takes one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AnchoredAssignment {
    assignment: HostAssignment,
    genesis_hash: [u8; 32],
}

impl AnchoredAssignment {
    /// The `genesis_hash` of the context whose `assignment_digest` the
    /// signature verified under.
    #[must_use]
    pub const fn genesis_hash(&self) -> &[u8; 32] {
        &self.genesis_hash
    }

    /// The verified assignment.
    #[must_use]
    pub const fn assignment(&self) -> &HostAssignment {
        &self.assignment
    }

    /// The host key the assignment names.
    #[must_use]
    pub const fn host_key(&self) -> &[u8; 33] {
        self.assignment.host_key.as_bytes()
    }

    /// The host wrapping key the assignment names.
    #[must_use]
    pub const fn host_wrap_key(&self) -> &[u8; 33] {
        self.assignment.host_wrap_key.as_bytes()
    }

    /// An unverified assignment held as verified, for the acceptance test
    /// whose assignment names a key no verification would admit, an
    /// operator's `#active` key as its host key.
    #[cfg(test)]
    pub(crate) const fn unverified_for_testing(
        assignment: HostAssignment,
        genesis_hash: [u8; 32],
    ) -> Self {
        Self {
            assignment,
            genesis_hash,
        }
    }
}

/// One operator's assignment in force at a chain position.
///
/// It is the one that the last start, host-change or move record at or
/// before that position carries for the operator, and at position 0 the one
/// that the start record at position 1 carries (`05-contexts.md` §5.16.4;
/// §5.16.5 "Acceptance").
///
/// A record signature at a position is made under, and checked against, the
/// signing operator's assignment in force there (§5.16.5 "Record
/// signature"), so a request for one takes this type and not the operator's
/// current assignment. [`assignments_in_force_at`] builds it from the
/// chain's start, host-change and move records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AssignmentInForce {
    assignment: AnchoredAssignment,
    position: u64,
}

impl AssignmentInForce {
    /// The assignment in force.
    #[must_use]
    pub const fn assignment(&self) -> &HostAssignment {
        &self.assignment.assignment
    }

    /// The operator the assignment is for.
    #[must_use]
    pub const fn operator(&self) -> &Identifier {
        &self.assignment.assignment.operator
    }

    /// The host key the assignment names.
    #[must_use]
    pub const fn host_key(&self) -> &[u8; 33] {
        self.assignment.assignment.host_key.as_bytes()
    }

    /// The host wrapping key the assignment names.
    #[must_use]
    pub const fn host_wrap_key(&self) -> &[u8; 33] {
        self.assignment.assignment.host_wrap_key.as_bytes()
    }

    /// The `genesis_hash` of the context the assignment verified for.
    #[must_use]
    pub const fn genesis_hash(&self) -> &[u8; 32] {
        &self.assignment.genesis_hash
    }

    /// The position the value was computed for: the record position a
    /// caller asked about, not the position of the record that carries the
    /// assignment.
    #[must_use]
    pub const fn position(&self) -> u64 {
        self.position
    }

    /// The value for `assignment` in force at `position`, for tests that
    /// need a record-signature request before the production constructor
    /// lands. `position` is the position the value is computed for.
    #[cfg(any(test, feature = "testing"))]
    #[must_use]
    pub const fn for_testing(assignment: AnchoredAssignment, position: u64) -> Self {
        Self {
            assignment,
            position,
        }
    }
}

/// A start, host-change or move record of a chain and its position, as
/// [`assignments_in_force_at`] reads it; every other record kind is
/// skipped.
#[derive(Debug, Clone, Copy)]
pub struct ChainRecordAt<'a> {
    /// The record's chain position.
    pub position: u64,
    /// The record.
    pub record: &'a ContextRecord,
}

/// Why [`assignments_in_force_at`] found no assignment in force.
///
/// No variant carries bytes from the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum InForceError {
    /// The records hold no start record.
    #[error("the chain records hold no start record")]
    NoStartRecord,
    /// The first assignment-carrying record is not a start record at
    /// position 1, or a later record is a start record.
    #[error("the start record is not the first assignment-carrying record, at position 1")]
    StartNotAtPositionOne,
    /// The start record does not carry exactly one assignment per genesis
    /// operator.
    #[error("the start record does not carry one assignment per genesis operator")]
    StartNotOnePerOperator,
    /// The records' positions do not strictly ascend.
    #[error("the chain records are not in strictly ascending position order")]
    RecordsOutOfOrder,
    /// A host-change or move record carries an assignment of an identity
    /// the operator set does not list.
    #[error("a record carries an assignment of an identity that is no genesis operator")]
    NotGenesisOperator,
    /// A host-change or move record's assignment is not ordered above its
    /// operator's assignment in force before that record.
    #[error("an assignment is not ordered above its operator's assignment in force before it")]
    NotOrderedAbove {
        /// The operator.
        operator: Identifier,
    },
    /// No key state is held for an operator whose assignment is read.
    #[error("no key state is held for an operator")]
    MissingState,
    /// A carried assignment does not verify as log-anchored evidence for
    /// the held genesis.
    #[error("carried assignment: {0}")]
    Assignment(HostAssignmentError),
}

/// Each operator's assignment in force at `position` of the chain whose
/// start, host-change and move records `records` holds (`05-contexts.md`
/// §5.16.4; §5.16.5 "Acceptance", "Host assignment").
///
/// At positions 0 and 1 they are the start record's assignments. A
/// host-change record's carried assignment is in force for its changing
/// operator from that record's own position. A move record's assignments
/// are in force after it, so at the move record's own position the
/// assignments in force before it stay. An operator a move record carries
/// no assignment for keeps its assignment in force before that record.
///
/// Every carried assignment at or before `position` goes through
/// [`HostAssignment::verify_anchored`] under `genesis`, at its
/// `key_state_head` and without the later-`Compromised` or void test, so a
/// later event that voids it leaves it in force. A host-change or move
/// assignment must be ordered above its operator's assignment in force
/// before that record, by [`HostAssignment::order`]. Records after
/// `position`, and baseline and phase records, are not read; an address
/// record's assignments never enter.
///
/// Returns one value per operator of `operator_set`, the genesis operator
/// set, in ascending byte order of operators, each computed for
/// `position`.
///
/// # Errors
///
/// [`InForceError::RecordsOutOfOrder`], [`InForceError::NoStartRecord`],
/// [`InForceError::StartNotAtPositionOne`],
/// [`InForceError::StartNotOnePerOperator`],
/// [`InForceError::NotGenesisOperator`], [`InForceError::MissingState`],
/// [`InForceError::Assignment`] and [`InForceError::NotOrderedAbove`].
pub fn assignments_in_force_at(
    genesis: &HeldGenesis,
    operator_set: &OperatorSet,
    records: &[ChainRecordAt<'_>],
    position: u64,
    operator_states: &OperatorStates,
    now: SystemTime,
) -> Result<Vec<AssignmentInForce>, InForceError> {
    if records
        .windows(2)
        .any(|pair| pair[0].position >= pair[1].position)
    {
        return Err(InForceError::RecordsOutOfOrder);
    }
    let mut carrying = records.iter().filter(|at| {
        matches!(
            at.record,
            ContextRecord::Start(_) | ContextRecord::HostChange(_) | ContextRecord::Move(_)
        )
    });
    let start = match carrying.next() {
        Some(ChainRecordAt {
            position: 1,
            record: ContextRecord::Start(list),
        }) => list,
        Some(_)
            if records
                .iter()
                .any(|at| matches!(at.record, ContextRecord::Start(_))) =>
        {
            return Err(InForceError::StartNotAtPositionOne);
        }
        _ => return Err(InForceError::NoStartRecord),
    };
    let operators = operator_set.operators();
    if start.as_slice().len() != operators.len()
        || start
            .as_slice()
            .iter()
            .zip(operators)
            .any(|(assignment, operator)| assignment.operator != *operator)
    {
        return Err(InForceError::StartNotOnePerOperator);
    }
    let mut in_force: Vec<(AnchoredAssignment, (u64, u64))> = start
        .as_slice()
        .iter()
        .map(|assignment| anchored_with_order(assignment, genesis, operator_states, now))
        .collect::<Result<_, _>>()?;
    for at in carrying.take_while(|at| at.position <= position) {
        let (carried, applies) = match at.record {
            ContextRecord::Start(_) => return Err(InForceError::StartNotAtPositionOne),
            ContextRecord::HostChange(assignment) => (std::slice::from_ref(assignment), true),
            ContextRecord::Move(list) => (list.as_slice(), at.position < position),
            ContextRecord::Baseline(_) | ContextRecord::Phase(_) => continue,
        };
        let mut next = in_force.clone();
        for assignment in carried {
            let index = operators
                .iter()
                .position(|operator| *operator == assignment.operator)
                .ok_or(InForceError::NotGenesisOperator)?;
            let verified = anchored_with_order(assignment, genesis, operator_states, now)?;
            let before = in_force
                .get(index)
                .ok_or(InForceError::NotGenesisOperator)?;
            if verified.1 <= before.1 {
                return Err(InForceError::NotOrderedAbove {
                    operator: assignment.operator,
                });
            }
            if let Some(slot) = next.get_mut(index) {
                *slot = verified;
            }
        }
        if applies {
            in_force = next;
        }
    }
    Ok(in_force
        .into_iter()
        .map(|(assignment, _)| AssignmentInForce {
            assignment,
            position,
        })
        .collect())
}

/// `assignment` verified as log-anchored evidence under `genesis`, with its
/// order on its operator's log.
fn anchored_with_order(
    assignment: &HostAssignment,
    genesis: &HeldGenesis,
    operator_states: &OperatorStates,
    now: SystemTime,
) -> Result<(AnchoredAssignment, (u64, u64)), InForceError> {
    let state = operator_states
        .get(&assignment.operator)
        .ok_or(InForceError::MissingState)?;
    let anchored = assignment
        .verify_anchored(genesis, state, now)
        .map_err(InForceError::Assignment)?;
    let order =
        assignment
            .order(state)
            .ok_or(InForceError::Assignment(HostAssignmentError::Key(
                AnchoredKeyError::HeadNotOnChain,
            )))?;
    Ok((anchored, order))
}

/// The field of an assignment list that ended early.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AssignmentListField {
    /// `BE32(m)`.
    Count,
    /// One of the `m` assignments.
    Assignment,
}

/// Why a list of assignments is refused.
///
/// No variant carries bytes from the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AssignmentListError {
    /// `m` is 0.
    #[error("an assignment list holds no assignment")]
    Empty,
    /// `m` exceeds [`MAX_OPERATORS`], refused before any assignment byte
    /// is read.
    #[error("{0} assignments exceed MAX_OPERATORS")]
    TooMany(u32),
    /// An assignment's operator sorts below the one before it.
    #[error("assignments out of ascending operator order")]
    Order,
    /// Two assignments name one operator.
    #[error("two assignments name one operator")]
    DuplicateOperator,
    /// The bytes end inside this field.
    #[error("assignment list ends inside {0:?}")]
    Truncated(AssignmentListField),
    /// This many bytes follow the list in an input that holds the list
    /// alone.
    #[error("{0} bytes follow the assignment list")]
    TrailingBytes(usize),
    /// An assignment does not decode.
    #[error("assignment: {0}")]
    Assignment(HostAssignmentError),
}

/// `BE32(m) ‖ m × assignment`, with 1 ≤ `m` ≤ [`MAX_OPERATORS`] and the
/// assignments in strictly ascending byte order of `operator`, so one set of
/// assignments has one encoding.
///
/// It is the one checked form of the list a start record, a move record, a
/// baseline's `host_assignments` field, a close notice and an address
/// record carry (`05-contexts.md` §5.16.3, §5.16.5 "Address record", §5.16.6
/// "Join bundle", §5.16.7 "Close notice"). `m` is at least 1 because a start
/// record carries "one assignment per operator", `m` "counts operators"
/// (§5.16.2), and an operator set lists 1 to 16 operators (§5.16.6 check 3).
///
/// [`AssignmentList::new`] and the reader run one check on each count and
/// on each pair of neighbours, and each assignment's two keys are points by
/// their type, so no value breaks a rule the reader enforces. An unsorted
/// list does not build:
///
/// ```
/// use scp_did::Identifier;
/// use scp_protocol::context::{AssignmentList, AssignmentListError, CompressedPoint, HostAssignment};
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// // The even-tagged point whose x is 5.
/// let mut x5 = [0u8; 33];
/// x5[0] = 0x02;
/// x5[32] = 5;
/// let key = CompressedPoint::new(x5)?;
/// let at = |byte| HostAssignment {
///     operator: Identifier::from_bytes([byte; 32]),
///     assign_seq: 0,
///     host_key: key,
///     host_wrap_key: key,
///     key_state_head: [0; 32],
///     signature: [0; 64],
/// };
/// assert_eq!(
///     AssignmentList::new(vec![at(2), at(1)]).err(),
///     Some(AssignmentListError::Order)
/// );
/// assert!(AssignmentList::new(vec![at(1), at(2)]).is_ok());
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct AssignmentList(Vec<HostAssignment>);

impl AssignmentList {
    /// The list of `assignments`, in the order given.
    ///
    /// # Errors
    ///
    /// [`AssignmentListError::Empty`] for no assignment,
    /// [`AssignmentListError::TooMany`] for more than [`MAX_OPERATORS`],
    /// and [`AssignmentListError::Order`] or
    /// [`AssignmentListError::DuplicateOperator`] naming the first pair of
    /// neighbours out of strictly ascending byte order of `operator`.
    pub fn new(assignments: Vec<HostAssignment>) -> Result<Self, AssignmentListError> {
        check_count(u32::try_from(assignments.len()).unwrap_or(u32::MAX))?;
        for pair in assignments.windows(2) {
            if let [before, after] = pair {
                check_next(before, after)?;
            }
        }
        Ok(Self(assignments))
    }

    /// Reads `BE32(m) ‖ m × assignment` from `reader`, comparing `m` with
    /// 1 and [`MAX_OPERATORS`] before it reads any assignment byte, and
    /// stopping at the first rule the bytes break.
    ///
    /// # Errors
    ///
    /// [`AssignmentListError::Truncated`] naming the field the bytes end
    /// in; [`AssignmentListError::Empty`]; [`AssignmentListError::TooMany`];
    /// [`AssignmentListError::Assignment`]; and
    /// [`AssignmentListError::Order`] or
    /// [`AssignmentListError::DuplicateOperator`].
    pub(crate) fn read(reader: &mut Reader<'_>) -> Result<Self, AssignmentListError> {
        let m = reader
            .be32()
            .ok_or(AssignmentListError::Truncated(AssignmentListField::Count))?;
        let count = check_count(m)?;
        let mut assignments: Vec<HostAssignment> = Vec::with_capacity(count);
        for _ in 0..count {
            let raw = reader
                .take(HOST_ASSIGNMENT_LEN)
                .ok_or(AssignmentListError::Truncated(
                    AssignmentListField::Assignment,
                ))?;
            let assignment =
                HostAssignment::decode(raw).map_err(AssignmentListError::Assignment)?;
            if let Some(before) = assignments.last() {
                check_next(before, &assignment)?;
            }
            assignments.push(assignment);
        }
        Ok(Self(assignments))
    }

    /// [`Self::read`] over an input that holds the list and nothing else,
    /// such as a baseline's `host_assignments` field, which carries its own
    /// length.
    ///
    /// # Errors
    ///
    /// [`AssignmentListError::TrailingBytes`] when bytes follow the list,
    /// and every error [`Self::read`] returns.
    pub(crate) fn decode_exact(bytes: &[u8]) -> Result<Self, AssignmentListError> {
        let mut reader = Reader::new(bytes);
        let list = Self::read(&mut reader)?;
        match reader.remaining() {
            0 => Ok(list),
            n => Err(AssignmentListError::TrailingBytes(n)),
        }
    }

    /// The assignments, in ascending byte order of `operator`.
    #[must_use]
    pub fn as_slice(&self) -> &[HostAssignment] {
        &self.0
    }

    /// Appends `BE32(m) ‖ m × assignment`.
    pub(crate) fn write(&self, out: &mut Vec<u8>) {
        // `m` is at most `MAX_OPERATORS` in every value.
        out.extend_from_slice(
            &u32::try_from(self.0.len())
                .unwrap_or(u32::MAX)
                .to_be_bytes(),
        );
        for assignment in &self.0 {
            out.extend_from_slice(&assignment.encode());
        }
    }

    /// `BE32(m) ‖ m × assignment` as bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.encoded_len());
        self.write(&mut out);
        out
    }

    /// The length of `BE32(m) ‖ m × assignment`.
    #[must_use]
    pub const fn encoded_len(&self) -> usize {
        4 + self.0.len() * HOST_ASSIGNMENT_LEN
    }
}

/// `m` as a count, when it lies from 1 to [`MAX_OPERATORS`].
fn check_count(m: u32) -> Result<usize, AssignmentListError> {
    match usize::try_from(m) {
        Ok(0) => Err(AssignmentListError::Empty),
        Ok(count) if count <= MAX_OPERATORS => Ok(count),
        _ => Err(AssignmentListError::TooMany(m)),
    }
}

/// `after` names an operator strictly above `before`'s.
fn check_next(before: &HostAssignment, after: &HostAssignment) -> Result<(), AssignmentListError> {
    match before.operator.as_bytes().cmp(after.operator.as_bytes()) {
        std::cmp::Ordering::Less => Ok(()),
        std::cmp::Ordering::Equal => Err(AssignmentListError::DuplicateOperator),
        std::cmp::Ordering::Greater => Err(AssignmentListError::Order),
    }
}

/// An operator's current host assignment for a context, which only
/// [`current_assignment`] builds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CurrentAssignment {
    assignment: HostAssignment,
    genesis_hash: [u8; 32],
}

impl CurrentAssignment {
    /// The current assignment.
    #[must_use]
    pub const fn assignment(&self) -> &HostAssignment {
        &self.assignment
    }

    /// The host key the assignment names.
    #[must_use]
    pub const fn host_key(&self) -> &[u8; 33] {
        self.assignment.host_key.as_bytes()
    }

    /// The host wrapping key the assignment names.
    #[must_use]
    pub const fn host_wrap_key(&self) -> &[u8; 33] {
        self.assignment.host_wrap_key.as_bytes()
    }

    /// The operator the assignment is for.
    #[must_use]
    pub const fn operator(&self) -> &Identifier {
        &self.assignment.operator
    }

    /// The `genesis_hash` of the context the assignment is current for.
    #[must_use]
    pub const fn genesis_hash(&self) -> &[u8; 32] {
        &self.genesis_hash
    }
}

/// Why an operator has no current host assignment.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NoCurrentAssignment {
    /// A held assignment is for another operator than `operator_state`'s.
    #[error("a held assignment names another operator")]
    OperatorMismatch,
    /// A held assignment was accepted under another context's
    /// `genesis_hash` than the one asked about; an operator's current
    /// assignment is per context.
    #[error("a held assignment belongs to another context")]
    ContextMismatch,
    /// The two assignments hold the highest order among the operator's
    /// non-void assignments and have different `assignment_digest` values,
    /// whichever field differs: they void each
    /// other and prove the operator's equivocation, and no lower-ordered
    /// assignment becomes current.
    #[error("the highest-ordered assignments differ")]
    Equivocation(Box<(VerifiedAssignment, VerifiedAssignment)>),
    /// Every held assignment is void, or none is held.
    #[error("no held assignment is valid")]
    NoneValid,
}

/// The operator's current host assignment for the context `genesis` among
/// `held`.
///
/// `operator_state` is the reader's adopted key-event log for the operator
/// (`05-contexts.md` §5.16.5 "Host assignment"). The void test runs again on every held assignment, and the
/// highest-ordered non-void assignment is current. Two non-void assignments
/// at that order with different `assignment_digest` values, whichever
/// field differs, leave no current assignment,
/// whatever lower-ordered assignment is held, until the operator signs a
/// valid assignment of a higher order.
///
/// Only an assignment [`HostAssignment::accept_current`] accepted is an
/// element; an [`AnchoredAssignment`] does not type-check:
///
/// ```compile_fail,E0308
/// use scp_protocol::context::genesis::ReaderGenesis;
/// use scp_protocol::context::{AnchoredAssignment, HeldGenesis, current_assignment};
/// fn misuse(genesis: &HeldGenesis, anchored: AnchoredAssignment, state: &scp_kel::ResolvedState) {
///     let _ = current_assignment(ReaderGenesis::Held(genesis), &[anchored], state);
/// }
/// ```
///
/// ```
/// use scp_protocol::context::genesis::ReaderGenesis;
/// use scp_protocol::context::{HeldGenesis, VerifiedAssignment, current_assignment};
/// fn intended(genesis: &HeldGenesis, verified: VerifiedAssignment, state: &scp_kel::ResolvedState) {
///     let _ = current_assignment(ReaderGenesis::Held(genesis), &[verified], state);
/// }
/// ```
///
/// # Errors
///
/// [`NoCurrentAssignment::OperatorMismatch`] when any element is another
/// operator's; [`NoCurrentAssignment::ContextMismatch`] when any element
/// was accepted under another `genesis_hash` than `genesis`'s;
/// [`NoCurrentAssignment::Equivocation`] naming the pair; and
/// [`NoCurrentAssignment::NoneValid`].
pub fn current_assignment(
    genesis: ReaderGenesis<'_>,
    held: &[VerifiedAssignment],
    operator_state: &ResolvedState,
) -> Result<CurrentAssignment, NoCurrentAssignment> {
    current_assignment_in(genesis.genesis_hash(), held, operator_state)
}

/// [`current_assignment`] for the context `genesis_hash` over any chain a
/// [`ChainView`] reads: the one body a reader's acceptance and a node's
/// admission of a node-list record both run (`09-security-model.md` §9.6.3
/// step 2).
pub(crate) fn current_assignment_in<S: ChainView + ?Sized>(
    genesis_hash: &[u8; 32],
    held: &[VerifiedAssignment],
    operator_state: &S,
) -> Result<CurrentAssignment, NoCurrentAssignment> {
    if held
        .iter()
        .any(|verified| verified.assignment.operator != *operator_state.identifier())
    {
        return Err(NoCurrentAssignment::OperatorMismatch);
    }
    if held
        .iter()
        .any(|verified| verified.genesis_hash != *genesis_hash)
    {
        return Err(NoCurrentAssignment::ContextMismatch);
    }
    let mut top: Option<VerifiedAssignment> = None;
    let mut rival: Option<VerifiedAssignment> = None;
    for verified in held {
        // Every element names `operator_state`'s identity (checked above),
        // so the void test's one error cannot occur here.
        if void_cause(&verified.assignment, operator_state)
            .map_err(|_| NoCurrentAssignment::OperatorMismatch)?
            .is_some()
        {
            continue;
        }
        match top {
            Some(best) if verified.order < best.order => {}
            // Two assignments at one order are rivals when their digests
            // differ, whichever field differs.
            Some(best) if verified.order == best.order => {
                if !verified
                    .assignment
                    .is_same_assignment(&best.assignment, genesis_hash)
                {
                    rival = Some(*verified);
                }
            }
            _ => {
                top = Some(*verified);
                rival = None;
            }
        }
    }
    match (top, rival) {
        (Some(best), Some(other)) => {
            Err(NoCurrentAssignment::Equivocation(Box::new((best, other))))
        }
        (Some(best), None) => Ok(CurrentAssignment {
            assignment: best.assignment,
            genesis_hash: best.genesis_hash,
        }),
        (None, _) => Err(NoCurrentAssignment::NoneValid),
    }
}

#[cfg(test)]
mod tests;
