//! A running context's address record: where its members reach it, under
//! its operators' record signatures, and the nodes it is published to.
//!
//! Source: `05-contexts.md` §5.16.5 "Address record":
//!
//! ```text
//! address_digest = SHA-256("SCP-CONTEXT-ADDRESS-V5:" ‖ genesis_hash ‖ BE64(sequence) ‖ BE16(suite)
//!                          ‖ BE32(m) ‖ m × assignment_digest ‖ host_wrap_key (1,665)
//!                          ‖ BE32(len(route_field)) ‖ route_field)
//! address_record = genesis_hash ‖ BE64(sequence) ‖ BE16(suite) ‖ BE32(m) ‖ m × assignment ‖ host_wrap_key
//!                  ‖ BE32(len(route_field)) ‖ route_field ‖ BE32(k) ‖ k × record_sig
//! ```
//!
//! `route_field` is a [`NodeAddress`] in its `09-security-model.md` §9.5.2
//! encoding. `host_wrap_key` is the leaf operator's MLKEM1024-P384 host
//! wrapping key, which a reader uses only after its `wrapping_key_id`
//! equals the one the leaf operator's carried assignment names, and which
//! only [`AcceptedAddressRecord::host_wrap_key`] hands out. `suite` is the
//! MLS ciphersuite of the context's group (`09-security-model.md` §9.5, "The
//! suite table"); this module carries and signs it, and the suite table's
//! reading rules are PQ-016's. An address record sits at no position, so each host key its
//! carried assignments name signs it, and a reader checks each carried
//! assignment as its operator's current assignment (§5.16.5 "Record
//! signature", "Acceptance").
//!
//! [`AddressRecord`] is what a running context builds and signs;
//! [`ReceivedAddressRecord`] is what a reader decodes. A reader accepts one
//! with [`accept_address_record`], selects among those it accepted with
//! [`select_address_record`], and publishes to and queries the nodes
//! [`address_record_nodes`] names.

use std::time::SystemTime;

use scp_crypto::mlkem1024p384::{MlKem1024P384PublicKey, PUBLIC_KEY_LEN as HOST_WRAP_KEY_LEN};
use scp_did::{Identifier, NodeUrl};
use sha2::{Digest, Sha256};

use super::acceptance::{
    AcceptanceError, LastAcceptedHead, LiveAcceptanceInput, OperatorStates, SignerAssignments,
    accept_live,
};
use super::chain::{
    CarriedRecordSigError, PushRecordSigError, RECORD_SIG_LEN, ReceivedRecordSig, RecordSig,
    RecordSigError, RecordSigListError, SignedRecord, SignerRule, push_carried_record_sig,
    read_record_sigs, sealed, write_record_sigs,
};
use super::genesis::{OperatorSet, ReaderGenesis};
use super::host_assignment::{
    AssignmentList, AssignmentListError, AssignmentListField, CurrentAssignment, HostAssignment,
    HostAssignmentError, VerifiedAssignment, current_assignment,
};
use super::node_address::{NodeAddress, NodeAddressError};
use super::submission::HeldGenesis;
use crate::bytes::Reader;
use crate::crypto::anchored_key::{FreshState, current_host};
use crate::crypto::hpke::mlkem1024p384::wrapping_key_id;
use crate::node::service::VerifiedServiceRecord;

/// The domain separator of `address_digest`.
pub const ADDRESS_TAG: &[u8; 23] = b"SCP-CONTEXT-ADDRESS-V5:";

/// The field of an address record that ended early.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AddressField {
    /// `genesis_hash`.
    GenesisHash,
    /// `BE64(sequence)`.
    Sequence,
    /// `BE16(suite)`.
    Suite,
    /// `BE32(m)`.
    AssignmentCount,
    /// An `assignment`.
    Assignment,
    /// `host_wrap_key`.
    HostWrapKey,
    /// `BE32(len(route_field))`.
    RouteLength,
    /// `route_field`, whose length runs past the bytes.
    RouteField,
    /// `BE32(k)`.
    SignatureCount,
    /// A `record_sig`.
    RecordSignature,
}

/// Why bytes are not an address record, why a config builds none or a
/// signature joins none, or why a reader rejects one.
///
/// No variant carries bytes from the input.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AddressRecordError {
    /// The bytes end inside this field.
    #[error("address record ends inside {0:?}")]
    Truncated(AddressField),
    /// This many bytes follow the last record signature.
    #[error("{0} bytes follow the last record signature")]
    TrailingBytes(usize),
    /// More than [`MAX_OPERATORS`](super::genesis::MAX_OPERATORS) assignments, refused before any is read.
    #[error("{0} assignments exceed MAX_OPERATORS")]
    TooManyAssignments(u32),
    /// An assignment's operator sorts before the one ahead of it.
    #[error("assignments out of ascending operator order")]
    AssignmentOrder,
    /// Two assignments name one operator.
    #[error("two assignments name one operator")]
    DuplicateAssignmentOperator,
    /// The record names no assignment, so it names no operator of an
    /// operator set (§5.16.5 "Address record"; §5.16.6 check 3).
    #[error("the record names no assignment")]
    NoAssignments,
    /// An assignment does not decode, or does not verify for the reader.
    #[error("assignment: {0}")]
    Assignment(HostAssignmentError),
    /// `route_field` is not a `NodeAddress`.
    #[error("route: {0}")]
    Route(NodeAddressError),
    /// More than [`MAX_OPERATORS`](super::genesis::MAX_OPERATORS) record signatures.
    #[error("{0} record signatures exceed MAX_OPERATORS")]
    TooManySignatures(u32),
    /// A record signature's operator sorts before the one ahead of it.
    #[error("record signatures out of ascending operator order")]
    SignatureOrder,
    /// Two record signatures name one operator.
    #[error("two record signatures name one operator")]
    DuplicateOperator,
    /// A record signature's signature field does not decode.
    #[error("record signature: {0}")]
    RecordSig(RecordSigError),
    /// `host_wrap_key` is no valid MLKEM1024-P384 public key
    /// (`09-security-model.md` §9.5 "Key validation").
    #[error("host_wrap_key is not a valid MLKEM1024-P384 public key")]
    HostWrapKeyInvalid,
    /// No carried assignment names `host_wrap_key`'s `wrapping_key_id`, so
    /// the record a running context builds could not pass a reader.
    #[error("no carried assignment names the host wrapping key")]
    HostWrapKeyNotAssigned,
    /// `host_wrap_key`'s `wrapping_key_id` is not the one the leaf
    /// operator's carried assignment names (§5.16.5 "Address record").
    #[error("host_wrap_key is not the leaf operator's assigned host wrapping key")]
    HostWrapKeyMismatch,
    /// A record signature covers another record.
    #[error("the record signature covers another record")]
    SignatureForOtherRecord,
    /// No carried assignment names the signature's operator and host key.
    #[error("no carried assignment names the signer")]
    SignerNotCarried,
    /// The record is of another context than the reader's held genesis.
    #[error("the record is of another context")]
    ContextMismatch,
    /// The assignments do not name exactly the operators of the operator
    /// set at the reader's verified head, one each.
    #[error("the assignments do not name the operator set, one each")]
    OperatorSetMismatch,
    /// The reader holds no key state for an assignment's operator.
    #[error("no key state for an assignment's operator")]
    NoStateForOperator,
    /// An assignment is not its operator's current assignment.
    #[error("an assignment is not its operator's current assignment")]
    NotCurrent,
    /// A host key an assignment names is not `Current` in a host role at
    /// the reader's latest adopted state for its operator.
    #[error("a listed host key is not Current")]
    HostKeyNotCurrent,
    /// The record signature set does not pass acceptance.
    #[error("acceptance: {0}")]
    Acceptance(AcceptanceError),
    /// The sequence does not exceed that of a record the reader accepted
    /// with the same assignments, and the tie rule does not let it stand.
    #[error("the sequence does not exceed an accepted record's")]
    SequenceNotAbove,
}

/// What a running context builds an address record from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddressRecordConfig {
    /// The context's `genesis_hash`.
    pub genesis_hash: [u8; 32],
    /// The record's sequence.
    pub sequence: u64,
    /// The MLS ciphersuite of the context's group (`09-security-model.md`
    /// §9.5, "The suite table").
    pub suite: u16,
    /// Each operator's current host assignment, one per operator of the
    /// operator set in force.
    pub assignments: Vec<HostAssignment>,
    /// The leaf operator's host wrapping key, whose `wrapping_key_id` its
    /// assignment names.
    pub host_wrap_key: MlKem1024P384PublicKey,
    /// Where members reach the running context.
    pub route: NodeAddress,
}

/// The fields both record types share, with the route's bytes and the
/// `address_digest` they sign.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Fields {
    genesis_hash: [u8; 32],
    sequence: u64,
    suite: u16,
    assignments: AssignmentList,
    host_wrap_key: MlKem1024P384PublicKey,
    route: NodeAddress,
    route_field: Vec<u8>,
    digest: [u8; 32],
}

/// `BE32(len)` of a length a record bounds below `u32::MAX`.
fn count(len: usize) -> [u8; 4] {
    u32::try_from(len).unwrap_or(u32::MAX).to_be_bytes()
}

impl Fields {
    fn new(
        genesis_hash: [u8; 32],
        sequence: u64,
        suite: u16,
        assignments: AssignmentList,
        host_wrap_key: MlKem1024P384PublicKey,
        route: NodeAddress,
        route_field: Vec<u8>,
    ) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(ADDRESS_TAG);
        hasher.update(genesis_hash);
        hasher.update(sequence.to_be_bytes());
        hasher.update(suite.to_be_bytes());
        hasher.update(count(assignments.as_slice().len()));
        for assignment in assignments.as_slice() {
            hasher.update(assignment.assignment_digest(&genesis_hash));
        }
        hasher.update(host_wrap_key.as_bytes());
        hasher.update(count(route_field.len()));
        hasher.update(&route_field);
        Self {
            genesis_hash,
            sequence,
            suite,
            assignments,
            host_wrap_key,
            route,
            route_field,
            digest: hasher.finalize().into(),
        }
    }

    fn encode(&self, sigs: impl ExactSizeIterator<Item = [u8; RECORD_SIG_LEN]>) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            32 + 8
                + 2
                + self.assignments.encoded_len()
                + HOST_WRAP_KEY_LEN
                + 4
                + self.route_field.len()
                + 4
                + sigs.len() * RECORD_SIG_LEN,
        );
        out.extend_from_slice(&self.genesis_hash);
        out.extend_from_slice(&self.sequence.to_be_bytes());
        out.extend_from_slice(&self.suite.to_be_bytes());
        self.assignments.write(&mut out);
        out.extend_from_slice(self.host_wrap_key.as_bytes());
        out.extend_from_slice(&count(self.route_field.len()));
        out.extend_from_slice(&self.route_field);
        write_record_sigs(&mut out, sigs);
        out
    }
}

/// An address record a running context builds, and the record signatures
/// its operators' host keys made over its `address_digest`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddressRecord {
    fields: Fields,
    record_sigs: Vec<RecordSig>,
}

impl AddressRecord {
    /// An address record with no record signature yet, its assignments in
    /// ascending byte order of `operator`.
    ///
    /// The order carries no meaning, so this sorts the caller's assignments
    /// into the one order §5.16.5 allows; two assignments of one operator
    /// are a caller error, which it refuses.
    ///
    /// # Errors
    ///
    /// [`AddressRecordError::NoAssignments`] for no assignment,
    /// [`AddressRecordError::TooManyAssignments`] for more than
    /// [`MAX_OPERATORS`](super::genesis::MAX_OPERATORS) assignments,
    /// [`AddressRecordError::DuplicateAssignmentOperator`] for two
    /// assignments of one operator,
    /// [`AddressRecordError::HostWrapKeyNotAssigned`] when no assignment
    /// names `host_wrap_key`'s `wrapping_key_id`, and
    /// [`AddressRecordError::Route`] for a route whose URL exceeds a `BE32`
    /// length.
    pub fn new(mut config: AddressRecordConfig) -> Result<Self, AddressRecordError> {
        config
            .assignments
            .sort_by(|a, b| a.operator.as_bytes().cmp(b.operator.as_bytes()));
        let assignments = AssignmentList::new(config.assignments).map_err(assignment_error)?;
        let wrap_id = *wrapping_key_id(&config.host_wrap_key).as_bytes();
        if !assignments
            .as_slice()
            .iter()
            .any(|assignment| assignment.host_wrap_key_id == wrap_id)
        {
            return Err(AddressRecordError::HostWrapKeyNotAssigned);
        }
        let route_field = config.route.to_bytes().map_err(AddressRecordError::Route)?;
        Ok(Self {
            fields: Fields::new(
                config.genesis_hash,
                config.sequence,
                config.suite,
                assignments,
                config.host_wrap_key,
                config.route,
                route_field,
            ),
            record_sigs: Vec::new(),
        })
    }

    /// The record's `address_digest`, which every record signature covers.
    #[must_use]
    pub const fn address_digest(&self) -> [u8; 32] {
        self.fields.digest
    }

    /// The record signatures, in ascending byte order of operators.
    #[must_use]
    pub fn record_sigs(&self) -> &[RecordSig] {
        &self.record_sigs
    }

    /// Adds `sig` in its place in ascending byte order of operators. Each
    /// signature then names a distinct operator a carried assignment
    /// names, so a record holds at most [`MAX_OPERATORS`](super::genesis::MAX_OPERATORS) signatures.
    ///
    /// # Errors
    ///
    /// [`AddressRecordError::SignatureForOtherRecord`] when `sig` covers
    /// another `record_digest` than [`Self::address_digest`];
    /// [`AddressRecordError::SignerNotCarried`] when no carried assignment
    /// names `sig`'s operator and host key; and
    /// [`AddressRecordError::DuplicateOperator`] when the record holds a
    /// signature of `sig`'s operator.
    pub fn push_signature(&mut self, sig: RecordSig) -> Result<(), AddressRecordError> {
        push_carried_record_sig(
            &mut self.record_sigs,
            &self.fields.digest,
            self.fields.assignments.as_slice(),
            sig,
        )
        .map_err(|error| match error {
            CarriedRecordSigError::NotCarried => AddressRecordError::SignerNotCarried,
            CarriedRecordSigError::Push(PushRecordSigError::OtherRecord) => {
                AddressRecordError::SignatureForOtherRecord
            }
            CarriedRecordSigError::Push(PushRecordSigError::DuplicateOperator) => {
                AddressRecordError::DuplicateOperator
            }
            CarriedRecordSigError::Push(PushRecordSigError::TooMany(count)) => {
                AddressRecordError::TooManySignatures(count)
            }
        })
    }

    /// The record's bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        self.fields
            .encode(self.record_sigs.iter().map(RecordSig::encode))
    }
}

impl sealed::Sealed for AddressRecord {}

impl SignedRecord for AddressRecord {
    fn genesis_hash(&self) -> &[u8; 32] {
        &self.fields.genesis_hash
    }

    fn signer_rule(&self) -> SignerRule<'_> {
        SignerRule::Carried(self.fields.assignments.as_slice())
    }

    fn record_digest(&self) -> [u8; 32] {
        self.fields.digest
    }
}

/// An address record a reader decoded; it still has to pass
/// [`accept_address_record`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceivedAddressRecord {
    fields: Fields,
    record_sigs: Vec<ReceivedRecordSig>,
}

/// Maps a record-signature list error into the address record's own.
const fn list_error(e: RecordSigListError) -> AddressRecordError {
    match e {
        RecordSigListError::TruncatedCount => {
            AddressRecordError::Truncated(AddressField::SignatureCount)
        }
        RecordSigListError::TooMany(k) => AddressRecordError::TooManySignatures(k),
        RecordSigListError::TruncatedSignature => {
            AddressRecordError::Truncated(AddressField::RecordSignature)
        }
        RecordSigListError::RecordSig(e) => AddressRecordError::RecordSig(e),
        RecordSigListError::Order => AddressRecordError::SignatureOrder,
        RecordSigListError::DuplicateOperator => AddressRecordError::DuplicateOperator,
    }
}

/// Maps an assignment-list error into the address record's own.
const fn assignment_error(e: AssignmentListError) -> AddressRecordError {
    match e {
        AssignmentListError::Empty => AddressRecordError::NoAssignments,
        AssignmentListError::TooMany(m) => AddressRecordError::TooManyAssignments(m),
        AssignmentListError::Order => AddressRecordError::AssignmentOrder,
        AssignmentListError::DuplicateOperator => AddressRecordError::DuplicateAssignmentOperator,
        AssignmentListError::Truncated(AssignmentListField::Count) => {
            AddressRecordError::Truncated(AddressField::AssignmentCount)
        }
        AssignmentListError::Truncated(AssignmentListField::Assignment) => {
            AddressRecordError::Truncated(AddressField::Assignment)
        }
        AssignmentListError::TrailingBytes(n) => AddressRecordError::TrailingBytes(n),
        AssignmentListError::Assignment(e) => AddressRecordError::Assignment(e),
    }
}

impl ReceivedAddressRecord {
    /// Reads an address record. Every count and length is compared with
    /// the bytes left before any read or allocation sized from it: `m`
    /// against [`MAX_OPERATORS`](super::genesis::MAX_OPERATORS) before any assignment byte,
    /// `len(route_field)` against the bytes left, and `k` against
    /// [`MAX_OPERATORS`](super::genesis::MAX_OPERATORS) before any signature byte. `route_field` decodes
    /// as exactly one `NodeAddress`, and no byte follows the last
    /// signature, so `encode` returns the bytes read.
    ///
    /// # Errors
    ///
    /// [`AddressRecordError::Truncated`] naming the field the bytes end in;
    /// [`AddressRecordError::NoAssignments`] for `m` of 0 and
    /// [`AddressRecordError::TooManyAssignments`], each before any
    /// assignment byte;
    /// [`AddressRecordError::Assignment`];
    /// [`AddressRecordError::AssignmentOrder`] and
    /// [`AddressRecordError::DuplicateAssignmentOperator`] for assignments
    /// not in strictly ascending byte order of `operator`;
    /// [`AddressRecordError::HostWrapKeyInvalid`];
    /// [`AddressRecordError::Route`];
    /// [`AddressRecordError::TooManySignatures`],
    /// [`AddressRecordError::RecordSig`],
    /// [`AddressRecordError::SignatureOrder`] and
    /// [`AddressRecordError::DuplicateOperator`]; and
    /// [`AddressRecordError::TrailingBytes`].
    pub fn decode(bytes: &[u8]) -> Result<Self, AddressRecordError> {
        let mut reader = Reader::new(bytes);
        let genesis_hash = reader
            .array()
            .ok_or(AddressRecordError::Truncated(AddressField::GenesisHash))?;
        let sequence = reader
            .be64()
            .ok_or(AddressRecordError::Truncated(AddressField::Sequence))?;
        let suite = reader
            .array::<2>()
            .map(u16::from_be_bytes)
            .ok_or(AddressRecordError::Truncated(AddressField::Suite))?;
        let assignments = AssignmentList::read(&mut reader).map_err(assignment_error)?;
        let host_wrap_key = MlKem1024P384PublicKey::from_bytes(
            reader
                .take(HOST_WRAP_KEY_LEN)
                .ok_or(AddressRecordError::Truncated(AddressField::HostWrapKey))?,
        )
        .map_err(|_| AddressRecordError::HostWrapKeyInvalid)?;
        let len = reader
            .be32()
            .ok_or(AddressRecordError::Truncated(AddressField::RouteLength))?;
        // `take` checks the length against the bytes left before it copies
        // any, so a length past the end allocates nothing.
        let route_field = usize::try_from(len)
            .ok()
            .and_then(|len| reader.take(len))
            .ok_or(AddressRecordError::Truncated(AddressField::RouteField))?
            .to_vec();
        let route = NodeAddress::from_bytes(&route_field).map_err(AddressRecordError::Route)?;
        let record_sigs = read_record_sigs(&mut reader).map_err(list_error)?;
        if reader.remaining() != 0 {
            return Err(AddressRecordError::TrailingBytes(reader.remaining()));
        }
        Ok(Self {
            fields: Fields::new(
                genesis_hash,
                sequence,
                suite,
                assignments,
                host_wrap_key,
                route,
                route_field,
            ),
            record_sigs,
        })
    }

    /// The context's `genesis_hash`.
    #[must_use]
    pub const fn genesis_hash(&self) -> &[u8; 32] {
        &self.fields.genesis_hash
    }

    /// The record's sequence.
    #[must_use]
    pub const fn sequence(&self) -> u64 {
        self.fields.sequence
    }

    /// The MLS ciphersuite the record names.
    #[must_use]
    pub const fn suite(&self) -> u16 {
        self.fields.suite
    }

    /// The carried host assignments, in the record's order.
    #[must_use]
    pub fn assignments(&self) -> &[HostAssignment] {
        self.fields.assignments.as_slice()
    }

    /// Where members reach the running context.
    #[must_use]
    pub const fn route(&self) -> &NodeAddress {
        &self.fields.route
    }

    /// The record signatures, in ascending byte order of operators.
    #[must_use]
    pub fn record_sigs(&self) -> &[ReceivedRecordSig] {
        &self.record_sigs
    }

    /// The record's `address_digest`.
    #[must_use]
    pub const fn address_digest(&self) -> [u8; 32] {
        self.fields.digest
    }

    /// The record's bytes: the bytes it was read from.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        self.fields
            .encode(self.record_sigs.iter().map(ReceivedRecordSig::encode))
    }
}

impl sealed::Sealed for ReceivedAddressRecord {}

impl SignedRecord for ReceivedAddressRecord {
    fn genesis_hash(&self) -> &[u8; 32] {
        &self.fields.genesis_hash
    }

    fn signer_rule(&self) -> SignerRule<'_> {
        SignerRule::Carried(self.fields.assignments.as_slice())
    }

    fn record_digest(&self) -> [u8; 32] {
        self.fields.digest
    }
}

/// An address record a reader accepted.
///
/// It holds the assignments the reader verified and the signers acceptance
/// counted. Its assignments reach a caller only
/// through this type, so a rejected record adds none to a current
/// assignment (§5.16.5 "Host assignment").
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcceptedAddressRecord {
    record: ReceivedAddressRecord,
    assignments: Vec<VerifiedAssignment>,
    signers: Vec<(Identifier, [u8; 32])>,
}

impl AcceptedAddressRecord {
    /// The accepted record.
    #[must_use]
    pub const fn record(&self) -> &ReceivedAddressRecord {
        &self.record
    }

    /// The record's assignments, each verified as its operator's current
    /// assignment when the reader accepted the record.
    #[must_use]
    pub fn assignments(&self) -> &[VerifiedAssignment] {
        &self.assignments
    }

    /// The (`operator`, `host_key_id`) signers of the counted record
    /// signatures, in ascending byte order of operators.
    #[must_use]
    pub fn signers(&self) -> &[(Identifier, [u8; 32])] {
        &self.signers
    }

    /// The leaf operator's host wrapping key, whose `wrapping_key_id`
    /// [`accept_address_record`] compared with the leaf operator's carried
    /// assignment before it accepted the record.
    #[must_use]
    pub const fn host_wrap_key(&self) -> &MlKem1024P384PublicKey {
        &self.record.fields.host_wrap_key
    }

    /// Whether this record, at `standing`'s sequence, takes the branch from
    /// `standing` under the tie rule of `09-security-model.md` §9.10.12: it
    /// has `standing`'s `address_digest` and its signers strictly contain
    /// `standing`'s.
    fn wins_tie_over(&self, standing: &Self) -> bool {
        self.record.address_digest() == standing.record.address_digest()
            && self.signers.len() > standing.signers.len()
            && standing
                .signers
                .iter()
                .all(|signer| self.signers.contains(signer))
    }
}

/// The inputs of [`accept_address_record`].
#[derive(Debug, Clone, Copy)]
pub struct AddressAcceptanceInput<'a> {
    /// The reader's held genesis.
    pub genesis: &'a HeldGenesis,
    /// The operator set in force at the reader's verified head.
    pub operator_set: &'a OperatorSet,
    /// The assignments from the reader's verified chain.
    pub held: &'a [VerifiedAssignment],
    /// The address records the reader accepted before, in the order it
    /// accepted them.
    pub accepted: &'a [AcceptedAddressRecord],
    /// The reader's latest adopted key state of each operator.
    pub operator_states: &'a OperatorStates,
    /// The reader's current time, at which each operator state must be
    /// fresh (`09-security-model.md` §9.7.1).
    pub now: SystemTime,
    /// The key-state head of the last record the reader accepted from each
    /// operator.
    pub last_accepted_heads: &'a [LastAcceptedHead],
}

/// The pool of verified assignments `operator`'s current assignment is
/// computed over: `extra`, `held`, and every accepted record's.
fn pool_for(
    operator: &Identifier,
    held: &[VerifiedAssignment],
    accepted: &[AcceptedAddressRecord],
    extra: Option<&VerifiedAssignment>,
) -> Vec<VerifiedAssignment> {
    extra
        .into_iter()
        .chain(held)
        .chain(accepted.iter().flat_map(AcceptedAddressRecord::assignments))
        .filter(|verified| verified.assignment().operator == *operator)
        .cloned()
        .collect()
}

/// Whether `assignment` is its operator's current assignment over `pool`,
/// and the current assignment when it is. The two are one assignment when
/// their `assignment_digest` values are equal (§5.16.5 "Host assignment").
fn current_over(
    genesis: &HeldGenesis,
    assignment: &HostAssignment,
    pool: &[VerifiedAssignment],
    state: &scp_kel::ResolvedState,
) -> Option<CurrentAssignment> {
    current_assignment(ReaderGenesis::Held(genesis), pool, state)
        .ok()
        .filter(|current| {
            current
                .assignment()
                .is_same_assignment(assignment, genesis.genesis_hash())
        })
}

/// Whether `assignments` name exactly the operators of `operator_set`, one
/// each. Acceptance and selection both call it. A decoded or built record
/// holds its assignments in ascending byte order of `operator`, the order
/// [`OperatorSet::operators`] holds, so the lists compare in place.
fn names_operator_set(assignments: &[HostAssignment], operator_set: &OperatorSet) -> bool {
    assignments
        .iter()
        .map(|assignment| &assignment.operator)
        .eq(operator_set.operators())
}

/// Whether two assignment lists are the same assignments, pairwise by
/// `assignment_digest`.
fn same_assignments(a: &[HostAssignment], b: &[HostAssignment], genesis_hash: &[u8; 32]) -> bool {
    a.len() == b.len()
        && a.iter()
            .zip(b)
            .all(|(x, y)| x.is_same_assignment(y, genesis_hash))
}

/// A reader's acceptance of an address record (§5.16.5 "Address record").
///
/// A reader accepts `record` when its assignments name exactly the operators of `input.operator_set`, one
/// each; `host_wrap_key`'s `wrapping_key_id` is the one the leaf operator's
/// carried assignment names; every assignment verifies and is its operator's current
/// assignment over the reader's verified chain, the records it accepted
/// and this record; every listed host key is `Current` in a host role at
/// the reader's latest adopted state for its operator; its `record_sig`
/// set passes live acceptance against those current assignments; and its
/// sequence exceeds that of every record the reader accepted with the same
/// assignments, or equals it under the tie rule of `09-security-model.md`
/// §9.10.12.
///
/// The operator check runs before any signature work, so a stranger's
/// record fails it whatever its sequence or signatures. Each check of an
/// assignment reads only its own operator's key state.
///
/// RCTX-031 criterion 7 has the member client accept every queried address record here.
///
/// # Errors
///
/// In this order: [`AddressRecordError::ContextMismatch`];
/// [`AddressRecordError::OperatorSetMismatch`];
/// [`AddressRecordError::HostWrapKeyMismatch`]; per assignment,
/// [`AddressRecordError::NoStateForOperator`],
/// [`AddressRecordError::Assignment`], [`AddressRecordError::NotCurrent`]
/// and [`AddressRecordError::HostKeyNotCurrent`];
/// [`AddressRecordError::Acceptance`]; and
/// [`AddressRecordError::SequenceNotAbove`].
pub fn accept_address_record(
    record: ReceivedAddressRecord,
    input: AddressAcceptanceInput<'_>,
) -> Result<AcceptedAddressRecord, AddressRecordError> {
    if record.genesis_hash() != input.genesis.genesis_hash() {
        return Err(AddressRecordError::ContextMismatch);
    }
    if !names_operator_set(record.assignments(), input.operator_set) {
        return Err(AddressRecordError::OperatorSetMismatch);
    }
    // The host wrapping key is compared with the leaf operator's assignment
    // before anything uses it (§5.16.5 "Address record").
    let leaf_assignment = record
        .assignments()
        .iter()
        .find(|assignment| assignment.operator == input.operator_set.leaf_operator())
        .ok_or(AddressRecordError::OperatorSetMismatch)?;
    if *wrapping_key_id(&record.fields.host_wrap_key).as_bytes() != leaf_assignment.host_wrap_key_id
    {
        return Err(AddressRecordError::HostWrapKeyMismatch);
    }
    let mut verified = Vec::new();
    let mut currents = Vec::new();
    for assignment in record.assignments() {
        let state = input
            .operator_states
            .get(&assignment.operator)
            .ok_or(AddressRecordError::NoStateForOperator)?;
        let fresh = FreshState::check(state, input.now)
            .map_err(|stale| AddressRecordError::Assignment(HostAssignmentError::Key(stale)))?;
        let accepted = assignment
            .accept_current(ReaderGenesis::Held(input.genesis), &fresh)
            .map_err(AddressRecordError::Assignment)?;
        let pool = pool_for(
            &assignment.operator,
            input.held,
            input.accepted,
            Some(&accepted),
        );
        let current = current_over(input.genesis, assignment, &pool, state)
            .ok_or(AddressRecordError::NotCurrent)?;
        current_host(&fresh, &assignment.operator, &assignment.host_key_id)
            .map_err(|_| AddressRecordError::HostKeyNotCurrent)?;
        verified.push(accepted);
        currents.push(current);
    }
    let live = accept_live(
        &record,
        record.record_sigs(),
        LiveAcceptanceInput {
            genesis: input.genesis,
            operator_set: input.operator_set,
            signers: SignerAssignments::Current(&currents),
            operator_states: input.operator_states,
            now: input.now,
            last_accepted_heads: input.last_accepted_heads,
        },
    )
    .map_err(AddressRecordError::Acceptance)?;
    let candidate = AcceptedAddressRecord {
        record,
        assignments: verified,
        signers: live.counted_signers().to_vec(),
    };
    let same: Vec<&AcceptedAddressRecord> = input
        .accepted
        .iter()
        .filter(|held| {
            same_assignments(
                held.record.assignments(),
                candidate.record.assignments(),
                input.genesis.genesis_hash(),
            )
        })
        .collect();
    if let Some(top) = same.iter().map(|held| held.record.sequence()).max() {
        let sequence = candidate.record.sequence();
        let stands = sequence > top
            || (sequence == top
                && same
                    .iter()
                    .filter(|held| held.record.sequence() == top)
                    .all(|held| candidate.wins_tie_over(held)));
        if !stands {
            return Err(AddressRecordError::SequenceNotAbove);
        }
    }
    Ok(candidate)
}

/// The inputs of [`select_address_record`].
#[derive(Debug, Clone, Copy)]
pub struct AddressSelectionInput<'a> {
    /// The reader's held genesis.
    pub genesis: &'a HeldGenesis,
    /// The operator set in force at the reader's verified head.
    pub operator_set: &'a OperatorSet,
    /// The assignments from the reader's verified chain.
    pub held: &'a [VerifiedAssignment],
    /// The reader's latest adopted key state of each operator.
    pub operator_states: &'a OperatorStates,
    /// The reader's current time, at which each operator state must be
    /// fresh (`09-security-model.md` §9.7.1): a host key read from a state
    /// that is not stays `Current` for no selection.
    pub now: SystemTime,
}

/// Whether `candidate` names exactly `input.operator_set`, and every assignment of `candidate` is its operator's current
/// assignment over `input.held` and every accepted record's assignments,
/// and every host key it names stays `Current` at that operator's state.
fn is_current(
    candidate: &AcceptedAddressRecord,
    accepted: &[AcceptedAddressRecord],
    input: &AddressSelectionInput<'_>,
) -> bool {
    names_operator_set(candidate.record.assignments(), input.operator_set)
        && candidate.record.assignments().iter().all(|assignment| {
            let Some(state) = input.operator_states.get(&assignment.operator) else {
                return false;
            };
            let pool = pool_for(&assignment.operator, input.held, accepted, None);
            current_over(input.genesis, assignment, &pool, state).is_some()
                && FreshState::check(state, input.now).is_ok_and(|fresh| {
                    current_host(&fresh, &assignment.operator, &assignment.host_key_id).is_ok()
                })
        })
}

/// A reader's selection among the address records it accepted.
///
/// Per §5.16.5 "Address record": among `accepted`, in the order the reader
/// accepted them, the record whose assignments name exactly the operator
/// set at the reader's verified head, are current, and whose host
/// keys stay `Current`, of the highest sequence. Of two at one sequence,
/// the later takes the place of the earlier only under the tie rule of
/// `09-security-model.md` §9.10.12, so a stripped copy of a record never
/// displaces the record it was cut from. `None` when no record is current.
///
/// RCTX-031 criterion 7 has the member client connect to the route this returns.
#[must_use]
pub fn select_address_record<'r>(
    accepted: &'r [AcceptedAddressRecord],
    input: AddressSelectionInput<'_>,
) -> Option<&'r AcceptedAddressRecord> {
    let mut standing: Option<&'r AcceptedAddressRecord> = None;
    for candidate in accepted {
        if !is_current(candidate, accepted, &input) {
            continue;
        }
        standing = match standing {
            Some(held) if candidate.record.sequence() < held.record.sequence() => Some(held),
            Some(held)
                if candidate.record.sequence() == held.record.sequence()
                    && !candidate.wins_tie_over(held) =>
            {
                Some(held)
            }
            _ => Some(candidate),
        };
    }
    standing
}

/// Why no node set can be computed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AddressNodesError {
    /// A service record of an identity outside the operator set.
    #[error("a service record of an identity outside the operator set")]
    NotAnOperator,
    /// Two service records of one operator.
    #[error("two service records of one operator")]
    DuplicateServiceRecord,
}

/// The nodes an address record is published to and queried from.
///
/// Per §5.16.5 "Address record": the `SCPNode` entries of the operators'
/// verified service records, in ascending byte order of operators and then
/// in entry order, each once; and, when those records together list none,
/// every entry of `node_list`. The running context's publish and the
/// member client's query both call it, so they name the same nodes.
///
/// `node_list` is the entries of the node list the caller accepted under
/// `09-security-model.md` §9.6.3; the accepted-list type lives in
/// `scp-identity`, which this crate does not depend on.
///
/// RCTX-015 criterion 6 (publish) and RCTX-031 criterion 5 (query) call it.
///
/// # Errors
///
/// [`AddressNodesError::NotAnOperator`] for a record of an identity the
/// operator set does not list, and
/// [`AddressNodesError::DuplicateServiceRecord`] for two records of one
/// operator.
pub fn address_record_nodes(
    operator_set: &OperatorSet,
    service_records: &[VerifiedServiceRecord],
    node_list: &[NodeUrl],
) -> Result<Vec<NodeUrl>, AddressNodesError> {
    let mut by_operator: Vec<&VerifiedServiceRecord> = Vec::new();
    for record in service_records {
        if !operator_set.operators().contains(&record.identifier()) {
            return Err(AddressNodesError::NotAnOperator);
        }
        if by_operator
            .iter()
            .any(|held| held.identifier() == record.identifier())
        {
            return Err(AddressNodesError::DuplicateServiceRecord);
        }
        by_operator.push(record);
    }
    by_operator.sort_by(|a, b| a.identifier().as_bytes().cmp(b.identifier().as_bytes()));
    let mut nodes: Vec<NodeUrl> = Vec::new();
    for url in by_operator.iter().flat_map(|record| record.node_urls()) {
        if !nodes.contains(&url) {
            nodes.push(url);
        }
    }
    if nodes.is_empty() {
        for url in node_list {
            if !nodes.contains(url) {
                nodes.push(url.clone());
            }
        }
    }
    Ok(nodes)
}

#[cfg(test)]
mod tests;
