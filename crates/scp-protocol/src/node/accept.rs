//! Node-list acceptance: the three steps of `09-security-model.md` §9.6.3.
//!
//! The module performs no I/O and holds no async function: each check runs
//! over bytes and chains its caller read, and the caller drives the reads.
//!
//! - [`SignerCheck`] decides §9.6.3 step 2, operators and signatures, one
//!   operator's chains at a time in the order it names. A reader feeds it
//!   the [`ResolvedState`] it adopted for each operator
//!   ([`accept_adopted`]); a node's admission feeds it the chains the node
//!   retains for each operator ("What a node keeps"), each a
//!   [`ReadChain`](crate::crypto::anchored_key::ReadChain) stamped with the
//!   instant the node read it from its store. Every chain is read only
//!   through a freshness check at the caller's current time. It is the one
//!   implementation of that step.
//! - [`NodeListSource`] is the port the native and the browser transports
//!   implement: one QUERY page from one node. [`PageWalk`] decides each
//!   page's query and when a source is exhausted under §9.7.4.2 R9.
//! - [`RefreshRun`] runs one refresh: step 1 on every record the sources
//!   served, the operators' resolution from every source, then steps 2 and
//!   3 over every served record and the one the party adopted.
//! - [`NodeListState`] is what a party persists between launches: the
//!   adopted record, each operator's adopted head, and each operator's
//!   current assignment.

use std::collections::BTreeMap;

use scp_did::{Identifier, NodeUrl};
use std::time::SystemTime;

use scp_kel::ResolvedState;

use super::list::{NodeListError, ReceivedNodeListRecord};
use super::pointer::NodeListPointer;
use crate::context::acceptance::counts;
use crate::context::chain::RecordSigError;
use crate::context::genesis::{CommitmentMismatch, CommittedGenesis};
use crate::context::host_assignment::{
    HostAssignment, HostAssignmentError, VerifiedAssignment, current_assignment_in,
};
use crate::crypto::anchored_key::{AnchoredHost, FreshState, Resolution, host_entry_at};

mod persist;
mod refresh;
mod walk;

pub use persist::{DecodedListState, PersistedListError};
pub use refresh::{
    MAX_REPORTED_REFUSALS_PER_SOURCE, NoPendingPage, OperatorUnresolved, PAGE_DEADLINE, PageRead,
    PageRequest, ReadFailure, Refresh, RefreshOutcome, RefreshRun, ShortRead, WALK_DEADLINE,
};
pub use walk::{NodeListSource, PageBlob, PageQuery, PageWalk, SourceWalk};

/// Why a party refuses a node-list record (`09-security-model.md` §9.6.3).
///
/// No variant carries bytes from the input; an operator is named by its
/// identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum NodeListRejection {
    /// The record carries no record signature: a node refuses it before
    /// it reads any key-event log ("What a node keeps").
    #[error("the node-list record carries no record signature")]
    Unsigned,
    /// A record signature's operator and host key are those of no carried
    /// assignment ("What a node keeps").
    #[error("a record signature's host key is one no carried assignment names")]
    UnassignedSignature,
    /// A record signature does not verify under the host key its
    /// `host_key_id` names, read from a chain the node retains for its
    /// operator ("What a node keeps").
    #[error("a record signature does not verify: {0}")]
    Signature(RecordSigError),
    /// No chain the node retains for a record signature's operator lists the
    /// host key its `host_key_id` names at its `key_state_head`, so no public
    /// key exists to verify it under ("What a node keeps": "with no log of
    /// an operator held, the node refuses the frame").
    #[error("no retained chain of operator {operator} lists the record signature's host key")]
    HostKeyUnlisted {
        /// The operator.
        operator: Identifier,
    },
    /// The record does not decode, including its own commitment check and
    /// the operator-set rules of step 1, and the URL rules of step 3.
    #[error("the node-list record does not decode: {0}")]
    Decode(NodeListError),
    /// Step 1: the record's `operator_set` and `rest_digest` do not commit
    /// to the pointer's `genesis_hash`.
    #[error("the record's operator set does not commit to the pointer's genesis hash: {0}")]
    Commitment(CommitmentMismatch),
    /// Step 2: no key state of the operator was held or resolved.
    #[error("no key state of operator {operator} is held")]
    OperatorUnresolved {
        /// The operator.
        operator: Identifier,
    },
    /// Step 2: the operator's carried assignment does not verify, is void,
    /// or names a host pair its key state does not list.
    #[error("operator {operator}'s carried assignment is refused: {cause}")]
    Assignment {
        /// The operator.
        operator: Identifier,
        /// Why.
        cause: HostAssignmentError,
    },
    /// Step 2: the operator's carried assignment is not its current
    /// assignment, whatever the record's sequence.
    #[error("operator {operator}'s carried assignment is not its current assignment")]
    NotCurrentAssignment {
        /// The operator.
        operator: Identifier,
    },
    /// Step 2: fewer than `operator_threshold` distinct operators' record
    /// signatures verify under host keys the carried assignments name, each
    /// `Current` in a host role.
    #[error(
        "{counted} record signatures by distinct operators under host keys `Current` in a host \
         role, below the operator threshold {threshold}"
    )]
    BelowThreshold {
        /// The distinct operators counted.
        counted: u32,
        /// The operator set's `operator_threshold`.
        threshold: u32,
    },
    /// Step 3: the record's sequence is below the party's floor for the
    /// `genesis_hash`.
    #[error("sequence {sequence} is below the floor {floor}")]
    BelowFloor {
        /// The record's sequence.
        sequence: u64,
        /// The party's floor.
        floor: u64,
    },
    /// Step 3: the record's sequence is below the pointer's
    /// `min_list_sequence`.
    #[error("sequence {sequence} is below the release's min_list_sequence {min_list_sequence}")]
    BelowReleaseFloor {
        /// The record's sequence.
        sequence: u64,
        /// The pointer's `min_list_sequence`.
        min_list_sequence: u64,
    },
}

/// The one state a reader adopted for each operator, which it feeds step 2
/// through [`accept_adopted`].
#[derive(Debug, Clone, Default)]
pub struct AdoptedStates {
    states: BTreeMap<Identifier, ResolvedState>,
}

impl AdoptedStates {
    /// Keys each state by its own identifier.
    #[must_use]
    pub fn new(states: impl IntoIterator<Item = ResolvedState>) -> Self {
        Self {
            states: states
                .into_iter()
                .map(|state| (*state.identifier(), state))
                .collect(),
        }
    }

    /// The state adopted for `operator`.
    #[must_use]
    pub fn get(&self, operator: &Identifier) -> Option<&ResolvedState> {
        self.states.get(operator)
    }
}

/// What step 2 accepted: each carried assignment, as its operator's current
/// assignment, the counted signers, and every chain it read.
#[derive(Debug, Clone)]
pub struct AcceptedSigners<C> {
    assignments: Vec<VerifiedAssignment>,
    counted: Vec<(Identifier, [u8; 32])>,
    chains: BTreeMap<Identifier, Vec<C>>,
}

impl<C> AcceptedSigners<C> {
    /// Each carried assignment, verified as its operator's current
    /// assignment, in the record's order.
    #[must_use]
    pub fn assignments(&self) -> &[VerifiedAssignment] {
        &self.assignments
    }

    /// The (`operator`, `host_key_id`) of each counted record signature, in
    /// ascending byte order of operators.
    #[must_use]
    pub fn counted(&self) -> &[(Identifier, [u8; 32])] {
        &self.counted
    }

    /// Every chain step 2 read, by operator, so a caller reads no log twice.
    #[must_use]
    pub fn into_chains(self) -> BTreeMap<Identifier, Vec<C>> {
        self.chains
    }
}

/// The checks "What a node keeps" runs before it reads any key-event log.
///
/// Each is for availability only: the record carries a record signature,
/// and each record signature's `host_key_id` is one a carried assignment of
/// its operator names. Whether each signature verifies needs its key, which
/// only a retained chain holds, so [`verify_own_signatures`] decides that
/// after step 2 has read the chains.
///
/// # Errors
///
/// [`NodeListRejection::Unsigned`] and [`NodeListRejection::UnassignedSignature`],
/// for the first signature that fails.
pub fn check_own_signatures(record: &ReceivedNodeListRecord) -> Result<(), NodeListRejection> {
    if record.record_sigs().is_empty() {
        return Err(NodeListRejection::Unsigned);
    }
    for sig in record.record_sigs() {
        if !record.assignments().iter().any(|assignment| {
            assignment.operator == sig.operator && assignment.host_key_id == sig.host_key_id
        }) {
            return Err(NodeListRejection::UnassignedSignature);
        }
    }
    Ok(())
}

/// "What a node keeps": every record signature verifies "under the host key
/// its `host_key_id` names, whose public key the node reads from a chain it
/// retains for that operator" (§9.6.3).
///
/// `chains` are the chains step 2 read, by operator
/// ([`AcceptedSigners::into_chains`]), so the check reads no log twice; a
/// signature's key is the host entry its `host_key_id` names at its
/// `key_state_head` on any of its operator's chains, read at `now`.
///
/// # Errors
///
/// [`NodeListRejection::HostKeyUnlisted`] when no chain of the operator
/// lists the key, and [`NodeListRejection::Signature`] when the signature
/// does not verify under it, for the first signature that fails.
pub fn verify_own_signatures<C: Resolution>(
    record: &ReceivedNodeListRecord,
    chains: &BTreeMap<Identifier, Vec<C>>,
    now: SystemTime,
) -> Result<(), NodeListRejection> {
    for sig in record.record_sigs() {
        let key = chains
            .get(&sig.operator)
            .map_or(&[][..], Vec::as_slice)
            .iter()
            .filter_map(|chain| FreshState::check(chain, now).ok())
            .find_map(|fresh| {
                host_entry_at(&fresh, &sig.operator, &sig.key_state_head, &sig.host_key_id)
                    .ok()
                    .map(|anchored| match anchored {
                        AnchoredHost::Uncompromised(entry)
                        | AnchoredHost::Compromised { entry, .. } => entry.key,
                    })
            })
            .ok_or(NodeListRejection::HostKeyUnlisted {
                operator: sig.operator,
            })?;
        sig.verify_under_key(record, &key)
            .map_err(NodeListRejection::Signature)?;
    }
    Ok(())
}

/// The verdict on one carried assignment under one chain, read fresh at
/// `now`: the verified assignment, or the rejection the chain gives.
fn accepted_under<C: Resolution>(
    assignment: &HostAssignment,
    genesis_hash: &[u8; 32],
    held: &[HostAssignment],
    read: &C,
    now: SystemTime,
) -> Result<VerifiedAssignment, NodeListRejection> {
    let operator = assignment.operator;
    let fresh = FreshState::check(read, now).map_err(|stale| NodeListRejection::Assignment {
        operator,
        cause: HostAssignmentError::Key(stale),
    })?;
    let chain = fresh.state();
    let verified = assignment
        .accept_current_in(genesis_hash, &fresh)
        .map_err(|cause| NodeListRejection::Assignment { operator, cause })?;
    // The pool the current assignment is decided over: every held
    // assignment of the operator that still verifies at this chain, and this
    // one (`05-contexts.md` §5.16.5 "Host assignment").
    let mut pool: Vec<VerifiedAssignment> = held
        .iter()
        .filter(|other| other.operator == operator)
        .filter_map(|other| other.accept_current_in(genesis_hash, &fresh).ok())
        .collect();
    pool.push(verified.clone());
    match current_assignment_in(genesis_hash, &pool, chain) {
        Ok(current)
            if current
                .assignment()
                .is_same_assignment(assignment, genesis_hash) =>
        {
            Ok(verified)
        }
        _ => Err(NodeListRejection::NotCurrentAssignment { operator }),
    }
}

/// `09-security-model.md` §9.6.3 step 2 for one record in one context,
/// fed one operator's chains at a time.
///
/// Every carried assignment verifies under its operator's `#active` key
/// `Current` at a chain fed for that operator, is not void, and is the
/// operator's current assignment over `held` and itself; and at least
/// `operator_threshold` of the record's signatures, by distinct operators,
/// verify under host keys those assignments name, each `Current` in a host
/// role at that chain's head.
///
/// The decoder of [`ReceivedNodeListRecord`] already refused an assignment
/// whose operator `operator_set` does not list and two assignments of one
/// operator. A reader feeds the one state it adopted per operator and passes
/// the assignments of the records it accepted before as `held`; a node
/// feeds every chain it retains and passes the assignments of the records it
/// holds at the routing id, and an assignment passes under any one chain
/// that passes it.
///
/// The order bounds the work a party with no operator key can cause:
/// [`SignerCheck::begin`] counts the signatures whose operator and host key
/// a carried assignment names before any chain is read, and refuses a count
/// below the threshold; then [`SignerCheck::next_operator`] names the
/// operators of those assignments first, each once, and the first
/// assignment that fails refuses the record, so the caller reads no further
/// chain.
#[derive(Debug)]
pub struct SignerCheck<'r, C> {
    record: &'r ReceivedNodeListRecord,
    genesis_hash: [u8; 32],
    held: Vec<HostAssignment>,
    /// Each named signature's index and the assignment that names it.
    named: Vec<(usize, HostAssignment)>,
    /// The carried assignments in the order their operators are read.
    order: Vec<HostAssignment>,
    next: usize,
    read: BTreeMap<Identifier, Vec<C>>,
    /// Per operator, the chains that pass its assignment, by index.
    passing: BTreeMap<Identifier, Vec<usize>>,
    /// Per operator, the current time its chains were offered at, at which
    /// the count reads them fresh.
    offered_at: BTreeMap<Identifier, SystemTime>,
    verified: BTreeMap<Identifier, VerifiedAssignment>,
    /// The operators the caller resolved to no state, in the order named.
    withheld: Vec<Identifier>,
}

/// Step 2's verdict on a record at the states a party resolved
/// (`09-security-model.md` §9.6.3 step 3).
#[derive(Debug, Clone)]
pub enum StepTwo<C> {
    /// Every carried assignment's operator resolved, each assignment passes,
    /// and at least `operator_threshold` signatures count.
    Passes(AcceptedSigners<C>),
    /// A resolved state refuses a carried assignment, or the signatures
    /// that count at resolved states plus those whose operators are
    /// unresolved number fewer than `operator_threshold`, so the record
    /// fails whatever the unresolved operators resolve to.
    Refused(NodeListRejection),
    /// Every resolved state passes its assignment and the unresolved
    /// operators could still bring the count to the threshold: the states
    /// resolved decide nothing.
    Undecided {
        /// The operators resolved to no state, in the order step 2 named
        /// them.
        unresolved: Vec<Identifier>,
    },
}

impl<'r, C: Resolution> SignerCheck<'r, C> {
    /// Runs the checks that read no chain.
    ///
    /// # Errors
    ///
    /// [`NodeListRejection::Commitment`] when the record is of another
    /// context than `genesis`, and [`NodeListRejection::BelowThreshold`]
    /// when fewer than `operator_threshold` signatures name a carried
    /// assignment.
    pub fn begin(
        record: &'r ReceivedNodeListRecord,
        genesis: &CommittedGenesis,
        held: &[HostAssignment],
    ) -> Result<Self, NodeListRejection> {
        let genesis_hash = *genesis.genesis_hash();
        if *record.genesis_hash() != genesis_hash {
            return Err(NodeListRejection::Commitment(CommitmentMismatch));
        }
        let operator_set = record.operator_set();
        let threshold = operator_set.operator_threshold();
        let carried = record.assignments();
        // The decoder keeps the signatures in ascending operator order with
        // no operator twice, so each named signature is a distinct
        // operator's.
        let named: Vec<(usize, HostAssignment)> = record
            .record_sigs()
            .iter()
            .enumerate()
            .filter(|(_, sig)| operator_set.operators().contains(&sig.operator))
            .filter_map(|(at, sig)| {
                carried
                    .iter()
                    .find(|assignment| {
                        assignment.operator == sig.operator
                            && assignment.host_key_id == sig.host_key_id
                    })
                    .map(|assignment| (at, assignment.clone()))
            })
            .collect();
        let named_count = u32::try_from(named.len()).unwrap_or(u32::MAX);
        if named_count < threshold {
            return Err(NodeListRejection::BelowThreshold {
                counted: named_count,
                threshold,
            });
        }
        let order: Vec<HostAssignment> = named
            .iter()
            .map(|(_, assignment)| assignment.clone())
            .chain(
                carried
                    .iter()
                    .filter(|assignment| {
                        !named
                            .iter()
                            .any(|(_, first)| first.operator == assignment.operator)
                    })
                    .cloned(),
            )
            .collect();
        Ok(Self {
            record,
            genesis_hash,
            held: held.to_vec(),
            named,
            order,
            next: 0,
            read: BTreeMap::new(),
            passing: BTreeMap::new(),
            offered_at: BTreeMap::new(),
            verified: BTreeMap::new(),
            withheld: Vec::new(),
        })
    }

    /// The operator whose chains [`Self::offer`] takes next, or `None` once
    /// every carried assignment's operator was fed.
    #[must_use]
    pub fn next_operator(&self) -> Option<PendingOperator> {
        self.order.get(self.next).map(|assignment| PendingOperator {
            index: self.next,
            operator: assignment.operator,
        })
    }

    /// Checks `pending`'s carried assignment under `chains`, every chain the
    /// caller holds for that operator, each read fresh at `now`, the
    /// caller's current time (`09-security-model.md` §9.7.1): a chain whose
    /// read is not fresh passes nothing.
    ///
    /// # Errors
    ///
    /// [`NodeListRejection::OperatorUnresolved`] for no chain, or for a
    /// `pending` that is not the operator [`Self::next_operator`] names now;
    /// and the first chain's [`NodeListRejection::Assignment`] or
    /// [`NodeListRejection::NotCurrentAssignment`] when no chain passes the
    /// assignment. The caller then reads no further chain.
    pub fn offer(
        &mut self,
        pending: &PendingOperator,
        chains: Vec<C>,
        now: SystemTime,
    ) -> Result<(), NodeListRejection> {
        let operator = pending.operator;
        let Some(assignment) = self
            .order
            .get(self.next)
            .cloned()
            .filter(|assignment| pending.index == self.next && assignment.operator == operator)
        else {
            return Err(NodeListRejection::OperatorUnresolved { operator });
        };
        if chains.is_empty() {
            return Err(NodeListRejection::OperatorUnresolved { operator });
        }
        let mut first_refusal = None;
        let mut passed = Vec::new();
        for (at, chain) in chains.iter().enumerate() {
            match accepted_under(&assignment, &self.genesis_hash, &self.held, chain, now) {
                Ok(accepted) => {
                    self.verified.entry(operator).or_insert(accepted);
                    passed.push(at);
                }
                Err(refusal) => {
                    first_refusal.get_or_insert(refusal);
                }
            }
        }
        if passed.is_empty() {
            return Err(first_refusal.unwrap_or(NodeListRejection::OperatorUnresolved { operator }));
        }
        self.passing.insert(operator, passed);
        self.offered_at.insert(operator, now);
        self.read.insert(operator, chains);
        self.next += 1;
        Ok(())
    }

    /// Records that the caller resolved `pending`'s operator to no state,
    /// and moves to the next operator; [`Self::decide`] then reads that
    /// operator's signatures as ones that might count.
    ///
    /// # Errors
    ///
    /// [`NodeListRejection::OperatorUnresolved`] for a `pending` that is not
    /// the operator [`Self::next_operator`] names now.
    pub fn withhold(&mut self, pending: &PendingOperator) -> Result<(), NodeListRejection> {
        let operator = pending.operator;
        let named_now = self.order.get(self.next).is_some_and(|assignment| {
            pending.index == self.next && assignment.operator == operator
        });
        if !named_now {
            return Err(NodeListRejection::OperatorUnresolved { operator });
        }
        self.withheld.push(operator);
        self.next += 1;
        Ok(())
    }

    /// Step 2's verdict at the operators fed so far: an operator neither
    /// offered nor withheld reads as unresolved. The count runs over the
    /// chains that passed their assignments, and the signatures whose
    /// operators are unresolved are what could still count.
    #[must_use]
    pub fn decide(mut self) -> StepTwo<C> {
        while let Some(pending) = self.next_operator() {
            self.withheld.push(pending.operator);
            self.next += 1;
        }
        let (counted, threshold) = self.count();
        let counted_len = u32::try_from(counted.len()).unwrap_or(u32::MAX);
        let open = self
            .named
            .iter()
            .filter(|(_, assignment)| self.withheld.contains(&assignment.operator))
            .count();
        let reachable = counted_len.saturating_add(u32::try_from(open).unwrap_or(u32::MAX));
        if reachable < threshold {
            return StepTwo::Refused(NodeListRejection::BelowThreshold {
                counted: counted_len,
                threshold,
            });
        }
        if self.withheld.is_empty() {
            StepTwo::Passes(self.accepted(counted))
        } else {
            StepTwo::Undecided {
                unresolved: self.withheld,
            }
        }
    }

    /// Counts the named signatures once every operator was fed: step 2 with
    /// no operator unresolved, as node admission runs it.
    ///
    /// # Errors
    ///
    /// [`NodeListRejection::OperatorUnresolved`] naming the first operator
    /// not fed or withheld, and [`NodeListRejection::BelowThreshold`] when
    /// fewer than `operator_threshold` signatures count.
    pub fn finish(self) -> Result<AcceptedSigners<C>, NodeListRejection> {
        let unresolved = self
            .next_operator()
            .map(|pending| pending.operator)
            .or_else(|| self.withheld.first().copied());
        if let Some(operator) = unresolved {
            return Err(NodeListRejection::OperatorUnresolved { operator });
        }
        let (counted, threshold) = self.count();
        let counted_len = u32::try_from(counted.len()).unwrap_or(u32::MAX);
        if counted_len < threshold {
            return Err(NodeListRejection::BelowThreshold {
                counted: counted_len,
                threshold,
            });
        }
        Ok(self.accepted(counted))
    }

    /// The signatures that count at the chains fed, and the threshold.
    fn count(&self) -> (Vec<(Identifier, [u8; 32])>, u32) {
        (
            count_signatures(
                self.record,
                &self.named,
                &self.read,
                &self.passing,
                &self.offered_at,
            ),
            self.record.operator_set().operator_threshold(),
        )
    }

    fn accepted(self, counted: Vec<(Identifier, [u8; 32])>) -> AcceptedSigners<C> {
        AcceptedSigners {
            assignments: self
                .record
                .assignments()
                .iter()
                .filter_map(|assignment| self.verified.get(&assignment.operator).cloned())
                .collect(),
            counted,
            chains: self.read,
        }
    }
}

/// Step 2 over the one state a reader adopted for each operator.
///
/// It is a [`SignerCheck`] fed from `states`, an operator with no adopted
/// state withheld, and its [`SignerCheck::decide`] verdict. A refusal by
/// [`SignerCheck::begin`] or by a resolved state's [`SignerCheck::offer`]
/// is [`StepTwo::Refused`].
#[must_use]
pub fn accept_adopted(
    record: &ReceivedNodeListRecord,
    genesis: &CommittedGenesis,
    held: &[HostAssignment],
    states: &AdoptedStates,
    now: SystemTime,
) -> StepTwo<ResolvedState> {
    let mut check = match SignerCheck::begin(record, genesis, held) {
        Ok(check) => check,
        Err(rejection) => return StepTwo::Refused(rejection),
    };
    while let Some(pending) = check.next_operator() {
        let fed = match states.get(pending.operator()) {
            Some(state) => check.offer(&pending, vec![state.clone()], now),
            None => check.withhold(&pending),
        };
        if let Err(rejection) = fed {
            return StepTwo::Refused(rejection);
        }
    }
    check.decide()
}

/// The operator a [`SignerCheck`] takes chains for next. Only
/// [`SignerCheck::next_operator`] makes one, and [`SignerCheck::offer`]
/// refuses one it did not name for the operator it takes now.
#[derive(Debug, PartialEq, Eq)]
pub struct PendingOperator {
    index: usize,
    operator: Identifier,
}

impl PendingOperator {
    /// The operator whose chains the caller reads.
    #[must_use]
    pub const fn operator(&self) -> &Identifier {
        &self.operator
    }
}

/// The named signatures of `record` that count: each once, under the host
/// key its assignment names, where any chain of its operator that passed
/// that assignment, read fresh at the time it was offered at, lists the key
/// `Current` at its head.
fn count_signatures<C: Resolution>(
    record: &ReceivedNodeListRecord,
    named: &[(usize, HostAssignment)],
    read: &BTreeMap<Identifier, Vec<C>>,
    passing: &BTreeMap<Identifier, Vec<usize>>,
    offered_at: &BTreeMap<Identifier, SystemTime>,
) -> Vec<(Identifier, [u8; 32])> {
    let record_digest = record.node_list_digest();
    let mut counted: Vec<(Identifier, [u8; 32])> = Vec::new();
    for (at, assignment) in named {
        let Some(sig) = record.record_sigs().get(*at) else {
            continue;
        };
        let held_chains = read.get(&sig.operator).map_or(&[][..], Vec::as_slice);
        let Some(now) = offered_at.get(&sig.operator).copied() else {
            continue;
        };
        let counts_once = passing.get(&sig.operator).is_some_and(|indices| {
            indices.iter().any(|index| {
                held_chains
                    .get(*index)
                    .and_then(|chain| FreshState::check(chain, now).ok())
                    .is_some_and(|fresh| {
                        counts(sig, &record_digest, &assignment.host_key_id, &fresh, None)
                    })
            })
        });
        if counts_once {
            counted.push((sig.operator, sig.host_key_id));
        }
    }
    counted
}

/// A node list a party accepted under §9.6.3: the record, its sequence and
/// URLs, and the genesis it was accepted under. Only [`RefreshRun`] and
/// [`NodeListState::decode`] construct it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcceptedNodeList {
    record: ReceivedNodeListRecord,
    genesis: CommittedGenesis,
}

impl AcceptedNodeList {
    /// The record's sequence.
    #[must_use]
    pub const fn sequence(&self) -> u64 {
        self.record.sequence()
    }

    /// The record's URLs, in ascending byte order.
    #[must_use]
    pub fn urls(&self) -> &[NodeUrl] {
        self.record.urls()
    }

    /// The record's `node_list_digest`.
    #[must_use]
    pub const fn node_list_digest(&self) -> [u8; 32] {
        self.record.node_list_digest()
    }

    /// The node-list context's `genesis_hash`.
    #[must_use]
    pub const fn genesis_hash(&self) -> &[u8; 32] {
        self.genesis.genesis_hash()
    }

    /// The accepted record.
    #[must_use]
    pub const fn record(&self) -> &ReceivedNodeListRecord {
        &self.record
    }
}

/// An operator's adopted head, persisted as its floor for later launches
/// (§9.6.3 step 3), and its current assignment in the node-list context.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperatorFloor {
    /// The preimage digest of the adopted head.
    pub head: [u8; 32],
    /// The adopted head's sequence.
    pub sequence: u64,
    /// The operator's current assignment as the last accepted record
    /// carried it.
    pub assignment: Option<HostAssignment>,
}

/// What a party holds of the node list between refreshes and launches.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NodeListState {
    adopted: Option<AcceptedNodeList>,
    operators: BTreeMap<Identifier, OperatorFloor>,
}

impl NodeListState {
    /// The list the party adopted, or `None` where it holds none.
    #[must_use]
    pub const fn adopted(&self) -> Option<&AcceptedNodeList> {
        self.adopted.as_ref()
    }

    /// Each operator's persisted floor.
    #[must_use]
    pub const fn operators(&self) -> &BTreeMap<Identifier, OperatorFloor> {
        &self.operators
    }
}

#[cfg(test)]
mod tests;
