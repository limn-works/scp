//! The checks on `A` of the drop and observation rows (`05-contexts.md`
//! §5.16.7, "Records larger than one blob"), each run on a first blob's `A`
//! before the reader fetches any chunk.
//!
//! Both read the reader's own verified chain through [`HeldChain`] and count
//! record signatures with [`accept_record`] under
//! [`Acceptance::LogAnchored`], the one log-anchored count every record at a
//! position takes (§5.16.5, "Acceptance").

use std::time::SystemTime;

use super::{DropEvidenceKind, HeadCheck, HeadRefusal, ObservationEvidenceKind, sealed};
use crate::context::acceptance::{
    Acceptance, AnchoredAcceptanceInput, OperatorStates, accept_record,
};
use crate::context::chain::{ReceivedRecordSig, SignedRecord};
use crate::context::evidence::{DROP_TAG, OBSERVATION_TAG, read_chain_entry, read_receipt};
use crate::context::first_seen::FirstSeenSet;
use crate::context::genesis::OperatorSet;
use crate::context::host_assignment::AssignmentInForce;
use crate::context::submission::HeldGenesis;

/// What is in force at one position of the reader's own verified chain.
#[derive(Debug, Clone, Copy)]
pub struct ChainInForce<'a> {
    /// The operator set in force at the position.
    pub operator_set: &'a OperatorSet,
    /// Each operator's assignment in force at the position, from
    /// [`assignments_in_force_at`](crate::context::host_assignment::assignments_in_force_at).
    pub assignments: &'a [AssignmentInForce],
}

/// The reader's own verified chain, as the drop and observation rows read
/// it (§5.16.7, "Records larger than one blob").
///
/// The reader's chain store implements it. Each method answers from the
/// entries and receipts the reader has verified, never from a record it
/// holds unverified, and answers `None` or `false` for a position or a
/// receipt it does not hold.
pub trait HeldChain {
    /// The `entry_digest` of the reader's own verified entry at
    /// `position`, or `None` when it holds no entry there.
    fn entry_digest_at(&self, position: u64) -> Option<[u8; 32]>;

    /// The operator set and assignments in force at `position` on the
    /// reader's verified chain, or `None` when the reader's chain does not
    /// reach `position`.
    fn in_force_at(&self, position: u64) -> Option<ChainInForce<'_>>;

    /// Whether the reader holds a verified receipt whose `receipt_digest`
    /// is `receipt_digest`.
    fn holds_receipt(&self, receipt_digest: &[u8; 32]) -> bool;
}

/// What both rows' checks read besides `A`.
#[derive(Clone, Copy)]
pub struct HeldChainCheck<'a> {
    /// The reader's held genesis: `A`'s records are of this context.
    pub genesis: &'a HeldGenesis,
    /// The reader's own verified chain.
    pub chain: &'a dyn HeldChain,
    /// The reader's adopted key state of each operator.
    pub operator_states: &'a OperatorStates,
    /// The reader's first-seen records (`09-security-model.md` §9.7.1).
    pub first_seen: &'a FirstSeenSet,
    /// The reader's current time: a signer's key state counts only when it
    /// is fresh then (`09-security-model.md` §9.7.1).
    pub now: SystemTime,
}

impl std::fmt::Debug for HeldChainCheck<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HeldChainCheck").finish_non_exhaustive()
    }
}

impl HeldChainCheck<'_> {
    /// Refuses `record` unless its record signatures come from at least
    /// `operator_threshold` distinct operators, each verifying as
    /// log-anchored evidence under the assignment in force at its position
    /// on the reader's own verified chain.
    fn count(
        &self,
        record: &dyn SignedRecord,
        sigs: &[ReceivedRecordSig],
        position: u64,
    ) -> Result<(), HeadRefusal> {
        let in_force = self.chain.in_force_at(position).ok_or(HeadRefusal)?;
        accept_record(
            record,
            sigs,
            Acceptance::LogAnchored(AnchoredAcceptanceInput {
                genesis: self.genesis,
                operator_set: in_force.operator_set,
                in_force: in_force.assignments,
                operator_states: self.operator_states,
                first_seen: self.first_seen,
                now: self.now,
            }),
        )
        .map(drop)
        .map_err(|_| HeadRefusal)
    }
}

/// Drop evidence's check on `A` = `tag`, `r`, `e` (§5.16.7, the drop row).
///
/// It refuses `A` unless, in this order: `tag` is 0x02; `e` is a chain
/// entry naming the reader's `genesis_hash`; `r` is a Receipt frame body at
/// `e`'s position; `e`'s `item_hash` differs from `r`'s `submission_hash`;
/// `r` or `e` lies on the reader's own chain (`e` when its `entry_digest`
/// is that of the reader's verified entry at its position, `r` when the
/// reader holds a receipt whose `receipt_digest` is `r`'s); and `r`, then
/// `e`, each carries record signatures of at least `operator_threshold`
/// distinct operators verifying as log-anchored evidence under the
/// assignments in force at that position on the reader's verified chain.
#[derive(Debug, Clone, Copy)]
pub struct DropHeadCheck<'a>(pub HeldChainCheck<'a>);

impl sealed::CheckHead for DropHeadCheck<'_> {
    fn check(&self, head_fields: &[Vec<u8>]) -> Result<(), HeadRefusal> {
        let [tag, r, e] = head_fields else {
            return Err(HeadRefusal);
        };
        if tag.as_slice() != [DROP_TAG] {
            return Err(HeadRefusal);
        }
        let check = &self.0;
        let entry = read_chain_entry(e).map_err(|_| HeadRefusal)?;
        let genesis_hash = *check.genesis.genesis_hash();
        if entry.fields().genesis_hash != genesis_hash {
            return Err(HeadRefusal);
        }
        let receipt = read_receipt(genesis_hash, r).map_err(|_| HeadRefusal)?;
        let position = entry.fields().position;
        if receipt.fields().position != position
            || entry.fields().item_hash == receipt.fields().submission_hash
        {
            return Err(HeadRefusal);
        }
        let entry_held = check.chain.entry_digest_at(position) == Some(entry.entry_digest());
        if !entry_held && !check.chain.holds_receipt(&receipt.receipt_digest()) {
            return Err(HeadRefusal);
        }
        check.count(&receipt, receipt.signatures(), position)?;
        check.count(&entry, entry.signatures(), position)
    }
}

impl HeadCheck<DropEvidenceKind> for DropHeadCheck<'_> {}

/// Observation evidence's check on `A` = `tag`, `e` (§5.16.7, the
/// observation row).
///
/// It refuses `A` unless, in this order: `tag` is 0x03; `e` is a chain
/// entry naming the reader's `genesis_hash`; the reader holds a verified
/// entry at `e`'s position whose `entry_digest` is `e`'s, so a reader that
/// holds no entry there fetches nothing (`09-security-model.md` §9.9.3 step
/// 1); and `e` carries record signatures of at least `operator_threshold`
/// distinct operators verifying as log-anchored evidence under the
/// assignments in force at that position on the reader's verified chain.
#[derive(Debug, Clone, Copy)]
pub struct ObservationHeadCheck<'a>(pub HeldChainCheck<'a>);

impl sealed::CheckHead for ObservationHeadCheck<'_> {
    fn check(&self, head_fields: &[Vec<u8>]) -> Result<(), HeadRefusal> {
        let [tag, e] = head_fields else {
            return Err(HeadRefusal);
        };
        if tag.as_slice() != [OBSERVATION_TAG] {
            return Err(HeadRefusal);
        }
        let check = &self.0;
        let entry = read_chain_entry(e).map_err(|_| HeadRefusal)?;
        if entry.fields().genesis_hash != *check.genesis.genesis_hash() {
            return Err(HeadRefusal);
        }
        let position = entry.fields().position;
        if check.chain.entry_digest_at(position) != Some(entry.entry_digest()) {
            return Err(HeadRefusal);
        }
        check.count(&entry, entry.signatures(), position)
    }
}

impl HeadCheck<ObservationEvidenceKind> for ObservationHeadCheck<'_> {}

#[cfg(test)]
mod tests;
