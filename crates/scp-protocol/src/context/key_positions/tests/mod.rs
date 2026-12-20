//! Tests of key positions and `KeyHistoryAdvance` verification
//! (`09-security-model.md` §9.7.1; SCP-401).
//!
//! Every test runs at two receivers: two instances of the positions, each
//! built from nothing by the same Commits and fed the same bytes. Each Commit
//! asserts the two verdicts are equal. Every expected value is written from
//! §9.7.1's rules and §9.7.4.2 R6 and R7, or read from spec 25's text.
//!
//! The chains come from [`crate::test_kel`]: a `KeyState` reveals nothing
//! (rank 3 under R6), a `CommitmentRollover` reveals the standing commitment
//! with a root signature (rank 1), a `RootRecovery{CoSigns}` ranks 1 and a
//! `RootRecovery{Lost}` ranks 2.

mod advance;
mod classes;
mod pending;
mod structural;
mod vectors;

use scp_did::Identifier;
use scp_event_log::payload::KeyPositionRecordedPayload;

use super::{
    KeyAdvanceError, KeyHistoryAdvance, KeyPosition, KeyPositionCommit, KeyPositions, LeafHolders,
};
use crate::node::key_events::encode_key_event_frame;
use crate::test_kel::{Identity, TestResult, incept};

/// An identifier that is not a key-event identity: a committer or a member
/// whose own position no test advances.
fn member(byte: u8) -> Identifier {
    Identifier::from_bytes([byte; 32])
}

/// The committer of every Commit unless a test names another.
fn committer() -> Identifier {
    member(0xC0)
}

/// The identity X most tests advance: an inception and `rotations`
/// `KeyState`s, so its log runs from 0 to `rotations`.
fn identity_x(rotations: u8) -> TestResult<Identity> {
    (0..rotations).try_fold(incept(1, 2, 3)?, |identity, seed| {
        identity.rotate(seed.wrapping_add(10))
    })
}

/// The body of an advance carrying `identity`'s events `from..to`.
fn body(identity: &Identity, from: usize, to: usize) -> TestResult<Vec<u8>> {
    let units: Vec<&[u8]> = identity
        .units()
        .get(from..to)
        .ok_or("the identity's log is shorter than the range")?
        .iter()
        .map(Vec::as_slice)
        .collect();
    let frame = encode_key_event_frame(&identity.identifier, u64::try_from(from)?, &units)?;
    Ok(KeyHistoryAdvance::encode(&frame)?)
}

/// The body of an advance carrying every event of `identity` from `from`.
fn tail(identity: &Identity, from: usize) -> TestResult<Vec<u8>> {
    body(identity, from, identity.units().len())
}

/// The `(seq, event_digest)` pair of `identity`'s head.
fn head_of(identity: &Identity) -> TestResult<scp_event_log::payload::HeadPair> {
    Ok(scp_event_log::payload::HeadPair {
        seq: u64::try_from(identity.units().len())?
            .checked_sub(1)
            .ok_or("an empty log")?,
        event_digest: identity.head,
    })
}

/// One Commit as the receivers read it.
struct Commit {
    epoch: u64,
    committer: Identifier,
    invite: bool,
    holders: Vec<Identifier>,
    advances: Vec<Vec<u8>>,
}

impl Commit {
    /// A Commit at `epoch` by [`committer`], whose role grants
    /// `member:invite`, in an epoch whose tree holds `holders`.
    fn at(epoch: u64, holders: &[Identifier], advances: Vec<Vec<u8>>) -> Self {
        Self {
            epoch,
            committer: committer(),
            invite: true,
            holders: holders.to_vec(),
            advances,
        }
    }
}

/// Two receivers.
#[derive(Default)]
struct Receivers {
    first: KeyPositions,
    second: KeyPositions,
}

impl Receivers {
    /// Applies `commit` at both receivers, asserts their verdicts are equal,
    /// and on acceptance merges it as §9.7.1 does: the positions after the
    /// Commit, with the bytes of every position the Commit leaves unheld in
    /// the epoch it creates deleted. A key-position Commit changes no tree,
    /// so the tree after it is the tree before it.
    fn commit(
        &mut self,
        commit: &Commit,
    ) -> Result<Vec<KeyPositionRecordedPayload>, KeyAdvanceError> {
        let tree: LeafHolders = commit.holders.iter().copied().collect();
        let input = KeyPositionCommit {
            sending_epoch: commit.epoch,
            committer: &commit.committer,
            committer_grants_member_invite: commit.invite,
            tree: &tree,
            advances: &commit.advances,
        };
        let first = self.first.apply_commit(input);
        let second = self.second.apply_commit(input);
        assert_eq!(first, second, "the two receivers reach different verdicts");
        let (first, second) = (first?, second?);
        self.first = first.positions;
        self.second = second.positions;
        let epoch_after = commit.epoch.saturating_add(1);
        self.first.release_unheld(&tree, epoch_after);
        self.second.release_unheld(&tree, epoch_after);
        Ok(first.derived_leaves)
    }

    /// Merges a Commit with no advance after which the tree holds `holders`,
    /// such as the `MemberLeft` Commit that removes an identity's leaf.
    fn membership(&mut self, holders: &[Identifier], epoch_after: u64) {
        let tree: LeafHolders = holders.iter().copied().collect();
        self.first.release_unheld(&tree, epoch_after);
        self.second.release_unheld(&tree, epoch_after);
    }

    /// Seats `identifier` at both receivers.
    fn seat(&mut self, identifier: &Identifier) -> Result<(), KeyAdvanceError> {
        let first = self.first.seat(identifier);
        let second = self.second.seat(identifier);
        assert_eq!(first, second, "the two receivers seat differently");
        first
    }

    /// The position both receivers hold for `identifier`.
    fn position(&self, identifier: &Identifier) -> TestResult<KeyPosition> {
        let first = self.first.position(identifier).cloned();
        assert_eq!(
            first,
            self.second.position(identifier).cloned(),
            "the two receivers hold different positions"
        );
        Ok(first.ok_or("no position is recorded")?)
    }

    /// Whether both receivers keep chain bytes for `identifier`'s position.
    fn keeps_bytes(&self, identifier: &Identifier) -> TestResult<bool> {
        let key = identifier.to_string();
        let first = self.first.entries.get(&key).ok_or("no position")?;
        let second = self.second.entries.get(&key).ok_or("no position")?;
        assert_eq!(first.chains.is_some(), second.chains.is_some());
        Ok(first.chains.is_some())
    }

    /// The `key_positions_hash` both receivers compute.
    fn hash(&self) -> TestResult<[u8; 32]> {
        let first = self.first.hash()?;
        assert_eq!(first, self.second.hash()?);
        Ok(first)
    }
}
