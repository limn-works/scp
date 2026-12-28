//! Leaf standing (`09-security-model.md` §9.7.1, "The leaf-key rule",
//! "Current", "Cut off by a recovery", "Abandoned"; §9.7.4.2
//! "Installation").
//!
//! A leaf's standing is a function of its identity's recorded position, the
//! tree and epoch that decide whether the position is held, and the leaf's
//! own attested key. It reads no resolver, node, clock or transport, and no
//! record of where or when a leaf was placed, so two leaves under one key
//! share a verdict and placing one leaf changes no other leaf's verdict.

use scp_crypto::composite::CompositePublicKey;
use scp_did::{EntryRole, Identifier, KeyAlgorithm, KeyCondition, StandingCommitment};
use scp_event_log::payload::Heads;
use scp_kel::{ValidatedChain, key_state_at, replay};

use scp_event_log::payload::HeadPair;

use super::{Entry, EpochTree, KeyPositions, held};

/// The key a leaf's verified `0xFF03` attestation names, with the identity
/// it binds (`09-security-model.md` §9.5.2 fields 1, 7 and 8). SCP-405
/// decodes it from the attestation body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AttestedKey<'a> {
    /// The identity the attestation binds.
    pub identifier: &'a Identifier,
    /// `active_key`: the 2,689-byte composite key that signed the
    /// attestation (§9.5.2 field 7).
    pub active_key: &'a CompositePublicKey,
    /// `active_key_algorithm`; only `0x01`, `KEY_ALGORITHM_MLDSA87_ECDSA_P384`
    /// (§9.5.2 field 8, §9.18.17), lets the leaf be current.
    pub active_key_algorithm: u8,
}

/// A leaf's standing at its identity's recorded position (§9.7.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeafStanding {
    /// Every condition of "Current" holds.
    Current,
    /// The position is Linear, or absent or not held, and a condition of
    /// "Current" fails.
    Stale(StaleCause),
    /// The position is held and Contested: the leaf is contested, not
    /// current.
    Contested,
}

/// The first condition of "Current" a leaf fails, in the order
/// [`KeyPositions::leaf_standing`] checks them.
///
/// That order is not the order §9.7.1 "Current" lists the conditions in.
/// The spec lists held, Linear and `presented` empty; the leaf-key rule;
/// no abandoning `CommitmentRollover`; the recovery rule. The code finds
/// the position's own conditions and the missing chain first, then the
/// algorithm byte, then abandonment, and the recovery rule and the key's
/// role last. The recovery rule and the role, two of the causes an
/// Update's current replacement overrides ("stale by the leaf-key rule or
/// cut off by a recovery", §9.7.1 "Authority from current leaves"), are
/// therefore named only when no other condition fails. The algorithm byte,
/// the third such cause, is named before abandonment: an abandoned leaf
/// under another algorithm is reported `AlgorithmUnsupported`, and its
/// Update is still refused, because an abandoned position makes no
/// replacement current. Every order gives the same `Current` verdict; only
/// the cause named differs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StaleCause {
    /// No position is recorded for the identity.
    NoPosition,
    /// The position is not held in the epoch.
    NotHeld,
    /// `presented` is non-empty.
    Presented,
    /// The member keeps no chain through the position's head, so no key
    /// state is read and the leaf is refused.
    ChainBytesAbsent,
    /// `active_key_algorithm` is not `0x01`: the leaf-key rule fails.
    AlgorithmUnsupported,
    /// The head chain carries an abandoning `CommitmentRollover` (§9.7.4.2
    /// R4).
    Abandoned,
    /// The head chain holds a `RootRecovery`, and no event at or above the
    /// latest one installed the attested key.
    CutOffByRecovery,
    /// The key state at the head does not list the attested key `Current` in
    /// a role that may attest a leaf: the leaf-key rule fails.
    NotCurrentInRole,
}

impl KeyPositions {
    /// The standing of the leaf whose attestation names `key`, in `epoch`,
    /// whose tree is `tree` (§9.7.1, "Current").
    ///
    /// The checks run in this order, which is not the spec's (see
    /// [`StaleCause`] for why), and the first that fails names the verdict: a position is recorded; it is held; it is Linear, else the
    /// leaf is [`LeafStanding::Contested`]; `presented` is empty; the head
    /// chain is kept; `active_key_algorithm` is `0x01`; the head chain
    /// carries no abandoning `CommitmentRollover`; the recovery rule; the
    /// key state at the head lists the key `Current` in a role that may
    /// attest a leaf. A leaf whose key was installed below the latest
    /// `RootRecovery` is cut off whatever the key state lists for it
    /// ("every leaf placed before the recovery is cut off, whatever key it
    /// names").
    #[must_use]
    pub fn leaf_standing(
        &self,
        key: AttestedKey<'_>,
        tree: &EpochTree,
        epoch: u64,
    ) -> LeafStanding {
        let Some(entry) = self.entries.get(&key.identifier.to_string()) else {
            return LeafStanding::Stale(StaleCause::NoPosition);
        };
        let position = &entry.position;
        if !held(position, tree, epoch) {
            return LeafStanding::Stale(StaleCause::NotHeld);
        }
        let head = match position.heads() {
            Heads::Contested { .. } => return LeafStanding::Contested,
            Heads::Linear(head) => head,
        };
        if !position.presented().is_empty() {
            return LeafStanding::Stale(StaleCause::Presented);
        }
        let Some(chain) = head_chain(entry, head) else {
            return LeafStanding::Stale(StaleCause::ChainBytesAbsent);
        };
        if key.active_key_algorithm != KeyAlgorithm::MlDsa87EcdsaP384Sha512.to_byte() {
            return LeafStanding::Stale(StaleCause::AlgorithmUnsupported);
        }
        let state = replay(chain);
        if matches!(
            state.standing_commitment(),
            StandingCommitment::Abandoned { .. }
        ) {
            return LeafStanding::Stale(StaleCause::Abandoned);
        }
        let key_id = *key.active_key.key_id().as_bytes();
        if let Some(recovery) = chain.latest_root_recovery_at() {
            let installed_at_or_above = installing_sequence(chain, &key_id)
                .is_some_and(|installed| installed >= recovery.sequence);
            if !installed_at_or_above {
                return LeafStanding::Stale(StaleCause::CutOffByRecovery);
            }
        }
        if !state.key_state().keys.iter().any(|entry| {
            entry.key_id == key_id
                && entry.condition == KeyCondition::Current
                && may_attest_leaf(entry.role)
        }) {
            return LeafStanding::Stale(StaleCause::NotCurrentInRole);
        }
        LeafStanding::Current
    }
}

impl KeyPositions {
    /// Whether the event that installed `key` lies at or above the latest
    /// `RootRecovery` on its identity's head chain (§9.7.1, "One re-seat
    /// per recovery": a leaf "attested under a key installed at or above
    /// R"), or `None` when the rule names no R for the identity: no
    /// position, a Contested position, no kept head chain, or no
    /// `RootRecovery` on it.
    pub(super) fn installed_at_or_above_recovery(&self, key: AttestedKey<'_>) -> Option<bool> {
        let entry = self.entries.get(&key.identifier.to_string())?;
        let Heads::Linear(head) = entry.position.heads() else {
            return None;
        };
        let chain = head_chain(entry, head)?;
        let recovery = chain.latest_root_recovery_at()?;
        Some(
            installing_sequence(chain, key.active_key.key_id().as_bytes())
                .is_some_and(|installed| installed >= recovery.sequence),
        )
    }
}

/// The kept chain through `head`, or `None` when the member keeps none.
fn head_chain<'e>(entry: &'e Entry, head: &HeadPair) -> Option<&'e ValidatedChain> {
    entry.chains.as_deref().and_then(|chains| {
        chains
            .iter()
            .find(|chain| {
                chain.head_sequence() == head.seq && chain.head_digest() == head.event_digest
            })
            .map(std::sync::Arc::as_ref)
    })
}

/// The role a key must hold `Current` for the leaf-key rule: today `#active`
/// alone (§9.7.1: "Per-device key state plugs in here and nowhere else").
/// A `Host` key attests only a context leaf, which the leaf-key rule does
/// not check.
const fn may_attest_leaf(role: EntryRole) -> bool {
    matches!(role, EntryRole::Active)
}

/// The `seq` of the event of `chain` that installed the key whose `key_id`
/// (§9.5) is `key_id`, or `None` when no event of `chain` installs it.
///
/// §9.7.4.2, **Installation**: "An event installs a key when its snapshot
/// lists the key `Current` and the key state at its predecessor (R8) does
/// not list that key `Current`; an inception installs every key it lists".
/// A key's drop is final in every role, so at most one event installs a
/// key; the latest such event is returned. A later event that lists the key
/// `Current` again, a `RootRecovery` that re-lists it included, installs
/// nothing. It reads only `chain`. Each event's key state is read by its
/// own digest, which `chain` yields, so every read finds its event; were a
/// read to find none, the function returns `None`, and the leaf it judges
/// is cut off.
#[must_use]
pub fn installing_sequence(chain: &ValidatedChain, key_id: &[u8; 32]) -> Option<u64> {
    let mut installed = None;
    let mut listed_before = false;
    for (seq, digest) in (0_u64..).zip(chain.event_digests()) {
        let state = key_state_at(chain, &digest).ok()?;
        let listed = state
            .key_state()
            .keys
            .iter()
            .any(|entry| entry.key_id == *key_id && entry.condition == KeyCondition::Current);
        if listed && !listed_before {
            installed = Some(seq);
        }
        listed_before = listed;
    }
    installed
}
