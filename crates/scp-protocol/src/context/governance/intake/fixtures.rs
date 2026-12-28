//! Fixtures of the intake and executability tests (SCP-332).
//!
//! A [`World`] is one receiver: a governance state built from genesis and
//! `MemberJoined` leaves, and the leaf maps of its one MLS epoch, whose leaf
//! `i` is the `i`th member to join, keyed by that member's composite leaf
//! key. Member `n`'s identifier, from [`id`], and its leaf key both carry
//! `n` in their first two bytes, so every member has its own.

use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;

use scp_clock::TestClock;
use scp_crypto::SignatureContext;
use scp_crypto::composite::{CompositeSigningKey, MIN_SIGNATURE_LEN};
use scp_crypto::p256::P256SecretKey;
use scp_did::{DID, Identifier};
use scp_event_log::leaf::{Actor, ContextLeafInputs, Event};
use scp_event_log::payload::{
    GovernanceActionExecutedPayload, MembershipChangePayload, encode_payload,
};
use scp_event_log::{EventPayload, EventType};
use zeroize::Zeroizing;

use super::{GovernanceIntake, GovernanceIntakeConfig, MessageContext};
use crate::context::governance::state::{GenesisGovernance, GovernanceState};
use crate::context::governance::wire::{
    ApprovalRecord, LeafSignature, ProposalRecord, VoteChoice, VoteMessage, VoteRecord,
    encode_action, leaf_key_hash,
};
use crate::context::governance::{GovernanceAction, GovernanceModelConfig, ProposalId};
use crate::context::outlets::OutletRegistrationPolicy;
use crate::context::params::{ContextMode, MemoryScope};
use crate::context::roles::{Capability, CapabilityCeiling, RoleDefinition};
use crate::context::tree_key::{
    HeldRef, LEAF_SIGNATURE_KEY_LEN, LeafMap, LeafMapEntry, LeafMaps, LeafStatus,
};

pub(in crate::context::governance) type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

/// The fixture context's `context_id`.
pub(in crate::context::governance) const CTX: &str = "ctx-governance-intake";
/// The MLS epoch of every fixture message.
pub(in crate::context::governance) const EPOCH: u64 = 3;
/// The `governance_epoch` of every fixture message.
pub(in crate::context::governance) const GOV_EPOCH: u64 = 5;
/// The `expires_epoch` of every fixture record.
pub(in crate::context::governance) const EXPIRES: u64 = 9;
/// The clock reading every fixture intake starts at.
pub(in crate::context::governance) const NOW: u64 = 1_700_000_000;
/// The voting window of every fixture model.
pub(in crate::context::governance) const WINDOW: u64 = 3_600;

/// Member `n`'s identifier.
pub(in crate::context::governance) fn id(n: u16) -> Identifier {
    let mut bytes = [0x5A; 32];
    bytes[..2].copy_from_slice(&n.to_be_bytes());
    Identifier::from_bytes(bytes)
}

/// Member `n`'s identifier in text form.
pub(in crate::context::governance) fn text(n: u16) -> String {
    id(n).to_string()
}

/// Member `n`'s DID, its identifier's text form.
pub(in crate::context::governance) fn did(n: u16) -> DID {
    DID::from(text(n))
}

/// Leaf key `n`'s composite signing key.
pub(in crate::context::governance) fn leaf_signer(n: u16) -> TestResult<CompositeSigningKey> {
    let mut seed = [0x33; 32];
    seed[..2].copy_from_slice(&n.to_be_bytes());
    Ok(scp_crypto::seed::CompositeSeed::from_bytes(&Zeroizing::new(seed))?.signing_key()?)
}

/// Leaf key `n`'s composite `signature_key`.
pub(in crate::context::governance) fn signature_key(
    n: u16,
) -> TestResult<Box<[u8; LEAF_SIGNATURE_KEY_LEN]>> {
    Ok(Box::new(*leaf_signer(n)?.public_key().as_bytes()))
}

/// Member `n`'s P-256 `active_key`, from the scalar `[0x44; 32]` with `n`
/// in its first two bytes.
fn active_key(n: u16) -> TestResult<[u8; 33]> {
    let mut scalar = [0x44; 32];
    scalar[..2].copy_from_slice(&n.to_be_bytes());
    Ok(P256SecretKey::from_scalar_bytes(&scalar)?
        .public_key()
        .to_compressed())
}

/// The fixture ceiling: every capability a fixture role or check reads.
pub(in crate::context::governance) fn ceiling() -> CapabilityCeiling {
    CapabilityCeiling::new([
        Capability::MessagesRead,
        Capability::MessagesWrite,
        Capability::MemberInvite,
        Capability::MemberRemove,
        Capability::RoleAssign,
        Capability::GovernancePropose,
        Capability::GovernanceVote,
        Capability::ContextClose,
    ])
}

fn role(name: &str, capabilities: &[Capability]) -> RoleDefinition {
    RoleDefinition {
        name: name.to_owned(),
        capabilities: capabilities.iter().cloned().collect::<HashSet<_>>(),
    }
}

/// The custom roles: `voter` holds `GovernanceVote`; `proposer` holds
/// `GovernancePropose` and `GovernanceVote` and no act capability.
fn custom_roles() -> Vec<RoleDefinition> {
    vec![
        role(
            "voter",
            &[Capability::GovernanceVote, Capability::MessagesRead],
        ),
        role(
            "proposer",
            &[Capability::GovernancePropose, Capability::GovernanceVote],
        ),
    ]
}

/// `SingleAdmin` with admin `n`.
pub(in crate::context::governance) fn single_admin(n: u16) -> GovernanceModelConfig {
    GovernanceModelConfig::SingleAdmin { admin_did: did(n) }
}

/// `Threshold` over `signers` at `threshold`, the signers sorted.
pub(in crate::context::governance) fn threshold(
    signers: &[u16],
    threshold: u32,
) -> GovernanceModelConfig {
    let mut model = GovernanceModelConfig::Threshold {
        signers: signers.iter().map(|&n| did(n)).collect(),
        threshold,
        voting_window_secs: WINDOW,
    };
    model.sort_signers();
    model
}

pub(in crate::context::governance) const fn majority() -> GovernanceModelConfig {
    GovernanceModelConfig::Majority {
        voting_window_secs: WINDOW,
        min_participation_bps: 5_000,
    }
}

pub(in crate::context::governance) const fn unanimity() -> GovernanceModelConfig {
    GovernanceModelConfig::Unanimity {
        voting_window_secs: WINDOW,
    }
}

/// The fixture genesis under `model`, with a TTL deadline when `ttl` holds.
fn genesis(model: GovernanceModelConfig, ttl: bool) -> TestResult<GenesisGovernance> {
    Ok(GenesisGovernance {
        mode: ContextMode::Encrypted,
        custom_roles: custom_roles(),
        ceiling: ceiling(),
        model,
        economic_policy: None,
        pseudonym_rotation: None,
        memory_scope: MemoryScope::Full,
        ttl_deadline: ttl.then_some(NOW + 1_000_000),
        outlet_policy: OutletRegistrationPolicy::try_new(Vec::new())?,
        node_list: None,
    })
}

/// The payload of member `n` joining or leaving in `role`.
fn membership(n: u16, role: &str) -> TestResult<EventPayload> {
    Ok(encode_payload(&MembershipChangePayload {
        subject_did: text(n),
        role_name: role.to_owned(),
    })?)
}

/// The identifier text every fixture leaf names as its actor.
const ACTOR: &str = "scp:flrkfgy6ehrwj35ay57p36ldffarlcmh2mj7smr7rauyvpreyqfa";

/// One receiver's governance state and leaf maps.
pub(in crate::context::governance) struct World {
    pub(in crate::context::governance) state: GovernanceState,
    pub(in crate::context::governance) maps: LeafMaps,
    model: GovernanceModelConfig,
    ttl: bool,
    /// Every governance leaf so far, in sequence order.
    log: Vec<Event>,
    /// The member of each leaf of the epoch-[`EPOCH`] map, in join order.
    leaves: Vec<u16>,
    /// The next leaf's sequence, which is also the commit-ordered leaf count.
    pub(in crate::context::governance) next_seq: u64,
}

impl World {
    /// Genesis under `model`, with a TTL deadline when `ttl` holds, then
    /// each `(member, role)` of `members` joining in order.
    pub(in crate::context::governance) fn new(
        model: GovernanceModelConfig,
        ttl: bool,
        members: &[(u16, &str)],
    ) -> TestResult<Self> {
        let state = GovernanceState::genesis(genesis(model.clone(), ttl)?)?;
        let mut world = Self {
            state,
            maps: LeafMaps::default(),
            model,
            ttl,
            log: Vec::new(),
            leaves: Vec::new(),
            next_seq: 0,
        };
        for &(member, role) in members {
            world
                .log
                .push(world.leaf(EventType::MemberJoined, membership(member, role)?)?);
            world.next_seq += 1;
            world.leaves.push(member);
        }
        world.refold()?;
        world.rebuild_maps(&[])?;
        Ok(world)
    }

    /// `count` members, `first..first + count`, each in `role`.
    pub(in crate::context::governance) fn many(
        first: u16,
        count: u16,
        role: &'static str,
    ) -> Vec<(u16, &'static str)> {
        (first..first + count).map(|n| (n, role)).collect()
    }

    /// Rebuilds the state from genesis and the log.
    fn refold(&mut self) -> TestResult {
        self.state =
            GovernanceState::from_leaves(genesis(self.model.clone(), self.ttl)?, &self.log)?;
        Ok(())
    }

    /// Appends one leaf and rebuilds the state.
    fn apply(&mut self, event_type: EventType, payload: EventPayload) -> TestResult {
        self.log.push(self.leaf(event_type, payload)?);
        self.next_seq += 1;
        self.refold()
    }

    fn leaf(&self, event_type: EventType, payload: EventPayload) -> TestResult<Event> {
        Ok(Event::context_leaf(ContextLeafInputs {
            event_type,
            actor_did: ACTOR.parse::<Actor>()?,
            timestamp: NOW,
            sequence: self.next_seq,
            payload,
            prev_hash: [0; 32],
        })?)
    }

    /// Member `n` joins in `role`, and the leaf maps gain its leaf.
    pub(in crate::context::governance) fn admit(&mut self, n: u16, role: &str) -> TestResult {
        self.apply(EventType::MemberJoined, membership(n, role)?)?;
        self.leaves.push(n);
        self.rebuild_maps(&[])
    }

    /// Member `n` leaves, and its leaf leaves the maps.
    pub(in crate::context::governance) fn depart(&mut self, n: u16) -> TestResult {
        let role = self
            .state
            .members()
            .get(&text(n))
            .cloned()
            .ok_or("not a member")?;
        self.apply(EventType::MemberLeft, membership(n, &role)?)?;
        self.leaves.retain(|&member| member != n);
        self.rebuild_maps(&[])
    }

    /// Applies the `GovernanceActionExecuted` leaf of `action` with
    /// `proposal_id`.
    pub(in crate::context::governance) fn execute(
        &mut self,
        action: &GovernanceAction,
        proposal_id: ProposalId,
    ) -> TestResult {
        let payload = encode_payload(&GovernanceActionExecutedPayload {
            target_did: action.target_did().map_or("", AsRef::as_ref).to_owned(),
            action_type: action.variant_name().to_owned(),
            proposal_id,
            action_bytes: encode_action(action)?.as_bytes().to_vec(),
        })?;
        self.apply(EventType::GovernanceActionExecuted, payload)
    }

    /// Applies the `GovernanceProposalRecorded` leaf of `record`, as a
    /// recording Commit appends it.
    pub(in crate::context::governance) fn record(&mut self, record: &ProposalRecord) -> TestResult {
        let payload = encode_payload(&(
            record.proposer_did.to_string(),
            record.anchor_seq,
            serde_bytes::Bytes::new(&proposal_id(record)?),
            serde_bytes::Bytes::new(record.action.as_bytes()),
        ))?;
        self.apply(EventType::GovernanceProposalRecorded, payload)
    }

    /// Appends `leaves`, which a checked Commit verified, and rebuilds the
    /// state from genesis and the whole log.
    pub(in crate::context::governance) fn append(&mut self, leaves: &[Event]) -> TestResult {
        self.log.extend_from_slice(leaves);
        self.next_seq += u64::try_from(leaves.len())?;
        self.refold()
    }

    /// Member `n`, whose `MemberJoined` leaf a checked Commit appended,
    /// gains its leaf in the maps.
    pub(in crate::context::governance) fn admit_leaf(&mut self, n: u16) -> TestResult {
        self.leaves.push(n);
        self.rebuild_maps(&[])
    }

    /// Gives member `n`'s leaf `status` in the epoch-[`EPOCH`] map.
    pub(in crate::context::governance) fn set_status(
        &mut self,
        n: u16,
        status: LeafStatus,
    ) -> TestResult {
        let at = self.at(n)?;
        let mut entries = BTreeMap::new();
        for (index, entry) in self.maps.iter().flat_map(|(_, map)| map.iter()) {
            let mut entry = entry.clone();
            if index == at.leaf_index {
                entry.status = status;
            }
            entries.insert(index, entry);
        }
        let mut maps = LeafMaps::default();
        maps.install(EPOCH, LeafMap::new(entries))?;
        self.maps = maps;
        Ok(())
    }

    /// Rebuilds the epoch-[`EPOCH`] leaf map: leaf `i` is the `i`th member
    /// still joined, keyed by its own leaf key, except that each
    /// `(member, key)` of `rekeyed` holds leaf key `key`.
    pub(in crate::context::governance) fn rebuild_maps(
        &mut self,
        rekeyed: &[(u16, u16)],
    ) -> TestResult {
        let mut entries = BTreeMap::new();
        for (index, &member) in self.leaves.iter().enumerate() {
            let key = rekeyed
                .iter()
                .find(|(rekeyed, _)| *rekeyed == member)
                .map_or(member, |&(_, key)| key);
            entries.insert(
                u32::try_from(index)?,
                LeafMapEntry {
                    identifier: id(member),
                    active_key: active_key(member)?,
                    signature_key: signature_key(key)?,
                    status: LeafStatus::Current,
                    closed: false,
                },
            );
        }
        let mut maps = LeafMaps::default();
        maps.install(EPOCH, LeafMap::new(entries))?;
        self.maps = maps;
        Ok(())
    }

    /// Member `n`'s leaf in the epoch-[`EPOCH`] map.
    pub(in crate::context::governance) fn at(&self, n: u16) -> TestResult<HeldRef> {
        let index = self
            .leaves
            .iter()
            .position(|&member| member == n)
            .ok_or("no leaf for the member")?;
        Ok(HeldRef {
            epoch: EPOCH,
            leaf_index: u32::try_from(index)?,
        })
    }

    /// The message context of a message member `sender`'s leaf sent with
    /// `sender` as the `InnerEnvelope` sender.
    pub(in crate::context::governance) fn msg(
        &self,
        sender: u16,
    ) -> TestResult<MessageContext<'_>> {
        self.msg_from(sender, sender)
    }

    /// The message context of a message leaf `leaf`'s member sent with
    /// `envelope` as the `InnerEnvelope` sender.
    pub(in crate::context::governance) fn msg_from(
        &self,
        leaf: u16,
        envelope: u16,
    ) -> TestResult<MessageContext<'_>> {
        Ok(MessageContext {
            state: &self.state,
            leaf_count: self.next_seq,
            governance_epoch: GOV_EPOCH,
            maps: &self.maps,
            at: self.at(leaf)?,
            envelope_sender: id(envelope),
        })
    }

    /// The executability view at [`GOV_EPOCH`] and [`EPOCH`].
    pub(in crate::context::governance) fn view(&self) -> super::ExecutabilityView<'_> {
        super::ExecutabilityView {
            state: &self.state,
            governance_epoch: GOV_EPOCH,
            maps: &self.maps,
            epoch: EPOCH,
        }
    }
}

/// A fresh intake on a test clock at [`NOW`].
pub(in crate::context::governance) fn intake() -> (GovernanceIntake, Arc<TestClock>) {
    let clock = Arc::new(TestClock::new(NOW));
    let intake = GovernanceIntake::create(GovernanceIntakeConfig {
        context_id: CTX.to_owned(),
        clock: clock.clone(),
    });
    (intake, clock)
}

/// An intake on a clock that reads `secs`.
pub(in crate::context::governance) fn intake_at(secs: u64) -> GovernanceIntake {
    GovernanceIntake::create(GovernanceIntakeConfig {
        context_id: CTX.to_owned(),
        clock: Arc::new(TestClock::new(secs)),
    })
}

/// A proposal record by `proposer` of `action`, anchored at `anchor`,
/// naming and signed by its own leaf key.
pub(in crate::context::governance) fn proposal(
    proposer: u16,
    action: &GovernanceAction,
    anchor: u64,
) -> TestResult<ProposalRecord> {
    proposal_with(proposer, action, anchor, EXPIRES, proposer, proposer)
}

/// A proposal record by `proposer`, naming leaf key `named` by
/// `leaf_key_hash` and signed by leaf key `signer`.
pub(in crate::context::governance) fn proposal_with(
    proposer: u16,
    action: &GovernanceAction,
    anchor: u64,
    expires: u64,
    named: u16,
    signer: u16,
) -> TestResult<ProposalRecord> {
    let mut record = ProposalRecord {
        proposer_did: id(proposer),
        action: encode_action(action)?,
        anchor_seq: anchor,
        expires_epoch: expires,
        leaf_key_hash: leaf_key_hash(&*signature_key(named)?),
        signature: LeafSignature::new(vec![0; MIN_SIGNATURE_LEN])?,
        child_params: None,
    };
    sign_proposal(&mut record, signer)?;
    Ok(record)
}

/// Signs `record` with leaf key `signer`.
pub(in crate::context::governance) fn sign_proposal(
    record: &mut ProposalRecord,
    signer: u16,
) -> TestResult {
    let preimage = record.preimage(CTX).signed_preimage()?;
    record.signature = LeafSignature::try_from(
        leaf_signer(signer)?.sign(preimage.as_bytes(), SignatureContext::Leaf)?,
    )?;
    Ok(())
}

/// The ID of `record` in [`CTX`].
pub(in crate::context::governance) fn proposal_id(
    record: &ProposalRecord,
) -> TestResult<ProposalId> {
    Ok(record.preimage(CTX).proposal_id()?)
}

/// `voter`'s signed approval of `proposal_id`, naming and signed by its own
/// leaf key, expiring at [`EXPIRES`], as an executing Commit carries it.
pub(in crate::context::governance) fn approval(
    voter: u16,
    proposal_id: &ProposalId,
) -> TestResult<ApprovalRecord> {
    approval_with(voter, proposal_id, EXPIRES, voter)
}

/// `voter`'s approval, expiring at `expires`, naming and signed by leaf key
/// `key`.
pub(in crate::context::governance) fn approval_with(
    voter: u16,
    proposal_id: &ProposalId,
    expires: u64,
    key: u16,
) -> TestResult<ApprovalRecord> {
    let message = VoteMessage::decode(&vote_with(
        voter,
        proposal_id,
        VoteChoice::Approve,
        expires,
        key,
        key,
    )?)?;
    Ok(ApprovalRecord::try_from(message.vote)?)
}

/// A vote message payload by `voter` on `proposal_id`, naming and signed by
/// its own leaf key, expiring at [`EXPIRES`].
pub(in crate::context::governance) fn vote(
    voter: u16,
    proposal_id: &ProposalId,
    choice: VoteChoice,
) -> TestResult<Vec<u8>> {
    vote_with(voter, proposal_id, choice, EXPIRES, voter, voter)
}

/// A vote message payload by `voter`, naming leaf key `named` and signed by
/// leaf key `signer`.
pub(in crate::context::governance) fn vote_with(
    voter: u16,
    proposal_id: &ProposalId,
    choice: VoteChoice,
    expires: u64,
    named: u16,
    signer: u16,
) -> TestResult<Vec<u8>> {
    let mut record = VoteRecord {
        voter_did: id(voter),
        vote: choice,
        leaf_key_hash: leaf_key_hash(&*signature_key(named)?),
        expires_epoch: expires,
        signature: LeafSignature::new(vec![0; MIN_SIGNATURE_LEN])?,
    };
    let preimage = record.preimage(CTX, proposal_id).signed_preimage()?;
    record.signature = LeafSignature::try_from(
        leaf_signer(signer)?.sign(preimage.as_bytes(), SignatureContext::Leaf)?,
    )?;
    Ok(VoteMessage {
        proposal_id: *proposal_id,
        vote: record,
    }
    .encode()?)
}
