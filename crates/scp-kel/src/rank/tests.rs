//! Fork rank, set resolution and the accepted-chain holder
//! (`09-security-model.md` §9.7.4.2 R6, R7, R9) over chains that fork from
//! the harness's F1 inception, each suffix signed here.
//!
//! These tests sit in the crate because the retention tests drive
//! `RetentionSet` and the holder with bounds small enough to reach, which
//! only the crate can construct. They compile the integration tests' chain
//! support by path.
//!
//! Every expected rank and resolution is the test's own model of R6, read
//! from the kinds of the events a test built: a suffix ranks by its first
//! `CommitmentRollover` or `RootRecovery` past the fork, rank 1 for a
//! rollover or a `{CoSigns}` recovery (both carry a standing-root group),
//! rank 2 for a `{Lost}` recovery, and rank 3 where it holds none.
//!
//! A reveal signs with SLH-DSA-SHA2-192s, which takes seconds in a debug
//! build, so each test builds its keys once, keeps every unit it signed by
//! the digest of the fields it signed, and each generated case holds at
//! most two reveals.

use std::cell::RefCell;
use std::collections::HashMap;

use proptest::prelude::*;
use proptest::test_runner::{Config, TestRunner};

use self::chain_support::{
    Base, Error, Fixture, Recovery, Ring, Wire, f1, f2, fixes, inception, key_state_on,
    rollover_on, root_group, rotated, sha256, sign_inception, sign_on,
};
use self::fixtures::TestResult;
use super::holder::{AcceptedChainHolder, HoldError, HoldOutcome};
use super::{
    Admission, ChainPairing, Divergence, ForkRank, Rerank, ResolveError, SetResolution, TieClass,
    UnrelatedChains, pair_chains, resolve_set,
};
use crate::{EntryVerdict, EventPreimage, StandingRootSigning, ValidatedChain, validate_entry};

#[expect(
    dead_code,
    reason = "the integration tests' fixtures; these tests read a subset"
)]
#[path = "../../tests/kel/fixtures.rs"]
mod fixtures;

#[expect(
    dead_code,
    reason = "the integration tests' chain support; these tests read a subset"
)]
#[path = "../../tests/kel/chain_support.rs"]
mod chain_support;

/// The proptest cases each generated property runs. A case signs at most
/// two SLH-DSA reveals.
const CASES: u32 = 16;

/// The reveals one generated case may hold.
const REVEAL_BUDGET: usize = 2;

/// The kind of one event a test builds past the inception.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// A `KeyState` signed by the standing root, rotating `#active`.
    KeyState,
    /// A `CommitmentRollover` revealing the standing commitment's first
    /// member, signed by the standing root.
    Reveal,
    /// A `RootRecovery{CoSigns}` revealing the standing commitment's first
    /// member.
    CoSigns,
    /// A `RootRecovery{Lost}` revealing the standing commitment's first
    /// member.
    Lost,
}

impl Kind {
    /// The rank the model gives a suffix whose first reveal is this event.
    const fn rank(self) -> Option<ForkRank> {
        match self {
            Self::KeyState => None,
            Self::Reveal | Self::CoSigns => Some(ForkRank::Rank1),
            Self::Lost => Some(ForkRank::Rank2),
        }
    }
}

/// Turns every reveal of `kinds` past `budget` reveals into a `KeyState`,
/// spending `budget` on the reveals it keeps.
fn bound_reveals(kinds: &mut [Kind], budget: &mut usize) {
    for kind in kinds {
        if kind.rank().is_some() {
            if *budget == 0 {
                *kind = Kind::KeyState;
            } else {
                *budget -= 1;
            }
        }
    }
}

/// The model's tie class: R7's mapping, written here.
const fn model_class(rank: ForkRank) -> TieClass {
    match rank {
        ForkRank::Rank1 => TieClass::Rank1Terminal,
        ForkRank::Rank2 => TieClass::Rank2Terminal,
        ForkRank::Rank3 => TieClass::Rank3Pending,
    }
}

/// The keys one test signs with: the F1 fixture, its inception validated
/// once, every key a label names, and every unit signed so far by the
/// digest of its fields. Signing is hedged (§9.5), so the cache gives one
/// event one unit wherever a test builds it twice.
struct Keys {
    fixture: Fixture,
    inception: ValidatedChain,
    labels: HashMap<String, [u8; 32]>,
    units: HashMap<[u8; 32], Vec<u8>>,
}

impl Keys {
    fn new() -> Result<Self, Error> {
        let fixture = f1()?;
        let inception = chain_of(&fixture.base)?;
        Ok(Self {
            fixture,
            inception,
            labels: HashMap::new(),
            units: HashMap::new(),
        })
    }

    const fn ring(&self) -> &Ring {
        &self.fixture.ring
    }

    /// The identifier F1's inception derives.
    const fn identifier(&self) -> scp_did::Identifier {
        self.fixture.base.identifier
    }

    /// The inception's digest.
    const fn inception_head(&self) -> [u8; 32] {
        self.fixture.base.head
    }

    /// The `key_id` of the composite key `SHA-256(label)` seeds, which the
    /// ring then signs with.
    fn composite(&mut self, label: &str) -> Result<[u8; 32], Error> {
        let name = format!("composite:{label}");
        if let Some(key_id) = self.labels.get(&name) {
            return Ok(*key_id);
        }
        let key_id = self.fixture.ring.composite(label)?;
        self.labels.insert(name, key_id);
        Ok(key_id)
    }

    /// The `key_id` of the SLH-DSA key `SHA-256(label)` seeds.
    fn recovery(&mut self, label: &str) -> Result<[u8; 32], Error> {
        let name = format!("recovery:{label}");
        if let Some(key_id) = self.labels.get(&name) {
            return Ok(*key_id);
        }
        let key_id = self.fixture.ring.recovery(label)?;
        self.labels.insert(name, key_id);
        Ok(key_id)
    }

    /// The unit over `preimage`, each slot signed by the key it names past
    /// `base`'s head, signed once per distinct field bytes.
    fn sign(&mut self, base: &Base, preimage: &EventPreimage) -> Result<Vec<u8>, Error> {
        let digest = sha256(&[&Wire::of(preimage).fields()]);
        if let Some(unit) = self.units.get(&digest) {
            return Ok(unit.clone());
        }
        let unit = sign_on(self.ring(), base, preimage)?;
        self.units.insert(digest, unit.clone());
        Ok(unit)
    }
}

/// A chain under construction past the inception, with the model's view of
/// it: each event's kind and identity, and each position's digest as
/// computed here.
#[derive(Clone)]
struct Branch {
    base: Base,
    chain: ValidatedChain,
    /// The SLH-DSA key the standing commitment's first member names.
    next: [u8; 32],
    /// The kind of the event at each position past the inception.
    kinds: Vec<Kind>,
    /// Who built the event at each position past the inception, and where:
    /// two branches hold one event where they hold one identity.
    ids: Vec<(u32, u32)>,
    /// The head digest at each position, the inception's first.
    digests: Vec<[u8; 32]>,
    /// The length of the unit at each position, the inception's first.
    unit_lens: Vec<u64>,
}

impl Branch {
    /// The inception alone.
    fn inception(keys: &Keys) -> Result<Self, Error> {
        let base = keys.fixture.base.clone();
        let unit_len = base.units.first().map_or(0, Vec::len);
        Ok(Self {
            digests: vec![base.head],
            unit_lens: vec![u64::try_from(unit_len)?],
            chain: keys.inception.clone(),
            base,
            next: *keys
                .fixture
                .next
                .first()
                .ok_or("F1 commits to a next set")?,
            kinds: Vec::new(),
            ids: Vec::new(),
        })
    }

    /// The branch's head digest.
    const fn head(&self) -> [u8; 32] {
        self.base.head
    }

    /// Appends the signed unit over `preimage`.
    fn append(&mut self, preimage: &EventPreimage, unit: Vec<u8>) -> TestResult {
        self.chain = self
            .chain
            .clone()
            .extend(&unit)
            .map_err(|(_, discarded)| format!("{discarded:?}"))?;
        self.unit_lens.push(u64::try_from(unit.len())?);
        self.base = self.base.then(preimage, &Wire::of(preimage).fields(), unit);
        self.digests.push(self.base.head);
        assert_eq!(self.chain.head_digest(), self.base.head);
        Ok(())
    }

    /// Appends one event of `kind`, built by `owner`: every label names the
    /// owner and the position, so two owners never build one event.
    fn push(&mut self, keys: &mut Keys, kind: Kind, owner: u32) -> TestResult {
        let position = u32::try_from(self.ids.len())? + 1;
        let label = |role: &str| format!("rank-{owner}-{position}-{role}");
        let preimage = match kind {
            Kind::KeyState => {
                let active = keys.composite(&label("active"))?;
                key_state_on(
                    keys.ring(),
                    &self.base,
                    rotated(&self.base.snapshot, active),
                )?
            }
            Kind::Reveal => {
                let fresh = keys.recovery(&label("next"))?;
                let continuation = fixes(keys.ring(), &[fresh], 1)?;
                let preimage =
                    rollover_on(keys.ring(), &self.base, &[0], &[self.next], continuation)?;
                self.next = fresh;
                preimage
            }
            Kind::CoSigns | Kind::Lost => {
                let root = keys.composite(&label("root"))?;
                let active = keys.composite(&label("active"))?;
                let fresh = keys.recovery(&label("next"))?;
                let preimage = Recovery {
                    ring: keys.ring(),
                    base: &self.base,
                    signing: if kind == Kind::CoSigns {
                        StandingRootSigning::CoSigns {
                            standing_root_group: root_group(&[0]),
                        }
                    } else {
                        StandingRootSigning::Lost
                    },
                    reveal: &[0],
                    revealed: &[self.next],
                    k_prime: &[root],
                    k_threshold: 1,
                    active,
                    continuation: fixes(keys.ring(), &[fresh], 1)?,
                }
                .preimage()?;
                self.next = fresh;
                preimage
            }
        };
        let unit = keys.sign(&self.base, &preimage)?;
        self.append(&preimage, unit)?;
        self.kinds.push(kind);
        self.ids.push((owner, position));
        Ok(())
    }

    /// The inception followed by `kinds`, all built by `owner`.
    fn of(keys: &mut Keys, kinds: &[Kind], owner: u32) -> Result<Self, Error> {
        let mut branch = Self::inception(keys)?;
        for kind in kinds {
            branch.push(keys, *kind, owner)?;
        }
        Ok(branch)
    }

    /// The model's fork with `other`: the count of events past the
    /// inception both hold, the fork position past them, and the digest of
    /// the last.
    fn fork(&self, other: &Self) -> (usize, u64, [u8; 32]) {
        let shared = self
            .ids
            .iter()
            .zip(&other.ids)
            .take_while(|(left, right)| left == right)
            .count();
        let digest = self.digests.get(shared).copied().unwrap_or_default();
        (
            shared,
            u64::try_from(shared).unwrap_or(u64::MAX) + 1,
            digest,
        )
    }

    /// The model's rank of this branch's suffix past its first `shared`
    /// events after the inception.
    fn rank_past(&self, shared: usize) -> ForkRank {
        self.kinds
            .iter()
            .skip(shared)
            .find_map(|kind| kind.rank())
            .unwrap_or(ForkRank::Rank3)
    }

    /// Whether this branch's events lead `other`'s.
    fn is_prefix_of(&self, other: &Self) -> bool {
        other.ids.starts_with(&self.ids)
    }
}

/// The base chain, validated with no discard.
fn chain_of(base: &Base) -> Result<ValidatedChain, Error> {
    let validation = validate_entry(&base.identifier, &base.refs());
    if !validation.discarded.is_empty() {
        return Err(format!("{}: discards {:?}", base.name, validation.discarded).into());
    }
    match &validation.verdict {
        EntryVerdict::Valid { chains } => Ok(chains.single().cloned().ok_or("one chain")?),
        other => Err(format!("{}: {other:?}", base.name).into()),
    }
}

/// A valid chain of an identifier other than F1's: the F2 inception.
fn other_identifier() -> Result<ValidatedChain, Error> {
    chain_of(&f2()?.base)
}

/// An inception over F1's keys whose root group repeats index 0, an R3
/// indicator, signed by F1's root: its preimage recomputes to its own
/// identifier and fails R3, so that identifier names no valid chain.
fn invalid_inception(keys: &Keys) -> Result<Vec<u8>, Error> {
    let fixture = &keys.fixture;
    let continuation = fixes(&fixture.ring, &fixture.next, 1)?;
    let preimage = inception(
        &fixture.ring,
        &fixture.roots,
        1,
        &[0, 0],
        fixture.active,
        continuation,
    )?;
    sign_inception(&fixture.ring, &preimage)
}

/// The model's resolution of branches none of which leads another: R6's
/// winner, else every unbeaten branch and the strictest pair among them.
fn model(branches: &[&Branch]) -> Result<SetResolution, Error> {
    let compare = |i: usize, j: usize| -> Option<(ForkRank, ForkRank, u64, [u8; 32])> {
        let (left, right) = (branches.get(i)?, branches.get(j)?);
        let (shared, fork_position, digest) = left.fork(right);
        Some((
            left.rank_past(shared),
            right.rank_past(shared),
            fork_position,
            digest,
        ))
    };
    let beats = |i: usize, j: usize| {
        i != j && compare(i, j).is_some_and(|(left, right, ..)| left.number() < right.number())
    };
    let n = branches.len();
    if let Some(winner) = (0..n).find(|&i| (0..n).all(|j| i == j || beats(i, j))) {
        let head = branches.get(winner).ok_or("winner")?.head();
        return Ok(SetResolution::Winner { head });
    }
    let unbeaten: Vec<usize> = (0..n).filter(|&i| (0..n).all(|j| !beats(j, i))).collect();
    let mut strictest: Option<(u8, u64, [u8; 32], ForkRank)> = None;
    for &i in &unbeaten {
        for &j in &unbeaten {
            let Some((left, right, fork_position, digest)) = compare(i, j).filter(|_| i < j) else {
                continue;
            };
            assert_eq!(left, right, "two unbeaten branches tie");
            let key = (left.number(), fork_position, digest, left);
            if strictest.is_none_or(|best| (key.0, key.1, key.2) < (best.0, best.1, best.2)) {
                strictest = Some(key);
            }
        }
    }
    let (_, fork_position, shared_prefix_head, rank) =
        strictest.ok_or("no winner and fewer than two unbeaten branches")?;
    let mut heads: Vec<[u8; 32]> = unbeaten
        .iter()
        .filter_map(|&i| branches.get(i).map(|branch| branch.head()))
        .collect();
    heads.sort_unstable();
    Ok(SetResolution::Tie {
        class: model_class(rank),
        heads,
        shared_prefix_head,
        fork_position,
    })
}

fn arb_kind() -> impl Strategy<Value = Kind> {
    prop_oneof![
        Just(Kind::KeyState),
        Just(Kind::Reveal),
        Just(Kind::CoSigns),
        Just(Kind::Lost),
    ]
}

/// One to six kinds holding at most [`REVEAL_BUDGET`] reveals.
fn arb_kinds() -> impl Strategy<Value = Vec<Kind>> {
    proptest::collection::vec(arb_kind(), 1..=6).prop_map(|mut kinds| {
        let mut budget = REVEAL_BUDGET;
        bound_reveals(&mut kinds, &mut budget);
        kinds
    })
}

/// A trunk past the inception and two to four suffixes, each forking from
/// the trunk at positions 1 to 4 with one to three events of its own.
#[derive(Debug, Clone)]
struct ForkTree {
    trunk: Vec<Kind>,
    suffixes: Vec<(usize, Vec<Kind>)>,
}

/// A fork tree holding at most [`REVEAL_BUDGET`] reveals across its trunk
/// and every suffix.
fn arb_fork_tree() -> impl Strategy<Value = ForkTree> {
    proptest::collection::vec(arb_kind(), 0..=3).prop_flat_map(|trunk| {
        let forks = trunk.len();
        let suffixes = proptest::collection::vec(
            (0..=forks, proptest::collection::vec(arb_kind(), 1..=3)),
            2..=4,
        );
        (Just(trunk), suffixes).prop_map(|(mut trunk, mut suffixes)| {
            let mut budget = REVEAL_BUDGET;
            bound_reveals(&mut trunk, &mut budget);
            for (_, own) in &mut suffixes {
                bound_reveals(own, &mut budget);
            }
            ForkTree { trunk, suffixes }
        })
    })
}

impl ForkTree {
    /// Every frame of each suffix, the trunk's first: the suffix's chain
    /// through each position past the inception.
    fn frames(&self, keys: &mut Keys) -> Result<Vec<Vec<Branch>>, Error> {
        let mut trunk = vec![Branch::inception(keys)?];
        for kind in &self.trunk {
            let mut next = trunk.last().ok_or("the trunk")?.clone();
            next.push(keys, *kind, 0)?;
            trunk.push(next);
        }
        let mut out = Vec::new();
        for (owner, (fork_at, own)) in (1_u32..).zip(&self.suffixes) {
            let mut frames: Vec<Branch> = trunk.iter().skip(1).take(*fork_at).cloned().collect();
            let mut branch = trunk.get(*fork_at).ok_or("a fork point")?.clone();
            for kind in own {
                branch.push(keys, *kind, owner)?;
                frames.push(branch.clone());
            }
            out.push(frames);
        }
        Ok(out)
    }
}

/// A rank-3 suffix on the inception that no generated suffix equals.
fn comparator(keys: &mut Keys) -> Result<ValidatedChain, Error> {
    Ok(Branch::of(keys, &[Kind::KeyState], 99)?.chain)
}

fn diverged(pairing: ChainPairing) -> Result<Divergence, Error> {
    match pairing {
        ChainPairing::Diverged(divergence) => Ok(divergence),
        other => Err(format!("expected a divergence, got {other:?}").into()),
    }
}

/// Runs `property` over [`CASES`] values of `strategy`, every case signing
/// with one [`Keys`] built before the first case.
fn run_cases<S>(strategy: &S, property: impl Fn(&mut Keys, S::Value) -> TestResult) -> TestResult
where
    S: Strategy,
    S::Value: std::fmt::Debug,
{
    let keys = RefCell::new(Keys::new()?);
    let mut runner = TestRunner::new(Config::with_cases(CASES));
    runner
        .run(strategy, |value| {
            property(&mut keys.borrow_mut(), value)
                .map_err(|error| TestCaseError::fail(error.to_string()))
        })
        .map_err(|failure| failure.to_string().into())
}

/// AC1: once a suffix reveals C, extending it never changes its rank, and
/// every prefix carries the rank the model gives.
fn rank_is_fixed(keys: &mut Keys, kinds: &[Kind]) -> TestResult {
    let other = comparator(keys)?;
    let mut branch = Branch::inception(keys)?;
    let mut fixed = None;
    for kind in kinds {
        branch.push(keys, *kind, 1)?;
        let divergence = diverged(pair_chains(&branch.chain, &other)?)?;
        let rank = divergence.ranks[0];
        assert_eq!(
            rank,
            branch.rank_past(0),
            "{kinds:?} at {}",
            branch.ids.len()
        );
        assert_eq!(divergence.ranks[1], ForkRank::Rank3);
        assert_eq!(divergence.fork_position, 1);
        assert_eq!(divergence.shared_prefix_head, keys.inception_head());
        match fixed {
            Some(fixed) => assert_eq!(rank, fixed, "{kinds:?} changed rank"),
            None if rank != ForkRank::Rank3 => fixed = Some(rank),
            None => {}
        }
    }
    Ok(())
}

/// AC1's must-fail input: a `{Lost}` recovery then a root-signed rollover
/// of the commitment the `{Lost}` itself fixed stays rank 2.
#[test]
fn lost_recovery_then_its_own_rollover_stays_rank_2() -> TestResult {
    rank_is_fixed(
        &mut Keys::new()?,
        &[Kind::Lost, Kind::Reveal, Kind::KeyState],
    )
}

/// The other side: a rollover then a `{Lost}` stays rank 1.
#[test]
fn rollover_then_lost_recovery_stays_rank_1() -> TestResult {
    rank_is_fixed(
        &mut Keys::new()?,
        &[Kind::Reveal, Kind::Lost, Kind::KeyState],
    )
}

/// A rank-3 suffix ranks 1 once it reveals the inception's commitment
/// under the inception's root.
#[test]
fn key_state_then_root_signed_reveal_ranks_1() -> TestResult {
    rank_is_fixed(
        &mut Keys::new()?,
        &[Kind::KeyState, Kind::KeyState, Kind::Reveal, Kind::KeyState],
    )
}

/// Every ordering of `items`.
fn permutations<T: Clone>(items: &[T]) -> Vec<Vec<T>> {
    if items.len() <= 1 {
        return vec![items.to_vec()];
    }
    let mut out = Vec::new();
    for index in 0..items.len() {
        let mut rest = items.to_vec();
        let item = rest.remove(index);
        for mut tail in permutations(&rest) {
            tail.insert(0, item.clone());
            out.push(tail);
        }
    }
    out
}

/// AC2: `resolve_set` over a fork tree's leaves is the model's resolution,
/// in every input order.
fn resolves_as_the_model(keys: &mut Keys, tree: &ForkTree) -> TestResult {
    let frames = tree.frames(keys)?;
    let leaves: Vec<&Branch> = frames
        .iter()
        .map(|frames| frames.last().ok_or("a suffix has an event"))
        .collect::<Result<_, _>>()?;
    let expected = model(&leaves)?;
    let chains: Vec<ValidatedChain> = leaves.iter().map(|leaf| leaf.chain.clone()).collect();
    for order in permutations(&chains) {
        assert_eq!(resolve_set(&order)?, expected, "{tree:?}");
    }
    Ok(())
}

/// What holding the first chain returns.
fn first_held() -> HoldOutcome {
    HoldOutcome::AcceptedExtended {
        rerank: Rerank::default(),
    }
}

/// A rerank report naming only `heads` as already held.
fn already_held(heads: &[[u8; 32]]) -> Rerank {
    Rerank {
        already_held: heads.to_vec(),
        ..Rerank::default()
    }
}

/// AC3: after every frame, the holder's accepted chain is the model's: R6's
/// winner among the chains held so far, otherwise the unbeaten chain
/// received first. A chain is received with its first frame no held chain
/// holds, and a frame extending a held chain keeps that chain's place.
fn accepted_follows_every_frame(keys: &mut Keys, tree: &ForkTree, choices: &[u8]) -> TestResult {
    let frames = tree.frames(keys)?;
    let inception = Branch::inception(keys)?;
    let mut holder = AcceptedChainHolder::new();
    assert_eq!(holder.hold(inception.chain.clone())?, first_held());
    let mut held: Vec<Branch> = vec![inception];
    let mut delivered = vec![0_usize; frames.len()];
    let mut choices = choices.iter().cycle();
    loop {
        let open: Vec<usize> = (0..frames.len())
            .filter(|&suffix| delivered.get(suffix) < frames.get(suffix).map(Vec::len).as_ref())
            .collect();
        if open.is_empty() {
            return Ok(());
        }
        let pick = usize::from(*choices.next().ok_or("choices")?) % open.len();
        let suffix = *open.get(pick).ok_or("an open suffix")?;
        let at = delivered.get_mut(suffix).ok_or("a suffix")?;
        let frame = frames
            .get(suffix)
            .and_then(|frames| frames.get(*at))
            .ok_or("a frame")?;
        *at += 1;

        let outcome = holder.hold(frame.chain.clone())?;
        if held.iter().any(|chain| frame.is_prefix_of(chain)) {
            assert_eq!(outcome, HoldOutcome::AlreadyHeld, "{tree:?}");
        } else if let Some(slot) = held.iter_mut().find(|chain| chain.is_prefix_of(frame)) {
            *slot = frame.clone();
        } else {
            held.push(frame.clone());
        }

        let refs: Vec<&Branch> = held.iter().collect();
        let expected = match model(&refs)? {
            SetResolution::Winner { head } => head,
            SetResolution::Tie { heads, .. } => held
                .iter()
                .map(Branch::head)
                .find(|head| heads.contains(head))
                .ok_or("a tie names a held head")?,
            SetResolution::Empty => return Err("the holder holds a chain".into()),
        };
        let accepted = holder.accepted().ok_or("the holder holds a chain")?;
        assert_eq!(accepted.head_digest(), expected, "{tree:?} {delivered:?}");
        let held_heads: Vec<[u8; 32]> = holder.held().map(ValidatedChain::head_digest).collect();
        let model_heads: Vec<[u8; 32]> = held.iter().map(Branch::head).collect();
        assert_eq!(held_heads, model_heads, "{tree:?} {delivered:?}");
    }
}

#[test]
fn rank_is_fixed_once_suffix_reveals() -> TestResult {
    run_cases(&arb_kinds(), |keys, kinds| rank_is_fixed(keys, &kinds))
}

#[test]
fn resolve_set_ignores_input_order() -> TestResult {
    run_cases(&arb_fork_tree(), |keys, tree| {
        resolves_as_the_model(keys, &tree)
    })
}

#[test]
fn accepted_chain_ignores_arrival_order_except_first_held_tie() -> TestResult {
    let strategy = (
        arb_fork_tree(),
        proptest::collection::vec(any::<u8>(), 1..32),
    );
    run_cases(&strategy, |keys, (tree, choices)| {
        accepted_follows_every_frame(keys, &tree, &choices)
    })
}

/// AC3's must-fail inputs, fixed: two rank-1 suffixes tie terminally, and
/// the one whose first frame arrived first stays accepted while the other
/// extends before and after it.
#[test]
fn held_first_tie_survives_extensions_in_any_frame_order() -> TestResult {
    let mut keys = Keys::new()?;
    let tree = ForkTree {
        trunk: Vec::new(),
        suffixes: vec![
            (0, vec![Kind::Reveal, Kind::KeyState, Kind::KeyState]),
            (0, vec![Kind::CoSigns, Kind::KeyState]),
        ],
    };
    // A first, then B, then A's extensions last: under head-digest identity
    // A's extensions would count as received after B.
    accepted_follows_every_frame(&mut keys, &tree, &[0, 1, 1, 0, 0])?;
    // B first, then A and its extensions: B stays.
    accepted_follows_every_frame(&mut keys, &tree, &[1, 0, 0, 0, 0])
}

/// R6's composite tie takes the strictest pair: A and B tie at rank 1 at
/// position 2, and each ties D at rank 1 at position 1, so the tie names
/// position 1 and the inception even though A and B come first.
#[test]
fn composite_tie_takes_the_earliest_fork() -> TestResult {
    let mut keys = Keys::new()?;
    let tree = ForkTree {
        trunk: vec![Kind::KeyState],
        suffixes: vec![
            (1, vec![Kind::Reveal]),
            (1, vec![Kind::KeyState, Kind::Reveal]),
            (0, vec![Kind::Reveal]),
        ],
    };
    let frames = tree.frames(&mut keys)?;
    let chains: Vec<ValidatedChain> = frames
        .iter()
        .map(|frames| frames.last().map(|leaf| leaf.chain.clone()))
        .collect::<Option<_>>()
        .ok_or("leaves")?;
    let SetResolution::Tie {
        class,
        heads,
        shared_prefix_head,
        fork_position,
    } = resolve_set(&chains)?
    else {
        return Err("three rank-1 suffixes tie".into());
    };
    assert_eq!(class, TieClass::Rank1Terminal);
    assert_eq!(heads.len(), 3);
    assert_eq!(fork_position, 1);
    assert_eq!(shared_prefix_head, keys.inception_head());
    Ok(())
}

/// `latest_root_recovery_at` names the later of two `RootRecovery` events on
/// one chain, by sequence and digest, and not the first.
#[test]
fn latest_root_recovery_at_names_the_later_of_two_recoveries() -> TestResult {
    let mut keys = Keys::new()?;
    let branch = Branch::of(&mut keys, &[Kind::CoSigns, Kind::KeyState, Kind::Lost], 1)?;
    assert_eq!(
        branch.chain.latest_root_recovery_at(),
        Some(crate::RootRecoveryAt {
            sequence: 3,
            digest: branch.head(),
        })
    );
    let first = branch
        .chain
        .prefix(1)
        .ok_or("a prefix through the first recovery")?;
    assert_eq!(
        first.latest_root_recovery_at(),
        Some(crate::RootRecoveryAt {
            sequence: 1,
            digest: first.head_digest(),
        })
    );
    Ok(())
}

/// R7: two `{Lost}` recoveries tie terminally at rank 2.
#[test]
fn two_lost_recoveries_tie_at_rank_2_terminally() -> TestResult {
    let mut keys = Keys::new()?;
    let left = Branch::of(&mut keys, &[Kind::Lost], 1)?;
    let right = Branch::of(&mut keys, &[Kind::Lost], 2)?;
    let mut heads = vec![left.head(), right.head()];
    heads.sort_unstable();
    assert_eq!(
        resolve_set(&[left.chain, right.chain])?,
        SetResolution::Tie {
            class: TieClass::Rank2Terminal,
            heads,
            shared_prefix_head: keys.inception_head(),
            fork_position: 1,
        }
    );
    Ok(())
}

/// R7: two rank-3 suffixes tie pending, two rank-1 suffixes tie terminally,
/// and a rank-3 suffix beside them is beaten.
#[test]
fn tie_class_is_the_strictest_pairs() -> TestResult {
    let mut keys = Keys::new()?;
    let key_state = |keys: &mut Keys, owner| Branch::of(keys, &[Kind::KeyState], owner);
    let pending = resolve_set(&[
        key_state(&mut keys, 1)?.chain,
        key_state(&mut keys, 2)?.chain,
    ])?;
    let SetResolution::Tie {
        class,
        heads,
        fork_position,
        ..
    } = pending
    else {
        return Err(format!("expected a tie, got {pending:?}").into());
    };
    assert_eq!(class, TieClass::Rank3Pending);
    assert_eq!(heads.len(), 2);
    assert_eq!(fork_position, 1);

    let terminal = resolve_set(&[
        Branch::of(&mut keys, &[Kind::Reveal], 3)?.chain,
        Branch::of(&mut keys, &[Kind::CoSigns], 4)?.chain,
        key_state(&mut keys, 1)?.chain,
    ])?;
    let SetResolution::Tie { class, heads, .. } = terminal else {
        return Err(format!("expected a tie, got {terminal:?}").into());
    };
    assert_eq!(class, TieClass::Rank1Terminal);
    assert_eq!(heads.len(), 2, "the rank-3 suffix is beaten");
    Ok(())
}

/// AC7: a root-signed rollover on the inception (rank 1) beats a `{Lost}`
/// recovery on it (rank 2) at fork position 1, in either argument order and
/// either input order.
#[test]
fn vector_54_beats_vector_55_in_either_order() -> TestResult {
    let mut keys = Keys::new()?;
    let rollover = Branch::of(&mut keys, &[Kind::Reveal], 1)?;
    let lost = Branch::of(&mut keys, &[Kind::Lost], 2)?;
    let (v54, v55) = (rollover.chain, lost.chain);
    assert_eq!(
        pair_chains(&v54, &v55)?,
        ChainPairing::Diverged(Divergence {
            shared_prefix_head: keys.inception_head(),
            fork_position: 1,
            ranks: [ForkRank::Rank1, ForkRank::Rank2],
        })
    );
    assert_eq!(
        pair_chains(&v55, &v54)?,
        ChainPairing::Diverged(Divergence {
            shared_prefix_head: keys.inception_head(),
            fork_position: 1,
            ranks: [ForkRank::Rank2, ForkRank::Rank1],
        })
    );
    for chains in [[v54.clone(), v55.clone()], [v55, v54]] {
        assert_eq!(
            resolve_set(&chains)?,
            SetResolution::Winner {
                head: rollover.base.head
            }
        );
    }
    Ok(())
}

/// R9 at a store: the rollover displaces an earlier-held `{Lost}` recovery,
/// and a later `{Lost}` recovery is held as a rank-2 divergent suffix.
#[test]
fn holder_accepts_vector_54_in_either_arrival_order() -> TestResult {
    let mut keys = Keys::new()?;
    let inception = Branch::inception(&keys)?;
    let rollover = Branch::of(&mut keys, &[Kind::Reveal], 1)?;
    let lost = Branch::of(&mut keys, &[Kind::Lost], 2)?;
    let (v41, v54, v55) = (
        inception.chain.clone(),
        rollover.chain.clone(),
        lost.chain.clone(),
    );

    let mut holder = AcceptedChainHolder::new();
    assert_eq!(holder.accepted(), None);
    assert_eq!(holder.hold(v55.clone())?, first_held());
    assert_eq!(holder.hold(v41.clone())?, HoldOutcome::AlreadyHeld);
    assert_eq!(holder.hold(v55.clone())?, HoldOutcome::AlreadyHeld);
    assert_eq!(
        holder.hold(v54.clone())?,
        HoldOutcome::AcceptedReplaced {
            displaced: lost.head(),
            admission: Some(Admission::Retained {
                rank: ForkRank::Rank1,
                evicted: Vec::new(),
            }),
            rerank: already_held(&[rollover.head()]),
        }
    );
    let set = holder.retention().ok_or("a retention set")?;
    let [suffix] = set.suffixes() else {
        return Err("the `{Lost}` recovery is the one retained suffix".into());
    };
    assert_eq!(
        (
            suffix.head(),
            suffix.rank(),
            suffix.fork_position(),
            suffix.observed()
        ),
        (lost.head(), ForkRank::Rank2, 1, 0)
    );
    assert_eq!(Some(set.retained_bytes()), lost.unit_lens.last().copied());
    assert_eq!(set.basis_observed(), 1);
    assert_eq!(
        holder.accepted().map(ValidatedChain::head_digest),
        Some(rollover.head())
    );

    let mut holder = AcceptedChainHolder::new();
    assert_eq!(holder.hold(v41)?, first_held());
    assert_eq!(
        holder.hold(v54)?,
        HoldOutcome::AcceptedExtended {
            rerank: already_held(&[inception.head()]),
        }
    );
    assert_eq!(
        holder.hold(v55)?,
        HoldOutcome::HeldDivergent {
            admission: Admission::Retained {
                rank: ForkRank::Rank2,
                evicted: Vec::new(),
            }
        }
    );
    assert_eq!(
        holder.accepted().map(ValidatedChain::head_digest),
        Some(rollover.head())
    );
    Ok(())
}

/// R9's held-first rule moves acceptance: B0 (rank 3) is held first, A
/// (rank 1) displaces it, and B0's extension B1 reveals under the root and
/// ties A at rank 1. B is held earlier, so A becomes a divergent suffix
/// carrying the tie's rank, 1.
#[test]
fn held_first_tie_displaces_a_rank_1_chain() -> TestResult {
    let mut keys = Keys::new()?;
    let b0 = Branch::of(&mut keys, &[Kind::KeyState], 2)?;
    let a = Branch::of(&mut keys, &[Kind::Reveal], 1)?;
    let mut b1 = b0.clone();
    b1.push(&mut keys, Kind::Reveal, 2)?;

    let mut holder = AcceptedChainHolder::new();
    assert_eq!(holder.hold(b0.chain.clone())?, first_held());
    assert_eq!(
        holder.hold(a.chain.clone())?,
        HoldOutcome::AcceptedReplaced {
            displaced: b0.head(),
            admission: Some(Admission::Retained {
                rank: ForkRank::Rank1,
                evicted: Vec::new(),
            }),
            rerank: already_held(&[a.head()]),
        }
    );
    let set = holder.retention().ok_or("a retention set")?;
    let [suffix] = set.suffixes() else {
        return Err("B0 is the one retained suffix".into());
    };
    assert_eq!((suffix.head(), suffix.rank()), (b0.head(), ForkRank::Rank3));
    assert_eq!(
        holder.hold(b1.chain.clone())?,
        HoldOutcome::AcceptedReplaced {
            displaced: a.head(),
            admission: Some(Admission::Extended {
                rank: ForkRank::Rank1,
                replaced: b0.head(),
                evicted: Vec::new(),
            }),
            rerank: already_held(&[b1.head()]),
        },
        "B1 extends B0 and keeps its moment, so it ties A and was held first"
    );
    let set = holder.retention().ok_or("a retention set")?;
    let [suffix] = set.suffixes() else {
        return Err("A is the one retained suffix".into());
    };
    assert_eq!(
        (
            suffix.head(),
            suffix.rank(),
            suffix.fork_position(),
            suffix.observed()
        ),
        (a.head(), ForkRank::Rank1, 1, 1)
    );
    assert_eq!(Some(set.retained_bytes()), a.unit_lens.last().copied());
    assert_eq!(set.basis_observed(), 0);
    assert_eq!(
        holder.accepted().map(ValidatedChain::head_digest),
        Some(b1.head())
    );
    Ok(())
}

/// One `KeyState` on the inception signed twice, and a `KeyState`
/// extending the second copy. Composite signing is hedged (§9.5), so the
/// two units of one preimage differ in their signature bytes, share the
/// digest and, every signature length fixed by its algorithm, share the
/// length.
struct Copies {
    /// The first unit of the shared event.
    first: Vec<u8>,
    /// The second unit of the shared event.
    second: Vec<u8>,
    /// The inception, then the first copy.
    held: Base,
    /// The inception, then the second copy.
    copied: Base,
    /// The inception, the second copy, and its extension.
    extension: Base,
    /// The length of the extension's own unit.
    next_len: usize,
}

fn copies(keys: &mut Keys) -> Result<Copies, Error> {
    let base = keys.fixture.base.clone();
    let active = keys.composite("rank-copy-active")?;
    let preimage = key_state_on(keys.ring(), &base, rotated(&base.snapshot, active))?;
    let first = sign_on(keys.ring(), &base, &preimage)?;
    let second = sign_on(keys.ring(), &base, &preimage)?;
    if first == second {
        return Err("hedged signing gave two equal units".into());
    }
    assert_eq!(first.len(), second.len());
    let fields = Wire::of(&preimage).fields();
    let held = base.then(&preimage, &fields, first.clone());
    let copied = base.then(&preimage, &fields, second.clone());
    let extension_active = keys.composite("rank-extension-active")?;
    let next = key_state_on(
        keys.ring(),
        &copied,
        rotated(&copied.snapshot, extension_active),
    )?;
    let next_unit = keys.sign(&copied, &next)?;
    let next_len = next_unit.len();
    let extension = copied.then(&next, &Wire::of(&next).fields(), next_unit);
    Ok(Copies {
        first,
        second,
        held,
        copied,
        extension,
        next_len,
    })
}

/// R9's copy identity: an extension carrying a byte-different copy of a held
/// event keeps the held copy, so the chain and the byte bound read the copy
/// held first.
#[test]
fn extension_keeps_the_held_copy_of_a_shared_event() -> TestResult {
    let mut keys = Keys::new()?;
    let Copies {
        first,
        held,
        extension,
        next_len,
        ..
    } = copies(&mut keys)?;

    let mut holder = AcceptedChainHolder::new();
    assert_eq!(holder.hold(chain_of(&held)?)?, first_held());
    assert_eq!(
        holder.hold(chain_of(&extension)?)?,
        HoldOutcome::AcceptedExtended {
            rerank: already_held(&[held.head]),
        }
    );
    let accepted = holder.accepted().ok_or("an accepted chain")?;
    assert_eq!(accepted.head_digest(), extension.head);
    let shared = accepted.events().nth(1).ok_or("the shared event")?;
    assert_eq!(shared.unit, first.as_slice());

    let rollover = Branch::of(&mut keys, &[Kind::Reveal], 1)?;
    let HoldOutcome::AcceptedReplaced { displaced, .. } = holder.hold(rollover.chain)? else {
        return Err("a rollover beats a key state".into());
    };
    assert_eq!(displaced, extension.head);
    let set = holder.retention().ok_or("a retention set")?;
    let [suffix] = set.suffixes() else {
        return Err("the extension is the one retained suffix".into());
    };
    let kept = suffix.chain().events().nth(1).ok_or("the shared event")?;
    assert_eq!(kept.unit, first.as_slice());
    assert_eq!(set.retained_bytes(), u64::try_from(first.len() + next_len)?);
    Ok(())
}

/// Chains of two identifiers share no prefix: every entry point refuses
/// them with a typed error and the holder keeps what it held.
#[test]
fn chains_of_two_identifiers_are_refused() -> TestResult {
    let keys = Keys::new()?;
    let v41 = keys.inception;
    let v42 = other_identifier()?;
    let unrelated = UnrelatedChains {
        left: v41.identifier(),
        right: v42.identifier(),
    };
    assert_eq!(pair_chains(&v41, &v42), Err(unrelated));
    assert_eq!(
        resolve_set(&[v41.clone(), v42.clone()]),
        Err(ResolveError::Unrelated(UnrelatedChains {
            left: v42.identifier(),
            right: v41.identifier(),
        }))
    );
    let mut holder = AcceptedChainHolder::new();
    assert_eq!(holder.hold(v41.clone())?, first_held());
    assert_eq!(
        holder.hold(v42.clone()),
        Err(HoldError::Resolve(ResolveError::Unrelated(
            UnrelatedChains {
                left: v42.identifier(),
                right: v41.identifier(),
            }
        )))
    );
    assert_eq!(holder.held().count(), 1);
    assert_eq!(holder.accepted(), Some(&v41));
    assert_eq!(resolve_set::<ValidatedChain>(&[])?, SetResolution::Empty);
    Ok(())
}

mod retention;

mod verdict;

/// `from` extended by `count` `KeyState` events, the i-th rotating
/// `#active` to the composite key `"{label}-{i}"` seeds.
fn key_state_run(keys: &mut Keys, from: &Base, count: u32, label: &str) -> Result<Base, Error> {
    let mut base = from.clone();
    for step in 1..=count {
        let active = keys.composite(&format!("{label}-{step}"))?;
        let preimage = key_state_on(keys.ring(), &base, rotated(&base.snapshot, active))?;
        let unit = keys.sign(&base, &preimage)?;
        base = base.then(&preimage, &Wire::of(&preimage).fields(), unit);
    }
    Ok(base)
}

/// The units of `base` from position `from` on.
fn units_from(base: &Base, from: usize) -> Vec<&[u8]> {
    base.units.iter().skip(from).map(Vec::as_slice).collect()
}

/// `03-identity.md` §3.10.10 `RetainedLog` and `RetainedChain`: a log
/// admits the inception, then a `{Lost}` recovery on it, then a rollover on
/// it as three frames, and retains both chains in the order it first held
/// each, each read at its head and at a past event, with an event off the
/// chain refused.
#[test]
fn retained_log_reads_every_chain_it_holds() -> TestResult {
    use crate::{NotOnChain, RetainedChain, RetainedLog, key_state_at, replay};

    let mut keys = Keys::new()?;
    let v54 = Branch::of(&mut keys, &[Kind::Reveal], 1)?.base;
    let v55 = Branch::of(&mut keys, &[Kind::Lost], 2)?.base;
    let inception = keys.inception_head();

    let mut log = RetainedLog::new(v54.identifier);
    assert_eq!(log.retained(), [] as [RetainedChain; 0]);
    assert_eq!(log.admit(&units_from(&v54, 0)[..1])?, first_held());
    assert!(matches!(
        log.admit(&units_from(&v55, 1))?,
        HoldOutcome::AcceptedExtended { .. }
    ));
    assert!(matches!(
        log.admit(&units_from(&v54, 1))?,
        HoldOutcome::AcceptedReplaced { .. }
    ));
    let retained = log.retained();
    assert_eq!(
        retained
            .iter()
            .map(RetainedChain::head_digest)
            .collect::<Vec<_>>(),
        vec![v55.head, v54.head]
    );
    for (held, base) in retained.iter().zip([&v55, &v54]) {
        let chain = chain_of(base)?;
        assert_eq!(held.identifier(), &chain.identifier());
        assert_eq!(held.key_state(), replay(&chain).key_state());
        assert_eq!(held.head_sequence(), 1);
        let past = key_state_at(&chain, &inception)?.key_state().clone();
        assert_eq!(held.key_state_at(&inception)?, past);
        assert_eq!(
            held.key_state_at(&[0x5A; 32]),
            Err(NotOnChain { digest: [0x5A; 32] })
        );
    }
    Ok(())
}

/// R10's frame admission: a first event the log holds, a successor of no
/// held event, another identifier's inception and an empty frame are each
/// refused, and the log is unchanged after every refusal.
#[test]
fn retained_log_refuses_frames_frame_admission_refuses() -> TestResult {
    use crate::{FrameRefusal, RetainedChain, RetainedLog};

    let mut keys = Keys::new()?;
    let start = keys.fixture.base.clone();
    let run = key_state_run(&mut keys, &start, 2, "rank-run")?;
    let mut log = RetainedLog::new(run.identifier);
    let empty: [&[u8]; 0] = [];
    assert_eq!(log.admit(&empty), Err(FrameRefusal::Empty));
    assert_eq!(
        log.admit(&units_from(&run, 2)),
        Err(FrameRefusal::Unanchored)
    );
    assert_eq!(
        log.admit(&units_from(&f2()?.base, 0)),
        Err(FrameRefusal::Unanchored)
    );
    assert_eq!(log.admit(&units_from(&run, 0)[..2])?, first_held());
    let heads = |log: &RetainedLog| {
        log.retained()
            .iter()
            .map(RetainedChain::head_digest)
            .collect::<Vec<_>>()
    };
    let before = heads(&log);
    assert_eq!(
        log.admit(&units_from(&run, 0)),
        Err(FrameRefusal::FirstHeld)
    );
    assert_eq!(
        log.admit(&units_from(&run, 1)),
        Err(FrameRefusal::FirstHeld)
    );
    assert_eq!(heads(&log), before);
    assert!(matches!(
        log.admit(&units_from(&run, 2))?,
        HoldOutcome::AcceptedExtended { .. }
    ));
    assert_eq!(heads(&log), vec![run.head]);
    Ok(())
}

/// R3 inside one frame: with e0..e5 held, the frame [f5, g6], where f5
/// names e4 and g6 names e5, is refused at g6 with a predecessor mismatch,
/// because g6 does not extend the unit before it; the log keeps one chain.
/// f5 alone is held as a divergent suffix.
#[test]
fn retained_log_refuses_a_unit_that_does_not_extend_the_one_before() -> TestResult {
    use crate::{EventDefect, FrameRefusal, RetainedChain, RetainedLog};

    let mut keys = Keys::new()?;
    let start = keys.fixture.base.clone();
    let e4 = key_state_run(&mut keys, &start, 4, "rank-e")?;
    let e5 = key_state_run(&mut keys, &e4, 1, "rank-e5")?;
    let f5 = key_state_run(&mut keys, &e4, 1, "rank-f5")?;
    let g6 = key_state_run(&mut keys, &e5, 1, "rank-g6")?;
    let mut log = RetainedLog::new(e5.identifier);
    assert_eq!(log.admit(&units_from(&e5, 0))?, first_held());

    let (Some(f5_unit), Some(g6_unit)) = (f5.units.get(5), g6.units.get(6)) else {
        return Err("f5 and g6 units".into());
    };
    let frame: [&[u8]; 2] = [f5_unit, g6_unit];
    match log.admit(&frame) {
        Err(FrameRefusal::Illegal { index, discarded }) => {
            assert_eq!(index, 1);
            assert!(matches!(
                discarded.defect(),
                EventDefect::PredecessorMismatch { .. }
            ));
        }
        other => return Err(format!("expected Illegal at index 1, got {other:?}").into()),
    }
    let heads = |log: &RetainedLog| {
        log.retained()
            .iter()
            .map(RetainedChain::head_digest)
            .collect::<Vec<_>>()
    };
    assert_eq!(heads(&log), vec![e5.head]);
    assert!(matches!(
        log.admit(&frame[..1])?,
        HoldOutcome::HeldDivergent { .. } | HoldOutcome::AcceptedReplaced { .. }
    ));
    assert_eq!(heads(&log).len(), 2);
    assert!(heads(&log).contains(&f5.head));
    Ok(())
}
