//! The verdict a resolution returns: R11's classification of the candidate
//! head, R12's baseline, R14's six verdicts, and the key state a
//! `Confirmed` or `Adopted` verdict accepts (`09-security-model.md`
//! §9.7.4.2 R9, R11, R12, R14; `03-identity.md` §3.10.10).
//!
//! [`classify`] is pure: it reads what the sources served and the
//! [`RetentionSet`] the verifier holds, and returns the verdict with the set
//! the verifier persists next. R14's order, persisting before acting on the
//! verdict, is its caller's.

#![forbid(clippy::wildcard_enum_match_arm)]

use std::collections::{BTreeSet, HashSet};
use std::time::{Duration, SystemTime};

use scp_did::{Identifier, KeyState, NodeUrl, StandingCommitment};

use crate::chain_view::{ChainView, sealed};
use crate::constants::{FIRST_CONTACT_FLOOR, MAX_ATTESTATION_KEY_RESOLUTION_STALENESS};
use crate::rank::{
    Admission, ChainPairing, NoResolution, Rerank, ResolveError, RetainedSuffix, RetentionBasis,
    RetentionError, RetentionSet, SetResolution, TieClass, pair_chains, resolve_set,
};
use crate::validate::{EntryVerdict, ReplayedState, ValidatedChain, replay, validate_entry};
use scp_did::KeyEntry;

/// [`MAX_ATTESTATION_KEY_RESOLUTION_STALENESS`] as a duration.
const STALENESS: Duration = Duration::from_secs(MAX_ATTESTATION_KEY_RESOLUTION_STALENESS);

/// The six verdicts a resolution returns (`09-security-model.md` §9.7.4.2
/// R14). Every SDK binding carries the type name and all six variant names
/// verbatim.
///
/// `Invalid` carries no position: only the inception makes an identifier
/// invalid.
///
/// ```compile_fail,E0559
/// let _ = scp_kel::ResolutionVerdict::Invalid { at_event: 3 };
/// ```
///
/// The positive control:
///
/// ```
/// let v = scp_kel::ResolutionVerdict::Invalid;
/// assert!(matches!(v, scp_kel::ResolutionVerdict::Invalid));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolutionVerdict {
    /// The candidate head equals the accepted head at an equal sequence.
    Confirmed,
    /// The verifier replaced its baseline. `baseline_decreased` is true where
    /// the adopted head sits at a lower sequence than the head it replaced.
    Adopted {
        /// The adopted head's digest.
        head: [u8; 32],
        /// Whether the adopted head's sequence is below the replaced head's.
        baseline_decreased: bool,
    },
    /// R6 ranked two suffixes as a tie and R7 classified it. `residue` counts
    /// the candidates the verifier could not retain under R9's bounds.
    Contested {
        /// R7's class of the strictest tied pair.
        tie: TieClass,
        /// Every tied head, in ascending byte order.
        heads: Vec<[u8; 32]>,
        /// The strictest tied pair's shared prefix head.
        shared_prefix_head: [u8; 32],
        /// The strictest tied pair's fork position.
        fork_position: u64,
        /// The candidates this resolution could not retain.
        residue: u32,
    },
    /// The verifier reached no verdict on the bytes it read.
    Inconclusive {
        /// Why.
        cause: InconclusiveCause,
    },
    /// The inception event recomputes to the served identifier and fails
    /// R2 or R3, so the identifier names no valid chain.
    Invalid,
    /// The candidate head sat at a strictly lower sequence on the accepted
    /// chain, so the verifier changed no stored state.
    Discarded {
        /// The accepted head's digest.
        accepted_head: [u8; 32],
    },
}

/// Why a resolution was inconclusive (`09-security-model.md` §9.7.4.2 R14).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InconclusiveCause {
    /// The verifier holds no event for the sequences `range` names.
    /// `failed_sources` holds the node URLs that failed to serve, and it is
    /// empty where R9's fetch bound stopped the verifier itself.
    MissingEvents {
        /// The sequences the verifier holds no event for.
        range: SequenceRange,
        /// The sources that failed to serve.
        failed_sources: Vec<String>,
    },
    /// The resolution did not meet R11's first-contact floor.
    BelowFloor {
        /// The distinct listed URLs read to exhaustion that served a valid
        /// chain.
        exhausted: u32,
        /// The distinct listed URLs that answered.
        reached: u32,
    },
}

/// The sequences a verifier holds no event for.
///
/// `from` is absent where the verifier holds an event at every sequence of the chain it assembled, which
/// is what a verifier that read a complete chain and stopped while reading
/// beyond it holds. `to` is absent where the stop left the chain's head
/// sequence unknown (`09-security-model.md` §9.7.4.2 R9's fetch bound).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SequenceRange {
    /// The first sequence the verifier holds no event for.
    pub from: Option<u64>,
    /// The last such sequence.
    pub to: Option<u64>,
}

/// How far the verifier read one source (`09-security-model.md` §9.7.4.2
/// R9's page walk and fetch bound).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SourceExhaustion {
    /// The page walk read the source to its end: the one reading a verdict
    /// rests on.
    Exhausted,
    /// The verifier stopped itself at R9's fetch bound with frames unread.
    StoppedAtFetchBound,
    /// The source failed to serve before the walk ended; it is named in
    /// `MissingEvents.failed_sources`.
    Failed,
}

/// What one source served in one resolution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceRead {
    /// The node's canonical URL. [`NodeUrl::new`] is its only constructor
    /// and canonicalizes, so two spellings of one node's URL are one value
    /// and R11's floor counts them once. `MissingEvents.failed_sources`
    /// reports its text.
    pub url: NodeUrl,
    /// Every unit the source served, in served order.
    pub units: Vec<Vec<u8>>,
    /// How far the verifier read the source.
    pub exhaustion: SourceExhaustion,
}

/// What [`classify`] reads.
#[derive(Debug, Clone, Copy)]
pub struct ResolutionInput<'a> {
    /// The identifier resolved.
    pub identifier: Identifier,
    /// The set the verifier holds, restored against its persisted verdict,
    /// or `None` before its first resolution. An accepted basis is the
    /// verifier's baseline; a contested prefix is no baseline (R9).
    pub held: Option<&'a RetentionSet>,
    /// What each source served.
    pub reads: &'a [SourceRead],
    /// The URLs of the node list the verifier accepted
    /// (`09-security-model.md` §9.6.3): R11 counts a source toward the
    /// first-contact floor only where this set holds its URL ("A URL outside
    /// the list counts toward no floor").
    pub listed: &'a HashSet<NodeUrl>,
    /// The canonical URLs of every node this verifier runs, empty where it
    /// runs none; a set, because one store can answer under more than one
    /// listed URL. A read at one of them feeds R6's ranking as any served
    /// chain does and counts toward no floor, however the verifier reached
    /// it (§9.7.4.2 R11: "A verifier that runs a node counts its own store
    /// toward no floor").
    pub own_nodes: &'a HashSet<NodeUrl>,
    /// The resolution instant, which a [`ResolvedState`] records.
    pub now: SystemTime,
}

/// What [`classify`] returns.
#[derive(Debug, Clone)]
pub struct Classification {
    /// R14's verdict.
    pub verdict: ResolutionVerdict,
    /// The key state a `Confirmed` or `Adopted` verdict accepts; `None` for
    /// every other verdict.
    pub key_state: Option<ResolvedState>,
    /// The set the verifier persists before it acts on the verdict, or
    /// `None` where it holds none. Its basis is the verifier's baseline: the
    /// accepted chain, which a `Contested` verdict keeps with the tie's
    /// shared prefix recorded beside it, or, where the verifier holds no
    /// accepted chain, the shared prefix of a first-contact `Contested`.
    pub retention: Option<RetentionSet>,
    /// The candidates this resolution could not retain under R9's bounds;
    /// `Contested.residue` equals it.
    pub residue: u32,
    /// Whether a source, exhausted or not, served a valid chain that R6
    /// ranks above the held accepted basis or level with it: a chain the
    /// basis is a proper prefix of, or one diverging from it whose suffix
    /// the basis's suffix does not beat. False where no accepted basis is
    /// held. A `Discarded` or `Inconclusive` verdict with this false leaves
    /// the basis the best chain this resolution saw, which is what lets a
    /// service-record read settle under it (`03-identity.md` §3.10.13;
    /// R12).
    pub served_above_basis: bool,
}

/// Why [`classify`] classified nothing.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ClassifyError {
    /// The held set is of another identifier than the one resolved.
    #[error("the held set is of {held}, not of the resolved {resolved}")]
    HeldOfAnotherIdentifier {
        /// The identifier resolved.
        resolved: Identifier,
        /// The held set's identifier.
        held: Identifier,
    },
    /// R6's comparisons reached none of their outcomes, which valid chains
    /// of one identifier never do.
    #[error(transparent)]
    Resolve(#[from] ResolveError),
    /// Retaining a chain reached a [`RetentionError`].
    #[error(transparent)]
    Retention(#[from] RetentionError),
}

/// The key state a resolution accepted.
///
/// It holds the validated chain the resolution adopted, the state replaying
/// it derived, and the instant of the resolution. Only [`classify`]
/// constructs it, on `Confirmed` or `Adopted`, so every verification
/// decision that reads key state reads one a resolution accepted
/// (`03-identity.md` §3.10.10).
///
/// ```compile_fail,E0451
/// let _ = scp_kel::ResolvedState {
///     chain: todo!(),
///     replayed: todo!(),
///     identifier: todo!(),
///     head_digest: [0; 32],
///     head_sequence: 0,
///     resolved_at: std::time::SystemTime::UNIX_EPOCH,
/// };
/// ```
///
/// The positive control:
///
/// ```
/// fn read(s: &scp_kel::ResolvedState) -> u64 {
///     s.head_sequence()
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedState {
    /// The adopted chain, which [`ResolvedState::key_state_at`] reads a
    /// past position of. It holds the log's public events and no secret,
    /// and R9 bounds it as it bounds every retained chain.
    chain: ValidatedChain,
    replayed: ReplayedState,
    identifier: Identifier,
    head_digest: [u8; 32],
    head_sequence: u64,
    resolved_at: SystemTime,
}

impl ResolvedState {
    /// The state `chain` replays to, resolved at `resolved_at`.
    fn of(chain: &ValidatedChain, resolved_at: SystemTime) -> Self {
        Self {
            chain: chain.clone(),
            replayed: replay(chain),
            identifier: chain.identifier(),
            head_digest: chain.head_digest(),
            head_sequence: chain.head_sequence(),
            resolved_at,
        }
    }

    /// The identifier the resolved chain's inception recomputes to.
    #[must_use]
    pub const fn identifier(&self) -> &Identifier {
        &self.identifier
    }

    /// The preimage digest of the resolved chain's head event.
    #[must_use]
    pub const fn head_digest(&self) -> [u8; 32] {
        self.head_digest
    }

    /// The sequence of the resolved chain's head event.
    #[must_use]
    pub const fn head_sequence(&self) -> u64 {
        self.head_sequence
    }

    /// The derived key state.
    #[must_use]
    pub const fn key_state(&self) -> &KeyState {
        self.replayed.key_state()
    }

    /// The key state at the resolved chain's event whose preimage digest
    /// (`09-security-model.md` §9.5.1) is `digest`: that position's latest
    /// snapshot with the standing commitment at that position, whatever
    /// events follow it (§9.7.4.2 R8). A verifier reads a log-anchored
    /// signature's key here, at the signed object's `key_state_head`
    /// (`09-security-model.md` §9.7.1, the log-anchored row;
    /// `03-identity.md` §3.10.10), so the key is read on the chain the
    /// resolution adopted.
    ///
    /// # Errors
    ///
    /// [`NotOnChain`](crate::NotOnChain) where no event of the resolved chain has that digest.
    pub fn key_state_at(&self, digest: &[u8; 32]) -> Result<KeyState, crate::NotOnChain> {
        crate::key_state_at(&self.chain, digest).map(|state| state.key_state().clone())
    }

    /// The `from` of the `Compromised` entry an event of the resolved chain
    /// lists for `key`, a SEC1 compressed point, wherever on the chain that
    /// event sits, or `None` (`09-security-model.md` §9.7.1, the log-anchored
    /// class's first-seen test). One lookup, whatever the chain's length.
    #[must_use]
    pub fn compromised_from(&self, key: &[u8; 33]) -> Option<u64> {
        self.chain.compromised_from(key)
    }

    /// The commitment the latest reveal-authorized event fixed, or the
    /// abandonment that ended the chain.
    #[must_use]
    pub const fn standing_commitment(&self) -> &StandingCommitment {
        self.replayed.standing_commitment()
    }

    /// False once [`MAX_ATTESTATION_KEY_RESOLUTION_STALENESS`]
    /// (`09-security-model.md` §9.18.7) has passed since the resolution, and
    /// false where `now` precedes the resolution instant, because a clock
    /// stepped backward would otherwise extend that bound.
    #[must_use]
    pub fn is_fresh(&self, now: SystemTime) -> bool {
        is_fresh_at(self.resolved_at, now)
    }

    /// The instant of the resolution this state came from, which
    /// [`Self::is_fresh`] measures from.
    #[must_use]
    pub const fn resolved_at(&self) -> SystemTime {
        self.resolved_at
    }
}

/// Whether a key state resolved, or a chain read, at `resolved_at` is fresh
/// at `now` (`09-security-model.md` §9.18.7).
///
/// Less than [`MAX_ATTESTATION_KEY_RESOLUTION_STALENESS`] has passed, and
/// `now` does not precede `resolved_at`, because a clock stepped backward
/// would otherwise extend that bound. [`ResolvedState::is_fresh`] reads it.
#[must_use]
pub fn is_fresh_at(resolved_at: SystemTime, now: SystemTime) -> bool {
    now.duration_since(resolved_at).is_ok_and(|d| d < STALENESS)
}

/// Three facts about the resolved chain that `05-contexts.md` §5.16.5 "Host
/// assignment" composes into its void rule: the position of a key-state
/// head, the latest `RootRecovery`, and the first event after a position
/// that lists a key other than `Current`. Each states a fact of one log and
/// no rule of a context; the rule's one composition is scp-protocol's.
impl ResolvedState {
    /// The sequence of the resolved chain's event whose preimage digest
    /// (`09-security-model.md` §9.5.1) is `digest`.
    ///
    /// # Errors
    ///
    /// [`NotOnChain`](crate::NotOnChain), as
    /// [`key_state_at`](Self::key_state_at) returns it, where no event of
    /// the resolved chain has that digest.
    pub fn sequence_of(&self, digest: &[u8; 32]) -> Result<u64, crate::NotOnChain> {
        self.chain
            .events()
            .find(|event| event.digest == *digest)
            .map(|event| event.sequence)
            .ok_or(crate::NotOnChain { digest: *digest })
    }

    /// The sequence of the last `RootRecovery` event on the resolved chain,
    /// or `None` when the chain holds none.
    #[must_use]
    pub fn latest_root_recovery(&self) -> Option<u64> {
        self.chain
            .latest_root_recovery_at()
            .map(|recovery| recovery.sequence)
    }

    /// The sequence and preimage digest of the last `RootRecovery` event at
    /// or below `sequence` on the resolved chain, or `None` when none is:
    /// what a founding key position's `recovered_at` names for an
    /// operator's genesis `key_state_head` (`05-contexts.md` §5.16.6,
    /// "Founding region"), whatever recovery follows that head.
    #[must_use]
    pub fn root_recovery_at_or_below(&self, sequence: u64) -> Option<crate::RootRecoveryAt> {
        self.chain
            .events()
            .filter(|event| {
                event.kind == crate::EventKind::RootRecovery && event.sequence <= sequence
            })
            .last()
            .map(|event| crate::RootRecoveryAt {
                sequence: event.sequence,
                digest: event.digest,
            })
    }

    /// The smallest sequence above `after` of an event of the resolved
    /// chain that lists `key`, a SEC1 compressed point, in a condition other
    /// than `Current`, or `None` when none does, `after` at or past the head
    /// included. A key list names a dropped key only in the event that drops
    /// it (`09-security-model.md` §9.7.4.2 R8), and a key's drop is final in
    /// every role (§9.7.4.2 **Installation**). One lookup, whatever the
    /// chain's length.
    #[must_use]
    pub fn first_non_current_after(&self, key: &[u8; 33], after: u64) -> Option<u64> {
        self.chain.first_drop_after(key, after)
    }
}

impl sealed::Sealed for ResolvedState {}

/// The facts [`ChainView`] reads, over the chain the resolution adopted.
/// The two void-rule lookups read the chain directly, as the inherent
/// methods do, so this impl names neither inherent lookup.
impl ChainView for ResolvedState {
    fn identifier(&self) -> &Identifier {
        &self.identifier
    }

    fn head_sequence(&self) -> u64 {
        self.head_sequence
    }

    fn head_keys(&self) -> &[KeyEntry] {
        &self.replayed.key_state().keys
    }

    fn keys_at(&self, digest: &[u8; 32]) -> Result<Vec<KeyEntry>, crate::NotOnChain> {
        crate::key_state_at(&self.chain, digest).map(|state| state.key_state().keys.clone())
    }

    fn sequence_of(&self, digest: &[u8; 32]) -> Result<u64, crate::NotOnChain> {
        self.chain
            .events()
            .find(|event| event.digest == *digest)
            .map(|event| event.sequence)
            .ok_or(crate::NotOnChain { digest: *digest })
    }

    fn compromised_from(&self, key: &[u8; 33]) -> Option<u64> {
        self.chain.compromised_from(key)
    }

    fn latest_root_recovery(&self) -> Option<u64> {
        self.chain
            .latest_root_recovery_at()
            .map(|recovery| recovery.sequence)
    }

    fn first_non_current_after(&self, key: &[u8; 33], after: u64) -> Option<u64> {
        self.chain.first_drop_after(key, after)
    }

    fn drops_at(&self, digest: &[u8; 32], key: &[u8; 33]) -> bool {
        self.sequence_of(digest)
            .is_ok_and(|position| self.chain.drops_at(key, position))
    }
}

/// Classifies one resolution under R9, R11, R12 and R14.
///
/// 1. Each source's units go through [`validate_entry`]. An inception that
///    recomputes to the identifier and fails R2 or R3 is `Invalid` from any
///    source, because the identifier fixes that inception's preimage.
/// 2. With no accepted baseline, R11's floor binds first. Where no exhausted
///    source served a chain and some source was not read to exhaustion, the
///    verdict is `Inconclusive{MissingEvents}`, because that source may hold
///    the chain. Where every source was read to exhaustion, and wherever
///    fewer than [`FIRST_CONTACT_FLOOR`] distinct listed URLs read to
///    exhaustion served a chain, it is `Inconclusive{BelowFloor}`. R11: "A
///    source the verifier did not read to exhaustion counts toward the floor
///    at no degree", and "Every degree below the floor is fail-closed".
/// 3. One ranking input: every chain the set holds (the basis and each
///    retained suffix) and every valid chain any source served, ranked
///    under R6 before and independent of what R9 then retains.
/// 4. R9's early stop: where a source stopped at the fetch bound, that
///    ranking ties at rank 1, and the strictest pair's shared prefix reveals
///    only under root signatures, the verdict is `Contested{Rank1Terminal}`.
/// 5. Otherwise a verdict rests on what the verifier read to the end: where
///    no exhausted source served a chain, or the winner or a tied head sits
///    on no chain the set holds or an exhausted source served, the verdict
///    is `Inconclusive{MissingEvents}`, because a source not read to its end
///    may hold the events that answer it.
/// 6. A tie is `Contested`. An accepted basis stays (R9: "A verifier never
///    evicts the accepted chain") with the tie's shared prefix recorded
///    beside it; at a first contact the shared prefix is the basis. A
///    winner at the baseline head is `Confirmed`, or `Discarded` where every
///    chain an exhausted source served is a proper prefix of the baseline;
///    any other winner is `Adopted`, and the set moves to it.
/// 7. Every verdict that changes the set admits through one routine, under
///    R9's eviction rank and bounds against the set's new basis: each chain
///    an exhausted source served that the set did not hold before this
///    resolution, and at a `Contested` verdict each tied chain, which R7
///    makes the verifier retain. A losing chain only an unexhausted source
///    served is never retained, because a later resolution reads every held
///    chain as read to its end.
///
/// # Errors
///
/// [`ClassifyError::HeldOfAnotherIdentifier`] where `held` is of another
/// identifier, and a [`ResolveError`] or [`RetentionError`] where ranking or
/// retaining reaches one, which valid chains of one identifier never do.
pub fn classify(input: ResolutionInput<'_>) -> Result<Classification, ClassifyError> {
    let ResolutionInput {
        identifier,
        held,
        reads,
        listed,
        own_nodes,
        now,
    } = input;
    classify_under(identifier, held, reads, Some((listed, own_nodes)), now)
}

/// What [`classify_node_list_operator`] reads: one operator of a node-list
/// record's `operator_set` and what each source served for it.
#[derive(Debug, Clone, Copy)]
pub struct OperatorResolutionInput<'a> {
    /// The operator resolved.
    pub identifier: Identifier,
    /// What each source served: every bootstrap node and every node of the
    /// list the party holds (`09-security-model.md` §9.6.3 step 2).
    pub reads: &'a [SourceRead],
    /// The resolution instant, which a [`ResolvedState`] records.
    pub now: SystemTime,
}

/// Resolves one node-list operator under §9.7.4.2 R2 and R3.
///
/// It takes the highest settlement across `input.reads`, as [`classify`]
/// does at a first contact, with R11's first-contact floor not applied: the floor counts
/// entries of an accepted list, which §9.6.3's acceptance procedure
/// produces (`09-security-model.md` §9.6.3 step 2). Every other step of
/// [`classify`] runs unchanged, so an unexhausted source still decides no
/// verdict alone.
///
/// # Errors
///
/// As [`classify`].
pub fn classify_node_list_operator(
    input: OperatorResolutionInput<'_>,
) -> Result<Classification, ClassifyError> {
    classify_under(input.identifier, None, input.reads, None, input.now)
}

/// The cached return of a resolution every node failed (`03-identity.md`
/// §3.10.4, "Where every node fails").
///
/// `Confirmed` over the accepted chain `held` holds, carrying the key state
/// that chain replays to at `resolved_at`, the instant of the resolution
/// that cached it, so [`ResolvedState::is_fresh`] counts from that instant and never from the
/// cached return. The set is returned unchanged.
///
/// `None` where `held` holds no adopted key state: its basis is a
/// contested prefix, or a `Contested` verdict recorded a tie prefix beside
/// its accepted chain, because a contested identity has no adopted key
/// state (R7). The caller's own bound on the cache's age is its own.
#[must_use]
pub fn classify_cached(held: &RetentionSet, resolved_at: SystemTime) -> Option<Classification> {
    match held.basis() {
        RetentionBasis::Accepted(chain) if held.tie_prefix().is_none() => Some(Classification {
            verdict: ResolutionVerdict::Confirmed,
            key_state: Some(ResolvedState::of(chain, resolved_at)),
            retention: Some(held.clone()),
            residue: 0,
            served_above_basis: false,
        }),
        RetentionBasis::Accepted(_) | RetentionBasis::ContestedPrefix(_) => None,
    }
}

/// [`classify`]'s steps, with R11's floor applied over `floor`'s listed and
/// own-node sets where `floor` is `Some`, and
/// [`Classification::served_above_basis`] read off every chain any source
/// served against the held accepted basis.
fn classify_under(
    identifier: Identifier,
    held: Option<&RetentionSet>,
    reads: &[SourceRead],
    floor: Option<(&HashSet<NodeUrl>, &HashSet<NodeUrl>)>,
    now: SystemTime,
) -> Result<Classification, ClassifyError> {
    check_held(identifier, held)?;
    let Some(served) = Served::read(&identifier, reads) else {
        return Ok(unchanged(held, ResolutionVerdict::Invalid));
    };
    let mut classification = classify_served(held, &served, floor, now)?;
    classification.served_above_basis = match held.map(RetentionSet::basis) {
        Some(RetentionBasis::Accepted(basis)) => served.above(basis)?,
        Some(RetentionBasis::ContestedPrefix(_)) | None => false,
    };
    Ok(classification)
}

/// [`ClassifyError::HeldOfAnotherIdentifier`] where `held` is of another
/// identifier than `identifier`.
fn check_held(identifier: Identifier, held: Option<&RetentionSet>) -> Result<(), ClassifyError> {
    if let Some(set) = held {
        let held_identifier = set.basis().chain().identifier();
        if held_identifier != identifier {
            return Err(ClassifyError::HeldOfAnotherIdentifier {
                resolved: identifier,
                held: held_identifier,
            });
        }
    }
    Ok(())
}

/// [`classify`]'s steps over the validated reads, before
/// [`Classification::served_above_basis`] is read.
fn classify_served(
    held: Option<&RetentionSet>,
    served: &Served<'_>,
    floor: Option<(&HashSet<NodeUrl>, &HashSet<NodeUrl>)>,
    now: SystemTime,
) -> Result<Classification, ClassifyError> {
    let held_chains: Vec<ValidatedChain> = held.map_or_else(Vec::new, |set| {
        std::iter::once(set.basis().chain().clone())
            .chain(set.suffixes().iter().map(|suffix| suffix.chain().clone()))
            .collect()
    });
    let exhausted: Vec<ValidatedChain> = served.exhausted().cloned().collect();
    let baseline = held.and_then(|set| match set.basis() {
        RetentionBasis::Accepted(chain) => Some(chain),
        RetentionBasis::ContestedPrefix(_) => None,
    });
    if baseline.is_none() {
        if exhausted.is_empty() {
            // R11: "reaching enough URLs of which fewer than
            // `FIRST_CONTACT_FLOOR` served a valid chain" is a degree below
            // the floor. Only a source not read to its end can still hold a
            // chain, and only that source makes the read `MissingEvents`.
            let cause = floor
                .filter(|_| served.read_to_end())
                .and_then(|(listed, own_nodes)| served.below_floor(listed, own_nodes));
            return Ok(unchanged(
                held,
                cause.map_or_else(
                    || served.missing_events(held),
                    |cause| ResolutionVerdict::Inconclusive { cause },
                ),
            ));
        }
        if let Some(cause) =
            floor.and_then(|(listed, own_nodes)| served.below_floor(listed, own_nodes))
        {
            return Ok(unchanged(held, ResolutionVerdict::Inconclusive { cause }));
        }
    }
    let mut ranked = held_chains.clone();
    ranked.extend(served.all().cloned());
    let resolution = resolve_set(&ranked)?;
    if let Some(contest) = early_stop(served, &ranked, &resolution)? {
        return contested(held, contest, &ranked, &exhausted);
    }
    if exhausted.is_empty() {
        return Ok(unchanged(held, served.missing_events(held)));
    }
    let read_through = |head: &[u8; 32]| {
        held_chains
            .iter()
            .chain(&exhausted)
            .any(|chain| chain.events().any(|event| event.digest == *head))
    };
    match resolution {
        SetResolution::Tie {
            class,
            heads,
            shared_prefix_head,
            fork_position,
        } => {
            if !heads.iter().all(read_through) {
                return Ok(unchanged(held, served.missing_events(held)));
            }
            contested(
                held,
                Contest {
                    class,
                    heads,
                    shared_prefix_head,
                    fork_position,
                },
                &ranked,
                &exhausted,
            )
        }
        SetResolution::Winner { head } => {
            if !read_through(&head) {
                return Ok(unchanged(held, served.missing_events(held)));
            }
            let winner = ranked
                .iter()
                .find(|chain| chain.head_digest() == head)
                .cloned()
                .ok_or(NoResolution)
                .map_err(ResolveError::from)?;
            match (held, baseline) {
                (Some(set), Some(baseline)) => on_baseline(set, baseline, winner, &exhausted, now),
                (held, _) => adopted(held, None, winner, &exhausted, now),
            }
        }
        SetResolution::Empty => Err(ResolveError::from(NoResolution).into()),
    }
}

/// Every source's valid chains, with how far each was read.
struct Served<'r> {
    reads: &'r [SourceRead],
    chains: Vec<Vec<ValidatedChain>>,
}

impl<'r> Served<'r> {
    /// Validates every source's units: `None` where an inception that
    /// recomputes to `identifier` failed R2 or R3.
    fn read(identifier: &Identifier, reads: &'r [SourceRead]) -> Option<Self> {
        let mut chains = Vec::with_capacity(reads.len());
        for read in reads {
            let units: Vec<&[u8]> = read.units.iter().map(Vec::as_slice).collect();
            chains.push(match validate_entry(identifier, &units).verdict {
                EntryVerdict::InceptionInvalid { .. } => return None,
                EntryVerdict::NoInception => Vec::new(),
                EntryVerdict::Valid { chains } => chains.iter().cloned().collect(),
            });
        }
        Some(Self { reads, chains })
    }

    fn sources(&self) -> impl Iterator<Item = (&'r SourceRead, &[ValidatedChain])> + '_ {
        self.reads.iter().zip(self.chains.iter().map(Vec::as_slice))
    }

    /// Every chain any source served, however far it was read.
    fn all(&self) -> impl Iterator<Item = &ValidatedChain> + '_ {
        self.chains.iter().flatten()
    }

    /// Whether any source served a valid chain that R6 ranks above `basis`
    /// or level with it (see [`Classification::served_above_basis`]).
    ///
    /// # Errors
    ///
    /// [`ResolveError::Unrelated`] where a served chain shares no inception
    /// with `basis`, which chains of one identifier never do.
    fn above(&self, basis: &ValidatedChain) -> Result<bool, ResolveError> {
        for chain in self.all() {
            let above = match pair_chains(chain, basis)? {
                ChainPairing::RightPrefixOfLeft => true,
                ChainPairing::Diverged(divergence) => {
                    !divergence.ranks[1].beats(divergence.ranks[0])
                }
                ChainPairing::Identical | ChainPairing::LeftPrefixOfRight => false,
            };
            if above {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Every chain an exhausted source served.
    fn exhausted(&self) -> impl Iterator<Item = &ValidatedChain> + '_ {
        self.sources()
            .filter(|(read, _)| read.exhaustion == SourceExhaustion::Exhausted)
            .flat_map(|(_, chains)| chains)
    }

    /// Whether the walk read every source to exhaustion.
    fn read_to_end(&self) -> bool {
        self.reads
            .iter()
            .all(|read| read.exhaustion == SourceExhaustion::Exhausted)
    }

    /// Whether the verifier stopped itself at R9's fetch bound on a source.
    fn stopped(&self) -> bool {
        self.reads
            .iter()
            .any(|read| read.exhaustion == SourceExhaustion::StoppedAtFetchBound)
    }

    /// R9's `MissingEvents`: `from` absent where a source assembled a chain,
    /// which runs from the inception without a gap, and otherwise the first
    /// sequence past the basis the verifier holds (zero where it holds
    /// none); `to` absent, because no source the verifier read to its end
    /// fixed the head the verdict needs.
    fn missing_events(&self, held: Option<&RetentionSet>) -> ResolutionVerdict {
        let assembled = self.chains.iter().any(|chains| !chains.is_empty());
        let from = (!assembled).then(|| {
            held.map_or(0, |set| {
                set.basis().chain().head_sequence().saturating_add(1)
            })
        });
        ResolutionVerdict::Inconclusive {
            cause: InconclusiveCause::MissingEvents {
                range: SequenceRange { from, to: None },
                failed_sources: self
                    .reads
                    .iter()
                    .filter(|read| read.exhaustion == SourceExhaustion::Failed)
                    .map(|read| read.url.as_str().to_owned())
                    .collect(),
            },
        }
    }

    /// R11's first-contact floor: the `BelowFloor` cause where fewer than
    /// [`FIRST_CONTACT_FLOOR`] distinct listed URLs were read to exhaustion
    /// and served a valid chain. An unexhausted source, a URL `listed` does
    /// not hold and a URL in `own_nodes` count at no degree, and one
    /// canonical URL counts once however often it was read. Each count
    /// applies the list-and-own-node filter itself.
    fn below_floor(
        &self,
        listed: &HashSet<NodeUrl>,
        own_nodes: &HashSet<NodeUrl>,
    ) -> Option<InconclusiveCause> {
        let exhausted: HashSet<&NodeUrl> = self
            .sources()
            .filter(|(read, chains)| {
                read.exhaustion == SourceExhaustion::Exhausted && !chains.is_empty()
            })
            .map(|(read, _)| &read.url)
            .filter(|url| listed.contains(*url) && !own_nodes.contains(*url))
            .collect();
        let exhausted = count(exhausted.len());
        if exhausted >= FIRST_CONTACT_FLOOR {
            return None;
        }
        let reached: HashSet<&NodeUrl> = self
            .reads
            .iter()
            .filter(|read| read.exhaustion != SourceExhaustion::Failed)
            .map(|read| &read.url)
            .filter(|url| listed.contains(*url) && !own_nodes.contains(*url))
            .collect();
        Some(InconclusiveCause::BelowFloor {
            exhausted,
            reached: count(reached.len()),
        })
    }
}

/// `n` as a reported count, saturating at `u32::MAX`.
fn count(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

/// A verdict that changes no stored state.
fn unchanged(held: Option<&RetentionSet>, verdict: ResolutionVerdict) -> Classification {
    Classification {
        verdict,
        key_state: None,
        retention: held.cloned(),
        residue: 0,
        served_above_basis: false,
    }
}

/// R6's tie and R7's class of it.
struct Contest {
    class: TieClass,
    heads: Vec<[u8; 32]>,
    shared_prefix_head: [u8; 32],
    fork_position: u64,
}

/// R9: "One verdict is allowed from an unexhausted source: a resolver
/// holding two suffixes that R6 ranks 1 against each other MAY stop fetching
/// and return `Contested{Rank1Terminal}`, where R6 over every chain it holds,
/// its accepted chain and the suffixes it retains under this rule included,
/// resolves no winner, and every reveal-authorized event on that pair's
/// shared prefix past the inception carries a root signature verifying
/// against the root standing at its predecessor."
///
/// `resolution` is R6 over the one ranking input, `ranked`. The pair read is
/// R6's strictest tied pair, which `Contested` names: the tie's class must
/// be `Rank1Terminal`, and its shared prefix must pass the root-signature
/// condition.
fn early_stop(
    served: &Served<'_>,
    ranked: &[ValidatedChain],
    resolution: &SetResolution,
) -> Result<Option<Contest>, ClassifyError> {
    if !served.stopped() {
        return Ok(None);
    }
    let (heads, shared_prefix_head, fork_position) = match resolution {
        SetResolution::Tie {
            class: TieClass::Rank1Terminal,
            heads,
            shared_prefix_head,
            fork_position,
        } => (heads, *shared_prefix_head, *fork_position),
        SetResolution::Tie {
            class: TieClass::Rank2Terminal | TieClass::Rank3Pending,
            ..
        }
        | SetResolution::Winner { .. }
        | SetResolution::Empty => return Ok(None),
    };
    let prefix = prefix_of(ranked, shared_prefix_head, fork_position)?;
    if !prefix.reveals_root_cosigned_through(prefix.head_sequence()) {
        return Ok(None);
    }
    Ok(Some(Contest {
        class: TieClass::Rank1Terminal,
        heads: heads.clone(),
        shared_prefix_head,
        fork_position,
    }))
}

/// The shared prefix through `fork_position - 1` of the chain among
/// `chains` holding `shared_prefix_head` there.
fn prefix_of(
    chains: &[ValidatedChain],
    shared_prefix_head: [u8; 32],
    fork_position: u64,
) -> Result<ValidatedChain, ClassifyError> {
    let position = fork_position.saturating_sub(1);
    chains
        .iter()
        .filter_map(|chain| chain.prefix(position))
        .find(|prefix| prefix.head_digest() == shared_prefix_head)
        .ok_or_else(|| ResolveError::from(NoResolution).into())
}

/// R7: "For a contested identity a verifier MUST return `Contested`, MUST
/// NOT adopt any tied suffix as its key state, and MUST retain every tied
/// head and suffix as evidence. It uses the shared prefix's key state as the
/// verification basis". R9: "A verifier never evicts the accepted chain":
/// an accepted basis stays, with the shared prefix recorded beside it
/// ([`RetentionSet::tie_prefix`]), and at a first contact the shared prefix
/// is the basis. Each tied chain of `ranked` and each chain of `read` the
/// set did not hold is admitted: a tied chain at R9's early stop may sit
/// only on a source stopped at the fetch bound, and R7 retains it as
/// evidence. Over an accepted basis the admission runs inside
/// [`RetentionSet::after_contest`], so the tie prefix settles once every
/// candidate is placed.
fn contested(
    held: Option<&RetentionSet>,
    contest: Contest,
    ranked: &[ValidatedChain],
    read: &[ValidatedChain],
) -> Result<Classification, ClassifyError> {
    let prefix = prefix_of(ranked, contest.shared_prefix_head, contest.fork_position)?;
    let mut refused = Refused::default();
    let tied = ranked
        .iter()
        .filter(|chain| contest.heads.contains(&chain.head_digest()));
    let set = match held {
        Some(held) => {
            let mut set = held.clone();
            let candidates = tied
                .chain(read)
                .filter(|chain| !holds(held, &chain.head_digest()))
                .cloned();
            refused.rerank(set.after_contest(prefix, candidates)?);
            set
        }
        None => admit_new(
            RetentionSet::new(RetentionBasis::ContestedPrefix(prefix)),
            None,
            tied.chain(read),
            &mut refused,
        )?,
    };
    let residue = refused.residue(&set);
    Ok(Classification {
        verdict: ResolutionVerdict::Contested {
            tie: contest.class,
            heads: contest.heads,
            shared_prefix_head: contest.shared_prefix_head,
            fork_position: contest.fork_position,
            residue,
        },
        key_state: None,
        retention: Some(set),
        residue,
        served_above_basis: false,
    })
}

/// The heads of the chains R9's bounds refused while one resolution placed
/// its candidates: R9's residue counts "a candidate the verifier could not
/// retain", and a suffix evicted to make room was retained before. A head
/// counts once however often it was refused, and not at all where the final
/// set holds it.
#[derive(Default)]
struct Refused(BTreeSet<[u8; 32]>);

impl Refused {
    fn rerank(&mut self, rerank: Rerank) {
        self.0.extend(rerank.refused);
    }

    /// R9's residue: the refused heads `set` does not hold.
    fn residue(&self, set: &RetentionSet) -> u32 {
        count(self.0.iter().filter(|head| !holds(set, head)).count())
    }
}

/// Whether a chain `set` holds carries an event with digest `head`.
fn holds(set: &RetentionSet, head: &[u8; 32]) -> bool {
    std::iter::once(set.basis().chain())
        .chain(set.suffixes().iter().map(RetainedSuffix::chain))
        .any(|chain| chain.events().any(|event| event.digest == *head))
}

/// The one admission routine every verdict that changes the set runs: each
/// of `candidates` whose head the pre-resolution set `before` did not hold
/// is admitted against `set`'s basis, under R9's eviction rank and bounds,
/// and each refusal is recorded. A chain `before` held is already
/// placed at its moment by the move that built `set`, so none is admitted
/// again with a new moment. R12: "the verifier retains each losing chain as
/// a divergent suffix under R9".
fn admit_new<'c>(
    mut set: RetentionSet,
    before: Option<&RetentionSet>,
    candidates: impl IntoIterator<Item = &'c ValidatedChain>,
    refused: &mut Refused,
) -> Result<RetentionSet, ClassifyError> {
    for chain in candidates {
        let head = chain.head_digest();
        if before.is_some_and(|before| holds(before, &head)) {
            continue;
        }
        match set.admit(chain.clone())? {
            Admission::Refused { .. } => {
                refused.0.insert(head);
            }
            Admission::Retained { .. } | Admission::Extended { .. } | Admission::AlreadyHeld => {}
        }
    }
    Ok(set)
}

/// R12 where the verifier holds `baseline` as its accepted chain: the
/// winner at its head is `Confirmed`, or `Discarded` where every chain an
/// exhausted source served is a proper prefix of it; any other winner is
/// adopted. `Confirmed` resolves any tie a `Contested` verdict recorded, so
/// the set drops that tie prefix.
fn on_baseline(
    set: &RetentionSet,
    baseline: &ValidatedChain,
    winner: ValidatedChain,
    exhausted: &[ValidatedChain],
    now: SystemTime,
) -> Result<Classification, ClassifyError> {
    if winner.head_digest() != baseline.head_digest() {
        return adopted(Some(set), Some(baseline), winner, exhausted, now);
    }
    let mut stale = true;
    for chain in exhausted {
        stale &= matches!(
            pair_chains(chain, baseline).map_err(ResolveError::from)?,
            ChainPairing::LeftPrefixOfRight
        );
    }
    if stale {
        return Ok(unchanged(
            Some(set),
            ResolutionVerdict::Discarded {
                accepted_head: baseline.head_digest(),
            },
        ));
    }
    let mut refused = Refused::default();
    let mut next = set.clone();
    next.confirm_accepted();
    let next = admit_new(next, Some(set), exhausted, &mut refused)?;
    let residue = refused.residue(&next);
    Ok(Classification {
        verdict: ResolutionVerdict::Confirmed,
        key_state: Some(ResolvedState::of(next.basis().chain(), now)),
        retention: Some(next),
        residue,
        served_above_basis: false,
    })
}

/// R12's adoption of `winner`: the set moves to it, which re-places the
/// replaced basis and every retained suffix against it, and every chain of
/// `read` the set did not hold is admitted. Where `winner` extends
/// `baseline`, the baseline's held copies stay (R9's copy rule).
fn adopted(
    held: Option<&RetentionSet>,
    baseline: Option<&ValidatedChain>,
    winner: ValidatedChain,
    read: &[ValidatedChain],
    now: SystemTime,
) -> Result<Classification, ClassifyError> {
    let adopted_head = winner.head_digest();
    let decreased =
        baseline.is_some_and(|replaced| winner.head_sequence() < replaced.head_sequence());
    let winner = match baseline {
        Some(baseline)
            if pair_chains(&winner, baseline).map_err(ResolveError::from)?
                == ChainPairing::RightPrefixOfLeft =>
        {
            baseline.extended_by(winner)
        }
        Some(_) | None => winner,
    };
    let mut refused = Refused::default();
    let next = match held {
        Some(held) => {
            let mut next = held.clone();
            refused.rerank(next.rerank(RetentionBasis::Accepted(winner))?);
            next
        }
        None => RetentionSet::new(RetentionBasis::Accepted(winner)),
    };
    let next = admit_new(next, held, read, &mut refused)?;
    let residue = refused.residue(&next);
    Ok(Classification {
        verdict: ResolutionVerdict::Adopted {
            head: adopted_head,
            baseline_decreased: decreased,
        },
        key_state: Some(ResolvedState::of(next.basis().chain(), now)),
        retention: Some(next),
        residue,
        served_above_basis: false,
    })
}
