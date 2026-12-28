//! The divergent suffixes a party retains per identifier, under R9's count
//! and byte bounds and its eviction rule (`09-security-model.md` §9.7.4.2
//! R9).
//!
//! R9: "An event is identified by its preimage digest, and every comparison
//! reads that digest and never the bytes, so a party holding a valid event
//! that receives a byte-different valid event with the same digest keeps
//! the copy it holds. A chain and a divergent suffix are identified by the
//! digests of their events."
//!
//! The set keeps no residue of its own: a refusal is returned to the caller,
//! which counts the refusals of one resolution (R9: "the party counts that
//! candidate in its residue n").

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use scp_crypto::composite::CompositePublicKey;
use scp_did::{Identifier, ServiceKeyDesignationError, designated_service_key};

use super::{
    ChainPairing, Decision, ForkRank, NoResolution, ResolveError, SetResolution, Tournament,
    UnrelatedChains, pair_chains, rank_past, resolve_set,
};
use crate::constants::{MAX_RETAINED_BYTES, MAX_RETAINED_SUFFIXES};
use crate::validate::ValidatedChain;
use crate::{Discarded, EntryVerdict, InceptionDefect, validate_entry};

/// The chain the eviction rank and both retention bounds read.
///
/// R9: "The accepted chain is not one of the divergent suffixes a party
/// retains, and it carries no eviction rank." "Where a first-contact
/// resolution returns `Contested`, which adopts nothing, the shared prefix
/// that `Contested` names, which R7 makes the verification basis, is the
/// chain the eviction rank and both retention bounds read. That prefix is no
/// accepted baseline".
///
/// The two differ in one case: a chain that extends the basis. Extending the
/// accepted chain makes it "that chain or suffix, extended", which the caller
/// adopts and never retains, unless a `Contested` verdict over the accepted
/// chain recorded its shared prefix ([`RetentionSet::tie_prefix`]);
/// extending the shared prefix makes it a divergent suffix past that prefix,
/// which is what each tied head is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RetentionBasis {
    /// The accepted chain.
    Accepted(ValidatedChain),
    /// The shared prefix a first-contact `Contested` names.
    ContestedPrefix(ValidatedChain),
}

impl RetentionBasis {
    /// The basis chain.
    #[must_use]
    pub const fn chain(&self) -> &ValidatedChain {
        match self {
            Self::Accepted(chain) | Self::ContestedPrefix(chain) => chain,
        }
    }

    /// Which basis this is.
    #[must_use]
    pub const fn kind(&self) -> BasisKind {
        match self {
            Self::Accepted(_) => BasisKind::Accepted,
            Self::ContestedPrefix(_) => BasisKind::ContestedPrefix,
        }
    }
}

/// Which chain a [`RetentionBasis`] is, as persisted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BasisKind {
    /// The accepted chain.
    Accepted,
    /// The shared prefix a first-contact `Contested` names.
    ContestedPrefix,
}

/// One retained divergent suffix: the evidence chain from the inception to
/// the suffix's head, and what R9 reads of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetainedSuffix {
    chain: ValidatedChain,
    fork_position: u64,
    slot: Slot,
}

impl RetainedSuffix {
    /// The chain from the inception to the suffix's head.
    #[must_use]
    pub const fn chain(&self) -> &ValidatedChain {
        &self.chain
    }

    /// The suffix's head digest, which identifies it with the digests
    /// before it.
    #[must_use]
    pub fn head(&self) -> [u8; 32] {
        self.chain.head_digest()
    }

    /// The position of the suffix's first event past the basis.
    #[must_use]
    pub const fn fork_position(&self) -> u64 {
        self.fork_position
    }

    /// The suffix's eviction rank.
    #[must_use]
    pub const fn rank(&self) -> ForkRank {
        self.slot.rank
    }

    /// The moment the party first held or observed the suffix: a counter the
    /// set keeps, never wall-clock time.
    #[must_use]
    pub const fn observed(&self) -> u64 {
        self.slot.observed
    }
}

/// What [`RetentionSet::admit`] did with a candidate.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[must_use]
pub enum Admission {
    /// The candidate is retained as a new divergent suffix.
    Retained {
        /// The candidate's eviction rank.
        rank: ForkRank,
        /// The head of every suffix evicted to fit it, in the order of the
        /// moment the set first held each.
        evicted: Vec<[u8; 32]>,
    },
    /// The candidate extends a retained suffix and replaced it.
    Extended {
        /// The candidate's eviction rank.
        rank: ForkRank,
        /// The head of the suffix it replaced.
        replaced: [u8; 32],
        /// The head of every other suffix evicted to fit it, in the order of
        /// the moment the set first held each.
        evicted: Vec<[u8; 32]>,
    },
    /// The party holds every event of the candidate: nothing changed.
    AlreadyHeld,
    /// No suffix the party may evict makes room: nothing changed, and the
    /// caller counts the candidate in its residue.
    Refused {
        /// The candidate's eviction rank.
        rank: ForkRank,
    },
}

/// Why [`RetentionSet::admit`] or [`RetentionSet::rerank`] placed nothing.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RetentionError {
    /// The candidate is of another identifier than the basis.
    #[error(transparent)]
    Unrelated(#[from] UnrelatedChains),
    /// The candidate extends the accepted chain and no `Contested` verdict
    /// recorded a shared prefix beside it, so it is the accepted chain
    /// extended, which the caller adopts and never retains (R9).
    #[error("the chain extends the accepted chain at {head:02x?}, which is adopted, not retained")]
    ExtendsAccepted {
        /// The accepted chain's head digest.
        head: [u8; 32],
    },
    /// The moment counter has no next moment, so a new chain would share a
    /// moment with a held one and the eviction tie-break could not read it.
    #[error("the retention set's moment counter is exhausted")]
    ObservedExhausted,
    /// A contested prefix was offered as the basis of a set whose basis is
    /// the accepted chain. R9 makes a shared prefix the basis only "Where a
    /// first-contact resolution returns `Contested`", and "A verifier never
    /// evicts the accepted chain": a `Contested` verdict over an accepted
    /// chain keeps it and records the prefix beside it.
    #[error("a contested prefix cannot replace the accepted chain at {accepted:02x?}")]
    ContestedAfterAccepted {
        /// The accepted chain's head digest.
        accepted: [u8; 32],
    },
}

/// What [`RetentionSet::rerank`] did with each chain it re-admitted.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
#[must_use]
pub struct Rerank {
    /// The heads every event of which the new basis or an earlier
    /// re-admitted suffix holds.
    pub already_held: Vec<[u8; 32]>,
    /// The heads evicted to fit a later re-admission.
    pub evicted: Vec<[u8; 32]>,
    /// The heads refused, which the caller counts in its residue.
    pub refused: Vec<[u8; 32]>,
}

impl Rerank {
    /// Appends `later`'s report to this one.
    pub(super) fn absorb(&mut self, later: Self) {
        self.already_held.extend(later.already_held);
        self.evicted.extend(later.evicted);
        self.refused.extend(later.refused);
    }
}

/// A [`RetentionSet`] as its owner persists it: raw units it re-validates
/// on [`RetentionSet::restore`], and the heads and moments that name what it
/// retained.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersistedRetention {
    /// The basis.
    pub basis: PersistedBasis,
    /// Every unit of the basis and of every retained suffix's chain from
    /// its inception, one per digest, the held copy, in chain order.
    pub units: Vec<Arc<[u8]>>,
    /// Every retained suffix.
    pub suffixes: Vec<PersistedSuffix>,
}

/// The basis of a persisted [`RetentionSet`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PersistedBasis {
    /// Which chain the basis is.
    pub kind: BasisKind,
    /// The basis head digest.
    pub head: [u8; 32],
    /// The moment the party first held the basis.
    pub observed: u64,
    /// The head digest of the shared prefix a `Contested` verdict over an
    /// accepted basis recorded ([`RetentionSet::tie_prefix`]).
    pub tie_prefix: Option<[u8; 32]>,
}

/// One persisted retained suffix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PersistedSuffix {
    /// The suffix's head digest.
    pub head: [u8; 32],
    /// The moment the party first held or observed it.
    pub observed: u64,
}

/// The basis a verifier's persisted verdict names, which
/// [`RetentionSet::restore`] holds the persisted set's basis to, so the
/// bytes a store returns never choose it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AdoptedBasis {
    /// The accepted chain, by the head digest the verifier's last
    /// `Confirmed` or `Adopted` verdict accepted; a later `Contested` verdict
    /// keeps it (R9: "A verifier never evicts the accepted chain").
    Accepted {
        /// The accepted head's digest.
        head: [u8; 32],
    },
    /// The shared prefix the verifier's last `Contested` verdict named, by
    /// that verdict's `shared_prefix_head`, where the verifier held no
    /// accepted chain (§9.7.4.2 R9: "Where a first-contact resolution
    /// returns `Contested`").
    ContestedPrefix {
        /// The prefix's head digest.
        head: [u8; 32],
    },
}

impl AdoptedBasis {
    /// The kind and head digest of `basis`.
    #[must_use]
    pub fn of(basis: &RetentionBasis) -> Self {
        let head = basis.chain().head_digest();
        match basis {
            RetentionBasis::Accepted(_) => Self::Accepted { head },
            RetentionBasis::ContestedPrefix(_) => Self::ContestedPrefix { head },
        }
    }
}

/// Why [`RetentionSet::restore`] rebuilt nothing. Every arm fails closed:
/// no partial set is returned.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RestoreError {
    /// A persisted unit failed R3's check order or placed on no chain.
    #[error("{} persisted units were discarded", .0.len())]
    Discarded(Vec<Discarded>),
    /// The persisted inception is invalid.
    #[error("the persisted inception is invalid: {0}")]
    InceptionInvalid(InceptionDefect),
    /// Units were persisted and none is a valid inception.
    #[error("no persisted unit is a valid inception")]
    NoInception,
    /// No rebuilt chain holds a persisted head.
    #[error("no persisted chain holds the head {head:02x?}")]
    MissingHead {
        /// The head no chain holds.
        head: [u8; 32],
    },
    /// Two persisted entries carry one `observed` moment.
    #[error("two persisted entries carry the moment {observed}")]
    DuplicateObserved {
        /// The repeated moment.
        observed: u64,
    },
    /// The persisted moments leave no next moment.
    #[error("the persisted moments leave no next moment")]
    ObservedExhausted,
    /// A persisted suffix is not admissible as a new suffix within the
    /// bounds, so the persisted set is not one `admit` built.
    #[error("the persisted suffix {head:02x?} re-admits as {admission:?}")]
    Inadmissible {
        /// The suffix's head.
        head: [u8; 32],
        /// What re-admitting it did.
        admission: Admission,
    },
    /// A persisted unit is on no retained chain.
    #[error("{persisted} units persisted and {referenced} referenced")]
    UnreferencedUnits {
        /// The count of units persisted.
        persisted: usize,
        /// The count the rebuilt set references.
        referenced: usize,
    },
    /// Re-admitting a persisted suffix reached a [`RetentionError`].
    #[error(transparent)]
    Retention(#[from] RetentionError),
    /// The persisted basis is not the basis the verifier's persisted verdict
    /// names: another kind, or another head.
    #[error("the persisted {kind:?} basis {head:02x?} disagrees with the adopted {adopted:?}")]
    BasisDisagrees {
        /// The basis the caller's persisted verdict names.
        adopted: AdoptedBasis,
        /// The persisted basis kind.
        kind: BasisKind,
        /// The persisted basis head.
        head: [u8; 32],
    },
    /// A retained suffix off the persisted accepted chain wins every R6
    /// comparison over the chains the set holds, so the verdict that
    /// persisted the set would have adopted it. A tie displaces nothing: R9
    /// "never evicts the accepted chain".
    #[error("the retained suffix {by:02x?} displaces the persisted accepted chain {accepted:02x?}")]
    AcceptedDisplaced {
        /// The persisted accepted chain's head.
        accepted: [u8; 32],
        /// The head of the retained suffix R9 holds as accepted instead.
        by: [u8; 32],
    },
    /// A tie prefix was persisted beside a contested-prefix basis, which
    /// records none: only an accepted basis carries one.
    #[error("a tie prefix {head:02x?} was persisted beside a contested-prefix basis")]
    TiePrefixWithoutAccepted {
        /// The persisted tie prefix head.
        head: [u8; 32],
    },
    /// The persisted tie prefix is on no chain the set holds: it is neither
    /// a prefix of the accepted chain nor a prefix of a retained suffix, so
    /// no tied chain extends it.
    #[error("the tie prefix {head:02x?} is on no chain the set holds")]
    TiePrefixOffHeldChains {
        /// The persisted tie prefix head.
        head: [u8; 32],
    },
    /// R6's comparisons over the restored chains reached no outcome.
    #[error(transparent)]
    Resolve(#[from] ResolveError),
}

/// The shared prefix of a standing `Contested` verdict, read as the basis a
/// service-record reader verifies its held record under
/// (`03-identity.md` §3.10.13, `09-security-model.md` §9.7.4.2 R7).
///
/// Only [`RetentionSet::contested_basis`] builds one, from the prefix the set
/// records. A set's contested prefix comes from the verdict classifier, which
/// records the shared prefix a `Contested` verdict names, or from
/// [`RetentionSet::restore`], the verifier's own persistence path, which
/// rebuilds the set the verifier persisted against the basis its persisted
/// verdict names. No code outside this crate builds a set over a chain it
/// chose, because the constructor and the basis move are crate-private, so
/// no caller makes a tied suffix the basis:
///
/// ```compile_fail,E0624
/// use scp_kel::{ContestedBasis, RetentionBasis, RetentionSet, ValidatedChain};
/// fn tied(suffix: ValidatedChain) -> Option<ContestedBasis> {
///     RetentionSet::new(RetentionBasis::ContestedPrefix(suffix)).contested_basis()
/// }
/// ```
///
/// and moving a held set's basis to one does not compile either:
///
/// ```compile_fail,E0624
/// use scp_kel::{ContestedBasis, RetentionBasis, RetentionSet};
/// fn tied(mut set: RetentionSet) -> Option<ContestedBasis> {
///     let suffix = set.suffixes()[0].chain().clone();
///     set.rerank(RetentionBasis::ContestedPrefix(suffix)).ok()?;
///     set.contested_basis()
/// }
/// ```
///
/// It exposes the prefix's identifier, its events and the key its key state
/// designates in the service-record role, and no key state: R7's "MUST NOT
/// serve that state as the identity's key state" holds because there is no
/// state here to serve.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContestedBasis {
    identifier: Identifier,
    events: Vec<[u8; 32]>,
    designation: Result<CompositePublicKey, ServiceKeyDesignationError>,
}

impl ContestedBasis {
    fn of(prefix: &ValidatedChain) -> Self {
        let replayed = crate::replay(prefix);
        let key_state = replayed.key_state();
        Self {
            identifier: prefix.identifier(),
            events: prefix.event_digests().collect(),
            designation: designated_service_key(key_state.service_key_role, &key_state.keys)
                .cloned(),
        }
    }

    /// The identifier the prefix's inception recomputes to.
    #[must_use]
    pub const fn identifier(&self) -> &Identifier {
        &self.identifier
    }

    /// Whether the prefix's event at `sequence` has preimage digest
    /// `digest`: whether a head named by that pair is an event of the
    /// shared prefix.
    #[must_use]
    pub fn contains(&self, digest: &[u8; 32], sequence: u64) -> bool {
        usize::try_from(sequence)
            .ok()
            .and_then(|index| self.events.get(index))
            == Some(digest)
    }

    /// The key the prefix's key state designates in the service-record role
    /// (`scp_did::designated_service_key` over that state's two fields).
    ///
    /// # Errors
    ///
    /// The designation's [`ServiceKeyDesignationError`] where the prefix's
    /// key state designates no key.
    pub fn designated_service_key(
        &self,
    ) -> Result<&CompositePublicKey, ServiceKeyDesignationError> {
        self.designation.as_ref().map_err(|error| *error)
    }
}

/// The divergent suffixes a party retains for one identifier, against one
/// [`RetentionBasis`].
///
/// R9: "A verifier retains per identifier at most `MAX_RETAINED_SUFFIXES`
/// divergent suffixes and at most `MAX_RETAINED_BYTES` of divergent-suffix
/// bytes. Each bound reads the eviction rank below, and neither refuses a
/// suffix on arrival without reading that rank. Both count divergent
/// suffixes and count no byte of the accepted chain."
///
/// No retained suffix is a prefix of another or of the basis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetentionSet {
    basis: RetentionBasis,
    basis_observed: u64,
    tie_prefix: Option<ValidatedChain>,
    suffixes: Vec<RetainedSuffix>,
    next_observed: u64,
    bounds: Bounds,
}

impl RetentionSet {
    /// A set retaining nothing against `basis`, which the party holds from
    /// moment zero: R9's accepted chain "is the chain the verifier held
    /// before it observed any divergence".
    #[must_use]
    pub(crate) const fn new(basis: RetentionBasis) -> Self {
        Self::with_bounds(basis, Bounds::REGISTERED)
    }

    pub(super) const fn with_bounds(basis: RetentionBasis, bounds: Bounds) -> Self {
        Self {
            basis,
            basis_observed: 0,
            tie_prefix: None,
            suffixes: Vec::new(),
            next_observed: 1,
            bounds,
        }
    }

    /// The basis.
    #[must_use]
    pub const fn basis(&self) -> &RetentionBasis {
        &self.basis
    }

    /// The moment the party first held the basis, on the counter every
    /// suffix's [`observed`](RetainedSuffix::observed) moment reads.
    #[must_use]
    pub const fn basis_observed(&self) -> u64 {
        self.basis_observed
    }

    /// The shared prefix a `Contested` verdict over the accepted basis
    /// named, which R7 makes the verification basis while the accepted chain
    /// stays the chain the eviction rank reads; `None` where the last verdict
    /// over an accepted basis was no `Contested`, and always `None` beside a
    /// contested-prefix basis.
    ///
    /// R9: "Where a resolution at a verifier holding an accepted chain
    /// returns `Contested`, the accepted chain stays the chain the eviction
    /// rank reads, and each chain the verifier retains that extends the
    /// accepted chain, a tied chain included, is a divergent suffix past the
    /// accepted head carrying the rank R6 gives it against the shared prefix
    /// that `Contested` names".
    #[must_use]
    pub const fn tie_prefix(&self) -> Option<&ValidatedChain> {
        self.tie_prefix.as_ref()
    }

    /// The verification basis a `Contested` verdict leaves: the shared
    /// prefix a contested-prefix basis is, or the
    /// [`tie_prefix`](Self::tie_prefix) beside an accepted basis; `None`
    /// beside an accepted basis carrying no tie prefix, where the last
    /// verdict was no `Contested` (`09-security-model.md` §9.7.4.2 R7, R9).
    #[must_use]
    pub fn contested_basis(&self) -> Option<ContestedBasis> {
        match &self.basis {
            RetentionBasis::ContestedPrefix(prefix) => Some(ContestedBasis::of(prefix)),
            RetentionBasis::Accepted(_) => self.tie_prefix.as_ref().map(ContestedBasis::of),
        }
    }

    /// Every retained suffix.
    #[must_use]
    pub fn suffixes(&self) -> &[RetainedSuffix] {
        &self.suffixes
    }

    /// The divergent-suffix bytes the byte bound counts, rank-1 bytes
    /// included, each retained event once (R9: "The byte bound counts each
    /// retained event once").
    #[must_use]
    pub fn retained_bytes(&self) -> u64 {
        union_bytes(self.suffixes.iter().map(|suffix| &suffix.slot))
    }

    /// Admits `candidate`, a valid chain of the basis's identifier, under
    /// R9's identity, retention bound and eviction rule. The holder of the
    /// accepted chain admits here every chain it holds other than the
    /// accepted one.
    ///
    /// Identity, R9: "An arrival every event of which the party already
    /// holds changes nothing." A candidate the basis or a retained suffix
    /// leads, compared by digest, is [`Admission::AlreadyHeld`].
    ///
    /// Extension, R9: "An arrival whose events extend a chain or suffix the
    /// party holds is that chain or suffix, extended. It replaces what the
    /// party holds, its bytes count once at the extended length, and it
    /// keeps the moment the party first held or observed it." "An extension
    /// the retention bound refuses leaves the held suffix in place and
    /// counts in the residue."
    ///
    /// Copy, R9: "a party holding a valid event that receives a
    /// byte-different valid event with the same digest keeps the copy it
    /// holds": the retained chain carries the held copy of every event it
    /// shares with the basis or a retained suffix.
    ///
    /// Eviction rank, R9: "It is a scalar: the R6 rank the suffix carries
    /// against the accepted chain. A chain the verifier retains past the
    /// accepted head while a `Contested` verdict stands, a tied chain
    /// included, and a chain the held-first rule below displaces read that
    /// rank against the commitment standing at the tie's fork; every other
    /// suffix reads it against the commitment standing at its own fork
    /// position." An extension of the accepted chain reads its rank against
    /// [`tie_prefix`](Self::tie_prefix), whose head is the tie's fork.
    ///
    /// Bounds and eviction: R9's eviction rule, quoted on the planner this
    /// calls. R9: "A tied head of a contested identity is evicted only for a
    /// candidate that beats it under R6, and a candidate that would need to
    /// evict a tied head it does not beat is refused and counted in the
    /// residue n". A tied head is a retained suffix no chain the set holds
    /// beats: R6 makes every other chain lose to the winner or to a tied
    /// head, and a suffix beating every chain the set holds outright is
    /// protected too, which R9's "never evicts the accepted chain" extends
    /// to the chain R6 would adopt. The set changes only where the candidate
    /// is placed; a refusal evicts nothing. A placement that evicts the last
    /// chain carrying the [`tie_prefix`](Self::tie_prefix) settles it: the
    /// set records a tie prefix only where the accepted chain or a retained
    /// suffix carries it.
    ///
    /// # Errors
    ///
    /// [`RetentionError::Unrelated`] for a candidate of another identifier,
    /// and [`RetentionError::ExtendsAccepted`] for an extension of an
    /// accepted basis. Either leaves the set unchanged.
    pub fn admit(&mut self, candidate: ValidatedChain) -> Result<Admission, RetentionError> {
        let admission = self.place(candidate, None)?;
        self.settle_tie_prefix()?;
        Ok(admission)
    }

    /// Places `candidate` at `observed`, or at the next moment where it is
    /// new and `observed` is `None`.
    fn place(
        &mut self,
        candidate: ValidatedChain,
        observed: Option<u64>,
    ) -> Result<Admission, RetentionError> {
        let basis = self.basis.chain();
        let (rank, fork_position) = match pair_chains(&candidate, basis)? {
            ChainPairing::Identical | ChainPairing::LeftPrefixOfRight => {
                return Ok(Admission::AlreadyHeld);
            }
            ChainPairing::Diverged(divergence) => (divergence.ranks[0], divergence.fork_position),
            ChainPairing::RightPrefixOfLeft => match &self.basis {
                RetentionBasis::Accepted(accepted) => match &self.tie_prefix {
                    Some(prefix) => (
                        rank_against(&candidate, prefix)?,
                        accepted.head_sequence().saturating_add(1),
                    ),
                    None => {
                        return Err(RetentionError::ExtendsAccepted {
                            head: accepted.head_digest(),
                        });
                    }
                },
                RetentionBasis::ContestedPrefix(prefix) => (
                    rank_past(&candidate, prefix.len()),
                    prefix.head_sequence().saturating_add(1),
                ),
            },
        };
        let mut extends = None;
        for (index, held) in self.suffixes.iter().enumerate() {
            match pair_chains(&candidate, &held.chain)? {
                ChainPairing::Identical | ChainPairing::LeftPrefixOfRight => {
                    return Ok(Admission::AlreadyHeld);
                }
                ChainPairing::RightPrefixOfLeft => extends = Some(index),
                ChainPairing::Diverged(_) => {}
            }
        }
        let candidate = self.held_copies(candidate);
        let fresh = extends.is_none() && observed.is_none();
        let slot = Slot {
            rank,
            observed: extends
                .and_then(|index| self.suffixes.get(index))
                .map(RetainedSuffix::observed)
                .or(observed)
                .unwrap_or(self.next_observed),
            events: candidate.unit_lens_from(fork_position).collect(),
        };
        let next_observed = if fresh {
            self.next_observed
                .checked_add(1)
                .ok_or(RetentionError::ObservedExhausted)?
        } else {
            self.next_observed
        };
        let held: Vec<&Slot> = self.suffixes.iter().map(|suffix| &suffix.slot).collect();
        let kept = held
            .iter()
            .enumerate()
            .filter(|(index, _)| Some(*index) != extends)
            .map(|(_, slot)| *slot);
        // The tournament runs only where the candidate needs an eviction.
        let guards = if fits(kept, &slot, self.bounds) {
            Vec::new()
        } else {
            self.guards(&candidate)?
        };
        let Some(evict) = plan_evictions(&held, &guards, extends, &slot, self.bounds) else {
            return Ok(Admission::Refused { rank });
        };
        let retained = RetainedSuffix {
            chain: candidate,
            fork_position,
            slot,
        };
        let mut evicted = Vec::with_capacity(evict.len());
        let mut replaced = None;
        let mut kept = Vec::with_capacity(self.suffixes.len().saturating_add(1));
        for (index, suffix) in std::mem::take(&mut self.suffixes).into_iter().enumerate() {
            if evict.contains(&index) {
                evicted.push(suffix.head());
            } else if extends == Some(index) {
                replaced = Some(suffix.head());
            } else {
                kept.push(suffix);
            }
        }
        kept.push(retained);
        self.suffixes = kept;
        self.next_observed = next_observed;
        Ok(match replaced {
            Some(replaced) => Admission::Extended {
                rank,
                replaced,
                evicted,
            },
            None => Admission::Retained { rank, evicted },
        })
    }

    /// For each retained suffix, in order, what R9's tied-head rule reads
    /// of it for `candidate`: [`Guard::Open`] where the basis or `candidate`
    /// beats it under R6, which no eviction changes, and otherwise the
    /// retained suffixes that beat it, so the planner protects it as a tied
    /// head once it keeps none of them.
    fn guards(&self, candidate: &ValidatedChain) -> Result<Vec<Guard>, UnrelatedChains> {
        let chains: Vec<&ValidatedChain> = std::iter::once(self.basis.chain())
            .chain(self.suffixes.iter().map(RetainedSuffix::chain))
            .collect();
        let tournament = Tournament::of(&chains)?;
        (1..)
            .zip(&self.suffixes)
            .map(|(index, suffix)| {
                if tournament.beats(0, index) || beats(candidate, suffix.chain())? {
                    return Ok(Guard::Open);
                }
                let beaten_by = (1..chains.len())
                    .filter(|other| tournament.beats(*other, index))
                    .map(|other| other - 1)
                    .collect();
                Ok(Guard::Tied { beaten_by })
            })
            .collect()
    }

    /// `prefix` as the set records it as its tie prefix: R6 reads a tie
    /// prefix only to rank a chain extending the accepted chain, and the set
    /// records only a prefix the accepted chain or a retained suffix carries,
    /// so every event it persists counts in a bound or is the accepted
    /// chain's. `prefix` itself where the accepted chain or a retained suffix
    /// carries it; else, where a retained suffix extends the accepted chain,
    /// the longest prefix of `prefix` a held chain carries, against which
    /// every retained suffix reads the rank it read against `prefix`,
    /// because each diverges from `prefix` at or below that prefix's head;
    /// else `None`, as beside a contested-prefix basis.
    ///
    /// # Errors
    ///
    /// [`UnrelatedChains`] where a retained suffix is of another identifier
    /// than the basis, which placement never admits.
    fn settled(&self, prefix: &ValidatedChain) -> Result<Option<ValidatedChain>, UnrelatedChains> {
        let RetentionBasis::Accepted(accepted) = &self.basis else {
            return Ok(None);
        };
        let carried = std::iter::once(accepted)
            .chain(self.suffixes.iter().map(RetainedSuffix::chain))
            .map(|chain| chain.shared_prefix_len(prefix))
            .max()
            .unwrap_or(0);
        if carried == prefix.len() {
            return Ok(Some(prefix.clone()));
        }
        let mut read = false;
        for suffix in &self.suffixes {
            read |= matches!(
                pair_chains(&suffix.chain, accepted)?,
                ChainPairing::RightPrefixOfLeft
            );
        }
        if !read {
            return Ok(None);
        }
        Ok(carried
            .checked_sub(1)
            .and_then(|last| u64::try_from(last).ok())
            .and_then(|last| prefix.prefix(last)))
    }

    /// Records the [`settled`](Self::settled) form of the tie prefix, after
    /// every operation that can change which chains the set holds.
    fn settle_tie_prefix(&mut self) -> Result<(), UnrelatedChains> {
        let settled = match &self.tie_prefix {
            Some(prefix) => self.settled(prefix)?,
            None => None,
        };
        self.tie_prefix = settled;
        Ok(())
    }

    /// `candidate` with the held copy of every leading event it shares with
    /// the basis or a retained suffix: the chain sharing the most events
    /// with it, which carries the held copies of the events it shares with
    /// the basis, because it took them when it was placed.
    fn held_copies(&self, candidate: ValidatedChain) -> ValidatedChain {
        let mut source = self.basis.chain();
        let mut shared = source.shared_prefix_len(&candidate);
        for suffix in &self.suffixes {
            let len = suffix.chain.shared_prefix_len(&candidate);
            if len > shared {
                source = &suffix.chain;
                shared = len;
            }
        }
        source.extended_by(candidate)
    }

    /// Moves the set to `basis` after an adoption changes it, re-admitting
    /// every retained suffix and the old basis, in ascending order of the
    /// moment the party first held each, through [`admit`](Self::admit)'s
    /// one rule; each keeps its moment.
    ///
    /// R9: "a suffix a party evicted and a party presents again later is
    /// re-ranked as if the party saw it for the first time"; a suffix the
    /// party kept keeps the moment it first observed it. The eviction rank
    /// reads the basis, so moving the basis re-reads every rank and every
    /// fork-relative byte tally. A chain on the new basis leaves the set,
    /// and the new basis takes the earliest moment among them, or the next
    /// moment where it is new. The move drops any
    /// [`tie_prefix`](Self::tie_prefix), because a new basis follows a
    /// verdict that resolved the tie.
    ///
    /// # Errors
    ///
    /// [`RetentionError::ContestedAfterAccepted`] where `basis` is a
    /// contested prefix and the set's basis is the accepted chain, and
    /// otherwise the first [`RetentionError`] a re-admission reaches. The set
    /// is then unchanged.
    pub(crate) fn rerank(&mut self, basis: RetentionBasis) -> Result<Rerank, RetentionError> {
        if let (RetentionBasis::Accepted(accepted), RetentionBasis::ContestedPrefix(_)) =
            (&self.basis, &basis)
        {
            return Err(RetentionError::ContestedAfterAccepted {
                accepted: accepted.head_digest(),
            });
        }
        self.move_to(basis, None)
    }

    /// The set after a `Contested` verdict naming `prefix` as the tie's
    /// shared prefix. An accepted basis stays, and `prefix` is recorded
    /// beside it as [`tie_prefix`](Self::tie_prefix); a contested-prefix
    /// basis, which only a first contact holds, moves to `prefix`.
    ///
    /// R9: "A verifier never evicts the accepted chain", and the shared
    /// prefix is the basis only "Where a first-contact resolution returns
    /// `Contested`". Every retained suffix is re-placed at its moment, so a
    /// suffix extending the accepted chain re-reads its rank against the new
    /// prefix, and then each of `candidates` is admitted. The tie prefix
    /// settles ([`settled`](Self::settled)) only after every candidate, so a
    /// tied chain past the accepted head reads its rank against the whole
    /// prefix even where the bounds refuse every chain carrying it. The
    /// report lists each refused candidate with the refused re-admissions.
    ///
    /// # Errors
    ///
    /// The first [`RetentionError`] a re-admission or an admission reaches.
    pub(crate) fn after_contest(
        &mut self,
        prefix: ValidatedChain,
        candidates: impl IntoIterator<Item = ValidatedChain>,
    ) -> Result<Rerank, RetentionError> {
        let mut report = match &self.basis {
            RetentionBasis::Accepted(accepted) => {
                let basis = RetentionBasis::Accepted(accepted.clone());
                self.move_to(basis, Some(prefix))?
            }
            RetentionBasis::ContestedPrefix(_) => {
                self.move_to(RetentionBasis::ContestedPrefix(prefix), None)?
            }
        };
        for candidate in candidates {
            let head = candidate.head_digest();
            match self.place(candidate, None)? {
                Admission::AlreadyHeld => report.already_held.push(head),
                Admission::Retained { evicted, .. } | Admission::Extended { evicted, .. } => {
                    report.evicted.extend(evicted);
                }
                Admission::Refused { .. } => report.refused.push(head),
            }
        }
        self.settle_tie_prefix()?;
        Ok(report)
    }

    /// Drops the [`tie_prefix`](Self::tie_prefix) a `Contested` verdict
    /// recorded, after R6 confirmed the accepted chain over every chain the
    /// set holds, which happens where every tied head but the accepted
    /// chain was refused. Only an extension of the accepted chain reads its
    /// rank against the tie prefix, and R6 drops a chain another chain
    /// extends before ranking, so the accepted head wins only where the set
    /// retains no extension of it: no rank and no byte tally changes, and
    /// nothing is re-placed.
    pub(crate) fn confirm_accepted(&mut self) {
        self.tie_prefix = None;
    }

    /// [`rerank`](Self::rerank)'s move, past every check its caller runs.
    /// The new basis and tie prefix take the held copy of every event the
    /// set holds (R9's copy rule), as every placed suffix does.
    fn move_to(
        &mut self,
        basis: RetentionBasis,
        tie_prefix: Option<ValidatedChain>,
    ) -> Result<Rerank, RetentionError> {
        let basis = match basis {
            RetentionBasis::Accepted(chain) => RetentionBasis::Accepted(self.held_copies(chain)),
            RetentionBasis::ContestedPrefix(chain) => {
                RetentionBasis::ContestedPrefix(self.held_copies(chain))
            }
        };
        let tie_prefix = tie_prefix.map(|prefix| self.held_copies(prefix));
        let mut entries: Vec<(u64, ValidatedChain)> = self
            .suffixes
            .iter()
            .map(|suffix| (suffix.slot.observed, suffix.chain.clone()))
            .chain(std::iter::once((
                self.basis_observed,
                self.basis.chain().clone(),
            )))
            .collect();
        entries.sort_by_key(|(observed, _)| *observed);
        let mut on_basis = None;
        for (observed, chain) in &entries {
            if matches!(
                pair_chains(chain, basis.chain())?,
                ChainPairing::Identical | ChainPairing::LeftPrefixOfRight
            ) {
                on_basis =
                    Some(on_basis.map_or(*observed, |earliest: u64| earliest.min(*observed)));
            }
        }
        let (basis_observed, next_observed) = match on_basis {
            Some(earliest) => (earliest, self.next_observed),
            None => (
                self.next_observed,
                self.next_observed
                    .checked_add(1)
                    .ok_or(RetentionError::ObservedExhausted)?,
            ),
        };
        let mut moved = Self {
            basis,
            basis_observed,
            tie_prefix,
            suffixes: Vec::new(),
            next_observed,
            bounds: self.bounds,
        };
        let mut report = Rerank::default();
        for (observed, chain) in entries {
            let head = chain.head_digest();
            match moved.place(chain, Some(observed))? {
                Admission::AlreadyHeld => report.already_held.push(head),
                Admission::Retained { evicted, .. } | Admission::Extended { evicted, .. } => {
                    report.evicted.extend(evicted);
                }
                Admission::Refused { .. } => report.refused.push(head),
            }
        }
        *self = moved;
        Ok(report)
    }

    /// The set as its owner persists it.
    ///
    /// R9's eviction tie-break reads "the suffix it observed most recently",
    /// so every moment is persisted; R9 keeps "the copy it holds", so every
    /// unit is the held copy. The basis is persisted with the suffixes, so
    /// its kind alone says which chain it is.
    #[must_use]
    pub fn persisted(&self) -> PersistedRetention {
        let mut seen = BTreeSet::new();
        let mut units = Vec::new();
        let mut ordered: Vec<&RetainedSuffix> = self.suffixes.iter().collect();
        ordered.sort_by_key(|suffix| suffix.slot.observed);
        for chain in std::iter::once(self.basis.chain())
            .chain(self.tie_prefix.as_ref())
            .chain(ordered.iter().map(|suffix| &suffix.chain))
        {
            for (digest, unit) in chain.units() {
                if seen.insert(digest) {
                    units.push(unit);
                }
            }
        }
        PersistedRetention {
            basis: PersistedBasis {
                kind: self.basis.kind(),
                head: self.basis.chain().head_digest(),
                observed: self.basis_observed,
                tie_prefix: self.tie_prefix.as_ref().map(ValidatedChain::head_digest),
            },
            units,
            suffixes: ordered
                .iter()
                .map(|suffix| PersistedSuffix {
                    head: suffix.head(),
                    observed: suffix.slot.observed,
                })
                .collect(),
        }
    }

    /// Rebuilds a persisted set against `adopted`, the basis the verifier's
    /// persisted verdict names: the verifier's own persistence path, which
    /// takes back only what it stored. The persisted basis must equal it in kind and
    /// head, so the persisted bytes never choose the basis. Then one [`validate_entry`] over the
    /// units, and the basis and each suffix the prefix through its head of
    /// the chain holding that head. Every suffix is re-admitted in ascending
    /// moment order through [`admit`](Self::admit)'s one rule, so a persisted
    /// set that rule would not have built is refused, and no retained suffix
    /// off an accepted basis may win every R6 comparison. A tie prefix is
    /// restored before the suffixes, so an extension of the accepted chain
    /// re-reads its rank against it, and it must lie on a chain the
    /// restored set holds. The moment counter restarts past the largest
    /// persisted moment.
    ///
    /// # Errors
    ///
    /// Each [`RestoreError`] arm; none returns a partial set.
    pub fn restore(
        identifier: &Identifier,
        saved: &PersistedRetention,
        adopted: AdoptedBasis,
    ) -> Result<Self, RestoreError> {
        let agrees = match (adopted, saved.basis.kind) {
            (AdoptedBasis::Accepted { head }, BasisKind::Accepted)
            | (AdoptedBasis::ContestedPrefix { head }, BasisKind::ContestedPrefix) => {
                head == saved.basis.head
            }
            (AdoptedBasis::Accepted { .. }, BasisKind::ContestedPrefix)
            | (AdoptedBasis::ContestedPrefix { .. }, BasisKind::Accepted) => false,
        };
        if !agrees {
            return Err(RestoreError::BasisDisagrees {
                adopted,
                kind: saved.basis.kind,
                head: saved.basis.head,
            });
        }
        let chains = rebuild(identifier, &saved.units)?;
        let find = |head: [u8; 32]| {
            chains
                .iter()
                .find_map(|chain| {
                    let sequence = chain.events().find(|event| event.digest == head)?.sequence;
                    chain.prefix(sequence)
                })
                .ok_or(RestoreError::MissingHead { head })
        };
        let chain = find(saved.basis.head)?;
        let (basis, tie_prefix) = match (saved.basis.kind, saved.basis.tie_prefix) {
            (BasisKind::Accepted, tie) => {
                (RetentionBasis::Accepted(chain), tie.map(find).transpose()?)
            }
            (BasisKind::ContestedPrefix, None) => (RetentionBasis::ContestedPrefix(chain), None),
            (BasisKind::ContestedPrefix, Some(head)) => {
                return Err(RestoreError::TiePrefixWithoutAccepted { head });
            }
        };
        let mut moments = BTreeSet::from([saved.basis.observed]);
        for suffix in &saved.suffixes {
            if !moments.insert(suffix.observed) {
                return Err(RestoreError::DuplicateObserved {
                    observed: suffix.observed,
                });
            }
        }
        let next_observed = moments
            .last()
            .and_then(|last| last.checked_add(1))
            .ok_or(RestoreError::ObservedExhausted)?;
        let mut set = Self {
            basis,
            basis_observed: saved.basis.observed,
            tie_prefix,
            suffixes: Vec::new(),
            next_observed,
            bounds: Bounds::REGISTERED,
        };
        let mut ordered: Vec<&PersistedSuffix> = saved.suffixes.iter().collect();
        ordered.sort_by_key(|suffix| suffix.observed);
        for suffix in ordered {
            match set.place(find(suffix.head)?, Some(suffix.observed))? {
                Admission::Retained { evicted, .. } if evicted.is_empty() => {}
                admission => {
                    return Err(RestoreError::Inadmissible {
                        head: suffix.head,
                        admission,
                    });
                }
            }
        }
        if let Some(prefix) = &set.tie_prefix {
            let settled = set.settled(prefix).map_err(RetentionError::from)?;
            if settled.as_ref().map(ValidatedChain::head_digest) != Some(prefix.head_digest()) {
                return Err(RestoreError::TiePrefixOffHeldChains {
                    head: prefix.head_digest(),
                });
            }
        }
        let referenced = set.persisted().units.len();
        if referenced != saved.units.len() {
            return Err(RestoreError::UnreferencedUnits {
                persisted: saved.units.len(),
                referenced,
            });
        }
        if let (RetentionBasis::Accepted(accepted), Some(by)) = (&set.basis, set.winning_suffix()?)
        {
            return Err(RestoreError::AcceptedDisplaced {
                accepted: accepted.head_digest(),
                by,
            });
        }
        Ok(set)
    }

    /// The head of the R6 winner over the basis and the retained suffixes
    /// where that winner is off the basis, or `None` where the basis is on
    /// the winner or no chain wins: a suffix strictly beating every other
    /// chain, which is the one chain that displaces an accepted basis (R9:
    /// "A verifier never evicts the accepted chain").
    fn winning_suffix(&self) -> Result<Option<[u8; 32]>, ResolveError> {
        let chains: Vec<ValidatedChain> = std::iter::once(self.basis.chain())
            .chain(self.suffixes.iter().map(RetainedSuffix::chain))
            .cloned()
            .collect();
        let basis_head = self.basis.chain().head_digest();
        Ok(match resolve_set(&chains)? {
            SetResolution::Winner { head } => chains
                .iter()
                .find(|chain| chain.head_digest() == head)
                .filter(|winner| !winner.events().any(|event| event.digest == basis_head))
                .map(|_| head),
            SetResolution::Tie { .. } | SetResolution::Empty => None,
        })
    }

    /// R6 and R9's held-first rule over the basis and the retained
    /// suffixes: the suffix R9 holds as accepted in place of the basis, or
    /// `None` where the basis stays.
    ///
    /// R9: "after every frame it accepts, the relay holds as accepted the
    /// chain that wins every pairwise R6 comparison against every other
    /// chain it holds at that routing id … Where no chain wins every
    /// pairwise comparison, the relay holds as accepted the chain it held
    /// earliest among the chains that no other chain beats". The moments
    /// order "held earliest".
    ///
    /// # Errors
    ///
    /// [`ResolveError`] where the comparisons reach none of R6's outcomes,
    /// which valid chains of one identifier never do.
    pub(crate) fn displacing_suffix(&self) -> Result<Option<&RetainedSuffix>, ResolveError> {
        let chains: Vec<&ValidatedChain> = std::iter::once(self.basis.chain())
            .chain(self.suffixes.iter().map(RetainedSuffix::chain))
            .collect();
        let moments: Vec<u64> = std::iter::once(self.basis_observed)
            .chain(self.suffixes.iter().map(RetainedSuffix::observed))
            .collect();
        let index = match Tournament::of(&chains)?.decide()? {
            Decision::Winner(winner) => winner,
            Decision::Tie { undefeated, .. } => undefeated
                .into_iter()
                .min_by_key(|&index| moments.get(index).copied().unwrap_or(u64::MAX))
                .ok_or(NoResolution)?,
        };
        Ok(index
            .checked_sub(1)
            .and_then(|suffix| self.suffixes.get(suffix)))
    }
}

/// The R6 rank `candidate` carries against `prefix`, read against the
/// commitment standing at their own fork: a candidate holding nothing past
/// `prefix` reveals nothing past it, which is rank 3.
fn rank_against(
    candidate: &ValidatedChain,
    prefix: &ValidatedChain,
) -> Result<ForkRank, UnrelatedChains> {
    Ok(match pair_chains(candidate, prefix)? {
        ChainPairing::Diverged(divergence) => divergence.ranks[0],
        ChainPairing::RightPrefixOfLeft => rank_past(candidate, prefix.len()),
        ChainPairing::Identical | ChainPairing::LeftPrefixOfRight => ForkRank::Rank3,
    })
}

/// Whether `left` beats `right` under R6 ("A lower rank number beats a
/// higher one"): only two diverged chains compare.
fn beats(left: &ValidatedChain, right: &ValidatedChain) -> Result<bool, UnrelatedChains> {
    Ok(match pair_chains(left, right)? {
        ChainPairing::Diverged(divergence) => divergence.ranks[0].beats(divergence.ranks[1]),
        ChainPairing::Identical
        | ChainPairing::LeftPrefixOfRight
        | ChainPairing::RightPrefixOfLeft => false,
    })
}

/// Every valid chain `units` hold, failing closed on any discard.
fn rebuild(
    identifier: &Identifier,
    units: &[Arc<[u8]>],
) -> Result<Vec<ValidatedChain>, RestoreError> {
    if units.is_empty() {
        return Ok(Vec::new());
    }
    let refs: Vec<&[u8]> = units.iter().map(|unit| &**unit).collect();
    let validation = validate_entry(identifier, &refs);
    // The verdict first: without a valid inception every other unit is
    // discarded too, and the inception's own failure is the cause.
    let chains: Vec<ValidatedChain> = match validation.verdict {
        EntryVerdict::Valid { chains } => chains.iter().cloned().collect(),
        EntryVerdict::InceptionInvalid { defect } => {
            return Err(RestoreError::InceptionInvalid(defect));
        }
        EntryVerdict::NoInception => return Err(RestoreError::NoInception),
    };
    if !validation.discarded.is_empty() {
        return Err(RestoreError::Discarded(validation.discarded));
    }
    Ok(chains)
}

/// What R9's tied-head rule reads of one held suffix while a candidate is
/// placed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Guard {
    /// The basis or the candidate beats the suffix under R6, so it is no
    /// tied head however the plan evicts.
    Open,
    /// The suffix is a tied head, protected, once the plan keeps none of the
    /// held suffixes at these indices, the ones that beat it.
    Tied { beaten_by: Vec<usize> },
}

/// Whether R9's tied-head rule keeps the held suffix at `index` while the
/// plan keeps the suffixes `kept` marks.
fn guarded(guards: &[Guard], kept: &[bool], index: usize) -> bool {
    match guards.get(index) {
        Some(Guard::Tied { beaten_by }) => beaten_by
            .iter()
            .all(|beater| !kept.get(*beater).copied().unwrap_or(false)),
        Some(Guard::Open) | None => false,
    }
}

/// R9's two bounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Bounds {
    /// The count bound, `MAX_RETAINED_SUFFIXES`.
    pub(super) suffixes: u32,
    /// The byte bound, `MAX_RETAINED_BYTES`.
    pub(super) bytes: u64,
}

impl Bounds {
    /// The registered values (§9.18.17).
    pub(super) const REGISTERED: Self = Self {
        suffixes: MAX_RETAINED_SUFFIXES,
        bytes: MAX_RETAINED_BYTES as u64,
    };
}

/// What the eviction rule and the bounds read of one suffix.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Slot {
    pub(super) rank: ForkRank,
    pub(super) observed: u64,
    /// Each event past the suffix's fork from the basis: its preimage
    /// digest and the length of the held unit that carried it.
    pub(super) events: Vec<([u8; 32], u64)>,
}

/// The bytes of the union of `slots`' events, each digest once (R9: "The
/// byte bound counts each retained event once").
fn union_bytes<'s>(slots: impl IntoIterator<Item = &'s Slot>) -> u64 {
    let mut lens = BTreeMap::new();
    for slot in slots {
        lens.extend(slot.events.iter().copied());
    }
    lens.values()
        .fold(0, |sum: u64, len| sum.saturating_add(*len))
}

/// Whether `kept` and `candidate` together fit both bounds, each event
/// counted once.
fn fits<'s>(
    kept: impl Iterator<Item = &'s Slot> + Clone,
    candidate: &'s Slot,
    bounds: Bounds,
) -> bool {
    let count = kept.clone().count().saturating_add(1);
    let bytes = union_bytes(kept.chain(std::iter::once(candidate)));
    u64::try_from(count).unwrap_or(u64::MAX) <= u64::from(bounds.suffixes) && bytes <= bounds.bytes
}

/// The indices of `held` to evict so `candidate` fits both bounds, in
/// eviction order, or `None` where the candidate is refused. `replacing` is
/// the index of the held suffix the candidate extends, which leaves only
/// where the candidate is placed and is never evicted for it.
///
/// R9, the eviction rule: "A candidate that would exceed the count bound or
/// the byte bound is admitted wherever the verifier already retains a
/// suffix it may evict whose rank number is at least the candidate's, and
/// the verifier evicts the retained suffix carrying the highest rank
/// number, breaking a tie among equal ranks by evicting the suffix it
/// observed most recently … A rank-1 suffix is never evicted. A candidate
/// the party can evict no suffix for is refused".
///
/// R9, the byte bound: "Rank-1 bytes count toward `MAX_RETAINED_BYTES`, and
/// the byte bound never evicts a rank-1 suffix: a rank-1 candidate that
/// would exceed the byte bound evicts rank-2 and rank-3 suffixes until it
/// fits, and the verifier refuses it … only where the rank-1 bytes alone,
/// the candidate's included, would exceed `MAX_RETAINED_BYTES`." The loop
/// evicts one suffix at a time until both bounds hold, so a rank-1
/// candidate runs out of evictable suffixes exactly where the rank-1 bytes
/// alone exceed the bound.
///
/// R9, the rank-1 flood: "Where the rank-1 suffixes a party retains fill
/// either bound and another rank-1 candidate arrives, the verifier keeps
/// the suffixes it holds".
///
/// R9, counting: "The byte bound counts each retained event once", so the
/// tally is the union of the kept suffixes' events and the candidate's, and
/// an eviction frees only the events no kept suffix or the candidate also
/// holds.
///
/// R9, tied heads: "A tied head of a contested identity is evicted only for
/// a candidate that beats it under R6, and a candidate that would need to
/// evict a tied head it does not beat is refused and counted in the residue
/// n". `guards[index]` is what that rule reads of each held suffix, against
/// the suffixes the plan still keeps after each victim; an index past its
/// end is [`Guard::Open`].
pub(super) fn plan_evictions(
    held: &[&Slot],
    guards: &[Guard],
    replacing: Option<usize>,
    candidate: &Slot,
    bounds: Bounds,
) -> Option<Vec<usize>> {
    let mut kept: Vec<bool> = (0..held.len())
        .map(|index| Some(index) != replacing)
        .collect();
    let mut evicted = Vec::new();
    loop {
        let kept_slots = held
            .iter()
            .zip(&kept)
            .filter(|(_, kept)| **kept)
            .map(|(slot, _)| *slot);
        if fits(kept_slots, candidate, bounds) {
            return Some(evicted);
        }
        let (victim, _) = held
            .iter()
            .enumerate()
            .zip(&kept)
            .filter(|((index, slot), keep)| {
                **keep
                    && !guarded(guards, &kept, *index)
                    && slot.rank != ForkRank::Rank1
                    && slot.rank.number() >= candidate.rank.number()
            })
            .map(|(entry, _)| entry)
            .max_by_key(|(_, slot)| (slot.rank.number(), slot.observed))?;
        if let Some(flag) = kept.get_mut(victim) {
            *flag = false;
        }
        evicted.push(victim);
    }
}
