//! R10's five relations through `classify_relation`, each against the
//! controller's own retained log, over chains built on F1, and the one
//! adoption an entry makes (`09-security-model.md` §9.7.4.2 R10, *The
//! prefix a relation reads*, *The five relations, each naming an act* and
//! *One entry adopts at most one chain*).
//!
//! Every expected relation is the test's own reading of R10 from the kinds
//! the chains carry after F1's inception: a root-signed `KeyState` (rank 3
//! at the fork after the inception), a root-cosigned `CommitmentRollover`
//! (rank 1), a `RootRecovery{CoSigns}` (rank 1) and a `RootRecovery{Lost}`
//! (rank 2). Every expected head is the digest the harness computes.

use scp_kel::{
    ChainRelation, Discarded, EntryAdoption, EntryRelations, EntryValidation, EntryVerdict,
    ExtendingAct, ServedChainReading, StandingRootSigning, TieClass, ValidatedChain, WithheldEvent,
    classify_relation, validate_entry,
};

use super::chain_support::{
    Base, Error, Fixture, Recovery, Ring, f1, fixes, flip, key_state_on, rollover_on, root_group,
    rotated, signature_field_at,
};
use super::fixtures::TestResult;

/// Bytes no unit frames: a length prefix that runs past the bytes.
const JUNK: &[u8] = &[0xff, 0xff, 0xff];

/// F1's ring, its inception, and its two next-set members.
struct F1 {
    ring: Ring,
    v41: Base,
    next: [[u8; 32]; 2],
}

fn setup() -> Result<F1, Error> {
    let Fixture {
        ring, base, next, ..
    } = f1()?;
    let [next_0, next_1] = next.as_slice() else {
        return Err("F1 commits to two next keys".into());
    };
    Ok(F1 {
        ring,
        v41: base,
        next: [*next_0, *next_1],
    })
}

/// `base` extended by a `KeyState` naming root index 0 that keeps the
/// `Current` keys of `base`'s head other than `#active`, which it rotates
/// to the fresh composite key of `label`.
fn rotate(ring: &mut Ring, base: &Base, label: &str) -> Result<Base, Error> {
    let active = ring.composite(label)?;
    let event = key_state_on(ring, base, rotated(&base.snapshot, active))?;
    let extended = base.extend(ring, &event)?;
    chain_of(&extended)?;
    Ok(extended)
}

/// F1 extended by a root-cosigned `CommitmentRollover` revealing the first
/// next-set member and re-committing the second.
fn rollover(f: &F1) -> Result<Base, Error> {
    let [next_0, next_1] = f.next;
    let event = rollover_on(
        &f.ring,
        &f.v41,
        &[0],
        &[next_0],
        fixes(&f.ring, &[next_1], 1)?,
    )?;
    f.v41.extend(&f.ring, &event)
}

/// `base` extended by a `RootRecovery` signed as `signing` that reveals
/// F1's first next-set member, installs a K′ of one member and a new
/// `#active` key from `label`, and re-commits the second next-set member.
fn recovery(
    ring: &mut Ring,
    base: &Base,
    next: [[u8; 32]; 2],
    signing: StandingRootSigning,
    label: &str,
) -> Result<Base, Error> {
    let k_prime = ring.composite(&format!("{label}-root"))?;
    let active = ring.composite(&format!("{label}-active"))?;
    let [next_0, next_1] = next;
    let event = Recovery {
        ring,
        base,
        signing,
        reveal: &[0],
        revealed: &[next_0],
        k_prime: &[k_prime],
        k_threshold: 1,
        active,
        continuation: fixes(ring, &[next_1], 1)?,
    }
    .preimage()?;
    let extended = base.extend(ring, &event)?;
    chain_of(&extended)?;
    Ok(extended)
}

fn cosigns() -> StandingRootSigning {
    StandingRootSigning::CoSigns {
        standing_root_group: root_group(&[0]),
    }
}

/// [F1, a `KeyState`].
fn v50(f: &mut F1) -> Result<Base, Error> {
    rotate(&mut f.ring, &f.v41, "relation-v50")
}

/// [F1, a `RootRecovery{CoSigns}`].
fn v54(f: &mut F1) -> Result<Base, Error> {
    recovery(&mut f.ring, &f.v41, f.next, cosigns(), "relation-cosigns")
}

/// [F1, a `RootRecovery{Lost}`].
fn v55(f: &mut F1) -> Result<Base, Error> {
    recovery(
        &mut f.ring,
        &f.v41,
        f.next,
        StandingRootSigning::Lost,
        "relation-lost",
    )
}

/// The one chain of a `Valid` verdict holding exactly one path, validated
/// with no discard.
fn chain_of(base: &Base) -> Result<ValidatedChain, Error> {
    let EntryValidation { verdict, discarded } = validate_entry(&base.identifier, &base.refs());
    let EntryVerdict::Valid { chains } = &verdict else {
        return Err(format!("{}: expected Valid, got {verdict:?}", base.name).into());
    };
    if !discarded.is_empty() {
        return Err(format!("{}: discards {discarded:?}", base.name).into());
    }
    chains
        .single()
        .cloned()
        .ok_or_else(|| format!("{}: expected one chain", base.name).into())
}

/// The relations of `served` to `own`'s chain, with `authored` digests.
fn relate(
    own: &ValidatedChain,
    served: &[&[u8]],
    authored: &[[u8; 32]],
) -> Result<EntryRelations, Error> {
    Ok(classify_relation(own, served, authored)?)
}

/// The one reading of an entry that served one chain.
fn single(relations: &EntryRelations) -> Result<&ServedChainReading, Error> {
    match relations.readings() {
        [reading] => Ok(reading),
        other => Err(format!("expected one reading, got {other:?}").into()),
    }
}

fn head_of(chain: Option<&ValidatedChain>) -> Option<[u8; 32]> {
    chain.map(ValidatedChain::head_digest)
}

/// The head the entry adopts, or `None` under `Keep`.
fn adopted_head(relations: &EntryRelations) -> Result<Option<[u8; 32]>, Error> {
    match &relations.adoption() {
        EntryAdoption::Keep => Ok(None),
        EntryAdoption::Adopt(chain) => Ok(Some(chain.head_digest())),
        contested @ EntryAdoption::Contested { .. } => {
            Err(format!("expected no contest, got {contested:?}").into())
        }
    }
}

/// The last unit of `base`.
fn last_unit(base: &Base) -> Result<&[u8], Error> {
    Ok(base.units.last().ok_or("a chain holds a unit")?)
}

/// The one discard of `relations`.
fn one_discard(relations: &EntryRelations) -> Result<&Discarded, Error> {
    match relations.discarded() {
        [discarded] => Ok(discarded),
        other => Err(format!("expected one discard, got {other:?}").into()),
    }
}

#[test]
fn relation_absent() -> TestResult {
    let mut f = setup()?;
    let own = chain_of(&v50(&mut f)?)?;

    let empty = relate(&own, &[], &[])?;
    let reading = single(&empty)?;
    assert_eq!(reading.relation(), ChainRelation::Absent);
    assert_eq!(reading.head(), None);
    assert_eq!(reading.served(), None);
    assert_eq!(reading.candidate(), None);
    assert!(!reading.served_outranks_own());
    assert!(!empty.served_any_unit(), "an empty entry served no unit");
    assert_eq!(empty.discarded(), []);
    assert_eq!(*empty.adoption(), EntryAdoption::Keep);

    // Frames that chain to nothing: the relation reads the valid prefix,
    // which is empty, and never the bytes served.
    let junk = relate(&own, &[JUNK], &[])?;
    let reading = single(&junk)?;
    assert_eq!(reading.relation(), ChainRelation::Absent);
    assert_eq!(reading.head(), None);
    assert!(junk.served_any_unit(), "the entry served a unit");
    assert_eq!(junk.discarded().len(), 1);
    Ok(())
}

#[test]
fn relation_identical() -> TestResult {
    let mut f = setup()?;
    let base = v50(&mut f)?;
    let own = chain_of(&base)?;
    let relations = relate(&own, &base.refs(), &[])?;
    let reading = single(&relations)?;
    assert_eq!(reading.relation(), ChainRelation::Identical);
    assert_eq!(reading.head(), Some(base.head));
    assert_eq!(reading.candidate(), None);
    assert!(!reading.served_outranks_own());
    assert!(relations.served_any_unit());
    assert_eq!(relations.discarded(), []);
    assert_eq!(*relations.adoption(), EntryAdoption::Keep);
    Ok(())
}

#[test]
fn relation_superseded() -> TestResult {
    let mut f = setup()?;
    let own = chain_of(&v50(&mut f)?)?;
    let relations = relate(&own, &f.v41.refs(), &[])?;
    let reading = single(&relations)?;
    assert_eq!(reading.relation(), ChainRelation::Superseded);
    assert_eq!(reading.head(), Some(f.v41.head));
    assert_eq!(reading.candidate(), None);
    assert!(!reading.served_outranks_own());
    assert_eq!(*relations.adoption(), EntryAdoption::Keep);
    Ok(())
}

/// A served unit whose signature is damaged is discarded and its position
/// unserved, so the relation reads the prefix before it and never the
/// bytes the entry served.
#[test]
fn relation_reads_prefix_before_damaged_unit() -> TestResult {
    let mut f = setup()?;
    let base = v50(&mut f)?;
    let own = chain_of(&base)?;
    let v50_unit = last_unit(&base)?;
    let damaged = flip(v50_unit, signature_field_at(v50_unit)?)?;
    let served = f.v41.with(&damaged);
    let relations = relate(&own, &served, &[])?;
    let reading = single(&relations)?;
    assert_eq!(reading.relation(), ChainRelation::Superseded);
    assert_eq!(reading.head(), Some(f.v41.head));
    let discarded = one_discard(&relations)?;
    assert_eq!(discarded.served_index(), 1);
    assert_eq!(discarded.read_for(), Some(1));
    Ok(())
}

#[test]
fn relation_extending_adopted() -> TestResult {
    let mut f = setup()?;
    let own = chain_of(&f.v41)?;
    let served = v50(&mut f)?;
    let relations = relate(&own, &served.refs(), &[])?;
    let reading = single(&relations)?;
    assert_eq!(
        reading.relation(),
        ChainRelation::Extending(ExtendingAct::Adopted)
    );
    assert_eq!(reading.head(), Some(served.head));
    assert_eq!(head_of(reading.candidate()), Some(served.head));
    assert_eq!(reading.withheld(), None);
    assert!(!reading.served_outranks_own());
    assert_eq!(adopted_head(&relations)?, Some(served.head));
    // R10's extending arm alerts on every adopted event the SDK did not
    // author: the `KeyState`, the one event past own's head.
    assert_eq!(reading.unauthored(), &[served.head]);
    Ok(())
}

/// An adopted event the SDK authored is no alert, and an event `own`
/// already holds is never in the set.
#[test]
fn relation_extending_authored_event_is_not_unauthored() -> TestResult {
    let mut f = setup()?;
    let own = chain_of(&f.v41)?;
    let served = v50(&mut f)?;
    let relations = relate(&own, &served.refs(), &[served.head])?;
    let reading = single(&relations)?;
    assert_eq!(
        reading.relation(),
        ChainRelation::Extending(ExtendingAct::Adopted)
    );
    assert_eq!(reading.unauthored(), [] as [[u8; 32]; 0]);
    let identical = relate(&own, &f.v41.refs(), &[])?;
    assert_eq!(single(&identical)?.unauthored(), [] as [[u8; 32]; 0]);
    Ok(())
}

#[test]
fn relation_extending_withheld() -> TestResult {
    let mut f = setup()?;
    let own = chain_of(&f.v41)?;
    let served = v55(&mut f)?;

    // A `RootRecovery{Lost}` the SDK did not author is withheld, and the
    // adopted prefix ends before it.
    let relations = relate(&own, &served.refs(), &[])?;
    let reading = single(&relations)?;
    assert_eq!(
        reading.relation(),
        ChainRelation::Extending(ExtendingAct::Withheld)
    );
    assert_eq!(reading.head(), Some(served.head));
    assert_eq!(head_of(reading.candidate()), Some(f.v41.head));
    assert_eq!(
        adopted_head(&relations)?,
        None,
        "the candidate is own's head"
    );

    // The same `{Lost}`, authored by the SDK, is adopted.
    let relations = relate(&own, &served.refs(), &[served.head])?;
    let reading = single(&relations)?;
    assert_eq!(
        reading.relation(),
        ChainRelation::Extending(ExtendingAct::Adopted)
    );
    assert_eq!(head_of(reading.candidate()), Some(served.head));

    // An unauthored `RootRecovery{CoSigns}` carries the standing root's
    // signature and is adopted.
    let cosigned = v54(&mut f)?;
    let relations = relate(&own, &cosigned.refs(), &[])?;
    let reading = single(&relations)?;
    assert_eq!(
        reading.relation(),
        ChainRelation::Extending(ExtendingAct::Adopted)
    );
    assert_eq!(head_of(reading.candidate()), Some(cosigned.head));
    Ok(())
}

/// The withheld reading keeps the served chain whole, so the confirm-as-own
/// decision, the alert and R9's retention read the withheld `{Lost}` and
/// its suffix from it, and the adopted prefix ends at the event before it,
/// past `own`'s head. The `{Lost}` follows a `KeyState`, which leaves the
/// inception's commitment standing, and lists that `KeyState`'s `#active`
/// key `Superseded`.
#[test]
fn relation_withheld_exposes_withheld_suffix() -> TestResult {
    let mut f = setup()?;
    let own = chain_of(&f.v41)?;
    let key_state = v50(&mut f)?;
    let served = recovery(
        &mut f.ring,
        &key_state,
        f.next,
        StandingRootSigning::Lost,
        "relation-v50-lost",
    )?;
    let relations = relate(&own, &served.refs(), &[])?;
    let reading = single(&relations)?;
    assert_eq!(
        reading.relation(),
        ChainRelation::Extending(ExtendingAct::Withheld)
    );
    let withheld = WithheldEvent {
        sequence: 2,
        digest: served.head,
    };
    assert_eq!(reading.withheld(), Some(withheld));
    let chain = reading
        .served()
        .ok_or("a withheld reading keeps its chain")?;
    assert_eq!(chain.head_digest(), served.head);
    assert_eq!(chain.head_sequence(), withheld.sequence);
    assert_eq!(
        head_of(chain.prefix(withheld.sequence).as_ref()),
        Some(withheld.digest)
    );
    // The adopted prefix ends at the `KeyState`, past `own`'s head at the
    // inception.
    assert_eq!(head_of(reading.candidate()), Some(key_state.head));
    assert_eq!(adopted_head(&relations)?, Some(key_state.head));
    Ok(())
}

/// An own log that already holds an adopted unauthored `{Lost}` withholds
/// nothing at or before its head: only events past it are read.
#[test]
fn relation_extending_reads_past_own_head() -> TestResult {
    let mut f = setup()?;
    let own_base = v55(&mut f)?;
    let own = chain_of(&own_base)?;
    let served = rotate(&mut f.ring, &own_base, "relation-after-lost")?;
    let relations = relate(&own, &served.refs(), &[])?;
    let reading = single(&relations)?;
    assert_eq!(
        reading.relation(),
        ChainRelation::Extending(ExtendingAct::Adopted)
    );
    assert_eq!(reading.withheld(), None);
    assert_eq!(head_of(reading.candidate()), Some(served.head));
    assert_eq!(adopted_head(&relations)?, Some(served.head));
    Ok(())
}

#[test]
fn relation_diverged() -> TestResult {
    let mut f = setup()?;
    let (key_state, cosigned, lost) = (v50(&mut f)?, v54(&mut f)?, v55(&mut f)?);
    // Own `KeyState` (rank 3 at the fork) against served `{CoSigns}` (rank
    // 1): R6 ranks the served prefix above the own log, which the entry
    // adopts.
    let own_key_state = chain_of(&key_state)?;
    let relations = relate(&own_key_state, &cosigned.refs(), &[])?;
    let reading = single(&relations)?;
    assert_eq!(reading.relation(), ChainRelation::Diverged);
    assert_eq!(reading.head(), Some(cosigned.head));
    assert!(reading.served_outranks_own());
    assert_eq!(head_of(reading.candidate()), Some(cosigned.head));
    assert_eq!(adopted_head(&relations)?, Some(cosigned.head));

    // Own `{CoSigns}` (rank 1) against served `{Lost}` (rank 2): the own
    // log outranks it, and the entry adopts nothing. The reading keeps the
    // divergence and the served chain the re-publication and the alert
    // read.
    let own_cosigned = chain_of(&cosigned)?;
    let relations = relate(&own_cosigned, &lost.refs(), &[])?;
    let reading = single(&relations)?;
    assert_eq!(reading.relation(), ChainRelation::Diverged);
    assert_eq!(reading.head(), Some(lost.head));
    assert!(!reading.served_outranks_own());
    assert_eq!(reading.candidate(), None);
    let divergence = reading.divergence().ok_or("a diverged reading")?;
    assert_eq!(divergence.shared_prefix_head, f.v41.head);
    assert_eq!(divergence.fork_position, 1);
    let chain = reading
        .served()
        .ok_or("a diverged reading keeps its chain")?;
    assert_eq!(chain.head_digest(), lost.head);
    assert_eq!(
        head_of(chain.prefix(0).as_ref()),
        Some(divergence.shared_prefix_head)
    );
    assert_eq!(*relations.adoption(), EntryAdoption::Keep);
    Ok(())
}

#[test]
fn relation_passes_discarded_through() -> TestResult {
    let mut f = setup()?;
    let base = v50(&mut f)?;
    let own = chain_of(&base)?;
    let units = base.refs();
    let (inception_unit, key_state_unit) = match units.as_slice() {
        [first, second] => (*first, *second),
        other => return Err(format!("expected two units, got {}", other.len()).into()),
    };
    let relations = relate(&own, &[inception_unit, JUNK, key_state_unit], &[])?;
    let reading = single(&relations)?;
    assert_eq!(reading.relation(), ChainRelation::Identical);
    assert_eq!(reading.head(), Some(base.head));
    let discarded = one_discard(&relations)?;
    assert_eq!(discarded.served_index(), 1);
    assert_eq!(discarded.read_for(), None);
    Ok(())
}

#[test]
fn relation_reads_every_served_chain() -> TestResult {
    // One entry serving a fork: one reading per chain, in served order.
    let mut f = setup()?;
    let (base, cosigned) = (v50(&mut f)?, v54(&mut f)?);
    let own = chain_of(&base)?;
    let served = base.with(last_unit(&cosigned)?);
    let relations = relate(&own, &served, &[])?;
    let kinds: Vec<(ChainRelation, Option<[u8; 32]>)> = relations
        .readings()
        .iter()
        .map(|reading| (reading.relation(), reading.head()))
        .collect();
    assert_eq!(
        kinds,
        vec![
            (ChainRelation::Identical, Some(base.head)),
            (ChainRelation::Diverged, Some(cosigned.head)),
        ]
    );
    assert_eq!(relations.discarded(), []);
    Ok(())
}

/// Two chains whose arms each name a chain to adopt: R6 over the set picks
/// one, whatever order the entry served them in.
#[test]
fn relation_adoption_is_order_free() -> TestResult {
    let mut f = setup()?;
    let (key_state, cosigned) = (v50(&mut f)?, v54(&mut f)?);
    // Own F1; served a `KeyState` (rank 3) and a `{CoSigns}` (rank 1), both
    // extending: the `{CoSigns}` wins.
    let own_v41 = chain_of(&f.v41)?;
    for order in [
        [last_unit(&key_state)?, last_unit(&cosigned)?],
        [last_unit(&cosigned)?, last_unit(&key_state)?],
    ] {
        let served: Vec<&[u8]> = f.v41.refs().into_iter().chain(order).collect();
        let relations = relate(&own_v41, &served, &[])?;
        assert_eq!(relations.readings().len(), 2);
        assert!(relations.readings().iter().all(|reading| {
            reading.relation() == ChainRelation::Extending(ExtendingAct::Adopted)
        }));
        assert_eq!(adopted_head(&relations)?, Some(cosigned.head));
    }

    // Own `KeyState`; served an extension of it (rank 3 at the fork after
    // the inception) beside the `{CoSigns}`, a diverged chain that outranks
    // own: the `{CoSigns}` wins.
    let own_key_state = chain_of(&key_state)?;
    let extended = rotate(&mut f.ring, &key_state, "relation-after-v50")?;
    let extension = last_unit(&extended)?;
    for order in [
        [extension, last_unit(&cosigned)?],
        [last_unit(&cosigned)?, extension],
    ] {
        let served: Vec<&[u8]> = key_state.refs().into_iter().chain(order).collect();
        let relations = relate(&own_key_state, &served, &[])?;
        let mut relations_seen: Vec<ChainRelation> = relations
            .readings()
            .iter()
            .map(ServedChainReading::relation)
            .collect();
        relations_seen.sort_by_key(|relation| format!("{relation:?}"));
        assert_eq!(
            relations_seen,
            vec![
                ChainRelation::Diverged,
                ChainRelation::Extending(ExtendingAct::Adopted)
            ]
        );
        assert_eq!(adopted_head(&relations)?, Some(cosigned.head));
    }
    Ok(())
}

/// Two adopting chains that tie under R7: the entry adopts neither and
/// names both tied heads.
#[test]
fn relation_adoption_contested_on_tie() -> TestResult {
    // Own F1; served a `CommitmentRollover` and a `{CoSigns}`, each
    // root-cosigned at the fork after the inception: rank 1 on both sides.
    let mut f = setup()?;
    let rolled = rollover(&f)?;
    let cosigned = v54(&mut f)?;
    let own_v41 = chain_of(&f.v41)?;
    let mut expected = vec![rolled.head, cosigned.head];
    expected.sort_unstable();
    for order in [
        [last_unit(&rolled)?, last_unit(&cosigned)?],
        [last_unit(&cosigned)?, last_unit(&rolled)?],
    ] {
        let served: Vec<&[u8]> = f.v41.refs().into_iter().chain(order).collect();
        let relations = relate(&own_v41, &served, &[])?;
        let EntryAdoption::Contested {
            class,
            tied,
            shared_prefix_head,
            fork_position,
        } = &relations.adoption()
        else {
            return Err(format!("expected a contest, got {:?}", relations.adoption()).into());
        };
        assert_eq!(*class, TieClass::Rank1Terminal);
        let heads: Vec<[u8; 32]> = tied.iter().map(ValidatedChain::head_digest).collect();
        assert_eq!(heads, expected);
        assert_eq!(*shared_prefix_head, f.v41.head);
        assert_eq!(*fork_position, 1);
    }
    Ok(())
}
