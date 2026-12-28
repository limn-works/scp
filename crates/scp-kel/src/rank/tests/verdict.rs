//! R9's early stop and residue, R11's first-contact floor, R12's baseline
//! and R14's six verdicts, through `classify` (`09-security-model.md`
//! §9.7.4.2 R7, R9, R11, R12, R14; `03-identity.md` §3.10.10), over chains
//! that fork from the harness's F1 inception.
//!
//! These tests sit beside the rank and retention tests because they build
//! their chains with the same `Branch` model.

use std::collections::HashSet;
use std::time::{Duration, SystemTime};

use super::super::{
    AdoptedBasis, ForkRank, RetainedSuffix, RetentionBasis, RetentionSet, TieClass,
};
use scp_did::{EntryRole, Identifier, KeyCondition, NodeUrl};

use super::chain_support::{host, identifier_of, key_state_on, rotated, sha256, signed_of};
use super::fixtures::TestResult;
use super::{
    Branch, ChainPairing, Error, Keys, Kind, chain_of, invalid_inception, other_identifier,
    pair_chains,
};
use crate::{
    Classification, ClassifyError, InconclusiveCause, KeyStateSnapshot, ResolutionInput,
    ResolutionVerdict, ResolvedState, SequenceRange, SnapshotEntry, SourceExhaustion, SourceRead,
    classify, replay,
};

/// The resolution instant every test reads.
fn now() -> Result<SystemTime, Error> {
    Ok(SystemTime::UNIX_EPOCH
        .checked_add(Duration::from_hours(500_000))
        .ok_or("a representable instant")?)
}

/// The canonical URL of the test node `name`.
fn url(name: &str) -> Result<NodeUrl, Error> {
    Ok(NodeUrl::new(&format!("wss://{name}.example/scp/v1"))?)
}

/// The accepted node list [`run_for`] passes: nodes `a` to `d`. Every other
/// node name a test uses (`f`, `s`, `u`) is outside it.
fn listed() -> Result<HashSet<NodeUrl>, Error> {
    ["a", "b", "c", "d"].into_iter().map(url).collect()
}

/// One source at node `name` serving every unit of `branches`, each once,
/// in order.
fn source(
    name: &str,
    branches: &[&Branch],
    exhaustion: SourceExhaustion,
) -> Result<SourceRead, Error> {
    let mut units: Vec<Vec<u8>> = Vec::new();
    for unit in branches.iter().flat_map(|branch| &branch.base.units) {
        if !units.contains(unit) {
            units.push(unit.clone());
        }
    }
    Ok(SourceRead {
        url: url(name)?,
        units,
        exhaustion,
    })
}

/// An exhausted source at the listed URL `name`.
fn exhausted(name: &str, branches: &[&Branch]) -> Result<SourceRead, Error> {
    source(name, branches, SourceExhaustion::Exhausted)
}

/// Three exhausted sources at three listed URLs, each serving `branches`:
/// a read that meets R11's floor of `FIRST_CONTACT_FLOOR`.
fn floor_sources(branches: &[&Branch]) -> Result<Vec<SourceRead>, Error> {
    Ok(vec![
        exhausted("a", branches)?,
        exhausted("b", branches)?,
        exhausted("c", branches)?,
    ])
}

/// `classify` of F1's identifier over [`listed`], for a verifier that runs
/// the nodes at `own_nodes`.
fn run_own(
    keys: &Keys,
    held: Option<&RetentionSet>,
    reads: &[SourceRead],
    own_nodes: &HashSet<NodeUrl>,
) -> Result<Classification, Error> {
    Ok(classify(ResolutionInput {
        identifier: keys.identifier(),
        held,
        reads,
        listed: &listed()?,
        own_nodes,
        now: now()?,
    })?)
}

/// `classify` over [`listed`], for a verifier that runs no node.
fn run_for(
    identifier: Identifier,
    held: Option<&RetentionSet>,
    reads: &[SourceRead],
) -> Result<Classification, Error> {
    Ok(classify(ResolutionInput {
        identifier,
        held,
        reads,
        listed: &listed()?,
        own_nodes: &HashSet::new(),
        now: now()?,
    })?)
}

/// `classify` of F1's identifier over [`listed`], for a verifier that runs
/// no node.
fn run(
    keys: &Keys,
    held: Option<&RetentionSet>,
    reads: &[SourceRead],
) -> Result<Classification, Error> {
    run_for(keys.identifier(), held, reads)
}

fn accepted(branch: &Branch) -> RetentionSet {
    RetentionSet::new(RetentionBasis::Accepted(branch.chain.clone()))
}

/// The set persisted and restored against the basis it names.
fn round_trip(set: &RetentionSet) -> Result<RetentionSet, Error> {
    let identifier = set.basis().chain().identifier();
    Ok(RetentionSet::restore(
        &identifier,
        &set.persisted(),
        AdoptedBasis::of(set.basis()),
    )?)
}

fn retention(classification: &Classification) -> Result<&RetentionSet, Error> {
    Ok(classification.retention.as_ref().ok_or("a retention set")?)
}

fn suffix_heads(set: &RetentionSet) -> Vec<[u8; 32]> {
    let mut heads: Vec<[u8; 32]> = set.suffixes().iter().map(RetainedSuffix::head).collect();
    heads.sort_unstable();
    heads
}

fn sorted(mut heads: Vec<[u8; 32]>) -> Vec<[u8; 32]> {
    heads.sort_unstable();
    heads
}

fn key_state(classification: &Classification) -> Result<&ResolvedState, Error> {
    Ok(classification
        .key_state
        .as_ref()
        .ok_or("a resolved key state")?)
}

/// R11: three distinct listed URLs read to exhaustion meet the
/// first-contact floor, and the winner is adopted as the accepted chain.
///
/// Mutant (run, then restored): the floor demands four URLs, so this read
/// is `BelowFloor`.
#[test]
fn first_contact_adopts_over_three_listed_urls() -> TestResult {
    let mut keys = Keys::new()?;
    let o = Branch::of(&mut keys, &[Kind::KeyState], 0)?;
    let result = run(&keys, None, &floor_sources(&[&o])?)?;
    assert_eq!(
        result.verdict,
        ResolutionVerdict::Adopted {
            head: o.head(),
            baseline_decreased: false,
        }
    );
    assert_eq!(key_state(&result)?.head_digest(), o.head());
    let set = retention(&result)?;
    assert_eq!(set.basis(), &RetentionBasis::Accepted(o.chain));
    assert_eq!(set.suffixes(), []);
    assert_eq!(result.residue, 0);
    Ok(())
}

/// The `BelowFloor` verdict with its two counts.
const fn below_floor(exhausted: u32, reached: u32) -> ResolutionVerdict {
    ResolutionVerdict::Inconclusive {
        cause: InconclusiveCause::BelowFloor { exhausted, reached },
    }
}

/// R11's first degree: reaching fewer than `FIRST_CONTACT_FLOOR` listed
/// URLs. Four are listed, two fail, and the two that answered both serve a
/// chain, so the read is below the floor and nothing is stored.
///
/// Mutant (run, then restored): `reached` counts failed sources, so the
/// payload reads four reached.
#[test]
fn below_floor_reaching_fewer_listed_urls() -> TestResult {
    let mut keys = Keys::new()?;
    let o = Branch::of(&mut keys, &[Kind::KeyState], 0)?;
    let reads = vec![
        exhausted("a", &[&o])?,
        exhausted("b", &[&o])?,
        source("c", &[], SourceExhaustion::Failed)?,
        source("d", &[], SourceExhaustion::Failed)?,
    ];
    let result = run(&keys, None, &reads)?;
    assert_eq!(result.verdict, below_floor(2, 2));
    assert!(result.key_state.is_none());
    assert!(result.retention.is_none());
    Ok(())
}

/// R11's second degree: reaching enough listed URLs of which fewer than
/// `FIRST_CONTACT_FLOOR` served a valid chain. Three answer and one serves
/// nothing, so two count.
///
/// Mutant (run, then restored): `below_floor` drops the served-a-chain
/// filter, so the chainless source counts and the chain is adopted.
#[test]
fn below_floor_reaching_enough_urls_of_which_fewer_served() -> TestResult {
    let mut keys = Keys::new()?;
    let o = Branch::of(&mut keys, &[Kind::KeyState], 0)?;
    let reads = vec![
        exhausted("a", &[&o])?,
        exhausted("b", &[&o])?,
        exhausted("c", &[])?,
    ];
    let result = run(&keys, None, &reads)?;
    assert_eq!(result.verdict, below_floor(2, 3));
    assert!(result.key_state.is_none());
    assert!(result.retention.is_none());
    Ok(())
}

/// R11's third degree: a fallback set with fewer than `FIRST_CONTACT_FLOOR`
/// entries. Both listed URLs answer and serve a chain, and the floor still
/// binds.
///
/// Mutant (run, then restored): `FIRST_CONTACT_FLOOR` lowered to 2, so the
/// read is adopted.
#[test]
fn below_floor_with_a_smaller_fallback_set() -> TestResult {
    let mut keys = Keys::new()?;
    let o = Branch::of(&mut keys, &[Kind::KeyState], 0)?;
    let result = run(
        &keys,
        None,
        &[exhausted("a", &[&o])?, exhausted("b", &[&o])?],
    )?;
    assert_eq!(result.verdict, below_floor(2, 2));
    assert!(result.retention.is_none());
    Ok(())
}

/// R11: "A URL outside the list counts toward no floor". Two listed URLs
/// and node `u`, which the accepted list does not name, all serving the
/// chain stay below the floor; three listed URLs beside `u` meet it.
///
/// Mutant (run, then restored): `below_floor` drops the list-membership
/// filter, so `u` counts and the chain is adopted.
#[test]
fn a_url_outside_the_list_counts_toward_no_floor() -> TestResult {
    let mut keys = Keys::new()?;
    let o = Branch::of(&mut keys, &[Kind::KeyState], 0)?;
    let unlisted = source("u", &[&o], SourceExhaustion::Exhausted)?;
    let result = run(
        &keys,
        None,
        &[
            exhausted("a", &[&o])?,
            exhausted("b", &[&o])?,
            unlisted.clone(),
        ],
    )?;
    assert_eq!(result.verdict, below_floor(2, 2));
    let mut met = floor_sources(&[&o])?;
    met.push(unlisted);
    assert!(matches!(
        run(&keys, None, &met)?.verdict,
        ResolutionVerdict::Adopted { .. }
    ));
    Ok(())
}

/// R11 counts distinct canonical URLs (`09-security-model.md` §9.18.2), so
/// one node read under three spellings of its URL is one URL reached, and
/// the reviewers' probe (`wss://a.example/scp/v1`,
/// `WSS://A.example:443/scp/v1/` and `wss://b.example/scp/v1`, all listed)
/// is two.
///
/// Mutant (run, then restored): `below_floor` collects the exhausted URLs
/// into a `Vec`, so each read counts and the chain is adopted. A dedup on
/// the caller's spelling cannot be written: `SourceRead.url` holds only the
/// canonical `NodeUrl`.
#[test]
fn the_floor_counts_one_canonical_url_however_spelled() -> TestResult {
    let mut keys = Keys::new()?;
    let o = Branch::of(&mut keys, &[Kind::KeyState], 0)?;
    let read = |spelling: &str| -> Result<SourceRead, Error> {
        Ok(SourceRead {
            url: NodeUrl::new(spelling)?,
            units: o.base.units.clone(),
            exhaustion: SourceExhaustion::Exhausted,
        })
    };
    let one = [
        read("wss://a.example/scp/v1")?,
        read("WSS://A.EXAMPLE/scp/v1")?,
        read("wss://a.example:443/scp/v1")?,
    ];
    assert_eq!(run(&keys, None, &one)?.verdict, below_floor(1, 1));
    let probe = [
        read("wss://a.example/scp/v1")?,
        read("WSS://A.example:443/scp/v1/")?,
        read("wss://b.example/scp/v1")?,
    ];
    assert_eq!(run(&keys, None, &probe)?.verdict, below_floor(2, 2));
    Ok(())
}

/// R11: "A verifier that runs a node counts its own store toward no floor"
/// (`09-security-model.md` §9.7.4.2), even where the accepted list names
/// that node's URL and the verifier reached it as an ordinary read. Two
/// listed nodes and the verifier's own listed node `c` stay below the floor
/// with two reached; a verifier that runs no node counts all three.
///
/// Mutants (each run, then restored): `below_floor` drops the `own_nodes`
/// filter from the served count, so the read is adopted; it drops it from
/// the reached count, so three are reached.
#[test]
fn an_own_node_counts_toward_no_floor_even_when_listed() -> TestResult {
    let mut keys = Keys::new()?;
    let o = Branch::of(&mut keys, &[Kind::KeyState], 0)?;
    let reads = [
        exhausted("a", &[&o])?,
        exhausted("b", &[&o])?,
        exhausted("c", &[&o])?,
    ];
    let own_nodes = HashSet::from([url("c")?]);
    assert!(listed()?.contains(&url("c")?));
    let result = run_own(&keys, None, &reads, &own_nodes)?;
    assert_eq!(result.verdict, below_floor(2, 2));
    assert!(result.retention.is_none());
    assert_eq!(
        run_own(&keys, None, &reads, &HashSet::new())?.verdict,
        ResolutionVerdict::Adopted {
            head: o.head(),
            baseline_decreased: false,
        }
    );
    Ok(())
}

/// An own node's read counts toward no floor but feeds R6's ranking as any
/// served chain does (`09-security-model.md` §9.7.4.2 R11): the verifier's
/// own listed node `c` serves `o2`, `o` extended by one `KeyState`, which
/// only it holds, and listed nodes `a`, `b` and `d` serve `o`. The floor is
/// met by `a`, `b` and `d`, and `o2` wins.
///
/// Mutant (run, then restored): `classify` drops every read at an own
/// node before it ranks, so `o` is adopted.
#[test]
fn an_own_node_feeds_the_ranking() -> TestResult {
    let mut keys = Keys::new()?;
    let o = Branch::of(&mut keys, &[Kind::KeyState], 0)?;
    let mut o2 = o.clone();
    o2.push(&mut keys, Kind::KeyState, 0)?;
    let reads = [
        exhausted("a", &[&o])?,
        exhausted("b", &[&o])?,
        exhausted("d", &[&o])?,
        exhausted("c", &[&o2])?,
    ];
    let result = run_own(&keys, None, &reads, &HashSet::from([url("c")?]))?;
    assert_eq!(
        result.verdict,
        ResolutionVerdict::Adopted {
            head: o2.head(),
            baseline_decreased: false,
        }
    );
    Ok(())
}

/// R14: an inception that recomputes to the served identifier and fails R3
/// (F1's inception with a repeated root index) is `Invalid` whichever source
/// served it, an unexhausted or failed one included.
///
/// Mutant (run, then restored): `InceptionInvalid` contributes no chain like
/// `NoInception`, so the read is `MissingEvents`.
#[test]
fn an_invalid_inception_from_any_source_is_invalid() -> TestResult {
    let keys = Keys::new()?;
    let forged = invalid_inception(&keys)?;
    let identifier = identifier_of(signed_of(&forged)?);
    let a = url("a")?;
    let serving = |exhaustion| SourceRead {
        url: a.clone(),
        units: vec![forged.clone()],
        exhaustion,
    };
    for exhaustion in [
        SourceExhaustion::Exhausted,
        SourceExhaustion::StoppedAtFetchBound,
        SourceExhaustion::Failed,
    ] {
        let reads = [
            source("b", &[], SourceExhaustion::Exhausted)?,
            serving(exhaustion),
        ];
        let result = run_for(identifier, None, &reads)?;
        assert_eq!(result.verdict, ResolutionVerdict::Invalid, "{exhaustion:?}");
        assert!(result.key_state.is_none());
        assert!(result.retention.is_none());
    }
    Ok(())
}

/// R9: where no exhausted source served a chain, the verdict is
/// `MissingEvents` from the first sequence past what the verifier holds,
/// naming every failed source.
///
/// Mutant (run, then restored): `from` reads the basis head itself, so the
/// held case reports sequence 1.
#[test]
fn no_inception_anywhere_is_missing_events() -> TestResult {
    let mut keys = Keys::new()?;
    let o = Branch::of(&mut keys, &[Kind::KeyState], 0)?;
    let headless = SourceRead {
        url: url("a")?,
        units: o.base.units.iter().skip(1).cloned().collect(),
        exhaustion: SourceExhaustion::Exhausted,
    };
    let reads = vec![headless, source("b", &[], SourceExhaustion::Failed)?];
    let failed = url("b")?;
    let missing = |from| ResolutionVerdict::Inconclusive {
        cause: InconclusiveCause::MissingEvents {
            range: SequenceRange { from, to: None },
            failed_sources: vec![failed.as_str().to_owned()],
        },
    };
    assert_eq!(run(&keys, None, &reads)?.verdict, missing(Some(0)));
    let held = accepted(&o);
    let result = run(&keys, Some(&held), &reads)?;
    assert_eq!(result.verdict, missing(Some(2)));
    assert_eq!(result.retention.as_ref(), Some(&held));
    Ok(())
}

/// R11: at a first contact where every source was read to exhaustion and
/// none served a valid chain (an empty answer, or events with no inception),
/// the read is a degree below the floor, `BelowFloor{exhausted: 0, ..}`,
/// with `reached` counting the listed URLs that answered; a read of no
/// source is `BelowFloor{0, 0}`. One source stopped at the fetch bound
/// keeps the read `MissingEvents`, because that source may hold the chain.
///
/// Mutant (run, then restored): `classify_under` returns `MissingEvents`
/// wherever no exhausted source served a chain and no baseline is held.
#[test]
fn no_chain_from_sources_read_to_end_is_below_floor() -> TestResult {
    let mut keys = Keys::new()?;
    let o = Branch::of(&mut keys, &[Kind::KeyState], 0)?;
    let headless = SourceRead {
        url: url("a")?,
        units: o.base.units.iter().skip(1).cloned().collect(),
        exhaustion: SourceExhaustion::Exhausted,
    };
    let below = |reached| ResolutionVerdict::Inconclusive {
        cause: InconclusiveCause::BelowFloor {
            exhausted: 0,
            reached,
        },
    };
    let mut reads = vec![
        headless,
        source("b", &[], SourceExhaustion::Exhausted)?,
        source("c", &[], SourceExhaustion::Exhausted)?,
    ];
    let result = run(&keys, None, &reads)?;
    assert_eq!(result.verdict, below(3));
    assert!(result.key_state.is_none());
    assert!(result.retention.is_none());
    assert_eq!(run(&keys, None, &[])?.verdict, below(0));
    reads.push(source("d", &[], SourceExhaustion::StoppedAtFetchBound)?);
    assert_eq!(
        run(&keys, None, &reads)?.verdict,
        ResolutionVerdict::Inconclusive {
            cause: InconclusiveCause::MissingEvents {
                range: SequenceRange {
                    from: Some(0),
                    to: None,
                },
                failed_sources: Vec::new(),
            },
        }
    );
    Ok(())
}

/// R12: every served chain a proper prefix of the accepted chain is
/// `Discarded`, which changes no stored state.
///
/// Mutants (each run, then restored): `Discarded` requires nothing of the
/// served chains, and an identical chain counts as stale; under either the
/// equal chain is `Discarded`.
#[test]
fn stale_chain_is_discarded_and_equal_chain_confirmed() -> TestResult {
    let mut keys = Keys::new()?;
    let o = Branch::of(&mut keys, &[Kind::KeyState], 0)?;
    let mut o2 = o.clone();
    o2.push(&mut keys, Kind::KeyState, 0)?;
    let held = accepted(&o2);
    let stale = run(&keys, Some(&held), &[exhausted("a", &[&o])?])?;
    assert_eq!(
        stale.verdict,
        ResolutionVerdict::Discarded {
            accepted_head: o2.head()
        }
    );
    assert!(stale.key_state.is_none());
    assert_eq!(stale.retention.as_ref(), Some(&held));

    let equal = run(&keys, Some(&held), &[exhausted("a", &[&o2])?])?;
    assert_eq!(equal.verdict, ResolutionVerdict::Confirmed);
    assert_eq!(key_state(&equal)?.head_digest(), o2.head());
    assert_eq!(key_state(&equal)?.head_sequence(), 2);
    assert_eq!(equal.retention.as_ref(), Some(&held));
    Ok(())
}

/// `served_above_basis` (`03-identity.md` §3.10.13; R12): an extension of
/// the basis that only an unexhausted source served leaves the verdict
/// `Inconclusive` and sets it; a stale prefix, the basis itself, and no
/// held basis leave it false.
///
/// Mutants (each run, then restored): read only exhausted sources; count a
/// proper prefix of the basis as above it.
#[test]
fn served_above_basis_reports_an_unread_extension() -> TestResult {
    let mut keys = Keys::new()?;
    let o = Branch::of(&mut keys, &[Kind::KeyState], 0)?;
    let mut o2 = o.clone();
    o2.push(&mut keys, Kind::KeyState, 0)?;
    let held = accepted(&o);
    let unread = run(
        &keys,
        Some(&held),
        &[
            exhausted("a", &[&o])?,
            source("b", &[&o2], SourceExhaustion::StoppedAtFetchBound)?,
        ],
    )?;
    assert!(
        matches!(unread.verdict, ResolutionVerdict::Inconclusive { .. }),
        "{:?}",
        unread.verdict
    );
    assert!(unread.served_above_basis);

    let longer = accepted(&o2);
    let stale = run(&keys, Some(&longer), &[exhausted("a", &[&o])?])?;
    assert!(matches!(stale.verdict, ResolutionVerdict::Discarded { .. }));
    assert!(!stale.served_above_basis);
    let equal = run(&keys, Some(&held), &[exhausted("a", &[&o])?])?;
    assert!(!equal.served_above_basis);
    let first = run(&keys, None, &floor_sources(&[&o2])?)?;
    assert!(!first.served_above_basis);
    Ok(())
}

/// R12: with an accepted baseline, one source suffices; an extension is
/// adopted with `baseline_decreased` false, and a divergent winner at a lower
/// sequence is adopted with it true, the replaced chain retained.
///
/// Mutant (run, then restored): `baseline_decreased` compares with `<=`, so
/// the divergent winner at an equal sequence reports a decrease.
#[test]
fn adopted_reports_a_decreased_baseline() -> TestResult {
    let mut keys = Keys::new()?;
    let o = Branch::of(&mut keys, &[Kind::KeyState], 0)?;
    let mut o2 = o.clone();
    o2.push(&mut keys, Kind::KeyState, 0)?;
    let extended = run(&keys, Some(&accepted(&o)), &[exhausted("a", &[&o2])?])?;
    assert_eq!(
        extended.verdict,
        ResolutionVerdict::Adopted {
            head: o2.head(),
            baseline_decreased: false,
        }
    );
    assert_eq!(retention(&extended)?.basis().chain(), &o2.chain);

    let b = Branch::of(&mut keys, &[Kind::Reveal], 2)?;
    let diverged = run(&keys, Some(&accepted(&o2)), &[exhausted("a", &[&b])?])?;
    assert_eq!(
        diverged.verdict,
        ResolutionVerdict::Adopted {
            head: b.head(),
            baseline_decreased: true,
        }
    );
    let set = retention(&diverged)?;
    assert_eq!(set.basis(), &RetentionBasis::Accepted(b.chain.clone()));
    assert_eq!(suffix_heads(set), vec![o2.head()]);
    assert_eq!(key_state(&diverged)?.head_digest(), b.head());

    // A divergent winner at the replaced head's sequence is no decrease.
    let level = run(&keys, Some(&accepted(&o)), &[exhausted("a", &[&b])?])?;
    assert_eq!(
        level.verdict,
        ResolutionVerdict::Adopted {
            head: b.head(),
            baseline_decreased: false,
        }
    );
    Ok(())
}

/// AC7, the verdict half: over the accepted inception, a root-signed
/// rollover (rank 1) is adopted over a `{Lost}` recovery (rank 2) whichever
/// a source serves first, and the recovery is retained as a rank-2 suffix.
///
/// Mutant (run, then restored): the classifier takes the first exhausted
/// chain as the winner, so one order adopts the `{Lost}` recovery.
#[test]
fn vector_54_beats_vector_55_in_either_order_through_classify() -> TestResult {
    let mut keys = Keys::new()?;
    let v41 = Branch::inception(&keys)?;
    let v54 = Branch::of(&mut keys, &[Kind::Reveal], 1)?;
    let v55 = Branch::of(&mut keys, &[Kind::Lost], 2)?;
    let (v54_digest, v55_digest) = (v54.head(), v55.head());
    for (first, second) in [(&v54, &v55), (&v55, &v54)] {
        let mut units = first.base.units.clone();
        units.extend(second.base.units.iter().skip(1).cloned());
        let read = SourceRead {
            url: url("a")?,
            units,
            exhaustion: SourceExhaustion::Exhausted,
        };
        let result = run(&keys, Some(&accepted(&v41)), &[read])?;
        assert_eq!(
            result.verdict,
            ResolutionVerdict::Adopted {
                head: v54_digest,
                baseline_decreased: false,
            }
        );
        let set = retention(&result)?;
        assert_eq!(set.basis().chain(), &v54.chain);
        let retained = set
            .suffixes()
            .first()
            .ok_or("the `{Lost}` recovery retained")?;
        assert_eq!(
            (retained.head(), retained.rank(), set.suffixes().len()),
            (v55_digest, ForkRank::Rank2, 1)
        );
    }
    Ok(())
}

/// `03-identity.md` §3.10.10: a `ResolvedState` reads what replaying the
/// adopted chain derived, here the inception and one `KeyState`.
///
/// Mutant (run, then restored): `ResolvedState::of` reads the head digest
/// of the chain's prefix one event short.
#[test]
fn resolved_state_accessors_on_vector_41_50() -> TestResult {
    let mut keys = Keys::new()?;
    let v50 = Branch::of(&mut keys, &[Kind::KeyState], 0)?;
    let chain = chain_of(&v50.base)?;
    let read = |url: NodeUrl| SourceRead {
        url,
        units: v50.base.units.clone(),
        exhaustion: SourceExhaustion::Exhausted,
    };
    let result = run(
        &keys,
        None,
        &[read(url("a")?), read(url("b")?), read(url("c")?)],
    )?;
    let state = key_state(&result)?;
    let replayed = replay(&chain);
    assert_eq!(state.identifier(), &keys.identifier());
    assert_eq!(state.head_digest(), v50.head());
    assert_eq!(state.head_sequence(), 1);
    assert_eq!(state.key_state(), replayed.key_state());
    assert_eq!(state.standing_commitment(), replayed.standing_commitment());
    Ok(())
}

/// `03-identity.md` §3.10.10 and `09-security-model.md` §9.7.1's
/// log-anchored row: after a `KeyState` on the inception rotates `#active`,
/// `key_state_at` at the inception's digest reads the earlier `#active`, at
/// the head's digest the later one, and refuses a digest that names no
/// event of the adopted chain.
///
/// Mutant (run, then restored): `key_state_at` returning the head's state.
#[test]
fn resolved_state_reads_the_earlier_active_after_a_rotation() -> TestResult {
    let mut keys = Keys::new()?;
    let base = keys.fixture.base.clone();
    let earlier = keys.fixture.active;
    let later = keys.composite("rotated-active")?;
    let preimage = key_state_on(keys.ring(), &base, rotated(&base.snapshot, later))?;
    let unit = keys.sign(&base, &preimage)?;
    let head = super::chain_support::digest_of(signed_of(&unit)?);
    let mut units = base.units.clone();
    units.push(unit);
    let read = |url: NodeUrl| SourceRead {
        url,
        units: units.clone(),
        exhaustion: SourceExhaustion::Exhausted,
    };
    let result = run(
        &keys,
        None,
        &[read(url("a")?), read(url("b")?), read(url("c")?)],
    )?;
    let state = key_state(&result)?;
    assert_eq!(state.head_digest(), head);
    let current_active = |keys: &[scp_did::KeyEntry]| -> Vec<[u8; 32]> {
        keys.iter()
            .filter(|e| e.role == EntryRole::Active && e.condition == KeyCondition::Current)
            .map(|e| e.key_id)
            .collect()
    };
    assert_eq!(
        current_active(&state.key_state_at(&base.head)?.keys),
        vec![earlier]
    );
    assert_eq!(
        current_active(&state.key_state_at(&head)?.keys),
        vec![later]
    );
    assert_eq!(current_active(&state.key_state().keys), vec![later]);
    assert_eq!(
        state.key_state_at(&[0x22; 32]),
        Err(crate::NotOnChain { digest: [0x22; 32] })
    );
    Ok(())
}

/// §9.18.7 and A10: a resolved state is fresh from its resolution instant
/// for fewer than 300 seconds, and never at an instant before it.
///
/// Mutants (each run, then restored): `map_or(true, …)`, which keeps a state
/// read before its resolution fresh; `d <= STALENESS`, which keeps it fresh
/// at 300 seconds.
#[test]
fn is_fresh_bounds() -> TestResult {
    let mut keys = Keys::new()?;
    let o = Branch::of(&mut keys, &[Kind::KeyState], 0)?;
    let result = run(&keys, None, &floor_sources(&[&o])?)?;
    let state = key_state(&result)?;
    let at = |offset: i64| -> Result<SystemTime, Error> {
        let delta = Duration::from_secs(offset.unsigned_abs());
        Ok(if offset < 0 {
            now()?.checked_sub(delta)
        } else {
            now()?.checked_add(delta)
        }
        .ok_or("a representable instant")?)
    };
    assert!(!state.is_fresh(at(-1)?));
    assert!(state.is_fresh(at(0)?));
    assert!(state.is_fresh(at(299)?));
    assert!(!state.is_fresh(at(300)?));
    Ok(())
}

/// §3.10.4's cached return: over an accepted chain it is `Confirmed` with
/// the state the chain replays to, fresh from the cached instant and not
/// from any later one; a contested prefix and an accepted chain beside a
/// recorded tie return nothing.
///
/// Mutants (each run, then restored): `ResolvedState::of(chain, now)` in
/// place of the cached instant; dropping the `tie_prefix` guard.
#[test]
fn cached_return_keeps_the_cached_instant_and_refuses_a_contest() -> TestResult {
    let mut keys = Keys::new()?;
    let a = Branch::of(&mut keys, &[Kind::KeyState], 0)?;
    let cached_at = now()?;
    let cached = crate::classify_cached(&accepted(&a), cached_at).ok_or("a cached return")?;
    assert_eq!(cached.verdict, ResolutionVerdict::Confirmed);
    assert_eq!(cached.retention.as_ref(), Some(&accepted(&a)));
    let state = key_state(&cached)?;
    assert_eq!(state.head_digest(), a.head());
    assert!(state.is_fresh(cached_at));
    let later = cached_at
        .checked_add(Duration::from_secs(300))
        .ok_or("a representable instant")?;
    assert!(!state.is_fresh(later));

    let t1 = Branch::of(&mut keys, &[Kind::KeyState], 1)?;
    let t2 = Branch::of(&mut keys, &[Kind::KeyState], 2)?;
    let contest = run(&keys, None, &floor_sources(&[&t1, &t2])?)?;
    assert!(crate::classify_cached(retention(&contest)?, cached_at).is_none());

    let base = Branch::of(&mut keys, &[Kind::KeyState], 0)?;
    let mut r1 = base.clone();
    r1.push(&mut keys, Kind::Reveal, 1)?;
    let mut r2 = base.clone();
    r2.push(&mut keys, Kind::CoSigns, 2)?;
    let baselined = run(
        &keys,
        Some(&accepted(&base)),
        &[exhausted("a", &[&r1, &r2])?],
    )?;
    let set = retention(&baselined)?;
    assert!(set.tie_prefix().is_some());
    assert!(crate::classify_cached(set, cached_at).is_none());
    Ok(())
}

/// R9: a verdict rests on exhausted sources; a complete chain read from a
/// source stopped at the fetch bound is `MissingEvents` with no range,
/// because the verifier holds every sequence of the chain it assembled.
///
/// Mutant (run, then restored): `exhausted` keeps every source's chains, so
/// the stopped read is adopted.
#[test]
fn unexhausted_complete_chain_is_inconclusive() -> TestResult {
    let mut keys = Keys::new()?;
    let o = Branch::of(&mut keys, &[Kind::KeyState], 0)?;
    let stopped = |name: &str| source(name, &[&o], SourceExhaustion::StoppedAtFetchBound);
    let result = run(&keys, None, &[stopped("a")?, stopped("b")?, stopped("c")?])?;
    assert_eq!(
        result.verdict,
        ResolutionVerdict::Inconclusive {
            cause: InconclusiveCause::MissingEvents {
                range: SequenceRange {
                    from: None,
                    to: None
                },
                failed_sources: Vec::new(),
            },
        }
    );
    assert!(result.retention.is_none());
    Ok(())
}

/// R9's early stop at a first contact: R11's floor binds first, so a stopped
/// source alone, or beside one exhausted source, reaches no verdict past the
/// floor; with three listed exhausted sources serving the shared prefix, the
/// two rank-1 suffixes the stopped source served are
/// `Contested{Rank1Terminal}`, retained against that prefix.
///
/// Mutants (each run, then restored): `early_stop` returns `None`, so the
/// read is `MissingEvents`; the floor runs only past the early stop, so the
/// one-exhausted-source read is `Contested`.
#[test]
fn unexhausted_two_rank_one_suffixes_contest() -> TestResult {
    let mut keys = Keys::new()?;
    let v41 = Branch::inception(&keys)?;
    let a = Branch::of(&mut keys, &[Kind::Reveal], 1)?;
    let b = Branch::of(&mut keys, &[Kind::CoSigns], 2)?;
    let stopped = source("d", &[&a, &b], SourceExhaustion::StoppedAtFetchBound)?;
    let alone = run(&keys, None, std::slice::from_ref(&stopped))?;
    assert!(matches!(
        alone.verdict,
        ResolutionVerdict::Inconclusive {
            cause: InconclusiveCause::MissingEvents { .. }
        }
    ));
    let one = run(&keys, None, &[exhausted("a", &[&v41])?, stopped.clone()])?;
    assert_eq!(one.verdict, below_floor(1, 2));
    assert!(one.retention.is_none());
    let mut reads = floor_sources(&[&v41])?;
    reads.push(stopped);
    let result = run(&keys, None, &reads)?;
    assert_eq!(
        result.verdict,
        ResolutionVerdict::Contested {
            tie: TieClass::Rank1Terminal,
            heads: sorted(vec![a.head(), b.head()]),
            shared_prefix_head: keys.inception_head(),
            fork_position: 1,
            residue: 0,
        }
    );
    let set = retention(&result)?;
    assert_eq!(set.basis(), &RetentionBasis::ContestedPrefix(v41.chain));
    assert_eq!(suffix_heads(set), sorted(vec![a.head(), b.head()]));
    Ok(())
}

/// R9's early stop requires every reveal on the tied pair's shared prefix to
/// carry a root signature: past a `{Lost}` recovery the stopped read is
/// `MissingEvents`, whether the verifier held the the inception baseline, a
/// rank-3 baseline the tied chains beat, or a root-signed rollover that
/// beats them.
///
/// Mutant (run, then restored): `reveals_root_cosigned_through` returns
/// true, so the read is `Contested`.
#[test]
fn early_stop_refused_past_lost_prefix() -> TestResult {
    let mut keys = Keys::new()?;
    let lost = Branch::of(&mut keys, &[Kind::Lost], 0)?;
    let mut a = lost.clone();
    a.push(&mut keys, Kind::Reveal, 1)?;
    let mut b = lost;
    b.push(&mut keys, Kind::Reveal, 2)?;
    let o = Branch::of(&mut keys, &[Kind::KeyState], 3)?;
    let rollover = Branch::of(&mut keys, &[Kind::Reveal], 4)?;
    let read = source("a", &[&a, &b], SourceExhaustion::StoppedAtFetchBound)?;
    let missing = ResolutionVerdict::Inconclusive {
        cause: InconclusiveCause::MissingEvents {
            range: SequenceRange {
                from: None,
                to: None,
            },
            failed_sources: Vec::new(),
        },
    };
    for baseline in [Branch::inception(&keys)?, o, rollover] {
        let held = accepted(&baseline);
        let result = run(&keys, Some(&held), std::slice::from_ref(&read))?;
        assert_eq!(result.verdict, missing);
        assert_eq!(result.retention.as_ref(), Some(&held));
    }
    Ok(())
}

/// R9's early stop ranks every chain the verifier holds: a stopped source
/// serving one rank-1 suffix ties a rank-1 suffix the set already retains.
///
/// Mutant (run, then restored): the ranking input leaves out the held
/// chains, so the served suffix wins alone and the read is `MissingEvents`.
#[test]
fn early_stop_reads_retained() -> TestResult {
    let mut keys = Keys::new()?;
    let v41 = Branch::inception(&keys)?;
    let a = Branch::of(&mut keys, &[Kind::Reveal], 1)?;
    let b = Branch::of(&mut keys, &[Kind::Reveal], 2)?;
    let mut held = RetentionSet::new(RetentionBasis::ContestedPrefix(v41.chain.clone()));
    let _ = held.admit(a.chain.clone())?;
    let mut reads = floor_sources(&[&v41])?;
    reads.push(source("s", &[&b], SourceExhaustion::StoppedAtFetchBound)?);
    let result = run(&keys, Some(&held), &reads)?;
    assert_eq!(
        result.verdict,
        ResolutionVerdict::Contested {
            tie: TieClass::Rank1Terminal,
            heads: sorted(vec![a.head(), b.head()]),
            shared_prefix_head: keys.inception_head(),
            fork_position: 1,
            residue: 0,
        }
    );
    assert_eq!(
        suffix_heads(retention(&result)?),
        sorted(vec![a.head(), b.head()])
    );
    Ok(())
}

/// R12: the candidate is ranked before R9 retains anything, so a winner R9
/// would refuse as a suffix is still adopted. The accepted chain runs one
/// event past a `{Lost}` recovery, and eight rank-1 rollovers forking after
/// that recovery fill the count bound, so a `{CoSigns}` recovery at the
/// inception has no room as a suffix; it beats every held chain and is adopted.
///
/// Mutants (each run, then restored): the winner is ranked over the held
/// chains alone, where the eight rollovers beat the accepted chain and tie;
/// the residue counts the head the move evicted.
#[test]
fn refused_winner_still_adopted() -> TestResult {
    let mut keys = Keys::new()?;
    let lost = Branch::of(&mut keys, &[Kind::Lost], 0)?;
    let mut basis = lost.clone();
    basis.push(&mut keys, Kind::KeyState, 0)?;
    let mut held = accepted(&basis);
    for owner in 1..=8 {
        let mut attacker = lost.clone();
        attacker.push(&mut keys, Kind::Reveal, owner)?;
        let _ = held.admit(attacker.chain.clone())?;
    }
    assert_eq!(held.suffixes().len(), 8);
    assert!(
        held.suffixes()
            .iter()
            .all(|suffix| suffix.rank() == ForkRank::Rank1)
    );
    let o = Branch::of(&mut keys, &[Kind::CoSigns], 9)?;
    assert!(matches!(
        held.clone().admit(o.chain.clone())?,
        crate::Admission::Refused { .. }
    ));
    let result = run(&keys, Some(&held), &[exhausted("a", &[&o])?])?;
    assert_eq!(
        result.verdict,
        ResolutionVerdict::Adopted {
            head: o.head(),
            baseline_decreased: true,
        }
    );
    let set = retention(&result)?;
    assert_eq!(set.basis(), &RetentionBasis::Accepted(o.chain.clone()));
    // The replaced chain and the eight rollovers now fork at the inception at
    // rank 2: nine held chains for eight places, so the move evicts one,
    // which R9's residue does not count: it was retained before.
    assert_eq!(set.suffixes().len(), 8);
    assert_eq!(result.residue, 0);
    // The set is the move's alone: the evicted chain is not re-admitted at
    // a new moment to evict another held chain in its place.
    let mut moved = held.clone();
    let _ = moved.rerank(RetentionBasis::Accepted(o.chain))?;
    assert_eq!(*set, moved);
    Ok(())
}

/// R7 at a first contact: two rank-3 suffixes tie as `Rank3Pending`, the set
/// is built against their shared prefix with both retained, and after a
/// persist and restore the same read classifies to the same verdict.
///
/// Mutant (run, then restored): `contested` admits no tied chain, so the set
/// retains nothing.
#[test]
fn first_contact_contest_retains_against_tie_prefix() -> TestResult {
    let mut keys = Keys::new()?;
    let a = Branch::of(&mut keys, &[Kind::KeyState], 1)?;
    let b = Branch::of(&mut keys, &[Kind::KeyState], 2)?;
    let reads = floor_sources(&[&a, &b])?;
    let first = run(&keys, None, &reads)?;
    let expected = ResolutionVerdict::Contested {
        tie: TieClass::Rank3Pending,
        heads: sorted(vec![a.head(), b.head()]),
        shared_prefix_head: keys.inception_head(),
        fork_position: 1,
        residue: 0,
    };
    assert_eq!(first.verdict, expected);
    assert!(first.key_state.is_none());
    let set = retention(&first)?;
    assert_eq!(
        set.basis(),
        &RetentionBasis::ContestedPrefix(Branch::inception(&keys)?.chain)
    );
    assert_eq!(suffix_heads(set), sorted(vec![a.head(), b.head()]));

    let restored = round_trip(set)?;
    assert_eq!(&restored, set);
    let again = run(&keys, Some(&restored), &reads)?;
    assert_eq!(again.verdict, expected);
    assert_eq!(suffix_heads(retention(&again)?), suffix_heads(set));
    Ok(())
}

/// R12 after a restart: a contested set restored from what it persisted
/// adopts a suffix that beats every chain it holds, and retains the tied
/// chains as losers.
///
/// Mutant (run, then restored): `classify` reads a held contested set as no
/// set, so the adopted set retains neither tied chain.
#[test]
fn restored_contest_adopts_a_suffix_beating_all() -> TestResult {
    let mut keys = Keys::new()?;
    let a = Branch::of(&mut keys, &[Kind::KeyState], 1)?;
    let b = Branch::of(&mut keys, &[Kind::KeyState], 2)?;
    let contest = run(&keys, None, &floor_sources(&[&a, &b])?)?;
    let restored = round_trip(retention(&contest)?)?;
    let c = Branch::of(&mut keys, &[Kind::Reveal], 3)?;
    let result = run(&keys, Some(&restored), &floor_sources(&[&c])?)?;
    assert_eq!(
        result.verdict,
        ResolutionVerdict::Adopted {
            head: c.head(),
            baseline_decreased: false,
        }
    );
    let set = retention(&result)?;
    assert_eq!(set.basis(), &RetentionBasis::Accepted(c.chain));
    assert_eq!(suffix_heads(set), sorted(vec![a.head(), b.head()]));
    assert_eq!(round_trip(set)?, *set);
    Ok(())
}

/// R9 where the verifier holds an accepted chain A and two rank-1 chains
/// extending A tie: the verdict is `Contested`, A stays the accepted basis
/// ("A verifier never evicts the accepted chain") with the shared prefix,
/// A itself, recorded beside it, and both tied chains are retained as
/// suffixes past A's head at the tie's rank; the set survives a persist and
/// a restore against A.
///
/// Mutant (run, then restored): `after_contest` moves an accepted basis to
/// the shared prefix, so the basis is a contested prefix.
#[test]
fn baselined_contest_on_ties_extending_the_accepted_chain() -> TestResult {
    let mut keys = Keys::new()?;
    let a = Branch::of(&mut keys, &[Kind::KeyState], 0)?;
    let mut t1 = a.clone();
    t1.push(&mut keys, Kind::Reveal, 1)?;
    let mut t2 = a.clone();
    t2.push(&mut keys, Kind::CoSigns, 2)?;
    let result = run(&keys, Some(&accepted(&a)), &[exhausted("a", &[&t1, &t2])?])?;
    assert_eq!(
        result.verdict,
        ResolutionVerdict::Contested {
            tie: TieClass::Rank1Terminal,
            heads: sorted(vec![t1.head(), t2.head()]),
            shared_prefix_head: a.head(),
            fork_position: 2,
            residue: 0,
        }
    );
    assert!(result.key_state.is_none());
    let set = retention(&result)?;
    assert_eq!(set.basis(), &RetentionBasis::Accepted(a.chain.clone()));
    assert_eq!(set.tie_prefix(), Some(&a.chain));
    assert_eq!(suffix_heads(set), sorted(vec![t1.head(), t2.head()]));
    assert!(
        set.suffixes()
            .iter()
            .all(|suffix| (suffix.rank(), suffix.fork_position()) == (ForkRank::Rank1, 2))
    );
    assert_eq!(round_trip(set)?, *set);
    Ok(())
}

/// R9 where both tied rank-1 chains beat the accepted chain A at the inception:
/// the verdict is `Contested`, A stays the accepted basis with the inception
/// recorded as the tie prefix, both tied chains are retained against A, and
/// `restore` against A accepts the set: a tie displaces no accepted chain,
/// only a suffix winning outright does.
///
/// Mutants (each run, then restored): `after_contest` records no tie
/// prefix; `restore` refuses an accepted basis a held-first tie displaces.
#[test]
fn baselined_contest_on_ties_beating_the_accepted_chain() -> TestResult {
    let mut keys = Keys::new()?;
    let a = Branch::of(&mut keys, &[Kind::KeyState], 0)?;
    let t1 = Branch::of(&mut keys, &[Kind::Reveal], 1)?;
    let t2 = Branch::of(&mut keys, &[Kind::Reveal], 2)?;
    let result = run(&keys, Some(&accepted(&a)), &[exhausted("a", &[&t1, &t2])?])?;
    assert_eq!(
        result.verdict,
        ResolutionVerdict::Contested {
            tie: TieClass::Rank1Terminal,
            heads: sorted(vec![t1.head(), t2.head()]),
            shared_prefix_head: keys.inception_head(),
            fork_position: 1,
            residue: 0,
        }
    );
    let set = retention(&result)?;
    assert_eq!(set.basis(), &RetentionBasis::Accepted(a.chain.clone()));
    assert_eq!(set.tie_prefix(), Some(&Branch::inception(&keys)?.chain));
    assert_eq!(suffix_heads(set), sorted(vec![t1.head(), t2.head()]));
    assert!(
        set.suffixes()
            .iter()
            .all(|suffix| (suffix.rank(), suffix.fork_position()) == (ForkRank::Rank1, 1))
    );
    let identifier = a.chain.identifier();
    assert_eq!(
        RetentionSet::restore(
            &identifier,
            &set.persisted(),
            AdoptedBasis::Accepted { head: a.head() }
        )?,
        *set
    );
    Ok(())
}

/// R9's downgrade guard: after a contest over the verifier's accepted chain
/// A, eight `RootRecovery{Lost}` forks below the tie prefix, served one per
/// resolution, never evict A and never make the prefix's state a served key
/// state; every read stays `Contested` over the same tie, the forks only
/// filling the room the tied chains leave.
///
/// Mutant (run, then restored): `after_contest` moves an accepted basis to
/// the shared prefix, so the basis is a contested prefix.
#[test]
fn baselined_contest_survives_lost_forks_below_the_prefix() -> TestResult {
    let mut keys = Keys::new()?;
    let p = Branch::of(&mut keys, &[Kind::Reveal], 0)?;
    let mut a = p.clone();
    a.push(&mut keys, Kind::KeyState, 0)?;
    let mut t1 = p.clone();
    t1.push(&mut keys, Kind::Reveal, 1)?;
    let mut t2 = p.clone();
    t2.push(&mut keys, Kind::Reveal, 2)?;
    let tie = ResolutionVerdict::Contested {
        tie: TieClass::Rank1Terminal,
        heads: sorted(vec![t1.head(), t2.head()]),
        shared_prefix_head: p.head(),
        fork_position: 2,
        residue: 0,
    };
    let first = run(&keys, Some(&accepted(&a)), &[exhausted("a", &[&t1, &t2])?])?;
    assert_eq!(first.verdict, tie);
    let mut set = retention(&first)?.clone();
    for owner in 3..=10 {
        let fork = Branch::of(&mut keys, &[Kind::Lost], owner)?;
        let result = run(&keys, Some(&set), &[exhausted("a", &[&fork])?])?;
        assert!(
            matches!(&result.verdict, ResolutionVerdict::Contested { heads, shared_prefix_head, .. }
                if *heads == sorted(vec![t1.head(), t2.head()]) && *shared_prefix_head == p.head())
        );
        assert!(result.key_state.is_none());
        set = retention(&result)?.clone();
        assert_eq!(set.basis(), &RetentionBasis::Accepted(a.chain.clone()));
        assert_eq!(set.tie_prefix(), Some(&p.chain));
        assert_eq!(round_trip(&set)?, set);
    }
    assert_eq!(set.suffixes().len(), 8);
    Ok(())
}

/// R9's fetch bound and R12: a verdict rests on chains the verifier read to
/// the end. A thief T served by two exhausted sources and a controller K
/// that beats T served only by a source stopped at the fetch bound is
/// `MissingEvents`, never `Adopted{T}`, and the same holds where a rank-2
/// tie's other head sits only on the stopped source.
///
/// Mutants (each run, then restored): the ranking input reads the exhausted
/// sources alone, so T is adopted; a winner on no read-through chain is
/// adopted; a tied head on no read-through chain is contested.
#[test]
fn winner_only_on_a_stopped_source_is_missing_events() -> TestResult {
    let mut keys = Keys::new()?;
    let thief = Branch::of(&mut keys, &[Kind::Lost], 1)?;
    let controller = Branch::of(&mut keys, &[Kind::CoSigns], 2)?;
    let rival = Branch::of(&mut keys, &[Kind::Lost], 3)?;
    let missing = ResolutionVerdict::Inconclusive {
        cause: InconclusiveCause::MissingEvents {
            range: SequenceRange {
                from: None,
                to: None,
            },
            failed_sources: Vec::new(),
        },
    };
    for other in [&controller, &rival] {
        let mut reads = floor_sources(&[&thief])?;
        reads.push(source(
            "padded",
            &[other],
            SourceExhaustion::StoppedAtFetchBound,
        )?);
        let result = run(&keys, None, &reads)?;
        assert_eq!(result.verdict, missing);
        assert!(result.retention.is_none());
    }
    Ok(())
}

/// R11: a source stopped at the fetch bound counts toward the floor at no
/// degree, though it answered.
///
/// Mutant (run, then restored): the floor counts a stopped source.
#[test]
fn floor_counts_only_exhausted_sources() -> TestResult {
    let mut keys = Keys::new()?;
    let o = Branch::of(&mut keys, &[Kind::KeyState], 0)?;
    let stopped = run(
        &keys,
        None,
        &[
            exhausted("a", &[&o])?,
            exhausted("c", &[&o])?,
            source("b", &[&o], SourceExhaustion::StoppedAtFetchBound)?,
        ],
    )?;
    assert_eq!(stopped.verdict, below_floor(2, 3));
    Ok(())
}

/// R9's early stop needs a source stopped at the fetch bound: a source that
/// failed after serving two rank-1 suffixes leaves the baselined verifier
/// with no read-through chain, which is `MissingEvents`.
///
/// Mutant (run, then restored): `early_stop` drops the stopped-source
/// guard, so the failed read is `Contested`.
#[test]
fn early_stop_needs_a_stopped_source() -> TestResult {
    let mut keys = Keys::new()?;
    let a = Branch::of(&mut keys, &[Kind::Reveal], 1)?;
    let b = Branch::of(&mut keys, &[Kind::Reveal], 2)?;
    let held = accepted(&Branch::inception(&keys)?);
    let read = source("f", &[&a, &b], SourceExhaustion::Failed)?;
    let result = run(&keys, Some(&held), &[read])?;
    assert_eq!(
        result.verdict,
        ResolutionVerdict::Inconclusive {
            cause: InconclusiveCause::MissingEvents {
                range: SequenceRange {
                    from: None,
                    to: None,
                },
                failed_sources: vec![url("f")?.as_str().to_owned()],
            },
        }
    );
    assert_eq!(result.retention.as_ref(), Some(&held));
    Ok(())
}

/// R9: a contested prefix is no accepted baseline, so R11's floor binds a
/// verifier holding one: a single listed URL serving a chain that beats
/// every held chain is `BelowFloor`, not `Adopted`.
///
/// Mutant (run, then restored): a contested-prefix basis reads as the
/// baseline, so the floor is skipped and the chain is adopted.
#[test]
fn contested_prefix_is_no_baseline() -> TestResult {
    let mut keys = Keys::new()?;
    let a = Branch::of(&mut keys, &[Kind::KeyState], 1)?;
    let b = Branch::of(&mut keys, &[Kind::KeyState], 2)?;
    let contest = run(&keys, None, &floor_sources(&[&a, &b])?)?;
    let held = retention(&contest)?;
    let c = Branch::of(&mut keys, &[Kind::Reveal], 3)?;
    let result = run(&keys, Some(held), &[exhausted("a", &[&c])?])?;
    assert_eq!(result.verdict, below_floor(1, 1));
    assert_eq!(result.retention.as_ref(), Some(held));
    Ok(())
}

/// A held set of another identifier than the one resolved is refused with
/// a typed error before any source is read.
///
/// Mutant (run, then restored): the identifier check is skipped.
#[test]
fn held_set_of_another_identifier_is_refused() -> TestResult {
    let mut keys = Keys::new()?;
    let other = other_identifier()?;
    let held = RetentionSet::new(RetentionBasis::Accepted(other.clone()));
    let o = Branch::of(&mut keys, &[Kind::KeyState], 0)?;
    let reads = floor_sources(&[&o])?;
    let resolved = keys.identifier();
    let result = classify(ResolutionInput {
        identifier: resolved,
        held: Some(&held),
        reads: &reads,
        listed: &listed()?,
        own_nodes: &HashSet::new(),
        now: now()?,
    });
    assert_eq!(
        result.err(),
        Some(ClassifyError::HeldOfAnotherIdentifier {
            resolved,
            held: other.identifier(),
        })
    );
    Ok(())
}

/// R9's residue on a `Contested` verdict: nine rank-1 heads tie at a first
/// contact, eight fill the count bound, and the ninth is refused; the
/// verdict's residue and the classification's both report it.
///
/// Mutants (each run, then restored): `Contested.residue` reports zero;
/// `Classification.residue` reports zero.
#[test]
fn contested_residue_reports_refused_heads() -> TestResult {
    let mut keys = Keys::new()?;
    let mut branches = Vec::new();
    for owner in 1..=9 {
        branches.push(Branch::of(&mut keys, &[Kind::Reveal], owner)?);
    }
    let refs: Vec<&Branch> = branches.iter().collect();
    let result = run(&keys, None, &floor_sources(&refs)?)?;
    let ResolutionVerdict::Contested { residue, heads, .. } = &result.verdict else {
        return Err("a contested verdict".into());
    };
    assert_eq!(heads.len(), 9);
    assert_eq!((*residue, result.residue), (1, 1));
    assert_eq!(retention(&result)?.suffixes().len(), 8);
    Ok(())
}

/// R12's `Discarded` needs every exhausted chain to be a proper prefix of
/// the accepted chain: one source serving the accepted chain itself and a
/// later one serving its prefix is `Confirmed`.
///
/// Mutant (run, then restored): the staleness fold keeps only the last
/// chain's answer, so the read is `Discarded`.
#[test]
fn one_current_source_beside_a_stale_one_confirms() -> TestResult {
    let mut keys = Keys::new()?;
    let v41 = Branch::inception(&keys)?;
    let o = Branch::of(&mut keys, &[Kind::KeyState, Kind::KeyState], 0)?;
    let reads = vec![exhausted("a", &[&o])?, exhausted("b", &[&v41])?];
    let result = run(&keys, Some(&accepted(&o)), &reads)?;
    assert_eq!(result.verdict, ResolutionVerdict::Confirmed);
    Ok(())
}

/// Worked example 1 (R6, "Root compromised, P copied"): the controller's
/// chain is a root-signed rollover then a `{Lost}` recovery; the thief forks
/// at the inception with a `{CoSigns}` recovery under the inception's root. Both
/// suffixes rank 1, so a first contact is `Contested{Rank1Terminal}`.
///
/// Mutant (run, then restored): `rank_past` ranks by the last reveal, so the
/// controller ranks 2 and the thief is adopted.
#[test]
fn worked_example_1_root_thief_forks_early() -> TestResult {
    let mut keys = Keys::new()?;
    let controller = Branch::of(&mut keys, &[Kind::Reveal, Kind::Lost], 0)?;
    let thief = Branch::of(&mut keys, &[Kind::CoSigns], 1)?;
    let result = run(&keys, None, &floor_sources(&[&controller, &thief])?)?;
    assert_eq!(
        result.verdict,
        ResolutionVerdict::Contested {
            tie: TieClass::Rank1Terminal,
            heads: sorted(vec![controller.head(), thief.head()]),
            shared_prefix_head: keys.inception_head(),
            fork_position: 1,
            residue: 0,
        }
    );
    Ok(())
}

/// Worked example 2 (R6, "The controller wins outright"): the controller
/// holds a root-signed rollover (rank 1); the holder of a copied
/// pre-rotation key forks at the inception with a `{Lost}` recovery (rank 2). A
/// verifier holding the controller's chain confirms it, and a first contact
/// adopts it.
///
/// Mutant (run, then restored): `rank_past` ranks a reveal without a root
/// signature at rank 1, so both tie and the verdict is `Contested`.
#[test]
fn worked_example_2_copied_pre_rotation_key_against_intact_root() -> TestResult {
    let mut keys = Keys::new()?;
    let rollover = Branch::of(&mut keys, &[Kind::Reveal], 0)?;
    let controller = rollover.chain.clone();
    let copy = Branch::of(&mut keys, &[Kind::Lost], 1)?;
    let mut units = rollover.base.units;
    units.extend(copy.base.units.iter().skip(1).cloned());
    let read = |url: NodeUrl| SourceRead {
        url,
        units: units.clone(),
        exhaustion: SourceExhaustion::Exhausted,
    };
    let held = RetentionSet::new(RetentionBasis::Accepted(controller.clone()));
    let baselined = run(&keys, Some(&held), &[read(url("a")?)])?;
    assert_eq!(baselined.verdict, ResolutionVerdict::Confirmed);
    assert_eq!(suffix_heads(retention(&baselined)?), vec![copy.head()]);
    let first = run(
        &keys,
        None,
        &[read(url("a")?), read(url("b")?), read(url("c")?)],
    )?;
    assert_eq!(
        first.verdict,
        ResolutionVerdict::Adopted {
            head: controller.head_digest(),
            baseline_decreased: false,
        }
    );
    Ok(())
}

/// Worked example 3 (R6, root-only suffixes): two root-signed `KeyState`
/// suffixes at the inception, one a `KeyState` longer, reveal nothing, so they
/// tie as `Contested{Rank3Pending}`.
///
/// Mutant (run, then restored): `rank_past` ranks a longer revealing-nothing
/// suffix above a shorter one, deciding by head sequence, so the longer one
/// is adopted.
#[test]
fn worked_example_3_two_root_only_suffixes() -> TestResult {
    let mut keys = Keys::new()?;
    let longer = Branch::of(&mut keys, &[Kind::KeyState, Kind::KeyState], 1)?;
    let shorter = Branch::of(&mut keys, &[Kind::KeyState], 2)?;
    let result = run(&keys, None, &floor_sources(&[&longer, &shorter])?)?;
    assert_eq!(
        result.verdict,
        ResolutionVerdict::Contested {
            tie: TieClass::Rank3Pending,
            heads: sorted(vec![longer.head(), shorter.head()]),
            shared_prefix_head: keys.inception_head(),
            fork_position: 1,
            residue: 0,
        }
    );
    Ok(())
}

/// Worked example 4 (R6, "P copied, root lost"): the controller recovers
/// with `{Lost}` (rank 2); the thief, holding a copy of the spent key, forks
/// at the inception and can only compose `{Lost}` too. Both rank 2, so the
/// verdict is `Contested{Rank2Terminal}`, for the controller's own verifier
/// as for a first contact.
///
/// Mutant (run, then restored): `rank_past` ranks a reveal without a root
/// signature at rank 1, so the class is `Rank1Terminal`.
#[test]
fn worked_example_4_spent_key_backup_reaches_root_thief() -> TestResult {
    let mut keys = Keys::new()?;
    let controller = Branch::of(&mut keys, &[Kind::Lost], 0)?;
    let thief = Branch::of(&mut keys, &[Kind::Lost], 1)?;
    let expected = ResolutionVerdict::Contested {
        tie: TieClass::Rank2Terminal,
        heads: sorted(vec![controller.head(), thief.head()]),
        shared_prefix_head: keys.inception_head(),
        fork_position: 1,
        residue: 0,
    };
    let reads = floor_sources(&[&controller, &thief])?;
    assert_eq!(run(&keys, None, &reads)?.verdict, expected);
    let held = accepted(&controller);
    let baselined = run(&keys, Some(&held), &reads)?;
    assert_eq!(baselined.verdict, expected);
    let set = retention(&baselined)?;
    assert_eq!(set.basis(), &RetentionBasis::Accepted(controller.chain));
    assert_eq!(set.tie_prefix(), Some(&Branch::inception(&keys)?.chain));
    assert_eq!(suffix_heads(set), vec![thief.head()]);
    Ok(())
}

/// R6 on an extension: over the inception baseline, a `KeyState` naming a
/// new key state extends the accepted chain; no divergence exists and no
/// rank is read, so it is adopted.
///
/// Mutant (run, then restored): `pair_chains` treats a chain extended by a
/// `KeyState` as diverged, so the two tie at rank 3 and the verdict is
/// `Contested{Rank3Pending}`.
#[test]
fn a_key_state_extending_the_baseline_is_adopted_without_a_rank() -> TestResult {
    let mut keys = Keys::new()?;
    let v41 = Branch::inception(&keys)?;
    let v50 = Branch::of(&mut keys, &[Kind::KeyState], 0)?;
    let served = v50.chain.clone();
    assert_eq!(
        pair_chains(&served, &v41.chain)?,
        ChainPairing::RightPrefixOfLeft
    );
    let read = SourceRead {
        url: url("a")?,
        units: v50.base.units,
        exhaustion: SourceExhaustion::Exhausted,
    };
    let result = run(&keys, Some(&accepted(&v41)), &[read])?;
    assert_eq!(
        result.verdict,
        ResolutionVerdict::Adopted {
            head: served.head_digest(),
            baseline_decreased: false,
        }
    );
    assert_eq!(retention(&result)?.basis().chain(), &served);
    Ok(())
}

/// R9's fetch bound across resolutions: a losing chain U that only a source
/// stopped at the fetch bound served is never retained. U beats the
/// accepted chain A and loses to both tied chains, so once the tied chains
/// leave the set, a held U would win and count as read; U is adopted only
/// after an exhausted source serves it.
///
/// Mutant (run, then restored): `contested` admits every ranked chain, so U
/// is retained and the second read adopts it.
#[test]
fn losing_chain_from_a_stopped_source_is_never_retained() -> TestResult {
    let mut keys = Keys::new()?;
    let a = Branch::of(&mut keys, &[Kind::KeyState], 0)?;
    let shared = Branch::of(&mut keys, &[Kind::Reveal], 1)?;
    let mut b = shared.clone();
    b.push(&mut keys, Kind::KeyState, 2)?;
    let mut c = shared.clone();
    c.push(&mut keys, Kind::KeyState, 3)?;
    let u = Branch::of(&mut keys, &[Kind::Lost], 4)?;
    let stopped = source("s", &[&u], SourceExhaustion::StoppedAtFetchBound)?;
    let first = run(
        &keys,
        Some(&accepted(&a)),
        &[exhausted("a", &[&b, &c])?, stopped],
    )?;
    assert_eq!(
        first.verdict,
        ResolutionVerdict::Contested {
            tie: TieClass::Rank3Pending,
            heads: sorted(vec![b.head(), c.head()]),
            shared_prefix_head: shared.head(),
            fork_position: 2,
            residue: 0,
        }
    );
    let set = retention(&first)?;
    assert_eq!(suffix_heads(set), sorted(vec![b.head(), c.head()]));
    assert_eq!(set.tie_prefix(), Some(&shared.chain));
    assert_eq!(round_trip(set)?, *set);
    // The chains that beat U leave the set; every other suffix stays.
    let mut later = accepted(&a);
    for suffix in set.suffixes() {
        if suffix.head() != b.head() && suffix.head() != c.head() {
            let _ = later.admit(suffix.chain().clone())?;
        }
    }
    let again = run(&keys, Some(&later), &[exhausted("a", &[&a])?])?;
    assert_eq!(again.verdict, ResolutionVerdict::Confirmed);
    let served = run(&keys, Some(&later), &[exhausted("a", &[&u])?])?;
    assert_eq!(
        served.verdict,
        ResolutionVerdict::Adopted {
            head: u.head(),
            baseline_decreased: false,
        }
    );
    Ok(())
}

/// R9's eviction rank at the tie's fork: the accepted chain A rotates
/// between the tie prefix P and its head, so a tied chain T extending A
/// reads its rank against the commitment standing at P, which A's rotation
/// reveals under a root signature (rank 1). Against the commitment standing
/// at its own fork past A's head, where T reveals nothing, it would be rank
/// 3.
///
/// Mutant (run, then restored): `place` ranks an extension of the accepted
/// chain past the accepted head, so T is retained at rank 3.
#[test]
fn extension_of_a_rotated_accepted_chain_ranks_at_the_tie_fork() -> TestResult {
    let mut keys = Keys::new()?;
    let p = Branch::of(&mut keys, &[Kind::KeyState], 0)?;
    let mut a = p.clone();
    a.push(&mut keys, Kind::Reveal, 0)?;
    let mut t = a.clone();
    t.push(&mut keys, Kind::KeyState, 0)?;
    let mut s = p.clone();
    s.push(&mut keys, Kind::Reveal, 1)?;
    let result = run(&keys, Some(&accepted(&a)), &[exhausted("a", &[&t, &s])?])?;
    assert_eq!(
        result.verdict,
        ResolutionVerdict::Contested {
            tie: TieClass::Rank1Terminal,
            heads: sorted(vec![t.head(), s.head()]),
            shared_prefix_head: p.head(),
            fork_position: 2,
            residue: 0,
        }
    );
    let set = retention(&result)?;
    assert_eq!(set.tie_prefix(), Some(&p.chain));
    let tied = set
        .suffixes()
        .iter()
        .find(|suffix| suffix.head() == t.head())
        .ok_or("T is retained")?;
    assert_eq!((tied.rank(), tied.fork_position()), (ForkRank::Rank1, 3));
    assert_eq!(round_trip(set)?, *set);
    Ok(())
}

/// A set over the accepted chain A after a `Rank3Pending` tie between A and
/// C past the prefix P, filled to the count bound by seven `{Lost}` forks
/// at the inception that A beats (rank 2): C is the one rank-3 suffix.
struct RankThreeTie {
    keys: Keys,
    p: Branch,
    a: Branch,
    c: Branch,
    set: RetentionSet,
}

fn rank_three_tie() -> Result<RankThreeTie, Error> {
    let mut keys = Keys::new()?;
    let p = Branch::of(&mut keys, &[Kind::Reveal], 0)?;
    let mut a = p.clone();
    a.push(&mut keys, Kind::KeyState, 0)?;
    let mut c = p.clone();
    c.push(&mut keys, Kind::KeyState, 1)?;
    let mut forks = Vec::new();
    for owner in 2..=8 {
        forks.push(Branch::of(&mut keys, &[Kind::Lost], owner)?);
    }
    let first = run(&keys, Some(&accepted(&a)), &[exhausted("a", &[&c])?])?;
    let refs: Vec<&Branch> = forks.iter().collect();
    let filled = run(&keys, Some(retention(&first)?), &[exhausted("a", &refs)?])?;
    let set = retention(&filled)?.clone();
    assert_eq!(set.suffixes().len(), 8);
    assert_eq!(set.tie_prefix(), Some(&p.chain));
    assert!(set.suffixes().iter().all(|suffix| {
        let rank = if suffix.head() == c.head() {
            ForkRank::Rank3
        } else {
            ForkRank::Rank2
        };
        suffix.rank() == rank
    }));
    Ok(RankThreeTie { keys, p, a, c, set })
}

/// R7 and R9's tied-head rule: a `Rank3Pending` tied head C survives a
/// flood of rank-3 chains that tie with it, because none beats it under R6
/// and the rank-2 forks filling the set are not evictable for them; each
/// refused chain counts in the residue.
///
/// Mutant (run, then restored): `protected` protects no suffix, so the
/// first flood chain evicts C, the one rank-3 suffix.
#[test]
fn tied_head_survives_a_rank_3_flood() -> TestResult {
    let RankThreeTie {
        mut keys,
        p,
        a,
        c,
        set,
    } = rank_three_tie()?;
    let mut flood = Vec::new();
    for owner in 10..13 {
        let mut chain = p.clone();
        chain.push(&mut keys, Kind::KeyState, owner)?;
        flood.push(chain);
    }
    let refs: Vec<&Branch> = flood.iter().collect();
    let result = run(&keys, Some(&set), &[exhausted("a", &refs)?])?;
    let mut heads = vec![a.head(), c.head()];
    heads.extend(flood.iter().map(Branch::head));
    assert_eq!(
        result.verdict,
        ResolutionVerdict::Contested {
            tie: TieClass::Rank3Pending,
            heads: sorted(heads),
            shared_prefix_head: p.head(),
            fork_position: 2,
            residue: 3,
        }
    );
    assert_eq!(result.residue, 3);
    assert_eq!(retention(&result)?.suffixes(), set.suffixes());
    Ok(())
}

/// R9's tied-head rule admits a candidate that beats the tied head: a
/// `{Lost}` recovery D at the tie's fork ranks 2 against C's 3, so it
/// evicts C, the suffix with the highest rank number, and no rank-2 fork.
///
/// Mutant (run, then restored): `protected` ignores whether the candidate
/// beats the tied head, so D evicts the latest rank-2 fork instead.
#[test]
fn candidate_beating_a_tied_head_may_evict_it() -> TestResult {
    let RankThreeTie {
        mut keys,
        p,
        c,
        mut set,
        ..
    } = rank_three_tie()?;
    let mut d = p;
    d.push(&mut keys, Kind::Lost, 9)?;
    assert_eq!(
        set.admit(d.chain)?,
        crate::Admission::Retained {
            rank: ForkRank::Rank2,
            evicted: vec![c.head()],
        }
    );
    Ok(())
}

/// R9's tied-head rule never blocks the controller: with the count bound
/// full of eight tied rank-3 heads at a first contact, the controller's
/// root-signed rollover beats every one of them, so it is admitted and
/// evicts the latest; the same read is adopted.
///
/// Mutant (run, then restored): `protected` ignores whether the candidate
/// beats the tied head, so the rollover is refused.
#[test]
fn controller_reveal_is_admitted_over_tied_rank_3_heads() -> TestResult {
    let mut keys = Keys::new()?;
    let mut heads = Vec::new();
    for owner in 1..=8 {
        heads.push(Branch::of(&mut keys, &[Kind::KeyState], owner)?);
    }
    let refs: Vec<&Branch> = heads.iter().collect();
    let contest = run(&keys, None, &floor_sources(&refs)?)?;
    assert!(matches!(
        contest.verdict,
        ResolutionVerdict::Contested {
            tie: TieClass::Rank3Pending,
            residue: 0,
            ..
        }
    ));
    let set = retention(&contest)?;
    assert_eq!(set.suffixes().len(), 8);
    let latest = set
        .suffixes()
        .iter()
        .max_by_key(|suffix| suffix.observed())
        .ok_or("a retained suffix")?
        .head();
    let reveal = Branch::of(&mut keys, &[Kind::Reveal], 9)?;
    assert_eq!(
        set.clone().admit(reveal.chain.clone())?,
        crate::Admission::Retained {
            rank: ForkRank::Rank1,
            evicted: vec![latest],
        }
    );
    let adopted = run(&keys, Some(set), &floor_sources(&[&reveal])?)?;
    assert_eq!(
        adopted.verdict,
        ResolutionVerdict::Adopted {
            head: reveal.head(),
            baseline_decreased: false,
        }
    );
    Ok(())
}

/// R12's `Confirmed` drops the tie prefix a `Contested` verdict recorded.
/// Eight `{Lost}` forks that the accepted chain A beats fill the count
/// bound, so the rank-3 chain tying A is refused (residue 1) and A then
/// beats every chain the set holds.
///
/// Mutant (run, then restored): `on_baseline` keeps the tie prefix, so the
/// confirmed set still records it.
#[test]
fn confirmed_after_a_refused_tie_drops_the_tie_prefix() -> TestResult {
    let mut keys = Keys::new()?;
    let p = Branch::of(&mut keys, &[Kind::Reveal], 0)?;
    let mut a = p.clone();
    a.push(&mut keys, Kind::KeyState, 0)?;
    let mut forks = Vec::new();
    for owner in 1..=8 {
        forks.push(Branch::of(&mut keys, &[Kind::Lost], owner)?);
    }
    let refs: Vec<&Branch> = forks.iter().collect();
    let filled = run(&keys, Some(&accepted(&a)), &[exhausted("a", &refs)?])?;
    assert_eq!(filled.verdict, ResolutionVerdict::Confirmed);
    let mut s = p.clone();
    s.push(&mut keys, Kind::KeyState, 9)?;
    let contest = run(&keys, Some(retention(&filled)?), &[exhausted("a", &[&s])?])?;
    assert!(matches!(
        contest.verdict,
        ResolutionVerdict::Contested { residue: 1, .. }
    ));
    let contested = retention(&contest)?;
    assert_eq!(contested.tie_prefix(), Some(&p.chain));
    let confirmed = run(&keys, Some(contested), &[exhausted("a", &[&a])?])?;
    assert_eq!(confirmed.verdict, ResolutionVerdict::Confirmed);
    let set = retention(&confirmed)?;
    assert_eq!(set.tie_prefix(), None);
    assert_eq!(set.suffixes(), contested.suffixes());
    Ok(())
}

/// `restore` refuses a tie prefix on no chain the set holds: a `{Lost}`
/// fork's head, persisted with its unit beside a contest whose tied chains
/// fork at the inception, is neither a prefix of the accepted chain nor of a
/// retained suffix.
///
/// Mutant (run, then restored): `restore` skips the check, so the set
/// restores with the stray prefix.
#[test]
fn restore_refuses_a_tie_prefix_off_the_held_chains() -> TestResult {
    let mut keys = Keys::new()?;
    let a = Branch::of(&mut keys, &[Kind::KeyState], 0)?;
    let t1 = Branch::of(&mut keys, &[Kind::Reveal], 1)?;
    let t2 = Branch::of(&mut keys, &[Kind::Reveal], 2)?;
    let stray = Branch::of(&mut keys, &[Kind::Lost], 3)?;
    let result = run(&keys, Some(&accepted(&a)), &[exhausted("a", &[&t1, &t2])?])?;
    let set = retention(&result)?;
    assert_eq!(set.tie_prefix(), Some(&Branch::inception(&keys)?.chain));
    let mut saved = set.persisted();
    let unit = stray.base.units.last().ok_or("the fork's unit")?;
    saved.units.push(std::sync::Arc::from(unit.as_slice()));
    saved.basis.tie_prefix = Some(stray.head());
    assert_eq!(
        RetentionSet::restore(
            &a.chain.identifier(),
            &saved,
            AdoptedBasis::Accepted { head: a.head() },
        ),
        Err(super::super::RestoreError::TiePrefixOffHeldChains { head: stray.head() })
    );
    Ok(())
}

/// R9's byte bound where the tie prefix P extends the accepted chain A: both
/// tied suffixes start past A's head, so each holds P's event past A, and
/// the byte bound counts that event once.
///
/// Mutant (run, then restored): the tally sums each suffix's events, so
/// P's event counts twice.
#[test]
fn tied_suffixes_past_the_accepted_head_count_the_prefix_once() -> TestResult {
    let mut keys = Keys::new()?;
    let a = Branch::of(&mut keys, &[Kind::KeyState], 0)?;
    let mut p = a.clone();
    p.push(&mut keys, Kind::KeyState, 0)?;
    let mut t1 = p.clone();
    t1.push(&mut keys, Kind::Reveal, 1)?;
    let mut t2 = p.clone();
    t2.push(&mut keys, Kind::CoSigns, 2)?;
    let result = run(&keys, Some(&accepted(&a)), &[exhausted("a", &[&t1, &t2])?])?;
    assert!(matches!(
        result.verdict,
        ResolutionVerdict::Contested {
            tie: TieClass::Rank1Terminal,
            fork_position: 3,
            ..
        }
    ));
    let set = retention(&result)?;
    assert_eq!(set.tie_prefix(), Some(&p.chain));
    assert!(
        set.suffixes()
            .iter()
            .all(|suffix| suffix.fork_position() == 2)
    );
    let len = |branch: &Branch, index: usize| branch.unit_lens.get(index).copied();
    let expected = [len(&p, 2), len(&t1, 3), len(&t2, 3)]
        .into_iter()
        .sum::<Option<u64>>()
        .ok_or("three unit lengths")?;
    assert_eq!(set.retained_bytes(), expected);
    Ok(())
}

/// R9's tie prefix where the bounds refuse every tied chain: eight `{Lost}`
/// forks that the accepted chain A beats fill the count bound, and the
/// tied chains past the prefix P, which extends A, rank 3 and evict no
/// rank-2 fork. The set records no tie prefix, persists no event of P past
/// A, and round-trips; the stored bytes are A's and the tally's.
///
/// Mutant (run, then restored): `after_contest` skips settling the tie
/// prefix, so the set records P, which no held chain carries, and
/// `restore` refuses it.
#[test]
fn refused_tie_records_no_prefix_and_round_trips() -> TestResult {
    let mut keys = Keys::new()?;
    let a = Branch::of(&mut keys, &[Kind::Reveal], 0)?;
    let mut p = a.clone();
    p.push(&mut keys, Kind::KeyState, 0)?;
    let mut t1 = p.clone();
    t1.push(&mut keys, Kind::KeyState, 1)?;
    let mut t2 = p.clone();
    t2.push(&mut keys, Kind::KeyState, 2)?;
    let mut forks = Vec::new();
    for owner in 3..=10 {
        forks.push(Branch::of(&mut keys, &[Kind::Lost], owner)?);
    }
    let refs: Vec<&Branch> = forks.iter().collect();
    let filled = run(&keys, Some(&accepted(&a)), &[exhausted("a", &refs)?])?;
    assert_eq!(filled.verdict, ResolutionVerdict::Confirmed);
    let result = run(
        &keys,
        Some(retention(&filled)?),
        &[exhausted("a", &[&t1, &t2])?],
    )?;
    assert_eq!(
        result.verdict,
        ResolutionVerdict::Contested {
            tie: TieClass::Rank3Pending,
            heads: sorted(vec![t1.head(), t2.head()]),
            shared_prefix_head: p.head(),
            fork_position: 3,
            residue: 2,
        }
    );
    let set = retention(&result)?;
    assert_eq!(set.tie_prefix(), None);
    assert_eq!(set.suffixes().len(), 8);
    assert_eq!(round_trip(set)?, *set);
    let stored: u64 = set
        .persisted()
        .units
        .iter()
        .map(|unit| unit.len() as u64)
        .sum();
    assert_eq!(
        stored,
        a.unit_lens.iter().sum::<u64>() + set.retained_bytes()
    );
    Ok(())
}

/// The resolved state a first contact adopts for `branch`, served by
/// three exhausted sources at three listed URLs.
fn resolved_of(keys: &Keys, branch: &Branch) -> Result<ResolvedState, Error> {
    let result = run(keys, None, &floor_sources(&[branch])?)?;
    Ok(key_state(&result)?.clone())
}

/// `entry` listed in `condition`, a `Compromised` entry naming `at` as its
/// `from`, as §9.12 step 1 has a controller write it.
fn listed_in(entry: SnapshotEntry, condition: KeyCondition, at: u64) -> SnapshotEntry {
    SnapshotEntry {
        condition,
        compromised_from: if condition == KeyCondition::Compromised {
            at
        } else {
            0
        },
        ..entry
    }
}

/// The branch's one `Current` entry in `role`.
fn current_in(branch: &Branch, role: EntryRole) -> Result<SnapshotEntry, Error> {
    Ok(*branch
        .base
        .snapshot
        .keys
        .iter()
        .find(|entry| entry.role == role && entry.condition == KeyCondition::Current)
        .ok_or("a Current entry in the role")?)
}

/// Appends a root-signed `KeyState` listing `entries` (§9.7.4.2 R8).
fn push_key_state(branch: &mut Branch, keys: &mut Keys, entries: Vec<SnapshotEntry>) -> TestResult {
    let snapshot = KeyStateSnapshot {
        keys: entries,
        ..branch.base.snapshot.clone()
    };
    let preimage = key_state_on(keys.ring(), &branch.base, snapshot)?;
    let unit = keys.sign(&branch.base, &preimage)?;
    branch.append(&preimage, unit)
}

/// A `Host` entry, `Current`, for the composite key `label` seeds, with the
/// host wrapping key id `SHA-256(label ‖ "-wrap")`.
fn host_entry(keys: &mut Keys, label: &str) -> Result<SnapshotEntry, Error> {
    let key_id = keys.composite(label)?;
    let wrap_key_id = sha256(&[label.as_bytes(), b"-wrap"]);
    Ok(host(key_id, wrap_key_id, KeyCondition::Current))
}

/// The inception, a `KeyState` installing host key `host` at 1, a
/// `KeyState` listing it in `condition` at 2, which installs a successor
/// host key beside a `Superseded` drop (R3), and a `KeyState` at 3 that
/// rotates `#active`, so the drop sits below the head.
fn host_dropped_at_2(
    keys: &mut Keys,
    condition: KeyCondition,
) -> Result<(Branch, [u8; 32]), Error> {
    let installed = host_entry(keys, "k3-host")?;
    let successor = host_entry(keys, "k3-successor-host")?;
    let mut branch = Branch::inception(keys)?;
    let root = current_in(&branch, EntryRole::RootMember)?;
    let active = current_in(&branch, EntryRole::Active)?;
    push_key_state(&mut branch, keys, vec![root, active, installed])?;
    let mut dropping = vec![root, active];
    if condition == KeyCondition::Superseded {
        dropping.push(successor);
    }
    dropping.push(listed_in(installed, condition, 2));
    push_key_state(&mut branch, keys, dropping)?;
    let standing_active = keys.composite("k3-standing-active")?;
    let standing = rotated(&branch.base.snapshot, standing_active).keys;
    push_key_state(&mut branch, keys, standing)?;
    Ok((branch, installed.key_id))
}

/// K1: the sequence of the inception's digest, of a middle event's and of
/// the head's.
///
/// Mutant (run, then restored): `sequence_of` returns `head_sequence()`
/// always, so the inception and the middle event read 3.
#[test]
fn sequence_of_reads_inception_middle_and_head() -> TestResult {
    let mut keys = Keys::new()?;
    let o = Branch::of(
        &mut keys,
        &[Kind::KeyState, Kind::KeyState, Kind::KeyState],
        0,
    )?;
    let state = resolved_of(&keys, &o)?;
    assert_eq!(state.sequence_of(&o.digests[0]), Ok(0));
    assert_eq!(state.sequence_of(&o.digests[2]), Ok(2));
    assert_eq!(state.sequence_of(&state.head_digest()), Ok(3));
    assert_eq!(state.head_sequence(), 3);
    Ok(())
}

/// K1: an event on a fork the resolution did not adopt is not on the
/// resolved chain, and the error is the one `key_state_at` returns.
///
/// Mutant (run, then restored): a miss returns `Ok(0)`.
#[test]
fn sequence_of_digest_on_unadopted_fork_is_not_on_chain() -> TestResult {
    let mut keys = Keys::new()?;
    let adopted = Branch::of(&mut keys, &[Kind::KeyState, Kind::KeyState], 0)?;
    let fork = Branch::of(&mut keys, &[Kind::KeyState], 1)?;
    let state = resolved_of(&keys, &adopted)?;
    let miss = crate::NotOnChain {
        digest: fork.head(),
    };
    assert_eq!(state.sequence_of(&fork.head()), Err(miss));
    assert_eq!(
        state.key_state_at(&fork.head()).map(|_| ()),
        Err(miss),
        "the same error key_state_at returns"
    );
    Ok(())
}

/// K2: a chain with no `RootRecovery` has none.
#[test]
fn latest_root_recovery_none_without_recovery() -> TestResult {
    let mut keys = Keys::new()?;
    let o = Branch::of(
        &mut keys,
        &[Kind::KeyState, Kind::Reveal, Kind::KeyState],
        0,
    )?;
    assert_eq!(resolved_of(&keys, &o)?.latest_root_recovery(), None);
    Ok(())
}

/// K2: of a `{CoSigns}` recovery at 1 and a `{Lost}` recovery at 3, the
/// later.
///
/// Mutant (run, then restored): the first recovery in place of the last,
/// which reads 1.
#[test]
fn latest_root_recovery_takes_the_later_of_two() -> TestResult {
    let mut keys = Keys::new()?;
    let o = Branch::of(
        &mut keys,
        &[Kind::CoSigns, Kind::KeyState, Kind::Lost, Kind::KeyState],
        0,
    )?;
    assert_eq!(resolved_of(&keys, &o)?.latest_root_recovery(), Some(3));
    Ok(())
}

/// K3: an `#active` key and a host key the log keeps `Current` have no
/// non-`Current` listing, across a second `KeyState` that adds another
/// host key.
#[test]
fn first_non_current_after_none_while_current() -> TestResult {
    let mut keys = Keys::new()?;
    let installed = host_entry(&mut keys, "k3-kept-host")?;
    let added = host_entry(&mut keys, "k3-added-host")?;
    let mut o = Branch::inception(&keys)?;
    let root = current_in(&o, EntryRole::RootMember)?;
    let active = current_in(&o, EntryRole::Active)?;
    push_key_state(&mut o, &mut keys, vec![root, active, installed])?;
    push_key_state(&mut o, &mut keys, vec![root, active, installed, added])?;
    let state = resolved_of(&keys, &o)?;
    assert_eq!(state.first_non_current_after(&active.key_id, 0), None);
    assert_eq!(state.first_non_current_after(&installed.key_id, 0), None);
    Ok(())
}

/// K3: a key dropped `Superseded`, `Retired` or `Compromised` at 2, with a
/// `KeyState` standing above the drop, reads 2 from any position before it.
///
/// Mutant (run, then restored): `record` keeps only `Compromised` drops,
/// as the `compromised` record does, so `Superseded` and `Retired` read
/// `None`.
#[test]
fn first_non_current_after_names_superseded_retired_and_compromised_drops() -> TestResult {
    let mut keys = Keys::new()?;
    for condition in [
        KeyCondition::Superseded,
        KeyCondition::Retired,
        KeyCondition::Compromised,
    ] {
        let (o, host_key) = host_dropped_at_2(&mut keys, condition)?;
        let state = resolved_of(&keys, &o)?;
        assert_eq!(state.head_sequence(), 3);
        assert_eq!(
            state.first_non_current_after(&host_key, 0),
            Some(2),
            "{condition:?}"
        );
        assert_eq!(
            state.first_non_current_after(&host_key, 1),
            Some(2),
            "{condition:?}"
        );
    }
    Ok(())
}

/// K3: a drop at or before `after` is not after it, and a prefix through a
/// position before the drop records no drop.
///
/// Mutants (each run, then restored): `>=` in place of `>` on `after`,
/// which reads 2 from `after` = 2; `prefix` keeping every drop, which reads
/// 2 on the prefix through 1.
#[test]
fn first_non_current_after_ignores_drops_at_or_before_after() -> TestResult {
    let mut keys = Keys::new()?;
    let (o, host_key) = host_dropped_at_2(&mut keys, KeyCondition::Superseded)?;
    let state = resolved_of(&keys, &o)?;
    assert_eq!(state.first_non_current_after(&host_key, 2), None);
    let through_1 = o.chain.prefix(1).ok_or("a prefix through 1")?;
    assert_eq!(through_1.first_drop_after(&host_key, 0), None);
    let through_2 = o.chain.prefix(2).ok_or("a prefix through 2")?;
    assert_eq!(through_2.first_drop_after(&host_key, 0), Some(2));
    Ok(())
}

/// K3: `after` at or past the head reads `None`.
#[test]
fn first_non_current_after_none_at_head() -> TestResult {
    let mut keys = Keys::new()?;
    let (o, host_key) = host_dropped_at_2(&mut keys, KeyCondition::Compromised)?;
    let state = resolved_of(&keys, &o)?;
    assert_eq!(
        state.first_non_current_after(&host_key, state.head_sequence()),
        None
    );
    assert_eq!(state.first_non_current_after(&host_key, u64::MAX), None);
    Ok(())
}

/// `ChainView::drops_at` is true at the one event that drops the key from
/// `Current` (position 2), false at every other event of the chain, the
/// `KeyState` above the drop included, and false for a digest off the
/// chain.
#[test]
fn drops_at_names_only_the_dropping_event() -> TestResult {
    let mut keys = Keys::new()?;
    let (o, host_key) = host_dropped_at_2(&mut keys, KeyCondition::Superseded)?;
    let state = resolved_of(&keys, &o)?;
    let events: Vec<(u64, [u8; 32])> = o
        .chain
        .events()
        .map(|event| (event.sequence, event.digest))
        .collect();
    assert_eq!(events.len(), 4);
    for (sequence, digest) in events {
        assert_eq!(
            crate::ChainView::drops_at(&state, &digest, &host_key),
            sequence == 2,
            "{sequence}"
        );
    }
    assert!(!crate::ChainView::drops_at(&state, &[0x42; 32], &host_key));
    Ok(())
}
