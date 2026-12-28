//! The candidate rule, assembly by predecessor digest, and the signing rule
//! (`09-security-model.md` §9.7.4.2 R3, R9, R10), on F1's identity.

use scp_did::{
    CommitmentEntry, CustodyType, EntryRole, FixedCommitment, Identifier, KeyAlgorithm,
    KeyCondition,
};
use scp_kel::{
    CheckStep, Continuation, Discarded, EntryVerdict, EventKind, EventPreimage, FailureClass,
    HeldHead, HeldHeadMarker, HeldHeadMarkerError, InceptionDefect, InceptionHeaderDefect,
    InceptionRefusal, MarkerMode, SigningChange, SigningRefusal, StandingRootSigning,
    ValidatedChain, validate_entry,
};

use super::chain_support::{
    Base, Error, Fixture, Recovery, Wire, current, entry, f1, flip, key_state_on, rollover_on,
    root_group, root_member, rotated, sha256, sign_on, signature_field_at, signed, signed_of,
    snapshot,
};
use super::chain_valid::{chain_of, valid};
use super::fixtures::TestResult;

/// The units the tests in this module serve, all on F1.
struct Units {
    identifier: Identifier,
    /// F1's inception chain.
    inception: Base,
    /// F1 then a legal `KeyState` at position 1.
    rotation: Base,
    /// F1's inception unit.
    v41: Vec<u8>,
    /// The legal `KeyState` at position 1 that `rotation` ends with.
    v50: Vec<u8>,
    /// Another legal `KeyState` at position 1, signed by F1's root.
    other: Vec<u8>,
    /// A third legal `KeyState` at position 1.
    third: Vec<u8>,
    /// C16 on F1: a `KeyState` at position 1 carrying two `Current`
    /// `#active` keys.
    a26: Vec<u8>,
    /// A `KeyState` at position 2 on `other`, its signature damaged.
    damaged_on_other: Vec<u8>,
    /// A legal-looking `KeyState` naming the all-zero predecessor.
    zero: Vec<u8>,
    /// A `KeyState` naming `[0x44; 32]` as its predecessor, which no chain
    /// holds.
    orphan: Vec<u8>,
}

/// A `KeyState` on `base` rotating `#active` to the key of `label`.
fn rotation(f: &mut Fixture, base: &Base, label: &str) -> Result<EventPreimage, Error> {
    let active = f.ring.composite(label)?;
    key_state_on(&f.ring, base, rotated(&base.snapshot, active))
}

impl Units {
    fn new() -> Result<Self, Error> {
        let mut f = f1()?;
        let inception = f.base.clone();
        let v41 = inception.units.first().ok_or("no F1 unit")?.clone();
        let rotated_once = rotation(&mut f, &inception, "entry-rotated-active")?;
        let rotation_chain = inception.extend(&f.ring, &rotated_once)?;
        let v50 = rotation_chain
            .units
            .last()
            .ok_or("no rotation unit")?
            .clone();
        let other_preimage = rotation(&mut f, &inception, "entry-other-active")?;
        let on_other = inception.extend(&f.ring, &other_preimage)?;
        let other = on_other.units.last().ok_or("no other unit")?.clone();
        let third_preimage = rotation(&mut f, &inception, "entry-third-active")?;
        let third = sign_on(&f.ring, &inception, &third_preimage)?;
        let next = rotation(&mut f, &on_other, "entry-next-active")?;
        let next = sign_on(&f.ring, &on_other, &next)?;
        let damaged_on_other = flip(&next, signature_field_at(&next)? + 10)?;
        let a26 = a26_on_f1(&mut f)?;
        let mut zero = rotation(&mut f, &inception, "entry-zero-active")?;
        zero.predecessor_digest = [0; 32];
        let zero = sign_on(&f.ring, &inception, &zero)?;
        let mut orphan = rotation(&mut f, &inception, "entry-orphan-active")?;
        orphan.predecessor_digest = [0x44; 32];
        let orphan = sign_on(&f.ring, &inception, &orphan)?;
        Ok(Self {
            identifier: inception.identifier,
            inception,
            rotation: rotation_chain,
            v41,
            v50,
            other,
            third,
            a26,
            damaged_on_other,
            zero,
            orphan,
        })
    }
}

/// C16 on F1: a `KeyState` at position 1, signed by F1's root, whose
/// snapshot lists two keys `Current` in the `Active` role (§9.7.4.2 R3
/// indicators).
fn a26_on_f1(f: &mut Fixture) -> Result<Vec<u8>, Error> {
    let first = f.ring.composite("entry-a26-first")?;
    let second = f.ring.composite("entry-a26-second")?;
    let keys = vec![
        root_member(*f.roots.first().ok_or("F1 lists one root member")?),
        current(first, EntryRole::Active),
        current(second, EntryRole::Active),
        entry(f.active, EntryRole::Active, KeyCondition::Superseded),
    ];
    let preimage = key_state_on(&f.ring, &f.base, snapshot(keys, 1))?;
    sign_on(&f.ring, &f.base, &preimage)
}

/// The digest of a unit's signed preimage, hashed here.
fn hash_of(unit: &[u8]) -> Result<[u8; 32], Error> {
    Ok(sha256(&[signed_of(unit)?]))
}

/// What one discard carries.
struct Expected {
    served_index: usize,
    /// The position the unit was read for; `None` where it joined no chain.
    read_for: Option<u64>,
    stage: CheckStep,
    class: FailureClass,
    digest: Option<[u8; 32]>,
}

fn assert_discard(discard: &Discarded, expected: &Expected) -> TestResult {
    let found = (
        discard.served_index(),
        discard.read_for(),
        discard.stage(),
        discard.class(),
        discard.digest(),
    );
    let wanted = (
        expected.served_index,
        expected.read_for,
        expected.stage,
        expected.class,
        expected.digest,
    );
    if found == wanted {
        Ok(())
    } else {
        Err(format!("wanted {wanted:?}, found {discard:?}").into())
    }
}

/// A separator flipped: the unit joins no chain.
const fn unseparated_at(served_index: usize) -> Expected {
    Expected {
        served_index,
        read_for: None,
        stage: CheckStep::Separator,
        class: FailureClass::Illegal,
        digest: None,
    }
}

/// C16 on F1, read for position 1 and illegal there.
fn a26_at(served_index: usize, units: &Units) -> Result<Expected, Error> {
    Ok(Expected {
        served_index,
        read_for: Some(1),
        stage: CheckStep::Content,
        class: FailureClass::Illegal,
        digest: Some(hash_of(&units.a26)?),
    })
}

/// C18: a unit discarded at position 1 leaves it open, and the next unit
/// fills it.
#[test]
fn a_discarded_candidate_leaves_its_position_open() -> TestResult {
    let units = Units::new()?;
    let (chain, discarded) = valid(&units.identifier, &[&units.v41, &units.a26, &units.v50])?;
    assert_eq!(chain, chain_of(&units.rotation)?);
    let [discard] = discarded.as_slice() else {
        return Err(format!("C18: {discarded:?}").into());
    };
    assert_discard(discard, &a26_at(1, &units)?)
}

/// C19: a unit that never reached step 6 carries no digest, and one whose
/// predecessor digest never decoded joins no chain.
#[test]
fn a_unit_without_a_separator_carries_no_digest() -> TestResult {
    let units = Units::new()?;
    let unseparated = flip(&units.v50, 4)?;
    let (chain, discarded) = valid(&units.identifier, &[&units.v41, &unseparated, &units.v50])?;
    assert_eq!(chain, chain_of(&units.rotation)?);
    let [discard] = discarded.as_slice() else {
        return Err(format!("C19: {discarded:?}").into());
    };
    assert_discard(discard, &unseparated_at(1))
}

/// C20: the candidate rule at position zero.
#[test]
fn a_discarded_inception_candidate_leaves_position_zero_open() -> TestResult {
    let units = Units::new()?;
    let rebound = flip(&units.v41, signature_field_at(&units.v41)? - 1)?;
    let (chain, discarded) = valid(&units.identifier, &[&rebound, &units.v41, &units.v50])?;
    assert_eq!(chain, chain_of(&units.rotation)?);
    let [discard] = discarded.as_slice() else {
        return Err(format!("C20: {discarded:?}").into());
    };
    assert_discard(
        discard,
        &Expected {
            served_index: 0,
            read_for: Some(0),
            stage: CheckStep::InceptionBinding,
            class: FailureClass::ProvesNothing,
            digest: None,
        },
    )
}

/// A unit naming the all-zero predecessor is read for position zero, where
/// it recomputes to another identifier.
#[test]
fn a_later_event_naming_the_zero_predecessor_is_read_for_position_zero() -> TestResult {
    let units = Units::new()?;
    let (chain, discarded) = valid(&units.identifier, &[&units.v41, &units.zero])?;
    assert_eq!(chain, chain_of(&units.inception)?);
    let [discard] = discarded.as_slice() else {
        return Err(format!("{discarded:?}").into());
    };
    assert_discard(
        discard,
        &Expected {
            served_index: 1,
            read_for: Some(0),
            stage: CheckStep::InceptionBinding,
            class: FailureClass::ProvesNothing,
            digest: None,
        },
    )
}

/// Two discards at one position, then the unit that fills it.
#[test]
fn every_discard_at_an_open_position_is_reported_in_served_order() -> TestResult {
    let units = Units::new()?;
    let junk = flip(&units.v50, 4)?;
    let (chain, discarded) = valid(
        &units.identifier,
        &[&units.v41, &junk, &units.a26, &units.v50],
    )?;
    assert_eq!(chain.head_digest(), hash_of(&units.v50)?);
    let [first, second] = discarded.as_slice() else {
        return Err(format!("{discarded:?}").into());
    };
    assert_discard(first, &unseparated_at(1))?;
    assert_discard(second, &a26_at(2, &units)?)
}

const fn orphan_at(served_index: usize) -> Expected {
    Expected {
        served_index,
        read_for: None,
        stage: CheckStep::Header,
        class: FailureClass::ProvesNothing,
        digest: None,
    }
}

/// Discards found at assembly, on a path, and after the walk are reported
/// once each, in served order, whatever order they were found in.
#[test]
fn discards_are_reported_in_served_order() -> TestResult {
    let units = Units::new()?;
    let unseparated = flip(&units.v50, 4)?;
    let (chain, discarded) = valid(
        &units.identifier,
        &[
            &units.v41,
            &units.orphan,
            &units.a26,
            &unseparated,
            &units.v50,
        ],
    )?;
    assert_eq!(chain, chain_of(&units.rotation)?);
    let [first, second, third] = discarded.as_slice() else {
        return Err(format!("{discarded:?}").into());
    };
    assert_discard(first, &orphan_at(1))?;
    assert_discard(second, &a26_at(2, &units)?)?;
    assert_discard(third, &unseparated_at(3))
}

/// The chains of a `Valid` verdict, in the order `validate_entry` returns
/// them, and its discards.
fn entry_chains(
    identifier: &Identifier,
    units: &[&[u8]],
) -> Result<(Vec<ValidatedChain>, Vec<Discarded>), Error> {
    let validation = validate_entry(identifier, units);
    match validation.verdict {
        EntryVerdict::Valid { chains } => {
            Ok((chains.iter().cloned().collect(), validation.discarded))
        }
        other => Err(format!("expected Valid, got {other:?}").into()),
    }
}

/// C21: legal events at one position are one chain each, never a discard,
/// and the chains come in served order, unsorted.
#[test]
fn a_fork_is_one_chain_per_event_in_served_order() -> TestResult {
    let units = Units::new()?;
    let (v50, other, third) = (&units.v50, &units.other, &units.third);
    for served in [
        [v50, other, third],
        [third, other, v50],
        [other, v50, third],
    ] {
        let (chains, discarded) = entry_chains(
            &units.identifier,
            &[&units.v41, served[0], served[1], served[2]],
        )?;
        assert!(discarded.is_empty(), "{discarded:?}");
        let heads: Vec<[u8; 32]> = chains.iter().map(ValidatedChain::head_digest).collect();
        let expected = served
            .iter()
            .map(|unit| hash_of(unit))
            .collect::<Result<Vec<_>, _>>()?;
        assert_eq!(heads, expected);
    }
    Ok(())
}

/// `ValidChains::single` names the one chain of an unforked log and no
/// chain of a forked one, whatever order the forks are served in: picking
/// a fork is R6's fork choice, never the validator's.
#[test]
fn single_is_the_chain_of_an_unforked_log_only() -> TestResult {
    let units = Units::new()?;
    let single_of = |list: &[&[u8]]| -> Result<Option<ValidatedChain>, Error> {
        match validate_entry(&units.identifier, list).verdict {
            EntryVerdict::Valid { chains } => Ok(chains.single().cloned()),
            other => Err(format!("expected Valid, got {other:?}").into()),
        }
    };
    assert_eq!(
        single_of(&[&units.v41, &units.v50])?,
        Some(chain_of(&units.rotation)?)
    );
    assert_eq!(single_of(&[&units.v41, &units.v50, &units.other])?, None);
    assert_eq!(single_of(&[&units.v41, &units.other, &units.v50])?, None);
    Ok(())
}

/// A fork reports a discard at the fork and one on the later branch, once
/// each, and each chain holds its own branch.
#[test]
fn discards_at_and_below_a_fork_are_reported_once() -> TestResult {
    let units = Units::new()?;
    let (chains, discarded) = entry_chains(
        &units.identifier,
        &[
            &units.v41,
            &units.v50,
            &units.a26,
            &units.other,
            &units.damaged_on_other,
        ],
    )?;
    let heads: Vec<[u8; 32]> = chains.iter().map(ValidatedChain::head_digest).collect();
    assert_eq!(heads, vec![hash_of(&units.v50)?, hash_of(&units.other)?]);
    let [at_fork, on_branch] = discarded.as_slice() else {
        return Err(format!("{discarded:?}").into());
    };
    assert_discard(at_fork, &a26_at(2, &units)?)?;
    assert_discard(
        on_branch,
        &Expected {
            served_index: 4,
            read_for: Some(2),
            stage: CheckStep::VerifiedCount,
            class: FailureClass::CopyDamage,
            digest: Some(hash_of(&units.damaged_on_other)?),
        },
    )
}

/// C23: a unit naming a predecessor no chain holds joins no chain.
#[test]
fn a_unit_naming_no_held_predecessor_is_unplaced() -> TestResult {
    let units = Units::new()?;
    let (chain, discarded) = valid(&units.identifier, &[&units.v41, &units.orphan])?;
    assert_eq!(chain.head_digest(), units.inception.head);
    let [unplaced] = discarded.as_slice() else {
        return Err(format!("C23: {discarded:?}").into());
    };
    assert_discard(unplaced, &orphan_at(1))
}

/// Criterion 33: copies sharing an event digest merge before forks split,
/// in either served order and at either position, and the chain carries the
/// copy that verifies.
#[test]
fn copies_of_one_event_merge_in_either_order() -> TestResult {
    let units = Units::new()?;
    let damaged = flip(&units.v50, signature_field_at(&units.v50)? + 10)?;
    let damaged_v41 = flip(&units.v41, signature_field_at(&units.v41)? + 10)?;
    let expected = chain_of(&units.rotation)?;
    for order in [
        [&units.v41, &damaged, &units.v50],
        [&units.v41, &units.v50, &damaged],
        [&damaged_v41, &units.v41, &units.v50],
        [&units.v41, &damaged_v41, &units.v50],
    ] {
        let served: Vec<&[u8]> = order.iter().map(|unit| unit.as_slice()).collect();
        let (chain, discarded) = valid(&units.identifier, &served)?;
        assert!(discarded.is_empty(), "{discarded:?}");
        assert_eq!(chain, expected);
    }
    Ok(())
}

/// The head a device holds after adopting `chain`.
fn held(chain: &ValidatedChain, mode: MarkerMode) -> HeldHead {
    HeldHead::from_marker(&HeldHeadMarker::adopt(chain, mode))
}

/// R10: a device signs a legal event at the head it holds, and the bytes it
/// signs are the event's whole signed preimage.
#[test]
fn the_held_head_signs_a_legal_next_event() -> TestResult {
    let units = Units::new()?;
    let chain = chain_of(&units.inception)?;
    let change = held(&chain, MarkerMode::Any)
        .check_next(&chain, signed_of(&units.v50)?)
        .map_err(|refusal| format!("{refusal:?}"))?;
    assert_eq!(change.change().effect().kind, EventKind::KeyState);
    assert_eq!(change.change().preimage(), signed_of(&units.v50)?);
    assert_eq!(change.signed_preimage(), signed_of(&units.v50)?);
    Ok(())
}

/// A chain handed at the held head's height that ends at another event is
/// stale.
#[test]
fn an_equal_height_chain_at_another_head_is_stale() -> TestResult {
    let units = Units::new()?;
    let (held_chain, _) = valid(&units.identifier, &[&units.v41, &units.other])?;
    let (handed, _) = valid(&units.identifier, &[&units.v41, &units.v50])?;
    assert_eq!(held_chain.head_sequence(), handed.head_sequence());
    let refusal = held(&held_chain, MarkerMode::Any).check_next(&handed, signed_of(&units.a26)?);
    assert_eq!(
        refusal,
        Err(SigningRefusal::Stale {
            handed: handed.head_digest(),
            held: held_chain.head_digest(),
        })
    );
    Ok(())
}

/// A chain handed below the held head, here its own prefix, is stale.
#[test]
fn a_truncated_chain_is_stale() -> TestResult {
    let units = Units::new()?;
    let whole = chain_of(&units.rotation)?;
    let truncated = chain_of(&units.inception)?;
    let refusal = held(&whole, MarkerMode::Any).check_next(&truncated, signed_of(&units.other)?);
    assert_eq!(
        refusal,
        Err(SigningRefusal::Stale {
            handed: units.inception.head,
            held: hash_of(&units.v50)?,
        })
    );
    Ok(())
}

/// R10: a marker moves only along a chain that holds the marked event. It
/// advances to the head of a chain extending it with its mode kept, and
/// returns nothing for a prefix that stops below it or a chain that
/// diverged at its height.
///
/// Mutant: advance to any chain's head, as `adopt` does.
#[test]
fn a_marker_advances_only_along_a_chain_holding_it() -> TestResult {
    let units = Units::new()?;
    let base = chain_of(&units.inception)?;
    let extended = chain_of(&units.rotation)?;
    let marker = HeldHeadMarker::adopt(&base, MarkerMode::RevealOnly);
    assert_eq!(
        marker.advance(&extended),
        Some(HeldHeadMarker::adopt(&extended, MarkerMode::RevealOnly))
    );
    let at_rotation = HeldHeadMarker::adopt(&extended, MarkerMode::Any);
    assert_eq!(at_rotation.advance(&base), None);
    let (diverged, _) = valid(&units.identifier, &[&units.v41, &units.other])?;
    assert_eq!(at_rotation.advance(&diverged), None);
    Ok(())
}

#[test]
fn the_held_head_refuses_an_illegal_event() -> TestResult {
    let units = Units::new()?;
    let chain = chain_of(&units.inception)?;
    match held(&chain, MarkerMode::Any).check_next(&chain, signed_of(&units.a26)?) {
        Err(SigningRefusal::Illegal(discard)) => assert_discard(
            &discard,
            &Expected {
                served_index: 0,
                ..a26_at(0, &units)?
            },
        ),
        other => Err(format!("{other:?}").into()),
    }
}

/// A one-entry commitment list at next threshold 1 whose commitment is
/// `SHA-256(label)`: no reveal in this module opens it.
fn fixes_to(label: &str) -> Continuation {
    Continuation::FixesCommitment(FixedCommitment {
        commitments: vec![CommitmentEntry {
            commitment: sha256(&[label.as_bytes()]),
            custody_type: CustodyType::Passkey,
            key_algorithm: KeyAlgorithm::SlhDsaSha2_192s,
        }],
        next_threshold: 1,
    })
}

/// A `RootRecovery` on F1 revealing its first next key and installing the
/// 1-of-1 K′ and `#active` key of `label`.
fn recovery(
    f: &mut Fixture,
    signing: StandingRootSigning,
    label: &str,
) -> Result<EventPreimage, Error> {
    let k_prime = f.ring.composite(&format!("{label}-root"))?;
    let active = f.ring.composite(&format!("{label}-active"))?;
    Recovery {
        ring: &f.ring,
        base: &f.base,
        signing,
        reveal: &[0],
        revealed: f.next.get(..1).ok_or("F1 commits to two next keys")?,
        k_prime: &[k_prime],
        k_threshold: 1,
        active,
        continuation: fixes_to(&format!("{label}-next")),
    }
    .preimage()
}

/// The signed preimage of an unsigned candidate: what a signer is handed
/// before any signature exists (R10).
fn candidate(preimage: &EventPreimage) -> Vec<u8> {
    signed(&Wire::of(preimage).fields())
}

/// One event kind with a legal candidate's signed preimage of that kind,
/// `None` where no event past the inception takes the kind.
type Candidate = (EventKind, Option<Vec<u8>>);

/// A legal next event on F1 of each kind, as its signed preimage, or `None`
/// for a kind no event past the inception takes, and a `RootRecovery` whose
/// root is lost.
fn candidates(f: &mut Fixture) -> Result<(Vec<Candidate>, Vec<u8>), Error> {
    let base = f.base.clone();
    let key_state = rotation(f, &base, "reveal-only-active")?;
    let rollover = rollover_on(
        &f.ring,
        &f.base,
        &[0],
        f.next.get(..1).ok_or("F1 commits to two next keys")?,
        fixes_to("reveal-only-rollover-next"),
    )?;
    let cosigned = recovery(
        f,
        StandingRootSigning::CoSigns {
            standing_root_group: root_group(&[0]),
        },
        "reveal-only-cosigns",
    )?;
    let lost = recovery(f, StandingRootSigning::Lost, "reveal-only-lost")?;
    Ok((
        vec![
            (EventKind::Inception, None),
            (EventKind::KeyState, Some(candidate(&key_state))),
            (EventKind::CommitmentRollover, Some(candidate(&rollover))),
            (EventKind::RootRecovery, Some(candidate(&cosigned))),
        ],
        candidate(&lost),
    ))
}

/// Under `RevealOnly` the head signs a reveal-authorized event alone: a
/// `CommitmentRollover` and either `RootRecovery`, never a `KeyState`. An
/// inception is illegal at any later position under either mode.
#[test]
fn a_reveal_only_marker_signs_reveals_alone() -> TestResult {
    let mut f = f1()?;
    let (kinds, lost) = candidates(&mut f)?;
    let inception_unit = f.base.units.first().ok_or("no F1 unit")?;
    let chain = chain_of(&f.base)?;
    let reveal_only = held(&chain, MarkerMode::RevealOnly);
    let any = held(&chain, MarkerMode::Any);
    for (kind, signed) in kinds {
        let reveal_authorized = match kind {
            EventKind::Inception | EventKind::KeyState => false,
            EventKind::CommitmentRollover | EventKind::RootRecovery => true,
        };
        let Some(signed) = signed else {
            for head in [&reveal_only, &any] {
                assert!(
                    matches!(
                        head.check_next(&chain, signed_of(inception_unit)?),
                        Err(SigningRefusal::Illegal(_))
                    ),
                    "{kind:?}"
                );
            }
            continue;
        };
        let accepted = any
            .check_next(&chain, &signed)
            .map_err(|refusal| format!("{kind:?}: {refusal:?}"))?;
        assert_eq!(accepted.change().effect().kind, kind);
        let under_reveal_only = reveal_only.check_next(&chain, &signed);
        if reveal_authorized {
            assert_eq!(under_reveal_only, Ok(accepted), "{kind:?}");
        } else {
            assert_eq!(
                under_reveal_only,
                Err(SigningRefusal::RevealOnly { held: f.base.head }),
                "{kind:?}"
            );
        }
    }
    let change = reveal_only
        .check_next(&chain, &lost)
        .map_err(|refusal| format!("{refusal:?}"))?;
    assert_eq!(change.change().effect().kind, EventKind::RootRecovery);
    Ok(())
}

/// The marker a device adopts names the chain's head, round-trips through
/// its bytes, and refuses bad bytes.
#[test]
fn the_marker_round_trips_and_refuses_bad_bytes() -> TestResult {
    let units = Units::new()?;
    let chain = chain_of(&units.rotation)?;
    for mode in [MarkerMode::Any, MarkerMode::RevealOnly] {
        let marker = HeldHeadMarker::adopt(&chain, mode);
        assert_eq!(marker.identifier(), units.identifier);
        assert_eq!(marker.sequence(), 1);
        assert_eq!(marker.event_digest(), chain.head_digest());
        assert_eq!(marker.mode(), mode);
        assert_eq!(HeldHead::from_marker(&marker).marker(), marker);
        let bytes = marker.to_bytes();
        assert_eq!(bytes.len(), 73);
        assert_eq!(
            bytes.last(),
            Some(&u8::from(mode == MarkerMode::RevealOnly))
        );
        assert_eq!(HeldHeadMarker::from_bytes(&bytes), Ok(marker));
        assert_eq!(
            HeldHeadMarker::from_bytes(bytes.get(..72).ok_or("short")?),
            Err(HeldHeadMarkerError::Length { len: 72 })
        );
        let mut bad = bytes;
        if let Some(last) = bad.last_mut() {
            *last = 0x02;
        }
        assert_eq!(
            HeldHeadMarker::from_bytes(&bad),
            Err(HeldHeadMarkerError::Mode { byte: 0x02 })
        );
    }
    Ok(())
}

#[test]
fn signing_an_inception_runs_r2() -> TestResult {
    let units = Units::new()?;
    let change = SigningChange::inception(signed_of(&units.v41)?)
        .map_err(|refusal| format!("{refusal:?}"))?;
    assert_eq!(change.change().effect().kind, EventKind::Inception);
    assert_eq!(change.signed_preimage(), signed_of(&units.v41)?);
    let mut nonzero = signed_of(&units.v41)?.to_vec();
    // Field 3, the sequence, ends at separator + 1 + 32 + 8.
    let last_sequence_byte = 17 + 1 + 32 + 7;
    let byte = nonzero.get_mut(last_sequence_byte).ok_or("short")?;
    *byte = 0x01;
    match SigningChange::inception(&nonzero) {
        Err(InceptionRefusal::Invalid(InceptionDefect::ZeroCheck(defect))) => {
            assert_eq!(defect, InceptionHeaderDefect::NonzeroSequence);
        }
        other => return Err(format!("{other:?}").into()),
    }
    Ok(())
}
