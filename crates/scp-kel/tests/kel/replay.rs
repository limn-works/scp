//! `replay` and `key_state_at` (`09-security-model.md` §9.7.4.2 R8): the
//! key state at a position is that position's latest snapshot with the
//! standing commitment at that position, and nothing else, and each
//! signing entry carries the composite key the installing event's field 13
//! carried (`KeyEntry.public_key`), `None` on a `Device` entry.
//!
//! Every expected key state is assembled here from the snapshots and
//! continuations the test built and from the keys its ring holds, which are
//! the keys the harness writes into field 13; none is a key state scp-kel
//! composed.

use scp_crypto::composite::CompositePublicKey;
use scp_crypto::key_id::SigningPublicKey;
use scp_did::{EntryRole, KeyCondition, KeyEntry, KeyState, StandingCommitment};
use scp_kel::{
    CheckStep, ContentDefect, Continuation, Discarded, EntryValidation, EntryVerdict, EventDefect,
    KeyStateSnapshot, NotOnChain, ReplayedState, StandingRootSigning, ValidatedChain, key_state_at,
    replay, validate_entry,
};

use super::chain_support::{
    Base, Error, Fixture, Recovery, Ring, current, device, digest_of, entry, f1, fixes, host,
    key_state_on, rollover_on, root_group, root_member, rotated, sha256, sign_on, signed_of,
    snapshot,
};
use super::fixtures::TestResult;

/// F1's parts: its ring, its inception, its root member, its `#active` key
/// and its two next-set members.
struct F1 {
    ring: Ring,
    base: Base,
    root: [u8; 32],
    active: [u8; 32],
    next: [[u8; 32]; 2],
}

fn setup() -> Result<F1, Error> {
    let Fixture {
        ring,
        base,
        roots,
        active,
        next,
    } = f1()?;
    let ([root], [next_0, next_1]) = (roots.as_slice(), next.as_slice()) else {
        return Err("F1 lists one root member and two next-set members".into());
    };
    Ok(F1 {
        root: *root,
        next: [*next_0, *next_1],
        ring,
        base,
        active,
    })
}

impl F1 {
    /// The commitment F1's inception fixes.
    fn incepted(&self) -> Result<StandingCommitment, Error> {
        standing(fixes(&self.ring, &self.next, 1)?)
    }

    /// The composite key the ring holds for `key_id`.
    fn composite(&self, key_id: &[u8; 32]) -> Result<&CompositePublicKey, Error> {
        self.ring.get(key_id)?.composite_key()
    }

    /// The key entry for `key_id` that `state` lists, with its role and
    /// condition.
    fn listed<'s>(state: &'s ReplayedState, key_id: &[u8; 32]) -> Result<&'s KeyEntry, Error> {
        state
            .key_state()
            .keys
            .iter()
            .find(|entry| entry.key_id == *key_id)
            .ok_or_else(|| "the replayed state lists the key".into())
    }

    /// The `public_key` R8 gives the signing entry for `key_id`: the
    /// composite key field 13 carried for it.
    fn carried(&self, key_id: &[u8; 32]) -> Result<Option<SigningPublicKey>, Error> {
        Ok(Some(SigningPublicKey::MlDsa87EcdsaP384Sha512(
            self.composite(key_id)?.clone(),
        )))
    }
}

/// The commitment a `FixesCommitment` continuation fixes.
fn standing(continuation: Continuation) -> Result<StandingCommitment, Error> {
    match continuation {
        Continuation::FixesCommitment(fixed) => Ok(StandingCommitment::Fixed(fixed)),
        Continuation::Abandons => Err("expected a fixed commitment".into()),
    }
}

/// The key list R8 derives from `entries`: each signing entry with the
/// composite key `ring` holds for its `key_id`, which is the key the
/// installing event's field 13 carried, and a `Device` entry with none.
fn keyed(ring: &Ring, entries: &[scp_kel::SnapshotEntry]) -> Result<Vec<KeyEntry>, Error> {
    entries
        .iter()
        .map(|entry| {
            Ok(KeyEntry {
                key_id: entry.key_id,
                public_key: match entry.role {
                    EntryRole::Device => None,
                    EntryRole::RootMember | EntryRole::Active | EntryRole::Host { .. } => {
                        Some(ring.get(&entry.key_id)?.public.clone())
                    }
                },
                role: entry.role,
                condition: entry.condition,
                compromised_from: entry.compromised_from,
                custody_type: entry.custody_type,
                key_algorithm: entry.key_algorithm,
            })
        })
        .collect()
}

/// The key state a snapshot and a standing commitment compose, field by
/// field, as R8 states it.
fn compose(
    ring: &Ring,
    snapshot: &KeyStateSnapshot,
    standing_commitment: StandingCommitment,
) -> Result<KeyState, Error> {
    Ok(KeyState {
        root_threshold: snapshot.root_threshold,
        keys: keyed(ring, &snapshot.keys)?,
        service_key_role: snapshot.service_key_role,
        delegator: snapshot.delegator,
        standing_commitment,
    })
}

/// The one chain and the discards of a `Valid` verdict holding exactly one
/// path.
fn valid(base: &Base, units: &[&[u8]]) -> Result<(ValidatedChain, Vec<Discarded>), Error> {
    let EntryValidation { verdict, discarded } = validate_entry(&base.identifier, units);
    let EntryVerdict::Valid { chains } = &verdict else {
        return Err(format!("{}: expected Valid, got {verdict:?}", base.name).into());
    };
    chains
        .single()
        .map(|chain| (chain.clone(), discarded))
        .ok_or_else(|| format!("{}: expected one chain", base.name).into())
}

/// The base chain, validated with no discard.
fn chain_of(base: &Base) -> Result<ValidatedChain, Error> {
    let (chain, discarded) = valid(base, &base.refs())?;
    if !discarded.is_empty() {
        return Err(format!("{}: discards {discarded:?}", base.name).into());
    }
    Ok(chain)
}

/// The replay of a base chain `validate_entry` accepts with no discard.
fn replayed(base: &Base) -> Result<(ValidatedChain, ReplayedState), Error> {
    let chain = chain_of(base)?;
    let state = replay(&chain);
    Ok((chain, state))
}

/// Asserts the identifier and the position a replayed state was read at:
/// `base`'s identifier, `at`'s head and `sequence`.
fn assert_read_at(state: &ReplayedState, base: &Base, at: &Base, sequence: u64) {
    assert_eq!(state.identifier(), base.identifier);
    assert_eq!(state.head_digest(), at.head);
    assert_eq!(state.head_sequence(), sequence);
}

/// F1's inception replays to its own snapshot with the commitment it fixes,
/// every entry carrying the composite key the inception's field 13 carried.
#[test]
fn replay_of_an_inception_is_its_key_state() -> TestResult {
    let f = setup()?;
    let (_, state) = replayed(&f.base)?;
    assert_eq!(
        state.key_state(),
        &compose(&f.ring, &f.base.snapshot, f.incepted()?)?
    );
    assert_eq!(state.standing_commitment(), &f.incepted()?);
    for key_id in [f.root, f.active] {
        assert_eq!(F1::listed(&state, &key_id)?.public_key, f.carried(&key_id)?);
    }
    assert_eq!(state.active_key(), f.composite(&f.active)?);
    assert_eq!(state.root_members().copied().collect::<Vec<_>>(), [f.root]);
    assert_read_at(&state, &f.base, &f.base, 0);
    Ok(())
}

/// [F1, a `KeyState`]: a `KeyState` replaces the snapshot and keeps the
/// inception's commitment.
#[test]
fn key_state_takes_its_snapshot_and_the_standing_commitment() -> TestResult {
    let mut f = setup()?;
    let a2 = f.ring.composite("replay-a2")?;
    let after = rotated(&f.base.snapshot, a2);
    let next = f
        .base
        .extend(&f.ring, &key_state_on(&f.ring, &f.base, after.clone())?)?;
    let (_, state) = replayed(&next)?;
    assert_eq!(state.key_state(), &compose(&f.ring, &after, f.incepted()?)?);
    let current_active: Vec<[u8; 32]> = state
        .key_state()
        .keys
        .iter()
        .filter(|entry| entry.role == EntryRole::Active && entry.condition == KeyCondition::Current)
        .map(|entry| entry.key_id)
        .collect();
    assert_eq!(current_active, vec![a2]);
    assert_eq!(state.active_key(), f.composite(&a2)?);
    assert_read_at(&state, &f.base, &next, 1);
    Ok(())
}

/// [F1, a `CommitmentRollover`]: a rollover replaces the commitment alone,
/// and the snapshot stays the inception's.
#[test]
fn rollover_takes_its_commitment_and_the_standing_snapshot() -> TestResult {
    let f = setup()?;
    let [next_0, next_1] = f.next;
    let rollover = rollover_on(
        &f.ring,
        &f.base,
        &[0],
        &[next_0],
        fixes(&f.ring, &[next_1], 1)?,
    )?;
    let rolled = f.base.extend(&f.ring, &rollover)?;
    let (chain, state) = replayed(&rolled)?;
    let fixed = standing(fixes(&f.ring, &[next_1], 1)?)?;
    assert_ne!(fixed, f.incepted()?);
    assert_eq!(
        state.key_state(),
        &compose(&f.ring, &f.base.snapshot, fixed)?
    );
    assert_read_at(&state, &f.base, &rolled, 1);

    // At the inception's digest the commitment is the inception's, whatever
    // follows.
    let at_inception = key_state_at(&chain, &f.base.head)?;
    assert_eq!(
        at_inception.key_state(),
        &compose(&f.ring, &f.base.snapshot, f.incepted()?)?
    );
    assert_read_at(&at_inception, &f.base, &f.base, 0);
    // At the head it is the replay.
    assert_eq!(key_state_at(&chain, &rolled.head)?, state);
    Ok(())
}

/// [F1, a `RootRecovery{CoSigns}`]: a `RootRecovery` replaces the whole key
/// state: K′ is installed, F1's keys are `Superseded`, and no F1 entry
/// survives `Current`. A dropped entry keeps the composite key the
/// inception's field 13 carried.
#[test]
fn root_recovery_replaces_the_whole_key_state() -> TestResult {
    let mut f = setup()?;
    let [next_0, next_1] = f.next;
    let k_prime = f.ring.composite("replay-recovery-root")?;
    let active = f.ring.composite("replay-recovery-active")?;
    let recovery = Recovery {
        ring: &f.ring,
        base: &f.base,
        signing: StandingRootSigning::CoSigns {
            standing_root_group: root_group(&[0]),
        },
        reveal: &[0],
        revealed: &[next_0],
        k_prime: &[k_prime],
        k_threshold: 1,
        active,
        continuation: fixes(&f.ring, &[next_1], 1)?,
    }
    .preimage()?;
    let after = recovery
        .key_state
        .clone()
        .ok_or("a recovery carries a snapshot")?;
    let recovered = f.base.extend(&f.ring, &recovery)?;
    let (_, state) = replayed(&recovered)?;
    let fixed = standing(fixes(&f.ring, &[next_1], 1)?)?;
    assert_eq!(state.key_state(), &compose(&f.ring, &after, fixed)?);
    assert_read_at(&state, &f.base, &recovered, 1);

    let condition =
        |key_id: [u8; 32]| F1::listed(&state, &key_id).map(|entry| (entry.role, entry.condition));
    assert_eq!(
        condition(k_prime)?,
        (EntryRole::RootMember, KeyCondition::Current)
    );
    assert_eq!(
        condition(f.root)?,
        (EntryRole::RootMember, KeyCondition::Superseded)
    );
    assert_eq!(
        condition(f.active)?,
        (EntryRole::Active, KeyCondition::Superseded)
    );
    for key_id in [k_prime, active, f.root, f.active] {
        assert_eq!(F1::listed(&state, &key_id)?.public_key, f.carried(&key_id)?);
    }
    assert_eq!(state.active_key(), f.composite(&active)?);
    assert_eq!(state.root_members().copied().collect::<Vec<_>>(), [k_prime]);
    assert_eq!(state.key_state().root_threshold, 1, "the threshold is K′'s");
    assert_ne!(state.standing_commitment(), &f.incepted()?);
    Ok(())
}

/// F1 extended by a `CommitmentRollover` that reveals its first next-set
/// member and abandons.
fn abandoned(f: &F1) -> Result<Base, Error> {
    let [next_0, _] = f.next;
    let rollover = rollover_on(&f.ring, &f.base, &[0], &[next_0], Continuation::Abandons)?;
    f.base.extend(&f.ring, &rollover)
}

/// [F1, an abandoning rollover]: the rollover leaves `Abandoned {
/// at_sequence: 1, event_digest }` standing, and at the inception's digest
/// the commitment is still `Fixed`.
#[test]
fn abandoning_rollover_replays_as_abandoned() -> TestResult {
    let f = setup()?;
    let ended = abandoned(&f)?;
    let (chain, state) = replayed(&ended)?;
    let expected = StandingCommitment::Abandoned {
        at_sequence: 1,
        event_digest: ended.head,
    };
    assert_eq!(state.standing_commitment(), &expected);
    // The rollover carries no snapshot, so the snapshot stays the
    // inception's.
    assert_eq!(
        state.key_state(),
        &compose(&f.ring, &f.base.snapshot, expected)?
    );
    assert_read_at(&state, &f.base, &ended, 1);

    let at_inception = key_state_at(&chain, &f.base.head)?;
    assert_eq!(at_inception.standing_commitment(), &f.incepted()?);
    assert!(matches!(
        at_inception.standing_commitment(),
        StandingCommitment::Fixed(_)
    ));
    Ok(())
}

/// [F1, an abandoning rollover, a `KeyState` signed by F1's root]: R4
/// discards the event after the abandonment, and the replay stays
/// `Abandoned`.
#[test]
fn event_after_abandonment_is_discarded_and_replay_stays_abandoned() -> TestResult {
    let mut f = setup()?;
    let a2 = f.ring.composite("replay-after-abandonment")?;
    let ended = abandoned(&f)?;
    let event = key_state_on(&f.ring, &ended, rotated(&ended.snapshot, a2))?;
    let after = sign_on(&f.ring, &ended, &event)?;
    let (chain, discarded) = valid(&ended, &ended.with(&after))?;
    let [discard] = discarded.as_slice() else {
        return Err(format!("expected one discard, got {discarded:?}").into());
    };
    assert_eq!(discard.served_index(), 2);
    assert_eq!(discard.read_for(), Some(2));
    assert_eq!(discard.stage(), CheckStep::Content);
    assert_eq!(
        discard.defect(),
        &EventDefect::Content {
            digest: digest_of(signed_of(&after)?),
            defect: ContentDefect::AfterAbandonment,
        }
    );
    assert_eq!(chain.head_digest(), ended.head);
    assert_eq!(
        replay(&chain).standing_commitment(),
        &StandingCommitment::Abandoned {
            at_sequence: 1,
            event_digest: ended.head,
        }
    );
    Ok(())
}

/// [F1, a `KeyState` marking `#active` compromised]: the replay keeps the
/// `Compromised` drop entry with its `compromised_from` and the composite
/// key the inception installed, beside the new `#active` key.
#[test]
fn compromised_entry_survives_replay() -> TestResult {
    let mut f = setup()?;
    let a2 = f.ring.composite("replay-compromise-a2")?;
    let keys = vec![
        root_member(f.root),
        current(a2, EntryRole::Active),
        scp_kel::SnapshotEntry {
            compromised_from: 1,
            ..entry(f.active, EntryRole::Active, KeyCondition::Compromised)
        },
    ];
    let next = f
        .base
        .extend(&f.ring, &key_state_on(&f.ring, &f.base, snapshot(keys, 1))?)?;
    let (_, state) = replayed(&next)?;
    let old = F1::listed(&state, &f.active)?;
    assert_eq!(old.role, EntryRole::Active);
    assert_eq!(old.condition, KeyCondition::Compromised);
    assert_eq!(old.compromised_from, 1);
    assert_eq!(old.public_key, f.carried(&f.active)?);
    let new = F1::listed(&state, &a2)?;
    assert_eq!(new.condition, KeyCondition::Current);
    assert_eq!(new.public_key, f.carried(&a2)?);
    assert_eq!(state.key_state().keys.len(), 3);
    assert_eq!(state.standing_commitment(), &f.incepted()?);
    assert_read_at(&state, &f.base, &next, 1);
    Ok(())
}

/// `key_state_at` refuses a digest no event of the chain carries, and a
/// digest on another chain of the same identity.
#[test]
fn key_state_at_refuses_a_digest_off_the_chain() -> TestResult {
    let mut f = setup()?;
    let x = f.ring.composite("replay-off-chain-x")?;
    let y = f.ring.composite("replay-off-chain-y")?;
    let to = |active: [u8; 32]| -> Result<Base, Error> {
        let event = key_state_on(&f.ring, &f.base, rotated(&f.base.snapshot, active))?;
        f.base.extend(&f.ring, &event)
    };
    let chain = chain_of(&to(x)?)?;
    let elsewhere = to(y)?.head;
    assert_eq!(
        key_state_at(&chain, &elsewhere),
        Err(NotOnChain { digest: elsewhere })
    );
    assert_eq!(
        key_state_at(&chain, &[0; 32]),
        Err(NotOnChain { digest: [0; 32] })
    );
    Ok(())
}

/// CONF-003 at chain level (§9.7.4.2 R8): F1 extended by a `KeyState` that
/// F1's root signs, installing a new `#active` key and dropping the old one
/// `Superseded`, replays with the old key `Superseded` and the new one the
/// state's `#active` key. The fingerprint half of CONF-003 is
/// scp-protocol's `rotation_changes_the_fingerprint`, over the one §9.11
/// construction.
#[test]
fn conf_003_rotation_replays_the_old_active_key_superseded() -> TestResult {
    let mut f = setup()?;
    let new_active = f.ring.composite("replay-conf-003-active")?;
    let rotation = snapshot(
        vec![
            root_member(f.root),
            current(new_active, EntryRole::Active),
            entry(f.active, EntryRole::Active, KeyCondition::Superseded),
        ],
        1,
    );
    let unit = sign_on(&f.ring, &f.base, &key_state_on(&f.ring, &f.base, rotation)?)?;
    let (rotated_chain, discarded) = valid(&f.base, &f.base.with(&unit))?;
    assert!(discarded.is_empty(), "{discarded:?}");
    assert_eq!(rotated_chain.head_sequence(), 1);

    let before = replay(&chain_of(&f.base)?);
    let after = replay(&rotated_chain);
    let condition = |state: &ReplayedState, key_id: &[u8; 32]| {
        F1::listed(state, key_id).map(|entry| entry.condition)
    };
    assert_eq!(condition(&before, &f.active)?, KeyCondition::Current);
    assert_eq!(condition(&after, &f.active)?, KeyCondition::Superseded);
    assert_eq!(condition(&after, &new_active)?, KeyCondition::Current);
    assert_eq!(
        F1::listed(&after, &f.active)?.public_key,
        f.carried(&f.active)?
    );
    assert_eq!(before.active_key(), f.composite(&f.active)?);
    assert_eq!(after.active_key(), f.composite(&new_active)?);
    assert_eq!(after.standing_commitment(), before.standing_commitment());
    Ok(())
}

/// Asserts every part of the state `key_state_at` read: F1's identifier,
/// the position, the composed key state and its commitment, the `#active`
/// key and the root members' `key_id`s with their count.
fn assert_whole(
    f: &F1,
    state: &ReplayedState,
    (digest, sequence): ([u8; 32], u64),
    key_state: &KeyState,
    active: &[u8; 32],
) -> TestResult {
    assert_eq!(state.identifier(), f.base.identifier);
    assert_eq!(state.head_digest(), digest);
    assert_eq!(state.head_sequence(), sequence);
    assert_eq!(state.key_state(), key_state);
    assert_eq!(state.standing_commitment(), &key_state.standing_commitment);
    assert_eq!(state.active_key(), f.composite(active)?);
    assert_eq!(state.root_members().copied().collect::<Vec<_>>(), [f.root]);
    assert_eq!(state.root_count(), 1);
    Ok(())
}

/// R8 at every position of a three-event chain: F1, then a `KeyState` that
/// rotates `#active` from A to X and lists A `Superseded`, then a `KeyState`
/// that rotates X to Y, lists X `Superseded` and omits A. At each position
/// `key_state_at` reads that position's own snapshot with the commitment
/// standing there, the inception's: the third position does not carry A
/// forward from the second, and the second is not the head's state.
/// `replay` is the last position's state.
#[test]
fn key_state_at_reads_every_position_of_a_three_event_chain() -> TestResult {
    let mut f = setup()?;
    let (a, x, y) = (
        f.active,
        f.ring.composite("replay-r8-table-x")?,
        f.ring.composite("replay-r8-table-y")?,
    );
    let to_x = snapshot(
        vec![
            root_member(f.root),
            current(x, EntryRole::Active),
            entry(a, EntryRole::Active, KeyCondition::Superseded),
        ],
        1,
    );
    let to_y = snapshot(
        vec![
            root_member(f.root),
            current(y, EntryRole::Active),
            entry(x, EntryRole::Active, KeyCondition::Superseded),
        ],
        1,
    );
    let second = f
        .base
        .extend(&f.ring, &key_state_on(&f.ring, &f.base, to_x.clone())?)?;
    let third = second.extend(&f.ring, &key_state_on(&f.ring, &second, to_y.clone())?)?;
    let chain = chain_of(&third)?;
    assert_eq!(chain.head_digest(), third.head);

    let rows = [
        ((f.base.head, 0), &f.base.snapshot, a),
        ((second.head, 1), &to_x, x),
        ((third.head, 2), &to_y, y),
    ];
    for (position, snapshot, active) in rows {
        let key_state = compose(&f.ring, snapshot, f.incepted()?)?;
        assert_whole(
            &f,
            &key_state_at(&chain, &position.0)?,
            position,
            &key_state,
            &active,
        )?;
    }
    assert_eq!(replay(&chain), key_state_at(&chain, &third.head)?);
    Ok(())
}

/// R8 over a chain listing one `Device` entry and one `Host` entry: F1,
/// then a `KeyState` installing host key H with its `host_wrap_key_id` and
/// device D's `wrapping_key_id`, whose field 13 carries H alone; then one
/// that keeps H and D and rotates `#active` to A2, carrying A2 alone; then
/// one that keeps D and A2 and retires H, carrying nothing. At every
/// position each signing entry carries the composite key its installing
/// event's field 13 carried, a key kept across later events and a dropped
/// entry included, and D carries none.
#[test]
fn replay_reads_every_key_from_the_event_that_installed_it() -> TestResult {
    let mut f = setup()?;
    let h = f.ring.composite("replay-host")?;
    let a2 = f.ring.composite("replay-device-chain-a2")?;
    let wrap = sha256(&[b"replay-host-wrap"]);
    let d = sha256(&[b"replay-device"]);
    let (root, active) = (root_member(f.root), current(f.active, EntryRole::Active));
    let enrolled = snapshot(
        vec![
            root,
            active,
            host(h, wrap, KeyCondition::Current),
            device(d, KeyCondition::Current),
        ],
        1,
    );
    let rotated_active = rotated(&enrolled, a2);
    let retired = snapshot(
        vec![
            root,
            device(d, KeyCondition::Current),
            current(a2, EntryRole::Active),
            host(h, wrap, KeyCondition::Retired),
        ],
        1,
    );
    let mut base = f.base.clone();
    let mut rows = Vec::new();
    for (after, carried) in [
        (&enrolled, vec![h]),
        (&rotated_active, vec![a2]),
        (&retired, Vec::new()),
    ] {
        let event = key_state_on(&f.ring, &base, after.clone())?;
        let field_13: Vec<&[u8]> = event
            .installed_keys
            .iter()
            .map(|key| key.as_bytes().as_slice())
            .collect();
        let expected: Vec<&[u8]> = carried
            .iter()
            .map(|key_id| Ok(f.ring.get(key_id)?.public.as_bytes()))
            .collect::<Result<_, Error>>()?;
        assert_eq!(field_13, expected);
        base = base.extend(&f.ring, &event)?;
        rows.push((base.head, after.clone()));
    }
    let chain = chain_of(&base)?;
    for (digest, after) in &rows {
        let state = key_state_at(&chain, digest)?;
        assert_eq!(state.key_state().keys, keyed(&f.ring, &after.keys)?);
        assert_eq!(F1::listed(&state, &d)?.public_key, None);
        assert_eq!(F1::listed(&state, &h)?.public_key, f.carried(&h)?);
        assert_eq!(F1::listed(&state, &f.root)?.public_key, f.carried(&f.root)?);
    }
    let head = replay(&chain);
    assert_eq!(F1::listed(&head, &h)?.condition, KeyCondition::Retired);
    assert_eq!(F1::listed(&head, &a2)?.public_key, f.carried(&a2)?);
    assert_eq!(head.active_key(), f.composite(&a2)?);
    Ok(())
}
