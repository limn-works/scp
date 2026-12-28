//! `validate_entry` on chains R3 accepts (`09-security-model.md` §9.7.4.2
//! R3): a chain ending in each event kind past F1's inception, a key state
//! signed by the root a recovery installed, every change as R10 reports it,
//! the unit-by-unit equivalence of `extend`, `prefix`, the latest
//! `RootRecovery` a chain names, and how two chains pair by their shared
//! prefix (R9).

use scp_crypto::key_id::SigningAlgorithm;
use scp_did::{
    CommitmentEntry, CustodyType, EntryRole, FixedCommitment, Identifier, KeyAlgorithm,
    KeyCondition, KeyEntry,
};
use scp_kel::{
    ChainPairing, ChangeEffect, CheckStep, Continuation, Discarded, EntryValidation, EntryVerdict,
    EventKind, EventPreimage, InceptionFields, InstalledRootSet, KeyStateSnapshot, NamedKey,
    RootRecoveryAt, SignerGroupRole, SignerGroupSpec, SnapshotEntry, StandingRootSigning,
    UnrelatedChains, ValidatedChain, ValidatedChange, pair_chains, validate_entry,
    validate_inception,
};

use super::chain_support::{
    Base, Error, Fixture, Key, Recovery, Ring, Wire, current, device, digest_of, entry, f1, f3,
    fixes, fixture, host, inception_base, key_state_on, rollover_on, root_group, root_member,
    rotated, sha256, sign_on, signed, signed_of, snapshot, unit,
};
use super::fixtures::TestResult;

/// The one chain and the discards of a `Valid` verdict holding exactly one
/// path, or the validation as an error.
pub fn valid(
    identifier: &Identifier,
    units: &[&[u8]],
) -> Result<(ValidatedChain, Vec<Discarded>), Error> {
    let EntryValidation { verdict, discarded } = validate_entry(identifier, units);
    let EntryVerdict::Valid { chains } = &verdict else {
        return Err(format!("expected Valid, got {verdict:?} with {discarded:?}").into());
    };
    chains
        .single()
        .map(|chain| (chain.clone(), discarded))
        .ok_or_else(|| format!("expected one chain, got {chains:?}").into())
}

/// The base chain, validated with no discard.
pub fn chain_of(base: &Base) -> Result<ValidatedChain, Error> {
    let (chain, discarded) = valid(&base.identifier, &base.refs())?;
    if !discarded.is_empty() {
        return Err(format!("{}: discards {discarded:?}", base.name).into());
    }
    Ok(chain)
}

/// The `key_id` of the composite key `label` seeds, which `ring` holds.
fn ring_key(ring: &Ring, label: &str) -> Result<[u8; 32], Error> {
    let key_id = Key::composite(label)?.id;
    ring.get(&key_id)?;
    Ok(key_id)
}

fn first(keys: &[[u8; 32]]) -> Result<[u8; 32], Error> {
    Ok(*keys.first().ok_or("an empty key list")?)
}

/// A one-entry commitment list at next threshold 1 whose commitment is
/// `SHA-256(label)`: no reveal in these tests opens it, so no key need
/// stand behind it.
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

/// A `KeyState` after `base`'s head that rotates `#active` to the key of
/// `label`.
fn rotation(ring: &mut Ring, base: &Base, label: &str) -> Result<EventPreimage, Error> {
    let active = ring.composite(label)?;
    key_state_on(ring, base, rotated(&base.snapshot, active))
}

/// A `CommitmentRollover` on F1 revealing its first next key, co-signed by
/// the standing root.
fn rollover(f: &Fixture, continuation: Continuation) -> Result<EventPreimage, Error> {
    rollover_on(
        &f.ring,
        &f.base,
        &[0],
        f.next.get(..1).ok_or("F1 commits to two next keys")?,
        continuation,
    )
}

/// The K′ member and `#active` key a recovery labelled `label` installs.
fn recovery_keys(ring: &mut Ring, label: &str) -> Result<([u8; 32], [u8; 32]), Error> {
    Ok((
        ring.composite(&format!("{label}-root"))?,
        ring.composite(&format!("{label}-active"))?,
    ))
}

/// A `RootRecovery` on F1 revealing its first next key, installing the
/// 1-of-1 K′ and `#active` key of `label` and fixing `fixes_to(label-next)`.
fn recovery(
    f: &mut Fixture,
    signing: StandingRootSigning,
    label: &str,
) -> Result<EventPreimage, Error> {
    let (k_prime, active) = recovery_keys(&mut f.ring, label)?;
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

fn cosigns() -> StandingRootSigning {
    StandingRootSigning::CoSigns {
        standing_root_group: root_group(&[0]),
    }
}

/// A `KeyState` on F1 that rotates `#active` and drops the old key
/// `Compromised{from: 1}`.
fn compromise(f: &mut Fixture) -> Result<EventPreimage, Error> {
    let active = f.ring.composite("compromised-active")?;
    let keys = vec![
        root_member(first(&f.roots)?),
        current(active, EntryRole::Active),
        SnapshotEntry {
            compromised_from: 1,
            ..entry(f.active, EntryRole::Active, KeyCondition::Compromised)
        },
    ];
    key_state_on(&f.ring, &f.base, snapshot(keys, 1))
}

/// Custody types for the wide fixture's eight root members and its
/// `#active` key, one of each.
const CUSTODY: [CustodyType; 9] = [
    CustodyType::Passkey,
    CustodyType::Fido2Token,
    CustodyType::Hsm,
    CustodyType::SecureEnclave,
    CustodyType::AndroidKeystore,
    CustodyType::EncryptedOfflineBackup,
    CustodyType::ShamirShares,
    CustodyType::PaperBackup,
    CustodyType::Software,
];

/// An inception with eight root members at threshold 1, signed by index 0,
/// and an `#active` key, each held in a different custody type.
fn wide() -> Result<Fixture, Error> {
    let mut ring = Ring::new();
    let roots = (0..8)
        .map(|n| ring.composite(&format!("wide-root-{n}")))
        .collect::<Result<Vec<_>, _>>()?;
    let active = ring.composite("wide-active")?;
    let mut keys: Vec<SnapshotEntry> = roots.iter().map(|key_id| root_member(*key_id)).collect();
    keys.push(current(active, EntryRole::Active));
    for (listed, custody_type) in keys.iter_mut().zip(CUSTODY) {
        listed.custody_type = custody_type;
    }
    let key_state = snapshot(keys, 1);
    let preimage = EventPreimage::inception(InceptionFields {
        root_group: root_group(&[0]),
        installed_keys: ring.installed_by(None, &key_state)?,
        key_state,
        continuation: fixes_to("wide-next"),
    });
    let base = inception_base("wide", &ring, &preimage)?;
    Ok(Fixture {
        ring,
        base,
        roots,
        active,
        next: Vec::new(),
    })
}

/// A `KeyState` on the wide fixture that rotates `#active` to a new
/// `Software` key.
fn wide_rotation(w: &mut Fixture) -> Result<EventPreimage, Error> {
    let active = w.ring.composite("wide-rotated-active")?;
    let mut after = rotated(&w.base.snapshot, active);
    for listed in &mut after.keys {
        if listed.key_id == active {
            listed.custody_type = CustodyType::Software;
        }
    }
    key_state_on(&w.ring, &w.base, after)
}

/// `base` extended by `preimage`, named `name`.
fn extended(
    ring: &Ring,
    base: &Base,
    name: &'static str,
    preimage: &EventPreimage,
) -> Result<Base, Error> {
    let mut next = base.extend(ring, preimage)?;
    next.name = name;
    Ok(next)
}

/// A chain ending in each event kind past an inception: F1 then a
/// `KeyState`, a `CommitmentRollover`, a co-signed `RootRecovery`, a
/// `RootRecovery` whose root is lost, an abandoning rollover, and a
/// `KeyState` that drops a key `Compromised`, and the wide fixture then a
/// `KeyState`.
fn chains() -> Result<Vec<Base>, Error> {
    let mut f = f1()?;
    let rotated_once = rotation(&mut f.ring, &f.base, "rotation-active")?;
    let rolled = rollover(&f, fixes_to("rollover-next"))?;
    let cosigned = recovery(&mut f, cosigns(), "recovery-cosigns")?;
    let lost = recovery(&mut f, StandingRootSigning::Lost, "recovery-lost")?;
    let abandoned = rollover(&f, Continuation::Abandons)?;
    let compromised = compromise(&mut f)?;
    let mut w = wide()?;
    let wide_rotated = wide_rotation(&mut w)?;
    Ok(vec![
        f.base.clone(),
        extended(&f.ring, &f.base, "F1,KeyState", &rotated_once)?,
        extended(&f.ring, &f.base, "F1,CommitmentRollover", &rolled)?,
        extended(&f.ring, &f.base, "F1,RootRecovery{CoSigns}", &cosigned)?,
        extended(&f.ring, &f.base, "F1,RootRecovery{Lost}", &lost)?,
        extended(&f.ring, &f.base, "F1,abandoning rollover", &abandoned)?,
        extended(&f.ring, &f.base, "F1,Compromised", &compromised)?,
        w.base.clone(),
        extended(&w.ring, &w.base, "wide,KeyState", &wide_rotated)?,
    ])
}

fn assert_head(base: &Base) -> TestResult {
    let chain = chain_of(base)?;
    let last = base.units.last().ok_or("no unit")?;
    assert_eq!(
        chain.head_digest(),
        digest_of(signed_of(last)?),
        "{}",
        base.name
    );
    assert_eq!(chain.head_digest(), base.head, "{}", base.name);
    assert_eq!(chain.head_sequence(), base.len() - 1, "{}", base.name);
    assert_eq!(chain.identifier(), base.identifier, "{}", base.name);
    Ok(())
}

#[test]
fn chains_of_every_event_kind_are_valid() -> TestResult {
    for base in chains()? {
        assert_head(&base)?;
    }
    Ok(())
}

/// `09-security-model.md` §9.7.1, "The class reads that entry wherever on
/// the chain it sits": the chain records the `Compromised{from: 1}` entry
/// for F1's `#active` and answers it with a `KeyState` standing above it,
/// where the head snapshot no longer names that key; a prefix before the
/// dropping event records none, and no other key reads as compromised.
#[test]
fn a_compromised_entry_is_found_below_the_head() -> TestResult {
    let mut f = f1()?;
    let dropping = compromise(&mut f)?;
    let base = f.base.extend(&f.ring, &dropping)?;
    let new_active = f.ring.composite("compromised-active")?;
    let above = snapshot(
        vec![
            root_member(first(&f.roots)?),
            current(new_active, EntryRole::Active),
        ],
        1,
    );
    let next = sign_on(&f.ring, &base, &key_state_on(&f.ring, &base, above)?)?;
    let (chain, discarded) = valid(&base.identifier, &base.with(&next))?;
    assert!(discarded.is_empty(), "{discarded:?}");
    assert_eq!(chain.head_sequence(), 2);
    assert_eq!(chain.compromised_from(&f.active), Some(1));
    assert_eq!(chain.compromised_from(&new_active), None);
    assert_eq!(
        chain
            .prefix(1)
            .ok_or("no prefix")?
            .compromised_from(&f.active),
        Some(1)
    );
    assert_eq!(
        chain
            .prefix(0)
            .ok_or("no prefix")?
            .compromised_from(&f.active),
        None
    );
    assert_eq!(chain_of(&f.base)?.compromised_from(&f.active), None);
    Ok(())
}

/// A co-signed `RootRecovery` on F1 and a `KeyState` on it that K′ signs,
/// with that `KeyState`'s preimage.
fn recovered_then_key_state(f: &mut Fixture, label: &str) -> Result<(Base, EventPreimage), Error> {
    let preimage = recovery(f, cosigns(), label)?;
    let recovered = f.base.extend(&f.ring, &preimage)?;
    let key_state = rotation(&mut f.ring, &recovered, &format!("{label}-then-active"))?;
    Ok((recovered, key_state))
}

/// The root a `RootRecovery` installs anchors the next event: K′ signs a
/// key state after the recovery, and F1's root signs nothing there.
#[test]
fn recovery_root_anchors_the_next_event() -> TestResult {
    let mut f = f1()?;
    let (base, key_state) = recovered_then_key_state(&mut f, "anchor")?;
    let signed_by_k_prime = sign_on(&f.ring, &base, &key_state)?;
    let fields = Wire::of(&key_state).fields();
    let (chain, discarded) = valid(&base.identifier, &base.with(&signed_by_k_prime))?;
    assert!(discarded.is_empty(), "{discarded:?}");
    assert_eq!(chain.head_digest(), digest_of(&signed(&fields)));
    assert_eq!(chain.head_sequence(), 2);

    let old_root = f.ring.get(&first(&f.roots)?)?;
    let signed_by_old_root = unit(
        &fields,
        &[(SigningAlgorithm::MlDsa87EcdsaP384Sha512, Some(old_root))],
    )?;
    let (chain, discarded) = valid(&base.identifier, &base.with(&signed_by_old_root))?;
    assert_eq!(chain.head_digest(), base.head);
    let [discard] = discarded.as_slice() else {
        return Err(format!("{discarded:?}").into());
    };
    assert_eq!(discard.stage(), CheckStep::VerifiedCount);
    assert_eq!(discard.served_index(), 2);
    assert_eq!(discard.read_for(), Some(2));
    Ok(())
}

/// F1 then three `KeyState`s that list a host key, rotate it to a second
/// host key with a second host wrapping key, and list a device wrapping
/// key: host keys, host wrapping keys and a device key enter the chain at
/// three positions, so the comparison covers what `prefix` truncates.
fn hosts_rotated(f: &mut Fixture) -> Result<Base, Error> {
    let first_host = f.ring.composite("hosts-first")?;
    let second_host = f.ring.composite("hosts-second")?;
    let first_wrap = sha256(&[b"hosts-first-wrap"]);
    let second_wrap = sha256(&[b"hosts-second-wrap"]);
    let operational = f.base.snapshot.keys.clone();
    let with = |extra: &[SnapshotEntry]| KeyStateSnapshot {
        keys: [operational.as_slice(), extra].concat(),
        ..f.base.snapshot.clone()
    };
    let steps = [
        with(&[host(first_host, first_wrap, KeyCondition::Current)]),
        with(&[
            host(second_host, second_wrap, KeyCondition::Current),
            host(first_host, first_wrap, KeyCondition::Superseded),
        ]),
        with(&[
            host(second_host, second_wrap, KeyCondition::Current),
            device(sha256(&[b"hosts-device"]), KeyCondition::Current),
        ]),
    ];
    let mut base = f.base.clone();
    for step in steps {
        base = base.extend(&f.ring, &key_state_on(&f.ring, &base, step)?)?;
    }
    base.name = "F1,hosts";
    Ok(base)
}

/// `extend` unit by unit reaches the chain `validate_entry` returns, and
/// `prefix(p)` is the whole chain the first `p + 1` units validate to, for
/// every `p`.
#[test]
fn extend_and_prefix_agree_with_validate_entry() -> TestResult {
    let mut f = f1()?;
    let (recovered, key_state) = recovered_then_key_state(&mut f, "three")?;
    let three = extended(&f.ring, &recovered, "F1,RootRecovery,KeyState", &key_state)?;
    let mut bases = chains()?;
    bases.push(three);
    bases.push(hosts_rotated(&mut f)?);
    for base in bases {
        let whole = chain_of(&base)?;
        let first = base.units.first().ok_or("no inception")?;
        let mut chain = chain_of(&Base {
            units: vec![first.clone()],
            ..base.clone()
        })?;
        for unit in base.units.iter().skip(1) {
            chain = chain
                .extend(unit)
                .map_err(|(_, discarded)| format!("{discarded:?}"))?;
        }
        assert_eq!(chain, whole, "{}", base.name);
        for p in 0..base.len() {
            let kept = usize::try_from(p + 1)?;
            let truncated = Base {
                units: base.units.get(..kept).ok_or("short")?.to_vec(),
                ..base.clone()
            };
            assert_eq!(
                whole.prefix(p),
                Some(chain_of(&truncated)?),
                "{} at {p}",
                base.name
            );
        }
        assert_eq!(whole.prefix(base.len()), None, "{}", base.name);
    }
    Ok(())
}

/// A chain whose head is a `RootRecovery` names that event's sequence and
/// digest, a `KeyState` above it leaves the latest recovery named, and the
/// prefix at the inception names none (§9.7.1, "`recovered_at`").
#[test]
fn latest_root_recovery_at_names_the_recovery_event() -> TestResult {
    let mut f = f1()?;
    let (recovered, key_state) = recovered_then_key_state(&mut f, "latest")?;
    let last = recovered.units.last().ok_or("no recovery unit")?;
    let named = Some(RootRecoveryAt {
        sequence: 1,
        digest: sha256(&[signed_of(last)?]),
    });
    let chain = chain_of(&recovered)?;
    assert_eq!(chain.latest_root_recovery_at(), named);
    assert_eq!(
        chain
            .prefix(0)
            .ok_or("no prefix")?
            .latest_root_recovery_at(),
        None
    );
    let above = recovered.extend(&f.ring, &key_state)?;
    assert_eq!(chain_of(&above)?.latest_root_recovery_at(), named);
    Ok(())
}

/// R9: "An event is identified by its preimage digest, and every comparison
/// reads that digest and never the bytes". Two recoveries on F1 diverge
/// past the inception they share, a chain pairs with its own prefix in
/// either order, two byte-different copies of one event pair as identical,
/// and chains of two identifiers share no prefix.
#[test]
fn pair_chains_reads_the_shared_prefix_by_digest() -> TestResult {
    let mut f = f1()?;
    let cosigned_preimage = recovery(&mut f, cosigns(), "pair-cosigns")?;
    let lost_preimage = recovery(&mut f, StandingRootSigning::Lost, "pair-lost")?;
    let cosigned = chain_of(&f.base.extend(&f.ring, &cosigned_preimage)?)?;
    let lost = chain_of(&f.base.extend(&f.ring, &lost_preimage)?)?;
    let inception = chain_of(&f.base)?;

    let ChainPairing::Diverged(divergence) = pair_chains(&cosigned, &lost)? else {
        return Err("two recoveries at position 1 diverge".into());
    };
    assert_eq!(divergence.shared_prefix_head, f.base.head);
    assert_eq!(divergence.fork_position, 1);
    assert_eq!(pair_chains(&cosigned, &cosigned)?, ChainPairing::Identical);
    assert_eq!(
        pair_chains(&inception, &lost)?,
        ChainPairing::LeftPrefixOfRight
    );
    assert_eq!(
        pair_chains(&lost, &inception)?,
        ChainPairing::RightPrefixOfLeft
    );

    // The composite signature is randomized, so two signings of one
    // preimage are two copies of one event.
    let key_state = rotation(&mut f.ring, &f.base, "pair-copies-active")?;
    let one = sign_on(&f.ring, &f.base, &key_state)?;
    let two = sign_on(&f.ring, &f.base, &key_state)?;
    assert_ne!(one, two);
    assert_eq!(signed_of(&one)?, signed_of(&two)?);
    let (one, _) = valid(&f.base.identifier, &f.base.with(&one))?;
    let (two, _) = valid(&f.base.identifier, &f.base.with(&two))?;
    assert_ne!(one, two);
    assert_eq!(pair_chains(&one, &two)?, ChainPairing::Identical);

    let other = fixture("pair-other", &["root"], 1, &[0], &["next"], 1)?;
    let other = chain_of(&other.base)?;
    assert_eq!(
        pair_chains(&inception, &other),
        Err(UnrelatedChains {
            left: f.base.identifier,
            right: other.identifier(),
        })
    );
    Ok(())
}

/// The key entry an event's change reports for `listed`: its snapshot
/// entry with the public key of its `key_id`, `None` on a `Device` entry.
fn reported(ring: &Ring, listed: SnapshotEntry) -> Result<KeyEntry, Error> {
    let public_key = if listed.is_signing() {
        Some(ring.get(&listed.key_id)?.public.clone())
    } else {
        None
    };
    Ok(KeyEntry {
        key_id: listed.key_id,
        public_key,
        role: listed.role,
        condition: listed.condition,
        compromised_from: listed.compromised_from,
        custody_type: listed.custody_type,
        key_algorithm: listed.key_algorithm,
    })
}

fn reported_all(ring: &Ring, listed: &[SnapshotEntry]) -> Result<Vec<KeyEntry>, Error> {
    listed.iter().map(|one| reported(ring, *one)).collect()
}

/// A group of `role` over `members` at indices 0 upward, at `threshold`,
/// naming `indices`.
fn group_of(
    ring: &Ring,
    role: SignerGroupRole,
    members: &[[u8; 32]],
    threshold: u32,
    indices: &[u8],
) -> Result<SignerGroupSpec, Error> {
    Ok(SignerGroupSpec {
        role,
        threshold,
        key_set: members
            .iter()
            .enumerate()
            .map(|(index, key_id)| {
                Ok(NamedKey {
                    index: u8::try_from(index)?,
                    key: ring.get(key_id)?.public.clone(),
                })
            })
            .collect::<Result<_, Error>>()?,
        indices: indices.to_vec(),
    })
}

const fn root_of(members: Vec<[u8; 32]>, threshold: u32) -> InstalledRootSet {
    InstalledRootSet { members, threshold }
}

/// What a test states about one change.
struct Expected {
    name: &'static str,
    signers: Vec<SignerGroupSpec>,
    effect: ChangeEffect,
}

fn assert_change(change: &ValidatedChange, signed: &[u8], expected: &Expected) {
    let name = expected.name;
    assert_eq!(change.preimage(), signed, "{name}");
    assert_eq!(change.digest(), sha256(&[signed]), "{name}");
    assert_eq!(change.signers(), expected.signers.as_slice(), "{name}");
    assert_eq!(change.effect(), &expected.effect, "{name}");
}

/// R10 on a change: `validate_change` on `chain` reports the digest, every
/// signer group's key set and the effect the test states, for the
/// unsigned candidate `preimage`.
fn check_change(
    chain: &ValidatedChain,
    preimage: &EventPreimage,
    expected: &Expected,
) -> TestResult {
    let signed = signed(&Wire::of(preimage).fields());
    let change = chain
        .validate_change(&signed)
        .map_err(|discard| format!("{}: {discard:?}", expected.name))?;
    assert_change(&change, &signed, expected);
    Ok(())
}

/// What F1's change at sequence 1 does.
struct OnF1<'r> {
    ring: &'r Ring,
    root: [u8; 32],
    kind: EventKind,
    installed: Vec<SnapshotEntry>,
    dropped: Vec<SnapshotEntry>,
    continuation: Option<Continuation>,
    root_after: InstalledRootSet,
}

impl OnF1<'_> {
    fn effect(self) -> Result<ChangeEffect, Error> {
        Ok(ChangeEffect {
            kind: self.kind,
            sequence: 1,
            installed_keys: reported_all(self.ring, &self.installed)?,
            dropped_keys: reported_all(self.ring, &self.dropped)?,
            continuation: self.continuation,
            root_before: Some(root_of(vec![self.root], 1)),
            root_after: self.root_after,
        })
    }
}

/// What a `RootRecovery` on F1 labelled `label` reports: the reveal group,
/// the K′ group and, where `cosigned`, the standing-root group; K′ and its
/// `#active` key installed, F1's root member and `#active` key dropped
/// `Superseded`.
fn recovered(f: &Fixture, label: &str, cosigned: bool) -> Result<Expected, Error> {
    let ring = &f.ring;
    let root = first(&f.roots)?;
    let k_prime = ring_key(ring, &format!("{label}-root"))?;
    let active = ring_key(ring, &format!("{label}-active"))?;
    let mut signers = vec![
        group_of(ring, SignerGroupRole::Reveal, &[first(&f.next)?], 1, &[0])?,
        group_of(ring, SignerGroupRole::ReplacementRoot, &[k_prime], 1, &[0])?,
    ];
    if cosigned {
        signers.push(group_of(
            ring,
            SignerGroupRole::StandingRoot,
            &[root],
            1,
            &[0],
        )?);
    }
    Ok(Expected {
        name: "RootRecovery",
        signers,
        effect: OnF1 {
            ring,
            root,
            kind: EventKind::RootRecovery,
            installed: vec![root_member(k_prime), current(active, EntryRole::Active)],
            dropped: vec![
                entry(root, EntryRole::RootMember, KeyCondition::Superseded),
                entry(f.active, EntryRole::Active, KeyCondition::Superseded),
            ],
            continuation: Some(fixes_to(&format!("{label}-next"))),
            root_after: root_of(vec![k_prime], 1),
        }
        .effect()?,
    })
}

/// R10 on each change past F1's inception, one of each kind, each checked
/// unsigned against F1's inception chain.
#[test]
fn every_change_reports_its_signers_and_effect() -> TestResult {
    let mut f = f1()?;
    let root = first(&f.roots)?;
    let next = first(&f.next)?;
    let rotated_once = rotation(&mut f.ring, &f.base, "change-rotation-active")?;
    let rolled = rollover(&f, fixes_to("change-rollover-next"))?;
    let cosigned = recovery(&mut f, cosigns(), "change-cosigns")?;
    let lost = recovery(&mut f, StandingRootSigning::Lost, "change-lost")?;
    let abandoned = rollover(&f, Continuation::Abandons)?;
    let compromised = compromise(&mut f)?;
    let ring = &f.ring;
    let root_group_of = group_of(ring, SignerGroupRole::Root, &[root], 1, &[0])?;
    let reveal = group_of(ring, SignerGroupRole::Reveal, &[next], 1, &[0])?;
    let standing = group_of(ring, SignerGroupRole::StandingRoot, &[root], 1, &[0])?;
    let active_superseded = entry(f.active, EntryRole::Active, KeyCondition::Superseded);
    let on_f1 = |kind, installed, dropped, continuation, root_after| {
        OnF1 {
            ring,
            root,
            kind,
            installed,
            dropped,
            continuation,
            root_after,
        }
        .effect()
    };
    let rotated_active = ring_key(ring, "change-rotation-active")?;
    let compromised_active = ring_key(ring, "compromised-active")?;
    let root_kept = root_of(vec![root], 1);
    let cases = [
        (
            &rotated_once,
            Expected {
                name: "KeyState",
                signers: vec![root_group_of.clone()],
                effect: on_f1(
                    EventKind::KeyState,
                    vec![current(rotated_active, EntryRole::Active)],
                    vec![active_superseded],
                    None,
                    root_kept.clone(),
                )?,
            },
        ),
        (
            &rolled,
            Expected {
                name: "CommitmentRollover",
                signers: vec![reveal.clone(), standing.clone()],
                effect: on_f1(
                    EventKind::CommitmentRollover,
                    vec![],
                    vec![],
                    Some(fixes_to("change-rollover-next")),
                    root_kept.clone(),
                )?,
            },
        ),
        (&cosigned, recovered(&f, "change-cosigns", true)?),
        (&lost, recovered(&f, "change-lost", false)?),
        (
            &abandoned,
            Expected {
                name: "abandoning rollover",
                signers: vec![reveal, standing],
                effect: on_f1(
                    EventKind::CommitmentRollover,
                    vec![],
                    vec![],
                    Some(Continuation::Abandons),
                    root_kept.clone(),
                )?,
            },
        ),
        (
            &compromised,
            Expected {
                name: "Compromised",
                signers: vec![root_group_of],
                effect: on_f1(
                    EventKind::KeyState,
                    vec![current(compromised_active, EntryRole::Active)],
                    vec![SnapshotEntry {
                        compromised_from: 1,
                        ..entry(f.active, EntryRole::Active, KeyCondition::Compromised)
                    }],
                    None,
                    root_kept,
                )?,
            },
        ),
    ];
    let chain = chain_of(&f.base)?;
    for (preimage, expected) in cases {
        check_change(&chain, preimage, &expected)?;
    }
    Ok(())
}

/// `validate_inception` on F1's inception and on the wide fixture's
/// inception reports the digest, the root group's key set and the effect:
/// every key each inception lists, installed, with its own custody type.
#[test]
fn every_inception_reports_its_signers_and_effect() -> TestResult {
    let f = f1()?;
    let w = wide()?;
    for (name, fixture, continuation) in [
        ("F1", &f, fixes(&f.ring, &f.next, 1)?),
        ("wide", &w, fixes_to("wide-next")),
    ] {
        let unit = fixture.base.units.first().ok_or("no inception")?;
        let signed = signed_of(unit)?;
        let expected = Expected {
            name,
            signers: vec![group_of(
                &fixture.ring,
                SignerGroupRole::Root,
                &fixture.roots,
                1,
                &[0],
            )?],
            effect: ChangeEffect {
                kind: EventKind::Inception,
                sequence: 0,
                installed_keys: reported_all(&fixture.ring, &fixture.base.snapshot.keys)?,
                dropped_keys: vec![],
                continuation: Some(continuation),
                root_before: None,
                root_after: root_of(fixture.roots.clone(), 1),
            },
        };
        let change =
            validate_inception(signed).map_err(|refusal| format!("{name}: {refusal:?}"))?;
        assert_change(&change, signed, &expected);
    }
    assert_eq!(
        w.base
            .snapshot
            .keys
            .iter()
            .map(|listed| listed.custody_type)
            .collect::<Vec<_>>(),
        CUSTODY.to_vec()
    );
    Ok(())
}

/// A `KeyState` on F3's 2-of-3 root, signed by two members, that rotates
/// `#active`. R10 reports the group's threshold and both named indices, and
/// the key it installs and the key it drops.
#[test]
fn a_two_of_three_rotation_reports_its_signers_and_keys() -> TestResult {
    let mut f = f3()?;
    let mut preimage = rotation(&mut f.ring, &f.base, "f3-two-of-three-active")?;
    preimage.signer_groups = vec![root_group(&[0, 1])];
    let new_active = ring_key(&f.ring, "f3-two-of-three-active")?;
    let unit = sign_on(&f.ring, &f.base, &preimage)?;
    let (chain, discarded) = valid(&f.base.identifier, &f.base.with(&unit))?;
    assert!(discarded.is_empty(), "{discarded:?}");
    assert_eq!(chain.head_digest(), digest_of(signed_of(&unit)?));
    let change = chain_of(&f.base)?
        .validate_change(signed_of(&unit)?)
        .map_err(|discard| format!("{discard:?}"))?;
    let signers = group_of(&f.ring, SignerGroupRole::Root, &f.roots, 2, &[0, 1])?;
    assert_eq!(change.signers(), [signers].as_slice());
    let effect = change.effect();
    assert_eq!(
        effect.installed_keys,
        vec![reported(&f.ring, current(new_active, EntryRole::Active))?]
    );
    assert_eq!(
        effect.dropped_keys,
        vec![reported(
            &f.ring,
            entry(f.active, EntryRole::Active, KeyCondition::Superseded)
        )?]
    );
    Ok(())
}
