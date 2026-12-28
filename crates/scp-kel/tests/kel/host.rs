//! The host role (`09-security-model.md` §9.7.4.2, "Key role", the
//! key-state snapshot's order, field 13 and **Installation**;
//! `05-contexts.md` §5.16.5, "Host key"): the 76-byte `Host` entry the codec
//! writes and reads, and R3's rules over `Host` entries, their composite host
//! keys and their `host_wrap_key_id`s.
//!
//! Every host key is a composite key whose seed is `SHA-256(label)`, carried
//! by the installing event's field 13, and every `host_wrap_key_id` is
//! `SHA-256(label)`, standing for a host wrapping key's `wrapping_key_id`
//! (§9.5). Every expected value is computed here; none is a value scp-kel
//! produced.

use scp_did::{
    CommitmentEntry, CustodyType, EntryRole, FixedCommitment, KeyAlgorithm, KeyCondition, KeyEntry,
    KeyRole,
};
use scp_kel::{
    BodyError, BodyField, CheckStep, ContentDefect, Continuation, DecodeError, Discarded,
    EntryValidation, EntryVerdict, EventDefect, EventPreimage, InceptionFields, KeyStateSnapshot,
    SnapshotEntry, ValidatedChain, decode_preimage, encode_preimage, replay, validate_entry,
};

use crate::chain_support::{
    Base, ENTRY_LEN, ENTRY_ROLE, Error, Fixture, HOST_ENTRY_LEN, Ring, be32, current, digest_of,
    f1, fixes, host, inception_base, key_state_on, rollover_on, root_group, root_member, rotated,
    sha256, sign_on, signed_of, snapshot,
};
use crate::fixtures::TestResult;

/// Where field 10 starts in a `KeyState`'s field bytes naming one root
/// index: fields 1 to 5 (74 bytes), field 6 (`BE32(1) ‖ 0x00`), field 7
/// (`BE32(1) ‖ 0x01`), and the four-byte sentinels of fields 8 and 9.
const KEY_STATE_SNAPSHOT_AT: usize = 74 + 5 + 5 + 4 + 4;

/// §9.7.4.2 "Key role": `Host` is `0x03` and `Active` `0x02`.
const HOST_BYTE: u8 = 0x03;
const ACTIVE_BYTE: u8 = 0x02;

/// `SCP-PREROTATION-COMMITMENT-V1:`, the commitment construction's
/// separator (§9.7.4.2 definitions).
const COMMITMENT_SEPARATOR: &[u8] = b"SCP-PREROTATION-COMMITMENT-V1:";

/// A host key's `key_id` and its host wrapping key's `wrapping_key_id`.
#[derive(Clone, Copy)]
struct Pair {
    key: [u8; 32],
    wrap: [u8; 32],
}

impl Pair {
    const fn entry(self, condition: KeyCondition) -> SnapshotEntry {
        host(self.key, self.wrap, condition)
    }
}

/// F1 with three host pairs and a second `#active` key in its ring.
struct Chain {
    ring: Ring,
    base: Base,
    next: Vec<[u8; 32]>,
    root: SnapshotEntry,
    active: SnapshotEntry,
    /// A second `#active` key no event lists yet.
    a2: [u8; 32],
    h1: Pair,
    h2: Pair,
    h3: Pair,
}

fn setup() -> Result<Chain, Error> {
    let Fixture {
        mut ring,
        base,
        roots,
        active,
        next,
    } = f1()?;
    let [root] = roots.as_slice() else {
        return Err("F1 lists one root member".into());
    };
    let root = root_member(*root);
    let mut pair = |n: u8| -> Result<Pair, Error> {
        Ok(Pair {
            key: ring.composite(&format!("host-{n}"))?,
            wrap: sha256(&[format!("host-wrap-{n}").as_bytes()]),
        })
    };
    let (h1, h2, h3) = (pair(1)?, pair(2)?, pair(3)?);
    let a2 = ring.composite("host-active-2")?;
    Ok(Chain {
        ring,
        base,
        next,
        root,
        active: current(active, EntryRole::Active),
        a2,
        h1,
        h2,
        h3,
    })
}

impl Chain {
    /// A `KeyState` after `base`'s head listing `keys` at root threshold 1,
    /// field 13 carrying the composite keys it installs.
    fn event(&self, base: &Base, keys: Vec<SnapshotEntry>) -> Result<EventPreimage, Error> {
        key_state_on(&self.ring, base, snapshot(keys, 1))
    }

    /// `base` extended by a `KeyState` listing `keys`.
    fn extended(&self, base: &Base, keys: Vec<SnapshotEntry>) -> Result<Base, Error> {
        base.extend(&self.ring, &self.event(base, keys)?)
    }

    /// A `KeyState` unit on `base`, signed by its root, whose snapshot is an
    /// empty one with `edit` applied; field 13 follows the edited snapshot.
    fn unit(
        &self,
        base: &Base,
        edit: impl FnOnce(&mut KeyStateSnapshot),
    ) -> Result<Vec<u8>, Error> {
        let mut after = snapshot(Vec::new(), 1);
        edit(&mut after);
        sign_on(&self.ring, base, &key_state_on(&self.ring, base, after)?)
    }

    /// Runs a row on `base` whose `KeyState` lists `keys`, expecting
    /// `defect`.
    fn rejects(
        &self,
        name: &'static str,
        base: &Base,
        keys: Vec<SnapshotEntry>,
        defect: ContentDefect,
    ) -> TestResult {
        let unit = self.unit(base, |after| after.keys = keys)?;
        rejects_unit(name, base, &unit, defect)
    }

    /// The `KeyState` on F1 installing H1 and H2 `Current`.
    fn two_hosts_event(&self) -> Result<EventPreimage, Error> {
        self.event(
            &self.base,
            vec![
                self.root,
                self.active,
                self.h1.entry(KeyCondition::Current),
                self.h2.entry(KeyCondition::Current),
            ],
        )
    }

    /// F1 extended by [`two_hosts_event`](Self::two_hosts_event).
    fn two_hosts(&self) -> Result<Base, Error> {
        self.base.extend(&self.ring, &self.two_hosts_event()?)
    }

    /// `two_hosts` extended by an event that keeps root, `#active` and H2
    /// and drops H1 as `dropped`.
    fn h1_dropped(&self, dropped: KeyCondition) -> Result<Base, Error> {
        let from = u64::from(dropped == KeyCondition::Compromised);
        self.extended(
            &self.two_hosts()?,
            vec![
                self.root,
                self.active,
                self.h2.entry(KeyCondition::Current),
                SnapshotEntry {
                    compromised_from: from,
                    ..self.h1.entry(dropped)
                },
            ],
        )
    }

    /// F1 extended by a `KeyState` that installs `#active` A2 and drops F1's
    /// `#active` as `dropped`.
    fn active_rotated(&self, dropped: KeyCondition) -> Result<Base, Error> {
        let from = u64::from(dropped == KeyCondition::Compromised);
        self.extended(
            &self.base,
            vec![
                self.root,
                current(self.a2, EntryRole::Active),
                SnapshotEntry {
                    condition: dropped,
                    compromised_from: from,
                    ..self.active
                },
            ],
        )
    }

    /// The keys every lifecycle row keeps: root, `#active` and H2.
    fn kept(&self) -> Vec<SnapshotEntry> {
        vec![self.root, self.active, self.h2.entry(KeyCondition::Current)]
    }

    /// Root and H2 kept, A2 installed, and the old `#active` dropped
    /// `Superseded`: an event where the one key installed is `#active`.
    fn active_replaced(&self) -> Vec<SnapshotEntry> {
        vec![
            self.root,
            self.h2.entry(KeyCondition::Current),
            current(self.a2, EntryRole::Active),
            SnapshotEntry {
                condition: KeyCondition::Superseded,
                ..self.active
            },
        ]
    }

    /// `two_hosts` extended by an event listing `keys`, which replay lists
    /// at its head with each signing key's composite key.
    fn lifecycle(&self, keys: &[SnapshotEntry]) -> TestResult {
        let next = self.extended(&self.two_hosts()?, keys.to_vec())?;
        assert_eq!(replayed_keys(&next)?, keyed(&self.ring, keys)?);
        Ok(())
    }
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

/// The key list replay derives at `base`'s head.
fn replayed_keys(base: &Base) -> Result<Vec<KeyEntry>, Error> {
    Ok(replay(&chain_of(base)?).key_state().keys.clone())
}

/// The key list R8 derives from `entries`: each signing entry with the
/// composite key `ring` holds for its `key_id`, which is the key the
/// installing event's field 13 carried, and a `Device` entry with none.
fn keyed(ring: &Ring, entries: &[SnapshotEntry]) -> Result<Vec<KeyEntry>, Error> {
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

/// `validate_entry` over `base` and `unit` keeps `base`'s chain and
/// discards `unit` at the next position, at step 8, with `defect`; `extend`
/// returns the same defect.
fn rejects_unit(name: &str, base: &Base, unit: &[u8], defect: ContentDefect) -> TestResult {
    let (chain, discarded) = valid(base, &base.with(unit))?;
    let own = chain_of(base)?;
    assert_eq!(chain, own, "{name}");
    let [discard] = discarded.as_slice() else {
        return Err(format!("{name}: discards {discarded:?}").into());
    };
    let position = base.len();
    assert_eq!(discard.served_index(), usize::try_from(position)?, "{name}");
    assert_eq!(discard.read_for(), Some(position), "{name}");
    assert_eq!(discard.stage(), CheckStep::Content, "{name}: {discard:?}");
    let expected = EventDefect::Content {
        digest: digest_of(signed_of(unit)?),
        defect,
    };
    assert_eq!(discard.defect(), &expected, "{name}");
    match own.clone().extend(unit) {
        Ok(_) => Err(format!("{name}: extend accepted the unit").into()),
        Err((back, extended)) => {
            assert_eq!(back, own, "{name}");
            assert_eq!(extended.defect(), &expected, "{name}");
            Ok(())
        }
    }
}

/// §9.7.4.2: "44 bytes for every role but `Host` and 76 bytes for a `Host`
/// entry", the `Host` entry "then carries its `host_wrap_key_id`". A
/// `KeyState` listing two `Host` entries after F1's root and `#active`
/// encodes each host entry's role byte `0x03` at entry offset 32 and its
/// `host_wrap_key_id` at offsets 44 to 76, the service-key role follows the
/// second host entry, field 13 carries the two host keys in snapshot order,
/// and the codec reads those bytes back as the two `Host` entries.
#[test]
fn a_host_entry_encodes_as_76_bytes_with_its_wrap_key_id_after_the_algorithm() -> TestResult {
    let c = setup()?;
    let preimage = c.two_hosts_event()?;
    let encoded = encode_preimage(&preimage)?;
    let fields = encoded.fields();
    assert_eq!(
        fields.get(KEY_STATE_SNAPSHOT_AT..KEY_STATE_SNAPSHOT_AT + 8),
        Some([be32(1), be32(4)].concat().as_slice())
    );
    let admin = KEY_STATE_SNAPSHOT_AT + 8 + ENTRY_LEN + ENTRY_LEN;
    let member = admin + HOST_ENTRY_LEN;
    for (at, pair) in [(admin, c.h1), (member, c.h2)] {
        assert_eq!(fields.get(at..at + 32), Some(pair.key.as_slice()));
        assert_eq!(fields.get(at + ENTRY_ROLE), Some(&HOST_BYTE));
        assert_eq!(
            fields.get(at + ENTRY_LEN..at + HOST_ENTRY_LEN),
            Some(pair.wrap.as_slice())
        );
    }
    let service = member + HOST_ENTRY_LEN;
    assert_eq!(fields.get(service), Some(&ACTIVE_BYTE));
    // The delegator, then the sentinels of fields 11 and 12, then field 13.
    let installed = service + 1 + 32 + 4 + 4;
    let mut expected = be32(2).to_vec();
    for pair in [c.h1, c.h2] {
        expected.extend_from_slice(c.ring.get(&pair.key)?.public.as_bytes());
    }
    assert_eq!(fields.get(installed..), Some(expected.as_slice()));

    let decoded = decode_preimage(fields)?;
    let hosts: Vec<_> = decoded
        .preimage()
        .key_state
        .iter()
        .flat_map(|snapshot| &snapshot.keys)
        .filter(|entry| entry.role.wrap_key_id().is_some())
        .map(|entry| (entry.key_id, entry.role))
        .collect();
    assert_eq!(
        hosts,
        vec![
            (
                c.h1.key,
                EntryRole::Host {
                    wrap_key_id: c.h1.wrap
                }
            ),
            (
                c.h2.key,
                EntryRole::Host {
                    wrap_key_id: c.h2.wrap
                }
            ),
        ]
    );
    assert_eq!(decoded.preimage(), &preimage);
    Ok(())
}

/// Field bytes that end inside the `Host` entry's `host_wrap_key_id`: the
/// key-list count passes, because three entries of the 44-byte minimum still
/// fit, and the entry's 32-byte read runs out.
#[test]
fn a_host_entry_cut_inside_its_wrap_key_is_truncated() -> TestResult {
    let c = setup()?;
    let mut preimage = c.two_hosts_event()?;
    if let Some(snapshot) = preimage.key_state.as_mut() {
        snapshot.keys.truncate(3);
    }
    let encoded = encode_preimage(&preimage)?;
    // Fields 1 to 9, the threshold and count, two 44-byte entries, the host
    // entry's first 44 bytes, then 10 of its 32 `host_wrap_key_id` bytes.
    let cut = KEY_STATE_SNAPSHOT_AT + 8 + 3 * ENTRY_LEN + 10;
    let bytes = encoded.fields().get(..cut).ok_or("short")?;
    assert_eq!(
        decode_preimage(bytes),
        Err(DecodeError::Body(BodyError::Truncated {
            field: BodyField::KeyState,
        }))
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// R3 over `Host` entries (§9.7.4.2 R3 indicators), on chains that extend F1
// with `KeyState` events its root signs.
// ---------------------------------------------------------------------------

/// SCP-382 criterion 2: "Several host keys may be `Current` per identity."
/// One event installs two host keys `Current` and a later one a third, and
/// replay lists all three `Current`, each with the composite key field 13
/// installed, beside the one `#active` key.
#[test]
fn several_host_keys_are_current_at_once() -> TestResult {
    let c = setup()?;
    let two = c.two_hosts()?;
    let first = vec![
        c.root,
        c.active,
        c.h1.entry(KeyCondition::Current),
        c.h2.entry(KeyCondition::Current),
    ];
    assert_eq!(replayed_keys(&two)?, keyed(&c.ring, &first)?);
    let mut keys = first;
    keys.push(c.h3.entry(KeyCondition::Current));
    let three = c.extended(&two, keys.clone())?;
    assert_eq!(replayed_keys(&three)?, keyed(&c.ring, &keys)?);
    Ok(())
}

/// §9.7.4.2 **Installation**: "A signing key and a wrapping key are keys of
/// different algorithms, so no rule compares one with the other." A
/// `host_wrap_key_id` equal to the `#active` key's `key_id` breaks no rule.
#[test]
fn a_host_wrap_key_id_equal_to_a_signing_key_id_is_accepted() -> TestResult {
    let c = setup()?;
    let keys = vec![
        c.root,
        c.active,
        host(c.h1.key, c.active.key_id, KeyCondition::Current),
    ];
    let next = c.extended(&c.base, keys.clone())?;
    assert_eq!(replayed_keys(&next)?, keyed(&c.ring, &keys)?);
    Ok(())
}

/// R3: "a `Host` entry whose `host_wrap_key_id` equals any other entry's
/// `host_wrap_key_id` in the snapshot".
#[test]
fn two_host_entries_with_one_wrap_key_are_rejected() -> TestResult {
    let c = setup()?;
    c.rejects(
        "two-hosts-share-a-wrap-key",
        &c.base,
        vec![
            c.root,
            c.active,
            c.h1.entry(KeyCondition::Current),
            host(c.h2.key, c.h1.wrap, KeyCondition::Current),
        ],
        ContentDefect::HostWrapKeyNotDistinct {
            wrap_key_id: c.h1.wrap,
        },
    )
}

/// R3's snapshot-distinctness rule reads a dropped entry's
/// `host_wrap_key_id`: one event drops H1 and installs H3 under W1, so W1 is
/// listed twice in one snapshot.
#[test]
fn a_new_host_key_under_the_wrap_key_of_a_host_dropped_beside_it_is_rejected() -> TestResult {
    let c = setup()?;
    c.rejects(
        "new-host-under-dropped-hosts-wrap-key",
        &c.two_hosts()?,
        vec![
            c.root,
            c.active,
            c.h2.entry(KeyCondition::Current),
            host(c.h3.key, c.h1.wrap, KeyCondition::Current),
            c.h1.entry(KeyCondition::Superseded),
        ],
        ContentDefect::HostWrapKeyNotDistinct {
            wrap_key_id: c.h1.wrap,
        },
    )
}

/// The service-key role byte `0x03` decodes as `Host`, and R3 rejects it:
/// `Active` is the field's one registered value, so `Host` there is a
/// defect even where a host key is `Current`.
#[test]
fn a_host_service_key_role_is_rejected() -> TestResult {
    let c = setup()?;
    let unit = c.unit(&c.base, |after| {
        after.keys = vec![c.root, c.active, c.h1.entry(KeyCondition::Current)];
        after.service_key_role = KeyRole::Host;
    })?;
    rejects_unit(
        "service-key-role-host",
        &c.base,
        &unit,
        ContentDefect::ServiceRoleNotActive {
            role: KeyRole::Host,
        },
    )
}

/// R3: "a `Host` entry whose `host_wrap_key_id` differs from the one listed
/// when its key was installed". H1 stays `Current` under a new wrapping
/// key, which takes a new host key instead.
#[test]
fn a_kept_host_key_with_a_new_wrap_key_is_rejected() -> TestResult {
    let c = setup()?;
    c.rejects(
        "kept-host-new-wrap-key",
        &c.two_hosts()?,
        vec![
            c.root,
            c.active,
            host(c.h1.key, c.h3.wrap, KeyCondition::Current),
            c.h2.entry(KeyCondition::Current),
        ],
        ContentDefect::HostWrapKeyChanged { key_id: c.h1.key },
    )
}

/// The same rule on a dropped entry: H1 is retired under a wrapping key
/// other than W1, which no event installed.
#[test]
fn a_dropped_host_key_with_a_new_wrap_key_is_rejected() -> TestResult {
    let c = setup()?;
    c.rejects(
        "dropped-host-new-wrap-key",
        &c.two_hosts()?,
        vec![
            c.root,
            c.active,
            c.h2.entry(KeyCondition::Current),
            host(c.h1.key, c.h3.wrap, KeyCondition::Retired),
        ],
        ContentDefect::HostWrapKeyChanged { key_id: c.h1.key },
    )
}

/// A host key kept `Current` under its installed wrapping key across an
/// event that changes nothing about it is kept, not installed, so no
/// installation rule fires and field 13 carries only the new `#active`
/// key; replay still lists each host key with the composite key the earlier
/// event installed.
#[test]
fn a_host_key_kept_with_its_wrap_key_across_an_unrelated_event_is_accepted() -> TestResult {
    let c = setup()?;
    let two = c.two_hosts()?;
    let after = rotated(&two.snapshot, c.a2);
    let event = key_state_on(&c.ring, &two, after.clone())?;
    assert_eq!(event.installed_keys.len(), 1);
    let next = two.extend(&c.ring, &event)?;
    assert_eq!(replayed_keys(&next)?, keyed(&c.ring, &after.keys)?);
    let hosts = |keys: &[SnapshotEntry]| -> Vec<SnapshotEntry> {
        keys.iter()
            .filter(|entry| entry.role.wrap_key_id().is_some())
            .copied()
            .collect()
    };
    assert_eq!(hosts(&after.keys), hosts(&two.snapshot.keys));
    assert_eq!(hosts(&after.keys).len(), 2);
    Ok(())
}

/// A `KeyState` after a `CommitmentRollover` that lists every key F1 listed,
/// beside one new host key, is accepted: the rollover carries the key state
/// as a sentinel, so "the key state at its predecessor (R8)" is F1's, both
/// of its keys are kept, and keeping installs nothing (§9.7.4.2
/// **Installation**); only the host key is installed, the one key field 13
/// carries.
#[test]
fn a_key_state_keeping_every_key_after_a_rollover_is_accepted() -> TestResult {
    let c = setup()?;
    let [next_0, next_1] = c.next.as_slice() else {
        return Err("F1 commits to two next keys".into());
    };
    let rollover = rollover_on(
        &c.ring,
        &c.base,
        &[0],
        &[*next_0],
        fixes(&c.ring, &[*next_1], 1)?,
    )?;
    let rolled = c.base.extend(&c.ring, &rollover)?;
    let keys = vec![c.root, c.active, c.h1.entry(KeyCondition::Current)];
    let event = c.event(&rolled, keys.clone())?;
    assert_eq!(event.installed_keys.len(), 1);
    let next = rolled.extend(&c.ring, &event)?;
    assert_eq!(replayed_keys(&next)?, keyed(&c.ring, &keys)?);
    assert_eq!(chain_of(&next)?.head_sequence(), 2);
    Ok(())
}

// ---------------------------------------------------------------------------
// SCP-382 criterion 4: "Rotation, retirement and compromise of a host key
// follow the device-key lifecycle" (§9.7.4.2 R8's successor rule), on H1 of
// `two_hosts`. H2 stays `Current` in every row.
// ---------------------------------------------------------------------------

/// Rotation: H3 is installed in the `Host` role and H1 drops `Superseded`.
#[test]
fn a_host_key_rotates_to_a_new_host_key() -> TestResult {
    let c = setup()?;
    let mut keys = c.kept();
    keys.push(c.h3.entry(KeyCondition::Current));
    keys.push(c.h1.entry(KeyCondition::Superseded));
    c.lifecycle(&keys)
}

/// Retirement: H1 drops `Retired` and no `Host` key is installed.
#[test]
fn a_host_key_retires_with_no_successor() -> TestResult {
    let c = setup()?;
    let mut keys = c.kept();
    keys.push(c.h1.entry(KeyCondition::Retired));
    c.lifecycle(&keys)
}

/// Retirement beside an installation in another role: H1 drops `Retired`
/// in the event that installs a new `#active` key, which is no successor in
/// the `Host` role.
#[test]
fn a_host_key_retires_beside_a_new_active_key() -> TestResult {
    let c = setup()?;
    let mut keys = c.active_replaced();
    keys.push(c.h1.entry(KeyCondition::Retired));
    c.lifecycle(&keys)
}

/// Compromise: H1 drops `Compromised` from position 1, the event that
/// installed it.
#[test]
fn a_host_key_is_marked_compromised() -> TestResult {
    let c = setup()?;
    let mut keys = c.kept();
    keys.push(SnapshotEntry {
        compromised_from: 1,
        ..c.h1.entry(KeyCondition::Compromised)
    });
    c.lifecycle(&keys)
}

/// R3: "a dropped entry `Superseded` where no key the event installs takes
/// the dropped key's role".
#[test]
fn a_superseded_host_key_without_a_new_host_key_is_rejected() -> TestResult {
    let c = setup()?;
    let mut keys = c.kept();
    keys.push(c.h1.entry(KeyCondition::Superseded));
    c.rejects(
        "host-superseded-without-successor",
        &c.two_hosts()?,
        keys,
        ContentDefect::SupersededWithoutSuccessor { key_id: c.h1.key },
    )
}

/// The same rule where the event installs a key in another role: a new
/// `#active` key takes the old `#active` key's role and not H1's, so H1
/// dropped `Superseded` has no successor.
#[test]
fn a_superseded_host_key_beside_only_a_new_active_key_is_rejected() -> TestResult {
    let c = setup()?;
    let mut keys = c.active_replaced();
    keys.push(c.h1.entry(KeyCondition::Superseded));
    c.rejects(
        "host-superseded-beside-new-active",
        &c.two_hosts()?,
        keys,
        ContentDefect::SupersededWithoutSuccessor { key_id: c.h1.key },
    )
}

/// R3: "... or `Retired` where one does".
#[test]
fn a_retired_host_key_beside_a_new_host_key_is_rejected() -> TestResult {
    let c = setup()?;
    let mut keys = c.kept();
    keys.push(c.h3.entry(KeyCondition::Current));
    keys.push(c.h1.entry(KeyCondition::Retired));
    c.rejects(
        "host-retired-with-successor",
        &c.two_hosts()?,
        keys,
        ContentDefect::RetiredWithSuccessor { key_id: c.h1.key },
    )
}

/// R3: "a key listed in a role other than the one it was installed in". H1
/// is dropped as an `Active` entry; the drop alone breaks no other rule.
#[test]
fn a_host_key_listed_in_the_active_role_is_rejected() -> TestResult {
    let c = setup()?;
    let mut keys = c.kept();
    keys.push(SnapshotEntry {
        condition: KeyCondition::Retired,
        ..current(c.h1.key, EntryRole::Active)
    });
    c.rejects(
        "host-listed-as-active",
        &c.two_hosts()?,
        keys,
        ContentDefect::RoleChanged {
            key_id: c.h1.key,
            installed: KeyRole::Host,
            listed: KeyRole::Active,
        },
    )
}

// ---------------------------------------------------------------------------
// SCP-382 criterion 3, second half: "an `#active` key attests no context
// leaf". A context-leaf check reads a key `Current` in the `Host` role, and
// R3 keeps an `#active` key out of that role (decision D3).
// ---------------------------------------------------------------------------

/// Across events: the `#active` key listed as a `Host` entry in a later
/// snapshot is "a key listed in a role other than the one it was installed
/// in".
#[test]
fn the_active_key_listed_as_a_host_key_later_is_rejected() -> TestResult {
    let c = setup()?;
    c.rejects(
        "active-relisted-as-host",
        &c.base,
        vec![
            c.root,
            host(c.active.key_id, c.h1.wrap, KeyCondition::Current),
        ],
        ContentDefect::RoleChanged {
            key_id: c.active.key_id,
            installed: KeyRole::Active,
            listed: KeyRole::Host,
        },
    )
}

/// Criterion 5's case: an earlier `#active` key, superseded by A2, listed
/// as a `Host` entry beside A2. A2 keeps the `#active` role resolved, so
/// the role rule alone discards the event.
#[test]
fn a_superseded_active_key_listed_later_as_a_host_key_is_rejected() -> TestResult {
    let c = setup()?;
    c.rejects(
        "superseded-active-relisted-as-host",
        &c.active_rotated(KeyCondition::Superseded)?,
        vec![
            c.root,
            current(c.a2, EntryRole::Active),
            host(c.active.key_id, c.h1.wrap, KeyCondition::Current),
        ],
        ContentDefect::RoleChanged {
            key_id: c.active.key_id,
            installed: KeyRole::Active,
            listed: KeyRole::Host,
        },
    )
}

/// Within one snapshot: the `#active` key also listed as a `Host` entry is
/// "a state-carrying event listing one public key more than once".
#[test]
fn the_active_key_listed_in_both_roles_at_once_is_rejected() -> TestResult {
    let c = setup()?;
    c.rejects(
        "active-and-host-in-one-snapshot",
        &c.base,
        vec![
            c.root,
            c.active,
            host(c.active.key_id, c.h1.wrap, KeyCondition::Current),
        ],
        ContentDefect::KeyListedTwice {
            key_id: c.active.key_id,
        },
    )
}

// ---------------------------------------------------------------------------
// A key's drop is final in every role (§9.7.4.2 **Installation**): "an event
// that lists `Current` a key an earlier event on the chain listed, and that
// is not `Current` at its predecessor, is discarded".
// ---------------------------------------------------------------------------

/// H1 is dropped, once `Retired` and once `Compromised`, and a later event
/// lists H1 `Current` again with its own wrapping key; both chains are
/// discarded at that event.
#[test]
fn a_dropped_host_key_listed_current_again_is_rejected() -> TestResult {
    let c = setup()?;
    for (name, dropped) in [
        ("retired-host-listed-again", KeyCondition::Retired),
        ("compromised-host-listed-again", KeyCondition::Compromised),
    ] {
        c.rejects(
            name,
            &c.h1_dropped(dropped)?,
            vec![
                c.root,
                c.active,
                c.h2.entry(KeyCondition::Current),
                c.h1.entry(KeyCondition::Current),
            ],
            ContentDefect::KeyInstalledTwice { key_id: c.h1.key },
        )?;
    }
    Ok(())
}

/// The same rule for `#active`: F1's `#active` key, dropped `Compromised`
/// when A2 was installed, listed `Current` again in place of A2. A false
/// alarm is answered by a new key, never by the old one.
#[test]
fn a_compromised_active_key_listed_current_again_is_rejected() -> TestResult {
    let c = setup()?;
    c.rejects(
        "compromised-active-listed-again",
        &c.active_rotated(KeyCondition::Compromised)?,
        vec![
            c.root,
            c.active,
            SnapshotEntry {
                condition: KeyCondition::Superseded,
                ..current(c.a2, EntryRole::Active)
            },
        ],
        ContentDefect::KeyInstalledTwice {
            key_id: c.active.key_id,
        },
    )
}

// ---------------------------------------------------------------------------
// A host wrapping key enters a chain once (§9.7.4.2 **Installation**: "The
// `host_wrap_key_id` of a `Host` entry an event installs equals no
// `host_wrap_key_id` an earlier event listed"), and installed host keys and
// fixed commitments are disjoint (**Commitment freshness**).
// ---------------------------------------------------------------------------

/// H1 is retired with W1, and a later event installs H3 under W1, which
/// re-arms a wrapping key H1's custody held.
#[test]
fn a_wrap_key_an_earlier_event_listed_is_rejected_on_a_new_host_key() -> TestResult {
    let c = setup()?;
    c.rejects(
        "new-host-reuses-retired-wrap-key",
        &c.h1_dropped(KeyCondition::Retired)?,
        vec![
            c.root,
            c.active,
            c.h2.entry(KeyCondition::Current),
            host(c.h3.key, c.h1.wrap, KeyCondition::Current),
        ],
        ContentDefect::WrapKeyReused {
            wrap_key_id: c.h1.wrap,
        },
    )
}

/// `SHA-256("SCP-PREROTATION-COMMITMENT-V1:" ‖ key)` over the composite key
/// `key_id` names in `ring`: the commitment construction over the bytes
/// field 13 carries for it.
fn commitment_to(ring: &Ring, key_id: &[u8; 32]) -> Result<[u8; 32], Error> {
    Ok(sha256(&[
        COMMITMENT_SEPARATOR,
        ring.get(key_id)?.public.as_bytes(),
    ]))
}

/// A host key whose commitment the inception fixed beside F1's next set:
/// "no key installed on a chain, in any role, has a commitment equal to a
/// commitment fixed on that chain at or before the installing event", so
/// a key committed as a pre-rotation key never sits in a host's custody.
#[test]
fn a_host_key_whose_commitment_is_fixed_is_rejected() -> TestResult {
    let c = setup()?;
    let Continuation::FixesCommitment(mut fixed) = fixes(&c.ring, &c.next, 1)? else {
        return Err("fixes returns a commitment list".into());
    };
    fixed.commitments.push(CommitmentEntry {
        commitment: commitment_to(&c.ring, &c.h1.key)?,
        custody_type: CustodyType::Passkey,
        key_algorithm: KeyAlgorithm::SlhDsaSha2_192s,
    });
    let key_state = snapshot(vec![c.root, c.active], 1);
    let preimage = EventPreimage::inception(InceptionFields {
        root_group: root_group(&[0]),
        installed_keys: c.ring.installed_by(None, &key_state)?,
        key_state,
        continuation: Continuation::FixesCommitment(fixed),
    });
    let base = inception_base("host-committed", &c.ring, &preimage)?;
    c.rejects(
        "host-key-committed-at-inception",
        &base,
        vec![c.root, c.active, c.h1.entry(KeyCondition::Current)],
        ContentDefect::InstalledKeyCommitted { key_id: c.h1.key },
    )
}

/// The reverse direction of commitment freshness: a `CommitmentRollover`
/// after H1 was installed fixes a commitment over H1's composite key.
#[test]
fn a_commitment_to_an_earlier_host_key_is_rejected() -> TestResult {
    let c = setup()?;
    let base = c.two_hosts()?;
    let next_0 = *c.next.first().ok_or("F1 commits to a next key")?;
    let commitment = commitment_to(&c.ring, &c.h1.key)?;
    let continuation = Continuation::FixesCommitment(FixedCommitment {
        commitments: vec![CommitmentEntry {
            commitment,
            custody_type: CustodyType::Passkey,
            key_algorithm: KeyAlgorithm::SlhDsaSha2_192s,
        }],
        next_threshold: 1,
    });
    let rollover = rollover_on(&c.ring, &base, &[0], &[next_0], continuation)?;
    rejects_unit(
        "commitment-to-earlier-host-key",
        &base,
        &sign_on(&c.ring, &base, &rollover)?,
        ContentDefect::CommitmentToInstalledKey { commitment },
    )
}

// ---------------------------------------------------------------------------
// An inception that lists a `Host` entry installs it like every key it lists.
// ---------------------------------------------------------------------------

/// The inception's `Host` entry, kept with its wrapping key by the next
/// event, is accepted, and a later host key under that wrapping key is
/// rejected, because the inception listed W1.
#[test]
fn a_host_entry_an_inception_lists_is_installed() -> TestResult {
    let c = setup()?;
    let key_state = snapshot(vec![c.root, c.active, c.h1.entry(KeyCondition::Current)], 1);
    let installed_keys = c.ring.installed_by(None, &key_state)?;
    assert_eq!(installed_keys.len(), 3);
    let preimage = EventPreimage::inception(InceptionFields {
        root_group: root_group(&[0]),
        installed_keys,
        key_state,
        continuation: fixes(&c.ring, &c.next, 1)?,
    });
    let incepted = inception_base("FH", &c.ring, &preimage)?;
    let changed = rotated(&incepted.snapshot, c.a2);
    let kept = incepted.extend(&c.ring, &key_state_on(&c.ring, &incepted, changed.clone())?)?;
    assert_eq!(replayed_keys(&kept)?, keyed(&c.ring, &changed.keys)?);

    c.rejects(
        "later-host-under-inception-wrap-key",
        &incepted,
        vec![
            c.root,
            c.active,
            c.h1.entry(KeyCondition::Current),
            host(c.h2.key, c.h1.wrap, KeyCondition::Current),
        ],
        ContentDefect::HostWrapKeyNotDistinct {
            wrap_key_id: c.h1.wrap,
        },
    )?;

    let retired = c.extended(
        &incepted,
        vec![c.root, c.active, c.h1.entry(KeyCondition::Retired)],
    )?;
    c.rejects(
        "new-host-under-inception-wrap-key",
        &retired,
        vec![
            c.root,
            c.active,
            host(c.h2.key, c.h1.wrap, KeyCondition::Current),
        ],
        ContentDefect::WrapKeyReused {
            wrap_key_id: c.h1.wrap,
        },
    )
}
