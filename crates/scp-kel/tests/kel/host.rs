//! The host role (`09-security-model.md` §9.7.4.2, "Key role", the
//! key-state snapshot's order and **Installation**; `05-contexts.md`
//! §5.16.5, "Host key"): the 78-byte `Host` entry the codec writes and
//! reads, and R3's rules over `Host` entries and the one space of points
//! keys and host wrapping keys share on a chain.
//!
//! Every expected byte here is Vector 114's, which spec 25 prints, and every
//! key a chain lists is a point `SHA-256(label)` seeds; none is a value
//! scp-kel produced.

use scp_did::{EntryRole, KeyCondition, KeyEntry, KeyRole};
use scp_kel::{
    BodyError, BodyField, ContentDefect, DecodeError, EventPreimage, KeyStateSnapshot,
    StandingRootSigning, decode_preimage, encode_preimage, prerotation_commitment, replay,
};

use crate::chain_rows::{Expect, Row, check};
use crate::chain_support::{
    Base, ENTRY_LEN, ENTRY_ROLE, HOST_ENTRY_LEN, NOT_A_POINT, Recovery, Ring, Wire, current, fixes,
    group, host, inception, inception_base, key_state_on, point, rotated, sign_on, snapshot, v41,
    v41_changed, v41_next, v41_v53,
};
use crate::chain_valid::chain_of;
use crate::fixtures::{
    TestResult, V41_ACTIVE, V41_ROOT, V114_HOST_ADMIN, V114_HOST_MEMBER, V114_HOST_WRAP_ADMIN,
    V114_HOST_WRAP_MEMBER, V114_PREIMAGE, array, bytes, fields, v114_key_state,
};

type Error = Box<dyn std::error::Error>;

/// Where field 10 starts in a `KeyState`'s field bytes naming one root
/// index: fields 1 to 5 (74 bytes), field 6 (`BE32(1) ‖ 0x00`), field 7
/// (`BE32(1) ‖ 0x01`), and the four-byte sentinels of fields 8 and 9.
const KEY_STATE_SNAPSHOT_AT: usize = 74 + 5 + 5 + 4 + 4;

/// §9.7.4.2: "45 bytes for every role but `Host` and 78 bytes for a `Host`
/// entry", the `Host` entry "then carries its `host_wrap_key`". Vector 114's
/// printed field bytes hold each host entry's role byte `0x03` at entry
/// offset 33 and its wrapping key at offsets 45 to 78, the service-key role
/// follows the second host entry, and the codec reads and writes those
/// bytes as the two `Host` entries.
#[test]
fn a_host_entry_encodes_as_78_bytes_with_its_wrap_key_after_the_algorithm() -> TestResult {
    let printed = fields(V114_PREIMAGE)?;
    let admin = KEY_STATE_SNAPSHOT_AT + 8 + ENTRY_LEN + ENTRY_LEN;
    let member = admin + HOST_ENTRY_LEN;
    for (at, key, wrap) in [
        (admin, V114_HOST_ADMIN, V114_HOST_WRAP_ADMIN),
        (member, V114_HOST_MEMBER, V114_HOST_WRAP_MEMBER),
    ] {
        assert_eq!(printed.get(at..at + 33), Some(bytes(key)?.as_slice()));
        assert_eq!(printed.get(at + ENTRY_ROLE), Some(&KeyRole::Host.to_byte()));
        assert_eq!(
            printed.get(at + ENTRY_LEN..at + HOST_ENTRY_LEN),
            Some(bytes(wrap)?.as_slice())
        );
    }
    assert_eq!(
        printed.get(member + HOST_ENTRY_LEN),
        Some(&KeyRole::Active.to_byte())
    );

    let preimage = v114_key_state()?;
    assert_eq!(encode_preimage(&preimage)?.fields(), printed.as_slice());
    let decoded = decode_preimage(&printed)?;
    let hosts: Vec<_> = decoded
        .preimage()
        .key_state
        .iter()
        .flat_map(|snapshot| &snapshot.keys)
        .filter(|entry| entry.role.kind() == KeyRole::Host)
        .map(|entry| (entry.key, entry.role))
        .collect();
    assert_eq!(
        hosts,
        vec![
            (
                array(V114_HOST_ADMIN)?,
                EntryRole::Host {
                    wrap_key: array(V114_HOST_WRAP_ADMIN)?
                }
            ),
            (
                array(V114_HOST_MEMBER)?,
                EntryRole::Host {
                    wrap_key: array(V114_HOST_WRAP_MEMBER)?
                }
            ),
        ]
    );
    assert_eq!(decoded.preimage(), &preimage);
    Ok(())
}

/// Field bytes that end inside the `Host` entry's wrap key: the key-list
/// count passes, because three entries of the 45-byte minimum still fit, and
/// the entry's 33-byte read runs out.
#[test]
fn a_host_entry_cut_inside_its_wrap_key_is_truncated() -> TestResult {
    let mut preimage = v114_key_state()?;
    if let Some(snapshot) = preimage.key_state.as_mut() {
        snapshot.keys.truncate(3);
    }
    let encoded = encode_preimage(&preimage)?;
    // Fields 1 to 9, the threshold and count, two 45-byte entries, the host
    // entry's first 45 bytes, then 10 of its 33 wrap-key bytes.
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
// R3 over `Host` entries (§9.7.4.2 R3 indicators), on chains that extend
// Vector 41 with `KeyState` events its root signs.
// ---------------------------------------------------------------------------

/// A host key and its wrapping key, each the point `SHA-256(label)` seeds.
fn host_pair(n: u8) -> ([u8; 33], [u8; 33]) {
    (
        point(&format!("scp-382-host-{n}")),
        point(&format!("scp-382-host-wrap-{n}")),
    )
}

/// Vector 41's root member and `#active` entries.
fn v41_entries() -> Result<(KeyEntry, KeyEntry), Error> {
    Ok((
        current(array(V41_ROOT)?, EntryRole::RootMember),
        current(array(V41_ACTIVE)?, EntryRole::Active),
    ))
}

/// A `KeyState` on `base`, signed by its root, carrying Vector 50's
/// snapshot with `edit` applied.
fn key_state_unit(
    ring: &Ring,
    base: &Base,
    edit: impl FnOnce(&mut KeyStateSnapshot),
) -> Result<(EventPreimage, Vec<u8>), Error> {
    let mut snapshot = v41_changed()?;
    edit(&mut snapshot);
    let preimage = key_state_on(base, snapshot);
    let unit = sign_on(ring, base, &preimage)?;
    Ok((preimage, unit))
}

/// `base` extended by a `KeyState` listing `keys`.
fn extended(ring: &Ring, base: &Base, keys: Vec<KeyEntry>) -> Result<Base, Error> {
    let (preimage, unit) = key_state_unit(ring, base, |s| s.keys = keys)?;
    Ok(base.then(&Wire::of(&preimage).fields(), unit, base.root.clone()))
}

/// `base` extended by `preimage`, signed by the keys it names.
fn appended(ring: &Ring, base: &Base, preimage: &EventPreimage) -> Result<Base, Error> {
    let unit = sign_on(ring, base, preimage)?;
    Ok(base.then(&Wire::of(preimage).fields(), unit, base.root.clone()))
}

/// Runs a row on `base` whose next unit is `unit`, expecting `defect`.
fn rejects_unit(
    name: &'static str,
    base: &Base,
    unit: Vec<u8>,
    defect: ContentDefect,
) -> TestResult {
    check(&Row {
        name,
        base: base.clone(),
        unit,
        expect: Expect::Content(defect),
    })
}

/// Runs a row on `base` whose `KeyState` lists `keys`, expecting `defect`.
fn rejects(
    ring: &Ring,
    name: &'static str,
    base: &Base,
    keys: Vec<KeyEntry>,
    defect: ContentDefect,
) -> TestResult {
    let (_, unit) = key_state_unit(ring, base, |s| s.keys = keys)?;
    rejects_unit(name, base, unit, defect)
}

/// The key list replay derives at `base`'s head.
fn replayed_keys(base: &Base) -> Result<Vec<KeyEntry>, Error> {
    Ok(replay(&chain_of(base)?).key_state().keys.clone())
}

/// Vector 41 extended by a `KeyState` installing H1 and H2 `Current`.
fn two_hosts(ring: &Ring) -> Result<Base, Error> {
    let (root, active) = v41_entries()?;
    let (h1, w1) = host_pair(1);
    let (h2, w2) = host_pair(2);
    extended(
        ring,
        &v41()?,
        vec![
            root,
            active,
            host(h1, w1, KeyCondition::Current),
            host(h2, w2, KeyCondition::Current),
        ],
    )
}

/// `two_hosts` extended by an event that keeps root, `#active` and H2 and
/// drops H1 as `dropped`.
fn h1_dropped(ring: &Ring, dropped: KeyCondition) -> Result<Base, Error> {
    let (root, active) = v41_entries()?;
    let (h1, w1) = host_pair(1);
    let (h2, w2) = host_pair(2);
    let from = u64::from(dropped == KeyCondition::Compromised);
    extended(
        ring,
        &two_hosts(ring)?,
        vec![
            root,
            active,
            host(h2, w2, KeyCondition::Current),
            KeyEntry {
                compromised_from: from,
                ..host(h1, w1, dropped)
            },
        ],
    )
}

/// Vector 41 extended by a `KeyState` that installs `#active` A2 and drops
/// Vector 41's `#active` as `dropped`.
fn active_rotated(ring: &Ring, dropped: KeyCondition) -> Result<Base, Error> {
    let (root, active) = v41_entries()?;
    let from = u64::from(dropped == KeyCondition::Compromised);
    extended(
        ring,
        &v41()?,
        vec![
            root,
            current(point("pr3-active-2"), EntryRole::Active),
            KeyEntry {
                condition: dropped,
                compromised_from: from,
                ..active
            },
        ],
    )
}

/// A chain that installs H1 and H2, then rotates H1 to H3: a base whose
/// points `prefix` truncates past each host event.
pub fn hosts_rotated(ring: &Ring) -> Result<Base, Error> {
    let (root, active) = v41_entries()?;
    let (h1, w1) = host_pair(1);
    let (h2, w2) = host_pair(2);
    let (h3, w3) = host_pair(3);
    let mut base = extended(
        ring,
        &two_hosts(ring)?,
        vec![
            root,
            active,
            host(h2, w2, KeyCondition::Current),
            host(h3, w3, KeyCondition::Current),
            host(h1, w1, KeyCondition::Superseded),
        ],
    )?;
    base.name = "V41,two hosts,H1 to H3";
    Ok(base)
}

/// SCP-382 criterion 2: "Several host keys may be `Current` per identity."
/// One event installs two host keys `Current` and a later one a third, and
/// replay lists all three `Current` beside the one `#active` key.
#[test]
fn several_host_keys_are_current_at_once() -> TestResult {
    let ring = Ring::new()?;
    let (root, active) = v41_entries()?;
    let (h1, w1) = host_pair(1);
    let (h2, w2) = host_pair(2);
    let (h3, w3) = host_pair(3);
    let two = two_hosts(&ring)?;
    let first = vec![
        root,
        active,
        host(h1, w1, KeyCondition::Current),
        host(h2, w2, KeyCondition::Current),
    ];
    assert_eq!(replayed_keys(&two)?, first);
    let mut keys = first;
    keys.push(host(h3, w3, KeyCondition::Current));
    let three = extended(&ring, &two, keys.clone())?;
    assert_eq!(replayed_keys(&three)?, keys);
    Ok(())
}

/// §9.5 point validation reaches the wrapping key a `Host` entry lists.
#[test]
fn a_host_wrap_key_that_is_no_point_is_rejected() -> TestResult {
    let ring = Ring::new()?;
    let (root, active) = v41_entries()?;
    let (h1, _) = host_pair(1);
    rejects(
        &ring,
        "host-wrap-key-not-a-point",
        &v41()?,
        vec![root, active, host(h1, NOT_A_POINT, KeyCondition::Current)],
        ContentDefect::InvalidPoint { key: NOT_A_POINT },
    )
}

/// R3: "a `Host` entry whose `host_wrap_key` equals any `key` ... in the
/// snapshot".
#[test]
fn a_host_wrap_key_equal_to_a_listed_key_is_rejected() -> TestResult {
    let ring = Ring::new()?;
    let (root, active) = v41_entries()?;
    let (h1, _) = host_pair(1);
    rejects(
        &ring,
        "host-wrap-key-is-the-active-key",
        &v41()?,
        vec![root, active, host(h1, active.key, KeyCondition::Current)],
        ContentDefect::HostWrapKeyNotDistinct {
            wrap_key: active.key,
        },
    )
}

/// R3: "... or any other entry's `host_wrap_key` in the snapshot".
#[test]
fn two_host_entries_with_one_wrap_key_are_rejected() -> TestResult {
    let ring = Ring::new()?;
    let (root, active) = v41_entries()?;
    let (h1, w1) = host_pair(1);
    let (h2, _) = host_pair(2);
    rejects(
        &ring,
        "two-hosts-share-a-wrap-key",
        &v41()?,
        vec![
            root,
            active,
            host(h1, w1, KeyCondition::Current),
            host(h2, w1, KeyCondition::Current),
        ],
        ContentDefect::HostWrapKeyNotDistinct { wrap_key: w1 },
    )
}

/// R3's snapshot-distinctness rule reads a dropped entry's wrapping key: one
/// event retires H1 and installs as `#active` the point H1's wrapping key
/// is, so W1 is a key and a `host_wrap_key` in one snapshot.
#[test]
fn a_new_active_key_equal_to_the_wrap_key_of_a_host_dropped_beside_it_is_rejected() -> TestResult {
    let ring = Ring::new()?;
    let (root, active) = v41_entries()?;
    let (h1, w1) = host_pair(1);
    let (h2, w2) = host_pair(2);
    rejects(
        &ring,
        "new-active-is-dropped-hosts-wrap-key",
        &two_hosts(&ring)?,
        vec![
            root,
            host(h2, w2, KeyCondition::Current),
            current(w1, EntryRole::Active),
            KeyEntry {
                condition: KeyCondition::Superseded,
                ..active
            },
            host(h1, w1, KeyCondition::Retired),
        ],
        ContentDefect::HostWrapKeyNotDistinct { wrap_key: w1 },
    )
}

/// The service-key role byte `0x03` decodes as `Host`, and R3 rejects it:
/// `Active` is the field's one registered value, so `Host` there is a
/// defect even where a host key is `Current`.
#[test]
fn a_host_service_key_role_is_rejected() -> TestResult {
    let ring = Ring::new()?;
    let (root, active) = v41_entries()?;
    let (h1, w1) = host_pair(1);
    let (_, unit) = key_state_unit(&ring, &v41()?, |s| {
        s.keys = vec![root, active, host(h1, w1, KeyCondition::Current)];
        s.service_key_role = KeyRole::Host;
    })?;
    rejects_unit(
        "service-key-role-host",
        &v41()?,
        unit,
        ContentDefect::ServiceRoleNotActive {
            role: KeyRole::Host,
        },
    )
}

/// R3: "a `Host` entry whose `host_wrap_key` differs from the one listed
/// when its key was installed". H1 stays `Current` under a new wrapping
/// key, which takes a new host key instead.
#[test]
fn a_kept_host_key_with_a_new_wrap_key_is_rejected() -> TestResult {
    let ring = Ring::new()?;
    let (root, active) = v41_entries()?;
    let (h1, _) = host_pair(1);
    let (h2, w2) = host_pair(2);
    let (_, w3) = host_pair(3);
    rejects(
        &ring,
        "kept-host-new-wrap-key",
        &two_hosts(&ring)?,
        vec![
            root,
            active,
            host(h1, w3, KeyCondition::Current),
            host(h2, w2, KeyCondition::Current),
        ],
        ContentDefect::HostWrapKeyChanged { key: h1 },
    )
}

/// The same rule on a dropped entry: H1 is retired under a wrapping key
/// other than W1, which no event installed.
#[test]
fn a_dropped_host_key_with_a_new_wrap_key_is_rejected() -> TestResult {
    let ring = Ring::new()?;
    let (root, active) = v41_entries()?;
    let (h1, _) = host_pair(1);
    let (h2, w2) = host_pair(2);
    let (_, w3) = host_pair(3);
    rejects(
        &ring,
        "dropped-host-new-wrap-key",
        &two_hosts(&ring)?,
        vec![
            root,
            active,
            host(h2, w2, KeyCondition::Current),
            host(h1, w3, KeyCondition::Retired),
        ],
        ContentDefect::HostWrapKeyChanged { key: h1 },
    )
}

/// A host key kept `Current` under its installed wrapping key across an
/// event that changes nothing about it is kept, not installed, so no
/// installation rule fires: the event only rotates `#active`.
#[test]
fn a_host_key_kept_with_its_wrap_key_across_an_unrelated_event_is_accepted() -> TestResult {
    let ring = Ring::new()?;
    let two = two_hosts(&ring)?;
    let keys = replayed_keys(&two)?;
    let after = rotated(&snapshot(keys.clone(), 1), "host-kept-active");
    let (preimage, unit) = key_state_unit(&ring, &two, |s| s.keys = after.keys.clone())?;
    let next = two.then(&Wire::of(&preimage).fields(), unit, two.root.clone());
    let replayed = replay(&chain_of(&next)?);
    assert_eq!(replayed.key_state().keys, after.keys);
    let hosts = |keys: &[KeyEntry]| -> Vec<KeyEntry> {
        keys.iter()
            .filter(|entry| entry.role.kind() == KeyRole::Host)
            .copied()
            .collect()
    };
    assert_eq!(hosts(&after.keys), hosts(&keys));
    assert_eq!(hosts(&keys).len(), 2);
    Ok(())
}

/// A `KeyState` after a `CommitmentRollover` that lists every key Vector 41
/// listed, beside one new host key, is accepted: the rollover carries the
/// key state as a sentinel, so "the key state at its predecessor (R8)" is
/// Vector 41's, both of its keys are kept, and keeping installs nothing
/// (§9.7.4.2 **Installation**); only the host key is installed.
#[test]
fn a_key_state_keeping_every_key_after_a_rollover_is_accepted() -> TestResult {
    let ring = Ring::new()?;
    let rolled = v41_v53()?;
    let (root, active) = v41_entries()?;
    let (h1, w1) = host_pair(1);
    let keys = vec![root, active, host(h1, w1, KeyCondition::Current)];
    let next = extended(&ring, &rolled, keys.clone())?;
    assert_eq!(replayed_keys(&next)?, keys);
    assert_eq!(chain_of(&next)?.head_sequence(), 2);
    Ok(())
}

// ---------------------------------------------------------------------------
// SCP-382 criterion 4: "Rotation, retirement and compromise of a host key
// follow the device-key lifecycle" (§9.7.4.2 R8's successor rule), on H1 of
// `two_hosts`. H2 stays `Current` in every row.
// ---------------------------------------------------------------------------

/// `two_hosts` extended by an event listing `keys`, and the key list replay
/// derives there.
fn lifecycle(keys: Vec<KeyEntry>) -> Result<Vec<KeyEntry>, Error> {
    let ring = Ring::new()?;
    replayed_keys(&extended(&ring, &two_hosts(&ring)?, keys)?)
}

/// The keys every lifecycle row keeps: root, `#active` and H2.
fn kept() -> Result<Vec<KeyEntry>, Error> {
    let (root, active) = v41_entries()?;
    let (h2, w2) = host_pair(2);
    Ok(vec![root, active, host(h2, w2, KeyCondition::Current)])
}

/// Root and H2 kept, a new `#active` A2 installed, and the old `#active`
/// dropped `Superseded`: an event where the one key installed is `#active`.
fn active_replaced() -> Result<Vec<KeyEntry>, Error> {
    let (root, active) = v41_entries()?;
    let (h2, w2) = host_pair(2);
    Ok(vec![
        root,
        host(h2, w2, KeyCondition::Current),
        current(point("pr3-active-2"), EntryRole::Active),
        KeyEntry {
            condition: KeyCondition::Superseded,
            ..active
        },
    ])
}

/// Rotation: H3 is installed in the `Host` role and H1 drops `Superseded`.
#[test]
fn a_host_key_rotates_to_a_new_host_key() -> TestResult {
    let (h1, w1) = host_pair(1);
    let (h3, w3) = host_pair(3);
    let mut keys = kept()?;
    keys.push(host(h3, w3, KeyCondition::Current));
    keys.push(host(h1, w1, KeyCondition::Superseded));
    assert_eq!(lifecycle(keys.clone())?, keys);
    Ok(())
}

/// Retirement: H1 drops `Retired` and no `Host` key is installed.
#[test]
fn a_host_key_retires_with_no_successor() -> TestResult {
    let (h1, w1) = host_pair(1);
    let mut keys = kept()?;
    keys.push(host(h1, w1, KeyCondition::Retired));
    assert_eq!(lifecycle(keys.clone())?, keys);
    Ok(())
}

/// Retirement beside an installation in another role: H1 drops `Retired`
/// in the event that installs a new `#active` key, which is no successor in
/// the `Host` role.
#[test]
fn a_host_key_retires_beside_a_new_active_key() -> TestResult {
    let (h1, w1) = host_pair(1);
    let mut keys = active_replaced()?;
    keys.push(host(h1, w1, KeyCondition::Retired));
    assert_eq!(lifecycle(keys.clone())?, keys);
    Ok(())
}

/// Compromise: H1 drops `Compromised` from position 1, the event that
/// installed it.
#[test]
fn a_host_key_is_marked_compromised() -> TestResult {
    let (h1, w1) = host_pair(1);
    let mut keys = kept()?;
    keys.push(KeyEntry {
        compromised_from: 1,
        ..host(h1, w1, KeyCondition::Compromised)
    });
    assert_eq!(lifecycle(keys.clone())?, keys);
    Ok(())
}

/// R3: "a dropped entry `Superseded` where no key the event installs takes
/// the dropped key's role".
#[test]
fn a_superseded_host_key_without_a_new_host_key_is_rejected() -> TestResult {
    let ring = Ring::new()?;
    let (h1, w1) = host_pair(1);
    let mut keys = kept()?;
    keys.push(host(h1, w1, KeyCondition::Superseded));
    rejects(
        &ring,
        "host-superseded-without-successor",
        &two_hosts(&ring)?,
        keys,
        ContentDefect::SupersededWithoutSuccessor { key: h1 },
    )
}

/// The same rule where the event installs a key in another role: a new
/// `#active` key takes the old `#active` key's role and not H1's, so H1
/// dropped `Superseded` has no successor.
#[test]
fn a_superseded_host_key_beside_only_a_new_active_key_is_rejected() -> TestResult {
    let ring = Ring::new()?;
    let (h1, w1) = host_pair(1);
    let mut keys = active_replaced()?;
    keys.push(host(h1, w1, KeyCondition::Superseded));
    rejects(
        &ring,
        "host-superseded-beside-new-active",
        &two_hosts(&ring)?,
        keys,
        ContentDefect::SupersededWithoutSuccessor { key: h1 },
    )
}

/// R3: "... or `Retired` where one does".
#[test]
fn a_retired_host_key_beside_a_new_host_key_is_rejected() -> TestResult {
    let ring = Ring::new()?;
    let (h1, w1) = host_pair(1);
    let (h3, w3) = host_pair(3);
    let mut keys = kept()?;
    keys.push(host(h3, w3, KeyCondition::Current));
    keys.push(host(h1, w1, KeyCondition::Retired));
    rejects(
        &ring,
        "host-retired-with-successor",
        &two_hosts(&ring)?,
        keys,
        ContentDefect::RetiredWithSuccessor { key: h1 },
    )
}

/// R3: "a key listed in a role other than the one it was installed in". H1
/// is dropped as an `Active` entry; the drop alone breaks no other rule.
#[test]
fn a_host_key_listed_in_the_active_role_is_rejected() -> TestResult {
    let ring = Ring::new()?;
    let (h1, _) = host_pair(1);
    let mut keys = kept()?;
    keys.push(KeyEntry {
        condition: KeyCondition::Retired,
        ..current(h1, EntryRole::Active)
    });
    rejects(
        &ring,
        "host-listed-as-active",
        &two_hosts(&ring)?,
        keys,
        ContentDefect::RoleChanged {
            key: h1,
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
    let ring = Ring::new()?;
    let (root, active) = v41_entries()?;
    let (_, w1) = host_pair(1);
    rejects(
        &ring,
        "active-relisted-as-host",
        &v41()?,
        vec![root, host(active.key, w1, KeyCondition::Current)],
        ContentDefect::RoleChanged {
            key: active.key,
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
    let ring = Ring::new()?;
    let (root, active) = v41_entries()?;
    let (_, w1) = host_pair(1);
    rejects(
        &ring,
        "superseded-active-relisted-as-host",
        &active_rotated(&ring, KeyCondition::Superseded)?,
        vec![
            root,
            current(point("pr3-active-2"), EntryRole::Active),
            host(active.key, w1, KeyCondition::Current),
        ],
        ContentDefect::RoleChanged {
            key: active.key,
            installed: KeyRole::Active,
            listed: KeyRole::Host,
        },
    )
}

/// Within one snapshot: the `#active` key also listed as a `Host` entry is
/// "a state-carrying event listing one public key more than once".
#[test]
fn the_active_key_listed_in_both_roles_at_once_is_rejected() -> TestResult {
    let ring = Ring::new()?;
    let (root, active) = v41_entries()?;
    let (_, w1) = host_pair(1);
    rejects(
        &ring,
        "active-and-host-in-one-snapshot",
        &v41()?,
        vec![root, active, host(active.key, w1, KeyCondition::Current)],
        ContentDefect::KeyListedTwice { key: active.key },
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
    let ring = Ring::new()?;
    let (root, active) = v41_entries()?;
    let (h1, w1) = host_pair(1);
    let (h2, w2) = host_pair(2);
    for (name, dropped) in [
        ("retired-host-listed-again", KeyCondition::Retired),
        ("compromised-host-listed-again", KeyCondition::Compromised),
    ] {
        rejects(
            &ring,
            name,
            &h1_dropped(&ring, dropped)?,
            vec![
                root,
                active,
                host(h2, w2, KeyCondition::Current),
                host(h1, w1, KeyCondition::Current),
            ],
            ContentDefect::KeyInstalledTwice { key: h1 },
        )?;
    }
    Ok(())
}

/// The same rule for `#active`: Vector 41's `#active` key, dropped
/// `Compromised` when A2 was installed, listed `Current` again in place of
/// A2. A false alarm is answered by a new key, never by the old one.
#[test]
fn a_compromised_active_key_listed_current_again_is_rejected() -> TestResult {
    let ring = Ring::new()?;
    let (root, active) = v41_entries()?;
    rejects(
        &ring,
        "compromised-active-listed-again",
        &active_rotated(&ring, KeyCondition::Compromised)?,
        vec![
            root,
            active,
            KeyEntry {
                condition: KeyCondition::Superseded,
                ..current(point("pr3-active-2"), EntryRole::Active)
            },
        ],
        ContentDefect::KeyInstalledTwice { key: active.key },
    )
}

// ---------------------------------------------------------------------------
// Keys and host wrapping keys are one space of points on a chain (§9.7.4.2
// **Installation**, the R3 indicator "an entry, in any role, that the event
// installs, whose key, or whose `host_wrap_key` where it is a `Host` entry,
// equals a key in any role or a `host_wrap_key` that an earlier event on the
// chain listed, or a next-set key that an earlier event or this event
// revealed", and **Commitment freshness**).
// ---------------------------------------------------------------------------

/// H1 is retired with W1, and a later event installs H3 under W1, which
/// re-arms a wrapping key H1's custody held.
#[test]
fn a_wrap_key_an_earlier_event_listed_is_rejected_on_a_new_host_key() -> TestResult {
    let ring = Ring::new()?;
    let (root, active) = v41_entries()?;
    let (_, w1) = host_pair(1);
    let (h2, w2) = host_pair(2);
    let (h3, _) = host_pair(3);
    rejects(
        &ring,
        "new-host-reuses-retired-wrap-key",
        &h1_dropped(&ring, KeyCondition::Retired)?,
        vec![
            root,
            active,
            host(h2, w2, KeyCondition::Current),
            host(h3, w1, KeyCondition::Current),
        ],
        ContentDefect::PointReused { point: w1 },
    )
}

/// A dropped host key comes back as a new host's wrapping key, once after
/// it was retired and once after it was marked `Compromised`: a thief of
/// H1's scalar would open every storage key wrapped to H3.
#[test]
fn a_dropped_host_key_as_a_later_wrap_key_is_rejected() -> TestResult {
    let ring = Ring::new()?;
    let (root, active) = v41_entries()?;
    let (h1, _) = host_pair(1);
    let (h2, w2) = host_pair(2);
    let (h3, _) = host_pair(3);
    for (name, dropped) in [
        ("retired-host-key-as-wrap-key", KeyCondition::Retired),
        (
            "compromised-host-key-as-wrap-key",
            KeyCondition::Compromised,
        ),
    ] {
        rejects(
            &ring,
            name,
            &h1_dropped(&ring, dropped)?,
            vec![
                root,
                active,
                host(h2, w2, KeyCondition::Current),
                host(h3, h1, KeyCondition::Current),
            ],
            ContentDefect::PointReused { point: h1 },
        )?;
    }
    Ok(())
}

/// A compromised host's wrapping key comes back as a new host key: the
/// thief's W1 scalar would sign records in the operator's host role.
#[test]
fn a_compromised_hosts_wrap_key_as_a_later_host_key_is_rejected() -> TestResult {
    let ring = Ring::new()?;
    let (root, active) = v41_entries()?;
    let (_, w1) = host_pair(1);
    let (h2, w2) = host_pair(2);
    let (_, w3) = host_pair(3);
    rejects(
        &ring,
        "compromised-hosts-wrap-key-as-host-key",
        &h1_dropped(&ring, KeyCondition::Compromised)?,
        vec![
            root,
            active,
            host(h2, w2, KeyCondition::Current),
            host(w1, w3, KeyCondition::Current),
        ],
        ContentDefect::PointReused { point: w1 },
    )
}

/// A host's wrapping key comes back as a later `#active` key, once after
/// the host was retired and once after it was marked `Compromised`.
#[test]
fn a_dropped_hosts_wrap_key_as_a_later_active_key_is_rejected() -> TestResult {
    let ring = Ring::new()?;
    let (root, active) = v41_entries()?;
    let (_, w1) = host_pair(1);
    let (h2, w2) = host_pair(2);
    for (name, dropped) in [
        ("retired-hosts-wrap-key-as-active", KeyCondition::Retired),
        (
            "compromised-hosts-wrap-key-as-active",
            KeyCondition::Compromised,
        ),
    ] {
        rejects(
            &ring,
            name,
            &h1_dropped(&ring, dropped)?,
            vec![
                root,
                host(h2, w2, KeyCondition::Current),
                current(w1, EntryRole::Active),
                KeyEntry {
                    condition: KeyCondition::Superseded,
                    ..active
                },
            ],
            ContentDefect::PointReused { point: w1 },
        )?;
    }
    Ok(())
}

/// An earlier `#active` key comes back as a new host's wrapping key, once
/// after it was superseded and once after it was marked `Compromised`.
#[test]
fn a_dropped_active_key_as_a_later_wrap_key_is_rejected() -> TestResult {
    let ring = Ring::new()?;
    let (root, active) = v41_entries()?;
    let (h1, _) = host_pair(1);
    for (name, dropped) in [
        ("superseded-active-as-wrap-key", KeyCondition::Superseded),
        ("compromised-active-as-wrap-key", KeyCondition::Compromised),
    ] {
        rejects(
            &ring,
            name,
            &active_rotated(&ring, dropped)?,
            vec![
                root,
                current(point("pr3-active-2"), EntryRole::Active),
                host(h1, active.key, KeyCondition::Current),
            ],
            ContentDefect::PointReused { point: active.key },
        )?;
    }
    Ok(())
}

/// A wrapping key equal to Vector 41's unrevealed next-set member: its
/// commitment is fixed on the chain, so the root's pre-rotation key would
/// sit in a host's custody.
#[test]
fn an_unrevealed_next_set_member_as_a_wrap_key_is_rejected() -> TestResult {
    let ring = Ring::new()?;
    let (root, active) = v41_entries()?;
    let (h1, _) = host_pair(1);
    let next = v41_next()?;
    rejects(
        &ring,
        "unrevealed-next-set-member-as-wrap-key",
        &v41()?,
        vec![root, active, host(h1, next, KeyCondition::Current)],
        ContentDefect::ListedPointCommitted { point: next },
    )
}

/// A wrapping key equal to the next-set key Vector 53 revealed.
#[test]
fn a_revealed_next_set_key_as_a_later_wrap_key_is_rejected() -> TestResult {
    let ring = Ring::new()?;
    let (root, active) = v41_entries()?;
    let (h1, _) = host_pair(1);
    let revealed = v41_next()?;
    rejects(
        &ring,
        "revealed-next-set-key-as-wrap-key",
        &v41_v53()?,
        vec![root, active, host(h1, revealed, KeyCondition::Current)],
        ContentDefect::PointReused { point: revealed },
    )
}

/// The reverse direction of commitment freshness: a `CommitmentRollover`
/// after H1 was installed fixes a commitment whose preimage is W1.
#[test]
fn a_commitment_to_an_earlier_wrap_key_is_rejected() -> TestResult {
    let ring = Ring::new()?;
    let (_, w1) = host_pair(1);
    let base = two_hosts(&ring)?;
    let rollover = EventPreimage::commitment_rollover(scp_kel::CommitmentRolloverFields {
        identifier: base.identifier,
        sequence: base.len(),
        predecessor_digest: base.head,
        reveal_group: group(&[0]),
        standing_root_group: group(&[0]),
        revealed_keys: vec![v41_next()?],
        continuation: fixes(&[w1], 1),
    });
    rejects_unit(
        "commitment-to-earlier-wrap-key",
        &base,
        sign_on(&ring, &base, &rollover)?,
        ContentDefect::CommitmentToListedPoint {
            commitment: prerotation_commitment(&w1),
        },
    )
}

/// A `RootRecovery` on `two_hosts` that reveals Vector 41's next-set member
/// and installs host entry `installed` beside K′ and a new `#active`, every
/// earlier key dropped `Superseded`.
fn recovery_installing(ring: &Ring, installed: KeyEntry) -> Result<(Base, Vec<u8>), Error> {
    let (root, active) = v41_entries()?;
    let (h1, w1) = host_pair(1);
    let (h2, w2) = host_pair(2);
    let base = two_hosts(ring)?;
    let previous = snapshot(
        vec![
            root,
            active,
            host(h1, w1, KeyCondition::Current),
            host(h2, w2, KeyCondition::Current),
        ],
        1,
    );
    let mut recovery = Recovery {
        base: &base,
        previous: &previous,
        signing: StandingRootSigning::CoSigns {
            standing_root_group: group(&[0]),
        },
        reveal: &[0],
        revealed: vec![v41_next()?],
        k_prime: &[point("scp-25-recovery-cosigns-root")],
        k_threshold: 1,
        active: point("scp-25-recovery-cosigns-active"),
        continuation: fixes(&[point("scp-25-recovery-cosigns-next")], 1),
    }
    .preimage()?;
    if let Some(snapshot) = recovery.key_state.as_mut() {
        snapshot.keys.insert(2, installed);
    }
    let unit = sign_on(ring, &base, &recovery)?;
    Ok((base, unit))
}

/// A `RootRecovery` whose new `Host` entry is the key the same event
/// reveals, and one whose new `Host` entry's wrapping key is.
#[test]
fn a_recovery_installing_a_host_entry_over_the_key_it_reveals_is_rejected() -> TestResult {
    let ring = Ring::new()?;
    let revealed = v41_next()?;
    let (h3, w3) = host_pair(3);
    let (base, unit) = recovery_installing(&ring, host(revealed, w3, KeyCondition::Current))?;
    rejects_unit(
        "recovery-host-key-is-revealed-key",
        &base,
        unit,
        ContentDefect::InstalledKeyRevealed { key: revealed },
    )?;
    let (base, unit) = recovery_installing(&ring, host(h3, revealed, KeyCondition::Current))?;
    rejects_unit(
        "recovery-host-wrap-key-is-revealed-key",
        &base,
        unit,
        ContentDefect::PointReused { point: revealed },
    )
}

// ---------------------------------------------------------------------------
// An inception that lists a `Host` entry installs it like every key it lists.
// ---------------------------------------------------------------------------

/// F1's inception with H1 under W1 listed `Current`, committing to
/// `next`.
fn inception_with_host(next: [u8; 33]) -> EventPreimage {
    let (h1, w1) = host_pair(1);
    let mut preimage = inception(
        &[point("pr3-f1-root")],
        1,
        &[0],
        point("pr3-f1-active"),
        fixes(&[next], 1),
    );
    if let Some(snapshot) = preimage.key_state.as_mut() {
        snapshot.keys.push(host(h1, w1, KeyCondition::Current));
    }
    preimage
}

/// The inception's `Host` entry, kept with its wrapping key by the next
/// event, is accepted, and a later host key under that wrapping key is
/// rejected, because the inception listed W1.
#[test]
fn a_host_entry_an_inception_lists_is_installed() -> TestResult {
    let ring = Ring::new()?;
    let (h1, w1) = host_pair(1);
    let (h2, _) = host_pair(2);
    let incepted = inception_base("FH", &ring, &inception_with_host(point("pr3-next-0")))?;
    let root = current(point("pr3-f1-root"), EntryRole::RootMember);
    let active = current(point("pr3-f1-active"), EntryRole::Active);
    let keys = vec![root, active, host(h1, w1, KeyCondition::Current)];
    let changed = rotated(&snapshot(keys, 1), "fh-kept-active");
    let kept = appended(&ring, &incepted, &key_state_on(&incepted, changed.clone()))?;
    assert_eq!(replayed_keys(&kept)?, changed.keys);

    let reused = snapshot(
        vec![
            root,
            active,
            host(h1, w1, KeyCondition::Current),
            host(h2, w1, KeyCondition::Current),
        ],
        1,
    );
    rejects_unit(
        "later-host-under-inception-wrap-key",
        &incepted,
        sign_on(&ring, &incepted, &key_state_on(&incepted, reused))?,
        ContentDefect::HostWrapKeyNotDistinct { wrap_key: w1 },
    )?;

    let after_retire = snapshot(vec![root, active, host(h1, w1, KeyCondition::Retired)], 1);
    let retired = appended(&ring, &incepted, &key_state_on(&incepted, after_retire))?;
    rejects_unit(
        "new-host-under-inception-wrap-key",
        &retired,
        sign_on(
            &ring,
            &retired,
            &key_state_on(
                &retired,
                snapshot(vec![root, active, host(h2, w1, KeyCondition::Current)], 1),
            ),
        )?,
        ContentDefect::PointReused { point: w1 },
    )
}
