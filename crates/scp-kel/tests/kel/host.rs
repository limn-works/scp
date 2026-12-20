//! The host role (`09-security-model.md` §9.7.4.2, "Key role" and the
//! key-state snapshot's order; `05-contexts.md` §5.16.5, "Host key"): the
//! 78-byte `Host` entry the codec writes and reads, and the encoder's
//! refusal of a `host_wrap_key` that disagrees with its entry's role, and
//! R3's rules over `Host` entries on a chain.
//!
//! Every expected byte string here is written out from §9.7.4.2's field
//! order, with keys spec 25 prints (Vectors 41, 109 and 111), and the
//! snapshot is Vector 114's; none is a value scp-kel produced.

use scp_did::{CustodyType, Identifier, KeyAlgorithm, KeyCondition, KeyEntry, KeyRole};
use scp_kel::{
    BodyError, BodyField, ContentDefect, DecodeError, EncodeError, EventPreimage, KeyStateFields,
    KeyStateSnapshot, SignatureForm, SignerGroup, decode_preimage, encode_preimage, replay,
};

use crate::chain_rows::{Expect, Row, check};
use crate::chain_support::{
    Base, NOT_A_POINT, Ring, Wire, current, host, key_state_on, point, sign_on, v41, v41_changed,
};
use crate::chain_valid::chain_of;
use crate::fixtures::{
    TestResult, V41_ACTIVE, V41_DIGEST, V41_IDENTIFIER, V41_ROOT, V41_WITNESS, V114_HOST_ADMIN,
    V114_HOST_MEMBER, V114_HOST_WRAP_ADMIN, V114_HOST_WRAP_MEMBER, array, bytes, identifier,
};

/// Where field 10 starts in a `KeyState`'s field bytes naming one root
/// index: fields 1 to 5 (74 bytes), field 6 (`BE32(1) ‖ 0x00`), field 7
/// (`BE32(1) ‖ 0x01`), and the four-byte sentinels of fields 8 and 9.
const KEY_STATE_SNAPSHOT_AT: usize = 74 + 5 + 5 + 4 + 4;

/// Vector 114's snapshot: Vector 41's snapshot at interval 7200 with Vector
/// 109's two host keys listed `Current` in the `Host` role, each beside
/// Vector 111's host wrapping key, written field by field from §9.7.4.2's
/// snapshot order: 327 bytes, of which each `Host` entry takes 78.
const SNAPSHOT_WITH_HOST: &str = concat!(
    // root_threshold, then the key-list count.
    "00000001",
    "00000004",
    // Root member: key, role 0x01, Current, compromised_from 0, Passkey,
    // EcdsaP256Sha256.
    "033b1cac23f45cf1cdfdf0b32f8f777b99166c1b69649c2295b1517883d47f3027",
    "01",
    "01",
    "0000000000000000",
    "01",
    "01",
    // `#active`: role 0x02.
    "0223702a648232f2d00713de9289753c2fbd4c4efa7e1e33905e3723a412b20aea",
    "02",
    "01",
    "0000000000000000",
    "01",
    "01",
    // Host: role 0x03, then its host_wrap_key at entry offset 45.
    "03c68778428c14523e6b1ee0a0e46dfb3097cbcb385e485ce12908de822877d25e",
    "03",
    "01",
    "0000000000000000",
    "01",
    "01",
    "03fdeba79445f14f211706b10c1fd7e7124f7fd8cfbd21860a20183f2238f9d5d6",
    // The member's host key and its host_wrap_key.
    "03ccb236e0f043a6490ac0c8463ee3cd2cb150fbca60753164151f72f2b449b5c9",
    "03",
    "01",
    "0000000000000000",
    "01",
    "01",
    "026a67d189fe170b3b647b4102d77cddcafeacd1a3f56b8a24f6a3297c8966e55b",
    // One witness, the interval 7200, the `Active` service role, no
    // delegator.
    "00000001",
    "575d27a9d81af87b505b07f00c00031382c4ca1f3b9bf03e874f25179e21bcae",
    "00001c20",
    "02",
    "0000000000000000000000000000000000000000000000000000000000000000",
);

const fn listed(key: [u8; 33], role: KeyRole, host_wrap_key: Option<[u8; 33]>) -> KeyEntry {
    KeyEntry {
        key,
        role,
        condition: KeyCondition::Current,
        compromised_from: 0,
        custody_type: CustodyType::Passkey,
        key_algorithm: KeyAlgorithm::EcdsaP256Sha256,
        host_wrap_key,
    }
}

/// A `KeyState` at sequence 1 of Vector 41's identity carrying `keys`, at
/// interval 7200, signed by root index 0 in the raw form.
fn key_state_with(keys: Vec<KeyEntry>) -> Result<EventPreimage, Box<dyn std::error::Error>> {
    Ok(EventPreimage::key_state(KeyStateFields {
        identifier: identifier(V41_IDENTIFIER)?,
        sequence: 1,
        predecessor_digest: array(V41_DIGEST)?,
        root_group: SignerGroup {
            indices: vec![0],
            forms: vec![SignatureForm::Raw],
        },
        key_state: KeyStateSnapshot {
            root_threshold: 1,
            keys,
            witnesses: vec![identifier(V41_WITNESS)?],
            witnessing_interval: 7200,
            service_key_role: KeyRole::Active,
            delegator: Identifier::ZERO,
        },
        seals: Vec::new(),
    }))
}

/// Vector 41's root and `#active` entries, then the admin and the member
/// host entries.
fn with_host() -> Result<EventPreimage, Box<dyn std::error::Error>> {
    key_state_with(vec![
        listed(array(V41_ROOT)?, KeyRole::RootMember, None),
        listed(array(V41_ACTIVE)?, KeyRole::Active, None),
        listed(
            array(V114_HOST_ADMIN)?,
            KeyRole::Host,
            Some(array(V114_HOST_WRAP_ADMIN)?),
        ),
        listed(
            array(V114_HOST_MEMBER)?,
            KeyRole::Host,
            Some(array(V114_HOST_WRAP_MEMBER)?),
        ),
    ])
}

/// §9.7.4.2: "45 bytes for every role but `Host` and 78 bytes for a `Host`
/// entry", the `Host` entry "then carries its `host_wrap_key`". The encoder
/// writes the hand-assembled snapshot, and the decoder reads that snapshot
/// back to the entry it lists.
#[test]
fn a_host_entry_encodes_as_78_bytes_with_its_wrap_key_after_the_algorithm() -> TestResult {
    let expected = bytes(SNAPSHOT_WITH_HOST)?;
    assert_eq!(
        expected.len(),
        4 + 4 + 45 + 45 + 78 + 78 + 4 + 32 + 4 + 1 + 32
    );
    let preimage = with_host()?;
    let encoded = encode_preimage(&preimage)?;
    let fields = encoded.fields();
    assert_eq!(
        fields.get(KEY_STATE_SNAPSHOT_AT..KEY_STATE_SNAPSHOT_AT + expected.len()),
        Some(expected.as_slice())
    );
    // The field bytes past the snapshot are field 11's `BE32(0)` and field
    // 12's `BE32(0)`, so the snapshot is the only width that changed.
    assert_eq!(
        fields.get(KEY_STATE_SNAPSHOT_AT + expected.len()..),
        Some(&[0u8; 8][..])
    );

    let mut written = fields.get(..KEY_STATE_SNAPSHOT_AT).ok_or("short")?.to_vec();
    written.extend_from_slice(&expected);
    written.extend_from_slice(&[0; 8]);
    let decoded = decode_preimage(&written)?;
    let host = decoded
        .preimage()
        .key_state
        .as_ref()
        .and_then(|snapshot| snapshot.keys.get(3))
        .ok_or("no fourth entry")?;
    assert_eq!(host.role, KeyRole::Host);
    assert_eq!(host.host_wrap_key, Some(array(V114_HOST_WRAP_MEMBER)?));
    assert_eq!(decoded.preimage(), &preimage);
    Ok(())
}

/// A `Host` entry with no wrap key would encode in 45 bytes, which the
/// decoder reads as a `Host` entry missing 33 bytes.
#[test]
fn encoder_rejects_a_host_entry_without_a_wrap_key() -> TestResult {
    let preimage = key_state_with(vec![
        listed(array(V41_ROOT)?, KeyRole::RootMember, None),
        listed(array(V41_ACTIVE)?, KeyRole::Active, None),
        listed(array(V114_HOST_ADMIN)?, KeyRole::Host, None),
    ])?;
    assert_eq!(
        encode_preimage(&preimage),
        Err(EncodeError::HostWrapKeyMismatch {
            entry: 2,
            role: KeyRole::Host,
        })
    );
    Ok(())
}

/// An `#active` entry carrying a wrap key would encode 33 bytes the decoder
/// reads as the start of the next entry.
#[test]
fn encoder_rejects_a_wrap_key_on_an_entry_outside_the_host_role() -> TestResult {
    let preimage = key_state_with(vec![
        listed(array(V41_ROOT)?, KeyRole::RootMember, None),
        listed(
            array(V41_ACTIVE)?,
            KeyRole::Active,
            Some(array(V114_HOST_WRAP_ADMIN)?),
        ),
    ])?;
    assert_eq!(
        encode_preimage(&preimage),
        Err(EncodeError::HostWrapKeyMismatch {
            entry: 1,
            role: KeyRole::Active,
        })
    );
    Ok(())
}

/// Field bytes that end inside the `Host` entry's wrap key: the key-list
/// count passes, because three entries of the 45-byte minimum still fit, and
/// the entry's 33-byte read runs out.
#[test]
fn a_host_entry_cut_inside_its_wrap_key_is_truncated() -> TestResult {
    let mut preimage = with_host()?;
    if let Some(snapshot) = preimage.key_state.as_mut() {
        snapshot.keys.truncate(3);
    }
    let encoded = encode_preimage(&preimage)?;
    // Fields 1 to 9, the threshold and count, two 45-byte entries, the host
    // entry's first 45 bytes, then 10 of its 33 wrap-key bytes.
    let cut = KEY_STATE_SNAPSHOT_AT + 8 + 45 + 45 + 45 + 10;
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
fn v41_entries() -> Result<(KeyEntry, KeyEntry), Box<dyn std::error::Error>> {
    Ok((
        current(array(V41_ROOT)?, KeyRole::RootMember),
        current(array(V41_ACTIVE)?, KeyRole::Active),
    ))
}

/// A `KeyState` on `base`, signed by its root, carrying Vector 41's
/// snapshot at interval 7200 with `edit` applied.
fn key_state_unit(
    ring: &Ring,
    base: &Base,
    edit: impl FnOnce(&mut KeyStateSnapshot),
) -> Result<(EventPreimage, Vec<u8>), Box<dyn std::error::Error>> {
    let mut snapshot = v41_changed()?;
    edit(&mut snapshot);
    let preimage = key_state_on(base, snapshot);
    let unit = sign_on(ring, base, &preimage)?;
    Ok((preimage, unit))
}

/// `base` extended by a `KeyState` listing `keys`.
fn extended(
    ring: &Ring,
    base: &Base,
    keys: Vec<KeyEntry>,
) -> Result<Base, Box<dyn std::error::Error>> {
    let (preimage, unit) = key_state_unit(ring, base, |s| s.keys = keys)?;
    Ok(base.then(&Wire::of(&preimage).fields(), unit, base.root.clone()))
}

/// Runs a row on `base` whose `KeyState` lists `keys`, expecting `defect`.
fn rejects(
    ring: &Ring,
    name: &'static str,
    base: &Base,
    edit: impl FnOnce(&mut KeyStateSnapshot),
    defect: ContentDefect,
) -> TestResult {
    let (_, unit) = key_state_unit(ring, base, edit)?;
    check(&Row {
        name,
        base: base.clone(),
        unit,
        expect: Expect::Content(defect),
    })
}

/// The key list replay derives at `base`'s head.
fn replayed_keys(base: &Base) -> Result<Vec<KeyEntry>, Box<dyn std::error::Error>> {
    Ok(replay(&chain_of(base)?).key_state().keys.clone())
}

/// Vector 41 extended by a `KeyState` installing H1 and H2 `Current`.
fn two_hosts(ring: &Ring) -> Result<Base, Box<dyn std::error::Error>> {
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
        |s| s.keys = vec![root, active, host(h1, NOT_A_POINT, KeyCondition::Current)],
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
        |s| s.keys = vec![root, active, host(h1, active.key, KeyCondition::Current)],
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
        |s| {
            s.keys = vec![
                root,
                active,
                host(h1, w1, KeyCondition::Current),
                host(h2, w1, KeyCondition::Current),
            ];
        },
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
    rejects(
        &ring,
        "service-key-role-host",
        &v41()?,
        |s| {
            s.keys = vec![root, active, host(h1, w1, KeyCondition::Current)];
            s.service_key_role = KeyRole::Host;
        },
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
        |s| {
            s.keys = vec![
                root,
                active,
                host(h1, w3, KeyCondition::Current),
                host(h2, w2, KeyCondition::Current),
            ];
        },
        ContentDefect::HostWrapKeyChanged { key: h1 },
    )
}

/// R3: "a `Host` entry the event installs whose `host_wrap_key` an earlier
/// event on the chain listed". H1 is retired with W1, and a later event
/// installs H3 under W1, which re-arms a wrapping key H1's custody held.
#[test]
fn a_wrap_key_an_earlier_event_listed_is_rejected_on_a_new_host_key() -> TestResult {
    let ring = Ring::new()?;
    let (root, active) = v41_entries()?;
    let (h1, w1) = host_pair(1);
    let (h2, w2) = host_pair(2);
    let (h3, _) = host_pair(3);
    let retired = extended(
        &ring,
        &two_hosts(&ring)?,
        vec![
            root,
            active,
            host(h2, w2, KeyCondition::Current),
            host(h1, w1, KeyCondition::Retired),
        ],
    )?;
    rejects(
        &ring,
        "new-host-reuses-retired-wrap-key",
        &retired,
        |s| {
            s.keys = vec![
                root,
                active,
                host(h2, w2, KeyCondition::Current),
                host(h3, w1, KeyCondition::Current),
            ];
        },
        ContentDefect::HostWrapKeyReused { wrap_key: w1 },
    )
}

/// A host key kept `Current` under its installed wrapping key across an
/// event that changes nothing about it is listed, not installed, so no
/// wrapping-key rule fires: the event changes only the witnessing interval.
#[test]
fn a_host_key_kept_with_its_wrap_key_across_an_unrelated_event_is_accepted() -> TestResult {
    let ring = Ring::new()?;
    let two = two_hosts(&ring)?;
    let keys = replayed_keys(&two)?;
    let (preimage, unit) = key_state_unit(&ring, &two, |s| {
        s.keys = keys.clone();
        s.witnessing_interval = 7201;
    })?;
    let next = two.then(&Wire::of(&preimage).fields(), unit, two.root.clone());
    let replayed = replay(&chain_of(&next)?);
    assert_eq!(replayed.key_state().keys, keys);
    assert_eq!(replayed.key_state().witnessing_interval, 7201);
    Ok(())
}

// ---------------------------------------------------------------------------
// SCP-382 criterion 4: "Rotation, retirement and compromise of a host key
// follow the device-key lifecycle" (§9.7.4.2 R8's successor rule), on H1 of
// `two_hosts`. H2 stays `Current` in every row.
// ---------------------------------------------------------------------------

/// `two_hosts` extended by an event listing `keys`, and the key list replay
/// derives there.
fn lifecycle(keys: Vec<KeyEntry>) -> Result<Vec<KeyEntry>, Box<dyn std::error::Error>> {
    let ring = Ring::new()?;
    replayed_keys(&extended(&ring, &two_hosts(&ring)?, keys)?)
}

/// The keys every lifecycle row keeps: root, `#active` and H2.
fn kept() -> Result<Vec<KeyEntry>, Box<dyn std::error::Error>> {
    let (root, active) = v41_entries()?;
    let (h2, w2) = host_pair(2);
    Ok(vec![root, active, host(h2, w2, KeyCondition::Current)])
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
        |s| s.keys = keys,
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
        |s| s.keys = keys,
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
        ..current(h1, KeyRole::Active)
    });
    rejects(
        &ring,
        "host-listed-as-active",
        &two_hosts(&ring)?,
        |s| s.keys = keys,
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
// R3 keeps the `#active` key out of that role (decision D3).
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
        |s| s.keys = vec![root, host(active.key, w1, KeyCondition::Current)],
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
        |s| s.keys = vec![root, active, host(active.key, w1, KeyCondition::Current)],
        ContentDefect::KeyListedTwice { key: active.key },
    )
}

/// R3: "a `Host` entry the event installs whose key an earlier event on
/// the chain listed, in any role". H1 is dropped, once `Retired` and once `Compromised`, and a later
/// event lists H1 `Current` in the `Host` role again with its own wrapping
/// key; both chains are discarded at that event. §9.7.1's false-alarm
/// withdrawal does not reach a `Host` key.
#[test]
fn a_dropped_host_key_listed_current_again_is_rejected() -> TestResult {
    let ring = Ring::new()?;
    let (root, active) = v41_entries()?;
    let (h1, w1) = host_pair(1);
    let (h2, w2) = host_pair(2);
    for dropped in [
        host(h1, w1, KeyCondition::Retired),
        KeyEntry {
            compromised_from: 1,
            ..host(h1, w1, KeyCondition::Compromised)
        },
    ] {
        let after_drop = extended(
            &ring,
            &two_hosts(&ring)?,
            vec![root, active, host(h2, w2, KeyCondition::Current), dropped],
        )?;
        rejects(
            &ring,
            "dropped-host-listed-again",
            &after_drop,
            |s| {
                s.keys = vec![
                    root,
                    active,
                    host(h2, w2, KeyCondition::Current),
                    host(h1, w1, KeyCondition::Current),
                ];
            },
            ContentDefect::HostKeyListedAgain { key: h1 },
        )?;
    }
    Ok(())
}
