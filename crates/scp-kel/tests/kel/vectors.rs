//! Spec 25's post-quantum key-event vectors (`25-test-vectors.md` §25.26,
//! §25.28 Vector 47, §25.29, §25.34 Vector 83; `09-security-model.md`
//! §9.7.4.2): each event rebuilt from its keys' seed labels through
//! scp-kel's constructors and encoder, compared with the bytes, digest,
//! identifier and encoded length spec 25 prints, decoded back, then signed
//! afresh by the fixture keys and accepted by `validate_inception` and
//! `validate_entry`. Composite and SLH-DSA signing are hedged, so spec 25
//! prints no signature and these tests sign each event themselves.
//!
//! The expected values are `fixtures.rs`'s constants. `scp-client-wasm`'s
//! `kel_cross_target_kat.rs` includes this file by path and runs the
//! builders below on wasm32.

use scp_did::{CustodyType, EntryRole, Identifier, IdentifierError, KeyCondition};
use scp_kel::{
    ChainPairing, Continuation, CustodyProbe, EntryValidation, EntryVerdict, EventPreimage,
    ForkRank, InceptionFields, IndexedSignature, KeyStateFields, ProbeSignature, RoutingKind,
    SnapshotEntry, StandingRootSigning, ValidatedChain, decode_preimage, derive_identifier,
    encode_preimage, host_key_fingerprint, key_event_seal, pair_chains, prerotation_commitment,
    routing_id, validate_entry, validate_inception,
};

use super::chain_support::{
    Base, Error, Recovery, Ring, current, device, fixes, host, inception, inception_base,
    key_state_on, rollover_on, root_group, root_member, rotated, sha256, snapshot,
};
use super::fixtures::{
    EventVector, SEPARATOR_LEN, TestResult, V41, V41_IDENTIFIER, V41_ROUTING_DID, V41_ROUTING_SVC,
    V47A_COMMITMENT, V47A_PREIMAGE, V47B_COMMITMENT, V47B_PREIMAGE, V50, V50_SEAL,
    V50_SEALED_DIGEST, V51, V51_IDENTIFIER, V51_INCEPTION, V51_ROUTING_DID, V53, V54, V55,
    V57_PADDED, V57_TEXT, V57_UPPERCASE, V68, V69, V69_COMPROMISED_ENTRY, V83A_MESSAGE,
    V83B_MESSAGE, V114, V114_DEVICE_ENTRY, V114_HOST_ENTRY_ADMIN, V114_WRAP_ADMIN,
    V165_FINGERPRINT, V165_PREIMAGE, assert_event_round_trip, read_unit,
};

// The seed labels spec 25 names: each key's seed is SHA-256(label)
// (§25.26, "Keys").
pub const V41_ROOT: &str = "scp-25-v41-root";
pub const V41_ACTIVE: &str = "scp-25-v41-active";
pub const V41_NEXT: &str = "scp-25-v41-next";
pub const V50_ACTIVE: &str = "scp-25-v50-active";
pub const V51_ACTIVE: &str = "scp-25-v51-active";
pub const V51_ROTATED: &str = "scp-25-v51-active-rotated";
pub const V51_NEXT: &str = "scp-25-v51-next";
pub const V53_NEXT: &str = "scp-25-v53-next";
pub const V69_ACTIVE: &str = "scp-25-v69-active";
pub const V114_HOST_ADMIN: &str = "scp-25-v114-host-admin";
pub const V114_HOST_MEMBER: &str = "scp-25-v114-host-member";
/// The label whose SHA-256 is Vector 50's sealed event digest.
const V50_SEALED_LABEL: &[u8] = b"scp-25-sealed-delegate-event";
/// The labels whose SHA-256 are Vector 114's fixture member-host wrapping id
/// and device wrapping id, which no key stands behind.
const V114_WRAP_MEMBER_LABEL: &[u8] = b"scp-25-v114-host-wrap-member";
const V114_DEVICE_LABEL: &[u8] = b"scp-25-v114-device-wrap";
/// `SCP-PREROTATION-COMMITMENT-V1:`, the commitment's separator (§9.7.4.2).
const PREROTATION_SEPARATOR: &[u8] = b"SCP-PREROTATION-COMMITMENT-V1:";
/// `SCP-CUSTODY-PROBE-V1:`, the custody probe's separator (§9.7.4.1 item 5).
const PROBE_SEPARATOR: &[u8] = b"SCP-CUSTODY-PROBE-V1:";

/// The bytes of a hex constant.
pub fn bytes(hex: &str) -> Result<Vec<u8>, Error> {
    Ok(hex::decode(hex)?)
}

/// The fixed-width value of a hex constant.
pub fn array<const N: usize>(hex: &str) -> Result<[u8; N], Error> {
    bytes(hex)?
        .try_into()
        .map_err(|_| format!("a hex constant of {N} bytes").into())
}

/// Vector 41's identity: the ring holding its keys, its inception, and the
/// chain the signed inception starts.
pub struct Identity41 {
    pub ring: Ring,
    pub inception: EventPreimage,
    pub base: Base,
    pub root: [u8; 32],
    pub active: [u8; 32],
    pub next: [u8; 32],
}

/// Vector 41: a 1-of-1 root, one `#active` key and a 1-of-1 next set, every
/// key a passkey; the inception is signed by root index 0.
pub fn v41() -> Result<Identity41, Error> {
    let mut ring = Ring::new();
    let root = ring.composite(V41_ROOT)?;
    let active = ring.composite(V41_ACTIVE)?;
    let next = ring.recovery(V41_NEXT)?;
    let continuation = fixes(&ring, &[next], 1)?;
    let inception = inception(&ring, &[root], 1, &[0], active, continuation)?;
    let base = inception_base("vector 41", &ring, &inception)?;
    Ok(Identity41 {
        ring,
        inception,
        base,
        root,
        active,
        next,
    })
}

/// Vector 50: `#active` rotated to a fresh key, with one key-event seal.
pub fn v50(identity: &mut Identity41) -> Result<EventPreimage, Error> {
    let active = identity.ring.composite(V50_ACTIVE)?;
    let base = &identity.base;
    let mut preimage = key_state_on(&identity.ring, base, rotated(&base.snapshot, active))?;
    preimage.seals = vec![key_event_seal(&sha256(&[V50_SEALED_LABEL]))];
    Ok(preimage)
}

/// Vector 114: Vector 41's two keys kept, then two `Host` entries and a
/// `Device` entry installed.
pub fn v114(identity: &mut Identity41) -> Result<EventPreimage, Error> {
    let admin = identity.ring.composite(V114_HOST_ADMIN)?;
    let member = identity.ring.composite(V114_HOST_MEMBER)?;
    let base = &identity.base;
    let mut keys = base.snapshot.keys.clone();
    keys.extend([
        host(admin, array(V114_WRAP_ADMIN)?, KeyCondition::Current),
        host(
            member,
            sha256(&[V114_WRAP_MEMBER_LABEL]),
            KeyCondition::Current,
        ),
        device(sha256(&[V114_DEVICE_LABEL]), KeyCondition::Current),
    ]);
    key_state_on(&identity.ring, base, snapshot(keys, 1))
}

/// Vector 53: a `CommitmentRollover` revealing Vector 41's next key and
/// committing to `scp-25-v53-next`.
pub fn v53(identity: &mut Identity41) -> Result<EventPreimage, Error> {
    let next = identity.ring.recovery(V53_NEXT)?;
    let continuation = fixes(&identity.ring, &[next], 1)?;
    rollover_on(
        &identity.ring,
        &identity.base,
        &[0],
        &[identity.next],
        continuation,
    )
}

/// Vector 68: Vector 53's rollover declaring abandonment.
pub fn v68(identity: &Identity41) -> Result<EventPreimage, Error> {
    rollover_on(
        &identity.ring,
        &identity.base,
        &[0],
        &[identity.next],
        Continuation::Abandons,
    )
}

/// Vectors 54 and 55: a `RootRecovery` under `signing` that reveals Vector
/// 41's next key and installs `scp-25-<name>-root` as K′ and
/// `scp-25-<name>-active`, committing to `scp-25-<name>-next`.
pub fn recovery(
    identity: &mut Identity41,
    name: &str,
    signing: StandingRootSigning,
) -> Result<EventPreimage, Error> {
    let k_prime = identity.ring.composite(&format!("scp-25-{name}-root"))?;
    let active = identity.ring.composite(&format!("scp-25-{name}-active"))?;
    let next = identity.ring.recovery(&format!("scp-25-{name}-next"))?;
    let continuation = fixes(&identity.ring, &[next], 1)?;
    Recovery {
        ring: &identity.ring,
        base: &identity.base,
        signing,
        reveal: &[0],
        revealed: &[identity.next],
        k_prime: &[k_prime],
        k_threshold: 1,
        active,
        continuation,
    }
    .preimage()
}

/// Vector 54's declaration: the standing root co-signs at root index 0.
pub fn co_signs() -> StandingRootSigning {
    StandingRootSigning::CoSigns {
        standing_root_group: root_group(&[0]),
    }
}

/// Vector 69: `#active` replaced and the old one dropped
/// `Compromised{from: 1}`.
pub fn v69(identity: &mut Identity41) -> Result<EventPreimage, Error> {
    let active = identity.ring.composite(V69_ACTIVE)?;
    let compromised = SnapshotEntry {
        condition: KeyCondition::Compromised,
        compromised_from: 1,
        ..current(identity.active, EntryRole::Active)
    };
    let keys = vec![
        root_member(identity.root),
        current(active, EntryRole::Active),
        compromised,
    ];
    key_state_on(&identity.ring, &identity.base, snapshot(keys, 1))
}

/// Vector 51's identity: a 1-of-8 root whose member i carries custody byte
/// i + 1 and an `#active` key in `Software`, and the `KeyState` that
/// rotates `#active`.
pub struct Identity51 {
    pub ring: Ring,
    pub inception: EventPreimage,
    pub base: Base,
    pub key_state: EventPreimage,
}

pub fn v51() -> Result<Identity51, Error> {
    let mut ring = Ring::new();
    let mut keys = Vec::new();
    for (index, custody_type) in CustodyType::ALL.iter().take(8).enumerate() {
        let root = ring.composite(&format!("scp-25-v51-root-{index}"))?;
        keys.push(SnapshotEntry {
            custody_type: *custody_type,
            ..root_member(root)
        });
    }
    let software = |key_id, condition| SnapshotEntry {
        condition,
        custody_type: CustodyType::Software,
        ..current(key_id, EntryRole::Active)
    };
    let active = ring.composite(V51_ACTIVE)?;
    let next = ring.recovery(V51_NEXT)?;
    let mut inception_keys = keys.clone();
    inception_keys.push(software(active, KeyCondition::Current));
    let key_state = snapshot(inception_keys, 1);
    let inception = EventPreimage::inception(InceptionFields {
        root_group: root_group(&[0]),
        installed_keys: ring.installed_by(None, &key_state)?,
        key_state,
        continuation: fixes(&ring, &[next], 1)?,
    });
    let base = inception_base("vector 51", &ring, &inception)?;
    let rotated_active = ring.composite(V51_ROTATED)?;
    keys.push(software(rotated_active, KeyCondition::Current));
    keys.push(software(active, KeyCondition::Superseded));
    let rotated_state = snapshot(keys, 1);
    let key_state = EventPreimage::key_state(KeyStateFields {
        identifier: base.identifier,
        sequence: 1,
        predecessor_digest: base.head,
        root_group: root_group(&[0]),
        installed_keys: ring.installed_by(Some(&base.snapshot), &rotated_state)?,
        key_state: rotated_state,
        seals: Vec::new(),
    });
    Ok(Identity51 {
        ring,
        inception,
        base,
        key_state,
    })
}

/// Encodes `preimage` and compares it with `vector`: the signed preimage's
/// length, fields 1 to 12 byte for byte, field 13 by its SHA-256 (or as
/// `BE32(0)`), and the digest. Decodes the fields back to `preimage` and
/// returns the signed preimage.
pub fn assert_vector(preimage: &EventPreimage, vector: &EventVector) -> Result<Vec<u8>, Error> {
    let encoded = encode_preimage(preimage)?;
    let signed = encoded.signed_preimage();
    assert_eq!(signed.len(), vector.signed_len);
    let fields = bytes(vector.fields_1_12)?;
    let (head, field_13) = signed
        .get(SEPARATOR_LEN..)
        .and_then(|rest| rest.split_at_checked(fields.len()))
        .ok_or("a signed preimage shorter than fields 1 to 12")?;
    assert_eq!(head, fields.as_slice());
    match vector.field_13_sha256 {
        Some(digest) => assert_eq!(sha256(&[field_13]), array(digest)?),
        None => assert_eq!(field_13, [0u8; 4]),
    }
    assert_eq!(encoded.event_digest(), array(vector.digest)?);
    assert_eq!(sha256(&[&signed]), array(vector.digest)?);
    assert_eq!(decode_preimage(encoded.fields())?.preimage(), preimage);
    Ok(signed)
}

/// The identifier an inception `preimage` derives (§9.7.4.2 R13), compared
/// with `expected`, both through `derive_identifier` and the encoder.
pub fn assert_identifier(preimage: &EventPreimage, expected: &str) -> Result<Identifier, Error> {
    let identifier = derive_identifier(preimage)?;
    assert_eq!(identifier, Identifier::from_bytes(array(expected)?));
    assert_eq!(
        encode_preimage(preimage)?.inception_identifier(),
        Some(identifier)
    );
    Ok(identifier)
}

/// The signed unit `unit` of `signed` reads back whole, and its encoded
/// length, read by the header decode and measured, is the vector's.
fn assert_unit(unit: &[u8], signed: &[u8], vector: &EventVector) -> TestResult {
    assert_event_round_trip(unit, signed, &array(vector.digest)?)?;
    assert_eq!(read_unit(unit)?.header().encoded_len(), vector.encoded_len);
    let measured = unit.len().checked_sub(4).ok_or("a unit under 4 bytes")?;
    assert_eq!(u64::try_from(measured)?, vector.encoded_len);
    Ok(())
}

/// The one chain `validate_entry` returns for `base`, with no discard.
fn valid_chain(base: &Base) -> Result<ValidatedChain, Error> {
    let EntryValidation { verdict, discarded } = validate_entry(&base.identifier, &base.refs());
    if !discarded.is_empty() {
        return Err(format!("{}: discards {discarded:?}", base.name).into());
    }
    let EntryVerdict::Valid { chains } = &verdict else {
        return Err(format!("{}: {verdict:?}", base.name).into());
    };
    chains
        .single()
        .cloned()
        .ok_or_else(|| format!("{}: {chains:?}", base.name).into())
}

/// `identity`'s chain extended by `preimage`, signed afresh, checked against
/// `vector` and validated.
fn extend_and_validate(
    identity: &Identity41,
    preimage: &EventPreimage,
    vector: &EventVector,
) -> Result<ValidatedChain, Error> {
    let signed = assert_vector(preimage, vector)?;
    let chain = identity.base.extend(&identity.ring, preimage)?;
    let unit = chain
        .units
        .last()
        .ok_or("the extended chain holds a unit")?;
    assert_unit(unit, &signed, vector)?;
    let validated = valid_chain(&chain)?;
    assert_eq!(validated.head_digest(), array(vector.digest)?);
    Ok(validated)
}

#[test]
fn vector_41_inception() -> TestResult {
    let identity = v41()?;
    let signed = assert_vector(&identity.inception, &V41)?;
    let identifier = assert_identifier(&identity.inception, V41_IDENTIFIER)?;
    assert_eq!(identity.base.identifier, identifier);
    assert_eq!(
        routing_id(RoutingKind::KeyEvents, &identifier),
        array(V41_ROUTING_DID)?
    );
    assert_eq!(
        routing_id(RoutingKind::ServiceRecord, &identifier),
        array(V41_ROUTING_SVC)?
    );
    validate_inception(&signed).map_err(|refusal| format!("{refusal:?}"))?;
    let unit = identity.base.units.first().ok_or("the inception unit")?;
    assert_unit(unit, &signed, &V41)?;
    let chain = valid_chain(&identity.base)?;
    assert_eq!(chain.identifier(), identifier);
    assert_eq!(chain.head_digest(), array(V41.digest)?);
    Ok(())
}

/// Vector 47: each commitment over its 48-byte SLH-DSA key, recomputed by
/// `prerotation_commitment` and from the preimage spec 25 prints.
#[test]
fn vector_47_prerotation_commitments() -> TestResult {
    let mut identity = v41()?;
    let next_53 = identity.ring.recovery(V53_NEXT)?;
    for (key_id, preimage, commitment) in [
        (identity.next, V47A_PREIMAGE, V47A_COMMITMENT),
        (next_53, V47B_PREIMAGE, V47B_COMMITMENT),
    ] {
        let key = identity.ring.get(&key_id)?.recovery_key()?;
        assert_eq!(
            bytes(preimage)?,
            [PREROTATION_SEPARATOR, key.as_bytes()].concat()
        );
        assert_eq!(prerotation_commitment(&key), array(commitment)?);
        assert_eq!(sha256(&[&bytes(preimage)?]), array(commitment)?);
    }
    assert_ne!(V47A_COMMITMENT, V47B_COMMITMENT);
    Ok(())
}

/// Vector 50: fields 9 and 12 are each `BE32(0)` and field 11 holds the
/// seal over the fixture digest.
#[test]
fn vector_50_key_state_and_seal() -> TestResult {
    let mut identity = v41()?;
    let preimage = v50(&mut identity)?;
    assert_eq!(sha256(&[V50_SEALED_LABEL]), array(V50_SEALED_DIGEST)?);
    assert_eq!(key_event_seal(&array(V50_SEALED_DIGEST)?), array(V50_SEAL)?);
    assert_eq!(preimage.seals, vec![array::<32>(V50_SEAL)?]);
    extend_and_validate(&identity, &preimage, &V50)?;
    Ok(())
}

/// Vector 51: the inception's nine entries carry the nine registered
/// `CustodyType` bytes in order, and the rotation validates.
#[test]
fn vector_51_custody_registry() -> TestResult {
    let identity = v51()?;
    let signed = assert_vector(&identity.inception, &V51_INCEPTION)?;
    let identifier = assert_identifier(&identity.inception, V51_IDENTIFIER)?;
    assert_eq!(
        routing_id(RoutingKind::KeyEvents, &identifier),
        array(V51_ROUTING_DID)?
    );
    let custody: Vec<CustodyType> = identity
        .inception
        .key_state
        .as_ref()
        .ok_or("an inception carries a snapshot")?
        .keys
        .iter()
        .map(|entry| entry.custody_type)
        .collect();
    assert_eq!(custody, CustodyType::ALL);
    validate_inception(&signed).map_err(|refusal| format!("{refusal:?}"))?;
    let unit = identity.base.units.first().ok_or("the inception unit")?;
    assert_unit(unit, &signed, &V51_INCEPTION)?;
    let signed = assert_vector(&identity.key_state, &V51)?;
    let chain = identity.base.extend(&identity.ring, &identity.key_state)?;
    let unit = chain.units.last().ok_or("the key-state unit")?;
    assert_unit(unit, &signed, &V51)?;
    assert_eq!(valid_chain(&chain)?.head_digest(), array(V51.digest)?);
    Ok(())
}

/// Vector 114 and Vector 165: two `Host` entries and a `Device` entry, and
/// the admin host key's fingerprint under Vector 41's identifier.
#[test]
fn vector_114_hosts_and_device_and_vector_165_fingerprint() -> TestResult {
    let mut identity = v41()?;
    let preimage = v114(&mut identity)?;
    let fields = encode_preimage(&preimage)?;
    for entry in [V114_HOST_ENTRY_ADMIN, V114_DEVICE_ENTRY] {
        let entry = bytes(entry)?;
        assert!(fields.fields().windows(entry.len()).any(|at| at == entry));
    }
    // Field 13 carries the two host keys and none for the `Device` entry.
    assert_eq!(preimage.installed_keys.len(), 2);
    extend_and_validate(&identity, &preimage, &V114)?;

    let admin = identity.ring.composite(V114_HOST_ADMIN)?;
    let operator = *identity.base.identifier.as_bytes();
    let wrap = array(V114_WRAP_ADMIN)?;
    let expected: [u8; 20] = array(V165_FINGERPRINT)?;
    assert_eq!(host_key_fingerprint(&operator, &admin, &wrap), expected);
    let fingerprint_preimage = bytes(V165_PREIMAGE)?;
    assert_eq!(
        fingerprint_preimage,
        [
            b"SCP-HOST-KEY-FINGERPRINT-V1:".as_slice(),
            &operator,
            &admin,
            &wrap
        ]
        .concat()
    );
    assert_eq!(
        sha256(&[&fingerprint_preimage]).get(..20),
        Some(expected.as_slice())
    );
    Ok(())
}

#[test]
fn vector_53_commitment_rollover() -> TestResult {
    let mut identity = v41()?;
    let preimage = v53(&mut identity)?;
    extend_and_validate(&identity, &preimage, &V53)?;
    Ok(())
}

/// Vector 68: field 12 is the one byte `0x00`, and the chain it ends is
/// valid.
#[test]
fn vector_68_abandoning_rollover() -> TestResult {
    let identity = v41()?;
    let preimage = v68(&identity)?;
    let fields = bytes(V68.fields_1_12)?;
    assert_eq!(fields.last(), Some(&0x00));
    extend_and_validate(&identity, &preimage, &V68)?;
    Ok(())
}

/// Vectors 54, 55 and 56: both recoveries validate, and R6 ranks the
/// co-signed suffix 1 and the `Lost` suffix 2 past Vector 41's inception.
#[test]
fn vectors_54_55_recoveries_and_vector_56_ranking() -> TestResult {
    let mut identity = v41()?;
    let co_signed = recovery(&mut identity, "v54", co_signs())?;
    let lost = recovery(&mut identity, "v55", StandingRootSigning::Lost)?;
    let suffix_a = extend_and_validate(&identity, &co_signed, &V54)?;
    let suffix_b = extend_and_validate(&identity, &lost, &V55)?;
    let ChainPairing::Diverged(divergence) = pair_chains(&suffix_a, &suffix_b)? else {
        return Err("Vectors 54 and 55 diverge after Vector 41".into());
    };
    assert_eq!(divergence.shared_prefix_head, array(V41.digest)?);
    assert_eq!(divergence.fork_position, 1);
    assert_eq!(divergence.ranks, [ForkRank::Rank1, ForkRank::Rank2]);
    Ok(())
}

/// Vector 57: the text form of Vector 41's identifier, and the two
/// variants a parser refuses.
#[test]
fn vector_57_text_form() -> TestResult {
    let identifier = Identifier::from_bytes(array(V41_IDENTIFIER)?);
    assert_eq!(identifier.to_string(), V57_TEXT);
    assert_eq!(V57_TEXT.parse::<Identifier>()?, identifier);
    for variant in [V57_UPPERCASE, V57_PADDED] {
        assert!(matches!(
            variant.parse::<Identifier>(),
            Err(IdentifierError::NonCanonicalIdentifier { .. })
        ));
    }
    Ok(())
}

/// Vector 69: the dropped `#active` replays as `Compromised` from
/// position 1.
#[test]
fn vector_69_compromised_drop() -> TestResult {
    let mut identity = v41()?;
    let preimage = v69(&mut identity)?;
    let entry = bytes(V69_COMPROMISED_ENTRY)?;
    let fields = encode_preimage(&preimage)?;
    assert!(fields.fields().windows(entry.len()).any(|at| at == entry));
    let chain = extend_and_validate(&identity, &preimage, &V69)?;
    assert_eq!(chain.compromised_from(&identity.active), Some(1));
    Ok(())
}

/// Vector 83: the probe message is the 21-byte separator then the 32-byte
/// nonce, unhashed, and a signature over a probe by Vector 41's next member
/// under `Recovery`, and by its root member under `Root`, verifies as a
/// probe signature and fails against another key.
#[test]
fn vector_83_custody_probe() -> TestResult {
    let mut counting = [0u8; 32];
    for (byte, value) in counting.iter_mut().zip(0u8..) {
        *byte = value;
    }
    for (message, nonce) in [(V83A_MESSAGE, counting), (V83B_MESSAGE, [0x5A; 32])] {
        assert_eq!(
            bytes(message)?,
            [PROBE_SEPARATOR, nonce.as_slice()].concat()
        );
        assert_eq!(CustodyProbe::new(nonce).message().to_vec(), bytes(message)?);
    }
    let probe = CustodyProbe::fresh()?;
    let message = probe.message();
    assert_eq!(message.len(), 53);
    assert_eq!(message.get(..PROBE_SEPARATOR.len()), Some(PROBE_SEPARATOR));
    assert_ne!(CustodyProbe::fresh()?.message(), message);
    let identity = v41()?;
    for key_id in [identity.next, identity.root] {
        let key = identity.ring.get(&key_id)?;
        let signature = match key.sign(&message)? {
            IndexedSignature::Composite(field) => ProbeSignature::composite(field),
            IndexedSignature::SlhDsa(signature) => ProbeSignature::slh_dsa(&signature),
        };
        assert_eq!(signature.algorithm(), key.algorithm());
        signature.verify(&probe, &key.public)?;
        let other = &identity.ring.get(&identity.active)?.public;
        assert!(signature.verify(&probe, other).is_err());
    }
    Ok(())
}
