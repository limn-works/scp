//! `decode_preimage`'s rejections (`09-security-model.md` §9.7.4.2): the
//! count-bound rule, the algorithm-list pairing, the exact encoded length,
//! truncation at every fixed field, trailing bytes, unregistered
//! discriminators, the `compromised_from` rule, the two readings of fields 12
//! and 13, and `derive_identifier`'s refusals. Each test mutates one byte or
//! one length of the field bytes of an event the harness builds on F1
//! (`chain_support::f1`). A header failure is a `DecodeError::Header` and a
//! body failure a `DecodeError::Body`.

use scp_crypto::key_id::SigningAlgorithm;
use scp_crypto::slh_dsa::SlhDsaPublicKey;
use scp_did::{
    CommitmentEntry, CustodyType, DiscriminatorKind, KeyAlgorithm, KeyCondition,
    UnknownDiscriminator,
};
use scp_kel::constants::{MAX_EVENT_BYTES, MAX_NEXT_SET_SIZE, MAX_ROOT_SET_SIZE};
use scp_kel::{
    AlgorithmListLength, AlgorithmNotAdmitted, BodyError, BodyField, BodyList, Continuation,
    DecodeError, DeriveIdentifierError, DidDiscriminatorField, EncodeError, EventKind,
    EventPreimage, HeaderDiscriminator, HeaderError, HeaderField, InstalledKey, KeyStateSnapshot,
    ListField, RootRecoveryFields, SignerGroup, SignerGroupRole, SignerList, StandingRootSigning,
    decode_preimage, derive_identifier, encode_preimage,
};

use crate::chain_support::{
    COMPOSITE_KEY_LEN, ENTRY_ALGORITHM, ENTRY_CONDITION, ENTRY_CUSTODY, ENTRY_LEN, ENTRY_ROLE,
    Error, Fixture, HOST_ENTRY_LEN, RECOVERY_KEY_LEN, Wire, device, entry_at, f1, fixes, host,
    inception, key_state_on, reveal_group, rollover_on, root_group, rotated, service_role_at,
    sha256, signed, signed_of,
};
use crate::fixtures::{SEPARATOR_LEN, TestResult};

// Offsets into F1's inception field bytes, from §9.7.4.2's field order: one
// root member and the `#active` key in a two-entry snapshot, two commitments,
// and two installed keys in field 13. `inception_offsets_land_on_their_fields`
// checks each against the byte it must hold.
const KIND: usize = 0;
const STANDING_ROOT: usize = 73;
const INDEX_COUNT: usize = 74;
const ALGORITHM_COUNT: usize = 79;
const ALGORITHM: usize = 83;
const REVEALED_COUNT: usize = 84;
const ROOT_SET_COUNT: usize = 88;
const ROOT_SET_THRESHOLD: usize = ROOT_SET_COUNT + 4 + 32;
const SNAPSHOT: usize = ROOT_SET_THRESHOLD + 4;
const KEY_COUNT: usize = SNAPSHOT + 4;
const ENTRY_0: usize = KEY_COUNT + 4;
const ENTRY_1: usize = ENTRY_0 + ENTRY_LEN;
/// Within a key entry, `compromised_from`, after the 32-byte `key_id`, the
/// role and the condition.
const COMPROMISED_FROM: usize = 34;
/// The service-key role, directly after the last key entry (§9.7.4.2).
const SERVICE_KEY_ROLE: usize = ENTRY_1 + ENTRY_LEN;
const SEAL_COUNT: usize = SERVICE_KEY_ROLE + 1 + 32;
const CONTINUATION: usize = SEAL_COUNT + 4;
const COMMITMENT_COUNT: usize = CONTINUATION + 1;
const COMMITMENT_CUSTODY: usize = COMMITMENT_COUNT + 4 + 32;
const COMMITMENT_ALGORITHM: usize = COMMITMENT_CUSTODY + 1;
/// One commitment entry: commitment 32, custody 1, algorithm 1.
const COMMITMENT_ENTRY_LEN: usize = 34;
const NEXT_THRESHOLD: usize = COMMITMENT_COUNT + 4 + 2 * COMMITMENT_ENTRY_LEN;
const INSTALLED_KEY_COUNT: usize = NEXT_THRESHOLD + 4;
const FIELD_LEN: usize = INSTALLED_KEY_COUNT + 4 + 2 * COMPOSITE_KEY_LEN;

/// A `KeyState` on F1 carries field 9's 4-byte sentinel, so its snapshot
/// starts 36 bytes before the inception's and its seal count follows the
/// same 129-byte snapshot.
const KEY_STATE_SNAPSHOT: usize = REVEALED_COUNT + 4 + 4;
const KEY_STATE_SEAL_COUNT: usize = KEY_STATE_SNAPSHOT + (SEAL_COUNT - SNAPSHOT);

/// The bytes of one composite indexed signature, the one root-group
/// signature length (§9.18.17 `MAX_EVENT_BYTES`).
const COMPOSITE_SIGNATURE_LEN: usize = 4732;

/// F1's inception, rebuilt from F1's ring as `chain_support::fixture` builds
/// it, with its field bytes from the harness writer.
struct F1Inception {
    fixture: Fixture,
    preimage: EventPreimage,
    fields: Vec<u8>,
}

fn f1_inception() -> Result<F1Inception, Error> {
    let fixture = f1()?;
    let preimage = inception(
        &fixture.ring,
        &fixture.roots,
        1,
        &[0],
        fixture.active,
        fixes(&fixture.ring, &fixture.next, 1)?,
    )?;
    let fields = Wire::of(&preimage).fields();
    let unit = fixture.base.units.first().ok_or("F1 has no inception")?;
    assert_eq!(signed(&fields).as_slice(), signed_of(unit)?);
    Ok(F1Inception {
        fixture,
        preimage,
        fields,
    })
}

fn inception_fields() -> Result<Vec<u8>, Error> {
    Ok(f1_inception()?.fields)
}

fn inception_with(offset: usize, value: u8) -> Result<Vec<u8>, Error> {
    let mut bytes = inception_fields()?;
    *bytes.get_mut(offset).ok_or("offset past the inception")? = value;
    Ok(bytes)
}

/// A `KeyState` after F1's inception that keeps F1's snapshot, installs no
/// key and carries one seal, with its field bytes.
fn f1_key_state(fixture: &Fixture) -> Result<(EventPreimage, Vec<u8>), Error> {
    let mut preimage = key_state_on(&fixture.ring, &fixture.base, fixture.base.snapshot.clone())?;
    preimage.seals = vec![[5; 32]];
    let fields = Wire::of(&preimage).fields();
    Ok((preimage, fields))
}

fn key_state_fields() -> Result<Vec<u8>, Error> {
    Ok(f1_key_state(&f1()?)?.1)
}

fn count_at(bytes: &[u8], offset: usize) -> Result<u32, Error> {
    let window = bytes.get(offset..offset + 4).ok_or("count past the end")?;
    Ok(u32::from_be_bytes(<[u8; 4]>::try_from(window)?))
}

#[test]
fn inception_offsets_land_on_their_fields() -> TestResult {
    let f = f1_inception()?;
    let bytes = &f.fields;
    let wire = Wire::of(&f.preimage);
    assert_eq!(wire.head.len(), INDEX_COUNT);
    assert_eq!(INDEX_COUNT + wire.indices.len(), ALGORITHM_COUNT);
    assert_eq!(ALGORITHM_COUNT + wire.algorithms.len(), REVEALED_COUNT);
    assert_eq!(REVEALED_COUNT + wire.revealed.len(), ROOT_SET_COUNT);
    assert_eq!(ROOT_SET_COUNT + wire.installed.len(), SNAPSHOT);
    assert_eq!(SNAPSHOT + wire.snapshot.len(), SEAL_COUNT);
    assert_eq!(SEAL_COUNT + wire.seals.len(), CONTINUATION);
    assert_eq!(CONTINUATION + wire.continuation.len(), INSTALLED_KEY_COUNT);
    assert_eq!(bytes.len(), FIELD_LEN);

    assert_eq!(bytes.get(KIND), Some(&0x01));
    assert_eq!(bytes.get(STANDING_ROOT), Some(&0x00));
    assert_eq!(count_at(bytes, INDEX_COUNT)?, 1);
    assert_eq!(count_at(bytes, ALGORITHM_COUNT)?, 1);
    assert_eq!(bytes.get(ALGORITHM), Some(&0x01));
    assert_eq!(count_at(bytes, REVEALED_COUNT)?, 0);
    assert_eq!(count_at(bytes, ROOT_SET_COUNT)?, 1);
    let root = f.fixture.roots.first().ok_or("F1 has no root")?;
    assert_eq!(
        bytes.get(ROOT_SET_COUNT + 4..ROOT_SET_THRESHOLD),
        Some(&root[..])
    );
    assert_eq!(count_at(bytes, ROOT_SET_THRESHOLD)?, 1);
    assert_eq!(count_at(bytes, SNAPSHOT)?, 1);
    assert_eq!(count_at(bytes, KEY_COUNT)?, 2);
    assert_eq!(bytes.get(ENTRY_0..ENTRY_0 + 32), Some(&root[..]));
    assert_eq!(bytes.get(ENTRY_0 + ENTRY_ROLE), Some(&0x01));
    assert_eq!(bytes.get(ENTRY_1 + ENTRY_ROLE), Some(&0x02));
    assert_eq!(bytes.get(ENTRY_0 + ENTRY_CONDITION), Some(&0x01));
    assert_eq!(
        bytes.get(ENTRY_0 + COMPROMISED_FROM..ENTRY_0 + ENTRY_CUSTODY),
        Some(&[0u8; 8][..])
    );
    assert_eq!(bytes.get(ENTRY_0 + ENTRY_CUSTODY), Some(&0x01));
    assert_eq!(bytes.get(ENTRY_0 + ENTRY_ALGORITHM), Some(&0x01));
    assert_eq!(bytes.get(SERVICE_KEY_ROLE), Some(&0x02));
    assert_eq!(count_at(bytes, SEAL_COUNT)?, 0);
    assert_eq!(bytes.get(CONTINUATION), Some(&0x01));
    assert_eq!(count_at(bytes, COMMITMENT_COUNT)?, 2);
    assert_eq!(bytes.get(COMMITMENT_CUSTODY), Some(&0x01));
    assert_eq!(bytes.get(COMMITMENT_ALGORITHM), Some(&0x02));
    assert_eq!(count_at(bytes, NEXT_THRESHOLD)?, 1);
    assert_eq!(count_at(bytes, INSTALLED_KEY_COUNT)?, 2);
    let root_key = f.fixture.ring.get(root)?.composite_key()?;
    assert_eq!(
        bytes.get(INSTALLED_KEY_COUNT + 4..INSTALLED_KEY_COUNT + 4 + COMPOSITE_KEY_LEN),
        Some(&root_key.as_bytes()[..])
    );

    let (_, key_state) = f1_key_state(&f.fixture)?;
    assert_eq!(count_at(&key_state, ROOT_SET_COUNT)?, 0);
    assert_eq!(count_at(&key_state, KEY_STATE_SNAPSHOT)?, 1);
    assert_eq!(count_at(&key_state, KEY_STATE_SEAL_COUNT)?, 1);
    Ok(())
}

// ---------------------------------------------------------------------------
// The count-bound rule (§9.7.4.2): a list is capped by the `MAX_*` §9.18.17
// registers for it and otherwise only by the bytes remaining. Every count
// here is written into the bytes, never through the encoder, so the decoder
// is tested on wire input the encoder could not produce. Every list that
// decodes re-encodes to the identical bytes.
// ---------------------------------------------------------------------------

fn n(count: u32) -> Result<usize, Error> {
    Ok(usize::try_from(count)?)
}

/// The decode error a list's count over its maximum produces: a header
/// error for a list of fields 6 and 7, a body error otherwise.
const fn over_max(list: ListField, count: u32, max: u32) -> DecodeError {
    match list {
        ListField::Signer(list) => {
            DecodeError::Header(HeaderError::CountOverMax { list, count, max })
        }
        ListField::Body(list) => DecodeError::Body(BodyError::CountOverMax { list, count, max }),
    }
}

/// The decode error a list's count past the remaining bytes produces.
const fn over_remaining(list: ListField, count: u32, remaining: usize) -> DecodeError {
    match list {
        ListField::Signer(list) => DecodeError::Header(HeaderError::CountOverRemaining {
            list,
            count,
            remaining,
        }),
        ListField::Body(list) => DecodeError::Body(BodyError::CountOverRemaining {
            list,
            count,
            remaining,
        }),
    }
}

const fn header_cut(field: HeaderField) -> DecodeError {
    DecodeError::Header(HeaderError::Truncated { field })
}

const fn body_cut(field: BodyField) -> DecodeError {
    DecodeError::Body(BodyError::Truncated { field })
}

/// Replaces the list whose count sits at `offset` in `bytes` (holding
/// `old` elements of `element.len()` bytes) with `count` copies of
/// `element`, writing the count directly.
fn splice_list(
    bytes: &[u8],
    offset: usize,
    old: usize,
    element: &[u8],
    count: u32,
) -> Result<Vec<u8>, Error> {
    let end = offset + 4 + old * element.len();
    let mut out = bytes.get(..offset).ok_or("offset past the end")?.to_vec();
    out.extend_from_slice(&count.to_be_bytes());
    for _ in 0..count {
        out.extend_from_slice(element);
    }
    out.extend_from_slice(bytes.get(end..).ok_or("list past the end")?);
    Ok(out)
}

/// Replaces one signer group's index list (count at `index_offset`) and
/// algorithm list (count at `algorithm_offset`), each holding one entry,
/// with `count` copies of index 0 and of `algorithm`, so the two lists stay
/// paired. The algorithm list follows the index list, so it is spliced
/// first and the index list's offset still holds.
fn splice_group(
    bytes: &[u8],
    index_offset: usize,
    algorithm_offset: usize,
    count: u32,
    algorithm: SigningAlgorithm,
) -> Result<Vec<u8>, Error> {
    let algorithms = splice_list(bytes, algorithm_offset, 1, &[algorithm.to_byte()], count)?;
    splice_list(&algorithms, index_offset, 1, &[0], count)
}

/// Asserts `bytes` decode and re-encode to the identical bytes.
fn assert_decodes_identically(bytes: &[u8]) -> TestResult {
    let decoded = decode_preimage(bytes)?;
    assert_eq!(encode_preimage(decoded.preimage())?.fields(), bytes);
    Ok(())
}

/// Asserts the list `with_count` writes decodes at `max` and is rejected at
/// `max + 1`, with an error that names the list.
fn assert_capped(
    with_count: impl Fn(u32) -> Result<Vec<u8>, Error>,
    list: ListField,
    max: u32,
) -> TestResult {
    assert_decodes_identically(&with_count(max)?)?;
    let error = decode_preimage(&with_count(max + 1)?)
        .err()
        .ok_or("a list over its maximum decoded")?;
    assert_eq!(error, over_max(list, max + 1, max));
    assert!(error.to_string().contains(&list.to_string()));
    Ok(())
}

/// Asserts the list at `offset` decodes with `count` entries, past every
/// registered maximum: §9.18.17 registers none for it.
fn assert_uncapped(
    bytes: &[u8],
    offset: usize,
    old: usize,
    element: &[u8],
    count: u32,
) -> TestResult {
    assert_decodes_identically(&splice_list(bytes, offset, old, element, count)?)
}

/// One past the largest registered list maximum.
const PAST_EVERY_CAP: u32 = if MAX_ROOT_SET_SIZE > MAX_NEXT_SET_SIZE {
    MAX_ROOT_SET_SIZE + 1
} else {
    MAX_NEXT_SET_SIZE + 1
};

/// A 48-byte revealed key whose every byte is `byte`: every 48-byte string
/// is an SLH-DSA-SHA2-192s public key (§9.5 "Key validation").
fn revealed_key(byte: u8) -> Result<SlhDsaPublicKey, Error> {
    Ok(SlhDsaPublicKey::from_bytes(&[byte; RECOVERY_KEY_LEN])?)
}

/// A `CommitmentRollover`'s field bytes on F1: two groups (reveal, then
/// standing root) of one index and one algorithm each, so field 6's counts
/// sit at 74 and 79, field 7's at 84 and 89, and the revealed-key count at
/// 94.
fn rollover_fields() -> Result<Vec<u8>, Error> {
    let f = f1()?;
    let next = *f.next.first().ok_or("F1 has no next key")?;
    let rollover = rollover_on(&f.ring, &f.base, &[0], &[next], Continuation::Abandons)?;
    let bytes = Wire::of(&rollover).fields();
    for offset in [74, 79, 84, 89, 94] {
        assert_eq!(count_at(&bytes, offset)?, 1);
    }
    Ok(bytes)
}

/// A co-signed `RootRecovery`'s field bytes on F1: three groups (reveal, K′,
/// standing root) of one index and one algorithm each, so field 6's counts
/// sit at 74, 79 and 84, and field 7's at 89, 94 and 99.
fn root_recovery_fields() -> Result<Vec<u8>, Error> {
    let f = f1()?;
    let recovery = EventPreimage::root_recovery(RootRecoveryFields {
        identifier: f.base.identifier,
        sequence: 1,
        predecessor_digest: f.base.head,
        standing_root_signing: StandingRootSigning::CoSigns {
            standing_root_group: root_group(&[0]),
        },
        reveal_group: reveal_group(&[0]),
        replacement_root_group: root_group(&[0]),
        revealed_keys: f
            .ring
            .reveals(f.next.get(..1).ok_or("F1 has no next key")?)?,
        key_state: f.base.snapshot.clone(),
        continuation: Continuation::Abandons,
        installed_keys: Vec::new(),
    });
    let bytes = Wire::of(&recovery).fields();
    for offset in [74, 79, 84, 89, 94, 99] {
        assert_eq!(count_at(&bytes, offset)?, 1);
    }
    Ok(bytes)
}

#[test]
fn reveal_group_index_list_is_capped_at_max_next_set_size() -> TestResult {
    let list = ListField::Signer(SignerList::Indices(SignerGroupRole::Reveal));
    let reveal = SigningAlgorithm::SlhDsaSha2_192s;
    let rollover = rollover_fields()?;
    assert_capped(
        |count| splice_group(&rollover, 74, 84, count, reveal),
        list,
        MAX_NEXT_SET_SIZE,
    )?;
    // The reveal group leads a RootRecovery too.
    let recovery = root_recovery_fields()?;
    assert_capped(
        |count| splice_group(&recovery, 74, 89, count, reveal),
        list,
        MAX_NEXT_SET_SIZE,
    )
}

#[test]
fn installed_root_set_is_capped_at_max_root_set_size() -> TestResult {
    let bytes = inception_fields()?;
    assert_capped(
        |count| splice_list(&bytes, ROOT_SET_COUNT, 1, &[3; 32], count),
        ListField::Body(BodyList::InstalledRootSet),
        MAX_ROOT_SET_SIZE,
    )
}

fn commitment_entry_bytes() -> Vec<u8> {
    let mut entry = vec![4; 32];
    entry.extend_from_slice(&[
        CustodyType::Software.to_byte(),
        KeyAlgorithm::SlhDsaSha2_192s.to_byte(),
    ]);
    entry
}

#[test]
fn commitment_list_is_capped_at_max_next_set_size() -> TestResult {
    let entry = commitment_entry_bytes();
    let bytes = inception_fields()?;
    assert_capped(
        |count| splice_list(&bytes, COMMITMENT_COUNT, 2, &entry, count),
        ListField::Body(BodyList::Commitments),
        MAX_NEXT_SET_SIZE,
    )
}

/// No §9.18.17 row caps an algorithm list, or the index list of any group
/// but the reveal group, so each such group decodes past every registered
/// maximum, its algorithm list paired with its index list.
#[test]
fn every_signer_group_but_the_reveal_group_is_uncapped() -> TestResult {
    let composite = SigningAlgorithm::MlDsa87EcdsaP384Sha512;
    let inception = inception_fields()?;
    let rollover = rollover_fields()?;
    let recovery = root_recovery_fields()?;
    for count in [17, PAST_EVERY_CAP] {
        // The inception's root group.
        assert_decodes_identically(&splice_group(
            &inception,
            INDEX_COUNT,
            ALGORITHM_COUNT,
            count,
            composite,
        )?)?;
        // The rollover's standing-root group.
        assert_decodes_identically(&splice_group(&rollover, 79, 89, count, composite)?)?;
        // The recovery's K′ and standing-root groups.
        for (index_offset, algorithm_offset) in [(79, 94), (84, 99)] {
            assert_decodes_identically(&splice_group(
                &recovery,
                index_offset,
                algorithm_offset,
                count,
                composite,
            )?)?;
        }
    }
    Ok(())
}

/// The reveal group's algorithm list carries no cap of its own: past every
/// maximum it fails only the pairing with its one-entry index list, at step
/// 4, in either direction.
#[test]
fn an_algorithm_list_is_bounded_by_its_index_list() -> TestResult {
    let rollover = rollover_fields()?;
    for (algorithm_offset, role) in [
        (84, SignerGroupRole::Reveal),
        (89, SignerGroupRole::StandingRoot),
    ] {
        for count in [0, 2, PAST_EVERY_CAP] {
            let bytes = splice_list(
                &rollover,
                algorithm_offset,
                1,
                &[role.admits().to_byte()],
                count,
            )?;
            assert_eq!(
                decode_preimage(&bytes),
                Err(DecodeError::Header(HeaderError::AlgorithmListLength(
                    AlgorithmListLength {
                        role,
                        indices: 1,
                        algorithms: n(count)?,
                    }
                )))
            );
        }
    }
    Ok(())
}

#[test]
fn revealed_keys_snapshot_keys_and_seals_are_uncapped() -> TestResult {
    let inception = inception_fields()?;
    assert_uncapped(
        &inception,
        REVEALED_COUNT,
        0,
        &[2; RECOVERY_KEY_LEN],
        PAST_EVERY_CAP,
    )?;
    let entry = inception.get(ENTRY_0..ENTRY_1).ok_or("short")?.to_vec();
    assert_uncapped(&inception, KEY_COUNT, 2, &entry, PAST_EVERY_CAP)?;
    assert_uncapped(
        &key_state_fields()?,
        KEY_STATE_SEAL_COUNT,
        1,
        &[5; 32],
        PAST_EVERY_CAP,
    )
}

/// Field 13 has no `MAX_*`: `MAX_EVENT_BYTES` bounds it (§9.18.17).
#[test]
fn installed_keys_are_uncapped() -> TestResult {
    let inception = inception_fields()?;
    let key = inception
        .get(INSTALLED_KEY_COUNT + 4..INSTALLED_KEY_COUNT + 4 + COMPOSITE_KEY_LEN)
        .ok_or("short")?
        .to_vec();
    assert_uncapped(&inception, INSTALLED_KEY_COUNT, 2, &key, PAST_EVERY_CAP)
}

#[test]
fn a_count_of_u32_max_is_rejected_before_any_allocation() -> TestResult {
    // §9.7.4.2's own example: a snapshot key count of 0xFFFFFFFF. The
    // snapshot key list has no MAX_*, so the remaining bytes bound it.
    let mut bytes = inception_fields()?;
    bytes
        .get_mut(KEY_COUNT..KEY_COUNT + 4)
        .ok_or("short")?
        .copy_from_slice(&u32::MAX.to_be_bytes());
    assert_eq!(
        decode_preimage(&bytes),
        Err(over_remaining(
            ListField::Body(BodyList::SnapshotKeys),
            u32::MAX,
            FIELD_LEN - KEY_COUNT - 4,
        ))
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// The encoder reads the same table: a capped list over its maximum is
// refused before any bytes leave, naming the list.
// ---------------------------------------------------------------------------

fn assert_encode_over_max(preimage: &EventPreimage, list: ListField, max: u32) -> TestResult {
    let error = encode_preimage(preimage)
        .err()
        .ok_or("a list over its maximum encoded")?;
    assert_eq!(
        error,
        EncodeError::CountOverMax {
            list,
            len: n(max)? + 1,
            max
        }
    );
    assert!(error.to_string().contains(&list.to_string()));
    Ok(())
}

#[test]
fn encoder_refuses_each_capped_list_over_its_maximum() -> TestResult {
    let over_next = n(MAX_NEXT_SET_SIZE)? + 1;
    let f = f1_inception()?;
    let next = *f.fixture.next.first().ok_or("F1 has no next key")?;
    let mut rollover = rollover_on(
        &f.fixture.ring,
        &f.fixture.base,
        &[0],
        &[next],
        Continuation::Abandons,
    )?;
    *rollover
        .signer_groups
        .first_mut()
        .ok_or("no reveal group")? = reveal_group(&vec![0; over_next]);
    assert_encode_over_max(
        &rollover,
        ListField::Signer(SignerList::Indices(SignerGroupRole::Reveal)),
        MAX_NEXT_SET_SIZE,
    )?;

    let mut root_set = f.preimage.clone();
    root_set
        .installed_root_set
        .as_mut()
        .ok_or("no root set")?
        .members = vec![[3; 32]; n(MAX_ROOT_SET_SIZE)? + 1];
    assert_encode_over_max(
        &root_set,
        ListField::Body(BodyList::InstalledRootSet),
        MAX_ROOT_SET_SIZE,
    )?;

    let mut commitments = f.preimage;
    let Some(Continuation::FixesCommitment(commitment)) = commitments.continuation.as_mut() else {
        return Err("F1's inception fixes a commitment".into());
    };
    commitment.commitments = vec![
        CommitmentEntry {
            commitment: [4; 32],
            custody_type: CustodyType::Software,
            key_algorithm: KeyAlgorithm::SlhDsaSha2_192s,
        };
        over_next
    ];
    assert_encode_over_max(
        &commitments,
        ListField::Body(BodyList::Commitments),
        MAX_NEXT_SET_SIZE,
    )
}

#[test]
fn encoder_accepts_uncapped_lists_past_every_maximum() -> TestResult {
    let past = n(PAST_EVERY_CAP)?;
    let mut preimage = f1_inception()?.preimage;
    *preimage.signer_groups.first_mut().ok_or("no group")? = root_group(&vec![0; past]);
    preimage.revealed_keys = vec![revealed_key(2)?; past];
    preimage.seals = vec![[5; 32]; past];
    let key = preimage
        .installed_keys
        .first()
        .ok_or("no installed key")?
        .clone();
    preimage.installed_keys = vec![key; past];
    let encoded = encode_preimage(&preimage)?;
    assert_eq!(decode_preimage(encoded.fields())?.preimage(), &preimage);
    Ok(())
}

/// An algorithm list shorter, then longer, than its index list has no
/// encoded length (§9.18.17), so the encoder refuses it as the decoder
/// would.
#[test]
fn encoder_refuses_an_algorithm_list_whose_length_differs_from_its_index_list() -> TestResult {
    let composite = SigningAlgorithm::MlDsa87EcdsaP384Sha512;
    let inception = f1_inception()?.preimage;
    for algorithms in [vec![], vec![composite, composite]] {
        let mut preimage = inception.clone();
        preimage
            .signer_groups
            .first_mut()
            .ok_or("no group")?
            .algorithms
            .clone_from(&algorithms);
        assert_eq!(
            encode_preimage(&preimage),
            Err(EncodeError::AlgorithmListLength(AlgorithmListLength {
                role: SignerGroupRole::Root,
                indices: 1,
                algorithms: algorithms.len(),
            }))
        );
    }
    Ok(())
}

/// A root group admits the composite alone (§9.7.4.2 R3), so the encoder
/// refuses an SLH-DSA entry there as step 4 would.
#[test]
fn encoder_refuses_an_algorithm_its_group_does_not_admit() -> TestResult {
    let mut preimage = f1_inception()?.preimage;
    preimage
        .signer_groups
        .first_mut()
        .ok_or("no group")?
        .algorithms = vec![SigningAlgorithm::SlhDsaSha2_192s];
    assert_eq!(
        encode_preimage(&preimage),
        Err(EncodeError::AlgorithmNotAdmitted(AlgorithmNotAdmitted {
            role: SignerGroupRole::Root,
            position: 0,
            algorithm: SigningAlgorithm::SlhDsaSha2_192s,
        }))
    );
    Ok(())
}

#[test]
fn encoder_refuses_an_encoded_length_over_max_event_bytes() -> TestResult {
    // The encoded length is the 17-byte separator, the field bytes and the
    // one composite index's 4,732-byte signature, and each seal adds 32.
    // A 2,689-byte installed key adds one byte modulo 32, so some count of
    // installed keys under 32 leaves a whole number of seals of room: the
    // encoder accepts the event at MAX_EVENT_BYTES and refuses it one seal
    // later.
    let f = f1()?;
    let (mut preimage, _) = f1_key_state(&f)?;
    preimage.seals = Vec::new();
    let key = InstalledKey::from(f.ring.get(&f.active)?.composite_key()?);
    let max = n(MAX_EVENT_BYTES)?;
    let room =
        max - (encode_preimage(&preimage)?.signed_preimage().len() + COMPOSITE_SIGNATURE_LEN);
    let keys = (0..32)
        .find(|keys| (room - keys * COMPOSITE_KEY_LEN).is_multiple_of(32))
        .ok_or("no installed-key count leaves a whole number of seals")?;
    preimage.installed_keys = vec![key; keys];
    preimage.seals = vec![[5; 32]; (room - keys * COMPOSITE_KEY_LEN) / 32];
    let encoded = encode_preimage(&preimage)?;
    assert_eq!(
        encoded.signed_preimage().len() + COMPOSITE_SIGNATURE_LEN,
        max
    );
    assert_decodes_identically(encoded.fields())?;
    preimage.seals.push([5; 32]);
    assert_eq!(
        encode_preimage(&preimage),
        Err(EncodeError::EventTooLong {
            encoded_len: u64::try_from(max + 32)?
        })
    );
    Ok(())
}

#[test]
fn decoder_refuses_the_signed_preimage_naming_the_separator() -> TestResult {
    let error = decode_preimage(&signed(&inception_fields()?))
        .err()
        .ok_or("the signed preimage decoded")?;
    assert_eq!(error, DecodeError::SignedPreimage);
    assert!(error.to_string().contains("SCP-KEL-EVENT-V1:"));
    Ok(())
}

// ---------------------------------------------------------------------------
// The count-bound rule: each list's count one byte past the bytes remaining.
// ---------------------------------------------------------------------------

/// Cuts `bytes` one byte short of the list whose count sits at `offset`,
/// and asserts the decoder rejects the count before reading an element.
fn assert_over_remaining(
    bytes: &[u8],
    offset: usize,
    element_bytes: usize,
    list: ListField,
) -> TestResult {
    let count = count_at(bytes, offset)?;
    assert!(count > 0, "the list must carry an element to cut");
    let needed = n(count)? * element_bytes;
    let cut = bytes.get(..offset + 4 + needed - 1).ok_or("short")?;
    assert_eq!(
        decode_preimage(cut),
        Err(over_remaining(list, count, needed - 1))
    );
    Ok(())
}

#[test]
fn signer_index_list_past_the_remaining_bytes_is_rejected() -> TestResult {
    assert_over_remaining(
        &inception_fields()?,
        INDEX_COUNT,
        1,
        ListField::Signer(SignerList::Indices(SignerGroupRole::Root)),
    )
}

#[test]
fn signature_algorithm_list_past_the_remaining_bytes_is_rejected() -> TestResult {
    assert_over_remaining(
        &inception_fields()?,
        ALGORITHM_COUNT,
        1,
        ListField::Signer(SignerList::Algorithms(SignerGroupRole::Root)),
    )
}

#[test]
fn revealed_keys_past_the_remaining_bytes_are_rejected() -> TestResult {
    assert_over_remaining(
        &rollover_fields()?,
        94,
        RECOVERY_KEY_LEN,
        ListField::Body(BodyList::RevealedKeys),
    )
}

#[test]
fn installed_root_set_past_the_remaining_bytes_is_rejected() -> TestResult {
    assert_over_remaining(
        &inception_fields()?,
        ROOT_SET_COUNT,
        32,
        ListField::Body(BodyList::InstalledRootSet),
    )
}

/// The count check takes 44 bytes per entry, the smallest entry, because a
/// `Host` entry's extra 32 bytes are known only once its role is read.
#[test]
fn snapshot_key_list_past_the_remaining_bytes_is_rejected() -> TestResult {
    assert_over_remaining(
        &inception_fields()?,
        KEY_COUNT,
        ENTRY_LEN,
        ListField::Body(BodyList::SnapshotKeys),
    )
}

#[test]
fn seals_past_the_remaining_bytes_are_rejected() -> TestResult {
    assert_over_remaining(
        &key_state_fields()?,
        KEY_STATE_SEAL_COUNT,
        32,
        ListField::Body(BodyList::Seals),
    )
}

#[test]
fn commitment_list_past_the_remaining_bytes_is_rejected() -> TestResult {
    assert_over_remaining(
        &inception_fields()?,
        COMMITMENT_COUNT,
        COMMITMENT_ENTRY_LEN,
        ListField::Body(BodyList::Commitments),
    )
}

#[test]
fn installed_keys_past_the_remaining_bytes_are_rejected() -> TestResult {
    assert_over_remaining(
        &inception_fields()?,
        INSTALLED_KEY_COUNT,
        COMPOSITE_KEY_LEN,
        ListField::Body(BodyList::InstalledKeys),
    )
}

// ---------------------------------------------------------------------------
// Length: over MAX_EVENT_BYTES, and truncation inside every fixed field.
// ---------------------------------------------------------------------------

/// `EventTooLong` carries the exact encoded length, computed once fields 1
/// through 7 decode and the algorithm lists pair, even where the signed
/// preimage alone is over `MAX_EVENT_BYTES`; and the header fails before
/// the body is read, so a body that would decode does not mask it.
#[test]
fn event_too_long_reports_the_exact_encoded_length() -> TestResult {
    // F1's KeyState with 7,700 seals: its signed preimage alone is past
    // MAX_EVENT_BYTES.
    let bytes = splice_list(
        &key_state_fields()?,
        KEY_STATE_SEAL_COUNT,
        1,
        &[5; 32],
        7700,
    )?;
    let signed_len = SEPARATOR_LEN + bytes.len();
    assert!(signed_len > n(MAX_EVENT_BYTES)?);
    assert_eq!(
        decode_preimage(&bytes),
        Err(DecodeError::Header(HeaderError::EventTooLong {
            encoded_len: u64::try_from(signed_len + COMPOSITE_SIGNATURE_LEN)?,
        }))
    );
    // Arbitrary bytes past MAX_EVENT_BYTES fail where their fields fail,
    // with nothing read past the first count that runs out.
    let len = n(MAX_EVENT_BYTES)?;
    assert_eq!(
        decode_preimage(&vec![0x01; len]),
        Err(over_remaining(
            ListField::Signer(SignerList::Indices(SignerGroupRole::Root)),
            0x0101_0101,
            len - INDEX_COUNT - 4,
        ))
    );
    Ok(())
}

macro_rules! truncation_test {
    ($name:ident, $len:expr, $field:expr) => {
        #[test]
        fn $name() -> TestResult {
            let bytes = inception_fields()?;
            assert_eq!(
                decode_preimage(bytes.get(..$len).ok_or("short")?),
                Err($field)
            );
            Ok(())
        }
    };
}

truncation_test!(
    truncated_in_event_type,
    0,
    header_cut(HeaderField::EventType)
);
truncation_test!(
    truncated_in_identifier,
    10,
    header_cut(HeaderField::Identifier)
);
truncation_test!(truncated_in_sequence, 35, header_cut(HeaderField::Sequence));
truncation_test!(
    truncated_in_predecessor_digest,
    50,
    header_cut(HeaderField::PredecessorDigest)
);
truncation_test!(
    truncated_in_standing_root,
    STANDING_ROOT,
    header_cut(HeaderField::StandingRoot)
);
truncation_test!(
    truncated_in_signer_index_count,
    INDEX_COUNT + 2,
    header_cut(HeaderField::SignerIndices)
);
truncation_test!(
    truncated_in_signature_algorithm_count,
    ALGORITHM_COUNT + 2,
    header_cut(HeaderField::SignatureAlgorithms)
);
truncation_test!(
    truncated_in_revealed_key_count,
    REVEALED_COUNT + 2,
    body_cut(BodyField::RevealedKeys)
);
truncation_test!(
    truncated_in_root_set_count,
    ROOT_SET_COUNT + 2,
    body_cut(BodyField::InstalledRootSet)
);
truncation_test!(
    truncated_in_root_set_threshold,
    ROOT_SET_THRESHOLD + 2,
    body_cut(BodyField::InstalledRootSet)
);
truncation_test!(
    truncated_in_snapshot_root_threshold,
    SNAPSHOT + 2,
    body_cut(BodyField::KeyState)
);
// A cut inside a 44-byte key entry fails the count bound first
// (CountOverRemaining, `snapshot_key_list_past_the_remaining_bytes_is_rejected`);
// the service-key role after the entries is the next fixed field.
truncation_test!(
    truncated_in_service_key_role,
    SERVICE_KEY_ROLE,
    body_cut(BodyField::KeyState)
);
truncation_test!(
    truncated_in_delegator,
    SERVICE_KEY_ROLE + 10,
    body_cut(BodyField::KeyState)
);
truncation_test!(
    truncated_in_seal_count,
    SEAL_COUNT + 2,
    body_cut(BodyField::Seals)
);
truncation_test!(
    truncated_before_continuation,
    CONTINUATION,
    body_cut(BodyField::Continuation)
);
truncation_test!(
    truncated_in_commitment_count,
    COMMITMENT_COUNT + 2,
    body_cut(BodyField::Continuation)
);
truncation_test!(
    truncated_in_next_threshold,
    NEXT_THRESHOLD + 2,
    body_cut(BodyField::Continuation)
);
truncation_test!(
    truncated_before_installed_keys,
    INSTALLED_KEY_COUNT,
    body_cut(BodyField::InstalledKeys)
);
truncation_test!(
    truncated_in_installed_key_count,
    INSTALLED_KEY_COUNT + 2,
    body_cut(BodyField::InstalledKeys)
);

/// A `Host` entry passes the 44-byte count bound before its role is read,
/// so a cut inside its 32-byte `host_wrap_key_id` is a truncation of the
/// snapshot.
#[test]
fn truncated_in_a_host_wrap_key_id() -> TestResult {
    let mut f = f1()?;
    let host_key = f.ring.composite("f1-host")?;
    let mut keys = f.base.snapshot.keys.clone();
    keys.push(host(
        host_key,
        sha256(&[b"f1-host-wrap"]),
        KeyCondition::Current,
    ));
    let snapshot = KeyStateSnapshot {
        keys,
        ..f.base.snapshot.clone()
    };
    let bytes = Wire::of(&key_state_on(&f.ring, &f.base, snapshot)?).fields();
    let host_at = KEY_STATE_SNAPSHOT + entry_at(2, 0);
    assert_eq!(bytes.get(host_at + ENTRY_ROLE), Some(&0x03));
    assert_eq!(
        decode_preimage(bytes.get(..host_at + ENTRY_LEN + 8).ok_or("short")?),
        Err(body_cut(BodyField::KeyState))
    );
    Ok(())
}

/// F1's `KeyState` ends in field 12's four-byte sentinel and field 13's
/// `BE32(0)`. Cut to three of the sentinel's zero bytes, field 12 reads as
/// the one abandonment byte, because three bytes hold no sentinel, and the
/// two zero bytes left are a field 13 cut inside its count.
#[test]
fn truncated_continuation_sentinel_is_rejected() -> TestResult {
    let bytes = key_state_fields()?;
    assert_eq!(bytes.get(bytes.len() - 8..), Some(&[0u8; 8][..]));
    assert_eq!(
        decode_preimage(bytes.get(..bytes.len() - 5).ok_or("short")?),
        Err(body_cut(BodyField::InstalledKeys))
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Trailing bytes.
// ---------------------------------------------------------------------------

#[test]
fn byte_after_a_commitment_continuation_is_rejected() -> TestResult {
    let mut bytes = inception_fields()?;
    bytes.push(0x00);
    assert_eq!(
        decode_preimage(&bytes),
        Err(DecodeError::Body(BodyError::TrailingBytes { count: 1 }))
    );
    Ok(())
}

/// F1's `KeyState` ends in eight zero bytes, field 12's sentinel and field
/// 13's `BE32(0)`. With a ninth zero byte the sentinel reading leaves five
/// bytes, which are no field 13, so field 12 reads as the abandonment byte
/// and field 13 as the next four: four of the nine bytes trail.
#[test]
fn byte_after_the_continuation_sentinel_is_rejected() -> TestResult {
    let mut bytes = key_state_fields()?;
    bytes.push(0x00);
    assert_eq!(
        decode_preimage(&bytes),
        Err(DecodeError::Body(BodyError::TrailingBytes {
            count: 9 - 1 - 4
        }))
    );
    Ok(())
}

#[test]
fn byte_after_abandonment_is_rejected() -> TestResult {
    let mut preimage = f1_inception()?.preimage;
    preimage.continuation = Some(Continuation::Abandons);
    let mut bytes = encode_preimage(&preimage)?.fields().to_vec();
    assert_eq!(bytes.get(CONTINUATION), Some(&0x00));
    assert_eq!(decode_preimage(&bytes)?.preimage(), &preimage);
    bytes.push(0x07);
    assert_eq!(
        decode_preimage(&bytes),
        Err(DecodeError::Body(BodyError::TrailingBytes { count: 1 }))
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Fields 12 and 13: the abandonment byte and the sentinel both begin with
// 0x00, and the length field 13 leaves after each tells them apart
// (§9.7.4.2 "The absent-field sentinel"; field 13).
// ---------------------------------------------------------------------------

/// An inception that abandons writes `0x00` then field 13 with its two
/// keys, and a `KeyState` writes field 12's sentinel `BE32(0)` then field
/// 13 with the one key it installs. Each decodes to the continuation and
/// the keys it was written with.
#[test]
fn an_abandonment_and_the_continuation_sentinel_each_decode_before_installed_keys() -> TestResult {
    let mut f = f1()?;
    let abandons = inception(&f.ring, &f.roots, 1, &[0], f.active, Continuation::Abandons)?;
    let bytes = Wire::of(&abandons).fields();
    assert_eq!(
        bytes.get(CONTINUATION..CONTINUATION + 5),
        Some(&[0x00, 0, 0, 0, 2][..])
    );
    let root = *f.roots.first().ok_or("F1 has no root")?;
    let written: Vec<InstalledKey> = f
        .ring
        .installs(&[root, f.active])?
        .iter()
        .map(InstalledKey::from)
        .collect();
    let decoded = decode_preimage(&bytes)?.into_preimage();
    assert_eq!(decoded.continuation, Some(Continuation::Abandons));
    assert_eq!(decoded.installed_keys, written);

    let active = f.ring.composite("f1-active-2")?;
    let key_state = key_state_on(&f.ring, &f.base, rotated(&f.base.snapshot, active))?;
    let bytes = Wire::of(&key_state).fields();
    let continuation = bytes.len() - 4 - 4 - COMPOSITE_KEY_LEN;
    assert_eq!(
        bytes.get(continuation..continuation + 8),
        Some(&[0, 0, 0, 0, 0, 0, 0, 1][..])
    );
    let decoded = decode_preimage(&bytes)?.into_preimage();
    assert_eq!(decoded.continuation, None);
    assert_eq!(
        decoded.installed_keys,
        vec![InstalledKey::from(f.ring.get(&active)?.composite_key()?)]
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// The snapshot's entry widths: 44 bytes, 76 for a `Host` entry (§9.7.4.2,
// the key-state snapshot's order).
// ---------------------------------------------------------------------------

/// A `KeyState` listing one `Host` entry and one `Device` entry after F1's
/// two entries: the encoder writes the `Host` entry in 76 bytes ending in
/// its `host_wrap_key_id` and the `Device` entry in 44, and both decode
/// back. Field 13 carries the host key alone, because a `Device` entry
/// contributes no key.
#[test]
fn a_device_entry_and_a_host_entry_decode() -> TestResult {
    let mut f = f1()?;
    let host_key = f.ring.composite("f1-host")?;
    let wrap_key_id = sha256(&[b"f1-host-wrap"]);
    let host_entry = host(host_key, wrap_key_id, KeyCondition::Current);
    let device_entry = device(sha256(&[b"f1-device-wrap"]), KeyCondition::Current);
    let mut keys = f.base.snapshot.keys.clone();
    keys.extend([host_entry, device_entry]);
    let snapshot = KeyStateSnapshot {
        keys,
        ..f.base.snapshot.clone()
    };
    let preimage = key_state_on(&f.ring, &f.base, snapshot.clone())?;
    let encoded = encode_preimage(&preimage)?;
    assert_eq!(encoded.fields(), Wire::of(&preimage).fields().as_slice());

    let segment = encoded
        .fields()
        .get(KEY_STATE_SNAPSHOT..)
        .ok_or("short fields")?;
    let host_at = entry_at(2, 0);
    let device_at = host_at + HOST_ENTRY_LEN;
    assert_eq!(service_role_at(&snapshot), device_at + ENTRY_LEN);
    let host_bytes = segment.get(host_at..device_at).ok_or("short snapshot")?;
    assert_eq!(host_bytes.get(..32), Some(&host_key[..]));
    assert_eq!(host_bytes.get(ENTRY_ROLE), Some(&0x03));
    assert_eq!(host_bytes.get(ENTRY_LEN..), Some(&wrap_key_id[..]));
    let device_bytes = segment
        .get(device_at..device_at + ENTRY_LEN)
        .ok_or("short snapshot")?;
    assert_eq!(device_bytes.get(..32), Some(&device_entry.key_id[..]));
    assert_eq!(device_bytes.get(ENTRY_ROLE), Some(&0x04));
    assert_eq!(device_bytes.get(ENTRY_ALGORITHM), Some(&0x03));
    assert_eq!(segment.get(device_at + ENTRY_LEN), Some(&0x02));

    let decoded = decode_preimage(encoded.fields())?.into_preimage();
    let decoded_keys = decoded
        .key_state
        .as_ref()
        .map(|snapshot| snapshot.keys.as_slice())
        .ok_or("no snapshot")?;
    assert_eq!(decoded_keys.get(2), Some(&host_entry));
    assert_eq!(decoded_keys.get(3), Some(&device_entry));
    assert_eq!(
        decoded_keys
            .get(2)
            .and_then(|entry| entry.role.wrap_key_id()),
        Some(wrap_key_id)
    );
    assert_eq!(
        decoded.installed_keys,
        vec![InstalledKey::from(f.ring.get(&host_key)?.composite_key()?)]
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Unregistered discriminators: the five scp_did-typed fields name the field
// and wrap scp_did::UnknownDiscriminator.
// ---------------------------------------------------------------------------

fn assert_unknown(
    bytes: &[u8],
    field: DidDiscriminatorField,
    kind: DiscriminatorKind,
    value: u8,
) -> TestResult {
    let error = decode_preimage(bytes).err().ok_or("decoded")?;
    assert_eq!(
        error,
        DecodeError::Body(BodyError::UnknownDidDiscriminator {
            field,
            source: UnknownDiscriminator { kind, value },
        })
    );
    assert!(error.to_string().contains(&field.to_string()));
    Ok(())
}

#[test]
fn unregistered_role_names_the_role_field() -> TestResult {
    assert_unknown(
        &inception_with(ENTRY_0 + ENTRY_ROLE, 0x05)?,
        DidDiscriminatorField::Role,
        DiscriminatorKind::KeyRole,
        0x05,
    )
}

#[test]
fn unregistered_condition_names_the_condition_field() -> TestResult {
    assert_unknown(
        &inception_with(ENTRY_0 + ENTRY_CONDITION, 0x05)?,
        DidDiscriminatorField::Condition,
        DiscriminatorKind::KeyCondition,
        0x05,
    )
}

#[test]
fn unregistered_custody_type_names_the_custody_type_field() -> TestResult {
    assert_unknown(
        &inception_with(ENTRY_1 + ENTRY_CUSTODY, 0x0a)?,
        DidDiscriminatorField::CustodyType,
        DiscriminatorKind::CustodyType,
        0x0a,
    )?;
    // The continuation's commitment entries carry the same field.
    assert_unknown(
        &inception_with(COMMITMENT_CUSTODY, 0x00)?,
        DidDiscriminatorField::CustodyType,
        DiscriminatorKind::CustodyType,
        0x00,
    )
}

#[test]
fn unregistered_key_algorithm_names_the_key_algorithm_field() -> TestResult {
    assert_unknown(
        &inception_with(ENTRY_0 + ENTRY_ALGORITHM, 0x04)?,
        DidDiscriminatorField::KeyAlgorithm,
        DiscriminatorKind::KeyAlgorithm,
        0x04,
    )?;
    assert_unknown(
        &inception_with(COMMITMENT_ALGORITHM, 0x04)?,
        DidDiscriminatorField::KeyAlgorithm,
        DiscriminatorKind::KeyAlgorithm,
        0x04,
    )
}

#[test]
fn unregistered_service_key_role_names_the_service_key_role_field() -> TestResult {
    assert_unknown(
        &inception_with(SERVICE_KEY_ROLE, 0x05)?,
        DidDiscriminatorField::ServiceKeyRole,
        DiscriminatorKind::KeyRole,
        0x05,
    )
}

/// The §9.7.4.2 snapshot layout round-trips with nothing between the last
/// key entry and the service-key role: the root threshold, the key count and
/// its entries, then the service-key role and the 32-byte delegator, 129
/// bytes for F1's two entries, with field 11's seal count directly after
/// the delegator.
///
/// Mutant (run, then restored): the encoder writes a zero 4-byte count
/// before the service-key role, so the snapshot is 133 bytes.
#[test]
fn snapshot_round_trips_in_the_current_layout() -> TestResult {
    let inception = f1_inception()?.preimage;
    let encoded = encode_preimage(&inception)?;
    let bytes = encoded.fields();
    let snapshot = bytes.get(SNAPSHOT..SEAL_COUNT).ok_or("the snapshot")?;
    assert_eq!(snapshot.len(), 8 + 2 * ENTRY_LEN + 1 + 32);
    assert_eq!(count_at(snapshot, 0)?, 1);
    assert_eq!(count_at(snapshot, 4)?, 2);
    assert_eq!(snapshot.get(8 + 2 * ENTRY_LEN), Some(&0x02));
    assert_eq!(snapshot.get(8 + 2 * ENTRY_LEN + 1..), Some(&[0u8; 32][..]));
    assert_eq!(count_at(bytes, SEAL_COUNT)?, 0);
    assert_eq!(decode_preimage(bytes)?.preimage(), &inception);
    Ok(())
}

/// The key-state snapshot carries nothing between the last key entry and
/// the service-key role (`09-security-model.md` §9.7.4.2 definitions).
/// F1's inception field bytes with the removed layout's 4-byte identifier
/// count, one 32-byte identifier and 4-byte interval spliced back in before
/// the service-key role are refused there: the role byte now reads the
/// count's leading `0x00`.
///
/// Mutant (run, then restored): the decoder skips a 4-byte count, the
/// entries and a 4-byte interval before the role, so the old bytes decode.
#[test]
fn a_snapshot_carrying_the_removed_fields_is_refused() -> TestResult {
    let bytes = inception_fields()?;
    let mut old = bytes.get(..SERVICE_KEY_ROLE).ok_or("short")?.to_vec();
    old.extend_from_slice(&1_u32.to_be_bytes());
    old.extend_from_slice(&[9; 32]);
    old.extend_from_slice(&3600_u32.to_be_bytes());
    old.extend_from_slice(bytes.get(SERVICE_KEY_ROLE..).ok_or("short")?);
    assert_unknown(
        &old,
        DidDiscriminatorField::ServiceKeyRole,
        DiscriminatorKind::KeyRole,
        0x00,
    )
}

fn assert_unknown_header_byte(offset: usize, value: u8, field: HeaderDiscriminator) -> TestResult {
    assert_eq!(
        decode_preimage(&inception_with(offset, value)?),
        Err(DecodeError::Header(HeaderError::UnknownDiscriminator {
            field,
            value
        }))
    );
    Ok(())
}

#[test]
fn unregistered_event_type_is_rejected() -> TestResult {
    assert_unknown_header_byte(KIND, 0x05, HeaderDiscriminator::EventType)?;
    assert_unknown_header_byte(KIND, 0x00, HeaderDiscriminator::EventType)
}

#[test]
fn unregistered_standing_root_is_rejected() -> TestResult {
    assert_unknown_header_byte(STANDING_ROOT, 0x03, HeaderDiscriminator::StandingRoot)
}

#[test]
fn unregistered_signature_algorithm_is_rejected() -> TestResult {
    assert_unknown_header_byte(ALGORITHM, 0x03, HeaderDiscriminator::SignatureAlgorithm)?;
    assert_unknown_header_byte(ALGORITHM, 0x00, HeaderDiscriminator::SignatureAlgorithm)
}

#[test]
fn unregistered_continuation_byte_is_rejected() -> TestResult {
    assert_eq!(
        decode_preimage(&inception_with(CONTINUATION, 0x02)?),
        Err(DecodeError::Body(BodyError::UnknownContinuation {
            value: 0x02
        }))
    );
    Ok(())
}

#[test]
fn root_recovery_without_a_standing_root_declaration_is_rejected() -> TestResult {
    assert_eq!(
        decode_preimage(&inception_with(KIND, 0x04)?),
        Err(DecodeError::Header(
            HeaderError::RootRecoveryWithoutStandingRoot
        ))
    );
    Ok(())
}

#[test]
fn decoder_leaves_kind_versus_field_legality_to_the_verifier() -> TestResult {
    // F1's inception fields under the KeyState kind byte: a KeyState
    // carrying an installed root set and a continuation is an R3 defect,
    // which the verifier classifies; the decoder hands it over intact.
    let decoded = decode_preimage(&inception_with(KIND, 0x02)?)?;
    let mut expected = f1_inception()?.preimage;
    expected.kind = EventKind::KeyState;
    assert_eq!(decoded.preimage(), &expected);
    Ok(())
}

// ---------------------------------------------------------------------------
// `compromised_from`: "the position a `Compromised` entry carries and zero
// otherwise" (09-security-model.md §9.7.4.2, the key-state snapshot's order).
// ---------------------------------------------------------------------------

fn inception_entry_with(
    entry: usize,
    condition: u8,
    compromised_from: u64,
) -> Result<Vec<u8>, Error> {
    let mut bytes = inception_with(entry + ENTRY_CONDITION, condition)?;
    bytes
        .get_mut(entry + COMPROMISED_FROM..entry + ENTRY_CUSTODY)
        .ok_or("short")?
        .copy_from_slice(&compromised_from.to_be_bytes());
    Ok(bytes)
}

fn assert_compromised_from_rejected(condition: KeyCondition) -> TestResult {
    assert_eq!(
        decode_preimage(&inception_entry_with(ENTRY_1, condition.to_byte(), 7)?),
        Err(DecodeError::Body(
            BodyError::CompromisedFromWithoutCompromise {
                entry: 1,
                condition,
                compromised_from: 7,
            }
        ))
    );
    Ok(())
}

#[test]
fn current_entry_with_nonzero_compromised_from_is_rejected() -> TestResult {
    assert_compromised_from_rejected(KeyCondition::Current)
}

#[test]
fn superseded_entry_with_nonzero_compromised_from_is_rejected() -> TestResult {
    assert_compromised_from_rejected(KeyCondition::Superseded)
}

#[test]
fn retired_entry_with_nonzero_compromised_from_is_rejected() -> TestResult {
    assert_compromised_from_rejected(KeyCondition::Retired)
}

#[test]
fn compromised_entry_decodes_at_any_position_including_zero() -> TestResult {
    // §9.7.4.2 states no decode rule for a Compromised entry's position:
    // position 0 exists, and R8's bound against the event's sequence is a
    // verifier rule.
    for position in [0, 1, u64::MAX] {
        let decoded = decode_preimage(&inception_entry_with(
            ENTRY_0,
            KeyCondition::Compromised.to_byte(),
            position,
        )?)?;
        let entry = decoded
            .preimage()
            .key_state
            .as_ref()
            .and_then(|snapshot| snapshot.keys.first())
            .ok_or("no entry")?;
        assert_eq!(entry.condition, KeyCondition::Compromised);
        assert_eq!(entry.compromised_from, position);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// The encoder refuses what would not decode back.
// ---------------------------------------------------------------------------

#[test]
fn encoder_rejects_nonzero_compromised_from_without_compromise() -> TestResult {
    let mut preimage = f1_inception()?.preimage;
    let snapshot = preimage.key_state.as_mut().ok_or("no snapshot")?;
    snapshot.keys.get_mut(1).ok_or("no entry")?.compromised_from = 3;
    assert_eq!(
        encode_preimage(&preimage),
        Err(EncodeError::CompromisedFromWithoutCompromise {
            entry: 1,
            condition: KeyCondition::Current,
            compromised_from: 3,
        })
    );
    Ok(())
}

#[test]
fn encoder_rejects_values_that_would_encode_as_a_sentinel() -> TestResult {
    let inception = f1_inception()?.preimage;
    let mut empty_root = inception.clone();
    empty_root
        .installed_root_set
        .as_mut()
        .ok_or("no root set")?
        .members
        .clear();
    assert_eq!(
        encode_preimage(&empty_root),
        Err(EncodeError::EmptyInstalledRootSet)
    );

    let mut zero_threshold = inception;
    zero_threshold
        .key_state
        .as_mut()
        .ok_or("no snapshot")?
        .root_threshold = 0;
    assert_eq!(
        encode_preimage(&zero_threshold),
        Err(EncodeError::ZeroRootThreshold)
    );
    Ok(())
}

#[test]
fn encoder_rejects_a_signer_group_count_the_kind_does_not_name() -> TestResult {
    let inception = f1_inception()?.preimage;
    let mut preimage = inception.clone();
    preimage.signer_groups.push(SignerGroup {
        indices: vec![0],
        algorithms: vec![SigningAlgorithm::MlDsa87EcdsaP384Sha512],
    });
    assert_eq!(
        encode_preimage(&preimage),
        Err(EncodeError::SignerGroupCount {
            kind: EventKind::Inception,
            expected: 1,
            actual: 2,
        })
    );

    let mut recovery = inception;
    recovery.kind = EventKind::RootRecovery;
    assert_eq!(
        encode_preimage(&recovery),
        Err(EncodeError::RootRecoveryWithoutStandingRoot)
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// `derive_identifier` (§9.7.4.2 R13) refuses every preimage but an
// inception whose identifier, sequence and predecessor digest are zero.
// ---------------------------------------------------------------------------

#[test]
fn derive_identifier_rejects_a_non_inception_kind() -> TestResult {
    let (key_state, _) = f1_key_state(&f1()?)?;
    assert_eq!(
        derive_identifier(&key_state),
        Err(DeriveIdentifierError::NotInception {
            kind: EventKind::KeyState
        })
    );
    Ok(())
}

#[test]
fn derive_identifier_rejects_a_nonzero_identifier() -> TestResult {
    let f = f1_inception()?;
    // The positive control: the zero inception derives F1's identifier,
    // which the harness computes over the bytes it signed.
    assert_eq!(derive_identifier(&f.preimage)?, f.fixture.base.identifier);
    let mut preimage = f.preimage;
    preimage.identifier = f.fixture.base.identifier;
    assert_eq!(
        derive_identifier(&preimage),
        Err(DeriveIdentifierError::NonzeroIdentifier)
    );
    Ok(())
}

#[test]
fn derive_identifier_rejects_a_nonzero_sequence() -> TestResult {
    let mut preimage = f1_inception()?.preimage;
    preimage.sequence = 1;
    assert_eq!(
        derive_identifier(&preimage),
        Err(DeriveIdentifierError::NonzeroSequence { sequence: 1 })
    );
    Ok(())
}

#[test]
fn derive_identifier_rejects_a_nonzero_predecessor() -> TestResult {
    let mut preimage = f1_inception()?.preimage;
    preimage.predecessor_digest[31] = 1;
    assert_eq!(
        derive_identifier(&preimage),
        Err(DeriveIdentifierError::NonzeroPredecessor)
    );
    Ok(())
}
