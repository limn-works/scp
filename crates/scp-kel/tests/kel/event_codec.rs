//! `decode_event` (`09-security-model.md` §9.7.4.2, the check order;
//! §9.10.12) and the encoded-length ceiling (§9.18.17 `MAX_EVENT_BYTES`):
//! one test per stage outcome, round trips of each event kind with their
//! decoded values, the walk and the algorithm-list check at every group and
//! position of a two-signer `RootRecovery`, the received preimage's
//! identifier and inception zero checks, `MAX_EVENT_BYTES` at step 4, and
//! every unit of the fuzz seed corpus.
//! Each negative test mutates one byte or one length of an event unit the
//! harness builds on F1 (`chain_support::f1`). Every expected identifier,
//! key and digest is one the harness computes with `sha2`, never a value
//! scp-kel returns.
//!
//! The walk reads each indexed signature's length and §9.5's composite
//! field rules and verifies nothing, so every unit here but F1's signed
//! inception and `KeyState` carries filler signatures, and no test signs
//! with SLH-DSA.

use std::path::{Path, PathBuf};

use scp_crypto::key_id::SigningAlgorithm;
use scp_crypto::signature_field::SignatureFieldError as CompositeFieldError;
use scp_did::KeyCondition;
use scp_kel::constants::MAX_EVENT_BYTES;
use scp_kel::{
    AlgorithmListLength, AlgorithmNotAdmitted, BodyError, Continuation, DecodeError, EncodeError,
    EventKind, EventPreimage, EventUnit, HeaderDiscriminator, HeaderError, HeaderField,
    InceptionHeaderDefect, IndexedSignatureReadError, InstalledKey, SignatureFieldError,
    SignerGroupRole, SignerList, StandingRootDeclaration, StandingRootSigning, decode_event,
    decode_preimage, encode_preimage,
};

use crate::chain_support::{
    COMPOSITE_KEY_LEN, Error, Fixture, Recovery, Wire, digest_of, f1, f2, fixes, group,
    identifier_of, key_state_on, reveal_group, rollover_on, root_group, rotated, sign_on,
    signature_field_at, signed, signed_of, unit, unit_of,
};
use crate::fixtures::{SEPARATOR_LEN, TestResult, assert_event_round_trip, read_unit};

/// The 4-byte preimage length prefix that opens every event unit.
const PREFIX: usize = 4;
/// Where a unit's field bytes start: the prefix, then the separator.
const FIELDS: usize = PREFIX + SEPARATOR_LEN;
// Offsets into the field bytes, from §9.7.4.2's field order.
const KIND: usize = 0;
const IDENTIFIER: usize = 1;
const SEQUENCE: usize = 33;
const PREDECESSOR: usize = 41;
const STANDING_ROOT: usize = 73;
/// The first signer group's index count, field 6.
const FIRST_INDEX_COUNT: usize = 74;
/// A one-group event's algorithm count and algorithm: after its index count
/// and one index (an `Inception` or a `KeyState`).
const ONE_GROUP_ALGORITHM_COUNT: usize = 79;
const ONE_GROUP_ALGORITHM: usize = 83;
/// A two-group event's second algorithm list's one algorithm: field 6's two
/// lists of 4 + 1 bytes, then the first algorithm list's count and entry,
/// then the second's count (a `CommitmentRollover`).
const ROLLOVER_REVEAL_ALGORITHM: usize = 88;
/// F1's inception's first key entry's role byte, in field 10: field 9 holds
/// one 32-byte member and the entries start at 136, and the 32-byte
/// `key_id` precedes the role.
const ENTRY_0_ROLE: usize = 136 + 32;
/// The bytes §9.18.17 gives one indexed signature of each algorithm.
const COMPOSITE_SIGNATURE_LEN: usize = 4732;
const SLH_DSA_SIGNATURE_LEN: usize = 16_224;
/// The largest `len` §9.5 admits in a composite signature field.
const MAX_COMPOSITE_LEN: u16 = 4730;

fn max_event_bytes() -> Result<usize, Error> {
    Ok(usize::try_from(MAX_EVENT_BYTES)?)
}

/// An encoded length as the `u64` the header and the errors carry.
fn len64(len: usize) -> Result<u64, Error> {
    Ok(u64::try_from(len)?)
}

/// The signature length of `algorithm`, from §9.18.17.
const fn signature_bytes(algorithm: SigningAlgorithm) -> usize {
    match algorithm {
        SigningAlgorithm::MlDsa87EcdsaP384Sha512 => COMPOSITE_SIGNATURE_LEN,
        SigningAlgorithm::SlhDsaSha2_192s => SLH_DSA_SIGNATURE_LEN,
    }
}

/// One indexed signature of `algorithm` the walk reads whole: 16,224 bytes
/// of `tag` for SLH-DSA, and for the composite the field
/// `BE16(4730) ‖ 4,730 bytes of tag`, whose `len` and empty fill §9.5
/// admits.
fn filler(algorithm: SigningAlgorithm, tag: u8) -> Vec<u8> {
    match algorithm {
        SigningAlgorithm::MlDsa87EcdsaP384Sha512 => {
            let mut out = MAX_COMPOSITE_LEN.to_be_bytes().to_vec();
            out.resize(COMPOSITE_SIGNATURE_LEN, tag);
            out
        }
        SigningAlgorithm::SlhDsaSha2_192s => vec![tag; SLH_DSA_SIGNATURE_LEN],
    }
}

/// A signature field for `preimage` holding one filler signature per named
/// index, in group order then index-list order, each with its own tag.
fn filled_field(preimage: &EventPreimage) -> Vec<u8> {
    let mut field = Vec::new();
    let algorithms = preimage
        .signer_groups
        .iter()
        .flat_map(|group| &group.algorithms);
    for (tag, algorithm) in (0x10u8..).zip(algorithms) {
        field.extend_from_slice(&filler(*algorithm, tag));
    }
    field
}

/// A unit over `preimage`'s harness-written fields and its filled field.
fn filled_unit(preimage: &EventPreimage) -> Result<Vec<u8>, Error> {
    unit_of(
        &signed(&Wire::of(preimage).fields()),
        &filled_field(preimage),
    )
}

/// A unit over field bytes, behind the separator, and a signature field.
fn unit_of_fields(field_bytes: &[u8], signature_field: &[u8]) -> Result<Vec<u8>, Error> {
    unit_of(&signed(field_bytes), signature_field)
}

fn set(unit: &mut [u8], at: usize, value: u8) -> TestResult {
    *unit.get_mut(at).ok_or("offset past the unit")? = value;
    Ok(())
}

fn set_be32(unit: &mut [u8], at: usize, value: u32) -> TestResult {
    unit.get_mut(at..at + 4)
        .ok_or("offset past the unit")?
        .copy_from_slice(&value.to_be_bytes());
    Ok(())
}

/// Replaces the list whose count sits at `offset` in `bytes`, holding `old`
/// elements of `element_len` bytes, with `elements`.
fn splice_list(
    bytes: &[u8],
    offset: usize,
    old: usize,
    element_len: usize,
    elements: &[u8],
) -> Result<Vec<u8>, Error> {
    let end = offset + 4 + old * element_len;
    let mut out = bytes.get(..offset).ok_or("offset past the end")?.to_vec();
    out.extend_from_slice(&u32::try_from(elements.len() / element_len)?.to_be_bytes());
    out.extend_from_slice(elements);
    out.extend_from_slice(bytes.get(end..).ok_or("list past the end")?);
    Ok(out)
}

/// F1's signed inception unit.
fn inception_unit(f: &Fixture) -> Result<Vec<u8>, Error> {
    Ok(f.base.units.first().ok_or("F1 has no inception")?.clone())
}

/// A `KeyState` after F1's inception that keeps F1's snapshot, installs no
/// key and carries one seal.
fn key_state(f: &Fixture) -> Result<EventPreimage, Error> {
    let mut preimage = key_state_on(&f.ring, &f.base, f.base.snapshot.clone())?;
    preimage.seals = vec![[5; 32]];
    Ok(preimage)
}

/// A `CommitmentRollover` after F1's inception revealing F1's first next
/// key and fixing its second.
fn rollover(f: &Fixture) -> Result<EventPreimage, Error> {
    let next = f.next.get(..1).ok_or("F1 has no next key")?;
    let committed = f.next.get(1..).ok_or("F1 has one next key")?;
    rollover_on(&f.ring, &f.base, &[0], next, fixes(&f.ring, committed, 1)?)
}

/// A `RootRecovery` after F1's inception under `signing`, revealing F1's
/// first next key and installing the composite keys `k_prime` and `active`
/// of `f`'s ring.
fn recovery(
    f: &Fixture,
    signing: StandingRootSigning,
    k_prime: [u8; 32],
    active: [u8; 32],
) -> Result<EventPreimage, Error> {
    Recovery {
        ring: &f.ring,
        base: &f.base,
        signing,
        reveal: &[0],
        revealed: f.next.get(..1).ok_or("F1 has no next key")?,
        k_prime: &[k_prime],
        k_threshold: 1,
        active,
        continuation: Continuation::Abandons,
    }
    .preimage()
}

/// Asserts step 1 failed.
fn assert_step_1_failed(value: &[u8], offset: usize) {
    assert_eq!(decode_event(value, offset), EventUnit::Unframed);
}

/// Asserts step 4 failed with `error`.
fn assert_header_failed(unit: &[u8], error: &HeaderError) -> TestResult {
    match decode_event(unit, 0) {
        EventUnit::HeaderFailed(failed) => {
            assert_eq!(failed.error(), error);
            Ok(())
        }
        other => Err(format!("expected a header failure, got {other:?}").into()),
    }
}

/// Asserts the header and the body passed and the walk failed with `error`.
fn assert_walk_failed(unit: &[u8], error: &SignatureFieldError) -> TestResult {
    let read = read_unit(unit)?;
    read.preimage().map_err(Clone::clone)?;
    assert_eq!(read.signature_field(), Err(error));
    Ok(())
}

const fn walk_error(
    role: SignerGroupRole,
    position: usize,
    index: u8,
    error: IndexedSignatureReadError,
) -> SignatureFieldError {
    SignatureFieldError {
        role,
        position,
        index,
        error,
    }
}

const fn truncated(algorithm: SigningAlgorithm, remaining: usize) -> IndexedSignatureReadError {
    IndexedSignatureReadError::Truncated {
        algorithm,
        remaining,
    }
}

// ---------------------------------------------------------------------------
// Round trips: every stage succeeds on each kind of event.
// ---------------------------------------------------------------------------

#[test]
fn an_inception_round_trips() -> TestResult {
    let f = f1()?;
    let unit = inception_unit(&f)?;
    let signed = signed_of(&unit)?;
    let preimage = assert_event_round_trip(&unit, signed, &digest_of(signed))?;
    assert_eq!(preimage.kind, EventKind::Inception);
    assert_eq!(identifier_of(signed), f.base.identifier);
    let snapshot = preimage.key_state.as_ref().ok_or("no snapshot")?;
    assert_eq!(snapshot, &f.base.snapshot);
    let written: Vec<InstalledKey> = f
        .ring
        .installs(&[*f.roots.first().ok_or("no root")?, f.active])?
        .iter()
        .map(InstalledKey::from)
        .collect();
    assert_eq!(preimage.installed_keys, written);
    Ok(())
}

/// A `KeyState` signed by F1's root that rotates `#active` and carries one
/// seal: field 13 carries the one key it installs.
#[test]
fn a_key_state_round_trips() -> TestResult {
    let mut f = f1()?;
    let active = f.ring.composite("f1-active-2")?;
    let mut preimage = key_state_on(&f.ring, &f.base, rotated(&f.base.snapshot, active))?;
    preimage.seals = vec![[5; 32]];
    let fields = Wire::of(&preimage).fields();
    let unit = sign_on(&f.ring, &f.base, &preimage)?;
    let signed = signed(&fields);
    let decoded = assert_event_round_trip(&unit, &signed, &digest_of(&signed))?;
    assert_eq!(decoded, preimage);
    assert_eq!(
        decoded.installed_keys,
        vec![InstalledKey::from(f.ring.get(&active)?.composite_key()?)]
    );
    Ok(())
}

/// Asserts `preimage`, written by the harness with a filled signature
/// field, round-trips (`assert_event_round_trip`, which re-encodes the body
/// and the walk), decodes to `preimage`, and carries the header values an
/// event at sequence 1 after F1's inception carries: F1's identifier and
/// head digest, `standing_root`, the groups `roles` names in walk order, and
/// an encoded length of the signed preimage plus each named signature's
/// length.
fn assert_layout(
    f: &Fixture,
    preimage: &EventPreimage,
    standing_root: Option<StandingRootDeclaration>,
    roles: &[SignerGroupRole],
) -> TestResult {
    let signed = signed(&Wire::of(preimage).fields());
    let field = filled_field(preimage);
    let unit = unit_of(&signed, &field)?;
    let decoded = assert_event_round_trip(&unit, &signed, &digest_of(&signed))?;
    assert_eq!(&decoded, preimage);

    let read = read_unit(&unit)?;
    let header = read.header();
    assert_eq!(header.identifier_field(), f.base.identifier);
    assert_eq!(header.sequence(), 1);
    assert_eq!(header.predecessor_digest(), &f.base.head);
    assert_eq!(header.standing_root(), standing_root);
    let walked: Vec<SignerGroupRole> = read
        .walked_groups()
        .map_err(Clone::clone)?
        .map(|group| group.role())
        .collect();
    assert_eq!(walked, roles);
    let signatures: usize = roles
        .iter()
        .map(|role| signature_bytes(role.admits()))
        .sum();
    assert_eq!(header.encoded_len(), len64(signed.len() + signatures)?);
    assert_eq!(field.len(), signatures);
    Ok(())
}

#[test]
fn a_commitment_rollover_round_trips_with_its_values() -> TestResult {
    let f = f1()?;
    let preimage = rollover(&f)?;
    assert_layout(
        &f,
        &preimage,
        None,
        &[SignerGroupRole::Reveal, SignerGroupRole::StandingRoot],
    )?;
    assert_eq!(
        preimage.revealed_keys,
        f.ring.reveals(f.next.get(..1).ok_or("no next key")?)?
    );
    assert_eq!(preimage.key_state, None);
    assert_eq!(preimage.installed_keys, [] as [scp_kel::InstalledKey; 0]);
    Ok(())
}

/// A co-signed `RootRecovery` and a lost one, each installing K′ and a new
/// `#active` and listing F1's two keys `Superseded`.
#[test]
fn a_root_recovery_round_trips_with_its_values() -> TestResult {
    let mut f = f1()?;
    let k_prime = f.ring.composite("f1-k-prime")?;
    let active = f.ring.composite("f1-active-2")?;
    let root = *f.roots.first().ok_or("no root")?;
    for (signing, standing_root, roles) in [
        (
            StandingRootSigning::CoSigns {
                standing_root_group: root_group(&[0]),
            },
            StandingRootDeclaration::CoSigns,
            &[
                SignerGroupRole::Reveal,
                SignerGroupRole::ReplacementRoot,
                SignerGroupRole::StandingRoot,
            ][..],
        ),
        (
            StandingRootSigning::Lost,
            StandingRootDeclaration::Lost,
            &[SignerGroupRole::Reveal, SignerGroupRole::ReplacementRoot][..],
        ),
    ] {
        let preimage = recovery(&f, signing, k_prime, active)?;
        assert_layout(&f, &preimage, Some(standing_root), roles)?;
        let installed = preimage.installed_root_set.as_ref().ok_or("no K′")?;
        assert_eq!(installed.members, vec![k_prime]);
        assert_eq!(installed.threshold, 1);
        let keys: Vec<([u8; 32], KeyCondition)> = preimage
            .key_state
            .iter()
            .flat_map(|snapshot| &snapshot.keys)
            .map(|entry| (entry.key_id, entry.condition))
            .collect();
        assert_eq!(
            keys,
            vec![
                (k_prime, KeyCondition::Current),
                (active, KeyCondition::Current),
                (root, KeyCondition::Superseded),
                (f.active, KeyCondition::Superseded),
            ]
        );
        assert_eq!(
            preimage.installed_keys,
            f.ring
                .installs(&[k_prime, active])?
                .iter()
                .map(InstalledKey::from)
                .collect::<Vec<_>>()
        );
    }
    Ok(())
}

/// Two units in one `value`: the second starts where the first's
/// `consumed` ends, and the end of `value` fails step 1.
#[test]
fn consecutive_units_read_at_each_consumed_offset() -> TestResult {
    let f = f1()?;
    let first = inception_unit(&f)?;
    let second_preimage = key_state(&f)?;
    let second = sign_on(&f.ring, &f.base, &second_preimage)?;
    let value = [first.as_slice(), second.as_slice()].concat();
    let unit = read_unit(&value)?;
    let consumed = unit.signature_field().map_err(Clone::clone)?.consumed();
    assert_eq!(consumed, first.len());
    let EventUnit::Read(next) = decode_event(&value, consumed) else {
        return Err("the second unit stopped".into());
    };
    assert_eq!(
        next.raw().signed_preimage(),
        signed(&Wire::of(&second_preimage).fields())
    );
    assert_eq!(
        next.signature_field().map_err(Clone::clone)?.consumed(),
        second.len()
    );
    assert_step_1_failed(&value, value.len());
    Ok(())
}

/// The repository root, two levels above this crate's manifest. A path outside
/// this crate is formed only as `workspace_root().join` of a literal, the form
/// scripts/tests/ci-gate/ci_gate_selftest.py reads to route a change to it here.
fn workspace_root() -> Result<PathBuf, Error> {
    Ok(Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .ok_or("scp-kel sits at crates/scp-kel")?
        .to_path_buf())
}

/// The seeds `fuzz_kel_decode_event`'s corpus tracks, by file name.
const SEEDS: [&str; 8] = [
    "inception",
    "key_state",
    "key_state_hosts_and_device",
    "commitment_rollover",
    "abandoning_rollover",
    "root_recovery_cosigns",
    "root_recovery_lost",
    "inception_then_key_state",
];

/// Every unit of every seed of `fuzz_kel_decode_event`'s corpus decodes its
/// body and walks, and the units tile the file, so the fuzz target's
/// re-encode and walk invariants run on each seed.
#[test]
fn every_seed_corpus_unit_decodes_its_body() -> TestResult {
    let corpus = workspace_root()?.join("fuzz/corpus/fuzz_kel_decode_event");
    for name in SEEDS {
        let value = std::fs::read(corpus.join(name))?;
        let mut offset = 0;
        while offset < value.len() {
            let EventUnit::Read(read) = decode_event(&value, offset) else {
                return Err(format!("{name} stopped at offset {offset}").into());
            };
            read.preimage().map_err(Clone::clone)?;
            offset += read.signature_field().map_err(Clone::clone)?.consumed();
        }
        assert_eq!(offset, value.len(), "{name}");
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Steps 1 and 2, and the stuffed byte.
// ---------------------------------------------------------------------------

#[test]
fn a_prefix_running_past_value_fails_step_1() -> TestResult {
    let unit = inception_unit(&f1()?)?;
    // Three bytes hold no 4-byte prefix.
    assert_step_1_failed(unit.get(..3).ok_or("short")?, 0);
    // The prefix declares one byte more than `value` holds after it.
    let preimage_len = signature_field_at(&unit)? - PREFIX;
    assert_step_1_failed(unit.get(..PREFIX + preimage_len - 1).ok_or("short")?, 0);
    // A prefix of u32::MAX.
    let mut huge = unit.clone();
    set_be32(&mut huge, 0, u32::MAX)?;
    assert_step_1_failed(&huge, 0);
    // An offset past `value`, and one at usize::MAX.
    assert_step_1_failed(&unit, unit.len() + 1);
    assert_step_1_failed(&unit, usize::MAX);
    Ok(())
}

/// F1's inception unit followed by one stuffed byte: `consumed` is the
/// inception unit alone, and the stuffed byte, read as the next unit, fails
/// step 1.
#[test]
fn a_stuffed_byte_is_not_consumed_and_fails_as_the_next_unit() -> TestResult {
    let unit = inception_unit(&f1()?)?;
    let mut value = unit.clone();
    value.push(0x00);
    let read = read_unit(&value)?;
    assert_eq!(
        read.signature_field().map_err(Clone::clone)?.consumed(),
        unit.len()
    );
    assert_step_1_failed(&value, unit.len());
    Ok(())
}

#[test]
fn a_flipped_separator_byte_fails_step_2() -> TestResult {
    let inception = inception_unit(&f1()?)?;
    for at in [PREFIX, PREFIX + SEPARATOR_LEN - 1] {
        let mut unit = inception.clone();
        let byte = *unit.get(at).ok_or("short unit")?;
        set(&mut unit, at, byte ^ 0x01)?;
        assert_eq!(decode_event(&unit, 0), EventUnit::NoSeparator);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Step 4: the header.
// ---------------------------------------------------------------------------

#[test]
fn an_unregistered_event_type_fails_the_header() -> TestResult {
    let mut unit = inception_unit(&f1()?)?;
    set(&mut unit, FIELDS + KIND, 0x05)?;
    assert_header_failed(
        &unit,
        &HeaderError::UnknownDiscriminator {
            field: HeaderDiscriminator::EventType,
            value: 0x05,
        },
    )
}

#[test]
fn an_unregistered_standing_root_fails_the_header() -> TestResult {
    let mut unit = inception_unit(&f1()?)?;
    set(&mut unit, FIELDS + STANDING_ROOT, 0x03)?;
    assert_header_failed(
        &unit,
        &HeaderError::UnknownDiscriminator {
            field: HeaderDiscriminator::StandingRoot,
            value: 0x03,
        },
    )
}

#[test]
fn a_root_recovery_without_standing_root_fails_the_header() -> TestResult {
    let mut f = f1()?;
    let k_prime = f.ring.composite("f1-k-prime")?;
    let active = f.ring.composite("f1-active-2")?;
    let signing = StandingRootSigning::CoSigns {
        standing_root_group: root_group(&[0]),
    };
    let mut unit = filled_unit(&recovery(&f, signing, k_prime, active)?)?;
    set(&mut unit, FIELDS + STANDING_ROOT, 0x00)?;
    assert_header_failed(&unit, &HeaderError::RootRecoveryWithoutStandingRoot)
}

#[test]
fn an_unregistered_signature_algorithm_fails_the_header() -> TestResult {
    let mut unit = inception_unit(&f1()?)?;
    set(&mut unit, FIELDS + ONE_GROUP_ALGORITHM, 0x03)?;
    assert_header_failed(
        &unit,
        &HeaderError::UnknownDiscriminator {
            field: HeaderDiscriminator::SignatureAlgorithm,
            value: 0x03,
        },
    )
}

/// A root group naming SLH-DSA, and a reveal group naming the composite,
/// each fail the header at the entry's position (§9.7.4.2 R3, step 4).
#[test]
fn an_algorithm_its_group_does_not_admit_fails_the_header() -> TestResult {
    let f = f1()?;
    let mut unit = inception_unit(&f)?;
    set(
        &mut unit,
        FIELDS + ONE_GROUP_ALGORITHM,
        SigningAlgorithm::SlhDsaSha2_192s.to_byte(),
    )?;
    assert_header_failed(
        &unit,
        &HeaderError::AlgorithmNotAdmitted(AlgorithmNotAdmitted {
            role: SignerGroupRole::Root,
            position: 0,
            algorithm: SigningAlgorithm::SlhDsaSha2_192s,
        }),
    )?;
    let mut unit = filled_unit(&rollover(&f)?)?;
    assert_eq!(
        unit.get(FIELDS + ROLLOVER_REVEAL_ALGORITHM),
        Some(&SigningAlgorithm::SlhDsaSha2_192s.to_byte())
    );
    set(
        &mut unit,
        FIELDS + ROLLOVER_REVEAL_ALGORITHM,
        SigningAlgorithm::MlDsa87EcdsaP384Sha512.to_byte(),
    )?;
    assert_header_failed(
        &unit,
        &HeaderError::AlgorithmNotAdmitted(AlgorithmNotAdmitted {
            role: SignerGroupRole::Reveal,
            position: 0,
            algorithm: SigningAlgorithm::MlDsa87EcdsaP384Sha512,
        }),
    )
}

/// A preimage cut inside field 3 fails the header naming the field.
#[test]
fn a_preimage_ending_inside_the_header_fails_it() -> TestResult {
    let f = f1()?;
    let signed = signed(&Wire::of(&key_state(&f)?).fields());
    let unit = unit_of(
        signed
            .get(..SEPARATOR_LEN + SEQUENCE + 2)
            .ok_or("short preimage")?,
        &[],
    )?;
    assert_header_failed(
        &unit,
        &HeaderError::Truncated {
            field: HeaderField::Sequence,
        },
    )
}

/// A rollover whose reveal group names six indices, over
/// `MAX_NEXT_SET_SIZE`.
#[test]
fn a_reveal_index_list_over_its_cap_fails_the_header() -> TestResult {
    let mut unit = filled_unit(&rollover(&f1()?)?)?;
    set_be32(&mut unit, FIELDS + FIRST_INDEX_COUNT, 6)?;
    assert_header_failed(
        &unit,
        &HeaderError::CountOverMax {
            list: SignerList::Indices(SignerGroupRole::Reveal),
            count: 6,
            max: 5,
        },
    )
}

/// F1's inception's algorithm list emptied, then given a second entry: at
/// chain position zero the algorithm-list check fails the header as it
/// does at every later position.
#[test]
fn an_algorithm_list_whose_length_differs_from_its_index_list_fails_the_header() -> TestResult {
    let f = f1()?;
    let unit = inception_unit(&f)?;
    let at = signature_field_at(&unit)?;
    let field_bytes = unit.get(FIELDS..at).ok_or("short unit")?;
    let signature_field = unit.get(at..).ok_or("short unit")?;
    for algorithms in [&[][..], &[0x01, 0x01][..]] {
        let spliced = splice_list(field_bytes, ONE_GROUP_ALGORITHM_COUNT, 1, 1, algorithms)?;
        assert_header_failed(
            &unit_of_fields(&spliced, signature_field)?,
            &HeaderError::AlgorithmListLength(AlgorithmListLength {
                role: SignerGroupRole::Root,
                indices: 1,
                algorithms: algorithms.len(),
            }),
        )?;
    }
    Ok(())
}

/// A defect in fields 8 to 13 leaves the header and the walk standing: the
/// stages stay apart, so the verifier sees which check failed.
#[test]
fn a_body_defect_leaves_the_header_and_the_walk() -> TestResult {
    let mut unit = inception_unit(&f1()?)?;
    set(&mut unit, FIELDS + ENTRY_0_ROLE, 0x09)?;
    let read = read_unit(&unit)?;
    assert!(matches!(
        read.preimage(),
        Err(BodyError::UnknownDidDiscriminator { .. })
    ));
    assert_eq!(
        read.signature_field().map_err(Clone::clone)?.consumed(),
        unit.len()
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Steps 4 and 5 over every group and position of a co-signed RootRecovery
// whose three groups each name two signers.
// ---------------------------------------------------------------------------

const TWO_SIGNER_ROLES: [SignerGroupRole; 3] = [
    SignerGroupRole::Reveal,
    SignerGroupRole::ReplacementRoot,
    SignerGroupRole::StandingRoot,
];
/// Each group's two indices, distinct across the event.
const TWO_SIGNER_INDICES: [[u8; 2]; 3] = [[1, 4], [2, 5], [3, 6]];
/// Where each group's algorithm count sits in the two-signer layout's field
/// bytes: field 6 holds three lists of 4 + 2 bytes from offset 74.
const TWO_SIGNER_ALGORITHM_COUNTS: [usize; 3] = [92, 98, 104];

/// A co-signed `RootRecovery` after F1's inception with each group naming
/// its two indices, and its harness-written field bytes.
fn two_signer_recovery() -> Result<(EventPreimage, Vec<u8>), Error> {
    let mut f = f1()?;
    let k_prime = f.ring.composite("f1-k-prime")?;
    let active = f.ring.composite("f1-active-2")?;
    let signing = StandingRootSigning::CoSigns {
        standing_root_group: root_group(&[0]),
    };
    let mut preimage = recovery(&f, signing, k_prime, active)?;
    for ((slot, role), indices) in preimage
        .signer_groups
        .iter_mut()
        .zip(TWO_SIGNER_ROLES)
        .zip(TWO_SIGNER_INDICES)
    {
        *slot = group(role, &indices);
    }
    let field_bytes = Wire::of(&preimage).fields();
    for (at, role) in TWO_SIGNER_ALGORITHM_COUNTS.iter().zip(TWO_SIGNER_ROLES) {
        let algorithm = role.admits().to_byte();
        assert_eq!(
            field_bytes.get(*at..at + 6),
            Some(&[0, 0, 0, 2, algorithm, algorithm][..])
        );
    }
    Ok((preimage, field_bytes))
}

/// The walk fails at whichever group and position the signature field runs
/// out, naming that group's role, the position and the index there, with
/// the algorithm and the bytes left.
#[test]
fn the_walk_names_the_role_position_and_index_where_it_fails() -> TestResult {
    let (preimage, field_bytes) = two_signer_recovery()?;
    let signatures = filled_field(&preimage);
    let whole = read_unit(&unit_of_fields(&field_bytes, &signatures)?)?;
    assert_eq!(whole.walked_groups().map_err(Clone::clone)?.len(), 3);
    let mut start = 0;
    for (role, indices) in TWO_SIGNER_ROLES.iter().zip(TWO_SIGNER_INDICES) {
        let algorithm = role.admits();
        let len = signature_bytes(algorithm);
        for (position, index) in indices.into_iter().enumerate() {
            let cut = signatures.get(..start + len - 1).ok_or("short field")?;
            assert_walk_failed(
                &unit_of_fields(&field_bytes, cut)?,
                &walk_error(*role, position, index, truncated(algorithm, len - 1)),
            )?;
            start += len;
        }
    }
    assert_eq!(start, signatures.len());
    Ok(())
}

/// Each group's algorithm list emptied, cut to one entry, and given a third
/// entry fails the header naming that group, before any walk.
#[test]
fn the_algorithm_list_check_names_each_group() -> TestResult {
    let (preimage, field_bytes) = two_signer_recovery()?;
    let signatures = filled_field(&preimage);
    for (role, at) in TWO_SIGNER_ROLES.iter().zip(TWO_SIGNER_ALGORITHM_COUNTS) {
        let algorithm = role.admits().to_byte();
        for algorithms in [
            &[][..],
            &[algorithm][..],
            &[algorithm, algorithm, algorithm][..],
        ] {
            let mismatched = splice_list(&field_bytes, at, 2, 1, algorithms)?;
            assert_header_failed(
                &unit_of_fields(&mismatched, &signatures)?,
                &HeaderError::AlgorithmListLength(AlgorithmListLength {
                    role: *role,
                    indices: 2,
                    algorithms: algorithms.len(),
                }),
            )?;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Step 5: the signature-field walk under each algorithm.
// ---------------------------------------------------------------------------

#[test]
fn a_composite_signature_cut_short_fails_the_walk() -> TestResult {
    let unit = inception_unit(&f1()?)?;
    assert_walk_failed(
        unit.get(..unit.len() - 1).ok_or("short unit")?,
        &walk_error(
            SignerGroupRole::Root,
            0,
            0,
            truncated(
                SigningAlgorithm::MlDsa87EcdsaP384Sha512,
                COMPOSITE_SIGNATURE_LEN - 1,
            ),
        ),
    )
}

/// A rollover with its standing-root group's signature stripped, and with
/// its reveal signature cut by one byte.
#[test]
fn a_stripped_second_group_fails_the_walk_at_that_group() -> TestResult {
    let unit = filled_unit(&rollover(&f1()?)?)?;
    assert_walk_failed(
        unit.get(..unit.len() - COMPOSITE_SIGNATURE_LEN)
            .ok_or("short unit")?,
        &walk_error(
            SignerGroupRole::StandingRoot,
            0,
            0,
            truncated(SigningAlgorithm::MlDsa87EcdsaP384Sha512, 0),
        ),
    )?;
    let reveal_end = signature_field_at(&unit)? + SLH_DSA_SIGNATURE_LEN;
    assert_walk_failed(
        unit.get(..reveal_end - 1).ok_or("short unit")?,
        &walk_error(
            SignerGroupRole::Reveal,
            0,
            0,
            truncated(SigningAlgorithm::SlhDsaSha2_192s, SLH_DSA_SIGNATURE_LEN - 1),
        ),
    )
}

/// A composite field whose `len` is 4,731, one over §9.5's bound, and one
/// whose `len` is 0 with a nonzero byte in its fill, each fail the walk
/// with the composite field's own error.
#[test]
fn a_malformed_composite_signature_field_fails_the_walk() -> TestResult {
    let f = f1()?;
    let preimage = key_state(&f)?;
    let fields = Wire::of(&preimage).fields();
    // A slot no key fills carries 4,732 zero bytes: `len` 0, all fill.
    let empty = unit(&fields, &[(SigningAlgorithm::MlDsa87EcdsaP384Sha512, None)])?;
    let at = signature_field_at(&empty)?;
    read_unit(&empty)?.signature_field().map_err(Clone::clone)?;

    let mut over = empty.clone();
    over.get_mut(at..at + 2)
        .ok_or("short unit")?
        .copy_from_slice(&(MAX_COMPOSITE_LEN + 1).to_be_bytes());
    let mut filled = empty;
    set(&mut filled, at + 2, 0x01)?;
    for (unit, error) in [
        (
            over,
            CompositeFieldError::SignatureLength(usize::from(MAX_COMPOSITE_LEN) + 1),
        ),
        (filled, CompositeFieldError::NonzeroFill(2)),
    ] {
        assert_walk_failed(
            &unit,
            &walk_error(
                SignerGroupRole::Root,
                0,
                0,
                IndexedSignatureReadError::CompositeField(error),
            ),
        )?;
    }
    Ok(())
}

/// A root group naming 16 indices, and a reveal group naming
/// `MAX_NEXT_SET_SIZE` (5), each over an empty signature field, fail at the
/// first signature with nothing sized from the count.
#[test]
fn named_indices_over_an_empty_signature_field_fail_at_the_first() -> TestResult {
    let f = f1()?;
    let mut many_roots = key_state(&f)?;
    *many_roots.signer_groups.first_mut().ok_or("no group")? =
        root_group(&(0..16).collect::<Vec<u8>>());
    let mut many_reveals = rollover(&f)?;
    *many_reveals.signer_groups.first_mut().ok_or("no group")? = reveal_group(&[0; 5]);
    for (preimage, role, algorithm) in [
        (
            many_roots,
            SignerGroupRole::Root,
            SigningAlgorithm::MlDsa87EcdsaP384Sha512,
        ),
        (
            many_reveals,
            SignerGroupRole::Reveal,
            SigningAlgorithm::SlhDsaSha2_192s,
        ),
    ] {
        let encoded = encode_preimage(&preimage)?;
        assert_walk_failed(
            &unit_of(&encoded.signed_preimage(), &[])?,
            &walk_error(role, 0, 0, truncated(algorithm, 0)),
        )?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// The received preimage: its identifier and the inception zero checks.
// ---------------------------------------------------------------------------

#[test]
fn the_raw_identifier_reproduces_the_inception_identifier() -> TestResult {
    for f in [f1()?, f2()?] {
        assert_eq!(
            read_unit(&inception_unit(&f)?)?.raw().identifier(),
            f.base.identifier
        );
    }
    Ok(())
}

/// F1's inception preimage with one byte appended inside its prefix: the
/// body fails to decode, and the identifier is still the hash of the bytes
/// received, as is the digest.
#[test]
fn the_raw_identifier_exists_for_an_inception_whose_body_fails() -> TestResult {
    let f = f1()?;
    let unit = inception_unit(&f)?;
    let at = signature_field_at(&unit)?;
    let mut raw = unit.get(PREFIX..at).ok_or("short unit")?.to_vec();
    raw.push(0x00);
    let read = read_unit(&unit_of(&raw, unit.get(at..).ok_or("short unit")?)?)?;
    assert_eq!(read.preimage(), Err(&BodyError::TrailingBytes { count: 1 }));
    assert_eq!(read.raw().signed_preimage(), raw.as_slice());
    assert_eq!(read.raw().identifier(), identifier_of(&raw));
    assert_ne!(read.raw().identifier(), f.base.identifier);
    assert_eq!(read.raw().event_digest(), digest_of(&raw));
    Ok(())
}

/// R3's inception zero checks on the received preimage of `unit`.
fn zero_checks(unit: &[u8]) -> Result<Result<(), InceptionHeaderDefect>, Error> {
    Ok(decode_event(unit, 0)
        .raw()
        .ok_or("the unit has no received preimage")?
        .inception_zero_checks())
}

#[test]
fn the_inception_zero_checks_pass_fixture_inceptions() -> TestResult {
    for f in [f1()?, f2()?] {
        zero_checks(&inception_unit(&f)?)??;
    }
    Ok(())
}

/// Each of the 72 bytes of fields 2, 3 and 4 made nonzero alone names its
/// field.
#[test]
fn the_inception_zero_checks_cover_every_header_byte() -> TestResult {
    let inception = inception_unit(&f1()?)?;
    for at in IDENTIFIER..STANDING_ROOT {
        let defect = match at {
            IDENTIFIER..SEQUENCE => InceptionHeaderDefect::NonzeroIdentifier,
            SEQUENCE..PREDECESSOR => InceptionHeaderDefect::NonzeroSequence,
            _ => InceptionHeaderDefect::NonzeroPredecessor,
        };
        let mut unit = inception.clone();
        set(&mut unit, FIELDS + at, 0x01)?;
        assert_eq!(zero_checks(&unit)?, Err(defect), "byte {at}");
    }
    Ok(())
}

/// Two fields made nonzero name the first in field order, and a kind that
/// is not `Inception` is named before any zero field.
#[test]
fn the_inception_zero_checks_name_the_first_field_in_order() -> TestResult {
    let f = f1()?;
    let inception = inception_unit(&f)?;
    let rows = [
        (
            &[IDENTIFIER + 31, SEQUENCE][..],
            InceptionHeaderDefect::NonzeroIdentifier,
        ),
        (
            &[SEQUENCE + 7, PREDECESSOR][..],
            InceptionHeaderDefect::NonzeroSequence,
        ),
        (
            &[IDENTIFIER, PREDECESSOR + 31][..],
            InceptionHeaderDefect::NonzeroIdentifier,
        ),
    ];
    for (bytes_at, defect) in rows {
        let mut unit = inception.clone();
        for at in bytes_at {
            set(&mut unit, FIELDS + at, 0x01)?;
        }
        assert_eq!(zero_checks(&unit)?, Err(defect));
    }
    let mut unit = inception;
    set(&mut unit, FIELDS + KIND, 0x02)?;
    set(&mut unit, FIELDS + IDENTIFIER, 0x01)?;
    assert_eq!(
        zero_checks(&unit)?,
        Err(InceptionHeaderDefect::NotInception { value: 0x02 })
    );
    assert_eq!(
        zero_checks(&sign_on(&f.ring, &f.base, &key_state(&f)?)?)?,
        Err(InceptionHeaderDefect::NotInception { value: 0x02 })
    );
    Ok(())
}

/// A received preimage that ends inside fields 1 to 4 names the field, and
/// one that ends right after field 4 passes: the checks read no later field.
#[test]
fn the_inception_zero_checks_read_only_fields_1_to_4() -> TestResult {
    let unit = inception_unit(&f1()?)?;
    let preimage = unit
        .get(PREFIX..signature_field_at(&unit)?)
        .ok_or("short unit")?;
    for (len, field) in [
        (KIND, HeaderField::EventType),
        (IDENTIFIER + 10, HeaderField::Identifier),
        (SEQUENCE + 2, HeaderField::Sequence),
        (STANDING_ROOT - 1, HeaderField::PredecessorDigest),
    ] {
        let cut = unit_of(preimage.get(..SEPARATOR_LEN + len).ok_or("short")?, &[])?;
        assert_eq!(
            zero_checks(&cut)?,
            Err(InceptionHeaderDefect::Truncated { field })
        );
    }
    zero_checks(&unit_of(
        preimage
            .get(..SEPARATOR_LEN + STANDING_ROOT)
            .ok_or("short")?,
        &[],
    )?)??;
    Ok(())
}

// ---------------------------------------------------------------------------
// MAX_EVENT_BYTES: the encoded length on the encoder and at step 4.
// ---------------------------------------------------------------------------

/// F1's `KeyState` sized so the event's encoded length is `encoded_len`:
/// the signed preimage plus the one composite signature its root group
/// names. Seals add 32 bytes and installed keys 2,689, one more than a
/// multiple of 32, so some count of installed keys under 32 and some count
/// of seals land on every length past the base.
fn sized_key_state(f: &Fixture, encoded_len: usize) -> Result<EventPreimage, Error> {
    let mut preimage = key_state(f)?;
    preimage.seals.clear();
    let key = InstalledKey::from(f.ring.get(&f.active)?.composite_key()?);
    let base = encode_preimage(&preimage)?.signed_preimage().len();
    let target = encoded_len - COMPOSITE_SIGNATURE_LEN;
    let extra = target.checked_sub(base).ok_or("target under the base")?;
    let keys = (0..32)
        .find(|keys| {
            extra >= COMPOSITE_KEY_LEN * keys
                && (extra - COMPOSITE_KEY_LEN * keys).is_multiple_of(32)
        })
        .ok_or("no key and seal count reaches the target")?;
    preimage.installed_keys = vec![key; keys];
    preimage.seals = vec![[5; 32]; (extra - COMPOSITE_KEY_LEN * keys) / 32];
    Ok(preimage)
}

/// Accepted at exactly `MAX_EVENT_BYTES` and rejected at one byte more,
/// with the exact encoded length.
#[test]
fn the_encoder_bounds_the_encoded_length() -> TestResult {
    let f = f1()?;
    let max = max_event_bytes()?;
    let at_max = sized_key_state(&f, max)?;
    let encoded = encode_preimage(&at_max)?;
    assert_eq!(
        encoded.signed_preimage().len() + COMPOSITE_SIGNATURE_LEN,
        max
    );
    let over = sized_key_state(&f, max + 1)?;
    assert_eq!(
        encode_preimage(&over),
        Err(EncodeError::EventTooLong {
            encoded_len: len64(max + 1)?
        })
    );
    Ok(())
}

/// The field bytes of `preimage` with one more 32-byte seal, by byte
/// surgery, since the encoder refuses to emit it. A `KeyState`'s field 12
/// is the four-byte sentinel and field 13 a count and its keys, so the
/// seals end that many bytes from the end and their count sits before them.
fn with_one_more_seal(preimage: &EventPreimage) -> Result<Vec<u8>, Error> {
    let mut field_bytes = encode_preimage(preimage)?.fields().to_vec();
    let after_seals = 4 + 4 + COMPOSITE_KEY_LEN * preimage.installed_keys.len();
    let seals = preimage.seals.len();
    let end = field_bytes.len() - after_seals;
    let count_at = end - 32 * seals - 4;
    let count = field_bytes
        .get(count_at..count_at + 4)
        .ok_or("short fields")?;
    assert_eq!(count, u32::try_from(seals)?.to_be_bytes());
    set_be32(&mut field_bytes, count_at, u32::try_from(seals + 1)?)?;
    field_bytes.splice(end..end, [5; 32]);
    Ok(field_bytes)
}

/// At exactly `MAX_EVENT_BYTES` every stage decodes; one byte over, step 4
/// fails with the exact encoded length and no walk or body runs.
#[test]
fn step_4_bounds_the_encoded_length() -> TestResult {
    let f = f1()?;
    let max = max_event_bytes()?;
    let at_max = sized_key_state(&f, max)?;
    let encoded = encode_preimage(&at_max)?;
    assert_eq!(decode_preimage(encoded.fields())?.preimage(), &at_max);
    let unit = unit_of(&encoded.signed_preimage(), &[0; COMPOSITE_SIGNATURE_LEN])?;
    let read = read_unit(&unit)?;
    assert_eq!(read.header().encoded_len(), len64(max)?);
    assert_eq!(read.preimage(), Ok(&at_max));
    assert_eq!(
        read.signature_field().map_err(Clone::clone)?.consumed(),
        unit.len()
    );

    // One byte over: 31 bytes under, plus one 32-byte seal.
    let under = sized_key_state(&f, max - 31)?;
    let field_bytes = with_one_more_seal(&under)?;
    let over = HeaderError::EventTooLong {
        encoded_len: len64(max + 1)?,
    };
    assert_eq!(
        decode_preimage(&field_bytes),
        Err(DecodeError::Header(over.clone()))
    );
    assert_header_failed(
        &unit_of_fields(&field_bytes, &[0; COMPOSITE_SIGNATURE_LEN])?,
        &over,
    )
}

/// A root group naming 52 composite indices reserves 52 × 4,732 bytes,
/// past `MAX_EVENT_BYTES` on its own: step 4 fails before the walk, so no
/// unit names more signatures to verify than one legal-size event carries.
#[test]
fn a_unit_naming_more_signatures_than_a_legal_event_carries_is_not_walked() -> TestResult {
    let f = f1()?;
    let key_state = key_state(&f)?;
    let mut field_bytes = Wire::of(&key_state).fields();
    let composite = SigningAlgorithm::MlDsa87EcdsaP384Sha512.to_byte();
    // The algorithm list first, so the index list's offset still holds.
    field_bytes = splice_list(
        &field_bytes,
        ONE_GROUP_ALGORITHM_COUNT,
        1,
        1,
        &[composite; 52],
    )?;
    field_bytes = splice_list(&field_bytes, FIRST_INDEX_COUNT, 1, 1, &[0; 52])?;
    let encoded_len = SEPARATOR_LEN + field_bytes.len() + 52 * COMPOSITE_SIGNATURE_LEN;
    assert!(encoded_len > max_event_bytes()?);
    assert_header_failed(
        &unit_of_fields(&field_bytes, &[])?,
        &HeaderError::EventTooLong {
            encoded_len: len64(encoded_len)?,
        },
    )?;
    // The same group cut to fit is walked, and fails at its first signature.
    let mut preimage = key_state;
    *preimage.signer_groups.first_mut().ok_or("no group")? = root_group(&[0; 51]);
    let encoded = encode_preimage(&preimage)?;
    assert_walk_failed(
        &unit_of(&encoded.signed_preimage(), &[])?,
        &walk_error(
            SignerGroupRole::Root,
            0,
            0,
            truncated(SigningAlgorithm::MlDsa87EcdsaP384Sha512, 0),
        ),
    )
}
