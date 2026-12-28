//! The codec's identities (`09-security-model.md` §9.7.4.2):
//!
//! - every preimage the constructors build decodes back to itself, and its
//!   signed preimage is the event separator followed by its field bytes;
//! - over arbitrary preimages, lists past every §9.18.17 maximum and
//!   encoded lengths past `MAX_EVENT_BYTES` included, encode succeeds
//!   exactly where decode of its output succeeds, and decode returns the
//!   preimage;
//! - every mutation of the field bytes of an event the harness builds on F1
//!   (`chain_support::f1`) that decodes re-encodes to the identical bytes,
//!   so no event has a second encoding.
//!
//! Field 13 carries 2,689-byte composite keys, so each test builds a small
//! set of composite keys from fixed labels once and draws installed keys
//! from that set, never generating a key per case. `key_id`s are arbitrary
//! 32-byte strings and revealed keys arbitrary 48-byte strings, because
//! every 48-byte string is an SLH-DSA-SHA2-192s public key (§9.5 "Key
//! validation") and the codec ties no `key_id` to a key.

use std::fmt::Debug;

use proptest::collection::vec;
use proptest::prelude::*;
use proptest::sample::select;
use proptest::test_runner::TestRunner;
use scp_crypto::composite::CompositePublicKey;
use scp_crypto::key_id::SigningAlgorithm;
use scp_crypto::slh_dsa::SlhDsaPublicKey;
use scp_did::{
    CommitmentEntry, CustodyType, EntryRole, FixedCommitment, Identifier, KeyAlgorithm,
    KeyCondition, KeyRole,
};
use scp_kel::{
    CommitmentRolloverFields, Continuation, EventKind, EventPreimage, InceptionFields,
    InstalledKey, InstalledRootSet, KeyStateFields, KeyStateSnapshot, RootRecoveryFields,
    SignerGroup, SignerGroupRole, SnapshotEntry, StandingRootDeclaration, StandingRootSigning,
    decode_preimage, encode_preimage, signer_group_roles,
};

use crate::chain_support::{
    Error, Key, RECOVERY_KEY_LEN, Recovery, SEPARATOR, Wire, f1, fixes, inception, key_state_on,
    rollover_on, root_group, rotated,
};
use crate::fixtures::TestResult;

const CASES: u32 = 4096;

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

/// The composite keys field 13 draws from: three keys whose seeds are
/// `SHA-256` of fixed labels (`chain_support::Key::composite`).
fn composite_keys() -> Result<Vec<CompositePublicKey>, Error> {
    ["round-trip-a", "round-trip-b", "round-trip-c"]
        .iter()
        .map(|label| Ok(Key::composite(label)?.composite_key()?.clone()))
        .collect()
}

/// Runs `test` over `CASES` values of `strategy`.
fn run<S>(strategy: &S, test: impl Fn(S::Value) -> Result<(), TestCaseError>) -> TestResult
where
    S: Strategy,
    S::Value: Debug,
{
    let mut runner = TestRunner::new(ProptestConfig {
        cases: CASES,
        source_file: Some(file!()),
        ..ProptestConfig::default()
    });
    runner
        .run(strategy, test)
        .map_err(|error| error.to_string().into())
}

fn key_id() -> impl Strategy<Value = [u8; 32]> {
    any::<[u8; 32]>()
}

/// An arbitrary 48-byte revealed key.
fn revealed_key() -> impl Strategy<Value = SlhDsaPublicKey> {
    vec(any::<u8>(), RECOVERY_KEY_LEN).prop_filter_map("a 48-byte key", |bytes| {
        SlhDsaPublicKey::from_bytes(&bytes).ok()
    })
}

fn identifier() -> impl Strategy<Value = Identifier> {
    any::<[u8; 32]>().prop_map(Identifier::from_bytes)
}

fn custody() -> impl Strategy<Value = CustodyType> {
    select(CUSTODY.to_vec())
}

fn key_algorithm() -> impl Strategy<Value = KeyAlgorithm> {
    prop_oneof![
        Just(KeyAlgorithm::MlDsa87EcdsaP384Sha512),
        Just(KeyAlgorithm::SlhDsaSha2_192s),
        Just(KeyAlgorithm::MlKem1024P384),
    ]
}

fn algorithm() -> impl Strategy<Value = SigningAlgorithm> {
    prop_oneof![
        Just(SigningAlgorithm::MlDsa87EcdsaP384Sha512),
        Just(SigningAlgorithm::SlhDsaSha2_192s),
    ]
}

fn role() -> impl Strategy<Value = KeyRole> {
    prop_oneof![
        Just(KeyRole::RootMember),
        Just(KeyRole::Active),
        Just(KeyRole::Host),
        Just(KeyRole::Device),
    ]
}

/// An entry role of every kind, a `Host` role with a wrapping key.
fn entry_role() -> impl Strategy<Value = EntryRole> {
    prop_oneof![
        Just(EntryRole::RootMember),
        Just(EntryRole::Active),
        key_id().prop_map(|wrap_key_id| EntryRole::Host { wrap_key_id }),
        Just(EntryRole::Device),
    ]
}

/// A group of `role` naming at most `max` indices, each under the algorithm
/// `role` admits.
fn group(role: SignerGroupRole, max: usize) -> impl Strategy<Value = SignerGroup> {
    vec(any::<u8>(), 0..=max).prop_map(move |indices| SignerGroup {
        algorithms: vec![role.admits(); indices.len()],
        indices,
    })
}

/// A group naming at most `max` indices, each under either algorithm, so
/// it is mostly not admitted by its role.
fn mixed_group(max: usize) -> impl Strategy<Value = SignerGroup> {
    vec((any::<u8>(), algorithm()), 0..=max).prop_map(|signers| {
        let (indices, algorithms) = signers.into_iter().unzip();
        SignerGroup {
            indices,
            algorithms,
        }
    })
}

/// A group whose algorithm list's length is drawn apart from its index
/// list's, so it is mostly unpaired.
fn unpaired_group(max: usize) -> impl Strategy<Value = SignerGroup> {
    (vec(any::<u8>(), 0..=max), vec(algorithm(), 0..=max)).prop_map(|(indices, algorithms)| {
        SignerGroup {
            indices,
            algorithms,
        }
    })
}

/// A key entry whose `compromised_from` is nonzero only under `Compromised`.
fn key_entry() -> impl Strategy<Value = SnapshotEntry> {
    let condition = prop_oneof![
        Just((KeyCondition::Current, 0u64)),
        Just((KeyCondition::Superseded, 0u64)),
        Just((KeyCondition::Retired, 0u64)),
        any::<u64>().prop_map(|position| (KeyCondition::Compromised, position)),
    ];
    (
        key_id(),
        entry_role(),
        condition,
        custody(),
        key_algorithm(),
    )
        .prop_map(
            |(key_id, role, (condition, compromised_from), custody_type, key_algorithm)| {
                SnapshotEntry {
                    key_id,
                    role,
                    condition,
                    compromised_from,
                    custody_type,
                    key_algorithm,
                }
            },
        )
}

/// A key entry with any condition and any `compromised_from`, so the codec's
/// "zero otherwise" rule is reached from both sides, and any role, so both
/// entry widths are.
fn any_key_entry() -> impl Strategy<Value = SnapshotEntry> {
    let condition = prop_oneof![
        Just(KeyCondition::Current),
        Just(KeyCondition::Superseded),
        Just(KeyCondition::Retired),
        Just(KeyCondition::Compromised),
    ];
    let compromised_from = prop_oneof![3 => Just(0u64), 1 => any::<u64>()];
    (
        key_id(),
        entry_role(),
        condition,
        compromised_from,
        (custody(), key_algorithm()),
    )
        .prop_map(
            |(key_id, role, condition, compromised_from, (custody_type, key_algorithm))| {
                SnapshotEntry {
                    key_id,
                    role,
                    condition,
                    compromised_from,
                    custody_type,
                    key_algorithm,
                }
            },
        )
}

/// A snapshot whose first key is a `Current` root member, so the root set
/// the constructors derive from it is never empty, and which lists at most
/// six root members, within `MAX_ROOT_SET_SIZE`.
fn snapshot() -> impl Strategy<Value = KeyStateSnapshot> {
    (
        (1..=u32::MAX, key_id(), custody(), vec(key_entry(), 0..6)),
        (role(), identifier()),
    )
        .prop_map(
            |((root_threshold, root, root_custody, rest), (service_key_role, delegator))| {
                let mut keys = vec![SnapshotEntry {
                    key_id: root,
                    role: EntryRole::RootMember,
                    condition: KeyCondition::Current,
                    compromised_from: 0,
                    custody_type: root_custody,
                    key_algorithm: KeyAlgorithm::MlDsa87EcdsaP384Sha512,
                }];
                keys.extend(rest);
                KeyStateSnapshot {
                    root_threshold,
                    keys,
                    service_key_role,
                    delegator,
                }
            },
        )
}

fn commitment_entry() -> impl Strategy<Value = CommitmentEntry> {
    (any::<[u8; 32]>(), custody(), key_algorithm()).prop_map(
        |(commitment, custody_type, key_algorithm)| CommitmentEntry {
            commitment,
            custody_type,
            key_algorithm,
        },
    )
}

/// A continuation with `max` commitments at most.
fn continuation(max: usize) -> impl Strategy<Value = Continuation> {
    prop_oneof![
        Just(Continuation::Abandons),
        (vec(commitment_entry(), 0..=max), any::<u32>()).prop_map(
            |(commitments, next_threshold)| {
                Continuation::FixesCommitment(FixedCommitment {
                    commitments,
                    next_threshold,
                })
            }
        ),
    ]
}

/// At most four keys drawn from `keys`, repeats allowed.
fn installed(keys: &[CompositePublicKey]) -> impl Strategy<Value = Vec<CompositePublicKey>> {
    vec(select(keys.to_vec()), 0..=4)
}

// Each constructed preimage stays within every §9.18.17 maximum and within
// MAX_EVENT_BYTES: at most 5 reveal indices (16,224 bytes each), at most 9
// indices in each other group (4,732 bytes each), and at most four
// installed keys, about 180,000 bytes for the largest `RootRecovery`.

fn inception_event(keys: &[CompositePublicKey]) -> impl Strategy<Value = EventPreimage> {
    (
        group(SignerGroupRole::Root, 9),
        snapshot(),
        continuation(5),
        installed(keys),
    )
        .prop_map(|(root_group, key_state, continuation, installed_keys)| {
            EventPreimage::inception(InceptionFields {
                root_group,
                key_state,
                continuation,
                installed_keys,
            })
        })
}

fn key_state_event(keys: &[CompositePublicKey]) -> impl Strategy<Value = EventPreimage> {
    (
        (identifier(), any::<u64>(), any::<[u8; 32]>()),
        group(SignerGroupRole::Root, 9),
        snapshot(),
        vec(any::<[u8; 32]>(), 0..4),
        installed(keys),
    )
        .prop_map(
            |(
                (identifier, sequence, predecessor_digest),
                root_group,
                key_state,
                seals,
                installed_keys,
            )| {
                EventPreimage::key_state(KeyStateFields {
                    identifier,
                    sequence,
                    predecessor_digest,
                    root_group,
                    key_state,
                    seals,
                    installed_keys,
                })
            },
        )
}

fn commitment_rollover_event() -> impl Strategy<Value = EventPreimage> {
    (
        (identifier(), any::<u64>(), any::<[u8; 32]>()),
        group(SignerGroupRole::Reveal, 5),
        group(SignerGroupRole::StandingRoot, 9),
        vec(revealed_key(), 0..=16),
        continuation(5),
    )
        .prop_map(
            |(
                (identifier, sequence, predecessor_digest),
                reveal_group,
                standing_root_group,
                revealed_keys,
                continuation,
            )| {
                EventPreimage::commitment_rollover(CommitmentRolloverFields {
                    identifier,
                    sequence,
                    predecessor_digest,
                    reveal_group,
                    standing_root_group,
                    revealed_keys,
                    continuation,
                })
            },
        )
}

fn root_recovery_event(keys: &[CompositePublicKey]) -> impl Strategy<Value = EventPreimage> {
    let standing = prop_oneof![
        Just(StandingRootSigning::Lost),
        group(SignerGroupRole::StandingRoot, 9).prop_map(|standing_root_group| {
            StandingRootSigning::CoSigns {
                standing_root_group,
            }
        }),
    ];
    (
        (identifier(), any::<u64>(), any::<[u8; 32]>(), standing),
        (
            group(SignerGroupRole::Reveal, 5),
            group(SignerGroupRole::ReplacementRoot, 9),
            vec(revealed_key(), 0..=16),
        ),
        (snapshot(), continuation(5), installed(keys)),
    )
        .prop_map(
            |(
                (identifier, sequence, predecessor_digest, standing_root_signing),
                (reveal_group, replacement_root_group, revealed_keys),
                (key_state, continuation, installed_keys),
            )| {
                EventPreimage::root_recovery(RootRecoveryFields {
                    identifier,
                    sequence,
                    predecessor_digest,
                    standing_root_signing,
                    reveal_group,
                    replacement_root_group,
                    revealed_keys,
                    key_state,
                    continuation,
                    installed_keys,
                })
            },
        )
}

fn constructed_preimage(keys: &[CompositePublicKey]) -> impl Strategy<Value = EventPreimage> {
    prop_oneof![
        inception_event(keys),
        key_state_event(keys),
        commitment_rollover_event(),
        root_recovery_event(keys),
    ]
}

// ---------------------------------------------------------------------------
// Arbitrary preimages: every field drawn independently, lists past every
// §9.18.17 maximum (9 root members, 5 reveal indices and commitments) and
// occasionally past MAX_EVENT_BYTES.
// ---------------------------------------------------------------------------

fn kind() -> impl Strategy<Value = EventKind> {
    prop_oneof![
        Just(EventKind::Inception),
        Just(EventKind::KeyState),
        Just(EventKind::CommitmentRollover),
        Just(EventKind::RootRecovery),
    ]
}

fn standing_root() -> impl Strategy<Value = Option<StandingRootDeclaration>> {
    prop_oneof![
        Just(None),
        Just(Some(StandingRootDeclaration::CoSigns)),
        Just(Some(StandingRootDeclaration::Lost)),
    ]
}

/// The most indices a drawn group of `role` names: two past the reveal
/// group's `MAX_NEXT_SET_SIZE`, and two past `MAX_ROOT_SET_SIZE` for every
/// other group.
const fn past_cap(role: SignerGroupRole) -> usize {
    match role {
        SignerGroupRole::Reveal => 7,
        SignerGroupRole::Root
        | SignerGroupRole::ReplacementRoot
        | SignerGroupRole::StandingRoot => 11,
    }
}

/// Mostly the groups the kind names, each under the algorithm its role
/// admits; sometimes groups naming either algorithm, unpaired algorithm
/// lists, or any count of groups up to four.
fn signer_groups(
    kind: EventKind,
    standing_root: Option<StandingRootDeclaration>,
) -> impl Strategy<Value = Vec<SignerGroup>> {
    let roles = signer_group_roles(kind, standing_root).unwrap_or(&[SignerGroupRole::Root]);
    let named = roles.len();
    let admitted: Vec<BoxedStrategy<SignerGroup>> = roles
        .iter()
        .map(|role| group(*role, past_cap(*role)).boxed())
        .collect();
    prop_oneof![
        7 => admitted,
        1 => vec(mixed_group(7), named..=named),
        1 => vec(unpaired_group(7), named..=named),
        1 => vec(mixed_group(7), 0..=4),
    ]
}

fn arbitrary_snapshot() -> impl Strategy<Value = KeyStateSnapshot> {
    (
        (0..3u32, vec(any_key_entry(), 0..4)),
        (role(), identifier()),
    )
        .prop_map(
            |((root_threshold, keys), (service_key_role, delegator))| KeyStateSnapshot {
                root_threshold,
                keys,
                service_key_role,
                delegator,
            },
        )
}

fn seals() -> impl Strategy<Value = Vec<[u8; 32]>> {
    prop_oneof![
        9 => vec(any::<[u8; 32]>(), 0..4),
        // 7,400 to 7,600 seals straddle MAX_EVENT_BYTES for a small event.
        1 => (7400usize..=7600).prop_map(|count| vec![[5; 32]; count]),
    ]
}

fn arbitrary_preimage(keys: &[InstalledKey]) -> impl Strategy<Value = EventPreimage> {
    let keys = keys.to_vec();
    (kind(), standing_root()).prop_flat_map(move |(kind, standing_root)| {
        (
            (identifier(), any::<u64>(), any::<[u8; 32]>()),
            signer_groups(kind, standing_root),
            vec(revealed_key(), 0..=18),
            proptest::option::of(
                (vec(key_id(), 0..=11), any::<u32>())
                    .prop_map(|(members, threshold)| InstalledRootSet { members, threshold }),
            ),
            proptest::option::of(arbitrary_snapshot()),
            seals(),
            proptest::option::of(continuation(7)),
            vec(select(keys.clone()), 0..=4),
        )
            .prop_map(
                move |(
                    (identifier, sequence, predecessor_digest),
                    signer_groups,
                    revealed_keys,
                    installed_root_set,
                    key_state,
                    seals,
                    continuation,
                    installed_keys,
                )| EventPreimage {
                    kind,
                    identifier,
                    sequence,
                    predecessor_digest,
                    standing_root,
                    signer_groups,
                    revealed_keys,
                    installed_root_set,
                    key_state,
                    seals,
                    continuation,
                    installed_keys,
                },
            )
    })
}

// ---------------------------------------------------------------------------
// Harness events, mutated.
// ---------------------------------------------------------------------------

/// The field bytes of six events on F1, one per field 12 and 13 form: the
/// inception (a commitment list, two installed keys), the inception
/// abandoning, a `KeyState` keeping F1's snapshot with one seal (the
/// sentinel, no key), a `KeyState` rotating `#active` (the sentinel, one
/// key), a rollover (a commitment list, the field 13 sentinel), and a
/// co-signed recovery abandoning with two installed keys.
fn harness_events() -> Result<Vec<Vec<u8>>, Error> {
    let mut f = f1()?;
    let k_prime = f.ring.composite("f1-k-prime")?;
    let active = f.ring.composite("f1-active-2")?;
    let fixed = fixes(&f.ring, &f.next, 1)?;
    let inception_event = inception(&f.ring, &f.roots, 1, &[0], f.active, fixed)?;
    let abandoning = inception(&f.ring, &f.roots, 1, &[0], f.active, Continuation::Abandons)?;
    let mut kept = key_state_on(&f.ring, &f.base, f.base.snapshot.clone())?;
    kept.seals = vec![[5; 32]];
    let rotating = key_state_on(&f.ring, &f.base, rotated(&f.base.snapshot, active))?;
    let next = f.next.get(..1).ok_or("F1 has no next key")?;
    let committed = f.next.get(1..).ok_or("F1 has one next key")?;
    let rollover = rollover_on(&f.ring, &f.base, &[0], next, fixes(&f.ring, committed, 1)?)?;
    let recovery = Recovery {
        ring: &f.ring,
        base: &f.base,
        signing: StandingRootSigning::CoSigns {
            standing_root_group: root_group(&[0]),
        },
        reveal: &[0],
        revealed: next,
        k_prime: &[k_prime],
        k_threshold: 1,
        active,
        continuation: Continuation::Abandons,
    }
    .preimage()?;
    Ok([
        inception_event,
        abandoning,
        kept,
        rotating,
        rollover,
        recovery,
    ]
    .iter()
    .map(|preimage| Wire::of(preimage).fields())
    .collect())
}

#[derive(Debug, Clone)]
enum Mutation {
    Overwrite { at: usize, value: u8 },
    Insert { at: usize, value: u8 },
    Delete { at: usize },
    Truncate { at: usize },
    SpliceCount { at: usize, count: u32 },
}

fn mutation() -> impl Strategy<Value = Mutation> {
    let at = any::<usize>();
    let count = prop_oneof![0..=40u32, any::<u32>()];
    prop_oneof![
        4 => (at, any::<u8>()).prop_map(|(at, value)| Mutation::Overwrite { at, value }),
        1 => (at, any::<u8>()).prop_map(|(at, value)| Mutation::Insert { at, value }),
        1 => at.prop_map(|at| Mutation::Delete { at }),
        1 => at.prop_map(|at| Mutation::Truncate { at }),
        3 => (at, count).prop_map(|(at, count)| Mutation::SpliceCount { at, count }),
    ]
}

/// Applies `mutation` to `bytes`, each position taken modulo the length.
fn mutate(mut bytes: Vec<u8>, mutation: &Mutation) -> Vec<u8> {
    let len = bytes.len().max(1);
    match *mutation {
        Mutation::Overwrite { at, value } => {
            if let Some(byte) = bytes.get_mut(at % len) {
                *byte = value;
            }
        }
        Mutation::Insert { at, value } => {
            let at = at % (bytes.len() + 1);
            bytes.insert(at, value);
        }
        Mutation::Delete { at } => {
            if !bytes.is_empty() {
                bytes.remove(at % len);
            }
        }
        Mutation::Truncate { at } => bytes.truncate(at % len),
        Mutation::SpliceCount { at, count } => {
            let at = at % len;
            for (offset, byte) in count.to_be_bytes().into_iter().enumerate() {
                if let Some(slot) = bytes.get_mut(at + offset) {
                    *slot = byte;
                }
            }
        }
    }
    bytes
}

#[test]
fn every_constructed_preimage_decodes_to_itself() -> TestResult {
    let keys = composite_keys()?;
    run(&constructed_preimage(&keys), |preimage| {
        let encoded = encode_preimage(&preimage)?;
        let decoded = decode_preimage(encoded.fields())?;
        prop_assert_eq!(decoded.preimage(), &preimage);
        prop_assert_eq!(&decoded, &encoded);
        let signed = encoded.signed_preimage();
        prop_assert_eq!(signed.get(..SEPARATOR.len()), Some(SEPARATOR));
        prop_assert_eq!(signed.get(SEPARATOR.len()..), Some(encoded.fields()));
        Ok(())
    })
}

/// Encode succeeds if and only if decode of its output succeeds, and
/// decode then returns the preimage and the same bytes.
#[test]
fn encode_succeeds_iff_its_output_decodes() -> TestResult {
    let keys: Vec<InstalledKey> = composite_keys()?.iter().map(InstalledKey::from).collect();
    run(&arbitrary_preimage(&keys), |preimage| {
        let encoded = encode_preimage(&preimage);
        let round_trip = encoded
            .clone()
            .map_err(|error| error.to_string())
            .and_then(|encoded| {
                decode_preimage(encoded.fields()).map_err(|error| error.to_string())
            });
        prop_assert_eq!(
            encoded.is_ok(),
            round_trip.is_ok(),
            "{:?} then {:?}",
            encoded,
            round_trip
        );
        if let (Ok(encoded), Ok(decoded)) = (encoded, round_trip) {
            prop_assert_eq!(decoded.preimage(), &preimage);
            prop_assert_eq!(decoded, encoded);
        }
        Ok(())
    })
}

/// Every mutated harness field byte string the decoder accepts re-encodes
/// to the identical bytes.
#[test]
fn every_accepted_harness_event_mutation_reencodes_identically() -> TestResult {
    let events = harness_events()?;
    let strategy = (0..events.len(), vec(mutation(), 1..=3));
    run(&strategy, |(event, mutations)| {
        let mut bytes = events
            .get(event)
            .ok_or_else(|| TestCaseError::fail("event"))?
            .clone();
        for mutation in &mutations {
            bytes = mutate(bytes, mutation);
        }
        if let Ok(decoded) = decode_preimage(&bytes) {
            let encoded = encode_preimage(decoded.preimage())?;
            prop_assert_eq!(encoded.fields(), bytes.as_slice());
            prop_assert_eq!(decoded.fields(), bytes.as_slice());
        }
        Ok(())
    })
}
