//! Tests of the genesis operator set and its public commitment
//! (`05-contexts.md` §5.16.6).
//!
//! Byte strings here are written field by field from the §5.16.6 grammar or
//! copied from `25-test-vectors.md` §25.37, not produced by the encoder under
//! test. Identifiers are the §25.37 fixture identifiers: SHA-256 of
//! `"SCP test vector identifier "` and a label.

use scp_did::Identifier;
use sha2::{Digest, Sha256};
use std::time::SystemTime;

use super::*;

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// A §25.37 fixture identifier.
fn fixture(label: &str) -> Identifier {
    Identifier::from_bytes(
        Sha256::digest(format!("SCP test vector identifier {label}").as_bytes()).into(),
    )
}

fn hex32(text: &str) -> Result<[u8; 32], Box<dyn std::error::Error>> {
    let bytes: [u8; 32] = hex::decode(text)?.try_into().map_err(|_| "not 32 bytes")?;
    Ok(bytes)
}

/// `BE32(threshold) ‖ BE32(n) ‖ operators ‖ leaf`, written out from §5.16.6
/// with `n` given separately from the operators that follow it.
fn wire(threshold: u32, n: u32, operators: &[[u8; 32]], leaf: [u8; 32]) -> Vec<u8> {
    let mut out = threshold.to_be_bytes().to_vec();
    out.extend_from_slice(&n.to_be_bytes());
    for operator in operators {
        out.extend_from_slice(operator);
    }
    out.extend_from_slice(&leaf);
    out
}

/// `count` distinct identifiers in ascending byte order: byte 0 holds the
/// position plus one and every other byte is 0x11.
fn ascending(count: u8) -> Vec<[u8; 32]> {
    (1..=count)
        .map(|first| {
            let mut id = [0x11; 32];
            id[0] = first;
            id
        })
        .collect()
}

fn identifiers(raw: &[[u8; 32]]) -> Vec<Identifier> {
    raw.iter().copied().map(Identifier::from_bytes).collect()
}

/// Vector 101's 104-byte `operator_set`: threshold 2, the member operator
/// then the admin operator, and the admin operator as `leaf_operator`.
const VECTOR_101_OPERATOR_SET: &str = "0000000200000002\
    142516f4db11b332ec8b26c5c241726e66993f9e473589bcd0bfff073143cd40\
    441ce1330047569fe7460b348820a07bdd40aadd97f543c5a99b00e9f65d2391\
    441ce1330047569fe7460b348820a07bdd40aadd97f543c5a99b00e9f65d2391";
const VECTOR_101_SET_DIGEST: &str =
    "0478b4ae56341b01a2b401bafb14d7272749104e4f3541a16f4751cc28fd4130";
const VECTOR_101_REST_DIGEST: &str =
    "019d6b9658a2646074cbbbcbfbe6079bb637350902fc3f97801beda7e9dfebf3";
const VECTOR_101_GENESIS_HASH: &str =
    "b846d8f0ac7611fa67bd69717e95e5e944e9096d11f18a693001ea6f1d198ce9";
const VECTOR_108_SET_DIGEST: &str =
    "fc5008fdff3ec7883d9ad59005fe7b0d24236863e4ca07597b046f2522ab8afb";

fn vector_101_set() -> Result<OperatorSet, GenesisError> {
    let admin = fixture("genesis operator admin");
    let member = fixture("genesis operator member");
    OperatorSet::new(2, &[member, admin], admin)
}

#[test]
fn operator_set_encodes_vector_101() -> TestResult {
    let expected = hex::decode(VECTOR_101_OPERATOR_SET)?;
    assert_eq!(vector_101_set()?.encode(), expected);
    Ok(())
}

#[test]
fn operator_set_decodes_vector_101() -> TestResult {
    let bytes = hex::decode(VECTOR_101_OPERATOR_SET)?;
    assert_eq!(OperatorSet::decode(&bytes)?, (vector_101_set()?, 104));
    Ok(())
}

#[test]
fn set_digest_matches_vector_101() -> TestResult {
    assert_eq!(
        set_digest(&vector_101_set()?).as_bytes(),
        &hex32(VECTOR_101_SET_DIGEST)?
    );
    Ok(())
}

#[test]
fn set_digest_matches_vector_108() -> TestResult {
    let admin = fixture("genesis operator admin");
    let mut operators = vec![
        admin,
        fixture("genesis operator member"),
        fixture("operator claimant"),
    ];
    operators.sort();
    let set = OperatorSet::new(2, &operators, admin)?;
    assert_eq!(set_digest(&set).as_bytes(), &hex32(VECTOR_108_SET_DIGEST)?);
    Ok(())
}

#[test]
fn genesis_hash_from_commitment_matches_vector_101() -> TestResult {
    let hash = genesis_hash_from_commitment(&vector_101_set()?, &hex32(VECTOR_101_REST_DIGEST)?);
    assert_eq!(hash, hex32(VECTOR_101_GENESIS_HASH)?);
    Ok(())
}

/// `genesis_hash` over Vector 101's computed `set_digest` and its printed
/// `rest_digest`.
#[test]
fn genesis_hash_matches_vector_101_from_its_digests() -> TestResult {
    let hash = genesis_hash(
        &set_digest(&vector_101_set()?),
        &hex32(VECTOR_101_REST_DIGEST)?,
    );
    assert_eq!(hash, hex32(VECTOR_101_GENESIS_HASH)?);
    Ok(())
}

/// The 87-byte preimage: the 23-byte separator, `set_digest` and
/// `rest_digest`, assembled here byte by byte.
#[test]
fn genesis_hash_hashes_the_87_byte_preimage() -> TestResult {
    let set = set_digest(&vector_101_set()?);
    let rest = [0x3c; 32];
    let mut preimage = GENESIS_TAG.to_vec();
    preimage.extend_from_slice(set.as_bytes());
    preimage.extend_from_slice(&rest);
    assert_eq!(preimage.len(), 87);
    let expected: [u8; 32] = Sha256::digest(&preimage).into();
    assert_eq!(genesis_hash(&set, &rest), expected);
    Ok(())
}

#[test]
fn decode_round_trips_one_operator_and_reports_its_length() -> TestResult {
    let ops = ascending(1);
    let bytes = wire(1, 1, &ops, ops[0]);
    let mut input = bytes.clone();
    input.extend_from_slice(&[0xee; 5]);
    let (set, consumed) = OperatorSet::decode(&input)?;
    assert_eq!(consumed, 72);
    assert_eq!(set.encode(), bytes);
    assert_eq!(
        set,
        OperatorSet::new(1, &identifiers(&ops), Identifier::from_bytes(ops[0]))?
    );
    Ok(())
}

/// PQ-015: an operator set of `MAX_OPERATORS` (8) operators reads and
/// reports its 296 bytes.
#[test]
fn decode_round_trips_eight_operators_and_reports_its_length() -> TestResult {
    assert_eq!(MAX_OPERATORS, 8);
    let ops = ascending(8);
    let bytes = wire(5, 8, &ops, ops[7]);
    let mut input = bytes.clone();
    input.extend_from_slice(&[0xee; 5]);
    let (set, consumed) = OperatorSet::decode(&input)?;
    assert_eq!(consumed, 296);
    assert_eq!(set.encode(), bytes);
    assert_eq!(set.operator_threshold(), 5);
    assert_eq!(set.operators(), identifiers(&ops).as_slice());
    assert_eq!(set.leaf_operator(), Identifier::from_bytes(ops[7]));
    Ok(())
}

#[test]
fn decode_rejects_zero_operators() {
    let leaf = [0x11; 32];
    let mut bytes = wire(1, 0, &[], leaf);
    bytes.extend_from_slice(&[0x22; 64]);
    assert_eq!(
        OperatorSet::decode(&bytes),
        Err(GenesisError::OperatorCount(0))
    );
}

/// PQ-015: an operator set of 9 is refused at genesis, as the genesis
/// record's reader decodes it (`05-contexts.md` §5.16.6, "`n` is 1 to
/// `MAX_OPERATORS` (8)").
///
/// Mutant (run, then restored): `MAX_OPERATORS` back at 16.
#[test]
fn decode_rejects_nine_operators() {
    let ops = ascending(9);
    let bytes = wire(1, 9, &ops, ops[0]);
    assert_eq!(
        OperatorSet::decode(&bytes),
        Err(GenesisError::OperatorCount(9))
    );
}

/// `n` whose low byte lies in 1 to 8 (0x102 and 0x10001) over bytes that
/// hold two operators and a leaf: the reader refuses the whole `n`.
#[test]
fn decode_rejects_counts_whose_low_byte_is_in_range() {
    let ops = ascending(2);
    for n in [0x0000_0102, 0x0001_0001] {
        assert_eq!(
            OperatorSet::decode(&wire(1, n, &ops, ops[0])),
            Err(GenesisError::OperatorCount(u64::from(n))),
            "n = {n:#x}"
        );
    }
}

/// `n` = 2^32 − 1 over 8 bytes: the reader refuses `n` before it looks
/// for the operators, which would report [`GenesisError::Truncated`].
#[test]
fn decode_rejects_max_count_before_reading_operators() {
    let bytes = wire(1, u32::MAX, &[], [0; 32]);
    assert_eq!(
        OperatorSet::decode(&bytes[..8]),
        Err(GenesisError::OperatorCount(u64::from(u32::MAX)))
    );
}

/// One 104-byte, 2-operator encoding cut inside each of its length reads:
/// the prefix (0 and 7 bytes, `needed` 8), the operator list (8, 40 and 71
/// bytes, `needed` 104) and the leaf operator (103 bytes, `needed` 104).
#[test]
fn decode_reports_truncation_at_each_cut() {
    let ops = ascending(2);
    let bytes = wire(1, 2, &ops, ops[0]);
    for (cut, needed) in [(0, 8), (7, 8), (8, 104), (40, 104), (71, 104), (103, 104)] {
        assert_eq!(
            OperatorSet::decode(&bytes[..cut]),
            Err(GenesisError::Truncated { needed, len: cut }),
            "cut at {cut} bytes"
        );
    }
}

#[test]
fn decode_exact_accepts_the_canonical_bytes() -> TestResult {
    let bytes = hex::decode(VECTOR_101_OPERATOR_SET)?;
    assert_eq!(OperatorSet::decode_exact(&bytes)?, vector_101_set()?);
    Ok(())
}

#[test]
fn decode_exact_rejects_one_trailing_byte() -> TestResult {
    let mut bytes = hex::decode(VECTOR_101_OPERATOR_SET)?;
    bytes.push(0);
    assert_eq!(
        OperatorSet::decode_exact(&bytes),
        Err(GenesisError::TrailingBytes {
            len: 105,
            consumed: 104
        })
    );
    Ok(())
}

#[test]
fn decode_exact_reports_truncation() -> TestResult {
    let bytes = hex::decode(VECTOR_101_OPERATOR_SET)?;
    assert_eq!(
        OperatorSet::decode_exact(&bytes[..103]),
        Err(GenesisError::Truncated {
            needed: 104,
            len: 103
        })
    );
    Ok(())
}

/// 8 identifiers in ascending byte order that share bytes 0 to 30 and
/// differ only at byte 31, which holds the position plus one.
fn ascending_at_last_byte() -> Vec<[u8; 32]> {
    (1..=8)
        .map(|last| {
            let mut id = [0x11; 32];
            id[31] = last;
            id
        })
        .collect()
}

/// Runs each row's 8 listed operators through `decode` and `new`, with
/// threshold 1 and the operator at position 2 as leaf, and asserts that
/// both refuse it with the row's variant and `index`.
fn assert_rows_refused(rows: [(Vec<[u8; 32]>, GenesisError); 2]) {
    for (listed, expected) in rows {
        let leaf = listed[2];
        let decoded = OperatorSet::decode(&wire(1, 8, &listed, leaf)).map(|(set, _)| set);
        assert_eq!(decoded, Err(expected), "decode, {expected:?}");
        let built = OperatorSet::new(1, &identifiers(&listed), Identifier::from_bytes(leaf));
        assert_eq!(built, Err(expected), "new, {expected:?}");
    }
}

/// A descending pair at index 1 and at index 7 of an 8-operator set whose
/// identifiers differ only at byte 31.
#[test]
fn decode_and_new_reject_unsorted_operators_at_each_position() {
    let swapped = |at: usize| {
        let mut listed = ascending_at_last_byte();
        listed.swap(at - 1, at);
        listed
    };
    assert_rows_refused([
        (swapped(1), GenesisError::OperatorsOutOfOrder { index: 1 }),
        (swapped(7), GenesisError::OperatorsOutOfOrder { index: 7 }),
    ]);
}

/// A repeated pair at index 1 and at index 7 of an 8-operator set whose
/// identifiers differ only at byte 31.
#[test]
fn decode_and_new_reject_repeated_operators_at_each_position() {
    let repeated = |at: usize| {
        let mut listed = ascending_at_last_byte();
        listed[at] = listed[at - 1];
        listed
    };
    assert_rows_refused([
        (repeated(1), GenesisError::RepeatedOperator { index: 1 }),
        (repeated(7), GenesisError::RepeatedOperator { index: 7 }),
    ]);
}

#[test]
fn decode_rejects_threshold_zero() {
    let ops = ascending(2);
    let bytes = wire(0, 2, &ops, ops[0]);
    assert_eq!(
        OperatorSet::decode(&bytes),
        Err(GenesisError::Threshold {
            threshold: 0,
            count: 2
        })
    );
}

#[test]
fn decode_rejects_threshold_above_count() {
    let ops = ascending(2);
    let bytes = wire(3, 2, &ops, ops[0]);
    assert_eq!(
        OperatorSet::decode(&bytes),
        Err(GenesisError::Threshold {
            threshold: 3,
            count: 2
        })
    );
}

#[test]
fn decode_rejects_leaf_operator_outside_the_operators() {
    let ops = ascending(2);
    let bytes = wire(2, 2, &ops, [0x99; 32]);
    assert_eq!(
        OperatorSet::decode(&bytes),
        Err(GenesisError::LeafOperatorNotListed)
    );
}

/// A leaf of 32 zero bytes, the value the unused slots of a 2-operator set
/// hold, is still no listed operator.
#[test]
fn decode_and_new_reject_a_zero_leaf_outside_the_operators() {
    let ops = ascending(2);
    assert_eq!(
        OperatorSet::decode(&wire(2, 2, &ops, [0; 32])),
        Err(GenesisError::LeafOperatorNotListed)
    );
    assert_eq!(
        OperatorSet::new(2, &identifiers(&ops), Identifier::ZERO),
        Err(GenesisError::LeafOperatorNotListed)
    );
}

#[test]
fn new_rejects_zero_operators() {
    assert_eq!(
        OperatorSet::new(1, &[], Identifier::from_bytes([0x11; 32])),
        Err(GenesisError::OperatorCount(0))
    );
}

/// PQ-015: an operator set of 9 is refused where an operator change
/// builds one, through `OperatorSet::new`, the one constructor of a set.
#[test]
fn new_rejects_nine_operators() {
    let ops = identifiers(&ascending(9));
    assert_eq!(
        OperatorSet::new(1, &ops, ops[0]),
        Err(GenesisError::OperatorCount(9))
    );
}

#[test]
fn new_rejects_258_operators() {
    let ops = vec![Identifier::from_bytes([0x11; 32]); 258];
    assert_eq!(
        OperatorSet::new(1, &ops, ops[0]),
        Err(GenesisError::OperatorCount(258))
    );
}

#[test]
fn new_accepts_eight_operators_and_equals_the_decoded_set() -> TestResult {
    let ops = ascending(8);
    let built = OperatorSet::new(5, &identifiers(&ops), Identifier::from_bytes(ops[7]))?;
    let (decoded, _) = OperatorSet::decode(&wire(5, 8, &ops, ops[7]))?;
    assert_eq!(built, decoded);
    Ok(())
}

/// A threshold, the listed operators, a leaf operator and the refusal they
/// draw.
type RuleCase = (u32, Vec<[u8; 32]>, [u8; 32], GenesisError);

/// [`OperatorSet::new`] refuses each set the `decode_*` rule tests above
/// refuse after reading the operators, with the same variant.
#[test]
fn new_rejects_each_operator_set_rule() {
    let ops = ascending(3);
    let mut unsorted = ops.clone();
    unsorted.swap(1, 2);
    let mut repeated = ops.clone();
    repeated[2] = repeated[1];
    let cases: [RuleCase; 5] = [
        (
            1,
            unsorted,
            ops[0],
            GenesisError::OperatorsOutOfOrder { index: 2 },
        ),
        (
            1,
            repeated,
            ops[0],
            GenesisError::RepeatedOperator { index: 2 },
        ),
        (
            0,
            ops.clone(),
            ops[0],
            GenesisError::Threshold {
                threshold: 0,
                count: 3,
            },
        ),
        (
            4,
            ops.clone(),
            ops[0],
            GenesisError::Threshold {
                threshold: 4,
                count: 3,
            },
        ),
        (
            2,
            ops.clone(),
            [0x99; 32],
            GenesisError::LeafOperatorNotListed,
        ),
    ];
    for (threshold, listed, leaf, expected) in cases {
        let built = OperatorSet::new(
            threshold,
            &identifiers(&listed),
            Identifier::from_bytes(leaf),
        );
        assert_eq!(built, Err(expected));
    }
}

/// G1: Vector 101's `operator_set` and `rest_digest` commit to its
/// `genesis_hash`.
///
/// Mutant (run, then restored): `check_commitment` compares
/// `set_digest(operator_set)` with `genesis_hash` in place of the recompute.
#[test]
fn check_commitment_accepts_vector_101() -> TestResult {
    check_commitment(
        &vector_101_set()?,
        &hex32(VECTOR_101_REST_DIGEST)?,
        &hex32(VECTOR_101_GENESIS_HASH)?,
    )?;
    Ok(())
}

/// G2 to G4: one byte of `rest_digest` flipped, another valid operator set
/// (threshold 1 in place of 2), and one byte of `genesis_hash` flipped each
/// recompute another hash.
///
/// Mutant (run, then restored): `check_commitment` returns `Ok(())` without
/// comparing.
#[test]
fn check_commitment_refuses_a_changed_input() -> TestResult {
    let set = vector_101_set()?;
    let rest = hex32(VECTOR_101_REST_DIGEST)?;
    let hash = hex32(VECTOR_101_GENESIS_HASH)?;
    let mut flipped_rest = rest;
    flipped_rest[7] ^= 0x01;
    assert_eq!(
        check_commitment(&set, &flipped_rest, &hash),
        Err(CommitmentMismatch)
    );
    let admin = fixture("genesis operator admin");
    let member = fixture("genesis operator member");
    let threshold_one = OperatorSet::new(1, &[member, admin], admin)?;
    assert_eq!(
        check_commitment(&threshold_one, &rest, &hash),
        Err(CommitmentMismatch)
    );
    let mut flipped_hash = hash;
    flipped_hash[31] ^= 0x80;
    assert_eq!(
        check_commitment(&set, &rest, &flipped_hash),
        Err(CommitmentMismatch)
    );
    Ok(())
}

/// `operator_set_hash` = SHA-256(`"SCP-CONTEXT-OPERATOR-SET-V2:"` ‖
/// operator set ‖ `BE32(m)` ‖ m × `assignment_digest`), spelled out over
/// Vector 101's operator set and two fixture digests (§5.16.4).
///
/// Mutants (run, then restored): the V1 separator in place of the V2 one,
/// and the preimage without `BE32(m)`.
#[test]
fn operator_set_hash_preimage_is_tag_set_count_digests() -> TestResult {
    let set = vector_101_set()?;
    let digests = [
        crate::context::test_fixtures::fixture("member assignment digest"),
        crate::context::test_fixtures::fixture("admin assignment digest"),
    ];
    let mut preimage = b"SCP-CONTEXT-OPERATOR-SET-V2:".to_vec();
    preimage.extend_from_slice(&set.encode());
    preimage.extend_from_slice(&2u32.to_be_bytes());
    for digest in &digests {
        preimage.extend_from_slice(digest);
    }
    let expected: [u8; 32] = Sha256::digest(&preimage).into();
    assert_eq!(operator_set_hash_over(&set, &digests), expected);
    Ok(())
}

/// Two operators' assignments in force at one position of one context:
/// the set over the two, and each operator's assignment anchored on its
/// log.
fn assignments_in_force(
    genesis_hash: [u8; 32],
    position: u64,
) -> Result<(OperatorSet, Vec<AssignmentInForce>), Box<dyn std::error::Error>> {
    let ops = crate::context::test_fixtures::two_operators(0x10, 0x20)?;
    let set = OperatorSet::new(
        2,
        &[ops[0].operator(), ops[1].operator()],
        ops[0].operator(),
    )?;
    let held = crate::context::submission::HeldGenesis::for_testing(genesis_hash);
    let in_force = ops
        .iter()
        .map(
            |op| -> Result<AssignmentInForce, Box<dyn std::error::Error>> {
                let anchored = op.assignment(&genesis_hash, 1)?.verify_anchored(
                    &held,
                    &op.state()?,
                    SystemTime::now(),
                )?;
                Ok(AssignmentInForce::for_testing(anchored, position))
            },
        )
        .collect::<Result<_, _>>()?;
    Ok((set, in_force))
}

/// `operator_set_hash` over assignments in force hashes their digests in
/// operator order, and refuses one assignment too few, the operators'
/// assignments swapped, assignments of two contexts, and assignments at two
/// positions, each with its own variant.
#[test]
fn operator_set_hash_refuses_mismatched_assignments() -> TestResult {
    let genesis_hash = [0x61; 32];
    let (set, in_force) = assignments_in_force(genesis_hash, 9)?;
    let digests: Vec<[u8; 32]> = in_force
        .iter()
        .map(|a| a.assignment().assignment_digest(&genesis_hash))
        .collect();
    assert_eq!(
        operator_set_hash(&set, &in_force)?,
        operator_set_hash_over(&set, &digests)
    );

    assert_eq!(
        operator_set_hash(&set, &in_force[..1]),
        Err(GenesisRecordError::AssignmentCount {
            expected: 2,
            got: 1
        })
    );
    assert_eq!(
        operator_set_hash(&set, &[in_force[1].clone(), in_force[0].clone()]),
        Err(GenesisRecordError::AssignmentOperator { index: 0 })
    );
    let (_, other_context) = assignments_in_force([0x62; 32], 9)?;
    assert_eq!(
        operator_set_hash(&set, &[in_force[0].clone(), other_context[1].clone()]),
        Err(GenesisRecordError::AssignmentContext { index: 1 })
    );
    let (_, other_position) = assignments_in_force(genesis_hash, 10)?;
    assert_eq!(
        operator_set_hash(&set, &[in_force[0].clone(), other_position[1].clone()]),
        Err(GenesisRecordError::AssignmentPosition { index: 1 })
    );
    Ok(())
}

/// `09-security-model.md` §9.6.3 step 1: Vector 101's set and remainder
/// digest commit to Vector 101's `genesis_hash`, so `CommittedGenesis`
/// holds it.
#[test]
fn committed_genesis_vector_101() -> TestResult {
    let committed = CommittedGenesis::verify(
        &vector_101_set()?,
        &hex32(VECTOR_101_REST_DIGEST)?,
        &hex32(VECTOR_101_GENESIS_HASH)?,
    )?;
    assert_eq!(committed.genesis_hash(), &hex32(VECTOR_101_GENESIS_HASH)?);
    Ok(())
}

/// Step 1 against the pointer: a hash other than the one the set and
/// remainder digest recompute builds no `CommittedGenesis`.
#[test]
fn committed_genesis_refuses_other_hash() -> TestResult {
    let mut other = hex32(VECTOR_101_GENESIS_HASH)?;
    other[31] ^= 0x01;
    assert_eq!(
        CommittedGenesis::verify(&vector_101_set()?, &hex32(VECTOR_101_REST_DIGEST)?, &other),
        Err(CommitmentMismatch)
    );
    Ok(())
}

/// Vector 112's `group_id`: Vector 101's `genesis_hash` and Vector 111's
/// `context_metadata_key`.
#[test]
fn mls_group_id_matches_vector_112() -> TestResult {
    let key = ContextMetadataKey::from_bytes(hex32(
        "6163057314473af272271adf55d9ab3f7bc984bf470528282e7c1d200ea8eacf",
    )?);
    assert_eq!(
        hex::encode(mls_group_id(&hex32(VECTOR_101_GENESIS_HASH)?, &key)),
        "de694bac97e7eaf5d4959e477a17149cda6b5e78e3197171a53a163d45d7bbd1"
    );
    Ok(())
}

/// One operator changed: the set commits to another hash.
#[test]
fn committed_genesis_refuses_changed_set() -> TestResult {
    let admin = fixture("genesis operator admin");
    let mut operators = vec![admin, fixture("operator claimant")];
    operators.sort();
    let changed = OperatorSet::new(2, &operators, admin)?;
    assert_eq!(
        CommittedGenesis::verify(
            &changed,
            &hex32(VECTOR_101_REST_DIGEST)?,
            &hex32(VECTOR_101_GENESIS_HASH)?
        ),
        Err(CommitmentMismatch)
    );
    Ok(())
}

/// Two metadata keys over one `genesis_hash` give two group IDs, and so do
/// two `genesis_hash` values under one key.
#[test]
fn group_id_differs_by_metadata_key() -> TestResult {
    let hash = hex32(VECTOR_101_GENESIS_HASH)?;
    let key = ContextMetadataKey::from_bytes([0x11; 32]);
    let other_key = ContextMetadataKey::from_bytes([0x12; 32]);
    assert_ne!(mls_group_id(&hash, &key), mls_group_id(&hash, &other_key));
    assert_ne!(mls_group_id(&hash, &key), mls_group_id(&[0x61; 32], &key));
    Ok(())
}

/// `rest_digest` changed: the commitment is another hash.
#[test]
fn committed_genesis_refuses_changed_rest() -> TestResult {
    let mut rest = hex32(VECTOR_101_REST_DIGEST)?;
    rest[0] ^= 0x80;
    assert_eq!(
        CommittedGenesis::verify(&vector_101_set()?, &rest, &hex32(VECTOR_101_GENESIS_HASH)?),
        Err(CommitmentMismatch)
    );
    Ok(())
}
