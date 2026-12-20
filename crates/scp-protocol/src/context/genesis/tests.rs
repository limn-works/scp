//! Tests of the genesis operator set and its public commitment
//! (`05-contexts.md` §5.16.6).
//!
//! Byte strings here are written field by field from the §5.16.6 grammar or
//! copied from `25-test-vectors.md` §25.37, not produced by the encoder under
//! test. Identifiers are the §25.37 fixture identifiers: SHA-256 of
//! `"SCP test vector identifier "` and a label.

use scp_did::Identifier;
use sha2::{Digest, Sha256};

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
    "d9d94d59516fbabfb6bda952c4144a990d99d1068bbde9a5e6f036696eb61d0e";
const VECTOR_101_GENESIS_HASH: &str =
    "36fdc5571e7567818d59a3dec5de6ba1465f22322c24af575034b61fd04be9cd";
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
        set_digest(&vector_101_set()?),
        hex32(VECTOR_101_SET_DIGEST)?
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
    assert_eq!(set_digest(&set), hex32(VECTOR_108_SET_DIGEST)?);
    Ok(())
}

#[test]
fn genesis_hash_from_commitment_matches_vector_101() -> TestResult {
    let hash = genesis_hash_from_commitment(&vector_101_set()?, &hex32(VECTOR_101_REST_DIGEST)?);
    assert_eq!(hash, hex32(VECTOR_101_GENESIS_HASH)?);
    Ok(())
}

#[test]
fn genesis_hash_matches_vector_101_from_its_digests() -> TestResult {
    let hash = genesis_hash(
        &hex32(VECTOR_101_SET_DIGEST)?,
        &hex32(VECTOR_101_REST_DIGEST)?,
    );
    assert_eq!(hash, hex32(VECTOR_101_GENESIS_HASH)?);
    Ok(())
}

/// The 87-byte preimage: the 23-byte separator, `set_digest` and
/// `rest_digest`, assembled here byte by byte.
#[test]
fn genesis_hash_hashes_the_87_byte_preimage() {
    let set = [0xa5; 32];
    let rest = [0x3c; 32];
    let mut preimage = GENESIS_TAG.to_vec();
    preimage.extend_from_slice(&set);
    preimage.extend_from_slice(&rest);
    assert_eq!(preimage.len(), 87);
    let expected: [u8; 32] = Sha256::digest(&preimage).into();
    assert_eq!(genesis_hash(&set, &rest), expected);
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

#[test]
fn decode_round_trips_sixteen_operators_and_reports_its_length() -> TestResult {
    let ops = ascending(16);
    let bytes = wire(9, 16, &ops, ops[15]);
    let mut input = bytes.clone();
    input.extend_from_slice(&[0xee; 5]);
    let (set, consumed) = OperatorSet::decode(&input)?;
    assert_eq!(consumed, 552);
    assert_eq!(set.encode(), bytes);
    assert_eq!(set.operator_threshold(), 9);
    assert_eq!(set.operators(), identifiers(&ops).as_slice());
    assert_eq!(set.leaf_operator(), Identifier::from_bytes(ops[15]));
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

#[test]
fn decode_rejects_seventeen_operators() {
    let ops = ascending(17);
    let bytes = wire(1, 17, &ops, ops[0]);
    assert_eq!(
        OperatorSet::decode(&bytes),
        Err(GenesisError::OperatorCount(17))
    );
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

#[test]
fn decode_rejects_bytes_that_end_inside_the_leaf_operator() {
    let ops = ascending(2);
    let bytes = wire(1, 2, &ops, ops[0]);
    assert_eq!(
        OperatorSet::decode(&bytes[..103]),
        Err(GenesisError::Truncated {
            needed: 104,
            len: 103
        })
    );
}

#[test]
fn decode_rejects_unsorted_operators() {
    let mut ops = ascending(3);
    ops.swap(1, 2);
    let bytes = wire(1, 3, &ops, ops[0]);
    assert_eq!(
        OperatorSet::decode(&bytes),
        Err(GenesisError::OperatorsOutOfOrder { index: 2 })
    );
}

#[test]
fn decode_rejects_repeated_operators() {
    let mut ops = ascending(3);
    ops[2] = ops[1];
    let bytes = wire(1, 3, &ops, ops[0]);
    assert_eq!(
        OperatorSet::decode(&bytes),
        Err(GenesisError::RepeatedOperator { index: 2 })
    );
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

#[test]
fn new_rejects_zero_operators() {
    assert_eq!(
        OperatorSet::new(1, &[], Identifier::from_bytes([0x11; 32])),
        Err(GenesisError::OperatorCount(0))
    );
}

#[test]
fn new_rejects_seventeen_operators() {
    let ops = identifiers(&ascending(17));
    assert_eq!(
        OperatorSet::new(1, &ops, ops[0]),
        Err(GenesisError::OperatorCount(17))
    );
}

/// A threshold, the listed operators, a leaf operator and the refusal they
/// draw.
type RuleCase = (u32, Vec<[u8; 32]>, [u8; 32], GenesisError);

/// [`OperatorSet::new`] refuses each set the `decode_rejects_*` tests above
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
