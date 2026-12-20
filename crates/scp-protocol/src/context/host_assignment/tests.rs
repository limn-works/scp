//! Host assignment tests (`05-contexts.md` §5.16.5 "Host assignment").

use super::*;
use crate::context::test_fixtures::vector_101_genesis_hash;
use crate::test_kel::TestResult;

/// Spec 25 Vector 111's member assignment, 202 bytes.
const V111_MEMBER: &str = concat!(
    "142516f4db11b332ec8b26c5c241726e66993f9e473589bcd0bfff073143cd40000000000000000003ccb236e0f043a6490ac0c8463ee3cd2cb150fbca607531",
    "64151f72f2b449b5c9026a67d189fe170b3b647b4102d77cddcafeacd1a3f56b8a24f6a3297c8966e55b7baa60666438799244bdc285f830059f419b35a0918e",
    "b77771e493217b2fbc08e4030b7046169ab4cd6a835630281eeeac7842bededfe53b5bd21becdccb4096583038f4a880f7569c996e89fe108612052604c30e40",
    "575d6fbec4f2731956f8",
);
/// Spec 25 Vector 111's member `assignment_digest`.
const V111_MEMBER_DIGEST: &str = "693b38942d27ea1749abe05f3413383024a8a860f41ccd05ed7f7b13517e72fb";
/// Spec 25 Vector 111's admin assignment, 202 bytes.
const V111_ADMIN: &str = concat!(
    "441ce1330047569fe7460b348820a07bdd40aadd97f543c5a99b00e9f65d2391000000000000000003c68778428c14523e6b1ee0a0e46dfb3097cbcb385e485c",
    "e12908de822877d25e03fdeba79445f14f211706b10c1fd7e7124f7fd8cfbd21860a20183f2238f9d5d69ab5bf02a10a4454e75b4ae46e36190d456fb0e4bd3b",
    "b550d50418c4012d6db148e4748316caee7e63b038e9afec7feb6091b1c045560b6e0014365a6e24b6c1135f8ddab79801500edf361a7db54b59ff4f667e46f4",
    "dec61f62e52a0b6a55c9",
);
/// Spec 25 Vector 111's admin `assignment_digest`.
const V111_ADMIN_DIGEST: &str = "5dfebc2266bb42f317ca84a8f6824231b1853090ffa1e55c9016e8d9280a8131";

/// Decodes a printed assignment, checks it re-encodes to its bytes, and
/// checks its digest in Vector 101's context.
fn matches_vector(assignment_hex: &str, digest_hex: &str) -> TestResult {
    let bytes = hex::decode(assignment_hex)?;
    assert_eq!(bytes.len(), HOST_ASSIGNMENT_LEN);
    let assignment = HostAssignment::decode(&bytes)?;
    assert_eq!(assignment.assign_seq, 0);
    assert_eq!(assignment.encode().as_slice(), bytes.as_slice());
    assert_eq!(
        hex::encode(assignment.assignment_digest(&vector_101_genesis_hash()?)),
        digest_hex
    );
    Ok(())
}

/// Spec 25 Vector 111, the member operator's assignment.
///
/// Mutants (each run, then restored): `host_wrap_key` and `host_key`
/// swapped in the digest; `assign_seq` little-endian in the digest.
#[test]
fn assignment_matches_vector_111_member() -> TestResult {
    matches_vector(V111_MEMBER, V111_MEMBER_DIGEST)
}

/// Spec 25 Vector 111, the admin operator's assignment.
#[test]
fn assignment_matches_vector_111_admin() -> TestResult {
    matches_vector(V111_ADMIN, V111_ADMIN_DIGEST)
}

/// Every length but 202 is refused, and each key field that is no P-256
/// point is named.
#[test]
fn assignment_decode_rejects_each_length_and_non_point() -> TestResult {
    let bytes = hex::decode(V111_MEMBER)?;
    for len in [0, 1, HOST_ASSIGNMENT_LEN - 1] {
        assert_eq!(
            HostAssignment::decode(&bytes[..len]),
            Err(HostAssignmentError::Length(len))
        );
    }
    let mut long = bytes.clone();
    long.push(0);
    assert_eq!(
        HostAssignment::decode(&long),
        Err(HostAssignmentError::Length(HOST_ASSIGNMENT_LEN + 1))
    );
    for (offset, field) in [
        (40, AssignmentKeyField::HostKey),
        (73, AssignmentKeyField::HostWrapKey),
    ] {
        let mut no_point = bytes.clone();
        no_point[offset] = 0x05;
        assert_eq!(
            HostAssignment::decode(&no_point),
            Err(HostAssignmentError::NotAPoint(field))
        );
    }
    Ok(())
}

/// `assignment_digest` writes `assign_seq` big-endian between `operator`
/// and `host_key`: the preimage here is spelled out byte by byte.
///
/// Mutant (run, then restored): `assign_seq` little-endian in the digest,
/// which Vector 111's `assign_seq` of 0 cannot show.
#[test]
fn assignment_digest_writes_assign_seq_big_endian() -> TestResult {
    let mut assignment = HostAssignment::decode(&hex::decode(V111_MEMBER)?)?;
    assignment.assign_seq = 0x0102_0304_0506_0708;
    let genesis_hash = vector_101_genesis_hash()?;
    let mut preimage = b"SCP-CONTEXT-HOST-ASSIGN-V1:".to_vec();
    preimage.extend_from_slice(&genesis_hash);
    preimage.extend_from_slice(assignment.operator.as_bytes());
    preimage.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
    preimage.extend_from_slice(&assignment.host_key);
    preimage.extend_from_slice(&assignment.host_wrap_key);
    preimage.extend_from_slice(&assignment.key_state_head);
    let expected: [u8; 32] = Sha256::digest(&preimage).into();
    assert_eq!(assignment.assignment_digest(&genesis_hash), expected);
    let encoded = assignment.encode();
    assert_eq!(&encoded[32..40], &[1, 2, 3, 4, 5, 6, 7, 8]);
    Ok(())
}
