//! Spec 25's fixtures for the running-context codec tests, held once so a
//! change to a vector's input changes every test that reads it.

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::join_key::JoinKey;
use crate::test_kel::TestResult;

/// Spec 25 §25.2's fixture `label`: `SHA-256("SCP test vector " ‖ label)`.
pub(crate) fn fixture(label: &str) -> [u8; 32] {
    Sha256::digest(format!("SCP test vector {label}").as_bytes()).into()
}

/// Spec 25 §25.37's fixture "join key", as a join-time key.
pub(crate) fn fixture_key() -> JoinKey {
    JoinKey::from_secret(Zeroizing::new(fixture("join key")))
}

/// Spec 25 Vector 101's `genesis_hash`.
pub(crate) const VECTOR_101_GENESIS_HASH: &str =
    "4bbfd140a3f83afb6f90f34df857da064d0ea7dce997a584a5de5a3795fb31ca";

/// [`VECTOR_101_GENESIS_HASH`] as bytes.
pub(crate) fn vector_101_genesis_hash() -> TestResult<[u8; 32]> {
    Ok(hex::decode(VECTOR_101_GENESIS_HASH)?
        .try_into()
        .map_err(|_| "genesis hash is not 32 bytes")?)
}

/// The P-256 group order n, big-endian.
const ORDER: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
];

/// `signature` with `s` replaced by `n − s`, the high-S twin that verifies
/// under a lenient check.
pub(crate) fn high_s(signature: &[u8; 64]) -> [u8; 64] {
    let mut out = *signature;
    let mut borrow = 0u16;
    for (at, order) in ORDER.iter().enumerate().rev() {
        let s = u16::from(signature[32 + at]);
        let diff = (u16::from(*order) + 0x100) - s - borrow;
        out[32 + at] = (diff & 0xff) as u8;
        borrow = u16::from(diff < 0x100);
    }
    out
}

/// Spec 25 Vector 111's member assignment, 202 bytes.
pub(crate) const VECTOR_111_MEMBER_ASSIGNMENT: &str = concat!(
    "142516f4db11b332ec8b26c5c241726e66993f9e473589bcd0bfff073143cd40000000000000000003ccb236e0f043a6490ac0c8463ee3cd2cb150fbca607531",
    "64151f72f2b449b5c9026a67d189fe170b3b647b4102d77cddcafeacd1a3f56b8a24f6a3297c8966e55b7baa60666438799244bdc285f830059f419b35a0918e",
    "b77771e493217b2fbc08ee564660aa699ca1ab44c12d86bc5feefbfe269fe25e7594aac6fb7038fdb5a660bf29778b9fc551da4083825cbd10f2dbf6d101ca9c",
    "c352e36e5e3609939890",
);
/// Spec 25 Vector 111's member `assignment_digest`.
pub(crate) const VECTOR_111_MEMBER_DIGEST: &str =
    "ea5d9cdda900a67197512c5b3c0dba5df4f240d99d35dae80a8d04d04519f19d";
/// Spec 25 Vector 111's admin assignment, 202 bytes.
pub(crate) const VECTOR_111_ADMIN_ASSIGNMENT: &str = concat!(
    "441ce1330047569fe7460b348820a07bdd40aadd97f543c5a99b00e9f65d2391000000000000000003c68778428c14523e6b1ee0a0e46dfb3097cbcb385e485c",
    "e12908de822877d25e03fdeba79445f14f211706b10c1fd7e7124f7fd8cfbd21860a20183f2238f9d5d69ab5bf02a10a4454e75b4ae46e36190d456fb0e4bd3b",
    "b550d50418c4012d6db1d214a9c1a2ed46cf1934f1420ba5904b328df23e90fb7c44a4005e374669375725784a846cadd7b18d2f53713702a17af7556dfcccca",
    "da094a535e62a1a7bd69",
);
/// Spec 25 Vector 111's admin `assignment_digest`.
pub(crate) const VECTOR_111_ADMIN_DIGEST: &str =
    "0defa00055714fb50ac010b7132cb9d3fff4921f87e75812c36787049b3aa116";

/// Spec 25 Vector 115's resubmission (kind 0x05), 420 bytes.
pub(crate) const VECTOR_115_RESUBMISSION: &str = concat!(
    "0105004bbfd140a3f83afb6f90f34df857da064d0ea7dce997a584a5de5a3795",
    "fb31ca441ce1330047569fe7460b348820a07bdd40aadd97f543c5a99b00e9f6",
    "5d23910000000000000000000000000000014d0102004bbfd140a3f83afb6f90",
    "f34df857da064d0ea7dce997a584a5de5a3795fb31ca142516f4db11b332ec8b",
    "26c5c241726e66993f9e473589bcd0bfff073143cd4000000001000000000000",
    "000000000000000000f6000100022062c9672a28a6af3bacd020de4c703a0afd",
    "078e3cfa2d3e9ee8cf46e1cfa2101e00000000000000010140635343502d5355",
    "424d49542d41442d56313a0200000000000000000263f17911181dfb60f9dc80",
    "475018164d8645729d67e26c3dac98251d4283f5350000000000000000e3b0c4",
    "4298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855208fc5",
    "dbcb5c0697551aea259361686cf8d73de06a699e848d3aa1cd662b77a1ae4040",
    "59a925b71b227d22142cfad486b68adbed5c2e628c345ef33f34c8b211ce2683",
    "59a925b71b227d22142cfad486b68adbed5c2e628c345ef33f34c8b211ce2683",
    "00000000",
);

/// Spec 25 Vector 115's inner submission hash, which a receipt for the
/// resubmission names.
pub(crate) const VECTOR_115_MESSAGE_SUBMISSION_HASH: &str =
    "6f3028e2cfdac911a18fe382007fafe916dc582e2d7fda98710a4ed8a9f37259";
