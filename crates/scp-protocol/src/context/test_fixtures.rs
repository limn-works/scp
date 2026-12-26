//! Spec 25's fixtures for the running-context codec tests, held once so a
//! change to a vector's input changes every test that reads it.

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::chain::{SignedRecord, SignerRule, sealed};
use super::host_assignment::HostAssignment;
use super::join_key::JoinKey;
use crate::test_kel::TestResult;

/// A record that carries its signers' assignments, as a node-list record
/// does (`09-security-model.md` §9.6.3), for the signer and verifier tests
/// that run before any such record type is built. `digest` stands in for
/// its `record_digest`.
pub(crate) struct CarryingRecord {
    pub(crate) genesis_hash: [u8; 32],
    pub(crate) assignments: Vec<HostAssignment>,
    pub(crate) digest: [u8; 32],
}

impl sealed::Sealed for CarryingRecord {}

impl SignedRecord for CarryingRecord {
    fn genesis_hash(&self) -> &[u8; 32] {
        &self.genesis_hash
    }

    fn signer_rule(&self) -> SignerRule<'_> {
        SignerRule::Carried(&self.assignments)
    }

    fn record_digest(&self) -> [u8; 32] {
        self.digest
    }
}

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
    "36fdc5571e7567818d59a3dec5de6ba1465f22322c24af575034b61fd04be9cd";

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
    "b77771e493217b2fbc08e4030b7046169ab4cd6a835630281eeeac7842bededfe53b5bd21becdccb4096583038f4a880f7569c996e89fe108612052604c30e40",
    "575d6fbec4f2731956f8",
);
/// Spec 25 Vector 111's member `assignment_digest`.
pub(crate) const VECTOR_111_MEMBER_DIGEST: &str =
    "693b38942d27ea1749abe05f3413383024a8a860f41ccd05ed7f7b13517e72fb";
/// Spec 25 Vector 111's admin assignment, 202 bytes.
pub(crate) const VECTOR_111_ADMIN_ASSIGNMENT: &str = concat!(
    "441ce1330047569fe7460b348820a07bdd40aadd97f543c5a99b00e9f65d2391000000000000000003c68778428c14523e6b1ee0a0e46dfb3097cbcb385e485c",
    "e12908de822877d25e03fdeba79445f14f211706b10c1fd7e7124f7fd8cfbd21860a20183f2238f9d5d69ab5bf02a10a4454e75b4ae46e36190d456fb0e4bd3b",
    "b550d50418c4012d6db148e4748316caee7e63b038e9afec7feb6091b1c045560b6e0014365a6e24b6c1135f8ddab79801500edf361a7db54b59ff4f667e46f4",
    "dec61f62e52a0b6a55c9",
);
/// Spec 25 Vector 111's admin `assignment_digest`.
pub(crate) const VECTOR_111_ADMIN_DIGEST: &str =
    "5dfebc2266bb42f317ca84a8f6824231b1853090ffa1e55c9016e8d9280a8131";

/// Spec 25 Vector 115's resubmission (kind 0x05), 420 bytes.
pub(crate) const VECTOR_115_RESUBMISSION: &str = concat!(
    "01050036fdc5571e7567818d59a3dec5de6ba1465f22322c24af575034b61fd0",
    "4be9cd441ce1330047569fe7460b348820a07bdd40aadd97f543c5a99b00e9f6",
    "5d23910000000000000000000000000000014d01020036fdc5571e7567818d59",
    "a3dec5de6ba1465f22322c24af575034b61fd04be9cd142516f4db11b332ec8b",
    "26c5c241726e66993f9e473589bcd0bfff073143cd4000000001000000000000",
    "000000000000000000f60001000220a66f23318d38b2cc12a20a25bea0845ca7",
    "620695c3eb6c6254dfb7f74a7be19900000000000000010140635343502d5355",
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
    "565be8a9b122195fc604556f9dfe6e047bc3c0d116d9f92d5bbf66778555e3b2";
