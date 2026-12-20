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
