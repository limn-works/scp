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
    "fcea0b3e10bb210c7650b4f0817506bd158d891120500851deb05593f653a30d";

/// [`VECTOR_101_GENESIS_HASH`] as bytes.
pub(crate) fn vector_101_genesis_hash() -> TestResult<[u8; 32]> {
    Ok(hex::decode(VECTOR_101_GENESIS_HASH)?
        .try_into()
        .map_err(|_| "genesis hash is not 32 bytes")?)
}
