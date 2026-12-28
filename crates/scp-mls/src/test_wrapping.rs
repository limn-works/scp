//! Deterministic MLKEM1024-P384 wrapping keys for this crate's tests
//! (`09-security-model.md` §9.5 "HPKE"): a leaf's `scp_wrapping_key`
//! (`0xFF01`) value is a 1,665-byte public key of that suite.
//!
//! Each key comes from a 32-byte seed that SHA-256 derives from a label, so
//! a label names one key in every test and no seed is the all-zero seed.

use scp_crypto::mlkem1024p384::{MlKem1024P384PrivateKey, MlKem1024P384PublicKey};
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

/// The private key whose seed is `SHA-256("scp-mls-test-wrapping-key:" ‖ label)`.
///
/// `from_seed` refuses only the all-zero seed (`scp_crypto::seed`); a seed
/// it refuses is hashed again, so the function names a key for every label
/// without a panic path.
pub fn wrapping_private_key_for(label: &[u8]) -> MlKem1024P384PrivateKey {
    let mut hasher = Sha256::new();
    hasher.update(b"scp-mls-test-wrapping-key:");
    hasher.update(label);
    let mut seed = Zeroizing::new(<[u8; 32]>::from(hasher.finalize()));
    loop {
        if let Ok(key) = MlKem1024P384PrivateKey::from_seed(&seed) {
            return key;
        }
        seed = Zeroizing::new(<[u8; 32]>::from(Sha256::digest(seed.as_slice())));
    }
}

/// The public wrapping key a label names, as a validated key.
pub fn wrapping_key_for(label: &str) -> MlKem1024P384PublicKey {
    wrapping_private_key_for(label.as_bytes()).public_key()
}

/// The public wrapping key one byte names, for tests that need several
/// distinct keys.
pub fn wrapping_key(byte: u8) -> MlKem1024P384PublicKey {
    wrapping_private_key_for(&[byte]).public_key()
}

/// A wrapping key no other call returns: its label is 32 random bytes.
pub fn fresh_wrapping_key() -> MlKem1024P384PublicKey {
    wrapping_private_key_for(&rand::random::<[u8; 32]>()).public_key()
}
