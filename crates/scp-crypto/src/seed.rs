//! The 32-byte seeds identity keys derive from (`09-security-model.md` §9.5
//! "Keys from seeds").
//!
//! The SDK generates each identity key from a 32-byte seed it draws from the
//! operating system's random source, and a custody stores the seed, derives
//! the key when it signs, and wipes both after the signature. `HKDF` below is
//! HKDF-SHA384 (RFC 5869) with an empty salt:
//!
//! ```text
//! composite key:
//!   mldsa_seed = HKDF(ikm = seed, info = "SCP-COMPOSITE-MLDSA87-SEED-V1", 32)
//!   p384_input = HKDF(ikm = seed, info = "SCP-COMPOSITE-P384-SCALAR-V1", 56)
//!   d          = (int(p384_input) mod (n − 1)) + 1
//! recovery key:
//!   SK.seed ‖ SK.prf ‖ PK.seed = HKDF(ikm = seed, info = "SCP-RECOVERY-SLHDSA192S-SEED-V1", 72)
//! ```
//!
//! A [`CompositeSeed`] derives only a composite key and a [`RecoverySeed`]
//! only a recovery key, so no seed derives keys of both algorithms. Neither
//! type holds the all-zero seed, whose keys anyone can derive: `from_bytes`
//! refuses it and `generate` never returns it. Each seed type wipes its bytes
//! in its own `Drop` and offers no other wipe, so no live seed holds wiped
//! bytes, and it implements neither `Debug`, `Clone`, `Zeroize` nor
//! `Serialize`:
//!
//! ```compile_fail,E0599
//! # fn f(mut seed: scp_crypto::seed::CompositeSeed) {
//! use zeroize::Zeroize;
//! seed.zeroize();
//! # }
//! ```
//!
//! ```compile_fail,E0277
//! # fn f(seed: &scp_crypto::seed::CompositeSeed) {
//! let _ = format!("{seed:?}");
//! # }
//! ```
//!
//! ```compile_fail,E0277
//! # fn f(seed: &scp_crypto::seed::RecoverySeed) {
//! let _ = format!("{seed:?}");
//! # }
//! ```
//!
//! ```compile_fail,E0277
//! # fn f(seed: &scp_crypto::seed::CompositeSeed) {
//! let _ = serde_json::to_vec(seed);
//! # }
//! ```
//!
//! ```compile_fail,E0277
//! # fn f(seed: &scp_crypto::seed::RecoverySeed) {
//! let _ = serde_json::to_vec(seed);
//! # }
//! ```
//!
//! The control: a value that implements both compiles in the same position.
//!
//! ```
//! # fn f(seed: &scp_crypto::seed::CompositeSeed) {
//! let _ = format!("{:?}", seed.signing_key().map(|key| key.public_key()));
//! let _ = serde_json::to_vec(&[0u8; 32]);
//! # }
//! ```

use rand_core::{OsRng, RngCore};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::composite::{CompositeError, CompositeSigningKey, MLDSA87_SEED_LEN, P384_SCALAR_LEN};
use crate::p384::{WIDE_SCALAR_INPUT_LEN, reduce_wide_scalar};
use crate::slh_dsa::{SEED_PART_LEN, SlhDsaSigningKey};

/// Length of an identity seed (§9.5 "Keys from seeds").
pub const SEED_LEN: usize = 32;

/// The HKDF `info` of a composite key's ML-DSA-87 seed `ξ` (§9.5).
pub const COMPOSITE_MLDSA87_SEED_INFO: &[u8] = b"SCP-COMPOSITE-MLDSA87-SEED-V1";

/// The HKDF `info` of a composite key's P-384 scalar input (§9.5).
pub const COMPOSITE_P384_SCALAR_INFO: &[u8] = b"SCP-COMPOSITE-P384-SCALAR-V1";

/// The HKDF `info` of a recovery key's `SK.seed ‖ SK.prf ‖ PK.seed` (§9.5).
pub const RECOVERY_SLHDSA192S_SEED_INFO: &[u8] = b"SCP-RECOVERY-SLHDSA192S-SEED-V1";

/// Errors from drawing or taking a seed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum SeedError {
    /// The operating system's random source failed.
    #[error("operating system random source failed")]
    Randomness,
    /// The seed is 32 zero bytes, the value a wiped or never-filled buffer
    /// holds, whose keys anyone can derive (§9.5 "Keys from seeds").
    #[error("seed is all zero")]
    AllZero,
}

/// The 32-byte seed of a composite signing key: a root member, an `#active`
/// key, a host key or a participation signing key (§9.5).
pub struct CompositeSeed(Box<[u8; SEED_LEN]>);

/// The 32-byte seed of a recovery key, an SLH-DSA-SHA2-192s pre-rotation key
/// (§9.5).
pub struct RecoverySeed(Box<[u8; SEED_LEN]>);

impl Drop for CompositeSeed {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl Drop for RecoverySeed {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

// The `Drop` impls above wipe the seed; the marker states that for callers.
impl ZeroizeOnDrop for CompositeSeed {}
impl ZeroizeOnDrop for RecoverySeed {}

impl CompositeSeed {
    /// Draws a seed from the operating system's random source.
    ///
    /// # Errors
    ///
    /// [`SeedError::Randomness`] when the random source fails.
    pub fn generate() -> Result<Self, SeedError> {
        draw().map(Self)
    }

    /// Takes a seed a custody stored. The caller keeps and wipes its own copy.
    ///
    /// # Errors
    ///
    /// [`SeedError::AllZero`] for the all-zero seed.
    pub fn from_bytes(bytes: &Zeroizing<[u8; SEED_LEN]>) -> Result<Self, SeedError> {
        take(bytes).map(Self)
    }

    /// The seed's bytes, for a custody that stores it.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; SEED_LEN] {
        &self.0
    }

    /// Derives the composite key (§9.5 "Keys from seeds"). Every seed derives
    /// a key, because `d` lies in `[1, n − 1]` for every input.
    ///
    /// # Errors
    ///
    /// [`CompositeError::P384`] is unreachable for a derived `d`; the type is
    /// [`CompositeSigningKey::from_parts`]'s.
    pub fn signing_key(&self) -> Result<CompositeSigningKey, CompositeError> {
        let mut mldsa_seed = Zeroizing::new([0u8; MLDSA87_SEED_LEN]);
        hkdf_sha384(&self.0, COMPOSITE_MLDSA87_SEED_INFO, mldsa_seed.as_mut());
        let mut p384_input = Zeroizing::new([0u8; WIDE_SCALAR_INPUT_LEN]);
        hkdf_sha384(&self.0, COMPOSITE_P384_SCALAR_INFO, p384_input.as_mut());
        let d: Zeroizing<[u8; P384_SCALAR_LEN]> = reduce_wide_scalar(&p384_input);
        CompositeSigningKey::from_parts(&mldsa_seed, &d)
    }
}

impl RecoverySeed {
    /// Draws a seed from the operating system's random source.
    ///
    /// # Errors
    ///
    /// [`SeedError::Randomness`] when the random source fails.
    pub fn generate() -> Result<Self, SeedError> {
        draw().map(Self)
    }

    /// Takes a seed a custody stored. The caller keeps and wipes its own copy.
    ///
    /// # Errors
    ///
    /// [`SeedError::AllZero`] for the all-zero seed.
    pub fn from_bytes(bytes: &Zeroizing<[u8; SEED_LEN]>) -> Result<Self, SeedError> {
        take(bytes).map(Self)
    }

    /// The seed's bytes, for a custody that stores it.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; SEED_LEN] {
        &self.0
    }

    /// Derives the recovery key (§9.5 "Keys from seeds"): `SK.seed`, `SK.prf`
    /// and `PK.seed` in that order, then FIPS 205 `slh_keygen_internal`.
    #[must_use]
    pub fn signing_key(&self) -> SlhDsaSigningKey {
        let mut okm = Zeroizing::new([0u8; 3 * SEED_PART_LEN]);
        hkdf_sha384(&self.0, RECOVERY_SLHDSA192S_SEED_INFO, okm.as_mut());
        let mut sk_seed = Zeroizing::new([0u8; SEED_PART_LEN]);
        let mut sk_prf = Zeroizing::new([0u8; SEED_PART_LEN]);
        let mut pk_seed = [0u8; SEED_PART_LEN];
        let (head, pk_part) = okm.split_at(2 * SEED_PART_LEN);
        let (sk_seed_part, sk_prf_part) = head.split_at(SEED_PART_LEN);
        sk_seed.copy_from_slice(sk_seed_part);
        sk_prf.copy_from_slice(sk_prf_part);
        pk_seed.copy_from_slice(pk_part);
        SlhDsaSigningKey::from_fips205_seeds(&sk_seed, &sk_prf, &pk_seed)
    }
}

/// 32 bytes from the operating system's random source, boxed so a move
/// copies a pointer. A draw of 32 zero bytes, probability 2^-256, is drawn
/// again rather than returned.
fn draw() -> Result<Box<[u8; SEED_LEN]>, SeedError> {
    let mut seed = Box::new([0u8; SEED_LEN]);
    loop {
        if OsRng.try_fill_bytes(seed.as_mut()).is_err() {
            seed.zeroize();
            return Err(SeedError::Randomness);
        }
        if !is_all_zero(&seed) {
            return Ok(seed);
        }
    }
}

/// Copies a stored seed into a box allocated zeroed, so the secret never
/// passes through a by-value temporary no `Drop` reaches.
fn take(bytes: &Zeroizing<[u8; SEED_LEN]>) -> Result<Box<[u8; SEED_LEN]>, SeedError> {
    if is_all_zero(bytes) {
        return Err(SeedError::AllZero);
    }
    let mut seed = Box::new([0u8; SEED_LEN]);
    seed.copy_from_slice(bytes.as_ref());
    Ok(seed)
}

/// Whether every byte is zero, read without an early exit.
fn is_all_zero(bytes: &[u8; SEED_LEN]) -> bool {
    bytes.iter().fold(0u8, |acc, byte| acc | byte) == 0
}

/// HKDF-SHA384 (RFC 5869) with an empty salt, which HMAC pads to the same
/// key as `HashLen` zero bytes, through [`crate::kdf`], whose PRK and HMAC
/// states wipe on drop.
fn hkdf_sha384(seed: &[u8; SEED_LEN], info: &[u8], out: &mut [u8]) {
    let Ok(prk) = crate::kdf::hkdf_sha384_extract(&[], seed) else {
        unreachable!("HMAC-SHA384 accepts keys of any length")
    };
    // A 48-byte PRK is HashLen, and every output here is at most 72 bytes,
    // within 255 · HashLen.
    let Ok(()) = crate::kdf::hkdf_sha384_expand(prk.as_slice(), &[info], out) else {
        unreachable!("at most 72 bytes is within 255 * HashLen")
    };
}

#[cfg(test)]
mod tests;
