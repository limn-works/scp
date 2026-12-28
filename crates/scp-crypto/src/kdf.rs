//! HMAC (RFC 2104) and HKDF (RFC 5869) over SHA-256 and SHA-384: the one
//! implementation SCP's crates call for a secret-keyed MAC or key derivation.
//!
//! Each runs on `hmac` 0.13 and `sha2` 0.11 with their `zeroize` features, so
//! the HMAC inner and outer hash states, the block buffer and the finalized
//! output, each keyed by the caller's secret, wipe on drop, and every
//! intermediate `T(i)` block of HKDF-Expand sits in a `Zeroizing` buffer.
//! `hmac` 0.12, `sha2` 0.10 and `hkdf` 0.12 wipe none of them. Two copies stay
//! on the stack unwiped, inside `hmac` 0.13 and out of this module's reach:
//! the padded key block `KeyInit` builds, and the inner hash `finalize`
//! computes. Rust gives no stack-wiping guarantee.

use hmac_zeroize::{KeyInit, Mac};
use zeroize::Zeroizing;

/// HMAC-SHA-256 whose states wipe on drop.
type HmacSha256 = hmac_zeroize::Hmac<sha2_zeroize::Sha256>;

/// HMAC-SHA-384 whose states wipe on drop.
type HmacSha384 = hmac_zeroize::Hmac<sha2_zeroize::Sha384>;

// `hmac` 0.13 marks none of these parts `ZeroizeOnDrop` on `Hmac` itself, so
// each is named: a dependency change that drops one wipe fails to compile.
const _: () = {
    const fn wipes_on_drop<T: zeroize::ZeroizeOnDrop>() {}
    wipes_on_drop::<<sha2_zeroize::Sha256 as hmac_zeroize::EagerHash>::Core>();
    wipes_on_drop::<<sha2_zeroize::Sha384 as hmac_zeroize::EagerHash>::Core>();
    wipes_on_drop::<
        hmac_zeroize::digest::block_api::Buffer<
            hmac_zeroize::block_api::HmacCore<sha2_zeroize::Sha256>,
        >,
    >();
    wipes_on_drop::<
        hmac_zeroize::digest::block_api::Buffer<
            hmac_zeroize::block_api::HmacCore<sha2_zeroize::Sha384>,
        >,
    >();
    wipes_on_drop::<hmac_zeroize::digest::CtOutput<HmacSha256>>();
    wipes_on_drop::<hmac_zeroize::digest::CtOutput<HmacSha384>>();
};

/// Why an HMAC or HKDF call refused its input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum KdfError {
    /// The HMAC implementation refused the key. HMAC takes a key of any
    /// length, so this names a defect in the dependency, not in the input.
    #[error("the HMAC implementation refused the key")]
    InvalidKey,
    /// The HKDF-Expand `prk` is shorter than `HashLen` (RFC 5869 §2.3).
    #[error("the HKDF pseudorandom key is shorter than the hash output")]
    PrkTooShort,
    /// The HKDF-Expand output is longer than `255 · HashLen` (RFC 5869 §2.3).
    #[error("the HKDF output is longer than 255 times the hash output")]
    OutputTooLong,
}

/// One HMAC under `key` over the concatenation of `parts`, into a wiping
/// buffer. A key longer than the block is hashed first (RFC 2104 §2).
fn hmac<M: Mac + KeyInit, const N: usize>(
    key: &[u8],
    parts: &[&[u8]],
) -> Result<Zeroizing<[u8; N]>, KdfError> {
    let mut mac = <M as KeyInit>::new_from_slice(key).map_err(|_| KdfError::InvalidKey)?;
    for part in parts {
        Mac::update(&mut mac, part);
    }
    let tag = mac.finalize();
    let mut out = Zeroizing::new([0u8; N]);
    out.copy_from_slice(tag.as_bytes());
    Ok(out)
}

/// HKDF-Expand (RFC 5869 §2.3) of `prk` under `info`, the concatenation of
/// `info` parts, into `okm`.
fn expand<M: Mac + KeyInit, const N: usize>(
    prk: &[u8],
    info: &[&[u8]],
    okm: &mut [u8],
) -> Result<(), KdfError> {
    if prk.len() < N {
        return Err(KdfError::PrkTooShort);
    }
    if okm.len() > 255 * N {
        return Err(KdfError::OutputTooLong);
    }
    let mut block = Zeroizing::new([0u8; N]);
    for (index, chunk) in okm.chunks_mut(N).enumerate() {
        let counter = u8::try_from(index + 1).map_err(|_| KdfError::OutputTooLong)?;
        let mut mac = <M as KeyInit>::new_from_slice(prk).map_err(|_| KdfError::InvalidKey)?;
        if index > 0 {
            Mac::update(&mut mac, block.as_slice());
        }
        for part in info {
            Mac::update(&mut mac, part);
        }
        Mac::update(&mut mac, &[counter]);
        block.copy_from_slice(mac.finalize().as_bytes());
        chunk.copy_from_slice(&block[..chunk.len()]);
    }
    Ok(())
}

/// `HMAC-SHA-256(key, parts[0] ‖ parts[1] ‖ …)`.
///
/// # Errors
///
/// [`KdfError::InvalidKey`] if the dependency refuses the key.
pub fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> Result<Zeroizing<[u8; 32]>, KdfError> {
    hmac::<HmacSha256, 32>(key, parts)
}

/// `HMAC-SHA-384(key, parts[0] ‖ parts[1] ‖ …)`.
///
/// # Errors
///
/// [`KdfError::InvalidKey`] if the dependency refuses the key.
pub fn hmac_sha384(key: &[u8], parts: &[&[u8]]) -> Result<Zeroizing<[u8; 48]>, KdfError> {
    hmac::<HmacSha384, 48>(key, parts)
}

/// HKDF-SHA-256 Extract (RFC 5869 §2.2): `PRK = HMAC(salt, ikm)`. An empty
/// `salt` is the 32 zero bytes RFC 5869 names, which HMAC's zero padding
/// makes the same key.
///
/// # Errors
///
/// [`KdfError::InvalidKey`] if the dependency refuses the salt.
pub fn hkdf_sha256_extract(salt: &[u8], ikm: &[u8]) -> Result<Zeroizing<[u8; 32]>, KdfError> {
    hmac_sha256(salt, &[ikm])
}

/// HKDF-SHA-384 Extract (RFC 5869 §2.2), as [`hkdf_sha256_extract`].
///
/// # Errors
///
/// [`KdfError::InvalidKey`] if the dependency refuses the salt.
pub fn hkdf_sha384_extract(salt: &[u8], ikm: &[u8]) -> Result<Zeroizing<[u8; 48]>, KdfError> {
    hmac_sha384(salt, &[ikm])
}

/// HKDF-SHA-256 Expand (RFC 5869 §2.3) of `prk` under the concatenation of
/// `info`, filling `okm`.
///
/// # Errors
///
/// [`KdfError::PrkTooShort`] for a `prk` under 32 bytes, and
/// [`KdfError::OutputTooLong`] for an `okm` over `255 · 32` bytes.
pub fn hkdf_sha256_expand(prk: &[u8], info: &[&[u8]], okm: &mut [u8]) -> Result<(), KdfError> {
    expand::<HmacSha256, 32>(prk, info, okm)
}

/// HKDF-SHA-384 Expand (RFC 5869 §2.3), as [`hkdf_sha256_expand`] with
/// `HashLen` 48.
///
/// # Errors
///
/// [`KdfError::PrkTooShort`] for a `prk` under 48 bytes, and
/// [`KdfError::OutputTooLong`] for an `okm` over `255 · 48` bytes.
pub fn hkdf_sha384_expand(prk: &[u8], info: &[&[u8]], okm: &mut [u8]) -> Result<(), KdfError> {
    expand::<HmacSha384, 48>(prk, info, okm)
}

#[cfg(test)]
mod tests;
