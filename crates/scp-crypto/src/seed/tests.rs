//! Tests of the seed types (`09-security-model.md` §9.5 "Keys from seeds").
//! Spec 25 §25.44 Vectors 158 and 159 fix one derivation of each in
//! `crates/scp-crypto/tests/test_vectors.rs`.

use super::*;
use crate::SignatureContext;
use crate::composite::verify;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}

/// PQ-010 criterion 7: each seed type wipes its bytes on drop. Its own `Drop`
/// writes the wipe and the marker states it; the crate docs hold the
/// `compile_fail` tests for `Debug`, `Zeroize` and `Serialize`.
#[test]
fn seed_types_zeroize_on_drop() {
    assert_zeroize_on_drop::<CompositeSeed>();
    assert_zeroize_on_drop::<RecoverySeed>();
}

/// `from_bytes` refuses the all-zero seed, which a wiped or never-filled
/// buffer holds and whose keys anyone can derive.
#[test]
fn from_bytes_refuses_the_all_zero_seed() {
    let zero = Zeroizing::new([0u8; SEED_LEN]);
    assert!(matches!(
        CompositeSeed::from_bytes(&zero),
        Err(SeedError::AllZero)
    ));
    assert!(matches!(
        RecoverySeed::from_bytes(&zero),
        Err(SeedError::AllZero)
    ));
    let mut one = [0u8; SEED_LEN];
    one[SEED_LEN - 1] = 1;
    assert!(CompositeSeed::from_bytes(&Zeroizing::new(one)).is_ok());
    assert!(RecoverySeed::from_bytes(&Zeroizing::new(one)).is_ok());
}

/// A drawn seed derives a key that signs and verifies, one seed derives one
/// key, and two draws derive two keys.
#[test]
fn generated_seeds_derive_working_keys() -> TestResult {
    let seed = CompositeSeed::generate()?;
    let key = seed.signing_key()?;
    assert_eq!(key.public_key(), seed.signing_key()?.public_key());
    let stored = CompositeSeed::from_bytes(&Zeroizing::new(*seed.as_bytes()))?;
    assert_eq!(stored.signing_key()?.public_key(), key.public_key());
    assert_ne!(
        CompositeSeed::generate()?.signing_key()?.public_key(),
        key.public_key()
    );
    let signature = key.sign(b"message", SignatureContext::Root)?;
    verify(
        &key.public_key(),
        b"message",
        SignatureContext::Root,
        signature.as_bytes(),
    )?;
    let recovery = RecoverySeed::generate()?;
    assert_eq!(
        recovery.signing_key().public_key(),
        recovery.signing_key().public_key()
    );
    assert_ne!(
        RecoverySeed::generate()?.signing_key().public_key(),
        recovery.signing_key().public_key()
    );
    Ok(())
}
