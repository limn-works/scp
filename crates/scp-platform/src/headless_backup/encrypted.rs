//! The encrypted offline backup of a next-set scalar (`09-security-model.md`
//! §9.7.4.1 item 4, "The encrypted offline backup").
//!
//! A backup is `ENCRYPTED_BACKUP_BYTES`, 77 bytes: version 0x01, a 16-byte
//! salt, a 12-byte nonce, the AES-256-GCM ciphertext of the 32-byte scalar
//! and its 16-byte tag. The key is Argon2id over the passphrase's UTF-8
//! bytes after NFKD normalization and the salt, under the one
//! parameterization of `17-persistence-and-storage.md` §17.8. The
//! associated data is `"SCP-NEXT-SET-BACKUP-V1:" ‖ 0x01 ‖ commitment`, so a
//! backup opens only under the commitment it was sealed for.
//!
//! **Copies this module cannot wipe.** The NFKD form is built in one
//! `Zeroizing` string sized once. The two `unicode-normalization`
//! `Decompositions` iterators that size and fill it each keep up to a few
//! of the passphrase's characters in an inline buffer on the stack, which
//! that crate does not wipe. `aes-gcm` 0.10 and `aes` 0.8 run without
//! their `zeroize` features, so the `Aes256Gcm` value keeps its round keys
//! and GHASH key until its stack slot is reused, and the CTR keystream
//! blocks, which XOR with the public ciphertext to the scalar, stay in
//! that crate's stack frames. Argon2id's memory blocks are heap
//! allocations, which the wiping allocator of a shipped artifact wipes on
//! free (`09-security-model.md` §9.15, "every shipped artifact wipes the heap
//! memory it frees").

use aes_gcm::{AeadInPlace as _, Aes256Gcm, KeyInit as _, Nonce};
use rand::RngCore as _;
use unicode_normalization::UnicodeNormalization as _;
use zeroize::Zeroizing;

use crate::kdf::{ARGON2_SALT_LEN, derive_argon2id_key};
use crate::traits::{ArtifactRefusal, ENCRYPTED_BACKUP_BYTES, NextSetCustodyError};

/// The backup format's version byte.
const VERSION: u8 = 0x01;

/// The domain separator the associated data opens with.
const AAD_PREFIX: &[u8; 23] = b"SCP-NEXT-SET-BACKUP-V1:";

/// The AES-GCM nonce width.
const NONCE_LEN: usize = 12;

/// The AES-GCM tag width.
const TAG_LEN: usize = 16;

/// Seals `scalar` under `passphrase` and `commitment`, with a salt and a
/// nonce drawn from the operating system's CSPRNG (`09-security-model.md`
/// §9.7.4.1 item 4, "Randomness").
///
/// # Errors
///
/// - [`NextSetCustodyError::EmptyPassphrase`] for an empty passphrase.
/// - [`NextSetCustodyError::Unavailable`] when the CSPRNG, Argon2id or
///   AES-256-GCM fails.
pub fn seal(
    scalar: &[u8; 32],
    passphrase: &str,
    commitment: &[u8; 32],
) -> Result<[u8; ENCRYPTED_BACKUP_BYTES], NextSetCustodyError> {
    let mut salt = [0u8; ARGON2_SALT_LEN];
    let mut nonce = [0u8; NONCE_LEN];
    for bytes in [salt.as_mut_slice(), nonce.as_mut_slice()] {
        rand::rngs::OsRng
            .try_fill_bytes(bytes)
            .map_err(|e| NextSetCustodyError::Unavailable(e.to_string()))?;
    }
    seal_with(scalar, passphrase, commitment, &salt, &nonce)
}

/// Seals `scalar` under `passphrase`, `commitment`, `salt` and `nonce`
/// (spec 25 §25.40, Vector 141). [`seal`] is the one production caller; it
/// passes CSPRNG bytes.
///
/// # Errors
///
/// As [`seal`], less the CSPRNG.
pub fn seal_with(
    scalar: &[u8; 32],
    passphrase: &str,
    commitment: &[u8; 32],
    salt: &[u8; ARGON2_SALT_LEN],
    nonce: &[u8; NONCE_LEN],
) -> Result<[u8; ENCRYPTED_BACKUP_BYTES], NextSetCustodyError> {
    let cipher = cipher(passphrase, salt)?;
    let mut ciphertext = Zeroizing::new(*scalar);
    let tag = cipher
        .encrypt_in_place_detached(
            &Nonce::from(*nonce),
            &associated_data(commitment),
            ciphertext.as_mut(),
        )
        .map_err(|_| NextSetCustodyError::Unavailable("AES-256-GCM sealing failed".into()))?;
    let mut backup = [0u8; ENCRYPTED_BACKUP_BYTES];
    let (version, rest) = backup.split_at_mut(1);
    let (salt_out, rest) = rest.split_at_mut(ARGON2_SALT_LEN);
    let (nonce_out, rest) = rest.split_at_mut(NONCE_LEN);
    let (ciphertext_out, tag_out) = rest.split_at_mut(32);
    version.copy_from_slice(&[VERSION]);
    salt_out.copy_from_slice(salt);
    nonce_out.copy_from_slice(nonce);
    ciphertext_out.copy_from_slice(ciphertext.as_ref());
    tag_out.copy_from_slice(&tag);
    Ok(backup)
}

/// The scalar `backup` seals under `passphrase` and `commitment`.
///
/// # Errors
///
/// - [`NextSetCustodyError::ArtifactRefused`] carrying
///   [`ArtifactRefusal::Version`] for a version byte other than 0x01, and
///   [`ArtifactRefusal::TagMismatch`] for a tag that does not verify: a
///   wrong passphrase, a modified backup, or another commitment.
/// - [`NextSetCustodyError::EmptyPassphrase`] for an empty passphrase.
/// - [`NextSetCustodyError::Unavailable`] when Argon2id fails.
pub fn open(
    backup: &[u8; ENCRYPTED_BACKUP_BYTES],
    passphrase: &str,
    commitment: &[u8; 32],
) -> Result<Zeroizing<[u8; 32]>, NextSetCustodyError> {
    let [version, ..] = *backup;
    if version != VERSION {
        return Err(NextSetCustodyError::ArtifactRefused(
            ArtifactRefusal::Version,
        ));
    }
    let salt = field::<ARGON2_SALT_LEN>(backup, 1);
    open_under(&cipher(passphrase, &salt)?, backup, commitment)
}

/// The scalar the nonce, ciphertext and tag of `backup` seal under `cipher`
/// and `commitment`.
fn open_under(
    cipher: &Aes256Gcm,
    backup: &[u8; ENCRYPTED_BACKUP_BYTES],
    commitment: &[u8; 32],
) -> Result<Zeroizing<[u8; 32]>, NextSetCustodyError> {
    let nonce = field::<NONCE_LEN>(backup, 1 + ARGON2_SALT_LEN);
    let mut scalar = Zeroizing::new(field::<32>(backup, 1 + ARGON2_SALT_LEN + NONCE_LEN));
    let tag = field::<TAG_LEN>(backup, ENCRYPTED_BACKUP_BYTES - TAG_LEN);
    cipher
        .decrypt_in_place_detached(
            &Nonce::from(nonce),
            &associated_data(commitment),
            scalar.as_mut(),
            &tag.into(),
        )
        .map_err(|_| NextSetCustodyError::ArtifactRefused(ArtifactRefusal::TagMismatch))?;
    Ok(scalar)
}

/// The `N` bytes of `backup` from `at`, which the fixed layout keeps in
/// range.
fn field<const N: usize>(backup: &[u8; ENCRYPTED_BACKUP_BYTES], at: usize) -> [u8; N] {
    std::array::from_fn(|i| backup.get(at + i).copied().unwrap_or(0))
}

/// A generated passphrase: the 12-word BIP39 English mnemonic of 16 bytes
/// from the operating system's CSPRNG, 128 bits of entropy
/// (`09-security-model.md` §9.7.4.1 item 4).
///
/// # Errors
///
/// [`NextSetCustodyError::Unavailable`] when the CSPRNG fails.
pub fn generate_passphrase() -> Result<Zeroizing<String>, NextSetCustodyError> {
    let entropy = passphrase_entropy()?;
    super::bip39::encode_16(&entropy)
        .ok_or_else(|| NextSetCustodyError::Unavailable("the BIP39 word list".into()))
}

/// The 16 bytes [`generate_passphrase`] encodes, from the operating system's
/// CSPRNG.
pub(super) fn passphrase_entropy() -> Result<Zeroizing<[u8; 16]>, NextSetCustodyError> {
    let mut entropy = Zeroizing::new([0u8; 16]);
    rand::rngs::OsRng
        .try_fill_bytes(entropy.as_mut())
        .map_err(|e| NextSetCustodyError::Unavailable(e.to_string()))?;
    Ok(entropy)
}

/// The AES-256-GCM cipher under the Argon2id key of `passphrase` and `salt`.
fn cipher(
    passphrase: &str,
    salt: &[u8; ARGON2_SALT_LEN],
) -> Result<Aes256Gcm, NextSetCustodyError> {
    let normalized = nfkd(passphrase)?;
    let key = derive_argon2id_key(normalized.as_bytes(), salt)
        .map_err(|e| NextSetCustodyError::Unavailable(e.to_string()))?;
    Ok(Aes256Gcm::new(key.as_ref().into()))
}

/// The NFKD form of `passphrase`, in a buffer sized once so that no
/// reallocation leaves a copy behind. Refuses an empty passphrase before and
/// after normalization.
fn nfkd(passphrase: &str) -> Result<Zeroizing<String>, NextSetCustodyError> {
    if passphrase.is_empty() {
        return Err(NextSetCustodyError::EmptyPassphrase);
    }
    let len = passphrase.nfkd().map(char::len_utf8).sum();
    let mut normalized = Zeroizing::new(String::with_capacity(len));
    normalized.extend(passphrase.nfkd());
    if normalized.is_empty() {
        return Err(NextSetCustodyError::EmptyPassphrase);
    }
    Ok(normalized)
}

/// `"SCP-NEXT-SET-BACKUP-V1:" ‖ 0x01 ‖ commitment`.
fn associated_data(commitment: &[u8; 32]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(AAD_PREFIX.len() + 1 + commitment.len());
    aad.extend_from_slice(AAD_PREFIX);
    aad.push(VERSION);
    aad.extend_from_slice(commitment);
    aad
}

#[cfg(test)]
mod tests {
    //! Known answers from spec 25 §25.40, Vector 141.

    use super::{associated_data, cipher, field, open, open_under, seal, seal_with};
    use crate::kdf::ARGON2_SALT_LEN;
    use crate::traits::{ArtifactRefusal, NextSetCustodyError};

    type TestResult = Result<(), Box<dyn std::error::Error + Send + Sync>>;

    const SCALAR: &str = "55118deda48fbb900efe9692e644dc5971211c8d3dfcc50f117d842c6056be4f";
    const COMMITMENT: &str = "421be508c6ed135a9737895007e5ba16f9542e1b3440f6d00a515de80a3e43eb";
    const SALT: &str = "609e8876ba510e8285941f8b2e3647d8";
    const NONCE: &str = "7848cb9d4baa274d99f6b234";
    const AAD: &str = concat!(
        "5343502d4e4558542d5345542d4241434b55502d56313a01",
        "421be508c6ed135a9737895007e5ba16f9542e1b3440f6d00a515de80a3e43eb",
    );
    const BACKUP: &str = concat!(
        "01609e8876ba510e8285941f8b2e3647d87848cb9d4baa274d99f6b234",
        "efb8762c2acde5730f2a2768c7683235eb2fea4c621a304b72a5a0057c24b0d4",
        "6d1750c58f0e804aa8aadb893985c203",
    );
    /// "café" precomposed (U+00E9) and decomposed (U+0065 U+0301).
    const NFC: &str = "caf\u{e9}";
    const NFD: &str = "cafe\u{301}";

    fn array<const N: usize>(
        text: &str,
    ) -> Result<[u8; N], Box<dyn std::error::Error + Send + Sync>> {
        let bytes = hex::decode(text)?;
        <[u8; N]>::try_from(bytes.as_slice()).map_err(|_| "fixture length".into())
    }

    #[test]
    fn encrypted_matches_vector_141() -> TestResult {
        let scalar = array::<32>(SCALAR)?;
        let commitment = array::<32>(COMMITMENT)?;
        assert_eq!(hex::encode(associated_data(&commitment)), AAD);
        for (form, passphrase) in [("NFC", NFC), ("NFD", NFD)] {
            let backup = seal_with(
                &scalar,
                passphrase,
                &commitment,
                &array(SALT)?,
                &array(NONCE)?,
            )?;
            assert_eq!(hex::encode(backup), BACKUP, "{form}");
        }
        let backup = array::<77>(BACKUP)?;
        for passphrase in [NFC, NFD] {
            assert_eq!(*open(&backup, passphrase, &commitment)?, scalar);
        }
        Ok(())
    }

    #[test]
    fn seal_draws_a_fresh_salt_and_nonce() -> TestResult {
        let scalar = array::<32>(SCALAR)?;
        let commitment = array::<32>(COMMITMENT)?;
        let first = seal(&scalar, NFC, &commitment)?;
        let second = seal(&scalar, NFC, &commitment)?;
        // The salt, bytes 1 to 16, and the nonce, bytes 17 to 28, each differ.
        assert_ne!(first[1..17], second[1..17], "the salt");
        assert_ne!(first[17..29], second[17..29], "the nonce");
        assert_eq!(*open(&first, NFD, &commitment)?, scalar);
        Ok(())
    }

    /// A flipped bit anywhere in the 77 bytes refuses the backup: the
    /// version byte as `Version`, every other byte as `TagMismatch`. Only a
    /// salt byte changes the derived key, so the bytes after the salt are
    /// opened under one key, and Argon2id runs 17 times instead of 76.
    #[test]
    fn encrypted_refuses_a_flipped_byte() -> TestResult {
        let backup = array::<77>(BACKUP)?;
        let commitment = array::<32>(COMMITMENT)?;
        let sealed_under = cipher(NFC, &field(&backup, 1))?;
        assert!(open_under(&sealed_under, &backup, &commitment).is_ok());
        for position in 0..backup.len() {
            let mut modified = backup;
            modified[position] ^= 0x01;
            let expected = if position == 0 {
                ArtifactRefusal::Version
            } else {
                ArtifactRefusal::TagMismatch
            };
            let opened = if position <= ARGON2_SALT_LEN {
                open(&modified, NFC, &commitment)
            } else {
                open_under(&sealed_under, &modified, &commitment)
            };
            assert!(
                matches!(
                    opened,
                    Err(NextSetCustodyError::ArtifactRefused(refusal)) if refusal == expected
                ),
                "position {position}"
            );
        }
        Ok(())
    }

    #[test]
    fn encrypted_refuses_version_2() -> TestResult {
        let mut backup = array::<77>(BACKUP)?;
        backup[0] = 0x02;
        assert!(matches!(
            open(&backup, NFC, &array(COMMITMENT)?),
            Err(NextSetCustodyError::ArtifactRefused(
                ArtifactRefusal::Version
            ))
        ));
        Ok(())
    }

    #[test]
    fn encrypted_refuses_a_wrong_passphrase_and_another_commitment() -> TestResult {
        let commitment = array::<32>(COMMITMENT)?;
        // Sealed here, so the backup's own associated data, not the fixture,
        // decides whether another commitment opens it.
        let backup = seal(&array(SCALAR)?, NFC, &commitment)?;
        assert!(open(&backup, NFD, &commitment).is_ok());
        for (passphrase, commitment) in [("cafe", commitment), (NFC, [0x42; 32])] {
            assert!(matches!(
                open(&backup, passphrase, &commitment),
                Err(NextSetCustodyError::ArtifactRefused(
                    ArtifactRefusal::TagMismatch
                ))
            ));
        }
        Ok(())
    }

    #[test]
    fn seal_refuses_an_empty_passphrase() -> TestResult {
        let scalar = array::<32>(SCALAR)?;
        let commitment = array::<32>(COMMITMENT)?;
        assert!(matches!(
            seal(&scalar, "", &commitment),
            Err(NextSetCustodyError::EmptyPassphrase)
        ));
        assert!(matches!(
            open(&array(BACKUP)?, "", &commitment),
            Err(NextSetCustodyError::EmptyPassphrase)
        ));
        Ok(())
    }
}
