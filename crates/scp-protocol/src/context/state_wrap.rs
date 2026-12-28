//! A running context's storage key wrap (`05-contexts.md` §5.16.2 item 8).
//!
//! ```text
//! storage_key_seal = HPKE Base(pk_r = leaf operator's current host_wrap_key,
//!                              info = "SCP-CONTEXT-STATE-WRAP-V1:" ‖ genesis_hash ‖ BE64(state_key_seq),
//!                              aad = "", pt = storage_key)          // enc (1,665) ‖ ct (48)
//! storage_key_wrap = storage_key_seal ‖ Sign(leaf operator's current host key,
//!                              SHA-256("SCP-CONTEXT-STATE-WRAP-SIG-V1:" ‖ genesis_hash ‖ BE64(state_key_seq)
//!                                      ‖ SHA-256(storage_key_seal)))
//! ```
//!
//! The suite is `09-security-model.md` §9.5's MLKEM1024-P384 Base mode. Base
//! mode authenticates no sender, so a party that writes a node's disk could
//! seal a storage key of its own choosing to the public host wrapping key;
//! the host key's signature is what binds the seal to the running context.
//! The host key signs the bytes the digest covers (§9.5, "Composite
//! signature"), under the host signature context.
//!
//! [`open_wrap`] takes only a [`VerifiedStorageKeyWrap`], which only
//! [`StorageKeyWrap::verify`] returns, so no caller opens a wrap whose
//! signature it did not check. The private halves stay in the host custody,
//! so the seal's shared secret comes from the custody's `decapsulate` and the
//! signature from its host signing key; the custody calls sit in
//! `scp-runtime-core`'s `context::store`, because `scp-protocol` takes no
//! dependency on `scp-platform`.

use scp_crypto::SignatureContext;
use scp_crypto::composite::{self, CompositePublicKey};
use scp_crypto::mlkem1024p384::{KemSharedSecret, MlKem1024P384Enc, MlKem1024P384PublicKey};
use scp_crypto::signature_field::{SCP_SIGNATURE_BYTES, ScpSignature};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::crypto::hpke::HpkeError;
use crate::crypto::hpke::mlkem1024p384::{self as hpke_kem, custody};

/// The `info` prefix of a storage key seal (`09-security-model.md` §9.18.3).
const STATE_WRAP_INFO_PREFIX: &[u8; 26] = b"SCP-CONTEXT-STATE-WRAP-V1:";

/// The domain separator of the wrap's signed bytes (`09-security-model.md`
/// §9.18.3).
const STATE_WRAP_SIG_PREFIX: &[u8; 30] = b"SCP-CONTEXT-STATE-WRAP-SIG-V1:";

/// Length of the signed bytes: separator (30), `genesis_hash` (32),
/// `BE64(state_key_seq)` (8), `SHA-256(storage_key_seal)` (32).
const SIGNED_LEN: usize = 102;

/// Length of a storage key, bytes.
pub const STORAGE_KEY_LEN: usize = 32;

/// Length of a storage key seal's `ct`: a 32-byte storage key and a 16-byte
/// AES-256-GCM tag.
pub const WRAP_CT_LEN: usize = STORAGE_KEY_LEN + hpke_kem::TAG_LEN;

/// Length of `storage_key_seal`: `enc` (1,665) ‖ `ct` (48), 1,713 bytes.
pub const STORAGE_KEY_SEAL_LEN: usize = hpke_kem::ENC_LEN + WRAP_CT_LEN;

/// Length of `storage_key_wrap`: the seal and the 4,732-byte signature
/// field, 6,445 bytes.
pub const STORAGE_KEY_WRAP_LEN: usize = STORAGE_KEY_SEAL_LEN + SCP_SIGNATURE_BYTES;

/// A storage key seal: the HPKE `enc` and the 48-byte `ct`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StorageKeySeal {
    /// The encapsulated key, validated under §9.5.
    pub enc: MlKem1024P384Enc,
    /// The sealed storage key and its tag.
    pub ct: [u8; WRAP_CT_LEN],
}

impl StorageKeySeal {
    /// `enc ‖ ct`, 1,713 bytes.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; STORAGE_KEY_SEAL_LEN] {
        let mut out = [0u8; STORAGE_KEY_SEAL_LEN];
        let (enc, ct) = out.split_at_mut(hpke_kem::ENC_LEN);
        enc.copy_from_slice(self.enc.as_bytes());
        ct.copy_from_slice(&self.ct);
        out
    }

    /// Decodes `enc ‖ ct`.
    ///
    /// # Errors
    ///
    /// [`StateWrapError::Length`] for bytes of another length than 1,713, and
    /// [`StateWrapError::Enc`] for an `enc` that fails §9.5 validation.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, StateWrapError> {
        if bytes.len() != STORAGE_KEY_SEAL_LEN {
            return Err(StateWrapError::Length(bytes.len()));
        }
        let (enc, ct) = bytes.split_at(hpke_kem::ENC_LEN);
        let enc = MlKem1024P384Enc::from_bytes(enc).map_err(|_| StateWrapError::Enc)?;
        let mut sealed = [0u8; WRAP_CT_LEN];
        sealed.copy_from_slice(ct);
        Ok(Self { enc, ct: sealed })
    }

    /// The bytes the host key signs for this seal of `state_key_seq` of the
    /// context `genesis_hash`: `"SCP-CONTEXT-STATE-WRAP-SIG-V1:" ‖
    /// genesis_hash ‖ BE64(state_key_seq) ‖ SHA-256(storage_key_seal)`.
    #[must_use]
    pub fn signed_bytes(&self, genesis_hash: &[u8; 32], state_key_seq: u64) -> [u8; SIGNED_LEN] {
        let mut out = [0u8; SIGNED_LEN];
        out[..30].copy_from_slice(STATE_WRAP_SIG_PREFIX);
        out[30..62].copy_from_slice(genesis_hash);
        out[62..70].copy_from_slice(&state_key_seq.to_be_bytes());
        out[70..].copy_from_slice(&Sha256::digest(self.to_bytes()));
        out
    }
}

/// A storage key wrap: the seal and the host key's signature over it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StorageKeyWrap {
    /// The storage key seal.
    pub seal: StorageKeySeal,
    /// The host key's signature over [`StorageKeySeal::signed_bytes`].
    pub signature: ScpSignature,
}

impl StorageKeyWrap {
    /// `storage_key_seal ‖ signature`, 6,445 bytes.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(STORAGE_KEY_WRAP_LEN);
        out.extend_from_slice(&self.seal.to_bytes());
        out.extend_from_slice(self.signature.as_bytes());
        out
    }

    /// Decodes `storage_key_seal ‖ signature`.
    ///
    /// # Errors
    ///
    /// [`StateWrapError::Length`] for bytes of another length than 6,445,
    /// [`StateWrapError::Enc`] for an invalid `enc`, and
    /// [`StateWrapError::SignatureField`] for a signature field that fails
    /// §9.5's decoding.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, StateWrapError> {
        if bytes.len() != STORAGE_KEY_WRAP_LEN {
            return Err(StateWrapError::Length(bytes.len()));
        }
        let (seal, signature) = bytes.split_at(STORAGE_KEY_SEAL_LEN);
        Ok(Self {
            seal: StorageKeySeal::from_bytes(seal)?,
            signature: ScpSignature::decode(signature)
                .map_err(|_| StateWrapError::SignatureField)?,
        })
    }

    /// Verifies the signature under `host_key`, the leaf operator's current
    /// host key, for `state_key_seq` of the context `genesis_hash`.
    ///
    /// # Errors
    ///
    /// [`StateWrapError::Signature`] when the signature does not verify.
    pub fn verify<'a>(
        &'a self,
        host_key: &CompositePublicKey,
        genesis_hash: &[u8; 32],
        state_key_seq: u64,
    ) -> Result<VerifiedStorageKeyWrap<'a>, StateWrapError> {
        composite::verify(
            host_key,
            &self.seal.signed_bytes(genesis_hash, state_key_seq),
            SignatureContext::Host,
            self.signature.signature(),
        )
        .map_err(|_| StateWrapError::Signature { state_key_seq })?;
        Ok(VerifiedStorageKeyWrap {
            seal: &self.seal,
            genesis_hash: *genesis_hash,
            state_key_seq,
        })
    }
}

/// A wrap whose signature verified for its `genesis_hash` and
/// `state_key_seq`; only [`StorageKeyWrap::verify`] returns one.
#[derive(Debug)]
pub struct VerifiedStorageKeyWrap<'a> {
    seal: &'a StorageKeySeal,
    genesis_hash: [u8; 32],
    state_key_seq: u64,
}

impl VerifiedStorageKeyWrap<'_> {
    /// The seal's `enc`, which the custody decapsulates.
    #[must_use]
    pub const fn enc(&self) -> &MlKem1024P384Enc {
        &self.seal.enc
    }

    /// The `state_key_seq` the signature covers.
    #[must_use]
    pub const fn state_key_seq(&self) -> u64 {
        self.state_key_seq
    }
}

/// Why a storage key wrap was not sealed, decoded, verified or opened.
///
/// No variant carries a key, a shared secret or a decrypted value.
#[derive(Debug, thiserror::Error)]
pub enum StateWrapError {
    /// The HPKE seal failed.
    #[error("storage key seal for state_key_seq {state_key_seq} failed: {source}")]
    Seal {
        /// The `state_key_seq` the seal was for.
        state_key_seq: u64,
        /// The HPKE failure.
        #[source]
        source: HpkeError,
    },

    /// Stored bytes of the wrong length.
    #[error("storage key wrap or seal is {0} bytes, not 6,445 or 1,713")]
    Length(usize),

    /// The `enc` fails §9.5 validation.
    #[error("storage key seal enc is not a valid MLKEM1024-P384 enc")]
    Enc,

    /// The signature field fails §9.5's decoding.
    #[error("storage key wrap signature field is malformed")]
    SignatureField,

    /// The host key's signature does not verify for this `genesis_hash` and
    /// `state_key_seq`: another host key, another context or seq, or a seal
    /// some other party made.
    #[error("storage key wrap for state_key_seq {state_key_seq} is not signed by the host key")]
    Signature {
        /// The `state_key_seq` the wrap was read for.
        state_key_seq: u64,
    },

    /// The seal did not open: a shared secret of another key or another
    /// `enc`, or a tampered `ct`.
    #[error("storage key wrap for state_key_seq {state_key_seq} did not open")]
    OpenFailed {
        /// The `state_key_seq` the wrap was read for.
        state_key_seq: u64,
    },
}

/// `"SCP-CONTEXT-STATE-WRAP-V1:" ‖ genesis_hash ‖ BE64(state_key_seq)`, 66
/// bytes, every field at a fixed offset.
fn wrap_info(genesis_hash: &[u8; 32], state_key_seq: u64) -> [u8; 66] {
    let mut info = [0u8; 66];
    info[..26].copy_from_slice(STATE_WRAP_INFO_PREFIX);
    info[26..58].copy_from_slice(genesis_hash);
    info[58..].copy_from_slice(&state_key_seq.to_be_bytes());
    info
}

/// Seals `storage_key` to `host_wrap_key` in Base mode. The caller signs
/// [`StorageKeySeal::signed_bytes`] with the host key and builds the
/// [`StorageKeyWrap`].
///
/// # Errors
///
/// [`StateWrapError::Seal`] when the HPKE seal fails.
pub fn seal_wrap(
    host_wrap_key: &MlKem1024P384PublicKey,
    genesis_hash: &[u8; 32],
    state_key_seq: u64,
    storage_key: &[u8; STORAGE_KEY_LEN],
) -> Result<StorageKeySeal, StateWrapError> {
    let seal_error = |source| StateWrapError::Seal {
        state_key_seq,
        source,
    };
    let info = wrap_info(genesis_hash, state_key_seq);
    let (enc, ct) = hpke_kem::seal(host_wrap_key, &info, b"", storage_key).map_err(seal_error)?;
    let ct: [u8; WRAP_CT_LEN] = ct.try_into().map_err(|ct: Vec<u8>| {
        seal_error(HpkeError::SealFailed(format!(
            "storage key seal ct is {} bytes, not {WRAP_CT_LEN}",
            ct.len()
        )))
    })?;
    Ok(StorageKeySeal { enc, ct })
}

/// Opens a verified wrap with `shared`, the shared secret the host custody's
/// `decapsulate` returned for [`VerifiedStorageKeyWrap::enc`], and returns
/// the storage key.
///
/// # Errors
///
/// [`StateWrapError::OpenFailed`] when the seal does not open.
pub fn open_wrap(
    shared: &KemSharedSecret,
    wrap: &VerifiedStorageKeyWrap<'_>,
) -> Result<Zeroizing<[u8; STORAGE_KEY_LEN]>, StateWrapError> {
    let state_key_seq = wrap.state_key_seq;
    let info = wrap_info(&wrap.genesis_hash, state_key_seq);
    let pt = custody::open_with_shared_secret(shared, &info, b"", &wrap.seal.ct)
        .map_err(|_| StateWrapError::OpenFailed { state_key_seq })?;
    let mut key = Zeroizing::new([0u8; STORAGE_KEY_LEN]);
    if pt.len() != STORAGE_KEY_LEN {
        return Err(StateWrapError::OpenFailed { state_key_seq });
    }
    key.copy_from_slice(&pt);
    Ok(key)
}

#[cfg(test)]
mod tests {
    use scp_crypto::composite::CompositeSigningKey;
    use scp_crypto::mlkem1024p384::{MlKem1024P384PrivateKey, decapsulate};

    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    const GENESIS: [u8; 32] = [0x47; 32];
    const STORAGE_KEY: [u8; 32] = [0x5a; 32];

    /// A host computer's two keys, held in software as a custody would.
    struct Host {
        wrap: MlKem1024P384PrivateKey,
        sign: CompositeSigningKey,
    }

    fn host() -> Result<Host, Box<dyn std::error::Error>> {
        Ok(Host {
            wrap: MlKem1024P384PrivateKey::generate()?,
            sign: CompositeSigningKey::generate()?,
        })
    }

    /// The wrap a running context stores: a Base seal signed by the host key.
    fn wrap_as(host: &Host, seq: u64) -> Result<StorageKeyWrap, Box<dyn std::error::Error>> {
        let seal = seal_wrap(&host.wrap.public_key(), &GENESIS, seq, &STORAGE_KEY)?;
        let signature = ScpSignature::from_composite(
            &host
                .sign
                .sign(&seal.signed_bytes(&GENESIS, seq), SignatureContext::Host)?,
        )?;
        Ok(StorageKeyWrap { seal, signature })
    }

    /// Verifies and opens `wrap` as `host`, the way the custody caller does.
    fn open_as(
        host: &Host,
        genesis: &[u8; 32],
        seq: u64,
        wrap: &StorageKeyWrap,
    ) -> Result<Zeroizing<[u8; 32]>, StateWrapError> {
        let verified = wrap.verify(&host.sign.public_key(), genesis, seq)?;
        let shared = decapsulate(&host.wrap, verified.enc());
        open_wrap(&shared, &verified)
    }

    /// The `info` is the spec 05 §5.16.2 item 8 bytes: the 26-byte prefix,
    /// the genesis hash, then the big-endian `state_key_seq`.
    #[test]
    fn wrap_info_is_prefix_genesis_hash_and_be64_seq() {
        let info = wrap_info(&[0xab; 32], 0x0102_0304_0506_0708);
        let mut expected = b"SCP-CONTEXT-STATE-WRAP-V1:".to_vec();
        expected.extend_from_slice(&[0xab; 32]);
        expected.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(info.as_slice(), expected.as_slice());
    }

    /// The signed bytes are the separator, the genesis hash, the big-endian
    /// seq and SHA-256 of the 1,713-byte seal, at fixed offsets.
    #[test]
    fn signed_bytes_are_separator_genesis_seq_and_seal_digest() -> TestResult {
        let host = host()?;
        let seal = seal_wrap(&host.wrap.public_key(), &[0xab; 32], 9, &STORAGE_KEY)?;
        let mut expected = b"SCP-CONTEXT-STATE-WRAP-SIG-V1:".to_vec();
        expected.extend_from_slice(&[0xab; 32]);
        expected.extend_from_slice(&9u64.to_be_bytes());
        expected.extend_from_slice(&Sha256::digest(seal.to_bytes()));
        assert_eq!(seal.signed_bytes(&[0xab; 32], 9).as_slice(), expected);
        Ok(())
    }

    /// PQ-007: the wrap seals to a generated MLKEM1024-P384 key, verifies
    /// under the host key, and opens through the decapsulated secret; its
    /// seal is 1,713 bytes and the whole wrap 6,445.
    #[test]
    fn state_wrap_hpke_round_trips_mlkem1024p384() -> TestResult {
        let host = host()?;
        let wrap = wrap_as(&host, 3)?;
        assert_eq!(wrap.seal.to_bytes().len(), 1713);
        assert_eq!(wrap.to_bytes().len(), 6445);
        let decoded = StorageKeyWrap::from_bytes(&wrap.to_bytes())?;
        assert_eq!(decoded, wrap);
        assert_eq!(*open_as(&host, &GENESIS, 3, &decoded)?, STORAGE_KEY);
        Ok(())
    }

    /// A Base seal some other party made to the public host wrapping key, and
    /// signed by any key but the host key, is refused before it is opened.
    #[test]
    fn verify_refuses_a_seal_another_key_signed() -> TestResult {
        let host = host()?;
        let other_signer = CompositeSigningKey::generate()?;
        let seal = seal_wrap(&host.wrap.public_key(), &GENESIS, 0, &[0x11; 32])?;
        let forged = StorageKeyWrap {
            signature: ScpSignature::from_composite(
                &other_signer.sign(&seal.signed_bytes(&GENESIS, 0), SignatureContext::Host)?,
            )?,
            seal,
        };
        assert!(matches!(
            open_as(&host, &GENESIS, 0, &forged),
            Err(StateWrapError::Signature { state_key_seq: 0 })
        ));
        Ok(())
    }

    /// The signature binds `genesis_hash` and `state_key_seq`, and a seal
    /// swapped under a valid signature fails it.
    #[test]
    fn wrap_binds_genesis_hash_seq_and_seal() -> TestResult {
        let host = host()?;
        let wrap = wrap_as(&host, 7)?;
        assert!(matches!(
            open_as(&host, &GENESIS, 8, &wrap),
            Err(StateWrapError::Signature { state_key_seq: 8 })
        ));
        assert!(matches!(
            open_as(&host, &[0x48; 32], 7, &wrap),
            Err(StateWrapError::Signature { state_key_seq: 7 })
        ));
        let mut swapped = wrap;
        swapped.seal = seal_wrap(&host.wrap.public_key(), &GENESIS, 7, &[0x22; 32])?;
        assert!(matches!(
            open_as(&host, &GENESIS, 7, &swapped),
            Err(StateWrapError::Signature { state_key_seq: 7 })
        ));
        Ok(())
    }

    /// A verified wrap opened with another key's shared secret does not
    /// open.
    #[test]
    fn open_refuses_another_wrapping_keys_secret() -> TestResult {
        let host = host()?;
        let wrap = wrap_as(&host, 1)?;
        let verified = wrap.verify(&host.sign.public_key(), &GENESIS, 1)?;
        let other = MlKem1024P384PrivateKey::generate()?;
        let shared = decapsulate(&other, verified.enc());
        assert!(matches!(
            open_wrap(&shared, &verified),
            Err(StateWrapError::OpenFailed { state_key_seq: 1 })
        ));
        Ok(())
    }

    /// The decoders refuse every other length, and an `enc` whose P-384 part
    /// is invalid.
    #[test]
    fn wrap_decoders_refuse_other_lengths() -> TestResult {
        let host = host()?;
        let wrap = wrap_as(&host, 2)?;
        let bytes = wrap.to_bytes();
        assert_eq!(StorageKeyWrap::from_bytes(&bytes)?, wrap);
        for len in [0, 113, 1712, 6444] {
            assert!(matches!(
                StorageKeyWrap::from_bytes(&bytes[..len]),
                Err(StateWrapError::Length(n)) if n == len
            ));
        }
        let mut longer = bytes;
        longer.push(0);
        assert!(matches!(
            StorageKeyWrap::from_bytes(&longer),
            Err(StateWrapError::Length(6446))
        ));
        let seal = wrap.seal.to_bytes();
        assert_eq!(StorageKeySeal::from_bytes(&seal)?, wrap.seal);
        for len in [48 + 65, 1712] {
            assert!(matches!(
                StorageKeySeal::from_bytes(&seal[..len]),
                Err(StateWrapError::Length(n)) if n == len
            ));
        }
        // PQ-007 criterion 3: `enc` at 1,666 bytes, before a 48-byte `ct`.
        let longer_seal = [seal.as_slice(), &[0]].concat();
        assert!(matches!(
            StorageKeySeal::from_bytes(&longer_seal),
            Err(StateWrapError::Length(1714))
        ));
        let mut bad_enc = seal;
        bad_enc[hpke_kem::ENC_LEN - 1] ^= 0x01;
        assert!(matches!(
            StorageKeySeal::from_bytes(&bad_enc),
            Err(StateWrapError::Enc)
        ));
        Ok(())
    }
}
