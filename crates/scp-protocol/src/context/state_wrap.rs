//! A running context's storage key wrap (`05-contexts.md` §5.16.2 item 8).
//!
//! ```text
//! storage_key_wrap = HPKE Auth(pk_r = leaf operator's current host_wrap_key,
//!                              sk_s = that same host wrapping key's private key,
//!                              info = "SCP-CONTEXT-STATE-WRAP-V1:" ‖ genesis_hash ‖ BE64(state_key_seq),
//!                              aad = "", pt = storage_key)
//! ```
//!
//! The host wrapping key's private half stays in its host custody, so
//! [`seal_wrap`] and [`open_wrap`] take the custody's DH outputs from their
//! caller. Each takes one host wrapping key and uses it as both `pk_s` and
//! `pk_r`, so no caller can name another sender. The `info` builder is private
//! to this module, so no other module builds a storage key wrap's `info`.
//!
//! This module holds no custody: `scp-protocol` takes no dependency on
//! `scp-platform`, whose `KeyCustody` holds the key. The custody calls, the
//! check that the custody handle holds the target key, and the open of each
//! new wrap before it is returned sit in `scp-runtime-core`'s
//! `context::store`.

use zeroize::Zeroizing;

use crate::crypto::hpke::HpkeError;
use crate::crypto::hpke::p256::auth::{self, AuthDh, AuthParties};
use crate::crypto::hpke::p256::{P256Point, ValidatedEnc};

/// The `info` prefix of a storage key wrap (`09-security-model.md` §9.18.3).
const STATE_WRAP_INFO_PREFIX: &[u8; 26] = b"SCP-CONTEXT-STATE-WRAP-V1:";

/// Length of a storage key, bytes.
pub const STORAGE_KEY_LEN: usize = 32;

/// Length of a storage key wrap's `ct`: a 32-byte storage key and a 16-byte
/// AES-128-GCM tag.
pub const WRAP_CT_LEN: usize = STORAGE_KEY_LEN + 16;

/// A storage key wrap: the HPKE `enc` and the 48-byte `ct`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StorageKeyWrap {
    /// The ephemeral public key, a validated 65-byte uncompressed point.
    pub enc: P256Point,
    /// The sealed storage key and its tag.
    pub ct: [u8; WRAP_CT_LEN],
}

/// Why a storage key wrap was not sealed or not opened.
///
/// No variant carries a key, a DH output or a decrypted value.
#[derive(Debug, thiserror::Error)]
pub enum StateWrapError {
    /// The HPKE seal failed.
    #[error("storage key wrap for state_key_seq {state_key_seq} was not sealed: {source}")]
    Seal {
        /// The `state_key_seq` the wrap was for.
        state_key_seq: u64,
        /// The HPKE failure.
        #[source]
        source: HpkeError,
    },

    /// The wrap did not open in Auth mode with `pk_s` equal to the host
    /// wrapping key: a wrong genesis hash, a wrong `state_key_seq`, a wrong
    /// custody key, a Base-mode wrap, a wrap from another sender and a
    /// tampered wrap all fail the same AEAD tag.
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

/// `host_wrap_key` as both sender and recipient.
const fn self_parties(host_wrap_key: &P256Point) -> AuthParties<'_> {
    AuthParties {
        sender: host_wrap_key,
        recipient: host_wrap_key,
    }
}

/// Seals `storage_key` to `host_wrap_key` in Auth mode, with `host_wrap_key`
/// as both sender and recipient.
///
/// `dh_self` is `DH(sk, host_wrap_key)`: the host wrapping key's private key,
/// inside its custody, agreed with its own public key. A `dh_self` from any
/// other key yields a wrap that does not open, which is why the custody
/// caller opens each new wrap before it relies on it.
///
/// # Errors
///
/// [`StateWrapError::Seal`] when the HPKE seal fails.
pub fn seal_wrap(
    dh_self: &[u8; 32],
    host_wrap_key: &P256Point,
    genesis_hash: &[u8; 32],
    state_key_seq: u64,
    storage_key: &[u8; STORAGE_KEY_LEN],
) -> Result<StorageKeyWrap, StateWrapError> {
    let seal_error = |source| StateWrapError::Seal {
        state_key_seq,
        source,
    };
    let info = wrap_info(genesis_hash, state_key_seq);
    let (enc, ct) = auth::seal_with_external_dh(
        dh_self,
        self_parties(host_wrap_key),
        &info,
        b"",
        storage_key,
    )
    .map_err(seal_error)?;
    let ct: [u8; WRAP_CT_LEN] = ct.try_into().map_err(|ct: Vec<u8>| {
        seal_error(HpkeError::SealFailed(format!(
            "storage key wrap ct is {} bytes, not {WRAP_CT_LEN}",
            ct.len()
        )))
    })?;
    Ok(StorageKeyWrap { enc, ct })
}

/// Opens `wrap` in Auth mode with `host_wrap_key` as both sender and
/// recipient, and returns the storage key.
///
/// `dh.ephemeral` is `DH(sk, wrap.enc)` and `dh.sender` is
/// `DH(sk, host_wrap_key)`, both from the custody that holds the host
/// wrapping key `sk`, whose public key is `host_wrap_key`.
///
/// # Errors
///
/// [`StateWrapError::OpenFailed`] when the wrap does not open.
pub fn open_wrap(
    dh: AuthDh<'_>,
    host_wrap_key: &P256Point,
    genesis_hash: &[u8; 32],
    state_key_seq: u64,
    wrap: &StorageKeyWrap,
) -> Result<Zeroizing<[u8; STORAGE_KEY_LEN]>, StateWrapError> {
    let info = wrap_info(genesis_hash, state_key_seq);
    let enc = ValidatedEnc::from(wrap.enc);
    let pt =
        auth::open_with_external_dh(dh, self_parties(host_wrap_key), &enc, &info, b"", &wrap.ct)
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
    use rand::RngCore;
    use rand::rngs::OsRng;
    use scp_crypto::p256::{P256SecretKey, ecdh_p256};

    use super::*;
    use crate::crypto::hpke::p256::seal;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    const GENESIS: [u8; 32] = [0x47; 32];
    const STORAGE_KEY: [u8; 32] = [0x5a; 32];

    /// A software P-256 key standing in for a custody-held one; the tests
    /// compute its DH outputs with `ecdh_p256`, as a custody would.
    fn software_key() -> Result<(P256SecretKey, P256Point), Box<dyn std::error::Error>> {
        let mut scalar = [0u8; 32];
        OsRng.fill_bytes(&mut scalar);
        let sk = P256SecretKey::from_scalar_bytes(&scalar)?;
        let pk = P256Point::from(&sk.public_key());
        Ok((sk, pk))
    }

    fn dh(sk: &P256SecretKey, peer: &P256Point) -> Zeroizing<[u8; 32]> {
        ecdh_p256(sk, ValidatedEnc::from(*peer).point())
    }

    /// Opens `wrap` as the holder of `sk`, the way the custody caller does.
    fn open_as(
        sk: &P256SecretKey,
        pk: &P256Point,
        seq: u64,
        wrap: &StorageKeyWrap,
    ) -> Result<Zeroizing<[u8; 32]>, StateWrapError> {
        let dh_ephemeral = dh(sk, &wrap.enc);
        let dh_sender = dh(sk, pk);
        open_wrap(
            AuthDh {
                ephemeral: &dh_ephemeral,
                sender: &dh_sender,
            },
            pk,
            &GENESIS,
            seq,
            wrap,
        )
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

    /// A Base-mode seal of the storage key under the same `info` and to the
    /// same host wrapping key does not open: the mode byte and the DHKEM
    /// inputs differ. The Auth-mode wrap of the same key opens.
    #[test]
    fn open_refuses_base_mode_wrap() -> TestResult {
        let (sk, pk) = software_key()?;
        let (enc, ct) = seal(&pk, &wrap_info(&GENESIS, 3), b"", &STORAGE_KEY)?;
        let base = StorageKeyWrap {
            enc,
            ct: ct.try_into().map_err(|_| "ct length")?,
        };
        assert!(matches!(
            open_as(&sk, &pk, 3, &base),
            Err(StateWrapError::OpenFailed { state_key_seq: 3 })
        ));

        let auth_wrap = seal_wrap(&dh(&sk, &pk), &pk, &GENESIS, 3, &STORAGE_KEY)?;
        assert_eq!(*open_as(&sk, &pk, 3, &auth_wrap)?, STORAGE_KEY);
        Ok(())
    }

    /// An Auth-mode wrap whose sender is another key, sealed to the host
    /// wrapping key under the same `info`, does not open: `open_wrap` takes
    /// `pk_s` as the host wrapping key itself.
    #[test]
    fn open_refuses_other_sender() -> TestResult {
        let (sk, pk) = software_key()?;
        let (forger_secret, forger_public) = software_key()?;
        let (enc, ct) = auth::seal_with_external_dh(
            &dh(&forger_secret, &pk),
            AuthParties {
                sender: &forger_public,
                recipient: &pk,
            },
            &wrap_info(&GENESIS, 0),
            b"",
            &STORAGE_KEY,
        )?;
        let forged = StorageKeyWrap {
            enc,
            ct: ct.try_into().map_err(|_| "ct length")?,
        };
        // The forged wrap is a valid Auth ciphertext from `forger_public`.
        let dh_ephemeral = dh(&sk, &forged.enc);
        let dh_forger = dh(&sk, &forger_public);
        let opened = auth::open_with_external_dh(
            AuthDh {
                ephemeral: &dh_ephemeral,
                sender: &dh_forger,
            },
            AuthParties {
                sender: &forger_public,
                recipient: &pk,
            },
            &ValidatedEnc::from(forged.enc),
            &wrap_info(&GENESIS, 0),
            b"",
            &forged.ct,
        )?;
        assert_eq!(opened.as_slice(), STORAGE_KEY.as_slice());

        assert!(matches!(
            open_as(&sk, &pk, 0, &forged),
            Err(StateWrapError::OpenFailed { state_key_seq: 0 })
        ));
        Ok(())
    }

    /// The wrap binds `genesis_hash` and `state_key_seq` through `info`: the
    /// wrap of one seq does not open as another seq or under another genesis
    /// hash.
    #[test]
    fn wrap_binds_genesis_hash_and_seq() -> TestResult {
        let (sk, pk) = software_key()?;
        let wrap = seal_wrap(&dh(&sk, &pk), &pk, &GENESIS, 7, &STORAGE_KEY)?;
        assert_eq!(*open_as(&sk, &pk, 7, &wrap)?, STORAGE_KEY);
        assert!(matches!(
            open_as(&sk, &pk, 8, &wrap),
            Err(StateWrapError::OpenFailed { state_key_seq: 8 })
        ));
        let dh_ephemeral = dh(&sk, &wrap.enc);
        let dh_sender = dh(&sk, &pk);
        let other_genesis = open_wrap(
            AuthDh {
                ephemeral: &dh_ephemeral,
                sender: &dh_sender,
            },
            &pk,
            &[0x48; 32],
            7,
            &wrap,
        );
        assert!(matches!(
            other_genesis,
            Err(StateWrapError::OpenFailed { state_key_seq: 7 })
        ));
        Ok(())
    }
}
