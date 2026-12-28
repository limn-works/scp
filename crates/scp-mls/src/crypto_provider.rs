//! The openmls crypto provider of SCP's one MLS suite,
//! `SCP_256_MLKEM1024P384_AES256GCM_SHA384_MLDSA87P384` (`0xF014`;
//! `09-security-model.md` §9.5; ADR-073 decision 10).
//!
//! [`ScpMlsCrypto`] answers every call openmls makes for that suite and
//! refuses every other suite, hash, AEAD, signature scheme and HPKE
//! configuration with a typed [`CryptoError`], so no group can be created,
//! joined or read under another suite:
//!
//! - HPKE is MLKEM1024-P384 (KEM `0x0051`), HKDF-SHA384 and AES-256-GCM, from
//!   `scp_protocol::crypto::hpke::mlkem1024p384` over the KEM in
//!   `scp_crypto::mlkem1024p384`. A KEM private key is its 32-byte seed.
//! - A signature is the composite `id-MLDSA87-ECDSA-P384-SHA512` of
//!   `scp_crypto::composite` with the empty context string; a verifier refuses
//!   a high-`s` P-384 part ([`crate::leaf_key`]).
//! - The hash and the KDF are SHA-384 and HKDF-SHA384; the AEAD is
//!   AES-256-GCM.
//!
//! Every random value comes from the operating system for the call that uses
//! it; the provider holds no state.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use openmls_traits::crypto::OpenMlsCrypto;
use openmls_traits::types::{
    AeadType, Ciphersuite, CryptoError, ExporterSecret, HashType, HpkeCiphertext, HpkeConfig,
    HpkeKeyPair, KemOutput, SignatureScheme,
};
use scp_crypto::mlkem1024p384::{self as kem, MlKem1024P384PrivateKey, MlKem1024P384PublicKey};
use scp_protocol::crypto::hpke::mlkem1024p384 as hpke;
use sha2::{Digest as _, Sha384};
use tls_codec::SecretVLBytes;
use zeroize::{Zeroize as _, Zeroizing};

use crate::leaf_key::{LEAF_SIGNATURE_SCHEME, sign_with_seed, verify_leaf_signature};

use crate::group::SCP_CIPHERSUITE as SCP_SUITE;

/// The provider: stateless, every call checked against [`SCP_SUITE`].
#[derive(Debug, Default, Clone, Copy)]
pub struct ScpMlsCrypto;

/// Refuses every hash but SHA-384, the suite's hash.
fn check_hash(hash_type: HashType) -> Result<(), CryptoError> {
    if hash_type == SCP_SUITE.hash_algorithm() {
        Ok(())
    } else {
        Err(CryptoError::UnsupportedHashAlgorithm)
    }
}

/// Refuses every AEAD but AES-256-GCM, the suite's AEAD.
fn check_aead(alg: AeadType) -> Result<(), CryptoError> {
    if alg == SCP_SUITE.aead_algorithm() {
        Ok(())
    } else {
        Err(CryptoError::UnsupportedAeadAlgorithm)
    }
}

/// Refuses every signature scheme but the composite `0xFE14`.
fn check_scheme(alg: SignatureScheme) -> Result<(), CryptoError> {
    if alg == LEAF_SIGNATURE_SCHEME {
        Ok(())
    } else {
        Err(CryptoError::UnsupportedSignatureScheme)
    }
}

/// Refuses every HPKE configuration but the suite's.
fn check_hpke(config: &HpkeConfig) -> Result<(), CryptoError> {
    let suite = SCP_SUITE.hpke_config();
    if config.0 == suite.0 && config.1 == suite.1 && config.2 == suite.2 {
        Ok(())
    } else {
        Err(CryptoError::UnsupportedCiphersuite)
    }
}

/// Decodes and validates an HPKE public key (§9.5 "Key validation").
fn public_key(pk: &[u8]) -> Result<MlKem1024P384PublicKey, CryptoError> {
    MlKem1024P384PublicKey::from_bytes(pk).map_err(|_| CryptoError::InvalidPublicKey)
}

/// Rebuilds an HPKE private key from its 32-byte seed.
fn private_key(sk: &[u8]) -> Result<MlKem1024P384PrivateKey, CryptoError> {
    let seed: [u8; kem::SEED_LEN] = sk.try_into().map_err(|_| CryptoError::InvalidLength)?;
    MlKem1024P384PrivateKey::from_seed(&Zeroizing::new(seed))
        .map_err(|_| CryptoError::CryptoLibraryError)
}

/// The 32-byte seed of a leaf key's private form.
fn leaf_seed(key: &[u8]) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    let seed: [u8; 32] = key.try_into().map_err(|_| CryptoError::InvalidLength)?;
    Ok(Zeroizing::new(seed))
}

/// Wraps a wiped buffer in openmls's secret type.
fn secret(bytes: &[u8]) -> SecretVLBytes {
    SecretVLBytes::new(bytes.to_vec())
}

impl OpenMlsCrypto for ScpMlsCrypto {
    fn supports(&self, ciphersuite: Ciphersuite) -> Result<(), CryptoError> {
        if ciphersuite == SCP_SUITE {
            Ok(())
        } else {
            Err(CryptoError::UnsupportedCiphersuite)
        }
    }

    fn supported_ciphersuites(&self) -> Vec<Ciphersuite> {
        vec![SCP_SUITE]
    }

    fn hkdf_extract(
        &self,
        hash_type: HashType,
        salt: &[u8],
        ikm: &[u8],
    ) -> Result<SecretVLBytes, CryptoError> {
        check_hash(hash_type)?;
        let (mut prk, _) = Hkdf::<Sha384>::extract(Some(salt), ikm);
        let out = secret(prk.as_slice());
        prk.as_mut_slice().zeroize();
        Ok(out)
    }

    fn hmac(
        &self,
        hash_type: HashType,
        key: &[u8],
        message: &[u8],
    ) -> Result<SecretVLBytes, CryptoError> {
        check_hash(hash_type)?;
        let mut mac =
            <Hmac<Sha384> as Mac>::new_from_slice(key).map_err(|_| CryptoError::InvalidLength)?;
        mac.update(message);
        let mut tag = mac.finalize().into_bytes();
        let out = secret(tag.as_slice());
        tag.as_mut_slice().zeroize();
        Ok(out)
    }

    fn hkdf_expand(
        &self,
        hash_type: HashType,
        prk: &[u8],
        info: &[u8],
        okm_len: usize,
    ) -> Result<SecretVLBytes, CryptoError> {
        check_hash(hash_type)?;
        let hk = Hkdf::<Sha384>::from_prk(prk).map_err(|_| CryptoError::HkdfOutputLengthInvalid)?;
        let mut okm = Zeroizing::new(vec![0u8; okm_len]);
        hk.expand(info, okm.as_mut_slice())
            .map_err(|_| CryptoError::HkdfOutputLengthInvalid)?;
        Ok(secret(&okm))
    }

    fn hash(&self, hash_type: HashType, data: &[u8]) -> Result<Vec<u8>, CryptoError> {
        check_hash(hash_type)?;
        Ok(Sha384::digest(data).to_vec())
    }

    fn aead_encrypt(
        &self,
        alg: AeadType,
        key: &[u8],
        data: &[u8],
        nonce: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        check_aead(alg)?;
        if nonce.len() != alg.nonce_size() {
            return Err(CryptoError::InvalidLength);
        }
        let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| CryptoError::InvalidLength)?;
        cipher
            .encrypt(Nonce::from_slice(nonce), Payload { msg: data, aad })
            .map_err(|_| CryptoError::CryptoLibraryError)
    }

    fn aead_decrypt(
        &self,
        alg: AeadType,
        key: &[u8],
        ct_tag: &[u8],
        nonce: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        check_aead(alg)?;
        if nonce.len() != alg.nonce_size() {
            return Err(CryptoError::InvalidLength);
        }
        let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| CryptoError::InvalidLength)?;
        cipher
            .decrypt(Nonce::from_slice(nonce), Payload { msg: ct_tag, aad })
            .map_err(|_| CryptoError::AeadDecryptionError)
    }

    /// Refused for every scheme: the trait returns the private key in a
    /// plain `Vec` nothing wipes. A leaf key comes from
    /// [`crate::leaf_key::LeafSigner::generate`], which holds its seed in
    /// `Zeroizing`, and openmls calls this method on no path SCP runs.
    fn signature_key_gen(&self, _alg: SignatureScheme) -> Result<(Vec<u8>, Vec<u8>), CryptoError> {
        Err(CryptoError::UnsupportedSignatureScheme)
    }

    fn verify_signature(
        &self,
        alg: SignatureScheme,
        data: &[u8],
        pk: &[u8],
        signature: &[u8],
    ) -> Result<(), CryptoError> {
        check_scheme(alg)?;
        verify_leaf_signature(pk, data, signature).map_err(|_| CryptoError::InvalidSignature)
    }

    fn sign(&self, alg: SignatureScheme, data: &[u8], key: &[u8]) -> Result<Vec<u8>, CryptoError> {
        check_scheme(alg)?;
        sign_with_seed(&leaf_seed(key)?, data).map_err(|_| CryptoError::CryptoLibraryError)
    }

    fn hpke_seal(
        &self,
        config: HpkeConfig,
        pk_r: &[u8],
        info: &[u8],
        aad: &[u8],
        ptxt: &[u8],
    ) -> Result<HpkeCiphertext, CryptoError> {
        check_hpke(&config)?;
        let (enc, ct) = hpke::seal(&public_key(pk_r)?, info, aad, ptxt)
            .map_err(|_| CryptoError::CryptoLibraryError)?;
        Ok(HpkeCiphertext {
            kem_output: enc.as_bytes().to_vec().into(),
            ciphertext: ct.into(),
        })
    }

    fn hpke_open(
        &self,
        config: HpkeConfig,
        input: &HpkeCiphertext,
        sk_r: &[u8],
        info: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        check_hpke(&config)?;
        let pt = hpke::open(
            &private_key(sk_r)?,
            input.kem_output.as_slice(),
            info,
            aad,
            input.ciphertext.as_slice(),
        )
        .map_err(|_| CryptoError::HpkeDecryptionError)?;
        Ok(pt.to_vec())
    }

    fn hpke_setup_sender_and_export(
        &self,
        config: HpkeConfig,
        pk_r: &[u8],
        info: &[u8],
        exporter_context: &[u8],
        exporter_length: usize,
    ) -> Result<(KemOutput, ExporterSecret), CryptoError> {
        check_hpke(&config)?;
        let (enc, exported) = hpke::setup_sender_and_export(
            &public_key(pk_r)?,
            info,
            exporter_context,
            exporter_length,
        )
        .map_err(|_| CryptoError::CryptoLibraryError)?;
        Ok((enc.as_bytes().to_vec(), exported.to_vec().into()))
    }

    fn hpke_setup_receiver_and_export(
        &self,
        config: HpkeConfig,
        enc: &[u8],
        sk_r: &[u8],
        info: &[u8],
        exporter_context: &[u8],
        exporter_length: usize,
    ) -> Result<ExporterSecret, CryptoError> {
        check_hpke(&config)?;
        let exported = hpke::setup_receiver_and_export(
            &private_key(sk_r)?,
            enc,
            info,
            exporter_context,
            exporter_length,
        )
        .map_err(|_| CryptoError::HpkeDecryptionError)?;
        Ok(exported.to_vec().into())
    }

    fn derive_hpke_keypair(
        &self,
        config: HpkeConfig,
        ikm: &[u8],
    ) -> Result<HpkeKeyPair, CryptoError> {
        check_hpke(&config)?;
        let key = kem::derive_key_pair(ikm).map_err(|_| CryptoError::InvalidLength)?;
        Ok(HpkeKeyPair {
            private: key.seed().to_vec().into(),
            public: key.public_key().as_bytes().to_vec(),
        })
    }
}

#[cfg(test)]
mod tests;
