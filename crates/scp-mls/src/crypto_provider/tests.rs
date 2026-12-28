use openmls_traits::types::{HpkeAeadType, HpkeKdfType, HpkeKemType};

use super::*;
use crate::leaf_key::LeafSigner;

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// The provider generates no signature key for any scheme: a leaf key
/// comes from `LeafSigner::generate`.
#[test]
fn signature_key_gen_is_refused() {
    #[expect(
        clippy::disallowed_methods,
        reason = "control for the lint: calls the refused generator on purpose"
    )]
    let generated = ScpMlsCrypto.signature_key_gen(SignatureScheme::MLDSA87_ECDSA_P384);
    assert!(matches!(
        generated,
        Err(CryptoError::UnsupportedSignatureScheme)
    ));
}

/// The provider supports `0xF014` and no other suite.
#[test]
fn supports_only_the_scp_suite() {
    assert_eq!(ScpMlsCrypto.supported_ciphersuites(), vec![SCP_SUITE]);
    assert!(ScpMlsCrypto.supports(SCP_SUITE).is_ok());
    for other in [
        Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519,
        Ciphersuite::MLS_256_DHKEMP384_AES256GCM_SHA384_P384,
    ] {
        assert!(ScpMlsCrypto.supports(other).is_err(), "{other:?}");
    }
}

/// A signature under a leaf key's 32-byte seed verifies under its
/// 2,689-byte composite key, and fails over another payload or under
/// another scheme.
#[test]
fn sign_and_verify_under_the_composite_scheme() -> TestResult {
    let scheme = SignatureScheme::MLDSA87_ECDSA_P384;
    let signer = LeafSigner::generate()?;
    let (private, public) = (signer.seed().to_vec(), signer.to_public_vec());
    assert_eq!((private.len(), public.len()), (32, 2_689));
    let signature = ScpMlsCrypto.sign(scheme, b"payload", &private)?;
    ScpMlsCrypto.verify_signature(scheme, b"payload", &public, &signature)?;
    assert!(
        ScpMlsCrypto
            .verify_signature(scheme, b"other", &public, &signature)
            .is_err()
    );
    assert!(
        ScpMlsCrypto
            .verify_signature(
                SignatureScheme::ECDSA_SECP256R1_SHA256,
                b"payload",
                &public,
                &signature
            )
            .is_err()
    );
    assert!(
        ScpMlsCrypto
            .sign(SignatureScheme::ED25519, b"payload", &private)
            .is_err()
    );
    Ok(())
}

/// HPKE seal and open round-trip under the suite's configuration, the
/// exporter agrees on both sides, and another configuration is refused.
#[test]
fn hpke_round_trips_and_refuses_another_config() -> TestResult {
    let pair = ScpMlsCrypto.derive_hpke_keypair(SCP_SUITE.hpke_config(), &[7; 48])?;
    assert_eq!(pair.public.len(), 1_665);
    let ct = ScpMlsCrypto.hpke_seal(
        SCP_SUITE.hpke_config(),
        &pair.public,
        b"info",
        b"aad",
        b"secret",
    )?;
    let pt =
        ScpMlsCrypto.hpke_open(SCP_SUITE.hpke_config(), &ct, &pair.private, b"info", b"aad")?;
    assert_eq!(pt, b"secret");
    let (enc, sent) = ScpMlsCrypto.hpke_setup_sender_and_export(
        SCP_SUITE.hpke_config(),
        &pair.public,
        b"info",
        b"ctx",
        32,
    )?;
    let received = ScpMlsCrypto.hpke_setup_receiver_and_export(
        SCP_SUITE.hpke_config(),
        &enc,
        &pair.private,
        b"info",
        b"ctx",
        32,
    )?;
    assert_eq!(&*sent, &*received);
    let other = HpkeConfig(
        HpkeKemType::DhKemP256,
        HpkeKdfType::HkdfSha256,
        HpkeAeadType::AesGcm128,
    );
    assert!(
        ScpMlsCrypto
            .hpke_seal(other, &pair.public, b"info", b"aad", b"secret")
            .is_err()
    );
    Ok(())
}

/// AES-256-GCM round-trips and refuses a short nonce; SHA-384 is the hash.
#[test]
fn aead_and_hash() -> TestResult {
    let key = [9u8; 32];
    let nonce = [1u8; 12];
    let ct = ScpMlsCrypto.aead_encrypt(AeadType::Aes256Gcm, &key, b"data", &nonce, b"aad")?;
    assert_eq!(
        ScpMlsCrypto.aead_decrypt(AeadType::Aes256Gcm, &key, &ct, &nonce, b"aad")?,
        b"data"
    );
    assert!(
        ScpMlsCrypto
            .aead_encrypt(AeadType::Aes256Gcm, &key, b"data", &nonce[..11], b"aad")
            .is_err()
    );
    assert!(
        ScpMlsCrypto
            .aead_encrypt(AeadType::Aes128Gcm, &key[..16], b"data", &nonce, b"aad")
            .is_err()
    );
    assert_eq!(ScpMlsCrypto.hash(HashType::Sha2_384, b"")?.len(), 48);
    assert!(ScpMlsCrypto.hash(HashType::Sha2_256, b"").is_err());
    Ok(())
}

/// HKDF-SHA384 extract and expand and HMAC-SHA384 give the bytes `hkdf` 0.12
/// and `hmac` 0.12 give, at every block boundary, with an empty and a long
/// salt and a key longer than the block; a short PRK and an output past
/// `255 · Nh` are refused.
#[test]
fn hkdf_and_hmac_match_rfc_5869_and_2104() -> TestResult {
    use hmac::Mac as _;
    let ikm = [0x0b_u8; 22];
    for salt in [&[][..], &[0x5a; 13][..], &[0x77; 200][..]] {
        let prk = ScpMlsCrypto.hkdf_extract(HashType::Sha2_384, salt, &ikm)?;
        let (expected, hk) = hkdf::Hkdf::<sha2::Sha384>::extract(Some(salt), &ikm);
        assert!(prk.as_slice() == expected.as_slice(), "extract differs");
        for len in [0, 1, 32, 47, 48, 49, 96, 100, 255 * 48] {
            let okm = ScpMlsCrypto.hkdf_expand(HashType::Sha2_384, prk.as_slice(), b"info", len)?;
            let mut reference = vec![0u8; len];
            hk.expand(b"info", &mut reference)
                .map_err(|_| "reference expand refused")?;
            assert!(
                okm.as_slice() == reference.as_slice(),
                "expand differs at {len}"
            );
        }
        assert!(
            ScpMlsCrypto
                .hkdf_expand(HashType::Sha2_384, prk.as_slice(), b"info", 255 * 48 + 1)
                .is_err()
        );
        let tag = ScpMlsCrypto.hmac(HashType::Sha2_384, salt, b"message")?;
        let mut mac = <hmac::Hmac<sha2::Sha384> as hmac::Mac>::new_from_slice(salt)?;
        mac.update(b"message");
        assert!(
            tag.as_slice() == mac.finalize().into_bytes().as_slice(),
            "hmac differs"
        );
    }
    assert!(
        ScpMlsCrypto
            .hkdf_expand(HashType::Sha2_384, &[1; 47], b"info", 32)
            .is_err()
    );
    assert!(
        ScpMlsCrypto
            .hkdf_extract(HashType::Sha2_256, b"", &ikm)
            .is_err()
    );
    Ok(())
}
