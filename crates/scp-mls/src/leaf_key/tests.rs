use super::*;

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// A seed rebuilds the same 2,689-byte public key, and the pair decodes
/// from its stored form.
#[test]
fn seed_rebuilds_the_key_and_the_form_round_trips() -> TestResult {
    let signer = LeafSigner::generate()?;
    assert_eq!(signer.public().len(), LEAF_SIGNATURE_KEY_LEN);
    let again = LeafSigner::from_seed(signer.seed())?;
    assert_eq!(again.public(), signer.public());
    let bytes = rmp_serde::to_vec_named(&signer)?;
    let encoded = signer.encode()?;
    assert!(
        encoded.as_slice() == bytes.as_slice(),
        "encode differs from the serde form"
    );
    assert_eq!(
        encoded.capacity(),
        encoded.len(),
        "the buffer was not sized to the form"
    );
    assert_eq!(LeafSigner::decode(&bytes)?.public(), signer.public());
    let decoded: LeafSigner = rmp_serde::from_slice(&bytes)?;
    assert_eq!(decoded.public(), signer.public());
    Ok(())
}

/// `from_raw` refuses another scheme, a seed of another length, a public key
/// of another length and a public key the seed does not derive; the
/// all-zero seed is refused.
#[test]
fn from_raw_refuses_each_defect() -> TestResult {
    let signer = LeafSigner::generate()?;
    let other = LeafSigner::generate()?;
    let seed = signer.seed().to_vec();
    let defect =
        |scheme, private: &[u8], public: &[u8]| match LeafSigner::from_raw(scheme, private, public)
        {
            Err(MlsError::InvalidSigner(d)) => Some(d),
            _ => None,
        };
    assert!(matches!(
        defect(SignatureScheme::ED25519, &seed, signer.public()),
        Some(SignerDefect::WrongScheme { .. })
    ));
    assert_eq!(
        defect(LEAF_SIGNATURE_SCHEME, &seed[..31], signer.public()),
        Some(SignerDefect::PrivateKeyLength(31))
    );
    assert_eq!(
        defect(LEAF_SIGNATURE_SCHEME, &seed, &signer.public()[..65]),
        Some(SignerDefect::PublicKeyLength(65))
    );
    assert_eq!(
        defect(LEAF_SIGNATURE_SCHEME, &seed, other.public()),
        Some(SignerDefect::PublicKeyMismatch)
    );
    assert!(matches!(
        LeafSigner::from_seed(&Zeroizing::new([0; SEED_LEN])),
        Err(MlsError::InvalidSigner(SignerDefect::Seed(_)))
    ));
    LeafSigner::from_raw(LEAF_SIGNATURE_SCHEME, &seed, signer.public())?;
    Ok(())
}

/// An MLS signature verifies under the empty context and not under the
/// leaf's §9.5.1 context, and the `Debug` output names no seed byte.
#[test]
fn mls_signature_uses_the_empty_context() -> TestResult {
    let signer = LeafSigner::from_seed(&Zeroizing::new([0x42; SEED_LEN]))?;
    let signature = signer.sign(b"SignContent").map_err(|e| format!("{e:?}"))?;
    verify_leaf_signature(signer.public(), b"SignContent", &signature)?;
    let key = CompositePublicKey::from_bytes(signer.public())?;
    assert!(composite::verify(&key, b"SignContent", SignatureContext::Leaf, &signature).is_err());
    let debug = format!("{signer:?}");
    assert!(!debug.contains("42, 42"));
    assert!(!debug.contains("seed"));
    Ok(())
}
