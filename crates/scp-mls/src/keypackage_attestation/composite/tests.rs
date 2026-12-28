use scp_crypto::composite::CompositeSigningKey;
use scp_crypto::mlkem1024p384::derive_key_pair;
use scp_crypto::seed::CompositeSeed;
use zeroize::Zeroizing;

use super::*;

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// The `Lifetime` of the fixture's `key_package` leaf, which every
/// attestation here signs as its window.
const LIFETIME: LeafLifetime = LeafLifetime {
    not_before: 1_700_000_000,
    not_after: 1_700_086_400,
};

/// The fixed keys of one attested leaf, and the identity key that signs.
struct Fixture {
    identity: CompositeSigningKey,
    leaf_signature_key: [u8; PUBLIC_KEY_LEN],
    leaf_encryption_key: [u8; HPKE_PUBLIC_KEY_LEN],
    init_key: [u8; HPKE_PUBLIC_KEY_LEN],
    wrapping_key: [u8; HPKE_PUBLIC_KEY_LEN],
}

fn hpke_public(byte: u8) -> Result<[u8; HPKE_PUBLIC_KEY_LEN], Box<dyn std::error::Error>> {
    Ok(*derive_key_pair(&[byte; 32])?.public_key().as_bytes())
}

fn fixture() -> Result<Fixture, Box<dyn std::error::Error>> {
    let identity = CompositeSeed::from_bytes(&Zeroizing::new([0x11; 32]))?.signing_key()?;
    let leaf = CompositeSeed::from_bytes(&Zeroizing::new([0x22; 32]))?.signing_key()?;
    Ok(Fixture {
        identity,
        leaf_signature_key: *leaf.public_key().as_bytes(),
        leaf_encryption_key: hpke_public(0x33)?,
        init_key: hpke_public(0x44)?,
        wrapping_key: hpke_public(0x55)?,
    })
}

impl Fixture {
    const fn leaf(&self) -> AttestedLeaf<'_> {
        AttestedLeaf {
            did: "scp:gomjxlxjt4kesb5fghb6tpykrvhsxdduwwlo3uwgmvh2jhoqvjyq",
            leaf_signature_key: &self.leaf_signature_key,
            leaf_encryption_key: &self.leaf_encryption_key,
            wrapping_key: &self.wrapping_key,
        }
    }

    /// A signed attestation of [`Self::leaf`] under `binding` and `role`.
    fn signed(
        &self,
        role: LeafRole,
        binding: InitKeyBinding,
    ) -> Result<CompositeAttestation, Box<dyn std::error::Error>> {
        let mut attestation = CompositeAttestation {
            role,
            active_key: self.identity.public_key(),
            issued_at: 1_700_000_000,
            expires_at: 1_700_086_400,
            init_key_binding: binding,
            signature: ScpSignature::decode(&[0; SCP_SIGNATURE_BYTES])?,
        };
        let signature = self.identity.sign(
            &attestation.signing_preimage(&self.leaf()),
            role_context(role),
        )?;
        attestation.signature = ScpSignature::from_composite(&signature)?;
        Ok(attestation)
    }

    fn key_package_binding(&self) -> InitKeyBinding {
        InitKeyBinding::KeyPackage {
            init_key_hash: Sha256::digest(self.init_key).into(),
        }
    }
}

/// A `#active` `key_package` body is the 7,482 bytes §9.5.2 fixes, holds no
/// key of the leaf, and decodes to itself.
#[test]
fn active_key_package_body_is_7482_bytes_and_round_trips() -> TestResult {
    let f = fixture()?;
    let attestation = f.signed(LeafRole::Active, f.key_package_binding())?;
    let body = attestation.to_body();
    assert_eq!(body.len(), 7_482);
    for key in [
        &f.leaf_signature_key[..],
        &f.leaf_encryption_key[..],
        &f.init_key[..],
        &f.wrapping_key[..],
    ] {
        assert!(!body.windows(key.len()).any(|w| w == key));
    }
    assert_eq!(CompositeAttestation::from_body(&body)?, attestation);
    Ok(())
}

/// Preimage field 4 is `SHA-256(init_key)` on a `key_package` leaf and
/// `SHA-256(leaf_encryption_key)` on an `update` leaf, at the offset after
/// fields 1 to 3.
#[test]
fn preimage_field_4_is_the_init_key_hash() -> TestResult {
    let f = fixture()?;
    let at =
        SCP_KEYPACKAGE_ATTESTATION_DOMAIN.len() + 4 + 56 + PUBLIC_KEY_LEN + HPKE_PUBLIC_KEY_LEN;
    let kp = f.signed(LeafRole::Active, f.key_package_binding())?;
    let preimage = kp.signing_preimage(&f.leaf());
    assert_eq!(
        preimage.len(),
        30 + 60 + 2689 + 1665 + 32 + 1665 + 11 + 2689 + 1 + 16
    );
    let init_hash: [u8; 32] = Sha256::digest(f.init_key).into();
    assert_eq!(preimage[at..at + 32], init_hash);
    let update = f.signed(LeafRole::Active, InitKeyBinding::LeafOnly)?;
    let enc_hash: [u8; 32] = Sha256::digest(f.leaf_encryption_key).into();
    assert_eq!(update.signing_preimage(&f.leaf())[at..at + 32], enc_hash);
    assert_eq!(update.to_body().len(), 7_482 - 32);
    Ok(())
}

/// A signed attestation verifies for its leaf on an Add, in the tree, and
/// for a `#host` context leaf.
#[test]
fn signed_attestation_verifies() -> TestResult {
    let f = fixture()?;
    let kp = f.signed(LeafRole::Active, f.key_package_binding())?;
    kp.verify(
        &f.leaf(),
        LeafSource::KeyPackageAdd {
            init_key: &f.init_key,
            lifetime: LIFETIME,
        },
    )?;
    kp.verify(
        &f.leaf(),
        LeafSource::KeyPackageInTree { lifetime: LIFETIME },
    )?;
    let host = f.signed(LeafRole::Host, InitKeyBinding::LeafOnly)?;
    host.verify(&f.leaf(), LeafSource::UpdateOrCommit)?;
    Ok(())
}

/// A substituted leaf key, a changed role and a binding that does not match
/// the leaf source are each refused.
#[test]
fn substitution_and_binding_mismatch_are_refused() -> TestResult {
    use CompositeAttestationVerifyError as E;
    let f = fixture()?;
    let kp = f.signed(LeafRole::Active, f.key_package_binding())?;
    let other = hpke_public(0x66)?;
    let swapped = AttestedLeaf {
        wrapping_key: &other,
        ..f.leaf()
    };
    assert_eq!(
        kp.verify(
            &swapped,
            LeafSource::KeyPackageInTree { lifetime: LIFETIME }
        ),
        Err(E::SignatureInvalid)
    );
    let mut as_host = kp.clone();
    as_host.role = LeafRole::Host;
    assert_eq!(
        as_host.verify(
            &f.leaf(),
            LeafSource::KeyPackageInTree { lifetime: LIFETIME }
        ),
        Err(E::SignatureInvalid)
    );
    assert_eq!(
        kp.verify(&f.leaf(), LeafSource::UpdateOrCommit),
        Err(E::BindingMismatch)
    );
    let update = f.signed(LeafRole::Active, InitKeyBinding::LeafOnly)?;
    assert_eq!(
        update.verify(
            &f.leaf(),
            LeafSource::KeyPackageInTree { lifetime: LIFETIME }
        ),
        Err(E::BindingMismatch)
    );
    Ok(())
}

/// Check 7 refuses an Add whose `KeyPackage` `init_key` is not the hashed
/// one, and check 8 one whose `init_key` is the leaf's `encryption_key`.
#[test]
fn add_time_checks_7_and_8() -> TestResult {
    use CompositeAttestationVerifyError as E;
    let f = fixture()?;
    let kp = f.signed(LeafRole::Active, f.key_package_binding())?;
    let other = hpke_public(0x66)?;
    assert_eq!(
        kp.verify(
            &f.leaf(),
            LeafSource::KeyPackageAdd {
                init_key: &other,
                lifetime: LIFETIME,
            }
        ),
        Err(E::InitKeyMismatch)
    );
    let same = f.signed(
        LeafRole::Active,
        InitKeyBinding::KeyPackage {
            init_key_hash: Sha256::digest(f.leaf_encryption_key).into(),
        },
    )?;
    assert_eq!(
        same.verify(
            &f.leaf(),
            LeafSource::KeyPackageAdd {
                init_key: &f.leaf_encryption_key,
                lifetime: LIFETIME,
            }
        ),
        Err(E::InitKeyEqualsEncryptionKey)
    );
    Ok(())
}

/// The decoder refuses a truncated body, trailing bytes, an algorithm byte
/// other than `0x01`, an unknown binding byte and an unknown role.
#[test]
fn decoder_refuses_malformed_bodies() -> TestResult {
    use CompositeAttestationDecodeError as E;
    let f = fixture()?;
    let body = f
        .signed(LeafRole::Active, f.key_package_binding())?
        .to_body();
    assert!(matches!(
        CompositeAttestation::from_body(&body[..body.len() - 1]),
        Err(E::Truncated {
            part: CompositeAttestationPart::Signature
        })
    ));
    let mut longer = body.clone();
    longer.push(0);
    assert_eq!(
        CompositeAttestation::from_body(&longer),
        Err(E::TrailingBytes { extra: 1 })
    );
    let algorithm_at = 11 + PUBLIC_KEY_LEN;
    let mut algorithm = body.clone();
    algorithm[algorithm_at] = 0x02;
    assert_eq!(
        CompositeAttestation::from_body(&algorithm),
        Err(E::AlgorithmUnsupported { byte: 0x02 })
    );
    let mut binding = body.clone();
    binding[algorithm_at + 17] = 0x02;
    assert_eq!(
        CompositeAttestation::from_body(&binding),
        Err(E::BindingUnknown { byte: 0x02 })
    );
    let mut role = body;
    role[5] = b'b';
    assert_eq!(CompositeAttestation::from_body(&role), Err(E::RoleUnknown));
    Ok(())
}

/// `N` bytes of SHA-256(`SCP test vector <name>` ‖ BE32(i)), i = 0, 1, …
fn fixture_expand<const N: usize>(name: &str) -> [u8; N] {
    let mut out = [0u8; N];
    for (i, chunk) in out.chunks_mut(32).enumerate() {
        let digest = Sha256::new()
            .chain_update(b"SCP test vector ")
            .chain_update(name.as_bytes())
            .chain_update(u32::try_from(i).unwrap_or(u32::MAX).to_be_bytes())
            .finalize();
        chunk.copy_from_slice(&digest[..chunk.len()]);
    }
    out
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// `25-test-vectors.md` §25.23 Vector 37: the preimage and the body head of
/// the composite attestation the vector's inputs give, and a body signed
/// under `active_key` that verifies and decodes back.
#[test]
fn vector_37_preimage_and_body_match_spec_25() -> TestResult {
    let leaf_key = CompositeSeed::from_bytes(&Zeroizing::new([0x44; 32]))?.signing_key()?;
    let active = CompositeSeed::from_bytes(&Zeroizing::new([0x55; 32]))?.signing_key()?;
    let leaf_signature_key = *leaf_key.public_key().as_bytes();
    let leaf_encryption_key = fixture_expand::<HPKE_PUBLIC_KEY_LEN>("leaf encryption key");
    let init_key = fixture_expand::<HPKE_PUBLIC_KEY_LEN>("init key");
    let wrapping_key = fixture_expand::<HPKE_PUBLIC_KEY_LEN>("wrapping key");
    assert_eq!(
        sha256_hex(&leaf_signature_key),
        "b9cc25fcd33dab30b8bc227bbcf82334d74e68e90918291e4216b9310c005ae3"
    );
    assert_eq!(
        sha256_hex(active.public_key().as_bytes()),
        "d18abbd6e2438dbe70d62703de680f0853c3d83cb2dd8214a098a4741b254e6d"
    );
    assert_eq!(
        sha256_hex(&leaf_encryption_key),
        "953ab463fc04ed9703a2747813967e797ba7255d2a08afad7d4bad992a52979f"
    );
    assert_eq!(
        sha256_hex(&wrapping_key),
        "3af651d256352d514227886ee3bd7c950fc18daf6893fb9c968d075765ae9d2a"
    );
    let init_key_hash: [u8; INIT_KEY_HASH_LEN] = Sha256::digest(init_key).into();
    assert_eq!(
        hex::encode(init_key_hash),
        "f453703d3dc1cfc32f763b67400f59f2c98da1bce9fcefacf3259bb429fb9a5a"
    );
    let leaf = AttestedLeaf {
        did: "scp:gomjxlxjt4kesb5fghb6tpykrvhsxdduwwlo3uwgmvh2jhoqvjyq",
        leaf_signature_key: &leaf_signature_key,
        leaf_encryption_key: &leaf_encryption_key,
        wrapping_key: &wrapping_key,
    };
    let mut attestation = CompositeAttestation {
        role: LeafRole::Active,
        active_key: active.public_key(),
        issued_at: 1_700_000_000,
        expires_at: 1_700_086_400,
        init_key_binding: InitKeyBinding::KeyPackage { init_key_hash },
        signature: ScpSignature::decode(&[0; SCP_SIGNATURE_BYTES])?,
    };
    let preimage = attestation.signing_preimage(&leaf);
    assert_eq!(preimage.len(), 8_858);
    assert_eq!(
        sha256_hex(&preimage),
        "2a8fae23a2c4a50615925f1f069bf8695080fe6e02faf772b5f7d6aaea9c9c53"
    );
    let signature = active.sign(&preimage, SignatureContext::Active)?;
    attestation.signature = ScpSignature::from_composite(&signature)?;
    let body = attestation.to_body();
    assert_eq!(body.len(), 7_482);
    let head = &body[..body.len() - SCP_SIGNATURE_BYTES];
    assert_eq!(head.len(), 2_750);
    assert_eq!(
        sha256_hex(head),
        "bca6edbc1ba714fa5710a93b9d1d1f4a397b7a736480e8c416a3e70dcc6be37b"
    );
    assert_eq!(
        hex::encode(&head[head.len() - 60..]),
        "55c86371a370a81eaa1701000000006553f100000000006555428001f453703d3dc1cfc32f763b67400f59f2c98da1bce9fcefacf3259bb429fb9a5a"
    );
    let decoded = CompositeAttestation::from_body(&body)?;
    assert_eq!(decoded, attestation);
    decoded.verify(
        &leaf,
        LeafSource::KeyPackageAdd {
            init_key: &init_key,
            lifetime: LIFETIME,
        },
    )?;
    Ok(())
}

/// A signature over SHA-256 of the preimage, not the preimage itself, is
/// refused (§9.5: a §9.5.1 structure signs its whole preimage).
#[test]
fn a_signature_over_the_preimage_hash_is_refused() -> TestResult {
    let f = fixture()?;
    let mut attestation = f.signed(LeafRole::Active, f.key_package_binding())?;
    let digest = Sha256::digest(attestation.signing_preimage(&f.leaf()));
    let signature = f.identity.sign(&digest, SignatureContext::Active)?;
    attestation.signature = ScpSignature::from_composite(&signature)?;
    assert_eq!(
        attestation.verify(
            &f.leaf(),
            LeafSource::KeyPackageInTree { lifetime: LIFETIME }
        ),
        Err(CompositeAttestationVerifyError::SignatureInvalid)
    );
    Ok(())
}

/// Check 11 refuses a `key_package` attestation whose window is not the
/// leaf's `Lifetime`, and check 12 one whose window exceeds the maximum or
/// runs backwards.
#[test]
fn checks_11_to_13_bind_the_window() -> TestResult {
    use CompositeAttestationVerifyError as E;
    let f = fixture()?;
    let kp = f.signed(LeafRole::Active, f.key_package_binding())?;
    for lifetime in [
        LeafLifetime {
            not_before: LIFETIME.not_before - 3_600,
            ..LIFETIME
        },
        LeafLifetime {
            not_after: LIFETIME.not_after + 1,
            ..LIFETIME
        },
    ] {
        assert_eq!(
            kp.verify(&f.leaf(), LeafSource::KeyPackageInTree { lifetime }),
            Err(E::LifetimeMismatch)
        );
        assert_eq!(
            kp.verify(
                &f.leaf(),
                LeafSource::KeyPackageAdd {
                    init_key: &f.init_key,
                    lifetime,
                }
            ),
            Err(E::LifetimeMismatch)
        );
    }
    let mut long = kp.clone();
    long.expires_at = long.issued_at + MAX_KEYPACKAGE_ATTESTATION_LIFETIME + 1;
    assert_eq!(
        long.verify(&f.leaf(), LeafSource::UpdateOrCommit),
        Err(E::LifetimeTooLong)
    );
    let mut longest = kp.clone();
    longest.expires_at = longest.issued_at + MAX_KEYPACKAGE_ATTESTATION_LIFETIME;
    assert_ne!(
        longest.verify(&f.leaf(), LeafSource::UpdateOrCommit),
        Err(E::LifetimeTooLong)
    );
    // Check 13: a window of zero, or one that runs backwards, is refused by
    // every verifier, on a leaf check 11 does not bind.
    for expires_at in [kp.issued_at, kp.issued_at - 1] {
        let mut empty = kp.clone();
        empty.expires_at = expires_at;
        assert_eq!(
            empty.verify(&f.leaf(), LeafSource::UpdateOrCommit),
            Err(E::WindowNotPositive)
        );
    }
    Ok(())
}
