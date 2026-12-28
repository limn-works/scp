//! Tests of the leaf view of the §9.5.2 attestation (`09-security-model.md`):
//! preimage fields 1 to 5 read from the leaf, fields 6 to 10 and the
//! signature from the 7,482-byte `0xFF03` body, signed by a composite key
//! over the whole preimage (§9.5). The body codec's own tests are in
//! `keypackage_attestation/composite/tests.rs`.

use scp_clock::SystemClock;
use scp_crypto::composite::CompositeSigningKey;
use sha2::{Digest as _, Sha256};

use super::*;
use crate::keypackage_attestation::composite::{ACTIVE_KEY_PACKAGE_BODY_LEN, LeafLifetime};
use crate::test_signing::{Forgery, composite_key, sign};
use crate::test_wrapping::{wrapping_key, wrapping_key_for};

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// The fixture leaf attester of §25.1.
const IDENTIFIER: &str = "scp:gomjxlxjt4kesb5fghb6tpykrvhsxdduwwlo3uwgmvh2jhoqvjyq";

/// The ten fields over fixed keys of the `0xF014` sizes, attested under
/// `key` in `role`, with the binding byte of a `key_package` leaf.
fn unsigned(
    role: LeafRole,
    key: &CompositeSigningKey,
) -> Result<UnsignedLeafAttestation, Box<dyn std::error::Error>> {
    let hpke = |byte: u8| -> Result<[u8; HPKE_KEY_LEN], Box<dyn std::error::Error>> {
        Ok(*scp_crypto::mlkem1024p384::derive_key_pair(&[byte; 32])?
            .public_key()
            .as_bytes())
    };
    Ok(UnsignedLeafAttestation {
        identifier: IDENTIFIER.parse()?,
        leaf_signature_key: *composite_key()?.public_key().as_bytes(),
        leaf_encryption_key: hpke(0x33)?,
        init_key_binding: InitKeyBinding::KeyPackage {
            init_key_hash: Sha256::digest(hpke(0x11)?).into(),
        },
        wrapping_key: wrapping_key(0x22),
        role,
        active_key: key.public_key(),
        issued_at: 1_700_000_000,
        expires_at: 1_700_086_400,
    })
}

/// `unsigned` signed by `key` over its preimage in its role's context.
fn signed_by(
    unsigned: UnsignedLeafAttestation,
    key: &CompositeSigningKey,
) -> Result<LeafAttestation, Box<dyn std::error::Error>> {
    let signature = sign(
        key,
        &unsigned.signing_preimage(),
        unsigned.signing_context(),
    )?;
    Ok(unsigned.with_signature(signature))
}

/// The leaf view's preimage is the body's: [`signing_preimage_of`] over the
/// leaf's fields and the body's, so the leaf view and the `KeyPackage`
/// verifier sign and check one byte string. Field 5 is the 1,665-byte
/// wrapping key.
#[test]
fn preimage_is_the_composite_preimage_of_the_leaf() -> TestResult {
    let key = composite_key()?;
    let attestation = signed_by(unsigned(LeafRole::Active, &key)?, &key)?;
    let did = attestation.identifier.to_string();
    let leaf = AttestedLeaf {
        did: &did,
        leaf_signature_key: &attestation.leaf_signature_key,
        leaf_encryption_key: &attestation.leaf_encryption_key,
        wrapping_key: attestation.wrapping_key.as_bytes(),
    };
    let preimage = attestation.signing_preimage();
    assert_eq!(preimage, attestation.body().signing_preimage(&leaf));
    let field_5 = 30 + 4 + did.len() + SIGNATURE_KEY_LEN + HPKE_KEY_LEN + 32;
    assert_eq!(
        &preimage[field_5..field_5 + WRAPPING_KEY_SIZE],
        attestation.wrapping_key.as_bytes().as_slice()
    );
    Ok(())
}

/// An `#active` body is 7,482 bytes and decodes back to the fields the
/// leaf view holds; a `#host` body round-trips too.
#[test]
fn body_round_trips_in_both_roles() -> TestResult {
    for role in [LeafRole::Active, LeafRole::Host] {
        let key = composite_key()?;
        let attestation = signed_by(unsigned(role, &key)?, &key)?;
        let body = attestation.to_extension_body();
        if role == LeafRole::Active {
            assert_eq!(body.len(), ACTIVE_KEY_PACKAGE_BODY_LEN);
        }
        assert_eq!(CompositeAttestation::from_body(&body)?, attestation.body());
    }
    Ok(())
}

/// In each role, `forgery` is refused, and the key's genuine signature
/// verifies (PQ-014 criterion 1).
fn verify_signature_refuses(forgery: Forgery) -> TestResult {
    for role in [LeafRole::Active, LeafRole::Host] {
        let key = composite_key()?;
        let unsigned = unsigned(role, &key)?;
        let preimage = unsigned.signing_preimage();
        let forged = unsigned.clone().with_signature(forgery.sign(
            &key,
            &preimage,
            unsigned.signing_context(),
        )?);
        assert_eq!(
            forged.verify_signature(),
            Err(LeafSignatureInvalid),
            "{role:?} {forgery:?}"
        );
        assert_eq!(signed_by(unsigned, &key)?.verify_signature(), Ok(()));
    }
    Ok(())
}

/// In each role, a signature over the SHA-256 of the preimage is refused.
#[test]
fn verify_signature_refuses_signature_over_digest() -> TestResult {
    verify_signature_refuses(Forgery::OverDigest)
}

/// In each role, a signature under another role's context string is refused.
#[test]
fn verify_signature_refuses_signature_under_other_context_string() -> TestResult {
    verify_signature_refuses(Forgery::OtherContext)
}

/// In each role, a signature whose P-384 part alone verifies is refused.
#[test]
fn verify_signature_refuses_signature_p384_part_only() -> TestResult {
    verify_signature_refuses(Forgery::P384Only)
}

/// A signature by another key is refused: the attestation verifies only
/// under the `active_key` it carries.
#[test]
fn verify_signature_refuses_another_keys_signature() -> TestResult {
    let key = composite_key()?;
    let unsigned = unsigned(LeafRole::Active, &key)?;
    let signature = sign(
        &composite_key()?,
        &unsigned.signing_preimage(),
        SignatureContext::Active,
    )?;
    assert_eq!(
        unsigned.with_signature(signature).verify_signature(),
        Err(LeafSignatureInvalid)
    );
    Ok(())
}

/// A leaf field the body does not carry is bound through the signature: an
/// attestation whose wrapping key, encryption key or identifier is not the
/// one signed fails `verify_signature`.
#[test]
fn a_leaf_field_other_than_the_signed_one_fails_the_signature() -> TestResult {
    let key = composite_key()?;
    let genuine = signed_by(unsigned(LeafRole::Active, &key)?, &key)?;
    let mut other_wrapping = genuine.clone();
    other_wrapping.wrapping_key = wrapping_key(0x23);
    let mut other_encryption = genuine.clone();
    other_encryption.leaf_encryption_key[0] ^= 1;
    let mut other_identifier = genuine;
    other_identifier.identifier = Identifier::from_bytes([0x5A; 32]);
    for (what, attestation) in [
        ("wrapping_key", other_wrapping),
        ("encryption_key", other_encryption),
        ("identifier", other_identifier),
    ] {
        assert_eq!(
            attestation.verify_signature(),
            Err(LeafSignatureInvalid),
            "{what}"
        );
    }
    Ok(())
}

/// The unsigned form and the attestation it signs into share one preimage,
/// and each role signs under its own context string.
#[test]
fn unsigned_and_signed_forms_share_the_preimage() -> TestResult {
    let key = composite_key()?;
    for (role, context) in [
        (LeafRole::Active, SignatureContext::Active),
        (LeafRole::Host, SignatureContext::Host),
    ] {
        let unsigned = unsigned(role, &key)?;
        assert_eq!(unsigned.signing_context(), context);
        let preimage = unsigned.signing_preimage();
        assert_eq!(signed_by(unsigned, &key)?.signing_preimage(), preimage);
    }
    Ok(())
}

/// `extract` returns `None` for a leaf with no `0xFF03`, and on a
/// `KeyPackage` the attested mint made it reads the leaf's keys and its
/// 1,665-byte `0xFF01` value, equals the mint's attestation, and verifies
/// as a tree leaf.
#[tokio::test]
async fn extract_reads_the_leaf_and_its_body() -> TestResult {
    let credential = crate::credential::ScpCredential::new(
        "did:dht:z6Mkextract".to_owned(),
        None,
        scp_did::SigningKeyId::Active,
    )?;
    let (bare, _signer, _provider) = crate::group::generate_key_package(
        &credential,
        &wrapping_key_for(&credential.did),
        &SystemClock,
    )?;
    assert_eq!(
        LeafAttestation::extract(bare.key_package().leaf_node()),
        Ok(None)
    );

    let identifier: Identifier = IDENTIFIER.parse()?;
    let wrapping = wrapping_key_for(IDENTIFIER);
    let signer = composite_key()?;
    let minted =
        crate::attested_mint::mint_attested_key_package(crate::attested_mint::KeyPackageMint {
            identifier: &identifier,
            wrapping_key: &wrapping,
            clock: &SystemClock,
            signer: &signer,
        })
        .await?;
    let leaf = minted.bundle.key_package().leaf_node();
    let attestation = LeafAttestation::extract(leaf)?.ok_or("leaf carries no attestation")?;
    assert_eq!(attestation, minted.attestation);
    assert_eq!(attestation.wrapping_key, wrapping);
    assert_eq!(
        attestation.leaf_signature_key.as_slice(),
        leaf.signature_key().as_slice()
    );
    let lifetime = minted.bundle.key_package().life_time();
    attestation.verify(LeafSource::KeyPackageInTree {
        lifetime: LeafLifetime {
            not_before: lifetime.not_before(),
            not_after: lifetime.not_after(),
        },
    })?;
    Ok(())
}
