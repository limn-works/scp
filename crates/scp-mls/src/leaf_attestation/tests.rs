//! Tests of the ten-field P-256 leaf attestation codec
//! (`09-security-model.md` §9.5.2) over leaf keys of the `0xF014` sizes.

use openmls::prelude::{Extension, Extensions, LeafNode, UnknownExtension};
use scp_crypto::p256::{P256SecretKey, SeedLabel, sign_prehash_rfc6979};

use super::*;

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// The fixture leaf attester of §25.1.
const IDENTIFIER: &str = "scp:gomjxlxjt4kesb5fghb6tpykrvhsxdduwwlo3uwgmvh2jhoqvjyq";

/// Offset of field 2 in a body: field 1 is `BE32(56) ‖ 56 bytes`.
const KEYS_OFFSET: usize = 4 + IDENTIFIER_TEXT_LEN;

/// Offset of field 5 in a body.
const WRAPPING_OFFSET: usize = KEYS_OFFSET + SIGNATURE_KEY_LEN + 2 * HPKE_KEY_LEN;

/// Offset of field 6 in a body.
const ROLE_OFFSET: usize = WRAPPING_OFFSET + POINT_LEN;

/// Offset of field 7 in an `#active` body: the four keys, then
/// `BE32(7) ‖ "#active"`.
const ACTIVE_KEY_OFFSET: usize = ROLE_OFFSET + 4 + 7;

fn array<const N: usize>(hex_text: &str) -> Result<[u8; N], Box<dyn std::error::Error>> {
    <[u8; N]>::try_from(hex::decode(hex_text)?.as_slice()).map_err(|_| "wrong length".into())
}

/// The reference P-256 key of §25.2.
fn reference_key() -> Result<P256SecretKey, Box<dyn std::error::Error>> {
    Ok(P256SecretKey::from_scalar_bytes(&array::<32>(
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
    )?)?)
}

/// An attestation over fixed keys of the `0xF014` sizes, signed under the
/// §25.2 reference key.
fn fixture() -> Result<LeafAttestation, Box<dyn std::error::Error>> {
    let composite =
        scp_crypto::seed::CompositeSeed::from_bytes(&zeroize::Zeroizing::new([0x01; 32]))?
            .signing_key()?;
    let hpke = |byte: u8| -> Result<[u8; HPKE_KEY_LEN], Box<dyn std::error::Error>> {
        Ok(*scp_crypto::mlkem1024p384::derive_key_pair(&[byte; 32])?
            .public_key()
            .as_bytes())
    };
    let key = reference_key()?;
    let mut attestation = LeafAttestation {
        identifier: IDENTIFIER.parse()?,
        leaf_signature_key: *composite.public_key().as_bytes(),
        leaf_encryption_key: hpke(0x33)?,
        init_key: hpke(0x11)?,
        wrapping_key: P256SecretKey::from_seed(SeedLabel::TestVectorKey, &[0x22; 32])
            .public_key()
            .to_uncompressed(),
        role: LeafRole::Active,
        active_key: key.public_key().to_compressed(),
        active_key_algorithm: KeyAlgorithm::EcdsaP256Sha256,
        issued_at: 1_700_000_000,
        expires_at: 1_700_086_400,
        signature: [0; SIGNATURE_LEN],
    };
    attestation.signature = sign_prehash_rfc6979(&key, &attestation.signing_hash())?;
    Ok(attestation)
}

/// The fixture's fields re-signed under a key generated for the test, with
/// `role`.
fn signed(role: LeafRole) -> Result<LeafAttestation, Box<dyn std::error::Error>> {
    let key = P256SecretKey::from_seed(SeedLabel::TestVectorKey, &rand::random());
    let mut attestation = fixture()?;
    attestation.role = role;
    attestation.active_key = key.public_key().to_compressed();
    attestation.signature = sign_prehash_rfc6979(&key, &attestation.signing_hash())?;
    Ok(attestation)
}

/// The preimage is the separator then the body's fields, the body ends
/// in the signature, and the signature verifies under `active_key`.
#[test]
fn ten_field_layout_and_signature() -> TestResult {
    let attestation = fixture()?;
    let preimage = attestation.signing_preimage();
    let fields = 60 + 2689 + 1665 + 1665 + 65 + 11 + 33 + 1 + 16;
    assert_eq!(preimage.len(), 30 + fields);
    let body = attestation.to_extension_body();
    assert_eq!(body.len(), fields + 64);
    assert_eq!(&body[..fields], &preimage[30..]);
    assert_eq!(&body[fields..], &attestation.signature);
    assert_eq!(attestation.verify_signature(), Ok(()));
    Ok(())
}

/// An `#active` and a `#host` attestation each decode to themselves, so
/// an encoder that drops field 7 or 8 fails here.
#[test]
fn ten_field_body_round_trips() -> TestResult {
    for role in [LeafRole::Active, LeafRole::Host] {
        let attestation = signed(role)?;
        let decoded = LeafAttestation::from_extension_body(&attestation.to_extension_body())?;
        assert_eq!(decoded, attestation);
        assert_eq!(decoded.verify_signature(), Ok(()));
        assert_eq!(
            decoded.attested_key(),
            AttestedKey {
                identifier: &attestation.identifier,
                active_key: &attestation.active_key,
                active_key_algorithm: 0x01,
            }
        );
    }
    Ok(())
}

/// Every algorithm byte but `0x01` is refused with the byte it carries.
#[test]
fn every_algorithm_byte_but_0x01_is_refused() -> TestResult {
    let body = fixture()?.to_extension_body();
    let offset = ACTIVE_KEY_OFFSET + COMPRESSED_POINT_LEN;
    assert_eq!(body.get(offset), Some(&0x01));
    let mut refused = 0;
    for byte in (0..=u8::MAX).filter(|b| *b != 0x01) {
        let mut changed = body.clone();
        changed[offset] = byte;
        assert_eq!(
            LeafAttestation::from_extension_body(&changed),
            Err(LeafAttestationDecodeError::AlgorithmUnsupported { byte })
        );
        refused += 1;
    }
    assert_eq!(refused, 255);
    Ok(())
}

/// A body cut at each of the 33 offsets inside `active_key` is refused as
/// truncated there, never padded.
#[test]
fn body_truncated_inside_active_key_is_refused() -> TestResult {
    let body = fixture()?.to_extension_body();
    for cut in 0..COMPRESSED_POINT_LEN {
        assert_eq!(
            LeafAttestation::from_extension_body(&body[..ACTIVE_KEY_OFFSET + cut]),
            Err(LeafAttestationDecodeError::Truncated {
                field: LeafAttestationField::ActiveKey
            }),
            "cut {cut} bytes into active_key"
        );
    }
    Ok(())
}

/// One byte after the signature is refused.
#[test]
fn one_trailing_byte_is_refused() -> TestResult {
    let mut body = fixture()?.to_extension_body();
    body.push(0);
    assert_eq!(
        LeafAttestation::from_extension_body(&body),
        Err(LeafAttestationDecodeError::TrailingBytes { extra: 1 })
    );
    Ok(())
}

/// A one-byte flip at each of the 33 bytes of `active_key` either leaves
/// no compressed point, refused at decode, or yields an attestation whose
/// signature does not verify. No flip passes, and the unflipped
/// attestation of a key the test generated verifies.
#[test]
fn flip_at_each_active_key_byte_fails_verification() -> TestResult {
    let attestation = signed(LeafRole::Active)?;
    assert_eq!(attestation.verify_signature(), Ok(()));
    let body = attestation.to_extension_body();
    for index in 0..COMPRESSED_POINT_LEN {
        let mut flipped = body.clone();
        flipped[ACTIVE_KEY_OFFSET + index] ^= 0x01;
        match LeafAttestation::from_extension_body(&flipped) {
            Err(error) => assert_eq!(
                error,
                LeafAttestationDecodeError::ActiveKeyNotPoint,
                "byte {index}"
            ),
            Ok(decoded) => {
                assert_eq!(
                    decoded.verify_signature(),
                    Err(LeafSignatureInvalid),
                    "byte {index}"
                );
            }
        }
    }
    Ok(())
}

/// A body whose field 6 is `#host` decodes to `LeafRole::Host`.
#[test]
fn host_role_decodes_to_leaf_role_host() -> TestResult {
    let body = signed(LeafRole::Host)?.to_extension_body();
    let role_offset = ROLE_OFFSET;
    assert_eq!(&body[role_offset..role_offset + 4 + 5], b"\0\0\0\x05#host");
    assert_eq!(
        LeafAttestation::from_extension_body(&body)?.role,
        LeafRole::Host
    );
    Ok(())
}

/// Replaces field 6 of an `#active` body with `role`.
fn with_role(role: &[u8]) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let body = fixture()?.to_extension_body();
    let role_offset = ROLE_OFFSET;
    let mut changed = body[..role_offset].to_vec();
    changed.extend_from_slice(&u32::try_from(role.len())?.to_be_bytes());
    changed.extend_from_slice(role);
    changed.extend_from_slice(&body[role_offset + 4 + 7..]);
    Ok(changed)
}

/// Every field 6 but `#active` and `#host` is refused, compared byte for
/// byte with no case folding or trimming.
#[test]
fn role_other_than_active_or_host_is_refused() -> TestResult {
    for role in [&b"#agent"[..], b"#Host", b"#active ", b"", b"#host\0"] {
        assert_eq!(
            LeafAttestation::from_extension_body(&with_role(role)?),
            Err(LeafAttestationDecodeError::RoleUnknown),
            "role {role:?}"
        );
    }
    assert_eq!(
        LeafAttestation::from_extension_body(&with_role(b"#active")?)?.role,
        LeafRole::Active
    );
    Ok(())
}

/// Replaces field 1 of a body with `prefix ‖ text`.
fn with_identifier(prefix: u32, text: &[u8]) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let body = fixture()?.to_extension_body();
    let mut changed = prefix.to_be_bytes().to_vec();
    changed.extend_from_slice(text);
    changed.extend_from_slice(&body[KEYS_OFFSET..]);
    Ok(changed)
}

/// A length prefix of 55 or 57, and a `did:dht:z…` identifier, are refused
/// before the text is parsed.
#[test]
fn identifier_not_56_bytes_is_refused() -> TestResult {
    let text = IDENTIFIER.as_bytes();
    let did = b"did:dht:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";
    for (prefix, bytes) in [
        (55, &text[..55]),
        (57, &[text, b"a"].concat()[..]),
        (u32::try_from(did.len())?, &did[..]),
        (u32::MAX, text),
    ] {
        assert_eq!(
            LeafAttestation::from_extension_body(&with_identifier(prefix, bytes)?),
            Err(LeafAttestationDecodeError::IdentifierNotCanonical),
            "prefix {prefix}"
        );
    }
    Ok(())
}

/// A 56-byte identifier that is not the canonical text (uppercase base32,
/// another prefix, bytes that are not UTF-8) is refused.
#[test]
fn identifier_not_canonical_is_refused() -> TestResult {
    let upper = format!("scp:{}", IDENTIFIER[4..].to_ascii_uppercase());
    let other_prefix = format!("did:{}", &IDENTIFIER[4..]);
    let mut not_utf8 = IDENTIFIER.as_bytes().to_vec();
    not_utf8[10] = 0xFF;
    for text in [upper.as_bytes(), other_prefix.as_bytes(), &not_utf8] {
        assert_eq!(text.len(), IDENTIFIER_TEXT_LEN);
        assert_eq!(
            LeafAttestation::from_extension_body(&with_identifier(56, text)?),
            Err(LeafAttestationDecodeError::IdentifierNotCanonical)
        );
    }
    Ok(())
}

/// Each key field refuses a key not of its kind: a flipped last byte of
/// the composite key or of an MLKEM1024-P384 key moves its P-384 point off
/// the curve, and a `0x02`-led wrapping key is no uncompressed point.
#[test]
fn invalid_key_at_each_key_field_is_refused() -> TestResult {
    let body = fixture()?.to_extension_body();
    for (end, field) in [
        (
            KEYS_OFFSET + SIGNATURE_KEY_LEN,
            LeafAttestationField::LeafSignatureKey,
        ),
        (
            KEYS_OFFSET + SIGNATURE_KEY_LEN + HPKE_KEY_LEN,
            LeafAttestationField::LeafEncryptionKey,
        ),
        (WRAPPING_OFFSET, LeafAttestationField::InitKey),
    ] {
        let mut changed = body.clone();
        changed[end - 1] ^= 0x01;
        assert_eq!(
            LeafAttestation::from_extension_body(&changed),
            Err(LeafAttestationDecodeError::InvalidPoint { field }),
            "{field:?}"
        );
    }
    let mut changed = body;
    changed[WRAPPING_OFFSET] = 0x02;
    assert_eq!(
        LeafAttestation::from_extension_body(&changed),
        Err(LeafAttestationDecodeError::InvalidPoint {
            field: LeafAttestationField::WrappingKey
        })
    );
    Ok(())
}

/// `extract` returns `None` for a leaf with no `0xFF03`, the attestation
/// for one that carries it, and the decode error for a malformed body.
#[test]
fn extract_reads_the_ff03_extension() -> TestResult {
    assert_eq!(
        LeafAttestation::extract(&Extensions::<LeafNode>::default()),
        Ok(None)
    );
    let attestation = fixture()?;
    let present = Extensions::<LeafNode>::single(attestation.to_extension())?;
    assert_eq!(LeafAttestation::extract(&present), Ok(Some(attestation)));
    let malformed = Extensions::<LeafNode>::single(Extension::Unknown(
        SCP_KEYPACKAGE_ATTESTATION_EXTENSION_TYPE,
        UnknownExtension(vec![0, 0, 0]),
    ))?;
    assert_eq!(
        LeafAttestation::extract(&malformed),
        Err(LeafAttestationDecodeError::Truncated {
            field: LeafAttestationField::Identifier
        })
    );
    Ok(())
}

/// A signature over another digest is refused, and the same key's
/// signature over the signing hash verifies.
#[test]
fn verify_signature_refuses_a_signature_over_another_digest() -> TestResult {
    let key = P256SecretKey::from_seed(SeedLabel::TestVectorKey, &rand::random());
    let mut attestation = fixture()?;
    attestation.active_key = key.public_key().to_compressed();
    attestation.signature = sign_prehash_rfc6979(&key, &[0x5A; 32])?;
    assert_eq!(attestation.verify_signature(), Err(LeafSignatureInvalid));
    attestation.signature = sign_prehash_rfc6979(&key, &attestation.signing_hash())?;
    assert_eq!(attestation.verify_signature(), Ok(()));
    Ok(())
}

/// The fixed length prefixes the encoder writes equal the lengths of the
/// texts they precede, for both roles and for an identifier's text.
#[test]
fn length_prefixes_match_their_fields() -> TestResult {
    let text = fixture()?.identifier.to_string();
    assert_eq!(
        u32::from_be_bytes(IDENTIFIER_LEN_PREFIX),
        u32::try_from(text.len())?
    );
    assert_eq!(text.len(), IDENTIFIER_TEXT_LEN);
    for role in [LeafRole::Active, LeafRole::Host] {
        assert_eq!(
            u32::from_be_bytes(role_len_prefix(role)),
            u32::try_from(role_text(role).len())?
        );
    }
    Ok(())
}
