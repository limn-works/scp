//! Tests of the ten-field leaf attestation codec (`09-security-model.md`
//! §9.5.2; spec 25 §25.23 Vector 37).

use openmls::prelude::{Extension, Extensions, LeafNode, UnknownExtension};
use scp_crypto::p256::{P256PublicKey, P256SecretKey, SeedLabel, sign_prehash_rfc6979};

use super::*;

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// Vector 37's identifier, the fixture leaf attester of §25.1.
const V37_IDENTIFIER: &str = "scp:gomjxlxjt4kesb5fghb6tpykrvhsxdduwwlo3uwgmvh2jhoqvjyq";

/// Vector 37's 411-byte preimage.
const V37_PREIMAGE: &str = "5343502d4b45595041434b4147452d4154544553544154494f4e2d56313a000000387363703a676f6d6a786c786a74346b6573623566676862367470796b727668737864647577776c6f337577676d7668326a686f71766a79710423702a648232f2d00713de9289753c2fbd4c4efa7e1e33905e3723a412b20aead0992a08064d996d9268dc511c7430f3a4e614871d4a888b52a8dbecb56d6da604bb9fe4749210aad657fb3937fa97a0d79c976c442c54176ccce88477e1b32f304661cb77defd365843a4d43584afc760fed0d9a889d9cb3dd155986b446f4550041f75a6a31cc4516a2eb0b28511c45160b976b44e8c31ec377b0c2cb67b05f0ad3195794c4fc38b105bd5f5e1239a3c73feb58bd815cbfd2fe049c084f7f88a8a04ff08966117691da4f3f0a3bbc4a63cab7193008d316127821b1e09b9e2aef925eaa5de2932cc294a2cc58f36e31a9a245f67404ad14d142d0e423901aa44cac30000000723616374697665033b1cac23f45cf1cdfdf0b32f8f777b99166c1b69649c2295b1517883d47f302701000000006553f1000000000065554280";

/// Vector 37's signing hash.
const V37_HASH: &str = "905f5919a0949568521c739c2c1eb0db86667fbcabf07b0e154fb60c7d6611fd";

/// Vector 37's RFC 6979 signature under the §25.2 reference key.
const V37_SIGNATURE: &str = "07b4dd953e21ef014867b39e032cb3b6580239475da6f98692a8cb2445c8b4ed79639b807851d279256498ea4653122d38c2c4caa3bd6553cc9c4ad7c9b48418";

/// Vector 37's 445-byte `0xFF03` body.
const V37_BODY: &str = "000000387363703a676f6d6a786c786a74346b6573623566676862367470796b727668737864647577776c6f337577676d7668326a686f71766a79710423702a648232f2d00713de9289753c2fbd4c4efa7e1e33905e3723a412b20aead0992a08064d996d9268dc511c7430f3a4e614871d4a888b52a8dbecb56d6da604bb9fe4749210aad657fb3937fa97a0d79c976c442c54176ccce88477e1b32f304661cb77defd365843a4d43584afc760fed0d9a889d9cb3dd155986b446f4550041f75a6a31cc4516a2eb0b28511c45160b976b44e8c31ec377b0c2cb67b05f0ad3195794c4fc38b105bd5f5e1239a3c73feb58bd815cbfd2fe049c084f7f88a8a04ff08966117691da4f3f0a3bbc4a63cab7193008d316127821b1e09b9e2aef925eaa5de2932cc294a2cc58f36e31a9a245f67404ad14d142d0e423901aa44cac30000000723616374697665033b1cac23f45cf1cdfdf0b32f8f777b99166c1b69649c2295b1517883d47f302701000000006553f100000000006555428007b4dd953e21ef014867b39e032cb3b6580239475da6f98692a8cb2445c8b4ed79639b807851d279256498ea4653122d38c2c4caa3bd6553cc9c4ad7c9b48418";

/// Offset of field 2 in a body: field 1 is `BE32(56) ‖ 56 bytes`.
const KEYS_OFFSET: usize = 4 + IDENTIFIER_TEXT_LEN;

/// Offset of field 7 in an `#active` body: the four keys, then
/// `BE32(7) ‖ "#active"`.
const ACTIVE_KEY_OFFSET: usize = KEYS_OFFSET + 4 * POINT_LEN + 4 + 7;

fn array<const N: usize>(hex_text: &str) -> Result<[u8; N], Box<dyn std::error::Error>> {
    <[u8; N]>::try_from(hex::decode(hex_text)?.as_slice()).map_err(|_| "wrong length".into())
}

/// Vector 37's attestation, built from the spec's inputs.
fn vector37() -> Result<LeafAttestation, Box<dyn std::error::Error>> {
    Ok(LeafAttestation {
        identifier: V37_IDENTIFIER.parse()?,
        leaf_signature_key: array(
            "0423702a648232f2d00713de9289753c2fbd4c4efa7e1e33905e3723a412b20aead0992a08064d996d9268dc511c7430f3a4e614871d4a888b52a8dbecb56d6da6",
        )?,
        leaf_encryption_key: array(
            "04bb9fe4749210aad657fb3937fa97a0d79c976c442c54176ccce88477e1b32f304661cb77defd365843a4d43584afc760fed0d9a889d9cb3dd155986b446f4550",
        )?,
        init_key: array(
            "041f75a6a31cc4516a2eb0b28511c45160b976b44e8c31ec377b0c2cb67b05f0ad3195794c4fc38b105bd5f5e1239a3c73feb58bd815cbfd2fe049c084f7f88a8a",
        )?,
        wrapping_key: array(
            "04ff08966117691da4f3f0a3bbc4a63cab7193008d316127821b1e09b9e2aef925eaa5de2932cc294a2cc58f36e31a9a245f67404ad14d142d0e423901aa44cac3",
        )?,
        role: LeafRole::Active,
        active_key: array("033b1cac23f45cf1cdfdf0b32f8f777b99166c1b69649c2295b1517883d47f3027")?,
        active_key_algorithm: KeyAlgorithm::EcdsaP256Sha256,
        issued_at: 1_700_000_000,
        expires_at: 1_700_086_400,
        signature: array(V37_SIGNATURE)?,
    })
}

/// Vector 37's fields re-signed under a key generated for the test, with
/// `role`.
fn signed(role: LeafRole) -> Result<LeafAttestation, Box<dyn std::error::Error>> {
    let key = P256SecretKey::from_seed(SeedLabel::TestVectorKey, &rand::random());
    let mut attestation = vector37()?;
    attestation.role = role;
    attestation.active_key = key.public_key().to_compressed();
    attestation.signature = sign_prehash_rfc6979(&key, &attestation.signing_hash())?;
    Ok(attestation)
}

/// §25.23 Vector 37: the 411-byte preimage, its hash, the 445-byte body,
/// the decode of the spec body, and the spec signature under `active_key`.
/// Swapping two fields or writing the separator into the body fails here.
#[test]
fn vector37_ten_field_matches() -> TestResult {
    let attestation = vector37()?;
    let preimage = attestation.signing_preimage();
    assert_eq!(preimage.len(), 411);
    assert_eq!(hex::encode(&preimage), V37_PREIMAGE);
    assert_eq!(hex::encode(attestation.signing_hash()), V37_HASH);
    let body = attestation.to_extension_body();
    assert_eq!(body.len(), 445);
    assert_eq!(hex::encode(&body), V37_BODY);
    assert_eq!(
        LeafAttestation::from_extension_body(&hex::decode(V37_BODY)?)?,
        attestation
    );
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
    let body = vector37()?.to_extension_body();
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
    let body = vector37()?.to_extension_body();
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
    let mut body = vector37()?.to_extension_body();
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
    let role_offset = KEYS_OFFSET + 4 * POINT_LEN;
    assert_eq!(&body[role_offset..role_offset + 4 + 5], b"\0\0\0\x05#host");
    assert_eq!(
        LeafAttestation::from_extension_body(&body)?.role,
        LeafRole::Host
    );
    Ok(())
}

/// Replaces field 6 of an `#active` body with `role`.
fn with_role(role: &[u8]) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let body = vector37()?.to_extension_body();
    let role_offset = KEYS_OFFSET + 4 * POINT_LEN;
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
    let body = vector37()?.to_extension_body();
    let mut changed = prefix.to_be_bytes().to_vec();
    changed.extend_from_slice(text);
    changed.extend_from_slice(&body[KEYS_OFFSET..]);
    Ok(changed)
}

/// A length prefix of 55 or 57, and a `did:dht:z…` identifier, are refused
/// before the text is parsed.
#[test]
fn identifier_not_56_bytes_is_refused() -> TestResult {
    let text = V37_IDENTIFIER.as_bytes();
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
    let upper = format!("scp:{}", V37_IDENTIFIER[4..].to_ascii_uppercase());
    let other_prefix = format!("did:{}", &V37_IDENTIFIER[4..]);
    let mut not_utf8 = V37_IDENTIFIER.as_bytes().to_vec();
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

/// The P-256 field prime p = 2^256 - 2^224 + 2^192 + 2^96 - 1, big-endian.
fn field_prime() -> [u8; 32] {
    let mut p = [0u8; 32];
    p[..4].fill(0xFF);
    p[7] = 1;
    p[20..].fill(0xFF);
    p
}

/// The uncompressed point whose `x` is the smallest integer that is the
/// `x` of a point, read back from its compressed form, so `x + p` still
/// fits in 32 bytes.
fn point_with_small_x() -> Result<[u8; POINT_LEN], Box<dyn std::error::Error>> {
    for k in 1u8..=u8::MAX {
        let mut compressed = [0u8; 33];
        compressed[0] = 0x02;
        compressed[32] = k;
        if let Ok(point) = P256PublicKey::from_sec1(&compressed) {
            return Ok(point.to_uncompressed());
        }
    }
    Err("no point with x below 256".into())
}

/// `a + b` over 32-byte big-endian integers, refusing a carry out.
fn add_be(a: &[u8], b: &[u8; 32]) -> Result<[u8; 32], Box<dyn std::error::Error>> {
    let mut out = [0u8; 32];
    let mut carry = 0u16;
    for i in (0..32).rev() {
        let sum = u16::from(a[i]) + u16::from(b[i]) + carry;
        out[i] = sum.to_be_bytes()[1];
        carry = sum >> 8;
    }
    if carry == 0 {
        Ok(out)
    } else {
        Err("x + p overflows 32 bytes".into())
    }
}

/// Each of fields 2 to 5 refuses a value that is not an uncompressed
/// P-256 point: a `0x02` prefix, a point off the curve, and `x + p` for a
/// point `(x, y)` with a small `x`. Reduced mod p, `(x + p, y)` is that
/// point, which the field decodes (the positive control), so only the check
/// that `x < p` refuses the last row. Removing the point check of one field
/// lets that field's rows decode.
#[test]
fn invalid_point_at_each_key_field_is_refused() -> TestResult {
    let body = vector37()?.to_extension_body();
    let mut off_curve = [0u8; POINT_LEN];
    off_curve[0] = 0x04;
    off_curve[POINT_LEN - 1] = 1;
    let small = point_with_small_x()?;
    let mut x_plus_p = small;
    x_plus_p[1..33].copy_from_slice(&add_be(&small[1..33], &field_prime())?);
    for (position, field) in [
        LeafAttestationField::LeafSignatureKey,
        LeafAttestationField::LeafEncryptionKey,
        LeafAttestationField::InitKey,
        LeafAttestationField::WrappingKey,
    ]
    .into_iter()
    .enumerate()
    {
        let offset = KEYS_OFFSET + position * POINT_LEN;
        let original: [u8; POINT_LEN] = body[offset..offset + POINT_LEN].try_into()?;
        let mut wrong_prefix = original;
        wrong_prefix[0] = 0x02;
        let mut control = body.clone();
        control[offset..offset + POINT_LEN].copy_from_slice(&small);
        assert!(
            LeafAttestation::from_extension_body(&control).is_ok(),
            "{field:?}: the small-x point decodes"
        );
        for (row, key) in [
            ("0x02 prefix", wrong_prefix),
            ("off curve", off_curve),
            ("x + p", x_plus_p),
        ] {
            let mut changed = body.clone();
            changed[offset..offset + POINT_LEN].copy_from_slice(&key);
            assert_eq!(
                LeafAttestation::from_extension_body(&changed),
                Err(LeafAttestationDecodeError::InvalidPoint { field }),
                "{field:?}, row {row}"
            );
        }
    }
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
    let attestation = vector37()?;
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
    let mut attestation = vector37()?;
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
    let text = vector37()?.identifier.to_string();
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
