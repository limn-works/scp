//! SCP-407 criterion 6 and SCP-315's former UCAN criterion: a UCAN carries
//! an ES256 signature that verifies under the issuer's current key, and not
//! under a retired one.

use std::time::SystemTime;

use scp_crypto::p256::jose::es256_sign;

use super::*;
use crate::crypto::ucan::Attenuation;
use crate::test_kel::{Identity, TestResult, incept, key};

fn issuer() -> TestResult<Identity> {
    incept(1, 2, 3)?.rotate(4)
}

fn payload(issuer: &Identity) -> UcanPayload {
    UcanPayload {
        iss: issuer.identifier.to_string(),
        aud: "scp:audience".to_owned(),
        exp: 1_700_003_600,
        nbf: None,
        nnc: "1700000000000-00112233445566778899aabbccddeeff".to_owned(),
        att: vec![Attenuation {
            with: "scp:ctx:ctx-1/messages:write".to_owned(),
            can: "write".to_owned(),
        }],
        prf: Vec::new(),
        fct: None,
        nb: None,
    }
}

fn token(header: &UcanHeader, payload: &UcanPayload, seed: u8) -> TestResult<UcanToken> {
    let signing_input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(header)?),
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(payload)?)
    );
    let signature = es256_sign(&key(seed), signing_input.as_bytes())?;
    Ok(UcanToken {
        header: header.clone(),
        payload: payload.clone(),
        signature: signature.to_vec(),
        encoded: format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(signature)),
    })
}

#[test]
fn ucan_es256_current_key_accepted() -> TestResult {
    let issuer = issuer()?;
    let token = token(&UcanHeader::es256(), &payload(&issuer), 4)?;
    assert_eq!(
        verify_signature_es256(&token, &issuer.resolved()?, SystemTime::now()),
        Ok(payload(&issuer))
    );
    Ok(())
}

/// The verifier returns the payload the signature covers, never the
/// token's decoded `payload` field: a token whose field names a wider
/// capability than its signed bytes yields the signed payload.
#[test]
fn ucan_es256_returns_the_signed_payload() -> TestResult {
    let issuer = issuer()?;
    let signed = token(&UcanHeader::es256(), &payload(&issuer), 4)?;
    let mut wider = payload(&issuer);
    wider.att[0].with = "scp:ctx:*/messages:write".to_owned();
    let relabelled = UcanToken {
        payload: wider,
        ..signed
    };
    assert_eq!(
        verify_signature_es256(&relabelled, &issuer.resolved()?, SystemTime::now()),
        Ok(payload(&issuer))
    );
    Ok(())
}

#[test]
fn ucan_es256_retired_key_rejected() -> TestResult {
    let issuer = issuer()?;
    let token = token(&UcanHeader::es256(), &payload(&issuer), 2)?;
    assert_eq!(
        verify_signature_es256(&token, &issuer.resolved()?, SystemTime::now()),
        Err(ClassArmError::SignatureInvalid)
    );
    Ok(())
}

#[test]
fn ucan_es256_eddsa_header_refused() -> TestResult {
    let issuer = issuer()?;
    let token = token(&UcanHeader::with_kid(ES256_KID), &payload(&issuer), 4)?;
    assert_eq!(
        verify_signature_es256(&token, &issuer.resolved()?, SystemTime::now()),
        Err(ClassArmError::SignatureInvalid)
    );
    Ok(())
}

#[test]
fn ucan_es256_altered_payload_rejected() -> TestResult {
    let issuer = issuer()?;
    let signed = token(&UcanHeader::es256(), &payload(&issuer), 4)?;
    let mut wider = payload(&issuer);
    wider.att[0].with = "scp:ctx:*/messages:write".to_owned();
    let forged = token(&UcanHeader::es256(), &wider, 4)?;
    let mut parts = forged.encoded.split('.');
    let (Some(header), Some(body)) = (parts.next(), parts.next()) else {
        return Err("the forged token has three segments".into());
    };
    let signature = signed.encoded.rsplit('.').next().unwrap_or_default();
    let spliced = UcanToken {
        encoded: format!("{header}.{body}.{signature}"),
        ..signed
    };
    assert_eq!(
        verify_signature_es256(&spliced, &issuer.resolved()?, SystemTime::now()),
        Err(ClassArmError::SignatureInvalid)
    );
    Ok(())
}

#[test]
fn ucan_es256_under_another_issuer_state_refused() -> TestResult {
    let issuer = issuer()?;
    let other = incept(5, 6, 7)?;
    let token = token(&UcanHeader::es256(), &payload(&issuer), 4)?;
    assert_eq!(
        verify_signature_es256(&token, &other.resolved()?, SystemTime::now()),
        Err(ClassArmError::Key(AnchoredKeyError::IdentityMismatch))
    );
    Ok(())
}

/// The P-256 group order `n`, big-endian.
const ORDER: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
];

/// `n − s` for the 32-byte big-endian `s` of a raw signature.
fn negate_s(signature: &[u8]) -> Vec<u8> {
    let mut out = signature.to_vec();
    let mut borrow = 0u16;
    for i in (0..32).rev() {
        let difference = 0x100 + u16::from(ORDER[i]) - u16::from(signature[32 + i]) - borrow;
        out[32 + i] = u8::try_from(difference & 0xff).unwrap_or_default();
        borrow = u16::from(difference < 0x100);
    }
    out
}

/// §9.5: every SCP signature takes the low-`s` form, and this verifier only
/// judges a token an SCP identity issued, so the high-`s` twin of a valid
/// signature, which would carry a new revocation identifier, is refused.
#[test]
fn ucan_es256_high_s_refused() -> TestResult {
    let issuer = issuer()?;
    let signed = token(&UcanHeader::es256(), &payload(&issuer), 4)?;
    let high = negate_s(&signed.signature);
    let signing_input = signed
        .encoded
        .rsplit_once('.')
        .map(|(input, _)| input.to_owned())
        .unwrap_or_default();
    let twin = UcanToken {
        encoded: format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(&high)),
        ..signed
    };
    assert_ne!(
        twin.encoded,
        token(&UcanHeader::es256(), &payload(&issuer), 4)?.encoded
    );
    assert_eq!(
        verify_signature_es256(&twin, &issuer.resolved()?, SystemTime::now()),
        Err(ClassArmError::SignatureInvalid)
    );
    Ok(())
}

/// The signer's digest is the SHA-256 of the signing input the token's
/// first two segments carry, so a token signed over it verifies; an `EdDSA`
/// header, or an ES256 header under another `kid`, is refused.
#[test]
fn es256_signing_digest_covers_the_tokens_signing_input() -> TestResult {
    let issuer = issuer()?;
    let header = UcanHeader::es256();
    let signed = token(&header, &payload(&issuer), 4)?;
    let signing_input = signed.encoded.rsplit_once('.').ok_or("segments")?.0;
    assert_eq!(
        es256_signing_digest(&header, &payload(&issuer))?.as_bytes(),
        &<[u8; 32]>::from(Sha256::digest(signing_input.as_bytes()))
    );
    let mut agent = UcanHeader::es256();
    agent.kid = Some("#agent".to_owned());
    for refused in [UcanHeader::new(), agent] {
        assert_eq!(
            es256_signing_digest(&refused, &payload(&issuer)),
            Err(ClassArmError::SignatureInvalid)
        );
    }
    Ok(())
}

/// The verifier reads only an ES256 JWS signing input from the wire, so no
/// other input reaches the attestation arm.
#[test]
fn the_wire_digest_refuses_other_inputs() -> TestResult {
    let eddsa = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&UcanHeader::new())?),
        URL_SAFE_NO_PAD.encode(b"{}")
    );
    for input in ["SCP-ATTESTATION-V1:abc", "no-segments", eddsa.as_str()] {
        assert_eq!(
            wire_signing_digest(input),
            Err(ClassArmError::SignatureInvalid),
            "{input}"
        );
    }
    Ok(())
}
