//! PQ-014 criteria 1, 2 and 3 for UCANs (`09-security-model.md` §9.5.2,
//! "UCAN signing" and "UCAN CID computation"): a UCAN carries a composite
//! signature over its JWS signing input that verifies under the issuer's
//! current `#active` key, and not under a retired one, under another `alg`,
//! or in any of the three forms §9.5 refuses.

use std::time::SystemTime;

use scp_crypto::SignatureContext;

use super::*;
use crate::crypto::forgeries::{Forgery, sign_active};
use crate::crypto::ucan::Attenuation;
use crate::crypto::ucan::revoke::ucan_identifier;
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

/// The signing input of `header` and `payload`, as the wire carries it.
fn signing_input(header: &UcanHeader, payload: &UcanPayload) -> TestResult<String> {
    Ok(format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(header)?),
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(payload)?)
    ))
}

/// A token under any `header` whose third segment is `signature`'s RFC
/// 10073 bytes.
fn token_with(
    header: &UcanHeader,
    payload: &UcanPayload,
    signature: &ScpSignature,
) -> TestResult<UcanToken> {
    let input = signing_input(header, payload)?;
    Ok(UcanToken {
        header: header.clone(),
        payload: payload.clone(),
        signature: signature.signature().to_vec(),
        encoded: format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature.signature())),
    })
}

/// A token under `header`, signed as an `#active` key by `seed`'s key over
/// its signing input.
fn token(header: &UcanHeader, payload: &UcanPayload, seed: u8) -> TestResult<UcanToken> {
    let signature = sign_active(&key(seed)?, signing_input(header, payload)?.as_bytes())?;
    token_with(header, payload, &signature)
}

fn verify(token: &UcanToken, issuer: &Identity) -> TestResult<Result<UcanPayload, ClassArmError>> {
    Ok(verify_signature_composite(
        token,
        &issuer.resolved()?,
        SystemTime::now(),
    ))
}

#[test]
fn ucan_composite_current_key_accepted() -> TestResult {
    let issuer = issuer()?;
    let token = token(&UcanHeader::composite(), &payload(&issuer), 4)?;
    assert_eq!(verify(&token, &issuer)?, Ok(payload(&issuer)));
    Ok(())
}

/// The token the signer assembles from the custody's field verifies, its
/// signature segment is the RFC 10073 signature with no filling, and its
/// signing input is what [`composite_signing_input`] returned.
#[test]
fn assembled_token_verifies_and_carries_no_filling() -> TestResult {
    let issuer = issuer()?;
    let header = UcanHeader::composite();
    let preimage = composite_signing_input(&header, &payload(&issuer))?;
    let field = sign_active(&key(4)?, preimage.as_bytes())?;
    let token = assemble_composite_token(&header, &payload(&issuer), &field)?;
    assert_eq!(token.signature, field.signature());
    assert!(token.signature.len() < SCP_SIGNATURE_BYTES);
    assert_eq!(
        token
            .encoded
            .rsplit_once('.')
            .ok_or("segments")?
            .0
            .as_bytes(),
        preimage.as_bytes()
    );
    assert_eq!(verify(&token, &issuer)?, Ok(payload(&issuer)));
    Ok(())
}

/// The verifier returns the payload the signature covers, never the
/// token's decoded `payload` field.
#[test]
fn ucan_composite_returns_the_signed_payload() -> TestResult {
    let issuer = issuer()?;
    let signed = token(&UcanHeader::composite(), &payload(&issuer), 4)?;
    let mut wider = payload(&issuer);
    wider.att[0].with = "scp:ctx:*/messages:write".to_owned();
    let relabelled = UcanToken {
        payload: wider,
        ..signed
    };
    assert_eq!(verify(&relabelled, &issuer)?, Ok(payload(&issuer)));
    Ok(())
}

/// The attestation class: a key a later event superseded verifies nothing.
#[test]
fn ucan_composite_retired_key_rejected() -> TestResult {
    let issuer = issuer()?;
    let token = token(&UcanHeader::composite(), &payload(&issuer), 2)?;
    assert_eq!(
        verify(&token, &issuer)?,
        Err(ClassArmError::SignatureInvalid)
    );
    Ok(())
}

/// PQ-014 criterion 2: a token whose header names `ES256` or `EdDSA`, or
/// the composite under another `kid`, is refused although its signature is
/// the current key's valid composite signature over its own signing input,
/// so the refusal comes from the header and not from the signature.
#[test]
fn ucan_es256_and_eddsa_headers_refused_before_the_signature() -> TestResult {
    let issuer = issuer()?;
    let mut es256 = UcanHeader::composite();
    es256.alg = "ES256".to_owned();
    let eddsa = UcanHeader::with_kid(ACTIVE_KID);
    let mut agent = UcanHeader::composite();
    agent.kid = Some("#agent".to_owned());
    let mut no_kid = UcanHeader::composite();
    no_kid.kid = None;
    for header in [es256, eddsa, agent, no_kid] {
        let signed = token(&header, &payload(&issuer), 4)?;
        assert_eq!(
            verify(&signed, &issuer)?,
            Err(ClassArmError::SignatureInvalid),
            "{header:?}"
        );
        assert_eq!(
            composite_signing_input(&header, &payload(&issuer)),
            Err(ClassArmError::SignatureInvalid),
            "{header:?}"
        );
        let unreadable = UcanToken {
            encoded: format!("{}.!!", signing_input(&header, &payload(&issuer))?),
            ..signed
        };
        assert_eq!(
            wire_signing_input(unreadable.encoded.rsplit_once('.').ok_or("segments")?.0),
            Err(ClassArmError::SignatureInvalid),
            "{header:?}"
        );
    }
    Ok(())
}

/// PQ-014 criterion 1: the current key's signature over the SHA-256 of the
/// signing input is refused.
#[test]
fn ucan_signature_over_the_digest_refused() -> TestResult {
    refused(Forgery::OverDigest)
}

/// PQ-014 criterion 1: the current key's signature over the signing input
/// under `SCP-HOST-SIGNATURE-V1` is refused.
#[test]
fn ucan_signature_under_another_context_refused() -> TestResult {
    refused(Forgery::OtherContext)
}

/// PQ-014 criterion 1: a signature whose P-384 part alone verifies over the
/// signing input is refused.
#[test]
fn ucan_signature_with_only_the_p384_part_valid_refused() -> TestResult {
    refused(Forgery::P384Only)
}

fn refused(forgery: Forgery) -> TestResult {
    let issuer = issuer()?;
    let header = UcanHeader::composite();
    let input = signing_input(&header, &payload(&issuer))?;
    let signature = forgery.sign(&key(4)?, input.as_bytes(), SignatureContext::Active)?;
    let token = token_with(&header, &payload(&issuer), &signature)?;
    assert_eq!(
        verify(&token, &issuer)?,
        Err(ClassArmError::SignatureInvalid)
    );
    Ok(())
}

/// PQ-014 criterion 3: the composite signer gives one message many valid
/// signatures (§9.5), and two of them over one token give one identifier.
#[test]
fn two_signatures_over_one_token_give_one_identifier() -> TestResult {
    let issuer = issuer()?;
    let first = token(&UcanHeader::composite(), &payload(&issuer), 4)?;
    let second = token(&UcanHeader::composite(), &payload(&issuer), 4)?;
    assert_ne!(first.encoded, second.encoded);
    assert_eq!(verify(&first, &issuer)?, Ok(payload(&issuer)));
    assert_eq!(verify(&second, &issuer)?, Ok(payload(&issuer)));
    assert_eq!(
        ucan_identifier(&first.encoded),
        ucan_identifier(&second.encoded)
    );
    Ok(())
}

#[test]
fn ucan_composite_altered_payload_rejected() -> TestResult {
    let issuer = issuer()?;
    let signed = token(&UcanHeader::composite(), &payload(&issuer), 4)?;
    let mut wider = payload(&issuer);
    wider.att[0].with = "scp:ctx:*/messages:write".to_owned();
    let signature = signed.encoded.rsplit('.').next().unwrap_or_default();
    let spliced = UcanToken {
        encoded: format!(
            "{}.{signature}",
            signing_input(&UcanHeader::composite(), &wider)?
        ),
        ..signed
    };
    assert_eq!(
        verify(&spliced, &issuer)?,
        Err(ClassArmError::SignatureInvalid)
    );
    Ok(())
}

#[test]
fn ucan_composite_under_another_issuer_state_refused() -> TestResult {
    let issuer = issuer()?;
    let other = incept(5, 6, 7)?;
    let token = token(&UcanHeader::composite(), &payload(&issuer), 4)?;
    assert_eq!(
        verify(&token, &other)?,
        Err(ClassArmError::Key(AnchoredKeyError::IdentityMismatch))
    );
    Ok(())
}

/// A signature segment above 4,730 bytes cannot fill a signature field
/// (§9.5) and is refused.
#[test]
fn an_oversized_signature_segment_is_refused() -> TestResult {
    let issuer = issuer()?;
    let header = UcanHeader::composite();
    let input = signing_input(&header, &payload(&issuer))?;
    let token = UcanToken {
        header,
        payload: payload(&issuer),
        signature: Vec::new(),
        encoded: format!(
            "{input}.{}",
            URL_SAFE_NO_PAD.encode(vec![0u8; MAX_SIGNATURE_LEN + 1])
        ),
    };
    assert_eq!(
        verify(&token, &issuer)?,
        Err(ClassArmError::SignatureInvalid)
    );
    Ok(())
}

/// The signer's message is the signing input the token's first two
/// segments carry.
#[test]
fn composite_signing_input_is_the_tokens_signing_input() -> TestResult {
    let issuer = issuer()?;
    let header = UcanHeader::composite();
    let signed = token(&header, &payload(&issuer), 4)?;
    let input = signed.encoded.rsplit_once('.').ok_or("segments")?.0;
    assert_eq!(
        composite_signing_input(&header, &payload(&issuer))?.as_bytes(),
        input.as_bytes()
    );
    Ok(())
}

/// The verifier reads only a composite JWS signing input from the wire, so
/// no other input reaches the attestation arm.
#[test]
fn the_wire_signing_input_refuses_other_inputs() -> TestResult {
    let eddsa = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&UcanHeader::new())?),
        URL_SAFE_NO_PAD.encode(b"{}")
    );
    for input in ["SCP-ATTESTATION-V1:abc", "no-segments", eddsa.as_str()] {
        assert_eq!(
            wire_signing_input(input),
            Err(ClassArmError::SignatureInvalid),
            "{input}"
        );
    }
    Ok(())
}
