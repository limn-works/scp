//! Cross-validation of `scp_protocol::crypto::hpke::mlkem1024p384` against the
//! `hpke-rs` RFC 9180 reference implementation, its libcrux backend with
//! `draft-ietf-hpke-pq` (MLKEM1024-P384, HKDF-SHA384, AES-256-GCM, §9.5).
//!
//! These tests are the independent backstop for the hand-implemented HPKE
//! core: any transcription or composition error that the draft-ietf-hpke-pq-05
//! A.6.1 KATs somehow miss would surface here as an interop failure against a
//! separate codebase. `hpke-rs` is a dev-dependency only — it never ships in
//! production or wasm32 builds — and this whole file is gated off wasm32.
#![cfg(not(target_arch = "wasm32"))]

use hpke_rs::hpke_types::{AeadAlgorithm, KdfAlgorithm, KemAlgorithm};
use hpke_rs::libcrux::HpkeLibcrux;
use hpke_rs::{Hpke, HpkePrivateKey, HpkePublicKey, Mode};
use scp_crypto::mlkem1024p384::{MlKem1024P384Enc, MlKem1024P384PrivateKey, decapsulate};
use scp_protocol::crypto::hpke;

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// The §9.5 suite under the `hpke-rs` reference implementation:
/// MLKEM1024-P384, HKDF-SHA384, AES-256-GCM, Base mode.
fn ref_hpke_mlkem1024p384() -> Hpke<HpkeLibcrux> {
    Hpke::<HpkeLibcrux>::new(
        Mode::Base,
        KemAlgorithm::MlKem1024P384,
        KdfAlgorithm::HkdfSha384,
        AeadAlgorithm::Aes256Gcm,
    )
}

/// PQ-004 criterion 2, cross-checked: our MLKEM1024-P384 `seal` opens under
/// the reference, and the reference's seal opens under our software and
/// custody open paths, where the reference's private key is our 32-byte seed.
/// The reference's `DeriveKeyPair` gives the public key ours does for the same
/// `ikm`.
#[test]
fn mlkem1024p384_round_trips_against_reference() -> TestResult {
    let cases: &[(&[u8], &[u8], &[u8])] = &[
        (b"", b"", b"x"),
        (b"scp-sender-key-v1", b"aad", &[0x5A; 32]),
        (b"info", b"", &[0xAB; 257]),
    ];
    for (idx, (info, aad, pt)) in cases.iter().enumerate() {
        let key = MlKem1024P384PrivateKey::generate()?;
        let public = key.public_key();

        // Ours → reference.
        let (enc, ct) = hpke::mlkem1024p384::seal(&public, info, aad, pt)?;
        assert_eq!(enc.as_bytes().len(), hpke::mlkem1024p384::ENC_LEN);
        assert_eq!(ct.len(), pt.len() + hpke::mlkem1024p384::TAG_LEN);
        let recovered = ref_hpke_mlkem1024p384()
            .open(
                enc.as_bytes(),
                &HpkePrivateKey::new(key.seed().to_vec()),
                info,
                aad,
                &ct,
                None,
                None,
                None,
            )
            .map_err(|e| format!("case {idx}: reference open: {e:?}"))?;
        assert_eq!(recovered.as_slice(), *pt, "case {idx}: ours → reference");

        // Reference → ours, software and custody paths.
        let (ref_enc, ref_ct) = ref_hpke_mlkem1024p384()
            .seal(
                &HpkePublicKey::new(public.as_bytes().to_vec()),
                info,
                aad,
                pt,
                None,
                None,
                None,
            )
            .map_err(|e| format!("case {idx}: reference seal: {e:?}"))?;
        let got = hpke::mlkem1024p384::open(&key, &ref_enc, info, aad, &ref_ct)?;
        assert_eq!(got.as_slice(), *pt, "case {idx}: reference → ours");
        let shared = decapsulate(&key, &MlKem1024P384Enc::from_bytes(&ref_enc)?);
        let got =
            hpke::mlkem1024p384::custody::open_with_shared_secret(&shared, info, aad, &ref_ct)?;
        assert_eq!(got.as_slice(), *pt, "case {idx}: reference → custody");
    }

    let ikm = [0x42u8; 48];
    let reference = ref_hpke_mlkem1024p384()
        .derive_key_pair(&ikm)
        .map_err(|e| format!("reference DeriveKeyPair: {e:?}"))?;
    let ours = scp_crypto::mlkem1024p384::derive_key_pair(&ikm)?;
    assert_eq!(
        reference.public_key().as_slice(),
        ours.public_key().as_bytes().as_slice(),
        "DeriveKeyPair public key"
    );
    Ok(())
}

/// The §5.12.3.1 invitation `info` or `aad`, rebuilt here from the spec's
/// layout (`label || u32_be(len(context_id)) || context_id ||
/// u32_be(len(creator_did)) || creator_did`) rather than from the crate's
/// private builders, so a builder that drifts from the spec fails these tests.
fn invitation_binding(label: &[u8], context_id: &str, creator_did: &str) -> Vec<u8> {
    let mut out = label.to_vec();
    for field in [context_id.as_bytes(), creator_did.as_bytes()] {
        out.extend_from_slice(&u32::try_from(field.len()).unwrap_or(u32::MAX).to_be_bytes());
        out.extend_from_slice(field);
    }
    out
}

const INVITE_CONTEXT_ID: &str = "c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00";
const INVITE_CREATOR_DID: &str = "did:dht:z6MkInvitationOracleCreator";

/// An invitation sealed by `hpke_seal_invitation` to an MLKEM1024-P384
/// recipient opens under the `hpke-rs` reference with the spec's invitation
/// `info` and `aad`, and its `enc` is the 1,665 bytes the reference expects.
#[test]
fn invitation_info_seal_opens_with_hpke_rs() -> TestResult {
    use scp_protocol::crypto::envelope_seal::hpke_seal_invitation;
    let info = invitation_binding(b"scp-invitation-v1", INVITE_CONTEXT_ID, INVITE_CREATOR_DID);
    let aad = invitation_binding(
        b"scp-invitation-aad-v1",
        INVITE_CONTEXT_ID,
        INVITE_CREATOR_DID,
    );
    for pt in [b"x".as_slice(), &[0x5A; 4096]] {
        let key = MlKem1024P384PrivateKey::generate()?;
        let (ct, enc) =
            hpke_seal_invitation(pt, &key.public_key(), INVITE_CONTEXT_ID, INVITE_CREATOR_DID)?;
        assert_eq!(enc.as_bytes().len(), hpke::mlkem1024p384::ENC_LEN);
        let recovered = ref_hpke_mlkem1024p384()
            .open(
                enc.as_bytes(),
                &HpkePrivateKey::new(key.seed().to_vec()),
                &info,
                &aad,
                &ct,
                None,
                None,
                None,
            )
            .map_err(|e| format!("reference open of an invitation: {e:?}"))?;
        assert_eq!(recovered.as_slice(), pt);
    }
    Ok(())
}

/// An invitation the `hpke-rs` reference seals with the spec's invitation
/// `info` and `aad` opens through `hpke_open_invitation` fed the shared
/// secret a software custody's `KeyCustody::decapsulate` computes, and the
/// plaintext equals the reference's own open of the same ciphertext.
#[test]
fn invitation_custody_open_equals_hpke_rs_open() -> TestResult {
    use scp_protocol::crypto::envelope_seal::hpke_open_invitation;
    let info = invitation_binding(b"scp-invitation-v1", INVITE_CONTEXT_ID, INVITE_CREATOR_DID);
    let aad = invitation_binding(
        b"scp-invitation-aad-v1",
        INVITE_CONTEXT_ID,
        INVITE_CREATOR_DID,
    );
    for pt in [b"y".as_slice(), &[0xC3; 1500]] {
        let key = MlKem1024P384PrivateKey::generate()?;
        let (ref_enc, ref_ct) = ref_hpke_mlkem1024p384()
            .seal(
                &HpkePublicKey::new(key.public_key().as_bytes().to_vec()),
                &info,
                &aad,
                pt,
                None,
                None,
                None,
            )
            .map_err(|e| format!("reference seal of an invitation: {e:?}"))?;
        let reference = ref_hpke_mlkem1024p384()
            .open(
                &ref_enc,
                &HpkePrivateKey::new(key.seed().to_vec()),
                &info,
                &aad,
                &ref_ct,
                None,
                None,
                None,
            )
            .map_err(|e| format!("reference open of an invitation: {e:?}"))?;

        let shared = decapsulate(&key, &MlKem1024P384Enc::from_bytes(&ref_enc)?);
        let ours = hpke_open_invitation(&ref_ct, &shared, INVITE_CONTEXT_ID, INVITE_CREATOR_DID)?;
        assert_eq!(ours.as_slice(), reference.as_slice());
        assert_eq!(ours.as_slice(), pt);
    }
    Ok(())
}
