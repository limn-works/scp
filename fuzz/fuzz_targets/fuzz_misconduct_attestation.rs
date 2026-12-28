#![no_main]
#![allow(clippy::unwrap_used, clippy::panic, clippy::expect_used)]

//! B2, post-MLS plaintext: the bytes a member reads after it opens a post
//! under the old context's join-time key's MISCONDUCT seal
//! (`07-trust-validation-and-capabilities.md` §7.4.2;
//! `09-security-model.md` §9.9.3, "Re-founding" step 1).
//!
//! I1: no input panics the decoder. An attestation that decodes is 4,900
//! bytes and re-encodes to exactly its input; every other length, and a
//! malformed signature field, is refused.
//!
//! I2: no decoded attestation panics the verifier under a fixed key state
//! of a test identity, and an input whose issuer is not that identity never
//! verifies.
//!
//! I3: the decoded attestation's subject, claim and `issued_at`, issued
//! again by that identity at its head and signed whole by its composite
//! `#active` key under the `Active` context, verifies and earns its
//! `misconduct_digest` as its mark; with one signature byte changed it is
//! refused. After the identity's log marks
//! that key `Compromised`, it is refused with no first-seen record and
//! admitted, earning no new mark, under the mark it earned.

use libfuzzer_sys::fuzz_target;
use scp_crypto::SignatureContext;
use scp_crypto::signature_field::ScpSignature;
use scp_did::{Identifier, KeyCondition};
use scp_kel::ResolvedState;
use scp_protocol::context::first_seen::FirstSeenSet;
use scp_protocol::context::misconduct::{
    ContextMisconductAttestation, MISCONDUCT_ATTESTATION_LEN, MisconductAttestationFields,
    MisconductDecodeError, MisconductVerifyError,
};
use scp_protocol::test_kel::{incept, key};
use std::time::SystemTime;

/// The issuing identity: its identifier, its head, and its resolved key
/// state before and after its log marks its `#active` key `Compromised`.
struct Issuer {
    identifier: Identifier,
    head: [u8; 32],
    clean: ResolvedState,
    compromised: ResolvedState,
    /// The instant just after both resolutions, the time every check
    /// reads, so the states stay fresh however long the run lasts.
    now: SystemTime,
}

/// The seed of the identity's `#active` key.
const ACTIVE: u8 = 0x61;

fn issuer() -> Option<Issuer> {
    let identity = incept(0x60, ACTIVE, 0x62).ok()?;
    let clean = identity.resolved().ok()?;
    let compromised = identity
        .clone()
        .rotate_dropping(0x6a, KeyCondition::Compromised)
        .ok()?
        .resolved()
        .ok()?;
    Some(Issuer {
        identifier: identity.identifier,
        head: identity.head,
        clean,
        compromised,
        now: SystemTime::now(),
    })
}

thread_local! {
    static ISSUER: Option<Issuer> = issuer();
}

fuzz_target!(|data: &[u8]| {
    let attestation = match ContextMisconductAttestation::decode(data) {
        Ok(attestation) => attestation,
        Err(MisconductDecodeError::Length { got }) => {
            assert_ne!(data.len(), MISCONDUCT_ATTESTATION_LEN);
            assert_eq!(got, data.len());
            return;
        }
        Err(MisconductDecodeError::SignatureField) => {
            assert_eq!(data.len(), MISCONDUCT_ATTESTATION_LEN);
            return;
        }
    };
    assert_eq!(attestation.encode(), data);
    ISSUER.with(|issuer| {
        let Some(issuer) = issuer else {
            return;
        };
        if attestation.fields().issuer != issuer.identifier {
            assert!(
                attestation
                    .verify(&issuer.clean, issuer.now, &FirstSeenSet::new())
                    .is_err()
            );
        }
        let fields = MisconductAttestationFields {
            issuer: issuer.identifier,
            key_state_head: issuer.head,
            ..*attestation.fields()
        };
        let digest = fields.misconduct_digest();
        let composite = key(ACTIVE)
            .unwrap()
            .sign(&fields.preimage(), SignatureContext::Active)
            .unwrap();
        let signature = ScpSignature::from_composite(&composite).unwrap();
        let signed = ContextMisconductAttestation::from_parts(fields, signature.clone());
        let verified = signed
            .verify(&issuer.clean, issuer.now, &FirstSeenSet::new())
            .unwrap();
        let mark = verified.first_seen_mark().unwrap();
        assert_eq!(mark.as_bytes(), &digest);
        let mut altered = signature.as_bytes().to_vec();
        let flip = 2 + usize::from(data[0]) % signature.signature().len();
        altered[flip] ^= 0x01;
        let altered = ScpSignature::decode(&altered).unwrap();
        assert!(
            ContextMisconductAttestation::from_parts(fields, altered)
                .verify(&issuer.clean, issuer.now, &FirstSeenSet::new())
                .is_err()
        );
        assert!(matches!(
            signed.verify(&issuer.compromised, issuer.now, &FirstSeenSet::new()),
            Err(MisconductVerifyError::CompromisedUnrecorded { .. })
        ));
        let mut seen = FirstSeenSet::new();
        seen.record(mark);
        let admitted = signed
            .verify(&issuer.compromised, issuer.now, &seen)
            .unwrap();
        assert_eq!(admitted.first_seen_mark(), None);
    });
});
