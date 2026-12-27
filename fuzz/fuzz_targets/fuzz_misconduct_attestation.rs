#![no_main]
#![allow(clippy::unwrap_used, clippy::panic, clippy::expect_used)]

//! B2, post-MLS plaintext: the bytes a member reads after it opens a post
//! under the old context's join-time key's MISCONDUCT seal
//! (`07-trust-validation-and-capabilities.md` §7.4.2;
//! `09-security-model.md` §9.9.3, "Re-founding" step 1).
//!
//! I1: no input panics the decoder. An attestation that decodes is 232
//! bytes and re-encodes to exactly its input; every other length is
//! refused.
//!
//! I2: no decoded attestation panics the verifier under a fixed key state
//! of a test identity, with no first-seen record and with the input's own
//! mark recorded where one is earned. One that verifies earns its
//! `misconduct_digest` as its mark, and an input whose issuer is not that
//! identity never verifies.

use libfuzzer_sys::fuzz_target;
use scp_kel::ResolvedState;
use scp_protocol::context::first_seen::FirstSeenSet;
use scp_protocol::context::misconduct::{
    ContextMisconductAttestation, MISCONDUCT_ATTESTATION_LEN, MisconductDecodeError,
};
use scp_protocol::test_kel::incept;

thread_local! {
    /// One test identity's resolved key state.
    static ISSUER: Option<ResolvedState> = incept(0x60, 0x61, 0x62)
        .ok()
        .and_then(|issuer| issuer.resolved().ok());
}

fuzz_target!(|data: &[u8]| {
    let attestation = match ContextMisconductAttestation::decode(data) {
        Ok(attestation) => attestation,
        Err(MisconductDecodeError::Length { got }) => {
            assert_ne!(data.len(), MISCONDUCT_ATTESTATION_LEN);
            assert_eq!(got, data.len());
            return;
        }
    };
    assert_eq!(attestation.encode(), data);
    ISSUER.with(|issuer| {
        let Some(state) = issuer else {
            return;
        };
        let Ok(verified) = attestation.verify(state, &FirstSeenSet::new()) else {
            return;
        };
        assert_eq!(&attestation.fields().issuer, state.identifier());
        let mark = verified.first_seen_mark().unwrap();
        assert_eq!(
            mark.as_bytes(),
            &attestation.fields().misconduct_digest()
        );
        let mut seen = FirstSeenSet::new();
        seen.record(mark);
        assert_eq!(attestation.verify(state, &seen).unwrap(), verified);
    });
});
