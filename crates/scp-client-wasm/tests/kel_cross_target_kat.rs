//! Cross-target known-answer tests for spec 25's post-quantum key-event
//! vectors (`25-test-vectors.md` §25.26, §25.28 Vector 47, §25.29;
//! `09-security-model.md` §9.7.4.2): each event's encoded preimage, its
//! digest, and the identifier an inception derives, the seal, the
//! pre-rotation commitments, the routing ids, the host-key fingerprint and
//! the identifier's text form (`03-identity.md` §3.1).
//!
//! The browser client verifies a key event log in wasm32 and a native node
//! verifies the same log, so both must compute the same bytes. Each test
//! here runs as a native `#[test]` and as a `#[wasm_bindgen_test]`. The
//! constants, the event builders and the per-vector assertions are scp-kel's
//! own test files, included by path, so one copy of the spec values serves
//! both crates. The included `vectors.rs` also brings its native tests,
//! which sign each event and validate the chain.

#[path = "../../scp-kel/tests/kel/fixtures.rs"]
mod fixtures;

#[path = "../../scp-kel/tests/kel/chain_support.rs"]
#[expect(
    dead_code,
    reason = "the scp-kel chain fixtures serve many tests; these KATs build only spec 25's events"
)]
mod chain_support;

#[path = "../../scp-kel/tests/kel/vectors.rs"]
mod vectors;

use fixtures::{
    TestResult, V41, V41_IDENTIFIER, V41_ROUTING_DID, V41_ROUTING_SVC, V47A_COMMITMENT,
    V47B_COMMITMENT, V50, V50_SEAL, V50_SEALED_DIGEST, V51, V51_IDENTIFIER, V51_INCEPTION, V53,
    V54, V55, V57_TEXT, V68, V69, V114, V114_WRAP_ADMIN, V165_FINGERPRINT,
};
use scp_did::Identifier;
use scp_kel::{
    RoutingKind, StandingRootSigning, host_key_fingerprint, key_event_seal, prerotation_commitment,
    routing_id,
};
use vectors::{
    V53_NEXT, V114_HOST_ADMIN, array, assert_identifier, assert_vector, co_signs, recovery, v41,
    v50, v51, v53, v68, v69, v114,
};

#[cfg(target_arch = "wasm32")]
use wasm_bindgen_test::wasm_bindgen_test;

#[test]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test)]
fn vector_41_inception_and_identifier() -> TestResult {
    let identity = v41()?;
    assert_vector(&identity.inception, &V41)?;
    let identifier = assert_identifier(&identity.inception, V41_IDENTIFIER)?;
    assert_eq!(
        routing_id(RoutingKind::KeyEvents, &identifier),
        array(V41_ROUTING_DID)?
    );
    assert_eq!(
        routing_id(RoutingKind::ServiceRecord, &identifier),
        array(V41_ROUTING_SVC)?
    );
    assert_eq!(identifier.to_string(), V57_TEXT);
    assert_eq!(V57_TEXT.parse::<Identifier>()?, identifier);
    Ok(())
}

#[test]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test)]
fn vector_47_prerotation_commitments() -> TestResult {
    let mut identity = v41()?;
    let next_53 = identity.ring.recovery(V53_NEXT)?;
    for (key_id, commitment) in [(identity.next, V47A_COMMITMENT), (next_53, V47B_COMMITMENT)] {
        let key = identity.ring.get(&key_id)?.recovery_key()?;
        assert_eq!(prerotation_commitment(&key), array(commitment)?);
    }
    Ok(())
}

#[test]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test)]
fn vector_50_key_state_and_seal() -> TestResult {
    let mut identity = v41()?;
    assert_vector(&v50(&mut identity)?, &V50)?;
    assert_eq!(key_event_seal(&array(V50_SEALED_DIGEST)?), array(V50_SEAL)?);
    Ok(())
}

#[test]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test)]
fn vector_51_custody_registry() -> TestResult {
    let identity = v51()?;
    assert_vector(&identity.inception, &V51_INCEPTION)?;
    assert_identifier(&identity.inception, V51_IDENTIFIER)?;
    assert_vector(&identity.key_state, &V51)?;
    Ok(())
}

#[test]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test)]
fn vector_114_hosts_and_vector_165_fingerprint() -> TestResult {
    let mut identity = v41()?;
    assert_vector(&v114(&mut identity)?, &V114)?;
    let admin = identity.ring.composite(V114_HOST_ADMIN)?;
    let fingerprint = host_key_fingerprint(
        identity.base.identifier.as_bytes(),
        &admin,
        &array(V114_WRAP_ADMIN)?,
    );
    assert_eq!(fingerprint, array::<20>(V165_FINGERPRINT)?);
    Ok(())
}

#[test]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test)]
fn vectors_53_54_55_68_reveal_authorized_events() -> TestResult {
    let mut identity = v41()?;
    assert_vector(&v53(&mut identity)?, &V53)?;
    assert_vector(&recovery(&mut identity, "v54", co_signs())?, &V54)?;
    assert_vector(
        &recovery(&mut identity, "v55", StandingRootSigning::Lost)?,
        &V55,
    )?;
    assert_vector(&v68(&identity)?, &V68)?;
    Ok(())
}

#[test]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test)]
fn vector_69_compromised_drop() -> TestResult {
    let mut identity = v41()?;
    assert_vector(&v69(&mut identity)?, &V69)?;
    Ok(())
}
