//! Positive control for the `compile_fail` doctest on `VerifiedGenesis`
//! (`context/genesis/verify.rs`): code outside `scp-protocol` gets a
//! verified genesis record from `GenesisRecord::verify`, or under `testing`
//! from `VerifiedGenesis::for_testing`, and builds the held `genesis_hash`
//! and the genesis outlet term from it through their `from_verified`
//! constructors. `cargo nextest` runs no doctest, so this integration test
//! keeps the control in the default test run.
//!
//! The file needs the `testing` feature for the `test_kel` key-event logs
//! and `VerifiedGenesis::for_testing`. It reads no spec 25 value.

#![cfg(feature = "testing")]

use scp_crypto::SignatureContext;
use scp_crypto::signature_field::ScpSignature;
use scp_did::DID;
use scp_protocol::context::HeldGenesis;
use scp_protocol::context::first_seen::FirstSeenSet;
use scp_protocol::context::genesis::{
    GenesisCheck, GenesisOperator, GenesisRecord, OperatorSet, PairCheck, UnsignedGenesis,
    UnsignedGenesisFields, VerifiedGenesis, context_id,
};
use scp_protocol::context::outlets::{HeldGenesisOutletTerm, OutletContext};
use scp_protocol::context::params::{ContextParams, GenesisParams};
use scp_protocol::test_kel;
use std::time::SystemTime;

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// A one-operator record by a `test_kel` identity, verified through the
/// log-anchored path, decoded from its bytes first as a reader holds it;
/// the held values come from the verified record.
#[test]
fn outside_code_verifies_a_record_and_holds_its_values() -> TestResult {
    let operator = test_kel::incept(0x40, 0x41, 0x42)?;
    let creator = operator.identifier;
    let params =
        GenesisParams::encode(&ContextParams::for_test_by(&DID::from(creator.to_string())))?;
    let unsigned = UnsignedGenesis::new(UnsignedGenesisFields {
        operator_set: OperatorSet::new(1, &[creator], creator)?,
        params: params.clone(),
        operators: vec![GenesisOperator {
            key_state_head: operator.head,
            role: "admin".to_owned(),
        }],
        creator,
        pair_digest: [0; 32],
        predecessor: None,
        created_at_secs: 1_700_000_000,
        nonce: [0x4e; 32],
    })?;
    let signature = ScpSignature::from_composite(
        &test_kel::key(0x41)?.sign(&unsigned.signed_preimage(), SignatureContext::Active)?,
    )?;
    let bytes = unsigned
        .into_record(vec![signature], None)?
        .encode()
        .to_vec();
    let record = GenesisRecord::decode(&bytes, params)?;
    let hash = record.genesis_hash();
    let states = [operator.resolved()?];
    let none = FirstSeenSet::new();
    let verified = record.verify(GenesisCheck {
        now: SystemTime::now(),
        operator_states: &states,
        first_seen: &none,
        pair: PairCheck::NotAPair,
    })?;
    assert_eq!(verified.genesis_hash(), hash);
    let held = HeldGenesis::from_verified(&verified);
    assert_eq!(held.genesis_hash(), &hash);
    assert_eq!(verified.context_id(), context_id(&hash));
    let term = HeldGenesisOutletTerm::from_verified(&verified);
    assert_ne!(
        OutletContext::Genesis(term).term(),
        OutletContext::Committed(held).term()
    );
    Ok(())
}

/// Under `testing`, a record whose heads no log holds is held as verified
/// through `VerifiedGenesis::for_testing`, and both held values build
/// from it.
#[test]
fn outside_test_code_holds_a_fixture_record_as_verified() -> TestResult {
    let operator = test_kel::incept(0x50, 0x51, 0x52)?;
    let creator = operator.identifier;
    let params =
        GenesisParams::encode(&ContextParams::for_test_by(&DID::from(creator.to_string())))?;
    let unsigned = UnsignedGenesis::new(UnsignedGenesisFields {
        operator_set: OperatorSet::new(1, &[creator], creator)?,
        params,
        operators: vec![GenesisOperator {
            key_state_head: [0x77; 32],
            role: "admin".to_owned(),
        }],
        creator,
        pair_digest: [0; 32],
        predecessor: None,
        created_at_secs: 1_700_000_000,
        nonce: [0x4f; 32],
    })?;
    let signature = ScpSignature::from_composite(
        &test_kel::key(0x51)?.sign(&unsigned.signed_preimage(), SignatureContext::Active)?,
    )?;
    let record = unsigned.into_record(vec![signature], None)?;
    let hash = record.genesis_hash();
    let decoded = GenesisRecord::decode(record.encode(), record.params().clone())?;
    let verified = VerifiedGenesis::for_testing(record);
    assert_eq!(HeldGenesis::from_verified(&verified).genesis_hash(), &hash);
    assert_eq!(
        HeldGenesisOutletTerm::from_verified(&verified),
        HeldGenesisOutletTerm::from_verified(&VerifiedGenesis::for_testing(decoded))
    );
    Ok(())
}
