#![no_main]
#![allow(clippy::unwrap_used, clippy::panic, clippy::expect_used)]

//! B2, a genesis record as a joiner reads it from a join bundle or a
//! verifier reads it from founding evidence (`05-contexts.md` §5.16.6
//! "Strict parsing" and "Join bundle"; `09-security-model.md` §9.9.3, tag
//! 0x04): `operator_set ‖ genesis_rest ‖ n × signature ‖ [key_state_head ‖
//! consent]`, parsed under spec 25 Vector 111's `c`.
//!
//! The seeds are spec 25 Vector 101's 9,782-byte record, whose `params_hash`
//! is SHA-256 of Vector 111's `c`, so mutations reach every field after
//! the field checks, and that record with `has_predecessor` set to 2,
//! which the parser refuses.
//!
//! I1: no input panics the parser or the digests of an accepted record.
//! Every input the parser accepts is rebuilt from its fields through
//! `UnsignedGenesis::new` and `into_record`, which write every byte anew,
//! and the rebuilt bytes equal the input, because the form is canonical:
//! fixed-width fields, `n` entries and signatures, and no byte after the
//! last field but a 4,764-byte consent tail. (`encode` returns the bytes
//! `decode` kept, so comparing it with the input checks nothing.) An accepted
//! record lists one entry and one signature per operator, its `creator` is
//! an operator, its `params_hash` is SHA-256 of the `c` it was parsed
//! under, a consent tail appears only on a one-operator standing pair, its
//! `genesis_hash` recomputes from `operator_set` and `rest_digest` alone,
//! and its genesis outlet term builds from it.

use libfuzzer_sys::fuzz_target;
use scp_protocol::context::genesis::{
    GenesisRecord, MAX_OPERATORS, UnsignedGenesis, UnsignedGenesisFields, VerifiedGenesis,
    genesis_hash_from_commitment,
};
use scp_protocol::context::outlets::HeldGenesisOutletTerm;
use scp_protocol::context::params::{GenesisParams, VECTOR_111_C};

fuzz_target!(|data: &[u8]| {
    let params = GenesisParams::from_wire(VECTOR_111_C.as_bytes().to_vec()).unwrap();
    let params_hash = params.params_hash();
    if let Ok(record) = GenesisRecord::decode(data, params) {
        let rebuilt = UnsignedGenesis::new(UnsignedGenesisFields {
            operator_set: *record.operator_set(),
            params: record.params().clone(),
            operators: record.operators().to_vec(),
            creator: record.creator(),
            pair_digest: record.pair_digest(),
            predecessor: record.predecessor().copied(),
            created_at_secs: record.created_at_secs(),
            nonce: record.nonce(),
        })
        .unwrap()
        .into_record(record.signatures().to_vec(), record.consent().cloned())
        .unwrap();
        assert_eq!(rebuilt.encode(), data);
        assert_eq!(rebuilt, record);
        let count = record.operator_set().operators().len();
        assert!((1..=MAX_OPERATORS).contains(&count));
        assert_eq!(record.operators().len(), count);
        assert_eq!(record.signatures().len(), count);
        assert!(record.operator_set().operators().contains(&record.creator()));
        assert_eq!(record.params_hash(), params_hash);
        if record.consent().is_some() {
            assert_eq!(count, 1);
            assert_ne!(record.pair_digest(), [0; 32]);
        }
        assert_eq!(
            record.genesis_hash(),
            genesis_hash_from_commitment(record.operator_set(), &record.rest_digest())
        );
        let verified = VerifiedGenesis::for_testing(record);
        let _term = HeldGenesisOutletTerm::from_verified(&verified).term();
    }
});
