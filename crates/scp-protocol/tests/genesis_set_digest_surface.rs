//! Positive control for the `compile_fail` doctests on `SetDigest`
//! (`context/genesis.rs`): code outside `scp-protocol` gets a set digest only
//! from `set_digest` over an `OperatorSet`, and passes it to `genesis_hash`
//! beside a raw `rest_digest`. `cargo nextest` does not run doctests, so this
//! integration test keeps the control in the default test run.

use scp_did::Identifier;
use scp_protocol::context::genesis::{
    OperatorSet, genesis_hash, genesis_hash_from_commitment, set_digest,
};

#[test]
fn outside_code_hashes_a_set_digest_from_an_operator_set() -> Result<(), Box<dyn std::error::Error>>
{
    let operator = Identifier::from_bytes([0x11; 32]);
    let set = OperatorSet::new(1, &[operator], operator)?;
    let digest = set_digest(&set);
    let rest_digest = [0x3c; 32];
    let hash = genesis_hash(&digest, &rest_digest);
    assert_eq!(hash, genesis_hash_from_commitment(&set, &rest_digest));
    Ok(())
}
