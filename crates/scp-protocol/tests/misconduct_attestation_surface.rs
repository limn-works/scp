//! A context misconduct attestation read outside the crate
//! (`07-trust-validation-and-capabilities.md` §7.4.2): its public codec is
//! the one way to build it from bytes. This is the positive control of the
//! `compile_fail` example on `ContextMisconductAttestation`, which shows
//! that a credential-layer `Attestation` does not convert into it.

use scp_crypto::signature_field::{SCP_SIGNATURE_BYTES, ScpSignature};
use scp_did::Identifier;
use scp_protocol::context::misconduct::{
    ContextMisconductAttestation, MISCONDUCT_ATTESTATION_LEN, MisconductAttestationFields,
    MisconductDecodeError,
};

#[test]
fn misconduct_attestation_builds_from_its_own_parts_outside_the_crate()
-> Result<(), Box<dyn std::error::Error>> {
    let fields = MisconductAttestationFields {
        issuer: Identifier::from_bytes([0x11; 32]),
        key_state_head: [0x22; 32],
        genesis_hash: [0x33; 32],
        operator: Identifier::from_bytes([0x44; 32]),
        evidence_hash: [0x55; 32],
        issued_at: 7,
    };
    // An all-zero field decodes: `len` 0 and a zero fill (§9.5). Decoding
    // checks no signature, which only `verify` reads.
    let signature = ScpSignature::decode(&[0u8; SCP_SIGNATURE_BYTES])?;
    let attestation = ContextMisconductAttestation::from_parts(fields, signature);
    let bytes = attestation.encode();
    assert_eq!(bytes.len(), MISCONDUCT_ATTESTATION_LEN);
    assert_eq!(
        ContextMisconductAttestation::decode(&bytes),
        Ok(attestation)
    );
    assert_eq!(
        ContextMisconductAttestation::decode(&bytes[1..]),
        Err(MisconductDecodeError::Length { got: 4_899 })
    );
    Ok(())
}
