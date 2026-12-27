//! A caller outside `scp-protocol` attempting each misuse of the context
//! records and the baseline (`05-contexts.md` §5.16.3, §5.16.6 "Join
//! bundle").
//!
//! The misuses that compile run here and must fail with their typed error,
//! each beside a positive control. The misuses the types forbid are
//! `compile_fail` doctests on the items they name: handing raw bytes to
//! `ContextRecord::decode` (E0308, on `decode`), pushing a
//! `ReceivedRecordSig` into a `BaselineFrame` (E0308, on `push_signature`),
//! filling `BaselineFields::governance_state` with bytes (E0308, on
//! `BaselineFields`) and naming `BaselineBody`'s private fields (E0451, on
//! `BaselineBody`). `cargo nextest` runs no doctest; the positive control
//! of each sits beside it in its doctest, and this file exercises the same
//! items through their public paths.

use scp_crypto::p256::{P256SecretKey, SIGNATURE_LEN};
use scp_did::Identifier;
use scp_protocol::context::genesis::OperatorSet;
use scp_protocol::context::governance::state::GovernanceStateValue;
use scp_protocol::context::host_assignment::{CompressedPoint, HostAssignment};
use scp_protocol::context::submission::ItemBytes;
use scp_protocol::context::{
    AssignmentList, AssignmentListError, BaselineBody, BaselineBodyConfig, BaselineFields,
    ContextRecord,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// A §5.13.3 governance state value with no member, no role and no outlet.
const GOVERNANCE_STATE: &[u8] = br#"{"members":[],"memory_scope":"Full","node_list":null,"outlet_policy":{"rules":[]},"outlets":[],"pseudonym_rotation":null,"roles":[],"ttl_deadline":1700003600,"ucan_revocations":[],"voters":[]}"#;

/// The compressed public key of the P-256 scalar of 32 bytes `scalar`.
fn point(scalar: u8) -> Result<CompressedPoint, Box<dyn std::error::Error>> {
    Ok(CompressedPoint::from(
        &P256SecretKey::from_scalar_bytes(&[scalar; 32])?.public_key(),
    ))
}

/// An assignment of the operator of 32 bytes `operator` with keys that
/// decode; the list checks order, not the signature, so it is fixed bytes.
fn assignment(operator: u8) -> Result<HostAssignment, Box<dyn std::error::Error>> {
    Ok(HostAssignment {
        operator: Identifier::from_bytes([operator; 32]),
        assign_seq: 0,
        host_key: point(1)?,
        host_wrap_key: point(2)?,
        key_state_head: [operator; 32],
        signature: [0x11; SIGNATURE_LEN],
    })
}

/// Body fields of one operator's set and assignment.
fn fields(
    host_assignments: AssignmentList,
    operator_set: &OperatorSet,
) -> Result<BaselineFields, Box<dyn std::error::Error>> {
    Ok(BaselineFields {
        genesis_record: b"genesis record".to_vec(),
        governance_state: GovernanceStateValue::decode(GOVERNANCE_STATE)?,
        governance_policy: b"{}".to_vec(),
        capability_ceiling: b"[]".to_vec(),
        economic_policy: b"null".to_vec(),
        key_positions: b"{}".to_vec(),
        open_proposals: b"[]".to_vec(),
        host_assignments,
        operator_set: *operator_set,
    })
}

/// An assignment list out of ascending operator order does not build, so
/// no start or move record carries one; an ascending one does, and its
/// start record reads back.
#[test]
fn unsorted_assignment_list_is_refused() -> TestResult {
    assert_eq!(
        AssignmentList::new(vec![assignment(0x20)?, assignment(0x10)?]),
        Err(AssignmentListError::Order)
    );
    let record = ContextRecord::Start(AssignmentList::new(vec![
        assignment(0x10)?,
        assignment(0x20)?,
    ])?);
    let item = record.encode()?;
    assert_eq!(
        ContextRecord::decode(ItemBytes::new(item.as_slice())?)?,
        record
    );
    Ok(())
}

/// A baseline body builds from the public config and reads back.
#[test]
fn baseline_body_builds_through_its_config() -> TestResult {
    let operator = Identifier::from_bytes([0x10; 32]);
    let body = BaselineBody::new(BaselineBodyConfig {
        p_add: 2,
        entry_digest: [0xe2; 32],
        fields: fields(
            AssignmentList::new(vec![assignment(0x10)?])?,
            &OperatorSet::new(1, &[operator], operator)?,
        )?,
    })?;
    assert_eq!(BaselineBody::decode(&body.encode())?, body);
    Ok(())
}

#[cfg(feature = "testing")]
mod with_test_kel {
    use super::*;
    use scp_crypto::p256::sign_prehash_rfc6979;
    use scp_protocol::context::chain::{
        ChainEntry, ChainEntryFields, RecordSigRequest, RecordSigRequestConfig, SigningAssignment,
    };
    use scp_protocol::context::host_assignment::AssignmentInForce;
    use scp_protocol::context::submission::HeldGenesis;
    use scp_protocol::context::{BaselineError, BaselineFrame, SignedRecord};
    use scp_protocol::test_kel::{Identity, incept, key};
    use std::time::SystemTime;

    const GENESIS_HASH: [u8; 32] = [0x41; 32];
    const P_ADD: u64 = 2;
    const SEED: u8 = 0x30;

    /// An operator with the host pair (`SEED + 3`, `SEED + 4`) installed,
    /// `#active` `SEED + 1`.
    fn operator() -> Result<Identity, Box<dyn std::error::Error>> {
        incept(SEED, SEED + 1, SEED + 2)?.install_hosts(&[(SEED + 3, SEED + 4)])
    }

    /// The operator's assignment of its host pair, signed by its `#active`
    /// key.
    fn signed_assignment(
        operator: &Identity,
    ) -> Result<HostAssignment, Box<dyn std::error::Error>> {
        let mut assignment = HostAssignment {
            operator: operator.identifier,
            assign_seq: 0,
            host_key: scp_protocol::test_kel::host_point(SEED + 3),
            host_wrap_key: scp_protocol::test_kel::host_point(SEED + 4),
            key_state_head: operator.head,
            signature: [0; SIGNATURE_LEN],
        };
        assignment.signature =
            sign_prehash_rfc6979(&key(SEED + 1), &assignment.assignment_digest(&GENESIS_HASH))?;
        Ok(assignment)
    }

    /// A record signature over `record` under the operator's assignment in
    /// force at `position`, through a record-signature request.
    fn sign(
        operator: &Identity,
        record: &dyn SignedRecord,
        position: u64,
    ) -> Result<scp_protocol::context::RecordSig, Box<dyn std::error::Error>> {
        let state = operator.resolved()?;
        let anchored = signed_assignment(operator)?.verify_anchored(
            &HeldGenesis::for_testing(GENESIS_HASH),
            &state,
            SystemTime::now(),
        )?;
        let in_force = AssignmentInForce::for_testing(anchored, position);
        let request = RecordSigRequest::new(RecordSigRequestConfig {
            record,
            assignment: SigningAssignment::InForce(&in_force),
            operator_state: &state,
            now: SystemTime::now(),
        })?;
        let signature = sign_prehash_rfc6979(&key(SEED + 3), &request.digest())?;
        Ok(request.signed(signature)?)
    }

    /// A record signature its operator made over a chain entry at the
    /// baseline's `p_add` is refused by the baseline; one made over the
    /// baseline is taken.
    #[test]
    fn chain_entry_signature_is_refused_by_the_baseline() -> TestResult {
        let operator = operator()?;
        let body = BaselineBody::new(BaselineBodyConfig {
            p_add: P_ADD,
            entry_digest: [0xe2; 32],
            fields: fields(
                AssignmentList::new(vec![signed_assignment(&operator)?])?,
                &OperatorSet::new(1, &[operator.identifier], operator.identifier)?,
            )?,
        })?;
        let mut frame = BaselineFrame::new(GENESIS_HASH, body);
        let entry = ChainEntry::new(ChainEntryFields {
            genesis_hash: GENESIS_HASH,
            position: P_ADD,
            item_hash: [0x21; 32],
            previous_hash: [0x22; 32],
        })?;
        assert_eq!(
            frame.push_signature(sign(&operator, &entry, P_ADD)?),
            Err(BaselineError::SignatureForOtherRecord)
        );
        let sig = sign(&operator, &frame, P_ADD)?;
        frame.push_signature(sig)?;
        assert_eq!(frame.signatures(), [sig]);
        Ok(())
    }
}
