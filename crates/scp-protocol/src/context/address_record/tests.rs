//! Address record tests (`05-contexts.md` §5.16.5 "Address record"), with
//! known answers from spec 25 Vector 118 (`.docs/specs/25-test-vectors.md`
//! §25.38), which reads Vectors 70c, 101, 109 and 111.

use crate::crypto::anchored_key::{AnchoredKeyError, FreshState};
use scp_crypto::p256::P256PublicKey;
use scp_did::{BridgeEndpoint, BridgeTarget, KeyCondition};
use std::time::SystemTime;

use super::*;
use crate::context::chain::ENTRY0_PREVIOUS;
use crate::context::host_assignment::{AssignmentKeyField, HOST_ASSIGNMENT_LEN, VoidCause};
use crate::context::node_address::NodeBridge;
use crate::context::test_fixtures::{
    CarryingRecord, TestOperator, VECTOR_111_ADMIN_ASSIGNMENT, VECTOR_111_MEMBER_ASSIGNMENT,
    VECTOR_118_BRIDGE_TARGET, VECTOR_118_BRIDGED_DIGEST, VECTOR_118_BRIDGED_RECORD,
    VECTOR_118_BRIDGED_ROUTE, VECTOR_118_DIRECT_DIGEST, VECTOR_118_DIRECT_RECORD,
    VECTOR_118_DIRECT_ROUTE, VECTOR_118_WRAPPING_KEY, fixture, two_operators,
    vector_101_genesis_hash, vector_111_signers,
};
use crate::node::service::{
    ServiceEntry, ServiceRecord, decode_service_record_frame, encode_service_record,
    encode_service_record_frame,
};
use crate::test_kel::{TestResult, incept, key};

fn array<const N: usize>(hex_text: &str) -> TestResult<[u8; N]> {
    Ok(hex::decode(hex_text)?
        .try_into()
        .map_err(|_| "hex is not the expected length")?)
}

fn direct(url: &str) -> TestResult<NodeAddress> {
    Ok(NodeAddress::direct(NodeUrl::new(url)?))
}

fn vector_bridged() -> TestResult<NodeAddress> {
    Ok(NodeAddress::bridged(
        BridgeEndpoint::new("wss://bridge.example.com/scp/v1")?,
        NodeBridge {
            bridge_target: BridgeTarget::new(array(VECTOR_118_BRIDGE_TARGET)?)?,
            wrapping_key: P256PublicKey::from_sec1(&hex::decode(VECTOR_118_WRAPPING_KEY)?)?,
        },
    ))
}

/// Vector 118's record over `route`, built and signed by both Vector 111
/// operators at the heads their assignments name.
fn vector_record(route: NodeAddress) -> TestResult<AddressRecord> {
    let mut record = AddressRecord::new(AddressRecordConfig {
        genesis_hash: vector_101_genesis_hash()?,
        sequence: 1,
        assignments: vec![
            HostAssignment::decode(&hex::decode(VECTOR_111_MEMBER_ASSIGNMENT)?)?,
            HostAssignment::decode(&hex::decode(VECTOR_111_ADMIN_ASSIGNMENT)?)?,
        ],
        route,
    })?;
    for (assignment, host) in vector_111_signers()?.iter().rev() {
        record.push_signature(RecordSig::sign_for_testing(
            &record,
            assignment.operator,
            host,
            assignment.key_state_head,
        )?)?;
    }
    Ok(record)
}

fn matches_vector(route: &NodeAddress, route_hex: &str, digest: &str, bytes: &str) -> TestResult {
    assert_eq!(hex::encode(route.to_bytes()?), route_hex);
    let built = vector_record(route.clone())?;
    assert_eq!(hex::encode(built.address_digest()), digest);
    assert_eq!(
        built.signer_rule(),
        SignerRule::Carried(built.fields.assignments.as_slice())
    );
    let encoded = built.encode();
    assert_eq!(hex::encode(&encoded), bytes);
    let read = ReceivedAddressRecord::decode(&encoded)?;
    assert_eq!(read.route(), route);
    assert_eq!(read.sequence(), 1);
    assert_eq!(read.assignments(), built.fields.assignments.as_slice());
    assert_eq!(read.address_digest(), built.address_digest());
    assert_eq!(read.encode(), encoded);
    for sig in read.record_sigs() {
        sig.verify_own_key(&read)?;
    }
    Ok(())
}

/// Criterion 3: Vector 118's direct record.
#[test]
fn address_record_direct_matches_vector_118() -> TestResult {
    matches_vector(
        &direct("wss://node.example.com/scp/v1")?,
        VECTOR_118_DIRECT_ROUTE,
        VECTOR_118_DIRECT_DIGEST,
        VECTOR_118_DIRECT_RECORD,
    )
}

/// Criterion 3: Vector 118's bridged record.
#[test]
fn address_record_bridged_matches_vector_118() -> TestResult {
    matches_vector(
        &vector_bridged()?,
        VECTOR_118_BRIDGED_ROUTE,
        VECTOR_118_BRIDGED_DIGEST,
        VECTOR_118_BRIDGED_RECORD,
    )
}

proptest::proptest! {
    /// Criterion 3: every built record decodes to its own fields and
    /// re-encodes to its bytes, with or without a bridge. A record names
    /// at least one assignment (`address_record_with_no_assignments_rejected`).
    #[test]
    fn address_record_round_trips(sequence in proptest::prelude::any::<u64>(), m in 1usize..=2, bridged in proptest::prelude::any::<bool>(), signed in proptest::prelude::any::<bool>()) {
        let built = (|| -> TestResult<(Vec<u8>, ReceivedAddressRecord, AddressRecord)> {
            let route = if bridged { vector_bridged()? } else { direct("wss://node.example.com/scp/v1")? };
            let mut record = AddressRecord::new(AddressRecordConfig {
                genesis_hash: vector_101_genesis_hash()?,
                sequence,
                assignments: vector_record(route.clone())?.fields.assignments.as_slice()[..m].to_vec(),
                route,
            })?;
            if signed {
                for (assignment, host) in vector_111_signers()?.iter().take(m) {
                    record.push_signature(RecordSig::sign_for_testing(&record, assignment.operator, host, assignment.key_state_head)?)?;
                }
            }
            let bytes = record.encode();
            Ok((bytes.clone(), ReceivedAddressRecord::decode(&bytes)?, record))
        })();
        let Ok((bytes, read, record)) = built else {
            return Err(proptest::test_runner::TestCaseError::fail("a record built"));
        };
        proptest::prop_assert_eq!(read.encode(), bytes);
        proptest::prop_assert_eq!(read.address_digest(), record.address_digest());
        proptest::prop_assert_eq!(read.sequence(), sequence);
    }
}

fn direct_bytes() -> TestResult<Vec<u8>> {
    Ok(hex::decode(VECTOR_118_DIRECT_RECORD)?)
}

/// The offset of `record_sigs` in Vector 118's direct record.
fn sigs_at() -> TestResult<usize> {
    Ok(32 + 8 + 4 + 2 * HOST_ASSIGNMENT_LEN + 4 + hex::decode(VECTOR_118_DIRECT_ROUTE)?.len())
}

/// D1: a record ending inside each field names that field.
#[test]
fn address_record_truncated_in_each_field() -> TestResult {
    let bytes = direct_bytes()?;
    let route_at = 32 + 8 + 4 + 2 * HOST_ASSIGNMENT_LEN;
    for (len, field) in [
        (10, AddressField::GenesisHash),
        (36, AddressField::Sequence),
        (42, AddressField::AssignmentCount),
        (44 + 100, AddressField::Assignment),
        (route_at + 2, AddressField::RouteLength),
        (route_at + 10, AddressField::RouteField),
        (sigs_at()? + 1, AddressField::SignatureCount),
        (sigs_at()? + 4 + 50, AddressField::RecordSignature),
    ] {
        assert_eq!(
            ReceivedAddressRecord::decode(&bytes[..len]),
            Err(AddressRecordError::Truncated(field)),
            "{len}"
        );
    }
    Ok(())
}

/// D2: `m` = 17 and `m` = `u32::MAX` are refused with no assignment byte
/// present to read; `AddressRecord::new` refuses 17 assignments.
#[test]
fn address_record_with_too_many_assignments_rejected() -> TestResult {
    for m in [17, u32::MAX] {
        let mut bytes = vector_101_genesis_hash()?.to_vec();
        bytes.extend_from_slice(&1u64.to_be_bytes());
        bytes.extend_from_slice(&m.to_be_bytes());
        assert_eq!(
            ReceivedAddressRecord::decode(&bytes),
            Err(AddressRecordError::TooManyAssignments(m))
        );
    }
    let one = HostAssignment::decode(&hex::decode(VECTOR_111_MEMBER_ASSIGNMENT)?)?;
    assert_eq!(
        AddressRecord::new(AddressRecordConfig {
            genesis_hash: vector_101_genesis_hash()?,
            sequence: 1,
            assignments: vec![one; 17],
            route: direct("wss://node.example.com/scp/v1")?,
        }),
        Err(AddressRecordError::TooManyAssignments(17))
    );
    Ok(())
}

/// `m` = 0 is refused with no assignment byte read, and
/// `AddressRecord::new` refuses no assignment: an address record names the
/// operators of an operator set, which lists 1 to 16 (§5.16.5 "Address
/// record"; §5.16.6 check 3).
#[test]
fn address_record_with_no_assignments_rejected() -> TestResult {
    let mut bytes = vector_101_genesis_hash()?.to_vec();
    bytes.extend_from_slice(&1u64.to_be_bytes());
    bytes.extend_from_slice(&0u32.to_be_bytes());
    assert_eq!(
        ReceivedAddressRecord::decode(&bytes),
        Err(AddressRecordError::NoAssignments)
    );
    assert_eq!(
        AddressRecord::new(AddressRecordConfig {
            genesis_hash: vector_101_genesis_hash()?,
            sequence: 1,
            assignments: Vec::new(),
            route: direct("wss://node.example.com/scp/v1")?,
        }),
        Err(AddressRecordError::NoAssignments)
    );
    Ok(())
}

/// D3: an assignment whose `host_key` is no point.
#[test]
fn address_record_with_off_curve_host_key_rejected() -> TestResult {
    let mut bytes = direct_bytes()?;
    bytes[44 + 40] = 0x05;
    assert_eq!(
        ReceivedAddressRecord::decode(&bytes),
        Err(AddressRecordError::Assignment(
            HostAssignmentError::NotAPoint(AssignmentKeyField::HostKey)
        ))
    );
    Ok(())
}

/// D4: a `len(route_field)` of `u32::MAX` past the end is refused with no
/// route byte copied; a bridge beside a `ws` URL is refused as the route.
#[test]
fn address_record_route_length_and_plaintext_bridge_rejected() -> TestResult {
    let route_at = 32 + 8 + 4 + 2 * HOST_ASSIGNMENT_LEN;
    let mut bytes = direct_bytes()?;
    bytes[route_at..route_at + 4].copy_from_slice(&u32::MAX.to_be_bytes());
    assert_eq!(
        ReceivedAddressRecord::decode(&bytes),
        Err(AddressRecordError::Truncated(AddressField::RouteField))
    );

    let body = vector_bridged()?
        .bridge()
        .map(NodeBridge::to_bytes)
        .ok_or("bridge")?;
    let url = b"ws://bridge.example.com/scp/v1";
    let mut route = u32::try_from(url.len())?.to_be_bytes().to_vec();
    route.extend_from_slice(url);
    route.extend_from_slice(&u32::try_from(body.len())?.to_be_bytes());
    route.extend_from_slice(&body);
    let mut bytes = direct_bytes()?[..route_at].to_vec();
    bytes.extend_from_slice(&u32::try_from(route.len())?.to_be_bytes());
    bytes.extend_from_slice(&route);
    bytes.extend_from_slice(&0u32.to_be_bytes());
    assert_eq!(
        ReceivedAddressRecord::decode(&bytes),
        Err(AddressRecordError::Route(NodeAddressError::PlaintextBridge))
    );
    Ok(())
}

/// The record signature list: more than `MAX_OPERATORS`, out of order,
/// twice by one operator, and one byte after the last.
#[test]
fn address_record_signature_list_rejected() -> TestResult {
    let bytes = direct_bytes()?;
    let at = sigs_at()?;
    let (head, sigs) = bytes.split_at(at + 4);
    let (first, second) = sigs.split_at(RECORD_SIG_LEN);
    let mut many = bytes[..at].to_vec();
    many.extend_from_slice(&17u32.to_be_bytes());
    assert_eq!(
        ReceivedAddressRecord::decode(&many),
        Err(AddressRecordError::TooManySignatures(17))
    );
    assert_eq!(
        ReceivedAddressRecord::decode(&[head, second, first].concat()),
        Err(AddressRecordError::SignatureOrder)
    );
    assert_eq!(
        ReceivedAddressRecord::decode(&[head, first, first].concat()),
        Err(AddressRecordError::DuplicateOperator)
    );
    let mut trailing = bytes;
    trailing.push(0);
    assert_eq!(
        ReceivedAddressRecord::decode(&trailing),
        Err(AddressRecordError::TrailingBytes(1))
    );
    Ok(())
}

/// D5: `push_signature` refuses a host key no carried assignment names, a
/// signature over another record, and a second signature of one operator.
#[test]
fn push_signature_by_uncarried_host_key_refused() -> TestResult {
    let mut record = vector_record(direct("wss://node.example.com/scp/v1")?)?;
    let [(assignment, host), _] = vector_111_signers()?;
    assert_eq!(
        record.push_signature(RecordSig::sign_for_testing(
            &record,
            assignment.operator,
            &key(0x77),
            assignment.key_state_head,
        )?),
        Err(AddressRecordError::SignerNotCarried)
    );
    let other = vector_record(direct("wss://other.example.com/scp/v1")?)?;
    assert_eq!(
        record.push_signature(RecordSig::sign_for_testing(
            &other,
            assignment.operator,
            &host,
            assignment.key_state_head,
        )?),
        Err(AddressRecordError::SignatureForOtherRecord)
    );
    assert_eq!(
        record.push_signature(record.record_sigs()[0]),
        Err(AddressRecordError::DuplicateOperator)
    );
    assert_eq!(record.record_sigs().len(), 2);
    Ok(())
}

// Acceptance and selection (§5.16.5 "Address record").

/// Two operators, at `threshold`, in one context.
struct Ctx {
    ops: [TestOperator; 2],
    genesis_hash: [u8; 32],
    genesis: HeldGenesis,
    set: OperatorSet,
}

fn ctx_at(threshold: u32) -> TestResult<Ctx> {
    let ops = two_operators(0x10, 0x20)?;
    let genesis_hash = fixture("address genesis");
    let set = OperatorSet::new(
        threshold,
        &[ops[0].operator(), ops[1].operator()],
        ops[0].operator(),
    )?;
    Ok(Ctx {
        ops,
        genesis_hash,
        genesis: HeldGenesis::for_testing(genesis_hash),
        set,
    })
}

fn ctx() -> TestResult<Ctx> {
    ctx_at(2)
}

impl Ctx {
    fn states(&self) -> TestResult<OperatorStates> {
        Ok(OperatorStates::new(vec![
            self.ops[0].state()?,
            self.ops[1].state()?,
        ])?)
    }

    /// Both operators' assignments at `assign_seq` 1.
    fn assignments(&self) -> TestResult<Vec<HostAssignment>> {
        self.ops
            .iter()
            .map(|op| op.assignment(&self.genesis_hash, 1))
            .collect()
    }

    /// A record at `sequence` carrying `assignments` and routed to `url`,
    /// signed by each of `signers` under its host key at its head.
    fn record(
        &self,
        sequence: u64,
        assignments: Vec<HostAssignment>,
        url: &str,
        signers: &[&TestOperator],
    ) -> TestResult<ReceivedAddressRecord> {
        let mut record = AddressRecord::new(AddressRecordConfig {
            genesis_hash: self.genesis_hash,
            sequence,
            assignments,
            route: direct(url)?,
        })?;
        for op in signers {
            record.push_signature(RecordSig::sign_for_testing(
                &record,
                op.operator(),
                &key(op.host.0),
                op.id.head,
            )?)?;
        }
        Ok(ReceivedAddressRecord::decode(&record.encode())?)
    }

    /// The honest record at `sequence`, signed by both operators.
    fn honest(&self, sequence: u64) -> TestResult<ReceivedAddressRecord> {
        self.record(
            sequence,
            self.assignments()?,
            "wss://node.example.com/scp/v1",
            &[&self.ops[0], &self.ops[1]],
        )
    }

    fn accept(
        &self,
        record: ReceivedAddressRecord,
        states: &OperatorStates,
        held: &[VerifiedAssignment],
        accepted: &[AcceptedAddressRecord],
    ) -> Result<AcceptedAddressRecord, AddressRecordError> {
        accept_address_record(
            record,
            AddressAcceptanceInput {
                genesis: &self.genesis,
                operator_set: &self.set,
                held,
                accepted,
                operator_states: states,
                now: SystemTime::now(),
                last_accepted_heads: &[],
            },
        )
    }

    fn select<'r>(
        &self,
        accepted: &'r [AcceptedAddressRecord],
        states: &OperatorStates,
    ) -> Option<&'r AcceptedAddressRecord> {
        select_address_record(
            accepted,
            AddressSelectionInput {
                genesis: &self.genesis,
                operator_set: &self.set,
                held: &[],
                operator_states: states,
                now: SystemTime::now(),
            },
        )
    }
}

/// An honest record signed by both operators is accepted, with its
/// assignments verified and both signers counted.
#[test]
fn honest_address_record_accepted() -> TestResult {
    let c = ctx()?;
    let accepted = c.accept(c.honest(1)?, &c.states()?, &[], &[])?;
    assert_eq!(accepted.assignments().len(), 2);
    assert_eq!(accepted.signers().len(), 2);
    assert_eq!(accepted.record().sequence(), 1);
    Ok(())
}

/// R1, criterion 5: an assignment whose signature fails.
#[test]
fn address_record_rejects_forged_assignment_signature() -> TestResult {
    let c = ctx()?;
    let mut assignments = c.assignments()?;
    assignments[0].signature[20] ^= 0x01;
    let record = c.record(
        1,
        assignments,
        "wss://node.example.com/scp/v1",
        &[&c.ops[0], &c.ops[1]],
    )?;
    assert!(matches!(
        c.accept(record, &c.states()?, &[], &[]),
        Err(AddressRecordError::Assignment(
            HostAssignmentError::Signature(_)
        ))
    ));
    Ok(())
}

/// R1, criterion 5: an assignment void because its operator rotated the
/// `#active` key that signed it.
#[test]
fn address_record_with_void_assignment_rejected() -> TestResult {
    let mut c = ctx()?;
    let record = c.honest(1)?;
    c.ops[0].id = c.ops[0].id.clone().rotate(0x1f)?;
    assert_eq!(
        c.accept(record, &c.states()?, &[], &[]),
        Err(AddressRecordError::Assignment(HostAssignmentError::Void(
            VoidCause::ActiveKeyDropped { at: 2 }
        )))
    );
    Ok(())
}

/// R2, criterion 5: an assignment below one the reader holds from its
/// verified chain is not current.
#[test]
fn address_record_rejects_superseded_assignment() -> TestResult {
    let c = ctx()?;
    let higher = c.ops[0].assignment(&c.genesis_hash, 2)?.accept_current(
        ReaderGenesis::Held(&c.genesis),
        &FreshState::check(&c.ops[0].state()?, SystemTime::now())?,
    )?;
    assert_eq!(
        c.accept(c.honest(1)?, &c.states()?, &[higher], &[]),
        Err(AddressRecordError::NotCurrent)
    );
    Ok(())
}

/// R6, criterion 5: one operator's record signature missing at threshold 2.
#[test]
fn address_record_rejects_missing_host_signature() -> TestResult {
    let c = ctx()?;
    let record = c.record(
        1,
        c.assignments()?,
        "wss://node.example.com/scp/v1",
        &[&c.ops[1]],
    )?;
    assert_eq!(
        c.accept(record, &c.states()?, &[], &[]),
        Err(AddressRecordError::Acceptance(
            AcceptanceError::BelowThreshold {
                counted: 1,
                threshold: 2
            }
        ))
    );
    Ok(())
}

/// R3, criterion 5: operator V's assignment with only another identity's
/// state for it: a stranger whose log lists V's host pair.
#[test]
fn address_record_rejects_assignment_checked_against_other_operators_state() -> TestResult {
    let c = ctx()?;
    let stranger = incept(0x50, 0x51, 0x52)?.install_hosts(&[c.ops[0].host])?;
    let states = OperatorStates::new(vec![stranger.resolved()?, c.ops[1].state()?])?;
    assert_eq!(
        c.accept(c.honest(1)?, &states, &[], &[]),
        Err(AddressRecordError::NoStateForOperator)
    );
    Ok(())
}

/// R4: a record whose host key its operator's log later lists `Retired`
/// fails at the maximum sequence.
#[test]
fn former_host_key_record_fails_whatever_its_sequence() -> TestResult {
    let mut c = ctx()?;
    let record = c.honest(u64::MAX)?;
    let host = c.ops[0].host.0;
    c.ops[0].id = c.ops[0].id.clone().drop_host(host, KeyCondition::Retired)?;
    assert_eq!(
        c.accept(record, &c.states()?, &[], &[]),
        Err(AddressRecordError::HostKeyNotCurrent)
    );
    Ok(())
}

/// R5, S3, criterion 9: a stranger's own valid assignment beside one
/// operator's, at the maximum sequence, is refused before any signature
/// work, and the honest record at sequence 1 is selected.
///
/// Mutant (run, then restored): the operator check moved after
/// `accept_live`.
#[test]
fn stranger_address_record_at_max_sequence_loses_selection() -> TestResult {
    let c = ctx()?;
    let stranger = TestOperator::new(0x60)?;
    let states = OperatorStates::new(vec![
        c.ops[0].state()?,
        c.ops[1].state()?,
        stranger.state()?,
    ])?;
    let record = c.record(
        u64::MAX,
        vec![
            c.ops[0].assignment(&c.genesis_hash, 1)?,
            stranger.assignment(&c.genesis_hash, 1)?,
        ],
        "wss://stranger.example.com/scp/v1",
        &[&c.ops[0], &stranger],
    )?;
    assert_eq!(
        c.accept(record, &states, &[], &[]),
        Err(AddressRecordError::OperatorSetMismatch)
    );
    let honest = [c.accept(c.honest(1)?, &states, &[], &[])?];
    assert_eq!(
        c.select(&honest, &states).map(|r| r.record().sequence()),
        Some(1)
    );
    Ok(())
}

/// R5, criterion 9: a record omitting one operator.
#[test]
fn address_record_omitting_an_operator_rejected() -> TestResult {
    let c = ctx_at(1)?;
    let record = c.record(
        1,
        vec![c.ops[0].assignment(&c.genesis_hash, 1)?],
        "wss://node.example.com/scp/v1",
        &[&c.ops[0]],
    )?;
    assert_eq!(
        c.accept(record, &c.states()?, &[], &[]),
        Err(AddressRecordError::OperatorSetMismatch)
    );
    Ok(())
}

/// R5, criterion 9: a record naming one operator twice is refused where
/// it is built and where it is read, so no reader ever evaluates it.
#[test]
fn address_record_naming_one_operator_twice_rejected() -> TestResult {
    let c = ctx()?;
    let mut assignments = c.assignments()?;
    assignments.push(c.ops[0].assignment(&c.genesis_hash, 2)?);
    assert_eq!(
        AddressRecord::new(AddressRecordConfig {
            genesis_hash: c.genesis_hash,
            sequence: 1,
            assignments,
            route: direct("wss://node.example.com/scp/v1")?,
        }),
        Err(AddressRecordError::DuplicateAssignmentOperator)
    );
    let bytes = direct_bytes()?;
    let first = &bytes[44..44 + HOST_ASSIGNMENT_LEN];
    let twice = [
        &bytes[..44],
        first,
        first,
        &bytes[44 + 2 * HOST_ASSIGNMENT_LEN..],
    ]
    .concat();
    assert_eq!(
        ReceivedAddressRecord::decode(&twice),
        Err(AddressRecordError::DuplicateAssignmentOperator)
    );
    Ok(())
}

/// D2: assignments out of ascending operator order are refused at decode;
/// `AddressRecord::new` sorts a caller's reversed list into the one
/// encoding, Vector 118's.
///
/// Mutant (run, then restored): the decoder's order check removed.
#[test]
fn address_record_with_assignments_out_of_order_rejected() -> TestResult {
    let bytes = direct_bytes()?;
    let (first, second) = (
        &bytes[44..44 + HOST_ASSIGNMENT_LEN],
        &bytes[44 + HOST_ASSIGNMENT_LEN..44 + 2 * HOST_ASSIGNMENT_LEN],
    );
    let swapped = [
        &bytes[..44],
        second,
        first,
        &bytes[44 + 2 * HOST_ASSIGNMENT_LEN..],
    ]
    .concat();
    assert_eq!(
        ReceivedAddressRecord::decode(&swapped),
        Err(AddressRecordError::AssignmentOrder)
    );
    let reversed = AddressRecord::new(AddressRecordConfig {
        genesis_hash: vector_101_genesis_hash()?,
        sequence: 1,
        assignments: vec![
            HostAssignment::decode(&hex::decode(VECTOR_111_ADMIN_ASSIGNMENT)?)?,
            HostAssignment::decode(&hex::decode(VECTOR_111_MEMBER_ASSIGNMENT)?)?,
        ],
        route: direct("wss://node.example.com/scp/v1")?,
    })?;
    assert_eq!(
        hex::encode(reversed.address_digest()),
        VECTOR_118_DIRECT_DIGEST
    );
    Ok(())
}

/// D3: an address record carrying an assignment the reader holds, under a
/// second valid signature over the same fields, is accepted: the two are
/// one assignment because their `assignment_digest` values are equal.
///
/// Mutant (run, then restored): `is_same_assignment` compares whole
/// values, signatures included.
#[test]
fn address_record_carrying_a_held_assignment_signed_again_accepted() -> TestResult {
    let c = ctx()?;
    let states = c.states()?;
    let held_copy = c.ops[0].assignment(&c.genesis_hash, 1)?;
    let held = [held_copy.accept_current(
        ReaderGenesis::Held(&c.genesis),
        &FreshState::check(&c.ops[0].state()?, SystemTime::now())?,
    )?];
    let again = HostAssignment {
        signature: scp_crypto::p256::testing::sign_prehash_hedged(
            &key(c.ops[0].active),
            &held_copy.assignment_digest(&c.genesis_hash),
            [0x5a; 32],
        )?,
        ..held_copy
    };
    assert_ne!(again.signature, held_copy.signature);
    let record = c.record(
        1,
        vec![again, c.ops[1].assignment(&c.genesis_hash, 1)?],
        "wss://node.example.com/scp/v1",
        &[&c.ops[0], &c.ops[1]],
    )?;
    let accepted = [c.accept(record, &states, &held, &[])?];
    assert_eq!(
        select_address_record(
            &accepted,
            AddressSelectionInput {
                genesis: &c.genesis,
                operator_set: &c.set,
                held: &held,
                operator_states: &states,
                now: SystemTime::now(),
            },
        ),
        Some(&accepted[0])
    );
    Ok(())
}

/// D1: a record accepted under operator set {A, B, C} is not selected once
/// the reader's verified head holds {A, B}, though its sequence is higher
/// and every assignment it carries stays current; the record accepted
/// under {A, B} is.
///
/// Mutant (run, then restored): the operator-set check removed from
/// selection.
#[test]
fn record_naming_a_removed_operator_not_selected() -> TestResult {
    let mut ops = vec![
        TestOperator::new(0x10)?,
        TestOperator::new(0x20)?,
        TestOperator::new(0x30)?,
    ];
    ops.sort_by(|a, b| a.operator().as_bytes().cmp(b.operator().as_bytes()));
    let ids: Vec<Identifier> = ops.iter().map(TestOperator::operator).collect();
    let genesis_hash = fixture("address genesis");
    let genesis = HeldGenesis::for_testing(genesis_hash);
    let three = OperatorSet::new(2, &ids, ids[0])?;
    let two = OperatorSet::new(2, &ids[..2], ids[0])?;
    let states = OperatorStates::new(
        ops.iter()
            .map(TestOperator::state)
            .collect::<TestResult<_>>()?,
    )?;
    let build = |sequence: u64, members: &[TestOperator]| -> TestResult<ReceivedAddressRecord> {
        let mut record = AddressRecord::new(AddressRecordConfig {
            genesis_hash,
            sequence,
            assignments: members
                .iter()
                .map(|op| op.assignment(&genesis_hash, 1))
                .collect::<TestResult<_>>()?,
            route: direct(&format!("wss://seq{sequence}.example.com/scp/v1"))?,
        })?;
        for op in &members[..2] {
            record.push_signature(RecordSig::sign_for_testing(
                &record,
                op.operator(),
                &key(op.host.0),
                op.id.head,
            )?)?;
        }
        Ok(ReceivedAddressRecord::decode(&record.encode())?)
    };
    let accept = |record, set: &OperatorSet, accepted: &[AcceptedAddressRecord]| {
        accept_address_record(
            record,
            AddressAcceptanceInput {
                genesis: &genesis,
                operator_set: set,
                held: &[],
                accepted,
                operator_states: &states,
                now: SystemTime::now(),
                last_accepted_heads: &[],
            },
        )
    };
    let old = accept(build(10, &ops)?, &three, &[])?;
    let new = accept(build(5, &ops[..2])?, &two, std::slice::from_ref(&old))?;
    let accepted = [old, new];
    let select = |set: &OperatorSet| {
        select_address_record(
            &accepted,
            AddressSelectionInput {
                genesis: &genesis,
                operator_set: set,
                held: &[],
                operator_states: &states,
                now: SystemTime::now(),
            },
        )
        .map(|record| record.record().sequence())
    };
    assert_eq!(select(&three), Some(10));
    assert_eq!(select(&two), Some(5));
    Ok(())
}

/// R7: a record with the assignments of an accepted record needs a higher
/// sequence than it.
#[test]
fn equal_assignments_need_higher_sequence() -> TestResult {
    let c = ctx()?;
    let states = c.states()?;
    let accepted = [c.accept(c.honest(3)?, &states, &[], &[])?];
    for sequence in [2, 3] {
        let record = c.record(
            sequence,
            c.assignments()?,
            "wss://moved.example.com/scp/v1",
            &[&c.ops[0], &c.ops[1]],
        )?;
        assert_eq!(
            c.accept(record, &states, &[], &accepted),
            Err(AddressRecordError::SequenceNotAbove),
            "{sequence}"
        );
    }
    c.accept(c.honest(4)?, &states, &[], &accepted)?;
    Ok(())
}

/// The tie rule of spec 09 §9.10.12: at threshold 1, a copy of an accepted
/// record stripped of one signature is refused at that record's sequence
/// and never displaces it in selection; the full record takes over from a
/// stripped copy accepted first.
///
/// Mutant (run, then restored): selection keeps the later of two records
/// at one sequence whatever their signers.
#[test]
fn stripped_address_record_copy_never_displaces_its_record() -> TestResult {
    let c = ctx_at(1)?;
    let states = c.states()?;
    let full = c.honest(1)?;
    let stripped = c.record(
        1,
        c.assignments()?,
        "wss://node.example.com/scp/v1",
        &[&c.ops[0]],
    )?;
    assert_eq!(full.address_digest(), stripped.address_digest());

    let full_first = c.accept(full.clone(), &states, &[], &[])?;
    assert_eq!(
        c.accept(
            stripped.clone(),
            &states,
            &[],
            std::slice::from_ref(&full_first)
        ),
        Err(AddressRecordError::SequenceNotAbove)
    );
    let stripped_alone = c.accept(stripped, &states, &[], &[])?;
    assert_eq!(stripped_alone.signers().len(), 1);
    let order = [full_first, stripped_alone.clone()];
    assert_eq!(c.select(&order, &states), Some(&order[0]));

    let full_later = c.accept(full, &states, &[], std::slice::from_ref(&stripped_alone))?;
    let order = [stripped_alone, full_later];
    assert_eq!(c.select(&order, &states), Some(&order[1]));
    Ok(())
}

/// R8, criterion 7: a record carrying a higher-ordered assignment of
/// operator 0 fails acceptance; the honest record is then accepted and its
/// assignment is operator 0's current one, as a record that carries the
/// reader's current assignments (an `Accept`) checks. The reader's held
/// set is a shared slice and a refused record's assignments reach no
/// caller, so no refusal can add them.
#[test]
fn assignment_in_rejected_record_counts_for_nothing() -> TestResult {
    let c = ctx()?;
    let states = c.states()?;
    let mut held: Vec<VerifiedAssignment> = Vec::new();
    let mut higher = c.assignments()?;
    higher[0] = c.ops[0].assignment(&c.genesis_hash, 5)?;
    let refused = c.record(2, higher, "wss://node.example.com/scp/v1", &[&c.ops[1]])?;
    assert!(matches!(
        c.accept(refused, &states, &held, &[]),
        Err(AddressRecordError::Acceptance(_))
    ));
    let accepted = [c.accept(c.honest(1)?, &states, &held, &[])?];
    held.extend_from_slice(accepted[0].assignments());

    let current: Vec<CurrentAssignment> = c
        .ops
        .iter()
        .map(|op| {
            let pool: Vec<VerifiedAssignment> = held
                .iter()
                .filter(|v| v.assignment().operator == op.operator())
                .copied()
                .collect();
            Ok(current_assignment(
                ReaderGenesis::Held(&c.genesis),
                &pool,
                &op.state()?,
            )?)
        })
        .collect::<TestResult<_>>()?;
    assert_eq!(current[0].assignment().assign_seq, 1);
    let link = CarryingRecord {
        genesis_hash: c.genesis_hash,
        assignments: current
            .iter()
            .map(|current| *current.assignment())
            .collect(),
        digest: fixture("link digest"),
    };
    let sigs = c
        .ops
        .iter()
        .map(|op| {
            let sig =
                RecordSig::sign_for_testing(&link, op.operator(), &key(op.host.0), op.id.head)?;
            Ok(ReceivedRecordSig::decode(&sig.encode())?)
        })
        .collect::<TestResult<Vec<_>>>()?;
    accept_live(
        &link,
        &sigs,
        LiveAcceptanceInput {
            genesis: &c.genesis,
            operator_set: &c.set,
            signers: SignerAssignments::Current(&current),
            operator_states: &states,
            now: SystemTime::now(),
            last_accepted_heads: &[],
        },
    )?;
    assert_eq!(c.select(&accepted, &states), Some(&accepted[0]));
    Ok(())
}

/// S1: of accepted current records at sequences 1 and 3, sequence 3.
#[test]
fn highest_sequence_current_record_selected() -> TestResult {
    let c = ctx()?;
    let states = c.states()?;
    let first = c.accept(c.honest(1)?, &states, &[], &[])?;
    let third = c.accept(c.honest(3)?, &states, &[], std::slice::from_ref(&first))?;
    let accepted = [first, third];
    assert_eq!(
        c.select(&accepted, &states).map(|r| r.record().sequence()),
        Some(3)
    );
    Ok(())
}

/// S2 and S5: once the host key the selected record's current assignment
/// names is dropped, no record is current, because a lower-ordered
/// assignment does not become current again (§5.16.5 "Host assignment").
#[test]
fn no_record_selected_after_its_host_key_dropped() -> TestResult {
    let mut c = ctx()?;
    let states = c.states()?;
    let first = c.accept(c.honest(1)?, &states, &[], &[])?;
    c.ops[0].id = c.ops[0].id.clone().install_hosts(&[(0x1e, 0x1f)])?;
    let moved_op = TestOperator {
        host: (0x1e, 0x1f),
        ..c.ops[0].clone()
    };
    let states = c.states()?;
    let third_record = c.record(
        3,
        vec![
            moved_op.assignment(&c.genesis_hash, 2)?,
            c.ops[1].assignment(&c.genesis_hash, 1)?,
        ],
        "wss://node.example.com/scp/v1",
        &[&moved_op, &c.ops[1]],
    )?;
    let third = c.accept(third_record, &states, &[], std::slice::from_ref(&first))?;
    let accepted = [first, third];
    assert_eq!(
        c.select(&accepted, &states).map(|r| r.record().sequence()),
        Some(3)
    );

    c.ops[0].id = c.ops[0].id.clone().drop_host(0x1e, KeyCondition::Retired)?;
    assert_eq!(c.select(&accepted, &c.states()?), None);
    Ok(())
}

/// S5: no accepted record is current once an operator's `#active` key
/// rotates, which voids its assignment.
#[test]
fn no_record_selected_when_none_current() -> TestResult {
    let mut c = ctx()?;
    let accepted = [c.accept(c.honest(1)?, &c.states()?, &[], &[])?];
    c.ops[1].id = c.ops[1].id.clone().rotate(0x2f)?;
    assert_eq!(c.select(&accepted, &c.states()?), None);
    Ok(())
}

/// S4, criterion 6: a stranger marking the selected record's host key
/// `Compromised` in its own log leaves the record selected.
#[test]
fn address_branch_selected_when_stranger_marks_its_host_key() -> TestResult {
    let c = ctx()?;
    let accepted = [c.accept(c.honest(1)?, &c.states()?, &[], &[])?];
    let host = c.ops[0].host;
    let stranger = incept(0x50, 0x51, 0x52)?
        .install_hosts(&[host])?
        .drop_host(host.0, KeyCondition::Compromised)?;
    let states = OperatorStates::new(vec![
        stranger.resolved()?,
        c.ops[0].state()?,
        c.ops[1].state()?,
    ])?;
    assert_eq!(c.select(&accepted, &states), Some(&accepted[0]));
    Ok(())
}

/// A record of another context is refused first.
#[test]
fn address_record_of_another_context_rejected() -> TestResult {
    let c = ctx()?;
    let other = Ctx {
        genesis: HeldGenesis::for_testing(ENTRY0_PREVIOUS),
        ..ctx()?
    };
    assert_eq!(
        other.accept(c.honest(1)?, &c.states()?, &[], &[]),
        Err(AddressRecordError::ContextMismatch)
    );
    Ok(())
}

// The node set (criterion 10).

fn url(host: &str) -> TestResult<NodeUrl> {
    Ok(NodeUrl::new(&format!("wss://{host}/scp/v1"))?)
}

/// `op`'s service record listing `urls` as `SCPNode` entries, signed by its
/// `#active` key and verified as a reader verifies it.
fn service(op: &TestOperator, urls: &[NodeUrl]) -> TestResult<VerifiedServiceRecord> {
    let record = ServiceRecord {
        identifier: op.operator(),
        sequence: 1,
        entries: urls
            .iter()
            .enumerate()
            .map(|(at, url)| ServiceEntry::scp_node(format!("node-{at}"), url))
            .collect(),
    };
    let encoded = encode_service_record(&record)?;
    let signature =
        scp_crypto::p256::sign_prehash_rfc6979(&key(op.active), &encoded.signing_digest())?;
    let signed = encode_service_record_frame(encoded, &signature, &op.id.retained()?)?;
    Ok(decode_service_record_frame(signed.frame())?.verify(&op.state()?)?)
}

/// N1: the operators' `SCPNode` entries in ascending operator order, each
/// once, whatever order the records come in; the node list is not read.
#[test]
fn address_record_nodes_are_operators_scpnode_entries() -> TestResult {
    let c = ctx()?;
    let (u1, u2, u3) = (
        url("one.example.com")?,
        url("two.example.com")?,
        url("three.example.com")?,
    );
    let records = [
        service(&c.ops[1], &[u2.clone(), u1.clone()])?,
        service(&c.ops[0], &[u1.clone(), u3.clone()])?,
    ];
    assert_eq!(
        address_record_nodes(&c.set, &records, &[url("list.example.com")?])?,
        vec![u1, u3, u2]
    );
    Ok(())
}

/// N2: when no operator lists a node, every node-list entry, each once.
#[test]
fn address_record_nodes_fall_back_to_node_list_when_no_operator_lists_a_node() -> TestResult {
    let c = ctx()?;
    let records = [service(&c.ops[0], &[])?, service(&c.ops[1], &[])?];
    let (l1, l2) = (url("list-one.example.com")?, url("list-two.example.com")?);
    assert_eq!(
        address_record_nodes(&c.set, &records, &[l1.clone(), l2.clone(), l1.clone()])?,
        vec![l1, l2]
    );
    assert_eq!(
        address_record_nodes(&c.set, &[], &[])?,
        Vec::<NodeUrl>::new()
    );
    Ok(())
}

/// N3: one operator listing a node is enough to leave the node list out.
///
/// Mutant (run, then restored): the node list read when any operator lists
/// no node.
#[test]
fn address_record_nodes_ignore_node_list_when_one_operator_lists_a_node() -> TestResult {
    let c = ctx()?;
    let u2 = url("two.example.com")?;
    let records = [
        service(&c.ops[0], &[])?,
        service(&c.ops[1], std::slice::from_ref(&u2))?,
    ];
    assert_eq!(
        address_record_nodes(&c.set, &records, &[url("list.example.com")?])?,
        vec![u2]
    );
    Ok(())
}

/// N4: a non-operator's service record, and two of one operator.
#[test]
fn address_record_nodes_refuse_a_non_operators_service_record() -> TestResult {
    let c = ctx()?;
    let stranger = TestOperator::new(0x60)?;
    let u1 = url("one.example.com")?;
    assert_eq!(
        address_record_nodes(
            &c.set,
            &[service(&stranger, std::slice::from_ref(&u1))?],
            &[]
        ),
        Err(AddressNodesError::NotAnOperator)
    );
    let twice = [
        service(&c.ops[0], std::slice::from_ref(&u1))?,
        service(&c.ops[0], &[])?,
    ];
    assert_eq!(
        address_record_nodes(&c.set, &twice, &[]),
        Err(AddressNodesError::DuplicateServiceRecord)
    );
    Ok(())
}

/// `09-security-model.md` §9.7.1: a reader accepts and selects an address
/// record only over operator states fresh at its own time. Over states
/// exactly `MAX_ATTESTATION_KEY_RESOLUTION_STALENESS` old, acceptance
/// refuses with the stale-state refusal before any assignment is read, and
/// the selection keeps no record, because a host key an older state lists
/// `Current` may be one a later event dropped; at the last instant inside
/// the bound both pass.
#[test]
fn address_record_refused_and_unselected_under_stale_states() -> TestResult {
    let c = ctx()?;
    let at = SystemTime::now();
    let (inside, past) = crate::test_kel::freshness_edges(at);
    let states = OperatorStates::new(vec![
        c.ops[0].id.resolved_at(at)?,
        c.ops[1].id.resolved_at(at)?,
    ])?;
    let accept = |record, now| {
        accept_address_record(
            record,
            AddressAcceptanceInput {
                genesis: &c.genesis,
                operator_set: &c.set,
                held: &[],
                accepted: &[],
                operator_states: &states,
                now,
                last_accepted_heads: &[],
            },
        )
    };
    assert_eq!(
        accept(c.honest(1)?, past).err(),
        Some(AddressRecordError::Assignment(HostAssignmentError::Key(
            AnchoredKeyError::StaleKeyState
        )))
    );
    let accepted = [accept(c.honest(1)?, inside)?];
    let select = |now| {
        select_address_record(
            &accepted,
            AddressSelectionInput {
                genesis: &c.genesis,
                operator_set: &c.set,
                held: &[],
                operator_states: &states,
                now,
            },
        )
    };
    assert_eq!(select(inside), Some(&accepted[0]));
    assert_eq!(select(past), None);
    Ok(())
}
