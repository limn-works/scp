//! Address record tests (`05-contexts.md` §5.16.5 "Address record"). The
//! route fields are spec 25 Vector 118's (`.docs/specs/25-test-vectors.md`
//! §25.38), which no key enters; the record bytes carry randomized
//! composite signatures, so the tests check their layout and digest
//! preimage structurally.

use crate::crypto::anchored_key::{AnchoredKeyError, FreshState};
use scp_did::{BridgeEndpoint, BridgeTarget, KeyCondition};
use std::time::SystemTime;

use super::*;
use crate::context::chain::ENTRY0_PREVIOUS;
use crate::context::host_assignment::{HOST_ASSIGNMENT_LEN, VoidCause};
use crate::context::node_address::NodeBridge;
use crate::context::test_fixtures::{
    CarryingRecord, TestOperator, VECTOR_118_BRIDGE_TARGET, VECTOR_118_BRIDGED_ROUTE_HEAD,
    VECTOR_118_DIRECT_ROUTE, VECTOR_118_WRAPPING_KEY_SEED, fixture, sign_active, two_operators,
    vector_101_genesis_hash,
};
use crate::node::service::{
    ServiceEntry, ServiceRecord, decode_service_record_frame, encode_service_record,
    encode_service_record_frame,
};
use crate::test_kel::{TestResult, incept, key, wrap_key};

/// The MLS ciphersuite the test records carry (`09-security-model.md`
/// §9.5, "The suite table").
const SUITE: u16 = 0xF014;

fn array<const N: usize>(hex_text: &str) -> TestResult<[u8; N]> {
    Ok(hex::decode(hex_text)?
        .try_into()
        .map_err(|_| "hex is not the expected length")?)
}

fn direct(url: &str) -> TestResult<NodeAddress> {
    Ok(NodeAddress::direct(NodeUrl::new(url)?))
}

/// Vector 118's MLKEM1024-P384 fixture `wrapping_key`.
fn vector_118_wrapping_key() -> TestResult<scp_crypto::mlkem1024p384::MlKem1024P384PublicKey> {
    Ok(
        scp_crypto::mlkem1024p384::MlKem1024P384PrivateKey::from_seed(&zeroize::Zeroizing::new(
            array(VECTOR_118_WRAPPING_KEY_SEED)?,
        ))?
        .public_key(),
    )
}

fn vector_bridged() -> TestResult<NodeAddress> {
    Ok(NodeAddress::bridged(
        BridgeEndpoint::new("wss://bridge.example.com/scp/v1")?,
        NodeBridge {
            bridge_target: BridgeTarget::new(array(VECTOR_118_BRIDGE_TARGET)?)?,
            wrapping_key: vector_118_wrapping_key()?,
        },
    ))
}

/// The two operators of the fixed records, in ascending byte order; the
/// first is the leaf operator, whose host wrapping key the record carries.
fn fixed_operators() -> TestResult<[TestOperator; 2]> {
    two_operators(0x10, 0x20)
}

/// A record over `route` of Vector 101's context at sequence 1, carrying
/// both fixed operators' assignments and the leaf operator's host wrapping
/// key, with no record signature.
fn unsigned_record(route: NodeAddress) -> TestResult<AddressRecord> {
    let genesis_hash = vector_101_genesis_hash()?;
    let ops = fixed_operators()?;
    Ok(AddressRecord::new(AddressRecordConfig {
        genesis_hash,
        sequence: 1,
        suite: SUITE,
        assignments: vec![
            ops[1].assignment(&genesis_hash, 0)?,
            ops[0].assignment(&genesis_hash, 0)?,
        ],
        host_wrap_key: wrap_key(ops[0].host.1)?,
        route,
    })?)
}

/// [`unsigned_record`] signed by both fixed operators' host keys at the
/// heads their assignments name.
fn vector_record(route: NodeAddress) -> TestResult<AddressRecord> {
    let mut record = unsigned_record(route)?;
    for op in fixed_operators()?.iter().rev() {
        record.push_signature(RecordSig::sign_for_testing(
            &record,
            op.operator(),
            &key(op.host.0)?,
            op.id.head,
        )?)?;
    }
    Ok(record)
}

/// `SHA-256("SCP-CONTEXT-ADDRESS-V5:" ‖ genesis_hash ‖ BE64(sequence) ‖
/// BE16(suite) ‖ BE32(m) ‖ m × assignment_digest ‖ host_wrap_key ‖
/// BE32(len(route_field)) ‖ route_field)`, computed here from the fields.
fn expected_digest(record: &AddressRecord, route_field: &[u8]) -> TestResult<[u8; 32]> {
    let genesis_hash = vector_101_genesis_hash()?;
    let mut preimage = b"SCP-CONTEXT-ADDRESS-V5:".to_vec();
    preimage.extend_from_slice(&genesis_hash);
    preimage.extend_from_slice(&1u64.to_be_bytes());
    preimage.extend_from_slice(&SUITE.to_be_bytes());
    let assignments = record.fields.assignments.as_slice();
    preimage.extend_from_slice(&u32::try_from(assignments.len())?.to_be_bytes());
    for assignment in assignments {
        preimage.extend_from_slice(&assignment.assignment_digest(&genesis_hash));
    }
    preimage.extend_from_slice(wrap_key(fixed_operators()?[0].host.1)?.as_bytes());
    preimage.extend_from_slice(&u32::try_from(route_field.len())?.to_be_bytes());
    preimage.extend_from_slice(route_field);
    Ok(<sha2::Sha256 as sha2::Digest>::digest(&preimage).into())
}

fn matches_vector(route: &NodeAddress, route_hex: &str) -> TestResult {
    let route_field = route.to_bytes()?;
    assert_eq!(hex::encode(&route_field), route_hex);
    let built = vector_record(route.clone())?;
    assert_eq!(ADDRESS_TAG, b"SCP-CONTEXT-ADDRESS-V5:");
    assert_eq!(
        built.address_digest(),
        expected_digest(&built, &route_field)?
    );
    assert_eq!(
        built.signer_rule(),
        SignerRule::Carried(built.fields.assignments.as_slice())
    );
    let encoded = built.encode();
    assert_eq!(
        encoded.len(),
        32 + 8
            + 2
            + 4
            + 2 * HOST_ASSIGNMENT_LEN
            + HOST_WRAP_KEY_LEN
            + 4
            + route_field.len()
            + 4
            + 2 * RECORD_SIG_LEN
    );
    let wrap_at = 46 + 2 * HOST_ASSIGNMENT_LEN;
    assert_eq!(encoded[40..42], SUITE.to_be_bytes());
    assert_eq!(
        &encoded[wrap_at..wrap_at + HOST_WRAP_KEY_LEN],
        wrap_key(fixed_operators()?[0].host.1)?
            .as_bytes()
            .as_slice()
    );
    let read = ReceivedAddressRecord::decode(&encoded)?;
    assert_eq!(read.route(), route);
    assert_eq!(read.sequence(), 1);
    assert_eq!(read.suite(), SUITE);
    assert_eq!(read.assignments(), built.fields.assignments.as_slice());
    assert_eq!(read.address_digest(), built.address_digest());
    assert_eq!(read.encode(), encoded);
    let ops = fixed_operators()?;
    for sig in read.record_sigs() {
        let signer = ops
            .iter()
            .find(|op| op.operator() == sig.operator)
            .ok_or("a fixed operator signed")?;
        sig.verify_under_key(&read, &crate::test_kel::public_key(signer.host.0)?)?;
    }
    Ok(())
}

/// Criterion 3: a direct record over Vector 118's direct route.
#[test]
fn address_record_direct_matches_vector_118_route() -> TestResult {
    matches_vector(
        &direct("wss://node.example.com/scp/v1")?,
        VECTOR_118_DIRECT_ROUTE,
    )
}

/// Criterion 3: a bridged record over Vector 118's bridged route.
#[test]
fn address_record_bridged_matches_vector_118_route() -> TestResult {
    let route = format!(
        "{VECTOR_118_BRIDGED_ROUTE_HEAD}{}",
        hex::encode(vector_118_wrapping_key()?.as_bytes())
    );
    matches_vector(&vector_bridged()?, &route)
}

/// PQ-015: `AddressRecord::new` refuses a host wrapping key whose
/// `wrapping_key_id` no carried assignment names, and the reader refuses
/// one that a carried assignment names but the leaf operator's does not.
#[test]
fn address_record_host_wrap_key_must_be_the_leaf_operators() -> TestResult {
    let genesis_hash = vector_101_genesis_hash()?;
    let ops = fixed_operators()?;
    let config = |host_wrap_key| -> TestResult<AddressRecordConfig> {
        Ok(AddressRecordConfig {
            genesis_hash,
            sequence: 1,
            suite: SUITE,
            assignments: vec![
                ops[0].assignment(&genesis_hash, 0)?,
                ops[1].assignment(&genesis_hash, 0)?,
            ],
            host_wrap_key,
            route: direct("wss://node.example.com/scp/v1")?,
        })
    };
    assert_eq!(
        AddressRecord::new(config(wrap_key(0x7e)?)?),
        Err(AddressRecordError::HostWrapKeyNotAssigned)
    );
    let c = ctx()?;
    let mut record = AddressRecord::new(AddressRecordConfig {
        genesis_hash: c.genesis_hash,
        sequence: 1,
        suite: SUITE,
        assignments: c.assignments()?,
        host_wrap_key: wrap_key(c.ops[1].host.1)?,
        route: direct("wss://node.example.com/scp/v1")?,
    })?;
    for op in &c.ops {
        record.push_signature(RecordSig::sign_for_testing(
            &record,
            op.operator(),
            &key(op.host.0)?,
            op.id.head,
        )?)?;
    }
    assert_eq!(
        c.accept(
            ReceivedAddressRecord::decode(&record.encode())?,
            &c.states()?,
            &[],
            &[]
        ),
        Err(AddressRecordError::HostWrapKeyMismatch)
    );
    let accepted = c.accept(c.honest(1)?, &c.states()?, &[], &[])?;
    assert_eq!(
        accepted.host_wrap_key().as_bytes(),
        wrap_key(c.ops[0].host.1)?.as_bytes()
    );
    Ok(())
}

proptest::proptest! {
    /// Criterion 3: every built record decodes to its own fields and
    /// re-encodes to its bytes, with or without a bridge. A record names
    /// at least one assignment (`address_record_with_no_assignments_rejected`).
    #[test]
    fn address_record_round_trips(sequence in proptest::prelude::any::<u64>(), m in 1usize..=2, bridged in proptest::prelude::any::<bool>(), signed in proptest::prelude::any::<bool>()) {
        let built = (|| -> TestResult<(Vec<u8>, ReceivedAddressRecord, AddressRecord)> {
            let route = if bridged { vector_bridged()? } else { direct("wss://node.example.com/scp/v1")? };
            let ops = fixed_operators()?;
            let mut record = AddressRecord::new(AddressRecordConfig {
                genesis_hash: vector_101_genesis_hash()?,
                sequence,
                suite: SUITE,
                assignments: unsigned_record(route.clone())?.fields.assignments.as_slice()[..m].to_vec(),
                host_wrap_key: wrap_key(ops[0].host.1)?,
                route,
            })?;
            if signed {
                for op in ops.iter().take(m) {
                    record.push_signature(RecordSig::sign_for_testing(&record, op.operator(), &key(op.host.0)?, op.id.head)?)?;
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
    Ok(vector_record(direct("wss://node.example.com/scp/v1")?)?.encode())
}

/// The offset of the first assignment: `genesis_hash` ‖ `BE64(sequence)`
/// ‖ `BE16(suite)` ‖ `BE32(m)`.
const ASSIGNMENTS_AT: usize = 32 + 8 + 2 + 4;

/// The offset of `BE32(len(route_field))` in a two-assignment record.
const ROUTE_AT: usize = ASSIGNMENTS_AT + 2 * HOST_ASSIGNMENT_LEN + HOST_WRAP_KEY_LEN;

/// The offset of `record_sigs` in the direct record.
fn sigs_at() -> TestResult<usize> {
    Ok(ROUTE_AT + 4 + hex::decode(VECTOR_118_DIRECT_ROUTE)?.len())
}

/// D1: a record ending inside each field names that field.
#[test]
fn address_record_truncated_in_each_field() -> TestResult {
    let bytes = direct_bytes()?;
    let route_at = ROUTE_AT;
    for (len, field) in [
        (10, AddressField::GenesisHash),
        (36, AddressField::Sequence),
        (41, AddressField::Suite),
        (44, AddressField::AssignmentCount),
        (ASSIGNMENTS_AT + 100, AddressField::Assignment),
        (route_at - 10, AddressField::HostWrapKey),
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

/// D2: `m` = 9 and `m` = `u32::MAX` are refused with no assignment byte
/// present to read; `AddressRecord::new` refuses 9 assignments.
#[test]
fn address_record_with_too_many_assignments_rejected() -> TestResult {
    for m in [9, u32::MAX] {
        let mut bytes = vector_101_genesis_hash()?.to_vec();
        bytes.extend_from_slice(&1u64.to_be_bytes());
        bytes.extend_from_slice(&SUITE.to_be_bytes());
        bytes.extend_from_slice(&m.to_be_bytes());
        assert_eq!(
            ReceivedAddressRecord::decode(&bytes),
            Err(AddressRecordError::TooManyAssignments(m))
        );
    }
    let leaf = &fixed_operators()?[0];
    let one = leaf.assignment(&vector_101_genesis_hash()?, 0)?;
    assert_eq!(
        AddressRecord::new(AddressRecordConfig {
            genesis_hash: vector_101_genesis_hash()?,
            sequence: 1,
            suite: SUITE,
            assignments: vec![one; 9],
            host_wrap_key: wrap_key(leaf.host.1)?,
            route: direct("wss://node.example.com/scp/v1")?,
        }),
        Err(AddressRecordError::TooManyAssignments(9))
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
    bytes.extend_from_slice(&SUITE.to_be_bytes());
    bytes.extend_from_slice(&0u32.to_be_bytes());
    assert_eq!(
        ReceivedAddressRecord::decode(&bytes),
        Err(AddressRecordError::NoAssignments)
    );
    assert_eq!(
        AddressRecord::new(AddressRecordConfig {
            genesis_hash: vector_101_genesis_hash()?,
            sequence: 1,
            suite: SUITE,
            assignments: Vec::new(),
            host_wrap_key: wrap_key(fixed_operators()?[0].host.1)?,
            route: direct("wss://node.example.com/scp/v1")?,
        }),
        Err(AddressRecordError::NoAssignments)
    );
    Ok(())
}

/// D3: an assignment whose signature field counts more bytes than a
/// composite signature has, and a host wrapping key that is no
/// MLKEM1024-P384 public key.
#[test]
fn address_record_with_malformed_assignment_or_wrap_key_rejected() -> TestResult {
    let mut bytes = direct_bytes()?;
    let field_at = ASSIGNMENTS_AT + 136;
    bytes[field_at..field_at + 2].copy_from_slice(&0xFFFFu16.to_be_bytes());
    assert!(matches!(
        ReceivedAddressRecord::decode(&bytes),
        Err(AddressRecordError::Assignment(
            HostAssignmentError::SignatureField(_)
        ))
    ));
    let mut bytes = direct_bytes()?;
    let wrap_at = ROUTE_AT - HOST_WRAP_KEY_LEN;
    bytes[wrap_at..ROUTE_AT].fill(0xFF);
    assert_eq!(
        ReceivedAddressRecord::decode(&bytes),
        Err(AddressRecordError::HostWrapKeyInvalid)
    );
    Ok(())
}

/// PQ-007 criterion 3: the record's `host_wrap_key` is 1,665 bytes with no
/// length prefix, so a 1,664-byte key (its last byte cut) or a 1,666-byte key
/// (a byte added after it) shifts every later field and the record is
/// refused. The unmodified record, its key at 1,665 bytes, decodes.
#[test]
fn address_record_refuses_a_kem_field_of_another_length() -> TestResult {
    let bytes = direct_bytes()?;
    assert_eq!(HOST_WRAP_KEY_LEN, 1665);
    ReceivedAddressRecord::decode(&bytes)?;
    let short = [&bytes[..ROUTE_AT - 1], &bytes[ROUTE_AT..]].concat();
    let long = [&bytes[..ROUTE_AT], &[0x04][..], &bytes[ROUTE_AT..]].concat();
    for (len, record) in [(1664, short), (1666, long)] {
        assert!(
            ReceivedAddressRecord::decode(&record).is_err(),
            "a {len}-byte host_wrap_key decoded"
        );
    }
    Ok(())
}

/// D4: a `len(route_field)` of `u32::MAX` past the end is refused with no
/// route byte copied; a bridge beside a `ws` URL is refused as the route.
#[test]
fn address_record_route_length_and_plaintext_bridge_rejected() -> TestResult {
    let route_at = ROUTE_AT;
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
    many.extend_from_slice(&9u32.to_be_bytes());
    assert_eq!(
        ReceivedAddressRecord::decode(&many),
        Err(AddressRecordError::TooManySignatures(9))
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
    let [op, _] = fixed_operators()?;
    assert_eq!(
        record.push_signature(RecordSig::sign_for_testing(
            &record,
            op.operator(),
            &key(0x77)?,
            op.id.head,
        )?),
        Err(AddressRecordError::SignerNotCarried)
    );
    let other = vector_record(direct("wss://other.example.com/scp/v1")?)?;
    assert_eq!(
        record.push_signature(RecordSig::sign_for_testing(
            &other,
            op.operator(),
            &key(op.host.0)?,
            op.id.head,
        )?),
        Err(AddressRecordError::SignatureForOtherRecord)
    );
    let first = record.record_sigs()[0].clone();
    assert_eq!(
        record.push_signature(first),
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
            suite: SUITE,
            assignments,
            host_wrap_key: wrap_key(self.ops[0].host.1)?,
            route: direct(url)?,
        })?;
        for op in signers {
            record.push_signature(RecordSig::sign_for_testing(
                &record,
                op.operator(),
                &key(op.host.0)?,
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
    assignments[0].signature =
        crate::context::test_fixtures::flipped(&assignments[0].signature, 20)?;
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
            suite: SUITE,
            assignments,
            host_wrap_key: wrap_key(c.ops[0].host.1)?,
            route: direct("wss://node.example.com/scp/v1")?,
        }),
        Err(AddressRecordError::DuplicateAssignmentOperator)
    );
    let bytes = direct_bytes()?;
    let first = &bytes[ASSIGNMENTS_AT..ASSIGNMENTS_AT + HOST_ASSIGNMENT_LEN];
    let twice = [
        &bytes[..ASSIGNMENTS_AT],
        first,
        first,
        &bytes[ASSIGNMENTS_AT + 2 * HOST_ASSIGNMENT_LEN..],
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
/// encoding.
///
/// Mutant (run, then restored): the decoder's order check removed.
#[test]
fn address_record_with_assignments_out_of_order_rejected() -> TestResult {
    let bytes = direct_bytes()?;
    let (first, second) = (
        &bytes[ASSIGNMENTS_AT..ASSIGNMENTS_AT + HOST_ASSIGNMENT_LEN],
        &bytes[ASSIGNMENTS_AT + HOST_ASSIGNMENT_LEN..ASSIGNMENTS_AT + 2 * HOST_ASSIGNMENT_LEN],
    );
    let swapped = [
        &bytes[..ASSIGNMENTS_AT],
        second,
        first,
        &bytes[ASSIGNMENTS_AT + 2 * HOST_ASSIGNMENT_LEN..],
    ]
    .concat();
    assert_eq!(
        ReceivedAddressRecord::decode(&swapped),
        Err(AddressRecordError::AssignmentOrder)
    );
    let genesis_hash = vector_101_genesis_hash()?;
    let ops = fixed_operators()?;
    let reversed = AddressRecord::new(AddressRecordConfig {
        genesis_hash,
        sequence: 1,
        suite: SUITE,
        assignments: vec![
            ops[1].assignment(&genesis_hash, 0)?,
            ops[0].assignment(&genesis_hash, 0)?,
        ],
        host_wrap_key: wrap_key(ops[0].host.1)?,
        route: direct("wss://node.example.com/scp/v1")?,
    })?;
    assert_eq!(
        reversed.fields.assignments.as_slice()[0].operator,
        ops[0].operator()
    );
    assert_eq!(
        reversed.address_digest(),
        unsigned_record(direct("wss://node.example.com/scp/v1")?)?.address_digest()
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
        signature: sign_active(c.ops[0].active, &held_copy.signed_preimage(&c.genesis_hash))?,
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
            suite: SUITE,
            assignments: members
                .iter()
                .map(|op| op.assignment(&genesis_hash, 1))
                .collect::<TestResult<_>>()?,
            host_wrap_key: wrap_key(ops[0].host.1)?,
            route: direct(&format!("wss://seq{sequence}.example.com/scp/v1"))?,
        })?;
        for op in &members[..2] {
            record.push_signature(RecordSig::sign_for_testing(
                &record,
                op.operator(),
                &key(op.host.0)?,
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
                .cloned()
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
            .map(|current| current.assignment().clone())
            .collect(),
        digest: fixture("link digest"),
    };
    let sigs = c
        .ops
        .iter()
        .map(|op| {
            let sig =
                RecordSig::sign_for_testing(&link, op.operator(), &key(op.host.0)?, op.id.head)?;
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
    // The moved operator's pair becomes the fixture's, so the record's
    // `host_wrap_key` is the one its new assignment names.
    c.ops[0].host = (0x1e, 0x1f);
    let moved_op = c.ops[0].clone();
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
    let signature = sign_active(op.active, encoded.signed_preimage().as_bytes())?;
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
