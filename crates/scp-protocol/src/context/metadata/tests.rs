//! Tests of the metadata types (`05-contexts.md` §5.7, §5.12.3.1).
//!
//! The actor path's record and snapshot, and the §5.12.3.1
//! `StructuralMetadata`, which `StructuralMetadata::derive` computes from
//! `c`, the genesis record and the baseline.

use scp_did::{DID, Identifier};

use super::*;
use crate::context::baseline::{BaselineBodyConfig, BaselineFields, ReceivedBaselineFrame};
use crate::context::governance::state::GovernanceStateValue;
use crate::context::host_assignment::AssignmentList;
use crate::context::params::{GenesisParams, VECTOR_111_C};
use crate::context::test_fixtures::{spec_bytes, vector_101_genesis_hash};
use crate::economy::{Amount, CostSchedule, CurrencyCode};
use crate::test_kel::TestResult;

fn make_structural() -> ActorStructuralMetadata {
    ActorStructuralMetadata {
        template_id: Some(TemplateId::BilateralEphemeral),
        ceiling: vec![Capability::MessagesRead, Capability::MessagesWrite],
        ceiling_policy: CeilingPolicy::Immutable,
        roles: Vec::new(),
        governance: PublicGovernanceModel::SingleAdmin,
        ttl: Some(300),
        promotion_policy: PromotionPolicy::NoPromotion,
        memory_scope: MemoryScope::Ephemeral,
        mode: ContextMode::Encrypted,
        visibility_policy: MetadataVisibilityPolicy::default(),
    }
}

fn make_operational() -> OperationalMetadata {
    OperationalMetadata {
        member_count: Some(2),
        context_age_secs: Some(60),
        creator_did: Some(DID::from("did:dht:zAlice")),
        name: Some("Test Context".to_owned()),
        description: Some("A test context".to_owned()),
        economic_policy: None,
        outlet_count: Some(0),
        child_contexts: None,
    }
}

fn make_record() -> MetadataRecord {
    MetadataRecord {
        context_id: "ctx-001".to_owned(),
        sequence: 1,
        signer_did: DID::from("did:dht:zAlice"),
        timestamp: 1_700_000_000_000,
        structural: make_structural(),
        operational: make_operational(),
        signature: vec![0u8; 64],
    }
}

#[test]
fn metadata_record_serialization_roundtrip() -> TestResult {
    let record = make_record();
    let json = serde_json::to_string(&record)?;
    let deserialized: MetadataRecord = serde_json::from_str(&json)?;
    assert_eq!(deserialized.context_id, "ctx-001");
    assert_eq!(deserialized.sequence, 1);
    assert_eq!(deserialized.signer_did, DID::from("did:dht:zAlice"));
    assert_eq!(deserialized.timestamp, 1_700_000_000_000);
    Ok(())
}

#[test]
fn structural_metadata_serialization_roundtrip() -> TestResult {
    let structural = make_structural();
    let json = serde_json::to_string(&structural)?;
    let deserialized: ActorStructuralMetadata = serde_json::from_str(&json)?;
    assert_eq!(deserialized, structural);
    Ok(())
}

#[test]
fn operational_metadata_default_is_all_none() {
    assert_eq!(
        OperationalMetadata::default(),
        OperationalMetadata {
            member_count: None,
            context_age_secs: None,
            creator_did: None,
            name: None,
            description: None,
            economic_policy: None,
            outlet_count: None,
            child_contexts: None,
        }
    );
}

#[test]
fn operational_metadata_serialization_roundtrip() -> TestResult {
    let operational = make_operational();
    let json = serde_json::to_string(&operational)?;
    let deserialized: OperationalMetadata = serde_json::from_str(&json)?;
    assert_eq!(deserialized, operational);
    Ok(())
}

#[test]
fn metadata_record_with_child_contexts() -> TestResult {
    let mut record = make_record();
    record.operational.child_contexts = Some(vec!["child-1".to_owned(), "child-2".to_owned()]);
    let json = serde_json::to_string(&record)?;
    let deserialized: MetadataRecord = serde_json::from_str(&json)?;
    assert_eq!(
        deserialized.operational.child_contexts,
        Some(vec!["child-1".to_owned(), "child-2".to_owned()])
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// StructuralMetadata (§5.12.3.1)
// ---------------------------------------------------------------------------

/// The 17 field names of §5.12.3.1's `StructuralMetadata` block, in order.
const STRUCTURAL_FIELDS: [&str; 17] = [
    "template_id",
    "ceiling",
    "ceiling_policy",
    "roles",
    "governance",
    "ttl_deadline",
    "promotion_policy",
    "memory_scope",
    "mode",
    "metadata_visibility",
    "economic_policy",
    "genesis_operators",
    "operator_threshold",
    "leaf_operator",
    "current_operator_set",
    "consequence_rules",
    "allow_automatic_access_revocation",
];

/// Vector 111's baseline body, read from the frame spec 25 Vector 122
/// prints.
pub(crate) fn vector_111_baseline() -> TestResult<BaselineBody> {
    let frame = ReceivedBaselineFrame::decode(
        vector_101_genesis_hash()?,
        &spec_bytes("baseline frame, position 2 (3044 bytes):")?,
    )?;
    Ok(frame.body().clone())
}

/// Vector 101's genesis record, the baseline's field 0, decoded with
/// Vector 111's `c`.
pub(crate) fn vector_101_genesis(baseline: &BaselineBody) -> TestResult<GenesisRecord> {
    Ok(GenesisRecord::decode(
        &baseline.fields().genesis_record,
        GenesisParams::from_wire(VECTOR_111_C.as_bytes().to_vec())?,
    )?)
}

/// Vector 111's structural metadata, computed from its records.
pub(crate) fn vector_111_structural() -> TestResult<StructuralMetadata> {
    let baseline = vector_111_baseline()?;
    let genesis = vector_101_genesis(&baseline)?;
    Ok(StructuralMetadata::derive(StructuralSources {
        genesis: &genesis,
        baseline: &baseline,
    })?)
}

/// `baseline` with its fields replaced by `edit`'s result.
fn rebuilt(
    baseline: &BaselineBody,
    edit: impl FnOnce(&mut BaselineFields) -> TestResult,
) -> TestResult<BaselineBody> {
    let mut fields = baseline.fields().clone();
    edit(&mut fields)?;
    Ok(BaselineBody::new(BaselineBodyConfig {
        p_add: baseline.p_add(),
        entry_digest: *baseline.entry_digest(),
        fields,
    })?)
}

/// The map keys of a `MessagePack` map, in order.
fn map_keys(bytes: &[u8]) -> TestResult<Vec<String>> {
    let value = rmpv::decode::read_value(&mut &bytes[..])?;
    let map = value.as_map().ok_or("not a map")?;
    map.iter()
        .map(|(key, _)| {
            key.as_str()
                .map(str::to_owned)
                .ok_or_else(|| "a key is not a string".into())
        })
        .collect()
}

/// The `MessagePack` map of a derived value has exactly the 17 keys of
/// §5.12.3.1's block, in its order.
#[test]
fn structural_metadata_field_order() -> TestResult {
    let bytes = rmp_serde::to_vec_named(&vector_111_structural()?)?;
    assert_eq!(map_keys(&bytes)?, STRUCTURAL_FIELDS);
    Ok(())
}

/// A value whose genesis set is three operators, threshold 2, the second
/// the leaf operator, and whose current set is two operators, threshold 1,
/// decodes to itself, and re-encodes to the same bytes.
#[test]
fn structural_metadata_round_trips_with_operator_fields() -> TestResult {
    let [a, b, c] = [1u8, 2, 3].map(|n| Identifier::from_bytes([n; 32]));
    let mut value = vector_111_structural()?;
    value.genesis_operators = vec![a, b, c];
    value.operator_threshold = 2;
    value.leaf_operator = b;
    value.current_operator_set = OperatorSet::new(1, &[a, c], c)?;
    let bytes = rmp_serde::to_vec_named(&value)?;
    let decoded: StructuralMetadata = rmp_serde::from_slice(&bytes)?;
    assert_eq!(decoded, value);
    assert_eq!(rmp_serde::to_vec_named(&decoded)?, bytes);
    Ok(())
}

/// The reader refuses a genesis triple that is no operator set: a leaf
/// operator the operators do not list.
#[test]
fn structural_metadata_rejects_unlisted_leaf_operator() -> TestResult {
    let mut value = vector_111_structural()?;
    value.leaf_operator = Identifier::from_bytes([0xee; 32]);
    let bytes = rmp_serde::to_vec_named(&value)?;
    assert!(rmp_serde::from_slice::<StructuralMetadata>(&bytes).is_err());
    Ok(())
}

/// Rows 12 to 14 are the genesis record's operator set and row 15 the
/// baseline's, here a set of the member operator alone.
#[test]
fn derive_reads_current_set_from_baseline_and_genesis_set_from_record() -> TestResult {
    let baseline = vector_111_baseline()?;
    let genesis = vector_101_genesis(&baseline)?;
    let member = baseline.fields().host_assignments.as_slice()[0];
    let current = OperatorSet::new(1, &[member.operator], member.operator)?;
    let moved = rebuilt(&baseline, |fields| {
        fields.host_assignments = AssignmentList::new(vec![member])?;
        fields.operator_set = current;
        Ok(())
    })?;
    assert_ne!(current, *genesis.operator_set());
    let derived = StructuralMetadata::derive(StructuralSources {
        genesis: &genesis,
        baseline: &moved,
    })?;
    assert_eq!(derived.current_operator_set, current);
    let genesis_set = genesis.operator_set();
    assert_eq!(derived.genesis_operators, genesis_set.operators());
    assert_eq!(derived.operator_threshold, genesis_set.operator_threshold());
    assert_eq!(derived.leaf_operator, genesis_set.leaf_operator());
    Ok(())
}

/// The ceiling, `ttl_deadline` and economic policy come from the baseline,
/// here each other than `c`'s, and the governance model from the baseline's
/// policy without its admin.
#[test]
fn derive_reads_governed_values_from_baseline() -> TestResult {
    let baseline = vector_111_baseline()?;
    let genesis = vector_101_genesis(&baseline)?;
    let c = genesis.params().params();
    let held = baseline
        .fields()
        .governance_state
        .ttl_deadline()
        .ok_or("Vector 111 has a TTL")?;
    let deadline = held.checked_add(600).ok_or("deadline overflows")?;
    let held_state = std::str::from_utf8(baseline.fields().governance_state.as_bytes())?;
    let state = held_state.replace(
        &format!("\"ttl_deadline\":{held}"),
        &format!("\"ttl_deadline\":{deadline}"),
    );
    assert_ne!(state, held_state);
    let policy = EconomicPolicy {
        locked: false,
        cost_schedule: CostSchedule {
            currency: CurrencyCode::from_code("USD")?,
            per_message: None,
            per_outlet_call: None,
            per_join: Some(Amount(100)),
            per_period: None,
            per_byte_stored: None,
        },
        payment_adapters: vec!["x402".to_owned()],
        pricing_formula: None,
        payee: DID::from("did:dht:z6MkPayee"),
    };
    let governed = rebuilt(&baseline, |fields| {
        fields.capability_ceiling = br#"["messages:read"]"#.to_vec();
        fields.governance_state = GovernanceStateValue::decode(state.as_bytes())?;
        fields.economic_policy = serde_json::to_vec(&policy)?;
        Ok(())
    })?;
    let derived = StructuralMetadata::derive(StructuralSources {
        genesis: &genesis,
        baseline: &governed,
    })?;
    assert_ne!(c.ceiling, [Capability::MessagesRead]);
    assert_eq!(derived.ceiling, [Capability::MessagesRead]);
    assert_eq!(derived.ttl_deadline, Some(deadline));
    assert_eq!(c.economic_policy, None);
    assert_eq!(derived.economic_policy, Some(policy));
    assert_eq!(derived.governance, PublicGovernanceModel::SingleAdmin);
    Ok(())
}

/// A ceiling field that is no array, or whose entry names no capability,
/// is refused.
#[test]
fn derive_refuses_unparsable_baseline_ceiling() -> TestResult {
    let baseline = vector_111_baseline()?;
    let genesis = vector_101_genesis(&baseline)?;
    for (ceiling, refused) in [
        (&b"{}"[..], "an object"),
        (
            &br#"["messages:read","no such capability"]"#[..],
            "an unknown name",
        ),
    ] {
        let body = rebuilt(&baseline, |fields| {
            fields.capability_ceiling = ceiling.to_vec();
            Ok(())
        })?;
        let result = StructuralMetadata::derive(StructuralSources {
            genesis: &genesis,
            baseline: &body,
        });
        assert!(
            matches!(
                result,
                Err(StructuralMetadataError::CapabilityCeiling { .. }
                    | StructuralMetadataError::CapabilityName { index: 1 })
            ),
            "{refused}: {result:?}"
        );
    }
    Ok(())
}

/// A governance policy or economic policy field that does not parse is
/// refused, each with its own variant.
#[test]
fn derive_refuses_unparsable_baseline_policies() -> TestResult {
    let baseline = vector_111_baseline()?;
    let genesis = vector_101_genesis(&baseline)?;
    let governance = rebuilt(&baseline, |fields| {
        fields.governance_policy = b"[]".to_vec();
        Ok(())
    })?;
    assert!(matches!(
        StructuralMetadata::derive(StructuralSources {
            genesis: &genesis,
            baseline: &governance,
        }),
        Err(StructuralMetadataError::GovernancePolicy { .. })
    ));
    let economic = rebuilt(&baseline, |fields| {
        fields.economic_policy = b"7".to_vec();
        Ok(())
    })?;
    assert!(matches!(
        StructuralMetadata::derive(StructuralSources {
            genesis: &genesis,
            baseline: &economic,
        }),
        Err(StructuralMetadataError::EconomicPolicy { .. })
    ));
    Ok(())
}
