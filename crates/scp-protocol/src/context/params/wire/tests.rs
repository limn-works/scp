//! Tests of the `c` codec against spec 05 §5.12.3.5 and spec 25 Vector 111.

use std::collections::HashSet;

use scp_did::DID;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::*;
use crate::context::params::ContextMetadataKey;
use crate::context::params::VECTOR_111_C;
use crate::context::templates::template_params;
use crate::context::test_fixtures::VECTOR_111_PARAMS_HASH;
use crate::economy::EconomicPolicy;

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// `ContextParams::for_test` in its wire form, as a JSON object.
fn fixture_members() -> Result<Map<String, Value>, Box<dyn std::error::Error>> {
    let c = ContextParams::for_test().to_wire()?;
    match serde_json::from_slice(&c)? {
        Value::Object(members) => Ok(members),
        other => Err(format!("c is an object, got {other}").into()),
    }
}

/// The RFC 8785 bytes of `members`.
fn encode(members: Map<String, Value>) -> Result<Vec<u8>, String> {
    jcs::to_vec(&Value::Object(members), IntegerBound::Safe)
}

/// The fixture with `name` set to `value`, as bytes.
fn with_member(name: &str, value: Value) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut members = fixture_members()?;
    members.insert(name.to_owned(), value);
    Ok(encode(members)?)
}

#[test]
fn vector_111_c_parses_and_hashes() -> TestResult {
    let c = VECTOR_111_C.as_bytes();
    assert_eq!(c.len(), 2206);
    assert_eq!(hex::encode(Sha256::digest(c)), VECTOR_111_PARAMS_HASH);
    let params = ContextParams::from_wire(c)?;
    assert_eq!(params.outlets.len(), 1);
    assert_eq!(params.epoch_retention.get(), 8);
    assert_eq!(params.ttl, Some(Duration::from_secs(3600)));
    assert_eq!(params.ceiling.len(), 10);
    assert_eq!(params.to_wire()?, c);
    Ok(())
}

/// Spec 25 Vector 111's `params_hash_0`, SHA-256(`c_0`).
///
/// Mutants killed: zeroing the first 64 characters of the entry, zeroing
/// the whole entry, and returning `params_hash`.
#[test]
fn params_hash_0_matches_vector_111() -> TestResult {
    let genesis = GenesisParams::from_wire(VECTOR_111_C.as_bytes().to_vec())?;
    assert_eq!(
        hex::encode(genesis.params_hash_0()),
        "c24c692236b429e3bfcde592ff0dd98ae7ed91e49aa7e889476b674f0bc6ac8b"
    );
    assert_eq!(hex::encode(genesis.params_hash()), VECTOR_111_PARAMS_HASH);
    Ok(())
}

/// A `c` with no outlet is its own `c_0`.
///
/// Mutant killed: zeroing a fixed offset of `c` in place of each entry's
/// signature.
#[test]
fn params_hash_0_equals_params_hash_without_outlets() -> TestResult {
    let genesis = GenesisParams::encode(&ContextParams::for_test())?;
    assert_eq!(
        genesis.params().outlets,
        [] as [crate::context::outlets::header::OutletRegistrationHeader; 0]
    );
    assert_eq!(genesis.params_hash_0(), genesis.params_hash());
    Ok(())
}

/// The zeroed entry of `c_0` is the lowercase hexadecimal of the header's
/// bytes with its `signature_digest` zeroed: `c_0` written here by
/// replacing Vector 111's entry with `encode_with_zeroed_signature_digest`
/// hashes to `params_hash_0`.
///
/// Mutant killed: a replacement that also zeroes the `0xc4 0x20` bin
/// header before the digest.
#[test]
fn zeroed_entry_is_the_header_with_zeroed_signature() -> TestResult {
    let params = ContextParams::from_wire(VECTOR_111_C.as_bytes())?;
    let [header] = params.outlets.as_slice() else {
        return Err("Vector 111 lists one outlet".into());
    };
    let entry = hex::encode(header.encode());
    assert_eq!(VECTOR_111_C.matches(entry.as_str()).count(), 1);
    let zeroed = hex::encode(header.encode_with_zeroed_signature_digest());
    assert!(zeroed.ends_with(&format!("c420{}", "0".repeat(64))));
    let c_0 = VECTOR_111_C.replace(entry.as_str(), &zeroed);
    let expected: [u8; 32] = Sha256::digest(c_0.as_bytes()).into();
    let genesis = GenesisParams::from_wire(VECTOR_111_C.as_bytes().to_vec())?;
    assert_eq!(genesis.params_hash_0(), expected);
    Ok(())
}

#[test]
fn from_wire_accepts_each_listed_member() -> TestResult {
    let members = fixture_members()?;
    let names: Vec<&str> = members.keys().map(String::as_str).collect();
    assert_eq!(names, CONTEXT_PARAMS_MEMBERS);
    let c = encode(members.clone())?;
    let params = ContextParams::from_wire(&c)?;
    assert_eq!(params, ContextParams::for_test());
    for name in CONTEXT_PARAMS_MEMBERS {
        let mut without = members.clone();
        without.remove(name);
        assert_eq!(
            ContextParams::from_wire(&encode(without)?),
            Err(ContextParamsWireError::MissingMember { name }),
            "{name}"
        );
    }
    Ok(())
}

#[test]
fn from_wire_rejects_c_without_outlet_registration_policy() -> TestResult {
    let mut members = fixture_members()?;
    members.remove("outlet_registration_policy");
    assert_eq!(
        ContextParams::from_wire(&encode(members)?),
        Err(ContextParamsWireError::MissingMember {
            name: "outlet_registration_policy"
        })
    );
    Ok(())
}

#[test]
fn from_wire_rejects_unlisted_member() -> TestResult {
    assert_eq!(
        ContextParams::from_wire(&with_member("zz_unlisted", Value::Null)?),
        Err(ContextParamsWireError::UnlistedMember {
            name: "zz_unlisted".to_owned()
        })
    );
    Ok(())
}

#[test]
fn from_wire_rejects_sybil_policy_member() -> TestResult {
    assert_eq!(
        ContextParams::from_wire(&with_member("sybil_policy", Value::Null)?),
        Err(ContextParamsWireError::UnlistedMember {
            name: "sybil_policy".to_owned()
        })
    );
    Ok(())
}

#[test]
fn from_wire_rejects_repeated_member_name() -> TestResult {
    let c = String::from_utf8(ContextParams::for_test().to_wire()?)?;
    let first = "\"allow_automatic_access_revocation\":false,";
    let repeated = c.replacen(first, &format!("{first}{first}"), 1);
    assert_ne!(repeated, c);
    assert_eq!(
        ContextParams::from_wire(repeated.as_bytes()),
        Err(ContextParamsWireError::RepeatedMember {
            name: "allow_automatic_access_revocation".to_owned()
        })
    );
    // A repeat inside a nested object is refused too.
    let nested = c.replacen("\"rules\":[]", "\"rules\":[],\"rules\":[]", 1);
    assert_eq!(
        ContextParams::from_wire(nested.as_bytes()),
        Err(ContextParamsWireError::RepeatedMember {
            name: "rules".to_owned()
        })
    );
    Ok(())
}

#[test]
fn from_wire_rejects_65537_bytes() {
    let c = vec![b' '; MAX_CONTEXT_PARAMS_BYTES + 1];
    assert_eq!(
        ContextParams::from_wire(&c),
        Err(ContextParamsWireError::TooLarge {
            len: MAX_CONTEXT_PARAMS_BYTES + 1
        })
    );
}

#[test]
fn from_wire_rejects_depth_9() {
    let c = format!("{}{}", "[".repeat(9), "]".repeat(9));
    assert_eq!(
        ContextParams::from_wire(c.as_bytes()),
        Err(ContextParamsWireError::TooDeep)
    );
    // Brackets inside a string do not count toward the depth.
    let in_string = format!("{{\"a\":\"{}\\\"{}\"}}", "[".repeat(9), "{".repeat(9));
    assert_eq!(
        ContextParams::from_wire(in_string.as_bytes()),
        Err(ContextParamsWireError::UnlistedMember {
            name: "a".to_owned()
        })
    );
}

/// An economic policy holding a `Step` pricing variable, whose
/// `[metric_value, amount]` threshold is `c`'s deepest value (depth 8,
/// spec 09 `MAX_CONTEXT_PARAMS_DEPTH`).
fn step_priced_policy() -> Result<EconomicPolicy, serde_json::Error> {
    serde_json::from_value(json!({
        "locked": true,
        "cost_schedule": {
            "currency": "USD",
            "per_message": null,
            "per_outlet_call": null,
            "per_join": null,
            "per_period": null,
            "per_byte_stored": null,
        },
        "payment_adapters": [],
        "pricing_formula": {
            "base_cost": "1",
            "variables": [{"Step": {"metric": "MemberCount", "thresholds": [[10, "5"]]}}],
            "cap": null,
            "floor": null,
        },
        "payee": ContextParams::TEST_ADMIN,
    }))
}

#[test]
fn from_wire_accepts_65536_bytes_at_depth_8() -> TestResult {
    let mut params = ContextParams::for_test();
    params.economic_policy = Some(step_priced_policy()?);
    let base = params.to_wire()?.len();
    // Each extension adds its quoted text and one comma (the first adds no
    // comma); fill the remainder with one long extension and a short one.
    let room = MAX_CONTEXT_PARAMS_BYTES - base;
    let short = "scp:ext/a".to_owned();
    let long_len = room - (short.len() + 2) - 1 - 2;
    params.extensions = vec![short, format!("scp:ext/b{}", "x".repeat(long_len - 9))];
    let c = params.to_wire()?;
    assert_eq!(c.len(), MAX_CONTEXT_PARAMS_BYTES);
    assert_eq!(check_depth(&c), Ok(()));
    assert_eq!(ContextParams::from_wire(&c), Ok(params.clone()));
    // The Step threshold sits at depth 8: one more level, in a shorter `c`,
    // is refused.
    params.extensions.pop();
    let c = params.to_wire()?;
    let deeper = String::from_utf8_lossy(&c).replacen("[[10,\"5\"]]", "[[[10,\"5\"]]]", 1);
    assert_eq!(
        ContextParams::from_wire(deeper.as_bytes()),
        Err(ContextParamsWireError::TooDeep)
    );
    Ok(())
}

#[test]
fn from_wire_rejects_non_canonical_bytes() -> TestResult {
    let c = String::from_utf8(ContextParams::for_test().to_wire()?)?;
    let spaced = c.replacen(':', ": ", 1);
    assert_eq!(
        ContextParams::from_wire(spaced.as_bytes()),
        Err(ContextParamsWireError::NotCanonical)
    );
    Ok(())
}

#[test]
fn from_wire_rejects_integer_outside_the_i_json_range() -> TestResult {
    let c = String::from_utf8(with_member("session_cap", json!(7))?)?;
    let large = c.replacen("\"session_cap\":7", "\"session_cap\":9007199254740992", 1);
    assert_ne!(large, c);
    assert_eq!(
        ContextParams::from_wire(large.as_bytes()),
        Err(ContextParamsWireError::IntegerOutOfRange)
    );
    Ok(())
}

#[test]
fn from_wire_rejects_reserved_role_names() -> TestResult {
    for name in ["admin", "moderator", "member", "observer", "author"] {
        assert_eq!(
            ContextParams::from_wire(&with_member("roles", json!([[name, []]]))?),
            Err(ContextParamsWireError::ReservedRoleName {
                name: name.to_owned()
            }),
            "{name}"
        );
    }
    Ok(())
}

/// No role named `subscriber` exists (ADR-066 decision 38; spec 05 §5.6.1),
/// so `subscriber` is an ordinary custom role name.
#[test]
fn from_wire_accepts_a_custom_role_named_subscriber() -> TestResult {
    let params = ContextParams::from_wire(&with_member("roles", json!([["subscriber", []]]))?)?;
    let names: Vec<&str> = params.roles.iter().map(|r| r.name.as_str()).collect();
    assert_eq!(names, ["subscriber"]);
    Ok(())
}

#[test]
fn from_wire_rejects_unsorted_lists() -> TestResult {
    let unsorted = with_member("ceiling", json!(["messages:write", "messages:read"]))?;
    assert_eq!(
        ContextParams::from_wire(&unsorted),
        Err(ContextParamsWireError::ListNotCanonical { name: "ceiling" })
    );
    let repeated = with_member("extensions", json!(["scp:ext/a", "scp:ext/a"]))?;
    assert_eq!(
        ContextParams::from_wire(&repeated),
        Err(ContextParamsWireError::ListNotCanonical { name: "extensions" })
    );
    let roles = with_member("roles", json!([["zeta", []], ["alpha", []]]))?;
    assert_eq!(
        ContextParams::from_wire(&roles),
        Err(ContextParamsWireError::ListNotCanonical { name: "roles" })
    );
    Ok(())
}

#[test]
fn from_wire_rejects_consequence_rules_and_parent_powers() -> TestResult {
    assert!(matches!(
        ContextParams::from_wire(&with_member("consequence_rules", json!([{}]))?),
        Err(ContextParamsWireError::InvalidMember {
            name: "consequence_rules",
            ..
        })
    ));
    let powered = json!([{
        "config": {
            "can_close_child": true,
            "can_evict_members": false,
            "can_restrict_ceiling": false,
            "on_sever": "preserve_membership",
            "requires_approval_for": [],
        },
        "context_id": "aa",
    }]);
    assert!(matches!(
        ContextParams::from_wire(&with_member("parents", powered)?),
        Err(ContextParamsWireError::InvalidMember {
            name: "parents",
            ..
        })
    ));
    let plain = json!([{"config": parent_config_value(), "context_id": "aa"}]);
    let params = ContextParams::from_wire(&with_member("parents", plain)?)?;
    assert_eq!(params.parents.len(), 1);
    Ok(())
}

/// `Capability::new` reads each of these as a custom capability, and the
/// §5.3.1.1 ceiling grammar refuses it: a space, no colon, two colons.
#[test]
fn from_wire_rejects_a_ceiling_entry_the_grammar_refuses() -> TestResult {
    for entry in ["no such", "payments", "a:b:c"] {
        assert!(
            matches!(
                ContextParams::from_wire(&with_member("ceiling", json!([entry]))?),
                Err(ContextParamsWireError::InvalidMember {
                    name: "ceiling",
                    ..
                })
            ),
            "{entry}"
        );
    }
    Ok(())
}

#[test]
fn from_wire_rejects_a_capability_not_in_its_colon_form() -> TestResult {
    assert!(matches!(
        ContextParams::from_wire(&with_member("ceiling", json!(["outlet_call:*"]))?),
        Err(ContextParamsWireError::InvalidMember {
            name: "ceiling",
            ..
        })
    ));
    Ok(())
}

#[test]
fn from_wire_reads_template_identifiers() -> TestResult {
    for template in TEMPLATES {
        let c = with_member("template_id", json!(template_wire_name(template)))?;
        assert_eq!(
            ContextParams::from_wire(&c).map(|p| p.template_id),
            Ok(Some(template))
        );
    }
    assert!(matches!(
        ContextParams::from_wire(&with_member("template_id", json!("GatedBroadcast"))?),
        Err(ContextParamsWireError::InvalidMember {
            name: "template_id",
            ..
        })
    ));
    Ok(())
}

#[test]
fn to_wire_refuses_a_fractional_ttl() {
    let mut params = ContextParams::for_test();
    params.ttl = Some(Duration::from_millis(1500));
    assert!(matches!(
        params.to_wire(),
        Err(ContextParamsWireError::InvalidMember { name: "ttl", .. })
    ));
}

#[test]
fn to_wire_sorts_every_list() -> TestResult {
    let mut params = ContextParams::for_test();
    params.ceiling = vec![Capability::MessagesWrite, Capability::MessagesRead];
    params.extensions = vec!["scp:ext/b".to_owned(), "scp:ext/a".to_owned()];
    params.roles = vec![
        RoleDefinition {
            name: "zeta".to_owned(),
            capabilities: HashSet::from([Capability::MessagesWrite, Capability::MessagesRead]),
        },
        RoleDefinition {
            name: "alpha".to_owned(),
            capabilities: HashSet::new(),
        },
    ];
    let c = params.to_wire()?;
    let text = String::from_utf8(c.clone())?;
    assert!(text.contains(r#""ceiling":["messages:read","messages:write"]"#));
    assert!(text.contains(r#""extensions":["scp:ext/a","scp:ext/b"]"#));
    assert!(text.contains(r#""roles":[["alpha",[]],["zeta",["messages:read","messages:write"]]]"#));
    let parsed = ContextParams::from_wire(&c)?;
    assert_eq!(parsed.to_wire(), Ok(c));
    Ok(())
}

/// The `c` of the gated-broadcast template for a fixed creator, retention
/// and key, so the template's ceiling (with the creator's invite,
/// role-assign and close rights) is pinned in `c`.
const GATED_BROADCAST_C: &str = concat!(
    r#"{"allow_automatic_access_revocation":false,"capability_requirements":[],"ceiling":["contex"#,
    r#"t:close","member:invite","messages:read","messages:write","outlet:call:*","outlet:query:*""#,
    r#","outlet:register","role:assign"],"ceiling_policy":"Immutable","consequence_rules":[],"con"#,
    r#"text_metadata_key":"5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c","cou"#,
    r#"nterparty_policy":"Redacted","economic_policy":null,"epoch_retention":8,"extensions":[],"g"#,
    r#"overnance":{"SingleAdmin":{"admin_did":"scp:iqoocmyai5lj7z2gbm2iqifappoubkw5s72uhrnjtmaot5"#,
    r#"s5eoiq"}},"max_chain_depth":null,"max_concurrent_inbound_streams_per_invoker":8,"max_concu"#,
    r#"rrent_inbound_streams_per_origin_invoker":16,"max_concurrent_inbound_streams_per_outlet":1"#,
    r#"28,"max_nesting_depth":null,"memory_scope":"Full","metadata_visibility":{"child_context_in"#,
    r#"fo":"PreJoin","context_age":"PreJoin","creator_identity":"PreJoin","description":"PreJoin""#,
    r#","economic_policy":"PreJoin","member_count":"MemberOnly","name":"PreJoin","outlet_interfac"#,
    r#"e_count":"PreJoin"},"min_protocol_version":null,"mode":"Broadcast","node_list":null,"outle"#,
    r#"t_registration_policy":{"rules":[]},"outlets":[],"parents":[],"participation_requirements""#,
    r#":[],"predecessor_root":null,"projection_policy":{"default_rule":"Gated","overrides":[]},"p"#,
    r#"romotion_policy":"NoPromotion","pseudonym_rotation":null,"roles":[],"session_cap":null,"st"#,
    r#"ream_cancel_ack_secs":5,"stream_credit_stall_secs":30,"stream_max_duration_secs":900,"stre"#,
    r#"am_seal_idle_secs":45,"stream_ucan_recheck_secs":10,"stream_window_default":32,"template_i"#,
    r#"d":"scp:template/gated-broadcast","ttl":null}"#,
);

#[test]
fn gated_broadcast_c_fixed_bytes() -> TestResult {
    let params = template_params(
        &TemplateId::GatedBroadcast,
        &DID::from(ContextParams::TEST_ADMIN),
        ContextParams::TEST_EPOCH_RETENTION,
        ContextMetadataKey::from_bytes([0x5c; 32]),
    );
    let c = params.to_wire()?;
    assert_eq!(String::from_utf8(c.clone())?, GATED_BROADCAST_C);
    // The template lists its ceiling in its own order and `c` in rule 4's,
    // so the parsed value holds the same set and re-encodes to the same `c`.
    let parsed = ContextParams::from_wire(&c)?;
    let set = |caps: &[Capability]| caps.iter().cloned().collect::<HashSet<_>>();
    assert_eq!(set(&parsed.ceiling), set(&params.ceiling));
    assert_eq!(parsed.to_wire(), Ok(c));
    Ok(())
}

/// Two `did:key` trusted verifiers, which the canonical-identifier parser
/// accepts under `testing`, in ascending order.
const VERIFIER_A: &str = "did:key:1111111111111111111111111111111111111111111111111111111111111111";
const VERIFIER_B: &str = "did:key:2222222222222222222222222222222222222222222222222222222222222222";

/// A `ChallengeVerified` requirement naming `verifiers` in the order given.
fn requirement_member(verifiers: &[&str]) -> Value {
    json!([{
        "capability": "scp:capability:code-review/v1",
        "verification_level": "ChallengeVerified",
        "trusted_verifiers": verifiers,
        "retry_cap": null,
    }])
}

/// An economic policy whose `payment_adapters`, `variables` and the
/// `thresholds` of its `Step` variable are the values given.
fn economic_member(adapters: &[&str], variables: Value) -> Result<Value, serde_json::Error> {
    let mut policy = serde_json::to_value(step_priced_policy()?)?;
    policy["payment_adapters"] = json!(adapters);
    policy["pricing_formula"]["variables"] = variables;
    Ok(policy)
}

/// A projection policy whose `overrides` are the `(did, rule)` pairs given.
fn projection_member(overrides: &[(&str, &str)]) -> Value {
    let overrides: Vec<Value> = overrides
        .iter()
        .map(|(did, rule)| json!({"did": did, "rule": rule}))
        .collect();
    json!({"default_rule": "Gated", "overrides": overrides})
}

/// General rule 7 inside a member: `from_wire` refuses each nested list of
/// `c` out of its order, naming the list, and reads the same list in order.
#[test]
fn from_wire_rejects_each_unsorted_nested_list() -> TestResult {
    let step =
        |thresholds: Value| json!({"Step": {"metric": "MemberCount", "thresholds": thresholds}});
    let linear = |metric: &str| json!({"Linear": {"metric": metric, "coefficient": "1000000"}});
    let in_order = [
        (
            "capability_requirements",
            requirement_member(&[VERIFIER_A, VERIFIER_B]),
            requirement_member(&[VERIFIER_B, VERIFIER_A]),
            "capability_requirements.trusted_verifiers",
        ),
        (
            "economic_policy",
            economic_member(&["lightning", "x402"], json!([step(json!([[10, "5"]]))]))?,
            economic_member(&["x402", "lightning"], json!([step(json!([[10, "5"]]))]))?,
            "economic_policy.payment_adapters",
        ),
        (
            "economic_policy",
            economic_member(&[], json!([step(json!([[10, "3"], [50, "5"]]))]))?,
            economic_member(&[], json!([step(json!([[50, "5"], [10, "3"]]))]))?,
            "economic_policy.pricing_formula.variables.Step.thresholds",
        ),
        (
            "economic_policy",
            economic_member(&[], json!([linear("MemberCount"), linear("StorageUsage")]))?,
            economic_member(&[], json!([linear("StorageUsage"), linear("MemberCount")]))?,
            "economic_policy.pricing_formula.variables",
        ),
        (
            "projection_policy",
            projection_member(&[(VERIFIER_A, "Public"), (VERIFIER_B, "Gated")]),
            projection_member(&[(VERIFIER_B, "Gated"), (VERIFIER_A, "Public")]),
            "projection_policy.overrides",
        ),
    ];
    for (member, sorted, unsorted, list) in in_order {
        assert!(
            ContextParams::from_wire(&with_member(member, sorted)?).is_ok(),
            "{list} in order is read"
        );
        assert_eq!(
            ContextParams::from_wire(&with_member(member, unsorted)?),
            Err(ContextParamsWireError::ListNotCanonical { name: list }),
            "{list} out of order is refused"
        );
    }
    Ok(())
}

/// A nested list that repeats an element is refused like one out of order.
#[test]
fn from_wire_rejects_a_repeat_in_a_nested_list() -> TestResult {
    let repeated = with_member(
        "economic_policy",
        economic_member(&["x402", "x402"], json!([]))?,
    )?;
    assert_eq!(
        ContextParams::from_wire(&repeated),
        Err(ContextParamsWireError::ListNotCanonical {
            name: "economic_policy.payment_adapters"
        })
    );
    Ok(())
}

/// The `projection_policy` row: `overrides` name no `did` twice, even with
/// two different rules, whose forms differ and so pass general rule 7.
#[test]
fn from_wire_rejects_projection_overrides_naming_one_did_twice() -> TestResult {
    let twice = with_member(
        "projection_policy",
        projection_member(&[(VERIFIER_A, "Gated"), (VERIFIER_A, "Public")]),
    )?;
    assert!(matches!(
        ContextParams::from_wire(&twice),
        Err(ContextParamsWireError::InvalidMember {
            name: "projection_policy",
            ..
        })
    ));
    Ok(())
}

/// The creator side: `to_wire` sorts every nested list, the inner one first,
/// so parameters written in any order encode to the one `c` that reads back.
#[test]
fn to_wire_sorts_every_nested_list() -> TestResult {
    let mut members = fixture_members()?;
    members.insert(
        "capability_requirements".to_owned(),
        requirement_member(&[VERIFIER_B, VERIFIER_A]),
    );
    members.insert(
        "economic_policy".to_owned(),
        economic_member(
            &["x402", "lightning"],
            json!([
                {"Step": {"metric": "MemberCount", "thresholds": [[50, "5"], [10, "3"]]}},
                {"Linear": {"metric": "ContextMessageRate", "coefficient": "1"}},
            ]),
        )?,
    );
    members.insert(
        "projection_policy".to_owned(),
        projection_member(&[(VERIFIER_B, "Gated"), (VERIFIER_A, "Public")]),
    );
    // The unsorted members decode as a `ContextParams` through serde, the
    // way an SDK caller writes them; `to_wire` then gives them their order.
    let mut params = ContextParams::for_test();
    params.capability_requirements =
        serde_json::from_value(members["capability_requirements"].clone())?;
    params.economic_policy = serde_json::from_value(members["economic_policy"].clone())?;
    params.projection_policy = serde_json::from_value(members["projection_policy"].clone())?;
    let c = params.to_wire()?;
    let text = String::from_utf8(c.clone())?;
    assert!(text.contains(&format!(
        r#""trusted_verifiers":["{VERIFIER_A}","{VERIFIER_B}"]"#
    )));
    assert!(text.contains(r#""payment_adapters":["lightning","x402"]"#));
    assert!(text.contains(r#""thresholds":[[10,"3"],[50,"5"]]"#));
    assert!(
        text.find(r#"{"Linear""#) < text.find(r#"{"Step""#),
        "variables sort by their forms: {text}"
    );
    assert!(text.contains(&format!(
        r#""overrides":[{{"did":"{VERIFIER_A}","rule":"Public"}},{{"did":"{VERIFIER_B}","rule":"Gated"}}]"#
    )));
    let parsed = ContextParams::from_wire(&c)?;
    assert_eq!(parsed.to_wire(), Ok(c));
    Ok(())
}

/// `c` with a `Threshold` policy that names no signer, one with a
/// `threshold` of 0, one with a `threshold` one above its signer count and
/// one with 65 signers are refused (spec 05 §5.13.3 "Governance policy");
/// one signer with a `threshold` of 1, and 64 with 64, parse.
#[test]
fn from_wire_refuses_threshold_counts_out_of_range() -> TestResult {
    let signer = ContextParams::TEST_ADMIN;
    let policy = |signers: Vec<&str>, threshold: u32| json!({"Threshold": {"signers": signers, "threshold": threshold, "voting_window_secs": 86_400}});
    for (signers, threshold) in [(vec![], 1), (vec![signer], 0), (vec![signer], 2)] {
        let count = signers.len();
        let c = with_member("governance", policy(signers, threshold))?;
        assert_eq!(
            GenesisParams::from_wire(c).err(),
            Some(ContextParamsWireError::ThresholdOutOfRange {
                signers: count,
                threshold
            }),
            "{count} signers, threshold {threshold}"
        );
    }
    GenesisParams::from_wire(with_member("governance", policy(vec![signer], 1))?)?;
    let many: Vec<String> = (0..=64).map(|i| format!("did:dht:s{i:03}")).collect();
    let many: Vec<&str> = many.iter().map(String::as_str).collect();
    assert_eq!(
        GenesisParams::from_wire(with_member("governance", policy(many.clone(), 1))?).err(),
        Some(ContextParamsWireError::ThresholdOutOfRange {
            signers: 65,
            threshold: 1
        })
    );
    GenesisParams::from_wire(with_member("governance", policy(many[..64].to_vec(), 64))?)?;
    Ok(())
}

/// `c` has 39 members, `node_list` among them, in RFC 8785 order, and
/// Vector 111's `c` writes it `null` (spec 05 §5.12.3.5).
#[test]
fn c_has_39_members_and_node_list_is_one() -> TestResult {
    assert_eq!(CONTEXT_PARAMS_MEMBERS.len(), 39);
    let at = CONTEXT_PARAMS_MEMBERS
        .iter()
        .position(|name| *name == "node_list")
        .ok_or("node_list is a member of c")?;
    assert_eq!(CONTEXT_PARAMS_MEMBERS[at - 1], "mode");
    assert_eq!(CONTEXT_PARAMS_MEMBERS[at + 1], "outlet_registration_policy");
    assert!(
        CONTEXT_PARAMS_MEMBERS
            .windows(2)
            .all(|pair| pair[0].as_bytes() < pair[1].as_bytes())
    );
    assert_eq!(VECTOR_111_C.matches(r#","node_list":null,"#).count(), 1);
    let params = ContextParams::from_wire(VECTOR_111_C.as_bytes())?;
    assert_eq!(params.node_list, None);
    Ok(())
}

/// A node list of three entries and one bootstrap URL.
fn node_list_member() -> Value {
    json!({
        "bootstrap": ["ws://8.8.8.8/scp/v1"],
        "entries": [
            "wss://1.1.1.1/scp/v1",
            "wss://node1.example.com/scp/v1",
            "wss://node2.example.com/scp/v1",
        ],
    })
}

/// A `node_list` that keeps every rule of spec 09 §9.6.3 "The record"
/// decodes into the parameters, and the parameters encode back to the same
/// `c`.
#[test]
fn a_node_list_round_trips_through_c() -> TestResult {
    let c = with_member("node_list", node_list_member())?;
    let params = ContextParams::from_wire(&c)?;
    let list = params.node_list.as_ref().ok_or("the node list decoded")?;
    assert_eq!(
        list.entries()
            .iter()
            .map(scp_did::NodeUrl::as_str)
            .collect::<Vec<_>>(),
        [
            "wss://1.1.1.1/scp/v1",
            "wss://node1.example.com/scp/v1",
            "wss://node2.example.com/scp/v1",
        ]
    );
    assert_eq!(list.bootstrap()[0].as_str(), "ws://8.8.8.8/scp/v1");
    assert_eq!(params.to_wire()?, c);
    Ok(())
}

/// Creation reads `c` through `from_wire`, which refuses a `node_list` that
/// breaks a rule of spec 09 §9.6.3 "The record" with that rule's typed
/// error, and a value that is not the row's form.
#[test]
fn from_wire_rejects_a_node_list_that_breaks_a_rule() -> TestResult {
    let mut local = node_list_member();
    local["bootstrap"] = json!(["ws://192.0.0.8/scp/v1"]);
    assert_eq!(
        ContextParams::from_wire(&with_member("node_list", local)?),
        Err(ContextParamsWireError::NodeList(
            NodeListRuleError::LocalBootstrap {
                index: 0,
                refusal: crate::node::address::AddressRefusal::NotGloballyReachable,
            }
        ))
    );
    let mut short = node_list_member();
    short["entries"] = json!(["wss://node1.example.com/scp/v1"]);
    assert!(matches!(
        ContextParams::from_wire(&with_member("node_list", short)?),
        Err(ContextParamsWireError::NodeList(NodeListRuleError::Count {
            count: 1,
            ..
        }))
    ));
    for shape in [
        json!([]),
        json!("wss://node1.example.com/scp/v1"),
        json!({"entries": []}),
        json!({"bootstrap": [], "entries": [], "extra": []}),
        json!({"bootstrap": [7], "entries": []}),
        json!({"bootstrap": "x", "entries": []}),
    ] {
        assert!(
            matches!(
                ContextParams::from_wire(&with_member("node_list", shape.clone())?),
                Err(ContextParamsWireError::InvalidMember {
                    name: "node_list",
                    ..
                })
            ),
            "{shape}"
        );
    }
    Ok(())
}

/// spec 05 §5.12.3.5 `node_list` row: each array is in ascending byte
/// order (spec 09 §9.6.3), not general rule 7's order of RFC 8785 forms.
/// The two differ for a URL followed by one that extends it with `!`, whose
/// form's closing quote sorts after `!`, and for a path holding `"`, whose
/// form `\"` sorts after `0`. Each list round-trips through `c`, and the
/// same `c` with its first two entries in rule 7's order is refused.
#[test]
fn a_node_list_keeps_byte_order_in_c() -> TestResult {
    for entries in [
        [
            "wss://a.example/scp/v1",
            "wss://a.example/scp/v1!/scp/v1",
            "wss://b.example/scp/v1",
        ],
        [
            "wss://a.example/x\"/scp/v1",
            "wss://a.example/x0/scp/v1",
            "wss://b.example/scp/v1",
        ],
    ] {
        let c = with_member(
            "node_list",
            json!({"bootstrap": ["ws://8.8.8.8/scp/v1"], "entries": entries}),
        )?;
        let params = ContextParams::from_wire(&c)?;
        let list = params.node_list.as_ref().ok_or("the node list decoded")?;
        assert_eq!(
            list.entries()
                .iter()
                .map(scp_did::NodeUrl::as_str)
                .collect::<Vec<_>>(),
            entries
        );
        assert_eq!(params.to_wire()?, c);
        let text = String::from_utf8(c)?;
        let (first, second) = (
            serde_json::to_string(entries[0])?,
            serde_json::to_string(entries[1])?,
        );
        // Rule 7's order of the two forms is the reverse of their bytes'.
        assert!(second.as_bytes() < first.as_bytes());
        let swapped = text.replacen(
            &format!("{first},{second}"),
            &format!("{second},{first}"),
            1,
        );
        assert_ne!(swapped, text);
        assert_eq!(
            ContextParams::from_wire(swapped.as_bytes()),
            Err(ContextParamsWireError::NodeList(NodeListRuleError::Order {
                part: crate::node::governed_list::NodeListPart::Entries,
            }))
        );
    }
    Ok(())
}
