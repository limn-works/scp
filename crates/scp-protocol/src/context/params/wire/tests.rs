//! Tests of the `c` codec against spec 05 §5.12.3.5 and spec 25 Vector 111.

use std::collections::HashSet;

use scp_did::DID;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::*;
use crate::context::params::ContextMetadataKey;
use crate::context::templates::template_params;
use crate::economy::EconomicPolicy;

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// Spec 25 Vector 111's `c`, 2253 bytes, with one genesis outlet.
const VECTOR_111_C: &str = concat!(
    r#"{"allow_automatic_access_revocation":false,"capability_requirements":[],"ceiling":["govern"#,
    r#"ance:propose","governance:vote","member:invite","member:remove","messages:read","messages:"#,
    r#"write","metadata:edit","outlet:call:*","outlet:query:*","role:assign"],"ceiling_policy":"I"#,
    r#"mmutable","consequence_rules":[],"context_metadata_key":"6163057314473af272271adf55d9ab3f7"#,
    r#"bc984bf470528282e7c1d200ea8eacf","counterparty_policy":"Redacted","economic_policy":null,""#,
    r#"epoch_retention":8,"extensions":[],"governance":{"SingleAdmin":{"admin_did":"scp:iqoocmyai"#,
    r#"5lj7z2gbm2iqifappoubkw5s72uhrnjtmaot5s5eoiq"}},"max_chain_depth":null,"max_concurrent_inbo"#,
    r#"und_streams_per_invoker":8,"max_concurrent_inbound_streams_per_origin_invoker":16,"max_con"#,
    r#"current_inbound_streams_per_outlet":128,"max_nesting_depth":null,"memory_scope":"Full","me"#,
    r#"tadata_visibility":{"child_context_info":"PreJoin","context_age":"PreJoin","creator_identi"#,
    r#"ty":"PreJoin","description":"PreJoin","economic_policy":"PreJoin","member_count":"PreJoin""#,
    r#","name":"PreJoin","outlet_interface_count":"PreJoin"},"min_protocol_version":null,"mode":""#,
    r#"Encrypted","outlet_registration_policy":{"rules":[]},"outlets":["9faa6b61742d6f75746c65740"#,
    r#"00190aa4b4154206f75746c6574c420b65ee975384f57bf2b393f2a06d36b9b3255a248e5daef9b98eacd3165f"#,
    r#"d9a87d9387363703a69716f6f636d796169356c6a377a3267626d32697169666170706f75626b7735733732756"#,
    r#"8726e6a746d616f74357335656f6971c420eb5636a040c9238c5cbe265793ee6ef75072f37e95db0188f8b30b9"#,
    r#"adde7bf2ec42038a09a6a8f4f8ee81afb5caabc21e2767ce86e317b64b31cd91ca00259c988b8c4209e076ceaf"#,
    r#"246b6003d9c2680a2b4cf0bffd069805902b0b5edeebf49039fe4bdc0c4209e076ceaf246b6003d9c2680a2b4c"#,
    r#"f0bffd069805902b0b5edeebf49039fe4bdce6553f100c4209ab5bf02a10a4454e75b4ae46e36190d456fb0e4b"#,
    r#"d3bb550d50418c4012d6db1c440ff125e9259273fe9d2b1f7287bba7338045914776dd8b30a7568b5383b4daf4"#,
    r#"d7a0f38c5d07dd0bd0f48b874788866b8f9fe9dab0eb2127b2061949efd915610"],"parents":[],"particip"#,
    r#"ation_requirements":[],"predecessor_root":null,"projection_policy":null,"promotion_policy""#,
    r#":"NoPromotion","pseudonym_rotation":null,"roles":[],"session_cap":null,"stream_cancel_ack_"#,
    r#"secs":5,"stream_credit_stall_secs":30,"stream_max_duration_secs":900,"stream_seal_idle_sec"#,
    r#"s":45,"stream_ucan_recheck_secs":10,"stream_window_default":32,"template_id":null,"ttl":36"#,
    r#"00}"#,
);

/// Spec 25 Vector 111's `params_hash`, SHA-256(`c`).
const VECTOR_111_PARAMS_HASH: &str =
    "33b236e726e12dcd1840d31395932800af630e358754e706e78bd259cb43d0fe";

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
    assert_eq!(c.len(), 2253);
    assert_eq!(hex::encode(Sha256::digest(c)), VECTOR_111_PARAMS_HASH);
    let params = ContextParams::from_wire(c)?;
    assert_eq!(params.outlets.len(), 1);
    assert_eq!(params.epoch_retention.get(), 8);
    assert_eq!(params.ttl, Some(Duration::from_secs(3600)));
    assert_eq!(params.ceiling.len(), 10);
    assert_eq!(params.to_wire()?, c);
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
    for name in [
        "admin",
        "moderator",
        "member",
        "observer",
        "author",
        "subscriber",
    ] {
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
    r#"e_count":"PreJoin"},"min_protocol_version":null,"mode":"Broadcast","outlet_registration_po"#,
    r#"licy":{"rules":[]},"outlets":[],"parents":[],"participation_requirements":[],"predecessor_"#,
    r#"root":null,"projection_policy":{"default_rule":"Gated","overrides":[]},"promotion_policy":"#,
    r#""NoPromotion","pseudonym_rotation":null,"roles":[],"session_cap":null,"stream_cancel_ack_s"#,
    r#"ecs":5,"stream_credit_stall_secs":30,"stream_max_duration_secs":900,"stream_seal_idle_secs"#,
    r#"":45,"stream_ucan_recheck_secs":10,"stream_window_default":32,"template_id":"scp:template/"#,
    r#"gated-broadcast","ttl":null}"#,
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
