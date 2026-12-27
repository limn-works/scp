//! Tests of `child_params` and its `match_hash` (`05-contexts.md` §5.9.1
//! item 7, check 3; §5.13.3).
//!
//! Expected bytes are written field by field from the §5.9.1 grammar by
//! [`Raw`], not produced by the encoder under test, and expected hashes are
//! SHA-256 over those bytes. Identifiers are the §25.37 fixture identifiers:
//! SHA-256 of `"SCP test vector identifier "` and a label.

use std::collections::HashSet;
use std::str::FromStr;

use scp_did::{DID, Identifier};
use sha2::{Digest, Sha256};

use super::*;
use crate::context::governance::GovernanceModelConfig;
use crate::context::params::{Capability, ContextMode, ContextParams, MAX_CONTEXT_PARAMS_BYTES};
use crate::context::roles::RoleDefinition;

type TestResult = Result<(), Box<dyn std::error::Error>>;
type BoxResult<T> = Result<T, Box<dyn std::error::Error>>;

/// A §25.37 fixture identifier.
fn identifier(label: &str) -> Identifier {
    Identifier::from_bytes(
        Sha256::digest(format!("SCP test vector identifier {label}").as_bytes()).into(),
    )
}

/// The creator: `ContextParams::TEST_ADMIN`, so `for_test`'s `SingleAdmin`
/// names it.
fn admin() -> Identifier {
    identifier("genesis operator admin")
}

/// Sorts below [`admin`].
fn member() -> Identifier {
    identifier("genesis operator member")
}

/// `ContextParams::for_test` with `edit` applied, as `c_child`.
fn c_with(edit: impl FnOnce(&mut ContextParams)) -> BoxResult<GenesisParams> {
    let mut params = ContextParams::for_test();
    edit(&mut params);
    Ok(GenesisParams::encode(&params)?)
}

/// `ContextParams::for_test` as `c_child`.
fn c_child() -> BoxResult<GenesisParams> {
    c_with(|_| {})
}

/// `child_params` written out from the §5.9.1 grammar, so a test can set
/// any field to any value.
#[derive(Clone)]
struct Raw {
    c: Vec<u8>,
    creator: [u8; 32],
    threshold: u32,
    /// `BE32(n)`; [`Raw::new`] sets it to the number of `operators`.
    n: u32,
    operators: Vec<([u8; 32], Vec<u8>)>,
    leaf: [u8; 32],
}

impl Raw {
    fn new(
        c: &GenesisParams,
        creator: Identifier,
        threshold: u32,
        operators: &[(Identifier, &str)],
        leaf: Identifier,
    ) -> Self {
        Self {
            c: c.c().to_vec(),
            creator: *creator.as_bytes(),
            threshold,
            n: u32::try_from(operators.len()).unwrap_or(u32::MAX),
            operators: operators
                .iter()
                .map(|(operator, role)| (*operator.as_bytes(), role.as_bytes().to_vec()))
                .collect(),
            leaf: *leaf.as_bytes(),
        }
    }

    /// The member and the admin, threshold 2, the admin creator and leaf
    /// operator, over `for_test`'s `c`.
    fn two() -> BoxResult<Self> {
        Ok(Self::new(
            &c_child()?,
            admin(),
            2,
            &[(member(), "member"), (admin(), "admin")],
            admin(),
        ))
    }

    fn bytes(&self) -> Vec<u8> {
        let mut out = u32::try_from(self.c.len())
            .unwrap_or(u32::MAX)
            .to_be_bytes()
            .to_vec();
        out.extend_from_slice(&self.c);
        out.extend_from_slice(&self.creator);
        out.extend_from_slice(&self.threshold.to_be_bytes());
        out.extend_from_slice(&self.n.to_be_bytes());
        for (operator, role) in &self.operators {
            out.extend_from_slice(operator);
            out.push(u8::try_from(role.len()).unwrap_or(u8::MAX));
            out.extend_from_slice(role);
        }
        out.extend_from_slice(&self.leaf);
        out
    }

    /// The same fields as [`ChildParams::new`] takes them.
    fn config(&self) -> BoxResult<ChildParamsConfig> {
        Ok(ChildParamsConfig {
            c_child: GenesisParams::from_wire(self.c.clone())?,
            creator: Identifier::from_bytes(self.creator),
            operator_threshold: self.threshold,
            operators: self
                .operators
                .iter()
                .map(|(operator, role)| {
                    Ok(ChildOperator {
                        operator: Identifier::from_bytes(*operator),
                        role: String::from_utf8(role.clone())?,
                    })
                })
                .collect::<BoxResult<_>>()?,
            leaf_operator: Identifier::from_bytes(self.leaf),
        })
    }
}

/// Both [`ChildParams::new`] and [`ChildParams::decode`] refuse `raw` with
/// `expected`.
fn both_refuse(raw: &Raw, expected: &ChildParamsError, case: &str) -> TestResult {
    assert_eq!(
        ChildParams::decode(&raw.bytes()).err().as_ref(),
        Some(expected),
        "decode: {case}"
    );
    assert_eq!(
        ChildParams::new(raw.config()?).err().as_ref(),
        Some(expected),
        "new: {case}"
    );
    Ok(())
}

/// Both [`ChildParams::new`] and [`ChildParams::decode`] accept `raw`, to
/// the same value, whose bytes are `raw`'s.
fn both_accept(raw: &Raw, case: &str) -> TestResult {
    let decoded = ChildParams::decode(&raw.bytes()).map_err(|e| format!("decode: {case}: {e}"))?;
    let built = ChildParams::new(raw.config()?).map_err(|e| format!("new: {case}: {e}"))?;
    assert_eq!(decoded, built, "{case}");
    assert_eq!(built.as_bytes(), raw.bytes(), "{case}");
    Ok(())
}

// ---------------------------------------------------------------------------
// The grammar and match_hash
// ---------------------------------------------------------------------------

/// One operator: `BE32(len c) ‖ c ‖ creator ‖ BE32(1) ‖ BE32(1) ‖
/// operator ‖ 0x05 ‖ "admin" ‖ leaf`, written here byte by byte.
#[test]
fn child_params_bytes_follow_the_grammar() -> TestResult {
    let c = c_child()?;
    let mut expected = u32::try_from(c.c().len())?.to_be_bytes().to_vec();
    expected.extend_from_slice(c.c());
    expected.extend_from_slice(admin().as_bytes());
    expected.extend_from_slice(&[0, 0, 0, 1]);
    expected.extend_from_slice(&[0, 0, 0, 1]);
    expected.extend_from_slice(admin().as_bytes());
    expected.push(0x05);
    expected.extend_from_slice(b"admin");
    expected.extend_from_slice(admin().as_bytes());
    let built = ChildParams::new(ChildParamsConfig {
        c_child: c,
        creator: admin(),
        operator_threshold: 1,
        operators: vec![ChildOperator {
            operator: admin(),
            role: "admin".to_owned(),
        }],
        leaf_operator: admin(),
    })?;
    assert_eq!(built.as_bytes(), expected);
    assert_eq!(ChildParams::decode(&expected)?, built);
    Ok(())
}

/// Two operators with a threshold of 1: the threshold precedes `n` and each
/// entry is the operator, a one-byte role length and the role, in operator
/// order.
#[test]
fn child_params_two_operators_in_operator_order() -> TestResult {
    let mut raw = Raw::two()?;
    raw.threshold = 1;
    let built = ChildParams::new(raw.config()?)?;
    let bytes = built.as_bytes();
    let tail = &bytes[4 + raw.c.len()..];
    let mut expected = admin().as_bytes().to_vec();
    expected.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 2]);
    expected.extend_from_slice(member().as_bytes());
    expected.extend_from_slice(b"\x06member");
    expected.extend_from_slice(admin().as_bytes());
    expected.extend_from_slice(b"\x05admin");
    expected.extend_from_slice(admin().as_bytes());
    assert_eq!(tail, expected);
    assert_eq!(built.operator_set().operators(), [member(), admin()]);
    assert_eq!(built.roles(), ["member", "admin"]);
    assert_eq!(built.creator(), admin());
    assert_eq!(built.c_child().c(), raw.c);
    Ok(())
}

#[test]
fn match_hash_is_sha256_of_tag_and_child_params() -> TestResult {
    let raw = Raw::two()?;
    let built = ChildParams::new(raw.config()?)?;
    let mut preimage = b"SCP-CHILD-MATCH-V1:".to_vec();
    preimage.extend_from_slice(&raw.bytes());
    let expected: [u8; 32] = Sha256::digest(&preimage).into();
    assert_eq!(built.match_hash(), expected);
    assert_ne!(
        built.match_hash(),
        <[u8; 32]>::from(Sha256::digest(raw.bytes())),
        "the tag is part of the preimage"
    );
    assert_ne!(
        built.match_hash(),
        <[u8; 32]>::from(Sha256::digest([&CHILD_MATCH_TAG[..], &raw.c].concat())),
        "the hash covers every field, not c_child alone"
    );
    Ok(())
}

/// Two values that differ in one field have different hashes.
#[test]
fn match_hash_changes_with_each_field() -> TestResult {
    let base = ChildParams::new(Raw::two()?.config()?)?.match_hash();
    let mut threshold = Raw::two()?;
    threshold.threshold = 1;
    let mut role = Raw::two()?;
    role.operators[0].1 = b"observer".to_vec();
    let mut leaf = Raw::two()?;
    leaf.leaf = *member().as_bytes();
    let mut c = Raw::two()?;
    c.c = c_with(|p| p.ceiling = vec![Capability::MessagesRead])?
        .c()
        .to_vec();
    for (name, raw) in [
        ("threshold", threshold),
        ("role", role),
        ("leaf", leaf),
        ("c", c),
    ] {
        assert_ne!(
            ChildParams::new(raw.config()?)?.match_hash(),
            base,
            "{name}"
        );
    }
    Ok(())
}

#[test]
fn child_params_serde_form_is_lowercase_hex_of_its_bytes() -> TestResult {
    let built = ChildParams::new(Raw::two()?.config()?)?;
    let json = serde_json::to_string(&built)?;
    assert_eq!(json, format!("\"{}\"", hex::encode(built.as_bytes())));
    assert_eq!(serde_json::from_str::<ChildParams>(&json)?, built);
    assert!(serde_json::from_str::<ChildParams>(&json.to_uppercase()).is_err());
    let mut trailing = built.as_bytes().to_vec();
    trailing.push(0);
    assert!(
        serde_json::from_str::<ChildParams>(&format!("\"{}\"", hex::encode(trailing))).is_err()
    );
    Ok(())
}

/// No `Debug` output of `ChildParams`, `ChildParamsConfig`,
/// `ProposalInput` or `GovernanceProposal`, and no `Debug` or `Display` text
/// of an input error whose key sits where a number belongs or of a `decode`
/// error over a `c_child` holding the key, holds the child's
/// `context_metadata_key`, in hexadecimal or as a byte array, or the
/// `child_params` bytes. The `decode` errors: an unlisted member, which
/// `Params` names, and a key whose last hexadecimal digit is not one.
#[test]
fn child_params_debug_omits_the_metadata_key() -> TestResult {
    let raw = Raw::two()?;
    let config = raw.config()?;
    let built = ChildParams::new(config.clone())?;
    let input = ProposalInput::create_child_context(built.clone());
    let proposal = crate::context::governance::GovernanceProposal {
        proposal_id: [1; 32],
        context_id: "ctx".to_owned(),
        proposer_did: DID::from(ContextParams::TEST_ADMIN),
        action: input.action().clone(),
        child_params: Some(built.clone()),
        status: crate::context::governance::ProposalStatus::Pending,
        created_at: 0,
        voting_deadline: 0,
        approvals: Vec::new(),
        rejections: Vec::new(),
        created_at_epoch: None,
    };
    let key = ContextParams::TEST_METADATA_KEY;
    let key_hex = hex::encode(key.as_bytes());
    let key_array = format!("{:?}", key.as_bytes());
    let bytes_hex = hex::encode(built.as_bytes());
    let mut unlisted = raw.clone();
    let close = unlisted.c.len().checked_sub(1).ok_or("empty c")?;
    unlisted
        .c
        .splice(close..close, b",\"zz\":0".iter().copied());
    let mut bad_key = raw.clone();
    let at = bad_key
        .c
        .windows(key_hex.len())
        .position(|w| w == key_hex.as_bytes())
        .ok_or("c_child holds the key")?;
    let last = bad_key.c.get_mut(at + key_hex.len() - 1).ok_or("short c")?;
    *last = b'g';
    // The prefix of the key before the bad digit, which a message quoting
    // the malformed value would print.
    let bad_key_prefix = key_hex.get(..key_hex.len() - 1).ok_or("short key")?;
    let misplaced = format!(
        r#"{{"CreateChildContext":{{"params":{{}},"creator":"x","operator_threshold":"{key_hex}","operators":[],"leaf_operator":"x"}}}}"#
    );
    let error = ProposalInput::from_json(&misplaced)
        .err()
        .ok_or("misplaced key accepted")?;
    // The first four are types' Debug, which print no member of c_child.
    let mut texts = vec![
        ("ChildParams", format!("{built:?}")),
        ("ChildParamsConfig", format!("{config:?}")),
        ("ProposalInput", format!("{input:?}")),
        ("GovernanceProposal", format!("{proposal:?}")),
        ("from_json error", format!("{error} {error:?}")),
    ];
    for (name, raw) in [("unlisted member", &unlisted), ("malformed key", &bad_key)] {
        let error = ChildParams::decode(&raw.bytes())
            .err()
            .ok_or("decode refuses the c_child")?;
        assert!(
            matches!(error, ChildParamsError::Params(_)),
            "{name}: {error:?}"
        );
        texts.push((name, format!("{error:?}")));
        texts.push((name, error.to_string()));
    }
    assert!(
        texts.iter().any(|(_, text)| text.contains("zz")),
        "non-vacuity: Params names the unlisted member: {texts:?}"
    );
    for (name, text) in &texts {
        assert!(!text.contains(bad_key_prefix), "{name} prints the key");
    }
    for (index, (name, text)) in texts.iter().enumerate() {
        assert!(!text.contains(&key_hex), "{name} prints the key in hex");
        assert!(!text.contains(&key_array), "{name} prints the key bytes");
        assert!(!text.contains(&bytes_hex), "{name} prints child_params");
        // The four types' Debug prints no member of c_child; an error may
        // name the member it refuses.
        assert!(
            index >= 4 || !text.contains("context_metadata_key"),
            "{name} prints c_child"
        );
    }
    assert!(
        raw.c
            .windows(key_hex.len())
            .any(|w| w == key_hex.as_bytes()),
        "c_child holds the key, so the assertions above can fail"
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Strict parsing
// ---------------------------------------------------------------------------

#[test]
fn child_params_rejects_trailing_byte() -> TestResult {
    let mut bytes = Raw::two()?.bytes();
    bytes.push(0);
    assert_eq!(
        ChildParams::decode(&bytes),
        Err(ChildParamsError::TrailingBytes(1))
    );
    Ok(())
}

/// Bytes cut inside each field of the grammar are refused as truncated in
/// that field.
#[test]
fn child_params_rejects_truncation_at_each_field() -> TestResult {
    use ChildParamsField as F;
    let raw = Raw::two()?;
    let bytes = raw.bytes();
    let c_end = 4 + raw.c.len();
    let ops = c_end + 32 + 8;
    let cases = [
        (2, F::CChildLength),
        (4 + 10, F::CChild),
        (c_end + 31, F::Creator),
        (c_end + 32 + 3, F::OperatorThreshold),
        (c_end + 32 + 4 + 3, F::OperatorCount),
        (ops + 31, F::Operator { index: 0 }),
        (ops + 32, F::RoleLength { index: 0 }),
        (ops + 33 + 5, F::Role { index: 0 }),
        (ops + 39 + 31, F::Operator { index: 1 }),
        (ops + 39 + 32, F::RoleLength { index: 1 }),
        (ops + 39 + 33 + 4, F::Role { index: 1 }),
        (bytes.len() - 1, F::LeafOperator),
    ];
    for (len, field) in cases {
        assert_eq!(
            ChildParams::decode(&bytes[..len]),
            Err(ChildParamsError::Truncated(field)),
            "{len} bytes"
        );
    }
    Ok(())
}

/// A `c_child` with one space inserted is not RFC 8785 and is refused with
/// §5.12.3.5's own error.
#[test]
fn child_params_rejects_non_canonical_c_child() -> TestResult {
    let mut raw = Raw::two()?;
    raw.c.insert(1, b' ');
    let expected = ChildParamsError::Params(
        ContextParams::from_wire(&raw.c)
            .err()
            .ok_or("a spaced c is refused")?,
    );
    assert!(matches!(
        expected,
        ChildParamsError::Params(ContextParamsWireError::NotCanonical)
    ));
    assert_eq!(ChildParams::decode(&raw.bytes()), Err(expected));
    Ok(())
}

/// A `BE32(len(c_child))` of 65,537 over 10 bytes is refused by the bound,
/// not as truncated, so the reader compared the length before it read
/// `c_child`.
#[test]
fn child_params_rejects_c_child_over_65536_before_reading_it() {
    let mut bytes = 65_537_u32.to_be_bytes().to_vec();
    bytes.extend_from_slice(&[b'{'; 6]);
    assert_eq!(bytes.len(), 10);
    assert_eq!(
        ChildParams::decode(&bytes),
        Err(ChildParamsError::CChildTooLong(65_537))
    );
}

/// `c_child` of 65,535 and 65,536 bytes is accepted.
#[test]
fn child_params_accept_c_child_of_65535_and_65536_bytes() -> TestResult {
    for target in [MAX_CONTEXT_PARAMS_BYTES - 1, MAX_CONTEXT_PARAMS_BYTES] {
        let c = c_of_len(target)?;
        assert_eq!(c.c().len(), target);
        let raw = Raw::new(&c, admin(), 1, &[(admin(), "admin")], admin());
        both_accept(&raw, &format!("c_child of {target} bytes"))?;
    }
    Ok(())
}

/// `ContextParams::for_test` filled with one extension to `target` bytes.
pub(super) fn c_of_len(target: usize) -> BoxResult<GenesisParams> {
    c_of_len_from(ContextParams::for_test(), target)
}

/// `params` filled with one extension to `target` bytes of `c`.
pub(super) fn c_of_len_from(mut params: ContextParams, target: usize) -> BoxResult<GenesisParams> {
    params.extensions = Vec::new();
    let base = params.to_wire()?.len();
    // One extension adds its text and its two quotes.
    let room = target
        .checked_sub(base + 2)
        .ok_or("target below the base")?;
    let prefix = "scp:ext/a";
    let fill = room.checked_sub(prefix.len()).ok_or("target too small")?;
    params.extensions = vec![format!("{prefix}{}", "x".repeat(fill))];
    Ok(GenesisParams::encode(&params)?)
}

// ---------------------------------------------------------------------------
// §5.16.6 check 3 with c_child
// ---------------------------------------------------------------------------

/// Sixteen fixture identifiers, the admin among them, in ascending order.
pub(super) fn sixteen() -> Vec<Identifier> {
    let mut ids: Vec<Identifier> = (0..15)
        .map(|i| identifier(&format!("child operator {i}")))
        .chain([admin()])
        .collect();
    ids.sort();
    ids
}

/// `n` of 1, 15 and 16 is accepted; 0 and 17 are refused, 17 before any
/// operator is read.
#[test]
fn child_params_operator_count_bounds() -> TestResult {
    let c = c_child()?;
    for count in [1_usize, 15, 16] {
        let mut ids = sixteen();
        ids.retain(|id| *id != admin());
        ids.truncate(count - 1);
        ids.push(admin());
        ids.sort();
        let ops: Vec<(Identifier, &str)> = ids
            .iter()
            .map(|id| (*id, if *id == admin() { "admin" } else { "member" }))
            .collect();
        let raw = Raw::new(&c, admin(), 1, &ops, admin());
        both_accept(&raw, &format!("{count} operators"))?;
    }
    let mut zero = Raw::two()?;
    zero.operators.clear();
    zero.n = 0;
    both_refuse(
        &zero,
        &ChildParamsError::OperatorSet(GenesisError::OperatorCount(0)),
        "0 operators",
    )?;
    let mut seventeen: Vec<(Identifier, &str)> =
        sixteen().into_iter().map(|id| (id, "member")).collect();
    seventeen.push((identifier("child operator 15"), "member"));
    seventeen.sort();
    let raw = Raw::new(&c, admin(), 1, &seventeen, admin());
    both_refuse(
        &raw,
        &ChildParamsError::OperatorSet(GenesisError::OperatorCount(17)),
        "17 operators",
    )?;
    // Cut right after BE32(n): the count is refused, not the truncation.
    let bytes = raw.bytes();
    let cut = 4 + raw.c.len() + 32 + 8;
    assert_eq!(
        ChildParams::decode(&bytes[..cut]),
        Err(ChildParamsError::OperatorSet(GenesisError::OperatorCount(
            17
        )))
    );
    Ok(())
}

#[test]
fn child_params_refuse_operators_out_of_order_or_repeated() -> TestResult {
    let mut swapped = Raw::two()?;
    swapped.operators.swap(0, 1);
    both_refuse(
        &swapped,
        &ChildParamsError::OperatorSet(GenesisError::OperatorsOutOfOrder { index: 1 }),
        "out of order",
    )?;
    let mut repeated = Raw::two()?;
    repeated.operators[0] = repeated.operators[1].clone();
    both_refuse(
        &repeated,
        &ChildParamsError::OperatorSet(GenesisError::RepeatedOperator { index: 1 }),
        "repeated",
    )
}

/// `operator_threshold` 1 and `n` are accepted, 0 and `n` + 1 refused.
#[test]
fn child_params_threshold_bounds() -> TestResult {
    for threshold in [1, 2] {
        let mut raw = Raw::two()?;
        raw.threshold = threshold;
        both_accept(&raw, &format!("threshold {threshold}"))?;
    }
    for threshold in [0, 3] {
        let mut raw = Raw::two()?;
        raw.threshold = threshold;
        both_refuse(
            &raw,
            &ChildParamsError::OperatorSet(GenesisError::Threshold {
                threshold,
                count: 2,
            }),
            &format!("threshold {threshold}"),
        )?;
    }
    Ok(())
}

#[test]
fn child_params_refuse_leaf_operator_not_listed() -> TestResult {
    let mut raw = Raw::two()?;
    raw.leaf = *identifier("outsider").as_bytes();
    both_refuse(
        &raw,
        &ChildParamsError::OperatorSet(GenesisError::LeafOperatorNotListed),
        "leaf operator",
    )
}

#[test]
fn child_params_refuse_creator_not_listed() -> TestResult {
    let mut raw = Raw::two()?;
    raw.creator = *identifier("outsider").as_bytes();
    both_refuse(
        &raw,
        &ChildParamsError::Operators(GenesisRecordError::CreatorNotListed),
        "creator",
    )
}

/// A role of 1 and 64 bytes that `c_child`'s `roles` define is accepted;
/// one of 0 and 65 bytes is refused.
#[test]
fn child_params_role_length_bounds() -> TestResult {
    for len in [1, 64] {
        let name = "r".repeat(len);
        let c = c_with(|p| {
            p.roles = vec![RoleDefinition {
                name: name.clone(),
                capabilities: HashSet::new(),
            }];
        })?;
        let raw = Raw::new(
            &c,
            admin(),
            2,
            &[(member(), name.as_str()), (admin(), "admin")],
            admin(),
        );
        both_accept(&raw, &format!("role of {len} bytes"))?;
    }
    for len in [0, 65] {
        let mut raw = Raw::two()?;
        raw.operators[0].1 = vec![b'r'; len];
        both_refuse(
            &raw,
            &ChildParamsError::Operators(GenesisRecordError::RoleLength { index: 0, len }),
            &format!("role of {len} bytes"),
        )?;
    }
    Ok(())
}

#[test]
fn child_params_refuse_role_not_utf8() -> TestResult {
    let mut raw = Raw::two()?;
    raw.operators[0].1 = vec![0xff, 0xfe];
    assert_eq!(
        ChildParams::decode(&raw.bytes()),
        Err(ChildParamsError::Operators(
            GenesisRecordError::RoleNotUtf8 { index: 0 }
        ))
    );
    Ok(())
}

/// A role that names neither a built-in role of `c_child`'s mode nor a role
/// of its `roles` is refused; a built-in role of the mode with no entry in
/// `roles` is accepted, and so is a role `roles` defines.
#[test]
fn child_params_roles_defined_by_mode_or_c_child() -> TestResult {
    let mut undefined = Raw::two()?;
    undefined.operators[0].1 = b"reviewer".to_vec();
    both_refuse(
        &undefined,
        &ChildParamsError::Operators(GenesisRecordError::RoleNotDefined { index: 0 }),
        "undefined role",
    )?;
    let builtin = Raw::two()?;
    assert!(ContextParams::for_test().roles.is_empty());
    both_accept(&builtin, "built-in member role")?;
    let c = c_with(|p| {
        p.roles = vec![RoleDefinition {
            name: "reviewer".to_owned(),
            capabilities: HashSet::new(),
        }];
    })?;
    let custom = Raw::new(
        &c,
        admin(),
        2,
        &[(member(), "reviewer"), (admin(), "admin")],
        admin(),
    );
    both_accept(&custom, "role of c_child's roles")?;
    // `author` is built in only for a broadcast context.
    let mut author = Raw::two()?;
    author.operators[0].1 = b"author".to_vec();
    both_refuse(
        &author,
        &ChildParamsError::Operators(GenesisRecordError::RoleNotDefined { index: 0 }),
        "author in an encrypted context",
    )?;
    author.c = c_with(|p| p.mode = ContextMode::Broadcast)?.c().to_vec();
    both_accept(&author, "author in a broadcast context")
}

#[test]
fn child_params_refuse_creator_not_admin() -> TestResult {
    let mut raw = Raw::two()?;
    raw.operators[1].1 = b"member".to_vec();
    both_refuse(
        &raw,
        &ChildParamsError::Operators(GenesisRecordError::CreatorNotAdmin),
        "creator's role",
    )
}

/// Under `SingleAdmin`, an `admin_did` other than `creator` is refused.
#[test]
fn child_params_refuse_single_admin_not_creator() -> TestResult {
    let mut raw = Raw::two()?;
    raw.c = c_with(|p| {
        p.governance = GovernanceModelConfig::SingleAdmin {
            admin_did: DID::from(member().to_string()),
        };
    })?
    .c()
    .to_vec();
    both_refuse(
        &raw,
        &ChildParamsError::Operators(GenesisRecordError::AdminNotCreator),
        "admin_did",
    )
}

/// Under `Threshold`, a signer whose role does not grant `GovernanceVote` is
/// refused; one whose role does is accepted.
#[test]
fn child_params_refuse_threshold_signer_not_voting_operator() -> TestResult {
    let threshold_c = |signers: &[Identifier]| {
        let mut signers: Vec<DID> = signers.iter().map(|s| DID::from(s.to_string())).collect();
        signers.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
        c_with(move |p| {
            p.ceiling = vec![Capability::GovernanceVote];
            p.governance = GovernanceModelConfig::Threshold {
                signers,
                threshold: 1,
                voting_window_secs: 86_400,
            };
        })
    };
    let mut raw = Raw::two()?;
    raw.c = threshold_c(&[member()])?.c().to_vec();
    both_refuse(
        &raw,
        &ChildParamsError::Operators(GenesisRecordError::SignerNotVotingOperator { index: 0 }),
        "member signer",
    )?;
    raw.c = threshold_c(&[admin()])?.c().to_vec();
    both_accept(&raw, "admin signer")
}

/// `for_test_child_of` lists its parent and holds its ceiling.
#[test]
fn child_params_for_test_child_of_lists_its_parent() -> TestResult {
    let child = ChildParams::for_test_child_of("ctx-parent", vec![Capability::MessagesRead])?;
    let params = child.c_child().params();
    assert_eq!(params.parents.len(), 1);
    assert_eq!(params.parents[0].context_id, "ctx-parent");
    assert_eq!(params.ceiling, vec![Capability::MessagesRead]);
    Ok(())
}

/// `for_test_of`'s operator is `ContextParams::TEST_ADMIN`, so its
/// `c_child` of `for_test` passes check 3.
#[test]
fn child_params_for_test_of_names_test_admin() -> TestResult {
    let child = ChildParams::for_test_of(&ContextParams::for_test())?;
    let admin = Identifier::from_str(ContextParams::TEST_ADMIN)?;
    assert_eq!(child.creator(), admin);
    assert_eq!(child.operator_set().leaf_operator(), admin);
    Ok(())
}

// ---------------------------------------------------------------------------
// ProposalInput
// ---------------------------------------------------------------------------

/// The child JSON form of `for_test`'s `c` with the admin as the one
/// operator, with `edit` applied.
fn child_json(edit: impl FnOnce(&mut serde_json::Value)) -> BoxResult<String> {
    let mut value = serde_json::json!({"CreateChildContext": {
        "params": serde_json::to_value(ContextParams::for_test())?,
        "creator": ContextParams::TEST_ADMIN,
        "operator_threshold": 1,
        "operators": [{"operator": ContextParams::TEST_ADMIN, "role": "admin"}],
        "leaf_operator": ContextParams::TEST_ADMIN,
    }});
    edit(&mut value["CreateChildContext"]);
    Ok(serde_json::to_string(&value)?)
}

/// The child form builds the `child_params` `for_test_of` builds, and the
/// action carries their `match_hash`; an ordinary action's JSON gives that
/// action and no `child_params`.
#[test]
fn proposal_input_child_action_carries_its_params_hash() -> TestResult {
    let input = ProposalInput::from_json(&child_json(|_| {})?)?;
    let expected = ChildParams::for_test_of(&ContextParams::for_test())?;
    assert_eq!(
        input.action(),
        &GovernanceAction::CreateChildContext {
            match_hash: expected.match_hash()
        }
    );
    assert_eq!(input.child_params(), Some(&expected));
    let plain = ProposalInput::from_json(r#"{"ExtendTtl":{"additional_secs":60}}"#)?;
    assert_eq!(
        plain.into_parts(),
        (
            GovernanceAction::ExtendTtl {
                additional_secs: 60
            },
            None
        )
    );
    Ok(())
}

/// A bare `CreateChildContext` is refused by `from_action`, so no input
/// pairs a `match_hash` with other bytes.
#[test]
fn from_action_refuses_create_child_context() {
    assert!(matches!(
        ProposalInput::from_action(GovernanceAction::CreateChildContext {
            match_hash: [7; 32]
        }),
        Err(GovernanceError::ChildProposalNeedsInput)
    ));
}

/// The child JSON form names no `match_hash`: a caller's is refused as an
/// unknown member, alone or beside the child parameters.
#[test]
fn from_json_refuses_a_caller_match_hash() -> TestResult {
    let bare = format!(
        r#"{{"CreateChildContext":{{"match_hash":"{}"}}}}"#,
        "07".repeat(32)
    );
    let beside = child_json(|c| c["match_hash"] = serde_json::json!("07".repeat(32)))?;
    for (json, case) in [(bare, "bare"), (beside, "beside the parameters")] {
        match ProposalInput::from_json(&json) {
            Err(GovernanceError::InvalidProposalInput { detail }) => {
                assert!(
                    detail.starts_with("CreateChildContext:"),
                    "{case}: {detail}"
                );
            }
            other => return Err(format!("{case}: {other:?}").into()),
        }
    }
    Ok(())
}

/// An unknown member, an identifier that does not parse, and child
/// parameters `ChildParams::new` refuses are each refused with their error.
#[test]
fn proposal_input_from_json_refusals() -> TestResult {
    let unknown = child_json(|c| c["note"] = serde_json::json!("x"))?;
    assert!(matches!(
        ProposalInput::from_json(&unknown),
        Err(GovernanceError::InvalidProposalInput { .. })
    ));
    let bad_id = child_json(|c| c["creator"] = serde_json::json!("did:dht:z6MkAdmin"))?;
    match ProposalInput::from_json(&bad_id) {
        Err(GovernanceError::InvalidProposalInput { detail }) => {
            assert!(detail.starts_with("creator:"), "{detail}");
        }
        other => return Err(format!("bad creator: {other:?}").into()),
    }
    let bad_operator = child_json(|c| {
        c["operators"][0]["operator"] = serde_json::json!("scp:x");
    })?;
    match ProposalInput::from_json(&bad_operator) {
        Err(GovernanceError::InvalidProposalInput { detail }) => {
            assert!(detail.starts_with("operators[0].operator:"), "{detail}");
        }
        other => return Err(format!("bad operator: {other:?}").into()),
    }
    let threshold = child_json(|c| c["operator_threshold"] = serde_json::json!(2))?;
    assert!(matches!(
        ProposalInput::from_json(&threshold),
        Err(GovernanceError::ChildParams(ChildParamsError::OperatorSet(
            GenesisError::Threshold {
                threshold: 2,
                count: 1
            }
        )))
    ));
    assert!(matches!(
        ProposalInput::from_json("not json"),
        Err(GovernanceError::InvalidProposalInput { .. })
    ));
    Ok(())
}

// ---------------------------------------------------------------------------
// §25.37 Vector 146
// ---------------------------------------------------------------------------

/// `25-test-vectors.md` §25.37 Vector 146: `child_params` over Vector 111's
/// `c` with Vector 101's operators, and its `match_hash`, read from the
/// spec's printed values.
#[test]
fn match_hash_matches_vector_146() -> TestResult {
    use crate::context::params::VECTOR_111_C;
    use crate::context::test_fixtures::{spec_block, spec_bytes};
    let child = ChildParams::new(ChildParamsConfig {
        c_child: GenesisParams::from_wire(VECTOR_111_C.as_bytes().to_vec())?,
        creator: admin(),
        operator_threshold: 2,
        operators: vec![
            ChildOperator {
                operator: member(),
                role: "member".to_owned(),
            },
            ChildOperator {
                operator: admin(),
                role: "admin".to_owned(),
            },
        ],
        leaf_operator: admin(),
    })?;
    let bytes = child.as_bytes();
    assert_eq!(bytes.len(), 2_406);
    assert_eq!(bytes.get(..4), Some(&2_253_u32.to_be_bytes()[..]));
    assert_eq!(bytes.get(4..2_257), Some(VECTOR_111_C.as_bytes()));
    assert_eq!(
        bytes.get(2_257..),
        Some(&spec_bytes("child_params (2406 bytes), after BE32(2253) ‖ c:")?[..])
    );
    assert_eq!(
        Sha256::digest(bytes).to_vec(),
        spec_bytes("SHA-256(child_params):")?
    );
    assert_eq!(child.match_hash().to_vec(), spec_bytes("match_hash:")?);
    let action =
        crate::context::governance::wire::encode_action(&GovernanceAction::CreateChildContext {
            match_hash: child.match_hash(),
        })?;
    assert_eq!(
        action.as_bytes(),
        spec_block("action_bytes (104 bytes):")?.as_bytes()
    );
    assert_eq!(ChildParams::decode(bytes)?, child);
    Ok(())
}
