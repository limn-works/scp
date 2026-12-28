//! Tests of the genesis record's remainder, its strict parser and its
//! digests (`05-contexts.md` §5.16.6), against spec 25 Vector 101.
//!
//! Record bytes here are written field by field from the §5.16.6 grammar by
//! [`Raw`], not produced by the encoder under test. Identifiers are the
//! §25.37 fixture identifiers: SHA-256 of `"SCP test vector identifier "`
//! and a label.

use scp_did::{DID, Identifier};
use sha2::{Digest, Sha256};

use super::record::rest_digest;
use super::*;
use crate::context::governance::GovernanceModelConfig;
use crate::context::params::{
    Capability, ContextMetadataKey, ContextMode, ContextParams, GenesisParams, VECTOR_111_C,
};
use crate::context::roles::RoleDefinition;
use crate::context::test_fixtures::{fixture, sign_active, unchecked_signature};
use scp_crypto::signature_field::{SCP_SIGNATURE_BYTES, ScpSignature};

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// A §25.37 fixture identifier.
fn identifier(label: &str) -> Identifier {
    Identifier::from_bytes(
        Sha256::digest(format!("SCP test vector identifier {label}").as_bytes()).into(),
    )
}

fn admin() -> Identifier {
    identifier("genesis operator admin")
}

fn member() -> Identifier {
    identifier("genesis operator member")
}

fn hex32(text: &str) -> Result<[u8; 32], Box<dyn std::error::Error>> {
    let bytes: [u8; 32] = hex::decode(text)?.try_into().map_err(|_| "not 32 bytes")?;
    Ok(bytes)
}

/// Vector 101's `genesis_rest`, 214 bytes, as spec 25 prints it.
const VECTOR_101_GENESIS_REST: &str = concat!(
    "43b58da5e2567bdc0fc31451a9fcee0d0ad39340c73ff5ec776c2905a340c0ae7baa60666438799244bdc285f830059f419b35a0918eb77771e493217b2fbc08",
    "066d656d6265729ab5bf02a10a4454e75b4ae46e36190d456fb0e4bd3bb550d50418c4012d6db10561646d696e441ce1330047569fe7460b348820a07bdd40aa",
    "dd97f543c5a99b00e9f65d2391000000000000000000000000000000000000000000000000000000000000000000000000006553f100744a79e626ffe0718ca9",
    "b4a2b2119e7afffd9f110dcb25625ac2af87860830cb",
);
const VECTOR_101_REST_DIGEST: &str =
    "019d6b9658a2646074cbbbcbfbe6079bb637350902fc3f97801beda7e9dfebf3";
const VECTOR_101_GENESIS_HASH: &str =
    "b846d8f0ac7611fa67bd69717e95e5e944e9096d11f18a693001ea6f1d198ce9";
const VECTOR_101_CONTEXT_ID: &str =
    "ctx-b33272f9d742fdf0932297caa2d91329a81a994e060b3add28b1f36773402ba8";

/// Vector 111's `c`, which Vector 101's `params_hash` commits.
pub(super) fn vector_111_params() -> Result<GenesisParams, Box<dyn std::error::Error>> {
    Ok(GenesisParams::from_wire(VECTOR_111_C.as_bytes().to_vec())?)
}

fn vector_101_set() -> Result<OperatorSet, GenesisError> {
    OperatorSet::new(2, &[member(), admin()], admin())
}

/// A genesis record's fields as bytes, written out from the §5.16.6
/// grammar, so a test can set any field to any value.
#[derive(Clone)]
struct Raw {
    set: Vec<u8>,
    params_hash: [u8; 32],
    operators: Vec<([u8; 32], Vec<u8>)>,
    creator: [u8; 32],
    pair_digest: [u8; 32],
    has_predecessor: u8,
    predecessor: Vec<u8>,
    created_at_secs: u64,
    nonce: [u8; 32],
    signatures: Vec<ScpSignature>,
    tail: Vec<u8>,
}

impl Raw {
    /// Vector 101's fields, with well-formed signature fields that no check
    /// in this module verifies.
    fn vector_101() -> Result<Self, Box<dyn std::error::Error>> {
        Ok(Self {
            set: vector_101_set()?.encode(),
            params_hash: vector_111_params()?.params_hash(),
            operators: vec![
                (fixture("member genesis head"), b"member".to_vec()),
                (fixture("admin genesis head"), b"admin".to_vec()),
            ],
            creator: *admin().as_bytes(),
            pair_digest: [0; 32],
            has_predecessor: 0,
            predecessor: Vec::new(),
            created_at_secs: 1_700_000_000,
            nonce: fixture("genesis nonce"),
            signatures: vec![unchecked_signature()?; 2],
            tail: Vec::new(),
        })
    }

    fn rest(&self) -> Vec<u8> {
        let mut out = self.params_hash.to_vec();
        for (head, role) in &self.operators {
            out.extend_from_slice(head);
            out.push(u8::try_from(role.len()).unwrap_or(u8::MAX));
            out.extend_from_slice(role);
        }
        out.extend_from_slice(&self.creator);
        out.extend_from_slice(&self.pair_digest);
        out.push(self.has_predecessor);
        out.extend_from_slice(&self.predecessor);
        out.extend_from_slice(&self.created_at_secs.to_be_bytes());
        out.extend_from_slice(&self.nonce);
        out
    }

    fn bytes(&self) -> Vec<u8> {
        let mut out = self.set.clone();
        out.extend_from_slice(&self.rest());
        for signature in &self.signatures {
            out.extend_from_slice(signature.as_bytes());
        }
        out.extend_from_slice(&self.tail);
        out
    }
}

/// Vector 101's fields as the constructor takes them.
pub(super) fn vector_101_fields() -> Result<UnsignedGenesisFields, Box<dyn std::error::Error>> {
    Ok(UnsignedGenesisFields {
        operator_set: vector_101_set()?,
        params: vector_111_params()?,
        operators: vec![
            GenesisOperator {
                key_state_head: fixture("member genesis head"),
                role: "member".to_owned(),
            },
            GenesisOperator {
                key_state_head: fixture("admin genesis head"),
                role: "admin".to_owned(),
            },
        ],
        creator: admin(),
        pair_digest: [0; 32],
        predecessor: None,
        created_at_secs: 1_700_000_000,
        nonce: fixture("genesis nonce"),
    })
}

/// The seed of the key Vector 101's member operator signs with.
pub(super) const VECTOR_101_MEMBER_SEED: u8 = 0x02;
/// The seed of the key Vector 101's admin operator signs with.
pub(super) const VECTOR_101_ADMIN_SEED: u8 = 0x01;

/// Vector 101's record, each operator's composite key signing the preimage
/// of `genesis_hash` under `SCP-ACTIVE-SIGNATURE-V1` in operator order: the
/// member [`VECTOR_101_MEMBER_SEED`]'s key, the admin
/// [`VECTOR_101_ADMIN_SEED`]'s.
pub(super) fn vector_101_record() -> Result<GenesisRecord, Box<dyn std::error::Error>> {
    let unsigned = UnsignedGenesis::new(vector_101_fields()?)?;
    let preimage = unsigned.signed_preimage();
    let signatures = vec![
        sign_active(VECTOR_101_MEMBER_SEED, &preimage)?,
        sign_active(VECTOR_101_ADMIN_SEED, &preimage)?,
    ];
    Ok(unsigned.into_record(signatures, None)?)
}

/// `record` built again from its accessors through `UnsignedGenesis::new`
/// and `into_record`, which write every field anew. A round trip compares
/// with these bytes, not with `encode`, which returns the bytes `decode`
/// kept.
pub(super) fn rebuilt(record: &GenesisRecord) -> Result<GenesisRecord, GenesisRecordError> {
    UnsignedGenesis::new(UnsignedGenesisFields {
        operator_set: *record.operator_set(),
        params: record.params().clone(),
        operators: record.operators().to_vec(),
        creator: record.creator(),
        pair_digest: record.pair_digest(),
        predecessor: record.predecessor().copied(),
        created_at_secs: record.created_at_secs(),
        nonce: record.nonce(),
    })?
    .into_record(record.signatures().to_vec(), record.consent().cloned())
}

/// `ContextParams::for_test` with `edit` applied, as `c`.
fn params_with(
    edit: impl FnOnce(&mut ContextParams),
) -> Result<GenesisParams, Box<dyn std::error::Error>> {
    let mut params = ContextParams::for_test();
    edit(&mut params);
    Ok(GenesisParams::encode(&params)?)
}

/// Decodes `raw` under `params`, with `raw.params_hash` set to theirs.
fn decode_under(raw: &mut Raw, params: GenesisParams) -> Result<GenesisRecord, GenesisRecordError> {
    raw.params_hash = params.params_hash();
    GenesisRecord::decode(&raw.bytes(), params)
}

/// Vector 101's `genesis_rest` (214 bytes), `rest_digest`, `genesis_hash`
/// and `context_id`, none of which a signature enters, and the record's
/// 9,782 bytes: the 104-byte operator set, the rest and two 4,732-byte
/// signature fields.
///
/// Mutants killed: `GENESIS_TAG` in place of `REST_TAG`, a two-byte role
/// length, the signatures in reverse order, `context_id` without
/// `CONTEXT_ID_TAG`, and upper-case hexadecimal.
#[test]
fn vector_101_record_encodes_and_digests() -> TestResult {
    let record = vector_101_record()?;
    assert_eq!(record.genesis_rest().len(), 214);
    assert_eq!(hex::encode(record.genesis_rest()), VECTOR_101_GENESIS_REST);
    assert_eq!(record.rest_digest(), hex32(VECTOR_101_REST_DIGEST)?);
    assert_eq!(record.genesis_hash(), hex32(VECTOR_101_GENESIS_HASH)?);
    assert_eq!(context_id(&record.genesis_hash()), VECTOR_101_CONTEXT_ID);
    assert_eq!(record.encode().len(), 104 + 214 + 2 * 4732);
    assert_eq!(
        genesis_signed_preimage(&record.set_digest(), &record.rest_digest()),
        [
            GENESIS_TAG.as_slice(),
            record.set_digest().as_bytes(),
            &record.rest_digest()
        ]
        .concat()
    );
    Ok(())
}

/// `rest_digest` hashes the 242-byte preimage: the 28-byte separator and
/// the 214 bytes of `genesis_rest`, assembled here.
///
/// Mutant killed: hashing the whole record in place of `genesis_rest`.
#[test]
fn rest_digest_hashes_the_242_byte_preimage() -> TestResult {
    let record = vector_101_record()?;
    let mut preimage = REST_TAG.to_vec();
    preimage.extend_from_slice(&hex::decode(VECTOR_101_GENESIS_REST)?);
    assert_eq!(preimage.len(), 242);
    let expected: [u8; 32] = Sha256::digest(&preimage).into();
    assert_eq!(record.rest_digest(), expected);
    Ok(())
}

/// Vector 101's record bytes, written from the grammar, decode to the
/// record the constructor builds, re-encode to themselves, and each
/// accessor returns Vector 101's input.
///
/// Mutant killed: a decoder that skips the `has_predecessor` byte.
#[test]
fn vector_101_record_decodes_and_re_encodes() -> TestResult {
    let built = vector_101_record()?;
    let mut raw = Raw::vector_101()?;
    raw.signatures = built.signatures().to_vec();
    let bytes = raw.bytes();
    assert_eq!(bytes, built.encode());
    let decoded = GenesisRecord::decode(&bytes, vector_111_params()?)?;
    let again = rebuilt(&decoded)?;
    assert_eq!(again.encode(), bytes.as_slice());
    assert_eq!(again, decoded);
    assert_eq!(decoded, built);
    assert_eq!(decoded.operator_set(), &vector_101_set()?);
    assert_eq!(decoded.params().c(), VECTOR_111_C.as_bytes());
    assert_eq!(decoded.params_hash(), vector_111_params()?.params_hash());
    assert_eq!(
        decoded.operators(),
        vector_101_fields()?.operators.as_slice()
    );
    assert_eq!(decoded.creator(), admin());
    assert_eq!(decoded.pair_digest(), [0; 32]);
    assert_eq!(decoded.predecessor(), None);
    assert_eq!(decoded.created_at_secs(), 1_700_000_000);
    assert_eq!(decoded.signatures(), built.signatures());
    assert_eq!(decoded.consent(), None);
    assert_eq!(
        decoded.genesis_rest(),
        hex::decode(VECTOR_101_GENESIS_REST)?
    );
    assert_eq!(decoded.set_digest(), set_digest(&vector_101_set()?));
    Ok(())
}

/// Criterion 4: `genesis_hash` recomputed from `operator_set` and
/// `rest_digest` alone equals the one the whole record gives.
#[test]
fn record_hash_equals_commitment_recompute() -> TestResult {
    let record = vector_101_record()?;
    assert_eq!(
        genesis_hash_from_commitment(record.operator_set(), &record.rest_digest()),
        record.genesis_hash()
    );
    Ok(())
}

/// Criterion 4: flipping any one of the 214 bytes of `genesis_rest` gives
/// another `rest_digest`.
///
/// Mutant killed: a `rest_digest` over a prefix of `genesis_rest`.
#[test]
fn every_rest_byte_changes_rest_digest() -> TestResult {
    let rest = hex::decode(VECTOR_101_GENESIS_REST)?;
    let original = rest_digest(&rest);
    assert_eq!(original, hex32(VECTOR_101_REST_DIGEST)?);
    for at in 0..rest.len() {
        let mut flipped = rest.clone();
        flipped[at] ^= 0x01;
        assert_ne!(rest_digest(&flipped), original, "byte {at}");
    }
    Ok(())
}

/// `n` = 2^32 − 1 followed by 500 bytes: the record parser refuses the
/// operator set before it reads `genesis_rest`.
#[test]
fn decode_refuses_an_operator_set_before_reading_the_rest() -> TestResult {
    let mut bytes = vec![0, 0, 0, 1, 0xff, 0xff, 0xff, 0xff];
    bytes.extend_from_slice(&[0xee; 500]);
    assert_eq!(
        GenesisRecord::decode(&bytes, vector_111_params()?),
        Err(GenesisRecordError::OperatorSet(
            GenesisError::OperatorCount(u64::from(u32::MAX))
        ))
    );
    Ok(())
}

#[test]
fn decode_refuses_creator_not_listed() -> TestResult {
    let mut raw = Raw::vector_101()?;
    raw.creator = *identifier("outsider").as_bytes();
    assert_eq!(
        GenesisRecord::decode(&raw.bytes(), vector_111_params()?),
        Err(GenesisRecordError::CreatorNotListed)
    );
    Ok(())
}

#[test]
fn decode_refuses_empty_role() -> TestResult {
    let mut raw = Raw::vector_101()?;
    raw.operators[0].1 = Vec::new();
    assert_eq!(
        GenesisRecord::decode(&raw.bytes(), vector_111_params()?),
        Err(GenesisRecordError::RoleLength { index: 0, len: 0 })
    );
    Ok(())
}

/// A 65-byte role is refused, and a 64-byte role of `c` is accepted.
#[test]
fn decode_refuses_65_byte_role() -> TestResult {
    let mut raw = Raw::vector_101()?;
    raw.operators[0].1 = vec![b'a'; 65];
    assert_eq!(
        GenesisRecord::decode(&raw.bytes(), vector_111_params()?),
        Err(GenesisRecordError::RoleLength { index: 0, len: 65 })
    );
    let long = "a".repeat(64);
    let params = params_with(|p| {
        p.roles = vec![RoleDefinition {
            name: long.clone(),
            capabilities: std::collections::HashSet::new(),
        }];
    })?;
    raw.operators[0].1 = long.clone().into_bytes();
    let record = decode_under(&mut raw, params)?;
    assert_eq!(record.operators()[0].role, long);
    Ok(())
}

/// `author` in an encrypted context and `zeta`, a role `c` does not hold,
/// are refused; `zeta` is accepted once `c`'s `roles` holds it.
#[test]
fn decode_refuses_role_not_in_c() -> TestResult {
    for role in ["author", "zeta"] {
        let mut raw = Raw::vector_101()?;
        raw.operators[0].1 = role.as_bytes().to_vec();
        assert_eq!(
            GenesisRecord::decode(&raw.bytes(), vector_111_params()?),
            Err(GenesisRecordError::RoleNotDefined { index: 0 }),
            "{role}"
        );
    }
    let mut raw = Raw::vector_101()?;
    raw.operators[0].1 = b"zeta".to_vec();
    let params = params_with(|p| {
        p.roles = vec![RoleDefinition {
            name: "zeta".to_owned(),
            capabilities: std::collections::HashSet::new(),
        }];
    })?;
    assert_eq!(decode_under(&mut raw, params)?.operators()[0].role, "zeta");
    Ok(())
}

/// `author` names a built-in role of a broadcast context; `subscriber`
/// names none, because a subscriber holds no role (§5.6.1).
#[test]
fn decode_accepts_author_in_a_broadcast_context() -> TestResult {
    let broadcast = || params_with(|p| p.mode = ContextMode::Broadcast);
    let mut raw = Raw::vector_101()?;
    raw.operators[0].1 = b"author".to_vec();
    assert_eq!(
        decode_under(&mut raw, broadcast()?)?.operators()[0].role,
        "author"
    );
    raw.operators[0].1 = b"subscriber".to_vec();
    assert_eq!(
        decode_under(&mut raw, broadcast()?),
        Err(GenesisRecordError::RoleNotDefined { index: 0 })
    );
    Ok(())
}

#[test]
fn decode_refuses_creator_not_admin() -> TestResult {
    let mut raw = Raw::vector_101()?;
    raw.operators[0].1 = b"admin".to_vec();
    raw.operators[1].1 = b"member".to_vec();
    assert_eq!(
        GenesisRecord::decode(&raw.bytes(), vector_111_params()?),
        Err(GenesisRecordError::CreatorNotAdmin)
    );
    Ok(())
}

#[test]
fn decode_refuses_has_predecessor_2() -> TestResult {
    let mut raw = Raw::vector_101()?;
    raw.has_predecessor = 2;
    assert_eq!(
        GenesisRecord::decode(&raw.bytes(), vector_111_params()?),
        Err(GenesisRecordError::HasPredecessor(2))
    );
    Ok(())
}

#[test]
fn decode_refuses_tail_with_zero_pair_digest() -> TestResult {
    let mut raw = Raw::vector_101()?;
    raw.tail = vec![0x77; CONSENT_TAIL_LEN];
    assert_eq!(
        GenesisRecord::decode(&raw.bytes(), vector_111_params()?),
        Err(GenesisRecordError::TailWithoutPair {
            len: CONSENT_TAIL_LEN
        })
    );
    Ok(())
}

#[test]
fn decode_refuses_tail_with_two_operators() -> TestResult {
    let mut raw = Raw::vector_101()?;
    raw.pair_digest = fixture("pair digest");
    raw.tail = vec![0x77; CONSENT_TAIL_LEN];
    assert_eq!(
        GenesisRecord::decode(&raw.bytes(), vector_111_params()?),
        Err(GenesisRecordError::TailWithOperatorCount { count: 2 })
    );
    Ok(())
}

/// One byte, 96 bytes (the P-256 tail's length) and 4,765 bytes after the
/// signatures are refused, on a record with a zero `pair_digest` and on a
/// one-operator pair record, where 4,764 would be accepted.
#[test]
fn decode_refuses_trailing_bytes() -> TestResult {
    assert_eq!(CONSENT_TAIL_LEN, 4764);
    for len in [1, 96, CONSENT_TAIL_LEN + 1] {
        let mut raw = Raw::vector_101()?;
        raw.tail = vec![0x77; len];
        assert_eq!(
            GenesisRecord::decode(&raw.bytes(), vector_111_params()?),
            Err(GenesisRecordError::TrailingBytes { len }),
            "{len} bytes"
        );
        let mut pair = one_operator_pair()?;
        pair.tail = vec![0x77; len];
        assert_eq!(
            GenesisRecord::decode(&pair.bytes(), single_admin_params()?),
            Err(GenesisRecordError::TrailingBytes { len }),
            "{len} bytes, pair record"
        );
    }
    Ok(())
}

/// The params of a one-operator context whose admin is Vector 101's admin.
fn single_admin_params() -> Result<GenesisParams, Box<dyn std::error::Error>> {
    params_with(|_| {})
}

/// A one-operator standing-pair record: the admin alone, a non-zero
/// `pair_digest`, and no tail.
fn one_operator_pair() -> Result<Raw, Box<dyn std::error::Error>> {
    let mut raw = Raw::vector_101()?;
    raw.set = OperatorSet::new(1, &[admin()], admin())?.encode();
    raw.operators = vec![(fixture("admin genesis head"), b"admin".to_vec())];
    raw.signatures = vec![unchecked_signature()?];
    raw.pair_digest = fixture("pair digest");
    raw.params_hash = single_admin_params()?.params_hash();
    Ok(raw)
}

/// A one-operator pair record accepts exactly a 4,764-byte tail,
/// `key_state_head ‖ consent (4,732)`, which reads back as its consent and
/// re-encodes to itself; a consent field whose `len` exceeds 4,730 is
/// refused as a field.
#[test]
fn decode_accepts_a_consent_tail_on_a_one_operator_pair() -> TestResult {
    let mut raw = one_operator_pair()?;
    let consent = unchecked_signature()?;
    let mut tail = fixture("consent head").to_vec();
    tail.extend_from_slice(consent.as_bytes());
    raw.tail = tail.clone();
    let bytes = raw.bytes();
    let record = GenesisRecord::decode(&bytes, single_admin_params()?)?;
    assert_eq!(
        record.consent(),
        Some(&ConsentTail {
            key_state_head: fixture("consent head"),
            consent,
        })
    );
    let mut bad = one_operator_pair()?;
    tail[32..34].copy_from_slice(&u16::MAX.to_be_bytes());
    bad.tail = tail;
    assert!(matches!(
        GenesisRecord::decode(&bad.bytes(), single_admin_params()?),
        Err(GenesisRecordError::ConsentField(_))
    ));
    let again = rebuilt(&record)?;
    assert_eq!(again.encode(), bytes.as_slice());
    assert_eq!(again, record);
    Ok(())
}

#[test]
fn decode_refuses_role_not_utf8() -> TestResult {
    let mut raw = Raw::vector_101()?;
    raw.operators[0].1 = vec![0xff, 0xfe];
    assert_eq!(
        GenesisRecord::decode(&raw.bytes(), vector_111_params()?),
        Err(GenesisRecordError::RoleNotUtf8 { index: 0 })
    );
    Ok(())
}

#[test]
fn decode_refuses_params_hash_mismatch() -> TestResult {
    let mut raw = Raw::vector_101()?;
    raw.params_hash[0] ^= 0x01;
    assert_eq!(
        GenesisRecord::decode(&raw.bytes(), vector_111_params()?),
        Err(GenesisRecordError::ParamsHashMismatch)
    );
    Ok(())
}

/// Vector 101's record cut inside each field reports that field; the same
/// record with a predecessor, cut inside it, reports the predecessor.
#[test]
fn decode_reports_each_truncation() -> TestResult {
    use GenesisField as F;
    let bytes = Raw::vector_101()?.bytes();
    // The 104-byte operator set, the 214-byte rest, then two signature
    // fields: the first from 318, the second from 318 + 4,732.
    let second_signature = 104 + 214 + SCP_SIGNATURE_BYTES;
    assert_eq!(bytes.len(), second_signature + SCP_SIGNATURE_BYTES);
    let cuts = [
        (104, F::ParamsHash),
        (135, F::ParamsHash),
        (150, F::KeyStateHead { index: 0 }),
        (168, F::RoleLength { index: 0 }),
        (171, F::Role { index: 0 }),
        (180, F::KeyStateHead { index: 1 }),
        (207, F::RoleLength { index: 1 }),
        (210, F::Role { index: 1 }),
        (220, F::Creator),
        (250, F::PairDigest),
        (277, F::HasPredecessor),
        (280, F::CreatedAt),
        (290, F::Nonce),
        (320, F::Signature { index: 0 }),
        (second_signature - 1, F::Signature { index: 0 }),
        (second_signature + 1, F::Signature { index: 1 }),
        (bytes.len() - 1, F::Signature { index: 1 }),
    ];
    for (cut, field) in cuts {
        assert_eq!(
            GenesisRecord::decode(&bytes[..cut], vector_111_params()?),
            Err(GenesisRecordError::Truncated(field)),
            "cut at {cut}"
        );
    }
    assert_eq!(
        GenesisRecord::decode(&bytes[..103], vector_111_params()?),
        Err(GenesisRecordError::OperatorSet(GenesisError::Truncated {
            needed: 104,
            len: 103
        }))
    );
    let mut raw = Raw::vector_101()?;
    raw.has_predecessor = 1;
    raw.predecessor = vec![0x44; 136];
    assert_eq!(
        GenesisRecord::decode(&raw.bytes()[..300], vector_111_params()?),
        Err(GenesisRecordError::Truncated(F::Predecessor))
    );
    Ok(())
}

/// A record with a predecessor decodes it field by field, re-encodes to
/// itself, and equals the record the constructor builds from those fields.
#[test]
fn decode_accepts_a_predecessor() -> TestResult {
    let predecessor = Predecessor {
        old_genesis_hash: fixture("old genesis"),
        last_position: 0x0102_0304_0506_0708,
        last_entry_digest: fixture("old last entry"),
        evidence_hash: fixture("old evidence"),
        carried_root: fixture("old carried root"),
    };
    let mut raw = Raw::vector_101()?;
    raw.has_predecessor = 1;
    raw.predecessor = [
        predecessor.old_genesis_hash.as_slice(),
        &predecessor.last_position.to_be_bytes(),
        &predecessor.last_entry_digest,
        &predecessor.evidence_hash,
        &predecessor.carried_root,
    ]
    .concat();
    assert_eq!(raw.predecessor.len(), PREDECESSOR_LEN);
    let bytes = raw.bytes();
    let decoded = GenesisRecord::decode(&bytes, vector_111_params()?)?;
    assert_eq!(decoded.predecessor(), Some(&predecessor));
    let again = rebuilt(&decoded)?;
    assert_eq!(again.encode(), bytes.as_slice());
    assert_eq!(again, decoded);
    assert_eq!(decoded.genesis_rest().len(), 214 + PREDECESSOR_LEN);
    let mut fields = vector_101_fields()?;
    fields.predecessor = Some(predecessor);
    let built = UnsignedGenesis::new(fields)?.into_record(raw.signatures, None)?;
    assert_eq!(built, decoded);
    Ok(())
}

/// Check 3 under `SingleAdmin`: an `admin_did` other than `creator` is
/// refused.
#[test]
fn decode_refuses_single_admin_not_creator() -> TestResult {
    let mut raw = Raw::vector_101()?;
    let params = params_with(|p| {
        p.governance = GovernanceModelConfig::SingleAdmin {
            admin_did: DID::from(member().to_string()),
        };
    })?;
    assert_eq!(
        decode_under(&mut raw, params),
        Err(GenesisRecordError::AdminNotCreator)
    );
    Ok(())
}

/// `ContextParams::for_test` under a `Threshold` policy over `signers` and
/// `threshold`, with a ceiling that holds `governance:vote`, as a value no
/// `c` need hold.
fn threshold_context(signers: &[Identifier], threshold: u32) -> ContextParams {
    let mut signers: Vec<DID> = signers.iter().map(|s| DID::from(s.to_string())).collect();
    signers.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    ContextParams {
        ceiling: vec![Capability::GovernanceVote],
        governance: GovernanceModelConfig::Threshold {
            signers,
            threshold,
            voting_window_secs: 86_400,
        },
        ..ContextParams::for_test()
    }
}

/// [`threshold_context`] as `c`.
fn threshold_params(
    signers: &[Identifier],
    threshold: u32,
) -> Result<GenesisParams, Box<dyn std::error::Error>> {
    Ok(GenesisParams::encode(&threshold_context(
        signers, threshold,
    ))?)
}

/// Check 3 under `Threshold`: a signer whose role (`member`) does not
/// grant `GovernanceVote` is refused, and so is a signer that is no
/// operator; the admin, whose role holds the ceiling's `governance:vote`,
/// is accepted.
#[test]
fn decode_refuses_threshold_signer_without_vote() -> TestResult {
    let mut raw = Raw::vector_101()?;
    let params = threshold_params(&[admin(), member()], 1)?;
    let member_text = member().to_string();
    let index = params
        .params()
        .governance
        .signers()
        .iter()
        .position(|s| s.0 == member_text)
        .ok_or("the member is a signer")?;
    assert_eq!(
        decode_under(&mut raw, params),
        Err(GenesisRecordError::SignerNotVotingOperator { index })
    );
    let outsider = threshold_params(&[identifier("outsider")], 1)?;
    assert_eq!(
        decode_under(&mut raw, outsider),
        Err(GenesisRecordError::SignerNotVotingOperator { index: 0 })
    );
    let no_vote = params_with(|p| {
        p.governance = GovernanceModelConfig::Threshold {
            signers: vec![DID::from(admin().to_string())],
            threshold: 1,
            voting_window_secs: 86_400,
        };
    })?;
    assert_eq!(
        decode_under(&mut raw, no_vote),
        Err(GenesisRecordError::SignerNotVotingOperator { index: 0 })
    );
    decode_under(&mut raw, threshold_params(&[admin()], 1)?)?;
    Ok(())
}

/// A custom role of `c` that holds `governance:vote` makes its operator a
/// voting signer.
#[test]
fn decode_accepts_a_threshold_signer_with_a_voting_custom_role() -> TestResult {
    let mut raw = Raw::vector_101()?;
    raw.operators[0].1 = b"voter".to_vec();
    let mut signers: Vec<DID> = [admin(), member()]
        .iter()
        .map(|s| DID::from(s.to_string()))
        .collect();
    signers.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    let params = params_with(|p| {
        p.ceiling = vec![Capability::GovernanceVote];
        p.roles = vec![RoleDefinition {
            name: "voter".to_owned(),
            capabilities: std::collections::HashSet::from([Capability::GovernanceVote]),
        }];
        p.governance = GovernanceModelConfig::Threshold {
            signers,
            threshold: 2,
            voting_window_secs: 86_400,
        };
    })?;
    decode_under(&mut raw, params)?;
    Ok(())
}

/// Check 3 under `Threshold` (§5.13.3 "Governance policy"): no signer, a
/// `threshold` of 0 and a `threshold` one above the signer count are
/// refused. The parser of `c` refuses each such policy, so no record
/// reaches check 3 with one; the governance check, called here on the
/// `ContextParams` alone, refuses each too, and accepts the bound's edge.
#[test]
fn governance_check_refuses_threshold_out_of_range() -> TestResult {
    let listed = vector_101_set()?;
    let operators = vector_101_fields()?.operators;
    let check = |context: &ContextParams| {
        super::record::check_governance(listed.operators(), &operators, admin(), context)
    };
    for (signers, threshold) in [(&[][..], 1), (&[admin()][..], 0), (&[admin()][..], 2)] {
        let context = threshold_context(signers, threshold);
        let expected = GenesisRecordError::ThresholdOutOfRange {
            threshold,
            signers: signers.len(),
        };
        assert_eq!(
            check(&context),
            Err(expected),
            "{} signers, threshold {threshold}",
            signers.len()
        );
        assert!(
            matches!(
                GenesisParams::encode(&context),
                Err(crate::context::params::ContextParamsWireError::ThresholdOutOfRange { .. })
            ),
            "c refuses {} signers, threshold {threshold}",
            signers.len()
        );
    }
    check(&threshold_context(&[admin()], 1))?;
    Ok(())
}

/// A record with two faults, an undefined role and a 4,764-byte tail on a
/// record whose `pair_digest` is zero, gets `RoleNotDefined` from the parser
/// and from the constructor path: both run the field checks first.
#[test]
fn two_faults_give_one_variant_from_both_paths() -> TestResult {
    let tail = ConsentTail {
        key_state_head: fixture("consent head"),
        consent: unchecked_signature()?,
    };
    let mut raw = Raw::vector_101()?;
    raw.operators[0].1 = b"ghost".to_vec();
    raw.tail = [
        tail.key_state_head.as_slice(),
        tail.consent.as_bytes().as_slice(),
    ]
    .concat();
    let mut fields = vector_101_fields()?;
    fields.operators[0].role = "ghost".to_owned();
    let expected = GenesisRecordError::RoleNotDefined { index: 0 };
    assert_eq!(
        GenesisRecord::decode(&raw.bytes(), vector_111_params()?),
        Err(expected)
    );
    assert_eq!(
        UnsignedGenesis::new(fields).and_then(|u| u.into_record(raw.signatures, Some(tail))),
        Err(expected)
    );
    Ok(())
}

/// Criterion 6: two genesis records whose `c` differ only in
/// `context_metadata_key` give two MLS group IDs, each computed over the
/// record's own `genesis_hash` and key.
#[test]
fn records_differing_only_in_metadata_key_give_different_group_ids() -> TestResult {
    let group_id = |key: [u8; 32]| -> Result<[u8; 32], Box<dyn std::error::Error>> {
        let mut raw = Raw::vector_101()?;
        let params = params_with(|p| p.context_metadata_key = ContextMetadataKey::from_bytes(key))?;
        let record = decode_under(&mut raw, params)?;
        Ok(mls_group_id(
            &record.genesis_hash(),
            &record.params().params().context_metadata_key,
        ))
    };
    assert_ne!(group_id([0x11; 32])?, group_id([0x12; 32])?);
    assert_eq!(group_id([0x11; 32])?, group_id([0x11; 32])?);
    Ok(())
}

/// One refusal: a change to Vector 101's bytes, the same change to its
/// constructor fields, the consent tail the constructor takes, the params
/// both read, and the variant both return.
struct Alike {
    name: &'static str,
    raw: Raw,
    fields: UnsignedGenesisFields,
    consent: Option<ConsentTail>,
    expected: GenesisRecordError,
}

/// Vector 101's bytes and constructor fields, unchanged.
fn alike_base() -> Result<(Raw, UnsignedGenesisFields), Box<dyn std::error::Error>> {
    Ok((Raw::vector_101()?, vector_101_fields()?))
}

/// The refusals of a record field or the tail.
fn field_cases() -> Result<Vec<Alike>, Box<dyn std::error::Error>> {
    let base = alike_base;
    let tail = ConsentTail {
        key_state_head: fixture("consent head"),
        consent: unchecked_signature()?,
    };
    let tail_bytes = [
        tail.key_state_head.as_slice(),
        tail.consent.as_bytes().as_slice(),
    ]
    .concat();
    let mut cases = Vec::new();

    let (mut raw, mut fields) = base()?;
    raw.creator = *identifier("outsider").as_bytes();
    fields.creator = identifier("outsider");
    cases.push(Alike {
        name: "creator not listed",
        raw,
        fields,
        consent: None,
        expected: GenesisRecordError::CreatorNotListed,
    });

    for (len, name) in [(0, "empty role"), (65, "65-byte role")] {
        let (mut raw, mut fields) = base()?;
        raw.operators[0].1 = vec![b'a'; len];
        fields.operators[0].role = "a".repeat(len);
        cases.push(Alike {
            name,
            raw,
            fields,
            consent: None,
            expected: GenesisRecordError::RoleLength { index: 0, len },
        });
    }

    let (mut raw, mut fields) = base()?;
    raw.operators[1].1 = b"zeta".to_vec();
    fields.operators[1].role = "zeta".to_owned();
    cases.push(Alike {
        name: "role not in c",
        raw,
        fields,
        consent: None,
        expected: GenesisRecordError::RoleNotDefined { index: 1 },
    });

    let (mut raw, mut fields) = base()?;
    raw.operators[0].1 = b"admin".to_vec();
    raw.operators[1].1 = b"member".to_vec();
    fields.operators[0].role = "admin".to_owned();
    fields.operators[1].role = "member".to_owned();
    cases.push(Alike {
        name: "creator not admin",
        raw,
        fields,
        consent: None,
        expected: GenesisRecordError::CreatorNotAdmin,
    });

    let (mut raw, fields) = base()?;
    raw.tail = tail_bytes.clone();
    cases.push(Alike {
        name: "tail with zero pair digest",
        raw,
        fields,
        consent: Some(tail.clone()),
        expected: GenesisRecordError::TailWithoutPair {
            len: CONSENT_TAIL_LEN,
        },
    });

    let (mut raw, mut fields) = base()?;
    raw.pair_digest = fixture("pair digest");
    raw.tail = tail_bytes;
    fields.pair_digest = fixture("pair digest");
    cases.push(Alike {
        name: "tail with two operators",
        raw,
        fields,
        consent: Some(tail),
        expected: GenesisRecordError::TailWithOperatorCount { count: 2 },
    });
    Ok(cases)
}

/// The refusals of check 3's governance clauses.
fn governance_cases() -> Result<Vec<Alike>, Box<dyn std::error::Error>> {
    let mut cases = Vec::new();
    let governance = [
        (
            "single admin not creator",
            params_with(|p| {
                p.governance = GovernanceModelConfig::SingleAdmin {
                    admin_did: DID::from(member().to_string()),
                };
            })?,
            GenesisRecordError::AdminNotCreator,
        ),
        (
            "threshold signer outside the operators",
            threshold_params(&[identifier("outsider")], 1)?,
            GenesisRecordError::SignerNotVotingOperator { index: 0 },
        ),
    ];
    for (name, params, expected) in governance {
        let (mut raw, mut fields) = alike_base()?;
        raw.params_hash = params.params_hash();
        fields.params = params;
        cases.push(Alike {
            name,
            raw,
            fields,
            consent: None,
            expected,
        });
    }
    Ok(cases)
}

/// Each refusal the constructor path can reach gives the same variant
/// through [`UnsignedGenesis::new`] and [`UnsignedGenesis::into_record`]
/// as through [`GenesisRecord::decode`].
#[test]
fn new_and_decode_refuse_alike() -> TestResult {
    let cases = field_cases()?.into_iter().chain(governance_cases()?);
    for case in cases {
        let params = case.fields.params.clone();
        let decoded = GenesisRecord::decode(&case.raw.bytes(), params);
        assert_eq!(decoded, Err(case.expected), "decode, {}", case.name);
        let built = UnsignedGenesis::new(case.fields)
            .and_then(|unsigned| unsigned.into_record(case.raw.signatures, case.consent));
        assert_eq!(built, Err(case.expected), "new, {}", case.name);
    }
    Ok(())
}

/// The constructor refuses entries or signatures that do not number the
/// operators.
#[test]
fn new_refuses_counts_other_than_n() -> TestResult {
    let mut fields = vector_101_fields()?;
    fields.operators.pop();
    assert_eq!(
        UnsignedGenesis::new(fields),
        Err(GenesisRecordError::OperatorEntries {
            expected: 2,
            got: 1
        })
    );
    let unsigned = UnsignedGenesis::new(vector_101_fields()?)?;
    assert_eq!(
        unsigned.into_record(vec![unchecked_signature()?], None),
        Err(GenesisRecordError::SignatureCount {
            expected: 2,
            got: 1
        })
    );
    Ok(())
}
