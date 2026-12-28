//! Shared test fixtures for FFI bridge tests.
//!
//! Gated behind the `testing` feature so these helpers are available to all
//! bridge crates (`scp-ffi`, `scp-ffi-napi`, `scp-ffi-uniffi`) via
//! `[dev-dependencies] scp-ffi-common = { ..., features = ["testing"] }`.

use scp_core::context::governance::{
    GovernanceProposal, ProposalInput, ProposalStatus, SignedVote, VoteType,
};
use scp_did::DID;

/// Build a [`GovernanceProposal`] of `input` in `Approved` status with a single approval
/// vote.  Used across bridge test suites to drive governance execution without
/// a full voting round-trip.
#[must_use]
pub fn approved_proposal(
    pid: [u8; 32],
    context_id: &str,
    input: ProposalInput,
    approver_did: &str,
) -> GovernanceProposal {
    GovernanceProposal::new(scp_core::context::governance::GovernanceProposalConfig {
        proposal_id: pid,
        context_id: context_id.into(),
        proposer_did: DID(approver_did.to_owned()),
        input,
        status: ProposalStatus::Approved,
        created_at: 1000,
        voting_deadline: 2000,
        approvals: vec![SignedVote {
            voter_did: DID(approver_did.to_owned()),
            vote: VoteType::Approve,
            timestamp: 1000,
            signature: vec![0u8; 64],
            rule: scp_protocol::context::governance::VoteRule::Ed25519,
        }],
        rejections: Vec::new(),
        created_at_epoch: None,
    })
}

/// The `bridgeTarget` the fixture's accepted bridge entry carries.
pub const FIXTURE_BRIDGE_TARGET: [u8; 32] = [0x42; 32];

/// The `serviceEndpoint`s of the entries [`document_with_rejected_services`]
/// keeps, in record order.
pub const FIXTURE_ACCEPTED_ENDPOINTS: [&str; 2] = [
    "wss://bridge.example.com/scp/v1",
    "wss://relay.example.com/scp/v1",
];

/// A DID document deserialized from a record mixing entries §18.2.1 accepts
/// and rejects.
///
/// The record holds a tier 3 bridge `SCPRelay` entry carrying
/// [`FIXTURE_BRIDGE_TARGET`], an `SCPRelay` entry whose URL carries a query,
/// a non-relay entry that carries `bridgeTarget`, and a plain `SCPRelay`
/// entry (`18-addressability-and-deployment.md` §18.2.1). Deserializing
/// drops the two rejected entries, so bridge projections must show only the
/// two accepted ones.
///
/// # Panics
///
/// Panics if the record does not serialize or deserialize.
#[must_use]
#[allow(clippy::expect_used)] // test fixture over a fixed record
pub fn document_with_rejected_services() -> scp_did::DidDocument {
    let did = "did:dht:zFixtureRejectedServices";
    let entry = |n: &str, ty: &str, endpoint: &str, bridge_target| scp_did::Service {
        id: format!("{did}#{n}"),
        service_type: ty.to_owned(),
        service_endpoint: endpoint.to_owned(),
        bridge_target,
    };
    let record = scp_did::DidDocument {
        context: vec!["https://www.w3.org/ns/did/v1".to_owned()],
        id: did.to_owned(),
        verification_method: Vec::new(),
        authentication: Vec::new(),
        assertion_method: Vec::new(),
        also_known_as: Vec::new(),
        service: vec![
            entry(
                "scp-relay-1",
                "SCPRelay",
                FIXTURE_ACCEPTED_ENDPOINTS[0],
                Some(FIXTURE_BRIDGE_TARGET),
            ),
            entry(
                "scp-relay-2",
                "SCPRelay",
                "wss://query.example.com/scp/v1?bridge_target=00",
                None,
            ),
            entry(
                "pre-rotation",
                "PreRotationCommitment",
                "sha256:00",
                Some(FIXTURE_BRIDGE_TARGET),
            ),
            entry(
                "scp-relay-3",
                "SCPRelay",
                FIXTURE_ACCEPTED_ENDPOINTS[1],
                None,
            ),
        ],
    };
    assert_eq!(record.service.len(), 4);
    let json = record.to_json().expect("the record serializes");
    scp_did::DidDocument::from_json(&json).expect("the record deserializes")
}

/// One row of the custody error table each bridge's error test runs: a
/// custody failure kind, the error class and code every bridge reports for
/// it, and the bare `PlatformError`s whose kind it is.
///
/// The codes are the ones `.docs/standards/sdk-common.md` registers (ADR-006
/// 2026-09-29, 2026-10-11 and 2026-10-12 amendments), written as constants
/// here rather than read from `custody_failure_code`, so a wrong production
/// mapping fails the table.
#[derive(Debug)]
pub struct CustodyCodeRow {
    /// The custody failure kind.
    pub kind: scp_crypto::CustodyFailureKind,
    /// The error class the bridge reports.
    pub class: crate::error_codes::CustodyFailureClass,
    /// The code the bridge reports.
    pub code: &'static str,
    /// The bare `PlatformError`s whose kind is `kind`. Empty for
    /// [`TimedOut`](scp_crypto::CustodyFailureKind::TimedOut): a custody sign
    /// past the ADR-049 Decision 7a budget is never a `PlatformError` (ADR-006
    /// 2026-10-11 amendment), so it reaches a bridge only as a `CustodyFailure`.
    pub platform_errors: Vec<scp_platform::PlatformError>,
}

/// The custody error table: one row per [`CustodyFailureKind`](scp_crypto::CustodyFailureKind).
///
/// Key-not-found is `SCP-CRYPTO-4006`, a rejected host pseudonym
/// `SCP-IDENT-1055`, a custody sign past its budget `SCP-CRYPTO-4062`, a
/// closed or still-locked store `SCP-STORAGE-8006` or `SCP-STORAGE-8005`, a
/// device attestation failure `SCP-ATTEST-9001`, an unsupported operation
/// `SCP-CRYPTO-4061`, each push failure its own code from `SCP-TRANS-5080` to
/// `SCP-TRANS-5084`, and every other custody failure `SCP-CRYPTO-4060`.
#[must_use]
pub fn custody_code_rows() -> Vec<CustodyCodeRow> {
    use scp_crypto::CustodyFailureKind as K;
    // Expands one list of kinds into the array the table iterates and into a
    // match over the same list with no wildcard arm, so a `CustodyFailureKind`
    // variant missing from the list fails to compile (E0004) and a listed
    // duplicate is an unreachable pattern: the table covers every kind once.
    macro_rules! every_kind {
        ($($kind:ident),+ $(,)?) => {{
            const _: fn(K) = |kind| match kind {
                $(K::$kind)|+ => {}
            };
            [$(K::$kind),+]
        }};
    }
    every_kind![
        KeyNotFound,
        PseudonymRejected,
        TimedOut,
        Failed,
        StorageClosed,
        StorageLockHeld,
        AttestationFailed,
        Unsupported,
        PushWakePayloadInvalid,
        PushRegistrationRejected,
        PushVerifierUnavailable,
        PushPlatformUnavailable,
        PushProviderFailed,
        InvalidEnc,
    ]
    .into_iter()
    .map(|kind| {
        let (class, code, platform_errors) = custody_code_row(kind);
        CustodyCodeRow {
            kind,
            class,
            code,
            platform_errors,
        }
    })
    .collect()
}

/// The class, code and bare `PlatformError`s of one custody failure kind. A
/// kind added to `CustodyFailureKind` fails to compile here until it has an
/// arm, and in [`custody_code_rows`] until its list names it.
fn custody_code_row(
    kind: scp_crypto::CustodyFailureKind,
) -> (
    crate::error_codes::CustodyFailureClass,
    &'static str,
    Vec<scp_platform::PlatformError>,
) {
    use crate::error_codes::{self as codes, CustodyFailureClass as Class};
    use scp_crypto::CustodyFailureKind as K;
    use scp_platform::{PlatformError as P, PushFailureKind as Push};
    fn push(kind: Push) -> P {
        P::PushError {
            kind,
            detail: "push detail".to_owned(),
        }
    }
    match kind {
        K::KeyNotFound => (Class::Crypto, codes::CRYPTO_4006, vec![P::KeyNotFound]),
        K::PseudonymRejected => (
            Class::Identity,
            codes::IDENT_1055,
            vec![P::PseudonymRejected("pseudonym detail".to_owned())],
        ),
        K::TimedOut => (Class::Crypto, codes::CRYPTO_4062, Vec::new()),
        K::Failed => (
            Class::Crypto,
            codes::CRYPTO_4060,
            vec![
                P::WrongKeyType {
                    expected: scp_platform::traits::KeyType::CompositeSigning,
                    actual: scp_platform::traits::KeyType::HpkeMlKem1024P384,
                },
                P::NotIdentityKey,
                P::StorageError("storage detail".to_owned()),
                P::CustodyError("custody detail".to_owned()),
            ],
        ),
        K::StorageClosed => (
            Class::Validation,
            codes::STORAGE_8006,
            vec![P::StorageClosed],
        ),
        K::StorageLockHeld => (
            Class::Validation,
            codes::STORAGE_8005,
            vec![P::StorageLockHeld {
                dir: "/tmp/scp".to_owned(),
                lock_path: "/tmp/scp/scp.db.lock".to_owned(),
            }],
        ),
        K::AttestationFailed => (
            Class::Identity,
            codes::ATTEST_9001,
            vec![P::AttestationError("attestation detail".to_owned())],
        ),
        K::Unsupported => (
            Class::Crypto,
            codes::CRYPTO_4061,
            vec![P::Unsupported("unsupported detail")],
        ),
        K::PushWakePayloadInvalid => (
            Class::Transport,
            codes::TRANS_5080,
            vec![push(Push::WakePayloadInvalid)],
        ),
        K::PushRegistrationRejected => (
            Class::Transport,
            codes::TRANS_5081,
            vec![push(Push::RegistrationRejected)],
        ),
        K::PushVerifierUnavailable => (
            Class::Transport,
            codes::TRANS_5082,
            vec![push(Push::VerifierUnavailable)],
        ),
        K::PushPlatformUnavailable => (
            Class::Transport,
            codes::TRANS_5083,
            vec![push(Push::PlatformUnavailable)],
        ),
        K::PushProviderFailed => (
            Class::Transport,
            codes::TRANS_5084,
            vec![push(Push::ProviderFailed)],
        ),
        K::InvalidEnc => (
            Class::Crypto,
            codes::CRYPTO_4076,
            vec![P::InvalidEnc(
                scp_crypto::mlkem1024p384::KemError::EncLength(1664),
            )],
        ),
    }
}

/// A [`CustodyFailure`](scp_crypto::CustodyFailure) of `kind`.
#[must_use]
pub fn custody_failure(kind: scp_crypto::CustodyFailureKind) -> scp_crypto::CustodyFailure {
    scp_crypto::CustodyFailure {
        kind,
        detail: "custody detail".to_owned(),
    }
}

/// One case of the catalog and schema hash fixture of spec 25 §25.24.5, as
/// the fixture writes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutletHashFixtureCase {
    /// The case's name.
    pub name: String,
    /// The term the case pins, with the JSON text a bridge receives.
    pub term: OutletHashFixtureTerm,
    /// The hex SHA-256 of the term's `MessagePack` form.
    pub hash: String,
}

/// The term an [`OutletHashFixtureCase`] pins.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OutletHashFixtureTerm {
    /// A message catalog as `(key, template)` pairs, in the fixture's order.
    Catalog(Vec<(String, String)>),
    /// A schema as the three JSON texts a bridge receives.
    Schema {
        /// The input schema's text.
        input_schema: String,
        /// The output schema's text.
        output_schema: String,
        /// The aggregate schema's text, absent for none.
        aggregate_schema: Option<String>,
    },
}

/// The input schema a catalog case registers with: an object naming the two
/// fields the §9.2.1 specificity floor requires.
pub const OUTLET_HASH_FIXTURE_INPUT_SCHEMA: &str =
    r#"{"type":"object","properties":{"a":{"type":"string"},"b":{"type":"string"}}}"#;

/// The output schema a catalog case registers with.
pub const OUTLET_HASH_FIXTURE_OUTPUT_SCHEMA: &str = r#"{"type":"object"}"#;

/// The repository root, three levels above this crate.
fn workspace_root() -> Result<std::path::PathBuf, String> {
    Ok(std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(3)
        .ok_or("scp-ffi-common sits at crates/scp-ffi/common")?
        .to_path_buf())
}

/// The 13 cases of `tests/conformance/vectors/outlet_catalog_hash.json`:
/// three catalogs, the non-trivial schema and nine number cases.
///
/// # Errors
///
/// Names what is wrong when the fixture is missing, holds another number of
/// cases, or a case does not have the shape spec 25 §25.24.5 states.
pub fn outlet_hash_fixture_cases() -> Result<Vec<OutletHashFixtureCase>, String> {
    let text = std::fs::read_to_string(
        workspace_root()?.join("tests/conformance/vectors/outlet_catalog_hash.json"),
    )
    .map_err(|e| format!("read the catalog and schema hash fixture: {e}"))?;
    let fixture: serde_json::Value =
        serde_json::from_str(&text).map_err(|e| format!("fixture JSON: {e}"))?;
    let text_of = |value: &serde_json::Value, field: &str| -> Result<String, String> {
        value[field]
            .as_str()
            .map(str::to_owned)
            .ok_or_else(|| format!("{field} is not a string in {value}"))
    };
    let cases = fixture["cases"]
        .as_array()
        .ok_or("the fixture has no cases array")?
        .iter()
        .map(|case| {
            let term = match case["term"].as_str() {
                Some("catalog") => {
                    let entries: Vec<serde_json::Value> =
                        serde_json::from_str(&text_of(case, "catalog")?)
                            .map_err(|e| format!("catalog JSON: {e}"))?;
                    OutletHashFixtureTerm::Catalog(
                        entries
                            .iter()
                            .map(|entry| Ok((text_of(entry, "key")?, text_of(entry, "template")?)))
                            .collect::<Result<_, String>>()?,
                    )
                }
                Some("schema") => OutletHashFixtureTerm::Schema {
                    input_schema: text_of(case, "input_schema")?,
                    output_schema: text_of(case, "output_schema")?,
                    aggregate_schema: case["aggregate_schema"].as_str().map(str::to_owned),
                },
                other => return Err(format!("unknown fixture term {other:?}")),
            };
            Ok(OutletHashFixtureCase {
                name: text_of(case, "name")?,
                term,
                hash: text_of(case, "hash")?,
            })
        })
        .collect::<Result<Vec<_>, String>>()?;
    if cases.len() == 13 {
        Ok(cases)
    } else {
        Err(format!(
            "{} cases; the fixture holds three catalogs, the non-trivial schema and nine number cases",
            cases.len()
        ))
    }
}

/// The hex SHA-256 of the term `case` pins, read from the terms a bridge
/// stored.
#[must_use]
pub fn outlet_hash_fixture_stored_hash(
    case: &OutletHashFixtureCase,
    stored: &scp_core::context::outlets::OutletRegistrationTerms,
) -> String {
    use scp_core::context::outlets::{catalog_hash, schema_hash};
    hex::encode(match case.term {
        OutletHashFixtureTerm::Catalog(_) => catalog_hash(&stored.message_catalog),
        OutletHashFixtureTerm::Schema { .. } => schema_hash(&stored.schema),
    })
}

/// Signs a spending UCAN `did` delegates to itself under its `#active` key.
///
/// The token covers any context in `currency` (spec §19.5); a paid action
/// presents it beside its action capability. No bridge operation mints one,
/// so a bridge test that makes a paid call builds it here from
/// [`mint_spending_ucan_payload`](scp_protocol::crypto::ucan::spending::mint_spending_ucan_payload)
/// and `custody`, as a participant's own code would.
///
/// # Errors
///
/// The text of a malformed `currency`, of a payload or header that does not
/// serialize, and of a custody that refuses to sign.
pub async fn signed_spending_ucan_jwt<C: scp_platform::traits::KeyCustody>(
    custody: &C,
    active_key: &scp_platform::traits::KeyHandle,
    did: &str,
    currency: &str,
) -> Result<String, String> {
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use scp_protocol::crypto::ucan::UcanHeader;
    use scp_protocol::crypto::ucan::spending::{
        MintSpendingParams, SpendingCapability, SpendingScope, mint_spending_ucan_payload,
    };
    use scp_protocol::economy::types::{Amount, CurrencyCode};

    let capability = SpendingCapability {
        max_per_action: Amount(u64::MAX),
        max_total: Amount(u64::MAX),
        currency: CurrencyCode::from_code(currency).map_err(|e| e.to_string())?,
        time_window: std::time::Duration::from_secs(3600),
        allowed_adapters: Vec::new(),
    };
    let payload = mint_spending_ucan_payload(
        &MintSpendingParams {
            did,
            key_scope: scp_did::SigningKeyId::Active,
            scope: &SpendingScope::Global,
            capability: &capability,
            lifetime_secs: 3600,
            not_before: None,
        },
        &scp_clock::SystemClock,
    )
    .map_err(|e| e.to_string())?;
    let header = UcanHeader::with_kid(scp_did::SigningKeyId::Active.as_fragment().to_owned());
    let header_json = serde_json::to_vec(&header).map_err(|e| e.to_string())?;
    let payload_json = serde_json::to_vec(&payload).map_err(|e| e.to_string())?;
    let signing_input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(header_json),
        URL_SAFE_NO_PAD.encode(payload_json)
    );
    let signature = custody
        .sign(active_key, signing_input.as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    Ok(format!(
        "{signing_input}.{}",
        URL_SAFE_NO_PAD.encode(signature.as_bytes())
    ))
}
