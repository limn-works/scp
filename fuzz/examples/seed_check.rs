//! The corpus check `.github/workflows/ci.yml` job `fuzz-build` runs:
//! `cargo run --locked --example seed_check` from `fuzz/`.
//!
//! A seed that no decoder of its target accepts starts every fuzz run at the
//! decoder's first refusal, and a `-max_len` below a seed truncates it, so a
//! format change that strands a corpus leaves the target fuzzing only the
//! refusal paths. This check fails when any of these holds:
//!
//! 1. A `[[bin]]` of `fuzz/Cargo.toml` has no entry in [`TARGETS`], or an
//!    entry names no `[[bin]]`.
//! 2. A directory under `fuzz/corpus/` names no target.
//! 3. A seed of `fuzz/corpus/<target>/` is refused by its target's decoders
//!    and is not listed in `fuzz/refusal-seeds.txt`, or a listed seed is
//!    accepted, or a listed seed does not exist.
//! 4. A `max_len` of `.github/workflows/fuzz.yml` is below the longest seed
//!    of its target's corpus, or names a target [`TARGETS`] lacks.
//!
//! Each entry's `accepts` runs the decoders its target runs on the input, in
//! the target's own dispatch, and answers whether any of them accepts: an
//! accepted seed reaches the invariant assertions past the decoder. A target
//! that takes an `Arbitrary` input accepts what libfuzzer-sys would hand its
//! closure: an input at least `size_hint(0).0` long that
//! `arbitrary_take_rest` reads. A target that builds its own valid input and
//! tampers it (`fuzz_governance_leaf_block`, `fuzz_mls_decrypt`) accepts every
//! non-empty input, because its tamper paths run on any.
//!
//! The check reads files only; it runs no fuzzer.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use arbitrary::{Arbitrary, Unstructured};
use rmpv::Value;
use scp_event_log::EventPayload;
use scp_event_log::payload::KeyPositionRecordedPayload;
use scp_event_log::tiered_storage::deserialize_cold_proof;
use scp_fuzz::{
    ArbAadInput, ArbCanonicalHashInput, ArbInclusionProof, EpochOp, FuzzChainInput,
    FuzzValidationInput, NonceOp,
};
use scp_kel::{EventUnit, decode_event};
use scp_mls::credential::ScpCredential;
use scp_protocol::context::evidence::Evidence;
use scp_protocol::context::first_seen::FirstSeenSet;
use scp_protocol::context::genesis::GenesisRecord;
use scp_protocol::context::governance::state::GovernanceStateValue;
use scp_protocol::context::head_route::{
    DivergencePost, FoundingConfirmation, HeadRecord, HeadRouteSeal, ReattestPost,
    ReceivedCloseNotice,
};
use scp_protocol::context::join_key::JoinKey;
use scp_protocol::context::misconduct::ContextMisconductAttestation;
use scp_protocol::context::params::{GenesisParams, VECTOR_111_C};
use scp_protocol::context::record_carrier::testing::{PassingCheck, PlainSeal, plain_opened_post};
use scp_protocol::context::record_carrier::{
    CarrierRead, ConsentCheck, HeadRefusal, InvitationBundleRead, OpenedLabel,
};
use scp_protocol::context::submission::ItemBytes;
use scp_protocol::context::{
    CommitSide, ContextCommitItem, ContextLeafCommitAad, ContextRecord, GOVERNANCE_LEAF_BLOCK_LEN,
    HOST_ASSIGNMENT_LEN, HostAssignment, InvitationBundle, MEMBER_COMMIT_AAD_LEN, MemberCommitAad,
    MessageAad, MlsMessageHeader, RECORD_SIG_LEN, ReceivedAddressRecord, ReceivedBaselineFrame,
    ReceivedChainEntry, ReceivedReceipt, ReceivedRecordSig, ReceivedRefusal, ReseatRequest,
    SUBMIT_AD_LEN, Submission, SubmitAd, SubscriberEnvelope,
};
use scp_protocol::crypto::sender_keys::encrypt::parse_sender_header;
use scp_protocol::crypto::sender_keys::{BroadcastEnvelope, SenderKeyDistributionMessage};
use scp_protocol::crypto::ucan::capability::CapabilityUri as UcanCapabilityUri;
use scp_protocol::crypto::ucan::validate::parse_ucan;
use scp_protocol::discovery::push::{PushDeregistration, PushRegistration, WebPushSubscription};
use scp_protocol::envelope::chunk::ChunkEnvelope;
use scp_protocol::envelope::{InnerEnvelope, OuterEnvelope};
use scp_protocol::node::ReceivedNodeListRecord;
use scp_protocol::trust::CapabilityUri as TrustCapabilityUri;
use scp_protocol::uri::ScpUri;
use scp_relay_client::{ClientMessage, RelayMessage};
use scp_runtime_core::context::export_import::deserialize_export;
use scp_runtime_core::store::StoredValue;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// A fuzz target and the predicate its seeds must meet.
struct Target {
    name: &'static str,
    accepts: fn(&[u8]) -> bool,
}

/// Every target of `fuzz/Cargo.toml`, by name.
const TARGETS: &[Target] = &[
    Target {
        name: "fuzz_outer_envelope",
        accepts: |d| OuterEnvelope::from_bytes(d).is_ok(),
    },
    Target {
        name: "fuzz_inner_envelope",
        accepts: |d| InnerEnvelope::from_bytes(d).is_ok(),
    },
    Target {
        name: "fuzz_client_message",
        accepts: |d| ClientMessage::from_bytes(d).is_ok(),
    },
    Target {
        name: "fuzz_relay_message",
        accepts: |d| RelayMessage::from_bytes(d).is_ok(),
    },
    Target {
        name: "fuzz_push_message",
        accepts: push_message,
    },
    Target {
        name: "fuzz_webpush_token",
        accepts: |d| WebPushSubscription::decode(d).is_ok(),
    },
    Target {
        name: "fuzz_sender_key_dist",
        accepts: |d| SenderKeyDistributionMessage::from_bytes(d).is_ok(),
    },
    Target {
        name: "fuzz_scp_credential",
        accepts: |d| ScpCredential::from_bytes(d).is_ok(),
    },
    Target {
        name: "fuzz_record_carrier",
        accepts: record_carrier,
    },
    Target {
        name: "fuzz_head_route_records",
        accepts: head_route_records,
    },
    Target {
        name: "fuzz_context_records",
        accepts: context_records,
    },
    Target {
        name: "fuzz_context_evidence",
        accepts: context_evidence,
    },
    Target {
        name: "fuzz_misconduct_attestation",
        accepts: |d| ContextMisconductAttestation::decode(d).is_ok(),
    },
    Target {
        name: "fuzz_context_submission",
        accepts: context_submission,
    },
    Target {
        name: "fuzz_context_chain",
        accepts: context_chain,
    },
    Target {
        name: "fuzz_context_answers",
        accepts: context_answers,
    },
    Target {
        name: "fuzz_node_list_record",
        accepts: |d| ReceivedNodeListRecord::decode_frame(d).is_ok(),
    },
    Target {
        name: "fuzz_genesis_record",
        accepts: genesis_record,
    },
    Target {
        name: "fuzz_parse_ucan",
        accepts: |d| utf8(d).is_some_and(|s| parse_ucan(s).is_ok()),
    },
    Target {
        name: "fuzz_scp_uri",
        accepts: |d| utf8(d).is_some_and(|s| s.parse::<ScpUri>().is_ok()),
    },
    Target {
        name: "fuzz_capability_uri",
        accepts: capability_uri,
    },
    // The target compares the parser with its reference on every UTF-8
    // input, so every UTF-8 input reaches its assertions.
    Target {
        name: "fuzz_ucan_capability_parse_ffi",
        accepts: |d| utf8(d).is_some(),
    },
    Target {
        name: "fuzz_broadcast_content",
        accepts: |d| {
            scp_protocol::context::broadcast_content::deserialize_broadcast_content(d).is_ok()
        },
    },
    Target {
        name: "fuzz_deserialize_export",
        accepts: |d| deserialize_export(d).is_ok(),
    },
    Target {
        name: "fuzz_kel_decode_event",
        accepts: kel_decode_event,
    },
    Target {
        name: "fuzz_key_position_payload",
        accepts: |d| KeyPositionRecordedPayload::decode(&EventPayload { data: d.to_vec() }).is_ok(),
    },
    Target {
        name: "fuzz_governance_state_value",
        accepts: |d| GovernanceStateValue::decode(d).is_ok(),
    },
    Target {
        name: "fuzz_mls_decrypt",
        accepts: |d| !d.is_empty(),
    },
    Target {
        name: "fuzz_governance_leaf_block",
        accepts: |d| !d.is_empty(),
    },
    // The target derives its log from the first 8 bytes and returns on less.
    Target {
        name: "fuzz_absence_proof",
        accepts: |d| d.len() >= 8,
    },
    Target {
        name: "fuzz_cold_proof",
        accepts: |d| deserialize_cold_proof(d).is_ok(),
    },
    Target {
        name: "fuzz_broadcast_envelope",
        accepts: |d| rmp_serde::from_slice::<BroadcastEnvelope>(d).is_ok(),
    },
    Target {
        name: "fuzz_chunk_envelope",
        accepts: |d| rmp_serde::from_slice::<ChunkEnvelope>(d).is_ok(),
    },
    Target {
        name: "fuzz_outer_envelope_roundtrip",
        accepts: |d| OuterEnvelope::from_bytes(d).is_ok(),
    },
    Target {
        name: "fuzz_sender_header_roundtrip",
        accepts: |d| parse_sender_header(d).is_ok(),
    },
    // `MirrorBlob` is a MessagePack value, so a value parse accepts every
    // input either of the target's two parses accepts.
    Target {
        name: "fuzz_redb_blob",
        accepts: |d| rmp_serde::from_slice::<Value>(d).is_ok(),
    },
    // `StoredValue<Value>` accepts every input the target's `Vec<u8>` and
    // `String` parses accept.
    Target {
        name: "fuzz_stored_value",
        accepts: |d| rmp_serde::from_slice::<StoredValue<Value>>(d).is_ok(),
    },
    // The target derives its tree from the first 6 bytes and returns on less.
    Target {
        name: "fuzz_merkle_proof",
        accepts: |d| d.len() >= 6,
    },
    Target {
        name: "fuzz_merkle_proof_random",
        accepts: arbitrary_accepts::<ArbInclusionProof>,
    },
    Target {
        name: "fuzz_aad_differential",
        accepts: arbitrary_accepts::<ArbAadInput>,
    },
    Target {
        name: "fuzz_canonical_hash_differential",
        accepts: arbitrary_accepts::<ArbCanonicalHashInput>,
    },
    Target {
        name: "fuzz_signing_canonical_hash_differential",
        accepts: arbitrary_accepts::<ArbCanonicalHashInput>,
    },
    Target {
        name: "fuzz_epoch_monotonicity",
        accepts: arbitrary_accepts::<[EpochOp; 16]>,
    },
    Target {
        name: "fuzz_nonce_replay",
        accepts: arbitrary_accepts::<[NonceOp; 8]>,
    },
    Target {
        name: "fuzz_ucan_chain_deep",
        accepts: arbitrary_accepts::<FuzzChainInput>,
    },
    Target {
        name: "fuzz_validate_ucan_deep",
        accepts: arbitrary_accepts::<FuzzValidationInput>,
    },
];

/// What libfuzzer-sys 0.4's `fuzz_target!` does before it calls a closure
/// that takes `T`: it returns on an input shorter than `size_hint(0).0` and
/// on an `arbitrary_take_rest` error.
fn arbitrary_accepts<T: for<'a> Arbitrary<'a>>(data: &[u8]) -> bool {
    data.len() >= T::size_hint(0).0 && T::arbitrary_take_rest(Unstructured::new(data)).is_ok()
}

fn utf8(data: &[u8]) -> Option<&str> {
    std::str::from_utf8(data).ok()
}

fn push_message(data: &[u8]) -> bool {
    PushRegistration::from_msgpack(data).is_ok() || PushDeregistration::from_msgpack(data).is_ok()
}

fn capability_uri(data: &[u8]) -> bool {
    utf8(data).is_some_and(|s| {
        s.parse::<TrustCapabilityUri>().is_ok() || s.parse::<UcanCapabilityUri>().is_ok()
    })
}

/// `fuzz_genesis_record`: a record read under Vector 111's `c`.
fn genesis_record(data: &[u8]) -> bool {
    let params = GenesisParams::from_wire(VECTOR_111_C.as_bytes().to_vec()).unwrap();
    GenesisRecord::decode(data, params).is_ok()
}

/// `fuzz_context_chain`: the same bytes reach a host assignment, a record
/// signature and a chain entry.
fn context_chain(data: &[u8]) -> bool {
    let assignment = data.len() == HOST_ASSIGNMENT_LEN && HostAssignment::decode(data).is_ok();
    let record_sig = <&[u8; RECORD_SIG_LEN]>::try_from(data)
        .is_ok_and(|raw| ReceivedRecordSig::decode(raw).is_ok());
    assignment || record_sig || ReceivedChainEntry::decode(data).is_ok()
}

/// `fuzz_context_answers`: the first byte selects a receipt body (0), a
/// refusal body (1) or an address record (any other).
fn context_answers(data: &[u8]) -> bool {
    /// The target's `GENESIS_HASH`.
    const GENESIS_HASH: [u8; 32] = [0x36; 32];
    match data.split_first() {
        Some((0, body)) => ReceivedReceipt::decode_body(GENESIS_HASH, body).is_ok(),
        Some((1, body)) => ReceivedRefusal::decode_body(GENESIS_HASH, body).is_ok(),
        Some((_, body)) => ReceivedAddressRecord::decode(body).is_ok(),
        None => false,
    }
}

/// `fuzz_context_records`: selector 0 a context record, 1 a baseline frame,
/// 2 an invitation bundle; every other selector is reserved.
fn context_records(data: &[u8]) -> bool {
    /// The target's `GENESIS_HASH`.
    const GENESIS_HASH: [u8; 32] = [0x6a; 32];
    match data.split_first() {
        Some((0, rest)) => {
            ItemBytes::new(rest).is_ok_and(|item| ContextRecord::decode(item).is_ok())
        }
        Some((1, rest)) => ReceivedBaselineFrame::decode(GENESIS_HASH, rest).is_ok(),
        Some((2, rest)) => InvitationBundle::from_wire_bytes(rest).is_ok(),
        _ => false,
    }
}

/// `fuzz_context_evidence`: evidence, or a member's stored first-seen set.
fn context_evidence(data: &[u8]) -> bool {
    FirstSeenSet::decode_own_store(data).is_ok() || Evidence::decode(data).is_ok()
}

/// `fuzz_head_route_records`: the first byte modulo 6 picks the decoder.
fn head_route_records(data: &[u8]) -> bool {
    /// The target's `GENESIS_HASH`, spec 25 Vector 101's.
    const GENESIS_HASH: [u8; 32] = [
        0xb8, 0x46, 0xd8, 0xf0, 0xac, 0x76, 0x11, 0xfa, 0x67, 0xbd, 0x69, 0x71, 0x7e, 0x95, 0xe5,
        0xe9, 0x44, 0xe9, 0x09, 0x6d, 0x11, 0xf1, 0x8a, 0x69, 0x30, 0x01, 0xea, 0x6f, 0x1d, 0x19,
        0x8c, 0xe9,
    ];
    let Some((&selector, input)) = data.split_first() else {
        return false;
    };
    match selector % 6 {
        0 => HeadRecord::decode(GENESIS_HASH, input).is_ok(),
        1 => DivergencePost::decode(input).is_ok(),
        2 => FoundingConfirmation::decode(input).is_ok(),
        3 => ReceivedCloseNotice::decode(input).is_ok(),
        4 => ReattestPost::decode(input).is_ok(),
        _ => {
            // The target's fixture join key of spec 25 §25.37.
            let bytes: [u8; 32] = Sha256::digest(b"SCP test vector join key").into();
            let hash: [u8; 32] = Sha256::new()
                .chain_update(b"SCP-CONTEXT-JOIN-KEY-V1:")
                .chain_update(bytes)
                .finalize()
                .into();
            let key = JoinKey::restore(Zeroizing::new(bytes), &hash).unwrap();
            HeadRouteSeal::new(&key, GENESIS_HASH)
                .open_head_route_blob(input)
                .is_ok()
        }
    }
}

struct Consenting;

impl ConsentCheck for Consenting {
    fn accept(&self, _structural: &[u8]) -> Result<(), HeadRefusal> {
        Ok(())
    }
}

/// `fuzz_record_carrier`: the blob read under evidence, an invitation
/// bundle and a close notice; an input of `0xff` and four or more bytes also
/// reaches the target's I2 round trip.
fn record_carrier(data: &[u8]) -> bool {
    if let [0xff, _, _, _, _, ..] = *data {
        return true;
    }
    let evidence = CarrierRead::Evidence {
        founding: &PassingCheck,
        drop: &PassingCheck,
        observation: &PassingCheck,
        seal: &PlainSeal,
    }
    .read_opened_post(plain_opened_post(OpenedLabel::Evidence, data))
    .is_ok();
    let close = CarrierRead::CloseNotice {
        check: &PassingCheck,
        seal: &PlainSeal,
    }
    .read_opened_post(plain_opened_post(OpenedLabel::Close, data))
    .is_ok();
    let bundle = InvitationBundleRead {
        check: &PassingCheck,
        consent: &Consenting,
        seal: &PlainSeal,
    }
    .read(data)
    .is_ok();
    evidence || close || bundle
}

/// `fuzz_context_submission`: the same bytes reach every decoder the target
/// runs, and the three AAD reads assert their own length rule.
fn context_submission(data: &[u8]) -> bool {
    let item = ItemBytes::new(data).ok();
    item.is_some_and(|bytes| Submission::decode(bytes).is_ok())
        || <&[u8; SUBMIT_AD_LEN]>::try_from(data).is_ok_and(|ad| SubmitAd::decode(ad).is_ok())
        || CommitSide::decode(data).is_ok()
        || ReseatRequest::decode(data).is_ok()
        || SubscriberEnvelope::decode(data).is_ok()
        || item.is_some_and(|bytes| ContextCommitItem::decode(bytes).is_ok())
        || MlsMessageHeader::decode(data).is_ok()
        || (data.len() == MEMBER_COMMIT_AAD_LEN && MemberCommitAad::read(data).is_ok())
        || (data.len() == GOVERNANCE_LEAF_BLOCK_LEN && ContextLeafCommitAad::read(data).is_ok())
        || (data.len() == SUBMIT_AD_LEN && MessageAad::read(data).is_ok())
}

/// `fuzz_kel_decode_event`: a run of event units, each of which decodes its
/// body and walks its signatures, tiling the input.
fn kel_decode_event(data: &[u8]) -> bool {
    let mut offset = 0;
    while offset < data.len() {
        let EventUnit::Read(read) = decode_event(data, offset) else {
            return false;
        };
        if read.preimage().is_err() || read.walked_groups().is_err() {
            return false;
        }
        let Ok(field) = read.signature_field() else {
            return false;
        };
        offset += field.consumed();
    }
    offset > 0
}

/// The `[[bin]]` names of `fuzz/Cargo.toml`.
fn cargo_bins(manifest: &str) -> BTreeSet<String> {
    let mut bins = BTreeSet::new();
    let mut in_bin = false;
    for line in manifest.lines().map(str::trim) {
        if line.starts_with('[') {
            in_bin = line == "[[bin]]";
            continue;
        }
        if in_bin {
            if let Some(name) = line
                .strip_prefix("name = \"")
                .and_then(|r| r.strip_suffix('"'))
            {
                bins.insert(name.to_owned());
            }
        }
    }
    bins
}

/// Every `(target, max_len)` pair of the matrices of
/// `.github/workflows/fuzz.yml`, with its line number.
fn workflow_limits(workflow: &str) -> Vec<(usize, String, usize)> {
    let mut limits = Vec::new();
    let mut target: Option<String> = None;
    for (index, line) in workflow.lines().enumerate() {
        let line = line.trim();
        if let Some(name) = line.strip_prefix("- target: ") {
            target = Some(name.trim().to_owned());
        } else if let Some(value) = line.strip_prefix("max_len: ") {
            let Some(name) = target.take() else {
                panic!("fuzz.yml:{}: a max_len outside a matrix entry", index + 1);
            };
            let Ok(limit) = value.trim().parse() else {
                panic!("fuzz.yml:{}: max_len {value:?} is not a number", index + 1);
            };
            limits.push((index + 1, name, limit));
        }
    }
    limits
}

/// The `<target>/<seed>` lines of `fuzz/refusal-seeds.txt`.
fn refusal_list(text: &str) -> BTreeSet<String> {
    text.lines()
        .map(|line| line.split('#').next().unwrap_or("").trim())
        .filter(|line| !line.is_empty())
        .map(str::to_owned)
        .collect()
}

fn read(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap_or_else(|err| panic!("{}: {err}", path.display()))
}

fn main() -> ExitCode {
    let fuzz = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let corpus = std::env::args()
        .nth(1)
        .map_or_else(|| fuzz.join("corpus"), PathBuf::from);
    let mut failures = Vec::new();

    let names: BTreeSet<String> = TARGETS.iter().map(|t| t.name.to_owned()).collect();
    let bins = cargo_bins(&read(&fuzz.join("Cargo.toml")));
    for bin in bins.difference(&names) {
        failures.push(format!(
            "fuzz/Cargo.toml [[bin]] {bin} has no entry in TARGETS"
        ));
    }
    for name in names.difference(&bins) {
        failures.push(format!(
            "TARGETS entry {name} names no [[bin]] of fuzz/Cargo.toml"
        ));
    }

    let refusals = refusal_list(&read(&fuzz.join("refusal-seeds.txt")));
    let mut seen_refusals = BTreeSet::new();
    let mut longest: BTreeMap<String, usize> = BTreeMap::new();
    let mut dirs: Vec<PathBuf> = std::fs::read_dir(&corpus)
        .unwrap_or_else(|err| panic!("{}: {err}", corpus.display()))
        .map(|entry| entry.unwrap().path())
        .collect();
    dirs.sort();
    for dir in dirs {
        let name = dir.file_name().unwrap().to_string_lossy().into_owned();
        let Some(target) = TARGETS.iter().find(|t| t.name == name) else {
            failures.push(format!("corpus/{name} names no target"));
            continue;
        };
        let mut seeds: Vec<PathBuf> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| path.file_name().is_some_and(|f| f != ".gitkeep"))
            .collect();
        seeds.sort();
        for seed in seeds {
            let file = seed.file_name().unwrap().to_string_lossy().into_owned();
            let key = format!("{name}/{file}");
            let bytes = std::fs::read(&seed).unwrap();
            let longest_seed = longest.entry(name.clone()).or_default();
            *longest_seed = (*longest_seed).max(bytes.len());
            let listed = refusals.contains(&key);
            if listed {
                seen_refusals.insert(key.clone());
            }
            match ((target.accepts)(&bytes), listed) {
                (true, true) => failures.push(format!(
                    "corpus/{key} ({} bytes) is listed in refusal-seeds.txt but decodes",
                    bytes.len()
                )),
                (false, false) => failures.push(format!(
                    "corpus/{key} ({} bytes) does not decode and refusal-seeds.txt does not list it",
                    bytes.len()
                )),
                _ => {}
            }
        }
    }
    for stale in refusals.difference(&seen_refusals) {
        failures.push(format!("refusal-seeds.txt lists {stale}, which is no seed"));
    }

    let workflow = fuzz.join("../.github/workflows/fuzz.yml");
    for (line, name, limit) in workflow_limits(&read(&workflow)) {
        if !names.contains(&name) {
            failures.push(format!(
                "fuzz.yml:{line}: target {name} has no entry in TARGETS"
            ));
        }
        let seed = longest.get(&name).copied().unwrap_or(0);
        if limit < seed {
            failures.push(format!(
                "fuzz.yml:{line}: {name} max_len {limit} is below its longest seed, {seed} bytes"
            ));
        }
    }

    if failures.is_empty() {
        println!("seed check: every seed of {} targets holds", TARGETS.len());
        ExitCode::SUCCESS
    } else {
        for failure in &failures {
            eprintln!("{failure}");
        }
        eprintln!("seed check: {} failures", failures.len());
        ExitCode::FAILURE
    }
}
