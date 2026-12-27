//! `PyO3` bridge functions for event log queries, verification, and checkpoints.
//!
//! Exposes SCP event log operations to Python as methods on the `SCP` class:
//!
//! - `PyScp::event_log_query` -- Query the context event log with optional
//!   filters.
//! - `PyScp::event_log_verify` -- Verify a claim against the event log
//!   (inclusion/absence proofs).
//! - `PyScp::event_log_checkpoint` -- Generate a signed consistency checkpoint
//!   from the current event log state.
//!
//! All free `#[pyfunction]` exports were migrated to `#[pymethods] impl PyScp`
//! methods in Phase 4 PR 4 sub-slice E (#1549).
//!
//! # Types
//!
//! - [`PyEvent`] -- A protocol event (type, actor, timestamp, payload,
//!   sequence).
//! - [`PyProof`] -- A verification proof (verified, proof type, details).
//! - [`PyCheckpoint`] -- A signed consistency checkpoint (context ID, sender
//!   DID, event count, Merkle root, epoch, timestamp, signature).
//!
//! See ADR-013 in `.docs/adrs/phase-3.md` §7 and ADR-011 for the event
//! log specification. See ADR-030 in `.docs/adrs/phase-6.md` for checkpoint
//! and pruning design.

use pyo3::prelude::*;
use pyo3::types::PyDict;
use scp_clock::Clock;
use scp_ffi_common::error_codes as codes;
use scp_platform::traits::Storage;

use crate::error::ScpPyError;
use crate::runtime::PyBridgeInstance;
use crate::types::{encode_hex, json_to_py_dict};
use crate::validate;

// ---------------------------------------------------------------------------
// PyEvent
// ---------------------------------------------------------------------------

/// A protocol event from the context event log, exposed to Python.
///
/// Each event records a single protocol action: what happened
/// (`event_type`), who did it (`actor_did`), when (`timestamp`), the
/// event data (`payload` as a JSON-compatible Python object), and its
/// position in the log (`sequence`).
///
/// See ADR-011 (event log) and ADR-013 §7 (bridge layer).
#[pyclass(name = "Event")]
#[derive(Debug)]
pub struct PyEvent {
    /// The event type (e.g., `"ContextCreated"`, `"MemberJoined"`,
    /// `"GovernanceActionExecuted"`).
    #[pyo3(get)]
    pub event_type: String,

    /// The DID of the actor who produced this event.
    #[pyo3(get)]
    pub actor_did: String,

    /// Unix timestamp (seconds since epoch) when the event was created.
    #[pyo3(get)]
    pub timestamp: f64,

    /// Event-specific data as a JSON-compatible Python object (dict, list,
    /// string, number, bool, or None).
    #[pyo3(get)]
    pub payload: PyObject,

    /// Monotonic event sequence number within the log (0-indexed).
    #[pyo3(get)]
    pub sequence: u64,
}

#[pymethods]
impl PyEvent {
    fn __repr__(&self) -> String {
        format!(
            "Event(event_type={:?}, actor_did={:?}, sequence={}, timestamp={})",
            self.event_type, self.actor_did, self.sequence, self.timestamp
        )
    }
}

// ---------------------------------------------------------------------------
// PyProof
// ---------------------------------------------------------------------------

/// A verification proof from the event log, exposed to Python.
///
/// Returned by `PyScp::event_log_verify`. Contains the verification result,
/// the type of proof (inclusion or absence), and proof details as a
/// JSON-compatible Python object.
///
/// See ADR-011 (Merkle proofs) and ADR-013 §7 (bridge layer).
#[pyclass(name = "Proof")]
#[derive(Debug)]
pub struct PyProof {
    /// `True` if the claim was verified successfully.
    #[pyo3(get)]
    pub verified: bool,

    /// The proof type: `"inclusion"` or `"absence"`.
    #[pyo3(get)]
    pub proof_type: String,

    /// Proof details as a JSON-compatible Python object. Contains the
    /// Merkle path (for inclusion proofs) or sorted neighbors (for
    /// absence proofs).
    #[pyo3(get)]
    pub details: PyObject,
}

#[pymethods]
impl PyProof {
    fn __repr__(&self) -> String {
        format!(
            "Proof(verified={}, proof_type={:?})",
            self.verified, self.proof_type
        )
    }
}

// ---------------------------------------------------------------------------
// PyCheckpoint
// ---------------------------------------------------------------------------

/// A signed consistency checkpoint from the context event log, exposed to
/// Python.
///
/// Checkpoints are signed snapshots of the event log state at a point in time.
/// Members exchange checkpoints to detect relay equivocation: if two members
/// have different Merkle roots for the same event count, the relay is showing
/// different histories to different members.
///
/// See ADR-011 acceptance criterion 8 and ADR-030 (pruning/checkpointing).
#[pyclass(name = "Checkpoint")]
#[derive(Debug)]
pub struct PyCheckpoint {
    /// The context this checkpoint belongs to.
    #[pyo3(get)]
    pub context_id: String,

    /// The DID of the member who generated this checkpoint.
    #[pyo3(get)]
    pub sender_did: String,

    /// The number of events in the log at checkpoint time.
    #[pyo3(get)]
    pub event_count: u64,

    /// The Merkle root hash at checkpoint time, hex-encoded.
    #[pyo3(get)]
    pub merkle_root: String,

    /// Current MLS epoch. `None` for Broadcast contexts.
    #[pyo3(get)]
    pub epoch: Option<u64>,

    /// Unix timestamp (seconds) when the checkpoint was generated.
    #[pyo3(get)]
    pub timestamp: u64,

    /// Ed25519 signature over the canonical checkpoint fields, hex-encoded.
    #[pyo3(get)]
    pub signature: String,
}

#[pymethods]
impl PyCheckpoint {
    fn __repr__(&self) -> String {
        format!(
            "Checkpoint(context_id={:?}, sender_did={:?}, event_count={}, timestamp={})",
            self.context_id, self.sender_did, self.event_count, self.timestamp
        )
    }
}

// ---------------------------------------------------------------------------
// Bridge helpers (per-bridge implementations used by PyScp methods)
// ---------------------------------------------------------------------------

/// Queries the context event log on a specific bridge instance.
///
/// Returns actual event data from the `ProtocolRepository` when available,
/// falling back to a `LogSummary` metadata event when storage is not
/// initialized or no event payloads have been persisted.
///
/// # Arguments
///
/// * `context_id` -- The ID of the context whose event log to query.
/// * `filter` -- An optional Python dict with filter parameters:
///   - `"event_type"` (str): Filter by event type name.
///   - `"actor_did"` (str): Filter by actor DID.
///   - `"after_sequence"` (int): Only events after this sequence number.
///   - `"before_sequence"` (int): Only events before this sequence number.
///   - `"after_timestamp"` (float): Only events after this timestamp.
///   - `"before_timestamp"` (float): Only events before this timestamp.
///   - `"limit"` (int): Maximum number of events to return.
///
/// # Returns
///
/// A list of [`PyEvent`] objects. Returns deserialized real events when
/// event payloads have been persisted via `ProtocolRepository`, or a single
/// `LogSummary` event with Merkle root and event count as fallback.
///
/// # Errors
///
/// Raises `ContextError` if the context is not connected to the runtime
/// or if the query fails.
///
/// See ADR-013 §7: `py_event_log_query(handle, filter) -> list[PyEvent]`.
/// Queries the shared `ContextManager`'s event log provider and maps the
/// resulting entries into [`PyEvent`]s using the same shape NAPI emits from
/// its `MerkleEventLogProvider` path.
///
/// Returns `Ok(Some(events))` when the manager is initialized AND has
/// entries for the context, `Ok(None)` when the caller should fall back to
/// the bridge-local per-context `EventLog`: no supervisor is attached, or
/// the supervisor holds no log or an empty one for the context (e.g. UCAN
/// revocation writes, tests that bypass the manager).
///
/// # Errors
///
/// A suspended bridge, or a supervisor log that cannot be read or that
/// shutdown released and nothing loaded again, raises `ContextError`: such a
/// log is never answered with the fallback (spec section 17.3, "Event log
/// write failures").
fn query_manager_entries(
    bi: &PyBridgeInstance,
    py: Python<'_>,
    context_id: &str,
    query_filter: &scp_core::store::event_log::EventQueryFilter,
) -> PyResult<Option<Vec<PyEvent>>> {
    // ADR-056: resolve the context-id string to its 32-byte digest via the
    // canonical chokepoint (NOT the raw SHA-256 routing primitive, which
    // double-hashes a real 64-hex id and queries the wrong event-log key).
    let ctx_id_bytes = scp_core::context::state::context_id_to_bytes(context_id);
    if bi.core.try_supervisor().is_none() {
        return Ok(None);
    }
    let Some(entries) = crate::runtime::supervisor(bi)?
        .event_log_entries(&ctx_id_bytes)
        .map_err(|e| {
            ScpPyError::from_context_error(format!("reading the event log failed: {e}"), &e)
        })?
    else {
        return Ok(None);
    };
    if entries.is_empty() {
        return Ok(None);
    }

    // Canonical filter — pinned across PyO3/NAPI/UniFFI by
    // `scp_ffi_common::event_log::filter_manager_entries` so the three
    // bridges cannot drift. Each bridge still owns its payload/timestamp
    // mapping below; the helper only encodes the filter contract.
    let filter = scp_ffi_common::event_log::EventLogFilter {
        after_sequence: query_filter.sequence_start,
        before_sequence: query_filter.sequence_end,
        event_type: query_filter.event_type.as_deref(),
        actor_did: query_filter.actor_did.as_deref(),
        limit: query_filter.limit,
    };
    let filtered = scp_ffi_common::event_log::filter_manager_entries(&entries, &filter);

    let mut py_events = Vec::with_capacity(filtered.len());
    for (seq, entry) in filtered {
        #[allow(clippy::cast_precision_loss)]
        let timestamp = entry.timestamp as f64;
        let leaf_hash = scp_event_log::tree::leaf_hash(entry).map_err(|e| {
            ScpPyError::event_log_failure(format!("event leaf hash failed: {e}"), &e)
        })?;
        // Project the typed payload's bridge-facing fields (e.g. `target_did`
        // for governance/access-revocation events, `subject_did` for
        // role/membership events) through the single shared helper so all
        // bridges surface byte-identical values. Each key is omitted when the
        // projection yields `None`.
        let mut payload_json = serde_json::json!({
            "hash": encode_hex(&leaf_hash),
        });
        scp_ffi_common::event_log::inject_projection(
            &mut payload_json,
            &entry.event_type,
            &entry.payload,
        );
        let payload = json_to_py_dict(py, &payload_json)?;
        py_events.push(PyEvent {
            event_type: scp_ffi_common::event_log::event_type_label(&entry.event_type).to_owned(),
            actor_did: entry.actor_did.0.clone(),
            timestamp,
            payload,
            sequence: seq,
        });
    }
    Ok(Some(py_events))
}

/// See GitHub issue #303.
fn event_log_query_impl(
    bi: &PyBridgeInstance,
    py: Python<'_>,
    context_id: &str,
    filter: Option<&Bound<'_, PyDict>>,
) -> PyResult<Vec<PyEvent>> {
    validate::validate_context_id(context_id)?;

    // Parse filter parameters from the Python dict (needed for both the
    // ContextManager-entries path and the storage fallback).
    let query_filter = parse_event_query_filter(filter)?;

    // First, try the ContextManager's event log provider — this is the
    // authoritative source populated by `builder_create_context`
    // (`ContextCreated` at step 7) and subsequent manager operations.
    // Mirrors the NAPI bridge. Aligned across PyO3/NAPI/UniFFI —
    // pinned by the cross-bridge parity harness's `OP_EVENT_LOG_APPEND`
    // and `OP_EVENT_LOG_FILTERED` (ADR-046).
    if let Some(events) = query_manager_entries(bi, py, context_id, &query_filter)? {
        return Ok(events);
    }

    // Fallback: look up this bridge's per-context event log from the runtime
    // registry. This path is used by legacy tests and callers that write
    // directly to the per-context `EventLog` (e.g. UCAN revocation).
    let (event_count, merkle_root_hex) = crate::runtime::with_context(bi, context_id, |rt| {
        let count = scp_event_log::tree::event_count(&rt.event_log);
        let root = scp_event_log::tree::root(&rt.event_log);
        Ok((count, encode_hex(&root)))
    })?;

    // If the log is empty, return an empty list.
    if event_count == 0 {
        return Ok(Vec::new());
    }

    // Attempt to load real events from storage if available.
    // Uses the Storage trait directly because the global storage is
    // Arc<EncryptingAdapter<InMemoryStorage>> and ProtocolRepository requires
    // an owned Storage impl. The key convention matches ProtocolRepository's
    // event_data key format (GitHub issue #303).
    if let Some(events) = query_storage_fallback(bi, py, context_id, &query_filter, event_count)? {
        return Ok(events);
    }

    // Fallback: Build a summary event with log metadata when ProtocolRepository
    // is unavailable or contains no event payloads for this context.
    let payload_json = serde_json::json!({
        "event_count": event_count,
        "merkle_root": merkle_root_hex,
    });
    let payload = json_to_py_dict(py, &payload_json)?;

    let summary_event = PyEvent {
        event_type: "LogSummary".to_owned(),
        actor_did: String::new(),
        #[allow(clippy::cast_precision_loss)] // Unix timestamp seconds fit in f64 mantissa for centuries.
        timestamp: scp_clock::SystemClock.now_secs() as f64,
        payload,
        sequence: event_count.saturating_sub(1),
    };

    let events = vec![summary_event];

    // Apply limit if specified.
    if let Some(lim) = query_filter.limit {
        Ok(events.into_iter().take(lim).collect())
    } else {
        Ok(events)
    }
}

/// Loads real events from this bridge's per-context storage when the manager
/// path returned nothing.
///
/// Returns `Ok(Some(events))` when storage held matching events, `Ok(None)`
/// when storage is unavailable or held none (so the caller falls through to the
/// summary event). Mirrors the manager path's payload projection: each event's
/// bridge-facing fields (e.g. `target_did`, `subject_did`) are decoded through
/// the single shared [`scp_event_log::payload::project_payload`] decoder.
///
/// Uses the `Storage` trait directly because the global storage is
/// `Arc<EncryptingAdapter<InMemoryStorage>>` and `ProtocolRepository` requires
/// an owned `Storage` impl. The key convention matches `ProtocolRepository`'s
/// `event_data` key format.
fn query_storage_fallback(
    bi: &PyBridgeInstance,
    py: Python<'_>,
    context_id: &str,
    query_filter: &scp_core::store::event_log::EventQueryFilter,
    event_count: u64,
) -> PyResult<Option<Vec<PyEvent>>> {
    let Ok(storage) = crate::runtime::get_storage(bi) else {
        return Ok(None);
    };
    let prefix = format!("context/{context_id}/event_data/");
    let Ok(keys) = crate::actor_wait::block_on_released(py, storage.list_keys(&prefix))? else {
        return Ok(None);
    };

    let seq_start = query_filter.sequence_start.unwrap_or(0);
    let seq_end = query_filter.sequence_end.unwrap_or(event_count);
    let start_suffix = format!("{seq_start:020}");
    let end_suffix = format!("{seq_end:020}");

    let mut py_events = Vec::new();
    for key in &keys {
        let Some(seq_str) = key.strip_prefix(&prefix) else {
            continue;
        };
        if seq_str >= end_suffix.as_str() {
            break;
        }
        if seq_str < start_suffix.as_str() {
            continue;
        }
        if let Ok(Some(data)) = crate::actor_wait::block_on_released(py, storage.retrieve(key))?
            && let Ok(event) = rmp_serde::from_slice::<scp_event_log::Event>(&data)
        {
            // Apply additional filters.
            if let Some(ref et) = query_filter.event_type
                && scp_ffi_common::event_log::event_type_label(&event.event_type) != et.as_str()
            {
                continue;
            }
            if let Some(ref actor) = query_filter.actor_did
                && event.actor_did.0 != *actor
            {
                continue;
            }
            if let Some(ts_start) = query_filter.timestamp_start
                && event.timestamp < ts_start
            {
                continue;
            }
            if let Some(ts_end) = query_filter.timestamp_end
                && event.timestamp >= ts_end
            {
                continue;
            }

            // Project the typed payload's bridge-facing fields (`target_did`,
            // `subject_did`) through the single shared helper, agreeing with
            // the manager-path projection. Each key is omitted when the
            // projection yields `None`.
            let mut payload_json = serde_json::json!({
                "data": serde_json::to_value(&event.payload.data).unwrap_or_default(),
            });
            scp_ffi_common::event_log::inject_projection(
                &mut payload_json,
                &event.event_type,
                &event.payload,
            );
            let payload = json_to_py_dict(py, &payload_json)?;

            #[allow(clippy::cast_precision_loss)]
            py_events.push(PyEvent {
                event_type: scp_ffi_common::event_log::event_type_label(&event.event_type)
                    .to_owned(),
                actor_did: event.actor_did.0.clone(),
                timestamp: event.timestamp as f64,
                payload,
                sequence: event.sequence,
            });

            if let Some(limit) = query_filter.limit
                && py_events.len() >= limit
            {
                break;
            }
        }
    }

    if py_events.is_empty() {
        Ok(None)
    } else {
        Ok(Some(py_events))
    }
}

/// Parses an `EventQueryFilter` from an optional Python dict.
///
/// Extracts filter fields from the dict if provided, mapping Python key
/// names to the `EventQueryFilter` struct fields.
fn parse_event_query_filter(
    filter: Option<&Bound<'_, PyDict>>,
) -> PyResult<scp_core::store::event_log::EventQueryFilter> {
    let mut query_filter = scp_core::store::event_log::EventQueryFilter::default();

    if let Some(f) = filter {
        if let Some(v) = f.get_item("event_type")? {
            query_filter.event_type = Some(v.extract::<String>()?);
        }
        if let Some(v) = f.get_item("actor_did")? {
            query_filter.actor_did = Some(v.extract::<String>()?);
        }
        if let Some(v) = f.get_item("after_sequence")? {
            query_filter.sequence_start = Some(v.extract::<u64>()?);
        }
        if let Some(v) = f.get_item("before_sequence")? {
            query_filter.sequence_end = Some(v.extract::<u64>()?);
        }
        if let Some(v) = f.get_item("after_timestamp")? {
            let ts = v.extract::<f64>()?;
            if ts < 0.0 || !ts.is_finite() {
                return Err(ScpPyError::ValidationError {
                    message: format!(
                        "after_timestamp must be a finite non-negative value, got {ts}"
                    ),
                    code: codes::VALID_7040.to_owned(),
                }
                .into());
            }
            #[allow(clippy::cast_sign_loss, clippy::cast_possible_truncation)]
            {
                query_filter.timestamp_start = Some(ts as u64);
            }
        }
        if let Some(v) = f.get_item("before_timestamp")? {
            let ts = v.extract::<f64>()?;
            if ts < 0.0 || !ts.is_finite() {
                return Err(ScpPyError::ValidationError {
                    message: format!(
                        "before_timestamp must be a finite non-negative value, got {ts}"
                    ),
                    code: codes::VALID_7040.to_owned(),
                }
                .into());
            }
            #[allow(clippy::cast_sign_loss, clippy::cast_possible_truncation)]
            {
                query_filter.timestamp_end = Some(ts as u64);
            }
        }
        if let Some(v) = f.get_item("limit")? {
            query_filter.limit = Some(v.extract::<usize>()?);
        }
    }

    Ok(query_filter)
}

/// Verifies a claim against the context event log.
///
/// Generates and verifies a Merkle proof for the given claim. Supports
/// both inclusion proofs (proving an event IS in the log) and absence
/// proofs (proving an event is NOT in the log).
///
/// # Arguments
///
/// * `context_id` -- The ID of the context whose event log to verify
///   against.
/// * `claim` -- A Python dict describing the claim to verify:
///   - `"type"` (str): `"inclusion"` or `"absence"`.
///   - `"leaf_index"` (int): For inclusion proofs, the event's position.
///   - `"event_hash"` (str): For absence proofs, the hex-encoded hash
///     of the event to prove absent.
///
/// # Returns
///
/// A [`PyProof`] with the verification result, proof type, and details.
///
/// # Errors
///
/// Raises `ContextError` if the context is not connected to the runtime
/// or if the verification fails (empty log, invalid index, etc.).
///
/// See ADR-013 §7.
#[allow(clippy::too_many_lines)] // Proof generation with match arms is inherently verbose.
fn event_log_verify_impl(
    bi: &PyBridgeInstance,
    py: Python<'_>,
    context_id: &str,
    claim: &Bound<'_, PyDict>,
) -> PyResult<PyProof> {
    use crate::types::py_dict_to_json;
    validate::validate_context_id(context_id)?;

    // Parse the claim dict.
    let claim_json = py_dict_to_json(claim)?;

    let claim_type = claim_json
        .get("type")
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            ScpPyError::validation("claim must include 'type' field ('inclusion' or 'absence')")
        })?;

    // With a supervisor attached, its log is the context's log of record:
    // the bridge-local proof tree is synced from it before proving, and a
    // log that cannot be read or is not loaded fails the proof instead of
    // proving against the bridge-local tree (spec section 17.3, "Event log
    // write failures"). No supervisor attached leaves the bridge-local tree.
    if bi.core.try_supervisor().is_some() {
        let ctx_id_bytes = scp_core::context::state::context_id_to_bytes(context_id);
        let entries = crate::runtime::supervisor(bi)?
            .event_log_entries(&ctx_id_bytes)
            .map_err(|e| {
                ScpPyError::from_context_error(format!("reading the event log failed: {e}"), &e)
            })?;
        if let Some(entries) = entries {
            crate::runtime::with_context(bi, context_id, |rt| {
                scp_ffi_common::event_log::sync_leaves_from_entries(&mut rt.event_log, &entries)
                    .map_err(|e| {
                        ScpPyError::event_log_failure(format!("event leaf hash failed: {e}"), &e)
                    })
            })?;
        }
    }

    match claim_type {
        "inclusion" => {
            let leaf_index = claim_json
                .get("leaf_index")
                .and_then(serde_json::Value::as_u64)
                .ok_or_else(|| {
                    ScpPyError::validation("inclusion claim must include 'leaf_index' (integer)")
                })?;

            // Generate and verify the inclusion proof via scp-core.
            let proof_result = crate::runtime::with_context(bi, context_id, |rt| {
                let proof = scp_event_log::proof::prove_inclusion(&rt.event_log, leaf_index)
                    .map_err(|e| {
                        ScpPyError::event_log_failure(format!("inclusion proof failed: {e}"), &e)
                    })?;
                let verified = scp_event_log::proof::verify_inclusion(&proof);

                let path_steps: Vec<serde_json::Value> = proof
                    .path
                    .iter()
                    .map(|step| {
                        let direction = match step.direction {
                            scp_event_log::proof::Direction::Left => "left",
                            scp_event_log::proof::Direction::Right => "right",
                        };
                        serde_json::json!({
                            "sibling_hash": encode_hex(&step.sibling_hash),
                            "direction": direction,
                        })
                    })
                    .collect();

                let details = serde_json::json!({
                    "leaf_index": proof.leaf_index,
                    "leaf_hash": encode_hex(&proof.leaf_hash),
                    "root": encode_hex(&proof.root),
                    "path": path_steps,
                    "path_length": proof.path.len(),
                });

                Ok((verified, details))
            })?;

            let (verified, details_json) = proof_result;
            let details = json_to_py_dict(py, &details_json)?;

            Ok(PyProof {
                verified,
                proof_type: "inclusion".to_owned(),
                details,
            })
        }
        "absence" => {
            let event_hash_hex = claim_json
                .get("event_hash")
                .and_then(|v| v.as_str())
                .ok_or_else(|| {
                    ScpPyError::validation("absence claim must include 'event_hash' (hex string)")
                })?;

            // Decode the hex event hash.
            let event_hash = decode_hex_hash(event_hash_hex)
                .map_err(|e| ScpPyError::validation(format!("invalid event_hash: {e}")))?;

            // Generate the absence proof via scp-core.
            let proof_result =
                crate::runtime::with_context(bi, context_id, |rt| {
                    let proof = scp_event_log::proof::prove_absence(&rt.event_log, &event_hash)
                        .map_err(|e| {
                            ScpPyError::event_log_failure(format!("absence proof failed: {e}"), &e)
                        })?;

                    let lower = proof.lower.as_ref().map(|lwp| {
                        serde_json::json!({
                            "leaf_hash": encode_hex(&lwp.leaf_hash),
                            "leaf_index": lwp.leaf_index,
                        })
                    });

                    let upper = proof.upper.as_ref().map(|uwp| {
                        serde_json::json!({
                            "leaf_hash": encode_hex(&uwp.leaf_hash),
                            "leaf_index": uwp.leaf_index,
                        })
                    });

                    // Verify the neighbor inclusion proofs.
                    let lower_verified = proof.lower.as_ref().is_none_or(|lwp| {
                        scp_event_log::proof::verify_inclusion(&lwp.inclusion_proof)
                    });
                    let upper_verified = proof.upper.as_ref().is_none_or(|uwp| {
                        scp_event_log::proof::verify_inclusion(&uwp.inclusion_proof)
                    });
                    let verified = lower_verified && upper_verified;

                    let details = serde_json::json!({
                        "query_hash": encode_hex(&proof.query_hash),
                        "root": encode_hex(&proof.root),
                        "leaf_count": proof.leaf_count,
                        "lower": lower,
                        "upper": upper,
                    });

                    Ok((verified, details))
                })?;

            let (verified, details_json) = proof_result;
            let details = json_to_py_dict(py, &details_json)?;

            Ok(PyProof {
                verified,
                proof_type: "absence".to_owned(),
                details,
            })
        }
        other => Err(ScpPyError::validation(format!(
            "unsupported claim type '{other}': expected 'inclusion' or 'absence'"
        ))
        .into()),
    }
}

/// Generates a signed consistency checkpoint from the current event log state.
///
/// Creates a snapshot of the event log's Merkle root and event count, signs it
/// with the caller's identity key, and returns the checkpoint. Checkpoints
/// enable equivocation detection: members exchange signed Merkle roots and
/// compare them to detect relay misbehavior.
///
/// # Arguments
///
/// * `context_id` -- The ID of the context whose event log to checkpoint.
/// * `identity_did` -- The DID of the identity generating the checkpoint
///   (used for signing).
/// * `epoch` -- The current MLS epoch (pass 0 for Broadcast contexts).
///
/// # Returns
///
/// A [`PyCheckpoint`] containing the signed checkpoint data.
///
/// # Errors
///
/// Raises `ContextError` if the context is not connected to the runtime
/// or if signing fails. Raises `IdentityError` if the identity is not
/// found in the registry.
///
/// See ADR-011 acceptance criterion 8 and ADR-030.
///
/// The `did` parameter is the signing member's DID: it drives both the
/// identity-registry lookup (for key material) and the recorded `sender_did`.
/// Both public entry points (`event_log_checkpoint`, which takes the identity's
/// own DID, and `event_log_checkpoint_by_did`, which takes a member DID) share
/// this implementation — they are distinct public surface but identical in
/// behavior.
fn event_log_checkpoint_impl(
    py: Python<'_>,
    bi: &PyBridgeInstance,
    context_id: &str,
    did: &str,
    epoch: u64,
) -> PyResult<PyCheckpoint> {
    validate::validate_context_id(context_id)?;
    validate::validate_did(did)?;

    let context_id_owned = context_id.to_owned();
    let did_owned = did.to_owned();

    let sender_did = scp_did::DID(did_owned.clone());

    // Read the custody handle and the log snapshot under their registry
    // guards, then sign with every guard released: a GIL-released wait that
    // held a registry shard lock would stall any Python thread that blocks
    // on that shard while holding the GIL, including a custody callback's.
    let (custody, key) = crate::runtime::with_identity(bi, &did_owned, |entry| {
        Ok((entry.custody.clone(), entry.identity.active_signing_key))
    })?;
    let snapshot = crate::runtime::with_context(bi, &context_id_owned, |ctx_rt| {
        Ok(scp_event_log::checkpoint::CheckpointSnapshot::of(
            &ctx_rt.event_log,
        ))
    })?;
    // The `#active` signer signs through the bounded, key-type-checked call
    // of ADR-049 Decision 7a, so a custody that never answers fails with
    // `SCP-CRYPTO-4062` after `SIGN_TIMEOUT`.
    let checkpoint = crate::actor_wait::block_on_released(py, async {
        let signer = scp_ffi_common::signer::identity_command_signer(custody, key)
            .await
            .map_err(ScpPyError::from)?;
        sign_checkpoint(snapshot, &sender_did, epoch, &signer).await
    })??;

    Ok(PyCheckpoint {
        context_id: checkpoint.context_id,
        sender_did: checkpoint.sender_did.0,
        event_count: checkpoint.event_count,
        merkle_root: encode_hex(&checkpoint.merkle_root),
        epoch: checkpoint.epoch,
        timestamp: checkpoint.timestamp,
        signature: encode_hex(&checkpoint.signature),
    })
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

/// Signs `snapshot` into a checkpoint through `signer`'s bounded sign, and
/// maps a failure to its typed bridge error: a custody failure keeps its
/// custody code (`SCP-CRYPTO-4062` past `SIGN_TIMEOUT`).
async fn sign_checkpoint(
    snapshot: scp_event_log::checkpoint::CheckpointSnapshot,
    sender_did: &scp_did::DID,
    epoch: u64,
    signer: &scp_core::context::actor::CommandSigner,
) -> Result<scp_event_log::checkpoint::ConsistencyCheckpoint, ScpPyError> {
    scp_event_log::checkpoint::generate_checkpoint_from_snapshot(
        snapshot, sender_did, epoch, signer,
    )
    .await
    .map_err(|e| ScpPyError::checkpoint_error(&e))
}

/// Decodes a hex string into a 32-byte hash.
fn decode_hex_hash(hex_str: &str) -> Result<[u8; 32], String> {
    let bytes = hex::decode(hex_str).map_err(|e| format!("hex decode error: {e}"))?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|v: Vec<u8>| format!("expected 32 bytes, got {}", v.len()))?;
    Ok(arr)
}

// ---------------------------------------------------------------------------
// PyScp methods — migrated from #[pyfunction] exports (Phase 4 PR 4, #1549).
// ---------------------------------------------------------------------------

#[pymethods]
impl crate::scp::PyScp {
    /// Queries the context event log.
    ///
    /// Returns actual event data from the `ProtocolRepository` when available,
    /// falling back to a `LogSummary` metadata event when storage is not
    /// initialized or no event payloads have been persisted.
    ///
    /// # Arguments
    ///
    /// * `context_id` -- The ID of the context whose event log to query.
    /// * `filter` -- An optional Python dict with filter parameters:
    ///   - `"event_type"` (str): Filter by event type name.
    ///   - `"actor_did"` (str): Filter by actor DID.
    ///   - `"after_sequence"` (int): Only events after this sequence number.
    ///   - `"before_sequence"` (int): Only events before this sequence number.
    ///   - `"after_timestamp"` (float): Only events after this timestamp.
    ///   - `"before_timestamp"` (float): Only events before this timestamp.
    ///   - `"limit"` (int): Maximum number of events to return.
    ///
    /// # Returns
    ///
    /// A list of [`PyEvent`] objects.
    ///
    /// # Errors
    ///
    /// Raises `ContextError` if the context is not connected to the runtime
    /// or if the query fails.
    ///
    /// See ADR-013 §7 and GitHub issue #303.
    #[pyo3(name = "event_log_query", signature = (context_id, filter=None))]
    pub fn event_log_query(
        &self,
        py: Python<'_>,
        context_id: &str,
        filter: Option<&Bound<'_, PyDict>>,
    ) -> PyResult<Vec<PyEvent>> {
        let bi = &*self.inner;
        event_log_query_impl(bi, py, context_id, filter)
    }

    /// Verifies a claim against the context event log.
    ///
    /// Generates and verifies a Merkle proof for the given claim. Supports
    /// both inclusion proofs (proving an event IS in the log) and absence
    /// proofs (proving an event is NOT in the log).
    ///
    /// # Arguments
    ///
    /// * `context_id` -- The ID of the context whose event log to verify
    ///   against.
    /// * `claim` -- A Python dict describing the claim to verify:
    ///   - `"type"` (str): `"inclusion"` or `"absence"`.
    ///   - `"leaf_index"` (int): For inclusion proofs, the event's position.
    ///   - `"event_hash"` (str): For absence proofs, the hex-encoded hash
    ///     of the event to prove absent.
    ///
    /// # Returns
    ///
    /// A [`PyProof`] with the verification result, proof type, and details.
    ///
    /// # Errors
    ///
    /// Raises `ContextError` if the context is not connected to the runtime
    /// or if the verification fails (empty log, invalid index, etc.).
    ///
    /// See ADR-013 §7.
    #[pyo3(name = "event_log_verify")]
    pub fn event_log_verify(
        &self,
        py: Python<'_>,
        context_id: &str,
        claim: &Bound<'_, PyDict>,
    ) -> PyResult<PyProof> {
        let bi = &*self.inner;
        event_log_verify_impl(bi, py, context_id, claim)
    }

    /// Generates a signed consistency checkpoint from the current event log state.
    ///
    /// Creates a snapshot of the event log's Merkle root and event count, signs it
    /// with the caller's identity key, and returns the checkpoint. Checkpoints
    /// enable equivocation detection: members exchange signed Merkle roots and
    /// compare them to detect relay misbehavior.
    ///
    /// # Arguments
    ///
    /// * `context_id` -- The ID of the context whose event log to checkpoint.
    /// * `identity_did` -- The DID of the identity generating the checkpoint
    ///   (used for signing).
    /// * `epoch` -- The current MLS epoch (pass 0 for Broadcast contexts).
    ///
    /// # Returns
    ///
    /// A [`PyCheckpoint`] containing the signed checkpoint data.
    ///
    /// # Errors
    ///
    /// Raises `ContextError` if the context is not connected to the runtime
    /// or if signing fails. Raises `IdentityError` if the identity is not
    /// found in the registry.
    ///
    /// See ADR-011 acceptance criterion 8 and ADR-030.
    #[pyo3(name = "event_log_checkpoint")]
    pub fn event_log_checkpoint(
        &self,
        py: Python<'_>,
        context_id: &str,
        identity_did: &str,
        epoch: u64,
    ) -> PyResult<PyCheckpoint> {
        let bi = &*self.inner;
        event_log_checkpoint_impl(py, bi, context_id, identity_did, epoch)
    }

    /// Generates a signed consistency checkpoint scoped to a member DID.
    ///
    /// Looks the signing identity up from this instance's identity registry by
    /// DID string, then signs a snapshot of the context event log's Merkle root
    /// and event count. The DID drives both the key-material lookup and the
    /// recorded `sender_did`. This is the canonical "checkpoint by DID" entry
    /// point, mirroring the NAPI bridge's `event_log_checkpoint_by_did`.
    ///
    /// # Arguments
    ///
    /// * `context_id` -- The ID of the context whose event log to checkpoint.
    /// * `did` -- The DID of the member generating the checkpoint. Must be
    ///   present in this instance's identity registry.
    /// * `epoch` -- The current MLS epoch (pass 0 for Broadcast contexts).
    ///
    /// # Returns
    ///
    /// A [`PyCheckpoint`] containing the signed checkpoint data.
    ///
    /// # Errors
    ///
    /// Raises `IdentityError` if `did` is not in the identity registry, or
    /// `ContextError` if the context is not registered or signing fails.
    ///
    /// See ADR-011 acceptance criterion 8 and ADR-030.
    #[pyo3(name = "event_log_checkpoint_by_did")]
    pub fn event_log_checkpoint_by_did(
        &self,
        py: Python<'_>,
        context_id: &str,
        did: &str,
        epoch: u64,
    ) -> PyResult<PyCheckpoint> {
        let bi = &*self.inner;
        event_log_checkpoint_impl(py, bi, context_id, did, epoch)
    }
}

// ---------------------------------------------------------------------------
// Module registration
// ---------------------------------------------------------------------------

/// Registers event log bridge classes on the `_scp_core` module.
///
/// Post-migration (Phase 4 PR 4 sub-slice E), event log operations are
/// exposed as methods on `SCP`. Only the opaque result classes require
/// registration here.
///
/// Called from [`crate::_scp_core`] during module initialization.
///
/// # Errors
///
/// Returns `PyErr` if registration of classes fails.
pub fn register_event_log(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<PyEvent>()?;
    m.add_class::<PyProof>()?;
    m.add_class::<PyCheckpoint>()?;
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod manager_read_tests {
    use super::{event_log_query_impl, event_log_verify_impl};
    use pyo3::Python;
    use std::sync::Arc;

    /// A supervisor log that is not loaded fails the query with the
    /// provider's typed error; the bridge-local log never answers in its
    /// place (spec section 17.3, "Event log write failures"). The log is
    /// released while the context stays registered, so the query reaches the
    /// provider read.
    #[test]
    fn a_released_supervisor_log_fails_the_query() {
        crate::init_runtime().ok();
        pyo3::prepare_freethreaded_python();
        let bi = Arc::new(crate::runtime::PyBridgeInstance::new_py());
        let ctx_id = crate::types::generate_random_id("test-released-log");
        let creator = "did:dht:z6MkReleasedLogCreator";
        crate::runtime::register_context(&bi, &ctx_id, creator, &[]).unwrap();
        let _host = crate::runtime::register_host_custody_for_test(&bi, creator);
        let supervisor = Arc::clone(crate::runtime::supervisor(&bi).unwrap());
        let params = scp_core::context::ContextParams {
            ceiling: vec![scp_core::context::params::Capability::new("messages:read").unwrap()],
            ..scp_core::context::ContextParams::for_test_by(&scp_did::DID::from(creator))
        };
        crate::runtime()
            .unwrap()
            .block_on(supervisor.create_context(
                ctx_id.clone(),
                params,
                scp_did::DID(creator.to_owned()),
                None,
                Vec::new(),
            ))
            .unwrap();

        Python::with_gil(|py| {
            let running = event_log_query_impl(&bi, py, &ctx_id, None);
            assert!(
                running.as_ref().is_ok_and(|events| !events.is_empty()),
                "control: the loaded log answers the query"
            );
            supervisor
                .test_release_event_log(&scp_core::context::state::context_id_to_bytes(&ctx_id))
                .unwrap();
            let message = event_log_query_impl(&bi, py, &ctx_id, None)
                .err()
                .map(|e| e.to_string());
            assert!(
                message.as_deref().is_some_and(|m| m.contains("not loaded")),
                "a released log fails the query with the not-loaded error, got {message:?}"
            );
        });
    }

    /// An inclusion proof covers the supervisor's log: the proof of leaf 0
    /// succeeds while the log is loaded, and once it is released the proof
    /// fails with the provider's typed error instead of proving against the
    /// bridge-local tree (spec section 17.3, "Event log write failures").
    #[test]
    fn a_proof_covers_the_supervisor_log_and_fails_once_released() {
        crate::init_runtime().ok();
        pyo3::prepare_freethreaded_python();
        let bi = Arc::new(crate::runtime::PyBridgeInstance::new_py());
        let ctx_id = crate::types::generate_random_id("test-released-proof");
        let creator = "did:dht:z6MkReleasedProofCreator";
        crate::runtime::register_context(&bi, &ctx_id, creator, &[]).unwrap();
        let _host = crate::runtime::register_host_custody_for_test(&bi, creator);
        let supervisor = Arc::clone(crate::runtime::supervisor(&bi).unwrap());
        let params = scp_core::context::ContextParams {
            ceiling: vec![scp_core::context::params::Capability::new("messages:read").unwrap()],
            ..scp_core::context::ContextParams::for_test_by(&scp_did::DID::from(creator))
        };
        crate::runtime()
            .unwrap()
            .block_on(supervisor.create_context(
                ctx_id.clone(),
                params,
                scp_did::DID(creator.to_owned()),
                None,
                Vec::new(),
            ))
            .unwrap();

        Python::with_gil(|py| {
            use pyo3::types::PyDictMethods as _;
            let claim = pyo3::types::PyDict::new(py);
            claim.set_item("type", "inclusion").unwrap();
            claim.set_item("leaf_index", 0).unwrap();
            let running = event_log_verify_impl(&bi, py, &ctx_id, &claim);
            assert!(
                running.as_ref().is_ok_and(|proof| proof.verified),
                "control: the loaded supervisor log proves leaf 0"
            );
            supervisor
                .test_release_event_log(&scp_core::context::state::context_id_to_bytes(&ctx_id))
                .unwrap();
            let message = event_log_verify_impl(&bi, py, &ctx_id, &claim)
                .err()
                .map(|e| e.to_string());
            assert!(
                message.as_deref().is_some_and(|m| m.contains("not loaded")),
                "a released log fails the proof with the not-loaded error, got {message:?}"
            );
        });
    }
}

#[cfg(test)]
mod checkpoint_sign_tests {
    use super::sign_checkpoint;
    use scp_core::context::actor::{CommandSigner, SIGN_TIMEOUT};
    use scp_crypto::{DynScpSigner, SigAlg, SignFuture};
    use std::sync::Arc;

    /// A signer whose sign never completes, standing in for a custody that
    /// never answers.
    struct StalledSigner;

    impl DynScpSigner for StalledSigner {
        fn algorithm(&self) -> SigAlg {
            SigAlg::Ed25519
        }

        fn public_key(&self) -> Vec<u8> {
            vec![0; 32]
        }

        fn sign_boxed<'a>(&'a self, _digest: &'a [u8; 32]) -> SignFuture<'a> {
            Box::pin(std::future::pending())
        }
    }

    /// The `PyO3` checkpoint fails with `SCP-CRYPTO-4062` once `SIGN_TIMEOUT`
    /// elapses when custody never answers, instead of waiting forever.
    #[tokio::test(start_paused = true)]
    async fn stalled_custody_fails_the_checkpoint_with_4062() {
        let log = scp_event_log::EventLog::new("ctx-pyo3-checkpoint-stall".to_owned());
        let snapshot = scp_event_log::checkpoint::CheckpointSnapshot::of(&log);
        let signer = CommandSigner::new(Arc::new(StalledSigner));
        let started = tokio::time::Instant::now();
        let result =
            sign_checkpoint(snapshot, &scp_did::DID::from("did:dht:alice"), 0, &signer).await;
        assert!(
            matches!(&result, Err(e) if e.to_string().contains("SCP-CRYPTO-4062")),
            "a stalled custody fails the checkpoint with SCP-CRYPTO-4062"
        );
        assert!(started.elapsed() >= SIGN_TIMEOUT);
        assert!(started.elapsed() < SIGN_TIMEOUT + std::time::Duration::from_secs(1));
    }
}
