//! Durable per-context UCAN revocation state shared by all three FFI bridges
//! (`PyO3`, napi-rs, `UniFFI`).
//!
//! # Why this exists
//!
//! Each bridge instance holds a per-context [`RevocationList`] inside
//! [`UcanContextStateCore`](crate::bridge_runtime::UcanContextStateCore). Built
//! fresh on every bridge instance and never read back, a UCAN revoked before a
//! process restart would validate again after it, because the rebuilt bridge
//! instance started with an empty list. This module supplies the durable
//! record the rebuild reads.
//!
//! The record of the UCAN nonces a context has seen is not here: a context
//! keeps one, in its actor's state, which rides the context snapshot, and
//! every bridge gate presents its token to that record (spec 07 §7.2.1;
//! [`crate::ucan_gate`]).
//!
//! No bridge writes the revocation record today. In a context with an MLS
//! group a revocation travels as one Commit that carries a `TokenRevoked` leaf
//! (`07-trust-validation-and-capabilities.md` §7.3.1.1 "With a revocation"),
//! no code builds that Commit yet, and every bridge's `ucan_revoke` refuses
//! with `SCP-PERM-3031` until SCP-055 builds it. The read side still runs at
//! every per-context UCAN-state construction, so a store that holds a record
//! keeps denying the tokens it names.
//!
//! # Mechanism
//!
//! One durable value per context, written through whichever [`Storage`]
//! backend the bridge instance selected (`SCP.with_storage(...)`):
//!
//! | Key | Value | Written by | Read by |
//! |---|---|---|---|
//! | `context/{ctx}/ucan/revocation_list` | serialized [`RevocationList`] | [`persist_revocation_list`]; no bridge calls it until SCP-055 | [`hydrate_core`], at per-context UCAN-state construction |
//!
//! Hydration is monotonic, so calling it twice cannot un-revoke a token: the
//! list merges as a set union ([`RevocationList::merge`] is append-only).
//!
//! # Key namespace and cleanup
//!
//! The key sits under the `context/{context_id}/…` namespace the runtime store
//! layer uses, so `ProtocolRepository::delete_context`'s
//! `delete_prefix("context/{ctx}/")` sweep reclaims it when the context is
//! torn down.
//!
//! # Durability is the backend's property, not this module's
//!
//! A bridge instance configured with `{"type":"in_memory"}` writes the record
//! to the encrypted in-memory adapter, and it dies with the process — that is
//! the honest property of the backend the caller chose (ADR-062 §0, spec §17.6).
//! A bridge instance configured with `{"type":"sqlite", …}` writes it to the
//! same `SQLCipher` database that holds context snapshots and the Merkle event
//! log, and it survives a restart. This module never substitutes one backend
//! for another and never falls back.

use scp_core::crypto::ucan::revoke::RevocationList;
use scp_platform::store_value::{
    from_stored_value_bytes, sanitize_key_component, to_stored_value_bytes,
};
use scp_platform::traits::Storage;

use crate::bridge_runtime::UcanContextStateCore;

/// Failure reading or writing the durable UCAN state. Each bridge maps this
/// onto its own error surface (an `SCP-UCAN-`/`SCP-CTX-` code) at the call site.
#[derive(Debug, thiserror::Error)]
pub enum UcanDurableStateError {
    /// The context id could not form a safe storage key component
    /// (`..`, path separators, NUL — see [`sanitize_key_component`]).
    #[error("invalid context id for UCAN durable-state key: {0}")]
    Key(String),
    /// A durable storage read or write failed.
    #[error("UCAN durable-state storage I/O failed: {0}")]
    Storage(String),
    /// The persisted bytes could not be encoded or decoded.
    #[error("UCAN durable-state value codec failed: {0}")]
    Codec(String),
    /// The caller asked to run the storage future to completion from a
    /// synchronous FFI entry point with nothing to drive it on: either inside a
    /// current-thread tokio runtime, where neither `block_in_place` nor
    /// `Handle::block_on` can run, or outside any runtime with no fallback
    /// handle. Reported rather than risking a panic or a deadlock.
    #[error(
        "cannot run UCAN durable-state storage I/O: the caller is inside a \
         current-thread tokio runtime, or outside any runtime with no bridge \
         runtime to drive it"
    )]
    NoBlockingContext,
}

/// Builds the durable key for a context's UCAN revocation list.
///
/// Format: `context/{context_id}/ucan/revocation_list`.
///
/// # Errors
///
/// Returns [`UcanDurableStateError::Key`] if `context_id` is not a safe key
/// component.
pub fn revocation_list_key(context_id: &str) -> Result<String, UcanDurableStateError> {
    let ctx = sanitize_key_component(context_id)
        .map_err(|e| UcanDurableStateError::Key(e.to_string()))?;
    Ok(format!("context/{ctx}/ucan/revocation_list"))
}

/// Writes the context's revocation list to durable storage.
///
/// No bridge calls this yet: every bridge's `ucan_revoke` refuses with
/// `SCP-PERM-3031` until SCP-055 builds the revocation Commit. A write failure
/// is reported to the caller rather than swallowed.
///
/// # Errors
///
/// Returns [`UcanDurableStateError`] if the key is invalid, the value cannot be
/// encoded, or the storage write fails.
pub async fn persist_revocation_list<S: Storage>(
    storage: &S,
    context_id: &str,
    list: &RevocationList,
) -> Result<(), UcanDurableStateError> {
    let key = revocation_list_key(context_id)?;
    let bytes =
        to_stored_value_bytes(list).map_err(|e| UcanDurableStateError::Codec(e.to_string()))?;
    storage
        .store(&key, &bytes)
        .await
        .map_err(|e| UcanDurableStateError::Storage(e.to_string()))
}

/// Reads the context's revocation list from durable storage.
///
/// Returns `None` when no revocation has ever been persisted for the context.
///
/// # Errors
///
/// Returns [`UcanDurableStateError`] if the key is invalid, the storage read
/// fails, or the persisted bytes cannot be decoded.
pub async fn load_revocation_list<S: Storage>(
    storage: &S,
    context_id: &str,
) -> Result<Option<RevocationList>, UcanDurableStateError> {
    let key = revocation_list_key(context_id)?;
    let Some(bytes) = storage
        .retrieve(&key)
        .await
        .map_err(|e| UcanDurableStateError::Storage(e.to_string()))?
    else {
        return Ok(None);
    };
    let list: RevocationList =
        from_stored_value_bytes(&bytes).map_err(|e| UcanDurableStateError::Codec(e.to_string()))?;
    Ok(Some(list))
}

/// Merges the durable revocation record into a freshly built revocation list.
///
/// [`RevocationList::merge`] is a set union that never un-revokes a token and
/// ignores a list belonging to a different context, so this is safe to call on
/// a list that already holds entries and safe to call more than once.
///
/// # Errors
///
/// Returns [`UcanDurableStateError`] if the storage read fails or the persisted
/// bytes cannot be decoded.
pub async fn hydrate_revocation_list<S: Storage>(
    storage: &S,
    context_id: &str,
    list: &mut RevocationList,
) -> Result<(), UcanDurableStateError> {
    if let Some(persisted) = load_revocation_list(storage, context_id).await? {
        list.merge(&persisted);
    }
    Ok(())
}

/// Rebuilds a bridge instance's per-context UCAN validation state from the
/// durable record.
///
/// Called from the point where each bridge inserts a new
/// [`UcanContextStateCore`] into its per-context registry, which is the point at
/// which a bridge instance first gains the ability to answer a UCAN validation
/// for that context. The list merges rather than replaces, so hydrating a
/// non-empty state cannot lose an in-memory revocation.
///
/// # Errors
///
/// Returns [`UcanDurableStateError`] if the storage read fails or the
/// persisted value cannot be decoded. The caller fails closed: a bridge that
/// cannot read its revocation record must not answer validations as though no
/// token had been revoked.
pub async fn hydrate_core<S: Storage>(
    storage: &S,
    context_id: &str,
    core: &mut UcanContextStateCore,
) -> Result<(), UcanDurableStateError> {
    hydrate_revocation_list(storage, context_id, &mut core.revocation_list).await
}

/// Builds a context's UCAN validation state from the durable record.
///
/// This is the one place a bridge's per-context [`RevocationList`] is
/// constructed: the empty list exists only as the starting point
/// [`hydrate_core`] merges the durable record into, and it never leaves this
/// function unmerged. The event log starts empty, because no bridge persists
/// it.
///
/// # Errors
///
/// Returns [`UcanDurableStateError`] if the storage read fails or the
/// persisted value cannot be decoded. The caller fails closed: a bridge that
/// cannot read its revocation record must not answer validations as though no
/// token had been revoked.
pub async fn load_core<S: Storage>(
    storage: &S,
    context_id: &str,
) -> Result<UcanContextStateCore, UcanDurableStateError> {
    let mut core = UcanContextStateCore {
        revocation_list: RevocationList::new(context_id.to_owned()),
        event_log: scp_event_log::EventLog::new(context_id.to_owned()),
    };
    hydrate_core(storage, context_id, &mut core).await?;
    Ok(core)
}

/// Runs a storage future to completion from a synchronous FFI entry point.
///
/// The three bridges expose synchronous functions that must read or write the
/// durable UCAN state, and `Storage` is an async trait. Which bridging primitive
/// works depends on where the caller runs:
///
/// - Inside a multi-threaded runtime (a napi-rs or `UniFFI` async entry point,
///   or a `PyO3` MCP server task): `block_in_place` moves the current worker off
///   the scheduler first, which is the same sync-to-async bridge
///   `ScpMlsProvider` uses for the sync `OpenMLS` storage trait. `fallback` is
///   not read on this path.
/// - Outside any tokio runtime (a `PyO3` call arriving from a Python thread):
///   `fallback` names the bridge's own runtime and `Runtime::block_on` drives
///   the future on it.
/// - Inside a current-thread runtime: neither primitive is legal, so this
///   returns [`UcanDurableStateError::NoBlockingContext`] and the caller fails
///   closed. The `PyO3` bridge builds a current-thread runtime only when
///   building a multi-threaded one fails.
/// - Outside any tokio runtime with `fallback` set to `None`: there is nothing
///   to drive the future on, so this returns
///   [`UcanDurableStateError::NoBlockingContext`] as well.
///
/// The wait goes through [`crate::bridge_wait::bridge_block_on`], the one
/// thread-blocking primitive the bridges may use
/// (`scripts/check-bridge-block-on.py`).
///
/// # Errors
///
/// Returns [`UcanDurableStateError::NoBlockingContext`] when called from inside
/// a current-thread tokio runtime, or when the caller is outside any runtime and
/// passes no `fallback` runtime.
pub fn block_on_storage<F>(
    fallback: Option<&tokio::runtime::Runtime>,
    fut: F,
) -> Result<F::Output, UcanDurableStateError>
where
    F: std::future::Future,
{
    crate::bridge_wait::bridge_block_on(
        || fallback.ok_or_else(|| "no fallback runtime".to_owned()),
        fut,
    )
    .map_err(|_| UcanDurableStateError::NoBlockingContext)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use scp_platform::in_memory::InMemoryStorage;

    /// A revocation written by one instance must be readable by the next, and
    /// the rebuilt list must report the token as revoked. This is the durable
    /// half of the restart contract at the storage layer.
    #[tokio::test]
    async fn revocation_round_trips_through_storage() {
        let storage = InMemoryStorage::new();
        let mut list = RevocationList::new("ctx-round-trip".to_owned());
        list.revoke("cid-revoked".to_owned());

        persist_revocation_list(&storage, "ctx-round-trip", &list)
            .await
            .expect("persist must succeed");

        let mut rebuilt = RevocationList::new("ctx-round-trip".to_owned());
        assert!(
            !rebuilt.is_revoked("cid-revoked"),
            "a freshly built list must start empty"
        );
        hydrate_revocation_list(&storage, "ctx-round-trip", &mut rebuilt)
            .await
            .expect("hydrate must succeed");
        assert!(
            rebuilt.is_revoked("cid-revoked"),
            "the rebuilt list must report the persisted CID as revoked"
        );
    }

    /// Hydration merges, so an entry the caller already revoked in memory
    /// survives a hydration that does not mention it.
    #[tokio::test]
    async fn hydration_keeps_in_memory_revocations() {
        let storage = InMemoryStorage::new();
        let mut persisted = RevocationList::new("ctx-merge".to_owned());
        persisted.revoke("cid-durable".to_owned());
        persist_revocation_list(&storage, "ctx-merge", &persisted)
            .await
            .unwrap();

        let mut live = RevocationList::new("ctx-merge".to_owned());
        live.revoke("cid-in-memory".to_owned());
        hydrate_revocation_list(&storage, "ctx-merge", &mut live)
            .await
            .unwrap();

        assert!(live.is_revoked("cid-durable"), "durable CID must merge in");
        assert!(
            live.is_revoked("cid-in-memory"),
            "in-memory CID must survive the merge"
        );
    }

    /// Reading a context that never persisted anything leaves the freshly built
    /// state untouched and reports no error.
    #[tokio::test]
    async fn absent_record_leaves_state_empty() {
        let storage = InMemoryStorage::new();
        let mut list = RevocationList::new("ctx-absent".to_owned());
        hydrate_revocation_list(&storage, "ctx-absent", &mut list)
            .await
            .expect("absent record is not an error");
        assert!(list.is_empty(), "absent record must leave the list empty");
    }

    /// The key sits under `context/{ctx}/` so the context-teardown prefix sweep
    /// reclaims it.
    #[test]
    fn keys_live_under_the_context_prefix() {
        assert_eq!(
            revocation_list_key("ctx-a").unwrap(),
            "context/ctx-a/ucan/revocation_list"
        );
    }

    /// A context id that would escape its key namespace is rejected before any
    /// storage call.
    #[test]
    fn traversal_context_id_is_rejected() {
        assert!(matches!(
            revocation_list_key("../escape"),
            Err(UcanDurableStateError::Key(_))
        ));
        assert!(matches!(
            revocation_list_key("a/b"),
            Err(UcanDurableStateError::Key(_))
        ));
    }

    /// `load_core` returns the state a restarted instance answers from: the
    /// persisted revocation is revoked.
    #[tokio::test]
    async fn load_core_rebuilds_revocations() {
        let storage = InMemoryStorage::new();
        let mut list = RevocationList::new("ctx-load".to_owned());
        list.revoke("cid-revoked".to_owned());
        persist_revocation_list(&storage, "ctx-load", &list)
            .await
            .expect("persist must succeed");

        let core = load_core(&storage, "ctx-load")
            .await
            .expect("load must succeed");
        assert!(core.revocation_list.is_revoked("cid-revoked"));
    }

    /// A revocation record that cannot be decoded fails the load with a typed
    /// error; it never yields an empty list.
    #[tokio::test]
    async fn load_core_refuses_an_undecodable_record() {
        use scp_platform::Storage as _;
        let storage = InMemoryStorage::new();
        storage
            .store(
                &revocation_list_key("ctx-corrupt").unwrap(),
                b"not a stored value",
            )
            .await
            .expect("raw store must succeed");

        let result = load_core(&storage, "ctx-corrupt").await;
        assert!(
            matches!(result, Err(UcanDurableStateError::Codec(_))),
            "an undecodable record must refuse the load"
        );
    }
}
