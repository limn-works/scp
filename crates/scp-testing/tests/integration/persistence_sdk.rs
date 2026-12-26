//! Phase 4 PR 3 — end-to-end persistence lifecycle tests.
//!
//! These tests exercise the SQLite-backed persistence path that the FFI
//! bridges (`StorageConfig::Sqlite { path, key }`) compose internally.
//! They bypass the FFI free-function façade (which is wired to the
//! default in-memory bridge instance and cannot be re-targeted at a
//! caller-owned `Scp` handle until the PR 4+ migration surfaces context
//! methods on `Scp`) and drive the underlying machinery directly:
//!
//! - [`scp_platform::sqlite::SqliteStorage`] — `SQLCipher` on-disk backend.
//! - [`scp_core::store::ProtocolRepository`] — typed domain layer.
//! - [`scp_core::store::context::ProtocolRepositoryContextBridge`] — the
//!   `ContextPersistence` implementation the FFI layer attaches to
//!   `CoreFields::persistence`.
//! - [`scp_core::context::supervisor::Supervisor::with_providers`] — the
//!   exact wiring point used by `UniffiBridgeInstance::with_storage_uniffi`
//!   and its `PyO3`/NAPI siblings (see `crates/scp-ffi/**/runtime.rs`).
//!   ADR-049 §15 deleted the legacy `ContextManager` builder; tests
//!   now compose providers directly through `Supervisor::with_providers`.
//!
//! Issues exercised:
//! - #1491 (SQLite-backed persistence through the FFI).
//! - #1260 (persistence threaded through `CoreFields` via shared `Arc`).
//! - #1342 (no `FfiBridgeCrypto` — real `ContextManager` with DID).
//! - #1678 (multi-URL reconnect; see `multi_relay.rs` for transport side).
//!
//! Run:
//! ```sh
//! cargo test -p scp-testing --test persistence_sdk --features sqlite
//! ```

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    clippy::significant_drop_tightening
)]

#[cfg(feature = "sqlite")]
use std::sync::Arc;

#[cfg(feature = "sqlite")]
use scp_core::context::builder::NotConfiguredTransportProvider;
#[cfg(feature = "sqlite")]
use scp_core::context::governance::KeyResolver;
#[cfg(feature = "sqlite")]
use scp_core::context::providers::MerkleEventLogProvider;
#[cfg(feature = "sqlite")]
use scp_core::context::supervisor::Supervisor;
#[cfg(feature = "sqlite")]
use scp_core::context::{
    Capability, ContextMode, ContextParams, ContextState, context_id_bytes, context_routing_id,
};
#[cfg(feature = "sqlite")]
use scp_core::crypto::mls::provider::NodeMlsFactory;
#[cfg(feature = "sqlite")]
use scp_core::crypto::mls::storage_adapter::{OpenMlsStorageAdapter, SpawnBlockingStorageAdapter};
#[cfg(feature = "sqlite")]
use scp_core::store::ProtocolRepository;
#[cfg(feature = "sqlite")]
use scp_core::store::context::ProtocolRepositoryContextBridge;
#[cfg(feature = "sqlite")]
use scp_did::DID;
#[cfg(feature = "sqlite")]
use scp_platform::in_memory::InMemoryStorage;

#[cfg(feature = "sqlite")]
use scp_platform::sqlite::SqliteStorage;
#[cfg(feature = "sqlite")]
use scp_platform::traits::Storage as _;

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

#[cfg(feature = "sqlite")]
const ALICE_DID: &str = "did:dht:z6MkPersistAliceAliceAliceAliceAliceAliceAlic";
#[cfg(feature = "sqlite")]
const BOB_DID: &str = "did:dht:z6MkPersistBobBobBobBobBobBobBobBobBobBobBob";

/// 32-byte raw encryption key used by `SQLCipher`. The specific value does
/// not matter for these tests as long as it is stable across the two
/// open calls that simulate process restart.
#[cfg(feature = "sqlite")]
const SQLITE_KEY: [u8; 32] = [0x42; 32];

/// Permissive resolver that returns `None` for every DID.
///
/// Governance signature verification is out of scope for persistence
/// lifecycle — we only need the `ContextManager` to be constructible.
#[cfg(feature = "sqlite")]
fn permissive_key_resolver() -> KeyResolver {
    Arc::new(|_did: &DID, _kid: scp_did::SigningKeyId| None)
}

/// Returns `ContextParams` for an encrypted context with the capability
/// ceiling needed to create a context, send messages, and add members, whose
/// single admin is the creator Alice.
#[cfg(feature = "sqlite")]
fn encrypted_params() -> ContextParams {
    ContextParams {
        mode: ContextMode::Encrypted,
        ceiling: vec![
            Capability::MessagesRead,
            Capability::MessagesWrite,
            Capability::RoleAssign,
            Capability::MemberInvite,
            Capability::MemberRemove,
            Capability::ContextClose,
        ],
        ..ContextParams::for_test_by(&DID::from(ALICE_DID))
    }
}

// ---------------------------------------------------------------------------
// AC1: SQLite file is created on first open and populated after flush
// ---------------------------------------------------------------------------

/// Opening `SqliteStorage` at a fresh directory creates `scp.db`.
///
/// The FFI bridges rely on this side effect so the caller can observe
/// persistence at the filesystem level (mobile app bundle diagnostics,
/// backup tooling, etc.).
#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sqlite_storage_creates_database_file() {
    let tmpdir = tempfile::tempdir().unwrap();
    let db_path = tmpdir.path().join("scp.db");
    assert!(
        !db_path.exists(),
        "scp.db must not exist before SqliteStorage::new"
    );

    let storage = SqliteStorage::new(
        &scp_sqlite_pools::ConnectionFence::new().expect("the connection fence should construct"),
        tmpdir.path(),
        &SQLITE_KEY,
    )
    .unwrap();

    assert!(
        db_path.exists(),
        "SqliteStorage::new must create scp.db at {}",
        db_path.display()
    );

    // Opening the same path with the same key must succeed (schema is
    // idempotent — `CREATE TABLE IF NOT EXISTS`).
    drop(storage);
    let _reopened = SqliteStorage::new(
        &scp_sqlite_pools::ConnectionFence::new().expect("the connection fence should construct"),
        tmpdir.path(),
        &SQLITE_KEY,
    )
    .unwrap();
}

/// Opening the same path with a different key must fail.
///
/// This guards against a silent downgrade where a caller passing the
/// wrong key would otherwise get a fresh empty database. `SQLCipher`
/// rejects the pragma / schema query when the key is wrong; we verify
/// the error surfaces.
#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sqlite_storage_rejects_mismatched_key() {
    let tmpdir = tempfile::tempdir().unwrap();
    let storage = SqliteStorage::new(
        &scp_sqlite_pools::ConnectionFence::new().expect("the connection fence should construct"),
        tmpdir.path(),
        &SQLITE_KEY,
    )
    .unwrap();
    drop(storage);

    let wrong_key = [0x11; 32];
    let result = SqliteStorage::new(
        &scp_sqlite_pools::ConnectionFence::new().expect("the connection fence should construct"),
        tmpdir.path(),
        &wrong_key,
    );
    assert!(
        result.is_err(),
        "SqliteStorage::new with wrong key must fail, not silently return a fresh DB"
    );
}

// ---------------------------------------------------------------------------
// AC2: Supervisor::with_providers + SqliteStorage persists state
// ---------------------------------------------------------------------------

/// Builds a `Supervisor` wired through a `SqliteStorage` on disk, then
/// verifies that creating a context + registering the creator DID writes
/// rows visible in the `ProtocolRepository` membership list.
///
/// This mirrors the exact wiring the FFI bridges use when
/// `StorageConfig::Sqlite` is selected:
/// `SqliteStorage::new(dir, key)` → `ProtocolRepository::new(Arc<SqliteStorage>)`
/// → `ProtocolRepositoryContextBridge::new(repo)` → attached to a
/// `Supervisor` via `Supervisor::with_providers(.., persistence, .., scp_core::context::domain_handlers())`.
/// ADR-049 §15 deleted `ContextManager`; the bridges and tests now
/// compose providers directly through this constructor.
#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn context_create_persists_membership_to_sqlite() {
    let tmpdir = tempfile::tempdir().unwrap();

    // Open ONE SqliteStorage and share it between the supervisor (via
    // the persistence bridge) and the verification side by wrapping in
    // Arc. The bridge owns its repo, so we open the DB twice here —
    // acceptable because both connections share SQLCipher state on the
    // same file.
    let alice = DID::from(ALICE_DID);
    let ctx_id = "ctx-persist-create";

    // Phase 1: create + flush.
    {
        let storage = SqliteStorage::new(
            &scp_sqlite_pools::ConnectionFence::new()
                .expect("the connection fence should construct"),
            tmpdir.path(),
            &SQLITE_KEY,
        )
        .unwrap();
        let repo = Arc::new(ProtocolRepository::new(storage));
        let persistence = Box::new(ProtocolRepositoryContextBridge::new(Arc::clone(&repo)));

        // ADR-049 §15 — `Supervisor::with_providers` replaces the
        // deleted `ContextManager::builder().storage(..).build()` chain.
        let manager = Supervisor::with_providers(
            Arc::new(NodeMlsFactory::new(
                ALICE_DID.to_owned(),
                std::sync::Arc::new(scp_clock::SystemClock),
            )),
            Box::new(NotConfiguredTransportProvider),
            Box::new(MerkleEventLogProvider::new()),
            permissive_key_resolver(),
            Some(persistence),
            None,
            None,
            None,
            // ADR-049 storage-foundation: `with_providers` now requires an
            // `mls_storage` adapter. These tests assert on the `ProtocolRepository`
            // snapshot (membership/state), not MLS-group reload, so an in-memory
            // MLS storage backend is sufficient and keeps the SQLCipher advisory
            // lock on `scp.db` held by the persistence repo undisturbed.
            Arc::new(SpawnBlockingStorageAdapter::new(Arc::new(
                InMemoryStorage::new(),
            ))) as Arc<dyn OpenMlsStorageAdapter>,
            scp_core::context::domain_handlers(),
        );

        manager.register_local_did(alice.clone()).await;
        let handle = manager
            .create_context(
                ctx_id.to_owned(),
                encrypted_params(),
                alice.clone(),
                None,
                Vec::new(),
            )
            .await
            .expect("context_create must succeed with sqlite-backed persistence");
        assert_eq!(handle.state(), ContextState::Active);
        // Flush snapshots, then drain the supervisor so no task still holds
        // the store when this block drops it (ADR-049 Decision 16).
        manager.flush_all_contexts().await.unwrap();
        manager.shutdown_all_contexts().await;
    }

    // Phase 2: reopen same path, inspect the persisted ContextSnapshot.
    //
    // `create_context` → `persist_context_snapshot` → `store_full_snapshot`
    // writes to `context/{ctx}/full_snapshot`. The per-member
    // `store_membership` / `load_membership` helpers on `ProtocolRepository`
    // use a different key (`context/{ctx}/membership/{did}`) and are not
    // exercised by `ContextManager`'s snapshot path — we assert against
    // the snapshot.
    {
        let storage = SqliteStorage::new(
            &scp_sqlite_pools::ConnectionFence::new()
                .expect("the connection fence should construct"),
            tmpdir.path(),
            &SQLITE_KEY,
        )
        .unwrap();
        let repo = ProtocolRepository::new(storage);
        let snapshot = repo
            .load_full_snapshot(ctx_id)
            .await
            .expect("load_full_snapshot must succeed")
            .expect("ContextSnapshot must be persisted for ctx-persist-create");
        assert_eq!(snapshot.context_id, ctx_id);
        assert_eq!(snapshot.state, ContextState::Active);
        let alice_info = snapshot
            .membership
            .get(alice.as_ref())
            .expect("alice must be in the persisted membership");
        assert_eq!(
            alice_info.role_name, "admin",
            "creator must be persisted with admin role"
        );
    }
}

// ---------------------------------------------------------------------------
// AC3: Full lifecycle roundtrip — create → send → drop manager → reopen → restore
// ---------------------------------------------------------------------------

/// Full suspend/kill/restore/resume semantics at the `Supervisor`
/// layer — the machinery the FFI `suspend()` + `resume()` compose.
///
/// Steps:
/// 1. Open SqliteStorage#1 at tmpdir, build supervisor with persistence.
/// 2. Register Alice's local DID, create context, send one message.
/// 3. `flush_all_contexts` — persists the snapshot.
/// 4. Drop the supervisor (simulates process exit / `Scp::shutdown`).
/// 5. Open SqliteStorage#2 at the SAME path with the SAME key.
/// 6. Build a fresh supervisor with persistence pointing at the new
///    storage. Call `restore_all_contexts` — this is what
///    `BridgeInstanceCore::resume` invokes through
///    `CoreFields::restore_all_persisted_contexts`.
/// 7. Verify membership survived and the context handle is restored.
///
/// The new supervisor uses a NEW `NodeMlsFactory`, so the MLS group
/// itself does not survive (`OpenMLS` key material lives in the provider,
/// and this test does not exercise the MLS crypto-state snapshot blob that
/// persists it, persistence spec §17.9.1). This test asserts what
/// #1491 actually persists: the `ContextSnapshot` (membership, roles,
/// sender-key metadata, governance state) via `ProtocolRepository`.
#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn full_lifecycle_suspend_restore_roundtrip() {
    let tmpdir = tempfile::tempdir().unwrap();
    let alice = DID::from(ALICE_DID);
    let bob = DID::from(BOB_DID);
    let ctx_id = "ctx-persist-lifecycle";

    // ---- Phase 1: First "process" creates state and flushes. ----
    {
        let storage = SqliteStorage::new(
            &scp_sqlite_pools::ConnectionFence::new()
                .expect("the connection fence should construct"),
            tmpdir.path(),
            &SQLITE_KEY,
        )
        .unwrap();
        let repo = Arc::new(ProtocolRepository::new(storage));
        let persistence = Box::new(ProtocolRepositoryContextBridge::new(Arc::clone(&repo)));

        // ADR-049 §15 — `Supervisor::with_providers` replaces the
        // deleted `ContextManager::builder().storage(..).build()` chain.
        let manager = Supervisor::with_providers(
            Arc::new(NodeMlsFactory::new(
                ALICE_DID.to_owned(),
                std::sync::Arc::new(scp_clock::SystemClock),
            )),
            Box::new(NotConfiguredTransportProvider),
            Box::new(MerkleEventLogProvider::new()),
            permissive_key_resolver(),
            Some(persistence),
            None,
            None,
            None,
            // ADR-049 storage-foundation: `with_providers` now requires an
            // `mls_storage` adapter. These tests assert on the `ProtocolRepository`
            // snapshot (membership/state), not MLS-group reload, so an in-memory
            // MLS storage backend is sufficient and keeps the SQLCipher advisory
            // lock on `scp.db` held by the persistence repo undisturbed.
            Arc::new(SpawnBlockingStorageAdapter::new(Arc::new(
                InMemoryStorage::new(),
            ))) as Arc<dyn OpenMlsStorageAdapter>,
            scp_core::context::domain_handlers(),
        );

        manager.register_local_did(alice.clone()).await;
        let _handle = manager
            .create_context(
                ctx_id.to_owned(),
                encrypted_params(),
                alice.clone(),
                None,
                Vec::new(),
            )
            .await
            .expect("context_create must succeed");

        // Exercise the routing-id surface so derived state (if any) is
        // observable even in a no-transport manager.
        let _ = context_routing_id(ctx_id);
        let _ = context_id_bytes(ctx_id);

        // Flush to SQLite, then drain the supervisor before dropping —
        // mirrors `CoreFields::shutdown_core_async`, which flushes and then
        // waits for every supervisor task before the store closes
        // (ADR-049 Decision 16).
        manager.flush_all_contexts().await.unwrap();
        manager.shutdown_all_contexts().await;
    }

    // ---- Phase 2: Reopen the same database in a second "process". ----
    let storage = SqliteStorage::new(
        &scp_sqlite_pools::ConnectionFence::new().expect("the connection fence should construct"),
        tmpdir.path(),
        &SQLITE_KEY,
    )
    .unwrap();

    // Sanity: the persisted snapshot should be readable through
    // `ProtocolRepository` without going through `ContextManager` first.
    {
        let repo = ProtocolRepository::new(storage);
        let persisted = repo.load_full_snapshot(ctx_id).await.unwrap();
        assert!(
            persisted.is_some(),
            "ContextSnapshot must persist to SQLite after flush_all_contexts"
        );
        let snap = persisted.unwrap();
        assert!(
            snap.membership.count() > 0,
            "persisted snapshot must carry the membership list"
        );
        assert!(
            snap.membership.members().any(|m| m.did == alice),
            "creator must be in the persisted membership list"
        );
    }

    // ---- Phase 3: Build a fresh supervisor + persistence + call restore. ----
    let storage2 = SqliteStorage::new(
        &scp_sqlite_pools::ConnectionFence::new().expect("the connection fence should construct"),
        tmpdir.path(),
        &SQLITE_KEY,
    )
    .unwrap();
    let repo2 = Arc::new(ProtocolRepository::new(storage2));
    let persistence = Box::new(ProtocolRepositoryContextBridge::new(Arc::clone(&repo2)));

    // ADR-049 §15 — `Supervisor::with_providers` replaces the
    // deleted `ContextManager::with_persistence(..)` constructor.
    let manager2 = Supervisor::with_providers(
        Arc::new(NodeMlsFactory::new(
            ALICE_DID.to_owned(),
            std::sync::Arc::new(scp_clock::SystemClock),
        )),
        Box::new(NotConfiguredTransportProvider),
        Box::new(MerkleEventLogProvider::new()),
        permissive_key_resolver(),
        Some(persistence),
        None,
        None,
        None,
        // ADR-049 storage-foundation: `with_providers` now requires an
        // `mls_storage` adapter. These tests assert on the `ProtocolRepository`
        // snapshot (membership/state), not MLS-group reload, so an in-memory
        // MLS storage backend is sufficient and keeps the SQLCipher advisory
        // lock on `scp.db` held by the persistence repo undisturbed.
        Arc::new(SpawnBlockingStorageAdapter::new(Arc::new(
            InMemoryStorage::new(),
        ))) as Arc<dyn OpenMlsStorageAdapter>,
        scp_core::context::domain_handlers(),
    );

    manager2.register_local_did(alice.clone()).await;
    // Route through the production startup entry (`restore_on_startup` =
    // restore THEN saga-journal replay). The bare `restore_all_contexts` leg is
    // `pub(crate)` (restore-implies-replay seal); cross-crate callers must use
    // this combined entry. Replay over this manager's `NoOpSagaJournal` (wired
    // by `with_providers`) is a no-op — no saga is ever started here — so the
    // restore semantics this test asserts on are preserved.
    let restored = manager2
        .restore_on_startup()
        .await
        .expect("restore_on_startup must succeed against sqlite-backed repo");
    assert!(
        restored.iter().any(|id| id == ctx_id),
        "restore_on_startup must return the previously-persisted context id, got {restored:?}"
    );

    // ---- Phase 4: Verify state survived. ----
    assert!(
        manager2.is_member(ctx_id, &alice.0).await,
        "Alice's membership must survive the restart"
    );
    assert_eq!(
        manager2.member_count(ctx_id).await,
        Some(1),
        "member_count must be accurate after restore"
    );
    assert!(
        !manager2.is_member(ctx_id, &bob.0).await,
        "Bob was never added, must not appear in restored membership"
    );
}

// ---------------------------------------------------------------------------
// ADR-048 Consequences; spec §17.6, One Opener per Durable Directory: drain,
// then close, then reopen the same directory on the first attempt
// ---------------------------------------------------------------------------

/// Builds a supervisor whose persistence writes through `storage`, the same
/// shared handle a `StorageConfig::Sqlite` bridge instance holds.
#[cfg(feature = "sqlite")]
fn supervisor_over(storage: Arc<SqliteStorage>) -> Arc<Supervisor> {
    let repo = Arc::new(ProtocolRepository::new(storage));
    Supervisor::with_providers(
        Arc::new(NodeMlsFactory::new(
            ALICE_DID.to_owned(),
            std::sync::Arc::new(scp_clock::SystemClock),
        )),
        Box::new(NotConfiguredTransportProvider),
        Box::new(MerkleEventLogProvider::new()),
        permissive_key_resolver(),
        Some(Box::new(ProtocolRepositoryContextBridge::new(repo))),
        None,
        None,
        None,
        Arc::new(SpawnBlockingStorageAdapter::new(Arc::new(
            InMemoryStorage::new(),
        ))) as Arc<dyn OpenMlsStorageAdapter>,
        scp_core::context::domain_handlers(),
    )
}

/// A store reopens on the first try, with no retry, once its owner has
/// drained the supervisor (ADR-048 Consequences; spec §17.6, One Opener per
/// Durable Directory).
///
/// Two ways out of a "process" are checked:
/// 1. Shut down and drop the supervisor. No task may still hold the store,
///    so the owner's handle is the last one, and dropping it releases the
///    advisory lock.
/// 2. Shut down, then call `SqliteStorage::close` while handles still exist.
///    The lock goes with the connection, the directory reopens, and the old
///    handle refuses every later operation with `StorageClosed`.
#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn close_then_reopen_same_path_is_deterministic() {
    let tmpdir = tempfile::tempdir().unwrap();
    let alice = DID::from(ALICE_DID);

    // ---- Process 1: the owner's drop releases the store. ----
    let storage = Arc::new(
        SqliteStorage::new(
            &scp_sqlite_pools::ConnectionFence::new()
                .expect("the connection fence should construct"),
            tmpdir.path(),
            &SQLITE_KEY,
        )
        .unwrap(),
    );
    {
        let manager = supervisor_over(Arc::clone(&storage));
        manager.register_local_did(alice.clone()).await;
        manager
            .create_context(
                "ctx-reopen-drop".to_owned(),
                encrypted_params(),
                alice.clone(),
                None,
                Vec::new(),
            )
            .await
            .unwrap();
        manager.flush_all_contexts().await.unwrap();
        manager.shutdown_all_contexts().await;
    }
    assert_eq!(
        Arc::strong_count(&storage),
        1,
        "after shutdown and the owner's drop, no supervisor task may still hold the store"
    );
    drop(storage);

    // ---- Process 2: first-try reopen, then explicit close. ----
    let storage = Arc::new(
        SqliteStorage::new(
            &scp_sqlite_pools::ConnectionFence::new()
                .expect("the connection fence should construct"),
            tmpdir.path(),
            &SQLITE_KEY,
        )
        .expect("the first reopen after a drained shutdown must succeed"),
    );
    let manager = supervisor_over(Arc::clone(&storage));
    manager.register_local_did(alice.clone()).await;
    manager
        .create_context(
            "ctx-reopen-close".to_owned(),
            encrypted_params(),
            alice.clone(),
            None,
            Vec::new(),
        )
        .await
        .unwrap();
    manager.flush_all_contexts().await.unwrap();
    manager.shutdown_all_contexts().await;
    storage
        .close()
        .expect("close releases the connection and the lock");

    // ---- Process 3: first-try reopen while the old handles still exist. ----
    let reopened = SqliteStorage::new(
        &scp_sqlite_pools::ConnectionFence::new().expect("the connection fence should construct"),
        tmpdir.path(),
        &SQLITE_KEY,
    )
    .expect("the first reopen after close must succeed while old handles exist");
    assert!(
        matches!(
            storage
                .retrieve("context/ctx-reopen-close/full_snapshot")
                .await,
            Err(scp_platform::PlatformError::StorageClosed)
        ),
        "the closed handle must refuse every later operation"
    );
    let repo = ProtocolRepository::new(reopened);
    for ctx_id in ["ctx-reopen-drop", "ctx-reopen-close"] {
        assert!(
            repo.load_full_snapshot(ctx_id).await.unwrap().is_some(),
            "{ctx_id} must be persisted and readable after the reopen"
        );
    }
    drop(manager);
}

// ---------------------------------------------------------------------------
// AC4: FFI bridge surface — `UniffiBridgeInstance::with_storage_uniffi`
// compiles + constructs (#1549 PR 1/PR 3 plumbing).
// ---------------------------------------------------------------------------
//
// Full end-to-end context_create → context_send → suspend → restore
// through a user-owned `Scp` FFI handle is blocked on #1687 (migrate
// the free-function facade onto `SCP` instance methods). Until #1687
// lands, `context_create` etc. resolve against the default global
// `UniffiBridgeInstance` (in-memory), not a caller's
// `Scp::with_storage(Sqlite)` instance. The test below is therefore
// ignored with a clear rationale rather than faked.
#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "end-to-end FFI lifecycle through user-owned Scp + context methods \
            is blocked on #1687 (migrate free-function facade onto SCP instance \
            methods). Until that lands, context_create / context_send / \
            register_local_did resolve against the process-global default \
            bridge, not the caller-owned Scp; scp-testing has no dep on \
            scp-ffi-uniffi to avoid a workspace cycle. The underlying machinery \
            (SqliteStorage + ProtocolRepository + ContextManager) is exercised \
            by the tests above."]
async fn ffi_scp_with_sqlite_full_lifecycle() {
    // Placeholder: this test will be implemented in the PR that moves
    // context_create / context_send / register_local_did / suspend /
    // resume onto the `#[derive(uniffi::Object)] Scp` / `#[napi] Scp`
    // instance methods. At that point:
    //   let tmpdir = tempfile::tempdir().unwrap();
    //   let scp = Scp::with_storage(StorageConfig::Sqlite { path: ..., key: ... });
    //   let identity = scp.identity_create("in_memory").await.unwrap();
    //   scp.register_local_did(identity.did()).await.unwrap();
    //   let ctx = scp.context_create(identity, params).await.unwrap();
    //   scp.context_send(ctx, b"hello").await.unwrap();
    //   scp.suspend().unwrap();
    //   drop(scp);
    //   let scp2 = Scp::with_storage(StorageConfig::Sqlite { path, key });
    //   scp2.register_local_did(identity.did()).await.unwrap();
    //   scp2.resume().await.unwrap();
    //   assert!(scp2.context_is_member(ctx.id(), identity.did()).await);
    //   scp2.context_send(ctx, b"world").await.unwrap();
    panic!("ignored — see #[ignore] reason above");
}
