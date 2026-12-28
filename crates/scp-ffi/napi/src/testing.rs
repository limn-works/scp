//! Full-stack E2E testing module for the NAPI bridge.
//!
//! Exposes `FullStackNetwork` and `FullStackNode` from `scp-testing` as NAPI
//! classes so TypeScript tests can prove real encrypt-decrypt roundtrips
//! through the entire protocol stack (MLS + sender keys + `ContextManager`).
//!
//! Feature-gated behind `testing` -- never compiled into
//! production builds.

use scp_ffi_common::error_codes as codes;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use napi::bindgen_prelude::Buffer;
use napi_derive::napi;
use scp_core::context::{Capability, ContextHandle, ContextMode, ContextParams};
use scp_testing::fullstack::{FullStackNetwork, FullStackNode};

use crate::error::ScpNapiError;
use crate::runtime::NapiBridgeInstance;

// ---------------------------------------------------------------------------
// Shared network
// ---------------------------------------------------------------------------
//
// The shared `FullStackNetwork` lives in a process-global slot owned by
// THIS module, NOT on `NapiBridgeInstance`. The test harness needs the
// network to survive across the default bridge's lifecycle: individual
// TypeScript test files exercise `scpShutdown`, which transitions the
// default `NapiBridgeInstance` into a permanent-shutdown state. If the
// test network lived on the default bridge, any test file that ran
// after a shutdown-exercising file would see
// `"default bridge instance has been permanently shut down"` and fail.
//
// A module-local `OnceLock<Mutex<Option<FullStackNetwork>>>` is simpler
// AND sufficient: fullstack nodes are feature-gated behind
// `testing`, only ever reached from the test harness,
// and the `KeyExchange` they share is unrelated to bridge-instance
// lifecycle (no handle-affinity, no shutdown hooks). Resetting the
// network between runs still works via `fullstack_reset_network`.
// ---------------------------------------------------------------------------

/// Per-bridge-instance implementation of `with_network`.
///
/// All nodes created via `fullstack_create_node_on` on the same instance
/// share the same `KeyExchange` so Welcome messages and sender keys can be
/// exchanged between them.
fn with_network_on<F, R>(bi: &NapiBridgeInstance, f: F) -> R
where
    F: FnOnce(&FullStackNetwork) -> R,
{
    let mut guard = bi
        .network()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let network = guard.get_or_insert_with(FullStackNetwork::new);
    f(network)
}

// ---------------------------------------------------------------------------
// NapiFullStackNode -- opaque JS class wrapping FullStackNode
// ---------------------------------------------------------------------------

/// Opaque handle to a full-stack test node with real MLS crypto.
///
/// Each node has its own `ContextManager` backed by `E2eCryptoProvider`
/// (real MLS + sender keys) with a shared `KeyExchange` for coordinating
/// Welcome messages and sender keys between nodes.
#[napi]
pub struct NapiFullStackNode {
    /// The underlying Rust `FullStackNode`.
    inner: FullStackNode,
    /// Stored context handles, keyed by context ID string.
    handles: Mutex<HashMap<String, ContextHandle>>,
    /// `NapiBridgeInstance` id that minted this node.
    pub(crate) instance_id: u64,
}

#[napi]
impl NapiFullStackNode {
    /// Returns this node's DID string.
    #[napi(getter)]
    pub fn did(&self) -> String {
        self.inner.did.to_string()
    }
}

// ---------------------------------------------------------------------------
// Exported NAPI functions
// ---------------------------------------------------------------------------

/// Per-bridge-instance implementation of `fullstack_create_node`.
///
/// All nodes created via this helper on the same `NapiBridgeInstance`
/// share a single `FullStackNetwork` (and therefore a single
/// `KeyExchange`), enabling Welcome message and sender key exchange
/// between them.
pub(crate) fn fullstack_create_node_on(bi: &NapiBridgeInstance, did: String) -> NapiFullStackNode {
    let instance_id = bi.instance_id();
    with_network_on(bi, |network| {
        let node = network.create_node(&did);
        NapiFullStackNode {
            inner: node,
            handles: Mutex::new(HashMap::new()),
            instance_id,
        }
    })
}

/// Per-bridge-instance implementation of `fullstack_reset_network`.
///
/// Drops this instance's `FullStackNetwork` (and all nodes / state it
/// owns). Call between test suites to prevent cross-test state leakage.
pub(crate) fn fullstack_reset_network_on(bi: &NapiBridgeInstance) {
    let mut guard = bi
        .network()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    *guard = None;
}

/// Per-bridge-instance implementation of [`Scp::fullstack_create_context`](crate::scp::Scp::fullstack_create_context).
///
/// Enforces per-instance handle affinity: the supplied `node` must have
/// been minted by the same [`NapiBridgeInstance`] `bi` (see ADR-048).
/// A `NapiFullStackNode` from another `SCP` instance would otherwise
/// silently operate against the wrong bridge's shared `KeyExchange`.
pub(crate) fn fullstack_create_context_on(
    bi: &NapiBridgeInstance,
    node: &NapiFullStackNode,
    context_id: String,
    ceiling_json: String,
) -> napi::Result<String> {
    crate::napi_check_handle!(&bi.core, node);
    let ceiling_obj: serde_json::Value = serde_json::from_str(&ceiling_json).map_err(|e| {
        napi::Error::from(ScpNapiError::Validation {
            message: format!("invalid ceiling JSON: {e}"),
            code: codes::VALID_7050.to_owned(),
        })
    })?;

    let ceiling = ceiling_obj
        .get("ceiling")
        .and_then(|v| v.as_array())
        .map_or_else(
            || {
                vec![
                    Capability::MessagesRead,
                    Capability::MessagesWrite,
                    Capability::RoleAssign,
                    Capability::MemberInvite,
                    Capability::MemberRemove,
                    Capability::ContextClose,
                ]
            },
            |arr| {
                arr.iter()
                    .filter_map(|v| v.as_str())
                    .filter_map(Capability::new)
                    .collect::<Vec<_>>()
            },
        );

    let params = ContextParams {
        mode: ContextMode::Encrypted,
        ceiling,
        // The node creates, so its policy names the node as admin (spec 05
        // §5.13.3).
        ..ContextParams::for_test_by(&node.inner.did)
    };

    // Testing feature; FullStackNode signs with in-process custody, so no
    // host callback waits on this thread.
    let handle =
        crate::block_on_shared(node.inner.create_context(&context_id, params))?.map_err(|e| {
            napi::Error::from(ScpNapiError::Context {
                message: format!("failed to create context: {e}"),
                code: codes::CTX_2050.to_owned(),
            })
        })?;

    // Store the handle so subsequent operations can retrieve it.
    {
        let mut handles = node
            .handles
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        handles.insert(context_id.clone(), handle);
    }

    Ok(context_id)
}

/// Per-bridge-instance implementation of [`Scp::fullstack_add_member`](crate::scp::Scp::fullstack_add_member).
pub(crate) fn fullstack_add_member_on(
    bi: &NapiBridgeInstance,
    node: &NapiFullStackNode,
    context_id: String,
    member_did: String,
) -> napi::Result<()> {
    crate::napi_check_handle!(&bi.core, node);

    let handle = {
        let handles = node
            .handles
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        handles.get(&context_id).cloned().ok_or_else(|| {
            napi::Error::from(ScpNapiError::Context {
                message: format!("context '{context_id}' not found in node's handles"),
                code: codes::CTX_2051.to_owned(),
            })
        })?
    };

    // Testing feature; FullStackNode signs with in-process custody, so no
    // host callback waits on this thread.
    crate::block_on_shared(node.inner.add_member(&handle, &member_did))?.map_err(|e| {
        napi::Error::from(ScpNapiError::Crypto {
            message: format!("failed to add member: {e}"),
            code: codes::CRYPTO_4050.to_owned(),
        })
    })
}

/// Per-bridge-instance implementation of [`Scp::fullstack_join_from_welcome`](crate::scp::Scp::fullstack_join_from_welcome).
///
/// The joiner opens the creator-signed, HPKE-sealed invitation under its
/// #active split custody and stands up a live, send-capable per-context ACTOR
/// via `Supervisor::spawn_actor_from_welcome` (ADR-049 §9 2F-residual). It
/// installs the joined MLS group and picks up the inviter-minted access keys +
/// HPKE-sealed sender-key distribution. The joiner IS now a registered,
/// send-capable participant — a subsequent `fullstack_send_message` on a
/// Welcome-joined node succeeds (bidirectional).
pub(crate) fn fullstack_join_from_welcome_on(
    bi: &NapiBridgeInstance,
    node: &NapiFullStackNode,
    context_id: String,
) -> napi::Result<()> {
    crate::napi_check_handle!(&bi.core, node);
    // ADR-056: key the shared crypto under the canonical digest via the
    // chokepoint, never the raw routing primitive (which double-hashes a real
    // 64-hex id and would diverge from the creator's deposit slot).
    let ctx_bytes = scp_core::context::state::context_id_to_bytes(&context_id);

    // The joiner reserves its own KeyPackage, the creator's `invite_member`
    // seals the Welcome, and `spawn_actor_from_welcome` opens it under split
    // custody, installs the joined group, and registers a live actor. The
    // returned `ContextHandle` is stored in the node's handle map so a
    // subsequent `fullstack_send_message` on this joiner resolves it — the
    // joiner is now a bidirectional, send-capable participant.
    // Testing feature; FullStackNode signs with in-process custody, so no
    // host callback waits on this thread.
    let handle = crate::block_on_shared(node.inner.join_from_welcome(&context_id, &ctx_bytes))?
        .map_err(|e| {
            napi::Error::from(ScpNapiError::Crypto {
                message: format!("failed to join from Welcome: {e}"),
                code: codes::CRYPTO_4051.to_owned(),
            })
        })?;
    node.handles
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(context_id, handle);
    Ok(())
}

/// Per-bridge-instance implementation of [`Scp::fullstack_sync_sender_keys`](crate::scp::Scp::fullstack_sync_sender_keys).
///
/// ADR-049 PR-7 (SCP-CRYPTOMOVE-001): sender keys are no longer shuffled by an
/// explicit provider `distribute` / `pickup`. The inviter's in-actor MLS add
/// pushes its MLS-wrapped sender key onto the transport during
/// `fullstack_add_member`, and the joiner ingests it through the REAL actor
/// receive path during `fullstack_join_from_welcome` — so both nodes can
/// encrypt and decrypt each other's traffic by the time they finish joining,
/// with no manual key shuffle.
///
/// This call is retained as a no-op beyond the per-instance handle-affinity
/// guard so existing harness scripts and the ADR-048 handle-affinity
/// conformance test keep a stable API surface.
pub(crate) fn fullstack_sync_sender_keys_on(
    bi: &NapiBridgeInstance,
    node_a: &NapiFullStackNode,
    node_b: &NapiFullStackNode,
    _context_id: String,
) -> napi::Result<()> {
    // Both nodes must have been minted by this bridge — mixing nodes
    // from two different `SCP` instances would cross-wire the shared
    // `KeyExchange` used for sender key distribution.
    crate::napi_check_handle!(&bi.core, node_a, node_b);
    Ok(())
}

/// Per-bridge-instance implementation of [`Scp::fullstack_send_message`](crate::scp::Scp::fullstack_send_message).
pub(crate) fn fullstack_send_message_on(
    bi: &NapiBridgeInstance,
    node: &NapiFullStackNode,
    context_id: String,
    payload: Buffer,
) -> napi::Result<Buffer> {
    crate::napi_check_handle!(&bi.core, node);

    let handle = {
        let handles = node
            .handles
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        handles.get(&context_id).cloned().ok_or_else(|| {
            napi::Error::from(ScpNapiError::Context {
                message: format!("context '{context_id}' not found in node's handles"),
                code: codes::CTX_2052.to_owned(),
            })
        })?
    };

    // Testing feature; FullStackNode signs with in-process custody, so no
    // host callback waits on this thread.
    crate::block_on_shared(node.inner.send_message(&handle, &payload))?.map_err(|e| {
        napi::Error::from(ScpNapiError::Crypto {
            message: format!("failed to send message: {e}"),
            code: codes::CRYPTO_4052.to_owned(),
        })
    })?;

    // Retrieve the captured ciphertext from the transport.
    let sent = node.inner.take_sent_ciphertexts();
    if sent.is_empty() {
        return Err(napi::Error::from(ScpNapiError::Crypto {
            message: "no ciphertext captured after send".to_owned(),
            code: codes::CRYPTO_4053.to_owned(),
        }));
    }
    // §9.10.4: an encrypted send fans the SAME MLS ciphertext out to each peer's
    // per-member pseudonym routing ID, so a multi-member context captures one
    // entry per peer. The inner encrypted blob is identical across them and
    // decryption ignores the outer routing ID, so any captured entry is a valid
    // ciphertext that every member can decrypt. Return the first.
    Ok(Buffer::from(sent[0].1.clone()))
}

/// Per-bridge-instance implementation of [`Scp::fullstack_decrypt_message`](crate::scp::Scp::fullstack_decrypt_message).
pub(crate) fn fullstack_decrypt_message_on(
    bi: &NapiBridgeInstance,
    node: &NapiFullStackNode,
    context_id: String,
    ciphertext: Buffer,
    sender_did: String,
) -> napi::Result<Buffer> {
    crate::napi_check_handle!(&bi.core, node);
    // ADR-056: key decryption under the canonical digest via the chokepoint,
    // never the raw routing primitive.
    let ctx_bytes = scp_core::context::state::context_id_to_bytes(&context_id);
    // Testing feature; FullStackNode signs with in-process custody, so no
    // host callback waits on this thread.
    let plaintext = crate::block_on_shared(node.inner.decrypt_message(
        &context_id,
        &ctx_bytes,
        &ciphertext,
        &sender_did,
    ))?
    .map_err(|e| {
        napi::Error::from(ScpNapiError::Crypto {
            message: format!("failed to decrypt message: {e}"),
            code: codes::CRYPTO_4054.to_owned(),
        })
    })?;

    Ok(Buffer::from(plaintext))
}

/// Per-bridge-instance implementation of [`Scp::fullstack_remove_member`](crate::scp::Scp::fullstack_remove_member).
pub(crate) fn fullstack_remove_member_on(
    bi: &NapiBridgeInstance,
    node: &NapiFullStackNode,
    context_id: String,
    member_did: String,
) -> napi::Result<()> {
    crate::napi_check_handle!(&bi.core, node);

    let handle = {
        let handles = node
            .handles
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        handles.get(&context_id).cloned().ok_or_else(|| {
            napi::Error::from(ScpNapiError::Context {
                message: format!("context '{context_id}' not found in node's handles"),
                code: codes::CTX_2053.to_owned(),
            })
        })?
    };

    // Testing feature; FullStackNode signs with in-process custody, so no
    // host callback waits on this thread.
    crate::block_on_shared(node.inner.manager.leave_context(
        handle.context_id(),
        &node.inner.did,
        &scp_did::DID::from(member_did.as_str()),
    ))?
    .map_err(|e| {
        napi::Error::from(ScpNapiError::Context {
            message: format!("failed to remove member: {e}"),
            code: codes::CTX_2054.to_owned(),
        })
    })?;

    // Drain transport buffer: leave_context produces MLS Commit +
    // sender key rotation distributions. If not drained, the next
    // fullstack_send_message would see >1 ciphertext and fail the
    // single-ciphertext assertion.
    let _ = node.inner.take_sent_ciphertexts();

    Ok(())
}

/// Per-bridge-instance implementation of [`Scp::fullstack_seed_peer_pseudonym`](crate::scp::Scp::fullstack_seed_peer_pseudonym).
///
/// Test-only: seeds a peer's per-context pseudonym routing ID (§9.10.4) into
/// this node's `Supervisor`, simulating a delivered `PseudonymAnnouncement` so
/// multi-member encrypted sends do not fail closed with `SCP-CTX-2095`.
/// Mirrors the runtime `Supervisor::seed_peer_pseudonym` test helper.
pub(crate) fn fullstack_seed_peer_pseudonym_on(
    bi: &NapiBridgeInstance,
    node: &NapiFullStackNode,
    context_id: String,
    peer_did: String,
    pseudonym: Buffer,
) -> napi::Result<()> {
    crate::napi_check_handle!(&bi.core, node);

    let pseudonym_bytes: &[u8] = &pseudonym;
    if pseudonym_bytes.len() != 32 {
        return Err(napi::Error::from(ScpNapiError::Context {
            message: format!(
                "pseudonym must be exactly 32 bytes, got {}",
                pseudonym_bytes.len()
            ),
            code: codes::CTX_2095.to_owned(),
        }));
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(pseudonym_bytes);

    // Testing feature; FullStackNode signs with in-process custody, so no
    // host callback waits on this thread.
    crate::block_on_shared(node.inner.manager.seed_peer_pseudonym(
        &context_id,
        scp_did::DID::from(peer_did.as_str()),
        arr,
    ))?
    .map_err(|e| {
        napi::Error::from(ScpNapiError::Context {
            message: format!("failed to seed peer pseudonym: {e}"),
            code: codes::CTX_2095.to_owned(),
        })
    })?;

    Ok(())
}

// ---------------------------------------------------------------------------
// Pseudonym custody test hooks (§9.10.4)
// ---------------------------------------------------------------------------

/// Test-only handle over one callback custody adapter built from a JS provider.
///
/// TypeScript tests reach the adapter through it: the context and epoch it
/// forwards to the host, the routing id it computes from the host's pseudonym
/// point, the `SCP-IDENT-1055` rejection of a bad point, and the mapping of
/// each host failure to a typed error.
#[napi]
pub struct TestingCallbackCustody {
    /// The handle's state, shared with every clone an in-flight async export
    /// owns. An async export clones the handle on the JS thread before it spawns its
    /// future, so the future never reads the JS-owned object, which the host
    /// may finalize while the future runs (persistence spec §17.6).
    shared: Arc<TestingCallbackCustodyShared>,
}

impl Clone for TestingCallbackCustody {
    /// Shares the state; the state's own `Drop` runs once, when the last
    /// clone drops.
    fn clone(&self) -> Self {
        Self {
            shared: Arc::clone(&self.shared),
        }
    }
}

impl std::ops::Deref for TestingCallbackCustody {
    type Target = TestingCallbackCustodyShared;

    fn deref(&self) -> &TestingCallbackCustodyShared {
        &self.shared
    }
}

impl TestingCallbackCustody {
    /// Wraps freshly built handle state.
    fn from_shared(shared: TestingCallbackCustodyShared) -> Self {
        Self {
            shared: Arc::new(shared),
        }
    }
}

/// The state of a [`TestingCallbackCustody`].
pub struct TestingCallbackCustodyShared {
    /// The live adapter; `None` once [`reopen`](TestingCallbackCustody::reopen) closed it.
    inner: std::sync::Mutex<Option<std::sync::Arc<crate::custody::NapiCallbackKeyCustody>>>,
    /// The storage the adapter's records live in, and the namespace table
    /// they open through, shared with every adapter `reopen` builds.
    storage: std::sync::Arc<scp_platform::in_memory::InMemoryStorage>,
    table: scp_ffi_common::custody_namespace::CustodyNamespaces,
}

/// The one namespace every adapter of a fixture opens.
const FIXTURE_NAMESPACE: [u8; 16] = [0; 16];

/// The error a closed fixture adapter answers.
fn closed_adapter() -> napi::Error {
    napi::Error::from(ScpNapiError::Identity {
        message: "this testing adapter was closed by reopen".to_owned(),
        code: scp_ffi_common::error_codes::IDENT_1008.to_owned(),
    })
}

/// The error production reports for a custody failure outside derivation:
/// the bridge's `From<PlatformError>`, which codes it with
/// [`custody_failure_code`](scp_core::error_codes::custody_failure_code).
fn custody_err(e: scp_platform::PlatformError) -> napi::Error {
    napi::Error::from(ScpNapiError::from(e))
}

impl TestingCallbackCustody {
    /// An adapter over `host` and `records`, which `table` holds live.
    fn holding(
        host: crate::custody::CallbackTsfns,
        records: scp_ffi_common::callback_custody::CustodyRecords,
        storage: std::sync::Arc<scp_platform::in_memory::InMemoryStorage>,
        table: scp_ffi_common::custody_namespace::CustodyNamespaces,
    ) -> Self {
        Self::from_shared(TestingCallbackCustodyShared {
            inner: std::sync::Mutex::new(Some(std::sync::Arc::new(
                crate::custody::CallbackAdapter::over(
                    host,
                    scp_ffi_common::callback_custody::CallbackKeyRegistry::recorded(records),
                ),
            ))),
            storage,
            table,
        })
    }

    /// The live adapter.
    ///
    /// # Errors
    ///
    /// `SCP-IDENT-1008` once [`reopen`](Self::reopen) closed this adapter.
    fn adapter(&self) -> napi::Result<std::sync::Arc<crate::custody::NapiCallbackKeyCustody>> {
        self.inner
            .lock()
            .map_err(|_| closed_adapter())?
            .as_ref()
            .map(std::sync::Arc::clone)
            .ok_or_else(closed_adapter)
    }
}

fn testing_handle(key_id: &str) -> napi::Result<scp_platform::KeyHandle> {
    scp_ffi_common::custody_parse::parse_handle("testing", key_id).map_err(custody_err)
}

// Each `#[napi]` method below that carries `js_name` and calls a method of
// the plain `impl` block after this one is that method's JS entry point: it
// clones what the call reads on the JS thread, checks the handles it was
// passed, and returns `env.spawn_future` over a future that owns the
// clones, so the future never reads an object the host finalizes at exit
// (persistence spec §17.6).
#[napi]
impl TestingCallbackCustody {
    /// Wraps `provider` in a fresh callback custody adapter.
    ///
    /// # Errors
    ///
    /// A `napi::Error` if a callback cannot become a threadsafe function.
    #[napi(constructor)]
    pub fn new(provider: crate::custody::NapiKeyCustodyProvider) -> napi::Result<Self> {
        // Records in a fresh in-memory store under a table of their own, as
        // production keeps them in the instance storage (spec §17.3).
        let host = crate::custody::CallbackTsfns::from_provider(provider)?;
        let storage = std::sync::Arc::new(scp_platform::in_memory::InMemoryStorage::new());
        let (table, records) = scp_ffi_common::callback_custody::CustodyRecords::open_alone(
            std::sync::Arc::clone(&storage),
            FIXTURE_NAMESPACE,
        );
        Ok(Self::holding(host, records, storage, table))
    }

    /// Closes this adapter and opens a new one around `provider` over the
    /// same custody records, through the same namespace table, as
    /// `identityLoadWithCustody` rebuilds an identity's adapter over the
    /// namespace its stored entry holds (spec §17.3). The new adapter caches no key, so its first use
    /// of a recorded key asks `provider.getPublicKey` and checks the answer
    /// against the record. Only a recorded key resolves, so a test mints its
    /// keys through an adapter first. This adapter answers `SCP-IDENT-1008`
    /// afterwards.
    ///
    /// # Errors
    ///
    /// A `napi::Error` if a callback cannot become a threadsafe function;
    /// `SCP-IDENT-1008` when this adapter is already closed, or while a call
    /// on it still holds its records; that refusal leaves this adapter open.
    #[napi]
    pub fn reopen(&self, provider: crate::custody::NapiKeyCustodyProvider) -> napi::Result<Self> {
        let host = crate::custody::CallbackTsfns::from_provider(provider)?;
        let mut slot = self.inner.lock().map_err(|_| closed_adapter())?;
        scp_ffi_common::callback_custody::close_for_reopen(&mut slot).map_err(|refusal| {
            napi::Error::from(ScpNapiError::Identity {
                message: refusal.to_string(),
                code: scp_ffi_common::error_codes::IDENT_1008.to_owned(),
            })
        })?;
        let records = scp_ffi_common::callback_custody::CustodyRecords::reopen(
            &self.table,
            std::sync::Arc::clone(&self.storage),
            FIXTURE_NAMESPACE,
        )
        .map_err(|e| custody_err(scp_platform::PlatformError::from(e)))?;
        Ok(Self::holding(
            host,
            records,
            std::sync::Arc::clone(&self.storage),
            self.table.clone(),
        ))
    }

    /// The JS entry point of [`Self::run_generate_keypair`].
    #[napi(js_name = "generateKeypair")]
    pub fn generate_keypair<'env>(
        &self,
        env: &'env napi::Env,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, String>> {
        let this = self.clone();
        env.spawn_future(async move { this.run_generate_keypair().await })
    }

    /// The JS entry point of [`Self::run_generate_operational_keypair`].
    #[napi(js_name = "generateOperationalKeypair")]
    pub fn generate_operational_keypair<'env>(
        &self,
        env: &'env napi::Env,
        key_type: crate::custody::NapiCustodyKeyType,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, String>> {
        let this = self.clone();
        env.spawn_future(async move { this.run_generate_operational_keypair(key_type).await })
    }

    /// The JS entry point of [`Self::run_derive_pseudonym`].
    #[napi(js_name = "derivePseudonym")]
    pub fn derive_pseudonym<'env>(
        &self,
        env: &'env napi::Env,
        identity_key_id: String,
        context_id: String,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, Buffer>> {
        let this = self.clone();
        env.spawn_future(
            async move { this.run_derive_pseudonym(identity_key_id, context_id).await },
        )
    }

    /// The JS entry point of [`Self::run_derive_rotatable_pseudonym`].
    #[napi(js_name = "deriveRotatablePseudonym")]
    pub fn derive_rotatable_pseudonym<'env>(
        &self,
        env: &'env napi::Env,
        identity_key_id: String,
        context_id: String,
        epoch: napi::bindgen_prelude::BigInt,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, Buffer>> {
        let this = self.clone();
        env.spawn_future(async move {
            this.run_derive_rotatable_pseudonym(identity_key_id, context_id, epoch)
                .await
        })
    }

    /// The JS entry point of [`Self::run_sign`].
    #[napi(js_name = "sign")]
    pub fn sign<'env>(
        &self,
        env: &'env napi::Env,
        key_id: String,
        data: Buffer,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, Buffer>> {
        let this = self.clone();
        env.spawn_future(async move { this.run_sign(key_id, data).await })
    }

    /// The JS entry point of [`Self::run_sign_composite`].
    #[napi(js_name = "signComposite")]
    pub fn sign_composite<'env>(
        &self,
        env: &'env napi::Env,
        key_id: String,
        message: Buffer,
        context: String,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, Buffer>> {
        let this = self.clone();
        env.spawn_future(async move { this.run_sign_composite(key_id, message, context).await })
    }

    /// The JS entry point of [`Self::run_decapsulate`].
    #[napi(js_name = "decapsulate")]
    pub fn decapsulate<'env>(
        &self,
        env: &'env napi::Env,
        key_id: String,
        enc: Buffer,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, Buffer>> {
        let this = self.clone();
        env.spawn_future(async move { this.run_decapsulate(key_id, enc).await })
    }

    /// The JS entry point of [`Self::run_destroy_key`].
    #[napi(js_name = "destroyKey")]
    pub fn destroy_key<'env>(
        &self,
        env: &'env napi::Env,
        key_id: String,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, ()>> {
        let this = self.clone();
        env.spawn_future(async move { this.run_destroy_key(key_id).await })
    }
}

impl TestingCallbackCustody {
    /// Generates an Ed25519 identity key through the provider.
    ///
    /// # Errors
    ///
    /// The code [`custody_failure_code`](scp_core::error_codes::custody_failure_code)
    /// assigns to the custody error, as production reports it.
    pub async fn run_generate_keypair(&self) -> napi::Result<String> {
        use scp_platform::KeyCustody;
        self.adapter()?
            .generate_identity_keypair()
            .await
            .map(|h| h.id().to_string())
            .map_err(custody_err)
    }

    /// Generates an operational key of `key_type` through the provider, as
    /// `KeyCustody::generate_keypair` does in production.
    ///
    /// # Errors
    ///
    /// The code [`custody_failure_code`](scp_core::error_codes::custody_failure_code)
    /// assigns to the custody error, as production reports it.
    pub async fn run_generate_operational_keypair(
        &self,
        key_type: crate::custody::NapiCustodyKeyType,
    ) -> napi::Result<String> {
        use scp_platform::KeyCustody;
        self.adapter()?
            .generate_keypair(key_type.into())
            .await
            .map(|h| h.id().to_string())
            .map_err(custody_err)
    }

    /// Derives the v1 pseudonym of `identity_key_id` in `context_id` and
    /// returns its 32-byte routing id, the value production puts on the
    /// routing axis (§9.10.4).
    ///
    /// # Errors
    ///
    /// The adapter's custody error coded as production derivation reports it,
    /// by [`custody_failure_code`](scp_core::error_codes::custody_failure_code).
    pub async fn run_derive_pseudonym(
        &self,
        identity_key_id: String,
        context_id: String,
    ) -> napi::Result<Buffer> {
        use scp_platform::KeyCustody;
        let identity = testing_handle(&identity_key_id)?;
        let pseudonym = self
            .adapter()?
            .derive_pseudonym(&identity, context_id.as_bytes())
            .await
            .map_err(|e| napi::Error::from(crate::context::pseudonym_derivation_failed(&e)))?;
        Ok(Buffer::from(pseudonym.routing_id().to_vec()))
    }

    /// Derives the v2 (rotatable) pseudonym of `identity_key_id` in
    /// `context_id` at `epoch` (§9.10.4.1) and returns its 32-byte routing id.
    ///
    /// # Errors
    ///
    /// `SCP-VALID-7001` for an `epoch` that is negative or does not fit in a
    /// `u64`; otherwise the adapter's custody error coded as production
    /// derivation reports it (as for `derivePseudonym`).
    pub async fn run_derive_rotatable_pseudonym(
        &self,
        identity_key_id: String,
        context_id: String,
        epoch: napi::bindgen_prelude::BigInt,
    ) -> napi::Result<Buffer> {
        use scp_platform::KeyCustody;
        let identity = testing_handle(&identity_key_id)?;
        let epoch = crate::economy::amount_u64_from_bigint(&epoch, "epoch")?;
        let pseudonym = self
            .adapter()?
            .derive_rotatable_pseudonym(&identity, context_id.as_bytes(), epoch)
            .await
            .map_err(|e| napi::Error::from(crate::context::pseudonym_derivation_failed(&e)))?;
        Ok(Buffer::from(pseudonym.routing_id().to_vec()))
    }

    /// Signs `data` with the Ed25519 key `key_id` through the adapter's
    /// `sign`.
    ///
    /// # Errors
    ///
    /// The code [`custody_failure_code`](scp_core::error_codes::custody_failure_code)
    /// assigns to the custody error, as production reports it.
    pub async fn run_sign(&self, key_id: String, data: Buffer) -> napi::Result<Buffer> {
        use scp_platform::KeyCustody;
        let key = testing_handle(&key_id)?;
        self.adapter()?
            .sign(&key, &data)
            .await
            .map(|signature| Buffer::from(signature.as_bytes().to_vec()))
            .map_err(custody_err)
    }

    /// Signs the whole `message` with the composite key `key_id` under the
    /// §9.5 context string `context` through the adapter's `sign_composite`,
    /// and returns the 4,732-byte signature field that verified under the
    /// key.
    ///
    /// # Errors
    ///
    /// The code [`custody_failure_code`](scp_core::error_codes::custody_failure_code)
    /// assigns to the custody error, as production reports it, which
    /// includes a context string §9.5 does not register.
    pub async fn run_sign_composite(
        &self,
        key_id: String,
        message: Buffer,
        context: String,
    ) -> napi::Result<Buffer> {
        use scp_platform::KeyCustody;
        let key = testing_handle(&key_id)?;
        let context =
            scp_ffi_common::callback_custody::signature_context(&context).map_err(custody_err)?;
        self.adapter()?
            .sign_composite(&key, &message, context)
            .await
            .map(|signature| Buffer::from(signature.as_bytes().to_vec()))
            .map_err(custody_err)
    }

    /// Runs the adapter's `decapsulate` for `key_id` over `enc` and returns
    /// the 32-byte KEM shared secret the bridge read from the host.
    ///
    /// `enc` reaches the adapter unchanged, so the adapter's own check of its
    /// length and P-384 part is the one that runs.
    ///
    /// # Errors
    ///
    /// The code
    /// [`custody_failure_code`](scp_core::error_codes::custody_failure_code)
    /// assigns to the custody error, as production reports it.
    pub async fn run_decapsulate(&self, key_id: String, enc: Buffer) -> napi::Result<Buffer> {
        use scp_platform::KeyCustody;
        let key = testing_handle(&key_id)?;
        self.adapter()?
            .decapsulate(&key, &enc)
            .await
            .map(|shared| Buffer::from(shared.as_bytes().to_vec()))
            .map_err(custody_err)
    }

    /// Destroys `key_id` through the adapter.
    ///
    /// # Errors
    ///
    /// The code [`custody_failure_code`](scp_core::error_codes::custody_failure_code)
    /// assigns to the custody error, as production reports it.
    pub async fn run_destroy_key(&self, key_id: String) -> napi::Result<()> {
        use scp_platform::KeyCustody;
        let key = testing_handle(&key_id)?;
        self.adapter()?.destroy_key(&key).await.map_err(custody_err)
    }
}

// ---------------------------------------------------------------------------
// Two-instance receive seams
// ---------------------------------------------------------------------------
//
// A test that needs one SCP instance to receive exactly what another sent
// captures the sender's context payloads and delivers them to the receiver's
// actor itself, the way a relay subscription would, without a relay.

/// The payloads an instance's supervisor has sent to its contexts, oldest
/// first, from [`Scp::testing_capture_context_sends`](crate::scp::Scp::testing_capture_context_sends).
#[napi]
pub struct NapiContextSendCapture {
    sent: scp_core::context::supervisor::ContextSendCapture,
}

#[napi]
impl NapiContextSendCapture {
    /// Returns every payload captured since the last call and clears them.
    #[napi]
    pub fn take(&self) -> Vec<Buffer> {
        self.sent.take().into_iter().map(Buffer::from).collect()
    }
}

/// Per-bridge-instance implementation of [`Scp::testing_capture_context_sends`](crate::scp::Scp::testing_capture_context_sends).
///
/// # Errors
///
/// `SCP-CTX-2000` when `bi` already has a supervisor, whose transport this
/// cannot replace.
pub(crate) fn capture_context_sends_on(
    bi: &NapiBridgeInstance,
    local_did: &str,
) -> napi::Result<NapiContextSendCapture> {
    if bi.core.has_supervisor() {
        return Err(napi::Error::from(ScpNapiError::Context {
            message: "a supervisor is already attached; capture its sends before the first \
                      context operation"
                .to_owned(),
            code: codes::CTX_2000.to_owned(),
        }));
    }
    let sent = scp_core::context::supervisor::ContextSendCapture::default();
    crate::runtime::init_supervisor_with_transport_for_test(bi, local_did, sent.transport());
    // A missing storage backend attaches nothing; report it here rather than
    // at the first context call.
    crate::runtime::supervisor(bi)?;
    Ok(NapiContextSendCapture { sent })
}

/// Test seam: makes `memberDid`, which joined `contextId` on `joiner` from a
/// Welcome, a receiving member there, with the access key `inviter` minted.
///
/// A free function rather than an `Scp` method because it takes two
/// instances.
///
/// # Errors
///
/// A context error when either supervisor is missing, `inviter` holds no key
/// for `memberDid`, or an actor refuses.
pub async fn run_testing_admit_joined_member(
    joiner: &crate::scp::Scp,
    inviter: &crate::scp::Scp,
    context_id: String,
    member_did: String,
) -> napi::Result<()> {
    admit_joined_member_on(&joiner.inner, &inviter.inner, context_id, member_did).await
}

/// The JS entry point of [`run_testing_admit_joined_member`].
///
/// Clones what the call reads on the JS thread and spawns a future that
/// owns the clones, so the future never reads an object the host
/// finalizes at exit (persistence spec §17.6).
#[napi(js_name = "testingAdmitJoinedMember")]
pub fn testing_admit_joined_member<'env>(
    env: &'env napi::Env,
    joiner: &crate::scp::Scp,
    inviter: &crate::scp::Scp,
    context_id: String,
    member_did: String,
) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, ()>> {
    let joiner = joiner.clone();
    let inviter = inviter.clone();
    env.spawn_future(async move {
        run_testing_admit_joined_member(&joiner, &inviter, context_id, member_did).await
    })
}

/// Implementation of [`run_testing_admit_joined_member`], through
/// `Supervisor::test_admit_joined_member`, which says why no production path
/// does this yet.
///
/// # Errors
///
/// A context error when either supervisor is missing, the inviter holds no
/// access key for `member_did`, or an actor refuses.
pub(crate) async fn admit_joined_member_on(
    bi: &NapiBridgeInstance,
    inviter: &NapiBridgeInstance,
    context_id: String,
    member_did: String,
) -> napi::Result<()> {
    let member_sup = Arc::clone(crate::runtime::supervisor(bi)?);
    let inviter_sup = Arc::clone(crate::runtime::supervisor(inviter)?);
    member_sup
        .test_admit_joined_member(&inviter_sup, &context_id, &member_did)
        .await
        .map_err(|e| {
            napi::Error::from(ScpNapiError::Context {
                message: e.to_string(),
                code: codes::CTX_2000.to_owned(),
            })
        })
}

/// What one [`Scp::testing_deliver_incoming`](crate::scp::Scp::testing_deliver_incoming)
/// payload did: exactly one of `outcome` and `error` is set.
#[napi(object)]
pub struct NapiDeliveryResult {
    /// `"application"`, `"heartbeat"` or `"handled"`.
    pub outcome: Option<String>,
    /// The decrypted plaintext when `outcome` is `"application"`.
    pub plaintext: Option<Buffer>,
    /// The actor's refusal, rendered.
    pub error: Option<String>,
}

/// Per-bridge-instance implementation of [`Scp::testing_deliver_incoming`](crate::scp::Scp::testing_deliver_incoming).
///
/// Hands each payload, in order, to `context_id`'s actor through
/// `Supervisor::test_deliver_incoming` (the production
/// `MessagingCommand::DeliverIncoming`, the path a relay subscription takes)
/// and awaits each reply on the runtime.
///
/// # Errors
///
/// A context error when the supervisor is missing, the actor is gone, or it
/// drops a reply. A payload the actor refuses is a result, not an error.
pub(crate) async fn deliver_incoming_on(
    bi: &NapiBridgeInstance,
    context_id: String,
    payloads: Vec<Buffer>,
) -> napi::Result<Vec<NapiDeliveryResult>> {
    use scp_core::context::actor::commands::DeliverOutcome;
    let sup = Arc::clone(crate::runtime::supervisor(bi)?);
    let mut results = Vec::with_capacity(payloads.len());
    for payload in payloads {
        let reply = sup
            .test_deliver_incoming(&context_id, payload.to_vec())
            .await
            .map_err(|e| napi::Error::from_reason(e.to_string()))?;
        results.push(match reply {
            Ok(DeliverOutcome::Application((plaintext, _sender))) => NapiDeliveryResult {
                outcome: Some("application".to_owned()),
                plaintext: Some(Buffer::from(plaintext)),
                error: None,
            },
            Ok(DeliverOutcome::Heartbeat) => NapiDeliveryResult {
                outcome: Some("heartbeat".to_owned()),
                plaintext: None,
                error: None,
            },
            Ok(DeliverOutcome::Handled) => NapiDeliveryResult {
                outcome: Some("handled".to_owned()),
                plaintext: None,
                error: None,
            },
            Err(e) => NapiDeliveryResult {
                outcome: None,
                plaintext: None,
                error: Some(e.to_string()),
            },
        });
    }
    Ok(results)
}
