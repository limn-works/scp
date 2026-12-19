//! `#[napi] Scp` class — the caller-owned SCP instance exposed to TypeScript.
//!
//! `SCP` (exposed to TS as `SCP`) is the top-level SDK-facing handle that
//! owns a `NapiBridgeInstance` — which in turn owns the `Supervisor`,
//! transport, and bridge-specific registries.
//!
//! Phase 4 PR 4 (#1549, ADR-048) completed the migration: the
//! free-function façade and the process-wide default bridge that
//! backed it were deleted. Every entry point now flows through a
//! caller-owned `Scp` whose handles are stamped with its
//! `instance_id`, and cross-instance handle misuse is rejected by the
//! inline `CoreFields::check_handle` call.
//!
//! See #1549 Phase 4 remainder plan and ADR-048.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use napi::Env;
use napi::Error as NapiError;
use napi_derive::napi;
use scp_ffi_common::bridge_instance::{
    BridgeInstanceCore as _, ShutdownError, ShutdownOutcome, SuspendError, SuspendFailureClass,
    classify_suspend_failure, sdk_shutdown_result,
};
use scp_ffi_common::error_codes as codes;
use scp_identity::DidMethod as _;

// `Buffer` is used unconditionally by the §5.4.5 streaming-outlet pure-wrapper
// methods (`outletStreamVerifyChunkSignature` /
// `outletStreamComputeCaveatsBinding` / `outletStreamPollNext`) as well as the
// in-memory-custody-gated full-stack test methods; production `identity_create`
// uses the fully-qualified path for its `testing_seed` arg.
use napi::bindgen_prelude::Buffer;

use crate::context::{
    NapiAssetEntry, NapiBatchPublishResult, NapiContextHandle, NapiEvaluationResult,
    NapiInviteMemberOutcome, NapiKeyPackageReservation, NapiMessage, NapiPublishResult,
    NapiSealedInvitation,
};
use crate::error::ScpNapiError;
use crate::event_log::{NapiCheckpoint, NapiEvent, NapiProof};
use crate::identity::NapiIdentity;
use crate::mcp::{
    NapiAllowlistState, NapiMcpClientHandle, NapiMcpInvokeResult, NapiMcpServerConfig,
    NapiMcpServerHandle, NapiMcpToolInfo,
};
use crate::outlets::{NapiOutletDefinition, NapiOutletVerificationResult};
use crate::runtime::{NapiBridgeInstance, SqliteKeyMaterial, StorageConfig};
#[cfg(feature = "server")]
use crate::server::{NapiNodeHandle, NapiRelayHandle};
use crate::sync::NapiSyncPolicy;
#[cfg(feature = "testing")]
use crate::testing::NapiFullStackNode;
use crate::transport::{NapiReliabilityScore, NapiTransportManager, NapiTransportStatus};
use crate::trust::{NapiAttestationVerificationResult, NapiChallengeRequest, NapiTrustScoreResult};
use crate::ucan::NapiUcanToken;

/// The SCP instance — a caller-owned handle that wraps a
/// `NapiBridgeInstance`.
///
/// # JS usage
///
/// ```js
/// import { SCP } from '@limn-works/scp-ts-napi';
///
/// // Storage selection is required — there is no default (spec §17.6).
/// const scp = new SCP('{"type":"in_memory"}'); // explicit dev/test storage
/// await scp.shutdown(5n);                       // async graceful shutdown
/// ```
///
/// Phase 4 PR 4 (#1549, ADR-048) removed `SCP.default()` along with the
/// process-wide default-instance fallback; every caller must construct
/// an `SCP` explicitly and route handles through it.
//
// CodeQL note (rust/access-invalid-pointer, alert #425 — false positive):
// The `#[napi]` macro generates `FromNapiRef`/`FromNapiMutRef` impls that call
// `napi_unwrap` to recover the boxed Rust value from a JS object, then
// dereference the resulting `*mut c_void` as `*const Scp` / `*mut Scp`.
// CodeQL flags this as an invalid-pointer deref. It is safe by construction:
// `ToNapiValue` boxes the `Scp` via `Box::into_raw` and registers a
// finalizer (`ObjectFinalize`) with N-API. The pointer is non-null,
// well-aligned, and live until the finalizer runs — standard napi-rs class
// plumbing. The host runs every finalizer when its environment tears down at
// process exit, whether or not the object is still reachable, so no async
// export reads the object from its future: each one clones what it needs on
// the JS thread before it spawns (persistence spec §17.6). The identical pattern is used by 10
// other `#[napi]` structs in this crate (NapiContextHandle, NapiIdentity,
// NapiMcpServerHandle, NapiMcpClientHandle, NapiTransportManager,
// NapiUcanToken, NapiRelayHandle, NapiNodeHandle, NapiFullStackNode, Scp)
// and has been repeatedly dismissed as a false positive (prior alerts
// #99, #100, #101, #102, #103, #104, #263, #264, #265, #266).
#[napi(js_name = "SCP")]
pub struct Scp {
    /// The underlying per-bridge concrete instance.
    pub(crate) inner: Arc<NapiBridgeInstance>,
}

impl Clone for Scp {
    /// Shares the bridge instance, for an async export's future to own
    /// (persistence spec §17.6).
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

#[napi]
impl Scp {
    /// Constructs a fresh `SCP` instance from a JSON storage-config string.
    ///
    /// Storage selection is MANDATORY and fail-closed (spec §17.6): the
    /// `config_json` argument is required (TypeScript / Bun callers must
    /// pass it), and there is no default backend. This routes to the same
    /// fail-closed parser as [`Self::with_storage`]; passing a config whose
    /// `type` is missing or unrecognised is a `ValidationError`
    /// (`SCP-STORAGE-8000` for the missing-selection case).
    ///
    /// Accepted shapes (see [`Self::with_storage`] for the full contract):
    /// - `{"type":"in_memory"}` — encrypted in-memory storage (dev/test only).
    /// - `{"type":"sqlite","path":...,"key"|"passphrase":...}` —
    ///   SQLCipher-encrypted storage (production).
    #[napi(constructor)]
    pub fn new(config_json: String) -> napi::Result<Self> {
        Self::with_storage(config_json)
    }

    /// Constructs an `SCP` instance with a storage configuration.
    ///
    /// Accepted shapes:
    /// - `{"type":"in_memory"}` — encrypted in-memory storage (ephemeral).
    /// - `{"type":"sqlite","path":"/dir","key":"<hex>"|[..]}` —
    ///   SQLCipher-encrypted storage at `{path}/scp.db` keyed by raw
    ///   encryption key material (`key` as a hex string or a JSON byte array).
    /// - `{"type":"sqlite","path":"/dir","passphrase":"..."}` —
    ///   SQLCipher-encrypted storage whose key is derived from a passphrase via
    ///   Argon2id (spec §17.6).
    ///
    /// For the `sqlite` type, exactly ONE of `key` or `passphrase` must be
    /// supplied — providing both, or neither, is a `ValidationError`
    /// (`SCP-VALID-7005`).
    ///
    /// Accepts a JSON-encoded string so the API remains stable while the
    /// `StorageConfig` surface evolves (napi-rs has no stable derive for
    /// untyped JSON values). Unknown variants are rejected with
    /// `SCP-VALID-7005`. A failed `SQLCipher` open (bad key/passphrase,
    /// permission denied, corrupt file, salt-sidecar fail-closed) also raises
    /// `ValidationError` — the factory FAILS CLOSED (spec §17.6) and never
    /// silently degrades to in-memory.
    #[napi(factory, js_name = "withStorage")]
    pub fn with_storage(config_json: String) -> napi::Result<Self> {
        let config: serde_json::Value = serde_json::from_str(&config_json).map_err(|e| {
            napi::Error::from(ScpNapiError::Validation {
                message: format!("storage config is not valid JSON: {e}"),
                code: codes::VALID_7005.to_owned(),
            })
        })?;
        let config_obj = config.as_object().ok_or_else(|| {
            napi::Error::from(ScpNapiError::Validation {
                message: "storage config must be a JSON object".to_owned(),
                code: codes::VALID_7005.to_owned(),
            })
        })?;
        // Storage selection is MANDATORY (spec §17.6): a missing `type` is
        // not a silent in-memory default — it is `SCP-STORAGE-8000`.
        let ty = config_obj
            .get("type")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| {
                napi::Error::from(ScpNapiError::Validation {
                    message: "storage selection is required: missing 'type' — expected \
                              {\"type\":\"in_memory\"} (development) or \
                              {\"type\":\"sqlite\",\"path\":...,\"key\"|\"passphrase\":...} \
                              (production). There is no default storage."
                        .to_owned(),
                    code: codes::STORAGE_8000.to_owned(),
                })
            })?;
        let storage = match ty {
            "in_memory" => StorageConfig::InMemory,
            "sqlite" => {
                let path_str = config_obj
                    .get("path")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| {
                        napi::Error::from(ScpNapiError::Validation {
                            message:
                                "withStorage(sqlite): missing required field 'path' (directory for scp.db)"
                                    .to_owned(),
                            code: codes::VALID_7005.to_owned(),
                        })
                    })?
                    .to_owned();
                // Defense-in-depth: validate path string at FFI boundary
                // (matches the project pattern for every other caller-supplied
                // string). #1543 PR-C security review.
                scp_ffi_common::validate::validate_storage_path(&path_str).map_err(|e| {
                    napi::Error::from(ScpNapiError::Validation {
                        message: format!("withStorage(sqlite): invalid 'path' — {}", e.message),
                        code: codes::VALID_7005.to_owned(),
                    })
                })?;
                // Exactly one of `key` (raw bytes: hex string OR byte array)
                // or `passphrase` (string) must be supplied — the
                // SqliteKeyMaterial sum type enforces mutual exclusion at the
                // type level; here we enforce it at the JSON boundary (spec
                // §17.6). The passphrase is moved into Zeroizing immediately so
                // it never lingers in an un-wiped String.
                let key_item = config_obj.get("key");
                let passphrase_item = config_obj.get("passphrase");
                let key_material = match (key_item, passphrase_item) {
                    (Some(_), Some(_)) => {
                        return Err(napi::Error::from(ScpNapiError::Validation {
                            message: "withStorage(sqlite): supply exactly one of 'key' or 'passphrase', not both".to_owned(),
                            code: codes::VALID_7005.to_owned(),
                        }));
                    }
                    (None, None) => {
                        return Err(napi::Error::from(ScpNapiError::Validation {
                            message: "withStorage(sqlite): missing key material — supply either 'key' (hex string or byte array) or 'passphrase' (string)".to_owned(),
                            code: codes::VALID_7005.to_owned(),
                        }));
                    }
                    (Some(key_val), None) => {
                        // `key` is accepted either as a hex-encoded string (most
                        // common from JS/TS where JSON has no native bytes type)
                        // or as a JSON array of byte values.
                        let key_bytes: Vec<u8> = match key_val {
                            serde_json::Value::String(hex_str) => hex::decode(hex_str)
                                .map_err(|e| {
                                    napi::Error::from(ScpNapiError::Validation {
                                        message: format!(
                                            "withStorage(sqlite): 'key' is not valid hex: {e}"
                                        ),
                                        code: codes::VALID_7005.to_owned(),
                                    })
                                })?,
                            serde_json::Value::Array(arr) => arr
                                .iter()
                                .map(|v| {
                                    v.as_u64().and_then(|n| u8::try_from(n).ok()).ok_or_else(|| {
                                        napi::Error::from(ScpNapiError::Validation {
                                            message: "withStorage(sqlite): 'key' array must contain byte values (0-255)".to_owned(),
                                            code: codes::VALID_7005.to_owned(),
                                        })
                                    })
                                })
                                .collect::<Result<Vec<u8>, _>>()?,
                            _ => {
                                return Err(napi::Error::from(ScpNapiError::Validation {
                                    message: "withStorage(sqlite): wrongly-typed 'key' (expected hex string or byte array)".to_owned(),
                                    code: codes::VALID_7005.to_owned(),
                                }));
                            }
                        };
                        SqliteKeyMaterial::Raw(zeroize::Zeroizing::new(key_bytes))
                    }
                    (None, Some(pass_val)) => {
                        let passphrase = pass_val.as_str().ok_or_else(|| {
                            napi::Error::from(ScpNapiError::Validation {
                                message: "withStorage(sqlite): 'passphrase' must be a string"
                                    .to_owned(),
                                code: codes::VALID_7005.to_owned(),
                            })
                        })?;
                        SqliteKeyMaterial::Passphrase(zeroize::Zeroizing::new(
                            passphrase.to_owned(),
                        ))
                    }
                };
                StorageConfig::Sqlite {
                    path: std::path::PathBuf::from(path_str),
                    key: key_material,
                }
            }
            other => {
                // An unknown `type` value is a STORAGE-SELECTION error, not a
                // within-variant field validation — surface the same selection
                // code as a missing `type` (spec §17.6, `SCP-STORAGE-8000`).
                return Err(napi::Error::from(ScpNapiError::Validation {
                    message: format!(
                        "unknown storage selection: type {other:?} is not a valid backend — pass type \"in_memory\" (development) or \"sqlite\" (production). There is no default storage."
                    ),
                    code: codes::STORAGE_8000.to_owned(),
                }));
            }
        };
        // FAIL CLOSED (spec §17.6): a failed durable-backend open surfaces as a
        // JS-thrown ValidationError rather than a silent in-memory fallback.
        let bi = NapiBridgeInstance::with_storage_napi(storage).map_err(|e| {
            napi::Error::from(ScpNapiError::Validation {
                message: e.to_string(),
                code: e.code().to_owned(),
            })
        })?;
        Ok(Self {
            inner: Arc::new(bi),
        })
    }

    /// Suspends this bridge instance (mobile backgrounding).
    ///
    /// Flushes every context snapshot, then disconnects transport.
    /// Transport-dependent operations fail until `resume()` is called.
    /// `timeout_millis` bounds the call, in milliseconds, as a `BigInt`
    /// (`suspend(5000n)`) like `shutdown`. The suspend runs to completion, or
    /// reverts, even if the caller stops awaiting it.
    ///
    /// # Errors
    ///
    /// Throws a validation error with `SCP-VALID-7001` when `timeout_millis`
    /// is negative or exceeds `u64::MAX`, before the instance is touched.
    /// Throws a validation error with `SCP-STORAGE-8014` when a context
    /// snapshot did not persist or the flush missed the deadline, and a
    /// transport error with `SCP-TRANS-5001` when the transport lock is
    /// poisoned. The instance stays running on either error.
    pub async fn suspend(&self, timeout_millis: napi::bindgen_prelude::BigInt) -> napi::Result<()> {
        let deadline = timeout_from_bigint(&timeout_millis).map_err(napi::Error::from)?;
        sdk_suspend(Arc::clone(&self.inner).suspend(deadline).await).map_err(napi::Error::from)
    }

    /// The JS entry point of [`Self::suspend`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "suspend")]
    pub fn spawn_suspend<'env>(
        &self,
        env: &'env napi::Env,
        timeout_millis: napi::bindgen_prelude::BigInt,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, ()>> {
        let this = self.clone();
        env.spawn_future(async move { this.suspend(timeout_millis).await })
    }

    /// Resumes a suspended bridge instance.
    ///
    /// Clears the suspended flag, then runs the async work in the
    /// `BridgeInstanceCore::resume` default body (transport reconnect
    /// from pending relay URLs, persisted-context restoration).
    pub async fn resume(&self) -> napi::Result<()> {
        Arc::clone(&self.inner).resume().await.map_err(|e| {
            napi::Error::from(ScpNapiError::Context {
                message: format!("resume failed: {e}"),
                code: codes::CTX_2000.to_owned(),
            })
        })
    }

    /// The JS entry point of [`Self::resume`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "resume")]
    pub fn spawn_resume<'env>(
        &self,
        env: &'env napi::Env,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, ()>> {
        let this = self.clone();
        env.spawn_future(async move { this.resume().await })
    }

    /// Shuts down this bridge instance with a graceful deadline.
    ///
    /// Awaits in-flight tasks up to `timeout_millis` **milliseconds**.
    /// Permanent — a shut-down instance cannot be reused.
    ///
    /// The unit is **milliseconds** — unified across all Rust bridges.
    /// The width is `u64` so the NAPI / `UniFFI` / `PyO3` bridges share
    /// a single canonical shutdown-timeout surface (#1692). NAPI
    /// exposes `u64` as JS `BigInt` on the wire — TypeScript callers
    /// must pass a `bigint` (`shutdown(5000n)`).
    ///
    /// # Errors
    ///
    /// Throws a validation error with `SCP-VALID-7001` when `timeout_millis`
    /// is negative or exceeds `u64::MAX`, before the instance is touched: the
    /// sign is never dropped and the value never truncated.
    /// Throws a validation error with `SCP-STORAGE-8005` when the durable
    /// store still holds its advisory lock after the call, and with
    /// `SCP-STORAGE-8015` when the store was released but a context snapshot
    /// did not persist (the flush failed or missed the deadline). The
    /// instance is shut down either way.
    pub async fn shutdown(
        &self,
        timeout_millis: napi::bindgen_prelude::BigInt,
    ) -> napi::Result<()> {
        let timeout = timeout_from_bigint(&timeout_millis).map_err(napi::Error::from)?;
        sdk_shutdown(Arc::clone(&self.inner).shutdown(timeout).await).map_err(Into::into)
    }

    /// The JS entry point of [`Self::shutdown`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "shutdown")]
    pub fn spawn_shutdown<'env>(
        &self,
        env: &'env napi::Env,
        timeout_millis: napi::bindgen_prelude::BigInt,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, ()>> {
        let this = self.clone();
        env.spawn_future(async move { this.shutdown(timeout_millis).await })
    }

    /// Returns the instance id as a base-10 string.
    ///
    /// u64 is serialized as a string so it survives crossing the
    /// JavaScript number boundary (which only exposes f64's 53-bit
    /// mantissa). The id is monotonic and unique per instance within a
    /// single process.
    #[napi(getter, js_name = "instanceId")]
    #[must_use]
    pub fn instance_id(&self) -> String {
        self.inner.instance_id().to_string()
    }

    // ====================================================================
    // #1549 Phase 4 PR 4 — sub-slice B: identity operations on SCP.
    //
    // Hosts the `identity_*` instance methods on [`Scp`] routed through
    // `&*self.inner`. The free-function façade that these methods
    // superseded was deleted in the Phase 4 PR 4 demolition slice along
    // with the process-wide default bridge it operated on (ADR-048).
    // ====================================================================

    /// Creates a new DID identity under this SCP instance whose private keys
    /// live in the backend `custody` names (spec `03-identity.md` §3.2.2).
    ///
    /// `custody` is `"encrypted_file"`, the key file `$HOME/.scp/keys.bin`
    /// sealed under the passphrase in `SCP_KEY_PASSPHRASE`, or `"in_memory"` on
    /// a build carrying the `testing` feature. `"os_keystore"` needs a
    /// `KeyCustodyProvider`, so this entry point answers it with
    /// `SCP-IDENT-1003`; pass the provider to `identityCreateWithCustody`.
    /// Every other string is `SCP-VALID-7005`. Key material, registry writes,
    /// and the DID resolver are all scoped to this `SCP`.
    ///
    /// When `testing_seed` is supplied (32 bytes), the in-memory custody is
    /// backed by a deterministic RNG so subsequent `generate_keypair` calls
    /// produce byte-identical Ed25519 keys across bridges — the basis of the
    /// cross-bridge parity test (ADR-046). A seed with any custody but
    /// `"in_memory"` is `SCP-VALID-7009`, reported before the custody string
    /// is read.
    ///
    /// On a shipped build no substrate satisfies §9.7.4.1 item 3a, so
    /// `"encrypted_file"` resolves its inputs (`SCP-VALID-7001` for a bad
    /// `HOME` or `SCP_KEY_PASSPHRASE`) and then returns `SCP-IDENT-1100` before
    /// the key file opens (`03-identity.md` §3.10.10).
    pub async fn identity_create(
        &self,
        custody: String,
        testing_seed: Option<napi::bindgen_prelude::Buffer>,
    ) -> napi::Result<crate::identity::NapiIdentity> {
        use crate::identity::ensure_did_resolver_initialized_on;

        // Validate the optional 32-byte `testing_seed` at the FFI boundary
        // so we fail early rather than panicking in
        // `InMemoryKeyCustody::from_seed_bytes`. A length mismatch is
        // `SCP-VALID-7007`; a seed the custody cannot honor is rejected
        // next by `select_key_custody`, before the custody string is read.
        // The seed bytes feed `Ed25519 SigningKey::from_bytes` inside the
        // custody's RNG, so
        // we wrap the narrowed `[u8; 32]` in `Zeroizing` immediately to
        // wipe them when dropped rather than leaving them on the stack.
        //
        // The `Buffer` argument is backed by a V8 `ArrayBuffer` owned by
        // the JS side — its memory is not ours to mutate and is held by
        // the JS GC until the caller drops their reference. To keep the
        // Rust side clean we copy to an owned `Vec<u8>`, narrow, then
        // `zeroize` the owned copy before it drops (bug-catcher +
        // security round 2). JS callers are responsible for zeroing
        // their own `Uint8Array` after calling — the SDK wrapper
        // documents this requirement.
        let testing_seed_bytes: Option<zeroize::Zeroizing<[u8; 32]>> = match testing_seed {
            None => None,
            Some(buf) => {
                let mut owned: Vec<u8> = buf.as_ref().to_vec();
                let narrowed =
                    scp_ffi_common::validate::expect_fixed_bytes::<32>(&owned, "testing_seed")
                        .map_err(|message| {
                            NapiError::from(ScpNapiError::Validation {
                                message,
                                code: codes::VALID_7007.to_owned(),
                            })
                        })?;
                use zeroize::Zeroize;
                owned.zeroize();
                Some(zeroize::Zeroizing::new(narrowed))
            }
        };
        let selection = crate::custody::select_key_custody(
            &custody,
            None,
            testing_seed_bytes,
            scp_ffi_common::custody_file::resolve_file_custody_inputs,
        )
        .map_err(NapiError::from)?;

        ensure_did_resolver_initialized_on(&self.inner).map_err(NapiError::from)?;

        create_identity(Arc::clone(&self.inner), selection, false).await
    }

    /// The JS entry point of [`Self::identity_create`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "identityCreate")]
    pub fn spawn_identity_create<'env>(
        &self,
        env: &'env napi::Env,
        custody: String,
        testing_seed: Option<napi::bindgen_prelude::Buffer>,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, crate::identity::NapiIdentity>> {
        let this = self.clone();
        env.spawn_future(async move { this.identity_create(custody, testing_seed).await })
    }

    /// Per-instance equivalent of `identity_create_with_agent_key`.
    ///
    /// Same as [`Self::identity_create`] with no `testing_seed`, and the
    /// resulting identity also includes an `#agent` verification method in
    /// the DID document.
    pub async fn identity_create_with_agent_key(
        &self,
        custody: String,
    ) -> napi::Result<crate::identity::NapiIdentity> {
        use crate::identity::ensure_did_resolver_initialized_on;

        let selection = crate::custody::select_key_custody(
            &custody,
            None,
            None,
            scp_ffi_common::custody_file::resolve_file_custody_inputs,
        )
        .map_err(NapiError::from)?;

        ensure_did_resolver_initialized_on(&self.inner).map_err(NapiError::from)?;

        create_identity(Arc::clone(&self.inner), selection, true).await
    }

    /// The JS entry point of [`Self::identity_create_with_agent_key`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "identityCreateWithAgentKey")]
    pub fn spawn_identity_create_with_agent_key<'env>(
        &self,
        env: &'env napi::Env,
        custody: String,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, crate::identity::NapiIdentity>> {
        let this = self.clone();
        env.spawn_future(async move { this.identity_create_with_agent_key(custody).await })
    }

    /// Creates a new DID identity whose key material lives in a caller-provided
    /// custody backend: custody `"os_keystore"` (spec `03-identity.md`
    /// §3.2.2), and the resulting handle reports that value.
    ///
    /// `provider` is a JS object implementing the `KeyCustodyProvider` record
    /// (`generateKeypair`, `sign`, `getPublicKey`, `destroyKey`, `dhAgree`,
    /// `derivePseudonym`, `deriveRotatablePseudonym`, `custodyType`). Every
    /// operation keeps the private key inside the caller's custody — no key is
    /// imported into or exported to the Rust core (ADR-006); each operation is
    /// marshalled back to the Node.js event loop via threadsafe functions and
    /// awaited, and every signing path signs through `KeyCustody::sign`
    /// (ADR-049 Decision 7a). This is the Node/Bun equivalent
    /// of the `UniFFI` bridge's `identity_create_with_custody`, used to back a DID
    /// with an OS keychain, hardware token, or HSM wrapper.
    ///
    /// The callbacks run on the JS thread; the pre-rotation seed is generated
    /// locally (it never traverses the consumer callbacks), per ADR-006.
    #[napi(
        js_name = "identityCreateWithCustody",
        ts_return_type = "Promise<NapiIdentity>"
    )]
    pub fn identity_create_with_custody<'env>(
        &self,
        env: &'env Env,
        provider: crate::custody::NapiKeyCustodyProvider,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, crate::identity::NapiIdentity>> {
        // SYNC entry point. The JS `Function` fields on `provider` are not
        // `Send`, so they MUST be promoted to `ThreadsafeFunction`s on the JS
        // thread (here), before any work crosses to a tokio worker. We then
        // hand the resulting `Send` custody to `Env::spawn_future`, which runs
        // the async DID-creation on the tokio runtime and resolves the JS
        // Promise on the event loop — leaving the loop free to service the
        // custody callbacks the creation flow invokes. (An `async fn` taking
        // the `Function`s directly cannot compile: its future would capture
        // the non-`Send` callbacks.)
        //
        // This is a PRODUCTION path (not feature-gated): the identity registry
        // retains the caller's callback custody so later signing / event-log /
        // SCPID operations reach it, mirroring the PyO3 reference bridge.
        // Spec §9.7.4.1 item 3a puts the next-set keys in a substrate
        // independent of that operational custody, and no such substrate
        // ships: the tree's only `PreRotationCustody` implementation is the
        // `testing`-gated `InMemoryPreRotationCustody` nullifier (ADR-062,
        // capability injection and prove-absent dev backends, §Decision 6). A
        // shipped build of this entry point therefore fails closed with
        // `codes::IDENT_1100` inside the spawned future (`create_identity`)
        // before any key exists. Every custody operation
        // keeps the caller's private keys in custody (never imported into Rust)
        // per ADR-006, and every signing path signs through `KeyCustody::sign`
        // (ADR-049 Decision 7a).
        use crate::identity::ensure_did_resolver_initialized_on;

        let bi_arc = Arc::clone(&self.inner);

        // Promote the JS callbacks to threadsafe functions on the JS
        // thread (consuming the non-Send `Function`s). A malformed
        // provider fails fast here, before any DID-creation work.
        //
        // The adapter's custody records live in the instance storage under a
        // namespace drawn here and opened through the instance's namespace
        // table; `create_identity` stores it in the identity's callback
        // custody entry (spec §17.3, SCP-345 decision D1). Storage that does
        // not persist is refused with `SCP-STORAGE-8000`.
        let records = scp_ffi_common::callback_identity::create_records(
            bi_arc.core.custody_namespaces(),
            crate::runtime::protocol_repository(&bi_arc).callback_custody_storage(),
        )
        .map_err(callback_identity_error)?;
        let callback = crate::custody::NapiCallbackKeyCustody::from_provider(
            provider,
            scp_ffi_common::callback_custody::CallbackKeyRegistry::recorded(records),
        )?;
        // A provider serves exactly custody `os_keystore` (§3.2.2); the
        // decision still goes through the shared parser.
        let selection = crate::custody::select_key_custody(
            scp_ffi_common::custody_request::CustodyRequest::OsKeystore.as_str(),
            Some(callback),
            None,
            scp_ffi_common::custody_file::resolve_file_custody_inputs,
        )
        .map_err(NapiError::from)?;

        env.spawn_future(async move {
            // On the tokio runtime, unlike this function's JS-thread body, so
            // the resolver the identity publishes into exists.
            ensure_did_resolver_initialized_on(&bi_arc).map_err(NapiError::from)?;
            create_identity(bi_arc, selection, false).await
        })
    }

    /// Per-instance equivalent of `identity_load`.
    ///
    /// Looks the DID up in this instance's identity registry first; falls
    /// back to DHT resolution. An identity created with
    /// `identityCreateWithCustody` is refused with `SCP-IDENT-1003`: it loads
    /// only through `identityLoadWithCustody` (spec §17.3).
    pub async fn identity_load(&self, did: String) -> napi::Result<crate::identity::NapiIdentity> {
        use crate::identity::NapiIdentityInner;

        if !did.starts_with("did:dht:") {
            return Err(ScpNapiError::Identity {
                message: format!("unsupported DID method: {did} — only did:dht is supported"),
                code: codes::IDENT_1004.to_owned(),
            }
            .into());
        }

        let bi = &*self.inner;

        if let Some(storage) = crate::runtime::protocol_repository(bi).callback_custody_storage() {
            scp_ffi_common::callback_identity::refuse_plain_load(storage.as_ref(), &did)
                .await
                .map_err(callback_identity_error)?;
        }

        // Look the DID up in this instance's identity registry first. Hits for
        // any locally created identity — in-memory or production callback
        // custody — before falling back to DHT resolution.
        let local_result = crate::runtime::with_identity(bi, &did, |entry| {
            Ok((
                entry.identity.clone(),
                Arc::clone(&entry.custody),
                entry.document.clone(),
            ))
        });

        if let Ok((identity, custody, document)) = local_result {
            let custody_type = custody.custody_type_label().to_owned();
            let verifying_key_hex =
                crate::identity::identity_verifying_key_hex(&custody, &identity.identity_key).await;
            let handle = crate::identity::NapiIdentity {
                inner: Arc::new(NapiIdentityInner {
                    did,
                    custody_type,
                    scp_identity: Some(identity),
                    custody: Some(custody),
                    document: Some(document),
                    bi: Arc::clone(&self.inner),
                    verifying_key_hex,
                    instance_id: bi.instance_id(),
                    rotation_event_json: None,
                }),
            };
            crate::increment_handle_count();
            return Ok(handle);
        }

        let dht = crate::identity::shared_did_method()?;
        let document = dht
            .resolve(&did)
            .await
            .map_err(|e| NapiError::from(ScpNapiError::from(e)))?;

        let handle = crate::identity::NapiIdentity {
            inner: Arc::new(NapiIdentityInner {
                did,
                custody_type: "external".to_owned(),
                scp_identity: None,
                custody: None,
                document: Some(document),
                bi: Arc::clone(&self.inner),
                verifying_key_hex: None,
                instance_id: bi.instance_id(),
                rotation_event_json: None,
            }),
        };
        crate::increment_handle_count();
        Ok(handle)
    }

    /// The JS entry point of [`Self::identity_load`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "identityLoad")]
    pub fn spawn_identity_load<'env>(
        &self,
        env: &'env napi::Env,
        did: String,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, crate::identity::NapiIdentity>> {
        let this = self.clone();
        env.spawn_future(async move { this.identity_load(did).await })
    }

    /// Loads an identity created with `identityCreateWithCustody` on this
    /// instance's storage, with the same host custody provider (spec §17.3,
    /// SCP-345 decision D1).
    ///
    /// Reads the identity's callback custody entry, reopens its custody
    /// records over the stored namespace, and checks that `provider` holds
    /// the identity key the DID derives from. The handle reports
    /// `os_keystore` and signs through `provider`, including with keys minted
    /// in an earlier process.
    ///
    /// Rejects with `SCP-IDENT-1004` for a DID that is not `did:dht`;
    /// `SCP-STORAGE-8000` when this instance's storage does not persist;
    /// `SCP-IDENT-1002` when the storage holds no entry for `did`;
    /// `SCP-IDENT-1009` when the entry does not decode or names another DID;
    /// `SCP-IDENT-1008` while another live adapter of this instance holds
    /// the identity's namespace, or when `provider`'s identity key does not
    /// derive `did`.
    #[napi(
        js_name = "identityLoadWithCustody",
        ts_return_type = "Promise<NapiIdentity>"
    )]
    pub fn identity_load_with_custody<'env>(
        &self,
        env: &'env Env,
        did: String,
        provider: crate::custody::NapiKeyCustodyProvider,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, crate::identity::NapiIdentity>> {
        use crate::identity::NapiIdentityInner;
        use scp_ffi_common::callback_identity::{
            LoadedCallbackIdentity, check_provider, open_entry,
        };

        if !did.starts_with("did:dht:") {
            return Err(ScpNapiError::Identity {
                message: format!("unsupported DID method: {did} — only did:dht is supported"),
                code: codes::IDENT_1004.to_owned(),
            }
            .into());
        }
        // The JS `Function`s are not `Send`: promote them on the JS thread,
        // as `identityCreateWithCustody` does, and build the adapter on the
        // tokio worker once its records are open.
        let host = crate::custody::CallbackTsfns::from_provider(provider)?;
        let bi_arc = Arc::clone(&self.inner);

        env.spawn_future(async move {
            let bi = &*bi_arc;
            let LoadedCallbackIdentity {
                records,
                identity,
                document,
            } = open_entry(
                bi.core.custody_namespaces(),
                crate::runtime::protocol_repository(bi).callback_custody_storage(),
                &did,
            )
            .await
            .map_err(callback_identity_error)?;
            let custody = Arc::new(crate::custody::NapiKeyCustody::Callback(
                crate::custody::CallbackAdapter::over(
                    host,
                    scp_ffi_common::callback_custody::CallbackKeyRegistry::recorded(records),
                ),
            ));
            let verifying_key_hex = Some(
                check_provider(custody.as_ref(), &identity)
                    .await
                    .map_err(callback_identity_error)?,
            );
            // The resolver a governance vote and a UCAN check read this
            // identity's document from, as create initializes it before minting.
            crate::identity::ensure_did_resolver_initialized_on(bi).map_err(NapiError::from)?;
            crate::runtime::register_identity(
                bi,
                &identity.did,
                crate::runtime::NapiIdentityEntry {
                    identity: identity.clone(),
                    custody: Arc::clone(&custody),
                    document: document.clone(),
                    identity_link_attestations: Vec::new(),
                    // The pre-rotation key stays in the substrate that
                    // created it, which no load reopens: the testing-only
                    // fields name no key and hold an empty custody.
                    #[cfg(feature = "testing")]
                    pre_rotation_handle: scp_platform::PreRotationKeyHandle::new(0),
                    #[cfg(feature = "testing")]
                    pre_rotation_custody: Arc::new(
                        scp_platform::testing::InMemoryPreRotationCustody::new(),
                    ),
                },
            );
            // As create does after it registers the identity, publish the
            // stored document into the resolver's DHT client: this instance's
            // resolver reads it there to verify the identity's signatures.
            #[cfg(feature = "testing")]
            crate::identity::publish_to_shared_dht_for(&identity, &document, &custody).await;
            let handle = crate::identity::NapiIdentity {
                inner: Arc::new(NapiIdentityInner {
                    did: identity.did.clone(),
                    custody_type: custody.custody_type_label().to_owned(),
                    scp_identity: Some(identity),
                    custody: Some(custody),
                    document: Some(document),
                    bi: Arc::clone(&bi_arc),
                    verifying_key_hex,
                    instance_id: bi.instance_id(),
                    rotation_event_json: None,
                }),
            };
            crate::increment_handle_count();
            Ok(handle)
        })
    }

    /// Per-instance equivalent of `identity_resolve`.
    pub async fn identity_resolve(
        &self,
        did: String,
    ) -> napi::Result<crate::identity::NapiDIDDocument> {
        if !did.starts_with("did:dht:") {
            return Err(ScpNapiError::Identity {
                message: format!("unsupported DID method: {did} — only did:dht is supported"),
                code: codes::IDENT_1004.to_owned(),
            }
            .into());
        }

        let bi = &*self.inner;

        let local_doc =
            crate::runtime::with_identity(bi, &did, |entry| Ok(entry.document.clone())).ok();

        let document = if let Some(doc) = local_doc {
            doc
        } else {
            let dht = crate::identity::shared_did_method()?;
            dht.resolve(&did)
                .await
                .map_err(|e| NapiError::from(ScpNapiError::from(e)))?
        };

        Ok(crate::identity::NapiDIDDocument::from(&document))
    }

    /// The JS entry point of [`Self::identity_resolve`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "identityResolve")]
    pub fn spawn_identity_resolve<'env>(
        &self,
        env: &'env napi::Env,
        did: String,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, crate::identity::NapiDIDDocument>>
    {
        let this = self.clone();
        env.spawn_future(async move { this.identity_resolve(did).await })
    }

    /// Per-instance equivalent of `identity_create_link_attestation`.
    #[allow(clippy::unused_async)] // napi-rs requires async for Promise return
    pub async fn identity_create_link_attestation(
        &self,
        did: String,
        platform: String,
        handle: String,
        proof: String,
        verification_method: String,
        platform_id: Option<String>,
    ) -> napi::Result<String> {
        use scp_ffi_common::validate::MAX_IDENTITY_LINK_ATTESTATIONS_PER_DID;
        use scp_platform::traits::KeyCustody as _;

        scp_ffi_common::validate::validate_attestation_fields(&platform, &handle, &proof)
            .map_err(|e| NapiError::from(ScpNapiError::from(e)))?;

        let bi = &*self.inner;

        let (custody, key_handle) = crate::runtime::with_identity(bi, &did, |entry| {
            Ok((
                Arc::clone(&entry.custody),
                entry.identity.active_signing_key,
            ))
        })?;

        let built = scp_ffi_common::attestation::build_unsigned_attestation(
            &did,
            platform,
            handle,
            proof,
            &verification_method,
            platform_id,
        )
        .map_err(|e| {
            let code = match &e {
                scp_ffi_common::attestation::AttestationBuildError::InvalidMethod(_)
                | scp_ffi_common::attestation::AttestationBuildError::ClockError => {
                    codes::IDENT_1040
                }
                _ => codes::IDENT_1041,
            };
            NapiError::from(ScpNapiError::Identity {
                message: e.to_string(),
                code: code.to_owned(),
            })
        })?;

        let mut attestation = built.attestation;

        let sig = custody
            .sign(&key_handle, &built.canonical_bytes)
            .await
            .map_err(|e| {
                NapiError::from(ScpNapiError::custody_failure(
                    format!("link attestation signing failed: {e}"),
                    &scp_crypto::CustodyFailure::from(&e),
                ))
            })?;
        attestation.signature = sig.as_bytes().to_vec();

        crate::runtime::with_identity_mut(bi, &did, |entry| {
            if entry.identity.active_signing_key != key_handle {
                return Err(ScpNapiError::Identity {
                    message: "active signing key was rotated during attestation creation — \
                             please retry"
                        .to_owned(),
                    code: codes::IDENT_1041.to_owned(),
                });
            }

            if entry.identity_link_attestations.len() >= MAX_IDENTITY_LINK_ATTESTATIONS_PER_DID {
                return Err(ScpNapiError::Identity {
                    message: format!(
                        "DID has reached the per-identity attestation limit \
                         ({MAX_IDENTITY_LINK_ATTESTATIONS_PER_DID}) — cannot store additional attestations"
                    ),
                    code: codes::VALID_7403.to_owned(),
                });
            }
            entry.identity_link_attestations.push(attestation.clone());
            Ok(())
        })
        .map_err(NapiError::from)?;

        serde_json::to_string(&attestation).map_err(|e| {
            NapiError::from(ScpNapiError::Identity {
                message: format!("failed to serialize attestation: {e}"),
                code: codes::IDENT_1042.to_owned(),
            })
        })
    }

    /// The JS entry point of [`Self::identity_create_link_attestation`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[allow(clippy::too_many_arguments)]
    #[napi(js_name = "identityCreateLinkAttestation")]
    pub fn spawn_identity_create_link_attestation<'env>(
        &self,
        env: &'env napi::Env,
        did: String,
        platform: String,
        handle: String,
        proof: String,
        verification_method: String,
        platform_id: Option<String>,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, String>> {
        let this = self.clone();
        env.spawn_future(async move {
            this.identity_create_link_attestation(
                did,
                platform,
                handle,
                proof,
                verification_method,
                platform_id,
            )
            .await
        })
    }

    /// Per-instance equivalent of `identity_link_attestations`.
    #[napi(js_name = "identityLinkAttestations")]
    pub fn identity_link_attestations(&self, did: String) -> napi::Result<String> {
        crate::runtime::with_identity(&self.inner, &did, |entry| {
            serde_json::to_string(&entry.identity_link_attestations).map_err(|e| {
                ScpNapiError::Identity {
                    message: format!("failed to serialize attestations: {e}"),
                    code: codes::IDENT_1043.to_owned(),
                }
            })
        })
        .map_err(NapiError::from)
    }

    /// Per-instance equivalent of `identity_remove_link_attestation`.
    #[napi(js_name = "identityRemoveLinkAttestation")]
    pub fn identity_remove_link_attestation(
        &self,
        did: String,
        attestation_id: String,
    ) -> napi::Result<bool> {
        crate::runtime::with_identity_mut(&self.inner, &did, |entry| {
            let before = entry.identity_link_attestations.len();
            entry
                .identity_link_attestations
                .retain(|a| a.id != attestation_id);
            Ok(entry.identity_link_attestations.len() < before)
        })
        .map_err(NapiError::from)
    }

    /// Verifies an identity link attestation per spec §3.5.4.
    ///
    /// Acquires this instance's validating DID resolver, then hands every
    /// remaining decision to the one shared flow all three bridges run,
    /// `scp_ffi_common::attestation::verify_link_attestation`. That flow
    /// resolves an issuer's DID document (§3.5.4 step 1), fails closed when
    /// that document publishes an `AttestationRevocations` service endpoint
    /// (§3.5.2), and runs structural validation, document-to-issuer binding,
    /// signature under an `#active` or `#agent` key that document publishes
    /// (steps 1–2), `revocation_status` (step 3), `expires_at` (step 4), and
    /// evidence freshness (step 5, which degrades rather than rejects).
    ///
    /// A module-level `identityVerifyLinkAttestation` free fn remains exported
    /// and declines with `SCP-IDENT-1060`: it reaches no bridge instance, so it
    /// cannot perform §3.5.4 step 1 (see `identity.rs`).
    ///
    /// # Arguments
    ///
    /// * `attestation_json` — JSON string of an `IdentityLinkAttestation`.
    /// * `issuer_public_key_hex` — Hex-encoded 32-byte Ed25519 public key that
    ///   a caller asserts belongs to this issuer. This method checks that
    ///   assertion against an issuer's resolved DID document; it never uses
    ///   this key as a substitute for that document.
    /// * `reference_proof` — What this caller did about a class 2
    ///   (`signed_post` / `dns_record`) proof resource, per spec §3.5.4 Class 2
    ///   step 2. `"confirmed"` reports that this caller fetched the resource
    ///   `evidence.proof` names and found in it what step 2 requires (this
    ///   issuer's DID, plus the nonce for `signed_post`), which yields a `true`
    ///   or a `false`. `"not_fetched"` reports that this caller fetched
    ///   nothing, which raises `SCP-IDENT-1062` for a class 2 attestation. A
    ///   class 1 (`did_control`) attestation ignores this argument. Any other
    ///   string raises `SCP-IDENT-1044`.
    ///
    /// # Returns
    ///
    /// `true` when §3.5.4 steps 1 through 5 pass and a key a caller named is
    /// one an issuer's document publishes. `false` when a check rejects — a bad
    /// signature, a revoked or expired attestation, or a key an issuer's
    /// document does not publish. Stale evidence returns `true`, because
    /// §3.5.4 step 5 degrades rather than rejects. Every rejection reason
    /// reaches `tracing` at `info` level.
    ///
    /// # Errors
    ///
    /// Returns `SCP-IDENT-1044` when the JSON or the hex key is malformed,
    /// `SCP-IDENT-1060` when an issuer's DID document cannot be resolved,
    /// `SCP-IDENT-1061` when an issuer publishes an attestation revocation
    /// list this bridge does not fetch, and `SCP-IDENT-1062` for a Class 2
    /// (`signed_post` / `dns_record`) attestation whose external proof
    /// resource this bridge does not fetch. None of those four conditions is
    /// reported as `false`, because `false` on this surface reads as "forged".
    pub async fn identity_verify_link_attestation(
        &self,
        attestation_json: String,
        issuer_public_key_hex: String,
        reference_proof: String,
    ) -> napi::Result<bool> {
        use scp_ffi_common::attestation::LinkVerifyError;

        /// Maps a shared-flow error onto this bridge's error type.
        fn to_napi(e: &LinkVerifyError) -> NapiError {
            NapiError::from(ScpNapiError::Identity {
                message: e.to_string(),
                code: e.error_code().to_owned(),
            })
        }

        let bi = Arc::clone(&self.inner);
        // `ensure_did_resolver_initialized_on` builds a real Mainline Pkarr
        // client on a shipped build — a socket bind plus thread spawn — and
        // this is an async fn, so that work would otherwise block a tokio
        // worker.
        let resolver = tokio::task::spawn_blocking(move || {
            crate::identity::ensure_did_resolver_initialized_on(&bi)?;
            crate::runtime::did_resolver(&bi)
                .map(Arc::clone)
                .ok_or_else(|| -> ScpNapiError {
                    ScpNapiError::Identity {
                        message: LinkVerifyError::ResolverUnavailable.to_string(),
                        code: LinkVerifyError::ResolverUnavailable.error_code().to_owned(),
                    }
                })
        })
        .await
        .map_err(|e| {
            NapiError::from(ScpNapiError::Identity {
                message: format!("tokio task join error while acquiring a DID resolver: {e}"),
                code: codes::IDENT_1060.to_owned(),
            })
        })?
        .map_err(NapiError::from)?;

        scp_ffi_common::attestation::verify_link_attestation(
            &*resolver,
            &attestation_json,
            &issuer_public_key_hex,
            &reference_proof,
        )
        .await
        .map_err(|e| to_napi(&e))
    }

    /// The JS entry point of [`Self::identity_verify_link_attestation`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "identityVerifyLinkAttestation")]
    pub fn spawn_identity_verify_link_attestation<'env>(
        &self,
        env: &'env napi::Env,
        attestation_json: String,
        issuer_public_key_hex: String,
        reference_proof: String,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, bool>> {
        let this = self.clone();
        env.spawn_future(async move {
            this.identity_verify_link_attestation(
                attestation_json,
                issuer_public_key_hex,
                reference_proof,
            )
            .await
        })
    }

    /// Per-instance equivalent of `identity_execute_recovery` (spec §9.12).
    ///
    /// # Fails closed (#2240)
    ///
    /// The §9.12 recovery WIRE (a real `RecoveryBackend` plus step-1 key
    /// rotation) is not yet built (custody / DID-method operations tracked as
    /// #2240 Part B, pending human sign-off). Until it is wired via the SDK
    /// layer this method **fails closed** with a typed `SCP-IDENT-1022` error
    /// ("recovery backend not configured — provide a real backend via SDK
    /// layer") after the ownership / length / concurrency gates pass — it NEVER
    /// returns a fabricated success (the former inline always-`Ok` backend
    /// returned `key_rotation_completed: true` while doing nothing, a nullifier
    /// forbidden by the builder tenets). Mirrors the sibling
    /// [`Self::identity_execute_custody_migration`] fail-closed behaviour.
    ///
    /// # Concurrency cap
    ///
    /// This method drives an async orchestrator via
    /// `crate::runtime().block_on(...)` from a sync napi entry point — each
    /// in-flight call pins one libuv worker for the duration. To prevent
    /// libuv worker-pool exhaustion (RED-PR5-002 / BLACK-PR5-002) the bridge
    /// bounds concurrent recovery + custody-migration invocations via
    /// [`NapiBridgeInstance::recovery_semaphore`] (cap =
    /// [`crate::runtime::RECOVERY_CONCURRENCY_CAP`]). When the permit pool is
    /// exhausted the call returns `SCP-VALID-7140` immediately — it does not
    /// queue on the permit wait (queueing would itself pin a libuv worker).
    #[napi(js_name = "identityExecuteRecovery")]
    pub fn identity_execute_recovery(
        &self,
        did: String,
        tier: String,
        context_ids: Vec<String>,
    ) -> napi::Result<String> {
        use scp_ffi_common::validate::validate_did;

        validate_did(&did).map_err(|e| napi::Error::from(ScpNapiError::from(e)))?;

        // Ownership check: reject recovery for DIDs not registered in
        // this bridge instance's identity registry (round-3 red-hat
        // RED-PR5-003). Without this, any realm-local caller could
        // drive unbounded recovery work on `crate::runtime()` against
        // arbitrary DIDs.
        //
        // Runs BEFORE the concurrency-cap check so unauthorised callers
        // cannot consume recovery permits with arbitrary DIDs.
        if !crate::runtime::identity_registry(&self.inner).contains_key(&did) {
            return Err(NapiError::from(ScpNapiError::Identity {
                message: format!(
                    "identity_execute_recovery: DID '{did}' is not owned by this SCP instance — \
                     recovery is restricted to identities registered on this instance (populated \
                     only by identity_create* / migrate, never by identity_load, on every \
                     binding). The ownership-registry keying mechanism differs across bindings \
                     (UniFFI custody registry vs PyO3/NAPI identity registry) and is unified in \
                     #2240 Part B."
                ),
                code: codes::IDENT_1020.to_owned(),
            }));
        }

        // Length cap: prevent DoS by unbounded context_ids list
        // (round-3 red-hat RED-PR5-003 amplifier).
        const MAX_CONTEXT_IDS_PER_RECOVERY: usize = 1024;
        if context_ids.len() > MAX_CONTEXT_IDS_PER_RECOVERY {
            return Err(NapiError::from(ScpNapiError::Validation {
                message: format!(
                    "identity_execute_recovery: context_ids length {} exceeds cap of {}",
                    context_ids.len(),
                    MAX_CONTEXT_IDS_PER_RECOVERY
                ),
                code: codes::VALID_7120.to_owned(),
            }));
        }

        // RED-PR5-002 / BLACK-PR5-002: bound concurrent `block_on` calls so a
        // flood of recovery requests (even with valid, owned DIDs) cannot
        // saturate the libuv worker pool. `try_acquire_owned` is non-blocking
        // — if the permit pool is exhausted we return a typed busy error
        // rather than queue the caller (queueing would itself pin a libuv
        // worker on the permit wait). The permit is dropped automatically
        // when `_permit` goes out of scope after `block_on` returns.
        //
        // Placed AFTER the ownership + length-cap checks so rejected-upstream
        // callers never consume a permit.
        let _permit = Arc::clone(&self.inner.recovery_semaphore)
            .try_acquire_owned()
            .map_err(|_| {
                NapiError::from(ScpNapiError::Validation {
                    message: format!(
                        "recovery/custody-migration concurrency cap reached ({} in flight); \
                         retry after an in-flight call completes",
                        crate::runtime::RECOVERY_CONCURRENCY_CAP
                    ),
                    code: codes::VALID_7140.to_owned(),
                })
            })?;

        // Validate the tier first so callers still get the precise invalid-tier
        // error rather than the generic fail-closed one. The `_permit` acquired
        // above is dropped when this method returns.
        match tier.as_str() {
            "agent" | "active_signing" | "identity_key" => {}
            other => {
                return Err(NapiError::from(ScpNapiError::Identity {
                    message: format!(
                        "invalid compromise tier: {other}; expected 'agent', 'active_signing', or 'identity_key'"
                    ),
                    code: codes::IDENT_1021.to_owned(),
                }));
            }
        }

        // FAIL CLOSED (#2240): there is no configured recovery backend at the
        // FFI layer, and step 1 (real key rotation) cannot be performed here.
        // Unlike custody migration — whose orchestrator surfaces its
        // NotConfigured backend's first `Err` as a fatal error —
        // `CompromiseRecoveryOrchestrator::execute_recovery` isolates
        // per-context failures (§9.12) and never returns a fatal "backend
        // absent" error, so recovery must fail closed at the bridge boundary
        // before any `KeyRotationOutcome` / `RecoveryResult` is fabricated. The
        // ownership / length / concurrency gates above still run so the DoS and
        // authorisation guarantees are preserved for the wired backend (Part B).
        Err(NapiError::from(ScpNapiError::Identity {
            message: "recovery backend not configured — provide a real backend via SDK layer"
                .to_owned(),
            code: codes::IDENT_1022.to_owned(),
        }))
    }

    /// Per-instance equivalent of `identity_execute_custody_migration`
    /// (spec §3.2.1).
    ///
    /// # Concurrency cap
    ///
    /// Shares [`NapiBridgeInstance::recovery_semaphore`] with
    /// [`Self::identity_execute_recovery`] (cap =
    /// [`crate::runtime::RECOVERY_CONCURRENCY_CAP`]). Returns
    /// `SCP-VALID-7140` when the permit pool is exhausted. See the rustdoc
    /// on [`Self::identity_execute_recovery`] for the libuv worker-pool
    /// rationale (RED-PR5-002 / BLACK-PR5-002).
    #[napi(js_name = "identityExecuteCustodyMigration")]
    pub fn identity_execute_custody_migration(
        &self,
        did: String,
        target: String,
        context_ids: Vec<String>,
    ) -> napi::Result<String> {
        use scp_core::identity::custody_migration::{
            CustodyMigrationBackend, CustodyMigrationOrchestrator, CustodyMigrationRequest,
            CustodyMigrationTarget,
        };
        use scp_did::DID;
        use scp_ffi_common::validate::validate_did;

        validate_did(&did).map_err(|e| napi::Error::from(ScpNapiError::from(e)))?;

        // Ownership check: reject custody migration for DIDs not
        // registered in this bridge instance's identity registry
        // (round-3 red-hat RED-PR5-004). Same rationale as
        // identity_execute_recovery above.
        //
        // Runs BEFORE the concurrency-cap check so unauthorised callers
        // cannot consume migration permits with arbitrary DIDs.
        if !crate::runtime::identity_registry(&self.inner).contains_key(&did) {
            return Err(NapiError::from(ScpNapiError::Identity {
                message: format!(
                    "identity_execute_custody_migration: DID '{did}' is not owned by this SCP \
                     instance — custody migration is restricted to identities created or loaded \
                     via this SCP"
                ),
                code: codes::IDENT_1024.to_owned(),
            }));
        }

        // Length cap: prevent DoS by unbounded context_ids list.
        const MAX_CONTEXT_IDS_PER_MIGRATION: usize = 1024;
        if context_ids.len() > MAX_CONTEXT_IDS_PER_MIGRATION {
            return Err(NapiError::from(ScpNapiError::Validation {
                message: format!(
                    "identity_execute_custody_migration: context_ids length {} exceeds cap of {}",
                    context_ids.len(),
                    MAX_CONTEXT_IDS_PER_MIGRATION
                ),
                code: codes::VALID_7120.to_owned(),
            }));
        }

        // RED-PR5-002 / BLACK-PR5-002: shared permit pool with
        // `identity_execute_recovery`. See the rustdoc on that method for
        // the full rationale.
        //
        // Placed AFTER the ownership + length-cap checks so rejected-upstream
        // callers never consume a permit.
        let _permit = Arc::clone(&self.inner.recovery_semaphore)
            .try_acquire_owned()
            .map_err(|_| {
                NapiError::from(ScpNapiError::Validation {
                    message: format!(
                        "recovery/custody-migration concurrency cap reached ({} in flight); \
                         retry after an in-flight call completes",
                        crate::runtime::RECOVERY_CONCURRENCY_CAP
                    ),
                    code: codes::VALID_7140.to_owned(),
                })
            })?;

        let did_val = DID::from(did.as_str());

        let migration_target = match target.as_str() {
            "platform_managed" => CustodyMigrationTarget::PlatformManaged,
            "hardware" => CustodyMigrationTarget::Hardware,
            "software" => CustodyMigrationTarget::Software,
            "in_memory" => CustodyMigrationTarget::InMemory,
            other => {
                return Err(NapiError::from(ScpNapiError::Identity {
                    message: format!(
                        "invalid custody migration target: {other}; expected 'platform_managed', 'hardware', 'software', or 'in_memory'"
                    ),
                    code: codes::IDENT_1024.to_owned(),
                }));
            }
        };

        struct NotConfiguredMigrationBackend;
        impl CustodyMigrationBackend for NotConfiguredMigrationBackend {
            fn generate_key(&self, _target: CustodyMigrationTarget) -> Result<Vec<u8>, String> {
                Err(
                    "custody migration backend not configured — provide a real backend via SDK layer"
                        .to_owned(),
                )
            }
            fn authorize(&self, _request: &CustodyMigrationRequest) -> Result<(), String> {
                Err(
                    "custody migration backend not configured — provide a real backend via SDK layer"
                        .to_owned(),
                )
            }
            fn rotate_did_document(
                &self,
                _did: &DID,
                _request: &CustodyMigrationRequest,
                _context_ids: &[String],
            ) -> Result<(Vec<String>, Vec<String>), String> {
                Err(
                    "custody migration backend not configured — provide a real backend via SDK layer"
                        .to_owned(),
                )
            }
            fn reissue_credentials(
                &self,
                _did: &DID,
                _request: &CustodyMigrationRequest,
            ) -> Result<(), String> {
                Err(
                    "custody migration backend not configured — provide a real backend via SDK layer"
                        .to_owned(),
                )
            }
            fn destroy_old_key(&self, _did: &DID) -> Result<(), String> {
                Err(
                    "custody migration backend not configured — provide a real backend via SDK layer"
                        .to_owned(),
                )
            }
        }

        let orchestrator =
            CustodyMigrationOrchestrator::new(did_val, migration_target, context_ids);
        let backend = NotConfiguredMigrationBackend;

        // Drive the async orchestrator on the module-local tokio runtime
        // (crate::runtime()). Same rationale as identity_execute_recovery:
        // the napi-rs worker thread has no tokio context.
        // Waits on no context actor and no host callback.
        let result =
            crate::block_on_shared(orchestrator.execute(&backend, &scp_clock::SystemClock))?
                .map_err(|e| {
                    NapiError::from(ScpNapiError::Identity {
                        message: format!("custody migration failed: {e}"),
                        code: codes::IDENT_1025.to_owned(),
                    })
                })?;

        serde_json::to_string(&result).map_err(|e| {
            NapiError::from(ScpNapiError::Identity {
                message: format!("failed to serialize custody migration result: {e}"),
                code: codes::IDENT_1026.to_owned(),
            })
        })
    }

    // ====================================================================
    // #1549 Phase 4 PR 4 — sub-slice B: discovery / petname / handle / scope.
    //
    // Migrates the stateful `discovery.rs` free functions to methods on
    // [`Scp`]. Pure helpers (`discovery_parse_address`,
    // `discovery_create_query`, `discovery_normalize_address`,
    // `context_discover`) are retained as free functions only — they touch
    // no bridge state.
    // ====================================================================

    /// Per-instance equivalent of `petname_set`.
    #[napi(js_name = "petnameSet")]
    pub fn petname_set(
        &self,
        owner_did: String,
        target_did: String,
        name: String,
    ) -> napi::Result<()> {
        use scp_did::DID;

        scp_ffi_common::validate::validate_did(&owner_did)
            .map_err(|e| NapiError::from(ScpNapiError::from(e)))?;
        if target_did.is_empty() {
            return Err(NapiError::from(ScpNapiError::Validation {
                message: "target_did must not be empty".to_owned(),
                code: codes::VALID_7111.to_owned(),
            }));
        }
        let mut guard = self.inner.core.petname_maps().lock().map_err(|e| {
            NapiError::from(ScpNapiError::Validation {
                message: format!("petname lock poisoned: {e}"),
                code: codes::VALID_7112.to_owned(),
            })
        })?;
        let map = guard.entry(owner_did).or_default();
        map.set_petname(DID::from(target_did.as_str()), name);
        Ok(())
    }

    /// Per-instance equivalent of `petname_remove`.
    #[napi(js_name = "petnameRemove")]
    pub fn petname_remove(&self, owner_did: String, target_did: String) -> napi::Result<()> {
        use scp_did::DID;

        scp_ffi_common::validate::validate_did(&owner_did)
            .map_err(|e| NapiError::from(ScpNapiError::from(e)))?;
        let mut guard = self.inner.core.petname_maps().lock().map_err(|e| {
            NapiError::from(ScpNapiError::Validation {
                message: format!("petname lock poisoned: {e}"),
                code: codes::VALID_7112.to_owned(),
            })
        })?;
        if let Some(map) = guard.get_mut(&owner_did) {
            map.remove_petname(&DID::from(target_did.as_str()));
        }
        Ok(())
    }

    /// Per-instance equivalent of `petname_set_context`.
    #[napi(js_name = "petnameSetContext")]
    pub fn petname_set_context(
        &self,
        owner_did: String,
        context_id: String,
        name: String,
    ) -> napi::Result<()> {
        scp_ffi_common::validate::validate_did(&owner_did)
            .map_err(|e| NapiError::from(ScpNapiError::from(e)))?;
        if context_id.is_empty() {
            return Err(NapiError::from(ScpNapiError::Validation {
                message: "context_id must not be empty".to_owned(),
                code: codes::VALID_7113.to_owned(),
            }));
        }
        let mut guard = self.inner.core.petname_maps().lock().map_err(|e| {
            NapiError::from(ScpNapiError::Validation {
                message: format!("petname lock poisoned: {e}"),
                code: codes::VALID_7112.to_owned(),
            })
        })?;
        let map = guard.entry(owner_did).or_default();
        map.set_context_petname(context_id, name);
        Ok(())
    }

    /// Per-instance equivalent of `petname_remove_context`.
    #[napi(js_name = "petnameRemoveContext")]
    pub fn petname_remove_context(
        &self,
        owner_did: String,
        context_id: String,
    ) -> napi::Result<()> {
        scp_ffi_common::validate::validate_did(&owner_did)
            .map_err(|e| NapiError::from(ScpNapiError::from(e)))?;
        let mut guard = self.inner.core.petname_maps().lock().map_err(|e| {
            NapiError::from(ScpNapiError::Validation {
                message: format!("petname lock poisoned: {e}"),
                code: codes::VALID_7112.to_owned(),
            })
        })?;
        if let Some(map) = guard.get_mut(&owner_did) {
            map.remove_context_petname(&context_id);
        }
        Ok(())
    }

    /// Per-instance equivalent of `petname_resolve_did`.
    #[napi(js_name = "petnameResolveDid")]
    pub fn petname_resolve_did(&self, owner_did: String, name: String) -> napi::Result<String> {
        scp_ffi_common::validate::validate_did(&owner_did)
            .map_err(|e| NapiError::from(ScpNapiError::from(e)))?;
        let guard = self.inner.core.petname_maps().lock().map_err(|e| {
            NapiError::from(ScpNapiError::Validation {
                message: format!("petname lock poisoned: {e}"),
                code: codes::VALID_7112.to_owned(),
            })
        })?;
        let dids: Vec<String> = guard
            .get(&owner_did)
            .map(|map| {
                map.resolve_did(&name)
                    .into_iter()
                    .map(|d| d.to_string())
                    .collect()
            })
            .unwrap_or_default();
        serde_json::to_string(&dids).map_err(|e| {
            NapiError::from(ScpNapiError::Validation {
                message: format!("failed to serialize petname resolve result: {e}"),
                code: codes::VALID_7114.to_owned(),
            })
        })
    }

    /// Per-instance equivalent of `petname_resolve_context`.
    #[napi(js_name = "petnameResolveContext")]
    pub fn petname_resolve_context(&self, owner_did: String, name: String) -> napi::Result<String> {
        scp_ffi_common::validate::validate_did(&owner_did)
            .map_err(|e| NapiError::from(ScpNapiError::from(e)))?;
        let guard = self.inner.core.petname_maps().lock().map_err(|e| {
            NapiError::from(ScpNapiError::Validation {
                message: format!("petname lock poisoned: {e}"),
                code: codes::VALID_7112.to_owned(),
            })
        })?;
        let ids: Vec<String> = guard
            .get(&owner_did)
            .map(|map| map.resolve_context(&name))
            .unwrap_or_default();
        serde_json::to_string(&ids).map_err(|e| {
            NapiError::from(ScpNapiError::Validation {
                message: format!("failed to serialize petname resolve result: {e}"),
                code: codes::VALID_7114.to_owned(),
            })
        })
    }

    /// Per-instance equivalent of `petname_get_for_did`.
    #[napi(js_name = "petnameGetForDid")]
    pub fn petname_get_for_did(
        &self,
        owner_did: String,
        target_did: String,
    ) -> napi::Result<Option<String>> {
        use scp_did::DID;

        scp_ffi_common::validate::validate_did(&owner_did)
            .map_err(|e| NapiError::from(ScpNapiError::from(e)))?;
        let guard = self.inner.core.petname_maps().lock().map_err(|e| {
            NapiError::from(ScpNapiError::Validation {
                message: format!("petname lock poisoned: {e}"),
                code: codes::VALID_7112.to_owned(),
            })
        })?;
        Ok(guard.get(&owner_did).and_then(|map| {
            map.petname_for_did(&DID::from(target_did.as_str()))
                .map(str::to_owned)
        }))
    }

    /// Per-instance equivalent of `petname_get_for_context`.
    #[napi(js_name = "petnameGetForContext")]
    pub fn petname_get_for_context(
        &self,
        owner_did: String,
        context_id: String,
    ) -> napi::Result<Option<String>> {
        scp_ffi_common::validate::validate_did(&owner_did)
            .map_err(|e| NapiError::from(ScpNapiError::from(e)))?;
        let guard = self.inner.core.petname_maps().lock().map_err(|e| {
            NapiError::from(ScpNapiError::Validation {
                message: format!("petname lock poisoned: {e}"),
                code: codes::VALID_7112.to_owned(),
            })
        })?;
        Ok(guard
            .get(&owner_did)
            .and_then(|map| map.petname_for_context(&context_id).map(str::to_owned)))
    }

    /// Applies a serialized petname event to the owner's petname map.
    ///
    /// The event JSON must match the `PetnameEvent` serde format (§22.9.2).
    /// This is the event-driven mutation path matching `PetnameMap::apply_event`.
    #[napi(js_name = "petnameApplyEvent")]
    pub fn petname_apply_event(&self, owner_did: String, event_json: String) -> napi::Result<()> {
        use scp_core::discovery::petnames::PetnameEvent;

        scp_ffi_common::validate::validate_did(&owner_did)
            .map_err(|e| NapiError::from(ScpNapiError::from(e)))?;
        let event: PetnameEvent = serde_json::from_str(&event_json).map_err(|e| {
            NapiError::from(ScpNapiError::Validation {
                message: format!("invalid petname event JSON: {e}"),
                code: codes::VALID_7115.to_owned(),
            })
        })?;
        let mut guard = self.inner.core.petname_maps().lock().map_err(|e| {
            NapiError::from(ScpNapiError::Validation {
                message: format!("petname lock poisoned: {e}"),
                code: codes::VALID_7112.to_owned(),
            })
        })?;
        let map = guard.entry(owner_did).or_default();
        map.apply_event(&event);
        Ok(())
    }

    /// Returns the number of DID petnames for an owner.
    ///
    /// Mirrors `PetnameMap::did_petname_count`.
    #[napi(js_name = "petnameDidCount")]
    pub fn petname_did_count(&self, owner_did: String) -> napi::Result<u32> {
        scp_ffi_common::validate::validate_did(&owner_did)
            .map_err(|e| NapiError::from(ScpNapiError::from(e)))?;
        let guard = self.inner.core.petname_maps().lock().map_err(|e| {
            NapiError::from(ScpNapiError::Validation {
                message: format!("petname lock poisoned: {e}"),
                code: codes::VALID_7112.to_owned(),
            })
        })?;
        let count = guard.get(&owner_did).map_or(
            0,
            scp_core::discovery::petnames::PetnameMap::did_petname_count,
        );
        u32::try_from(count).map_err(|_| {
            NapiError::from(ScpNapiError::Validation {
                message: "petname count exceeds u32::MAX".to_owned(),
                code: codes::VALID_7116.to_owned(),
            })
        })
    }

    /// Returns the number of context petnames for an owner.
    ///
    /// Mirrors `PetnameMap::context_petname_count`.
    #[napi(js_name = "petnameContextCount")]
    pub fn petname_context_count(&self, owner_did: String) -> napi::Result<u32> {
        scp_ffi_common::validate::validate_did(&owner_did)
            .map_err(|e| NapiError::from(ScpNapiError::from(e)))?;
        let guard = self.inner.core.petname_maps().lock().map_err(|e| {
            NapiError::from(ScpNapiError::Validation {
                message: format!("petname lock poisoned: {e}"),
                code: codes::VALID_7112.to_owned(),
            })
        })?;
        let count = guard.get(&owner_did).map_or(
            0,
            scp_core::discovery::petnames::PetnameMap::context_petname_count,
        );
        u32::try_from(count).map_err(|_| {
            NapiError::from(ScpNapiError::Validation {
                message: "petname count exceeds u32::MAX".to_owned(),
                code: codes::VALID_7116.to_owned(),
            })
        })
    }

    /// Per-instance equivalent of `handle_register`.
    #[napi(js_name = "handleRegister")]
    pub fn handle_register(
        &self,
        discovery_context_id: String,
        handle: String,
        target_json: String,
        registrant_did: String,
        description: Option<String>,
        tags: Option<Vec<String>>,
    ) -> napi::Result<String> {
        use scp_core::discovery::handles::{HandleMetadata, HandleRegisterParams, HandleRegistry};
        use scp_did::DID;

        let target =
            scp_ffi_common::petname_helpers::parse_handle_target(&target_json).map_err(|e| {
                NapiError::from(ScpNapiError::Validation {
                    message: e.message,
                    code: codes::VALID_7126.to_owned(),
                })
            })?;
        let params = HandleRegisterParams {
            handle,
            target,
            metadata: Some(HandleMetadata { description, tags }),
        };
        let mut guard = self.inner.core.handle_registries().lock().map_err(|e| {
            NapiError::from(ScpNapiError::Validation {
                message: format!("handle registry lock poisoned: {e}"),
                code: codes::VALID_7120.to_owned(),
            })
        })?;
        let registry = guard
            .entry(discovery_context_id.clone())
            .or_insert_with(|| HandleRegistry::new(discovery_context_id));
        let result = registry.register(
            &params,
            &DID::from(registrant_did.as_str()),
            &scp_clock::SystemClock,
        );
        serde_json::to_string(&result).map_err(|e| {
            NapiError::from(ScpNapiError::Validation {
                message: format!("failed to serialize handle register result: {e}"),
                code: codes::VALID_7122.to_owned(),
            })
        })
    }

    /// Per-instance equivalent of `handle_lookup`.
    #[napi(js_name = "handleLookup")]
    pub fn handle_lookup(
        &self,
        discovery_context_id: String,
        handle: String,
        type_filter: Option<String>,
    ) -> napi::Result<String> {
        use scp_core::discovery::handles::{HandleLookupParams, HandleTypeFilter};

        let filter = match type_filter.as_deref() {
            Some("identity") => Some(HandleTypeFilter::Identity),
            Some("context") => Some(HandleTypeFilter::Context),
            Some(other) => {
                return Err(NapiError::from(ScpNapiError::Validation {
                    message: format!(
                        "invalid type_filter '{other}': expected 'identity' or 'context'"
                    ),
                    code: codes::VALID_7123.to_owned(),
                }));
            }
            None => None,
        };
        let guard = self.inner.core.handle_registries().lock().map_err(|e| {
            NapiError::from(ScpNapiError::Validation {
                message: format!("handle registry lock poisoned: {e}"),
                code: codes::VALID_7120.to_owned(),
            })
        })?;
        let result = guard.get(&discovery_context_id).map_or_else(
            || scp_core::discovery::HandleLookupResult {
                results: Vec::new(),
            },
            |registry| {
                registry.lookup(&HandleLookupParams {
                    handle,
                    type_filter: filter,
                })
            },
        );
        serde_json::to_string(&result).map_err(|e| {
            NapiError::from(ScpNapiError::Validation {
                message: format!("failed to serialize handle lookup result: {e}"),
                code: codes::VALID_7124.to_owned(),
            })
        })
    }

    /// Per-instance equivalent of `handle_deregister`.
    #[napi(js_name = "handleDeregister")]
    pub fn handle_deregister(
        &self,
        discovery_context_id: String,
        handle: String,
        did: String,
    ) -> napi::Result<String> {
        use scp_core::discovery::handles::HandleDeregisterParams;
        use scp_did::DID;

        let mut guard = self.inner.core.handle_registries().lock().map_err(|e| {
            NapiError::from(ScpNapiError::Validation {
                message: format!("handle registry lock poisoned: {e}"),
                code: codes::VALID_7120.to_owned(),
            })
        })?;
        let result = guard.get_mut(&discovery_context_id).map_or_else(
            || scp_core::discovery::HandleDeregisterResult { removed: false },
            |registry| {
                registry.deregister(&HandleDeregisterParams {
                    handle,
                    did: DID::from(did.as_str()),
                })
            },
        );
        serde_json::to_string(&result).map_err(|e| {
            NapiError::from(ScpNapiError::Validation {
                message: format!("failed to serialize handle deregister result: {e}"),
                code: codes::VALID_7125.to_owned(),
            })
        })
    }

    /// Per-instance equivalent of `scope_register`.
    #[napi(js_name = "scopeRegister")]
    #[allow(clippy::too_many_arguments)]
    pub fn scope_register(
        &self,
        scope_context_id: String,
        name: String,
        target_context_id: String,
        relay_urls: Vec<String>,
        registrant_did: String,
        description: Option<String>,
        tags: Option<Vec<String>>,
    ) -> napi::Result<String> {
        use scp_did::DID;

        scp_ffi_common::validate::validate_context_id(&scope_context_id)
            .map_err(|e| NapiError::from(ScpNapiError::from(e)))?;
        scp_ffi_common::validate::validate_context_id(&target_context_id)
            .map_err(|e| NapiError::from(ScpNapiError::from(e)))?;
        scp_ffi_common::validate::validate_did(&registrant_did)
            .map_err(|e| NapiError::from(ScpNapiError::from(e)))?;
        for url in &relay_urls {
            scp_ffi_common::validate::validate_relay_url(url).map_err(|e| {
                NapiError::from(ScpNapiError::Validation {
                    message: e.to_string(),
                    code: codes::VALID_7135.to_owned(),
                })
            })?;
        }

        let params = scp_core::discovery::ScopeRegisterParams {
            name,
            target: scp_core::discovery::ScopeTarget {
                context_id: target_context_id,
                relay_urls,
            },
            metadata: if description.is_some() || tags.is_some() {
                Some(scp_core::discovery::ScopeMetadata { description, tags })
            } else {
                None
            },
        };

        let mut guard = self.inner.core.scope_registries().lock().map_err(|e| {
            NapiError::from(ScpNapiError::Validation {
                message: format!("scope registry lock poisoned: {e}"),
                code: codes::VALID_7130.to_owned(),
            })
        })?;

        let registry = guard
            .entry(scope_context_id.clone())
            .or_insert_with(|| scp_core::discovery::ScopeRegistry::new(scope_context_id));

        let result = registry
            .register(
                &params,
                &DID::from(registrant_did.as_str()),
                &scp_clock::SystemClock,
            )
            .map_err(|e| {
                NapiError::from(ScpNapiError::Validation {
                    message: format!("scope registration failed: {e}"),
                    code: codes::VALID_7131.to_owned(),
                })
            })?;

        serde_json::to_string(&result).map_err(|e| {
            NapiError::from(ScpNapiError::Validation {
                message: format!("failed to serialize scope register result: {e}"),
                code: codes::VALID_7132.to_owned(),
            })
        })
    }

    /// Per-instance equivalent of `scope_lookup`.
    #[napi(js_name = "scopeLookup")]
    pub fn scope_lookup(&self, scope_context_id: String, name: String) -> napi::Result<String> {
        scp_ffi_common::validate::validate_context_id(&scope_context_id)
            .map_err(|e| NapiError::from(ScpNapiError::from(e)))?;

        let guard = self.inner.core.scope_registries().lock().map_err(|e| {
            NapiError::from(ScpNapiError::Validation {
                message: format!("scope registry lock poisoned: {e}"),
                code: codes::VALID_7130.to_owned(),
            })
        })?;

        let result = match guard.get(&scope_context_id) {
            Some(registry) => registry
                .lookup(&scp_core::discovery::ScopeLookupParams { name })
                .map_err(|e| {
                    NapiError::from(ScpNapiError::Validation {
                        message: format!("scope lookup failed: {e}"),
                        code: codes::VALID_7133.to_owned(),
                    })
                })?,
            None => scp_core::discovery::ScopeLookupResult {
                results: Vec::new(),
            },
        };

        serde_json::to_string(&result).map_err(|e| {
            NapiError::from(ScpNapiError::Validation {
                message: format!("failed to serialize scope lookup result: {e}"),
                code: codes::VALID_7133.to_owned(),
            })
        })
    }

    /// Per-instance equivalent of `scope_deregister`.
    #[napi(js_name = "scopeDeregister")]
    pub fn scope_deregister(
        &self,
        scope_context_id: String,
        name: String,
        did: String,
    ) -> napi::Result<String> {
        use scp_did::DID;

        scp_ffi_common::validate::validate_context_id(&scope_context_id)
            .map_err(|e| NapiError::from(ScpNapiError::from(e)))?;
        scp_ffi_common::validate::validate_did(&did)
            .map_err(|e| NapiError::from(ScpNapiError::from(e)))?;

        let mut guard = self.inner.core.scope_registries().lock().map_err(|e| {
            NapiError::from(ScpNapiError::Validation {
                message: format!("scope registry lock poisoned: {e}"),
                code: codes::VALID_7130.to_owned(),
            })
        })?;

        let result = match guard.get_mut(&scope_context_id) {
            Some(registry) => registry
                .deregister(&scp_core::discovery::ScopeDeregisterParams {
                    name,
                    did: DID::from(did.as_str()),
                })
                .map_err(|e| {
                    NapiError::from(ScpNapiError::Validation {
                        message: format!("scope deregister failed: {e}"),
                        code: codes::VALID_7134.to_owned(),
                    })
                })?,
            None => scp_core::discovery::ScopeDeregisterResult { removed: false },
        };

        serde_json::to_string(&result).map_err(|e| {
            NapiError::from(ScpNapiError::Validation {
                message: format!("failed to serialize scope deregister result: {e}"),
                code: codes::VALID_7134.to_owned(),
            })
        })
    }

    /// Per-instance equivalent of `address_resolve` (spec §22.8).
    ///
    /// Returns a JSON object with two keys: `resolutions` holds the
    /// `AddressResolution` objects sorted by trust level, and
    /// `unavailable_layers` names each layer this build could not query,
    /// with the reason.
    pub async fn address_resolve(
        &self,
        owner_did: String,
        address: String,
        known_contexts_json: Option<String>,
    ) -> napi::Result<String> {
        use scp_ffi_common::petname_helpers::{
            LocalHandleQuerier, known_contexts_from_scope_registries,
        };

        if owner_did.is_empty() {
            return Err(NapiError::from(ScpNapiError::Validation {
                message: "owner_did must not be empty".to_owned(),
                code: codes::VALID_7110.to_owned(),
            }));
        }
        let core = &self.inner.core;
        let mut known_contexts: HashMap<String, String> =
            if let Some(ref json) = known_contexts_json {
                serde_json::from_str(json).map_err(|e| {
                    NapiError::from(ScpNapiError::Validation {
                        message: format!("invalid known_contexts_json: {e}"),
                        code: codes::VALID_7090.to_owned(),
                    })
                })?
            } else {
                let guard = core.handle_registries().lock().map_err(|e| {
                    NapiError::from(ScpNapiError::Validation {
                        message: format!("handle registry lock poisoned: {e}"),
                        code: codes::VALID_7120.to_owned(),
                    })
                })?;
                guard.keys().map(|k| (k.clone(), k.clone())).collect()
            };

        let scope_contexts = known_contexts_from_scope_registries(core);
        for (name, ctx_id) in scope_contexts {
            known_contexts.entry(name).or_insert(ctx_id);
        }
        let known_domains: Vec<&str> = Vec::new();
        let petname_map = {
            let guard = core.petname_maps().lock().map_err(|e| {
                NapiError::from(ScpNapiError::Validation {
                    message: format!("petname lock poisoned: {e}"),
                    code: codes::VALID_7112.to_owned(),
                })
            })?;
            guard.get(&owner_did).cloned().unwrap_or_default()
        };
        let mut resolver = scp_core::discovery::AddressResolver::new();
        let querier = LocalHandleQuerier::new(core);
        let outcome = resolver
            .resolve(
                &address,
                &petname_map,
                &querier,
                &known_contexts,
                &known_domains,
                &scp_clock::SystemClock,
            )
            .await
            .map_err(|e| {
                NapiError::from(ScpNapiError::Validation {
                    message: format!("address resolution failed: {e}"),
                    code: scp_ffi_common::petname_helpers::address_resolution_error_code(&e)
                        .to_owned(),
                })
            })?;
        // §22.8.2 ranks results by trust level, so a caller reads
        // `unavailable_layers` to learn which higher-trust layers this build
        // never queried. Returning the resolution array alone would hide that.
        let json_outcome =
            scp_ffi_common::petname_helpers::address_resolution_outcome_to_json(&outcome);
        serde_json::to_string(&json_outcome).map_err(|e| {
            NapiError::from(ScpNapiError::Validation {
                message: format!("failed to serialize address resolution results: {e}"),
                code: codes::VALID_7092.to_owned(),
            })
        })
    }

    /// The JS entry point of [`Self::address_resolve`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "addressResolve")]
    pub fn spawn_address_resolve<'env>(
        &self,
        env: &'env napi::Env,
        owner_did: String,
        address: String,
        known_contexts_json: Option<String>,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, String>> {
        let this = self.clone();
        env.spawn_future(async move {
            this.address_resolve(owner_did, address, known_contexts_json)
                .await
        })
    }

    // ====================================================================
    // #1549 Phase 4 PR 4 — sub-slice C: context operations on SCP.
    //
    // Each method delegates to the per-bridge-instance `_on` helpers in
    // [`crate::context`] / [`crate::outlets`], routing through `&*self.inner`
    // so operations are scoped to this `SCP`'s bridge instance. The
    // free-function façade that predated this migration was deleted in
    // the Phase 4 PR 4 demolition slice (ADR-048).
    // ====================================================================

    /// Per-instance equivalent of the free-function `context_create`.
    pub async fn context_create(
        &self,
        identity: &NapiIdentity,
        params_json: String,
    ) -> napi::Result<NapiContextHandle> {
        crate::napi_check_handle!(&self.inner.core, identity);
        crate::context::context_create_on(&self.inner, identity, params_json).await
    }

    /// The JS entry point of [`Self::context_create`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "contextCreate")]
    pub fn spawn_context_create<'env>(
        &self,
        env: &'env napi::Env,
        identity: &NapiIdentity,
        params_json: String,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, NapiContextHandle>> {
        let this = self.clone();
        let identity = identity.clone();
        env.spawn_future(async move {
            crate::napi_check_handle!(&this.inner.core, &identity);
            this.context_create(&identity, params_json).await
        })
    }

    /// Reserves a pooled MLS `KeyPackage` under the owning identity for a
    /// spawn-from-Welcome join (ADR-049 Phase 2J).
    ///
    /// Returns the opaque `{ reservationId, keyPackagePublic }` pair: the PUBLIC
    /// bytes are handed (out of band) to the context creator, who mints a
    /// Welcome addressed to this reservation; the `reservationId` is passed back
    /// to `contextJoinFromWelcome`. The joiner's private signer state never
    /// leaves the node. `owningDid` MUST be a locally-custodied identity.
    pub async fn reserve_key_package(
        &self,
        owning_did: String,
    ) -> napi::Result<NapiKeyPackageReservation> {
        crate::context::reserve_key_package_on(&self.inner, owning_did).await
    }

    /// The JS entry point of [`Self::reserve_key_package`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "reserveKeyPackage")]
    pub fn spawn_reserve_key_package<'env>(
        &self,
        env: &'env napi::Env,
        owning_did: String,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, NapiKeyPackageReservation>> {
        let this = self.clone();
        env.spawn_future(async move { this.reserve_key_package(owning_did).await })
    }

    /// Joins an existing SCP context by opening a received sealed, signed
    /// invitation bundle, standing the local (joiner) identity up as a
    /// send-capable participant (ADR-049 Phase 2J; FFI-02 Option A).
    ///
    /// Completes the reserve → invite → join handshake begun by
    /// `reserveKeyPackage`. The authoritative params + MLS Welcome travel INSIDE
    /// the `sealed` bundle (produced by the creator's `inviteMember`), which the
    /// runtime opens and authenticates — the joiner supplies no loose params. The
    /// joiner's §9.10.4 routing pseudonym is DERIVED from its locally-custodied
    /// identity (never caller-supplied); a non-custodied joiner hard-fails before
    /// the single-use `KeyPackage` is consumed. Returns an active
    /// [`NapiContextHandle`] rebuilt from the AUTHENTICATED bundle params.
    pub async fn context_join_from_welcome(
        &self,
        owning_did: String,
        sealed: NapiSealedInvitation,
        reservation_id: String,
    ) -> napi::Result<NapiContextHandle> {
        crate::context::context_join_from_welcome_on(
            &self.inner,
            owning_did,
            sealed,
            reservation_id,
        )
        .await
    }

    /// The JS entry point of [`Self::context_join_from_welcome`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "contextJoinFromWelcome")]
    pub fn spawn_context_join_from_welcome<'env>(
        &self,
        env: &'env napi::Env,
        owning_did: String,
        sealed: NapiSealedInvitation,
        reservation_id: String,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, NapiContextHandle>> {
        let this = self.clone();
        env.spawn_future(async move {
            this.context_join_from_welcome(owning_did, sealed, reservation_id)
                .await
        })
    }

    /// Invites a member to an existing context, producing a sealed, signed
    /// invitation bundle (ADR-049 Phase 2J; FFI-02 Option A).
    ///
    /// The creator (or admin) seals the context's genesis params + Welcome for
    /// the invitee under RFC 9180 HPKE, binding them to the invitee's
    /// `KeyPackage`. Only a `SingleAdmin` context is supported today: the invite
    /// is unilateral and returns a [`NapiInviteMemberOutcome`] whose `bundle` is
    /// the sealed `NapiSealedInvitation` — pass it directly to
    /// `contextJoinFromWelcome`. A voting-governed context throws (governed-
    /// context invitations are not yet implemented). `creatorDid` MUST be a
    /// locally-custodied identity; the invite is signed under its `#active` key.
    /// The bundle carries the context's stored relay set (§5.12.3.1
    /// `relay_urls`), which the runtime reads; the caller supplies none.
    pub async fn invite_member(
        &self,
        context_id: String,
        creator_did: String,
        invitee_did: String,
        invitee_key_package: Vec<u8>,
    ) -> napi::Result<NapiInviteMemberOutcome> {
        crate::context::invite_member_on(
            &self.inner,
            context_id,
            creator_did,
            invitee_did,
            invitee_key_package,
        )
        .await
    }

    /// The JS entry point of [`Self::invite_member`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "inviteMember")]
    pub fn spawn_invite_member<'env>(
        &self,
        env: &'env napi::Env,
        context_id: String,
        creator_did: String,
        invitee_did: String,
        invitee_key_package: Vec<u8>,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, NapiInviteMemberOutcome>> {
        let this = self.clone();
        env.spawn_future(async move {
            this.invite_member(context_id, creator_did, invitee_did, invitee_key_package)
                .await
        })
    }

    /// Per-instance equivalent of the free-function `context_join`.
    pub async fn context_join(
        &self,
        handle: &NapiContextHandle,
        identity_did: String,
        spending_ucan_jwt: Option<String>,
    ) -> napi::Result<()> {
        crate::napi_check_handle!(&self.inner.core, handle);
        crate::context::context_join_on(&self.inner, handle, identity_did, spending_ucan_jwt).await
    }

    /// The JS entry point of [`Self::context_join`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "contextJoin")]
    pub fn spawn_context_join<'env>(
        &self,
        env: &'env napi::Env,
        handle: &NapiContextHandle,
        identity_did: String,
        spending_ucan_jwt: Option<String>,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, ()>> {
        let this = self.clone();
        let handle = handle.clone();
        env.spawn_future(async move {
            crate::napi_check_handle!(&this.inner.core, &handle);

            this.context_join(&handle, identity_did, spending_ucan_jwt)
                .await
        })
    }

    /// Per-instance equivalent of the free-function `context_leave`.
    pub async fn context_leave(
        &self,
        handle: &NapiContextHandle,
        identity_did: String,
    ) -> napi::Result<()> {
        crate::napi_check_handle!(&self.inner.core, handle);
        crate::context::context_leave_on(&self.inner, handle, identity_did).await
    }

    /// The JS entry point of [`Self::context_leave`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "contextLeave")]
    pub fn spawn_context_leave<'env>(
        &self,
        env: &'env napi::Env,
        handle: &NapiContextHandle,
        identity_did: String,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, ()>> {
        let this = self.clone();
        let handle = handle.clone();
        env.spawn_future(async move {
            crate::napi_check_handle!(&this.inner.core, &handle);
            this.context_leave(&handle, identity_did).await
        })
    }

    /// Per-instance equivalent of the free-function `context_close`.
    pub async fn context_close(
        &self,
        handle: &NapiContextHandle,
        identity_did: String,
    ) -> napi::Result<()> {
        crate::napi_check_handle!(&self.inner.core, handle);
        crate::context::context_close_on(&self.inner, handle, identity_did).await
    }

    /// The JS entry point of [`Self::context_close`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "contextClose")]
    pub fn spawn_context_close<'env>(
        &self,
        env: &'env napi::Env,
        handle: &NapiContextHandle,
        identity_did: String,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, ()>> {
        let this = self.clone();
        let handle = handle.clone();
        env.spawn_future(async move {
            crate::napi_check_handle!(&this.inner.core, &handle);
            this.context_close(&handle, identity_did).await
        })
    }

    /// Per-instance equivalent of the free-function `context_send`.
    pub async fn context_send(
        &self,
        handle: &NapiContextHandle,
        identity_did: String,
        payload: Vec<u8>,
        spending_ucan_jwt: Option<String>,
    ) -> napi::Result<()> {
        crate::napi_check_handle!(&self.inner.core, handle);
        crate::context::context_send_on(
            &self.inner,
            handle,
            identity_did,
            payload,
            spending_ucan_jwt,
        )
        .await
    }

    /// The JS entry point of [`Self::context_send`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "contextSend")]
    pub fn spawn_context_send<'env>(
        &self,
        env: &'env napi::Env,
        handle: &NapiContextHandle,
        identity_did: String,
        payload: Vec<u8>,
        spending_ucan_jwt: Option<String>,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, ()>> {
        let this = self.clone();
        let handle = handle.clone();
        env.spawn_future(async move {
            crate::napi_check_handle!(&this.inner.core, &handle);

            this.context_send(&handle, identity_did, payload, spending_ucan_jwt)
                .await
        })
    }

    /// Per-instance equivalent of the free-function `context_subscribe`.
    pub async fn context_subscribe(
        &self,
        handle: &NapiContextHandle,
        identity_did: String,
        on_message: napi::threadsafe_function::ThreadsafeFunction<Option<NapiMessage>>,
    ) -> napi::Result<()> {
        crate::napi_check_handle!(&self.inner.core, handle);
        crate::context::context_subscribe_on(&self.inner, handle, identity_did, on_message).await
    }

    /// The JS entry point of [`Self::context_subscribe`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "contextSubscribe")]
    pub fn spawn_context_subscribe<'env>(
        &self,
        env: &'env napi::Env,
        handle: &NapiContextHandle,
        identity_did: String,
        on_message: napi::threadsafe_function::ThreadsafeFunction<Option<NapiMessage>>,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, ()>> {
        let this = self.clone();
        let handle = handle.clone();
        env.spawn_future(async move {
            crate::napi_check_handle!(&this.inner.core, &handle);

            this.context_subscribe(&handle, identity_did, on_message)
                .await
        })
    }

    /// Per-instance equivalent of the free-function `context_cancel_subscription`.
    #[napi(js_name = "contextCancelSubscription")]
    pub fn context_cancel_subscription(&self, handle: &NapiContextHandle) -> napi::Result<()> {
        crate::napi_check_handle!(&self.inner.core, handle);
        crate::context::context_cancel_subscription_on(&self.inner, handle)
    }

    /// Per-instance equivalent of the free-function `context_member_count`.
    pub async fn context_member_count(&self, handle: &NapiContextHandle) -> napi::Result<u32> {
        crate::napi_check_handle!(&self.inner.core, handle);
        crate::context::context_member_count_on(&self.inner, handle).await
    }

    /// The JS entry point of [`Self::context_member_count`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "contextMemberCount")]
    pub fn spawn_context_member_count<'env>(
        &self,
        env: &'env napi::Env,
        handle: &NapiContextHandle,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, u32>> {
        let this = self.clone();
        let handle = handle.clone();
        env.spawn_future(async move {
            crate::napi_check_handle!(&this.inner.core, &handle);
            this.context_member_count(&handle).await
        })
    }

    /// Reconnects `identity_did`'s contexts after an offline period,
    /// running the ADR-029 six-phase reconnection protocol for each of
    /// `contextIds` flagged `needs_reconnect` (§23.11).
    ///
    /// The driver lives at the FFI relay-client layer (ADR-029
    /// reconnection-driver addendum): it pulls relay-buffered messages via
    /// the `TransportManager` and reaches actor-owned reconnection state
    /// through the `Supervisor`. On success each context's `needs_reconnect`
    /// flag is cleared. Each context's offline tier is classified from its
    /// `last_relay_contact` in the instance's store.
    /// A context whose `last_relay_contact` is absent or cannot be read is
    /// reported `failed` with no tier and its own `failure_code`
    /// (`SCP-TRANS-5102` absent, `SCP-TRANS-5103` unreadable) and keeps
    /// `needs_reconnect` set; the other contexts reconnect.
    pub async fn context_reconnect(
        &self,
        identity_did: String,
        context_ids: Vec<String>,
    ) -> napi::Result<crate::context::NapiReconnectReport> {
        crate::context::context_reconnect_on(&self.inner, identity_did, context_ids).await
    }

    /// The JS entry point of [`Self::context_reconnect`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "contextReconnect")]
    pub fn spawn_context_reconnect<'env>(
        &self,
        env: &'env napi::Env,
        identity_did: String,
        context_ids: Vec<String>,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, crate::context::NapiReconnectReport>>
    {
        let this = self.clone();
        env.spawn_future(async move { this.context_reconnect(identity_did, context_ids).await })
    }

    /// Enables push: registers the device's push `token` for `platform` with
    /// every relay in the relay set and resolves to each relay's result
    /// (story PUSH-015, ADR-025 criterion 4).
    ///
    /// # Errors
    ///
    /// `SCP-VALID-7004` for an empty token, `SCP-CTX-2138` for a shut-down
    /// instance, `SCP-IDENT-1002` for one with no local member DID, and
    /// otherwise `SCP-TRANS-5104`: the device has no P-256 `#active` signing
    /// key to sign a `PushRegistration` with.
    pub async fn push_enable(
        &self,
        platform: crate::push::NapiPushPlatform,
        token: Vec<u8>,
    ) -> napi::Result<crate::push::NapiPushRelayOutcomes> {
        crate::push::push_enable_on(&self.inner, platform, &token).await
    }

    /// The JS entry point of [`Self::push_enable`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "pushEnable")]
    pub fn spawn_push_enable<'env>(
        &self,
        env: &'env napi::Env,
        platform: crate::push::NapiPushPlatform,
        token: Vec<u8>,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, crate::push::NapiPushRelayOutcomes>>
    {
        let this = self.clone();
        env.spawn_future(async move { this.push_enable(platform, token).await })
    }

    /// Disables push: deregisters the device's push token from every relay
    /// it registered with and resolves to each relay's result (story
    /// PUSH-015).
    ///
    /// # Errors
    ///
    /// `SCP-CTX-2138` for a shut-down instance, `SCP-IDENT-1002` for one with
    /// no local member DID, and otherwise `SCP-TRANS-5104`: the device has no
    /// P-256 `#active` signing key to sign a `PushDeregistration` with.
    pub async fn push_disable(&self) -> napi::Result<crate::push::NapiPushRelayOutcomes> {
        crate::push::push_disable_on(&self.inner).await
    }

    /// The JS entry point of [`Self::push_disable`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "pushDisable")]
    pub fn spawn_push_disable<'env>(
        &self,
        env: &'env napi::Env,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, crate::push::NapiPushRelayOutcomes>>
    {
        let this = self.clone();
        env.spawn_future(async move { this.push_disable().await })
    }

    /// Handles a silent push: `payload` is what the enabled platform
    /// delivered (story PUSH-015, ADR-029 §2 push-wake pull). A shut-down
    /// instance resolves to the `failed` outcome `SCP-TRANS-5085`.
    ///
    /// # Errors
    ///
    /// `SCP-TRANS-5105` when push is not enabled, `SCP-TRANS-5080` for a
    /// payload that is not the enabled platform's wake signal (no connection
    /// opens). Every later failure is a `failed` outcome.
    pub async fn push_handle_wake(
        &self,
        payload: Vec<u8>,
    ) -> napi::Result<crate::push::NapiWakeOutcome> {
        crate::push::push_handle_wake_on(&self.inner, &payload).await
    }

    /// The JS entry point of [`Self::push_handle_wake`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "pushHandleWake")]
    pub fn spawn_push_handle_wake<'env>(
        &self,
        env: &'env napi::Env,
        payload: Vec<u8>,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, crate::push::NapiWakeOutcome>> {
        let this = self.clone();
        env.spawn_future(async move { this.push_handle_wake(payload).await })
    }

    /// Per-instance equivalent of the free-function `context_is_member`.
    pub async fn context_is_member(
        &self,
        handle: &NapiContextHandle,
        did: String,
    ) -> napi::Result<bool> {
        crate::napi_check_handle!(&self.inner.core, handle);
        crate::context::context_is_member_on(&self.inner, handle, did).await
    }

    /// The JS entry point of [`Self::context_is_member`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "contextIsMember")]
    pub fn spawn_context_is_member<'env>(
        &self,
        env: &'env napi::Env,
        handle: &NapiContextHandle,
        did: String,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, bool>> {
        let this = self.clone();
        let handle = handle.clone();
        env.spawn_future(async move {
            crate::napi_check_handle!(&this.inner.core, &handle);
            this.context_is_member(&handle, did).await
        })
    }

    /// Per-instance equivalent of the free-function `context_member_dids`.
    pub async fn context_member_dids(
        &self,
        handle: &NapiContextHandle,
    ) -> napi::Result<Vec<String>> {
        crate::napi_check_handle!(&self.inner.core, handle);
        crate::context::context_member_dids_on(&self.inner, handle).await
    }

    /// The JS entry point of [`Self::context_member_dids`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "contextMemberDids")]
    pub fn spawn_context_member_dids<'env>(
        &self,
        env: &'env napi::Env,
        handle: &NapiContextHandle,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, Vec<String>>> {
        let this = self.clone();
        let handle = handle.clone();
        env.spawn_future(async move {
            crate::napi_check_handle!(&this.inner.core, &handle);
            this.context_member_dids(&handle).await
        })
    }

    /// Per-instance equivalent of the free-function `context_member_role`.
    pub async fn context_member_role(
        &self,
        handle: &NapiContextHandle,
        did: String,
    ) -> napi::Result<Option<String>> {
        crate::napi_check_handle!(&self.inner.core, handle);
        crate::context::context_member_role_on(&self.inner, handle, did).await
    }

    /// The JS entry point of [`Self::context_member_role`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "contextMemberRole")]
    pub fn spawn_context_member_role<'env>(
        &self,
        env: &'env napi::Env,
        handle: &NapiContextHandle,
        did: String,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, Option<String>>> {
        let this = self.clone();
        let handle = handle.clone();
        env.spawn_future(async move {
            crate::napi_check_handle!(&this.inner.core, &handle);
            this.context_member_role(&handle, did).await
        })
    }

    /// Per-instance equivalent of the free-function `context_drain_events`.
    pub async fn context_drain_events(
        &self,
        handle: &NapiContextHandle,
    ) -> napi::Result<Vec<String>> {
        crate::napi_check_handle!(&self.inner.core, handle);
        crate::context::context_drain_events_on(&self.inner, handle).await
    }

    /// The JS entry point of [`Self::context_drain_events`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "contextDrainEvents")]
    pub fn spawn_context_drain_events<'env>(
        &self,
        env: &'env napi::Env,
        handle: &NapiContextHandle,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, Vec<String>>> {
        let this = self.clone();
        let handle = handle.clone();
        env.spawn_future(async move {
            crate::napi_check_handle!(&this.inner.core, &handle);
            this.context_drain_events(&handle).await
        })
    }

    /// Per-instance equivalent of the free-function `access_key_generate`.
    pub async fn access_key_generate(
        &self,
        context_id: String,
        member_did: String,
        caller_did: String,
    ) -> napi::Result<()> {
        crate::context::access_key_generate_on(&self.inner, context_id, member_did, caller_did)
            .await
    }

    /// The JS entry point of [`Self::access_key_generate`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "accessKeyGenerate")]
    pub fn spawn_access_key_generate<'env>(
        &self,
        env: &'env napi::Env,
        context_id: String,
        member_did: String,
        caller_did: String,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, ()>> {
        let this = self.clone();
        env.spawn_future(async move {
            this.access_key_generate(context_id, member_did, caller_did)
                .await
        })
    }

    /// Per-instance equivalent of the free-function `access_key_revoke`.
    pub async fn access_key_revoke(
        &self,
        context_id: String,
        member_did: String,
        caller_did: String,
    ) -> napi::Result<()> {
        crate::context::access_key_revoke_on(&self.inner, context_id, member_did, caller_did).await
    }

    /// The JS entry point of [`Self::access_key_revoke`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "accessKeyRevoke")]
    pub fn spawn_access_key_revoke<'env>(
        &self,
        env: &'env napi::Env,
        context_id: String,
        member_did: String,
        caller_did: String,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, ()>> {
        let this = self.clone();
        env.spawn_future(async move {
            this.access_key_revoke(context_id, member_did, caller_did)
                .await
        })
    }

    /// Per-instance equivalent of the free-function `access_key_restore`.
    pub async fn access_key_restore(
        &self,
        context_id: String,
        member_did: String,
        caller_did: String,
    ) -> napi::Result<()> {
        crate::context::access_key_restore_on(&self.inner, context_id, member_did, caller_did).await
    }

    /// The JS entry point of [`Self::access_key_restore`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "accessKeyRestore")]
    pub fn spawn_access_key_restore<'env>(
        &self,
        env: &'env napi::Env,
        context_id: String,
        member_did: String,
        caller_did: String,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, ()>> {
        let this = self.clone();
        env.spawn_future(async move {
            this.access_key_restore(context_id, member_did, caller_did)
                .await
        })
    }

    /// Per-instance equivalent of the free-function `context_broadcast_subscriber_count`.
    pub async fn context_broadcast_subscriber_count(
        &self,
        handle: &NapiContextHandle,
    ) -> napi::Result<Option<u32>> {
        crate::napi_check_handle!(&self.inner.core, handle);
        crate::context::context_broadcast_subscriber_count_on(&self.inner, handle).await
    }

    /// The JS entry point of [`Self::context_broadcast_subscriber_count`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "contextBroadcastSubscriberCount")]
    pub fn spawn_context_broadcast_subscriber_count<'env>(
        &self,
        env: &'env napi::Env,
        handle: &NapiContextHandle,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, Option<u32>>> {
        let this = self.clone();
        let handle = handle.clone();
        env.spawn_future(async move {
            crate::napi_check_handle!(&this.inner.core, &handle);
            this.context_broadcast_subscriber_count(&handle).await
        })
    }

    /// Per-instance equivalent of the free-function `context_is_broadcast_subscriber`.
    pub async fn context_is_broadcast_subscriber(
        &self,
        handle: &NapiContextHandle,
        did: String,
    ) -> napi::Result<bool> {
        crate::napi_check_handle!(&self.inner.core, handle);
        crate::context::context_is_broadcast_subscriber_on(&self.inner, handle, did).await
    }

    /// The JS entry point of [`Self::context_is_broadcast_subscriber`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "contextIsBroadcastSubscriber")]
    pub fn spawn_context_is_broadcast_subscriber<'env>(
        &self,
        env: &'env napi::Env,
        handle: &NapiContextHandle,
        did: String,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, bool>> {
        let this = self.clone();
        let handle = handle.clone();
        env.spawn_future(async move {
            crate::napi_check_handle!(&this.inner.core, &handle);
            this.context_is_broadcast_subscriber(&handle, did).await
        })
    }

    /// Per-instance equivalent of the free-function `context_broadcast_admission`.
    pub async fn context_broadcast_admission(
        &self,
        handle: &NapiContextHandle,
    ) -> napi::Result<Option<String>> {
        crate::napi_check_handle!(&self.inner.core, handle);
        crate::context::context_broadcast_admission_on(&self.inner, handle).await
    }

    /// The JS entry point of [`Self::context_broadcast_admission`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "contextBroadcastAdmission")]
    pub fn spawn_context_broadcast_admission<'env>(
        &self,
        env: &'env napi::Env,
        handle: &NapiContextHandle,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, Option<String>>> {
        let this = self.clone();
        let handle = handle.clone();
        env.spawn_future(async move {
            crate::napi_check_handle!(&this.inner.core, &handle);
            this.context_broadcast_admission(&handle).await
        })
    }

    /// Per-instance equivalent of the free-function `broadcast_subscribe`.
    ///
    /// For a GATED broadcast context, `messagesReadUcanJwt` MUST carry the
    /// `messages:read` JWT issued to `subscriberDid` by the context admin/creator
    /// (spec §5.14.4).
    pub async fn broadcast_subscribe(
        &self,
        handle: &NapiContextHandle,
        subscriber_did: String,
        messages_read_ucan_jwt: Option<String>,
    ) -> napi::Result<()> {
        crate::napi_check_handle!(&self.inner.core, handle);
        crate::context::broadcast_subscribe_on(
            &self.inner,
            handle,
            subscriber_did,
            messages_read_ucan_jwt,
        )
        .await
    }

    /// The JS entry point of [`Self::broadcast_subscribe`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "broadcastSubscribe")]
    pub fn spawn_broadcast_subscribe<'env>(
        &self,
        env: &'env napi::Env,
        handle: &NapiContextHandle,
        subscriber_did: String,
        messages_read_ucan_jwt: Option<String>,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, ()>> {
        let this = self.clone();
        let handle = handle.clone();
        env.spawn_future(async move {
            crate::napi_check_handle!(&this.inner.core, &handle);

            this.broadcast_subscribe(&handle, subscriber_did, messages_read_ucan_jwt)
                .await
        })
    }

    /// Per-instance equivalent of the free-function `broadcast_unsubscribe`.
    pub async fn broadcast_unsubscribe(
        &self,
        handle: &NapiContextHandle,
        subscriber_did: String,
        rotate_keys: Option<bool>,
    ) -> napi::Result<()> {
        crate::napi_check_handle!(&self.inner.core, handle);
        crate::context::broadcast_unsubscribe_on(&self.inner, handle, subscriber_did, rotate_keys)
            .await
    }

    /// The JS entry point of [`Self::broadcast_unsubscribe`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "broadcastUnsubscribe")]
    pub fn spawn_broadcast_unsubscribe<'env>(
        &self,
        env: &'env napi::Env,
        handle: &NapiContextHandle,
        subscriber_did: String,
        rotate_keys: Option<bool>,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, ()>> {
        let this = self.clone();
        let handle = handle.clone();
        env.spawn_future(async move {
            crate::napi_check_handle!(&this.inner.core, &handle);

            this.broadcast_unsubscribe(&handle, subscriber_did, rotate_keys)
                .await
        })
    }

    /// Per-instance equivalent of the free-function `broadcast_publish`.
    pub async fn broadcast_publish(
        &self,
        handle: &NapiContextHandle,
        author_did: String,
        payload: Vec<u8>,
    ) -> napi::Result<()> {
        crate::napi_check_handle!(&self.inner.core, handle);
        crate::context::broadcast_publish_on(&self.inner, handle, author_did, payload).await
    }

    /// The JS entry point of [`Self::broadcast_publish`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "broadcastPublish")]
    pub fn spawn_broadcast_publish<'env>(
        &self,
        env: &'env napi::Env,
        handle: &NapiContextHandle,
        author_did: String,
        payload: Vec<u8>,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, ()>> {
        let this = self.clone();
        let handle = handle.clone();
        env.spawn_future(async move {
            crate::napi_check_handle!(&this.inner.core, &handle);
            this.broadcast_publish(&handle, author_did, payload).await
        })
    }

    /// Per-instance equivalent of the free-function `broadcast_publish_asset`.
    pub async fn broadcast_publish_asset(
        &self,
        handle: &NapiContextHandle,
        author_did: String,
        asset: NapiAssetEntry,
        deploy_id: Option<String>,
    ) -> napi::Result<NapiPublishResult> {
        crate::napi_check_handle!(&self.inner.core, handle);
        crate::context::broadcast_publish_asset_on(
            &self.inner,
            handle,
            author_did,
            asset,
            deploy_id,
        )
        .await
    }

    /// The JS entry point of [`Self::broadcast_publish_asset`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "broadcastPublishAsset")]
    pub fn spawn_broadcast_publish_asset<'env>(
        &self,
        env: &'env napi::Env,
        handle: &NapiContextHandle,
        author_did: String,
        asset: NapiAssetEntry,
        deploy_id: Option<String>,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, NapiPublishResult>> {
        let this = self.clone();
        let handle = handle.clone();
        env.spawn_future(async move {
            crate::napi_check_handle!(&this.inner.core, &handle);

            this.broadcast_publish_asset(&handle, author_did, asset, deploy_id)
                .await
        })
    }

    /// Per-instance equivalent of the free-function `broadcast_publish_assets`.
    pub async fn broadcast_publish_assets(
        &self,
        handle: &NapiContextHandle,
        author_did: String,
        assets: Vec<NapiAssetEntry>,
        deploy_id: Option<String>,
    ) -> napi::Result<NapiBatchPublishResult> {
        crate::napi_check_handle!(&self.inner.core, handle);
        crate::context::broadcast_publish_assets_on(
            &self.inner,
            handle,
            author_did,
            assets,
            deploy_id,
        )
        .await
    }

    /// The JS entry point of [`Self::broadcast_publish_assets`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "broadcastPublishAssets")]
    pub fn spawn_broadcast_publish_assets<'env>(
        &self,
        env: &'env napi::Env,
        handle: &NapiContextHandle,
        author_did: String,
        assets: Vec<NapiAssetEntry>,
        deploy_id: Option<String>,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, NapiBatchPublishResult>> {
        let this = self.clone();
        let handle = handle.clone();
        env.spawn_future(async move {
            crate::napi_check_handle!(&this.inner.core, &handle);

            this.broadcast_publish_assets(&handle, author_did, assets, deploy_id)
                .await
        })
    }

    /// Per-instance equivalent of the free-function `broadcast_block_subscriber`.
    pub async fn broadcast_block_subscriber(
        &self,
        handle: &NapiContextHandle,
        subscriber_did: String,
        blocker_did: String,
    ) -> napi::Result<()> {
        crate::napi_check_handle!(&self.inner.core, handle);
        crate::context::broadcast_block_subscriber_on(
            &self.inner,
            handle,
            subscriber_did,
            blocker_did,
        )
        .await
    }

    /// The JS entry point of [`Self::broadcast_block_subscriber`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "broadcastBlockSubscriber")]
    pub fn spawn_broadcast_block_subscriber<'env>(
        &self,
        env: &'env napi::Env,
        handle: &NapiContextHandle,
        subscriber_did: String,
        blocker_did: String,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, ()>> {
        let this = self.clone();
        let handle = handle.clone();
        env.spawn_future(async move {
            crate::napi_check_handle!(&this.inner.core, &handle);

            this.broadcast_block_subscriber(&handle, subscriber_did, blocker_did)
                .await
        })
    }

    /// Per-instance equivalent of the free-function `broadcast_unblock_subscriber`.
    pub async fn broadcast_unblock_subscriber(
        &self,
        handle: &NapiContextHandle,
        subscriber_did: String,
        unblocker_did: String,
    ) -> napi::Result<()> {
        crate::napi_check_handle!(&self.inner.core, handle);
        crate::context::broadcast_unblock_subscriber_on(
            &self.inner,
            handle,
            subscriber_did,
            unblocker_did,
        )
        .await
    }

    /// The JS entry point of [`Self::broadcast_unblock_subscriber`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "broadcastUnblockSubscriber")]
    pub fn spawn_broadcast_unblock_subscriber<'env>(
        &self,
        env: &'env napi::Env,
        handle: &NapiContextHandle,
        subscriber_did: String,
        unblocker_did: String,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, ()>> {
        let this = self.clone();
        let handle = handle.clone();
        env.spawn_future(async move {
            crate::napi_check_handle!(&this.inner.core, &handle);

            this.broadcast_unblock_subscriber(&handle, subscriber_did, unblocker_did)
                .await
        })
    }

    /// Per-instance equivalent of the free-function `broadcast_handle_key_request`.
    ///
    /// `wrapping_pubkey` is the requester's 65-byte uncompressed DHKEM(P-256)
    /// public key; any other length or an invalid point is a validation error.
    /// The broadcast key is HPKE-sealed to it inside the protocol layer
    /// (§5.14.2, §9.5).
    /// Returns `Some(json)` (a serialized `SealedBroadcastKey`) on grant or
    /// `None` on deny.
    pub async fn broadcast_handle_key_request(
        &self,
        handle: &NapiContextHandle,
        author_did: String,
        requester_did: String,
        wrapping_pubkey: Vec<u8>,
    ) -> napi::Result<Option<String>> {
        crate::napi_check_handle!(&self.inner.core, handle);
        crate::context::broadcast_handle_key_request_on(
            &self.inner,
            handle,
            author_did,
            requester_did,
            wrapping_pubkey,
        )
        .await
    }

    /// The JS entry point of [`Self::broadcast_handle_key_request`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "broadcastHandleKeyRequest")]
    pub fn spawn_broadcast_handle_key_request<'env>(
        &self,
        env: &'env napi::Env,
        handle: &NapiContextHandle,
        author_did: String,
        requester_did: String,
        wrapping_pubkey: Vec<u8>,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, Option<String>>> {
        let this = self.clone();
        let handle = handle.clone();
        env.spawn_future(async move {
            crate::napi_check_handle!(&this.inner.core, &handle);

            this.broadcast_handle_key_request(&handle, author_did, requester_did, wrapping_pubkey)
                .await
        })
    }

    /// Executes a previously-approved governance proposal BY ID. Takes only
    /// `(handle, proposalIdHex)`: the executor and consequence subject are
    /// resolved from the tracked proposal's proposer inside the runtime, never
    /// from a caller-supplied DID.
    pub async fn context_execute_governance_action(
        &self,
        handle: &NapiContextHandle,
        proposal_id_hex: String,
    ) -> napi::Result<String> {
        crate::napi_check_handle!(&self.inner.core, handle);
        crate::context::context_execute_governance_action_on(&self.inner, handle, proposal_id_hex)
            .await
    }

    /// The JS entry point of [`Self::context_execute_governance_action`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "contextExecuteGovernanceAction")]
    pub fn spawn_context_execute_governance_action<'env>(
        &self,
        env: &'env napi::Env,
        handle: &NapiContextHandle,
        proposal_id_hex: String,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, String>> {
        let this = self.clone();
        let handle = handle.clone();
        env.spawn_future(async move {
            crate::napi_check_handle!(&this.inner.core, &handle);

            this.context_execute_governance_action(&handle, proposal_id_hex)
                .await
        })
    }

    /// Per-instance equivalent of the free-function `context_governance_propose`.
    pub async fn context_governance_propose(
        &self,
        handle: &NapiContextHandle,
        action_json: String,
        proposer_did: String,
    ) -> napi::Result<String> {
        crate::napi_check_handle!(&self.inner.core, handle);
        crate::context::context_governance_propose_on(
            &self.inner,
            handle,
            action_json,
            proposer_did,
        )
        .await
    }

    /// The JS entry point of [`Self::context_governance_propose`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "contextGovernancePropose")]
    pub fn spawn_context_governance_propose<'env>(
        &self,
        env: &'env napi::Env,
        handle: &NapiContextHandle,
        action_json: String,
        proposer_did: String,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, String>> {
        let this = self.clone();
        let handle = handle.clone();
        env.spawn_future(async move {
            crate::napi_check_handle!(&this.inner.core, &handle);

            this.context_governance_propose(&handle, action_json, proposer_did)
                .await
        })
    }

    /// Proposes `ModifyCapabilityRequirements` (spec 07 §7.3.4.4):
    /// `requirements_json` is the complete new list as a JSON array, and `[]`
    /// clears it. A malformed list throws `SCP-VALID-7000`, a requirement
    /// that breaks a §7.3.4.4 rule throws its own code (7147, 7148, 7150).
    pub async fn context_governance_modify_capability_requirements(
        &self,
        handle: &NapiContextHandle,
        requirements_json: String,
        proposer_did: String,
    ) -> napi::Result<String> {
        crate::napi_check_handle!(&self.inner.core, handle);
        crate::context::context_governance_modify_capability_requirements_on(
            &self.inner,
            handle,
            requirements_json,
            proposer_did,
        )
        .await
    }

    /// The JS entry point of [`Self::context_governance_modify_capability_requirements`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "contextGovernanceModifyCapabilityRequirements")]
    pub fn spawn_context_governance_modify_capability_requirements<'env>(
        &self,
        env: &'env napi::Env,
        handle: &NapiContextHandle,
        requirements_json: String,
        proposer_did: String,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, String>> {
        let this = self.clone();
        let handle = handle.clone();
        env.spawn_future(async move {
            crate::napi_check_handle!(&this.inner.core, &handle);

            this.context_governance_modify_capability_requirements(
                &handle,
                requirements_json,
                proposer_did,
            )
            .await
        })
    }

    /// Per-instance equivalent of the free-function `context_governance_approve`.
    pub async fn context_governance_approve(
        &self,
        handle: &NapiContextHandle,
        proposal_id_hex: String,
        voter_did: String,
    ) -> napi::Result<String> {
        crate::napi_check_handle!(&self.inner.core, handle);
        crate::context::context_governance_approve_on(
            &self.inner,
            handle,
            proposal_id_hex,
            voter_did,
        )
        .await
    }

    /// The JS entry point of [`Self::context_governance_approve`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "contextGovernanceApprove")]
    pub fn spawn_context_governance_approve<'env>(
        &self,
        env: &'env napi::Env,
        handle: &NapiContextHandle,
        proposal_id_hex: String,
        voter_did: String,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, String>> {
        let this = self.clone();
        let handle = handle.clone();
        env.spawn_future(async move {
            crate::napi_check_handle!(&this.inner.core, &handle);

            this.context_governance_approve(&handle, proposal_id_hex, voter_did)
                .await
        })
    }

    /// Per-instance equivalent of the free-function `context_governance_reject`.
    pub async fn context_governance_reject(
        &self,
        handle: &NapiContextHandle,
        proposal_id_hex: String,
        voter_did: String,
    ) -> napi::Result<String> {
        crate::napi_check_handle!(&self.inner.core, handle);
        crate::context::context_governance_reject_on(
            &self.inner,
            handle,
            proposal_id_hex,
            voter_did,
        )
        .await
    }

    /// The JS entry point of [`Self::context_governance_reject`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "contextGovernanceReject")]
    pub fn spawn_context_governance_reject<'env>(
        &self,
        env: &'env napi::Env,
        handle: &NapiContextHandle,
        proposal_id_hex: String,
        voter_did: String,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, String>> {
        let this = self.clone();
        let handle = handle.clone();
        env.spawn_future(async move {
            crate::napi_check_handle!(&this.inner.core, &handle);

            this.context_governance_reject(&handle, proposal_id_hex, voter_did)
                .await
        })
    }

    /// Per-instance equivalent of the free-function `context_governance_withdraw`.
    pub async fn context_governance_withdraw(
        &self,
        handle: &NapiContextHandle,
        proposal_id_hex: String,
        voter_did: String,
    ) -> napi::Result<String> {
        crate::napi_check_handle!(&self.inner.core, handle);
        crate::context::context_governance_withdraw_on(
            &self.inner,
            handle,
            proposal_id_hex,
            voter_did,
        )
        .await
    }

    /// The JS entry point of [`Self::context_governance_withdraw`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "contextGovernanceWithdraw")]
    pub fn spawn_context_governance_withdraw<'env>(
        &self,
        env: &'env napi::Env,
        handle: &NapiContextHandle,
        proposal_id_hex: String,
        voter_did: String,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, String>> {
        let this = self.clone();
        let handle = handle.clone();
        env.spawn_future(async move {
            crate::napi_check_handle!(&this.inner.core, &handle);

            this.context_governance_withdraw(&handle, proposal_id_hex, voter_did)
                .await
        })
    }

    /// Per-instance equivalent of the free-function `context_governance_get_proposal`.
    pub async fn context_governance_get_proposal(
        &self,
        handle: &NapiContextHandle,
        proposal_id_hex: String,
    ) -> napi::Result<String> {
        crate::napi_check_handle!(&self.inner.core, handle);
        crate::context::context_governance_get_proposal_on(&self.inner, handle, proposal_id_hex)
            .await
    }

    /// The JS entry point of [`Self::context_governance_get_proposal`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "contextGovernanceGetProposal")]
    pub fn spawn_context_governance_get_proposal<'env>(
        &self,
        env: &'env napi::Env,
        handle: &NapiContextHandle,
        proposal_id_hex: String,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, String>> {
        let this = self.clone();
        let handle = handle.clone();
        env.spawn_future(async move {
            crate::napi_check_handle!(&this.inner.core, &handle);

            this.context_governance_get_proposal(&handle, proposal_id_hex)
                .await
        })
    }

    /// Per-instance equivalent of the free-function `context_governance_list_proposals`.
    pub async fn context_governance_list_proposals(
        &self,
        handle: &NapiContextHandle,
    ) -> napi::Result<String> {
        crate::napi_check_handle!(&self.inner.core, handle);
        crate::context::context_governance_list_proposals_on(&self.inner, handle).await
    }

    /// The JS entry point of [`Self::context_governance_list_proposals`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "contextGovernanceListProposals")]
    pub fn spawn_context_governance_list_proposals<'env>(
        &self,
        env: &'env napi::Env,
        handle: &NapiContextHandle,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, String>> {
        let this = self.clone();
        let handle = handle.clone();
        env.spawn_future(async move {
            crate::napi_check_handle!(&this.inner.core, &handle);
            this.context_governance_list_proposals(&handle).await
        })
    }

    /// Per-instance equivalent of the free-function `context_apply_pending_ceiling_modification`.
    pub async fn context_apply_pending_ceiling_modification(
        &self,
        handle: &NapiContextHandle,
        current_timestamp: f64,
    ) -> napi::Result<bool> {
        crate::napi_check_handle!(&self.inner.core, handle);
        crate::context::context_apply_pending_ceiling_modification_on(
            &self.inner,
            handle,
            current_timestamp,
        )
        .await
    }

    /// The JS entry point of [`Self::context_apply_pending_ceiling_modification`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "contextApplyPendingCeilingModification")]
    pub fn spawn_context_apply_pending_ceiling_modification<'env>(
        &self,
        env: &'env napi::Env,
        handle: &NapiContextHandle,
        current_timestamp: f64,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, bool>> {
        let this = self.clone();
        let handle = handle.clone();
        env.spawn_future(async move {
            crate::napi_check_handle!(&this.inner.core, &handle);

            this.context_apply_pending_ceiling_modification(&handle, current_timestamp)
                .await
        })
    }

    /// Per-instance equivalent of the free-function `context_finalize_close`.
    pub async fn context_finalize_close(&self, handle: &NapiContextHandle) -> napi::Result<()> {
        crate::napi_check_handle!(&self.inner.core, handle);
        crate::context::context_finalize_close_on(&self.inner, handle).await
    }

    /// The JS entry point of [`Self::context_finalize_close`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "contextFinalizeClose")]
    pub fn spawn_context_finalize_close<'env>(
        &self,
        env: &'env napi::Env,
        handle: &NapiContextHandle,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, ()>> {
        let this = self.clone();
        let handle = handle.clone();
        env.spawn_future(async move {
            crate::napi_check_handle!(&this.inner.core, &handle);
            this.context_finalize_close(&handle).await
        })
    }

    /// Per-instance equivalent of the free-function `context_create_governance_checkpoint`.
    #[allow(clippy::too_many_arguments)]
    pub async fn context_create_governance_checkpoint(
        &self,
        handle: &NapiContextHandle,
        checkpoint_seq: f64,
        merkle_root_hex: String,
        event_count: f64,
        last_event_hash_hex: String,
        state_snapshot_hash_hex: String,
        creator_did: String,
        creator_signature_hex: String,
    ) -> napi::Result<String> {
        crate::napi_check_handle!(&self.inner.core, handle);
        crate::context::context_create_governance_checkpoint_on(
            &self.inner,
            handle,
            checkpoint_seq,
            merkle_root_hex,
            event_count,
            last_event_hash_hex,
            state_snapshot_hash_hex,
            creator_did,
            creator_signature_hex,
        )
        .await
    }

    /// The JS entry point of [`Self::context_create_governance_checkpoint`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[allow(clippy::too_many_arguments)]
    #[napi(js_name = "contextCreateGovernanceCheckpoint")]
    pub fn spawn_context_create_governance_checkpoint<'env>(
        &self,
        env: &'env napi::Env,
        handle: &NapiContextHandle,
        checkpoint_seq: f64,
        merkle_root_hex: String,
        event_count: f64,
        last_event_hash_hex: String,
        state_snapshot_hash_hex: String,
        creator_did: String,
        creator_signature_hex: String,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, String>> {
        let this = self.clone();
        let handle = handle.clone();
        env.spawn_future(async move {
            crate::napi_check_handle!(&this.inner.core, &handle);

            this.context_create_governance_checkpoint(
                &handle,
                checkpoint_seq,
                merkle_root_hex,
                event_count,
                last_event_hash_hex,
                state_snapshot_hash_hex,
                creator_did,
                creator_signature_hex,
            )
            .await
        })
    }

    /// Per-instance equivalent of the free-function `context_add_checkpoint_cosignature`.
    pub async fn context_add_checkpoint_cosignature(
        &self,
        handle: &NapiContextHandle,
        checkpoint_json: String,
        signer_did: String,
        signature_hex: String,
    ) -> napi::Result<String> {
        crate::napi_check_handle!(&self.inner.core, handle);
        crate::context::context_add_checkpoint_cosignature_on(
            &self.inner,
            handle,
            checkpoint_json,
            signer_did,
            signature_hex,
        )
        .await
    }

    /// The JS entry point of [`Self::context_add_checkpoint_cosignature`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "contextAddCheckpointCosignature")]
    pub fn spawn_context_add_checkpoint_cosignature<'env>(
        &self,
        env: &'env napi::Env,
        handle: &NapiContextHandle,
        checkpoint_json: String,
        signer_did: String,
        signature_hex: String,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, String>> {
        let this = self.clone();
        let handle = handle.clone();
        env.spawn_future(async move {
            crate::napi_check_handle!(&this.inner.core, &handle);

            this.context_add_checkpoint_cosignature(
                &handle,
                checkpoint_json,
                signer_did,
                signature_hex,
            )
            .await
        })
    }

    /// Per-instance equivalent of the free-function `context_restore`.
    pub async fn context_restore(&self, context_id: String) -> napi::Result<()> {
        crate::context::context_restore_on(&self.inner, context_id).await
    }

    /// The JS entry point of [`Self::context_restore`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "contextRestore")]
    pub fn spawn_context_restore<'env>(
        &self,
        env: &'env napi::Env,
        context_id: String,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, ()>> {
        let this = self.clone();
        env.spawn_future(async move { this.context_restore(context_id).await })
    }

    /// Per-instance equivalent of the free-function `context_restore_all`.
    pub async fn context_restore_all(&self) -> napi::Result<String> {
        crate::context::context_restore_all_on(&self.inner).await
    }

    /// The JS entry point of [`Self::context_restore_all`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "contextRestoreAll")]
    pub fn spawn_context_restore_all<'env>(
        &self,
        env: &'env napi::Env,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, String>> {
        let this = self.clone();
        env.spawn_future(async move { this.context_restore_all().await })
    }

    /// Per-instance equivalent of the free-function `context_tombstone_migrated`.
    pub async fn context_tombstone_migrated(&self, handle: &NapiContextHandle) -> napi::Result<()> {
        crate::napi_check_handle!(&self.inner.core, handle);
        crate::context::context_tombstone_migrated_on(&self.inner, handle).await
    }

    /// The JS entry point of [`Self::context_tombstone_migrated`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "contextTombstoneMigrated")]
    pub fn spawn_context_tombstone_migrated<'env>(
        &self,
        env: &'env napi::Env,
        handle: &NapiContextHandle,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, ()>> {
        let this = self.clone();
        let handle = handle.clone();
        env.spawn_future(async move {
            crate::napi_check_handle!(&this.inner.core, &handle);
            this.context_tombstone_migrated(&handle).await
        })
    }

    /// Per-instance equivalent of the free-function `context_migration_state`.
    pub async fn context_migration_state(
        &self,
        handle: &NapiContextHandle,
    ) -> napi::Result<Option<String>> {
        crate::napi_check_handle!(&self.inner.core, handle);
        crate::context::context_migration_state_on(&self.inner, handle).await
    }

    /// The JS entry point of [`Self::context_migration_state`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "contextMigrationState")]
    pub fn spawn_context_migration_state<'env>(
        &self,
        env: &'env napi::Env,
        handle: &NapiContextHandle,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, Option<String>>> {
        let this = self.clone();
        let handle = handle.clone();
        env.spawn_future(async move {
            crate::napi_check_handle!(&this.inner.core, &handle);
            this.context_migration_state(&handle).await
        })
    }

    /// Per-instance equivalent of the free-function `context_handle_ttl_expiry`.
    pub async fn context_handle_ttl_expiry(&self, handle: &NapiContextHandle) -> napi::Result<()> {
        crate::napi_check_handle!(&self.inner.core, handle);
        crate::context::context_handle_ttl_expiry_on(&self.inner, handle).await
    }

    /// The JS entry point of [`Self::context_handle_ttl_expiry`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "contextHandleTtlExpiry")]
    pub fn spawn_context_handle_ttl_expiry<'env>(
        &self,
        env: &'env napi::Env,
        handle: &NapiContextHandle,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, ()>> {
        let this = self.clone();
        let handle = handle.clone();
        env.spawn_future(async move {
            crate::napi_check_handle!(&this.inner.core, &handle);
            this.context_handle_ttl_expiry(&handle).await
        })
    }

    /// Per-instance equivalent of the free-function `context_propose_ttl_extension`.
    pub async fn context_propose_ttl_extension(
        &self,
        handle: &NapiContextHandle,
        proposer_did: String,
        extension_secs: u32,
    ) -> napi::Result<bool> {
        crate::napi_check_handle!(&self.inner.core, handle);
        crate::context::context_propose_ttl_extension_on(
            &self.inner,
            handle,
            proposer_did,
            extension_secs,
        )
        .await
    }

    /// The JS entry point of [`Self::context_propose_ttl_extension`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "contextProposeTtlExtension")]
    pub fn spawn_context_propose_ttl_extension<'env>(
        &self,
        env: &'env napi::Env,
        handle: &NapiContextHandle,
        proposer_did: String,
        extension_secs: u32,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, bool>> {
        let this = self.clone();
        let handle = handle.clone();
        env.spawn_future(async move {
            crate::napi_check_handle!(&this.inner.core, &handle);

            this.context_propose_ttl_extension(&handle, proposer_did, extension_secs)
                .await
        })
    }

    /// Per-instance equivalent of the free-function `context_reset_ttl_timer`.
    pub async fn context_reset_ttl_timer(
        &self,
        handle: &NapiContextHandle,
        new_duration_secs: u32,
    ) -> napi::Result<()> {
        crate::napi_check_handle!(&self.inner.core, handle);
        crate::context::context_reset_ttl_timer_on(&self.inner, handle, new_duration_secs).await
    }

    /// The JS entry point of [`Self::context_reset_ttl_timer`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "contextResetTtlTimer")]
    pub fn spawn_context_reset_ttl_timer<'env>(
        &self,
        env: &'env napi::Env,
        handle: &NapiContextHandle,
        new_duration_secs: u32,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, ()>> {
        let this = self.clone();
        let handle = handle.clone();
        env.spawn_future(async move {
            crate::napi_check_handle!(&this.inner.core, &handle);

            this.context_reset_ttl_timer(&handle, new_duration_secs)
                .await
        })
    }

    /// Per-instance equivalent of the free-function `context_export`.
    pub async fn context_export(&self, handle: &NapiContextHandle) -> napi::Result<Vec<u8>> {
        crate::napi_check_handle!(&self.inner.core, handle);
        crate::context::context_export_on(&self.inner, handle).await
    }

    /// The JS entry point of [`Self::context_export`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "contextExport")]
    pub fn spawn_context_export<'env>(
        &self,
        env: &'env napi::Env,
        handle: &NapiContextHandle,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, Vec<u8>>> {
        let this = self.clone();
        let handle = handle.clone();
        env.spawn_future(async move {
            crate::napi_check_handle!(&this.inner.core, &handle);
            this.context_export(&handle).await
        })
    }

    /// Per-instance equivalent of the free-function `context_import`.
    ///
    /// `importer_did` identifies the importing member; the bridge resolves that
    /// identity from its registry and derives the §9.10.4 per-context pseudonym
    /// routing ID, so the importer routes under its OWN pseudonym rather than
    /// inheriting the exporter's local-instance pseudonym. Mirrors the
    /// `contextJoin` DID-string convention.
    pub async fn context_import(
        &self,
        data: Vec<u8>,
        importer_did: String,
    ) -> napi::Result<String> {
        crate::context::context_import_on(&self.inner, data, importer_did).await
    }

    /// The JS entry point of [`Self::context_import`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "contextImport")]
    pub fn spawn_context_import<'env>(
        &self,
        env: &'env napi::Env,
        data: Vec<u8>,
        importer_did: String,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, String>> {
        let this = self.clone();
        env.spawn_future(async move { this.context_import(data, importer_did).await })
    }

    /// Per-instance equivalent of the free-function `context_set_economic_policy`.
    #[napi(js_name = "contextSetEconomicPolicy")]
    #[allow(clippy::used_underscore_binding)] // param exists for API surface; body rejects all calls
    pub fn context_set_economic_policy(
        &self,
        handle: &mut NapiContextHandle,
        _policy_json: String,
    ) -> napi::Result<()> {
        crate::napi_check_handle!(&self.inner.core, handle);
        crate::context::context_set_economic_policy_on(&self.inner, handle, _policy_json)
    }

    /// Per-instance equivalent of the free-function `context_get_economic_policy`.
    #[napi(js_name = "contextGetEconomicPolicy")]
    pub fn context_get_economic_policy(
        &self,
        handle: &NapiContextHandle,
    ) -> napi::Result<Option<String>> {
        crate::napi_check_handle!(&self.inner.core, handle);
        crate::context::context_get_economic_policy_on(&self.inner, handle)
    }

    /// Per-instance equivalent of the free-function `validate_capability_declaration`.
    #[napi(js_name = "validateCapabilityDeclaration")]
    pub fn validate_capability_declaration(
        &self,
        declaration_json: String,
        ceiling_capabilities: Vec<String>,
        role_capabilities: Vec<String>,
    ) -> napi::Result<String> {
        crate::context::validate_capability_declaration_on(
            &self.inner,
            declaration_json,
            ceiling_capabilities,
            role_capabilities,
        )
    }

    // `check_scoped_capability` is exposed as a module-level free fn at
    // `crates/scp-ffi/napi/src/context.rs::check_scoped_capability` per
    // ADR-048 §1 — the operation reads no `Scp` state, so binding it to
    // the receiver is pure ceremony. The TypeScript SDK's
    // `SCP.checkScopedCapability` routes through `nativeFreeFn(...)` to
    // reach the module-level export.

    /// Per-instance equivalent of the free-function `evaluate_invitation`.
    #[napi(js_name = "evaluateInvitation")]
    pub fn evaluate_invitation(
        &self,
        params_json: String,
        inviter_did: String,
        identity_did: String,
        policy_json: Option<String>,
        spending_json: Option<String>,
    ) -> napi::Result<NapiEvaluationResult> {
        crate::context::evaluate_invitation_on(
            &self.inner,
            params_json,
            inviter_did,
            identity_did,
            policy_json,
            spending_json,
        )
    }

    /// Per-instance equivalent of the free-function `metadata_record_to_json`.
    #[napi(js_name = "metadataRecordToJson")]
    #[allow(clippy::too_many_arguments)]
    pub fn metadata_record_to_json(
        &self,
        context_id: String,
        sequence: u32,
        signer_did: String,
        timestamp: f64,
        structural_json: String,
        operational_json: String,
        signature_hex: String,
    ) -> napi::Result<String> {
        crate::context::metadata_record_to_json_on(
            &self.inner,
            context_id,
            sequence,
            signer_did,
            timestamp,
            structural_json,
            operational_json,
            signature_hex,
        )
    }

    // ===== sub-slice C: outlets =====

    /// Per-instance equivalent of the free-function `outlet_register`.
    pub async fn outlet_register(
        &self,
        handle: &NapiContextHandle,
        definition: NapiOutletDefinition,
    ) -> napi::Result<String> {
        crate::napi_check_handle!(&self.inner.core, handle);
        crate::outlets::outlet_register_on(&self.inner, handle, definition).await
    }

    /// The JS entry point of [`Self::outlet_register`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "outletRegister")]
    pub fn spawn_outlet_register<'env>(
        &self,
        env: &'env napi::Env,
        handle: &NapiContextHandle,
        definition: NapiOutletDefinition,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, String>> {
        let this = self.clone();
        let handle = handle.clone();
        env.spawn_future(async move {
            crate::napi_check_handle!(&this.inner.core, &handle);
            this.outlet_register(&handle, definition).await
        })
    }

    /// Per-instance equivalent of the free-function `outlet_invoke`.
    #[allow(clippy::too_many_arguments)]
    pub async fn outlet_invoke(
        &self,
        handle: &NapiContextHandle,
        outlet_id: String,
        input_json: String,
        identity_did: String,
        ucan_token: String,
        proof_tokens: Option<Vec<String>>,
        spending_ucan_jwt: Option<String>,
    ) -> napi::Result<String> {
        crate::napi_check_handle!(&self.inner.core, handle);
        crate::outlets::outlet_invoke_on(
            &self.inner,
            handle,
            outlet_id,
            input_json,
            identity_did,
            ucan_token,
            proof_tokens,
            spending_ucan_jwt,
        )
        .await
    }

    /// The JS entry point of [`Self::outlet_invoke`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[allow(clippy::too_many_arguments)]
    #[napi(js_name = "outletInvoke")]
    pub fn spawn_outlet_invoke<'env>(
        &self,
        env: &'env napi::Env,
        handle: &NapiContextHandle,
        outlet_id: String,
        input_json: String,
        identity_did: String,
        ucan_token: String,
        proof_tokens: Option<Vec<String>>,
        spending_ucan_jwt: Option<String>,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, String>> {
        let this = self.clone();
        let handle = handle.clone();
        env.spawn_future(async move {
            crate::napi_check_handle!(&this.inner.core, &handle);

            this.outlet_invoke(
                &handle,
                outlet_id,
                input_json,
                identity_did,
                ucan_token,
                proof_tokens,
                spending_ucan_jwt,
            )
            .await
        })
    }

    /// Per-instance equivalent of the free-function `outlet_verify`.
    pub async fn outlet_verify(
        &self,
        handle: &NapiContextHandle,
        outlet_id: String,
    ) -> napi::Result<NapiOutletVerificationResult> {
        crate::napi_check_handle!(&self.inner.core, handle);
        crate::outlets::outlet_verify_on(&self.inner, handle, outlet_id).await
    }

    /// The JS entry point of [`Self::outlet_verify`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "outletVerify")]
    pub fn spawn_outlet_verify<'env>(
        &self,
        env: &'env napi::Env,
        handle: &NapiContextHandle,
        outlet_id: String,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, NapiOutletVerificationResult>> {
        let this = self.clone();
        let handle = handle.clone();
        env.spawn_future(async move {
            crate::napi_check_handle!(&this.inner.core, &handle);
            this.outlet_verify(&handle, outlet_id).await
        })
    }

    // ===== §5.4.5 streaming-native outlet invocation (SCP-OUT-037, C8a) =====

    /// Opens a §5.4.5 streaming outlet invocation, returning a `StreamHandleId`
    /// PROMPTLY (Commit transition — never block-until-terminal).
    ///
    /// The UCAN is validated ONCE at open via the full 11-step ADR-016 pipeline;
    /// the invoker is pinned for the stream's lifetime. Drive the stream via
    /// `outletStreamPollNext` / `_grantCredit` / `_cancel` / `_terminate` with
    /// the SAME `caller_did`.
    #[allow(clippy::too_many_arguments)]
    pub async fn outlet_stream_open(
        &self,
        handle: &NapiContextHandle,
        outlet_id: String,
        input_json: String,
        caller_did: String,
        ucan_token: String,
        proof_tokens: Option<Vec<String>>,
        spending_ucan: Option<String>,
        timeout_ms: Option<u32>,
        estimated_chunk_count: Option<u32>,
    ) -> napi::Result<String> {
        crate::napi_check_handle!(&self.inner.core, handle);
        crate::outlet_stream::outlet_stream_open_on(
            &self.inner,
            handle,
            outlet_id,
            input_json,
            caller_did,
            ucan_token,
            proof_tokens,
            spending_ucan,
            timeout_ms,
            estimated_chunk_count,
        )
        .await
    }

    /// The JS entry point of [`Self::outlet_stream_open`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[allow(clippy::too_many_arguments)]
    #[napi(js_name = "outletStreamOpen")]
    pub fn spawn_outlet_stream_open<'env>(
        &self,
        env: &'env napi::Env,
        handle: &NapiContextHandle,
        outlet_id: String,
        input_json: String,
        caller_did: String,
        ucan_token: String,
        proof_tokens: Option<Vec<String>>,
        spending_ucan: Option<String>,
        timeout_ms: Option<u32>,
        estimated_chunk_count: Option<u32>,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, String>> {
        let this = self.clone();
        let handle = handle.clone();
        env.spawn_future(async move {
            crate::napi_check_handle!(&this.inner.core, &handle);

            this.outlet_stream_open(
                &handle,
                outlet_id,
                input_json,
                caller_did,
                ucan_token,
                proof_tokens,
                spending_ucan,
                timeout_ms,
                estimated_chunk_count,
            )
            .await
        })
    }

    /// Drains one chunk from a live stream, awaiting the pump until a chunk
    /// arrives or the stream closes. Returns the JSON-serialized
    /// `OutletStreamChunk` bytes, or `None` at the terminal (which evicts the
    /// stream). An unknown/evicted handle is a DISTINCT error, never `None`.
    pub async fn outlet_stream_poll_next(&self, handle_id: String) -> napi::Result<Option<Buffer>> {
        crate::outlet_stream::outlet_stream_poll_next_on(&self.inner, &handle_id)
            .await
            .map(|opt| opt.map(Buffer::from))
    }

    /// The JS entry point of [`Self::outlet_stream_poll_next`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "outletStreamPollNext")]
    pub fn spawn_outlet_stream_poll_next<'env>(
        &self,
        env: &'env napi::Env,
        handle_id: String,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, Option<Buffer>>> {
        let this = self.clone();
        env.spawn_future(async move { this.outlet_stream_poll_next(handle_id).await })
    }

    /// Grants `grant` additional billable chunks of credit to a live stream. The
    /// bridge signs the `OutletStreamCredit` internally under the pinned
    /// invoker's custody key and auto-assigns the monotonic sequence, so the
    /// caller supplies only a `u32` — no key access, no replay-counter tracking.
    pub async fn outlet_stream_grant_credit(
        &self,
        handle_id: String,
        caller_did: String,
        grant: u32,
    ) -> napi::Result<()> {
        crate::outlet_stream::outlet_stream_grant_credit_on(
            &self.inner,
            &handle_id,
            &caller_did,
            grant,
        )
        .await
    }

    /// The JS entry point of [`Self::outlet_stream_grant_credit`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "outletStreamGrantCredit")]
    pub fn spawn_outlet_stream_grant_credit<'env>(
        &self,
        env: &'env napi::Env,
        handle_id: String,
        caller_did: String,
        grant: u32,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, ()>> {
        let this = self.clone();
        env.spawn_future(async move {
            this.outlet_stream_grant_credit(handle_id, caller_did, grant)
                .await
        })
    }

    /// Signs and applies a stream cancel at the runtime-derived cursor
    /// (CRITICAL #3 — the bridge never supplies a `next_seq`).
    pub async fn outlet_stream_cancel(
        &self,
        handle_id: String,
        caller_did: String,
    ) -> napi::Result<()> {
        crate::outlet_stream::outlet_stream_cancel_on(&self.inner, &handle_id, &caller_did).await
    }

    /// The JS entry point of [`Self::outlet_stream_cancel`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "outletStreamCancel")]
    pub fn spawn_outlet_stream_cancel<'env>(
        &self,
        env: &'env napi::Env,
        handle_id: String,
        caller_did: String,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, ()>> {
        let this = self.clone();
        env.spawn_future(async move { this.outlet_stream_cancel(handle_id, caller_did).await })
    }

    /// Forces a framework terminal chunk. `slug` selects a closed-set terminal
    /// reason; the canonical code is derived internally from the reason;
    /// `message` is a human suffix.
    pub async fn outlet_stream_terminate(
        &self,
        handle_id: String,
        caller_did: String,
        slug: String,
        message: String,
    ) -> napi::Result<()> {
        crate::outlet_stream::outlet_stream_terminate_on(
            &self.inner,
            &handle_id,
            &caller_did,
            &slug,
            &message,
        )
        .await
    }

    /// The JS entry point of [`Self::outlet_stream_terminate`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "outletStreamTerminate")]
    pub fn spawn_outlet_stream_terminate<'env>(
        &self,
        env: &'env napi::Env,
        handle_id: String,
        caller_did: String,
        slug: String,
        message: String,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, ()>> {
        let this = self.clone();
        env.spawn_future(async move {
            this.outlet_stream_terminate(handle_id, caller_did, slug, message)
                .await
        })
    }

    /// Pure wrapper: verifies a chunk's operator signature (§5.4.5).
    #[napi(js_name = "outletStreamVerifyChunkSignature")]
    pub fn outlet_stream_verify_chunk_signature(
        &self,
        chunk_bytes: Buffer,
        operator_pk: Buffer,
        context_id: String,
        outlet_id: String,
        caveats_binding: Buffer,
    ) -> napi::Result<bool> {
        crate::outlet_stream::outlet_stream_verify_chunk_signature_impl(
            chunk_bytes.as_ref(),
            operator_pk.as_ref(),
            &context_id,
            &outlet_id,
            caveats_binding.as_ref(),
        )
        .map_err(napi::Error::from)
    }

    /// Pure wrapper: computes the §5.4.5 `caveats_binding` (32 bytes).
    #[napi(js_name = "outletStreamComputeCaveatsBinding")]
    pub fn outlet_stream_compute_caveats_binding(
        &self,
        ucan_cid: Buffer,
        request_id: Buffer,
        invoker_did: String,
        estimated_chunk_count: u32,
        effective_caveats_jcs: Buffer,
    ) -> napi::Result<Buffer> {
        crate::outlet_stream::outlet_stream_compute_caveats_binding_impl(
            ucan_cid.as_ref(),
            request_id.as_ref(),
            &invoker_did,
            estimated_chunk_count,
            effective_caveats_jcs.as_ref(),
        )
        .map(Buffer::from)
        .map_err(napi::Error::from)
    }

    // ===== §5.4.5 / §6.2.4 cross-context streaming saga (SCP-OUT-047) =====

    /// Opens a §5.4.5 / §6.2.4 CROSS-CONTEXT streaming outlet invocation as a
    /// saga (SCP-OUT-047), returning the durable `saga_id` PROMPTLY (the
    /// Commit-transition — NOT a block-until-terminal; the seal pumps
    /// off-mailbox). Drive the stream via `outletStreamingSagaPollNext` with the
    /// returned `saga_id`.
    ///
    /// The invocation UCAN is validated ONCE at open via the full 11-step
    /// ADR-016 pipeline against the TARGET context B. `caller_did` is bound to
    /// this bridge instance's channel-authenticated principal (§6.2.4) and must
    /// be a member of `source_handle`'s context — a mismatch rejects with a typed
    /// `SagaAborted` (SCP-SAGA-13050) BEFORE the saga runs, so the receiver is
    /// never handed out.
    ///
    /// # Arguments
    ///
    /// * `source_handle` — The initiating (caller) context handle.
    /// * `target_handle` — The executing (target) context handle hosting the outlet.
    /// * `caller_did` — The initiator DID (bound to the bridge principal).
    /// * `outlet_registration_id` — The outlet to invoke across the interface.
    /// * `input_json` — Outlet input as a JSON string (schema-checked target-side).
    /// * `asserted_nonce_hex` — The 16-byte §6.2.4 envelope nonce (32-char hex).
    /// * `timestamp_ms` — Caller-asserted send time (Unix ms), passed as a JS `BigInt`.
    /// * `chain_depth` — Caller-asserted inbound provenance depth (advisory).
    /// * `ucan_token` — The invocation UCAN authorizing the outlet call.
    /// * `proof_tokens` — Optional delegation-chain proof tokens.
    /// * `ucan_proof_id` — Optional id of the spending UCAN proof, resolved
    ///   target-side at Prepare-B.
    /// * `timeout_ms` / `estimated_chunk_count` — Optional stream policy hints.
    #[allow(clippy::too_many_arguments)]
    pub async fn outlet_streaming_saga_open(
        &self,
        source_handle: &NapiContextHandle,
        target_handle: &NapiContextHandle,
        caller_did: String,
        outlet_registration_id: String,
        input_json: String,
        asserted_nonce_hex: String,
        timestamp_ms: napi::bindgen_prelude::BigInt,
        chain_depth: u8,
        ucan_token: String,
        proof_tokens: Option<Vec<String>>,
        ucan_proof_id: Option<String>,
        timeout_ms: Option<u32>,
        estimated_chunk_count: Option<u32>,
    ) -> napi::Result<String> {
        crate::napi_check_handle!(&self.inner.core, source_handle, target_handle);

        // `timestamp_ms` crosses as a JS `BigInt`. Reject a negative or
        // non-lossless input so a malformed freshness field fails closed at the
        // boundary rather than wrapping into a bogus skew (parity with the unary
        // saga export).
        let (signed, timestamp_ms_u64, lossless) = timestamp_ms.get_u64();
        if signed || !lossless {
            return Err(napi::Error::from(ScpNapiError::Validation {
                message:
                    "timestamp_ms must fit in an unsigned 64-bit integer (non-negative, no loss)"
                        .to_owned(),
                code: codes::VALID_7001.to_owned(),
            }));
        }

        Box::pin(crate::outlet_stream::outlet_streaming_saga_open_on(
            &self.inner,
            source_handle,
            target_handle,
            caller_did,
            outlet_registration_id,
            input_json,
            asserted_nonce_hex,
            timestamp_ms_u64,
            chain_depth,
            ucan_token,
            proof_tokens,
            ucan_proof_id,
            timeout_ms,
            estimated_chunk_count,
        ))
        .await
    }

    /// The JS entry point of [`Self::outlet_streaming_saga_open`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[allow(clippy::too_many_arguments)]
    #[napi(js_name = "outletStreamingSagaOpen")]
    pub fn spawn_outlet_streaming_saga_open<'env>(
        &self,
        env: &'env napi::Env,
        source_handle: &NapiContextHandle,
        target_handle: &NapiContextHandle,
        caller_did: String,
        outlet_registration_id: String,
        input_json: String,
        asserted_nonce_hex: String,
        timestamp_ms: napi::bindgen_prelude::BigInt,
        chain_depth: u8,
        ucan_token: String,
        proof_tokens: Option<Vec<String>>,
        ucan_proof_id: Option<String>,
        timeout_ms: Option<u32>,
        estimated_chunk_count: Option<u32>,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, String>> {
        let this = self.clone();
        let source_handle = source_handle.clone();
        let target_handle = target_handle.clone();
        env.spawn_future(async move {
            crate::napi_check_handle!(&this.inner.core, &source_handle, &target_handle);

            this.outlet_streaming_saga_open(
                &source_handle,
                &target_handle,
                caller_did,
                outlet_registration_id,
                input_json,
                asserted_nonce_hex,
                timestamp_ms,
                chain_depth,
                ucan_token,
                proof_tokens,
                ucan_proof_id,
                timeout_ms,
                estimated_chunk_count,
            )
            .await
        })
    }

    /// Drains one chunk from a live cross-context streaming saga, awaiting until
    /// a chunk arrives or the stream closes. Returns the JSON-serialized
    /// `OutletStreamChunk` bytes (A's plaintext operator-signed frame), or `None`
    /// at the terminal (which evicts the saga stream). An unknown/evicted
    /// `saga_id` is a DISTINCT error, never `None`.
    pub async fn outlet_streaming_saga_poll_next(
        &self,
        saga_id: String,
    ) -> napi::Result<Option<Buffer>> {
        crate::outlet_stream::outlet_streaming_saga_poll_next_on(&self.inner, &saga_id)
            .await
            .map(|opt| opt.map(Buffer::from))
    }

    /// The JS entry point of [`Self::outlet_streaming_saga_poll_next`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "outletStreamingSagaPollNext")]
    pub fn spawn_outlet_streaming_saga_poll_next<'env>(
        &self,
        env: &'env napi::Env,
        saga_id: String,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, Option<Buffer>>> {
        let this = self.clone();
        env.spawn_future(async move { this.outlet_streaming_saga_poll_next(saga_id).await })
    }

    /// Key-bearing in-session reconnect/repair truncated-close for a cross-context
    /// streaming saga (SCP-OUT-046 #136 AC7): seals the durable prefix with the
    /// TARGET context's Active Signing Key (resolved per-call from custody) and
    /// resolves the saga `Committed` WITHOUT re-opening the stream or re-invoking
    /// the executor. Recovers a seal that stalled / went `NeedsRepair` while THIS
    /// bridge process is still alive; the saga registry is per-instance and
    /// in-memory, so it does NOT survive a process/node restart (cross-restart
    /// recovery is a separate durable-journal operator path, §17.16).
    /// `caller_did` must be an identity hosted by this bridge instance (§6.2.4
    /// channel-auth) AND the invoker pinned at open (CRITICAL #1 — recovery is
    /// money-moving; rejects `SCP-PERM-3001` otherwise). On success the saga
    /// registry entry is evicted.
    pub async fn outlet_streaming_saga_recover_truncated_close(
        &self,
        saga_id: String,
        caller_did: String,
    ) -> napi::Result<()> {
        crate::outlet_stream::outlet_streaming_saga_recover_truncated_close_on(
            &self.inner,
            &saga_id,
            &caller_did,
        )
        .await
    }

    /// The JS entry point of [`Self::outlet_streaming_saga_recover_truncated_close`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "outletStreamingSagaRecoverTruncatedClose")]
    pub fn spawn_outlet_streaming_saga_recover_truncated_close<'env>(
        &self,
        env: &'env napi::Env,
        saga_id: String,
        caller_did: String,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, ()>> {
        let this = self.clone();
        env.spawn_future(async move {
            this.outlet_streaming_saga_recover_truncated_close(saga_id, caller_did)
                .await
        })
    }

    /// Per-instance equivalent of the free-function `outlet_invoke_cross_context`.
    #[allow(clippy::too_many_arguments)]
    pub async fn outlet_invoke_cross_context(
        &self,
        source_handle: &NapiContextHandle,
        target_handle: &NapiContextHandle,
        outlet_id: String,
        input_json: String,
        invoker_did: String,
        ucan_token: String,
        chain_depth: u8,
        proof_tokens: Option<Vec<String>>,
    ) -> napi::Result<String> {
        crate::napi_check_handle!(&self.inner.core, source_handle, target_handle);
        crate::outlets::outlet_invoke_cross_context_on(
            &self.inner,
            source_handle,
            target_handle,
            outlet_id,
            input_json,
            invoker_did,
            ucan_token,
            chain_depth,
            proof_tokens,
        )
        .await
    }

    /// The JS entry point of [`Self::outlet_invoke_cross_context`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[allow(clippy::too_many_arguments)]
    #[napi(js_name = "outletInvokeCrossContext")]
    pub fn spawn_outlet_invoke_cross_context<'env>(
        &self,
        env: &'env napi::Env,
        source_handle: &NapiContextHandle,
        target_handle: &NapiContextHandle,
        outlet_id: String,
        input_json: String,
        invoker_did: String,
        ucan_token: String,
        chain_depth: u8,
        proof_tokens: Option<Vec<String>>,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, String>> {
        let this = self.clone();
        let source_handle = source_handle.clone();
        let target_handle = target_handle.clone();
        env.spawn_future(async move {
            crate::napi_check_handle!(&this.inner.core, &source_handle, &target_handle);

            this.outlet_invoke_cross_context(
                &source_handle,
                &target_handle,
                outlet_id,
                input_json,
                invoker_did,
                ucan_token,
                chain_depth,
                proof_tokens,
            )
            .await
        })
    }

    /// Invokes an outlet across context boundaries as an atomic two-phase saga
    /// (spec §6.2.4, ADR-049 §3a).
    ///
    /// Unlike [`Self::outlet_invoke_cross_context`] (the synchronous,
    /// single-context-side path), this drives the full §6.2.4 cross-context
    /// outlet-invocation saga over the two CO-RESIDENT participant contexts
    /// (caller = `source_handle`, target = `target_handle`): Prepare-A /
    /// Prepare-B authorize and stage both sides, the outlet executes EXACTLY ONCE
    /// supervisor-side at Commit-B, and each side records its own event-log
    /// entry. Both contexts MUST be co-resident in this bridge instance.
    ///
    /// # Caller authentication (normative — §6.2.4, ADR-049 §3a)
    ///
    /// `caller_did` is bound to the bridge-authenticated principal: it MUST be
    /// an identity THIS bridge instance hosts (created here via identity
    /// creation) AND a member of the caller (`source_handle`) context. A
    /// mismatch rejects the Promise with a `SagaAborted` error BEFORE the saga
    /// runs — the saga never observes an unauthenticated caller. The
    /// `asserted_nonce_hex` / `timestamp_ms` / `chain_depth` REMAIN
    /// caller-supplied freshness fields (the target validates them).
    ///
    /// # Trust boundary (co-resident single-tenant only)
    ///
    /// The caller-principal binding (`enforce_caller_principal_binding`) treats
    /// "hosted in this bridge instance's identity registry" as the
    /// channel-authenticated principal. That equivalence holds ONLY for a
    /// single-tenant, co-resident SDK process. This surface MUST NOT be exposed
    /// across a trust boundary within one process: a multi-tenant host loading
    /// multiple users' identities into one bridge instance could assert any
    /// hosted `caller_did`, since the registry cannot distinguish which tenant
    /// is making the call. The future cross-node leg needs real channel auth
    /// (ADR-049 §3a forward obligation) — it cannot reuse "is hosted here" as
    /// the authenticated-principal proof.
    ///
    /// The caller/target context-id axes are bound by the instance-affine
    /// handle pre-check: `source_handle` / `target_handle` must have been minted
    /// by THIS bridge instance (a foreign handle is rejected with
    /// `SCP-PERM-3030`) before the supervisor membership / outlet-interface gates
    /// run.
    ///
    /// The receipt's signer-authorization — that the target key is
    /// governance-authorized to act for the target context (§6.2.4 "Signer
    /// authorization") — is a DOWNSTREAM receipt-consumer obligation verified
    /// when the receipt is consumed, NOT enforced at this export.
    ///
    /// # Arguments
    ///
    /// * `source_handle` — The initiating (caller) context handle.
    /// * `target_handle` — The executing (target) context handle.
    /// * `caller_did` — The initiator DID (bound to the bridge principal).
    /// * `outlet_registration_id` — The outlet to invoke across the interface.
    /// * `input_json` — Outlet input as a JSON string (schema-checked target-side).
    /// * `asserted_nonce_hex` — The 16-byte §6.2.4 envelope nonce as a 32-char
    ///   hex string (the freshness/dedup token).
    /// * `timestamp_ms` — Caller-asserted send time (Unix ms; freshness check),
    ///   passed as a JS `BigInt`.
    /// * `chain_depth` — Caller-asserted inbound provenance depth (advisory).
    /// * `ucan_proof_id` — Optional id of the spending UCAN proof, resolved
    ///   target-side at Prepare-B. `null` for an ungated outlet.
    ///
    /// # Returns
    ///
    /// A [`NapiSagaResult`](crate::outlets::NapiSagaResult) on the committed
    /// terminal, carrying the supervisor-minted `saga_id`, the target's signed
    /// receipt bytes, and the captured outlet-output bytes. The `saga_id` is
    /// supervisor-minted — it is never an input.
    ///
    /// # Errors
    ///
    /// Rejects with a typed saga error — `SagaAborted` (its causes told
    /// apart by its code; carries `retry_after_ms`), `SagaNeedsRepair` (Commit-retry exhausted —
    /// carries the durable `saga_id`), or `SagaBusy` (the participant context
    /// set overlapped an in-flight saga — §5.15.4). Rejects with a validation
    /// error if an id/DID/outlet-id is malformed or `asserted_nonce_hex` does not
    /// decode to 16 bytes.
    ///
    /// See spec §6.2.4 and ADR-049 §3a.
    #[allow(clippy::too_many_arguments)]
    pub async fn outlet_invoke_cross_context_saga(
        &self,
        source_handle: &NapiContextHandle,
        target_handle: &NapiContextHandle,
        caller_did: String,
        outlet_registration_id: String,
        input_json: String,
        asserted_nonce_hex: String,
        timestamp_ms: napi::bindgen_prelude::BigInt,
        chain_depth: u8,
        ucan_proof_id: Option<String>,
    ) -> napi::Result<crate::outlets::NapiSagaResult> {
        crate::napi_check_handle!(&self.inner.core, source_handle, target_handle);

        // `timestamp_ms` crosses as a JS `BigInt`. `BigInt::get_u64` returns
        // `(signed, value, lossless)` — reject a negative or non-lossless
        // input so a malformed freshness field fails closed at the boundary
        // rather than wrapping into a bogus skew.
        let (signed, timestamp_ms_u64, lossless) = timestamp_ms.get_u64();
        if signed || !lossless {
            return Err(napi::Error::from(ScpNapiError::Validation {
                message:
                    "timestamp_ms must fit in an unsigned 64-bit integer (non-negative, no loss)"
                        .to_owned(),
                code: codes::VALID_7001.to_owned(),
            }));
        }

        // Box the impl future: the multi-phase saga it drives is large enough
        // to trip `clippy::large_futures` when inlined into this method.
        Box::pin(crate::outlets::outlet_invoke_cross_context_saga_on(
            &self.inner,
            source_handle,
            target_handle,
            caller_did,
            outlet_registration_id,
            input_json,
            asserted_nonce_hex,
            timestamp_ms_u64,
            chain_depth,
            ucan_proof_id,
        ))
        .await
    }

    /// The JS entry point of [`Self::outlet_invoke_cross_context_saga`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[allow(clippy::too_many_arguments)]
    #[napi(js_name = "outletInvokeCrossContextSaga")]
    pub fn spawn_outlet_invoke_cross_context_saga<'env>(
        &self,
        env: &'env napi::Env,
        source_handle: &NapiContextHandle,
        target_handle: &NapiContextHandle,
        caller_did: String,
        outlet_registration_id: String,
        input_json: String,
        asserted_nonce_hex: String,
        timestamp_ms: napi::bindgen_prelude::BigInt,
        chain_depth: u8,
        ucan_proof_id: Option<String>,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, crate::outlets::NapiSagaResult>> {
        let this = self.clone();
        let source_handle = source_handle.clone();
        let target_handle = target_handle.clone();
        env.spawn_future(async move {
            crate::napi_check_handle!(&this.inner.core, &source_handle, &target_handle);

            this.outlet_invoke_cross_context_saga(
                &source_handle,
                &target_handle,
                caller_did,
                outlet_registration_id,
                input_json,
                asserted_nonce_hex,
                timestamp_ms,
                chain_depth,
                ucan_proof_id,
            )
            .await
        })
    }

    /// Per-instance equivalent of the free-function `outlet_session_create`.
    pub async fn outlet_session_create(
        &self,
        handle: &NapiContextHandle,
        outlet_id: String,
        source_context_id: String,
        ttl_seconds: Option<u32>,
    ) -> napi::Result<String> {
        crate::napi_check_handle!(&self.inner.core, handle);
        crate::outlets::outlet_session_create_on(
            &self.inner,
            handle,
            outlet_id,
            source_context_id,
            ttl_seconds,
        )
        .await
    }

    /// The JS entry point of [`Self::outlet_session_create`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "outletSessionCreate")]
    pub fn spawn_outlet_session_create<'env>(
        &self,
        env: &'env napi::Env,
        handle: &NapiContextHandle,
        outlet_id: String,
        source_context_id: String,
        ttl_seconds: Option<u32>,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, String>> {
        let this = self.clone();
        let handle = handle.clone();
        env.spawn_future(async move {
            crate::napi_check_handle!(&this.inner.core, &handle);

            this.outlet_session_create(&handle, outlet_id, source_context_id, ttl_seconds)
                .await
        })
    }

    /// Per-instance equivalent of the free-function `outlet_session_invoke`.
    pub async fn outlet_session_invoke(
        &self,
        handle: &NapiContextHandle,
        session_id: String,
        input_json: String,
        invoker_did: String,
        ucan_token: String,
        proof_tokens: Option<Vec<String>>,
    ) -> napi::Result<String> {
        crate::napi_check_handle!(&self.inner.core, handle);
        crate::outlets::outlet_session_invoke_on(
            &self.inner,
            handle,
            session_id,
            input_json,
            invoker_did,
            ucan_token,
            proof_tokens,
        )
        .await
    }

    /// The JS entry point of [`Self::outlet_session_invoke`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[allow(clippy::too_many_arguments)]
    #[napi(js_name = "outletSessionInvoke")]
    pub fn spawn_outlet_session_invoke<'env>(
        &self,
        env: &'env napi::Env,
        handle: &NapiContextHandle,
        session_id: String,
        input_json: String,
        invoker_did: String,
        ucan_token: String,
        proof_tokens: Option<Vec<String>>,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, String>> {
        let this = self.clone();
        let handle = handle.clone();
        env.spawn_future(async move {
            crate::napi_check_handle!(&this.inner.core, &handle);

            this.outlet_session_invoke(
                &handle,
                session_id,
                input_json,
                invoker_did,
                ucan_token,
                proof_tokens,
            )
            .await
        })
    }

    /// Per-instance equivalent of the free-function `outlet_session_close`.
    pub async fn outlet_session_close(
        &self,
        handle: &NapiContextHandle,
        session_id: String,
    ) -> napi::Result<()> {
        crate::napi_check_handle!(&self.inner.core, handle);
        crate::outlets::outlet_session_close_on(&self.inner, handle, session_id).await
    }

    /// The JS entry point of [`Self::outlet_session_close`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "outletSessionClose")]
    pub fn spawn_outlet_session_close<'env>(
        &self,
        env: &'env napi::Env,
        handle: &NapiContextHandle,
        session_id: String,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, ()>> {
        let this = self.clone();
        let handle = handle.clone();
        env.spawn_future(async move {
            crate::napi_check_handle!(&this.inner.core, &handle);
            this.outlet_session_close(&handle, session_id).await
        })
    }

    /// Per-instance equivalent of the free-function `outlet_interface_expose`.
    pub async fn outlet_interface_expose(
        &self,
        handle: &NapiContextHandle,
        outlet_id: String,
        target_context_id: String,
        rate_limit_json: Option<String>,
    ) -> napi::Result<String> {
        crate::napi_check_handle!(&self.inner.core, handle);
        crate::outlets::outlet_interface_expose_on(
            &self.inner,
            handle,
            outlet_id,
            target_context_id,
            rate_limit_json,
        )
        .await
    }

    /// The JS entry point of [`Self::outlet_interface_expose`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "outletInterfaceExpose")]
    pub fn spawn_outlet_interface_expose<'env>(
        &self,
        env: &'env napi::Env,
        handle: &NapiContextHandle,
        outlet_id: String,
        target_context_id: String,
        rate_limit_json: Option<String>,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, String>> {
        let this = self.clone();
        let handle = handle.clone();
        env.spawn_future(async move {
            crate::napi_check_handle!(&this.inner.core, &handle);

            this.outlet_interface_expose(&handle, outlet_id, target_context_id, rate_limit_json)
                .await
        })
    }

    /// Per-instance equivalent of the free-function `outlet_interface_accept`.
    pub async fn outlet_interface_accept(
        &self,
        handle: &NapiContextHandle,
        interface_json: String,
    ) -> napi::Result<String> {
        crate::napi_check_handle!(&self.inner.core, handle);
        crate::outlets::outlet_interface_accept_on(&self.inner, handle, interface_json).await
    }

    /// The JS entry point of [`Self::outlet_interface_accept`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "outletInterfaceAccept")]
    pub fn spawn_outlet_interface_accept<'env>(
        &self,
        env: &'env napi::Env,
        handle: &NapiContextHandle,
        interface_json: String,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, String>> {
        let this = self.clone();
        let handle = handle.clone();
        env.spawn_future(async move {
            crate::napi_check_handle!(&this.inner.core, &handle);
            this.outlet_interface_accept(&handle, interface_json).await
        })
    }

    /// Per-instance equivalent of the free-function `outlet_interface_revoke`.
    pub async fn outlet_interface_revoke(
        &self,
        handle: &NapiContextHandle,
        interface_id_hex: String,
    ) -> napi::Result<String> {
        crate::napi_check_handle!(&self.inner.core, handle);
        crate::outlets::outlet_interface_revoke_on(&self.inner, handle, interface_id_hex).await
    }

    /// The JS entry point of [`Self::outlet_interface_revoke`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "outletInterfaceRevoke")]
    pub fn spawn_outlet_interface_revoke<'env>(
        &self,
        env: &'env napi::Env,
        handle: &NapiContextHandle,
        interface_id_hex: String,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, String>> {
        let this = self.clone();
        let handle = handle.clone();
        env.spawn_future(async move {
            crate::napi_check_handle!(&this.inner.core, &handle);

            this.outlet_interface_revoke(&handle, interface_id_hex)
                .await
        })
    }

    // ====================================================================
    // #1549 Phase 4 PR 4 — sub-slice D: ucan/event-log/transport/economy/
    // trust/server operations on SCP.
    //
    // Each method delegates to the per-bridge-instance `_on` helpers in
    // [`crate::ucan`] / [`crate::event_log`] / [`crate::transport`] /
    // [`crate::economy`] / [`crate::trust`] / [`crate::server`], routing
    // through `&*self.inner` so operations are scoped to this `SCP`'s
    // bridge instance. The free-function façade that predated this
    // migration was deleted in the Phase 4 PR 4 demolition slice
    // (ADR-048).
    // ====================================================================

    // -------------------------------------------------------------------
    // UCAN
    // -------------------------------------------------------------------

    /// Per-instance equivalent of the free-function `ucan_validate`.
    pub async fn ucan_validate(
        &self,
        handle: &NapiContextHandle,
        token: String,
        capability: String,
        presenting_agent_did: String,
        proof_tokens: Option<Vec<String>>,
    ) -> napi::Result<()> {
        crate::napi_check_handle!(&self.inner.core, handle);
        crate::ucan::ucan_validate_on(
            &self.inner,
            handle,
            token,
            capability,
            presenting_agent_did,
            proof_tokens,
        )
        .await
    }

    /// The JS entry point of [`Self::ucan_validate`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "ucanValidate")]
    pub fn spawn_ucan_validate<'env>(
        &self,
        env: &'env napi::Env,
        handle: &NapiContextHandle,
        token: String,
        capability: String,
        presenting_agent_did: String,
        proof_tokens: Option<Vec<String>>,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, ()>> {
        let this = self.clone();
        let handle = handle.clone();
        env.spawn_future(async move {
            crate::napi_check_handle!(&this.inner.core, &handle);

            this.ucan_validate(
                &handle,
                token,
                capability,
                presenting_agent_did,
                proof_tokens,
            )
            .await
        })
    }

    /// Diagnostic, read-only evaluation of a UCAN token.
    ///
    /// Counterpart to `ucanValidate`: runs the same 11-step ADR-016 pipeline
    /// but returns a structured `NapiCapabilityValidation` (six booleans,
    /// camelCased for JS) instead of throwing, and never records the token's
    /// nonce.
    ///
    /// `capability` is OPTIONAL: omit it (or pass `null`/empty) to evaluate the
    /// token's intrinsic validity with no invoked-capability grant-match
    /// challenge — the mode the SDK trust signal uses. Pass a capability to
    /// additionally require the token grants it. (The enforcing `ucanValidate`
    /// gate keeps a mandatory capability.)
    pub async fn ucan_evaluate(
        &self,
        handle: &NapiContextHandle,
        token: String,
        capability: Option<String>,
        presenting_agent_did: String,
        proof_tokens: Option<Vec<String>>,
    ) -> napi::Result<crate::ucan::NapiCapabilityValidation> {
        crate::napi_check_handle!(&self.inner.core, handle);
        crate::ucan::ucan_evaluate_on(
            &self.inner,
            handle,
            token,
            capability,
            presenting_agent_did,
            proof_tokens,
        )
        .await
    }

    /// The JS entry point of [`Self::ucan_evaluate`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "ucanEvaluate")]
    pub fn spawn_ucan_evaluate<'env>(
        &self,
        env: &'env napi::Env,
        handle: &NapiContextHandle,
        token: String,
        capability: Option<String>,
        presenting_agent_did: String,
        proof_tokens: Option<Vec<String>>,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, crate::ucan::NapiCapabilityValidation>>
    {
        let this = self.clone();
        let handle = handle.clone();
        env.spawn_future(async move {
            crate::napi_check_handle!(&this.inner.core, &handle);

            this.ucan_evaluate(
                &handle,
                token,
                capability,
                presenting_agent_did,
                proof_tokens,
            )
            .await
        })
    }

    /// Per-instance equivalent of the free-function `ucan_mint`.
    pub async fn ucan_mint(
        &self,
        handle: &NapiContextHandle,
        member_did: String,
        capabilities: Vec<String>,
        proofs: Option<Vec<String>>,
    ) -> napi::Result<NapiUcanToken> {
        crate::napi_check_handle!(&self.inner.core, handle);
        crate::ucan::ucan_mint_on(&self.inner, handle, member_did, capabilities, proofs).await
    }

    /// The JS entry point of [`Self::ucan_mint`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "ucanMint")]
    pub fn spawn_ucan_mint<'env>(
        &self,
        env: &'env napi::Env,
        handle: &NapiContextHandle,
        member_did: String,
        capabilities: Vec<String>,
        proofs: Option<Vec<String>>,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, NapiUcanToken>> {
        let this = self.clone();
        let handle = handle.clone();
        env.spawn_future(async move {
            crate::napi_check_handle!(&this.inner.core, &handle);

            this.ucan_mint(&handle, member_did, capabilities, proofs)
                .await
        })
    }

    /// Per-instance equivalent of the free-function `ucan_delegate`.
    pub async fn ucan_delegate(
        &self,
        handle: &NapiContextHandle,
        delegator_did: String,
        delegatee_did: String,
        parent_token: String,
        capabilities: Vec<String>,
    ) -> napi::Result<NapiUcanToken> {
        crate::napi_check_handle!(&self.inner.core, handle);
        crate::ucan::ucan_delegate_on(
            &self.inner,
            handle,
            delegator_did,
            delegatee_did,
            parent_token,
            capabilities,
        )
        .await
    }

    /// The JS entry point of [`Self::ucan_delegate`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "ucanDelegate")]
    pub fn spawn_ucan_delegate<'env>(
        &self,
        env: &'env napi::Env,
        handle: &NapiContextHandle,
        delegator_did: String,
        delegatee_did: String,
        parent_token: String,
        capabilities: Vec<String>,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, NapiUcanToken>> {
        let this = self.clone();
        let handle = handle.clone();
        env.spawn_future(async move {
            crate::napi_check_handle!(&this.inner.core, &handle);

            this.ucan_delegate(
                &handle,
                delegator_did,
                delegatee_did,
                parent_token,
                capabilities,
            )
            .await
        })
    }

    /// Per-instance equivalent of the free-function `ucan_revoke`.
    pub async fn ucan_revoke(
        &self,
        handle: &NapiContextHandle,
        token: String,
        revoker_did: String,
    ) -> napi::Result<()> {
        crate::napi_check_handle!(&self.inner.core, handle);
        crate::ucan::ucan_revoke_on(&self.inner, handle, token, revoker_did).await
    }

    /// The JS entry point of [`Self::ucan_revoke`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "ucanRevoke")]
    pub fn spawn_ucan_revoke<'env>(
        &self,
        env: &'env napi::Env,
        handle: &NapiContextHandle,
        token: String,
        revoker_did: String,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, ()>> {
        let this = self.clone();
        let handle = handle.clone();
        env.spawn_future(async move {
            crate::napi_check_handle!(&this.inner.core, &handle);
            this.ucan_revoke(&handle, token, revoker_did).await
        })
    }

    // -------------------------------------------------------------------
    // Event log
    // -------------------------------------------------------------------

    /// Per-instance equivalent of the free-function `event_log_query`.
    pub async fn event_log_query(
        &self,
        handle: &NapiContextHandle,
        filter_json: Option<String>,
    ) -> napi::Result<Vec<NapiEvent>> {
        crate::napi_check_handle!(&self.inner.core, handle);
        crate::event_log::event_log_query_on(&self.inner, handle, filter_json).await
    }

    /// The JS entry point of [`Self::event_log_query`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "eventLogQuery")]
    pub fn spawn_event_log_query<'env>(
        &self,
        env: &'env napi::Env,
        handle: &NapiContextHandle,
        filter_json: Option<String>,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, Vec<NapiEvent>>> {
        let this = self.clone();
        let handle = handle.clone();
        env.spawn_future(async move {
            crate::napi_check_handle!(&this.inner.core, &handle);
            this.event_log_query(&handle, filter_json).await
        })
    }

    /// Per-instance equivalent of the free-function `event_log_verify`.
    pub async fn event_log_verify(
        &self,
        handle: &NapiContextHandle,
        claim_json: String,
    ) -> napi::Result<NapiProof> {
        crate::napi_check_handle!(&self.inner.core, handle);
        crate::event_log::event_log_verify_on(&self.inner, handle, claim_json).await
    }

    /// The JS entry point of [`Self::event_log_verify`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "eventLogVerify")]
    pub fn spawn_event_log_verify<'env>(
        &self,
        env: &'env napi::Env,
        handle: &NapiContextHandle,
        claim_json: String,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, NapiProof>> {
        let this = self.clone();
        let handle = handle.clone();
        env.spawn_future(async move {
            crate::napi_check_handle!(&this.inner.core, &handle);
            this.event_log_verify(&handle, claim_json).await
        })
    }

    /// Per-instance equivalent of the free-function `event_log_checkpoint`.
    #[napi(js_name = "eventLogCheckpoint")]
    pub fn event_log_checkpoint(
        &self,
        handle: &NapiContextHandle,
        identity: &NapiIdentity,
        epoch: f64,
    ) -> napi::Result<NapiCheckpoint> {
        crate::napi_check_handle!(&self.inner.core, handle, identity);
        crate::event_log::event_log_checkpoint_on(&self.inner, handle, identity, epoch)
    }

    /// Per-instance equivalent of the free-function `event_log_checkpoint_by_did`.
    #[napi(js_name = "eventLogCheckpointByDid")]
    pub fn event_log_checkpoint_by_did(
        &self,
        handle: &NapiContextHandle,
        did: String,
        epoch: f64,
    ) -> napi::Result<NapiCheckpoint> {
        crate::napi_check_handle!(&self.inner.core, handle);
        crate::event_log::event_log_checkpoint_by_did_on(&self.inner, handle, did, epoch)
    }

    // -------------------------------------------------------------------
    // Transport
    // -------------------------------------------------------------------

    /// Per-instance equivalent of the free-function `transport_connect`.
    pub async fn transport_connect(&self, relay_url: String) -> napi::Result<NapiTransportManager> {
        crate::transport::transport_connect_on(&self.inner, relay_url).await
    }

    /// The JS entry point of [`Self::transport_connect`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "transportConnect")]
    pub fn spawn_transport_connect<'env>(
        &self,
        env: &'env napi::Env,
        relay_url: String,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, NapiTransportManager>> {
        let this = self.clone();
        env.spawn_future(async move { this.transport_connect(relay_url).await })
    }

    /// Per-instance equivalent of the free-function `transport_status`.
    ///
    /// Accepts an optional transport manager handle. When `null`/`undefined`,
    /// returns the bridge-scoped handleless probe (mirrors `PyO3`).
    pub async fn transport_status(
        &self,
        manager: Option<&NapiTransportManager>,
    ) -> napi::Result<NapiTransportStatus> {
        if let Some(manager) = manager {
            crate::napi_check_handle!(&self.inner.core, manager);
        }
        crate::transport::transport_status_on(&self.inner, manager).await
    }

    /// The JS entry point of [`Self::transport_status`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "transportStatus")]
    pub fn spawn_transport_status<'env>(
        &self,
        env: &'env napi::Env,
        manager: Option<&NapiTransportManager>,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, NapiTransportStatus>> {
        let this = self.clone();
        let manager = manager.cloned();
        env.spawn_future(async move {
            if let Some(manager) = manager.as_ref() {
                crate::napi_check_handle!(&this.inner.core, manager);
            }
            this.transport_status(manager.as_ref()).await
        })
    }

    /// Per-instance equivalent of the free-function `transport_disconnect`.
    pub async fn transport_disconnect(&self, manager: &NapiTransportManager) -> napi::Result<()> {
        crate::napi_check_handle!(&self.inner.core, manager);
        crate::transport::transport_disconnect_on(&self.inner, manager).await
    }

    /// The JS entry point of [`Self::transport_disconnect`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "transportDisconnect")]
    pub fn spawn_transport_disconnect<'env>(
        &self,
        env: &'env napi::Env,
        manager: &NapiTransportManager,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, ()>> {
        let this = self.clone();
        let manager = manager.clone();
        env.spawn_future(async move {
            crate::napi_check_handle!(&this.inner.core, &manager);
            this.transport_disconnect(&manager).await
        })
    }

    /// Per-instance equivalent of the free-function `configure_local_transport`.
    #[napi(js_name = "configureLocalTransport")]
    pub fn configure_local_transport(&self, local_did: String) -> napi::Result<()> {
        crate::transport::configure_local_transport_on(&self.inner, local_did)
    }

    /// Per-instance equivalent of the free-function `configure_relay_transport`.
    pub async fn configure_relay_transport(
        &self,
        relay_url: String,
        local_did: String,
    ) -> napi::Result<()> {
        crate::transport::configure_relay_transport_on(&self.inner, relay_url, local_did).await
    }

    /// The JS entry point of [`Self::configure_relay_transport`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "configureRelayTransport")]
    pub fn spawn_configure_relay_transport<'env>(
        &self,
        env: &'env napi::Env,
        relay_url: String,
        local_did: String,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, ()>> {
        let this = self.clone();
        env.spawn_future(async move { this.configure_relay_transport(relay_url, local_did).await })
    }

    /// Per-instance equivalent of the free-function `transport_add_relay`.
    pub async fn transport_add_relay(&self, relay_url: String) -> napi::Result<u32> {
        crate::transport::transport_add_relay_on(&self.inner, relay_url).await
    }

    /// The JS entry point of [`Self::transport_add_relay`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "transportAddRelay")]
    pub fn spawn_transport_add_relay<'env>(
        &self,
        env: &'env napi::Env,
        relay_url: String,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, u32>> {
        let this = self.clone();
        env.spawn_future(async move { this.transport_add_relay(relay_url).await })
    }

    /// Per-instance equivalent of the free-function `transport_assign_relay_set`.
    #[napi(js_name = "transportAssignRelaySet")]
    pub fn transport_assign_relay_set(&self, context_id: String) -> napi::Result<Vec<u32>> {
        crate::transport::transport_assign_relay_set_on(&self.inner, context_id)
    }

    /// Per-instance equivalent of the free-function `transport_adapter_count`.
    #[napi(js_name = "transportAdapterCount")]
    pub fn transport_adapter_count(&self) -> napi::Result<u32> {
        crate::transport::transport_adapter_count_on(&self.inner)
    }

    /// Per-instance equivalent of the free-function `transport_reliability`.
    #[napi(js_name = "transportReliability")]
    pub fn transport_reliability(
        &self,
        adapter_index: u32,
    ) -> napi::Result<Option<NapiReliabilityScore>> {
        crate::transport::transport_reliability_on(&self.inner, adapter_index)
    }

    // -------------------------------------------------------------------
    // Economy
    // -------------------------------------------------------------------

    /// Per-instance equivalent of the free-function `economy_estimate_cost`.
    #[napi(js_name = "economyEstimateCost")]
    pub fn economy_estimate_cost(
        &self,
        policy_json: String,
        action_type: String,
        metrics_json: String,
    ) -> napi::Result<napi::bindgen_prelude::BigInt> {
        crate::economy::economy_estimate_cost_on(
            &self.inner,
            policy_json,
            action_type,
            metrics_json,
        )
    }

    /// Per-instance equivalent of the free-function `economy_policy_requires_payment`.
    #[napi(js_name = "economyPolicyRequiresPayment")]
    pub fn economy_policy_requires_payment(&self, policy_json: String) -> napi::Result<bool> {
        crate::economy::economy_policy_requires_payment_on(&self.inner, policy_json)
    }

    /// Per-instance equivalent of the free-function `economy_auto_accept_blocked`.
    #[napi(js_name = "economyAutoAcceptBlocked")]
    pub fn economy_auto_accept_blocked(&self, policy_json: String) -> napi::Result<bool> {
        crate::economy::economy_auto_accept_blocked_on(&self.inner, policy_json)
    }

    /// Per-instance equivalent of the free-function `economy_check_policy_lock`.
    #[napi(js_name = "economyCheckPolicyLock")]
    pub fn economy_check_policy_lock(&self, policy_json: String) -> napi::Result<bool> {
        crate::economy::economy_check_policy_lock_on(&self.inner, policy_json)
    }

    /// Per-instance equivalent of the free-function `economy_validate_policy_change`.
    #[napi(js_name = "economyValidatePolicyChange")]
    pub fn economy_validate_policy_change(
        &self,
        current_policy_json: String,
        proposed_policy_json: String,
    ) -> napi::Result<bool> {
        crate::economy::economy_validate_policy_change_on(
            &self.inner,
            current_policy_json,
            proposed_policy_json,
        )
    }

    /// Per-instance equivalent of the free-function `economy_evaluate_formula`.
    #[napi(js_name = "economyEvaluateFormula")]
    pub fn economy_evaluate_formula(
        &self,
        formula_json: String,
        metrics_json: String,
    ) -> napi::Result<napi::bindgen_prelude::BigInt> {
        crate::economy::economy_evaluate_formula_on(&self.inner, formula_json, metrics_json)
    }

    /// Per-instance equivalent of the free-function `economy_budget_remaining`.
    #[napi(js_name = "economyBudgetRemaining")]
    pub fn economy_budget_remaining(
        &self,
        context_id: String,
        did: String,
    ) -> napi::Result<napi::bindgen_prelude::BigInt> {
        crate::economy::economy_budget_remaining_on(&self.inner, context_id, did)
    }

    /// Per-instance equivalent of the free-function `economy_budget_grant`.
    ///
    /// `amount` is a JS `bigint` so a full `u64` monetary amount round-trips
    /// exactly (ADR-060 SDK-surface rule).
    #[napi(js_name = "economyBudgetGrant")]
    pub fn economy_budget_grant(
        &self,
        context_id: String,
        did: String,
        amount: napi::bindgen_prelude::BigInt,
    ) -> napi::Result<()> {
        crate::economy::economy_budget_grant_on(&self.inner, context_id, did, amount)
    }

    /// Per-instance equivalent of the free-function `economy_budget_record_spend`.
    ///
    /// `amount` is a JS `bigint` so a full `u64` monetary amount round-trips
    /// exactly (ADR-060 SDK-surface rule).
    #[napi(js_name = "economyBudgetRecordSpend")]
    pub fn economy_budget_record_spend(
        &self,
        context_id: String,
        did: String,
        amount: napi::bindgen_prelude::BigInt,
    ) -> napi::Result<()> {
        crate::economy::economy_budget_record_spend_on(&self.inner, context_id, did, amount)
    }

    /// Per-instance equivalent of the free-function `economy_antispam_record`.
    #[napi(js_name = "economyAntispamRecord")]
    pub fn economy_antispam_record(
        &self,
        context_id: String,
        sender_did: String,
        timestamp: i64,
    ) -> napi::Result<()> {
        crate::economy::economy_antispam_record_on(&self.inner, context_id, sender_did, timestamp)
    }

    /// Per-instance equivalent of the free-function `economy_antispam_velocity`.
    #[napi(js_name = "economyAntispamVelocity")]
    pub fn economy_antispam_velocity(
        &self,
        context_id: String,
        sender_did: String,
        now: i64,
    ) -> napi::Result<i64> {
        crate::economy::economy_antispam_velocity_on(&self.inner, context_id, sender_did, now)
    }

    /// Per-instance equivalent of the free-function `economy_antispam_escalated_cost`.
    ///
    /// Monetary amounts (`base_cost`, `floor`, `cap`, and the returned cost) are
    /// JS `bigint` so a full `u64` round-trips exactly (ADR-060 SDK-surface
    /// rule). `now` is a millisecond timestamp, not a monetary amount, and stays
    /// a JS `number`.
    #[napi(js_name = "economyAntispamEscalatedCost")]
    #[allow(clippy::too_many_arguments)]
    pub fn economy_antispam_escalated_cost(
        &self,
        context_id: String,
        sender_did: String,
        now: i64,
        base_cost: napi::bindgen_prelude::BigInt,
        thresholds_json: String,
        floor: Option<napi::bindgen_prelude::BigInt>,
        cap: Option<napi::bindgen_prelude::BigInt>,
    ) -> napi::Result<napi::bindgen_prelude::BigInt> {
        crate::economy::economy_antispam_escalated_cost_on(
            &self.inner,
            context_id,
            sender_did,
            now,
            base_cost,
            thresholds_json,
            floor,
            cap,
        )
    }

    /// Per-instance equivalent of the free-function `economy_verify_payment_receipts`.
    ///
    /// Verifies a JSON array of payment receipts against the supervisor and
    /// returns a JSON `{"results":[...]}` document with one entry per receipt.
    /// Async: the supervisor reply is awaited, never waited on from the JS
    /// thread.
    pub async fn economy_verify_payment_receipts(
        &self,
        receipts_json: String,
    ) -> napi::Result<String> {
        crate::economy::economy_verify_payment_receipts_on(&self.inner, receipts_json).await
    }

    /// The JS entry point of [`Self::economy_verify_payment_receipts`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "economyVerifyPaymentReceipts")]
    pub fn spawn_economy_verify_payment_receipts<'env>(
        &self,
        env: &'env napi::Env,
        receipts_json: String,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, String>> {
        let this = self.clone();
        env.spawn_future(async move { this.economy_verify_payment_receipts(receipts_json).await })
    }

    // -------------------------------------------------------------------
    // Trust
    // -------------------------------------------------------------------

    /// Per-instance equivalent of the free-function `trust_query_score`.
    #[napi(js_name = "trustQueryScore")]
    pub fn trust_query_score(
        &self,
        did: String,
        context_id: String,
    ) -> napi::Result<NapiTrustScoreResult> {
        crate::trust::trust_query_score_on(&self.inner, did, context_id)
    }

    /// Verifies an attestation, including this instance's revocation list for
    /// `context_id`.
    pub async fn trust_verify_attestation(
        &self,
        context_id: String,
        attestation_json: String,
    ) -> napi::Result<NapiAttestationVerificationResult> {
        let bi = Arc::clone(&self.inner);
        crate::trust::on_resolution_pool(move |scope| {
            crate::trust::trust_verify_attestation_on(scope, &bi, context_id, attestation_json)
        })
        .await
    }

    /// The JS entry point of [`Self::trust_verify_attestation`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "trustVerifyAttestation")]
    pub fn spawn_trust_verify_attestation<'env>(
        &self,
        env: &'env napi::Env,
        context_id: String,
        attestation_json: String,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, NapiAttestationVerificationResult>>
    {
        let this = self.clone();
        env.spawn_future(async move {
            this.trust_verify_attestation(context_id, attestation_json)
                .await
        })
    }

    /// Creates a challenge for `subject` from the challenger-written test cases
    /// (`testCasesJson`, a JSON array of `TestCase` with their answers),
    /// records it in `verifier`'s ledger, and returns the request signed with
    /// `verifier`'s `#active` key (spec 07 §7.3.4 step 1). `policy` picks
    /// fewer retries or a longer cooldown than the capability definition's;
    /// `evaluatorContextId` names the context of the `CustomEval` evaluator
    /// outlets.
    #[allow(clippy::too_many_arguments)]
    pub async fn trust_create_challenge(
        &self,
        verifier: String,
        subject: String,
        capability_uri: String,
        test_cases_json: String,
        context_id: String,
        window_secs: u32,
        evaluator_context_id: Option<String>,
        policy: Option<crate::trust::NapiPolicyPick>,
    ) -> napi::Result<NapiChallengeRequest> {
        crate::trust::trust_create_challenge_on(
            &self.inner,
            verifier,
            subject,
            capability_uri,
            test_cases_json,
            context_id,
            window_secs,
            evaluator_context_id,
            policy,
        )
        .await
    }

    /// The JS entry point of [`Self::trust_create_challenge`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[allow(clippy::too_many_arguments)]
    #[napi(js_name = "trustCreateChallenge")]
    pub fn spawn_trust_create_challenge<'env>(
        &self,
        env: &'env napi::Env,
        verifier: String,
        subject: String,
        capability_uri: String,
        test_cases_json: String,
        context_id: String,
        window_secs: u32,
        evaluator_context_id: Option<String>,
        policy: Option<crate::trust::NapiPolicyPick>,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, NapiChallengeRequest>> {
        let this = self.clone();
        env.spawn_future(async move {
            this.trust_create_challenge(
                verifier,
                subject,
                capability_uri,
                test_cases_json,
                context_id,
                window_secs,
                evaluator_context_id,
                policy,
            )
            .await
        })
    }

    /// Answers a challenge: checks the challenger's signature on
    /// `requestJson`, and returns the `ChallengeResponse` JSON of
    /// `outputsJson` for `attempt`, signed with `subject`'s `#active` key
    /// (spec 07 §7.3.4 step 2).
    pub async fn trust_respond_to_challenge(
        &self,
        subject: String,
        request_json: String,
        outputs_json: String,
        attempt: u32,
    ) -> napi::Result<String> {
        crate::trust::trust_respond_to_challenge_on(
            &self.inner,
            subject,
            request_json,
            outputs_json,
            attempt,
        )
        .await
    }

    /// The JS entry point of [`Self::trust_respond_to_challenge`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "trustRespondToChallenge")]
    pub fn spawn_trust_respond_to_challenge<'env>(
        &self,
        env: &'env napi::Env,
        subject: String,
        request_json: String,
        outputs_json: String,
        attempt: u32,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, String>> {
        let this = self.clone();
        env.spawn_future(async move {
            this.trust_respond_to_challenge(subject, request_json, outputs_json, attempt)
                .await
        })
    }

    /// Grades a subject's response in `verifier`'s ledger and returns the
    /// record signed with `verifier`'s `#active` key, with the per-case
    /// results (spec 07 §7.3.4 steps 3 and 4).
    pub async fn trust_grade_response(
        &self,
        verifier: String,
        request_json: String,
        response_json: String,
    ) -> napi::Result<crate::trust::NapiGradeResult> {
        crate::trust::trust_grade_response_on(&self.inner, verifier, request_json, response_json)
            .await
    }

    /// The JS entry point of [`Self::trust_grade_response`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "trustGradeResponse")]
    pub fn spawn_trust_grade_response<'env>(
        &self,
        env: &'env napi::Env,
        verifier: String,
        request_json: String,
        response_json: String,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, crate::trust::NapiGradeResult>> {
        let this = self.clone();
        env.spawn_future(async move {
            this.trust_grade_response(verifier, request_json, response_json)
                .await
        })
    }

    /// Per-instance equivalent of the free-function `verify_participation_requirements`.
    #[napi(js_name = "verifyParticipationRequirements")]
    pub fn verify_participation_requirements(
        &self,
        expected_subject: String,
        requirements_json: String,
        profile_json: String,
    ) -> napi::Result<()> {
        crate::trust::verify_participation_requirements_on(
            &self.inner,
            expected_subject,
            requirements_json,
            profile_json,
        )
    }

    /// Verifies that an agent meets the capability requirements in the
    /// context's governance state (spec §7.3.4.4). `subjectDid`/`contextId`
    /// bind challenge verifications to the agent and context being admitted,
    /// and each record's signature is checked against the verifier's
    /// `#active` key through this instance's DID resolver. Returns normally
    /// when all requirements are satisfied; throws on any unmet requirement or
    /// malformed JSON.
    pub async fn check_capability_requirements(
        &self,
        context_id: String,
        subject_did: String,
        agent_capabilities_json: String,
        challenge_verifications_json: String,
    ) -> napi::Result<()> {
        crate::trust::check_capability_requirements_on(
            &self.inner,
            context_id,
            subject_did,
            agent_capabilities_json,
            challenge_verifications_json,
        )
        .await
    }

    /// The JS entry point of [`Self::check_capability_requirements`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "checkCapabilityRequirements")]
    pub fn spawn_check_capability_requirements<'env>(
        &self,
        env: &'env napi::Env,
        context_id: String,
        subject_did: String,
        agent_capabilities_json: String,
        challenge_verifications_json: String,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, ()>> {
        let this = self.clone();
        env.spawn_future(async move {
            this.check_capability_requirements(
                context_id,
                subject_did,
                agent_capabilities_json,
                challenge_verifications_json,
            )
            .await
        })
    }

    /// Per-instance equivalent of the free-function `aggregate_trust_input`.
    #[allow(clippy::too_many_arguments)]
    pub async fn aggregate_trust_input(
        &self,
        context_id: String,
        subject_did: String,
        events_json: String,
        merkle_root_json: String,
        consequence_rules_json: String,
        threshold_requirements_json: String,
        attestor_sets_json: String,
        cached_attestations_json: String,
        challenge_results_json: String,
    ) -> napi::Result<String> {
        let bi = Arc::clone(&self.inner);
        crate::trust::on_resolution_pool(move |scope| {
            crate::trust::aggregate_trust_input_on(
                scope,
                &bi,
                context_id,
                subject_did,
                events_json,
                merkle_root_json,
                consequence_rules_json,
                threshold_requirements_json,
                attestor_sets_json,
                cached_attestations_json,
                challenge_results_json,
            )
        })
        .await
    }

    /// The JS entry point of [`Self::aggregate_trust_input`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[allow(clippy::too_many_arguments)]
    #[napi(js_name = "aggregateTrustInput")]
    pub fn spawn_aggregate_trust_input<'env>(
        &self,
        env: &'env napi::Env,
        context_id: String,
        subject_did: String,
        events_json: String,
        merkle_root_json: String,
        consequence_rules_json: String,
        threshold_requirements_json: String,
        attestor_sets_json: String,
        cached_attestations_json: String,
        challenge_results_json: String,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, String>> {
        let this = self.clone();
        env.spawn_future(async move {
            this.aggregate_trust_input(
                context_id,
                subject_did,
                events_json,
                merkle_root_json,
                consequence_rules_json,
                threshold_requirements_json,
                attestor_sets_json,
                cached_attestations_json,
                challenge_results_json,
            )
            .await
        })
    }

    /// Computes the structured participation record (§7.3.2) for `subjectDid`
    /// in `contextId`.
    ///
    /// The bridge sources the subject's accessible, currently-valid attestations
    /// from this instance's persistent trust store (populating any
    /// caller-supplied `cachedAttestationsJson` first), and the shared
    /// Supervisor gathers the FULL event log to derive every other fact. Returns
    /// a typed `NapiParticipationRecord` — the SDK receives the flattened facts
    /// and never re-aggregates event-log collections. See ADR-017, spec §7.3.2.
    pub async fn participation_record(
        &self,
        context_id: String,
        subject_did: String,
        cached_attestations_json: String,
    ) -> napi::Result<crate::trust::NapiParticipationRecord> {
        let bi = Arc::clone(&self.inner);
        crate::trust::on_resolution_pool(move |scope| {
            crate::trust::participation_record_on(
                scope,
                &bi,
                context_id,
                subject_did,
                cached_attestations_json,
            )
        })
        .await
    }

    /// The JS entry point of [`Self::participation_record`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "participationRecord")]
    pub fn spawn_participation_record<'env>(
        &self,
        env: &'env napi::Env,
        context_id: String,
        subject_did: String,
        cached_attestations_json: String,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, crate::trust::NapiParticipationRecord>>
    {
        let this = self.clone();
        env.spawn_future(async move {
            this.participation_record(context_id, subject_did, cached_attestations_json)
                .await
        })
    }

    // ====================================================================
    // #1549 Phase 4 PR 4 — sub-slice E: mcp/testing/media/provenance/sync
    // operations on SCP.
    //
    // Each method delegates to the per-bridge-instance `_on` helpers in
    // [`crate::mcp`] / [`crate::testing`] / [`crate::media`] /
    // [`crate::provenance`] / [`crate::sync`], routing through `&*self.inner`
    // so operations are scoped to this `SCP`'s bridge instance. The
    // free-function façade that predated this migration was deleted in
    // the Phase 4 PR 4 demolition slice (ADR-048).
    // ====================================================================

    // -------------------------------------------------------------------
    // MCP
    // -------------------------------------------------------------------

    /// Starts an MCP server over this instance's contexts on the `stdio` or
    /// `sse` transport.
    ///
    /// A server started while no supervisor is attached, or while the instance
    /// is suspended, has no resource subscriptions for its whole life: it
    /// advertises `resources.subscribe`, `resources.listChanged` and
    /// `tools.listChanged` as false, rejects `resources/subscribe`, and sends
    /// no `list_changed` notification. With or without a supervisor, this
    /// server lists no tools and refuses every `tools/call`. Attaching a
    /// supervisor or calling `resume()` later does not add subscriptions or
    /// `list_changed` notifications to a running server; stop it and serve
    /// again to get them. Authorization and `resources/list|read` read role
    /// state on every request, from the bridge's copy while no supervisor is
    /// attached and from the actor once one is, so attaching a supervisor
    /// changes which contexts a running server serves from the next request
    /// on.
    pub async fn mcp_server_create(
        &self,
        config: NapiMcpServerConfig,
    ) -> napi::Result<NapiMcpServerHandle> {
        crate::mcp::mcp_server_create_on(&self.inner, config).await
    }

    /// The JS entry point of [`Self::mcp_server_create`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "mcpServerCreate")]
    pub fn spawn_mcp_server_create<'env>(
        &self,
        env: &'env napi::Env,
        config: NapiMcpServerConfig,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, NapiMcpServerHandle>> {
        let this = self.clone();
        env.spawn_future(async move { this.mcp_server_create(config).await })
    }

    /// Per-instance equivalent of the free-function `mcp_server_stop`.
    pub async fn mcp_server_stop(&self, handle: &NapiMcpServerHandle) -> napi::Result<()> {
        crate::napi_check_handle!(&self.inner.core, handle);
        crate::mcp::mcp_server_stop_on(&self.inner, handle).await
    }

    /// The JS entry point of [`Self::mcp_server_stop`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "mcpServerStop")]
    pub fn spawn_mcp_server_stop<'env>(
        &self,
        env: &'env napi::Env,
        handle: &NapiMcpServerHandle,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, ()>> {
        let this = self.clone();
        let handle = handle.clone();
        env.spawn_future(async move {
            crate::napi_check_handle!(&this.inner.core, &handle);
            this.mcp_server_stop(&handle).await
        })
    }

    /// Per-instance equivalent of the free-function `mcp_client_connect_stdio`.
    pub async fn mcp_client_connect_stdio(
        &self,
        command: Vec<String>,
    ) -> napi::Result<NapiMcpClientHandle> {
        crate::mcp::mcp_client_connect_stdio_on(&self.inner, command).await
    }

    /// The JS entry point of [`Self::mcp_client_connect_stdio`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "mcpClientConnectStdio")]
    pub fn spawn_mcp_client_connect_stdio<'env>(
        &self,
        env: &'env napi::Env,
        command: Vec<String>,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, NapiMcpClientHandle>> {
        let this = self.clone();
        env.spawn_future(async move { this.mcp_client_connect_stdio(command).await })
    }

    /// Per-instance equivalent of the free-function `mcp_client_connect_sse`.
    /// `auth_token` is sent as `Authorization: Bearer <token>` on the `GET`
    /// and on every POST, or `None` for a server that runs no bearer check; an
    /// SCP SSE server always runs one (ADR-015). The transport has no TLS, so a
    /// token is sent only to a loopback host.
    pub async fn mcp_client_connect_sse(
        &self,
        url: String,
        auth_token: Option<String>,
    ) -> napi::Result<NapiMcpClientHandle> {
        crate::mcp::mcp_client_connect_sse_on(&self.inner, url, auth_token).await
    }

    /// The JS entry point of [`Self::mcp_client_connect_sse`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "mcpClientConnectSse")]
    pub fn spawn_mcp_client_connect_sse<'env>(
        &self,
        env: &'env napi::Env,
        url: String,
        auth_token: Option<String>,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, NapiMcpClientHandle>> {
        let this = self.clone();
        env.spawn_future(async move { this.mcp_client_connect_sse(url, auth_token).await })
    }

    /// Per-instance equivalent of the free-function `mcp_client_disconnect`.
    ///
    /// A stdio client's server process group is killed, or an SSE client's
    /// sockets are shut down, before this returns. A call still waiting
    /// behind an in-flight call on the handle fails once it reaches the
    /// client, on either transport, and sends no request. A connect still
    /// waiting for its server to answer `initialize` (stdio or SSE) has no
    /// handle yet, so no disconnect, and no instance shutdown, ends it.
    pub async fn mcp_client_disconnect(&self, handle: &NapiMcpClientHandle) -> napi::Result<()> {
        crate::napi_check_handle!(&self.inner.core, handle);
        crate::mcp::mcp_client_disconnect_on(&self.inner, handle).await
    }

    /// The JS entry point of [`Self::mcp_client_disconnect`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "mcpClientDisconnect")]
    pub fn spawn_mcp_client_disconnect<'env>(
        &self,
        env: &'env napi::Env,
        handle: &NapiMcpClientHandle,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, ()>> {
        let this = self.clone();
        let handle = handle.clone();
        env.spawn_future(async move {
            crate::napi_check_handle!(&this.inner.core, &handle);
            this.mcp_client_disconnect(&handle).await
        })
    }

    /// Per-instance equivalent of the free-function `mcp_client_list_tools`.
    pub async fn mcp_client_list_tools(
        &self,
        handle: &NapiMcpClientHandle,
    ) -> napi::Result<Vec<NapiMcpToolInfo>> {
        crate::napi_check_handle!(&self.inner.core, handle);
        crate::mcp::mcp_client_list_tools_on(&self.inner, handle).await
    }

    /// The JS entry point of [`Self::mcp_client_list_tools`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "mcpClientListTools")]
    pub fn spawn_mcp_client_list_tools<'env>(
        &self,
        env: &'env napi::Env,
        handle: &NapiMcpClientHandle,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, Vec<NapiMcpToolInfo>>> {
        let this = self.clone();
        let handle = handle.clone();
        env.spawn_future(async move {
            crate::napi_check_handle!(&this.inner.core, &handle);
            this.mcp_client_list_tools(&handle).await
        })
    }

    /// Per-instance equivalent of the free-function `mcp_client_invoke`.
    pub async fn mcp_client_invoke(
        &self,
        handle: &NapiMcpClientHandle,
        outlet_name: String,
        input_json: String,
        context_id: String,
        invoker_did: String,
    ) -> napi::Result<NapiMcpInvokeResult> {
        crate::napi_check_handle!(&self.inner.core, handle);
        crate::mcp::mcp_client_invoke_on(
            &self.inner,
            handle,
            outlet_name,
            input_json,
            context_id,
            invoker_did,
        )
        .await
    }

    /// The JS entry point of [`Self::mcp_client_invoke`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "mcpClientInvoke")]
    pub fn spawn_mcp_client_invoke<'env>(
        &self,
        env: &'env napi::Env,
        handle: &NapiMcpClientHandle,
        outlet_name: String,
        input_json: String,
        context_id: String,
        invoker_did: String,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, NapiMcpInvokeResult>> {
        let this = self.clone();
        let handle = handle.clone();
        env.spawn_future(async move {
            crate::napi_check_handle!(&this.inner.core, &handle);

            this.mcp_client_invoke(&handle, outlet_name, input_json, context_id, invoker_did)
                .await
        })
    }

    /// Adds binary names to THIS instance's MCP stdio allowlist.
    /// Forwards to [`crate::mcp::mcp_configure_stdio_allowlist_on`].
    #[napi(js_name = "mcpConfigureStdioAllowlist")]
    pub fn mcp_configure_stdio_allowlist(
        &self,
        additional_binaries: Vec<String>,
    ) -> napi::Result<()> {
        crate::mcp::mcp_configure_stdio_allowlist_on(&self.inner, additional_binaries)
    }

    /// Disables THIS instance's MCP stdio allowlist (unrestricted mode).
    /// Forwards to [`crate::mcp::mcp_disable_stdio_allowlist_on`].
    #[napi(js_name = "mcpDisableStdioAllowlist")]
    pub fn mcp_disable_stdio_allowlist(&self) -> napi::Result<()> {
        crate::mcp::mcp_disable_stdio_allowlist_on(&self.inner)
    }

    /// Resets THIS instance's MCP stdio allowlist to its defaults.
    /// Forwards to [`crate::mcp::mcp_reset_stdio_allowlist_on`].
    #[napi(js_name = "mcpResetStdioAllowlist")]
    pub fn mcp_reset_stdio_allowlist(&self) -> napi::Result<()> {
        crate::mcp::mcp_reset_stdio_allowlist_on(&self.inner)
    }

    /// Returns a snapshot of THIS instance's MCP stdio allowlist state.
    /// Forwards to [`crate::mcp::mcp_get_stdio_allowlist_on`].
    #[napi(js_name = "mcpGetStdioAllowlist")]
    pub fn mcp_get_stdio_allowlist(&self) -> napi::Result<NapiAllowlistState> {
        crate::mcp::mcp_get_stdio_allowlist_on(&self.inner)
    }

    // -------------------------------------------------------------------
    // Media
    // -------------------------------------------------------------------

    /// Per-instance equivalent of the free-function `media_check_capability`.
    #[napi(js_name = "mediaCheckCapability")]
    pub fn media_check_capability(
        &self,
        ceiling: Vec<String>,
        capability: String,
    ) -> napi::Result<bool> {
        crate::media::media_check_capability_on(&self.inner, ceiling, capability)
    }

    /// Per-instance equivalent of the free-function `media_initiate_session`.
    #[napi(js_name = "mediaInitiateSession")]
    #[allow(clippy::too_many_arguments)]
    pub fn media_initiate_session(
        &self,
        context_id: String,
        ceiling: Vec<String>,
        capabilities: Vec<String>,
        participants: Vec<String>,
        timestamp: f64,
    ) -> napi::Result<String> {
        crate::media::media_initiate_session_on(
            &self.inner,
            context_id,
            ceiling,
            capabilities,
            participants,
            timestamp,
        )
    }

    /// Per-instance equivalent of the free-function `media_activate_session`.
    #[napi(js_name = "mediaActivateSession")]
    pub fn media_activate_session(&self, session_json: String) -> napi::Result<String> {
        crate::media::media_activate_session_on(&self.inner, session_json)
    }

    /// Per-instance equivalent of the free-function `media_join_session`.
    #[napi(js_name = "mediaJoinSession")]
    pub fn media_join_session(
        &self,
        session_json: String,
        participant_did: String,
    ) -> napi::Result<String> {
        crate::media::media_join_session_on(&self.inner, session_json, participant_did)
    }

    /// Per-instance equivalent of the free-function `media_end_session`.
    #[napi(js_name = "mediaEndSession")]
    pub fn media_end_session(&self, session_json: String, timestamp: f64) -> napi::Result<String> {
        crate::media::media_end_session_on(&self.inner, session_json, timestamp)
    }

    /// Per-instance equivalent of the free-function `media_create_offer`.
    #[napi(js_name = "mediaCreateOffer")]
    pub fn media_create_offer(
        &self,
        session_id: String,
        sdp: String,
        sender_did: String,
    ) -> napi::Result<String> {
        crate::media::media_create_offer_on(&self.inner, session_id, sdp, sender_did)
    }

    /// Per-instance equivalent of the free-function `media_create_answer`.
    #[napi(js_name = "mediaCreateAnswer")]
    pub fn media_create_answer(
        &self,
        session_id: String,
        sdp: String,
        sender_did: String,
    ) -> napi::Result<String> {
        crate::media::media_create_answer_on(&self.inner, session_id, sdp, sender_did)
    }

    /// Per-instance equivalent of the free-function `media_create_ice_candidate`.
    #[napi(js_name = "mediaCreateIceCandidate")]
    #[allow(clippy::too_many_arguments)]
    pub fn media_create_ice_candidate(
        &self,
        session_id: String,
        candidate: String,
        sender_did: String,
        sdp_mid: Option<String>,
        sdp_mline_index: Option<u32>,
    ) -> napi::Result<String> {
        crate::media::media_create_ice_candidate_on(
            &self.inner,
            session_id,
            candidate,
            sender_did,
            sdp_mid,
            sdp_mline_index,
        )
    }

    /// Per-instance equivalent of the free-function `media_create_session_end`.
    #[napi(js_name = "mediaCreateSessionEnd")]
    pub fn media_create_session_end(
        &self,
        session_id: String,
        sender_did: String,
    ) -> napi::Result<String> {
        crate::media::media_create_session_end_on(&self.inner, session_id, sender_did)
    }

    /// Per-instance equivalent of the free-function `media_send_signaling`.
    #[napi(js_name = "mediaSendSignaling")]
    pub fn media_send_signaling(&self, signaling_json: String) -> napi::Result<String> {
        crate::media::media_send_signaling_on(&self.inner, signaling_json)
    }

    /// Per-instance equivalent of the free-function `media_verify_sender_attribution`.
    #[napi(js_name = "mediaVerifySenderAttribution")]
    pub fn media_verify_sender_attribution(
        &self,
        signaling_json: String,
        envelope_sender_did: String,
    ) -> napi::Result<bool> {
        crate::media::media_verify_sender_attribution_on(
            &self.inner,
            signaling_json,
            envelope_sender_did,
        )
    }

    // -------------------------------------------------------------------
    // Provenance
    // -------------------------------------------------------------------

    /// Per-instance equivalent of the free-function `evaluate_provenance_quality`.
    pub async fn evaluate_provenance_quality(
        &self,
        source_context: Option<String>,
        source_type: String,
        context_state: String,
        counterparties: Option<Vec<String>>,
    ) -> napi::Result<u32> {
        crate::provenance::evaluate_provenance_quality_on(
            &self.inner,
            source_context,
            source_type,
            context_state,
            counterparties,
        )
        .await
    }

    /// The JS entry point of [`Self::evaluate_provenance_quality`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "evaluateProvenanceQuality")]
    pub fn spawn_evaluate_provenance_quality<'env>(
        &self,
        env: &'env napi::Env,
        source_context: Option<String>,
        source_type: String,
        context_state: String,
        counterparties: Option<Vec<String>>,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, u32>> {
        let this = self.clone();
        env.spawn_future(async move {
            this.evaluate_provenance_quality(
                source_context,
                source_type,
                context_state,
                counterparties,
            )
            .await
        })
    }

    /// Per-instance equivalent of the free-function `provenance_attach`.
    #[napi(js_name = "provenanceAttach")]
    #[allow(clippy::too_many_arguments)]
    pub fn provenance_attach(
        &self,
        source_context_id: String,
        source_type: String,
        memory_scope: String,
        members: Vec<String>,
        target_context_id: String,
        actor_did: String,
        existing_chain_depth: Option<u32>,
        discovery_method: Option<String>,
        purpose: Option<String>,
        counterparty_policy: Option<String>,
    ) -> napi::Result<String> {
        crate::provenance::provenance_attach_on(
            &self.inner,
            source_context_id,
            source_type,
            memory_scope,
            members,
            target_context_id,
            actor_did,
            existing_chain_depth,
            discovery_method,
            purpose,
            counterparty_policy,
        )
    }

    /// Per-instance equivalent of the free-function `provenance_check_chain_depth`.
    #[napi(js_name = "provenanceCheckChainDepth")]
    pub fn provenance_check_chain_depth(
        &self,
        chain_depth: u32,
        max_depth: Option<u32>,
    ) -> napi::Result<bool> {
        crate::provenance::provenance_check_chain_depth_on(&self.inner, chain_depth, max_depth)
    }

    /// Per-instance equivalent of the free-function `provenance_redact_counterparties`.
    #[napi(js_name = "provenanceRedactCounterparties")]
    pub fn provenance_redact_counterparties(
        &self,
        provenance_json: String,
    ) -> napi::Result<String> {
        crate::provenance::provenance_redact_counterparties_on(&self.inner, provenance_json)
    }

    /// Per-instance equivalent of the free-function `provenance_pseudonymize_counterparties`.
    #[napi(js_name = "provenancePseudonymizeCounterparties")]
    pub fn provenance_pseudonymize_counterparties(
        &self,
        provenance_json: String,
        pseudonym_key_hex: String,
    ) -> napi::Result<String> {
        crate::provenance::provenance_pseudonymize_counterparties_on(
            &self.inner,
            provenance_json,
            pseudonym_key_hex,
        )
    }

    /// Per-instance equivalent of the free-function `provenance_update_source_type`.
    #[napi(js_name = "provenanceUpdateSourceType")]
    pub fn provenance_update_source_type(
        &self,
        provenance_json: String,
        new_state: String,
    ) -> napi::Result<String> {
        crate::provenance::provenance_update_source_type_on(&self.inner, provenance_json, new_state)
    }

    // -------------------------------------------------------------------
    // Sync / offline classification
    // -------------------------------------------------------------------

    /// Per-instance equivalent of the free-function `sync_classify_offline`.
    #[napi(js_name = "syncClassifyOffline")]
    pub fn sync_classify_offline(&self, last_relay_contact: i64, now: i64) -> napi::Result<String> {
        crate::sync::sync_classify_offline_on(&self.inner, last_relay_contact, now)
    }

    /// Per-instance equivalent of the free-function `sync_get_policy`.
    #[napi(js_name = "syncGetPolicy")]
    #[must_use]
    pub fn sync_get_policy(&self) -> NapiSyncPolicy {
        crate::sync::sync_get_policy_on(&self.inner)
    }

    /// Per-instance equivalent of the free-function `sync_classify_offline_custom`.
    #[napi(js_name = "syncClassifyOfflineCustom")]
    pub fn sync_classify_offline_custom(
        &self,
        last_relay_contact: i64,
        now: i64,
        tier_1_threshold_secs: i64,
        tier_2_threshold_secs: i64,
    ) -> napi::Result<String> {
        crate::sync::sync_classify_offline_custom_on(
            &self.inner,
            last_relay_contact,
            now,
            tier_1_threshold_secs,
            tier_2_threshold_secs,
        )
    }

    // -------------------------------------------------------------------
    // SCPID authentication (§3.11)
    // -------------------------------------------------------------------

    /// Per-instance equivalent of the free-function `scpid_challenge`.
    #[napi(js_name = "scpidChallenge")]
    pub fn scpid_challenge(&self, audience: String, ttl_seconds: u32) -> napi::Result<String> {
        crate::scpid::scpid_challenge_on(&self.inner, audience, ttl_seconds)
    }

    /// Per-instance equivalent of the free-function `scpid_sign`.
    ///
    /// `signed_at_override` is a testing-only parameter for the ADR-046
    /// cross-bridge parity harness. Only accepted when scp-core is built
    /// with the `testing` feature; production builds reject any non-`null`
    /// value via `SCP-VALID-7008`.
    #[napi(js_name = "scpidSign")]
    pub fn scpid_sign(
        &self,
        did: String,
        signing_key_id: String,
        challenge_json: String,
        #[napi(ts_arg_type = "bigint | null | undefined")] signed_at_override: Option<
            napi::bindgen_prelude::BigInt,
        >,
    ) -> napi::Result<String> {
        crate::scpid::scpid_sign_on(
            &self.inner,
            did,
            signing_key_id,
            challenge_json,
            signed_at_override,
        )
    }

    /// Per-instance equivalent of the free-function `scpid_verify`.
    #[napi(js_name = "scpidVerify")]
    pub fn scpid_verify(
        &self,
        response_json: String,
        challenge_json: String,
    ) -> napi::Result<String> {
        crate::scpid::scpid_verify_on(&self.inner, response_json, challenge_json)
    }

    /// Per-instance equivalent of `identity_remove`.
    ///
    /// Drops retained key material for the DID. Idempotent — succeeds
    /// silently when the DID is a syntactically valid DID not present in
    /// the registry. Custody-agnostic registry teardown — available in
    /// production over callback custody, mirroring the `PyO3` bridge.
    ///
    /// # Errors
    ///
    /// Throws a validation error when `did` is not a syntactically valid
    /// DID, mirroring the `PyO3` reference bridge's `identity_remove`.
    #[napi(js_name = "identityRemove")]
    pub fn identity_remove(&self, did: String) -> napi::Result<()> {
        scp_ffi_common::validate::validate_did(&did)
            .map_err(|e| NapiError::from(ScpNapiError::from(e)))?;
        crate::runtime::remove_identity(&self.inner, &did);
        Ok(())
    }

    /// Per-instance equivalent of `identity_remove_if_present`.
    ///
    /// Returns `true` if the identity was present and removed. Custody-agnostic
    /// registry teardown — available in production over callback custody.
    ///
    /// # Errors
    ///
    /// Throws a validation error when `did` is not a syntactically valid
    /// DID, mirroring the `PyO3` reference bridge's
    /// `identity_remove_if_present`.
    #[napi(js_name = "identityRemoveIfPresent")]
    pub fn identity_remove_if_present(&self, did: String) -> napi::Result<bool> {
        scp_ffi_common::validate::validate_did(&did)
            .map_err(|e| NapiError::from(ScpNapiError::from(e)))?;
        Ok(crate::runtime::remove_identity_if_present(
            &self.inner,
            &did,
        ))
    }
}

// Non-`#[napi]` impl block — Rust-only test affordance. Not exported to
// TypeScript.
impl Scp {
    /// Constructs an `Scp` with EXPLICIT in-memory storage, for Rust-side
    /// tests only.
    ///
    /// The public `#[napi(constructor)] new` takes a required JSON
    /// storage-config string (spec §17.6 — storage selection is
    /// mandatory). Rust unit tests want an infallible one-liner that
    /// selects in-memory storage. This wraps
    /// [`NapiBridgeInstance::new_napi`] (the internal in-memory builder) —
    /// an explicit dev/test selection, NOT a silent default.
    #[cfg(any(test, feature = "testing"))]
    #[must_use]
    pub fn new_in_memory_for_test() -> Self {
        Self {
            inner: Arc::new(NapiBridgeInstance::new_napi()),
        }
    }
}

// ---------------------------------------------------------------------------
// Relay/node startup `#[napi] Scp` methods. Moved into a separate
// `#[cfg(feature = "server")] #[napi] impl Scp` block so napi-rs emits their
// `_c_callback` registration references ONLY when `server` is enabled. A
// single `#[cfg(feature = "server")]`-gated `#[napi]` method inside the main
// (ungated) `impl Scp` block would leave a dangling `_c_callback` symbol in
// builds without the `server` feature (e.g. `--no-default-features`).
#[cfg(feature = "server")]
#[napi]
impl Scp {
    /// Per-instance equivalent of the free-function `relay_start_in_memory`.
    pub async fn relay_start_in_memory(&self) -> napi::Result<NapiRelayHandle> {
        crate::server::relay_start_in_memory_on(&self.inner).await
    }

    /// The JS entry point of [`Self::relay_start_in_memory`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "relayStartInMemory")]
    pub fn spawn_relay_start_in_memory<'env>(
        &self,
        env: &'env napi::Env,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, NapiRelayHandle>> {
        let this = self.clone();
        env.spawn_future(async move { this.relay_start_in_memory().await })
    }

    /// Per-instance equivalent of the free-function `relay_start_local`.
    pub async fn relay_start_local(&self, data_dir: String) -> napi::Result<NapiRelayHandle> {
        crate::server::relay_start_local_on(&self.inner, data_dir).await
    }

    /// The JS entry point of [`Self::relay_start_local`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "relayStartLocal")]
    pub fn spawn_relay_start_local<'env>(
        &self,
        env: &'env napi::Env,
        data_dir: String,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, NapiRelayHandle>> {
        let this = self.clone();
        env.spawn_future(async move { this.relay_start_local(data_dir).await })
    }

    /// Starts a development node on encrypted in-memory storage.
    ///
    /// **Development only** (SCP-327): an addon built with `testing` starts
    /// the node; a shipped addon rejects with `SCP-TRANS-5055`
    /// (`DevStartUnavailable`) and starts nothing. Production callers use
    /// `nodeStart`.
    pub async fn node_start_in_memory(
        &self,
        identity_did: Option<String>,
    ) -> napi::Result<NapiNodeHandle> {
        crate::server::node_start_in_memory_on(&self.inner, identity_did).await
    }

    /// The JS entry point of [`Self::node_start_in_memory`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "nodeStartInMemory")]
    pub fn spawn_node_start_in_memory<'env>(
        &self,
        env: &'env napi::Env,
        identity_did: Option<String>,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, NapiNodeHandle>> {
        let this = self.clone();
        env.spawn_future(async move { this.node_start_in_memory(identity_did).await })
    }

    /// Starts a development node on this instance's own storage.
    ///
    /// **Development only** (SCP-327): an addon built with `testing` starts
    /// the node; a shipped addon rejects with `SCP-TRANS-5055`
    /// (`DevStartUnavailable`) and creates nothing under `data_dir`.
    /// Production callers use `nodeStart`.
    pub async fn node_start_local(
        &self,
        data_dir: String,
        identity_did: Option<String>,
        passphrase: Option<String>,
    ) -> napi::Result<NapiNodeHandle> {
        crate::server::node_start_local_on(&self.inner, data_dir, identity_did, passphrase).await
    }

    /// The JS entry point of [`Self::node_start_local`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "nodeStartLocal")]
    pub fn spawn_node_start_local<'env>(
        &self,
        env: &'env napi::Env,
        data_dir: String,
        identity_did: Option<String>,
        passphrase: Option<String>,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, NapiNodeHandle>> {
        let this = self.clone();
        env.spawn_future(async move {
            this.node_start_local(data_dir, identity_did, passphrase)
                .await
        })
    }

    /// Starts a production node from this `SCP` instance.
    ///
    /// `config_json` is a `NodeStartConfig` (construction.md §"Node start —
    /// `NodeStartConfig`"): its `identity` names an operator identity
    /// registered on this instance, and the node runs on this instance's own
    /// storage. `identity` is the operator handle whose DID the config names.
    /// Each failure rejects with the code sdk-common.md §"Node start error
    /// codes" gives it: `SCP-PERM-3030` when another `SCP` minted `identity`
    /// (ADR-048), checked before the config is read, and `SCP-IDENT-1063` for
    /// an unregistered operator DID or a config that names a DID other than
    /// `identity`'s.
    pub async fn node_start(
        &self,
        config_json: String,
        identity: &NapiIdentity,
    ) -> napi::Result<NapiNodeHandle> {
        crate::napi_check_handle!(&self.inner.core, identity);
        crate::server::node_start_on(&self.inner, config_json, &identity.did()).await
    }

    /// The JS entry point of [`Self::node_start`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "nodeStart")]
    pub fn spawn_node_start<'env>(
        &self,
        env: &'env napi::Env,
        config_json: String,
        identity: &NapiIdentity,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, NapiNodeHandle>> {
        let this = self.clone();
        let identity = identity.clone();
        env.spawn_future(async move {
            crate::napi_check_handle!(&this.inner.core, &identity);
            this.node_start(config_json, &identity).await
        })
    }
}

// ---------------------------------------------------------------------------
// Fail-closed device-attestation methods on shipped (no-`testing`) builds.
//
// Spec §9:187 — device attestation (Apple App Attest / Google Play Integrity) is
// an optional SDK-level trust signal whose absence is expected and
// non-penalizing. No production device-attestation backend is wired yet: App
// Attest / Play Integrity are hardware/platform-backed and are intentionally
// deferred (with hardware keychain custody) until an e2e-driven integration
// lands (ADR-062 §Decision 3 severs the test-harness `InMemoryDeviceAttestation`
// nullifier — always-attest / always-valid — from every production dependency
// line). So a shipped build returns a typed honest-absent error rather than a
// silently-valid attestation. See ADR-025 and #2171 for the real backend.
//
// These live in a SEPARATE `#[cfg(not(feature = "testing"))] #[napi] impl`
// block (mirroring the `testing` block below) so napi-rs emits the
// `_c_callback` registration in BOTH build configs — the TS surface is
// identical across builds; only the body differs. Mirrors the PyO3 reference
// bridge's not(testing) `identity_attest_device` /
// `identity_verify_device_attestation`.
// ---------------------------------------------------------------------------
#[cfg(not(feature = "testing"))]
#[napi]
impl Scp {
    /// Fail-closed [`Self::identity_attest_device`] on a shipped build.
    ///
    /// Returns [`codes::IDENT_1015`] (device attestation unavailable — no
    /// production backend wired yet; spec §9:187 / ADR-062 §Decision 3) rather
    /// than reaching for the severed `InMemoryDeviceAttestation` nullifier.
    // napi requires `async` for the `Promise` return type; the fail-closed body
    // has no `.await`. It DOES dereference `self`: the identity is resolved
    // against THIS instance's registry first, so an unregistered DID surfaces
    // the standard not-found identity error while a registered DID fails closed
    // with the typed honest-absent IDENT_1015.
    #[allow(clippy::unused_async)]
    pub async fn identity_attest_device(&self, did: String) -> napi::Result<String> {
        crate::runtime::with_identity(&self.inner, &did, |_entry| {
            Err(ScpNapiError::Identity {
                message: "device attestation unavailable: no production \
                          device-attestation backend is wired yet — Apple App Attest / \
                          Google Play Integrity are hardware/platform-backed and are \
                          intentionally deferred (with hardware keychain custody) until \
                          an e2e-driven integration lands (spec §9:187). See #2171."
                    .to_owned(),
                code: codes::IDENT_1015.to_owned(),
            })
        })
        .map_err(NapiError::from)
    }

    /// The JS entry point of [`Self::identity_attest_device`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "identityAttestDevice")]
    pub fn spawn_identity_attest_device<'env>(
        &self,
        env: &'env napi::Env,
        did: String,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, String>> {
        let this = self.clone();
        env.spawn_future(async move { this.identity_attest_device(did).await })
    }

    /// Fail-closed [`Self::identity_verify_device_attestation`] on a shipped
    /// build.
    ///
    /// Returns [`codes::IDENT_1016`] (device attestation unavailable — no
    /// production backend wired yet; spec §9:187 / ADR-062 §Decision 3) rather
    /// than a silently-valid result.
    // Fail-closed body has no `.await`; it DOES dereference `self` by resolving
    // the identity against THIS instance's registry before the typed decline.
    #[allow(clippy::unused_async)]
    pub async fn identity_verify_device_attestation(
        &self,
        did: String,
        token_base64: String,
    ) -> napi::Result<bool> {
        let _ = token_base64;
        crate::runtime::with_identity(&self.inner, &did, |_entry| {
            Err(ScpNapiError::Identity {
                message: "device attestation verification unavailable: no production \
                          device-attestation backend is wired yet — Apple App Attest / \
                          Google Play Integrity are hardware/platform-backed and are \
                          intentionally deferred (with hardware keychain custody) until \
                          an e2e-driven integration lands (spec §9:187). See #2171."
                    .to_owned(),
                code: codes::IDENT_1016.to_owned(),
            })
        })
        .map_err(NapiError::from)
    }

    /// The JS entry point of [`Self::identity_verify_device_attestation`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "identityVerifyDeviceAttestation")]
    pub fn spawn_identity_verify_device_attestation<'env>(
        &self,
        env: &'env napi::Env,
        did: String,
        token_base64: String,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, bool>> {
        let this = self.clone();
        env.spawn_future(async move {
            this.identity_verify_device_attestation(did, token_base64)
                .await
        })
    }
}

// ---------------------------------------------------------------------------
// In-memory-custody-only `Scp` methods.
//
// These methods are gated behind `testing` because they
// depend on an in-memory *backend* — the `InMemoryDeviceAttestation` software
// attestation backend (production hardware attestation per ADR-025 is not yet
// wired) or the full-stack in-memory test network. They live in a SEPARATE
// `#[napi] impl Scp` block so napi-rs emits their `_c_callback` registration
// only when the feature is enabled — a single gated method inside the main
// `#[napi] impl` block would leave a dangling registration reference in
// production builds.
//
// Production callback-custody parity (registry retention + teardown, SCPID
// signing, link attestations) lives in the main `impl Scp` block above and is
// NOT gated, mirroring the PyO3 reference bridge.
// ---------------------------------------------------------------------------
#[cfg(feature = "testing")]
#[napi]
impl Scp {
    /// Per-instance equivalent of `identity_attest_device`.
    ///
    /// The attestation is device-local; the DID argument is retained for
    /// API symmetry with the free function.
    pub async fn identity_attest_device(&self, did: String) -> napi::Result<String> {
        use base64::Engine;
        use scp_platform::testing::InMemoryDeviceAttestation;
        use scp_platform::traits::DeviceAttestation;

        // Retained for API symmetry (spec §9.3) — the attestation itself is
        // device-local and doesn't consult the identity's key material.
        let _ = (&self.inner, did);

        let attestation = InMemoryDeviceAttestation::new();
        let token = attestation.attest().await.map_err(|e| {
            NapiError::from(ScpNapiError::Identity {
                message: format!("device attestation failed: {e}"),
                code: codes::IDENT_1010.to_owned(),
            })
        })?;
        Ok(base64::engine::general_purpose::STANDARD.encode(token.as_bytes()))
    }

    /// The JS entry point of [`Self::identity_attest_device`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "identityAttestDevice")]
    pub fn spawn_identity_attest_device<'env>(
        &self,
        env: &'env napi::Env,
        did: String,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, String>> {
        let this = self.clone();
        env.spawn_future(async move { this.identity_attest_device(did).await })
    }

    /// Per-instance equivalent of `identity_verify_device_attestation`.
    pub async fn identity_verify_device_attestation(
        &self,
        did: String,
        token_base64: String,
    ) -> napi::Result<bool> {
        use base64::Engine;
        use scp_platform::testing::InMemoryDeviceAttestation;
        use scp_platform::traits::DeviceAttestation;

        let _ = (&self.inner, did);

        let token_bytes = base64::engine::general_purpose::STANDARD
            .decode(&token_base64)
            .map_err(|e| {
                NapiError::from(ScpNapiError::Identity {
                    message: format!("invalid base64 attestation token: {e}"),
                    code: codes::IDENT_1011.to_owned(),
                })
            })?;

        let token = scp_platform::traits::DeviceAttestationToken::new(token_bytes);
        let attestation = InMemoryDeviceAttestation::new();

        attestation.verify(&token).await.map_err(|e| {
            NapiError::from(ScpNapiError::Identity {
                message: format!("device attestation verification failed: {e}"),
                code: codes::IDENT_1012.to_owned(),
            })
        })
    }

    /// The JS entry point of [`Self::identity_verify_device_attestation`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "identityVerifyDeviceAttestation")]
    pub fn spawn_identity_verify_device_attestation<'env>(
        &self,
        env: &'env napi::Env,
        did: String,
        token_base64: String,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, bool>> {
        let this = self.clone();
        env.spawn_future(async move {
            this.identity_verify_device_attestation(did, token_base64)
                .await
        })
    }

    /// Per-instance equivalent of the free-function `fullstack_create_node`.
    #[napi(js_name = "fullstackCreateNode")]
    #[must_use]
    pub fn fullstack_create_node(&self, did: String) -> NapiFullStackNode {
        crate::testing::fullstack_create_node_on(&self.inner, did)
    }

    /// Test seam: attaches this instance's supervisor with `localDid` as its
    /// MLS identity and captures every payload it sends to a context.
    ///
    /// Call it before the first context operation, which would otherwise
    /// attach a supervisor with no transport.
    ///
    /// # Errors
    ///
    /// `SCP-CTX-2000` when a supervisor is already attached or none can be.
    #[napi(js_name = "testingCaptureContextSends")]
    pub fn testing_capture_context_sends(
        &self,
        local_did: String,
    ) -> napi::Result<crate::testing::NapiContextSendCapture> {
        crate::testing::capture_context_sends_on(&self.inner, &local_did)
    }

    /// Test seam: delivers `payloads`, in order, to `contextId`'s actor as a
    /// relay subscription would, and resolves with each payload's result.
    ///
    /// # Errors
    ///
    /// A context error when the supervisor or actor is gone.
    pub async fn testing_deliver_incoming(
        &self,
        context_id: String,
        payloads: Vec<Buffer>,
    ) -> napi::Result<Vec<crate::testing::NapiDeliveryResult>> {
        crate::testing::deliver_incoming_on(&self.inner, context_id, payloads).await
    }

    /// The JS entry point of [`Self::testing_deliver_incoming`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "testingDeliverIncoming")]
    pub fn spawn_testing_deliver_incoming<'env>(
        &self,
        env: &'env napi::Env,
        context_id: String,
        payloads: Vec<Buffer>,
    ) -> napi::Result<
        napi::bindgen_prelude::PromiseRaw<'env, Vec<crate::testing::NapiDeliveryResult>>,
    > {
        let this = self.clone();
        env.spawn_future(async move { this.testing_deliver_incoming(context_id, payloads).await })
    }

    /// Per-instance equivalent of the free-function `fullstack_reset_network`.
    #[napi(js_name = "fullstackResetNetwork")]
    pub fn fullstack_reset_network(&self) {
        crate::testing::fullstack_reset_network_on(&self.inner);
    }

    /// Per-instance equivalent of the free-function `fullstack_create_context`.
    #[napi(js_name = "fullstackCreateContext")]
    pub fn fullstack_create_context(
        &self,
        node: &NapiFullStackNode,
        context_id: String,
        ceiling_json: String,
    ) -> napi::Result<String> {
        crate::napi_check_handle!(&self.inner.core, node);
        crate::testing::fullstack_create_context_on(&self.inner, node, context_id, ceiling_json)
    }

    /// Per-instance equivalent of the free-function `fullstack_add_member`.
    #[napi(js_name = "fullstackAddMember")]
    pub fn fullstack_add_member(
        &self,
        node: &NapiFullStackNode,
        context_id: String,
        member_did: String,
    ) -> napi::Result<()> {
        crate::napi_check_handle!(&self.inner.core, node);
        crate::testing::fullstack_add_member_on(&self.inner, node, context_id, member_did)
    }

    /// Per-instance equivalent of the free-function `fullstack_join_from_welcome`.
    #[napi(js_name = "fullstackJoinFromWelcome")]
    pub fn fullstack_join_from_welcome(
        &self,
        node: &NapiFullStackNode,
        context_id: String,
    ) -> napi::Result<()> {
        crate::napi_check_handle!(&self.inner.core, node);
        crate::testing::fullstack_join_from_welcome_on(&self.inner, node, context_id)
    }

    /// Per-instance equivalent of the free-function `fullstack_sync_sender_keys`.
    #[napi(js_name = "fullstackSyncSenderKeys")]
    pub fn fullstack_sync_sender_keys(
        &self,
        node_a: &NapiFullStackNode,
        node_b: &NapiFullStackNode,
        context_id: String,
    ) -> napi::Result<()> {
        crate::napi_check_handle!(&self.inner.core, node_a, node_b);
        crate::testing::fullstack_sync_sender_keys_on(&self.inner, node_a, node_b, context_id)
    }

    /// Per-instance equivalent of the free-function `fullstack_send_message`.
    #[napi(js_name = "fullstackSendMessage")]
    pub fn fullstack_send_message(
        &self,
        node: &NapiFullStackNode,
        context_id: String,
        payload: Buffer,
    ) -> napi::Result<Buffer> {
        crate::napi_check_handle!(&self.inner.core, node);
        crate::testing::fullstack_send_message_on(&self.inner, node, context_id, payload)
    }

    /// Per-instance equivalent of the free-function `fullstack_decrypt_message`.
    #[napi(js_name = "fullstackDecryptMessage")]
    pub fn fullstack_decrypt_message(
        &self,
        node: &NapiFullStackNode,
        context_id: String,
        ciphertext: Buffer,
        sender_did: String,
    ) -> napi::Result<Buffer> {
        crate::napi_check_handle!(&self.inner.core, node);
        crate::testing::fullstack_decrypt_message_on(
            &self.inner,
            node,
            context_id,
            ciphertext,
            sender_did,
        )
    }

    /// Per-instance equivalent of the free-function `fullstack_remove_member`.
    #[napi(js_name = "fullstackRemoveMember")]
    pub fn fullstack_remove_member(
        &self,
        node: &NapiFullStackNode,
        context_id: String,
        member_did: String,
    ) -> napi::Result<()> {
        crate::napi_check_handle!(&self.inner.core, node);
        crate::testing::fullstack_remove_member_on(&self.inner, node, context_id, member_did)
    }

    /// Test-only: seed a peer's per-context pseudonym routing ID (§9.10.4)
    /// into this node's `Supervisor`, simulating a delivered
    /// `PseudonymAnnouncement` so multi-member encrypted sends do not fail
    /// closed with `SCP-CTX-2095`.
    #[napi(js_name = "fullstackSeedPeerPseudonym")]
    pub fn fullstack_seed_peer_pseudonym(
        &self,
        node: &NapiFullStackNode,
        context_id: String,
        peer_did: String,
        pseudonym: Buffer,
    ) -> napi::Result<()> {
        crate::napi_check_handle!(&self.inner.core, node);
        crate::testing::fullstack_seed_peer_pseudonym_on(
            &self.inner,
            node,
            context_id,
            peer_did,
            pseudonym,
        )
    }

    /// Test-only: seed a peer's per-context pseudonym routing ID (§9.10.4) into
    /// this bridge's `Supervisor`, simulating a delivered `PseudonymAnnouncement`
    /// so multi-member encrypted sends do not fail closed with `SCP-CTX-2095`.
    /// Lives in this `testing`-gated `#[napi] impl Scp` block
    /// (never shipped in production) so napi-rs does not emit a dangling
    /// `_c_callback` registration reference in bare builds.
    pub async fn context_seed_peer_pseudonym(
        &self,
        handle: &NapiContextHandle,
        peer_did: String,
        pseudonym: Buffer,
    ) -> napi::Result<()> {
        crate::napi_check_handle!(&self.inner.core, handle);
        crate::context::context_seed_peer_pseudonym_on(&self.inner, handle, peer_did, pseudonym)
            .await
    }

    /// The JS entry point of [`Self::context_seed_peer_pseudonym`].
    ///
    /// Clones what the call reads on the JS thread and spawns a future that
    /// owns the clones, so the future never reads an object the host
    /// finalizes at exit (persistence spec §17.6).
    #[napi(js_name = "contextSeedPeerPseudonym")]
    pub fn spawn_context_seed_peer_pseudonym<'env>(
        &self,
        env: &'env napi::Env,
        handle: &NapiContextHandle,
        peer_did: String,
        pseudonym: Buffer,
    ) -> napi::Result<napi::bindgen_prelude::PromiseRaw<'env, ()>> {
        let this = self.clone();
        let handle = handle.clone();
        env.spawn_future(async move {
            crate::napi_check_handle!(&this.inner.core, &handle);

            this.context_seed_peer_pseudonym(&handle, peer_did, pseudonym)
                .await
        })
    }
}

// ---------------------------------------------------------------------------
// Module-scope identity link attestation verification — declines, fail closed
// ---------------------------------------------------------------------------
//
// This free fn sits in `scp.rs`, beside the per-instance method it names,
// rather than in `identity.rs` where the rest of this bridge's identity free
// fns live. The reverse-coverage gate
// `every_exported_ffi_fn_is_registered_or_allowlisted`
// (`crates/scp-testing/tests/integration/ffi_conformance.rs`) derives a
// registered operation's canonical site from the one file exporting its name,
// so exporting `identity_verify_link_attestation` from two files leaks and
// would need an entry in that gate's `REGISTERED_NAME_MULTIPATH_ALLOWLIST`.
// The PyO3 bridge keeps its pair in `scp-ffi/src/identity.rs` and the UniFFI
// bridge keeps its pair in `scp-ffi/uniffi/src/bridge.rs`, so one file per
// bridge is what every bridge already does.

/// Declines identity link attestation verification at module scope, fail
/// closed (`SCP-IDENT-1060`).
///
/// PR-E #28 restored this operation as a module-level free fn on a premise
/// GitHub issue #2335 finding 2 falsified: that verification is pure Ed25519
/// signature checking against a caller-supplied key. Spec §3.5.4 step 1
/// resolves an issuer's DID document first and takes a signing key from it, so
/// a key a caller supplies is an assertion to check rather than a source of
/// truth, and checking it needs a per-instance DID resolver. Phase D (pull
/// request #1695) deleted every process-wide default bridge instance, so a free
/// fn reaches no resolver.
///
/// See [`Scp::identity_verify_link_attestation`] for the per-instance method
/// that resolves an issuer's DID document and runs spec §3.5.4.
///
/// # Errors
///
/// Always returns `SCP-IDENT-1060`.
#[napi(js_name = "identityVerifyLinkAttestation")]
pub fn identity_verify_link_attestation(
    attestation_json: String,
    issuer_public_key_hex: String,
    reference_proof: String,
) -> napi::Result<bool> {
    let _ = (attestation_json, issuer_public_key_hex, reference_proof);
    Err(NapiError::from(ScpNapiError::Identity {
        message: scp_ffi_common::attestation::LINK_VERIFY_REQUIRES_INSTANCE.to_owned(),
        code: codes::IDENT_1060.to_owned(),
    }))
}

// ---------------------------------------------------------------------------
// Recovery / custody-migration concurrency-cap tests (RED-PR5-002 /
// BLACK-PR5-002, #1549).
//
// The sync `Scp::identity_execute_recovery` +
// `Scp::identity_execute_custody_migration` methods drive their async
// orchestrators via `crate::runtime().block_on(...)`, pinning one libuv
// worker per in-flight call. A shared `tokio::sync::Semaphore` on the
// bridge instance caps concurrent invocations to `RECOVERY_CONCURRENCY_CAP`;
// excess callers get `SCP-VALID-7140` (non-blocking rejection) rather than
// queueing on the permit wait.
//
// These tests exercise the cap directly by pre-acquiring owned permits on
// the bridge's semaphore and then calling the public methods — so the
// ordering invariant ("ownership check runs BEFORE the semaphore check, so
// rejected-upstream callers never consume a permit") and the busy-error
// shape are both validated without depending on orchestrator timing.
// ---------------------------------------------------------------------------
#[cfg(all(test, feature = "testing"))]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod concurrency_cap_tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::Barrier;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use scp_identity::DidMethod;
    use scp_platform::testing::InMemoryKeyCustody;

    use crate::identity::OpaqueInMemoryKeyCustody;
    use crate::runtime::{NapiBridgeInstance, RECOVERY_CONCURRENCY_CAP};

    /// Builds a `Scp` with one real in-memory identity registered in its
    /// bridge instance. Returns the SCP handle and the registered DID so
    /// tests can call `identity_execute_recovery` / `..._custody_migration`
    /// against a DID the ownership check will accept.
    fn build_scp_with_identity() -> (Scp, String) {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();

        let custody = Arc::new(crate::custody::NapiKeyCustody::InMemory(Box::new(
            OpaqueInMemoryKeyCustody(InMemoryKeyCustody::new()),
        )));
        let pre_rotation_custody =
            Arc::new(scp_platform::testing::InMemoryPreRotationCustody::new());
        let dht = scp_identity::DidDht::with_client(Arc::new(scp_dht::InMemoryDhtClient::new()));
        let (identity, document, pre_rotation_handle) = rt
            .block_on(dht.create(&*custody, pre_rotation_custody.as_ref()))
            .unwrap();
        let did = identity.did.clone();

        let bi = Arc::new(NapiBridgeInstance::new_napi());
        crate::runtime::register_identity(
            &bi,
            &did,
            crate::runtime::NapiIdentityEntry {
                identity,
                custody,
                document,
                identity_link_attestations: Vec::new(),
                pre_rotation_handle,
                pre_rotation_custody,
            },
        );

        (Scp { inner: bi }, did)
    }

    #[test]
    fn recovery_returns_busy_error_when_permits_exhausted() {
        let (scp, did) = build_scp_with_identity();

        // Pre-acquire the full permit pool — simulates RECOVERY_CONCURRENCY_CAP
        // in-flight recovery/migration calls.
        let sem = Arc::clone(&scp.inner.recovery_semaphore);
        let mut permits = Vec::with_capacity(RECOVERY_CONCURRENCY_CAP);
        for _ in 0..RECOVERY_CONCURRENCY_CAP {
            permits.push(sem.clone().try_acquire_owned().unwrap());
        }

        // N+1 call must fail-fast with SCP-VALID-7140, not block on the
        // permit wait.
        let err = scp
            .identity_execute_recovery(did.clone(), "agent".to_owned(), Vec::new())
            .expect_err("N+1 recovery call must be rejected with busy error");
        let msg = err.to_string();
        assert!(
            msg.contains("SCP-VALID-7140"),
            "expected SCP-VALID-7140 in error, got: {msg}"
        );
        assert!(
            msg.contains("concurrency cap"),
            "expected 'concurrency cap' in error message, got: {msg}"
        );

        // Drop one permit — the next call must proceed past the permit check.
        // Recovery now fails closed (#2240, SCP-IDENT-1022) instead of
        // fabricating a success, but the point of THIS assertion is that the
        // permit gate no longer rejects it: whatever it returns, it must NOT be
        // a VALID-7140 busy rejection.
        drop(permits.pop());
        let result = scp.identity_execute_recovery(did, "agent".to_owned(), Vec::new());
        match result {
            Ok(_) => {
                // Not expected post-#2240, but a non-busy Ok would still satisfy
                // the "not busy-rejected" invariant this test guards.
            }
            Err(e) => {
                let msg = e.to_string();
                assert!(
                    !msg.contains("SCP-VALID-7140"),
                    "after dropping a permit, the next call must not be busy-rejected; got: {msg}"
                );
            }
        }
    }

    /// #2240: recovery must fail closed with the typed `SCP-IDENT-1022`
    /// "not configured" error — never a fabricated success — once it passes the
    /// ownership / length / concurrency gates. Mirrors the custody-migration
    /// `NotConfigured` fail-closed behaviour.
    #[test]
    fn recovery_fails_closed_with_not_configured_error() {
        let (scp, did) = build_scp_with_identity();

        let err = scp
            .identity_execute_recovery(did, "agent".to_owned(), Vec::new())
            .expect_err("recovery must fail closed — it has no configured backend (#2240)");
        let msg = err.to_string();
        assert!(
            msg.contains("SCP-IDENT-1022"),
            "expected fail-closed SCP-IDENT-1022, got: {msg}"
        );
        assert!(
            msg.contains("not configured"),
            "expected 'not configured' in fail-closed message, got: {msg}"
        );
    }

    /// Recovery rejects an unrecognized compromise tier with the dedicated
    /// `SCP-IDENT-1021` code (distinct from the `SCP-IDENT-1020` ownership
    /// rejection), before reaching the fail-closed return. The DID is owned, so
    /// the ownership gate passes and the tier check is what rejects the call.
    #[test]
    fn recovery_rejects_unknown_tier() {
        let (scp, did) = build_scp_with_identity();

        let err = scp
            .identity_execute_recovery(did, "bogus-tier".to_owned(), Vec::new())
            .expect_err("unknown tier must be rejected");
        let msg = err.to_string();
        assert!(
            msg.contains("SCP-IDENT-1021"),
            "expected dedicated invalid-tier code SCP-IDENT-1021, got: {msg}"
        );
        assert!(
            msg.contains("invalid compromise tier"),
            "expected invalid-tier message, got: {msg}"
        );
    }

    #[test]
    fn custody_migration_shares_recovery_permit_pool() {
        let (scp, did) = build_scp_with_identity();

        // Drain the shared semaphore via the recovery path first. The
        // `held_permits` binding keeps the permits alive for the duration
        // of the call below — dropping them early would repopulate the
        // pool and defeat the test.
        let sem = Arc::clone(&scp.inner.recovery_semaphore);
        let mut held_permits = Vec::with_capacity(RECOVERY_CONCURRENCY_CAP);
        for _ in 0..RECOVERY_CONCURRENCY_CAP {
            held_permits.push(sem.clone().try_acquire_owned().unwrap());
        }

        // Custody migration must observe the exhausted pool and reject with
        // the same busy error code — confirming the single shared cap.
        let err = scp
            .identity_execute_custody_migration(did, "in_memory".to_owned(), Vec::new())
            .expect_err("custody migration must share the recovery permit pool");
        let msg = err.to_string();
        assert!(
            msg.contains("SCP-VALID-7140"),
            "expected SCP-VALID-7140 in error, got: {msg}"
        );

        // Explicitly drop at the end to silence `collection_is_never_read`
        // — the permits must outlive the call above.
        drop(held_permits);
    }

    #[test]
    fn ownership_check_runs_before_permit_acquisition() {
        // Unauthorised callers (DIDs not in the bridge's identity registry)
        // must be rejected BEFORE consuming a permit — otherwise an attacker
        // spamming invalid DIDs could starve legitimate recovery callers.
        let (scp, _did) = build_scp_with_identity();

        // The semaphore starts at full capacity.
        assert_eq!(
            scp.inner.recovery_semaphore.available_permits(),
            RECOVERY_CONCURRENCY_CAP,
            "semaphore must start at full capacity"
        );

        let unowned_did = "did:dht:unowned-attacker-did".to_owned();
        let err = scp
            .identity_execute_recovery(unowned_did, "agent".to_owned(), Vec::new())
            .expect_err("recovery against unowned DID must be rejected");
        let msg = err.to_string();
        assert!(
            msg.contains("SCP-IDENT-1020"),
            "expected ownership-check rejection (SCP-IDENT-1020), got: {msg}"
        );

        // The critical invariant: the permit pool is unchanged. The
        // rejected caller did NOT consume a permit.
        assert_eq!(
            scp.inner.recovery_semaphore.available_permits(),
            RECOVERY_CONCURRENCY_CAP,
            "ownership-rejected calls must not consume a recovery permit"
        );
    }

    #[test]
    fn three_concurrent_recoveries_reject_at_least_one() {
        // Spawn `RECOVERY_CONCURRENCY_CAP + 1` threads all trying to run a
        // recovery against the same owned DID. Use a shared barrier so the
        // threads hit the semaphore near-simultaneously. To keep the cap
        // pressure observable we pre-acquire all permits in the test thread
        // and release them only after the workers have voted on their
        // outcome — this is the only reliable way to force overlap across
        // CI hosts where the orchestrator completes in microseconds.
        let (scp, did) = build_scp_with_identity();

        let worker_count = RECOVERY_CONCURRENCY_CAP + 1;
        let sem = Arc::clone(&scp.inner.recovery_semaphore);
        // Hold every permit — every worker will observe a full pool.
        let mut held_permits = Vec::with_capacity(RECOVERY_CONCURRENCY_CAP);
        for _ in 0..RECOVERY_CONCURRENCY_CAP {
            held_permits.push(sem.clone().try_acquire_owned().unwrap());
        }

        let barrier = Arc::new(Barrier::new(worker_count));
        let rejected = Arc::new(AtomicUsize::new(0));
        let scp_arc = Arc::new(scp);

        let mut handles = Vec::with_capacity(worker_count);
        for _ in 0..worker_count {
            let barrier_cl = Arc::clone(&barrier);
            let rejected_cl = Arc::clone(&rejected);
            let scp_cl = Arc::clone(&scp_arc);
            let did_cl = did.clone();
            handles.push(std::thread::spawn(move || {
                barrier_cl.wait();
                let res = scp_cl.identity_execute_recovery(did_cl, "agent".to_owned(), Vec::new());
                if let Err(e) = res
                    && e.to_string().contains("SCP-VALID-7140")
                {
                    rejected_cl.fetch_add(1, Ordering::SeqCst);
                }
            }));
        }

        for h in handles {
            h.join().unwrap();
        }

        // With every permit held externally, EVERY worker must have been
        // rejected fast — no worker could have acquired a permit.
        assert_eq!(
            rejected.load(Ordering::SeqCst),
            worker_count,
            "every concurrent worker should have been rejected while all \
             permits were held externally"
        );

        // Drop the held permits so the pool is replenished. This also
        // validates that `_permit` drop inside `identity_execute_recovery`
        // restores capacity for future callers.
        drop(held_permits);
        assert_eq!(
            scp_arc.inner.recovery_semaphore.available_permits(),
            RECOVERY_CONCURRENCY_CAP,
            "pool must return to full capacity once permits are dropped"
        );
    }
}

/// Converts a lifecycle call's `timeout_millis` `BigInt` to a [`Duration`].
///
/// # Errors
///
/// A validation error with `SCP-VALID-7001` when the value is negative or
/// does not fit in a `u64`: `BigInt::get_u64` would otherwise drop the sign
/// and truncate to the low 64 bits, so `-5000n` would read as `5000` ms and
/// `2n ** 64n` as zero.
fn timeout_from_bigint(
    timeout_millis: &napi::bindgen_prelude::BigInt,
) -> Result<Duration, ScpNapiError> {
    let (signed, millis, lossless) = timeout_millis.get_u64();
    if signed || !lossless {
        return Err(ScpNapiError::Validation {
            message: "timeout_millis must be a non-negative integer that fits in an unsigned \
                      64-bit integer"
                .to_owned(),
            code: codes::VALID_7001.to_owned(),
        });
    }
    Ok(Duration::from_millis(millis))
}

/// Maps a bridge suspend result to the SDK result: the class
/// [`classify_suspend_failure`] names picks the [`ScpNapiError`] variant. A
/// storage code rides the validation variant, as `SCP-STORAGE-8005` does, and
/// the TypeScript SDK maps it by its prefix.
fn sdk_suspend(result: Result<(), SuspendError>) -> Result<(), ScpNapiError> {
    result.map_err(|e| {
        let (class, code) = classify_suspend_failure(&e);
        let message = format!("suspend failed: {e}");
        let code = code.to_owned();
        match class {
            SuspendFailureClass::Storage => ScpNapiError::Validation { message, code },
            SuspendFailureClass::Transport => ScpNapiError::Transport { message, code },
        }
    })
}

/// Maps a bridge shutdown result to the SDK result (spec §17.6 "One Opener
/// per Durable Directory"): the storage code [`sdk_shutdown_result`] names
/// (`SCP-STORAGE-8005` for a store left holding its advisory lock,
/// `SCP-STORAGE-8015` for a flush that failed) rides the validation variant.
fn sdk_shutdown(result: Result<ShutdownOutcome, ShutdownError>) -> Result<(), ScpNapiError> {
    sdk_shutdown_result(result).map_err(|failure| ScpNapiError::Validation {
        message: failure.message,
        code: failure.code.to_owned(),
    })
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod sdk_shutdown_tests {
    use super::*;
    use scp_ffi_common::bridge_instance::ShutdownFlush;

    /// A negative timeout and one above `u64::MAX` are refused with
    /// `SCP-VALID-7001`, never read with the sign dropped or truncated; one
    /// that fits converts exactly, `u64::MAX` included.
    #[test]
    fn a_timeout_bigint_out_of_u64_range_is_refused() {
        use napi::bindgen_prelude::BigInt;
        let big = |sign_bit, words: &[u64]| BigInt {
            sign_bit,
            words: words.to_vec(),
        };
        for (value, what) in [
            (big(true, &[5000]), "-5000n"),
            (big(false, &[0, 1]), "2n ** 64n"),
            (big(false, &[5000, 1]), "2n ** 64n + 5000n"),
        ] {
            let refused = timeout_from_bigint(&value);
            assert!(
                matches!(&refused, Err(ScpNapiError::Validation { code, .. }) if code == codes::VALID_7001),
                "{what}: {refused:?}"
            );
        }
        assert_eq!(
            timeout_from_bigint(&big(false, &[5000])).ok(),
            Some(Duration::from_secs(5))
        );
        assert_eq!(
            timeout_from_bigint(&big(false, &[u64::MAX])).ok(),
            Some(Duration::from_millis(u64::MAX))
        );
    }

    #[test]
    fn suspend_failures_map_to_their_variants() {
        let storage_failures = [
            SuspendError::FlushFailed(scp_core::context::ContextError::PersistenceFailed(
                "disk full".to_owned(),
            )),
            SuspendError::DeadlineElapsed {
                deadline: Duration::from_millis(5),
            },
            SuspendError::Interrupted,
        ];
        for failure in storage_failures {
            let mapped = sdk_suspend(Err(failure));
            assert!(
                matches!(&mapped, Err(ScpNapiError::Validation { code, .. }) if code == codes::STORAGE_8014),
                "{mapped:?}"
            );
        }
        let lock = sdk_suspend(Err(SuspendError::TransportLock(
            scp_ffi_common::bridge_instance::TransportLockError::Poisoned,
        )));
        assert!(
            matches!(&lock, Err(ScpNapiError::Transport { code, .. }) if code == codes::TRANS_5001),
            "{lock:?}"
        );
        assert!(sdk_suspend(Ok(())).is_ok());
    }

    #[test]
    fn store_left_locked_raises_storage_8005() {
        let err = sdk_shutdown(Ok(ShutdownOutcome::TimedOut {
            aborted_tasks: 0,
            panicked_tasks: 0,
            drain: scp_ffi_common::bridge_instance::DrainState::Panicked,
            durable_store_open: true,
            flush: ShutdownFlush::Flushed,
        }))
        .err()
        .map(NapiError::from)
        .expect("a store left holding its lock must not report success");
        assert!(err.reason.contains(codes::STORAGE_8005), "{}", err.reason);
        let err = sdk_shutdown(Err(ShutdownError::DurableStoreClose {
            error: scp_platform::PlatformError::StorageError("close refused".to_owned()),
            flush: scp_ffi_common::bridge_instance::ShutdownFlush::Flushed,
        }))
        .err()
        .map(NapiError::from)
        .expect("a store that refused to close must not report success");
        assert!(err.reason.contains(codes::STORAGE_8005), "{}", err.reason);
        let err = sdk_shutdown(Err(ShutdownError::AlreadyShutDown {
            durable_store_open: true,
        }))
        .err()
        .map(NapiError::from)
        .expect("a repeat shutdown that finds the store still locked must not report success");
        assert!(err.reason.contains(codes::STORAGE_8005), "{}", err.reason);
    }

    /// A shutdown that released the store but whose flush failed or timed
    /// out raises `SCP-STORAGE-8015`; one that also left the store locked
    /// raises `SCP-STORAGE-8005`, which wins, as does a cancelled shutdown.
    #[test]
    fn failed_flush_raises_storage_8015() {
        let failed = sdk_shutdown(Ok(ShutdownOutcome::GracefulWithin {
            elapsed: Duration::ZERO,
            panicked_tasks: 0,
            flush: ShutdownFlush::Failed {
                message: "disk full".to_owned(),
            },
        }));
        assert!(
            matches!(&failed, Err(ScpNapiError::Validation { code, .. }) if code == codes::STORAGE_8015),
            "{failed:?}"
        );
        let late = sdk_shutdown(Ok(ShutdownOutcome::TimedOut {
            aborted_tasks: 0,
            panicked_tasks: 0,
            drain: scp_ffi_common::bridge_instance::DrainState::Finished,
            durable_store_open: false,
            flush: ShutdownFlush::TimedOut,
        }));
        assert!(
            matches!(&late, Err(ScpNapiError::Validation { code, .. }) if code == codes::STORAGE_8015),
            "{late:?}"
        );
        let locked = sdk_shutdown(Ok(ShutdownOutcome::TimedOut {
            aborted_tasks: 0,
            panicked_tasks: 0,
            drain: scp_ffi_common::bridge_instance::DrainState::Panicked,
            durable_store_open: true,
            flush: ShutdownFlush::Failed {
                message: "disk full".to_owned(),
            },
        }));
        assert!(
            matches!(&locked, Err(ScpNapiError::Validation { code, .. }) if code == codes::STORAGE_8005),
            "{locked:?}"
        );
        let cut = sdk_shutdown(Err(ShutdownError::Interrupted { flush: None }));
        assert!(
            matches!(&cut, Err(ScpNapiError::Validation { code, .. }) if code == codes::STORAGE_8005),
            "{cut:?}"
        );
    }

    #[test]
    fn released_store_reports_success() {
        assert!(
            sdk_shutdown(Ok(ShutdownOutcome::GracefulWithin {
                elapsed: Duration::ZERO,
                panicked_tasks: 0,
                flush: ShutdownFlush::Flushed,
            }))
            .is_ok()
        );
        assert!(
            sdk_shutdown(Ok(ShutdownOutcome::GracefulWithin {
                elapsed: Duration::ZERO,
                panicked_tasks: 0,
                flush: ShutdownFlush::Skipped,
            }))
            .is_ok()
        );
        assert!(
            sdk_shutdown(Err(ShutdownError::AlreadyShutDown {
                durable_store_open: false
            }))
            .is_ok()
        );
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod petname_validation_tests {
    use super::*;

    /// Non-empty but syntactically invalid owner DIDs must be rejected by the
    /// pre-existing petname ops, matching the strict `validate_did` gate the
    /// §4.7 ops already enforce.
    #[test]
    fn petname_malformed_owner_rejected() {
        let scp = Scp::new_in_memory_for_test();
        let bad = "not-a-did".to_owned();
        assert!(
            scp.petname_set(bad.clone(), "did:dht:z1".to_owned(), "test".to_owned())
                .is_err()
        );
        assert!(
            scp.petname_remove(bad.clone(), "did:dht:z1".to_owned())
                .is_err()
        );
        assert!(
            scp.petname_set_context(bad.clone(), "ctx-1".to_owned(), "work".to_owned())
                .is_err()
        );
        assert!(
            scp.petname_remove_context(bad.clone(), "ctx-1".to_owned())
                .is_err()
        );
        assert!(
            scp.petname_resolve_did(bad.clone(), "alice".to_owned())
                .is_err()
        );
        assert!(
            scp.petname_resolve_context(bad.clone(), "work".to_owned())
                .is_err()
        );
        assert!(
            scp.petname_get_for_did(bad.clone(), "did:dht:z1".to_owned())
                .is_err()
        );
        assert!(
            scp.petname_get_for_context(bad, "ctx-1".to_owned())
                .is_err()
        );
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod storage_mandatory_tests {
    use super::*;

    /// Storage selection is mandatory (spec §17.6): a JSON config object
    /// with no `type` is rejected, and the error carries
    /// `SCP-STORAGE-8000`. The NAPI constructor (`new SCP(config_json)`)
    /// routes through `with_storage`, so this covers both surfaces.
    #[test]
    fn missing_type_is_rejected_with_storage_8000() {
        let err = Scp::with_storage("{}".to_owned())
            .err()
            .expect("missing storage 'type' must be rejected — no default");
        assert!(
            err.reason.contains(codes::STORAGE_8000),
            "missing-selection error must carry SCP-STORAGE-8000: {}",
            err.reason
        );
    }

    /// An UNKNOWN `type` value (e.g. `{"type":"bogus"}`) is a
    /// storage-SELECTION error, so it carries `SCP-STORAGE-8000` — the same
    /// code as a missing `type` — not a generic field-validation code.
    #[test]
    fn unknown_type_is_rejected_with_storage_8000() {
        let err = Scp::with_storage(r#"{"type":"bogus"}"#.to_owned())
            .err()
            .expect("an unknown storage 'type' must be rejected");
        assert!(
            err.reason.contains(codes::STORAGE_8000),
            "unknown-selection error must carry SCP-STORAGE-8000: {}",
            err.reason
        );
    }

    /// A `config_json` that is not a JSON object is rejected.
    #[test]
    fn non_object_config_is_rejected() {
        assert!(
            Scp::with_storage("\"in_memory\"".to_owned()).is_err(),
            "a bare JSON string is not a valid storage config object"
        );
    }

    /// The explicit `{"type":"in_memory"}` dev path constructs successfully
    /// and yields a live instance with a non-zero monotonic id.
    #[test]
    fn in_memory_json_constructs_and_is_live() {
        let scp = Scp::with_storage(r#"{"type":"in_memory"}"#.to_owned())
            .expect("in_memory selection must construct");
        let id: u64 = scp
            .instance_id()
            .parse()
            .expect("instance_id is a u64 string");
        assert!(
            id > 0,
            "constructed instance must expose a non-zero instance_id"
        );
    }

    /// The `#[napi(constructor)]` entry point requires the config argument
    /// and routes to the same fail-closed parser: missing `type` is
    /// `SCP-STORAGE-8000`.
    #[test]
    fn constructor_requires_explicit_selection() {
        let err = Scp::new("{}".to_owned())
            .err()
            .expect("constructor with empty config must be rejected");
        assert!(
            err.reason.contains(codes::STORAGE_8000),
            "constructor missing-selection error must carry SCP-STORAGE-8000: {}",
            err.reason
        );
    }
}

#[cfg(all(test, feature = "testing"))]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod identity_remove_validation_tests {
    use super::*;

    /// `identity_remove` and `identity_remove_if_present` must reject a
    /// non-empty but syntactically invalid DID via the shared `validate_did`
    /// gate — matching the `PyO3` reference bridge — before touching the
    /// registry. Without this the NAPI bridge would be looser than `PyO3`
    /// on the same operation. Mirrors `petname_malformed_owner_rejected`.
    #[test]
    fn identity_remove_malformed_did_rejected() {
        let scp = Scp::new_in_memory_for_test();
        let bad = "not-a-did".to_owned();
        assert!(
            scp.identity_remove(bad.clone()).is_err(),
            "identity_remove must reject a malformed DID"
        );
        assert!(
            scp.identity_remove_if_present(bad).is_err(),
            "identity_remove_if_present must reject a malformed DID"
        );
    }

    /// A syntactically valid DID that is not registered is accepted: the
    /// validation gate passes and the op is a no-op (idempotent removal).
    /// `identity_remove` returns `Ok(())`; `identity_remove_if_present`
    /// returns `Ok(false)`.
    #[test]
    fn identity_remove_valid_absent_did_is_ok_noop() {
        let scp = Scp::new_in_memory_for_test();
        let valid_absent = "did:dht:z6MkNeverRegisteredIdentityForRemoveTest".to_owned();
        scp.identity_remove(valid_absent.clone())
            .expect("valid DID must not be rejected by identity_remove");
        assert!(
            !scp.identity_remove_if_present(valid_absent)
                .expect("valid DID must not be rejected by identity_remove_if_present"),
            "removing an unregistered DID must report false"
        );
    }
}

/// Creates and registers an identity over the custody `selection` names,
/// with an `#agent` verification method when `with_agent_key` is set.
///
/// Every identity-creating entry point ends here, so each mints the same
/// registry entry and handle, and the handle's `custodyType` is the request
/// the custody was built from (spec `03-identity.md` §3.2.2).
#[cfg(feature = "testing")]
async fn create_identity(
    bi_arc: Arc<NapiBridgeInstance>,
    selection: crate::custody::CustodySelection,
    with_agent_key: bool,
) -> napi::Result<crate::identity::NapiIdentity> {
    use crate::identity::NapiIdentityInner;

    let key_custody = selection.open().await.map_err(NapiError::from)?;
    let bi = &*bi_arc;
    let pre_rotation_custody = Arc::new(scp_platform::testing::InMemoryPreRotationCustody::new());
    let dht = crate::identity::shared_did_method()?;
    let created = if with_agent_key {
        dht.create_with_agent_key(&*key_custody, pre_rotation_custody.as_ref())
            .await
    } else {
        dht.create(&*key_custody, pre_rotation_custody.as_ref())
            .await
    };
    let (scp_identity, document, pre_rotation_handle) =
        created.map_err(|e| NapiError::from(ScpNapiError::from(e)))?;

    // A callback custody identity stores its namespace, handles and document
    // before the create returns (spec §17.3, SCP-345 decision D1), so
    // `identityLoadWithCustody` reopens the same records; a failed write
    // fails the create and destroys the keys it minted.
    write_created_callback_entry(bi, &key_custody, &scp_identity, &document).await?;

    let verifying_key_hex =
        crate::identity::identity_verifying_key_hex(&key_custody, &scp_identity.identity_key).await;

    crate::runtime::register_identity(
        bi,
        &scp_identity.did,
        crate::runtime::NapiIdentityEntry {
            identity: scp_identity.clone(),
            custody: Arc::clone(&key_custody),
            document: document.clone(),
            identity_link_attestations: Vec::new(),
            pre_rotation_handle,
            pre_rotation_custody,
        },
    );

    crate::identity::publish_to_shared_dht_for(&scp_identity, &document, &key_custody).await;

    let handle = crate::identity::NapiIdentity {
        inner: Arc::new(NapiIdentityInner {
            did: scp_identity.did.clone(),
            custody_type: key_custody.custody_type_label().to_owned(),
            scp_identity: Some(scp_identity),
            custody: Some(key_custody),
            document: Some(document),
            bi: Arc::clone(&bi_arc),
            verifying_key_hex,
            instance_id: bi.instance_id(),
            rotation_event_json: None,
        }),
    };
    crate::increment_handle_count();
    Ok(handle)
}

/// Writes the callback custody entry of an identity just minted over
/// `custody` when `custody` is a host provider's adapter (spec §17.3); other
/// custodies keep no entry. A failed write destroys the keys the create
/// minted before the error returns.
///
/// # Errors
///
/// `SCP-STORAGE-8000` when `bi`'s storage stopped persisting, and the
/// [`CallbackIdentityError`] code when the write fails.
///
/// [`CallbackIdentityError`]: scp_ffi_common::callback_identity::CallbackIdentityError
#[cfg(feature = "testing")]
async fn write_created_callback_entry(
    bi: &NapiBridgeInstance,
    custody: &crate::custody::NapiKeyCustody,
    identity: &scp_identity::dht::ScpIdentity,
    document: &scp_did::DidDocument,
) -> napi::Result<()> {
    let crate::custody::NapiKeyCustody::Callback(adapter) = custody else {
        return Ok(());
    };
    let storage = crate::runtime::protocol_repository(bi).callback_custody_storage();
    scp_ffi_common::callback_identity::write_created_entry(
        storage.as_deref(),
        adapter,
        adapter.namespace(),
        identity,
        document,
    )
    .await
    .map_err(callback_identity_error)
}

/// Waits until no other update of `did` runs on `bi` and returns the hold on
/// its update slot (spec §17.3). Every operation that changes a registered
/// identity's key handles or document takes it before it reads the registry
/// and keeps it until it installs the change.
///
/// # Errors
///
/// `SCP-IDENT-1002` when a migration retired `did`.
#[cfg(feature = "testing")]
pub(crate) async fn lock_identity_update(
    bi: &NapiBridgeInstance,
    did: &str,
) -> napi::Result<scp_ffi_common::identity_update::IdentityUpdateGuard> {
    bi.core.identity_updates().lock(did).await.map_err(|e| {
        NapiError::from(ScpNapiError::Identity {
            message: e.to_string(),
            code: e.code().to_owned(),
        })
    })
}

/// Records a change to the identity `slot` holds: rewrites its callback
/// custody entry when `custody` is a host provider's adapter (spec §17.3;
/// other custodies keep no entry), then records `identity` and `document` in
/// the slot. Every operation that changes a registered identity calls this
/// before it installs the change, so a restart loads the changed identity and
/// never the one before.
///
/// # Errors
///
/// `SCP-STORAGE-8000` when `bi`'s storage stopped persisting, and the
/// [`CallbackIdentityError`] code when the write fails; the slot then records
/// nothing.
///
/// [`CallbackIdentityError`]: scp_ffi_common::callback_identity::CallbackIdentityError
#[cfg(feature = "testing")]
pub(crate) async fn rewrite_callback_entry(
    bi: &NapiBridgeInstance,
    slot: &mut scp_ffi_common::identity_update::IdentityUpdateGuard,
    custody: &crate::custody::NapiKeyCustody,
    identity: &scp_identity::dht::ScpIdentity,
    document: &scp_did::DidDocument,
) -> napi::Result<()> {
    if let crate::custody::NapiKeyCustody::Callback(adapter) = custody {
        let storage = crate::runtime::protocol_repository(bi).callback_custody_storage();
        scp_ffi_common::callback_identity::rewrite_entry(
            storage.as_deref(),
            adapter.namespace(),
            slot,
            identity,
            document,
        )
        .await
        .map_err(callback_identity_error)?;
    }
    slot.commit(identity.clone(), document.clone());
    Ok(())
}

/// Maps a callback custody identity refusal to the code every bridge
/// reports for it (spec §17.3): a storage selection that does not persist in
/// the context class this bridge reports `SCP-STORAGE-8000` in, every other
/// refusal in the identity class.
fn callback_identity_error(
    error: scp_ffi_common::callback_identity::CallbackIdentityError,
) -> NapiError {
    let message = error.to_string();
    let code = error.code().to_owned();
    NapiError::from(if error.is_storage_selection() {
        ScpNapiError::Context { message, code }
    } else {
        ScpNapiError::Identity { message, code }
    })
}

/// On a shipped build no substrate satisfies §9.7.4.1 item 3a, so every
/// identity creation fails closed with `SCP-IDENT-1100` before the selected
/// custody opens (`03-identity.md` §3.10.10). It returns a ready
/// future so callers await it exactly as they await the `testing` build's.
#[cfg(not(feature = "testing"))]
fn create_identity(
    _bi_arc: Arc<NapiBridgeInstance>,
    selection: crate::custody::CustodySelection,
    _with_agent_key: bool,
) -> std::future::Ready<napi::Result<crate::identity::NapiIdentity>> {
    std::future::ready(Err(NapiError::from(selection.refuse_create())))
}

/// The custody request vocabulary of spec `03-identity.md` §3.2.2 on this
/// bridge's identity-creating entry points: each accepted value reaches its
/// backend, and each rejection carries the code §3.2.2's table gives and names
/// both accepted values.
#[cfg(test)]
#[allow(clippy::expect_used, clippy::panic)]
mod custody_request_tests {
    use super::*;
    use scp_ffi_common::custody_file::resolve_file_custody_inputs_from;
    #[cfg(feature = "testing")]
    use scp_ffi_common::custody_file::{FileCustodyError, FileCustodyInputs};
    use scp_ffi_common::custody_request::ACCEPTED_CUSTODY;
    use zeroize::Zeroizing;

    const PASSPHRASE: &str = "napi-encrypted-file-test-passphrase";

    /// The error text of a string-custody create call on a fresh instance.
    fn create_error(custody: &str, seed: Option<Vec<u8>>) -> String {
        let scp = Scp::new_in_memory_for_test();
        crate::runtime()
            .block_on(scp.identity_create(
                custody.to_owned(),
                seed.map(napi::bindgen_prelude::Buffer::from),
            ))
            .err()
            .map_or_else(
                || format!("{custody:?} created an identity"),
                |e| e.to_string(),
            )
    }

    fn create_with_agent_key_error(custody: &str) -> String {
        let scp = Scp::new_in_memory_for_test();
        crate::runtime()
            .block_on(scp.identity_create_with_agent_key(custody.to_owned()))
            .err()
            .map_or_else(
                || format!("{custody:?} created an identity"),
                |e| e.to_string(),
            )
    }

    /// Resolves `encrypted_file` inputs under `home` without reading the
    /// process environment, so a test never races another on `HOME`.
    #[cfg(feature = "testing")]
    fn inputs_under(
        home: &std::path::Path,
        passphrase: &str,
    ) -> impl FnOnce() -> Result<FileCustodyInputs, FileCustodyError> {
        let home = home.as_os_str().to_owned();
        let passphrase = Zeroizing::new(passphrase.to_owned());
        move || resolve_file_custody_inputs_from(Some(passphrase), Some(home.as_os_str()))
    }

    /// Row 1: a seed with any value other than `in_memory` is `SCP-VALID-7009`,
    /// reported before the custody string is read, so it wins over the code
    /// the same string carries unseeded.
    #[test]
    fn a_seed_with_any_value_but_in_memory_rejects_with_valid_7009() {
        for custody in ["encrypted_file", "os_keystore", "platform", "keychain"] {
            let msg = create_error(custody, Some(vec![7u8; 32]));
            assert!(msg.contains(codes::VALID_7009), "{custody}: {msg}");
            assert!(msg.contains(ACCEPTED_CUSTODY), "{custody}: {msg}");
        }
    }

    /// Row 2: `os_keystore` on a string entry point has no provider, so it is
    /// `SCP-IDENT-1003` on both, and the message sends the caller to
    /// `identity_create_with_custody`.
    #[test]
    fn os_keystore_without_a_provider_rejects_with_ident_1003() {
        for msg in [
            create_error("os_keystore", None),
            create_with_agent_key_error("os_keystore"),
        ] {
            assert!(msg.contains(codes::IDENT_1003), "{msg}");
            assert!(msg.contains("identity_create_with_custody"), "{msg}");
            assert!(msg.contains(ACCEPTED_CUSTODY), "{msg}");
        }
    }

    /// Row 5: every string outside the vocabulary is `SCP-VALID-7005` on both
    /// string entry points, the four retired names included.
    #[test]
    fn every_other_string_rejects_with_valid_7005() {
        for custody in ["platform", "software", "file", "callback", "keychain", ""] {
            for msg in [
                create_error(custody, None),
                create_with_agent_key_error(custody),
            ] {
                assert!(msg.contains(codes::VALID_7005), "{custody:?}: {msg}");
                assert!(msg.contains(ACCEPTED_CUSTODY), "{custody:?}: {msg}");
            }
        }
    }

    /// Row 4: a shipped build answers `in_memory` with `SCP-IDENT-1008`, seeded
    /// or not.
    #[cfg(not(feature = "testing"))]
    #[test]
    fn in_memory_on_a_shipped_build_rejects_with_ident_1008() {
        for msg in [
            create_error("in_memory", None),
            create_error("in_memory", Some(vec![7u8; 32])),
            create_with_agent_key_error("in_memory"),
        ] {
            assert!(msg.contains(codes::IDENT_1008), "{msg}");
            assert!(msg.contains(ACCEPTED_CUSTODY), "{msg}");
        }
    }

    /// `identity_create` resolves `encrypted_file` from the process
    /// environment: with `SCP_KEY_PASSPHRASE` unset it is `SCP-VALID-7001`
    /// naming the variable, on both string entry points, and no key file is
    /// opened.
    #[test]
    fn encrypted_file_without_a_passphrase_rejects_with_valid_7001() {
        assert!(
            std::env::var_os("SCP_KEY_PASSPHRASE").is_none(),
            "unset SCP_KEY_PASSPHRASE to run this test: with it set, identity_create would \
             open the key file under the real HOME"
        );
        for msg in [
            create_error("encrypted_file", None),
            create_with_agent_key_error("encrypted_file"),
        ] {
            assert!(msg.contains(codes::VALID_7001), "{msg}");
            assert!(msg.contains("SCP_KEY_PASSPHRASE"), "{msg}");
        }
    }

    /// A bad `HOME` for `encrypted_file` is `SCP-VALID-7001` naming `HOME`.
    #[test]
    fn encrypted_file_with_an_unset_home_rejects_with_valid_7001() {
        let Err(err) = crate::custody::select_key_custody("encrypted_file", None, None, || {
            resolve_file_custody_inputs_from(Some(Zeroizing::new(PASSPHRASE.to_owned())), None)
        }) else {
            panic!("an unset HOME must be refused");
        };
        let msg = err.to_string();
        assert!(msg.contains(codes::VALID_7001), "{msg}");
        assert!(msg.contains("HOME"), "{msg}");
    }

    /// A testing build creates an `encrypted_file` identity: the key file
    /// appears at `$HOME/.scp/keys.bin`, the handle and a reload both report
    /// `encrypted_file`, and the registry holds the identity.
    #[cfg(feature = "testing")]
    #[test]
    fn encrypted_file_creates_an_identity_backed_by_the_key_file() {
        let home = tempfile::tempdir().expect("tempdir");
        let scp = Scp::new_in_memory_for_test();
        let selection = crate::custody::select_key_custody(
            "encrypted_file",
            None,
            None,
            inputs_under(home.path(), PASSPHRASE),
        )
        .expect("encrypted_file selects the key file");
        let identity = crate::runtime()
            .block_on(create_identity(Arc::clone(&scp.inner), selection, false))
            .expect("encrypted_file creates an identity");

        assert_eq!(identity.custody_type(), "encrypted_file");
        assert!(home.path().join(".scp").join("keys.bin").is_file());
        let reloaded = crate::runtime()
            .block_on(scp.identity_load(identity.did()))
            .expect("the created identity reloads from the registry");
        assert_eq!(reloaded.custody_type(), "encrypted_file");
    }

    /// A key file sealed under one passphrase refuses another with
    /// `SCP-IDENT-1008`.
    #[cfg(feature = "testing")]
    #[test]
    fn encrypted_file_under_a_wrong_passphrase_rejects_with_ident_1008() {
        let home = tempfile::tempdir().expect("tempdir");
        let scp = Scp::new_in_memory_for_test();
        let first = crate::custody::select_key_custody(
            "encrypted_file",
            None,
            None,
            inputs_under(home.path(), PASSPHRASE),
        )
        .expect("encrypted_file selects the key file");
        crate::runtime()
            .block_on(create_identity(Arc::clone(&scp.inner), first, false))
            .expect("the first identity seals the key file");

        let second = crate::custody::select_key_custody(
            "encrypted_file",
            None,
            None,
            inputs_under(home.path(), "a-different-passphrase"),
        )
        .expect("resolution reads no file, so a wrong passphrase resolves");
        let Err(err) =
            crate::runtime().block_on(create_identity(Arc::clone(&scp.inner), second, false))
        else {
            panic!("a wrong passphrase must be refused");
        };
        assert!(err.to_string().contains(codes::IDENT_1008), "{err}");
    }

    /// A testing build creates an `in_memory` identity on both string entry
    /// points, and the handle reports `in_memory`.
    #[cfg(feature = "testing")]
    #[test]
    fn in_memory_creates_an_identity_on_a_testing_build() {
        let scp = Scp::new_in_memory_for_test();
        let plain = crate::runtime()
            .block_on(scp.identity_create("in_memory".to_owned(), None))
            .expect("in_memory creates an identity");
        assert_eq!(plain.custody_type(), "in_memory");
        let seeded = crate::runtime()
            .block_on(scp.identity_create(
                "in_memory".to_owned(),
                Some(napi::bindgen_prelude::Buffer::from(vec![7u8; 32])),
            ))
            .expect("a seeded in_memory creates an identity");
        assert_eq!(seeded.custody_type(), "in_memory");
        let agent = crate::runtime()
            .block_on(scp.identity_create_with_agent_key("in_memory".to_owned()))
            .expect("in_memory creates an identity with an agent key");
        assert_eq!(agent.custody_type(), "in_memory");
        assert!(agent.has_agent_key());
    }

    /// Calls the `identityCreate` export (or `identityCreateWithAgentKey`
    /// when `with_agent_key`) with `"encrypted_file"` in a child process whose
    /// `HOME` is a fresh directory. With `SCP_KEY_PASSPHRASE` set, a shipped
    /// build refuses with `SCP-IDENT-1100` (`03-identity.md` §3.10.10);
    /// without it, with `SCP-VALID-7001`. Neither case leaves `$HOME/.scp`
    /// behind.
    #[cfg(not(feature = "testing"))]
    fn run_encrypted_file_export_cases(test_name: &str, with_agent_key: bool) {
        if let Some(case) = crate::test_env::child_case() {
            let scp = Scp::new_in_memory_for_test();
            let result = if with_agent_key {
                crate::runtime()
                    .block_on(scp.identity_create_with_agent_key("encrypted_file".to_owned()))
            } else {
                crate::runtime().block_on(scp.identity_create("encrypted_file".to_owned(), None))
            };
            let want = match case.as_str() {
                "with a passphrase" => codes::IDENT_1100,
                "without a passphrase" => codes::VALID_7001,
                other => panic!("unknown case {other}"),
            };
            let Err(err) = result else {
                panic!("{test_name} {case}: a shipped build must not mint an identity");
            };
            assert!(err.to_string().contains(want), "{test_name} {case}: {err}");
            return;
        }
        let home = tempfile::tempdir().expect("tempdir");
        let passphrase = std::ffi::OsStr::new(PASSPHRASE);
        for (case, passphrase) in [
            ("with a passphrase", Some(passphrase)),
            ("without a passphrase", None),
        ] {
            crate::test_env::run_case(
                module_path!(),
                test_name,
                case,
                &[
                    ("HOME", Some(home.path().as_os_str())),
                    ("SCP_KEY_PASSPHRASE", passphrase),
                ],
            );
        }
        assert!(
            !home.path().join(".scp").exists(),
            "the refused call must not create the key directory"
        );
    }

    /// The `identityCreate` export resolves `encrypted_file`, then a shipped
    /// build refuses with `SCP-IDENT-1100` before the key file opens, so the
    /// failed call leaves no `$HOME/.scp` behind.
    #[cfg(not(feature = "testing"))]
    #[test]
    fn encrypted_file_on_a_shipped_build_refuses_with_ident_1100_before_opening() {
        run_encrypted_file_export_cases(
            "encrypted_file_on_a_shipped_build_refuses_with_ident_1100_before_opening",
            false,
        );
    }

    /// The `identityCreateWithAgentKey` export refuses `encrypted_file` on a
    /// shipped build with `SCP-IDENT-1100` before the key file opens.
    #[cfg(not(feature = "testing"))]
    #[test]
    fn identity_create_with_agent_key_encrypted_file_refuses_with_ident_1100() {
        run_encrypted_file_export_cases(
            "identity_create_with_agent_key_encrypted_file_refuses_with_ident_1100",
            true,
        );
    }
}
