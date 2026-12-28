//! Enum dispatch for [`KeyCustody`] in the napi-rs FFI bridge.
//!
//! The [`KeyCustody`] trait uses RPITIT (return-position `impl Trait` in
//! trait), so it is NOT object-safe — we cannot store `Arc<dyn KeyCustody>`.
//! This module provides [`NapiKeyCustody`], an enum that wraps the concrete
//! custody implementations the bridge uses and manually delegates each trait
//! method to the active variant.
//!
//! Mirrors the `PyO3` bridge's `FfiKeyCustody` and the `UniFFI` bridge's
//! `CallbackKeyCustody` split. See ADR-006.
//!
//! # Variants
//!
//! - `InMemory` — test/dev in-memory custody (feature-gated), wrapped in
//!   [`OpaqueInMemoryKeyCustody`] for redacted `Debug`.
//! - `Callback` — caller-provided custody backed by JS callbacks
//!   ([`NapiCallbackKeyCustody`]), used by `identityCreateWithCustody`: custody
//!   `"os_keystore"` (spec `03-identity.md` §3.2.2).
//! - `File` — the encrypted key file `FileKeyCustody`: custody
//!   `"encrypted_file"` (feature-gated, since a shipped build refuses identity
//!   creation with `SCP-IDENT-1100` before any key file opens).

use std::fmt;

use napi::bindgen_prelude::Function;
use napi::threadsafe_function::{ThreadsafeFunction, ThreadsafeFunctionCallMode};
use napi_derive::napi;
use scp_crypto::SignatureContext;
use scp_crypto::mlkem1024p384::KemSharedSecret;
use scp_crypto::signature_field::ScpSignature;
use scp_ffi_common::callback_custody::{self as flow, CallbackKeyRegistry, HostPublicKey};
use scp_ffi_common::custody_file::{FileCustodyError, FileCustodyInputs};
use scp_ffi_common::custody_request::{
    CustodyRequest, CustodyRequestError, CustodyRequestInput, parse_custody_request,
};
use scp_platform::error::PlatformError;
#[cfg(feature = "testing")]
use scp_platform::file::FileKeyCustody;
use scp_platform::traits::{
    CustodyType, KeyCustody, KeyHandle, KeyRole, KeyType, Pseudonym, PublicKey, Signature,
};
use scp_platform::{
    CustodyProbe, IndexedSignature, KeyEventSignError, KeyEventSigner, ProbeSignature,
    SigningChange,
};

use crate::error::ScpNapiError;
#[cfg(feature = "testing")]
use crate::identity::OpaqueInMemoryKeyCustody;

// ---------------------------------------------------------------------------
// NapiKeyCustodyProvider — JS-supplied callback record (the `#[napi(object)]`
// the SDK passes to identityCreateWithCustody)
// ---------------------------------------------------------------------------

/// JS-supplied custody provider.
///
/// Each field is a JS function; napi-rs converts them into
/// [`ThreadsafeFunction`]s so they can be invoked from the tokio worker
/// threads that drive `DidDht::create`. Mirrors the `UniFFI`
/// `KeyCustodyProvider` callback interface and the Python `KeyCustodyProvider`
/// protocol.
///
/// Every callback returns a structured outcome, `{ ok: true, value }` or
/// `{ ok: false, code?, message }`, and never throws: napi-rs turns an
/// exception thrown inside a threadsafe-function callback into a process-level
/// uncaught exception, so `custody-adapter.ts` catches each host throw and
/// returns the failure arm. A failure whose `code` is `SCP-CRYPTO-4006` maps to
/// [`PlatformError::KeyNotFound`]; any other failure maps to
/// [`PlatformError::CustodyError`].
///
/// The JS callbacks are synchronous (they return the outcome directly, not a
/// `Promise`) — keystore reads are fast and the bridge awaits the dispatch via
/// [`call_host`]. Private key material never crosses into
/// Rust ownership (ADR-006): the consumer owns the secrets and returns only
/// public bytes and key-id strings.
///
/// Every key id the host returns is the canonical decimal form of a `u64`, as
/// `String(n)` writes it for a `bigint` `n`: ASCII digits only, with no sign,
/// no leading zero (`"0"` itself is allowed) and no whitespace
/// ([`parse_handle`](scp_ffi_common::custody_parse::parse_handle)). Any other
/// id is rejected with the custody error `SCP-CRYPTO-4060`.
///
/// A pseudonym has no private key (§9.10.4): `derivePseudonym` and
/// `deriveRotatablePseudonym` return only the 33-byte compressed P-256 point,
/// and the bridge fails the derivation with `SCP-IDENT-1055` when the bytes
/// are not a valid point (ADR-021 2026-09-29 amendment). `sign`,
/// `getPublicKey` and `destroyKey` never receive a pseudonym.
///
/// A host holds no key-event key: the bridge refuses every key-event
/// operation before any callback (`17-persistence-and-storage.md` §17.8).
#[napi(object, object_to_js = false)]
pub struct NapiKeyCustodyProvider {
    /// `(keyType: CustodyKeyType, role: CustodyKeyRole) => string` —
    /// generate a keypair, return its id, a canonical decimal `u64` string
    /// (`SCP-CRYPTO-4060` otherwise). `role` is `"identity"` (the only
    /// pseudonym-derivation source) or `"operational"`. The host records
    /// `role` and reports it from `getPublicKey` for the key's lifetime; the
    /// bridge refuses and destroys a key whose reported type or role differs.
    /// The host never reuses a key id: an id it returns here names no other
    /// key for the host's lifetime, even after that key is destroyed.
    #[napi(
        ts_type = "(args: [\"ed25519\" | \"composite-signing\" | \"hpke-mlkem1024-p384\", \"identity\" | \"operational\"]) => { ok: boolean; value?: string; code?: string; message?: string }"
    )]
    pub generate_keypair:
        Function<'static, (NapiCustodyKeyType, NapiCustodyKeyRole), HostStringResult>,
    /// `(keyId: string, message: Uint8Array) => Uint8Array` — the 64-byte
    /// Ed25519 signature over `message`. Rust verifies it strictly under the
    /// key's public key and rejects any mismatch. No other key type reaches
    /// it.
    #[napi(
        ts_type = "(args: [string, number[]]) => { ok: boolean; value?: number[]; code?: string; message?: string }"
    )]
    pub sign: Function<'static, (String, Vec<u8>), HostBytesResult>,
    /// `(keyId: string, message: Uint8Array, context: string) => Uint8Array`
    /// — the 4,732-byte composite ML-DSA-87 + ECDSA P-384 signature field of
    /// a `"composite-signing"` key over the whole `message` under `context`,
    /// the §9.5 registered string (`""` for MLS content,
    /// `"SCP-ACTIVE-SIGNATURE-V1"` and the like). Rust verifies it under the
    /// key's public key and rejects any mismatch. A host with no composite
    /// signer stores the key's 32-byte seed and answers through
    /// `compositePublicKey` and `signWithCompositeSeed`
    /// (`09-security-model.md` §9.5.1). No other key type reaches it.
    #[napi(
        ts_type = "(args: [string, number[], string]) => { ok: boolean; value?: number[]; code?: string; message?: string }"
    )]
    pub sign_composite: Function<'static, (String, Vec<u8>, String), HostBytesResult>,
    /// `(keyId: string) => { keyType, publicKey, role }` — the key's type
    /// (`"ed25519"`, `"composite-signing"` or `"hpke-mlkem1024-p384"`) and
    /// its public key: exactly 32 bytes (Ed25519), the 2,689-byte composite
    /// encoding (`"composite-signing"`) or the 1,665-byte KEM encoding
    /// (`"hpke-mlkem1024-p384"`). The bridge refuses any other length. A key id
    /// the host does not hold is a failure whose `code` is
    /// `"SCP-CRYPTO-4006"`. `role` is the role `generateKeypair` minted the
    /// key in, reported across sessions. A `keyType` or `role` outside the
    /// two enums is a custody error, and so is an answer that disagrees with
    /// the type and role the bridge recorded when it minted the key (ADR-021,
    /// SCP-345).
    #[napi(
        ts_type = "(keyId: string) => { ok: boolean; value?: { keyType: \"ed25519\" | \"composite-signing\" | \"hpke-mlkem1024-p384\"; publicKey: number[]; role: \"identity\" | \"operational\" }; code?: string; message?: string }"
    )]
    pub get_public_key: Function<'static, String, HostPublicKeyResult>,
    /// `(keyId: string) => void` — destroy key material.
    #[napi(
        ts_type = "(keyId: string) => { ok: boolean; value?: undefined; code?: string; message?: string }"
    )]
    pub destroy_key: Function<'static, String, HostUnitResult>,
    /// `(keyId: string, enc: Uint8Array) => Uint8Array` — the 32-byte KEM
    /// shared secret of an `"hpke-mlkem1024-p384"` key; `enc` is 1,665 bytes
    /// whose P-384 part the bridge already validated. A host with no KEM of
    /// its own stores the key's 32-byte seed and answers through
    /// `mlkem1024p384PublicKey` and `mlkem1024p384Decapsulate` (ADR-073
    /// decision 7).
    #[napi(
        ts_type = "(args: [string, number[]]) => { ok: boolean; value?: number[]; code?: string; message?: string }"
    )]
    pub decapsulate: Function<'static, (String, Vec<u8>), HostBytesResult>,
    /// `(keyId: string, contextId: Uint8Array) => Uint8Array` — the §9.10.4
    /// v1 pseudonym: the 33-byte compressed P-256 point. The bridge rejects
    /// any other bytes with `SCP-IDENT-1055`; a host `SCP-CRYPTO-4006` means
    /// the identity key is not found.
    ///
    /// Canonical recipe (§9.10.4, §9.10.4.A; `ikm` is the 32-byte seed of the
    /// identity's composite key):
    ///   1. `pseudonym_secret = HKDF-SHA256(ikm, salt="scp-pseudonym-secret-v1", info="", L=32)`
    ///   2. `seed = HMAC-SHA256(pseudonym_secret, context_id || "scp-pseudonym")`
    ///   3. `d = seed_to_scalar("SCP-PSEUDONYM-P256-V1", seed)`; return the
    ///      compressed point `d·G`. `d` is discarded, never stored.
    ///
    /// The HMAC key is the 32-byte `pseudonym_secret`, never the public key:
    /// public key bytes would be a membership-enumeration oracle (§9.10.4.A).
    #[napi(
        ts_type = "(args: [string, number[]]) => { ok: boolean; value?: number[]; code?: string; message?: string }"
    )]
    pub derive_pseudonym: Function<'static, (String, Vec<u8>), HostBytesResult>,
    /// `(keyId: string, contextId: Uint8Array, pseudonymEpoch: bigint) => Uint8Array`
    /// — the §9.10.4.1 rotatable v2 pseudonym, same return shape and checks
    /// as `derivePseudonym`. The provider performs the canonical derivation,
    /// steps 1 and 3 of `derivePseudonym` with step 2 replaced by
    ///   `seed = HMAC-SHA256(pseudonym_secret, context_id || BE64(pseudonymEpoch) || "scp-pseudonym-v2")`
    /// where `BE64` is the 8-byte big-endian epoch; the HMAC key is the
    /// `pseudonym_secret`, never the public key. The bridge does NOT
    /// synthesize the preimage.
    #[napi(
        ts_type = "(args: [string, number[], bigint]) => { ok: boolean; value?: number[]; code?: string; message?: string }"
    )]
    pub derive_rotatable_pseudonym: Function<'static, (String, Vec<u8>, u64), HostBytesResult>,
    /// `(keyId: string) => string` — `"hardware"` / `"software"` / `"in_memory"`.
    #[napi(
        ts_type = "(keyId: string) => { ok: boolean; value?: string; code?: string; message?: string }"
    )]
    pub custody_type: Function<'static, String, HostStringResult>,
}

/// The type of a host custody key, as the host contract names it.
#[napi(string_enum, js_name = "CustodyKeyType")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NapiCustodyKeyType {
    /// An Ed25519 signing key.
    #[napi(value = "ed25519")]
    Ed25519,
    /// A composite ML-DSA-87 + ECDSA P-384 signing key (§9.5).
    #[napi(value = "composite-signing")]
    CompositeSigning,
    /// An MLKEM1024-P384 HPKE key-encapsulation key (ADR-073 decision 7).
    #[napi(value = "hpke-mlkem1024-p384")]
    HpkeMlKem1024P384,
}

impl TryFrom<KeyType> for NapiCustodyKeyType {
    type Error = PlatformError;

    /// The host-contract name of `key_type`. A key-event key has none: a
    /// host holds no key-event key (§17.8), so the bridge never names one
    /// to it.
    fn try_from(key_type: KeyType) -> Result<Self, PlatformError> {
        match key_type {
            KeyType::Ed25519 => Ok(Self::Ed25519),
            KeyType::CompositeSigning => Ok(Self::CompositeSigning),
            KeyType::HpkeMlKem1024P384 => Ok(Self::HpkeMlKem1024P384),
            // Stub — see PQ-012: a host-callback custody holds no key-event key.
            KeyType::CompositeKeyEvent => Err(PlatformError::Unsupported(flow::KEY_EVENT_REFUSAL)),
        }
    }
}

impl From<NapiCustodyKeyType> for KeyType {
    fn from(key_type: NapiCustodyKeyType) -> Self {
        match key_type {
            NapiCustodyKeyType::Ed25519 => Self::Ed25519,
            NapiCustodyKeyType::CompositeSigning => Self::CompositeSigning,
            NapiCustodyKeyType::HpkeMlKem1024P384 => Self::HpkeMlKem1024P384,
        }
    }
}

/// The role a host custody key was minted in.
#[napi(string_enum, js_name = "CustodyKeyRole")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NapiCustodyKeyRole {
    /// The participant's identity key, the only pseudonym-derivation source.
    #[napi(value = "identity")]
    Identity,
    /// Any other key.
    #[napi(value = "operational")]
    Operational,
}

impl From<KeyRole> for NapiCustodyKeyRole {
    fn from(role: KeyRole) -> Self {
        match role {
            KeyRole::Identity => Self::Identity,
            KeyRole::Operational => Self::Operational,
        }
    }
}

impl From<NapiCustodyKeyRole> for KeyRole {
    fn from(role: NapiCustodyKeyRole) -> Self {
        match role {
            NapiCustodyKeyRole::Identity => Self::Identity,
            NapiCustodyKeyRole::Operational => Self::Operational,
        }
    }
}

/// A host key's stated type, public key and role, returned by `getPublicKey`.
#[napi(object)]
pub struct NapiCustodyPublicKey {
    /// The key's type.
    pub key_type: NapiCustodyKeyType,
    /// The public key in the exact encoding its type names.
    pub public_key: Vec<u8>,
    /// The role the key was minted in.
    pub role: NapiCustodyKeyRole,
}

/// A host callback outcome carrying a string (`generateKeypair`, `custodyType`).
#[napi(object, object_to_js = false)]
pub struct HostStringResult {
    /// `true` when the host call succeeded and `value` holds its result.
    pub ok: bool,
    /// The host's result when `ok`.
    pub value: Option<String>,
    /// The failure's `SCP-` code when the host error carried one.
    pub code: Option<String>,
    /// The host error's message when not `ok`.
    pub message: Option<String>,
}

/// A host callback outcome carrying bytes (`sign`, `getPublicKey`,
/// `decapsulate`, `derivePseudonym`, `deriveRotatablePseudonym`).
#[napi(object, object_to_js = false)]
pub struct HostBytesResult {
    /// `true` when the host call succeeded and `value` holds its result.
    pub ok: bool,
    /// The host's result when `ok`.
    pub value: Option<Vec<u8>>,
    /// The failure's `SCP-` code when the host error carried one.
    pub code: Option<String>,
    /// The host error's message when not `ok`.
    pub message: Option<String>,
}

/// A host callback outcome carrying a key's type and public key
/// (`getPublicKey`).
#[napi(object, object_to_js = false)]
pub struct HostPublicKeyResult {
    /// `true` when the host call succeeded and `value` holds its result.
    pub ok: bool,
    /// The host's result when `ok`.
    pub value: Option<NapiCustodyPublicKey>,
    /// The failure's `SCP-` code when the host error carried one.
    pub code: Option<String>,
    /// The host error's message when not `ok`.
    pub message: Option<String>,
}

/// A host callback outcome with no value (`destroyKey`).
#[napi(object, object_to_js = false)]
pub struct HostUnitResult {
    /// `true` when the host call succeeded.
    pub ok: bool,
    /// The failure's `SCP-` code when the host error carried one.
    pub code: Option<String>,
    /// The host error's message when not `ok`.
    pub message: Option<String>,
}

/// A host failure's `SCP-` code and message.
type HostFailure = (Option<String>, Option<String>);

/// One accessor over the three host outcome shapes, so every custody method
/// maps a host failure the same way.
trait HostOutcome {
    type Value;
    /// The value on success (`None` when the host sent none), or the failure.
    fn into_outcome(self) -> Result<Option<Self::Value>, HostFailure>;
}

macro_rules! host_outcome_with_value {
    ($ty:ty, $value:ty) => {
        impl HostOutcome for $ty {
            type Value = $value;
            fn into_outcome(self) -> Result<Option<Self::Value>, HostFailure> {
                if self.ok {
                    Ok(self.value)
                } else {
                    Err((self.code, self.message))
                }
            }
        }
    };
}

host_outcome_with_value!(HostStringResult, String);
host_outcome_with_value!(HostBytesResult, Vec<u8>);
host_outcome_with_value!(HostPublicKeyResult, NapiCustodyPublicKey);

impl HostOutcome for HostUnitResult {
    type Value = ();
    fn into_outcome(self) -> Result<Option<()>, HostFailure> {
        if self.ok {
            Ok(Some(()))
        } else {
            Err((self.code, self.message))
        }
    }
}

/// Maps a host callback's outcome to the custody result: the value on
/// success, [`PlatformError::KeyNotFound`] for a `SCP-CRYPTO-4006` failure,
/// and [`PlatformError::CustodyError`] for any other failure and for a
/// success with no value.
fn host_value<R: HostOutcome>(method: &str, outcome: R) -> Result<R::Value, PlatformError> {
    match outcome.into_outcome() {
        Ok(Some(value)) => Ok(value),
        Ok(None) => Err(PlatformError::CustodyError(format!(
            "KeyCustodyProvider.{method} reported success with no value"
        ))),
        Err((code, message)) => Err(scp_ffi_common::custody_parse::host_failure(
            method,
            code.as_deref(),
            message.as_deref().unwrap_or_default(),
        )),
    }
}

// ---------------------------------------------------------------------------
// NapiCallbackKeyCustody — concrete `KeyCustody` adapter over the JS callbacks
// ---------------------------------------------------------------------------

/// Calls a JS custody callback and awaits its outcome.
///
/// The SDK's `custody-adapter.ts` returns every host call as a structured
/// outcome, which [`host_value`] maps through the shared code table. The
/// callback runs through `call_with_return_value`, whose completion closure
/// runs on the JS thread, so a callback that throws anyway (a record built
/// without the SDK adapter) reaches this closure as a value (napi's
/// `call_async` instead re-throws it through `napi_fatal_exception`, an
/// uncaught exception in the host) and maps through the same table by its
/// `code`. A return of the wrong JS type, or a call that cannot be queued, is
/// a custody error.
async fn call_host<T, R>(
    method: &'static str,
    tsfn: &ThreadsafeFunction<T, R, T, napi::Status, false>,
    value: T,
) -> Result<R::Value, PlatformError>
where
    T: 'static + napi::bindgen_prelude::JsValuesTupleIntoVec,
    R: 'static + napi::bindgen_prelude::FromNapiValue + HostOutcome + Send,
    R::Value: Send,
{
    let (tx, rx) = tokio::sync::oneshot::channel();
    let status = tsfn.call_with_return_value(
        value,
        ThreadsafeFunctionCallMode::NonBlocking,
        move |result: napi::Result<R>, env: napi::Env| {
            let result = match result {
                Ok(outcome) => host_value(method, outcome),
                Err(e) => {
                    let reason = e.reason.clone();
                    Err(scp_ffi_common::custody_parse::host_failure(
                        method,
                        js_error_code(&env, e).as_deref(),
                        &reason,
                    ))
                }
            };
            // A send fails only when the awaiting caller was dropped, so
            // there is no one left to report to.
            let _ = tx.send(result);
            Ok(())
        },
    );
    if status != napi::Status::Ok {
        return Err(PlatformError::CustodyError(format!(
            "KeyCustodyProvider.{method}: the call could not be queued ({status})"
        )));
    }
    rx.await.map_err(|_| {
        PlatformError::CustodyError(format!(
            "KeyCustodyProvider.{method}: the call ended without a result"
        ))
    })?
}

/// The string `code` property of a thrown JS object, if it has one.
fn js_error_code(env: &napi::Env, e: napi::Error) -> Option<String> {
    use napi::bindgen_prelude::{FromNapiValue, ToNapiValue};
    use napi::sys;
    let raw_env = env.raw();
    // SAFETY: this runs inside a threadsafe-function completion on the JS
    // thread, with the live `env` napi passed to it. `to_napi_value` returns
    // the referenced thrown value (or a fresh error when there is none), and
    // each property read is checked for success and type before use.
    unsafe {
        let thrown = napi::Error::to_napi_value(raw_env, e).ok()?;
        let mut kind = 0;
        if sys::napi_typeof(raw_env, thrown, &raw mut kind) != sys::Status::napi_ok
            || kind != sys::ValueType::napi_object
        {
            return None;
        }
        let mut code = std::ptr::null_mut();
        if sys::napi_get_named_property(raw_env, thrown, c"code".as_ptr(), &raw mut code)
            != sys::Status::napi_ok
            || sys::napi_typeof(raw_env, code, &raw mut kind) != sys::Status::napi_ok
            || kind != sys::ValueType::napi_string
        {
            return None;
        }
        String::from_napi_value(raw_env, code).ok()
    }
}

/// Threadsafe-function handles for each custody operation. Built once from a
/// [`NapiKeyCustodyProvider`] at `identityCreateWithCustody` time; thereafter
/// callable from any tokio worker thread driving the async custody trait.
///
/// The `ThreadsafeFunction` generics are intrinsically verbose (arg type,
/// return type, raw-arg type, error status, callee-handled flag); there is no
/// type alias that meaningfully simplifies them without obscuring the
/// per-field arg/return shapes.
#[allow(clippy::type_complexity)]
pub(crate) struct CallbackTsfns {
    generate_keypair: ThreadsafeFunction<
        (NapiCustodyKeyType, NapiCustodyKeyRole),
        HostStringResult,
        (NapiCustodyKeyType, NapiCustodyKeyRole),
        napi::Status,
        false,
    >,
    sign: ThreadsafeFunction<
        (String, Vec<u8>),
        HostBytesResult,
        (String, Vec<u8>),
        napi::Status,
        false,
    >,
    sign_composite: ThreadsafeFunction<
        (String, Vec<u8>, String),
        HostBytesResult,
        (String, Vec<u8>, String),
        napi::Status,
        false,
    >,
    get_public_key: ThreadsafeFunction<String, HostPublicKeyResult, String, napi::Status, false>,
    destroy_key: ThreadsafeFunction<String, HostUnitResult, String, napi::Status, false>,
    decapsulate: ThreadsafeFunction<
        (String, Vec<u8>),
        HostBytesResult,
        (String, Vec<u8>),
        napi::Status,
        false,
    >,
    derive_pseudonym: ThreadsafeFunction<
        (String, Vec<u8>),
        HostBytesResult,
        (String, Vec<u8>),
        napi::Status,
        false,
    >,
    derive_rotatable_pseudonym: ThreadsafeFunction<
        (String, Vec<u8>, u64),
        HostBytesResult,
        (String, Vec<u8>, u64),
        napi::Status,
        false,
    >,
    custody_type: ThreadsafeFunction<String, HostStringResult, String, napi::Status, false>,
}

/// The JS custody callbacks as the adapter calls them: one method per
/// callback, each returning the host's answer or a [`PlatformError`].
/// [`CallbackTsfns`] is the production host; a test host stands in for Node
/// so the adapter's wiring runs under plain `cargo test`.
pub(crate) trait JsCustodyHost: Send + Sync {
    fn generate_keypair(
        &self,
        key_type: KeyType,
        role: KeyRole,
    ) -> impl Future<Output = Result<String, PlatformError>> + Send;
    fn sign(
        &self,
        key_id: String,
        data: Vec<u8>,
    ) -> impl Future<Output = Result<Vec<u8>, PlatformError>> + Send;
    /// `context` is the §9.5 registered string the composite signature binds.
    fn sign_composite(
        &self,
        key_id: String,
        data: Vec<u8>,
        context: String,
    ) -> impl Future<Output = Result<Vec<u8>, PlatformError>> + Send;
    fn get_public_key(
        &self,
        key_id: String,
    ) -> impl Future<Output = Result<HostPublicKey, PlatformError>> + Send;
    fn destroy_key(&self, key_id: String)
    -> impl Future<Output = Result<(), PlatformError>> + Send;
    fn decapsulate(
        &self,
        key_id: String,
        enc: Vec<u8>,
    ) -> impl Future<Output = Result<Vec<u8>, PlatformError>> + Send;
    fn derive_pseudonym(
        &self,
        key_id: String,
        context_id: Vec<u8>,
    ) -> impl Future<Output = Result<Vec<u8>, PlatformError>> + Send;
    fn derive_rotatable_pseudonym(
        &self,
        key_id: String,
        context_id: Vec<u8>,
        epoch: u64,
    ) -> impl Future<Output = Result<Vec<u8>, PlatformError>> + Send;
    /// Fire-and-forget: the answer is advisory and has no synchronous path.
    fn notify_custody_type(&self, key_id: String);
}

impl JsCustodyHost for CallbackTsfns {
    async fn generate_keypair(
        &self,
        key_type: KeyType,
        role: KeyRole,
    ) -> Result<String, PlatformError> {
        call_host(
            "generate_keypair",
            &self.generate_keypair,
            (key_type.try_into()?, role.into()),
        )
        .await
    }

    async fn sign(&self, key_id: String, data: Vec<u8>) -> Result<Vec<u8>, PlatformError> {
        call_host("sign", &self.sign, (key_id, data)).await
    }

    async fn sign_composite(
        &self,
        key_id: String,
        data: Vec<u8>,
        context: String,
    ) -> Result<Vec<u8>, PlatformError> {
        call_host(
            "sign_composite",
            &self.sign_composite,
            (key_id, data, context),
        )
        .await
    }

    async fn get_public_key(&self, key_id: String) -> Result<HostPublicKey, PlatformError> {
        let answer = call_host("get_public_key", &self.get_public_key, key_id).await?;
        Ok(HostPublicKey {
            key_type: answer.key_type.into(),
            public_key: answer.public_key,
            role: answer.role.into(),
        })
    }

    async fn destroy_key(&self, key_id: String) -> Result<(), PlatformError> {
        call_host("destroy_key", &self.destroy_key, key_id).await
    }

    async fn decapsulate(&self, key_id: String, enc: Vec<u8>) -> Result<Vec<u8>, PlatformError> {
        call_host("decapsulate", &self.decapsulate, (key_id, enc)).await
    }

    async fn derive_pseudonym(
        &self,
        key_id: String,
        context_id: Vec<u8>,
    ) -> Result<Vec<u8>, PlatformError> {
        call_host(
            "derive_pseudonym",
            &self.derive_pseudonym,
            (key_id, context_id),
        )
        .await
    }

    async fn derive_rotatable_pseudonym(
        &self,
        key_id: String,
        context_id: Vec<u8>,
        epoch: u64,
    ) -> Result<Vec<u8>, PlatformError> {
        call_host(
            "derive_rotatable_pseudonym",
            &self.derive_rotatable_pseudonym,
            (key_id, context_id, epoch),
        )
        .await
    }

    fn notify_custody_type(&self, key_id: String) {
        // The advisory answer is discarded (see `custody_type`), so a failed
        // enqueue loses nothing.
        let _ = self
            .custody_type
            .call(key_id, ThreadsafeFunctionCallMode::NonBlocking);
    }
}

/// Concrete [`KeyCustody`] adapter delegating to a [`JsCustodyHost`]. In
/// production the host is the JS callbacks ([`NapiCallbackKeyCustody`]),
/// which run on the Node.js event loop and are awaited through
/// [`call_host`].
pub(crate) struct CallbackAdapter<H> {
    host: H,
    /// The type, public key and role of each handle this adapter minted or
    /// resolved through the host's structured `getPublicKey`.
    pub(crate) registry: CallbackKeyRegistry,
}

/// The adapter over the JS callbacks.
pub(crate) type NapiCallbackKeyCustody = CallbackAdapter<CallbackTsfns>;

impl<H> fmt::Debug for CallbackAdapter<H> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NapiCallbackKeyCustody([js])")
    }
}

impl<H> CallbackAdapter<H> {
    pub(crate) const fn over(host: H, registry: CallbackKeyRegistry) -> Self {
        Self { host, registry }
    }

    /// The custody namespace this adapter's records live under, which the
    /// identity's callback custody entry stores (spec §17.3). Only the
    /// `testing` build's create writes that entry.
    #[cfg(feature = "testing")]
    pub(crate) const fn namespace(&self) -> [u8; 16] {
        self.registry.namespace()
    }
}

impl NapiCallbackKeyCustody {
    /// Builds threadsafe-function handles from a JS-supplied provider record.
    ///
    /// Each `Function` is converted into a non-callee-handled
    /// [`ThreadsafeFunction`] (`Weak = false`, `CalleeHandled = false`) whose
    /// return value the bridge awaits. The `MaxQueueSize = 0` default is
    /// unbounded — custody calls are infrequent and short-lived.
    ///
    /// # Errors
    ///
    /// `registry` holds the adapter's custody records: production passes
    /// [`CallbackKeyRegistry::recorded`] over the instance storage, so every
    /// handle resolves against its record and the host's word never types a
    /// key (ADR-021, SCP-345).
    ///
    /// Returns a `napi::Error` if any callback cannot be promoted to a
    /// threadsafe function.
    pub fn from_provider(
        provider: NapiKeyCustodyProvider,
        registry: CallbackKeyRegistry,
    ) -> napi::Result<Self> {
        Ok(Self::over(
            CallbackTsfns::from_provider(provider)?,
            registry,
        ))
    }
}

impl CallbackTsfns {
    /// Promotes each JS `Function` of `provider` to a threadsafe function,
    /// on the JS thread, so an adapter can be built over them on a tokio
    /// worker once its custody records are open.
    ///
    /// # Errors
    ///
    /// Returns a `napi::Error` if any callback cannot be promoted to a
    /// threadsafe function.
    pub(crate) fn from_provider(provider: NapiKeyCustodyProvider) -> napi::Result<Self> {
        Ok(Self {
            generate_keypair: provider
                .generate_keypair
                .build_threadsafe_function()
                .weak::<false>()
                .build()?,
            sign: provider
                .sign
                .build_threadsafe_function()
                .weak::<false>()
                .build()?,
            sign_composite: provider
                .sign_composite
                .build_threadsafe_function()
                .weak::<false>()
                .build()?,
            get_public_key: provider
                .get_public_key
                .build_threadsafe_function()
                .weak::<false>()
                .build()?,
            destroy_key: provider
                .destroy_key
                .build_threadsafe_function()
                .weak::<false>()
                .build()?,
            decapsulate: provider
                .decapsulate
                .build_threadsafe_function()
                .weak::<false>()
                .build()?,
            derive_pseudonym: provider
                .derive_pseudonym
                .build_threadsafe_function()
                .weak::<false>()
                .build()?,
            derive_rotatable_pseudonym: provider
                .derive_rotatable_pseudonym
                .build_threadsafe_function()
                .weak::<false>()
                .build()?,
            custody_type: provider
                .custody_type
                .build_threadsafe_function()
                .weak::<false>()
                .build()?,
        })
    }
}

impl<H: JsCustodyHost> KeyCustody for CallbackAdapter<H> {
    // The shared flows in `scp_ffi_common::callback_custody` hold every
    // key-type, length, role and signature rule; each closure is one host
    // callback. Every entry point resolves a handle against its custody
    // record, and checks the host's `getPublicKey` answer against it.
    async fn generate_keypair(&self, key_type: KeyType) -> Result<KeyHandle, PlatformError> {
        let h = &self.host;
        flow::generate_operational(
            &self.registry,
            key_type,
            |key_type, role| h.generate_keypair(key_type, role),
            |key_id| h.get_public_key(key_id),
            |key_id| h.destroy_key(key_id),
        )
        .await
    }

    async fn generate_key_event_keypair(&self) -> Result<KeyHandle, PlatformError> {
        // Stub — see PQ-012: a host-callback custody mints no key-event key.
        flow::generate_key_event()
    }

    async fn generate_identity_keypair(&self) -> Result<KeyHandle, PlatformError> {
        let h = &self.host;
        flow::generate_identity(
            &self.registry,
            |key_type, role| h.generate_keypair(key_type, role),
            |key_id| h.get_public_key(key_id),
            |key_id| h.destroy_key(key_id),
        )
        .await
    }

    async fn sign(&self, key: &KeyHandle, data: &[u8]) -> Result<Signature, PlatformError> {
        let h = &self.host;
        flow::sign(
            &self.registry,
            key,
            data,
            |key_id, data| h.sign(key_id, data),
            |key_id| h.get_public_key(key_id),
        )
        .await
    }

    async fn sign_composite(
        &self,
        key: &KeyHandle,
        message: &[u8],
        context: SignatureContext,
    ) -> Result<ScpSignature, PlatformError> {
        let h = &self.host;
        flow::sign_composite(
            &self.registry,
            key,
            message,
            context,
            |key_id, data, context| h.sign_composite(key_id, data, context),
            |key_id| h.get_public_key(key_id),
        )
        .await
    }

    async fn public_key(&self, key: &KeyHandle) -> Result<PublicKey, PlatformError> {
        let h = &self.host;
        flow::public_key(&self.registry, key, |key_id| h.get_public_key(key_id)).await
    }

    async fn destroy_key(&self, key: &KeyHandle) -> Result<(), PlatformError> {
        let h = &self.host;
        flow::destroy_key(&self.registry, key, |key_id| h.destroy_key(key_id)).await
    }

    async fn decapsulate(
        &self,
        key: &KeyHandle,
        enc: &[u8],
    ) -> Result<KemSharedSecret, PlatformError> {
        let h = &self.host;
        flow::decapsulate(
            &self.registry,
            key,
            enc,
            |key_id, enc| h.decapsulate(key_id, enc),
            |key_id| h.get_public_key(key_id),
        )
        .await
    }

    async fn derive_pseudonym(
        &self,
        key: &KeyHandle,
        context_id: &[u8],
    ) -> Result<Pseudonym, PlatformError> {
        let h = &self.host;
        flow::derive_pseudonym(
            &self.registry,
            key,
            None,
            |key_id| h.derive_pseudonym(key_id, context_id.to_vec()),
            |key_id| h.get_public_key(key_id),
        )
        .await
    }

    async fn derive_rotatable_pseudonym(
        &self,
        key: &KeyHandle,
        context_id: &[u8],
        pseudonym_epoch: u64,
    ) -> Result<Pseudonym, PlatformError> {
        // Canonical v2 recipe (spec §9.10.4.A / §9.10.4.1): the provider performs
        // the rotatable derivation itself — seed = HMAC-SHA256(pseudonym_secret,
        // context_id || BE64(pseudonym_epoch) || "scp-pseudonym-v2"); d =
        // seed_to_scalar("SCP-PSEUDONYM-P256-V1", seed), returned as the 33-byte
        // compressed P-256 point. The epoch is threaded through to the
        // provider rather than synthesized into the context_id bridge-side, so
        // the v1 platform adapter does not re-append its own "scp-pseudonym"
        // domain separator (which would corrupt the v2 domain). Mirrors the
        // UniFFI / PyO3 CallbackKeyCustody contract.
        let h = &self.host;
        flow::derive_pseudonym(
            &self.registry,
            key,
            Some(pseudonym_epoch),
            |key_id| h.derive_rotatable_pseudonym(key_id, context_id.to_vec(), pseudonym_epoch),
            |key_id| h.get_public_key(key_id),
        )
        .await
    }

    fn custody_type(&self, key: &KeyHandle) -> CustodyType {
        // Sync query. `custody_type` returns immediately on the JS side; we
        // dispatch NonBlocking and, lacking a synchronous return path from a
        // worker thread, classify conservatively. The custody-type
        // classification is advisory metadata only (it does not gate any
        // security decision — membership is enforced by MLS keys), so a
        // callback-backed key is reported as `Software`, the correct class
        // for any non-HSM software keystore the SDK consumer would wire here.
        self.host.notify_custody_type(key.id().to_string());
        CustodyType::Software
    }

    async fn generate_ephemeral_ed25519_seed(
        &self,
    ) -> Result<zeroize::Zeroizing<[u8; 32]>, PlatformError> {
        // Generate the pre-rotation seed LOCALLY via OsRng — the bytes never
        // traverse the consumer's callbacks. The bridge hands them straight to
        // a `PreRotationCustody` (ADR-003 §4b). This is what makes identity
        // CREATION work with callback custody. Mirrors the UniFFI/PyO3
        // CallbackKeyCustody contract.
        use rand::RngCore;
        let mut seed = zeroize::Zeroizing::new([0u8; 32]);
        rand::rngs::OsRng.fill_bytes(seed.as_mut());
        Ok(seed)
    }

    async fn import_ed25519_signing_key(
        &self,
        seed: &zeroize::Zeroizing<[u8; 32]>,
    ) -> Result<KeyHandle, PlatformError> {
        // Migration installs the revealed pre-rotation private bytes as the
        // NEW identity `#0` key, in the identity role. The callback protocol has no "import a
        // known seed → handle" method (only `generateKeypair`, which mints a
        // fresh random key), so this surfaces a clear error. Identity CREATION
        // via callback custody is unaffected. Mirrors the UniFFI/PyO3 contract.
        let _ = seed;
        Err(PlatformError::Unsupported(
            "callback KeyCustodyProvider cannot import pre-rotation seed bytes \
             (no import method on the protocol); identity creation is unaffected",
        ))
    }
}

impl<H: JsCustodyHost> KeyEventSigner for CallbackAdapter<H> {
    type Member = KeyHandle;

    async fn sign_change(
        &self,
        _member: &KeyHandle,
        change: &SigningChange,
        _context: SignatureContext,
    ) -> Result<IndexedSignature, KeyEventSignError> {
        // Stub — see PQ-012: a host-callback custody signs no key event.
        flow::sign_change(change)
    }

    async fn sign_probe(
        &self,
        _member: &KeyHandle,
        probe: &CustodyProbe,
    ) -> Result<ProbeSignature, KeyEventSignError> {
        // Stub — see PQ-012: a host-callback custody signs no key event.
        flow::sign_probe(probe)
    }
}

// ---------------------------------------------------------------------------
// NapiKeyCustody — enum dispatch wrapper
// ---------------------------------------------------------------------------

/// Enum dispatch wrapper for the [`KeyCustody`] implementations the napi-rs
/// bridge uses. Since [`KeyCustody`] is not object-safe (RPITIT), this enum
/// wraps the concrete types and delegates each method to the active variant.
pub(crate) enum NapiKeyCustody {
    /// Test/dev in-memory custody (feature-gated), wrapped for redacted Debug.
    /// Boxed so the enum stays the size of the callback variant.
    #[cfg(feature = "testing")]
    InMemory(Box<OpaqueInMemoryKeyCustody>),
    /// Caller-provided custody backed by JS callbacks: custody
    /// `"os_keystore"` (spec `03-identity.md` §3.2.2).
    Callback(NapiCallbackKeyCustody),
    /// The encrypted key file at `$HOME/.scp/keys.bin`: custody
    /// `"encrypted_file"` (spec `03-identity.md` §3.2.2, spec §17.8).
    /// Gated on `testing`: a shipped build refuses identity creation with
    /// `SCP-IDENT-1100` before any key file opens (ADR-062 §Decision 6), so
    /// it never builds this variant.
    #[cfg(feature = "testing")]
    File(FileKeyCustody),
}

impl fmt::Debug for NapiKeyCustody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            #[cfg(feature = "testing")]
            Self::InMemory(_) => f.write_str("NapiKeyCustody::InMemory([redacted])"),
            Self::Callback(_) => f.write_str("NapiKeyCustody::Callback([js])"),
            #[cfg(feature = "testing")]
            Self::File(_) => f.write_str("NapiKeyCustody::File([redacted])"),
        }
    }
}

impl NapiKeyCustody {
    /// The custody request this custody was built from, which an identity
    /// handle's custody accessor reports (spec `03-identity.md` §3.2.2):
    /// `encrypted_file` for the key file, `os_keystore` for a caller's
    /// `KeyCustodyProvider`, and `in_memory` for the testing-build backend.
    ///
    /// This is a cheap, sync variant discriminator — distinct from the async
    /// [`KeyCustody::custody_type`] trait method, which reports the
    /// per-key-handle [`CustodyType`] (hardware/software/in-memory) the
    /// underlying provider declares.
    pub(crate) const fn request(&self) -> CustodyRequest {
        match self {
            #[cfg(feature = "testing")]
            Self::InMemory(_) => CustodyRequest::InMemory,
            Self::Callback(_) => CustodyRequest::OsKeystore,
            #[cfg(feature = "testing")]
            Self::File(_) => CustodyRequest::EncryptedFile,
        }
    }

    /// The request string [`Self::request`] names, for handle reporting.
    pub(crate) const fn custody_type_label(&self) -> &'static str {
        self.request().as_str()
    }
}

impl KeyEventSigner for NapiKeyCustody {
    type Member = KeyHandle;

    async fn sign_change(
        &self,
        member: &KeyHandle,
        change: &SigningChange,
        context: SignatureContext,
    ) -> Result<IndexedSignature, KeyEventSignError> {
        match self {
            #[cfg(feature = "testing")]
            Self::InMemory(kc) => kc.0.sign_change(member, change, context).await,
            Self::Callback(kc) => kc.sign_change(member, change, context).await,
            #[cfg(feature = "testing")]
            Self::File(kc) => kc.sign_change(member, change, context).await,
        }
    }

    async fn sign_probe(
        &self,
        member: &KeyHandle,
        probe: &CustodyProbe,
    ) -> Result<ProbeSignature, KeyEventSignError> {
        match self {
            #[cfg(feature = "testing")]
            Self::InMemory(kc) => kc.0.sign_probe(member, probe).await,
            Self::Callback(kc) => kc.sign_probe(member, probe).await,
            #[cfg(feature = "testing")]
            Self::File(kc) => kc.sign_probe(member, probe).await,
        }
    }
}

impl KeyCustody for NapiKeyCustody {
    async fn generate_keypair(&self, key_type: KeyType) -> Result<KeyHandle, PlatformError> {
        match self {
            #[cfg(feature = "testing")]
            Self::InMemory(kc) => kc.0.generate_keypair(key_type).await,
            Self::Callback(kc) => kc.generate_keypair(key_type).await,
            #[cfg(feature = "testing")]
            Self::File(kc) => kc.generate_keypair(key_type).await,
        }
    }

    async fn generate_key_event_keypair(&self) -> Result<KeyHandle, PlatformError> {
        match self {
            #[cfg(feature = "testing")]
            Self::InMemory(kc) => kc.0.generate_key_event_keypair().await,
            Self::Callback(kc) => kc.generate_key_event_keypair().await,
            #[cfg(feature = "testing")]
            Self::File(kc) => kc.generate_key_event_keypair().await,
        }
    }

    async fn generate_identity_keypair(&self) -> Result<KeyHandle, PlatformError> {
        match self {
            #[cfg(feature = "testing")]
            Self::InMemory(kc) => kc.0.generate_identity_keypair().await,
            Self::Callback(kc) => kc.generate_identity_keypair().await,
            #[cfg(feature = "testing")]
            Self::File(kc) => kc.generate_identity_keypair().await,
        }
    }

    async fn sign(&self, key: &KeyHandle, data: &[u8]) -> Result<Signature, PlatformError> {
        match self {
            #[cfg(feature = "testing")]
            Self::InMemory(kc) => kc.0.sign(key, data).await,
            Self::Callback(kc) => kc.sign(key, data).await,
            #[cfg(feature = "testing")]
            Self::File(kc) => kc.sign(key, data).await,
        }
    }

    async fn sign_composite(
        &self,
        key: &KeyHandle,
        message: &[u8],
        context: SignatureContext,
    ) -> Result<ScpSignature, PlatformError> {
        match self {
            #[cfg(feature = "testing")]
            Self::InMemory(kc) => kc.0.sign_composite(key, message, context).await,
            Self::Callback(kc) => kc.sign_composite(key, message, context).await,
            #[cfg(feature = "testing")]
            Self::File(kc) => kc.sign_composite(key, message, context).await,
        }
    }

    async fn public_key(&self, key: &KeyHandle) -> Result<PublicKey, PlatformError> {
        match self {
            #[cfg(feature = "testing")]
            Self::InMemory(kc) => kc.0.public_key(key).await,
            Self::Callback(kc) => kc.public_key(key).await,
            #[cfg(feature = "testing")]
            Self::File(kc) => kc.public_key(key).await,
        }
    }

    async fn destroy_key(&self, key: &KeyHandle) -> Result<(), PlatformError> {
        match self {
            #[cfg(feature = "testing")]
            Self::InMemory(kc) => kc.0.destroy_key(key).await,
            Self::Callback(kc) => kc.destroy_key(key).await,
            #[cfg(feature = "testing")]
            Self::File(kc) => kc.destroy_key(key).await,
        }
    }

    async fn decapsulate(
        &self,
        key: &KeyHandle,
        enc: &[u8],
    ) -> Result<KemSharedSecret, PlatformError> {
        match self {
            #[cfg(feature = "testing")]
            Self::InMemory(kc) => kc.0.decapsulate(key, enc).await,
            Self::Callback(kc) => kc.decapsulate(key, enc).await,
            #[cfg(feature = "testing")]
            Self::File(kc) => kc.decapsulate(key, enc).await,
        }
    }

    async fn derive_pseudonym(
        &self,
        key: &KeyHandle,
        context_id: &[u8],
    ) -> Result<Pseudonym, PlatformError> {
        match self {
            #[cfg(feature = "testing")]
            Self::InMemory(kc) => kc.0.derive_pseudonym(key, context_id).await,
            Self::Callback(kc) => kc.derive_pseudonym(key, context_id).await,
            #[cfg(feature = "testing")]
            Self::File(kc) => kc.derive_pseudonym(key, context_id).await,
        }
    }

    async fn derive_rotatable_pseudonym(
        &self,
        key: &KeyHandle,
        context_id: &[u8],
        pseudonym_epoch: u64,
    ) -> Result<Pseudonym, PlatformError> {
        match self {
            #[cfg(feature = "testing")]
            Self::InMemory(kc) => {
                kc.0.derive_rotatable_pseudonym(key, context_id, pseudonym_epoch)
                    .await
            }
            Self::Callback(kc) => {
                kc.derive_rotatable_pseudonym(key, context_id, pseudonym_epoch)
                    .await
            }
            #[cfg(feature = "testing")]
            Self::File(kc) => {
                kc.derive_rotatable_pseudonym(key, context_id, pseudonym_epoch)
                    .await
            }
        }
    }

    fn custody_type(&self, key: &KeyHandle) -> CustodyType {
        match self {
            #[cfg(feature = "testing")]
            Self::InMemory(kc) => kc.0.custody_type(key),
            Self::Callback(kc) => kc.custody_type(key),
            #[cfg(feature = "testing")]
            Self::File(kc) => kc.custody_type(key),
        }
    }

    async fn generate_ephemeral_ed25519_seed(
        &self,
    ) -> Result<zeroize::Zeroizing<[u8; 32]>, PlatformError> {
        match self {
            #[cfg(feature = "testing")]
            Self::InMemory(kc) => kc.0.generate_ephemeral_ed25519_seed().await,
            Self::Callback(kc) => kc.generate_ephemeral_ed25519_seed().await,
            #[cfg(feature = "testing")]
            Self::File(kc) => kc.generate_ephemeral_ed25519_seed().await,
        }
    }

    async fn import_ed25519_signing_key(
        &self,
        seed: &zeroize::Zeroizing<[u8; 32]>,
    ) -> Result<KeyHandle, PlatformError> {
        match self {
            #[cfg(feature = "testing")]
            Self::InMemory(kc) => kc.0.import_ed25519_signing_key(seed).await,
            Self::Callback(kc) => kc.import_ed25519_signing_key(seed).await,
            #[cfg(feature = "testing")]
            Self::File(kc) => kc.import_ed25519_signing_key(seed).await,
        }
    }
}

// ---------------------------------------------------------------------------
// Composite signing helpers for a host with no composite signer
// ---------------------------------------------------------------------------

/// The 2,689-byte public key of the composite signing key whose 32-byte seed
/// is `seed`.
///
/// A host that stores the seed answers `getPublicKey` with it
/// (`17-persistence-and-storage.md` §17.8). Wraps
/// `scp_ffi_common::callback_custody::composite_public_key_for_host`, as the
/// `PyO3` and `UniFFI` exports of the same name do.
///
/// # Errors
///
/// A custody error when `seed` is not 32 bytes or is all zero.
#[napi(js_name = "compositePublicKey")]
pub fn composite_public_key(seed: Vec<u8>) -> napi::Result<Vec<u8>> {
    let seed = zeroize::Zeroizing::new(seed);
    flow::composite_public_key_for_host(&seed).map_err(|e| napi::Error::from(ScpNapiError::from(e)))
}

/// The 4,732-byte signature field of the composite key whose seed is `seed`
/// over the whole `message` under the §9.5 context string `context`.
///
/// A host with no composite signer answers `sign_composite` with it
/// (`09-security-model.md` §9.5.1).
///
/// # Errors
///
/// A custody error for a malformed seed, a context string §9.5 does not
/// register, or the recovery context.
#[napi(js_name = "signWithCompositeSeed")]
pub fn sign_with_composite_seed(
    seed: Vec<u8>,
    message: Vec<u8>,
    context: String,
) -> napi::Result<Vec<u8>> {
    let seed = zeroize::Zeroizing::new(seed);
    flow::composite_sign_for_host(&seed, &message, &context)
        .map_err(|e| napi::Error::from(ScpNapiError::from(e)))
}

// ---------------------------------------------------------------------------
// Key-event signing for SDK test harnesses (`testing` only)
// ---------------------------------------------------------------------------

/// A key-event seed held in Rust memory, which an SDK test harness signs key
/// events with. A test facility: absent from a production build, where a
/// host-callback custody holds no key-event key (§17.8).
#[cfg(feature = "testing")]
#[napi(js_name = "TestingKeyEventSeed")]
pub struct NapiTestingKeyEventSeed {
    seed: flow::TestingKeyEventSeed,
}

#[cfg(feature = "testing")]
#[napi]
impl NapiTestingKeyEventSeed {
    /// The public key: 2,689 bytes (composite) or 48 (recovery).
    #[napi(getter, js_name = "publicKey")]
    #[must_use]
    pub fn public_key(&self) -> Vec<u8> {
        self.seed.public_key().to_vec()
    }

    /// `"composite"` or `"recovery"`.
    #[napi(getter)]
    #[must_use]
    pub fn kind(&self) -> String {
        self.seed.kind().as_str().to_owned()
    }
}

/// A fresh key-event seed of `kind` (`"composite"` or `"recovery"`), held in
/// Rust memory.
///
/// # Errors
///
/// A custody error for an unknown kind or a failed random source.
#[cfg(feature = "testing")]
#[napi(js_name = "testingKeyEventSeedGenerate")]
pub fn testing_key_event_seed_generate(kind: String) -> napi::Result<NapiTestingKeyEventSeed> {
    Ok(NapiTestingKeyEventSeed {
        seed: flow::TestingKeyEventSeed::generate(&kind)
            .map_err(|e| napi::Error::from(ScpNapiError::from(e)))?,
    })
}

/// The signature of `seed` over the whole §9.5.1 `preimage` under the §9.5
/// context string `context`.
///
/// # Errors
///
/// A custody error for an unregistered context or one the seed's kind does
/// not sign under.
#[cfg(feature = "testing")]
#[napi(js_name = "testingSignKeyEvent")]
pub fn testing_sign_key_event(
    seed: &NapiTestingKeyEventSeed,
    preimage: Vec<u8>,
    context: String,
) -> napi::Result<Vec<u8>> {
    seed.seed
        .sign(&preimage, &context)
        .map_err(|e| napi::Error::from(ScpNapiError::from(e)))
}

// ---------------------------------------------------------------------------
// Custody selection — spec 03-identity.md §3.2.2
// ---------------------------------------------------------------------------

/// The key custody one identity-creating call selected, resolved from its
/// custody request, provider and `testing_seed` before any directory or key
/// file is touched.
///
/// [`select_key_custody`] builds it; `CustodySelection::open` opens it on a
/// `testing` build, and `CustodySelection::refuse_create` refuses identity
/// creation on a shipped build, where no substrate satisfies §9.7.4.1 item 3a
/// (`SCP-IDENT-1100`).
pub(crate) enum CustodySelection {
    /// `in_memory`, optionally seeded for the cross-bridge parity harness
    /// (ADR-046). A testing-build affordance (§3.2.2).
    #[cfg(feature = "testing")]
    InMemory(Option<zeroize::Zeroizing<[u8; 32]>>),
    /// `encrypted_file`: the key file and passphrase, resolved but not opened.
    EncryptedFile(FileCustodyInputs),
    /// `os_keystore`: the caller's `KeyCustodyProvider`, already promoted to
    /// threadsafe functions on the JS thread and wrapped as
    /// [`NapiKeyCustody::Callback`]. Wrapping opens nothing.
    OsKeystore(NapiKeyCustody),
}

/// Maps one identity-creating call to the custody it selects (spec
/// `03-identity.md` §3.2.2).
///
/// Every custody decision goes through
/// [`scp_ffi_common::custody_request::parse_custody_request`], so this bridge
/// returns the code §3.2.2's table gives for each input, the seed check first.
/// For `encrypted_file`, `resolve_file` reads `$HOME` and `SCP_KEY_PASSPHRASE`
/// and touches no file; production callers pass
/// [`scp_ffi_common::custody_file::resolve_file_custody_inputs`].
///
/// # Errors
///
/// Returns the [`ScpNapiError`] for the §3.2.2 rejection the request breaks
/// (`SCP-VALID-7009`, `SCP-IDENT-1003`, `SCP-IDENT-1005`, `SCP-IDENT-1008`,
/// `SCP-VALID-7005`), or, for `encrypted_file`, `SCP-VALID-7001` when
/// `resolve_file` rejects an environment variable.
pub(crate) fn select_key_custody(
    request: &str,
    provider: Option<NapiCallbackKeyCustody>,
    testing_seed: Option<zeroize::Zeroizing<[u8; 32]>>,
    resolve_file: impl FnOnce() -> Result<FileCustodyInputs, FileCustodyError>,
) -> Result<CustodySelection, ScpNapiError> {
    select_wrapped_key_custody(
        request,
        provider.map(NapiKeyCustody::Callback),
        testing_seed,
        resolve_file,
    )
}

/// [`select_key_custody`] over a provider already wrapped as the custody an
/// `os_keystore` selection holds. A `KeyCustodyProvider` needs a live Node.js
/// runtime, so the decision is reachable from a Rust test only through here.
fn select_wrapped_key_custody(
    request: &str,
    provider: Option<NapiKeyCustody>,
    testing_seed: Option<zeroize::Zeroizing<[u8; 32]>>,
    resolve_file: impl FnOnce() -> Result<FileCustodyInputs, FileCustodyError>,
) -> Result<CustodySelection, ScpNapiError> {
    let parsed = parse_custody_request(CustodyRequestInput {
        request,
        provider_present: provider.is_some(),
        seed_present: testing_seed.is_some(),
        testing_build: cfg!(feature = "testing"),
    })?;
    match parsed {
        // The parser returns `OsKeystore` only when a provider was passed.
        CustodyRequest::OsKeystore => provider
            .map(CustodySelection::OsKeystore)
            .ok_or_else(|| CustodyRequestError::OsKeystoreWithoutProvider.into()),
        CustodyRequest::EncryptedFile => resolve_file()
            .map(CustodySelection::EncryptedFile)
            .map_err(|e| ScpNapiError::from(&e)),
        // On a `testing` build the seed, if any, travels to `open`.
        #[cfg(feature = "testing")]
        CustodyRequest::InMemory => Ok(CustodySelection::InMemory(testing_seed)),
        // A shipped build has no in-memory custody. The parser already
        // answered `in_memory` with `SCP-IDENT-1008` on this build, and this
        // arm returns the same typed rejection, so no input reaches a key
        // store the build lacks.
        #[cfg(not(feature = "testing"))]
        CustodyRequest::InMemory => {
            drop(testing_seed);
            Err(CustodyRequestError::InMemoryRequiresTestingBuild.into())
        }
    }
}

impl CustodySelection {
    /// Opens the selected custody for identity creation. A `testing` build
    /// mints the in-memory pre-rotation custody next, so it opens here.
    ///
    /// # Errors
    ///
    /// Returns `SCP-IDENT-1008` when `encrypted_file`'s key directory cannot
    /// be created or `FileKeyCustody` rejects the key file.
    #[cfg(feature = "testing")]
    pub(crate) async fn open(self) -> Result<std::sync::Arc<NapiKeyCustody>, ScpNapiError> {
        use scp_platform::testing::InMemoryKeyCustody;

        let custody = match self {
            // Deref through `Zeroizing<[u8; 32]>` so the wrapper wipes the
            // seed when it drops; `from_seed_bytes` takes one unavoidable copy
            // by value into its RNG.
            Self::InMemory(seed) => {
                let in_memory = seed.as_ref().map_or_else(InMemoryKeyCustody::new, |seed| {
                    InMemoryKeyCustody::from_seed_bytes(**seed)
                });
                NapiKeyCustody::InMemory(Box::new(OpaqueInMemoryKeyCustody(in_memory)))
            }
            // `FileCustodyInputs::open` runs the directory creation and the
            // Argon2id derivation on the process runtime's blocking pool, so
            // this async caller's worker thread stays free while they run.
            Self::EncryptedFile(inputs) => NapiKeyCustody::File(
                inputs
                    .open(crate::runtime().handle().clone())
                    .await
                    .map_err(|e| ScpNapiError::from(&e))?,
            ),
            Self::OsKeystore(custody) => custody,
        };
        Ok(std::sync::Arc::new(custody))
    }

    /// Refuses identity creation on a shipped build with `SCP-IDENT-1100`
    /// (`03-identity.md` §3.10.10), before anything opens.
    ///
    /// No substrate satisfies the independent-residence requirement of
    /// §9.7.4.1 item 3a on a shipped build. Refusing before `encrypted_file` opens keeps a failed call
    /// from leaving `$HOME/.scp/keys.bin` sealed under whatever passphrase was
    /// set, as the `PyO3` bridge's `open_custody_for_create` does.
    #[cfg(not(feature = "testing"))]
    pub(crate) fn refuse_create(self) -> ScpNapiError {
        match self {
            Self::EncryptedFile(inputs) => drop(inputs),
            Self::OsKeystore(custody) => drop(custody),
        }
        crate::identity::no_independent_substrate()
    }
}

#[cfg(test)]
#[cfg(feature = "testing")]
#[allow(clippy::expect_used)]
mod tests {
    use scp_platform::testing::InMemoryKeyCustody;

    use super::*;
    use crate::identity::OpaqueInMemoryKeyCustody;

    /// Row 3 of spec `03-identity.md` §3.2.2: the custody factory answers a
    /// provider passed with any request other than `os_keystore` with
    /// `SCP-IDENT-1005`, before it resolves a key file, and names both
    /// accepted values. An in-memory custody stands in for the provider,
    /// because a JS `KeyCustodyProvider` needs a live Node.js runtime and the
    /// factory reads only whether a provider was passed.
    #[test]
    fn custody_factory_rejects_a_provider_with_another_value_with_ident_1005() {
        for request in ["encrypted_file", "in_memory", "platform", "callback", ""] {
            let provider = NapiKeyCustody::InMemory(Box::new(OpaqueInMemoryKeyCustody(
                InMemoryKeyCustody::new(),
            )));
            let outcome = select_wrapped_key_custody(request, Some(provider), None, || {
                Err(FileCustodyError::PassphraseUnset)
            });
            let msg = outcome.err().map_or_else(
                || "a provider with another value selected a custody".to_owned(),
                |err| err.to_string(),
            );
            assert!(
                msg.contains(scp_ffi_common::error_codes::IDENT_1005),
                "{request:?}: {msg}"
            );
            assert!(
                msg.contains(scp_ffi_common::custody_request::ACCEPTED_CUSTODY),
                "{request:?}: {msg}"
            );
        }
    }

    /// The enum dispatch routes every trait method to the active variant. The
    /// `Callback` variant requires a Node.js runtime (threadsafe functions) and
    /// is exercised end-to-end by the TypeScript SDK test; here we verify the
    /// `InMemory` arm so the migration's dispatch wiring (`generate_keypair` →
    /// `sign` → `public_key` → `custody_type`) is covered in plain `cargo test`.
    #[tokio::test]
    async fn napi_key_custody_in_memory_dispatch() {
        let custody = NapiKeyCustody::InMemory(Box::new(OpaqueInMemoryKeyCustody(
            InMemoryKeyCustody::new(),
        )));
        let handle = custody
            .generate_keypair(KeyType::CompositeSigning)
            .await
            .expect("generate keypair via enum");
        let pk = custody
            .public_key(&handle)
            .await
            .expect("public_key via enum");
        assert_eq!(pk.as_bytes().len(), scp_crypto::composite::PUBLIC_KEY_LEN);
        let sig = custody
            .sign_composite(&handle, b"data", SignatureContext::Active)
            .await
            .expect("sign via enum");
        assert_eq!(
            sig.as_bytes().len(),
            scp_crypto::signature_field::SCP_SIGNATURE_BYTES
        );
        assert_eq!(custody.custody_type(&handle), CustodyType::InMemory);
    }

    /// The locally-minted ephemeral pre-rotation seed path works through the
    /// enum for the in-memory variant (the callback variant mints its own seed
    /// locally too — covered by the inherent test below).
    #[tokio::test]
    async fn napi_key_custody_in_memory_ephemeral_seed() {
        let custody = NapiKeyCustody::InMemory(Box::new(OpaqueInMemoryKeyCustody(
            InMemoryKeyCustody::new(),
        )));
        let seed = custody
            .generate_ephemeral_ed25519_seed()
            .await
            .expect("ephemeral seed via enum");
        assert_eq!(seed.len(), 32);
    }

    /// The testing key-event exports hold the seed in Rust and sign the
    /// whole preimage under the context string given; an unknown kind and a
    /// context the seed's kind does not sign under are refused.
    #[test]
    fn testing_key_event_exports_sign_with_a_rust_held_seed() {
        let seed = testing_key_event_seed_generate("composite".to_owned()).expect("seed");
        assert_eq!(seed.kind(), "composite");
        let public = scp_crypto::composite::CompositePublicKey::from_bytes(&seed.public_key())
            .expect("composite key");
        let field = testing_sign_key_event(
            &seed,
            b"preimage".to_vec(),
            "SCP-ROOT-SIGNATURE-V1".to_owned(),
        )
        .expect("sign");
        let field = ScpSignature::decode(&field).expect("signature field");
        scp_crypto::composite::verify(
            &public,
            b"preimage",
            SignatureContext::Root,
            field.signature(),
        )
        .expect("verifies");
        assert!(
            testing_sign_key_event(
                &seed,
                b"preimage".to_vec(),
                "SCP-RECOVERY-SIGNATURE-V1".to_owned()
            )
            .is_err()
        );
        let recovery = testing_key_event_seed_generate("recovery".to_owned()).expect("seed");
        assert_eq!(recovery.public_key().len(), 48);
        assert!(testing_key_event_seed_generate("p256".to_owned()).is_err());
    }
}

/// The adapter itself ([`CallbackAdapter`]) over a software host that stands
/// in for the JS callbacks, one method per callback: a `ThreadsafeFunction`
/// needs a live Node.js runtime. The TypeScript SDK test covers the JS side.
#[cfg(test)]
#[allow(clippy::expect_used)]
mod adapter_tests {
    use std::sync::Arc;

    use scp_ffi_common::callback_custody::fake_host::FakeHost;

    use super::*;

    /// A [`JsCustodyHost`] over the shared fake host. `sign_error`, when set,
    /// replaces every `sign` answer after the host call; `signed` records the
    /// message and context each `sign` call hands the host.
    struct TestHost {
        host: Arc<FakeHost>,
        sign_error: Option<fn() -> PlatformError>,
        signed: std::sync::Mutex<Vec<(Vec<u8>, String)>>,
    }

    impl JsCustodyHost for TestHost {
        async fn generate_keypair(
            &self,
            key_type: KeyType,
            role: KeyRole,
        ) -> Result<String, PlatformError> {
            self.host.generate_keypair(key_type, role)
        }

        async fn sign(&self, key_id: String, data: Vec<u8>) -> Result<Vec<u8>, PlatformError> {
            let answer = self.host.sign(&key_id, &data)?;
            self.sign_error.map_or(Ok(answer), |e| Err(e()))
        }

        async fn sign_composite(
            &self,
            key_id: String,
            data: Vec<u8>,
            context: String,
        ) -> Result<Vec<u8>, PlatformError> {
            self.signed
                .lock()
                .expect("lock")
                .push((data.clone(), context.clone()));
            let answer = self.host.sign_composite(&key_id, &data, &context)?;
            self.sign_error.map_or(Ok(answer), |e| Err(e()))
        }

        async fn get_public_key(&self, key_id: String) -> Result<HostPublicKey, PlatformError> {
            self.host.get_public_key(&key_id)
        }

        async fn destroy_key(&self, key_id: String) -> Result<(), PlatformError> {
            self.host.destroy_key(&key_id)
        }

        async fn decapsulate(
            &self,
            key_id: String,
            enc: Vec<u8>,
        ) -> Result<Vec<u8>, PlatformError> {
            self.host.decapsulate(&key_id, &enc)
        }

        async fn derive_pseudonym(
            &self,
            key_id: String,
            context_id: Vec<u8>,
        ) -> Result<Vec<u8>, PlatformError> {
            self.host.derive_pseudonym(&key_id, &context_id, None)
        }

        async fn derive_rotatable_pseudonym(
            &self,
            key_id: String,
            context_id: Vec<u8>,
            epoch: u64,
        ) -> Result<Vec<u8>, PlatformError> {
            self.host
                .derive_pseudonym(&key_id, &context_id, Some(epoch))
        }

        fn notify_custody_type(&self, _key_id: String) {}
    }

    fn test_host(host: &Arc<FakeHost>) -> TestHost {
        TestHost {
            host: Arc::clone(host),
            sign_error: None,
            signed: std::sync::Mutex::default(),
        }
    }

    fn adapter(host: &Arc<FakeHost>) -> CallbackAdapter<TestHost> {
        CallbackAdapter::over(
            test_host(host),
            CallbackKeyRegistry::recorded(
                flow::CustodyRecords::open_alone(
                    scp_platform::in_memory::InMemoryStorage::new(),
                    [0x3a; 16],
                )
                .1,
            ),
        )
    }

    /// A host-callback custody mints no key-event key and signs no change
    /// or probe: each is `Unsupported` with no host call
    /// (`17-persistence-and-storage.md` §17.8). A key-event record an
    /// earlier store holds refuses `sign` with no host call, even while the
    /// host reports that key as a composite signing key: the custody record,
    /// not the host's word, types a key.
    #[tokio::test]
    async fn key_events_are_refused_without_host_call() {
        let host = Arc::new(FakeHost::default());
        let custody = adapter(&host);
        assert!(matches!(
            custody.generate_key_event_keypair().await,
            Err(PlatformError::Unsupported(_))
        ));
        let change =
            scp_testing::conformance::key_custody::inception_change().expect("signing change");
        assert!(matches!(
            custody
                .sign_change(&KeyHandle::new(1), &change, SignatureContext::Root)
                .await,
            Err(KeyEventSignError::Unsupported(_))
        ));
        let probe = CustodyProbe::fresh().expect("probe nonce");
        assert!(matches!(
            custody.sign_probe(&KeyHandle::new(1), &probe).await,
            Err(KeyEventSignError::Unsupported(_))
        ));
        assert_eq!(host.calls("generate_keypair"), 0);
        assert_eq!(host.calls("sign_composite"), 0);
        // The bridge never names a key-event type to the host.
        assert!(matches!(
            NapiCustodyKeyType::try_from(KeyType::CompositeKeyEvent),
            Err(PlatformError::Unsupported(_))
        ));

        let key_id = host
            .generate_keypair(KeyType::CompositeSigning, KeyRole::Operational)
            .expect("host mint");
        let key = KeyHandle::new(key_id.parse().expect("numeric key id"));
        let rebuilt = CallbackAdapter::over(
            test_host(&host),
            CallbackKeyRegistry::recorded_in_memory_holding(&[(
                key,
                KeyType::CompositeKeyEvent,
                KeyRole::Operational,
            )])
            .await
            .expect("record"),
        );
        let refused = rebuilt
            .sign_composite(&key, &[0x5a; 32], SignatureContext::Root)
            .await;
        assert!(
            matches!(
                refused,
                Err(PlatformError::WrongKeyType {
                    expected: KeyType::CompositeSigning,
                    actual: KeyType::CompositeKeyEvent,
                })
            ),
            "{refused:?}"
        );
        assert_eq!(
            host.calls("sign_composite"),
            0,
            "the refusal makes no host call"
        );
    }

    /// The host's `signComposite` callback receives the whole message and the §9.5
    /// context string; the field the adapter returns verifies over that
    /// message under that context and the key `getPublicKey` reports, and
    /// the recovery context never reaches the host.
    #[tokio::test]
    async fn napi_adapter_composite_sign_passes_message_and_context() {
        let host = Arc::new(FakeHost::default());
        let custody = adapter(&host);
        let signer = custody
            .generate_keypair(KeyType::CompositeSigning)
            .await
            .expect("composite generation");
        let public = scp_crypto::composite::CompositePublicKey::from_bytes(
            custody
                .public_key(&signer)
                .await
                .expect("public key")
                .as_bytes(),
        )
        .expect("composite key");
        let message = b"a whole preimage, never a digest".to_vec();
        let sig = custody
            .sign_composite(&signer, &message, SignatureContext::Participation)
            .await
            .expect("sign");
        scp_crypto::composite::verify(
            &public,
            &message,
            SignatureContext::Participation,
            sig.signature(),
        )
        .expect("verifies under the context given");
        assert_eq!(
            *custody.host.signed.lock().expect("lock"),
            vec![(
                message,
                flow::signature_context_name(SignatureContext::Participation)
            )]
        );
        assert!(matches!(
            custody
                .sign_composite(&signer, b"m", SignatureContext::Recovery)
                .await,
            Err(PlatformError::CustodyError(_))
        ));
        assert_eq!(host.calls("sign_composite"), 1);
    }

    /// `compositePublicKey` and `signWithCompositeSeed`, the exports a host
    /// with no composite signer calls, derive the key §9.5 names for the seed
    /// and sign under the context string given; a short seed, the all-zero
    /// seed and an unregistered context are refused.
    #[test]
    fn composite_host_exports_sign_with_the_seed_given() {
        let seed = vec![0x31u8; 32];
        let public = scp_crypto::composite::CompositePublicKey::from_bytes(
            &composite_public_key(seed.clone()).expect("public key"),
        )
        .expect("composite key");
        let field = sign_with_composite_seed(
            seed.clone(),
            b"msg".to_vec(),
            "SCP-HOST-SIGNATURE-V1".to_owned(),
        )
        .expect("sign");
        let field = ScpSignature::decode(&field).expect("signature field");
        scp_crypto::composite::verify(&public, b"msg", SignatureContext::Host, field.signature())
            .expect("verifies");
        assert!(composite_public_key(vec![0x31; 31]).is_err());
        assert!(composite_public_key(vec![0; 32]).is_err());
        assert!(sign_with_composite_seed(seed, b"msg".to_vec(), "SCP-NOPE".to_owned()).is_err());
    }

    /// MLKEM1024-P384 `decapsulate` through the adapter: a seal to the
    /// host's key opens under the secret the host's `decapsulate` callback
    /// returns, the host receives exactly the sealed `enc`, and a malformed
    /// `enc` or a signing key never reaches the host. Fails if the adapter
    /// wires `decapsulate` to another callback or skips a check.
    #[tokio::test]
    async fn napi_adapter_mlkem1024p384_decapsulate_round_trip() {
        use scp_testing::conformance::key_custody::test_helpers::mlkem1024p384_encapsulate;
        let host = Arc::new(FakeHost::default());
        let custody = adapter(&host);
        let kem = custody
            .generate_keypair(KeyType::HpkeMlKem1024P384)
            .await
            .expect("hpke-mlkem1024-p384 generation");
        let public = custody.public_key(&kem).await.expect("public key");
        let (enc, expected) = mlkem1024p384_encapsulate(public.as_bytes()).expect("encapsulate");
        let shared = custody.decapsulate(&kem, &enc).await.expect("decapsulate");
        assert!(
            *shared.as_bytes() == expected,
            "the host's secret is returned intact"
        );
        assert_eq!(
            host.last_enc.lock().expect("lock").as_deref(),
            Some(enc.as_slice())
        );

        *host.last_enc.lock().expect("lock") = None;
        assert!(matches!(
            custody.decapsulate(&kem, &enc[..1664]).await,
            Err(PlatformError::InvalidEnc(_))
        ));
        let signer = custody
            .generate_keypair(KeyType::CompositeSigning)
            .await
            .expect("composite generation");
        assert!(matches!(
            custody.decapsulate(&signer, &enc).await,
            Err(PlatformError::WrongKeyType {
                expected: KeyType::HpkeMlKem1024P384,
                actual: KeyType::CompositeSigning,
            })
        ));
        assert!(
            host.last_enc.lock().expect("lock").is_none(),
            "a refused decapsulate must not reach the host"
        );
    }

    /// Each derivation reaches its own callback. Wiring
    /// `derive_rotatable_pseudonym` to the plain callback (or the reverse)
    /// changes the call counts and the derived point.
    #[tokio::test]
    async fn napi_adapter_routes_each_derivation_to_its_callback() {
        let host = Arc::new(FakeHost::default());
        let custody = adapter(&host);
        let identity = custody
            .generate_identity_keypair()
            .await
            .expect("identity generation");
        let seed = scp_ffi_common::callback_custody::fake_host::scalar_for(identity.id());
        assert_eq!(
            custody
                .public_key(&identity)
                .await
                .expect("public key")
                .as_bytes(),
            flow::composite_public_key_for_host(&seed)
                .expect("composite key")
                .as_slice(),
            "the recomputed seed is the host's key"
        );
        let expected = |version| scp_crypto::pseudonym::derive_pseudonym(&seed, b"ctx", version);

        let rotatable = custody
            .derive_rotatable_pseudonym(&identity, b"ctx", 3)
            .await
            .expect("rotatable derive");
        assert_eq!(host.calls("derive_rotatable_pseudonym"), 1);
        assert_eq!(host.calls("derive_pseudonym"), 0);
        assert_eq!(
            rotatable.public_key(),
            &expected(scp_crypto::pseudonym::PseudonymVersion::Rotatable { epoch: 3 })
        );

        let plain = custody
            .derive_pseudonym(&identity, b"ctx")
            .await
            .expect("plain derive");
        assert_eq!(host.calls("derive_pseudonym"), 1);
        assert_eq!(host.calls("derive_rotatable_pseudonym"), 1);
        assert_eq!(
            plain.public_key(),
            &expected(scp_crypto::pseudonym::PseudonymVersion::Static)
        );

        // An operational key is not a derive source (§9.10.4.A interim).
        let operational = custody
            .generate_keypair(KeyType::Ed25519)
            .await
            .expect("ed25519 generation");
        assert!(matches!(
            custody.derive_pseudonym(&operational, b"ctx").await,
            Err(PlatformError::NotIdentityKey)
        ));
        assert_eq!(host.calls("derive_pseudonym"), 1);
    }

    /// A host failure whose `code` is `SCP-CRYPTO-4006` is the typed
    /// not-found, and any other failure, or a success with no value, a
    /// custody error; through `sign`, a host not-found reaches the caller as
    /// `KeyNotFound` and a transport error as `CustodyError`.
    #[tokio::test]
    async fn napi_adapter_maps_host_not_found_through_sign() {
        let failed = |code: Option<&str>| HostBytesResult {
            ok: false,
            value: None,
            code: code.map(str::to_owned),
            message: Some("boom".to_owned()),
        };
        assert!(matches!(
            host_value(
                "sign",
                failed(Some(scp_ffi_common::error_codes::CRYPTO_4006))
            ),
            Err(PlatformError::KeyNotFound)
        ));
        for code in [None, Some("ECONNRESET"), Some("KEY_NOT_FOUND")] {
            assert!(matches!(
                host_value("sign", failed(code)),
                Err(PlatformError::CustodyError(_))
            ));
        }
        assert!(matches!(
            host_value(
                "sign",
                HostBytesResult {
                    ok: true,
                    value: None,
                    code: None,
                    message: None,
                }
            ),
            Err(PlatformError::CustodyError(_))
        ));

        let host = Arc::new(FakeHost::default());
        let custody = adapter(&host);
        let key = custody
            .generate_keypair(KeyType::Ed25519)
            .await
            .expect("ed25519 generation");
        // The host drops the key behind the adapter's back, so the not-found
        // comes from the host `sign` call, not from a lookup.
        host.destroy_key(&key.id().to_string())
            .expect("host destroy");
        assert!(matches!(
            custody.sign(&key, b"m").await,
            Err(PlatformError::KeyNotFound)
        ));
        assert_eq!(host.calls("sign"), 1);

        let transport = CallbackAdapter::over(
            TestHost {
                sign_error: Some(|| {
                    scp_ffi_common::custody_parse::host_failure(
                        "sign",
                        Some("ECONNRESET"),
                        "socket closed",
                    )
                }),
                ..test_host(&host)
            },
            CallbackKeyRegistry::recorded(
                flow::CustodyRecords::open_alone(
                    scp_platform::in_memory::InMemoryStorage::new(),
                    [0x3a; 16],
                )
                .1,
            ),
        );
        let key = transport
            .generate_keypair(KeyType::Ed25519)
            .await
            .expect("ed25519 generation");
        assert!(matches!(
            transport.sign(&key, b"m").await,
            Err(PlatformError::CustodyError(_))
        ));
        assert_eq!(host.calls("sign"), 2);
    }

    /// A host failure whose `code` is `SCP-CRYPTO-4006` is the typed
    /// not-found, and any other failure, or a success with no value, a
    /// custody error; through `sign_composite`, a host not-found reaches the
    /// caller as `KeyNotFound` and a transport error as `CustodyError`.
    #[tokio::test]
    async fn napi_adapter_maps_host_not_found_through_sign_composite() {
        let failed = |code: Option<&str>| HostBytesResult {
            ok: false,
            value: None,
            code: code.map(str::to_owned),
            message: Some("boom".to_owned()),
        };
        assert!(matches!(
            host_value(
                "sign",
                failed(Some(scp_ffi_common::error_codes::CRYPTO_4006))
            ),
            Err(PlatformError::KeyNotFound)
        ));
        for code in [None, Some("ECONNRESET"), Some("KEY_NOT_FOUND")] {
            assert!(matches!(
                host_value("sign", failed(code)),
                Err(PlatformError::CustodyError(_))
            ));
        }
        assert!(matches!(
            host_value(
                "sign",
                HostBytesResult {
                    ok: true,
                    value: None,
                    code: None,
                    message: None,
                }
            ),
            Err(PlatformError::CustodyError(_))
        ));

        let host = Arc::new(FakeHost::default());
        let custody = adapter(&host);
        let key = custody
            .generate_keypair(KeyType::CompositeSigning)
            .await
            .expect("composite generation");
        // The host drops the key behind the adapter's back, so the not-found
        // comes from the host `sign_composite` call, not from a lookup.
        host.destroy_key(&key.id().to_string())
            .expect("host destroy");
        assert!(matches!(
            custody
                .sign_composite(&key, b"m", SignatureContext::Active)
                .await,
            Err(PlatformError::KeyNotFound)
        ));
        assert_eq!(host.calls("sign_composite"), 1);

        let transport = CallbackAdapter::over(
            TestHost {
                sign_error: Some(|| {
                    scp_ffi_common::custody_parse::host_failure(
                        "sign",
                        Some("ECONNRESET"),
                        "socket closed",
                    )
                }),
                ..test_host(&host)
            },
            CallbackKeyRegistry::recorded(
                flow::CustodyRecords::open_alone(
                    scp_platform::in_memory::InMemoryStorage::new(),
                    [0x3a; 16],
                )
                .1,
            ),
        );
        let key = transport
            .generate_keypair(KeyType::CompositeSigning)
            .await
            .expect("composite generation");
        assert!(matches!(
            transport
                .sign_composite(&key, b"m", SignatureContext::Active)
                .await,
            Err(PlatformError::CustodyError(_))
        ));
        assert_eq!(host.calls("sign_composite"), 2);
    }
}
