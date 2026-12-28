//! JS-injected key custody, adapted to the driver's [`scp_client::Signer`].
//!
//! Restores the deleted WASM bridge's `JsKeyCustody` extern shape
//! (`crates/scp-ffi/wasm/`, pinned at `1a3b41a5e^`): a JS object the TypeScript
//! wrapper injects, backed by the browser `WebCrypto` (`SubtleCrypto`) API. The
//! design intent (ADR-022, carried into ADR-057 component 3) is that the
//! private signing key lives in JS/WebCrypto and **never enters wasm linear
//! memory** — the Rust side calls *out* to JS to sign, holding only an opaque
//! `key_id` string.
//!
//! # IMPORTANT — what this slice can and cannot enforce (ADR-057 friction)
//!
//! The driver's identity abstraction is [`scp_client::Signer`], and in Slice 2
//! that trait does **not** sign: it returns only `did()` and
//! `signing_key_id()`. The MLS signing key actually used to sign MLS leaves and
//! commits is an ed25519 `SignatureKeyPair` generated and held **inside
//! `scp-mls`** (`create_group` / `generate_key_package`), in wasm linear
//! memory. So in this slice the "key never enters wasm" property is **not yet
//! achievable through `Signer`** — `scp-mls` holds the MLS key directly. This is
//! acknowledged by `scp_client::signer`'s own docs ("A future custody slice
//! unifies them behind one on-device key boundary").
//!
//! Consequently this module:
//! - restores the full `JsKeyCustody` extern surface (sign / getPublicKey /
//!   generateKeypair / destroyKey / dhAgree / decapsulate) so the `WebCrypto` custody seam is
//!   present and a later slice can route the MLS key through it **without a
//!   signature change**; and
//! - wires a `JsSigner` that reads the on-device DID identity (DID string +
//!   key id) from the injected custody object to satisfy today's `Signer`
//!   contract.
//!
//! The `sign` / `dhAgree` / key-generation externs are therefore declared (the
//! seam) but have no driver call site in this slice — exactly the honest
//! "extern present, not yet the signing path" state the deleted bridge
//! documented for its own injection-point methods. They are not dead-code
//! gamed: they are the typed contract the custody slice consumes next.

#[cfg(target_arch = "wasm32")]
pub use wasm_impl::{JsKeyCustody, JsSigner};

#[cfg(target_arch = "wasm32")]
mod wasm_impl {
    use scp_client::Signer;
    use scp_did::SigningKeyId;
    use wasm_bindgen::prelude::*;

    #[wasm_bindgen]
    extern "C" {
        /// Opaque JS object implementing on-device key custody.
        ///
        /// Injected by the TypeScript SDK, backed by `WebCrypto`
        /// (`SubtleCrypto`). The private key stays JS-side; the Rust boundary
        /// holds only the opaque `key_id`. Methods use `catch`, so a thrown JS
        /// exception surfaces as `Err(JsValue)`.
        pub type JsKeyCustody;

        /// The participant's DID string (e.g. `did:dht:z6Mk…`). Throws if the
        /// custody object has no bound identity.
        #[wasm_bindgen(method, catch, js_name = "did")]
        fn did(this: &JsKeyCustody) -> Result<String, JsValue>;

        /// Signs `data` with the key identified by `key_id`, returning the
        /// signature bytes. The private key never leaves JS/WebCrypto.
        ///
        /// For a `"p256"` key, `data` is the 32-byte digest and the result is
        /// either the 64-byte raw `r ‖ s` or DER. No Rust caller exists yet,
        /// and this seam's shape is not the native host contract:
        /// [`JsKeyCustody::get_public_key`] returns bare bytes with no type or
        /// role, and [`JsKeyCustody::generate_keypair`] takes no role. A
        /// result from this binding is unchecked: nothing converts DER,
        /// normalises to low-`s`, verifies the signature or rejects a
        /// malformed return. The slice that wires a caller changes this seam
        /// to the native contract and routes every call through the shared
        /// `scp_ffi_common::callback_custody` flows, which make those checks.
        ///
        /// `data` is passed **by value** (an owned `Vec<u8>`), so wasm-bindgen
        /// marshals it as a JS-owned `Uint8Array` copy detached from wasm linear
        /// memory — NOT a `subarray` view into it (which `&[u8]` would produce).
        /// This matches [`storage::JsStorage::set`](crate::storage)'s owned-copy
        /// discipline and is load-bearing for the same reason: a synchronous-facade
        /// or async-`WebCrypto` implementation that *retains* the buffer past the
        /// call (queues it, awaits `SubtleCrypto.sign`, or logs it) is sound with an
        /// owned `Vec<u8>`, but with a `&[u8]` view would alias wasm memory that
        /// later allocations reuse — corrupting the bytes it later signs. Handing
        /// over an owned copy makes the contract sound for any embedder, not only
        /// one that copies before returning.
        ///
        /// SEAM: declared for the future custody slice (ADR-057 component 3);
        /// no driver call site in this slice (the MLS key is held in `scp-mls`
        /// — see module docs). Frozen to `Vec<u8>` NOW so that slice wires it
        /// without a signature change and does not inherit the view-aliasing
        /// footgun.
        #[wasm_bindgen(method, catch, js_name = "sign")]
        fn sign(this: &JsKeyCustody, key_id: &str, data: Vec<u8>) -> Result<Vec<u8>, JsValue>;

        /// Resolves to the raw public key bytes for `key_id`: 32 bytes for
        /// `"ed25519"`, the 33-byte compressed SEC1 point for `"p256"`, the
        /// 65-byte uncompressed SEC1 point for `"hpke-p256"`, the 1,665-byte
        /// KEM encoding for `"hpke-mlkem1024-p384"`. Rejects if absent. A
        /// `Promise`, because the browser custody reads its key store in
        /// IndexedDB (spec §17.8).
        ///
        /// SEAM: see [`JsKeyCustody::sign`].
        #[wasm_bindgen(method, catch, js_name = "getPublicKey")]
        fn get_public_key(this: &JsKeyCustody, key_id: &str) -> Result<js_sys::Promise, JsValue>;

        /// Generates a keypair of type `key_type` (`"ed25519"`, `"p256"`,
        /// `"hpke-p256"` or `"hpke-mlkem1024-p384"`) and resolves to its opaque
        /// `key_id`. A `Promise`, because the browser custody seals an
        /// `"hpke-mlkem1024-p384"` seed under WebCrypto and stores it in
        /// IndexedDB (spec §17.8).
        ///
        /// This seam does not check the key type. For `"p256-key-event"`,
        /// the TypeScript `WebCryptoCustody` refuses it; SCP-392 criterion 1 and SCP-312
        /// own the key-event signer.
        ///
        /// SEAM: see [`JsKeyCustody::sign`].
        #[wasm_bindgen(method, catch, js_name = "generateKeypair")]
        fn generate_keypair(
            this: &JsKeyCustody,
            key_type: &str,
        ) -> Result<js_sys::Promise, JsValue>;

        /// Destroys the key identified by `key_id`, zeroing its material.
        /// Idempotent. A `Promise` over the IndexedDB delete.
        ///
        /// SEAM: see [`JsKeyCustody::sign`].
        #[wasm_bindgen(method, catch, js_name = "destroyKey")]
        fn destroy_key(this: &JsKeyCustody, key_id: &str) -> Result<js_sys::Promise, JsValue>;

        /// Resolves to the 32-byte KEM shared secret of the 1,665-byte `enc`
        /// under the `"hpke-mlkem1024-p384"` key `key_id` (ADR-073 decision
        /// 7). The browser custody decrypts the key's seed and runs the KEM
        /// through [`mlkem1024p384_decapsulate`](super::mlkem1024p384_decapsulate).
        /// `enc` is passed by value for the reason [`JsKeyCustody::sign`]
        /// gives.
        ///
        /// SEAM: no Rust caller until the browser's HPKE seals move to
        /// MLKEM1024-P384; that caller routes the result through the shared
        /// length check the native bridges run.
        #[wasm_bindgen(method, catch, js_name = "decapsulate")]
        fn decapsulate(
            this: &JsKeyCustody,
            key_id: &str,
            enc: Vec<u8>,
        ) -> Result<js_sys::Promise, JsValue>;

        /// Performs DH agreement against `peer_public`, returning the 32-byte
        /// shared secret: P-256 ECDH for an `"hpke-p256"` key (65-byte
        /// uncompressed SEC1 peer). No
        /// Rust caller exists yet, and nothing here validates the peer point
        /// or the 32-byte result; the wiring described at
        /// [`JsKeyCustody::sign`] routes it through
        /// `scp_ffi_common::callback_custody::dh_agree`, which does.
        ///
        /// `peer_public` is passed **by value** (an owned `Vec<u8>`) for the same
        /// owned-copy-detached-from-wasm-memory reason as [`JsKeyCustody::sign`] —
        /// a retaining async-`WebCrypto` (`SubtleCrypto.deriveBits`) facade is sound
        /// with `Vec<u8>` where a `&[u8]` view would alias reused wasm memory.
        ///
        /// SEAM: see [`JsKeyCustody::sign`].
        #[wasm_bindgen(method, catch, js_name = "dhAgree")]
        fn dh_agree(
            this: &JsKeyCustody,
            key_id: &str,
            peer_public: Vec<u8>,
        ) -> Result<Vec<u8>, JsValue>;
    }

    /// Adapts an injected [`JsKeyCustody`] to the driver's [`Signer`] trait.
    ///
    /// Reads the on-device DID once at construction (so the `Signer` accessors
    /// stay infallible, matching the trait), and acts as the human's active
    /// signing key ([`SigningKeyId::Active`]) — the common participant case.
    pub struct JsSigner {
        did: String,
        signing_key_id: SigningKeyId,
        // The custody handle is retained so the future custody slice can route
        // the MLS signing key through `JsKeyCustody::sign` without re-injecting.
        // It has no call site in this slice (see module docs).
        #[allow(dead_code)]
        custody: JsKeyCustody,
    }

    impl JsSigner {
        /// Builds a signer from an injected custody object, reading its bound
        /// DID. Acts as [`SigningKeyId::Active`].
        ///
        /// # Errors
        ///
        /// Returns the JS exception (as a `JsValue`) if the custody object has
        /// no bound DID identity.
        pub fn from_custody(custody: JsKeyCustody) -> Result<Self, JsValue> {
            let did = custody.did()?;
            Ok(Self {
                did,
                signing_key_id: SigningKeyId::Active,
                custody,
            })
        }
    }

    // SAFETY: identical single-thread justification to `storage::JsStorageAdapter`
    // — see that module's "Single-thread soundness" + "Embedder obligation"
    // notes. The wrapped `JsKeyCustody` handle is a JS-heap index that cannot
    // cross a worker-agent boundary; under the single-tab driver model it is
    // never sent to another agent, so the driver's `Send + Sync` bound on
    // `Signer` is satisfied. Compiled ONLY for wasm32; does not relax the shared
    // `scp_client::Signer` bound. The embedder must keep one client pinned to
    // one agent if it ever wires shared-memory threads.
    unsafe impl Send for JsSigner {}
    // SAFETY: as above (see storage.rs module docs).
    unsafe impl Sync for JsSigner {}

    impl Signer for JsSigner {
        fn did(&self) -> &str {
            &self.did
        }

        fn signing_key_id(&self) -> SigningKeyId {
            self.signing_key_id
        }
    }
}

// ---------------------------------------------------------------------------
// MLKEM1024-P384 KEM for the browser custody (ADR-073 decision 7)
// ---------------------------------------------------------------------------
//
// No browser key store runs ML-KEM, so the browser custody holds an HPKE key
// as its 32-byte seed under a non-extractable WebCrypto AES-256-GCM key in
// IndexedDB (`17-persistence-and-storage.md` §17.8, Browser row) and runs the
// KEM here, in the wasm32 build of `scp-crypto`'s suite. The two exports take
// the seed by value and wipe their copy; the TypeScript custody wipes its own.
//
// `decapsulate` checks `enc` (`[SCP-CRYPTO-4076]`, the code every custody
// reports for it) before it reads or expands the seed (`[SCP-VALID-7028]`).
// The secret is computed into a `Zeroizing` array; wasm-bindgen then needs
// one plain `Vec` to copy into the returned `Uint8Array`, and frees that
// `Vec` in wasm memory without a wipe. That one copy is the minimum the
// binding allows, and the custody wipes the `Uint8Array` it receives.

use scp_crypto::mlkem1024p384::{
    self as kem, KemSharedSecret, MlKem1024P384Enc, MlKem1024P384PrivateKey,
};
use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

use crate::error::WASM_INPUT_VALIDATION_CODE;

/// Why a KEM helper refused its input.
#[derive(Debug)]
enum KemInputError {
    /// The seed is not 32 bytes or names no key (`SCP-VALID-7028`).
    Seed(String),
    /// The `enc` is not 1,665 bytes or its P-384 part is not a point
    /// (`SCP-CRYPTO-4076`).
    Enc(String),
}

impl KemInputError {
    /// The registered code of this refusal.
    const fn code(&self) -> &'static str {
        match self {
            Self::Seed(_) => WASM_INPUT_VALIDATION_CODE,
            Self::Enc(_) => scp_protocol::error_codes::CRYPTO_4076,
        }
    }

    /// The `[CODE] detail` string the TypeScript layer parses.
    fn into_js(self) -> JsValue {
        let code = self.code();
        let (Self::Seed(what) | Self::Enc(what)) = self;
        JsValue::from_str(&format!("[{code}] {what}"))
    }
}

/// The key a 32-byte seed names, or the reason the seed names none.
fn kem_key_of(seed: &[u8]) -> Result<MlKem1024P384PrivateKey, KemInputError> {
    if seed.len() != kem::SEED_LEN {
        return Err(KemInputError::Seed(format!(
            "seed must be {} bytes, got {}",
            kem::SEED_LEN,
            seed.len()
        )));
    }
    let mut owned = Zeroizing::new([0u8; kem::SEED_LEN]);
    owned.copy_from_slice(seed);
    MlKem1024P384PrivateKey::from_seed(&owned)
        .map_err(|e| KemInputError::Seed(format!("seed: {e}")))
}

/// The 1,665-byte public key of the key `seed` names.
fn kem_public_key(seed: &[u8]) -> Result<Vec<u8>, KemInputError> {
    Ok(kem_key_of(seed)?.public_key().as_bytes().to_vec())
}

/// The KEM shared secret of `enc` under the key `seed` names. `enc` is
/// checked (length and P-384 part, §9.5) before the seed is read.
fn kem_decapsulate(seed: &[u8], enc: &[u8]) -> Result<KemSharedSecret, KemInputError> {
    let enc =
        MlKem1024P384Enc::from_bytes(enc).map_err(|e| KemInputError::Enc(format!("enc: {e}")))?;
    let key = kem_key_of(seed)?;
    Ok(kem::decapsulate(&key, &enc))
}

/// A `[SCP-VALID-7028]` input error, as every pure export of this crate throws.
#[cfg(feature = "testing")]
fn input_error(what: &str) -> JsValue {
    JsValue::from_str(&format!("[{WASM_INPUT_VALIDATION_CODE}] {what}"))
}

/// Returns the 1,665-byte MLKEM1024-P384 public key of a 32-byte HPKE key
/// `seed`, for the browser custody's `getPublicKey`.
///
/// # Errors
///
/// Throws `[SCP-VALID-7028]` when `seed` is not 32 bytes or names no key.
#[wasm_bindgen(js_name = "mlkem1024p384PublicKey")]
pub fn mlkem1024p384_public_key(seed: Vec<u8>) -> Result<Vec<u8>, JsValue> {
    let seed = Zeroizing::new(seed);
    kem_public_key(&seed).map_err(KemInputError::into_js)
}

/// Returns the 32-byte KEM shared secret of `enc` under a 32-byte HPKE key
/// `seed`, for the browser custody's `decapsulate`.
///
/// # Errors
///
/// Throws `[SCP-CRYPTO-4076]` when `enc` is not 1,665 bytes or its P-384
/// part is not a point, checked first, and `[SCP-VALID-7028]` when `seed` is
/// not 32 bytes or names no key.
#[wasm_bindgen(js_name = "mlkem1024p384Decapsulate")]
pub fn mlkem1024p384_decapsulate(seed: Vec<u8>, enc: Vec<u8>) -> Result<Vec<u8>, JsValue> {
    let seed = Zeroizing::new(seed);
    // The one plain copy the binding needs (module comment above).
    kem_decapsulate(&seed, &enc)
        .map(|shared| shared.as_bytes().to_vec())
        .map_err(KemInputError::into_js)
}

/// Seals `plaintext` to `public_key`: a test oracle for the browser custody.
///
/// HPKE Base mode under MLKEM1024-P384 (§9.5) to the 1,665-byte `public_key`
/// with `info` and an empty `aad`, returning the 1,665-byte `enc` followed by
/// the ciphertext. Compiled only with the `testing` feature.
///
/// # Errors
///
/// Throws `[SCP-VALID-7028]` when `public_key` is not an MLKEM1024-P384 key or
/// the seal fails.
#[cfg(feature = "testing")]
#[wasm_bindgen(js_name = "testingMlkem1024p384Seal")]
pub fn testing_mlkem1024p384_seal(
    public_key: Vec<u8>,
    info: Vec<u8>,
    plaintext: Vec<u8>,
) -> Result<Vec<u8>, JsValue> {
    testing_seal(&public_key, &info, &plaintext).map_err(|e| input_error(&e))
}

/// Opens a [`testing_mlkem1024p384_seal`] ciphertext (without its `enc`)
/// under the 32-byte shared secret a custody's `decapsulate` returned.
///
/// # Errors
///
/// Throws `[SCP-VALID-7028]` when `shared_secret` is not 32 bytes or the
/// ciphertext does not open under it.
#[cfg(feature = "testing")]
#[wasm_bindgen(js_name = "testingMlkem1024p384Open")]
pub fn testing_mlkem1024p384_open(
    shared_secret: Vec<u8>,
    info: Vec<u8>,
    ciphertext: Vec<u8>,
) -> Result<Vec<u8>, JsValue> {
    testing_open(&shared_secret, &info, &ciphertext).map_err(|e| input_error(&e))
}

/// The seal behind [`testing_mlkem1024p384_seal`].
#[cfg(feature = "testing")]
fn testing_seal(public_key: &[u8], info: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, String> {
    let recipient = kem::MlKem1024P384PublicKey::from_bytes(public_key)
        .map_err(|e| format!("public_key: {e}"))?;
    let (enc, ct) =
        scp_protocol::crypto::hpke::mlkem1024p384::seal(&recipient, info, b"", plaintext)
            .map_err(|e| format!("seal: {e}"))?;
    let mut sealed = enc.as_bytes().to_vec();
    sealed.extend_from_slice(&ct);
    Ok(sealed)
}

/// The open behind [`testing_mlkem1024p384_open`].
#[cfg(feature = "testing")]
fn testing_open(shared_secret: &[u8], info: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, String> {
    if shared_secret.len() != kem::SHARED_SECRET_LEN {
        return Err(format!(
            "shared_secret must be {} bytes, got {}",
            kem::SHARED_SECRET_LEN,
            shared_secret.len()
        ));
    }
    let mut owned = Zeroizing::new([0u8; kem::SHARED_SECRET_LEN]);
    owned.copy_from_slice(shared_secret);
    let shared = KemSharedSecret::from_bytes(owned);
    scp_protocol::crypto::hpke::mlkem1024p384::custody::open_with_shared_secret(
        &shared, info, b"", ciphertext,
    )
    .map(|pt| pt.to_vec())
    .map_err(|e| format!("open: {e}"))
}

#[cfg(all(test, not(target_arch = "wasm32")))]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod kem_tests {
    use super::*;

    /// Spec §25 Vector 154's seed gives its public key and decapsulates its
    /// `enc` to its shared secret through the functions the two exports wrap.
    #[test]
    fn kem_helpers_reproduce_vector_154() {
        use scp_crypto::mlkem1024p384::testing::{ENC, PK_RM, SHARED_SECRET, SK_RM, hex_bytes};
        let seed = hex_bytes(SK_RM).unwrap();
        assert_eq!(kem_public_key(&seed).unwrap(), hex_bytes(PK_RM).unwrap());
        let shared = kem_decapsulate(&seed, &hex_bytes(ENC).unwrap()).unwrap();
        assert_eq!(
            shared.as_bytes().to_vec(),
            hex_bytes(SHARED_SECRET).unwrap()
        );
    }

    /// A seed that is not 32 bytes is `SCP-VALID-7028`, and an `enc` that
    /// is not 1,665 bytes `SCP-CRYPTO-4076`, checked before the seed: a
    /// malformed `enc` beside a malformed seed still reports the `enc`.
    #[test]
    fn kem_helpers_refuse_malformed_input() {
        use scp_crypto::mlkem1024p384::testing::{ENC, SK_RM, hex_bytes};
        let enc = hex_bytes(ENC).unwrap();
        for size in [0, 31, 33] {
            assert_eq!(
                kem_public_key(&vec![1u8; size]).unwrap_err().code(),
                "SCP-VALID-7028"
            );
            assert_eq!(
                kem_decapsulate(&vec![1u8; size], &enc)
                    .err()
                    .map(|e| e.code()),
                Some("SCP-VALID-7028")
            );
        }
        let seed = hex_bytes(SK_RM).unwrap();
        let mut long = enc.clone();
        long.push(0);
        for bad in [&enc[..1664], &long[..]] {
            assert_eq!(
                kem_decapsulate(&seed, bad).err().map(|e| e.code()),
                Some("SCP-CRYPTO-4076")
            );
            assert_eq!(
                kem_decapsulate(&seed[..31], bad).err().map(|e| e.code()),
                Some("SCP-CRYPTO-4076")
            );
        }
    }

    /// The testing seal opens under the secret the decapsulation helper
    /// returns for a generated seed, and not under another seed's secret.
    #[cfg(feature = "testing")]
    #[test]
    fn testing_seal_opens_through_kem_decapsulate() {
        let seed = [7u8; 32];
        let public = kem_public_key(&seed).unwrap();
        let sealed = testing_seal(&public, b"info", b"plaintext").unwrap();
        let (enc, ct) = sealed.split_at(kem::ENC_LEN);
        let shared = kem_decapsulate(&seed, enc).unwrap();
        assert_eq!(
            testing_open(shared.as_bytes(), b"info", ct).unwrap(),
            b"plaintext"
        );
        let other = kem_decapsulate(&[8u8; 32], enc).unwrap();
        assert!(testing_open(other.as_bytes(), b"info", ct).is_err());
    }
}
