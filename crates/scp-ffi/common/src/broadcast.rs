//! Shared broadcast key-distribution value-shape helpers (spec §5.14.2).
//!
//! The pull-based broadcast key-distribution protocol has two FFI seams that
//! were byte-for-byte identical across the `PyO3`, `UniFFI`, and napi-rs
//! bridges:
//!
//! 1. **Grant → sealed JSON.** On a granted key request the bridge turns a
//!    [`KeyRequestDecision::Grant`] into a [`SealedBroadcastKey`] and
//!    serializes it to JSON. The hand-populated `author_did` / `context_id`
//!    echo is a drift hazard if each bridge open-codes it.
//! 2. **Sealed JSON → raw key.** On open the bridge deserializes the
//!    [`SealedBroadcastKey`], expands the 32-byte MLKEM1024-P384 wrapping
//!    seed, decapsulates the sealed `enc`, and calls [`open_broadcast_key`]
//!    to recover the raw broadcast key.
//!
//! 3. **Request → wrapping public key.** Before dispatching a key request the
//!    bridge parses the requester's `wrapping_pubkey` with
//!    [`parse_wrapping_pubkey`]: a valid 1,665-byte MLKEM1024-P384 public key
//!    (§9.5 "Key validation").
//!
//! All three seams are pure value-shape logic with no per-bridge state, so they live
//! here once. Each bridge keeps its own `#[pyo3]` / `#[uniffi::export]` /
//! `#[napi]` wrapper and maps the structured errors below to its own error type
//! and code (ADR-048 §7 per-SDK idiom — only the value-shape logic is shared).
//!
//! Requires the `resolvers` feature (scp-core).

use scp_core::context::broadcast::{BroadcastAdmission, KeyRequestDecision, SealedBroadcastKey};
use scp_core::crypto::sender_keys::broadcast::open_broadcast_key;
use scp_crypto::mlkem1024p384::{
    MlKem1024P384PrivateKey, MlKem1024P384PublicKey, PUBLIC_KEY_LEN, SEED_LEN, decapsulate,
};

/// A requester's `wrapping_pubkey` that is not a valid MLKEM1024-P384 public
/// key (§9.5 "Key validation").
///
/// That is a length other than 1,665 bytes, an ML-KEM-1024 part that fails
/// the FIPS 203 modulus check, or a P-384 part that is not a valid
/// uncompressed point.
///
/// Every bridge reports it as a validation error with [`Self::error_code`].
#[derive(Debug)]
pub struct WrappingPubkeyError {
    /// The length the caller supplied.
    actual: usize,
    /// Point-validation detail.
    detail: String,
}

impl WrappingPubkeyError {
    /// Returns the `SCP-VALID-` code every bridge reports: invalid input format.
    #[must_use]
    pub const fn error_code(&self) -> &'static str {
        crate::error_codes::VALID_7007
    }
}

impl core::fmt::Display for WrappingPubkeyError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "wrapping_pubkey must be a {PUBLIC_KEY_LEN}-byte MLKEM1024-P384 public key, got {} \
             bytes: {}",
            self.actual, self.detail
        )
    }
}

impl std::error::Error for WrappingPubkeyError {}

/// Parses a broadcast key requester's wrapping public key (§5.14.2, §9.5).
///
/// The key must be a valid MLKEM1024-P384 public key, so a malformed key
/// fails at the bridge with a validation error instead of reaching the
/// author's seal.
///
/// # Errors
///
/// Returns [`WrappingPubkeyError`] for any value
/// [`MlKem1024P384PublicKey::from_bytes`] rejects.
pub fn parse_wrapping_pubkey(bytes: &[u8]) -> Result<MlKem1024P384PublicKey, WrappingPubkeyError> {
    MlKem1024P384PublicKey::from_bytes(bytes).map_err(|e| WrappingPubkeyError {
        actual: bytes.len(),
        detail: e.to_string(),
    })
}

/// Builds and JSON-serializes a [`SealedBroadcastKey`] from a broadcast
/// key-request [`KeyRequestDecision`].
///
/// On [`KeyRequestDecision::Grant`], constructs the wire-serializable sealed
/// key — echoing `author_did` and `context_id` so the opener can reconstruct
/// the HPKE `info`/`aad` binding (§5.14.2) — and returns `Some(json)`. On
/// [`KeyRequestDecision::Deny`], returns `None`: per §5.14.8 a denied requester
/// receives no key material.
///
/// The raw broadcast key is never present in `decision` (the protocol layer
/// seals it inside `handle_key_request`), so no key material crosses this
/// helper either — only the already-sealed `enc`/`ct`.
///
/// # Errors
///
/// Returns [`serde_json::Error`] if serialization of the sealed key fails.
pub fn seal_decision_to_json(
    decision: KeyRequestDecision,
    author_did: &str,
    context_id: &str,
) -> Result<Option<String>, serde_json::Error> {
    match decision {
        KeyRequestDecision::Grant { enc, ct, epoch } => {
            let sealed = SealedBroadcastKey {
                enc,
                ct,
                epoch,
                author_did: author_did.to_owned(),
                context_id: context_id.to_owned(),
            };
            Ok(Some(serde_json::to_string(&sealed)?))
        }
        KeyRequestDecision::Deny { .. } => Ok(None),
    }
}

/// Failure modes for [`open_sealed_broadcast_key`].
///
/// Each bridge maps every variant to its own error type, with the code from
/// [`OpenSealedKeyError::error_code`]. The variants
/// carry enough detail for a bridge to build an actionable message without
/// re-deriving context.
#[derive(Debug)]
pub enum OpenSealedKeyError {
    /// `sealed_json` was not a valid [`SealedBroadcastKey`] JSON document.
    InvalidJson {
        /// serde-supplied parse detail.
        detail: String,
    },
    /// The wrapping secret was not exactly 32 bytes, or its seed is one
    /// §9.5 refuses (a P-384 scalar of zero or not below the order).
    InvalidSecretLength {
        /// The actual length supplied.
        actual: usize,
    },
    /// HPKE open failed (wrong secret, tampered ciphertext, binding mismatch,
    /// or a malformed sealed ciphertext length).
    OpenFailed {
        /// Crypto-layer detail.
        detail: String,
    },
}

impl core::fmt::Display for OpenSealedKeyError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::InvalidJson { detail } => {
                write!(f, "invalid sealed broadcast key JSON: {detail}")
            }
            Self::InvalidSecretLength { actual } => {
                write!(f, "wrapping_secret must be 32 bytes, got {actual}")
            }
            Self::OpenFailed { detail } => write!(f, "broadcast key open failed: {detail}"),
        }
    }
}

impl OpenSealedKeyError {
    /// Returns the code every bridge reports: `SCP-VALID-7002` for malformed
    /// JSON, `SCP-VALID-7007` for a wrapping secret that is not 32 bytes, and
    /// `SCP-CTX-2023` for a failed HPKE open.
    #[must_use]
    pub const fn error_code(&self) -> &'static str {
        match self {
            Self::InvalidJson { .. } => crate::error_codes::VALID_7002,
            Self::InvalidSecretLength { .. } => crate::error_codes::VALID_7007,
            Self::OpenFailed { .. } => crate::error_codes::CTX_2023,
        }
    }
}

impl std::error::Error for OpenSealedKeyError {}

/// Opens an HPKE-sealed broadcast key (§5.14.2) from its wire JSON with a
/// software-held MLKEM1024-P384 wrapping seed.
///
/// The 32-byte seed (09 §9.5 "A private key is a 32-byte seed") expands to
/// the private key, which decapsulates the sealed `enc`; the shared secret
/// opens the ciphertext, and the function returns the raw 32-byte AES-256
/// broadcast key bytes.
///
/// `sealed_json` is the JSON produced by [`seal_decision_to_json`] on grant;
/// `wrapping_secret` must match the `wrapping_pubkey` presented on the request.
/// Pure crypto — no bridge state.
///
/// # Errors
///
/// Returns [`OpenSealedKeyError`] if `sealed_json` is malformed, the wrapping
/// secret is not 32 bytes, or the HPKE open fails. Each bridge maps the variant
/// to its own error type/code.
pub fn open_sealed_broadcast_key(
    sealed_json: &str,
    wrapping_secret: &[u8],
) -> Result<Vec<u8>, OpenSealedKeyError> {
    let sealed: SealedBroadcastKey =
        serde_json::from_str(sealed_json).map_err(|e| OpenSealedKeyError::InvalidJson {
            detail: e.to_string(),
        })?;
    let seed = wrapping_secret_array(wrapping_secret)?;
    let private_key = MlKem1024P384PrivateKey::from_seed(&seed).map_err(|_| {
        OpenSealedKeyError::InvalidSecretLength {
            actual: wrapping_secret.len(),
        }
    })?;
    let shared = decapsulate(&private_key, &sealed.enc);
    let key = open_broadcast_key(
        &sealed.ct,
        &shared,
        &sealed.context_id,
        &sealed.author_did,
        sealed.epoch,
    )
    .map_err(|e| OpenSealedKeyError::OpenFailed {
        detail: e.to_string(),
    })?;
    Ok(key.as_bytes().to_vec())
}

/// Returns a caller-facing wire name for a broadcast context's admission
/// policy: `"Open"` or `"Gated"`.
///
/// Every bridge's `broadcast_admission` returns this name. Each arm names its
/// variant with no wildcard, so a new `BroadcastAdmission` variant stops this
/// crate from compiling until someone names it, and a payload added to a
/// variant cannot leak into a caller's string through `Debug`.
#[must_use]
pub const fn broadcast_admission_name(admission: BroadcastAdmission) -> &'static str {
    match admission {
        BroadcastAdmission::Open => "Open",
        BroadcastAdmission::Gated => "Gated",
    }
}

/// Copies the caller's wrapping seed into a [`Zeroizing`](zeroize::Zeroizing) array, so the one
/// copy this module makes is wiped when it drops.
fn wrapping_secret_array(
    wrapping_secret: &[u8],
) -> Result<zeroize::Zeroizing<[u8; SEED_LEN]>, OpenSealedKeyError> {
    let mut secret = zeroize::Zeroizing::new([0u8; SEED_LEN]);
    if wrapping_secret.len() != SEED_LEN {
        return Err(OpenSealedKeyError::InvalidSecretLength {
            actual: wrapping_secret.len(),
        });
    }
    secret.copy_from_slice(wrapping_secret);
    Ok(secret)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn broadcast_admission_names_are_pinned() {
        assert_eq!(broadcast_admission_name(BroadcastAdmission::Open), "Open");
        assert_eq!(broadcast_admission_name(BroadcastAdmission::Gated), "Gated");
    }
    use scp_core::crypto::sender_keys::broadcast::{
        generate_broadcast_key, seal_broadcast_key_to_subscriber,
    };
    use scp_core::crypto::sender_keys::generate_wrapping_keypair;

    /// Compile-time check: the copied wrapping scalar is `Zeroizing`, so a
    /// plain-array return type stops this module compiling.
    #[test]
    fn wrapping_secret_copy_is_zeroizing() {
        fn zeroizing(x: &zeroize::Zeroizing<[u8; 32]>) -> [u8; 32] {
            **x
        }
        let secret = wrapping_secret_array(&[9; 32]).unwrap();
        assert_eq!(zeroizing(&secret), [9; 32]);
        assert!(matches!(
            wrapping_secret_array(&[9; 31]),
            Err(OpenSealedKeyError::InvalidSecretLength { actual: 31 })
        ));
    }

    const CTX: &str = "ctx-broadcast-common-test";
    const AUTHOR: &str = "did:dht:z6MkBroadcastAuthorCommonTest";

    /// Builds a real granted decision by sealing a freshly generated broadcast
    /// key to a known MLKEM1024-P384 wrapping key, so the round-trip
    /// exercises real crypto.
    fn grant_for(wrapping_pub: &MlKem1024P384PublicKey, epoch: u64) -> KeyRequestDecision {
        let key = generate_broadcast_key(AUTHOR);
        let (ct, enc) =
            seal_broadcast_key_to_subscriber(key.key(), wrapping_pub, CTX, AUTHOR, epoch).unwrap();
        KeyRequestDecision::Grant { enc, ct, epoch }
    }

    /// A fresh MLKEM1024-P384 wrapping key: its 32-byte seed and its
    /// 1,665-byte public key.
    fn wrapping_keypair() -> ([u8; 32], MlKem1024P384PublicKey) {
        let (public, private) = generate_wrapping_keypair().unwrap();
        (*private.seed(), public)
    }

    #[test]
    fn deny_serializes_to_none() {
        let decision = KeyRequestDecision::Deny {
            reason: "key request denied".to_owned(),
        };
        let out = seal_decision_to_json(decision, AUTHOR, CTX).unwrap();
        assert!(out.is_none());
    }

    /// PQ-007 criterion 4: a grant seals the broadcast key to the
    /// requester's MLKEM1024-P384 key and its 32-byte seed opens it.
    #[test]
    fn broadcast_hpke_round_trips_mlkem1024p384() {
        let (secret, public) = wrapping_keypair();
        let decision = grant_for(&public, 3);
        let json = seal_decision_to_json(decision, AUTHOR, CTX)
            .unwrap()
            .expect("grant must serialize to Some");

        // The serialized shape must echo the binding fields and carry the
        // array-of-numbers ct/enc the cross-SDK contract relies on.
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert!(value["ct"].is_array());
        assert!(value["enc"].is_array());
        assert_eq!(value["author_did"], AUTHOR);
        assert_eq!(value["context_id"], CTX);

        let opened = open_sealed_broadcast_key(&json, &secret).unwrap();
        assert_eq!(opened.len(), 32);
    }

    #[test]
    fn open_rejects_malformed_json() {
        let err = open_sealed_broadcast_key("not json", &[0u8; 32]).unwrap_err();
        assert!(matches!(err, OpenSealedKeyError::InvalidJson { .. }));
    }

    #[test]
    fn open_rejects_wrong_length_secret() {
        let (_secret, public) = wrapping_keypair();
        let json = seal_decision_to_json(grant_for(&public, 0), AUTHOR, CTX)
            .unwrap()
            .unwrap();
        let err = open_sealed_broadcast_key(&json, b"short").unwrap_err();
        assert!(matches!(
            err,
            OpenSealedKeyError::InvalidSecretLength { actual: 5 }
        ));
    }

    #[test]
    fn parse_wrapping_pubkey_accepts_a_valid_point() {
        let (_secret, public) = wrapping_keypair();
        assert_eq!(parse_wrapping_pubkey(public.as_bytes()).unwrap(), public);
    }

    /// Every invalid encoding is one error with code `SCP-VALID-7007`, and its
    /// message names the length the caller supplied.
    #[test]
    fn parse_wrapping_pubkey_rejects_every_invalid_encoding_with_valid_7007() {
        let (_secret, public) = wrapping_keypair();
        let valid = public.as_bytes().to_vec();
        let mut bad_point = valid.clone();
        // The P-384 part's SEC1 tag (§9.5): 0x04 for an uncompressed point.
        bad_point[PUBLIC_KEY_LEN - 97] = 0x02;
        let cases = [
            ("empty", Vec::new()),
            ("one byte short", valid[..PUBLIC_KEY_LEN - 1].to_vec()),
            ("one byte long", [valid.as_slice(), &[0]].concat()),
            ("65 bytes", vec![0x04; 65]),
            ("P-384 tag", bad_point),
            ("all 0xFF", vec![0xFF; PUBLIC_KEY_LEN]),
        ];
        for (case, bytes) in cases {
            let err = parse_wrapping_pubkey(&bytes).unwrap_err();
            assert_eq!(err.error_code(), crate::error_codes::VALID_7007, "{case}");
            let message = err.to_string();
            assert!(
                message.contains("must be a 1665-byte MLKEM1024-P384 public key"),
                "{case}: {message}"
            );
            assert!(
                message.contains(&format!("got {} bytes", bytes.len())),
                "{case}: {message}"
            );
        }
    }

    #[test]
    fn open_sealed_key_errors_carry_the_bridge_codes() {
        let (_secret, public) = wrapping_keypair();
        let json = seal_decision_to_json(grant_for(&public, 0), AUTHOR, CTX)
            .unwrap()
            .unwrap();
        let (wrong, _) = wrapping_keypair();
        for (err, code) in [
            (
                open_sealed_broadcast_key("not json", &[0u8; 32]).unwrap_err(),
                crate::error_codes::VALID_7002,
            ),
            (
                open_sealed_broadcast_key(&json, b"short").unwrap_err(),
                crate::error_codes::VALID_7007,
            ),
            (
                open_sealed_broadcast_key(&json, &wrong).unwrap_err(),
                crate::error_codes::CTX_2023,
            ),
        ] {
            assert_eq!(err.error_code(), code, "{err}");
        }
    }

    #[test]
    fn open_rejects_wrong_secret() {
        let (_secret, public) = wrapping_keypair();
        let json = seal_decision_to_json(grant_for(&public, 0), AUTHOR, CTX)
            .unwrap()
            .unwrap();
        // Another valid wrapping seed cannot open the sealed key.
        let (wrong, _wrong_public) = wrapping_keypair();
        let err = open_sealed_broadcast_key(&json, &wrong).unwrap_err();
        assert!(matches!(err, OpenSealedKeyError::OpenFailed { .. }));
    }
}
