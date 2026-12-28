//! RFC 9180 HPKE — Base-mode and Auth-mode single-shot, hand-implemented.
//!
//! This is the single, authoritative HPKE core for all SCP key-distribution
//! paths (sender keys §9.16.2, access keys §9.17.1, broadcast keys §5.14.2,
//! invitations §5.12.3.1, PSK distribution §3.7.2). This module root holds
//! the labeled KDF, `KeySchedule`, and AEAD layers that every suite shares.
//!
//! Two suites share these layers, each an implementation of one private suite
//! trait that names its HPKE suite id, its KDF and its AEAD:
//!
//! - [`p256`]: `DHKEM(P-256, HKDF-SHA256)` (KEM `0x0010`), `HKDF-SHA256` (KDF
//!   `0x0001`), `AES-128-GCM` (AEAD `0x0001`), with a 65-byte uncompressed
//!   SEC1 `enc` and public key. Every caller, the invitation seal and the PSK
//!   recovery wrap included, still seals to a P-256 key.
//! - [`mlkem1024p384`]: the suite §9.5 now mandates, MLKEM1024-P384 (KEM
//!   `0x0051`), `HKDF-SHA384` (KDF `0x0002`), `AES-256-GCM` (AEAD `0x0002`),
//!   Base mode only (ADR-073 decisions 3 and 6). Key custody opens through it
//!   (PQ-005), and the MLS provider `scp_mls::ScpMlsCrypto` seals, opens and
//!   exports every MLS HPKE call through it (PQ-006); PQ-007 moves each other
//!   caller to it and deletes [`p256`].
//!
//! Only **single-shot** Base mode and Auth mode are implemented: each seal
//! generates a fresh ephemeral keypair, the HPKE context performs exactly one
//! `Seal` (sequence number 0), so the AEAD nonce is always `base_nonce` (no
//! sequence counter, no `ComputeNonce` increment is ever exercised). This
//! matches the protocol: every key-distribution operation creates a fresh HPKE
//! context. Auth mode (RFC 9180 §5.1.3) serves the running context's storage
//! key wrap (`05-contexts.md` §5.16.2 item 8), whose sender key is held in
//! custody, so [`p256::auth`] takes both DH outputs from its caller.
//!
//! # Why hand-implemented
//!
//! The labeled-KDF composition layer (`LabeledExtract`/`LabeledExpand`, DHKEM
//! `ExtractAndExpand`, `KeySchedule_base`) is the precise layer that five prior
//! hand-rolled "HPKE" copies got wrong (they skipped DHKEM `ExtractAndExpand`
//! and `KeySchedule`, used a custom `info`, and put a random nonce on the
//! wire). Re-implementing it here — over the RustCrypto-family `hkdf`/`sha2`/`aes-gcm`
//! primitives already in this crate — keeps the wasm32 artifact free of extra
//! transitive crates and makes the construction fully auditable. Correctness
//! is pinned by the RFC 9180 Appendix A.3 (P-256) and draft-ietf-hpke-pq-05
//! Appendix A.6.1 (MLKEM1024-P384) known-answer tests, including intermediate
//! values, and cross-validated against the `hpke-rs` reference implementation
//! as a dev-dependency oracle.
//!
//! # Custody Decap
//!
//! For recipient secret keys held inside a `KeyCustody` boundary, the raw DH
//! scalar multiplication happens in custody and only the DH output crosses
//! the boundary. [`p256::custody::open_with_external_dh`] completes RFC 9180
//! DHKEM Decap + `KeySchedule` + AEAD open from that DH output plus the
//! recipient public key. See that function's documentation for the strict
//! caller contract.
//!
//! # Zeroization
//!
//! All secret intermediates (`dh`, `eae_prk`, `shared_secret`, `secret`,
//! `key`, `base_nonce`, and the seq-0 AEAD nonce derived from it) are wrapped
//! in [`Zeroizing`] for their full memory lifetime. NOTE: `hkdf::Hkdf`
//! does not zeroize its internal PRK/HMAC state on drop — a known, accepted,
//! codebase-wide limitation of the RustCrypto-family `hkdf` crate; no custom
//! wrapper is added.

use aes_gcm::aead::consts::U12;
use aes_gcm::aead::{Aead, AeadCore, KeyInit, Payload};
use aes_gcm::{Aes128Gcm, Aes256Gcm, Nonce};
use hkdf::Hkdf;
use sha2::{Sha256, Sha384};
use zeroize::{Zeroize, Zeroizing};

pub mod mlkem1024p384;
pub mod p256;

// ---------------------------------------------------------------------------
// Suite constants
// ---------------------------------------------------------------------------

/// AEAD tag length: `ct.len() == pt.len() + HPKE_TAG_LEN`.
pub const HPKE_TAG_LEN: usize = 16;

/// AEAD nonce length (`Nn` of both AES-GCM suites), bytes.
const HPKE_AEAD_NONCE_LEN: usize = 12;

/// DHKEM shared-secret length (`Nsecret`), bytes: 32 for
/// DHKEM(P-256, HKDF-SHA256).
const HPKE_NSECRET: usize = 32;

/// RFC 9180 §4 version label, prefixed to every labeled-KDF input.
const HPKE_VERSION_LABEL: &[u8] = b"HPKE-v1";

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// Errors produced by the HPKE core.
#[derive(Debug, thiserror::Error)]
pub enum HpkeError {
    /// A key (recipient public, ephemeral, or DH output) was malformed.
    #[error("invalid HPKE key material: {0}")]
    InvalidKey(String),

    /// AEAD open failed: tag mismatch, wrong key, wrong `info`/`aad`, tampered
    /// ciphertext, or (for the custody variant) wrong `dh`/`pkRm`/`enc`.
    #[error("HPKE open failed: {0}")]
    OpenFailed(String),

    /// AEAD seal failed (operationally unreachable for AES-GCM with a valid
    /// key and nonce).
    #[error("HPKE seal failed: {0}")]
    SealFailed(String),

    /// An MLKEM1024-P384 public key or `enc` failed §9.5 validation, or the
    /// KEM could not run (its random source failed, or a derived seed named no
    /// key).
    #[error("MLKEM1024-P384: {0}")]
    Kem(#[from] scp_crypto::mlkem1024p384::KemError),

    /// A public key received beside a key-event log has a `wrapping_key_id`
    /// other than the one the log names (§9.5 "`wrapping_key_id`").
    #[error("HPKE public key does not match the wrapping_key_id the log names")]
    WrappingKeyIdMismatch,
}

// ---------------------------------------------------------------------------
// Suites
// ---------------------------------------------------------------------------

/// One HPKE ciphersuite's KDF and AEAD, and its HPKE `suite_id`
/// (RFC 9180 §5.1). Each suite module implements it once, so the key schedule
/// and the AEAD below cannot pair one suite's id with another's algorithms.
trait HpkeSuite {
    /// `"HPKE" || I2OSP(kem_id, 2) || I2OSP(kdf_id, 2) || I2OSP(aead_id, 2)`.
    const HPKE_SUITE_ID: [u8; 10];
    /// The suite's KDF.
    type Kdf: HpkeKdf;
    /// The suite's AEAD key, whose type fixes the AEAD.
    type AeadKey: AeadKey;
}

/// An HKDF instance (RFC 9180 §7.2).
trait HpkeKdf {
    /// `Extract(salt, ikm)`: the `Nh`-byte PRK, wiped on drop.
    fn extract(salt: &[u8], ikm: &[u8]) -> Zeroizing<Vec<u8>>;
    /// `Expand(prk, info, L)` into `out`, `L = out.len()`.
    fn expand(prk: &[u8], info: &[u8], out: &mut [u8]) -> Result<(), HpkeError>;
}

/// `HKDF-SHA256`, KDF id `0x0001`.
struct HkdfSha256;

/// `HKDF-SHA384`, KDF id `0x0002`.
struct HkdfSha384;

/// Implements [`HpkeKdf`] over one `sha2` hash.
///
/// `extract` returns the PRK by value and also keeps it inside the returned
/// `Hkdf` (as HMAC key state). The by-value copy is wiped once it sits in
/// `Zeroizing`. Wiping the `Hkdf` copy is best effort only: `hmac` 0.12
/// implements no `ZeroizeOnDrop`, so that state is left in memory when the
/// `Hkdf` drops, as is the HMAC key state `from_prk` derives.
macro_rules! hkdf_impl {
    ($kdf:ty, $hash:ty) => {
        impl HpkeKdf for $kdf {
            fn extract(salt: &[u8], ikm: &[u8]) -> Zeroizing<Vec<u8>> {
                // Pass Some(salt) so an empty salt is the empty byte string per
                // HKDF (RFC 5869 §2.2), as RFC 9180 requires.
                let (mut prk, _hk) = Hkdf::<$hash>::extract(Some(salt), ikm);
                let out = Zeroizing::new(prk.to_vec());
                prk.as_mut_slice().zeroize();
                out
            }

            fn expand(prk: &[u8], info: &[u8], out: &mut [u8]) -> Result<(), HpkeError> {
                let hk = Hkdf::<$hash>::from_prk(prk)
                    .map_err(|e| HpkeError::SealFailed(format!("HKDF from_prk: {e}")))?;
                hk.expand(info, out)
                    .map_err(|e| HpkeError::SealFailed(format!("HKDF expand: {e}")))
            }
        }
    };
}

hkdf_impl!(HkdfSha256, Sha256);
hkdf_impl!(HkdfSha384, Sha384);

/// An AES-GCM key (RFC 9180 §7.3), whose length fixes the cipher: 16 bytes is
/// `AES-128-GCM`, 32 bytes is `AES-256-GCM`.
trait AeadKey: Copy + Zeroize {
    /// The all-zero key the key schedule writes into.
    const ZERO: Self;
    /// The key bytes, for the key schedule to fill.
    fn as_mut_bytes(&mut self) -> &mut [u8];
    /// Seals `pt` under `nonce` and `aad`.
    fn seal(
        &self,
        nonce: &[u8; HPKE_AEAD_NONCE_LEN],
        aad: &[u8],
        pt: &[u8],
    ) -> Result<Vec<u8>, HpkeError>;
    /// Opens `ct` under `nonce` and `aad`.
    fn open(
        &self,
        nonce: &[u8; HPKE_AEAD_NONCE_LEN],
        aad: &[u8],
        ct: &[u8],
    ) -> Result<Vec<u8>, HpkeError>;
}

/// AES-GCM seal under the cipher `C`.
fn gcm_seal<C: KeyInit + Aead + AeadCore<NonceSize = U12>>(
    key: &[u8],
    nonce: &[u8; HPKE_AEAD_NONCE_LEN],
    aad: &[u8],
    pt: &[u8],
) -> Result<Vec<u8>, HpkeError> {
    let cipher =
        C::new_from_slice(key).map_err(|e| HpkeError::SealFailed(format!("AES-GCM key: {e}")))?;
    cipher
        .encrypt(Nonce::from_slice(nonce), Payload { msg: pt, aad })
        .map_err(|e| HpkeError::SealFailed(e.to_string()))
}

/// AES-GCM open under the cipher `C`.
fn gcm_open<C: KeyInit + Aead + AeadCore<NonceSize = U12>>(
    key: &[u8],
    nonce: &[u8; HPKE_AEAD_NONCE_LEN],
    aad: &[u8],
    ct: &[u8],
) -> Result<Vec<u8>, HpkeError> {
    let cipher =
        C::new_from_slice(key).map_err(|e| HpkeError::OpenFailed(format!("AES-GCM key: {e}")))?;
    cipher
        .decrypt(Nonce::from_slice(nonce), Payload { msg: ct, aad })
        .map_err(|e| HpkeError::OpenFailed(e.to_string()))
}

/// Implements [`AeadKey`] for one key length and its cipher.
macro_rules! aead_key_impl {
    ($len:literal, $cipher:ty) => {
        impl AeadKey for [u8; $len] {
            const ZERO: Self = [0u8; $len];

            fn as_mut_bytes(&mut self) -> &mut [u8] {
                self
            }

            fn seal(
                &self,
                nonce: &[u8; HPKE_AEAD_NONCE_LEN],
                aad: &[u8],
                pt: &[u8],
            ) -> Result<Vec<u8>, HpkeError> {
                gcm_seal::<$cipher>(self, nonce, aad, pt)
            }

            fn open(
                &self,
                nonce: &[u8; HPKE_AEAD_NONCE_LEN],
                aad: &[u8],
                ct: &[u8],
            ) -> Result<Vec<u8>, HpkeError> {
                gcm_open::<$cipher>(self, nonce, aad, ct)
            }
        }
    };
}

aead_key_impl!(16, Aes128Gcm);
aead_key_impl!(32, Aes256Gcm);

// ---------------------------------------------------------------------------
// Labeled KDF (RFC 9180 §4)
// ---------------------------------------------------------------------------

/// Builds a KEM `suite_id`: `"KEM" || I2OSP(kem_id, 2)` (RFC 9180 §4.1).
const fn kem_suite_id_for(kem_id: u16) -> [u8; 5] {
    let k = kem_id.to_be_bytes();
    [b'K', b'E', b'M', k[0], k[1]]
}

/// Builds an HPKE `suite_id`:
/// `"HPKE" || I2OSP(kem_id, 2) || I2OSP(kdf_id, 2) || I2OSP(aead_id, 2)`
/// (RFC 9180 §5.1).
const fn hpke_suite_id_for(kem_id: u16, kdf_id: u16, aead_id: u16) -> [u8; 10] {
    let k = kem_id.to_be_bytes();
    let f = kdf_id.to_be_bytes();
    let a = aead_id.to_be_bytes();
    [b'H', b'P', b'K', b'E', k[0], k[1], f[0], f[1], a[0], a[1]]
}

/// `LabeledExtract(salt, label, ikm)` (RFC 9180 §4):
/// `Extract(salt, "HPKE-v1" || suite_id || label || ikm)` under the KDF `K`.
///
/// Returns the `Nh`-byte PRK. `suite_id` is the caller's (KEM vs HPKE) suite
/// identifier.
fn labeled_extract<K: HpkeKdf>(
    salt: &[u8],
    suite_id: &[u8],
    label: &[u8],
    ikm: &[u8],
) -> Zeroizing<Vec<u8>> {
    // labeled_ikm = "HPKE-v1" || suite_id || label || ikm
    let mut labeled_ikm = Zeroizing::new(Vec::with_capacity(
        HPKE_VERSION_LABEL.len() + suite_id.len() + label.len() + ikm.len(),
    ));
    labeled_ikm.extend_from_slice(HPKE_VERSION_LABEL);
    labeled_ikm.extend_from_slice(suite_id);
    labeled_ikm.extend_from_slice(label);
    labeled_ikm.extend_from_slice(ikm);
    K::extract(salt, &labeled_ikm)
}

/// `LabeledExpand(prk, label, info, L)` (RFC 9180 §4):
/// `Expand(prk, I2OSP(L, 2) || "HPKE-v1" || suite_id || label || info, L)`
/// under the KDF `K`.
///
/// Writes exactly `out.len()` bytes; `out.len()` is the RFC's `L`.
fn labeled_expand<K: HpkeKdf>(
    prk: &[u8],
    suite_id: &[u8],
    label: &[u8],
    info: &[u8],
    out: &mut [u8],
) -> Result<(), HpkeError> {
    let l = u16::try_from(out.len())
        .map_err(|_| HpkeError::SealFailed("HPKE expand length exceeds u16".to_owned()))?;

    // labeled_info = I2OSP(L, 2) || "HPKE-v1" || suite_id || label || info
    let mut labeled_info = Vec::with_capacity(
        2 + HPKE_VERSION_LABEL.len() + suite_id.len() + label.len() + info.len(),
    );
    labeled_info.extend_from_slice(&l.to_be_bytes());
    labeled_info.extend_from_slice(HPKE_VERSION_LABEL);
    labeled_info.extend_from_slice(suite_id);
    labeled_info.extend_from_slice(label);
    labeled_info.extend_from_slice(info);
    K::expand(prk, &labeled_info, out)
}

// ---------------------------------------------------------------------------
// DHKEM (RFC 9180 §4.1)
// ---------------------------------------------------------------------------

/// DHKEM `ExtractAndExpand(dh, kem_context)` (RFC 9180 §4.1):
/// `eae_prk = LabeledExtract("", "eae_prk", dh)`;
/// `shared_secret = LabeledExpand(eae_prk, "shared_secret", kem_context, Nsecret)`.
///
/// `kem_suite_id` is the suite's **KEM** suite id. DHKEM(P-256, HKDF-SHA256)
/// is the one DHKEM SCP runs, so the KDF is `HKDF-SHA256` and `Nsecret` is 32
/// bytes. `dh` is one 32-byte P-256 x-coordinate in Base mode and the 64-byte
/// `DH(skE, pkR) || DH(skS, pkR)` in Auth mode (RFC 9180 §4.1 `AuthEncap`).
/// MLKEM1024-P384 is no DHKEM, and its shared secret enters the key schedule
/// unchanged (§9.5).
fn dhkem_extract_and_expand(
    kem_suite_id: [u8; 5],
    dh: &[u8],
    kem_context: &[u8],
) -> Result<Zeroizing<[u8; HPKE_NSECRET]>, HpkeError> {
    let eae_prk = labeled_extract::<HkdfSha256>(b"", &kem_suite_id, b"eae_prk", dh);
    let mut shared_secret = Zeroizing::new([0u8; HPKE_NSECRET]);
    labeled_expand::<HkdfSha256>(
        &eae_prk,
        &kem_suite_id,
        b"shared_secret",
        kem_context,
        shared_secret.as_mut(),
    )?;
    Ok(shared_secret)
}

// ---------------------------------------------------------------------------
// KeySchedule (RFC 9180 §5.1, mode_base and mode_auth)
// ---------------------------------------------------------------------------

/// The HPKE modes this module implements (RFC 9180 §5, Table 1). The mode
/// byte opens `key_schedule_context`, so a Base-mode ciphertext never opens
/// in Auth mode, or the reverse.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HpkeMode {
    /// `mode_base`, `0x00`.
    Base,
    /// `mode_auth`, `0x02`. Only the P-256 suite has it.
    Auth,
}

impl HpkeMode {
    /// The RFC 9180 Table 1 mode byte.
    const fn byte(self) -> u8 {
        match self {
            Self::Base => 0x00,
            Self::Auth => 0x02,
        }
    }
}

/// AEAD material derived from `KeySchedule`, under the AEAD whose key is `K`.
struct KeyScheduleOutput<K: AeadKey> {
    key: Zeroizing<K>,
    base_nonce: Zeroizing<[u8; HPKE_AEAD_NONCE_LEN]>,
}

/// `key_schedule_context = mode || psk_id_hash || info_hash`
/// (RFC 9180 §5.1, `psk_id = ""`) under the suite `S`.
fn key_schedule_context<S: HpkeSuite>(mode: HpkeMode, info: &[u8]) -> Vec<u8> {
    // psk_id_hash = LabeledExtract("", "psk_id_hash", default_psk_id="")
    let psk_id_hash = labeled_extract::<S::Kdf>(b"", &S::HPKE_SUITE_ID, b"psk_id_hash", b"");
    // info_hash = LabeledExtract("", "info_hash", info)
    let info_hash = labeled_extract::<S::Kdf>(b"", &S::HPKE_SUITE_ID, b"info_hash", info);

    let mut ks_context = Vec::with_capacity(1 + psk_id_hash.len() + info_hash.len());
    ks_context.push(mode.byte());
    ks_context.extend_from_slice(&psk_id_hash);
    ks_context.extend_from_slice(&info_hash);
    ks_context
}

/// `secret = LabeledExtract(shared_secret, "secret", default_psk="")`
/// (RFC 9180 §5.1) under the suite `S`. The PSK is empty in both Base and
/// Auth mode, so the secret does not depend on the mode.
fn key_schedule_secret<S: HpkeSuite>(shared_secret: &[u8]) -> Zeroizing<Vec<u8>> {
    labeled_extract::<S::Kdf>(shared_secret, &S::HPKE_SUITE_ID, b"secret", b"")
}

/// RFC 9180 §5.1 `KeySchedule(mode, shared_secret, info, psk="", psk_id="")`
/// under the suite `S`.
///
/// Derives the AEAD `key` and `base_nonce`. [`key_schedule_export`] derives
/// the exporter secret, which only the MLS provider's export calls read.
fn key_schedule<S: HpkeSuite>(
    mode: HpkeMode,
    shared_secret: &[u8],
    info: &[u8],
) -> Result<KeyScheduleOutput<S::AeadKey>, HpkeError> {
    let ks_context = key_schedule_context::<S>(mode, info);
    let secret = key_schedule_secret::<S>(shared_secret);

    // key = LabeledExpand(secret, "key", key_schedule_context, Nk)
    let mut key = Zeroizing::new(S::AeadKey::ZERO);
    labeled_expand::<S::Kdf>(
        &secret,
        &S::HPKE_SUITE_ID,
        b"key",
        &ks_context,
        key.as_mut_bytes(),
    )?;

    // base_nonce = LabeledExpand(secret, "base_nonce", key_schedule_context, Nn)
    let mut base_nonce = Zeroizing::new([0u8; HPKE_AEAD_NONCE_LEN]);
    labeled_expand::<S::Kdf>(
        &secret,
        &S::HPKE_SUITE_ID,
        b"base_nonce",
        &ks_context,
        base_nonce.as_mut(),
    )?;

    Ok(KeyScheduleOutput { key, base_nonce })
}

/// RFC 9180 §5.1 `exporter_secret = LabeledExpand(secret, "exp",
/// key_schedule_context, Nh)` followed by §5.3 `Export(exporter_context, L)
/// = LabeledExpand(exporter_secret, "sec", exporter_context, L)`, under the
/// suite `S`, into `out` (`L = out.len()`).
///
/// MLS calls this through its crypto provider for an external join (RFC 9420
/// §8.3, `ExternalInit`); every other SCP use of HPKE seals and opens.
fn key_schedule_export<S: HpkeSuite>(
    mode: HpkeMode,
    shared_secret: &[u8],
    info: &[u8],
    exporter_context: &[u8],
    out: &mut [u8],
) -> Result<(), HpkeError> {
    let ks_context = key_schedule_context::<S>(mode, info);
    let secret = key_schedule_secret::<S>(shared_secret);
    // `secret` is the `Nh`-byte output of `Extract`, so its length is `Nh`.
    let mut exporter_secret = Zeroizing::new(vec![0u8; secret.len()]);
    labeled_expand::<S::Kdf>(
        &secret,
        &S::HPKE_SUITE_ID,
        b"exp",
        &ks_context,
        exporter_secret.as_mut_slice(),
    )?;
    labeled_expand::<S::Kdf>(
        &exporter_secret,
        &S::HPKE_SUITE_ID,
        b"sec",
        exporter_context,
        out,
    )
}

// ---------------------------------------------------------------------------
// AEAD (seq 0 only)
// ---------------------------------------------------------------------------

/// Seals `pt` at sequence number 0 (`nonce == base_nonce`).
fn aead_seal<K: AeadKey>(
    ks: &KeyScheduleOutput<K>,
    aad: &[u8],
    pt: &[u8],
) -> Result<Vec<u8>, HpkeError> {
    // seq 0: nonce = base_nonce XOR 0 = base_nonce. Hold the nonce in a
    // Zeroizing copy so it is not a bare unzeroed stack value.
    let nonce_bytes: Zeroizing<[u8; HPKE_AEAD_NONCE_LEN]> = Zeroizing::new(*ks.base_nonce);
    ks.key.seal(&nonce_bytes, aad, pt)
}

/// Opens `ct` at sequence number 0 (`nonce == base_nonce`).
fn aead_open<K: AeadKey>(
    ks: &KeyScheduleOutput<K>,
    aad: &[u8],
    ct: &[u8],
) -> Result<Vec<u8>, HpkeError> {
    let nonce_bytes: Zeroizing<[u8; HPKE_AEAD_NONCE_LEN]> = Zeroizing::new(*ks.base_nonce);
    ks.key.open(&nonce_bytes, aad, ct)
}
