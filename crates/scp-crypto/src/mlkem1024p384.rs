//! The hybrid KEM MLKEM1024-P384 (KEM ID `0x0051`) of draft-ietf-hpke-pq-05,
//! as draft-irtf-cfrg-concrete-hybrid-kems-04 §4.3 defines it
//! (`09-security-model.md` §9.5 "HPKE"; ADR-073 decision 3).
//!
//! The KEM combines ML-KEM-1024 (FIPS 203) with ECDH on P-384, so an attacker
//! who recorded a seal reads it only after breaking both. Its byte layout:
//!
//! - A private key is a [`SEED_LEN`] (32) byte seed. `SHAKE256(seed, 112)`
//!   expands it: bytes 0..64 are the ML-KEM-1024 `KeyGen_internal` input
//!   `d ‖ z`, and bytes 64..112 are the P-384 `RandomScalar` input, read
//!   big-endian (draft-irtf-cfrg-hybrid-kems-12 §5.1.1, concrete-04 §3.1.1).
//! - A public key is [`PUBLIC_KEY_LEN`] (1,665) bytes: the 1,568-byte ML-KEM-1024
//!   encapsulation key, then the 97-byte uncompressed SEC1 P-384 point.
//! - An encapsulated key `enc` is [`ENC_LEN`] (1,665) bytes: the 1,568-byte
//!   ML-KEM-1024 ciphertext, then the 97-byte ephemeral P-384 point.
//! - The shared secret is `SHA3-256(ss_PQ ‖ ss_T ‖ ct_T ‖ ek_T ‖
//!   "MLKEM1024-P384")`, 32 bytes, where `ss_T` is the 48-byte x-coordinate of
//!   the P-384 ECDH point (hybrid-kems-12 §5.1.3, concrete-04 §4.3).
//!
//! Validation (§9.5 "Key validation"): [`MlKem1024P384PublicKey::from_bytes`]
//! checks the length, the FIPS 203 §7.2 modulus check of the ML-KEM-1024 part,
//! and the P-384 part as a point; [`MlKem1024P384Enc::from_bytes`] checks the
//! length and the P-384 part. [`encapsulate`] and [`decapsulate`] take only
//! those types, so no unvalidated key or `enc` reaches the KEM.
//!
//! Every secret this module holds (the seed, its expansion, the ML-KEM-1024
//! decapsulation key, the P-384 scalars, both component shared secrets and the
//! combined one) sits in a type whose `Drop` wipes it, and a private key keeps
//! its seed, decapsulation key and scalar behind `Box`es, so moving a key
//! copies pointers. Building a key still leaves copies this module cannot
//! wipe: libcrux returns the ML-KEM-1024 key pair by value, and `p384` builds
//! the scalar on the stack before it is boxed, so a stack slot those values
//! passed through may keep its bytes until it is overwritten. The shared-secret
//! type implements neither `Debug` nor `Clone`.

use libcrux_ml_kem::mlkem1024::{
    self, MlKem1024Ciphertext, MlKem1024PrivateKey, MlKem1024PublicKey,
};
use rand_core::{OsRng, RngCore};
use zeroize::{Zeroize, Zeroizing};

use crate::p384::{
    P384Error, P384PublicKey, P384Scalar, SCALAR_LEN, UNCOMPRESSED_POINT_LEN, ecdh_p384,
};

/// The HPKE KEM ID of MLKEM1024-P384 (draft-ietf-hpke-pq-05).
pub const KEM_ID: u16 = 0x0051;

/// Length of an ML-KEM-1024 encapsulation key, the first part of a public key.
pub const MLKEM1024_ENCAPSULATION_KEY_LEN: usize = 1568;

/// Length of an ML-KEM-1024 ciphertext, the first part of `enc`.
pub const MLKEM1024_CIPHERTEXT_LEN: usize = 1568;

/// Length of a public key (§9.5).
pub const PUBLIC_KEY_LEN: usize = MLKEM1024_ENCAPSULATION_KEY_LEN + UNCOMPRESSED_POINT_LEN;

/// Length of an encapsulated key `enc` (§9.5).
pub const ENC_LEN: usize = MLKEM1024_CIPHERTEXT_LEN + UNCOMPRESSED_POINT_LEN;

/// Length of a private key, a seed (§9.5).
pub const SEED_LEN: usize = 32;

/// Length of the KEM's shared secret (§9.5).
pub const SHARED_SECRET_LEN: usize = 32;

// §9.5 fixes these sizes; the types (`[u8; PUBLIC_KEY_LEN]` and the rest)
// carry them, so a changed constant fails the build here.
const _: () = assert!(PUBLIC_KEY_LEN == 1665);
const _: () = assert!(ENC_LEN == 1665);
const _: () = assert!(SEED_LEN == 32);
const _: () = assert!(SHARED_SECRET_LEN == 32);

/// Length of the ML-KEM-1024 `KeyGen_internal` input `d ‖ z`.
const MLKEM_KEYGEN_LEN: usize = 64;

/// Length of `SHAKE256(seed)`: the ML-KEM-1024 input, then the P-384 scalar.
const EXPANDED_SEED_LEN: usize = MLKEM_KEYGEN_LEN + SCALAR_LEN;

/// Length of the ML-KEM-1024 encapsulation randomness `m`.
const MLKEM_ENCAPS_LEN: usize = 32;

/// Length of the encapsulation randomness: ML-KEM-1024's `m`, then the
/// ephemeral P-384 `RandomScalar` input (concrete-04 Appendix A).
const ENCAPS_RANDOMNESS_LEN: usize = MLKEM_ENCAPS_LEN + SCALAR_LEN;

/// The combiner label (concrete-04 §4.3).
const COMBINER_LABEL: &[u8; 14] = b"MLKEM1024-P384";

/// Length of the combiner input `ss_PQ ‖ ss_T ‖ ct_T ‖ ek_T ‖ label`.
const COMBINER_INPUT_LEN: usize =
    32 + SCALAR_LEN + 2 * UNCOMPRESSED_POINT_LEN + COMBINER_LABEL.len();

/// The bytes HPKE `DeriveKeyPair` appends to `ikm` before SHAKE256:
/// `"HPKE-v1" ‖ "KEM" ‖ I2OSP(0x0051, 2) ‖ I2OSP(13, 2) ‖ "DeriveKeyPair" ‖
/// I2OSP(32, 2)`, `SHAKE256.LabeledDerive(ikm, "DeriveKeyPair", "", 32)` of
/// draft-ietf-hpke-pq-05 §4 with an empty context.
const DERIVE_KEY_PAIR_SUFFIX: &[u8; 29] = b"HPKE-v1KEM\x00\x51\x00\x0dDeriveKeyPair\x00\x20";

/// How many times a randomized function draws before it gives up. One draw's
/// P-384 part falls outside `[1, n − 1]` with probability below 2^-190, so a
/// second failure means the random source is broken.
const DRAWS: usize = 4;

/// Errors from the KEM. Each variant names one rejected input or one failed
/// check, and none carries secret bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum KemError {
    /// A public key was not [`PUBLIC_KEY_LEN`] bytes.
    #[error("MLKEM1024-P384 public key must be {PUBLIC_KEY_LEN} bytes, got {0}")]
    PublicKeyLength(usize),
    /// The ML-KEM-1024 part of a public key failed the FIPS 203 §7.2 modulus
    /// check.
    #[error("MLKEM1024-P384 public key ML-KEM-1024 part fails the FIPS 203 modulus check")]
    MlKemModulusCheck,
    /// The P-384 part of a public key or of `enc` failed point validation.
    #[error("MLKEM1024-P384 P-384 part: {0}")]
    P384(P384Error),
    /// An encapsulated key was not [`ENC_LEN`] bytes.
    #[error("MLKEM1024-P384 enc must be {ENC_LEN} bytes, got {0}")]
    EncLength(usize),
    /// `DeriveKeyPair` input keying material was shorter than 32 bytes.
    #[error("DeriveKeyPair ikm must be at least {SEED_LEN} bytes, got {0}")]
    IkmTooShort(usize),
    /// A seed's P-384 `RandomScalar` input was zero or not below `n`, so the
    /// seed names no key (probability below 2^-190).
    #[error("MLKEM1024-P384 seed yields no P-384 scalar")]
    SeedRejected,
    /// The operating system's random source failed.
    #[error("operating system random source failed")]
    Randomness,
}

/// Writes `data` as lowercase hex.
fn write_hex(f: &mut core::fmt::Formatter<'_>, name: &str, data: &[u8]) -> core::fmt::Result {
    f.write_str(name)?;
    f.write_str("(")?;
    data.iter().try_for_each(|b| write!(f, "{b:02x}"))?;
    f.write_str(")")
}

/// A validated MLKEM1024-P384 public key.
///
/// It is 1,665 bytes, its ML-KEM-1024 part passes the FIPS 203 §7.2 modulus
/// check, and its P-384 part is an uncompressed point on the curve and not the
/// point at infinity.
#[derive(Clone)]
pub struct MlKem1024P384PublicKey {
    bytes: Box<[u8; PUBLIC_KEY_LEN]>,
    mlkem: Box<MlKem1024PublicKey>,
    p384: P384PublicKey,
}

impl PartialEq for MlKem1024P384PublicKey {
    fn eq(&self, other: &Self) -> bool {
        self.bytes == other.bytes
    }
}

impl Eq for MlKem1024P384PublicKey {}

/// Hashes the encoding, which determines the key.
impl core::hash::Hash for MlKem1024P384PublicKey {
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        self.bytes.hash(state);
    }
}

impl core::fmt::Debug for MlKem1024P384PublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write_hex(f, "MlKem1024P384PublicKey", self.bytes.as_slice())
    }
}

impl MlKem1024P384PublicKey {
    /// Decodes and validates a public key (§9.5: length, FIPS 203 §7.2, and
    /// the P-384 part as a point).
    ///
    /// # Errors
    ///
    /// [`KemError::PublicKeyLength`], [`KemError::MlKemModulusCheck`], or
    /// [`KemError::P384`] when the last 97 bytes do not lead with `0x04`, are
    /// off the curve, or encode the point at infinity.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, KemError> {
        let bytes: &[u8; PUBLIC_KEY_LEN] = bytes
            .try_into()
            .map_err(|_| KemError::PublicKeyLength(bytes.len()))?;
        let (mlkem_bytes, p384_bytes) = bytes.split_at(MLKEM1024_ENCAPSULATION_KEY_LEN);
        let mlkem_bytes: [u8; MLKEM1024_ENCAPSULATION_KEY_LEN] = mlkem_bytes
            .try_into()
            .map_err(|_| KemError::PublicKeyLength(bytes.len()))?;
        let mlkem = Box::new(MlKem1024PublicKey::from(mlkem_bytes));
        if !mlkem1024::validate_public_key(&mlkem) {
            return Err(KemError::MlKemModulusCheck);
        }
        // A 97-byte slice passes `from_sec1` only when it leads with `0x04`.
        let p384 = P384PublicKey::from_sec1(p384_bytes).map_err(KemError::P384)?;
        Ok(Self {
            bytes: Box::new(*bytes),
            mlkem,
            p384,
        })
    }

    /// The 1,665-byte encoding.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; PUBLIC_KEY_LEN] {
        &self.bytes
    }

    /// `ek_T`, the uncompressed P-384 point the combiner binds.
    fn group_part(&self) -> &[u8] {
        &self.bytes[MLKEM1024_ENCAPSULATION_KEY_LEN..]
    }
}

/// A validated encapsulated key `enc`.
///
/// It is 1,665 bytes, and its last 97 bytes are an uncompressed P-384 point on
/// the curve and not the point at infinity. The ML-KEM-1024 ciphertext needs no
/// check but its length (§9.5).
#[derive(Clone, PartialEq, Eq)]
pub struct MlKem1024P384Enc {
    bytes: Box<[u8; ENC_LEN]>,
    p384: P384PublicKey,
}

impl core::fmt::Debug for MlKem1024P384Enc {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write_hex(f, "MlKem1024P384Enc", self.bytes.as_slice())
    }
}

impl MlKem1024P384Enc {
    /// Decodes and validates an encapsulated key (§9.5: length, then the last
    /// 97 bytes as a P-384 point).
    ///
    /// # Errors
    ///
    /// [`KemError::EncLength`] or [`KemError::P384`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, KemError> {
        let bytes: &[u8; ENC_LEN] = bytes
            .try_into()
            .map_err(|_| KemError::EncLength(bytes.len()))?;
        let p384 =
            P384PublicKey::from_sec1(&bytes[MLKEM1024_CIPHERTEXT_LEN..]).map_err(KemError::P384)?;
        Ok(Self {
            bytes: Box::new(*bytes),
            p384,
        })
    }

    /// The 1,665-byte encoding.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; ENC_LEN] {
        &self.bytes
    }

    /// The ML-KEM-1024 ciphertext.
    fn ciphertext(&self) -> MlKem1024Ciphertext {
        let mut ct = [0u8; MLKEM1024_CIPHERTEXT_LEN];
        ct.copy_from_slice(&self.bytes[..MLKEM1024_CIPHERTEXT_LEN]);
        MlKem1024Ciphertext::from(ct)
    }

    /// `ct_T`, the ephemeral P-384 point the combiner binds.
    fn group_part(&self) -> &[u8] {
        &self.bytes[MLKEM1024_CIPHERTEXT_LEN..]
    }
}

/// The ML-KEM-1024 decapsulation key, wiped by this crate's own `Drop`.
///
/// libcrux-ml-kem 0.0.13 wipes `MlKem1024PrivateKey` in a `Drop` of its own,
/// gated `cfg(not(eurydice))`, and implements no `ZeroizeOnDrop`, so the
/// wipe SCP relies on is this one, which holds whatever libcrux does.
struct MlKemDecapsulationKey(MlKem1024PrivateKey);

impl MlKemDecapsulationKey {
    /// Overwrites every byte of the key with zero.
    fn wipe(&mut self) {
        self.0[0..].zeroize();
    }
}

impl Drop for MlKemDecapsulationKey {
    fn drop(&mut self) {
        self.wipe();
    }
}

/// An MLKEM1024-P384 private key: the 32-byte seed, the ML-KEM-1024
/// decapsulation key and the P-384 scalar it expands to, and the public key.
///
/// Each secret field is boxed in a type whose `Drop` wipes it: `Zeroizing`,
/// [`MlKemDecapsulationKey`], and `p384`'s signing key under `P384Scalar`. The
/// type implements neither `Debug`, `Clone` nor `Serialize`;
/// [`MlKem1024P384PrivateKey::seed`] is the one way its secret leaves it, for
/// custody storage.
pub struct MlKem1024P384PrivateKey {
    seed: Box<Zeroizing<[u8; SEED_LEN]>>,
    mlkem: Box<MlKemDecapsulationKey>,
    p384: Box<P384Scalar>,
    public: MlKem1024P384PublicKey,
}

impl MlKem1024P384PrivateKey {
    /// Generates a key from a seed drawn from the operating system, drawing
    /// again when the seed names no key.
    ///
    /// # Errors
    ///
    /// [`KemError::Randomness`] when the random source fails, or when [`DRAWS`]
    /// seeds in a row name no key.
    pub fn generate() -> Result<Self, KemError> {
        for _ in 0..DRAWS {
            let mut seed = Zeroizing::new([0u8; SEED_LEN]);
            OsRng
                .try_fill_bytes(seed.as_mut())
                .map_err(|_| KemError::Randomness)?;
            match Self::from_seed(&seed) {
                Err(KemError::SeedRejected) => {}
                other => return other,
            }
        }
        Err(KemError::Randomness)
    }

    /// Expands a seed into its key (hybrid-kems-12 §5.1.1 `expandDecapsKeyG`).
    ///
    /// # Errors
    ///
    /// [`KemError::SeedRejected`] when the seed's P-384 `RandomScalar` input is
    /// zero or not below `n` (concrete-04 §3.1.1 "Rejection sampling failed").
    pub fn from_seed(seed: &Zeroizing<[u8; SEED_LEN]>) -> Result<Self, KemError> {
        let mut expanded = Zeroizing::new([0u8; EXPANDED_SEED_LEN]);
        libcrux_sha3::shake256_ema(expanded.as_mut(), seed.as_ref());
        let mut scalar = Zeroizing::new([0u8; SCALAR_LEN]);
        scalar.copy_from_slice(&expanded[MLKEM_KEYGEN_LEN..]);
        let p384 = Box::new(P384Scalar::from_bytes(&scalar).map_err(|_| KemError::SeedRejected)?);
        let mut keygen = Zeroizing::new([0u8; MLKEM_KEYGEN_LEN]);
        keygen.copy_from_slice(&expanded[..MLKEM_KEYGEN_LEN]);
        // libcrux takes the input by value and wipes its own copy; `keygen`
        // wipes this one.
        let (mlkem, mlkem_public) = mlkem1024::generate_key_pair(*keygen).into_parts();
        let mut bytes = Box::new([0u8; PUBLIC_KEY_LEN]);
        bytes[..MLKEM1024_ENCAPSULATION_KEY_LEN].copy_from_slice(mlkem_public.as_slice());
        let p384_public = p384.public_key();
        bytes[MLKEM1024_ENCAPSULATION_KEY_LEN..].copy_from_slice(&p384_public.to_uncompressed());
        let mut boxed_seed = Box::new(Zeroizing::new([0u8; SEED_LEN]));
        boxed_seed.copy_from_slice(seed.as_ref());
        Ok(Self {
            seed: boxed_seed,
            mlkem: Box::new(MlKemDecapsulationKey(mlkem)),
            p384,
            public: MlKem1024P384PublicKey {
                bytes,
                mlkem: Box::new(mlkem_public),
                p384: p384_public,
            },
        })
    }

    /// The 32-byte seed, the form custody stores.
    #[must_use]
    pub fn seed(&self) -> &[u8; SEED_LEN] {
        &self.seed
    }

    /// The public key.
    #[must_use]
    pub fn public_key(&self) -> MlKem1024P384PublicKey {
        self.public.clone()
    }
}

/// The KEM's 32-byte shared secret, wiped on drop by its `Zeroizing` field.
/// It implements neither `Debug` nor `Clone`.
pub struct KemSharedSecret(Zeroizing<[u8; SHARED_SECRET_LEN]>);

impl KemSharedSecret {
    /// The shared secret of a decapsulation a custody performed outside this
    /// crate (a host keystore or hardware module that returns the KEM's
    /// `Decaps` output), for the HPKE custody open path (ADR-073 decision 7).
    ///
    /// The bytes are taken as given: a wrong secret fails later as an AEAD tag
    /// mismatch, never as an open that succeeds.
    #[must_use]
    pub const fn from_bytes(bytes: Zeroizing<[u8; SHARED_SECRET_LEN]>) -> Self {
        Self(bytes)
    }

    /// The 32 secret bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; SHARED_SECRET_LEN] {
        &self.0
    }
}

/// HPKE `DeriveKeyPair(ikm)` for KEM `0x0051`: `seed =
/// SHAKE256.LabeledDerive(ikm, "DeriveKeyPair", "", 32)` (draft-ietf-hpke-pq-05
/// §4), then [`MlKem1024P384PrivateKey::from_seed`].
///
/// # Errors
///
/// [`KemError::IkmTooShort`] when `ikm` is shorter than 32 bytes: the draft
/// says `ikm` SHOULD be at least `Nsk` bytes, and SCP refuses a shorter one.
/// [`KemError::SeedRejected`] when the derived seed names no key.
pub fn derive_key_pair(ikm: &[u8]) -> Result<MlKem1024P384PrivateKey, KemError> {
    if ikm.len() < SEED_LEN {
        return Err(KemError::IkmTooShort(ikm.len()));
    }
    let mut input = Zeroizing::new(Vec::with_capacity(ikm.len() + DERIVE_KEY_PAIR_SUFFIX.len()));
    input.extend_from_slice(ikm);
    input.extend_from_slice(DERIVE_KEY_PAIR_SUFFIX);
    let mut seed = Zeroizing::new([0u8; SEED_LEN]);
    libcrux_sha3::shake256_ema(seed.as_mut(), &input);
    MlKem1024P384PrivateKey::from_seed(&seed)
}

/// `Encap(pk)`: draws 80 bytes from the operating system and encapsulates a
/// fresh shared secret to `public_key`.
///
/// # Errors
///
/// [`KemError::Randomness`] when the random source fails, or when [`DRAWS`]
/// draws in a row give no ephemeral P-384 scalar.
pub fn encapsulate(
    public_key: &MlKem1024P384PublicKey,
) -> Result<(MlKem1024P384Enc, KemSharedSecret), KemError> {
    for _ in 0..DRAWS {
        let mut randomness = Zeroizing::new([0u8; ENCAPS_RANDOMNESS_LEN]);
        OsRng
            .try_fill_bytes(randomness.as_mut())
            .map_err(|_| KemError::Randomness)?;
        match encapsulate_with(public_key, &randomness) {
            Err(KemError::SeedRejected) => {}
            other => return other,
        }
    }
    Err(KemError::Randomness)
}

/// [`encapsulate`] with caller-supplied randomness: ML-KEM-1024's 32-byte `m`,
/// then the 48-byte ephemeral P-384 `RandomScalar` input (concrete-04
/// Appendix A `ikmE`), for known-answer tests.
///
/// Compiled only under `cfg(test)` or the `testing` feature, so no production
/// path encapsulates with chosen randomness.
///
/// # Errors
///
/// [`KemError::SeedRejected`] when the scalar input is zero or not below `n`.
#[cfg(any(test, feature = "testing"))]
pub fn encapsulate_derand(
    public_key: &MlKem1024P384PublicKey,
    randomness: &Zeroizing<[u8; 80]>,
) -> Result<(MlKem1024P384Enc, KemSharedSecret), KemError> {
    encapsulate_with(public_key, randomness)
}

/// The encapsulation both [`encapsulate`] and `encapsulate_derand` run.
fn encapsulate_with(
    public_key: &MlKem1024P384PublicKey,
    randomness: &Zeroizing<[u8; ENCAPS_RANDOMNESS_LEN]>,
) -> Result<(MlKem1024P384Enc, KemSharedSecret), KemError> {
    let mut scalar = Zeroizing::new([0u8; SCALAR_LEN]);
    scalar.copy_from_slice(&randomness[MLKEM_ENCAPS_LEN..]);
    let ephemeral = P384Scalar::from_bytes(&scalar).map_err(|_| KemError::SeedRejected)?;
    let mut m = Zeroizing::new([0u8; MLKEM_ENCAPS_LEN]);
    m.copy_from_slice(&randomness[..MLKEM_ENCAPS_LEN]);
    // libcrux takes `m` by value and wipes its own copy; `m` wipes this one.
    let (ciphertext, mlkem_secret) = mlkem1024::encapsulate(&public_key.mlkem, *m);
    let mlkem_secret = Zeroizing::new(mlkem_secret);
    let ephemeral_public = ephemeral.public_key();
    let group_secret = ecdh_p384(&ephemeral, &public_key.p384);
    let mut bytes = Box::new([0u8; ENC_LEN]);
    bytes[..MLKEM1024_CIPHERTEXT_LEN].copy_from_slice(ciphertext.as_slice());
    bytes[MLKEM1024_CIPHERTEXT_LEN..].copy_from_slice(&ephemeral_public.to_uncompressed());
    let enc = MlKem1024P384Enc {
        bytes,
        p384: ephemeral_public,
    };
    let shared = combine(
        &mlkem_secret,
        &group_secret,
        enc.group_part(),
        public_key.group_part(),
    );
    Ok((enc, shared))
}

/// `Decap(enc, sk)`: the KEM's shared secret.
///
/// ML-KEM-1024 decapsulation never fails (implicit rejection), and `enc` was
/// validated when it was decoded, so neither does this: a wrong key or a
/// tampered `enc` gives a different shared secret, which the AEAD above the
/// KEM then refuses.
#[must_use]
pub fn decapsulate(
    private_key: &MlKem1024P384PrivateKey,
    enc: &MlKem1024P384Enc,
) -> KemSharedSecret {
    let mlkem_secret = Zeroizing::new(mlkem1024::decapsulate(
        &private_key.mlkem.0,
        &enc.ciphertext(),
    ));
    let group_secret = ecdh_p384(&private_key.p384, &enc.p384);
    combine(
        &mlkem_secret,
        &group_secret,
        enc.group_part(),
        private_key.public.group_part(),
    )
}

/// `C2PRICombiner` (hybrid-kems-12 §5.1.3) with the concrete-04 §4.3 label:
/// `SHA3-256(ss_PQ ‖ ss_T ‖ ct_T ‖ ek_T ‖ "MLKEM1024-P384")`.
fn combine(
    mlkem_secret: &[u8; 32],
    group_secret: &[u8; SCALAR_LEN],
    group_ciphertext: &[u8],
    group_public: &[u8],
) -> KemSharedSecret {
    let mut input = Zeroizing::new([0u8; COMBINER_INPUT_LEN]);
    let parts: [&[u8]; 5] = [
        mlkem_secret,
        group_secret,
        group_ciphertext,
        group_public,
        COMBINER_LABEL,
    ];
    let mut at = 0;
    for part in parts {
        input[at..at + part.len()].copy_from_slice(part);
        at += part.len();
    }
    debug_assert_eq!(at, COMBINER_INPUT_LEN);
    let mut shared = Zeroizing::new([0u8; SHARED_SECRET_LEN]);
    libcrux_sha3::sha256_ema(shared.as_mut(), input.as_ref());
    KemSharedSecret(shared)
}

/// The draft-ietf-hpke-pq-05 Appendix A.6.1 known-answer vector.
///
/// The suite is MLKEM1024-P384, HKDF-SHA384 and AES-256-GCM in Base mode (JSON object 5 of
/// `https://raw.githubusercontent.com/hpkewg/hpke-pq/refs/heads/main/test-vectors.json`,
/// SHA-256 `35c59f4a0132e5631e50ac039d8ca3a72e99f5e92dfd94d45338d6ae243f613c`),
/// which spec 25 §25.43 prints as Vector 154. Each constant is the JSON field's
/// hex as published.
///
/// Compiled only under `cfg(test)` or the `testing` feature, which only
/// dev-dependencies enable, so no shipped build carries it.
#[cfg(any(test, feature = "testing"))]
pub mod testing {
    /// `ikmE`: the 80-byte encapsulation randomness: ML-KEM-1024's `m`, then the ephemeral P-384 scalar input.
    pub const IKM_E: &str = "a2aa5d3e682abee327d4d258e47fdf9b987efc96a15e1f11fd81413206d1ae2ab11e0d808cb65a680cf32b00eed796e02d149f3454974db3e1751cf2fc1916e0d887c307c18b28645809760d00d6191a";

    /// `ikmR`: the `DeriveKeyPair` input keying material.
    pub const IKM_R: &str = "14c036a5e3c4af452baccdcd62cf818f250607076c299636e5c8074b3c757df1";

    /// `skRm`: the recipient's 32-byte seed, `DeriveKeyPair(ikmR)`.
    pub const SK_RM: &str = "0ba4a1ff718a4444da0016d59f449e28d8abdeac107ee105e5ac0dc1e8219b37";

    /// `pkRm`: the recipient's 1,665-byte public key.
    pub const PK_RM: &str = "dd5407b4430e39f3416a6bc8e7d43b2a72c4f7480b1fd19e0c552af07b8f5bba626c2c462724600d3b1598a254fa287661f14d1cf53a08019cb352b7078b2e6da44afb80467bc58c0b016933941a386609b66c8fecb0802ed41559dbb80ea5773d3c446f60c103d121049722f7106658422b1a074ccac083e3503a70a259ad15358b49b08f7b6502125cae1c18f3e596e4318297b3634e5a57a1275b60499b6fe88372520f3ce62e90d36300c7395769227075a796943e9c257e213791a9fba955647167951bab3b8fd1a6baa6fca016ec51d59caed7bc45b77c1417ea1ae2662e96d2338cf5a81178071ea127891788511731dd450b60c125f3cb10a847b9e9558455608271a3b26ab3a996a697421441e28a4cc410c04b35379c04098f2415097481fb1c8a5e25392c56130e948c17d59bc0f01ac9353359ec6d5d19cbbe75589033717f797fb967c01877272d4509fb3c8259a13dc7d78eebb51c152bab162b5259f0a36e3c2f8468ac14c279b65929070546f3b572d2b84324943c227011c878533629c96a235b4d88b498c0bba890535f00c98c01b620e3c5b293014d2300f07b9d6c6a8e4c09c05532b5b4017099d1262f299f7b92663fbb074d115a29f7a7d56b366a6cc48c931b19d12cb6ea28487a0c27d0cd5df93349b8c5f8d5956196543e429d41f82d734c8dc5281d214c7b7ab32d9dba2c79b0007f229ad1b02e91c3ad1abc8d3ac16a9b951610d5293204522f4b049c77905115418ce571c1ac43906799a2898f901105efe93c5acca2fbc72fc61a96a13b6869931009da8b2f472914828908d85fd4806fb12a28b254b8f600c9b9a41ada526e41c8719ffa71a7638c1ed4b4d86972e6da7442d98a5a9b8c5dd69fa5dc5c76a11f2a439436c779b255604f2947205434cd8a155852864d009fc062623f5c89f3c381be153e0479b032240e1c762e67d81728993f14431c8b0b3d3bb9103cb0262ef34d02d9a3cef9bd25845a392320156784adb54df0691428d7b290827903abaa8fc009c57881a42c09dfa7bd9ec8c3e234b9f107ac00b42964266fd615b25bd906a1c762a9f7678b56af6b9598e9db1fd1573f6dd803885b3907a0c4d618a6337b29f37c8515509755e74e7364a6b32447cba852aa396ad9863a8d444aa39b519855bd8ef40488776c02997033a4a6ac9520d898972b7aa49edc50d4b9143197974b1b3e36668bccc0be1754a263ba63ada761aa852717050eec3b36a46835828569c527bae503725679654e652520c5369fb0b862174110d5b36cd5c91d78c6d49752efc5c10b8a6dd51ba20dbc384cc20a30308912644090c8726536a35c906a75247663798b94a3647de50caea55324825719f99d2b649e7d77be5e242a3227c89f4198da3c59e81c5f1b999e5601968ef5b1ca6574b2501c33383fbe92ad8ff5a2ba98b60428153b463ff32131c49b6272681dbe2299e8d292a163b903d7911dfc61afa104e01433c2ab322b884743d338be8272e11561e51a4d53d371daf430d41c997192ac2c27197385cd5a373bfc3ca8d6db042e16076afa6ac31abceea7bff73915c42acb25077405438ba8989ccd44b05d4043f8a3217b05bf899c8651bcc740ba9a678c6b9bc9313bc21a8a38205e079d1051a6bf1071f6a0a38f3a0db88a7c9415cd5af72c3dd247bd20b14ea0a1d988816f101e302c9bf3918839e68a4f19c621e446940305c0567dbb2c8f6fb0257d09727e164a021b562a1bc2cde1b064dac144ba4f84f14ebee5999db03b2d892d629c134fca1457b851b1891f055437caeba081814b029672b21c9a4283384bc93a8579ca5eb99067d84c0e10c3b5bc1d7311829f95458a0b40e52681b1c262112b6c7f374ea86978359c096dfcafaf097d520b10c021c2d0e0ab9dd8570d9b3f884448379367caabbbe924478f72b0470c7c1ed956fe4b791db29ac9b6b905a8aac1b904fff757fddb27348932a6560f4b776c2a74510b11379800b538b27114715273f43f9f7acb63b3addf301966591b963979028449cef3802269c8f94282364546ce91957b509c5f5696cfa49bb1eacae0219c963b802b35986a0b857c0144a9d1cab7d29d851970bda11b2c86811023b216d4930ca94f97d80b7b65a0cb7a9ada2b37bde4355c5b65c5ec15b1eb61530b04566a4299e91afbef01cc121f19ab90b705b5bf2e57373c16c68604a70238ee7c3f7e7d364957e5f4e32fa6747c811fb22b7efde99966fd0da372510c6e1fce1b25ce287707e5b3b0a2384e884cc6a3ac281fa6f5705d09ef0a823bfed3af81d8e5a38bb914d2269de2a4e47a1d7cdc6d85cbc009ea787f2eefed4b";

    /// `enc`: the 1,665-byte encapsulated key.
    pub const ENC: &str = "6252bc46bca0a8fea250a751deef5ebcd053d86881cab58afe159028253fa5bed2fb7eca382831b2e9a0714629521466d6092509a0892e93d927d177c9b0ccfe66e2fa44f2f1426ce7148cab999bcdae2e3db25ced0d669c078772346cdf7b12fca942f5ea27ab175e74b861d1aac098384e848537627d21b64f460e008b8c5a15c6811c892d49a053f8a1c06a8b1960b4650a8c7f91ecaf50079e34e2aeb1bb45935cd4b578cb7a2578b2cd4215f803a02353d9bc83f096e2982b41e9e089d158b4dade7959915d2ae7b66c9ec4aa9f5f85faa62a8d4cedaace187eef5da43ff523b4de139cfb7ee3edda8d2e45af7b591646920836ac97d83067a5f3ccc9bdf6b10958b2542a600dd5e27d51d3a3179aa82260b272f3580bd76c19d6c7f9960a04d72197904800a35234b84c50c142e68ddccc5a89dcb94491a1f03981bc1c4d033f48fb18b4da14bdfb64b4e2e9985f21d634e3a4a88ca9f2782a2f11c79632e23139b2c26d16de006c211f09493a7985e5eac0952a65449ecb84c2d0b7c7ee27c5c127851b9b8061f8f9c64d6e98650bbe7321a2fad69fa6ced8adffdad8f40dbd7122406211c09957d37eeab1721200abf815e66b0afa5d2986f66afa9b80bfcd0bbdd6b848a19486f5a2daff4793b54d0a1ab99593977dbf561959919978f21d6b924fc19cdd54572b72f1f6fb4f765501b955dc833bf627684f367e0bb02232ef428bd3aaa20aaebf36861432f6b1eaa022f5db22566d0065cc78f2059f777ded29c2f7218c8995a988fc81af98b9d97551efef39b72b84cab58154c903ff724959d286d8159d1a0aee218ede82edb148286f7ff8fc8ec4a8fb48fe912851a3a677f6c27529edb36d811402a9e5658aade9e91df8c13765e41aca064b14397613426dfb51f7971c29d8d688233a4e3a1e6e1c96e1c1ec39b4d2c0fbc5258e1f363ce11c803183e4af52777ec4750dde7d499f4d8e1a69f78af8e3c2e75bb8de85376ab29d7f3da499a8480196258436386151b57252d104a061112721b73ce1f2f5bb0334fd417d88bab0fdac368f46b2db22330adb6cd8e747dc14eff8cef6353c94f9525f6d0c1d32ec20b7ec624ad8df4b5e82b72375bee995fad8c9694e765e2c5ff3d97e9cddf8848618bf08c7680f1a9f2cef663f81ad95f8aca6855f8aec99157ce9758883877326d08d75872a549f524cc5abadc3b007f9ad37072376e97f7c7997b1548dcef72ebb751251a1f499c6d79bd4a6ce83331d449aff880e19473fea5ec9387ff984f24d56a7dd58426af98203506a7d7e8c00399144e91d9283e4cda4c3d7b7baa58bd7b58028101e57ef0410eb6bdf15aaad25949f0e4e3610655197a6b6a6d9941109828299c567cb68bd18e2359552959bea6ac6d51c181caf35b0f5fa0a6b075c3309bb06ff3bf36c6110241be25bb26b5c36b74059fb0c72a0af36e65e8ea7cd4836f79931fa72b0606941a7f1474cab150b90ef2f7bd69b994e128177f387e6963dd7d5c15899230163b743cda48777fe95d64d5a61278e2375e77a556e0ee52ef944e36a141123d6d03ba39db4481db40a545aa14b91bb14663d717f93d2db3fbf838c4dfda0ad866b652a1f2dba6becb1f856e1583305447824396bd2c8eb7ad02c86c9779aec904e85732141bef525fe5c271ccb655e7dbc5f82327971905e9e8c52bbddac260500a8e7667e2069947da3d62405fa357a0a96a937fd6b6ab9b0fc52fec997e63819fb1666db67429fc2971f8aa53ff690877fe1b4c334a82c416822cfd06e2eb783e7bc20a76c6596990b12f06e3a597764e2ca85b14f511e63eee821338d80451d714dc8fb2f3cc9a5077553f121ae5edc0ac2e37f70e6454bc5bc3582b4da9872fddde5a0abc3f981fb5af044a78ec102827bccdca891218faeb27b0ccde8fb71f0b32dda854f737dfb7811c386c7d833d3bc81952b83b964dd61464477fb50f86ff5eb5b6f3929928ab7cdec9974cfb97086fdf21ae4fd0d137ccb825d45584b5cadaac383abd8d8d7b97229aea44e0985db277fc8c38bc93b520dfb197e5a9106c48e903c2120e12a710261db45a17d41342a4053ce23b80fdfd90278dc64e0f6dc794d3740b34a28041f00a5b70e3c1dcc6e60944fd1cf6dbad0907c55b5501cea7acbce32c02066dab5a7f3bc2c2c237689b0299e18269df7252eab5e543ab03a777faef62f04d1b38e73e0254b09c72a40c7a1e073dc3725a32f5d9de0e9de45d907b4cba48c3e078b4dcd78668b3ebd5c67b1682aa5beaed5e02473d713ff3181acd63c98fde2f301e53c92b751c7dae053d7914f5c0c4633c0b16377c47fe22c64ec4bae84";

    /// `shared_secret`: the KEM's 32-byte shared secret.
    pub const SHARED_SECRET: &str =
        "226311ca7023793ede9bd9503137298e036add770ea5a6c46efbd17e2c1a0855";

    /// `info`: the 40-byte HPKE `info`, as the JSON field holds it.
    pub const INFO: &str =
        "34663634363532303666366532303631323034373732363536333639363136653230353537323665";

    /// `key`: the AES-256-GCM key of the Base-mode key schedule.
    pub const KEY: &str = "26143789a8c64c529d174ee0a614460bdefdcb82dfae5eb82821deb7bab61dc8";

    /// `base_nonce`: the 12-byte `base_nonce`.
    pub const BASE_NONCE: &str = "b0dc993388b766c96e7a8267";

    /// `encryptions[0].aad`: the AAD of encryption 0, at sequence number 0.
    pub const AAD_0: &str = "436f756e742d30";

    /// `encryptions[0].pt`: the 58-byte plaintext of encryption 0.
    pub const PT_0: &str = "34323635363137353734373932303639373332303734373237353734363832633230373437323735373436383230363236353631373537343739";

    /// `encryptions[0].ct`: the 74-byte ciphertext and tag of encryption 0.
    pub const CT_0: &str = "1af5c6176d191f913bb9a39ae6af2c5847d5effca2d794242de5464ef287bfd6d5f6735bab1b42b3d29a6b131a91b180b04dbf6afc395bdc35f2b8558db9c62ce54c81872b42d222459a";

    /// Decodes a lowercase hex constant.
    ///
    /// # Errors
    ///
    /// [`HexError`] when the string has odd length or a non-hex character.
    pub fn hex_bytes(hex: &str) -> Result<Vec<u8>, HexError> {
        if !hex.len().is_multiple_of(2) {
            return Err(HexError);
        }
        hex.as_bytes()
            .chunks(2)
            .map(|pair| {
                let text = core::str::from_utf8(pair).map_err(|_| HexError)?;
                u8::from_str_radix(text, 16).map_err(|_| HexError)
            })
            .collect()
    }

    /// Decodes a lowercase hex constant of exactly `N` bytes.
    ///
    /// # Errors
    ///
    /// [`HexError`] when the string is not the hex of `N` bytes.
    pub fn hex_array<const N: usize>(hex: &str) -> Result<[u8; N], HexError> {
        hex_bytes(hex)?.try_into().map_err(|_| HexError)
    }

    /// A vector constant that is not the hex its name promises.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
    #[error("vector constant is not valid hex of the expected length")]
    pub struct HexError;
}

#[cfg(test)]
mod tests {
    use super::testing::{self as a61, hex_array, hex_bytes};
    use super::*;

    type BoxError = Box<dyn std::error::Error>;
    type TestResult = Result<(), BoxError>;

    /// Compares two secrets without printing either, so a failed assertion
    /// shows no secret byte.
    fn same(a: &[u8], b: &[u8]) -> bool {
        a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
    }

    /// draft-ietf-hpke-pq-05 Appendix A.6.1: `DeriveKeyPair(ikmR)` gives the
    /// published `skRm` seed.
    #[test]
    fn a61_derive_key_pair() -> TestResult {
        let key = derive_key_pair(&hex_bytes(a61::IKM_R)?)?;
        assert!(
            same(key.seed(), &hex_array::<32>(a61::SK_RM)?),
            "seed differs"
        );
        Ok(())
    }

    /// A.6.1: the seed `skRm` expands to the published `pkRm`.
    #[test]
    fn a61_public_key() -> TestResult {
        let key = MlKem1024P384PrivateKey::from_seed(&Zeroizing::new(hex_array(a61::SK_RM)?))?;
        assert_eq!(
            key.public_key().as_bytes().as_slice(),
            hex_bytes(a61::PK_RM)?
        );
        assert_eq!(
            MlKem1024P384PublicKey::from_bytes(&hex_bytes(a61::PK_RM)?)?,
            key.public_key()
        );
        Ok(())
    }

    /// A.6.1: encapsulation to `pkRm` with `ikmE` gives the published `enc`
    /// and `shared_secret`.
    #[test]
    fn a61_encap() -> TestResult {
        let public = MlKem1024P384PublicKey::from_bytes(&hex_bytes(a61::PK_RM)?)?;
        let (enc, shared) = encapsulate_derand(&public, &Zeroizing::new(hex_array(a61::IKM_E)?))?;
        assert_eq!(enc.as_bytes().as_slice(), hex_bytes(a61::ENC)?);
        assert!(
            same(shared.as_bytes(), &hex_array::<32>(a61::SHARED_SECRET)?),
            "shared secret differs"
        );
        Ok(())
    }

    /// A.6.1: decapsulation of the published `enc` under `skRm` gives the
    /// published `shared_secret`.
    #[test]
    fn a61_decap() -> TestResult {
        let key = MlKem1024P384PrivateKey::from_seed(&Zeroizing::new(hex_array(a61::SK_RM)?))?;
        let enc = MlKem1024P384Enc::from_bytes(&hex_bytes(a61::ENC)?)?;
        assert!(
            same(
                decapsulate(&key, &enc).as_bytes(),
                &hex_array::<32>(a61::SHARED_SECRET)?
            ),
            "shared secret differs"
        );
        Ok(())
    }

    /// PQ-004 criterion 1: decapsulation recovers what encapsulation produced,
    /// and another key does not. The types fix the sizes (`[u8; 1665]`,
    /// `[u8; 32]`), the constants below assert them at compile time, and the
    /// A.6.1 tests compare the 1,665-byte `pkRm` and `enc` byte for byte.
    #[test]
    fn sizes_match_section_9_5() -> TestResult {
        let key = MlKem1024P384PrivateKey::generate()?;
        let public = key.public_key();
        let (enc, sent) = encapsulate(&public)?;
        let received = decapsulate(&key, &enc);
        assert!(
            same(sent.as_bytes(), received.as_bytes()),
            "shared secrets differ"
        );
        let other = MlKem1024P384PrivateKey::generate()?;
        assert!(
            !same(decapsulate(&other, &enc).as_bytes(), sent.as_bytes()),
            "another key decapsulated the same secret"
        );
        Ok(())
    }

    /// PQ-004 criterion 3: a public key of another length is refused.
    #[test]
    fn pk_rejects_length() -> TestResult {
        let bytes = hex_bytes(a61::PK_RM)?;
        for len in [PUBLIC_KEY_LEN - 1, PUBLIC_KEY_LEN + 1] {
            let mut resized = bytes.clone();
            resized.resize(len, 0x00);
            assert_eq!(
                MlKem1024P384PublicKey::from_bytes(&resized),
                Err(KemError::PublicKeyLength(len))
            );
        }
        Ok(())
    }

    /// PQ-004 criterion 3: an ML-KEM-1024 part whose first 12-bit coefficient
    /// is 4,095, at or above q = 3,329, fails the FIPS 203 §7.2 modulus check.
    #[test]
    fn pk_rejects_modulus() -> TestResult {
        let mut bytes = hex_bytes(a61::PK_RM)?;
        *bytes.get_mut(0).ok_or("short")? = 0xff;
        *bytes.get_mut(1).ok_or("short")? |= 0x0f;
        assert_eq!(
            MlKem1024P384PublicKey::from_bytes(&bytes),
            Err(KemError::MlKemModulusCheck)
        );
        Ok(())
    }

    /// PQ-004 criterion 3: a P-384 part off the curve is refused.
    #[test]
    fn pk_rejects_p384_off_curve() -> TestResult {
        let mut bytes = hex_bytes(a61::PK_RM)?;
        *bytes.last_mut().ok_or("short")? ^= 0x01;
        assert_eq!(
            MlKem1024P384PublicKey::from_bytes(&bytes),
            Err(KemError::P384(P384Error::PointNotOnCurve))
        );
        Ok(())
    }

    /// PQ-004 criterion 3: a P-384 part not led by `0x04` is refused.
    #[test]
    fn pk_rejects_p384_prefix() -> TestResult {
        for prefix in [0x02, 0x03, 0x00] {
            let mut bytes = hex_bytes(a61::PK_RM)?;
            *bytes
                .get_mut(MLKEM1024_ENCAPSULATION_KEY_LEN)
                .ok_or("short")? = prefix;
            assert_eq!(
                MlKem1024P384PublicKey::from_bytes(&bytes),
                Err(KemError::P384(P384Error::InvalidPointPrefix {
                    len: UNCOMPRESSED_POINT_LEN,
                    prefix
                }))
            );
        }
        Ok(())
    }

    /// PQ-004 criterion 4, at the KEM: an `enc` of another length, or whose
    /// P-384 part is off the curve or not led by `0x04`, is refused.
    #[test]
    fn enc_rejects_length_and_p384_part() -> TestResult {
        let bytes = hex_bytes(a61::ENC)?;
        for len in [ENC_LEN - 1, ENC_LEN + 1] {
            let mut resized = bytes.clone();
            resized.resize(len, 0x00);
            assert_eq!(
                MlKem1024P384Enc::from_bytes(&resized),
                Err(KemError::EncLength(len))
            );
        }
        let mut off_curve = bytes.clone();
        *off_curve.last_mut().ok_or("short")? ^= 0x01;
        assert_eq!(
            MlKem1024P384Enc::from_bytes(&off_curve),
            Err(KemError::P384(P384Error::PointNotOnCurve))
        );
        let mut prefix = bytes;
        *prefix.get_mut(MLKEM1024_CIPHERTEXT_LEN).ok_or("short")? = 0x03;
        assert_eq!(
            MlKem1024P384Enc::from_bytes(&prefix),
            Err(KemError::P384(P384Error::InvalidPointPrefix {
                len: UNCOMPRESSED_POINT_LEN,
                prefix: 0x03
            }))
        );
        Ok(())
    }

    /// `DeriveKeyPair` refuses an `ikm` shorter than 32 bytes, and a seed whose
    /// P-384 input is out of range is refused by the encapsulation that would
    /// use it.
    #[test]
    fn refuses_short_ikm_and_out_of_range_scalars() -> TestResult {
        assert_eq!(
            derive_key_pair(&[0u8; 31]).err(),
            Some(KemError::IkmTooShort(31))
        );
        derive_key_pair(&[0u8; 32])?;
        let public = MlKem1024P384PublicKey::from_bytes(&hex_bytes(a61::PK_RM)?)?;
        for scalar in [[0x00; SCALAR_LEN], [0xff; SCALAR_LEN]] {
            let mut randomness = Zeroizing::new([0x11u8; 80]);
            randomness[MLKEM_ENCAPS_LEN..].copy_from_slice(&scalar);
            assert_eq!(
                encapsulate_derand(&public, &randomness).err(),
                Some(KemError::SeedRejected)
            );
        }
        Ok(())
    }

    fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}

    /// Every secret field's own type wipes it on drop. No local type claims
    /// the marker: each line names a library type, so it fails when the field
    /// changes to a type that does not wipe.
    #[test]
    fn secret_field_types_zeroize_on_drop() {
        // The seed field and `KemSharedSecret`'s field: fails if either
        // becomes a plain `[u8; 32]`.
        assert_zeroize_on_drop::<Zeroizing<[u8; SEED_LEN]>>();
        assert_zeroize_on_drop::<Zeroizing<[u8; SHARED_SECRET_LEN]>>();
        // `P384Scalar`'s one field: fails if p384 drops `ZeroizeOnDrop` from
        // its signing key or the scalar moves to a type without it.
        assert_zeroize_on_drop::<::p384::ecdsa::SigningKey>();
    }

    /// `MlKemDecapsulationKey`'s `Drop` wipes every byte of the ML-KEM-1024
    /// key: fails if `wipe` skips a byte or `Drop` stops calling it.
    #[test]
    fn decapsulation_key_wipe_clears_every_byte() {
        // A fixed non-secret fill, so the test holds no real key.
        let mut key = MlKemDecapsulationKey(MlKem1024PrivateKey::from([0x5a; 3168]));
        key.wipe();
        assert!(
            key.0.as_slice().iter().all(|b| *b == 0),
            "wipe left a nonzero byte"
        );
    }

    /// `KemSharedSecret::from_bytes` keeps the bytes it is given, as a custody
    /// decapsulation outside this crate hands them over.
    #[test]
    fn shared_secret_from_bytes_keeps_its_bytes() -> TestResult {
        let bytes = hex_array::<SHARED_SECRET_LEN>(a61::SHARED_SECRET)?;
        let secret = KemSharedSecret::from_bytes(Zeroizing::new(bytes));
        assert!(same(secret.as_bytes(), &bytes), "bytes differ");
        Ok(())
    }
}
