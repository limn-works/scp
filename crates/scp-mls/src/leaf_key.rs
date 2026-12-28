//! The MLS leaf signing key of SCP's suite `0xF014`: a composite
//! `id-MLDSA87-ECDSA-P384-SHA512` key (`09-security-model.md` §9.5; ADR-073
//! decisions 10, 12 and 13).
//!
//! A [`LeafSigner`] holds the 32-byte seed the key derives from (§9.5 "Keys
//! from seeds") and the 2,689-byte public key. It derives the composite key
//! for each signature and drops it after, so the expanded key exists only while
//! it signs. The seed is the private key the provider's `sign` takes
//! ([`crate::crypto_provider::ScpMlsCrypto`]); the provider's
//! `signature_key_gen` refuses every scheme, so [`LeafSigner::generate`] is
//! the one way to make a leaf key.
//!
//! An MLS signature signs the RFC 9420 `SignContent` bytes with an empty
//! context string ([`SignatureContext::MlsSignContent`]), so a leaf key's MLS
//! signature never verifies as one of its §9.5.1 signatures.
//!
//! The type implements neither `Debug` output of its seed nor any accessor of
//! it outside this crate, and its seed wipes on drop.

use openmls::prelude::{SignaturePublicKey, SignatureScheme};
use openmls_traits::signatures::{Signer, SignerError};
use scp_crypto::composite::{self, CompositePublicKey, CompositeSignature};
use scp_crypto::seed::{CompositeSeed, SEED_LEN};
use scp_crypto::signature_context::SignatureContext;
use scp_protocol::context::governance::wire::LeafPreimage;
use zeroize::Zeroizing;

use crate::error::{MlsError, SignerDefect};

/// The TLS `SignatureScheme` of SCP's leaf keys, `0xFE14` (§9.5).
pub const LEAF_SIGNATURE_SCHEME: SignatureScheme = SignatureScheme::MLDSA87_ECDSA_P384;

/// Bytes of a leaf's `signature_key`: the composite public key (§9.5).
pub const LEAF_SIGNATURE_KEY_LEN: usize = composite::PUBLIC_KEY_LEN;

/// Bytes of a leaf key's private form: the composite seed (§9.5).
pub const LEAF_PRIVATE_KEY_LEN: usize = SEED_LEN;

/// An MLS leaf signing key: the composite seed and its public key.
#[derive(Clone)]
pub struct LeafSigner {
    seed: Zeroizing<[u8; SEED_LEN]>,
    public: Box<[u8; LEAF_SIGNATURE_KEY_LEN]>,
}

impl core::fmt::Debug for LeafSigner {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("LeafSigner")
            .field("public_len", &self.public.len())
            .finish_non_exhaustive()
    }
}

impl LeafSigner {
    /// Generates a leaf key from the operating system's random source.
    ///
    /// # Errors
    ///
    /// [`MlsError::InvalidSigner`] with [`SignerDefect::Seed`] when the
    /// random source fails.
    pub fn generate() -> Result<Self, MlsError> {
        let seed = CompositeSeed::generate()
            .map_err(|e| MlsError::InvalidSigner(SignerDefect::Seed(e)))?;
        Self::from_seed(&Zeroizing::new(*seed.as_bytes()))
    }

    /// Generates a leaf key for `scheme`, which must be
    /// [`LEAF_SIGNATURE_SCHEME`].
    ///
    /// # Errors
    ///
    /// [`MlsError::InvalidSigner`] with [`SignerDefect::WrongScheme`] for any
    /// other scheme, and the errors of [`Self::generate`].
    pub fn new(scheme: SignatureScheme) -> Result<Self, MlsError> {
        check_scheme(scheme)?;
        Self::generate()
    }

    /// Rebuilds a leaf key from its seed.
    ///
    /// # Errors
    ///
    /// [`MlsError::InvalidSigner`] with [`SignerDefect::Seed`] for the
    /// all-zero seed, and with [`SignerDefect::KeyPair`] when the seed derives
    /// no key (unreachable: every other seed derives one).
    pub fn from_seed(seed: &Zeroizing<[u8; SEED_LEN]>) -> Result<Self, MlsError> {
        let key = CompositeSeed::from_bytes(seed)
            .map_err(|e| MlsError::InvalidSigner(SignerDefect::Seed(e)))?
            .signing_key()
            .map_err(|e| MlsError::InvalidSigner(SignerDefect::KeyPair(e)))?;
        Ok(Self {
            seed: seed.clone(),
            public: Box::new(*key.public_key().as_bytes()),
        })
    }

    /// Rebuilds a leaf key from the private and public bytes a store or the
    /// provider returned, and checks that the seed derives `public`.
    ///
    /// # Errors
    ///
    /// [`MlsError::InvalidSigner`] with [`SignerDefect::WrongScheme`],
    /// [`SignerDefect::PrivateKeyLength`], [`SignerDefect::PublicKeyLength`],
    /// or [`SignerDefect::PublicKeyMismatch`] when the seed derives another
    /// public key.
    pub fn from_raw(
        scheme: SignatureScheme,
        private: &[u8],
        public: &[u8],
    ) -> Result<Self, MlsError> {
        check_scheme(scheme)?;
        let seed: [u8; SEED_LEN] = private
            .try_into()
            .map_err(|_| MlsError::InvalidSigner(SignerDefect::PrivateKeyLength(private.len())))?;
        let seed = Zeroizing::new(seed);
        if public.len() != LEAF_SIGNATURE_KEY_LEN {
            return Err(MlsError::InvalidSigner(SignerDefect::PublicKeyLength(
                public.len(),
            )));
        }
        let signer = Self::from_seed(&seed)?;
        if signer.public[..] != *public {
            return Err(MlsError::InvalidSigner(SignerDefect::PublicKeyMismatch));
        }
        Ok(signer)
    }

    /// The 2,689-byte composite public key, the leaf's `signature_key`.
    #[must_use]
    pub fn public(&self) -> &[u8; LEAF_SIGNATURE_KEY_LEN] {
        &self.public
    }

    /// The public key, copied.
    #[must_use]
    pub fn to_public_vec(&self) -> Vec<u8> {
        self.public.to_vec()
    }

    /// The public key as openmls's type.
    #[must_use]
    pub fn signature_public_key(&self) -> SignaturePublicKey {
        SignaturePublicKey::from(self.public.to_vec())
    }

    /// The scheme every leaf key signs under, [`LEAF_SIGNATURE_SCHEME`].
    #[must_use]
    pub const fn signature_scheme(&self) -> SignatureScheme {
        LEAF_SIGNATURE_SCHEME
    }

    /// Signs the whole §9.5.1 `preimage` of a governance proposal or vote
    /// under the context string `SCP-LEAF-SIGNATURE-V1` (`09-security-model.md`
    /// §9.5). A `LeafPreimage` comes only from a record's preimage, so the
    /// leaf key signs no bytes a caller chose under this context.
    ///
    /// # Errors
    ///
    /// [`MlsError::InvalidSigner`] when the seed is refused, and
    /// [`MlsError::LeafRecordSigning`] when it derives no key or the signer
    /// fails.
    pub(crate) fn sign_preimage(
        &self,
        preimage: &LeafPreimage,
    ) -> Result<CompositeSignature, MlsError> {
        let key = CompositeSeed::from_bytes(&self.seed)
            .map_err(|e| MlsError::InvalidSigner(SignerDefect::Seed(e)))?
            .signing_key()
            .map_err(MlsError::LeafRecordSigning)?;
        key.sign(preimage.as_bytes(), SignatureContext::Leaf)
            .map_err(MlsError::LeafRecordSigning)
    }

    /// The seed, for the snapshot encoding and the pseudonym derivation
    /// inside this crate.
    pub(crate) const fn seed(&self) -> &Zeroizing<[u8; SEED_LEN]> {
        &self.seed
    }
}

impl Signer for LeafSigner {
    fn sign(&self, payload: &[u8]) -> Result<Vec<u8>, SignerError> {
        sign_with_seed(&self.seed, payload)
    }

    fn signature_scheme(&self) -> SignatureScheme {
        LEAF_SIGNATURE_SCHEME
    }
}

/// Signs `payload` as an MLS-layer signature under the key `seed` derives.
pub(crate) fn sign_with_seed(
    seed: &Zeroizing<[u8; SEED_LEN]>,
    payload: &[u8],
) -> Result<Vec<u8>, SignerError> {
    let key = CompositeSeed::from_bytes(seed)
        .map_err(|_| SignerError::SigningError)?
        .signing_key()
        .map_err(|_| SignerError::SigningError)?;
    key.sign(payload, SignatureContext::MlsSignContent)
        .map(composite::CompositeSignature::into_bytes)
        .map_err(|_| SignerError::SigningError)
}

/// Verifies an MLS-layer signature under a leaf's `signature_key`: both
/// parts verify, the P-384 part is the one strict DER of a low-`s` pair, and
/// no byte follows it (§9.5).
pub(crate) fn verify_leaf_signature(
    public: &[u8],
    payload: &[u8],
    signature: &[u8],
) -> Result<(), composite::CompositeError> {
    let key = CompositePublicKey::from_bytes(public)?;
    composite::verify(&key, payload, SignatureContext::MlsSignContent, signature)
}

/// Refuses every scheme but [`LEAF_SIGNATURE_SCHEME`].
fn check_scheme(scheme: SignatureScheme) -> Result<(), MlsError> {
    if scheme == LEAF_SIGNATURE_SCHEME {
        Ok(())
    } else {
        Err(MlsError::InvalidSigner(SignerDefect::WrongScheme {
            expected: format!("{LEAF_SIGNATURE_SCHEME:?}"),
            got: format!("{scheme:?}"),
        }))
    }
}

/// The serialized form: the seed and the public key, read back by
/// [`LeafSigner::from_raw`], so a stored pair whose public key the seed does
/// not derive fails to decode.
#[derive(serde::Serialize, serde::Deserialize)]
struct LeafSignerForm {
    private: Zeroizing<Vec<u8>>,
    public: Vec<u8>,
}

impl LeafSigner {
    /// The `MessagePack` form a snapshot stores, written into a buffer sized
    /// to it first, so no reallocation frees a buffer that holds the seed
    /// unwiped.
    ///
    /// # Errors
    ///
    /// [`MlsError::Snapshot`] when the form cannot be written or outgrows the
    /// buffer.
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>, MlsError> {
        /// Counts the bytes written and keeps none.
        struct Count(usize);
        impl std::io::Write for Count {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0 += bytes.len();
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let encoding =
            |e: rmp_serde::encode::Error| MlsError::Snapshot(format!("leaf signer encoding: {e}"));
        let mut count = Count(0);
        rmp_serde::encode::write_named(&mut count, self).map_err(encoding)?;
        let mut out = Zeroizing::new(Vec::with_capacity(count.0));
        let capacity = out.capacity();
        rmp_serde::encode::write_named(&mut *out, self).map_err(encoding)?;
        if out.capacity() != capacity || out.len() != count.0 {
            return Err(MlsError::Snapshot(
                "leaf signer encoding outgrew its buffer".to_string(),
            ));
        }
        Ok(out)
    }

    /// Decodes the `MessagePack` form a snapshot stored, keeping the typed
    /// [`MlsError::InvalidSigner`] of a pair whose seed does not derive its
    /// public key.
    ///
    /// # Errors
    ///
    /// [`MlsError::Snapshot`] when the bytes are not the form, and the errors
    /// of [`Self::from_raw`].
    pub fn decode(bytes: &[u8]) -> Result<Self, MlsError> {
        let form: LeafSignerForm = rmp_serde::from_slice(bytes)
            .map_err(|e| MlsError::Snapshot(format!("leaf signer encoding: {e}")))?;
        Self::from_raw(LEAF_SIGNATURE_SCHEME, &form.private, &form.public)
    }
}

/// The stored form of a pair `seed` and `public`, whether or not the seed
/// derives `public`: a test's tampered signer.
#[cfg(test)]
pub(crate) fn encode_form(seed: &[u8], public: &[u8]) -> Vec<u8> {
    rmp_serde::to_vec_named(&LeafSignerForm {
        private: Zeroizing::new(seed.to_vec()),
        public: public.to_vec(),
    })
    .unwrap_or_default()
}

impl serde::Serialize for LeafSigner {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        LeafSignerForm {
            private: Zeroizing::new(self.seed.to_vec()),
            public: self.public.to_vec(),
        }
        .serialize(serializer)
    }
}

impl<'de> serde::Deserialize<'de> for LeafSigner {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let form = LeafSignerForm::deserialize(deserializer)?;
        Self::from_raw(LEAF_SIGNATURE_SCHEME, &form.private, &form.public)
            .map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests;
