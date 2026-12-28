//! The leaf attestation of `09-security-model.md` §9.5.2 as a leaf carries
//! it.
//!
//! It is the `KeyPackageAttestation` of §9.7.1 (ADR-066 decision 40):
//! preimage fields 1 to 5 read from the leaf, and the `0xFF03` body of
//! [`crate::keypackage_attestation::composite`].
//!
//! A [`LeafAttestation`] binds a leaf's four public keys to the identity the
//! leaf belongs to, names the role that signed it (`#active` on a member's
//! leaf, `#host` on a context leaf) and carries that signer's 2,689-byte
//! composite key, `active_key`, with its algorithm byte `0x01` at preimage
//! positions 7 and 8. Field 1 is the leaf credential's identifier, fields 2
//! and 3 the leaf's `signature_key` and `encryption_key`, field 4
//! `SHA-256(init_key)` on a `key_package` leaf and
//! `SHA-256(leaf_encryption_key)` on any other, and field 5 the leaf's
//! 1,665-byte `scp_wrapping_key` (`0xFF01`). The signer's composite key signs
//! the whole §9.5.1 preimage of the ten fields under
//! `"SCP-KEYPACKAGE-ATTESTATION-V1:"`, with no SHA-256 step (§9.5
//! "Composite signature"), under the context string of the role that
//! signed: `SCP-ACTIVE-SIGNATURE-V1` for `#active`, `SCP-HOST-SIGNATURE-V1`
//! for `#host`. The body is the 7,482 bytes §9.5.2 fixes for a `#active`
//! `key_package` leaf, and it repeats no key the leaf carries.

use openmls::prelude::{BasicCredential, Extension, LeafNode, UnknownExtension};
use scp_crypto::SignatureContext;
use scp_crypto::composite::{self, CompositePublicKey};
use scp_crypto::key_id::SigningAlgorithm;
use scp_crypto::mlkem1024p384::MlKem1024P384PublicKey;
use scp_crypto::signature_field::ScpSignature;
use scp_did::Identifier;
use scp_protocol::context::key_positions::{AttestedKey, LeafRole};

use crate::credential::LeafCredential;
use crate::keypackage_attestation::composite::{
    AttestedLeaf, CompositeAttestation, CompositeAttestationDecodeError, CompositeAttestationPart,
    CompositeAttestationVerifyError, InitKeyBinding, LeafSource, SignedFields, signing_preimage_of,
};
use crate::keypackage_attestation::{
    SCP_KEYPACKAGE_ATTESTATION_EXTENSION_TYPE, leaf_encryption_key, leaf_public_key,
};
use crate::wrapping_extension::{SCP_WRAPPING_KEY_EXTENSION_TYPE, WRAPPING_KEY_SIZE};

/// Bytes of the leaf `signature_key`, a composite public key (field 2).
const SIGNATURE_KEY_LEN: usize = crate::keypackage_attestation::LEAF_SIGNATURE_KEY_SIZE;

/// Bytes of an MLKEM1024-P384 public key (field 3).
const HPKE_KEY_LEN: usize = crate::keypackage_attestation::HPKE_PUBLIC_KEY_SIZE;

/// The `active_key_algorithm` byte (field 8), `0x01`,
/// `KEY_ALGORITHM_MLDSA87_ECDSA_P384` (§9.18.17): the only value that
/// decodes.
pub const ACTIVE_KEY_ALGORITHM: u8 = SigningAlgorithm::MlDsa87EcdsaP384Sha512.to_byte();

/// The `signing_key_id` text of a member's leaf (§9.5.2 field 6).
const ROLE_ACTIVE: &[u8] = b"#active";

/// The `signing_key_id` text of a context leaf (§9.5.2 field 6,
/// `05-contexts.md` §5.16.3).
const ROLE_HOST: &[u8] = b"#host";

/// The `signing_key_id` text a role encodes as.
pub(crate) const fn role_text(role: LeafRole) -> &'static [u8] {
    match role {
        LeafRole::Active => ROLE_ACTIVE,
        LeafRole::Host => ROLE_HOST,
    }
}

/// The context string the key of `role` signs and verifies an attestation
/// under (§9.5: "The context string names the kind of key that signs").
pub(crate) const fn role_context(role: LeafRole) -> SignatureContext {
    match role {
        LeafRole::Active => SignatureContext::Active,
        LeafRole::Host => SignatureContext::Host,
    }
}

/// The role a `signing_key_id` text names, or `None` for every text but
/// `#active` and `#host`. The comparison is byte-exact.
pub(crate) fn role_from_text(text: &[u8]) -> Option<LeafRole> {
    if text == ROLE_ACTIVE {
        Some(LeafRole::Active)
    } else if text == ROLE_HOST {
        Some(LeafRole::Host)
    } else {
        None
    }
}

/// The ten fields of §9.5.2 before they are signed: what a mint fills from
/// the leaf it built, signs, and turns into a [`LeafAttestation`] with
/// [`with_signature`](Self::with_signature).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnsignedLeafAttestation {
    /// Field 1: the attested identity, the leaf credential's identifier.
    pub identifier: Identifier,
    /// Field 2: the leaf `signature_key`, a composite public key (§9.5).
    pub leaf_signature_key: [u8; SIGNATURE_KEY_LEN],
    /// Field 3: the leaf's ratchet-tree `encryption_key`.
    pub leaf_encryption_key: [u8; HPKE_KEY_LEN],
    /// Field 4: `SHA-256(init_key)` on a `key_package` leaf, or
    /// `SHA-256(leaf_encryption_key)` on an `update` or `commit` leaf.
    pub init_key_binding: InitKeyBinding,
    /// Field 5: the value of the leaf's `scp_wrapping_key` (`0xFF01`)
    /// extension, a 1,665-byte MLKEM1024-P384 key.
    pub wrapping_key: MlKem1024P384PublicKey,
    /// Field 6: the role that signs.
    pub role: LeafRole,
    /// Field 7: the composite key that signs.
    pub active_key: CompositePublicKey,
    /// Field 9: Unix seconds.
    pub issued_at: u64,
    /// Field 10: Unix seconds.
    pub expires_at: u64,
}

impl UnsignedLeafAttestation {
    /// The §9.5.1 signing preimage: the separator and the ten fields. The
    /// key of [`role`](Self::role) signs these bytes whole under
    /// [`signing_context`](Self::signing_context).
    #[must_use]
    pub fn signing_preimage(&self) -> Vec<u8> {
        preimage(
            &self.identifier,
            &self.leaf_signature_key,
            &self.leaf_encryption_key,
            &self.wrapping_key,
            SignedFields {
                role: self.role,
                active_key: &self.active_key,
                issued_at: self.issued_at,
                expires_at: self.expires_at,
                init_key_binding: self.init_key_binding,
            },
        )
    }

    /// The context string the signature is made under: that of
    /// [`role`](Self::role) (§9.5).
    #[must_use]
    pub const fn signing_context(&self) -> SignatureContext {
        role_context(self.role)
    }

    /// The attestation with `signature` over
    /// [`signing_preimage`](Self::signing_preimage). It checks nothing;
    /// [`LeafAttestation::verify_signature`] does.
    #[must_use]
    pub fn with_signature(self, signature: ScpSignature) -> LeafAttestation {
        LeafAttestation {
            identifier: self.identifier,
            leaf_signature_key: self.leaf_signature_key,
            leaf_encryption_key: self.leaf_encryption_key,
            init_key_binding: self.init_key_binding,
            wrapping_key: self.wrapping_key,
            role: self.role,
            active_key: self.active_key,
            issued_at: self.issued_at,
            expires_at: self.expires_at,
            signature,
        }
    }
}

/// A leaf's attestation: preimage fields 1 to 5 as the leaf carries them,
/// the fields of its `0xFF03` body, and the composite signature over the
/// whole §9.5.1 preimage.
///
/// Field 8, `active_key_algorithm`, is always `0x01`
/// ([`ACTIVE_KEY_ALGORITHM`]): the body decoder refuses every other byte,
/// and `active_key` is a composite key by its type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeafAttestation {
    /// Field 1: the attested identity, the leaf credential's identifier.
    pub identifier: Identifier,
    /// Field 2: the leaf `signature_key`, a composite public key (§9.5).
    pub leaf_signature_key: [u8; SIGNATURE_KEY_LEN],
    /// Field 3: the leaf's ratchet-tree `encryption_key`, an MLKEM1024-P384
    /// key (RFC 9420 §7.2).
    pub leaf_encryption_key: [u8; HPKE_KEY_LEN],
    /// Field 4, by the body's `init_key_binding` byte.
    pub init_key_binding: InitKeyBinding,
    /// Field 5: the leaf's `scp_wrapping_key` (`0xFF01`) value (§9.16.1).
    pub wrapping_key: MlKem1024P384PublicKey,
    /// Field 6: the role that signed, `#active` or `#host`.
    pub role: LeafRole,
    /// Field 7: the 2,689-byte composite key that signed this attestation:
    /// the identity's `#active` key, or on a context leaf its leaf
    /// operator's host key.
    pub active_key: CompositePublicKey,
    /// Field 9: Unix seconds, the leaf's `Lifetime.not_before`; on an
    /// Update or Commit leaf, which has no `Lifetime`, the `not_before` the
    /// minting device's clock gave.
    pub issued_at: u64,
    /// Field 10: Unix seconds, the leaf's `Lifetime.not_after`; on an
    /// Update or Commit leaf, the `not_after` the minting device's clock
    /// gave.
    pub expires_at: u64,
    /// The signature field of the composite signature over
    /// [`signing_preimage`](Self::signing_preimage), under the context of
    /// [`role`](Self::role).
    pub signature: ScpSignature,
}

/// The part of a leaf, or of its `0xFF03` body, a decode error names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LeafAttestationField {
    /// Field 2, the leaf's `signature_key`.
    LeafSignatureKey,
    /// Field 3, the leaf's `encryption_key`.
    LeafEncryptionKey,
    /// Field 5, the leaf's `0xFF01` value.
    WrappingKey,
    /// The body's `signing_key_id`.
    Role,
    /// The body's `active_key`.
    ActiveKey,
    /// The body's `active_key_algorithm`.
    ActiveKeyAlgorithm,
    /// The body's `issued_at`.
    IssuedAt,
    /// The body's `expires_at`.
    ExpiresAt,
    /// The body's `init_key_binding`.
    InitKeyBinding,
    /// The body's `init_key_hash`.
    InitKeyHash,
    /// The body's signature field.
    Signature,
}

impl From<CompositeAttestationPart> for LeafAttestationField {
    fn from(part: CompositeAttestationPart) -> Self {
        match part {
            CompositeAttestationPart::Role => Self::Role,
            CompositeAttestationPart::ActiveKey => Self::ActiveKey,
            CompositeAttestationPart::ActiveKeyAlgorithm => Self::ActiveKeyAlgorithm,
            CompositeAttestationPart::IssuedAt => Self::IssuedAt,
            CompositeAttestationPart::ExpiresAt => Self::ExpiresAt,
            CompositeAttestationPart::InitKeyBinding => Self::InitKeyBinding,
            CompositeAttestationPart::InitKeyHash => Self::InitKeyHash,
            CompositeAttestationPart::Signature => Self::Signature,
        }
    }
}

/// Why a leaf's `0xFF03` attestation does not decode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum LeafAttestationDecodeError {
    /// The body ends inside `field`.
    #[error("leaf attestation body ends inside {field:?}")]
    Truncated {
        /// The part the body ends inside.
        field: LeafAttestationField,
    },
    /// Bytes follow the signature field.
    #[error("leaf attestation body has {extra} byte(s) after the signature")]
    TrailingBytes {
        /// How many bytes follow the signature field.
        extra: usize,
    },
    /// The body's `signing_key_id` is neither `#active` nor `#host`.
    #[error("leaf attestation signing_key_id is neither #active nor #host")]
    RoleUnknown,
    /// The body's `active_key` fails the composite key validation of §9.5.
    #[error("leaf attestation active_key is not a composite public key")]
    ActiveKeyInvalid,
    /// The body's `active_key_algorithm` is not `0x01`.
    #[error("leaf attestation active_key_algorithm {byte:#04x} is not 0x01")]
    AlgorithmUnsupported {
        /// The algorithm byte the body carries.
        byte: u8,
    },
    /// The body's `init_key_binding` is neither `0x00` nor `0x01`.
    #[error("leaf attestation init_key_binding {byte:#04x} is neither 0x00 nor 0x01")]
    BindingUnknown {
        /// The byte the body carries.
        byte: u8,
    },
    /// The signature field does not decode (§9.5 "The signature field"):
    /// its `len` is above 4,730 or its fill holds a nonzero byte.
    #[error("leaf attestation signature field does not decode")]
    SignatureField,
    /// The leaf's credential, which gives field 1, is not a
    /// [`LeafCredential`].
    #[error("the leaf's credential is not a leaf credential")]
    CredentialNotLeafCredential,
    /// The leaf carries no `0xFF01` extension, which gives field 5.
    #[error("the leaf carries no 0xFF01 wrapping key")]
    WrappingKeyAbsent,
    /// A key the leaf carries is not a key of its kind: the `signature_key`
    /// is not 2,689 bytes, or the `encryption_key` or the `0xFF01` value
    /// fails the MLKEM1024-P384 validation of §9.5.
    #[error("the leaf's {field:?} is not a public key of its kind")]
    InvalidKey {
        /// The field that holds no valid key.
        field: LeafAttestationField,
    },
}

impl From<CompositeAttestationDecodeError> for LeafAttestationDecodeError {
    fn from(error: CompositeAttestationDecodeError) -> Self {
        use CompositeAttestationDecodeError as C;
        match error {
            C::Truncated { part } => Self::Truncated { field: part.into() },
            C::TrailingBytes { extra } => Self::TrailingBytes { extra },
            C::RoleUnknown => Self::RoleUnknown,
            C::ActiveKeyInvalid => Self::ActiveKeyInvalid,
            C::AlgorithmUnsupported { byte } => Self::AlgorithmUnsupported { byte },
            C::BindingUnknown { byte } => Self::BindingUnknown { byte },
            C::SignatureField => Self::SignatureField,
        }
    }
}

/// The attestation's signature does not verify under its own `active_key`
/// over its signing preimage, in its role's context (§9.7.1 check 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("leaf attestation signature does not verify under its active_key")]
pub struct LeafSignatureInvalid;

/// The §9.5.2 preimage over fields 1, 2, 3 and 5 as typed here.
fn preimage(
    identifier: &Identifier,
    leaf_signature_key: &[u8; SIGNATURE_KEY_LEN],
    leaf_encryption_key: &[u8; HPKE_KEY_LEN],
    wrapping_key: &MlKem1024P384PublicKey,
    fields: SignedFields<'_>,
) -> Vec<u8> {
    let did = identifier.to_string();
    signing_preimage_of(
        &AttestedLeaf {
            did: &did,
            leaf_signature_key,
            leaf_encryption_key,
            wrapping_key: wrapping_key.as_bytes(),
        },
        fields,
    )
}

impl LeafAttestation {
    /// The body's signed fields.
    const fn signed_fields(&self) -> SignedFields<'_> {
        SignedFields {
            role: self.role,
            active_key: &self.active_key,
            issued_at: self.issued_at,
            expires_at: self.expires_at,
            init_key_binding: self.init_key_binding,
        }
    }

    /// The §9.5.1 signing preimage: the separator and the ten fields.
    #[must_use]
    pub fn signing_preimage(&self) -> Vec<u8> {
        preimage(
            &self.identifier,
            &self.leaf_signature_key,
            &self.leaf_encryption_key,
            &self.wrapping_key,
            self.signed_fields(),
        )
    }

    /// The `0xFF03` body this attestation travels as.
    #[must_use]
    pub fn body(&self) -> CompositeAttestation {
        CompositeAttestation {
            role: self.role,
            active_key: self.active_key.clone(),
            issued_at: self.issued_at,
            expires_at: self.expires_at,
            init_key_binding: self.init_key_binding,
            signature: self.signature.clone(),
        }
    }

    /// The `0xFF03` extension body (§9.5.2): 7,482 bytes for a `#active`
    /// `key_package` leaf.
    #[must_use]
    pub fn to_extension_body(&self) -> Vec<u8> {
        self.body().to_body()
    }

    /// The `Extension::Unknown(0xFF03, …)` that carries
    /// [`to_extension_body`](Self::to_extension_body) in a leaf.
    #[must_use]
    pub fn to_extension(&self) -> Extension {
        Extension::Unknown(
            SCP_KEYPACKAGE_ATTESTATION_EXTENSION_TYPE,
            UnknownExtension(self.to_extension_body()),
        )
    }

    /// Reads a leaf's attestation: its `0xFF03` body, then preimage fields 1
    /// to 5 from the leaf itself (§9.5.2 "A verifier rebuilds the preimage
    /// from these sources"). Returns `None` when the leaf carries no
    /// `0xFF03`.
    ///
    /// # Errors
    ///
    /// The [`LeafAttestationDecodeError`] of the body's first failing part,
    /// then of the leaf's credential, its two keys and its `0xFF01` value, in
    /// that order.
    pub fn extract(leaf: &LeafNode) -> Result<Option<Self>, LeafAttestationDecodeError> {
        use LeafAttestationDecodeError as E;
        use LeafAttestationField as F;
        let Some(extension) = leaf
            .extensions()
            .unknown(SCP_KEYPACKAGE_ATTESTATION_EXTENSION_TYPE)
        else {
            return Ok(None);
        };
        let body = CompositeAttestation::from_body(&extension.0)?;
        let credential = BasicCredential::try_from(leaf.credential().clone())
            .ok()
            .and_then(|basic| LeafCredential::from_bytes(basic.identity()).ok())
            .ok_or(E::CredentialNotLeafCredential)?;
        let leaf_signature_key = leaf_public_key::<SIGNATURE_KEY_LEN>(
            leaf.signature_key().as_slice(),
        )
        .map_err(|_| E::InvalidKey {
            field: F::LeafSignatureKey,
        })?;
        let leaf_encryption_key = leaf_encryption_key(leaf.encryption_key())
            .ok()
            .filter(|key| MlKem1024P384PublicKey::from_bytes(key).is_ok())
            .ok_or(E::InvalidKey {
                field: F::LeafEncryptionKey,
            })?;
        let wrapping = leaf
            .extensions()
            .unknown(SCP_WRAPPING_KEY_EXTENSION_TYPE)
            .ok_or(E::WrappingKeyAbsent)?;
        let wrapping_key = (wrapping.0.len() == WRAPPING_KEY_SIZE)
            .then(|| MlKem1024P384PublicKey::from_bytes(&wrapping.0).ok())
            .flatten()
            .ok_or(E::InvalidKey {
                field: F::WrappingKey,
            })?;
        Ok(Some(Self {
            identifier: credential.identifier,
            leaf_signature_key,
            leaf_encryption_key,
            init_key_binding: body.init_key_binding,
            wrapping_key,
            role: body.role,
            active_key: body.active_key,
            issued_at: body.issued_at,
            expires_at: body.expires_at,
            signature: body.signature,
        }))
    }

    /// Verifies the composite signature under the attestation's own
    /// `active_key` over the whole [`signing_preimage`](Self::signing_preimage),
    /// under the context string of its role (§9.7.1 check 3, §9.5). It
    /// decides nothing about whether `active_key` is current; the
    /// key-position checks decide that.
    ///
    /// # Errors
    ///
    /// [`LeafSignatureInvalid`] when either part of the signature fails, its
    /// P-384 part is not low-`s` strict DER, or it was made over other bytes
    /// or under another context.
    pub fn verify_signature(&self) -> Result<(), LeafSignatureInvalid> {
        composite::verify(
            &self.active_key,
            &self.signing_preimage(),
            role_context(self.role),
            self.signature.signature(),
        )
        .map_err(|_| LeafSignatureInvalid)
    }

    /// Runs the body's verifier ([`CompositeAttestation::verify`]) for this
    /// leaf at `source`: the binding byte, checks 7 and 8 on an Add, checks
    /// 11 and 12, then check 3.
    ///
    /// # Errors
    ///
    /// The [`CompositeAttestationVerifyError`] of the first check that
    /// fails.
    pub fn verify(&self, source: LeafSource<'_>) -> Result<(), CompositeAttestationVerifyError> {
        let did = self.identifier.to_string();
        self.body().verify(
            &AttestedLeaf {
                did: &did,
                leaf_signature_key: &self.leaf_signature_key,
                leaf_encryption_key: &self.leaf_encryption_key,
                wrapping_key: self.wrapping_key.as_bytes(),
            },
            source,
        )
    }

    /// The input SCP-402's leaf-standing and leaf-entry checks read: the
    /// attested identity, `active_key` and its algorithm byte.
    #[must_use]
    pub const fn attested_key(&self) -> AttestedKey<'_> {
        AttestedKey {
            identifier: &self.identifier,
            active_key: &self.active_key,
            active_key_algorithm: ACTIVE_KEY_ALGORITHM,
        }
    }
}

#[cfg(test)]
mod tests;
