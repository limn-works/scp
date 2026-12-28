//! The composite `KeyPackageAttestation` (`09-security-model.md` §9.5.2,
//! §9.7.1): its ten-field preimage, its 7,482-byte `0xFF03` body and its
//! verifier.
//!
//! The body carries only what the leaf or `KeyPackage` does not: the role,
//! the composite `active_key` that signed, its algorithm byte, the two
//! timestamps, the `init_key_binding` byte with its optional
//! `init_key_hash`, and the 4,732-byte signature field. A verifier takes
//! preimage fields 1 to 5 from the object that holds the body
//! ([`AttestedLeaf`]), so the body repeats no key the leaf carries. Field 4
//! of the preimage is `SHA-256(init_key)`.
//!
//! The signature covers the whole preimage, with no SHA-256 step
//! (§9.5 "a signature over a §9.5.1 structure signs the whole preimage";
//! ADR-073 decision 12), so this module computes no digest of it.
//!
//! This module is the codec and the verifier. The mints of
//! [`crate::attested_mint`] carry this body, through
//! [`crate::leaf_attestation::LeafAttestation`], which reads fields 1 to 5
//! from its leaf. Those mints and the check-set of [`crate::leaf_checks`]
//! have no production caller: the runtime's `KeyPackage` mint and verifier
//! keep the eight-field form of the parent module until SCP-406 swaps them.

// Stub — see SCP-406

use scp_crypto::SignatureContext;
use scp_crypto::composite::{self, CompositePublicKey, PUBLIC_KEY_LEN};
use scp_crypto::key_id::SigningAlgorithm;
use scp_crypto::signature_field::{SCP_SIGNATURE_BYTES, ScpSignature};
use scp_protocol::context::key_positions::LeafRole;
use scp_protocol::crypto::hpke::mlkem1024p384::PUBLIC_KEY_LEN as HPKE_PUBLIC_KEY_LEN;
use sha2::{Digest as _, Sha256};

use super::{MAX_KEYPACKAGE_ATTESTATION_LIFETIME, SCP_KEYPACKAGE_ATTESTATION_DOMAIN};
use crate::leaf_attestation::{role_from_text, role_text};

/// Bytes of `init_key_hash`, and of preimage field 4.
pub const INIT_KEY_HASH_LEN: usize = 32;

/// The `active_key_algorithm` byte, `0x01` (§9.18.17): the composite.
const ACTIVE_KEY_ALGORITHM: u8 = SigningAlgorithm::MlDsa87EcdsaP384Sha512.to_byte();

/// The `init_key_binding` byte of a `key_package` leaf.
const BINDING_KEY_PACKAGE: u8 = 0x01;

/// The `init_key_binding` byte of an `update` or `commit` leaf.
const BINDING_NONE: u8 = 0x00;

/// Bytes of a `key_package` leaf's body whose role is `#active` (§9.5.2):
/// 11 + 2,689 + 1 + 8 + 8 + 1 + 32 + 4,732.
pub const ACTIVE_KEY_PACKAGE_BODY_LEN: usize = 7_482;

const _: () = assert!(
    4 + 7 + PUBLIC_KEY_LEN + 1 + 8 + 8 + 1 + INIT_KEY_HASH_LEN + SCP_SIGNATURE_BYTES
        == ACTIVE_KEY_PACKAGE_BODY_LEN
);

/// Preimage fields 1 to 5, read from the leaf or `KeyPackage` that holds
/// the body (§9.5.2).
#[derive(Debug, Clone, Copy)]
pub struct AttestedLeaf<'a> {
    /// Field 1: the leaf's `ScpCredential.did`.
    pub did: &'a str,
    /// Field 2: the leaf `signature_key`, a composite public key.
    pub leaf_signature_key: &'a [u8; PUBLIC_KEY_LEN],
    /// Field 3: the leaf's ratchet-tree `encryption_key`.
    pub leaf_encryption_key: &'a [u8; HPKE_PUBLIC_KEY_LEN],
    /// Field 5: the value of the leaf's `scp_wrapping_key` (`0xFF01`)
    /// extension.
    pub wrapping_key: &'a [u8; HPKE_PUBLIC_KEY_LEN],
}

/// What preimage field 4 holds, by the leaf's `leaf_node_source`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InitKeyBinding {
    /// A `key_package` leaf: binding byte `0x01`, and the body carries
    /// `SHA-256(init_key)` of the `KeyPackage`'s `init_key`.
    KeyPackage {
        /// `SHA-256(init_key)`.
        init_key_hash: [u8; INIT_KEY_HASH_LEN],
    },
    /// An `update` or `commit` leaf: binding byte `0x00`, no hash in the
    /// body, and field 4 is `SHA-256(leaf_encryption_key)`.
    LeafOnly,
}

/// A `key_package` leaf's `Lifetime` (RFC 9420 §7.2), which fields 9 and
/// 10 must equal (§9.7.1 check 11).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LeafLifetime {
    /// `Lifetime.not_before`, Unix seconds.
    pub not_before: u64,
    /// `Lifetime.not_after`, Unix seconds.
    pub not_after: u64,
}

/// The leaf's `leaf_node_source`, which the binding byte must match.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeafSource<'a> {
    /// A leaf introduced by a `KeyPackage` in an Add or Welcome, with that
    /// `KeyPackage`'s `init_key`: checks 7, 8 and 11 run.
    KeyPackageAdd {
        /// The `KeyPackage`'s own `init_key`.
        init_key: &'a [u8; HPKE_PUBLIC_KEY_LEN],
        /// The leaf's `Lifetime`.
        lifetime: LeafLifetime,
    },
    /// A `key_package` leaf read from the tree after the join: the member
    /// no longer holds the `KeyPackage`, so checks 7 and 8 do not run;
    /// check 11 does.
    KeyPackageInTree {
        /// The leaf's `Lifetime`.
        lifetime: LeafLifetime,
    },
    /// An `update` or `commit` leaf.
    UpdateOrCommit,
}

/// The `0xFF03` body of a composite attestation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompositeAttestation {
    /// Field 6: the role that signed, `#active` or `#host`.
    pub role: LeafRole,
    /// Field 7: the composite key that signed.
    pub active_key: CompositePublicKey,
    /// Field 9: Unix seconds.
    pub issued_at: u64,
    /// Field 10: Unix seconds.
    pub expires_at: u64,
    /// What field 4 holds.
    pub init_key_binding: InitKeyBinding,
    /// The signature field over [`signing_preimage`](Self::signing_preimage).
    pub signature: ScpSignature,
}

/// The part of a body a decode error names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CompositeAttestationPart {
    /// `signing_key_id`.
    Role,
    /// `active_key`.
    ActiveKey,
    /// `active_key_algorithm`.
    ActiveKeyAlgorithm,
    /// `issued_at`.
    IssuedAt,
    /// `expires_at`.
    ExpiresAt,
    /// `init_key_binding`.
    InitKeyBinding,
    /// `init_key_hash`.
    InitKeyHash,
    /// The signature field.
    Signature,
}

/// Why a body does not decode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CompositeAttestationDecodeError {
    /// The body ends inside `part`.
    #[error("composite attestation body ends inside {part:?}")]
    Truncated {
        /// The part the body ends inside.
        part: CompositeAttestationPart,
    },
    /// Bytes follow the signature field.
    #[error("composite attestation body has {extra} byte(s) after the signature")]
    TrailingBytes {
        /// How many bytes follow.
        extra: usize,
    },
    /// `signing_key_id` is neither `#active` nor `#host`.
    #[error("composite attestation signing_key_id is neither #active nor #host")]
    RoleUnknown,
    /// `active_key` is not a composite public key.
    #[error("composite attestation active_key is not a composite public key")]
    ActiveKeyInvalid,
    /// `active_key_algorithm` is not `0x01`.
    #[error("composite attestation active_key_algorithm {byte:#04x} is not 0x01")]
    AlgorithmUnsupported {
        /// The byte the body carries.
        byte: u8,
    },
    /// `init_key_binding` is neither `0x00` nor `0x01`.
    #[error("composite attestation init_key_binding {byte:#04x} is neither 0x00 nor 0x01")]
    BindingUnknown {
        /// The byte the body carries.
        byte: u8,
    },
    /// The signature field does not decode (§9.5 "The signature field").
    #[error("composite attestation signature field does not decode")]
    SignatureField,
}

/// Why a decoded body does not verify for a leaf (§9.7.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CompositeAttestationVerifyError {
    /// The binding byte does not match the leaf's `leaf_node_source`.
    #[error("init_key_binding does not match the leaf's leaf_node_source")]
    BindingMismatch,
    /// Check 7: `init_key_hash` is not the SHA-256 of the `KeyPackage`'s
    /// `init_key`.
    #[error("init_key_hash is not SHA-256 of the KeyPackage init_key")]
    InitKeyMismatch,
    /// Check 8: the `KeyPackage`'s `init_key` equals the leaf's
    /// `encryption_key`.
    #[error("the KeyPackage init_key equals the leaf encryption_key")]
    InitKeyEqualsEncryptionKey,
    /// Check 11: on a `key_package` leaf, `issued_at` or `expires_at` is
    /// not the leaf's `Lifetime.not_before` or `Lifetime.not_after`.
    #[error("the attestation window is not the leaf's Lifetime")]
    LifetimeMismatch,
    /// Check 12: `expires_at - issued_at` exceeds
    /// `MAX_KEYPACKAGE_ATTESTATION_LIFETIME`.
    #[error("the attestation window exceeds the protocol maximum")]
    LifetimeTooLong,
    /// Check 13, the part every verifier applies: `expires_at` is not after
    /// `issued_at`.
    #[error("the attestation expires_at is not after its issued_at")]
    WindowNotPositive,
    /// Check 3: the signature does not verify under `active_key` over the
    /// preimage this leaf's fields give.
    #[error("the attestation signature does not verify under its active_key")]
    SignatureInvalid,
}

/// The signature context a role signs under (§9.5).
const fn role_context(role: LeafRole) -> SignatureContext {
    match role {
        LeafRole::Active => SignatureContext::Active,
        LeafRole::Host => SignatureContext::Host,
    }
}

/// `BE32(len) ‖ bytes`.
fn push_var(out: &mut Vec<u8>, bytes: &[u8]) {
    // A did and a role text are far below `u32::MAX` bytes; a longer input
    // saturates the prefix and fails every verification.
    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
}

/// The signed fields of a body, borrowed: preimage fields 4 and 6 to 10.
///
/// [`CompositeAttestation::signing_preimage`] and the mints' unsigned form
/// both encode through [`signing_preimage_of`], so the two cannot differ.
#[derive(Debug, Clone, Copy)]
pub struct SignedFields<'a> {
    /// Field 6.
    pub role: LeafRole,
    /// Field 7.
    pub active_key: &'a CompositePublicKey,
    /// Field 9.
    pub issued_at: u64,
    /// Field 10.
    pub expires_at: u64,
    /// What field 4 holds.
    pub init_key_binding: InitKeyBinding,
}

/// Preimage field 4: `init_key_hash` on a `key_package` leaf, and
/// `SHA-256(leaf_encryption_key)` on an `update` or `commit` leaf (§9.5.2).
fn field_4(binding: InitKeyBinding, leaf: &AttestedLeaf<'_>) -> [u8; INIT_KEY_HASH_LEN] {
    match binding {
        InitKeyBinding::KeyPackage { init_key_hash } => init_key_hash,
        InitKeyBinding::LeafOnly => Sha256::digest(leaf.leaf_encryption_key).into(),
    }
}

/// The §9.5.1 signing preimage of §9.5.2: the separator and the ten fields,
/// fields 1 to 5 from `leaf`, the rest from `fields`.
#[must_use]
pub fn signing_preimage_of(leaf: &AttestedLeaf<'_>, fields: SignedFields<'_>) -> Vec<u8> {
    let role = role_text(fields.role);
    let mut out = Vec::with_capacity(
        SCP_KEYPACKAGE_ATTESTATION_DOMAIN.len()
            + 4
            + leaf.did.len()
            + 2 * PUBLIC_KEY_LEN
            + 2 * HPKE_PUBLIC_KEY_LEN
            + INIT_KEY_HASH_LEN
            + 4
            + role.len()
            + 1
            + 16,
    );
    out.extend_from_slice(SCP_KEYPACKAGE_ATTESTATION_DOMAIN);
    push_var(&mut out, leaf.did.as_bytes());
    out.extend_from_slice(leaf.leaf_signature_key);
    out.extend_from_slice(leaf.leaf_encryption_key);
    out.extend_from_slice(&field_4(fields.init_key_binding, leaf));
    out.extend_from_slice(leaf.wrapping_key);
    push_var(&mut out, role);
    out.extend_from_slice(fields.active_key.as_bytes());
    out.push(ACTIVE_KEY_ALGORITHM);
    out.extend_from_slice(&fields.issued_at.to_be_bytes());
    out.extend_from_slice(&fields.expires_at.to_be_bytes());
    out
}

impl CompositeAttestation {
    /// The signed fields of this body.
    #[must_use]
    pub const fn signed_fields(&self) -> SignedFields<'_> {
        SignedFields {
            role: self.role,
            active_key: &self.active_key,
            issued_at: self.issued_at,
            expires_at: self.expires_at,
            init_key_binding: self.init_key_binding,
        }
    }

    /// The §9.5.1 signing preimage: the separator and the ten fields, fields
    /// 1 to 5 from `leaf`.
    #[must_use]
    pub fn signing_preimage(&self, leaf: &AttestedLeaf<'_>) -> Vec<u8> {
        signing_preimage_of(leaf, self.signed_fields())
    }

    /// The `0xFF03` body (§9.5.2): 7,482 bytes for a `#active`
    /// `key_package` leaf.
    #[must_use]
    pub fn to_body(&self) -> Vec<u8> {
        let role = role_text(self.role);
        let mut out = Vec::with_capacity(ACTIVE_KEY_PACKAGE_BODY_LEN);
        push_var(&mut out, role);
        out.extend_from_slice(self.active_key.as_bytes());
        out.push(ACTIVE_KEY_ALGORITHM);
        out.extend_from_slice(&self.issued_at.to_be_bytes());
        out.extend_from_slice(&self.expires_at.to_be_bytes());
        match self.init_key_binding {
            InitKeyBinding::KeyPackage { init_key_hash } => {
                out.push(BINDING_KEY_PACKAGE);
                out.extend_from_slice(&init_key_hash);
            }
            InitKeyBinding::LeafOnly => out.push(BINDING_NONE),
        }
        out.extend_from_slice(self.signature.as_bytes());
        out
    }

    /// Decodes a `0xFF03` body. Every read is bounds-checked.
    ///
    /// # Errors
    ///
    /// The [`CompositeAttestationDecodeError`] of the first part that fails,
    /// in body order.
    pub fn from_body(body: &[u8]) -> Result<Self, CompositeAttestationDecodeError> {
        use CompositeAttestationDecodeError as E;
        use CompositeAttestationPart as P;

        let mut rest = body;
        let mut take = |len: usize, part: P| -> Result<&[u8], E> {
            if rest.len() < len {
                return Err(E::Truncated { part });
            }
            let (head, tail) = rest.split_at(len);
            rest = tail;
            Ok(head)
        };

        let role_len = take(4, P::Role)?;
        let role_len = u32::from_be_bytes([role_len[0], role_len[1], role_len[2], role_len[3]]);
        let role_len = usize::try_from(role_len).map_err(|_| E::RoleUnknown)?;
        let role = role_from_text(take(role_len, P::Role)?).ok_or(E::RoleUnknown)?;
        let active_key = CompositePublicKey::from_bytes(take(PUBLIC_KEY_LEN, P::ActiveKey)?)
            .map_err(|_| E::ActiveKeyInvalid)?;
        let algorithm = take(1, P::ActiveKeyAlgorithm)?[0];
        if algorithm != ACTIVE_KEY_ALGORITHM {
            return Err(E::AlgorithmUnsupported { byte: algorithm });
        }
        let issued_at = be64(take(8, P::IssuedAt)?);
        let expires_at = be64(take(8, P::ExpiresAt)?);
        let init_key_binding = match take(1, P::InitKeyBinding)?[0] {
            BINDING_KEY_PACKAGE => {
                let mut init_key_hash = [0u8; INIT_KEY_HASH_LEN];
                init_key_hash.copy_from_slice(take(INIT_KEY_HASH_LEN, P::InitKeyHash)?);
                InitKeyBinding::KeyPackage { init_key_hash }
            }
            BINDING_NONE => InitKeyBinding::LeafOnly,
            byte => return Err(E::BindingUnknown { byte }),
        };
        let signature = ScpSignature::decode(take(SCP_SIGNATURE_BYTES, P::Signature)?)
            .map_err(|_| E::SignatureField)?;
        if !rest.is_empty() {
            return Err(E::TrailingBytes { extra: rest.len() });
        }
        Ok(Self {
            role,
            active_key,
            issued_at,
            expires_at,
            init_key_binding,
            signature,
        })
    }

    /// Verifies the body for `leaf` (§9.7.1): the binding byte against the
    /// leaf's source, checks 7 and 8 on an Add, checks 11 and 12, then the
    /// signature over the whole preimage under
    /// `active_key` in its role's context (check 3). Whether `active_key` is
    /// current at the identity's key position is the key-position checks'
    /// decision.
    ///
    /// # Errors
    ///
    /// The [`CompositeAttestationVerifyError`] of the first check that
    /// fails.
    pub fn verify(
        &self,
        leaf: &AttestedLeaf<'_>,
        source: LeafSource<'_>,
    ) -> Result<(), CompositeAttestationVerifyError> {
        use CompositeAttestationVerifyError as E;
        if self.expires_at <= self.issued_at {
            return Err(E::WindowNotPositive);
        }
        if self.expires_at - self.issued_at > MAX_KEYPACKAGE_ATTESTATION_LIFETIME {
            return Err(E::LifetimeTooLong);
        }
        if let LeafSource::KeyPackageAdd { lifetime, .. }
        | LeafSource::KeyPackageInTree { lifetime } = source
            && (lifetime.not_before != self.issued_at || lifetime.not_after != self.expires_at)
        {
            return Err(E::LifetimeMismatch);
        }
        match (source, self.init_key_binding) {
            (
                LeafSource::KeyPackageAdd { init_key, .. },
                InitKeyBinding::KeyPackage { init_key_hash },
            ) => {
                let hash: [u8; INIT_KEY_HASH_LEN] = Sha256::digest(init_key).into();
                if hash != init_key_hash {
                    return Err(E::InitKeyMismatch);
                }
                if init_key == leaf.leaf_encryption_key {
                    return Err(E::InitKeyEqualsEncryptionKey);
                }
            }
            (LeafSource::KeyPackageInTree { .. }, InitKeyBinding::KeyPackage { .. })
            | (LeafSource::UpdateOrCommit, InitKeyBinding::LeafOnly) => {}
            (
                LeafSource::KeyPackageAdd { .. } | LeafSource::KeyPackageInTree { .. },
                InitKeyBinding::LeafOnly,
            )
            | (LeafSource::UpdateOrCommit, InitKeyBinding::KeyPackage { .. }) => {
                return Err(E::BindingMismatch);
            }
        }
        composite::verify(
            &self.active_key,
            &self.signing_preimage(leaf),
            role_context(self.role),
            self.signature.signature(),
        )
        .map_err(|_| E::SignatureInvalid)
    }
}

/// An 8-byte big-endian `u64` from a slice [`CompositeAttestation::from_body`]
/// took at length 8.
const fn be64(bytes: &[u8]) -> u64 {
    let mut array = [0u8; 8];
    array.copy_from_slice(bytes);
    u64::from_be_bytes(array)
}

#[cfg(test)]
mod tests;
