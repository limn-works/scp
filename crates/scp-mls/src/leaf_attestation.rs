//! The ten-field leaf attestation (`09-security-model.md` §9.5.2
//! `KeyPackageAttestation`, §9.7.1; ADR-066 decision 40) and its `0xFF03`
//! `LeafNode` extension body.
//!
//! A [`LeafAttestation`] binds a leaf's four public keys to the identity
//! the leaf belongs to, names the role that signed it (`#active` on a
//! member's leaf, `#host` on a context leaf) and carries that signer's
//! compressed P-256 key, `active_key`, with its algorithm byte at preimage
//! positions 7 and 8. The leaf keys at positions 2 to 4 have the `0xF014`
//! sizes; the wrapping key at position 5 is still a P-256 point. The signature covers the §9.5.1 canonical hash of the
//! ten fields under `"SCP-KEYPACKAGE-ATTESTATION-V1:"`. The extension body
//! is the ten fields in preimage order, without the separator, followed by
//! the raw 64-byte `r ‖ s` signature.
//!
//! [`crate::keypackage_attestation::composite`] is the form §9.5.2 fixes.
// Stub — see PQ-014: the runtime mints the composite form under the composite
// `#active` key, and this P-256 form goes.
//!
//! The module sits beside the eight-field
//! [`KeyPackageAttestation`](crate::keypackage_attestation::KeyPackageAttestation)
//! that main's runtime still mints. It shares that module's constants
//! ([`SCP_KEYPACKAGE_ATTESTATION_EXTENSION_TYPE`],
//! [`SCP_KEYPACKAGE_ATTESTATION_DOMAIN`]), which stay when SCP-406 deletes
//! the eight-field type. The decoder admits no eight-field body.

use std::str::FromStr as _;

use openmls::prelude::{Extension, Extensions, LeafNode, UnknownExtension};
use scp_crypto::p256::{P256PublicKey, verify_prehash_strict};
use scp_did::{Identifier, KeyAlgorithm};
use scp_protocol::context::key_positions::{AttestedKey, LeafRole};
use sha2::{Digest as _, Sha256};

use crate::keypackage_attestation::{
    SCP_KEYPACKAGE_ATTESTATION_DOMAIN, SCP_KEYPACKAGE_ATTESTATION_EXTENSION_TYPE,
};

/// Bytes of an identifier's text form: `scp:` and 52 base32 characters
/// (`03-identity.md` §3.1).
const IDENTIFIER_TEXT_LEN: usize = 56;

/// Bytes of the leaf `signature_key`, a composite public key (field 2).
const SIGNATURE_KEY_LEN: usize = crate::keypackage_attestation::LEAF_SIGNATURE_KEY_SIZE;

/// Bytes of an MLKEM1024-P384 public key (fields 3 and 4).
const HPKE_KEY_LEN: usize = crate::keypackage_attestation::HPKE_PUBLIC_KEY_SIZE;

/// Bytes of an uncompressed SEC1 P-256 point (field 5).
// Stub — see PQ-007: the wrapping key becomes an MLKEM1024-P384 key.
const POINT_LEN: usize = crate::keypackage_attestation::WRAPPING_KEY_SIZE;

/// Bytes of a compressed SEC1 P-256 point (field 7).
const COMPRESSED_POINT_LEN: usize = 33;

/// Bytes of the raw `r ‖ s` signature.
const SIGNATURE_LEN: usize = 64;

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

/// Field 1's `BE32` length prefix: an identifier's text is
/// [`IDENTIFIER_TEXT_LEN`] bytes.
const IDENTIFIER_LEN_PREFIX: [u8; 4] = [0, 0, 0, 56];

/// Field 6's `BE32` length prefix for `role`'s text.
const fn role_len_prefix(role: LeafRole) -> [u8; 4] {
    match role {
        LeafRole::Active => [0, 0, 0, 7],
        LeafRole::Host => [0, 0, 0, 5],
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

/// A leaf attestation: the ten fields of §9.5.2 and the signature over
/// their canonical hash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeafAttestation {
    /// Field 1: the attested identity, encoded as its 56-byte `scp:` text
    /// form under a 4-byte length prefix.
    pub identifier: Identifier,
    /// Field 2: the leaf `signature_key`, a composite public key (§9.5).
    pub leaf_signature_key: [u8; SIGNATURE_KEY_LEN],
    /// Field 3: the leaf's ratchet-tree `encryption_key`, an MLKEM1024-P384
    /// key (RFC 9420 §7.2).
    pub leaf_encryption_key: [u8; HPKE_KEY_LEN],
    /// Field 4: the `KeyPackage` `init_key`; on a leaf with no
    /// `KeyPackage` (a context leaf, an Update leaf) it carries
    /// `leaf_encryption_key`.
    pub init_key: [u8; HPKE_KEY_LEN],
    /// Field 5: the value of the leaf's `scp_wrapping_key` (`0xFF01`)
    /// extension (§9.16.1).
    pub wrapping_key: [u8; POINT_LEN],
    /// Field 6: the role that signed, `#active` or `#host`.
    pub role: LeafRole,
    /// Field 7: the compressed SEC1 P-256 key that signed this attestation.
    pub active_key: [u8; 33],
    /// Field 8: the algorithm of `active_key`; only `0x01` decodes.
    pub active_key_algorithm: KeyAlgorithm,
    /// Field 9: Unix seconds, the leaf's `Lifetime.not_before`; on an
    /// Update or Commit leaf, which has no `Lifetime`, the `not_before` the
    /// minting device's clock gave.
    pub issued_at: u64,
    /// Field 10: Unix seconds, the leaf's `Lifetime.not_after`; on an
    /// Update or Commit leaf, the `not_after` the minting device's clock
    /// gave.
    pub expires_at: u64,
    /// The raw low-`s` `r ‖ s` P-256 signature over
    /// [`signing_hash`](Self::signing_hash).
    pub signature: [u8; 64],
}

/// The field of a [`LeafAttestation`] body a decode error names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LeafAttestationField {
    /// Field 1.
    Identifier,
    /// Field 2.
    LeafSignatureKey,
    /// Field 3.
    LeafEncryptionKey,
    /// Field 4.
    InitKey,
    /// Field 5.
    WrappingKey,
    /// Field 6.
    Role,
    /// Field 7.
    ActiveKey,
    /// Field 8.
    ActiveKeyAlgorithm,
    /// Field 9.
    IssuedAt,
    /// Field 10.
    ExpiresAt,
    /// The trailing signature.
    Signature,
}

/// Why a `0xFF03` body does not decode to a [`LeafAttestation`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum LeafAttestationDecodeError {
    /// The body ends inside `field`.
    #[error("leaf attestation body ends inside {field:?}")]
    Truncated {
        /// The field the body ends inside.
        field: LeafAttestationField,
    },
    /// Bytes follow the signature.
    #[error("leaf attestation body has {extra} byte(s) after the signature")]
    TrailingBytes {
        /// How many bytes follow the signature.
        extra: usize,
    },
    /// Field 1's length prefix is not 56, or its text is not the canonical
    /// `scp:` form of an identifier.
    #[error("leaf attestation identifier is not a canonical 56-byte scp: identifier")]
    IdentifierNotCanonical,
    /// Field 6 is neither `#active` nor `#host`.
    #[error("leaf attestation signing_key_id is neither #active nor #host")]
    RoleUnknown,
    /// Field 2 is not a composite public key, field 3 or 4 not an
    /// MLKEM1024-P384 key, or field 5 not an uncompressed P-256 point.
    #[error("leaf attestation {field:?} is not a public key of its kind")]
    InvalidPoint {
        /// The field that holds no point.
        field: LeafAttestationField,
    },
    /// Field 7 is not a compressed P-256 point.
    #[error("leaf attestation active_key is not a compressed P-256 point")]
    ActiveKeyNotPoint,
    /// Field 8 is not `0x01`.
    #[error("leaf attestation active_key_algorithm {byte:#04x} is not 0x01")]
    AlgorithmUnsupported {
        /// The algorithm byte the body carries.
        byte: u8,
    },
}

/// The attestation's signature does not verify under its own `active_key`
/// over its signing hash (§9.7.1 check 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("leaf attestation signature does not verify under its active_key")]
pub struct LeafSignatureInvalid;

impl LeafAttestation {
    /// The identifier's text form, which fields 1 encodes.
    fn identifier_text(&self) -> String {
        self.identifier.to_string()
    }

    /// The ten fields in §9.5.2 order in the §9.5.1 encoding, after
    /// `domain`: field 1 and field 6 are `BE32(length) ‖ bytes`, fields 2 to
    /// 5 and 7 raw, field 8 one byte, fields 9 and 10 `BE64`. Every length is
    /// fixed by a type (an identifier's text is 56 bytes, a role's text 7 or
    /// 5), so the encoding cannot fail.
    fn fields_bytes(&self, domain: &[u8]) -> Vec<u8> {
        let text = self.identifier_text();
        let role = role_text(self.role);
        let mut out = Vec::with_capacity(
            domain.len()
                + 4
                + text.len()
                + SIGNATURE_KEY_LEN
                + 2 * HPKE_KEY_LEN
                + POINT_LEN
                + 4
                + role.len()
                + COMPRESSED_POINT_LEN
                + 1
                + 16,
        );
        out.extend_from_slice(domain);
        out.extend_from_slice(&IDENTIFIER_LEN_PREFIX);
        out.extend_from_slice(text.as_bytes());
        out.extend_from_slice(&self.leaf_signature_key);
        out.extend_from_slice(&self.leaf_encryption_key);
        out.extend_from_slice(&self.init_key);
        out.extend_from_slice(&self.wrapping_key);
        out.extend_from_slice(&role_len_prefix(self.role));
        out.extend_from_slice(role);
        out.extend_from_slice(&self.active_key);
        out.push(self.active_key_algorithm.to_byte());
        out.extend_from_slice(&self.issued_at.to_be_bytes());
        out.extend_from_slice(&self.expires_at.to_be_bytes());
        out
    }

    /// The §9.5.1 signing preimage: the separator and the ten fields.
    fn signing_preimage(&self) -> Vec<u8> {
        self.fields_bytes(SCP_KEYPACKAGE_ATTESTATION_DOMAIN)
    }

    /// The 32-byte digest the attesting key signs: SHA-256 of the
    /// separator and the ten fields (§9.5.1). The signature covers this
    /// digest and nothing else.
    #[must_use]
    pub fn signing_hash(&self) -> [u8; 32] {
        Sha256::digest(self.signing_preimage()).into()
    }

    /// The `0xFF03` extension body: the ten fields in preimage order, with
    /// no separator, then the 64-byte signature.
    #[must_use]
    pub fn to_extension_body(&self) -> Vec<u8> {
        let mut body = self.fields_bytes(b"");
        body.extend_from_slice(&self.signature);
        body
    }

    /// Decodes a `0xFF03` extension body.
    ///
    /// Every read is bounds-checked, and field 1's length prefix must be 56
    /// before its text is read, so no read reaches past the slice.
    ///
    /// # Errors
    ///
    /// The [`LeafAttestationDecodeError`] of the first field that fails, in
    /// body order, or [`LeafAttestationDecodeError::TrailingBytes`] when
    /// bytes follow the signature.
    pub fn from_extension_body(body: &[u8]) -> Result<Self, LeafAttestationDecodeError> {
        use LeafAttestationDecodeError as E;
        use LeafAttestationField as F;

        let mut reader = Reader { rest: body };

        let identifier_len = reader.u32(F::Identifier)?;
        if usize::try_from(identifier_len).ok() != Some(IDENTIFIER_TEXT_LEN) {
            return Err(E::IdentifierNotCanonical);
        }
        let identifier_bytes = reader.take(IDENTIFIER_TEXT_LEN, F::Identifier)?;
        let identifier = core::str::from_utf8(identifier_bytes)
            .ok()
            .and_then(|text| Identifier::from_str(text).ok())
            .ok_or(E::IdentifierNotCanonical)?;

        let leaf_signature_key = reader.composite_key(F::LeafSignatureKey)?;
        let leaf_encryption_key = reader.hpke_key(F::LeafEncryptionKey)?;
        let init_key = reader.hpke_key(F::InitKey)?;
        let wrapping_key = reader.point(F::WrappingKey)?;

        let role_len = usize::try_from(reader.u32(F::Role)?).map_err(|_| E::RoleUnknown)?;
        let role = role_from_text(reader.take(role_len, F::Role)?).ok_or(E::RoleUnknown)?;

        let active_key = reader.array::<COMPRESSED_POINT_LEN>(F::ActiveKey)?;
        P256PublicKey::from_sec1(&active_key).map_err(|_| E::ActiveKeyNotPoint)?;
        let [algorithm_byte] = reader.array::<1>(F::ActiveKeyAlgorithm)?;
        let active_key_algorithm =
            KeyAlgorithm::try_from(algorithm_byte).map_err(|_| E::AlgorithmUnsupported {
                byte: algorithm_byte,
            })?;

        let issued_at = u64::from_be_bytes(reader.array::<8>(F::IssuedAt)?);
        let expires_at = u64::from_be_bytes(reader.array::<8>(F::ExpiresAt)?);
        let signature = reader.array::<SIGNATURE_LEN>(F::Signature)?;

        if !reader.rest.is_empty() {
            return Err(E::TrailingBytes {
                extra: reader.rest.len(),
            });
        }

        Ok(Self {
            identifier,
            leaf_signature_key,
            leaf_encryption_key,
            init_key,
            wrapping_key,
            role,
            active_key,
            active_key_algorithm,
            issued_at,
            expires_at,
            signature,
        })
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

    /// Decodes the `0xFF03` extension of a leaf's extensions, or returns
    /// `None` when the leaf carries none.
    ///
    /// # Errors
    ///
    /// The [`LeafAttestationDecodeError`] of
    /// [`from_extension_body`](Self::from_extension_body) when the leaf
    /// carries a `0xFF03` body that does not decode.
    pub fn extract(
        extensions: &Extensions<LeafNode>,
    ) -> Result<Option<Self>, LeafAttestationDecodeError> {
        extensions
            .unknown(SCP_KEYPACKAGE_ATTESTATION_EXTENSION_TYPE)
            .map(|extension| Self::from_extension_body(&extension.0))
            .transpose()
    }

    /// Verifies the signature under the attestation's own `active_key` over
    /// [`signing_hash`](Self::signing_hash), strict low-`s` (§9.7.1 check
    /// 3). It decides nothing about whether `active_key` is current; the
    /// key-position checks decide that.
    ///
    /// # Errors
    ///
    /// [`LeafSignatureInvalid`] when `active_key` is not a compressed P-256
    /// point or the signature does not verify.
    pub fn verify_signature(&self) -> Result<(), LeafSignatureInvalid> {
        let key = P256PublicKey::from_sec1(&self.active_key).map_err(|_| LeafSignatureInvalid)?;
        verify_prehash_strict(&key, &self.signing_hash(), &self.signature)
            .map_err(|_| LeafSignatureInvalid)
    }

    /// The input SCP-402's leaf-standing and leaf-entry checks read: the
    /// attested identity, `active_key` and its algorithm byte.
    #[must_use]
    pub const fn attested_key(&self) -> AttestedKey<'_> {
        AttestedKey {
            identifier: &self.identifier,
            active_key: &self.active_key,
            active_key_algorithm: self.active_key_algorithm.to_byte(),
        }
    }
}

/// A forward-only reader over a body; every read is a bounds-checked
/// slice that names the field it reads.
struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    const fn take(
        &mut self,
        len: usize,
        field: LeafAttestationField,
    ) -> Result<&'a [u8], LeafAttestationDecodeError> {
        if self.rest.len() < len {
            return Err(LeafAttestationDecodeError::Truncated { field });
        }
        let (head, tail) = self.rest.split_at(len);
        self.rest = tail;
        Ok(head)
    }

    fn array<const N: usize>(
        &mut self,
        field: LeafAttestationField,
    ) -> Result<[u8; N], LeafAttestationDecodeError> {
        let bytes = self.take(N, field)?;
        <[u8; N]>::try_from(bytes).map_err(|_| LeafAttestationDecodeError::Truncated { field })
    }

    fn u32(&mut self, field: LeafAttestationField) -> Result<u32, LeafAttestationDecodeError> {
        self.array::<4>(field).map(u32::from_be_bytes)
    }

    fn composite_key(
        &mut self,
        field: LeafAttestationField,
    ) -> Result<[u8; SIGNATURE_KEY_LEN], LeafAttestationDecodeError> {
        let bytes = self.array::<SIGNATURE_KEY_LEN>(field)?;
        scp_crypto::composite::CompositePublicKey::from_bytes(&bytes)
            .map_err(|_| LeafAttestationDecodeError::InvalidPoint { field })?;
        Ok(bytes)
    }

    fn hpke_key(
        &mut self,
        field: LeafAttestationField,
    ) -> Result<[u8; HPKE_KEY_LEN], LeafAttestationDecodeError> {
        let bytes = self.array::<HPKE_KEY_LEN>(field)?;
        scp_crypto::mlkem1024p384::MlKem1024P384PublicKey::from_bytes(&bytes)
            .map_err(|_| LeafAttestationDecodeError::InvalidPoint { field })?;
        Ok(bytes)
    }

    fn point(
        &mut self,
        field: LeafAttestationField,
    ) -> Result<[u8; POINT_LEN], LeafAttestationDecodeError> {
        let bytes = self.array::<POINT_LEN>(field)?;
        P256PublicKey::from_uncompressed(&bytes)
            .map_err(|_| LeafAttestationDecodeError::InvalidPoint { field })?;
        Ok(bytes)
    }
}

#[cfg(test)]
mod tests;
