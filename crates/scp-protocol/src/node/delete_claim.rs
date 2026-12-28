//! Delete tokens and the delete claims they prove (ADR-004 operations 1 and
//! 5, `10-infrastructure-and-self-hosting.md` §10.4 **Deletion is bound to
//! the publisher**, `09-security-model.md` §9.18.2).
//!
//! A publisher draws a fresh [`DeleteToken`] for each PUBLISH of a TTL blob
//! and sends only [`delete_token_hash`] of it, which the node keeps as one of
//! the row's delete claims; a later `DELETE` presents the token. A publisher
//! that wants a blob no party can delete draws a token, sends its hash and
//! discards it.

use std::fmt;

use rand::RngCore;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// The domain prefix of a delete claim (`09-security-model.md` §9.18.2).
pub const DELETE_CLAIM_DOMAIN: &[u8] = b"scp-relay-delete-v1:";

/// `SHA-256("scp-relay-delete-v1:" || blob_id || delete_token)`, with no
/// length prefix on either input: the delete claim `delete_token` proves for
/// `blob_id`.
#[must_use]
pub fn delete_token_hash(blob_id: &[u8; 32], delete_token: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(DELETE_CLAIM_DOMAIN);
    hasher.update(blob_id);
    hasher.update(delete_token);
    hasher.finalize().into()
}

/// Whether two 32-byte deletion secrets (a `delete_token` or a `write_key`,
/// ADR-004 operations 1 and 5) are equal, compared in constant time.
#[must_use]
pub fn same_secret(a: &[u8; 32], b: &[u8; 32]) -> bool {
    a.ct_eq(b).into()
}

/// One PUBLISH's 32-byte `delete_token` (ADR-004 operation 1).
///
/// A bearer secret that deletes the blob's row at the node it was sent to.
/// Wiped on drop, `Debug` prints no byte of it, and the only comparison is
/// [`same`](Self::same), which runs in constant time.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct DeleteToken([u8; 32]);

impl DeleteToken {
    /// Draws a fresh token from the operating system's CSPRNG.
    #[must_use]
    pub fn draw() -> Self {
        let mut bytes = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut bytes);
        let token = Self(bytes);
        bytes.zeroize();
        token
    }

    /// The token a store read back. `bytes` is the caller's copy, which it
    /// wipes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// The token's bytes, for the `DELETE` that presents it.
    #[must_use]
    pub const fn expose(&self) -> &[u8; 32] {
        &self.0
    }

    /// Whether `other` is the same token, compared in constant time.
    #[must_use]
    pub fn same(&self, other: &Self) -> bool {
        same_secret(&self.0, &other.0)
    }

    /// The claim this token proves for `blob_id`.
    #[must_use]
    pub fn claim(&self, blob_id: &[u8; 32]) -> [u8; 32] {
        delete_token_hash(blob_id, &self.0)
    }
}

/// The `delete_token_hash` of a PUBLISH of `blob` that no party may delete.
///
/// The claim of a freshly drawn token over `blob`'s `blob_id`,
/// `SHA-256(blob)`, whose token is wiped before this returns, so the blob's
/// row stays until its TTL ends (ADR-004 operation 1).
#[must_use]
pub fn discarded_claim(blob: &[u8]) -> [u8; 32] {
    let blob_id: [u8; 32] = Sha256::digest(blob).into();
    DeleteToken::draw().claim(&blob_id)
}

impl fmt::Debug for DeleteToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DeleteToken(<redacted>)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The claim is the plain SHA-256 of the three byte strings
    /// concatenated. Fails if the prefix, the order or a length prefix
    /// changed.
    #[test]
    fn the_claim_hashes_prefix_blob_id_and_token_in_order() {
        let mut input = b"scp-relay-delete-v1:".to_vec();
        input.extend_from_slice(&[1; 32]);
        input.extend_from_slice(&[2; 32]);
        let expected: [u8; 32] = Sha256::digest(&input).into();
        assert_eq!(delete_token_hash(&[1; 32], &[2; 32]), expected);
        assert_ne!(delete_token_hash(&[2; 32], &[1; 32]), expected);
        assert_eq!(DeleteToken::from_bytes([2; 32]).claim(&[1; 32]), expected);
    }

    /// A discarded claim covers the blob's `blob_id` and a fresh token each
    /// time. Fails if it reused a token or hashed something else.
    #[test]
    fn a_discarded_claim_is_fresh_per_publish() {
        let (a, b) = (discarded_claim(b"blob"), discarded_claim(b"blob"));
        assert_ne!(a, b);
        let blob_id: [u8; 32] = Sha256::digest(b"blob").into();
        assert_ne!(a, delete_token_hash(&blob_id, &[0; 32]));
    }

    /// Two draws differ, a token is the same as its clone, and `Debug`
    /// prints no token byte. Fails if `draw` reused a value, `same` compared
    /// nothing, or `Debug` printed the secret.
    #[test]
    fn a_token_is_fresh_comparable_and_redacted() {
        let (a, b) = (DeleteToken::draw(), DeleteToken::draw());
        assert!(!a.same(&b));
        assert!(a.same(&a.clone()));
        assert_eq!(format!("{a:?}"), "DeleteToken(<redacted>)");
    }
}
