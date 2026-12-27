//! A member's first-seen records (`09-security-model.md` §9.7.1,
//! log-anchored class; §9.9.3).
//!
//! First-seen belongs to a signature, never to the record that carries it:
//! a record's digest excludes its signatures, so a holder of a stolen key
//! could append a signature to a record the member first saw. Each record
//! here is a [`FirstSeenMark`], a digest binding what one signature
//! asserts, and a mark exists only as the output of a verifier that
//! verified that signature:
//!
//! - a record signature: its `signer_digest`, which binds the record's
//!   `record_digest`, the operator, the host key and the `key_state_head`
//!   ([`CountedRecordSig::first_seen_mark`](super::chain::CountedRecordSig::first_seen_mark),
//!   [`AcceptedRecord::first_seen_marks`](super::acceptance::AcceptedRecord::first_seen_marks));
//! - a genesis operator signature: SHA-256 of a tag of this module ‖
//!   `genesis_hash` ‖ operator ‖ `key_state_head`, and a standing-pair
//!   consent: its `standing_consent_digest`, which binds `genesis_hash`,
//!   `id_lo` and its `key_state_head`
//!   ([`VerifiedGenesis::first_seen_marks`](super::genesis::VerifiedGenesis::first_seen_marks));
//! - a head re-attestation entry: its `head_reattest_digest`, which binds
//!   the context, the re-attested entry, the operator and its
//!   `key_state_head`
//!   ([`CountedReattestation::first_seen_marks`](super::reattestation::CountedReattestation::first_seen_marks)).
//!
//! For a genesis signature and a re-attestation entry the signing key is
//! the `#active` key the operator's log lists at the `key_state_head` the
//! mark binds, so the head names the key. A verifier returns a mark only
//! for a signature it verified under a key the signer's log does not list
//! `Compromised`.

use std::collections::BTreeSet;

use scp_did::Identifier;
use sha2::{Digest, Sha256};

use super::submission::FirstSeen;

/// The domain tag of a genesis operator signature's mark. A mark is the
/// member's own stored value and goes on no wire.
const GENESIS_SIG_MARK_TAG: &[u8] = b"SCP-CONTEXT-FIRST-SEEN-GENESIS-SIG-V1:";

/// One signature the member verified and recorded at first sight.
///
/// No public constructor exists: a verifier returns it for a signature it
/// verified, and [`FirstSeenSet::decode_own_store`] reads the member's own
/// stored set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FirstSeenMark([u8; 32]);

impl FirstSeenMark {
    /// Built by the verifiers of this crate only, from a digest they
    /// computed over a signature they verified.
    pub(super) const fn verified(digest: [u8; 32]) -> Self {
        Self(digest)
    }

    /// The mark's 32 bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// The key under which a genesis operator signature's standing is held.
pub(crate) fn genesis_sig_key(
    genesis_hash: &[u8; 32],
    operator: &Identifier,
    key_state_head: &[u8; 32],
) -> [u8; 32] {
    Sha256::new()
        .chain_update(GENESIS_SIG_MARK_TAG)
        .chain_update(genesis_hash)
        .chain_update(operator.as_bytes())
        .chain_update(key_state_head)
        .finalize()
        .into()
}

/// Why stored first-seen bytes were refused.
///
/// No variant carries bytes from the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum FirstSeenSetError {
    /// The bytes are not `4 + 32n` long for the `n` they state.
    #[error("first-seen set is not 4 + 32n bytes for its n")]
    Length,
    /// The marks are not in strictly ascending byte order.
    #[error("first-seen marks are not in strictly ascending order")]
    OutOfOrder,
}

/// The member's first-seen marks. A signature whose mark the set does not
/// hold is [`FirstSeen::Unrecorded`], whatever record carries it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FirstSeenSet {
    marks: BTreeSet<[u8; 32]>,
}

impl FirstSeenSet {
    /// An empty set: no signature is first-seen.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            marks: BTreeSet::new(),
        }
    }

    /// Records `mark`, a signature the member verified at first sight.
    pub fn record(&mut self, mark: FirstSeenMark) {
        self.marks.insert(mark.0);
    }

    /// The standing of the signature whose mark key is `key`.
    pub(crate) fn standing(&self, key: &[u8; 32]) -> FirstSeen {
        if self.marks.contains(key) {
            FirstSeen::Recorded
        } else {
            FirstSeen::Unrecorded
        }
    }

    /// The number of marks.
    #[must_use]
    pub fn len(&self) -> usize {
        self.marks.len()
    }

    /// Whether the set holds no mark.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.marks.is_empty()
    }

    /// The set's stored form: `BE32(n) ‖ n × mark` in ascending byte order.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let count = u32::try_from(self.marks.len()).unwrap_or(u32::MAX);
        let mut out = count.to_be_bytes().to_vec();
        for mark in &self.marks {
            out.extend_from_slice(mark);
        }
        out
    }

    /// Reads the set from the member's own store, the bytes
    /// [`Self::encode`] wrote there. The bytes come from the member's own
    /// store and nowhere else: a set read from bytes another party supplied
    /// would grant first-seen standing to signatures the member never
    /// verified.
    ///
    /// # Errors
    ///
    /// [`FirstSeenSetError::Length`] and [`FirstSeenSetError::OutOfOrder`].
    pub fn decode_own_store(bytes: &[u8]) -> Result<Self, FirstSeenSetError> {
        let (count, body) = bytes
            .split_first_chunk::<4>()
            .ok_or(FirstSeenSetError::Length)?;
        let count =
            usize::try_from(u32::from_be_bytes(*count)).map_err(|_| FirstSeenSetError::Length)?;
        if count.checked_mul(32) != Some(body.len()) {
            return Err(FirstSeenSetError::Length);
        }
        let (chunks, _) = body.as_chunks::<32>();
        if chunks.windows(2).any(|pair| pair[0] >= pair[1]) {
            return Err(FirstSeenSetError::OutOfOrder);
        }
        let marks: BTreeSet<[u8; 32]> = chunks.iter().copied().collect();
        Ok(Self { marks })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The stored form round-trips and refuses a wrong length or order.
    #[test]
    fn stored_form_round_trips_and_refuses_disorder() -> crate::test_kel::TestResult {
        let mut bytes = 2u32.to_be_bytes().to_vec();
        bytes.extend_from_slice(&[1; 32]);
        bytes.extend_from_slice(&[2; 32]);
        let set = FirstSeenSet::decode_own_store(&bytes)?;
        assert_eq!(set.encode(), bytes);
        assert_eq!(set.len(), 2);
        assert_eq!(set.standing(&[1; 32]), FirstSeen::Recorded);
        assert_eq!(set.standing(&[3; 32]), FirstSeen::Unrecorded);
        let mut swapped = 2u32.to_be_bytes().to_vec();
        swapped.extend_from_slice(&[2; 32]);
        swapped.extend_from_slice(&[1; 32]);
        assert_eq!(
            FirstSeenSet::decode_own_store(&swapped),
            Err(FirstSeenSetError::OutOfOrder)
        );
        assert_eq!(
            FirstSeenSet::decode_own_store(&bytes[..bytes.len() - 1]),
            Err(FirstSeenSetError::Length)
        );
        Ok(())
    }
}
