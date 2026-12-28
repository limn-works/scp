//! Signature verification for sub-check 7b and step 9 of §9.7.4.2 R3's
//! check order, at most once per distinct index of each group.
//!
//! "Across 7b and step 9 a verifier verifies at most one signature per
//! distinct index of each group's key set, the first signature the group's
//! signer index list names at that index, and none at an index outside that
//! key set." The bound is the shape of [`GroupVerdicts`]: it keeps the first
//! signature per index in a map keyed by index, so a later signature under
//! the same index is never stored, and the one call to [`Verify::verify`]
//! sits in the vacant arm of a second map keyed by index, so an index is
//! verified at most once whichever step asks first.

use std::collections::BTreeMap;
use std::collections::btree_map::Entry;

use scp_crypto::key_id::{SigningAlgorithm, SigningPublicKey};

use crate::{IndexedSignature, IndexedSignatureError, verify_indexed};

/// The one operation that verifies an indexed signature. The production
/// implementation is [`Strict`]; a counting implementation in this module's
/// tests checks the per-index bound.
pub(super) trait Verify {
    /// Verifies `signature` under `key` over the event's whole signed
    /// preimage, of the algorithm field 7 names.
    fn verify(
        &mut self,
        key: &SigningPublicKey,
        signed_preimage: &[u8],
        declared: SigningAlgorithm,
        signature: &IndexedSignature,
    ) -> Result<(), IndexedSignatureError>;
}

/// [`verify_indexed`], §9.7.4.2's indexed-signature check.
pub(super) struct Strict;

impl Verify for Strict {
    fn verify(
        &mut self,
        key: &SigningPublicKey,
        signed_preimage: &[u8],
        declared: SigningAlgorithm,
        signature: &IndexedSignature,
    ) -> Result<(), IndexedSignatureError> {
        verify_indexed(key, signed_preimage, declared, signature)
    }
}

/// The key set one signer group verifies against (§9.7.4.2, *The key set
/// each signer group verifies against*), by index, with its threshold. Each
/// key is one a validated chain tied to its `key_id`: a root member's key
/// from the field 13 that installed it, or a revealed key whose commitment
/// matched.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct KeySet {
    pub(super) keys: BTreeMap<u8, SigningPublicKey>,
    pub(super) threshold: u32,
}

impl KeySet {
    /// Whether `indices` name at least the threshold of distinct indices of
    /// this key set: sub-check 7a for one group.
    pub(super) fn named(&self, indices: impl IntoIterator<Item = u8>) -> bool {
        let mut seen = [false; 256];
        let mut count = 0_usize;
        for index in indices {
            if let Some(seen) = seen.get_mut(usize::from(index))
                && !*seen
                && self.keys.contains_key(&index)
            {
                *seen = true;
                count = count.saturating_add(1);
            }
        }
        reaches(count, self.threshold)
    }
}

/// Whether `count` reaches `threshold`, read without a lossy cast.
pub(super) fn reaches(count: usize, threshold: u32) -> bool {
    u32::try_from(count).map_or(true, |count| count >= threshold)
}

/// One walked signer group's signatures, the key set they verify against,
/// and the verdicts reached on them. The key set is fixed when the group is
/// built, so 7b and step 9 read every verdict against the same key.
pub(super) struct GroupVerdicts<'u> {
    keys: KeySet,
    /// The distinct indices the group names, in the order the signer index
    /// list first names each.
    order: Vec<u8>,
    /// The first signature the signer index list names at each index, with
    /// the algorithm field 7 names for it. A later signature under an index
    /// already present is never stored.
    first: BTreeMap<u8, (SigningAlgorithm, &'u IndexedSignature)>,
    /// The verdict at each index verified so far.
    verdicts: BTreeMap<u8, Result<(), IndexedSignatureError>>,
}

impl<'u> GroupVerdicts<'u> {
    /// The group whose named signers, in signer-list order, carry
    /// `signatures`, verifying against `keys`.
    pub(super) fn new(
        keys: KeySet,
        signers: impl IntoIterator<Item = (u8, SigningAlgorithm, &'u IndexedSignature)>,
    ) -> Self {
        let mut order = Vec::new();
        let mut first = BTreeMap::new();
        for (index, algorithm, signature) in signers {
            if let Entry::Vacant(slot) = first.entry(index) {
                slot.insert((algorithm, signature));
                order.push(index);
            }
        }
        Self {
            keys,
            order,
            first,
            verdicts: BTreeMap::new(),
        }
    }

    /// The verdict at `index`, verifying the first signature named there
    /// only where no step has verified it yet. `None` where the index names
    /// no member of the key set, which is never verified.
    fn verdict(
        &mut self,
        verifier: &mut impl Verify,
        signed_preimage: &[u8],
        index: u8,
    ) -> Option<&Result<(), IndexedSignatureError>> {
        let key = self.keys.keys.get(&index)?;
        let &(algorithm, signature) = self.first.get(&index)?;
        Some(match self.verdicts.entry(index) {
            Entry::Occupied(verdict) => verdict.into_mut(),
            Entry::Vacant(slot) => {
                slot.insert(verifier.verify(key, signed_preimage, algorithm, signature))
            }
        })
    }

    /// Sub-check 7b for one group: whether the signatures that verify at
    /// distinct indices of its key set reach its threshold. It stops at the
    /// threshold, and step 9 verifies the rest.
    pub(super) fn verified(&mut self, verifier: &mut impl Verify, signed_preimage: &[u8]) -> bool {
        let threshold = self.keys.threshold;
        let mut count = 0usize;
        for position in 0..self.order.len() {
            if reaches(count, threshold) {
                return true;
            }
            let Some(&index) = self.order.get(position) else {
                break;
            };
            if matches!(self.verdict(verifier, signed_preimage, index), Some(Ok(()))) {
                count = count.saturating_add(1);
            }
        }
        reaches(count, threshold)
    }

    /// Step 9 for one group: the first named index, in signer-list order,
    /// whose signature does not verify against `keys`.
    pub(super) fn all_verify(
        &mut self,
        verifier: &mut impl Verify,
        signed_preimage: &[u8],
    ) -> Result<(), Unverified> {
        for position in 0..self.order.len() {
            let Some(&index) = self.order.get(position) else {
                break;
            };
            match self.verdict(verifier, signed_preimage, index) {
                Some(Ok(())) => {}
                Some(Err(error)) => {
                    return Err(Unverified::Failed {
                        index,
                        error: *error,
                    });
                }
                None => return Err(Unverified::OutsideKeySet { index }),
            }
        }
        Ok(())
    }
}

/// The first named index step 9 finds unverified in one group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Unverified {
    /// The signature under `index` does not verify.
    Failed {
        index: u8,
        error: IndexedSignatureError,
    },
    /// `index` lies outside the key set, which step 8 discards before step
    /// 9 runs.
    OutsideKeySet { index: u8 },
}

#[cfg(test)]
mod tests {
    use scp_crypto::slh_dsa::SlhDsaPublicKey;

    use super::*;
    use scp_crypto::slh_dsa::SlhDsaSignature;

    /// Counts calls and accepts every signature.
    struct Counting(usize);

    impl Verify for Counting {
        fn verify(
            &mut self,
            _: &SigningPublicKey,
            _: &[u8],
            _: SigningAlgorithm,
            _: &IndexedSignature,
        ) -> Result<(), IndexedSignatureError> {
            self.0 = self.0.saturating_add(1);
            Ok(())
        }
    }

    /// A one-member key set at threshold 1. Every 48-byte string is an
    /// SLH-DSA-SHA2-192s public key, and the counting verifier reads none.
    fn keys() -> Result<KeySet, scp_crypto::slh_dsa::SlhDsaError> {
        Ok(KeySet {
            keys: BTreeMap::from([(
                0,
                SigningPublicKey::SlhDsaSha2_192s(SlhDsaPublicKey::from_bytes(&[2; 48])?),
            )]),
            threshold: 1,
        })
    }

    fn signature() -> IndexedSignature {
        IndexedSignature::SlhDsa(SlhDsaSignature::from_bytes(&[7; 16_224]))
    }

    const ALGORITHM: SigningAlgorithm = SigningAlgorithm::SlhDsaSha2_192s;

    #[test]
    fn one_group_verifies_a_repeated_index_once() -> Result<(), scp_crypto::slh_dsa::SlhDsaError> {
        let signature = signature();
        let mut group = GroupVerdicts::new(keys()?, (0..500).map(|_| (0u8, ALGORITHM, &signature)));
        let mut counting = Counting(0);
        assert!(group.verified(&mut counting, b"preimage"));
        assert_eq!(group.all_verify(&mut counting, b"preimage"), Ok(()));
        assert_eq!(counting.0, 1);
        Ok(())
    }

    #[test]
    fn no_index_outside_the_key_set_is_verified() -> Result<(), scp_crypto::slh_dsa::SlhDsaError> {
        let signature = signature();
        let mut group = GroupVerdicts::new(
            keys()?,
            [(5u8, ALGORITHM, &signature), (0u8, ALGORITHM, &signature)],
        );
        let mut counting = Counting(0);
        assert!(group.verified(&mut counting, b"preimage"));
        assert_eq!(counting.0, 1);
        assert_eq!(
            group.all_verify(&mut counting, b"preimage"),
            Err(Unverified::OutsideKeySet { index: 5 })
        );
        assert_eq!(counting.0, 1);
        Ok(())
    }
}
