//! A caller outside `scp-protocol` attempting each misuse of the head-route
//! records and their reader (`05-contexts.md` §5.16.7).
//!
//! The misuses that compile are run here and must fail with their typed
//! error, each beside a positive control. The misuses the types forbid are
//! `compile_fail` doctests on the items they name: naming `SealLabel` from
//! outside the crate (E0603, on `SealLabel`), building an `OpenedPost`
//! (E0451, on `OpenedPost`) and passing a `[u8; 32]` as `HeadFields::member`
//! (E0308, on `HeadFields`). `cargo nextest` runs no doctest; the positive
//! control of each sits beside it in its doctest, and this file exercises
//! the same items through their public paths.

use scp_protocol::context::chain::ReceivedChainEntry;
use scp_protocol::context::head_route::{
    DivergencePost, HeadRouteError, HeadRouteRecord, HeadRouteSeal,
};
use scp_protocol::context::join_key::JoinKey;
use scp_protocol::context::record_carrier::{CarrierRecord, PostedRecord};

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// A chain entry of `genesis_hash` at `position` with no record signature.
fn entry(
    genesis_hash: [u8; 32],
    position: u64,
) -> Result<ReceivedChainEntry, Box<dyn std::error::Error>> {
    let mut bytes = genesis_hash.to_vec();
    bytes.extend_from_slice(&position.to_be_bytes());
    bytes.extend_from_slice(&[0x21; 32]);
    bytes.extend_from_slice(&[0x22; 32]);
    bytes.extend_from_slice(&0u32.to_be_bytes());
    Ok(ReceivedChainEntry::decode(&bytes)?)
}

/// A blob sealed for one context opens under no label of another; the
/// same blob read in its own context reads as its kind.
#[test]
fn blob_sealed_for_another_context_is_discarded() -> TestResult {
    let key = JoinKey::generate()?;
    let seal = HeadRouteSeal::new(&key, [0x41; 32]);
    let post = DivergencePost::new(entry([0x41; 32], 5)?);
    let PostedRecord::Single { blob } = (CarrierRecord::DivergencePost {
        post: &post,
        seal: &seal,
    })
    .post()?
    else {
        return Err("a divergence post was chunked".into());
    };
    assert_eq!(
        HeadRouteSeal::new(&key, [0x42; 32])
            .open_head_route_blob(&blob)
            .err(),
        Some(HeadRouteError::NoLabelOpens)
    );
    let HeadRouteRecord::Divergence(read) = seal.open_head_route_blob(&blob)? else {
        return Err("a divergence post read as another kind".into());
    };
    assert_eq!(read, post);
    Ok(())
}

#[cfg(feature = "testing")]
mod with_test_kel {
    use super::*;
    use scp_crypto::p256::{SIGNATURE_LEN, sign_prehash_rfc6979};
    use scp_did::Identifier;
    use scp_protocol::context::head_route::{CloseNotice, CloseNoticeConfig, FoundingConfirmation};
    use scp_protocol::context::host_assignment::HostAssignment;
    use scp_protocol::context::record_carrier::MAX_RECORD_CHUNK_BYTES;
    use scp_protocol::context::submission::ItemBytes;
    use scp_protocol::crypto::anchored_key::AnchoredKeyError;
    use scp_protocol::test_kel::{incept, key, point};
    use zeroize::Zeroizing;

    fn assignment(operator: u8) -> HostAssignment {
        HostAssignment {
            operator: Identifier::from_bytes([operator; 32]),
            assign_seq: 1,
            host_key: point(1),
            host_wrap_key: point(2),
            key_state_head: [0x23; 32],
            signature: [0x11; SIGNATURE_LEN],
        }
    }

    fn notice(
        item: &[u8],
        assignments: Vec<HostAssignment>,
    ) -> Result<CloseNotice, HeadRouteError> {
        CloseNotice::new(CloseNoticeConfig {
            entry: entry([0x41; 32], 9).map_err(|_| HeadRouteError::NoLabelOpens)?,
            item: ItemBytes::new(item).map_err(HeadRouteError::ItemTooLong)?,
            leaf_key: Zeroizing::new([0xa7; 16]),
            sender_leaf_index: 4,
            assignments,
        })
    }

    /// A close notice with descending assignments does not build; ascending
    /// ones do.
    #[test]
    fn close_notice_with_descending_assignments_is_refused() -> TestResult {
        assert_eq!(
            notice(b"item", vec![assignment(0x20), assignment(0x10)]).err(),
            Some(HeadRouteError::AssignmentOrder)
        );
        notice(b"item", vec![assignment(0x10), assignment(0x20)])?;
        Ok(())
    }

    /// A close notice longer than one blob posts as a first blob and chunks
    /// (ruling S11 (a)); its chunks found at the head route open under no
    /// head-route label, and its first blob reads as a close notice's.
    #[test]
    fn close_notice_past_one_blob_is_chunked_and_its_chunks_discarded() -> TestResult {
        let key = JoinKey::generate()?;
        let seal = HeadRouteSeal::new(&key, [0x41; 32]);
        let notice = notice(&vec![0x5a; MAX_RECORD_CHUNK_BYTES], vec![assignment(0x10)])?;
        let PostedRecord::Chunked { first_blob, chunks } = (CarrierRecord::CloseNotice {
            notice: &notice,
            seal: &seal,
        })
        .post()?
        else {
            return Err("a notice past one blob was posted whole".into());
        };
        for chunk in &chunks {
            assert_eq!(
                seal.open_head_route_blob(&chunk.blob).err(),
                Some(HeadRouteError::NoLabelOpens)
            );
        }
        assert!(matches!(
            seal.open_head_route_blob(&first_blob)?,
            HeadRouteRecord::CloseFirst(_)
        ));
        Ok(())
    }

    /// A founding confirmation verified under another operator's state is
    /// refused before any key is read; under its own operator's state it
    /// verifies.
    #[test]
    fn founding_confirmation_under_another_operators_state_is_refused() -> TestResult {
        let operator = incept(0x61, 0x62, 0x63)?;
        let other = incept(0x71, 0x72, 0x73)?;
        let genesis_hash = [0x41; 32];
        let mut confirmation = FoundingConfirmation {
            operator: operator.identifier,
            key_state_head: operator.head,
            entry_digest_2: [0x24; 32],
            signature: [0; SIGNATURE_LEN],
        };
        confirmation.signature =
            sign_prehash_rfc6979(&key(0x62), &confirmation.founding_digest(&genesis_hash))?;
        assert_eq!(
            confirmation.verify_log_anchored(&genesis_hash, &other.resolved()?),
            Err(HeadRouteError::Key(AnchoredKeyError::IdentityMismatch))
        );
        confirmation.verify_log_anchored(&genesis_hash, &operator.resolved()?)?;
        Ok(())
    }
}
