//! A caller outside `scp-protocol` attempting each misuse of the head-route
//! records and their reader (`05-contexts.md` §5.16.7).
//!
//! The misuses that compile are run here and must fail with their typed
//! error, each beside a positive control. The misuses the types forbid are
//! `compile_fail` doctests on the items they name: naming `SealLabel` from
//! outside the crate (E0603, on `SealLabel`), building an `OpenedPost`
//! (E0451, on `OpenedPost`), passing a `[u8; 32]` as `HeadFields::member`
//! (E0308, on `HeadFields`), reading a field of a `ReceivedCloseNotice` or
//! its bytes through `encode` (E0599, on `ReceivedCloseNotice`) and reading
//! sealed bytes through a `CarrierRead` (E0599, on `CarrierRead`). `cargo nextest` runs no doctest; the positive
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
    use scp_crypto::SignatureContext;
    use scp_crypto::composite::CompositeSigningKey;
    use scp_crypto::signature_field::{SCP_SIGNATURE_BYTES, ScpSignature};
    use scp_did::Identifier;
    use scp_protocol::context::acceptance::OperatorStates;
    use scp_protocol::context::chain::{
        ChainEntry, ChainEntryFields, RecordSigRequest, RecordSigRequestConfig, SigningAssignment,
    };
    use scp_protocol::context::genesis::OperatorSet;
    use scp_protocol::context::head_route::{
        CloseNotice, CloseNoticeCheck, CloseNoticeConfig, FoundingConfirmation,
    };
    use scp_protocol::context::host_assignment::{AssignmentInForce, HostAssignment};
    use scp_protocol::context::record_carrier::MAX_RECORD_CHUNK_BYTES;
    use scp_protocol::context::submission::HeldGenesis;
    use scp_protocol::context::submission::ItemBytes;
    use scp_protocol::crypto::anchored_key::AnchoredKeyError;
    use scp_protocol::test_kel::Identity;
    use scp_protocol::test_kel::{incept, key, key_id, wrap_key_id};
    use std::time::SystemTime;
    use zeroize::Zeroizing;

    /// `key`'s signature over `preimage` under `context`, as a signature
    /// field.
    fn sign(
        key: &CompositeSigningKey,
        preimage: &[u8],
        context: SignatureContext,
    ) -> Result<ScpSignature, Box<dyn std::error::Error>> {
        Ok(ScpSignature::from_composite(&key.sign(preimage, context)?)?)
    }

    /// An assignment by `operator` whose signature field is empty, which the
    /// order check never reads.
    fn assignment(operator: u8) -> Result<HostAssignment, Box<dyn std::error::Error>> {
        Ok(HostAssignment {
            operator: Identifier::from_bytes([operator; 32]),
            assign_seq: 1,
            host_key_id: key_id(1)?,
            host_wrap_key_id: wrap_key_id(2)?,
            key_state_head: [0x23; 32],
            signature: ScpSignature::decode(&[0; SCP_SIGNATURE_BYTES])?,
        })
    }

    fn notice(
        item: &[u8],
        assignments: Vec<HostAssignment>,
    ) -> Result<CloseNotice, HeadRouteError> {
        CloseNotice::new(CloseNoticeConfig {
            entry: entry([0x41; 32], 9).map_err(|_| HeadRouteError::NoLabelOpens)?,
            item: ItemBytes::new(item).map_err(HeadRouteError::ItemTooLong)?,
            leaf_key: Zeroizing::new([0xa7; 32]),
            sender_leaf_index: 4,
            assignments,
        })
    }

    /// A close notice with descending assignments does not build; ascending
    /// ones do.
    #[test]
    fn close_notice_with_descending_assignments_is_refused() -> TestResult {
        assert_eq!(
            notice(b"item", vec![assignment(0x20)?, assignment(0x10)?]).err(),
            Some(HeadRouteError::AssignmentOrder)
        );
        notice(b"item", vec![assignment(0x10)?, assignment(0x20)?])?;
        Ok(())
    }

    /// A close notice longer than one blob posts as a first blob and chunks
    /// (ruling S11 (a)); its chunks found at the head route open under no
    /// head-route label, and its first blob reads as a close notice's.
    #[test]
    fn close_notice_past_one_blob_is_chunked_and_its_chunks_discarded() -> TestResult {
        let key = JoinKey::generate()?;
        let seal = HeadRouteSeal::new(&key, [0x41; 32]);
        let notice = notice(&vec![0x5a; MAX_RECORD_CHUNK_BYTES], vec![assignment(0x10)?])?;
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

    /// An operator of the close tests: its log with the host pair
    /// (`seed + 3`, `seed + 4`) installed, `#active` `seed + 1`.
    fn close_operator(seed: u8) -> Result<Identity, Box<dyn std::error::Error>> {
        incept(seed, seed + 1, seed + 2)?.install_hosts(&[(seed + 3, seed + 4)])
    }

    /// `operator`'s assignment of its host pair in `genesis_hash`, signed by
    /// its `#active` key.
    fn signed_assignment(
        operator: &Identity,
        seed: u8,
        genesis_hash: [u8; 32],
    ) -> Result<HostAssignment, Box<dyn std::error::Error>> {
        let mut assignment = HostAssignment {
            operator: operator.identifier,
            assign_seq: 1,
            host_key_id: key_id(seed + 3)?,
            host_wrap_key_id: wrap_key_id(seed + 4)?,
            key_state_head: operator.head,
            signature: ScpSignature::decode(&[0; SCP_SIGNATURE_BYTES])?,
        };
        assignment.signature = sign(
            &key(seed + 1)?,
            &assignment.signed_preimage(&genesis_hash),
            SignatureContext::Active,
        )?;
        Ok(assignment)
    }

    /// A close notice at position 9 of `genesis_hash` whose `e` each of
    /// `signers` signs under its host key, through a record-signature
    /// request, posted in one blob under `seal`.
    fn close_blob(
        seal: &HeadRouteSeal<'_>,
        genesis_hash: [u8; 32],
        signers: &[(&Identity, u8)],
        assignments: Vec<HostAssignment>,
    ) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        let mut entry = ChainEntry::new(ChainEntryFields {
            genesis_hash,
            position: 9,
            item_hash: [0x21; 32],
            previous_hash: [0x22; 32],
        })?;
        for (signer, seed) in signers {
            let state = signer.resolved()?;
            let anchored = signed_assignment(signer, *seed, genesis_hash)?.verify_anchored(
                &HeldGenesis::for_testing(genesis_hash),
                &state,
                SystemTime::now(),
            )?;
            let in_force = AssignmentInForce::for_testing(anchored, 9);
            let request = RecordSigRequest::new(RecordSigRequestConfig {
                record: &entry,
                assignment: SigningAssignment::InForce(&in_force),
                operator_state: &state,
                now: SystemTime::now(),
            })?;
            let signature = sign(
                &key(seed + 3)?,
                &request.signed_preimage(),
                SignatureContext::Host,
            )?;
            entry.push_signature(request.signed(signature)?)?;
        }
        let notice = CloseNotice::new(CloseNoticeConfig {
            entry: ReceivedChainEntry::decode(&entry.encode())?,
            item: ItemBytes::new(b"closing commit item")?,
            leaf_key: Zeroizing::new([0xa7; 32]),
            sender_leaf_index: 4,
            assignments,
        })?;
        let PostedRecord::Single { blob } = (CarrierRecord::CloseNotice {
            notice: &notice,
            seal,
        })
        .post()?
        else {
            return Err("a short close notice was chunked".into());
        };
        Ok(blob)
    }

    /// A close notice in one blob reaches a reader only as a
    /// `ReceivedCloseNotice`, and only `CloseNoticeCheck::check` turns it
    /// into a `CloseNotice`: signed by one of two operators at a threshold
    /// of 2 it is refused with `BelowThreshold`; signed by both it yields
    /// the notice and its `leaf_key`. Before the check, the received notice's
    /// public items yield no field: `decode` yields another
    /// `ReceivedCloseNotice`, and `Debug` prints the type name only. The
    /// positive control of the E0599 doctests on `ReceivedCloseNotice`.
    #[test]
    fn single_blob_close_notice_is_read_only_through_the_signer_check() -> TestResult {
        let genesis_hash = [0x41; 32];
        let mut operators = [(close_operator(0x81)?, 0x81), (close_operator(0x91)?, 0x91)];
        operators.sort_by(|a, b| a.0.identifier.as_bytes().cmp(b.0.identifier.as_bytes()));
        let ids = [operators[0].0.identifier, operators[1].0.identifier];
        let set = OperatorSet::new(2, &ids, ids[0])?;
        let states =
            OperatorStates::new(vec![operators[0].0.resolved()?, operators[1].0.resolved()?])?;
        let check = CloseNoticeCheck {
            now: SystemTime::now(),
            genesis_hash,
            operator_set: &set,
            operator_states: &states,
        };
        let assignments = vec![
            signed_assignment(&operators[0].0, operators[0].1, genesis_hash)?,
            signed_assignment(&operators[1].0, operators[1].1, genesis_hash)?,
        ];
        let join_key = JoinKey::generate()?;
        let seal = HeadRouteSeal::new(&join_key, genesis_hash);

        let one = close_blob(
            &seal,
            genesis_hash,
            &[(&operators[0].0, operators[0].1)],
            assignments.clone(),
        )?;
        let HeadRouteRecord::Close(received) = seal.open_head_route_blob(&one)? else {
            return Err("a close notice read as another kind".into());
        };
        assert_eq!(
            check.check(received).err(),
            Some(HeadRouteError::BelowThreshold {
                counted: 1,
                threshold: 2
            })
        );

        let both = close_blob(
            &seal,
            genesis_hash,
            &[
                (&operators[0].0, operators[0].1),
                (&operators[1].0, operators[1].1),
            ],
            assignments,
        )?;
        let HeadRouteRecord::Close(received) = seal.open_head_route_blob(&both)? else {
            return Err("a close notice read as another kind".into());
        };
        assert_eq!(format!("{received:?}"), "ReceivedCloseNotice { .. }");
        let notice = check.check(received)?;
        assert!(notice.leaf_key() == &[0xa7; 32], "leaf_key differs");
        assert_eq!(notice.item(), b"closing commit item");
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
            signature: ScpSignature::decode(&[0; SCP_SIGNATURE_BYTES])?,
        };
        confirmation.signature = sign(
            &key(0x62)?,
            &confirmation.signed_preimage(&genesis_hash),
            SignatureContext::Active,
        )?;
        assert_eq!(
            confirmation.verify_log_anchored(&genesis_hash, &other.resolved()?, SystemTime::now()),
            Err(HeadRouteError::Key(AnchoredKeyError::IdentityMismatch))
        );
        confirmation.verify_log_anchored(
            &genesis_hash,
            &operator.resolved()?,
            SystemTime::now(),
        )?;
        Ok(())
    }
}
