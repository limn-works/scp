//! A caller outside `scp-protocol` attempting each misuse of the join-time
//! key, its grant, the evidence codec and the record carrier
//! (`05-contexts.md` §5.16.7, `09-security-model.md` §9.9.3 step 1).
//!
//! The misuses that compile are run here and must fail with their typed
//! error. The misuses the types forbid are `compile_fail` doctests on the
//! items they name: implementing `RecordSeal` or `HeadCheck` (E0277), an
//! evidence seal in a bundle read (E0277), swapping `genesis_hash` and
//! `joiner` in `JoinKeyGrantInfo` (E0308), an `Equivocation`, `DropEvidence`
//! or `ObservationEvidence` literal (E0451),
//! and a chunk route from an unauthorized `FirstBlob` (E0599). `cargo
//! nextest` runs no doctest, so this file holds the positive control of
//! each: the form beside the forbidden one compiles and runs.

use scp_crypto::mlkem1024p384::MlKem1024P384PrivateKey;
use scp_did::Identifier;
use scp_protocol::context::evidence::{DropEvidence, Evidence, EvidenceError, ObservationEvidence};
use scp_protocol::context::join_key::{
    GrantRecipient, JoinKey, JoinKeyError, JoinKeyGrantInfo, open_join_key_grant,
    seal_join_key_grant,
};
use scp_protocol::context::record_carrier::{ConsentCheck, HeadRefusal};
use zeroize::Zeroizing;

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// Bytes kept for one key, or checked against another key's hash, do not
/// restore.
#[test]
fn restore_refuses_bytes_of_another_key() -> TestResult {
    let key = JoinKey::generate()?;
    let other = JoinKey::generate()?;
    assert_eq!(
        JoinKey::restore(key.to_stored_bytes(), &other.hash()).map(|_| ()),
        Err(JoinKeyError::KeyHashMismatch)
    );
    let restored = JoinKey::restore(key.to_stored_bytes(), &key.hash())?;
    assert_eq!(restored.hash(), key.hash());
    Ok(())
}

/// A grant opened for another joiner, or checked against another key's
/// hash, is refused; the positive control builds the info from an
/// `Identifier`, the form the E0308 doctest forbids swapping.
#[test]
fn grant_opens_only_for_its_joiner_and_its_key() -> TestResult {
    let secret = MlKem1024P384PrivateKey::from_seed(&Zeroizing::new([0x07; 32]))?;
    let recipient = secret.public_key();
    let key = JoinKey::generate()?;
    let info = JoinKeyGrantInfo {
        genesis_hash: [0x11; 32],
        p_add: 3,
        joiner: Identifier::from_bytes([0x33; 32]),
    };
    let grant = seal_join_key_grant(&recipient, &info, &key)?;
    let other_joiner = JoinKeyGrantInfo {
        joiner: Identifier::from_bytes([0x44; 32]),
        ..info
    };
    assert_eq!(
        open_join_key_grant(
            &grant,
            GrantRecipient::Software(&secret),
            &other_joiner,
            &key.hash()
        )
        .map(|_| ()),
        Err(JoinKeyError::GrantOpen)
    );
    assert_eq!(
        open_join_key_grant(
            &grant,
            GrantRecipient::Software(&secret),
            &info,
            &JoinKey::generate()?.hash()
        )
        .map(|_| ()),
        Err(JoinKeyError::KeyHashMismatch)
    );
    let opened = open_join_key_grant(
        &grant,
        GrantRecipient::Software(&secret),
        &info,
        &key.hash(),
    )?;
    assert_eq!(opened.hash(), key.hash());
    Ok(())
}

/// An equivocation of one entry twice, or of bytes that are no chain entry,
/// is refused; the positive control is the ordering constructor the E0451
/// doctest leaves as the only way to build one.
#[test]
fn equivocation_refuses_one_entry_twice_and_non_entries() {
    let entry = {
        let mut entry = vec![0x01; 104];
        entry.extend_from_slice(&0u32.to_be_bytes());
        entry
    };
    assert_eq!(
        Evidence::equivocation(entry.clone(), entry.clone(), vec![]),
        Err(EvidenceError::EquivocationOutOfOrder)
    );
    assert_eq!(
        Evidence::equivocation(entry.clone(), b"no chain entry".to_vec(), vec![]),
        Err(EvidenceError::MalformedChainEntry)
    );
    let mut other = entry.clone();
    other[50] = 0x02;
    assert!(Evidence::equivocation(entry, other, vec![]).is_ok());
}

/// Drop and observation evidence over bytes that are no chain entry is
/// refused; the positive control is the checked constructor each E0451
/// doctest leaves as the only way to build one.
#[test]
fn drop_and_observation_refuse_non_entries() {
    let entry = {
        let mut entry = vec![0x01; 104];
        entry.extend_from_slice(&0u32.to_be_bytes());
        entry
    };
    let non_entry = b"no chain entry".to_vec();
    // A Receipt frame body at position 0 with no record signature.
    let receipt = vec![0u8; 8 + 32 + 4];
    assert_eq!(
        DropEvidence::new(receipt.clone(), non_entry.clone(), b"s".to_vec(), vec![]),
        Err(EvidenceError::MalformedChainEntry)
    );
    assert_eq!(
        ObservationEvidence::new(non_entry, b"i".to_vec()),
        Err(EvidenceError::MalformedChainEntry)
    );
    assert!(DropEvidence::new(receipt, entry.clone(), b"s".to_vec(), vec![]).is_ok());
    assert!(ObservationEvidence::new(entry, b"i".to_vec()).is_ok());
}

/// `ConsentCheck` is the carrier's one open trait: a caller outside the crate
/// implements it, the positive control of the E0277 doctests on the sealed
/// `RecordSeal` and `HeadCheck`.
#[test]
fn consent_check_is_implementable_outside_the_crate() {
    struct Refuses;
    impl ConsentCheck for Refuses {
        fn accept(&self, _structural: &[u8]) -> Result<(), HeadRefusal> {
            Err(HeadRefusal)
        }
    }
    assert_eq!(Refuses.accept(b"structural"), Err(HeadRefusal));
}

/// The misuses that need the crate's test doubles, which only the
/// `testing` feature compiles.
#[cfg(feature = "testing")]
mod with_doubles {
    use scp_protocol::context::BASELINE_HASH_FORM_HEAD_LEN;
    use scp_protocol::context::evidence::{
        EvidenceError, FoundingCondition, FoundingEvidence, FoundingEvidenceFields,
    };
    use scp_protocol::context::head_route::{HeadRouteError, HeadRouteRecord, HeadRouteSeal};
    use scp_protocol::context::join_key::JoinKey;
    use scp_protocol::context::record_carrier::testing::{
        PassingCheck, PlainSeal, plain_opened_post,
    };
    use scp_protocol::context::record_carrier::{
        AuthorizedHead, CarrierError, CarrierRead, CarrierRecord, ConsentCheck, HeadRefusal,
        InvitationBundleRead, MAX_RECORD_CHUNK_BYTES, OpenedLabel, PostedChunk, PostedRecord,
        ReadPost,
    };

    use super::TestResult;

    /// Founding evidence one byte past one chunk, so it posts as a first blob
    /// and two chunks.
    fn chunked_evidence() -> Result<FoundingEvidence, EvidenceError> {
        // 53 bytes of framing and a 336-byte `bh` with no record signature
        // around an `operator_set` of `MAX - 388` bytes:
        // `MAX_RECORD_CHUNK_BYTES` + 1 in all, with an `A` of the tag, four
        // empty fields and `bh`.
        let mut bh = vec![0u8; BASELINE_HASH_FORM_HEAD_LEN + 4];
        bh[40..44].copy_from_slice(&9u32.to_be_bytes());
        FoundingEvidence::new(FoundingEvidenceFields {
            g: vec![],
            c: vec![],
            si: vec![],
            se: vec![],
            bh,
            condition: FoundingCondition::OperatorSet {
                governance_state: vec![],
                host_assignments: vec![],
                operator_set: vec![0x6f; MAX_RECORD_CHUNK_BYTES - 388],
            },
        })
    }

    /// A record posted under one context's key does not read under another's,
    /// and a chunk handed in as the blob at the head route does not open there.
    #[test]
    fn evidence_reads_only_under_its_own_key_and_only_at_its_own_part() -> TestResult {
        let key = JoinKey::generate()?;
        let genesis_hash = [0x11; 32];
        let seal = HeadRouteSeal::new(&key, genesis_hash);
        let evidence = chunked_evidence()?;
        let PostedRecord::Chunked { first_blob, chunks } = (CarrierRecord::FoundingEvidence {
            evidence: &evidence,
            seal: &seal,
        })
        .post()?
        else {
            return Err("a record past one blob was posted whole".into());
        };
        let other_key = JoinKey::generate()?;
        for (reader_key, reader_genesis) in [(&other_key, genesis_hash), (&key, [0x22; 32])] {
            let other = HeadRouteSeal::new(reader_key, reader_genesis);
            assert_eq!(
                other.open_head_route_blob(&first_blob).err(),
                Some(HeadRouteError::NoLabelOpens)
            );
        }
        for chunk in &chunks {
            assert_eq!(
                seal.open_head_route_blob(&chunk.blob).err(),
                Some(HeadRouteError::NoLabelOpens)
            );
        }
        let HeadRouteRecord::Evidence(post) = seal.open_head_route_blob(&first_blob)? else {
            return Err("founding evidence read as another kind".into());
        };
        let read = CarrierRead::Evidence {
            founding: &PassingCheck,
            drop: &PassingCheck,
            observation: &PassingCheck,
            seal: &seal,
        };
        assert!(matches!(read.read_opened_post(post)?, ReadPost::First(_)));
        Ok(())
    }

    fn authorized()
    -> Result<(AuthorizedHead<'static>, Vec<PostedChunk>), Box<dyn std::error::Error>> {
        let evidence = chunked_evidence()?;
        let PostedRecord::Chunked { first_blob, chunks } = (CarrierRecord::FoundingEvidence {
            evidence: &evidence,
            seal: &PlainSeal,
        })
        .post()?
        else {
            return Err("a record past one blob was posted whole".into());
        };
        let ReadPost::First(first) = (CarrierRead::Evidence {
            founding: &PassingCheck,
            drop: &PassingCheck,
            observation: &PassingCheck,
            seal: &PlainSeal,
        })
        .read_opened_post(plain_opened_post(OpenedLabel::Evidence, &first_blob))?
        else {
            return Err("first blob read as a single blob".into());
        };
        Ok((first.authorize()?, chunks))
    }

    /// A chunk handed in at another index, a chunk index past `k`, and a
    /// finish before every chunk is held are each refused.
    #[test]
    fn chunks_are_refused_out_of_place_and_finish_waits_for_all() -> TestResult {
        let (mut head, chunks) = authorized()?;
        assert_eq!(
            head.accept_chunk(1, &chunks[0].blob),
            Err(CarrierError::ChunkHashMismatch(1))
        );
        assert_eq!(
            head.accept_chunk(2, &chunks[1].blob),
            Err(CarrierError::ChunkIndex(2))
        );
        head.accept_chunk(0, &chunks[0].blob)?;
        assert_eq!(
            head.finish().map(|_| ()),
            Err(CarrierError::MissingChunks { held: 1, total: 2 })
        );
        Ok(())
    }

    struct Consents;

    impl ConsentCheck for Consents {
        fn accept(&self, _structural: &[u8]) -> Result<(), HeadRefusal> {
            Ok(())
        }
    }

    /// An invitation bundle's first blob is refused before any chunk route,
    /// until its seal exists.
    #[test]
    fn invitation_bundle_is_refused_before_any_chunk_route() -> TestResult {
        let mut first = vec![0x01];
        let mut head = Vec::new();
        for field in [&b"genesis"[..], b"add", b"address", b"structural"] {
            head.extend_from_slice(&u32::try_from(field.len())?.to_be_bytes());
            head.extend_from_slice(field);
        }
        first.extend_from_slice(&u32::try_from(head.len())?.to_be_bytes());
        first.extend_from_slice(&head);
        first.extend_from_slice(&(u64::try_from(MAX_RECORD_CHUNK_BYTES)? + 1).to_be_bytes());
        first.extend_from_slice(&2u32.to_be_bytes());
        first.extend_from_slice(&[0x68; 64]);
        let ReadPost::First(blob) = (InvitationBundleRead {
            check: &PassingCheck,
            consent: &Consents,
            seal: &PlainSeal,
        })
        .read(&first)?
        else {
            return Err("first blob read as a single blob".into());
        };
        assert_eq!(
            blob.authorize().map(|head| head.chunk_routes()).err(),
            Some(CarrierError::InvitationBundleRefused)
        );
        Ok(())
    }
}
