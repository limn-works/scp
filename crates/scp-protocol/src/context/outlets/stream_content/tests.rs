//! SCP-407 criterion 5: each outlet stream signature under the content arm,
//! over a chain whose `KeyState` at sequence 1 lists key 2 `Superseded` and
//! installs key 4 (`crate::test_kel`: `incept(1, 2, 3)?.rotate(4)?`).

use std::time::SystemTime;

use scp_crypto::SignatureContext;
use scp_crypto::signature_field::{SCP_SIGNATURE_BYTES, ScpSignature};

use super::*;
use crate::context::outlets::stream::ChunkPayload;
use crate::crypto::class_arm::{ContentInvalidCause, WatchedKey};
use crate::crypto::forgeries::Forgery;
use crate::test_kel::{Identity, TestResult, incept, key, public_key};

/// An empty signature field, the placeholder a wire struct holds before its
/// preimage, which covers no signature, is signed.
fn unsigned() -> TestResult<ScpSignature> {
    Ok(ScpSignature::decode(&[0u8; SCP_SIGNATURE_BYTES])?)
}

const CAVEATS: [u8; 32] = [0x5C; 32];
/// The boundary the context recorded for key 2.
const BOUNDARY: u64 = 7;
/// The stream opened at epoch 4, below [`BOUNDARY`].
const BINDING: StreamBinding<'static> = StreamBinding {
    context_id: "ctx:host",
    outlet_id: "outlet-1",
    caveats_binding: &CAVEATS,
    stream_epoch: 4,
};

/// The signer after the rotation, and its inception digest.
fn rotated() -> TestResult<(Identity, [u8; 32])> {
    let before = incept(1, 2, 3)?;
    let inception = before.head;
    Ok((before.rotate(4)?, inception))
}

#[derive(Clone, Copy)]
enum Family {
    Chunk,
    Credit,
    Cancel,
}

/// The family's artifact on [`BINDING`] signed by key `seed`, carried by a
/// message reached at `reached_epoch`, judged against `signer` with
/// `watched`.
fn judge(
    family: Family,
    seed: u8,
    signer: &Identity,
    watched: &[WatchedKey],
    reached_epoch: u64,
) -> TestResult<Result<ContentVerdict, ClassArmError>> {
    judge_signed(family, seed, None, signer, watched, reached_epoch)
}

/// [`judge`], with key `seed`'s genuine signature or, under `forgery`, that
/// forgery of it.
fn judge_signed(
    family: Family,
    seed: u8,
    forgery: Option<Forgery>,
    signer: &Identity,
    watched: &[WatchedKey],
    reached_epoch: u64,
) -> TestResult<Result<ContentVerdict, ClassArmError>> {
    let state = signer.resolved()?;
    let keys = ContentKeyState {
        signer: &signer.identifier,
        state: &state,
        now: SystemTime::now(),
        watched,
        reached_epoch,
    };
    let secret = key(seed)?;
    let sign = |preimage: &SignedPreimage| -> TestResult<ScpSignature> {
        forgery.map_or_else(
            || crate::crypto::forgeries::sign_active(&secret, preimage.as_bytes()),
            |forgery| forgery.sign(&secret, preimage.as_bytes(), SignatureContext::Active),
        )
    };
    Ok(match family {
        Family::Chunk => {
            let mut chunk = CompositeOutletStreamChunk {
                request_id: [0x11; 16],
                sequence: 3,
                payload: ChunkPayload::Data {
                    value: serde_json::json!({"n": 1}),
                },
                sig: unsigned()?,
            };
            chunk.sig = sign(&chunk_preimage(&chunk, &BINDING)?)?;
            verify_chunk_content(&chunk, &BINDING, &keys)
        }
        Family::Credit => {
            let mut credit = CompositeOutletStreamCredit {
                request_id: [0x11; 16],
                grant: 4,
                monotonic_seq: 1,
                sig: unsigned()?,
            };
            credit.sig = sign(&credit_preimage(&credit, &BINDING)?)?;
            verify_credit_content(&credit, &BINDING, &keys)
        }
        Family::Cancel => {
            let mut cancel = CompositeOutletStreamCancel {
                request_id: [0x11; 16],
                next_seq: 5,
                sig: unsigned()?,
            };
            cancel.sig = sign(&cancel_preimage(&cancel, &BINDING)?)?;
            verify_cancel_content(&cancel, &BINDING, &keys)
        }
    })
}

const FAMILIES: [Family; 3] = [Family::Chunk, Family::Credit, Family::Cancel];

fn watched(attested_at: [u8; 32], boundary: Option<u64>) -> TestResult<Vec<WatchedKey>> {
    Ok(vec![WatchedKey {
        key: public_key(2)?,
        attested_at,
        boundary,
    }])
}

#[test]
fn stream_signatures_current_key_valid() -> TestResult {
    let (signer, _) = rotated()?;
    for family in FAMILIES {
        assert_eq!(
            judge(family, 4, &signer, &[], 9)?,
            Ok(ContentVerdict::Valid)
        );
    }
    Ok(())
}

#[test]
fn stream_signatures_superseded_key_before_boundary_valid() -> TestResult {
    let (signer, inception) = rotated()?;
    let watched = watched(inception, Some(BOUNDARY))?;
    for family in FAMILIES {
        assert_eq!(
            judge(family, 2, &signer, &watched, BOUNDARY - 1)?,
            Ok(ContentVerdict::Valid)
        );
    }
    Ok(())
}

#[test]
fn stream_signatures_superseded_key_after_boundary_rejected() -> TestResult {
    let (signer, inception) = rotated()?;
    let watched = watched(inception, Some(BOUNDARY))?;
    for family in FAMILIES {
        assert_eq!(
            judge(family, 2, &signer, &watched, BOUNDARY)?,
            Err(ClassArmError::AfterBoundary)
        );
    }
    Ok(())
}

#[test]
fn stream_signatures_unwatched_retired_key_no_boundary() -> TestResult {
    let (signer, _) = rotated()?;
    for family in FAMILIES {
        assert_eq!(
            judge(family, 2, &signer, &[], BOUNDARY - 1)?,
            Ok(ContentVerdict::Invalid {
                cause: ContentInvalidCause::NoBoundary
            })
        );
    }
    Ok(())
}

/// The stream opened at epoch 4, below key 2's boundary; each message is
/// reached at or after the boundary. The retired key's chunk, credit and
/// cancel are each refused, and the current key's are each valid: the
/// boundary is judged against the reached epoch, never the stream epoch.
#[test]
fn stream_opened_below_the_boundary_reached_at_or_after_it() -> TestResult {
    let (signer, inception) = rotated()?;
    let watched = watched(inception, Some(BOUNDARY))?;
    const { assert!(BINDING.stream_epoch < BOUNDARY) };
    for reached in [BOUNDARY, BOUNDARY + 2] {
        for family in FAMILIES {
            assert_eq!(
                judge(family, 2, &signer, &watched, reached)?,
                Err(ClassArmError::AfterBoundary)
            );
            assert_eq!(
                judge(family, 4, &signer, &watched, reached)?,
                Ok(ContentVerdict::Valid)
            );
        }
    }
    Ok(())
}

/// PQ-014 criterion 1: the current key's signature over each preimage's
/// SHA-256 is refused (`09-security-model.md` §9.5: no SHA-256 step of the
/// signature's own).
#[test]
fn stream_signatures_reject_signature_over_digest() -> TestResult {
    rejects_forgery(Forgery::OverDigest)
}

/// The current key's signature under `SCP-HOST-SIGNATURE-V1` is refused
/// (§9.5: a signature made in one role fails in every other).
#[test]
fn stream_signatures_reject_signature_under_other_context() -> TestResult {
    rejects_forgery(Forgery::OtherContext)
}

/// A signature whose P-384 part alone verifies is refused (§9.5: both parts
/// must verify).
#[test]
fn stream_signatures_reject_p384_part_alone() -> TestResult {
    rejects_forgery(Forgery::P384Only)
}

/// Each family's `forgery` by the current key verifies under no key, so the
/// content arm finds no key and reports no boundary.
fn rejects_forgery(forgery: Forgery) -> TestResult {
    let (signer, _) = rotated()?;
    for family in FAMILIES {
        assert_eq!(
            judge_signed(family, 4, Some(forgery), &signer, &[], 9)?,
            Ok(ContentVerdict::Invalid {
                cause: ContentInvalidCause::NoBoundary
            })
        );
    }
    Ok(())
}

#[test]
fn credit_preimage_binds_the_stream_epoch() -> TestResult {
    let credit = CompositeOutletStreamCredit {
        request_id: [0x11; 16],
        grant: 4,
        monotonic_seq: 1,
        sig: unsigned()?,
    };
    let later = StreamBinding {
        stream_epoch: 5,
        ..BINDING
    };
    assert_ne!(
        credit_preimage(&credit, &BINDING)?,
        credit_preimage(&credit, &later)?
    );
    Ok(())
}

#[test]
fn a_chunk_for_another_stream_has_no_valid_signature() -> TestResult {
    let (signer, _) = rotated()?;
    let state = signer.resolved()?;
    let keys = ContentKeyState {
        signer: &signer.identifier,
        state: &state,
        now: SystemTime::now(),
        watched: &[],
        reached_epoch: 9,
    };
    let mut chunk = CompositeOutletStreamChunk {
        request_id: [0x11; 16],
        sequence: 3,
        payload: ChunkPayload::Data {
            value: serde_json::json!({"n": 1}),
        },
        sig: unsigned()?,
    };
    chunk.sig = crate::crypto::forgeries::sign_active(
        &key(4)?,
        chunk_preimage(&chunk, &BINDING)?.as_bytes(),
    )?;
    let other = StreamBinding {
        outlet_id: "outlet-2",
        ..BINDING
    };
    assert_eq!(
        verify_chunk_content(&chunk, &other, &keys),
        Ok(ContentVerdict::Invalid {
            cause: ContentInvalidCause::NoBoundary
        })
    );
    Ok(())
}

/// Each composite preimage is the byte string whose SHA-256 the production
/// Ed25519 path signs (§5.4.5), so both forms bind the same fields.
#[test]
fn composite_preimages_hash_to_the_ed25519_digests() -> TestResult {
    use crate::context::outlets::stream::{
        compute_cancel_sig_preimage, compute_chunk_sig_preimage, compute_credit_sig_preimage,
    };
    let chunk = CompositeOutletStreamChunk {
        request_id: [0x11; 16],
        sequence: 3,
        payload: ChunkPayload::Data {
            value: serde_json::json!({"n": 1}),
        },
        sig: unsigned()?,
    };
    assert_eq!(
        chunk_preimage(&chunk, &BINDING)?.digest(),
        compute_chunk_sig_preimage(
            BINDING.context_id,
            BINDING.outlet_id,
            &chunk.request_id,
            chunk.sequence,
            BINDING.caveats_binding,
            &chunk.payload,
        )?
    );
    let credit = CompositeOutletStreamCredit {
        request_id: [0x11; 16],
        grant: 4,
        monotonic_seq: 1,
        sig: unsigned()?,
    };
    assert_eq!(
        credit_preimage(&credit, &BINDING)?.digest(),
        compute_credit_sig_preimage(
            BINDING.context_id,
            BINDING.outlet_id,
            &credit.request_id,
            credit.grant,
            credit.monotonic_seq,
            BINDING.stream_epoch,
            BINDING.caveats_binding,
        )
    );
    let cancel = CompositeOutletStreamCancel {
        request_id: [0x11; 16],
        next_seq: 5,
        sig: unsigned()?,
    };
    assert_eq!(
        cancel_preimage(&cancel, &BINDING)?.digest(),
        compute_cancel_sig_preimage(
            BINDING.context_id,
            BINDING.outlet_id,
            &cancel.request_id,
            cancel.next_seq,
            BINDING.caveats_binding,
        )
    );
    Ok(())
}

/// A composite chunk survives a `MessagePack` round trip with its 4,732-byte
/// signature intact.
#[test]
fn composite_chunk_round_trips_through_messagepack() -> TestResult {
    let mut chunk = CompositeOutletStreamChunk {
        request_id: [0x11; 16],
        sequence: 3,
        payload: ChunkPayload::Data {
            value: serde_json::json!({"n": 1}),
        },
        sig: unsigned()?,
    };
    chunk.sig = crate::crypto::forgeries::sign_active(
        &key(4)?,
        chunk_preimage(&chunk, &BINDING)?.as_bytes(),
    )?;
    let decoded: CompositeOutletStreamChunk =
        rmp_serde::from_slice(&rmp_serde::to_vec_named(&chunk)?)?;
    assert_eq!(decoded, chunk);
    Ok(())
}
