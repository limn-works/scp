//! SCP-407 criterion 5: each outlet stream signature under the content arm,
//! over a chain whose `KeyState` at sequence 1 lists key 2 `Superseded` and
//! installs key 4 (`crate::test_kel`: `incept(1, 2, 3)?.rotate(4)?`).

use std::time::SystemTime;

use scp_crypto::p256::sign_prehash_rfc6979;

use super::*;
use crate::context::outlets::stream::ChunkPayload;
use crate::crypto::class_arm::{ContentInvalidCause, WatchedKey};
use crate::test_kel::{Identity, TestResult, incept, key, point};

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
    let state = signer.resolved()?;
    let keys = ContentKeyState {
        signer: &signer.identifier,
        state: &state,
        now: SystemTime::now(),
        watched,
        reached_epoch,
    };
    let secret = key(seed);
    Ok(match family {
        Family::Chunk => {
            let mut chunk = OutletStreamChunk {
                request_id: [0x11; 16],
                sequence: 3,
                payload: ChunkPayload::Data {
                    value: serde_json::json!({"n": 1}),
                },
                sig: [0; 64],
            };
            chunk.sig = sign_prehash_rfc6979(&secret, chunk_digest(&chunk, &BINDING)?.as_bytes())?;
            verify_chunk_content(&chunk, &BINDING, &keys)
        }
        Family::Credit => {
            let mut credit = OutletStreamCredit {
                request_id: [0x11; 16],
                grant: 4,
                monotonic_seq: 1,
                sig: [0; 64],
            };
            credit.sig =
                sign_prehash_rfc6979(&secret, credit_digest(&credit, &BINDING).as_bytes())?;
            verify_credit_content(&credit, &BINDING, &keys)
        }
        Family::Cancel => {
            let mut cancel = OutletStreamCancel {
                request_id: [0x11; 16],
                next_seq: 5,
                sig: [0; 64],
            };
            cancel.sig =
                sign_prehash_rfc6979(&secret, cancel_digest(&cancel, &BINDING).as_bytes())?;
            verify_cancel_content(&cancel, &BINDING, &keys)
        }
    })
}

const FAMILIES: [Family; 3] = [Family::Chunk, Family::Credit, Family::Cancel];

fn watched(attested_at: [u8; 32], boundary: Option<u64>) -> Vec<WatchedKey> {
    vec![WatchedKey {
        key: point(2),
        attested_at,
        boundary,
    }]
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
    let watched = watched(inception, Some(BOUNDARY));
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
    let watched = watched(inception, Some(BOUNDARY));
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
    let watched = watched(inception, Some(BOUNDARY));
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

#[test]
fn credit_digest_binds_the_stream_epoch() {
    let credit = OutletStreamCredit {
        request_id: [0x11; 16],
        grant: 4,
        monotonic_seq: 1,
        sig: [0; 64],
    };
    let later = StreamBinding {
        stream_epoch: 5,
        ..BINDING
    };
    assert_ne!(
        credit_digest(&credit, &BINDING),
        credit_digest(&credit, &later)
    );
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
    let mut chunk = OutletStreamChunk {
        request_id: [0x11; 16],
        sequence: 3,
        payload: ChunkPayload::Data {
            value: serde_json::json!({"n": 1}),
        },
        sig: [0; 64],
    };
    chunk.sig = sign_prehash_rfc6979(&key(4), chunk_digest(&chunk, &BINDING)?.as_bytes())?;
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
