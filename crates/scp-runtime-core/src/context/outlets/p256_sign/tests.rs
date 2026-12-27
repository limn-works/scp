//! SCP-407 criterion 5: each outlet stream signature made through a
//! custody-backed P-256 [`CommandSigner`] is `Valid` under the content arm
//! against the signer's current key.

use std::time::SystemTime;

use scp_protocol::context::outlets::stream::ChunkPayload;
use scp_protocol::context::outlets::stream_content::{
    verify_cancel_content, verify_chunk_content, verify_credit_content,
};
use scp_protocol::crypto::class_arm::{ContentKeyState, ContentVerdict};
use scp_protocol::test_kel::TestResult;

use super::*;
use crate::test_signer::custody_identity;

const CAVEATS: [u8; 32] = [0x5C; 32];
const BINDING: StreamBinding<'static> = StreamBinding {
    context_id: "ctx:host",
    outlet_id: "outlet-1",
    caveats_binding: &CAVEATS,
    stream_epoch: 3,
};
/// The epoch the messages are reached under, after the stream's epoch.
const REACHED_EPOCH: u64 = 5;

#[tokio::test]
async fn stream_signatures_p256_signer_round_trips() -> TestResult {
    let signer = custody_identity().await?;
    let state = signer.identity.resolved()?;
    let keys = ContentKeyState {
        signer: &signer.identity.identifier,
        state: &state,
        now: SystemTime::now(),
        watched: &[],
        reached_epoch: REACHED_EPOCH,
    };
    let chunk = sign_chunk_p256(
        OutletStreamChunk {
            request_id: [0x11; 16],
            sequence: 0,
            payload: ChunkPayload::Progress {
                pct: 50,
                note: None,
            },
            sig: [0; 64],
        },
        &BINDING,
        &signer.signer,
    )
    .await?;
    assert_eq!(
        verify_chunk_content(&chunk, &BINDING, &keys),
        Ok(ContentVerdict::Valid)
    );
    let credit = sign_credit_p256(
        OutletStreamCredit {
            request_id: [0x11; 16],
            grant: 2,
            monotonic_seq: 0,
            sig: [0; 64],
        },
        &BINDING,
        &signer.signer,
    )
    .await?;
    assert_eq!(
        verify_credit_content(&credit, &BINDING, &keys),
        Ok(ContentVerdict::Valid)
    );
    let cancel = sign_cancel_p256(
        OutletStreamCancel {
            request_id: [0x11; 16],
            next_seq: 1,
            sig: [0; 64],
        },
        &BINDING,
        &signer.signer,
    )
    .await?;
    assert_eq!(
        verify_cancel_content(&cancel, &BINDING, &keys),
        Ok(ContentVerdict::Valid)
    );
    Ok(())
}
