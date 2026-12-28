//! Each composite outlet stream signature made through a
//! [`CompositeCommandSigner`] is `Valid` under the content arm against the
//! signer's current key, and the three forgeries of PQ-014 criterion 1 are
//! not.

use std::sync::Arc;
use std::time::SystemTime;

use scp_crypto::SignatureContext;
use scp_crypto::signature_field::ScpSignature;
use scp_protocol::context::outlets::stream::ChunkPayload;
use scp_protocol::context::outlets::stream_content::{
    verify_cancel_content, verify_chunk_content, verify_credit_content,
};
use scp_protocol::crypto::class_arm::{ContentKeyState, ContentVerdict};
use scp_protocol::test_kel::{TestResult, incept, key};
use scp_runtime_types::crypto::forgeries::{Forgery, sign_active};

use super::*;

const CAVEATS: [u8; 32] = [0x5C; 32];
const BINDING: StreamBinding<'static> = StreamBinding {
    context_id: "ctx:host",
    outlet_id: "outlet-1",
    caveats_binding: &CAVEATS,
    stream_epoch: 3,
};
/// The epoch the messages are reached under, after the stream's epoch.
const REACHED_EPOCH: u64 = 5;

fn chunk(sig: ScpSignature) -> CompositeOutletStreamChunk {
    CompositeOutletStreamChunk {
        request_id: [0x11; 16],
        sequence: 0,
        payload: ChunkPayload::Progress {
            pct: 50,
            note: None,
        },
        sig,
    }
}

fn credit(sig: ScpSignature) -> CompositeOutletStreamCredit {
    CompositeOutletStreamCredit {
        request_id: [0x11; 16],
        grant: 2,
        monotonic_seq: 0,
        sig,
    }
}

fn cancel(sig: ScpSignature) -> CompositeOutletStreamCancel {
    CompositeOutletStreamCancel {
        request_id: [0x11; 16],
        next_seq: 1,
        sig,
    }
}

/// A placeholder signature by an unrelated key, which the signer under test
/// overwrites.
fn placeholder() -> TestResult<ScpSignature> {
    Ok(sign_active(&key(9)?, b"unsigned").map_err(|e| e.to_string())?)
}

#[tokio::test]
async fn stream_signatures_composite_signer_round_trips() -> TestResult {
    // `incept(1, 2, 3)` makes key 2 the `Current` `#active` key.
    let identity = incept(1, 2, 3)?;
    let state = identity.resolved()?;
    let keys = ContentKeyState {
        signer: &identity.identifier,
        state: &state,
        now: SystemTime::now(),
        watched: &[],
        reached_epoch: REACHED_EPOCH,
    };
    let operator = CompositeCommandSigner::new(Arc::new(key(2)?));
    let signed = sign_chunk(chunk(placeholder()?), &BINDING, &operator).await?;
    assert_eq!(
        verify_chunk_content(&signed, &BINDING, &keys),
        Ok(ContentVerdict::Valid)
    );
    let signed = sign_credit(credit(placeholder()?), &BINDING, &operator).await?;
    assert_eq!(
        verify_credit_content(&signed, &BINDING, &keys),
        Ok(ContentVerdict::Valid)
    );
    let signed = sign_cancel(cancel(placeholder()?), &BINDING, &operator).await?;
    assert_eq!(
        verify_cancel_content(&signed, &BINDING, &keys),
        Ok(ContentVerdict::Valid)
    );
    Ok(())
}

/// A chunk signed over the preimage's SHA-256, under the host context, or
/// with only its P-384 part genuine is not `Valid`.
#[tokio::test]
async fn stream_chunk_refuses_each_forgery() -> TestResult {
    let identity = incept(1, 2, 3)?;
    let state = identity.resolved()?;
    let keys = ContentKeyState {
        signer: &identity.identifier,
        state: &state,
        now: SystemTime::now(),
        watched: &[],
        reached_epoch: REACHED_EPOCH,
    };
    let active = key(2)?;
    let preimage = chunk_preimage(&chunk(placeholder()?), &BINDING)?;
    for forgery in Forgery::ALL {
        let forged = forgery
            .sign(&active, preimage.as_bytes(), SignatureContext::Active)
            .map_err(|e| e.to_string())?;
        let verdict = verify_chunk_content(&chunk(forged), &BINDING, &keys);
        assert_ne!(verdict, Ok(ContentVerdict::Valid), "{forgery:?}");
    }
    Ok(())
}

/// A credit grant under each forgery is not `Valid`.
#[tokio::test]
async fn stream_credit_refuses_each_forgery() -> TestResult {
    let identity = incept(1, 2, 3)?;
    let state = identity.resolved()?;
    let keys = ContentKeyState {
        signer: &identity.identifier,
        state: &state,
        now: SystemTime::now(),
        watched: &[],
        reached_epoch: REACHED_EPOCH,
    };
    let active = key(2)?;
    let preimage = credit_preimage(&credit(placeholder()?), &BINDING)?;
    for forgery in Forgery::ALL {
        let forged = forgery
            .sign(&active, preimage.as_bytes(), SignatureContext::Active)
            .map_err(|e| e.to_string())?;
        let verdict = verify_credit_content(&credit(forged), &BINDING, &keys);
        assert_ne!(verdict, Ok(ContentVerdict::Valid), "{forgery:?}");
    }
    Ok(())
}

/// A streaming cancel under each forgery is not `Valid`.
#[tokio::test]
async fn stream_cancel_refuses_each_forgery() -> TestResult {
    let identity = incept(1, 2, 3)?;
    let state = identity.resolved()?;
    let keys = ContentKeyState {
        signer: &identity.identifier,
        state: &state,
        now: SystemTime::now(),
        watched: &[],
        reached_epoch: REACHED_EPOCH,
    };
    let active = key(2)?;
    let preimage = cancel_preimage(&cancel(placeholder()?), &BINDING)?;
    for forgery in Forgery::ALL {
        let forged = forgery
            .sign(&active, preimage.as_bytes(), SignatureContext::Active)
            .map_err(|e| e.to_string())?;
        let verdict = verify_cancel_content(&cancel(forged), &BINDING, &keys);
        assert_ne!(verdict, Ok(ContentVerdict::Valid), "{forgery:?}");
    }
    Ok(())
}
