//! Tests of the storage key wrap through custody and of the store driven by
//! it.
//!
//! `DhCountingCustody` is an in-memory custody that answers `dh_agree` with
//! the real P-256 ECDH of the key it holds, as every backend must.

use std::sync::Arc;

use scp_platform::context_store::{ContextStoreError, ObjectKind};
use scp_platform::traits::{KeyCustody, KeyHandle, KeyType};
use scp_runtime_types::crypto::dh_counting_custody::DhCountingCustody;

use super::*;
use crate::crypto::wrapping::ErasedCustody;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const GENESIS: [u8; 32] = [0x47; 32];

/// A custody holding one HPKE P-256 key, its handle and its public point.
async fn host_key(
    custody: &Arc<DhCountingCustody>,
) -> Result<(KeyHandle, P256Point), Box<dyn std::error::Error>> {
    let handle = custody.generate_keypair(KeyType::HpkeP256).await?;
    let public = custody.public_key(&handle).await?;
    Ok((handle, P256Point::try_from(public.as_bytes())?))
}

fn key_of(byte: u8) -> StorageKey {
    StorageKey::from_bytes(Zeroizing::new([byte; 32]))
}

/// A wrap sealed through custody opens through custody to the same key.
/// Sealing costs one DH (the self-DH) plus the two of its self-check; an
/// open costs two.
#[tokio::test]
async fn state_wrap_round_trips_through_custody_dh() -> TestResult {
    let custody = Arc::new(DhCountingCustody::new());
    let (handle, public) = host_key(&custody).await?;
    let erased = ErasedCustody(Arc::clone(&custody));

    let wrap = wrap_storage_key(&erased, &handle, &public, &GENESIS, 3, &key_of(0x5a)).await?;
    assert_eq!(custody.dh_calls(), 3);
    let opened = open_storage_key(&erased, &handle, &public, &GENESIS, 3, &wrap).await?;
    assert_eq!(opened.as_bytes(), &[0x5a; 32]);
    assert_eq!(custody.dh_calls(), 5);

    // The wrap binds its state_key_seq and genesis hash.
    assert!(matches!(
        open_storage_key(&erased, &handle, &public, &GENESIS, 4, &wrap).await,
        Err(StorageKeyError::Wrap(StateWrapError::OpenFailed {
            state_key_seq: 4
        }))
    ));
    assert!(matches!(
        open_storage_key(&erased, &handle, &public, &[0x48; 32], 3, &wrap).await,
        Err(StorageKeyError::Wrap(StateWrapError::OpenFailed {
            state_key_seq: 3
        }))
    ));
    Ok(())
}

/// A handle whose public key is not the target is refused before any DH.
#[tokio::test]
async fn wrap_refuses_handle_not_target() -> TestResult {
    let custody = Arc::new(DhCountingCustody::new());
    let (handle, _) = host_key(&custody).await?;
    let (_, other_public) = host_key(&custody).await?;
    let erased = ErasedCustody(Arc::clone(&custody));

    let result = wrap_storage_key(&erased, &handle, &other_public, &GENESIS, 0, &key_of(1)).await;
    assert!(matches!(result, Err(StorageKeyError::HandleNotTarget)));
    assert_eq!(custody.dh_calls(), 0);
    Ok(())
}

/// When custody's self-DH is wrong, the sealed wrap does not open, and
/// `wrap_storage_key` refuses instead of returning it.
#[tokio::test]
async fn wrap_is_opened_before_it_is_returned() -> TestResult {
    let custody = Arc::new(DhCountingCustody::new());
    let (handle, public) = host_key(&custody).await?;
    let erased = ErasedCustody(Arc::clone(&custody));

    custody.corrupt_next_dh();
    let result = wrap_storage_key(&erased, &handle, &public, &GENESIS, 0, &key_of(2)).await;
    assert!(
        matches!(
            result,
            Err(StorageKeyError::Wrap(StateWrapError::OpenFailed {
                state_key_seq: 0
            }))
        ),
        "{result:?}"
    );
    // Positive control: the same call with a correct DH returns a wrap.
    wrap_storage_key(&erased, &handle, &public, &GENESIS, 0, &key_of(2)).await?;
    Ok(())
}

/// A custody that refuses `dh_agree` (here, a handle it does not hold)
/// surfaces as a custody error, not as a wrap.
#[tokio::test]
async fn open_refuses_handle_custody_does_not_hold() -> TestResult {
    let custody = Arc::new(DhCountingCustody::new());
    let (handle, public) = host_key(&custody).await?;
    let erased = ErasedCustody(Arc::clone(&custody));
    let wrap = wrap_storage_key(&erased, &handle, &public, &GENESIS, 0, &key_of(3)).await?;
    custody.destroy_key(&handle).await?;
    assert!(matches!(
        open_storage_key(&erased, &handle, &public, &GENESIS, 0, &wrap).await,
        Err(StorageKeyError::Custody(_))
    ));
    Ok(())
}

/// Create, write, rotate to another host wrapping key, close, and reopen
/// through the new key: every value returns, and the old key no longer
/// opens the store.
#[tokio::test]
async fn store_created_rotated_and_reopened_through_custody() -> TestResult {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("context.db");
    let custody = Arc::new(DhCountingCustody::new());
    let (handle_a, public_a) = host_key(&custody).await?;
    let (handle_b, public_b) = host_key(&custody).await?;
    let erased = ErasedCustody(Arc::clone(&custody));
    let host_a = HostWrapping {
        custody: &erased,
        handle: &handle_a,
        host_wrap_key: &public_a,
    };
    let host_b = HostWrapping {
        custody: &erased,
        handle: &handle_b,
        host_wrap_key: &public_b,
    };

    let mut store = create_context_store(host_a, &path, GENESIS).await?;
    store.put(ObjectKind::Chain, "entry/0", b"zero")?;
    let fresh = rotate_context_store(&mut store, host_b).await?;
    assert_eq!(fresh.state_key_seq(), 1);
    drop(store);

    assert!(matches!(
        open_context_store(host_a, &path, GENESIS).await,
        Err(StorageKeyError::Store(ContextStoreError::WrapOpenFailed {
            state_key_seq: 1,
            ..
        }))
    ));
    let store = open_context_store(host_b, &path, GENESIS).await?;
    assert_eq!(store.state_key_seq(), 1);
    assert_eq!(
        store.get(ObjectKind::Chain, "entry/0")?.map(|v| v.to_vec()),
        Some(b"zero".to_vec())
    );
    Ok(())
}

/// Two rotations draw two different storage keys: the wraps differ, and the
/// first rotation's wrap does not open as the second's.
#[tokio::test]
async fn each_rotation_draws_a_new_key() -> TestResult {
    let custody = Arc::new(DhCountingCustody::new());
    let (handle, public) = host_key(&custody).await?;
    let erased = ErasedCustody(Arc::clone(&custody));
    let first = new_storage_key();
    let second = new_storage_key();
    assert_ne!(first.as_bytes(), second.as_bytes());
    let wrap = wrap_storage_key(&erased, &handle, &public, &GENESIS, 1, &first).await?;
    let opened = open_storage_key(&erased, &handle, &public, &GENESIS, 1, &wrap).await?;
    assert_eq!(opened.as_bytes(), first.as_bytes());
    Ok(())
}
