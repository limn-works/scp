//! Tests of the storage key wrap through custody and of the store driven by
//! it.
//!
//! `KemCountingCustody` is an in-memory custody that answers `decapsulate`
//! with the real MLKEM1024-P384 decapsulation of the key it holds, as every
//! backend must, and counts each call. The host key signs through a
//! [`CompositeCommandSigner`] over a seeded composite key.

#![cfg(test)]

use std::sync::Arc;

use scp_crypto::CustodyFailureKind;
use scp_platform::traits::{KeyCustody, KeyHandle, KeyType};
use scp_protocol::context::ContextError;
use scp_runtime_types::crypto::forgeries::seeded_key;
use scp_runtime_types::crypto::kem_counting_custody::{KemCountingCustody, PublicKeyFault};

use super::*;
use crate::crypto::wrapping::ErasedCustody;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const GENESIS: [u8; 32] = [0x47; 32];

/// A custody holding one MLKEM1024-P384 host wrapping key, its handle and
/// its public key.
async fn host_key(
    custody: &Arc<KemCountingCustody>,
) -> Result<(KeyHandle, MlKem1024P384PublicKey), Box<dyn std::error::Error>> {
    let handle = custody.generate_keypair(KeyType::HpkeMlKem1024P384).await?;
    let public = custody.public_key(&handle).await?;
    Ok((
        handle,
        MlKem1024P384PublicKey::from_bytes(public.as_bytes())?,
    ))
}

/// The signer of a host key, over the composite key seeded by `seed`.
fn host_signer_of(seed: u8) -> Result<CompositeCommandSigner, Box<dyn std::error::Error>> {
    let key = seeded_key(seed).map_err(|e| e as Box<dyn std::error::Error>)?;
    Ok(CompositeCommandSigner::new(Arc::new(key)))
}

/// The signer of the host key every test's host wrapping key sits beside.
fn host_signer() -> Result<CompositeCommandSigner, Box<dyn std::error::Error>> {
    host_signer_of(0x31)
}

fn key_of(byte: u8) -> StorageKey {
    StorageKey::from_bytes(Zeroizing::new([byte; 32]))
}

/// Whether the store file in `dir` holds no wrap: an open of it refuses
/// with `NoStorageKeyWrap`. A create whose wrap failed leaves the file so.
fn holds_no_wrap(dir: &tempfile::TempDir) -> Result<bool, Box<dyn std::error::Error>> {
    let fence = ConnectionFence::new()?;
    Ok(matches!(
        SealedStore::open_file(&fence, &dir.path().join("context.db")),
        Err(ContextStoreError::NoStorageKeyWrap)
    ))
}

/// A config for a store file in `dir`, under a fence of its own.
fn config_in(dir: &tempfile::TempDir) -> Result<ContextStoreConfig, scp_sqlite_pools::PoolsError> {
    Ok(ContextStoreConfig {
        path: dir.path().join("context.db"),
        genesis_hash: GENESIS,
        fence: ConnectionFence::new()?,
    })
}

impl ContextSealedStorage {
    /// The current storage key's bytes, so a test compares keys across
    /// stores and rotations.
    fn storage_key_bytes_for_test(&self) -> Option<[u8; 32]> {
        match &self.body {
            Body::Open(body) => Some(body.storage_key_bytes_for_test()),
            Body::Closed | Body::Lost => None,
        }
    }
}

/// Whether `error` is a custody timeout (`SCP-CRYPTO-4062`).
fn is_custody_timeout(error: &ContextStoreError) -> bool {
    matches!(
        error,
        ContextStoreError::Custody(ContextError::Custody(failure))
            if failure.kind == CustodyFailureKind::TimedOut
    )
}

/// A wrap sealed to the host wrapping key opens through custody to the same
/// key. The seal itself asks custody nothing; the open that checks it costs
/// one `decapsulate`, and each open after it one more.
#[tokio::test]
async fn context_store_hpke_round_trips_mlkem1024p384() -> TestResult {
    let custody = Arc::new(KemCountingCustody::new());
    let (handle, _) = host_key(&custody).await?;
    let erased = ErasedCustody(Arc::clone(&custody));
    let signer = host_signer()?;
    let host = HostWrapping::new(&erased, &handle, &signer).await?;

    let wrap = host.wrap(&GENESIS, 3, &key_of(0x5a)).await?;
    assert_eq!(custody.decapsulate_calls(), 1);
    assert_eq!(
        wrap.as_bytes().len(),
        scp_protocol::context::state_wrap::STORAGE_KEY_WRAP_LEN
    );
    let opened = host.open(&GENESIS, 3, &wrap).await?;
    assert_eq!(opened.as_bytes(), &[0x5a; 32]);
    assert_eq!(custody.decapsulate_calls(), 2);

    // The wrap binds its state_key_seq and genesis hash.
    assert!(matches!(
        host.open(&GENESIS, 4, &wrap).await,
        Err(ContextStoreError::WrapOpenFailed { state_key_seq: 4 })
    ));
    assert!(matches!(
        host.open(&[0x48; 32], 3, &wrap).await,
        Err(ContextStoreError::WrapOpenFailed { state_key_seq: 3 })
    ));
    Ok(())
}

/// A wrap signed by another host key is refused before custody is asked:
/// the open verifies the host key's signature first (`05-contexts.md`
/// §5.16.2 item 8), so a seal some other party made to the public host
/// wrapping key never reaches `decapsulate`.
#[tokio::test]
async fn wrap_signed_by_another_host_key_is_refused_before_custody() -> TestResult {
    let custody = Arc::new(KemCountingCustody::new());
    let (handle, _) = host_key(&custody).await?;
    let erased = ErasedCustody(Arc::clone(&custody));
    let signer = host_signer()?;
    let other = host_signer_of(0x32)?;
    let host = HostWrapping::new(&erased, &handle, &signer).await?;
    let other_host = HostWrapping::new(&erased, &handle, &other).await?;

    let forged = other_host.wrap(&GENESIS, 0, &key_of(0x66)).await?;
    let before = custody.decapsulate_calls();
    assert!(matches!(
        host.open(&GENESIS, 0, &forged).await,
        Err(ContextStoreError::WrapOpenFailed { state_key_seq: 0 })
    ));
    assert_eq!(custody.decapsulate_calls(), before, "custody was asked");
    // Positive control: the host's own wrap opens.
    let own = host.wrap(&GENESIS, 0, &key_of(0x66)).await?;
    assert_eq!(host.open(&GENESIS, 0, &own).await?.as_bytes(), &[0x66; 32]);
    Ok(())
}

/// `HostWrapping::new` takes its host wrapping key from custody for its
/// handle, and refuses a custody that refuses or reports an invalid point.
#[tokio::test]
async fn host_wrapping_reads_its_key_from_custody() -> TestResult {
    let custody = Arc::new(KemCountingCustody::new());
    let (handle_a, public_a) = host_key(&custody).await?;
    let (handle_b, public_b) = host_key(&custody).await?;
    let erased = ErasedCustody(Arc::clone(&custody));
    let signer = host_signer()?;

    let host_a = HostWrapping::new(&erased, &handle_a, &signer).await?;
    let host_b = HostWrapping::new(&erased, &handle_b, &signer).await?;
    assert_eq!(host_a.host_wrap_key(), &public_a);
    assert_eq!(host_b.host_wrap_key(), &public_b);

    custody.set_public_key_fault(Some(PublicKeyFault::Bytes(vec![0x04; 65])));
    assert!(matches!(
        HostWrapping::new(&erased, &handle_a, &signer).await,
        Err(ContextStoreError::InvalidCustodyKey)
    ));
    custody.set_public_key_fault(Some(PublicKeyFault::Refuse("refused".into())));
    assert!(matches!(
        HostWrapping::new(&erased, &handle_a, &signer).await,
        Err(ContextStoreError::Custody(ContextError::Custody(_)))
    ));
    assert_eq!(custody.decapsulate_calls(), 0);
    Ok(())
}

/// When custody's decapsulation is wrong, the sealed wrap does not open, and the
/// store refuses instead of keeping it: no store file holds a wrap.
#[tokio::test]
async fn wrap_is_opened_before_it_is_returned() -> TestResult {
    let dir = tempfile::tempdir()?;
    let custody = Arc::new(KemCountingCustody::new());
    let (handle, _) = host_key(&custody).await?;
    let erased = ErasedCustody(Arc::clone(&custody));
    let signer = host_signer()?;
    let host = HostWrapping::new(&erased, &handle, &signer).await?;

    custody.corrupt_next_decapsulate();
    let result = create_context_store(&host, config_in(&dir)?).await;
    assert!(
        matches!(
            result,
            Err(ContextStoreError::WrapOpenFailed { state_key_seq: 0 })
        ),
        "{result:?}"
    );
    assert!(holds_no_wrap(&dir)?, "the refused wrap was kept");
    // Positive control: the same call with a correct decapsulation creates
    // the store.
    create_context_store(&host, config_in(&dir)?).await?;
    Ok(())
}

/// A custody that refuses `decapsulate` (here, a handle it no longer holds)
/// surfaces as a custody error, not as a store.
#[tokio::test]
async fn open_refuses_handle_custody_does_not_hold() -> TestResult {
    let dir = tempfile::tempdir()?;
    let custody = Arc::new(KemCountingCustody::new());
    let (handle, _) = host_key(&custody).await?;
    let erased = ErasedCustody(Arc::clone(&custody));
    let signer = host_signer()?;
    let host = HostWrapping::new(&erased, &handle, &signer).await?;
    let store = create_context_store(&host, config_in(&dir)?).await?;
    // `end` returns once the connection closed; a dropped handle drops
    // its body later, on a blocking thread, and the open could then find
    // the file still locked.
    assert!(matches!(store.end().await, StoreEnd::Closed));
    custody.destroy_key(&handle).await?;
    assert!(matches!(
        open_context_store(&host, config_in(&dir)?).await,
        Err(ContextStoreError::Custody(ContextError::Custody(_)))
    ));
    Ok(())
}

/// A custody that never answers is one typed timeout on create, open and
/// rotate: the create leaves no wrap, and the rotation and open change no
/// stored value.
#[tokio::test(start_paused = true)]
async fn custody_timeout_is_one_typed_error() -> TestResult {
    let dir = tempfile::tempdir()?;
    let custody = Arc::new(KemCountingCustody::new());
    let (handle, _) = host_key(&custody).await?;
    let erased = ErasedCustody(Arc::clone(&custody));
    let signer = host_signer()?;
    let host = HostWrapping::new(&erased, &handle, &signer).await?;

    custody.set_decapsulate_hang(true);
    let created = create_context_store(&host, config_in(&dir)?).await;
    assert!(
        created.as_ref().is_err_and(is_custody_timeout),
        "{created:?}"
    );
    assert!(holds_no_wrap(&dir)?, "the timed-out create kept a wrap");

    custody.set_decapsulate_hang(false);
    let mut store = create_context_store(&host, config_in(&dir)?).await?;
    store.put(ObjectKind::Chain, "entry/0", b"zero").await?;

    custody.set_decapsulate_hang(true);
    let rotated = rotate_context_store(&mut store, &host).await;
    assert!(
        rotated.as_ref().is_err_and(is_custody_timeout),
        "{rotated:?}"
    );
    assert_eq!(store.state_key_seq(), 0);
    // `end` returns once the connection closed; a dropped handle drops
    // its body later, on a blocking thread.
    assert!(matches!(store.end().await, StoreEnd::Closed));

    let opened = open_context_store(&host, config_in(&dir)?).await;
    assert!(opened.as_ref().is_err_and(is_custody_timeout), "{opened:?}");

    custody.set_public_key_fault(Some(PublicKeyFault::Hang));
    let host_err = HostWrapping::new(&erased, &handle, &signer).await;
    assert!(
        host_err.as_ref().is_err_and(is_custody_timeout),
        "{host_err:?}"
    );

    custody.set_decapsulate_hang(false);
    let mut store = open_context_store(&host, config_in(&dir)?).await?;
    assert_eq!(store.state_key_seq(), 0);
    assert_eq!(
        store
            .get(ObjectKind::Chain, "entry/0")
            .await?
            .map(|v| v.to_vec()),
        Some(b"zero".to_vec())
    );
    Ok(())
}

/// Create, write, rotate to another host wrapping key, close, and reopen
/// through the new key: every value returns, and the old key no longer
/// opens the store.
#[tokio::test]
async fn store_created_rotated_and_reopened_through_custody() -> TestResult {
    let dir = tempfile::tempdir()?;
    let custody = Arc::new(KemCountingCustody::new());
    let (handle_a, _) = host_key(&custody).await?;
    let (handle_b, _) = host_key(&custody).await?;
    let erased = ErasedCustody(Arc::clone(&custody));
    let signer = host_signer()?;
    let host_a = HostWrapping::new(&erased, &handle_a, &signer).await?;
    let signer_b = host_signer_of(0x33)?;
    let host_b = HostWrapping::new(&erased, &handle_b, &signer_b).await?;

    let mut store = create_context_store(&host_a, config_in(&dir)?).await?;
    store.put(ObjectKind::Chain, "entry/0", b"zero").await?;
    let fresh = rotate_context_store(&mut store, &host_b).await?;
    assert_eq!(fresh.state_key_seq(), 1);
    // `end` returns once the connection closed; a dropped handle drops
    // its body later, on a blocking thread.
    assert!(matches!(store.end().await, StoreEnd::Closed));

    assert!(matches!(
        open_context_store(&host_a, config_in(&dir)?).await,
        Err(ContextStoreError::WrapOpenFailed { state_key_seq: 1 })
    ));
    let mut store = open_context_store(&host_b, config_in(&dir)?).await?;
    assert_eq!(store.state_key_seq(), 1);
    assert_eq!(
        store
            .get(ObjectKind::Chain, "entry/0")
            .await?
            .map(|v| v.to_vec()),
        Some(b"zero".to_vec())
    );
    Ok(())
}

/// A second store and a rotation each draw a new storage key: the keys the
/// stores hold differ, and no key repeats across a rotation.
#[tokio::test]
async fn rotation_and_second_store_draw_new_keys() -> TestResult {
    let dir_a = tempfile::tempdir()?;
    let dir_b = tempfile::tempdir()?;
    let custody = Arc::new(KemCountingCustody::new());
    let (handle, _) = host_key(&custody).await?;
    let erased = ErasedCustody(Arc::clone(&custody));
    let signer = host_signer()?;
    let host = HostWrapping::new(&erased, &handle, &signer).await?;

    let mut store_a = create_context_store(&host, config_in(&dir_a)?).await?;
    let store_b = create_context_store(&host, config_in(&dir_b)?).await?;
    let first = store_a.storage_key_bytes_for_test().ok_or("closed")?;
    assert_ne!(first, store_b.storage_key_bytes_for_test().ok_or("closed")?);
    rotate_context_store(&mut store_a, &host).await?;
    let second = store_a.storage_key_bytes_for_test().ok_or("closed")?;
    assert_ne!(first, second);
    rotate_context_store(&mut store_a, &host).await?;
    assert_ne!(
        second,
        store_a.storage_key_bytes_for_test().ok_or("closed")?
    );
    assert_ne!(first, store_a.storage_key_bytes_for_test().ok_or("closed")?);
    Ok(())
}

/// Every operation of the async handle reaches the file (`put`, `get`,
/// `list_names`, `delete` and `delete_prefix`), and the seq and count it
/// reports follow each one.
#[tokio::test]
async fn async_operations_reach_the_file() -> TestResult {
    let dir = tempfile::tempdir()?;
    let custody = Arc::new(KemCountingCustody::new());
    let (handle, _) = host_key(&custody).await?;
    let erased = ErasedCustody(Arc::clone(&custody));
    let signer = host_signer()?;
    let host = HostWrapping::new(&erased, &handle, &signer).await?;

    let mut store = create_context_store(&host, config_in(&dir)?).await?;
    assert_eq!(store.write_count(), 1);
    for name in ["group/a", "group/b", "other"] {
        store
            .put(ObjectKind::MlsState, name, name.as_bytes())
            .await?;
    }
    assert_eq!(store.write_count(), 7);
    assert_eq!(
        store.list_names(ObjectKind::MlsState, "group/").await?,
        ["group/a", "group/b"]
    );
    assert!(store.delete(ObjectKind::MlsState, "other").await?);
    assert!(!store.delete(ObjectKind::MlsState, "other").await?);
    assert_eq!(
        store.delete_prefix(ObjectKind::MlsState, "group/").await?,
        2
    );
    assert_eq!(
        store.list_names(ObjectKind::MlsState, "").await?,
        [] as [String; 0]
    );
    rotate_context_store(&mut store, &host).await?;
    assert_eq!((store.state_key_seq(), store.write_count()), (1, 1));
    // `end` returns once the connection closed; a dropped handle drops
    // its body later, on a blocking thread.
    assert!(matches!(store.end().await, StoreEnd::Closed));

    let mut store = open_context_store(&host, config_in(&dir)?).await?;
    assert!(store.get(ObjectKind::MlsState, "group/a").await?.is_none());
    assert_eq!(store.genesis_hash(), &GENESIS);
    Ok(())
}

/// An operation whose future is dropped while its work runs on the blocking
/// pool leaves the store usable: its work finishes and commits, and the next
/// operation on the same store takes the body back first, with no reopen,
/// no sleep and no retry. A second operation dropped while it waits for that
/// task leaves the task kept as well.
#[tokio::test]
async fn dropped_operation_leaves_store_usable() -> TestResult {
    let dir = tempfile::tempdir()?;
    let custody = Arc::new(KemCountingCustody::new());
    let (handle, _) = host_key(&custody).await?;
    let erased = ErasedCustody(Arc::clone(&custody));
    let signer = host_signer()?;
    let host = HostWrapping::new(&erased, &handle, &signer).await?;
    let mut store = create_context_store(&host, config_in(&dir)?).await?;

    // The work waits for `release`, so the first poll finds it running.
    let (release, wait) = std::sync::mpsc::channel::<()>();
    let mut put = Box::pin(store.on_blocking_pool(move |body| {
        wait.recv().map_err(|_| ContextStoreError::StoreClosed)?;
        body.put(ObjectKind::Chain, "entry/0", b"zero")
    }));
    assert!(futures::poll!(put.as_mut()).is_pending());
    drop(put);
    assert!(store.in_flight.is_some() && matches!(store.body, Body::Lost));

    // A get dropped while it waits for that task keeps the task too.
    let mut waiting = Box::pin(store.get(ObjectKind::Chain, "entry/0"));
    assert!(futures::poll!(waiting.as_mut()).is_pending());
    drop(waiting);
    assert!(store.in_flight.is_some());

    release.send(())?;
    assert_eq!(
        store
            .get(ObjectKind::Chain, "entry/0")
            .await?
            .map(|v| v.to_vec()),
        Some(b"zero".to_vec())
    );
    assert!(store.in_flight.is_none());
    assert_eq!(store.write_count(), 3);
    store.put(ObjectKind::Chain, "entry/1", b"one").await?;
    assert_eq!(
        store.list_names(ObjectKind::Chain, "").await?,
        ["entry/0", "entry/1"]
    );
    assert_eq!(
        rotate_context_store(&mut store, &host)
            .await?
            .state_key_seq(),
        1
    );
    Ok(())
}

/// A rotation that is the first call after a dropped operation takes the
/// body back from that operation's task before it reads the next seq, and
/// leaves no finished task kept: it reaches seq 1, the held put's value reads
/// back under the new key, and later calls run on the same store.
#[tokio::test]
async fn rotation_first_after_dropped_operation() -> TestResult {
    let dir = tempfile::tempdir()?;
    let custody = Arc::new(KemCountingCustody::new());
    let (handle, _) = host_key(&custody).await?;
    let erased = ErasedCustody(Arc::clone(&custody));
    let signer = host_signer()?;
    let host = HostWrapping::new(&erased, &handle, &signer).await?;
    let mut store = create_context_store(&host, config_in(&dir)?).await?;

    // The work waits for `release`, so the first poll finds it running.
    let (release, wait) = std::sync::mpsc::channel::<()>();
    let mut put = Box::pin(store.on_blocking_pool(move |body| {
        wait.recv().map_err(|_| ContextStoreError::StoreClosed)?;
        body.put(ObjectKind::Chain, "entry/0", b"zero")
    }));
    assert!(futures::poll!(put.as_mut()).is_pending());
    drop(put);
    release.send(())?;

    let fresh = rotate_context_store(&mut store, &host).await?;
    assert_eq!(fresh.state_key_seq(), 1);
    assert_eq!(store.state_key_seq(), 1);
    assert_eq!(store.list_names(ObjectKind::Chain, "").await?, ["entry/0"]);
    assert_eq!(
        store
            .get(ObjectKind::Chain, "entry/0")
            .await?
            .map(|v| v.to_vec()),
        Some(b"zero".to_vec())
    );
    // `end` returns once the connection closed; a dropped handle drops
    // its body later, on a blocking thread.
    assert!(matches!(store.end().await, StoreEnd::Closed));
    let mut store = open_context_store(&host, config_in(&dir)?).await?;
    assert_eq!(store.state_key_seq(), 1);
    assert_eq!(
        store
            .get(ObjectKind::Chain, "entry/0")
            .await?
            .map(|v| v.to_vec()),
        Some(b"zero".to_vec())
    );
    Ok(())
}

/// A put dropped after one poll, through the public surface: whether or not
/// its work had finished, the next operation on the same store runs, and
/// sees the value the put committed.
#[tokio::test]
async fn dropped_public_put_leaves_store_usable() -> TestResult {
    let dir = tempfile::tempdir()?;
    let custody = Arc::new(KemCountingCustody::new());
    let (handle, _) = host_key(&custody).await?;
    let erased = ErasedCustody(Arc::clone(&custody));
    let signer = host_signer()?;
    let host = HostWrapping::new(&erased, &handle, &signer).await?;
    let mut store = create_context_store(&host, config_in(&dir)?).await?;

    let mut put = Box::pin(store.put(ObjectKind::Chain, "entry/0", b"zero"));
    let first = futures::poll!(put.as_mut());
    drop(put);
    if let std::task::Poll::Ready(result) = first {
        result?;
    }
    assert_eq!(store.list_names(ObjectKind::Chain, "").await?, ["entry/0"]);
    assert_eq!(
        store
            .get(ObjectKind::Chain, "entry/0")
            .await?
            .map(|v| v.to_vec()),
        Some(b"zero".to_vec())
    );
    Ok(())
}

/// The bytes of the store file and its write-ahead log and shared-memory
/// files, each absent file as `None`.
fn store_files(path: &std::path::Path) -> [Option<Vec<u8>>; 3] {
    ["", "-wal", "-shm"].map(|suffix| {
        let mut name = path.as_os_str().to_owned();
        name.push(suffix);
        std::fs::read(name).ok()
    })
}

/// Whether `result` is the closed-store error.
fn is_closed<T>(result: &Result<T, ContextStoreError>) -> bool {
    matches!(result, Err(ContextStoreError::StoreClosed))
}

/// Once the store's fence begins the process's exit (through
/// `scp_sqlite_pools::fence_for_testing`, the entry point that crate gives
/// tests), every store operation, an open and a create under that fence
/// return `StoreClosed`, the store's own close reports the leaked
/// connection, and every file is left as it was
/// (`17-persistence-and-storage.md` §17.6).
#[tokio::test]
async fn fenced_store_refuses_every_operation() -> TestResult {
    let dir = tempfile::tempdir()?;
    let custody = Arc::new(KemCountingCustody::new());
    let (handle, _) = host_key(&custody).await?;
    let erased = ErasedCustody(Arc::clone(&custody));
    let signer = host_signer()?;
    let host = HostWrapping::new(&erased, &handle, &signer).await?;
    let config = config_in(&dir)?;
    let mut store = create_context_store(&host, config.clone()).await?;
    store.put(ObjectKind::Chain, "entry/0", b"zero").await?;
    store.put(ObjectKind::MlsState, "group", b"mls").await?;
    // Positive control: before the fence, each operation runs.
    assert_eq!(store.list_names(ObjectKind::Chain, "").await?, ["entry/0"]);
    let before = store_files(&config.path);

    scp_sqlite_pools::fence_for_testing(&config.fence)?;

    assert!(is_closed(
        &store.put(ObjectKind::Chain, "entry/1", b"one").await
    ));
    assert!(is_closed(&store.get(ObjectKind::Chain, "entry/0").await));
    assert!(is_closed(
        &store.delete(ObjectKind::MlsState, "group").await
    ));
    assert!(is_closed(
        &store.delete_prefix(ObjectKind::Chain, "entry/").await
    ));
    assert!(is_closed(&store.list_names(ObjectKind::Chain, "").await));
    assert!(is_closed(&rotate_context_store(&mut store, &host).await));
    assert_eq!(store.state_key_seq(), 0, "the refused rotation kept seq 0");
    assert!(is_closed(&open_context_store(&host, config.clone()).await));
    let other = dir.path().join("other.db");
    let created = create_context_store(
        &host,
        ContextStoreConfig {
            path: other.clone(),
            genesis_hash: GENESIS,
            fence: config.fence.clone(),
        },
    )
    .await;
    assert!(is_closed(&created));
    assert_eq!(
        store_files(&other),
        [None, None, None],
        "create made no file"
    );
    // The store's own close after the fence runs no `SQLCipher` code: it
    // leaks the connection with its file lock and reports the leak.
    let closed = store.close().await;
    assert!(
        matches!(
            closed,
            Err(ContextStoreError::Connection(
                scp_sqlite_pools::PoolsError::ProcessExiting
            ))
        ),
        "{closed:?}"
    );
    assert_eq!(store_files(&config.path), before, "no file changed");
    Ok(())
}

/// After the store's own close every operation returns `StoreClosed`, a
/// second close returns `Ok`, the fence is not fenced (a new store opens
/// under it), and the file is released, so it opens again.
#[tokio::test]
async fn closed_store_refuses_every_operation() -> TestResult {
    let dir = tempfile::tempdir()?;
    let custody = Arc::new(KemCountingCustody::new());
    let (handle, _) = host_key(&custody).await?;
    let erased = ErasedCustody(Arc::clone(&custody));
    let signer = host_signer()?;
    let host = HostWrapping::new(&erased, &handle, &signer).await?;
    let config = config_in(&dir)?;
    let mut store = create_context_store(&host, config.clone()).await?;
    store.put(ObjectKind::Chain, "entry/0", b"zero").await?;

    store.close().await?;

    assert!(is_closed(
        &store.put(ObjectKind::Chain, "entry/1", b"one").await
    ));
    assert!(is_closed(&store.get(ObjectKind::Chain, "entry/0").await));
    assert!(is_closed(&store.delete(ObjectKind::Chain, "entry/0").await));
    assert!(is_closed(
        &store.delete_prefix(ObjectKind::Chain, "entry/").await
    ));
    assert!(is_closed(&store.list_names(ObjectKind::Chain, "").await));
    assert!(is_closed(&rotate_context_store(&mut store, &host).await));
    store.close().await?;

    // The close released the file's lock while `store` is still alive, and
    // the fence it closed under opens a store again.
    let mut reopened = open_context_store(&host, config).await?;
    assert_eq!(
        reopened
            .get(ObjectKind::Chain, "entry/0")
            .await?
            .map(|v| v.to_vec()),
        Some(b"zero".to_vec())
    );
    drop(store);
    Ok(())
}

/// The close truncates the write-ahead log and closes the file's last
/// connection, so `SQLite` removes the `-wal` file while the handle is still
/// alive; the context host's `Stop` relies on it (RCTX-015).
#[tokio::test]
async fn close_removes_the_wal_file() -> TestResult {
    let dir = tempfile::tempdir()?;
    let custody = Arc::new(KemCountingCustody::new());
    let (handle, _) = host_key(&custody).await?;
    let erased = ErasedCustody(Arc::clone(&custody));
    let signer = host_signer()?;
    let host = HostWrapping::new(&erased, &handle, &signer).await?;
    let config = config_in(&dir)?;
    let mut wal = config.path.as_os_str().to_owned();
    wal.push("-wal");
    let wal = PathBuf::from(wal);
    let mut store = create_context_store(&host, config).await?;
    store.put(ObjectKind::Chain, "entry/0", b"zero").await?;
    assert!(
        wal.exists(),
        "an open store in WAL mode keeps its -wal file"
    );

    store.close().await?;
    assert!(
        !wal.exists(),
        "closing the last connection removes the -wal file"
    );
    drop(store);
    Ok(())
}

/// A store handle on `dir`'s file, created through custody.
async fn probed_store(
    dir: &tempfile::TempDir,
) -> Result<(ContextStoreConfig, ContextSealedStorage), Box<dyn std::error::Error>> {
    let custody = Arc::new(KemCountingCustody::new());
    let (handle, _) = host_key(&custody).await?;
    let erased = ErasedCustody(Arc::clone(&custody));
    let signer = host_signer()?;
    let host = HostWrapping::new(&erased, &handle, &signer).await?;
    let config = config_in(dir)?;
    let mut store = create_context_store(&host, config.clone()).await?;
    store.put(ObjectKind::Chain, "entry/0", b"zero").await?;
    Ok((config, store))
}

/// An open store dropped inside a runtime drops its body on a blocking
/// thread, not on the thread of the task that dropped it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn open_store_dropped_in_a_runtime_drops_its_body_off_the_task_thread() -> TestResult {
    let dir = tempfile::tempdir()?;
    let (_config, mut store) = probed_store(&dir).await?;
    let mut probe = store.probe_for_test(ProbeClose::Real);
    let task_thread = std::thread::current().id();
    drop(store);
    let dropped_on = tokio::time::timeout(std::time::Duration::from_secs(10), probe.dropped_on())
        .await?
        .ok_or("the body never dropped")?;
    assert_ne!(dropped_on, task_thread);
    assert!(!probe.close_ran().await, "a drop is no close");
    Ok(())
}

/// Positive control: with no runtime current, an open store drops its body
/// on the dropping thread.
#[tokio::test]
async fn open_store_dropped_outside_a_runtime_drops_its_body_in_place() -> TestResult {
    let dir = tempfile::tempdir()?;
    let (_config, mut store) = probed_store(&dir).await?;
    let mut probe = store.probe_for_test(ProbeClose::Real);
    let dropper = std::thread::spawn(move || {
        let id = std::thread::current().id();
        drop(store);
        id
    });
    let dropper_thread = dropper.join().map_err(|_| "the dropping thread panicked")?;
    assert_eq!(probe.dropped_on().await, Some(dropper_thread));
    Ok(())
}

/// A store dropped inside a runtime while the finished task of an operation
/// whose future was dropped holds its body drops the body on a blocking
/// thread, not on the thread that dropped the handle: dropping a finished
/// task's `JoinHandle` would drop its output in place.
#[tokio::test]
async fn store_dropped_with_a_finished_operation_drops_its_body_off_the_task_thread() -> TestResult
{
    let dir = tempfile::tempdir()?;
    let (_config, mut store) = probed_store(&dir).await?;
    let mut probe = store.probe_for_test(ProbeClose::Real);
    // The task an operation leaves when its future is dropped, holding the
    // body it will hand back.
    let body = std::mem::replace(&mut store.body, Body::Lost);
    let task = tokio::spawn(async move { body });
    // On the current-thread runtime, one yield runs the spawned task to its
    // end before this task resumes.
    tokio::task::yield_now().await;
    assert!(task.is_finished(), "the operation's task has finished");
    store.in_flight = Some(task);
    let task_thread = std::thread::current().id();
    drop(store);
    let dropped_on = tokio::time::timeout(std::time::Duration::from_secs(10), probe.dropped_on())
        .await?
        .ok_or("the body never dropped")?;
    assert_ne!(dropped_on, task_thread);
    Ok(())
}

/// Once the store's fence began the process's exit, `end` leaks the
/// connection with its file lock and reports `NotClosed` with the lock held
/// until the process exits; the probe reports that the close ran.
#[tokio::test]
async fn a_store_ended_after_the_fence_reports_the_lock_held() -> TestResult {
    let dir = tempfile::tempdir()?;
    let (config, mut store) = probed_store(&dir).await?;
    let mut probe = store.probe_for_test(ProbeClose::Real);
    scp_sqlite_pools::fence_for_testing(&config.fence)?;
    let end = store.end().await;
    assert!(
        matches!(
            &end,
            StoreEnd::NotClosed {
                error: ContextStoreError::Connection(scp_sqlite_pools::PoolsError::ProcessExiting),
                lock: StoreLock::HeldUntilProcessExit,
            }
        ),
        "{end:?}"
    );
    assert!(probe.close_ran().await, "the close ran");
    Ok(())
}

/// `end` of a store whose close succeeds reports `Closed`, and the probe
/// reports that the close ran.
#[tokio::test]
async fn end_reports_a_closed_store() -> TestResult {
    let dir = tempfile::tempdir()?;
    let (_config, mut store) = probed_store(&dir).await?;
    let mut probe = store.probe_for_test(ProbeClose::Real);
    assert!(matches!(store.end().await, StoreEnd::Closed));
    assert!(probe.close_ran().await);
    assert!(!dir.path().join("context.db-wal").exists());
    Ok(())
}

/// `end` of a store whose close fails reports the close's error, ends the
/// connection itself, and reports the lock released: the file opens again
/// at once.
#[tokio::test]
async fn end_of_a_failed_close_ends_the_connection_and_reports_the_lock() -> TestResult {
    let dir = tempfile::tempdir()?;
    let custody = Arc::new(KemCountingCustody::new());
    let (handle, _) = host_key(&custody).await?;
    let erased = ErasedCustody(Arc::clone(&custody));
    let signer = host_signer()?;
    let host = HostWrapping::new(&erased, &handle, &signer).await?;
    let config = config_in(&dir)?;
    let mut store = create_context_store(&host, config.clone()).await?;
    store.put(ObjectKind::Chain, "entry/0", b"zero").await?;
    let mut probe = store.probe_for_test(ProbeClose::Fail);

    let ended = store.end().await;
    assert!(
        matches!(
            ended,
            StoreEnd::NotClosed {
                error: ContextStoreError::WalNotTruncated { .. },
                lock: StoreLock::Released,
            }
        ),
        "{ended:?}"
    );
    assert!(probe.close_ran().await);
    let mut reopened = open_context_store(&host, config).await?;
    assert_eq!(
        reopened
            .get(ObjectKind::Chain, "entry/0")
            .await?
            .map(|v| v.to_vec()),
        Some(b"zero".to_vec())
    );
    Ok(())
}

/// A successful close drops the body, so the handle holds no key: the
/// handle is `Closed`, a second close returns `Ok` and leaves it `Closed`,
/// and an operation returns `StoreClosed`.
#[tokio::test]
async fn close_drops_the_body() -> TestResult {
    let dir = tempfile::tempdir()?;
    let custody = Arc::new(KemCountingCustody::new());
    let (handle, _) = host_key(&custody).await?;
    let erased = ErasedCustody(Arc::clone(&custody));
    let signer = host_signer()?;
    let host = HostWrapping::new(&erased, &handle, &signer).await?;
    let mut store = create_context_store(&host, config_in(&dir)?).await?;
    store.put(ObjectKind::Chain, "entry/0", b"zero").await?;
    // Positive control: an open store holds its body.
    assert!(matches!(store.body, Body::Open(_)));

    store.close().await?;
    assert!(
        matches!(store.body, Body::Closed),
        "the close kept the body"
    );
    assert!(store.storage_key_bytes_for_test().is_none());
    store.close().await?;
    assert!(matches!(store.body, Body::Closed));
    assert!(is_closed(&store.get(ObjectKind::Chain, "entry/0").await));
    Ok(())
}

/// A close whose future is dropped after one poll still drops the body when
/// its blocking task succeeds: once the handle takes the task's state back,
/// it is `Closed`, not open with its keys.
#[tokio::test]
async fn dropped_close_drops_the_body() -> TestResult {
    let dir = tempfile::tempdir()?;
    let custody = Arc::new(KemCountingCustody::new());
    let (handle, _) = host_key(&custody).await?;
    let erased = ErasedCustody(Arc::clone(&custody));
    let signer = host_signer()?;
    let host = HostWrapping::new(&erased, &handle, &signer).await?;
    let mut store = create_context_store(&host, config_in(&dir)?).await?;

    let mut close = Box::pin(store.close());
    let first = futures::poll!(close.as_mut());
    drop(close);
    if let std::task::Poll::Ready(result) = first {
        result?;
    }
    store.take_back().await?;
    assert!(
        matches!(store.body, Body::Closed),
        "the dropped close kept the body"
    );
    assert!(is_closed(&store.get(ObjectKind::Chain, "entry/0").await));
    Ok(())
}

/// A close that fails keeps the body: the handle stays `Open`, reads the
/// value it held, and a later close succeeds.
#[tokio::test]
async fn failed_close_keeps_the_store() -> TestResult {
    let dir = tempfile::tempdir()?;
    let custody = Arc::new(KemCountingCustody::new());
    let (handle, _) = host_key(&custody).await?;
    let erased = ErasedCustody(Arc::clone(&custody));
    let signer = host_signer()?;
    let host = HostWrapping::new(&erased, &handle, &signer).await?;
    let mut store = create_context_store(&host, config_in(&dir)?).await?;
    store.put(ObjectKind::Chain, "entry/0", b"zero").await?;

    let failed = store
        .close_with(|body| {
            sealed::Closing::Kept(
                body,
                ContextStoreError::WalNotTruncated {
                    busy: 1,
                    log: 2,
                    checkpointed: 0,
                },
            )
        })
        .await;
    assert!(
        matches!(failed, Err(ContextStoreError::WalNotTruncated { .. })),
        "{failed:?}"
    );
    assert!(
        matches!(store.body, Body::Open(_)),
        "a failed close dropped the body"
    );
    assert_eq!(
        store
            .get(ObjectKind::Chain, "entry/0")
            .await?
            .map(|v| v.to_vec()),
        Some(b"zero".to_vec())
    );
    store.close().await?;
    assert!(matches!(store.body, Body::Closed));
    Ok(())
}

/// No driver calls custody for a store that will refuse: a rotation of a
/// closed, a lost and a fenced store, and a create under a fence that has
/// begun exit, each return `StoreClosed` with no decapsulation, so no wrap
/// is sealed.
#[tokio::test]
async fn refused_drivers_call_no_custody() -> TestResult {
    let custody = Arc::new(KemCountingCustody::new());
    let (handle, _) = host_key(&custody).await?;
    let erased = ErasedCustody(Arc::clone(&custody));
    let signer = host_signer()?;
    let host = HostWrapping::new(&erased, &handle, &signer).await?;

    // Positive control: a rotation of an open store seals a wrap.
    let open_dir = tempfile::tempdir()?;
    let mut open = create_context_store(&host, config_in(&open_dir)?).await?;
    let before = custody.decapsulate_calls();
    rotate_context_store(&mut open, &host).await?;
    assert!(
        custody.decapsulate_calls() > before,
        "a rotation seals a wrap"
    );

    let closed_dir = tempfile::tempdir()?;
    let mut closed = create_context_store(&host, config_in(&closed_dir)?).await?;
    closed.close().await?;
    let before = custody.decapsulate_calls();
    assert!(is_closed(&rotate_context_store(&mut closed, &host).await));
    assert_eq!(custody.decapsulate_calls(), before, "closed store");

    let lost_dir = tempfile::tempdir()?;
    let mut lost = create_context_store(&host, config_in(&lost_dir)?).await?;
    let panicked = lost
        .on_blocking_pool(|_| -> Result<(), ContextStoreError> {
            std::panic::resume_unwind(Box::new("an operation's task panics"))
        })
        .await;
    assert!(matches!(
        panicked,
        Err(ContextStoreError::BlockingTaskFailed(_))
    ));
    assert!(matches!(lost.body, Body::Lost));
    let before = custody.decapsulate_calls();
    assert!(is_closed(&rotate_context_store(&mut lost, &host).await));
    assert_eq!(custody.decapsulate_calls(), before, "lost store");

    let fenced_dir = tempfile::tempdir()?;
    let config = config_in(&fenced_dir)?;
    let mut fenced = create_context_store(&host, config.clone()).await?;
    scp_sqlite_pools::fence_for_testing(&config.fence)?;
    let before = custody.decapsulate_calls();
    assert!(is_closed(&rotate_context_store(&mut fenced, &host).await));
    assert_eq!(custody.decapsulate_calls(), before, "fenced store");

    let created = create_context_store(
        &host,
        ContextStoreConfig {
            path: fenced_dir.path().join("other.db"),
            genesis_hash: GENESIS,
            fence: config.fence.clone(),
        },
    )
    .await;
    assert!(is_closed(&created));
    assert_eq!(
        custody.decapsulate_calls(),
        before,
        "create under a fenced fence"
    );
    Ok(())
}
