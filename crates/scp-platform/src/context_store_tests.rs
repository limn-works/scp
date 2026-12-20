//! Tests of the sealed context store.
//!
//! The wrap bytes here are random stand-ins: this crate stores a wrap and
//! never opens it, and `TestOpener` stands in for the custody that would open
//! it. `scp-runtime-core`'s `context::store` tests run real wraps through
//! custody.

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use rand::RngCore;
use rand::rngs::OsRng;
use zeroize::Zeroizing;

use super::*;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const GENESIS: [u8; 32] = [0x47; 32];

/// The storage key `00 01 .. 1f` of the external vectors.
fn vector_key() -> StorageKey {
    let mut bytes = [0u8; 32];
    for (i, b) in bytes.iter_mut().enumerate() {
        *b = u8::try_from(i).unwrap_or(0);
    }
    StorageKey::from_bytes(Zeroizing::new(bytes))
}

fn random_bytes<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    OsRng.fill_bytes(&mut out);
    out
}

fn random_key() -> (StorageKey, [u8; 32]) {
    let bytes = random_bytes::<32>();
    (StorageKey::from_bytes(Zeroizing::new(bytes)), bytes)
}

fn random_wrap() -> StoredWrap {
    StoredWrap {
        enc: random_bytes::<65>(),
        ct: random_bytes::<48>(),
    }
}

/// Opens a wrap by looking its bytes up in a table, as custody would open it,
/// and records every `state_key_seq` it was asked for.
#[derive(Default)]
struct TestOpener {
    keys: Vec<(StoredWrap, [u8; 32])>,
    asked: Mutex<Vec<u64>>,
}

#[derive(Debug, thiserror::Error)]
#[error("test opener holds no key for this wrap")]
struct NotHeld;

impl TestOpener {
    fn with(keys: &[(StoredWrap, [u8; 32])]) -> Self {
        Self {
            keys: keys.to_vec(),
            asked: Mutex::new(Vec::new()),
        }
    }

    fn asked(&self) -> Vec<u64> {
        self.asked
            .lock()
            .map(|asked| asked.clone())
            .unwrap_or_default()
    }
}

impl WrapOpener for TestOpener {
    type Error = NotHeld;

    async fn open_wrap(
        &self,
        state_key_seq: u64,
        wrap: &StoredWrap,
    ) -> Result<StorageKey, NotHeld> {
        if let Ok(mut asked) = self.asked.lock() {
            asked.push(state_key_seq);
        }
        self.keys
            .iter()
            .find(|(stored, _)| stored == wrap)
            .map(|(_, bytes)| StorageKey::from_bytes(Zeroizing::new(*bytes)))
            .ok_or(NotHeld)
    }
}

struct Fixture {
    _dir: tempfile::TempDir,
    path: PathBuf,
    wrap0: StoredWrap,
    key0: [u8; 32],
}

fn fresh_store() -> Result<(Fixture, ContextSealedStorage), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("context.db");
    let (key, key0) = random_key();
    let wrap0 = random_wrap();
    let store = ContextSealedStorage::create(CreateStoreConfig {
        path: &path,
        genesis_hash: GENESIS,
        storage_key: key,
        wrap: wrap0,
    })?;
    Ok((
        Fixture {
            _dir: dir,
            path,
            wrap0,
            key0,
        },
        store,
    ))
}

fn raw(path: &Path) -> Result<rusqlite::Connection, rusqlite::Error> {
    rusqlite::Connection::open(path)
}

fn count(path: &Path, sql: &str) -> Result<i64, rusqlite::Error> {
    raw(path)?.query_row(sql, [], |row| row.get(0))
}

fn file_bytes(path: &Path) -> Vec<u8> {
    let mut all = Vec::new();
    for suffix in ["", "-wal", "-shm"] {
        let mut name = path.as_os_str().to_owned();
        name.push(suffix);
        if let Ok(bytes) = std::fs::read(PathBuf::from(name)) {
            all.extend_from_slice(&bytes);
        }
    }
    all
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

// ---------------------------------------------------------------------------
// Key derivations, against values computed outside this crate
// ---------------------------------------------------------------------------

/// The name of the external vectors.
const VECTOR_NAME: &str = "context/ctx-00/event/00000000000000000000";

// Computed outside the crate for storage key 00..1f:
// python3.12 -c "import hmac,hashlib; sk=bytes(range(32)); \
//   h=lambda k,m: hmac.new(k,m,hashlib.sha256).digest(); \
//   idk=h(sk,b'SCP-CONTEXT-STORE-ID-V1'+b'\x01'); \
//   oid=h(idk,b'context/ctx-00/event/00000000000000000000'); \
//   ok=h(sk,b'SCP-CONTEXT-STORE-V1:'+b'\x03'+oid+b'\x01'); \
//   print(idk.hex(), oid.hex(), ok.hex())"
// The id key also equals `HKDFExpand(SHA256, 32, b'SCP-CONTEXT-STORE-ID-V1')`
// of the Python `cryptography` package over the same storage key.
const VECTOR_ID_KEY: &str = "36a87c915e1ecf5648c9323eeed65bfd02a2fa964fb8daa34de788df6c8a38b2";
const VECTOR_OBJECT_ID: &str = "e6e18cbe6d17d0f6f80fb894a3d2e347604058ec3366cd00afca1fdf855a970a";
const VECTOR_OBJECT_KEY: &str = "3b9a6b0e67bbb57c426d140609799103a67e6fb81aa766e2abd698c505eb7a7e";
// python3.12 -c "import hashlib; print(hashlib.sha256(b'context/ctx-00/event/00000000000000000000').hexdigest())"
const VECTOR_NAME_SHA256: &str = "cb371e94e111e6161ffa80f95918e04838a808c79c725c40105ee5d856aed230";

/// `object_key` is HKDF-Expand alone over the storage key: one HMAC-SHA-256
/// of `"SCP-CONTEXT-STORE-V1:" ‖ kind ‖ id ‖ 0x01`. An Extract-then-Expand
/// derivation gives another value.
#[test]
fn object_key_matches_hkdf_expand() -> TestResult {
    let key = vector_key();
    let object_id: [u8; 32] = hex::decode(VECTOR_OBJECT_ID)?
        .try_into()
        .map_err(|_| "id length")?;
    let object_key = ContextSealedStorage::object_key(&key, 0x03, &object_id);
    assert_eq!(hex::encode(object_key.as_ref()), VECTOR_OBJECT_KEY);
    Ok(())
}

/// `object_id` is HMAC-SHA-256 under `id_key`, and `id_key` is HKDF-Expand
/// alone of `"SCP-CONTEXT-STORE-ID-V1"`.
#[test]
fn object_id_matches_keyed_hmac() {
    let id_key = ContextSealedStorage::id_key(&vector_key());
    assert_eq!(hex::encode(id_key.as_ref()), VECTOR_ID_KEY);
    let object_id = ContextSealedStorage::object_id(&id_key, VECTOR_NAME.as_bytes());
    assert_eq!(hex::encode(object_id), VECTOR_OBJECT_ID);
}

/// The stored id of a name is not SHA-256 of that name.
#[test]
fn object_id_is_keyed() -> TestResult {
    let (fixture, mut store) = fresh_store()?;
    store.put(ObjectKind::EventLog, VECTOR_NAME, b"leaf")?;
    let stored: Vec<u8> = raw(&fixture.path)?.query_row(
        "SELECT object_id FROM objects WHERE object_kind = 3",
        [],
        |row| row.get(0),
    )?;
    assert_ne!(hex::encode(&stored), VECTOR_NAME_SHA256);
    Ok(())
}

/// Two writes of one name and value draw two nonces.
#[test]
fn nonce_fresh_per_write() -> TestResult {
    let (fixture, mut store) = fresh_store()?;
    let nonce = |path: &Path| -> Result<Vec<u8>, rusqlite::Error> {
        raw(path)?.query_row(
            "SELECT nonce FROM objects WHERE object_kind = 2",
            [],
            |row| row.get(0),
        )
    };
    store.put(ObjectKind::Chain, "entry/0", b"same")?;
    let first = nonce(&fixture.path)?;
    store.put(ObjectKind::Chain, "entry/0", b"same")?;
    let second = nonce(&fixture.path)?;
    assert_eq!(first.len(), 12);
    assert_ne!(first, second);
    Ok(())
}

/// A stored row opens under AES-256-GCM with the object key and the spec's
/// `aad = genesis_hash ‖ BE64(state_key_seq) ‖ BE8(object_kind) ‖
/// object_id`, built here from the spec's layout, and no longer opens when
/// any one of the four fields changes.
#[test]
fn sealed_row_aad_binds_genesis_seq_kind_id() -> TestResult {
    let (fixture, mut store) = fresh_store()?;
    store.put(ObjectKind::Snapshot, "snapshot", b"state")?;
    let (object_id, nonce, ciphertext): (Vec<u8>, Vec<u8>, Vec<u8>) = raw(&fixture.path)?
        .query_row(
            "SELECT object_id, nonce, ciphertext FROM objects WHERE object_kind = 4",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )?;
    let object_id: [u8; 32] = object_id.try_into().map_err(|_| "id length")?;
    let key = StorageKey::from_bytes(Zeroizing::new(fixture.key0));
    let object_key = ContextSealedStorage::object_key(&key, 0x04, &object_id);
    let cipher = Aes256Gcm::new_from_slice(object_key.as_ref())?;
    let open = |genesis: [u8; 32], seq: u64, kind: u8, id: [u8; 32]| {
        let mut aad = genesis.to_vec();
        aad.extend_from_slice(&seq.to_be_bytes());
        aad.push(kind);
        aad.extend_from_slice(&id);
        cipher.decrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &ciphertext,
                aad: &aad,
            },
        )
    };
    let mut expected = 8u16.to_be_bytes().to_vec();
    expected.extend_from_slice(b"snapshot");
    expected.extend_from_slice(b"state");
    assert_eq!(
        open(GENESIS, 0, 0x04, object_id).map_err(|_| "open")?,
        expected
    );

    let mut other_id = object_id;
    other_id[0] ^= 1;
    assert!(
        open([0x48; 32], 0, 0x04, object_id).is_err(),
        "genesis_hash"
    );
    assert!(open(GENESIS, 1, 0x04, object_id).is_err(), "state_key_seq");
    assert!(open(GENESIS, 0, 0x03, object_id).is_err(), "object_kind");
    assert!(open(GENESIS, 0, 0x04, other_id).is_err(), "object_id");

    // At state_key_seq 0 the seq field is eight zero bytes, so the open above
    // cannot tell a dropped seq from seq 0; the aad at a nonzero seq pins the
    // field's position and byte order.
    let seq = 0x0102_0304_0506_0708_u64;
    let mut expected_aad = GENESIS.to_vec();
    expected_aad.extend_from_slice(&seq.to_be_bytes());
    expected_aad.push(0x04);
    expected_aad.extend_from_slice(&object_id);
    assert_eq!(store.aad(seq, 0x04, &object_id).to_vec(), expected_aad);
    Ok(())
}

// ---------------------------------------------------------------------------
// What the disk holds
// ---------------------------------------------------------------------------

/// The database, its write-ahead log and its shared-memory file hold no
/// value, no name and no genesis record in clear, while the store is open
/// and after it closes.
#[test]
fn node_sees_only_ciphertext() -> TestResult {
    let (fixture, mut store) = fresh_store()?;
    let marker = b"PLAINTEXT-MARKER-7f3a9c";
    let name = "context/ctx-marker/membership/did:scp:secret-member";
    let genesis_record = b"GENESIS-RECORD-operator-set-and-rest";
    store.put(ObjectKind::Chain, name, marker)?;
    store.put(ObjectKind::Chain, "genesis", genesis_record)?;
    store.put(ObjectKind::MlsState, "group", marker)?;

    let open_bytes = file_bytes(&fixture.path);
    assert!(!open_bytes.is_empty());
    for needle in [
        &marker[..],
        name.as_bytes(),
        &genesis_record[..],
        b"did:scp:secret-member",
    ] {
        assert!(
            !contains(&open_bytes, needle),
            "found {needle:?} while open"
        );
    }
    drop(store);
    let closed_bytes = file_bytes(&fixture.path);
    for needle in [&marker[..], name.as_bytes(), &genesis_record[..]] {
        assert!(
            !contains(&closed_bytes, needle),
            "found {needle:?} after close"
        );
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Open
// ---------------------------------------------------------------------------

/// Reopening opens the wrap and returns every stored value.
#[test]
fn reopen_returns_every_value() -> TestResult {
    let (fixture, mut store) = fresh_store()?;
    store.put(ObjectKind::Chain, "entry/0", b"zero")?;
    store.put(ObjectKind::Chain, "entry/1", b"one")?;
    store.put(ObjectKind::EventLog, "leaf/0", b"leaf")?;
    drop(store);
    let opener = TestOpener::with(&[(fixture.wrap0, fixture.key0)]);
    let store = tokio_test_block_on(ContextSealedStorage::open(
        OpenStoreConfig {
            path: &fixture.path,
            genesis_hash: GENESIS,
        },
        &opener,
    ))??;
    assert_eq!(
        store.list_names(ObjectKind::Chain, "entry/"),
        ["entry/0", "entry/1"]
    );
    assert_eq!(
        store.get(ObjectKind::Chain, "entry/1")?.map(|v| v.to_vec()),
        Some(b"one".to_vec())
    );
    assert_eq!(
        store
            .get(ObjectKind::EventLog, "leaf/0")?
            .map(|v| v.to_vec()),
        Some(b"leaf".to_vec())
    );
    assert_eq!(store.write_count(), 7, "one create seal and two per write");
    assert_eq!(opener.asked(), [0]);
    Ok(())
}

fn tokio_test_block_on<F: std::future::Future>(future: F) -> Result<F::Output, std::io::Error> {
    Ok(tokio::runtime::Builder::new_current_thread()
        .build()?
        .block_on(future))
}

/// A store opened under another genesis hash refuses on its first row and
/// deletes nothing.
#[test]
fn open_refuses_rows_of_another_genesis_hash() -> TestResult {
    let (fixture, mut store) = fresh_store()?;
    store.put(ObjectKind::Chain, "entry/0", b"zero")?;
    drop(store);
    let rows_before = count(&fixture.path, "SELECT COUNT(*) FROM objects")?;
    let opener = TestOpener::with(&[(fixture.wrap0, fixture.key0)]);
    let result = tokio_test_block_on(ContextSealedStorage::open(
        OpenStoreConfig {
            path: &fixture.path,
            genesis_hash: [0x48; 32],
        },
        &opener,
    ))?;
    assert!(matches!(
        result,
        Err(ContextStoreError::ObjectOpenFailed {
            state_key_seq: 0,
            ..
        })
    ));
    assert_eq!(
        count(&fixture.path, "SELECT COUNT(*) FROM objects")?,
        rows_before
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Types and misuse
// ---------------------------------------------------------------------------

/// `StorageKey`'s `Debug` prints no key byte.
#[test]
fn storage_key_debug_redacts() {
    let key = StorageKey::from_bytes(Zeroizing::new([0xab; 32]));
    let printed = format!("{key:?}");
    assert_eq!(printed, "StorageKey(..)");
    assert!(!printed.contains("ab"));
}

/// `create` refuses a file that already holds a wrap.
#[test]
fn create_refuses_existing_store() -> TestResult {
    let (fixture, store) = fresh_store()?;
    drop(store);
    let result = ContextSealedStorage::create(CreateStoreConfig {
        path: &fixture.path,
        genesis_hash: GENESIS,
        storage_key: random_key().0,
        wrap: random_wrap(),
    });
    assert!(matches!(
        result,
        Err(ContextStoreError::StoreExists { state_key_seq: 0 })
    ));
    Ok(())
}

/// A name over 65,535 bytes is refused at write, and one of 65,535 bytes is
/// stored.
#[test]
fn name_longer_than_u16_refused() -> TestResult {
    let (_fixture, mut store) = fresh_store()?;
    let longest = "n".repeat(65_535);
    store.put(ObjectKind::Chain, &longest, b"v")?;
    assert!(matches!(
        store.put(ObjectKind::Chain, &"n".repeat(65_536), b"v"),
        Err(ContextStoreError::NameTooLong { len: 65_536 })
    ));
    Ok(())
}

/// A row whose kind byte is not assigned is refused at open.
#[test]
fn open_refuses_unregistered_kind() -> TestResult {
    let (fixture, mut store) = fresh_store()?;
    store.put(ObjectKind::Chain, "entry/0", b"zero")?;
    drop(store);
    raw(&fixture.path)?.execute(
        "UPDATE objects SET object_kind = 5 WHERE object_kind = 2",
        [],
    )?;
    let opener = TestOpener::with(&[(fixture.wrap0, fixture.key0)]);
    let result = tokio_test_block_on(ContextSealedStorage::open(
        OpenStoreConfig {
            path: &fixture.path,
            genesis_hash: GENESIS,
        },
        &opener,
    ))?;
    assert!(matches!(
        result,
        Err(ContextStoreError::UnregisteredObjectKind {
            state_key_seq: 0,
            object_kind: 5
        })
    ));
    Ok(())
}
