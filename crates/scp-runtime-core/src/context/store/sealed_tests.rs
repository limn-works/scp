//! Tests of the sealed context store.
//!
//! The wrap bytes here are random stand-ins: this module stores a wrap and
//! never opens it, and `reopen` looks a wrap up in a table where the parent
//! module would open it through custody. The parent module's tests run real
//! wraps through custody.

#![cfg(test)]

use std::path::{Path, PathBuf};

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
    let mut bytes = Box::new([0u8; WRAP_LEN]);
    OsRng.fill_bytes(bytes.as_mut_slice());
    StoredWrap(bytes)
}

/// Opens the store at `path` as the parent module's open does, with the
/// storage key a table holds for the highest wrap standing in for custody's
/// open. Returns the `state_key_seq` whose wrap it opened, beside the store
/// or the refusal.
fn reopen_as(
    path: &Path,
    genesis_hash: [u8; 32],
    table: &[(StoredWrap, [u8; 32])],
) -> (Option<u64>, Result<SealedStore, ContextStoreError>) {
    let file = match ConnectionFence::new()
        .map_err(ContextStoreError::Connection)
        .and_then(|fence| SealedStore::open_file(&fence, path))
    {
        Ok(file) => file,
        Err(e) => return (None, Err(e)),
    };
    let seq = file.state_key_seq;
    let Some((_, bytes)) = table.iter().find(|(wrap, _)| *wrap == file.wrap) else {
        return (
            Some(seq),
            Err(ContextStoreError::WrapOpenFailed { state_key_seq: seq }),
        );
    };
    let key = StorageKey::from_bytes(Zeroizing::new(*bytes));
    (Some(seq), SealedStore::load(file, genesis_hash, key))
}

/// [`reopen_as`] under [`GENESIS`], which must succeed.
fn reopen(
    path: &Path,
    table: &[(StoredWrap, [u8; 32])],
) -> Result<(u64, SealedStore), Box<dyn std::error::Error>> {
    let (seq, store) = reopen_as(path, GENESIS, table);
    Ok((seq.ok_or("no wrap read")?, store?))
}

struct Fixture {
    _dir: tempfile::TempDir,
    path: PathBuf,
    /// The fence the store opened under, for a further open of its file.
    fence: ConnectionFence,
    wrap0: StoredWrap,
    key0: [u8; 32],
}

fn fresh_store() -> Result<(Fixture, SealedStore), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("context.db");
    let (key, key0) = random_key();
    let wrap0 = random_wrap();
    let fence = ConnectionFence::new()?;
    let store = SealedStore::create(
        SealedStore::create_file(&fence, &path)?,
        GENESIS,
        key,
        &wrap0,
    )?;
    Ok((
        Fixture {
            _dir: dir,
            path,
            fence,
            wrap0,
            key0,
        },
        store,
    ))
}

/// A second, unkeyed connection to `path` under a fence of its own, which
/// reads and writes the file as a party other than the store.
fn raw(path: &Path) -> Result<GuardedConnection, PoolsError> {
    scp_sqlite_pools::open(OpenConfig {
        fence: &ConnectionFence::new()?,
        location: Location::File(path),
        at_rest: AtRest::Unkeyed,
    })
}

/// One count over `conn`: the store's own connection while it is open,
/// because the store holds the file's lock, or a raw one after it closes.
fn count(conn: &Connection, sql: &str) -> Result<i64, SqliteError> {
    conn.query_row(sql, [], |row| row.get(0))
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

/// The length of one piece [`wrap_pieces_in`] looks for.
const WRAP_PIECE: usize = 64;

/// How many of `wrap`'s 64-byte pieces `haystack` holds, and how many there
/// are. A 6,445-byte wrap passes one 4,096-byte page, so SQLite stores it on
/// overflow pages, each beginning with a 4-byte pointer: the wrap is never
/// one run of bytes in the file, and each page break splits at most one
/// piece.
fn wrap_pieces_in(haystack: &[u8], wrap: &StoredWrap) -> (usize, usize) {
    let pieces: Vec<&[u8]> = wrap.as_bytes().chunks(WRAP_PIECE).collect();
    let found = pieces
        .iter()
        .filter(|piece| contains(haystack, piece))
        .count();
    (found, pieces.len())
}

/// `haystack` holds `wrap`: every piece but those the at most three page
/// breaks of a wrap's span split.
fn holds_wrap(haystack: &[u8], wrap: &StoredWrap) -> bool {
    let (found, total) = wrap_pieces_in(haystack, wrap);
    found + 3 >= total
}

/// `haystack` holds no piece of `wrap`.
fn holds_no_part_of(haystack: &[u8], wrap: &StoredWrap) -> bool {
    wrap_pieces_in(haystack, wrap).0 == 0
}

/// A new storage key, a stand-in wrap of it, and the key's bytes.
fn rotation() -> (StorageKey, StoredWrap, [u8; 32]) {
    let (new_key, bytes) = random_key();
    (new_key, random_wrap(), bytes)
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
    let object_key = SealedStore::object_key(&key, 0x03, &object_id);
    assert_eq!(hex::encode(object_key.as_ref()), VECTOR_OBJECT_KEY);
    Ok(())
}

/// `object_id` is HMAC-SHA-256 under `id_key`, and `id_key` is HKDF-Expand
/// alone of `"SCP-CONTEXT-STORE-ID-V1"`.
#[test]
fn object_id_matches_keyed_hmac() {
    let id_key = SealedStore::id_key(&vector_key());
    assert_eq!(hex::encode(id_key.as_ref()), VECTOR_ID_KEY);
    let object_id = SealedStore::object_id(&id_key, VECTOR_NAME.as_bytes());
    assert_eq!(hex::encode(object_id), VECTOR_OBJECT_ID);
}

/// The stored id of a name is not SHA-256 of that name, and a rotation
/// changes it.
#[test]
fn object_id_is_keyed() -> TestResult {
    let (_fixture, mut store) = fresh_store()?;
    store.put(ObjectKind::EventLog, VECTOR_NAME, b"leaf")?;
    let stored_id = |conn: &Connection| -> Result<Vec<u8>, SqliteError> {
        conn.query_row(
            "SELECT object_id FROM objects WHERE object_kind = 3",
            [],
            |row| row.get(0),
        )
    };
    let before = stored_id(&*store.conn.lock()?)?;
    assert_ne!(hex::encode(&before), VECTOR_NAME_SHA256);

    let (new_key, new_wrap, _) = rotation();
    store.rotate(new_key, &new_wrap)?;
    let after = stored_id(&*store.conn.lock()?)?;
    assert_ne!(before, after, "a rotation re-keys every object id");
    assert_eq!(
        store
            .get(ObjectKind::EventLog, VECTOR_NAME)?
            .map(|v| v.to_vec()),
        Some(b"leaf".to_vec())
    );
    Ok(())
}

/// Two writes of one name and value draw two nonces.
#[test]
fn nonce_fresh_per_write() -> TestResult {
    let (_fixture, mut store) = fresh_store()?;
    let nonce = |conn: &Connection| -> Result<Vec<u8>, SqliteError> {
        conn.query_row(
            "SELECT nonce FROM objects WHERE object_kind = 2",
            [],
            |row| row.get(0),
        )
    };
    store.put(ObjectKind::Chain, "entry/0", b"same")?;
    let first = nonce(&*store.conn.lock()?)?;
    store.put(ObjectKind::Chain, "entry/0", b"same")?;
    let second = nonce(&*store.conn.lock()?)?;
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
    let (object_id, nonce, ciphertext): (Vec<u8>, Vec<u8>, Vec<u8>) =
        store.conn.lock()?.query_row(
            "SELECT object_id, nonce, ciphertext FROM objects WHERE object_kind = 4",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )?;
    let object_id: [u8; 32] = object_id.try_into().map_err(|_| "id length")?;
    let key = StorageKey::from_bytes(Zeroizing::new(fixture.key0));
    let object_key = SealedStore::object_key(&key, 0x04, &object_id);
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
    assert_ne!(open_bytes, [] as [u8; 0]);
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
// Open, rotation and crash recovery
// ---------------------------------------------------------------------------

/// Reopening opens the wrap and returns every stored value.
#[test]
fn reopen_returns_every_value() -> TestResult {
    let (fixture, mut store) = fresh_store()?;
    store.put(ObjectKind::Chain, "entry/0", b"zero")?;
    store.put(ObjectKind::Chain, "entry/1", b"one")?;
    store.put(ObjectKind::EventLog, "leaf/0", b"leaf")?;
    drop(store);
    let (asked, store) = reopen(&fixture.path, &[(fixture.wrap0, fixture.key0)])?;
    assert_eq!(
        store.list_names(ObjectKind::Chain, "entry/")?,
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
    assert_eq!(asked, 0);
    Ok(())
}

/// A rotation that committed its re-sealed rows and its wrap and then
/// crashed before its delete reopens at the new `state_key_seq` and deletes
/// the old one.
#[test]
fn crash_after_wrap_resumes_at_new_seq() -> TestResult {
    let (fixture, mut store) = fresh_store()?;
    store.put(ObjectKind::Chain, "entry/0", b"zero")?;
    let (new_key, wrap1, key1) = rotation();
    let _resealed = store.reseal_under(new_key, &wrap1)?;
    drop(store);
    assert_eq!(
        count(&*raw(&fixture.path)?.lock()?, "SELECT COUNT(*) FROM wraps")?,
        2
    );

    let (asked, store) = reopen(
        &fixture.path,
        &[(fixture.wrap0, fixture.key0), (wrap1, key1)],
    )?;
    assert_eq!(store.state_key_seq(), 1);
    assert_eq!(asked, 1);
    assert_eq!(
        store.get(ObjectKind::Chain, "entry/0")?.map(|v| v.to_vec()),
        Some(b"zero".to_vec())
    );
    assert_eq!(
        count(&*store.conn.lock()?, "SELECT COUNT(*) FROM wraps")?,
        1
    );
    assert_eq!(
        count(
            &*store.conn.lock()?,
            "SELECT COUNT(*) FROM objects WHERE state_key_seq = 0"
        )?,
        0
    );
    Ok(())
}

/// Rows of `state_key_seq` 1 with no wrap reopen at `state_key_seq` 0, and
/// the open deletes them. No crash leaves this state, because a rotation
/// commits its rows and its wrap in one transaction: the test makes it by
/// deleting wrap 1 by hand, as a party that writes the disk could.
#[test]
fn rows_without_wrap_are_deleted_on_open() -> TestResult {
    let (fixture, mut store) = fresh_store()?;
    store.put(ObjectKind::Chain, "entry/0", b"zero")?;
    let (new_key, wrap1, key1) = rotation();
    let _resealed = store.reseal_under(new_key, &wrap1)?;
    drop(store);
    raw(&fixture.path)?
        .lock()?
        .execute("DELETE FROM wraps WHERE state_key_seq = 1", [])?;
    assert!(
        count(
            &*raw(&fixture.path)?.lock()?,
            "SELECT COUNT(*) FROM objects WHERE state_key_seq = 1"
        )? > 0
    );

    let (asked, store) = reopen(
        &fixture.path,
        &[(fixture.wrap0, fixture.key0), (wrap1, key1)],
    )?;
    assert_eq!(store.state_key_seq(), 0);
    assert_eq!(asked, 0);
    assert_eq!(
        store.get(ObjectKind::Chain, "entry/0")?.map(|v| v.to_vec()),
        Some(b"zero".to_vec())
    );
    assert_eq!(
        count(
            &*store.conn.lock()?,
            "SELECT COUNT(*) FROM objects WHERE state_key_seq = 1"
        )?,
        0
    );
    Ok(())
}

/// When the highest wrap does not open, `open` refuses with
/// `WrapOpenFailed` for that seq, asks for no lower seq, and leaves every
/// row and wrap of both seqs on disk, although the lower wrap would open.
#[test]
fn open_refuses_unopenable_highest_wrap_and_keeps_rows() -> TestResult {
    let (fixture, mut store) = fresh_store()?;
    store.put(ObjectKind::Chain, "entry/0", b"zero")?;
    let (new_key, new_wrap, _) = rotation();
    let _resealed = store.reseal_under(new_key, &new_wrap)?;
    drop(store);
    let rows_before = count(
        &*raw(&fixture.path)?.lock()?,
        "SELECT COUNT(*) FROM objects",
    )?;

    let (asked, result) = reopen_as(&fixture.path, GENESIS, &[(fixture.wrap0, fixture.key0)]);
    assert!(matches!(
        result,
        Err(ContextStoreError::WrapOpenFailed {
            state_key_seq: 1,
            ..
        })
    ));
    assert_eq!(asked, Some(1), "no lower seq is tried");
    assert_eq!(
        count(&*raw(&fixture.path)?.lock()?, "SELECT COUNT(*) FROM wraps")?,
        2
    );
    assert_eq!(
        count(
            &*raw(&fixture.path)?.lock()?,
            "SELECT COUNT(*) FROM objects"
        )?,
        rows_before
    );
    Ok(())
}

/// A store opened under another genesis hash refuses on its first row and
/// deletes nothing.
#[test]
fn open_refuses_rows_of_another_genesis_hash() -> TestResult {
    let (fixture, mut store) = fresh_store()?;
    store.put(ObjectKind::Chain, "entry/0", b"zero")?;
    drop(store);
    let rows_before = count(
        &*raw(&fixture.path)?.lock()?,
        "SELECT COUNT(*) FROM objects",
    )?;
    let (_, result) = reopen_as(&fixture.path, [0x48; 32], &[(fixture.wrap0, fixture.key0)]);
    assert!(matches!(
        result,
        Err(ContextStoreError::ObjectOpenFailed {
            state_key_seq: 0,
            ..
        })
    ));
    assert_eq!(
        count(
            &*raw(&fixture.path)?.lock()?,
            "SELECT COUNT(*) FROM objects"
        )?,
        rows_before
    );
    Ok(())
}

/// A rotation re-seals every row under the new seq, leaves one wrap and no
/// row of the old seq, and the store reopens under the new key alone.
#[test]
fn rotate_reseals_every_row_then_deletes_old() -> TestResult {
    let (fixture, mut store) = fresh_store()?;
    for i in 0..5 {
        store.put(
            ObjectKind::Chain,
            &format!("entry/{i}"),
            format!("value {i}").as_bytes(),
        )?;
    }
    store.put(ObjectKind::MlsState, "group", b"mls")?;
    let (new_key, wrap1, key1) = rotation();
    let fresh = store.rotate(new_key, &wrap1)?;
    assert_eq!(fresh.state_key_seq(), 1);
    assert_eq!(store.state_key_seq(), 1);
    assert_eq!(
        store.write_count(),
        7,
        "six re-sealed rows and the meta object"
    );
    assert_eq!(
        count(
            &*store.conn.lock()?,
            "SELECT COUNT(*) FROM wraps WHERE state_key_seq = 1"
        )?,
        1
    );
    assert_eq!(
        count(&*store.conn.lock()?, "SELECT COUNT(*) FROM wraps")?,
        1
    );
    assert_eq!(
        count(
            &*store.conn.lock()?,
            "SELECT COUNT(*) FROM objects WHERE state_key_seq = 0"
        )?,
        0
    );
    assert_eq!(
        count(
            &*store.conn.lock()?,
            "SELECT COUNT(*) FROM objects WHERE state_key_seq = 1"
        )?,
        7
    );
    drop(store);

    let (_, store) = reopen(&fixture.path, &[(wrap1, key1)])?;
    for i in 0..5 {
        assert_eq!(
            store
                .get(ObjectKind::Chain, &format!("entry/{i}"))?
                .map(|v| v.to_vec()),
            Some(format!("value {i}").into_bytes())
        );
    }
    assert_eq!(
        store
            .get(ObjectKind::MlsState, "group")?
            .map(|v| v.to_vec()),
        Some(b"mls".to_vec())
    );
    Ok(())
}

/// After a rotation, neither the database, its write-ahead log nor its
/// shared-memory file holds the old wrap's bytes.
#[test]
fn rotation_leaves_no_old_wrap_bytes() -> TestResult {
    let (fixture, mut store) = fresh_store()?;
    for i in 0..20 {
        store.put(ObjectKind::Chain, &format!("entry/{i}"), &[0x11; 200])?;
    }
    assert!(
        holds_wrap(&file_bytes(&fixture.path), &fixture.wrap0),
        "control"
    );
    let (new_key, wrap1, _) = rotation();
    store.rotate(new_key, &wrap1)?;
    let bytes = file_bytes(&fixture.path);
    assert!(holds_wrap(&bytes, &wrap1), "the new wrap is stored");
    assert!(holds_no_part_of(&bytes, &fixture.wrap0), "old wrap found");
    drop(store);
    assert!(
        holds_no_part_of(&file_bytes(&fixture.path), &fixture.wrap0),
        "old wrap found after close"
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Write bound
// ---------------------------------------------------------------------------

impl SealedStore {
    /// Sets the stored seal count, so a test reaches the bound without 2^32
    /// writes.
    fn set_write_count_for_test(&mut self, count: u64) -> Result<(), ContextStoreError> {
        let meta_row = self.sealed_meta(&self.keys, self.state_key_seq, count)?;
        Self::insert_row(&*self.guard()?, self.state_key_seq, META_KIND, &meta_row)?;
        self.write_count = count;
        Ok(())
    }

    /// The current storage key's bytes, so a test compares keys across
    /// stores and rotations.
    pub(in crate::context::store) fn storage_key_bytes_for_test(&self) -> [u8; 32] {
        *self.keys.storage_key.as_bytes()
    }
}

/// From a count of 2^32 − 3, one write brings the count to 2^32 − 1; after
/// that name is deleted, writing it again is refused, because the count
/// covers every seal under the storage key and not each name. The count
/// survives a reopen.
#[test]
fn write_bound_counts_rewrites_after_delete() -> TestResult {
    let (fixture, mut store) = fresh_store()?;
    store.set_write_count_for_test(WRITE_BOUND - 2)?;
    store.put(ObjectKind::HeldSubmissions, "held/0", b"submission")?;
    assert_eq!(store.write_count(), WRITE_BOUND);
    assert!(store.delete(ObjectKind::HeldSubmissions, "held/0")?);
    assert!(matches!(
        store.put(ObjectKind::HeldSubmissions, "held/0", b"submission"),
        Err(ContextStoreError::WriteBoundReached { state_key_seq: 0 })
    ));
    drop(store);

    let (_, mut store) = reopen(&fixture.path, &[(fixture.wrap0, fixture.key0)])?;
    assert_eq!(store.write_count(), WRITE_BOUND);
    assert!(matches!(
        store.put(ObjectKind::Chain, "entry/0", b"x"),
        Err(ContextStoreError::WriteBoundReached { state_key_seq: 0 })
    ));
    // A rotation starts a new count.
    let (new_key, new_wrap, _) = rotation();
    store.rotate(new_key, &new_wrap)?;
    store.put(ObjectKind::Chain, "entry/0", b"x")?;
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

/// `create_file` refuses a file that already holds a wrap.
#[test]
fn create_refuses_existing_store() -> TestResult {
    let (fixture, store) = fresh_store()?;
    drop(store);
    let result = SealedStore::create_file(&fixture.fence, &fixture.path);
    assert!(matches!(
        result,
        Err(ContextStoreError::StoreExists { state_key_seq: 0 })
    ));
    Ok(())
}

/// Name length at the `BE16` bound, through the writer and the reader:
/// 65,534 and 65,535 bytes are stored and read back after a reopen, and
/// 65,536 is refused at write and leaves nothing.
#[test]
fn name_length_boundary() -> TestResult {
    let (fixture, mut store) = fresh_store()?;
    for (len, stored) in [(65_534, true), (65_535, true), (65_536, false)] {
        let name = "n".repeat(len);
        let result = store.put(ObjectKind::Chain, &name, b"v");
        if stored {
            result?;
        } else {
            assert!(
                matches!(result, Err(ContextStoreError::NameTooLong { len: l }) if l == len),
                "{len}"
            );
        }
    }
    assert_eq!(store.write_count(), 5, "two writes of two seals each");
    drop(store);
    let (_, store) = reopen(&fixture.path, &[(fixture.wrap0, fixture.key0)])?;
    for (len, stored) in [(65_534, true), (65_535, true), (65_536, false)] {
        let value = store.get(ObjectKind::Chain, &"n".repeat(len))?;
        assert_eq!(
            value.as_deref().map(Vec::as_slice),
            stored.then_some(&b"v"[..]),
            "{len}"
        );
    }
    // The reader parses each name from the row back to its full length.
    assert_eq!(
        store.list_names(ObjectKind::Chain, "")?,
        ["n".repeat(65_534), "n".repeat(65_535)]
    );
    Ok(())
}

/// Wrap lengths at their bounds, through the writer and the reader: a wrap
/// row of 6,444 or 6,446 bytes is refused at open as `MalformedWrap` at its
/// seq, and 6,445 opens.
#[test]
fn wrap_length_boundary() -> TestResult {
    for len in [WRAP_LEN - 1, WRAP_LEN, WRAP_LEN + 1] {
        let (fixture, store) = fresh_store()?;
        drop(store);
        let guarded = raw(&fixture.path)?;
        let conn = guarded.lock()?;
        let mut wrap: Vec<u8> = conn.query_row(
            "SELECT wrap FROM wraps WHERE state_key_seq = 0",
            [],
            |row| row.get(0),
        )?;
        wrap.resize(len, 0);
        conn.execute(
            "UPDATE wraps SET wrap = ?1 WHERE state_key_seq = 0",
            params![wrap],
        )?;
        drop(conn);
        drop(guarded);
        let opened = SealedStore::open_file(&fixture.fence, &fixture.path);
        let label = format!("wrap {len}");
        if len == WRAP_LEN {
            let file = opened?;
            assert_eq!(file.state_key_seq, 0, "{label}");
            assert_eq!(file.wrap, fixture.wrap0, "{label}");
        } else {
            assert!(
                matches!(
                    opened,
                    Err(ContextStoreError::MalformedWrap {
                        state_key_seq: 0,
                        ..
                    })
                ),
                "{label}"
            );
        }
    }
    Ok(())
}

/// A row whose kind byte is not assigned is refused at open.
#[test]
fn open_refuses_unregistered_kind() -> TestResult {
    let (fixture, mut store) = fresh_store()?;
    store.put(ObjectKind::Chain, "entry/0", b"zero")?;
    drop(store);
    raw(&fixture.path)?.lock()?.execute(
        "UPDATE objects SET object_kind = 5 WHERE object_kind = 2",
        [],
    )?;
    let (_, result) = reopen_as(&fixture.path, GENESIS, &[(fixture.wrap0, fixture.key0)]);
    assert!(matches!(
        result,
        Err(ContextStoreError::UnregisteredObjectKind {
            state_key_seq: 0,
            object_kind: 5
        })
    ));
    Ok(())
}

// ---------------------------------------------------------------------------
// Rotation's commit point, the file lock, and the checked checkpoint
// ---------------------------------------------------------------------------

/// Number of wraps, and of rows at `seq`, over the store's own connection.
fn wraps_and_rows(store: &SealedStore, seq: u64) -> Result<(i64, i64), Box<dyn std::error::Error>> {
    let wraps = count(&*store.conn.lock()?, "SELECT COUNT(*) FROM wraps")?;
    let rows = store.conn.lock()?.query_row(
        "SELECT COUNT(*) FROM objects WHERE state_key_seq = ?1",
        [seq],
        |row| row.get(0),
    )?;
    Ok((wraps, rows))
}

/// When the cleanup after a rotation's commit fails (here a trigger refuses
/// the delete of the old wrap), rotate returns `OldSeqNotDeleted` and the
/// store works at the new seq: a get reads the re-sealed value, a later put
/// survives a reopen through the new wrap, the reopen deletes the old seq,
/// and a second rotation succeeds.
#[test]
fn rotate_cleanup_failure_keeps_new_seq() -> TestResult {
    let (fixture, mut store) = fresh_store()?;
    store.put(ObjectKind::Chain, "entry/0", b"zero")?;
    store.conn.lock()?.execute_batch(
        "CREATE TRIGGER keep_wraps BEFORE DELETE ON wraps \
         BEGIN SELECT RAISE(ABORT, 'kept'); END;",
    )?;
    let (new_key, wrap1, key1) = rotation();
    let result = store.rotate(new_key, &wrap1);
    assert!(
        matches!(
            &result,
            Err(ContextStoreError::OldSeqNotDeleted { state_key_seq: 1, source })
                if matches!(**source, ContextStoreError::Sqlite { .. })
        ),
        "{result:?}"
    );
    assert_eq!(store.state_key_seq(), 1);
    assert_eq!(store.write_count(), 2, "one re-sealed row and the meta");
    assert_eq!(
        store.get(ObjectKind::Chain, "entry/0")?.map(|v| v.to_vec()),
        Some(b"zero".to_vec())
    );
    store.put(ObjectKind::Chain, "entry/1", b"one")?;
    assert_eq!(wraps_and_rows(&store, 0)?, (2, 2), "the old seq is kept");
    store
        .conn
        .lock()?
        .execute_batch("DROP TRIGGER keep_wraps;")?;
    drop(store);

    let (asked, mut store) = reopen(&fixture.path, &[(wrap1, key1)])?;
    assert_eq!(asked, 1);
    assert_eq!(
        wraps_and_rows(&store, 0)?,
        (1, 0),
        "the reopen deleted seq 0"
    );
    for (name, value) in [("entry/0", &b"zero"[..]), ("entry/1", b"one")] {
        assert_eq!(
            store.get(ObjectKind::Chain, name)?.map(|v| v.to_vec()),
            Some(value.to_vec())
        );
    }
    let (new_key, wrap2, _) = rotation();
    assert_eq!(store.rotate(new_key, &wrap2)?.state_key_seq(), 2);
    assert_eq!(wraps_and_rows(&store, 1)?, (1, 0));
    Ok(())
}

/// A rotation whose re-seal transaction fails (here a trigger refuses the
/// new wrap) commits nothing: the store stays at its seq under its key, no
/// row of the next seq is on disk, and the store keeps working.
#[test]
fn reseal_failure_commits_nothing() -> TestResult {
    let (_fixture, mut store) = fresh_store()?;
    store.put(ObjectKind::Chain, "entry/0", b"zero")?;
    store.conn.lock()?.execute_batch(
        "CREATE TRIGGER refuse_wraps BEFORE INSERT ON wraps \
         BEGIN SELECT RAISE(ABORT, 'refused'); END;",
    )?;
    let key_before = store.storage_key_bytes_for_test();
    let (new_key, wrap1, _) = rotation();
    assert!(matches!(
        store.rotate(new_key, &wrap1),
        Err(ContextStoreError::Sqlite { .. })
    ));
    assert_eq!(store.state_key_seq(), 0);
    assert_eq!(store.storage_key_bytes_for_test(), key_before);
    assert_eq!(wraps_and_rows(&store, 1)?, (1, 0));
    store.put(ObjectKind::Chain, "entry/1", b"one")?;
    assert_eq!(
        store.get(ObjectKind::Chain, "entry/0")?.map(|v| v.to_vec()),
        Some(b"zero".to_vec())
    );
    Ok(())
}

/// A wrap already stored at the next seq (planted by a party that can write
/// the file) refuses the rotation: the wrap insert is a plain `INSERT`, so it
/// never replaces the planted wrap, and the store stays at its seq.
#[test]
fn planted_next_wrap_refuses_rotation() -> TestResult {
    let (_fixture, mut store) = fresh_store()?;
    store.put(ObjectKind::Chain, "entry/0", b"zero")?;
    let planted = random_wrap();
    store.conn.lock()?.execute(
        "INSERT INTO wraps (state_key_seq, wrap) VALUES (1, ?1)",
        params![planted.as_bytes()],
    )?;
    let (new_key, wrap1, _) = rotation();
    assert!(matches!(
        store.rotate(new_key, &wrap1),
        Err(ContextStoreError::Sqlite { .. })
    ));
    assert_eq!(store.state_key_seq(), 0);
    let stored: Vec<u8> = store.conn.lock()?.query_row(
        "SELECT wrap FROM wraps WHERE state_key_seq = 1",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(
        stored,
        planted.as_bytes().to_vec(),
        "the planted wrap is unchanged"
    );
    assert_eq!(wraps_and_rows(&store, 1)?.1, 0);
    assert_eq!(
        store.get(ObjectKind::Chain, "entry/0")?.map(|v| v.to_vec()),
        Some(b"zero".to_vec())
    );
    Ok(())
}

/// While a store holds its file, a second open, a create and a raw read of
/// the same file are refused; after it closes, the file opens.
#[test]
fn second_open_of_store_file_is_refused() -> TestResult {
    let (fixture, store) = fresh_store()?;
    assert!(matches!(
        SealedStore::open_file(&fixture.fence, &fixture.path),
        Err(ContextStoreError::StoreInUse)
    ));
    assert!(matches!(
        SealedStore::create_file(&fixture.fence, &fixture.path),
        Err(ContextStoreError::StoreInUse)
    ));
    let guarded = raw(&fixture.path)?;
    let raw_read = guarded
        .lock()
        .map_err(ContextStoreError::Connection)
        .and_then(|conn| {
            conn.busy_timeout(std::time::Duration::ZERO)
                .map_err(sql("busy timeout"))?;
            count(&conn, "SELECT COUNT(*) FROM wraps").map_err(sql("count"))
        });
    assert!(raw_read.is_err(), "a raw reader is locked out");
    drop(store);
    // A reopened store, whose open writes nothing new, holds the file too.
    let (_, store) = reopen(&fixture.path, &[(fixture.wrap0, fixture.key0)])?;
    assert_eq!(store.state_key_seq(), 0);
    assert!(matches!(
        SealedStore::open_file(&fixture.fence, &fixture.path),
        Err(ContextStoreError::StoreInUse)
    ));
    Ok(())
}

/// A truncate that does not complete is a typed error, and every name stays
/// readable, in the open store and after a reopen. A read statement held on
/// the store's connection blocks the checkpoint.
#[test]
fn failed_wal_truncate_leaves_every_name_readable() -> TestResult {
    let (fixture, mut store) = fresh_store()?;
    store.put(ObjectKind::Chain, "entry/0", b"zero")?;
    store.put(ObjectKind::MlsState, "group", b"mls")?;
    {
        let conn = store.conn.lock()?;
        let mut stmt = conn.prepare("SELECT object_id FROM objects")?;
        let mut rows = stmt.query([])?;
        assert!(rows.next()?.is_some());
        assert!(matches!(
            SealedStore::truncate_wal(&conn),
            Err(ContextStoreError::Sqlite {
                operation: "wal checkpoint",
                ..
            })
        ));
        drop(rows);
        drop(stmt);
        drop(conn);
    }
    for (kind, name, value) in [
        (ObjectKind::Chain, "entry/0", &b"zero"[..]),
        (ObjectKind::MlsState, "group", b"mls"),
    ] {
        assert_eq!(
            store.get(kind, name)?.map(|v| v.to_vec()),
            Some(value.to_vec())
        );
    }
    // Positive control: with the statement released the truncate completes.
    SealedStore::truncate_wal(&*store.conn.lock()?)?;
    drop(store);
    let (_, store) = reopen(&fixture.path, &[(fixture.wrap0, fixture.key0)])?;
    assert_eq!(
        store
            .get(ObjectKind::MlsState, "group")?
            .map(|v| v.to_vec()),
        Some(b"mls".to_vec())
    );
    Ok(())
}

/// The checkpoint's result row passes only when it reports no lock and no
/// frame left: `(0, 0, 0)`.
#[test]
fn checkpoint_verdict_refuses_busy_or_incomplete() {
    assert!(checkpoint_verdict(0, 0, 0).is_ok());
    for (busy, log, checkpointed) in [(1, 0, 0), (0, 4, 4), (0, 4, 2), (0, -1, -1), (0, 0, 3)] {
        assert!(
            matches!(
                checkpoint_verdict(busy, log, checkpointed),
                Err(ContextStoreError::WalNotTruncated { busy: b, log: l, checkpointed: c })
                    if (b, l, c) == (busy, log, checkpointed)
            ),
            "({busy}, {log}, {checkpointed})"
        );
    }
}

/// A write-ahead log left by a process that never closed the store holds
/// frames; the open replays them and truncates the log, and every value
/// returns.
#[test]
fn open_truncates_wal_left_by_crash() -> TestResult {
    let (fixture, mut store) = fresh_store()?;
    for i in 0..10 {
        store.put(ObjectKind::Chain, &format!("entry/{i}"), &[0x22; 300])?;
    }
    // Copy the database and its log while the connection holds them, as a
    // crash would leave them, into a second path.
    let crashed = fixture.path.with_file_name("crashed.db");
    std::fs::copy(&fixture.path, &crashed)?;
    let mut wal = fixture.path.as_os_str().to_owned();
    wal.push("-wal");
    let mut crashed_wal = crashed.as_os_str().to_owned();
    crashed_wal.push("-wal");
    std::fs::copy(&wal, &crashed_wal)?;
    assert!(std::fs::metadata(&crashed_wal)?.len() > 0, "control");
    drop(store);

    let (_, store) = reopen(&crashed, &[(fixture.wrap0, fixture.key0)])?;
    assert_eq!(std::fs::metadata(&crashed_wal)?.len(), 0);
    for i in 0..10 {
        assert_eq!(
            store
                .get(ObjectKind::Chain, &format!("entry/{i}"))?
                .map(|v| v.to_vec()),
            Some(vec![0x22; 300])
        );
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Bounds, delete paths and crash points
// ---------------------------------------------------------------------------

/// The write bound, through the writer and the reader: from counts of
/// 2^32 − 4 and 2^32 − 3 a two-seal write lands at 2^32 − 2 and 2^32 − 1;
/// from 2^32 − 2 it would reach 2^32 and is refused. The reopened store
/// reads the count it left.
#[test]
fn write_bound_boundary() -> TestResult {
    for (start, accepted) in [
        (WRITE_BOUND - 3, true),
        (WRITE_BOUND - 2, true),
        (WRITE_BOUND - 1, false),
    ] {
        let (fixture, mut store) = fresh_store()?;
        store.set_write_count_for_test(start)?;
        let result = store.put(ObjectKind::Chain, "entry/0", b"x");
        let expected = if accepted {
            result?;
            start + 2
        } else {
            assert!(
                matches!(
                    result,
                    Err(ContextStoreError::WriteBoundReached { state_key_seq: 0 })
                ),
                "{start}"
            );
            start
        };
        assert_eq!(store.write_count(), expected);
        drop(store);
        let (_, store) = reopen(&fixture.path, &[(fixture.wrap0, fixture.key0)])?;
        assert_eq!(store.write_count(), expected, "{start}");
        assert_eq!(store.get(ObjectKind::Chain, "entry/0")?.is_some(), accepted);
    }
    Ok(())
}

/// A fresh store whose only wrap and meta object sit at `seq`, as a store
/// that rotated `seq` times would hold them.
fn store_at_seq(seq: u64) -> Result<(Fixture, SealedStore), Box<dyn std::error::Error>> {
    let (fixture, mut store) = fresh_store()?;
    store
        .conn
        .lock()?
        .execute_batch("DELETE FROM objects; DELETE FROM wraps;")?;
    store.state_key_seq = seq;
    let meta = store.sealed_meta(&store.keys, seq, 1)?;
    SealedStore::insert_row(&*store.conn.lock()?, seq, META_KIND, &meta)?;
    store.conn.lock()?.execute(
        "INSERT INTO wraps (state_key_seq, wrap) VALUES (?1, ?2)",
        params![seq, fixture.wrap0.as_bytes()],
    )?;
    Ok((fixture, store))
}

/// `state_key_seq` at its storage bound, through the writer and the reader:
/// a stored seq is an `SQLite` `INTEGER`, so from 2^63 − 2 a rotation lands at
/// 2^63 − 1, which a reopen reads back; from 2^63 − 1 the next seq does not
/// bind, so the rotation is refused, commits nothing, and leaves the store
/// working at 2^63 − 1.
#[test]
fn state_key_seq_boundary() -> TestResult {
    let top = u64::try_from(i64::MAX)?;
    let (fixture, mut store) = store_at_seq(top - 1)?;
    store.put(ObjectKind::Chain, "entry/0", b"zero")?;
    let (new_key, wrap_top, key_top) = rotation();
    assert_eq!(store.rotate(new_key, &wrap_top)?.state_key_seq(), top);
    drop(store);

    let (asked, mut store) = reopen(&fixture.path, &[(wrap_top, key_top)])?;
    assert_eq!(asked, top);
    let (new_key, new_wrap, _) = rotation();
    assert!(matches!(
        store.rotate(new_key, &new_wrap),
        Err(ContextStoreError::Sqlite { .. })
    ));
    assert_eq!(store.state_key_seq(), top);
    assert_eq!(
        count(&*store.conn.lock()?, "SELECT COUNT(*) FROM wraps")?,
        1
    );
    store.put(ObjectKind::Chain, "entry/1", b"one")?;
    assert_eq!(
        store.get(ObjectKind::Chain, "entry/0")?.map(|v| v.to_vec()),
        Some(b"zero".to_vec())
    );
    Ok(())
}

/// A delete removes the name from the index, so a later rotation re-seals
/// only the names still stored.
#[test]
fn delete_then_rotate_keeps_other_names() -> TestResult {
    let (_fixture, mut store) = fresh_store()?;
    store.put(ObjectKind::Chain, "entry/0", b"zero")?;
    store.put(ObjectKind::Chain, "entry/1", b"one")?;
    assert!(store.delete(ObjectKind::Chain, "entry/0")?);
    assert_eq!(store.list_names(ObjectKind::Chain, "entry/")?, ["entry/1"]);
    let (new_key, new_wrap, _) = rotation();
    store.rotate(new_key, &new_wrap)?;
    assert_eq!(
        store.get(ObjectKind::Chain, "entry/1")?.map(|v| v.to_vec()),
        Some(b"one".to_vec())
    );
    assert!(store.get(ObjectKind::Chain, "entry/0")?.is_none());
    Ok(())
}

/// A prefix delete removes its rows from disk: a reopen lists none of them
/// and keeps the rest.
#[test]
fn delete_prefix_reaches_disk() -> TestResult {
    let (fixture, mut store) = fresh_store()?;
    store.put(ObjectKind::Chain, "a/0", b"x")?;
    store.put(ObjectKind::Chain, "a/1", b"y")?;
    store.put(ObjectKind::Chain, "b/0", b"z")?;
    assert_eq!(store.delete_prefix(ObjectKind::Chain, "a/")?, 2);
    drop(store);
    let (_, store) = reopen(&fixture.path, &[(fixture.wrap0, fixture.key0)])?;
    assert_eq!(
        store.list_names(ObjectKind::Chain, "a/")?,
        [] as [String; 0]
    );
    assert_eq!(store.list_names(ObjectKind::Chain, "b/")?, ["b/0"]);
    Ok(())
}

/// After a rotation the index holds the new ids, so a prefix delete reaches
/// the re-sealed rows on disk.
#[test]
fn delete_prefix_after_rotate_reaches_disk() -> TestResult {
    let (fixture, mut store) = fresh_store()?;
    store.put(ObjectKind::Chain, "a/0", b"x")?;
    let (new_key, wrap1, key1) = rotation();
    store.rotate(new_key, &wrap1)?;
    assert_eq!(store.delete_prefix(ObjectKind::Chain, "a/")?, 1);
    drop(store);
    let (_, store) = reopen(&fixture.path, &[(wrap1, key1)])?;
    assert_eq!(
        store.list_names(ObjectKind::Chain, "a/")?,
        [] as [String; 0]
    );
    Ok(())
}

/// The stored ciphertext of the one `OpenMLS` state row.
fn mls_ciphertext(store: &SealedStore) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    Ok(store.conn.lock()?.query_row(
        "SELECT ciphertext FROM objects WHERE object_kind = 1",
        [],
        |row| row.get(0),
    )?)
}

/// A delete of an `OpenMLS` state object leaves its ciphertext in none of
/// the database, write-ahead log and shared-memory files.
#[test]
fn mls_delete_leaves_no_ciphertext() -> TestResult {
    let (fixture, mut store) = fresh_store()?;
    store.put(ObjectKind::MlsState, "group", &[0x33; 600])?;
    let ciphertext = mls_ciphertext(&store)?;
    assert!(contains(&file_bytes(&fixture.path), &ciphertext), "control");
    assert!(store.delete(ObjectKind::MlsState, "group")?);
    assert!(!contains(&file_bytes(&fixture.path), &ciphertext));
    Ok(())
}

/// A prefix delete of `OpenMLS` state objects leaves their ciphertext in
/// none of the database, write-ahead log and shared-memory files.
#[test]
fn mls_delete_prefix_leaves_no_ciphertext() -> TestResult {
    let (fixture, mut store) = fresh_store()?;
    store.put(ObjectKind::MlsState, "g/0", &[0x33; 600])?;
    let ciphertext = mls_ciphertext(&store)?;
    assert!(contains(&file_bytes(&fixture.path), &ciphertext), "control");
    assert_eq!(store.delete_prefix(ObjectKind::MlsState, "g/")?, 1);
    assert!(!contains(&file_bytes(&fixture.path), &ciphertext));
    Ok(())
}

/// A re-seal that fails inside its transaction, on the row it reaches last
/// (corrupted on disk), commits no row and no wrap of the next seq, so the
/// wrap is not committed ahead of the rows.
#[test]
fn reseal_failure_mid_transaction_commits_nothing() -> TestResult {
    let (_fixture, mut store) = fresh_store()?;
    store.put(ObjectKind::Chain, "entry/0", b"zero")?;
    store.put(ObjectKind::Chain, "entry/1", b"one")?;
    let last = store.index[&(ObjectKind::Chain, "entry/1".to_owned())];
    store.conn.lock()?.execute(
        "UPDATE objects SET ciphertext = zeroblob(length(ciphertext)) WHERE object_id = ?1",
        params![last.as_slice()],
    )?;
    let (new_key, new_wrap, _) = rotation();
    assert!(matches!(
        store.rotate(new_key, &new_wrap),
        Err(ContextStoreError::ObjectOpenFailed {
            state_key_seq: 0,
            ..
        })
    ));
    assert_eq!(store.state_key_seq(), 0);
    assert_eq!(
        count(
            &*store.conn.lock()?,
            "SELECT COUNT(*) FROM wraps WHERE state_key_seq = 1"
        )?,
        0
    );
    assert_eq!(
        count(
            &*store.conn.lock()?,
            "SELECT COUNT(*) FROM objects WHERE state_key_seq = 1"
        )?,
        0
    );
    Ok(())
}

/// Copies the database and its write-ahead log at `from` to `to` while a
/// connection holds them, as a process that crashed leaves them.
fn copy_as_crashed(from: &Path, to: &Path) -> std::io::Result<()> {
    std::fs::copy(from, to)?;
    let mut wal = from.as_os_str().to_owned();
    wal.push("-wal");
    let mut to_wal = to.as_os_str().to_owned();
    to_wal.push("-wal");
    std::fs::copy(wal, to_wal).map(|_| ())
}

/// A rotation that committed and stopped before its cleanup reopens at the
/// new seq, and while the reopened store runs, no file holds the old wrap's
/// `enc`.
#[test]
fn reopen_after_crash_leaves_no_old_wrap_bytes() -> TestResult {
    let (fixture, mut store) = fresh_store()?;
    for i in 0..5 {
        store.put(ObjectKind::Chain, &format!("entry/{i}"), &[0x11; 200])?;
    }
    let (new_key, wrap1, key1) = rotation();
    let _resealed = store.reseal_under(new_key, &wrap1)?;
    let crashed = fixture.path.with_file_name("crashed.db");
    copy_as_crashed(&fixture.path, &crashed)?;
    drop(store);
    assert!(holds_wrap(&file_bytes(&crashed), &fixture.wrap0), "control");

    let (asked, store) = reopen(&crashed, &[(wrap1, key1)])?;
    assert_eq!((asked, store.state_key_seq()), (1, 1));
    assert!(holds_no_part_of(&file_bytes(&crashed), &fixture.wrap0));
    Ok(())
}

/// A crash after a cleanup's delete committed and before its truncate leaves
/// the old wrap's bytes in the write-ahead log; the reopen truncates it, so
/// no file holds it while the store runs.
#[test]
fn crash_between_delete_and_truncate_leaves_no_old_wrap_bytes() -> TestResult {
    let (fixture, mut store) = fresh_store()?;
    for i in 0..5 {
        store.put(ObjectKind::Chain, &format!("entry/{i}"), &[0x11; 200])?;
    }
    let (new_key, wrap1, key1) = rotation();
    let resealed = store.reseal_under(new_key, &wrap1)?;
    store.adopt(resealed);
    store.conn.lock()?.execute_batch(
        "BEGIN; DELETE FROM objects WHERE state_key_seq = 0; \
         DELETE FROM wraps WHERE state_key_seq = 0; COMMIT;",
    )?;
    let crashed = fixture.path.with_file_name("crashed.db");
    copy_as_crashed(&fixture.path, &crashed)?;
    drop(store);
    assert!(holds_wrap(&file_bytes(&crashed), &fixture.wrap0), "control");

    let (asked, store) = reopen(&crashed, &[(wrap1, key1)])?;
    assert_eq!((asked, store.state_key_seq()), (1, 1));
    assert!(holds_no_part_of(&file_bytes(&crashed), &fixture.wrap0));
    for i in 0..5 {
        assert!(
            store
                .get(ObjectKind::Chain, &format!("entry/{i}"))?
                .is_some()
        );
    }
    Ok(())
}

/// A file `SQLite` cannot put in WAL mode (an in-memory database answers
/// `memory`) is refused with the mode it kept, not opened in another mode.
#[test]
fn journal_mode_other_than_wal_is_refused() -> TestResult {
    let fence = ConnectionFence::new()?;
    assert!(matches!(
        SealedStore::open_file(&fence, Path::new(":memory:")),
        Err(ContextStoreError::WalUnavailable { mode }) if mode == "memory"
    ));
    Ok(())
}

/// `changes` refuses a statement whose parameter count differs from the
/// values given, so no parameter is left bound to NULL, and returns the
/// rows a matching statement changed.
#[test]
fn changes_refuses_a_parameter_count_mismatch() -> TestResult {
    let (_fixture, store) = fresh_store()?;
    let sql = "DELETE FROM wraps WHERE state_key_seq = ?1";
    assert!(matches!(
        changes(&*store.conn.lock()?, sql, &[]),
        Err(SqliteError::InvalidParameterCount(0, 1))
    ));
    assert!(matches!(
        changes(&*store.conn.lock()?, sql, params![7_u64, 8_u64]),
        Err(SqliteError::InvalidParameterCount(2, 1))
    ));
    assert_eq!(
        count(&*store.conn.lock()?, "SELECT COUNT(*) FROM wraps")?,
        1
    );
    assert_eq!(changes(&*store.conn.lock()?, sql, params![0_u64])?, 1);
    Ok(())
}

/// The body's own close closes its connection through the guard and
/// consumes the body, so no operation reaches a closed body, and the file's
/// lock is released, so the file opens again.
#[test]
fn close_closes_the_connection() -> TestResult {
    let (fixture, mut store) = fresh_store()?;
    store.put(ObjectKind::Chain, "entry/0", b"zero")?;
    assert!(matches!(Box::new(store).close(), Closing::Closed));

    let (_, reopened) = reopen(&fixture.path, &[(fixture.wrap0, fixture.key0)])?;
    assert_eq!(
        reopened
            .get(ObjectKind::Chain, "entry/0")?
            .map(|v| v.to_vec()),
        Some(b"zero".to_vec())
    );
    Ok(())
}
