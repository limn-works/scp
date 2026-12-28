//! Encrypted file-backed [`KeyCustody`] implementation.
//!
//! Provides `FileKeyCustody` — an encrypted-at-rest key store using
//! Argon2id for passphrase-based key derivation and AES-256-GCM for
//! encryption. This is the universal fallback for all non-HSM platforms
//! and the default custody mode for `scp-node`.
//!
//! # Key File Format
//!
//! `17-persistence-and-storage.md` §17.8 defines this format; where this
//! summary and §17.8 differ, §17.8 governs.
//!
//! The key file stores zero or more encrypted key entries, each containing
//! one 32-byte private key or seed. The file begins with a global
//! header and is followed by a sequence of key entries:
//!
//! ```text
//! ┌────────────────────────────────────────────────┐
//! │ version: u8          (1 byte, currently 0x02)  │
//! │ argon2id_salt: [u8]  (16 bytes)                │
//! │ commitment: [u8]     (32 bytes, HMAC-SHA-256)  │
//! │ file_hmac: [u8]      (32 bytes, HMAC-SHA-256)  │
//! ├────────────────────────────────────────────────┤
//! │ entry_count: u32 LE  (4 bytes)                 │
//! ├────────────────────────────────────────────────┤
//! │ Entry 0:                                       │
//! │   key_type: u8       (0x01 = Ed25519,          │
//! │                       0x06 = HPKE MLKEM1024-   │
//! │                              P384 seed,        │
//! │                       0x07 = composite         │
//! │                              signing seed;     │
//! │                       0x02 to 0x05 and         │
//! │                       0x08 are refused)        │
//! │   role: u8           (0x00 = operational,      │
//! │                       0x01 = identity)         │
//! │   entry_id: [u8]     (16 bytes, random)        │
//! │   nonce: [u8]        (12 bytes, AES-256-GCM)   │
//! │   ciphertext+tag: [u8] (48 bytes = 32 + 16)    │
//! ├────────────────────────────────────────────────┤
//! │ Entry 1: ...                                   │
//! └────────────────────────────────────────────────┘
//! ```
//!
//! The Argon2id salt is generated once when the file is created and reused
//! for all entries. Each entry has a unique AES-256-GCM nonce. The
//! ciphertext is the 32-byte private key encrypted under AES-256-GCM;
//! the tag (16 bytes) is appended by the AEAD. A composite or KEM entry's
//! 32 bytes are the key's seed; a read rejects a seed that names no key.
//!
//! The role byte records whether an entry is an operational key or an
//! identity key. Only an entry whose role byte is `0x01` may be a
//! pseudonym-derivation source (§9.10.4.A).
//!
//! # Per-entry binding
//!
//! Each entry carries a 16-byte `entry_id` that `FileKeyCustody::append_entry`
//! draws from the operating system's CSPRNG and that no later write changes.
//! Every handle's `u64` is the first eight bytes of that identifier read
//! little-endian (`handle_id_for`), so a handle a caller persists names the same
//! entry after a reopen and in every custody object over that file. A handle
//! map records that identifier, `FileKeyCustody::decrypt_entry` finds an
//! entry by comparing identifiers rather than by indexing on a position, and
//! `FileKeyCustody::encrypt_key` passes `key_type ‖ role ‖ entry_id` as
//! AES-256-GCM associated data. `decrypt_entry` also compares the stored
//! `key_type` byte and role byte against the key type and role its caller's
//! handle names before it decrypts anything.
//! §17.8 of `.docs/specs/17-persistence-and-storage.md`, under "Per-entry
//! binding", requires all of that.
//!
//! A position identifies no entry for longer than the next write. The Python
//! bridge's file custody constructs a fresh custody object over
//! `$HOME/.scp/keys.bin` for every identity it creates, so two custody objects
//! sit over one file.
//! `destroy_key` on one object moves every entry after the removed one down by
//! one position, and the other object's handles still name the positions those
//! entries left. A stale handle bound to a position therefore reads whichever
//! key slid into that position. The stored `key_type` byte reports nothing when
//! both keys hold one key type, which is what `#0` and `#active` are.
//! Associated data over a position matches as well, once the rewrite
//! re-encrypts the moved entry there. An identifier the file draws once per
//! entry closes that path, because no entry the file ever held carries another
//! entry's identifier, so a handle either finds the entry it was minted against
//! or finds nothing.
//!
//! Neither the file HMAC nor the handle map supplies what those rules supply. A
//! second custody object rewrites the file under the same passphrase, so the
//! first object's map outlives the entry it names while the file it now reads
//! still carries a valid HMAC. [`SigningKey::from_bytes`] accepts any 32 bytes,
//! so without the stored-byte comparison a stale handle reads another type's
//! 32 bytes as its own key, and every 32-byte string is a valid composite
//! seed (§17.8). Without
//! the associated data, a writer who moves one entry's ciphertext behind
//! another entry's identifier hands that ciphertext an identity it never
//! committed to.
//!
//! `destroy_key` copies every surviving entry verbatim, because no entry's
//! ciphertext commits to a position.
//!
//! # One writer at a time
//!
//! `append_entry`, `destroy_key`, and `import_ed25519_signing_key` each read
//! this file, change it, and write it back. All three hold an exclusive
//! advisory lock on a `.lock` sibling of the key file across that whole
//! sequence, which §17.8 of `.docs/specs/17-persistence-and-storage.md`
//! requires under "One writer at a time". The Python bridge constructs a fresh
//! `FileKeyCustody` over `$HOME/.scp/keys.bin` for each identity it creates,
//! and two processes can open one path, so the contending writers are two
//! custody objects rather than two tasks inside one object. `flock` excludes a second process and a second object in this
//! process alike; the `file_write_lock` mutex below excludes two tasks that
//! share one object without a syscall.
//!
//! Key import reads before it writes: its dedup scan decides whether the file
//! already holds a seed, so that scan runs under the lock that guards the
//! append it decides. Neither lock is reentrant, so import cannot reach
//! `append_entry`, which takes them both again; it takes them itself and
//! appends through `append_entry_holding_the_write_locks`.
//!
//! A mint (generate or import) that writes an entry keeps that lock until the
//! handle reaches its caller or the entry is removed again, because a caller
//! that is cancelled while the write runs never receives the handle and the
//! entry is removed. Until then no other custody object can read the entry: a
//! second object importing the same seed would otherwise deduplicate to it and
//! hand its own caller a handle that the removal empties. When that removal
//! fails, the id of a generated key, whose handle exists nowhere else, goes
//! into an in-memory set, and every later operation on the same object retries
//! the removal before its own work, waiting for the key-file lock as other
//! writers do; a retry that cannot take the lock or fails again logs a warning
//! and keeps the id. An imported key stays, because another object may adopt
//! it once the lock drops, and its importer, who still holds the seed, gets its
//! handle back by importing the seed again.
//!
//! That set lives in memory only. A custody object dropped, or a process that
//! exits, before a retry succeeds leaves the key's encrypted entry in the
//! file, and a later `open` maps it as an ordinary entry to which no caller
//! holds a handle. §17.8 of `.docs/specs/17-persistence-and-storage.md`,
//! under "A mint whose handle does not reach its caller", states this
//! guarantee and what it leaves.
//!
//! Every write goes through [`crate::durable_file`], and opening the file
//! removes any temporary copy of it that a crashed write left behind.
//!
//! # Passphrase commitment and file HMAC
//!
//! One Argon2id derivation over a caller's passphrase and a stored salt
//! produces a root secret, and three HMAC-SHA-256 invocations expand that root
//! under three labels: `…/wrap` gives an AES-256-GCM key that wraps each stored
//! private key, `…/mac` gives a key for this file's HMAC, and `…/commit` gives
//! a commitment that this header stores. Each output is a pseudorandom function
//! of that root and of its own label, so publishing a commitment reveals
//! nothing about either key.
//!
//! `open_existing` checks two things before it returns a custody object, and
//! reports them as two different conditions:
//!
//! 1. **A passphrase commitment.** A stored commitment that differs from what
//!    this caller's passphrase produces proves two passphrases differ.
//!    `SCP-CAPSEL-8001` (§17.17.1 of
//!    `.docs/specs/17-persistence-and-storage.md`) lists "a key or credential
//!    is wrong" among conditions a construction boundary MUST reject, and this
//!    check is how construction detects one — including on a file that holds
//!    zero entries, where no stored key exists to test a passphrase against.
//! 2. **A file HMAC**, computed over every byte outside that HMAC field
//!    itself: version, salt, commitment, entry count, and every entry in order.
//!    A matching commitment with a mismatched HMAC proves something modified
//!    this file after custody wrote it — a header transplanted from another
//!    file, a rewritten entry count that hides keys, a reordered entry that
//!    redirects a handle, a flipped `key_type` byte that reads one key type's
//!    bytes as another's, or a flipped ciphertext bit. An operator
//!    answers a modified file by restoring a backup, so this condition carries
//!    its own message instead of reading as a wrong passphrase.
//!
//! Every write path (`write_new_file`, `append_entry`, and a `destroy_key`
//! rewrite) recomputes this HMAC as its last step before an atomic write, so a
//! file on disk always carries an HMAC over whatever bytes sit beside it.
//!
//! # Security Properties
//!
//! - Private keys are **never** stored in plaintext on disk.
//! - The encryption key is derived from a user-provided passphrase via
//!   Argon2id with minimum parameters per OWASP recommendations (3
//!   iterations, 64 MiB memory).
//! - All in-memory key material is wrapped in [`Zeroizing`] and cleared
//!   on drop.
//! - Each `sign` / `public_key` / `decapsulate` call decrypts the key,
//!   performs the operation, and zeroizes the plaintext immediately.
//!
//! See GitHub issue #391 and ADR-006.

use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};

use aes_gcm::aead::Aead;
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use rand::RngCore;
use std::sync::Arc;
use std::sync::Mutex as StdMutex;
use subtle::ConstantTimeEq as _;
use tokio::sync::Mutex;
use zeroize::Zeroizing;

use crate::error::PlatformError;
use crate::file_lock::ExclusiveFileLock;
use crate::traits::{
    CustodyType, KeyCustody, KeyHandle, KeyRole, KeyType, Pseudonym, PublicKey, Signature,
    composite_public_key, composite_seed, sign_with_composite_seed,
};
use scp_crypto::mlkem1024p384::KemSharedSecret;
use scp_crypto::seed::CompositeSeed;
use scp_crypto::signature_field::ScpSignature;

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/// File format version (`17-persistence-and-storage.md` §17.8).
///
/// A version `0x02` header carries a passphrase commitment, which decides
/// whether a caller's passphrase created this file, and an HMAC over every
/// other byte in this file, which decides whether anything modified it since
/// custody last wrote it. `open_existing` checks both before it returns a
/// custody object, and a reader refuses every other version byte.
const FORMAT_VERSION: u8 = 0x02;

/// Argon2id salt length in bytes.
const SALT_LEN: usize = 16;

/// AES-256-GCM nonce length in bytes.
const NONCE_LEN: usize = 12;

/// Private key length in bytes (an Ed25519 seed, or a 32-byte KEM or
/// composite seed).
const KEY_LEN: usize = 32;

/// AES-256-GCM authentication tag length in bytes.
const TAG_LEN: usize = 16;

/// Width of the identifier that names one key entry.
///
/// 16 bytes from the operating system's CSPRNG: two entries collide with
/// probability 2⁻¹²⁸, and [`generate_unique_entry_id`] rejects a collision
/// against the entries a file already holds rather than relying on that number.
const ENTRY_ID_LEN: usize = 16;

/// Byte offset of an entry's role byte inside that entry: it follows a 1-byte
/// key type.
const ENTRY_ROLE_IN_ENTRY: usize = 1;

/// Byte offset of an entry's identifier inside that entry: it follows the
/// role byte.
const ENTRY_ID_IN_ENTRY: usize = ENTRY_ROLE_IN_ENTRY + 1;

/// Byte offset of an entry's AES-256-GCM nonce inside that entry.
const ENTRY_NONCE_IN_ENTRY: usize = ENTRY_ID_IN_ENTRY + ENTRY_ID_LEN;

/// Byte offset of an entry's ciphertext and tag inside that entry.
const ENTRY_CIPHERTEXT_IN_ENTRY: usize = ENTRY_NONCE_IN_ENTRY + NONCE_LEN;

/// Size of one encrypted entry on disk: `key_type` (1) + role (1) +
/// `entry_id` (16) + nonce (12) + ciphertext (32) + tag (16).
const ENTRY_SIZE: usize = ENTRY_CIPHERTEXT_IN_ENTRY + KEY_LEN + TAG_LEN;

/// Label that derives an AES-256-GCM wrapping key from one Argon2id output.
const WRAP_KEY_LABEL: &[u8] = b"scp-file-key-custody/v2/wrap";

/// Label that derives a file HMAC key from one Argon2id output.
const MAC_KEY_LABEL: &[u8] = b"scp-file-key-custody/v2/mac";

/// Label that derives a passphrase commitment from one Argon2id output.
///
/// A commitment derived under its own label is a one-way function of that
/// Argon2id output, so storing it publishes no value that any key on disk is
/// also a function of.
const COMMITMENT_LABEL: &[u8] = b"scp-file-key-custody/v2/commit";

/// Length of a derived key, of a commitment, and of a file HMAC: SHA-256
/// output width.
const DIGEST_LEN: usize = 32;

/// Byte offset of an Argon2id salt: it follows a 1-byte version field.
const SALT_OFFSET: usize = 1;

/// Byte offset of a passphrase commitment: it follows that salt.
const COMMITMENT_OFFSET: usize = SALT_OFFSET + SALT_LEN;

/// Byte offset of a file HMAC: it follows that commitment.
const MAC_OFFSET: usize = COMMITMENT_OFFSET + DIGEST_LEN;

/// Byte offset one past that file HMAC.
const MAC_END: usize = MAC_OFFSET + DIGEST_LEN;

/// Byte offset of a little-endian `u32` entry count: it follows that file
/// HMAC, which covers this field, so an attacker cannot rewrite a count.
const ENTRY_COUNT_OFFSET: usize = MAC_END;

/// Byte width of that entry count.
const ENTRY_COUNT_LEN: usize = 4;

/// Header size: version (1) + salt (16) + commitment (32) + file HMAC (32) +
/// `entry_count` (4).
const HEADER_SIZE: usize = ENTRY_COUNT_OFFSET + ENTRY_COUNT_LEN;

/// Key type byte for Ed25519.
const KEY_TYPE_ED25519: u8 = 0x01;

// Key type byte 0x02 named the retired X25519 key type. No key type takes
// it, so `StoredKeyType::from_byte` refuses an entry that carries it.

// Key type byte 0x03 named the retired P-256 signing type and 0x04 the
// retired HPKE P-256 type (§17.8). No stored type takes either, so
// `StoredKeyType::from_byte` refuses an entry that carries one.

/// Key type byte for a composite signing key ([`KeyType::CompositeSigning`]):
/// the entry holds the key's 32-byte seed (§17.8, ADR-073 decision 1).
const KEY_TYPE_COMPOSITE_SIGNING: u8 = 0x07;

// Key type byte 0x05 named the retired P-256 key-event type, and 0x08 names
// the composite key-event type a key file never holds (§17.8, "No root
// member in a key file"). No stored type takes either, so
// `StoredKeyType::from_byte` refuses an entry that carries one.

/// Key type byte for an MLKEM1024-P384 HPKE key
/// ([`KeyType::HpkeMlKem1024P384`]): the entry holds the KEM's 32-byte seed
/// (§17.8, ADR-073 decision 7).
const KEY_TYPE_HPKE_MLKEM1024_P384: u8 = 0x06;

// ---------------------------------------------------------------------------
// Internal types
// ---------------------------------------------------------------------------

/// The type of key stored in an entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StoredKeyType {
    Ed25519,
    CompositeSigning,
    HpkeMlKem1024P384,
}

impl StoredKeyType {
    const fn to_byte(self) -> u8 {
        match self {
            Self::Ed25519 => KEY_TYPE_ED25519,
            Self::CompositeSigning => KEY_TYPE_COMPOSITE_SIGNING,
            Self::HpkeMlKem1024P384 => KEY_TYPE_HPKE_MLKEM1024_P384,
        }
    }

    /// The stored type of `key_type`.
    ///
    /// # Errors
    ///
    /// [`PlatformError::Unsupported`] for [`KeyType::CompositeKeyEvent`],
    /// which a key file never holds (§17.8, "No root member in a key file").
    const fn from_key_type(key_type: KeyType) -> Result<Self, PlatformError> {
        match key_type {
            KeyType::Ed25519 => Ok(Self::Ed25519),
            KeyType::CompositeSigning => Ok(Self::CompositeSigning),
            KeyType::HpkeMlKem1024P384 => Ok(Self::HpkeMlKem1024P384),
            KeyType::CompositeKeyEvent => Err(PlatformError::Unsupported(KEY_EVENT_REFUSAL)),
        }
    }

    /// Returns the public [`KeyType`] this stored type names, so an error a
    /// caller reads names the same values the trait's own signatures use.
    const fn to_key_type(self) -> KeyType {
        match self {
            Self::Ed25519 => KeyType::Ed25519,
            Self::CompositeSigning => KeyType::CompositeSigning,
            Self::HpkeMlKem1024P384 => KeyType::HpkeMlKem1024P384,
        }
    }

    fn from_byte(b: u8) -> Result<Self, PlatformError> {
        match b {
            KEY_TYPE_ED25519 => Ok(Self::Ed25519),
            KEY_TYPE_COMPOSITE_SIGNING => Ok(Self::CompositeSigning),
            KEY_TYPE_HPKE_MLKEM1024_P384 => Ok(Self::HpkeMlKem1024P384),
            _ => Err(PlatformError::CustodyError(format!(
                "unknown key type byte: {b:#04x}"
            ))),
        }
    }
}

/// Names one key entry for as long as a key file holds that entry.
///
/// A handle map records this value, and every read finds its entry by comparing
/// it. A position identifies nothing for longer than the next `destroy_key`,
/// which is what makes this identifier the value a handle binds to.
type EntryId = [u8; ENTRY_ID_LEN];

/// Returns the [`KeyHandle`] id of the entry `entry_id` names: the first eight
/// bytes of that identifier, read little-endian.
///
/// Deriving the id from the entry, instead of numbering entries by position at
/// construction, gives an entry one handle id in every custody object and after
/// every reopen. A caller that persists a handle across a restart, as
/// `scp-node` and the identity migration in `scp-identity` do, therefore reads
/// the key it was given after a `destroy_key` moved that key to another
/// position, and a persisted handle whose entry was destroyed finds no entry.
fn handle_id_for(entry_id: &EntryId) -> u64 {
    let mut id = [0u8; 8];
    id.copy_from_slice(&entry_id[..8]);
    u64::from_le_bytes(id)
}

/// Builds the AES-256-GCM associated data that binds one entry's ciphertext to
/// its key type, its role and its identifier: `key_type | role | entry_id`.
///
/// A fixed 18-byte width makes the encoding unambiguous, so no two
/// (`key_type`, `role`, `entry_id`) triples produce the same associated data.
/// §17.8 of `.docs/specs/17-persistence-and-storage.md` defines this encoding
/// under "Per-entry binding".
fn entry_aad(key_type: StoredKeyType, role: KeyRole, entry_id: &EntryId) -> [u8; 2 + ENTRY_ID_LEN] {
    let mut aad = [0u8; 2 + ENTRY_ID_LEN];
    aad[0] = key_type.to_byte();
    aad[1] = role.to_byte();
    aad[2..].copy_from_slice(entry_id);
    aad
}

/// Reads the role byte of the entry at `entry_index`, on the same terms as
/// [`read_entry_id`].
///
/// # Errors
///
/// Returns [`PlatformError::CustodyError`] when the byte names no role.
fn read_entry_role(data: &[u8], entry_index: usize) -> Result<KeyRole, PlatformError> {
    let role_byte = data[HEADER_SIZE + entry_index * ENTRY_SIZE + ENTRY_ROLE_IN_ENTRY];
    KeyRole::from_byte(role_byte).ok_or_else(|| {
        PlatformError::CustodyError(format!(
            "unknown key role byte {role_byte:#04x} in entry {entry_index}"
        ))
    })
}

/// Reads the identifier of the entry at `entry_index`.
///
/// Callers pass bytes [`verify_file`] accepted and an index below the entry
/// count that call reported, which puts every byte this function reads inside
/// `data`.
fn read_entry_id(data: &[u8], entry_index: usize) -> EntryId {
    let start = HEADER_SIZE + entry_index * ENTRY_SIZE + ENTRY_ID_IN_ENTRY;
    let mut entry_id = [0u8; ENTRY_ID_LEN];
    entry_id.copy_from_slice(&data[start..start + ENTRY_ID_LEN]);
    entry_id
}

/// Returns the position of the entry `entry_id` names, and `None` when `data`
/// holds no entry carrying that identifier.
///
/// This function reads whole entries only: it derives its entry count from
/// `data.len()`, so it never reads a partial trailing entry and never indexes
/// past a file shorter than a caller's handle map expects.
fn find_entry_index(data: &[u8], entry_id: &EntryId) -> Option<usize> {
    let entry_count = data.len().checked_sub(HEADER_SIZE)? / ENTRY_SIZE;
    (0..entry_count).find(|index| &read_entry_id(data, *index) == entry_id)
}

/// Draws an entry identifier whose handle id ([`handle_id_for`]) no entry in
/// `data` already carries.
///
/// Rejecting a collision here makes "one handle id, and so one identifier,
/// names at most one entry" hold by construction, and every lookup in this
/// module depends on that.
///
/// # Errors
///
/// Returns [`PlatformError::CustodyError`] when eight consecutive draws all
/// repeat a handle id this file already holds. A 64-bit draw from the operating
/// system's CSPRNG repeats one of `n` stored handle ids with probability
/// `n · 2⁻⁶⁴`, so a caller reaches this arm when that CSPRNG repeats itself,
/// and reporting that beats writing an entry two handles could name.
fn generate_unique_entry_id(data: &[u8]) -> Result<EntryId, PlatformError> {
    unique_entry_id_from(data, |entry_id| rand::rngs::OsRng.fill_bytes(entry_id))
}

/// The collision check behind [`generate_unique_entry_id`], over a caller's
/// source of draws so a test can supply colliding ones.
fn unique_entry_id_from(
    data: &[u8],
    mut draw: impl FnMut(&mut EntryId),
) -> Result<EntryId, PlatformError> {
    const DRAWS: usize = 8;

    let entry_count = data.len().saturating_sub(HEADER_SIZE) / ENTRY_SIZE;
    for _ in 0..DRAWS {
        let mut entry_id = [0u8; ENTRY_ID_LEN];
        draw(&mut entry_id);
        let handle_id = handle_id_for(&entry_id);
        if (0..entry_count).all(|index| handle_id_for(&read_entry_id(data, index)) != handle_id) {
            return Ok(entry_id);
        }
    }

    Err(PlatformError::CustodyError(format!(
        "the operating system's random source returned a handle id this key file already \
         holds on all {DRAWS} draws"
    )))
}

/// Returns the path of the lock file that serializes writes to `path`:
/// `path` with `.lock` appended.
///
/// The lock lives beside the key file rather than on the key file itself,
/// because every write path replaces the key file through `rename`. A lock
/// taken on the key file's inode would stop excluding a writer that opened the
/// path after that rename, since the two writers would then hold locks on two
/// different inodes. `atomic_write` names its temporary file
/// `{file_name}.{32 hex digits}.tmp`, so no temporary file ever collides with
/// this name.
fn lock_file_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(".lock");
    PathBuf::from(name)
}

/// Holds an exclusive advisory lock on one key file's lock sibling until this
/// value drops.
///
/// std maps this onto `flock` on Unix and `LockFileEx` on Windows. Both
/// exclude a second process and a second open file description inside this
/// process, which is what makes two `FileKeyCustody` objects over one path
/// serialize. Drop unlocks before the lock file closes: closing alone releases
/// nothing while a descriptor copy a child process inherited stays open (see
/// [`crate::file_lock`]).
type KeyFileWriteLock = ExclusiveFileLock;

/// Takes the exclusive advisory lock that guards a read-modify-write of the key
/// file at `key_path`, creating the lock file when it does not exist.
///
/// This call waits while another writer holds that lock, because two identity
/// creations on one machine must both succeed rather than one of them reporting
/// contention. Every holder in this crate does bounded work under this lock —
/// one file read, one AEAD operation per entry it writes, and one atomic write
/// — and awaits nothing while it holds the lock. A holder that crashes releases
/// the lock, because an operating system drops every advisory lock a dead
/// process held.
///
/// A holder in another process can still keep the lock indefinitely: that
/// process can be stopped (`SIGSTOP`, a debugger) or stalled on a network
/// filesystem. This call therefore waits at most [`KEY_FILE_LOCK_WAIT`] and then
/// returns an error. Every caller in this crate runs on tokio's blocking pool
/// while holding its custody object's handle-map lock, so an unbounded wait
/// would hold one blocking thread and every later key operation on that object,
/// with no result and no error.
///
/// # Errors
///
/// Returns [`PlatformError::CustodyError`] when the lock file cannot be opened,
/// when the lock cannot be taken, and when another holder keeps the lock for
/// longer than [`KEY_FILE_LOCK_WAIT`].
fn lock_key_file_for_write(key_path: &Path) -> Result<KeyFileWriteLock, PlatformError> {
    lock_key_file_for_write_within(key_path, KEY_FILE_LOCK_WAIT)
}

/// The longest time [`lock_key_file_for_write`] waits for another holder to
/// release the key-file lock before it returns an error.
///
/// A holder in this crate reads the file, seals or copies its entries, and
/// writes it once, which takes milliseconds; ten seconds leaves that work
/// three orders of magnitude of headroom.
const KEY_FILE_LOCK_WAIT: std::time::Duration = std::time::Duration::from_secs(10);

/// The pause between two attempts to take a contended key-file lock.
const KEY_FILE_LOCK_POLL: std::time::Duration = std::time::Duration::from_millis(20);

/// Takes the key-file lock as [`lock_key_file_for_write`] does, waiting at most
/// `wait` for another holder to release it.
///
/// # Errors
///
/// Returns [`PlatformError::CustodyError`] when the lock file cannot be opened,
/// when the lock cannot be taken, and when another holder keeps the lock for
/// longer than `wait`.
fn lock_key_file_for_write_within(
    key_path: &Path,
    wait: std::time::Duration,
) -> Result<KeyFileWriteLock, PlatformError> {
    let path = lock_file_path(key_path);

    let mut options = std::fs::OpenOptions::new();
    options.create(true).read(true).write(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }

    let mut file = options.open(&path).map_err(|e| {
        PlatformError::CustodyError(format!(
            "failed to open key-file lock at {}: {e}",
            path.display()
        ))
    })?;

    let deadline = std::time::Instant::now() + wait;
    loop {
        match ExclusiveFileLock::try_acquire(file, &path) {
            Ok(lock) => return Ok(lock),
            Err((returned, std::fs::TryLockError::WouldBlock)) => {
                file = returned;
                if std::time::Instant::now() >= deadline {
                    return Err(PlatformError::CustodyError(format!(
                        "another writer held the key-file lock at {} for longer than {} ms; \
                         no key was read or written",
                        path.display(),
                        wait.as_millis()
                    )));
                }
                std::thread::sleep(KEY_FILE_LOCK_POLL);
            }
            Err((_, e)) => {
                return Err(PlatformError::CustodyError(format!(
                    "failed to take the key-file lock at {}: {e}",
                    path.display()
                )));
            }
        }
    }
}

/// One handle's entry: its key type, its role, and the identifier of the entry
/// that holds its key.
#[derive(Debug, Clone, Copy)]
struct MappedEntry {
    key_type: StoredKeyType,
    role: KeyRole,
    entry_id: EntryId,
}

/// What a removal found in the key file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Removal {
    /// The entry was in the file, and the file and the handle map no longer
    /// hold it.
    Removed,
    /// The file holds no entry under the handle's identifier; the file and
    /// the handle map are unchanged.
    AbsentFromFile,
}

/// Maps handle IDs to their entries.
struct HandleMap {
    entries: HashMap<u64, MappedEntry>,
    /// Generated keys whose handle never reached a caller and whose removal
    /// failed. Every later operation on this object retries each removal
    /// before its own work (see [`KeyFile::retry_unremoved`]).
    unremoved: BTreeSet<u64>,
}

impl HandleMap {
    fn new() -> Self {
        Self {
            entries: HashMap::new(),
            unremoved: BTreeSet::new(),
        }
    }
}

// ---------------------------------------------------------------------------
// Atomic write helper
// ---------------------------------------------------------------------------

/// Writes `data` to `path` atomically and durably through
/// [`crate::durable_file::replace`]: a randomized `0o600` temp sibling,
/// fsync, rename, parent-directory fsync.
fn atomic_write(path: &Path, data: &[u8]) -> Result<(), PlatformError> {
    crate::durable_file::replace(path, data)
        .map_err(|e| PlatformError::CustodyError(format!("key file write: {e}")))
}

/// Three values a passphrase and salt produce, each under its own label.
///
/// One Argon2id derivation feeds one HMAC-SHA-256 invocation per label, so each
/// output is a pseudorandom function of that Argon2id output and of its own
/// label, and learning one output reveals nothing about another.
struct DerivedMaterial {
    /// AES-256-GCM key that wraps each stored private key.
    wrap_key: Zeroizing<[u8; DIGEST_LEN]>,
    /// HMAC-SHA-256 key over every file byte outside a file's HMAC field.
    mac_key: Zeroizing<[u8; DIGEST_LEN]>,
    /// Value stored in a header that decides whether a caller's passphrase
    /// created a file.
    commitment: [u8; DIGEST_LEN],
}

/// Expands one Argon2id output into a wrapping key, a MAC key, and a
/// passphrase commitment.
fn derive_material(
    passphrase: &str,
    salt: &[u8; SALT_LEN],
) -> Result<DerivedMaterial, PlatformError> {
    let root = crate::kdf::derive_argon2id_key(passphrase.as_bytes(), salt)?;

    Ok(DerivedMaterial {
        wrap_key: Zeroizing::new(hmac_sha256(root.as_ref(), WRAP_KEY_LABEL)?),
        mac_key: Zeroizing::new(hmac_sha256(root.as_ref(), MAC_KEY_LABEL)?),
        commitment: hmac_sha256(root.as_ref(), COMMITMENT_LABEL)?,
    })
}

/// Computes `HMAC-SHA-256(key, message)`.
///
/// # Errors
///
/// Returns [`PlatformError::CustodyError`] when HMAC rejects `key`. HMAC
/// accepts a key of any length, so no call here reaches that arm today; it
/// returns an error rather than a fixed digest because a fixed digest would
/// make a commitment every passphrase produces and a file MAC every file
/// produces, which turns two checks in `open_existing` into two constants.
fn hmac_sha256(key: &[u8], message: &[u8]) -> Result<[u8; DIGEST_LEN], PlatformError> {
    use hmac::Mac as _;

    let mut mac = <hmac::Hmac<sha2::Sha256> as hmac::Mac>::new_from_slice(key)
        .map_err(|e| PlatformError::CustodyError(format!("HMAC rejected its key: {e}")))?;
    mac.update(message);
    Ok(mac.finalize().into_bytes().into())
}

/// Computes a file HMAC over every byte of `data` except its HMAC field.
///
/// Covered bytes are version, salt, commitment, entry count, and every entry,
/// so a reader detects a transplanted header, a rewritten entry count, a
/// reordered entry, and a flipped ciphertext bit alike.
///
/// # Errors
///
/// Returns [`PlatformError::CustodyError`] when `data` is shorter than a
/// header, or when HMAC rejects `mac_key`.
fn compute_file_mac(
    mac_key: &Zeroizing<[u8; DIGEST_LEN]>,
    data: &[u8],
) -> Result<[u8; DIGEST_LEN], PlatformError> {
    use hmac::Mac as _;

    if data.len() < HEADER_SIZE {
        return Err(PlatformError::CustodyError(
            "key file too short for header".into(),
        ));
    }

    let mut mac = <hmac::Hmac<sha2::Sha256> as hmac::Mac>::new_from_slice(mac_key.as_ref())
        .map_err(|e| PlatformError::CustodyError(format!("HMAC rejected its key: {e}")))?;
    mac.update(&data[..MAC_OFFSET]);
    mac.update(&data[MAC_END..]);
    Ok(mac.finalize().into_bytes().into())
}

/// Writes a file HMAC into `data` in place, over `data`'s current contents.
///
/// Every write path calls this as its last step before `atomic_write`, so a
/// file on disk always carries an HMAC over whatever bytes sit beside it.
///
/// # Errors
///
/// Returns whatever [`compute_file_mac`] reports.
fn seal_file_mac(
    mac_key: &Zeroizing<[u8; DIGEST_LEN]>,
    data: &mut [u8],
) -> Result<(), PlatformError> {
    let mac = compute_file_mac(mac_key, data)?;
    data[MAC_OFFSET..MAC_END].copy_from_slice(&mac);
    Ok(())
}

/// Creates an empty file at `path` with `O_EXCL`, so exactly one caller wins
/// when several create a single path at once.
///
/// Returns `true` when this call created that file and `false` when one was
/// already there, which lets `FileKeyCustody::new` branch on a value rather
/// than on error text.
///
/// # Errors
///
/// Returns [`PlatformError::CustodyError`] when a create fails for any reason
/// other than an existing file.
fn create_file_exclusive(path: &Path) -> Result<bool, PlatformError> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }

    match options.open(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
        Err(e) => Err(PlatformError::CustodyError(format!(
            "failed to create key file at {}: {e}",
            path.display()
        ))),
    }
}

/// Reads a header's Argon2id salt after checking version and header length.
///
/// # Errors
///
/// Returns [`PlatformError::CustodyError`] when `data` is empty, when its
/// version byte names another format version, or when it is shorter than a
/// header. A version check runs before a length check, because a file an
/// earlier format wrote is shorter than this format's header and its real
/// problem is its version.
fn read_header_salt(data: &[u8]) -> Result<[u8; SALT_LEN], PlatformError> {
    let Some(&version) = data.first() else {
        return Err(PlatformError::CustodyError("key file is empty".into()));
    };

    if version != FORMAT_VERSION {
        return Err(PlatformError::CustodyError(format!(
            "unsupported key file version: {version:#04x}"
        )));
    }

    if data.len() < HEADER_SIZE {
        return Err(PlatformError::CustodyError(
            "key file too short for header".into(),
        ));
    }

    let mut salt = [0u8; SALT_LEN];
    salt.copy_from_slice(&data[SALT_OFFSET..COMMITMENT_OFFSET]);
    Ok(salt)
}

/// Authenticates whole file bytes and reports how many entries they hold.
///
/// Every path that reads this file runs this check, not construction alone. A
/// writer who swaps two entry blocks, truncates a file, or flips a `key_type`
/// byte between construction and a later `sign` gets detected on that read. An
/// earlier version verified once at construction, so a later `sign` decrypted
/// whatever bytes sat on disk and reported success, and a later `append_entry`
/// re-sealed modified bytes with a victim's own MAC key.
///
/// # Errors
///
/// Returns [`PlatformError::CustodyError`] when a version, a header length, an
/// entry count, a total length, or a stored HMAC does not check out.
fn verify_file(data: &[u8], mac_key: &Zeroizing<[u8; DIGEST_LEN]>) -> Result<usize, PlatformError> {
    // A version and header-length check runs first, so every slice below sits
    // inside `data`.
    read_header_salt(data)?;

    let entry_count = u32::from_le_bytes(
        data[ENTRY_COUNT_OFFSET..HEADER_SIZE]
            .try_into()
            .map_err(|_| PlatformError::CustodyError("invalid entry count bytes".into()))?,
    ) as usize;

    let overflow =
        || PlatformError::CustodyError("key file entry count overflows a byte length".into());
    let expected_len = entry_count
        .checked_mul(ENTRY_SIZE)
        .and_then(|entries_len| HEADER_SIZE.checked_add(entries_len))
        .ok_or_else(overflow)?;
    if data.len() != expected_len {
        return Err(PlatformError::CustodyError(format!(
            "key file length does not match its entry count: expected {expected_len} bytes, \
             got {}",
            data.len()
        )));
    }

    let expected_mac = compute_file_mac(mac_key, data)?;
    if !bool::from(expected_mac.ct_eq(&data[MAC_OFFSET..MAC_END])) {
        return Err(PlatformError::CustodyError(
            "key file failed its integrity check — its bytes changed after custody wrote them \
             (restore a backup; retyping a passphrase will not help)"
                .into(),
        ));
    }

    Ok(entry_count)
}

// ---------------------------------------------------------------------------
// FileKeyCustody
// ---------------------------------------------------------------------------

/// Encrypted file-backed implementation of [`KeyCustody`].
///
/// Stores Ed25519 keys, MLKEM1024-P384 keys, and composite
/// signing seeds, encrypted at rest using
/// AES-256-GCM with a key derived from a user-provided passphrase via
/// Argon2id. This is the universal fallback custody for non-HSM platforms.
///
/// # Thread Safety
///
/// All mutable state is protected by `tokio::sync::Mutex`.
///
/// # Blocking work
///
/// Every key operation reads the key file, and every write fsyncs it twice and
/// can wait up to [`KEY_FILE_LOCK_WAIT`] on another process's advisory lock.
/// Each `KeyCustody` method therefore runs its file work on tokio's blocking
/// pool, never on the worker thread that polls it. The runtime whose pool
/// runs that work is the one [`Self::open`] receives, never an ambient one, so
/// a caller that polls these futures from another executor or a short-lived
/// runtime still reaches a live pool.
///
/// # Cancellation
///
/// A blocking task holds this object's handle-map lock for its whole run, so a
/// caller that drops a future cannot separate a file write from the handle-map
/// change that records it. When a dropped `generate_keypair`,
/// `generate_key_event_keypair`, `generate_identity_keypair` or
/// `import_ed25519_signing_key` wrote an entry whose handle cannot reach the
/// caller, that entry's removal from the file and from the handle map runs
/// before the lock is released. When that removal fails, a generated key's id
/// waits in memory for a later operation on this object to retry it (see the
/// module documentation, which states what stays in the file when no retry
/// succeeds), and an imported key stays with its seed. A dropped
/// `destroy_key` runs to completion, so the key it names is gone. §17.8 of
/// `.docs/specs/17-persistence-and-storage.md`, under "A mint whose handle
/// does not reach its caller", states this guarantee.
///
/// See GitHub issue #391 and ADR-006.
pub struct FileKeyCustody {
    /// The key file and the keys derived from its passphrase, shared with each
    /// blocking-pool task that reads or writes that file.
    file: Arc<KeyFile>,
    /// Maps handle IDs to key type and entry identifier. Behind an `Arc` so a
    /// blocking-pool task owns its guard.
    handle_map: Arc<Mutex<HandleMap>>,
    /// The runtime whose blocking pool runs every file operation, passed in by
    /// whoever opened this object.
    runtime: tokio::runtime::Handle,
}

/// One key file on disk and the keys that read and seal it.
struct KeyFile {
    /// Path to the key file on disk.
    path: PathBuf,
    /// AES-256-GCM encryption key derived from the passphrase.
    derived_key: Zeroizing<[u8; DIGEST_LEN]>,
    /// HMAC-SHA-256 key, derived from that same passphrase under its own label,
    /// that authenticates every byte of a key file outside its HMAC field.
    mac_key: Zeroizing<[u8; DIGEST_LEN]>,
    /// Serializes file read-modify-write operations to prevent data races
    /// when multiple tasks call `append_entry` concurrently.
    ///
    /// This mutex covers two tasks that share one `FileKeyCustody` value and
    /// nothing else. Two values over one path hold two mutexes, which is why
    /// every read-modify-write also takes the cross-process advisory lock that
    /// `lock_key_file_for_write` returns.
    file_write_lock: StdMutex<()>,
}

/// What a mint's blocking work produced: the handle it recorded and, when it
/// wrote a new entry for that handle, the key-file lock it wrote under.
struct Minted {
    handle: KeyHandle,
    /// The new entry's write: absent when the key file already held the key,
    /// so nothing was written.
    write: Option<MintWrite>,
}

/// The write a mint made: the key-file lock it still holds, and whether
/// another caller can reach the new entry.
struct MintWrite {
    /// The advisory lock taken before the write. It stays held until the
    /// handle reaches the caller or the entry is removed again, so no other
    /// custody object over this file reads the entry in between: an import
    /// there would deduplicate to it and hand its caller a handle that the
    /// removal then empties.
    _lock: KeyFileWriteLock,
    /// Whether another caller can obtain a handle to this entry once the lock
    /// drops: an imported seed can be imported again, and that import
    /// deduplicates to this entry. A generated key's handle exists nowhere
    /// else.
    reachable_by_reimport: bool,
}

/// A minted handle on its way from the blocking task to the caller of
/// [`FileKeyCustody::mint_with_key_file`].
///
/// [`Self::deliver`] hands the handle over. Dropping this value undelivered,
/// which happens when that caller's future was dropped first, runs the undo of
/// the mint's write ([`PendingUndo`]) on the blocking pool of `runtime`, never
/// inline: the drop can run on an async worker thread. That undo can fail, and
/// [`PendingUndo`] states what then stays in the file. §17.8 of
/// `.docs/specs/17-persistence-and-storage.md`, under "A mint whose handle
/// does not reach its caller", states this guarantee.
struct UndeliveredKey {
    handle: KeyHandle,
    /// The write to undo, absent when the mint wrote nothing.
    undo: Option<PendingUndo>,
    runtime: tokio::runtime::Handle,
}

impl UndeliveredKey {
    /// Disarms the undo, releases the handle-map lock, and returns the handle.
    fn deliver(mut self) -> KeyHandle {
        if let Some(mut undo) = self.undo.take() {
            undo.armed = false;
        }
        self.handle
    }
}

impl Drop for UndeliveredKey {
    fn drop(&mut self) {
        if let Some(undo) = self.undo.take() {
            // A shut-down runtime drops this closure without running it, and
            // dropping `undo` runs the undo inline, so it runs either way.
            drop(self.runtime.spawn_blocking(move || drop(undo)));
        }
    }
}

/// The removal of a freshly written entry, run when this value is dropped
/// while `armed`. It owns the handle-map lock, so no other operation on this
/// custody object sees the entry between the write and its removal, and the
/// key-file lock of that write, so no other custody object over the same file
/// does either.
///
/// The removal can fail. A failed removal of a generated key leaves the entry
/// in the file and its id in `HandleMap::unremoved` for a later operation on
/// this object to retry; the module documentation states what stays in the
/// file when no retry succeeds. A failed removal of an imported key leaves the
/// entry to the importer, who still holds the seed. §17.8 of
/// `.docs/specs/17-persistence-and-storage.md`, under "A mint whose handle
/// does not reach its caller", states this guarantee.
///
/// Its `Drop` releases the key-file lock before the handle-map lock, armed or
/// not, so the next operation on this object, which takes the handle-map lock
/// and then retries a failed removal under the key-file lock
/// ([`KeyFile::retry_unremoved`]), never finds that lock held by this value.
/// Another custody object or process can still hold it; the retry then waits
/// as other writers do.
struct PendingUndo {
    file: Arc<KeyFile>,
    map: tokio::sync::OwnedMutexGuard<HandleMap>,
    key_id: u64,
    /// The write to undo. Present until `Drop` takes it, which it does so it
    /// can release the key-file lock inside its body, before the field drop
    /// that releases `map`.
    write: Option<MintWrite>,
    armed: bool,
}

impl Drop for PendingUndo {
    fn drop(&mut self) {
        let Some(write) = self.write.take() else {
            return;
        };
        if self.armed {
            self.remove_written_entry(&write);
        }
        // Fields drop after this body returns, so the key-file lock is free
        // before `map` lets the next operation on this object in.
        drop(write);
    }
}

impl PendingUndo {
    /// Removes the entry `write` added, under both locks this value holds.
    /// A failed removal of a generated key goes to `map.unremoved`; a failed
    /// removal of an imported key stays with its seed.
    fn remove_written_entry(&mut self, write: &MintWrite) {
        let removed = self
            .file
            .file_write_lock
            .lock()
            .map_err(|_| PlatformError::CustodyError("file write lock poisoned".into()))
            .and_then(|_lock| {
                self.file
                    .remove_entry_holding_the_write_locks(&mut self.map, self.key_id)
            });
        let Err(error) = removed else {
            return;
        };
        if write.reachable_by_reimport {
            // The entry stays. Once the key-file lock drops, another custody
            // object can import the same seed and hand its caller this entry,
            // so a later removal could destroy a key that caller owns. The
            // caller of this import still holds the seed: importing it again
            // returns this entry's handle, which `destroy_key` removes.
            tracing::warn!(
                key_id = self.key_id,
                %error,
                "FileKeyCustody could not remove an imported key whose handle never reached \
                 its caller; importing the same seed again returns its handle"
            );
        } else {
            // No caller can ever name a generated key whose handle never left
            // this object, so retrying later destroys nothing anyone owns.
            // Every later operation on this object retries the removal.
            self.map.unremoved.insert(self.key_id);
            tracing::warn!(
                key_id = self.key_id,
                %error,
                "FileKeyCustody could not remove a generated key whose handle never reached \
                 its caller; the next operation on this custody object retries the removal"
            );
        }
    }
}

/// Prints the key file's path and nothing else.
///
/// A derived `Debug` would print `derived_key` and `mac_key`, which is why
/// this impl is written by hand: a caller who logs a custody object, or a
/// bridge whose handle type derives `Debug`, must not thereby write key
/// material into a log.
impl std::fmt::Debug for FileKeyCustody {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FileKeyCustody")
            .field("path", &self.file.path)
            .field("derived_key", &"[redacted]")
            .field("mac_key", &"[redacted]")
            .finish_non_exhaustive()
    }
}

impl FileKeyCustody {
    /// Opens an existing key file or creates a new one at `path`, running the
    /// work on `runtime`'s blocking pool, and returns custody whose every
    /// operation also runs there.
    ///
    /// A passphrase derives an AES-256-GCM encryption key via Argon2id. On an
    /// existing file, this constructor re-opens a header verifier that
    /// `write_new_file` sealed under whichever passphrase created that file: a
    /// wrong passphrase fails that check, so this constructor returns an error
    /// and produces no custody object. `SCP-CAPSEL-8001` (§17.17.1 of
    /// `.docs/specs/17-persistence-and-storage.md`) requires a construction
    /// boundary to reject a wrong key or credential, so this check runs here
    /// instead of on a later `sign` call.
    ///
    /// The open runs an Argon2id derivation (64 MiB, three passes), which takes
    /// hundreds of milliseconds in an optimized build and seconds in an
    /// unoptimized one, and on a path another process reserved it polls for up
    /// to 10 s. It runs on `runtime`'s blocking pool, so the worker thread that
    /// polls this future stays free. No synchronous constructor is public, so
    /// no async caller can run that work inline.
    ///
    /// `runtime` is an explicit input (`.docs/standards/construction.md`, ADR-052
    /// injection through initializers): custody keeps it for every later key
    /// operation, so it must outlive this object. A bridge passes the handle of
    /// its process-wide runtime.
    ///
    /// Dropping the returned future leaves the open running to completion on
    /// the blocking pool. A creation that completes leaves a complete key
    /// file, and a creation that fails removes the file it reserved, so a
    /// dropped open leaves no partly written file.
    ///
    /// # Errors
    ///
    /// Returns [`PlatformError::CustodyError`] when the passphrase is empty,
    /// when a caller's passphrase does not match whichever passphrase created
    /// an existing file, when a file exists but carries an invalid format or an
    /// unsupported version, when an I/O operation fails, and when the blocking
    /// task panicked or the runtime shut down under it.
    pub async fn open(
        path: &Path,
        passphrase: &str,
        runtime: tokio::runtime::Handle,
    ) -> Result<Self, PlatformError> {
        let path = path.to_path_buf();
        let passphrase = Zeroizing::new(passphrase.to_owned());
        let pool = runtime.clone();
        pool.spawn_blocking(move || Self::open_blocking(&path, &passphrase, runtime))
            .await
            .map_err(|e| {
                PlatformError::CustodyError(format!("the task opening the key file failed: {e}"))
            })?
    }

    /// The synchronous body of [`Self::open`]. Private, so only a blocking-pool
    /// task (or a synchronous test) runs it.
    fn open_blocking(
        path: &Path,
        passphrase: &str,
        runtime: tokio::runtime::Handle,
    ) -> Result<Self, PlatformError> {
        // Argon2id over an empty passphrase derives a key anyone who reads the
        // file can re-derive from the salt in its header, so every opener is
        // refused here before a file is reserved or read.
        if passphrase.is_empty() {
            return Err(PlatformError::CustodyError(
                "key file passphrase must not be empty".to_owned(),
            ));
        }
        // A writer that crashed mid-write left a complete, wrapped copy of the
        // key file beside it; the next open that can remove it does.
        crate::durable_file::remove_stale_temporaries(path);
        // `create_file_exclusive` creates a file with `O_EXCL` and reports
        // `false` when it loses that race, so two processes calling this
        // constructor at once never both create a file and never overwrite each
        // other's keys. A `path.exists()` test ahead of that creation would
        // leave exactly this window open.
        if create_file_exclusive(path)? {
            Self::finish_new(path, passphrase, runtime)
        } else {
            Self::open_existing_when_written(path, passphrase, runtime)
        }
    }

    /// Opens an existing key file, waiting briefly when another process
    /// reserved that path and has not written it yet.
    ///
    /// A creating process holds a zero-byte reservation across its Argon2id
    /// derivation, which takes hundreds of milliseconds. A second constructor
    /// arriving inside that window reads zero bytes, so it polls rather than
    /// reporting an empty file that a moment later holds a header.
    fn open_existing_when_written(
        path: &Path,
        passphrase: &str,
        runtime: tokio::runtime::Handle,
    ) -> Result<Self, PlatformError> {
        // Forty attempts at 250 ms bound this wait at 10 s, the same bound
        // `KEY_FILE_LOCK_WAIT` sets. One Argon2id derivation at this crate's
        // parameters (64 MiB, 3 passes) takes hundreds of milliseconds in an
        // optimized build and several seconds in an unoptimized one or on a
        // slow device, and a creator's derivation competes for memory
        // bandwidth with every other constructor running at once.
        const ATTEMPTS: u32 = 40;
        const PAUSE: std::time::Duration = std::time::Duration::from_millis(250);

        for attempt in 0..ATTEMPTS {
            match std::fs::metadata(path) {
                Ok(metadata) if metadata.len() > 0 => {
                    return Self::open_existing(path, passphrase, runtime);
                }
                Ok(_) => {}
                Err(e) => {
                    return Err(PlatformError::CustodyError(format!(
                        "failed to read key file metadata at {}: {e}",
                        path.display()
                    )));
                }
            }
            if attempt + 1 < ATTEMPTS {
                std::thread::sleep(PAUSE);
            }
        }

        Err(PlatformError::CustodyError(format!(
            "key file at {} is empty: an earlier creation reserved that path and did not \
             finish writing it. Delete that file and retry.",
            path.display()
        )))
    }

    /// Derives key material, writes an initial header, and returns custody over
    /// a file `create_file_exclusive` just created.
    fn finish_new(
        path: &Path,
        passphrase: &str,
        runtime: tokio::runtime::Handle,
    ) -> Result<Self, PlatformError> {
        // Every failure from here on removes whichever empty file a caller just
        // reserved, so a failed creation leaves nothing behind for a later
        // `new` to read as a zero-byte key file.
        let material = Self::write_new_file(path, passphrase).inspect_err(|_| {
            let _ = std::fs::remove_file(path);
        })?;

        Ok(Self::from_parts(path, material, HandleMap::new(), runtime))
    }

    /// Derives key material and writes an initial header into a file
    /// `create_file_exclusive` already reserved.
    fn write_new_file(path: &Path, passphrase: &str) -> Result<DerivedMaterial, PlatformError> {
        let mut salt = [0u8; SALT_LEN];
        rand::rngs::OsRng.fill_bytes(&mut salt);

        let material = derive_material(passphrase, &salt)?;

        // Write an initial file: version + salt + commitment + HMAC +
        // entry_count(0). That commitment lets a later `open_existing` reject a
        // different passphrase; that HMAC lets it reject a modified file.
        let mut data = Vec::with_capacity(HEADER_SIZE);
        data.push(FORMAT_VERSION);
        data.extend_from_slice(&salt);
        data.extend_from_slice(&material.commitment);
        data.extend_from_slice(&[0u8; DIGEST_LEN]);
        data.extend_from_slice(&0u32.to_le_bytes());
        seal_file_mac(&material.mac_key, &mut data)?;

        // Write to a temp file, sync, then atomic rename over whichever file a
        // caller reserved (#1470).
        atomic_write(path, &data)?;

        Ok(material)
    }

    /// Assembles a custody object over `path` from the material its
    /// passphrase derived and the handles its entries name.
    fn from_parts(
        path: &Path,
        material: DerivedMaterial,
        handle_map: HandleMap,
        runtime: tokio::runtime::Handle,
    ) -> Self {
        Self {
            file: Arc::new(KeyFile {
                path: path.to_path_buf(),
                derived_key: material.wrap_key,
                mac_key: material.mac_key,
                file_write_lock: StdMutex::new(()),
            }),
            handle_map: Arc::new(Mutex::new(handle_map)),
            runtime,
        }
    }

    /// Runs `work` against the key file on tokio's blocking pool, holding the
    /// handle-map lock from before `work` starts until it returns.
    ///
    /// The lock guard moves into the blocking task, so dropping the returned
    /// future leaves `work` running to completion under that lock, and a file
    /// write and the handle-map change recording it land together.
    ///
    /// # Errors
    ///
    /// Returns whatever `work` returns, and [`PlatformError::CustodyError`]
    /// when the blocking task panicked or the runtime shut down under it.
    async fn with_key_file<T, F>(&self, work: F) -> Result<T, PlatformError>
    where
        T: Send + 'static,
        F: FnOnce(&KeyFile, &mut HandleMap) -> Result<T, PlatformError> + Send + 'static,
    {
        let mut map = Arc::clone(&self.handle_map).lock_owned().await;
        let file = Arc::clone(&self.file);
        self.runtime
            .spawn_blocking(move || {
                file.retry_unremoved(&mut map);
                work(&file, &mut map)
            })
            .await
            .map_err(|e| {
                PlatformError::CustodyError(format!("key file task did not finish: {e}"))
            })?
    }

    /// Runs `work`, which mints a key and records its handle in the handle map,
    /// on the blocking pool, and returns that handle only if it reaches the
    /// caller.
    ///
    /// A key whose handle no caller holds is a private key no record names and
    /// no flow destroys. So when this future is dropped before it returns, an
    /// entry `work` wrote is removed again: the blocking task hands back an
    /// [`UndeliveredKey`] that owns the handle-map lock, this future disarms it
    /// in the same poll that receives it, and an armed one undoes the write
    /// when it is dropped, before that lock is released. A removal that fails
    /// leaves the key in the file under the terms the module documentation
    /// states. §17.8 of `.docs/specs/17-persistence-and-storage.md`, under "A
    /// mint whose handle does not reach its caller", states this guarantee.
    ///
    /// # Errors
    ///
    /// Returns whatever `work` returns, and [`PlatformError::CustodyError`]
    /// when the blocking task panicked or the runtime shut down under it.
    async fn mint_with_key_file<F>(&self, work: F) -> Result<KeyHandle, PlatformError>
    where
        F: FnOnce(&KeyFile, &mut HandleMap) -> Result<Minted, PlatformError> + Send + 'static,
    {
        Ok(self.mint_undelivered(work).await?.deliver())
    }

    /// The body of [`Self::mint_with_key_file`]: runs `work` and returns its
    /// handle undelivered, still holding the handle-map lock and, when `work`
    /// wrote an entry, the key-file lock of that write.
    ///
    /// # Errors
    ///
    /// As [`Self::mint_with_key_file`].
    async fn mint_undelivered<F>(&self, work: F) -> Result<UndeliveredKey, PlatformError>
    where
        F: FnOnce(&KeyFile, &mut HandleMap) -> Result<Minted, PlatformError> + Send + 'static,
    {
        let mut map = Arc::clone(&self.handle_map).lock_owned().await;
        let file = Arc::clone(&self.file);
        let runtime = self.runtime.clone();
        self.runtime
            .spawn_blocking(move || {
                file.retry_unremoved(&mut map);
                let minted = work(&file, &mut map)?;
                let undo = minted.write.map(|write| PendingUndo {
                    file,
                    map,
                    key_id: minted.handle.id(),
                    write: Some(write),
                    armed: true,
                });
                Ok::<_, PlatformError>(UndeliveredKey {
                    handle: minted.handle,
                    undo,
                    runtime,
                })
            })
            .await
            .map_err(|e| {
                PlatformError::CustodyError(format!("key file task did not finish: {e}"))
            })?
    }

    /// Opens an existing key file at `path` and loads entry metadata.
    fn open_existing(
        path: &Path,
        passphrase: &str,
        runtime: tokio::runtime::Handle,
    ) -> Result<Self, PlatformError> {
        let data = std::fs::read(path)
            .map_err(|e| PlatformError::CustodyError(format!("failed to read key file: {e}")))?;

        let salt = read_header_salt(&data)?;
        let material = derive_material(passphrase, &salt)?;

        // Reject a wrong passphrase HERE, at construction, instead of letting
        // a caller hold a custody object whose every `sign` call fails
        // (`SCP-CAPSEL-8001`, §17.17.1 of
        // `.docs/specs/17-persistence-and-storage.md`). This commitment answers
        // for a file that holds zero entries too, which no stored-entry check
        // could answer for.
        if !bool::from(
            material
                .commitment
                .ct_eq(&data[COMMITMENT_OFFSET..MAC_OFFSET]),
        ) {
            return Err(PlatformError::CustodyError(
                "wrong passphrase for key file (passphrase commitment did not match)".into(),
            ));
        }

        // A passphrase that reached this line is right, so an HMAC mismatch
        // reports a modified file rather than a wrong passphrase.
        let entry_count = verify_file(&data, &material.mac_key)?;

        // Build the handle map from stored entries. Each handle id comes from
        // its entry's identifier, never from its position, so this map hands
        // out the same ids every earlier custody object over this file did.
        let mut handle_map = HandleMap::new();

        for i in 0..entry_count {
            let offset = HEADER_SIZE + i * ENTRY_SIZE;
            let key_type_byte = data[offset];
            let key_type = StoredKeyType::from_byte(key_type_byte)?;
            let role = read_entry_role(&data, i)?;
            let entry_id = read_entry_id(&data, i);

            let handle_id = handle_id_for(&entry_id);
            if handle_map
                .entries
                .insert(
                    handle_id,
                    MappedEntry {
                        key_type,
                        role,
                        entry_id,
                    },
                )
                .is_some()
            {
                return Err(PlatformError::CustodyError(format!(
                    "key file holds two entries with handle id {handle_id}; one handle cannot \
                     name both"
                )));
            }
        }

        Ok(Self::from_parts(path, material, handle_map, runtime))
    }
}

impl KeyFile {
    /// Encrypts a 32-byte private key using AES-256-GCM with a fresh nonce,
    /// binding `key_type`, `role` and `entry_id` as associated data.
    ///
    /// A caller writes the returned ciphertext behind `key_type`'s byte,
    /// `role`'s byte and `entry_id`, so [`Self::decrypt_entry`] rebuilds the
    /// same associated data from what it reads. Writing the ciphertext behind
    /// any other identifier, type byte or role byte makes the AEAD reject it. The ciphertext
    /// commits to no position, so a rewrite moves a whole entry without
    /// touching it.
    ///
    /// # Errors
    ///
    /// Returns [`PlatformError::CustodyError`] when AES-256-GCM rejects this
    /// custody object's wrapping key or the plaintext.
    fn encrypt_key(
        &self,
        plaintext: &[u8; KEY_LEN],
        key_type: StoredKeyType,
        role: KeyRole,
        entry_id: &EntryId,
    ) -> Result<([u8; NONCE_LEN], Vec<u8>), PlatformError> {
        let cipher = Aes256Gcm::new_from_slice(self.derived_key.as_ref())
            .map_err(|e| PlatformError::CustodyError(format!("cipher init failed: {e}")))?;

        let mut nonce_bytes = [0u8; NONCE_LEN];
        rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);

        let aad = entry_aad(key_type, role, entry_id);
        let ciphertext = cipher
            .encrypt(
                nonce,
                aes_gcm::aead::Payload {
                    msg: plaintext.as_ref(),
                    aad: &aad,
                },
            )
            .map_err(|e| PlatformError::CustodyError(format!("encryption failed: {e}")))?;

        Ok((nonce_bytes, ciphertext))
    }

    /// Decrypts the entry `entry_id` names, after checking that the entry's
    /// stored `key_type` byte names `expected_key_type` and its stored role
    /// byte names `expected_role`.
    ///
    /// Finds that entry by comparing identifiers, so no position a caller
    /// recorded earlier reaches a slice. A handle map outlives the entry it
    /// names in two ways, and both land here as "no entry carries this
    /// identifier": a second custody object over the same file destroys that
    /// key, or an operator restores an older copy of the key file, which
    /// carries its own valid HMAC and a smaller entry count that
    /// [`verify_file`] accepts. Both return the error this function builds
    /// rather than reading whichever key now sits where that handle once
    /// pointed.
    ///
    /// `expected_key_type` is what a caller's handle map recorded, and
    /// `data[offset]` is what the file says now. Comparing those two before
    /// decrypting is what stops [`SigningKey::from_bytes`] from turning a
    /// KEM or composite seed into an Ed25519 signing key, which it does without
    /// complaint for any 32 bytes. The associated data this function rebuilds —
    /// `key_type | role | entry_id`, per §17.8 of
    /// `.docs/specs/17-persistence-and-storage.md` — then makes AES-256-GCM
    /// reject a ciphertext that a writer placed behind another identifier,
    /// another type byte or another role byte. The role comparison is what
    /// keeps an operational key from being read as an identity key, which
    /// alone may derive pseudonyms (§9.10.4.A).
    ///
    /// # Errors
    ///
    /// Returns [`PlatformError::CustodyError`] when no entry in `data` carries
    /// `entry_id`, when the stored `key_type` byte names a type other than
    /// `expected_key_type`, when the stored role byte names a role other than
    /// `expected_role`, and when AES-256-GCM rejects the entry.
    fn decrypt_entry(
        &self,
        data: &[u8],
        entry_id: &EntryId,
        expected_key_type: StoredKeyType,
        expected_role: KeyRole,
    ) -> Result<Zeroizing<[u8; KEY_LEN]>, PlatformError> {
        let entry_index = find_entry_index(data, entry_id).ok_or_else(|| {
            PlatformError::CustodyError(format!(
                "this key file holds no entry with the identifier this handle names: a custody \
                 object over this file destroyed that key, or this file was replaced by a copy \
                 written before that key existed. The file holds {} entries",
                data.len().saturating_sub(HEADER_SIZE) / ENTRY_SIZE
            ))
        })?;

        let offset = HEADER_SIZE + entry_index * ENTRY_SIZE;
        let nonce_start = offset + ENTRY_NONCE_IN_ENTRY;
        let ct_start = offset + ENTRY_CIPHERTEXT_IN_ENTRY;
        let ct_end = ct_start + KEY_LEN + TAG_LEN;

        // Compare the type this file records against the type this caller's
        // handle names, before any decryption runs.
        let stored_key_type = StoredKeyType::from_byte(data[offset])?;
        if stored_key_type != expected_key_type {
            return Err(PlatformError::CustodyError(format!(
                "key entry {entry_index} holds a {:?} key, and the handle naming it expects a \
                 {:?} key: this key file changed after that handle was minted — restore the \
                 key file this handle was minted against",
                stored_key_type.to_key_type(),
                expected_key_type.to_key_type()
            )));
        }
        let stored_role = read_entry_role(data, entry_index)?;
        if stored_role != expected_role {
            return Err(PlatformError::CustodyError(format!(
                "key entry {entry_index} holds a {stored_role:?} key, and the handle naming it \
                 expects a {expected_role:?} key: this key file changed after that handle was \
                 minted — restore the key file this handle was minted against"
            )));
        }

        let nonce = Nonce::from_slice(&data[nonce_start..ct_start]);
        let ciphertext_and_tag = &data[ct_start..ct_end];

        let cipher = Aes256Gcm::new_from_slice(self.derived_key.as_ref())
            .map_err(|e| PlatformError::CustodyError(format!("cipher init failed: {e}")))?;

        let aad = entry_aad(stored_key_type, stored_role, entry_id);
        let plaintext = Zeroizing::new(
            cipher
                .decrypt(
                    nonce,
                    aes_gcm::aead::Payload {
                        msg: ciphertext_and_tag,
                        aad: &aad,
                    },
                )
                .map_err(|_| {
                    PlatformError::CustodyError("decryption failed (wrong passphrase?)".into())
                })?,
        );

        let mut key_bytes = Zeroizing::new([0u8; KEY_LEN]);
        if plaintext.len() != KEY_LEN {
            return Err(PlatformError::CustodyError(format!(
                "decrypted key has wrong length: expected {KEY_LEN}, got {}",
                plaintext.len()
            )));
        }
        key_bytes.copy_from_slice(&plaintext);
        Ok(key_bytes)
    }

    /// Reads a key file from disk and authenticates its bytes before returning
    /// them.
    ///
    /// Every read path — `sign`, `public_key`, `decapsulate`, `destroy_key`,
    /// `append_entry`, and key import — goes through here, so a writer who
    /// modifies a file between construction and a later call gets detected on
    /// that call. A verified length equals `HEADER_SIZE + count * ENTRY_SIZE`
    /// exactly, so every offset below `count` sits inside the returned bytes.
    /// That says nothing about which entries a file holds: an operator who
    /// restores an older copy of the same key file hands this function a
    /// shorter file that still carries a valid HMAC, and a handle minted
    /// against the longer file then names an entry this file does not hold.
    /// [`Self::decrypt_entry`] finds its entry by identifier for that reason,
    /// and reports an error when no entry carries the one it was given.
    ///
    /// # Errors
    ///
    /// Returns [`PlatformError::CustodyError`] when a read fails, or when
    /// [`verify_file`] rejects what it read.
    fn read_file(&self) -> Result<Vec<u8>, PlatformError> {
        let data = std::fs::read(&self.path)
            .map_err(|e| PlatformError::CustodyError(format!("failed to read key file: {e}")))?;
        verify_file(&data, &self.mac_key)?;
        Ok(data)
    }

    /// Appends an encrypted key entry to the file and updates the entry count,
    /// for a caller that holds neither write lock, and returns the new entry's
    /// identifier with the advisory lock still held, so a mint keeps the
    /// entry out of every other custody object's reach until its handle is
    /// delivered or the entry removed.
    ///
    /// Takes both locks and hands the read-modify-write to
    /// [`Self::append_entry_holding_the_write_locks`], so the cross-process
    /// advisory lock spans that whole sequence — what §17.8 of
    /// `.docs/specs/17-persistence-and-storage.md` requires under "One writer at
    /// a time". Without it, two custody objects over one key file each read one
    /// entry count, each append at that count, and the later `atomic_write`
    /// replaces the earlier one, so one generated private key never reaches
    /// disk while both callers read success.
    ///
    /// # Errors
    ///
    /// Returns [`PlatformError::CustodyError`] when the advisory lock cannot be
    /// taken, when [`Self::read_file`] rejects the file, when AES-256-GCM
    /// rejects the key, and when the write fails.
    fn append_entry(
        &self,
        key_type: StoredKeyType,
        role: KeyRole,
        private_key: &[u8; KEY_LEN],
    ) -> Result<(EntryId, KeyFileWriteLock), PlatformError> {
        let _lock = self
            .file_write_lock
            .lock()
            .map_err(|_| PlatformError::CustodyError("file write lock poisoned".into()))?;
        let file_lock = lock_key_file_for_write(&self.path)?;
        let entry_id = self.append_entry_holding_the_write_locks(key_type, role, private_key)?;
        Ok((entry_id, file_lock))
    }

    /// Appends an encrypted key entry to the file and updates the entry count,
    /// for a caller that already holds both write locks.
    ///
    /// Uses write-to-tmp + rename for crash-safe atomic writes (#1470).
    ///
    /// `import_ed25519_signing_key` reads the file, scans every Ed25519 entry
    /// for the key it is about to store, and appends when that scan matches
    /// nothing. §17.8 of `.docs/specs/17-persistence-and-storage.md` requires
    /// one advisory lock across that whole read-modify-write, and neither lock
    /// is reentrant — `file_write_lock` is a plain mutex, and a second
    /// `lock_key_file_for_write` in this process opens a second file
    /// description whose `flock` blocks on the first one — so that caller takes
    /// both locks once, before its read, and calls this function to write.
    ///
    /// # Errors
    ///
    /// Returns [`PlatformError::CustodyError`] when [`Self::read_file`] rejects
    /// the file, when AES-256-GCM rejects the key, and when the write fails.
    fn append_entry_holding_the_write_locks(
        &self,
        key_type: StoredKeyType,
        role: KeyRole,
        private_key: &[u8; KEY_LEN],
    ) -> Result<EntryId, PlatformError> {
        let mut data = self.read_file()?;

        // Read current entry count.
        let current_count = u32::from_le_bytes(
            data[ENTRY_COUNT_OFFSET..HEADER_SIZE]
                .try_into()
                .map_err(|_| PlatformError::CustodyError("invalid entry count".into()))?,
        );

        // Draw an identifier no entry in this file already carries. The
        // advisory lock above spans this draw and the write below, so no other
        // writer adds an entry between them.
        let entry_id = generate_unique_entry_id(&data)?;

        // Encrypt the key, binding it to the type byte, the role byte and that
        // identifier.
        let (nonce, ciphertext) = self.encrypt_key(private_key, key_type, role, &entry_id)?;

        // Build the entry: key_type + role + entry_id + nonce + ciphertext+tag.
        data.push(key_type.to_byte());
        data.push(role.to_byte());
        data.extend_from_slice(&entry_id);
        data.extend_from_slice(&nonce);
        data.extend_from_slice(&ciphertext);

        // Update entry count.
        let new_count = current_count + 1;
        data[ENTRY_COUNT_OFFSET..HEADER_SIZE].copy_from_slice(&new_count.to_le_bytes());

        // Re-authenticate this whole file: this write changed an entry count
        // and appended an entry, so a stored HMAC no longer covers what sits on
        // disk.
        seal_file_mac(&self.mac_key, &mut data)?;

        // Write to temp file with sync_all, then atomic rename (#1470).
        atomic_write(&self.path, &data)?;

        Ok(entry_id)
    }

    /// Removes the entry `key_id` names from the key file and then from `map`,
    /// under a `handle_map` lock the caller holds. `destroy_key` runs this, and
    /// so does the undo of a minted key whose handle never reached its caller.
    ///
    /// # Errors
    ///
    /// Returns [`PlatformError::KeyNotFound`] when `map` holds no `key_id`, and
    /// [`PlatformError::CustodyError`] when a write lock cannot be taken, when
    /// the file holds no entry with that identifier or holds one of another
    /// type or role, or when the rewrite fails. Every error leaves the file and
    /// `map` as they were.
    fn remove_entry_locked(&self, map: &mut HandleMap, key_id: u64) -> Result<(), PlatformError> {
        if !map.entries.contains_key(&key_id) {
            return Err(PlatformError::KeyNotFound);
        }
        let _lock = self
            .file_write_lock
            .lock()
            .map_err(|_| PlatformError::CustodyError("file write lock poisoned".into()))?;
        // Hold the cross-process advisory lock from this read through the
        // write below, so a second custody object over the same path cannot
        // append between them and lose its own entry to this rewrite
        // (§17.8 of `.docs/specs/17-persistence-and-storage.md`, "One
        // writer at a time").
        let _file_lock = lock_key_file_for_write(&self.path)?;
        self.remove_entry_holding_the_write_locks(map, key_id)
    }

    /// Retries the removal of every generated key in `map.unremoved`, under a
    /// `handle_map` lock the caller holds, before that caller's own work.
    ///
    /// It takes the key-file lock as every writer does, waiting at most
    /// [`KEY_FILE_LOCK_WAIT`] for another custody object or process to release
    /// it. When it cannot take its locks or a removal fails again, it logs a
    /// warning for each id it keeps, the id stays for the next operation, and
    /// the caller's work runs either way. An id whose entry this file no longer
    /// holds, because another custody object removed it or the file was
    /// replaced, leaves the set and `map`.
    ///
    /// `map.unremoved` lives in memory only. When this custody object is
    /// dropped, or its process exits, before a retry succeeds, the key's
    /// encrypted entry stays in the file, and a later `open` maps it as an
    /// ordinary entry that no caller holds a handle to. §17.8 of
    /// `.docs/specs/17-persistence-and-storage.md`, under "A mint whose handle
    /// does not reach its caller", states this retry and what it leaves.
    fn retry_unremoved(&self, map: &mut HandleMap) {
        if map.unremoved.is_empty() {
            return;
        }
        let locks = self
            .file_write_lock
            .lock()
            .map_err(|_| PlatformError::CustodyError("file write lock poisoned".into()))
            .and_then(|lock| Ok((lock, lock_key_file_for_write(&self.path)?)));
        let _locks = match locks {
            Ok(locks) => locks,
            Err(error) => {
                for key_id in &map.unremoved {
                    tracing::warn!(
                        key_id,
                        %error,
                        "FileKeyCustody could not take the key-file locks to remove a \
                         generated key whose handle never reached its caller; the next \
                         operation retries"
                    );
                }
                return;
            }
        };
        for key_id in std::mem::take(&mut map.unremoved) {
            match self.remove_entry_from_file(map, key_id) {
                Ok(Removal::Removed) | Err(PlatformError::KeyNotFound) => {}
                Ok(Removal::AbsentFromFile) => {
                    map.entries.remove(&key_id);
                }
                Err(error) => {
                    tracing::warn!(
                        key_id,
                        %error,
                        "FileKeyCustody could not yet remove a generated key whose handle \
                         never reached its caller; the next operation retries"
                    );
                    map.unremoved.insert(key_id);
                }
            }
        }
    }

    /// The body of [`Self::remove_entry_locked`], for a caller that already
    /// holds `handle_map`, `file_write_lock` and the key-file lock.
    ///
    /// # Errors
    ///
    /// As [`Self::remove_entry_locked`].
    fn remove_entry_holding_the_write_locks(
        &self,
        map: &mut HandleMap,
        key_id: u64,
    ) -> Result<(), PlatformError> {
        match self.remove_entry_from_file(map, key_id)? {
            Removal::Removed => Ok(()),
            // A file that carries no entry under this identifier is one that
            // another custody object already rewrote, or a copy an operator
            // restored from before this key existed; this call wrote nothing
            // and left the handle map alone, so its caller reads an error
            // rather than a report that custody destroyed a key this file
            // never held.
            Removal::AbsentFromFile => {
                tracing::warn!(
                    key_id,
                    "FileKeyCustody::destroy_key found no entry carrying the identifier this \
                     handle names — writing nothing"
                );
                Err(PlatformError::CustodyError(format!(
                    "destroy_key: this key file holds no entry with the identifier handle \
                     {key_id} names — another custody object over this file destroyed that \
                     key, or this file was replaced by a copy written before that key existed"
                )))
            }
        }
    }

    /// The body of [`Self::remove_entry_holding_the_write_locks`], reporting a
    /// file that holds no entry under the identifier `key_id` names as
    /// [`Removal::AbsentFromFile`], with the file and `map` left as they were.
    ///
    /// # Errors
    ///
    /// As [`Self::remove_entry_locked`], except for that absent entry.
    fn remove_entry_from_file(
        &self,
        map: &mut HandleMap,
        key_id: u64,
    ) -> Result<Removal, PlatformError> {
        // Look up — do NOT mutate the map yet. Map mutation is
        // deferred until after the file rewrite succeeds, so a
        // failed `read_file` or `atomic_write` cannot orphan
        // encrypted material on disk (the in-memory map would
        // otherwise have lost the only handle pointing at it).
        let Some(&MappedEntry {
            key_type: handle_key_type,
            role: handle_role,
            entry_id,
        }) = map.entries.get(&key_id)
        else {
            return Err(PlatformError::KeyNotFound);
        };

        // Rewrite the key file without the destroyed entry.
        // This ensures key material is removed from disk, not just from
        // the in-memory handle map.
        let data = self.read_file()?;

        // Find the entry this handle names. An identifier names one entry
        // for that entry's whole life, so this lookup reaches the key its
        // caller designated and reaches no other key.
        let Some(removed_index) = find_entry_index(&data, &entry_id) else {
            return Ok(Removal::AbsentFromFile);
        };

        // The type and role this file records against the type and role
        // this handle names. A
        // mismatch means these bytes are not the entry this handle was
        // minted against, and destroying a key is irreversible, so this
        // call writes nothing.
        let entry_offset = HEADER_SIZE + removed_index * ENTRY_SIZE;
        let stored_key_type = StoredKeyType::from_byte(data[entry_offset])?;
        if stored_key_type != handle_key_type {
            return Err(PlatformError::CustodyError(format!(
                "destroy_key: key entry {removed_index} holds a {:?} key, and handle \
             {key_id} names a {:?} key — refusing to destroy a key this handle does not \
             name",
                stored_key_type.to_key_type(),
                handle_key_type.to_key_type()
            )));
        }
        let stored_role = read_entry_role(&data, removed_index)?;
        if stored_role != handle_role {
            return Err(PlatformError::CustodyError(format!(
                "destroy_key: key entry {removed_index} holds a {stored_role:?} key, and \
             handle {key_id} names a {handle_role:?} key — refusing to destroy a key this \
             handle does not name"
            )));
        }

        // Reconstruct the file: copy header, skip the destroyed entry,
        // decrement the entry count.
        let current_count = u32::from_le_bytes(
            data[ENTRY_COUNT_OFFSET..HEADER_SIZE]
                .try_into()
                .map_err(|_| PlatformError::CustodyError("invalid entry count".into()))?,
        );

        // `find_entry_index` derived `removed_index` from this file's own
        // length, and `verify_file` matched that length against this count
        // before `read_file` returned these bytes, so this file holds at
        // least one entry and this subtraction stays inside `u32`.
        let new_count = current_count - 1;
        let mut new_data = Vec::with_capacity(HEADER_SIZE + (new_count as usize) * ENTRY_SIZE);

        // Copy header (version + salt + commitment + an HMAC field, which
        // `seal_file_mac` overwrites below).
        new_data.extend_from_slice(&data[..ENTRY_COUNT_OFFSET]);
        // Write updated entry count.
        new_data.extend_from_slice(&new_count.to_le_bytes());

        // Copy every entry except the removed one, byte for byte.
        // `FileKeyCustody::encrypt_key` binds an entry's identifier rather
        // than its position (§17.8 of
        // `.docs/specs/17-persistence-and-storage.md`, "Per-entry
        // binding"), so an entry that moves down one position still
        // decrypts, and this loop needs no key material to move it.
        for i in 0..current_count as usize {
            if i == removed_index {
                continue;
            }
            let copy_offset = HEADER_SIZE + i * ENTRY_SIZE;
            new_data.extend_from_slice(&data[copy_offset..copy_offset + ENTRY_SIZE]);
        }

        // Re-authenticate this whole file: this rewrite dropped an entry
        // and changed an entry count, so a stored HMAC no longer covers
        // what sits on disk.
        seal_file_mac(&self.mac_key, &mut new_data)?;

        // Commit to disk BEFORE mutating the in-memory map. If
        // `atomic_write` fails, the map still references the
        // (unmodified) on-disk entry — no orphaned ciphertext.
        atomic_write(&self.path, &new_data)?;

        // Now that disk state is updated, drop the destroyed entry from
        // the in-memory map. Every other handle keeps naming its own
        // entry, because an entry's identifier does not change when that
        // entry moves down a position.
        map.entries.remove(&key_id);

        Ok(Removal::Removed)
    }

    /// The Ed25519 seed of a pseudonym-derivation source, after the role and
    /// type check (§9.10.4.A), read under a `handle_map` lock the caller
    /// holds.
    fn derive_source_locked(
        &self,
        map: &HandleMap,
        key_id: u64,
    ) -> Result<Zeroizing<[u8; KEY_LEN]>, PlatformError> {
        let role = map
            .entries
            .get(&key_id)
            .ok_or(PlatformError::KeyNotFound)?
            .role;
        let loaded = self.load_key_locked(map, key_id)?;
        crate::traits::require_derive_source(role, loaded.key_type())?;
        match loaded {
            LoadedKey::Ed25519(seed) => Ok(seed),
            other @ (LoadedKey::Composite(_) | LoadedKey::MlKem(_)) => {
                Err(wrong_type(other.key_type(), KeyType::Ed25519))
            }
        }
    }

    /// Decrypts the file entry for `key_id` under a `handle_map` lock the
    /// caller holds.
    ///
    /// [`Self::decrypt_entry`] receives the key type and role the handle map
    /// recorded, so an entry whose stored type byte or role byte names
    /// anything else fails before AES-256-GCM runs.
    fn load_key_locked(&self, map: &HandleMap, key_id: u64) -> Result<LoadedKey, PlatformError> {
        let MappedEntry {
            key_type,
            role,
            entry_id,
        } = map
            .entries
            .get(&key_id)
            .copied()
            .ok_or(PlatformError::KeyNotFound)?;
        let data = self.read_file()?;
        let key_bytes = self.decrypt_entry(&data, &entry_id, key_type, role)?;
        Ok(match key_type {
            StoredKeyType::Ed25519 => LoadedKey::Ed25519(key_bytes),
            StoredKeyType::CompositeSigning => LoadedKey::Composite(
                composite_seed(&key_bytes)
                    .map_err(|e| PlatformError::StorageError(format!("stored seed: {e}")))?,
            ),
            StoredKeyType::HpkeMlKem1024P384 => {
                LoadedKey::MlKem(crate::traits::mlkem1024p384_key_from_seed(&key_bytes)?)
            }
        })
    }
}

impl FileKeyCustody {
    /// The §9.10.4 P-256 pseudonym of identity `key_id` in `context_id` under
    /// `version`. A pseudonym has no private key, so this reads the identity
    /// seed, derives the point, and stores nothing; a destroyed identity fails
    /// with `KeyNotFound` (§9.10.4.A).
    async fn derive_p256_pseudonym(
        &self,
        key_id: u64,
        context_id: &[u8],
        version: PseudonymVersion,
    ) -> Result<Pseudonym, PlatformError> {
        // Software custody (§9.10.4.A): the ikm is the identity private
        // seed, never the public key. Only an identity key derives, and it is
        // Ed25519, so its 32-byte seed is the ikm. The `handle_map` lock is
        // held across
        // the lookup and the file read so a concurrent `destroy_key` cannot
        // rewrite the file between them.
        let ikm = self
            .with_key_file(move |file, map| file.derive_source_locked(map, key_id))
            .await?;
        Ok(Pseudonym::new(derive_pseudonym(&ikm, context_id, version)))
    }

    /// Loads the key material for a handle: its file entry decrypted (and,
    /// for a seed, expanded) under the `handle_map` lock, which is held
    /// across the lookup and the file read so a concurrent `destroy_key`
    /// cannot rewrite the file between them (TOCTOU).
    async fn load_key(&self, key_id: u64) -> Result<LoadedKey, PlatformError> {
        self.with_key_file(move |file, map| file.load_key_locked(map, key_id))
            .await
    }

    /// Mints and persists a key of `key_type` in `role`.
    async fn generate(&self, key_type: KeyType, role: KeyRole) -> Result<KeyHandle, PlatformError> {
        // Hold `handle_map` across the entire append-and-insert path so no
        // reader observes a handle this object has not recorded yet.
        // `append_entry` takes only `file_write_lock`, never `handle_map`, so
        // there is no lock-ordering inversion. Mirrors the pattern in
        // `import_ed25519_signing_key`.
        self.mint_with_key_file(move |file, map| file.generate_locked(map, key_type, role))
            .await
    }
}

use scp_crypto::mlkem1024p384::MlKem1024P384PrivateKey;
use scp_crypto::pseudonym::{PseudonymVersion, derive_pseudonym};

/// Decrypted key material for one handle. The byte arrays are zeroized on
/// drop, and `CompositeSeed`
/// wipes its seed on drop.
enum LoadedKey {
    Ed25519(Zeroizing<[u8; KEY_LEN]>),
    /// A composite signing key's seed (§17.8).
    Composite(CompositeSeed),
    /// An MLKEM1024-P384 key expanded from its stored seed, which its own
    /// fields wipe on drop.
    MlKem(MlKem1024P384PrivateKey),
}

impl LoadedKey {
    const fn key_type(&self) -> KeyType {
        match self {
            Self::Ed25519(_) => KeyType::Ed25519,
            Self::Composite(_) => KeyType::CompositeSigning,
            Self::MlKem(_) => KeyType::HpkeMlKem1024P384,
        }
    }
}

/// The error for using a key of type `actual` where `expected` is required.
const fn wrong_type(actual: KeyType, expected: KeyType) -> PlatformError {
    PlatformError::WrongKeyType { expected, actual }
}

/// What `FileKeyCustody` names when it refuses a key-event key: a key file
/// holds no root member and no `#active` key, because its passphrase can be
/// guessed offline (§17.8, "No root member in a key file").
const KEY_EVENT_REFUSAL: &str = "a key file holds no key-event key (§17.8)";

/// A key file holds no key-event key, so both methods refuse every member
/// (§17.8, "No root member in a key file").
impl scp_kel::KeyEventSigner for FileKeyCustody {
    type Member = KeyHandle;

    async fn sign_change(
        &self,
        _member: &KeyHandle,
        _change: &scp_kel::SigningChange,
        _context: scp_crypto::SignatureContext,
    ) -> Result<scp_kel::IndexedSignature, scp_kel::KeyEventSignError> {
        Err(scp_kel::KeyEventSignError::Unsupported(KEY_EVENT_REFUSAL))
    }

    async fn sign_probe(
        &self,
        _member: &KeyHandle,
        _probe: &scp_kel::CustodyProbe,
    ) -> Result<scp_kel::ProbeSignature, scp_kel::KeyEventSignError> {
        Err(scp_kel::KeyEventSignError::Unsupported(KEY_EVENT_REFUSAL))
    }
}

// Trait uses RPITIT with explicit `+ Send` bound; async fn in trait
// does not guarantee Send futures, so manual impl Future is required.
#[allow(clippy::manual_async_fn)]
impl KeyCustody for FileKeyCustody {
    fn generate_keypair(
        &self,
        key_type: KeyType,
    ) -> impl Future<Output = Result<KeyHandle, PlatformError>> + Send {
        async move {
            crate::traits::refuse_key_event_mint(key_type)?;
            self.generate(key_type, KeyRole::Operational).await
        }
    }

    /// Refuses: a key file holds no key-event key (§17.8, "No root member in
    /// a key file").
    fn generate_key_event_keypair(
        &self,
    ) -> impl Future<Output = Result<KeyHandle, PlatformError>> + Send {
        std::future::ready(Err(PlatformError::Unsupported(KEY_EVENT_REFUSAL)))
    }

    fn generate_identity_keypair(
        &self,
    ) -> impl Future<Output = Result<KeyHandle, PlatformError>> + Send {
        self.generate(KeyType::Ed25519, KeyRole::Identity)
    }

    fn sign(
        &self,
        key: &KeyHandle,
        data: &[u8],
    ) -> impl Future<Output = Result<Signature, PlatformError>> + Send {
        let key_id = key.id();
        async move {
            match self.load_key(key_id).await? {
                LoadedKey::Ed25519(key_bytes) => {
                    let signing_key = SigningKey::from_bytes(&key_bytes);
                    let signature = signing_key.sign(data);
                    Ok(Signature::new(signature.to_bytes().to_vec()))
                }
                other @ (LoadedKey::Composite(_) | LoadedKey::MlKem(_)) => {
                    Err(wrong_type(other.key_type(), KeyType::Ed25519))
                }
            }
        }
    }

    fn sign_composite(
        &self,
        key: &KeyHandle,
        preimage: &[u8],
        context: scp_crypto::SignatureContext,
    ) -> impl Future<Output = Result<ScpSignature, PlatformError>> + Send {
        let key_id = key.id();
        async move {
            match self.load_key(key_id).await? {
                LoadedKey::Composite(seed) => sign_with_composite_seed(&seed, preimage, context),
                other @ (LoadedKey::Ed25519(_) | LoadedKey::MlKem(_)) => {
                    Err(wrong_type(other.key_type(), KeyType::CompositeSigning))
                }
            }
        }
    }

    fn public_key(
        &self,
        key: &KeyHandle,
    ) -> impl Future<Output = Result<PublicKey, PlatformError>> + Send {
        let key_id = key.id();
        async move {
            Ok(match self.load_key(key_id).await? {
                LoadedKey::Ed25519(key_bytes) => {
                    let signing_key = SigningKey::from_bytes(&key_bytes);
                    let vk: VerifyingKey = signing_key.verifying_key();
                    PublicKey::new(vk.to_bytes().to_vec())
                }
                LoadedKey::Composite(seed) => composite_public_key(&seed)?,
                LoadedKey::MlKem(key) => PublicKey::new(key.public_key().as_bytes().to_vec()),
            })
        }
    }

    fn destroy_key(
        &self,
        key: &KeyHandle,
    ) -> impl Future<Output = Result<(), PlatformError>> + Send {
        let key_id = key.id();
        async move {
            self.with_key_file(move |file, map| file.remove_entry_locked(map, key_id))
                .await
        }
    }

    fn decapsulate(
        &self,
        key: &KeyHandle,
        enc: &[u8],
    ) -> impl Future<Output = Result<KemSharedSecret, PlatformError>> + Send {
        let key_id = key.id();
        // The enc is checked before the key file entry is decrypted (§9.5).
        let enc = crate::traits::mlkem1024p384_enc(enc);
        async move {
            let enc = enc?;
            match self.load_key(key_id).await? {
                LoadedKey::MlKem(key) => Ok(crate::traits::mlkem1024p384_decapsulate(&key, &enc)),
                other @ (LoadedKey::Ed25519(_) | LoadedKey::Composite(_)) => {
                    Err(wrong_type(other.key_type(), KeyType::HpkeMlKem1024P384))
                }
            }
        }
    }

    fn derive_pseudonym(
        &self,
        key: &KeyHandle,
        context_id: &[u8],
    ) -> impl Future<Output = Result<Pseudonym, PlatformError>> + Send {
        let key_id = key.id();
        let context_id = context_id.to_vec();
        async move {
            self.derive_p256_pseudonym(key_id, &context_id, PseudonymVersion::Static)
                .await
        }
    }

    fn derive_rotatable_pseudonym(
        &self,
        key: &KeyHandle,
        context_id: &[u8],
        pseudonym_epoch: u64,
    ) -> impl Future<Output = Result<Pseudonym, PlatformError>> + Send {
        let key_id = key.id();
        let context_id = context_id.to_vec();
        async move {
            self.derive_p256_pseudonym(
                key_id,
                &context_id,
                PseudonymVersion::Rotatable {
                    epoch: pseudonym_epoch,
                },
            )
            .await
        }
    }

    fn custody_type(&self, _key: &KeyHandle) -> CustodyType {
        CustodyType::Software
    }

    fn generate_ephemeral_ed25519_seed(
        &self,
    ) -> impl Future<Output = Result<Zeroizing<[u8; 32]>, PlatformError>> + Send {
        async move {
            // Software custody: draw 32 bytes from OsRng. The bytes are
            // returned to the caller in a Zeroizing wrapper and never
            // persisted in the file-encrypted custody — the caller hands
            // them to a `PreRotationCustody` per spec §9.7.4.1 §1, §5(f).
            let mut seed = Zeroizing::new([0u8; 32]);
            rand::rngs::OsRng.fill_bytes(seed.as_mut());
            Ok(seed)
        }
    }

    fn import_ed25519_signing_key(
        &self,
        seed: &Zeroizing<[u8; 32]>,
    ) -> impl Future<Output = Result<KeyHandle, PlatformError>> + Send {
        let seed = Zeroizing::new(**seed);
        async move {
            self.mint_with_key_file(move |file, map| file.import_ed25519_locked(map, &seed))
                .await
        }
    }
}

impl KeyFile {
    /// Mints a key of `key_type` in `role`, appends it, and records its
    /// handle in `map`, under a `handle_map` lock the caller holds. The
    /// returned write keeps the key-file lock (see [`MintWrite`]).
    ///
    /// # Errors
    ///
    /// Returns [`PlatformError::CustodyError`] when key generation or the
    /// append fails.
    fn generate_locked(
        &self,
        map: &mut HandleMap,
        key_type: KeyType,
        role: KeyRole,
    ) -> Result<Minted, PlatformError> {
        let key_bytes = match key_type {
            KeyType::Ed25519 => {
                let mut key_bytes = Zeroizing::new([0u8; KEY_LEN]);
                rand::rngs::OsRng.fill_bytes(key_bytes.as_mut());
                key_bytes
            }
            KeyType::CompositeSigning => {
                let seed = CompositeSeed::generate()
                    .map_err(|e| PlatformError::CustodyError(format!("composite seed: {e}")))?;
                Zeroizing::new(*seed.as_bytes())
            }
            KeyType::HpkeMlKem1024P384 => {
                let key = MlKem1024P384PrivateKey::generate().map_err(|e| {
                    PlatformError::CustodyError(format!("MLKEM1024-P384 generation: {e}"))
                })?;
                let mut seed = Zeroizing::new([0u8; KEY_LEN]);
                seed.copy_from_slice(key.seed());
                seed
            }
            KeyType::CompositeKeyEvent => {
                return Err(PlatformError::Unsupported(KEY_EVENT_REFUSAL));
            }
        };
        let stored_type = StoredKeyType::from_key_type(key_type)?;
        let (entry_id, lock) = self.append_entry(stored_type, role, &key_bytes)?;
        let handle = KeyHandle::new(handle_id_for(&entry_id));
        map.entries.insert(
            handle.id(),
            MappedEntry {
                key_type: stored_type,
                role,
                entry_id,
            },
        );
        Ok(Minted {
            handle,
            write: Some(MintWrite {
                _lock: lock,
                reachable_by_reimport: false,
            }),
        })
    }

    /// Stores `seed` as an identity Ed25519 entry unless this file already
    /// holds it, and records its handle in `map`, under a `handle_map` lock
    /// the caller holds. A new entry's write keeps the key-file lock (see
    /// [`MintWrite`]).
    ///
    /// # Errors
    ///
    /// Returns [`PlatformError::CustodyError`] when a lock cannot be taken,
    /// the file fails verification, an existing entry fails to decrypt, or
    /// the append fails.
    fn import_ed25519_locked(
        &self,
        map: &mut HandleMap,
        seed: &Zeroizing<[u8; 32]>,
    ) -> Result<Minted, PlatformError> {
        // Dedup by content: if the seed's verifying key already
        // matches an existing Ed25519 entry, return that handle
        // instead of appending a duplicate. Without this guard a
        // retry of import (e.g. on transient failure higher up the
        // stack) would create a parallel encrypted entry holding the
        // same private key — wasting space and producing a phantom
        // handle on reopen that the registry can no longer reach.
        let signing_key = SigningKey::from_bytes(seed);
        let target_pub = signing_key.verifying_key().to_bytes();

        // Hold `handle_map.lock()` across the entire scan-and-insert
        // path so that two concurrent imports of the same seed
        // cannot both observe a non-matching snapshot and both
        // append. We do NOT call `self.load_key` from here (that
        // method re-acquires `handle_map` and would deadlock).
        // Instead, read the file once and decrypt candidate Ed25519
        // entries directly via `decrypt_entry`.
        //
        // The scan walks the file's entries rather than this object's
        // handle map, because a second custody object over the same path
        // writes entries this object minted no handle for. A scan over the
        // map would miss those entries and append a second copy of a key
        // the file already holds.
        //
        // Both write locks are taken here, before that read, and held
        // through the append below, because this scan and that append are
        // one read-modify-write of the key file: §17.8 of
        // `.docs/specs/17-persistence-and-storage.md` requires an
        // exclusive advisory lock across it, and states that an in-process
        // mutex does not satisfy that requirement. `handle_map` excludes
        // only two tasks that share this object, so without the advisory
        // lock two custody objects over one path — the arrangement the
        // Python bridge produces, since each identity it creates constructs
        // a fresh object over `$HOME/.scp/keys.bin` — each scan a file that holds
        // no matching entry, each append, and the file ends up holding two
        // entries wrapping one private key. `destroy_key` then removes the
        // one entry its handle names and leaves the other on disk.
        //
        // Lock order matches `destroy_key`: `handle_map`, then
        // `file_write_lock`, then the advisory lock. Nothing below awaits,
        // so no lock here is held across a suspension point.
        let _lock = self
            .file_write_lock
            .lock()
            .map_err(|_| PlatformError::CustodyError("self write lock poisoned".into()))?;
        let file_lock = lock_key_file_for_write(&self.path)?;

        let data = self.read_file()?;
        let entry_count = data.len().saturating_sub(HEADER_SIZE) / ENTRY_SIZE;
        // Only identity entries count: the imported key is the migrated
        // identity's new `#0`, and an operational entry never derives.
        for index in 0..entry_count {
            let entry_offset = HEADER_SIZE + index * ENTRY_SIZE;
            if StoredKeyType::from_byte(data[entry_offset])? != StoredKeyType::Ed25519
                || read_entry_role(&data, index)? != KeyRole::Identity
            {
                continue;
            }
            let entry_id = read_entry_id(&data, index);
            // Surface decrypt failure rather than silently skipping
            // the entry. A failed decrypt at this point indicates
            // file corruption (mismatched MAC, truncated ciphertext,
            // or wrong passphrase-derived key) — not a "this entry
            // doesn't match"; treating it as the latter would
            // permit a corrupted file to silently re-grow with
            // duplicate entries on every retry.
            let existing_bytes = self
                .decrypt_entry(&data, &entry_id, StoredKeyType::Ed25519, KeyRole::Identity)
                .map_err(|e| {
                    PlatformError::CustodyError(format!(
                        "import dedup scan: failed to decrypt entry {index} — self may be \
                     corrupted: {e}"
                    ))
                })?;
            let existing = SigningKey::from_bytes(&existing_bytes);
            if existing.verifying_key().to_bytes() != target_pub {
                continue;
            }

            // Return that entry's handle. This object holds no map entry
            // for it when another custody object over this path wrote the
            // entry, so this branch records one instead of appending a
            // second copy of the same key.
            let handle = KeyHandle::new(handle_id_for(&entry_id));
            map.entries.insert(
                handle.id(),
                MappedEntry {
                    key_type: StoredKeyType::Ed25519,
                    role: KeyRole::Identity,
                    entry_id,
                },
            );
            // The file already held this key, so this call wrote
            // nothing and a dropped caller leaves nothing to undo.
            return Ok(Minted {
                handle,
                write: None,
            });
        }
        drop(data);

        // Persist the seed bytes via the same encrypted append-only
        // log used by `generate_keypair`. After this call the bytes
        // are encrypted-at-rest under the same passphrase-derived key.
        // Both write locks are already held above and neither is
        // reentrant, so this call takes the variant that writes under
        // locks its caller holds.
        let key_bytes = Zeroizing::new(**seed);
        let entry_id = self.append_entry_holding_the_write_locks(
            StoredKeyType::Ed25519,
            KeyRole::Identity,
            &key_bytes,
        )?;

        let handle = KeyHandle::new(handle_id_for(&entry_id));
        map.entries.insert(
            handle.id(),
            MappedEntry {
                key_type: StoredKeyType::Ed25519,
                role: KeyRole::Identity,
                entry_id,
            },
        );

        Ok(Minted {
            handle,
            write: Some(MintWrite {
                _lock: file_lock,
                reachable_by_reimport: true,
            }),
        })
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use scp_crypto::SignatureContext;
    use tempfile::TempDir;

    /// Verifies `signature` over `message` under `context` against a
    /// composite public key (§9.5).
    fn verify_composite(
        public_key: &PublicKey,
        message: &[u8],
        context: SignatureContext,
        signature: &ScpSignature,
    ) -> Result<(), scp_crypto::composite::CompositeError> {
        let key = scp_crypto::composite::CompositePublicKey::from_bytes(public_key.as_bytes())?;
        scp_crypto::composite::verify(&key, message, context, signature.signature())
    }

    /// File's §17.8 key-type table maps every key type a key file holds
    /// one-to-one onto a byte, refuses every byte it does not assign (the
    /// retired `0x02` to `0x05` and the never-held `0x08` among them), and
    /// gives the composite key-event type no byte at all.
    #[test]
    fn stored_key_type_bytes_are_a_bijection() {
        let held = [
            KeyType::Ed25519,
            KeyType::CompositeSigning,
            KeyType::HpkeMlKem1024P384,
        ];
        let mut codes = Vec::new();
        for t in held {
            let stored = StoredKeyType::from_key_type(t).unwrap();
            assert_eq!(stored.to_key_type(), t);
            assert_eq!(StoredKeyType::from_byte(stored.to_byte()).unwrap(), stored);
            codes.push(stored.to_byte());
        }
        codes.sort_unstable();
        codes.dedup();
        assert_eq!(codes.len(), held.len(), "codes collide {codes:?}");
        for byte in 0..=u8::MAX {
            if !codes.contains(&byte) {
                assert!(
                    StoredKeyType::from_byte(byte).is_err(),
                    "byte {byte:#04x} decodes"
                );
            }
        }
        for retired in [0x02u8, 0x03, 0x04, 0x05, 0x08] {
            assert!(
                StoredKeyType::from_byte(retired).is_err(),
                "§17.8 refuses byte {retired:#04x}"
            );
        }
        assert_eq!(
            StoredKeyType::from_key_type(KeyType::CompositeSigning)
                .unwrap()
                .to_byte(),
            0x07
        );
        assert!(matches!(
            StoredKeyType::from_key_type(KeyType::CompositeKeyEvent),
            Err(PlatformError::Unsupported(_))
        ));
    }

    /// Helper: create a `FileKeyCustody` in a temporary directory.
    fn make_custody(dir: &TempDir, passphrase: &str) -> FileKeyCustody {
        let path = dir.path().join("keys.scp");
        FileKeyCustody::open_blocking(&path, passphrase, tokio::runtime::Handle::current()).unwrap()
    }

    /// Dropping the key-file lock unlocks it before closing the lock file, so a
    /// descriptor copy that a concurrently spawned or forked child inherited
    /// does not keep the next writer waiting.
    #[test]
    fn key_file_lock_drop_releases_the_lock_while_an_inherited_descriptor_survives()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = TempDir::new()?;
        let path = dir.path().join("keys.scp");
        let held = lock_key_file_for_write(&path)?;
        let inherited = held.file().map(std::fs::File::try_clone).transpose()?;
        assert!(inherited.is_some(), "the held lock must own its file");

        drop(held);
        let next = lock_key_file_for_write_within(&path, std::time::Duration::ZERO);
        assert!(
            next.is_ok(),
            "drop must unlock, not only close: {:?}",
            next.err()
        );
        drop(inherited);
        Ok(())
    }

    /// Every handle `custody` holds, in no particular order.
    async fn handles_of(custody: &FileKeyCustody) -> Vec<KeyHandle> {
        let map = custody.handle_map.lock().await;
        map.entries.keys().map(|id| KeyHandle::new(*id)).collect()
    }

    #[tokio::test]
    async fn generate_ed25519_and_sign_verify() {
        let dir = TempDir::new().unwrap();
        let custody = make_custody(&dir, "test-passphrase");

        let handle = custody.generate_keypair(KeyType::Ed25519).await.unwrap();
        let data = b"hello world";
        let sig = custody.sign(&handle, data).await.unwrap();
        assert_eq!(sig.as_bytes().len(), 64);

        // Verify the signature using the public key.
        let pubkey = custody.public_key(&handle).await.unwrap();
        let pk_bytes: [u8; 32] = pubkey.as_bytes().try_into().unwrap();
        let verifying_key = VerifyingKey::from_bytes(&pk_bytes).unwrap();
        let sig_bytes: [u8; 64] = sig.as_bytes().try_into().unwrap();
        let signature = ed25519_dalek::Signature::from_bytes(&sig_bytes);
        assert!(
            ed25519_dalek::Verifier::verify(&verifying_key, data, &signature).is_ok(),
            "signature must verify"
        );
    }

    /// A composite signing key is stored as type byte `0x07` (§17.8), signs
    /// a 4,732-byte field that verifies over the message under the context
    /// given and under no other, and still signs after a reopen. Each sign
    /// method refuses the other's key type.
    #[tokio::test]
    async fn composite_key_is_stored_as_0x07_and_signs() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("keys.scp");
        let custody = FileKeyCustody::open(&path, "pw", tokio::runtime::Handle::current())
            .await
            .unwrap();

        let handle = custody
            .generate_keypair(KeyType::CompositeSigning)
            .await
            .unwrap();
        let data = b"hello world";
        let sig = custody
            .sign_composite(&handle, data, SignatureContext::Active)
            .await
            .unwrap();
        assert_eq!(
            sig.as_bytes().len(),
            scp_crypto::signature_field::SCP_SIGNATURE_BYTES
        );
        let pubkey = custody.public_key(&handle).await.unwrap();
        assert_eq!(
            pubkey.as_bytes().len(),
            scp_crypto::composite::PUBLIC_KEY_LEN
        );
        verify_composite(&pubkey, data, SignatureContext::Active, &sig).unwrap();
        assert!(verify_composite(&pubkey, data, SignatureContext::Host, &sig).is_err());
        assert!(verify_composite(&pubkey, b"other", SignatureContext::Active, &sig).is_err());
        drop(custody);

        let bytes = std::fs::read(&path).unwrap();
        assert_eq!(bytes[HEADER_SIZE], 0x07, "§17.8 type byte");

        let reopened = FileKeyCustody::open(&path, "pw", tokio::runtime::Handle::current())
            .await
            .unwrap();
        assert_eq!(reopened.public_key(&handle).await.unwrap(), pubkey);
        let again = reopened
            .sign_composite(&handle, data, SignatureContext::Participation)
            .await
            .unwrap();
        verify_composite(&pubkey, data, SignatureContext::Participation, &again).unwrap();

        let ed = reopened.generate_keypair(KeyType::Ed25519).await.unwrap();
        assert!(matches!(
            reopened
                .sign_composite(&ed, data, SignatureContext::Active)
                .await,
            Err(PlatformError::WrongKeyType {
                expected: KeyType::CompositeSigning,
                actual: KeyType::Ed25519,
            })
        ));
        assert!(matches!(
            reopened.sign(&handle, data).await,
            Err(PlatformError::WrongKeyType {
                expected: KeyType::Ed25519,
                actual: KeyType::CompositeSigning,
            })
        ));
    }

    /// An MLKEM1024-P384 key is written as type byte `0x06` (§17.8), read back
    /// as that type after a reopen, and decapsulates an encapsulation to its
    /// public key to the sender's shared secret. Fails if the byte table maps
    /// the type elsewhere, if the stored seed does not rebuild the key, or if
    /// `decapsulate` runs another key.
    #[tokio::test]
    async fn mlkem1024p384_key_is_stored_as_0x06_and_decapsulates_after_reopen() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("keys.scp");
        let custody = FileKeyCustody::open(&path, "pw", tokio::runtime::Handle::current())
            .await
            .unwrap();
        let handle = custody
            .generate_keypair(KeyType::HpkeMlKem1024P384)
            .await
            .unwrap();
        let public = custody.public_key(&handle).await.unwrap();
        drop(custody);

        let data = std::fs::read(&path).unwrap();
        assert_eq!(data[HEADER_SIZE], 0x06, "§17.8 type byte");

        let reopened = FileKeyCustody::open(&path, "pw", tokio::runtime::Handle::current())
            .await
            .unwrap();
        assert_eq!(
            reopened.public_key(&handle).await.unwrap().as_bytes(),
            public.as_bytes()
        );
        let recipient =
            scp_crypto::mlkem1024p384::MlKem1024P384PublicKey::from_bytes(public.as_bytes())
                .unwrap();
        let (enc, sent) = scp_crypto::mlkem1024p384::encapsulate(&recipient).unwrap();
        let opened = reopened.decapsulate(&handle, enc.as_bytes()).await.unwrap();
        assert_eq!(opened.as_bytes(), sent.as_bytes());

        assert!(matches!(
            reopened.decapsulate(&handle, &enc.as_bytes()[1..]).await,
            Err(PlatformError::InvalidEnc(
                scp_crypto::mlkem1024p384::KemError::EncLength(1664)
            ))
        ));
        let signing = reopened
            .generate_keypair(KeyType::CompositeSigning)
            .await
            .unwrap();
        assert!(matches!(
            reopened.decapsulate(&signing, enc.as_bytes()).await,
            Err(PlatformError::WrongKeyType {
                expected: KeyType::HpkeMlKem1024P384,
                actual: KeyType::CompositeSigning,
            })
        ));
        assert!(matches!(
            reopened.sign(&handle, b"m").await,
            Err(PlatformError::WrongKeyType {
                expected: KeyType::Ed25519,
                actual: KeyType::HpkeMlKem1024P384,
            })
        ));
    }

    #[tokio::test]
    async fn reopen_with_same_passphrase_succeeds() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("keys.scp");
        let passphrase = "correct-horse-battery-staple";

        // Create and generate a key.
        let custody = FileKeyCustody::open(&path, passphrase, tokio::runtime::Handle::current())
            .await
            .unwrap();
        let handle = custody.generate_keypair(KeyType::Ed25519).await.unwrap();
        let pubkey = custody.public_key(&handle).await.unwrap();
        let sig = custody.sign(&handle, b"test data").await.unwrap();
        drop(custody);

        // Reopen with the same passphrase.
        let custody2 = FileKeyCustody::open(&path, passphrase, tokio::runtime::Handle::current())
            .await
            .unwrap();
        // A handle id comes from its entry's identifier, so the handle the
        // first object returned names the same key after a reopen.
        let handle2 = handle;
        let pubkey2 = custody2.public_key(&handle2).await.unwrap();
        assert_eq!(
            pubkey.as_bytes(),
            pubkey2.as_bytes(),
            "public key must be the same after reopening"
        );

        // Sign with the reopened custody and verify.
        let sig2 = custody2.sign(&handle2, b"test data").await.unwrap();
        assert_eq!(
            sig.as_bytes(),
            sig2.as_bytes(),
            "deterministic signing must produce same signature"
        );
    }

    /// Construction refuses an empty passphrase before it reserves a file, so
    /// no key file is ever sealed under a key anyone can derive. Deleting the
    /// `is_empty` check in `FileKeyCustody::new` makes this return `Ok` and
    /// leaves a file at `path`, so both assertions fail.
    #[tokio::test]
    async fn empty_passphrase_is_refused_and_writes_no_file() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("keys.scp");

        match FileKeyCustody::open(&path, "", tokio::runtime::Handle::current()).await {
            Err(PlatformError::CustodyError(msg)) => assert!(
                msg.contains("must not be empty"),
                "error must name the empty passphrase: {msg}"
            ),
            Err(other) => panic!("expected CustodyError, got {other:?}"),
            Ok(_) => panic!("construction must refuse an empty passphrase"),
        }
        assert!(!path.exists(), "no key file may be written under \"\"");
    }

    /// `SCP-CAPSEL-8001` (§17.17.1 of
    /// `.docs/specs/17-persistence-and-storage.md`): construction rejects a
    /// wrong passphrase and returns no custody object. Deleting a commitment
    /// comparison from `open_existing` makes `FileKeyCustody::new` return `Ok`
    /// here, so this assertion fails.
    #[tokio::test]
    async fn reopen_with_wrong_passphrase_fails_at_construction() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("keys.scp");

        // Create and generate a key.
        let custody = FileKeyCustody::open(&path, "correct", tokio::runtime::Handle::current())
            .await
            .unwrap();
        custody.generate_keypair(KeyType::Ed25519).await.unwrap();
        drop(custody);

        let result = FileKeyCustody::open(&path, "wrong", tokio::runtime::Handle::current()).await;
        assert!(
            result.is_err(),
            "construction must reject a wrong passphrase"
        );
        match result.err().unwrap() {
            PlatformError::CustodyError(msg) => {
                assert!(
                    msg.contains("wrong passphrase"),
                    "error must name a wrong passphrase: {msg}"
                );
            }
            other => panic!("expected CustodyError, got {other:?}"),
        }
    }

    /// Swapping two entry blocks after construction redirects a handle: each
    /// block carries its own nonce, so both still decrypt, and an entry's
    /// `key_type` comes from an in-memory handle map rather than from a file.
    /// `sign` on a swapped file must report an integrity failure rather than a
    /// signature under a key its caller never designated. Verifying only at
    /// construction — an earlier version of this file — returns that signature.
    #[tokio::test]
    async fn entry_swap_after_construction_fails_a_later_sign() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("keys.scp");

        let custody = FileKeyCustody::open(&path, "passphrase", tokio::runtime::Handle::current())
            .await
            .unwrap();
        let first = custody.generate_keypair(KeyType::Ed25519).await.unwrap();
        custody.generate_keypair(KeyType::Ed25519).await.unwrap();

        // Swap entry 0 with entry 1 while custody stays open.
        let mut bytes = std::fs::read(&path).unwrap();
        let first_start = HEADER_SIZE;
        let second_start = HEADER_SIZE + ENTRY_SIZE;
        let mut swapped = bytes[..first_start].to_vec();
        swapped.extend_from_slice(&bytes[second_start..second_start + ENTRY_SIZE]);
        swapped.extend_from_slice(&bytes[first_start..first_start + ENTRY_SIZE]);
        swapped.extend_from_slice(&bytes[second_start + ENTRY_SIZE..]);
        bytes = swapped;
        std::fs::write(&path, &bytes).unwrap();

        match custody.sign(&first, b"payload").await.err().unwrap() {
            PlatformError::CustodyError(msg) => {
                assert!(
                    msg.contains("integrity check"),
                    "a swapped entry must fail an integrity check on a later read: {msg}"
                );
            }
            other => panic!("expected CustodyError, got {other:?}"),
        }
    }

    /// A write path must not re-seal bytes it never authenticated. Appending a
    /// key after an external swap would otherwise stamp a valid HMAC over an
    /// attacker's ordering, and a later construction would accept that file.
    #[tokio::test]
    async fn a_write_after_tampering_neither_reseals_nor_hides_it() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("keys.scp");

        let custody = FileKeyCustody::open(&path, "passphrase", tokio::runtime::Handle::current())
            .await
            .unwrap();
        custody.generate_keypair(KeyType::Ed25519).await.unwrap();

        // Flip one ciphertext bit while custody stays open.
        let mut bytes = std::fs::read(&path).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 0x01;
        std::fs::write(&path, &bytes).unwrap();

        assert!(
            custody.generate_keypair(KeyType::Ed25519).await.is_err(),
            "a write path must reject a modified file rather than re-seal it"
        );
        assert!(
            FileKeyCustody::open(&path, "passphrase", tokio::runtime::Handle::current())
                .await
                .is_err(),
            "a later construction must still report that modified file"
        );
    }

    /// Truncating a file after construction leaves a length no entry count
    /// explains. A later read reports that rather than indexing past its end.
    #[tokio::test]
    async fn truncation_after_construction_reports_an_error_and_never_panics() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("keys.scp");

        let custody = FileKeyCustody::open(&path, "passphrase", tokio::runtime::Handle::current())
            .await
            .unwrap();
        let handle = custody.generate_keypair(KeyType::Ed25519).await.unwrap();

        std::fs::write(&path, [FORMAT_VERSION; 20]).unwrap();

        assert!(
            custody.public_key(&handle).await.is_err(),
            "a truncated file must produce an error rather than a panic"
        );
    }

    /// Splicing one file's header onto another file's entries produces a file
    /// whose commitment opens under a header owner's passphrase and whose
    /// entries decrypt under nobody's. Without a file HMAC, construction
    /// succeeds and every key operation then fails; with it, construction
    /// reports an integrity failure and hands back no custody object.
    #[tokio::test]
    async fn transplanted_header_is_rejected_at_construction() {
        let dir = TempDir::new().unwrap();
        let victim_path = dir.path().join("victim.scp");
        let attacker_path = dir.path().join("attacker.scp");

        // Victim file: one key under its own passphrase.
        let victim = FileKeyCustody::open(
            &victim_path,
            "victim-passphrase",
            tokio::runtime::Handle::current(),
        )
        .await
        .unwrap();
        victim.generate_keypair(KeyType::Ed25519).await.unwrap();
        drop(victim);

        // Attacker file: one key under a passphrase an attacker knows, so its
        // header carries a commitment that same passphrase opens.
        let attacker = FileKeyCustody::open(
            &attacker_path,
            "attacker-passphrase",
            tokio::runtime::Handle::current(),
        )
        .await
        .unwrap();
        attacker.generate_keypair(KeyType::Ed25519).await.unwrap();
        drop(attacker);

        let victim_bytes = std::fs::read(&victim_path).unwrap();
        let attacker_bytes = std::fs::read(&attacker_path).unwrap();

        let mut spliced = attacker_bytes[..HEADER_SIZE].to_vec();
        spliced.extend_from_slice(&victim_bytes[HEADER_SIZE..]);
        std::fs::write(&victim_path, &spliced).unwrap();

        match FileKeyCustody::open(
            &victim_path,
            "attacker-passphrase",
            tokio::runtime::Handle::current(),
        )
        .await
        .err()
        .unwrap()
        {
            PlatformError::CustodyError(msg) => {
                assert!(
                    msg.contains("integrity check"),
                    "a transplanted header must fail an integrity check: {msg}"
                );
            }
            other => panic!("expected CustodyError, got {other:?}"),
        }
    }

    /// Rewriting an entry count to zero and truncating every entry hides every
    /// stored key. A file HMAC covers both that count and those entries, so
    /// construction rejects such a file instead of returning custody that holds
    /// no keys.
    #[tokio::test]
    async fn rewritten_entry_count_is_rejected_at_construction() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("keys.scp");

        let custody = FileKeyCustody::open(&path, "passphrase", tokio::runtime::Handle::current())
            .await
            .unwrap();
        custody.generate_keypair(KeyType::Ed25519).await.unwrap();
        drop(custody);

        let mut bytes = std::fs::read(&path).unwrap();
        bytes[ENTRY_COUNT_OFFSET..HEADER_SIZE].copy_from_slice(&0u32.to_le_bytes());
        bytes.truncate(HEADER_SIZE);
        std::fs::write(&path, &bytes).unwrap();

        match FileKeyCustody::open(&path, "passphrase", tokio::runtime::Handle::current())
            .await
            .err()
            .unwrap()
        {
            PlatformError::CustodyError(msg) => {
                assert!(
                    msg.contains("integrity check"),
                    "a rewritten entry count must fail an integrity check: {msg}"
                );
            }
            other => panic!("expected CustodyError, got {other:?}"),
        }
    }

    /// A flipped ciphertext bit is a modified file, not a wrong passphrase, and
    /// construction says so — an operator restores a backup rather than
    /// retyping a passphrase.
    #[tokio::test]
    async fn flipped_entry_bit_reports_an_integrity_failure_not_a_wrong_passphrase() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("keys.scp");

        let custody = FileKeyCustody::open(&path, "passphrase", tokio::runtime::Handle::current())
            .await
            .unwrap();
        custody.generate_keypair(KeyType::Ed25519).await.unwrap();
        drop(custody);

        let mut bytes = std::fs::read(&path).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 0x01;
        std::fs::write(&path, &bytes).unwrap();

        match FileKeyCustody::open(&path, "passphrase", tokio::runtime::Handle::current())
            .await
            .err()
            .unwrap()
        {
            PlatformError::CustodyError(msg) => {
                assert!(
                    msg.contains("integrity check"),
                    "a flipped bit must report an integrity failure: {msg}"
                );
                assert!(
                    !msg.contains("wrong passphrase"),
                    "a flipped bit must not read as a wrong passphrase: {msg}"
                );
            }
            other => panic!("expected CustodyError, got {other:?}"),
        }
    }

    /// A handle a caller persists across a restart names the key it was given,
    /// after a `destroy_key` moved that key to another position. Numbering
    /// handles by position at construction hands `h1` the key that slid into
    /// position 0 here and lets `destroy_key(h0)` remove it.
    #[tokio::test]
    async fn a_persisted_handle_names_its_key_after_destroy_and_reopen() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("keys.scp");

        let custody = FileKeyCustody::open(&path, "pw", tokio::runtime::Handle::current())
            .await
            .unwrap();
        let mut handles = Vec::new();
        let mut publics = Vec::new();
        for _ in 0..3 {
            let handle = custody.generate_keypair(KeyType::Ed25519).await.unwrap();
            publics.push(custody.public_key(&handle).await.unwrap());
            handles.push(handle);
        }
        custody.destroy_key(&handles[0]).await.unwrap();
        drop(custody);

        let reopened = FileKeyCustody::open(&path, "pw", tokio::runtime::Handle::current())
            .await
            .unwrap();
        for i in 1..3 {
            assert_eq!(
                reopened.public_key(&handles[i]).await.unwrap().as_bytes(),
                publics[i].as_bytes(),
                "persisted handle {i} must name its own key after a reopen"
            );
        }
        assert!(
            matches!(
                reopened.public_key(&handles[0]).await,
                Err(PlatformError::KeyNotFound)
            ),
            "the handle of the destroyed key must find nothing after a reopen"
        );
        assert!(
            matches!(
                reopened.destroy_key(&handles[0]).await,
                Err(PlatformError::KeyNotFound)
            ),
            "re-destroying the destroyed key's handle must remove nothing"
        );
        assert_eq!(
            reopened.public_key(&handles[1]).await.unwrap().as_bytes(),
            publics[1].as_bytes(),
            "a repeated destroy of a stale handle must leave the next key in place"
        );
    }

    /// Construction rejects a file in which two entries derive one handle id,
    /// because one handle cannot name both. Only a passphrase holder can seal
    /// such a file, which this test does directly.
    #[tokio::test]
    async fn two_entries_with_one_handle_id_are_rejected_at_construction() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("keys.scp");

        let custody = FileKeyCustody::open(&path, "pw", tokio::runtime::Handle::current())
            .await
            .unwrap();
        custody.generate_keypair(KeyType::Ed25519).await.unwrap();
        custody.generate_keypair(KeyType::Ed25519).await.unwrap();
        let mut data = custody.file.read_file().unwrap();
        let first_id = HEADER_SIZE + ENTRY_ID_IN_ENTRY;
        let second_id = HEADER_SIZE + ENTRY_SIZE + ENTRY_ID_IN_ENTRY;
        let prefix: [u8; 8] = data[first_id..first_id + 8].try_into().unwrap();
        data[second_id..second_id + 8].copy_from_slice(&prefix);
        seal_file_mac(&custody.file.mac_key, &mut data).unwrap();
        atomic_write(&path, &data).unwrap();
        drop(custody);

        match FileKeyCustody::open(&path, "pw", tokio::runtime::Handle::current())
            .await
            .err()
            .unwrap()
        {
            PlatformError::CustodyError(msg) => assert!(
                msg.contains("two entries with handle id"),
                "the error must name the shared handle id: {msg}"
            ),
            other => panic!("expected CustodyError, got {other:?}"),
        }
    }

    /// A draw whose handle id a stored entry already carries is redrawn, even
    /// when its remaining eight bytes differ; a fresh draw is accepted.
    #[tokio::test]
    async fn an_entry_id_sharing_a_stored_handle_id_is_redrawn() {
        let dir = TempDir::new().unwrap();
        let custody = make_custody(&dir, "pw");
        custody.generate_keypair(KeyType::Ed25519).await.unwrap();
        let data = custody.file.read_file().unwrap();
        let stored = read_entry_id(&data, 0);

        let mut colliding = stored;
        colliding[ENTRY_ID_LEN - 1] ^= 0xFF;
        let mut fresh = stored;
        fresh[0] ^= 0xFF;

        let mut draws = [colliding, fresh].into_iter();
        let accepted = unique_entry_id_from(&data, |id| *id = draws.next().unwrap()).unwrap();
        assert_eq!(
            accepted, fresh,
            "the first draw shares a handle id and must be redrawn"
        );

        match unique_entry_id_from(&data, |id| *id = colliding) {
            Err(PlatformError::CustodyError(msg)) => assert!(
                msg.contains("handle id this key file already holds"),
                "the error must name the repeated handle id: {msg}"
            ),
            other => panic!("expected CustodyError, got {other:?}"),
        }
    }

    /// A key file that holds zero entries carries no stored key to test a
    /// passphrase against, so only a header verifier can reject a wrong
    /// passphrase on it. Construction rejects one here as well.
    #[tokio::test]
    async fn reopen_empty_file_with_wrong_passphrase_fails_at_construction() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("empty-keys.scp");

        // Create a file and store nothing in it.
        let custody = FileKeyCustody::open(&path, "correct", tokio::runtime::Handle::current())
            .await
            .unwrap();
        drop(custody);

        assert!(
            FileKeyCustody::open(&path, "wrong", tokio::runtime::Handle::current())
                .await
                .is_err(),
            "construction must reject a wrong passphrase on a zero-entry file"
        );
        assert!(
            FileKeyCustody::open(&path, "correct", tokio::runtime::Handle::current())
                .await
                .is_ok(),
            "construction must accept an original passphrase on a zero-entry file"
        );
    }

    // Construction fails closed (§17.17.1 SCP-CAPSEL-8001 of
    // `.docs/specs/17-persistence-and-storage.md`, §17.8): a key file that
    // cannot be created, or that a reader cannot parse, makes `new` return
    // `PlatformError::CustodyError` and no custody object.

    /// `FileKeyCustody::new` at a path whose parent component is a regular
    /// file returns `PlatformError::CustodyError` naming the failed create. A
    /// custody object returned here would hold keys no restart can recover.
    #[tokio::test]
    async fn new_at_an_uncreatable_path_fails_closed_with_custody_error() {
        let dir = TempDir::new().unwrap();
        let blocker = dir.path().join("this-is-a-file");
        std::fs::write(&blocker, b"not a directory").unwrap();
        let path = blocker.join("keys.scp");

        match FileKeyCustody::open(
            &path,
            "correct-horse-battery-staple",
            tokio::runtime::Handle::current(),
        )
        .await
        {
            Err(PlatformError::CustodyError(msg)) => assert!(
                msg.contains(&path.display().to_string()),
                "the error must name the key file it could not create: {msg}"
            ),
            Err(other) => panic!("expected PlatformError::CustodyError, got {other:?}"),
            Ok(_) => panic!(
                "FileKeyCustody::new must fail closed when its key file cannot be created \
                 (spec §17.17.1 SCP-CAPSEL-8001)"
            ),
        }
        assert!(
            !path.exists(),
            "no key file may exist after a failed create"
        );
    }

    /// A file that carries this format's version byte but ends before a full
    /// header is refused at construction by its length, before any key
    /// derivation reads a salt or commitment past its end.
    #[tokio::test]
    async fn new_on_a_file_shorter_than_its_header_fails_closed_with_custody_error() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("keys.scp");
        let mut data = vec![FORMAT_VERSION];
        data.extend_from_slice(&[0x11u8; SALT_LEN]);
        std::fs::write(&path, &data).unwrap();

        match FileKeyCustody::open(
            &path,
            "correct-horse-battery-staple",
            tokio::runtime::Handle::current(),
        )
        .await
        {
            Err(PlatformError::CustodyError(msg)) => assert!(
                msg.contains("too short for header"),
                "the error must name the short header: {msg}"
            ),
            Err(other) => panic!("expected PlatformError::CustodyError, got {other:?}"),
            Ok(_) => panic!(
                "FileKeyCustody::new must fail closed on a file shorter than its header \
                 (spec §17.17.1 SCP-CAPSEL-8001)"
            ),
        }
    }

    /// A key file cut back to its header while its entry count still names
    /// one entry is refused at construction by length, rather than opening a
    /// custody store that silently lacks the key the count promises.
    #[tokio::test]
    async fn new_on_a_file_missing_its_counted_entries_fails_closed_with_custody_error() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("keys.scp");

        let custody = FileKeyCustody::open(&path, "passphrase", tokio::runtime::Handle::current())
            .await
            .unwrap();
        custody.generate_keypair(KeyType::Ed25519).await.unwrap();
        drop(custody);

        let mut bytes = std::fs::read(&path).unwrap();
        bytes.truncate(HEADER_SIZE);
        std::fs::write(&path, &bytes).unwrap();

        match FileKeyCustody::open(&path, "passphrase", tokio::runtime::Handle::current()).await {
            Err(PlatformError::CustodyError(msg)) => assert!(
                msg.contains("does not match its entry count"),
                "the error must name the missing entries: {msg}"
            ),
            Err(other) => panic!("expected PlatformError::CustodyError, got {other:?}"),
            Ok(_) => panic!(
                "FileKeyCustody::new must fail closed on a file missing its counted entries \
                 (spec §17.17.1 SCP-CAPSEL-8001)"
            ),
        }
    }

    #[tokio::test]
    async fn key_file_does_not_contain_raw_private_key() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("keys.scp");
        let custody = FileKeyCustody::open(&path, "passphrase", tokio::runtime::Handle::current())
            .await
            .unwrap();

        let handle = custody.generate_keypair(KeyType::Ed25519).await.unwrap();

        // Get the public key to derive what the private key bytes look like.
        // We cannot directly access the private key, but we can verify the
        // file does not contain ANY 32-byte window that, when interpreted as
        // an Ed25519 signing key, produces the same public key.
        let pubkey = custody.public_key(&handle).await.unwrap();
        let file_data = std::fs::read(&path).unwrap();

        // Scan the file for any 32-byte window that produces the public key.
        let pub_bytes = pubkey.as_bytes();
        let mut found_raw_key = false;
        for window in file_data.windows(32) {
            let candidate = SigningKey::from_bytes(window.try_into().unwrap_or(&[0u8; 32]));
            if candidate.verifying_key().to_bytes() == <[u8; 32]>::try_from(pub_bytes).unwrap() {
                found_raw_key = true;
                break;
            }
        }
        assert!(
            !found_raw_key,
            "key file must not contain the raw private key bytes"
        );
    }

    #[tokio::test]
    async fn destroy_key_makes_operations_fail() {
        let dir = TempDir::new().unwrap();
        let custody = make_custody(&dir, "pw");
        let handle = custody.generate_keypair(KeyType::Ed25519).await.unwrap();

        custody.sign(&handle, b"test").await.unwrap();
        custody.destroy_key(&handle).await.unwrap();

        assert!(custody.sign(&handle, b"test").await.is_err());
        assert!(custody.public_key(&handle).await.is_err());
        assert!(custody.destroy_key(&handle).await.is_err());
    }

    /// `destroy_key` MUST write nothing when no entry in the file carries the
    /// identifier its caller's handle names. Destroying a key is irreversible,
    /// so a call that cannot find the entry it was asked for reports that
    /// rather than removing whichever entry sits somewhere else. The handle map
    /// must be preserved on this error so the failed call does not orphan
    /// material.
    #[tokio::test]
    async fn destroy_key_rejects_a_handle_whose_entry_the_file_does_not_hold() {
        let dir = TempDir::new().unwrap();
        let custody = make_custody(&dir, "out-of-bounds-passphrase");

        // Populate two real entries so the file is non-empty and the
        // identifier lookup is the only thing that can fail.
        let real_a = custody.generate_keypair(KeyType::Ed25519).await.unwrap();
        let real_b = custody.generate_keypair(KeyType::Ed25519).await.unwrap();

        // Inject a desynchronized entry: a handle the map claims names an
        // entry identifier the file does not carry.
        let desync_id = handle_id_for(&[0xAB; ENTRY_ID_LEN]);
        {
            let mut map = custody.handle_map.lock().await;
            map.entries.insert(
                desync_id,
                MappedEntry {
                    key_type: StoredKeyType::Ed25519,
                    role: KeyRole::Operational,
                    entry_id: [0xAB; ENTRY_ID_LEN],
                },
            );
        }
        let desync_handle = KeyHandle::new(desync_id);

        let err = custody
            .destroy_key(&desync_handle)
            .await
            .expect_err("destroy_key MUST refuse a handle the file holds no entry for");
        match err {
            PlatformError::CustodyError(msg) => {
                assert!(
                    msg.contains("holds no entry with the identifier"),
                    "expected desync error, got: {msg}"
                );
                assert!(
                    msg.contains(&desync_id.to_string()),
                    "error message must surface the offending handle, got: {msg}"
                );
            }
            other => panic!("expected CustodyError, got: {other:?}"),
        }

        // The real entries MUST still be usable — the failed call must
        // not have corrupted the on-disk file or shifted any indices.
        custody
            .public_key(&real_a)
            .await
            .expect("real_a must still decrypt after failed destroy");
        custody
            .public_key(&real_b)
            .await
            .expect("real_b must still decrypt after failed destroy");

        // And the desynchronized map entry must still be present
        // (destroy_key returned Err before any map mutation).
        let preserved = {
            let map = custody.handle_map.lock().await;
            map.entries.contains_key(&desync_id)
        };
        assert!(
            preserved,
            "handle map MUST be preserved when destroy_key fails"
        );
    }

    #[tokio::test]
    async fn decapsulate_with_ed25519_key_fails() {
        let dir = TempDir::new().unwrap();
        let custody = make_custody(&dir, "pw");
        let handle = custody.generate_keypair(KeyType::Ed25519).await.unwrap();
        let recipient = MlKem1024P384PrivateKey::generate().unwrap().public_key();
        let (enc, _) = scp_crypto::mlkem1024p384::encapsulate(&recipient).unwrap();

        let result = custody.decapsulate(&handle, enc.as_bytes()).await;
        assert!(
            matches!(
                result,
                Err(PlatformError::WrongKeyType {
                    expected: KeyType::HpkeMlKem1024P384,
                    actual: KeyType::Ed25519,
                })
            ),
            "the decapsulation must refuse an Ed25519 handle"
        );
    }

    #[tokio::test]
    async fn custody_type_returns_software() {
        let dir = TempDir::new().unwrap();
        let custody = make_custody(&dir, "pw");
        let handle = custody.generate_keypair(KeyType::Ed25519).await.unwrap();
        assert_eq!(custody.custody_type(&handle), CustodyType::Software);
    }

    #[tokio::test]
    async fn derive_pseudonym_is_deterministic() {
        let dir = TempDir::new().unwrap();
        let custody = make_custody(&dir, "pw");
        let handle = custody.generate_identity_keypair().await.unwrap();

        let first = custody.derive_pseudonym(&handle, b"ctx").await.unwrap();
        let second = custody.derive_pseudonym(&handle, b"ctx").await.unwrap();

        assert_eq!(
            first.public_key().to_compressed(),
            second.public_key().to_compressed()
        );
    }

    /// One §25.19 pseudonym vector through production software custody: the
    /// v1 and v2 (`epoch` = 1) points and routing ids on `context-alpha`.
    /// Until the identity key moves to P-256 (SCP-315) the §9.10.4.A ikm is
    /// the Ed25519 seed, so the vector's identity scalar is imported as that
    /// seed.
    async fn assert_spec_25_19_pseudonym_vector(
        identity_scalar: &str,
        v1_point: &str,
        v1_routing_id: &str,
        v2_point: &str,
        v2_routing_id: &str,
    ) {
        fn h(s: &str) -> Vec<u8> {
            (0..s.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
                .collect()
        }
        let dir = TempDir::new().unwrap();
        let custody = make_custody(&dir, "pw");
        let scalar: [u8; 32] = h(identity_scalar).try_into().unwrap();
        let identity = custody
            .import_ed25519_signing_key(&Zeroizing::new(scalar))
            .await
            .unwrap();
        let ctx = b"context-alpha";

        let v1 = custody.derive_pseudonym(&identity, ctx).await.unwrap();
        assert_eq!(v1.public_key().to_compressed(), h(v1_point).as_slice());
        assert_eq!(v1.routing_id().as_slice(), h(v1_routing_id).as_slice());

        let v2 = custody
            .derive_rotatable_pseudonym(&identity, ctx, 1)
            .await
            .unwrap();
        assert_eq!(v2.public_key().to_compressed(), h(v2_point).as_slice());
        assert_eq!(v2.routing_id().as_slice(), h(v2_routing_id).as_slice());
    }

    /// §25.19 Vector 30 (identity seed 0x01×32) with the spec's literal
    /// bytes. Keying the derivation on the public key, or dropping a recipe
    /// step, fails this.
    #[tokio::test]
    async fn derive_pseudonym_reproduces_spec_25_19_vector_30() {
        assert_spec_25_19_pseudonym_vector(
            "32c69e4a096fadd1a8d0a21e0a97f124d5c4c8c5b15b96027beadb91c2f3ec64",
            "0367e9d3809d6f9bc6854132aff27c2a399463bb516db76f844d79a7b0453c8f72",
            "b7faa05dea2cef1b7aff6a48fa5b7b9ffe217b25f3152d78d597bb9078e98307",
            "0276c50b92dacbe6ae1a3761d007b7fe75016a4c076f214694c95d13162ff24479",
            "b19754a5e88c993683f99e48646ba518cba80dec0693f920c5671263650b6ae9",
        )
        .await;
    }

    /// §25.19 Vector 31 (identity seed 0x9d,0x01..0x1f) with the spec's
    /// literal bytes. A second scalar catches a derivation that matches
    /// Vector 30 through a constant or a fixed key.
    #[tokio::test]
    async fn derive_pseudonym_reproduces_spec_25_19_vector_31() {
        assert_spec_25_19_pseudonym_vector(
            "65d56a863d03d31ea15ade82f677058d5bbe53afedc6ff7d2b8846aa25a1bc2b",
            "0239f7c3213f3567183fd2fcf7aec6c884bc70e0e694c42053284a4b5ebef4fe2d",
            "cab5ff45d21b6d0425fa7657e89fc68514965cbb4ca2b9549f4ccf430d581e7c",
            "037967cfe8d3111cdd72288ea3f444c15b710300323162fec63ca9036af73754e3",
            "3c0ac4dec86c0dafe38195a7b66cdfec6b0ae0d44834c6e8b6b6129e097b5e27",
        )
        .await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn key_file_has_restrictive_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("keys.scp");
        let _custody = FileKeyCustody::open(&path, "test-perms", tokio::runtime::Handle::current())
            .await
            .unwrap();
        let metadata = std::fs::metadata(&path).unwrap();
        let mode = metadata.permissions().mode() & 0o777;
        assert_eq!(
            mode, 0o600,
            "key file should be owner-only (0600), got: {mode:o}"
        );
    }

    #[tokio::test]
    async fn atomic_write_ignores_stale_fixed_temp_and_leaves_no_residue() {
        // A pre-planted file at the OLD predictable temp path (`keys.scp.tmp`)
        // must not block writes — the temp name is now randomized — and our
        // randomized temp must be renamed away, leaving no `*.tmp` residue.
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("keys.scp");
        std::fs::write(dir.path().join("keys.scp.tmp"), b"stale").unwrap();

        let custody = FileKeyCustody::open(&path, "pw", tokio::runtime::Handle::current())
            .await
            .unwrap();
        let handle = custody.generate_keypair(KeyType::Ed25519).await.unwrap();
        let pubkey = custody.public_key(&handle).await.unwrap();
        assert_eq!(pubkey.as_bytes().len(), 32);

        // Only the stale fixed-name temp remains; no randomized residue.
        let residue: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .filter_map(Result::ok)
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with("keys.scp.") && n.contains(".tmp"))
            .collect();
        assert_eq!(
            residue,
            vec!["keys.scp.tmp".to_owned()],
            "randomized temp must be renamed away, leaving no residue"
        );
    }

    /// A leftover temporary of the key file that this user cannot open, and
    /// so the sweep cannot remove, does not fail the open of the key file or
    /// a write to it.
    #[cfg(unix)]
    #[tokio::test]
    async fn an_unremovable_temporary_does_not_block_the_open()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = TempDir::new()?;
        let path = dir.path().join("keys.scp");
        let custody = FileKeyCustody::open(&path, "pw", tokio::runtime::Handle::current()).await?;
        let first = custody.generate_keypair(KeyType::Ed25519).await?;
        drop(custody);

        let stale = dir
            .path()
            .join(format!("keys.scp.{:032x}.tmp", 0x5eed_u128));
        std::fs::write(&stale, b"a crashed write's copy")?;
        std::fs::set_permissions(&stale, std::fs::Permissions::from_mode(0o000))?;
        assert!(
            std::fs::File::open(&stale).is_err(),
            "this test needs an unprivileged user, for whom a mode-000 file is unreadable"
        );

        let custody = FileKeyCustody::open(&path, "pw", tokio::runtime::Handle::current()).await?;
        custody.public_key(&first).await?;
        custody.generate_keypair(KeyType::Ed25519).await?;
        assert!(stale.exists(), "the sweep could not remove it");
        Ok(())
    }

    #[tokio::test]
    async fn multiple_keys_roundtrip() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("keys.scp");
        let passphrase = "multi-key";

        let custody = FileKeyCustody::open(&path, passphrase, tokio::runtime::Handle::current())
            .await
            .unwrap();

        let h1 = custody.generate_keypair(KeyType::Ed25519).await.unwrap();
        let h2 = custody
            .generate_keypair(KeyType::HpkeMlKem1024P384)
            .await
            .unwrap();
        let h3 = custody.generate_keypair(KeyType::Ed25519).await.unwrap();

        let pk1 = custody.public_key(&h1).await.unwrap();
        let pk2 = custody.public_key(&h2).await.unwrap();
        let pk3 = custody.public_key(&h3).await.unwrap();

        drop(custody);

        // Reopen and verify all keys.
        let custody2 = FileKeyCustody::open(&path, passphrase, tokio::runtime::Handle::current())
            .await
            .unwrap();
        let (rh1, rh2, rh3) = (h1, h2, h3);

        assert_eq!(
            custody2.public_key(&rh1).await.unwrap().as_bytes(),
            pk1.as_bytes()
        );
        assert_eq!(
            custody2.public_key(&rh2).await.unwrap().as_bytes(),
            pk2.as_bytes()
        );
        assert_eq!(
            custody2.public_key(&rh3).await.unwrap().as_bytes(),
            pk3.as_bytes()
        );
    }

    /// A handle that outlives the entry it names must produce a typed error,
    /// not a panic and not another key.
    ///
    /// An operator reaches this state by restoring an older copy of the key
    /// file: that copy carries its own valid HMAC and a smaller entry count,
    /// `verify_file` accepts it, and a handle minted against the longer file
    /// then names an entry the restored file does not hold. `decrypt_entry`
    /// looks its entry up by identifier, so the restored file answers that no
    /// entry carries it.
    #[tokio::test]
    async fn read_of_a_handle_beyond_a_restored_shorter_file_errors_rather_than_panics() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("keys.scp");
        let passphrase = "rollback-passphrase";

        // One key, then a snapshot of the file holding exactly that one key.
        let custody = FileKeyCustody::open(&path, passphrase, tokio::runtime::Handle::current())
            .await
            .unwrap();
        let first = custody.generate_keypair(KeyType::Ed25519).await.unwrap();
        let one_entry_snapshot = std::fs::read(&path).unwrap();

        // A second key, whose handle names entry index 1.
        let second = custody.generate_keypair(KeyType::Ed25519).await.unwrap();
        custody
            .public_key(&second)
            .await
            .expect("the second key reads back before the rollback");

        // Restore the snapshot. It authenticates: its HMAC covers its own
        // one-entry body, so `verify_file` accepts it.
        std::fs::write(&path, &one_entry_snapshot).unwrap();

        let error = custody
            .public_key(&second)
            .await
            .expect_err("a handle naming an entry the restored file lacks must error");
        let PlatformError::CustodyError(message) = error else {
            panic!("an out-of-range entry must surface as CustodyError");
        };
        assert!(
            message.contains("holds no entry with the identifier"),
            "the error must name the missing entry: {message}"
        );

        // The entry the restored file does hold still reads back, so the
        // range check rejects one handle rather than the whole file.
        custody
            .public_key(&first)
            .await
            .expect("the surviving entry still decrypts after the rollback");
    }

    /// Importing the same Ed25519 seed twice must return the existing
    /// handle rather than appending a duplicate encrypted entry. Without
    /// this guard a retry of import would create an orphan entry that
    /// the registry can no longer reach but reload would resurrect as a
    /// phantom handle.
    #[tokio::test]
    async fn import_ed25519_signing_key_dedups_by_content() {
        let dir = TempDir::new().unwrap();
        let custody = make_custody(&dir, "dedup-passphrase");

        let seed = Zeroizing::new([0x42u8; 32]);

        let first = custody.import_ed25519_signing_key(&seed).await.unwrap();
        let second = custody.import_ed25519_signing_key(&seed).await.unwrap();

        // Same content -> same handle.
        assert_eq!(
            first.id(),
            second.id(),
            "second import of identical seed must return the existing handle"
        );

        // Handle map must hold exactly one entry for this seed.
        let map = custody.handle_map.lock().await;
        assert_eq!(
            map.entries.len(),
            1,
            "duplicate import must not add a new handle map entry"
        );
        drop(map);

        // The encrypted file must contain exactly one entry — the
        // header records `entry_count` at offset `ENTRY_COUNT_OFFSET`.
        let bytes = std::fs::read(&custody.file.path).unwrap();
        let count = u32::from_le_bytes(bytes[ENTRY_COUNT_OFFSET..HEADER_SIZE].try_into().unwrap());
        assert_eq!(count, 1, "duplicate import must not append a file entry");

        // Sanity: the public key must match what the seed derives to.
        let derived = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
        let pk = custody.public_key(&first).await.unwrap();
        assert_eq!(pk.as_bytes(), &derived);
    }

    /// Importing a *different* Ed25519 seed after the first one must
    /// allocate a fresh handle and append a new entry — dedup is
    /// content-keyed, not blanket suppression.
    #[tokio::test]
    async fn import_ed25519_signing_key_distinct_seeds_allocate_distinct_handles() {
        let dir = TempDir::new().unwrap();
        let custody = make_custody(&dir, "distinct-passphrase");

        let seed_a = Zeroizing::new([0x11u8; 32]);
        let seed_b = Zeroizing::new([0x22u8; 32]);

        let h_a = custody.import_ed25519_signing_key(&seed_a).await.unwrap();
        let h_b = custody.import_ed25519_signing_key(&seed_b).await.unwrap();

        assert_ne!(
            h_a.id(),
            h_b.id(),
            "distinct seeds must produce distinct handles"
        );

        let map = custody.handle_map.lock().await;
        assert_eq!(
            map.entries.len(),
            2,
            "distinct seeds must produce two handle map entries"
        );
        drop(map);
    }

    /// Two concurrent imports of the same seed must dedup correctly:
    /// both calls return the same handle and the handle map ends up
    /// with exactly one entry. Without holding `handle_map` across the
    /// scan-and-insert path, both tasks could observe a non-matching
    /// snapshot and both append, yielding two parallel encrypted
    /// entries pointing at the same private key.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn import_ed25519_signing_key_concurrent_dedups_correctly() {
        use std::sync::Arc;

        let dir = TempDir::new().unwrap();
        let custody = Arc::new(make_custody(&dir, "concurrent-dedup-passphrase"));

        // A fixed all-zero seed is used purely to deterministically
        // exercise the concurrent same-content code path of
        // `import_ed25519_signing_key`'s dedup logic — two tasks
        // import IDENTICAL bytes simultaneously and must collapse to
        // a single content-keyed entry. This test does NOT mirror
        // `migrate_identity`'s probe behaviour: that probe draws
        // OS-CSPRNG bytes precisely so it cannot alias any
        // pre-existing entry. The fixed seed here is a test
        // affordance, not a representation of any production caller.
        let seed = Zeroizing::new([0u8; 32]);

        let custody_a = Arc::clone(&custody);
        let seed_a = seed.clone();
        let task_a =
            tokio::spawn(
                async move { custody_a.import_ed25519_signing_key(&seed_a).await.unwrap() },
            );

        let custody_b = Arc::clone(&custody);
        let seed_b = seed.clone();
        let task_b =
            tokio::spawn(
                async move { custody_b.import_ed25519_signing_key(&seed_b).await.unwrap() },
            );

        let h_a = task_a.await.unwrap();
        let h_b = task_b.await.unwrap();

        assert_eq!(
            h_a.id(),
            h_b.id(),
            "concurrent imports of the same seed must return the same handle"
        );

        let map = custody.handle_map.lock().await;
        assert_eq!(
            map.entries.len(),
            1,
            "concurrent dedup must not produce parallel handle map entries"
        );
        drop(map);

        // File-level check: exactly one entry persisted.
        let bytes = std::fs::read(&custody.file.path).unwrap();
        let count = u32::from_le_bytes(bytes[ENTRY_COUNT_OFFSET..HEADER_SIZE].try_into().unwrap());
        assert_eq!(
            count, 1,
            "concurrent dedup must not append a parallel encrypted entry"
        );
    }

    /// Appends one Ed25519 identity entry to `custody`'s key file without
    /// taking either write lock, which is what lets a test stand in for a
    /// second custody object mid-write while that test holds the advisory lock
    /// itself. Every custody write path would block on that lock instead.
    /// Mirrors what `append_entry_holding_the_write_locks` writes for an
    /// import, byte for byte: import's dedup scan considers identity entries
    /// only.
    fn append_ed25519_entry_bypassing_the_locks(
        custody: &FileKeyCustody,
        seed: &Zeroizing<[u8; KEY_LEN]>,
    ) {
        let mut data = std::fs::read(&custody.file.path).unwrap();
        verify_file(&data, &custody.file.mac_key).unwrap();

        let current_count =
            u32::from_le_bytes(data[ENTRY_COUNT_OFFSET..HEADER_SIZE].try_into().unwrap());
        let entry_id = generate_unique_entry_id(&data).unwrap();
        let (nonce, ciphertext) = custody
            .file
            .encrypt_key(seed, StoredKeyType::Ed25519, KeyRole::Identity, &entry_id)
            .unwrap();

        data.push(StoredKeyType::Ed25519.to_byte());
        data.push(KeyRole::Identity.to_byte());
        data.extend_from_slice(&entry_id);
        data.extend_from_slice(&nonce);
        data.extend_from_slice(&ciphertext);
        data[ENTRY_COUNT_OFFSET..HEADER_SIZE].copy_from_slice(&(current_count + 1).to_le_bytes());

        seal_file_mac(&custody.file.mac_key, &mut data).unwrap();
        atomic_write(&custody.file.path, &data).unwrap();
    }

    /// `import_ed25519_signing_key` reads the key file under the same advisory
    /// lock it writes under, so a key another writer stored while this import
    /// waited is a key this import finds rather than a key it stores a second
    /// time.
    ///
    /// §17.8 of `.docs/specs/17-persistence-and-storage.md` requires that lock
    /// "from the read that starts a read-modify-write of a key file through the
    /// write that ends that sequence", and states that an in-process mutex does
    /// not satisfy it. Key import is such a sequence: its dedup scan reads the
    /// file, and its append writes the file.
    ///
    /// This test holds the advisory lock while the import runs, which is what a
    /// second custody object over one `$HOME/.scp/keys.bin` holds mid-write —
    /// the arrangement the Python bridge produces, because each identity it
    /// creates constructs a fresh `FileKeyCustody` over that one path. It then stores
    /// the very seed the import is about to store, and releases the lock.
    ///
    /// Reading before taking the lock instead makes the import scan an empty
    /// file, miss, wait, and append: the file ends up holding two entries
    /// wrapping one private key, and `destroy_key` on either handle leaves the
    /// other entry — that private key, still encrypted — on disk. Moving the
    /// two lock acquisitions in `import_ed25519_signing_key` below its
    /// `read_file` call turns the entry-count assertion below red.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn import_scans_the_key_file_under_the_advisory_lock() {
        use std::sync::Arc;

        let dir = TempDir::new().unwrap();
        let path = dir.path().join("keys.scp");

        let importer = Arc::new(
            FileKeyCustody::open(&path, "pw", tokio::runtime::Handle::current())
                .await
                .unwrap(),
        );
        let other_writer = FileKeyCustody::open(&path, "pw", tokio::runtime::Handle::current())
            .await
            .unwrap();

        let seed = Zeroizing::new([7u8; KEY_LEN]);
        let expected_public = SigningKey::from_bytes(&seed).verifying_key().to_bytes();

        // Stand in for a second custody object that is mid-write: hold the
        // advisory lock this import has to wait on.
        let held = lock_key_file_for_write(&path).unwrap();

        let import_custody = Arc::clone(&importer);
        let import_seed = seed.clone();
        let import = tokio::spawn(async move {
            import_custody
                .import_ed25519_signing_key(&import_seed)
                .await
                .unwrap()
        });

        // Long enough for the spawned import to reach whichever point it blocks
        // at, on any runner.
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        assert!(
            !import.is_finished(),
            "an import must wait for the advisory lock rather than write beside its holder"
        );

        // What that second custody object writes before it releases the lock.
        append_ed25519_entry_bypassing_the_locks(&other_writer, &seed);
        drop(held);

        let handle = import.await.unwrap();

        let bytes = std::fs::read(&path).unwrap();
        let count = u32::from_le_bytes(bytes[ENTRY_COUNT_OFFSET..HEADER_SIZE].try_into().unwrap());
        assert_eq!(
            count, 1,
            "an import that scanned the file under the lock must find the entry another writer \
             stored, rather than append a second entry wrapping the same private key"
        );

        assert_eq!(
            importer.public_key(&handle).await.unwrap().as_bytes(),
            expected_public,
            "the handle an import returned must name the key it was asked to store"
        );
    }

    /// Concurrent `generate_keypair` ↔ `destroy_key` MUST NOT corrupt the
    /// handle map. `generate_keypair` holds `handle_map` across its whole
    /// append-and-insert path, so no reader observes a handle this object has
    /// not recorded yet, and the identifier `append_entry` returns names the
    /// entry it wrote for that entry's whole life. The test pre-creates a
    /// victim key, races a `generate_keypair` against `destroy_key` on the
    /// victim, and asserts that the handle `generate_keypair` returned reads
    /// back its own key.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn generate_keypair_concurrent_destroy_does_not_corrupt_handle_map() {
        use std::sync::Arc;

        let dir = TempDir::new().unwrap();
        let custody = Arc::new(make_custody(&dir, "concurrent-gen-destroy-passphrase"));

        // Pre-populate the file with enough entries that the victim
        // we destroy isn't always the trailing entry. The bug pattern
        // (index shift after destroy) only manifests when there are
        // entries *after* the destroyed one.
        let mut handles: Vec<KeyHandle> = Vec::new();
        for _ in 0..4 {
            handles.push(custody.generate_keypair(KeyType::Ed25519).await.unwrap());
        }
        // Destroy the middle entry — index shift is most visible here.
        let victim = handles.remove(1);

        let custody_gen = Arc::clone(&custody);
        let task_gen = tokio::spawn(async move {
            custody_gen
                .generate_keypair(KeyType::Ed25519)
                .await
                .unwrap()
        });

        let custody_destroy = Arc::clone(&custody);
        let task_destroy = tokio::spawn(async move {
            custody_destroy.destroy_key(&victim).await.unwrap();
        });

        let new_handle = task_gen.await.unwrap();
        task_destroy.await.unwrap();

        // The new handle MUST decrypt cleanly: it names the identifier
        // `append_entry` drew for the entry it wrote, and the concurrent
        // `destroy_key` removed another entry.
        let _public = custody
            .public_key(&new_handle)
            .await
            .expect("new handle must decrypt cleanly after concurrent destroy");
        // And `sign` MUST succeed — confirms the recovered key
        // material is a valid Ed25519 signing key.
        let _sig = custody
            .sign(&new_handle, b"concurrent-test")
            .await
            .expect("new handle must sign after concurrent destroy");

        // Every other pre-existing handle MUST still decrypt cleanly. The
        // destroy moved two entries down one position each, and no handle
        // names a position.
        for h in &handles {
            let _ = custody
                .public_key(h)
                .await
                .expect("pre-existing handles must decrypt after concurrent generate/destroy");
        }

        // Handle map invariant: every handle names an entry the file still
        // holds. A stale insert would leave an identifier no entry carries,
        // which `decrypt_entry` rejects above.
        let map = custody.handle_map.lock().await;
        let bytes = std::fs::read(&custody.file.path).unwrap();
        for (id, entry) in &map.entries {
            assert!(
                find_entry_index(&bytes, &entry.entry_id).is_some(),
                "handle {id} names an entry identifier the file no longer holds"
            );
        }
    }
    // -----------------------------------------------------------------------
    // Two custody objects over one key file (§17.8 of
    // `.docs/specs/17-persistence-and-storage.md`, "One writer at a time").
    // -----------------------------------------------------------------------

    /// Eight `FileKeyCustody` objects over one path each generate one key at
    /// once, and the file ends up holding all eight distinct keys.
    ///
    /// This is the end state the advisory lock exists to produce: eight
    /// appends, eight surviving entries, eight distinct keys, and eight handles
    /// that each read back their own. It does not decide whether
    /// `append_entry` takes that lock, because the interleaving it would
    /// otherwise hit is a few syscalls wide and does not reproduce on every
    /// run. `append_entry_waits_for_a_lock_another_writer_holds` is the
    /// assertion that fails when the lock leaves `append_entry`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn eight_custody_objects_over_one_file_keep_all_eight_keys() {
        use std::sync::Arc;

        const WRITERS: usize = 8;

        let dir = TempDir::new().unwrap();
        let path = dir.path().join("keys.scp");

        // Construct the file once, so no constructor races another constructor
        // and every object below opens the same existing header.
        drop(
            FileKeyCustody::open(&path, "pw", tokio::runtime::Handle::current())
                .await
                .unwrap(),
        );

        let mut tasks = Vec::with_capacity(WRITERS);
        for _ in 0..WRITERS {
            let custody = Arc::new(
                FileKeyCustody::open(&path, "pw", tokio::runtime::Handle::current())
                    .await
                    .unwrap(),
            );
            tasks.push(tokio::spawn(async move {
                let handle = custody.generate_keypair(KeyType::Ed25519).await.unwrap();
                let public = custody.public_key(&handle).await.unwrap();
                public.as_bytes().to_vec()
            }));
        }

        let mut public_keys = Vec::with_capacity(WRITERS);
        for task in tasks {
            public_keys.push(task.await.unwrap());
        }

        let bytes = std::fs::read(&path).unwrap();
        let on_disk_count =
            u32::from_le_bytes(bytes[ENTRY_COUNT_OFFSET..HEADER_SIZE].try_into().unwrap()) as usize;
        assert_eq!(
            on_disk_count, WRITERS,
            "every generated key must reach disk: {on_disk_count} of {WRITERS} entries survived"
        );
        assert_eq!(
            bytes.len(),
            HEADER_SIZE + WRITERS * ENTRY_SIZE,
            "the file length must match the entry count it declares"
        );

        public_keys.sort_unstable();
        public_keys.dedup();
        assert_eq!(
            public_keys.len(),
            WRITERS,
            "each caller must hold its own key, not a key another caller wrote"
        );

        // Reopening reads all eight entries back, which proves each entry
        // decrypts under its own identifier.
        let reopened = FileKeyCustody::open(&path, "pw", tokio::runtime::Handle::current())
            .await
            .unwrap();
        let mut reread = Vec::with_capacity(WRITERS);
        for handle in handles_of(&reopened).await {
            let public = reopened.public_key(&handle).await.unwrap();
            reread.push(public.as_bytes().to_vec());
        }
        reread.sort_unstable();
        assert_eq!(
            public_keys, reread,
            "reopening must recover the same eight keys"
        );
    }

    /// A second custody object over one key file appends without discarding the
    /// entry a first object wrote, and both objects' handles keep working.
    #[tokio::test]
    async fn a_second_custody_object_appends_without_dropping_the_first_key() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("keys.scp");

        let first = FileKeyCustody::open(&path, "pw", tokio::runtime::Handle::current())
            .await
            .unwrap();
        let first_handle = first.generate_keypair(KeyType::Ed25519).await.unwrap();
        let first_public = first.public_key(&first_handle).await.unwrap();

        let second = FileKeyCustody::open(&path, "pw", tokio::runtime::Handle::current())
            .await
            .unwrap();
        let second_handle = second.generate_keypair(KeyType::Ed25519).await.unwrap();
        let second_public = second.public_key(&second_handle).await.unwrap();

        assert_ne!(
            first_public.as_bytes(),
            second_public.as_bytes(),
            "two objects must hold two keys, not one key twice"
        );
        assert_eq!(
            first.public_key(&first_handle).await.unwrap().as_bytes(),
            first_public.as_bytes(),
            "the first object's key must survive the second object's append"
        );
    }

    /// `create_file_exclusive` reports `false` for a path that already holds a
    /// file, and leaves that file's bytes as they were.
    ///
    /// §17.8 of `.docs/specs/17-persistence-and-storage.md`, under "Creation
    /// and versions", requires an exclusive create. A create that truncates or
    /// replaces an existing file instead destroys every key that file holds.
    #[test]
    fn create_file_exclusive_refuses_an_existing_file_and_keeps_its_bytes() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("keys.scp");
        std::fs::write(&path, b"bytes another creator wrote").unwrap();

        assert!(
            !create_file_exclusive(&path).unwrap(),
            "an exclusive create must report that the file already existed"
        );
        assert_eq!(
            std::fs::read(&path).unwrap(),
            b"bytes another creator wrote",
            "an exclusive create must leave an existing file's bytes untouched"
        );
        assert!(
            create_file_exclusive(&dir.path().join("fresh.scp")).unwrap(),
            "an exclusive create must report that it created a fresh path"
        );
    }

    /// Four constructors that start on one fresh path at once end up sharing
    /// one key file, and every key each of them generates survives a reopen.
    ///
    /// A constructor that tests `path.exists()` and then writes a header lets
    /// all four pass that test before any of them finishes its Argon2id
    /// derivation. Each then writes a header under its own salt, the last
    /// rename wins, and the other three objects hold wrapping keys that the
    /// surviving header does not derive, so a reopen cannot decrypt the
    /// entries they wrote. An exclusive create lets one constructor win and
    /// makes the other three open the file it wrote.
    #[test]
    fn constructors_racing_on_a_fresh_path_share_one_file_and_keep_every_key() {
        use std::sync::{Arc, Barrier};

        const CONSTRUCTORS: usize = 4;

        let dir = TempDir::new().unwrap();
        let path = Arc::new(dir.path().join("keys.scp"));
        let barrier = Arc::new(Barrier::new(CONSTRUCTORS));

        // Every thread starts before any is joined, so all four reach the
        // barrier together.
        let mut threads = Vec::with_capacity(CONSTRUCTORS);
        for _ in 0..CONSTRUCTORS {
            let path = Arc::clone(&path);
            let barrier = Arc::clone(&barrier);
            threads.push(std::thread::spawn(move || {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                barrier.wait();
                let custody =
                    FileKeyCustody::open_blocking(&path, "pw", runtime.handle().clone()).unwrap();
                runtime.block_on(async {
                    let handle = custody.generate_keypair(KeyType::Ed25519).await.unwrap();
                    custody
                        .public_key(&handle)
                        .await
                        .unwrap()
                        .as_bytes()
                        .to_vec()
                })
            }));
        }

        let mut public_keys: Vec<Vec<u8>> =
            threads.into_iter().map(|t| t.join().unwrap()).collect();
        public_keys.sort_unstable();

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let reopened =
            FileKeyCustody::open_blocking(&path, "pw", runtime.handle().clone()).unwrap();
        let mut reread: Vec<Vec<u8>> = runtime.block_on(async {
            let mut keys = Vec::with_capacity(CONSTRUCTORS);
            for handle in handles_of(&reopened).await {
                let public = reopened
                    .public_key(&handle)
                    .await
                    .expect("a reopen must decrypt every key each racing constructor wrote");
                keys.push(public.as_bytes().to_vec());
            }
            keys
        });
        reread.sort_unstable();

        assert_eq!(
            public_keys, reread,
            "a reopen must recover the key every racing constructor generated"
        );
    }

    /// Names the key file a child process appends to when
    /// [`two_processes_appending_to_one_key_file_lose_no_entry`] spawns it.
    const CROSS_PROCESS_KEY_PATH_ENV: &str = "SCP_FILE_CUSTODY_TEST_CROSS_PROCESS_KEY_PATH";

    /// How many keys each of the two processes in
    /// [`two_processes_appending_to_one_key_file_lose_no_entry`] appends.
    const CROSS_PROCESS_APPENDS: usize = 40;

    /// The file a child process creates once it has opened its custody object.
    fn cross_process_ready_path(key_path: &Path) -> PathBuf {
        let mut name = key_path.as_os_str().to_os_string();
        name.push(".child-ready");
        PathBuf::from(name)
    }

    /// The file a parent process creates to start both processes appending.
    fn cross_process_go_path(key_path: &Path) -> PathBuf {
        let mut name = key_path.as_os_str().to_os_string();
        name.push(".go");
        PathBuf::from(name)
    }

    /// Polls until `path` exists, and panics after `limit`.
    fn wait_for_file(path: &Path, limit: std::time::Duration) {
        let deadline = std::time::Instant::now() + limit;
        while !path.exists() {
            assert!(
                std::time::Instant::now() < deadline,
                "{} did not appear within {} ms",
                path.display(),
                limit.as_millis()
            );
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }

    /// The child half of
    /// [`two_processes_appending_to_one_key_file_lose_no_entry`]: opens the key
    /// file that test names, signals that it is ready, waits for the parent's
    /// start signal, and appends [`CROSS_PROCESS_APPENDS`] keys.
    ///
    /// A plain test run skips it, and a run of ignored tests finds no key path
    /// in its environment and returns at once.
    #[test]
    #[ignore = "runs only as the child process of two_processes_appending_to_one_key_file_lose_no_entry"]
    fn cross_process_append_child() {
        let Some(key_path) = std::env::var_os(CROSS_PROCESS_KEY_PATH_ENV) else {
            return;
        };
        let key_path = PathBuf::from(key_path);

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let custody =
            FileKeyCustody::open_blocking(&key_path, "pw", runtime.handle().clone()).unwrap();
        std::fs::write(cross_process_ready_path(&key_path), b"").unwrap();
        wait_for_file(
            &cross_process_go_path(&key_path),
            std::time::Duration::from_secs(60),
        );

        runtime.block_on(async {
            for _ in 0..CROSS_PROCESS_APPENDS {
                custody.generate_keypair(KeyType::Ed25519).await.unwrap();
            }
        });
    }

    /// Two processes that append to one key file at once lose no entry.
    ///
    /// This test re-runs its own test binary as a child process that executes
    /// [`cross_process_append_child`], and both processes then append
    /// [`CROSS_PROCESS_APPENDS`] keys. §17.8 of
    /// `.docs/specs/17-persistence-and-storage.md`, under "One writer at a
    /// time", requires a lock that excludes another process. With only an
    /// in-process mutex, both processes read one entry count, each append at
    /// that count, and the later rename replaces the earlier write, so the
    /// file ends up holding fewer entries than the two processes generated.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn two_processes_appending_to_one_key_file_lose_no_entry() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("keys.scp");
        let custody = FileKeyCustody::open(&path, "pw", tokio::runtime::Handle::current())
            .await
            .unwrap();

        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "file::tests::cross_process_append_child",
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(CROSS_PROCESS_KEY_PATH_ENV, &path)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();

        let ready = cross_process_ready_path(&path);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        while !ready.exists() {
            if let Some(status) = child.try_wait().unwrap() {
                let output = child.wait_with_output().unwrap();
                panic!(
                    "the child process exited with {status} before it opened the key file: {}",
                    String::from_utf8_lossy(&output.stderr)
                );
            }
            assert!(
                std::time::Instant::now() < deadline,
                "the child process did not open the key file within 60 s"
            );
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        std::fs::write(cross_process_go_path(&path), b"").unwrap();

        for _ in 0..CROSS_PROCESS_APPENDS {
            custody.generate_keypair(KeyType::Ed25519).await.unwrap();
        }

        let output = tokio::task::spawn_blocking(move || child.wait_with_output())
            .await
            .unwrap()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success(),
            "the child process failed: {stdout}{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            stdout.contains("1 passed"),
            "the child process must run exactly one test, the appending child: {stdout}"
        );

        let bytes = std::fs::read(&path).unwrap();
        let on_disk_count =
            u32::from_le_bytes(bytes[ENTRY_COUNT_OFFSET..HEADER_SIZE].try_into().unwrap()) as usize;
        assert_eq!(
            on_disk_count,
            2 * CROSS_PROCESS_APPENDS,
            "every key both processes generated must reach disk"
        );

        let reopened = FileKeyCustody::open(&path, "pw", tokio::runtime::Handle::current())
            .await
            .unwrap();
        let mut public_keys = Vec::with_capacity(2 * CROSS_PROCESS_APPENDS);
        for handle in handles_of(&reopened).await {
            let public = reopened.public_key(&handle).await.unwrap();
            public_keys.push(public.as_bytes().to_vec());
        }
        public_keys.sort_unstable();
        public_keys.dedup();
        assert_eq!(
            public_keys.len(),
            2 * CROSS_PROCESS_APPENDS,
            "the file must hold every generated key once"
        );
    }

    // -----------------------------------------------------------------------
    // Per-entry binding (§17.8 of
    // `.docs/specs/17-persistence-and-storage.md`, "Per-entry binding").
    // -----------------------------------------------------------------------

    /// A handle whose entry a second custody object destroyed reports an error
    /// instead of signing with whichever key moved into that entry's position.
    ///
    /// Object `a` records (Ed25519, entry 0) and (MLKEM1024-P384, entry 1).
    /// Object `b` destroys entry 0, which moves the KEM seed to position 0 and
    /// re-seals a valid file HMAC under the same passphrase. Object `a`'s
    /// handle names the identifier of the entry `b` removed, so both calls
    /// below report that the file holds no such entry. A handle bound to a
    /// position instead reads the KEM seed sitting at position 0, and
    /// `SigningKey::from_bytes` accepts any 32 bytes, so it returns an Ed25519
    /// signature computed from a KEM seed.
    #[tokio::test]
    async fn a_handle_over_a_destroyed_entry_fails_instead_of_signing() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("keys.scp");

        let a = FileKeyCustody::open(&path, "pw", tokio::runtime::Handle::current())
            .await
            .unwrap();
        let ed = a.generate_keypair(KeyType::Ed25519).await.unwrap();
        a.generate_keypair(KeyType::HpkeMlKem1024P384)
            .await
            .unwrap();

        // `b` loads the same two entries, and derives the same handle ids from
        // their identifiers, so `ed` names entry 0 in `b` too.
        let b = FileKeyCustody::open(&path, "pw", tokio::runtime::Handle::current())
            .await
            .unwrap();
        b.destroy_key(&ed).await.unwrap();

        let sign_error = a
            .sign(&ed, b"payload")
            .await
            .expect_err("signing an entry another object destroyed must fail");
        match sign_error {
            PlatformError::CustodyError(msg) => assert!(
                msg.contains("holds no entry with the identifier"),
                "the error must name the missing entry: {msg}"
            ),
            other => panic!("expected CustodyError, got {other:?}"),
        }

        let public_key_error = a
            .public_key(&ed)
            .await
            .expect_err("reading a public key from a destroyed entry must fail");
        assert!(matches!(public_key_error, PlatformError::CustodyError(_)));
    }

    /// A writer who flips an entry's `key_type` byte and re-seals the file HMAC
    /// gets an error that names the stored type and the expected type.
    ///
    /// The AEAD rejects this entry too, because `encrypt_key` bound the type
    /// byte the writer replaced. The comparison in `decrypt_entry` runs first
    /// so an operator reads which two types disagree instead of reading
    /// "decryption failed (wrong passphrase?)", which sends that operator after
    /// a passphrase that is correct. §17.8 of
    /// `.docs/specs/17-persistence-and-storage.md` requires the comparison
    /// under "Per-entry binding".
    #[tokio::test]
    async fn a_flipped_key_type_byte_names_both_types_rather_than_a_decrypt_failure() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("keys.scp");

        let custody = FileKeyCustody::open(&path, "pw", tokio::runtime::Handle::current())
            .await
            .unwrap();
        let ed = custody.generate_keypair(KeyType::Ed25519).await.unwrap();

        let mut data = custody.file.read_file().unwrap();
        data[HEADER_SIZE] = KEY_TYPE_HPKE_MLKEM1024_P384;
        seal_file_mac(&custody.file.mac_key, &mut data).unwrap();
        atomic_write(&path, &data).unwrap();

        // The file passes its HMAC check, so the per-entry rules are the only
        // thing left to reject it.
        assert!(custody.file.read_file().is_ok());

        let error = custody
            .sign(&ed, b"payload")
            .await
            .expect_err("an entry whose type byte changed must not sign");
        match error {
            PlatformError::CustodyError(msg) => assert!(
                msg.contains("HpkeMlKem1024P384") && msg.contains("Ed25519"),
                "the error must name both the stored type and the expected type: {msg}"
            ),
            other => panic!("expected CustodyError, got {other:?}"),
        }
    }

    /// A writer who flips an Ed25519 entry's `key_type` byte to MLKEM1024-P384
    /// and re-seals the file HMAC cannot use that seed as a KEM seed through a
    /// custody object that reopens the file.
    ///
    /// A reopened custody builds its handle map from the stored type byte, so
    /// the handle's expected type and the stored type both read MLKEM1024-P384
    /// and the comparison in `decrypt_entry` passes. The associated data
    /// `encrypt_key` bound is the only check left: the entry was sealed under
    /// the Ed25519 type, so the AEAD rejects it. Passing a type-independent
    /// value to `entry_aad` at both call sites makes `decapsulate` and
    /// `public_key` here succeed with the Ed25519 seed used as a KEM seed.
    #[tokio::test]
    async fn a_flipped_key_type_byte_fails_the_aead_check_after_a_reopen() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("keys.scp");

        let custody = FileKeyCustody::open(&path, "pw", tokio::runtime::Handle::current())
            .await
            .unwrap();
        let handle = custody.generate_keypair(KeyType::Ed25519).await.unwrap();

        let mut data = custody.file.read_file().unwrap();
        data[HEADER_SIZE] = KEY_TYPE_HPKE_MLKEM1024_P384;
        seal_file_mac(&custody.file.mac_key, &mut data).unwrap();
        atomic_write(&path, &data).unwrap();
        drop(custody);

        let reopened = FileKeyCustody::open(&path, "pw", tokio::runtime::Handle::current())
            .await
            .expect("a re-sealed file passes its HMAC check, so the reopen succeeds");

        // A valid enc, so an unmutated build could not fail on the enc
        // instead of on the AEAD.
        let recipient = MlKem1024P384PrivateKey::generate().unwrap().public_key();
        let (enc, _) = scp_crypto::mlkem1024p384::encapsulate(&recipient).unwrap();
        // `KemSharedSecret` prints nothing, so the success arm names no bytes.
        let Err(decapsulate_error) = reopened.decapsulate(&handle, enc.as_bytes()).await else {
            panic!("an Ed25519 seed relabelled MLKEM1024-P384 must not decapsulate");
        };
        let public_key_error = reopened
            .public_key(&handle)
            .await
            .expect_err("an Ed25519 seed relabelled MLKEM1024-P384 must not yield a KEM key");
        for error in [decapsulate_error, public_key_error] {
            match error {
                PlatformError::CustodyError(msg) => assert!(
                    msg.contains("decryption failed"),
                    "the AEAD must reject the relabelled entry: {msg}"
                ),
                other => panic!("expected the AEAD's CustodyError, got {other:?}"),
            }
        }
    }

    /// `FileKeyCustody` holds no key-event key (§17.8, "No root member in a
    /// key file"): `generate_key_event_keypair`, `sign_change` and
    /// `sign_probe` each return the typed refusal, the mint writes no entry,
    /// and an entry whose type byte is rewritten to the retired `0x05` or
    /// the never-held `0x08`, with the file HMAC re-sealed, fails the reopen.
    #[tokio::test]
    async fn key_events_are_refused() {
        use scp_kel::KeyEventSigner as _;

        let dir = TempDir::new().unwrap();
        let path = dir.path().join("keys.scp");
        let custody = FileKeyCustody::open(&path, "pw", tokio::runtime::Handle::current())
            .await
            .unwrap();
        assert!(matches!(
            custody.generate_key_event_keypair().await,
            Err(PlatformError::Unsupported(KEY_EVENT_REFUSAL))
        ));
        assert!(matches!(
            custody.generate_keypair(KeyType::CompositeKeyEvent).await,
            Err(PlatformError::WrongKeyType {
                actual: KeyType::CompositeKeyEvent,
                ..
            })
        ));
        let handle = custody
            .generate_keypair(KeyType::CompositeSigning)
            .await
            .unwrap();
        let mut data = custody.file.read_file().unwrap();
        assert_eq!(
            data.len(),
            HEADER_SIZE + ENTRY_SIZE,
            "the refused mints wrote no entry"
        );

        let change = scp_testing::conformance::key_custody::inception_change().unwrap();
        assert!(matches!(
            custody
                .sign_change(&handle, &change, scp_crypto::SignatureContext::Root)
                .await,
            Err(scp_kel::KeyEventSignError::Unsupported(KEY_EVENT_REFUSAL))
        ));
        let probe = scp_kel::CustodyProbe::fresh().unwrap();
        assert!(matches!(
            custody.sign_probe(&handle, &probe).await,
            Err(scp_kel::KeyEventSignError::Unsupported(KEY_EVENT_REFUSAL))
        ));
        let mac_key = custody.file.mac_key.clone();
        drop(custody);

        for retired in [0x05, 0x08] {
            data[HEADER_SIZE] = retired;
            let mut mutated = data.clone();
            seal_file_mac(&mac_key, &mut mutated).unwrap();
            let other = dir.path().join(format!("keys-{retired}.scp"));
            atomic_write(&other, &mutated).unwrap();
            match FileKeyCustody::open(&other, "pw", tokio::runtime::Handle::current()).await {
                Err(PlatformError::CustodyError(msg)) => {
                    assert!(msg.contains("unknown key type byte"), "{msg}");
                }
                other => panic!("byte {retired:#04x}: expected CustodyError, got {other:?}"),
            }
        }
    }

    /// §17.8 retires type byte `0x04`, the HPKE P-256 type: a file whose
    /// entry carries it, with the file HMAC re-sealed so only the type-byte
    /// check is left, fails the reopen with the unknown-type error and never
    /// loads the entry as another type.
    #[tokio::test]
    async fn an_entry_of_the_retired_hpke_p256_byte_0x04_fails_the_reopen() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("keys.scp");
        let custody = FileKeyCustody::open(&path, "pw", tokio::runtime::Handle::current())
            .await
            .unwrap();
        custody
            .generate_keypair(KeyType::HpkeMlKem1024P384)
            .await
            .unwrap();
        let mut data = custody.file.read_file().unwrap();
        let mac_key = custody.file.mac_key.clone();
        drop(custody);

        data[HEADER_SIZE] = 0x04;
        seal_file_mac(&mac_key, &mut data).unwrap();
        atomic_write(&path, &data).unwrap();
        match FileKeyCustody::open(&path, "pw", tokio::runtime::Handle::current()).await {
            Err(PlatformError::CustodyError(msg)) => {
                assert!(msg.contains("unknown key type byte: 0x04"), "{msg}");
            }
            other => panic!("expected CustodyError, got {other:?}"),
        }
    }

    /// A writer who moves one entry's ciphertext behind another entry's
    /// identifier, and re-seals the file HMAC under the passphrase-derived MAC
    /// key, produces entries the AEAD rejects.
    ///
    /// The file HMAC cannot catch this rewrite, because the writer recomputes
    /// it — which is exactly what every legitimate `append_entry` and
    /// `destroy_key` does. The associated data `encrypt_key` binds catches it:
    /// each ciphertext committed to the identifier it was written behind.
    /// Removing the `Payload` from `encrypt_key` and `decrypt_entry` makes this
    /// `sign` call return a signature under the other entry's key.
    #[tokio::test]
    async fn a_ciphertext_moved_behind_another_identifier_fails_its_aead_check() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("keys.scp");

        let custody = FileKeyCustody::open(&path, "pw", tokio::runtime::Handle::current())
            .await
            .unwrap();
        let first = custody.generate_keypair(KeyType::Ed25519).await.unwrap();
        let second = custody.generate_keypair(KeyType::Ed25519).await.unwrap();
        let first_public = custody.public_key(&first).await.unwrap();
        let second_public = custody.public_key(&second).await.unwrap();
        assert_ne!(
            first_public.as_bytes(),
            second_public.as_bytes(),
            "this test needs two distinct keys for the swap to be observable"
        );

        // Swap the two entries' nonces and ciphertexts, and leave each key type
        // byte and each identifier where it sits, so both handles still find
        // the identifiers they name.
        let mut data = custody.file.read_file().unwrap();
        let first_sealed = HEADER_SIZE + ENTRY_NONCE_IN_ENTRY;
        let second_sealed = HEADER_SIZE + ENTRY_SIZE + ENTRY_NONCE_IN_ENTRY;
        let sealed_len = ENTRY_SIZE - ENTRY_NONCE_IN_ENTRY;
        let first_bytes = data[first_sealed..first_sealed + sealed_len].to_vec();
        let second_bytes = data[second_sealed..second_sealed + sealed_len].to_vec();
        data[first_sealed..first_sealed + sealed_len].copy_from_slice(&second_bytes);
        data[second_sealed..second_sealed + sealed_len].copy_from_slice(&first_bytes);
        seal_file_mac(&custody.file.mac_key, &mut data).unwrap();
        atomic_write(&path, &data).unwrap();

        // The file now passes `verify_file`, so only the per-entry binding is
        // left to reject it.
        assert!(
            custody.file.read_file().is_ok(),
            "a re-sealed file must pass its HMAC check, which is what makes this test \
             exercise the AEAD binding rather than the HMAC"
        );

        let error = custody
            .sign(&first, b"payload")
            .await
            .expect_err("a ciphertext moved behind another identifier must not decrypt");
        match error {
            PlatformError::CustodyError(msg) => assert!(
                msg.contains("decryption failed"),
                "the AEAD must reject a relocated ciphertext: {msg}"
            ),
            other => panic!("expected CustodyError, got {other:?}"),
        }
    }

    /// Reordering two whole entry blocks changes which key each handle reads
    /// not at all, because a handle names an identifier that travels with its
    /// entry.
    ///
    /// A key file compacts on every `destroy_key`, so entries move by design.
    /// This assertion states the property that makes that safe.
    #[tokio::test]
    async fn reordering_two_whole_entries_leaves_both_handles_on_their_own_keys() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("keys.scp");

        let custody = FileKeyCustody::open(&path, "pw", tokio::runtime::Handle::current())
            .await
            .unwrap();
        let first = custody.generate_keypair(KeyType::Ed25519).await.unwrap();
        let second = custody.generate_keypair(KeyType::Ed25519).await.unwrap();
        let first_public = custody.public_key(&first).await.unwrap();
        let second_public = custody.public_key(&second).await.unwrap();

        let mut data = custody.file.read_file().unwrap();
        let first_start = HEADER_SIZE;
        let second_start = HEADER_SIZE + ENTRY_SIZE;
        let first_entry = data[first_start..first_start + ENTRY_SIZE].to_vec();
        let second_entry = data[second_start..second_start + ENTRY_SIZE].to_vec();
        data[first_start..first_start + ENTRY_SIZE].copy_from_slice(&second_entry);
        data[second_start..second_start + ENTRY_SIZE].copy_from_slice(&first_entry);
        seal_file_mac(&custody.file.mac_key, &mut data).unwrap();
        atomic_write(&path, &data).unwrap();

        assert_eq!(
            custody.public_key(&first).await.unwrap().as_bytes(),
            first_public.as_bytes(),
            "the first handle must read its own key after its entry moved"
        );
        assert_eq!(
            custody.public_key(&second).await.unwrap().as_bytes(),
            second_public.as_bytes(),
            "the second handle must read its own key after its entry moved"
        );
    }

    /// `destroy_key` copies every entry it moves byte for byte, and the handles
    /// naming those entries keep working.
    ///
    /// `encrypt_key` binds an entry's identifier and no position, so a moved
    /// entry needs no new ciphertext. Re-encrypting one instead would hand a
    /// stale handle from a second custody object a ciphertext that decrypts
    /// under the position that handle recorded, which is the read this format
    /// exists to refuse.
    #[tokio::test]
    async fn destroy_key_copies_the_entries_it_moves_verbatim() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("keys.scp");

        let custody = FileKeyCustody::open(&path, "pw", tokio::runtime::Handle::current())
            .await
            .unwrap();
        let first = custody.generate_keypair(KeyType::Ed25519).await.unwrap();
        let victim = custody.generate_keypair(KeyType::Ed25519).await.unwrap();
        let third = custody.generate_keypair(KeyType::Ed25519).await.unwrap();
        let fourth = custody
            .generate_keypair(KeyType::HpkeMlKem1024P384)
            .await
            .unwrap();

        let first_public = custody.public_key(&first).await.unwrap();
        let third_public = custody.public_key(&third).await.unwrap();
        let fourth_public = custody.public_key(&fourth).await.unwrap();
        let before = std::fs::read(&path).unwrap();

        custody.destroy_key(&victim).await.unwrap();

        assert_eq!(
            custody.public_key(&first).await.unwrap().as_bytes(),
            first_public.as_bytes(),
            "an entry that kept its position must keep its key"
        );
        assert_eq!(
            custody.public_key(&third).await.unwrap().as_bytes(),
            third_public.as_bytes(),
            "an entry that moved down one position must still decrypt to the same key"
        );
        assert_eq!(
            custody.public_key(&fourth).await.unwrap().as_bytes(),
            fourth_public.as_bytes(),
            "a moved MLKEM1024-P384 entry must still decrypt to the same key"
        );
        custody
            .sign(&third, b"payload")
            .await
            .expect("a moved Ed25519 entry must still sign");
        let fourth_recipient =
            scp_crypto::mlkem1024p384::MlKem1024P384PublicKey::from_bytes(fourth_public.as_bytes())
                .unwrap();
        let (enc, sent) = scp_crypto::mlkem1024p384::encapsulate(&fourth_recipient).unwrap();
        let opened = custody
            .decapsulate(&fourth, enc.as_bytes())
            .await
            .expect("a moved MLKEM1024-P384 entry must still decapsulate");
        assert_eq!(opened.as_bytes(), sent.as_bytes());

        // Every surviving entry carries the bytes it carried before, at
        // whatever position it now sits.
        let after = std::fs::read(&path).unwrap();
        assert_eq!(
            after.len(),
            HEADER_SIZE + 3 * ENTRY_SIZE,
            "destroying one of four entries must leave three"
        );
        assert_eq!(
            &after[HEADER_SIZE..HEADER_SIZE + ENTRY_SIZE],
            &before[HEADER_SIZE..HEADER_SIZE + ENTRY_SIZE],
            "an entry that kept its position must keep its bytes"
        );
        for (moved_from, moved_to) in [(2usize, 1usize), (3, 2)] {
            let from = HEADER_SIZE + moved_from * ENTRY_SIZE;
            let to = HEADER_SIZE + moved_to * ENTRY_SIZE;
            assert_eq!(
                &after[to..to + ENTRY_SIZE],
                &before[from..from + ENTRY_SIZE],
                "the entry at position {moved_from} must reach position {moved_to} unchanged"
            );
        }
    }

    /// A handle a second custody object minted keeps reading its own key after
    /// the first object destroys an entry that sits ahead of it.
    ///
    /// Object `a` writes four Ed25519 keys, so the file holds four entries of
    /// one key type. Object `b` opens that file and mints handles 1 through 4
    /// for positions 0 through 3. `a` then destroys the key at position 1,
    /// which moves the other two entries down one position each. Under a handle
    /// bound to a position, `b`'s third handle reads the fourth key, `b`'s
    /// fourth handle reads past the end of the file, and the stored key-type
    /// byte reports nothing, because every entry here holds an Ed25519 key.
    #[tokio::test]
    async fn a_second_objects_handles_keep_their_own_keys_after_a_destroy_shifts_entries() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("keys.scp");

        let a = FileKeyCustody::open(&path, "pw", tokio::runtime::Handle::current())
            .await
            .unwrap();
        let mut a_handles = Vec::new();
        let mut publics = Vec::new();
        for _ in 0..4 {
            let handle = a.generate_keypair(KeyType::Ed25519).await.unwrap();
            publics.push(a.public_key(&handle).await.unwrap().as_bytes().to_vec());
            a_handles.push(handle);
        }

        // `b` loads the same four entries and derives the same four handle ids
        // from their identifiers.
        let b = FileKeyCustody::open(&path, "pw", tokio::runtime::Handle::current())
            .await
            .unwrap();
        let before = std::fs::read(&path).unwrap();

        a.destroy_key(&a_handles[1]).await.unwrap();

        // The rewrite really did move two entries down one position each, so
        // positions 2 and 3, where `b` read the third and fourth keys, now hold
        // other bytes. Every assertion below rests on that.
        let after = std::fs::read(&path).unwrap();
        assert_eq!(
            after.len(),
            HEADER_SIZE + 3 * ENTRY_SIZE,
            "destroying one of four entries must leave three"
        );
        assert_eq!(
            &after[HEADER_SIZE + ENTRY_SIZE..HEADER_SIZE + 2 * ENTRY_SIZE],
            &before[HEADER_SIZE + 2 * ENTRY_SIZE..HEADER_SIZE + 3 * ENTRY_SIZE],
            "the third key must now sit at position 1"
        );

        assert_eq!(
            b.public_key(&a_handles[0]).await.unwrap().as_bytes(),
            publics[0].as_slice(),
            "the entry ahead of the destroyed one must keep serving its handle"
        );
        let destroyed = b
            .public_key(&a_handles[1])
            .await
            .expect_err("the handle naming the destroyed entry must fail");
        match destroyed {
            PlatformError::CustodyError(msg) => assert!(
                msg.contains("holds no entry with the identifier"),
                "the error must name the missing entry: {msg}"
            ),
            other => panic!("expected CustodyError, got {other:?}"),
        }
        assert_eq!(
            b.public_key(&a_handles[2]).await.unwrap().as_bytes(),
            publics[2].as_slice(),
            "the third handle must read the third key, not the key that moved into position 2"
        );
        assert_eq!(
            b.public_key(&a_handles[3]).await.unwrap().as_bytes(),
            publics[3].as_slice(),
            "the fourth handle must read the fourth key at its new position"
        );

        // Signing goes through the same lookup, so assert it recovers the same
        // key rather than only that it succeeds.
        let signature = b.sign(&a_handles[2], b"payload").await.unwrap();
        let verifying_key =
            VerifyingKey::from_bytes(&publics[2].as_slice().try_into().unwrap()).unwrap();
        let signature_bytes: [u8; 64] = signature.as_bytes().try_into().unwrap();
        ed25519_dalek::Verifier::verify(
            &verifying_key,
            b"payload",
            &ed25519_dalek::Signature::from_bytes(&signature_bytes),
        )
        .expect("the third handle must sign under the third key");
    }

    /// `destroy_key` removes the key its handle names, and removes no other
    /// key, after a second custody object rewrote the file and refilled the
    /// position that handle was minted against.
    ///
    /// Object `b` destroys the entry at position 0, which moves `a`'s second
    /// key down to position 0, and then writes a new key at position 1. Object
    /// `a`'s handle for its second key still records position 1. Under a handle
    /// bound to a position, `a`'s destroy passes its bounds check, because the
    /// file holds two entries again, and it removes `b`'s freshly written key
    /// while reporting success.
    #[tokio::test]
    async fn destroy_key_removes_only_the_key_its_handle_names_after_a_refill() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("keys.scp");

        let a = FileKeyCustody::open(&path, "pw", tokio::runtime::Handle::current())
            .await
            .unwrap();
        let a_first = a.generate_keypair(KeyType::Ed25519).await.unwrap();
        let a_second = a.generate_keypair(KeyType::Ed25519).await.unwrap();
        let a_second_public = a.public_key(&a_second).await.unwrap();

        // `b` loads both entries under the same handle ids, destroys the first,
        // and writes a third key into the position that rewrite freed.
        let b = FileKeyCustody::open(&path, "pw", tokio::runtime::Handle::current())
            .await
            .unwrap();
        b.destroy_key(&a_first).await.unwrap();
        let b_fresh = b.generate_keypair(KeyType::Ed25519).await.unwrap();
        let b_fresh_public = b.public_key(&b_fresh).await.unwrap();

        // The file holds two entries again, so a bounds check on the position
        // `a`'s handle recorded passes, and only the identifier lookup
        // separates `a`'s key from the key `b` just wrote.
        assert_eq!(
            std::fs::read(&path).unwrap().len(),
            HEADER_SIZE + 2 * ENTRY_SIZE,
            "the second object's append must refill the position its destroy freed"
        );

        a.destroy_key(&a_second)
            .await
            .expect("destroying a key that moved to another position must succeed");

        assert_eq!(
            b.public_key(&b_fresh).await.unwrap().as_bytes(),
            b_fresh_public.as_bytes(),
            "the key the second object wrote must survive the first object's destroy"
        );
        assert_ne!(
            b_fresh_public.as_bytes(),
            a_second_public.as_bytes(),
            "this test needs two distinct keys for the destroy to be observable"
        );
        assert!(
            a.public_key(&a_second).await.is_err(),
            "the destroyed handle must stop reading a key"
        );

        let bytes = std::fs::read(&path).unwrap();
        assert_eq!(
            bytes.len(),
            HEADER_SIZE + ENTRY_SIZE,
            "one key must remain on disk"
        );
    }

    /// Type byte 0x02 named the retired X25519 key type. No key type takes it,
    /// so an entry carrying it is refused before any decryption.
    #[test]
    fn the_retired_type_byte_is_refused() {
        match StoredKeyType::from_byte(0x02) {
            Err(PlatformError::CustodyError(msg)) => {
                assert!(msg.contains("unknown key type byte: 0x02"), "{msg}");
            }
            other => panic!("expected CustodyError, got {other:?}"),
        }
    }

    /// `entry_aad` gives every (`key_type`, `role`, `entry_id`) triple its own
    /// 18-byte encoding, so no two entries share associated data.
    #[test]
    fn entry_aad_separates_every_type_and_identifier_pair() {
        let mut seen = std::collections::HashSet::new();
        for key_type in [
            StoredKeyType::Ed25519,
            StoredKeyType::CompositeSigning,
            StoredKeyType::HpkeMlKem1024P384,
        ] {
            for role in [KeyRole::Operational, KeyRole::Identity] {
                for index in 0..64u8 {
                    let entry_id = [index; ENTRY_ID_LEN];
                    assert!(
                        seen.insert(entry_aad(key_type, role, &entry_id)),
                        "associated data repeated for {key_type:?} {role:?} at identifier {index}"
                    );
                }
            }
        }
        assert_eq!(seen.len(), 3 * 2 * 64);
    }

    /// `generate_unique_entry_id` never returns an identifier the file already
    /// holds, which is what makes "one identifier names at most one entry" hold
    /// by construction rather than by probability.
    #[tokio::test]
    async fn every_entry_in_one_file_carries_its_own_identifier() {
        let dir = TempDir::new().unwrap();
        let custody = make_custody(&dir, "unique-identifier-passphrase");

        for _ in 0..8 {
            custody.generate_keypair(KeyType::Ed25519).await.unwrap();
        }

        let bytes = std::fs::read(&custody.file.path).unwrap();
        let entry_count =
            u32::from_le_bytes(bytes[ENTRY_COUNT_OFFSET..HEADER_SIZE].try_into().unwrap()) as usize;
        assert_eq!(entry_count, 8);

        let mut seen = std::collections::HashSet::new();
        for index in 0..entry_count {
            assert!(
                seen.insert(read_entry_id(&bytes, index)),
                "entry {index} repeats an identifier another entry already carries"
            );
        }
    }

    /// The lock file sits beside the key file and carries the key file's name
    /// with `.lock` appended, so `atomic_write`'s `{name}.{32 hex}.tmp`
    /// temporary never collides with it.
    #[test]
    fn the_lock_file_sits_beside_the_key_file() {
        let path = Path::new("/tmp/scp-lock-name-test/keys.bin");
        assert_eq!(
            lock_file_path(path),
            PathBuf::from("/tmp/scp-lock-name-test/keys.bin.lock")
        );
    }
    /// A second caller of `lock_key_file_for_write` waits while a first holds
    /// that lock.
    ///
    /// Two `FileKeyCustody` objects hold two `file_write_lock` mutexes, so this
    /// advisory lock is the only thing that makes them take turns. Replacing
    /// the `ExclusiveFileLock::try_acquire` loop with a call that returns
    /// immediately makes
    /// the second thread set its flag inside the wait below, which fails this
    /// assertion.
    #[test]
    fn a_second_writer_waits_for_the_key_file_lock() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        let dir = TempDir::new().unwrap();
        let path = dir.path().join("keys.scp");

        let held = lock_key_file_for_write(&path).unwrap();

        let acquired = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&acquired);
        let waiter_path = path;
        let waiter = std::thread::spawn(move || {
            let _second = lock_key_file_for_write(&waiter_path).unwrap();
            flag.store(true, Ordering::SeqCst);
        });

        std::thread::sleep(std::time::Duration::from_millis(300));
        assert!(
            !acquired.load(Ordering::SeqCst),
            "a second writer must wait while a first holds the key-file lock"
        );

        drop(held);
        waiter.join().unwrap();
        assert!(
            acquired.load(Ordering::SeqCst),
            "releasing the lock must let the waiting writer through"
        );
    }

    /// A writer whose lock another holder keeps past the wait bound gets an
    /// error instead of waiting forever.
    ///
    /// Replacing the bounded `try_acquire` loop with the blocking
    /// `File::lock` makes the second call below never return
    /// while the first guard is held, so the receive times out and this test
    /// fails.
    #[test]
    fn a_writer_gives_up_when_another_holder_keeps_the_key_file_lock() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("keys.scp");

        let held = lock_key_file_for_write(&path).unwrap();

        let (tx, rx) = std::sync::mpsc::channel();
        let waiter_path = path.clone();
        std::thread::spawn(move || {
            let result =
                lock_key_file_for_write_within(&waiter_path, std::time::Duration::from_millis(200));
            let _ = tx.send(result.map(|_| ()));
        });

        let result = rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("a contended lock must return within its wait bound, not block forever");
        match result {
            Err(PlatformError::CustodyError(message)) => assert!(
                message.contains("held the key-file lock"),
                "unexpected error: {message}"
            ),
            other => panic!("expected a CustodyError for a contended lock, got {other:?}"),
        }

        drop(held);
        lock_key_file_for_write_within(&path, std::time::Duration::from_millis(200))
            .expect("the lock must be free once its holder releases it");
    }

    /// `append_entry` waits for the key-file lock rather than reading and
    /// writing beside whoever holds it.
    ///
    /// The test takes that lock directly, then starts one `generate_keypair`
    /// and checks that it has not finished 300 ms later. Deleting the
    /// `lock_key_file_for_write` call from `append_entry` lets that call finish
    /// in milliseconds, which fails this assertion.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn append_entry_waits_for_a_lock_another_writer_holds() {
        use std::sync::Arc;

        let dir = TempDir::new().unwrap();
        let path = dir.path().join("keys.scp");
        let custody = Arc::new(
            FileKeyCustody::open(&path, "pw", tokio::runtime::Handle::current())
                .await
                .unwrap(),
        );

        let held = lock_key_file_for_write(&path).unwrap();

        let appending = Arc::clone(&custody);
        let task = tokio::spawn(async move { appending.generate_keypair(KeyType::Ed25519).await });

        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        assert!(
            !task.is_finished(),
            "generate_keypair must wait for the key-file lock another writer holds"
        );

        drop(held);
        let handle = task.await.unwrap().unwrap();
        custody
            .public_key(&handle)
            .await
            .expect("the key written after the lock was released must read back");
    }

    /// `destroy_key` waits for the key-file lock the same way `append_entry`
    /// does, so its rewrite never replaces an entry another writer appended
    /// between its own read and its own write.
    ///
    /// Deleting the `lock_key_file_for_write` call from `destroy_key` lets the
    /// call below finish while this test holds that lock, which fails this
    /// assertion.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn destroy_key_waits_for_a_lock_another_writer_holds() {
        use std::sync::Arc;

        let dir = TempDir::new().unwrap();
        let path = dir.path().join("keys.scp");
        let custody = Arc::new(
            FileKeyCustody::open(&path, "pw", tokio::runtime::Handle::current())
                .await
                .unwrap(),
        );
        let victim = custody.generate_keypair(KeyType::Ed25519).await.unwrap();

        let held = lock_key_file_for_write(&path).unwrap();

        let destroying = Arc::clone(&custody);
        let task = tokio::spawn(async move { destroying.destroy_key(&victim).await });

        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        assert!(
            !task.is_finished(),
            "destroy_key must wait for the key-file lock another writer holds"
        );

        drop(held);
        task.await
            .unwrap()
            .expect("destroy_key must succeed once the lock is free");
    }

    /// Every key operation runs its file work on the blocking pool of the
    /// runtime custody was opened with, so none of it runs on the thread that
    /// polls the operation's future.
    ///
    /// Each operation runs under
    /// [`crate::testing::blocking_pool::drive_while_the_blocking_pool_is_held`]:
    /// with the pool's only thread held, an operation that hands its work to
    /// the pool cannot finish, and one that runs it inline finishes on its
    /// first poll. Reverting `with_key_file` or `mint_with_key_file` to run
    /// `work` inline, or any one operation to lock the handle map and read the
    /// file itself, fails that operation's assertion. Each operation must also
    /// succeed once the pool is released, which shows it reached the file.
    #[test]
    fn every_key_operation_runs_on_the_blocking_pool() {
        use crate::testing::blocking_pool::{
            blocking_pool_of_one, drive_while_the_blocking_pool_is_held,
        };

        let dir = TempDir::new().unwrap();
        let path = dir.path().join("keys.scp");
        let runtime = blocking_pool_of_one().unwrap();
        runtime.block_on(async {
            let custody = FileKeyCustody::open(&path, "pw", tokio::runtime::Handle::current())
                .await
                .unwrap();
            let identity = custody.generate_identity_keypair().await.unwrap();
            let victim = custody.generate_keypair(KeyType::Ed25519).await.unwrap();
            let seed = Zeroizing::new([7u8; KEY_LEN]);

            macro_rules! assert_on_pool {
                ($name:literal, $call:expr) => {{
                    let outcome = drive_while_the_blocking_pool_is_held($call, || ())
                        .await
                        .unwrap();
                    assert!(
                        !outcome.finished_while_held,
                        "{} ran its key-file work on the thread polling it",
                        $name
                    );
                    outcome.output.expect($name)
                }};
            }

            let generated = assert_on_pool!(
                "generate_keypair",
                custody.generate_keypair(KeyType::Ed25519)
            );
            assert_on_pool!(
                "import_ed25519_signing_key",
                custody.import_ed25519_signing_key(&seed)
            );
            assert_on_pool!("public_key", custody.public_key(&generated));
            assert_on_pool!("sign", custody.sign(&generated, b"message"));
            let composite = assert_on_pool!(
                "generate_keypair",
                custody.generate_keypair(KeyType::CompositeSigning)
            );
            assert_on_pool!(
                "sign_composite",
                custody.sign_composite(
                    &composite,
                    b"message",
                    scp_crypto::SignatureContext::Active
                )
            );
            assert_on_pool!(
                "derive_pseudonym",
                custody.derive_pseudonym(&identity, b"ctx")
            );
            assert_on_pool!("destroy_key", custody.destroy_key(&victim));
        });
    }

    /// An open runs on the blocking pool, so an open waiting on a path
    /// another process reserved leaves the polling thread free.
    ///
    /// A zero-byte file at the path makes the open poll for up to 10 s while
    /// the process that reserved it finishes writing. With the pool's only
    /// thread held, the open cannot start; the observer then writes a header
    /// of an unknown format version over the reservation, so the open, once
    /// released, reads that header and fails at once. Reverting `open` to call
    /// `open_blocking` inline makes it finish on its first poll, after the full
    /// 10 s wait, with the "is empty" error, and fails `finished_while_held`.
    #[test]
    fn an_open_waiting_on_a_reserved_path_runs_on_the_blocking_pool() {
        use crate::testing::blocking_pool::{
            blocking_pool_of_one, drive_while_the_blocking_pool_is_held,
        };

        let dir = TempDir::new().unwrap();
        let path = dir.path().join("keys.scp");
        std::fs::write(&path, b"").unwrap();

        let runtime = blocking_pool_of_one().unwrap();
        let outcome = runtime
            .block_on(drive_while_the_blocking_pool_is_held(
                FileKeyCustody::open(&path, "pw", runtime.handle().clone()),
                || std::fs::write(&path, [FORMAT_VERSION.wrapping_add(1)]).unwrap(),
            ))
            .unwrap();
        assert!(
            !outcome.finished_while_held,
            "the open ran on the thread polling it"
        );
        match outcome.output {
            Err(PlatformError::CustodyError(msg)) => assert!(
                msg.contains("unsupported key file version"),
                "the open must read the header written while the pool was held: {msg}"
            ),
            other => panic!("expected the version refusal, got {other:?}"),
        }
    }

    /// Starts `call`, polls it exactly once so it takes the handle-map lock
    /// and hands its work to the blocking pool, and drops it.
    async fn start_and_drop<F: Future>(call: F) {
        let mut call = std::pin::pin!(call);
        // `timeout` polls its future before it checks its deadline, so a zero
        // timeout polls `call` exactly once.
        assert!(
            tokio::time::timeout(std::time::Duration::ZERO, &mut call)
                .await
                .is_err(),
            "the call must still be waiting for the key-file lock this test holds"
        );
    }

    /// A caller that drops a `generate_keypair` future leaves no key behind:
    /// the entry the blocking task wrote is removed from the file and from the
    /// handle map, because its handle never reached anyone who could use or
    /// destroy it.
    ///
    /// The test holds the key-file lock so the write cannot finish, polls a
    /// generate once (the blocking task is then queued with the handle-map
    /// lock), drops it, and releases the lock. The task writes its entry and
    /// the undo removes it under the same handle-map lock, so a later
    /// `handle_map.lock()` returns only after both. Deleting the undo from
    /// `UndeliveredKey`'s `Drop` leaves one entry in both places and fails
    /// both assertions.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_dropped_generate_leaves_no_key_in_the_file_or_the_handle_map() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("keys.scp");
        let custody = FileKeyCustody::open(&path, "pw", tokio::runtime::Handle::current())
            .await
            .unwrap();

        let held = lock_key_file_for_write(&path).unwrap();
        start_and_drop(custody.generate_keypair(KeyType::Ed25519)).await;
        drop(held);

        assert!(
            handles_of(&custody).await.is_empty(),
            "a dropped generate must leave no handle"
        );
        let reopened = FileKeyCustody::open(&path, "pw", tokio::runtime::Handle::current())
            .await
            .unwrap();
        assert!(
            handles_of(&reopened).await.is_empty(),
            "a dropped generate must leave no entry in the file"
        );
    }

    /// A dropped import of a key the file already holds removes nothing: that
    /// import wrote nothing, and the entry belongs to the earlier import whose
    /// caller holds its handle.
    ///
    /// Marking a deduplicated import as `written` makes the undo destroy that
    /// earlier entry, which fails the `public_key` read below.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_dropped_import_of_a_held_key_keeps_the_key() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("keys.scp");
        let custody = FileKeyCustody::open(&path, "pw", tokio::runtime::Handle::current())
            .await
            .unwrap();
        let seed = Zeroizing::new([9u8; KEY_LEN]);
        let imported = custody.import_ed25519_signing_key(&seed).await.unwrap();

        let held = lock_key_file_for_write(&path).unwrap();
        start_and_drop(custody.import_ed25519_signing_key(&seed)).await;
        drop(held);

        assert_eq!(handles_of(&custody).await, vec![imported]);
        custody
            .public_key(&imported)
            .await
            .expect("the key the first import stored must survive a dropped duplicate import");
    }

    /// An import whose handle never reached its caller keeps the key-file
    /// lock until its entry is removed again, so a second custody object over
    /// the same file cannot deduplicate to that entry in between and hand its
    /// own caller a handle that the removal then empties.
    ///
    /// Releasing the key-file lock when the import's blocking work returns
    /// lets the zero-wait lock below succeed, and fails this test.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_undone_import_keeps_a_key_another_object_handed_out() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("keys.scp");
        let runtime = tokio::runtime::Handle::current();
        let first = FileKeyCustody::open(&path, "pw", runtime.clone())
            .await
            .unwrap();
        let second = Arc::new(FileKeyCustody::open(&path, "pw", runtime).await.unwrap());
        let seed = Zeroizing::new([5u8; KEY_LEN]);

        let undone_seed = seed.clone();
        let undelivered = first
            .mint_undelivered(move |file, map| file.import_ed25519_locked(map, &undone_seed))
            .await
            .unwrap();
        assert!(
            lock_key_file_for_write_within(&path, std::time::Duration::ZERO).is_err(),
            "an undelivered import must hold the key-file lock until its entry is removed"
        );

        let importer = {
            let second = Arc::clone(&second);
            let seed = seed.clone();
            tokio::spawn(async move { second.import_ed25519_signing_key(&seed).await })
        };
        drop(undelivered);
        let handle = importer.await.unwrap().unwrap();

        second
            .sign(&handle, b"still stored")
            .await
            .expect("the second object's handle must still name a stored key");
        assert_eq!(handles_of(&first).await, [] as [KeyHandle; 0]);
        let reopened = FileKeyCustody::open(&path, "pw", tokio::runtime::Handle::current())
            .await
            .unwrap();
        assert_eq!(handles_of(&reopened).await, vec![handle]);
    }

    /// Stands a directory at `path` in place of the key file, so every read of
    /// that file fails, and returns where the file was moved.
    fn hide_key_file(path: &Path) -> PathBuf {
        let aside = path.with_extension("aside");
        std::fs::rename(path, &aside).unwrap();
        std::fs::create_dir(path).unwrap();
        aside
    }

    /// Undoes [`hide_key_file`].
    fn restore_key_file(path: &Path, aside: &Path) {
        std::fs::remove_dir(path).unwrap();
        std::fs::rename(aside, path).unwrap();
    }

    /// A generated key whose removal failed is removed by the next operation
    /// on the same custody object, so the file keeps no key whose handle
    /// reached nobody.
    ///
    /// The removal fails because a directory stands at the key file's path
    /// while it runs. Without the retry the orphan stays in the handle map and
    /// in the file, and both final assertions fail.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_failed_removal_of_an_undelivered_generated_key_is_retried() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("keys.scp");
        let custody = FileKeyCustody::open(&path, "pw", tokio::runtime::Handle::current())
            .await
            .unwrap();
        let kept = custody.generate_keypair(KeyType::Ed25519).await.unwrap();

        let undelivered = custody
            .mint_undelivered(|file, map| {
                file.generate_locked(map, KeyType::Ed25519, KeyRole::Operational)
            })
            .await
            .unwrap();
        let orphan = KeyHandle::new(undelivered.handle.id());
        let aside = hide_key_file(&path);
        drop(undelivered);
        assert!(
            handles_of(&custody).await.contains(&orphan),
            "the removal must have failed while the key file was hidden"
        );
        restore_key_file(&path, &aside);

        custody.public_key(&kept).await.unwrap();
        assert_eq!(handles_of(&custody).await, vec![kept]);
        let reopened = FileKeyCustody::open(&path, "pw", tokio::runtime::Handle::current())
            .await
            .unwrap();
        assert_eq!(handles_of(&reopened).await, vec![kept]);
    }

    /// An imported key whose removal failed is never removed later: once the
    /// key-file lock drops, another object may hand out that entry. Its
    /// importer still holds the seed, and importing it again returns the
    /// entry's handle, which `destroy_key` removes.
    ///
    /// Retrying the removal of an imported key, as a generated one is retried,
    /// removes the entry at the `public_key` call and fails the re-import
    /// assertion.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_failed_removal_of_an_undelivered_import_is_left_to_its_seed() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("keys.scp");
        let custody = FileKeyCustody::open(&path, "pw", tokio::runtime::Handle::current())
            .await
            .unwrap();
        let kept = custody.generate_keypair(KeyType::Ed25519).await.unwrap();
        let seed = Zeroizing::new([6u8; KEY_LEN]);

        let undone_seed = seed.clone();
        let undelivered = custody
            .mint_undelivered(move |file, map| file.import_ed25519_locked(map, &undone_seed))
            .await
            .unwrap();
        let imported = KeyHandle::new(undelivered.handle.id());
        let aside = hide_key_file(&path);
        drop(undelivered);
        assert!(handles_of(&custody).await.contains(&imported));
        restore_key_file(&path, &aside);

        custody.public_key(&kept).await.unwrap();
        let reimported = custody.import_ed25519_signing_key(&seed).await.unwrap();
        assert_eq!(
            reimported, imported,
            "importing the seed again must return the entry the failed removal left"
        );
        custody.destroy_key(&reimported).await.unwrap();
        assert_eq!(handles_of(&custody).await, vec![kept]);
    }

    /// Leaves `custody` holding a generated key whose removal failed, with
    /// its key file back in place, and returns that key's handle.
    async fn orphan_a_generated_key(custody: &FileKeyCustody, path: &Path) -> KeyHandle {
        let undelivered = custody
            .mint_undelivered(|file, map| {
                file.generate_locked(map, KeyType::Ed25519, KeyRole::Operational)
            })
            .await
            .unwrap();
        let orphan = KeyHandle::new(undelivered.handle.id());
        let aside = hide_key_file(path);
        drop(undelivered);
        assert!(
            custody
                .handle_map
                .lock()
                .await
                .unremoved
                .contains(&orphan.id()),
            "the removal must have failed while the key file was hidden"
        );
        restore_key_file(path, &aside);
        orphan
    }

    /// The retry of a failed removal waits for a key-file lock that another
    /// custody object over the same file holds, as every writer does, and
    /// removes the orphan once that lock is released.
    ///
    /// The second object's undelivered mint holds the key-file lock while the
    /// first object's operation runs. That operation must still be waiting
    /// after one second, far inside `KEY_FILE_LOCK_WAIT`, and once the lock is
    /// released its retry must remove the orphan. The second has no part in
    /// the waiting operation's correctness: it only gives a retry that does
    /// not wait time to return. A retry that takes the key-file lock without
    /// waiting returns within that second and fails the first assertion.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_retry_waits_for_a_key_file_lock_another_object_holds() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("keys.scp");
        let runtime = tokio::runtime::Handle::current();
        let first = Arc::new(
            FileKeyCustody::open(&path, "pw", runtime.clone())
                .await
                .unwrap(),
        );
        let kept = first.generate_keypair(KeyType::Ed25519).await.unwrap();
        orphan_a_generated_key(&first, &path).await;
        let second = FileKeyCustody::open(&path, "pw", runtime).await.unwrap();

        let mut operation = None;
        let delivered = {
            let holding = second
                .mint_undelivered(|file, map| {
                    file.generate_locked(map, KeyType::Ed25519, KeyRole::Operational)
                })
                .await
                .unwrap();
            let first = Arc::clone(&first);
            let waiting =
                operation.insert(tokio::spawn(async move { first.public_key(&kept).await }));
            assert!(
                tokio::time::timeout(std::time::Duration::from_secs(1), waiting)
                    .await
                    .is_err(),
                "the operation must wait for the key-file lock the second object holds"
            );
            holding.deliver()
        };
        operation.unwrap().await.unwrap().unwrap();

        assert_eq!(handles_of(&first).await, vec![kept]);
        let reopened = FileKeyCustody::open(&path, "pw", tokio::runtime::Handle::current())
            .await
            .unwrap();
        let mut expected = vec![kept, delivered];
        expected.sort_unstable_by_key(KeyHandle::id);
        let mut found = handles_of(&reopened).await;
        found.sort_unstable_by_key(KeyHandle::id);
        assert_eq!(found, expected);
    }

    /// A retry whose orphan the key file no longer holds drops the id and its
    /// handle instead of retrying it on every later operation.
    ///
    /// The key file is put back as it was before the orphan was written.
    /// Treating that absence as a failed removal keeps the id in
    /// `unremoved` and the orphan's handle in the map, and fails both
    /// assertions.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_retry_forgets_an_orphan_the_key_file_no_longer_holds() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("keys.scp");
        let custody = FileKeyCustody::open(&path, "pw", tokio::runtime::Handle::current())
            .await
            .unwrap();
        let kept = custody.generate_keypair(KeyType::Ed25519).await.unwrap();
        let before_the_orphan = std::fs::read(&path).unwrap();
        orphan_a_generated_key(&custody, &path).await;
        std::fs::write(&path, &before_the_orphan).unwrap();

        custody.public_key(&kept).await.unwrap();
        let map = custody.handle_map.lock().await;
        assert!(map.unremoved.is_empty(), "the retry must forget the id");
        assert_eq!(
            map.entries.keys().copied().collect::<Vec<_>>(),
            vec![kept.id()]
        );
    }

    /// What [`KeyFileLockProbe`] saw when it was woken.
    #[derive(Debug, Clone, Copy)]
    struct ProbeReading {
        /// Whether the key-file lock was free.
        key_file_lock_free: bool,
        /// Whether the wake ran while the test's release call was running.
        inside_the_release: bool,
        /// The thread the wake ran on.
        thread: std::thread::ThreadId,
    }

    /// A waker that, when the handle-map lock's release wakes it, records
    /// whether the key-file lock at `path` is free at that instant.
    ///
    /// tokio's mutex calls a waiter's waker inline, on the thread that drops
    /// the guard and inside that drop, so this probe runs between the
    /// release of the handle-map lock and whatever drops after it. The test
    /// sets `releasing` around a synchronous release, and the probe records
    /// it with the thread it ran on, so a wake that tokio defers past that
    /// release, or hands to another thread, fails the test instead of reading
    /// a key-file lock that every field has already released.
    struct KeyFileLockProbe {
        path: PathBuf,
        releasing: std::sync::atomic::AtomicBool,
        reading: StdMutex<Option<ProbeReading>>,
    }

    impl std::task::Wake for KeyFileLockProbe {
        fn wake(self: Arc<Self>) {
            self.wake_by_ref();
        }

        fn wake_by_ref(self: &Arc<Self>) {
            let reading = ProbeReading {
                key_file_lock_free: lock_key_file_for_write_within(
                    &self.path,
                    std::time::Duration::ZERO,
                )
                .is_ok(),
                inside_the_release: self.releasing.load(std::sync::atomic::Ordering::SeqCst),
                thread: std::thread::current().id(),
            };
            self.reading.lock().unwrap().get_or_insert(reading);
        }
    }

    /// Queues a waiter on `custody`'s handle-map lock, which `undelivered`
    /// holds, passes `undelivered` to `release`, which must release that lock
    /// on the calling thread before it returns, and returns whether the
    /// key-file lock at `path` was free when that release woke the waiter,
    /// with what `release` returned.
    ///
    /// # Panics
    ///
    /// When the wake did not run inside `release` on the calling thread.
    async fn key_file_lock_free_when_the_handle_map_is_released<T>(
        custody: &FileKeyCustody,
        path: &Path,
        undelivered: UndeliveredKey,
        release: impl FnOnce(UndeliveredKey) -> T,
    ) -> (bool, T) {
        use std::sync::atomic::Ordering;

        let probe = Arc::new(KeyFileLockProbe {
            path: path.to_path_buf(),
            releasing: std::sync::atomic::AtomicBool::new(false),
            reading: StdMutex::new(None),
        });
        let waker = std::task::Waker::from(Arc::clone(&probe));
        let mut waiting = std::pin::pin!(Arc::clone(&custody.handle_map).lock_owned());
        assert!(
            waiting
                .as_mut()
                .poll(&mut std::task::Context::from_waker(&waker))
                .is_pending(),
            "the undelivered key must hold the handle-map lock"
        );
        let releasing_thread = std::thread::current().id();
        probe.releasing.store(true, Ordering::SeqCst);
        let released = release(undelivered);
        probe.releasing.store(false, Ordering::SeqCst);
        drop(waiting.await);
        let reading = *probe.reading.lock().unwrap();
        let reading = reading.expect("the release must have woken the probe");
        assert!(
            reading.inside_the_release,
            "the probe must run inside the handle-map lock's release; a later wake reads \
             nothing about the order of the two releases"
        );
        assert_eq!(
            reading.thread, releasing_thread,
            "the probe must run on the releasing thread, where it can only run inside the \
             guard drop that wakes it; a wake handed to another thread can read the key-file \
             lock after that drop has finished"
        );
        (reading.key_file_lock_free, released)
    }

    /// The undo of a generated key whose removal failed releases the
    /// key-file lock before the handle-map lock, so the next operation on the
    /// same object never finds that lock held by this object's own undo.
    ///
    /// The release drops the undo on the test thread, so the probe's wake
    /// runs inside it; the production drop, which hands the undo to the
    /// blocking pool, is covered by
    /// `a_failed_removal_of_an_undelivered_generated_key_is_retried`.
    /// Releasing the handle-map lock first, as a `PendingUndo` whose field
    /// drop order alone releases both does, finds the key-file lock held here
    /// on every run.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_failed_undo_frees_the_key_file_lock_before_the_handle_map() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("keys.scp");
        let custody = FileKeyCustody::open(&path, "pw", tokio::runtime::Handle::current())
            .await
            .unwrap();
        let kept = custody.generate_keypair(KeyType::Ed25519).await.unwrap();

        let (free, (orphan, aside)) = key_file_lock_free_when_the_handle_map_is_released(
            &custody,
            &path,
            custody
                .mint_undelivered(|file, map| {
                    file.generate_locked(map, KeyType::Ed25519, KeyRole::Operational)
                })
                .await
                .unwrap(),
            |mut undelivered| {
                let orphan = KeyHandle::new(undelivered.handle.id());
                let aside = hide_key_file(&path);
                let undo = undelivered.undo.take();
                drop(undelivered);
                drop(undo);
                (orphan, aside)
            },
        )
        .await;
        assert!(
            free,
            "the undo must free the key-file lock before the handle-map lock"
        );
        assert!(
            handles_of(&custody).await.contains(&orphan),
            "the removal must have failed while the key file was hidden"
        );
        restore_key_file(&path, &aside);

        custody.public_key(&kept).await.unwrap();
        assert_eq!(handles_of(&custody).await, vec![kept]);
    }

    /// A delivered mint releases the key-file lock before the handle-map lock
    /// too, so an operation queued behind it can run its retry.
    ///
    /// Releasing the handle-map lock first finds the key-file lock held here
    /// on every run.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_delivered_mint_frees_the_key_file_lock_before_the_handle_map() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("keys.scp");
        let custody = FileKeyCustody::open(&path, "pw", tokio::runtime::Handle::current())
            .await
            .unwrap();

        let (free, delivered) = key_file_lock_free_when_the_handle_map_is_released(
            &custody,
            &path,
            custody
                .mint_undelivered(|file, map| {
                    file.generate_locked(map, KeyType::Ed25519, KeyRole::Operational)
                })
                .await
                .unwrap(),
            UndeliveredKey::deliver,
        )
        .await;
        assert!(
            free,
            "a delivered mint must free the key-file lock before the handle-map lock"
        );
        assert_eq!(handles_of(&custody).await, vec![delivered]);
    }

    /// Opening a key file removes the complete copy of it that a writer which
    /// crashed mid-write left beside it. Without the sweep in `open_blocking`
    /// the copy stays.
    #[tokio::test]
    async fn an_open_removes_a_crashed_writes_copy_of_the_key_file() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("keys.scp");
        let custody = FileKeyCustody::open(&path, "pw", tokio::runtime::Handle::current())
            .await
            .unwrap();
        custody.generate_keypair(KeyType::Ed25519).await.unwrap();
        drop(custody);
        let copy = dir.path().join(format!("keys.scp.{:032x}.tmp", 7_u128));
        std::fs::copy(&path, &copy).unwrap();

        FileKeyCustody::open(&path, "pw", tokio::runtime::Handle::current())
            .await
            .unwrap();
        assert!(!copy.exists(), "the open must remove the stale copy");
    }

    /// A composite signing key and an MLKEM1024-P384 key round-trip through a
    /// reopen under type bytes `0x07` and `0x06` (§17.8), and each refuses
    /// the other's operation with the wrong-key-type error.
    #[tokio::test]
    async fn composite_and_mlkem_keys_round_trip_with_type_bytes_7_and_6() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("keys.scp");
        let custody = FileKeyCustody::open(&path, "pass", tokio::runtime::Handle::current())
            .await
            .unwrap();
        let sign_handle = custody
            .generate_keypair(KeyType::CompositeSigning)
            .await
            .unwrap();
        let kem_handle = custody
            .generate_keypair(KeyType::HpkeMlKem1024P384)
            .await
            .unwrap();
        let sign_pub = custody.public_key(&sign_handle).await.unwrap();
        let kem_pub = custody.public_key(&kem_handle).await.unwrap();
        assert_eq!(
            sign_pub.as_bytes().len(),
            scp_crypto::composite::PUBLIC_KEY_LEN
        );
        assert_eq!(
            kem_pub.as_bytes().len(),
            scp_crypto::mlkem1024p384::PUBLIC_KEY_LEN
        );
        drop(custody);

        let data = std::fs::read(&path).unwrap();
        assert_eq!(data[HEADER_SIZE], KEY_TYPE_COMPOSITE_SIGNING);
        assert_eq!(data[HEADER_SIZE + ENTRY_SIZE], KEY_TYPE_HPKE_MLKEM1024_P384);
        assert_eq!(
            (KEY_TYPE_COMPOSITE_SIGNING, KEY_TYPE_HPKE_MLKEM1024_P384),
            (0x07, 0x06)
        );

        let custody = FileKeyCustody::open(&path, "pass", tokio::runtime::Handle::current())
            .await
            .unwrap();
        assert_eq!(custody.public_key(&sign_handle).await.unwrap(), sign_pub);
        assert_eq!(custody.public_key(&kem_handle).await.unwrap(), kem_pub);

        for i in 0..4u8 {
            let message = [i; 40];
            let sig = custody
                .sign_composite(&sign_handle, &message, SignatureContext::Active)
                .await
                .unwrap();
            verify_composite(&sign_pub, &message, SignatureContext::Active, &sig).unwrap();
        }

        let recipient =
            scp_crypto::mlkem1024p384::MlKem1024P384PublicKey::from_bytes(kem_pub.as_bytes())
                .unwrap();
        let (enc, sent) = scp_crypto::mlkem1024p384::encapsulate(&recipient).unwrap();
        let opened = custody
            .decapsulate(&kem_handle, enc.as_bytes())
            .await
            .unwrap();
        assert_eq!(opened.as_bytes(), sent.as_bytes());

        // Wrong-type use reports the handle's real type.
        assert!(matches!(
            custody.decapsulate(&sign_handle, enc.as_bytes()).await,
            Err(PlatformError::WrongKeyType {
                expected: KeyType::HpkeMlKem1024P384,
                actual: KeyType::CompositeSigning
            })
        ));
        assert!(matches!(
            custody
                .sign_composite(&kem_handle, &[0x22u8; 32], SignatureContext::Active)
                .await,
            Err(PlatformError::WrongKeyType {
                expected: KeyType::CompositeSigning,
                actual: KeyType::HpkeMlKem1024P384
            })
        ));
    }

    /// Every version byte other than `FORMAT_VERSION` is refused (§17.8).
    /// Each case is a real file holding a key, with only its version byte
    /// rewritten and its file HMAC recomputed, so the file's length and HMAC
    /// still verify and the version check is what refuses it.
    #[tokio::test]
    async fn a_key_file_with_another_version_byte_is_refused() {
        for version in [0x00u8, 0x01, 0x03, 0xFF] {
            let dir = TempDir::new().unwrap();
            let path = dir.path().join("keys.scp");
            let custody = FileKeyCustody::open(&path, "pass", tokio::runtime::Handle::current())
                .await
                .unwrap();
            custody.generate_keypair(KeyType::Ed25519).await.unwrap();
            drop(custody);
            tamper_and_reseal(&path, "pass", |data| {
                assert_eq!(data[0], FORMAT_VERSION);
                data[0] = version;
            });
            match FileKeyCustody::open(&path, "pass", tokio::runtime::Handle::current()).await {
                Err(PlatformError::CustodyError(m)) => {
                    assert!(m.contains("unsupported key file version"), "{m}");
                }
                Err(other) => {
                    panic!("version {version:#04x}: expected CustodyError, got {other:?}")
                }
                Ok(_) => panic!("version {version:#04x} must be refused"),
            }
        }
    }

    /// Rewrites the key file at `path` through `f` and recomputes its file
    /// HMAC under `passphrase`: a stand-in for an attacker who holds the
    /// passphrase, so a test can reach the checks behind the file HMAC.
    fn tamper_and_reseal(path: &Path, passphrase: &str, f: impl FnOnce(&mut Vec<u8>)) {
        let mut data = std::fs::read(path).unwrap();
        let salt = read_header_salt(&data).unwrap();
        let material = derive_material(passphrase, &salt).unwrap();
        f(&mut data);
        seal_file_mac(&material.mac_key, &mut data).unwrap();
        std::fs::write(path, &data).unwrap();
    }

    /// The role is persisted and authenticated. After a reopen the
    /// identity key derives and the operational Ed25519 key is refused by
    /// its role; the migrated-identity import is an identity. Rewriting the
    /// operational entry's role byte to identity fails its read: a custody
    /// object that minted the handle reports both roles, and a reopened one
    /// fails the AEAD (the role is associated data). An unknown role byte
    /// fails the open.
    #[tokio::test]
    async fn identity_role_persists_and_is_authenticated() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("keys.scp");
        let custody = FileKeyCustody::open(&path, "pass", tokio::runtime::Handle::current())
            .await
            .unwrap();
        let identity = custody.generate_identity_keypair().await.unwrap();
        let operational = custody.generate_keypair(KeyType::Ed25519).await.unwrap();
        let imported = custody
            .import_ed25519_signing_key(&Zeroizing::new([5u8; 32]))
            .await
            .unwrap();
        let first = custody.derive_pseudonym(&identity, b"ctx").await.unwrap();
        drop(custody);

        let custody = FileKeyCustody::open(&path, "pass", tokio::runtime::Handle::current())
            .await
            .unwrap();
        let again = custody.derive_pseudonym(&identity, b"ctx").await.unwrap();
        assert_eq!(first, again);
        custody
            .derive_rotatable_pseudonym(&imported, b"ctx", 1)
            .await
            .unwrap();
        for result in [
            custody.derive_pseudonym(&operational, b"ctx").await,
            custody
                .derive_rotatable_pseudonym(&operational, b"ctx", 1)
                .await,
        ] {
            assert!(
                matches!(result, Err(PlatformError::NotIdentityKey)),
                "{result:?}"
            );
        }
        // The operational key still signs: the refusal is its role.
        custody.sign(&operational, b"data").await.unwrap();

        tamper_and_reseal(&path, "pass", |data| {
            let role = HEADER_SIZE + ENTRY_SIZE + ENTRY_ROLE_IN_ENTRY;
            assert_eq!(data[role], KeyRole::Operational.to_byte());
            data[role] = KeyRole::Identity.to_byte();
        });
        // The object that recorded this entry as operational compares the
        // stored role byte before it decrypts, and names both roles.
        match custody.derive_pseudonym(&operational, b"ctx").await {
            Err(PlatformError::CustodyError(m)) => assert!(
                m.contains("Identity") && m.contains("Operational"),
                "the error must name the stored and the expected role: {m}"
            ),
            other => panic!("expected CustodyError naming both roles, got {other:?}"),
        }
        drop(custody);

        let custody = FileKeyCustody::open(&path, "pass", tokio::runtime::Handle::current())
            .await
            .unwrap();
        assert!(matches!(
            custody.derive_pseudonym(&operational, b"ctx").await,
            Err(PlatformError::CustodyError(_))
        ));
        drop(custody);

        tamper_and_reseal(&path, "pass", |data| {
            data[HEADER_SIZE + ENTRY_ROLE_IN_ENTRY] = 0x02;
        });
        assert_open_fails(&path);
    }

    /// `destroy_key` compares the stored role byte against the role the
    /// handle recorded, and refuses to destroy an entry whose role changed
    /// under the handle, the way it refuses one whose type changed.
    #[tokio::test]
    async fn destroy_key_refuses_an_entry_whose_role_changed_under_the_handle() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("keys.scp");
        let custody = FileKeyCustody::open(&path, "pass", tokio::runtime::Handle::current())
            .await
            .unwrap();
        let operational = custody.generate_keypair(KeyType::Ed25519).await.unwrap();
        tamper_and_reseal(&path, "pass", |data| {
            let role = HEADER_SIZE + ENTRY_ROLE_IN_ENTRY;
            assert_eq!(data[role], KeyRole::Operational.to_byte());
            data[role] = KeyRole::Identity.to_byte();
        });
        let before = std::fs::read(&path).unwrap();
        match custody.destroy_key(&operational).await {
            Err(PlatformError::CustodyError(m)) => assert!(
                m.contains("Identity") && m.contains("Operational"),
                "the error must name the stored and the handle's role: {m}"
            ),
            other => panic!("expected CustodyError naming both roles, got {other:?}"),
        }
        assert_eq!(std::fs::read(&path).unwrap(), before, "nothing was written");
    }

    /// Asserts that opening the key file at `path` fails with `CustodyError`.
    fn assert_open_fails(path: &Path) {
        match FileKeyCustody::open_blocking(path, "pass", tokio::runtime::Handle::current()) {
            Err(PlatformError::CustodyError(_)) => {}
            Err(other) => panic!("expected CustodyError, got {other:?}"),
            Ok(_) => panic!("a tampered key file must not open"),
        }
    }

    /// A copy of a destroyed last entry appended back (with the count
    /// raised to match) fails the file HMAC instead of resurrecting the key.
    #[tokio::test]
    async fn replayed_destroyed_last_entry_fails_the_file_mac() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("keys.scp");
        let custody = FileKeyCustody::open(&path, "pass", tokio::runtime::Handle::current())
            .await
            .unwrap();
        custody.generate_keypair(KeyType::Ed25519).await.unwrap();
        let last = custody.generate_keypair(KeyType::Ed25519).await.unwrap();
        let before = std::fs::read(&path).unwrap();
        let destroyed_entry =
            before[HEADER_SIZE + ENTRY_SIZE..HEADER_SIZE + 2 * ENTRY_SIZE].to_vec();
        custody.destroy_key(&last).await.unwrap();
        drop(custody);

        // The file HMAC stays the one the destroy wrote.
        let mut data = std::fs::read(&path).unwrap();
        data[ENTRY_COUNT_OFFSET..HEADER_SIZE].copy_from_slice(&2u32.to_le_bytes());
        data.extend_from_slice(&destroyed_entry);
        std::fs::write(&path, &data).unwrap();
        assert_open_fails(&path);
        // Out of scope: restoring the whole pre-destroy file (its own HMAC
        // included) is a rollback, which no MAC under a fixed key detects.
    }

    /// The file must be exactly the expected length; trailing bytes
    /// after the last entry are refused on open and on an in-session read.
    #[tokio::test]
    async fn trailing_bytes_fail_the_exact_length_check() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("keys.scp");
        let custody = FileKeyCustody::open(&path, "pass", tokio::runtime::Handle::current())
            .await
            .unwrap();
        let a = custody.generate_keypair(KeyType::Ed25519).await.unwrap();
        let mut data = std::fs::read(&path).unwrap();
        data.push(0);
        std::fs::write(&path, &data).unwrap();

        assert!(matches!(
            custody.public_key(&a).await,
            Err(PlatformError::CustodyError(_))
        ));
        drop(custody);
        assert_open_fails(&path);
    }

    /// A stored key that decodes to no key fails every operation with
    /// `StorageError`: the all-zero composite seed (`scp_crypto::seed`).
    #[tokio::test]
    async fn stored_invalid_seed_is_rejected() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("keys.scp");
        let custody = FileKeyCustody::open(&path, "pass", tokio::runtime::Handle::current())
            .await
            .unwrap();
        let id = custody
            .file
            .append_entry(
                StoredKeyType::CompositeSigning,
                KeyRole::Operational,
                &[0u8; 32],
            )
            .unwrap()
            .0;
        drop(custody);

        let custody = FileKeyCustody::open(&path, "pass", tokio::runtime::Handle::current())
            .await
            .unwrap();
        let handle = KeyHandle::new(handle_id_for(&id));
        assert!(matches!(
            custody.public_key(&handle).await,
            Err(PlatformError::StorageError(_))
        ));
        assert!(matches!(
            custody
                .sign_composite(&handle, &[0u8; 32], SignatureContext::Active)
                .await,
            Err(PlatformError::StorageError(_))
        ));
    }
}
