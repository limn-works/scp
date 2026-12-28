# 17. Persistence and Storage

## 17.1 Storage Architecture Overview

SCP has two independent persistence surfaces: client-side storage for SDK state and relay-side storage for encrypted message blobs. These serve different roles, different operators, and different access patterns. They share no trait, no backend, and no coupling.

### Client SDK Storage Stack

```
Protocol Engine (structured domain operations)
        |
ProtocolRepository (key conventions + serde serialization)
        |
Storage trait (flat KV: store/retrieve/delete/list_keys/delete_prefix/exists)
        |
Backend adapter (SQLite, wa-sqlite, filesystem, in-memory)
```

The `Storage` trait (defined in `scp-platform`) is deliberately thin — six async methods operating on `(key: &str, data: &[u8])` pairs. All structured protocol operations (context state, membership, event logs, nonces, caches) are mapped to flat KV operations by `ProtocolRepository` in `scp-core`. Adapter authors implement six methods. The protocol layer handles all domain logic and is tested once.

### Relay Storage Stack

```
Relay Server (blob routing, TTL enforcement, subscription registry)
        |
BlobStorage trait (store/get/query/delete/purge_expired with routing_id + TTL or retain)
        |
Backend adapter (SQLite, redb, PostgreSQL, S3-compatible, in-memory)
```

The `BlobStorage` trait (defined in `scp-transport/native/storage.rs`) handles encrypted message blobs with routing metadata and time-to-live semantics. Relay operators choose a backend based on deployment scale.

### Why Thin Trait + Thick Protocol Layer

Three approaches were considered:

- **Rich trait** (store_context, list_active_contexts, append_event...): Makes adapter authoring expensive, couples the adapter interface to protocol evolution. Every protocol change requires every adapter to update.
- **Optional override pattern** (thin trait with optional rich methods): Creates two code paths, a conformance testing nightmare, ambiguous contracts.
- **Thin trait** (flat KV): Any developer writes an adapter in 30 minutes. The protocol layer handles all structured logic and is tested once. Protocol evolution never touches adapter implementations.

The thin trait approach was chosen. Adapters are dumb storage. The protocol is smart.

## 17.2 Storage Trait

The `Storage` trait (ADR-006, `scp-platform/src/traits.rs`) provides six async methods operating on `(key: &str, data: &[u8])` pairs:

```rust
pub trait Storage: Send + Sync {
    /// Store a byte slice under the given key. Overwrites any existing value.
    async fn store(&self, key: &str, data: &[u8]) -> Result<(), PlatformError>;

    /// Retrieve the byte slice stored under the given key. Returns None if absent.
    async fn retrieve(&self, key: &str) -> Result<Option<Vec<u8>>, PlatformError>;

    /// Delete the value stored under the given key. No-op if absent.
    async fn delete(&self, key: &str) -> Result<(), PlatformError>;

    /// List all keys matching a prefix, in lexicographic order.
    async fn list_keys(&self, prefix: &str) -> Result<Vec<String>, PlatformError>;

    /// Delete all keys matching a prefix. Returns the count of keys deleted.
    /// Atomic on the SQLite-family backends; FilesystemStorage deletes file
    /// by file, so an error can leave some matching keys deleted and others
    /// in place. No correctness property relies on its atomicity.
    /// Used for context cleanup — delete_prefix("context/{id}/") removes
    /// all state for a context in one call.
    async fn delete_prefix(&self, prefix: &str) -> Result<u64, PlatformError>;

    /// Check if a key exists without reading the value.
    /// Used for UCAN nonce replay prevention — check existence is cheaper
    /// than deserializing the full value.
    async fn exists(&self, key: &str) -> Result<bool, PlatformError>;
}
```

**Key ordering guarantee:** `list_keys` returns keys in **lexicographic order**. This enables range queries on event logs via zero-padded sequence numbers (e.g., listing `context/{id}/event/000000000000000050` through `context/{id}/event/000000000000000099` returns events 50-99 in order). All `Storage` implementations MUST maintain this invariant. The `storage_conformance!()` macro tests for it.

## 17.3 Key Convention

All keys follow `{namespace}/{entity_id}/{sub_key}` with `/` as the hierarchy separator. Keys are UTF-8 strings. Entity IDs are deterministic (DIDs, context IDs, hashes). Sub-keys are type-specific. Every component interpolated into a key passes `sanitize_key_component`, which refuses a component that contains `/`, `\`, `..`, or a null byte, or that starts with `.tmp.`. `FilesystemStorage` names its temp files with the `.tmp.` prefix (section 17.6), so refusing that prefix on every backend means no backend stores a key that `FilesystemStorage` would hide.

```
_meta/schema_version

identity/{did}/key_event_log
identity/{did}/service_record
identity/{did}/active_signing_key
identity/{did}/private_state/{seq:020d}
identity/{did}/block_list_events
identity/{did}/adapter_credentials/{adapter_id}
identity/{did}/callback_custody
identity/{identifier}/device_state
identity/{identifier_hex}/verifier
identity/{identifier_hex}/retained_log
identity/creation/{creation_id}

context/{context_id}/state
context/{context_id}/params
context/{context_id}/full_snapshot
context/{context_id}/membership/{did}
context/{context_id}/sender_key/{did}
context/{context_id}/role/{role_name}
context/{context_id}/nonce/{nonce_hash}
context/{context_id}/nonce/_last_prune
context/{context_id}/event/{seq:020d}
context/{context_id}/event_data/{seq:020d}
context/{context_id}/event_meta/count
context/{context_id}/event_meta/root
context/{context_id}/event_tree/{level}/{index}
context/{context_id}/merkle_event_log/head
context/{context_id}/merkle_event_log/g{gen:020d}/prefix
context/{context_id}/merkle_event_log/g{gen:020d}/{base_seq:020d}
context/{context_id}/outlet/{outlet_id}
context/{context_id}/outlet_session/{session_id}
context/{context_id}/ucan_token/{token_id}
context/{context_id}/ucan_revocation/{token_id}
context/{context_id}/broadcast_state
context/{context_id}/broadcast_block/{author_did}
context/{context_id}/ephemeral_metadata

context/{context_id}/governance/config
context/{context_id}/governance/proposal/{proposal_id_hex}
context/{context_id}/governance/proposal_index/pending
context/{context_id}/governance/proposal_index/resolved
context/{context_id}/governance/deadlock_state

context/{context_id}/access_key/{did_hex}
context/{context_id}/access_key/{did_hex}/epoch

context/{context_id}/economic_policy
context/{context_id}/payment_receipt/{receipt_id}
context/{context_id}/spending_ucan/{token_id}

wrapping_key/{did}

custody/record/{namespace}/{key_id}
custody/next_set/{custody_id_hex}

recovery/{sha256_hex(credential_id)}/entry
recovery/{sha256_hex(credential_id)}/event/{event_digest_hex}

key_event_log_cache/{did}
tofu/{did}
key_package/{sha256_hex(relay_url)}/{index}
push_relay/{sha256_hex(relay_url)}/{sha256_hex(token)}
relay_score/{sha256_hex(relay_url)}
cert_pin/{sha256_hex(relay_url)}

tls/certificate_chain
tls/private_key

mls/{context_id}/...
```

No key holds a node identity: a node has none (`18-addressability-and-deployment.md` §18.6), and a node binary that finds an `scp/identity` value from an earlier build ignores it.

**Push relay ledger.** Each `push_relay/{sha256_hex(relay_url)}/{sha256_hex(token)}` key holds a `StoredValue<PushRelayRecord>` (canonical relay URL, push platform, device token): a relay that may hold a push registration of that token (§10.7.1). The push registrar writes the record before its first publish to the relay and deletes it only when the relay accepts a `PushDeregistration` of the token or answers `4061` or `4063`, so a registration whose OK was lost, or a restart, still leaves a record, and the registrar deregisters every recorded relay that hosts no context of this device. Both key components are SHA-256 hex, so neither the URL nor the token appears in a key. A record that does not decode fails the whole ledger load, because skipping it would leave its relay never deregistered. The token is a secret, so the serialized buffer is zeroized after the write.

**Custody records.** Each `custody/record/{namespace}/{key_id}` key holds the type and role a callback custody adapter minted one host key with (ADR-021, amended 2026-10-10; SCP-345). The records live in the instance storage the operator selected (section 17.6). `{namespace}` is a 16-byte value drawn from the operating system's random source when the identity is created, written as 32 lowercase hex characters, so two identities whose hosts reuse a key id never read, overwrite or delete each other's records. The identity's callback custody entry stores the namespace, and every later adapter for that identity reuses it. `{key_id}` is the host key id in decimal. The value is three bytes: the version `0x01`, the key type code (`0` Ed25519, `5` HPKE MLKEM1024-P384, `6` composite signing, `7` composite key event; `2`, `3` and `4`, the P-256 codes, are retired and MUST be refused; the codes `SqliteKeyCustody` also stores), and the role byte (`0x00` operational, `0x01` identity). A reader refuses a value with an unknown version, type code or role byte, or of any length but 3, and never substitutes a default. A put that finds a different record under the key is refused, and a put of the identical record succeeds without a write. A host never reuses a key id within one namespace, so a refused put over a stale record means the host broke its contract, and the adapter reports the refusal instead of overwriting the record. A host key with no record, left when the process stops between the host's generate and the put, is unusable: no SCP operation reads, signs with or destroys it, and the host alone removes it.

**Next-set custody record.** Each `custody/next_set/{custody_id_hex}` key holds the durable record of one headless copyable next-set custody (`09-security-model.md` §9.7.4.1 item 4) in the instance storage the operator selected (section 17.6). `{custody_id_hex}` is the custody's 16-byte custody id as 32 lowercase hexadecimal characters, which passes `sanitize_key_component`. The value is a `StoredValue` (section 17.5) of three fields: `custody_id`, the same 16 bytes; `kind`, the custody's `PreRotationCustodyKind`; and `sealed`, one entry per sealed key, each the key's `NextSetKeyHandle` id and its 48-byte SLH-DSA public key. The record holds no seed and no artifact. A custody that writes the record changes the key's state in memory in the same unit as the write, and a caller's cancellation does not split the two: a seal or destroy whose caller stops waiting still finishes both, so the record and the custody's memory always name the same sealed keys. An open of a custody id, whether it creates the record or reopens it, is refused while another live custody of the same instance store holds that id, because two custodies would each rewrite the record from their own memory and drop the sealed entries of the other. The claim sits in a table the instance injects into each open, never in a process-wide value, and the custody releases it when it drops.

The custody writes the record when it creates its store, before the constructor returns. `seal_backup` rewrites the record with the sealed key's entry before it returns the artifact, and `destroy` of a sealed key rewrites the record without that entry before it returns. Reopening the custody over its record returns the same custody id, and each sealed key's handle still reveals its public key, so a holder that recorded the custody id beside a handle reads that custody's `HandleNotFound` as proof of destruction across a restart (`09-security-model.md` §9.7.4.1, "Handles and the custody id"). A generated key that no seal has reached, and a key a restore reconstructed, live in process memory only, so a restart destroys them. The constructor refuses to create a record where one exists, and refuses to reopen a record that is absent, that does not decode, that names another custody id, or that names another custody kind.

**Recovery store-set keys.** Each `recovery/{sha256_hex(credential_id)}/…` key holds one value of the store set `09-security-model.md` §9.7.4.2 R10 keys on the pre-rotation credential: `entry` the §17.8 entry record, and `event/{event_digest_hex}` a signed event under its preimage digest written as 64 lowercase hex characters. `{sha256_hex(credential_id)}` is SHA-256 of the credential identifier's bytes, as 64 lowercase hex characters, so an identifier of up to 1,023 bytes yields a fixed-length component that passes `sanitize_key_component`. The platform-account member holds these two keys and, where it exists, `recovery/{sha256_hex(credential_id)}/record`, the §17.8 store-set record.

**Callback custody identity entry.** The `identity/{did}/callback_custody` key holds a `StoredValue` (section 17.5) of the identity created with a host custody provider (spec 03 §3.2.2 `os_keystore`): its custody namespace (16 bytes), its key handles and pre-rotation commitment, and its DID document (SCP-345 decision D1). Creating such an identity writes the entry after the DID exists and before the create returns. A failed write fails the create, and the create destroys every key it minted, on the host and in the custody records, before it reports the failure; a key it fails to destroy is named in the error. Every operation that changes the identity's key handles or document (rotation of the active key, a device attestation, a migration) rewrites the entry with the changed handles and document before it returns, and a failed rewrite fails the operation; a migration writes the entry under the new DID and removes the entry under the retired one. Loading the identity reads the entry and rebuilds the adapter over the stored namespace, never a new one, so the records of keys minted in an earlier process stay reachable. The load takes the host custody provider as a required argument and checks that the provider's identity key derives the stored DID; a load of the identity without a provider is refused. A load is refused while another live adapter of the same instance holds the namespace, because two adapters would each check and write the records under their own lock. An entry that does not decode, or whose DID differs from the requested DID, fails the load and is never replaced by a default. Creating or loading such an identity is refused on storage that does not persist (the `in_memory` selection, section 17.6), because the entry and the custody records would end with the instance while the host keys remain.

**Verifier record.** The `identity/{identifier_hex}/verifier` key holds what a verifier keeps of one identity it resolves (`03-identity.md` §3.10.4, §3.10.13; `09-security-model.md` §9.7.4.2 R14, §9.10.7): the contact tier the caller set, the held set (the adopted basis's units, the persisted retention, and the last `Confirmed`, `Adopted` or `Contested` verdict), the `HeadProvenance` of the last resolution that reached a node, the instant the cached key state was resolved, the service-record mark with the held record's `SCPNode` URLs, and one fork report per retained branch head with whether the caller took it. `{identifier_hex}` is the identifier's 32 digest bytes as 64 lowercase hex characters, which passes `sanitize_key_component`. One record per identifier holds all of it, so one write commits a resolution's verdict, its retention and its reports together, and a resolution returns only after that write succeeds; a failed write returns `IdentityError::PersistFailed` and no verdict. The held units are bounded by their bytes, at most `MAX_RETAINED_BYTES` for the accepted chain and `MAX_RETAINED_BYTES` for the divergent suffixes, and by no count of events. The whole encoded record is at most 999,000,000 bytes, so the sealed value fits in one row of the SQLite backends (`SqliteStorage`, `AppleStorage`) under SQLite's default `SQLITE_MAX_LENGTH` of 1,000,000,000 bytes, with the AES-GCM nonce and tag and the row's key; a record past it is not written, and the resolution returns `IdentityError::PersistFailed` and no verdict. The record stays one value because one write is what commits a resolution; only a set whose accepted chain and suffixes both approach R9's bounds passes 999,000,000 bytes, and every unit of such a set is signed by the identity's own keys. A record that holds a set and no provenance is damaged. A record that does not decode is `PersistFailed`, never an empty record, because an empty record would re-open first contact for an identity the verifier had already accepted. The all-nodes-fail cached return writes nothing.

**Retained log record.** The `identity/{identifier_hex}/retained_log` key holds the controller's own retained log of one identity as `observe` last left it (`03-identity.md` §3.10.10): `0x01 ‖ HeldHeadMarker (HELD_HEAD_MARKER_BYTES) ‖ BE32 n ‖ n × (BE32 len ‖ unit)`, the own chain's units, then the kept units. The reader re-validates the units under `validate_entry` on every load and keeps the chain that contains the marker's head, or, where none contains it, the chain with the highest head sequence, then the lowest head digest, so an event that fails R3 is discarded and reported, never trusted from storage. The stored log is the source of truth: `observe` reads it, merges the caller's units into it and writes it back under the identity's record lock, and writes the units of its own chain and the marker in one write, so the marker names a head the stored log holds. **`observe` never changes a stored marker's mode**: it moves the stored marker to its own chain's head where that chain holds the marked head, or where an entry of the pass adopted a chain whose own chain held the marked head (R10's extending arm, or the R6 case), and otherwise keeps the stored marker and writes back, after its own chain's units, every stored unit that chain does not hold, the kept units, so the units of the marked chain stay for R10's third exit. An adoption onto a chain that lacks the marked head, from an own chain that lacked it too, moves no marker, because R6 never ranked that chain against the chain ending at the marked head. Every move keeps the marker's mode, and `observe` writes a marker with mode `Any` at the head only where none is stored. Only R10's third exit under `Contested` writes `RevealOnly`, and only a resolution that returns `Confirmed` or `Adopted` writes `Any` over it (`09-security-model.md` §9.7.4.2 R10), and `observe` is no resolution. The units are bounded by their bytes, which reach at most R9's fetch bound `MAX_RETAINED_BYTES`, and by no count of events, because R9's fetch bound is no sequence ceiling. `observe` applies the bound to each union it would retain before it writes: the stored units with the caller's before it validates them, and the own chain's units with the kept units before the write. A union past the bound is `PersistFailed` and writes nothing, so the stored log stays as the last pass that wrote it left it, and no load reads a value past the bound.

**Device record.** The `identity/{identifier}/device_state` key holds one device's state for one key-event-log identity (`03-identity.md` §3.10.10): the handles of the keys this device holds for that identity, and the `KeptComposition`, `PendingSignatureRecord` and `OwnHostKeyRecord` entries `09-security-model.md` §9.7.4.2 R10 requires the device to persist. `{identifier}` is the identifier's text form (`03-identity.md` §3.1), `scp:` followed by 52 lowercase base32 characters, which passes `sanitize_key_component`. The record lives in the instance store, the `EncryptedStorage` the bridge instance's `CoreFields::new` takes (`03-identity.md` §3.10.10), whose adapter encrypts the value with the key as associated data. The value, format version 1, is:

```
0x01
‖ u8 n_root (1..=9)     ‖ n_root × (BE16 root index ‖ BE64 KeyHandle)
‖ u8 n_active (0..=1)   ‖ n_active × BE64 KeyHandle
‖ u8 n_next (0..=5)     ‖ n_next × (u8 member ‖ custody id (16) ‖ BE64 NextSetKeyHandle ‖ commitment (32))
‖ BE16 n_kept           ‖ n_kept × KeptComposition
‖ BE16 n_pending        ‖ n_pending × PendingSignatureRecord
‖ BE16 n_own_host       ‖ n_own_host × OwnHostKeyRecord
```

`member` is the entry's index in `IdentityConfig.next_set` and in the inception's commitment list, `custody id` is the `custody_id()` of the next-set custody that issued the handle (`09-security-model.md` §9.7.4.1, "Handles and the custody id"), and `commitment` is that key's pre-rotation commitment. Each entry is 57 bytes.

Each `KeptComposition` and each `PendingSignatureRecord` is 72 bytes, the 32-byte identifier, the 8-byte big-endian sequence and the 32-byte preimage digest (`KEPT_COMPOSITION_BYTES` and `PENDING_SIGNATURE_RECORD_BYTES`, `09-security-model.md` §9.18.17). Each `OwnHostKeyRecord` is 72 bytes: the host key's 32-byte `key_id`, the 8-byte big-endian sequence and the 32-byte preimage digest. The bounds 9 and 5 are `MAX_ROOT_SET_SIZE` and `MAX_NEXT_SET_SIZE`. The decoder refuses, and never substitutes a default for, a value with an unknown version; a truncated value or one with trailing bytes; a count outside its range; a root index at or above `MAX_ROOT_SET_SIZE`, or one that repeats; a `member` at or above `MAX_NEXT_SET_SIZE`, or one that repeats; an entry whose identifier differs from the key's; and two entries of one list that carry the same digest.

The device's whole state for an identity sits under one key because a put of a single key is the only atomic write every `Storage` backend offers (the Merkle event log entries below rely on the same property), and R10 clears a `KeptComposition` in the same transaction as the device's `PendingSignatureRecord`. `Identity::create` writes the record once, holding the key handles and the inception's `KeptComposition`, before it returns. `Identity::abandon_pending` on an inception composition first checks every next-set entry against the config's slot at the entry's `member` index, and destroys no key where one fails (`03-identity.md` §3.10.10): the slot must exist, its custody id must equal the entry's, and where it reveals a key under the entry's handle, that key's commitment must equal the entry's. It then destroys each next-set member, and where a member's destroy fails it rewrites the record keeping only the entries of the members left live. It then destroys `#0` and `#active`, and then deletes the key. A crash after a member's destroy leaves an entry naming a destroyed key. The retry's check finds the custody id equal and the handle gone, counts that key destroyed, and finishes, because the custody that issued the handle never reissues it (`09-security-model.md` §9.7.4.1, "Handles and the custody id"). A custody with another id issues handles from a separate space, so its answer that it holds no key under a handle proves nothing, and a reordered config is refused by the custody-id check before any destroy. A crash after the last rewrite leaves a record naming destroyed root and `#active` keys, which a retry clears, because a key custody that answers that it holds no key under a handle never reissues that handle; the reverse order would leave keys no record names. `Identity::cosign` writes the `PendingSignatureRecord` list. The handles are key ids and carry no secret: a `NextSetKeyHandle` reaches its key only through the next-set custody's own authority, so a reader of this store gains no recovery authority from the record (`09-security-model.md` §9.7.4.1 item 3a). A device that only cosigns with a root member writes a record with no `#active` handle and no next-set handle.

**Inception abandonment scope.** `Identity::abandon_pending` on an inception composition removes that composition's `KeptComposition` and the device's `PendingSignatureRecord` for the same event, and nothing else. It destroys the keys and deletes the record only where the record held no `PendingSignatureRecord`, the inception's own included, and no `KeptComposition` other than the abandoned one. Otherwise it writes the record without the two removed entries and destroys no key, because a `PendingSignatureRecord` records a signature this device released, a released signature over the inception can complete it, and `09-security-model.md` §9.7.4.1 item 8 then requires every standing next-set key to be retained (`03-identity.md` §3.10.10: destroying the keys is safe only while no signature over that event has been released). The record then keeps naming every key.

**Record lock.** Every read-modify-write of a device record or a creation record runs under the bridge instance's one `RecordLock`, which `CoreFields::new` builds and every identity of the instance shares (`03-identity.md` §3.10.10). `Storage` offers no compare-and-swap, so the lock serializes the writers of one process and no others.

**Creation record.** The `identity/creation/{creation_id}` key holds the keys one `Identity::create` call has minted and not yet handed to a device record. `{creation_id}` is 32 lowercase hexadecimal characters encoding 16 bytes `create` draws from the operating system's random source for that call, which passes `sanitize_key_component`. The record lives in the same `EncryptedStorage` as the device record. The value, format version 1, is:

```
0x01
‖ u8 n_identifier (0..=1) ‖ n_identifier × identifier (32)
‖ u8 n_next (0..=32)      ‖ n_next × (u8 member ‖ custody id (16) ‖ BE64 NextSetKeyHandle)
‖ u8 n_keys (0..=2)       ‖ n_keys × BE64 KeyHandle
```

`identifier` is the 32 bytes of the identifier (`03-identity.md` §3.1) whose device record `create` is about to write, and the record names none before then. `member` and `custody id` mean what they mean in the device record, so each next-set entry is 25 bytes. A copyable member names two handles, the generated one and the one its probe restore returned, both from its own custody, so the count reaches twice `MAX_NEXT_SET_SIZE`. The record carries no commitment, because a copyable key has no public key until its seal.

The decoder refuses, and never substitutes a default for, a value with an unknown version, a truncated value or one with trailing bytes, a count outside its range, a `member` at or above `MAX_NEXT_SET_SIZE`, a third entry naming one `member`, and a member's second entry whose custody id differs from its first. A member names at most two handles, its generated one first and its probe handle second, so a decoded record holds for each member one handle or that pair, and a third entry has no representation. The decoder also refuses an `n_identifier` outside its range. `create` writes the record with every count 0 before it generates any key. After each generation, it rewrites the record with the new handle and its custody id before it starts the next generation: each next-set member in list order, each copyable member's probe handle after its seal, then `#0`, then `#active`. It then rewrites the record naming the identifier, writes the device record, and deletes the creation record, and the device record then names every key. The rewrite naming the identifier and the device-record write run under one hold of the `RecordLock`. A failure at any step, or a panic, makes `create` destroy every key it minted, delete the device record where it wrote one, and then delete the creation record; a key it fails to destroy stays named in the creation record and in the error `create` returns (`03-identity.md` §3.10.10). A creation record that a crash, a runtime shutdown or a failed cleanup left behind is what `Identity::unfinished` lists as `Unfinished::Creation`, unless it names an identifier whose device record exists. `Identity::abandon_unfinished` first checks every next-set entry: the config's slot at the entry's `member` index must exist and its custody id must equal the entry's. Where one fails, it destroys no key, leaves the record as it was, and returns `IdentityError::NextSetConfigMismatch { member }` for the first such member. It then destroys every key the record names and deletes the record, counting as destroyed a handle that the custody whose id the entry records no longer holds.

**One record owns a key.** A creation record that names an identifier whose device record exists belongs to a creation that finished, and only its delete was interrupted: the device record names every key the creation record names, and owns them. `Identity::unfinished` deletes such a creation record and lists only the composition the device record keeps, and no path destroys a key through it. `Identity::abandon_unfinished` handed an `Unfinished::Creation` for such a record deletes it, destroys no key, and returns `IdentityError::NoUnfinishedCreation`. A creation record that names an identifier whose device record does not exist is listed and abandoned as one that names none, because the creation failed after the rewrite that named the identifier and its cleanup has deleted, or never wrote, the device record. `create` reads the record back before each rewrite and before its delete, and fails where the record is gone, because `abandon_unfinished` has destroyed the keys it named. A crash after a custody generates a key and before the rewrite that names it leaves that one key named by no record. No write can close that window, because no write can name a key before its custody returns the handle.

**Zero-padded sequences.** Event sequence numbers and private state sequence numbers use `:020d` formatting (20-digit zero-padded decimal). This ensures lexicographic ordering matches numeric ordering, enabling efficient range queries via `list_keys`. Example: event 42 is stored at `context/{id}/event/00000000000000000042`.

**Event data payloads.** The `event/{seq:020d}` key stores only the 32-byte SHA-256 leaf hash for Merkle tree verification. The `event_data/{seq:020d}` key stores the full MessagePack-serialized `Event` struct (event type, actor DID, timestamp, sequence, payload, prev_hash, signature). This dual-key design preserves the compact Merkle tree structure while enabling event replay and query without transport-layer round-trips. Events persisted before the `event_data/` key convention was introduced will have hash-only entries; `load_event_data` returns `None` for these (backward compatible).

**Merkle event log entries.** The `MerkleEventLogProvider` stores each context's event log under `merkle_event_log/` in three kinds of key, and each value is a MessagePack `StoredValue`:

- `merkle_event_log/head` holds the current generation number `gen` and the log's length `len`, the number of leaves in the log, counting the leaves a prune removed. Until story SCP-337 lands, it also holds `numbering`: `RenumberedByPrune` once a prune has renumbered the retained entries, and `Original` otherwise. The replace a prune writes sets it in the `head` put that commits the pruned log, an append keeps it, and an init or import writes `Original`, because a renumbered log is never exported and an import refuses a bundle that does not begin with `ContextCreated` (07 §7.3.1) (`07-trust-validation-and-capabilities.md` §7.3.1, "A log a renumbering prune produced").
- `merkle_event_log/g{gen:020d}/prefix` holds the prefix record of a log that a prune shortened ("Pruning keeps the root" below). A log that no prune has shortened has no prefix record, and its prefix count p is 0.
- `merkle_event_log/g{gen:020d}/{base_seq:020d}` holds one unit: a `Vec<EventLogEntry>` of one or more entries, whose first entry has sequence `base_seq`.

Every write relies on one property that every `Storage` backend has: a put of a single key is atomic. No write relies on a multi-key batch. `FilesystemStorage` is atomic per key only, so a batch there would need an intent journal. `SyncableStorage::apply_changeset` replays a peer's keys one at a time, so a batch that was atomic on its source is not atomic on a replica.

- **Append** puts one unit under the generation that `head` names, and then puts `head` with `len` raised by the unit's entry count. The unit's `base_seq` must equal `head`'s `len`; any other `base_seq` returns `StoreError::EventLogUnitMisaligned`. A crash between the two puts leaves a unit that starts at `len`, which load ignores, so a crash leaves either every entry of the unit or none of them. The next append puts its unit at the same `len`, so it overwrites that unit. When no `head` exists, an append is a replace with that one unit, and the unit's `base_seq` must be 0.
- **Replace** (prune, import, and init over an existing log) deletes any keys left under generation `gen + 1` (generation 0 when no `head` exists), writes the new log's prefix record, when the new log has one, and every unit of the new log under that generation, and then puts `head` naming that generation and the new log's length. The `head` put is the commit point: a failure before it leaves the old log in place, and a failure after it leaves the new log in place. Replace then deletes the old generation best-effort, because the next load deletes every generation below `head`'s.
- **Destroy** deletes `head` first, which removes the log, and then deletes the generations best-effort.
- **Load** reads `head`. When no `head` exists, the context has no log, and load returns none and deletes nothing. Otherwise load reads the prefix record, when generation `gen` holds one, and the units under generation `gen` in key order. A prefix record that fails a check of "Pruning keeps the root" below returns the typed error `StoreError::EventLogPrefixInvalid`. A unit that starts at or beyond `len` is not part of the log: an append that crashed before its `head` put left it, or another writer's append is still in flight. Load ignores it and never deletes it. The next append at `len` overwrites it, and a replace's generation cleanup removes it. Each other unit's `base_seq` must equal p plus the number of entries in the units before it, and a gap or an overlap returns the typed error `StoreError::EventLogUnitMisaligned`. The units' entries must total `len` − p, and any other total, such as a missing tail unit, returns the typed error `StoreError::EventLogLengthMismatch`. Load never returns a truncated log. An empty unit, or a key other than `prefix` whose `base_seq` does not parse, returns a deserialization error. Load deletes, best-effort, every generation below `gen`. It leaves a generation above `gen` in place, because that generation can be a replace still in flight, from another process or on a replica that has not yet received its `head`.

The `MerkleEventLogProvider` serializes the writes to one context with a per-context write gate, so an append never lands in a generation that a concurrent replace is retiring. Every path that removes a context's log from the provider releases that context's gate, and so does a write that fails because the context has no log in memory.

**Event log write failures.** A write that the provider makes before any side effect of the operation that calls it fails closed: init, import, prune, destroy, and an append that comes before the operation's irreversible step. Such a write persists first and changes the in-memory log only after the persist returns, so the in-memory log is never ahead of the stored log. When the persist fails, the write returns `EventLogFailed` with the in-memory log unchanged, and the operation that called it fails:

- Context creation (§5.2.1) appends its creation leaves this way, and rolls the event log back by destroy when any step fails. A destroy whose storage delete fails returns the error, and creation then fails with `RollbackFailed`, which carries both the creation error and the rollback error.
- A governance checkpoint fails when its prune fails.
- An executed `ExtendTtl` appends its `TtlExtended` leaf this way, and moves the TTL timer only after that append succeeds.

An append that comes after an irreversible step of its operation, such as a sent message, an advanced MLS epoch, or a committed governance decision, keeps the opposite order: it applies the entry to the in-memory log first, persists best-effort, and returns success when the persist fails, because failing the operation cannot undo the step.

A failed persist may still have reached storage, so when a unit persist or a replace fails and the context has a log in memory, the provider marks the context's stored log as diverged from the in-memory log. While the mark is set, the next write to the context replaces the whole stored log with the in-memory log instead of persisting one unit, and only a replace that succeeds clears the mark. A divergence therefore lasts until the next successful write, never for the rest of the process.

Shutdown releases each context's in-memory log and write gate and touches no storage, so the next restore loads the stored log. A read of a context's log returns an error when the provider cannot read it, never an empty log, so a reader can tell a context with no log from a log it could not read. Consequence evaluation reads the log the same way. When it runs before its operation's irreversible step, a failed read fails the operation: the periodic consequence sweep, the proposer-eligibility gate of a governance proposal, and the economy pre-check of an outlet invocation. When it runs after that step, a failed read is logged and the evaluation runs over the receive buffer alone, because failing the operation cannot undo the step. The sites after the step are governance finalize (its consequence evaluation and its participation update), message send finalize, the received-message and buffered-message deliveries, the post-join participation update, and the outlet capture. Pending log units replace that fallback at these sites. A read of a log that shutdown released, and that no restore has loaded again, returns an error that says the log is not loaded, never "no log", because storage still holds it. With a supervisor attached, an FFI bridge answers an event-log query or proof from the supervisor's log, and each of these errors reaches the caller. The bridge answers from its own bridge-local log only when no supervisor is attached or the supervisor holds no log for the context.

Restore loads the stored log and fails closed. It starts an empty log only when load returns none. A load error fails the restore with that error and leaves the stored log unchanged; restore never puts an empty log in memory over a stored `head`, because the next append would then overwrite stored units. A restore refuses before it loads the log when the context already has an actor. A restore that loaded the log and then fails before the context's actor spawns releases the in-memory log and the write gate the same way shutdown does.

**Pruning keeps the root.** A prune removes the first p leaves of a context's log, where p is at most the `event_count` of the latest checkpoint the member verified (ADR-030, "Pruning Strategies", pruning invariant 1). The prune keeps the RFC 6962 Merkle root over all `len` leaves unchanged. It keeps every later entry as it was, its `sequence` and `prev_hash` included, and writes a prefix record in place of the removed leaves; no prune renumbers or re-chains a retained entry. The pruned log's count, Merkle root, and last leaf hash therefore equal those of a member that never pruned. Rule 14 of `05-contexts.md` §5.13.3 requires that equality, because a running context in `Import` or `Resume` mode and a restarted member client check the log they load against the committed `log_head_hash`. The `09-security-model.md` §9.9.3 equivocation detector also requires it, because it compares the Merkle roots of two members at equal event counts.

**Prefix record.** The value of `merkle_event_log/g{gen:020d}/prefix` is the `rmp_serde` encoding of `EventLogPrefix`, a positional array, as the units encode their entries:

```rust
pub struct EventLogPrefix {
    /// p, the number of leaves the prunes removed; at least 1.
    pub prefix_count: u64,
    /// The leaf hash of leaf p − 1.
    pub last_leaf_hash: [u8; 32],
    /// The compact range of leaves 0 to p − 1, largest subtree first.
    pub compact_range: Vec<[u8; 32]>,
    /// The leaves below p that ADR-030 pruning invariants 3 and 6 keep,
    /// in sequence order.
    pub kept: Vec<KeptLeaf>,
}

pub struct KeptLeaf {
    /// The removed entry, encoded as a unit encodes an entry.
    pub entry: EventLogEntry,
    /// Sibling hashes from the entry's leaf up to the root of the
    /// compact-range subtree that covers it, lowest first.
    pub path: Vec<[u8; 32]>,
}
```

- **Compact range.** `compact_range` holds one subtree hash for each bit set in p, from the highest set bit to the lowest. The subtree for set bit j covers the 2^j leaves that start at the sum of the bits of p above j, and its hash is the RFC 6962 hash of those leaves (RFC 6962 §2.1). For p = 7 the three subtrees cover leaves 0 to 3, leaves 4 and 5, and leaf 6. Vector 89 in `25-test-vectors.md` §25.8 gives the compact range for p = 1, 2, 3, 7, and 8.
- **Kept leaves.** `kept` holds every `Checkpoint` leaf below p, which ADR-030 pruning invariant 3 keeps, and the latest TTL leaf when it lies below p, which pruning invariant 6 keeps. A leaf that covers a subtree of 2^j leaves has a `path` of j hashes. At step t of the path, bit t of the leaf's offset inside its subtree sets the order: a clear bit hashes SHA-256(0x01 ‖ node ‖ sibling), and a set bit hashes SHA-256(0x01 ‖ sibling ‖ node). A prune that raises p computes each kept leaf's path inside the subtree of the new compact range that covers it, and drops a leaf that neither invariant keeps any more.
- **Checks.** Load refuses with `StoreError::EventLogPrefixInvalid` a record whose `prefix_count` is 0 or exceeds `len`; whose `compact_range` holds a number of hashes other than the number of bits set in p; whose last compact-range hash differs from `last_leaf_hash` when p is odd; whose `kept` is out of sequence order, repeats a sequence, or holds a sequence of p or more; or whose kept leaf has a path of the wrong length, or a path that does not lead from the entry's leaf hash to its subtree's hash. Load also refuses, with the same error, a log whose entry at sequence p carries a `prev_hash` other than `last_leaf_hash`.

**Root and append over a pruned log.** The log computes its root at a size m from p to `len` from the compact range and the retained entries. It starts with the compact-range subtrees and adds the leaf of each entry from sequence p to m − 1 as a one-leaf subtree. After each addition, while the last two subtrees cover equal numbers of leaves, it merges them into SHA-256(0x01 ‖ left ‖ right). The subtrees it then holds are the compact range of leaves 0 to m − 1. It folds them from the right: for subtrees s_0 to s_k, the root is s_k when k is 0, and otherwise SHA-256(0x01 ‖ s_0 ‖ the fold of s_1 to s_k). The fold equals the RFC 6962 root of the first m leaves. An append to a pruned log sets the new entry's `prev_hash` to the leaf hash of leaf `len` − 1 and computes the new root by the same rule. The root after the append therefore equals the root that the same append gives on a log that never pruned.

**Proofs over a pruned log.** The log hashes a node of the RFC 6962 tree that covers leaves a to b − 1 in three cases. When the node is a compact-range subtree, the log reads the subtree's stored hash. When a is p or more, the log hashes the leaves of the retained entries. When a is the first leaf of a compact-range subtree and b is p or more, the log applies the root rule above to that subtree, the compact-range subtrees after it, and the leaves of the retained entries before b. These three cases hash every node of three kinds of proof:

- the RFC 6962 §2.1.1 inclusion proof of a leaf at p or after, against any size up to `len` that includes the leaf;
- the inclusion proof of a kept leaf against any size from p to `len`, whose first hashes are the kept leaf's `path` and whose later nodes fall in the three cases;
- the RFC 6962 §2.1.2 consistency proof from a size m1 to a size m2, where p ≤ m1 ≤ m2 ≤ `len`.

The log refuses every other request: the inclusion proof of a removed leaf that `kept` does not hold, a root at a size below p, and a consistency proof from a size below p. It returns a typed error that names p, and it never answers against a root other than the one requested. A member that never removed those leaves can serve such a proof (ADR-030 pruning invariant 4).

**A rebuilt log is a pruned log.** A member that rebuilds its log from a checkpoint (ADR-030, "State Reconstruction from Checkpoints") stores a log whose prefix record holds the compact range of the checkpoint's first `event_count` leaves, and whose units hold the `Checkpoint` leaf and every leaf after it.

**Nonce keys.** UCAN nonce replay prevention uses `context/{context_id}/nonce/{SHA256(nonce_string)}` — the nonce string is hashed to a fixed-length key. The value stores `(first_seen_timestamp, token_expiry_timestamp)` for pruning. The `exists()` method enables O(1) replay checks without deserializing.

**Nonce pruning.** Expired nonces (where `token_expiry < now`) must be cleaned up to prevent unbounded growth. Pruning is triggered in two places:

1. **At startup.** `restore_all_contexts` calls `prune_expired_nonces` for each restored context, clearing the backlog accumulated during the previous process lifetime.
2. **Time-gated inline.** `check_and_record_nonce` tracks the last prune time per context via a storage key (`context/{context_id}/nonce/_last_prune`). If more than 1 hour has elapsed since the last prune, a full prune pass runs before the nonce check. This adds one extra storage read per nonce check (the last-prune timestamp), which is negligible relative to the two reads and one write the nonce check already performs. The expensive full scan only runs hourly.

The in-memory `NonceTracker` remains the primary, synchronised replay defense on the hot path. `ProtocolRepository` nonce tracking is defense-in-depth for crash recovery. The time-gated prune ensures the persistent nonce store does not grow without bound even in long-running processes that never restart.

**Context cleanup.** When a context is closed or expired, `ProtocolRepository::delete_context` first deletes the context's `merkle_event_log/head`, which removes its event log, and then calls `delete_prefix("context/{context_id}/")` to remove the rest of the context's state. No enumeration is required. `delete_prefix` deletes file by file on `FilesystemStorage`, so a failed cleanup can leave some keys in place; the event log is already gone at that point, because a log without `head` loads as none.

## 17.4 ProtocolRepository

`ProtocolRepository` is a concrete generic struct in `scp-core/store/` that wraps a `Storage` implementation and provides typed domain methods. These are NOT trait methods — adapters do not implement them. `ProtocolRepository` is the primary interface between protocol logic and persistent storage, with one documented exception (see below). The type parameter `S` is the concrete storage backend. The `Storage` trait uses RPITIT (return-position `impl Trait` in traits) and is not dyn-compatible, so `ProtocolRepository` is generic rather than using `Arc<dyn Storage>`.

```rust
/// scp-core/src/store/mod.rs

pub struct ProtocolRepository<S: Storage> {
    storage: S,
}

/// Production constructor — requires EncryptedStorage (sealed marker trait).
/// Only storage backends that encrypt at rest satisfy this bound.
impl<S: EncryptedStorage> ProtocolRepository<S> {
    pub fn new(storage: S) -> Self;
}

/// Testing constructor — accepts any Storage without encryption.
/// Available under #[cfg(test)] and behind the `allow_unencrypted_storage`
/// feature flag. Production code must use `new()` with an EncryptedStorage
/// backend (e.g., SqliteStorage, EncryptingAdapter<InMemoryStorage>).
#[cfg(any(test, feature = "allow_unencrypted_storage"))]
impl<S: Storage> ProtocolRepository<S> {
    pub fn new_for_testing(storage: S) -> Self;
}

impl<S: Storage> ProtocolRepository<S> {
    // --- Context state ---
    pub async fn store_context_state(&self, context_id: &ContextId, state: &ContextState) -> Result<(), StoreError>;
    pub async fn load_context_state(&self, context_id: &ContextId) -> Result<Option<ContextState>, StoreError>;
    pub async fn store_context_params(&self, context_id: &ContextId, params: &[u8]) -> Result<(), StoreError>;   // c as received (05-contexts.md §5.12.3.5)
    pub async fn load_context_params(&self, context_id: &ContextId) -> Result<Option<Vec<u8>>, StoreError>;
    pub async fn list_active_contexts(&self) -> Result<Vec<ContextId>, StoreError>;
    pub async fn delete_context(&self, context_id: &ContextId) -> Result<u64, StoreError>;

    // --- Membership ---
    pub async fn store_membership(&self, context_id: &ContextId, did: &DID, role: &str) -> Result<(), StoreError>;
    pub async fn load_membership(&self, context_id: &ContextId, did: &DID) -> Result<Option<String>, StoreError>;
    pub async fn list_members(&self, context_id: &ContextId) -> Result<Vec<(DID, String)>, StoreError>;
    pub async fn remove_membership(&self, context_id: &ContextId, did: &DID) -> Result<(), StoreError>;

    // --- Sender keys ---
    pub async fn store_sender_key(&self, context_id: &ContextId, did: &DID, key: &SenderKey) -> Result<(), StoreError>;
    pub async fn load_sender_key(&self, context_id: &ContextId, did: &DID) -> Result<Option<SenderKey>, StoreError>;
    pub async fn list_sender_keys(&self, context_id: &ContextId) -> Result<Vec<(DID, SenderKey)>, StoreError>;
    pub async fn remove_sender_key(&self, context_id: &ContextId, did: &DID) -> Result<(), StoreError>;

    // --- UCAN nonces ---
    pub async fn check_and_record_nonce(
        &self,
        context_id: &ContextId,
        nonce_hash: &[u8; 32],
        first_seen: u64,
        token_expiry: u64,
    ) -> Result<bool, StoreError>; // true = new nonce, false = replay
    pub async fn prune_expired_nonces(&self, context_id: &ContextId, now: u64) -> Result<u64, StoreError>;

    // --- Event log ---
    pub async fn append_event(&self, context_id: &ContextId, seq: u64, event_hash: &[u8; 32]) -> Result<(), StoreError>;
    pub async fn load_event(&self, context_id: &ContextId, seq: u64) -> Result<Option<Vec<u8>>, StoreError>;
    pub async fn load_event_range(&self, context_id: &ContextId, start: u64, end: u64) -> Result<Vec<Vec<u8>>, StoreError>;
    pub async fn event_count(&self, context_id: &ContextId) -> Result<u64, StoreError>;
    pub async fn store_event_root(&self, context_id: &ContextId, root: &[u8; 32]) -> Result<(), StoreError>;
    pub async fn load_event_root(&self, context_id: &ContextId) -> Result<Option<[u8; 32]>, StoreError>;
    pub async fn store_event_tree_node(&self, context_id: &ContextId, level: u32, index: u64, hash: &[u8; 32]) -> Result<(), StoreError>;
    pub async fn load_event_tree_node(&self, context_id: &ContextId, level: u32, index: u64) -> Result<Option<[u8; 32]>, StoreError>;

    // --- Merkle event log entries (§9.9, #636, #710) ---
    pub(crate) async fn store_merkle_event_log_unit(&self, context_id: &str, base_seq: u64, entries: &[EventLogEntry]) -> Result<(), StoreError>;
    pub(crate) async fn replace_merkle_event_log_entries(&self, context_id: &str, entries: &[EventLogEntry]) -> Result<(), StoreError>;
    pub async fn load_merkle_event_log_entries(&self, context_id: &str) -> Result<Option<Vec<EventLogEntry>>, StoreError>;
    pub async fn delete_merkle_event_log_entries(&self, context_id: &str) -> Result<(), StoreError>;

    // --- Resolved key-event-log cache ---
    pub async fn cache_key_event_log(&self, did: &DID, log: &[u8], expires_at: u64) -> Result<(), StoreError>;
    // `now` parameter enables testable expiry checks without hidden clock dependencies.
    pub async fn load_cached_key_event_log(&self, did: &DID, now: u64) -> Result<Option<Vec<u8>>, StoreError>;

    // --- TOFU records ---
    pub async fn store_tofu_record(&self, did: &DID, record: &[u8]) -> Result<(), StoreError>;
    pub async fn load_tofu_record(&self, did: &DID) -> Result<Option<Vec<u8>>, StoreError>;

    // --- Outlets ---
    pub async fn store_outlet(&self, context_id: &ContextId, outlet_id: &OutletId, registration: &[u8]) -> Result<(), StoreError>;
    pub async fn load_outlet(&self, context_id: &ContextId, outlet_id: &OutletId) -> Result<Option<Vec<u8>>, StoreError>;
    pub async fn list_outlets(&self, context_id: &ContextId) -> Result<Vec<OutletId>, StoreError>;

    // --- Outlet sessions ---
    pub async fn store_outlet_session(&self, context_id: &ContextId, session_id: &str, session: &[u8]) -> Result<(), StoreError>;
    pub async fn load_outlet_session(&self, context_id: &ContextId, session_id: &str) -> Result<Option<Vec<u8>>, StoreError>;
    pub async fn delete_outlet_session(&self, context_id: &ContextId, session_id: &str) -> Result<(), StoreError>;

    // --- Relay scores ---
    pub async fn store_relay_score(&self, relay_url: &str, score: &[u8]) -> Result<(), StoreError>;
    pub async fn load_relay_score(&self, relay_url: &str) -> Result<Option<Vec<u8>>, StoreError>;
    pub async fn list_relay_scores(&self) -> Result<Vec<(String, Vec<u8>)>, StoreError>;

    // --- Identity ---
    pub async fn store_key_event_log(&self, did: &DID, log: &[u8]) -> Result<(), StoreError>;
    pub async fn load_key_event_log(&self, did: &DID) -> Result<Option<Vec<u8>>, StoreError>;
    pub async fn store_service_record(&self, did: &DID, record: &[u8]) -> Result<(), StoreError>;
    pub async fn load_service_record(&self, did: &DID) -> Result<Option<Vec<u8>>, StoreError>;
    pub async fn store_identity_private_state(&self, did: &DID, seq: u64, state: &[u8]) -> Result<(), StoreError>;
    pub async fn load_identity_private_state(&self, did: &DID, seq: u64) -> Result<Option<Vec<u8>>, StoreError>;

    // --- KeyPackages ---
    pub async fn store_key_package(&self, relay_url: &str, index: u32, kp: &[u8]) -> Result<(), StoreError>;
    pub async fn load_key_packages(&self, relay_url: &str) -> Result<Vec<Vec<u8>>, StoreError>;
    pub async fn delete_key_package(&self, relay_url: &str, index: u32) -> Result<(), StoreError>;

    // --- UCAN revocations ---
    pub async fn store_revocation(&self, context_id: &ContextId, token_id: &str) -> Result<(), StoreError>;
    pub async fn is_revoked(&self, context_id: &ContextId, token_id: &str) -> Result<bool, StoreError>;

    // --- Economic governance (§19) ---
    pub async fn store_economic_policy(&self, context_id: &ContextId, policy: &[u8]) -> Result<(), StoreError>;
    pub async fn load_economic_policy(&self, context_id: &ContextId) -> Result<Option<Vec<u8>>, StoreError>;
    pub async fn store_payment_receipt(&self, context_id: &ContextId, receipt_id: &[u8; 32], receipt: &[u8]) -> Result<(), StoreError>;
    pub async fn load_payment_receipt(&self, context_id: &ContextId, receipt_id: &[u8; 32]) -> Result<Option<Vec<u8>>, StoreError>;
    pub async fn list_payment_receipts(&self, context_id: &ContextId) -> Result<Vec<[u8; 32]>, StoreError>;
    pub async fn store_spending_ucan(&self, context_id: &ContextId, token_id: &str, ucan: &[u8]) -> Result<(), StoreError>;
    pub async fn load_spending_ucan(&self, context_id: &ContextId, token_id: &str) -> Result<Option<Vec<u8>>, StoreError>;
    pub async fn list_spending_ucans(&self, context_id: &ContextId) -> Result<Vec<String>, StoreError>;

    // --- Adapter credentials (identity-private, §19.2.5) ---
    pub async fn store_adapter_credentials(&self, did: &DID, adapter_id: &str, credentials: &[u8]) -> Result<(), StoreError>;
    pub async fn load_adapter_credentials(&self, did: &DID, adapter_id: &str) -> Result<Option<Vec<u8>>, StoreError>;
    pub async fn list_adapter_credentials(&self, did: &DID) -> Result<Vec<String>, StoreError>;

    // --- TLS certificates (§18.6.3) ---
    pub async fn store_tls_certificate(&self, certificate_chain_pem: &str, private_key_pem: &str) -> Result<(), StoreError>;
    pub async fn load_tls_certificate(&self) -> Result<Option<(String, Zeroizing<String>)>, StoreError>;
    pub async fn delete_tls_certificate(&self) -> Result<(), StoreError>;
}
```

Most `ProtocolRepository` methods translate to one or two `Storage` trait calls using the key convention from section 17.3. Some make more: an event log replace makes one put per unit plus the `head` put, and a load lists and reads every unit. There is no query optimizer, no batch API, and no transaction boundary; no method relies on `delete_prefix` being atomic. If performance profiling reveals hot paths, batch writes can be added to `Storage` as an optional method with a default implementation that loops (Phase 6).

### Module Structure

```
scp-core/src/store/
    mod.rs          # ProtocolRepository struct, StoreError type, re-exports
    context.rs      # Context state, params, membership, sender keys
    event_log.rs    # Event log persistence, tree nodes, roots
    identity.rs     # Key-event logs, service records, private state, TOFU, resolved-log cache
    nonce.rs        # UCAN nonce tracking, pruning
    tls.rs          # TLS certificate chain + private key (§18.6.3)
    outlets.rs        # Outlet registration, sessions
    transport.rs    # Relay scores, key packages
    economy.rs      # Economic policy, payment receipts, spending UCANs, adapter credentials
```

## 17.5 Serialization

**Format: MessagePack (`rmp-serde`).** Already the wire format for envelopes (ADR-002) and the relay protocol (ADR-004). No additional dependency. MessagePack is compact, fast, and has mature libraries in all target languages.

**Version envelope for forward compatibility:**

```rust
/// scp-core/src/store/mod.rs

#[derive(Serialize, Deserialize)]
pub struct StoredValue<T> {
    pub version: u16,
    pub data: T,
}
```

Every value written by `ProtocolRepository` is wrapped in `StoredValue`. On read, `version` is checked before deserializing `data`. This enables lazy migration (section 17.10) without requiring schema-level versioning in the storage backend.

**No context export.** A member client exports and imports no context state (`05-contexts.md` §5.16.7, "What it keeps"). A running context moves to a new computer only by the move export of `05-contexts.md` §5.16.2, "Move".

**Encryption at rest** is a platform concern enforced at compile time by the sealed `EncryptedStorage` marker trait.

### EncryptedStorage — Compile-Time Encryption Enforcement

`EncryptedStorage` (defined in `scp-platform/src/encrypted.rs`) is a sealed marker trait — only implementable inside the `scp-platform` crate. External crates can see and require the trait but cannot implement it for their own types. This prevents unencrypted backends from satisfying the bound.

```rust
/// scp-platform/src/encrypted.rs

pub(crate) mod private {
    pub trait Sealed {}
}

pub trait EncryptedStorage: Storage + private::Sealed {}
```

The seal mechanism uses a `pub(crate)` supertrait (`Sealed`) that external code cannot access. Any attempt to implement `EncryptedStorage` outside `scp-platform` fails at compile time. This ensures the encryption invariant is enforced by the type system, not by documentation or convention.

**Production constructors require `EncryptedStorage`.** `ProtocolRepository::new()` is bounded on `EncryptedStorage` (see §17.4). The testing constructor `ProtocolRepository::new_for_testing()` accepts any `Storage` but is gated behind `#[cfg(test)]` and the `allow_unencrypted_storage` feature flag, preventing accidental use in production builds.

**Implementations:**

| Type | Mechanism | Notes |
|------|-----------|-------|
| `SqliteStorage` | Direct impl | SQLCipher provides full-database AES-256 encryption |
| `AppleStorage` | Direct impl | iOS/macOS SQLCipher with Keychain-managed keys |
| `EncryptingAdapter<S>` | Wraps any `Storage` | Per-value AES-256-GCM — for backends without native encryption |
| `Arc<T: EncryptedStorage>` | Blanket impl | Enables shared ownership via `Arc` |

`ContextSealedStorage` (`scp-runtime-core/src/context/store.rs`, behind `scp-runtime-core`'s `context-store` feature) seals a running context's store per object with AES-256-GCM under `05-contexts.md` §5.16.2 item 8. Its object ids are keyed and its names are sealed. It implements no `Storage`: a running context writes an object by its object kind and its name, so `ContextSealedStorage` is not in the table above.

### EncryptingAdapter — Per-Value AES-256-GCM Wrapper

`EncryptingAdapter<S: Storage>` (defined in `scp-platform/src/encrypting_adapter.rs`) wraps any `Storage` implementation with per-value AES-256-GCM encryption, making it satisfy the sealed `EncryptedStorage` bound without requiring the inner backend to encrypt natively.

**Key management:** The adapter is initialized with a 32-byte AES-256 key wrapped in `Zeroizing<[u8; 32]>` (cleared on drop). For ephemeral/FFI usage, the key is generated via `OsRng`. For persistent usage, the key derives from the database key (see §17.6 SQLCipher key derivation).

**Wire format:** Each stored value is:

```
nonce (12 bytes) || ciphertext || tag (16 bytes)
```

- **Nonce:** 12-byte random nonce generated via `OsRng` for each `store()` call (96-bit, AES-256-GCM standard).
- **AAD (Additional Authenticated Data):** The storage key string (UTF-8 bytes). This binds each encrypted value to its key path, preventing relocation attacks (moving a ciphertext from one key to another causes decryption failure).
- **Tag:** 128-bit GCM authentication tag, appended after the ciphertext.

**Key names are NOT encrypted** — they pass through to the inner backend unmodified. The `ProtocolRepository` key convention is deterministic and not secret. Only values are encrypted.

**Usage pattern (matching `scp-node` ephemeral mode):**

```rust
use scp_platform::encrypting_adapter::EncryptingAdapter;
use scp_platform::testing::InMemoryStorage;
use zeroize::Zeroizing;

let mut key = Zeroizing::new([0u8; 32]);
OsRng.fill_bytes(&mut *key);
let encrypted = EncryptingAdapter::new(InMemoryStorage::new(), key);
// `encrypted` implements EncryptedStorage — pass to ProtocolRepository::new().
```

### `allow_unencrypted_storage` Feature Gate

The `allow_unencrypted_storage` feature flag in `scp-core` exposes `ProtocolRepository::new_for_testing()`, which accepts any `Storage` without the `EncryptedStorage` bound. This is intended for:

- **Unit tests** (`#[cfg(test)]`) — crate-internal tests get it automatically.
- **Integration test crates** — enable the feature flag in `[dev-dependencies]`.
- **CI** — test harnesses that need raw `InMemoryStorage` without encryption overhead.

Production code (FFI bridges, application nodes, SDK wrappers) must NOT enable this feature. If a production backend does not natively encrypt, wrap it in `EncryptingAdapter` instead.

`scripts/check-shipped-feature-graph.sh` enforces that prohibition mechanically. It resolves each shipped artifact's complete SCP-crate feature set with dev-dependencies excluded, and fails when that set contains any feature its allowlist omits. That allowlist omits `scp-core/allow_unencrypted_storage`, `scp-node/allow_unencrypted_storage`, and `scp-runtime/allow_unencrypted_storage`, and that gate's fixture harness fails when an edit adds one of those three names back to the allowlist.

Per-package resolution alone does not settle a shipped binary's contents, because cargo's resolver 2 unifies normal-dependency features per invocation rather than per package. A command that builds several workspace members at once resolves a union no per-package check inspects. `crates/scp-testing` carries `testing` and `allow_unencrypted_storage` on normal dependency edges, so a workspace-wide `cargo build` once compiled `ProtocolRepository::new_for_testing` into every FFI bridge cdylib. Two mechanisms close that path: root `Cargo.toml` omits `crates/scp-testing` from `default-members`, and the gate resolves a bare `cargo build` at that root as a sixth artifact, so a member that unifies a nullifier into its siblings fails. A shipped artifact therefore compiles no `ProtocolRepository::new_for_testing` at all, because a `cfg` that admits it is off.

The `Storage` trait operates on opaque bytes. Platform-specific encryption happens below:

| Platform | Mechanism | Notes |
|----------|-----------|-------|
| Native (iOS, Android, macOS, Linux, Windows, Python, Node) | `rusqlite` with `bundled-sqlcipher` feature | AES-256 encryption, PBKDF2 with SHA-512 key derivation (256K iterations). Encryption key derived from identity key material stored in platform key custody (Keychain/Keystore). |
| iOS | `NSFileProtectionCompleteUntilFirstUserAuthentication` | Allows background processing while device is locked. Applied to the SQLite database file. |
| Android | TEE-backed key for SQLCipher key derivation | Android Keystore generates the key; SQLCipher uses it for database encryption. StrongBox opt-in only (dramatically slow). |

## 17.6 First-Party Storage Adapters (Client SDK)

| Adapter | Backend | Platform | Good for | Ships in |
|---------|---------|----------|----------|----------|
| `InMemoryStorage` | `HashMap<String, Vec<u8>>` + `RwLock` | All | Testing, CI, short-lived agents | Phase 1 (update for new methods) |
| `SqliteStorage` | `rusqlite` + `bundled-sqlcipher`, WAL mode | Native (all) | **Default production backend** — universal | Phase 2 |
| `FilesystemStorage` | Key -> file path | POSIX systems | Server/CLI, inspectable/debuggable storage | Phase 2 |

Storage selection is the **first and canonical instance** of the general capability-selection principle in §17.17. The rules in this subsection — selection is mandatory, selection fails closed, the runtime never defaults storage, and in-memory storage is dev/test-only — are the storage specialization of the mandatory/fails-closed/never-default requirements (SCP-CAPSEL-8000/8001/8002) and the durability-only-vs-nullifier classification (SCP-CAPSEL-8010/8011) that §17.17 defines for *every* provider capability. Read §17.17 for the general form; this subsection is where it was first stated and remains the worked example.

### In-Memory Storage Is Dev/Test-Only

In-memory storage — `InMemoryStorage` and `EncryptingAdapter<InMemoryStorage>` — is a development and test affordance only. It MUST NOT be used as a production system-of-record.

In-memory storage loses all state on process restart. For SCP, that state includes MLS group state, identity keys, the event log, and provenance records. Losing it on restart contradicts the durability and provenance tenets directly: a restarted node would silently lose its cryptographic membership, its append-only audit trail, and its identity. Production deployments MUST use a durable, encrypted backend — `SqliteStorage` (SQLCipher) is the default.

Under the §17.17 classification, in-memory storage is a **durability-only affordance** (SCP-CAPSEL-8010/8011), not a security nullifier: it forgets state but presents no false guarantee. It fails closed — a restarted node with lost state simply has no state; it cannot silently answer as though the state were intact. It is therefore explicitly selectable in any build, but — like every durability-only arm — never a default, never a fallback, and never the only reachable storage arm in a shipped SDK. Contrast the in-memory identity-resolution backend (§17.17.3), which fails *open* and is a nullifier.

### Storage Selection Is Mandatory

Storage selection is the storage instance of SCP-CAPSEL-8000 (§17.17.1). Storage selection is mandatory. Constructing an `SCP` without an explicit storage choice is an error (`SCP-STORAGE-8000`, the storage-specific error surface of SCP-CAPSEL-8000); there is no default. The two choices are `{type: in_memory}` (development) and `{type: sqlite, ...}` (production). Bridges that can express this requirement at compile time (e.g. the typed UniFFI `StorageConfig` constructor, the required Swift/Kotlin/TypeScript constructor argument) MUST do so; bridges that cannot (the dynamically-typed PyO3 dict, the JSON-string NAPI factory) MUST reject a missing selection at runtime with `SCP-STORAGE-8000`. No bridge or SDK may expose a zero-argument constructor that silently selects a storage backend on the caller's behalf.

### Storage Selection Fails Closed

This is the storage instance of SCP-CAPSEL-8001 (§17.17.1). When a caller selects a durable storage backend (e.g. `Sqlite`) and the backend cannot be opened — bad path, insufficient permissions, corruption, or a wrong key/passphrase — the bridge or builder layer MUST return an error. Silent fallback to in-memory storage, or to no storage at all, is FORBIDDEN.

In-memory storage is reachable only through an explicit in-memory selection (`{type: "in_memory"}`). It MUST NOT be reachable as a degradation path from a failed durable-backend open. A failed durable open is a terminal error the caller observes, not a condition the system silently recovers from by downgrading durability.

### The Runtime Never Defaults Storage

This is the storage instance of SCP-CAPSEL-8002 (§17.17.1). The runtime core (`scp-runtime`) MUST NOT manufacture or default a storage backend. Storage is supplied by the caller at the bridge or builder layer and threaded into the supervisor as a required (non-optional) parameter. This requirement is enforced by the type system — the supervisor construction surface takes storage as a non-`Option` argument, so there is no code path by which the runtime can run without a caller-supplied backend. The choice of backend (durable vs. in-memory) is made once, at the bridge/builder layer, never silently inside the runtime.

### SQLite Is the Universal Default

Via `rusqlite`, SQLite works on every native platform: iOS, Android, macOS, Linux, Windows, Python (PyO3), Node (napi-rs). The Rust core bundles its own SQLite — no system dependency. Platform-specific ORMs (SwiftData, Room, Core Data) are unnecessary; the SDK calls through FFI into the Rust core's bundled SQLite. This is the same pattern Mozilla uses for Firefox mobile.

**SQLite schema:**

```sql
CREATE TABLE kv (
    key TEXT PRIMARY KEY,
    value BLOB NOT NULL
) WITHOUT ROWID;
```

`WITHOUT ROWID` uses a clustered index on the primary key, which is optimal for KV workloads (no secondary rowid lookup). WAL mode enables concurrent readers with one writer. The schema is intentionally minimal — all structure lives in the key convention, not the table schema.

**SQLCipher key derivation.** The SQLCipher encryption key is derived from a dedicated database key using HKDF-SHA-256 (RFC 5869), NOT used directly as a signing key:

```
ikm  = database_key_bytes                  // 32 bytes, generated in platform key custody
salt = SHA-256("SCP-SQLCIPHER-KEY-V1")     // fixed salt, 32 bytes
info = "scp-sqlcipher:" || identifier      // 32 digest bytes — binds key to one identity
prk  = HKDF-Extract(salt, ikm)            // 32 bytes
okm  = HKDF-Expand(prk, info, 32)         // 32 bytes — SQLCipher PRAGMA key
derived_key = hex_encode(okm)             // 64 hex characters, passed via raw-key syntax (x'..')
```

The `ikm` is a 32-byte database key platform key custody generates (iOS Keychain, Android Keystore, macOS Keychain, or OS keyring), and is never a root member's seed, which only a key-event signature opens (`09-security-model.md` §9.7.4.1). The HKDF domain separation (`"SCP-SQLCIPHER-KEY-V1"`) ensures the derived key is distinct from any signing key, preventing cross-protocol attacks. The identifier in the `info` parameter binds the database to one identity — databases for different identities on the same device use different encryption keys.

This derivation is the **raw-key mode**: the caller supplies the 32 database-key bytes and the SQLCipher PRAGMA key is derived deterministically from them. Raw-key mode is the default and is unchanged by the passphrase mode defined below.

#### Passphrase Key-Derivation Mode

Some SDK callers supply a human-chosen passphrase rather than raw key material (for example, a CLI or desktop deployment with no platform key custody and no database key available at database-open time). For these callers, the SQLCipher PRAGMA key MAY instead be derived from a passphrase using **Argon2id**. The caller selects exactly one derivation mode: raw-key (above) or passphrase. The two modes are mutually exclusive — supplying both is a validation error.

Passphrase derivation MUST use the following parameters, which are NORMATIVE and MUST be identical to the platform key-custody Argon2id parameters (§17.8, `FileKeyCustody`):

```
algorithm  = Argon2id
version    = 0x13                              // Argon2 v1.3
m_cost     = 65536                             // 65536 KiB = 64 MiB memory
t_cost     = 3                                 // 3 iterations
p_cost     = 1                                 // parallelism = 1
output_len = 32                                // 32-byte derived key
input      = passphrase (UTF-8 bytes)
salt       = per-database 16-byte salt         // see Salt Persistence below
derived_key = hex_encode(argon2id(...))        // 64 hex characters, passed via raw-key syntax (x'..')
```

A single Argon2id parameterization across the entire codebase is REQUIRED. The passphrase-mode SQLCipher key derivation and the `FileKeyCustody` passphrase-to-wrapping-key derivation MUST share one parameter source; implementations MUST NOT define a second, divergent Argon2id parameter set. The derived 32-byte key feeds the same SQLCipher PRAGMA-key path as raw-key mode (identical `cipher_page_size`, `kdf_iter`, HMAC, and KDF PRAGMAs below).

The passphrase and every intermediate buffer carrying it (and the derived key) MUST be held in zeroizing memory and cleared on drop. The allocator that §9.15 of the security-model spec requires (freed heap memory) also wipes each buffer a dependency frees during the derivation, and the requirement above still binds every buffer SCP owns.

#### Salt Persistence

The Argon2id salt is per-database and persisted, because passphrase derivation MUST be deterministic across process restarts — the same passphrase MUST re-derive the same key, or the database becomes permanently unreadable.

- The salt is generated **once** — 16 bytes from a cryptographically secure RNG — when the database directory is first initialized.
- The salt is persisted to a sidecar file `{dir}/scp.salt`, located **outside** the encrypted `{dir}/scp.db`. The salt is required to derive the key that decrypts the database, so it MUST NOT live inside the encrypted database (that would be a bootstrap deadlock).
- The salt file MUST be written atomically (write to a temporary file, then rename).
- On reopen, the existing `{dir}/scp.salt` is read so the same passphrase deterministically re-derives the same key.

A salt is not secret — it is integrity-relevant only. Its presence and length, however, are load-bearing, so the following conditions MUST fail closed (return an error; the system MUST NOT proceed):

- A missing `{dir}/scp.salt` beside an existing `{dir}/scp.db`. The system MUST NOT regenerate the salt: a fresh salt would derive a different key and permanently brick the existing database.
- A `{dir}/scp.salt` of the wrong length (not 16 bytes).
- A wrong passphrase. SQLCipher rejects the derived key on the first query against the database; the system MUST surface this as a fail-closed error and MUST NOT silently create or open a fresh, empty database.

Only the first-initialization case — no `scp.db` and no `scp.salt` — generates and writes a new salt.

**SQLCipher configuration:**

```rust
// Applied on connection open.
// `derived_key` is the 64-hex-character encoding of the 32-byte derived key
// (raw-key or passphrase mode). It MUST be supplied using SQLCipher's raw-key
// syntax `x'<derived_key>'` (note: `x'..'` inside the SQL string literal), which
// tells SQLCipher to interpret the value as raw key bytes. Plain-quote syntax
// (`'<derived_key>'`) would instead treat the 64 hex characters as a passphrase
// and PBKDF2-stretch them — a redundant second KDF over already-derived key
// material. Raw-key syntax avoids that double-KDF.
//
// `conn` comes from an open that has already run the page-cache
// configuration check, the page-cache buffer probe, and the lookaside call
// below.

// Step 1: the memory-security pragma, in a statement of its own.
conn.execute_batch("PRAGMA cipher_memory_security = ON;")?;

// Step 2: the readback, before the key statement. Anything other than the
// single value `1` (a plain SQLite returns no row) refuses the open.
let on: Option<String> = conn
    .query_row("PRAGMA cipher_memory_security;", [], |row| row.get(0))
    .optional()?;
if on.as_deref() != Some("1") {
    return Err(StorageError::MemorySecurityOff);
}

// Step 3: the key batch.
conn.execute_batch("
    PRAGMA key = \"x'<derived_key>'\";
    PRAGMA cipher_page_size = 4096;
    PRAGMA kdf_iter = 256000;
    PRAGMA cipher_hmac_algorithm = HMAC_SHA512;
    PRAGMA cipher_kdf_algorithm = PBKDF2_HMAC_SHA512;
")?;
```

Every SQLCipher connection that opens a database SCP stores data in MUST set `PRAGMA cipher_memory_security = ON`, which makes SQLCipher wipe memory it frees. Each constructor MUST run the pragma in a statement of its own, then read `PRAGMA cipher_memory_security` back, and MUST fail with its typed storage error unless the query returns the single value `1`, all before the `PRAGMA key` statement runs; a constructor whose connection runs no key statement does both before any statement that reads a page. SQLCipher wipes only blocks freed after the pragma takes effect, so a block that held the key's hex text and was freed while the key statement ran stays readable when the key statement comes first, and a refusal made after the key statement comes after SQLite has already freed such a block unwiped. A plain SQLite returns no row for the pragma, so the readback also proves that SQLCipher is the linked engine. SQLCipher, its embedded SQLite, and SQLCipher's crypto provider (OpenSSL, or CommonCrypto on Apple targets) allocate with the C library's `malloc`, which the wiping global allocator of §9.15 of the security-model spec (freed heap memory) never sees, so the pragma is the only wipe that reaches SQLCipher's freed memory. The pragma wipes only blocks that SQLCipher's allocator frees, and two SQLite pools reuse their slots without freeing them through that allocator. The per-connection lookaside pool keeps a parsed key, statement text, or a bound value in a slot until the connection closes. The page cache's bulk block, allocated once per cache, keeps the decrypted plaintext of a page that a rollback, truncation, or cache shrink dropped. A page-cache buffer that a process hands SQLite with `sqlite3_config(SQLITE_CONFIG_PAGECACHE, buf, sz, n)` before SQLite starts does the same: SQLite serves pages from its slots and returns a freed slot to its own free list without calling `sqlite3_free`. Every such connection therefore MUST run with both pools off and with no page held in a page-cache buffer slot:

- **Page-cache bulk block.** When SQLite starts, it reads a page count from its global page-cache configuration, and each page cache it creates afterwards allocates a bulk block of that many pages unless the count is 0. Before the first constructor in a process opens any connection, the constructor calls `sqlite3_config(SQLITE_CONFIG_PAGECACHE, NULL, 0, 0)`, which sets the count to 0 and configures no page-cache buffer. SQLite accepts the call only before it starts and returns `SQLITE_MISUSE` after it has started, so, while no code starts SQLite on another thread during the call, `SQLITE_OK` shows that SQLite had not started and will start with no bulk block, whatever options compiled it. The process makes the call once and records its result, and every constructor reads that record before it opens any connection. SQLite offers no way to read the count back after it starts.
- **Lookaside.** Each constructor calls `sqlite3_db_config(db, SQLITE_DBCONFIG_LOOKASIDE, NULL, 0, 0)` on its connection before the connection's first statement. The call returns `SQLITE_BUSY` while any slot is in use, so `SQLITE_OK` proves the pool is off.
- **Page-cache buffer.** Before it opens its connection, each constructor opens a throwaway in-memory connection, sets its page size with `PRAGMA page_size = 512`, runs one statement on it that writes a page, closes it, and calls `sqlite3_status64(SQLITE_STATUS_PAGECACHE_USED, &current, &high_water, 0)`. The configuration call above configures no buffer and so discards a buffer that code configured before it; a buffer reaches SQLite only through code that reconfigures SQLite after that call. SQLite counts a page-cache buffer slot in that status only while a slot is checked out, and the high-water mark keeps the largest count since SQLite started, so a configured buffer has served the throwaway connection by then and a high-water mark of 0 shows that no buffer slot has held a page in this process. The check runs before the constructor's own connection opens because opening a connection already checks a buffer slot out, and the connection's first statement reads the database's pages into slots; a check made after either would leave that connection's pages in slots that return to SQLite's free list unwiped. SQLite asks a page-cache buffer only for blocks of at least one page of the asking connection's page size: a cached page with its header, or a scratch block of one page or of one page plus 8 bytes. 512 bytes is the smallest page size SQLite allows, and the throwaway connection's statement asks for a 512-byte scratch page. It therefore draws a slot from every buffer whose slots could serve any connection, unless every slot is already in use, and then the high-water mark is already above 0. A buffer whose slots are smaller than 512 bytes passes the check and never holds a page. The constructor fails when the high-water mark is above 0.

A constructor whose recorded configuration result is not `SQLITE_OK` MUST fail with its typed storage error and open no connection, the page-cache buffer probe's connection included. Code that starts SQLite in the process before the first constructor's configuration call therefore makes every constructor in that process fail until the process exits. Only code that links the same copy of SQLite can start it first. The Swift SDK links SCP's SQLCipher statically into the host application, so `AppleStorage` and the application's own SQLite calls share it. The Python, Node, and Kotlin artifacts and the `scp-node` and `scp-relay` binaries keep their SQLite symbols private. A constructor whose lookaside call does not return `SQLITE_OK` MUST close the connection before any statement runs on it and fail with its typed storage error. A constructor whose page-cache buffer high-water mark is above 0 MUST fail with its typed storage error before it opens its connection.

The throwaway in-memory connection of the page-cache buffer check is the one SQLCipher connection these requirements exempt: it sets no key and no pragma, and its lookaside pool stays on. It opens no database SCP stores data in and holds no data, so no block it frees and no slot it leaves holds a secret.

The readback and the three checks read SQLite's state, and code in the same process can change that state. While no code in the process reconfigures SQLite and no code starts SQLite on another thread while the configuration call runs, the readback proves that the pragma is on, the recorded configuration result proves that SQLite started with a page count of 0, the lookaside call proves that the connection has no lookaside pool, and the buffer probe proves that no page-cache buffer slot has held a page in this process. Two limits apply. The first, a limit of all four, is code in the same process that reconfigures SQLite, by any call. Its forms include:

- calling `sqlite3_config(SQLITE_CONFIG_PAGECACHE, ...)` with a page count other than 0 after a constructor's configuration call and before SQLite starts, or after `sqlite3_shutdown`, after which every page cache allocates a bulk block although the recorded result is `SQLITE_OK`;
- installing a custom page cache with `sqlite3_config(SQLITE_CONFIG_PCACHE2, ...)` before SQLite starts, which SQLite offers no way to read back;
- calling `sqlite3_shutdown` and then `sqlite3_config(SQLITE_CONFIG_MALLOC, ...)` with an allocator that does not wipe: SQLCipher installs its wiping allocator wrapper only once per process, so after that reconfiguration freed blocks go unwiped while the readback still returns `1`;
- resetting the `SQLITE_STATUS_PAGECACHE_USED` high-water mark with `sqlite3_status(SQLITE_STATUS_PAGECACHE_USED, &current, &high_water, 1)`, after which a buffer that has held pages reads 0;
- calling `sqlite3_shutdown` and then installing a page-cache buffer with `SQLITE_CONFIG_PAGECACHE` or a custom page cache with `SQLITE_CONFIG_PCACHE2` after a constructor's page-cache buffer check and before its open, after which the constructor's connection keeps its pages in that buffer or cache although the check read 0.

The second, a limit of the recorded configuration result, is code in the same process that starts SQLite on another thread while the configuration call runs. SQLite reads the page count when its page-cache startup runs and marks itself started only at the end of its startup, after that read, and `sqlite3_config` takes no lock (SQLite documents it as not thread-safe). A configuration call that runs between that read and the end of the startup therefore returns `SQLITE_OK`, and every page cache allocates a bulk block of the page count the startup read, although the recorded result is `SQLITE_OK`. Only code that links the same copy of SQLite and starts it without a constructor's configuration call can be that other thread, so in the Swift SDK it is the host application's own SQLite calls; every constructor and `AppleStorage` make the call first and wait for its result.

§9.15 lists the copies that neither wipe reaches, memory SQLCipher's crypto provider obtains from `malloc` among them.

### One Opener per Durable Directory

A `SqliteStorage` takes an exclusive advisory file lock on `{dir}/scp.db.lock` before it opens `{dir}/scp.db`, and it holds that lock until it releases its database connection. The lock admits one opener, meaning one `SqliteStorage`, per directory (red-hat finding RED-1002). A writer is any task that holds a reference to the store through which the task can write, whichever owner spawned the task. The tasks in a Supervisor's hierarchy (ADR-049, the actor-per-context concurrency model, Decision 16), such as context actors, key-package actors, and supervisor background tasks, and the tasks of a node that an SDK instance started on its own store are writers today; that list names indicators, and the reference decides membership.

The following requirements bind every opener and every owner of a `SqliteStorage` directory:

- **One opener per directory.** An open of a directory whose lock another `SqliteStorage` holds, in the same process or in another process, MUST fail with a typed lock-still-held error and MUST NOT open the database. The opener MUST NOT wait for the lock, and it MUST NOT fall back to another backend (see Storage Selection Fails Closed above).
- **Release after the Supervisor drain.** A store MUST release its lock and its database connection only after every writer in a Supervisor's hierarchy has exited. An SDK instance shutdown (ADR-048, SCP as a first-class multi-instance SDK object, §5) and a bridge storage close MUST NOT release the lock while any such writer can still write.
- **Reopen after a completed shutdown succeeds on the first attempt.** When a shutdown reports that every writer in a Supervisor's hierarchy exited before its deadline and the store released its connection, an open of the same directory in the same process MUST succeed on its first attempt. A caller MUST NOT need retries, sleeps, or polling to reopen the directory.
- **A closed store refuses operations.** After a store releases its connection, every operation on that store handle MUST fail with a typed closed-store error. A closed store MUST NOT reopen its database implicitly.
- **A timed-out shutdown keeps the lock.** When the bounded shutdown wait of ADR-048 §5 expires before every writer in a Supervisor's hierarchy exits, the bridge returns `ShutdownOutcome::TimedOut`. The drain continues past the deadline, and when the last writer in the Supervisor's hierarchy exits, the bridge closes the store, and a close that succeeds releases the lock. Until the store releases its lock, an open of the same directory in the same process fails with the typed lock-still-held error, so no moment exists at which two openers hold one directory.
- **A panicked drain keeps the lock.** When the Supervisor drain panics, before or after the deadline, the bridge does not close the store, and the store keeps its lock until the last reference to the store drops. Until then, an open of the same directory in the same process fails with the typed lock-still-held error.
- **A refused close keeps the lock.** When SQLite refuses to release a store's connection, the store keeps its connection and its lock. An open of the same directory in the same process then fails with the typed lock-still-held error.

ADR-049, the actor-per-context concurrency model, Decision 16 records how the runtime makes every writer in a Supervisor's hierarchy exit before shutdown returns.

### Connections at Process Exit

SQLCipher frees its crypto provider, private heap, and mutexes when the process exits, through an exit handler it registers when SQLite starts and through a static finalizer. On the OpenSSL provider, libcrypto frees its state through an exit handler it registers on first use. A thread that runs SQLCipher code after that teardown begins, including a statement, a close, or an open, reads freed memory.

Each SDK instance, node, and relay tracks the SQLCipher connections it opens in one connection fence, an object that holds its state itself and never in process-global state. A store keeps the fence it opened under and opens any further connection under the same fence.

- Once SQLCipher's or libcrypto's exit teardown begins, no thread MUST run SQLCipher code on a connection an SDK instance, a node, or a relay opened. A connection left open and untouched at exit is permitted.
- When the process begins to exit, every later open through an SDK instance, node, or relay, and every later operation on a connection one of them opened, MUST fail with the typed closed-store error without running SQLCipher code. Every store reports that refusal as its own closed-store error: a store whose error type had no closed variant gains one.
- An operation already running when exit begins MAY finish. The implementation waits a bounded time for it, then interrupts it, and when it is still running at the bound, ends the process with status 70 without running later exit handlers.
- A connection fence enters its fenced state only when the process is ending: in the fence's exit handler, and in the executable entry function below after the runtime's bounded shutdown. No other code path compiled into a shipped artifact fences a fence, because a fenced store leaks its connections instead of closing them, and a leaked connection keeps its key and its decrypted pages in memory unwiped while the process continues.
- A library function that opens stores on its caller's behalf, such as a node's site-hosting function, opens them under a fence its caller supplies and closes them itself when it stops. A task can still hold a clone of such a store after the function returns, for example after a drain that timed out. When the function closed the store, the clone reports its store's closed-store error. When the function left the store open, the clone keeps working on a connection the fence still tracks, and the drop of the last clone closes the connection. Either way the process continues, and the fence fences that connection only if the process ends first.
- An executable MUST NOT end the process through the C library's `exit` while a store it opened can still run SQLCipher code. It runs its body through one entry function that builds its runtime and its fence, passes the fence to the body, runs the body, shuts the runtime down with a bounded wait, fences its connections, and then returns from `main`. The body opens every store under that fence, and passes it to every library function that opens stores for it. On Windows, where a fence registers no exit handler, the entry function's fence is the only fence that fences.
- libcrypto's exit handler frees the state of every thread that used libcrypto without taking a lock, so a thread that ends while the handler runs frees the same memory a second time. Threads end during exit: a fenced writer returns, and a runtime's worker threads finish. libcrypto MUST NOT run its exit teardown in a process whose SDK instance, node, or relay opened a connection. Before SQLite starts, the first connection fence in a process initializes libcrypto with its option that registers no exit handler (`OPENSSL_INIT_NO_ATEXIT`), and a fence's construction fails with a typed error when that initialization fails. The operating system reclaims libcrypto's memory when the process ends.

Each fence counts its own wait. The C library runs one exit handler at a time, so a process whose fences each have an operation in progress at exit waits one grace period per such fence, and up to one bound per fence before it ends the process. Each fence registers one exit handler, which stays registered until the process ends because the C library offers no way to remove one. A fence that is dropped frees its state; its handler entry, a few bytes, finds nothing at exit. An owner that constructs instances in a loop passes one fence to each of them instead of constructing one per instance.

Limits:
- A fence constructed after SQLCipher's teardown began, or still under construction when exit begins, opens its probe connection unfenced, and the probe can read freed memory.
- On Apple platforms and on glibc (observed through glibc 2.39), `exit` takes no lock against a second thread calling `exit` while a handler runs, so a second `exit` can run SQLCipher's handler while the first is still waiting for an operation to finish.
- A thread that holds a connection's lock and blocks on the exiting thread never releases the lock: a host callback that runs while a store holds its lock, or a Python call that needs the interpreter lock the exiting thread holds. The fence reaches its bound and ends the process with status 70, and the transaction in progress is lost.
- On Apple platforms, the host application and the Swift SDK's `AppleStorage` open their own connections on the same SQLCipher copy, and nothing fences those connections.
- The Kotlin SDK on Android opens its connections on a separate SQLCipher copy (`net.zetetic:sqlcipher-android`). Whether that copy runs a teardown at exit is unverified, and no fence covers its connections.
- On Windows, the C runtime's exit registration takes no argument, so a fence registers no exit handler. A library host, such as `python.exe` with the PyPI wheel or `node.exe` with the npm addon, relies on process exit terminating every other thread before SQLCipher's `DllMain` teardown runs. That reliance rests on two unverified claims: that `ExitProcess` terminates every other thread before SQLCipher's `DllMain` runs, and that SQLCipher's `DllMain` is the library's `DllMain`. A thread terminated while it holds the heap lock or a SQLite mutex can make the teardown hang or end the process.
- On Windows, an executable fences only the fence its entry function built, and only on the path that returns from that function. A path that reaches the C runtime's `exit` another way, such as a dependency that calls `exit` itself, and a store opened under a fence other than the one the entry function passed, run SQLCipher's teardown unfenced.
- The option takes effect only on libcrypto's first initialization. When other code in the process initialized the same libcrypto copy first, such as a Node host whose own OpenSSL the addon's SQLCipher binds to, or a Python interpreter that imported `ssl` before the SDK on a build that links the system libcrypto, libcrypto keeps its exit handler, and a thread that ends while it runs can free libcrypto's thread state twice. The PyPI wheel compiles a private libcrypto copy, so its fence's initialization is the first.
- A build that links libcrypto for an Apple target (an Apple host with `OPENSSL_DIR` set, or a non-Apple host building an Apple target) makes no initialization call, so libcrypto keeps its exit handler.
- A process ended without exit handlers (`_exit`, `abort`, a fatal signal, an operating-system kill) runs no teardown, so no thread reads freed memory; the database stays consistent through SQLite's atomic commit and the transaction in progress is lost.

### Browser Clients Run Storage In-Process

Per ADR-057 (which supersedes ADR-055's browser-deployment conclusion), a browser SCP client runs the participant protocol in-tab with keys on-device — it is not a custodial remote thin client. Its persistence is therefore its own concern, held in a browser-local key/value store (`IndexedDB`, or a wa-sqlite/OPFS backend), never a server's.

The in-browser client persists **per-context participant state as a self-contained snapshot** written after every state-mutating operation and read back when a tab reopens. A snapshot captures the MLS crypto state (group tree, epoch secrets, key schedule, and the on-device MLS signer), the §9.16 sender-key state (local key, the per-sender key store, epoch high-water floors, and the receive-replay tracker), the canonical event-log event stream, the membership set with per-member sequence counters, a §9.9.3 checkpoint (the event-log Merkle root), and the **receive buffer** — decrypted messages awaiting delivery to the application. The receive buffer is persisted deliberately: a message decrypted before the tab closed is delivered **exactly once** on reopen rather than lost, and it *cannot* be re-obtained from the relay, because decrypting it already advanced the forward-secrecy ratchet whose advance is itself persisted (the relay would re-deliver a ciphertext the restored group can no longer open). Persisting the buffer keeps the anti-replay floors consistent with the persisted ratchet — both advance together on decrypt and are captured together.

**Pending pre-join material is also persisted**, as a distinct per-context pending-join record stored separately from the per-context snapshot: the private half of a key package that has been generated but whose Welcome has not yet arrived. Persisting it lets an **interrupted join resume** after a reopen instead of stranding a consumed key package. The pending blob is bound to the owning identity and the context it is for, and those bindings are verified on restore, so a swapped or mislabeled blob is rejected fail-closed.

Both the receive buffer and the pending material hold decrypted / private key material, so — like the rest of the snapshot — they rely on the store's authenticated encryption at rest (below).

Four integrity and durability properties are mandatory:

- **Crash consistency.** A single-tab client has no server-side actor to serialize writes; instead each snapshot is a single atomic write of one blob per context. A crash leaves either the last fully-committed snapshot or the prior one — never a torn intra-context state. On restore, the checkpoint is recomputed from the reconstructed event log and compared to the recorded Merkle root; a mismatch fails the restore closed rather than resuming an inconsistent context. The recorded root lives inside the same blob, so this checkpoint is a torn-write / corruption / truncation consistency guard on the **event log**, not a whole-blob tamper-resistance mechanism — the MLS state, sender keys, and anti-replay floors are outside it. Because the receive buffer round-trips through the snapshot, ordinary state loss is bounded to the **last un-persisted mutation**, not to decrypted-but-undrained messages in general. The one true-loss case is narrow: a message whose decrypt advanced the ratchet in memory but whose follow-on snapshot write then *failed* before committing. That failure is not swallowed — it **poisons the context** (the durable snapshot is now strictly older than the live in-memory state, which have diverged), so every further operation on that context is refused and the client recovers by reconstructing from the last durable snapshot rather than silently continuing on a forked state.
- **Authenticated encryption at rest.** The snapshot carries raw private key material (the MLS signer and epoch/HPKE secrets, the sender keys), the decrypted receive buffer, and the anti-replay floors. It is neither self-encrypting nor self-authenticating; the browser-local store MUST provide **authenticated** encryption at rest (an AEAD-backed store, not merely a confidential one). Confidentiality keeps the keys and plaintext secret; **authentication is the *sole* defense for whole-blob authenticity — the protocol itself does not defend against rollback or resurrection of a persisted blob.** Only the store's AEAD prevents a rolled-back blob from lowering a persisted replay floor and re-opening the §9.16 replay window on restore, or a deleted-on-close blob from being resurrected (the event-log checkpoint above does not cover those fields, and the ordered write-behind flush that a close relies on is likewise an embedder obligation). The browser tab is the platform-layer custody and plaintext boundary in this model (ADR-057), so page hardening (CSP, SRI, COOP/COEP) is load-bearing for confidentiality, not optional.
- **One holder per store.** A store has at most one holder at a time, counting every client that can reach its data: every client over one storage object, and, for a browser store, every tab, worker and page of the origin that opens its database. A client claims the store when it is built, before it reads anything, and gives the store back when it closes or is dropped. A client built while another holds the store fails with `SCP-STORAGE-8018` and reads and writes nothing, and every store operation of a closed client fails with `SCP-CTX-2159`. The rule exists because a client's state holds single-use values: a sender-key generation (§9.16), an MLS message key, an MLS epoch from which one Commit advances the group, and the private key of a KeyPackage that awaits its Welcome. Two holders that each acted on one such value would each release output from it: two messages under one generation, of which receivers drop the second as a reuse; one (sender_did, sequence) pair on two messages; two Commits from one epoch, which fork the group; or a second KeyPackage whose private key overwrites the first's, so the first Welcome cannot be opened. A repeated nonce is not an outcome: an MLS message nonce carries a random 4-byte reuse guard, so two messages under one MLS key repeat a nonce with probability 2^-32 per pair, and the sender layer draws a random 96-bit nonce for each message. A conditional write does not enforce this rule, because the browser store answers a write from its in-memory copy before the durable transaction runs, and the client releases the operation's output by then.
  - The browser `IndexedDB` store takes an exclusive Web Locks lock named after its database when it opens, with `ifAvailable`, and holds the lock until it closes; its close waits for every queued write to land first, so the next holder loads all of them. Web Locks span every window, tab, frame and worker of one origin and are not re-entrant, so a second open of the database anywhere in the origin, the opening tab included, fails with `SCP-STORAGE-8018`. On a platform with no Web Locks API the open fails with `SCP-STORAGE-8018`. The store never steals the lock, and a store whose lock another context steals fails closed, as on a durable-write fault.
  - Every storage adapter, an embedder's included, admits one holder through its claim and answers a conditional write from the data its one holder sees; an adapter whose data another holder can reach holds that data exclusively. The TypeScript browser package ships `checkJsStorageConformance`, which checks an adapter against both rules with two holders.
- **Superseding records take a conditional write.** Four records hold a value that a later value supersedes: a context's snapshot, a context's read marks (`09-security-model.md` §9.10.2, "The point it last read"), a context's pending-join record, and the node-list state with each operator's floor (`09-security-model.md` §9.6.3 step 3). A client writes and deletes each of them only as a conditional write: the store replaces or deletes the value under the key only while the value stored there is the one the client last read or wrote there, or the key is absent where the client read it absent. The store compares the two by revision, the SHA-256 of the value's bytes, which it keeps beside each value, and it reads, compares and writes in one transaction. Under the one-holder rule no write is refused; the comparison guards against an adapter that breaks the rule. A refused write changes nothing in the store, and the client then holds the stored value, never its own. The node-list reader adopts the stored state and reports the refresh superseded (`SCP-STORAGE-8017`), and its next refresh starts from that state. A context whose snapshot, read-mark or pending-join write the store refused is poisoned, as for a failed write; a client built over the store after the poisoned one closes restores the stored snapshot. A browser store that answers from an in-memory copy compares against that copy at once and compares again in the durable transaction, and a durable refusal fails the store closed, as a durable-write fault does.

Storage selection remains explicit and fails closed (see below): a browser client is constructed with its store, and a durable-backend open failure is a terminal error, never a silent downgrade.

A **custodial remote thin client** — the node holding the protocol engine, MLS group state, custody, event log, and persistent storage, with the browser issuing operations over RPC/WebSocket — remains a valid *opt-in* secondary mode for users who explicitly choose convenience over self-sovereignty (ADR-057 Alternatives). It is not the default and not what "browser client" means.

### PostgreSQL Is NOT First-Party for Client Storage

The client SDK does not need Postgres — SQLite covers all native platforms including server-side agents. Server-side deployments wanting Postgres can implement the 6-method trait trivially. PostgreSQL IS first-party for the `BlobStorage` trait (relay storage) — see section 17.7.

### FilesystemStorage

Maps keys to file paths: `{base_dir}/{key}` where `/` in keys maps to directory separators. Values are written atomically: create any missing parent directories, write a temp file whose name starts with `.tmp.`, fsync it, rename it over the key's file, and fsync the key's directory. Every directory on the key's path is also made durable, including one that another put created or that a concurrent delete removed and a put recreated. A put creates the key's directories and fsyncs the parent of every directory from the key's directory up to and including `base_dir`. It keeps no record of which directories are durable, because another process or another store can remove a directory and recreate it at any time. A concurrent delete can remove an empty directory after a put created it and before the put wrote its temp file there; the put then creates the directories and fsyncs their parents again, and retries the write once. A second removal fails the put with an error, never a false success. Creating a store whose `base_dir` is missing creates it and fsyncs the parent of each directory it created. A put that returned therefore survives a power loss, and a later put cannot survive one while an earlier put does not. The directory fsyncs exist on Unix only; on other platforms a put's file contents are durable, but its rename and its directories are not guaranteed to be. A temp file is never a key: `list_keys` and `delete_prefix` skip every file whose name starts with `.tmp.`, and a key component may not start with `.tmp.` (section 17.3), so no key is skipped. Useful for server-side deployments where inspectability matters (debugging, backup, migration). Not recommended for mobile or performance-sensitive use.

```
base_dir/
  context/
    {context_id}/
      state          # serialized ContextState
      membership/
        {did}        # serialized role string
      event/
        00000000000000000001  # serialized event
```

## 17.7 First-Party BlobStorage Adapters (Relay/Server)

Relay blob storage is a provider capability governed by the general capability-selection principle (§17.17): the backend selection is mandatory and fails closed (SCP-CAPSEL-8000/8001), the runtime never defaults it (SCP-CAPSEL-8002), and `InMemoryBlobStorage` is a durability-only development arm (SCP-CAPSEL-8010/8011) — explicitly selectable, never a default or fallback, never the sole reachable arm in a shipped relay.

| Adapter | Backend | Good for | Ships in |
|---------|---------|----------|----------|
| `InMemoryBlobStorage` | `HashMap` + secondary index | Testing, dev | Phase 1 (exists) |
| `SqliteBlobStore` | `rusqlite` | Personal relays, agent workstations, small deployments | Phase 2 |
| `RedbBlobStore` | redb (pure Rust B-tree DB) | Medium relays, embedded scenarios | Phase 2 |
| `PostgresBlobStore` | `sqlx` + PostgreSQL | Production/enterprise relays | Phase 5 |
| `S3BlobStore` | `aws-sdk-s3` (Apache-2.0) | Large-scale relays, cloud deployments | Phase 5 |

`PostgresBlobStore` and `S3BlobStore` are compiled only into a relay or node binary built with that binary's `cloud-blobs` feature, which is off by default. The default build and the container image carry neither, so an operator who selects `postgres` or `s3` builds the binary with `--features cloud-blobs`. A binary whose build did not compile the selected backend fails closed on that selection, with an error that names the missing feature, and opens no other store (SCP-CAPSEL-8000/8001). The rule applies to each backend on its own, so a build that compiled only one of the two fails closed when the other is selected. Cargo unifies `scp-transport`'s features across every package one invocation builds, so one binary's `cloud-blobs` compiles both backends into the other binary when a single invocation builds both. `scp-node --self-host` stores blobs only in SQLite, so it exits on either selection in every build, with an error that names `--self-host` rather than the feature. `scp-node --ephemeral`, which only a `testing` build compiles, stores blobs only in memory and exits on either selection the same way, with an error that names `--ephemeral`. The two backends stay out of the default build because of what they add to it: the `sqlx` PostgreSQL client and the AWS S3 client pull in crates the default build does not otherwise carry. On `x86_64-unknown-linux-gnu`, the container image's target, `cargo tree -p <binary> -e normal --prefix none` lists 72 more distinct crates for `scp-relay` with `cloud-blobs` than without it (354 against 282), and 56 more for `scp-node` (396 against 340), measured on 2026-09-27. A shipped artifact that needs neither backend should not compile, audit, or ship those crates, and an operator who needs one opts in at build time.

### Why redb

Pure Rust (no C/C++ dependency), stable on-disk format (v3), active maintenance, better write performance than SQLite for KV workloads. Fills the gap between SQLite (personal) and PostgreSQL (production). Replaces sled in all spec references — sled is in perpetual beta with an unstable on-disk format, violating the "no DOA decisions" tenet.

### Why S3-Compatible

One adapter covers the entire S3-compatible ecosystem: AWS S3, MinIO, Ceph, SeaweedFS, Garage, Cloudflare R2, Backblaze B2. Uses `aws-sdk-s3` (Apache-2.0 license). Documented as "S3-compatible object storage," not "AWS S3." The object store MUST implement conditional writes (`If-None-Match: *` and `If-Match` on `PutObject`, `If-Match` on `DeleteObject`) atomically, so that of two concurrent conditional writes to one key exactly one succeeds; the delete claims below rely on it, and a store that does not cannot back this node.

**S3 key layout:**

```
{bucket}/
  claims/{blob_id_hex}/{routing_id_hex}  # the row: metadata has its generation, stored_at, lifetime and recipient hint; body is its delete claims (concatenated 32-byte hashes)
  blobs/{blob_id_hex}/{routing_id_hex}/{generation} # the row's content, one object per generation
  routing/{routing_id_hex}/r/{blob_id_hex} # routing index of a retained record (empty object, metadata has stored_at, admission and branches)
  routing/{routing_id_hex}/t/{blob_id_hex} # routing index of a TTL blob (empty object, metadata has stored_at and expires_at)
  expiry/{expires_at}/{blob_id_hex}/{routing_id_hex} # expiry index (for efficient TTL enforcement via prefix listing)
```

### SqliteBlobStore Schema

```sql
CREATE TABLE blobs (
    routing_id BLOB NOT NULL,
    blob_id BLOB NOT NULL,
    recipient_hint BLOB,
    blob_ttl INTEGER,          -- NULL: a retained record (09-security-model.md §9.10.12)
    stored_at INTEGER NOT NULL,
    expires_at INTEGER,        -- NULL: never expires
    admission INTEGER,         -- a retained record's admission counter; NULL on a TTL blob
    branches INTEGER NOT NULL DEFAULT 0, -- a retained record's branch mark; 0 on a TTL blob
    blob BLOB NOT NULL,
    delete_claims BLOB NOT NULL DEFAULT x'', -- a TTL row's delete claims, concatenated 32-byte hashes
    PRIMARY KEY (routing_id, blob_id) -- the same bytes at two routing ids are two rows
) WITHOUT ROWID;

CREATE INDEX idx_blob ON blobs (blob_id);
CREATE INDEX idx_routing ON blobs (routing_id, stored_at, blob_id);
CREATE INDEX idx_expiry ON blobs (expires_at);
```

**Retained records and the lifetime filter.** A retained record (`09-security-model.md` §9.10.12) carries no TTL and an admission counter, the order the node admitted it in at its routing id, which every backend persists with the record: the `admission` column here and in PostgreSQL, the serialized `StoredBlob` in redb, and the routing object's metadata in S3. A retained record also carries its branch mark, the bound's recorded decision of `09-security-model.md` §9.10.12 "Per-operator branch bound": for a kind whose selection keeps branches (`scp:cad:` and `scp:nls:`), bit `i` is set when the selection keeps the record under the branch of its `i`-th `record_sig`, and the mark is 0 for every other kind and for a TTL blob. Every backend writes the mark in the write that stores the record (the `branches` column here and in PostgreSQL, the serialized `StoredBlob` in redb, and the blob and routing objects' metadata in S3), and `BlobStorage::set_branches` rewrites it for a stored retained record. `BlobStorage::query` takes a lifetime filter (any, retained only, TTL only) that every backend applies before its limit, inside the query: the SQL backends in the `WHERE` clause, redb and the in-memory store before they copy a body, and S3 by listing only the class prefix the filter names (`r/` or `t/`) and reading each routing object's metadata before any body, so S3 reads no body of a blob the filter drops or the limit cuts. An overwrite of a row leaves no routing or expiry index entry of the row it replaces (S3 deletes those objects, redb those multimap entries), and S3's TTL purge re-reads a blob's metadata before it deletes it and skips a retained or unexpired blob.

**Delete claims.** A TTL blob carries its delete claims (ADR-004 operations 1 and 5): each a 32-byte `delete_token_hash`, at most 16, in the order added. Every backend persists them with the blob, so they survive a restart: the `delete_claims` column here and in PostgreSQL, the `claims` table in redb, and the `claims/` object in S3. A row is keyed by its `routing_id` and `blob_id` together, so the same bytes stored at two routing ids are two rows, each with its own claims, and a write at one changes nothing at the other. `BlobStorage::store_claimed` stores a TTL row with the PUBLISH's claim, or adds the claim to the live row at that pair, in one atomic step, and adds none to a live row that holds no claim. A plain store writes its row with no claim, and a delete or TTL purge drops the row's claims with it, so a claim lives exactly as long as the row it was added to; In S3 the claims object is the row, and it names the random `generation` each store draws for the row's blob object, so a store at the pair writes a blob object of its own and never overwrites the one an earlier claims object names. `BlobStorage::redeem_delete_claim` checks and removes a claim from every row of its `blob_id` that holds it in one atomic step (a transaction in the SQL backends and redb; in S3 a conditional write of each row's claims object, after which the redemption deletes the blob object of that generation only when its write left the claims object with no claim, so the delete never reaches a row a later store wrote) and deletes each row with its last claim, so two `DELETE`s that present one token remove one claim.

### RedbBlobStore

Uses redb's native table API with two tables:

- `blobs: Table<&[u8; 64], &[u8]>` — blob_id || routing_id -> serialized StoredBlob
- `routing: MultimapTable<&[u8; 32], &[u8; 32]>` — routing_id -> blob_id set
- `claims: Table<&[u8; 64], &[u8]>` — blob_id || routing_id -> the TTL row's delete claims, concatenated 32-byte hashes

TTL enforcement via periodic scan of the blobs table (redb does not support secondary indexes natively; the routing multimap serves as the primary index for listing).

### 17.7.1 Streaming API

The `BlobStorage` trait provides streaming variants of `store` and `get` for backends that can avoid full in-memory materialization. All streaming methods have default implementations that delegate to their `Vec<u8>` counterparts, so existing adapters work without modification.

**Types:**

- `BlobMetadata` — all `StoredBlob` fields except `blob: Vec<u8>`, plus an optional `content_length: Option<u64>`. Returned by streaming get so metadata is available before the body stream is consumed.
- `BlobBodyStream` — `Pin<Box<dyn Stream<Item = Result<Bytes, StorageError>> + Send>>`. The body of a blob as a stream of chunks.

**Trait methods (with defaults):**

- `store_streaming(routing_id, blob_id, recipient_hint, lifetime, content_length: Option<u64>, body: BlobBodyStream) -> Result<BlobMetadata, StorageError>` — Default: collects stream to `Vec<u8>`, delegates to `store()`, drops the blob body from the result.
- `get_streaming(blob_id) -> Result<Option<(BlobMetadata, BlobBodyStream)>, StorageError>` — Default: calls `get()`, splits `StoredBlob` into metadata + single-chunk stream.

**Content length:** `store_streaming` accepts an optional content length hint. Backends MAY use this for pre-allocation or capacity checks. Backends MUST NOT trust it for security decisions — the actual streamed length governs.

**blob_id computation:** For `store_streaming`, the caller provides the `blob_id` (SHA-256 of the complete blob content). The relay computes this incrementally via streaming SHA-256 as it receives the blob over the wire, before calling `store_streaming`. The storage layer does not re-hash.

**Native overrides:** Backends where streaming is materially beneficial (S3, future PostgreSQL large objects) override the defaults. The `S3BlobStore` streams to and from S3 through the AWS SDK's `ByteStream` and never buffers a whole blob. A streaming store holds at most one 8 MiB part in memory. A body that ends within the first part goes up as one `PutObject` of its exact length, and a longer body goes up as a multipart upload, which the store aborts on any failure so the object stays unchanged. The `content_length` hint is advisory: it sizes only the first buffer, never the request, and the stored `content_length` is the number of bytes the body yielded.

## 17.8 Platform-Specific Key Custody

Key custody is the `KeyCustody` trait ADR-006 defines, named here for completeness of the persistence picture. Its backend selection is mandatory, fails closed, and is never defaulted (§17.17). Its in-memory arm holds plaintext keys, so it is a **security nullifier** rather than a durability-only affordance and must be provably absent from a shipped production artifact (SCP-CAPSEL-8012, realized by ADR-062, capability injection). A caller creating an identity through an FFI bridge selects the backend with the request value `encrypted_file` or `os_keystore`, which `03-identity.md` §3.2.2 defines, and the Apple, Android and host rows below name the value that reaches each of their stores.

| Platform | Key storage | Key types | Notes |
|----------|-------------|-----------|-------|
| iOS and macOS | the Keychain, `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`, for the seed of an operational key or an HPKE key; the seed envelope of a root or pre-rotation key, which a passkey opens | composite signing, MLKEM1024-P384 | A caller reaches this store as `os_keystore`, through a `KeyCustodyProvider` passed to `identity_create_with_custody` (`03-identity.md` §3.2.2) |
| Android | a Keystore AES-256-GCM key, held in the TEE or StrongBox, that encrypts the seed of an operational key or an HPKE key; the seed envelope of a root or pre-rotation key, which a passkey opens | composite signing, MLKEM1024-P384 | StrongBox is slower and opt-in. A caller reaches this store as `os_keystore`, through a `KeyCustodyProvider` passed to `identity_create_with_custody` (`03-identity.md` §3.2.2) |
| Browser | a non-extractable WebCrypto AES-256-GCM key in IndexedDB that encrypts each operational key's seed; the seed envelope of a root or pre-rotation key, which a passkey opens | composite signing, MLKEM1024-P384 | Storage is ephemeral in a private window. A script that runs in the page's origin can ask the key to decrypt a seed, so it can copy the seed |
| Python, Node, and server hosts | operational keys' seeds in `FileKeyCustody`'s encrypted key file at `$HOME/.scp/keys.bin`, or in SQLCipher-encrypted SQLite, or an HSM under a separate principal | composite signing, MLKEM1024-P384 | A caller selects `FileKeyCustody` with the request value `encrypted_file`, which reads its passphrase from `SCP_KEY_PASSPHRASE`, and reaches a host key store as `os_keystore` through a `KeyCustodyProvider` (`03-identity.md` §3.2.2). The headless profile exposes no passkey API, so the headless table of `09-security-model.md` §9.7.4.1 item 4 governs its pre-rotation custody, and "A root member's unlock methods" there its root members, whose seeds this file never holds |
| Testing | `InMemoryKeyCustody` | composite signing, MLKEM1024-P384 | Defined in ADR-006, barred from a shipped artifact above |

**A signing key's seed enters the application's memory.** No phone's secure element, no passkey provider and no browser signs with the composite of `09-security-model.md` §9.5, so every row above except the HSM's stores a 32-byte seed encrypted at rest and expands it inside the SDK for each signature, in a buffer the SDK zeroizes before the call returns. Malware that runs as the application, or reads its memory, during a signature can copy the seed and then sign elsewhere; under the earlier P-256 design it could only ask the hardware to sign while it ran. ADR-073, post-quantum cryptography and algorithm replacement, accepts that, because a hardware-held P-256 key gives no protection against an attacker that breaks P-256. A custody moves to a hardware signer when a platform offers one for the whole composite, and no verifier can tell the difference (`09-security-model.md` §9.5, "Keys from seeds").

**Where a pending recovery handle lives.** `09-security-model.md` §9.7.4.2 R10 states the store set a pending `RecoveryHandle` lives in, which is keyed on the identity's pre-rotation credential, and states when the credential's `largeBlob` store joins that set. This section's own local store is the set where neither synced member exists.

**Which hosts carry the platform-account member**, as `09-security-model.md` §9.7.4.2 R10 states it:

<!-- scp:include id="platform-account-member" from=".docs/specs/09-security-model.md" -->
**The platform-account member, per host.** The platform-account member exists only where the host gives the SDK a data API that writes into the store through which the platform account syncs the pre-rotation credential. Where the member does not exist, the SDK reports one of two absence reasons: `NoDataApiToCredentialSyncStore`, where the credential syncs through a store that no data API of the host reaches, and `NoPlatformCredential`, where the host holds no platform credential.

| Host | Platform-account member | Basis |
|---|---|---|
| Apple: the Swift SDK on the `Mobile` and `Desktop` profiles | Present where the credential syncs through iCloud Keychain: a synchronizable generic-password Keychain item (`kSecClassGenericPassword` with `kSecAttrSynchronizable` set to true) in the application's access group | iCloud Keychain is the store that syncs the passkey, and it encrypts what it syncs end to end. Apple's `kSecAttrSynchronizable` page (https://developer.apple.com/documentation/security/ksecattrsynchronizable) lists the sync caveats |
| Android: the Kotlin SDK | Absent: `NoDataApiToCredentialSyncStore` | Passkeys sync through Google Password Manager (https://developer.android.com/identity/passkeys). Credential Manager's data surface is passkeys, passwords and federated credentials, and no data API writes an application's bytes into Google Password Manager. Block Store (https://developer.android.com/identity/block-store) is Google's application backup store and not the store that syncs the credential |
| Browser | Absent: `NoDataApiToCredentialSyncStore` | No page API reaches the credential's sync store, and the page's origin storage is never a member |
| Headless | Absent: `NoPlatformCredential` | The headless profile holds no platform credential |

**The Apple member's capacity is proved by test, not by vendor documentation.** Apple's `kSecValueData` page (https://developer.apple.com/documentation/security/ksecvaluedata) and its `kSecAttrSynchronizable` page state no size limit for a Keychain item, so the claim that the member holds a signed event rests on two checks. A Swift SDK test writes a synchronizable item of 245,899 bytes, one byte more than `MAX_EVENT_BYTES`, `RECOVERY_HANDLE_BYTES` and `LAST_REVEAL_MARKER_BYTES` together (`09-security-model.md` §9.18.17), reads the item back, compares it byte for byte, and runs on iOS and on macOS in CI. CI cannot sign into iCloud, so a release-checklist step writes an item of that size on one device, reads it on a second device signed into the same iCloud account, and compares the bytes there.
<!-- scp:end id="platform-account-member" -->

**The store-set record.** `StoreSetRecord` carries two fields:

- `credential_id`: the pre-rotation credential's WebAuthn credential identifier, on which the record is keyed;
- `large_blob`: a `LargeBlobMembership`, which records whether the credential's `largeBlob` store is a member.

Where the platform-account member exists (`09-security-model.md` §9.7.4.2 R10), the SDK writes the record once, at credential creation, into that member under `recovery/{sha256_hex(credential_id)}/record`, and no other store holds it. Where that member holds a record naming the same credential, creation writes nothing; where it holds a different record, creation is refused. Where the member does not exist, no record is written. `09-security-model.md` §9.7.4.2 R10 states when the `large_blob` field changes and what an SDK that does not reach a member does.

The record is encoded as follows:

```
version        u8            0x01
large_blob     u8            0x00 not a member; 0x01 a member
id_len         u16           big-endian length of credential_id, 1 to 1,023 (WebAuthn's bound on a credential identifier)
credential_id  [u8; id_len]
```

A decoder refuses an unknown version or `large_blob` byte, an `id_len` of 0 or above 1,023, and any length other than `4 + id_len`. A record whose `credential_id` differs from the credential it was read under is refused.

**The entry record.** Every member holds one entry, in this layout, of at most 139 bytes:

```
flags   u8         bit 0: a RecoveryHandle follows; bit 1: a LastRevealMarker follows;
                   bit 2: set only in the SDK's own store, the handle's composition did not land in the largeBlob store;
                   bits 3 to 7 zero
handle  [u8; 66]   only when bit 0 is set (RECOVERY_HANDLE_BYTES): discriminant ‖ identifier[32] ‖ phase ‖ event_digest[32]
marker  [u8; 72]   only when bit 1 is set (LAST_REVEAL_MARKER_BYTES): identifier[32] ‖ sequence u64 big-endian ‖ event_digest[32]
```

The handle's discriminant is `0x00` for `FixesCommitment` and `0x01` for `Abandons`, and its phase byte is `0x00` to `0x05` for `Composed`, `Signed`, `PublishSent`, `Confirmed`, `Discarded` and `Lost` in that order. A decoder refuses any of bits 3 to 7, bit 2 without bit 0, bit 2 in an entry read from any member other than the SDK's own store, a length other than the 1, 67, 73 or 139 bytes bits 0 and 1 name, and any other discriminant or phase byte. The one-byte entry `0x00` holds neither value; it is what a removal writes where no marker exists, and it reads as an empty member, as an absent value does. An entry the decoder refuses, or whose handle or marker names another identity, is bytes the SDK cannot decode, which `09-security-model.md` §9.7.4.2 R10 counts as a member the SDK did not reach.

**What the local store holds.** The SDK's local store holds the entry, and each signed event of 1 to `MAX_EVENT_BYTES` bytes, under the §17.3 keys; a stored event outside that range is bytes the SDK cannot decode. The local store holds no record; R10 states where membership is read.

**How a member's entry is written.** Each write reads the member's entry and writes only the merge of that entry with the change: a handle is written by its composing ceremony once and never re-written by a retry; a phase moves only from `Composed` through `Signed`, `PublishSent` and `Confirmed` to `Discarded` or `Lost`, and never back; a handle naming another digest whose highest phase across the stores read is `Composed` through `Confirmed`, and whose event no member's marker names, is never replaced; a marker is replaced only by one of equal or higher sequence; a removal drops only the handle it names. A write that adds a handle carries the last-reveal marker its ceremony read, and is refused where the stores' markers differ from it. A write that adds a handle at a later phase than `Composed` is made only into a `largeBlob` store the handle's composition did not land in. A write that would change nothing is not made. The SDK writes the platform-account member first, the `largeBlob` store second and its local store last, and then, where the `largeBlob` membership changed, the record.

**What each member holds.** **Every member holds the `RecoveryHandle` and the `LastRevealMarker`** `09-security-model.md` §9.7.4.2 R10 declares, and the handle is at the width `RECOVERY_HANDLE_BYTES` registers (`09-security-model.md` §9.18.17), which is why an authenticator's large-blob array and never the object's own size is what bounds what the set can hold. **The handle, as `09-security-model.md` §9.7.4.2 R10 declares it**: <!-- scp:include id="recovery-handle-declaration" from=".docs/specs/09-security-model.md" -->**`RecoveryHandle` is one enum whose variants are `FixesCommitment` and `Abandons`, each carrying the identity's 32-byte identifier, a `RecoveryPhase`, and the 32-byte preimage digest of the composed event, and `RecoveryPhase`'s six values are `Composed`, `Signed`, `PublishSent`, `Confirmed`, `Discarded` and `Lost`.**<!-- scp:end id="recovery-handle-declaration" --> It carries the composed preimage and the signed event never, because <!-- scp:fragment id="large-blob-arithmetic" -->CTAP 2.1 floors an authenticator's whole large-blob array at 1,024 bytes across every credential it holds, and `MAX_EVENT_BYTES` is 245,760, so a duty to write the event itself would ask for a write more than two orders of magnitude larger than the store.<!-- scp:end id="large-blob-arithmetic" --> **The composed preimage, the next commitment list and the next threshold sit in this section's own local store, and the signed event also sits in the platform account's store where that member exists, each keyed on that digest**, and `09-security-model.md` §9.7.4.2 R10 states what an SDK whose local store holds no preimage under a handle's digest does.

**`09-security-model.md` §9.7.4.2 R10 states the ceremony's one removal point**, after the spent keys are destroyed at `Confirmed`, and states the arm for a removal and for a `largeBlob` write that does not land.

### FileKeyCustody Argon2id Parameters

`FileKeyCustody`, the software-key backend behind the headless row above, derives an AES-256 wrapping key from a passphrase with Argon2id. **A single Argon2id parameterization is REQUIRED across the codebase**, and an implementation MUST NOT define a second, divergent parameter set: two parameterizations derive two keys from one passphrase, so one of them cannot decrypt what the other wrote. The SQLCipher passphrase key-derivation mode of §17.6 draws from the same parameter source.

```
algorithm  = Argon2id
version    = 0x13                    // Argon2 v1.3
m_cost     = 65536                   // 65536 KiB = 64 MiB memory
t_cost     = 3                       // 3 iterations
p_cost     = 1                       // parallelism = 1
output_len = 32                      // 32-byte derived key
salt       = per-file 16-byte salt   // generated once, persisted with the custody file
```

### FileKeyCustody Key-File Format

A `FileKeyCustody` file holds a header followed by zero or more fixed-width encrypted entries. Version `0x02` is current:

```
version:      u8         (1 byte, 0x02)
argon2id_salt:[u8; 16]   (16 bytes, generated once at creation)
commitment:   [u8; 32]   (32 bytes, HMAC-SHA-256)
file_hmac:    [u8; 32]   (32 bytes, HMAC-SHA-256)
entry_count:  u32 LE     (4 bytes)
entry[i]:     key_type u8 | role u8 | entry_id [u8; 16] | nonce [u8; 12] | ciphertext+tag [u8; 48]

key_type:     0x01 = Ed25519, 0x06 = HPKE MLKEM1024-P384, 0x07 = composite signing (0x02 to 0x05 are retired, 0x08 is the composite key event type this file never holds, and a reader MUST refuse all five)
role:         0x00 = operational, 0x01 = identity
```

Each entry is 78 bytes. `ciphertext` is the key's 32-byte seed wrapped under AES-256-GCM (`09-security-model.md` §9.5, "Keys from seeds"; the KEM's own seed for `0x06`). Every 32-byte string is a valid seed, so a reader checks a key by deriving its public key and never by a range test. The identity's `#active` key is the one key with role byte `0x01`, which `generate_identity_keypair` mints; every other key, a host key among them, has `0x00`. Only an entry whose role byte is `0x01` may be a pseudonym-derivation source (`09-security-model.md` §9.10.4.A).

**No root member in a key file.** A root member's seed is stored only in seed envelopes (`09-security-model.md` §9.7.4.1, "A root member's unlock methods"). `FileKeyCustody` MUST refuse `generate_key_event_keypair` with the error a custody returns for a method it does not offer, because its passphrase can be guessed offline. `SqliteKeyCustody` and a host-callback custody store the envelopes of a composite key event key and MUST NOT store its seed under the database key or a platform key alone. On a headless host the root member therefore lives in a custody whose first unlock method is an `Hsm`, beside the `FileKeyCustody` or `SqliteKeyCustody` that holds the operational keys.

**Key separation.** One Argon2id derivation, with the parameters the previous subsection fixes, over a caller's passphrase and `argon2id_salt` produces a 32-byte root secret. Three HMAC-SHA-256 invocations keyed by that root secret expand it under three labels: `scp-file-key-custody/v2/wrap` yields the AES-256-GCM key that wraps each stored private key, `scp-file-key-custody/v2/mac` yields the file HMAC key, and `scp-file-key-custody/v2/commit` yields the stored `commitment`. The three labels MUST differ. Each output is a pseudorandom function of that root secret and its own label, so storing `commitment` in cleartext reveals nothing about either key. Construction MUST reject an empty passphrase before it creates or reads a file, because Argon2id over an empty passphrase yields a key that anyone who reads the salt can derive.

**SCP-CAPSEL-8001 at construction.** Opening an existing file MUST check both header values before returning a custody object, and MUST report them as two distinct conditions:

1. A stored `commitment` that differs from the one a caller's passphrase produces means those two passphrases differ. Construction MUST return an error naming a wrong passphrase. This check answers for a file holding zero entries, where no stored key exists to test a passphrase against.
2. A `file_hmac` that does not match, computed over every byte of that file except `file_hmac` itself (version, salt, commitment, entry count, and every entry in order), means that file changed after custody wrote it. Construction MUST return an error naming an integrity failure, because an operator answers it by restoring a backup rather than by retyping a passphrase.

A file whose length differs from `85 + 78 × entry_count` bytes (the 85-byte header plus one 78-byte entry per counted entry) fails as an integrity failure too. Authenticating `entry_count` and every entry makes two attacks detectable: splicing one file's header onto another file's entries, and rewriting `entry_count` to zero to hide stored keys. Every write path (creation, append, and the rewrite that key destruction performs) MUST recompute `file_hmac` before it writes.

**Every read, not construction alone.** An implementation MUST verify `file_hmac` on every read of that file, not once at construction. Verifying once leaves two conditions undetected in a process that already holds an open custody object. A writer who removes an entry, truncates the file, or rewrites `entry_count` changes which keys that file holds, and a read that checks nothing reports whatever survived that write as custody's whole contents. A later append or key destruction then reads bytes it never authenticated and recomputes `file_hmac` over them, which hands a modified file a valid tag under the victim's own MAC key.

**Per-entry binding.** Every entry carries a 16-byte `entry_id` that an implementation draws from a cryptographic random source when it appends that entry, whose first eight bytes differ from those of every `entry_id` the file already holds, and that no later write changes. An implementation MUST derive the handle it returns to a caller from that `entry_id`, so that one entry carries one handle in every custody object over the file and after every reopen; `FileKeyCustody` uses the first eight bytes of `entry_id`, read little-endian, as the handle's `u64`, and construction MUST return an error when two entries derive one handle. An implementation MUST locate an entry by comparing `entry_id` rather than by indexing on a position, and MUST pass `key_type ‖ role ‖ entry_id` (18 bytes) as AES-256-GCM associated data when it encrypts that entry, where `key_type` and `role` are that entry's stored bytes. A read path MUST read the stored `key_type` byte and compare it against the key type a caller's handle names before it decrypts anything, and MUST return an error naming both types when the two differ. A read path MUST likewise compare the stored `role` byte against the role a caller's handle names, and MUST return an error naming both roles when the two differ. An implementation MUST return an error when no entry in the file carries the `entry_id` a caller's handle names, because that key left custody. A rewrite that moves an entry to another position MUST copy that entry verbatim, because the associated data covers no position.

Binding a handle to a position instead hands a caller another caller's key. Two custody objects can sit over one file: two processes can open one path, and an SDK that constructs one custody object per identity over one key file puts two objects in one process. Removing an entry moves every entry after it down one position, so a handle that the second custody object minted before the removal names the entry that slid into its recorded position. The stored `key_type` byte equals what that handle expects whenever both entries hold the same key type, and re-encrypting a moved entry under its new position makes positional associated data match as well, so AES-256-GCM accepts a key its caller never designated and signing returns a signature under it. A destruction followed by an append reuses a position the same way, and so does a restore of an older copy of the file followed by an append. A constructor that numbers handles by position when it opens the file does the same to every handle a caller persisted across a restart.

**One writer at a time.** An implementation MUST hold an exclusive advisory lock, which excludes other processes as well as other objects inside one process, from the read that starts a read-modify-write of a key file through the write that ends that sequence. Append, key destruction, and key import (whose duplicate scan reads the file before it decides to append) are each one such sequence. The lock lives on a sibling file, the key file's path with `.lock` appended, because every write replaces the key file by rename and a lock on the replaced inode would stop excluding a writer that opened the path after the rename. An in-process mutex does not satisfy this requirement: two custody objects that both start a read-modify-write read one entry count, each append an entry at that count, and the later write replaces the earlier one, so one generated private key never reaches disk while both callers read success. An implementation MUST bound its wait for that lock and MUST return an error naming lock contention when the wait expires, because a holder in a stopped process keeps the lock indefinitely; `FileKeyCustody` waits 10 seconds and then writes nothing.

**A mint whose handle does not reach its caller.** A mint (a key generation or an import) writes its entry in one atomic replace and returns the handle after that write. When the caller abandons the call after the write, an implementation MUST remove the entry under the exclusive lock that "One writer at a time" requires and that it held for the write, before another writer can read the entry. When that removal fails, the implementation MUST retry it before the next operation of the same custody object that reads or writes the key file. A retry is one attempt that waits for that lock no longer than the bounded wait "One writer at a time" requires; when the wait expires or the removal fails again, the operation proceeds, and the implementation keeps the entry, in memory only, for the next such operation to retry. An import whose seed the file already held wrote nothing and removes nothing. An imported entry whose removal failed stays without a retry, because importing the same seed again returns its handle. An interruption after the write and before the handle reaches its caller (a process that exits, or a removal that fails until the custody object is dropped) leaves an entry no handle names. No format closes that interval, because a write and a return are two events. An implementation MUST NOT sweep entries at open by any marker, because a sweep cannot distinguish that entry from one whose caller received the handle and exited before recording it. Such an entry is an inert leak: it is encrypted under the file's AES-256-GCM wrapping key, no handle names it, and no guarantee of `09-security-model.md` §9.15, Ephemeral Key Destruction Verification, depends on its removal.

**Creation and versions.** Creating a file MUST use an exclusive create (`O_EXCL` or a platform equivalent), so two processes creating one path never both succeed and one never overwrites another's keys. A constructor that loses that race opens the existing file; when that file is still zero-length because the winner is deriving its key, `FileKeyCustody` waits up to 10 seconds for the header and then returns an error. An implementation reading a version other than `0x02` MUST reject that file by version rather than open it.

**What a passphrase commitment and a file HMAC do not catch.** Both values live inside the file they authenticate, so both roll back with it. An attacker who copies a key file, waits for an operator to destroy a compromised key, and restores that copy presents a file whose commitment matches the operator's passphrase and whose HMAC matches its own bytes; construction accepts it and a destroyed key is back in service. Detecting a rollback needs monotonic state outside that file, which this format does not carry, so an operator who destroys a key MUST treat a restorable copy of a key file as live key material.

## 17.9 OpenMLS StorageProvider Bridge

OpenMLS requires a `StorageProvider` implementation for the MLS group state it keeps (tree nodes, key schedules, proposals, HPKE private keys). Every live SCP provider is `scp_mls::InMemoryMlsProvider`, and its `StorageProvider` is `scp_mls::InMemoryMlsStorage`, which holds that state in memory. §17.9.1 persists the state as one snapshot blob.

```rust
/// scp-mls/src/provider.rs

pub struct InMemoryMlsStorage {
    memory: openmls_memory_storage::MemoryStorage,
}

impl StorageProvider<CURRENT_VERSION> for InMemoryMlsStorage {
    type Error = InMemoryMlsStorageError;
    // Every method except write_signature_key_pair delegates to `memory`.
    // write_signature_key_pair stores nothing and returns
    // InMemoryMlsStorageError::SignerStorageForbidden.
}
```

**The provider refuses to store the MLS signer.** `InMemoryMlsStorage::write_signature_key_pair` writes nothing and returns `InMemoryMlsStorageError::SignerStorageForbidden`, and `SignatureKeyPair::store` reaches that method, so it fails the same way. Every OpenMLS operation SCP calls takes the signer as an argument, and OpenMLS never reads a stored `SignatureKeyPair` back. A stored copy would therefore only be a second copy of the private key, and §17.9.1 would carry that copy into every snapshot. The `disallowed-methods` lint in `.clippy.toml` and `crates/scp-runtime/clippy.toml` rejects both calls in SCP's crates at compile time. The refusal covers a call the lint does not see, such as one compiled only for wasm32 or one made inside a dependency.

`InMemoryMlsProvider` zeroizes every stored value when it drops, and it draws OpenMLS's `rand()` randomness from the operating system on every request (security model spec §9.15).

### 17.9.1 MLS Crypto State Snapshot

`InMemoryMlsProvider` (§17.9) holds the state OpenMLS keeps through its `StorageProvider` trait. A complete MLS crypto context also includes state that lives outside the OpenMLS `StorageProvider` contract:

- **Sender keys and sender key store** — per-member symmetric keys for the sender key layer (ADR-001, §23)
- **MLS signer** (`SignatureKeyPair`) — ML-DSA-87 with P-384 signing credential used by OpenMLS under ciphersuite `0xF014`
- **Pending leaf signers** — the `SignatureKeyPair` of each replacement leaf this member minted that a pending own Commit or a pending own Update proposal carries (`09-security-model.md` §9.7.1 check 4a). The group holds them until a merge; after every merge its signer is the held key pair whose public key is the merged own leaf's `signature_key`, and it zeroizes every other. Both serialized forms of the group carry them beside the signer and under the signer's protection: `ScpMlsGroup::serialize_state` and the `MlsCryptoSnapshot` that `export_crypto_state` writes. `ScpMlsGroup::from_parts` takes them as a required argument, so no restore path builds a group without them
- **Member wrapping keys** — per-member MLKEM1024-P384 wrapping public keys (1,665 bytes), read from each member's `scp_wrapping_key` (0xFF01) leaf extension (`09-security-model.md` §9.16.1)
- **Sender key epoch** — monotonic counter tracking sender key rotation

Per ADR-049, this state is owned by the per-context actor (`PerContextState.mode`) — encrypted contexts carry an MLS+sender-key variant, broadcast contexts carry a per-author-key variant. The narrow backend trait `MlsBackend` (`architecture.md`, "Trait Contracts") provides stateless MLS primitives over this state, and HPKE is a direct call to `scp_protocol::crypto::hpke::p256`; state serialization is an inherent concern of the state itself, not the trait.

Two inherent operations on the encrypted-mode state handle snapshot serialization atomically:

- **`export_crypto_state(context_id) -> Vec<u8>`** — Serializes the full crypto state for a context into an opaque `MlsCryptoSnapshot` blob (MessagePack). This includes the OpenMLS in-memory storage entries, the signer, the pending leaf signers, sender keys, member wrapping public keys, and epoch metadata. The member's own MLKEM1024-P384 wrapping keypair is per identity (`09-security-model.md` §9.16.1) and is held in `KeyCustody`. Storage holds only its handle and public key, under `wrapping_key/{did}`, and no context snapshot includes it. Sensitive key material (signer bytes, pending signer bytes, sender keys, MLS storage entries) is zeroized from the intermediate snapshot struct immediately after serialization. The allocator that §9.15 of the security-model spec requires (freed heap memory) wipes each intermediate buffer the serializer frees, including the old block that each growth of the output buffer frees.

- **`restore_crypto_state(context_id, data) -> Result<()>`** — Deserializes the snapshot blob and reconstructs the full crypto state: rebuilds the `InMemoryMlsProvider` with persisted storage entries, loads the MLS group via `MlsGroup::load`, restores the signer and the pending leaf signers beside the group (never into OpenMLS's key store, because every OpenMLS operation that signs takes the signer as an argument and OpenMLS never reads a stored `SignatureKeyPair` back, so a stored copy would only be a second copy of the private key), and reconstructs the sender key store and member wrapping public keys. Restoring a context never writes the member's own wrapping keypair. Intermediate buffers are zeroized after deserialization via `drain()` and explicit `zeroize()` calls.

The snapshot blob is stored in `ContextSnapshot.mls_crypto_state` and persisted alongside the rest of the context state in `context/{context_id}/full_snapshot`. On context restoration, the blob is restored before the per-context actor resumes so that its MLS group and sender keys are available for subsequent encrypt/decrypt operations.

**Signer entries are refused at capture and restore.** OpenMLS's in-memory storage files a stored signer under the `SignatureKeyPair` label. Capture (`scp_mls::snapshot::capture_signer_and_storage`) fails with `MlsError::SignerStorageForbidden` when any provider storage key carries that label, and it returns no entries. Restore rebuilds every provider through `InMemoryMlsProvider::from_storage_entries`, which checks every key of the blob before it inserts one. On a signer-labelled key it fails with `MlsError::SignerStorageForbidden`, and it inserts nothing. The refused entries stay in the blob's wiping buffer, which zeroizes them when it drops. A signer entry that reaches a provider through a crafted blob, or through a call the §17.9 refusal does not see, therefore makes capture or restore fail, and it never re-enters a provider.

**The blob snapshot is the only persistence mechanism for MLS crypto state.** It captures the OpenMLS-managed portion (group state, tree nodes, key schedules) and the SCP-managed portion (sender keys, member wrapping public keys, signer, pending leaf signers) as a single unit. On restore, it re-populates the in-memory structures that OpenMLS operates against.

The snapshot approach ensures atomicity: all crypto state is persisted and restored as a single unit. Without it, a crash between persisting MLS state and persisting sender key state would leave the context in an inconsistent state where MLS decryption succeeds but sender key decryption fails (or vice versa).

## 17.10 Migration Strategy

**Lazy on-read migration.** `ProtocolRepository` checks the version envelope on every read:

- `version == current` -> deserialize directly
- `version < current` -> apply migration chain, write back upgraded value
- `version > current` -> return `StoreError::IncompatibleVersion` (newer SCP version wrote this data)

```rust
/// scp-core/src/store/mod.rs

pub trait Migratable: Sized + Serialize + DeserializeOwned {
    /// Current version number for this type.
    const CURRENT_VERSION: u16;

    /// Migrate from `old_version` data bytes to current version.
    /// Returns None if migration from this version is not supported.
    fn migrate(old_version: u16, data: &[u8]) -> Option<Self>;
}
```

**Migration functions are pure.** No I/O, no side effects, independently testable. Each migration step transforms bytes from version N to version N+1. The chain is applied iteratively until reaching `CURRENT_VERSION`.

**Key-space migrations** (changing the key convention itself) are rare and handled differently. On startup, `ProtocolRepository` checks a `_meta/schema_version` key. If the key-space version is behind, a one-time startup migration runs before normal operation. Key-space migrations are the only blocking startup operation.

**No downgrade support.** Once data is migrated forward, it cannot be read by older SCP versions. This is intentional — downgrade paths create combinatorial testing requirements and invite data corruption. Users who need to roll back must restore from backup.

## 17.11 Extension Points

### Custom Storage Adapters

Implement the 6 async methods of the `Storage` trait. Run the `storage_conformance!()` macro against your implementation. If all tests pass, the adapter is correct.

```rust
#[cfg(test)]
storage_conformance!(|| MyCustomStorage::new());
```

The conformance suite tests: store/retrieve roundtrip, missing key returns None, delete removes, list_keys with prefix filtering, list_keys returns sorted results, delete_prefix removes all matching keys, exists returns true/false correctly, and concurrent access safety.

### Custom BlobStorage Adapters

Implement the 5 required async methods of the `BlobStorage` trait (`store`, `get`, `query`, `delete`, `purge_expired`). The 2 streaming methods (`store_streaming`, `get_streaming`) have default implementations that delegate to the `Vec<u8>` methods — override them only if your backend benefits from avoiding full materialization (see §17.7.1). Run the `blob_store_conformance!()` macro.

```rust
#[cfg(test)]
blob_store_conformance!(|| MyCustomBlobStore::new(clock.clone()));
```

The conformance suite generates 29 tests: store/retrieve roundtrip, missing blob returns None, TTL expiry, query by routing_id in stored_at order, query with since filter, query with limit, delete removes blob, store returns SHA-256 blob_id, concurrent store + purge safety, purge removes only expired blobs, query for unknown routing_id returns empty, streaming store roundtrip, streaming get roundtrip, full streaming roundtrip, streaming empty body, content_length hint is advisory, streaming get for nonexistent blob, streaming-stored blob findable via query, streaming get for expired blob, a retained record survives every purge, four `after` cursor cases over blobs tied at one second (the cursor's own blob, the last tied blob, below every tied blob, above every tied blob), blobs stored out of order served ascending, the admission counter round-trips (0, an interior value, `i64::MAX`), the lifetime filter applies before the limit, an overwrite leaves no index of the replaced blob, and a retained record's branch mark round-trips through `get` and `query` and `set_branches` rewrites it.

## 17.12 Third-Party Adapter Candidates

The following are explicitly named as "build your own" — not first-party, but viable for specific use cases:

| Technology | Trait | Notes |
|------------|-------|-------|
| RocksDB | `BlobStorage` | Best for extremely write-heavy relays. C++ dependency, heavy binary. |
| LMDB (heed/heed3) | `Storage` or `BlobStorage` | Best read performance. heed3 has encryption-at-rest. C dependency. |
| MySQL/MariaDB | `BlobStorage` | One sqlx feature flag away from the PostgreSQL adapter. |
| Valkey (Redis fork, BSD-3) | -- | Cache layer in front of a persistent `BlobStorage` backend. Not a direct adapter. |

**Explicitly excluded:** sled (perpetual beta, unstable on-disk format), LevelDB (superseded by RocksDB), FoundationDB/TiKV (cluster-only, too heavy for protocol-level storage), DuckDB (OLAP, wrong use case), Redis (non-OSI license since 2024 — use Valkey instead).

## 17.13 Conformance Testing

### Storage Conformance Extensions

The `storage_conformance!()` macro (section 16.12.2) is extended with tests for the two new methods and the ordering guarantee:

```rust
// Added to storage_conformance!() in scp-testing/src/conformance/storage.rs

#[tokio::test]
async fn delete_prefix_removes_matching() {
    // Store "ctx/a/1", "ctx/a/2", "ctx/b/1", "other/x".
    // delete_prefix("ctx/a/") -> returns 2.
    // Verify "ctx/a/1" and "ctx/a/2" are gone.
    // Verify "ctx/b/1" and "other/x" still exist.
}

#[tokio::test]
async fn delete_prefix_returns_zero_for_no_match() {
    // delete_prefix("nonexistent/") -> returns 0.
}

#[tokio::test]
async fn exists_returns_true_for_stored() {
    // Store "key", exists("key") -> true.
}

#[tokio::test]
async fn exists_returns_false_for_missing() {
    // exists("missing") -> false.
}

#[tokio::test]
async fn exists_returns_false_after_delete() {
    // Store "key", delete "key", exists("key") -> false.
}

#[tokio::test]
async fn list_keys_returns_sorted() {
    // Store keys "c", "a", "b".
    // list_keys("") -> ["a", "b", "c"].
}

#[tokio::test]
async fn list_keys_prefix_returns_sorted() {
    // Store "ctx/z", "ctx/a", "ctx/m", "other/x".
    // list_keys("ctx/") -> ["ctx/a", "ctx/m", "ctx/z"].
}
```

### ProtocolRepository Integration Tests

These test the protocol layer's use of storage, not the storage adapters themselves. They run against `InMemoryStorage` (fast, deterministic) and should also be run against `SqliteStorage` as a secondary gate.

| Test | Verifies |
|------|----------|
| `context_lifecycle_persists` | Create context, store state, reload from storage, verify state matches |
| `context_delete_removes_all` | Create context with members, events, outlets. `delete_context` removes everything. Verify no keys with context prefix remain. |
| `event_log_range_query` | Append 100 events, load range 50-75, verify correct events in order |
| `nonce_replay_rejected` | Record nonce, attempt same nonce again, verify rejection |
| `nonce_pruning` | Record nonce with short expiry, advance time, prune, verify nonce is gone |
| `membership_roundtrip` | Store membership, load, verify role matches |
| `sender_key_roundtrip` | Store sender key, load, verify key matches |
| `key_state_cache_roundtrip` | Cache key state, load, verify matches |
| `relay_score_list` | Store scores for 3 relays, list all, verify all returned |

## 17.14 Phase Integration

### Phase 1

- `InMemoryStorage` implements all 6 `Storage` methods including `delete_prefix` and `exists`
- Skeleton `ProtocolRepository` with context state, membership, and nonce methods
- `InMemoryMlsProvider` (OpenMLS `StorageProvider` implementation that refuses to store the MLS signer, §17.9)
- `storage_conformance!()` macro covers all 6 methods, ordering, and concurrency
- `InMemoryStorage` passes full conformance suite

### Phase 2

- Full `ProtocolRepository` with all domain methods
- `SqliteStorage` (bundled-sqlcipher, WAL mode)
- `FilesystemStorage`
- `SqliteBlobStore` for relay storage
- `RedbBlobStore` for relay storage
- ADR-008 context lifecycle uses `ProtocolRepository` for state persistence
- ADR-011 event log uses `ProtocolRepository` for Merkle tree persistence
- All new adapters pass their respective conformance suites

### Phase 3

- Python SDK uses `ProtocolRepository` via FFI (SQLite default, auto-configured)
- Python `Storage` adapter configuration via `scp.Config`

### Phase 4

- TypeScript SDK storage configuration (native `SqliteStorage` for Node/Bun; browser = in-tab SCP client with browser-local snapshot storage — `IndexedDB`/OPFS — per ADR-057, keys on-device; the custodial remote-thin-client to a node remains only as an opt-in secondary mode, not the default)

### Phase 5

- `PostgresBlobStore` (sqlx + PostgreSQL) for production relays
- `S3BlobStore` (aws-sdk-s3) for large-scale relays
- Platform-specific encryption configuration:
  - iOS: `NSFileProtectionCompleteUntilFirstUserAuthentication`
  - Android: TEE-backed key derivation for SQLCipher

### Phase 6

- Event log pruning and checkpointing (compact old events behind Merkle root)
- Performance optimization: batch writes, connection pooling
- `ProtocolRepository` profiling and hot-path optimization

## 17.15 Per-Context State Persistence

Under the concurrency model in §5.15, each context has a single owning computation responsible for persisting its state. Persistence uses two modes.

### 17.15.1 Coalesced Persist (Default)

A context's state is marked dirty after any mutation that is not explicitly sync-persisted (§17.15.2). A coalescing timer fires at most once per 50 ms per context; when it fires with a dirty state, the full context snapshot is written via the configured persistence backend. This bounds the write rate per context and avoids persisting every incremental change.

The 50 ms window is a normative upper bound on caller-observable rollback (§5.15.3). Implementations MAY persist more aggressively (shorter interval, every-mutation persist); they MUST NOT coalesce beyond 50 ms.

### 17.15.2 Synchronous Persist (Safety-Critical)

Specific operations bypass coalescing and persist inline before the mutation is visible to any observer (observer set defined in §5.15.3). The full list of sync-persisted operations is normative and appears in §5.15.3.

Implementation-level protocol: mutate in-memory state → persist synchronously → only after persist succeeds, surface any outbound effect. On persist failure, roll back the in-memory mutation and return an error. The caller's acknowledgment implies durable commit.

### 17.15.3 Snapshot Schema Versioning

Every context snapshot carries a schema version identifier. Behavior on mismatch:

- **Older than the current runtime's supported minimum:** loader refuses and returns a versioned-load error. No in-place migration; snapshots are rewritten with the current version on next persist.
- **Newer than the current runtime understands** (e.g., a runtime downgrade): loader refuses with the same versioned-load error. Silent data loss or partial reads are forbidden.

Pre-1.0 posture: no deployed state needs to survive schema evolution; neither direction produces a migration path.

## 17.16 Saga Journal

The cross-context saga coordinator (§5.15.4) writes phase transitions to a durable journal, separate from per-context snapshots. The journal is the coordinator's authoritative record across process restarts; per-context saga-state is the participant's authoritative record for evidence content.

### 17.16.1 Required Operations

The journal surface provides three operations:

- **Append a journal entry.** The operation does not return until the entry is durably persisted: any write buffers the backend maintains (OS page cache, application buffer, network replication pipeline) MUST be flushed before the call returns success. Backends that cannot flush durably MUST refuse to be used as a saga journal; construction fails closed. Partial writes MUST be detectable on reload (e.g., length prefix plus checksum). The operation is non-cancellable in practice: callers MUST NOT cancel it mid-flight, and a cancelled append is treated as "state unknown" at restart — the next unresolved-saga scan detects any half-written entry and reconciles.
- **Load unresolved sagas.** Returns the latest entry per saga identifier for sagas **not in a *resolved* terminal state** (`Committed` or `Aborted`). The predicate keys on *resolution*, not on FSM-terminality: `NeedsRepair`, though **FSM-terminal** (the automatic retry machine stops there, §5.15.4), is **not resolved** and IS returned by this scan, so the coordinator re-surfaces it for operator repair at each process start until it is resolved (§17.16.4). A resolved-terminal `Committed`/`Aborted` saga is NOT returned. Used at process start for crash-recovery replay.
- **Mark a saga terminally resolved.** For sagas classified as secret-bearing (§9.4.3), the operation MUST synchronously overwrite the on-disk evidence bytes before returning; it does not wait for the backend's next compaction. The operation is non-cancellable for secret-bearing sagas: if a cancellation occurs before the overwrite completes (e.g., process abort), implementations MUST complete the overwrite on the next process start before the journal is opened for any other use. Secret bytes MUST NOT survive on disk past the next journal open.

**Bounded-cost recovery (normative).** Resolved sagas are compacted: once a saga reaches a resolved-terminal state (`Committed`/`Aborted`), its journal entries SHOULD be removed so they no longer participate in the unresolved-saga scan. The scan's cost — keys listed, values retrieved, and entries decoded at process start — is therefore bounded by the number of sagas that are still UNRESOLVED, not by the number of sagas ever run. An implementation that compacts MUST do so crash-safely: the resolution MUST be durable before any non-terminal entry for that saga is removed, so that an interrupted compaction can never resurrect a stale pre-commit entry as the saga's latest state (a partially-compacted saga either still reads as resolved or is fully absent — never reverts to in-flight). Implementations MAY instead defer compaction and leave earlier entries in place; in that case the scan's per-resolved-saga cost is paid until a later compaction reclaims it. Either is conformant.

Journal entries are append-only per saga identifier while a saga is unresolved: earlier entries of an in-flight saga are not rewritten. (The secret-bearing evidence overwrite above and the compaction of a *resolved* saga are the only writes that touch already-persisted entries, and both occur only at terminal resolution.)

### 17.16.2 Secret-Bearing Entries

Saga classification, commitment construction, bearer handling, and the at-rest-encryption refusal rule are defined in §9.4.3 and apply here without restatement.

### 17.16.3 Key Namespace

Journal entries occupy a dedicated key namespace within the persistence backend. The namespace is distinct from context snapshots and from event log storage; backend operations on the journal namespace do not affect the other surfaces.

### 17.16.4 Crash Recovery

This section assumes every participant of a saga resident in one process. How each running context recovers its side when the other side runs in another node is open (`00-open-questions.md`, "Saga crash recovery across running contexts"); until it is settled, no running context runs an arm below that drives a participant in another running context.

**Startup ordering (normative): restore, then reconcile.** On process start the coordinator performs a SINGLE startup pass: it first restores every persisted context (rehydrating each `Active` context's actor), and only THEN loads the unresolved sagas and reconciles them. Context restore precedes saga reconcile so that every participant a recovery arm must drive — the cross-context caller whose local economy reversal is replayed; the participants a Commit-in-progress re-send targets — is RESIDENT when its arm runs. There is NO separate post-restore sweep within a single process start: reconciliation runs once, after restore, in the same startup pass. (A reconciliation left genuinely undeliverable — see below — is carried to the NEXT process start, whose own restore-then-replay pass re-drives it; that is the only "later sweep," and it is a subsequent restart, not a second pass within one.)

This ordering is sound because every recovery arm that must reach a live actor needs the actor resident, and NO arm requires the inverse (observing a participant *before* it is restored). The caller-reversal arm in particular drives an idempotent reversal that is keyed off the saga's durable `CallerReservationRecord` and consumes that record exactly once (a no-op if the record was already drained, e.g. by a guard that fired pre-crash) — so driving it against a now-resident, freshly-restored caller is safe and correct, not a semantic change. A replay-before-restore ordering would instead force every cross-context caller reversal to miss its live target on the first pass and depend on a separate post-restore sweep that does not exist; restore-first removes that dependency.

For each unresolved saga:

- Pre-Prepare states (no actor committed): discard.
- Prepare-in-progress with one actor already Prepared: abort the Prepared actor (idempotent); discard. **Exception — a cross-context saga whose caller deduction was durably staged (normative, §6.2.4).** For a cross-context outlet saga, Prepare-A **durably** persists the caller's velocity/budget/hard-rate-limit deduction **and** its `CallerReservationRecord` **before** the FSM journals the `PreparingB` entry, so a crash can leave a `PreparingA` **or** `PreparingB` journal over a **LIVE durable caller reservation**. For such an entry the recovery does **NOT** unconditionally discard: it reverses the caller's LOCAL economy from the durable `CallerReservationRecord` (the same reversal the live abort performs) and confirms delivery, writing **terminal-`Aborted` only** on a **confirmed reversal** (caller acknowledged `SettledOrAbsent`) **or** a **permanently-deleted caller context**. Because context restore precedes this reconcile (above), the caller is RESIDENT when the reversal is driven, so on the normal startup pass the reversal is delivered in-pass and the entry reaches terminal-`Aborted` with the refund applied. The journal is left **non-terminal** ONLY in the **genuinely-undeliverable** case — the caller context failed to restore, or its persistence existence cannot be confirmed (a transient read error is treated conservatively as "still present," never reaped) — and is then carried to the NEXT process start, whose restore-then-replay pass re-drives it. Marking terminal while a refund is outstanding would strand the durable deduction forever (this scan re-drives only non-terminal journals) — a permanent caller over-charge plus escrow leak. This crash-only path applies to both `PreparingA` and `PreparingB`; it does not alter the live abort path, where the in-process RAII reservation guard remains authoritative. A non-cross-context Prepare-in-progress entry has nothing to reverse and discards as above.
- Commit-in-progress: re-send Commit to all participants; participants deduplicate by saga identifier.
- `NeedsRepair`: surface via a metric (e.g., `saga_repair_needed`); operator retries via a repair command, or the saga is resolved on next process start after the underlying cause is addressed.
- **Corrupt, torn, or undecodable entry (normative).** An entry whose framing fails the integrity check (§17.16.1 length-prefix + checksum) — a torn write, bit-rot, or otherwise undecodable record — is surfaced via the same `saga_repair_needed` metric, SKIPPED for operator repair, and the sweep CONTINUES. A single unrecoverable entry MUST NOT abort recovery of the remaining sagas: the scan recovers every other unresolved saga and never silently falls back to an earlier-seq entry for the corrupt saga (which could resurrect stale pre-commit state). The corrupt saga is neither replayed nor marked resolved; it awaits operator repair.
- **Non-canonical key suffix — key-namespace anomaly (normative).** Distinct from the corrupt-framing case above: a journal entry may be well-framed and fully decodable yet be stored under a NON-canonical key — a key whose trailing seq suffix is not the canonical 20-digit zero-padded decimal sequence (`:020d`, §17) that the append path writes, including a 20-digit-but-out-of-`u64`-range value. This is a key-namespace anomaly, not an "undecodable" record, and it is dangerous precisely because latest-per-saga selection is the lexicographic MAX key per saga: a non-canonical suffix can sort ABOVE every real zero-padded seq and thereby win selection, overriding the canonical latest entry. Such an entry MUST be SKIPPED, flagged via the same `saga_repair_needed` metric, and MUST NEVER win latest-per-saga selection — the same sweep-isolation guarantee as the corrupt-entry case applies: every other unresolved saga is still recovered, the anomalous entry is neither replayed nor marked resolved, and it awaits operator repair. The read path enforces this in parity with the append path, which only ever emits canonical, in-range `:020d` suffixes.

**Permanently-deleted caller (normative).** The ONE case reaped to terminal-`Aborted` rather than carried forward is a caller context PERMANENTLY DELETED from durable persistence: its reservation record died with the context, so there is nothing left to reverse locally and carrying the entry forward would loop forever without resolving. (An external escrow hold staged on a since-deleted context is irrecoverable from journal evidence alone and is settled by operator / external-system reconciliation — see §6.2.4.)

## 17.17 Capability Selection Is Mandatory, Fails Closed, and Never Defaults

Storage (§17.6) is one instance of a rule that governs **every provider capability** in SCP. A *provider capability* is any pluggable dependency the system resolves to a concrete implementation at construction time and that carries a runtime "which implementation?" choice: client storage (§17.6), relay blob storage (§17.7), identity resolution (`03-identity.md` §3.10), key custody (§17.8), device attestation, the relay querier, and the three relay push capabilities of §17.17.5 (the push registration store, the push senders, and the push signature verifier) are the current set. Each such capability falls under the normative rule stated here.

§17.6 ("First-Party Storage Adapters") is the **first and canonical instance** of this rule. The sub-rules it states for storage — *Storage Selection Is Mandatory*, *Storage Selection Fails Closed*, *The Runtime Never Defaults Storage*, and *In-Memory Storage Is Dev/Test-Only* — are the storage specialization of the general requirements below. Storage got this discipline first; every other provider capability is held to the same standard.

**Scope of this section (ownership boundary).** This section is protocol-normative: it defines *what* must hold for every capability, and it defines the security classification that decides how a capability's development arm may exist in a shipped artifact. It deliberately does **not** prescribe the engineering realization — the dispatch shape (a typed selector versus an injected interface), how a build is configured, or the mechanism by which a nullifier arm's absence is *proven*. Those are downstream of this section and are specified in ADR-062. When this section says a nullifier arm "MUST be provably absent," it states the requirement; the proof mechanism is the ADR's to define.

### 17.17.1 Selection Requirements

**SCP-CAPSEL-8000 — Selection is mandatory; there is no default.** Every provider capability with a runtime implementation choice MUST be explicitly selected by the caller at the construction boundary (the SDK/bridge/builder layer where a client, node, or relay is assembled). Constructing without an explicit selection for a required capability is an error. No constructor — in any binding — may expose a zero-argument form, an omit-the-field form, or any other shape that silently selects an implementation on the caller's behalf. Bindings that can express the requirement at compile time (a required constructor argument, a config type with no default) MUST do so; bindings that cannot (dynamically-typed or string-configured surfaces) MUST reject a missing selection at runtime with a dedicated error. `SCP-STORAGE-8000` (§17.6) is the storage-specific error surface of this rule.

**SCP-CAPSEL-8001 — Selection fails closed.** When a caller selects a production backend and that backend cannot be satisfied — a resource cannot be opened, a dependency is unreachable, a key or credential is wrong, or the named implementation can never succeed — the construction boundary MUST return a terminal error the caller observes. Silent fallback to a development/in-memory arm, to a no-op implementation, or to no backend at all is FORBIDDEN. A development/in-memory arm is reachable ONLY through an explicit selection of that arm, never as a degradation path from a failed production selection. A best-effort, silently-swallowed failure is defensible only for a real backend's transient flakiness (e.g. a momentarily unreachable network peer that a later retry reaches); it is never defensible for a stub or in-memory arm that can never satisfy the guarantee at all.

**SCP-CAPSEL-8002 — The runtime never defaults or manufactures a backend.** The runtime core MUST NOT manufacture, default, or infer a provider backend for any capability. The selection is made once, at the construction boundary, and threaded into the runtime as a required (non-optional) parameter. There MUST be no code path by which the runtime runs a capability against an implementation the caller did not explicitly supply.

These three requirements are exactly the three §17.6 states for storage, lifted to every capability. A capability that satisfies all three cannot silently run against an implementation the operator did not choose, and cannot silently downgrade to a weaker one when the chosen one is unavailable.

### 17.17.2 Security Classification of Development Arms

Many capabilities ship a development/in-memory arm — an implementation intended for testing, CI, or local development. Every such arm MUST be classified, and its classification decides how — and whether — it may exist in a shipped production artifact. The classification is **mandatory before the capability ships**: every provider capability enumerated in §17.17 (client storage, relay blob storage, identity resolution, key custody, device attestation, relay querier, and the three relay push capabilities of §17.17.5) MUST have its development arm classified as durability-only or nullifier before that capability is present on any shipped path. A capability shipping with an *unclassified* development arm — one whose classification has never been recorded, so no one has decided whether it is a nullifier — is itself a violation of this section, independent of what the arm later turns out to be: the absence of a classification is a decision not made, which SCP-CAPSEL-8000's "no silent selection" forbids at the classification level.

**SCP-CAPSEL-8010 — Every development arm carries exactly one of two classifications.** A capability's in-memory/development arm is either:

- a **durability-only affordance** — it may lose state (e.g. on process restart) but nullifies **no** security or verifiability property; or
- a **security nullifier** — it nullifies a security or verifiability property the capability is responsible for (authenticity, reachability, freshness, revocation, attestation, or confidentiality).

The classification is a property of *what the arm destroys*, not of how convenient it is. An arm that merely forgets state is durability-only. An arm that silently voids a guarantee a relying party depends on is a nullifier, however convenient. A durability-only arm fails **closed** — losing its state leaves the system unable to answer, not able to answer falsely. A nullifier fails **open** — it continues to answer, but its answer no longer carries the guarantee the caller believes it does.

**SCP-CAPSEL-8011 — Durability-only arms are explicitly selectable, never default, never fallback, and never the only reachable arm in a shipped SDK.** A durability-only arm (e.g. in-memory storage, §17.6) MAY be compiled into any build and selected explicitly. It MUST NOT be a default (SCP-CAPSEL-8000), MUST NOT be reached as a fallback from a failed production selection (SCP-CAPSEL-8001), and a shipped SDK MUST also make a durable production arm reachable — a durability-only arm may never be the sole option a shipped artifact offers for its capability.

**SCP-CAPSEL-8012 — Security-nullifier arms MUST be provably absent from shipped production artifacts.** A nullifier arm MUST NOT be *present in* — not merely unreachable within — a shipped production artifact. Absence is a property of the artifact, not of a runtime branch: a nullifier that is compiled in but guarded by a runtime flag is still an attack surface and still violates this rule, because the guarantee then rests on a flag never being flipped rather than on the dangerous code being gone. The *mechanism* by which absence is established and proven for a given artifact is downstream (ADR-062); the normative requirement is that a shipped production artifact contains no security-nullifier arm for any capability.

> **ID note.** The classification IDs SCP-CAPSEL-8010/8011/8012/8013 are internal to this section and intentionally do NOT parallel the unrelated, pre-existing `SCP-STORAGE-8010`..`SCP-STORAGE-8013` block (browser/`scp-client-wasm` snapshot error codes, `sdk-common.md`). Only SCP-CAPSEL-8000 deliberately mirrors SCP-STORAGE-8000 (both name the storage-selection-mandatory rule). Do not read the matching `801x` suffixes as a cross-reference — there is no relationship between the two `801x` ranges.

### 17.17.3 Identity Resolution Is an Instance — and Its In-Memory Arm Is a Nullifier

Identity resolution (`03-identity.md` §3.10) — reading an identity's key-event log from the SCP relay network and the store a relay keeps it in — is a provider capability, so its backend selection is governed by §17.17.1 exactly as storage is: a shipped SDK must select its resolver and its relay-side record store explicitly, must fail closed when a production backend is unsatisfiable, and must not let the runtime default one.

**SCP-CAPSEL-8013 — An in-memory identity-resolution backend is a security nullifier, categorically more dangerous than in-memory storage.** Such a backend preserves the self-certification of any key-event record it happens to hold — the resolver still recomputes the identifier from the inception event and verifies every event (`09-security-model.md` §9.6.1) — but **reachability and freshness are network properties**, and an in-memory backend destroys both: a publish reaches no peer, and a resolve sees no peer's writes. Under it, publishing a key event silently no-ops — a rotation or a `Compromised{from: N}` assertion (`09-security-model.md` §9.7.1) lands in a process-local map no other resolver ever consults. The harm is twofold and precise:

- **Silent false success.** The SDK reports a successful publish while no relay received the record. The identity spec's anti-segmentation invariant makes publication to the identity's own relays and to the bootstrap fallback set a MUST and requires a cycle that no fallback relay accepted to be reported to the caller as a failed publication (`03-identity.md` §3.10); an in-memory arm reports the opposite, so the controller believes a chain is resolvable that no stranger can reach. The nullifier is the *silence*, not the reduced reach.
- **Loss of the suppression resistance the relay layer supplies.** Against real relays an attacker must reduce the entries that still serve a chain — across an identity's own relays and the fallback set together, because a resolver reads both — below the `FIRST_CONTACT_FLOOR` listed URLs R11's first-contact floor requires, and a first contact that does not meet that floor returns `Inconclusive{BelowFloor}` rather than a key state (`09-security-model.md` §9.7.4.2 R11). An in-memory arm contributes nothing to that redundancy: it presents one process-local source as though it were the network, so a resolver reads a stale-or-absent key state that still verifies by signature and a first contact never learns it had one source.

Because its publish reports success while doing nothing and its resolve contributes no freshness, an in-memory identity-resolution arm fails **open**. That is the sharp contrast with in-memory storage (§17.6), which fails **closed**: a restarted node with lost state cannot silently present a false guarantee, it simply has no state. An in-memory identity-resolution arm is therefore a **security nullifier**, not a durability-only affordance, and is governed by SCP-CAPSEL-8012 (provably absent from shipped production artifacts), not SCP-CAPSEL-8011.

This is the determination the general rule exists to force. Two capabilities can each offer an "in-memory" arm, and one (storage) is a legitimate development affordance while the other (identity resolution) is a shipped-artifact security hole. Uniformly treating both as "just the dev backend" is the error §17.17 closes: the durability-only-vs-nullifier classification MUST be made explicitly, per capability, against the property that capability is responsible for — never assumed uniform across capabilities because they share the label "in-memory."


### 17.17.5 The Relay's Push Capabilities Are Instances

A relay that offers push (`10-infrastructure-and-self-hosting.md` §10.7.1) assembles three provider capabilities: a store that keeps push registrations, the senders that deliver a wake signal through each platform's push service, and the verifier that checks a registration's signature against the registrant's key state. §17.17.1 governs the selection of each one, and this table records the classification §17.17.2 requires for each development arm.

| Capability | Shipped arm | Development arm | Classification of the development arm |
|---|---|---|---|
| Push registration store | SQLite, the only arm a shipped relay compiles | An in-memory store, which compiles only under the `testing` feature | **Durability-only.** A restart erases every registration, and a device whose registration the restart erased receives no wake until it registers again. The arm accepts no registration the SQLite arm refuses and discloses nothing the SQLite arm withholds. The shipped relay compiles the SQLite arm alone, so no shipped relay can select the in-memory arm. |
| Push senders | An APNs sender and an FCM sender, each sending the request of the step 5 wake-signal table of `10-infrastructure-and-self-hosting.md` §10.7.1 for its platform | A recording sender, which compiles only under the `testing` feature | **Nullifier.** The recording sender reports a delivery that no push service received, so a relay wired with it reports wakes that never reached a device. SCP-CAPSEL-8012 governs it. A relay with no sender configured for a platform rejects a registration for that platform with the error code ADR-004, the SCP native relay protocol, registers for that case. |
| Push signature verifier | `KelPushVerifier`, which accepts a signature only from the key the registrant's key state lists `Current` in the `#active` role (`10-infrastructure-and-self-hosting.md` §10.7.1 step 3). Until that key-state check is built, `KelPushVerifier` refuses every message, and the relay answers with the code ADR-004 registers for an unavailable verifier and stores nothing; that refusal fails closed and is not a nullifier | A test verifier that checks a real composite signature against a key the test supplies, which compiles only under the `testing` feature | **Nullifier.** The test verifier accepts a signature from a key the registrant's key state never named, which voids the authenticity of the registration. SCP-CAPSEL-8012 governs it. No verifier that accepts every signature exists in any build, the `testing` build included. |
