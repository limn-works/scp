//! The registered constants and domain separators the key-event codec reads.
//!
//! The bounds are `09-security-model.md` §9.18.17's registered values; the
//! separators are §9.7.4.2's and §9.18.2's; the staleness bound is §9.18.7's.
//! Each is a `u32`, a `u64` count of seconds, or a byte string, never a
//! `usize`, so no value here depends on the target's pointer width.
//!
//! Every separator is crate-private: each construction has one public
//! function that applies its separator (ADR-063, implementation
//! constraints), so no caller assembles a separated hash by hand.

/// The most members a root set may carry (§9.18.17).
pub const MAX_ROOT_SET_SIZE: u32 = 9;

/// The most members a next set or commitment list may carry (§9.18.17).
pub const MAX_NEXT_SET_SIZE: u32 = 5;

/// The ceiling on one key event's encoded length in bytes (§9.18.17).
pub const MAX_EVENT_BYTES: u32 = 245_760;

/// The most entries one key-state snapshot may list `Current` in the `Host`
/// role (§9.18.17; §9.7.4.2 R3's defect list).
pub const MAX_HOST_KEYS: u32 = 512;

/// The most divergent suffixes a party retains per identifier, beside the
/// accepted chain (§9.18.17; §9.7.4.2 R9's count bound).
pub const MAX_RETAINED_SUFFIXES: u32 = 8;

/// The events-per-suffix factor of [`MAX_RETAINED_BYTES`]'s derivation
/// (§9.18.17). R9 compares a suffix's event count against nothing, so no
/// check reads it but that derivation.
pub const MAX_EVENTS_PER_SUFFIX_RETAINED: u32 = 256;

/// The byte bound and the fetch bound of §9.7.4.2 R9 (§9.18.17).
///
/// It caps the divergent-suffix bytes a party retains per identifier and
/// the bytes a verifier downloads for one identifier from one source in one
/// resolution: [`MAX_RETAINED_SUFFIXES`] × [`MAX_EVENTS_PER_SUFFIX_RETAINED`]
/// × [`MAX_EVENT_BYTES`] = 503,316,480, which the registered 536,870,912
/// admits.
pub const MAX_RETAINED_BYTES: u32 = 536_870_912;

// §9.18.17 registers the byte bound as one that admits the product of three
// registered constants, so a raised factor cannot pass the bound unseen.
const _: () = assert!(
    MAX_RETAINED_SUFFIXES * MAX_EVENTS_PER_SUFFIX_RETAINED * MAX_EVENT_BYTES <= MAX_RETAINED_BYTES
);

/// The seconds between two self-observation passes, and between two
/// fetches of the node list after the one at launch (§9.18.17; §9.7.4.2
/// R10; §9.6.3 "The fetch").
pub const SELF_OBSERVATION_INTERVAL: u64 = 3_600;

/// The most seconds a resolved key state stays fresh (§9.18.7).
///
/// It is the maximum age of the key-event log a party relies on for a key
/// position (§9.7.1 check 2). `ResolvedState::is_fresh` reads it, and scp-mls re-exports it.
pub const MAX_ATTESTATION_KEY_RESOLUTION_STALENESS: u64 = 300;

/// The most events one key-event record frame carries (§9.18.17).
///
/// §9.10.12's frame decoder rejects a frame whose `event_count` exceeds it, and a
/// validating node answers that frame with ADR-004's `4040` before it
/// verifies any signature.
pub const MAX_EVENTS_PER_FRAME: u32 = 16;

/// The most entries one service record carries (§9.18.17; `03-identity.md`
/// §3.10.13).
pub const MAX_SERVICE_RECORD_ENTRIES: u32 = 64;

/// R11's first-contact floor (§9.18.17; §9.7.4.2 R11).
///
/// A verifier holding no accepted baseline reads at least this many distinct
/// listed URLs to exhaustion, each serving a valid chain, before it adopts a
/// head. Sync policy may raise it, never lower it.
pub const FIRST_CONTACT_FLOOR: u32 = 3;

/// The seconds a resolver waits for one source to answer one QUERY page
/// (§9.18.17; `03-identity.md` §3.10.4 step 4).
///
/// A source that leaves a page unanswered past it counts as failed for that
/// resolution. R9's fetch bound and [`SOURCE_WALK_DEADLINE_SECS`], not this
/// constant, bound the walk.
pub const RESOLUTION_SOURCE_DEADLINE_SECS: u64 = 30;

/// The time a resolver gives one source's page walk from its first QUERY,
/// four page deadlines (§9.7.4.2 R9, §9.18.17).
///
/// A walk past it ends unexhausted, as one stopped at R9's fetch bound, so
/// a source answering each page with one small blob just inside
/// [`RESOLUTION_SOURCE_DEADLINE_SECS`] holds no resolution past it.
pub const SOURCE_WALK_DEADLINE_SECS: u64 = 120;

const _: () = assert!(SOURCE_WALK_DEADLINE_SECS == 4 * RESOLUTION_SOURCE_DEADLINE_SECS);

/// The encoded width of a `HeldHeadMarker` (§9.18.17).
///
/// The 32-byte identifier, the 8-byte big-endian sequence, the 32-byte preimage digest of the head a
/// device holding a key-event member last adopted, and the 1-byte mode,
/// `0x00` for `Any` and `0x01` for `RevealOnly` (§9.18.17; §9.7.4.2 R10).
pub const HELD_HEAD_MARKER_BYTES: u32 = 73;

/// The encoded width of a `KeptComposition` (§9.18.17).
///
/// It holds the 32-byte identifier, the 8-byte big-endian sequence, and the
/// 32-byte preimage digest of an event the composing device returned as
/// awaiting signatures (§9.7.4.2 R10's abandonment rule).
pub const KEPT_COMPOSITION_BYTES: u32 = 72;

/// The encoded width of a `PendingSignatureRecord` (§9.18.17).
///
/// It holds the 32-byte identifier, the 8-byte big-endian sequence, and the
/// 32-byte preimage digest of an event a device signed and has not adopted
/// (§9.7.4.2 R10's signing rule).
pub const PENDING_SIGNATURE_RECORD_BYTES: u32 = 72;

/// Prefixes the nonce in a custody-reachability probe (§9.7.4.1 item 5,
/// step d; §9.18.2). It is distinct from [`KEL_EVENT_SEPARATOR`], so no
/// probe message equals a key event's signed preimage. Its one public path
/// is `CustodyProbe`.
pub(crate) const CUSTODY_PROBE_SEPARATOR: &[u8] = b"SCP-CUSTODY-PROBE-V1:";

/// Prefixes the thirteen field bytes in the signed preimage every event
/// digest, signature and identifier derivation reads (§9.7.4.2, R13).
/// Crate-private: `EncodedPreimage` and `RawSignedPreimage` are the public
/// paths to these bytes. Each holds the field bytes and implies the
/// separator; `preimage::field_bytes` is the one place that strips it.
pub(crate) const KEL_EVENT_SEPARATOR: &[u8] = b"SCP-KEL-EVENT-V1:";

/// Prefixes the inception event's signed preimage in the identifier
/// derivation (§9.7.4.2 R13; `03-identity.md` §3.1). Crate-private:
/// `preimage::identifier_of` is the one computation, reached through
/// `EncodedPreimage::inception_identifier`, `derive_identifier` and
/// `RawSignedPreimage::identifier`.
pub(crate) const KEL_ID_SEPARATOR: &[u8] = b"SCP-KEL-ID-V1:";

/// Prefixes a sealed event digest in a key-event seal (§9.7.4.2, field 11).
/// Its one public path is `key_event_seal`.
pub(crate) const KEL_SEAL_SEPARATOR: &[u8] = b"SCP-KEL-SEAL-V1:";

/// Prefixes a pre-rotation public key, a 48-byte SLH-DSA-SHA2-192s key, in
/// its commitment (§9.7.4.2 definitions). Its one public path is
/// `prerotation_commitment`.
pub(crate) const PREROTATION_SEPARATOR: &[u8] = b"SCP-PREROTATION-COMMITMENT-V1:";

/// Prefixes the operator, host key and host wrapping key in a host key's
/// fingerprint (`05-contexts.md` §5.16.5; §9.18.2). Its one public path is
/// `host_key_fingerprint`.
pub(crate) const HOST_KEY_FINGERPRINT_SEPARATOR: &[u8] = b"SCP-HOST-KEY-FINGERPRINT-V1:";

/// Prefixes an identifier in the routing identifier its key events are
/// stored under (§9.7.4.2 R13). Its one public path is `routing_id`.
pub(crate) const KEY_EVENTS_ROUTING_SEPARATOR: &[u8] = b"scp:did:";

/// Prefixes an identifier in the routing identifier its service record is
/// stored under (§9.7.4.2 R13; §9.18.2; `03-identity.md` §3.10.13). Its one
/// public path is `routing_id`.
pub(crate) const SERVICE_RECORD_ROUTING_SEPARATOR: &[u8] = b"scp:svc:";

/// Prefixes a node-list context's genesis hash in the routing identifier its
/// node-list records are stored under (§9.6.3 "The fetch"; §9.18.2). Its one
/// public path is `node_list_routing_id`.
pub(crate) const NODE_LIST_ROUTING_SEPARATOR: &[u8] = b"scp:nls:";
