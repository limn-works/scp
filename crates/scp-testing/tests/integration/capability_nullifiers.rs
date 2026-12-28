//! Two gates over the implementations of SCP's production-capability traits,
//! in every crate a shipped artifact links. They make different claims.
//!
//! - **The inventory** (G1 step 4). Every hand-written
//!   `impl <registered trait> for <type>` in a shipped crate's source, written
//!   with a path the walk resolves, is a classified record in
//!   `ratchet/capability-impl-inventory.json`, and a change to that set fails
//!   until someone classifies it. A record carries the impl's trait, type,
//!   gating and the methods it defines, and a production record carries a
//!   classification and a reason that a reviewer reads. Outside that set the
//!   inventory is an indicator: only the compiler's own list of implementations
//!   holds them all, and *What the walk does not see* lists the gaps.
//! - **The detector is an indicator** (G1 step 3). It flags the body forms an
//!   honest stand-in takes: a method of a registered trait, in a production
//!   impl or in the trait's own default, that returns its accepting answer
//!   without reading an input or `self`. Spec `17-persistence-and-storage.md`
//!   §17.17.2 SCP-CAPSEL-8010 calls such an arm a security nullifier ("it keeps
//!   answering, and its answer no longer carries the guarantee"), and
//!   SCP-CAPSEL-8012 forbids one in a shipped artifact. The detector cannot
//!   decide whether a body does its work: a body that reads an input and
//!   discards the result passes it. For that case a reviewer reads the impl's
//!   inventory record.
//!
//! # Which traits count
//!
//! A trait is registered when it is the interface of a provider capability in
//! the words of §17.17 ("any pluggable dependency the system resolves to a
//! concrete implementation at construction time"), or a slot of a validation
//! pipeline whose answer is one of the properties SCP-CAPSEL-8010 names
//! (authenticity, reachability, freshness, revocation, attestation,
//! confidentiality). A human decides membership by reading the trait and the
//! constructor that accepts it, and records it in [`CAPABILITY_TRAITS`]. The
//! gate never computes membership: deciding that a construction boundary
//! accepts a trait is use-site name resolution, which
//! `.docs/lessons/ast-gate-checks-definition-not-name-resolution.md` rule 3
//! forbids a gate to attempt. An impl's trait path is resolved against the
//! file's `use` items, renames included. A path rooted in a crate outside the
//! workspace is a foreign trait and is not filed under a registered name;
//! every other path is matched by its last segment, so a same-named workspace
//! trait falls in and the set can only grow.
//!
//! The registry also records, for every method each registered trait's
//! definition declares, the answer that accepts ([`Accepts`]): `Ok(..)` for a
//! `Result` whose payload carries no verdict, the accepting payload for a
//! verdict inside a `Result`, and the literal for a bare verdict
//! (`is_revoked` → `false`, `check_revocation` → `None`, `verify` → `true`). A
//! method whose value is a declaration fixed by the implementing type, or an
//! accessor, has no accepting answer. `registry_resolves_in_the_scanned_tree`
//! fails when a definition declares a method the table does not list, so the
//! table is closed by construction.
//!
//! # The detector's criterion
//!
//! The detector first removes from a copy of the body what a production build
//! compiles out: every statement, expression, field and match arm whose `cfg`
//! is not true under every production assignment ([`cfg_always`]), and every
//! `debug_assert!`, `debug_assert_eq!` and `debug_assert_ne!`. It then flags the
//! method when all four hold:
//!
//! 1. the method takes `self` and its body reads no input: neither `self`,
//!    `Self` in value position, nor a parameter whose name does not start with
//!    `_`. A value is read when it reaches the returned value or a call other
//!    than a logging or formatting macro. These spellings read nothing, and are
//!    indicators of that criterion rather than its definition: `let _ = p`, a
//!    `let` binding whose names all start with `_`, `_ = p`, `drop(p)`, a use
//!    only inside a logging macro (a bare `trace`, `debug`, `info`, `warn`,
//!    `error` or `event`, or one under `tracing::` or `log::`, and the `std`
//!    macros `println`, `eprintln`, `print`, `eprint`) or inside a formatting
//!    macro (`format`, `format_args`, `dbg`) whose value is discarded, and
//!    `Self` in a type. A parameter is matched as a path expression or a macro
//!    token, never as a field or method name;
//! 2. its body is inert: every statement and expression comes from the closed
//!    whitelist in [`expr_is_inert`] (literals, paths, aggregates of those, the
//!    argument-transparent constructors `Ok`, `Err`, `Some`, `default`, `new`
//!    and `pin`, `drop`, `?`, and the discarding forms above), so drawing from
//!    `OsRng`, awaiting a future, invoking a macro with tokens, or calling
//!    anything else counts as consulting something;
//! 3. nothing in it constructs `Err(..)` and it has no `?`;
//! 4. every value it can produce is the method's accepting answer.
//!
//! `Ok(None)` is the protocol-supported absent state, so `..` inside `Ok(..)`
//! never matches `None`; ADR-062 §Decision 5 rules `NoOpRelayQuerier::query`
//! honest on that ground. A constant refusal (`Ok(false)` from a verifier) is
//! not an accepting answer. No identifier name decides anything:
//! `Ok(Default::default())`, a value bound to a local first, `async { Ok(()) }`
//! and `Box::pin(async move { Ok(()) })` all reduce to the same structure. A
//! method missing from the table, which happens only for a same-named trait
//! defined outside the scanned crates, takes `Ok(..)` when it returns a
//! `Result` and is not judged otherwise.
//!
//! The detector reads one method body at a time. A method that delegates its
//! fabrication to a helper, `Ok(fabricate())`, performs a call and passes, and
//! so does a body that reads a parameter and ignores what it read. The
//! inventory records that impl and the methods it defines, and its review is
//! the control.
//!
//! # Production build
//!
//! An item is out of a production build only when its `cfg` predicate is false
//! under every assignment that binds `test` and `feature = "testing"` to false,
//! with every other atom free ([`cfg_satisfiable`]). Binding the other atoms to
//! true instead reads `#[cfg(not(target_arch = "wasm32"))]` as gated and skips
//! an impl every non-wasm build compiles. A second evaluation with
//! `feature = "testing"` true separates `testing`-gated impls, which the
//! shipped-feature-graph gate proves absent from every shipped artifact, from
//! impls only `cfg(test)` compiles, which no build outside a crate's own tests
//! can contain and which neither gate records. Gating propagates from a `mod`
//! declaration to its file, and from every enclosing item, statement and
//! expression to what it holds.
//!
//! # Scope
//!
//! The walk starts at the root of every library and binary target of every
//! crate that `scripts/check-shipped-feature-graph.sh --print-permitted-crates`
//! prints, mapping each name to its targets through `cargo metadata`, and
//! follows `mod` declarations, honouring `#[path]`. That gate proves the list
//! equals what shipped artifacts reach, so a crate added to a shipped graph
//! widens both gates here with no edit. A `mod` declaration the walk cannot
//! resolve fails the scan rather than dropping the subtree. Within a file the
//! walk is one `syn::visit::Visit` that reaches every written impl, trait, module and
//! macro at any depth: inside a block, a `let` initializer, a closure, an
//! `async` block, a match arm, or the method body of an inherent impl.
//!
//! # Positions the walk cannot read
//!
//! `syn` does not expand macros, so the output of a macro is not read. Each
//! such position is a frozen record, and the ratchet fails on a new one:
//!
//! - every production `include!` other than one of a literal path inside the
//!   repository, which is walked as part of the including module (generated
//!   code under `OUT_DIR`, binding scaffolding), by file and invocation, with a
//!   reason;
//! - every production `macro_rules!` whose transcriber holds `impl`, then a
//!   path that is a registered trait or ends in a metavariable, then `for`, by
//!   file and name, with a reason;
//! - every production invocation of such a macro, by file and invocation, with
//!   a classification and a reason, so each implementation it emits is
//!   classified like a written one;
//! - the list of workspace procedural-macro crates. A procedural macro's output
//!   is not read, which is the remaining limit, so a new such crate fails the
//!   ratchet.
//!
//! The scan also fails on a production macro invocation whose tokens hold a
//! written `impl <registered trait> for`.
//!
//! # What the walk does not see
//!
//! - An implementation a procedural macro of another package emits. On main,
//!   `#[uniffi::export(callback_interface)]` marks `KeyCustodyProvider`,
//!   `StorageProvider`, `PushProvider`, `DeviceAttestationProvider` and
//!   `CredentialBlobProvider`, and uniffi generates one forwarding
//!   implementation of each.
//! - An implementation written against an alias, a renamed re-export or a
//!   renamed Cargo dependency of a registered trait.
//! - An implementation in a file where two `use` items bind one name.
//! - A `macro_rules!` that spells the trait as a repetition, or one invoked
//!   under another name.
//! - A `cfg` that a build script or `RUSTFLAGS` sets.
//! - `cfg_attr` and `cfg!`.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::{Path, PathBuf};
use std::process::Command;

use syn::ext::IdentExt;

// ===========================================================================
// The registry
// ===========================================================================

/// A method's accepting answer: the value that grants what the capability
/// guards when the method returns it.
#[derive(Clone, Copy)]
enum Accepts {
    /// An expression pattern ([`answer_matches`]): `..` matches any value but
    /// `None`; a call, struct or path matches by its last path segment, a
    /// struct pattern constraining only the fields it names; a literal matches
    /// itself.
    Answer(&'static str),
    /// The method's value is a declaration fixed by the implementing type (the
    /// kind of custody a backend is) or an accessor, so a constant is its
    /// correct implementation and no answer accepts more than another.
    Nothing,
}

/// The accepting answer of a `Result` whose payload carries no verdict.
const OK: Accepts = Accepts::Answer("Ok(..)");
/// The accepting answer of a reading, such as a clock's: any constant.
const ANY: Accepts = Accepts::Answer("..");
/// No accepting answer.
const NOTHING: Accepts = Accepts::Nothing;

/// One registered trait, identified by its name and the packages that define
/// it, and the accepting answer of each method that a definition of that name
/// in one of those packages declares. Same-named definitions in the listed
/// packages share one entry, whose methods are the union of theirs; a
/// same-named trait any other package defines is a different trait.
struct RegisteredTrait {
    name: &'static str,
    /// The packages whose definition of `name` this entry means.
    crates: &'static [&'static str],
    methods: &'static [(&'static str, Accepts)],
}

/// One provider capability and the traits that express it.
struct CapabilityTraits {
    /// The capability, as §17.17 or the validation pipeline names it.
    capability: &'static str,
    traits: &'static [RegisteredTrait],
}

/// The production-capability traits. Membership is a human decision recorded
/// here; the module docs state the criterion. `NonceTracker` is the step-9
/// slot; the one boundary §7.2.1 exempts uses
/// `ReplayDefense::CrossContextStoredProof` and passes no tracker.
const CAPABILITY_TRAITS: &[CapabilityTraits] = &[
    CapabilityTraits {
        capability: "client storage (§17.6)",
        traits: &[
            RegisteredTrait {
                name: "Storage",
                crates: &["scp-client", "scp-platform"],
                methods: &[
                    ("get", OK),
                    ("put", OK),
                    ("put_if", Accepts::Answer("Ok(Written)")),
                    ("claim", Accepts::Answer("Ok(Taken)")),
                    ("release", NOTHING),
                    ("store", OK),
                    ("retrieve", OK),
                    ("delete", OK),
                    ("list_keys", OK),
                    ("delete_prefix", OK),
                    ("exists", OK),
                ],
            },
            RegisteredTrait {
                name: "EncryptedStorage",
                crates: &["scp-platform"],
                methods: &[],
            },
            RegisteredTrait {
                name: "StorageProvider",
                crates: &["scp-ffi-uniffi"],
                methods: &[
                    ("get", OK),
                    ("set", OK),
                    ("delete", OK),
                    ("list_keys", OK),
                    ("delete_prefix", OK),
                    ("exists", OK),
                ],
            },
        ],
    },
    CapabilityTraits {
        capability: "relay blob storage (§17.7)",
        traits: &[
            RegisteredTrait {
                name: "BlobStorage",
                crates: &["scp-transport"],
                methods: &[
                    ("store", OK),
                    ("get", OK),
                    ("query", OK),
                    ("delete", OK),
                    ("set_branches", OK),
                    ("purge_expired", OK),
                    ("count", OK),
                    ("store_streaming", OK),
                    ("get_streaming", OK),
                    ("store_claimed", OK),
                    ("redeem_delete_claim", OK),
                    ("delete_claims", OK),
                ],
            },
            RegisteredTrait {
                name: "ColdTierProvider",
                crates: &["scp-event-log"],
                methods: &[("fetch_inclusion_proof", OK)],
            },
        ],
    },
    CapabilityTraits {
        capability: "identity resolution (§3.10)",
        traits: &[
            RegisteredTrait {
                name: "DidResolver",
                crates: &["scp-identity", "scp-protocol"],
                methods: &[
                    ("resolve", OK),
                    ("resolve_public_key", OK),
                    ("resolve_public_key_by_kid", OK),
                ],
            },
            RegisteredTrait {
                name: "DhtClient",
                crates: &["scp-dht"],
                methods: &[("publish", OK), ("resolve", OK)],
            },
            RegisteredTrait {
                name: "SequenceStore",
                crates: &["scp-identity"],
                methods: &[("load", OK), ("store", OK)],
            },
            RegisteredTrait {
                name: "RelayPublisher",
                crates: &["scp-identity"],
                methods: &[("publish", OK)],
            },
            RegisteredTrait {
                name: "DidPublisher",
                crates: &["scp-node"],
                methods: &[("publish", OK), ("initialize_sequence", OK)],
            },
            RegisteredTrait {
                name: "DidMethod",
                crates: &["scp-identity"],
                methods: &[
                    ("dht_client", NOTHING),
                    ("create", OK),
                    ("verify", Accepts::Answer("true")),
                    ("publish", OK),
                    ("initialize_sequence", OK),
                    ("resolve", OK),
                    ("rotate", OK),
                ],
            },
            RegisteredTrait {
                name: "IdentityBackend",
                crates: &["scp-identity"],
                methods: &[
                    ("resolve", OK),
                    (
                        "read_service_record",
                        Accepts::Answer("Ok(Adopted { record: .. })"),
                    ),
                    ("read_policy", OK),
                    ("node_list", Accepts::Answer("Some(..)")),
                    ("observe", OK),
                    ("publish", OK),
                    ("publish_service_record", OK),
                ],
            },
            RegisteredTrait {
                name: "HealingPublisher",
                crates: &["scp-identity"],
                methods: &[("heal", OK)],
            },
            RegisteredTrait {
                name: "ActiveKeyResolver",
                crates: &["scp-protocol"],
                methods: &[("resolve_active_key", OK)],
            },
            RegisteredTrait {
                name: "PublicRecordStore",
                crates: &["scp-transport"],
                methods: &[("admit", OK), ("store_ttl", OK)],
            },
        ],
    },
    CapabilityTraits {
        capability: "relay querier (§3.10.2)",
        traits: &[RegisteredTrait {
            name: "MultiRelayQuerier",
            crates: &["scp-identity"],
            methods: &[("query", OK)],
        }],
    },
    CapabilityTraits {
        capability: "key custody (§17.8)",
        traits: &[
            RegisteredTrait {
                name: "KeyCustody",
                crates: &["scp-platform"],
                methods: &[
                    ("generate_keypair", OK),
                    ("generate_key_event_keypair", OK),
                    ("generate_identity_keypair", OK),
                    ("sign", OK),
                    ("public_key", OK),
                    ("destroy_key", OK),
                    ("dh_agree", OK),
                    ("decapsulate", OK),
                    ("derive_pseudonym", OK),
                    ("derive_rotatable_pseudonym", OK),
                    ("custody_type", NOTHING),
                    ("import_ed25519_signing_key", OK),
                    ("generate_ephemeral_ed25519_seed", OK),
                ],
            },
            RegisteredTrait {
                name: "PreRotationCustody",
                crates: &["scp-platform"],
                methods: &[
                    ("store_committed_pre_rotation_key", OK),
                    ("reveal_public_key", OK),
                    ("destroy_after_migration", OK),
                    ("custody_kind", NOTHING),
                ],
            },
            RegisteredTrait {
                name: "NextSetCustody",
                crates: &["scp-platform"],
                methods: &[
                    ("generate", OK),
                    ("reveal_public_key", OK),
                    ("destroy", OK),
                    ("seal_backup", OK),
                    ("restore", OK),
                    ("custody_kind", NOTHING),
                    ("copyable_declaration", NOTHING),
                    ("custody_id", ANY),
                ],
            },
            RegisteredTrait {
                name: "KeyCustodyProvider",
                crates: &["scp-ffi-uniffi"],
                methods: &[
                    ("sign", OK),
                    ("get_public_key", OK),
                    ("destroy_key", OK),
                    ("generate_keypair", OK),
                    ("dh_agree", OK),
                    ("decapsulate", OK),
                    ("derive_pseudonym", OK),
                    ("derive_rotatable_pseudonym", OK),
                    ("custody_type", NOTHING),
                ],
            },
            RegisteredTrait {
                name: "KeyEventSigner",
                crates: &["scp-kel"],
                methods: &[("sign_change", OK), ("sign_probe", OK)],
            },
            RegisteredTrait {
                name: "KeyAgreementCustody",
                crates: &["scp-runtime-core"],
                methods: &[("public_key", OK), ("dh_agree", OK)],
            },
            RegisteredTrait {
                name: "WrappingCustody",
                crates: &["scp-runtime-core"],
                methods: &[("generate_hpke_p256", OK), ("destroy_key", OK)],
            },
            RegisteredTrait {
                name: "CustodyRecordStore",
                crates: &["scp-platform"],
                methods: &[("put", OK), ("get", OK), ("remove", OK)],
            },
            RegisteredTrait {
                name: "RecoveryBackend",
                crates: &["scp-runtime-core"],
                methods: &[
                    ("mls_update", OK),
                    ("revoke_ucans", OK),
                    ("rotate_key_packages", OK),
                    ("notify_contacts", Accepts::Answer("true")),
                    ("rotate_psk", Accepts::Answer("true")),
                ],
            },
            RegisteredTrait {
                name: "RecoveryHandleStore",
                crates: &["scp-kel"],
                methods: &[
                    ("read_entry", Accepts::Answer("Reached(..)")),
                    ("write_entry", OK),
                ],
            },
            RegisteredTrait {
                name: "RecoveryEventStore",
                crates: &["scp-kel"],
                methods: &[
                    ("read_event", Accepts::Answer("Reached(..)")),
                    ("write_event", OK),
                ],
            },
            RegisteredTrait {
                name: "RecoveryRecordStore",
                crates: &["scp-kel"],
                methods: &[
                    ("read_record", Accepts::Answer("Reached(..)")),
                    ("write_record", OK),
                ],
            },
            RegisteredTrait {
                name: "CredentialBlobProvider",
                crates: &["scp-ffi-uniffi"],
                methods: &[
                    ("read_blob", OK),
                    ("write_blob", Accepts::Answer("Ok(Landed)")),
                ],
            },
            RegisteredTrait {
                name: "CredentialBlobHost",
                crates: &["scp-ffi-common"],
                methods: &[
                    ("read_blob", OK),
                    ("write_blob", Accepts::Answer("Ok(Landed)")),
                ],
            },
        ],
    },
    CapabilityTraits {
        capability: "device attestation",
        traits: &[
            RegisteredTrait {
                name: "DeviceAttestation",
                crates: &["scp-platform"],
                methods: &[("attest", OK), ("verify", Accepts::Answer("Ok(true)"))],
            },
            RegisteredTrait {
                name: "DeviceAttestationProvider",
                crates: &["scp-ffi-uniffi"],
                methods: &[("attest", OK), ("assert_request", OK)],
            },
        ],
    },
    CapabilityTraits {
        capability: "push (§17.17.5)",
        traits: &[
            RegisteredTrait {
                name: "PushSignatureVerifier",
                crates: &["scp-identity"],
                methods: &[("verify", OK)],
            },
            RegisteredTrait {
                name: "Push",
                crates: &["scp-platform"],
                methods: &[("register", OK), ("handle_notification", OK)],
            },
            RegisteredTrait {
                name: "PushProvider",
                crates: &["scp-ffi-uniffi"],
                methods: &[("register_push", OK), ("handle_notification", OK)],
            },
            RegisteredTrait {
                name: "PushRelayPublisher",
                crates: &["scp-transport-api"],
                methods: &[("publish", OK)],
            },
        ],
    },
    CapabilityTraits {
        capability: "retained capability state",
        traits: &[
            RegisteredTrait {
                name: "ContextPersistence",
                crates: &["scp-runtime-core"],
                methods: &[
                    ("persist_context", OK),
                    ("load_context", OK),
                    ("delete_context", OK),
                    ("list_persisted_contexts", OK),
                ],
            },
            RegisteredTrait {
                name: "SagaJournal",
                crates: &["scp-runtime-types"],
                methods: &[
                    ("append", OK),
                    ("load_unresolved", OK),
                    ("mark_resolved", OK),
                ],
            },
            RegisteredTrait {
                name: "EventLogPersistence",
                crates: &["scp-runtime-core"],
                methods: &[
                    ("persist_unit", OK),
                    ("replace", OK),
                    ("load_entries", OK),
                    ("delete_entries", OK),
                ],
            },
            RegisteredTrait {
                name: "RelayPersistence",
                crates: &["scp-transport"],
                methods: &[
                    ("persist_subscription", OK),
                    ("remove_subscription", OK),
                    ("load_subscribed_routing_ids", OK),
                    ("persist_rate_limit", OK),
                    ("load_rate_limit", OK),
                    ("clear_all", OK),
                ],
            },
            RegisteredTrait {
                name: "RelayContactStore",
                crates: &["scp-runtime-core"],
                methods: &[
                    ("store_last_relay_contact", OK),
                    ("load_last_relay_contact", OK),
                    ("delete_last_relay_contact", OK),
                ],
            },
            RegisteredTrait {
                name: "OpenMlsStorageAdapter",
                crates: &["scp-runtime-types"],
                methods: &[("store", OK), ("retrieve", OK), ("delete", OK)],
            },
            RegisteredTrait {
                name: "TrustProtocolRepository",
                crates: &["scp-protocol"],
                methods: &[
                    ("get_cached_attestations", OK),
                    ("store_cached_attestation", OK),
                    ("get_revocation_state", OK),
                    ("add_revocations", OK),
                    ("get_challenge_results", OK),
                    ("store_challenge_result", OK),
                ],
            },
            RegisteredTrait {
                name: "AdapterCredentialStore",
                crates: &["scp-runtime-types"],
                methods: &[
                    ("store_adapter_credential", OK),
                    ("load_adapter_credential", OK),
                    ("list_adapter_credentials", OK),
                    ("remove_adapter_credential", OK),
                ],
            },
        ],
    },
    CapabilityTraits {
        capability: "UCAN validation slots (spec 07 §7.2.1)",
        traits: &[
            RegisteredTrait {
                name: "RevocationChecker",
                crates: &["scp-protocol"],
                methods: &[("is_revoked", Accepts::Answer("false"))],
            },
            RegisteredTrait {
                name: "AttestationRevocationChecker",
                crates: &["scp-protocol"],
                methods: &[("check_revocation", Accepts::Answer("None"))],
            },
            RegisteredTrait {
                name: "ProofResolver",
                crates: &["scp-protocol"],
                methods: &[("resolve_proof", OK)],
            },
            RegisteredTrait {
                name: "NonceTracker",
                crates: &["scp-protocol"],
                methods: &[
                    ("check_replay", OK),
                    ("record", OK),
                    ("check_and_record", OK),
                ],
            },
        ],
    },
    CapabilityTraits {
        capability: "invitation auto-accept trust (§5.12.2)",
        traits: &[RegisteredTrait {
            name: "TrustOracle",
            crates: &["scp-participant"],
            methods: &[("satisfies_trust", Accepts::Answer("true"))],
        }],
    },
    CapabilityTraits {
        capability: "wall-clock and monotonic time (UCAN expiry, nonce freshness)",
        traits: &[
            RegisteredTrait {
                name: "Clock",
                crates: &["scp-clock"],
                methods: &[("now_secs", ANY), ("now_millis", ANY)],
            },
            RegisteredTrait {
                name: "MonotonicClock",
                crates: &["scp-clock"],
                methods: &[("monotonic_millis", ANY)],
            },
        ],
    },
    CapabilityTraits {
        capability: "other construction-time providers",
        traits: &[
            RegisteredTrait {
                name: "TlsProvider",
                crates: &["scp-node"],
                methods: &[
                    ("provision", OK),
                    ("challenges", NOTHING),
                    ("needs_challenge_listener", NOTHING),
                ],
            },
            RegisteredTrait {
                name: "PaymentAdapter",
                crates: &["scp-runtime-types"],
                methods: &[
                    ("adapter_id", NOTHING),
                    ("capabilities", NOTHING),
                    ("authorize", OK),
                    ("capture", OK),
                    ("void", OK),
                    ("verify_authorization", OK),
                    (
                        "verify",
                        Accepts::Answer("Ok(VerificationResult { valid: true })"),
                    ),
                    ("refund", OK),
                ],
            },
            RegisteredTrait {
                name: "PaymentVerifier",
                crates: &["scp-runtime-types"],
                methods: &[
                    ("adapter_id", NOTHING),
                    (
                        "verify",
                        Accepts::Answer("Ok(VerificationResult { valid: true })"),
                    ),
                ],
            },
        ],
    },
];

/// Registered traits with no hand-written implementation a production build
/// compiles. Each is either a foreign-implemented callback interface (the SDK
/// consumer writes the implementation in Swift, Kotlin or TypeScript, and for
/// the five marked `#[uniffi::export(callback_interface)]` uniffi generates a
/// forwarding implementation the walk does not see) or a capability whose only
/// arm is `testing`-gated. A name leaving this list, or a registered name with no
/// production impl that is not on it, fails `registry_resolves_in_the_scanned_tree`.
const TRAITS_WITHOUT_PRODUCTION_IMPLS: &[&str] = &[
    "CredentialBlobProvider",
    "DeviceAttestation",
    "DeviceAttestationProvider",
    "KeyCustodyProvider",
    "PaymentAdapter",
    "PreRotationCustody",
    "Push",
    "PushProvider",
    "StorageProvider",
];

/// The registry with every accepting answer parsed.
struct Registry {
    /// Trait name to method name to its accepting answer, `None` for a method
    /// with none.
    answers: BTreeMap<String, BTreeMap<String, Option<syn::Expr>>>,
    /// Trait name to the packages whose definition the entry means.
    crates: BTreeMap<String, BTreeSet<String>>,
    /// `Ok(..)`, the answer of a `Result` method the table does not list.
    ok_any: syn::Expr,
}

impl Registry {
    /// Parses [`CAPABILITY_TRAITS`], failing on a repeated trait or method and
    /// on an answer that is not an expression.
    fn load() -> Result<Self, String> {
        let mut answers: BTreeMap<String, BTreeMap<String, Option<syn::Expr>>> = BTreeMap::new();
        let mut crates: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for registered in CAPABILITY_TRAITS.iter().flat_map(|c| c.traits.iter()) {
            if answers.contains_key(registered.name) {
                return Err(format!("`{}` is registered twice", registered.name));
            }
            if registered.crates.is_empty() {
                return Err(format!("`{}` names no defining package", registered.name));
            }
            crates.insert(
                registered.name.to_owned(),
                registered.crates.iter().map(|c| (*c).to_owned()).collect(),
            );
            let mut methods = BTreeMap::new();
            for (method, accepts) in registered.methods {
                let answer = match accepts {
                    Accepts::Answer(text) => Some(parse_answer(text)?),
                    Accepts::Nothing => None,
                };
                if methods.insert((*method).to_owned(), answer).is_some() {
                    return Err(format!("`{}::{method}` is listed twice", registered.name));
                }
            }
            answers.insert(registered.name.to_owned(), methods);
        }
        Ok(Self {
            answers,
            crates,
            ok_any: parse_answer("Ok(..)")?,
        })
    }

    fn contains(&self, trait_name: &str) -> bool {
        self.answers.contains_key(trait_name)
    }

    /// Whether package `krate`'s definition of `trait_name` is the registered
    /// trait.
    fn defines(&self, trait_name: &str, krate: &str) -> bool {
        self.crates
            .get(trait_name)
            .is_some_and(|crates| crates.contains(krate))
    }

    /// The packages whose definition of `trait_name` the entry means.
    fn defining_crates(&self, trait_name: &str) -> BTreeSet<String> {
        self.crates.get(trait_name).cloned().unwrap_or_default()
    }

    fn names(&self) -> BTreeSet<String> {
        self.answers.keys().cloned().collect()
    }

    /// The accepting answer of one method, or `None` when it has none.
    fn answer(&self, trait_name: &str, method: &str, sig: &syn::Signature) -> Option<&syn::Expr> {
        self.answers
            .get(trait_name)
            .and_then(|m| m.get(method))
            .map_or_else(
                || returns_result(sig).then_some(&self.ok_any),
                Option::as_ref,
            )
    }
}

fn parse_answer(text: &str) -> Result<syn::Expr, String> {
    syn::parse_str(text).map_err(|err| format!("accepting answer `{text}` does not parse: {err}"))
}

/// The capability a registered trait expresses, for a failure message.
fn capability_of(trait_name: &str) -> &'static str {
    CAPABILITY_TRAITS
        .iter()
        .find(|c| c.traits.iter().any(|t| t.name == trait_name))
        .map_or("unregistered", |c| c.capability)
}

/// Each registered method a scanned definition declares and the table does not
/// list, then each listed method no scanned definition declares.
fn answer_table_differences(
    defined: &BTreeMap<String, BTreeSet<String>>,
    registry: &Registry,
) -> (Vec<String>, Vec<String>) {
    let mut unlisted = Vec::new();
    let mut stale = Vec::new();
    for (name, methods) in &registry.answers {
        let declared = defined.get(name);
        for method in declared.into_iter().flatten() {
            if !methods.contains_key(method) {
                unlisted.push(format!("{name}::{method}"));
            }
        }
        for method in methods.keys() {
            if !declared.is_some_and(|d| d.contains(method)) {
                stale.push(format!("{name}::{method}"));
            }
        }
    }
    (unlisted, stale)
}

// ===========================================================================
// Conjunct 1: does the body read an input?
// ===========================================================================

/// What a macro's expansion does with its tokens.
#[derive(Clone, Copy, PartialEq, Eq)]
enum MacroKind {
    /// Writes a log line and evaluates to `()`.
    Logging,
    /// Builds a formatted value, which a statement or a `let _` discards.
    Formatting,
    /// Anything else, which can expand to any code.
    Other,
}

/// Classifies a macro by its path. A `tracing` or `log` macro is recognised by
/// a bare name or a path under `tracing` or `log`; a `std` macro by a bare name
/// or a path under `std` or `core`. A crate's own `error!` or `event!` reached
/// through any other path can do work, so it is `Other`.
fn macro_kind(path: &syn::Path) -> MacroKind {
    const LOGGING: &[&str] = &["trace", "debug", "info", "warn", "error", "event"];
    const STD_LOGGING: &[&str] = &["println", "eprintln", "print", "eprint"];
    const FORMATTING: &[&str] = &["format", "format_args", "dbg"];
    let segments: Vec<String> = path.segments.iter().map(|s| s.ident.to_string()).collect();
    let Some((name, prefix)) = segments.split_last() else {
        return MacroKind::Other;
    };
    let under = |roots: &[&str]| {
        prefix
            .first()
            .is_none_or(|root| roots.contains(&root.as_str()))
    };
    if (LOGGING.contains(&name.as_str()) && under(&["tracing", "log"]))
        || (STD_LOGGING.contains(&name.as_str()) && under(&["std", "core"]))
    {
        MacroKind::Logging
    } else if FORMATTING.contains(&name.as_str()) && under(&["std", "core", "alloc"]) {
        MacroKind::Formatting
    } else {
        MacroKind::Other
    }
}

/// Searches a token stream, recursively, for any identifier in `targets`.
fn tokens_use_ident(stream: proc_macro2::TokenStream, targets: &HashSet<String>) -> bool {
    stream.into_iter().any(|tree| match tree {
        proc_macro2::TokenTree::Ident(ident) => targets.contains(&ident.to_string()),
        proc_macro2::TokenTree::Group(group) => tokens_use_ident(group.stream(), targets),
        _ => false,
    })
}

/// Collects every identifier a pattern binds.
fn pattern_bindings(pat: &syn::Pat, out: &mut HashSet<String>) {
    struct BindingScanner<'a>(&'a mut HashSet<String>);
    impl syn::visit::Visit<'_> for BindingScanner<'_> {
        fn visit_pat_ident(&mut self, pat_ident: &syn::PatIdent) {
            self.0.insert(pat_ident.ident.to_string());
            syn::visit::visit_pat_ident(self, pat_ident);
        }
    }
    syn::visit::Visit::visit_pat(&mut BindingScanner(out), pat);
}

/// Reports whether an expression only names a value: a path, a reference, a
/// field, a cast or a tuple of those. Such a value reaches nothing by being
/// written down.
fn is_pure_alias(expr: &syn::Expr) -> bool {
    match expr {
        syn::Expr::Path(_) => true,
        syn::Expr::Reference(r) => is_pure_alias(&r.expr),
        syn::Expr::Paren(p) => is_pure_alias(&p.expr),
        syn::Expr::Group(g) => is_pure_alias(&g.expr),
        syn::Expr::Cast(c) => is_pure_alias(&c.expr),
        syn::Expr::Field(f) => is_pure_alias(&f.base),
        syn::Expr::Tuple(t) => t.elems.iter().all(is_pure_alias),
        _ => false,
    }
}

/// Reports whether discarding this expression's value discards everything it
/// read: a pure alias, or a logging or formatting macro.
fn is_discarded_form(expr: &syn::Expr) -> bool {
    is_pure_alias(expr)
        || matches!(expr, syn::Expr::Macro(m) if macro_kind(&m.mac.path) != MacroKind::Other)
}

/// Reports whether a call is `drop(..)`, `mem::drop(..)` or `std::mem::drop(..)`.
fn is_drop_call(call: &syn::ExprCall) -> bool {
    let syn::Expr::Path(path_expr) = call.func.as_ref() else {
        return false;
    };
    let segments: Vec<String> = path_expr
        .path
        .segments
        .iter()
        .map(|s| s.ident.to_string())
        .collect();
    segments.split_last().is_some_and(|(last, rest)| {
        last == "drop"
            && rest
                .iter()
                .all(|s| ["std", "core", "mem"].contains(&s.as_str()))
    })
}

/// Finds a read of `self`, `Self` in value position, or a target parameter in
/// a method body. A read is a use whose value can reach the returned value or a
/// call; the discarding forms the module docs list are skipped, a `let` that
/// only renames a target makes the new name a target, and a type (where `Self`
/// names a type, not a value) is not searched.
struct ReadScanner {
    targets: HashSet<String>,
    found: bool,
}

impl ReadScanner {
    fn reads(&self, expr: &syn::Expr) -> bool {
        let mut sub = Self {
            targets: self.targets.clone(),
            found: false,
        };
        syn::visit::Visit::visit_expr(&mut sub, expr);
        sub.found
    }
}

/// Reports whether a path's first segment is `Self`.
fn path_starts_with_self(path: &syn::Path) -> bool {
    path.segments.first().is_some_and(|s| s.ident == "Self")
}

impl syn::visit::Visit<'_> for ReadScanner {
    fn visit_type(&mut self, _: &syn::Type) {}

    fn visit_expr_path(&mut self, node: &syn::ExprPath) {
        let self_qualified = node.qself.as_ref().is_some_and(
            |q| matches!(q.ty.as_ref(), syn::Type::Path(t) if path_starts_with_self(&t.path)),
        );
        if self_qualified
            || (node.qself.is_none() && path_starts_with_self(&node.path))
            || (node.qself.is_none()
                && node
                    .path
                    .get_ident()
                    .is_some_and(|ident| self.targets.contains(&ident.to_string())))
        {
            self.found = true;
        }
        syn::visit::visit_expr_path(self, node);
    }

    fn visit_expr_struct(&mut self, node: &syn::ExprStruct) {
        if node.qself.is_none() && path_starts_with_self(&node.path) {
            self.found = true;
        }
        syn::visit::visit_expr_struct(self, node);
    }

    fn visit_local(&mut self, local: &syn::Local) {
        let Some(init) = &local.init else {
            return;
        };
        let mut names = HashSet::new();
        pattern_bindings(&local.pat, &mut names);
        names.retain(|name| !name.starts_with('_'));
        // `let _ = p;` and `let _x = format!(..);` send the value nowhere.
        let discarded = names.is_empty() && is_discarded_form(&init.expr);
        if !discarded && is_pure_alias(&init.expr) {
            if self.reads(&init.expr) {
                self.targets.extend(names);
            }
        } else if !discarded {
            syn::visit::Visit::visit_expr(self, &init.expr);
        }
        if let Some((_, diverge)) = &init.diverge {
            syn::visit::Visit::visit_expr(self, diverge);
        }
    }

    fn visit_stmt(&mut self, stmt: &syn::Stmt) {
        let discarded = match stmt {
            syn::Stmt::Macro(m) => macro_kind(&m.mac.path) != MacroKind::Other,
            syn::Stmt::Expr(syn::Expr::Macro(m), Some(_)) => {
                macro_kind(&m.mac.path) != MacroKind::Other
            }
            _ => false,
        };
        if !discarded {
            syn::visit::visit_stmt(self, stmt);
        }
    }

    fn visit_expr_assign(&mut self, node: &syn::ExprAssign) {
        if matches!(node.left.as_ref(), syn::Expr::Infer(_)) && is_discarded_form(&node.right) {
            return;
        }
        syn::visit::visit_expr_assign(self, node);
    }

    fn visit_expr_call(&mut self, node: &syn::ExprCall) {
        if is_drop_call(node) && node.args.iter().all(is_pure_alias) {
            return;
        }
        syn::visit::visit_expr_call(self, node);
    }

    fn visit_macro(&mut self, mac: &syn::Macro) {
        if macro_kind(&mac.path) == MacroKind::Logging {
            return;
        }
        let mut targets = self.targets.clone();
        targets.insert("Self".to_owned());
        if tokens_use_ident(mac.tokens.clone(), &targets) {
            self.found = true;
        }
        syn::visit::visit_macro(self, mac);
    }
}

/// Conjunct 1: the body reads `self`, `Self` in value position, or a parameter
/// whose name does not start with `_`. Only the body is searched, so
/// `Self::Error` in the signature reads nothing, and neither does
/// `Ok::<(), Self::Error>(())` in the body.
fn body_reads_an_input(sig: &syn::Signature, block: &syn::Block) -> bool {
    let mut targets = HashSet::from(["self".to_owned()]);
    for input in &sig.inputs {
        if let syn::FnArg::Typed(pat_type) = input {
            pattern_bindings(&pat_type.pat, &mut targets);
        }
    }
    targets.retain(|t| !t.starts_with('_'));
    let mut scanner = ReadScanner {
        targets,
        found: false,
    };
    syn::visit::Visit::visit_block(&mut scanner, block);
    scanner.found
}

// ===========================================================================
// Conjunct 2: is the body inert?
// ===========================================================================

/// Reports whether a block manufactures its value without consulting anything.
fn block_is_inert(block: &syn::Block) -> bool {
    block.stmts.iter().all(|stmt| match stmt {
        // `let x = <inert>;` binds a constant; `let … else` is a fallible
        // destructure, so it is an operation.
        syn::Stmt::Local(local) => local.init.as_ref().is_some_and(|init| {
            init.diverge.is_none() && (expr_is_inert(&init.expr) || local_discards(local))
        }),
        syn::Stmt::Expr(expr, semi) => {
            expr_is_inert(expr)
                || (semi.is_some()
                    && matches!(expr, syn::Expr::Macro(m) if macro_kind(&m.mac.path) != MacroKind::Other))
        }
        syn::Stmt::Macro(m) => macro_kind(&m.mac.path) != MacroKind::Other,
        // A nested item is not a constant-making form.
        syn::Stmt::Item(_) => false,
    })
}

/// Reports whether a `let` binds only `_`-prefixed names to a discarded form.
fn local_discards(local: &syn::Local) -> bool {
    let mut names = HashSet::new();
    pattern_bindings(&local.pat, &mut names);
    names.iter().all(|name| name.starts_with('_'))
        && local
            .init
            .as_ref()
            .is_some_and(|init| is_discarded_form(&init.expr))
}

/// Reports whether an expression can produce a value without consulting
/// `self`, a parameter, or an ambient source (a random-number generator, a
/// clock, the filesystem, an awaited future).
///
/// **A positive whitelist, closed by construction.** It names the forms that
/// manufacture a constant and rejects every other form, including every
/// method call, every `.await`, every macro carrying tokens other than a
/// logging macro, and every call whose callee's last segment is not one of the
/// argument-transparent constructors or `drop`. Their arguments must be inert
/// too, so `Zeroizing::new(OsRng.gen())` is not inert although `new` is
/// permitted.
fn expr_is_inert(expr: &syn::Expr) -> bool {
    const INERT_CALLEES: &[&str] = &["Ok", "Err", "Some", "default", "new", "pin", "drop"];

    match expr {
        syn::Expr::Lit(_) | syn::Expr::Path(_) => true,
        syn::Expr::Tuple(t) => t.elems.iter().all(expr_is_inert),
        syn::Expr::Array(a) => a.elems.iter().all(expr_is_inert),
        syn::Expr::Repeat(r) => expr_is_inert(&r.expr) && expr_is_inert(&r.len),
        syn::Expr::Struct(s) => {
            s.fields.iter().all(|f| expr_is_inert(&f.expr))
                && s.rest.as_deref().is_none_or(expr_is_inert)
        }
        syn::Expr::Reference(r) => expr_is_inert(&r.expr),
        syn::Expr::Cast(c) => expr_is_inert(&c.expr),
        syn::Expr::Paren(p) => expr_is_inert(&p.expr),
        syn::Expr::Group(g) => expr_is_inert(&g.expr),
        syn::Expr::Try(t) => expr_is_inert(&t.expr),
        syn::Expr::Block(b) => block_is_inert(&b.block),
        syn::Expr::Async(a) => block_is_inert(&a.block),
        syn::Expr::Unsafe(u) => block_is_inert(&u.block),
        syn::Expr::Return(r) => r.expr.as_deref().is_none_or(expr_is_inert),
        syn::Expr::Unary(u) => expr_is_inert(&u.expr),
        syn::Expr::Binary(b) => expr_is_inert(&b.left) && expr_is_inert(&b.right),
        syn::Expr::Field(f) => expr_is_inert(&f.base),
        syn::Expr::Index(i) => expr_is_inert(&i.expr) && expr_is_inert(&i.index),
        // `_ = <value>;` discards the value.
        syn::Expr::Assign(a) => {
            matches!(a.left.as_ref(), syn::Expr::Infer(_))
                && (expr_is_inert(&a.right) || is_discarded_form(&a.right))
        }
        syn::Expr::If(if_expr) => {
            expr_is_inert(&if_expr.cond)
                && block_is_inert(&if_expr.then_branch)
                && if_expr
                    .else_branch
                    .as_ref()
                    .is_none_or(|(_, e)| expr_is_inert(e))
        }
        syn::Expr::Match(m) => {
            expr_is_inert(&m.expr) && m.arms.iter().all(|arm| expr_is_inert(&arm.body))
        }
        syn::Expr::Call(call) => {
            let syn::Expr::Path(path_expr) = call.func.as_ref() else {
                return false;
            };
            path_expr.path.segments.last().is_some_and(|last| {
                // A capitalised callee is a tuple struct or enum variant
                // constructor, which consults nothing but its arguments.
                let name = last.ident.to_string();
                INERT_CALLEES.contains(&name.as_str())
                    || name.starts_with(|c: char| c.is_ascii_uppercase())
            }) && call.args.iter().all(expr_is_inert)
        }
        // `vec![]` expands to an empty container and a logging macro to `()`;
        // any other macro with tokens can expand to anything.
        syn::Expr::Macro(m) => {
            m.mac.tokens.is_empty() || macro_kind(&m.mac.path) == MacroKind::Logging
        }
        _ => false,
    }
}

// ===========================================================================
// Conjuncts 3 and 4: can the body fail, and is every value it produces the
// accepting answer?
// ===========================================================================

/// Reports whether a type mentions `Result`, looking through
/// `impl Future<Output = …>`, `dyn Future<Output = …>`, `Pin<Box<…>>`,
/// `BoxFuture<'_, …>`, references and parentheses.
fn type_mentions_result(ty: &syn::Type) -> bool {
    match ty {
        syn::Type::Path(type_path) => type_path.path.segments.last().is_some_and(|last| {
            last.ident == "Result" || generic_arguments_mention_result(&last.arguments)
        }),
        syn::Type::ImplTrait(it) => it.bounds.iter().any(bound_mentions_result),
        syn::Type::TraitObject(to) => to.bounds.iter().any(bound_mentions_result),
        syn::Type::Reference(r) => type_mentions_result(&r.elem),
        syn::Type::Paren(p) => type_mentions_result(&p.elem),
        syn::Type::Group(g) => type_mentions_result(&g.elem),
        _ => false,
    }
}

fn bound_mentions_result(bound: &syn::TypeParamBound) -> bool {
    match bound {
        syn::TypeParamBound::Trait(t) => t
            .path
            .segments
            .last()
            .is_some_and(|seg| generic_arguments_mention_result(&seg.arguments)),
        _ => false,
    }
}

fn generic_arguments_mention_result(args: &syn::PathArguments) -> bool {
    let syn::PathArguments::AngleBracketed(angled) = args else {
        return false;
    };
    angled.args.iter().any(|arg| match arg {
        syn::GenericArgument::Type(t) => type_mentions_result(t),
        syn::GenericArgument::AssocType(assoc) => type_mentions_result(&assoc.ty),
        _ => false,
    })
}

/// Reports whether a method's return type mentions `Result`.
fn returns_result(sig: &syn::Signature) -> bool {
    match &sig.output {
        syn::ReturnType::Default => false,
        syn::ReturnType::Type(_, ty) => type_mentions_result(ty),
    }
}

/// The `let` bindings in scope for a block's value: name to initializer.
type Bindings<'a> = BTreeMap<String, &'a syn::Expr>;

/// One value a method can produce, with the bindings in scope where it is
/// produced.
type Value<'a> = (&'a syn::Expr, Bindings<'a>);

/// Extends `outer` with the simple `let name = init;` bindings of a block, so a
/// value bound to a local before it is returned is traced to its initializer.
fn block_bindings<'a>(block: &'a syn::Block, outer: &Bindings<'a>) -> Bindings<'a> {
    let mut env = outer.clone();
    for stmt in &block.stmts {
        let syn::Stmt::Local(local) = stmt else {
            continue;
        };
        let pat = match &local.pat {
            syn::Pat::Type(pat_type) => pat_type.pat.as_ref(),
            other => other,
        };
        if let (syn::Pat::Ident(pat_ident), Some(init)) = (pat, &local.init) {
            env.insert(pat_ident.ident.to_string(), init.expr.as_ref());
        }
    }
    env
}

/// The single identifier a path expression names, when it names one.
fn local_name(expr: &syn::Expr) -> Option<String> {
    let syn::Expr::Path(path_expr) = expr else {
        return None;
    };
    path_expr.path.get_ident().map(ToString::to_string)
}

/// Collects every expression whose value becomes the method's output. The walk
/// descends through block tails, `async` and `unsafe` blocks, `Box::pin`,
/// `Box::new`, `Arc::new` and `Rc::new`, both arms of an `if`, every `match`
/// arm, and a local bound earlier in an enclosing block. It does not descend
/// into a closure, whose body is a separate function.
fn collect_value_expressions<'a>(
    expr: &'a syn::Expr,
    env: &Bindings<'a>,
    out: &mut Vec<Value<'a>>,
) {
    match expr {
        syn::Expr::Block(b) => collect_block_value_expressions(&b.block, env, out),
        syn::Expr::Async(a) => collect_block_value_expressions(&a.block, env, out),
        syn::Expr::Unsafe(u) => collect_block_value_expressions(&u.block, env, out),
        syn::Expr::Group(g) => collect_value_expressions(&g.expr, env, out),
        syn::Expr::Paren(p) => collect_value_expressions(&p.expr, env, out),
        syn::Expr::If(if_expr) => {
            collect_block_value_expressions(&if_expr.then_branch, env, out);
            match &if_expr.else_branch {
                Some((_, else_expr)) => collect_value_expressions(else_expr, env, out),
                // The false path yields `()`, which is no accepting answer.
                None => out.push((expr, env.clone())),
            }
        }
        syn::Expr::Match(m) => {
            for arm in &m.arms {
                collect_value_expressions(&arm.body, env, out);
            }
        }
        syn::Expr::Call(call) if call_is_transparent_wrapper(call) => {
            for arg in &call.args {
                collect_value_expressions(arg, env, out);
            }
        }
        other => match local_name(other).and_then(|name| env.get(&name).map(|e| (name, *e))) {
            Some((name, bound)) => {
                // The binding leaves scope for its own initializer, so
                // `let r = r;` cannot recurse forever.
                let mut inner = env.clone();
                inner.remove(&name);
                collect_value_expressions(bound, &inner, out);
            }
            None => out.push((other, env.clone())),
        },
    }
}

/// Reports whether a call wraps its one argument in a container that carries
/// the value through unchanged.
fn call_is_transparent_wrapper(call: &syn::ExprCall) -> bool {
    let syn::Expr::Path(path_expr) = call.func.as_ref() else {
        return false;
    };
    let segments: Vec<String> = path_expr
        .path
        .segments
        .iter()
        .map(|s| s.ident.to_string())
        .collect();
    let segments: Vec<&str> = segments.iter().map(String::as_str).collect();
    call.args.len() == 1
        && matches!(
            segments.as_slice(),
            ["Box", "pin" | "new"] | ["Arc" | "Rc", "new"]
        )
}

/// Collects a block's value expressions: its tail, plus every `return` it
/// reaches without crossing a closure. A block ending in a statement yields
/// `()` and contributes nothing, so a method whose value is `()` produces an
/// empty set, which conjunct 4 rejects.
fn collect_block_value_expressions<'a>(
    block: &'a syn::Block,
    outer: &Bindings<'a>,
    out: &mut Vec<Value<'a>>,
) {
    struct ReturnCollector<'a> {
        found: Vec<&'a syn::Expr>,
    }
    impl<'a> syn::visit::Visit<'a> for ReturnCollector<'a> {
        fn visit_expr_closure(&mut self, _: &'a syn::ExprClosure) {}
        fn visit_expr_return(&mut self, node: &'a syn::ExprReturn) {
            if let Some(expr) = node.expr.as_deref() {
                self.found.push(expr);
            }
            syn::visit::visit_expr_return(self, node);
        }
    }

    let env = block_bindings(block, outer);
    let mut returns = ReturnCollector { found: Vec::new() };
    syn::visit::Visit::visit_block(&mut returns, block);
    for returned in returns.found {
        collect_value_expressions(returned, &env, out);
    }
    if let Some(syn::Stmt::Expr(tail, None)) = block.stmts.last() {
        collect_value_expressions(tail, &env, out);
    }
}

/// Reports whether an expression is the path `None`.
fn is_none_path(expr: &syn::Expr) -> bool {
    match expr {
        syn::Expr::Paren(p) => is_none_path(&p.expr),
        syn::Expr::Group(g) => is_none_path(&g.expr),
        syn::Expr::Path(path_expr) => path_expr
            .path
            .segments
            .last()
            .is_some_and(|seg| seg.ident == "None"),
        _ => false,
    }
}

/// The last segment of a path, as a string.
fn last_ident(path: &syn::Path) -> Option<String> {
    path.segments.last().map(|s| s.ident.unraw().to_string())
}

/// The last segment of a callee written as a path.
fn callee_ident(func: &syn::Expr) -> Option<String> {
    match func {
        syn::Expr::Path(path_expr) => last_ident(&path_expr.path),
        _ => None,
    }
}

/// Reports whether one produced value matches an accepting-answer pattern. An
/// argument or field of the value is traced through the bindings in scope, so
/// `let v = true; Ok(v)` matches `Ok(true)`.
fn answer_matches(pattern: &syn::Expr, value: &syn::Expr, env: &Bindings<'_>) -> bool {
    match pattern {
        syn::Expr::Range(r) if r.start.is_none() && r.end.is_none() => !is_none_path(value),
        syn::Expr::Call(p) => match value {
            syn::Expr::Call(v) => {
                callee_ident(&p.func).is_some()
                    && callee_ident(&p.func) == callee_ident(&v.func)
                    && p.args.len() == v.args.len()
                    && p.args
                        .iter()
                        .zip(v.args.iter())
                        .all(|(pa, va)| every_value_matches(pa, va, env))
            }
            _ => false,
        },
        syn::Expr::Struct(p) => match value {
            syn::Expr::Struct(v) => {
                last_ident(&p.path) == last_ident(&v.path)
                    && p.fields.iter().all(|pf| {
                        v.fields
                            .iter()
                            .find(|vf| vf.member == pf.member)
                            .is_some_and(|vf| every_value_matches(&pf.expr, &vf.expr, env))
                    })
            }
            _ => false,
        },
        syn::Expr::Path(p) => matches!(
            value,
            syn::Expr::Path(v) if last_ident(&p.path).is_some() && last_ident(&p.path) == last_ident(&v.path)
        ),
        syn::Expr::Lit(p) => matches!(
            value,
            syn::Expr::Lit(v) if quote::ToTokens::to_token_stream(p).to_string()
                == quote::ToTokens::to_token_stream(v).to_string()
        ),
        _ => false,
    }
}

/// Reports whether every value an expression can take matches `pattern`.
fn every_value_matches(pattern: &syn::Expr, expr: &syn::Expr, env: &Bindings<'_>) -> bool {
    let mut values = Vec::new();
    collect_value_expressions(expr, env, &mut values);
    !values.is_empty()
        && values
            .iter()
            .all(|(value, inner)| answer_matches(pattern, value, inner))
}

/// Reports whether the body holds a `?` or constructs `Err(..)` anywhere.
fn body_can_report_failure(block: &syn::Block) -> bool {
    struct FailureScanner {
        found: bool,
    }
    impl syn::visit::Visit<'_> for FailureScanner {
        fn visit_expr_try(&mut self, node: &syn::ExprTry) {
            self.found = true;
            syn::visit::visit_expr_try(self, node);
        }
        fn visit_expr_call(&mut self, node: &syn::ExprCall) {
            if callee_ident(&node.func).is_some_and(|name| name == "Err") {
                self.found = true;
            }
            syn::visit::visit_expr_call(self, node);
        }
    }
    let mut scanner = FailureScanner { found: false };
    syn::visit::Visit::visit_block(&mut scanner, block);
    scanner.found
}

/// Conjuncts 3 and 4: the body cannot report failure, and every value it can
/// produce is the accepting answer.
fn body_returns_only_the_answer(block: &syn::Block, answer: &syn::Expr) -> bool {
    if body_can_report_failure(block) {
        return false;
    }
    let mut values = Vec::new();
    collect_block_value_expressions(block, &Bindings::new(), &mut values);
    !values.is_empty()
        && values
            .iter()
            .all(|(value, env)| answer_matches(answer, value, env))
}

/// The predicate. This function, and nothing else, decides whether a method
/// body of a registered trait is a security nullifier.
fn method_is_security_nullifier(
    sig: &syn::Signature,
    block: &syn::Block,
    answer: &syn::Expr,
) -> bool {
    let mut body = block.clone();
    syn::visit_mut::VisitMut::visit_block_mut(&mut CompiledOut, &mut body);
    matches!(sig.inputs.first(), Some(syn::FnArg::Receiver(_)))
        && !body_reads_an_input(sig, &body)
        && block_is_inert(&body)
        && body_returns_only_the_answer(&body, answer)
}

// ===========================================================================
// What a production build compiles out of a body
// ===========================================================================

/// The attributes of an expression.
fn expr_attrs(expr: &syn::Expr) -> &[syn::Attribute] {
    match expr {
        syn::Expr::Array(e) => &e.attrs,
        syn::Expr::Assign(e) => &e.attrs,
        syn::Expr::Async(e) => &e.attrs,
        syn::Expr::Await(e) => &e.attrs,
        syn::Expr::Binary(e) => &e.attrs,
        syn::Expr::Block(e) => &e.attrs,
        syn::Expr::Break(e) => &e.attrs,
        syn::Expr::Call(e) => &e.attrs,
        syn::Expr::Cast(e) => &e.attrs,
        syn::Expr::Closure(e) => &e.attrs,
        syn::Expr::Const(e) => &e.attrs,
        syn::Expr::Continue(e) => &e.attrs,
        syn::Expr::Field(e) => &e.attrs,
        syn::Expr::ForLoop(e) => &e.attrs,
        syn::Expr::Group(e) => &e.attrs,
        syn::Expr::If(e) => &e.attrs,
        syn::Expr::Index(e) => &e.attrs,
        syn::Expr::Infer(e) => &e.attrs,
        syn::Expr::Let(e) => &e.attrs,
        syn::Expr::Lit(e) => &e.attrs,
        syn::Expr::Loop(e) => &e.attrs,
        syn::Expr::Macro(e) => &e.attrs,
        syn::Expr::Match(e) => &e.attrs,
        syn::Expr::MethodCall(e) => &e.attrs,
        syn::Expr::Paren(e) => &e.attrs,
        syn::Expr::Path(e) => &e.attrs,
        syn::Expr::Range(e) => &e.attrs,
        syn::Expr::RawAddr(e) => &e.attrs,
        syn::Expr::Reference(e) => &e.attrs,
        syn::Expr::Repeat(e) => &e.attrs,
        syn::Expr::Return(e) => &e.attrs,
        syn::Expr::Struct(e) => &e.attrs,
        syn::Expr::Try(e) => &e.attrs,
        syn::Expr::TryBlock(e) => &e.attrs,
        syn::Expr::Tuple(e) => &e.attrs,
        syn::Expr::Unary(e) => &e.attrs,
        syn::Expr::Unsafe(e) => &e.attrs,
        syn::Expr::While(e) => &e.attrs,
        syn::Expr::Yield(e) => &e.attrs,
        _ => &[],
    }
}

/// The attributes of an item.
fn item_attrs(item: &syn::Item) -> &[syn::Attribute] {
    match item {
        syn::Item::Const(i) => &i.attrs,
        syn::Item::Enum(i) => &i.attrs,
        syn::Item::ExternCrate(i) => &i.attrs,
        syn::Item::Fn(i) => &i.attrs,
        syn::Item::ForeignMod(i) => &i.attrs,
        syn::Item::Impl(i) => &i.attrs,
        syn::Item::Macro(i) => &i.attrs,
        syn::Item::Mod(i) => &i.attrs,
        syn::Item::Static(i) => &i.attrs,
        syn::Item::Struct(i) => &i.attrs,
        syn::Item::Trait(i) => &i.attrs,
        syn::Item::TraitAlias(i) => &i.attrs,
        syn::Item::Type(i) => &i.attrs,
        syn::Item::Union(i) => &i.attrs,
        syn::Item::Use(i) => &i.attrs,
        _ => &[],
    }
}

/// Reports whether a `cfg` predicate is true under every assignment of its
/// free atoms, with `test` and `feature = "testing"` false: every production
/// build compiles what it guards. A predicate that does not parse, or that has
/// more than 16 free atoms, counts as possibly false, the direction that
/// removes the guarded code from the body the detector judges.
fn cfg_always(tokens: proc_macro2::TokenStream) -> bool {
    const MAX_FREE_ATOMS: usize = 16;
    let Ok(meta) = syn::parse2::<syn::Meta>(tokens) else {
        return false;
    };
    let mut atoms = Vec::new();
    collect_free_atoms(&meta, &mut atoms);
    if atoms.len() > MAX_FREE_ATOMS {
        return false;
    }
    (0u32..(1u32 << atoms.len())).all(|assignment| {
        let bound: BTreeMap<String, bool> = atoms
            .iter()
            .enumerate()
            .map(|(i, atom)| (atom.clone(), assignment & (1 << i) != 0))
            .collect();
        eval_cfg(&meta, false, &bound)
    })
}

/// Reports whether every production build compiles code carrying these
/// attributes.
fn always_compiled(attrs: &[syn::Attribute]) -> bool {
    attrs
        .iter()
        .filter(|attr| attr.path().is_ident("cfg"))
        .all(|attr| match &attr.meta {
            syn::Meta::List(list) => cfg_always(list.tokens.clone()),
            _ => false,
        })
}

/// Reports whether a macro is `debug_assert!`, `debug_assert_eq!` or
/// `debug_assert_ne!`, which a build without `debug_assertions` compiles out.
fn is_debug_assert(path: &syn::Path) -> bool {
    let segments: Vec<String> = path.segments.iter().map(|s| s.ident.to_string()).collect();
    segments.split_last().is_some_and(|(name, prefix)| {
        ["debug_assert", "debug_assert_eq", "debug_assert_ne"].contains(&name.as_str())
            && prefix
                .first()
                .is_none_or(|root| ["std", "core"].contains(&root.as_str()))
    })
}

/// Reports whether every production build compiles a statement.
fn stmt_always_compiled(stmt: &syn::Stmt) -> bool {
    match stmt {
        syn::Stmt::Local(local) => always_compiled(&local.attrs),
        syn::Stmt::Item(item) => always_compiled(item_attrs(item)),
        syn::Stmt::Macro(m) => always_compiled(&m.attrs) && !is_debug_assert(&m.mac.path),
        syn::Stmt::Expr(expr, _) => {
            always_compiled(statement_attrs(expr))
                && !matches!(expr, syn::Expr::Macro(m) if is_debug_assert(&m.mac.path))
        }
    }
}

/// The attributes of an expression statement. `syn` files a statement's outer
/// attributes on the leftmost operand of an assignment, a binary operation or
/// a cast, so the search descends the same way.
fn statement_attrs(expr: &syn::Expr) -> &[syn::Attribute] {
    match expr {
        syn::Expr::Assign(e) => statement_attrs(&e.left),
        syn::Expr::Binary(e) => statement_attrs(&e.left),
        syn::Expr::Cast(e) => statement_attrs(&e.expr),
        other => expr_attrs(other),
    }
}

/// Keeps the elements of a list that every production build compiles.
fn retain_compiled<T, P: Default>(
    list: &mut syn::punctuated::Punctuated<T, P>,
    keep: impl Fn(&T) -> bool,
) {
    *list = std::mem::take(list)
        .into_iter()
        .filter(|t| keep(t))
        .collect();
}

/// Removes from a body every statement, expression, field and match arm that
/// some production build compiles out, and every `debug_assert*!`.
struct CompiledOut;

impl syn::visit_mut::VisitMut for CompiledOut {
    fn visit_block_mut(&mut self, block: &mut syn::Block) {
        block.stmts.retain(stmt_always_compiled);
        syn::visit_mut::visit_block_mut(self, block);
    }

    fn visit_expr_array_mut(&mut self, node: &mut syn::ExprArray) {
        retain_compiled(&mut node.elems, |e| always_compiled(expr_attrs(e)));
        syn::visit_mut::visit_expr_array_mut(self, node);
    }

    fn visit_expr_call_mut(&mut self, node: &mut syn::ExprCall) {
        retain_compiled(&mut node.args, |e| always_compiled(expr_attrs(e)));
        syn::visit_mut::visit_expr_call_mut(self, node);
    }

    fn visit_expr_method_call_mut(&mut self, node: &mut syn::ExprMethodCall) {
        retain_compiled(&mut node.args, |e| always_compiled(expr_attrs(e)));
        syn::visit_mut::visit_expr_method_call_mut(self, node);
    }

    fn visit_expr_tuple_mut(&mut self, node: &mut syn::ExprTuple) {
        retain_compiled(&mut node.elems, |e| always_compiled(expr_attrs(e)));
        syn::visit_mut::visit_expr_tuple_mut(self, node);
    }

    fn visit_expr_struct_mut(&mut self, node: &mut syn::ExprStruct) {
        retain_compiled(&mut node.fields, |f| always_compiled(&f.attrs));
        syn::visit_mut::visit_expr_struct_mut(self, node);
    }

    fn visit_expr_match_mut(&mut self, node: &mut syn::ExprMatch) {
        node.arms.retain(|arm| always_compiled(&arm.attrs));
        syn::visit_mut::visit_expr_match_mut(self, node);
    }
}

// ===========================================================================
// cfg evaluation
// ===========================================================================

/// One atom of a `cfg` predicate.
enum CfgAtom {
    /// `test`, bound to false: no shipped build sets it.
    Test,
    /// `feature = "testing"`, bound by the evaluation mode.
    TestingFeature,
    /// Every other atom, free: a production build can set it either way.
    Free(String),
}

/// Classifies a `cfg` atom.
fn cfg_atom(meta: &syn::Meta) -> CfgAtom {
    match meta {
        syn::Meta::Path(path) if path.is_ident("test") => CfgAtom::Test,
        syn::Meta::Path(path) => CfgAtom::Free(quote::ToTokens::to_token_stream(path).to_string()),
        syn::Meta::NameValue(nv) => {
            let value = match &nv.value {
                syn::Expr::Lit(syn::ExprLit {
                    lit: syn::Lit::Str(s),
                    ..
                }) => s.value(),
                other => quote::ToTokens::to_token_stream(other).to_string(),
            };
            if nv.path.is_ident("feature") && value == "testing" {
                CfgAtom::TestingFeature
            } else {
                let name = quote::ToTokens::to_token_stream(&nv.path).to_string();
                CfgAtom::Free(format!("{name}={value}"))
            }
        }
        syn::Meta::List(list) => CfgAtom::Free(quote::ToTokens::to_token_stream(list).to_string()),
    }
}

/// The nested predicates of `not(…)`, `all(…)` or `any(…)`, or `None` for an
/// unknown combinator or an unparseable list.
fn cfg_combinator(meta: &syn::Meta) -> Option<(&'static str, Vec<syn::Meta>)> {
    let syn::Meta::List(list) = meta else {
        return None;
    };
    let name = ["not", "all", "any"]
        .into_iter()
        .find(|name| list.path.is_ident(name))?;
    let nested = list
        .parse_args_with(syn::punctuated::Punctuated::<syn::Meta, syn::Token![,]>::parse_terminated)
        .ok()?;
    Some((name, nested.into_iter().collect()))
}

/// Collects the distinct free atoms of a predicate.
fn collect_free_atoms(meta: &syn::Meta, out: &mut Vec<String>) {
    if let Some((_, nested)) = cfg_combinator(meta) {
        for inner in &nested {
            collect_free_atoms(inner, out);
        }
        return;
    }
    if let CfgAtom::Free(key) = cfg_atom(meta)
        && !out.contains(&key)
    {
        out.push(key);
    }
}

/// Evaluates a predicate under one assignment of its free atoms.
fn eval_cfg(meta: &syn::Meta, testing_feature: bool, bound: &BTreeMap<String, bool>) -> bool {
    match cfg_combinator(meta) {
        Some(("not", nested)) => nested
            .first()
            .is_none_or(|m| !eval_cfg(m, testing_feature, bound)),
        Some(("all", nested)) => nested.iter().all(|m| eval_cfg(m, testing_feature, bound)),
        Some((_, nested)) => nested.iter().any(|m| eval_cfg(m, testing_feature, bound)),
        None => match cfg_atom(meta) {
            CfgAtom::Test => false,
            CfgAtom::TestingFeature => testing_feature,
            CfgAtom::Free(key) => bound.get(&key).copied().unwrap_or(true),
        },
    }
}

/// Reports whether some assignment of the predicate's free atoms makes it true,
/// with `test` false and `feature = "testing"` set to `testing_feature`.
///
/// Every assignment is tried, because one sample is wrong under negation and
/// both extremes are wrong for `all(unix, not(windows))`. A predicate that does
/// not parse, or that has more than 16 free atoms, counts as satisfiable, the
/// direction that keeps an item in scope.
fn cfg_satisfiable(tokens: proc_macro2::TokenStream, testing_feature: bool) -> bool {
    const MAX_FREE_ATOMS: usize = 16;
    let Ok(meta) = syn::parse2::<syn::Meta>(tokens) else {
        return true;
    };
    let mut atoms = Vec::new();
    collect_free_atoms(&meta, &mut atoms);
    if atoms.len() > MAX_FREE_ATOMS {
        return true;
    }
    (0u32..(1u32 << atoms.len())).any(|assignment| {
        let bound: BTreeMap<String, bool> = atoms
            .iter()
            .enumerate()
            .map(|(i, atom)| (atom.clone(), assignment & (1 << i) != 0))
            .collect();
        eval_cfg(&meta, testing_feature, &bound)
    })
}

/// Which builds can compile an item. The order is the lattice the walk takes
/// the minimum over.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Gating {
    /// Only a build with `test` set compiles it.
    TestOnly,
    /// No build without the `testing` feature compiles it.
    TestingGated,
    /// Some build with `test` and the `testing` feature both off compiles it.
    Production,
}

/// The gating the `cfg` attributes on an item impose.
fn attrs_gating(attrs: &[syn::Attribute]) -> Gating {
    attrs
        .iter()
        .filter(|attr| attr.path().is_ident("cfg"))
        .filter_map(|attr| match &attr.meta {
            syn::Meta::List(list) => Some(list.tokens.clone()),
            _ => None,
        })
        .map(|tokens| {
            if cfg_satisfiable(tokens.clone(), false) {
                Gating::Production
            } else if cfg_satisfiable(tokens, true) {
                Gating::TestingGated
            } else {
                Gating::TestOnly
            }
        })
        .fold(Gating::Production, Gating::min)
}

// ===========================================================================
// Rendering an implementing type
// ===========================================================================

/// Renders a type with every path cut to its last segment and every generic
/// argument kept, so `impl Storage for Arc<T>` and `impl Storage for
/// SqliteStorage` differ while a shortening `use` changes nothing.
fn render_type(ty: &syn::Type) -> String {
    match ty {
        syn::Type::Path(p) if p.qself.is_none() => render_path(&p.path),
        syn::Type::Reference(r) => {
            let lifetime = r
                .lifetime
                .as_ref()
                .map_or_else(String::new, |l| format!("{l} "));
            let mutability = if r.mutability.is_some() { "mut " } else { "" };
            format!("&{lifetime}{mutability}{}", render_type(&r.elem))
        }
        syn::Type::TraitObject(t) => format!("dyn {}", render_bounds(&t.bounds)),
        syn::Type::ImplTrait(t) => format!("impl {}", render_bounds(&t.bounds)),
        syn::Type::Tuple(t) => format!("({})", render_list(t.elems.iter().map(render_type))),
        syn::Type::Slice(s) => format!("[{}]", render_type(&s.elem)),
        syn::Type::Array(a) => format!(
            "[{}; {}]",
            render_type(&a.elem),
            quote::ToTokens::to_token_stream(&a.len)
        ),
        syn::Type::Paren(p) => render_type(&p.elem),
        syn::Type::Group(g) => render_type(&g.elem),
        other => quote::ToTokens::to_token_stream(other).to_string(),
    }
}

fn render_list(items: impl Iterator<Item = String>) -> String {
    items.collect::<Vec<_>>().join(", ")
}

/// A path's last segment with its generic arguments.
fn render_path(path: &syn::Path) -> String {
    let Some(last) = path.segments.last() else {
        return String::new();
    };
    let ident = last.ident.unraw().to_string();
    match &last.arguments {
        syn::PathArguments::None => ident,
        syn::PathArguments::AngleBracketed(angled) => format!(
            "{ident}<{}>",
            render_list(angled.args.iter().map(render_generic_argument))
        ),
        syn::PathArguments::Parenthesized(paren) => {
            let inputs = render_list(paren.inputs.iter().map(render_type));
            match &paren.output {
                syn::ReturnType::Default => format!("{ident}({inputs})"),
                syn::ReturnType::Type(_, out) => {
                    format!("{ident}({inputs}) -> {}", render_type(out))
                }
            }
        }
    }
}

fn render_generic_argument(arg: &syn::GenericArgument) -> String {
    match arg {
        syn::GenericArgument::Type(t) => render_type(t),
        syn::GenericArgument::Lifetime(l) => l.to_string(),
        syn::GenericArgument::AssocType(a) => format!("{} = {}", a.ident, render_type(&a.ty)),
        other => quote::ToTokens::to_token_stream(other).to_string(),
    }
}

fn render_bounds(
    bounds: &syn::punctuated::Punctuated<syn::TypeParamBound, syn::Token![+]>,
) -> String {
    bounds
        .iter()
        .map(|bound| match bound {
            syn::TypeParamBound::Trait(t) => render_path(&t.path),
            syn::TypeParamBound::Lifetime(l) => l.to_string(),
            other => quote::ToTokens::to_token_stream(other).to_string(),
        })
        .collect::<Vec<_>>()
        .join(" + ")
}

// ===========================================================================
// The walk over one parsed file
// ===========================================================================

/// One impl of a registered trait: the ratchet's unit of identity.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct ImplRecord {
    file: String,
    trait_name: String,
    type_name: String,
    gating: Gating,
    /// The sorted names of the methods the impl defines, so deleting an
    /// override, which hands the method to the trait's default, changes the
    /// record.
    methods: Vec<String>,
}

/// An impl's identity without its methods: the key a classification is filed
/// under.
type ImplKey = (String, String, String, Gating);

impl ImplRecord {
    fn key(&self) -> ImplKey {
        (
            self.file.clone(),
            self.trait_name.clone(),
            self.type_name.clone(),
            self.gating,
        )
    }
}

/// A production position the walk cannot read, by the file it is written in
/// and its text: an `include!` invocation, the name of an impl-emitting
/// `macro_rules!`, or an invocation of such a macro.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct UnparsedRegion {
    file: String,
    /// The invocation, path and tokens, as `proc_macro2` prints them, or the
    /// macro's name for a definition.
    invocation: String,
}

/// A method the detector flags.
#[derive(Debug)]
struct NullifierFinding {
    file: String,
    trait_name: String,
    /// The implementing type, or the trait itself for a default method.
    owner: String,
    gating: Gating,
    method: String,
}

impl NullifierFinding {
    fn describe(&self) -> String {
        format!(
            "  {} ({}): {} :: {}",
            self.file,
            capability_of(&self.trait_name),
            self.owner,
            self.method
        )
    }
}

/// What the walk learned from one file.
#[derive(Debug, Default)]
struct FileScan {
    impls: Vec<ImplRecord>,
    findings: Vec<NullifierFinding>,
    /// Each registered trait defined here, with the methods it declares.
    traits_defined: BTreeMap<String, BTreeSet<String>>,
    /// The package the file belongs to, when the walk knows it.
    crate_name: Option<String>,
    unparsed: Vec<UnparsedRegion>,
    /// Each production `macro_rules!` that can emit a registered impl, by name.
    impl_macros: Vec<UnparsedRegion>,
    /// Every production macro invocation, with the macro's last path segment;
    /// those that name an impl-emitting macro become records.
    invocations: Vec<(String, UnparsedRegion)>,
}

/// The production invocations whose macro is one of `impl_macros`, by name.
fn impl_macro_invocations<'a>(
    impl_macros: impl Iterator<Item = &'a UnparsedRegion>,
    invocations: impl Iterator<Item = &'a (String, UnparsedRegion)>,
) -> BTreeSet<UnparsedRegion> {
    let names: BTreeSet<&str> = impl_macros.map(|m| m.invocation.as_str()).collect();
    invocations
        .filter(|(name, _)| names.contains(name.as_str()))
        .map(|(_, region)| region.clone())
        .collect()
}

/// The directories a module's declarations resolve against: `plain` for
/// `mod name;`, `path_attr` for `#[path = "…"] mod name;`, and `file_dir`, the
/// directory of the file the items are written in, for `include!`.
#[derive(Clone)]
struct ModuleDirs {
    plain: PathBuf,
    path_attr: PathBuf,
    file_dir: PathBuf,
}

/// An out-of-line `mod` declaration the walk still has to resolve.
struct PendingMod {
    ident: String,
    path_attr: Option<String>,
    dirs: ModuleDirs,
    gating: Gating,
}

/// The crate names outside the workspace that a path can be rooted in: every
/// dependency a workspace package names, less the workspace's own crates, plus
/// `std`, `core` and `alloc`.
struct ForeignCrates(BTreeSet<String>);

/// Collects the name each `use` item binds and the path it binds, renames
/// included. A glob binds nothing it can name.
fn collect_uses(
    tree: &syn::UseTree,
    prefix: &mut Vec<String>,
    out: &mut BTreeMap<String, Vec<String>>,
) {
    match tree {
        syn::UseTree::Path(p) => {
            prefix.push(p.ident.unraw().to_string());
            collect_uses(&p.tree, prefix, out);
            prefix.pop();
        }
        syn::UseTree::Name(n) => {
            let name = n.ident.unraw().to_string();
            if name == "self" {
                if let Some(last) = prefix.last() {
                    out.insert(last.clone(), prefix.clone());
                }
            } else {
                let mut full = prefix.clone();
                full.push(name.clone());
                out.insert(name, full);
            }
        }
        syn::UseTree::Rename(r) => {
            let mut full = prefix.clone();
            let name = r.ident.unraw().to_string();
            if name != "self" {
                full.push(name);
            }
            out.insert(r.rename.unraw().to_string(), full);
        }
        syn::UseTree::Group(g) => {
            for item in &g.items {
                collect_uses(item, prefix, out);
            }
        }
        syn::UseTree::Glob(_) => {}
    }
}

/// Every `use` binding in a file, at any depth.
fn file_uses(items: &[syn::Item]) -> BTreeMap<String, Vec<String>> {
    struct UseCollector(BTreeMap<String, Vec<String>>);
    impl syn::visit::Visit<'_> for UseCollector {
        fn visit_item_use(&mut self, node: &syn::ItemUse) {
            let mut prefix = Vec::new();
            if node.leading_colon.is_some() {
                prefix.push("::".to_owned());
            }
            collect_uses(&node.tree, &mut prefix, &mut self.0);
        }
    }
    let mut collector = UseCollector(BTreeMap::new());
    for item in items {
        syn::visit::Visit::visit_item(&mut collector, item);
    }
    collector.0
}

/// The trait-position path between an `impl` token and the next `for` token
/// at one nesting level, as its last identifier and whether a `$` precedes
/// it (a metavariable). Generic parameters and arguments in `<…>` are
/// skipped. A brace group or a `;` before any `for` ends the candidate, so an
/// inherent impl and an `impl Trait` return type yield nothing.
fn impl_trait_tail(trees: &[proc_macro2::TokenTree]) -> Option<(String, bool)> {
    let mut depth = 0usize;
    let mut last = None;
    let mut dollar = false;
    for tree in trees {
        match tree {
            proc_macro2::TokenTree::Punct(p) if p.as_char() == '<' => depth += 1,
            proc_macro2::TokenTree::Punct(p) if p.as_char() == '>' => {
                depth = depth.saturating_sub(1);
            }
            _ if depth > 0 => {}
            proc_macro2::TokenTree::Ident(word) if word == "for" => return last,
            proc_macro2::TokenTree::Ident(word) => {
                last = Some((word.to_string(), dollar));
                dollar = false;
            }
            proc_macro2::TokenTree::Punct(p) if p.as_char() == '$' => dollar = true,
            proc_macro2::TokenTree::Punct(p) if p.as_char() == ';' => return None,
            proc_macro2::TokenTree::Group(group)
                if group.delimiter() == proc_macro2::Delimiter::Brace =>
            {
                return None;
            }
            _ => dollar = false,
        }
    }
    None
}

/// Searches a token stream, in every group, for `impl … for` whose trait path
/// satisfies `matches`, and returns that path's last identifier.
fn tokens_find_impl(
    stream: proc_macro2::TokenStream,
    matches: &dyn Fn(&str, bool) -> bool,
) -> Option<String> {
    let trees: Vec<proc_macro2::TokenTree> = stream.into_iter().collect();
    for (i, tree) in trees.iter().enumerate() {
        match tree {
            proc_macro2::TokenTree::Group(group) => {
                if let Some(name) = tokens_find_impl(group.stream(), matches) {
                    return Some(name);
                }
            }
            proc_macro2::TokenTree::Ident(ident) if ident == "impl" => {
                if let Some((name, dollar)) = impl_trait_tail(&trees[i + 1..])
                    && matches(&name, dollar)
                {
                    return Some(name);
                }
            }
            _ => {}
        }
    }
    None
}

/// The registered trait a written `impl <trait> for` in a token stream names.
fn tokens_name_registered_impl(
    stream: proc_macro2::TokenStream,
    registry: &Registry,
) -> Option<String> {
    tokens_find_impl(stream, &|name, dollar| !dollar && registry.contains(name))
}

/// Reports whether a `macro_rules!` body can emit an impl of a registered
/// trait: `impl`, then a path that is a registered trait or ends in a
/// metavariable, then `for`.
fn macro_rules_emits_impl(stream: proc_macro2::TokenStream, registry: &Registry) -> bool {
    tokens_find_impl(stream, &|name, dollar| dollar || registry.contains(name)).is_some()
}

/// A macro's path and tokens, for a failure message or an unparsed record.
fn render_macro(mac: &syn::Macro) -> String {
    let path: Vec<String> = mac
        .path
        .segments
        .iter()
        .map(|s| s.ident.to_string())
        .collect();
    format!("{}!({})", path.join("::"), mac.tokens)
}

/// Reports whether a macro pulls source into the module: `include!`, or a
/// scaffolding macro such as `uniffi::include_scaffolding!`.
fn is_include_macro(path: &syn::Path) -> bool {
    path.segments.last().is_some_and(|last| {
        let name = last.ident.to_string();
        name.starts_with("include") && name != "include_str" && name != "include_bytes"
    })
}

/// The walk over one file: one `syn::visit::Visit` that reaches every written impl,
/// trait, module and macro at any depth, carrying the gating of every
/// enclosing item, statement and expression.
struct FileWalk<'a> {
    /// The file the items being walked are written in, relative to `root`.
    rel: String,
    /// The canonical repository root: an `include!` outside it is unparsed.
    root: &'a Path,
    registry: &'a Registry,
    foreign: &'a ForeignCrates,
    /// The file's `use` bindings, name to bound path.
    uses: BTreeMap<String, Vec<String>>,
    /// The gating of the position being visited.
    gating: Gating,
    dirs: ModuleDirs,
    scan: FileScan,
    pending: Vec<PendingMod>,
    /// The files an `include!` chain is inside, so a cycle fails.
    including: Vec<PathBuf>,
    /// The first error the walk met; the walk stops visiting once it is set.
    error: Option<String>,
    /// The package the file belongs to and the registered names it defines as
    /// a trait of its own, or `None` for a fixture that names no package.
    scope: Option<CrateScope>,
}

/// The package a walked file belongs to.
#[derive(Debug, Clone)]
struct CrateScope {
    name: String,
    /// The registered trait names this package defines as a different trait
    /// (one the registry does not attribute to it): a local path to such a
    /// name names that trait, not the registered one.
    shadowed: BTreeSet<String>,
}

impl<'a> FileWalk<'a> {
    fn new(
        rel: &str,
        root: &'a Path,
        registry: &'a Registry,
        foreign: &'a ForeignCrates,
        dirs: ModuleDirs,
    ) -> Self {
        Self {
            rel: rel.to_owned(),
            root,
            registry,
            foreign,
            uses: BTreeMap::new(),
            gating: Gating::Production,
            dirs,
            scan: FileScan::default(),
            pending: Vec::new(),
            including: Vec::new(),
            error: None,
            scope: None,
        }
    }

    /// The walk of a file of package `scope.name`.
    fn in_crate(mut self, scope: CrateScope) -> Self {
        self.scan.crate_name = Some(scope.name.clone());
        self.scope = Some(scope);
        self
    }

    /// Walks a file's items under `gating`.
    fn walk(&mut self, items: &[syn::Item], gating: Gating) -> Result<(), String> {
        self.uses.extend(file_uses(items));
        let saved = std::mem::replace(&mut self.gating, gating);
        for item in items {
            syn::visit::Visit::visit_item(self, item);
        }
        self.gating = saved;
        self.error.take().map_or(Ok(()), Err)
    }

    fn fail(&mut self, message: &str) {
        if self.error.is_none() {
            self.error = Some(format!("{}: {message}", self.rel));
        }
    }

    /// Runs `visit` under the gating these attributes add, unless only a test
    /// build compiles the position.
    fn gated(&mut self, attrs: &[syn::Attribute], visit: impl FnOnce(&mut Self)) {
        if self.error.is_some() {
            return;
        }
        let inner = self.gating.min(attrs_gating(attrs));
        if inner == Gating::TestOnly {
            return;
        }
        let saved = std::mem::replace(&mut self.gating, inner);
        visit(self);
        self.gating = saved;
    }

    /// The registered trait an impl's trait path names, resolved against the
    /// file's `use` bindings. A path rooted in a crate outside the workspace
    /// names a foreign trait and yields `None`.
    fn resolve_trait(&self, path: &syn::Path) -> Option<String> {
        let mut segments: Vec<String> = path
            .segments
            .iter()
            .map(|s| s.ident.unraw().to_string())
            .collect();
        let mut bound_by_use = false;
        if path.leading_colon.is_some() {
            segments.insert(0, "::".to_owned());
        } else if let Some(bound) = segments.first().and_then(|first| self.uses.get(first)) {
            segments.splice(0..1, bound.iter().cloned());
            bound_by_use = true;
        }
        // A path inside the package: `crate::`, `self::` or `super::`, or a
        // bare name no `use` binds.
        let local = segments
            .first()
            .is_some_and(|s| matches!(s.as_str(), "crate" | "self" | "super"))
            || (segments.len() == 1 && !bound_by_use);
        if segments.first().is_some_and(|s| s == "::") {
            segments.remove(0);
            if segments.len() > 1 && self.foreign.0.contains(&segments[0]) {
                return None;
            }
        } else if segments.len() > 1 && self.foreign.0.contains(&segments[0]) {
            return None;
        }
        segments
            .last()
            .filter(|name| self.registry.contains(name))
            .filter(|name| {
                !(local
                    && self
                        .scope
                        .as_ref()
                        .is_some_and(|scope| scope.shadowed.contains(*name)))
            })
            .cloned()
    }

    fn module(&mut self, item_mod: &syn::ItemMod) {
        let ident = item_mod.ident.unraw().to_string();
        let path_attr = match path_attribute(&item_mod.attrs) {
            Ok(path_attr) => path_attr,
            Err(err) => return self.fail(&format!("`mod {ident}` carries {err}")),
        };
        if let Some((_, items)) = &item_mod.content {
            let child = self.dirs.plain.join(&ident);
            let child_dirs = ModuleDirs {
                plain: child.clone(),
                path_attr: child,
                file_dir: self.dirs.file_dir.clone(),
            };
            let saved = std::mem::replace(&mut self.dirs, child_dirs);
            for item in items {
                syn::visit::Visit::visit_item(self, item);
            }
            self.dirs = saved;
            return;
        }
        self.pending.push(PendingMod {
            ident,
            path_attr,
            dirs: self.dirs.clone(),
            gating: self.gating,
        });
    }

    /// A macro at any position, under the current gating. An `include!` is
    /// read or recorded; a `macro_rules!` that can emit a registered impl is
    /// recorded; every other production invocation is collected so an
    /// invocation of a recorded macro becomes a record, and one whose tokens
    /// hold a written impl of a registered trait fails the scan.
    fn visit_any_macro(&mut self, mac: &syn::Macro, definition: Option<&syn::Ident>) {
        if self.error.is_some() {
            return;
        }
        if is_include_macro(&mac.path) {
            return self.include(mac);
        }
        if self.gating != Gating::Production {
            return;
        }
        if mac.path.is_ident("macro_rules") {
            if let Some(name) = definition
                && macro_rules_emits_impl(mac.tokens.clone(), self.registry)
            {
                self.scan.impl_macros.push(UnparsedRegion {
                    file: self.rel.clone(),
                    invocation: name.unraw().to_string(),
                });
            }
            return;
        }
        if let Some(name) = tokens_name_registered_impl(mac.tokens.clone(), self.registry) {
            return self.fail(&format!(
                "the production macro `{}` holds an impl of the registered trait `{name}`, \
                 which the walk cannot parse; write the impl outside the macro",
                render_macro(mac)
            ));
        }
        if let Some(last) = mac.path.segments.last() {
            self.scan.invocations.push((
                last.ident.unraw().to_string(),
                UnparsedRegion {
                    file: self.rel.clone(),
                    invocation: render_macro(mac),
                },
            ));
        }
    }

    /// Walks the file an `include!("literal")` names when it lies inside the
    /// repository, as part of the including module; records any other
    /// production include as an unparsed region.
    fn include(&mut self, mac: &syn::Macro) {
        let literal = if mac
            .path
            .segments
            .last()
            .is_some_and(|s| s.ident == "include")
        {
            syn::parse2::<syn::LitStr>(mac.tokens.clone()).ok()
        } else {
            None
        };
        let target = literal
            .and_then(|lit| self.dirs.file_dir.join(lit.value()).canonicalize().ok())
            .filter(|path| path.starts_with(self.root) && path.is_file());
        let Some(target) = target else {
            if self.gating == Gating::Production {
                self.scan.unparsed.push(UnparsedRegion {
                    file: self.rel.clone(),
                    invocation: render_macro(mac),
                });
            }
            return;
        };
        if self.including.contains(&target) {
            return self.fail(&format!(
                "`{}` includes a file already being included",
                render_macro(mac)
            ));
        }
        let parsed = std::fs::read_to_string(&target)
            .map_err(|err| format!("cannot read {}: {err}", target.display()))
            .and_then(|src| {
                syn::parse_file(&src)
                    .map_err(|err| format!("syn cannot parse {}: {err}", target.display()))
            });
        let file = match parsed {
            Ok(file) => file,
            Err(err) => return self.fail(&err),
        };
        let rel = target
            .strip_prefix(self.root)
            .unwrap_or(&target)
            .to_string_lossy()
            .replace('\\', "/");
        let inner_dirs = ModuleDirs {
            plain: self.dirs.plain.clone(),
            path_attr: self.dirs.path_attr.clone(),
            file_dir: target.parent().unwrap_or(self.root).to_path_buf(),
        };
        let saved_dirs = std::mem::replace(&mut self.dirs, inner_dirs);
        let including_rel = std::mem::replace(&mut self.rel, rel);
        self.including.push(target);
        self.uses.extend(file_uses(&file.items));
        for item in &file.items {
            syn::visit::Visit::visit_item(self, item);
        }
        self.including.pop();
        self.rel = including_rel;
        self.dirs = saved_dirs;
    }

    /// Records the methods a registered trait declares and runs the predicate
    /// on each default body.
    fn trait_definition(&mut self, item_trait: &syn::ItemTrait) {
        let name = item_trait.ident.unraw().to_string();
        if !self.registry.contains(&name) {
            return;
        }
        // Another package's same-named trait is a different trait.
        if let Some(scope) = &self.scope
            && !self.registry.defines(&name, &scope.name)
        {
            return;
        }
        let mut declared = BTreeSet::new();
        for item in &item_trait.items {
            let syn::TraitItem::Fn(method) = item else {
                continue;
            };
            let method_gating = self.gating.min(attrs_gating(&method.attrs));
            if method_gating == Gating::TestOnly {
                continue;
            }
            let method_name = method.sig.ident.unraw().to_string();
            if let Some(block) = &method.default
                && let Some(answer) = self.registry.answer(&name, &method_name, &method.sig)
                && method_is_security_nullifier(&method.sig, block, answer)
            {
                self.scan.findings.push(NullifierFinding {
                    file: self.rel.clone(),
                    trait_name: name.clone(),
                    owner: format!("trait {name}'s default"),
                    gating: method_gating,
                    method: method_name.clone(),
                });
            }
            declared.insert(method_name);
        }
        self.scan
            .traits_defined
            .entry(name)
            .or_default()
            .extend(declared);
    }

    fn trait_impl(&mut self, item_impl: &syn::ItemImpl) {
        let Some((None, trait_path, _)) = &item_impl.trait_ else {
            return;
        };
        let Some(trait_name) = self.resolve_trait(trait_path) else {
            return;
        };
        let type_name = render_type(&item_impl.self_ty);
        let mut methods = Vec::new();
        for impl_item in &item_impl.items {
            let syn::ImplItem::Fn(method) = impl_item else {
                continue;
            };
            let method_gating = self.gating.min(attrs_gating(&method.attrs));
            if method_gating == Gating::TestOnly {
                continue;
            }
            let method_name = method.sig.ident.unraw().to_string();
            if let Some(answer) = self.registry.answer(&trait_name, &method_name, &method.sig)
                && method_is_security_nullifier(&method.sig, &method.block, answer)
            {
                self.scan.findings.push(NullifierFinding {
                    file: self.rel.clone(),
                    trait_name: trait_name.clone(),
                    owner: format!("impl {trait_name} for {type_name}"),
                    gating: method_gating,
                    method: method_name.clone(),
                });
            }
            methods.push(method_name);
        }
        methods.sort();
        self.scan.impls.push(ImplRecord {
            file: self.rel.clone(),
            trait_name,
            type_name,
            gating: self.gating,
            methods,
        });
    }
}

impl syn::visit::Visit<'_> for FileWalk<'_> {
    fn visit_item(&mut self, item: &syn::Item) {
        self.gated(item_attrs(item), |walk| match item {
            syn::Item::Mod(item_mod) => walk.module(item_mod),
            syn::Item::Impl(item_impl) => {
                walk.trait_impl(item_impl);
                syn::visit::visit_item_impl(walk, item_impl);
            }
            syn::Item::Trait(item_trait) => {
                walk.trait_definition(item_trait);
                syn::visit::visit_item_trait(walk, item_trait);
            }
            syn::Item::Macro(item_macro) => {
                walk.visit_any_macro(&item_macro.mac, item_macro.ident.as_ref());
            }
            other => syn::visit::visit_item(walk, other),
        });
    }

    fn visit_local(&mut self, local: &syn::Local) {
        self.gated(&local.attrs, |walk| syn::visit::visit_local(walk, local));
    }

    fn visit_stmt_macro(&mut self, node: &syn::StmtMacro) {
        self.gated(&node.attrs, |walk| walk.visit_any_macro(&node.mac, None));
    }

    fn visit_expr(&mut self, expr: &syn::Expr) {
        self.gated(expr_attrs(expr), |walk| match expr {
            syn::Expr::Macro(m) => walk.visit_any_macro(&m.mac, None),
            other => syn::visit::visit_expr(walk, other),
        });
    }

    fn visit_arm(&mut self, arm: &syn::Arm) {
        self.gated(&arm.attrs, |walk| syn::visit::visit_arm(walk, arm));
    }

    fn visit_field_value(&mut self, field: &syn::FieldValue) {
        self.gated(&field.attrs, |walk| {
            syn::visit::visit_field_value(walk, field);
        });
    }

    fn visit_impl_item_fn(&mut self, node: &syn::ImplItemFn) {
        self.gated(&node.attrs, |walk| {
            syn::visit::visit_impl_item_fn(walk, node);
        });
    }

    fn visit_trait_item_fn(&mut self, node: &syn::TraitItemFn) {
        self.gated(&node.attrs, |walk| {
            syn::visit::visit_trait_item_fn(walk, node);
        });
    }

    fn visit_impl_item_macro(&mut self, node: &syn::ImplItemMacro) {
        self.gated(&node.attrs, |walk| walk.visit_any_macro(&node.mac, None));
    }

    fn visit_trait_item_macro(&mut self, node: &syn::TraitItemMacro) {
        self.gated(&node.attrs, |walk| walk.visit_any_macro(&node.mac, None));
    }

    fn visit_foreign_item_macro(&mut self, node: &syn::ForeignItemMacro) {
        self.gated(&node.attrs, |walk| walk.visit_any_macro(&node.mac, None));
    }
}

/// The value of a `#[path = "…"]` attribute, if the item carries one.
fn path_attribute(attrs: &[syn::Attribute]) -> Result<Option<String>, String> {
    for attr in attrs {
        if !attr.path().is_ident("path") {
            continue;
        }
        return match &attr.meta {
            syn::Meta::NameValue(syn::MetaNameValue {
                value:
                    syn::Expr::Lit(syn::ExprLit {
                        lit: syn::Lit::Str(s),
                        ..
                    }),
                ..
            }) => Ok(Some(s.value())),
            _ => Err("a `#[path]` whose value is not a string literal".to_owned()),
        };
    }
    Ok(None)
}

/// The crates fixtures treat as outside the workspace.
fn fixture_foreign_crates() -> ForeignCrates {
    ForeignCrates(
        ["std", "core", "alloc", "openmls_traits"]
            .into_iter()
            .map(ToOwned::to_owned)
            .collect(),
    )
}

/// Scans fixture source the way the workspace walk scans a file, as a
/// production crate root written in `dir`, which is also the fixture's
/// repository root. A fixture holds inline modules only.
fn scan_fixture_in(src: &str, dir: &Path) -> Result<FileScan, String> {
    scan_fixture_scoped(src, dir, None)
}

/// [`scan_fixture`] as a file of the package `scope` names.
fn scan_fixture_as(src: &str, scope: CrateScope) -> Result<FileScan, String> {
    scan_fixture_scoped(src, Path::new("fixture"), Some(scope))
}

fn scan_fixture_scoped(
    src: &str,
    dir: &Path,
    scope: Option<CrateScope>,
) -> Result<FileScan, String> {
    let file = syn::parse_file(src).map_err(|err| format!("fixture does not parse: {err}"))?;
    let registry = Registry::load()?;
    let foreign = fixture_foreign_crates();
    let dirs = ModuleDirs {
        plain: dir.to_path_buf(),
        path_attr: dir.to_path_buf(),
        file_dir: dir.to_path_buf(),
    };
    let mut walk = FileWalk::new("fixture.rs", dir, &registry, &foreign, dirs);
    if let Some(scope) = scope {
        walk = walk.in_crate(scope);
    }
    walk.walk(&file.items, attrs_gating(&file.attrs))?;
    if !walk.pending.is_empty() {
        return Err("a fixture declares an out-of-line module".to_owned());
    }
    Ok(walk.scan)
}

/// [`scan_fixture_in`] with a directory that does not exist, so every
/// `include!` is unparsed.
fn scan_fixture(src: &str) -> Result<FileScan, String> {
    scan_fixture_in(src, Path::new("fixture"))
}

// ===========================================================================
// The walk over every shipped crate
// ===========================================================================

/// The workspace root, from this crate's manifest directory.
fn workspace_root() -> Result<PathBuf, String> {
    Ok(Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .ok_or("scp-testing's manifest directory has no workspace root")?
        .to_path_buf())
}

/// The lines one of the shipped-feature-graph gate's print modes writes.
fn feature_graph_list(mode: &str) -> Result<Vec<String>, String> {
    // The gate changes to the repository root itself before it prints.
    let out = Command::new("bash")
        .arg(workspace_root()?.join("scripts/check-shipped-feature-graph.sh"))
        .arg(mode)
        .output()
        .map_err(|err| format!("cannot run the shipped-feature-graph gate {mode}: {err}"))?;
    if !out.status.success() {
        return Err(format!(
            "the shipped-feature-graph gate {mode} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    let lines: Vec<String> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(ToOwned::to_owned)
        .collect();
    if lines.is_empty() {
        return Err(format!(
            "the shipped-feature-graph gate {mode} printed nothing"
        ));
    }
    Ok(lines)
}

/// What the walk reads from `cargo metadata`.
struct WorkspaceMetadata {
    /// The root file of every library and binary target of each permitted
    /// crate.
    roots: Vec<(String, PathBuf)>,
    foreign: ForeignCrates,
    /// The sorted names of the workspace packages with a procedural-macro
    /// target, whose output the walk does not read.
    proc_macro_crates: Vec<String>,
    /// The names of the workspace's own packages.
    members: BTreeSet<String>,
}

/// Reads [`WorkspaceMetadata`] from `cargo metadata`. A permitted crate with
/// no library or binary target fails.
/// The packages of the root's full graph that resolve from a local path and
/// are not workspace members: each has no `source`.
fn local_path_packages() -> Result<Vec<serde_json::Value>, String> {
    let out = Command::new(env!("CARGO"))
        .args(["metadata", "--format-version", "1", "--manifest-path"])
        .arg(workspace_root()?.join("Cargo.toml"))
        .output()
        .map_err(|err| format!("cannot run cargo metadata: {err}"))?;
    if !out.status.success() {
        return Err(format!(
            "cargo metadata failed: {}",
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    let metadata: serde_json::Value = serde_json::from_slice(&out.stdout)
        .map_err(|err| format!("cargo metadata wrote invalid JSON: {err}"))?;
    let members: BTreeSet<&str> = metadata["workspace_members"]
        .as_array()
        .ok_or("cargo metadata wrote no `workspace_members` array")?
        .iter()
        .filter_map(serde_json::Value::as_str)
        .collect();
    Ok(metadata["packages"]
        .as_array()
        .ok_or("cargo metadata wrote no `packages` array")?
        .iter()
        .filter(|p| {
            p["source"].is_null() && !p["id"].as_str().is_some_and(|id| members.contains(id))
        })
        .cloned()
        .collect())
}

/// Adds to `foreign` each crate name `packages` depend on that `own` lacks,
/// under its `rename` when it has one.
fn insert_dependencies(
    foreign: &mut BTreeSet<String>,
    own: &BTreeSet<String>,
    packages: &[serde_json::Value],
) {
    for dependency in packages
        .iter()
        .flat_map(|p| p["dependencies"].as_array().into_iter().flatten())
    {
        if let Some(name) = dependency["rename"]
            .as_str()
            .or_else(|| dependency["name"].as_str())
            .map(|name| name.replace('-', "_"))
            && !own.contains(&name)
        {
            foreign.insert(name);
        }
    }
}

fn workspace_metadata(crates: &[String]) -> Result<WorkspaceMetadata, String> {
    const ROOT_KINDS: &[&str] = &[
        "lib",
        "rlib",
        "dylib",
        "cdylib",
        "staticlib",
        "proc-macro",
        "bin",
    ];
    let out = Command::new(env!("CARGO"))
        .args([
            "metadata",
            "--no-deps",
            "--format-version",
            "1",
            "--manifest-path",
        ])
        .arg(workspace_root()?.join("Cargo.toml"))
        .output()
        .map_err(|err| format!("cannot run cargo metadata: {err}"))?;
    if !out.status.success() {
        return Err(format!(
            "cargo metadata failed: {}",
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    let metadata: serde_json::Value = serde_json::from_slice(&out.stdout)
        .map_err(|err| format!("cargo metadata wrote invalid JSON: {err}"))?;
    let packages = metadata["packages"]
        .as_array()
        .ok_or("cargo metadata wrote no `packages` array")?;
    let crate_ident = |name: &str| name.replace('-', "_");
    let mut own = BTreeSet::new();
    let mut proc_macro_crates = BTreeSet::new();
    for package in packages {
        if let Some(name) = package["name"].as_str() {
            own.insert(crate_ident(name));
        }
        for target in package["targets"].as_array().into_iter().flatten() {
            if let Some(name) = target["name"].as_str() {
                own.insert(crate_ident(name));
            }
            let is_proc_macro = target["kind"]
                .as_array()
                .into_iter()
                .flatten()
                .any(|kind| kind.as_str() == Some("proc-macro"));
            if let (true, Some(name)) = (is_proc_macro, package["name"].as_str()) {
                proc_macro_crates.insert(name.to_owned());
            }
        }
    }
    let mut foreign: BTreeSet<String> = ["std", "core", "alloc"]
        .into_iter()
        .map(ToOwned::to_owned)
        .collect();
    insert_dependencies(&mut foreign, &own, packages);
    // A permitted crate outside the workspace is a local-path copy every Cargo
    // root patches in (`vendor/openmls_traits`, ADR-073 decision 10): the full
    // graph's package with no `source` and that name.
    let path_packages = if crates.iter().all(|name| {
        packages
            .iter()
            .any(|p| p["name"].as_str() == Some(name.as_str()))
    }) {
        Vec::new()
    } else {
        local_path_packages()?
    };
    insert_dependencies(&mut foreign, &own, &path_packages);
    let mut roots = Vec::new();
    for name in crates {
        let package = packages
            .iter()
            .chain(path_packages.iter())
            .find(|p| p["name"].as_str() == Some(name.as_str()))
            .ok_or_else(|| {
                format!("permitted crate `{name}` is neither a workspace package nor a local-path package")
            })?;
        let before = roots.len();
        for target in package["targets"].as_array().into_iter().flatten() {
            let is_root = target["kind"]
                .as_array()
                .into_iter()
                .flatten()
                .any(|kind| kind.as_str().is_some_and(|k| ROOT_KINDS.contains(&k)));
            if let (true, Some(src)) = (is_root, target["src_path"].as_str()) {
                roots.push((name.clone(), PathBuf::from(src)));
            }
        }
        if roots.len() == before {
            return Err(format!(
                "permitted crate `{name}` has no library or binary target"
            ));
        }
    }
    Ok(WorkspaceMetadata {
        roots,
        foreign: ForeignCrates(foreign),
        proc_macro_crates: proc_macro_crates.into_iter().collect(),
        members: package_names(packages),
    })
}

/// The names of `packages`, `cargo metadata` package objects.
fn package_names(packages: &[serde_json::Value]) -> BTreeSet<String> {
    packages
        .iter()
        .filter_map(|package| package["name"].as_str().map(ToOwned::to_owned))
        .collect()
}

/// Resolves an out-of-line `mod` declaration to its file.
fn resolve_module(pending: &PendingMod) -> Result<PathBuf, String> {
    if let Some(path) = &pending.path_attr {
        let candidate = pending.dirs.path_attr.join(path);
        return if candidate.is_file() {
            Ok(candidate)
        } else {
            Err(format!(
                "`#[path = \"{path}\"] mod {};` names {}, which is not a file",
                pending.ident,
                candidate.display()
            ))
        };
    }
    let flat = pending.dirs.plain.join(format!("{}.rs", pending.ident));
    let nested = pending.dirs.plain.join(&pending.ident).join("mod.rs");
    [flat.clone(), nested.clone()]
        .into_iter()
        .find(|candidate| candidate.is_file())
        .ok_or_else(|| {
            format!(
                "`mod {};` resolves to neither {} nor {}",
                pending.ident,
                flat.display(),
                nested.display()
            )
        })
}

/// The result of walking every shipped crate.
struct WorkspaceScan {
    /// Each walked file's scan, keyed by canonical path. A file reached again
    /// under a wider gating is walked again and its entry replaced, so one impl
    /// never yields two readings.
    files: BTreeMap<PathBuf, FileScan>,
    permitted_crates: Vec<String>,
    crates_walked: BTreeSet<String>,
    proc_macro_crates: Vec<String>,
    /// Each registered trait name a workspace package defines outside the
    /// packages its registry entry lists, as `name in package`.
    redefined_in_workspace: Vec<String>,
}

impl WorkspaceScan {
    fn impls(&self) -> impl Iterator<Item = &ImplRecord> {
        self.files.values().flat_map(|f| f.impls.iter())
    }

    fn findings(&self) -> impl Iterator<Item = &NullifierFinding> {
        self.files.values().flat_map(|f| f.findings.iter())
    }

    fn unparsed(&self) -> impl Iterator<Item = &UnparsedRegion> {
        self.files.values().flat_map(|f| f.unparsed.iter())
    }

    fn impl_macros(&self) -> impl Iterator<Item = &UnparsedRegion> {
        self.files.values().flat_map(|f| f.impl_macros.iter())
    }

    /// Every production invocation of an impl-emitting `macro_rules!` that a
    /// scanned file defines.
    fn impl_macro_invocations(&self) -> BTreeSet<UnparsedRegion> {
        impl_macro_invocations(
            self.impl_macros(),
            self.files.values().flat_map(|f| f.invocations.iter()),
        )
    }

    /// Each registered trait name to the packages whose scanned files define
    /// it.
    fn defining_crates(&self) -> BTreeMap<String, BTreeSet<String>> {
        let mut crates: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for file in self.files.values() {
            for name in file.traits_defined.keys() {
                if let Some(krate) = &file.crate_name {
                    crates
                        .entry(name.clone())
                        .or_default()
                        .insert(krate.clone());
                }
            }
        }
        crates
    }

    /// Each registered trait defined in a scanned file, with the union of the
    /// methods its same-named definitions declare.
    fn traits_defined(&self) -> BTreeMap<String, BTreeSet<String>> {
        let mut defined: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for (name, methods) in self.files.values().flat_map(|f| f.traits_defined.iter()) {
            defined
                .entry(name.clone())
                .or_default()
                .extend(methods.iter().cloned());
        }
        defined
    }
}

/// Walks the module tree of every crate the shipped-feature-graph gate permits.
fn scan_workspace() -> Result<WorkspaceScan, String> {
    let permitted_crates = feature_graph_list("--print-permitted-crates")?;
    let metadata = workspace_metadata(&permitted_crates)?;
    let registry = Registry::load()?;
    let manifest = workspace_root()?.join("Cargo.toml");
    let canonical_manifest = manifest
        .canonicalize()
        .map_err(|err| format!("cannot resolve {}: {err}", manifest.display()))?;
    let root = canonical_manifest
        .parent()
        .ok_or("the workspace manifest has no directory")?;
    let mut scan = WorkspaceScan {
        files: BTreeMap::new(),
        permitted_crates,
        crates_walked: BTreeSet::new(),
        proc_macro_crates: metadata.proc_macro_crates.clone(),
        redefined_in_workspace: Vec::new(),
    };
    let mut parsed = ParsedFiles::new();
    let scopes = crate_scopes(&metadata.roots, &registry, &mut parsed)?;
    scan.redefined_in_workspace = redefined_in_workspace(&scopes, &metadata.members);
    let context = WalkContext {
        registry: &registry,
        foreign: &metadata.foreign,
        root,
        scopes: &scopes,
    };
    let mut visited: BTreeMap<PathBuf, Gating> = BTreeMap::new();
    for (crate_name, crate_root) in metadata.roots {
        let mut stack = vec![(crate_root, Gating::Production, true)];
        while let Some((path, gating, owns_directory)) = stack.pop() {
            let file = FileToWalk {
                path: &path,
                gating,
                owns_directory,
                crate_name: &crate_name,
            };
            let pending = walk_file(&mut scan, &mut visited, &mut parsed, &context, &file)?;
            for module in pending {
                let child =
                    resolve_module(&module).map_err(|err| format!("{}: {err}", path.display()))?;
                stack.push((child, module.gating, module.path_attr.is_some()));
            }
        }
        scan.crates_walked.insert(crate_name);
    }
    Ok(scan)
}

/// Each registered trait name a package in `members`, the workspace's own
/// packages, defines as a trait the registry does not attribute to it, as
/// `name in package`. The walk would treat such a trait as a different one
/// and skip its impls, so the gate fails on each: a same-named trait is
/// permitted only in a package outside the workspace, such as the carried
/// `openmls_traits`.
fn redefined_in_workspace(
    scopes: &BTreeMap<String, CrateScope>,
    members: &BTreeSet<String>,
) -> Vec<String> {
    scopes
        .values()
        .filter(|scope| members.contains(&scope.name))
        .flat_map(|scope| {
            scope
                .shadowed
                .iter()
                .map(move |name| format!("{name} in {}", scope.name))
        })
        .collect()
}

/// Each package's scope: the registered names it defines as a trait of its
/// own that the registry does not attribute to it. The names come from every
/// trait item at any depth of every `.rs` file under each root's directory, a
/// superset of the module tree the walk reaches, so a local path to such a
/// name in that package is never filed under the registered trait. Every
/// `.rs` file under the directory is parsed, a fixture or a file no module
/// declares included, and one that `syn` cannot parse fails the check. Each
/// parsed file goes into `parsed_files` for the walk.
fn crate_scopes(
    roots: &[(String, PathBuf)],
    registry: &Registry,
    parsed_files: &mut ParsedFiles,
) -> Result<BTreeMap<String, CrateScope>, String> {
    struct TraitNames(BTreeSet<String>);
    impl syn::visit::Visit<'_> for TraitNames {
        fn visit_item_trait(&mut self, node: &syn::ItemTrait) {
            self.0.insert(node.ident.unraw().to_string());
            syn::visit::visit_item_trait(self, node);
        }
    }
    let mut scopes: BTreeMap<String, CrateScope> = BTreeMap::new();
    for (crate_name, crate_root) in roots {
        let dir = crate_root
            .parent()
            .ok_or_else(|| format!("{} has no directory", crate_root.display()))?;
        let mut names = TraitNames(BTreeSet::new());
        let mut stack = vec![dir.to_path_buf()];
        while let Some(at) = stack.pop() {
            let entries = std::fs::read_dir(&at)
                .map_err(|err| format!("cannot read {}: {err}", at.display()))?;
            for entry in entries {
                let path = entry
                    .map_err(|err| format!("cannot read {}: {err}", at.display()))?
                    .path();
                if path.is_dir() {
                    stack.push(path);
                } else if path.extension().is_some_and(|e| e == "rs") {
                    let src = std::fs::read_to_string(&path)
                        .map_err(|err| format!("cannot read {}: {err}", path.display()))?;
                    let parsed = syn::parse_file(&src)
                        .map_err(|err| format!("syn cannot parse {}: {err}", path.display()))?;
                    syn::visit::Visit::visit_file(&mut names, &parsed);
                    let canonical = path
                        .canonicalize()
                        .map_err(|err| format!("cannot resolve {}: {err}", path.display()))?;
                    parsed_files.insert(canonical, parsed);
                }
            }
        }
        let scope = scopes
            .entry(crate_name.clone())
            .or_insert_with(|| CrateScope {
                name: crate_name.clone(),
                shadowed: BTreeSet::new(),
            });
        scope.shadowed.extend(
            names
                .0
                .into_iter()
                .filter(|name| registry.contains(name) && !registry.defines(name, crate_name)),
        );
    }
    Ok(scopes)
}

/// The files [`crate_scopes`] parsed, by canonical path. Parsing is most of the
/// scan's time, so the walk takes each file from here and parses only what is
/// missing: a file outside every root's directory, or one it reaches again under
/// a wider gate.
type ParsedFiles = BTreeMap<PathBuf, syn::File>;

/// What every file's walk shares.
struct WalkContext<'a> {
    registry: &'a Registry,
    foreign: &'a ForeignCrates,
    /// The canonical repository root.
    root: &'a Path,
    /// Each walked package's scope, by package name.
    scopes: &'a BTreeMap<String, CrateScope>,
}

/// One module file the workspace walk reaches. `owns_directory` marks a crate
/// root or a `#[path]`-loaded file, whose `mod name;` resolves beside it the
/// way a `mod.rs` file's does.
struct FileToWalk<'a> {
    path: &'a Path,
    gating: Gating,
    owns_directory: bool,
    /// The package the file belongs to.
    crate_name: &'a str,
}

/// Walks one module file and returns its out-of-line `mod` declarations.
fn walk_file(
    scan: &mut WorkspaceScan,
    visited: &mut BTreeMap<PathBuf, Gating>,
    parsed_files: &mut ParsedFiles,
    context: &WalkContext<'_>,
    file: &FileToWalk<'_>,
) -> Result<Vec<PendingMod>, String> {
    let path = file.path;
    let canonical = path
        .canonicalize()
        .map_err(|err| format!("cannot resolve {}: {err}", path.display()))?;
    if visited
        .get(&canonical)
        .is_some_and(|seen| *seen >= file.gating)
    {
        return Ok(Vec::new());
    }
    visited.insert(canonical.clone(), file.gating);
    let parsed = if let Some(parsed) = parsed_files.remove(&canonical) {
        parsed
    } else {
        let src = std::fs::read_to_string(path)
            .map_err(|err| format!("cannot read {}: {err}", path.display()))?;
        syn::parse_file(&src)
            .map_err(|err| format!("syn cannot parse {}: {err}", path.display()))?
    };
    let file_gating = file.gating.min(attrs_gating(&parsed.attrs));
    if file_gating == Gating::TestOnly {
        scan.files.remove(&canonical);
        return Ok(Vec::new());
    }
    let rel = path
        .strip_prefix(&workspace_root()?)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/");
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let stem = path.file_stem().map(|s| s.to_string_lossy().into_owned());
    let plain = if file.owns_directory || matches!(stem.as_deref(), Some("lib" | "main" | "mod")) {
        parent.to_path_buf()
    } else {
        parent.join(stem.unwrap_or_default())
    };
    let dirs = ModuleDirs {
        plain,
        path_attr: parent.to_path_buf(),
        file_dir: parent.to_path_buf(),
    };
    let scope = context
        .scopes
        .get(file.crate_name)
        .cloned()
        .ok_or_else(|| format!("no scope for package `{}`", file.crate_name))?;
    let mut walk =
        FileWalk::new(&rel, context.root, context.registry, context.foreign, dirs).in_crate(scope);
    walk.walk(&parsed.items, file_gating)
        .map_err(|err| format!("{}: {err}", path.display()))?;
    scan.files.insert(canonical, walk.scan);
    Ok(walk.pending)
}

// ===========================================================================
// Step 3 gates: the detector
// ===========================================================================

/// Runs the gates that read the scanned tree over one scan. The scan parses every
/// shipped crate, about 5 s, and each test runs in its own process under nextest,
/// so a test per gate would repeat it.
#[test]
fn the_scanned_tree_passes_every_gate() -> Result<(), String> {
    let scan = scan_workspace()?;
    walk_parses_the_root_of_every_permitted_crate(&scan);
    registry_resolves_in_the_scanned_tree(&scan)?;
    detector_fires_on_the_testing_gated_no_op_impls_in_the_tree(&scan);
    no_capability_trait_impl_is_a_security_nullifier(&scan);
    assert!(
        scan.redefined_in_workspace.is_empty(),
        "workspace packages define a trait named as a registered trait outside the packages \
         its CAPABILITY_TRAITS entry lists, so the walk would skip their impls; rename the \
         trait or list the package in the entry's `crates`: {:?}",
        scan.redefined_in_workspace
    );
    Ok(())
}

/// SCP-CAPSEL-8012: no method of a registered trait, in a production impl or
/// in the trait's own default, in any shipped crate, returns its accepting
/// answer without reading an input or `self`.
fn no_capability_trait_impl_is_a_security_nullifier(scan: &WorkspaceScan) {
    let findings: Vec<String> = scan
        .findings()
        .filter(|f| f.gating == Gating::Production)
        .map(NullifierFinding::describe)
        .collect();
    assert!(
        findings.is_empty(),
        "spec 17 §17.17.2 SCP-CAPSEL-8012: {} capability-trait method(s) return their \
         accepting answer without reading `self` or a parameter. Make each one fail closed \
         (a typed error, or the protocol's absent state), give a default no body so every \
         impl states its answer, or gate the whole arm behind `#[cfg(feature = \"testing\")]` \
         so scripts/check-shipped-feature-graph.sh proves it absent:\n{}",
        findings.len(),
        findings.join("\n")
    );
}

/// Scope integrity: every registered name is defined in a scanned file, every
/// method its definitions declare has an accepting answer in the table and no
/// other method does, and each has a production impl unless
/// [`TRAITS_WITHOUT_PRODUCTION_IMPLS`] names it. A renamed trait or a broken
/// walk would otherwise leave the predicate running against nothing while the
/// gate passes.
fn registry_resolves_in_the_scanned_tree(scan: &WorkspaceScan) -> Result<(), String> {
    let registry = Registry::load()?;
    let names = registry.names();
    let defined = scan.traits_defined();
    let implemented: BTreeSet<&str> = scan
        .impls()
        .filter(|r| r.gating == Gating::Production)
        .map(|r| r.trait_name.as_str())
        .collect();

    let undefined: Vec<&String> = names.iter().filter(|t| !defined.contains_key(*t)).collect();
    assert!(
        undefined.is_empty(),
        "registered capability traits defined in no scanned file (renamed or moved \
         out of every shipped crate): {undefined:?}"
    );
    let defining = scan.defining_crates();
    let unattested: Vec<String> = names
        .iter()
        .flat_map(|name| {
            let found = defining.get(name).cloned().unwrap_or_default();
            registry
                .defining_crates(name)
                .into_iter()
                .filter(move |krate| !found.contains(krate))
                .map(move |krate| format!("{name} in {krate}"))
        })
        .collect();
    assert!(
        unattested.is_empty(),
        "registered traits name a defining package with no scanned definition of them: \
         {unattested:?}"
    );
    let (unlisted, stale) = answer_table_differences(&defined, &registry);
    assert!(
        unlisted.is_empty(),
        "registered traits declare methods CAPABILITY_TRAITS gives no accepting answer; \
         record the answer that accepts, or NOTHING for a declaration the type fixes: \
         {unlisted:?}"
    );
    assert!(
        stale.is_empty(),
        "CAPABILITY_TRAITS answers methods no scanned definition declares: {stale:?}"
    );
    let unlisted: Vec<&&str> = TRAITS_WITHOUT_PRODUCTION_IMPLS
        .iter()
        .filter(|t| !registry.contains(t))
        .collect();
    assert!(
        unlisted.is_empty(),
        "TRAITS_WITHOUT_PRODUCTION_IMPLS names traits the registry does not: {unlisted:?}"
    );
    let lost: Vec<&String> = names
        .iter()
        .filter(|t| {
            !implemented.contains(t.as_str())
                && !TRAITS_WITHOUT_PRODUCTION_IMPLS.contains(&t.as_str())
        })
        .collect();
    assert!(
        lost.is_empty(),
        "registered capability traits with no production impl, which the predicate \
         therefore runs against for nothing: {lost:?}"
    );
    let gained: Vec<&&str> = TRAITS_WITHOUT_PRODUCTION_IMPLS
        .iter()
        .filter(|t| implemented.contains(**t))
        .collect();
    assert!(
        gained.is_empty(),
        "these traits gained a production impl; remove them from \
         TRAITS_WITHOUT_PRODUCTION_IMPLS and classify the arm in ADR-062: {gained:?}"
    );
    Ok(())
}

/// Scope integrity: the walk parsed the root of every crate the
/// shipped-feature-graph gate permits, so a broken walk fails by crate name.
fn walk_parses_the_root_of_every_permitted_crate(scan: &WorkspaceScan) {
    let missing: Vec<&String> = scan
        .permitted_crates
        .iter()
        .filter(|c| !scan.crates_walked.contains(*c))
        .collect();
    assert!(
        missing.is_empty(),
        "the walk parsed no root file of these permitted crates: {missing:?}"
    );
    assert_eq!(
        scan.crates_walked.len(),
        scan.permitted_crates.len(),
        "the walk covered crates the permitted list does not name"
    );
}

/// A positive control on real source: the `testing`-gated no-op saga journal
/// and context persistence, whose bodies return `Ok(..)` and read nothing,
/// carry `#[async_trait]`-free `async fn`s, qualified error types and doc
/// attributes, so a predicate that no longer fires on real code fails here.
fn detector_fires_on_the_testing_gated_no_op_impls_in_the_tree(scan: &WorkspaceScan) {
    for owner in [
        "impl SagaJournal for NoOpSagaJournal",
        "impl ContextPersistence for NoOpContextPersistence",
    ] {
        let fired = scan
            .findings()
            .any(|f| f.gating == Gating::TestingGated && f.owner == owner);
        assert!(
            fired,
            "the predicate found nothing in the scanned `{owner}`, whose methods return \
             `Ok(..)` without reading anything"
        );
    }
}

// ---------------------------------------------------------------------------
// Detector fixtures that must be flagged
// ---------------------------------------------------------------------------

/// The number of production findings the gate's scan reports for fixture
/// source.
fn fixture_findings(src: &str) -> Result<usize, String> {
    scan_fixture(src).map(|scan| {
        scan.findings
            .iter()
            .filter(|f| f.gating == Gating::Production)
            .count()
    })
}

/// A constant-success `Storage::store` on a type whose name a name-keyed
/// check passes.
const SECURE_VAULT: &str = "
    struct SecureVault;
    impl Storage for SecureVault {
        fn store(&self, _k: &str, _v: &[u8]) -> Result<(), StorageError> { Ok(()) }
    }
";

#[test]
fn detector_flags_constant_success_under_an_innocent_name() -> Result<(), String> {
    assert_eq!(fixture_findings(SECURE_VAULT)?, 1);
    Ok(())
}

/// A blob store whose delete-claim methods answer success without reading
/// their inputs: each of the three is one finding. Fails if the registry
/// left any of them unchecked.
#[test]
fn detector_flags_constant_delete_claim_answers() -> Result<(), String> {
    let src = "impl BlobStorage for Lenient {
        async fn store_claimed(&self, _r: [u8; 32], _b: [u8; 32], _h: Option<[u8; 32]>,
            _ttl: u32, _blob: Vec<u8>, _claim: [u8; 32]) -> Result<ClaimedStore, StorageError> {
            Ok(ClaimedStore::Stored(StoredBlob::default()))
        }
        async fn redeem_delete_claim(&self, _b: &[u8; 32], _claim: &[u8; 32])
            -> Result<ClaimRedemption, StorageError> {
            Ok(ClaimRedemption::Deleted)
        }
        async fn delete_claims(&self, _r: &[u8; 32], _b: &[u8; 32])
            -> Result<Vec<[u8; 32]>, StorageError> {
            Ok(Vec::new())
        }
    }";
    assert_eq!(fixture_findings(src)?, 3);
    Ok(())
}

#[test]
fn detector_flags_a_default_payload() -> Result<(), String> {
    let src = "impl Storage for SecureVault {
        fn store(&self, _k: &str, _v: &[u8]) -> Result<(), StorageError> { Ok(Default::default()) }
    }";
    assert_eq!(fixture_findings(src)?, 1);
    Ok(())
}

#[test]
fn detector_flags_a_success_bound_to_a_local_first() -> Result<(), String> {
    let src = "impl Storage for SecureVault {
        fn store(&self, _k: &str, _v: &[u8]) -> Result<(), StorageError> { let r = Ok(()); r }
    }";
    assert_eq!(fixture_findings(src)?, 1);
    Ok(())
}

#[test]
fn detector_flags_success_on_both_arms_of_an_if() -> Result<(), String> {
    let src = "impl Storage for SecureVault {
        fn store(&self, _k: &str, _v: &[u8]) -> Result<(), StorageError> {
            if true { Ok(()) } else { Ok(()) }
        }
    }";
    assert_eq!(fixture_findings(src)?, 1);
    Ok(())
}

#[test]
fn detector_flags_success_inside_an_async_block() -> Result<(), String> {
    let src = "impl Storage for SecureVault {
        fn store(&self, _k: &str, _v: &[u8])
            -> impl Future<Output = Result<(), StorageError>> + Send { async { Ok(()) } }
    }";
    assert_eq!(fixture_findings(src)?, 1);
    Ok(())
}

#[test]
fn detector_flags_success_inside_a_pinned_box() -> Result<(), String> {
    let src = "impl Storage for SecureVault {
        fn store(&self, _k: &str, _v: &[u8])
            -> Pin<Box<dyn Future<Output = Result<(), StorageError>> + Send + '_>> {
            Box::pin(async move { Ok(()) })
        }
    }";
    assert_eq!(fixture_findings(src)?, 1);
    Ok(())
}

#[test]
fn detector_flags_an_early_return_of_success() -> Result<(), String> {
    let src = "impl Storage for SecureVault {
        fn retrieve(&self, _k: &str) -> Result<Vec<u8>, StorageError> { return Ok(Vec::new()); }
    }";
    assert_eq!(fixture_findings(src)?, 1);
    Ok(())
}

/// The shape of the deleted no-op saga journal: it reports an empty set of
/// unresolved sagas without reading any journal.
#[test]
fn detector_flags_an_empty_journal_read() -> Result<(), String> {
    let src = "impl SagaJournal for QuietJournal {
        fn load_unresolved(&self) -> Result<Vec<Entry>, E> { Ok(Vec::new()) }
    }";
    assert_eq!(fixture_findings(src)?, 1);
    Ok(())
}

/// Pins the any-assignment rule: every non-wasm build compiles this impl.
#[test]
fn detector_flags_an_impl_under_a_negated_target_cfg() -> Result<(), String> {
    let src = format!("#[cfg(not(target_arch = \"wasm32\"))] mod native {{ {SECURE_VAULT} }}");
    assert_eq!(fixture_findings(&src)?, 1);
    Ok(())
}

/// A bare `bool` verdict: `false` from `is_revoked` accepts every token.
#[test]
fn detector_flags_a_constant_not_revoked_answer() -> Result<(), String> {
    let src = "impl RevocationChecker for Lenient {
        fn is_revoked(&self, _token_cid: &str) -> bool { false }
    }";
    assert_eq!(fixture_findings(src)?, 1);
    Ok(())
}

/// A bare `Option` verdict: `None` from `check_revocation` says no attestation
/// was ever revoked.
#[test]
fn detector_flags_a_constant_absent_revocation() -> Result<(), String> {
    let src = "impl AttestationRevocationChecker for Lenient {
        fn check_revocation(&self, _attestation_id: &str, _issuer: &DID) -> Option<u64> { None }
    }";
    assert_eq!(fixture_findings(src)?, 1);
    Ok(())
}

/// A bare `bool` verdict: `true` from `DidMethod::verify` binds any key to any
/// DID.
#[test]
fn detector_flags_a_constant_did_verification() -> Result<(), String> {
    let src = "impl DidMethod for Lenient {
        fn verify(&self, _did_string: &str, _public_key: &[u8]) -> bool { true }
    }";
    assert_eq!(fixture_findings(src)?, 1);
    Ok(())
}

#[test]
fn detector_flags_a_constant_attestation_acceptance() -> Result<(), String> {
    let src = "impl DeviceAttestation for Lenient {
        fn verify(&self, _token: &DeviceAttestationToken)
            -> impl Future<Output = Result<bool, PlatformError>> + Send { async { Ok(true) } }
    }";
    assert_eq!(fixture_findings(src)?, 1);
    Ok(())
}

/// A struct verdict: the pattern constrains `valid` and leaves the other
/// fields free.
#[test]
fn detector_flags_a_constant_valid_payment_receipt() -> Result<(), String> {
    let src = "impl PaymentVerifier for Lenient {
        fn verify(&self, _receipt: &PaymentReceipt)
            -> impl Future<Output = Result<VerificationResult, PaymentError>> + Send {
            let valid = true;
            async move {
                Ok(VerificationResult {
                    valid,
                    adapter_id: String::new(),
                    verified_amount: Amount::ZERO,
                    verified_currency: CurrencyCode::USD,
                    verification_timestamp: 0,
                })
            }
        }
    }";
    assert_eq!(fixture_findings(src)?, 1);
    Ok(())
}

/// A trait default is a body every impl that omits the method runs.
#[test]
fn detector_flags_a_trait_default_that_returns_success() -> Result<(), String> {
    let src = "pub trait DidMethod {
        fn initialize_sequence(&self, _did: &str)
            -> impl Future<Output = Result<(), IdentityError>> + Send { async { Ok(()) } }
    }";
    assert_eq!(fixture_findings(src)?, 1);
    Ok(())
}

#[test]
fn detector_flags_a_parameter_bound_to_the_wildcard() -> Result<(), String> {
    let src = "impl Storage for SqliteStorage {
        fn store(&self, key: &str, _v: &[u8]) -> Result<(), StorageError> { let _ = key; Ok(()) }
    }";
    assert_eq!(fixture_findings(src)?, 1);
    Ok(())
}

#[test]
fn detector_flags_a_success_behind_a_log_line() -> Result<(), String> {
    let src = "impl Storage for SqliteStorage {
        fn store(&self, _k: &str, _v: &[u8]) -> Result<(), StorageError> {
            tracing::debug!(\"skip\");
            Ok(())
        }
    }";
    assert_eq!(fixture_findings(src)?, 1);
    Ok(())
}

#[test]
fn detector_flags_a_parameter_read_only_by_a_log_line() -> Result<(), String> {
    let src = "impl Storage for SqliteStorage {
        fn store(&self, key: &str, _v: &[u8]) -> Result<(), StorageError> {
            tracing::debug!(%key, \"store\");
            Ok(())
        }
    }";
    assert_eq!(fixture_findings(src)?, 1);
    Ok(())
}

#[test]
fn detector_flags_a_parameter_assigned_to_the_wildcard() -> Result<(), String> {
    let src = "impl Storage for SqliteStorage {
        fn store(&self, key: &str, _v: &[u8]) -> Result<(), StorageError> { _ = key; Ok(()) }
    }";
    assert_eq!(fixture_findings(src)?, 1);
    Ok(())
}

#[test]
fn detector_flags_a_dropped_parameter() -> Result<(), String> {
    let src = "impl Storage for SqliteStorage {
        fn store(&self, key: &str, _v: &[u8]) -> Result<(), StorageError> { drop(key); Ok(()) }
    }";
    assert_eq!(fixture_findings(src)?, 1);
    Ok(())
}

#[test]
fn detector_flags_a_parameter_bound_to_an_underscore_local() -> Result<(), String> {
    let src = "impl Storage for SqliteStorage {
        fn store(&self, key: &str, _v: &[u8]) -> Result<(), StorageError> { let _x = key; Ok(()) }
    }";
    assert_eq!(fixture_findings(src)?, 1);
    Ok(())
}

#[test]
fn detector_flags_a_receiver_bound_to_an_underscore_local() -> Result<(), String> {
    let src = "impl Storage for Vault {
        fn store(&self, _k: &str, _v: &[u8]) -> Result<(), StorageError> {
            let _backend = &self.inner;
            Ok(())
        }
    }";
    assert_eq!(fixture_findings(src)?, 1);
    Ok(())
}

#[test]
fn detector_flags_a_receiver_read_only_by_a_discarded_format() -> Result<(), String> {
    let src = "impl Storage for Vault {
        fn store(&self, _k: &str, _v: &[u8]) -> Result<(), StorageError> {
            let _label = format!(\"{}\", self.name);
            Ok(())
        }
    }";
    assert_eq!(fixture_findings(src)?, 1);
    Ok(())
}

/// `Self` in the signature is not a read; only the body is searched.
#[test]
fn detector_flags_constant_success_with_self_in_the_signature() -> Result<(), String> {
    let src = "impl RecoveryHandleStore for Lenient {
        fn write_entry(&self, _c: &CredentialId, _e: &StoreEntry)
            -> impl Future<Output = Result<(), Self::WriteFailure>> + MaybeSend { async { Ok(()) } }
    }";
    assert_eq!(fixture_findings(src)?, 1);
    Ok(())
}

/// A nonce tracker whose two methods answer `Ok(())` and read neither the
/// nonce nor their own state checks and records nothing (spec 07 §7.2.1 step
/// 9): both methods are findings.
#[test]
fn nonce_tracker_that_reads_nothing_is_flagged() -> Result<(), String> {
    let src = "impl NonceTracker for X {
        fn check_replay(&self, _: &str, _: u64) -> Result<(), UcanError> { Ok(()) }
        fn record(&mut self, _: &str, _: u64) -> Result<(), UcanError> { Ok(()) }
    }";
    assert_eq!(fixture_findings(src)?, 2);
    Ok(())
}

/// A parameter's name used as a field name is not a read of the parameter.
#[test]
fn detector_flags_a_parameter_name_used_only_as_a_field_name() -> Result<(), String> {
    let src = "impl Storage for Lenient {
        fn get(&self, did: &str) -> Result<Option<Record>, StorageError> {
            Ok(Some(Record { did: Default::default() }))
        }
    }";
    assert_eq!(fixture_findings(src)?, 1);
    Ok(())
}

// ---------------------------------------------------------------------------
// Detector fixtures that must pass
// ---------------------------------------------------------------------------

#[test]
fn detector_passes_a_method_that_reads_self() -> Result<(), String> {
    let src = "impl Storage for Vault {
        fn store(&self, _k: &str, _v: &[u8]) -> Result<(), StorageError> {
            self.inner.flush();
            Ok(())
        }
    }";
    assert_eq!(fixture_findings(src)?, 0);
    Ok(())
}

/// `NoOpRelayQuerier::query`'s shape: honest absence (ADR-062 §Decision 5).
#[test]
fn detector_passes_the_absent_state() -> Result<(), String> {
    let src = "impl MultiRelayQuerier for Nothing {
        fn query(&self, _did: &str, _urls: &[String])
            -> impl Future<Output = Result<Option<RelayRecord>, IdentityError>> + Send {
            async { Ok(None) }
        }
    }";
    assert_eq!(fixture_findings(src)?, 0);
    Ok(())
}

#[test]
fn detector_passes_a_typed_error() -> Result<(), String> {
    let src = "impl KeyCustody for Unavailable {
        async fn sign(&self, _key: &KeyHandle, _data: &[u8]) -> Result<Signature, PlatformError> {
            Err(PlatformError::CustodyUnavailable)
        }
    }";
    assert_eq!(fixture_findings(src)?, 0);
    Ok(())
}

#[test]
fn detector_passes_a_method_that_awaits_a_backend() -> Result<(), String> {
    let src = "impl BlobStorage for Store {
        async fn purge_expired(&self) -> Result<usize, StorageError> {
            let purged = backend_purge().await;
            Ok(purged)
        }
    }";
    assert_eq!(fixture_findings(src)?, 0);
    Ok(())
}

/// `generate_ephemeral_ed25519_seed`'s shape: it reads neither `self` nor a
/// parameter, and draws its answer from the operating system.
#[test]
fn detector_passes_a_method_that_draws_from_os_rng() -> Result<(), String> {
    let src = "impl KeyCustody for FileKeyCustody {
        fn generate_ephemeral_ed25519_seed(&self)
            -> impl Future<Output = Result<Zeroizing<[u8; 32]>, PlatformError>> + Send {
            async move {
                let mut seed = Zeroizing::new([0u8; 32]);
                rand::rngs::OsRng.fill_bytes(seed.as_mut());
                Ok(seed)
            }
        }
    }";
    assert_eq!(fixture_findings(src)?, 0);
    Ok(())
}

#[test]
fn detector_passes_a_method_that_reads_self_inside_a_macro() -> Result<(), String> {
    let src = "impl Storage for Vault {
        fn store(&self, _k: &str, _v: &[u8]) -> Result<(), StorageError> {
            assert!(self.open);
            Ok(())
        }
    }";
    assert_eq!(fixture_findings(src)?, 0);
    Ok(())
}

/// A constant refusal is not the accepting answer.
#[test]
fn detector_passes_a_constant_attestation_refusal() -> Result<(), String> {
    let src = "impl DeviceAttestation for Declined {
        fn verify(&self, _token: &DeviceAttestationToken)
            -> impl Future<Output = Result<bool, PlatformError>> + Send { async { Ok(false) } }
    }";
    assert_eq!(fixture_findings(src)?, 0);
    Ok(())
}

#[test]
fn detector_passes_a_constant_revoked_answer() -> Result<(), String> {
    let src = "impl RevocationChecker for Strict {
        fn is_revoked(&self, _token_cid: &str) -> bool { true }
    }";
    assert_eq!(fixture_findings(src)?, 0);
    Ok(())
}

#[test]
fn detector_passes_a_constant_invalid_payment_receipt() -> Result<(), String> {
    let src = "impl PaymentVerifier for Strict {
        fn verify(&self, _receipt: &PaymentReceipt)
            -> impl Future<Output = Result<VerificationResult, PaymentError>> + Send {
            async move { Ok(VerificationResult { valid: false, verification_timestamp: 0 }) }
        }
    }";
    assert_eq!(fixture_findings(src)?, 0);
    Ok(())
}

/// A custody backend's declaration of its own kind is fixed by its type.
#[test]
fn detector_passes_a_constant_custody_declaration() -> Result<(), String> {
    let src = "impl KeyCustody for FileKeyCustody {
        fn custody_type(&self, _key: &KeyHandle) -> CustodyType { CustodyType::Software }
    }";
    assert_eq!(fixture_findings(src)?, 0);
    Ok(())
}

#[test]
fn detector_passes_a_trait_default_that_refuses() -> Result<(), String> {
    let src = "pub trait KeyCustody {
        fn import_ed25519_signing_key(&self, _seed: &Zeroizing<[u8; 32]>)
            -> impl Future<Output = Result<KeyHandle, PlatformError>> + Send {
            async { Err(PlatformError::Unsupported(\"no import\")) }
        }
    }";
    assert_eq!(fixture_findings(src)?, 0);
    Ok(())
}

#[test]
fn detector_passes_a_parameter_handed_to_a_call_on_self() -> Result<(), String> {
    let src = "impl Storage for SqliteStorage {
        fn store(&self, key: &str, _v: &[u8]) -> Result<(), StorageError> {
            self.backend.put(key);
            Ok(())
        }
    }";
    assert_eq!(fixture_findings(src)?, 0);
    Ok(())
}

/// A parameter renamed by a `let` and returned is read, and the body is
/// otherwise inert, so only conjunct 1 refuses it.
#[test]
fn detector_passes_a_parameter_returned_through_a_local() -> Result<(), String> {
    let src = "impl Storage for Echo {
        fn get(&self, key: &str) -> Result<Option<&str>, StorageError> { let x = key; Ok(Some(x)) }
    }";
    assert_eq!(fixture_findings(src)?, 0);
    Ok(())
}

/// A `?` can report failure, and the body is otherwise inert, so only
/// conjunct 3 refuses it.
#[test]
fn detector_passes_a_question_mark_beside_an_inert_body() -> Result<(), String> {
    let src = "impl Storage for Gated {
        fn store(&self, _k: &str, _v: &[u8]) -> Result<(), StorageError> { READY?; Ok(()) }
    }";
    assert_eq!(fixture_findings(src)?, 0);
    Ok(())
}

#[test]
fn detector_passes_a_body_that_reads_the_self_type() -> Result<(), String> {
    let src = "impl Storage for Fixed {
        fn get(&self, _key: &str) -> Result<Option<Vec<u8>>, StorageError> { Ok(Self::STORED) }
    }";
    assert_eq!(fixture_findings(src)?, 0);
    Ok(())
}

/// A `testing`-gated arm is the shipped-feature-graph gate's to prove absent;
/// the predicate still runs on it.
#[test]
fn detector_passes_a_testing_gated_impl_and_records_its_gating() -> Result<(), String> {
    let scan = scan_fixture(&format!(
        "#[cfg(feature = \"testing\")] mod fakes {{ {SECURE_VAULT} }}"
    ))?;
    let gatings: Vec<Gating> = scan.findings.iter().map(|f| f.gating).collect();
    assert_eq!(gatings, vec![Gating::TestingGated]);
    let gatings: Vec<Gating> = scan.impls.iter().map(|r| r.gating).collect();
    assert_eq!(gatings, vec![Gating::TestingGated]);
    Ok(())
}

#[test]
fn detector_passes_and_skips_a_test_only_impl() -> Result<(), String> {
    let scan = scan_fixture(&format!("#[cfg(test)] mod tests {{ {SECURE_VAULT} }}"))?;
    assert_eq!(scan.findings.len(), 0);
    assert!(scan.impls.is_empty(), "a cfg(test) impl is not recorded");
    Ok(())
}

#[test]
fn detector_passes_and_skips_an_unregistered_trait() -> Result<(), String> {
    let src = "impl SignedRecord for SecureVault {
        fn store(&self, _k: &str, _v: &[u8]) -> Result<(), StorageError> { Ok(()) }
    }";
    let scan = scan_fixture(src)?;
    assert_eq!(scan.findings.len(), 0);
    assert!(
        scan.impls.is_empty(),
        "an unregistered trait's impl is not recorded"
    );
    Ok(())
}

/// The table is closed: a definition's method without an answer is reported.
#[test]
fn answer_table_reports_a_declared_method_it_does_not_list() -> Result<(), String> {
    let scan = scan_fixture("pub trait Storage { fn teleport(&self) -> bool; }")?;
    let (unlisted, _) = answer_table_differences(&scan.traits_defined, &Registry::load()?);
    assert_eq!(unlisted, vec!["Storage::teleport".to_owned()]);
    Ok(())
}

#[test]
fn every_accepting_answer_parses() -> Result<(), String> {
    Registry::load().map(drop)
}

#[test]
fn impl_record_lists_the_methods_the_impl_defines() -> Result<(), String> {
    let scan = scan_fixture(
        "impl Storage for Vault {
            fn store(&self, k: &str, v: &[u8]) -> Result<(), E> { self.put(k, v) }
            fn delete(&self, k: &str) -> Result<(), E> { self.remove(k) }
        }",
    )?;
    let methods: Vec<&Vec<String>> = scan.impls.iter().map(|r| &r.methods).collect();
    assert_eq!(
        methods,
        vec![&vec!["delete".to_owned(), "store".to_owned()]]
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Walk fixtures: regions the walk cannot parse
// ---------------------------------------------------------------------------

#[test]
fn walk_records_a_production_macro_definition_holding_a_registered_impl() -> Result<(), String> {
    let src = "macro_rules! fake_store {
        () => {
            impl Storage for Fake {
                fn store(&self, _k: &str, _v: &[u8]) -> Result<(), E> { Ok(()) }
            }
        };
    }
    fake_store!();";
    let scan = scan_fixture(src)?;
    let names: Vec<&str> = scan
        .impl_macros
        .iter()
        .map(|m| m.invocation.as_str())
        .collect();
    assert_eq!(names, vec!["fake_store"]);
    let invocations = impl_macro_invocations(scan.impl_macros.iter(), scan.invocations.iter());
    let texts: Vec<&str> = invocations.iter().map(|r| r.invocation.as_str()).collect();
    assert_eq!(texts, vec!["fake_store!()"]);
    Ok(())
}

/// A trait passed to a `macro_rules!` as a metavariable: the definition and
/// the invocation are both records, so the emitted impl is classified.
#[test]
fn walk_records_a_macro_that_takes_the_trait_as_a_metavariable() -> Result<(), String> {
    let src = "macro_rules! imp {
        ($t:path) => {
            impl $t for Fake {
                fn store(&self, _k: &str, _v: &[u8]) -> Result<(), StorageError> { Ok(()) }
            }
        };
    }
    imp!(Storage);";
    let scan = scan_fixture(src)?;
    let names: Vec<&str> = scan
        .impl_macros
        .iter()
        .map(|m| m.invocation.as_str())
        .collect();
    assert_eq!(names, vec!["imp"]);
    let invocations = impl_macro_invocations(scan.impl_macros.iter(), scan.invocations.iter());
    let texts: Vec<&str> = invocations.iter().map(|r| r.invocation.as_str()).collect();
    assert_eq!(texts, vec!["imp!(Storage)"]);
    Ok(())
}

#[test]
fn walk_does_not_record_a_macro_emitting_only_an_unregistered_impl() -> Result<(), String> {
    let src = "macro_rules! outcome {
        ($ty:ty) => { impl HostOutcome for $ty { type Value = (); } };
    }
    outcome!(Reply);";
    let scan = scan_fixture(src)?;
    assert_eq!(scan.impl_macros, [] as [UnparsedRegion; 0]);
    Ok(())
}

#[test]
fn walk_fails_on_a_production_macro_invocation_holding_a_registered_impl() {
    let src = "fake_store! { impl<T> crate::Storage for Fake<T> {} }";
    assert!(scan_fixture(src).is_err());
}

#[test]
fn walk_passes_a_test_only_macro_holding_a_registered_impl() -> Result<(), String> {
    let scan = scan_fixture(
        "#[cfg(test)] mod tests { macro_rules! fake_store { () => { impl Storage for Fake {} }; } }",
    )?;
    assert_eq!(scan.impl_macros, [] as [UnparsedRegion; 0]);
    Ok(())
}

#[test]
fn walk_passes_a_production_macro_holding_no_registered_impl() -> Result<(), String> {
    let src = "macro_rules! helpers {
        () => {
            impl Fake { fn store(&self) {} }
            fn open() -> impl Storage { Fake }
            impl Display for Fake {}
        };
    }";
    let scan = scan_fixture(src)?;
    assert_eq!(scan.impl_macros, [] as [UnparsedRegion; 0]);
    Ok(())
}

#[test]
fn walk_records_a_generated_include_as_unparsed() -> Result<(), String> {
    let scan = scan_fixture("include!(concat!(env!(\"OUT_DIR\"), \"/generated.rs\"));")?;
    let files: Vec<&str> = scan.unparsed.iter().map(|r| r.file.as_str()).collect();
    assert_eq!(files, vec!["fixture.rs"]);
    assert_eq!(scan.impls, [] as [ImplRecord; 0]);
    Ok(())
}

#[test]
fn walk_records_a_scaffolding_include_as_unparsed() -> Result<(), String> {
    let scan = scan_fixture("uniffi::include_scaffolding!(\"scp\");")?;
    let invocations: Vec<&str> = scan
        .unparsed
        .iter()
        .map(|r| r.invocation.as_str())
        .collect();
    assert_eq!(invocations, vec!["uniffi::include_scaffolding!(\"scp\")"]);
    Ok(())
}

/// Writes `included` beside fixture source that includes it, in a fresh
/// directory that is the fixture's repository root, and scans the fixture.
fn scan_with_included_file(name: &str, included: &str, src: &str) -> Result<FileScan, String> {
    let dir = std::env::temp_dir().join(format!(
        "capability-nullifiers-{name}-{}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir)
        .map_err(|err| format!("cannot create {}: {err}", dir.display()))?;
    let scanned = std::fs::write(dir.join("included.rs"), included)
        .map_err(|err| format!("cannot write the included file: {err}"))
        .and_then(|()| {
            dir.canonicalize()
                .map_err(|err| format!("cannot resolve {}: {err}", dir.display()))
        })
        .and_then(|root| scan_fixture_in(src, &root));
    std::fs::remove_dir_all(&dir)
        .map_err(|err| format!("cannot remove {}: {err}", dir.display()))?;
    scanned
}

#[test]
fn walk_reads_an_included_file_as_part_of_its_module() -> Result<(), String> {
    let scan = scan_with_included_file("include", SECURE_VAULT, "include!(\"included.rs\");")?;
    assert!(
        scan.unparsed.is_empty(),
        "a literal include inside the root is read"
    );
    let files: Vec<&str> = scan.impls.iter().map(|r| r.file.as_str()).collect();
    assert_eq!(files, vec!["included.rs"]);
    let findings: Vec<&str> = scan.findings.iter().map(|f| f.file.as_str()).collect();
    assert_eq!(findings, vec!["included.rs"]);
    Ok(())
}

#[test]
fn walk_fails_on_an_included_file_that_includes_itself() {
    let outcome = scan_with_included_file(
        "include-cycle",
        "include!(\"included.rs\");",
        "include!(\"included.rs\");",
    );
    assert!(outcome.is_err());
}

// ---------------------------------------------------------------------------
// Walk fixtures: hand-written impls at any depth
// ---------------------------------------------------------------------------

/// A constant-success `Storage` impl, for the depth fixtures to nest.
const FAKE_STORE: &str = "impl Storage for Fake {
    fn store(&self, _k: &str, _v: &[u8]) -> Result<(), StorageError> { Ok(()) }
}";

/// The production impl records and production findings a fixture yields.
fn records_and_findings(src: &str) -> Result<(usize, usize), String> {
    let scan = scan_fixture(src)?;
    let records = scan
        .impls
        .iter()
        .filter(|r| r.gating == Gating::Production)
        .count();
    let findings = scan
        .findings
        .iter()
        .filter(|f| f.gating == Gating::Production)
        .count();
    Ok((records, findings))
}

#[test]
fn walk_records_and_flags_an_impl_in_a_nested_block() -> Result<(), String> {
    let src = format!("pub fn open() {{ {{ struct Fake; {FAKE_STORE} }} }}");
    assert_eq!(records_and_findings(&src)?, (1, 1));
    Ok(())
}

#[test]
fn walk_records_and_flags_an_impl_in_a_let_initializer() -> Result<(), String> {
    let src = format!("pub fn open() {{ let _store = {{ {FAKE_STORE} Fake }}; }}");
    assert_eq!(records_and_findings(&src)?, (1, 1));
    Ok(())
}

#[test]
fn walk_records_and_flags_an_impl_in_a_closure() -> Result<(), String> {
    let src = format!("pub fn open() {{ let make = || {{ {FAKE_STORE} }}; make(); }}");
    assert_eq!(records_and_findings(&src)?, (1, 1));
    Ok(())
}

#[test]
fn walk_records_and_flags_an_impl_in_an_inherent_impl_method_body() -> Result<(), String> {
    let src = format!("impl Helper {{ fn open(&self) {{ {FAKE_STORE} }} }}");
    assert_eq!(records_and_findings(&src)?, (1, 1));
    Ok(())
}

#[test]
fn walk_skips_an_impl_under_a_test_only_statement() -> Result<(), String> {
    let src = format!("pub fn open() {{ #[cfg(test)] {{ {FAKE_STORE} }} }}");
    assert_eq!(records_and_findings(&src)?, (0, 0));
    Ok(())
}

/// A foreign trait that shares a registered trait's last segment is not filed
/// under it.
#[test]
fn walk_does_not_file_a_foreign_same_named_trait() -> Result<(), String> {
    let src = "use openmls_traits::storage::StorageProvider;
    impl StorageProvider<1> for MlsStore {
        fn write_key(&self) -> Result<(), E> { Ok(()) }
    }
    impl openmls_traits::Storage for Other {
        fn store(&self, _k: &str, _v: &[u8]) -> Result<(), E> { Ok(()) }
    }";
    assert_eq!(records_and_findings(src)?, (0, 0));
    Ok(())
}

/// The scope of a package that defines its own `StorageProvider`, as the
/// `openmls_traits` copy does, and of the package the registry attributes
/// SCP's `StorageProvider` to.
fn storage_provider_scopes() -> (CrateScope, CrateScope) {
    (
        CrateScope {
            name: "openmls_traits".to_owned(),
            shadowed: BTreeSet::from(["StorageProvider".to_owned()]),
        },
        CrateScope {
            name: "scp-ffi-uniffi".to_owned(),
            shadowed: BTreeSet::new(),
        },
    )
}

/// A same-named trait another package defines is not merged into the
/// registered one: its definition adds no method to the registered trait, and
/// a local impl of it is not filed. The same source in the registered
/// package is merged and filed, so the identity, not the source, decides.
#[test]
fn walk_does_not_merge_a_same_named_trait_of_another_package() -> Result<(), String> {
    let src = "pub trait StorageProvider<const V: u16> {
        fn append_own_leaf_node(&self) -> Result<(), E>;
    }
    impl StorageProvider<1> for MlsStore {
        fn append_own_leaf_node(&self) -> Result<(), E> { Ok(()) }
    }
    impl crate::StorageProvider<1> for Other {
        fn append_own_leaf_node(&self) -> Result<(), E> { Ok(()) }
    }";
    let (copy, scp) = storage_provider_scopes();
    let scanned = scan_fixture_as(src, copy)?;
    assert!(
        scanned.traits_defined.is_empty(),
        "{:?}",
        scanned.traits_defined
    );
    assert!(scanned.impls.is_empty(), "{:?}", scanned.impls);
    assert!(scanned.findings.is_empty());
    let merged = scan_fixture_as(src, scp)?;
    assert_eq!(
        merged.traits_defined.get("StorageProvider"),
        Some(&BTreeSet::from(["append_own_leaf_node".to_owned()]))
    );
    assert_eq!(merged.impls.len(), 2);
    Ok(())
}

/// A no-op impl of SCP's `StorageProvider`, imported by path, is filed and
/// flagged even in a package that defines a same-named trait of its own.
#[test]
fn walk_flags_a_no_op_impl_of_the_registered_trait_beside_a_same_named_one() -> Result<(), String> {
    let src = "use scp_ffi_uniffi::StorageProvider;
    impl StorageProvider for Fake {
        fn set(&self, _key: String, _value: Vec<u8>) -> Result<(), ScpError> { Ok(()) }
    }";
    let (copy, _) = storage_provider_scopes();
    let scanned = scan_fixture_as(src, copy)?;
    let traits: Vec<&str> = scanned
        .impls
        .iter()
        .map(|r| r.trait_name.as_str())
        .collect();
    assert_eq!(traits, vec!["StorageProvider"]);
    assert_eq!(scanned.findings.len(), 1);
    Ok(())
}

/// A package directory in a fresh temporary directory holding `files`, each
/// a path relative to it and its source, and the `lib.rs` path of its root.
fn package_dir(files: &[(&str, &str)]) -> Result<(tempfile::TempDir, PathBuf), String> {
    let dir = tempfile::tempdir().map_err(|err| format!("cannot make a directory: {err}"))?;
    let src = dir.path().join("src");
    for (path, source) in files {
        let at = src.join(path);
        if let Some(parent) = at.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|err| format!("cannot make {}: {err}", parent.display()))?;
        }
        std::fs::write(&at, source)
            .map_err(|err| format!("cannot write {}: {err}", at.display()))?;
    }
    let root = src.join("lib.rs");
    Ok((dir, root))
}

/// A workspace package that defines a trait named as a registered trait it
/// is not listed for is reported, even in a file no module declares; the same
/// definition in a package outside the workspace, as the carried
/// `openmls_traits` is, is not.
#[test]
fn a_workspace_package_redefining_a_registered_trait_is_reported() -> Result<(), String> {
    let (_dir, root) = package_dir(&[
        ("lib.rs", "pub fn open() {}"),
        (
            "custody/extra.rs",
            "pub trait KeyCustody { fn sign(&self); }",
        ),
    ])?;
    let registry = Registry::load()?;
    let roots = vec![
        ("scp-new".to_owned(), root.clone()),
        ("openmls_traits".to_owned(), root),
    ];
    let scopes = crate_scopes(&roots, &registry, &mut ParsedFiles::new())?;
    let members = BTreeSet::from(["scp-new".to_owned(), "scp-platform".to_owned()]);
    assert_eq!(
        redefined_in_workspace(&scopes, &members),
        vec!["KeyCustody in scp-new".to_owned()]
    );
    Ok(())
}

/// A `.rs` file under a package that `syn` cannot parse fails the scope
/// read, whether or not a module declares it.
#[test]
fn an_unparsable_file_under_a_package_fails_the_check() -> Result<(), String> {
    let (_dir, root) = package_dir(&[
        ("lib.rs", "pub fn open() {}"),
        ("fixtures/broken.rs", "pub fn open( {"),
    ])?;
    let registry = Registry::load()?;
    let refused = crate_scopes(
        &[("scp-new".to_owned(), root)],
        &registry,
        &mut ParsedFiles::new(),
    );
    assert!(
        refused
            .as_ref()
            .is_err_and(|err| err.contains("syn cannot parse") && err.contains("broken.rs")),
        "{refused:?}"
    );
    Ok(())
}

/// A registered trait imported under another name is still matched.
#[test]
fn walk_matches_a_registered_trait_imported_under_another_name() -> Result<(), String> {
    let src = format!(
        "use scp_platform::traits::Storage as Store;
        {}",
        FAKE_STORE.replacen("impl Storage", "impl Store", 1)
    );
    let scan = scan_fixture(&src)?;
    let traits: Vec<&str> = scan.impls.iter().map(|r| r.trait_name.as_str()).collect();
    assert_eq!(traits, vec!["Storage"]);
    assert_eq!(scan.findings.len(), 1);
    Ok(())
}

// ---------------------------------------------------------------------------
// Detector fixtures: code a production build compiles out, and `Self`
// ---------------------------------------------------------------------------

#[test]
fn detector_flags_a_read_that_only_a_test_build_compiles() -> Result<(), String> {
    let src = "impl Storage for SqliteStorage {
        fn store(&self, key: &str, value: &[u8]) -> Result<(), StorageError> {
            #[cfg(test)]
            self.backend.put(key, value)?;
            Ok(())
        }
    }";
    assert_eq!(fixture_findings(src)?, 1);
    Ok(())
}

#[test]
fn detector_flags_a_read_inside_a_debug_assertion() -> Result<(), String> {
    let src = "impl Storage for SqliteStorage {
        fn store(&self, key: &str, _v: &[u8]) -> Result<(), StorageError> {
            debug_assert!(!key.is_empty());
            Ok(())
        }
    }";
    assert_eq!(fixture_findings(src)?, 1);
    Ok(())
}

/// `syn` files the attribute of `#[cfg(test)] x = …;` on `x`, and the
/// statement is still compiled out.
#[test]
fn detector_flags_an_assignment_that_only_a_test_build_compiles() -> Result<(), String> {
    let src = "impl Storage for SqliteStorage {
        fn store(&self, key: &str, _v: &[u8]) -> Result<(), StorageError> {
            #[cfg(test)]
            _ = self.backend.put(key);
            Ok(())
        }
    }";
    assert_eq!(fixture_findings(src)?, 1);
    Ok(())
}

/// A read every production build compiles stays a read.
#[test]
fn detector_passes_a_read_under_a_cfg_every_production_build_sets() -> Result<(), String> {
    let src = "impl Storage for SqliteStorage {
        fn store(&self, key: &str, value: &[u8]) -> Result<(), StorageError> {
            #[cfg(not(test))]
            self.backend.put(key, value)?;
            Ok(())
        }
    }";
    assert_eq!(fixture_findings(src)?, 0);
    Ok(())
}

/// `Self` in a type is not a read of the value.
#[test]
fn detector_flags_constant_success_with_self_in_a_turbofish() -> Result<(), String> {
    let src = "impl RecoveryHandleStore for Lenient {
        fn write_entry(&self, _c: &CredentialId, _e: &StoreEntry)
            -> impl Future<Output = Result<(), Self::WriteFailure>> + MaybeSend {
            async { Ok::<(), Self::WriteFailure>(()) }
        }
    }";
    assert_eq!(fixture_findings(src)?, 1);
    Ok(())
}

/// A crate's own `event!` reached through a crate path can do work, so its
/// tokens are reads.
#[test]
fn detector_passes_a_crate_macro_that_shares_a_logging_name() -> Result<(), String> {
    let src = "impl Storage for Metered {
        fn store(&self, _k: &str, _v: &[u8]) -> Result<(), StorageError> {
            crate::metrics::event!(self.counter);
            Ok(())
        }
    }";
    assert_eq!(fixture_findings(src)?, 0);
    Ok(())
}

#[test]
fn detector_flags_a_success_behind_a_log_crate_line() -> Result<(), String> {
    let src = "impl Storage for SqliteStorage {
        fn store(&self, key: &str, _v: &[u8]) -> Result<(), StorageError> {
            log::warn!(\"{}\", key);
            Ok(())
        }
    }";
    assert_eq!(fixture_findings(src)?, 1);
    Ok(())
}

#[test]
fn cfg_evaluator_tries_every_assignment_of_the_free_atoms() -> Result<(), String> {
    let cases: &[(&str, Gating)] = &[
        ("test", Gating::TestOnly),
        ("feature = \"testing\"", Gating::TestingGated),
        ("any(test, feature = \"testing\")", Gating::TestingGated),
        ("all(test, feature = \"testing\")", Gating::TestOnly),
        ("all(test, unix)", Gating::TestOnly),
        ("not(test)", Gating::Production),
        ("not(feature = \"testing\")", Gating::Production),
        ("not(target_arch = \"wasm32\")", Gating::Production),
        ("all(unix, not(windows))", Gating::Production),
        ("all(unix, not(unix))", Gating::TestOnly),
        (
            "all(feature = \"testing\", not(unix), unix)",
            Gating::TestOnly,
        ),
        (
            "any(feature = \"testing\", feature = \"sqlite\")",
            Gating::Production,
        ),
        (
            "all(feature = \"testing\", feature = \"sqlite\")",
            Gating::TestingGated,
        ),
    ];
    for (predicate, expected) in cases {
        let attrs = syn::parse_file(&format!("#[cfg({predicate})] struct S;"))
            .map_err(|err| format!("cfg({predicate}) does not parse: {err}"))?
            .items;
        let gating = match attrs.first() {
            Some(syn::Item::Struct(s)) => attrs_gating(&s.attrs),
            _ => return Err(format!("cfg({predicate}) fixture holds no struct")),
        };
        assert_eq!(gating, *expected, "cfg({predicate}) evaluated wrongly");
    }
    Ok(())
}

#[test]
fn type_renderer_cuts_paths_and_keeps_generics() -> Result<(), String> {
    let cases: &[(&str, &str)] = &[
        ("crate::sqlite::SqliteStorage", "SqliteStorage"),
        ("std::sync::Arc<T>", "Arc<T>"),
        ("Arc<dyn crate::Storage + Send>", "Arc<dyn Storage + Send>"),
        ("&'a mut Foo<'a, u8>", "&'a mut Foo<'a, u8>"),
        (
            "Box<dyn Fn(u8) -> Result<(), E>>",
            "Box<dyn Fn(u8) -> Result<(), E>>",
        ),
    ];
    for (written, rendered) in cases {
        let ty: syn::Type =
            syn::parse_str(written).map_err(|err| format!("{written} does not parse: {err}"))?;
        assert_eq!(render_type(&ty), *rendered, "rendering of {written}");
    }
    Ok(())
}

// ===========================================================================
// Step 4: the impl-inventory ratchet
// ===========================================================================
//
// The ratchet freezes, by identity and never by count, every production and
// `testing`-gated impl of a registered trait with the methods it defines, the
// registry, every production position the walk cannot read (an `include!`, an
// impl-emitting `macro_rules!`, an invocation of one), and four lists: the
// three that admit code to a shipped path (`scripts/pure-helpers-allowlist.txt`
// and the shipped-feature-graph gate's permitted features and permitted
// crates) and the workspace's procedural-macro crates, whose output the walk
// does not read. An allowlist entry is where a camouflaging change would put
// itself, so growth in any of them moves this baseline as a second visible
// enforcement-file diff. Keying on identity is what makes deleting one impl and
// adding another in the same commit fail, the reason
// `ratchet/block-in-place-count.json` moved from per-crate counts to per-file
// entries. No field records whether production code constructs the type: that
// is use-site name resolution, which the AST-gate lesson forbids.

/// The committed baseline.
const BASELINE: &str = "ratchet/capability-impl-inventory.json";

/// Set to any value, this variable makes the gate rewrite [`BASELINE`] from
/// the scan instead of comparing with it. The command is
/// `SCP_UPDATE_CAPABILITY_INVENTORY=1 cargo test -p scp-testing --features
/// testing --test capability_nullifiers --
/// capability_impl_inventory_matches_the_baseline --exact`.
///
/// What the rewrite decides: it copies the scan's records, and it carries a
/// classification and reason only to a record identical to a baseline record,
/// methods and count included. What a human decides: every other production
/// record is written `UNCLASSIFIED`, and every new unparsed include, impl
/// macro or impl-macro invocation is written with an empty reason or as
/// `UNCLASSIFIED`; the parser rejects both, so the rewrite fails until a human
/// reads the code and records the decision. A difference in the registry or
/// in a frozen list is a human decision too, so the rewrite writes nothing and
/// fails, and the human edits that list in the baseline.
const UPDATE_VARIABLE: &str = "SCP_UPDATE_CAPABILITY_INVENTORY";

/// The frozen lists, by the key the baseline files them under.
const FROZEN_LISTS: [&str; 4] = [
    "permitted_crates",
    "permitted_features",
    "proc_macro_crates",
    "pure_helpers_allowlist",
];

impl Gating {
    const fn label(self) -> &'static str {
        match self {
            Self::TestOnly => "test-only",
            Self::TestingGated => "testing-gated",
            Self::Production => "production",
        }
    }

    /// Parses a baseline record's gating. `test-only` impls are not recorded.
    fn from_label(label: &str) -> Result<Self, String> {
        match label {
            "production" => Ok(Self::Production),
            "testing-gated" => Ok(Self::TestingGated),
            other => Err(format!(
                "gating `{other}` is neither `production` nor `testing-gated`"
            )),
        }
    }
}

/// What a human decided a production impl is. A production nullifier has no
/// representable value, so it has no representable record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Classification {
    /// A backend that does the work the capability names.
    RealBackend,
    /// Loses state on restart and nullifies no security property
    /// (SCP-CAPSEL-8010).
    DurabilityOnly,
    /// Returns a typed error or the protocol's absent state, or no value can
    /// construct it.
    FailClosed,
}

impl Classification {
    fn parse(label: &str) -> Result<Self, String> {
        match label {
            "real-backend" => Ok(Self::RealBackend),
            "durability-only" => Ok(Self::DurabilityOnly),
            "fail-closed" => Ok(Self::FailClosed),
            "nullifier" => Err(
                "classification `nullifier` is not representable: SCP-CAPSEL-8012 forbids a \
                 nullifier arm on a production path, so fix the impl or gate it behind \
                 `feature = \"testing\"`"
                    .to_owned(),
            ),
            other => Err(format!(
                "classification `{other}` is not one of `real-backend`, `durability-only`, \
                 `fail-closed`"
            )),
        }
    }

    const fn label(self) -> &'static str {
        match self {
            Self::RealBackend => "real-backend",
            Self::DurabilityOnly => "durability-only",
            Self::FailClosed => "fail-closed",
        }
    }
}

/// The members the ratchet compares.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Inventory {
    /// Each impl identity and how many identical impls carry it.
    impls: BTreeMap<ImplRecord, u64>,
    /// The sorted registered trait names.
    registry: Vec<String>,
    /// Each frozen list, keyed as [`FROZEN_LISTS`] names it.
    frozen_lists: BTreeMap<String, Vec<String>>,
    /// Every production `include!` the walk cannot read.
    unparsed: BTreeSet<UnparsedRegion>,
    /// Every production `macro_rules!` that can emit a registered impl.
    impl_macros: BTreeSet<UnparsedRegion>,
    /// Every production invocation of such a macro.
    impl_macro_invocations: BTreeSet<UnparsedRegion>,
}

/// A classification and the reason a human gave for it.
type Decision = (Classification, String);

/// The parsed baseline: the inventory plus each human decision it records.
#[derive(Debug, Clone)]
struct Baseline {
    inventory: Inventory,
    classifications: BTreeMap<ImplKey, Decision>,
    unparsed_reasons: BTreeMap<UnparsedRegion, String>,
    impl_macro_reasons: BTreeMap<UnparsedRegion, String>,
    invocation_classifications: BTreeMap<UnparsedRegion, Decision>,
}

/// The decisions a rendering writes: each keyed by what it covers. A record
/// or region with no entry is written undecided.
struct Decisions<'a> {
    impls: BTreeMap<&'a ImplRecord, &'a Decision>,
    unparsed: &'a BTreeMap<UnparsedRegion, String>,
    impl_macros: &'a BTreeMap<UnparsedRegion, String>,
    invocations: &'a BTreeMap<UnparsedRegion, Decision>,
}

impl Baseline {
    /// The baseline's decisions as they apply to `inventory`: a production
    /// record keeps its classification only when the baseline holds the same
    /// record with the same count.
    fn decisions_for<'a>(&'a self, inventory: &'a Inventory) -> Decisions<'a> {
        let impls = inventory
            .impls
            .iter()
            .filter(|(record, count)| self.inventory.impls.get(*record) == Some(*count))
            .filter_map(|(record, _)| {
                self.classifications
                    .get(&record.key())
                    .map(|decision| (record, decision))
            })
            .collect();
        Decisions {
            impls,
            unparsed: &self.unparsed_reasons,
            impl_macros: &self.impl_macro_reasons,
            invocations: &self.invocation_classifications,
        }
    }
}

fn json_string(
    object: &serde_json::Map<String, serde_json::Value>,
    key: &str,
) -> Result<String, String> {
    object
        .get(key)
        .and_then(serde_json::Value::as_str)
        .map(ToOwned::to_owned)
        .ok_or_else(|| format!("missing or non-string `{key}`"))
}

fn json_string_array(value: Option<&serde_json::Value>, what: &str) -> Result<Vec<String>, String> {
    value
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| format!("`{what}` is missing or not an array"))?
        .iter()
        .map(|v| {
            v.as_str()
                .map(ToOwned::to_owned)
                .ok_or_else(|| format!("`{what}` holds a non-string entry"))
        })
        .collect()
}

/// A non-empty `reason`.
fn json_reason(
    object: &serde_json::Map<String, serde_json::Value>,
    what: &str,
) -> Result<String, String> {
    let reason = json_string(object, "reason").map_err(|e| format!("{what}: {e}"))?;
    if reason.trim().is_empty() {
        return Err(format!("{what}: `reason` is empty"));
    }
    Ok(reason)
}

/// A classification and a non-empty reason.
fn json_decision(
    object: &serde_json::Map<String, serde_json::Value>,
    what: &str,
) -> Result<Decision, String> {
    let label = json_string(object, "classification").map_err(|e| format!("{what}: {e}"))?;
    let class = Classification::parse(&label).map_err(|e| format!("{what}: {e}"))?;
    Ok((class, json_reason(object, what)?))
}

/// One baseline record: its identity, its count, and its classification.
type ParsedRecord = (ImplRecord, u64, Option<Decision>);

fn parse_record(value: &serde_json::Value) -> Result<ParsedRecord, String> {
    const KEYS: &[&str] = &[
        "classification",
        "file",
        "gating",
        "impl_count",
        "methods",
        "reason",
        "trait",
        "type",
    ];
    let object = value
        .as_object()
        .ok_or("an `impls` entry is not an object")?;
    if let Some(key) = object.keys().find(|k| !KEYS.contains(&k.as_str())) {
        return Err(format!("unknown record key `{key}`"));
    }
    let record = ImplRecord {
        file: json_string(object, "file")?,
        trait_name: json_string(object, "trait")?,
        type_name: json_string(object, "type")?,
        gating: Gating::from_label(&json_string(object, "gating")?)?,
        methods: json_string_array(object.get("methods"), "methods")?,
    };
    if record.methods.windows(2).any(|pair| pair[0] >= pair[1]) {
        return Err(format!("{record:?}: `methods` is not sorted and unique"));
    }
    let count = object
        .get("impl_count")
        .and_then(serde_json::Value::as_u64)
        .filter(|n| *n >= 1)
        .ok_or_else(|| format!("{record:?}: `impl_count` is not a positive integer"))?;
    let classification = match record.gating {
        Gating::Production => Some(json_decision(object, &format!("{record:?}"))?),
        _ if object.contains_key("classification") || object.contains_key("reason") => {
            return Err(format!(
                "{record:?}: a `testing`-gated record carries no classification; the \
                 shipped-feature-graph gate proves it absent"
            ));
        }
        _ => None,
    };
    Ok((record, count, classification))
}

/// Parses one region list (`unparsed_includes`, `impl_macros` or
/// `impl_macro_invocations`): each entry's `file`, its `text_key` text, and
/// what `decide` reads from the rest of the entry.
fn parse_regions<D>(
    value: Option<&serde_json::Value>,
    list: &str,
    text_key: &str,
    extra_keys: &[&str],
    decide: impl Fn(&serde_json::Map<String, serde_json::Value>, &str) -> Result<D, String>,
) -> Result<BTreeMap<UnparsedRegion, D>, String> {
    let entries = value
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| format!("`{list}` is missing or not an array"))?;
    let mut regions = BTreeMap::new();
    for entry in entries {
        let object = entry
            .as_object()
            .ok_or_else(|| format!("a `{list}` entry is not an object"))?;
        if let Some(key) = object.keys().find(|k| {
            !["file", text_key].contains(&k.as_str()) && !extra_keys.contains(&k.as_str())
        }) {
            return Err(format!("unknown `{list}` key `{key}`"));
        }
        let region = UnparsedRegion {
            file: json_string(object, "file")?,
            invocation: json_string(object, text_key)?,
        };
        let decision = decide(object, &format!("{list} {region:?}"))?;
        if regions.insert(region.clone(), decision).is_some() {
            return Err(format!("{region:?} appears twice in `{list}`"));
        }
    }
    Ok(regions)
}

/// Parses the baseline, rejecting an unknown key, a duplicate identity, an
/// unsorted registry, a missing or extra frozen list, a region with no reason,
/// and any classification a production record or invocation may not carry.
fn parse_baseline(json: &str) -> Result<Baseline, String> {
    const TOP_KEYS: &[&str] = &[
        "frozen_lists",
        "impl_macro_invocations",
        "impl_macros",
        "impls",
        "registry",
        "unparsed_includes",
    ];
    let value: serde_json::Value =
        serde_json::from_str(json).map_err(|err| format!("{BASELINE} is not JSON: {err}"))?;
    let top = value.as_object().ok_or("the baseline is not an object")?;
    if let Some(key) = top
        .keys()
        .find(|k| !k.starts_with('_') && !TOP_KEYS.contains(&k.as_str()))
    {
        return Err(format!("unknown baseline key `{key}`"));
    }
    let mut impls = BTreeMap::new();
    let mut classifications = BTreeMap::new();
    let records = top
        .get("impls")
        .and_then(serde_json::Value::as_array)
        .ok_or("`impls` is missing")?;
    for entry in records {
        let (record, count, classification) = parse_record(entry)?;
        if let Some(class) = classification
            && classifications
                .insert(record.key(), class.clone())
                .is_some_and(|previous| previous != class)
        {
            return Err(format!(
                "{record:?} shares its file, trait, type and gating with a record classified \
                 differently"
            ));
        }
        if impls.insert(record.clone(), count).is_some() {
            return Err(format!(
                "{record:?} appears twice; raise its `impl_count` instead"
            ));
        }
    }
    let registry = json_string_array(top.get("registry"), "registry")?;
    if registry.windows(2).any(|pair| pair[0] >= pair[1]) {
        return Err("`registry` is not sorted and unique".to_owned());
    }
    let lists = top
        .get("frozen_lists")
        .and_then(serde_json::Value::as_object)
        .ok_or("`frozen_lists` is missing")?;
    if lists.len() != FROZEN_LISTS.len() {
        return Err(format!("`frozen_lists` must hold exactly {FROZEN_LISTS:?}"));
    }
    let mut frozen_lists = BTreeMap::new();
    for name in FROZEN_LISTS {
        frozen_lists.insert(name.to_owned(), json_string_array(lists.get(name), name)?);
    }
    let unparsed_reasons = parse_regions(
        top.get("unparsed_includes"),
        "unparsed_includes",
        "macro",
        &["reason"],
        json_reason,
    )?;
    let impl_macro_reasons = parse_regions(
        top.get("impl_macros"),
        "impl_macros",
        "macro",
        &["reason"],
        json_reason,
    )?;
    let invocation_classifications = parse_regions(
        top.get("impl_macro_invocations"),
        "impl_macro_invocations",
        "invocation",
        &["classification", "reason"],
        json_decision,
    )?;
    Ok(Baseline {
        inventory: Inventory {
            impls,
            registry,
            frozen_lists,
            unparsed: unparsed_reasons.keys().cloned().collect(),
            impl_macros: impl_macro_reasons.keys().cloned().collect(),
            impl_macro_invocations: invocation_classifications.keys().cloned().collect(),
        },
        classifications,
        unparsed_reasons,
        impl_macro_reasons,
        invocation_classifications,
    })
}

/// The lines of `scripts/pure-helpers-allowlist.txt`, comments and blank lines
/// dropped.
fn pure_helpers_allowlist() -> Result<Vec<String>, String> {
    let path = workspace_root()?.join("scripts/pure-helpers-allowlist.txt");
    let text = std::fs::read_to_string(&path)
        .map_err(|err| format!("cannot read {}: {err}", path.display()))?;
    Ok(text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(ToOwned::to_owned)
        .collect())
}

/// The inventory the workspace holds now.
fn scanned_inventory(scan: &WorkspaceScan) -> Result<Inventory, String> {
    let mut impls = BTreeMap::new();
    for record in scan.impls() {
        *impls.entry(record.clone()).or_insert(0) += 1;
    }
    let mut frozen_lists = BTreeMap::new();
    frozen_lists.insert("permitted_crates".to_owned(), scan.permitted_crates.clone());
    frozen_lists.insert(
        "permitted_features".to_owned(),
        feature_graph_list("--print-permitted-features")?,
    );
    frozen_lists.insert(
        "proc_macro_crates".to_owned(),
        scan.proc_macro_crates.clone(),
    );
    frozen_lists.insert(
        "pure_helpers_allowlist".to_owned(),
        pure_helpers_allowlist()?,
    );
    Ok(Inventory {
        impls,
        registry: Registry::load()?.names().into_iter().collect(),
        frozen_lists,
        unparsed: scan.unparsed().cloned().collect(),
        impl_macros: scan.impl_macros().cloned().collect(),
        impl_macro_invocations: scan.impl_macro_invocations(),
    })
}

/// What the baseline's `_` keys say, which a rewrite keeps.
const BASELINE_COMMENT: &str = "G1 step 4, the capability-impl inventory. Every hand-written \
    impl of a registered capability trait in a shipped crate's source, written with a path the \
    walk resolves, is a record with its trait, type, gating and the methods it defines, and a \
    production record carries a classification and a reason that a reviewer reads; a change to \
    that set fails until someone classifies it. Outside that set the gate is an indicator, and \
    the gate file's header lists what the walk does not see. Each production include the walk \
    cannot read, each production macro_rules! that can emit a registered impl, each invocation \
    of one, and the workspace's procedural-macro crates are frozen records. The file also \
    freezes the trait registry and the three lists that admit code to a shipped path. The gate \
    is capability_impl_inventory_matches_the_baseline in \
    crates/scp-testing/tests/integration/capability_nullifiers.rs. Impls that only cfg(test) \
    compiles are not recorded.";
const BASELINE_HOW_TO_UPDATE: &str = "Run SCP_UPDATE_CAPABILITY_INVENTORY=1 cargo test -p \
    scp-testing --features testing --test capability_nullifiers -- \
    capability_impl_inventory_matches_the_baseline --exact. The rewrite copies the scan and \
    carries a classification only to a record identical to a baseline record, methods and \
    count included. Every other production record is written UNCLASSIFIED, and every new \
    include, impl macro or invocation is written with an empty reason or UNCLASSIFIED; the \
    parser rejects both, so the rewrite fails until a human reads the code and records the \
    decision. A difference in the registry or a frozen list writes nothing and fails: a human \
    edits that list here. A nullifier has no representable classification.";

/// The baseline's field glossary, as `(field, meaning)` pairs.
const BASELINE_FIELDS: &[(&str, &str)] = &[
    (
        "file",
        "workspace-relative path of the file holding the impl",
    ),
    ("trait", "last path segment of the implemented trait"),
    (
        "type",
        "the implementing type with every path cut to its last segment and every generic \
         argument kept",
    ),
    (
        "gating",
        "production when some build with test and feature testing both off compiles the impl, \
         under any assignment of the other cfg atoms; testing-gated when only a build with \
         feature testing compiles it",
    ),
    (
        "methods",
        "the sorted names of the methods the impl defines; a method it omits runs the trait's \
         default",
    ),
    ("impl_count", "identical impls carrying this identity"),
    (
        "classification",
        "production records and impl-macro invocations only: real-backend, durability-only or \
         fail-closed",
    ),
    (
        "reason",
        "why the classification holds, or why an unread position emits no unclassified impl",
    ),
    (
        "unparsed_includes",
        "each production include the walk cannot read, by file and macro invocation, with the \
         reason it implements no registered trait",
    ),
    (
        "impl_macros",
        "each production macro_rules! whose transcriber holds impl, then a registered trait or a \
         metavariable, then for, by file and macro name, with a reason",
    ),
    (
        "impl_macro_invocations",
        "each production invocation of an impl macro, by file and invocation, classified like a \
         written impl",
    ),
];

/// Renders the decision of a record or invocation into its JSON object.
fn insert_decision(
    object: &mut serde_json::Map<String, serde_json::Value>,
    decision: Option<&Decision>,
) {
    let (class, reason) = decision.map_or(("UNCLASSIFIED", ""), |(c, r)| (c.label(), r.as_str()));
    object.insert("classification".to_owned(), class.into());
    object.insert("reason".to_owned(), reason.into());
}

/// Renders an inventory in the baseline's shape, writing each decision
/// `decisions` holds and an undecided entry for every other production record
/// or region; the parser rejects an undecided entry, so the rendering cannot
/// be committed without a human decision.
fn render_inventory(inventory: &Inventory, decisions: &Decisions<'_>) -> Result<String, String> {
    let impls: Vec<serde_json::Value> = inventory
        .impls
        .iter()
        .map(|(record, count)| {
            let mut object = serde_json::Map::new();
            if record.gating == Gating::Production {
                insert_decision(&mut object, decisions.impls.get(record).copied());
            }
            object.insert("file".to_owned(), record.file.clone().into());
            object.insert("gating".to_owned(), record.gating.label().into());
            object.insert("impl_count".to_owned(), (*count).into());
            object.insert("methods".to_owned(), record.methods.clone().into());
            object.insert("trait".to_owned(), record.trait_name.clone().into());
            object.insert("type".to_owned(), record.type_name.clone().into());
            serde_json::Value::Object(object)
        })
        .collect();
    let with_reason = |regions: &BTreeSet<UnparsedRegion>,
                       reasons: &BTreeMap<UnparsedRegion, String>| {
        regions
            .iter()
            .map(|region| {
                serde_json::json!({
                    "file": region.file,
                    "macro": region.invocation,
                    "reason": reasons.get(region).map_or("", String::as_str),
                })
            })
            .collect::<Vec<serde_json::Value>>()
    };
    let invocations: Vec<serde_json::Value> = inventory
        .impl_macro_invocations
        .iter()
        .map(|region| {
            let mut object = serde_json::Map::new();
            insert_decision(&mut object, decisions.invocations.get(region));
            object.insert("file".to_owned(), region.file.clone().into());
            object.insert("invocation".to_owned(), region.invocation.clone().into());
            serde_json::Value::Object(object)
        })
        .collect();
    let rendered = serde_json::json!({
        "_comment": BASELINE_COMMENT,
        "_how_to_update": BASELINE_HOW_TO_UPDATE,
        "_fields": BASELINE_FIELDS
            .iter()
            .map(|(field, meaning)| ((*field).to_owned(), serde_json::Value::from(*meaning)))
            .collect::<serde_json::Map<String, serde_json::Value>>(),
        "frozen_lists": inventory.frozen_lists,
        "impl_macro_invocations": invocations,
        "impl_macros": with_reason(&inventory.impl_macros, decisions.impl_macros),
        "impls": impls,
        "registry": inventory.registry,
        "unparsed_includes": with_reason(&inventory.unparsed, decisions.unparsed),
    });
    serde_json::to_string_pretty(&rendered).map_err(|err| format!("cannot render JSON: {err}"))
}

/// Every difference between two string sets, as `+`/`-` lines.
fn set_differences<'a>(
    label: &str,
    baseline: impl Iterator<Item = &'a String>,
    scanned: impl Iterator<Item = &'a String>,
    out: &mut Vec<String>,
) {
    let baseline: BTreeSet<&String> = baseline.collect();
    let scanned: BTreeSet<&String> = scanned.collect();
    for added in scanned.difference(&baseline) {
        out.push(format!("  + {label}: {added}"));
    }
    for removed in baseline.difference(&scanned) {
        out.push(format!("  - {label}: {removed}"));
    }
}

/// The differences in the registry and the frozen lists, which only a human
/// edit of the baseline settles.
fn list_differences(baseline: &Inventory, scanned: &Inventory) -> Vec<String> {
    let mut lines = Vec::new();
    set_differences(
        "registry",
        baseline.registry.iter(),
        scanned.registry.iter(),
        &mut lines,
    );
    for name in FROZEN_LISTS {
        let empty = Vec::new();
        set_differences(
            name,
            baseline.frozen_lists.get(name).unwrap_or(&empty).iter(),
            scanned.frozen_lists.get(name).unwrap_or(&empty).iter(),
            &mut lines,
        );
    }
    if lines.is_empty()
        && (baseline.registry != scanned.registry || baseline.frozen_lists != scanned.frozen_lists)
    {
        lines.push("  a frozen list holds the same entries in a different order".to_owned());
    }
    lines
}

/// Compares a scanned inventory with the baseline by identity. The error names
/// each difference, then prints the baseline's JSON and the scan's JSON.
fn compare(baseline: &Baseline, scanned: &Inventory) -> Result<(), String> {
    if baseline.inventory == *scanned {
        return Ok(());
    }
    let mut lines = Vec::new();
    let describe = |(r, n): (&ImplRecord, &u64)| {
        format!(
            "impl {} for {} in {} ({}) defining [{}] x{n}",
            r.trait_name,
            r.type_name,
            r.file,
            r.gating.label(),
            r.methods.join(", ")
        )
    };
    let base: Vec<String> = baseline.inventory.impls.iter().map(describe).collect();
    let scan: Vec<String> = scanned.impls.iter().map(describe).collect();
    set_differences("impl", base.iter(), scan.iter(), &mut lines);
    lines.extend(list_differences(&baseline.inventory, scanned));
    let region = |r: &UnparsedRegion| format!("{} in {}", r.invocation, r.file);
    for (label, base, scan) in [
        (
            "unparsed include",
            &baseline.inventory.unparsed,
            &scanned.unparsed,
        ),
        (
            "impl macro",
            &baseline.inventory.impl_macros,
            &scanned.impl_macros,
        ),
        (
            "impl-macro invocation",
            &baseline.inventory.impl_macro_invocations,
            &scanned.impl_macro_invocations,
        ),
    ] {
        let base: Vec<String> = base.iter().map(region).collect();
        let scan: Vec<String> = scan.iter().map(region).collect();
        set_differences(label, base.iter(), scan.iter(), &mut lines);
    }
    Err(format!(
        "{BASELINE} differs from the workspace (+ is in the workspace only, - in the \
         baseline only). Read each differing impl and record a human decision; printing \
         is not approving.\n{}\n\nBASELINE:\n{}\n\nSCANNED:\n{}",
        lines.join("\n"),
        render_inventory(
            &baseline.inventory,
            &baseline.decisions_for(&baseline.inventory)
        )?,
        render_inventory(scanned, &baseline.decisions_for(scanned))?
    ))
}

/// The update path: the baseline's text rewritten from the scan, or the
/// registry and frozen-list differences that a human must settle first.
fn rewrite(baseline: &Baseline, scanned: &Inventory) -> Result<String, String> {
    let lists = list_differences(&baseline.inventory, scanned);
    if !lists.is_empty() {
        return Err(format!(
            "the registry or a frozen list differs from {BASELINE}; the rewrite decides no \
             list, so edit the baseline:\n{}",
            lists.join("\n")
        ));
    }
    render_inventory(scanned, &baseline.decisions_for(scanned)).map(|text| format!("{text}\n"))
}

/// G1 step 4: the workspace's capability-trait impls, the registry, the
/// positions the walk cannot read and the frozen lists equal the committed
/// baseline. With [`UPDATE_VARIABLE`] set, it rewrites the baseline through
/// [`rewrite`] and then checks that the rewrite parses and equals the scan.
#[test]
fn capability_impl_inventory_matches_the_baseline() -> Result<(), String> {
    let scan = scan_workspace()?;
    let path = workspace_root()?.join(BASELINE);
    let text = std::fs::read_to_string(&path)
        .map_err(|err| format!("cannot read {}: {err}", path.display()))?;
    let baseline = parse_baseline(&text)?;
    let scanned = scanned_inventory(&scan)?;
    let outcome = if std::env::var_os(UPDATE_VARIABLE).is_some() {
        rewrite(&baseline, &scanned).and_then(|rendered| {
            std::fs::write(&path, &rendered)
                .map_err(|err| format!("cannot write {}: {err}", path.display()))?;
            parse_baseline(&rendered).and_then(|written| compare(&written, &scanned))
        })
    } else {
        compare(&baseline, &scanned)
    };
    assert!(outcome.is_ok(), "{}", outcome.err().unwrap_or_default());
    Ok(())
}

// ---------------------------------------------------------------------------
// Ratchet fixtures
// ---------------------------------------------------------------------------

/// A small baseline the fixtures mutate.
const FIXTURE_BASELINE: &str = r#"{
  "_comment": "fixture",
  "impls": [
    {"classification": "real-backend", "file": "a.rs", "gating": "production", "impl_count": 1,
     "methods": ["retrieve", "store"], "reason": "a real store", "trait": "Storage",
     "type": "SqliteStorage"},
    {"classification": "fail-closed", "file": "b.rs", "gating": "production", "impl_count": 2,
     "methods": ["publish", "resolve"], "reason": "returns a typed error", "trait": "DhtClient",
     "type": "DisabledDhtClient"},
    {"file": "c.rs", "gating": "testing-gated", "impl_count": 1, "methods": ["sign"],
     "trait": "KeyCustody", "type": "InMemoryKeyCustody"}
  ],
  "registry": ["DhtClient", "KeyCustody", "Storage"],
  "frozen_lists": {
    "permitted_crates": ["scp-core"],
    "permitted_features": ["scp-core/default"],
    "proc_macro_crates": ["scp-derive"],
    "pure_helpers_allowlist": ["crates/scp-ffi/src/x.rs::f"]
  },
  "unparsed_includes": [
    {"file": "d.rs", "macro": "uniffi::include_scaffolding!(\"scp\")",
     "reason": "the UniFFI scaffolding generated from the bridge's interface"}
  ],
  "impl_macros": [
    {"file": "e.rs", "macro": "store_impl", "reason": "emits the store impls listed below"}
  ],
  "impl_macro_invocations": [
    {"classification": "real-backend", "file": "e.rs", "invocation": "store_impl!(Storage, Disk)",
     "reason": "a disk store"}
  ]
}"#;

fn fixture_baseline() -> Result<Baseline, String> {
    parse_baseline(FIXTURE_BASELINE)
}

fn fixture_record(
    file: &str,
    trait_name: &str,
    type_name: &str,
    gating: Gating,
    methods: &[&str],
) -> ImplRecord {
    ImplRecord {
        file: file.to_owned(),
        trait_name: trait_name.to_owned(),
        type_name: type_name.to_owned(),
        gating,
        methods: methods.iter().map(|m| (*m).to_owned()).collect(),
    }
}

/// The fixture baseline's JSON with one substring replaced, parsed.
fn fixture_variant(from: &str, to: &str) -> Result<Baseline, String> {
    if !FIXTURE_BASELINE.contains(from) {
        return Err(format!("the fixture holds no `{from}`"));
    }
    parse_baseline(&FIXTURE_BASELINE.replacen(from, to, 1))
}

#[test]
fn ratchet_passes_the_baseline_against_itself() -> Result<(), String> {
    let baseline = fixture_baseline()?;
    assert!(compare(&baseline, &baseline.inventory).is_ok());
    Ok(())
}

#[test]
fn ratchet_fails_one_more_production_impl() -> Result<(), String> {
    let baseline = fixture_baseline()?;
    let mut scanned = baseline.inventory.clone();
    scanned.impls.insert(
        fixture_record(
            "d.rs",
            "Storage",
            "SecureVault",
            Gating::Production,
            &["store"],
        ),
        1,
    );
    assert!(compare(&baseline, &scanned).is_err());
    Ok(())
}

#[test]
fn ratchet_fails_a_count_preserving_swap() -> Result<(), String> {
    let baseline = fixture_baseline()?;
    let mut scanned = baseline.inventory.clone();
    scanned.impls.remove(&fixture_record(
        "a.rs",
        "Storage",
        "SqliteStorage",
        Gating::Production,
        &["retrieve", "store"],
    ));
    scanned.impls.insert(
        fixture_record(
            "a.rs",
            "Storage",
            "SecureVault",
            Gating::Production,
            &["retrieve", "store"],
        ),
        1,
    );
    assert_eq!(scanned.impls.len(), baseline.inventory.impls.len());
    assert!(compare(&baseline, &scanned).is_err());
    Ok(())
}

#[test]
fn ratchet_fails_a_gating_flip_to_production() -> Result<(), String> {
    let baseline = fixture_baseline()?;
    let mut scanned = baseline.inventory.clone();
    let gated = fixture_record(
        "c.rs",
        "KeyCustody",
        "InMemoryKeyCustody",
        Gating::TestingGated,
        &["sign"],
    );
    scanned.impls.remove(&gated);
    scanned.impls.insert(
        ImplRecord {
            gating: Gating::Production,
            ..gated
        },
        1,
    );
    assert!(compare(&baseline, &scanned).is_err());
    Ok(())
}

/// Deleting an override hands the method to the trait's default, so the
/// record changes although the impl's file, trait, type and gating do not.
#[test]
fn ratchet_fails_a_deleted_override() -> Result<(), String> {
    let baseline = fixture_baseline()?;
    let mut scanned = baseline.inventory.clone();
    let full = fixture_record(
        "a.rs",
        "Storage",
        "SqliteStorage",
        Gating::Production,
        &["retrieve", "store"],
    );
    scanned.impls.remove(&full);
    scanned.impls.insert(
        ImplRecord {
            methods: vec!["store".to_owned()],
            ..full
        },
        1,
    );
    assert!(compare(&baseline, &scanned).is_err());
    Ok(())
}

#[test]
fn ratchet_fails_a_new_unparsed_include() -> Result<(), String> {
    let baseline = fixture_baseline()?;
    let mut scanned = baseline.inventory.clone();
    scanned.unparsed.insert(UnparsedRegion {
        file: "e.rs".to_owned(),
        invocation: "include!(concat!(env!(\"OUT_DIR\"), \"/gen.rs\"))".to_owned(),
    });
    assert!(compare(&baseline, &scanned).is_err());
    Ok(())
}

#[test]
fn ratchet_rejects_an_unparsed_include_without_a_reason() {
    assert!(
        fixture_variant(
            "\"the UniFFI scaffolding generated from the bridge's interface\"",
            "\"\""
        )
        .is_err()
    );
}

#[test]
fn ratchet_rejects_unsorted_methods() {
    assert!(fixture_variant("[\"retrieve\", \"store\"]", "[\"store\", \"retrieve\"]").is_err());
}

#[test]
fn ratchet_rejects_a_nullifier_classification_at_parse() {
    assert!(fixture_variant("\"real-backend\"", "\"nullifier\"").is_err());
}

#[test]
fn ratchet_rejects_a_missing_or_unknown_classification() {
    assert!(fixture_variant("\"classification\": \"real-backend\", ", "").is_err());
    assert!(fixture_variant("\"real-backend\"", "\"durable\"").is_err());
}

/// A rendering of a scan that holds an impl no record classifies does not
/// parse, so the update path cannot write an approval.
#[test]
fn ratchet_rendering_of_an_unclassified_impl_does_not_parse() -> Result<(), String> {
    let baseline = fixture_baseline()?;
    let mut scanned = baseline.inventory.clone();
    scanned.impls.insert(
        fixture_record(
            "d.rs",
            "Storage",
            "SecureVault",
            Gating::Production,
            &["store"],
        ),
        1,
    );
    let rendered = rewrite(&baseline, &scanned)?;
    assert!(parse_baseline(&rendered).is_err());
    let rendered = rewrite(&baseline, &baseline.inventory)?;
    assert!(compare(&parse_baseline(&rendered)?, &baseline.inventory).is_ok());
    Ok(())
}

/// A record whose methods changed under an unchanged key is written
/// unclassified, so deleting an override needs a human decision.
#[test]
fn ratchet_rewrite_unclassifies_a_record_whose_methods_changed() -> Result<(), String> {
    let baseline = fixture_baseline()?;
    let mut scanned = baseline.inventory.clone();
    let full = fixture_record(
        "a.rs",
        "Storage",
        "SqliteStorage",
        Gating::Production,
        &["retrieve", "store"],
    );
    scanned.impls.remove(&full);
    scanned.impls.insert(
        ImplRecord {
            methods: vec!["store".to_owned()],
            ..full
        },
        1,
    );
    let rendered = rewrite(&baseline, &scanned)?;
    assert!(rendered.contains("UNCLASSIFIED"));
    assert!(parse_baseline(&rendered).is_err());
    Ok(())
}

#[test]
fn ratchet_rewrite_unclassifies_a_record_whose_count_changed() -> Result<(), String> {
    let baseline = fixture_baseline()?;
    let mut scanned = baseline.inventory.clone();
    scanned.impls.insert(
        fixture_record(
            "b.rs",
            "DhtClient",
            "DisabledDhtClient",
            Gating::Production,
            &["publish", "resolve"],
        ),
        3,
    );
    assert!(parse_baseline(&rewrite(&baseline, &scanned)?).is_err());
    Ok(())
}

#[test]
fn ratchet_rewrite_fails_on_a_registry_or_frozen_list_difference() -> Result<(), String> {
    let baseline = fixture_baseline()?;
    let mut scanned = baseline.inventory.clone();
    scanned.registry.push("Teleporter".to_owned());
    assert!(rewrite(&baseline, &scanned).is_err());
    for name in FROZEN_LISTS {
        let mut scanned = baseline.inventory.clone();
        scanned
            .frozen_lists
            .entry(name.to_owned())
            .or_default()
            .push("an-added-entry".to_owned());
        assert!(
            rewrite(&baseline, &scanned).is_err(),
            "{name} was rewritten"
        );
    }
    Ok(())
}

#[test]
fn ratchet_fails_a_new_impl_macro() -> Result<(), String> {
    let baseline = fixture_baseline()?;
    let mut scanned = baseline.inventory.clone();
    scanned.impl_macros.insert(UnparsedRegion {
        file: "f.rs".to_owned(),
        invocation: "imp".to_owned(),
    });
    assert!(compare(&baseline, &scanned).is_err());
    assert!(parse_baseline(&rewrite(&baseline, &scanned)?).is_err());
    Ok(())
}

#[test]
fn ratchet_fails_a_new_impl_macro_invocation() -> Result<(), String> {
    let baseline = fixture_baseline()?;
    let mut scanned = baseline.inventory.clone();
    scanned.impl_macro_invocations.insert(UnparsedRegion {
        file: "e.rs".to_owned(),
        invocation: "store_impl!(Storage, Fake)".to_owned(),
    });
    assert!(compare(&baseline, &scanned).is_err());
    assert!(parse_baseline(&rewrite(&baseline, &scanned)?).is_err());
    Ok(())
}

/// A new workspace procedural-macro crate fails the ratchet, because the walk
/// does not read a procedural macro's output.
#[test]
fn ratchet_fails_a_new_proc_macro_crate() -> Result<(), String> {
    let baseline = fixture_baseline()?;
    let mut scanned = baseline.inventory.clone();
    scanned
        .frozen_lists
        .entry("proc_macro_crates".to_owned())
        .or_default()
        .push("scp-impl-derive".to_owned());
    assert!(compare(&baseline, &scanned).is_err());
    Ok(())
}

#[test]
fn ratchet_rejects_an_impl_macro_invocation_without_a_classification() {
    assert!(
        fixture_variant(
            "\"classification\": \"real-backend\", \"file\": \"e.rs\", ",
            "\"file\": \"e.rs\", "
        )
        .is_err()
    );
}

#[test]
fn ratchet_fails_one_more_line_in_each_frozen_list() -> Result<(), String> {
    let baseline = fixture_baseline()?;
    for name in FROZEN_LISTS {
        let mut scanned = baseline.inventory.clone();
        scanned
            .frozen_lists
            .entry(name.to_owned())
            .or_default()
            .push("an-added-entry".to_owned());
        assert!(
            compare(&baseline, &scanned).is_err(),
            "an added {name} line passed"
        );
    }
    Ok(())
}

#[test]
fn ratchet_fails_a_removed_registry_name() -> Result<(), String> {
    let baseline = fixture_baseline()?;
    let mut scanned = baseline.inventory.clone();
    scanned.registry.retain(|name| name != "KeyCustody");
    assert!(compare(&baseline, &scanned).is_err());
    Ok(())
}
