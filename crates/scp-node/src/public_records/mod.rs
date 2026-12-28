//! The node's public-record store (`09-security-model.md` §9.10.12,
//! `10-infrastructure-and-self-hosting.md` §10.4 "Every conforming node
//! validates public records").
//!
//! [`NodePublicRecords`] is the [`PublicRecordStore`] every transport of a
//! node reaches storage through. It admits each retained kind under the
//! §9.10.12 table's admission rule, keeps what the kind's selection keeps,
//! and charges the §9.18.B quota classes. The blob store is the record of
//! what it holds: each write recomputes the selection at its routing id from
//! what the store holds, so a restart, a second process or a reloaded store
//! selects the same records. The one thing it keeps beside the store is a
//! bounded cache of replayed key-event logs, which it checks against the
//! store's frames on every read (see `selection::LogCache`).
//!
//! # Locks
//!
//! Each admission reads the records it selects against, so a write between
//! that read and its own store would select against records it never read.
//! The store serializes writes per routing id, not node-wide:
//!
//! - a retained write holds its routing id's lock; a key-event write at an
//!   identity's `scp:did:` routing id then takes the lock of the routing id it
//!   reselects, the identity's `scp:svc:` id;
//! - a TTL write holds a lock of its routing id that no retained write takes;
//! - every write of one `blob_id` holds that `blob_id`'s lock, the
//!   innermost, around its read and its write of that blob. A DELETE takes
//!   none of these locks: a TTL write stores its row with its claim, or adds
//!   the claim, in one atomic step (`BlobStorage::store_claimed`), and a
//!   DELETE redeems a claim in another (`BlobStorage::redeem_delete_claim`),
//!   so no DELETE racing a write removes a row that still carries a claim.
//!
//! No path takes a `scp:did:` lock while it holds another routing id's lock,
//! and no path holds two `blob_id` locks, so the order is acyclic.
//!
//! Admission holds no §9.6.3 step 2 of its own: the step's three checks are
//! private to `scp-protocol`, so `admission.rs` reaches them only through
//! `scp_protocol::node::SignerCheck`. Each `compile_fail` below names one of
//! them from outside `scp-protocol`.
//!
//! ```compile_fail,E0624
//! fn check(a: &scp_protocol::context::HostAssignment, chain: &scp_kel::RetainedChain) {
//!     let _ = a.accept_current_in(&[0; 32], chain);
//! }
//! ```
//!
//! ```compile_fail,E0603
//! let _ = scp_protocol::context::host_assignment::current_assignment_in::<scp_kel::RetainedChain>;
//! ```
//!
//! ```compile_fail,E0603
//! let _ = scp_protocol::context::acceptance::counts::<scp_kel::RetainedChain>;
//! ```
//!
//! The positive control: the one public route compiles.
//!
//! ```
//! let _ = scp_protocol::node::SignerCheck::<scp_protocol::crypto::anchored_key::ReadChain>::begin;
//! ```

mod admission;
pub mod quota;
mod selection;

use std::collections::HashMap;
use std::sync::{Arc, PoisonError};

use async_trait::async_trait;
use scp_did::Identifier;
use scp_kel::{RoutingKind, routing_id};
use scp_protocol::node::NodeRecordKind;
use scp_relay_client::code;
use scp_transport::native::public_records::{
    PublicRecordRefusal, PublicRecordStore, RetainedPublish, TtlPublish, refuse_retained_copy,
};
use scp_transport::native::storage::{BlobStorage, ClaimedStore, StoredBlob, StoredLifetime};
use tokio::sync::{Mutex, OwnedMutexGuard};

pub use quota::{QuotaClass, QuotaLimit, QuotaLimits};

use admission::Selection;
use selection::{Kept, LogCache, storage_refusal};

/// How many identities' replayed key-event logs the store caches.
const LOG_CACHE_CAPACITY: usize = 1024;

/// The operator's declared terms for the public-record store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicRecordTerms {
    /// The bound per routing id of each §9.18.B quota class.
    pub quotas: QuotaLimits,
}

impl PublicRecordTerms {
    /// No quota bound: §9.18.B's "No value set".
    pub const UNCONFIGURED: Self = Self {
        quotas: QuotaLimits::UNBOUNDED,
    };
}

/// What one lock of [`Locks`] serializes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum LockKey {
    /// Retained writes at a routing id.
    Retained([u8; 32]),
    /// TTL writes at a routing id: the TTL quota's count and its store.
    Ttl([u8; 32]),
    /// Every read-then-write of one `blob_id`.
    Blob([u8; 32]),
}

/// One [`Locks`] entry: the key's mutex and how many tasks hold or await it.
#[derive(Debug, Default)]
struct LockEntry {
    mutex: Arc<Mutex<()>>,
    users: usize,
}

/// One async mutex per [`LockKey`] in use. An entry lives while a task
/// holds or awaits its lock and is removed when the last one lets go, so the
/// table holds no more entries than writes in flight.
#[derive(Debug, Default)]
struct Locks {
    table: std::sync::Mutex<HashMap<LockKey, LockEntry>>,
}

impl Locks {
    /// Holds `key`'s lock until the guard drops.
    async fn lock(&self, key: LockKey) -> KeyGuard<'_> {
        let mutex = {
            let mut table = self.table.lock().unwrap_or_else(PoisonError::into_inner);
            let entry = table.entry(key).or_default();
            entry.users = entry.users.saturating_add(1);
            Arc::clone(&entry.mutex)
        };
        // The guard exists before the wait, so a wait cancelled before it
        // takes the lock still counts its user out.
        let mut guard = KeyGuard {
            locks: self,
            key,
            held: None,
        };
        guard.held = Some(mutex.lock_owned().await);
        guard
    }

    /// Counts one user of `key` out, and removes its entry with the last.
    fn release(&self, key: LockKey) {
        let mut table = self.table.lock().unwrap_or_else(PoisonError::into_inner);
        if let std::collections::hash_map::Entry::Occupied(mut entry) = table.entry(key) {
            entry.get_mut().users = entry.get().users.saturating_sub(1);
            if entry.get().users == 0 {
                entry.remove();
            }
        }
    }
}

/// One user of a [`Locks`] entry, from before its wait until it drops.
struct KeyGuard<'a> {
    locks: &'a Locks,
    key: LockKey,
    /// The lock once held; `None` while the wait is pending.
    held: Option<OwnedMutexGuard<()>>,
}

impl Drop for KeyGuard<'_> {
    fn drop(&mut self) {
        drop(self.held.take());
        self.locks.release(self.key);
    }
}

/// The node's [`PublicRecordStore`] (§9.10.12).
pub struct NodePublicRecords {
    terms: PublicRecordTerms,
    locks: Locks,
    logs: LogCache,
}

impl std::fmt::Debug for NodePublicRecords {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NodePublicRecords")
            .field("terms", &self.terms)
            .finish_non_exhaustive()
    }
}

impl NodePublicRecords {
    /// A store under `terms`.
    #[must_use]
    pub fn new(terms: PublicRecordTerms) -> Self {
        Self {
            terms,
            locks: Locks::default(),
            logs: LogCache::new(LOG_CACHE_CAPACITY),
        }
    }

    /// The terms the store runs under.
    #[must_use]
    pub const fn terms(&self) -> &PublicRecordTerms {
        &self.terms
    }

    /// Stores `publish` where `selection` keeps it, charges the retained
    /// class with what the selection keeps, and settles every held record
    /// ([`settle_held`]). The record takes the admission counter one above
    /// every counter `selection.held` carries (§9.10.12 "Held earliest is
    /// admission order") and, in the same write, the branch mark the
    /// selection keeps it under (§9.10.12 "Per-operator branch bound").
    ///
    /// The arriving record is stored before any held record is settled, so a
    /// failure partway leaves the node holding more than its selection, never
    /// less: a held record left with a branch the arriving record took loses
    /// it to that record again under the tie rule at the next write here,
    /// which settles the remainder.
    ///
    /// The caller holds the routing id's [`LockKey::Retained`] lock.
    async fn commit(
        &self,
        storage: &dyn BlobStorage,
        publish: RetainedPublish,
        selection: Selection,
    ) -> Result<StoredBlob, PublicRecordRefusal> {
        if selection
            .held
            .iter()
            .any(|held| held.blob_id == publish.blob_id)
        {
            return Err(PublicRecordRefusal::new(
                code::DID_RECORD_REJECTED,
                "this node already holds the record",
            ));
        }
        let Some(&branches) = selection.kept.get(&publish.blob_id) else {
            return Err(PublicRecordRefusal::new(
                code::DID_RECORD_REJECTED,
                "the record's selection keeps a record this node already holds in its place",
            ));
        };
        self.terms
            .quotas
            .charge(QuotaClass::RetainedPublicRecords, selection.kept.len())?;
        let admission = selection::next_admission(&selection.held)?;
        let stored = {
            let _blob = self.locks.lock(LockKey::Blob(publish.blob_id)).await;
            // `blob_id` is the content address across every routing id: a TTL
            // copy of these bytes stored elsewhere would keep this record
            // unretained in a backend that ignores a second store of one
            // `blob_id`.
            let elsewhere = storage
                .get(&publish.blob_id)
                .await
                .map_err(|e| storage_refusal("reading the record's blob_id", &e))?;
            if let Some(elsewhere) = elsewhere {
                if elsewhere.lifetime.is_retained() {
                    return Err(PublicRecordRefusal::new(
                        code::DID_RECORD_REJECTED,
                        "this node holds the record at another routing id",
                    ));
                }
                storage
                    .delete(&publish.blob_id)
                    .await
                    .map_err(|e| storage_refusal("replacing a TTL copy of the record", &e))?;
            }
            storage
                .store(
                    publish.routing_id,
                    publish.blob_id,
                    publish.recipient_hint,
                    StoredLifetime::Retained {
                        admission,
                        branches,
                    },
                    publish.blob,
                )
                .await
                .map_err(|e| storage_refusal("storing the record", &e))?
        };
        settle_held(storage, &selection.held, &selection.kept).await?;
        Ok(stored)
    }

    /// Re-runs the selection that reads `identifier`'s chains after a
    /// key-event frame changed them: its service records (§9.10.12, the
    /// `scp:svc:` row).
    ///
    /// The caller holds the identity's `scp:did:` lock; the reselection takes
    /// the `scp:svc:` routing id's lock.
    async fn reselect_dependents(
        &self,
        storage: &dyn BlobStorage,
        identifier: &Identifier,
    ) -> Result<(), PublicRecordRefusal> {
        let routing = routing_id(RoutingKind::ServiceRecord, identifier);
        let _routing = self.locks.lock(LockKey::Retained(routing)).await;
        let service =
            admission::reselect_service_records(storage, &self.logs, identifier, &routing).await?;
        settle_held(storage, &service.held, &service.kept).await
    }
}

/// Deletes every record of `held` that `kept` does not name, and rewrites
/// the branch mark of every one `kept` keeps under another mark: a held
/// branch another record took leaves it, and a branch no retained chain
/// lists any more leaves it (§9.10.12 "Per-operator branch bound").
///
/// # Errors
///
/// `5000` on a storage failure, or when a held record the caller's routing
/// lock covers is no longer stored as a retained record.
async fn settle_held(
    storage: &dyn BlobStorage,
    held: &[StoredBlob],
    kept: &Kept,
) -> Result<(), PublicRecordRefusal> {
    for record in held {
        match kept.get(&record.blob_id) {
            None => {
                storage
                    .delete(&record.blob_id)
                    .await
                    .map_err(|e| storage_refusal("deleting a record the selection drops", &e))?;
            }
            Some(&branches) if branches != record.lifetime.branches() => {
                let rewritten = storage
                    .set_branches(&record.blob_id, branches)
                    .await
                    .map_err(|e| storage_refusal("rewriting a record's branch mark", &e))?;
                if !rewritten {
                    return Err(PublicRecordRefusal::internal(
                        "rewriting a record's branch mark",
                        &"a held record is no longer stored as a retained record",
                    ));
                }
            }
            Some(_) => {}
        }
    }
    Ok(())
}

#[async_trait]
impl PublicRecordStore for NodePublicRecords {
    async fn admit(
        &self,
        storage: &dyn BlobStorage,
        publish: RetainedPublish,
    ) -> Result<StoredBlob, PublicRecordRefusal> {
        let _routing = self.locks.lock(LockKey::Retained(publish.routing_id)).await;
        match publish.kind {
            NodeRecordKind::KeyEvents => {
                let (identifier, held, selection) =
                    admission::admit_key_events(storage, &self.logs, &publish).await?;
                let stored = self.commit(storage, publish, selection).await?;
                // The log admitted the frame under the counter `commit`
                // computed from the same held records; the cache takes it
                // only where the store confirms that counter.
                if stored.lifetime.admission() == held.last_admission() {
                    self.logs.put(identifier, held);
                }
                self.reselect_dependents(storage, &identifier).await?;
                Ok(stored)
            }
            NodeRecordKind::ServiceRecord => {
                let selection =
                    admission::admit_service_record(storage, &self.logs, &publish).await?;
                self.commit(storage, publish, selection).await
            }
            // The node reselects a `scp:nls:` routing id on every write at
            // it and on no key-event write, so a branch whose host key its
            // operator dropped stays until the next write here (§9.10.12
            // "Per-operator branch bound").
            NodeRecordKind::NodeList => {
                let selection = admission::admit_node_list(storage, &self.logs, &publish).await?;
                self.commit(storage, publish, selection).await
            }
            // Stub — see SCP-374
            NodeRecordKind::KeyPackageSet => Err(PublicRecordRefusal::new(
                code::KEY_PACKAGE_REJECTED,
                "this node admits no KeyPackage set",
            )),
        }
    }

    async fn store_ttl(
        &self,
        storage: &dyn BlobStorage,
        publish: TtlPublish,
    ) -> Result<ClaimedStore, PublicRecordRefusal> {
        let _routing = self.locks.lock(LockKey::Ttl(publish.routing_id)).await;
        if let QuotaLimit::Blobs(limit) = self.terms.quotas.ttl_blobs {
            // A copy at a pair that already holds a live row adds a claim and
            // no row, so only a new row is charged.
            let held_here = storage
                .delete_claims(&publish.routing_id, &publish.blob_id)
                .await
                .map_err(|e| storage_refusal("reading the delete claims", &e))?;
            if held_here.is_empty() {
                let bound = usize::try_from(limit).unwrap_or(usize::MAX);
                let held =
                    selection::count_ttl(storage, &publish.routing_id, bound.saturating_add(1))
                        .await?;
                self.terms
                    .quotas
                    .charge(QuotaClass::TtlBlobs, held.saturating_add(1))?;
            }
        }
        let _blob = self.locks.lock(LockKey::Blob(publish.blob_id)).await;
        refuse_retained_copy(storage, &publish.blob_id).await?;
        storage
            .store_claimed(
                publish.routing_id,
                publish.blob_id,
                publish.recipient_hint,
                publish.ttl,
                publish.blob,
                publish.claim,
            )
            .await
            .map_err(|e| storage_refusal("storing the blob", &e))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A guard's drop removes its table entry, and a second lock of a held
    /// key waits until the first guard drops.
    #[tokio::test]
    async fn a_lock_serializes_its_key_and_leaves_no_entry() {
        let locks = Arc::new(Locks::default());
        let key = LockKey::Blob([7; 32]);
        let first = locks.lock(key).await;
        let waiter = {
            let locks = Arc::clone(&locks);
            tokio::spawn(async move {
                let _second = locks.lock(key).await;
            })
        };
        tokio::task::yield_now().await;
        assert!(!waiter.is_finished(), "the second lock waits on the first");
        assert!(
            locks.lock(LockKey::Blob([8; 32])).await.held.is_some(),
            "another key does not wait"
        );
        drop(first);
        assert!(waiter.await.is_ok(), "the waiter takes the lock");
        assert!(
            locks
                .table
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .is_empty()
        );
    }

    /// A wait cancelled before it takes the lock leaves no entry behind.
    #[tokio::test]
    async fn a_cancelled_wait_leaves_no_entry() {
        let locks = Arc::new(Locks::default());
        let key = LockKey::Retained([9; 32]);
        let first = locks.lock(key).await;
        let waiter = {
            let locks = Arc::clone(&locks);
            tokio::spawn(async move {
                let _second = locks.lock(key).await;
            })
        };
        tokio::task::yield_now().await;
        waiter.abort();
        assert!(waiter.await.is_err_and(|e| e.is_cancelled()));
        drop(first);
        assert!(
            locks
                .table
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .is_empty()
        );
    }

    type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

    /// An identity whose one root key signs each event, its inception
    /// unit, and the snapshot its sequence-1 forks change.
    struct Forking {
        root: scp_crypto::p256::P256SecretKey,
        id: Identifier,
        inception: Vec<u8>,
        inception_digest: [u8; 32],
        snapshot: scp_kel::KeyStateSnapshot,
    }

    impl Forking {
        fn key(seed: u8) -> scp_crypto::p256::P256SecretKey {
            use scp_crypto::p256::{P256SecretKey, SeedLabel};
            P256SecretKey::from_seed(SeedLabel::TestVectorKey, &[seed; 32])
        }

        fn entry(seed: u8, role: scp_did::EntryRole) -> scp_did::KeyEntry {
            scp_did::KeyEntry {
                key: Self::key(seed).public_key().to_compressed(),
                role,
                condition: scp_did::KeyCondition::Current,
                compromised_from: 0,
                custody_type: scp_did::CustodyType::Passkey,
                key_algorithm: scp_did::KeyAlgorithm::EcdsaP256Sha256,
            }
        }

        fn root_group() -> scp_kel::SignerGroup {
            scp_kel::SignerGroup {
                indices: vec![0],
                forms: vec![scp_kel::SignatureForm::Raw],
            }
        }

        /// `(unit, event digest, inception identifier)`: `BE32(len) ‖
        /// signed preimage ‖ the root's raw signature`.
        fn signed(
            root: &scp_crypto::p256::P256SecretKey,
            preimage: &scp_kel::EventPreimage,
        ) -> TestResult<(Vec<u8>, [u8; 32], Option<Identifier>)> {
            use sha2::{Digest, Sha256};
            let encoded = scp_kel::encode_preimage(preimage)?;
            let bytes = encoded.signed_preimage();
            let digest: [u8; 32] = Sha256::digest(&bytes).into();
            let mut unit = u32::try_from(bytes.len())?.to_be_bytes().to_vec();
            unit.extend_from_slice(&bytes);
            unit.extend_from_slice(&scp_crypto::p256::sign_prehash_rfc6979(root, &digest)?);
            Ok((unit, encoded.event_digest(), encoded.inception_identifier()))
        }

        /// An inception with one root member, one `#active` key and a
        /// commitment to one next key.
        fn new() -> TestResult<Self> {
            use scp_did::{CommitmentEntry, CustodyType, FixedCommitment, KeyAlgorithm, KeyRole};
            use scp_kel::{Continuation, EventPreimage, InceptionFields, KeyStateSnapshot};
            let root = Self::key(0x30);
            let snapshot = KeyStateSnapshot {
                root_threshold: 1,
                keys: vec![
                    Self::entry(0x30, scp_did::EntryRole::RootMember),
                    Self::entry(0x31, scp_did::EntryRole::Active),
                ],
                service_key_role: KeyRole::Active,
                delegator: Identifier::ZERO,
            };
            let next = Self::key(0x32).public_key().to_compressed();
            let (inception, inception_digest, id) = Self::signed(
                &root,
                &EventPreimage::inception(InceptionFields {
                    root_group: Self::root_group(),
                    key_state: snapshot.clone(),
                    continuation: Continuation::FixesCommitment(FixedCommitment {
                        commitments: vec![CommitmentEntry {
                            commitment: scp_kel::prerotation_commitment(&next),
                            custody_type: CustodyType::Passkey,
                            key_algorithm: KeyAlgorithm::EcdsaP256Sha256,
                        }],
                        next_threshold: 1,
                    }),
                }),
            )?;
            Ok(Self {
                root,
                id: id.ok_or("an inception derives its identifier")?,
                inception,
                inception_digest,
                snapshot,
            })
        }

        /// A sequence-1 `KeyState` that rotates `#active` to `active_seed`'s
        /// key, listing the inception's `#active` `Superseded`: its frame, its
        /// digest and its unit.
        fn fork(&self, active_seed: u8) -> TestResult<(Vec<u8>, [u8; 32], Vec<u8>)> {
            let mut superseded = Self::entry(0x31, scp_did::EntryRole::Active);
            superseded.condition = scp_did::KeyCondition::Superseded;
            let (unit, digest, _) = Self::signed(
                &self.root,
                &scp_kel::EventPreimage::key_state(scp_kel::KeyStateFields {
                    identifier: self.id,
                    sequence: 1,
                    predecessor_digest: self.inception_digest,
                    root_group: Self::root_group(),
                    key_state: scp_kel::KeyStateSnapshot {
                        keys: vec![
                            Self::entry(0x30, scp_did::EntryRole::RootMember),
                            Self::entry(active_seed, scp_did::EntryRole::Active),
                            superseded,
                        ],
                        ..self.snapshot.clone()
                    },
                    seals: Vec::new(),
                }),
            )?;
            let frame = scp_protocol::node::encode_key_event_frame(&self.id, 1, &[&unit])?;
            Ok((frame, digest, unit))
        }

        /// The retained PUBLISH of `blob` at the identity's `scp:did:` id.
        fn publish(&self, blob: &[u8]) -> TestResult<RetainedPublish> {
            use sha2::{Digest, Sha256};
            let routing = routing_id(RoutingKind::KeyEvents, &self.id);
            Ok(RetainedPublish {
                kind: scp_protocol::node::classify_node_record(&routing, blob)
                    .ok_or("a retained kind")?,
                routing_id: routing,
                recipient_hint: None,
                blob_id: Sha256::digest(blob).into(),
                blob: blob.to_vec(),
            })
        }
    }

    /// The accepted chain's head: the first chain the log retains, in
    /// first-held order.
    fn accepted(held: &selection::HeldLog) -> TestResult<[u8; 32]> {
        Ok(held
            .retained()
            .first()
            .ok_or("the log holds a chain")?
            .head_digest())
    }

    /// Two `scp:did:` forks that tie under R6, admitted in one clock second:
    /// the fork admitted first stays the accepted chain, and a restarted
    /// store's replay of the blob store keeps it accepted, whichever fork
    /// has the smaller `blob_id` (§9.10.12 "Held earliest is admission
    /// order", SCP-366).
    #[tokio::test]
    async fn a_replay_of_two_did_forks_admitted_in_one_second_keeps_the_admission_order()
    -> TestResult {
        use std::sync::atomic::{AtomicU64, Ordering};

        use scp_kel::{HoldOutcome, RetainedChain, RetainedLog};
        use scp_transport::native::storage::InMemoryBlobStorage;

        const INCEPTED_AT: u64 = 1_700_000_000;
        const FORKED_AT: u64 = INCEPTED_AT + 1;

        let identity = Forking::new()?;
        let routing = routing_id(RoutingKind::KeyEvents, &identity.id);
        let inception_frame =
            scp_protocol::node::encode_key_event_frame(&identity.id, 0, &[&identity.inception])?;
        let fork_a = identity.fork(0x33)?;
        let fork_b = identity.fork(0x34)?;
        let terms = || PublicRecordTerms {
            quotas: QuotaLimits::UNBOUNDED,
        };
        let heads = |held: &selection::HeldLog| -> Vec<[u8; 32]> {
            held.retained()
                .iter()
                .map(RetainedChain::head_digest)
                .collect()
        };

        // Both orders: in one of them the fork admitted second has the
        // smaller `blob_id`, so a replay ordered by `blob_id` within the
        // second would accept the other fork.
        for (first, second) in [(&fork_a, &fork_b), (&fork_b, &fork_a)] {
            // The tie, read off a log: the second fork is held divergent
            // and leaves the first accepted.
            let mut log = RetainedLog::new(identity.id);
            for unit in [&identity.inception, &first.2] {
                assert!(matches!(
                    log.admit(&[unit.as_slice()])?,
                    HoldOutcome::AcceptedExtended { .. }
                ));
            }
            assert!(matches!(
                log.admit(&[second.2.as_slice()])?,
                HoldOutcome::HeldDivergent { .. }
            ));

            let now = Arc::new(AtomicU64::new(INCEPTED_AT));
            let clock = Arc::clone(&now);
            let storage =
                InMemoryBlobStorage::with_clock(Arc::new(move || clock.load(Ordering::SeqCst)));
            let store = NodePublicRecords::new(terms());
            store
                .admit(&storage, identity.publish(&inception_frame)?)
                .await?;
            now.store(FORKED_AT, Ordering::SeqCst);
            store.admit(&storage, identity.publish(&first.0)?).await?;
            store.admit(&storage, identity.publish(&second.0)?).await?;

            let stored = selection::load_retained(&storage, &routing).await?;
            assert_eq!(stored.len(), 3);
            assert!(stored[1..].iter().all(|blob| blob.stored_at == FORKED_AT));
            let live = selection::held_log(&storage, &store.logs, &identity.id).await?;
            assert_eq!(live.retained().len(), 2);
            assert_eq!(accepted(&live)?, first.1);

            // A restarted store replays the blob store into an empty cache
            // and holds the same chains with the same one accepted.
            let restarted = NodePublicRecords::new(terms());
            let replayed = selection::held_log(&storage, &restarted.logs, &identity.id).await?;
            assert_eq!(accepted(&replayed)?, first.1);
            assert_eq!(heads(&replayed), heads(&live));
        }
        Ok(())
    }
}
