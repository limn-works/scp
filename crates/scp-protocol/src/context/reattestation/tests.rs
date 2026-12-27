//! Head re-attestation tests (`05-contexts.md` §5.16.5, "Head
//! re-attestation"): the verifier's count and drop rules, coverage, the
//! codec, the member client's signable rule, and the collector's assembly.

use scp_crypto::p256::sign_prehash_rfc6979;
use scp_did::KeyCondition;
use std::time::SystemTime;

use super::*;
use crate::context::acceptance::{
    Acceptance, AcceptanceError, AnchoredAcceptanceInput, accept_record,
};
use crate::context::chain::{ChainEntry, ChainEntryFields, RecordSig};
use crate::context::host_assignment::{AssignmentInForce, AssignmentList};
use crate::context::submission::ItemBuf;
use crate::context::test_fixtures::{TestOperator, fixture, two_operators};
use crate::test_kel::{TestResult, key};

/// Two operators at threshold 2 in one context.
struct Ctx {
    ops: [TestOperator; 2],
    genesis_hash: [u8; 32],
    genesis: HeldGenesis,
    set: OperatorSet,
}

fn ctx() -> TestResult<Ctx> {
    let ops = two_operators(0x10, 0x20)?;
    let genesis_hash = fixture("reattestation genesis");
    let set = OperatorSet::new(
        2,
        &[ops[0].operator(), ops[1].operator()],
        ops[0].operator(),
    )?;
    Ok(Ctx {
        ops,
        genesis_hash,
        genesis: HeldGenesis::for_testing(genesis_hash),
        set,
    })
}

/// The re-attested position of most tests, and its entry's digest.
const POSITION: u64 = 5;

/// A verifier's first-seen set that holds no record.
const NO_RECORDS: &FirstSeenSet = &FirstSeenSet::new();

impl Ctx {
    fn states(&self) -> TestResult<OperatorStates> {
        Ok(OperatorStates::new(vec![
            self.ops[0].state()?,
            self.ops[1].state()?,
        ])?)
    }

    /// Operator `at`'s post over (`position`, `entry_digest`), signed by
    /// `key(signer)` at its head.
    fn post_by(
        &self,
        at: usize,
        signer: u8,
        position: u64,
        entry_digest: [u8; 32],
    ) -> TestResult<ReattestPost> {
        let op = &self.ops[at];
        let digest = head_reattest_digest(
            &self.genesis_hash,
            position,
            &entry_digest,
            &op.operator(),
            &op.id.head,
        );
        Ok(ReattestPost {
            position,
            entry_digest,
            operator: op.operator(),
            key_state_head: op.id.head,
            signature: sign_prehash_rfc6979(&key(signer), &digest)?,
        })
    }

    /// Operator `at`'s post signed by its `#active` key.
    fn post(&self, at: usize, position: u64, entry_digest: [u8; 32]) -> TestResult<ReattestPost> {
        self.post_by(at, self.ops[at].active, position, entry_digest)
    }

    fn assemble(
        &self,
        position: u64,
        entry_digest: [u8; 32],
        posts: &[ReattestPost],
    ) -> TestResult<HeadReattestation> {
        Ok(HeadReattestation::assemble(
            &self.genesis,
            position,
            entry_digest,
            posts,
            &self.set,
            &self.states()?,
            SystemTime::now(),
        )?)
    }

    /// Both operators' re-attestation of (`position`, `entry_digest`).
    fn both(&self, position: u64, entry_digest: [u8; 32]) -> TestResult<HeadReattestation> {
        self.assemble(
            position,
            entry_digest,
            &[
                self.post(0, position, entry_digest)?,
                self.post(1, position, entry_digest)?,
            ],
        )
    }

    /// The first-seen set of a verifier that counted `reattestation` at
    /// first sight under the current states: the marks the count returned.
    fn seen(&self, reattestation: &HeadReattestation) -> TestResult<FirstSeenSet> {
        let mut set = FirstSeenSet::new();
        for mark in self.verify(reattestation, NO_RECORDS)??.first_seen_marks() {
            set.record(*mark);
        }
        Ok(set)
    }

    fn verify(
        &self,
        reattestation: &HeadReattestation,
        first_seen: &FirstSeenSet,
    ) -> TestResult<Result<CountedReattestation, ReattestError>> {
        let states = self.states()?;
        Ok(reattestation.verify(ReattestCheck {
            now: SystemTime::now(),
            genesis: &self.genesis,
            operator_set: &self.set,
            operator_states: &states,
            first_seen,
        }))
    }

    /// A chain entry at `position` over `item_hash` after `previous_hash`,
    /// signed by each operator's host key at its head.
    fn entry(
        &self,
        position: u64,
        item_hash: [u8; 32],
        previous_hash: [u8; 32],
    ) -> TestResult<ReceivedChainEntry> {
        let mut entry = ChainEntry::new(ChainEntryFields {
            genesis_hash: self.genesis_hash,
            position,
            item_hash,
            previous_hash,
        })?;
        for op in &self.ops {
            entry.push_signature(RecordSig::sign_for_testing(
                &entry,
                op.operator(),
                &key(op.host.0),
                op.id.head,
            )?)?;
        }
        Ok(ReceivedChainEntry::decode(&entry.encode())?)
    }

    /// Linked entries at `first..=last`, the first after a fixture digest.
    fn chain(&self, first: u64, last: u64) -> TestResult<Vec<ReceivedChainEntry>> {
        let mut previous = fixture("reattestation prior entry");
        let mut entries = Vec::new();
        for position in first..=last {
            let entry = self.entry(
                position,
                fixture(&format!("reattestation item {position}")),
                previous,
            )?;
            previous = entry.entry_digest();
            entries.push(entry);
        }
        Ok(entries)
    }

    /// Each operator's assignment at its head, in force at `position`.
    fn in_force(&self, position: u64, assign_seq: u64) -> TestResult<Vec<AssignmentInForce>> {
        self.ops
            .iter()
            .map(|op| {
                Ok(AssignmentInForce::for_testing(
                    op.assignment(&self.genesis_hash, assign_seq)?
                        .verify_anchored(&self.genesis, &op.state()?, SystemTime::now())?,
                    position,
                ))
            })
            .collect()
    }
}

/// A re-attestation built from `sigs` in the order given, past the
/// collector, for the verifier's own checks.
fn raw(position: u64, entry_digest: [u8; 32], sigs: Vec<ReattestSig>) -> HeadReattestation {
    HeadReattestation {
        position,
        entry_digest,
        sigs,
    }
}

fn as_sig(post: &ReattestPost) -> ReattestSig {
    ReattestSig {
        operator: post.operator,
        key_state_head: post.key_state_head,
        signature: post.signature,
    }
}

const ONE_OF_TWO: ReattestError = ReattestError::BelowThreshold {
    counted: 1,
    threshold: 2,
};

// ---------------------------------------------------------------------------
// Criterion 2: the verifier
// ---------------------------------------------------------------------------

/// A host-change record at `POSITION`, re-attested by both operators'
/// `#active` keys, counts both.
#[test]
fn reattestation_of_host_change_by_active_threshold_counted() -> TestResult {
    let c = ctx()?;
    let changed = c.ops[0].assignment(&c.genesis_hash, 2)?;
    let item = ContextRecord::HostChange(changed).encode()?;
    let entry = c.entry(
        POSITION,
        item_hash(
            &c.genesis_hash,
            ChainItem::Context {
                kind: ItemKind::ContextRecord,
                item: item.as_item(),
            },
        )?,
        fixture("reattestation prior entry"),
    )?;
    let reattestation = c.both(POSITION, entry.entry_digest())?;
    let counted = c.verify(&reattestation, NO_RECORDS)??;
    assert_eq!(
        counted.counted(),
        &[c.ops[0].operator(), c.ops[1].operator()]
    );
    assert_eq!(counted.position(), POSITION);
    assert_eq!(counted.entry_digest(), &entry.entry_digest());
    Ok(())
}

#[test]
fn reattestation_below_threshold_refused() -> TestResult {
    let c = ctx()?;
    let digest = fixture("reattested entry");
    let reattestation = c.assemble(POSITION, digest, &[c.post(0, POSITION, digest)?])?;
    assert_eq!(reattestation.sigs().len(), 1);
    assert_eq!(
        c.verify(&reattestation, &c.seen(&c.both(POSITION, digest)?)?)?,
        Err(ONE_OF_TWO)
    );
    Ok(())
}

/// Two entries of one operator are refused by `verify` and by `decode`.
#[test]
fn reattestation_two_entries_of_one_operator_refused() -> TestResult {
    let c = ctx()?;
    let digest = fixture("reattested entry");
    let sig = as_sig(&c.post(0, POSITION, digest)?);
    let twice = raw(POSITION, digest, vec![sig, sig]);
    assert_eq!(
        c.verify(&twice, &c.seen(&c.both(POSITION, digest)?)?)?,
        Err(ReattestError::RepeatedOperator)
    );
    assert_eq!(
        HeadReattestation::decode(&twice.encode()),
        Err(ReattestError::RepeatedOperator)
    );
    Ok(())
}

/// At threshold 1, an entry whose signature fails is dropped and the other
/// counts alone.
#[test]
fn reattestation_one_failing_entry_rest_counted() -> TestResult {
    let mut c = ctx()?;
    c.set = OperatorSet::new(
        1,
        &[c.ops[0].operator(), c.ops[1].operator()],
        c.ops[0].operator(),
    )?;
    let digest = fixture("reattested entry");
    let mut bad = as_sig(&c.post(0, POSITION, digest)?);
    bad.signature[20] ^= 0x01;
    let reattestation = raw(
        POSITION,
        digest,
        vec![bad, as_sig(&c.post(1, POSITION, digest)?)],
    );
    let counted = c.verify(&reattestation, NO_RECORDS)??;
    assert_eq!(counted.counted(), &[c.ops[1].operator()]);
    Ok(())
}

/// An `#active` key its operator later drops `Compromised` counts only
/// for a verifier that holds its first-seen record of that entry, the mark
/// its own count before the mark returned. The marks of one
/// re-attestation admit no entry of another under the same key.
#[test]
fn reattestation_under_later_compromised_active_refused_outside_first_seen() -> TestResult {
    let mut c = ctx()?;
    let digest = fixture("reattested entry");
    let reattestation = c.both(POSITION, digest)?;
    let other = c.both(POSITION, fixture("another reattested entry"))?;
    let seen = c.seen(&reattestation)?;
    assert_eq!(seen.len(), 2);
    c.ops[0].id = c.ops[0]
        .id
        .clone()
        .rotate_dropping(0x1d, KeyCondition::Compromised)?;
    assert_eq!(c.verify(&reattestation, NO_RECORDS)?, Err(ONE_OF_TWO));
    let counted = c.verify(&reattestation, &seen)??;
    assert_eq!(counted.counted().len(), 2);
    // The compromised key's entry earns no new mark.
    assert_eq!(counted.first_seen_marks().len(), 1);
    assert_eq!(c.verify(&other, &seen)?, Err(ONE_OF_TWO));
    Ok(())
}

/// An entry signed by the operator's host key in place of its `#active`
/// key is dropped.
#[test]
fn reattestation_under_host_key_refused() -> TestResult {
    let c = ctx()?;
    let digest = fixture("reattested entry");
    let under_host = c.post_by(0, c.ops[0].host.0, POSITION, digest)?;
    assert_eq!(
        c.assemble(POSITION, digest, &[under_host])?.sigs().len(),
        0,
        "the collector drops it"
    );
    let reattestation = raw(
        POSITION,
        digest,
        vec![as_sig(&under_host), as_sig(&c.post(1, POSITION, digest)?)],
    );
    assert_eq!(
        c.verify(&reattestation, &c.seen(&c.both(POSITION, digest)?)?)?,
        Err(ONE_OF_TWO)
    );
    Ok(())
}

/// Entries 3 to 5 signed under a host key its operator later marks
/// `Compromised`, and a re-attestation of entry 5 that `verify` counts
/// before the mark. The operator then marks that host key and the `#active`
/// key that signed its post `Compromised`: log-anchored acceptance outside
/// first-seen refuses entry 4, a fresh `verify` of the same re-attestation
/// refuses it, and the re-attestation counted before the mark still covers
/// entries 3 to 5, and only those entries.
#[test]
fn covered_entry_under_later_compromised_key_accepted() -> TestResult {
    let mut c = ctx()?;
    let entries = c.chain(3, POSITION)?;
    let in_force = c.in_force(4, 1)?;
    let last = entries.last().ok_or("no entries")?;
    let reattestation = c.both(POSITION, last.entry_digest())?;
    let counted = c.verify(&reattestation, NO_RECORDS)??;
    let host = c.ops[0].host.0;
    c.ops[0].id = c.ops[0]
        .id
        .clone()
        .drop_host(host, KeyCondition::Compromised)?
        .rotate_dropping(0x1a, KeyCondition::Compromised)?;
    let states = c.states()?;
    let entry = &entries[1];
    assert_eq!(
        accept_record(
            entry,
            entry.signatures(),
            Acceptance::LogAnchored(AnchoredAcceptanceInput {
                now: SystemTime::now(),
                genesis: &c.genesis,
                operator_set: &c.set,
                in_force: &in_force,
                operator_states: &states,
                first_seen: NO_RECORDS,
            }),
        ),
        Err(AcceptanceError::BelowThreshold {
            counted: 1,
            threshold: 2
        })
    );
    assert_eq!(c.verify(&reattestation, NO_RECORDS)?, Err(ONE_OF_TWO));
    let covered = counted.covers(&entries)?;
    for entry in &entries {
        assert!(covered.covers_entry(entry.fields().position, &entry.entry_digest()));
    }
    assert!(!covered.covers_entry(POSITION + 1, &fixture("reattestation item 6")));
    assert_eq!(covered.genesis_hash(), &c.genesis_hash);
    Ok(())
}

/// A different entry at a covered position is not covered: the
/// re-attestation covers the entries `covers` checked, not their positions.
#[test]
fn covered_entries_refuse_another_entry_at_a_covered_position() -> TestResult {
    let c = ctx()?;
    let entries = c.chain(3, POSITION)?;
    let last = entries.last().ok_or("no entries")?;
    let counted = c.verify(&c.both(POSITION, last.entry_digest())?, NO_RECORDS)??;
    let covered = counted.covers(&entries)?;
    let other = c.entry(
        4,
        fixture("reattestation other item 4"),
        entries[0].entry_digest(),
    )?;
    assert_ne!(other.entry_digest(), entries[1].entry_digest());
    assert!(covered.covers_entry(4, &entries[1].entry_digest()));
    assert!(!covered.covers_entry(4, &other.entry_digest()));
    Ok(())
}

/// Entry 6, after the re-attested position and under the compromised host
/// key, is checked under attribution and refused; the re-attestation does
/// not cover it.
#[test]
fn uncovered_entry_under_compromised_key_refused() -> TestResult {
    let mut c = ctx()?;
    let entries = c.chain(3, POSITION + 1)?;
    let in_force = c.in_force(POSITION + 1, 1)?;
    let host = c.ops[0].host.0;
    c.ops[0].id = c.ops[0]
        .id
        .clone()
        .drop_host(host, KeyCondition::Compromised)?;
    let states = c.states()?;
    let counted = c.verify(&c.both(POSITION, entries[2].entry_digest())?, NO_RECORDS)??;
    assert_eq!(counted.covers(&entries), Err(ReattestError::EndsElsewhere));
    let covered = counted.covers(&entries[..3])?;
    assert!(covered.covers_entry(POSITION, &entries[2].entry_digest()));
    assert!(!covered.covers_entry(POSITION + 1, &entries[3].entry_digest()));
    let after = &entries[3];
    assert_eq!(
        accept_record(
            after,
            after.signatures(),
            Acceptance::LogAnchored(AnchoredAcceptanceInput {
                now: SystemTime::now(),
                genesis: &c.genesis,
                operator_set: &c.set,
                in_force: &in_force,
                operator_states: &states,
                first_seen: NO_RECORDS,
            }),
        ),
        Err(AcceptanceError::BelowThreshold {
            counted: 1,
            threshold: 2
        })
    );
    Ok(())
}

#[test]
fn head_reattestation_round_trips() -> TestResult {
    let c = ctx()?;
    let reattestation = c.both(POSITION, fixture("reattested entry"))?;
    let bytes = reattestation.encode();
    assert_eq!(bytes.len(), 44 + 2 * 128);
    assert_eq!(&bytes[40..44], &2u32.to_be_bytes());
    assert_eq!(HeadReattestation::decode(&bytes)?, reattestation);
    assert_eq!(
        HeadReattestation::decode(&bytes[..bytes.len() - 1]),
        Err(ReattestError::Length)
    );
    assert_eq!(
        HeadReattestation::decode(&bytes[..43]),
        Err(ReattestError::Length)
    );
    Ok(())
}

/// The two entries swapped in the bytes are refused by `decode` and, built
/// past the decoder, by `verify`.
#[test]
fn head_reattestation_rejects_unsorted_operators() -> TestResult {
    let c = ctx()?;
    let reattestation = c.both(POSITION, fixture("reattested entry"))?;
    let mut bytes = reattestation.encode();
    let (first, second) = bytes[44..].split_at_mut(128);
    first.swap_with_slice(second);
    assert_eq!(
        HeadReattestation::decode(&bytes),
        Err(ReattestError::OutOfOrder)
    );
    let mut sigs = reattestation.sigs().to_vec();
    sigs.reverse();
    assert_eq!(
        c.verify(
            &raw(POSITION, fixture("reattested entry"), sigs),
            &c.seen(&reattestation)?
        )?,
        Err(ReattestError::OutOfOrder)
    );
    Ok(())
}

/// `k` = 17 is refused at its full length and before any entry is read,
/// and `k` = 16 at its full length reads.
#[test]
fn head_reattestation_over_max_operators_rejected() -> TestResult {
    let header = |k: u32| {
        let mut bytes = POSITION.to_be_bytes().to_vec();
        bytes.extend_from_slice(&[0x5a; 32]);
        bytes.extend_from_slice(&k.to_be_bytes());
        bytes
    };
    let with_entries = |k: u32| -> TestResult<Vec<u8>> {
        let mut bytes = header(k);
        for at in 0..k {
            bytes.extend_from_slice(&[u8::try_from(at)?; 32]);
            bytes.extend_from_slice(&[0u8; 96]);
        }
        Ok(bytes)
    };
    assert_eq!(
        HeadReattestation::decode(&with_entries(17)?),
        Err(ReattestError::TooManyEntries)
    );
    assert_eq!(
        HeadReattestation::decode(&header(17)),
        Err(ReattestError::TooManyEntries)
    );
    assert_eq!(
        HeadReattestation::decode(&header(u32::MAX)),
        Err(ReattestError::TooManyEntries)
    );
    assert_eq!(
        HeadReattestation::decode(&with_entries(16)?)?.sigs().len(),
        16
    );
    Ok(())
}

/// Entry 4 rebuilt over another predecessor breaks the link at 4; a gap in
/// positions breaks it too; another context is refused.
#[test]
fn covers_rejects_unlinked_entry() -> TestResult {
    let c = ctx()?;
    let mut entries = c.chain(3, POSITION)?;
    let counted = c.verify(&c.both(POSITION, entries[2].entry_digest())?, NO_RECORDS)??;
    let linked = entries.clone();
    entries[1] = c.entry(
        4,
        fixture("reattestation item 4"),
        fixture("another predecessor"),
    )?;
    assert_eq!(
        counted.covers(&entries),
        Err(ReattestError::NotLinked { position: 4 })
    );
    let gapped = [linked[0].clone(), linked[2].clone()];
    assert_eq!(
        counted.covers(&gapped),
        Err(ReattestError::NotLinked { position: POSITION })
    );
    let mut other = ctx()?;
    other.genesis_hash = fixture("another genesis");
    let foreign = other.chain(3, POSITION)?;
    assert_eq!(
        counted.covers(&foreign),
        Err(ReattestError::ContextMismatch)
    );
    assert_eq!(counted.covers(&[]), Err(ReattestError::EndsElsewhere));
    Ok(())
}

// ---------------------------------------------------------------------------
// Criterion 3: what a member client signs
// ---------------------------------------------------------------------------

fn signable_held(c: &Ctx, held: Option<[u8; 32]>) -> TestResult<Result<(), SignRefusal>> {
    let own_newest = c.ops[0].assignment(&c.genesis_hash, 1)?;
    let states = c.states()?;
    Ok(reattestation_signable(SignableInput {
        now: SystemTime::now(),
        genesis: &c.genesis,
        target: ReattestTarget::Held {
            position: POSITION,
            entry_digest: fixture("reattested entry"),
            held,
        },
        own_operator: &c.ops[0].operator(),
        own_newest: &own_newest,
        in_force: &[],
        operator_states: &states,
    }))
}

#[test]
fn signable_held_entry_accepted() -> TestResult {
    let c = ctx()?;
    assert_eq!(
        signable_held(&c, Some(fixture("reattested entry")))?,
        Ok(())
    );
    Ok(())
}

#[test]
fn signable_refuses_entry_not_held() -> TestResult {
    let c = ctx()?;
    assert_eq!(signable_held(&c, None)?, Err(SignRefusal::NotHeld));
    Ok(())
}

#[test]
fn signable_refuses_other_digest() -> TestResult {
    let c = ctx()?;
    assert_eq!(
        signable_held(&c, Some(fixture("another entry")))?,
        Err(SignRefusal::OtherDigest)
    );
    Ok(())
}

/// The verified chain's last entry.
const CHAIN_HEAD: u64 = 7;

/// A custody compromise: both operators' assignments at sequence 1 are in
/// force at `CHAIN_HEAD`; each operator then installs a new host pair and
/// marks its old host key `Compromised`, and signs an assignment at
/// `assign_seq` 2 naming the new pair.
struct MoveCase {
    c: Ctx,
    in_force: Vec<AssignmentInForce>,
    /// The operators' host seeds before the compromise.
    old_hosts: [u8; 2],
    /// Their heads before the compromise.
    old_heads: [[u8; 32]; 2],
    /// Each operator's new assignment.
    newest: [HostAssignment; 2],
}

fn move_case() -> TestResult<MoveCase> {
    let mut c = ctx()?;
    // In force at the move record's position, before the move applies.
    let in_force = c.in_force(CHAIN_HEAD + 1, 1)?;
    let old_hosts = [c.ops[0].host.0, c.ops[1].host.0];
    let old_heads = [c.ops[0].id.head, c.ops[1].id.head];
    for (op, new) in c.ops.iter_mut().zip([(0x1a, 0x1b), (0x2a, 0x2b)]) {
        let old = op.host.0;
        op.id = op
            .id
            .clone()
            .install_hosts(&[new])?
            .drop_host(old, KeyCondition::Compromised)?;
        op.host = new;
    }
    let newest = [
        c.ops[0].assignment(&c.genesis_hash, 2)?,
        c.ops[1].assignment(&c.genesis_hash, 2)?,
    ];
    Ok(MoveCase {
        c,
        in_force,
        old_hosts,
        old_heads,
        newest,
    })
}

impl MoveCase {
    /// The chain head's `entry_digest`.
    fn head_digest() -> [u8; 32] {
        fixture("reattestation chain head")
    }

    /// The item of a move record carrying `carried`.
    fn move_item(carried: Vec<HostAssignment>) -> TestResult<ItemBuf> {
        Ok(ContextRecord::Move(AssignmentList::new(carried)?).encode()?)
    }

    /// The entry at `CHAIN_HEAD + 1` over `item`, signed by each operator
    /// with the host key and head `signers` names.
    fn entry_over(
        &self,
        item: &ItemBuf,
        signers: [(u8, [u8; 32]); 2],
    ) -> TestResult<ReceivedChainEntry> {
        let mut entry = ChainEntry::new(ChainEntryFields {
            genesis_hash: self.c.genesis_hash,
            position: CHAIN_HEAD + 1,
            item_hash: item_hash(
                &self.c.genesis_hash,
                ChainItem::Context {
                    kind: ItemKind::ContextRecord,
                    item: item.as_item(),
                },
            )?,
            previous_hash: Self::head_digest(),
        })?;
        for (op, (host, head)) in self.c.ops.iter().zip(signers) {
            entry.push_signature(RecordSig::sign_for_testing(
                &entry,
                op.operator(),
                &key(host),
                head,
            )?)?;
        }
        Ok(ReceivedChainEntry::decode(&entry.encode())?)
    }

    /// The old running context's signers: the compromised host keys at the
    /// heads that listed them.
    fn old_signers(&self) -> [(u8, [u8; 32]); 2] {
        [
            (self.old_hosts[0], self.old_heads[0]),
            (self.old_hosts[1], self.old_heads[1]),
        ]
    }

    /// `reattestation_signable` of `entry` over `item` for operator 0,
    /// whose newest assignment is `own_newest`.
    fn signable(
        &self,
        entry: &ReceivedChainEntry,
        item: &ItemBuf,
        chain_head: (u64, [u8; 32]),
        own_newest: &HostAssignment,
        in_force: &[AssignmentInForce],
    ) -> TestResult<Result<(), SignRefusal>> {
        let states = self.c.states()?;
        Ok(reattestation_signable(SignableInput {
            now: SystemTime::now(),
            genesis: &self.c.genesis,
            target: ReattestTarget::Move {
                entry,
                item: item.as_item(),
                chain_head,
            },
            own_operator: &self.c.ops[0].operator(),
            own_newest,
            in_force,
            operator_states: &states,
        }))
    }

    /// `signable` of the move record carrying `carried`, signed by the old
    /// signers, after the verified chain head.
    fn signable_carrying(
        &self,
        carried: Vec<HostAssignment>,
    ) -> TestResult<Result<(), SignRefusal>> {
        let item = Self::move_item(carried)?;
        let entry = self.entry_over(&item, self.old_signers())?;
        self.signable(
            &entry,
            &item,
            (CHAIN_HEAD, Self::head_digest()),
            &self.newest[0],
            &self.in_force,
        )
    }
}

#[test]
fn signable_move_accepted() -> TestResult {
    let m = move_case()?;
    assert_eq!(m.signable_carrying(m.newest.to_vec())?, Ok(()));
    Ok(())
}

/// A chain head at another position or with another digest.
#[test]
fn signable_move_refuses_unlinked() -> TestResult {
    let m = move_case()?;
    let item = MoveCase::move_item(m.newest.to_vec())?;
    let entry = m.entry_over(&item, m.old_signers())?;
    for chain_head in [
        (CHAIN_HEAD - 1, MoveCase::head_digest()),
        (CHAIN_HEAD, fixture("another chain head")),
    ] {
        assert_eq!(
            m.signable(&entry, &item, chain_head, &m.newest[0], &m.in_force)?,
            Err(SignRefusal::NotLinked)
        );
    }
    Ok(())
}

#[test]
fn signable_move_refuses_item_hash_mismatch() -> TestResult {
    let m = move_case()?;
    let item = MoveCase::move_item(m.newest.to_vec())?;
    let entry = m.entry_over(&item, m.old_signers())?;
    let other = MoveCase::move_item(vec![
        m.newest[0],
        m.c.ops[1].assignment(&m.c.genesis_hash, 3)?,
    ])?;
    assert_eq!(
        m.signable(
            &entry,
            &other,
            (CHAIN_HEAD, MoveCase::head_digest()),
            &m.newest[0],
            &m.in_force
        )?,
        Err(SignRefusal::ItemHashMismatch)
    );
    Ok(())
}

/// A host-change record in the move entry's place.
#[test]
fn signable_move_refuses_non_move_item() -> TestResult {
    let m = move_case()?;
    let item = ContextRecord::HostChange(m.newest[0]).encode()?;
    let entry = m.entry_over(&item, m.old_signers())?;
    assert_eq!(
        m.signable(
            &entry,
            &item,
            (CHAIN_HEAD, MoveCase::head_digest()),
            &m.newest[0],
            &m.in_force
        )?,
        Err(SignRefusal::NotMoveRecord)
    );
    Ok(())
}

/// The move entry signed by the new, uncompromised host keys: an entry
/// that counts under attribution needs no re-attestation.
#[test]
fn signable_move_refuses_uncompromised_signers() -> TestResult {
    let m = move_case()?;
    let item = MoveCase::move_item(m.newest.to_vec())?;
    let entry = m.entry_over(
        &item,
        [
            (m.c.ops[0].host.0, m.c.ops[0].id.head),
            (m.c.ops[1].host.0, m.c.ops[1].id.head),
        ],
    )?;
    assert_eq!(
        m.signable(
            &entry,
            &item,
            (CHAIN_HEAD, MoveCase::head_digest()),
            &m.newest[0],
            &m.in_force
        )?,
        Err(SignRefusal::MoveNotUnderCompromisedKeys)
    );
    Ok(())
}

/// The client's own newest assignment is at `assign_seq` 3; the record
/// carries the one at 2.
#[test]
fn signable_move_refuses_missing_own_newest() -> TestResult {
    let m = move_case()?;
    let item = MoveCase::move_item(m.newest.to_vec())?;
    let entry = m.entry_over(&item, m.old_signers())?;
    let own_newest = m.c.ops[0].assignment(&m.c.genesis_hash, 3)?;
    assert_eq!(
        m.signable(
            &entry,
            &item,
            (CHAIN_HEAD, MoveCase::head_digest()),
            &own_newest,
            &m.in_force
        )?,
        Err(SignRefusal::LacksOwnNewest)
    );
    Ok(())
}

/// The other operator's carried assignment signed by its host key in place
/// of its `#active` key is no current assignment.
#[test]
fn signable_move_refuses_other_assignment_not_current() -> TestResult {
    let m = move_case()?;
    let mut forged = m.newest[1];
    forged.signature = sign_prehash_rfc6979(
        &key(m.c.ops[1].host.0),
        &forged.assignment_digest(&m.c.genesis_hash),
    )?;
    assert_eq!(
        m.signable_carrying(vec![m.newest[0], forged])?,
        Err(SignRefusal::OtherAssignmentNotCurrent {
            operator: m.c.ops[1].operator()
        })
    );
    Ok(())
}

/// The other operator's assignment in force is at its new head with
/// `assign_seq` 5, above the carried one at 2.
#[test]
fn signable_move_refuses_not_ordered_above() -> TestResult {
    let m = move_case()?;
    let mut in_force = m.in_force.clone();
    in_force[1] = AssignmentInForce::for_testing(
        m.c.ops[1]
            .assignment(&m.c.genesis_hash, 5)?
            .verify_anchored(&m.c.genesis, &m.c.ops[1].state()?, SystemTime::now())?,
        CHAIN_HEAD + 1,
    );
    let item = MoveCase::move_item(m.newest.to_vec())?;
    let entry = m.entry_over(&item, m.old_signers())?;
    assert_eq!(
        m.signable(
            &entry,
            &item,
            (CHAIN_HEAD, MoveCase::head_digest()),
            &m.newest[0],
            &in_force
        )?,
        Err(SignRefusal::NotOrderedAbove {
            operator: m.c.ops[1].operator()
        })
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Criterion 4: the collector
// ---------------------------------------------------------------------------

/// Posts of other pairs are not kept, and an operator posting twice at one
/// head yields one entry.
#[test]
fn assemble_keeps_one_post_per_operator() -> TestResult {
    let c = ctx()?;
    let digest = fixture("reattested entry");
    let first = c.post(0, POSITION, digest)?;
    let reattestation = c.assemble(
        POSITION,
        digest,
        &[
            c.post(1, POSITION, digest)?,
            first,
            first,
            c.post(0, POSITION + 1, digest)?,
            c.post(1, POSITION, fixture("another entry"))?,
        ],
    )?;
    assert_eq!(
        reattestation.sigs(),
        &[as_sig(&first), as_sig(&c.post(1, POSITION, digest)?)]
    );
    Ok(())
}

/// Of two posts from one operator, the one at the later head is kept, in
/// either arrival order.
#[test]
fn assemble_keeps_later_key_state_head() -> TestResult {
    let mut c = ctx()?;
    let digest = fixture("reattested entry");
    let earlier = c.post(0, POSITION, digest)?;
    c.ops[0].id = c.ops[0].id.clone().install_hosts(&[(0x1e, 0x1f)])?;
    let later = c.post(0, POSITION, digest)?;
    assert_ne!(earlier.key_state_head, later.key_state_head);
    for posts in [[earlier, later], [later, earlier]] {
        let reattestation = c.assemble(POSITION, digest, &posts)?;
        assert_eq!(reattestation.sigs(), &[as_sig(&later)]);
    }
    Ok(())
}

#[test]
fn assemble_drops_bad_signature() -> TestResult {
    let c = ctx()?;
    let digest = fixture("reattested entry");
    let mut bad = c.post(0, POSITION, digest)?;
    bad.signature[5] ^= 0x01;
    let good = c.post(1, POSITION, digest)?;
    assert_eq!(
        c.assemble(POSITION, digest, &[bad, good])?.sigs(),
        &[as_sig(&good)]
    );
    Ok(())
}

/// A 2-of-2 re-attestation counts; operator 0's signing `#active` key is
/// then marked `Compromised` and the re-attestation no longer counts; its
/// post at its new head replaces its entry, and the re-attestation counts
/// again.
#[test]
fn reattestation_counts_again_after_active_compromise_repost() -> TestResult {
    let mut c = ctx()?;
    let digest = fixture("reattested entry");
    let first_posts = [c.post(0, POSITION, digest)?, c.post(1, POSITION, digest)?];
    let reattestation = c.assemble(POSITION, digest, &first_posts)?;
    assert_eq!(c.verify(&reattestation, NO_RECORDS)??.counted().len(), 2);
    c.ops[0].id = c.ops[0]
        .id
        .clone()
        .rotate_dropping(0x1d, KeyCondition::Compromised)?;
    c.ops[0].active = 0x1d;
    assert_eq!(c.verify(&reattestation, NO_RECORDS)?, Err(ONE_OF_TWO));
    let repost = c.post(0, POSITION, digest)?;
    let reassembled = c.assemble(POSITION, digest, &[first_posts[0], first_posts[1], repost])?;
    assert_eq!(reassembled.sigs()[0], as_sig(&repost));
    assert_eq!(c.verify(&reassembled, NO_RECORDS)??.counted().len(), 2);
    Ok(())
}

/// Spec 25 Vector 123 (a): the host-change entry at position 3, each
/// operator's `reattest_digest` at its genesis key-state head, and the
/// 300-byte `head_reattestation`, whose signatures verify under the
/// operators' `#active` keys.
#[test]
fn head_reattest_digest_matches_vector_123() -> TestResult {
    use crate::context::chain::{ChainItem, item_hash};
    use crate::context::submission::{ItemBytes, ItemKind};
    use crate::context::test_fixtures::{
        REFERENCE_SCALAR, SECONDARY_SCALAR, spec_bytes, vector_101_genesis_hash, vector_111_signers,
    };
    let genesis_hash = vector_101_genesis_hash()?;
    let host_change = spec_bytes("host-change item (203 bytes):")?;
    let entry_digest_3 = ChainEntry::new(ChainEntryFields {
        genesis_hash,
        position: 3,
        item_hash: item_hash(
            &genesis_hash,
            ChainItem::Context {
                kind: ItemKind::ContextRecord,
                item: ItemBytes::new(&host_change)?,
            },
        )?,
        previous_hash: fixture("founding entry digest 2"),
    })?
    .entry_digest();
    assert_eq!(
        hex::encode(entry_digest_3),
        "15dd97cdec1f34f11cd71310384061df4087a92f5e6659ce05751869813a3511"
    );
    let bytes = spec_bytes("head_reattestation (300 bytes):")?;
    let reattestation = HeadReattestation::decode(&bytes)?;
    assert_eq!(reattestation.encode(), bytes);
    assert_eq!(reattestation.position(), 3);
    assert_eq!(reattestation.entry_digest(), &entry_digest_3);
    let [(member, _), (admin, _)] = vector_111_signers()?;
    let expected = [
        (
            member,
            SECONDARY_SCALAR,
            "3df75aa644ca999231f7e12851ef309ee56a57740de5529c6f7b5f4364c000a0",
        ),
        (
            admin,
            REFERENCE_SCALAR,
            "538899e00e6a51109ed0c0d548dfe4e950160fad0478b9b61042575752fc7865",
        ),
    ];
    assert_eq!(reattestation.sigs().len(), 2);
    for (sig, (assignment, scalar, digest)) in reattestation.sigs().iter().zip(expected) {
        assert_eq!(sig.operator, assignment.operator);
        assert_eq!(sig.key_state_head, assignment.key_state_head);
        let computed = head_reattest_digest(
            &genesis_hash,
            3,
            &entry_digest_3,
            &sig.operator,
            &sig.key_state_head,
        );
        assert_eq!(hex::encode(computed), digest);
        let active = scp_crypto::p256::P256SecretKey::from_scalar_bytes(
            &hex::decode(scalar)?
                .try_into()
                .map_err(|_| "a scalar is 32 bytes")?,
        )?;
        verify_prehash_strict(&active.public_key(), &computed, &sig.signature)?;
    }
    Ok(())
}

/// An assignment in force at another position than the move record's, or
/// of another context, is refused before any carried assignment is read.
#[test]
fn signable_move_refuses_in_force_elsewhere() -> TestResult {
    let m = move_case()?;
    let item = MoveCase::move_item(m.newest.to_vec())?;
    let entry = m.entry_over(&item, m.old_signers())?;
    let at_head = m.c.in_force(CHAIN_HEAD, 1)?;
    let other_genesis = HeldGenesis::for_testing(fixture("another genesis"));
    let mut other_context = m.in_force.clone();
    other_context[1] = AssignmentInForce::for_testing(
        m.c.ops[1]
            .assignment(&fixture("another genesis"), 1)?
            .verify_anchored(&other_genesis, &m.c.ops[1].state()?, SystemTime::now())?,
        CHAIN_HEAD + 1,
    );
    for in_force in [&at_head, &other_context] {
        assert_eq!(
            m.signable(
                &entry,
                &item,
                (CHAIN_HEAD, MoveCase::head_digest()),
                &m.newest[0],
                in_force
            )?,
            Err(SignRefusal::InForceElsewhere)
        );
    }
    Ok(())
}

/// Posts from 17 identities, of which 3 are the operator set's, assemble
/// into the 3 operators' entries: a post from outside the set is dropped
/// before the `MAX_OPERATORS` bound applies, and never appears.
#[test]
fn assemble_drops_posts_from_outside_the_operator_set() -> TestResult {
    let posters = (0..17u8)
        .map(|i| TestOperator::new(0x08 + i * 8))
        .collect::<TestResult<Vec<_>>>()?;
    let genesis_hash = fixture("reattestation genesis");
    let genesis = HeldGenesis::for_testing(genesis_hash);
    let mut operators: Vec<Identifier> =
        posters.iter().take(3).map(TestOperator::operator).collect();
    operators.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
    let set = OperatorSet::new(2, &operators, operators[0])?;
    let states = OperatorStates::new(
        posters
            .iter()
            .map(TestOperator::state)
            .collect::<TestResult<Vec<_>>>()?,
    )?;
    let digest = fixture("reattested entry");
    let posts = posters
        .iter()
        .map(|op| {
            let operator = op.operator();
            let signed =
                head_reattest_digest(&genesis_hash, POSITION, &digest, &operator, &op.id.head);
            Ok(ReattestPost {
                position: POSITION,
                entry_digest: digest,
                operator,
                key_state_head: op.id.head,
                signature: sign_prehash_rfc6979(&key(op.active), &signed)?,
            })
        })
        .collect::<TestResult<Vec<_>>>()?;
    let assembled = HeadReattestation::assemble(
        &genesis,
        POSITION,
        digest,
        &posts,
        &set,
        &states,
        SystemTime::now(),
    )?;
    let named: Vec<Identifier> = assembled.sigs().iter().map(|sig| sig.operator).collect();
    assert_eq!(named, operators);
    Ok(())
}

/// `09-security-model.md` §9.7.1, log-anchored class: a re-attestation
/// counts each operator under a state fresh at the verifier's time, at the
/// last instant inside `MAX_ATTESTATION_KEY_RESOLUTION_STALENESS`, and
/// counts no one one second past the bound.
#[test]
fn reattestation_refused_under_stale_operator_states() -> TestResult {
    let c = ctx()?;
    let digest = fixture("reattested entry");
    let reattestation = c.both(POSITION, digest)?;
    let at = SystemTime::now();
    let states = OperatorStates::new(vec![
        c.ops[0].id.resolved_at(at)?,
        c.ops[1].id.resolved_at(at)?,
    ])?;
    let (inside, past) = crate::test_kel::freshness_edges(at);
    let check = |now| {
        reattestation.verify(ReattestCheck {
            now,
            genesis: &c.genesis,
            operator_set: &c.set,
            operator_states: &states,
            first_seen: NO_RECORDS,
        })
    };
    assert_eq!(
        check(inside)?.counted(),
        &[c.ops[0].operator(), c.ops[1].operator()]
    );
    assert_eq!(
        check(past),
        Err(ReattestError::BelowThreshold {
            counted: 0,
            threshold: 2,
        })
    );
    Ok(())
}
