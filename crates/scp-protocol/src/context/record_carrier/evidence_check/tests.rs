//! The drop and observation rows' checks on `A` (`05-contexts.md` §5.16.7,
//! "Records larger than one blob"): one test per refusal, each beside the
//! same `A` passing, and each row's check run on a first blob before any
//! chunk route exists.

use super::super::testing::{PassingCheck, PlainSeal, plain_opened_post};
use super::super::{
    CarrierError, CarrierRead, CarrierRecord, MAX_RECORD_CHUNK_BYTES, OpenedLabel, PostedRecord,
    ReadPost,
};
use super::*;
use crate::context::answer::Receipt;
use crate::context::chain::{ChainEntry, ChainEntryFields, RecordSig};
use crate::context::evidence::{DropEvidence, ObservationEvidence};
use crate::context::first_seen::FirstSeenSet;
use crate::context::test_fixtures::{TestOperator, fixture, two_operators};
use crate::test_kel::{TestResult, key};

/// The position every record of these tests stands at.
const AT: u64 = 9;

/// Two operators at threshold 2 in one context.
struct Ctx {
    ops: [TestOperator; 2],
    genesis_hash: [u8; 32],
    genesis: HeldGenesis,
    set: OperatorSet,
}

fn ctx() -> TestResult<Ctx> {
    let ops = two_operators(0x30, 0x40)?;
    let genesis_hash = fixture("carrier check genesis");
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

/// A reader's verified chain: the entries and receipts it holds, and what
/// is in force at [`AT`].
struct Held {
    entries: Vec<(u64, [u8; 32])>,
    receipts: Vec<[u8; 32]>,
    set: OperatorSet,
    in_force: Vec<AssignmentInForce>,
}

impl HeldChain for Held {
    fn entry_digest_at(&self, position: u64) -> Option<[u8; 32]> {
        self.entries
            .iter()
            .find(|(at, _)| *at == position)
            .map(|(_, digest)| *digest)
    }

    fn in_force_at(&self, position: u64) -> Option<ChainInForce<'_>> {
        (position == AT).then_some(ChainInForce {
            operator_set: &self.set,
            assignments: &self.in_force,
        })
    }

    fn holds_receipt(&self, receipt_digest: &[u8; 32]) -> bool {
        self.receipts.contains(receipt_digest)
    }
}

impl Ctx {
    fn states(&self) -> TestResult<OperatorStates> {
        Ok(OperatorStates::new(vec![
            self.ops[0].state()?,
            self.ops[1].state()?,
        ])?)
    }

    /// A reader's chain holding `entries` and `receipts`, with both
    /// operators' assignments in force at [`AT`].
    fn held(&self, entries: Vec<(u64, [u8; 32])>, receipts: Vec<[u8; 32]>) -> TestResult<Held> {
        let in_force = self
            .ops
            .iter()
            .map(|op| {
                Ok(AssignmentInForce::for_testing(
                    op.assignment(&self.genesis_hash, 1)?.verify_anchored(
                        &self.genesis,
                        &op.state()?,
                        SystemTime::now(),
                    )?,
                    AT,
                ))
            })
            .collect::<TestResult<Vec<_>>>()?;
        Ok(Held {
            entries,
            receipts,
            set: self.set,
            in_force,
        })
    }

    fn fields(label: &str, genesis_hash: [u8; 32]) -> ChainEntryFields {
        ChainEntryFields {
            genesis_hash,
            position: AT,
            item_hash: fixture(label),
            previous_hash: fixture("carrier check previous"),
        }
    }

    /// The signature of operator `index` under its host key at its head.
    fn sig(&self, record: &dyn SignedRecord, index: usize) -> TestResult<RecordSig> {
        let op = &self.ops[index];
        Ok(RecordSig::sign_for_testing(
            record,
            op.operator(),
            &key(op.host.0),
            op.id.head,
        )?)
    }

    /// A chain entry at [`AT`] whose item hash is the fixture `label`,
    /// signed by the operators `signers` index, and its `entry_digest`.
    fn entry_in(
        &self,
        label: &str,
        genesis_hash: [u8; 32],
        signers: &[usize],
    ) -> TestResult<(Vec<u8>, [u8; 32])> {
        let fields = Self::fields(label, genesis_hash);
        let mut entry = ChainEntry::new(fields)?;
        for index in signers {
            let sig = self.sig(&entry, *index)?;
            entry.push_signature(sig)?;
        }
        Ok((entry.encode(), fields.entry_digest()))
    }

    fn entry(&self, label: &str, signers: &[usize]) -> TestResult<(Vec<u8>, [u8; 32])> {
        self.entry_in(label, self.genesis_hash, signers)
    }

    /// A receipt at `position` for the item hash `label`, signed by
    /// `signers`, and its `receipt_digest`.
    fn receipt(
        &self,
        label: &str,
        position: u64,
        signers: &[usize],
    ) -> TestResult<(Vec<u8>, [u8; 32])> {
        let mut fields = Self::fields(label, self.genesis_hash);
        fields.position = position;
        let mut receipt = Receipt::for_entry(&ChainEntry::new(fields)?)?;
        for index in signers {
            let sig = self.sig(&receipt, *index)?;
            receipt.push_signature(sig)?;
        }
        Ok((receipt.encode_body(), receipt.receipt_digest()))
    }
}

/// Runs `check` on `A` over `held`, with no first-seen record.
fn run(
    c: &Ctx,
    chain: &Held,
    a: &[Vec<u8>],
    observation: bool,
) -> TestResult<Result<(), HeadRefusal>> {
    let states = c.states()?;
    let first_seen = FirstSeenSet::new();
    let check = HeldChainCheck {
        genesis: &c.genesis,
        chain,
        operator_states: &states,
        first_seen: &first_seen,
        now: SystemTime::now(),
    };
    Ok(if observation {
        sealed::CheckHead::check(&ObservationHeadCheck(check), a)
    } else {
        sealed::CheckHead::check(&DropHeadCheck(check), a)
    })
}

/// The observation row at a position the reader holds no entry at fetches
/// nothing: its check refuses before any chunk, as it refuses an entry
/// whose digest differs from the reader's there, while the same `A` over
/// the reader's own entry passes. Through the carrier, the refused check
/// leaves no chunk route and the passing one names every posted route.
#[test]
fn observation_head_check_refuses_unheld_position() -> TestResult {
    let c = ctx()?;
    let (e, digest) = c.entry("observed item", &[0, 1])?;
    let head = vec![vec![OBSERVATION_TAG], e.clone()];
    let holding = c.held(vec![(AT, digest)], Vec::new())?;
    assert_eq!(run(&c, &holding, &head, true)?, Ok(()));
    let unheld = c.held(vec![(AT + 1, digest)], Vec::new())?;
    assert_eq!(run(&c, &unheld, &head, true)?, Err(HeadRefusal));
    let other = c.held(vec![(AT, fixture("another entry"))], Vec::new())?;
    assert_eq!(run(&c, &other, &head, true)?, Err(HeadRefusal));

    let evidence = ObservationEvidence::new(e, vec![0x69; MAX_RECORD_CHUNK_BYTES])?;
    let PostedRecord::Chunked { first_blob, chunks } = CarrierRecord::ObservationEvidence {
        evidence: &evidence,
        seal: &PlainSeal,
    }
    .post()?
    else {
        return Err("a record past one blob was posted whole".into());
    };
    let states = c.states()?;
    let first_seen = FirstSeenSet::new();
    for (held, passes) in [(&unheld, false), (&holding, true)] {
        let check = ObservationHeadCheck(HeldChainCheck {
            genesis: &c.genesis,
            chain: held,
            operator_states: &states,
            first_seen: &first_seen,
            now: SystemTime::now(),
        });
        let read = CarrierRead::Evidence {
            founding: &PassingCheck,
            drop: &PassingCheck,
            observation: &check,
            seal: &PlainSeal,
        };
        let ReadPost::First(first) =
            read.read_opened_post(plain_opened_post(OpenedLabel::Evidence, &first_blob))?
        else {
            return Err("first blob read as a single blob".into());
        };
        let routes = first.authorize().map(|head| head.chunk_routes());
        if passes {
            let posted: Vec<[u8; 32]> = chunks.iter().map(|chunk| chunk.route).collect();
            assert_eq!(routes, Ok(posted));
        } else {
            assert_eq!(routes, Err(CarrierError::HeadCheckFailed));
        }
    }
    Ok(())
}

/// The observation row refuses another tag, an entry of another context,
/// and an entry one operator short of the threshold, each beside the
/// passing `A`.
#[test]
fn observation_head_check_refuses_each_rule() -> TestResult {
    let c = ctx()?;
    let (e, digest) = c.entry("observed item", &[0, 1])?;
    let held = c.held(vec![(AT, digest)], Vec::new())?;
    assert_eq!(
        run(&c, &held, &[vec![OBSERVATION_TAG], e.clone()], true)?,
        Ok(())
    );
    assert_eq!(
        run(&c, &held, &[vec![DROP_TAG], e], true)?,
        Err(HeadRefusal)
    );

    let (foreign, foreign_digest) =
        c.entry_in("observed item", fixture("another genesis"), &[0, 1])?;
    let held = c.held(vec![(AT, foreign_digest)], Vec::new())?;
    assert_eq!(
        run(&c, &held, &[vec![OBSERVATION_TAG], foreign], true)?,
        Err(HeadRefusal)
    );

    let (one, one_digest) = c.entry("observed item", &[0])?;
    let held = c.held(vec![(AT, one_digest)], Vec::new())?;
    assert_eq!(
        run(&c, &held, &[vec![OBSERVATION_TAG], one], true)?,
        Err(HeadRefusal)
    );
    Ok(())
}

/// A drop's records: a receipt at `position` for "receipted submission"
/// signed by `receipt_signers`, and an entry at [`AT`] ordering "drop item"
/// signed by `entry_signers`, with their digests.
type DropParts = ((Vec<u8>, [u8; 32]), (Vec<u8>, [u8; 32]));

fn drop_parts(
    c: &Ctx,
    position: u64,
    receipt_signers: &[usize],
    entry_signers: &[usize],
) -> TestResult<DropParts> {
    Ok((
        c.receipt("receipted submission", position, receipt_signers)?,
        c.entry("drop item", entry_signers)?,
    ))
}

/// The drop row's check runs on `A` before any chunk: over a reader that
/// holds neither `e` nor `r` it refuses and no chunk route exists; over a
/// reader that holds `e`, or one that holds only `r`'s receipt, it passes
/// and names every posted route.
#[test]
fn drop_head_check_runs_before_any_chunk() -> TestResult {
    let c = ctx()?;
    let ((r, receipt_digest), (e, entry_digest)) = drop_parts(&c, AT, &[0, 1], &[0, 1])?;
    let evidence = DropEvidence::new(
        r.clone(),
        e.clone(),
        vec![0x73; MAX_RECORD_CHUNK_BYTES],
        Vec::new(),
    )?;
    let PostedRecord::Chunked { first_blob, chunks } = CarrierRecord::DropEvidence {
        evidence: &evidence,
        seal: &PlainSeal,
    }
    .post()?
    else {
        return Err("a record past one blob was posted whole".into());
    };
    let posted: Vec<[u8; 32]> = chunks.iter().map(|chunk| chunk.route).collect();
    let states = c.states()?;
    let first_seen = FirstSeenSet::new();
    for (held, expected) in [
        (
            c.held(vec![(AT, fixture("another entry"))], Vec::new())?,
            Err(CarrierError::HeadCheckFailed),
        ),
        (
            c.held(vec![(AT, entry_digest)], Vec::new())?,
            Ok(posted.clone()),
        ),
        (c.held(Vec::new(), vec![receipt_digest])?, Ok(posted)),
    ] {
        let check = DropHeadCheck(HeldChainCheck {
            genesis: &c.genesis,
            chain: &held,
            operator_states: &states,
            first_seen: &first_seen,
            now: SystemTime::now(),
        });
        let read = CarrierRead::Evidence {
            founding: &PassingCheck,
            drop: &check,
            observation: &PassingCheck,
            seal: &PlainSeal,
        };
        let ReadPost::First(first) =
            read.read_opened_post(plain_opened_post(OpenedLabel::Evidence, &first_blob))?
        else {
            return Err("first blob read as a single blob".into());
        };
        assert_eq!(
            first.head_fields(),
            &[vec![DROP_TAG], r.clone(), e.clone()][..]
        );
        assert_eq!(first.authorize().map(|head| head.chunk_routes()), expected);
    }
    Ok(())
}

/// The drop row refuses, each beside the passing `A`: another tag, a
/// receipt at another position, an entry of another context, an entry
/// whose item hash is the receipt's submission hash, and a receipt or an
/// entry one operator short of the threshold.
#[test]
fn drop_head_check_refuses_each_rule() -> TestResult {
    let c = ctx()?;
    let ((r, _), (e, digest)) = drop_parts(&c, AT, &[0, 1], &[0, 1])?;
    let held = c.held(vec![(AT, digest)], Vec::new())?;
    let a_of = |tag: u8, r: &[u8], e: &[u8]| vec![vec![tag], r.to_vec(), e.to_vec()];
    assert_eq!(run(&c, &held, &a_of(DROP_TAG, &r, &e), false)?, Ok(()));
    assert_eq!(
        run(&c, &held, &a_of(OBSERVATION_TAG, &r, &e), false)?,
        Err(HeadRefusal)
    );

    let ((elsewhere, _), _) = drop_parts(&c, AT + 1, &[0, 1], &[0, 1])?;
    assert_eq!(
        run(&c, &held, &a_of(DROP_TAG, &elsewhere, &e), false)?,
        Err(HeadRefusal)
    );

    let (foreign, foreign_digest) = c.entry_in("drop item", fixture("another genesis"), &[0, 1])?;
    let foreign_held = c.held(vec![(AT, foreign_digest)], Vec::new())?;
    assert_eq!(
        run(&c, &foreign_held, &a_of(DROP_TAG, &r, &foreign), false)?,
        Err(HeadRefusal)
    );

    let (same, same_digest) = c.entry("receipted submission", &[0, 1])?;
    let same_held = c.held(vec![(AT, same_digest)], Vec::new())?;
    assert_eq!(
        run(&c, &same_held, &a_of(DROP_TAG, &r, &same), false)?,
        Err(HeadRefusal)
    );

    let ((short_r, _), (short_e, short_digest)) = drop_parts(&c, AT, &[0], &[0])?;
    let short_held = c.held(vec![(AT, short_digest)], Vec::new())?;
    assert_eq!(
        run(&c, &short_held, &a_of(DROP_TAG, &short_r, &e), false)?,
        Err(HeadRefusal)
    );
    assert_eq!(
        run(&c, &short_held, &a_of(DROP_TAG, &r, &short_e), false)?,
        Err(HeadRefusal)
    );
    Ok(())
}
