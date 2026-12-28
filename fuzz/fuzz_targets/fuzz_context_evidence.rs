#![no_main]
#![allow(clippy::unwrap_used, clippy::panic, clippy::expect_used)]

//! B2, post-MLS plaintext: the evidence bytes a member reads after it opens a
//! post under the join-time key's EVIDENCE seal (`09-security-model.md`
//! §9.9.3 step 1, tags 0x01 to 0x04; `05-contexts.md` §5.16.7).
//!
//! I1: no input panics the decoder. Evidence that decodes re-encodes to
//! exactly its input bytes (the encoding is canonical: an equivocation's
//! entries are in ascending `entry_digest` order, an equivocation's or a
//! drop's assignments in ascending order of operator and `host_key`, and a
//! founding `v` holds no field or exactly fields 1, 7 and 8), its tag is the
//! input's first byte, its `evidence_core` is a prefix of its input (the
//! whole input for tags 0x03 and 0x04), and its `evidence_hash` is the hash
//! of that core.
//!
//! I2: no decoded evidence panics the verifier (§9.9.3, "Two proofs" and
//! the founding checks) under two fixed key states of two test identities,
//! in Vector 101's context, whose genesis hash every seed names, with no
//! first-seen record: a first-seen record is a mark the member's own
//! verifier returned, which no input bytes stand for. Evidence that
//! verifies keeps its tag and its `evidence_hash`, and names operators of
//! the operator set only, in ascending byte order, each once. For a proof,
//! under the same identities after each marks its host key `Compromised`, the
//! first-seen marks that verification returned admit exactly the operators
//! it named, and with no first-seen record the evidence names no one. For
//! founding evidence, under the same identities after each marks its
//! `#active` key `Compromised`, those marks admit `g` and the evidence names
//! the operators it named with its act identity unchanged, and with no
//! first-seen record it is refused.
//!
//! I3: the input read as a member's stored first-seen set either is refused
//! or re-encodes to exactly the input (the marks are in strictly ascending
//! order, so the form is canonical).

use libfuzzer_sys::fuzz_target;
use scp_did::KeyCondition;
use scp_protocol::context::evidence::{Evidence, EvidenceCheck};
use scp_protocol::context::first_seen::FirstSeenSet;
use scp_protocol::context::genesis::{OperatorSet, PairCheck};
use scp_protocol::context::{HeldGenesis, OperatorStates};
use scp_protocol::test_kel::incept;
use sha2::{Digest, Sha256};
use std::time::SystemTime;

/// Vector 101's `genesis_hash`, which every seed names.
const GENESIS_HASH: [u8; 32] = [
    0xb8, 0x46, 0xd8, 0xf0, 0xac, 0x76, 0x11, 0xfa, 0x67, 0xbd, 0x69, 0x71, 0x7e, 0x95, 0xe5, 0xe9,
    0x44, 0xe9, 0x09, 0x6d, 0x11, 0xf1, 0x8a, 0x69, 0x30, 0x01, 0xea, 0x6f, 0x1d, 0x19, 0x8c, 0xe9,
];

/// Two test identities' resolved key states, their operator set at
/// threshold 2, and the same identities after each marks its one host key
/// `Compromised`.
struct KeyStates {
    clean: OperatorStates,
    set: OperatorSet,
    compromised: OperatorStates,
    active_compromised: OperatorStates,
    /// The instant just after the resolutions, the time every check reads,
    /// so the states stay fresh however long the run lasts.
    now: SystemTime,
}

thread_local! {
    static KEY_STATES: Option<KeyStates> = key_states();
}

fn key_states() -> Option<KeyStates> {
    let a = incept(0x10, 0x11, 0x12)
        .ok()?
        .install_hosts(&[(0x13, 0x14)])
        .ok()?;
    let b = incept(0x20, 0x21, 0x22)
        .ok()?
        .install_hosts(&[(0x23, 0x24)])
        .ok()?;
    let mut ids = [a.identifier, b.identifier];
    ids.sort_by(|x, y| x.as_bytes().cmp(y.as_bytes()));
    let set = OperatorSet::new(2, &ids, ids[0]).ok()?;
    let clean = OperatorStates::new(vec![a.resolved().ok()?, b.resolved().ok()?]).ok()?;
    let (a_active, b_active) = (
        a.clone()
            .rotate_dropping(0x15, KeyCondition::Compromised)
            .ok()?,
        b.clone()
            .rotate_dropping(0x25, KeyCondition::Compromised)
            .ok()?,
    );
    let active_compromised =
        OperatorStates::new(vec![a_active.resolved().ok()?, b_active.resolved().ok()?]).ok()?;
    let a = a.drop_host(0x13, KeyCondition::Compromised).ok()?;
    let b = b.drop_host(0x23, KeyCondition::Compromised).ok()?;
    let compromised = OperatorStates::new(vec![a.resolved().ok()?, b.resolved().ok()?]).ok()?;
    Some(KeyStates {
        clean,
        set,
        compromised,
        active_compromised,
        now: SystemTime::now(),
    })
}

fn verify(evidence: &Evidence) {
    KEY_STATES.with(|key_states| {
        let Some(KeyStates {
            clean,
            set,
            compromised,
            active_compromised,
            now,
        }) = key_states
        else {
            return;
        };
        let held = HeldGenesis::for_testing(GENESIS_HASH);
        let check = |states: &OperatorStates, first_seen: &FirstSeenSet| {
            evidence.verify(EvidenceCheck {
                now: *now,
                genesis: &held,
                operator_set: set,
                operator_states: states,
                first_seen,
                pair: PairCheck::NotAPair,
            })
        };
        let Ok(verified) = check(clean, &FirstSeenSet::new()) else {
            return;
        };
        assert_eq!(verified.tag(), evidence.tag());
        assert_eq!(verified.evidence_hash(), &evidence.hash().unwrap());
        assert_eq!(verified.genesis_hash(), &GENESIS_HASH);
        let named = verified.named();
        assert!(named.windows(2).all(|w| w[0].as_bytes() < w[1].as_bytes()));
        assert!(named.iter().all(|id| set.operators().contains(id)));
        let mut recorded = FirstSeenSet::new();
        for mark in verified.first_seen_marks() {
            recorded.record(*mark);
        }
        // Founding evidence: after both `#active` keys are marked
        // `Compromised`, host keys untouched, the marks the verifier returned
        // admit `g`'s signatures and the evidence names the operators it named
        // before; with no record, `g` fails check 4.
        if matches!(evidence, Evidence::Founding(_)) {
            let after = check(active_compromised, &recorded).unwrap();
            assert_eq!(after.named(), named);
            assert_eq!(after.act_id(), verified.act_id());
            assert!(check(active_compromised, &FirstSeenSet::new()).is_err());
            return;
        }
        // A proof: the marks admit, after both host keys are marked
        // `Compromised`, exactly the operators it named before; with no
        // record, a signature under a compromised host key names no one.
        let after = check(compromised, &recorded).unwrap();
        assert_eq!(after.named(), named);
        assert_eq!(after.evidence_hash(), verified.evidence_hash());
        assert!(
            check(compromised, &FirstSeenSet::new())
                .unwrap()
                .named()
                .is_empty()
        );
    });
}

fuzz_target!(|data: &[u8]| {
    if let Ok(set) = FirstSeenSet::decode_own_store(data) {
        assert_eq!(set.encode(), data);
    }
    if let Ok(evidence) = Evidence::decode(data) {
        assert_eq!(evidence.encode().unwrap(), data);
        assert_eq!(evidence.tag() as u8, data[0]);
        let core = evidence.encode_core().unwrap();
        assert!(data.starts_with(&core));
        if matches!(data[0], 0x03 | 0x04) {
            assert_eq!(core, data);
        }
        let expected: [u8; 32] = Sha256::new()
            .chain_update(b"SCP-CONTEXT-EVIDENCE-V1:")
            .chain_update(&core)
            .finalize()
            .into();
        assert_eq!(evidence.hash().unwrap(), expected);
        verify(&evidence);
    }
});
