#![no_main]

//! Absence-by-position proof fuzz target (Tier 3).
//!
//! Strategy: build a REAL event log from the fuzz bytes, pick a head (a tree
//! size), a present event P, and an absent event A at P's `sequence` (P with
//! its timestamp changed), prove A absent, then mutate the proof's index,
//! size, path bits, occupant leaf hash, and the claimed event's bytes
//! (`07-trust-validation-and-capabilities.md` §7.3.1, "Proof of absence";
//! ADR-011 criterion 4).
//!
//! Security invariants verified:
//! - I1: `prove_absence` and `verify_absence` never panic on any input.
//! - I2: Every honest proof verifies against the root of its head: A's, and
//!   that of an event whose `sequence` is the head's size or more.
//! - I3: No mutation verifies the absence of a present event: whenever
//!   `verify_absence` accepts bytes against the head, the bytes' leaf hash is
//!   not among the head's leaves.

use libfuzzer_sys::fuzz_target;
use scp_did::DID;
use scp_event_log::proof::{AbsenceProof, prove_absence, verify_absence};
use scp_event_log::tree::{GENESIS_PREV_HASH, append_unsigned_event, root};
use scp_event_log::{Event, EventLog, EventLogError, EventPayload, EventType, LeafForm, LogHead};
use sha2::{Digest, Sha256};

fn make_event(sequence: u64, timestamp: u64, prev_hash: [u8; 32], payload: &[u8]) -> Event {
    Event {
        event_type: EventType::MessageSent,
        actor_did: DID::from("did:fuzz:absence".to_owned()),
        timestamp,
        sequence,
        payload: EventPayload {
            data: payload.to_vec(),
        },
        prev_hash,
        // append_unsigned_event skips signature verification — safe for fuzzing.
        signature: Vec::new(),
    }
}

fn leaf_hash(bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update([0x00]);
    hasher.update(bytes);
    hasher.finalize().into()
}

/// I3: an accepted absence claim names bytes that are no leaf of the head.
fn assert_sound(head_leaves: &[[u8; 32]], event: &[u8], proof: &AbsenceProof, root: &[u8; 32]) {
    let tree_size = head_leaves.len() as u64;
    if verify_absence(&LogHead { form: LeafForm::Retired, tree_size, root: *root }, event, proof) {
        let hash = leaf_hash(event);
        assert!(
            !head_leaves.contains(&hash),
            "security invariant I3 violated: verify_absence accepted a present \
             event (tree_size={tree_size})"
        );
    }
}

fuzz_target!(|data: &[u8]| {
    if data.len() < 8 {
        return;
    }
    let n_leaves = usize::from(data[0] & 0x0f) + 1; // 1..=16
    let size_raw = data[1];
    let present_raw = data[2];
    let path_step_raw = data[3];
    let byte_raw = data[4];
    let bit = 1u8 << (data[5] & 0x07);
    let index_delta = u64::from(data[6]);
    let event_byte_raw = data[7];
    let payload = &data[8..];

    // Build the log and keep each event's bytes.
    let mut log = EventLog::new("fuzz-absence".to_owned());
    let mut prev = GENESIS_PREV_HASH;
    let mut events = Vec::with_capacity(n_leaves);
    for i in 0..n_leaves {
        let start = (i * 4).min(payload.len());
        let chunk = &payload[start..payload.len().min(start + 4)];
        let event = make_event(i as u64, 1_000_000 + i as u64, prev, chunk);
        if append_unsigned_event(&mut log, &event).is_err() {
            return;
        }
        let Some(last) = log.leaves().last() else {
            return;
        };
        prev = *last;
        let Ok(bytes) = rmp_serde::to_vec(&event) else {
            return;
        };
        events.push((event, bytes));
    }

    // The head: the first `tree_size` leaves (1..=n) and their root.
    let tree_size = usize::from(size_raw) % n_leaves + 1;
    let head_leaves = log.leaves()[..tree_size].to_vec();
    let mut head = EventLog::new("fuzz-head".to_owned());
    for leaf in &head_leaves {
        head.push_leaf_raw(*leaf);
    }
    let head_root = root(&head);
    let size = tree_size as u64;

    // P is present in the head; A is P with its timestamp moved, so A sits at
    // P's sequence and is absent.
    let present_index = usize::from(present_raw) % tree_size;
    let (present_event, present_bytes) = &events[present_index];
    let mut absent_event = present_event.clone();
    absent_event.timestamp = absent_event.timestamp.wrapping_add(1 + u64::from(byte_raw));
    let Ok(absent_bytes) = rmp_serde::to_vec(&absent_event) else {
        return;
    };

    // P has no absence proof.
    assert!(
        matches!(
            prove_absence(&log, present_bytes, size),
            Err(EventLogError::AbsenceProofForPresentEvent)
        ),
        "prove_absence of a present event must be refused"
    );

    // I2: A's honest proof verifies; P never verifies with it.
    let Ok(proof) = prove_absence(&log, &absent_bytes, size) else {
        return;
    };
    assert!(
        verify_absence(&LogHead { form: LeafForm::Retired, tree_size: size, root: head_root }, &absent_bytes, &proof),
        "security invariant I2 violated: an honest absence proof did not verify"
    );
    assert!(
        !verify_absence(&LogHead { form: LeafForm::Retired, tree_size: size, root: head_root }, present_bytes, &proof),
        "security invariant I3 violated: P verified with A's proof"
    );

    // I2: an event past the head verifies with the empty proof.
    let mut beyond = absent_event.clone();
    beyond.sequence = size.wrapping_add(index_delta);
    if let Ok(beyond_bytes) = rmp_serde::to_vec(&beyond) {
        if let Ok(empty) = prove_absence(&log, &beyond_bytes, size) {
            assert!(
                verify_absence(&LogHead { form: LeafForm::Retired, tree_size: size, root: head_root }, &beyond_bytes, &empty),
                "security invariant I2 violated: the empty proof past the head did not verify"
            );
        }
    }

    // I3 over every mutation, for both P and A.
    let Some(occupant) = proof.occupant.clone() else {
        return;
    };
    let mut mutations = Vec::new();

    let mut relabelled = occupant.clone();
    relabelled.leaf_index = relabelled.leaf_index.wrapping_add(index_delta);
    mutations.push(relabelled);

    let mut resized = occupant.clone();
    resized.tree_size = resized.tree_size.wrapping_add(index_delta);
    mutations.push(resized);

    if !occupant.path.is_empty() {
        let mut flipped = occupant.clone();
        let step = usize::from(path_step_raw) % flipped.path.len();
        flipped.path[step][usize::from(byte_raw) % 32] ^= bit;
        mutations.push(flipped);

        let mut shortened = occupant.clone();
        shortened.path.pop();
        mutations.push(shortened);
    }

    let mut lengthened = occupant.clone();
    lengthened.path.push([byte_raw; 32]);
    mutations.push(lengthened);

    let mut reoccupied = occupant.clone();
    reoccupied.leaf_hash[usize::from(byte_raw) % 32] ^= bit;
    mutations.push(reoccupied);

    let mut as_present = occupant.clone();
    as_present.leaf_hash = leaf_hash(present_bytes);
    mutations.push(as_present);

    for mutated in mutations {
        let mutated = AbsenceProof {
            occupant: Some(mutated),
        };
        assert_sound(&head_leaves, present_bytes, &mutated, &head_root);
        assert_sound(&head_leaves, &absent_bytes, &mutated, &head_root);
    }
    assert_sound(
        &head_leaves,
        present_bytes,
        &AbsenceProof { occupant: None },
        &head_root,
    );

    // The claimed event's bytes mutated: one flipped bit, and the rest of the
    // fuzz input as bytes.
    let mut event_flipped = present_bytes.clone();
    let at = usize::from(event_byte_raw) % event_flipped.len().max(1);
    if let Some(byte) = event_flipped.get_mut(at) {
        *byte ^= bit;
    }
    for bytes in [event_flipped.as_slice(), payload] {
        assert_sound(&head_leaves, bytes, &proof, &head_root);
        assert_sound(
            &head_leaves,
            bytes,
            &AbsenceProof { occupant: None },
            &head_root,
        );
        let _ = prove_absence(&log, bytes, size);
    }
});
