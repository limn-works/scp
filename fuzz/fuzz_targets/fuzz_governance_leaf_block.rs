#![no_main]
#![allow(clippy::unwrap_used, clippy::panic, clippy::expect_used)]

//! Governance leaf block decode fuzz target (`07-trust-validation-and-capabilities.md`
//! §7.3.1.1 "Canonical encoding", story SCP-328).
//!
//! # Trust boundary
//!
//! B2, post-MLS: the block is a Commit's `authenticated_data`, which a relay
//! carries in the clear and a member decodes after openmls verified the
//! frame. A malicious member signs whatever block bytes it chooses, so every
//! byte of the block is attacker-chosen input to the decoder.
//!
//! # Invariants
//!
//! - **I1**: no input panics `open_block` or `receive_commit`.
//! - **I2** (no forgery): `open_block` returns a body only for the one block a
//!   member sealed. Arbitrary bytes that open are that block byte for byte,
//!   and the valid block with any byte changed is refused.
//!
//! # Strategy
//!
//! A real Alice and Bob group is built once per fuzzer process over the
//! production `scp-mls` API (thread-local; libFuzzer runs single-threaded).
//! Alice seals one valid block at epoch 1. Each input then reaches the
//! decoder three ways:
//!
//! 1. straight in as a block, through `open_block` under Alice's binding;
//! 2. XOR-ed over the valid block (cyclically, with the last byte flipped
//!    when the XOR changed nothing), so the canonical checks after the
//!    header and the AEAD tag are reached on most inputs;
//! 3. straight in as a Commit frame, through `receive_commit` on a fresh
//!    copy of Bob restored from his snapshot, so a frame openmls refuses
//!    leaves no state behind for the next input.

use libfuzzer_sys::fuzz_target;
use rand::rngs::OsRng;
use scp_clock::SystemClock;
use scp_crypto::p256::P256SecretKey;
use scp_did::SigningKeyId;
use scp_mls::credential::ScpCredential;
use scp_mls::group::{add_member, create_group, generate_key_package, join_group};
use scp_mls::{GovernanceLeafBlockInput, ScpMlsGroup, open_block, receive_commit, seal_block};
use std::cell::RefCell;

const CONTEXT_ID: &str = "ctx-fuzz-governance-leaf-block";
/// Alice created the group, so her leaf is leaf 0.
const ALICE_LEAF: u32 = 0;

struct FuzzState {
    /// Bob's group at epoch 1, read-only for `open_block`.
    bob: ScpMlsGroup,
    /// Bob's serialized state, restored fresh for each `receive_commit`.
    bob_snapshot: zeroize::Zeroizing<Vec<u8>>,
    /// A block Alice sealed at epoch 1 under `CONTEXT_ID`.
    valid_block: Vec<u8>,
    /// The body inside `valid_block`.
    valid_body: Vec<u8>,
}

fn credential(name: &str) -> Option<ScpCredential> {
    ScpCredential::new(format!("did:dht:z6Mkfuzz{name}"), None, SigningKeyId::Active).ok()
}

fn build_state() -> Option<FuzzState> {
    let alice_wrapping = P256SecretKey::random(&mut OsRng).public_key().to_uncompressed();
    let mut alice = create_group(&credential("Alice")?, &alice_wrapping, &SystemClock).ok()?;
    let bob_wrapping = P256SecretKey::random(&mut OsRng).public_key().to_uncompressed();
    let (bob_bundle, bob_signer, bob_provider) =
        generate_key_package(&credential("Bob")?, &bob_wrapping, &SystemClock).ok()?;
    let add = add_member(
        &mut alice,
        bob_bundle.key_package().clone().into(),
        &GovernanceLeafBlockInput::empty(CONTEXT_ID),
        &SystemClock,
    )
    .ok()?;
    let bob = join_group(&add.welcome, bob_provider, bob_signer, &SystemClock).ok()?;

    let valid_body = b"fuzz governance leaf block body".to_vec();
    let valid_block = seal_block(
        &alice,
        &GovernanceLeafBlockInput {
            context_id: CONTEXT_ID,
            body: &valid_body,
        },
    )
    .ok()?;

    // Positive control, once: Bob opens the untampered block. Without it the
    // decoder's checks after the tag would be unreachable and the target
    // would fuzz nothing past the header.
    let opened = open_block(&bob, CONTEXT_ID, ALICE_LEAF, &valid_block)
        .expect("fuzz harness broken: Bob cannot open Alice's untampered block");
    assert_eq!(opened.as_slice(), valid_body.as_slice());

    let bob_snapshot = bob.serialize_state().ok()?;
    Some(FuzzState {
        bob,
        bob_snapshot,
        valid_block,
        valid_body,
    })
}

thread_local! {
    static STATE: RefCell<Option<FuzzState>> = const { RefCell::new(None) };
}

fuzz_target!(|data: &[u8]| {
    STATE.with(|cell| {
        let mut guard = cell.borrow_mut();
        if guard.is_none() {
            *guard = build_state();
        }
        let Some(state) = guard.as_ref() else {
            // Group construction failed (a transient RNG failure); nothing to fuzz.
            return;
        };

        // Path 1: arbitrary bytes as the block.
        if let Ok(body) = open_block(&state.bob, CONTEXT_ID, ALICE_LEAF, data) {
            assert_eq!(data, state.valid_block.as_slice(), "I2: forged block opened");
            assert_eq!(body.as_slice(), state.valid_body.as_slice());
        }

        // Path 2: the valid block with at least one byte changed.
        if !data.is_empty() {
            let mut tampered = state.valid_block.clone();
            for (i, b) in data.iter().enumerate() {
                let at = i % tampered.len();
                tampered[at] ^= b;
            }
            if tampered == state.valid_block {
                let last = tampered.len() - 1;
                tampered[last] ^= 1;
            }
            assert!(
                open_block(&state.bob, CONTEXT_ID, ALICE_LEAF, &tampered).is_err(),
                "I2: a tampered block opened"
            );
        }

        // Path 3: arbitrary bytes as a Commit frame, on a fresh Bob.
        if let Ok(mut bob) = ScpMlsGroup::deserialize_state(&state.bob_snapshot) {
            let _ = receive_commit(&mut bob, CONTEXT_ID, data);
        }
    });
});
