//! Recomputes `MAX_ITEM_BYTES` and the record bounds of
//! `09-security-model.md` §9.18.11 from their parts, as the table rows
//! derive them, so a changed record size, signature field or chunk size
//! fails here before a bound silently drifts from its derivation.
//!
//! Each part comes from the constant the code encodes with, and each layout
//! is the one `05-contexts.md` §5.16.5 and §5.16.7 states:
//! - `record_sig = operator ‖ host_key_id ‖ key_state_head ‖ signature`;
//! - `chain_entry = genesis_hash ‖ BE64(position) ‖ item_hash ‖
//!   previous_hash ‖ BE32(k) ‖ k × record_sig`;
//! - a receipt body is `BE64(position) ‖ submission_hash ‖ BE32(k) ‖ k ×
//!   record_sig`;
//! - a drop proof is its tag, the receipt, the chain entry and the item, each
//!   of the three after a `BE32` length, then `BE32(m) ‖ m × assignment`;
//! - `close_notice = BE32(len(e)) ‖ e ‖ BE32(len(i)) ‖ i ‖ leaf_key (32) ‖
//!   BE32(sender_leaf_index) ‖ BE32(m) ‖ m × assignment`.

use scp_crypto::signature_field::SCP_SIGNATURE_BYTES;

use super::MAX_ITEM_BYTES;
use crate::context::chain::{CHAIN_ENTRY_HEADER_LEN, RECORD_SIG_LEN};
use crate::context::evidence::MAX_PROOF_ASSIGNMENTS;
use crate::context::genesis::MAX_OPERATORS;
use crate::context::host_assignment::HOST_ASSIGNMENT_LEN;
use crate::context::record_carrier::{
    MAX_BUNDLE_CHUNKS, MAX_CLOSE_NOTICE_CHUNKS, MAX_EVIDENCE_CHUNKS, MAX_RECORD_CHUNK_BYTES,
    MAX_RECORD_HEAD_BYTES,
};
use crate::envelope::padding::BUCKET_SIZES;

/// A `BE32` length or count.
const BE32: usize = 4;

/// The tag byte that begins an evidence record (`09-security-model.md`
/// §9.9.3).
const EVIDENCE_TAG: usize = 1;

/// A first blob's fixed bytes around `A` and its chunk digests
/// (`05-contexts.md` §5.16.7, "Records larger than one blob"): the form
/// byte, `BE32(len(A))`, and the manifest's `BE64(len(R)) ‖ BE32(k)`.
const FIRST_BLOB_FIXED: usize = 1 + BE32 + 8 + BE32;

/// One chunk digest in a first blob's manifest.
const CHUNK_DIGEST: usize = 32;

/// The largest receipt body: `MAX_OPERATORS` record signatures.
const fn max_receipt() -> usize {
    8 + 32 + BE32 + MAX_OPERATORS * RECORD_SIG_LEN
}

/// The largest chain entry: `MAX_OPERATORS` record signatures.
const fn max_chain_entry() -> usize {
    CHAIN_ENTRY_HEADER_LEN + BE32 + MAX_OPERATORS * RECORD_SIG_LEN
}

/// A drop proof's bytes beside its item: the tag, three length prefixes,
/// the largest receipt and the largest chain entry.
const fn drop_core_without_item() -> usize {
    EVIDENCE_TAG + 3 * BE32 + max_receipt() + max_chain_entry()
}

/// A proof's assignment tail at `MAX_PROOF_ASSIGNMENTS` assignments.
const fn max_assignment_tail() -> usize {
    BE32 + MAX_PROOF_ASSIGNMENTS * HOST_ASSIGNMENT_LEN
}

/// The record sizes §9.18.11 states under the composite signature field.
#[test]
fn record_parts_have_the_sizes_spec_09_states() {
    assert_eq!(SCP_SIGNATURE_BYTES, 4_732);
    assert_eq!(RECORD_SIG_LEN, 32 + 32 + 32 + SCP_SIGNATURE_BYTES);
    assert_eq!(RECORD_SIG_LEN, 4_828);
    assert_eq!(HOST_ASSIGNMENT_LEN, 4_868);
    assert_eq!(max_chain_entry(), 38_732);
    assert_eq!(max_receipt(), 38_668);
    assert_eq!(drop_core_without_item(), 77_413);
    assert_eq!(MAX_PROOF_ASSIGNMENTS, 16);
    assert_eq!(max_assignment_tail(), 77_892);
}

/// `MAX_ITEM_BYTES`: the longest drop proof fills `MAX_EVIDENCE_CHUNKS`
/// chunks of `MAX_RECORD_CHUNK_BYTES`, so the item is that product less the
/// drop proof's other bytes (§9.18.11 `MAX_ITEM_BYTES`).
#[test]
fn max_item_bytes_is_the_evidence_carrier_less_a_drop_proofs_other_parts() {
    let evidence_carrier = MAX_EVIDENCE_CHUNKS as usize * MAX_RECORD_CHUNK_BYTES;
    assert_eq!(evidence_carrier, 1_048_446_976);
    assert_eq!(
        MAX_ITEM_BYTES,
        evidence_carrier - drop_core_without_item() - max_assignment_tail()
    );
    assert_eq!(MAX_ITEM_BYTES, 1_048_291_671);
}

/// `MAX_RECORD_CHUNK_BYTES`: the largest padding bucket less the 2,048 bytes
/// that hold a seal (48 under a join-time key, 1,681 under MLKEM1024-P384
/// HPKE: a 1,665-byte `enc` and a 16-byte tag) and the bucket's 4-byte
/// length suffix.
#[test]
fn max_record_chunk_bytes_leaves_room_for_the_largest_seal() {
    let largest_bucket = BUCKET_SIZES[BUCKET_SIZES.len() - 1];
    assert_eq!(largest_bucket, 262_144);
    assert_eq!(MAX_RECORD_CHUNK_BYTES, largest_bucket - 2_048);
    let hpke_seal = 1_665 + 16;
    assert!(hpke_seal.max(48) + 4 <= 2_048);
    // A single-form blob `0x00 ‖ R`, sealed under HPKE and padded, is at most
    // 1 + 260,096 + 1,681 + 4 bytes (`05-contexts.md` §5.16.7).
    let single_blob = 1 + MAX_RECORD_CHUNK_BYTES + hpke_seal + 4;
    assert_eq!(single_blob, 261_782);
    assert!(single_blob <= largest_bucket);
}

/// `MAX_EVIDENCE_CHUNKS`, `MAX_BUNDLE_CHUNKS` and `MAX_CLOSE_NOTICE_CHUNKS`:
/// the most chunk digests a first blob holds beside an `A` of
/// `MAX_RECORD_HEAD_BYTES` within one chunk's room, and one more does not
/// fit.
#[test]
fn chunk_counts_are_the_most_a_first_blob_with_the_longest_head_holds() {
    let first_blob =
        |chunks: usize| FIRST_BLOB_FIXED + MAX_RECORD_HEAD_BYTES + CHUNK_DIGEST * chunks;
    for count in [
        MAX_EVIDENCE_CHUNKS,
        MAX_BUNDLE_CHUNKS,
        MAX_CLOSE_NOTICE_CHUNKS,
    ] {
        let count = count as usize;
        assert_eq!(first_blob(count), 260_081);
        assert!(first_blob(count) <= MAX_RECORD_CHUNK_BYTES);
        assert!(first_blob(count + 1) > MAX_RECORD_CHUNK_BYTES);
    }
}

/// `MAX_CLOSE_NOTICE_CHUNKS`: the longest close notice, a chain entry of
/// `MAX_OPERATORS` signatures, an item of `MAX_ITEM_BYTES` and
/// `MAX_OPERATORS` assignments, fits its chunks, and its `A`, `e` and
/// `BE32(m) ‖ m × assignment` each after a `BE32` length, fits a first blob.
#[test]
fn the_longest_close_notice_fits_its_chunks() {
    let assignments = BE32 + MAX_OPERATORS * HOST_ASSIGNMENT_LEN;
    let notice = BE32 + max_chain_entry() + BE32 + MAX_ITEM_BYTES + 32 + BE32 + assignments;
    assert_eq!(notice, 1_048_369_395);
    assert!(notice <= MAX_CLOSE_NOTICE_CHUNKS as usize * MAX_RECORD_CHUNK_BYTES);
    let head = BE32 + max_chain_entry() + BE32 + assignments;
    assert_eq!(head, 77_688);
    assert!(head <= MAX_RECORD_HEAD_BYTES);
    let first_blob = FIRST_BLOB_FIXED + head + CHUNK_DIGEST * MAX_CLOSE_NOTICE_CHUNKS as usize;
    assert_eq!(first_blob, 206_697);
}

/// A resubmission post (`BE8(0x05) ‖ BE32(len) ‖ submission`) travels in one
/// blob, so the longest submission it carries is `MAX_RECORD_CHUNK_BYTES`
/// less its 5-byte header (`09-security-model.md` §9.7.1 "Packing").
#[test]
fn the_longest_resubmitted_submission_is_one_chunk_less_its_header() {
    assert_eq!(MAX_RECORD_CHUNK_BYTES - (1 + BE32), 260_091);
}
