//! Spec 25 Vector 147, the join bundle parts (`25-test-vectors.md` §25.39;
//! `05-contexts.md` §5.12.3.1). Every value is read from spec 25 through
//! `test_fixtures::spec_25`.

use sha2::{Digest, Sha256};

use super::*;
use crate::context::metadata::StructuralMetadata;
use crate::context::metadata::tests::vector_111_structural;
use crate::context::test_fixtures::{spec_bytes, vector_101_genesis_hash, vector_103_confirmation};
use crate::test_kel::TestResult;

fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().into()
}

fn spec_digest(header: &str) -> TestResult<[u8; 32]> {
    Ok(spec_bytes(header)?
        .try_into()
        .map_err(|_| "the value is not 32 bytes")?)
}

/// The structural metadata computed from Vector 111's records encodes to
/// Vector 147's bytes, which decode to it.
#[test]
fn structural_metadata_matches_vector_147() -> TestResult {
    let expected = spec_bytes("structural metadata (1041 bytes):")?;
    let derived = vector_111_structural()?;
    assert_eq!(rmp_serde::to_vec_named(&derived)?, expected);
    let decoded: StructuralMetadata = rmp_serde::from_slice(&expected)?;
    assert_eq!(decoded, derived);
    Ok(())
}

/// Vector 103's confirmation, under the signature spec 25 prints, is the
/// printed one: its fields before the signature, its `founding_digest` and
/// its SHA-256; it reads back to itself.
#[test]
fn vector_103_founding_confirmation_matches() -> TestResult {
    let confirmation = vector_103_confirmation()?;
    let bytes = confirmation.encode();
    assert_eq!(bytes.len(), 4828);
    assert_eq!(
        bytes.get(..96),
        Some(
            spec_bytes(
                "founding_confirmation (4828 bytes), operator ‖ key_state_head ‖ entry_digest_2:"
            )?
            .as_slice()
        )
    );
    assert_eq!(
        confirmation.founding_digest(&vector_101_genesis_hash()?),
        spec_digest("founding_digest:")?
    );
    assert_eq!(
        sha256(&[bytes.as_slice()]),
        spec_digest("founding_confirmation SHA-256:")?
    );
    assert_eq!(FoundingConfirmation::decode(&bytes)?, confirmation);
    Ok(())
}

/// Vector 147's founding confirmations are `BE32(1) ‖` Vector 103's
/// confirmation, whose SHA-256 Vector 147 prints, and read and write back
/// to the same bytes.
#[test]
fn vector_147_founding_confirmations_match() -> TestResult {
    let vector_103 = vector_103_confirmation()?;
    let confirmations = FoundingConfirmations::new(vec![vector_103.clone()])?;
    let bytes = confirmations.encode();
    assert_eq!(bytes.len(), 4832);
    assert_eq!(
        sha256(&[bytes.as_slice()]),
        spec_digest("founding confirmations: 4832 bytes, SHA-256")?
    );
    let decoded = FoundingConfirmations::decode(&bytes)?;
    assert_eq!(decoded.as_slice(), std::slice::from_ref(&vector_103));
    assert_eq!(decoded, confirmations);
    Ok(())
}

/// Vector 147's checkpoint leaf holds Vector 124's leaf at index 0 of a
/// two-leaf tree, and its path folds to the root Vector 147 prints.
#[test]
fn vector_147_checkpoint_leaf_matches() -> TestResult {
    let bytes = spec_bytes("checkpoint leaf (324 bytes):")?;
    let leaf = CheckpointLeaf::decode(&bytes)?;
    assert_eq!(leaf.leaf.encode(), spec_bytes("leaf (271 bytes):")?);
    assert_eq!(leaf.proof.leaf_index, 0);
    assert_eq!(leaf.proof.tree_size, 2);
    assert_eq!(leaf.proof.path, [spec_digest("sibling leaf hash:")?]);
    let leaf_hash = sha256(&[&[0x00], leaf.leaf.encode()]);
    assert_eq!(
        sha256(&[&[0x01], &leaf_hash, &leaf.proof.path[0]]),
        spec_digest("inclusion root:")?
    );
    assert_eq!(leaf.encode()?, bytes);
    Ok(())
}
