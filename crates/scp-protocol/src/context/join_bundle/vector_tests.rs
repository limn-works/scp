//! Spec 25 Vector 147, the join bundle parts (`25-test-vectors.md` §25.39;
//! `05-contexts.md` §5.12.3.1). Every value is read from spec 25 through
//! `test_fixtures::spec_25`.

use sha2::{Digest, Sha256};

use super::*;
use crate::context::metadata::StructuralMetadata;
use crate::context::metadata::tests::vector_111_structural;
use crate::context::test_fixtures::spec_bytes;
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

/// Vector 147's founding confirmations are `BE32(1) ‖` Vector 103's
/// confirmation, and read and write back to the same bytes.
#[test]
fn vector_147_founding_confirmations_match() -> TestResult {
    let bytes = spec_bytes("founding confirmations (164 bytes):")?;
    let confirmations = FoundingConfirmations::decode(&bytes)?;
    let vector_103 =
        FoundingConfirmation::decode(&spec_bytes("founding_confirmation (160 bytes):")?)?;
    assert_eq!(confirmations.as_slice(), [vector_103]);
    assert_eq!(confirmations.encode(), bytes);
    assert_eq!(FoundingConfirmations::new(vec![vector_103])?, confirmations);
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
