//! The `contested_branches` codec (`05-contexts.md` §5.12.3.1, "Contested
//! branches" and "Wire checks").

use scp_did::Identifier;

use super::super::{ContestedBranches, ContestedBranchesError, MAX_CONTESTED_BRANCHES};
use super::{TestResult, member};

/// Two identifiers in ascending order of their text forms.
fn ordered() -> (Identifier, Identifier) {
    let (a, b) = (member(0x21), member(0x22));
    if a.to_string() < b.to_string() {
        (a, b)
    } else {
        (b, a)
    }
}

/// `BE32(len(value)) ‖ value`.
fn field(value: &[u8]) -> TestResult<Vec<u8>> {
    let mut out = u32::try_from(value.len())?.to_be_bytes().to_vec();
    out.extend_from_slice(value);
    Ok(out)
}

/// An empty field holds no position, and two entries round-trip through
/// the encoding the spec writes byte for byte.
#[test]
fn the_field_round_trips_and_is_written_as_the_spec_states() -> TestResult {
    assert_eq!(
        ContestedBranches::decode(&[])?,
        ContestedBranches::default()
    );
    assert!(ContestedBranches::default().encode().is_empty());
    let (a, b) = ordered();
    let field_value = ContestedBranches::new(vec![
        (a, vec![vec![vec![1, 2]], vec![vec![3], vec![4, 5, 6]]]),
        (b, vec![vec![vec![7]], vec![vec![8]]]),
    ])?;
    let mut expected = field(a.to_string().as_bytes())?;
    expected.extend_from_slice(&2u32.to_be_bytes());
    expected.extend_from_slice(&1u32.to_be_bytes());
    expected.extend(field(&[1, 2])?);
    expected.extend_from_slice(&2u32.to_be_bytes());
    expected.extend(field(&[3])?);
    expected.extend(field(&[4, 5, 6])?);
    expected.extend(field(b.to_string().as_bytes())?);
    expected.extend_from_slice(&2u32.to_be_bytes());
    for frame in [[7u8], [8u8]] {
        expected.extend_from_slice(&1u32.to_be_bytes());
        expected.extend(field(&frame)?);
    }
    assert_eq!(field_value.encode(), expected);
    assert_eq!(ContestedBranches::decode(&expected)?, field_value);
    assert_eq!(field_value.branches(&a).map(<[_]>::len), Some(2));
    assert_eq!(field_value.branches(&member(0x23)), None);
    Ok(())
}

/// Every wire check refuses: identifiers out of order or repeated, no
/// branch, more than eight, a branch with no frame, an empty frame, a name
/// that is no identifier, bytes cut short, and bytes after the last entry.
#[test]
fn every_wire_check_refuses() -> TestResult {
    let (a, b) = ordered();
    let one = || vec![vec![vec![1u8]]];
    assert_eq!(
        ContestedBranches::new(vec![(b, one()), (a, one())]),
        Err(ContestedBranchesError::Order { identifier: a })
    );
    assert_eq!(
        ContestedBranches::new(vec![(a, one()), (a, one())]),
        Err(ContestedBranchesError::Order { identifier: a })
    );
    assert_eq!(
        ContestedBranches::new(vec![(a, Vec::new())]),
        Err(ContestedBranchesError::BranchCount {
            identifier: a,
            count: 0
        })
    );
    let nine = vec![vec![vec![1u8]]; MAX_CONTESTED_BRANCHES + 1];
    assert_eq!(
        ContestedBranches::new(vec![(a, nine)]),
        Err(ContestedBranchesError::BranchCount {
            identifier: a,
            count: 9
        })
    );
    assert_eq!(
        ContestedBranches::new(vec![(a, vec![Vec::new()])]),
        Err(ContestedBranchesError::EmptyBranch { identifier: a })
    );
    assert_eq!(
        ContestedBranches::new(vec![(a, vec![vec![Vec::new()]])]),
        Err(ContestedBranchesError::EmptyBranch { identifier: a })
    );

    let valid = ContestedBranches::new(vec![(a, one())])?.encode();
    let mut not_an_identifier = field(b"scp:not-a-text-form")?;
    not_an_identifier.extend_from_slice(&valid[valid.len() - 13..]);
    assert_eq!(
        ContestedBranches::decode(&not_an_identifier),
        Err(ContestedBranchesError::Identifier)
    );
    let cut = valid.get(..valid.len() - 1).ok_or("a short field")?;
    assert!(matches!(
        ContestedBranches::decode(cut),
        Err(ContestedBranchesError::Truncated { .. })
    ));
    let mut trailing = valid.clone();
    trailing.push(0);
    assert!(matches!(
        ContestedBranches::decode(&trailing),
        Err(ContestedBranchesError::Truncated { .. })
    ));
    // A frame count past the bytes left is refused before any allocation.
    let mut huge = field(a.to_string().as_bytes())?;
    huge.extend_from_slice(&1u32.to_be_bytes());
    huge.extend_from_slice(&u32::MAX.to_be_bytes());
    assert!(matches!(
        ContestedBranches::decode(&huge),
        Err(ContestedBranchesError::Truncated { .. })
    ));
    let mut zero = field(a.to_string().as_bytes())?;
    zero.extend_from_slice(&0u32.to_be_bytes());
    assert_eq!(
        ContestedBranches::decode(&zero),
        Err(ContestedBranchesError::BranchCount {
            identifier: a,
            count: 0
        })
    );
    Ok(())
}
