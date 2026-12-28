//! The `contested_branches` codec (`05-contexts.md` §5.12.3.1, "Contested
//! branches" and "Wire checks").

use scp_did::Identifier;

use super::super::{ContestedBranches, ContestedBranchesError, MAX_CONTESTED_BRANCHES};
use super::{TestResult, ascending_heads, member};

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
    assert_eq!(ContestedBranches::default().encode(), [] as [u8; 0]);
    let (a, b) = ordered();
    let heads = ascending_heads(4)?;
    let [f0, f1, f2, f3] = <[Vec<u8>; 4]>::try_from(heads).map_err(|_| "four frames")?;
    // a's second branch carries two frames; its head is its last frame's.
    let field_value = ContestedBranches::new(vec![
        (a, vec![vec![f0.clone()], vec![f3.clone(), f1.clone()]]),
        (b, vec![vec![f2.clone()], vec![f3.clone()]]),
    ])?;
    let mut expected = field(a.to_string().as_bytes())?;
    expected.extend_from_slice(&2u32.to_be_bytes());
    expected.extend_from_slice(&1u32.to_be_bytes());
    expected.extend(field(&f0)?);
    expected.extend_from_slice(&2u32.to_be_bytes());
    expected.extend(field(&f3)?);
    expected.extend(field(&f1)?);
    expected.extend(field(b.to_string().as_bytes())?);
    expected.extend_from_slice(&2u32.to_be_bytes());
    for frame in [&f2, &f3] {
        expected.extend_from_slice(&1u32.to_be_bytes());
        expected.extend(field(frame)?);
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
    let head = ascending_heads(1)?;
    let one = || vec![head.clone()];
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
    let after_name = valid
        .get(4 + a.to_string().len()..)
        .ok_or("the field holds its identifier")?;
    not_an_identifier.extend_from_slice(after_name);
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

/// The bytes of one entry, `identifier` and its `branches`, written by hand
/// as "Contested branches" lays them out, whatever their order.
fn written(identifier: &Identifier, branches: &[Vec<Vec<u8>>]) -> TestResult<Vec<u8>> {
    let mut out = field(identifier.to_string().as_bytes())?;
    out.extend_from_slice(&u32::try_from(branches.len())?.to_be_bytes());
    for branch in branches {
        out.extend_from_slice(&u32::try_from(branch.len())?.to_be_bytes());
        for frame in branch {
            out.extend(field(frame)?);
        }
    }
    Ok(out)
}

/// The writer and the reader refuse a position whose branches do not
/// ascend by head digest, the digest of the last event of a branch's last
/// frame, with one error: two branches swapped, two at one head, and a last
/// frame that is no key-event frame. So a builder cannot make a field a
/// joiner refuses (`05-contexts.md` §5.12.3.1, "Wire checks").
#[test]
fn the_reader_refuses_branches_out_of_head_order() -> TestResult {
    let (a, _) = ordered();
    let heads = ascending_heads(2)?;
    let [f0, f1] = <[Vec<u8>; 2]>::try_from(heads).map_err(|_| "two frames")?;
    let out_of_order = ContestedBranchesError::BranchOrder { identifier: a };
    for branches in [
        vec![vec![f1.clone()], vec![f0.clone()]],
        vec![vec![f0.clone()], vec![f0.clone()]],
        vec![vec![f0.clone()], vec![f1.clone(), vec![1]]],
    ] {
        assert_eq!(
            ContestedBranches::decode(&written(&a, &branches)?),
            Err(out_of_order.clone())
        );
        assert_eq!(
            ContestedBranches::new(vec![(a, branches)]),
            Err(out_of_order.clone())
        );
    }
    // The ascending pair reads back, and its head is its last frame's: a
    // first frame that is no key-event frame is not read for the order.
    let ascending = ContestedBranches::new(vec![(a, vec![vec![f0], vec![vec![1], f1]])])?;
    assert_eq!(ContestedBranches::decode(&ascending.encode())?, ascending);
    Ok(())
}
