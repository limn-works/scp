//! The native bridges' judgement of the build's release pointer
//! (`09-security-model.md` §9.6.4).
//!
//! A build whose `NODE_LIST_POINTER` breaks a bootstrap rule of §9.6.3 "The
//! record", or carries a `min_list_sequence` of 0, does not start, and its
//! SDK refuses with `SCP-IDENT-1138`.
//!
//! Every bridge's client construction (`PyBridgeInstance::with_storage_py`,
//! `NapiBridgeInstance::with_storage_napi`,
//! `UniffiBridgeInstance::with_storage_uniffi`) calls
//! [`judge_build_release_pointer`] before it opens any store. The judgement
//! is `scp_protocol::node::release_pointer`, which passes the constant to
//! `release_pointer_of`, the function that takes the literal; a build with
//! no pointer starts.

use scp_protocol::node::{NodeListPointerError, release_pointer};

use crate::error_codes::IDENT_1138;

/// The build's pointer breaks a rule its constructor applies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleasePointerRefused(pub NodeListPointerError);

impl std::fmt::Display for ReleasePointerRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "the build's NODE_LIST_POINTER is refused: {}", self.0)
    }
}

impl std::error::Error for ReleasePointerRefused {}

impl ReleasePointerRefused {
    /// `SCP-IDENT-1138`.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        IDENT_1138
    }
}

#[cfg(any(test, feature = "testing"))]
impl ReleasePointerRefused {
    /// The refusal of a literal whose `min_list_sequence` is 0, for the
    /// bridges' tests of the error class each raises for a refused pointer.
    #[must_use]
    pub const fn min_list_sequence_zero() -> Self {
        Self(NodeListPointerError::MinListSequenceZero)
    }
}

/// Judges this build's `NODE_LIST_POINTER`: `Ok` for a build with no
/// pointer or with one the constructor accepts.
///
/// # Errors
///
/// [`ReleasePointerRefused`] with the constructor's refusal.
pub fn judge_build_release_pointer() -> Result<(), ReleasePointerRefused> {
    refusal_of(release_pointer())
}

/// The bridges' reading of a release-pointer judgement.
fn refusal_of<T>(judged: Result<T, NodeListPointerError>) -> Result<(), ReleasePointerRefused> {
    judged.map(drop).map_err(ReleasePointerRefused)
}

#[cfg(test)]
mod tests {
    use scp_protocol::node::{NODE_LIST_POINTER, ReleasePointer, release_pointer_of};

    use super::*;

    /// A literal the constructor refuses is refused with `SCP-IDENT-1138`,
    /// never read as absence; an absent literal and an accepted one pass.
    ///
    /// Mutant: `refusal_of` maps every refusal to `Ok`, as a build with no
    /// pointer reads.
    #[test]
    fn a_refused_literal_is_refused_with_ident_1138() {
        let local = ReleasePointer {
            genesis_hash: [7; 32],
            bootstrap: &["ws://127.0.0.1/scp/v1"],
            min_list_sequence: 1,
        };
        let refusal = refusal_of(release_pointer_of(Some(&local)));
        assert!(matches!(
            &refusal,
            Err(ReleasePointerRefused(NodeListPointerError::Bootstrap(_)))
        ));
        assert_eq!(refusal.err().map(|r| r.code()), Some("SCP-IDENT-1138"));
        let zero = ReleasePointer {
            min_list_sequence: 0,
            bootstrap: &["ws://8.8.8.8/scp/v1"],
            ..local
        };
        assert_eq!(
            refusal_of(release_pointer_of(Some(&zero))),
            Err(ReleasePointerRefused(
                NodeListPointerError::MinListSequenceZero
            ))
        );
        let accepted = ReleasePointer {
            bootstrap: &["ws://8.8.8.8/scp/v1"],
            ..local
        };
        assert_eq!(refusal_of(release_pointer_of(Some(&accepted))), Ok(()));
        assert_eq!(refusal_of(release_pointer_of(None)), Ok(()));
    }

    /// The production judgement reads the build's constant: it passes
    /// exactly where the constant is absent or accepted.
    #[test]
    fn the_build_judgement_reads_the_constant() {
        assert_eq!(
            judge_build_release_pointer().is_ok(),
            release_pointer_of(NODE_LIST_POINTER.as_ref()).is_ok()
        );
    }
}
