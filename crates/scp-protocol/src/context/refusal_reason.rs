//! The reason code a running context's refusal carries.
//!
//! Source: `05-contexts.md` §5.16.5 "Receipt and refusal", whose table lists
//! codes 1, 2 and 4 to 14. A refusal binds `BE16(reason)` in
//! `refusal_digest`, and a Close frame (§5.16.7, "Context link") carries one
//! of these codes or 0. Code 3 is not assigned, so it decodes to nothing.

crate::code_enum! {
    /// The reason a running context refused a submission (§5.16.5 "Receipt
    /// and refusal"), one row per code of the §5.16.5 table.
    pub enum RefusalReason: u16 {
        /// 1: an application message or resubmitted message from an epoch before
        /// its current segment (§5.16.2 item 11), or a Commit for an epoch that
        /// already has its Commit.
        BeforeSegment = 1,
        /// 2: a governance check failed.
        GovernanceCheckFailed = 2,
        /// 4: the sender is not admitted.
        UnadmittedSender = 4,
        /// 5: the submission exceeds the context's capability ceiling.
        CeilingViolation = 5,
        /// 6: the submission violates a context-leaf rule (§5.16.3).
        ContextLeaf = 6,
        /// 7: the `KeyPackage` was already consumed.
        KeyPackageConsumed = 7,
        /// 8: a re-seat rule (§5.16.7). Only this reason carries `detail`.
        ReseatRule = 8,
        /// 9: the context moved (§5.16.2).
        Moved = 9,
        /// 10: the sender's sequence has a gap.
        SequenceGap = 10,
        /// 11: the submission is malformed, including a header that differs from
        /// its `ad` or a class that differs from its proposals' class.
        Malformed = 11,
        /// 12: payment was refused.
        PaymentRefused = 12,
        /// 13: an operator rule (§5.16.4).
        OperatorRule = 13,
        /// 14: a submission after the context's closing Commit that §5.10 "After
        /// a close" does not admit.
        Closed = 14,
    }
}

/// A `BE16(reason)` value the §5.16.5 table does not list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("refusal reason code {0} is not assigned")]
pub struct UnknownRefusalReason(pub u16);

/// `TryFrom<u16>` is a refusal code's one public decoder:
///
/// ```
/// use scp_protocol::context::{RefusalReason, UnknownRefusalReason};
/// assert_eq!(RefusalReason::try_from(11), Ok(RefusalReason::Malformed));
/// assert_eq!(RefusalReason::try_from(3), Err(UnknownRefusalReason(3)));
/// ```
///
/// The table's `from_code` and `ALL` are crate-private:
///
/// ```compile_fail,E0624
/// let _ = scp_protocol::context::RefusalReason::from_code(11);
/// ```
///
/// ```compile_fail,E0624
/// let _ = scp_protocol::context::RefusalReason::ALL;
/// ```
impl TryFrom<u16> for RefusalReason {
    type Error = UnknownRefusalReason;

    fn try_from(code: u16) -> Result<Self, Self::Error> {
        Self::from_code(code).ok_or(UnknownRefusalReason(code))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The §5.16.5 table, code by code, with the reason each row names.
    const SPEC_TABLE: [(u16, RefusalReason); 13] = [
        (1, RefusalReason::BeforeSegment),
        (2, RefusalReason::GovernanceCheckFailed),
        (4, RefusalReason::UnadmittedSender),
        (5, RefusalReason::CeilingViolation),
        (6, RefusalReason::ContextLeaf),
        (7, RefusalReason::KeyPackageConsumed),
        (8, RefusalReason::ReseatRule),
        (9, RefusalReason::Moved),
        (10, RefusalReason::SequenceGap),
        (11, RefusalReason::Malformed),
        (12, RefusalReason::PaymentRefused),
        (13, RefusalReason::OperatorRule),
        (14, RefusalReason::Closed),
    ];

    /// Every one of the 65,536 values decodes to the reason the §5.16.5
    /// table gives it and encodes back to itself, or is rejected naming
    /// itself when the table lists no such code.
    #[test]
    fn every_u16_reason_decodes_or_is_rejected() {
        let mut decoded = 0_usize;
        for code in 0..=u16::MAX {
            let expected = SPEC_TABLE
                .iter()
                .find(|(listed, _)| *listed == code)
                .map(|(_, reason)| *reason)
                .ok_or(UnknownRefusalReason(code));
            let got = RefusalReason::try_from(code);
            assert_eq!(got, expected, "code {code}");
            if let Ok(reason) = got {
                assert_eq!(reason.code(), code);
                decoded += 1;
            }
        }
        assert_eq!(decoded, SPEC_TABLE.len());
    }
}
