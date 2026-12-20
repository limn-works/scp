//! The reason code a running context's refusal carries.
//!
//! Source: `05-contexts.md` §5.16.5 "Receipt and refusal", whose table lists
//! codes 1, 2 and 4 to 14. A refusal binds `BE16(reason)` in
//! `refusal_digest`, and a Close frame (§5.16.7, "Context link") carries one
//! of these codes or 0. Code 3 is not assigned, so it decodes to nothing.

/// The reason a running context refused a submission (§5.16.5 "Receipt and
/// refusal").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RefusalReason {
    /// 1: an application message or resubmitted message from an epoch before
    /// its current segment (§5.16.2 item 11), or a Commit for an epoch that
    /// already has its Commit.
    BeforeSegment,
    /// 2: a governance check failed.
    GovernanceCheckFailed,
    /// 4: the sender is not admitted.
    UnadmittedSender,
    /// 5: the submission exceeds the context's capability ceiling.
    CeilingViolation,
    /// 6: the submission violates a context-leaf rule (§5.16.3).
    ContextLeaf,
    /// 7: the `KeyPackage` was already consumed.
    KeyPackageConsumed,
    /// 8: a re-seat rule (§5.16.7). Only this reason carries `detail`.
    ReseatRule,
    /// 9: the context moved (§5.16.2).
    Moved,
    /// 10: the sender's sequence has a gap.
    SequenceGap,
    /// 11: the submission is malformed, including a header that differs from
    /// its `ad` or a class that differs from its proposals' class.
    Malformed,
    /// 12: payment was refused.
    PaymentRefused,
    /// 13: an operator rule (§5.16.4).
    OperatorRule,
    /// 14: a submission after the context's closing Commit that §5.10 "After
    /// a close" does not admit.
    Closed,
}

/// A `BE16(reason)` value the §5.16.5 table does not list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("refusal reason code {0} is not assigned")]
pub struct UnknownRefusalReason(pub u16);

impl RefusalReason {
    /// The code `BE16(reason)` carries.
    #[must_use]
    pub const fn code(self) -> u16 {
        match self {
            Self::BeforeSegment => 1,
            Self::GovernanceCheckFailed => 2,
            Self::UnadmittedSender => 4,
            Self::CeilingViolation => 5,
            Self::ContextLeaf => 6,
            Self::KeyPackageConsumed => 7,
            Self::ReseatRule => 8,
            Self::Moved => 9,
            Self::SequenceGap => 10,
            Self::Malformed => 11,
            Self::PaymentRefused => 12,
            Self::OperatorRule => 13,
            Self::Closed => 14,
        }
    }
}

impl TryFrom<u16> for RefusalReason {
    type Error = UnknownRefusalReason;

    fn try_from(code: u16) -> Result<Self, Self::Error> {
        Ok(match code {
            1 => Self::BeforeSegment,
            2 => Self::GovernanceCheckFailed,
            4 => Self::UnadmittedSender,
            5 => Self::CeilingViolation,
            6 => Self::ContextLeaf,
            7 => Self::KeyPackageConsumed,
            8 => Self::ReseatRule,
            9 => Self::Moved,
            10 => Self::SequenceGap,
            11 => Self::Malformed,
            12 => Self::PaymentRefused,
            13 => Self::OperatorRule,
            14 => Self::Closed,
            other => return Err(UnknownRefusalReason(other)),
        })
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
