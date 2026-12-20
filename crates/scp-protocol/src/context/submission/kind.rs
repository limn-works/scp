//! The kinds a submission and a context leaf's item carry, one row per kind
//! (`05-contexts.md` §5.16.5 "Submission").
//!
//! A row gives a kind's byte and what the kind carries: an `MLSMessage` of
//! one content type in one `authenticated_data` form, no `MLSMessage`, or an
//! inner submission. Decoding, encoding, the pairing check, the kind an
//! `ad` may name and a resubmission's inner-kind check all read the rows,
//! so adding a kind is one row.

use super::{MlsContentType, SubmissionError};

/// Defines a kind enum from one row per kind: its variant, the class type a
/// Commit kind carries, its byte and, for a table that reads one, its
/// pairing. The bytes form a `code_enum!` tag, so two rows with one byte do
/// not compile (E0081), and the enum's variants come from the same rows, so
/// no variant lacks a row.
macro_rules! kind_enum {
    (
        $(#[$meta:meta])*
        pub enum $name:ident(tag $tag:ident, pairing $pairing:ty) {
            $( $(#[$variant_meta:meta])* $variant:ident $(($class:ty))? = $code:literal => $row:expr, )+
        }
    ) => {
        kind_enum! {
            $(#[$meta])*
            pub enum $name(tag $tag) {
                $( $(#[$variant_meta])* $variant $(($class))? = $code, )+
            }
        }

        impl $name {
            /// What an item of this kind carries.
            pub(super) const fn pairing(self) -> $pairing {
                match self.tag() {
                    $( $tag::$variant => $row, )+
                }
            }
        }
    };
    (
        $(#[$meta:meta])*
        pub enum $name:ident(tag $tag:ident) {
            $( $(#[$variant_meta:meta])* $variant:ident $(($class:ty))? = $code:literal, )+
        }
    ) => {
        crate::code_enum! {
            /// The kind bytes of one kind table, one per row.
            pub(super) enum $tag: u8 {
                $( $variant = $code, )+
            }
        }

        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub enum $name {
            $( $(#[$variant_meta])* $variant $(($class))?, )+
        }

        impl $name {
            const fn tag(self) -> $tag {
                match self {
                    $( Self::$variant { .. } => $tag::$variant, )+
                }
            }

            /// The `kind` byte.
            #[must_use]
            pub const fn byte(self) -> u8 {
                self.tag().code()
            }

            /// The kind whose row gives `kind`, read with its `class` byte:
            /// `None` when no row gives `kind`, when a kind that carries a
            /// class gets a byte its class type does not list, or when any
            /// other kind gets a class other than 0.
            const fn from_bytes(kind: u8, class: u8) -> Option<Self> {
                let Some(tag) = $tag::from_code(kind) else {
                    return None;
                };
                Some(match tag {
                    $( $tag::$variant => {
                        let carried: &[&str] = &[$(stringify!($class)),*];
                        if carried.is_empty() && class != 0 {
                            return None;
                        }
                        Self::$variant $((match <$class>::from_code(class) {
                            Some(class) => class,
                            None => return None,
                        }))?
                    } )+
                })
            }
        }
    };
}

crate::code_enum! {
    /// The class of a Commit (kinds 0x01 and 0x10), in the order a running
    /// context appends Commits for one epoch: a Remove before a re-join
    /// before an arrival (§5.16.2 item 1).
    #[derive(PartialOrd, Ord)]
    pub enum CommitClass: u8 {
        /// 1: a Commit that removes a member.
        Remove = 1,
        /// 2: a re-join into a successor.
        Rejoin = 2,
        /// 3: an arrival.
        Arrival = 3,
    }
}

/// What a submission of one kind carries (§5.16.5 "Submission").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SubmissionPairing {
    /// An `MLSMessage` of `content_type` whose `authenticated_data` is the
    /// member Commit form, `ad ‖ block`, and whose `side` is a Commit side.
    Commit {
        /// The content type the `MLSMessage` carries.
        content_type: MlsContentType,
    },
    /// An `MLSMessage` of `content_type` whose `authenticated_data` is `ad`
    /// alone.
    Message {
        /// The content type the `MLSMessage` carries.
        content_type: MlsContentType,
    },
    /// No `MLSMessage`; `side` is one re-seat request (§5.12.3.4).
    NoMls,
    /// No `MLSMessage`; `side` is one inner submission (§5.16.7
    /// "Resubmission").
    Inner,
}

impl SubmissionPairing {
    /// Whether the kind's `MLSMessage` carries `ad`: kinds 0x01, 0x02 and
    /// 0x03, which are also the kinds a resubmission may carry.
    pub(super) const fn carries_ad(self) -> bool {
        matches!(self, Self::Commit { .. } | Self::Message { .. })
    }
}

kind_enum! {
    /// The kind of a submission a member client sends (§5.16.5
    /// "Submission"). A Commit carries its class; every other kind's class
    /// is 0.
    pub enum SubmissionKind(tag SubmissionKindTag, pairing SubmissionPairing) {
        /// 0x01: a member's Commit.
        Commit(CommitClass) = 0x01
            => SubmissionPairing::Commit { content_type: MlsContentType::Commit },
        /// 0x02: an application message, a subscriber's submission included.
        ApplicationMessage = 0x02
            => SubmissionPairing::Message { content_type: MlsContentType::Application },
        /// 0x03: a governance proposal or vote.
        Governance = 0x03
            => SubmissionPairing::Message { content_type: MlsContentType::Application },
        /// 0x04: a recovered device's re-seat request (§5.16.7).
        ReseatRequest = 0x04 => SubmissionPairing::NoMls,
        /// 0x05: a resubmission of another member's submission (§5.16.7).
        Resubmission = 0x05 => SubmissionPairing::Inner,
    }
}

kind_enum! {
    /// The kind of an item a context leaf authors (§5.16.5 "Submission").
    pub enum ItemKind(tag ItemKindTag) {
        /// 0x10: a context Commit, an `MLSMessage` of `content_type`
        /// `commit` whose `authenticated_data` is the governance leaf block
        /// alone and whose `side` is a Commit side.
        ContextCommit = 0x10,
        /// 0x11: a context record; no `MLSMessage`.
        ContextRecord = 0x11,
    }
}

impl ItemKind {
    /// The content type of a context Commit's `MLSMessage`.
    pub(super) const CONTEXT_COMMIT_CONTENT: MlsContentType = MlsContentType::Commit;
}

impl SubmissionKind {
    /// Reads a kind from its kind byte and its class byte together, since a
    /// Commit kind cannot exist without its class.
    ///
    /// # Errors
    ///
    /// [`SubmissionError::UnknownKind`] when no row gives `kind`, and
    /// [`SubmissionError::KindClass`] for class 0 or above 3 on a Commit, or
    /// a class other than 0 on any other kind.
    pub(super) fn decode(kind: u8, class: u8) -> Result<Self, SubmissionError> {
        if SubmissionKindTag::from_code(kind).is_none() {
            return Err(SubmissionError::UnknownKind(kind));
        }
        Self::from_bytes(kind, class).ok_or(SubmissionError::KindClass { kind, class })
    }

    /// The `class` byte: a Commit's class, and 0 for every other kind.
    pub(super) const fn class_byte(self) -> u8 {
        match self {
            Self::Commit(class) => class.code(),
            Self::ApplicationMessage
            | Self::Governance
            | Self::ReseatRequest
            | Self::Resubmission => 0,
        }
    }
}

impl TryFrom<u8> for ItemKind {
    type Error = SubmissionError;

    fn try_from(byte: u8) -> Result<Self, Self::Error> {
        Self::from_bytes(byte, 0).ok_or(SubmissionError::UnknownItemKind(byte))
    }
}

/// The kind an `ad` names: one of the kinds whose `MLSMessage` carries
/// `ad`, 0x01, 0x02 or 0x03 (§5.16.5), and never 0x04 or 0x05, because its
/// one constructor reads the kind's row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AdKind(SubmissionKind);

impl AdKind {
    /// Kind 0x02, an application message, which carries an `ad`: the one
    /// kind a subscriber submits.
    pub(crate) const APPLICATION_MESSAGE: Self = Self(SubmissionKind::ApplicationMessage);

    /// The submission kind.
    #[must_use]
    pub const fn kind(self) -> SubmissionKind {
        self.0
    }
}

impl TryFrom<SubmissionKind> for AdKind {
    type Error = SubmissionError;

    /// # Errors
    ///
    /// [`SubmissionError::KindCarriesNoAd`] for a kind whose row carries no
    /// `MLSMessage`.
    fn try_from(kind: SubmissionKind) -> Result<Self, Self::Error> {
        if kind.pairing().carries_ad() {
            Ok(Self(kind))
        } else {
            Err(SubmissionError::KindCarriesNoAd(kind))
        }
    }
}
