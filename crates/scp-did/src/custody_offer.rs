//! Which pre-rotation custody methods the SDK offers on which profile, and
//! what it discloses at custody selection (`09-security-model.md` §9.7.4.1
//! item 4, "Method by profile", "The four-cell outcome table" and "One
//! disclosure rule").
//!
//! [`CustodyType::offered_on`] encodes the method-by-profile table, then the
//! build state of the methods whose custody this build does not yet ship.
//! [`check_headless_next_set`] applies the floor rule of §9.7.4.1 item 4,
//! "The headless floor in a set", to a `Headless` next set of any size.
//! [`CustodyDisclosure::at_selection`] states the four-cell table's columns
//! for a selection, the root and pre-rotation co-residence, and the
//! separations the SDK offers.
//!
//! Shapes:
//! - `CustodyOffer`, `RpDomainRefusal`, `PreRotationResidence`,
//!   `CustodyCopyHolder`, `CustodyFourCellOutcome`, `CustodyCoResidence` and
//!   `CustodySeparation` are unit enums.
//! - `RpOriginConfig`, `CustodyColumn` and `CustodyDisclosure` are records
//!   with public fields.
//! - `CustodyProfile` has unit variants and one data variant,
//!   `Browser { origin }`.
//! - `RpOrigin` has private fields and getters, so it exists only through
//!   [`RpOrigin::new`], which validates both names.
//! - `RpOriginError`, `HeadlessNextSetError` and `CustodyDisclosureError`
//!   carry payloads: each `RpOriginError` variant wraps an `RpDomainRefusal`,
//!   and two `HeadlessNextSetError` variants carry counts and one a
//!   `CustodyType`.
//!   `CustodyDisclosureError::NotOffered` names a `CustodyType` and a
//!   `CustodyOffer`, and `NotUnderPlatformAccount` names a
//!   `CustodyType`.

use std::fmt;

use crate::key_state::CustodyType;

/// Where an SDK runs (`09-security-model.md` §9.7.4.1 item 4, the custody
/// profile).
///
/// The SDK computes it from one question with three answers: does
/// this platform expose a `WebAuthn` credential API this process may call,
/// and if so does that API arrive through a desktop platform credential
/// provider, a mobile one, or a page's `navigator.credentials`. Whether a
/// human attends decides nothing. A profile is a property of a running SDK,
/// never of an identity.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum CustodyProfile {
    /// The platform exposes no `WebAuthn` credential API this process may
    /// call.
    Headless,
    /// The process may call a `WebAuthn` credential API, and it arrives
    /// through a desktop platform credential provider.
    Desktop,
    /// The process may call a `WebAuthn` credential API, and it arrives
    /// through a mobile platform credential provider.
    Mobile,
    /// The process may call a `WebAuthn` credential API, and it arrives
    /// through a page's `navigator.credentials`.
    Browser {
        /// The page's origin and the relying-party identifier the passkey is
        /// registered against.
        origin: RpOrigin,
    },
}

impl fmt::Display for CustodyProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Headless => "Headless",
            Self::Desktop => "Desktop",
            Self::Mobile => "Mobile",
            Self::Browser { .. } => "Browser",
        })
    }
}

/// The two names an [`RpOrigin`] is built from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RpOriginConfig {
    /// The page origin's effective domain: a host name such as
    /// `login.example.com`, without scheme or port.
    pub effective_domain: String,
    /// The relying-party identifier the passkey is registered against, such
    /// as `example.com`.
    pub rp_id: String,
}

/// A page origin's effective domain and the relying-party identifier a
/// passkey is registered against, each a lowercase DNS name.
///
/// [`new`](Self::new) refuses a relying-party identifier that is a public
/// suffix. The [`CustodyProfile::Browser`] cell of the `Passkey` row then
/// asks whether the identifier is the effective domain or a registrable-domain
/// suffix of it, which is the HTML Standard's "is a registrable domain suffix
/// of or is equal to" over the Public Suffix List the `psl` crate compiles
/// in, including its private section.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct RpOrigin {
    effective_domain: String,
    rp_id: String,
}

impl RpOrigin {
    /// Validates both names, folding ASCII to lowercase.
    ///
    /// A name has labels of 1 to 63 characters from `a-z`, `0-9` and `-`,
    /// no label starting or ending with `-`, at most 253 characters in all,
    /// and no trailing dot. Its final label must not end in a number in the
    /// WHATWG URL Standard's sense, being all digits or `0x` followed by hex
    /// digits, since a URL parser reads such a host as an IPv4 address. The
    /// relying-party identifier must not itself be a public suffix.
    ///
    /// # Errors
    ///
    /// [`RpOriginError::EffectiveDomain`] or [`RpOriginError::RpId`], naming
    /// the first rule the value breaks.
    pub fn new(config: RpOriginConfig) -> Result<Self, RpOriginError> {
        let effective_domain =
            dns_name(config.effective_domain).map_err(RpOriginError::EffectiveDomain)?;
        let rp_id = dns_name(config.rp_id).map_err(RpOriginError::RpId)?;
        if psl::domain(rp_id.as_bytes()).is_none() {
            return Err(RpOriginError::RpId(RpDomainRefusal::PublicSuffix));
        }
        Ok(Self {
            effective_domain,
            rp_id,
        })
    }

    /// The origin's effective domain, lowercase.
    #[must_use]
    pub fn effective_domain(&self) -> &str {
        &self.effective_domain
    }

    /// The relying-party identifier, lowercase.
    #[must_use]
    pub fn rp_id(&self) -> &str {
        &self.rp_id
    }

    /// Whether the relying-party identifier is the effective domain or a
    /// registrable-domain suffix of it. [`new`](Self::new) has refused an
    /// identifier that is a public suffix; this refuses an identifier that
    /// reaches into the effective domain's own public suffix, as
    /// `amazonaws.com` does under `bucket.s3.amazonaws.com`.
    fn within_rp_suffix(&self) -> bool {
        if self.effective_domain == self.rp_id {
            return true;
        }
        let Some(head) = self.effective_domain.strip_suffix(self.rp_id.as_str()) else {
            return false;
        };
        if !head.ends_with('.') {
            return false;
        }
        let Some(public_suffix) = psl::suffix(self.effective_domain.as_bytes()) else {
            return false;
        };
        let public_suffix = public_suffix.as_bytes();
        let reaches_suffix = public_suffix == self.rp_id.as_bytes()
            || public_suffix
                .strip_suffix(self.rp_id.as_bytes())
                .is_some_and(|rest| rest.ends_with(b"."));
        !reaches_suffix
    }
}

/// Folds `name` to lowercase and checks the DNS-name rules
/// [`RpOrigin::new`] lists, all but the public-suffix rule.
fn dns_name(mut name: String) -> Result<String, RpDomainRefusal> {
    if name.is_empty() {
        return Err(RpDomainRefusal::Empty);
    }
    if name.len() > 253 {
        return Err(RpDomainRefusal::TooLong);
    }
    name.make_ascii_lowercase();
    let mut last = "";
    for label in name.split('.') {
        if label.is_empty() {
            return Err(RpDomainRefusal::EmptyLabel);
        }
        if label.len() > 63 {
            return Err(RpDomainRefusal::LabelTooLong);
        }
        if !label
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        {
            return Err(RpDomainRefusal::BadCharacter);
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(RpDomainRefusal::HyphenAtLabelEdge);
        }
        last = label;
    }
    if ends_in_a_number(last) {
        return Err(RpDomainRefusal::EndsInANumber);
    }
    Ok(name)
}

/// The WHATWG URL Standard's "ends in a number" test on a lowercase final
/// label: all digits, or `0x` followed by zero or more hex digits.
fn ends_in_a_number(last: &str) -> bool {
    last.bytes().all(|byte| byte.is_ascii_digit())
        || last
            .strip_prefix("0x")
            .is_some_and(|hex| hex.bytes().all(|byte| byte.is_ascii_hexdigit()))
}

/// Which half of an [`RpOrigin`] failed validation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum RpOriginError {
    /// The origin's effective domain is not a DNS name.
    #[error("the origin's effective domain is refused: {0}")]
    EffectiveDomain(RpDomainRefusal),
    /// The relying-party identifier is not a DNS name, or is a public suffix.
    #[error("the relying-party identifier is refused: {0}")]
    RpId(RpDomainRefusal),
}

/// The rule a name breaks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, thiserror::Error)]
pub enum RpDomainRefusal {
    /// The name is empty.
    #[error("the name is empty")]
    Empty,
    /// The name is longer than 253 characters.
    #[error("the name is longer than 253 characters")]
    TooLong,
    /// A label is empty, as in a leading, trailing or doubled dot.
    #[error("a label is empty")]
    EmptyLabel,
    /// A label is longer than 63 characters.
    #[error("a label is longer than 63 characters")]
    LabelTooLong,
    /// A label holds a character outside `a-z`, `0-9` and `-`.
    #[error("a label holds a character outside a-z, 0-9 and -")]
    BadCharacter,
    /// A label starts or ends with `-`.
    #[error("a label starts or ends with -")]
    HyphenAtLabelEdge,
    /// The final label ends in a number, so a URL parser reads the name as
    /// an IPv4 address.
    #[error("the final label ends in a number")]
    EndsInANumber,
    /// The relying-party identifier is a public suffix, such as `co.uk` or
    /// `github.io`.
    #[error("the name is a public suffix")]
    PublicSuffix,
}

/// Whether the SDK offers a custody method on a profile.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CustodyOffer {
    /// The method conforms on the profile and this build ships it.
    Offered,
    /// The method does not conform on the profile, so the SDK MUST NOT offer
    /// it there (`09-security-model.md` §9.7.4.1 item 4, "Method by
    /// profile").
    NotConforming,
    /// `Fido2Token` or `Hsm` conforms on the profile, this build ships no
    /// custody for it, and the caller supplies one. The SDK admits it, as it
    /// admits an `Offered` method.
    ///
    /// On `Headless`, [`CustodyOffer::admits`] answering true for a method
    /// other than the floor means "admitted beside a floor member", not
    /// admitted alone. [`check_headless_next_set`] decides `Headless`
    /// admission, never `admits()` alone.
    CallerSupplied,
    /// A copyable method conforms on the profile, and this build ships no
    /// custody for it.
    NotBuilt,
}

impl CustodyOffer {
    /// Whether the SDK admits the method: [`Offered`](Self::Offered) or
    /// [`CallerSupplied`](Self::CallerSupplied). Every reader of an offer
    /// asks this one question, so no refusal variant admits anywhere.
    #[must_use]
    pub const fn admits(self) -> bool {
        matches!(self, Self::Offered | Self::CallerSupplied)
    }
}

/// Which gated custodies a build ships, each `true` when it does. The crate
/// root does not export it, so only scp-did names a build state.
/// [`CustodyType::offered_on`] reads [`THIS_BUILD`]; tests reach
/// [`CustodyType::offer_under`] with other values so both states of each
/// custody stay tested.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CustodyBuilds {
    /// The `Fido2Token` custody.
    pub fido2_token: bool,
    /// The `Hsm` custody.
    pub hsm: bool,
    /// The custody behind `EncryptedOfflineBackup`, `ShamirShares` and
    /// `PaperBackup`.
    pub headless_backup: bool,
}

/// What this build ships: the headless copyable custody, scp-platform's
/// `HeadlessBackupCustody`, behind all three copyable methods
/// (`09-security-model.md` §9.7.4.1 item 4), and neither hardware custody.
/// The state is scp-did's own, so no caller can assert it. `fido2_token`
/// and `hsm` are each `false` until SCP ships a custody for that method,
/// which waits on `00-open-questions.md` §Identity and Custody, "Whether
/// hardware next-set custody ships with the software and callback
/// custodies"; until then each answers [`CustodyOffer::CallerSupplied`], so
/// a custody the caller supplies is admitted, the `Headless` floor among
/// them.
// Stub — see SCP-393: the FIDO2 custody sets `fido2_token` once Alec's
// hardware-custody ruling lets it ship.
pub const THIS_BUILD: CustodyBuilds = CustodyBuilds {
    fido2_token: false,
    hsm: false,
    headless_backup: true,
};

impl CustodyType {
    /// Whether the SDK offers this method as pre-rotation custody on
    /// `profile` (`09-security-model.md` §9.7.4.1 item 4, "Method by
    /// profile").
    ///
    /// The table decides first: a method that does not conform on `profile`
    /// is [`CustodyOffer::NotConforming`] whatever this build ships. A
    /// `Passkey` on [`CustodyProfile::Browser`] conforms only when its
    /// origin's relying-party identifier is the effective domain or a
    /// registrable-domain suffix of it. When this build ships no custody for
    /// a conforming method, a `Fido2Token` or `Hsm` is
    /// [`CustodyOffer::CallerSupplied`] and a copyable method is
    /// [`CustodyOffer::NotBuilt`].
    #[must_use]
    pub fn offered_on(self, profile: &CustodyProfile) -> CustodyOffer {
        self.offer_under(profile, THIS_BUILD)
    }

    /// [`offered_on`](Self::offered_on) under the build state `builds`.
    pub(crate) fn offer_under(
        self,
        profile: &CustodyProfile,
        builds: CustodyBuilds,
    ) -> CustodyOffer {
        if !self.conforms_on(profile) {
            return CustodyOffer::NotConforming;
        }
        let (built, refusal) = match self {
            Self::Fido2Token => (builds.fido2_token, CustodyOffer::CallerSupplied),
            Self::Hsm => (builds.hsm, CustodyOffer::CallerSupplied),
            Self::EncryptedOfflineBackup | Self::ShamirShares | Self::PaperBackup => {
                (builds.headless_backup, CustodyOffer::NotBuilt)
            }
            Self::Passkey | Self::SecureEnclave | Self::AndroidKeystore | Self::Software => {
                return CustodyOffer::Offered;
            }
        };
        if built {
            CustodyOffer::Offered
        } else {
            refusal
        }
    }

    /// Whether the method-by-profile table marks this method as conforming on
    /// `profile`, whatever this build ships (`09-security-model.md` §9.7.4.1
    /// item 4, "Method by profile").
    pub(crate) fn conforms_on(self, profile: &CustodyProfile) -> bool {
        use CustodyProfile::{Browser, Desktop, Headless, Mobile};
        match self {
            Self::Passkey => match profile {
                Headless => false,
                Desktop | Mobile => true,
                Browser { origin } => origin.within_rp_suffix(),
            },
            Self::Fido2Token => true,
            Self::Hsm => match profile {
                Headless | Desktop | Mobile => true,
                Browser { .. } => false,
            },
            Self::EncryptedOfflineBackup | Self::ShamirShares | Self::PaperBackup => {
                match profile {
                    Headless => true,
                    Desktop | Mobile | Browser { .. } => false,
                }
            }
            Self::SecureEnclave | Self::AndroidKeystore | Self::Software => false,
        }
    }
}

/// Whether every two quorums of `threshold` members share a member.
///
/// They do when `threshold` is above half `member_count`
/// (`09-security-model.md` §9.7.4.1 item 4, "Quorum overlap"). Under a
/// threshold at or below half, two disjoint quorums can each sign.
///
/// The predicate checks only that two quorums of the set share a member. It
/// does not check `threshold <= member_count`, so `quorums_overlap(1,
/// u32::MAX)` is true; a caller checks the range first, as
/// [`check_headless_next_set`] does.
#[must_use]
pub fn quorums_overlap(member_count: usize, threshold: u32) -> bool {
    // In `u64`, so every `u32` threshold doubles and every `usize` count
    // fits on any pointer width this crate compiles for, with no fallible
    // branch.
    u64::from(threshold) * 2 > member_count as u64
}

/// Why [`check_headless_next_set`] refused a `Headless` next set.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum HeadlessNextSetError {
    /// The next threshold lies outside 1 to the member count. The caller
    /// maps it to `IdentityError::IllegalKeyEvent { stage: Content }`.
    #[error("next threshold {next_threshold} lies outside 1 to the {member_count} members")]
    ThresholdOutOfRange {
        /// The next threshold the caller passed.
        next_threshold: u32,
        /// The number of members the caller passed.
        member_count: usize,
    },
    /// The next threshold is at or below half the member count, so two
    /// disjoint sets of members can each sign a reveal ([`quorums_overlap`]).
    /// The caller maps it to `IdentityError::ThresholdAdmitsDisjointQuorums`,
    /// SCP-IDENT-1115.
    #[error("next threshold {next_threshold} over {member_count} members admits disjoint quorums")]
    QuorumsCanBeDisjoint {
        /// The next threshold the caller passed.
        next_threshold: u32,
        /// The number of members the caller passed.
        member_count: usize,
    },
    /// A member's method does not conform on `Headless`. The caller maps it
    /// to `IdentityError::MethodNotOfferedOnProfile`, SCP-IDENT-1121.
    #[error("{custody} is not offered on Headless")]
    NotOffered {
        /// The first member, in list order, whose method is not offered.
        custody: CustodyType,
    },
    /// No member is `Hsm`. The caller maps it to
    /// `IdentityError::NoIndependentSubstrate`, SCP-IDENT-1100.
    #[error("no next-set member is the independent-principal floor")]
    NoFloorMember,
    /// The members that are not `Hsm` reach the next threshold, so a quorum
    /// of them can sign a reveal with no floor member. The caller maps it to
    /// `IdentityError::NoIndependentSubstrate`, SCP-IDENT-1100.
    #[error("{non_floor} non-floor members reach the next threshold {next_threshold}")]
    NonFloorMembersMeetThreshold {
        /// The number of members that are not `Hsm`.
        non_floor: usize,
        /// The next threshold.
        next_threshold: u32,
    },
}

/// The headless floor rule over a next set's methods and its threshold.
///
/// The rule is `09-security-model.md` §9.7.4.1 item 4, "The headless floor
/// in a set", over the members' methods in list order, after the
/// quorum-overlap rule over that threshold.
///
/// The set passes when the threshold lies in 1 to the member count and
/// above half of it, every member is a method the methods table offers on
/// `Headless`, at least one member is `Hsm`, and the members that are not
/// `Hsm` number fewer than `next_threshold`, so every quorum that can sign a
/// reveal holds an `Hsm` member. It reads no build state, because the floor
/// is a custody the caller supplies. The set's size bound,
/// `MAX_NEXT_SET_SIZE`, is the caller's check, since scp-did cannot name it.
///
/// # Errors
///
/// In this order, each refusal before the next is checked:
/// [`HeadlessNextSetError::ThresholdOutOfRange`], then
/// [`HeadlessNextSetError::QuorumsCanBeDisjoint`], then
/// [`HeadlessNextSetError::NotOffered`] for the first member not offered on
/// `Headless`, then [`HeadlessNextSetError::NoFloorMember`], then
/// [`HeadlessNextSetError::NonFloorMembersMeetThreshold`].
pub fn check_headless_next_set(
    members: &[CustodyType],
    next_threshold: u32,
) -> Result<(), HeadlessNextSetError> {
    let member_count = members.len();
    let Some(threshold) = usize::try_from(next_threshold)
        .ok()
        .filter(|threshold| (1..=member_count).contains(threshold))
    else {
        return Err(HeadlessNextSetError::ThresholdOutOfRange {
            next_threshold,
            member_count,
        });
    };
    if !quorums_overlap(member_count, next_threshold) {
        return Err(HeadlessNextSetError::QuorumsCanBeDisjoint {
            next_threshold,
            member_count,
        });
    }
    let mut non_floor = 0usize;
    for &custody in members {
        if !custody.conforms_on(&CustodyProfile::Headless) {
            return Err(HeadlessNextSetError::NotOffered { custody });
        }
        if custody != CustodyType::Hsm {
            non_floor += 1;
        }
    }
    if non_floor == member_count {
        return Err(HeadlessNextSetError::NoFloorMember);
    }
    if non_floor >= threshold {
        return Err(HeadlessNextSetError::NonFloorMembersMeetThreshold {
            non_floor,
            next_threshold,
        });
    }
    Ok(())
}

/// Where a pre-rotation credential lives relative to the platform account
/// that holds the root credential.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PreRotationResidence {
    /// A passkey under the platform account that holds the root credential,
    /// the default (`09-security-model.md` §9.7.4.1 item 4).
    RootPlatformAccount,
    /// A passkey under a second platform account.
    SecondPlatformAccount,
    /// Outside any platform account: a FIDO2 token, an HSM, or a copyable
    /// artifact.
    OutsidePlatformAccount,
}

/// Whether the party holding a copy of the pre-rotation key also holds the
/// standing root: the four-cell table's two columns.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CustodyCopyHolder {
    /// The copy holder holds the root.
    HoldsRoot,
    /// The copy holder holds no root.
    HoldsNoRoot,
}

/// One cell of the four-cell outcome table (`09-security-model.md`
/// §9.7.4.1 item 4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CustodyFourCellOutcome {
    /// Both suffixes are rank 1; the identity is contested, terminal by key
    /// material.
    ContestedRank1,
    /// The controller wins outright.
    ControllerWins,
    /// The fork wins outright.
    ForkWins,
    /// Both suffixes are rank 2; the identity is contested, terminal by key
    /// material.
    ContestedRank2,
}

/// One column of the four-cell table: who the copy holder is, and the
/// outcome under each of the two rows, the kinds of revealing event the
/// controller can publish.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CustodyColumn {
    /// Whether the copy holder holds the root.
    pub copy_holder: CustodyCopyHolder,
    /// The outcome when the controller's revealing event carried the
    /// standing root's signature.
    pub root_cosigned: CustodyFourCellOutcome,
    /// The outcome when the controller's revealing event carried no root
    /// signature.
    pub no_root_signature: CustodyFourCellOutcome,
}

/// The column of the four-cell table for `copy_holder`.
const fn column(copy_holder: CustodyCopyHolder) -> CustodyColumn {
    match copy_holder {
        CustodyCopyHolder::HoldsRoot => CustodyColumn {
            copy_holder,
            root_cosigned: CustodyFourCellOutcome::ContestedRank1,
            no_root_signature: CustodyFourCellOutcome::ForkWins,
        },
        CustodyCopyHolder::HoldsNoRoot => CustodyColumn {
            copy_holder,
            root_cosigned: CustodyFourCellOutcome::ControllerWins,
            no_root_signature: CustodyFourCellOutcome::ContestedRank2,
        },
    }
}

/// Whether the root and pre-rotation credentials share one platform account.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CustodyCoResidence {
    /// Both sit behind one platform account's authentication factor. The SDK
    /// states it and offers [`CustodyDisclosure::separations`].
    OnePlatformAccount,
    /// The pre-rotation credential sits outside the root's platform account.
    Separate,
}

/// A separation the SDK MUST offer when the root and pre-rotation
/// credentials share one platform account (`09-security-model.md` §9.7.4.1
/// item 4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CustodySeparation {
    /// The pre-rotation credential on a FIDO2 security token.
    Fido2Token,
    /// The pre-rotation credential, a passkey, under a second platform
    /// account.
    SecondPlatformAccount,
}

/// What the SDK states at custody selection (`09-security-model.md`
/// §9.7.4.1 item 4, "One disclosure rule" and the co-residence paragraph).
/// [`at_selection`](Self::at_selection) computes every field.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct CustodyDisclosure {
    /// The four-cell columns the SDK states. A passkey has the one its
    /// residence decides. A copyable method has both, since the root's
    /// custody can sit on the host that holds the artifact. A `Fido2Token`
    /// or `Hsm` emits no copy and has none.
    pub copy_holder_column: Vec<CustodyColumn>,
    /// Whether the root and pre-rotation credentials share one platform
    /// account.
    pub co_residence: CustodyCoResidence,
    /// The separations the SDK offers: when the credentials share one
    /// platform account, each separation whose method the SDK admits on the
    /// profile; none otherwise.
    pub separations: Vec<CustodySeparation>,
}

impl CustodyDisclosure {
    /// The disclosure for selecting `custody` at `residence` on `profile`.
    ///
    /// # Errors
    ///
    /// - [`CustodyDisclosureError::NotOffered`] when
    ///   [`CustodyType::offered_on`] does not admit `custody` on `profile`
    ///   ([`CustodyOffer::admits`]).
    /// - [`CustodyDisclosureError::PasskeyOutsidePlatformAccount`] for a
    ///   passkey at [`PreRotationResidence::OutsidePlatformAccount`].
    /// - [`CustodyDisclosureError::NotUnderPlatformAccount`] for any
    ///   other method under a platform account.
    pub fn at_selection(
        custody: CustodyType,
        residence: PreRotationResidence,
        profile: &CustodyProfile,
    ) -> Result<Self, CustodyDisclosureError> {
        Self::under(custody, residence, profile, THIS_BUILD)
    }

    /// [`at_selection`](Self::at_selection) under the build state `builds`.
    pub(crate) fn under(
        custody: CustodyType,
        residence: PreRotationResidence,
        profile: &CustodyProfile,
        builds: CustodyBuilds,
    ) -> Result<Self, CustodyDisclosureError> {
        use CustodyCopyHolder::{HoldsNoRoot, HoldsRoot};
        let offer = custody.offer_under(profile, builds);
        if !offer.admits() {
            return Err(CustodyDisclosureError::NotOffered { custody, offer });
        }
        let (copy_holders, co_residence): (&[CustodyCopyHolder], _) = match (custody, residence) {
            (
                CustodyType::SecureEnclave | CustodyType::AndroidKeystore | CustodyType::Software,
                PreRotationResidence::RootPlatformAccount
                | PreRotationResidence::SecondPlatformAccount
                | PreRotationResidence::OutsidePlatformAccount,
            ) => return Err(CustodyDisclosureError::NotOffered { custody, offer }),
            (CustodyType::Passkey, PreRotationResidence::RootPlatformAccount) => {
                (&[HoldsRoot], CustodyCoResidence::OnePlatformAccount)
            }
            (CustodyType::Passkey, PreRotationResidence::SecondPlatformAccount) => {
                (&[HoldsNoRoot], CustodyCoResidence::Separate)
            }
            (CustodyType::Passkey, PreRotationResidence::OutsidePlatformAccount) => {
                return Err(CustodyDisclosureError::PasskeyOutsidePlatformAccount);
            }
            (
                CustodyType::Fido2Token
                | CustodyType::Hsm
                | CustodyType::EncryptedOfflineBackup
                | CustodyType::ShamirShares
                | CustodyType::PaperBackup,
                PreRotationResidence::RootPlatformAccount
                | PreRotationResidence::SecondPlatformAccount,
            ) => {
                return Err(CustodyDisclosureError::NotUnderPlatformAccount(custody));
            }
            (
                CustodyType::Fido2Token | CustodyType::Hsm,
                PreRotationResidence::OutsidePlatformAccount,
            ) => (&[], CustodyCoResidence::Separate),
            (
                CustodyType::EncryptedOfflineBackup
                | CustodyType::ShamirShares
                | CustodyType::PaperBackup,
                PreRotationResidence::OutsidePlatformAccount,
            ) => (&[HoldsRoot, HoldsNoRoot], CustodyCoResidence::Separate),
        };
        let separations = match co_residence {
            CustodyCoResidence::OnePlatformAccount => [
                (CustodySeparation::Fido2Token, CustodyType::Fido2Token),
                (
                    CustodySeparation::SecondPlatformAccount,
                    CustodyType::Passkey,
                ),
            ]
            .into_iter()
            .filter(|(_, method)| method.offer_under(profile, builds).admits())
            .map(|(separation, _)| separation)
            .collect(),
            CustodyCoResidence::Separate => Vec::new(),
        };
        Ok(Self {
            copy_holder_column: copy_holders.iter().copied().map(column).collect(),
            co_residence,
            separations,
        })
    }
}

/// Why [`CustodyDisclosure::at_selection`] refused a selection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum CustodyDisclosureError {
    /// The SDK does not offer the method on the profile.
    #[error("{custody} is not offered on this profile: {offer:?}")]
    NotOffered {
        /// The selected method.
        custody: CustodyType,
        /// What [`CustodyType::offered_on`] answered.
        offer: CustodyOffer,
    },
    /// A passkey always lives under a platform account.
    #[error("a passkey lives under a platform account")]
    PasskeyOutsidePlatformAccount,
    /// Only a passkey lives under a platform account.
    #[error("{0} does not live under a platform account")]
    NotUnderPlatformAccount(CustodyType),
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL_BUILT: CustodyBuilds = CustodyBuilds {
        fido2_token: true,
        hsm: true,
        headless_backup: true,
    };

    const NONE_BUILT: CustodyBuilds = CustodyBuilds {
        fido2_token: false,
        hsm: false,
        headless_backup: false,
    };

    const YES: CustodyOffer = CustodyOffer::Offered;
    const NO: CustodyOffer = CustodyOffer::NotConforming;
    const CALLER: CustodyOffer = CustodyOffer::CallerSupplied;
    const NOT_BUILT: CustodyOffer = CustodyOffer::NotBuilt;

    /// What this build ships: the copyable methods' custody alone.
    const SHIPPED: CustodyBuilds = CustodyBuilds {
        fido2_token: false,
        hsm: false,
        headless_backup: true,
    };

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn origin(effective_domain: &str, rp_id: &str) -> Result<RpOrigin, RpOriginError> {
        RpOrigin::new(RpOriginConfig {
            effective_domain: effective_domain.to_owned(),
            rp_id: rp_id.to_owned(),
        })
    }

    fn browser(effective_domain: &str, rp_id: &str) -> Result<CustodyProfile, RpOriginError> {
        Ok(CustodyProfile::Browser {
            origin: origin(effective_domain, rp_id)?,
        })
    }

    /// Headless, Desktop, Mobile, and Browser from an origin inside the
    /// relying-party suffix.
    fn profiles() -> Result<[CustodyProfile; 4], RpOriginError> {
        Ok([
            CustodyProfile::Headless,
            CustodyProfile::Desktop,
            CustodyProfile::Mobile,
            browser("login.Example.com", "example.com")?,
        ])
    }

    /// The table's row for `custody` across [`profiles`] under `builds`.
    fn row(
        custody: CustodyType,
        builds: CustodyBuilds,
    ) -> Result<[CustodyOffer; 4], RpOriginError> {
        Ok(profiles()?.map(|profile| custody.offer_under(&profile, builds)))
    }

    /// One row of the method-by-profile table (`09-security-model.md`
    /// §9.7.4.1 item 4) across Headless, Desktop, Mobile and Browser, with
    /// every gated custody built and with none built. A conforming gated cell
    /// answers its refusal when its custody is not built, and a
    /// non-conforming cell answers `NotConforming` in both states.
    fn assert_row(
        custody: CustodyType,
        built: [CustodyOffer; 4],
        not_built: [CustodyOffer; 4],
    ) -> TestResult {
        assert_eq!(row(custody, ALL_BUILT)?, built, "{custody} built");
        assert_eq!(row(custody, NONE_BUILT)?, not_built, "{custody} not built");
        Ok(())
    }

    #[test]
    fn offer_row_passkey() -> TestResult {
        assert_row(
            CustodyType::Passkey,
            [NO, YES, YES, YES],
            [NO, YES, YES, YES],
        )
    }

    #[test]
    fn offer_row_fido2_token() -> TestResult {
        assert_row(CustodyType::Fido2Token, [YES; 4], [CALLER; 4])
    }

    #[test]
    fn offer_row_hsm() -> TestResult {
        assert_row(
            CustodyType::Hsm,
            [YES, YES, YES, NO],
            [CALLER, CALLER, CALLER, NO],
        )
    }

    #[test]
    fn offer_row_encrypted_offline_backup() -> TestResult {
        assert_row(
            CustodyType::EncryptedOfflineBackup,
            [YES, NO, NO, NO],
            [NOT_BUILT, NO, NO, NO],
        )
    }

    #[test]
    fn offer_row_shamir_shares() -> TestResult {
        assert_row(
            CustodyType::ShamirShares,
            [YES, NO, NO, NO],
            [NOT_BUILT, NO, NO, NO],
        )
    }

    #[test]
    fn offer_row_paper_backup() -> TestResult {
        assert_row(
            CustodyType::PaperBackup,
            [YES, NO, NO, NO],
            [NOT_BUILT, NO, NO, NO],
        )
    }

    #[test]
    fn offer_row_secure_enclave() -> TestResult {
        assert_row(CustodyType::SecureEnclave, [NO; 4], [NO; 4])
    }

    #[test]
    fn offer_row_android_keystore() -> TestResult {
        assert_row(CustodyType::AndroidKeystore, [NO; 4], [NO; 4])
    }

    #[test]
    fn offer_row_software() -> TestResult {
        assert_row(CustodyType::Software, [NO; 4], [NO; 4])
    }

    // `CustodyType::ALL` comes from the macro's variant list, so every byte
    // that decodes to a custody type is in it.
    #[test]
    fn all_lists_every_decodable_custody_type() {
        let mut decoded: Vec<CustodyType> = (0..=u8::MAX)
            .filter_map(|byte| CustodyType::try_from(byte).ok())
            .collect();
        let mut all = CustodyType::ALL.to_vec();
        decoded.sort_by_key(|custody| custody.to_byte());
        all.sort_by_key(|custody| custody.to_byte());
        assert_eq!(decoded, all);
    }

    #[test]
    fn this_build_ships_the_copyable_custody_and_offered_on_reads_it() -> TestResult {
        assert_eq!(THIS_BUILD, SHIPPED);
        for &custody in CustodyType::ALL {
            for profile in profiles()? {
                assert_eq!(
                    custody.offered_on(&profile),
                    custody.offer_under(&profile, SHIPPED),
                    "{custody} on {profile}"
                );
            }
        }
        for custody in [
            CustodyType::EncryptedOfflineBackup,
            CustodyType::ShamirShares,
            CustodyType::PaperBackup,
        ] {
            assert_eq!(
                custody.offered_on(&CustodyProfile::Headless),
                YES,
                "{custody}"
            );
        }
        Ok(())
    }

    /// Each copyable method, now built, is selectable on `Headless` outside
    /// any platform account, and its disclosure states both four-cell
    /// columns, because the root's custody can sit on the host that holds the
    /// artifact (`09-security-model.md` §9.7.4.1 item 4, "One disclosure
    /// rule").
    #[test]
    fn copyable_disclosure_states_both_columns() -> TestResult {
        for custody in [
            CustodyType::EncryptedOfflineBackup,
            CustodyType::ShamirShares,
            CustodyType::PaperBackup,
        ] {
            let disclosure = CustodyDisclosure::at_selection(
                custody,
                PreRotationResidence::OutsidePlatformAccount,
                &CustodyProfile::Headless,
            )?;
            let holders: Vec<CustodyCopyHolder> = disclosure
                .copy_holder_column
                .iter()
                .map(|column| column.copy_holder)
                .collect();
            assert_eq!(
                holders,
                [CustodyCopyHolder::HoldsRoot, CustodyCopyHolder::HoldsNoRoot],
                "{custody}"
            );
            assert_eq!(disclosure.co_residence, CustodyCoResidence::Separate);
            assert_eq!(disclosure.separations, [] as [CustodySeparation; 0]);
        }
        Ok(())
    }

    #[test]
    fn each_build_field_gates_only_its_own_methods() {
        let cases = [
            (
                CustodyBuilds {
                    fido2_token: false,
                    ..ALL_BUILT
                },
                vec![CustodyType::Fido2Token],
            ),
            (
                CustodyBuilds {
                    hsm: false,
                    ..ALL_BUILT
                },
                vec![CustodyType::Hsm],
            ),
            (
                CustodyBuilds {
                    headless_backup: false,
                    ..ALL_BUILT
                },
                vec![
                    CustodyType::EncryptedOfflineBackup,
                    CustodyType::ShamirShares,
                    CustodyType::PaperBackup,
                ],
            ),
        ];
        for (builds, gated) in cases {
            for &custody in CustodyType::ALL {
                let offer = custody.offer_under(&CustodyProfile::Headless, builds);
                if gated.contains(&custody) {
                    assert!(matches!(offer, CALLER | NOT_BUILT), "{custody}: {offer:?}");
                } else {
                    assert_eq!(
                        offer,
                        custody.offer_under(&CustodyProfile::Headless, ALL_BUILT),
                        "{custody}"
                    );
                }
            }
        }
    }

    #[test]
    fn passkey_on_browser_needs_its_rp_id_to_be_a_registrable_suffix() -> TestResult {
        for (effective_domain, rp_id, expected) in [
            ("example.com", "example.com", YES),
            ("a.b.example.com", "example.com", YES),
            ("login.example.co.uk", "example.co.uk", YES),
            ("evil.com", "example.com", NO),
            ("notexample.com", "example.com", NO),
            ("example.com.evil.com", "example.com", NO),
            ("com", "example.com", NO),
            // The suffix runs one way: a parent domain is not under its child.
            ("example.com", "login.example.com", NO),
            // `amazonaws.com` is registrable, but reaches into the origin's
            // public suffix `s3.amazonaws.com`.
            ("bucket.s3.amazonaws.com", "amazonaws.com", NO),
        ] {
            let profile = browser(effective_domain, rp_id)?;
            assert_eq!(
                CustodyType::Passkey.offered_on(&profile),
                expected,
                "{effective_domain} under {rp_id}"
            );
        }
        Ok(())
    }

    #[test]
    fn rp_origin_refuses_a_public_suffix_rp_id() {
        for (effective_domain, rp_id) in [
            ("evil.github.io", "github.io"),
            ("a.co.uk", "co.uk"),
            ("example.com", "com"),
            ("bucket.s3.amazonaws.com", "s3.amazonaws.com"),
        ] {
            assert_eq!(
                origin(effective_domain, rp_id),
                Err(RpOriginError::RpId(RpDomainRefusal::PublicSuffix)),
                "{effective_domain} under {rp_id}"
            );
        }
    }

    #[test]
    fn rp_origin_refuses_non_dns_names() {
        for (domain, refusal) in [
            ("", RpDomainRefusal::Empty),
            ("a..com", RpDomainRefusal::EmptyLabel),
            ("example.com.", RpDomainRefusal::EmptyLabel),
            (".example.com", RpDomainRefusal::EmptyLabel),
            ("exa mple.com", RpDomainRefusal::BadCharacter),
            ("exämple.com", RpDomainRefusal::BadCharacter),
            ("example.com:443", RpDomainRefusal::BadCharacter),
            ("https://example.com", RpDomainRefusal::BadCharacter),
            ("-a.com", RpDomainRefusal::HyphenAtLabelEdge),
            ("a-.com", RpDomainRefusal::HyphenAtLabelEdge),
            ("192.168.0.1", RpDomainRefusal::EndsInANumber),
            ("1.2.3.0x4", RpDomainRefusal::EndsInANumber),
            ("1.2.3.0X4", RpDomainRefusal::EndsInANumber),
            ("a.0x", RpDomainRefusal::EndsInANumber),
        ] {
            assert_eq!(
                origin(domain, "example.com"),
                Err(RpOriginError::EffectiveDomain(refusal)),
                "{domain:?}"
            );
        }
        let long_label = format!("{}.com", "a".repeat(64));
        assert_eq!(
            origin(&long_label, "example.com"),
            Err(RpOriginError::EffectiveDomain(
                RpDomainRefusal::LabelTooLong
            ))
        );
        let long_name = format!("{}com", "a.".repeat(126));
        assert_eq!(
            origin(&long_name, "example.com"),
            Err(RpOriginError::EffectiveDomain(RpDomainRefusal::TooLong))
        );
        assert_eq!(
            origin("example.com", "exa_mple.com"),
            Err(RpOriginError::RpId(RpDomainRefusal::BadCharacter))
        );
        assert_eq!(
            origin("example.com", "example.0x1f"),
            Err(RpOriginError::RpId(RpDomainRefusal::EndsInANumber))
        );
    }

    #[test]
    fn a_final_label_that_only_looks_numeric_is_a_name() -> Result<(), RpOriginError> {
        // `0xg` is not hex, and `1a` is not all digits, so neither ends in a
        // number.
        origin("a.0xg", "example.com")?;
        origin("a.1a", "example.com")?;
        Ok(())
    }

    #[test]
    fn rp_origin_folds_case() -> Result<(), RpOriginError> {
        let origin = origin("LOGIN.Example.COM", "EXAMPLE.com")?;
        assert_eq!(origin.effective_domain(), "login.example.com");
        assert_eq!(origin.rp_id(), "example.com");
        Ok(())
    }

    #[test]
    fn the_four_cells_follow_the_table() {
        assert_eq!(
            column(CustodyCopyHolder::HoldsRoot),
            CustodyColumn {
                copy_holder: CustodyCopyHolder::HoldsRoot,
                root_cosigned: CustodyFourCellOutcome::ContestedRank1,
                no_root_signature: CustodyFourCellOutcome::ForkWins,
            }
        );
        assert_eq!(
            column(CustodyCopyHolder::HoldsNoRoot),
            CustodyColumn {
                copy_holder: CustodyCopyHolder::HoldsNoRoot,
                root_cosigned: CustodyFourCellOutcome::ControllerWins,
                no_root_signature: CustodyFourCellOutcome::ContestedRank2,
            }
        );
    }

    #[test]
    fn default_passkey_states_co_residence_and_the_root_holding_column() -> TestResult {
        let disclosure = CustodyDisclosure::under(
            CustodyType::Passkey,
            PreRotationResidence::RootPlatformAccount,
            &CustodyProfile::Desktop,
            ALL_BUILT,
        )?;
        assert_eq!(
            disclosure,
            CustodyDisclosure {
                copy_holder_column: vec![column(CustodyCopyHolder::HoldsRoot)],
                co_residence: CustodyCoResidence::OnePlatformAccount,
                separations: vec![
                    CustodySeparation::Fido2Token,
                    CustodySeparation::SecondPlatformAccount
                ],
            }
        );
        Ok(())
    }

    /// A separation whose method the caller supplies is offered: with no
    /// FIDO2 custody built, the FIDO2 separation is listed beside the second
    /// platform account.
    #[test]
    fn separations_list_caller_supplied_methods() -> TestResult {
        for profile in [
            CustodyProfile::Desktop,
            CustodyProfile::Mobile,
            browser("login.example.com", "example.com")?,
        ] {
            let disclosure = CustodyDisclosure::at_selection(
                CustodyType::Passkey,
                PreRotationResidence::RootPlatformAccount,
                &profile,
            )?;
            assert_eq!(
                disclosure.separations,
                vec![
                    CustodySeparation::Fido2Token,
                    CustodySeparation::SecondPlatformAccount
                ],
                "{profile}"
            );
        }
        Ok(())
    }

    #[test]
    fn second_account_passkey_still_states_a_column() -> TestResult {
        let disclosure = CustodyDisclosure::at_selection(
            CustodyType::Passkey,
            PreRotationResidence::SecondPlatformAccount,
            &CustodyProfile::Mobile,
        )?;
        assert_eq!(
            disclosure,
            CustodyDisclosure {
                copy_holder_column: vec![column(CustodyCopyHolder::HoldsNoRoot)],
                co_residence: CustodyCoResidence::Separate,
                separations: Vec::new(),
            }
        );
        Ok(())
    }

    /// The root's custody does not decide whether the holder of a copyable
    /// artifact also holds the root, so the SDK states both columns.
    #[test]
    fn copyable_methods_state_both_columns_and_hardware_states_none() -> TestResult {
        for custody in [
            CustodyType::EncryptedOfflineBackup,
            CustodyType::ShamirShares,
            CustodyType::PaperBackup,
        ] {
            let disclosure = CustodyDisclosure::under(
                custody,
                PreRotationResidence::OutsidePlatformAccount,
                &CustodyProfile::Headless,
                ALL_BUILT,
            )?;
            assert_eq!(
                disclosure,
                CustodyDisclosure {
                    copy_holder_column: vec![
                        column(CustodyCopyHolder::HoldsRoot),
                        column(CustodyCopyHolder::HoldsNoRoot)
                    ],
                    co_residence: CustodyCoResidence::Separate,
                    separations: Vec::new(),
                },
                "{custody}"
            );
        }
        for custody in [CustodyType::Fido2Token, CustodyType::Hsm] {
            let disclosure = CustodyDisclosure::under(
                custody,
                PreRotationResidence::OutsidePlatformAccount,
                &CustodyProfile::Desktop,
                ALL_BUILT,
            )?;
            assert!(disclosure.copy_holder_column.is_empty(), "{custody}");
        }
        Ok(())
    }

    #[test]
    fn disclosure_refuses_a_method_not_offered_on_the_profile() -> TestResult {
        for (custody, profile, offer) in [
            (CustodyType::SecureEnclave, CustodyProfile::Mobile, NO),
            (CustodyType::Software, CustodyProfile::Headless, NO),
            (CustodyType::Passkey, CustodyProfile::Headless, NO),
            (CustodyType::PaperBackup, CustodyProfile::Desktop, NO),
            (
                CustodyType::Hsm,
                CustodyProfile::Browser {
                    origin: origin("login.example.com", "example.com")?,
                },
                NO,
            ),
        ] {
            assert_eq!(
                CustodyDisclosure::at_selection(
                    custody,
                    PreRotationResidence::OutsidePlatformAccount,
                    &profile
                ),
                Err(CustodyDisclosureError::NotOffered { custody, offer }),
                "{custody} on {profile}"
            );
        }
        // A build that ships no copyable custody refuses a conforming
        // copyable method as not built.
        assert_eq!(
            CustodyDisclosure::under(
                CustodyType::PaperBackup,
                PreRotationResidence::OutsidePlatformAccount,
                &CustodyProfile::Headless,
                NONE_BUILT,
            ),
            Err(CustodyDisclosureError::NotOffered {
                custody: CustodyType::PaperBackup,
                offer: NOT_BUILT,
            })
        );
        Ok(())
    }

    /// The `Headless` floor and a FIDO2 token are admitted at selection in
    /// this build, which ships no custody for either: the caller supplies it.
    #[test]
    fn disclosure_admits_a_caller_supplied_method() -> TestResult {
        for (custody, profile) in [
            (CustodyType::Hsm, CustodyProfile::Headless),
            (CustodyType::Hsm, CustodyProfile::Desktop),
            (CustodyType::Fido2Token, CustodyProfile::Mobile),
        ] {
            assert_eq!(
                custody.offered_on(&profile),
                CALLER,
                "{custody} on {profile}"
            );
            let disclosure = CustodyDisclosure::at_selection(
                custody,
                PreRotationResidence::OutsidePlatformAccount,
                &profile,
            )?;
            assert_eq!(
                disclosure,
                CustodyDisclosure {
                    copy_holder_column: Vec::new(),
                    co_residence: CustodyCoResidence::Separate,
                    separations: Vec::new(),
                },
                "{custody} on {profile}"
            );
        }
        Ok(())
    }

    #[test]
    fn only_offered_and_caller_supplied_admit() {
        assert!(YES.admits());
        assert!(CALLER.admits());
        assert!(!NO.admits());
        assert!(!NOT_BUILT.admits());
    }

    #[test]
    fn disclosure_refuses_mismatched_residences() {
        assert_eq!(
            CustodyDisclosure::at_selection(
                CustodyType::Passkey,
                PreRotationResidence::OutsidePlatformAccount,
                &CustodyProfile::Desktop
            ),
            Err(CustodyDisclosureError::PasskeyOutsidePlatformAccount)
        );
        for (custody, profile) in [
            (CustodyType::Fido2Token, CustodyProfile::Desktop),
            (CustodyType::PaperBackup, CustodyProfile::Headless),
        ] {
            for residence in [
                PreRotationResidence::RootPlatformAccount,
                PreRotationResidence::SecondPlatformAccount,
            ] {
                assert_eq!(
                    CustodyDisclosure::under(custody, residence, &profile, ALL_BUILT),
                    Err(CustodyDisclosureError::NotUnderPlatformAccount(custody))
                );
            }
        }
    }

    use CustodyType::{
        EncryptedOfflineBackup, Fido2Token, Hsm, PaperBackup, Passkey, ShamirShares, Software,
    };

    /// A method that conforms on `Headless` only "never as the floor" is
    /// refused as the set's one member (`09-security-model.md` §9.7.4.1
    /// item 4, "Method by profile").
    fn refused_as_standalone_floor(custody: CustodyType) {
        assert_eq!(
            check_headless_next_set(&[custody], 1),
            Err(HeadlessNextSetError::NoFloorMember),
            "{custody}"
        );
    }

    #[test]
    fn headless_floor_refuses_standalone_fido2_token() {
        refused_as_standalone_floor(Fido2Token);
    }

    // Also SCP-311 criterion 4's case `[EncryptedOfflineBackup]` at 1.
    #[test]
    fn headless_floor_refuses_standalone_encrypted_offline_backup() {
        refused_as_standalone_floor(EncryptedOfflineBackup);
    }

    #[test]
    fn headless_floor_refuses_standalone_shamir_shares() {
        refused_as_standalone_floor(ShamirShares);
    }

    #[test]
    fn headless_floor_refuses_standalone_paper_backup() {
        refused_as_standalone_floor(PaperBackup);
    }

    // Also SCP-311 criterion 4's case `[Hsm]` at 1.
    #[test]
    fn headless_floor_admits_independent_principal_backend() {
        assert_eq!(check_headless_next_set(&[Hsm], 1), Ok(()));
    }

    #[test]
    fn headless_floor_accepts_two_hsm_and_an_encrypted_backup_at_2() {
        assert_eq!(
            check_headless_next_set(&[Hsm, Hsm, EncryptedOfflineBackup], 2),
            Ok(())
        );
    }

    /// The floor member alone cannot reach 3, so every reveal also restores a
    /// copy, and the rule still admits the set.
    #[test]
    fn headless_floor_accepts_hsm_encrypted_and_shamir_at_3() {
        assert_eq!(
            check_headless_next_set(&[Hsm, EncryptedOfflineBackup, ShamirShares], 3),
            Ok(())
        );
    }

    /// Two copies reach the threshold of 2 and sign a reveal with no floor
    /// member.
    #[test]
    fn headless_floor_refuses_hsm_encrypted_and_shamir_at_2() {
        assert_eq!(
            check_headless_next_set(&[Hsm, EncryptedOfflineBackup, ShamirShares], 2),
            Err(HeadlessNextSetError::NonFloorMembersMeetThreshold {
                non_floor: 2,
                next_threshold: 2,
            })
        );
    }

    #[test]
    fn headless_floor_refuses_two_fido2_tokens_and_hsm_at_2() {
        assert_eq!(
            check_headless_next_set(&[Fido2Token, Fido2Token, Hsm], 2),
            Err(HeadlessNextSetError::NonFloorMembersMeetThreshold {
                non_floor: 2,
                next_threshold: 2,
            })
        );
    }

    #[test]
    fn headless_floor_refuses_hsm_and_passkey_at_2_as_not_offered() {
        assert_eq!(
            check_headless_next_set(&[Hsm, Passkey], 2),
            Err(HeadlessNextSetError::NotOffered { custody: Passkey })
        );
    }

    /// Two floor members at threshold 1 can each sign alone, so the two
    /// quorums are disjoint (`09-security-model.md` §9.7.4.1 item 4, "Quorum
    /// overlap").
    #[test]
    fn headless_floor_refuses_two_hsm_at_1_as_disjoint_quorums() {
        assert_eq!(
            check_headless_next_set(&[Hsm, Hsm], 1),
            Err(HeadlessNextSetError::QuorumsCanBeDisjoint {
                next_threshold: 1,
                member_count: 2,
            })
        );
    }

    #[test]
    fn quorums_overlap_above_half() {
        for (member_count, threshold, expected) in [
            (1, 1, true),
            (2, 1, false),
            (2, 2, true),
            (3, 1, false),
            (3, 2, true),
            (4, 2, false),
            (4, 3, true),
            (16, 8, false),
            (16, 9, true),
            (0, 0, false),
            (1, u32::MAX, true),
        ] {
            assert_eq!(
                quorums_overlap(member_count, threshold),
                expected,
                "{threshold} of {member_count}"
            );
        }
        // The row (1 << 32, 1, false), which only a 64-bit `usize` holds: a
        // count narrowed to `u32` reads it as 0 and answers true.
        #[cfg(target_pointer_width = "64")]
        assert!(!quorums_overlap(1 << 32, 1), "1 of 2^32");
    }

    #[test]
    fn headless_floor_refuses_empty_and_out_of_range() {
        for (members, next_threshold) in [
            (&[][..], 0),
            (&[][..], 1),
            (&[Hsm][..], 0),
            (&[Hsm][..], 2),
            (&[Hsm, Hsm, Hsm][..], 4),
            (&[Hsm][..], u32::MAX),
        ] {
            assert_eq!(
                check_headless_next_set(members, next_threshold),
                Err(HeadlessNextSetError::ThresholdOutOfRange {
                    next_threshold,
                    member_count: members.len(),
                }),
                "{members:?} at {next_threshold}"
            );
        }
    }

    /// An input that breaks two checks gets the earlier refusal: the
    /// threshold range, then an unoffered member, then the missing floor,
    /// then the non-floor count.
    #[test]
    fn headless_floor_error_order() {
        assert_eq!(
            check_headless_next_set(&[Passkey], 2),
            Err(HeadlessNextSetError::ThresholdOutOfRange {
                next_threshold: 2,
                member_count: 1,
            })
        );
        assert_eq!(
            check_headless_next_set(&[Software, Passkey], 1),
            Err(HeadlessNextSetError::QuorumsCanBeDisjoint {
                next_threshold: 1,
                member_count: 2,
            })
        );
        assert_eq!(
            check_headless_next_set(&[EncryptedOfflineBackup, Software], 2),
            Err(HeadlessNextSetError::NotOffered { custody: Software })
        );
        // The first member not offered, in list order.
        assert_eq!(
            check_headless_next_set(&[Software, Passkey, Hsm], 2),
            Err(HeadlessNextSetError::NotOffered { custody: Software })
        );
        assert_eq!(
            check_headless_next_set(&[EncryptedOfflineBackup, ShamirShares], 2),
            Err(HeadlessNextSetError::NoFloorMember)
        );
    }

    /// The methods the table offers on `Headless`, written from the
    /// `Headless` column of `09-security-model.md` §9.7.4.1 item 4's table and
    /// not read from the code under test.
    const OFFERED_ON_HEADLESS: [CustodyType; 5] = [
        Fido2Token,
        Hsm,
        EncryptedOfflineBackup,
        ShamirShares,
        PaperBackup,
    ];

    /// `MAX_NEXT_SET_SIZE` (`09-security-model.md` §9.18.17), which scp-kel
    /// declares and scp-did, below it, cannot name.
    const MAX_NEXT_SET_SIZE: usize = 16;

    /// Calls `visit` with every multiset of `n` members over `types`, each in
    /// ascending order of `types`.
    fn each_multiset(
        types: &[CustodyType],
        n: usize,
        start: usize,
        set: &mut Vec<CustodyType>,
        visit: &mut dyn FnMut(&[CustodyType]),
    ) {
        if set.len() == n {
            visit(set);
            return;
        }
        for index in start..types.len() {
            set.push(types[index]);
            each_multiset(types, n, index, set, visit);
            set.pop();
        }
    }

    /// The largest set size at which the oracle enumerates every quorum.
    const QUORUM_ENUMERATION_MAX: usize = 6;

    /// Whether every set of `threshold` members, chosen by position from
    /// `members`, holds an `Hsm`: the purpose of the floor rule
    /// (`09-security-model.md` §9.7.4.1 item 4, "every set of members that
    /// can sign a reveal holds an `Hsm` member"), checked by enumeration and
    /// not by the rule's count.
    fn every_quorum_holds_hsm(members: &[CustodyType], threshold: usize) -> bool {
        fn walk(members: &[CustodyType], start: usize, left: usize, has_hsm: bool) -> bool {
            if left == 0 {
                return has_hsm;
            }
            (start..members.len()).all(|index| {
                members.len() - index < left
                    || walk(
                        members,
                        index + 1,
                        left - 1,
                        has_hsm || members[index] == Hsm,
                    )
            })
        }
        walk(members, 0, threshold, false)
    }

    fn binomial(n: u64, k: u64) -> u64 {
        (1..=k).fold(1, |acc, i| acc * (n - k + i) / i)
    }

    /// SCP-311 criterion 4: for every set size from 1 to `MAX_NEXT_SET_SIZE`,
    /// every multiset of the nine methods, and every threshold from 0 to one
    /// above the size, the rule accepts exactly when the threshold is above
    /// half the size and at most the size, every member is offered on
    /// `Headless`, and every quorum holds an `Hsm` member. Up to
    /// `QUORUM_ENUMERATION_MAX` members the oracle enumerates the quorums;
    /// above it, it uses the closed form, one `Hsm` and fewer non-`Hsm`
    /// members than the threshold, which the enumeration checks at the
    /// smaller sizes.
    #[test]
    fn headless_floor_matches_rule_at_every_size() {
        let types = CustodyType::ALL;
        assert_eq!(types.len(), 9);
        let mut checked = 0u64;
        let mut accepted = 0u64;
        for n in 1..=MAX_NEXT_SET_SIZE {
            let mut set = Vec::with_capacity(n);
            each_multiset(types, n, 0, &mut set, &mut |members| {
                let offered = members.iter().all(|m| OFFERED_ON_HEADLESS.contains(m));
                let hsm = members.iter().filter(|m| **m == Hsm).count();
                let non_hsm = members.len() - hsm;
                for threshold in 0..=n + 1 {
                    let shape = threshold >= 1 && threshold <= n && 2 * threshold > n;
                    let floor = if n <= QUORUM_ENUMERATION_MAX {
                        shape && every_quorum_holds_hsm(members, threshold)
                    } else {
                        hsm >= 1 && non_hsm < threshold
                    };
                    let expected = shape && offered && floor;
                    let next_threshold = u32::try_from(threshold).unwrap_or(u32::MAX);
                    let result = check_headless_next_set(members, next_threshold);
                    assert_eq!(
                        result.is_ok(),
                        expected,
                        "{members:?} at {threshold}: {result:?}"
                    );
                    checked += 1;
                    accepted += u64::from(expected);
                }
            });
        }
        // C(n + 8, 8) multisets of size n over nine types, each at n + 2
        // thresholds: the loop visited every one, and both outcomes occurred.
        let expected_checks: u64 = (1..=16u64).map(|n| binomial(n + 8, 8) * (n + 2)).sum();
        assert_eq!(checked, expected_checks);
        assert!(
            accepted > 0 && accepted < checked,
            "{accepted} of {checked}"
        );
    }
}
