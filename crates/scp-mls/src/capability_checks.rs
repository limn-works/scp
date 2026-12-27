//! The receiver capability checks on a leaf and a group context.
//!
//! They apply `05-contexts.md` §5.13.3 ("The type names the rule set", and
//! rule 11), `09-security-model.md` §9.7.1 check 4b and
//! `13-versioning-and-protocol-evolution.md` §13.7.4.
//!
//! Every leaf lists the `KeyHistoryAdvance` proposal type `0xF000` and the
//! extension types `0xFF01`, `0xFF02` and `0xFF03` in its capabilities. A
//! group context carries exactly one context extension type of a known rule
//! set, and a `GroupContextExtensions` proposal carries the group's
//! `RequiredCapabilities` unchanged. An extension type no rule set knows is
//! accepted beside the rule set's type (§13.7.4).
//!
//! `0xFF02` is the one known type (SCP/1). openmls refuses an extension list
//! that carries a type twice when it decodes the list, so a second `0xFF02`
//! never reaches these functions, and with one known type the only count
//! that fails is zero.
//!
//! The leaf rules call [`check_leaf_capabilities`], and every Commit a
//! member admits or merges calls [`check_group_context_extensions`] when it
//! changes the group context; SCP-406 maps [`CapabilityError`] in every
//! binding.

use openmls::prelude::{Capabilities, ExtensionType, Extensions, GroupContext, ProposalType};
use scp_protocol::context::SCP_CONTEXT_EXTENSION_TYPE_ID;
use scp_protocol::context::key_positions::KEY_HISTORY_ADVANCE_PROPOSAL_TYPE;

use crate::capabilities::SCP_LEAF_EXTENSION_TYPES;

/// The rule set a group context names by its context extension type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleSet {
    /// SCP/1, named by `0xFF02` (`05-contexts.md` §5.13.3).
    Scp1,
}

/// The context extension types of the known rule sets.
const KNOWN_RULE_SETS: [(u16, RuleSet); 1] = [(SCP_CONTEXT_EXTENSION_TYPE_ID, RuleSet::Scp1)];

/// Why a leaf's capabilities or a group context fail the checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CapabilityError {
    /// The leaf's `capabilities.proposals` omits this proposal type.
    #[error("leaf capabilities omit proposal type {0:#06x}")]
    MissingProposalType(u16),
    /// The leaf's `capabilities.extensions` omits this extension type.
    #[error("leaf capabilities omit extension type {0:#06x}")]
    MissingExtensionType(u16),
    /// A `GroupContextExtensions` proposal changes, adds or drops the group's
    /// `RequiredCapabilities` extension.
    #[error("the proposal changes RequiredCapabilities")]
    RequiredCapabilitiesChanged,
    /// The group context carries no context extension type of a known rule
    /// set.
    #[error("the group context carries no context extension type of a known rule set")]
    NoKnownRuleSet,
}

/// Checks that a leaf declares every type an SCP leaf must: proposal type
/// `0xF000` (§9.7.1 check 4b) first, then extension types `0xFF01`, `0xFF02`
/// and `0xFF03`.
///
/// It reads the capabilities only, so it runs alike on an Add's
/// `KeyPackage` leaf, an Update proposal's leaf and an `UpdatePath` leaf.
///
/// # Errors
///
/// [`CapabilityError::MissingProposalType`] or
/// [`CapabilityError::MissingExtensionType`] naming the first type missing.
pub fn check_leaf_capabilities(capabilities: &Capabilities) -> Result<(), CapabilityError> {
    if !capabilities
        .proposals()
        .contains(&ProposalType::Custom(KEY_HISTORY_ADVANCE_PROPOSAL_TYPE))
    {
        return Err(CapabilityError::MissingProposalType(
            KEY_HISTORY_ADVANCE_PROPOSAL_TYPE,
        ));
    }
    for extension_type in SCP_LEAF_EXTENSION_TYPES {
        if !capabilities
            .extensions()
            .contains(&ExtensionType::Unknown(extension_type))
        {
            return Err(CapabilityError::MissingExtensionType(extension_type));
        }
    }
    Ok(())
}

/// The rule set a group context names: the one known context extension
/// type it carries. A Welcome's joiner runs it on the Welcome's
/// `GroupContext`.
///
/// # Errors
///
/// [`CapabilityError::NoKnownRuleSet`] when the extensions carry no known
/// context extension type.
pub fn check_rule_set(
    group_context: &Extensions<GroupContext>,
) -> Result<RuleSet, CapabilityError> {
    KNOWN_RULE_SETS
        .iter()
        .find(|(extension_type, _)| group_context.contains(ExtensionType::Unknown(*extension_type)))
        .map(|(_, rule_set)| *rule_set)
        .ok_or(CapabilityError::NoKnownRuleSet)
}

/// Checks a `GroupContextExtensions` proposal against the group context it
/// replaces (`05-contexts.md` §5.13.3 rule 11).
///
/// The proposal carries the group's `RequiredCapabilities` unchanged and
/// names a known rule set.
///
/// # Errors
///
/// [`CapabilityError::RequiredCapabilitiesChanged`] when `proposed`'s
/// `RequiredCapabilities` differs from `current`'s, one of them lacking it
/// included; otherwise the error of [`check_rule_set`] on `proposed`.
pub fn check_group_context_extensions(
    current: &Extensions<GroupContext>,
    proposed: &Extensions<GroupContext>,
) -> Result<RuleSet, CapabilityError> {
    if current.required_capabilities() != proposed.required_capabilities() {
        return Err(CapabilityError::RequiredCapabilitiesChanged);
    }
    check_rule_set(proposed)
}

#[cfg(test)]
mod tests;
