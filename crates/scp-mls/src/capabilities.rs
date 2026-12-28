//! The one set of MLS leaf capabilities every SCP leaf declares
//! (`05-contexts.md` §5.13.3, "The type names the rule set";
//! `09-security-model.md` §9.18.7).
//!
//! RFC 9420 §7.2 has each leaf list the extension and proposal types it
//! supports, and openmls refuses a leaf, an Add or a Commit that uses a type
//! some leaf does not list: an extension on a `LeafNode` its own
//! capabilities omit (`valn0107`), an Add whose leaf omits a `group_context`
//! extension (`valn0502`), and a Commit carrying a non-default proposal type
//! some member's leaf omits (`UnsupportedProposalType`). So every leaf and
//! every `KeyPackage` this crate builds takes [`scp_leaf_capabilities`], and
//! no builder can make a leaf that later refuses a key-position Commit.

use openmls::prelude::{Capabilities, Ciphersuite, CredentialType, ExtensionType, ProposalType};
use scp_protocol::context::SCP_CONTEXT_EXTENSION_TYPE_ID;
use scp_protocol::context::key_positions::KEY_HISTORY_ADVANCE_PROPOSAL_TYPE;

use crate::group::SCP_CIPHERSUITE;
use crate::keypackage_attestation::SCP_KEYPACKAGE_ATTESTATION_EXTENSION_TYPE;
use crate::wrapping_extension::SCP_WRAPPING_KEY_EXTENSION_TYPE;

/// The one ciphersuite every SCP leaf lists in its capabilities, SCP's suite
/// `0xF014` (`09-security-model.md` §9.5; ADR-073 decision 10).
///
/// openmls 0.9.0 filled in its default list when the caller passed `None`;
/// later openmls fills in nothing (an unset list is empty, and building a leaf
/// whose capabilities omit its own ciphersuite fails), so the constructor
/// passes this list. A leaf lists no suite SCP refuses, so no member
/// advertises one. A leaf's capabilities are signed into its `LeafNode`, so
/// changing it changes every published `KeyPackage`.
const SCP_LEAF_CIPHERSUITES: [Ciphersuite; 1] = [SCP_CIPHERSUITE];

/// The credential types every SCP leaf lists: Basic alone, the type
/// `ScpCredential` encodes to.
const SCP_LEAF_CREDENTIALS: [CredentialType; 1] = [CredentialType::Basic];

/// The extension types every SCP leaf lists, in this order: the
/// `scp_wrapping_key` leaf extension (`0xFF01`), the `scp_context_params`
/// `group_context` extension (`0xFF02`) and the `scp_keypackage_attestation`
/// leaf extension (`0xFF03`).
pub(crate) const SCP_LEAF_EXTENSION_TYPES: [u16; 3] = [
    SCP_WRAPPING_KEY_EXTENSION_TYPE,
    SCP_CONTEXT_EXTENSION_TYPE_ID,
    SCP_KEYPACKAGE_ATTESTATION_EXTENSION_TYPE,
];

/// The capabilities every SCP leaf declares.
///
/// They are MLS 1.0, [`SCP_LEAF_CIPHERSUITES`], the extension types
/// `0xFF01`, `0xFF02` and `0xFF03`, the proposal type `0xF000` of a
/// `KeyHistoryAdvance` (`09-security-model.md` §9.7.1, §9.18.7), and the
/// Basic credential.
///
/// Declaring a type is not carrying it: a leaf lists `0xFF03` whether or not
/// it carries an attestation, and a group lists `0xFF02` in its leaves
/// whether or not its `group_context` carries the extension.
#[must_use]
pub fn scp_leaf_capabilities() -> Capabilities {
    let extensions = SCP_LEAF_EXTENSION_TYPES.map(ExtensionType::Unknown);
    Capabilities::new(
        None, // MLS 1.0, the one version openmls supports
        Some(&SCP_LEAF_CIPHERSUITES),
        Some(&extensions),
        Some(&[ProposalType::Custom(KEY_HISTORY_ADVANCE_PROPOSAL_TYPE)]),
        Some(&SCP_LEAF_CREDENTIALS),
    )
}

#[cfg(test)]
mod tests {
    use openmls::prelude::ProtocolVersion;
    use openmls_traits::types::VerifiableCiphersuite;

    use super::*;

    /// The constructor lists exactly the SCP extension types and the
    /// `KeyHistoryAdvance` proposal type, beside MLS 1.0, the suite `0xF014`
    /// alone and the Basic credential.
    #[test]
    fn one_constructor_lists_every_scp_type() {
        let caps = scp_leaf_capabilities();
        assert_eq!(caps.versions(), [ProtocolVersion::Mls10]);
        assert_eq!(caps.ciphersuites(), [VerifiableCiphersuite::new(0xF014)]);
        assert_eq!(
            caps.extensions(),
            [0xFF01, 0xFF02, 0xFF03].map(ExtensionType::Unknown)
        );
        assert_eq!(caps.proposals(), [ProposalType::Custom(0xF000)]);
        assert_eq!(caps.credentials(), [CredentialType::Basic]);
    }
}
