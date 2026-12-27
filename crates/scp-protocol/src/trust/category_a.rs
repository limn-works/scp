//! Category A enforcement (ADR-039 enforcement-stack layer 3).
//!
//! DID document modifications (add or remove keys, change services, alter
//! relays, pre-rotation commitments, identity migration) are Category A and
//! MUST be signed by the human's Active Signing Key (`#active`). A
//! verification point that sees an agent key (`#agent`) sign one rejects it
//! with [`CategoryARejection`]. The rejection is the whole consequence: the
//! 2026-08-25 ruling `09-security-model.md` §9.5.2 records cut the record a
//! verifier once logged beside it.
//!
//! Actions are classified by their UCAN capability resource type:
//!
//! - **Category A** (human-only): `did_document`, `verification_method`,
//!   `identity`, `pre_rotation`, `service`, `relay_config`, `did_migration`,
//!   `key_management`: any resource that modifies the DID document itself.
//! - **Category B** (agent-permitted): `messages`, `outlet_call`, `member`,
//!   `role`, `context`, `spending`, and every other resource. Category A is
//!   a closed set bounded by the DID document's own structure, so an unknown
//!   resource type is Category B.

use serde::{Deserialize, Serialize};

use scp_did::SigningKeyId;

/// Classification of a protocol action for custody enforcement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ActionCategory {
    /// DID document modifications: human-only (`#active` key required).
    CategoryA,
    /// Operational actions: agent key (`#agent`) permitted.
    CategoryB,
}

/// The closed set of UCAN capability resource types that modify the DID
/// document.
const CATEGORY_A_RESOURCES: &[&str] = &[
    "did_document",
    "verification_method",
    "identity",
    "pre_rotation",
    "service",
    "relay_config",
    "did_migration",
    "key_management",
];

/// Returns the closed set of Category A resource types, for conformance
/// testing against mirror implementations.
///
/// # Examples
///
/// ```
/// use scp_protocol::trust::category_a::category_a_resources;
///
/// let resources = category_a_resources();
/// assert!(resources.contains(&"did_document"));
/// assert!(!resources.contains(&"messages"));
/// ```
#[must_use]
pub const fn category_a_resources() -> &'static [&'static str] {
    CATEGORY_A_RESOURCES
}

/// Classifies an action by the `{resource}` component of its SCP capability
/// URI (`scp:ctx:{context_id}/{resource}:{action}`).
///
/// # Examples
///
/// ```
/// use scp_protocol::trust::category_a::{ActionCategory, classify_action};
///
/// assert_eq!(classify_action("did_document"), ActionCategory::CategoryA);
/// assert_eq!(classify_action("messages"), ActionCategory::CategoryB);
/// ```
#[must_use]
pub fn classify_action(resource: &str) -> ActionCategory {
    if CATEGORY_A_RESOURCES.contains(&resource) {
        ActionCategory::CategoryA
    } else {
        ActionCategory::CategoryB
    }
}

/// A verification point's rejection of a Category A action an agent key
/// signed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "Category A action rejected: agent key ({signing_key_id}) cannot perform DID document \
     modification ({action})"
)]
pub struct CategoryARejection {
    /// The DID whose agent key signed the rejected action.
    pub violator_did: String,
    /// The signing key that signed it.
    pub signing_key_id: SigningKeyId,
    /// Description of the rejected action.
    pub action: String,
}

/// Checks whether `signing_key_id` may perform an action of `category`.
///
/// The enforcement primitive every verification point calls (inner
/// envelope, UCAN validation, sender-key protocol).
///
/// # Errors
///
/// [`CategoryARejection`] when `signing_key_id` is [`SigningKeyId::Agent`]
/// and `category` is [`ActionCategory::CategoryA`].
pub fn enforce_category_a(
    signing_key_id: SigningKeyId,
    category: ActionCategory,
    violator_did: &str,
    action_description: &str,
) -> Result<(), CategoryARejection> {
    if category == ActionCategory::CategoryA && signing_key_id == SigningKeyId::Agent {
        return Err(CategoryARejection {
            violator_did: violator_did.to_owned(),
            signing_key_id,
            action: action_description.to_owned(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_category_a_resource_classifies_as_category_a() {
        for resource in category_a_resources() {
            assert_eq!(classify_action(resource), ActionCategory::CategoryA);
        }
        assert_eq!(
            classify_action("unknown_resource"),
            ActionCategory::CategoryB
        );
    }

    #[test]
    fn only_an_agent_key_on_a_category_a_action_is_rejected() {
        let rejection = enforce_category_a(
            SigningKeyId::Agent,
            ActionCategory::CategoryA,
            "did:dht:alice",
            "did_document_update",
        );
        assert_eq!(
            rejection,
            Err(CategoryARejection {
                violator_did: "did:dht:alice".to_owned(),
                signing_key_id: SigningKeyId::Agent,
                action: "did_document_update".to_owned(),
            })
        );
        for (key, category) in [
            (SigningKeyId::Active, ActionCategory::CategoryA),
            (SigningKeyId::Agent, ActionCategory::CategoryB),
            (SigningKeyId::Active, ActionCategory::CategoryB),
        ] {
            assert_eq!(
                enforce_category_a(key, category, "did:dht:alice", "x"),
                Ok(())
            );
        }
    }
}
