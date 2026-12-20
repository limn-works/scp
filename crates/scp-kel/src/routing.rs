//! The routing identifiers an identity's retained objects are stored under
//! (`09-security-model.md` §9.7.4.2 R13; §9.18.2's separator table).
//!
//! Each is `SHA-256(separator ‖ identifier_bytes)` over the identifier's 32
//! raw digest bytes. One function keyed by [`RoutingKind`] is the one
//! implementation of both. A node-list context's routing identifier hashes
//! its genesis hash instead, through [`node_list_routing_id`].

use scp_did::Identifier;
use sha2::{Digest, Sha256};

use crate::constants::{
    KEY_EVENTS_ROUTING_SEPARATOR, NODE_LIST_ROUTING_SEPARATOR, SERVICE_RECORD_ROUTING_SEPARATOR,
};

/// The retained object kinds an identity's routing identifiers address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RoutingKind {
    /// Key-event records, at `"scp:did:"`.
    KeyEvents,
    /// The service record, at `"scp:svc:"`.
    ServiceRecord,
}

impl RoutingKind {
    /// The domain separator the kind's routing identifier is derived under.
    #[must_use]
    pub const fn separator(self) -> &'static [u8] {
        match self {
            Self::KeyEvents => KEY_EVENTS_ROUTING_SEPARATOR,
            Self::ServiceRecord => SERVICE_RECORD_ROUTING_SEPARATOR,
        }
    }
}

/// `SHA-256(kind.separator() ‖ identifier_bytes)` (§9.7.4.2 R13).
#[must_use]
pub fn routing_id(kind: RoutingKind, identifier: &Identifier) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(kind.separator());
    hasher.update(identifier.as_bytes());
    hasher.finalize().into()
}

/// `SHA-256("scp:nls:" ‖ genesis_hash)`, the routing identifier a node-list
/// context's records are published at (§9.6.3 "The fetch"; §9.10.12).
///
/// It is a separate function from [`routing_id`] because its input is a
/// context's 32-byte genesis hash, not an identity's [`Identifier`].
#[must_use]
pub fn node_list_routing_id(genesis_hash: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(NODE_LIST_ROUTING_SEPARATOR);
    hasher.update(genesis_hash);
    hasher.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Known answer: `SHA-256("scp:nls:" ‖ [0x11; 32])`, computed outside
    /// this crate.
    #[test]
    fn node_list_routing_id_hashes_the_separator_and_the_genesis_hash() {
        let expected = "acf786a403c2aaa56ac441cef01c8d90849d98b76a639fd6965ea1e2d3aeab04";
        assert_eq!(hex::encode(node_list_routing_id(&[0x11; 32])), expected);
        assert_ne!(
            node_list_routing_id(&[0x11; 32]),
            node_list_routing_id(&[0x12; 32])
        );
    }
}
