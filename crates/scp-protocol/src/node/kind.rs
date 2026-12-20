//! Which node record kind a blob is (`09-security-model.md` §9.10.12, the
//! per-kind table).
//!
//! A node tells a record kind from a blob under the shared TTL by two tests
//! together: the frame's version byte, and the routing derivation the kind
//! registers, computed over the frame's identifier field and compared with
//! the routing id the blob is published at (§9.7.4.2 R13, §9.7.4 for the
//! `KeyPackage` set). §9.10.12: "It can execute all three because it decodes
//! the blob and confirms the routing id against the derivation the kind
//! registers".
//!
//! A `0x06` frame at its own `scp:nls:` derivation classifies as
//! [`NodeRecordKind::NodeList`], a retained kind, though no type encodes a
//! node-list record: the node's admission refuses every such frame, so none
//! falls to the TTL path.

use scp_did::Identifier;
use scp_kel::{RoutingKind, node_list_routing_id, routing_id};

use super::frame::split_frame;
use super::key_events::KEY_EVENT_FRAME_VERSION;
use super::service::SERVICE_RECORD_FRAME_VERSION;
use crate::crypto::envelope_seal::derive_key_package_routing_id;

/// The node-list record frame's version byte (§9.10.12).
pub const NODE_LIST_FRAME_VERSION: u8 = 6;

/// The `KeyPackage` set frame's version byte (§9.10.12).
pub const KEY_PACKAGE_SET_FRAME_VERSION: u8 = 7;

/// The node record kinds of §9.10.12's table that a frame carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NodeRecordKind {
    /// `0x02` at `scp:did:`.
    KeyEvents,
    /// `0x05` at `scp:svc:`.
    ServiceRecord,
    /// `0x06` at `scp:nls:`, keyed on the frame's 32-byte field as the
    /// node-list context's genesis hash (§9.6.3 "The fetch").
    NodeList,
    /// `0x07` at the subject's `KeyPackage` routing id.
    KeyPackageSet,
}

impl NodeRecordKind {
    /// The kind a version byte names, before any routing check.
    #[must_use]
    pub const fn from_version(version: u8) -> Option<Self> {
        match version {
            KEY_EVENT_FRAME_VERSION => Some(Self::KeyEvents),
            SERVICE_RECORD_FRAME_VERSION => Some(Self::ServiceRecord),
            NODE_LIST_FRAME_VERSION => Some(Self::NodeList),
            KEY_PACKAGE_SET_FRAME_VERSION => Some(Self::KeyPackageSet),
            _ => None,
        }
    }

    /// The kind's frame version byte.
    #[must_use]
    pub const fn version(self) -> u8 {
        match self {
            Self::KeyEvents => KEY_EVENT_FRAME_VERSION,
            Self::ServiceRecord => SERVICE_RECORD_FRAME_VERSION,
            Self::NodeList => NODE_LIST_FRAME_VERSION,
            Self::KeyPackageSet => KEY_PACKAGE_SET_FRAME_VERSION,
        }
    }

    /// Whether the kind is one a node retains with no TTL and a PUBLISH must
    /// flag `retain` (§9.10.12).
    #[must_use]
    pub const fn is_retained(self) -> bool {
        match self {
            Self::KeyEvents | Self::ServiceRecord | Self::NodeList => true,
            Self::KeyPackageSet => false,
        }
    }

    /// The routing id the kind's derivation yields for `identifier`.
    #[must_use]
    pub fn routing_id_for(self, identifier: &Identifier) -> [u8; 32] {
        match self {
            Self::KeyEvents => routing_id(RoutingKind::KeyEvents, identifier),
            Self::ServiceRecord => routing_id(RoutingKind::ServiceRecord, identifier),
            Self::NodeList => node_list_routing_id(identifier.as_bytes()),
            Self::KeyPackageSet => derive_key_package_routing_id(&identifier.to_string()),
        }
    }
}

/// The kind whose version byte opens `blob` and whose routing derivation
/// over the frame yields `routing_id`; `None` for every other blob.
#[must_use]
pub fn classify_node_record(routing: &[u8; 32], blob: &[u8]) -> Option<NodeRecordKind> {
    let kind = NodeRecordKind::from_version(*blob.first()?)?;
    split_frame(blob, kind.version())
        .is_ok_and(|(identifier, _)| kind.routing_id_for(&identifier) == *routing)
        .then_some(kind)
}

#[cfg(test)]
mod tests {
    use super::super::frame::join_frame;
    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    const KINDS: [NodeRecordKind; 4] = [
        NodeRecordKind::KeyEvents,
        NodeRecordKind::ServiceRecord,
        NodeRecordKind::NodeList,
        NodeRecordKind::KeyPackageSet,
    ];

    #[test]
    fn each_kind_classifies_only_at_its_own_derivation() {
        let identifier = Identifier::from_bytes([5; 32]);
        for kind in KINDS {
            let blob = join_frame(kind.version(), &identifier, b"v");
            let own = kind.routing_id_for(&identifier);
            assert_eq!(classify_node_record(&own, &blob), Some(kind));
            for other in KINDS.iter().filter(|other| **other != kind) {
                let elsewhere = other.routing_id_for(&identifier);
                assert_eq!(
                    classify_node_record(&elsewhere, &blob),
                    None,
                    "{kind:?} at {other:?}"
                );
            }
        }
    }

    #[test]
    fn a_blob_with_no_frame_version_is_unclassified() {
        assert_eq!(classify_node_record(&[0; 32], &[0x84, 1, 2]), None);
        assert_eq!(classify_node_record(&[0; 32], &[]), None);
        assert_eq!(classify_node_record(&[0; 32], &[2]), None);
    }

    /// Four versions name a kind, and only `0x07` names one a node does not
    /// retain. `0x03` and `0x04` name none: the cosigned-head and conflict
    /// frames are deleted.
    ///
    /// Mutant (run, then restored): `from_version` drops the `0x06` arm, so
    /// a node-list frame classifies as no kind and falls to the TTL path.
    #[test]
    fn only_the_did_svc_node_list_and_key_package_versions_name_a_kind() -> TestResult {
        for version in u8::MIN..=u8::MAX {
            let kind = NodeRecordKind::from_version(version);
            match version {
                2 | 5 | 6 | 7 => {
                    let kind = kind.ok_or_else(|| format!("version {version} names a kind"))?;
                    assert_eq!(kind.version(), version);
                    assert_eq!(kind.is_retained(), version != 7);
                }
                _ => assert_eq!(kind, None, "version {version}"),
            }
        }
        Ok(())
    }
}
