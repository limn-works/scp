//! Which node record kind a blob is (`09-security-model.md` §9.10.12, the
//! per-kind table).
//!
//! A node tells a record kind from a blob under the shared TTL by two tests
//! together: the frame's version byte, and the routing derivation the kind
//! registers, computed over the frame's 32-byte field and compared with the
//! routing id the blob is published at (§9.7.4.2 R13, §9.7.4 for the
//! `KeyPackage` set). §9.10.12: "It can execute all three because it decodes
//! the blob and confirms the routing id against the derivation the kind
//! registers".
//!
//! The field is an identifier in every frame but `0x06`, where it is the
//! node-list context's `genesis_hash` (§9.10.12), so
//! [`NodeRecordKind::routing_id_for`] types it per kind. A frame whose field
//! does not derive the routing id it is published at is no kind at that
//! routing id, so a `retain` PUBLISH of it is refused as for any blob that
//! names no retained kind.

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

    /// The routing id the kind's derivation yields for a frame's 32-byte
    /// `field`: for `0x06` the node-list context's `genesis_hash`
    /// (`scp:nls:`), for every other kind an identifier.
    #[must_use]
    pub fn routing_id_for(self, field: &[u8; 32]) -> [u8; 32] {
        match self {
            Self::KeyEvents => routing_id(RoutingKind::KeyEvents, &Identifier::from_bytes(*field)),
            Self::ServiceRecord => {
                routing_id(RoutingKind::ServiceRecord, &Identifier::from_bytes(*field))
            }
            Self::NodeList => node_list_routing_id(field),
            Self::KeyPackageSet => {
                derive_key_package_routing_id(&Identifier::from_bytes(*field).to_string())
            }
        }
    }
}

/// The kind whose version byte opens `blob` and whose routing derivation
/// over the frame yields `routing_id`; `None` for every other blob.
#[must_use]
pub fn classify_node_record(routing: &[u8; 32], blob: &[u8]) -> Option<NodeRecordKind> {
    let kind = NodeRecordKind::from_version(*blob.first()?)?;
    split_frame(blob, kind.version())
        .is_ok_and(|(field, _)| kind.routing_id_for(&field) == *routing)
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
        let field = [5; 32];
        for kind in KINDS {
            let blob = join_frame(kind.version(), &field, b"v");
            let own = kind.routing_id_for(&field);
            assert_eq!(classify_node_record(&own, &blob), Some(kind));
            for other in KINDS.iter().filter(|other| **other != kind) {
                let elsewhere = other.routing_id_for(&field);
                assert_eq!(
                    classify_node_record(&elsewhere, &blob),
                    None,
                    "{kind:?} at {other:?}"
                );
            }
        }
    }

    /// The `0x06` frame's field is the node-list context's `genesis_hash`:
    /// its routing id is `SHA-256("scp:nls:" ‖ genesis_hash)` over the raw
    /// bytes, Vector 49's routing id for Vector 101's `genesis_hash`
    /// (`25-test-vectors.md` §25.27), and a frame at that routing id
    /// classifies as a node list.
    #[test]
    fn node_list_frame_field_is_a_genesis_hash() -> TestResult {
        let genesis_hash: [u8; 32] =
            hex::decode("36fdc5571e7567818d59a3dec5de6ba1465f22322c24af575034b61fd04be9cd")?
                .try_into()
                .map_err(|_| "not 32 bytes")?;
        let routing: [u8; 32] =
            hex::decode("1c996aef377ab2e7e552253b4760316e00939142a5d4788a085be5ae489e2f84")?
                .try_into()
                .map_err(|_| "not 32 bytes")?;
        assert_eq!(
            NodeRecordKind::NodeList.routing_id_for(&genesis_hash),
            routing
        );
        assert_eq!(node_list_routing_id(&genesis_hash), routing);
        let blob = join_frame(NODE_LIST_FRAME_VERSION, &genesis_hash, b"v");
        assert_eq!(
            classify_node_record(&routing, &blob),
            Some(NodeRecordKind::NodeList)
        );
        Ok(())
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
