//! The `NodeAddress`: where the members of a context reach its running
//! context.
//!
//! Sources: `09-security-model.md` §9.5.2 **`NodeAddress`**; `05-contexts.md`
//! §5.16.5 "Address record", whose `route_field` is a `NodeAddress`.
//!
//! A `NodeAddress` encodes as two §9.5.1 fields:
//!
//! ```text
//! BE32(len(url)) ‖ url ‖ BE32(len(body)) ‖ body
//! body = bridge_target (32) ‖ wrapping_key (33)   when bridge is present
//! body = SHA-256(0x00)                             when bridge is absent
//! ```
//!
//! The decode rules of §9.5.2 give every valid address one encoding: a
//! canonical URL, a 65-byte or sentinel body, a target other than the
//! sentinel, a wrapping key on P-256, and `wss` beside a bridge.

use scp_crypto::p256::{COMPRESSED_POINT_LEN, P256PublicKey};
use scp_did::{BridgeEndpoint, BridgeTarget, DidError, NodeEntryUrlError, NodeUrl};

use crate::bytes::Reader;
use crate::crypto::canonical::{
    ABSENT_SENTINEL, CanonicalError, CanonicalField, canonical_hash_bytes,
};

/// The length of a present `bridge` body: `bridge_target` (32) and
/// `wrapping_key` (33).
pub const NODE_BRIDGE_LEN: usize = 65;

/// The bridge through which peers reach a node that has no URL of its own
/// (`10-infrastructure-and-self-hosting.md` §10.12.4).
///
/// Each field is a checked type, so a value holds a target other than the
/// sentinel and a wrapping key on P-256.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeBridge {
    /// The identity routing ID the node registered at the bridge node the
    /// address's URL names.
    pub bridge_target: BridgeTarget,
    /// The stable wrapping key (§9.16) of the operator's device that runs the
    /// node. A party checks it against the operator's key state at each use
    /// (§9.5.2 "A party checks `wrapping_key` at each use"); this type checks
    /// only that it is a point.
    pub wrapping_key: P256PublicKey,
}

impl NodeBridge {
    /// The 65 body bytes: `bridge_target ‖ wrapping_key`.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; NODE_BRIDGE_LEN] {
        let mut out = [0u8; NODE_BRIDGE_LEN];
        out[..32].copy_from_slice(&self.bridge_target.to_bytes());
        out[32..].copy_from_slice(&self.wrapping_key.to_compressed());
        out
    }
}

/// Where the members of a context reach its running context (§9.5.2
/// **`NodeAddress`**).
///
/// [`Self::direct`], [`Self::bridged`] and [`Self::from_bytes`] are the
/// constructors, so a value with a bridge always has a `wss` URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeAddress {
    url: NodeUrl,
    bridge: Option<NodeBridge>,
}

/// Why bytes are not a `NodeAddress`.
///
/// No variant carries text or bytes from the input, so an error never echoes
/// what a peer sent.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NodeAddressError {
    /// The bytes end before the encoding does.
    #[error("node address bytes end early")]
    Truncated,
    /// Bytes follow the encoding's last field.
    #[error("node address carries {0} bytes after its last field")]
    TrailingBytes(usize),
    /// `url` is not UTF-8.
    #[error("node address url is not UTF-8")]
    UrlNotUtf8,
    /// `url` has no canonical form ending in `/scp/v1`; the reason, where the
    /// URL check named one.
    #[error("node address url is not a node URL: {0:?}")]
    BadUrl(Option<NodeEntryUrlError>),
    /// `url` is a node URL but not in its canonical spelling.
    #[error("node address url is not in canonical form")]
    UrlNotCanonical,
    /// The `bridge` length is neither 65 nor 32.
    #[error("node address bridge is {0} bytes, expected 65 or 32")]
    BridgeLength(u32),
    /// A 32-byte `bridge` body that is not `SHA-256(0x00)`.
    #[error("node address absent bridge is not SHA-256(0x00)")]
    AbsentBridgeNotSentinel,
    /// A present bridge's `bridge_target` is `SHA-256(0x00)`.
    #[error("node address bridge_target is the absent sentinel")]
    SentinelBridgeTarget,
    /// A present bridge's `wrapping_key` is not a compressed SEC1 point on
    /// P-256 (§9.5 point validation).
    #[error("node address wrapping_key is not a compressed point on P-256")]
    WrappingKey,
    /// A bridge beside a `ws` URL; a node behind a bridge is reached over TLS.
    #[error("node address bridge needs a wss url")]
    PlaintextBridge,
    /// The encoding could not be length-prefixed.
    #[error("node address encoding: {0}")]
    Encoding(#[from] CanonicalError),
}

/// Decodes 33 bytes as a compressed SEC1 point on P-256, refusing the
/// uncompressed tag `from_sec1` would accept at another length.
fn compressed_point(bytes: &[u8; COMPRESSED_POINT_LEN]) -> Option<P256PublicKey> {
    match bytes[0] {
        0x02 | 0x03 => P256PublicKey::from_sec1(bytes).ok(),
        _ => None,
    }
}

fn node_url(url: &str) -> Result<NodeUrl, NodeAddressError> {
    NodeUrl::new(url).map_err(|e| match e {
        DidError::InvalidNodeUrl { reason, .. } => NodeAddressError::BadUrl(Some(reason)),
        _ => NodeAddressError::BadUrl(None),
    })
}

impl NodeAddress {
    /// A node reached at its own URL.
    #[must_use]
    pub const fn direct(url: NodeUrl) -> Self {
        Self { url, bridge: None }
    }

    /// A node reached through the bridge node at `url`.
    #[must_use]
    pub fn bridged(url: BridgeEndpoint, bridge: NodeBridge) -> Self {
        Self {
            url: url.into_endpoint(),
            bridge: Some(bridge),
        }
    }

    /// The canonical URL a member dials: the node's own, or the bridge
    /// node's when [`Self::bridge`] is present.
    #[must_use]
    pub const fn url(&self) -> &NodeUrl {
        &self.url
    }

    /// The bridge, present only for a node reached through one.
    #[must_use]
    pub const fn bridge(&self) -> Option<&NodeBridge> {
        self.bridge.as_ref()
    }

    /// The §9.5.1 encoding: `BE32(len(url)) ‖ url ‖ BE32(len(body)) ‖ body`.
    ///
    /// # Errors
    ///
    /// [`NodeAddressError::Encoding`] when `url` exceeds a BE32 length.
    pub fn to_bytes(&self) -> Result<Vec<u8>, NodeAddressError> {
        let body = self.bridge.as_ref().map(NodeBridge::to_bytes);
        let body: &[u8] = body.as_ref().map_or(&ABSENT_SENTINEL, |b| b.as_slice());
        Ok(canonical_hash_bytes(
            b"",
            &[
                CanonicalField::VarBytes(self.url.as_str().as_bytes()),
                CanonicalField::VarBytes(body),
            ],
        )?)
    }

    /// Reads one address from the cursor by the §9.5.2 decode rules.
    fn read(reader: &mut Reader<'_>) -> Result<Self, NodeAddressError> {
        let url_bytes = reader.var().ok_or(NodeAddressError::Truncated)?;
        let url_str = std::str::from_utf8(url_bytes).map_err(|_| NodeAddressError::UrlNotUtf8)?;
        let url = match node_url(url_str) {
            Ok(url) => url,
            // §9.5.2 refuses a `bridge` beside a `ws` URL whatever host it
            // names, so a `ws` host name beside a present bridge reports that
            // reason, not the address-literal rule `NodeUrl::new` runs first.
            Err(NodeAddressError::BadUrl(Some(NodeEntryUrlError::PlaintextHostName)))
                if reader
                    .array::<4>()
                    .and_then(|len| usize::try_from(u32::from_be_bytes(len)).ok())
                    == Some(NODE_BRIDGE_LEN) =>
            {
                return Err(NodeAddressError::PlaintextBridge);
            }
            Err(refusal) => return Err(refusal),
        };
        if url.as_str() != url_str {
            return Err(NodeAddressError::UrlNotCanonical);
        }
        let len = u32::from_be_bytes(reader.array::<4>().ok_or(NodeAddressError::Truncated)?);
        match usize::try_from(len) {
            Ok(NODE_BRIDGE_LEN) => {
                let target = reader.array().ok_or(NodeAddressError::Truncated)?;
                let bridge_target = BridgeTarget::new(target)
                    .map_err(|_| NodeAddressError::SentinelBridgeTarget)?;
                let key = reader.array().ok_or(NodeAddressError::Truncated)?;
                let wrapping_key = compressed_point(&key).ok_or(NodeAddressError::WrappingKey)?;
                let url = BridgeEndpoint::new(url.as_str()).map_err(|e| match e {
                    DidError::InvalidNodeUrl {
                        reason: NodeEntryUrlError::PlaintextBridge,
                        ..
                    } => NodeAddressError::PlaintextBridge,
                    _ => NodeAddressError::BadUrl(None),
                })?;
                Ok(Self::bridged(
                    url,
                    NodeBridge {
                        bridge_target,
                        wrapping_key,
                    },
                ))
            }
            Ok(32) => {
                let body: [u8; 32] = reader.array().ok_or(NodeAddressError::Truncated)?;
                if body != ABSENT_SENTINEL {
                    return Err(NodeAddressError::AbsentBridgeNotSentinel);
                }
                Ok(Self::direct(url))
            }
            _ => Err(NodeAddressError::BridgeLength(len)),
        }
    }

    /// Decodes exactly one address.
    ///
    /// # Errors
    ///
    /// The [`NodeAddressError`] of the first §9.5.2 decode rule the bytes
    /// break, or [`NodeAddressError::TrailingBytes`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, NodeAddressError> {
        let mut reader = Reader::new(bytes);
        let address = Self::read(&mut reader)?;
        match reader.remaining() {
            0 => Ok(address),
            n => Err(NodeAddressError::TrailingBytes(n)),
        }
    }
}
#[cfg(test)]
mod tests {
    use sha2::{Digest, Sha256};

    use super::*;
    use crate::test_kel::{TestResult, key};

    fn direct() -> TestResult<NodeAddress> {
        Ok(NodeAddress::direct(NodeUrl::new(
            "wss://context-node.example.com/scp/v1",
        )?))
    }

    fn bridged() -> TestResult<NodeAddress> {
        Ok(NodeAddress::bridged(
            BridgeEndpoint::new("wss://bridge.example.com/scp/v1")?,
            NodeBridge {
                bridge_target: BridgeTarget::new([0x55; 32])?,
                wrapping_key: key(7).public_key(),
            },
        ))
    }

    #[test]
    fn a_direct_address_round_trips_with_the_sentinel_body() -> TestResult {
        let node = direct()?;
        let bytes = node.to_bytes()?;
        let url = b"wss://context-node.example.com/scp/v1";
        let mut expected = u32::try_from(url.len())?.to_be_bytes().to_vec();
        expected.extend_from_slice(url);
        expected.extend_from_slice(&32u32.to_be_bytes());
        expected.extend_from_slice(&Sha256::digest([0u8]));
        assert_eq!(bytes, expected);
        assert_eq!(NodeAddress::from_bytes(&bytes)?, node);
        Ok(())
    }

    #[test]
    fn node_address_round_trip_65() -> TestResult {
        let node = bridged()?;
        let bytes = node.to_bytes()?;
        let url = b"wss://bridge.example.com/scp/v1";
        let body_at = 4 + url.len();
        assert_eq!(&bytes[body_at..body_at + 4], &65u32.to_be_bytes());
        assert_eq!(bytes.len(), body_at + 4 + 65);
        assert_eq!(&bytes[body_at + 4..body_at + 36], &[0x55; 32]);
        assert_eq!(&bytes[body_at + 36..], &key(7).public_key().to_compressed());
        assert_eq!(NodeAddress::from_bytes(&bytes)?, node);
        Ok(())
    }

    /// The body that carried `via` before it (32 bytes ahead of the target)
    /// is 97 bytes, a length §9.5.2 names for no body.
    #[test]
    fn node_address_rejects_97_byte_bridge() -> TestResult {
        let url = b"wss://bridge.example.com/scp/v1";
        let mut body = vec![0x44; 32];
        body.extend_from_slice(&[0x55; 32]);
        body.extend_from_slice(&key(7).public_key().to_compressed());
        assert_eq!(body.len(), 97);
        let mut bytes = u32::try_from(url.len())?.to_be_bytes().to_vec();
        bytes.extend_from_slice(url);
        bytes.extend_from_slice(&u32::try_from(body.len())?.to_be_bytes());
        bytes.extend_from_slice(&body);
        assert_eq!(
            NodeAddress::from_bytes(&bytes),
            Err(NodeAddressError::BridgeLength(97))
        );
        Ok(())
    }

    #[test]
    fn decode_refuses_each_broken_rule() -> TestResult {
        let encode = |url: &[u8], body: &[u8]| {
            let mut out = u32::try_from(url.len()).unwrap_or(0).to_be_bytes().to_vec();
            out.extend_from_slice(url);
            out.extend_from_slice(&u32::try_from(body.len()).unwrap_or(0).to_be_bytes());
            out.extend_from_slice(body);
            out
        };
        let good_body = bridged()?
            .bridge()
            .map(NodeBridge::to_bytes)
            .ok_or("bridge")?;

        // A non-canonical spelling of a valid URL.
        assert_eq!(
            NodeAddress::from_bytes(&encode(b"WSS://Bridge.example.com/scp/v1", &good_body)),
            Err(NodeAddressError::UrlNotCanonical)
        );
        // A URL whose path does not end in /scp/v1.
        assert!(matches!(
            NodeAddress::from_bytes(&encode(b"wss://bridge.example.com/x", &ABSENT_SENTINEL)),
            Err(NodeAddressError::BadUrl(_))
        ));
        assert_eq!(
            NodeAddress::from_bytes(&encode(&[0xff, 0xfe], &ABSENT_SENTINEL)),
            Err(NodeAddressError::UrlNotUtf8)
        );
        // A bridge beside a ws URL, whatever host it names: an address
        // literal, which a direct address may carry and a bridge may not, and
        // a host name, which neither may carry.
        for url in [
            &b"ws://192.0.2.7/scp/v1"[..],
            b"ws://bridge.example.com/scp/v1",
        ] {
            assert_eq!(
                NodeAddress::from_bytes(&encode(url, &good_body)),
                Err(NodeAddressError::PlaintextBridge),
                "{}",
                String::from_utf8_lossy(url)
            );
        }
        // Without a bridge, a ws host name keeps the URL's own reason.
        assert_eq!(
            NodeAddress::from_bytes(&encode(b"ws://node.example.com/scp/v1", &ABSENT_SENTINEL)),
            Err(NodeAddressError::BadUrl(Some(
                NodeEntryUrlError::PlaintextHostName
            )))
        );
        let url = b"wss://bridge.example.com/scp/v1";
        // A body of another length.
        assert_eq!(
            NodeAddress::from_bytes(&encode(url, &good_body[..64])),
            Err(NodeAddressError::BridgeLength(64))
        );
        // A 32-byte body other than the sentinel.
        assert_eq!(
            NodeAddress::from_bytes(&encode(url, &[0u8; 32])),
            Err(NodeAddressError::AbsentBridgeNotSentinel)
        );
        // The sentinel as a present target.
        let mut body = good_body;
        body[..32].copy_from_slice(&ABSENT_SENTINEL);
        assert_eq!(
            NodeAddress::from_bytes(&encode(url, &body)),
            Err(NodeAddressError::SentinelBridgeTarget)
        );
        // A wrapping key with the uncompressed tag.
        let mut body = good_body;
        body[32] = 0x04;
        assert!(matches!(
            NodeAddress::from_bytes(&encode(url, &body)),
            Err(NodeAddressError::WrappingKey)
        ));
        // Truncation and trailing bytes.
        let full = encode(url, &good_body);
        assert_eq!(
            NodeAddress::from_bytes(&full[..full.len() - 1]),
            Err(NodeAddressError::Truncated)
        );
        let mut long = full;
        long.push(0);
        assert_eq!(
            NodeAddress::from_bytes(&long),
            Err(NodeAddressError::TrailingBytes(1))
        );
        Ok(())
    }
}
