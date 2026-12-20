//! The node identifier (`09-security-model.md` §9.7.4.2 definitions, "A
//! node"; §9.18.2 `"SCP-NODE-URL-ID-V1:"`; `03-identity.md` §3.10.10).
//!
//! A node holds no key, so its identifier is derived from its canonical URL
//! alone: `NodeId = SHA-256("SCP-NODE-URL-ID-V1:" ‖ canonical URL)`, the
//! UTF-8 bytes of the URL [`NodeUrl`] holds. Every party derives it from the
//! URL, so no field carries it beside the URL it derives from.
//!
//! A `NodeId` and an [`Identifier`](crate::Identifier) are both 32 bytes.
//! They are two types with no conversion between them, so the compiler keeps
//! one from standing in for the other.

use std::fmt;

use sha2::{Digest, Sha256};

use crate::NodeUrl;

/// Prefixes a canonical node URL in its `NodeId` (§9.18.2). An
/// id-derivation domain, not a §9.5.1 signature-preimage separator.
const NODE_URL_ID_SEPARATOR: &[u8] = b"SCP-NODE-URL-ID-V1:";

/// The 32-byte identifier of one node (`09-security-model.md` §9.7.4.2
/// definitions). [`NodeId::of`] is its one constructor. `Debug` and
/// `Display` write lowercase hexadecimal.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NodeId([u8; 32]);

impl NodeId {
    /// `SHA-256("SCP-NODE-URL-ID-V1:" ‖ url)` over the canonical URL's UTF-8
    /// bytes. The URL follows the separator raw: it is the preimage's last
    /// input, so its end is the preimage's end.
    #[must_use]
    pub fn of(url: &NodeUrl) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(NODE_URL_ID_SEPARATOR);
        hasher.update(url.as_str().as_bytes());
        Self(hasher.finalize().into())
    }

    /// The 32 raw bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Display for NodeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hex::encode(self.0))
    }
}

impl fmt::Debug for NodeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "NodeId({self})")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    /// The known answer for one canonical URL, computed independently as
    /// `SHA-256("SCP-NODE-URL-ID-V1:wss://node-a.example.com/scp/v1")`.
    #[test]
    fn node_id_from_url_known_answer() -> TestResult {
        let url = NodeUrl::new("wss://node-a.example.com/scp/v1")?;
        assert_eq!(
            NodeId::of(&url).to_string(),
            "109bc99a75a11e983b7697077004e7077f5f17755b1aa3921e23b0e20c361407"
        );
        Ok(())
    }

    /// Two spellings of one node's URL canonicalize to one URL and so name
    /// one node; another URL names another.
    #[test]
    fn node_id_reads_the_canonical_url() -> TestResult {
        let canonical = NodeId::of(&NodeUrl::new("wss://node-a.example.com/scp/v1")?);
        let spelled = NodeId::of(&NodeUrl::new("WSS://Node-A.example.com:443/scp/v1/")?);
        let other = NodeId::of(&NodeUrl::new("wss://node-b.example.com/scp/v1")?);
        assert_eq!(canonical, spelled);
        assert_ne!(canonical, other);
        assert_eq!(
            format!("{canonical:?}"),
            format!("NodeId({})", hex::encode(canonical.as_bytes()))
        );
        Ok(())
    }
}
