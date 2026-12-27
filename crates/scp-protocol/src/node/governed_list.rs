//! The node list in force (`09-security-model.md` §9.6.3).
//!
//! It is the genesis `ContextParams` member `node_list` and the
//! governance-state field it starts (`05-contexts.md` §5.12.3.5, §5.13.3
//! "Governance state"; §9.6.3 "The record", "The list and its change").
//!
//! [`NodeList::new`] is the one check of the URL rules of §9.6.3 "The
//! record": each entry and each bootstrap URL is a node URL in its §9.18.2
//! canonical form whose path ends in `/scp/v1`, at most
//! [`MAX_NODE_URL_BYTES`] long; an entry's host is no local address literal,
//! and a bootstrap URL's host is a public address literal; each list is in
//! strictly ascending byte order; the entries number from
//! `FIRST_CONTACT_FLOOR` to [`MAX_NODE_LIST_ENTRIES`] and the bootstrap URLs
//! from 1 to [`MAX_BOOTSTRAP_NODES`].
//!
//! The address-literal judgement is [`check_global`] with no NAT64
//! network-specific prefix (§9.6.3, "public address literal"), so this module
//! holds no address range of its own.
//!
//! The JSON form is `{"bootstrap":[…],"entries":[…]}`, each array of URL
//! strings, and its deserializer runs [`NodeList::new`], so no reader holds a
//! list that breaks a rule.

use scp_did::{DidError, NodeUrl};
use scp_kel::constants::FIRST_CONTACT_FLOOR;
use serde::{Deserialize, Serialize};

use std::net::IpAddr;

use super::address::{AddressRefusal, Nat64Prefixes, check_global, judged_address};

/// `MAX_NODE_URL_BYTES` (`09-security-model.md` §9.18.17): the longest
/// node-list entry or bootstrap URL, in bytes.
pub const MAX_NODE_URL_BYTES: usize = 128;

/// `MAX_NODE_LIST_ENTRIES` (`09-security-model.md` §9.18.17): the most
/// entries of a node list.
pub const MAX_NODE_LIST_ENTRIES: usize = 16;

/// `MAX_BOOTSTRAP_NODES` (`09-security-model.md` §9.18.17): the most
/// bootstrap URLs of a node list.
pub const MAX_BOOTSTRAP_NODES: usize = 15;

/// Which of a node list's two URL lists a rule refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeListPart {
    /// `entries`.
    Entries,
    /// `bootstrap`.
    Bootstrap,
}

/// The rule of `09-security-model.md` §9.6.3 "The record" a node list
/// breaks. Each variant names the list and the URL's position.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NodeListRuleError {
    /// The list holds a count of URLs outside its bounds: `entries` from
    /// `FIRST_CONTACT_FLOOR` to [`MAX_NODE_LIST_ENTRIES`], `bootstrap` from 1
    /// to [`MAX_BOOTSTRAP_NODES`].
    #[error("{part:?} holds {count} URLs, outside {min} to {max}")]
    Count {
        /// The list.
        part: NodeListPart,
        /// The URLs it holds.
        count: usize,
        /// The fewest it may hold.
        min: usize,
        /// The most it may hold.
        max: usize,
    },
    /// A URL is longer than [`MAX_NODE_URL_BYTES`].
    #[error("{part:?} URL {index} is {len} bytes, above {MAX_NODE_URL_BYTES}")]
    TooLong {
        /// The list.
        part: NodeListPart,
        /// The URL's position.
        index: usize,
        /// The URL's length in bytes.
        len: usize,
    },
    /// A URL is not a node URL (`18-addressability-and-deployment.md`
    /// §18.2.1): it has no §9.18.2 canonical form, its path does not end in
    /// `/scp/v1`, or it is a `ws` URL whose host is a name.
    #[error("{part:?} URL {index} is not a node URL: {source}")]
    NotNodeUrl {
        /// The list.
        part: NodeListPart,
        /// The URL's position.
        index: usize,
        /// The node URL rule's refusal.
        #[source]
        source: DidError,
    },
    /// A URL is a node URL that is not written in its §9.18.2 canonical
    /// form.
    #[error("{part:?} URL {index} is not written in its canonical form")]
    NotCanonical {
        /// The list.
        part: NodeListPart,
        /// The URL's position.
        index: usize,
    },
    /// An entry's host is a local address literal: one [`check_global`]
    /// refuses.
    #[error("entry {index} names a local address literal: {refusal}")]
    LocalEntry {
        /// The entry's position.
        index: usize,
        /// Why [`check_global`] refused the address.
        refusal: AddressRefusal,
    },
    /// A bootstrap URL's host is a name, not an address literal.
    #[error("bootstrap URL {index} names a host name, not an address literal")]
    BootstrapHostName {
        /// The URL's position.
        index: usize,
    },
    /// A bootstrap URL's host is a local address literal: one
    /// [`check_global`] refuses.
    #[error("bootstrap URL {index} names a local address literal: {refusal}")]
    LocalBootstrap {
        /// The URL's position.
        index: usize,
        /// Why [`check_global`] refused the address.
        refusal: AddressRefusal,
    },
    /// The list names one URL twice.
    #[error("{part:?} names a URL twice")]
    Repeated {
        /// The list.
        part: NodeListPart,
    },
    /// The list holds a URL out of ascending byte order.
    #[error("{part:?} lists a URL out of ascending byte order")]
    Order {
        /// The list.
        part: NodeListPart,
    },
    /// A URL names the node an earlier URL of the list names: the same
    /// port, the same path, and one host name or two address literals that
    /// [`judged_address`] judges as one address.
    #[error("{part:?} URL {index} names the node of URL {earlier}")]
    SameNode {
        /// The list.
        part: NodeListPart,
        /// The earlier URL's position.
        earlier: usize,
        /// The URL's position.
        index: usize,
    },
}

/// A node list, `{entries, bootstrap}`, that keeps every rule of
/// `09-security-model.md` §9.6.3 "The record".
///
/// [`Self::new`] is the only constructor, and the deserializer calls it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct NodeList {
    entries: Vec<NodeUrl>,
    bootstrap: Vec<NodeUrl>,
}

impl NodeList {
    /// Checks `entries` and `bootstrap` under §9.6.3 "The record": first the
    /// two counts, then each entry and its order, then each bootstrap URL
    /// and its order.
    ///
    /// # Errors
    ///
    /// The [`NodeListRuleError`] of the first rule a URL or a count breaks.
    pub fn new<S: AsRef<str>>(entries: &[S], bootstrap: &[S]) -> Result<Self, NodeListRuleError> {
        check_count(
            NodeListPart::Entries,
            entries.len(),
            FIRST_CONTACT_FLOOR as usize,
            MAX_NODE_LIST_ENTRIES,
        )?;
        check_count(
            NodeListPart::Bootstrap,
            bootstrap.len(),
            1,
            MAX_BOOTSTRAP_NODES,
        )?;
        Ok(Self {
            entries: urls(NodeListPart::Entries, entries)?,
            bootstrap: urls(NodeListPart::Bootstrap, bootstrap)?,
        })
    }

    /// The entries, in ascending byte order.
    #[must_use]
    pub fn entries(&self) -> &[NodeUrl] {
        &self.entries
    }

    /// The bootstrap URLs, in ascending byte order.
    #[must_use]
    pub fn bootstrap(&self) -> &[NodeUrl] {
        &self.bootstrap
    }
}

/// Refuses a count outside `min` to `max`.
const fn check_count(
    part: NodeListPart,
    count: usize,
    min: usize,
    max: usize,
) -> Result<(), NodeListRuleError> {
    if count < min || count > max {
        return Err(NodeListRuleError::Count {
            part,
            count,
            min,
            max,
        });
    }
    Ok(())
}

/// Each of `texts` as a [`NodeUrl`] under the rules `part`'s URLs keep, in
/// strictly ascending byte order, no two naming one node.
fn urls<S: AsRef<str>>(part: NodeListPart, texts: &[S]) -> Result<Vec<NodeUrl>, NodeListRuleError> {
    let mut out: Vec<NodeUrl> = Vec::with_capacity(texts.len());
    let mut nodes: Vec<NodeKey> = Vec::with_capacity(texts.len());
    for (index, text) in texts.iter().enumerate() {
        let url = node_url(part, index, text.as_ref())?;
        if let Some(previous) = out.last() {
            match previous.as_str().as_bytes().cmp(url.as_str().as_bytes()) {
                std::cmp::Ordering::Less => {}
                std::cmp::Ordering::Equal => return Err(NodeListRuleError::Repeated { part }),
                std::cmp::Ordering::Greater => return Err(NodeListRuleError::Order { part }),
            }
        }
        let key = NodeKey::of(&url);
        // A list holds at most `MAX_NODE_LIST_ENTRIES` URLs, so the scan is
        // at most 120 comparisons.
        if let Some(earlier) = nodes.iter().position(|node| *node == key) {
            return Err(NodeListRuleError::SameNode {
                part,
                earlier,
                index,
            });
        }
        nodes.push(key);
        out.push(url);
    }
    Ok(out)
}

/// The node a URL names (§9.6.3 "The record"): its host, the address
/// [`judged_address`] judges for an address literal and the host name
/// otherwise, its port, and its path.
#[derive(PartialEq, Eq)]
struct NodeKey {
    host: NodeHost,
    port: u16,
    path: String,
}

/// A [`NodeKey`]'s host.
#[derive(PartialEq, Eq)]
enum NodeHost {
    Address(IpAddr),
    Name(String),
}

impl NodeKey {
    fn of(url: &NodeUrl) -> Self {
        let host = url.address_literal().map_or_else(
            || NodeHost::Name(url.host().to_owned()),
            |ip| NodeHost::Address(judged_address(ip, &Nat64Prefixes::new([]))),
        );
        Self {
            host,
            port: url.port(),
            path: url.path().to_owned(),
        }
    }
}

/// `text` as a node URL written in its canonical form, at most
/// [`MAX_NODE_URL_BYTES`] long, whose host `part`'s rule admits.
fn node_url(part: NodeListPart, index: usize, text: &str) -> Result<NodeUrl, NodeListRuleError> {
    if text.len() > MAX_NODE_URL_BYTES {
        return Err(NodeListRuleError::TooLong {
            part,
            index,
            len: text.len(),
        });
    }
    let url = NodeUrl::new(text).map_err(|source| NodeListRuleError::NotNodeUrl {
        part,
        index,
        source,
    })?;
    if url.as_str() != text {
        return Err(NodeListRuleError::NotCanonical { part, index });
    }
    // §9.6.3 "public address literal": `check_global` with no NAT64
    // network-specific prefix, as a client judges an address it dials.
    let no_nat64 = Nat64Prefixes::new([]);
    match (part, url.address_literal()) {
        (NodeListPart::Entries, None) => {}
        (NodeListPart::Entries, Some(ip)) => check_global(ip, &no_nat64)
            .map_err(|refusal| NodeListRuleError::LocalEntry { index, refusal })?,
        (NodeListPart::Bootstrap, None) => {
            return Err(NodeListRuleError::BootstrapHostName { index });
        }
        (NodeListPart::Bootstrap, Some(ip)) => check_global(ip, &no_nat64)
            .map_err(|refusal| NodeListRuleError::LocalBootstrap { index, refusal })?,
    }
    Ok(url)
}

/// The JSON form of a [`NodeList`]: its two arrays of URL strings, with the
/// members in the order RFC 8785 writes them.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct NodeListForm<T> {
    bootstrap: Vec<T>,
    entries: Vec<T>,
}

impl Serialize for NodeList {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        NodeListForm {
            bootstrap: self.bootstrap.iter().map(NodeUrl::as_str).collect(),
            entries: self.entries.iter().map(NodeUrl::as_str).collect(),
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for NodeList {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let form = NodeListForm::<String>::deserialize(deserializer)?;
        Self::new(&form.entries, &form.bootstrap).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests;
