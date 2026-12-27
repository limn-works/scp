//! The release pointer to the node-list context (`09-security-model.md`
//! §9.6.4) and the bootstrap rules its constructor applies (§9.6.3 "The
//! record").
//!
//! [`NODE_LIST_POINTER`] is the one declaration of the release constant. A
//! non-empty [`NodeListPointer`] holds heap URLs that canonicalize at run
//! time, so the constant is written in its literal form, [`ReleasePointer`],
//! and [`release_pointer`] is the one conversion every reader calls: the
//! native `NodeNetwork::new` and the browser reader's production
//! constructor. A build with no pointer is a valid state (§9.6.4: "A build
//! may carry no pointer"); a literal the constructor refuses is never read
//! as absent, and [`release_pointer`] returns the refusal.
//!
//! [`check_release`] is the release gate's judgement: an SDK release carries
//! a pointer, and its literal passes the constructor. The gate's binary and
//! its fixtures call it (`scripts/check-release-pointer.sh`).

use scp_did::{DidError, NodeEntryUrlError, NodeUrl};

use super::address::{AddressRefusal, Nat64Prefixes, check_global};
use super::list::{MAX_BOOTSTRAP_NODES, MAX_NODE_URL_BYTES};

/// The release constant every first contact starts from
/// (`09-security-model.md` §9.6.4).
///
/// `None` is a build that carries no pointer. A build with no pointer fetches no node list and holds none;
/// the release gate refuses an SDK release whose constant is `None`. The
/// founding ceremony sets its value (SCP-413).
pub const NODE_LIST_POINTER: Option<ReleasePointer<'static>> = None;

/// The literal form of a release pointer: what [`NODE_LIST_POINTER`] and a
/// release-gate fixture write. [`NodeListPointer::from_release`] applies
/// the bootstrap rules to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReleasePointer<'a> {
    /// The node-list context's `genesis_hash` (`05-contexts.md` §5.16.6).
    pub genesis_hash: [u8; 32],
    /// The bootstrap URLs, each written in its §9.18.2 canonical form, in
    /// strictly ascending byte order.
    pub bootstrap: &'a [&'a str],
    /// The lowest node-list record sequence the release accepts.
    pub min_list_sequence: u64,
}

/// What [`NodeListPointer::new`] takes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeListPointerConfig {
    /// The node-list context's `genesis_hash`.
    pub genesis_hash: [u8; 32],
    /// The bootstrap nodes, in strictly ascending byte order of their
    /// canonical form.
    pub bootstrap: Vec<NodeUrl>,
    /// The lowest record sequence a party accepts, 1 or more.
    pub min_list_sequence: u64,
}

/// Why a release pointer breaks a bootstrap rule of `09-security-model.md`
/// §9.6.3 "The record", or carries a `min_list_sequence` §9.6.4 refuses.
///
/// Each variant names the URL by its index in the bootstrap set
/// and carries no URL text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum NodeListPointerError {
    /// The bootstrap set is empty; it holds 1 to `MAX_BOOTSTRAP_NODES` URLs.
    #[error("the bootstrap set is empty")]
    NoBootstrap,
    /// The bootstrap set holds more than `MAX_BOOTSTRAP_NODES` URLs.
    #[error("{count} bootstrap URLs exceed MAX_BOOTSTRAP_NODES ({MAX_BOOTSTRAP_NODES})")]
    TooManyBootstrap {
        /// The URLs the set holds.
        count: usize,
    },
    /// The literal at `index` is no node URL (`18-addressability-and-deployment.md`
    /// §18.2.1).
    #[error("bootstrap URL {index} is no node URL: {reason}")]
    NotNodeUrl {
        /// The URL's index in the bootstrap set.
        index: usize,
        /// Which node-URL rule it breaks.
        reason: NodeEntryUrlError,
    },
    /// The literal at `index` is a node URL not written in its §9.18.2
    /// canonical form.
    #[error("bootstrap URL {index} is not written in its canonical form")]
    NotCanonical {
        /// The URL's index in the bootstrap set.
        index: usize,
    },
    /// The URL at `index` is longer than `MAX_NODE_URL_BYTES`.
    #[error(
        "bootstrap URL {index} is {len} bytes, more than MAX_NODE_URL_BYTES ({MAX_NODE_URL_BYTES})"
    )]
    UrlTooLong {
        /// The URL's index in the bootstrap set.
        index: usize,
        /// Its length in bytes.
        len: usize,
    },
    /// The URL at `index` does not sort strictly after the one before it,
    /// so the set is out of order or names a URL twice.
    #[error("bootstrap URL {index} does not sort strictly after the URL before it")]
    NotAscending {
        /// The URL's index in the bootstrap set.
        index: usize,
    },
    /// The host of the URL at `index` is a name, not an address literal: a
    /// first launch would depend on DNS.
    #[error("bootstrap URL {index}'s host is not an address literal")]
    HostName {
        /// The URL's index in the bootstrap set.
        index: usize,
    },
    /// The host of the URL at `index` is a local address literal: one
    /// `check_global` refuses with no NAT64 network-specific prefix.
    #[error("bootstrap URL {index}'s host is a local address literal: {refusal}")]
    LocalAddress {
        /// The URL's index in the bootstrap set.
        index: usize,
        /// Why `check_global` refuses the address.
        refusal: AddressRefusal,
    },
    /// `min_list_sequence` is 0; the lowest is 1, the sequence of record 1.
    #[error("min_list_sequence is 0")]
    MinListSequenceZero,
}

/// Why the release gate refuses a build's pointer (`09-security-model.md`
/// §9.6.4: "An SDK release carries a pointer").
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ReleaseRefusal {
    /// The build carries no pointer.
    #[error("the build carries no NODE_LIST_POINTER")]
    Absent,
    /// The pointer's literal breaks a rule its constructor applies.
    #[error("the NODE_LIST_POINTER literal is refused: {0}")]
    Pointer(NodeListPointerError),
}

/// The pointer a release carries to the node-list context
/// (`09-security-model.md` §9.6.4).
///
/// It names the context's `genesis_hash`, the bootstrap nodes a party with
/// no list fetches from, and the lowest list sequence the release accepts.
/// It carries no operator list: the record's own `operator_set` commits to
/// `genesis_hash`. Only its constructors build one, so every pointer a
/// party reads under passed the bootstrap rules.
///
/// ```compile_fail,E0560
/// let _ = scp_protocol::node::NodeListPointerConfig {
///     genesis_hash: [0; 32],
///     bootstrap: Vec::new(),
///     min_list_sequence: 1,
///     operators: Vec::new(),
/// };
/// ```
///
/// The positive control:
///
/// ```
/// let _ = scp_protocol::node::NodeListPointerConfig {
///     genesis_hash: [0; 32],
///     bootstrap: Vec::new(),
///     min_list_sequence: 1,
/// };
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeListPointer {
    genesis_hash: [u8; 32],
    bootstrap: Vec<NodeUrl>,
    min_list_sequence: u64,
}

impl NodeListPointer {
    /// A pointer from `config`, under every bootstrap rule of
    /// `09-security-model.md` §9.6.3 "The record": 1 to
    /// `MAX_BOOTSTRAP_NODES` URLs in strictly ascending byte order, each at
    /// most `MAX_NODE_URL_BYTES` bytes, each host a public address literal
    /// (an address literal `check_global` passes with no NAT64
    /// network-specific prefix); and a `min_list_sequence` of 1 or more
    /// (§9.6.4). A [`NodeUrl`] is canonical and ends in `/scp/v1` by
    /// construction.
    ///
    /// # Errors
    ///
    /// The [`NodeListPointerError`] of the first rule `config` breaks, the
    /// count before any URL and the URLs in order.
    pub fn new(config: NodeListPointerConfig) -> Result<Self, NodeListPointerError> {
        check_bootstrap(&config, true)?;
        Ok(Self::unchecked(config))
    }

    /// A pointer from `config` under every rule [`Self::new`] applies but
    /// the two address rules, so a test reaches nodes it runs on loopback or
    /// names by host. `scripts/check-shipped-feature-graph.sh` keeps the
    /// `testing` feature out of every shipped artifact.
    ///
    /// # Errors
    ///
    /// As [`Self::new`], never [`NodeListPointerError::HostName`] or
    /// [`NodeListPointerError::LocalAddress`].
    #[cfg(any(test, feature = "testing"))]
    pub fn with_any_address(config: NodeListPointerConfig) -> Result<Self, NodeListPointerError> {
        check_bootstrap(&config, false)?;
        Ok(Self::unchecked(config))
    }

    /// The pointer `literal` writes, under [`Self::new`]'s rules and the
    /// rule that each URL is written in its canonical form.
    ///
    /// # Errors
    ///
    /// [`NodeListPointerError::NotNodeUrl`] or
    /// [`NodeListPointerError::NotCanonical`] for the first literal that is
    /// no canonical node URL, after the count; then as [`Self::new`].
    pub fn from_release(literal: &ReleasePointer<'_>) -> Result<Self, NodeListPointerError> {
        check_count(literal.bootstrap.len())?;
        let bootstrap = literal
            .bootstrap
            .iter()
            .enumerate()
            .map(|(index, text)| canonical(index, text))
            .collect::<Result<Vec<NodeUrl>, NodeListPointerError>>()?;
        Self::new(NodeListPointerConfig {
            genesis_hash: literal.genesis_hash,
            bootstrap,
            min_list_sequence: literal.min_list_sequence,
        })
    }

    fn unchecked(config: NodeListPointerConfig) -> Self {
        let NodeListPointerConfig {
            genesis_hash,
            bootstrap,
            min_list_sequence,
        } = config;
        Self {
            genesis_hash,
            bootstrap,
            min_list_sequence,
        }
    }

    /// The node-list context's `genesis_hash`.
    #[must_use]
    pub const fn genesis_hash(&self) -> &[u8; 32] {
        &self.genesis_hash
    }

    /// The bootstrap nodes, in ascending byte order: the genesis bootstrap
    /// set (§9.6.4).
    #[must_use]
    pub fn bootstrap(&self) -> &[NodeUrl] {
        &self.bootstrap
    }

    /// The lowest record sequence a party accepts.
    #[must_use]
    pub const fn min_list_sequence(&self) -> u64 {
        self.min_list_sequence
    }
}

/// The count rule: 1 to `MAX_BOOTSTRAP_NODES` URLs.
const fn check_count(count: usize) -> Result<(), NodeListPointerError> {
    if count == 0 {
        return Err(NodeListPointerError::NoBootstrap);
    }
    if count > MAX_BOOTSTRAP_NODES {
        return Err(NodeListPointerError::TooManyBootstrap { count });
    }
    Ok(())
}

/// The literal at `index` as a node URL written in its canonical form.
fn canonical(index: usize, text: &str) -> Result<NodeUrl, NodeListPointerError> {
    let url = NodeUrl::new(text).map_err(|error| match error {
        DidError::InvalidNodeUrl { reason, .. } => {
            NodeListPointerError::NotNodeUrl { index, reason }
        }
        // `NodeUrl::new` returns no other variant; any other is still no
        // canonical node URL.
        _ => NodeListPointerError::NotCanonical { index },
    })?;
    if url.as_str() == text {
        Ok(url)
    } else {
        Err(NodeListPointerError::NotCanonical { index })
    }
}

/// Every rule of [`NodeListPointer::new`], the two address rules only where
/// `addresses` holds.
fn check_bootstrap(
    config: &NodeListPointerConfig,
    addresses: bool,
) -> Result<(), NodeListPointerError> {
    check_count(config.bootstrap.len())?;
    let mut previous: Option<&str> = None;
    for (index, url) in config.bootstrap.iter().enumerate() {
        let text = url.as_str();
        if text.len() > MAX_NODE_URL_BYTES {
            return Err(NodeListPointerError::UrlTooLong {
                index,
                len: text.len(),
            });
        }
        if previous.is_some_and(|before| before >= text) {
            return Err(NodeListPointerError::NotAscending { index });
        }
        previous = Some(text);
        if addresses {
            let address = url
                .address_literal()
                .ok_or(NodeListPointerError::HostName { index })?;
            check_global(address, &Nat64Prefixes::new([]))
                .map_err(|refusal| NodeListPointerError::LocalAddress { index, refusal })?;
        }
    }
    if config.min_list_sequence == 0 {
        return Err(NodeListPointerError::MinListSequenceZero);
    }
    Ok(())
}

/// The release gate's judgement of `pointer` (`09-security-model.md`
/// §9.6.4): an SDK release carries a pointer, and its literal passes the
/// constructor.
///
/// # Errors
///
/// [`ReleaseRefusal::Absent`] for `None`, and [`ReleaseRefusal::Pointer`]
/// with the constructor's refusal.
pub fn check_release(
    pointer: Option<&ReleasePointer<'_>>,
) -> Result<NodeListPointer, ReleaseRefusal> {
    let literal = pointer.ok_or(ReleaseRefusal::Absent)?;
    NodeListPointer::from_release(literal).map_err(ReleaseRefusal::Pointer)
}

/// This build's pointer: [`NODE_LIST_POINTER`] converted under the
/// constructor, or `None` for a build that carries no pointer. Every
/// production reader takes its pointer here and from no caller.
///
/// # Errors
///
/// The [`NodeListPointerError`] of a literal the constructor refuses; such
/// a build builds no reader, and its SDK refuses to start with
/// `SCP-IDENT-1137` (§9.6.4).
pub fn release_pointer() -> Result<Option<NodeListPointer>, NodeListPointerError> {
    match check_release(NODE_LIST_POINTER.as_ref()) {
        Ok(pointer) => Ok(Some(pointer)),
        Err(ReleaseRefusal::Absent) => Ok(None),
        Err(ReleaseRefusal::Pointer(error)) => Err(error),
    }
}

#[cfg(test)]
mod tests;
