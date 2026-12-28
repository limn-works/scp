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
//! The bootstrap rules are the node list's own: the constructor checks the
//! set with [`super::governed_list::bootstrap_urls`], the check
//! [`super::governed_list::NodeList::new`] applies to a list's `bootstrap`,
//! and adds only §9.6.4's `min_list_sequence` rule.
//!
//! [`check_release`] is the release gate's judgement: an SDK release carries
//! a pointer, and its literal passes the constructor. The gate test in
//! `tests/release_pointer.rs` and its fixtures call it
//! (`scripts/check-release-pointer.sh`).

use scp_did::NodeUrl;

use super::governed_list::{NodeListRuleError, bootstrap_urls};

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
/// Each bootstrap refusal is the node list's own [`NodeListRuleError`],
/// which names the URL by its index in the bootstrap set.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NodeListPointerError {
    /// The bootstrap set breaks a bootstrap rule of §9.6.3 "The record".
    #[error("the bootstrap set breaks a node-list rule: {0}")]
    Bootstrap(NodeListRuleError),
    /// `min_list_sequence` is 0; the lowest is 1, the sequence of record 1.
    #[error("min_list_sequence is 0")]
    MinListSequenceZero,
}

/// Why the release gate refuses a build's pointer (`09-security-model.md`
/// §9.6.4: "An SDK release carries a pointer").
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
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
/// party reads under passed the bootstrap rules. Outside this crate a
/// production build gets one only from [`release_pointer`], so no caller
/// there reads under a pointer it chose: the constructors that take a
/// caller's config compile only for tests, and the conversion of a literal
/// is private to this crate.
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
    /// `09-security-model.md` §9.6.3 "The record", which
    /// [`bootstrap_urls`] applies: 1 to `MAX_BOOTSTRAP_NODES` URLs in
    /// strictly ascending byte order, no two naming one node, each at most
    /// `MAX_NODE_URL_BYTES` bytes, each host a public address literal; and a
    /// `min_list_sequence` of 1 or more (§9.6.4).
    ///
    /// # Errors
    ///
    /// The [`NodeListPointerError`] of the first rule `config` breaks: the
    /// bootstrap rules first, then `min_list_sequence`.
    #[cfg(any(test, feature = "testing"))]
    pub fn new(config: NodeListPointerConfig) -> Result<Self, NodeListPointerError> {
        let NodeListPointerConfig {
            genesis_hash,
            bootstrap,
            min_list_sequence,
        } = config;
        // The rules refuse a URL not written in its canonical form, so the
        // set they pass is `bootstrap` itself.
        let texts: Vec<&str> = bootstrap.iter().map(NodeUrl::as_str).collect();
        bootstrap_urls(&texts).map_err(NodeListPointerError::Bootstrap)?;
        Self::checked(genesis_hash, bootstrap, min_list_sequence)
    }

    /// A pointer from `config` under every rule [`Self::new`] applies but
    /// the two address rules, so a test reaches nodes it runs on loopback or
    /// names by host. `scripts/check-shipped-feature-graph.sh` keeps the
    /// `testing` feature out of every shipped artifact.
    ///
    /// # Errors
    ///
    /// As [`Self::new`], never with [`NodeListRuleError::BootstrapHostName`]
    /// or [`NodeListRuleError::LocalBootstrap`].
    #[cfg(any(test, feature = "testing"))]
    pub fn with_any_address(config: NodeListPointerConfig) -> Result<Self, NodeListPointerError> {
        let NodeListPointerConfig {
            genesis_hash,
            bootstrap,
            min_list_sequence,
        } = config;
        let texts: Vec<&str> = bootstrap.iter().map(NodeUrl::as_str).collect();
        super::governed_list::bootstrap_urls_any_address(&texts)
            .map_err(NodeListPointerError::Bootstrap)?;
        Self::checked(genesis_hash, bootstrap, min_list_sequence)
    }

    /// The pointer `literal` writes, under the rules `new` applies, each URL
    /// written in its canonical form.
    ///
    /// # Errors
    ///
    /// The [`NodeListPointerError`] of the first rule `literal` breaks; a
    /// literal that is no node URL, or not written in its canonical form, is
    /// refused with the node list's [`NodeListRuleError::NotNodeUrl`] or
    /// [`NodeListRuleError::NotCanonical`].
    pub(crate) fn from_release(literal: &ReleasePointer<'_>) -> Result<Self, NodeListPointerError> {
        let bootstrap =
            bootstrap_urls(literal.bootstrap).map_err(NodeListPointerError::Bootstrap)?;
        Self::checked(literal.genesis_hash, bootstrap, literal.min_list_sequence)
    }

    /// The pointer over a bootstrap set the rules passed, under §9.6.4's
    /// `min_list_sequence` rule.
    fn checked(
        genesis_hash: [u8; 32],
        bootstrap: Vec<NodeUrl>,
        min_list_sequence: u64,
    ) -> Result<Self, NodeListPointerError> {
        if min_list_sequence == 0 {
            return Err(NodeListPointerError::MinListSequenceZero);
        }
        Ok(Self {
            genesis_hash,
            bootstrap,
            min_list_sequence,
        })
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

/// The release gate's judgement of `pointer` (`09-security-model.md`
/// §9.6.4): an SDK release carries a pointer, and its literal passes the
/// constructor.
///
/// It returns the verdict alone, so no caller gets a pointer from a
/// literal it wrote.
///
/// # Errors
///
/// [`ReleaseRefusal::Absent`] for `None`, and [`ReleaseRefusal::Pointer`]
/// with the constructor's refusal.
pub fn check_release(pointer: Option<&ReleasePointer<'_>>) -> Result<(), ReleaseRefusal> {
    let literal = pointer.ok_or(ReleaseRefusal::Absent)?;
    NodeListPointer::from_release(literal)
        .map(drop)
        .map_err(ReleaseRefusal::Pointer)
}

/// This build's pointer: [`NODE_LIST_POINTER`] converted under the
/// constructor, or `None` for a build that carries no pointer. Every
/// production reader takes its pointer here and from no caller.
///
/// # Errors
///
/// The [`NodeListPointerError`] of a literal the constructor refuses; such
/// a build builds no reader, and its SDK refuses to start with
/// `SCP-IDENT-1138` (§9.6.4).
pub fn release_pointer() -> Result<Option<NodeListPointer>, NodeListPointerError> {
    pointer_of(NODE_LIST_POINTER.as_ref())
}

/// The judgement [`release_pointer`] makes of `literal`, as a build whose
/// `NODE_LIST_POINTER` is `literal` makes it.
///
/// It is `Ok` for no pointer or one the constructor accepts, and returns
/// the verdict alone, so no caller gets a pointer from a literal it wrote;
/// a test passes a refused literal.
///
/// # Errors
///
/// The [`NodeListPointerError`] of a literal the constructor refuses.
pub fn release_pointer_of(
    literal: Option<&ReleasePointer<'_>>,
) -> Result<(), NodeListPointerError> {
    pointer_of(literal).map(drop)
}

/// The pointer `literal` gives a build: `None` for a build with no
/// pointer, else the literal under the constructor. Only
/// [`release_pointer`] hands its pointer out, and it passes the constant.
fn pointer_of(
    literal: Option<&ReleasePointer<'_>>,
) -> Result<Option<NodeListPointer>, NodeListPointerError> {
    literal.map(NodeListPointer::from_release).transpose()
}

#[cfg(test)]
mod tests;
