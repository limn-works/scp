//! The sealed seam between the identity model and the node network
//! (`03-identity.md` §3.10.10, ADR-063).
//!
//! [`IdentityBackend`] is sealed: its supertrait sits in a private module,
//! so no crate outside this one implements it, and
//! [`NodeNetwork`](crate::network::NodeNetwork) is its one implementor. The
//! trait grows by story: this one carries `read_policy` and `node_list`, and
//! each later method arrives with its implementation.
//!
//! A type of another crate does not implement it:
//!
//! ```compile_fail,E0277
//! use scp_did::NodeUrl;
//! use scp_identity::backend::IdentityBackend;
//! use scp_identity::kel::IdentityError;
//! use scp_identity::network::DeclaredWritePolicy;
//! use scp_protocol::node::AcceptedNodeList;
//!
//! struct Local;
//! impl IdentityBackend for Local {
//!     async fn read_policy(
//!         &self,
//!         _url: &NodeUrl,
//!     ) -> Result<Option<DeclaredWritePolicy>, IdentityError> {
//!         Ok(None)
//!     }
//!     fn node_list(&self) -> Option<AcceptedNodeList> {
//!         None
//!     }
//! }
//! ```

use std::future::Future;

use scp_did::NodeUrl;
use scp_protocol::node::AcceptedNodeList;

use crate::kel::IdentityError;
use crate::network::DeclaredWritePolicy;

pub(crate) mod sealed {
    /// The supertrait no type outside this crate can implement.
    pub trait Sealed {}
}

/// What the identity model reads from and writes to the node network
/// (`03-identity.md` §3.10.10).
pub trait IdentityBackend: sealed::Sealed + Send + Sync {
    /// Reads one node's declared write policy from the `node_config` object
    /// that node publishes at `.well-known/scp`
    /// (`18-addressability-and-deployment.md` §18.3.3). `url` names any node
    /// the caller can address. Returns `None` where that node declares no
    /// write policy: it serves no `.well-known/scp`, serves one carrying no
    /// `node_config` member, or serves an object the caller cannot decode.
    ///
    /// # Errors
    ///
    /// [`IdentityError::NodeUnreachable`] when the node answers nothing.
    fn read_policy(
        &self,
        url: &NodeUrl,
    ) -> impl Future<Output = Result<Option<DeclaredWritePolicy>, IdentityError>> + Send;

    /// The node list this network last accepted under
    /// `09-security-model.md` §9.6.3, or `None` where it holds none.
    fn node_list(&self) -> Option<AcceptedNodeList>;
}
