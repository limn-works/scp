//! A node's declared write policy (`18-addressability-and-deployment.md`
//! §18.3.3, `03-identity.md` §3.10.10 `read_policy`).

use std::future::Future;

use scp_did::NodeUrl;

/// One node's declared write policy, as that node publishes it at
/// `.well-known/scp`. The type carries the two write-policy terms
/// `18-addressability-and-deployment.md` §18.3.3 states and no others.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeclaredWritePolicy {
    /// The largest blob one PUBLISH may carry, in bytes. Absent means the
    /// node declares no ceiling of its own. `publish` segments the chain per
    /// entry against this value (`03-identity.md` §3.10.5).
    pub max_blob_size: Option<u64>,
    /// Messages per minute per publishing address. Absent takes the default
    /// `18-addressability-and-deployment.md` §18.3.3 states, and zero turns
    /// the term off.
    pub rate_limit_publish: Option<u64>,
}

/// The port `read_policy` reads a node's `.well-known/scp` document
/// through. The native transport implements it over its node client.
pub trait WellKnownSource {
    /// Why the node answered nothing: the dial failed or passed its
    /// deadline, or the link closed before the answer
    /// (`03-identity.md` §3.10.10 `read_policy`).
    type FetchError;

    /// The bytes of the node's `.well-known/scp` document, or `None` where
    /// the node serves none: a `ws` URL, a redirect, a 404, or an answer
    /// with another status, a body past the read bound, or a response that
    /// is not HTTP. An implementation returns an error only for a node that
    /// answered nothing.
    fn well_known(
        &self,
        url: &NodeUrl,
    ) -> impl Future<Output = Result<Option<Vec<u8>>, Self::FetchError>> + Send;
}

/// The write policy `document` declares.
///
/// It is the `node_config` object's `max_blob_size` and
/// `rate_limit_publish`, each a non-negative integer. `None` where the document is no JSON object, carries no `node_config`
/// object, or carries a term of another type (§18.3.3: an object the caller
/// cannot decode declares no policy).
#[must_use]
pub fn declared_write_policy(document: &[u8]) -> Option<DeclaredWritePolicy> {
    let value: serde_json::Value = serde_json::from_slice(document).ok()?;
    let config = value.as_object()?.get("node_config")?.as_object()?;
    let term = |name: &str| -> Result<Option<u64>, ()> {
        config
            .get(name)
            .map_or(Ok(None), |value| value.as_u64().map(Some).ok_or(()))
    };
    Some(DeclaredWritePolicy {
        max_blob_size: term("max_blob_size").ok()?,
        rate_limit_publish: term("rate_limit_publish").ok()?,
    })
}
