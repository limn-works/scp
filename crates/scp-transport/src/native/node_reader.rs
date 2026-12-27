//! The native ports `NodeNetwork` reads nodes through (`03-identity.md`
//! §3.10.10).
//!
//! They are one QUERY page from one node for node-list acceptance
//! (`09-security-model.md` §9.6.3, through
//! [`scp_protocol::node::NodeListSource`]), and one `.well-known/scp`
//! document for `read_policy` (through
//! [`scp_identity::network::WellKnownSource`]).
//!
//! Every connection goes through [`NodeClient`], so every dial takes the
//! dial-time address rule (§9.13). The reader keeps one query link per
//! node and drops a link whose request failed, so the next page dials
//! again; it opens no subscription, so a QUERY never meets a subscribed
//! routing id on its link.

use std::collections::BTreeMap;
use std::future::Future;
use std::sync::Arc;

use scp_did::NodeUrl;
use scp_identity::network::WellKnownSource;
use scp_kel::MaybeSend;
use scp_protocol::node::{NodeListSource, PageBlob, PageQuery};

use super::node_client::{DialError, NodeClient, NodeError, NodeLink, Query};

/// The most query links a reader keeps open. Past it the reader closes
/// every held link before it opens another: the nodes a refresh reads are
/// the bootstrap nodes and the listed ones, which this bound exceeds.
const MAX_HELD_LINKS: usize = 64;

/// [`NodeClient`] as the node-list and policy ports.
pub struct NodeReader {
    client: NodeClient,
    links: tokio::sync::Mutex<BTreeMap<String, Arc<NodeLink>>>,
}

impl NodeReader {
    /// A reader that dials through `client`.
    #[must_use]
    pub fn new(client: NodeClient) -> Self {
        Self {
            client,
            links: tokio::sync::Mutex::new(BTreeMap::new()),
        }
    }

    /// The held query link to `url`, dialed where none is held. The dial
    /// runs with no lock held, so a slow node delays no read of another;
    /// where two reads dial one node at once, the link held first is kept.
    async fn link(&self, url: &NodeUrl) -> Result<Arc<NodeLink>, NodeError> {
        let held = self.links.lock().await.get(url.as_str()).map(Arc::clone);
        if let Some(link) = held {
            return Ok(link);
        }
        let dialed = Arc::new(self.client.link(url).await?);
        let mut links = self.links.lock().await;
        if links.len() >= MAX_HELD_LINKS && !links.contains_key(url.as_str()) {
            links.clear();
        }
        let link = Arc::clone(
            links
                .entry(url.as_str().to_owned())
                .or_insert_with(|| Arc::clone(&dialed)),
        );
        drop(links);
        Ok(link)
    }

    async fn page(&self, url: &NodeUrl, query: PageQuery) -> Result<Vec<PageBlob>, NodeError> {
        let link = self.link(url).await?;
        let answer = link
            .query_page(Query {
                routing_id: query.routing_id,
                since: query.after.map(|(stored_at, _)| stored_at),
                after_blob: query.after.map(|(_, blob_id)| blob_id),
                limit: None,
            })
            .await;
        match answer {
            Ok(page) => Ok(page
                .blobs
                .into_iter()
                .map(|served| PageBlob {
                    blob_id: served.blob_id,
                    stored_at: served.stored_at,
                    blob: served.blob,
                })
                .collect()),
            Err(error) => {
                tracing::debug!(url = url.as_str(), %error, "a node-list QUERY failed; dropping the link");
                self.links.lock().await.remove(url.as_str());
                Err(error)
            }
        }
    }
}

impl NodeListSource for NodeReader {
    type Error = NodeError;

    fn query_page(
        &self,
        url: &NodeUrl,
        query: PageQuery,
    ) -> impl Future<Output = Result<Vec<PageBlob>, NodeError>> + MaybeSend {
        self.page(url, query)
    }
}

impl WellKnownSource for NodeReader {
    type FetchError = DialError;

    fn well_known(
        &self,
        url: &NodeUrl,
    ) -> impl Future<Output = Result<Option<Vec<u8>>, DialError>> + Send {
        let fetch = self.client.well_known(url);
        async move { well_known_answer(fetch.await) }
    }
}

/// `answer` as the port states it (`03-identity.md` §3.10.10 `read_policy`):
/// a node that answered with a status other than success, a body past
/// `WELL_KNOWN_MAX_BYTES`, or a response that is not HTTP/1.1 serves no
/// `.well-known/scp`, so the answer is `Ok(None)`; only a failed dial, a
/// passed deadline or a closed link is an error.
fn well_known_answer(
    answer: Result<Option<Vec<u8>>, DialError>,
) -> Result<Option<Vec<u8>>, DialError> {
    match answer {
        Err(error @ (DialError::Status(_) | DialError::BodyTooLarge | DialError::BadResponse)) => {
            tracing::debug!(%error, "the node serves no usable .well-known/scp");
            Ok(None)
        }
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A node that answers `500` serves no `.well-known/scp`; a node whose
    /// dial times out answered nothing.
    ///
    /// Mutant (run, then restored): every `DialError` stays an error, so
    /// the `500` is a node that answered nothing.
    #[test]
    fn well_known_answer_reads_a_status_as_no_document() {
        assert_eq!(well_known_answer(Err(DialError::Status(500))), Ok(None));
        assert_eq!(well_known_answer(Err(DialError::BodyTooLarge)), Ok(None));
        assert_eq!(well_known_answer(Err(DialError::BadResponse)), Ok(None));
        assert_eq!(
            well_known_answer(Err(DialError::Timeout)),
            Err(DialError::Timeout)
        );
        assert_eq!(
            well_known_answer(Err(DialError::Closed)),
            Err(DialError::Closed)
        );
    }
}
