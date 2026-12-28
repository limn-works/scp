//! Node wire types (`09-security-model.md` §9.10.12, §9.18.2).
//!
//! - [`frame`]: the 33-byte prefix every §9.10.12 record frame shares.
//! - [`key_events`]: the `0x02` key-event record frame at `scp:did:`.
//! - [`service`]: the service record and its `0x05` frame at `scp:svc:`.
//! - [`kind`]: which §9.10.12 record kind a blob is at its routing id.
//! - [`list`]: the node-list record and its `0x06` frame at `scp:nls:`
//!   (§9.6.3).
//! - [`governed_list`]: the node list in force, the genesis `ContextParams`
//!   member `node_list` and the governance-state field it starts, under the
//!   URL rules of §9.6.3 "The record".
//! - [`accept`]: a party's acceptance of that record under §9.6.3's three
//!   steps, over a port to the nodes it reads.
//! - [`resolve`]: the settlement of one identity resolution over the
//!   walks of every node it queries (`03-identity.md` §3.10.4).
//! - [`service_read`]: the settlement of one service-record read over the
//!   walks of every node it queries (`03-identity.md` §3.10.13).
//! - [`publish`]: the decisions a publisher takes for each entry of the
//!   publication set (`03-identity.md` §3.10.5).
//! - [`chain_fetch`]: the keep rule a tree installer applies to the
//!   key-event frames nodes serve it (`09-security-model.md` §9.7.1).
//! - [`pointer`](mod@pointer): the release pointer `NODE_LIST_POINTER` and the
//!   bootstrap rules its constructor applies (§9.6.3, §9.6.4).
//! - [`delete_claim`]: the delete token a publisher draws for a PUBLISH
//!   and the delete claim its hash is (ADR-004 operations 1 and 5).
//! - [`address`]: the ADR-004 **Endpoint refusal** judgement of one
//!   address, which every node dial and the `WebPush` endpoint check run
//!   (§9.13).
//!
//! These are pure types and codecs. A node holds no key and signs nothing
//! (§9.7.4.2 definitions), so no type here carries a node key or a node
//! signature.

pub mod accept;
pub mod address;
pub mod chain_fetch;
pub mod delete_claim;
pub mod frame;
pub mod governed_list;
pub mod key_events;
pub mod kind;
pub mod list;
pub mod pointer;
pub mod publish;
pub mod resolve;
pub mod service;
pub mod service_read;

pub use accept::{
    AcceptedNodeList, AcceptedSigners, AdoptedStates, DecodedListState,
    MAX_REPORTED_REFUSALS_PER_SOURCE, NoPendingPage, NodeListRejection, NodeListSource,
    NodeListState, OperatorFloor, OperatorUnresolved, PAGE_DEADLINE, PageBlob, PageQuery, PageRead,
    PageRequest, PageWalk, PendingOperator, PersistedListError, ReadFailure, Refresh,
    RefreshOutcome, RefreshRun, ShortRead, SignerCheck, SourceWalk, StepTwo, WALK_DEADLINE,
    accept_adopted, check_own_signatures, verify_own_signatures,
};
pub use frame::{
    FramePrefixError, MAX_RECORD_FRAME_VALUE_LEN, RECORD_FRAME_PREFIX_LEN, join_frame, split_frame,
};
pub use key_events::{
    FrameEvent, KEY_EVENT_FRAME_VERSION, KeyEventFrame, KeyEventFrameError, decode_key_event_frame,
    encode_key_event_frame,
};
pub use kind::{
    KEY_PACKAGE_SET_FRAME_VERSION, NODE_LIST_FRAME_VERSION, NodeRecordKind, classify_node_record,
};
pub use list::{
    MAX_ADDRESS_BRANCHES_PER_OPERATOR, MAX_NODE_LIST_RECORDS_PER_SOURCE, NodeListConfig,
    NodeListError, NodeListField, NodeListRecord, ReceivedNodeListRecord,
};
pub use pointer::{
    NODE_LIST_POINTER, NodeListPointer, NodeListPointerConfig, NodeListPointerError,
    ReleasePointer, ReleaseRefusal, check_release, release_pointer, release_pointer_of,
};
pub use publish::{
    ChainShapeError, DEFAULT_RATE_LIMIT_PUBLISH, EntryFacts, EntryPlan, EntryResult,
    KEY_EVENT_FRAME_OVERHEAD, KEY_EVENT_ILLEGAL, MAX_REFUSALS_PER_ENTRY, MAX_REFUSALS_PER_IDENTITY,
    NON_CONFORMING_RETENTION_SECS, NodePublisher, NotSentReason, PUBLISH_DEGRADED_AFTER,
    PUBLISH_ENTRY_DEADLINE_SECS, PUBLISH_RETRY_CAP_SECS, PUBLISH_RETRY_SCHEDULE_SECS, PlannedFrame,
    PublishAnswer, PublishCounter, RATE_LIMITED, RetryTimer, SegmentError, chain_digests,
    first_lacking, frame_ceiling, frame_refusal_key, own_digests_in, plan_entry,
    publish_retry_delay, segment,
};
pub use resolve::{
    HeadProvenance, ResolutionOutcome, ResolutionQuery, ResolutionSources, ResolveCoreError,
    Settled, Walks,
};
pub use service::{
    AdmittedServiceRecord, EncodedServiceRecord, IDENTITY_LINK_ATTESTATION_TYPE,
    IDENTITY_PRIVATE_STATE_TYPE, IdentityLinkEntryError, IdentityLinkError, IdentityLinkVerdict,
    MAX_IDENTITY_LINK_ENTRIES, SCP_NODE_TYPE, SERVICE_RECORD_FRAME_VERSION, ServiceEntry,
    ServiceRecord, ServiceRecordDecodeError, ServiceRecordEncodeError, ServiceRecordFrame,
    ServiceRecordVerifyError, SignedServiceRecord, VerifiedServiceRecord,
    decode_service_record_frame, encode_service_record, encode_service_record_frame,
    identity_link_entries, verify_identity_link, verify_identity_link_entry,
};
pub use service_read::{
    KeyStateBasis, ServiceRecordMark, ServiceRecordRead, ServiceRecordRejection,
    ServiceRecordVerdict, ServiceRecordWalks,
};
