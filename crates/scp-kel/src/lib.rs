#![forbid(unsafe_code)]
#![warn(missing_docs)]
#![doc = include_str!("../README.md")]

// The rank tests compile the integration tests' fixtures, which name this
// crate `scp_kel`.
#[cfg(test)]
extern crate self as scp_kel;

mod chain_view;
pub mod constants;
mod error;
mod event;
mod event_codec;
mod key_event_signer;
mod preimage;
mod rank;
pub mod recovery_store;
mod relation;
mod retained;
mod routing;
mod signature;
mod validate;
mod verdict;

pub use chain_view::ChainView;
pub use error::{
    AlgorithmListLength, AlgorithmNotAdmitted, BodyError, BodyField, BodyList, DecodeError,
    DeriveIdentifierError, DidDiscriminatorField, EncodeError, HeaderDiscriminator, HeaderError,
    HeaderField, InceptionHeaderDefect, ListField, SignatureFieldError, SignerList,
};
pub use event::{
    CommitmentRolloverFields, Continuation, EventKind, EventPreimage, InceptionFields,
    InstalledKey, InstalledRootSet, KeyStateFields, KeyStateSnapshot, RootRecoveryFields,
    SignerGroup, SignerGroupRole, SnapshotEntry, StandingRootDeclaration, StandingRootSigning,
    signer_group_roles,
};
pub use event_codec::{
    EventHeader, EventUnit, HeaderFailedUnit, HeaderGroup, NamedSignature, NamedSigner,
    RawSignedPreimage, ReadUnit, SignatureField, SignerGroupSignatures, decode_event,
};
pub use key_event_signer::{
    CUSTODY_PROBE_MESSAGE_LEN, CustodyProbe, KeyEventSignError, KeyEventSigner, MaybeSend,
    ProbeNonceError, ProbeSignature,
};
pub use preimage::{
    EncodedPreimage, decode_preimage, derive_identifier, encode_preimage, host_key_fingerprint,
    key_event_seal, prerotation_commitment,
};
pub use rank::{
    AcceptedChainHolder, Admission, AdoptedBasis, BasisKind, ChainPairing, ContestedBasis,
    Divergence, ForkRank, HoldError, HoldOutcome, NoResolution, PersistedBasis, PersistedRetention,
    PersistedSuffix, Rerank, ResolveError, RestoreError, RetainedSuffix, RetentionBasis,
    RetentionError, RetentionSet, SetResolution, TieClass, UnrelatedChains, pair_chains,
    resolve_set,
};
pub use relation::{
    ChainRelation, EntryAdoption, EntryRelations, ExtendingAct, RelationError, ServedChainReading,
    WithheldEvent, classify_relation,
};
pub use retained::{FrameRefusal, RetainedChain, RetainedLog};
pub use routing::{RoutingKind, node_list_routing_id, routing_id};
pub use signature::{
    IndexedSignature, IndexedSignatureError, IndexedSignatureReadError, key_event_context,
    signature_len, verify_indexed,
};
pub use validate::{
    AlgorithmRole, ChangeEffect, CheckStep, ContentDefect, Discarded, DistinctList,
    EntryValidation, EntryVerdict, EventDefect, FailureClass, HeldHead, HeldHeadMarker,
    HeldHeadMarkerError, InceptionDefect, InceptionRefusal, MarkerMode, NamedKey, NotOnChain,
    ReplayedState, RootRecoveryAt, SignerGroupSpec, SigningChange, SigningRefusal, ThresholdField,
    ValidChains, ValidatedChain, ValidatedChange, key_state_at, replay, validate_entry,
    validate_inception,
};
pub use verdict::{
    Classification, ClassifyError, InconclusiveCause, OperatorResolutionInput, ResolutionInput,
    ResolutionVerdict, ResolvedState, SequenceRange, SourceExhaustion, SourceRead, classify,
    classify_cached, classify_node_list_operator, is_fresh_at,
};
