#![forbid(unsafe_code)]
#![warn(missing_docs)]
#![doc = include_str!("../README.md")]

// The rank tests compile the integration tests' spec 25 fixtures, which
// name this crate `scp_kel`.
#[cfg(test)]
extern crate self as scp_kel;

mod chain_view;
mod client_data;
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
pub use client_data::ClientDataError;
#[doc(hidden)]
pub use client_data::{ClientDataMembers, parse_client_data_json};
pub use error::{
    BodyError, BodyField, BodyList, DecodeError, DeriveIdentifierError, DidDiscriminatorField,
    EncodeError, FormListLength, HeaderDiscriminator, HeaderError, HeaderField,
    InceptionHeaderDefect, ListField, SignatureFieldError, SignerList,
};
pub use event::{
    CommitmentRolloverFields, Continuation, EventKind, EventPreimage, InceptionFields,
    InstalledRootSet, KeyStateFields, KeyStateSnapshot, RootRecoveryFields, SignatureForm,
    SignerGroup, SignerGroupRole, StandingRootDeclaration, StandingRootSigning, signer_group_roles,
};
pub use event_codec::{
    EventHeader, EventUnit, HeaderFailedUnit, HeaderGroup, NamedSignature, NamedSigner,
    RawSignedPreimage, ReadUnit, SignatureField, SignerGroupSignatures, decode_event,
};
pub use key_event_signer::{
    CUSTODY_PROBE_CHALLENGE_LEN, CustodyProbe, KeyEventSignError, KeyEventSigner, MaybeSend,
    ProbeNonceError, ProbeSignature,
};
pub use preimage::{
    EncodedPreimage, decode_preimage, derive_identifier, encode_preimage, key_event_seal,
    prerotation_commitment,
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
    AssertionSignature, IndexedSignature, IndexedSignatureError, IndexedSignaturePart,
    IndexedSignatureReadError, key_event_challenge, verify_indexed,
};
pub use validate::{
    ChangeEffect, CheckStep, ContentDefect, Discarded, DistinctList, EntryValidation, EntryVerdict,
    EventDefect, FailureClass, HeldHead, HeldHeadMarker, HeldHeadMarkerError, InceptionDefect,
    InceptionRefusal, MarkerMode, NamedKey, NotOnChain, ReplayedState, RootRecoveryAt,
    SignerGroupSpec, SigningChange, SigningRefusal, ThresholdField, ValidChains, ValidatedChain,
    ValidatedChange, key_state_at, replay, validate_entry, validate_inception,
};
pub use verdict::{
    Classification, ClassifyError, InconclusiveCause, OperatorResolutionInput, ResolutionInput,
    ResolutionVerdict, ResolvedState, SequenceRange, SourceExhaustion, SourceRead, classify,
    classify_cached, classify_node_list_operator, is_fresh_at,
};
