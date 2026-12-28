//! The member client: a member's SDK side of one context (`05-contexts.md`
//! §5.16.7; ADR-071 decision 7, "Members are clients").
//!
//! A member client is a client of its context's running context, never a
//! copy of that context. It keeps its own leaf's group state, a verified
//! copy of its chain from its join onward, its context's operator set and
//! host assignments, its sender keys, its context's join-time key and its
//! unfinalized submissions, and nothing of other members' state
//! ([`Kept`]). It decides no order, admits no member and executes no
//! governance.
//!
//! [`MemberClient::new`] takes a flat [`MemberClientConfig`] (ADR-052)
//! whose ports are required fields ([`crate::ports`]). This crate depends
//! on no `scp-runtime*` crate and no `scp-node`, so a member client builds
//! for every SDK target, the browser included.

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use scp_clock::Clock;
use scp_crypto::SignatureContext;
use scp_crypto::composite;
use scp_crypto::key_id::SigningPublicKey;
use scp_crypto::signature_field::ScpSignature;
use scp_crypto::signer::SignError;
use scp_did::{EntryRole, Identifier, KeyCondition};
use scp_kel::ResolvedState;
use scp_protocol::context::baseline::ReceivedBaselineFrame;
use scp_protocol::context::chain::ReceivedChainEntry;
use scp_protocol::context::genesis::{OperatorSet, VerifiedGenesis};
use scp_protocol::context::host_assignment::AssignmentList;
use scp_protocol::context::join_key::JoinKey;
use scp_protocol::context::submission::ItemBuf;
use scp_protocol::crypto::canonical::SignedPreimage;

use crate::crypto_state::ContextCryptoState;
use crate::error::ClientError;
use crate::ports::{
    ContextLink, MemberSigner, ResolvedStateError, ResolvedStateSource, SigningAnchor,
    SigningAnchorError, SigningAnchorSource,
};
use crate::storage::{Storage, StoreHold};

#[cfg(test)]
mod tests;

/// A member client's hold of its store, under the [`Storage`] port.
///
/// [`Self::claim`] takes the store with [`Storage::claim`], and the member
/// client gives it back when it closes or drops
/// (`17-persistence-and-storage.md` §17.6, "Browser Clients Run Storage
/// In-Process"), so no two holders consume one single-use state of a
/// member.
pub struct MemberStore {
    hold: StoreHold,
}

impl MemberStore {
    /// Takes `storage` for one member client.
    ///
    /// # Errors
    ///
    /// [`ClientError::StoreHeld`] (`SCP-STORAGE-8018`) when another holder
    /// holds it, and [`ClientError::StorageBackend`] (`SCP-STORAGE-8010`)
    /// when the store cannot be reached.
    pub fn claim(storage: Arc<dyn Storage>) -> Result<Self, ClientError> {
        Ok(Self {
            hold: StoreHold::take(storage)?,
        })
    }
}

/// What [`MemberClient::new`] takes (ADR-052, flat-config construction).
pub struct MemberClientConfig {
    /// The identifier of the member the client acts as.
    pub identifier: Identifier,
    /// Signs under the member's identity keys in their custody.
    pub signer: Arc<dyn MemberSigner>,
    /// The member client's hold of its store.
    pub store: MemberStore,
    /// The byte carrier of the member's context link.
    pub link: Arc<dyn ContextLink>,
    /// Names the anchor of the member's log-anchored signatures.
    pub anchor: Arc<dyn SigningAnchorSource>,
    /// Returns the resolved key state of an identifier.
    pub resolved_state: Arc<dyn ResolvedStateSource>,
    /// The time source every freshness check reads.
    pub clock: Arc<dyn Clock>,
}

/// A member's verified copy of its context's chain from its join onward
/// (`05-contexts.md` §5.16.7, "What it keeps"; §5.16.6).
pub struct ChainCopy {
    genesis: VerifiedGenesis,
    baseline: ReceivedBaselineFrame,
    entries: Vec<ReceivedChainEntry>,
}

impl ChainCopy {
    /// The context's genesis record, verified.
    #[must_use]
    pub const fn genesis(&self) -> &VerifiedGenesis {
        &self.genesis
    }

    /// The member's join baseline.
    #[must_use]
    pub const fn baseline(&self) -> &ReceivedBaselineFrame {
        &self.baseline
    }

    /// The verified chain entries from the member's join onward, in
    /// position order.
    #[must_use]
    pub fn entries(&self) -> &[ReceivedChainEntry] {
        &self.entries
    }
}

/// Everything a member client keeps of its context (`05-contexts.md`
/// §5.16.7, "What it keeps"), and nothing of other members' state.
///
/// A member client holds one from its join on; the join installs it only
/// after it checks its join bundle (`05-contexts.md` §5.16.6), so no
/// caller builds one.
pub struct Kept {
    /// Its own leaf's MLS group state, its sender keys and the sender keys
    /// other members sealed to it (`09-security-model.md` §9.16).
    crypto: ContextCryptoState,
    /// Its verified copy of its context's chain.
    chain: ChainCopy,
    /// Its context's operator set, as its baseline and its verified chain
    /// carry it.
    operators: OperatorSet,
    /// Its context's host assignments, as its baseline and its verified
    /// chain carry them.
    host_assignments: AssignmentList,
    /// Its context's join-time key.
    join_key: JoinKey,
    /// The submissions it has not yet seen finalized, in the order it made
    /// them.
    unfinalized: Vec<ItemBuf>,
}

impl Kept {
    /// Its own leaf's group state and the sender keys it holds.
    #[must_use]
    pub const fn crypto(&self) -> &ContextCryptoState {
        &self.crypto
    }

    /// Its verified chain copy.
    #[must_use]
    pub const fn chain(&self) -> &ChainCopy {
        &self.chain
    }

    /// Its context's operator set.
    #[must_use]
    pub const fn operators(&self) -> &OperatorSet {
        &self.operators
    }

    /// Its context's host assignments.
    #[must_use]
    pub const fn host_assignments(&self) -> &AssignmentList {
        &self.host_assignments
    }

    /// Its context's join-time key.
    #[must_use]
    pub const fn join_key(&self) -> &JoinKey {
        &self.join_key
    }

    /// Its unfinalized submissions.
    #[must_use]
    pub fn unfinalized(&self) -> &[ItemBuf] {
        &self.unfinalized
    }
}

/// A composite signature of the member under the key its anchor names,
/// with that anchor (`09-security-model.md` §9.7.4.2 R10, §9.5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnchoredSignature {
    /// The identifier, `key_state_head` and key the signature is under.
    pub anchor: SigningAnchor,
    /// The §9.5.1 preimage the caller built from `anchor`, which the
    /// signature covers whole.
    pub preimage: SignedPreimage,
    /// The composite signature over `preimage` under the `#active`
    /// signature context (§9.5).
    pub signature: ScpSignature,
}

/// Why a member-client operation failed.
#[derive(Debug, thiserror::Error)]
pub enum MemberError {
    /// The signing-anchor source named no anchor.
    #[error("signing anchor: {0}")]
    Anchor(#[from] SigningAnchorError),
    /// The signing anchor names an identifier other than the member's.
    #[error("the signing anchor names another identifier than the member's")]
    AnchorOtherIdentifier,
    /// The member's key state does not list the anchor's key `Current` in
    /// the `#active` role at the anchor's `key_state_head`, or holds no
    /// event at that head (`09-security-model.md` §9.7.4.2 R10).
    #[error("the signing anchor's key is not Current #active at its head")]
    AnchorNotCurrent,
    /// The member signer refused to sign.
    #[error("member signer: {0}")]
    Sign(#[from] SignError),
    /// The member signer returned a signature that does not verify under
    /// the anchor's key over the preimage.
    #[error("the member signer's signature does not verify under the anchor's key")]
    SignatureMismatch,
    /// The resolved-state source returned no key state.
    #[error("resolved state: {0}")]
    Resolve(#[from] ResolvedStateError),
    /// The resolved-state source returned another identifier's key state.
    #[error("the resolved state is another identifier's")]
    OtherIdentifier,
    /// The resolved key state is not fresh at the member client's clock
    /// (`09-security-model.md` §9.18.7).
    #[error("the resolved state is not fresh")]
    StaleState,
}

/// A member's SDK side of one context (`05-contexts.md` §5.16.7).
pub struct MemberClient {
    identifier: Identifier,
    signer: Arc<dyn MemberSigner>,
    store: MemberStore,
    link: Arc<dyn ContextLink>,
    anchor: Arc<dyn SigningAnchorSource>,
    resolved_state: Arc<dyn ResolvedStateSource>,
    clock: Arc<dyn Clock>,
    /// What it keeps of its context, from its join on.
    kept: Option<Kept>,
}

impl MemberClient {
    /// A member client over `config`'s ports, which keeps nothing until it
    /// joins its context.
    #[must_use]
    pub fn new(config: MemberClientConfig) -> Self {
        let MemberClientConfig {
            identifier,
            signer,
            store,
            link,
            anchor,
            resolved_state,
            clock,
        } = config;
        Self {
            identifier,
            signer,
            store,
            link,
            anchor,
            resolved_state,
            clock,
            kept: None,
        }
    }

    /// What it keeps of its context, and `None` before its join.
    #[must_use]
    pub const fn kept(&self) -> Option<&Kept> {
        self.kept.as_ref()
    }

    /// Signs a log-anchored artifact of the member (`09-security-model.md`
    /// §9.7.4.2 R10) with the composite signature of §9.5. It reads the
    /// member's signing anchor once, and `preimage_of` builds the
    /// artifact's §9.5.1 preimage from that anchor, so the
    /// `key_state_head` the artifact names and the key it is signed under
    /// come from one read. The anchor must name the member's identifier and
    /// a key the member's resolved key state lists `Current` in the
    /// `#active` role at that `key_state_head`. The signature is checked
    /// under the key that key state lists, in the `#active` signature
    /// context, before it is returned, so no signature under another key
    /// leaves the member client.
    ///
    /// # Errors
    ///
    /// [`MemberError::Anchor`] when the source names no anchor,
    /// [`MemberError::AnchorOtherIdentifier`] for an anchor of another
    /// identifier, [`MemberError::Resolve`] or
    /// [`MemberError::OtherIdentifier`] when the member's key state cannot
    /// be read, [`MemberError::AnchorNotCurrent`] for a key its key state
    /// does not list `Current` in the `#active` role at the anchor's head,
    /// [`MemberError::Sign`] when the signer refuses, and
    /// [`MemberError::SignatureMismatch`] for a signature that does not
    /// verify under the anchor's key.
    pub async fn sign_anchored(
        &self,
        preimage_of: impl FnOnce(&SigningAnchor) -> SignedPreimage,
    ) -> Result<AnchoredSignature, MemberError> {
        let anchor = self.anchor.signing_anchor().await?;
        if anchor.identifier != self.identifier {
            return Err(MemberError::AnchorOtherIdentifier);
        }
        let own = self.resolved_state.resolved_state(&self.identifier).await?;
        if own.identifier() != &self.identifier {
            return Err(MemberError::OtherIdentifier);
        }
        let at_head = own
            .key_state_at(&anchor.key_state_head)
            .map_err(|_| MemberError::AnchorNotCurrent)?;
        // The key comes from the member's key state at the anchor's head,
        // never from the anchor: the anchor only selects it.
        let key = at_head
            .keys
            .iter()
            .filter(|entry| {
                entry.role == EntryRole::Active && entry.condition == KeyCondition::Current
            })
            .find_map(|entry| match &entry.public_key {
                Some(SigningPublicKey::MlDsa87EcdsaP384Sha512(listed))
                    if *listed == anchor.signing_key =>
                {
                    Some(listed)
                }
                _ => None,
            })
            .ok_or(MemberError::AnchorNotCurrent)?;
        let preimage = preimage_of(&anchor);
        let signature = self.signer.sign(key, &preimage).await?;
        composite::verify(
            key,
            preimage.as_bytes(),
            SignatureContext::Active,
            signature.signature(),
        )
        .map_err(|_| MemberError::SignatureMismatch)?;
        Ok(AnchoredSignature {
            anchor,
            preimage,
            signature,
        })
    }

    /// The key state a resolution of `identifier` accepted, which the
    /// member client reads for an operator, for a member whose head record
    /// it checks, and for a subscriber whose item it checks
    /// (`03-identity.md` §3.10.10). It is fresh at the member client's
    /// clock, as every check of those records requires
    /// (`09-security-model.md` §9.18.7).
    ///
    /// # Errors
    ///
    /// [`MemberError::Resolve`] when the source returns no key state,
    /// [`MemberError::OtherIdentifier`] for another identifier's state, and
    /// [`MemberError::StaleState`] for a state that is not fresh.
    pub async fn resolved_state(
        &self,
        identifier: &Identifier,
    ) -> Result<ResolvedState, MemberError> {
        let state = self.resolved_state.resolved_state(identifier).await?;
        if state.identifier() != identifier {
            return Err(MemberError::OtherIdentifier);
        }
        if !state.is_fresh(self.now()) {
            return Err(MemberError::StaleState);
        }
        Ok(state)
    }

    /// The member client's current time, from its clock.
    fn now(&self) -> SystemTime {
        UNIX_EPOCH + Duration::from_millis(self.clock.now_millis())
    }

    /// Closes the member client's context link and gives its store back,
    /// so a later member client can claim it. Every later close changes
    /// nothing.
    pub fn close(&self) {
        self.link.close();
        self.store.hold.release();
    }
}
