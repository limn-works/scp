//! RCTX-030: the member client, its flat config and its ports
//! (`05-contexts.md` §5.16.7; ADR-071 decision 7; ADR-052).

use std::fmt::Write as _;
use std::future::Future;
use std::pin::pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use scp_clock::TestClock;
use scp_crypto::SignatureContext;
use scp_crypto::composite::{self, CompositePublicKey, CompositeSigningKey};
use scp_crypto::signature_field::ScpSignature;
use scp_crypto::signer::SignError;
use scp_did::SigningKeyId;
use scp_kel::ResolutionVerdict;
use scp_kel::constants::MAX_ATTESTATION_KEY_RESOLUTION_STALENESS;
use scp_protocol::crypto::canonical::SignedPreimage;
use scp_protocol::crypto::sender_keys::in_group::{EpochAdvancePreimage, epoch_advance_digest};
use scp_protocol::test_kel::{Identity, TestResult, incept, key, public_key};

use super::{
    AnchoredSignature, ChainCopy, Kept, MemberClient, MemberClientConfig, MemberError, MemberStore,
};
use crate::error::ClientError;
use crate::ports::{
    MemberSigner, PortFuture, ResolvedStateError, SigningAnchor, SigningAnchorError,
    SigningAnchorSource,
};
use crate::storage::{Claim, MemoryStorage, Storage};
use crate::testing::{CountingLink, FixedAnchor, KeyMemberSigner, ResolvedStates};

/// The clock's start, in seconds since the Unix epoch.
const START_SECS: u64 = 1_800_000_000;

/// Polls `future` once: every test port answers at once, so a member-client
/// operation over them ends on its first poll.
fn ready<T>(future: impl Future<Output = T>) -> Result<T, &'static str> {
    let mut future = pin!(future);
    match future
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
    {
        Poll::Ready(value) => Ok(value),
        Poll::Pending => Err("a member-client operation over test ports did not end"),
    }
}

/// The ports of one member client, kept so a test reads them after the
/// client acts.
struct Ports {
    storage: Arc<MemoryStorage>,
    link: Arc<CountingLink>,
    states: Arc<ResolvedStates>,
    clock: Arc<TestClock>,
}

/// The member every test client acts as: `#active` is `public_key(2)`.
fn member() -> TestResult<Identity> {
    incept(1, 2, 3)
}

/// The anchor at `identity`'s head under `public_key(active_seed)`.
fn anchor_of(identity: &Identity, active_seed: u8) -> TestResult<SigningAnchor> {
    Ok(SigningAnchor {
        identifier: identity.identifier,
        key_state_head: identity.head,
        signing_key: public_key(active_seed)?,
    })
}

/// The anchor of [`member`] at its inception.
fn anchor(active_seed: u8) -> TestResult<SigningAnchor> {
    anchor_of(&member()?, active_seed)
}

/// The clock's start as a `SystemTime`.
fn start() -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(START_SECS)
}

/// A member client for `identity` over `signer` and `source` as its
/// anchor, whose resolved-state source holds `identity`'s key state.
fn client_over(
    identity: &Identity,
    signer: Arc<dyn MemberSigner>,
    source: Arc<dyn SigningAnchorSource>,
) -> TestResult<(MemberClient, Ports)> {
    let ports = Ports {
        storage: Arc::new(MemoryStorage::new()),
        link: Arc::new(CountingLink::default()),
        states: Arc::new(ResolvedStates::default()),
        clock: Arc::new(TestClock::new(START_SECS)),
    };
    ports
        .states
        .insert(identity.identifier, Ok(identity.resolved_at(start())?));
    let client = MemberClient::new(MemberClientConfig {
        identifier: identity.identifier,
        signer,
        store: MemberStore::claim(Arc::clone(&ports.storage) as Arc<dyn Storage>)?,
        link: Arc::clone(&ports.link) as _,
        anchor: source,
        resolved_state: Arc::clone(&ports.states) as _,
        clock: Arc::clone(&ports.clock) as _,
    });
    Ok((client, ports))
}

/// A member client for [`member`] over `signer`, with `answer` as its
/// anchor.
fn client(
    signer: Arc<dyn MemberSigner>,
    answer: Result<SigningAnchor, SigningAnchorError>,
) -> TestResult<(MemberClient, Ports)> {
    client_over(&member()?, signer, Arc::new(FixedAnchor::new(answer)))
}

/// A §9.5.1 preimage that names `anchor`'s `key_state_head`. Any preimage
/// builder of `scp-protocol` serves; this one carries the head, in hex, in
/// its `context_id` field.
fn naming(anchor: &SigningAnchor) -> TestResult<SignedPreimage> {
    let mut head = String::with_capacity(64);
    for byte in anchor.key_state_head {
        write!(head, "{byte:02x}")?;
    }
    Ok(epoch_advance_digest(&EpochAdvancePreimage {
        context_id: &head,
        sender_did: "member",
        epoch: 1,
        signer_key_ref: SigningKeyId::Active,
    })?)
}

/// A preimage builder for `sign_anchored` that answers the preimage naming
/// `anchor`'s head, whatever anchor the member client read: a test whose
/// call is refused, or whose anchor it checks afterwards, uses it.
fn naming_head(
    anchor: &SigningAnchor,
) -> TestResult<impl FnOnce(&SigningAnchor) -> SignedPreimage + use<>> {
    let preimage = naming(anchor)?;
    Ok(move |_: &SigningAnchor| preimage)
}

/// Checks `signed` is a composite signature under `key`, in the `#active`
/// context, over its preimage.
fn verify_under(key: &CompositePublicKey, signed: &AnchoredSignature) -> TestResult {
    Ok(composite::verify(
        key,
        signed.preimage.as_bytes(),
        SignatureContext::Active,
        signed.signature.signature(),
    )?)
}

/// A signing-anchor source whose member rotates `#active` between reads:
/// each read answers the next anchor of its list.
struct RotatingAnchor(Mutex<Vec<SigningAnchor>>);

impl SigningAnchorSource for RotatingAnchor {
    fn signing_anchor(&self) -> PortFuture<'_, Result<SigningAnchor, SigningAnchorError>> {
        let next = {
            let mut anchors = self.0.lock().unwrap_or_else(PoisonError::into_inner);
            if anchors.is_empty() {
                Err(SigningAnchorError::Unavailable("no anchor left".to_owned()))
            } else {
                Ok(anchors.remove(0))
            }
        };
        Box::pin(async move { next })
    }
}

/// A member signer holding two keys, which signs under whichever it is
/// asked for.
struct TwoKeySigner([KeyMemberSigner; 2]);

impl MemberSigner for TwoKeySigner {
    fn sign<'a>(
        &'a self,
        key: &'a CompositePublicKey,
        preimage: &'a SignedPreimage,
    ) -> PortFuture<'a, Result<ScpSignature, SignError>> {
        Box::pin(async move {
            match self.0[0].sign(key, preimage).await {
                Ok(signature) => Ok(signature),
                Err(_) => self.0[1].sign(key, preimage).await,
            }
        })
    }
}

/// A member signer that ignores the key it is asked for and signs under
/// its own.
struct OtherKeySigner(CompositeSigningKey);

impl MemberSigner for OtherKeySigner {
    fn sign<'a>(
        &'a self,
        _key: &'a CompositePublicKey,
        preimage: &'a SignedPreimage,
    ) -> PortFuture<'a, Result<ScpSignature, SignError>> {
        Box::pin(async move {
            let signature = self
                .0
                .sign(preimage.as_bytes(), SignatureContext::Active)
                .map_err(|e| SignError::Backend(e.to_string()))?;
            ScpSignature::from_composite(&signature).map_err(|e| SignError::Backend(e.to_string()))
        })
    }
}

/// A member signer that signs under the anchor's key in another signature
/// context than `#active`.
struct HostContextSigner(CompositeSigningKey);

impl MemberSigner for HostContextSigner {
    fn sign<'a>(
        &'a self,
        _key: &'a CompositePublicKey,
        preimage: &'a SignedPreimage,
    ) -> PortFuture<'a, Result<ScpSignature, SignError>> {
        Box::pin(async move {
            let signature = self
                .0
                .sign(preimage.as_bytes(), SignatureContext::Host)
                .map_err(|e| SignError::Backend(e.to_string()))?;
            ScpSignature::from_composite(&signature).map_err(|e| SignError::Backend(e.to_string()))
        })
    }
}

/// A member client takes its six ports as required fields and keeps
/// nothing before its join. Its kept state holds exactly the six parts of
/// §5.16.7 "What it keeps" this story names: the pattern below lists every
/// field of [`Kept`] and of [`ChainCopy`] with no rest pattern, so a field
/// added to either, such as another member's leaf state, fails to compile
/// here.
///
/// Mutant: `MemberClient::new` installs a kept state; `kept()` is `Some`.
#[test]
fn member_client_keeps_only_its_own_parts_and_nothing_before_join() -> TestResult {
    let (client, _ports) = client(Arc::new(KeyMemberSigner::new(key(2)?)), Ok(anchor(2)?))?;
    let parts = client.kept().map(
        |Kept {
             crypto,
             chain:
                 ChainCopy {
                     genesis,
                     baseline,
                     entries,
                 },
             operators,
             host_assignments,
             join_key,
             unfinalized,
         }| {
            (
                crypto.context_id.len(),
                genesis.context_id(),
                baseline.signatures().len(),
                entries.len(),
                operators.operators().len(),
                host_assignments.as_slice().len(),
                join_key.hash(),
                unfinalized.len(),
            )
        },
    );
    assert!(
        parts.is_none(),
        "a member client kept state before its join"
    );
    Ok(())
}

/// A member store is one holder's: a second claim of a held store fails
/// with `SCP-STORAGE-8018`, and a closed member client gives its store
/// back so a later claim takes it.
///
/// Mutant: `MemberStore::claim` skips `Storage::claim`; the second claim
/// takes a held store.
#[test]
fn member_store_refuses_a_held_store_until_its_client_closes() -> TestResult {
    let (client, ports) = client(Arc::new(KeyMemberSigner::new(key(2)?)), Ok(anchor(2)?))?;
    let shared = Arc::clone(&ports.storage) as Arc<dyn Storage>;
    assert!(matches!(
        MemberStore::claim(Arc::clone(&shared)),
        Err(ClientError::StoreHeld)
    ));
    client.close();
    assert!(MemberStore::claim(shared).is_ok());
    Ok(())
}

/// Closing a member client closes its context link once per close and
/// releases its store once; a second close changes no hold.
///
/// Mutant: `close` skips `ContextLink::close`; the link counts no close.
#[test]
fn close_closes_the_link_and_gives_the_store_back() -> TestResult {
    let (client, ports) = client(Arc::new(KeyMemberSigner::new(key(2)?)), Ok(anchor(2)?))?;
    client.close();
    assert_eq!(ports.link.closes(), 1);
    assert_eq!(ports.link.opens(), 0);
    assert_eq!(ports.link.sends(), 0);
    assert_eq!(ports.storage.claim()?, Claim::Taken);
    client.close();
    // The second close released nothing: the hold the test took stands.
    assert_eq!(ports.storage.claim()?, Claim::Held);
    Ok(())
}

/// A log-anchored signature signs, under the key the anchor names, the
/// preimage the caller built from that same anchor, and returns both
/// (`09-security-model.md` §9.7.4.2 R10). The signature is the composite
/// one of §9.5 in the `#active` context.
///
/// Mutant: `sign_anchored` signs under a key other than the anchor's; the
/// signature does not verify under `public_key(2)`.
#[test]
fn sign_anchored_signs_under_the_anchor_key() -> TestResult {
    let expected = anchor(2)?;
    let (client, _ports) = client(
        Arc::new(KeyMemberSigner::new(key(2)?)),
        Ok(expected.clone()),
    )?;
    let signed = ready(client.sign_anchored(naming_head(&expected)?))??;
    assert_eq!(signed.anchor, expected);
    assert_eq!(signed.preimage, naming(&expected)?);
    verify_under(&public_key(2)?, &signed)?;
    Ok(())
}

/// A member that rotates `#active` between two signatures signs each over
/// a preimage that names the head of the anchor it signs under: one anchor
/// read serves the preimage and the key, so no signature names one key
/// state and is made under another. An anchor naming the old key at the new
/// head is refused.
///
/// Mutant: `sign_anchored` reads the anchor a second time for the key;
/// the first signature is made under `public_key(4)` over a preimage naming
/// the inception head, and does not verify under `public_key(2)`.
#[test]
fn sign_anchored_names_the_anchor_it_signs_under_across_a_rotation() -> TestResult {
    let before = member()?;
    let after = before.clone().rotate(4)?;
    let first = anchor_of(&before, 2)?;
    let second = anchor_of(&after, 4)?;
    let stale = anchor_of(&after, 2)?;
    let (first_preimage, second_preimage) = (naming(&first)?, naming(&second)?);
    let by_head = |anchor: &SigningAnchor| {
        if anchor.key_state_head == first.key_state_head {
            first_preimage.clone()
        } else {
            second_preimage.clone()
        }
    };
    let (client, _ports) = client_over(
        &after,
        Arc::new(TwoKeySigner([
            KeyMemberSigner::new(key(2)?),
            KeyMemberSigner::new(key(4)?),
        ])),
        Arc::new(RotatingAnchor(Mutex::new(vec![
            first.clone(),
            second.clone(),
            stale,
        ]))),
    )?;
    for (expected, seed) in [(&first, 2), (&second, 4)] {
        let signed = ready(client.sign_anchored(by_head))??;
        assert_eq!(&signed.anchor, expected);
        assert_eq!(signed.preimage, naming(expected)?);
        verify_under(&public_key(seed)?, &signed)?;
    }
    assert_ne!(first.key_state_head, second.key_state_head);
    assert!(matches!(
        ready(client.sign_anchored(by_head))?,
        Err(MemberError::AnchorNotCurrent)
    ));
    Ok(())
}

/// An anchor that names another identifier than the member's is refused
/// before anything is signed.
///
/// Mutant: `sign_anchored` skips the identifier comparison; the call
/// signs under the other identity's key.
#[test]
fn sign_anchored_refuses_another_identifiers_anchor() -> TestResult {
    let other = incept(8, 9, 10)?;
    let named = anchor_of(&other, 9)?;
    let preimages = naming_head(&named)?;
    let (client, _ports) = client(Arc::new(KeyMemberSigner::new(key(9)?)), Ok(named))?;
    assert!(matches!(
        ready(client.sign_anchored(preimages))?,
        Err(MemberError::AnchorOtherIdentifier)
    ));
    Ok(())
}

/// An anchor whose key the member's key state does not list `Current` in
/// the `#active` role at its head is refused, though the signer holds it.
///
/// Mutant: `sign_anchored` skips the key-state check; the call signs under
/// `public_key(9)`.
#[test]
fn sign_anchored_refuses_a_key_not_current_at_the_anchor_head() -> TestResult {
    let named = anchor(9)?;
    let preimages = naming_head(&named)?;
    let (client, _ports) = client(Arc::new(KeyMemberSigner::new(key(9)?)), Ok(named))?;
    assert!(matches!(
        ready(client.sign_anchored(preimages))?,
        Err(MemberError::AnchorNotCurrent)
    ));
    Ok(())
}

/// A device whose marker names no adopted head signs nothing.
///
/// Mutant: `sign_anchored` signs under a default key when the source names
/// no anchor; the call succeeds.
#[test]
fn sign_anchored_refuses_without_an_adopted_head() -> TestResult {
    let (client, _ports) = client(
        Arc::new(KeyMemberSigner::new(key(2)?)),
        Err(SigningAnchorError::NoAdoptedHead),
    )?;
    assert!(matches!(
        ready(client.sign_anchored(naming_head(&anchor(2)?)?))?,
        Err(MemberError::Anchor(SigningAnchorError::NoAdoptedHead))
    ));
    Ok(())
}

/// A custody that holds no key the anchor names signs nothing.
#[test]
fn sign_anchored_refuses_a_signer_without_the_anchor_key() -> TestResult {
    let named = anchor(2)?;
    let preimages = naming_head(&named)?;
    let (client, _ports) = client(Arc::new(KeyMemberSigner::new(key(4)?)), Ok(named))?;
    assert!(matches!(
        ready(client.sign_anchored(preimages))?,
        Err(MemberError::Sign(SignError::KeyUnavailable(_)))
    ));
    Ok(())
}

/// A signature under a key other than the anchor's never leaves the
/// member client.
///
/// Mutant: `sign_anchored` skips its check under the anchor's key; the
/// call returns the other key's signature.
#[test]
fn sign_anchored_refuses_a_signature_under_another_key() -> TestResult {
    let named = anchor(2)?;
    let preimages = naming_head(&named)?;
    let (client, _ports) = client(Arc::new(OtherKeySigner(key(4)?)), Ok(named))?;
    assert!(matches!(
        ready(client.sign_anchored(preimages))?,
        Err(MemberError::SignatureMismatch)
    ));
    Ok(())
}

/// A composite signature under the anchor's key in a signature context
/// other than `#active` never leaves the member client (§9.5: a verifier
/// checks under the context of the role it resolved the key in).
///
/// Mutant: `sign_anchored` verifies under `SignatureContext::Host`; the
/// call returns the host-context signature.
#[test]
fn sign_anchored_refuses_a_signature_in_another_context() -> TestResult {
    let named = anchor(2)?;
    let preimages = naming_head(&named)?;
    let (client, _ports) = client(Arc::new(HostContextSigner(key(2)?)), Ok(named))?;
    assert!(matches!(
        ready(client.sign_anchored(preimages))?,
        Err(MemberError::SignatureMismatch)
    ));
    Ok(())
}

/// The member client reads the key state its source resolved for an
/// identifier, while that state is fresh at its clock, and refuses it once
/// the freshness bound has passed (`09-security-model.md` §9.18.7).
///
/// Mutant: `resolved_state` skips the freshness check; the stale read
/// succeeds.
#[test]
fn resolved_state_is_the_source_state_while_fresh() -> TestResult {
    let (client, ports) = client(Arc::new(KeyMemberSigner::new(key(2)?)), Ok(anchor(2)?))?;
    let operator = incept(5, 6, 7)?;
    let state = operator.resolved_at(start())?;
    ports.states.insert(operator.identifier, Ok(state.clone()));
    assert_eq!(ready(client.resolved_state(&operator.identifier))??, state);
    ports
        .clock
        .advance(MAX_ATTESTATION_KEY_RESOLUTION_STALENESS);
    assert!(matches!(
        ready(client.resolved_state(&operator.identifier))?,
        Err(MemberError::StaleState)
    ));
    Ok(())
}

/// A source that hands back another identifier's key state is refused.
///
/// Mutant: `resolved_state` skips the identifier comparison; the call
/// returns the other identity's state.
#[test]
fn resolved_state_refuses_another_identifiers_state() -> TestResult {
    let (client, ports) = client(Arc::new(KeyMemberSigner::new(key(2)?)), Ok(anchor(2)?))?;
    let asked = incept(5, 6, 7)?;
    let other = incept(8, 9, 10)?;
    let state = other.resolved_at(start())?;
    ports.states.insert(asked.identifier, Ok(state));
    assert!(matches!(
        ready(client.resolved_state(&asked.identifier))?,
        Err(MemberError::OtherIdentifier)
    ));
    Ok(())
}

/// A resolution whose verdict accepted no key state reaches the caller as
/// that verdict.
#[test]
fn resolved_state_carries_a_verdict_without_key_state() -> TestResult {
    let (client, ports) = client(Arc::new(KeyMemberSigner::new(key(2)?)), Ok(anchor(2)?))?;
    let asked = incept(5, 6, 7)?;
    ports.states.insert(
        asked.identifier,
        Err(ResolvedStateError::Unresolved(ResolutionVerdict::Invalid)),
    );
    assert!(matches!(
        ready(client.resolved_state(&asked.identifier))?,
        Err(MemberError::Resolve(ResolvedStateError::Unresolved(
            ResolutionVerdict::Invalid
        )))
    ));
    Ok(())
}
