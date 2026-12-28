//! RCTX-030: the member client, its flat config and its ports
//! (`05-contexts.md` §5.16.7; ADR-071 decision 7; ADR-052).

use std::future::Future;
use std::pin::pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};
use std::time::{Duration, UNIX_EPOCH};

use scp_clock::TestClock;
use scp_crypto::p256::{P256PublicKey, sign_prehash_rfc6979, verify_prehash_strict};
use scp_crypto::signer::SignError;
use scp_kel::ResolutionVerdict;
use scp_kel::constants::MAX_ATTESTATION_KEY_RESOLUTION_STALENESS;
use scp_protocol::test_kel::{TestResult, incept, key, point};

use super::{
    AnchoredSignature, ChainCopy, Kept, MemberClient, MemberClientConfig, MemberError, MemberStore,
};
use crate::error::ClientError;
use crate::ports::{
    MemberSigner, PortFuture, ResolvedStateError, SigningAnchor, SigningAnchorError,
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

/// The anchor of a member whose `#active` key is `point(active_seed)`.
fn anchor(active_seed: u8) -> TestResult<SigningAnchor> {
    let member = incept(1, active_seed, 3)?;
    Ok(SigningAnchor {
        identifier: member.identifier,
        key_state_head: member.head,
        signing_key: point(active_seed),
    })
}

/// A member client over `signer`, `answer` as its anchor, and fresh ports.
fn client(
    signer: Arc<dyn MemberSigner>,
    answer: Result<SigningAnchor, SigningAnchorError>,
) -> Result<(MemberClient, Ports), ClientError> {
    let ports = Ports {
        storage: Arc::new(MemoryStorage::new()),
        link: Arc::new(CountingLink::default()),
        states: Arc::new(ResolvedStates::default()),
        clock: Arc::new(TestClock::new(START_SECS)),
    };
    let client = MemberClient::new(MemberClientConfig {
        signer,
        store: MemberStore::claim(Arc::clone(&ports.storage) as Arc<dyn Storage>)?,
        link: Arc::clone(&ports.link) as _,
        anchor: Arc::new(FixedAnchor::new(answer)),
        resolved_state: Arc::clone(&ports.states) as _,
        clock: Arc::clone(&ports.clock) as _,
    });
    Ok((client, ports))
}

/// A member signer that ignores the key it is asked for and signs under
/// its own.
struct OtherKeySigner(scp_crypto::p256::P256SecretKey);

impl MemberSigner for OtherKeySigner {
    fn sign<'a>(
        &'a self,
        _key: &'a [u8; 33],
        digest: &'a [u8; 32],
    ) -> PortFuture<'a, Result<[u8; 64], SignError>> {
        Box::pin(async move {
            sign_prehash_rfc6979(&self.0, digest).map_err(|e| SignError::Backend(e.to_string()))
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
    let (client, _ports) = client(Arc::new(KeyMemberSigner::new(key(2))), Ok(anchor(2)?))?;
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
    let (client, ports) = client(Arc::new(KeyMemberSigner::new(key(2))), Ok(anchor(2)?))?;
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
    let (client, ports) = client(Arc::new(KeyMemberSigner::new(key(2))), Ok(anchor(2)?))?;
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

/// A log-anchored signature signs under the key the anchor names and
/// returns that anchor with it (`09-security-model.md` §9.7.4.2 R10).
///
/// Mutant: `sign_anchored` signs under a key other than the anchor's; the
/// signature does not verify under `point(2)`.
#[test]
fn sign_anchored_signs_under_the_anchor_key() -> TestResult {
    let expected = anchor(2)?;
    let (client, _ports) = client(Arc::new(KeyMemberSigner::new(key(2))), Ok(expected))?;
    let digest = [7u8; 32];
    let AnchoredSignature {
        anchor: named,
        signature,
    } = ready(client.sign_anchored(&digest))??;
    assert_eq!(named, expected);
    verify_prehash_strict(&P256PublicKey::from_sec1(&point(2))?, &digest, &signature)?;
    Ok(())
}

/// A device whose marker names no adopted head signs nothing.
///
/// Mutant: `sign_anchored` signs under a default key when the source names
/// no anchor; the call succeeds.
#[test]
fn sign_anchored_refuses_without_an_adopted_head() -> TestResult {
    let (client, _ports) = client(
        Arc::new(KeyMemberSigner::new(key(2))),
        Err(SigningAnchorError::NoAdoptedHead),
    )?;
    assert!(matches!(
        ready(client.sign_anchored(&[7; 32]))?,
        Err(MemberError::Anchor(SigningAnchorError::NoAdoptedHead))
    ));
    Ok(())
}

/// A custody that holds no key the anchor names signs nothing.
#[test]
fn sign_anchored_refuses_a_signer_without_the_anchor_key() -> TestResult {
    let (client, _ports) = client(Arc::new(KeyMemberSigner::new(key(4))), Ok(anchor(2)?))?;
    assert!(matches!(
        ready(client.sign_anchored(&[7; 32]))?,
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
    let (client, _ports) = client(Arc::new(OtherKeySigner(key(4))), Ok(anchor(2)?))?;
    assert!(matches!(
        ready(client.sign_anchored(&[7; 32]))?,
        Err(MemberError::SignatureMismatch)
    ));
    Ok(())
}

/// An anchor whose key is no P-256 point is refused before any signer
/// runs.
#[test]
fn sign_anchored_refuses_an_anchor_key_off_the_curve() -> TestResult {
    let mut off_curve = anchor(2)?;
    off_curve.signing_key = [0u8; 33];
    let (client, _ports) = client(Arc::new(KeyMemberSigner::new(key(2))), Ok(off_curve))?;
    assert!(matches!(
        ready(client.sign_anchored(&[7; 32]))?,
        Err(MemberError::AnchorKey)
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
    let (client, ports) = client(Arc::new(KeyMemberSigner::new(key(2))), Ok(anchor(2)?))?;
    let operator = incept(5, 6, 7)?;
    let state = operator.resolved_at(UNIX_EPOCH + Duration::from_secs(START_SECS))?;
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
    let (client, ports) = client(Arc::new(KeyMemberSigner::new(key(2))), Ok(anchor(2)?))?;
    let asked = incept(5, 6, 7)?;
    let other = incept(8, 9, 10)?;
    let state = other.resolved_at(UNIX_EPOCH + Duration::from_secs(START_SECS))?;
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
    let (client, ports) = client(Arc::new(KeyMemberSigner::new(key(2))), Ok(anchor(2)?))?;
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
