//! Tests of the attested mints (`09-security-model.md` §9.7.1 sites 1 and
//! 2, §9.5.2).

use std::sync::Arc;

use openmls::prelude::{ExtensionType, ProposalType, ProtocolVersion};
use openmls_rust_crypto::RustCrypto;
use scp_clock::{SystemClock, TestClock};
use scp_crypto::p256::{P256SecretKey, SeedLabel, sign_prehash_rfc6979};
use scp_crypto::{CustodyFailure, CustodyFailureKind, LocalEd25519Signer};
use scp_did::DID;
use scp_platform::testing::InMemoryKeyCustody;
use scp_platform::{CustodySigner, KeyCustody, KeyType};
use scp_protocol::context::key_positions::KeyPositions;
use scp_protocol::context::params::{CeilingPolicy, ContextMode};
use scp_protocol::context::roles::{Capability, CapabilityCeiling};
use scp_protocol::context::{GovernanceModelConfig, ScpContextGenesis};
use tls_codec::Serialize as _;

use super::*;
use crate::wrapping_extension::SCP_WRAPPING_KEY_EXTENSION_TYPE;

pub(super) type TestResult = Result<(), Box<dyn std::error::Error>>;

/// The §25.1 fixture leaf attester.
const IDENTIFIER: &str = "scp:gomjxlxjt4kesb5fghb6tpykrvhsxdduwwlo3uwgmvh2jhoqvjyq";

pub(super) const NOW: u64 = 1_700_000_000;

fn identifier() -> Result<Identifier, Box<dyn std::error::Error>> {
    Ok(IDENTIFIER.parse()?)
}

/// A fresh uncompressed P-256 wrapping key.
pub(super) fn wrapping_key() -> [u8; 65] {
    P256SecretKey::from_seed(SeedLabel::TestVectorKey, &rand::random())
        .public_key()
        .to_uncompressed()
}

/// A custody signer over a P-256 key the in-memory custody generated, and
/// the public key the custody reports for that key.
pub(super) async fn custody_signer()
-> Result<(CustodySigner<InMemoryKeyCustody>, [u8; 33]), Box<dyn std::error::Error>> {
    let custody = Arc::new(InMemoryKeyCustody::new());
    let handle = custody.generate_keypair(KeyType::P256Signing).await?;
    let public_key =
        <[u8; 33]>::try_from(custody.public_key(&handle).await?.into_bytes().as_slice())?;
    let signer = CustodySigner::new(custody, handle, SigAlg::EcdsaP256Sha256).await?;
    Ok((signer, public_key))
}

pub(super) fn context_extension() -> Result<ActorContextExtension, Box<dyn std::error::Error>> {
    let governance = GovernanceModelConfig::Threshold {
        signers: vec![DID::from("did:dht:z6MkAlice".to_owned())],
        threshold: 1,
        voting_window_secs: 86_400,
    };
    let ceiling = CapabilityCeiling::new([Capability::MessagesRead]);
    Ok(ActorContextExtension::for_root(ScpContextGenesis {
        context_id: "ctx:attested-mint".to_owned(),
        creator_did: DID::from("did:dht:z6MkAlice".to_owned()),
        creation_timestamp_secs: NOW,
        mode: ContextMode::Encrypted,
        ttl: None,
        promotion_policy: scp_protocol::context::params::PromotionPolicy::NoPromotion,
        governance: &governance,
        ceiling_policy: CeilingPolicy::Immutable,
        ceiling: &ceiling,
        key_positions: &KeyPositions::default(),
    })?)
}

/// A port whose key is a P-256 key it holds, and whose signature is over
/// `digest` XOR `tweak`.
pub(super) struct LocalPort {
    pub(super) key: P256SecretKey,
    pub(super) tweak: u8,
    pub(super) refuse: Option<SignError>,
}

impl LocalPort {
    pub(super) fn new() -> Self {
        Self {
            key: P256SecretKey::from_seed(SeedLabel::TestVectorKey, &rand::random()),
            tweak: 0,
            refuse: None,
        }
    }
}

impl AttestationSigner for LocalPort {
    fn attesting_key(&self) -> Option<[u8; 33]> {
        Some(self.key.public_key().to_compressed())
    }

    async fn sign(&self, digest: &[u8; 32]) -> Result<[u8; 64], SignError> {
        if let Some(refusal) = &self.refuse {
            return Err(refusal.clone());
        }
        let mut signed = *digest;
        signed[0] ^= self.tweak;
        sign_prehash_rfc6979(&self.key, &signed).map_err(|e| SignError::Backend(e.to_string()))
    }
}

/// A port whose key is 33 bytes that are not a P-256 point.
struct OffCurvePort;

impl AttestationSigner for OffCurvePort {
    fn attesting_key(&self) -> Option<[u8; 33]> {
        let mut key = [0xFF; 33];
        key[0] = 0x02;
        Some(key)
    }

    async fn sign(&self, _digest: &[u8; 32]) -> Result<[u8; 64], SignError> {
        Err(SignError::Backend("not reached".to_owned()))
    }
}

/// A signer that reports Ed25519 as its algorithm and a valid compressed
/// P-256 point as its key, so only the algorithm says it is not P-256.
struct MislabelledSigner(P256SecretKey);

impl ScpSigner for MislabelledSigner {
    fn algorithm(&self) -> SigAlg {
        SigAlg::Ed25519
    }

    fn public_key(&self) -> Vec<u8> {
        self.0.public_key().to_compressed().to_vec()
    }

    async fn sign(&self, digest: &[u8; 32]) -> Result<[u8; 64], SignError> {
        sign_prehash_rfc6979(&self.0, digest).map_err(|e| SignError::Backend(e.to_string()))
    }
}

/// Checks the leaf credential and attestation of a minted leaf against the
/// leaf's own keys.
fn assert_attests_leaf(
    leaf: &LeafNode,
    attestation: &LeafAttestation,
    role: LeafRole,
    active_key: [u8; 33],
    wrapping: &[u8; 65],
) -> TestResult {
    let carried = LeafAttestation::extract(leaf.extensions())?.ok_or("no 0xFF03")?;
    assert_eq!(&carried, attestation);
    assert_eq!(carried.role, role);
    assert_eq!(carried.active_key, active_key);
    assert_eq!(carried.identifier, identifier()?);
    assert_eq!(carried.wrapping_key, *wrapping);
    assert_eq!(
        carried.leaf_signature_key,
        leaf_public_key(leaf.signature_key().as_slice())?
    );
    assert_eq!(
        carried.leaf_encryption_key,
        leaf_encryption_key(leaf.encryption_key())?
    );
    carried.verify_signature()?;
    let credential = LeafCredential::from_bytes(
        BasicCredential::try_from(leaf.credential().clone())?.identity(),
    )?;
    assert_eq!(
        credential,
        LeafCredential {
            identifier: identifier()?,
            role,
        }
    );
    assert!(
        leaf.extensions()
            .unknown(SCP_WRAPPING_KEY_EXTENSION_TYPE)
            .is_some()
    );
    let capabilities = leaf.capabilities();
    for t in [0xFF01, 0xFF02, 0xFF03] {
        assert!(
            capabilities
                .extensions()
                .contains(&ExtensionType::Unknown(t)),
            "{t:#06x} {:?}",
            capabilities.extensions()
        );
    }
    assert!(
        capabilities
            .proposals()
            .contains(&ProposalType::Custom(0xF000)),
        "{:?}",
        capabilities.proposals()
    );
    Ok(())
}

/// Criterion 2, site 2: a `KeyPackage` minted through a custody signer
/// carries an `#active` attestation over its own leaf, init key and
/// lifetime, signed by the custody key, and validates as a `KeyPackage`.
#[tokio::test]
async fn key_package_mint_signs_through_custody() -> TestResult {
    let (signer, active_key) = custody_signer().await?;
    let wrapping = wrapping_key();
    // `KeyPackageIn::validate` reads the wall clock for the lifetime.
    let clock = SystemClock;
    let id = identifier()?;
    let minted = mint_attested_key_package(KeyPackageMint {
        identifier: &id,
        wrapping_key: &wrapping,
        clock: &clock,
        signer: &signer,
    })
    .await?;
    let key_package = minted.bundle.key_package();
    assert_attests_leaf(
        key_package.leaf_node(),
        &minted.attestation,
        LeafRole::Active,
        active_key,
        &wrapping,
    )?;
    assert_eq!(
        minted.attestation.init_key,
        leaf_public_key(key_package.hpke_init_key().as_slice())?
    );
    assert_eq!(
        minted.attestation.issued_at,
        key_package.life_time().not_before()
    );
    assert_eq!(
        minted.attestation.expires_at,
        key_package.life_time().not_after()
    );
    assert_eq!(
        minted.attestation.leaf_signature_key,
        signer_key(&minted.leaf_signer)?
    );
    let wire = key_package.tls_serialize_detached()?;
    let received = crate::wire::parse_key_package_in(&wire)?;
    // The decode read every byte: the received form re-encodes to the wire.
    assert_eq!(received.tls_serialize_detached()?, wire);
    received.validate(&RustCrypto::default(), ProtocolVersion::Mls10)?;
    Ok(())
}

/// Criterion 2, site 1: a group founded through a custody signer has its
/// context leaf at index 0 with a `#host` attestation whose `init_key` is
/// the leaf's encryption key, signed by the custody key.
#[tokio::test]
async fn founding_mint_signs_through_custody() -> TestResult {
    let (signer, active_key) = custody_signer().await?;
    let wrapping = wrapping_key();
    let clock = TestClock::new(NOW);
    let id = identifier()?;
    let ext = context_extension()?;
    let group = found_attested_group(ContextLeafFounding {
        leaf_operator: &id,
        wrapping_key: &wrapping,
        context_extension: &ext,
        clock: &clock,
        host_signer: &signer,
    })
    .await?;
    let inner = group.inner()?;
    assert_eq!(inner.own_leaf_index(), LeafNodeIndex::new(0));
    let leaf = inner.own_leaf_node().ok_or("no own leaf")?;
    let attestation = LeafAttestation::extract(leaf.extensions())?.ok_or("no 0xFF03")?;
    assert_attests_leaf(leaf, &attestation, LeafRole::Host, active_key, &wrapping)?;
    assert_eq!(attestation.init_key, attestation.leaf_encryption_key);
    let LeafNodeSource::KeyPackage(lifetime) = leaf.leaf_node_source() else {
        return Err("the context leaf has no lifetime".into());
    };
    assert_eq!(attestation.issued_at, lifetime.not_before());
    assert_eq!(attestation.expires_at, lifetime.not_after());
    assert_eq!(
        crate::context_extension::extract_context_params(inner.extensions())?,
        Some(ext)
    );
    Ok(())
}

/// The founded group requires `0xFF01` and `0xFF02` as extension types and
/// `0xF000` as a proposal type of every leaf (`05-contexts.md` §5.13.3).
#[tokio::test]
async fn founded_group_requires_ff01_ff02_f000() -> TestResult {
    let port = LocalPort::new();
    let id = identifier()?;
    let ext = context_extension()?;
    let group = found_attested_group(ContextLeafFounding {
        leaf_operator: &id,
        wrapping_key: &wrapping_key(),
        context_extension: &ext,
        clock: &TestClock::new(NOW),
        host_signer: &port,
    })
    .await?;
    let inner = group.inner()?;
    let required = inner
        .extensions()
        .required_capabilities()
        .ok_or("no RequiredCapabilities")?;
    let extension_types = required.extension_types();
    for t in [0xFF01, 0xFF02] {
        assert!(
            extension_types.contains(&ExtensionType::Unknown(t)),
            "{t:#06x} {extension_types:?}"
        );
    }
    assert!(
        required
            .proposal_types()
            .contains(&ProposalType::Custom(0xF000)),
        "{:?}",
        required.proposal_types()
    );
    Ok(())
}

/// Flips every recorded draw at its last byte, keeping each length, so
/// pass 2 derives other leaf keys than the attestation names.
pub(super) fn perturb(draws: &mut RecordedDraws) -> TestResult {
    if draws.0.is_empty() {
        return Err("pass 1 recorded no draw".into());
    }
    for draw in &mut draws.0 {
        let last = draw.last_mut().ok_or("an empty draw")?;
        *last ^= 0x5A;
    }
    Ok(())
}

/// A pass 2 whose draws differ from pass 1's builds other keys, and the
/// `KeyPackage` mint refuses it.
#[tokio::test]
async fn key_package_mint_refuses_a_divergent_build() -> TestResult {
    let port = LocalPort::new();
    let id = identifier()?;
    let active_key = port_key(&port)?;
    let mut draft = draft_key_package(&id, &wrapping_key(), &TestClock::new(NOW), active_key)?;
    let attestation = sign_draft(&draft.attestation, &port).await?;
    perturb(&mut draft.draws)?;
    assert!(matches!(
        finish_key_package(draft, attestation),
        Err(MlsError::KeyPackageMintNonDeterministic)
    ));
    Ok(())
}

/// A pass 2 whose draws differ from pass 1's builds other keys, and the
/// founding mint refuses it.
#[tokio::test]
async fn founding_mint_refuses_a_divergent_build() -> TestResult {
    let port = LocalPort::new();
    let id = identifier()?;
    let ext = context_extension()?;
    let wrapping = wrapping_key();
    let clock = TestClock::new(NOW);
    let founding = ContextLeafFounding {
        leaf_operator: &id,
        wrapping_key: &wrapping,
        context_extension: &ext,
        clock: &clock,
        host_signer: &port,
    };
    let mut draft = draft_context_leaf(&founding, port_key(&port)?)?;
    let attestation = sign_draft(&draft.leaf.attestation, &port).await?;
    perturb(&mut draft.leaf.draws)?;
    assert!(matches!(
        finish_context_leaf(draft, &attestation),
        Err(MlsError::KeyPackageMintNonDeterministic)
    ));
    Ok(())
}

/// A pass 2 that replays every draw pass 1 made but leaves one more
/// recorded draw unconsumed builds the attested keys, and the `KeyPackage`
/// mint still refuses it: only the unconsumed-draw check decides this.
#[tokio::test]
async fn key_package_mint_refuses_an_unconsumed_draw() -> TestResult {
    let port = LocalPort::new();
    let id = identifier()?;
    let mut draft =
        draft_key_package(&id, &wrapping_key(), &TestClock::new(NOW), port_key(&port)?)?;
    let attestation = sign_draft(&draft.attestation, &port).await?;
    draft.draws.0.push(Zeroizing::new(vec![0; 32]));
    assert!(matches!(
        finish_key_package(draft, attestation),
        Err(MlsError::KeyPackageMintNonDeterministic)
    ));
    Ok(())
}

/// The founding mint refuses a pass 2 that leaves a recorded draw
/// unconsumed, though the keys it built match the attestation.
#[tokio::test]
async fn founding_mint_refuses_an_unconsumed_draw() -> TestResult {
    let port = LocalPort::new();
    let id = identifier()?;
    let ext = context_extension()?;
    let wrapping = wrapping_key();
    let clock = TestClock::new(NOW);
    let founding = ContextLeafFounding {
        leaf_operator: &id,
        wrapping_key: &wrapping,
        context_extension: &ext,
        clock: &clock,
        host_signer: &port,
    };
    let mut draft = draft_context_leaf(&founding, port_key(&port)?)?;
    let attestation = sign_draft(&draft.leaf.attestation, &port).await?;
    draft.leaf.draws.0.push(Zeroizing::new(vec![0; 32]));
    assert!(matches!(
        finish_context_leaf(draft, &attestation),
        Err(MlsError::KeyPackageMintNonDeterministic)
    ));
    Ok(())
}

/// A replay that leaves a recorded draw unconsumed, or asks for a draw past
/// the last, is refused; a replay of every draw is complete.
#[test]
fn replay_refuses_an_extra_draw_and_reports_an_unconsumed_one() -> TestResult {
    let recording = RecordedRand::recording();
    let first: [u8; 4] = recording.random_array()?;
    let second = recording.random_vec(7)?;
    let draws = recording.into_draws()?;
    let replay = RecordedRand::replaying(draws);
    assert_eq!(replay.random_array::<4>()?, first);
    assert!(!replay.fully_replayed());
    assert!(matches!(
        replay.random_vec(8),
        Err(RecordedRandError::LengthMismatch {
            index: 1,
            asked: 8,
            recorded: 7
        })
    ));
    assert_eq!(replay.random_vec(7)?, second);
    assert!(replay.fully_replayed());
    assert!(matches!(
        replay.random_vec(1),
        Err(RecordedRandError::Exhausted(2))
    ));
    Ok(())
}

/// A port whose key is Ed25519, whose algorithm is not P-256, or whose
/// key is 33 bytes off the curve, is refused before anything is built.
#[tokio::test]
async fn mint_refuses_a_port_that_is_not_p256() -> TestResult {
    let id = identifier()?;
    let wrapping = wrapping_key();
    let clock = TestClock::new(NOW);
    let ed25519 = LocalEd25519Signer::from_seed(&[7; 32]);
    assert!(matches!(
        mint_attested_key_package(KeyPackageMint {
            identifier: &id,
            wrapping_key: &wrapping,
            clock: &clock,
            signer: &ed25519,
        })
        .await,
        Err(MlsError::AttestationSignerNotP256)
    ));
    assert!(matches!(
        mint_attested_key_package(KeyPackageMint {
            identifier: &id,
            wrapping_key: &wrapping,
            clock: &clock,
            signer: &OffCurvePort,
        })
        .await,
        Err(MlsError::AttestationSignerNotP256)
    ));
    let mislabelled = MislabelledSigner(P256SecretKey::from_seed(
        SeedLabel::TestVectorKey,
        &rand::random(),
    ));
    assert!(matches!(
        mint_attested_key_package(KeyPackageMint {
            identifier: &id,
            wrapping_key: &wrapping,
            clock: &clock,
            signer: &mislabelled,
        })
        .await,
        Err(MlsError::AttestationSignerNotP256)
    ));
    let ext = context_extension()?;
    assert!(matches!(
        found_attested_group(ContextLeafFounding {
            leaf_operator: &id,
            wrapping_key: &wrapping,
            context_extension: &ext,
            clock: &clock,
            host_signer: &ed25519,
        })
        .await,
        Err(MlsError::AttestationSignerNotP256)
    ));
    Ok(())
}

/// A port that signs another digest than the attestation's signing hash is
/// refused, in both mints.
#[tokio::test]
async fn mint_refuses_a_signature_over_another_digest() -> TestResult {
    let id = identifier()?;
    let wrapping = wrapping_key();
    let clock = TestClock::new(NOW);
    let mut port = LocalPort::new();
    port.tweak = 1;
    assert!(matches!(
        mint_attested_key_package(KeyPackageMint {
            identifier: &id,
            wrapping_key: &wrapping,
            clock: &clock,
            signer: &port,
        })
        .await,
        Err(MlsError::KeyPackageAttestationSignatureInvalid)
    ));
    let ext = context_extension()?;
    assert!(matches!(
        found_attested_group(ContextLeafFounding {
            leaf_operator: &id,
            wrapping_key: &wrapping,
            context_extension: &ext,
            clock: &clock,
            host_signer: &port,
        })
        .await,
        Err(MlsError::KeyPackageAttestationSignatureInvalid)
    ));
    Ok(())
}

/// A port that fails to sign reports its `SignError` unchanged, and a
/// custody signer whose key was destroyed reports a sign failure.
#[tokio::test]
async fn mint_reports_the_port_sign_failure() -> TestResult {
    let id = identifier()?;
    let wrapping = wrapping_key();
    let clock = TestClock::new(NOW);
    let failure = CustodyFailure {
        kind: CustodyFailureKind::TimedOut,
        detail: "timed out".to_owned(),
    };
    let mut port = LocalPort::new();
    port.refuse = Some(SignError::Custody(failure.clone()));
    match mint_attested_key_package(KeyPackageMint {
        identifier: &id,
        wrapping_key: &wrapping,
        clock: &clock,
        signer: &port,
    })
    .await
    {
        Err(MlsError::AttestationSign(SignError::Custody(got))) => assert_eq!(got, failure),
        Err(other) => return Err(format!("expected AttestationSign, got {other}").into()),
        Ok(_) => return Err("a refusing port minted a KeyPackage".into()),
    }

    let custody = Arc::new(InMemoryKeyCustody::new());
    let handle = custody.generate_keypair(KeyType::P256Signing).await?;
    let signer = CustodySigner::new(Arc::clone(&custody), handle, SigAlg::EcdsaP256Sha256).await?;
    custody.destroy_key(&handle).await?;
    let ext = context_extension()?;
    assert!(matches!(
        found_attested_group(ContextLeafFounding {
            leaf_operator: &id,
            wrapping_key: &wrapping,
            context_extension: &ext,
            clock: &clock,
            host_signer: &signer,
        })
        .await,
        Err(MlsError::AttestationSign(_))
    ));
    Ok(())
}

/// A wrapping key that is not an uncompressed P-256 point is refused before
/// the port signs.
#[tokio::test]
async fn mint_refuses_a_wrapping_key_off_the_curve() -> TestResult {
    let id = identifier()?;
    let mut port = LocalPort::new();
    port.refuse = Some(SignError::Backend("must not be asked".to_owned()));
    let mut wrapping = [0xFF; 65];
    wrapping[0] = 0x04;
    assert!(matches!(
        mint_attested_key_package(KeyPackageMint {
            identifier: &id,
            wrapping_key: &wrapping,
            clock: &TestClock::new(NOW),
            signer: &port,
        })
        .await,
        Err(MlsError::ExtensionError(_))
    ));
    Ok(())
}
