//! Tests of the receiver capability checks, each on a group
//! `found_attested_group` founded (`05-contexts.md` §5.13.3; `09-security-model.md`
//! §9.7.1 check 4b; `13-versioning-and-protocol-evolution.md` §13.7.4).

use std::sync::Arc;

use openmls::prelude::{
    BasicCredential, CredentialType, CredentialWithKey, Extension, KeyPackage, LeafNodeParameters,
    RequiredCapabilitiesExtension, UnknownExtension,
};
use openmls_basic_credential::SignatureKeyPair;
use openmls_traits::OpenMlsProvider as _;
use scp_clock::SystemClock;
use scp_crypto::SigAlg;
use scp_crypto::p256::{P256SecretKey, SeedLabel};
use scp_did::{DID, Identifier};
use scp_platform::testing::InMemoryKeyCustody;
use scp_platform::{CustodySigner, KeyCustody, KeyType};
use scp_protocol::context::key_positions::{KeyPositions, LeafRole};
use scp_protocol::context::params::{CeilingPolicy, ContextMode};
use scp_protocol::context::roles::{Capability, CapabilityCeiling};
use scp_protocol::context::{ActorContextExtension, GovernanceModelConfig, ScpContextGenesis};
use tls_codec::Serialize as _;

use super::*;
use crate::credential::LeafCredential;
use crate::group::{SCP_CIPHERSUITE, ScpMlsGroup};
use crate::provider::InMemoryMlsProvider;
use crate::wrapping_extension::make_wrapping_key_extension;
use crate::{
    ContextLeafFounding, GovernanceLeafBlockInput, MlsError, ReplacementMint,
    commit_with_attested_path, found_attested_group, scp_leaf_capabilities,
};

type BoxError = Box<dyn std::error::Error + Send + Sync>;
type TestResult = Result<(), BoxError>;

const BLOCK: GovernanceLeafBlockInput<'static> =
    GovernanceLeafBlockInput::empty("ctx:capabilities");

type Custody = CustodySigner<InMemoryKeyCustody>;

fn wrapping_key() -> [u8; 65] {
    P256SecretKey::from_seed(SeedLabel::TestVectorKey, &rand::random())
        .public_key()
        .to_uncompressed()
}

fn context_extension() -> Result<ActorContextExtension, BoxError> {
    let governance = GovernanceModelConfig::Threshold {
        signers: vec![DID::from("did:dht:z6MkAlice".to_owned())],
        threshold: 1,
        voting_window_secs: 86_400,
    };
    let ceiling = CapabilityCeiling::new([Capability::MessagesRead]);
    Ok(ActorContextExtension::for_root(ScpContextGenesis {
        context_id: "ctx:capability-checks".to_owned(),
        creator_did: DID::from("did:dht:z6MkAlice".to_owned()),
        creation_timestamp_secs: 1_700_000_000,
        mode: ContextMode::Encrypted,
        ttl: None,
        promotion_policy: scp_protocol::context::params::PromotionPolicy::NoPromotion,
        governance: &governance,
        ceiling_policy: CeilingPolicy::Immutable,
        ceiling: &ceiling,
        key_positions: &KeyPositions::default(),
    })?)
}

/// A group `found_attested_group` founded under a fresh custody key, and
/// that key's port.
async fn founded() -> Result<(ScpMlsGroup, Custody), BoxError> {
    let custody = Arc::new(InMemoryKeyCustody::new());
    let handle = custody.generate_keypair(KeyType::P256Signing).await?;
    let port = CustodySigner::new(custody, handle, SigAlg::EcdsaP256Sha256).await?;
    let group = found_attested_group(ContextLeafFounding {
        leaf_operator: &Identifier::from_bytes(rand::random()),
        wrapping_key: &wrapping_key(),
        context_extension: &context_extension()?,
        clock: &SystemClock,
        host_signer: &port,
    })
    .await?;
    Ok((group, port))
}

/// SCP's leaf capabilities with `drop_proposal` and `drop_extension` left
/// out.
fn capabilities_without(drop_proposal: Option<u16>, drop_extension: Option<u16>) -> Capabilities {
    let full = scp_leaf_capabilities();
    let extensions: Vec<ExtensionType> = full
        .extensions()
        .iter()
        .copied()
        .filter(|t| Some(*t) != drop_extension.map(ExtensionType::Unknown))
        .collect();
    let proposals: Vec<ProposalType> = full
        .proposals()
        .iter()
        .copied()
        .filter(|t| Some(*t) != drop_proposal.map(ProposalType::Custom))
        .collect();
    let ciphersuites: Vec<_> = full
        .ciphersuites()
        .iter()
        .filter_map(|c| openmls::prelude::Ciphersuite::try_from(*c).ok())
        .collect();
    Capabilities::new(
        None,
        Some(&ciphersuites),
        Some(&extensions),
        Some(&proposals),
        Some(&[CredentialType::Basic]),
    )
}

/// A `KeyPackage` whose leaf declares `capabilities` and carries `0xFF01`.
fn key_package_with(capabilities: Capabilities) -> Result<KeyPackage, BoxError> {
    let signer = SignatureKeyPair::new(SCP_CIPHERSUITE.signature_algorithm())?;
    let credential = LeafCredential {
        identifier: Identifier::from_bytes(rand::random()),
        role: LeafRole::Active,
    }
    .to_bytes()?;
    let provider = InMemoryMlsProvider::default();
    let bundle = KeyPackage::builder()
        .leaf_node_capabilities(capabilities)
        .leaf_node_extensions(Extensions::single(make_wrapping_key_extension(
            &wrapping_key(),
        ))?)
        .build(
            SCP_CIPHERSUITE,
            &provider,
            &signer,
            CredentialWithKey {
                credential: BasicCredential::new(credential).into(),
                signature_key: signer.to_public_vec().into(),
            },
        )?;
    Ok(bundle.key_package().clone())
}

/// The founder's attempt to add `key_package`: refused by openmls through
/// the group's `RequiredCapabilities`, with no pending Commit left.
async fn assert_add_refused(key_package: &KeyPackage) -> TestResult {
    let (mut group, port) = founded().await?;
    let outcome = commit_with_attested_path(
        &mut group,
        &BLOCK,
        ReplacementMint {
            wrapping_key: None,
            clock: &SystemClock,
            signer: &port,
        },
        |builder| builder.propose_adds([key_package.clone()]),
    )
    .await;
    assert!(
        matches!(outcome, Err(MlsError::CommitProcessingFailed(_))),
        "{:?}",
        outcome.err()
    );
    assert!(group.inner()?.pending_commit().is_none());
    Ok(())
}

/// Check 4b at the function: capabilities without `0xF000` are refused,
/// and SCP's own capabilities pass.
#[test]
fn check_leaf_capabilities_refuses_missing_f000() {
    assert_eq!(
        check_leaf_capabilities(&capabilities_without(Some(0xF000), None)),
        Err(CapabilityError::MissingProposalType(0xF000))
    );
    assert_eq!(check_leaf_capabilities(&scp_leaf_capabilities()), Ok(()));
}

/// An Add whose `KeyPackage` lacks `0xF000` is refused on a founded group,
/// and the check refuses its leaf.
#[tokio::test]
async fn add_lacking_f000_is_refused() -> TestResult {
    let key_package = key_package_with(capabilities_without(Some(0xF000), None))?;
    assert_eq!(
        check_leaf_capabilities(key_package.leaf_node().capabilities()),
        Err(CapabilityError::MissingProposalType(0xF000))
    );
    assert_add_refused(&key_package).await
}

/// Capabilities without each of `0xFF01`, `0xFF02` and `0xFF03` are refused,
/// naming the type.
#[test]
fn check_leaf_capabilities_refuses_missing_ff02() {
    for t in [0xFF01, 0xFF02, 0xFF03] {
        assert_eq!(
            check_leaf_capabilities(&capabilities_without(None, Some(t))),
            Err(CapabilityError::MissingExtensionType(t))
        );
    }
}

/// An Add whose leaf lacks `0xFF02` is refused on a founded group, and the
/// check refuses its leaf.
#[tokio::test]
async fn add_lacking_ff02_is_refused() -> TestResult {
    let key_package = key_package_with(capabilities_without(None, Some(0xFF02)))?;
    assert_eq!(
        check_leaf_capabilities(key_package.leaf_node().capabilities()),
        Err(CapabilityError::MissingExtensionType(0xFF02))
    );
    assert_add_refused(&key_package).await
}

/// An Update whose new leaf drops `0xFF02` is refused: the check refuses
/// the leaf's capabilities, and openmls refuses to build the proposal on a
/// founded group, which then holds no proposal.
#[tokio::test]
async fn update_dropping_ff02_is_refused() -> TestResult {
    let dropped = capabilities_without(None, Some(0xFF02));
    assert_eq!(
        check_leaf_capabilities(&dropped),
        Err(CapabilityError::MissingExtensionType(0xFF02))
    );
    let (mut group, _port) = founded().await?;
    let signer = group.signer.as_ref().ok_or("destroyed")?;
    let g = group.group.as_mut().ok_or("destroyed")?;
    let refused = g.propose_self_update(
        &group.provider,
        signer,
        LeafNodeParameters::builder()
            .with_capabilities(dropped)
            .build(),
    );
    assert!(refused.is_err());
    assert_eq!(g.pending_proposals().count(), 0);
    Ok(())
}

/// The founded group's `group_context` extensions.
async fn founded_extensions() -> Result<Extensions<GroupContext>, BoxError> {
    let (group, _port) = founded().await?;
    Ok(group.inner()?.extensions().clone())
}

/// Rule 11: a `GroupContextExtensions` proposal that changes, drops or adds to
/// `RequiredCapabilities` is refused; one that keeps it passes.
#[tokio::test]
async fn gce_changing_required_capabilities_is_refused() -> TestResult {
    let current = founded_extensions().await?;
    assert_eq!(
        check_group_context_extensions(&current, &current),
        Ok(RuleSet::Scp1)
    );
    let mut narrowed = current.clone();
    narrowed.remove(ExtensionType::RequiredCapabilities);
    narrowed.add(Extension::RequiredCapabilities(
        RequiredCapabilitiesExtension::new(
            &[
                ExtensionType::Unknown(0xFF01),
                ExtensionType::Unknown(0xFF02),
            ],
            &[],
            &[],
        ),
    ))?;
    assert_eq!(
        check_group_context_extensions(&current, &narrowed),
        Err(GroupContextRefusal::RequiredCapabilitiesChanged)
    );
    let mut dropped = current.clone();
    dropped.remove(ExtensionType::RequiredCapabilities);
    assert_eq!(
        check_group_context_extensions(&current, &dropped),
        Err(GroupContextRefusal::RequiredCapabilitiesChanged)
    );
    Ok(())
}

/// A group context, or a proposal, with no `0xFF02` names no known rule set
/// and is refused.
#[tokio::test]
async fn check_rule_set_refuses_no_known_type() -> TestResult {
    let current = founded_extensions().await?;
    assert_eq!(check_rule_set(&current), Ok(RuleSet::Scp1));
    let mut bare = current.clone();
    bare.remove(ExtensionType::Unknown(0xFF02));
    assert_eq!(
        check_rule_set(&bare),
        Err(GroupContextRefusal::NoKnownRuleSet)
    );
    assert_eq!(
        check_group_context_extensions(&current, &bare),
        Err(GroupContextRefusal::NoKnownRuleSet)
    );
    Ok(())
}

/// An extension type no rule set knows, beside `0xFF02`, is accepted
/// (§13.7.4). openmls refuses a `GroupContextExtensions` proposal whose type
/// some leaf does not list (RFC 9420 §12.1.7), so the functions are the
/// only place this input reaches.
#[tokio::test]
async fn unknown_type_beside_ff02_is_accepted() -> TestResult {
    let current = founded_extensions().await?;
    let mut widened = current.clone();
    widened.add(Extension::Unknown(0xFF77, UnknownExtension(vec![1, 2, 3])))?;
    assert_eq!(check_rule_set(&widened), Ok(RuleSet::Scp1));
    assert_eq!(
        check_group_context_extensions(&current, &widened),
        Ok(RuleSet::Scp1)
    );
    Ok(())
}

/// The RFC 9000 variable-length prefix of a TLS vector of `len` bytes.
fn varint(len: usize) -> Result<Vec<u8>, BoxError> {
    Ok(match len {
        0..=63 => vec![u8::try_from(len)?],
        64..=16_383 => (u16::try_from(len)? | 0x4000).to_be_bytes().to_vec(),
        _ => (u32::try_from(len)? | 0x8000_0000).to_be_bytes().to_vec(),
    })
}

/// `extensions` encoded as a TLS vector with `extra` appended inside it.
fn extensions_vector_with(
    extensions: &Extensions<GroupContext>,
    extra: &Extension,
) -> Result<Vec<u8>, BoxError> {
    let mut inner = Vec::new();
    for extension in extensions.iter() {
        inner.extend(extension.tls_serialize_detached()?);
    }
    inner.extend(extra.tls_serialize_detached()?);
    let mut out = varint(inner.len())?;
    out.extend(inner);
    Ok(out)
}

/// The founded group's extensions with a second `0xFF02`, and the same
/// with `0xFF77` in its place.
fn duplicate_and_control(
    extensions: &Extensions<GroupContext>,
) -> Result<(Vec<u8>, Vec<u8>), BoxError> {
    let second = extensions
        .iter()
        .find(|e| e.extension_type() == ExtensionType::Unknown(0xFF02))
        .ok_or("no 0xFF02")?
        .clone();
    let Extension::Unknown(_, body) = &second else {
        return Err("0xFF02 is not an unknown extension".into());
    };
    let control = Extension::Unknown(0xFF77, body.clone());
    Ok((
        extensions_vector_with(extensions, &second)?,
        extensions_vector_with(extensions, &control)?,
    ))
}

/// A `GroupContextExtensions` proposal in a `PublicMessage`, hand-built per
/// RFC 9420 §6 with `extensions_vector` as the proposal body.
fn gce_public_message(group: &ScpMlsGroup, extensions_vector: &[u8]) -> Result<Vec<u8>, BoxError> {
    let g = group.inner()?;
    let group_id = g.group_id().as_slice();
    let mut out = vec![0x00, 0x01, 0x00, 0x01]; // mls10, mls_public_message
    out.extend(varint(group_id.len())?);
    out.extend(group_id);
    out.extend(g.epoch().as_u64().to_be_bytes());
    out.push(0x01); // sender_type member
    out.extend(g.own_leaf_index().u32().to_be_bytes());
    out.extend(varint(0)?); // authenticated_data
    out.push(0x02); // content_type proposal
    out.extend([0x00, 0x07]); // proposal_type group_context_extensions
    out.extend(extensions_vector);
    out.extend(varint(64)?);
    out.extend([0u8; 64]); // signature
    out.extend(varint(32)?);
    out.extend([0u8; 32]); // membership_tag
    Ok(out)
}

/// A `GroupContextExtensions` proposal carrying `0xFF02` twice is refused when
/// it decodes; the same bytes with an unknown type in place of the second
/// `0xFF02` decode.
#[tokio::test]
async fn gce_carrying_ff02_twice_is_refused_at_decode() -> TestResult {
    let (group, _port) = founded().await?;
    let (duplicate, control) = duplicate_and_control(group.inner()?.extensions())?;
    assert!(crate::wire::parse_mls_message_in(&gce_public_message(&group, &control)?).is_ok());
    assert!(matches!(
        crate::wire::parse_mls_message_in(&gce_public_message(&group, &duplicate)?),
        Err(MlsError::DeserializationFailed(_))
    ));
    Ok(())
}

/// A Welcome's `GroupContext` travels in its `GroupInfo`, which the joiner
/// decodes with the `GroupInfo` decoder. A founded group's `GroupInfo`
/// carrying `0xFF02` twice in its `GroupContext` is refused when it decodes;
/// with an unknown type in place of the second it decodes.
#[tokio::test]
async fn welcome_carrying_ff02_twice_is_refused_at_decode() -> TestResult {
    let (group, _port) = founded().await?;
    let g = group.inner()?;
    let info = g
        .export_group_info(group.provider.crypto(), group.signer_key_pair()?, false)?
        .tls_serialize_detached()?;
    let current = g.extensions().tls_serialize_detached()?;
    let at = info
        .windows(current.len())
        .position(|w| w == current.as_slice())
        .ok_or("the GroupInfo does not carry the group context extensions")?;
    let (duplicate, control) = duplicate_and_control(g.extensions())?;
    let splice = |vector: &[u8]| {
        let mut out = info[..at].to_vec();
        out.extend(vector);
        out.extend(&info[at + current.len()..]);
        out
    };
    assert!(crate::wire::parse_mls_message_in(&splice(&control)).is_ok());
    assert!(matches!(
        crate::wire::parse_mls_message_in(&splice(&duplicate)),
        Err(MlsError::DeserializationFailed(_))
    ));
    Ok(())
}

/// The control of the two refused Adds: the same `KeyPackage` built with
/// SCP's full leaf capabilities passes the check and is added, so each
/// refusal comes from the type its leaf omits.
#[tokio::test]
async fn add_with_scp_capabilities_is_accepted() -> TestResult {
    let key_package = key_package_with(scp_leaf_capabilities())?;
    assert_eq!(
        check_leaf_capabilities(key_package.leaf_node().capabilities()),
        Ok(())
    );
    let (mut group, port) = founded().await?;
    commit_with_attested_path(
        &mut group,
        &BLOCK,
        ReplacementMint {
            wrapping_key: None,
            clock: &SystemClock,
            signer: &port,
        },
        |builder| builder.propose_adds([key_package.clone()]),
    )
    .await?;
    assert!(group.inner()?.pending_commit().is_some());
    Ok(())
}
