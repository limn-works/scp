//! Mints leaves that carry the `0xFF03` attestation of
//! `09-security-model.md` §9.5.2 ([`LeafAttestation`]).
//!
//! A custody-signer port signs it: the 7,482-byte body on a `#active`
//! `KeyPackage` leaf, over a preimage whose field 5 is the leaf's 1,665-byte
//! MLKEM1024-P384 wrapping key.
//!
//! The leaves are a `KeyPackage` (`09-security-model.md` §9.7.1 site 2),
//! the context leaf a running context founds its group with (site 1), and,
//! in `replacement.rs`, an Update-proposal leaf and an `UpdatePath` leaf (site
//! 3); §9.7.1 requires an attestation "at every leaf-creation site"
//! (§9.5.2). Every mint takes its attestation window from
//! `attestation_lifetime`, which refuses a window longer than check 12
//! allows.
//!
//! The attestation binds the leaf's own keys, so it is signed after those
//! keys exist and before the leaf that carries it does. `openmls` takes no
//! caller-supplied leaf keys, and §9.7.1 requires the mint to need no
//! `openmls` change, so each mint builds twice under one
//! [`RecordedRand`]:
//!
//! 1. Pass 1 builds the leaf on throwaway storage while the random source
//!    draws from the operating system and records every draw. The mint
//!    reads the built leaf's keys and lifetime and drops the build; the
//!    storage zeroizes its values on drop.
//! 2. The mint fills the unsigned attestation, awaits
//!    [`AttestationSigner::sign`] over its whole signing preimage under its
//!    role's context string (§9.5), and verifies the signature under the
//!    port's own composite key, so no leaf with an unverifiable attestation
//!    is built.
//! 3. Pass 2 builds the leaf again, with the `0xFF03` extension, while the
//!    random source replays the recorded draws in order. The mint then
//!    compares the built leaf's keys and lifetime with the attestation and
//!    refuses a difference with [`MlsError::KeyPackageMintNonDeterministic`].
//!
//! The leaf `LeafSigner` is generated once, before pass 1, and signs
//! both builds. The recorded draws live in zeroizing buffers for the length
//! of one mint.
//!
//! The mints share `keypackage_attestation::leaf_public_key` and
//! `leaf_encryption_key`, `group::FOUNDING_REQUIRED_EXTENSION_TYPES` and
//! `FOUNDING_REQUIRED_PROPOSAL_TYPES`, and [`scp_leaf_capabilities`] with
//! the code main's runtime runs. The crate-root `mint_attested_key_package`
//! is this module's.
//!
//! No production path calls these functions; SCP-406 wires them.

use core::future::Future;
use std::sync::Mutex;

use crate::crypto_provider::ScpMlsCrypto;
use crate::leaf_key::LeafSigner;
use openmls::prelude::*;
use openmls::treesync::LeafNodeSource;
use openmls_traits::OpenMlsProvider;
use openmls_traits::random::OpenMlsRand;
use scp_clock::Clock;
use scp_crypto::composite::CompositePublicKey;
use scp_crypto::mlkem1024p384::MlKem1024P384PublicKey;
use scp_crypto::signature_field::ScpSignature;
use scp_crypto::{CompositeSigner, SignError, SignatureContext};
use scp_did::Identifier;
use scp_kel::MaybeSend;
use scp_kel::recovery_store::MaybeSync;
use scp_protocol::context::ActorContextExtension;
use scp_protocol::context::key_positions::LeafRole;
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

use crate::capabilities::scp_leaf_capabilities;
use crate::credential::LeafCredential;
use crate::error::MlsError;
use crate::group::{
    FOUNDING_REQUIRED_EXTENSION_TYPES, FOUNDING_REQUIRED_PROPOSAL_TYPES, SCP_CIPHERSUITE,
    SCP_MAX_PAST_EPOCHS, ScpMlsGroup,
};
use crate::keypackage_attestation::composite::InitKeyBinding;
use crate::keypackage_attestation::{
    HPKE_PUBLIC_KEY_SIZE, LEAF_SIGNATURE_KEY_SIZE, MAX_KEYPACKAGE_ATTESTATION_LIFETIME,
    leaf_encryption_key, leaf_public_key,
};
use crate::leaf_attestation::{LeafAttestation, UnsignedLeafAttestation};
use crate::lifetime::{KEY_PACKAGE_LIFETIME_MAX_RANGE_SECS, key_package_lifetime};
use crate::provider::{InMemoryMlsProvider, InMemoryMlsStorage};
use crate::wrapping_extension::make_wrapping_key_extension;

mod replacement;

pub use replacement::{
    AttestedCommit, AttestedUpdate, ReplacementMint, commit_with_attested_path,
    merge_attested_commit, propose_attested_update,
};

// Every mint's window is a `KeyPackage` `Lifetime` the clock gives, so the
// longest window a mint can sign is the longest such `Lifetime`, which check
// 12 must admit (§9.18.7).
const _: () = assert!(KEY_PACKAGE_LIFETIME_MAX_RANGE_SECS <= MAX_KEYPACKAGE_ATTESTATION_LIFETIME);

/// The custody-signer port a mint signs a leaf attestation through: a
/// composite key (§9.5) that signs a whole preimage under a context string
/// and returns the 4,732-byte signature field.
///
/// Its future is [`MaybeSend`] and the signer [`MaybeSync`], so a signer
/// that is neither `Send` nor `Sync` on wasm32 can implement it, while a
/// mint's future is `Send` on every native target. Every [`CompositeSigner`],
/// `scp_platform::CompositeCustodySigner` among them, implements it through the
/// blanket implementation below.
pub trait AttestationSigner: MaybeSync {
    /// The composite public key every signature of this signer verifies
    /// under, which the attestation names as `active_key` (§9.5.2 field 7).
    fn attesting_key(&self) -> &CompositePublicKey;

    /// Signs `preimage` whole under `context` and returns the signature
    /// field.
    fn sign(
        &self,
        preimage: &[u8],
        context: SignatureContext,
    ) -> impl Future<Output = Result<ScpSignature, SignError>> + MaybeSend;
}

impl<T: CompositeSigner> AttestationSigner for T {
    fn attesting_key(&self) -> &CompositePublicKey {
        CompositeSigner::public_key(self)
    }

    fn sign(
        &self,
        preimage: &[u8],
        context: SignatureContext,
    ) -> impl Future<Output = Result<ScpSignature, SignError>> + MaybeSend {
        CompositeSigner::sign(self, preimage, context)
    }
}

/// The inputs of [`mint_attested_key_package`].
pub struct KeyPackageMint<'a, S> {
    /// The identity the `KeyPackage` belongs to.
    pub identifier: &'a Identifier,
    /// The identity's 1,665-byte MLKEM1024-P384 wrapping key, carried in
    /// the leaf's `0xFF01` extension (§9.16.1) and preimage field 5.
    pub wrapping_key: &'a MlKem1024P384PublicKey,
    /// The clock the leaf's `Lifetime` is read from (ADR-057 §Prereq-1).
    pub clock: &'a dyn Clock,
    /// The port that signs the attestation with the identity's composite
    /// `#active` key, under `SCP-ACTIVE-SIGNATURE-V1`.
    pub signer: &'a S,
}

/// A minted `KeyPackage`, its leaf signer, the storage its private keys
/// were written to, and the attestation its leaf carries.
///
/// It holds the leaf signer, so it has no `Debug` and no `Clone`.
pub struct MintedKeyPackage {
    /// The `KeyPackage` and its private init and encryption keys.
    pub bundle: KeyPackageBundle,
    /// The leaf's signature key pair.
    pub leaf_signer: LeafSigner,
    /// The provider whose storage holds what the build wrote.
    pub provider: InMemoryMlsProvider,
    /// The attestation the leaf carries in `0xFF03`.
    pub attestation: LeafAttestation,
}

/// Mints a `KeyPackage` whose leaf carries an `#active` attestation signed
/// through `mint.signer` (§9.7.1 site 2).
///
/// The leaf's credential is a [`LeafCredential`] naming `mint.identifier`
/// and `#active`. The leaf declares [`scp_leaf_capabilities`], carries the
/// `0xFF01` wrapping key and the `0xFF03` attestation, and the attestation's
/// window is the `KeyPackage` `Lifetime`.
///
/// # Errors
///
/// - [`MlsError::ExtensionError`] if the leaf extensions cannot be built.
/// - [`MlsError::AttestationSign`] if the port fails to sign.
/// - [`MlsError::KeyPackageAttestationSignatureInvalid`] if the port's
///   signature does not verify under the port's key over the attestation's
///   signing preimage. Nothing is built.
/// - [`MlsError::KeyPackageGenerationFailed`] if `openmls` fails a build or
///   the random source fails.
/// - [`MlsError::KeyPackageMintNonDeterministic`] if the second build's leaf
///   keys or lifetime differ from the attestation's, or it does not replay
///   every recorded draw.
pub async fn mint_attested_key_package<S: AttestationSigner>(
    mint: KeyPackageMint<'_, S>,
) -> Result<MintedKeyPackage, MlsError> {
    let active_key = mint.signer.attesting_key().clone();
    let draft = draft_key_package(mint.identifier, mint.wrapping_key, mint.clock, active_key)?;
    let attestation = sign_draft(&draft.attestation, mint.signer).await?;
    finish_key_package(draft, attestation)
}

/// The inputs of [`found_attested_group`].
pub struct ContextLeafFounding<'a, S> {
    /// The leaf operator whose host key attests the context leaf.
    pub leaf_operator: &'a Identifier,
    /// The 1,665-byte MLKEM1024-P384 wrapping key the context leaf carries
    /// in `0xFF01` (§9.16.1) and preimage field 5.
    pub wrapping_key: &'a MlKem1024P384PublicKey,
    /// The context parameters the group's `0xFF02` extension binds
    /// (`05-contexts.md` §5.13.3).
    pub context_extension: &'a ActorContextExtension,
    /// The clock the leaf's `Lifetime` is read from (ADR-057 §Prereq-1).
    pub clock: &'a dyn Clock,
    /// The port that signs the attestation with the leaf operator's
    /// composite host key, under `SCP-HOST-SIGNATURE-V1`.
    pub host_signer: &'a S,
}

/// Founds a context's group with its context leaf at index 0, attested
/// under the leaf operator's host key with role `#host` (§9.7.1 site 1,
/// `05-contexts.md` §5.16.3).
///
/// The leaf's credential is a [`LeafCredential`] naming
/// `founding.leaf_operator` and `#host`. The leaf has no `KeyPackage`, so
/// preimage field 4 is `SHA-256(leaf_encryption_key)` (§9.5.2); its
/// `leaf_node_source` is `key_package`, so the body's binding byte is
/// `0x01`. The group's `group_context` carries the `0xFF02` context
/// extension and a `RequiredCapabilities` that lists `0xFF01` and `0xFF02`
/// as extension types and `0xF000` as a proposal type (§5.13.3, "The type
/// names the rule set"), and the leaf declares [`scp_leaf_capabilities`].
///
/// # Errors
///
/// - [`MlsError::ExtensionError`] if an extension cannot be built or
///   encoded.
/// - [`MlsError::AttestationSign`] if the port fails to sign.
/// - [`MlsError::KeyPackageAttestationSignatureInvalid`] if the port's
///   signature does not verify under the port's key. Nothing is built.
/// - [`MlsError::GroupCreationFailed`] if `openmls` fails a build or the
///   random source fails.
/// - [`MlsError::KeyPackageMintNonDeterministic`] if the second build's leaf
///   keys or lifetime differ from the attestation's, or it does not replay
///   every recorded draw.
/// - The errors of [`ScpMlsGroup::from_parts`].
pub async fn found_attested_group<S: AttestationSigner>(
    founding: ContextLeafFounding<'_, S>,
) -> Result<ScpMlsGroup, MlsError> {
    let active_key = founding.host_signer.attesting_key().clone();
    let draft = draft_context_leaf(&founding, active_key)?;
    let attestation = sign_draft(&draft.leaf.attestation, founding.host_signer).await?;
    finish_context_leaf(draft, &attestation)
}

/// Signs `unsigned` through `signer`, over its whole preimage under its
/// role's context string, and returns it with the signature, after checking
/// that the signature verifies under the attestation's `active_key`, which
/// is the port's key.
async fn sign_draft<S: AttestationSigner>(
    unsigned: &UnsignedLeafAttestation,
    signer: &S,
) -> Result<LeafAttestation, MlsError> {
    let signature = signer
        .sign(&unsigned.signing_preimage(), unsigned.signing_context())
        .await
        .map_err(MlsError::AttestationSign)?;
    let attestation = unsigned.clone().with_signature(signature);
    attestation
        .verify_signature()
        .map_err(|_| MlsError::KeyPackageAttestationSignatureInvalid)?;
    Ok(attestation)
}

/// A leaf that pass 1 built: the unsigned attestation over its keys, the
/// draws pass 1 recorded, the leaf signer, the lifetime, and the credential
/// bytes. It holds the signer and the draws, so it has no `Debug`.
struct LeafDraft {
    attestation: UnsignedLeafAttestation,
    draws: RecordedDraws,
    leaf_signer: LeafSigner,
    lifetime: Lifetime,
    credential: Vec<u8>,
    wrapping_key: MlKem1024P384PublicKey,
}

/// The keys and lifetime a built leaf holds, for the pass-2 comparison.
#[derive(PartialEq, Eq)]
struct BuiltLeaf {
    signature_key: [u8; LEAF_SIGNATURE_KEY_SIZE],
    encryption_key: [u8; HPKE_PUBLIC_KEY_SIZE],
    init_key_binding: InitKeyBinding,
    not_before: u64,
    not_after: u64,
}

impl BuiltLeaf {
    const fn of(attestation: &LeafAttestation) -> Self {
        Self {
            signature_key: attestation.leaf_signature_key,
            encryption_key: attestation.leaf_encryption_key,
            init_key_binding: attestation.init_key_binding,
            not_before: attestation.issued_at,
            not_after: attestation.expires_at,
        }
    }
}

/// Preimage field 4 of a leaf whose `leaf_node_source` is `key_package`:
/// `SHA-256` of the `KeyPackage` `init_key`, or of the leaf's own
/// `encryption_key` on a context leaf, which has no `KeyPackage` (§9.5.2).
fn key_package_binding(init_key: &[u8; HPKE_PUBLIC_KEY_SIZE]) -> InitKeyBinding {
    InitKeyBinding::KeyPackage {
        init_key_hash: Sha256::digest(init_key).into(),
    }
}

/// The leaf's credential, signer and lifetime, made before pass 1.
fn leaf_inputs(
    identifier: &Identifier,
    role: LeafRole,
    clock: &dyn Clock,
) -> Result<(Vec<u8>, LeafSigner, Lifetime), MlsError> {
    let credential = LeafCredential {
        identifier: *identifier,
        role,
    }
    .to_bytes()?;
    let leaf_signer = LeafSigner::new(SCP_CIPHERSUITE.signature_algorithm())
        .map_err(|e| MlsError::KeyPackageGenerationFailed(format!("leaf signer: {e}")))?;
    Ok((credential, leaf_signer, attestation_lifetime(clock)?))
}

/// The `Lifetime` `clock` gives a `KeyPackage` minted now, which every mint
/// takes as its attestation window (§9.5.2 fields 9 and 10, §9.7.1 check 11),
/// checked against check 12: non-empty and no longer than
/// [`MAX_KEYPACKAGE_ATTESTATION_LIFETIME`].
///
/// # Errors
///
/// [`MlsError::KeyPackageLifetimeInvalid`] if the window is empty or longer
/// than the cap.
fn attestation_lifetime(clock: &dyn Clock) -> Result<Lifetime, MlsError> {
    let lifetime = key_package_lifetime(clock);
    let (not_before, not_after) = (lifetime.not_before(), lifetime.not_after());
    match not_after.checked_sub(not_before) {
        Some(range) if range > 0 && range <= MAX_KEYPACKAGE_ATTESTATION_LIFETIME => Ok(lifetime),
        _ => Err(MlsError::KeyPackageLifetimeInvalid {
            not_before,
            not_after,
            now: clock.now_secs(),
        }),
    }
}

/// The unsigned attestation over a built leaf's keys.
fn unsigned_attestation(
    identifier: &Identifier,
    role: LeafRole,
    built: &BuiltLeaf,
    wrapping_key: &MlKem1024P384PublicKey,
    active_key: CompositePublicKey,
) -> UnsignedLeafAttestation {
    UnsignedLeafAttestation {
        identifier: *identifier,
        leaf_signature_key: built.signature_key,
        leaf_encryption_key: built.encryption_key,
        init_key_binding: built.init_key_binding,
        wrapping_key: wrapping_key.clone(),
        role,
        active_key,
        issued_at: built.not_before,
        expires_at: built.not_after,
    }
}

/// The leaf extensions: `0xFF01`, and `0xFF03` when `attestation` is given.
fn leaf_extensions(
    wrapping_key: &MlKem1024P384PublicKey,
    attestation: Option<&LeafAttestation>,
) -> Result<Extensions<LeafNode>, MlsError> {
    let mut extensions = vec![make_wrapping_key_extension(wrapping_key)];
    extensions.extend(attestation.map(LeafAttestation::to_extension));
    Extensions::<LeafNode>::from_vec(extensions)
        .map_err(|e| MlsError::ExtensionError(format!("attested leaf extensions: {e}")))
}

/// The `CredentialWithKey` of the leaf.
fn credential_with_key(credential: &[u8], signer: &LeafSigner) -> CredentialWithKey {
    CredentialWithKey {
        credential: BasicCredential::new(credential.to_vec()).into(),
        signature_key: signer.to_public_vec().into(),
    }
}

/// The composite signature key of `signer`.
fn signer_key(signer: &LeafSigner) -> [u8; LEAF_SIGNATURE_KEY_SIZE] {
    *signer.public()
}

/// Builds the `KeyPackage` under `rand`, on `storage`.
fn build_key_package(
    rand: &RecordedRand,
    storage: &InMemoryMlsStorage,
    draft_inputs: (&[u8], &LeafSigner, Lifetime, &MlKem1024P384PublicKey),
    attestation: Option<&LeafAttestation>,
) -> Result<(KeyPackageBundle, BuiltLeaf), MlsError> {
    let (credential, signer, lifetime, wrapping_key) = draft_inputs;
    let crypto = ScpMlsCrypto;
    let provider = AttestedMintProvider {
        crypto: &crypto,
        rand,
        storage,
    };
    let bundle = KeyPackage::builder()
        .leaf_node_capabilities(scp_leaf_capabilities())
        .leaf_node_extensions(leaf_extensions(wrapping_key, attestation)?)
        .key_package_lifetime(lifetime)
        .build(
            SCP_CIPHERSUITE,
            &provider,
            signer,
            credential_with_key(credential, signer),
        )
        .map_err(|e| MlsError::KeyPackageGenerationFailed(e.to_string()))?;
    let key_package = bundle.key_package();
    let leaf = key_package.leaf_node();
    let built = BuiltLeaf {
        signature_key: leaf_public_key(leaf.signature_key().as_slice())?,
        encryption_key: leaf_encryption_key(leaf.encryption_key())?,
        init_key_binding: key_package_binding(&leaf_public_key(
            key_package.hpke_init_key().as_slice(),
        )?),
        not_before: key_package.life_time().not_before(),
        not_after: key_package.life_time().not_after(),
    };
    Ok((bundle, built))
}

/// Pass 1 of the `KeyPackage` mint.
fn draft_key_package(
    identifier: &Identifier,
    wrapping_key: &MlKem1024P384PublicKey,
    clock: &dyn Clock,
    active_key: CompositePublicKey,
) -> Result<LeafDraft, MlsError> {
    let (credential, leaf_signer, lifetime) = leaf_inputs(identifier, LeafRole::Active, clock)?;
    let rand = RecordedRand::recording();
    let built = {
        let storage = InMemoryMlsStorage::default();
        let (_bundle, built) = build_key_package(
            &rand,
            &storage,
            (&credential, &leaf_signer, lifetime, wrapping_key),
            None,
        )?;
        built
    };
    if built.signature_key != signer_key(&leaf_signer) {
        return Err(MlsError::KeyPackageMintNonDeterministic);
    }
    Ok(LeafDraft {
        attestation: unsigned_attestation(
            identifier,
            LeafRole::Active,
            &built,
            wrapping_key,
            active_key,
        ),
        draws: rand.into_draws().map_err(key_package_rand_error)?,
        leaf_signer,
        lifetime,
        credential,
        wrapping_key: wrapping_key.clone(),
    })
}

/// Pass 2 of the `KeyPackage` mint: the build with `attestation`, replayed
/// from `draft`'s draws, and the comparison.
fn finish_key_package(
    draft: LeafDraft,
    attestation: LeafAttestation,
) -> Result<MintedKeyPackage, MlsError> {
    let rand = RecordedRand::replaying(draft.draws);
    let storage = InMemoryMlsStorage::default();
    let (bundle, built) = build_key_package(
        &rand,
        &storage,
        (
            &draft.credential,
            &draft.leaf_signer,
            draft.lifetime,
            &draft.wrapping_key,
        ),
        Some(&attestation),
    )?;
    if built != BuiltLeaf::of(&attestation) || !rand.fully_replayed() {
        return Err(MlsError::KeyPackageMintNonDeterministic);
    }
    Ok(MintedKeyPackage {
        bundle,
        leaf_signer: draft.leaf_signer,
        provider: InMemoryMlsProvider::from_storage(storage),
        attestation,
    })
}

/// A context leaf that pass 1 built, with the group's `group_context`
/// extensions.
struct ContextLeafDraft {
    leaf: LeafDraft,
    group_context_extensions: Extensions<GroupContext>,
}

/// The `group_context` extensions of a founded group: `0xFF02` and the
/// `RequiredCapabilities` every SCP group carries.
fn founding_group_context_extensions(
    context_extension: &ActorContextExtension,
) -> Result<Extensions<GroupContext>, MlsError> {
    let mut extensions = crate::context_extension::group_context_extensions(context_extension)?;
    extensions
        .add(Extension::RequiredCapabilities(
            RequiredCapabilitiesExtension::new(
                &FOUNDING_REQUIRED_EXTENSION_TYPES,
                &FOUNDING_REQUIRED_PROPOSAL_TYPES,
                &[],
            ),
        ))
        .map_err(|e| MlsError::GroupCreationFailed(format!("required capabilities: {e}")))?;
    Ok(extensions)
}

/// Founds the one-member group under `rand`, on `storage`.
fn build_context_group(
    rand: &RecordedRand,
    storage: &InMemoryMlsStorage,
    leaf: (&[u8], &LeafSigner, Lifetime, &MlKem1024P384PublicKey),
    group_context_extensions: Extensions<GroupContext>,
    attestation: Option<&LeafAttestation>,
) -> Result<(MlsGroup, BuiltLeaf), MlsError> {
    let (credential, signer, lifetime, wrapping_key) = leaf;
    let config = MlsGroupCreateConfig::builder()
        .ciphersuite(SCP_CIPHERSUITE)
        .use_ratchet_tree_extension(true)
        .lifetime(lifetime)
        .max_past_epochs(SCP_MAX_PAST_EPOCHS)
        // Capabilities first: `with_leaf_node_extensions` checks each leaf
        // extension type against them (`openmls` `valn0107`).
        .capabilities(scp_leaf_capabilities())
        .with_group_context_extensions(group_context_extensions)
        .with_leaf_node_extensions(leaf_extensions(wrapping_key, attestation)?)
        .map_err(|e| MlsError::GroupCreationFailed(format!("leaf node extensions: {e}")))?
        .build();
    let crypto = ScpMlsCrypto;
    let provider = AttestedMintProvider {
        crypto: &crypto,
        rand,
        storage,
    };
    let group = MlsGroup::new(
        &provider,
        signer,
        &config,
        credential_with_key(credential, signer),
    )
    .map_err(|e| MlsError::GroupCreationFailed(e.to_string()))?;
    let own = group
        .own_leaf_node()
        .ok_or_else(|| MlsError::GroupCreationFailed("founded group has no own leaf".to_owned()))?;
    let LeafNodeSource::KeyPackage(leaf_lifetime) = own.leaf_node_source() else {
        return Err(MlsError::KeyPackageMintNonDeterministic);
    };
    let encryption_key = leaf_encryption_key(own.encryption_key())?;
    let built = BuiltLeaf {
        signature_key: leaf_public_key(own.signature_key().as_slice())?,
        encryption_key,
        init_key_binding: key_package_binding(&encryption_key),
        not_before: leaf_lifetime.not_before(),
        not_after: leaf_lifetime.not_after(),
    };
    if group.own_leaf_index() != LeafNodeIndex::new(0) {
        return Err(MlsError::GroupCreationFailed(
            "the context leaf is not at index 0".to_owned(),
        ));
    }
    Ok((group, built))
}

/// Pass 1 of the founding mint.
fn draft_context_leaf<S>(
    founding: &ContextLeafFounding<'_, S>,
    active_key: CompositePublicKey,
) -> Result<ContextLeafDraft, MlsError> {
    let (credential, leaf_signer, lifetime) =
        leaf_inputs(founding.leaf_operator, LeafRole::Host, founding.clock)?;
    let group_context_extensions = founding_group_context_extensions(founding.context_extension)?;
    let rand = RecordedRand::recording();
    let built = {
        let storage = InMemoryMlsStorage::default();
        let (_group, built) = build_context_group(
            &rand,
            &storage,
            (&credential, &leaf_signer, lifetime, founding.wrapping_key),
            group_context_extensions.clone(),
            None,
        )?;
        built
    };
    if built.signature_key != signer_key(&leaf_signer) {
        return Err(MlsError::KeyPackageMintNonDeterministic);
    }
    Ok(ContextLeafDraft {
        leaf: LeafDraft {
            attestation: unsigned_attestation(
                founding.leaf_operator,
                LeafRole::Host,
                &built,
                founding.wrapping_key,
                active_key,
            ),
            draws: rand.into_draws().map_err(group_rand_error)?,
            leaf_signer,
            lifetime,
            credential,
            wrapping_key: founding.wrapping_key.clone(),
        },
        group_context_extensions,
    })
}

/// Pass 2 of the founding mint: the build with `attestation`, replayed from
/// `draft`'s draws, and the comparison.
fn finish_context_leaf(
    draft: ContextLeafDraft,
    attestation: &LeafAttestation,
) -> Result<ScpMlsGroup, MlsError> {
    let ContextLeafDraft {
        leaf,
        group_context_extensions,
    } = draft;
    let rand = RecordedRand::replaying(leaf.draws);
    let storage = InMemoryMlsStorage::default();
    let (group, built) = build_context_group(
        &rand,
        &storage,
        (
            &leaf.credential,
            &leaf.leaf_signer,
            leaf.lifetime,
            &leaf.wrapping_key,
        ),
        group_context_extensions,
        Some(attestation),
    )?;
    if built != BuiltLeaf::of(attestation) || !rand.fully_replayed() {
        return Err(MlsError::KeyPackageMintNonDeterministic);
    }
    ScpMlsGroup::from_parts(
        group,
        InMemoryMlsProvider::from_storage(storage),
        leaf.leaf_signer,
        crate::group::PendingSigners::none(),
    )
}

fn key_package_rand_error(e: RecordedRandError) -> MlsError {
    MlsError::KeyPackageGenerationFailed(format!("recorded random source: {e}"))
}

fn group_rand_error(e: RecordedRandError) -> MlsError {
    MlsError::GroupCreationFailed(format!("recorded random source: {e}"))
}

/// Why [`RecordedRand`] refused a draw.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub(crate) enum RecordedRandError {
    /// The operating system's random source failed while recording.
    #[error("operating-system random source failed")]
    OsRandom,
    /// A replayed draw asked for another length than the recorded draw at
    /// its position.
    #[error("replayed draw {index} asked for {asked} bytes, recorded {recorded}")]
    LengthMismatch {
        /// The draw's position.
        index: usize,
        /// The length the replay asked for.
        asked: usize,
        /// The length recorded at that position.
        recorded: usize,
    },
    /// The replay asked for a draw after the last recorded one.
    #[error("replay asked for draw {0}, past the recorded draws")]
    Exhausted(usize),
    /// The draws were asked of a replaying source.
    #[error("a replaying source has no draws to hand back")]
    NotRecording,
    /// The source's lock was poisoned by a panic in another draw.
    #[error("random source lock poisoned")]
    Poisoned,
}

/// The draws pass 1 recorded, in order, each in a zeroizing buffer.
pub(crate) struct RecordedDraws(Vec<Zeroizing<Vec<u8>>>);

/// The state of a [`RecordedRand`].
struct RandState {
    replaying: bool,
    draws: Vec<Zeroizing<Vec<u8>>>,
    next: usize,
}

/// The random source of an attested mint: in pass 1 it draws from the
/// operating system and records each draw; in pass 2 it returns the
/// recorded draws in order and refuses any other draw.
pub(crate) struct RecordedRand {
    state: Mutex<RandState>,
}

impl RecordedRand {
    /// A source that draws from the operating system and records.
    pub(crate) const fn recording() -> Self {
        Self {
            state: Mutex::new(RandState {
                replaying: false,
                draws: Vec::new(),
                next: 0,
            }),
        }
    }

    /// A source that replays `draws`.
    pub(crate) fn replaying(draws: RecordedDraws) -> Self {
        Self {
            state: Mutex::new(RandState {
                replaying: true,
                draws: draws.0,
                next: 0,
            }),
        }
    }

    /// The draws a recording source recorded.
    pub(crate) fn into_draws(self) -> Result<RecordedDraws, RecordedRandError> {
        let state = self
            .state
            .into_inner()
            .map_err(|_| RecordedRandError::Poisoned)?;
        if state.replaying {
            return Err(RecordedRandError::NotRecording);
        }
        Ok(RecordedDraws(state.draws))
    }

    /// Whether a replaying source handed back every recorded draw.
    pub(crate) fn fully_replayed(&self) -> bool {
        self.state
            .lock()
            .is_ok_and(|state| state.replaying && state.next == state.draws.len())
    }

    fn draw(&self, len: usize) -> Result<Vec<u8>, RecordedRandError> {
        let mut state = self.state.lock().map_err(|_| RecordedRandError::Poisoned)?;
        let index = state.next;
        if state.replaying {
            let recorded = state
                .draws
                .get(index)
                .ok_or(RecordedRandError::Exhausted(index))?;
            if recorded.len() != len {
                return Err(RecordedRandError::LengthMismatch {
                    index,
                    asked: len,
                    recorded: recorded.len(),
                });
            }
            let out = recorded.to_vec();
            state.next += 1;
            drop(state);
            return Ok(out);
        }
        let mut fresh = Zeroizing::new(vec![0u8; len]);
        getrandom::getrandom(&mut fresh).map_err(|_| RecordedRandError::OsRandom)?;
        let out = fresh.to_vec();
        state.draws.push(fresh);
        state.next += 1;
        drop(state);
        Ok(out)
    }
}

impl OpenMlsRand for RecordedRand {
    type Error = RecordedRandError;

    fn random_array<const N: usize>(&self) -> Result<[u8; N], Self::Error> {
        let bytes = Zeroizing::new(self.draw(N)?);
        <[u8; N]>::try_from(bytes.as_slice()).map_err(|_| RecordedRandError::LengthMismatch {
            index: 0,
            asked: N,
            recorded: bytes.len(),
        })
    }

    fn random_vec(&self, len: usize) -> Result<Vec<u8>, Self::Error> {
        // `openmls` moves the returned vector into a zeroizing `Secret`.
        self.draw(len)
    }
}

/// The provider of one attested build: default crypto, the
/// [`RecordedRand`], and the storage the build writes to.
pub(crate) struct AttestedMintProvider<'a> {
    crypto: &'a ScpMlsCrypto,
    rand: &'a RecordedRand,
    storage: &'a InMemoryMlsStorage,
}

impl OpenMlsProvider for AttestedMintProvider<'_> {
    type CryptoProvider = ScpMlsCrypto;
    type RandProvider = RecordedRand;
    type StorageProvider = InMemoryMlsStorage;

    fn storage(&self) -> &Self::StorageProvider {
        self.storage
    }

    fn crypto(&self) -> &Self::CryptoProvider {
        self.crypto
    }

    fn rand(&self) -> &Self::RandProvider {
        self.rand
    }
}

#[cfg(test)]
mod tests;
