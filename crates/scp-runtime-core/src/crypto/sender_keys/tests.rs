//! SCP-407 criterion 4, test 4f, and PQ-014 criterion 1's three forgeries:
//! each direct-route family's composite form signed through a custody-backed
//! [`CompositeCommandSigner`] verifies under the tree-key arm against a leaf
//! map entry holding the custody's public key and fails under another
//! context, and each of the three forgeries a signer can return is refused.

use std::collections::BTreeMap;
use std::sync::Arc;

use scp_crypto::SignatureContext;
use scp_crypto::composite::{CompositePublicKey, CompositeSigningKey};
use scp_crypto::mlkem1024p384::MlKem1024P384PublicKey;
use scp_crypto::signature_field::ScpSignature;
use scp_crypto::signer::{CompositeSigner, SignError};
use scp_did::{Identifier, SigningKeyId};
use scp_platform::signer::CompositeCustodySigner;
use scp_platform::testing::InMemoryKeyCustody;
use scp_platform::traits::{KeyCustody, KeyType};
use scp_protocol::context::tree_key::{
    HeldRef, LEAF_SIGNATURE_KEY_LEN, LeafMap, LeafMapEntry, LeafMaps, LeafStatus, TreeKeyError,
};
use scp_protocol::crypto::sender_keys::in_group::{
    verify_block_notification_in_group, verify_epoch_advance_in_group, verify_key_request_in_group,
};
use scp_protocol::envelope::inner::in_group::verify_inner_envelope_in_group;
use scp_protocol::envelope::inner::{InnerEnvelopeParams, MessageType, SCP_INNER_ENVELOPE_VERSION};
use scp_runtime_types::crypto::forgeries::{Forgery, seeded_key};

use super::*;
use crate::envelope::inner::sign::create_inner_envelope_composite;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

const CONTEXT: &str = "ctx:custody-round-trip";
const OTHER_CONTEXT: &str = "ctx:another";
const AT: HeldRef = HeldRef {
    epoch: 4,
    leaf_index: 2,
};

/// A composite signer, the identifier it signs for, and the maps whose entry
/// at [`AT`] holds its public key at `Current`.
struct Sender {
    signer: CompositeCommandSigner,
    name: String,
    maps: LeafMaps,
}

/// The maps whose entry at [`AT`] holds `active_key` for `identifier`.
fn maps_for(identifier: Identifier, active_key: CompositePublicKey) -> TestResult<LeafMaps> {
    let mut maps = LeafMaps::default();
    maps.install(
        AT.epoch,
        LeafMap::new(BTreeMap::from([(
            AT.leaf_index,
            LeafMapEntry {
                identifier,
                active_key,
                signature_key: Box::new([0x5A; LEAF_SIGNATURE_KEY_LEN]),
                status: LeafStatus::Current,
                closed: false,
            },
        )])),
    )?;
    Ok(maps)
}

/// A sender whose signer is a composite key in a custody.
async fn sender() -> TestResult<Sender> {
    let custody = Arc::new(InMemoryKeyCustody::new());
    let handle = custody.generate_keypair(KeyType::CompositeSigning).await?;
    let signer = CompositeCommandSigner::from_custody(
        CompositeCustodySigner::new(Arc::clone(&custody), handle).await?,
    );
    let identifier = Identifier::from_bytes([0x37; 32]);
    Ok(Sender {
        maps: maps_for(identifier, signer.public_key().clone())?,
        signer,
        name: identifier.to_string(),
    })
}

/// A signer that returns `forgery` of its key's signature in place of the
/// genuine one.
struct ForgingSigner {
    key: CompositeSigningKey,
    forgery: Forgery,
}

impl CompositeSigner for ForgingSigner {
    fn public_key(&self) -> &CompositePublicKey {
        self.key.public_key_ref()
    }

    async fn sign(
        &self,
        preimage: &[u8],
        context: SignatureContext,
    ) -> Result<ScpSignature, SignError> {
        self.forgery
            .sign(&self.key, preimage, context)
            .map_err(|e| SignError::Backend(e.to_string()))
    }
}

/// A sender whose signer returns `forgery`, at a leaf holding the forging
/// key.
fn forging_sender(forgery: Forgery) -> TestResult<Sender> {
    let key = seeded_key(0x41)?;
    let identifier = Identifier::from_bytes([0x38; 32]);
    let maps = maps_for(identifier, key.public_key())?;
    Ok(Sender {
        signer: CompositeCommandSigner::new(Arc::new(ForgingSigner { key, forgery })),
        name: identifier.to_string(),
        maps,
    })
}

async fn epoch_advance(sender: &Sender) -> TestResult<CompositeEpochAdvance> {
    Ok(sign_epoch_advance(
        &EpochAdvanceFields {
            context_id: CONTEXT,
            sender_did: &sender.name,
            epoch: 9,
        },
        &sender.signer,
    )
    .await?)
}

async fn key_request(sender: &Sender) -> TestResult<CompositeKeyRequest> {
    let custody = InMemoryKeyCustody::new();
    let wrapping = custody.generate_keypair(KeyType::HpkeMlKem1024P384).await?;
    let wrapping_pubkey =
        MlKem1024P384PublicKey::from_bytes(custody.public_key(&wrapping).await?.as_bytes())?;
    Ok(sign_key_request(
        &KeyRequestFields {
            context_id: CONTEXT,
            requester_did: &sender.name,
            sender_did: "scp:holder",
            epoch: 3,
            wrapping_pubkey: &wrapping_pubkey,
            nonce: &[0x6B; REQUEST_NONCE_SIZE],
            timestamp: 1_700_000_000,
        },
        &sender.signer,
    )
    .await?)
}

async fn block_notification(sender: &Sender) -> TestResult<CompositeBlockNotification> {
    Ok(sign_block_notification(
        &BlockNotificationFields {
            context_id: CONTEXT,
            blocker: &sender.name,
            blocked: "scp:blocked",
            timestamp: 1_700_000_000_000,
        },
        &sender.signer,
    )
    .await?)
}

#[tokio::test]
async fn epoch_advance_composite_signer_round_trips() -> TestResult {
    let sender = sender().await?;
    let advance = epoch_advance(&sender).await?;
    assert_eq!(advance.signer_key_ref, SigningKeyId::Active);
    assert_eq!(
        verify_epoch_advance_in_group(&advance, &sender.maps, AT, CONTEXT),
        Ok(())
    );
    assert_eq!(
        verify_epoch_advance_in_group(&advance, &sender.maps, AT, OTHER_CONTEXT),
        Err(TreeKeyError::SignatureInvalid)
    );
    Ok(())
}

#[tokio::test]
async fn key_request_composite_signer_round_trips() -> TestResult {
    let sender = sender().await?;
    let request = key_request(&sender).await?;
    assert_eq!(
        verify_key_request_in_group(&request, &sender.maps, AT, CONTEXT),
        Ok(())
    );
    assert_eq!(
        verify_key_request_in_group(&request, &sender.maps, AT, OTHER_CONTEXT),
        Err(TreeKeyError::SignatureInvalid)
    );
    Ok(())
}

#[tokio::test]
async fn block_notification_composite_signer_round_trips() -> TestResult {
    let sender = sender().await?;
    let notification = block_notification(&sender).await?;
    assert_eq!(notification.notification_type, "block");
    assert_eq!(notification.signing_key_id, SigningKeyId::Active);
    assert_eq!(
        verify_block_notification_in_group(&notification, &sender.maps, AT, CONTEXT),
        Ok(())
    );
    assert_eq!(
        verify_block_notification_in_group(&notification, &sender.maps, AT, OTHER_CONTEXT),
        Err(TreeKeyError::SignatureInvalid)
    );
    Ok(())
}

/// `forgery` returned by the signer (over the preimage's SHA-256, under
/// another context string, or with only its P-384 part valid) is refused on
/// the epoch advance; the genuine signature of the same key verifies
/// (positive control).
async fn epoch_advance_refuses(forgery: Forgery) -> TestResult {
    let sender = forging_sender(forgery)?;
    let advance = epoch_advance(&sender).await?;
    assert_eq!(
        verify_epoch_advance_in_group(&advance, &sender.maps, AT, CONTEXT),
        Err(TreeKeyError::SignatureInvalid),
        "{forgery:?}"
    );
    let genuine = genuine_sender()?;
    let advance = epoch_advance(&genuine).await?;
    assert_eq!(
        verify_epoch_advance_in_group(&advance, &genuine.maps, AT, CONTEXT),
        Ok(())
    );
    Ok(())
}

/// The epoch advance signed over its preimage's SHA-256 is refused.
#[tokio::test]
async fn epoch_advance_refuses_signature_over_digest() -> TestResult {
    epoch_advance_refuses(Forgery::OverDigest).await
}

/// The epoch advance signed under another context string is refused.
#[tokio::test]
async fn epoch_advance_refuses_signature_under_other_context_string() -> TestResult {
    epoch_advance_refuses(Forgery::OtherContext).await
}

/// The epoch advance whose signature's P-384 part alone verifies is
/// refused.
#[tokio::test]
async fn epoch_advance_refuses_signature_p384_part_only() -> TestResult {
    epoch_advance_refuses(Forgery::P384Only).await
}

/// As [`epoch_advance_refuses`], for the key request.
async fn key_request_refuses(forgery: Forgery) -> TestResult {
    let sender = forging_sender(forgery)?;
    let request = key_request(&sender).await?;
    assert_eq!(
        verify_key_request_in_group(&request, &sender.maps, AT, CONTEXT),
        Err(TreeKeyError::SignatureInvalid),
        "{forgery:?}"
    );
    let genuine = genuine_sender()?;
    let request = key_request(&genuine).await?;
    assert_eq!(
        verify_key_request_in_group(&request, &genuine.maps, AT, CONTEXT),
        Ok(())
    );
    Ok(())
}

/// The key request signed over its preimage's SHA-256 is refused.
#[tokio::test]
async fn key_request_refuses_signature_over_digest() -> TestResult {
    key_request_refuses(Forgery::OverDigest).await
}

/// The key request signed under another context string is refused.
#[tokio::test]
async fn key_request_refuses_signature_under_other_context_string() -> TestResult {
    key_request_refuses(Forgery::OtherContext).await
}

/// The key request whose signature's P-384 part alone verifies is
/// refused.
#[tokio::test]
async fn key_request_refuses_signature_p384_part_only() -> TestResult {
    key_request_refuses(Forgery::P384Only).await
}

/// As [`epoch_advance_refuses`], for the block notification.
async fn block_notification_refuses(forgery: Forgery) -> TestResult {
    let sender = forging_sender(forgery)?;
    let notification = block_notification(&sender).await?;
    assert_eq!(
        verify_block_notification_in_group(&notification, &sender.maps, AT, CONTEXT),
        Err(TreeKeyError::SignatureInvalid),
        "{forgery:?}"
    );
    let genuine = genuine_sender()?;
    let notification = block_notification(&genuine).await?;
    assert_eq!(
        verify_block_notification_in_group(&notification, &genuine.maps, AT, CONTEXT),
        Ok(())
    );
    Ok(())
}

/// The block notification signed over its preimage's SHA-256 is refused.
#[tokio::test]
async fn block_notification_refuses_signature_over_digest() -> TestResult {
    block_notification_refuses(Forgery::OverDigest).await
}

/// The block notification signed under another context string is refused.
#[tokio::test]
async fn block_notification_refuses_signature_under_other_context_string() -> TestResult {
    block_notification_refuses(Forgery::OtherContext).await
}

/// The block notification whose signature's P-384 part alone verifies is
/// refused.
#[tokio::test]
async fn block_notification_refuses_signature_p384_part_only() -> TestResult {
    block_notification_refuses(Forgery::P384Only).await
}

/// The forging sender's key, signing genuinely.
fn genuine_sender() -> TestResult<Sender> {
    let key = seeded_key(0x41)?;
    let identifier = Identifier::from_bytes([0x38; 32]);
    let maps = maps_for(identifier, key.public_key())?;
    Ok(Sender {
        signer: CompositeCommandSigner::new(Arc::new(key)),
        name: identifier.to_string(),
        maps,
    })
}

fn envelope_params(sender_did: &str, signing_key_id: SigningKeyId) -> InnerEnvelopeParams<'_> {
    envelope_params_at(sender_did, signing_key_id, SCP_INNER_ENVELOPE_VERSION)
}

fn envelope_params_at(
    sender_did: &str,
    signing_key_id: SigningKeyId,
    version: u16,
) -> InnerEnvelopeParams<'_> {
    InnerEnvelopeParams {
        version,
        context_id: CONTEXT,
        sender_did,
        epoch: AT.epoch,
        generation: 5,
        sequence: 6,
        timestamp: 1_700_000_000_000,
        message_type: MessageType::Content,
        payload: b"round trip",
        provenance: None,
        signing_key_id,
    }
}

#[tokio::test]
async fn inner_envelope_composite_signer_round_trips() -> TestResult {
    let sender = sender().await?;
    let inner = create_inner_envelope_composite(
        &envelope_params(&sender.name, SigningKeyId::Active),
        &sender.signer,
    )
    .await?;
    assert_eq!(
        verify_inner_envelope_in_group(&inner, &sender.maps, AT, CONTEXT),
        Ok(())
    );
    assert_eq!(
        verify_inner_envelope_in_group(&inner, &sender.maps, AT, OTHER_CONTEXT),
        Err(TreeKeyError::ContextMismatch)
    );
    Ok(())
}

/// The envelope carries the version its signature covers: signed at a minor
/// version other than the default, it carries that version and verifies.
#[tokio::test]
async fn inner_envelope_carries_the_signed_version() -> TestResult {
    let sender = sender().await?;
    let version = SCP_INNER_ENVELOPE_VERSION + 1;
    let inner = create_inner_envelope_composite(
        &envelope_params_at(&sender.name, SigningKeyId::Active, version),
        &sender.signer,
    )
    .await?;
    assert_eq!(inner.version, version);
    assert_eq!(
        verify_inner_envelope_in_group(&inner, &sender.maps, AT, CONTEXT),
        Ok(())
    );
    Ok(())
}
