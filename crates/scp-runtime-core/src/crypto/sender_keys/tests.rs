//! SCP-407 criterion 4, test 4f: each direct-route family signed through a
//! custody-backed P-256 [`CommandSigner`] verifies under the tree-key arm
//! against a leaf map entry holding the custody's public key, and fails
//! under another context.

use std::collections::BTreeMap;
use std::sync::Arc;

use scp_crypto::SigAlg;
use scp_crypto::p256::P256PublicKey;
use scp_did::{Identifier, SigningKeyId};
use scp_platform::signer::CustodySigner;
use scp_platform::testing::InMemoryKeyCustody;
use scp_platform::traits::{KeyCustody, KeyType};
use scp_protocol::context::tree_key::{
    HeldRef, LeafMap, LeafMapEntry, LeafMaps, LeafStatus, TreeKeyError,
};
use scp_protocol::crypto::hpke::p256::P256Point;
use scp_protocol::crypto::sender_keys::in_group::{
    verify_block_notification_in_group, verify_epoch_advance_in_group, verify_key_request_in_group,
};
use scp_protocol::envelope::inner::in_group::verify_inner_envelope_in_group;
use scp_protocol::envelope::inner::{InnerEnvelopeParams, MessageType, SCP_INNER_ENVELOPE_VERSION};

use super::*;
use crate::envelope::inner::sign::create_inner_envelope_signed_p256;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const CONTEXT: &str = "ctx:custody-round-trip";
const OTHER_CONTEXT: &str = "ctx:another";
const AT: HeldRef = HeldRef {
    epoch: 4,
    leaf_index: 2,
};

/// A custody-backed P-256 signer, the identifier it signs for, and the maps
/// whose entry at [`AT`] holds its custody public key at `Current`.
struct Sender {
    signer: CommandSigner,
    name: String,
    maps: LeafMaps,
}

async fn sender() -> TestResult<Sender> {
    let custody = Arc::new(InMemoryKeyCustody::new());
    let handle = custody.generate_keypair(KeyType::P256Signing).await?;
    let public_key = custody.public_key(&handle).await?;
    let point = P256PublicKey::from_sec1(public_key.as_bytes())?;
    let identifier = Identifier::from_bytes([0x37; 32]);
    let mut maps = LeafMaps::default();
    maps.install(
        AT.epoch,
        LeafMap::new(BTreeMap::from([(
            AT.leaf_index,
            LeafMapEntry {
                identifier,
                active_key: point.to_compressed(),
                signature_key: point.to_uncompressed(),
                status: LeafStatus::Current,
                closed: false,
            },
        )])),
    )?;
    Ok(Sender {
        signer: CommandSigner::from_custody(
            CustodySigner::new(Arc::clone(&custody), handle, SigAlg::EcdsaP256Sha256).await?,
        ),
        name: identifier.to_string(),
        maps,
    })
}

#[tokio::test]
async fn epoch_advance_p256_signer_round_trips() -> TestResult {
    let sender = sender().await?;
    let advance = sign_epoch_advance_p256(
        &EpochAdvanceFields {
            context_id: CONTEXT,
            sender_did: &sender.name,
            epoch: 9,
        },
        &sender.signer,
    )
    .await?;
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
async fn key_request_p256_signer_round_trips() -> TestResult {
    let sender = sender().await?;
    let custody = InMemoryKeyCustody::new();
    let wrapping = custody.generate_keypair(KeyType::HpkeP256).await?;
    let wrapping_pubkey = P256Point::try_from(custody.public_key(&wrapping).await?.as_bytes())?;
    let request = sign_key_request_p256(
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
    .await?;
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
async fn block_notification_p256_signer_round_trips() -> TestResult {
    let sender = sender().await?;
    let notification = sign_block_notification_p256(
        &BlockNotificationFields {
            context_id: CONTEXT,
            blocker: &sender.name,
            blocked: "scp:blocked",
            timestamp: 1_700_000_000_000,
        },
        &sender.signer,
    )
    .await?;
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
async fn inner_envelope_p256_signer_round_trips() -> TestResult {
    let sender = sender().await?;
    let inner = create_inner_envelope_signed_p256(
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

/// An inner envelope naming a role other than `#active` is refused before
/// custody is asked, since the tree-key arm accepts only `#active`.
#[tokio::test]
async fn inner_envelope_p256_refuses_a_role_other_than_active() -> TestResult {
    let sender = sender().await?;
    let result = create_inner_envelope_signed_p256(
        &envelope_params(&sender.name, SigningKeyId::Agent),
        &sender.signer,
    )
    .await;
    assert!(
        matches!(&result, Err(ContextError::CryptoFailed(detail)) if detail.contains("#active")),
        "{result:?}"
    );
    Ok(())
}

/// The envelope carries the version its signature covers: signed at a minor
/// version other than the default, it carries that version and verifies.
#[tokio::test]
async fn inner_envelope_p256_carries_the_signed_version() -> TestResult {
    let sender = sender().await?;
    let version = SCP_INNER_ENVELOPE_VERSION + 1;
    let inner = create_inner_envelope_signed_p256(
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
