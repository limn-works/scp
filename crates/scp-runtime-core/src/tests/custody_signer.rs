//! A custody-backed [`CompositeCommandSigner`] and the identity whose
//! `Current` `#active` key it holds, for the beside-main composite signer
//! round-trip tests (`09-security-model.md` §9.5; PQ-014 criterion 1).

use std::sync::Arc;

use scp_crypto::composite::CompositePublicKey;
use scp_platform::signer::CompositeCustodySigner;
use scp_platform::testing::InMemoryKeyCustody;
use scp_platform::traits::{KeyCustody, KeyType};
use scp_protocol::test_kel::{Identity, TestResult, incept};

use crate::context::actor::composite_signer::CompositeCommandSigner;

/// An identity whose `Current` `#active` key sits in custody, its signer,
/// and that key's composite public key.
pub struct CustodyIdentity {
    /// The identity: `incept(1, 2, 3)` rotated to the custody key, so key 2
    /// is `Superseded`.
    pub identity: Identity,
    /// The signer over the custody key.
    pub signer: CompositeCommandSigner,
    /// The custody key's composite public key.
    pub active: CompositePublicKey,
}

/// A fresh custody `#active` key (`KeyType::CompositeSigning`) and an
/// identity rotated to it.
pub async fn custody_identity() -> TestResult<CustodyIdentity> {
    let custody = Arc::new(InMemoryKeyCustody::new());
    let handle = custody.generate_keypair(KeyType::CompositeSigning).await?;
    let signer =
        CompositeCommandSigner::from_custody(CompositeCustodySigner::new(custody, handle).await?);
    let active = signer.public_key().clone();
    let identity = incept(1, 2, 3)?.rotate_to(active.clone(), scp_did::KeyCondition::Superseded)?;
    Ok(CustodyIdentity {
        identity,
        signer,
        active,
    })
}
