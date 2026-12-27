//! A custody-backed P-256 [`CommandSigner`] and the identity whose `Current`
//! `#active` key it holds, for the SCP-407 signer round-trip tests.

use std::sync::Arc;

use scp_crypto::SigAlg;
use scp_platform::signer::CustodySigner;
use scp_platform::testing::InMemoryKeyCustody;
use scp_platform::traits::{KeyCustody, KeyType};
use scp_protocol::test_kel::{Identity, TestResult, incept};

use crate::context::actor::signer::CommandSigner;

/// An identity whose `Current` `#active` key sits in custody, its signer,
/// and that key's compressed point.
pub struct CustodyIdentity {
    /// The identity: `incept(1, 2, 3)` rotated to the custody key, so key 2
    /// is `Superseded`.
    pub identity: Identity,
    /// The signer over the custody key.
    pub signer: CommandSigner,
    /// The custody key's compressed point.
    pub active: [u8; 33],
}

/// A fresh custody key and an identity rotated to it.
pub async fn custody_identity() -> TestResult<CustodyIdentity> {
    let custody = Arc::new(InMemoryKeyCustody::new());
    let handle = custody.generate_keypair(KeyType::P256Signing).await?;
    let public_key = custody.public_key(&handle).await?;
    let active = scp_crypto::p256::P256PublicKey::from_sec1(public_key.as_bytes())?.to_compressed();
    let identity = incept(1, 2, 3)?.rotate_to(active, scp_did::KeyCondition::Superseded)?;
    let signer = CommandSigner::from_custody(
        CustodySigner::new(Arc::clone(&custody), handle, SigAlg::EcdsaP256Sha256).await?,
    );
    Ok(CustodyIdentity {
        identity,
        signer,
        active,
    })
}
