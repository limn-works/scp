//! SCP-407 criterion 6: an SCPID response signed through a custody-backed
//! P-256 [`CommandSigner`] verifies under the identity's current key.

use std::time::{Duration, SystemTime};

use scp_protocol::test_kel::TestResult;
use scp_runtime_types::identity::scpid::scpid_challenge;
use scp_runtime_types::identity::scpid_p256::verify_scpid_response_p256;

use super::*;
use crate::test_signer::custody_identity;

#[tokio::test]
async fn scpid_p256_signer_round_trips() -> TestResult {
    let subject = custody_identity().await?;
    let did = subject.identity.identifier.to_string();
    let challenge = scpid_challenge("https://example.com", Duration::from_mins(1))?;
    let response = scpid_sign_p256(&did, &challenge, &subject.signer).await?;
    let authentication = verify_scpid_response_p256(
        &response,
        &challenge,
        &subject.identity.resolved()?,
        SystemTime::now(),
    )?;
    assert_eq!(authentication.did, did);
    Ok(())
}
