//! The `16-test-infrastructure.md` §16.12.3a suite over each method of the
//! headless copyable next-set custody (`09-security-model.md` §9.7.4.1
//! item 4): one module per method, each a fresh `HeadlessBackupCustody`
//! over a fresh encrypted in-memory store, under declarations each method's
//! condition admits on `Headless`.

use std::sync::Arc;

use scp_did::{CopyableMethod, PaperCustodian, PassphraseResidence, ShareDomain};
use scp_platform::encrypting_adapter::EncryptingAdapter;
use scp_platform::headless_backup::{
    HeadlessBackupConfig, HeadlessBackupCustody, HeadlessBackupError, HeadlessRecord,
    NextSetCustodyClaims,
};
use scp_platform::in_memory::InMemoryStorage;
use zeroize::Zeroizing;

type Store = Arc<EncryptingAdapter<InMemoryStorage>>;

/// A fresh custody of `method` over a fresh store, on the test's runtime.
async fn custody(
    method: CopyableMethod,
) -> Result<HeadlessBackupCustody<Store>, HeadlessBackupError> {
    let runtime = tokio::runtime::Handle::try_current()
        .map_err(|e| HeadlessBackupError::Unavailable(e.to_string()))?;
    HeadlessBackupCustody::open(HeadlessBackupConfig {
        profile: scp_did::CustodyProfile::Headless,
        method,
        store: Arc::new(EncryptingAdapter::new(
            InMemoryStorage::new(),
            Zeroizing::new([3; 32]),
        )),
        claims: NextSetCustodyClaims::new(),
        record: HeadlessRecord::Create,
        runtime,
    })
    .await
}

mod encrypted {
    use super::{CopyableMethod, PassphraseResidence, custody};

    scp_testing::next_set_custody_conformance!(async custody(CopyableMethod::Encrypted {
        passphrase: PassphraseResidence::EnteredAtEachRecovery,
    }));
}

mod shamir {
    use super::{CopyableMethod, ShareDomain, custody};

    scp_testing::next_set_custody_conformance!(async custody(CopyableMethod::Shamir {
        shares: [ShareDomain::Independent; 5],
    }));
}

mod paper {
    use super::{CopyableMethod, PaperCustodian, custody};

    scp_testing::next_set_custody_conformance!(async custody(CopyableMethod::Paper {
        custodian: PaperCustodian::Human,
    }));
}
