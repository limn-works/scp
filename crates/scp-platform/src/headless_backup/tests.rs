//! The headless custody's declarations, record, sealing window, restore and
//! failure paths (`09-security-model.md` §9.7.4.1 item 4;
//! `17-persistence-and-storage.md` §17.3). The conformance suite in
//! scp-testing runs the shared cases over each method.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use scp_crypto::p256::{P256PublicKey, verify_prehash_strict};
use scp_did::{
    CopyableMethod, CopyableRefusal, CustodyProfile, IsolationDomain, PaperCustodian,
    PassphraseResidence, RpOrigin, RpOriginConfig, ShareDomain,
};
use scp_kel::{
    CustodyProbe, IndexedSignature, KeyEventSignError, KeyEventSigner, SigningChange,
    prerotation_commitment,
};
use zeroize::Zeroizing;

use super::{
    HeadlessBackupConfig, HeadlessBackupCustody, HeadlessBackupError, HeadlessRecord,
    NextSetCustodyClaims, bip39, encrypted, shamir,
};
use crate::encrypted::EncryptedStorage;
use crate::error::PlatformError;
use crate::traits::{
    ArtifactRefusal, BackupArtifact, BackupRequest, NextSetCustody, NextSetCustodyError,
    NextSetKeyHandle, PassphraseSource, PreRotationCustodyKind, RestoreMaterial, RestorePurpose,
    Storage,
};

type TestResult = Result<(), Box<dyn std::error::Error + Send + Sync>>;

/// Vector 142's and Vector 143's key: §25.2's tertiary scalar.
const SCALAR: &str = "55118deda48fbb900efe9692e644dc5971211c8d3dfcc50f117d842c6056be4f";
/// The pre-rotation commitment of that key (spec 25 Vector 142).
const COMMITMENT: &str = "421be508c6ed135a9737895007e5ba16f9542e1b3440f6d00a515de80a3e43eb";
/// Spec 25 Vector 143's 24 words.
const WORDS: &str = "fence midnight kiwi empower wing siege desk spot napkin cram damage real \
                     bamboo mixture crunch sauce shallow joy garage analyst ship clip weird update";
/// Spec 25 Vector 142's shares 2, 4 and 5.
const SHARES_245: [&str; 3] = [
    "0102141d853deb7c436d15959ce65b815720e0dba8721af7ce252eb35163c0bb8356",
    "0104a40d76ce5d04c37ac304f94ff871fe930ad1a88ea03c1a7447097fa30dd7282b",
    "010524864cb555b88eab7f34d0168a079d250c01442607e863cad0535ae31d242be6",
];
/// The P-256 group order n.
const ORDER: &str = "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551";
/// n + 1.
const ORDER_PLUS_1: &str = "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632552";

/// An encrypted store double whose writes, reads and existence checks fail,
/// hold or lie on request, with the instance's claim table for it.
#[derive(Default)]
struct TestStore {
    map: Mutex<HashMap<String, Vec<u8>>>,
    fail_writes: AtomicBool,
    /// A write waits for `release` before it commits.
    hold_before_commit: AtomicBool,
    /// A write commits, signals `committed`, then waits for `release`.
    hold_after_commit: AtomicBool,
    committed: tokio::sync::Notify,
    release: tokio::sync::Notify,
    report_exists: AtomicBool,
    claims: NextSetCustodyClaims,
}

impl TestStore {
    fn put(&self, key: &str, value: Vec<u8>) {
        if let Ok(mut map) = self.map.lock() {
            map.insert(key.to_owned(), value);
        }
    }

    fn keys(&self) -> Vec<String> {
        self.map
            .lock()
            .map_or_default(|map| map.keys().cloned().collect())
    }

    fn locked(&self) -> Result<std::sync::MutexGuard<'_, HashMap<String, Vec<u8>>>, PlatformError> {
        self.map
            .lock()
            .map_err(|e| PlatformError::StorageError(e.to_string()))
    }
}

impl crate::encrypted::private::Sealed for TestStore {}
impl EncryptedStorage for TestStore {}

impl Storage for TestStore {
    fn store(
        &self,
        key: &str,
        data: &[u8],
    ) -> impl Future<Output = Result<(), PlatformError>> + Send {
        let (key, data) = (key.to_owned(), data.to_vec());
        async move {
            if self.hold_before_commit.load(Ordering::SeqCst) {
                self.release.notified().await;
            }
            if self.fail_writes.load(Ordering::SeqCst) {
                return Err(PlatformError::StorageError("injected write failure".into()));
            }
            self.locked().map(|mut map| {
                map.insert(key, data);
            })?;
            if self.hold_after_commit.load(Ordering::SeqCst) {
                self.committed.notify_one();
                self.release.notified().await;
            }
            Ok(())
        }
    }

    fn retrieve(
        &self,
        key: &str,
    ) -> impl Future<Output = Result<Option<Vec<u8>>, PlatformError>> + Send {
        std::future::ready(self.locked().map(|map| map.get(key).cloned()))
    }

    fn delete(&self, key: &str) -> impl Future<Output = Result<(), PlatformError>> + Send {
        std::future::ready(self.locked().map(|mut map| {
            map.remove(key);
        }))
    }

    fn list_keys(
        &self,
        prefix: &str,
    ) -> impl Future<Output = Result<Vec<String>, PlatformError>> + Send {
        std::future::ready(self.locked().map(|map| {
            map.keys()
                .filter(|key| key.starts_with(prefix))
                .cloned()
                .collect()
        }))
    }

    fn delete_prefix(
        &self,
        prefix: &str,
    ) -> impl Future<Output = Result<u64, PlatformError>> + Send {
        std::future::ready(self.locked().map(|mut map| {
            let before = map.len();
            map.retain(|key, _| !key.starts_with(prefix));
            u64::try_from(before - map.len()).unwrap_or(u64::MAX)
        }))
    }

    fn exists(&self, key: &str) -> impl Future<Output = Result<bool, PlatformError>> + Send {
        let lie = self.report_exists.load(Ordering::SeqCst);
        std::future::ready(self.locked().map(|map| lie || map.contains_key(key)))
    }
}

fn array<const N: usize>(text: &str) -> Result<[u8; N], Box<dyn std::error::Error + Send + Sync>> {
    let bytes = hex::decode(text)?;
    <[u8; N]>::try_from(bytes.as_slice()).map_err(|_| "fixture length".into())
}

const SHAMIR: CopyableMethod = CopyableMethod::Shamir {
    shares: [ShareDomain::Independent; 5],
};
const PAPER: CopyableMethod = CopyableMethod::Paper {
    custodian: PaperCustodian::Human,
};
const ENCRYPTED: CopyableMethod = CopyableMethod::Encrypted {
    passphrase: PassphraseResidence::EnteredAtEachRecovery,
};

fn config(
    store: &Arc<TestStore>,
    method: CopyableMethod,
    record: HeadlessRecord,
) -> Result<HeadlessBackupConfig<Arc<TestStore>>, Box<dyn std::error::Error + Send + Sync>> {
    Ok(HeadlessBackupConfig {
        profile: CustodyProfile::Headless,
        method,
        store: Arc::clone(store),
        claims: store.claims.clone(),
        record,
        runtime: tokio::runtime::Handle::try_current()?,
    })
}

async fn create(
    store: &Arc<TestStore>,
    method: CopyableMethod,
) -> Result<HeadlessBackupCustody<Arc<TestStore>>, Box<dyn std::error::Error + Send + Sync>> {
    Ok(HeadlessBackupCustody::open(config(store, method, HeadlessRecord::Create)?).await?)
}

async fn reopen(
    store: &Arc<TestStore>,
    method: CopyableMethod,
    custody_id: [u8; 16],
) -> Result<HeadlessBackupCustody<Arc<TestStore>>, HeadlessBackupError> {
    let config = config(store, method, HeadlessRecord::Reopen { custody_id })
        .map_err(|e| HeadlessBackupError::Unavailable(e.to_string()))?;
    HeadlessBackupCustody::open(config).await
}

fn request(method: CopyableMethod) -> BackupRequest {
    match method {
        CopyableMethod::Encrypted { .. } => BackupRequest::Encrypted {
            passphrase: PassphraseSource::Generate,
        },
        CopyableMethod::Shamir { .. } => BackupRequest::Shamir,
        CopyableMethod::Paper { .. } => BackupRequest::Paper,
    }
}

/// The material a restore takes from `artifact`: the first three shares of
/// a split.
fn material(artifact: BackupArtifact) -> RestoreMaterial {
    match artifact {
        BackupArtifact::Shamir { shares } => {
            let [one, two, three, _, _] = shares;
            RestoreMaterial::Shamir {
                shares: [one, two, three],
            }
        }
        BackupArtifact::Paper { words } => RestoreMaterial::Paper { words },
        BackupArtifact::Encrypted { backup, passphrase } => {
            RestoreMaterial::Encrypted { backup, passphrase }
        }
    }
}

fn change() -> Result<SigningChange, Box<dyn std::error::Error + Send + Sync>> {
    let preimage = hex::decode(scp_testing::conformance::key_custody::V41_PREIMAGE_HEX)?;
    SigningChange::inception(&preimage).map_err(|e| format!("Vector 41's preimage: {e:?}").into())
}

fn browser() -> Result<CustodyProfile, Box<dyn std::error::Error + Send + Sync>> {
    Ok(CustodyProfile::Browser {
        origin: RpOrigin::new(RpOriginConfig {
            effective_domain: "app.example.org".to_owned(),
            rp_id: "example.org".to_owned(),
        })?,
    })
}

/// Generates and seals a key, returning its handle, artifact and point.
async fn sealed(
    custody: &HeadlessBackupCustody<Arc<TestStore>>,
    method: CopyableMethod,
) -> Result<(NextSetKeyHandle, BackupArtifact, [u8; 33]), Box<dyn std::error::Error + Send + Sync>>
{
    let handle = custody.generate().await?;
    let artifact = custody.seal_backup(&handle, request(method)).await?;
    let point = custody.reveal_public_key(&handle).await?;
    Ok((handle, artifact, point))
}

// ── Declarations (criteria 5, 6 and 8) ──

#[tokio::test]
async fn shamir_offered_with_three_independent_shares() -> TestResult {
    let store = Arc::new(TestStore::default());
    let shares = [
        ShareDomain::OperationalHost,
        ShareDomain::Independent,
        ShareDomain::OperationalHost,
        ShareDomain::Independent,
        ShareDomain::Independent,
    ];
    let custody = create(&store, CopyableMethod::Shamir { shares }).await?;
    assert_eq!(
        custody.custody_kind(),
        PreRotationCustodyKind::ShamirSecretSharing
    );
    Ok(())
}

#[tokio::test]
async fn shamir_refused_with_two_independent_shares() -> TestResult {
    let store = Arc::new(TestStore::default());
    let shares = [
        ShareDomain::Independent,
        ShareDomain::OperationalHost,
        ShareDomain::OperationalHost,
        ShareDomain::Independent,
        ShareDomain::OperationalHost,
    ];
    let outcome = HeadlessBackupCustody::open(config(
        &store,
        CopyableMethod::Shamir { shares },
        HeadlessRecord::Create,
    )?)
    .await;
    assert_eq!(
        outcome.err(),
        Some(HeadlessBackupError::NotOffered(
            CopyableRefusal::TooFewIndependentShares { independent: 2 }
        ))
    );
    assert!(store.keys().is_empty(), "a refused open writes no record");
    Ok(())
}

#[tokio::test]
async fn shamir_refused_with_every_share_local() -> TestResult {
    let store = Arc::new(TestStore::default());
    let method = CopyableMethod::Shamir {
        shares: [ShareDomain::OperationalHost; 5],
    };
    let outcome =
        HeadlessBackupCustody::open(config(&store, method, HeadlessRecord::Create)?).await;
    assert_eq!(
        outcome.err(),
        Some(HeadlessBackupError::NotOffered(
            CopyableRefusal::TooFewIndependentShares { independent: 0 }
        ))
    );
    Ok(())
}

#[tokio::test]
async fn paper_offered_as_human_custody() -> TestResult {
    let store = Arc::new(TestStore::default());
    let custody = create(&store, PAPER).await?;
    assert_eq!(
        custody.custody_kind(),
        PreRotationCustodyKind::PaperBackupBip39
    );
    Ok(())
}

#[tokio::test]
async fn paper_refused_on_unattended_server() -> TestResult {
    let store = Arc::new(TestStore::default());
    let method = CopyableMethod::Paper {
        custodian: PaperCustodian::UnattendedServer,
    };
    let outcome =
        HeadlessBackupCustody::open(config(&store, method, HeadlessRecord::Create)?).await;
    assert_eq!(
        outcome.err(),
        Some(HeadlessBackupError::NotOffered(
            CopyableRefusal::PaperOnUnattendedServer
        ))
    );
    Ok(())
}

#[tokio::test]
async fn encrypted_offered_with_kek_isolation() -> TestResult {
    for domain in [
        IsolationDomain::Kms,
        IsolationDomain::Hsm,
        IsolationDomain::SecondDevice,
    ] {
        let store = Arc::new(TestStore::default());
        let method = CopyableMethod::Encrypted {
            passphrase: PassphraseResidence::KekIsolated { domain },
        };
        let custody = create(&store, method).await?;
        assert_eq!(
            custody.custody_kind(),
            PreRotationCustodyKind::EncryptedOfflineBackup
        );
    }
    Ok(())
}

#[tokio::test]
async fn encrypted_offered_when_entered_at_each_recovery() -> TestResult {
    let store = Arc::new(TestStore::default());
    let custody = create(&store, ENCRYPTED).await?;
    assert_eq!(
        custody.custody_kind(),
        PreRotationCustodyKind::EncryptedOfflineBackup
    );
    Ok(())
}

#[tokio::test]
async fn encrypted_refused_when_server_reachable() -> TestResult {
    let store = Arc::new(TestStore::default());
    let method = CopyableMethod::Encrypted {
        passphrase: PassphraseResidence::ServerReachable,
    };
    let outcome =
        HeadlessBackupCustody::open(config(&store, method, HeadlessRecord::Create)?).await;
    assert_eq!(
        outcome.err(),
        Some(HeadlessBackupError::NotOffered(
            CopyableRefusal::ServerReachablePassphrase
        ))
    );
    assert_eq!(store.keys(), [] as [String; 0]);
    Ok(())
}

/// A seal that names an empty supplied passphrase refuses it and leaves the
/// key sealable; a supplied passphrase then seals, and its artifact carries
/// that passphrase.
#[tokio::test]
async fn seal_refuses_an_empty_passphrase() -> TestResult {
    let store = Arc::new(TestStore::default());
    let custody = create(&store, ENCRYPTED).await?;
    let handle = custody.generate().await?;
    let empty = BackupRequest::Encrypted {
        passphrase: PassphraseSource::Supplied(Zeroizing::new(String::new())),
    };
    assert!(matches!(
        custody.seal_backup(&handle, empty).await,
        Err(NextSetCustodyError::EmptyPassphrase)
    ));
    assert!(matches!(
        custody.reveal_public_key(&handle).await,
        Err(NextSetCustodyError::BackupNotSealed)
    ));
    let supplied = BackupRequest::Encrypted {
        passphrase: PassphraseSource::Supplied(Zeroizing::new("caf\u{e9}".to_owned())),
    };
    let BackupArtifact::Encrypted { backup, passphrase } =
        custody.seal_backup(&handle, supplied).await?
    else {
        return Err("an encrypted artifact".into());
    };
    assert_eq!(passphrase.as_str(), "caf\u{e9}");
    let point = custody.reveal_public_key(&handle).await?;
    // The decomposed form of the same passphrase restores the key.
    let material = RestoreMaterial::Encrypted {
        backup,
        passphrase: Zeroizing::new("cafe\u{301}".to_owned()),
    };
    let restored = custody
        .restore(
            material,
            prerotation_commitment(&point),
            RestorePurpose::Probe,
        )
        .await?;
    assert_eq!(custody.reveal_public_key(&restored).await?, point);
    Ok(())
}

#[tokio::test]
async fn open_refuses_every_profile_but_headless() -> TestResult {
    for profile in [CustodyProfile::Desktop, CustodyProfile::Mobile, browser()?] {
        let store = Arc::new(TestStore::default());
        let mut config = config(&store, SHAMIR, HeadlessRecord::Create)?;
        config.profile = profile.clone();
        let outcome = HeadlessBackupCustody::open(config).await;
        assert_eq!(
            outcome.err(),
            Some(HeadlessBackupError::NotHeadless),
            "{profile}"
        );
        assert!(store.keys().is_empty(), "{profile}: no record");
    }
    Ok(())
}

// ── Known answers through the custody (criteria 2 and 3) ──

#[tokio::test]
async fn shamir_restore_matches_vector_142() -> TestResult {
    let store = Arc::new(TestStore::default());
    let custody = create(&store, SHAMIR).await?;
    let shares = [
        Zeroizing::new(array(SHARES_245[0])?),
        Zeroizing::new(array(SHARES_245[1])?),
        Zeroizing::new(array(SHARES_245[2])?),
    ];
    let commitment = array::<32>(COMMITMENT)?;
    let handle = custody
        .restore(
            RestoreMaterial::Shamir { shares },
            commitment,
            RestorePurpose::Rotation,
        )
        .await?;
    let point = custody.reveal_public_key(&handle).await?;
    assert_eq!(prerotation_commitment(&point), commitment);
    Ok(())
}

/// Spec 25 §25.40 Vector 141's backup, through `restore` under either
/// passphrase form, returns a handle whose key is the vector's key.
#[tokio::test]
async fn encrypted_restore_matches_vector_141() -> TestResult {
    const BACKUP: &str = concat!(
        "01609e8876ba510e8285941f8b2e3647d87848cb9d4baa274d99f6b234efb8762c2acde5730f2a2768",
        "c7683235eb2fea4c621a304b72a5a0057c24b0d46d1750c58f0e804aa8aadb893985c203"
    );
    let store = Arc::new(TestStore::default());
    let custody = create(&store, ENCRYPTED).await?;
    let commitment = array::<32>(COMMITMENT)?;
    let expected = scp_crypto::p256::P256SecretKey::from_scalar_bytes(&array(SCALAR)?)?
        .public_key()
        .to_compressed();
    for passphrase in ["caf\u{e9}", "cafe\u{301}"] {
        let material = RestoreMaterial::Encrypted {
            backup: array(BACKUP)?,
            passphrase: Zeroizing::new(passphrase.to_owned()),
        };
        let handle = custody
            .restore(material, commitment, RestorePurpose::Rotation)
            .await?;
        assert_eq!(custody.reveal_public_key(&handle).await?, expected);
    }
    Ok(())
}

#[test]
fn paper_matches_vector_143() -> TestResult {
    let scalar = array::<32>(SCALAR)?;
    assert_eq!(
        bip39::encode_32(&scalar).as_deref().map(String::as_str),
        Some(WORDS)
    );
    assert_eq!(*bip39::decode_24(WORDS)?, scalar);
    Ok(())
}

#[tokio::test]
async fn paper_restore_matches_vector_143() -> TestResult {
    let store = Arc::new(TestStore::default());
    let custody = create(&store, PAPER).await?;
    let commitment = array::<32>(COMMITMENT)?;
    let words = Zeroizing::new(WORDS.to_owned());
    let handle = custody
        .restore(
            RestoreMaterial::Paper { words },
            commitment,
            RestorePurpose::Probe,
        )
        .await?;
    assert_eq!(
        prerotation_commitment(&custody.reveal_public_key(&handle).await?),
        commitment
    );
    Ok(())
}

// ── The sealing window and restore (criteria 9, 12 and 13) ──

#[tokio::test]
async fn sealing_window_holds_for_each_method() -> TestResult {
    for method in [ENCRYPTED, SHAMIR, PAPER] {
        let store = Arc::new(TestStore::default());
        let custody = create(&store, method).await?;
        let handle = custody.generate().await?;
        assert!(matches!(
            custody.reveal_public_key(&handle).await,
            Err(NextSetCustodyError::BackupNotSealed)
        ));
        let probe = CustodyProbe::fresh()?;
        assert!(matches!(
            custody.sign_probe(&handle, &probe).await,
            Err(KeyEventSignError::NotRestored)
        ));
        assert!(matches!(
            custody.sign_change(&handle, &change()?).await,
            Err(KeyEventSignError::NotRestored)
        ));
        let other = match method {
            CopyableMethod::Shamir { .. } | CopyableMethod::Encrypted { .. } => {
                BackupRequest::Paper
            }
            CopyableMethod::Paper { .. } => BackupRequest::Shamir,
        };
        assert!(matches!(
            custody.seal_backup(&handle, other).await,
            Err(NextSetCustodyError::MethodNotOffered)
        ));
        let artifact = custody.seal_backup(&handle, request(method)).await?;
        assert!(matches!(
            custody.seal_backup(&handle, request(method)).await,
            Err(NextSetCustodyError::BackupWindowClosed)
        ));
        let point = custody.reveal_public_key(&handle).await?;
        assert!(matches!(
            custody.sign_probe(&handle, &probe).await,
            Err(KeyEventSignError::NotRestored)
        ));
        assert!(matches!(
            custody.sign_change(&handle, &change()?).await,
            Err(KeyEventSignError::NotRestored)
        ));
        let restored = custody
            .restore(
                material(artifact),
                prerotation_commitment(&point),
                RestorePurpose::Rotation,
            )
            .await?;
        assert_ne!(restored, handle);
        assert_eq!(custody.reveal_public_key(&restored).await?, point);
        assert!(matches!(
            custody.seal_backup(&restored, request(method)).await,
            Err(NextSetCustodyError::BackupWindowClosed)
        ));
        let change = change()?;
        let IndexedSignature::Raw { signature } = custody.sign_change(&restored, &change).await?
        else {
            return Err("a raw signature".into());
        };
        verify_prehash_strict(
            &P256PublicKey::from_sec1(&point)?,
            &change.digest(),
            &signature,
        )?;
        custody
            .sign_probe(&restored, &probe)
            .await?
            .verify(&probe, &point)?;
        custody
            .sign_probe(&restored, &probe)
            .await?
            .verify(&probe, &point)?;
    }
    Ok(())
}

#[tokio::test]
async fn probe_restore_signs_one_probe_and_no_change() -> TestResult {
    let store = Arc::new(TestStore::default());
    let custody = create(&store, PAPER).await?;
    let (handle, artifact, point) = sealed(&custody, PAPER).await?;
    let probe_handle = custody
        .restore(
            material(artifact),
            prerotation_commitment(&point),
            RestorePurpose::Probe,
        )
        .await?;
    assert_ne!(probe_handle, handle);
    assert!(matches!(
        custody.sign_change(&probe_handle, &change()?).await,
        Err(KeyEventSignError::NotRestored)
    ));
    let probe = CustodyProbe::fresh()?;
    custody
        .sign_probe(&probe_handle, &probe)
        .await?
        .verify(&probe, &point)?;
    assert!(matches!(
        custody.sign_probe(&probe_handle, &probe).await,
        Err(KeyEventSignError::NotRestored)
    ));
    assert!(matches!(
        custody.sign_change(&probe_handle, &change()?).await,
        Err(KeyEventSignError::NotRestored)
    ));
    assert_eq!(custody.reveal_public_key(&probe_handle).await?, point);
    custody.destroy(&probe_handle).await?;
    assert!(matches!(
        custody.sign_probe(&probe_handle, &probe).await,
        Err(KeyEventSignError::MemberNotFound)
    ));
    assert_eq!(custody.reveal_public_key(&handle).await?, point);
    Ok(())
}

#[tokio::test]
async fn restore_refuses_commitment_mismatch_and_kind_mismatch() -> TestResult {
    for method in [ENCRYPTED, SHAMIR, PAPER] {
        let store = Arc::new(TestStore::default());
        let custody = create(&store, method).await?;
        let (_, artifact, _) = sealed(&custody, method).await?;
        for purpose in [RestorePurpose::Rotation, RestorePurpose::Probe] {
            let again = match &artifact {
                BackupArtifact::Shamir { shares } => RestoreMaterial::Shamir {
                    shares: [shares[0].clone(), shares[1].clone(), shares[2].clone()],
                },
                BackupArtifact::Paper { words } => RestoreMaterial::Paper {
                    words: words.clone(),
                },
                BackupArtifact::Encrypted { backup, passphrase } => RestoreMaterial::Encrypted {
                    backup: *backup,
                    passphrase: passphrase.clone(),
                },
            };
            // The encrypted backup's associated data binds the commitment, so
            // its tag fails before the commitment check runs.
            let outcome = custody.restore(again, [0x42; 32], purpose).await;
            if method == ENCRYPTED {
                assert!(matches!(
                    outcome,
                    Err(NextSetCustodyError::ArtifactRefused(
                        ArtifactRefusal::TagMismatch
                    ))
                ));
            } else {
                assert!(matches!(
                    outcome,
                    Err(NextSetCustodyError::CommitmentMismatch)
                ));
            }
        }
        let foreign = match method {
            CopyableMethod::Shamir { .. } | CopyableMethod::Encrypted { .. } => {
                RestoreMaterial::Paper {
                    words: Zeroizing::new(WORDS.to_owned()),
                }
            }
            CopyableMethod::Paper { .. } => RestoreMaterial::Shamir {
                shares: [
                    Zeroizing::new(array(SHARES_245[0])?),
                    Zeroizing::new(array(SHARES_245[1])?),
                    Zeroizing::new(array(SHARES_245[2])?),
                ],
            },
        };
        assert!(matches!(
            custody
                .restore(foreign, array(COMMITMENT)?, RestorePurpose::Rotation)
                .await,
            Err(NextSetCustodyError::MethodNotOffered)
        ));
    }
    Ok(())
}

#[tokio::test]
async fn restore_refuses_out_of_range_scalar() -> TestResult {
    for scalar in [[0u8; 32], array(ORDER)?, array(ORDER_PLUS_1)?] {
        let store = Arc::new(TestStore::default());
        let paper = create(&store, PAPER).await?;
        let words = bip39::encode_32(&scalar).ok_or("the word list")?;
        assert!(matches!(
            paper
                .restore(
                    RestoreMaterial::Paper { words },
                    [0; 32],
                    RestorePurpose::Rotation
                )
                .await,
            Err(NextSetCustodyError::ArtifactRefused(
                ArtifactRefusal::ScalarOutOfRange
            ))
        ));
        let sealed = create(&store, ENCRYPTED).await?;
        let backup = encrypted::seal(&scalar, "passphrase", &[7; 32])?;
        let material = RestoreMaterial::Encrypted {
            backup,
            passphrase: Zeroizing::new("passphrase".to_owned()),
        };
        assert!(matches!(
            sealed
                .restore(material, [7; 32], RestorePurpose::Rotation)
                .await,
            Err(NextSetCustodyError::ArtifactRefused(
                ArtifactRefusal::ScalarOutOfRange
            ))
        ));
        let split = create(&store, SHAMIR).await?;
        let [one, two, three, _, _] = shamir::split(&scalar)?;
        assert!(matches!(
            split
                .restore(
                    RestoreMaterial::Shamir {
                        shares: [one, two, three]
                    },
                    [0; 32],
                    RestorePurpose::Probe
                )
                .await,
            Err(NextSetCustodyError::ArtifactRefused(
                ArtifactRefusal::ScalarOutOfRange
            ))
        ));
    }
    Ok(())
}

#[tokio::test]
async fn restore_carries_each_decode_refusal() -> TestResult {
    let store = Arc::new(TestStore::default());
    let paper = create(&store, PAPER).await?;
    let words = Zeroizing::new("zoo ".repeat(23));
    assert!(matches!(
        paper
            .restore(
                RestoreMaterial::Paper { words },
                [0; 32],
                RestorePurpose::Rotation
            )
            .await,
        Err(NextSetCustodyError::ArtifactRefused(
            ArtifactRefusal::WordCount
        ))
    ));
    let split = create(&store, SHAMIR).await?;
    let one = Zeroizing::new(array(SHARES_245[0])?);
    let shares = [one.clone(), one, Zeroizing::new(array(SHARES_245[2])?)];
    assert!(matches!(
        split
            .restore(
                RestoreMaterial::Shamir { shares },
                [0; 32],
                RestorePurpose::Rotation
            )
            .await,
        Err(NextSetCustodyError::ArtifactRefused(
            ArtifactRefusal::DuplicateShareX
        ))
    ));
    Ok(())
}

#[tokio::test]
async fn unknown_handles_are_not_found() -> TestResult {
    let store = Arc::new(TestStore::default());
    let custody = create(&store, SHAMIR).await?;
    let stranger = NextSetKeyHandle::new(7);
    assert!(matches!(
        custody.reveal_public_key(&stranger).await,
        Err(NextSetCustodyError::HandleNotFound)
    ));
    assert!(matches!(
        custody.destroy(&stranger).await,
        Err(NextSetCustodyError::HandleNotFound)
    ));
    assert!(matches!(
        custody.seal_backup(&stranger, BackupRequest::Shamir).await,
        Err(NextSetCustodyError::HandleNotFound)
    ));
    assert!(matches!(
        custody.sign_change(&stranger, &change()?).await,
        Err(KeyEventSignError::MemberNotFound)
    ));
    Ok(())
}

// ── The durable record (§17.3) ──

#[tokio::test]
async fn reopen_keeps_custody_id_and_sealed_points() -> TestResult {
    let store = Arc::new(TestStore::default());
    let custody = create(&store, SHAMIR).await?;
    let custody_id = custody.custody_id();
    let (handle, artifact, point) = sealed(&custody, SHAMIR).await?;
    drop(custody);
    let reopened = reopen(&store, SHAMIR, custody_id).await?;
    assert_eq!(reopened.custody_id(), custody_id);
    assert_eq!(reopened.reveal_public_key(&handle).await?, point);
    let restored = reopened
        .restore(
            material(artifact),
            prerotation_commitment(&point),
            RestorePurpose::Rotation,
        )
        .await?;
    assert_ne!(restored, handle);
    reopened.destroy(&handle).await?;
    drop(reopened);
    let again = reopen(&store, SHAMIR, custody_id).await?;
    assert!(matches!(
        again.reveal_public_key(&handle).await,
        Err(NextSetCustodyError::HandleNotFound)
    ));
    Ok(())
}

/// `Create` writes the record before it returns, so a custody that never
/// sealed a key still reopens with its id.
#[tokio::test]
async fn reopen_finds_the_record_create_wrote() -> TestResult {
    let store = Arc::new(TestStore::default());
    let custody_id = create(&store, SHAMIR).await?.custody_id();
    let reopened = reopen(&store, SHAMIR, custody_id).await?;
    assert_eq!(reopened.custody_id(), custody_id);
    Ok(())
}

#[tokio::test]
async fn reopen_answers_handle_not_found_for_an_unsealed_key() -> TestResult {
    let store = Arc::new(TestStore::default());
    let custody = create(&store, PAPER).await?;
    let custody_id = custody.custody_id();
    let unsealed = custody.generate().await?;
    let (_, artifact, point) = sealed(&custody, PAPER).await?;
    let restored = custody
        .restore(
            material(artifact),
            prerotation_commitment(&point),
            RestorePurpose::Rotation,
        )
        .await?;
    drop(custody);
    let reopened = reopen(&store, PAPER, custody_id).await?;
    for gone in [unsealed, restored] {
        assert!(matches!(
            reopened.reveal_public_key(&gone).await,
            Err(NextSetCustodyError::HandleNotFound)
        ));
    }
    Ok(())
}

#[tokio::test]
async fn distinct_creates_draw_distinct_custody_ids() -> TestResult {
    let store = Arc::new(TestStore::default());
    let first = create(&store, SHAMIR).await?;
    let second = create(&store, SHAMIR).await?;
    assert_ne!(first.custody_id(), second.custody_id());
    assert_eq!(store.keys().len(), 2);
    Ok(())
}

#[tokio::test]
async fn open_create_refuses_an_existing_record() -> TestResult {
    let store = Arc::new(TestStore::default());
    store.report_exists.store(true, Ordering::SeqCst);
    let outcome =
        HeadlessBackupCustody::open(config(&store, SHAMIR, HeadlessRecord::Create)?).await;
    assert_eq!(outcome.err(), Some(HeadlessBackupError::RecordExists));
    assert_eq!(store.keys(), [] as [String; 0]);
    Ok(())
}

#[tokio::test]
async fn reopen_refuses_a_missing_record() -> TestResult {
    let store = Arc::new(TestStore::default());
    assert_eq!(
        reopen(&store, SHAMIR, [9; 16]).await.err(),
        Some(HeadlessBackupError::RecordMissing)
    );
    Ok(())
}

#[tokio::test]
async fn reopen_refuses_a_record_of_another_kind() -> TestResult {
    let store = Arc::new(TestStore::default());
    let custody_id = create(&store, SHAMIR).await?.custody_id();
    assert_eq!(
        reopen(&store, PAPER, custody_id).await.err(),
        Some(HeadlessBackupError::RecordMethodMismatch)
    );
    Ok(())
}

#[tokio::test]
async fn reopen_refuses_a_malformed_record() -> TestResult {
    let custody_id = [5u8; 16];
    let key = super::record_key(&custody_id)?;
    let point = |byte: u8| -> Vec<u8> {
        let mut point = vec![byte; 33];
        point[0] = 0x02;
        point
    };
    let valid = scp_crypto::p256::P256SecretKey::from_scalar_bytes(&array(SCALAR)?)?
        .public_key()
        .to_compressed()
        .to_vec();
    let entry = |handle: u64, public_key: Vec<u8>| super::SealedEntry { handle, public_key };
    let records: [(&str, Vec<u8>); 6] = [
        ("not a stored value", b"\x00garbage".to_vec()),
        (
            "another custody id",
            crate::store_value::to_stored_value_bytes(&super::RecordValue {
                custody_id: [6; 16],
                kind: PreRotationCustodyKind::ShamirSecretSharing,
                sealed: vec![],
            })?,
        ),
        (
            "handle 0",
            crate::store_value::to_stored_value_bytes(&super::RecordValue {
                custody_id,
                kind: PreRotationCustodyKind::ShamirSecretSharing,
                sealed: vec![entry(0, valid.clone())],
            })?,
        ),
        (
            "a point off the curve",
            crate::store_value::to_stored_value_bytes(&super::RecordValue {
                custody_id,
                kind: PreRotationCustodyKind::ShamirSecretSharing,
                sealed: vec![entry(1, point(0xFF))],
            })?,
        ),
        (
            "a point of 32 bytes",
            crate::store_value::to_stored_value_bytes(&super::RecordValue {
                custody_id,
                kind: PreRotationCustodyKind::ShamirSecretSharing,
                sealed: vec![entry(2, valid[..32].to_vec())],
            })?,
        ),
        (
            "a repeated handle",
            crate::store_value::to_stored_value_bytes(&super::RecordValue {
                custody_id,
                kind: PreRotationCustodyKind::ShamirSecretSharing,
                sealed: vec![entry(3, valid.clone()), entry(3, valid.clone())],
            })?,
        ),
    ];
    for (what, bytes) in records {
        let store = Arc::new(TestStore::default());
        store.put(&key, bytes);
        assert_eq!(
            reopen(&store, SHAMIR, custody_id).await.err(),
            Some(HeadlessBackupError::RecordMalformed),
            "{what}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn record_holds_no_scalar_and_no_artifact() -> TestResult {
    let store = Arc::new(TestStore::default());
    let custody = create(&store, PAPER).await?;
    let (handle, _, point) = sealed(&custody, PAPER).await?;
    let unsealed = custody.generate().await?;
    let key = super::record_key(&custody.custody_id())?;
    let bytes = store.retrieve(&key).await?.ok_or("the record")?;
    let record: super::RecordValue = crate::store_value::from_stored_value_bytes(&bytes)?;
    assert_eq!(record.custody_id, custody.custody_id());
    assert_eq!(record.kind, PreRotationCustodyKind::PaperBackupBip39);
    let entries: Vec<(u64, Vec<u8>)> = record
        .sealed
        .iter()
        .map(|entry| (entry.handle, entry.public_key.clone()))
        .collect();
    assert_eq!(entries, vec![(handle.id(), point.to_vec())]);
    assert!(entries.iter().all(|(id, _)| *id != unsealed.id()));
    // The three fields re-encode to the stored bytes, so the record carries
    // nothing else: no scalar, no share, no word.
    assert_eq!(crate::store_value::to_stored_value_bytes(&record)?, bytes);
    Ok(())
}

// ── Failure paths ──

#[tokio::test]
async fn seal_keeps_the_key_when_the_record_write_fails() -> TestResult {
    let store = Arc::new(TestStore::default());
    let custody = create(&store, SHAMIR).await?;
    let handle = custody.generate().await?;
    store.fail_writes.store(true, Ordering::SeqCst);
    assert!(matches!(
        custody.seal_backup(&handle, BackupRequest::Shamir).await,
        Err(NextSetCustodyError::Storage(_))
    ));
    assert!(matches!(
        custody.reveal_public_key(&handle).await,
        Err(NextSetCustodyError::BackupNotSealed)
    ));
    store.fail_writes.store(false, Ordering::SeqCst);
    custody.seal_backup(&handle, BackupRequest::Shamir).await?;
    custody.reveal_public_key(&handle).await?;
    Ok(())
}

#[tokio::test]
async fn destroy_keeps_a_sealed_key_when_the_record_write_fails() -> TestResult {
    let store = Arc::new(TestStore::default());
    let custody = create(&store, PAPER).await?;
    let (handle, _, point) = sealed(&custody, PAPER).await?;
    store.fail_writes.store(true, Ordering::SeqCst);
    assert!(matches!(
        custody.destroy(&handle).await,
        Err(NextSetCustodyError::Storage(_))
    ));
    assert_eq!(custody.reveal_public_key(&handle).await?, point);
    store.fail_writes.store(false, Ordering::SeqCst);
    custody.destroy(&handle).await?;
    Ok(())
}

#[tokio::test]
async fn open_reports_a_failing_store() -> TestResult {
    let store = Arc::new(TestStore::default());
    store.fail_writes.store(true, Ordering::SeqCst);
    let outcome = HeadlessBackupCustody::open(config(&store, PAPER, HeadlessRecord::Create)?).await;
    assert!(matches!(outcome, Err(HeadlessBackupError::Storage(_))));
    Ok(())
}

/// The handles the stored record names sealed.
fn recorded(
    store: &TestStore,
    custody_id: &[u8; 16],
) -> Result<Vec<u64>, Box<dyn std::error::Error + Send + Sync>> {
    let key = super::record_key(custody_id)?;
    let bytes = store.locked()?.get(&key).cloned().ok_or("no record")?;
    let value: super::RecordValue = crate::store_value::from_stored_value_bytes(&bytes)?;
    Ok(value.sealed.iter().map(|entry| entry.handle).collect())
}

/// A seal whose caller stops waiting before its record write commits, and
/// whose write then fails, leaves the key generated and the record without
/// it: the unit changes neither.
#[tokio::test]
async fn cancelled_seal_whose_write_then_fails_leaves_the_key_generated() -> TestResult {
    let store = Arc::new(TestStore::default());
    let custody = create(&store, SHAMIR).await?;
    let handle = custody.generate().await?;
    store.hold_before_commit.store(true, Ordering::SeqCst);
    let outcome = tokio::time::timeout(
        Duration::from_millis(200),
        custody.seal_backup(&handle, BackupRequest::Shamir),
    )
    .await;
    assert!(outcome.is_err(), "the held seal was cancelled");
    store.hold_before_commit.store(false, Ordering::SeqCst);
    store.fail_writes.store(true, Ordering::SeqCst);
    store.release.notify_one();
    // The reveal waits for the unit to release the slots.
    assert!(matches!(
        custody.reveal_public_key(&handle).await,
        Err(NextSetCustodyError::BackupNotSealed)
    ));
    assert!(matches!(
        custody.sign_change(&handle, &change()?).await,
        Err(KeyEventSignError::NotRestored)
    ));
    assert_eq!(recorded(&store, &custody.custody_id())?, [] as [u64; 0]);
    store.fail_writes.store(false, Ordering::SeqCst);
    custody.seal_backup(&handle, BackupRequest::Shamir).await?;
    custody.reveal_public_key(&handle).await?;
    Ok(())
}

/// A seal whose caller stops waiting after its record write committed still
/// marks the key sealed in memory, so a later destroy removes the record's
/// entry and a reopen finds no key under the handle.
#[tokio::test]
async fn cancelled_seal_after_the_write_commits_seals_memory_and_record() -> TestResult {
    let store = Arc::new(TestStore::default());
    let custody = create(&store, SHAMIR).await?;
    let custody_id = custody.custody_id();
    let handle = custody.generate().await?;
    store.hold_after_commit.store(true, Ordering::SeqCst);
    tokio::select! {
        _ = custody.seal_backup(&handle, BackupRequest::Shamir) => {
            return Err("the seal returned while its write was held".into());
        }
        () = store.committed.notified() => {}
    }
    store.hold_after_commit.store(false, Ordering::SeqCst);
    store.release.notify_one();
    let point = custody.reveal_public_key(&handle).await?;
    assert_eq!(recorded(&store, &custody_id)?, vec![handle.id()]);
    custody.destroy(&handle).await?;
    assert_eq!(recorded(&store, &custody_id)?, [] as [u64; 0]);
    drop(custody);
    let reopened = reopen(&store, SHAMIR, custody_id).await?;
    assert!(matches!(
        reopened.reveal_public_key(&handle).await,
        Err(NextSetCustodyError::HandleNotFound)
    ));
    assert_eq!(point.len(), 33);
    Ok(())
}

/// A destroy whose caller stops waiting after its record write committed
/// still removes the key from memory, so memory, the record and a reopen
/// all find no key under the handle.
#[tokio::test]
async fn cancelled_destroy_after_the_write_commits_removes_memory_and_record() -> TestResult {
    let store = Arc::new(TestStore::default());
    let custody = create(&store, PAPER).await?;
    let custody_id = custody.custody_id();
    let (handle, _, _) = sealed(&custody, PAPER).await?;
    store.hold_after_commit.store(true, Ordering::SeqCst);
    tokio::select! {
        _ = custody.destroy(&handle) => {
            return Err("the destroy returned while its write was held".into());
        }
        () = store.committed.notified() => {}
    }
    store.hold_after_commit.store(false, Ordering::SeqCst);
    store.release.notify_one();
    assert!(matches!(
        custody.reveal_public_key(&handle).await,
        Err(NextSetCustodyError::HandleNotFound)
    ));
    assert_eq!(recorded(&store, &custody_id)?, [] as [u64; 0]);
    drop(custody);
    let reopened = reopen(&store, PAPER, custody_id).await?;
    assert!(matches!(
        reopened.reveal_public_key(&handle).await,
        Err(NextSetCustodyError::HandleNotFound)
    ));
    Ok(())
}

/// A second open of a live custody id is refused until the first custody
/// drops (`17-persistence-and-storage.md` §17.3).
#[tokio::test]
async fn second_open_of_a_live_custody_id_is_refused() -> TestResult {
    let store = Arc::new(TestStore::default());
    let first = create(&store, SHAMIR).await?;
    let custody_id = first.custody_id();
    assert_eq!(
        reopen(&store, SHAMIR, custody_id).await.err(),
        Some(HeadlessBackupError::CustodyLive)
    );
    // A clone of the table is the same table.
    let mut cloned = config(&store, SHAMIR, HeadlessRecord::Reopen { custody_id })?;
    cloned.claims = store.claims.clone();
    assert_eq!(
        HeadlessBackupCustody::open(cloned).await.err(),
        Some(HeadlessBackupError::CustodyLive)
    );
    drop(first);
    let reopened = reopen(&store, SHAMIR, custody_id).await?;
    assert_eq!(reopened.custody_id(), custody_id);
    Ok(())
}

#[tokio::test]
async fn debug_names_no_key_material() -> TestResult {
    let store = Arc::new(TestStore::default());
    let custody = create(&store, PAPER).await?;
    let (_, artifact, _) = sealed(&custody, PAPER).await?;
    let BackupArtifact::Paper { words } = &artifact else {
        return Err("a paper artifact".into());
    };
    for (what, shown) in [
        ("the custody", format!("{custody:?}")),
        ("the artifact", format!("{artifact:?}")),
    ] {
        assert!(
            !shown.contains(words.as_str()),
            "{what}'s Debug names the words"
        );
    }
    Ok(())
}
