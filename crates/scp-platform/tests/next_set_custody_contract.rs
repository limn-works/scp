//! Positive control for the `compile_fail,E0046` doctest on
//! `scp_platform::NextSetCustody` (SCP-345).
//!
//! The doctest proves that an implementor omitting `sign_change` does not
//! compile. This test is the same implementor with `sign_change` present, so
//! the doctest fails for the missing method and for nothing else. It lives in
//! an integration test as well as in the rustdoc twin because `cargo nextest`
//! runs no doctests.

use core::future::{Future, ready};

use scp_crypto::SignatureContext;

use scp_platform::{
    BackupArtifact, BackupRequest, CustodyProbe, IndexedSignature, KeyEventSignError,
    KeyEventSigner, MaybeSend, NextSetCustody, NextSetCustodyError, NextSetKeyHandle,
    PreRotationCustodyKind, ProbeSignature, RestoreMaterial, RestorePurpose, SigningChange,
};

struct Complete;

// The signatures are the doctest's, `fn -> impl Future + MaybeSend` for the
// signer and `+ Send` for the custody. The bodies are ready futures where the
// doctest has async blocks; the signatures are what the doctest checks.
impl KeyEventSigner for Complete {
    type Member = NextSetKeyHandle;

    fn sign_change(
        &self,
        _member: &NextSetKeyHandle,
        _change: &SigningChange,
        _context: SignatureContext,
    ) -> impl Future<Output = Result<IndexedSignature, KeyEventSignError>> + MaybeSend {
        ready(Err(KeyEventSignError::MemberNotFound))
    }

    fn sign_probe(
        &self,
        _member: &NextSetKeyHandle,
        _probe: &CustodyProbe,
    ) -> impl Future<Output = Result<ProbeSignature, KeyEventSignError>> + MaybeSend {
        ready(Err(KeyEventSignError::MemberNotFound))
    }
}

impl NextSetCustody for Complete {
    fn generate(
        &self,
    ) -> impl Future<Output = Result<NextSetKeyHandle, NextSetCustodyError>> + Send {
        ready(Err(NextSetCustodyError::HandleNotFound))
    }

    fn reveal_public_key(
        &self,
        _handle: &NextSetKeyHandle,
    ) -> impl Future<Output = Result<scp_crypto::slh_dsa::SlhDsaPublicKey, NextSetCustodyError>> + Send
    {
        ready(Err(NextSetCustodyError::HandleNotFound))
    }

    fn destroy(
        &self,
        _handle: &NextSetKeyHandle,
    ) -> impl Future<Output = Result<(), NextSetCustodyError>> + Send {
        ready(Err(NextSetCustodyError::HandleNotFound))
    }

    fn seal_backup(
        &self,
        _handle: &NextSetKeyHandle,
        _request: BackupRequest,
    ) -> impl Future<Output = Result<BackupArtifact, NextSetCustodyError>> + Send {
        ready(Err(NextSetCustodyError::MethodNotOffered))
    }

    fn restore(
        &self,
        _material: RestoreMaterial,
        _expected_commitment: [u8; 32],
        _purpose: RestorePurpose,
    ) -> impl Future<Output = Result<NextSetKeyHandle, NextSetCustodyError>> + Send {
        ready(Err(NextSetCustodyError::MethodNotOffered))
    }

    fn custody_kind(&self) -> PreRotationCustodyKind {
        PreRotationCustodyKind::Callback
    }

    fn copyable_declaration(&self) -> scp_did::CopyableDeclaration {
        scp_did::CopyableDeclaration::NotCopyable
    }

    fn custody_id(&self) -> [u8; 16] {
        [0x5a; 16]
    }
}

async fn probe_through<C: NextSetCustody>(
    custody: &C,
    probe: &CustodyProbe,
) -> Result<ProbeSignature, KeyEventSignError> {
    custody.sign_probe(&NextSetKeyHandle::new(1), probe).await
}

#[tokio::test]
async fn a_complete_implementor_compiles_and_dispatches() -> Result<(), Box<dyn std::error::Error>>
{
    let custody = Complete;
    let probe = CustodyProbe::fresh()?;
    assert_eq!(
        probe_through(&custody, &probe).await,
        Err(KeyEventSignError::MemberNotFound)
    );
    assert_eq!(custody.custody_kind(), PreRotationCustodyKind::Callback);
    assert_eq!(custody.custody_id(), [0x5a; 16]);
    Ok(())
}

/// `BackupArtifact`, `RestoreMaterial`, `BackupRequest` and
/// `PassphraseSource` name the method in their `Debug` output and never the
/// secret.
#[test]
fn backup_types_redact_their_secrets() {
    use scp_platform::{ENCRYPTED_BACKUP_BYTES, PassphraseSource, SHAMIR_SHARE_BYTES};
    use zeroize::Zeroizing;

    let share = || Zeroizing::new([0xAB; SHAMIR_SHARE_BYTES]);

    let secret = "hunter2-secret";
    let rendered = [
        format!(
            "{:?}",
            BackupArtifact::Encrypted {
                backup: [0xAB; ENCRYPTED_BACKUP_BYTES],
                passphrase: Zeroizing::new(secret.to_owned()),
            }
        ),
        format!(
            "{:?}",
            BackupArtifact::Shamir {
                shares: [share(), share(), share(), share(), share()],
            }
        ),
        format!(
            "{:?}",
            RestoreMaterial::Shamir {
                shares: [share(), share(), share()],
            }
        ),
        format!(
            "{:?}",
            RestoreMaterial::Encrypted {
                backup: [0xAB; ENCRYPTED_BACKUP_BYTES],
                passphrase: Zeroizing::new(secret.to_owned()),
            }
        ),
        format!(
            "{:?}",
            RestoreMaterial::Paper {
                words: Zeroizing::new(secret.to_owned()),
            }
        ),
        format!(
            "{:?}",
            BackupArtifact::Paper {
                words: Zeroizing::new(secret.to_owned()),
            }
        ),
        format!(
            "{:?}",
            BackupRequest::Encrypted {
                passphrase: PassphraseSource::Supplied(Zeroizing::new(secret.to_owned())),
            }
        ),
    ];
    for (case, text) in rendered.iter().enumerate() {
        assert!(!text.contains(secret), "case {case} names the passphrase");
        assert!(!text.contains("171"), "case {case} names a share byte");
        assert!(
            !text.to_lowercase().contains("ab, "),
            "case {case} names a share byte"
        );
    }
    assert!(rendered[1].contains("share_count: 5"), "{}", rendered[1]);
    assert!(rendered[2].contains("share_count: 3"), "{}", rendered[2]);
}

/// Each request and each restore material names the custody kind of its
/// method, which a headless custody compares with its own kind.
#[test]
fn requests_and_material_name_their_method_kind() {
    use scp_platform::{ENCRYPTED_BACKUP_BYTES, PassphraseSource, SHAMIR_SHARE_BYTES};
    use zeroize::Zeroizing;

    let share = || Zeroizing::new([0u8; SHAMIR_SHARE_BYTES]);
    let requests = [
        BackupRequest::Encrypted {
            passphrase: PassphraseSource::Generate,
        },
        BackupRequest::Shamir,
        BackupRequest::Paper,
    ];
    let material = [
        RestoreMaterial::Encrypted {
            backup: [0; ENCRYPTED_BACKUP_BYTES],
            passphrase: Zeroizing::new(String::new()),
        },
        RestoreMaterial::Shamir {
            shares: [share(), share(), share()],
        },
        RestoreMaterial::Paper {
            words: Zeroizing::new(String::new()),
        },
    ];
    let kinds = [
        PreRotationCustodyKind::EncryptedOfflineBackup,
        PreRotationCustodyKind::ShamirSecretSharing,
        PreRotationCustodyKind::PaperBackupBip39,
    ];
    for ((request, material), kind) in requests.iter().zip(&material).zip(kinds) {
        assert_eq!(request.custody_kind(), kind, "{request:?}");
        assert_eq!(material.custody_kind(), kind, "{material:?}");
    }
}
