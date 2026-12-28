//! Conformance suite for `scp_platform::NextSetCustody`
//! (`16-test-infrastructure.md` §16.12.3a).
//!
//! Each case is a function generic over the custody. One case list,
//! [`__next_set_custody_cases!`](crate::__next_set_custody_cases), expands
//! both into one `#[tokio::test]` per case under
//! [`next_set_custody_conformance!`](crate::next_set_custody_conformance)
//! and into [`run_every_case`], which the meta-tests run against broken
//! implementors. A case dropped from the list therefore drops out of both,
//! and the meta-tests, which name every case, turn red. A case returns
//! [`ConformanceFailure`] instead of panicking, so the suite needs neither
//! `unwrap` nor `expect`.

use std::future::Future;

use scp_crypto::SignatureContext;
use scp_crypto::key_id::{SigningAlgorithm, SigningPublicKey};
use scp_crypto::slh_dsa::SlhDsaPublicKey;
use scp_kel::{prerotation_commitment, verify_indexed};
use scp_platform::{
    ArtifactRefusal, BackupArtifact, BackupRequest, CustodyProbe, ENCRYPTED_BACKUP_BYTES,
    IndexedSignature, KeyEventSignError, NextSetCustody, NextSetCustodyError, NextSetKeyHandle,
    PassphraseSource, PreRotationCustodyKind, ProbeSignature, RestoreMaterial, RestorePurpose,
    SHAMIR_SHARE_BYTES, SigningChange,
};
use zeroize::Zeroizing;

/// A conformance case found the custody out of contract.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("next-set custody conformance: {check}{detail}")]
pub struct ConformanceFailure {
    check: String,
    detail: String,
}

impl ConformanceFailure {
    /// The check that failed, without the value the case saw.
    #[must_use]
    pub fn check(&self) -> &str {
        &self.check
    }
}

fn failure(check: impl Into<String>) -> ConformanceFailure {
    ConformanceFailure {
        check: check.into(),
        detail: String::new(),
    }
}

fn failure_saw(check: impl Into<String>, saw: &impl std::fmt::Debug) -> ConformanceFailure {
    ConformanceFailure {
        check: check.into(),
        detail: format!(": {saw:?}"),
    }
}

fn ensure(holds: bool, check: &str) -> Result<(), ConformanceFailure> {
    if holds { Ok(()) } else { Err(failure(check)) }
}

fn context<E: std::fmt::Debug>(check: &str) -> impl FnOnce(E) -> ConformanceFailure + '_ {
    move |error| failure_saw(check, &error)
}

/// The fixture inception every case signs,
/// [`inception_change`](super::key_custody::inception_change).
///
/// # Errors
///
/// [`ConformanceFailure`] when the fixture no longer builds.
pub fn fixture_change() -> Result<SigningChange, ConformanceFailure> {
    super::key_custody::inception_change().map_err(context("the fixture inception"))
}

/// A next-set key as the key an indexed signature verifies under.
const fn recovery_key(public: SlhDsaPublicKey) -> SigningPublicKey {
    SigningPublicKey::SlhDsaSha2_192s(public)
}

/// `custody`'s signature of `change` under `SignatureContext::Recovery`,
/// the one context a next-set key signs under (`09-security-model.md` §9.5).
async fn sign_recovery<C: NextSetCustody>(
    custody: &C,
    handle: &NextSetKeyHandle,
    change: &SigningChange,
) -> Result<IndexedSignature, KeyEventSignError> {
    custody
        .sign_change(handle, change, SignatureContext::Recovery)
        .await
}

/// A handle no conforming custody issues in these cases: each case generates
/// at most two keys.
const UNISSUED: u64 = u64::MAX;

/// Whether the custody is one of the three headless copyable custodies,
/// the only ones §9.7.4.1 item 4 lets seal and restore.
const fn is_headless(kind: PreRotationCustodyKind) -> bool {
    matches!(
        kind,
        PreRotationCustodyKind::EncryptedOfflineBackup
            | PreRotationCustodyKind::ShamirSecretSharing
            | PreRotationCustodyKind::PaperBackupBip39
    )
}

/// The request for the method `kind` declares. A custody that is not
/// headless refuses every request, so for it the method is arbitrary.
const fn request_for(kind: PreRotationCustodyKind) -> BackupRequest {
    match kind {
        PreRotationCustodyKind::EncryptedOfflineBackup => BackupRequest::Encrypted {
            passphrase: PassphraseSource::Generate,
        },
        PreRotationCustodyKind::ShamirSecretSharing => BackupRequest::Shamir,
        _ => BackupRequest::Paper,
    }
}

/// A custody from `construct`, or the failure that names the constructor.
/// Internal to the conformance macro and [`run_every_case`].
///
/// # Errors
///
/// [`ConformanceFailure`] naming "constructor" when the constructor fails.
#[doc(hidden)]
pub async fn construct<C, E, Fut>(
    construct: &(impl Fn() -> Fut + Sync),
) -> Result<C, ConformanceFailure>
where
    C: Send,
    E: std::fmt::Debug + Send,
    Fut: Future<Output = Result<C, E>> + Send,
{
    construct().await.map_err(context("constructor"))
}

/// The material a restore takes from `artifact`: the encrypted backup with
/// its passphrase, the first three Shamir shares, or the words.
fn material_of(artifact: &BackupArtifact) -> RestoreMaterial {
    match artifact {
        BackupArtifact::Encrypted { backup, passphrase } => RestoreMaterial::Encrypted {
            backup: *backup,
            passphrase: passphrase.clone(),
        },
        BackupArtifact::Shamir { shares } => {
            let [one, two, three, _, _] = shares;
            RestoreMaterial::Shamir {
                shares: [one.clone(), two.clone(), three.clone()],
            }
        }
        BackupArtifact::Paper { words } => RestoreMaterial::Paper {
            words: words.clone(),
        },
    }
}

/// Generates a key on a headless custody and seals it by the custody's own
/// method: the sealed handle, the artifact and the revealed public key.
async fn seal_one<C: NextSetCustody>(
    custody: &C,
) -> Result<(NextSetKeyHandle, BackupArtifact, SlhDsaPublicKey), ConformanceFailure> {
    let handle = custody.generate().await.map_err(context("generate"))?;
    let artifact = custody
        .seal_backup(&handle, request_for(custody.custody_kind()))
        .await
        .map_err(context("seal_backup by the custody's own method"))?;
    let point = custody
        .reveal_public_key(&handle)
        .await
        .map_err(context("reveal_public_key after the seal"))?;
    Ok((handle, artifact, point))
}

/// Generates a key the custody will reveal and sign with. A headless custody
/// signs with no key until it is sealed and restored (§9.7.4.1 item 4, the
/// sealing window and restore), so on one this seals the key by its own
/// method and returns the handle a `Rotation` restore of the artifact
/// returns.
async fn generate_ready<C: NextSetCustody>(
    custody: &C,
) -> Result<NextSetKeyHandle, ConformanceFailure> {
    if !is_headless(custody.custody_kind()) {
        return custody.generate().await.map_err(context("generate"));
    }
    let (_, artifact, point) = seal_one(custody).await?;
    custody
        .restore(
            material_of(&artifact),
            prerotation_commitment(&point),
            RestorePurpose::Rotation,
        )
        .await
        .map_err(context("restore under Rotation before the key's first use"))
}

/// Both signers refuse `handle` with `NotRestored`.
async fn check_unrestored<C: NextSetCustody>(
    custody: &C,
    handle: &NextSetKeyHandle,
    what: &str,
) -> Result<(), ConformanceFailure> {
    let change = sign_recovery(custody, handle, &fixture_change()?).await;
    if !matches!(change, Err(KeyEventSignError::NotRestored)) {
        return Err(failure_saw(format!("sign_change {what}"), &change));
    }
    let probe = CustodyProbe::fresh().map_err(context("CustodyProbe::fresh"))?;
    let signed = custody.sign_probe(handle, &probe).await;
    if !matches!(signed, Err(KeyEventSignError::NotRestored)) {
        return Err(failure_saw(format!("sign_probe {what}"), &signed));
    }
    Ok(())
}

/// The handles are distinct, each reveals its SLH-DSA-SHA2-192s public key
/// on every call, and the two keys differ.
///
/// # Errors
///
/// [`ConformanceFailure`] naming the first check that fails.
pub async fn generate_then_reveal_gives_a_recovery_key<C: NextSetCustody>(
    custody: &C,
) -> Result<(), ConformanceFailure> {
    let first = generate_ready(custody).await?;
    let second = generate_ready(custody).await?;
    ensure(first != second, "two generates returned one handle")?;
    let key = custody
        .reveal_public_key(&first)
        .await
        .map_err(context("reveal_public_key"))?;
    let again = custody
        .reveal_public_key(&first)
        .await
        .map_err(context("reveal_public_key"))?;
    ensure(key == again, "one key revealed two public keys")?;
    let other = custody
        .reveal_public_key(&second)
        .await
        .map_err(context("reveal_public_key"))?;
    ensure(key != other, "two keys revealed one public key")
}

/// A change signature under `Recovery` verifies under the revealed key.
///
/// It is an SLH-DSA signature over the change's signed preimage, and a
/// request under `Root` is refused with `WrongKeyType`
/// (`09-security-model.md` §9.5, "Recovery signature").
///
/// # Errors
///
/// [`ConformanceFailure`] naming the first check that fails.
pub async fn sign_change_verifies<C: NextSetCustody>(
    custody: &C,
) -> Result<(), ConformanceFailure> {
    let handle = generate_ready(custody).await?;
    let key = custody
        .reveal_public_key(&handle)
        .await
        .map_err(context("reveal_public_key"))?;
    let change = fixture_change()?;
    let signature = sign_recovery(custody, &handle, &change)
        .await
        .map_err(context("sign_change"))?;
    verify_indexed(
        &recovery_key(key),
        change.signed_preimage(),
        SigningAlgorithm::SlhDsaSha2_192s,
        &signature,
    )
    .map_err(context("the change signature over the signed preimage"))?;
    let under_root = custody
        .sign_change(&handle, &change, SignatureContext::Root)
        .await;
    if !matches!(under_root, Err(KeyEventSignError::WrongKeyType)) {
        return Err(failure_saw("sign_change under Root", &under_root));
    }
    Ok(())
}

/// A probe signature verifies against its own probe only, and a change
/// signature by the same key is not a probe signature.
///
/// # Errors
///
/// [`ConformanceFailure`] naming the first check that fails.
pub async fn sign_probe_signs_the_probe_preimage_only<C: NextSetCustody>(
    custody: &C,
) -> Result<(), ConformanceFailure> {
    let handle = generate_ready(custody).await?;
    let point = recovery_key(
        custody
            .reveal_public_key(&handle)
            .await
            .map_err(context("reveal_public_key"))?,
    );
    let probe = CustodyProbe::fresh().map_err(context("CustodyProbe::fresh"))?;
    let signature = custody
        .sign_probe(&handle, &probe)
        .await
        .map_err(context("sign_probe"))?;
    // `verify` recomputes the probe's message and context, so a signature
    // over the nonce, an event's preimage or under another context fails
    // here.
    signature
        .verify(&probe, &point)
        .map_err(context("the probe signature"))?;
    let other = CustodyProbe::fresh().map_err(context("CustodyProbe::fresh"))?;
    ensure(
        signature.verify(&other, &point).is_err(),
        "the probe signature verifies against another probe",
    )?;
    let over_event = as_probe_signature(
        sign_recovery(custody, &handle, &fixture_change()?)
            .await
            .map_err(context("sign_change"))?,
    );
    ensure(
        over_event.verify(&probe, &point).is_err(),
        "a change signature verifies as a probe signature",
    )
}

/// The same signature bytes as a probe signature.
#[must_use]
pub fn as_probe_signature(signature: IndexedSignature) -> ProbeSignature {
    match signature {
        IndexedSignature::Composite(signature) => ProbeSignature::composite(signature),
        IndexedSignature::SlhDsa(signature) => ProbeSignature::slh_dsa(&signature),
    }
}

/// After `destroy`, the key signs nothing, reveals nothing, seals nothing
/// and cannot be destroyed again.
///
/// A second key still signs, later `generate` calls never return the
/// destroyed id, and `custody_id()` is the value it was before the first
/// `generate` (`09-security-model.md` §9.7.4.1, "Handles and the custody
/// id").
///
/// # Errors
///
/// [`ConformanceFailure`] naming the first check that fails.
pub async fn destroy_prevents_sign<C: NextSetCustody>(
    custody: &C,
) -> Result<(), ConformanceFailure> {
    let custody_id = custody.custody_id();
    let handle = generate_ready(custody).await?;
    let kept = generate_ready(custody).await?;
    let change = fixture_change()?;
    sign_recovery(custody, &handle, &change)
        .await
        .map_err(context("sign_change before destroy"))?;
    custody.destroy(&handle).await.map_err(context("destroy"))?;
    check_gone(custody, &handle, &change, "a destroyed handle").await?;
    sign_recovery(custody, &kept, &change)
        .await
        .map_err(context("sign_change by the key destroy left"))?;
    for _ in 0..REISSUE_PROBES {
        let fresh = custody
            .generate()
            .await
            .map_err(context("generate after destroy"))?;
        if fresh.id() == handle.id() {
            return Err(failure_saw(
                "a destroyed handle's id issued again".to_owned(),
                &fresh,
            ));
        }
    }
    let after = custody.custody_id();
    if after != custody_id {
        return Err(failure_saw("custody_id after a destroy".to_owned(), &after));
    }
    Ok(())
}

/// How many keys `destroy_prevents_sign` generates after a destroy while it
/// looks for the destroyed id.
const REISSUE_PROBES: usize = 4;

/// A handle the custody did not issue errors on every method that takes a
/// handle.
///
/// # Errors
///
/// [`ConformanceFailure`] naming the first check that fails.
pub async fn invalid_handle_errors<C: NextSetCustody>(
    custody: &C,
) -> Result<(), ConformanceFailure> {
    generate_ready(custody).await?;
    let unknown = NextSetKeyHandle::new(UNISSUED);
    check_gone(custody, &unknown, &fixture_change()?, "an unissued handle").await
}

/// Calls every method that takes a handle and requires each to refuse it.
/// `seal_backup` names the custody's own method, so a headless custody
/// refuses it for the handle with `HandleNotFound`; every other custody
/// refuses every seal with `MethodNotOffered`.
async fn check_gone<C: NextSetCustody>(
    custody: &C,
    handle: &NextSetKeyHandle,
    change: &SigningChange,
    what: &str,
) -> Result<(), ConformanceFailure> {
    let probe = CustodyProbe::fresh().map_err(context("CustodyProbe::fresh"))?;
    let kind = custody.custody_kind();
    let sign_change = sign_recovery(custody, handle, change).await;
    if !matches!(sign_change, Err(KeyEventSignError::MemberNotFound)) {
        return Err(failure_saw(format!("sign_change on {what}"), &sign_change));
    }
    let sign_probe = custody.sign_probe(handle, &probe).await;
    if !matches!(sign_probe, Err(KeyEventSignError::MemberNotFound)) {
        return Err(failure_saw(format!("sign_probe on {what}"), &sign_probe));
    }
    let reveal = custody.reveal_public_key(handle).await;
    if !matches!(reveal, Err(NextSetCustodyError::HandleNotFound)) {
        return Err(failure_saw(format!("reveal_public_key on {what}"), &reveal));
    }
    let destroy = custody.destroy(handle).await;
    if !matches!(destroy, Err(NextSetCustodyError::HandleNotFound)) {
        return Err(failure_saw(format!("destroy on {what}"), &destroy));
    }
    let seal = custody.seal_backup(handle, request_for(kind)).await;
    let refused = if is_headless(kind) {
        matches!(seal, Err(NextSetCustodyError::HandleNotFound))
    } else {
        matches!(seal, Err(NextSetCustodyError::MethodNotOffered))
    };
    if !refused {
        return Err(failure_saw(format!("seal_backup on {what}"), &seal));
    }
    Ok(())
}

fn every_request() -> [BackupRequest; 4] {
    [
        BackupRequest::Encrypted {
            passphrase: PassphraseSource::Generate,
        },
        BackupRequest::Encrypted {
            passphrase: PassphraseSource::Supplied(Zeroizing::new(
                "correct horse battery staple".to_owned(),
            )),
        },
        BackupRequest::Shamir,
        BackupRequest::Paper,
    ]
}

fn every_material() -> [RestoreMaterial; 3] {
    let share = |x: u8| {
        let mut share = [0u8; SHAMIR_SHARE_BYTES];
        share[0] = 0x01;
        share[1] = x;
        Zeroizing::new(share)
    };
    [
        RestoreMaterial::Encrypted {
            backup: [0x01; ENCRYPTED_BACKUP_BYTES],
            passphrase: Zeroizing::new("correct horse battery staple".to_owned()),
        },
        RestoreMaterial::Shamir {
            shares: [share(1), share(2), share(3)],
        },
        RestoreMaterial::Paper {
            words: Zeroizing::new(["abandon"; 24].join(" ")),
        },
    ]
}

/// A custody that is not headless refuses `seal_backup` with
/// `MethodNotOffered` for every request, and the refusal leaves the key
/// signing.
///
/// A headless custody refuses, with `MethodNotOffered`, every request whose
/// method differs from its own kind, and holds the sealing window
/// (`09-security-model.md` §9.7.4.1 item 4): before the seal the key
/// reveals nothing (`BackupNotSealed`) and signs nothing (`NotRestored`);
/// the seal emits one artifact, and a second seal or a seal of a restored
/// handle gives `BackupWindowClosed`; the sealed key reveals its key and
/// its own handle signs nothing.
///
/// # Errors
///
/// [`ConformanceFailure`] naming the first check that fails.
pub async fn seal_backup_refused_off_headless_or_outside_window<C: NextSetCustody>(
    custody: &C,
) -> Result<(), ConformanceFailure> {
    let kind = custody.custody_kind();
    let handle = custody.generate().await.map_err(context("generate"))?;
    if is_headless(kind) {
        for request in every_request() {
            let method = request.custody_kind();
            if method == kind {
                continue;
            }
            let result = custody.seal_backup(&handle, request).await;
            if !matches!(result, Err(NextSetCustodyError::MethodNotOffered)) {
                return Err(failure_saw(
                    format!("seal_backup by the {method:?} method on the {kind:?} custody"),
                    &result,
                ));
            }
        }
        let reveal = custody.reveal_public_key(&handle).await;
        if !matches!(reveal, Err(NextSetCustodyError::BackupNotSealed)) {
            return Err(failure_saw("reveal_public_key before the seal", &reveal));
        }
        check_unrestored(custody, &handle, "before the seal").await?;
        let artifact = custody
            .seal_backup(&handle, request_for(kind))
            .await
            .map_err(context("seal_backup by the custody's own method"))?;
        let again = custody.seal_backup(&handle, request_for(kind)).await;
        if !matches!(again, Err(NextSetCustodyError::BackupWindowClosed)) {
            return Err(failure_saw("a second seal_backup", &again));
        }
        let point = custody
            .reveal_public_key(&handle)
            .await
            .map_err(context("reveal_public_key after the seal"))?;
        check_unrestored(custody, &handle, "on the sealed key's own handle").await?;
        let restored = custody
            .restore(
                material_of(&artifact),
                prerotation_commitment(&point),
                RestorePurpose::Rotation,
            )
            .await
            .map_err(context("restore under Rotation"))?;
        let sealed_again = custody.seal_backup(&restored, request_for(kind)).await;
        if !matches!(sealed_again, Err(NextSetCustodyError::BackupWindowClosed)) {
            return Err(failure_saw(
                "seal_backup of a restored handle",
                &sealed_again,
            ));
        }
        return Ok(());
    }
    for request in every_request() {
        let label = format!("{request:?}");
        let result = custody.seal_backup(&handle, request).await;
        if !matches!(result, Err(NextSetCustodyError::MethodNotOffered)) {
            return Err(failure_saw(
                format!("seal_backup({label}) off headless"),
                &result,
            ));
        }
    }
    sign_recovery(custody, &handle, &fixture_change()?)
        .await
        .map_err(context("sign_change after a refused seal"))?;
    Ok(())
}

/// A custody that is not headless refuses `restore` with
/// `MethodNotOffered` for every kind of material under each
/// [`RestorePurpose`].
///
/// A headless custody refuses, with `MethodNotOffered`, material whose
/// method differs from its own kind, under each purpose. Under each purpose
/// it refuses its own artifact against another commitment, with
/// `CommitmentMismatch`, or for the encrypted backup, whose associated data
/// binds the commitment, with `ArtifactRefused(TagMismatch)`; against the
/// true commitment it restores a handle that reveals the sealed key
/// (`09-security-model.md` §9.7.4.1 item 4, restore).
///
/// # Errors
///
/// [`ConformanceFailure`] naming the first check that fails.
pub async fn restore_refuses_commitment_mismatch<C: NextSetCustody>(
    custody: &C,
) -> Result<(), ConformanceFailure> {
    let kind = custody.custody_kind();
    let headless = is_headless(kind);
    for purpose in [RestorePurpose::Rotation, RestorePurpose::Probe] {
        for material in every_material() {
            let method = material.custody_kind();
            if headless && method == kind {
                continue;
            }
            let result = custody.restore(material, [0x42; 32], purpose).await;
            if !matches!(result, Err(NextSetCustodyError::MethodNotOffered)) {
                let check = if headless {
                    format!(
                        "restore by the {method:?} method on the {kind:?} custody under {purpose:?}"
                    )
                } else {
                    format!("restore by the {method:?} method off headless under {purpose:?}")
                };
                return Err(failure_saw(check, &result));
            }
        }
    }
    if !headless {
        return Ok(());
    }
    let (_, artifact, point) = seal_one(custody).await?;
    for purpose in [RestorePurpose::Rotation, RestorePurpose::Probe] {
        let result = custody
            .restore(material_of(&artifact), [0x42; 32], purpose)
            .await;
        let refused = if kind == PreRotationCustodyKind::EncryptedOfflineBackup {
            matches!(
                result,
                Err(NextSetCustodyError::ArtifactRefused(
                    ArtifactRefusal::TagMismatch
                ))
            )
        } else {
            matches!(result, Err(NextSetCustodyError::CommitmentMismatch))
        };
        if !refused {
            return Err(failure_saw(
                format!("restore under another commitment under {purpose:?}"),
                &result,
            ));
        }
        let restored = custody
            .restore(
                material_of(&artifact),
                prerotation_commitment(&point),
                purpose,
            )
            .await
            .map_err(context("restore under the true commitment"))?;
        let revealed = custody
            .reveal_public_key(&restored)
            .await
            .map_err(context("reveal_public_key of a restored handle"))?;
        ensure(revealed == point, "a restored handle reveals another key")?;
    }
    Ok(())
}

/// `restore` never returns a handle the custody already holds.
///
/// A caller's destroy of a restored handle then never destroys the key the
/// artifact copies (`09-security-model.md` §9.7.4.1, "Restore"). A custody
/// that is not headless refuses every restore under both purposes with
/// `MethodNotOffered`, and a returned handle equal to the one key it holds
/// fails first. On a headless custody each restore's handle differs from
/// the sealed handle and from the earlier restore's; the `Probe` handle
/// signs its one probe, after which `destroy` of it returns `Ok`; and the
/// sealed key still reveals its key.
///
/// # Errors
///
/// [`ConformanceFailure`] naming the first check that fails.
pub async fn restore_returns_a_fresh_handle<C: NextSetCustody>(
    custody: &C,
) -> Result<(), ConformanceFailure> {
    if is_headless(custody.custody_kind()) {
        return headless_restore_returns_a_fresh_handle(custody).await;
    }
    let held = generate_ready(custody).await?;
    for purpose in [RestorePurpose::Rotation, RestorePurpose::Probe] {
        for material in every_material() {
            let result = custody.restore(material, [0x42; 32], purpose).await;
            if result.as_ref().is_ok_and(|handle| *handle == held) {
                return Err(failure_saw(
                    format!("restore under {purpose:?} returned a handle the custody holds"),
                    &result,
                ));
            }
            if !matches!(result, Err(NextSetCustodyError::MethodNotOffered)) {
                return Err(failure_saw(
                    format!("restore off headless under {purpose:?}"),
                    &result,
                ));
            }
        }
    }
    Ok(())
}

async fn headless_restore_returns_a_fresh_handle<C: NextSetCustody>(
    custody: &C,
) -> Result<(), ConformanceFailure> {
    let (sealed, artifact, point) = seal_one(custody).await?;
    let commitment = prerotation_commitment(&point);
    let mut held = vec![sealed];
    for purpose in [RestorePurpose::Rotation, RestorePurpose::Probe] {
        let restored = custody
            .restore(material_of(&artifact), commitment, purpose)
            .await
            .map_err(context("restore under the true commitment"))?;
        if held.contains(&restored) {
            return Err(failure_saw(
                format!("restore under {purpose:?} returned a handle the custody holds"),
                &restored,
            ));
        }
        held.push(restored);
    }
    let Some(probe_handle) = held.last().copied() else {
        return Err(failure("no Probe restore handle"));
    };
    let probe = CustodyProbe::fresh().map_err(context("CustodyProbe::fresh"))?;
    custody
        .sign_probe(&probe_handle, &probe)
        .await
        .map_err(context("sign_probe by a Probe restore"))?
        .verify(&probe, &recovery_key(point))
        .map_err(context("the probe signature of a Probe restore"))?;
    custody
        .destroy(&probe_handle)
        .await
        .map_err(context("destroy of a spent probe handle"))?;
    let revealed = custody.reveal_public_key(&sealed).await.map_err(context(
        "reveal_public_key of the sealed key after the restores",
    ))?;
    ensure(revealed == point, "the sealed key reveals another key")
}

/// A handle a `Probe` restore returns signs one probe and no change
/// (`09-security-model.md` §9.7.4.1 item 4, restore).
///
/// `sign_change` gives `NotRestored` at once, one `sign_probe` verifies against the sealed
/// key, and a second `sign_probe` and a later `sign_change` give
/// `NotRestored`. A custody that is not headless refuses every `Probe`
/// restore with `MethodNotOffered`.
///
/// # Errors
///
/// [`ConformanceFailure`] naming the first check that fails.
pub async fn probe_restore_refuses_sign_change<C: NextSetCustody>(
    custody: &C,
) -> Result<(), ConformanceFailure> {
    if !is_headless(custody.custody_kind()) {
        for material in every_material() {
            let method = material.custody_kind();
            let result = custody
                .restore(material, [0x42; 32], RestorePurpose::Probe)
                .await;
            if !matches!(result, Err(NextSetCustodyError::MethodNotOffered)) {
                return Err(failure_saw(
                    format!("restore by the {method:?} method off headless under Probe"),
                    &result,
                ));
            }
        }
        return Ok(());
    }
    let (_, artifact, point) = seal_one(custody).await?;
    let handle = custody
        .restore(
            material_of(&artifact),
            prerotation_commitment(&point),
            RestorePurpose::Probe,
        )
        .await
        .map_err(context("restore under Probe"))?;
    let change = fixture_change()?;
    let first = sign_recovery(custody, &handle, &change).await;
    if !matches!(first, Err(KeyEventSignError::NotRestored)) {
        return Err(failure_saw("sign_change by a Probe restore", &first));
    }
    let probe = CustodyProbe::fresh().map_err(context("CustodyProbe::fresh"))?;
    custody
        .sign_probe(&handle, &probe)
        .await
        .map_err(context("the one sign_probe of a Probe restore"))?
        .verify(&probe, &recovery_key(point))
        .map_err(context("the probe signature of a Probe restore"))?;
    let second = custody.sign_probe(&handle, &probe).await;
    if !matches!(second, Err(KeyEventSignError::NotRestored)) {
        return Err(failure_saw(
            "a second sign_probe by a Probe restore",
            &second,
        ));
    }
    let later = sign_recovery(custody, &handle, &change).await;
    if !matches!(later, Err(KeyEventSignError::NotRestored)) {
        return Err(failure_saw("sign_change after the probe signature", &later));
    }
    Ok(())
}

/// Every case's name and outcome against a fresh custody from `construct`,
/// in the order of the one case list the conformance macro also expands.
///
/// A constructor that fails fails each case with the check "constructor".
pub async fn run_every_case<C, E, Fut>(
    construct: impl Fn() -> Fut + Send + Sync,
) -> Vec<(&'static str, Result<(), ConformanceFailure>)>
where
    C: NextSetCustody + Sync,
    E: std::fmt::Debug + Send,
    Fut: Future<Output = Result<C, E>> + Send,
{
    crate::__next_set_custody_cases!(@each run (construct))
}

/// Two custodies `construct` builds, each over its own fresh store, return
/// different custody ids, and each returns one id on every call.
///
/// A constant id lets two custodies in reordered slots pass the
/// abandonment's custody-id check (`09-security-model.md` §9.7.4.1,
/// "Handles and the custody id").
///
/// # Errors
///
/// [`ConformanceFailure`] naming the first check that fails.
pub async fn distinct_custodies_draw_distinct_ids<C, E, Fut>(
    construct: &(impl Fn() -> Fut + Sync),
) -> Result<(), ConformanceFailure>
where
    C: NextSetCustody + Sync,
    E: std::fmt::Debug + Send,
    Fut: Future<Output = Result<C, E>> + Send,
{
    let first = self::construct(construct).await?;
    let second = self::construct(construct).await?;
    ensure(
        first.custody_id() == first.custody_id(),
        "custody_id on a second call",
    )?;
    ensure(
        first.custody_id() != second.custody_id(),
        "two custodies over fresh stores returned one custody_id",
    )
}

/// The one list of §16.12.3a cases. `@each tests (path)` expands one
/// `#[tokio::test]` per case calling the constructor at `path`;
/// `@each run (ident)` expands a `Vec` of every case's outcome. The cases
/// in the second list take the constructor itself, because they build more
/// than one custody. Internal to
/// [`next_set_custody_conformance!`](crate::next_set_custody_conformance)
/// and [`run_every_case`](crate::conformance::next_set_custody::run_every_case).
#[doc(hidden)]
#[macro_export]
macro_rules! __next_set_custody_cases {
    (@each $mode:ident ($($args:tt)*)) => {
        $crate::__next_set_custody_cases! { @$mode ($($args)*) {
            generate_then_reveal_gives_a_recovery_key
            sign_change_verifies
            sign_probe_signs_the_probe_preimage_only
            destroy_prevents_sign
            invalid_handle_errors
            seal_backup_refused_off_headless_or_outside_window
            restore_refuses_commitment_mismatch
            restore_returns_a_fresh_handle
            probe_restore_refuses_sign_change
        } {
            distinct_custodies_draw_distinct_ids
        } }
    };
    (@tests ($constructor:path) {$($case:ident)*} {$($pair:ident)*}) => {
        $(
            #[tokio::test]
            async fn $case() -> ::core::result::Result<
                (),
                $crate::conformance::next_set_custody::ConformanceFailure,
            > {
                let custody =
                    $crate::conformance::next_set_custody::construct(&$constructor).await?;
                $crate::conformance::next_set_custody::$case(&custody).await
            }
        )*
        $(
            #[tokio::test]
            async fn $pair() -> ::core::result::Result<
                (),
                $crate::conformance::next_set_custody::ConformanceFailure,
            > {
                $crate::conformance::next_set_custody::$pair(&$constructor).await
            }
        )*
    };
    (@run ($construct:ident) {$($case:ident)*} {$($pair:ident)*}) => {
        ::std::vec![
            $(
                (
                    ::core::stringify!($case),
                    match $crate::conformance::next_set_custody::construct(&$construct).await {
                        ::core::result::Result::Ok(custody) => {
                            $crate::conformance::next_set_custody::$case(&custody).await
                        }
                        ::core::result::Result::Err(failure) => {
                            ::core::result::Result::Err(failure)
                        }
                    },
                ),
            )*
            $(
                (
                    ::core::stringify!($pair),
                    $crate::conformance::next_set_custody::$pair(&$construct).await,
                ),
            )*
        ]
    };
}

/// Generates the `16-test-infrastructure.md` §16.12.3a suite for a
/// `scp_platform::NextSetCustody` implementor.
///
/// `$constructor` is an expression that builds a fresh custody over a fresh
/// key store; each test evaluates it once, except
/// `distinct_custodies_draw_distinct_ids`, which evaluates it twice. In the
/// `async` form the expression is a future that yields
/// `Result<custody, error>` for an `error` that implements `Debug`, and a
/// test whose constructor yields `Err` fails with the check "constructor".
/// The caller's crate must depend on `scp-platform` and on `tokio` with the
/// `macros` and `rt` features.
#[macro_export]
macro_rules! next_set_custody_conformance {
    (async $constructor:expr) => {
        async fn next_set_custody_conformance_constructor() -> ::core::result::Result<
            impl ::scp_platform::NextSetCustody,
            impl ::core::fmt::Debug,
        > {
            $constructor.await
        }

        mod next_set_custody_conformance {
            $crate::__next_set_custody_cases!(
                @each tests (super::next_set_custody_conformance_constructor)
            );
        }
    };
    ($constructor:expr) => {
        $crate::next_set_custody_conformance!(async async {
            ::core::result::Result::<_, ::core::convert::Infallible>::Ok($constructor)
        });
    };
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::convert::Infallible;
    use std::future::Future;
    use std::sync::{Arc, Mutex, PoisonError};

    use scp_kel::prerotation_commitment;
    use scp_platform::encrypting_adapter::EncryptingAdapter;
    use scp_platform::headless_backup::{
        HeadlessBackupConfig, HeadlessBackupCustody, HeadlessBackupError, HeadlessRecord,
        NextSetCustodyClaims,
    };
    use scp_platform::in_memory::InMemoryStorage;
    use scp_platform::testing::InMemoryNextSetCustody;
    use scp_platform::{
        BackupArtifact, BackupRequest, CustodyProbe, ENCRYPTED_BACKUP_BYTES, IndexedSignature,
        KeyEventSignError, KeyEventSigner, MaybeSend, NextSetCustody, NextSetCustodyError,
        NextSetKeyHandle, PreRotationCustodyKind, ProbeSignature, RestoreMaterial, RestorePurpose,
        SHAMIR_SHARE_BYTES, SigningChange,
    };
    use zeroize::Zeroizing;

    use scp_crypto::SignatureContext;
    use scp_crypto::slh_dsa::SlhDsaPublicKey;

    use super::{as_probe_signature, fixture_change, run_every_case};

    crate::next_set_custody_conformance!(InMemoryNextSetCustody::new());

    /// The one way each meta-test implementor departs from
    /// `InMemoryNextSetCustody`.
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Flaw {
        /// None: the positive control.
        Unbroken,
        /// `sign_probe` signs the fixture change's signed preimage in place
        /// of the probe's message.
        ProbeSignsD,
        /// `seal_backup` emits an artifact for a handle the custody does not
        /// hold.
        SealsUnknownHandle,
        /// Declares the encrypted-backup kind, seals and refuses as a
        /// headless custody would, and otherwise delegates.
        HeadlessKind,
        /// Declares the encrypted-backup kind, and seals and restores by
        /// every method.
        HeadlessAnyMethod,
        /// The first `generate` after a `destroy` returns the destroyed id,
        /// naming a fresh inner key.
        ReissuesDestroyedId,
        /// Refuses `restore` under `RestorePurpose::Rotation` as a custody
        /// that is not headless does, and restores under
        /// `RestorePurpose::Probe`.
        RestoresUnderProbe,
        /// Returns another custody id once a key has been destroyed.
        ShiftsCustodyId,
        /// Returns one fixed custody id from every instance.
        ConstantCustodyId,
    }

    struct Mutant {
        inner: InMemoryNextSetCustody,
        flaw: Flaw,
        /// The id the last `destroy` named, for `ReissuesDestroyedId`.
        destroyed: Mutex<Option<u64>>,
        /// Reissued ids and the inner handles they name.
        reissued: Mutex<HashMap<u64, NextSetKeyHandle>>,
    }

    impl Mutant {
        fn new(flaw: Flaw) -> Self {
            Self {
                inner: InMemoryNextSetCustody::new(),
                flaw,
                destroyed: Mutex::new(None),
                reissued: Mutex::new(HashMap::new()),
            }
        }

        /// The inner handle `handle` names.
        fn inner_of(&self, handle: NextSetKeyHandle) -> NextSetKeyHandle {
            self.reissued
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get(&handle.id())
                .copied()
                .unwrap_or(handle)
        }

        fn headless(&self) -> bool {
            matches!(self.flaw, Flaw::HeadlessKind | Flaw::HeadlessAnyMethod)
        }
    }

    fn encrypted_artifact() -> BackupArtifact {
        BackupArtifact::Encrypted {
            backup: [0; ENCRYPTED_BACKUP_BYTES],
            passphrase: Zeroizing::new("passphrase".to_owned()),
        }
    }

    impl KeyEventSigner for Mutant {
        type Member = NextSetKeyHandle;

        fn sign_change(
            &self,
            member: &NextSetKeyHandle,
            change: &SigningChange,
            context: SignatureContext,
        ) -> impl Future<Output = Result<IndexedSignature, KeyEventSignError>> + MaybeSend {
            let member = self.inner_of(*member);
            async move { self.inner.sign_change(&member, change, context).await }
        }

        async fn sign_probe(
            &self,
            member: &NextSetKeyHandle,
            probe: &CustodyProbe,
        ) -> Result<ProbeSignature, KeyEventSignError> {
            let member = &self.inner_of(*member);
            if self.flaw != Flaw::ProbeSignsD {
                return self.inner.sign_probe(member, probe).await;
            }
            let change = fixture_change().map_err(|_| KeyEventSignError::MemberNotFound)?;
            let signed = self
                .inner
                .sign_change(member, &change, SignatureContext::Recovery)
                .await?;
            Ok(as_probe_signature(signed))
        }
    }

    impl NextSetCustody for Mutant {
        async fn generate(&self) -> Result<NextSetKeyHandle, NextSetCustodyError> {
            let fresh = self.inner.generate().await?;
            if self.flaw != Flaw::ReissuesDestroyedId {
                return Ok(fresh);
            }
            let Some(id) = self
                .destroyed
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take()
            else {
                return Ok(fresh);
            };
            self.reissued
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(id, fresh);
            Ok(NextSetKeyHandle::new(id))
        }

        async fn reveal_public_key(
            &self,
            handle: &NextSetKeyHandle,
        ) -> Result<SlhDsaPublicKey, NextSetCustodyError> {
            self.inner.reveal_public_key(&self.inner_of(*handle)).await
        }

        async fn destroy(&self, handle: &NextSetKeyHandle) -> Result<(), NextSetCustodyError> {
            self.inner.destroy(&self.inner_of(*handle)).await?;
            *self
                .destroyed
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = Some(handle.id());
            Ok(())
        }

        async fn seal_backup(
            &self,
            handle: &NextSetKeyHandle,
            request: BackupRequest,
        ) -> Result<BackupArtifact, NextSetCustodyError> {
            let handle = &self.inner_of(*handle);
            match self.flaw {
                Flaw::Unbroken
                | Flaw::ProbeSignsD
                | Flaw::ReissuesDestroyedId
                | Flaw::RestoresUnderProbe
                | Flaw::ShiftsCustodyId
                | Flaw::ConstantCustodyId => self.inner.seal_backup(handle, request).await,
                Flaw::SealsUnknownHandle => {
                    if self.inner.reveal_public_key(handle).await.is_err() {
                        return Ok(encrypted_artifact());
                    }
                    self.inner.seal_backup(handle, request).await
                }
                Flaw::HeadlessKind | Flaw::HeadlessAnyMethod => {
                    if self.flaw == Flaw::HeadlessKind
                        && request.custody_kind() != self.custody_kind()
                    {
                        return Err(NextSetCustodyError::MethodNotOffered);
                    }
                    self.inner.reveal_public_key(handle).await?;
                    Ok(encrypted_artifact())
                }
            }
        }

        async fn restore(
            &self,
            material: RestoreMaterial,
            expected_commitment: [u8; 32],
            purpose: RestorePurpose,
        ) -> Result<NextSetKeyHandle, NextSetCustodyError> {
            match self.flaw {
                Flaw::HeadlessAnyMethod => return Ok(NextSetKeyHandle::new(0)),
                Flaw::RestoresUnderProbe if purpose == RestorePurpose::Probe => {
                    return Ok(NextSetKeyHandle::new(0));
                }
                _ => {}
            }
            self.inner
                .restore(material, expected_commitment, purpose)
                .await
        }

        fn custody_kind(&self) -> PreRotationCustodyKind {
            if self.headless() {
                PreRotationCustodyKind::EncryptedOfflineBackup
            } else {
                self.inner.custody_kind()
            }
        }

        fn copyable_declaration(&self) -> scp_did::CopyableDeclaration {
            if self.headless() {
                scp_did::CopyableDeclaration::Copyable(scp_did::CopyableMethod::Encrypted {
                    passphrase: scp_did::PassphraseResidence::EnteredAtEachRecovery,
                })
            } else {
                self.inner.copyable_declaration()
            }
        }

        fn custody_id(&self) -> [u8; 16] {
            let destroyed = self
                .destroyed
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .is_some();
            if self.flaw == Flaw::ConstantCustodyId {
                [0x5a; 16]
            } else if self.flaw == Flaw::ShiftsCustodyId && destroyed {
                [0xEE; 16]
            } else {
                self.inner.custody_id()
            }
        }
    }

    /// The one way each headless meta-test implementor departs from a
    /// `HeadlessBackupCustody` with the Shamir method.
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum HeadlessFlaw {
        /// None: the headless positive control.
        Unbroken,
        /// A second seal of a sealed key emits an artifact.
        SealsTwice,
        /// `restore` checks the commitment of the last sealed key in place of
        /// the caller's.
        SkipsCommitmentCheck,
        /// A `Probe` restore signs probes without limit and no change.
        ProbeSignsTwice,
        /// A `Probe` restore signs one probe and signs changes.
        ProbeSignsChange,
        /// After a `Rotation` restore, a `Probe` restore returns the sealed
        /// key's own handle.
        RestoreReturnsSealedHandle,
        /// `destroy` of a probe handle whose one signature returned answers
        /// `HandleNotFound`.
        SpentProbeDestroyNotFound,
        /// An unsealed key reveals a public key.
        RevealsBeforeSeal,
    }

    type Store = Arc<EncryptingAdapter<InMemoryStorage>>;

    struct HeadlessMutant {
        inner: HeadlessBackupCustody<Store>,
        flaw: HeadlessFlaw,
        /// The commitment and handle of the last sealed key.
        last_sealed: Mutex<Option<([u8; 32], NextSetKeyHandle)>>,
        /// Whether a `Rotation` restore has returned.
        rotation_restored: Mutex<bool>,
        /// Each probe handle, and whether its one signature returned.
        probes: Mutex<HashMap<u64, bool>>,
    }

    impl HeadlessMutant {
        async fn open(flaw: HeadlessFlaw) -> Result<Self, HeadlessBackupError> {
            let store: Store = Arc::new(EncryptingAdapter::new(
                InMemoryStorage::new(),
                Zeroizing::new([3; 32]),
            ));
            let runtime = tokio::runtime::Handle::try_current()
                .map_err(|e| HeadlessBackupError::Unavailable(e.to_string()))?;
            let inner = HeadlessBackupCustody::open(HeadlessBackupConfig {
                profile: scp_did::CustodyProfile::Headless,
                method: scp_did::CopyableMethod::Shamir {
                    shares: [scp_did::ShareDomain::Independent; 5],
                },
                store,
                claims: NextSetCustodyClaims::new(),
                record: HeadlessRecord::Create,
                runtime,
            })
            .await?;
            Ok(Self {
                inner,
                flaw,
                last_sealed: Mutex::new(None),
                rotation_restored: Mutex::new(false),
                probes: Mutex::new(HashMap::new()),
            })
        }

        /// Whether `member` is a probe handle, and whether it signed.
        fn probe(&self, member: NextSetKeyHandle) -> Option<bool> {
            self.probes
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get(&member.id())
                .copied()
        }

        fn spend(&self, member: NextSetKeyHandle) {
            self.probes
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(member.id(), true);
        }

        /// Whether the flaw serves a `Probe` restore as a `Rotation` one.
        fn probe_as_rotation(&self) -> bool {
            matches!(
                self.flaw,
                HeadlessFlaw::ProbeSignsTwice | HeadlessFlaw::ProbeSignsChange
            )
        }
    }

    impl KeyEventSigner for HeadlessMutant {
        type Member = NextSetKeyHandle;

        async fn sign_change(
            &self,
            member: &NextSetKeyHandle,
            change: &SigningChange,
            context: SignatureContext,
        ) -> Result<IndexedSignature, KeyEventSignError> {
            if self.flaw == HeadlessFlaw::ProbeSignsTwice && self.probe(*member).is_some() {
                return Err(KeyEventSignError::NotRestored);
            }
            self.inner.sign_change(member, change, context).await
        }

        async fn sign_probe(
            &self,
            member: &NextSetKeyHandle,
            probe: &CustodyProbe,
        ) -> Result<ProbeSignature, KeyEventSignError> {
            if self.flaw == HeadlessFlaw::ProbeSignsChange && self.probe(*member) == Some(true) {
                return Err(KeyEventSignError::NotRestored);
            }
            let signature = self.inner.sign_probe(member, probe).await?;
            if self.probe(*member).is_some() {
                self.spend(*member);
            }
            Ok(signature)
        }
    }

    impl NextSetCustody for HeadlessMutant {
        async fn generate(&self) -> Result<NextSetKeyHandle, NextSetCustodyError> {
            self.inner.generate().await
        }

        async fn reveal_public_key(
            &self,
            handle: &NextSetKeyHandle,
        ) -> Result<SlhDsaPublicKey, NextSetCustodyError> {
            let point = self.inner.reveal_public_key(handle).await;
            if self.flaw == HeadlessFlaw::RevealsBeforeSeal
                && matches!(point, Err(NextSetCustodyError::BackupNotSealed))
            {
                return SlhDsaPublicKey::from_bytes(&[0x02; 48])
                    .map_err(|e| NextSetCustodyError::Unavailable(e.to_string()));
            }
            point
        }

        async fn destroy(&self, handle: &NextSetKeyHandle) -> Result<(), NextSetCustodyError> {
            self.inner.destroy(handle).await?;
            if self.flaw == HeadlessFlaw::SpentProbeDestroyNotFound
                && self.probe(*handle) == Some(true)
            {
                return Err(NextSetCustodyError::HandleNotFound);
            }
            Ok(())
        }

        async fn seal_backup(
            &self,
            handle: &NextSetKeyHandle,
            request: BackupRequest,
        ) -> Result<BackupArtifact, NextSetCustodyError> {
            match self.inner.seal_backup(handle, request).await {
                Err(NextSetCustodyError::BackupWindowClosed)
                    if self.flaw == HeadlessFlaw::SealsTwice =>
                {
                    Ok(BackupArtifact::Shamir {
                        shares: std::array::from_fn(|_| Zeroizing::new([0; SHAMIR_SHARE_BYTES])),
                    })
                }
                Err(error) => Err(error),
                Ok(artifact) => {
                    let point = self.inner.reveal_public_key(handle).await?;
                    *self
                        .last_sealed
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner) =
                        Some((prerotation_commitment(&point), *handle));
                    Ok(artifact)
                }
            }
        }

        async fn restore(
            &self,
            material: RestoreMaterial,
            expected_commitment: [u8; 32],
            purpose: RestorePurpose,
        ) -> Result<NextSetKeyHandle, NextSetCustodyError> {
            let last = *self
                .last_sealed
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let commitment = match (self.flaw, last) {
                (HeadlessFlaw::SkipsCommitmentCheck, Some((commitment, _))) => commitment,
                _ => expected_commitment,
            };
            let probe = purpose == RestorePurpose::Probe;
            let inner_purpose = if probe && self.probe_as_rotation() {
                RestorePurpose::Rotation
            } else {
                purpose
            };
            let handle = self
                .inner
                .restore(material, commitment, inner_purpose)
                .await?;
            let mut rotated = self
                .rotation_restored
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if !probe {
                *rotated = true;
                return Ok(handle);
            }
            if self.flaw == HeadlessFlaw::RestoreReturnsSealedHandle
                && *rotated
                && let Some((_, sealed)) = last
            {
                return Ok(sealed);
            }
            drop(rotated);
            self.probes
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(handle.id(), false);
            Ok(handle)
        }

        fn custody_kind(&self) -> PreRotationCustodyKind {
            self.inner.custody_kind()
        }

        fn copyable_declaration(&self) -> scp_did::CopyableDeclaration {
            self.inner.copyable_declaration()
        }

        fn custody_id(&self) -> [u8; 16] {
            self.inner.custody_id()
        }
    }

    /// Every case's name and the check it failed, `None` for a pass.
    async fn checks(flaw: Flaw) -> Vec<(&'static str, Option<String>)> {
        summarize(run_every_case(|| async move { Ok::<_, Infallible>(Mutant::new(flaw)) }).await)
    }

    /// Every case's name and the check it failed over a headless mutant.
    async fn headless_checks(flaw: HeadlessFlaw) -> Vec<(&'static str, Option<String>)> {
        summarize(run_every_case(|| HeadlessMutant::open(flaw)).await)
    }

    fn summarize(
        outcomes: Vec<(&'static str, Result<(), super::ConformanceFailure>)>,
    ) -> Vec<(&'static str, Option<String>)> {
        outcomes
            .into_iter()
            .map(|(case, outcome)| (case, outcome.err().map(|f| f.check().to_owned())))
            .collect()
    }

    /// The ten cases in list order, each failing the check given for it.
    fn expected(failing: &[(&str, &str)]) -> Vec<(&'static str, Option<String>)> {
        [
            "generate_then_reveal_gives_a_recovery_key",
            "sign_change_verifies",
            "sign_probe_signs_the_probe_preimage_only",
            "destroy_prevents_sign",
            "invalid_handle_errors",
            "seal_backup_refused_off_headless_or_outside_window",
            "restore_refuses_commitment_mismatch",
            "restore_returns_a_fresh_handle",
            "probe_restore_refuses_sign_change",
            "distinct_custodies_draw_distinct_ids",
        ]
        .into_iter()
        .map(|case| {
            let check = failing
                .iter()
                .find(|(name, _)| *name == case)
                .map(|(_, check)| (*check).to_owned());
            (case, check)
        })
        .collect()
    }

    #[tokio::test]
    async fn the_unbroken_custody_passes_every_case() {
        assert_eq!(checks(Flaw::Unbroken).await, expected(&[]));
    }

    #[tokio::test]
    async fn a_custody_that_reissues_a_destroyed_id_fails_the_destroy_case() {
        assert_eq!(
            checks(Flaw::ReissuesDestroyedId).await,
            expected(&[(
                "destroy_prevents_sign",
                "a destroyed handle's id issued again"
            )])
        );
    }

    #[tokio::test]
    async fn a_custody_whose_probe_signs_d_fails_the_probe_case_at_its_first_check() {
        assert_eq!(
            checks(Flaw::ProbeSignsD).await,
            expected(&[(
                "sign_probe_signs_the_probe_preimage_only",
                "the probe signature"
            )])
        );
    }

    #[tokio::test]
    async fn a_custody_that_seals_a_gone_handle_fails_both_handle_cases() {
        assert_eq!(
            checks(Flaw::SealsUnknownHandle).await,
            expected(&[
                ("destroy_prevents_sign", "seal_backup on a destroyed handle"),
                ("invalid_handle_errors", "seal_backup on an unissued handle"),
            ])
        );
    }

    /// A custody that declares a headless kind over the in-memory custody,
    /// whose artifact restores nothing and whose keys reveal before a seal,
    /// fails every case that seals and restores, each at its first window
    /// check.
    #[tokio::test]
    async fn a_headless_kind_over_the_in_memory_custody_fails_every_window_check() {
        const FIRST_USE: &str = "restore under Rotation before the key's first use";
        assert_eq!(
            checks(Flaw::HeadlessKind).await,
            expected(&[
                ("generate_then_reveal_gives_a_recovery_key", FIRST_USE),
                ("sign_change_verifies", FIRST_USE),
                ("sign_probe_signs_the_probe_preimage_only", FIRST_USE),
                ("destroy_prevents_sign", FIRST_USE),
                ("invalid_handle_errors", FIRST_USE),
                (
                    "seal_backup_refused_off_headless_or_outside_window",
                    "reveal_public_key before the seal"
                ),
                (
                    "restore_refuses_commitment_mismatch",
                    "restore under another commitment under Rotation"
                ),
                (
                    "restore_returns_a_fresh_handle",
                    "restore under the true commitment"
                ),
                ("probe_restore_refuses_sign_change", "restore under Probe"),
            ])
        );
    }

    /// A custody that is not headless and restores under one purpose fails
    /// the restore case, which runs every material under both purposes.
    #[tokio::test]
    async fn a_custody_that_restores_under_probe_fails_the_restore_case() {
        assert_eq!(
            checks(Flaw::RestoresUnderProbe).await,
            expected(&[
                (
                    "restore_refuses_commitment_mismatch",
                    "restore by the EncryptedOfflineBackup method off headless under Probe"
                ),
                (
                    "restore_returns_a_fresh_handle",
                    "restore under Probe returned a handle the custody holds"
                ),
                (
                    "probe_restore_refuses_sign_change",
                    "restore by the EncryptedOfflineBackup method off headless under Probe"
                ),
            ])
        );
    }

    #[tokio::test]
    async fn a_custody_whose_id_shifts_fails_the_destroy_case() {
        assert_eq!(
            checks(Flaw::ShiftsCustodyId).await,
            expected(&[("destroy_prevents_sign", "custody_id after a destroy")])
        );
    }

    #[tokio::test]
    async fn a_custody_whose_id_is_a_constant_fails_the_distinct_id_case() {
        assert_eq!(
            checks(Flaw::ConstantCustodyId).await,
            expected(&[(
                "distinct_custodies_draw_distinct_ids",
                "two custodies over fresh stores returned one custody_id"
            )])
        );
    }

    #[tokio::test]
    async fn a_headless_custody_that_serves_another_method_fails_the_method_checks() {
        assert_eq!(
            checks(Flaw::HeadlessAnyMethod).await,
            expected(&[
                (
                    "generate_then_reveal_gives_a_recovery_key",
                    "two generates returned one handle"
                ),
                (
                    "destroy_prevents_sign",
                    "sign_change by the key destroy left"
                ),
                (
                    "seal_backup_refused_off_headless_or_outside_window",
                    "seal_backup by the ShamirSecretSharing method on the \
                     EncryptedOfflineBackup custody"
                ),
                (
                    "restore_refuses_commitment_mismatch",
                    "restore by the ShamirSecretSharing method on the \
                     EncryptedOfflineBackup custody under Rotation"
                ),
                (
                    "restore_returns_a_fresh_handle",
                    "restore under Rotation returned a handle the custody holds"
                ),
                (
                    "probe_restore_refuses_sign_change",
                    "sign_change by a Probe restore"
                ),
            ])
        );
    }

    /// A real headless custody (Shamir) passes every case, the
    /// `HeadlessBackupCustody` positive control for the flaws below.
    #[tokio::test]
    async fn the_unbroken_headless_custody_passes_every_case() {
        assert_eq!(headless_checks(HeadlessFlaw::Unbroken).await, expected(&[]));
    }

    #[tokio::test]
    async fn a_custody_that_seals_twice_fails_the_window_case() {
        assert_eq!(
            headless_checks(HeadlessFlaw::SealsTwice).await,
            expected(&[(
                "seal_backup_refused_off_headless_or_outside_window",
                "a second seal_backup"
            )])
        );
    }

    #[tokio::test]
    async fn a_custody_that_reveals_before_its_seal_fails_the_window_case() {
        assert_eq!(
            headless_checks(HeadlessFlaw::RevealsBeforeSeal).await,
            expected(&[(
                "seal_backup_refused_off_headless_or_outside_window",
                "reveal_public_key before the seal"
            )])
        );
    }

    #[tokio::test]
    async fn a_custody_that_skips_the_commitment_check_fails_the_commitment_case() {
        assert_eq!(
            headless_checks(HeadlessFlaw::SkipsCommitmentCheck).await,
            expected(&[(
                "restore_refuses_commitment_mismatch",
                "restore under another commitment under Rotation"
            )])
        );
    }

    #[tokio::test]
    async fn a_custody_that_returns_the_sealed_handle_fails_the_fresh_handle_case() {
        assert_eq!(
            headless_checks(HeadlessFlaw::RestoreReturnsSealedHandle).await,
            expected(&[(
                "restore_returns_a_fresh_handle",
                "restore under Probe returned a handle the custody holds"
            )])
        );
    }

    #[tokio::test]
    async fn a_custody_whose_spent_probe_is_not_found_fails_the_fresh_handle_case() {
        assert_eq!(
            headless_checks(HeadlessFlaw::SpentProbeDestroyNotFound).await,
            expected(&[(
                "restore_returns_a_fresh_handle",
                "destroy of a spent probe handle"
            )])
        );
    }

    #[tokio::test]
    async fn a_probe_restore_that_signs_twice_fails_the_probe_restore_case() {
        assert_eq!(
            headless_checks(HeadlessFlaw::ProbeSignsTwice).await,
            expected(&[(
                "probe_restore_refuses_sign_change",
                "a second sign_probe by a Probe restore"
            )])
        );
    }

    #[tokio::test]
    async fn a_probe_restore_that_signs_a_change_fails_the_probe_restore_case() {
        assert_eq!(
            headless_checks(HeadlessFlaw::ProbeSignsChange).await,
            expected(&[(
                "probe_restore_refuses_sign_change",
                "sign_change by a Probe restore"
            )])
        );
    }
}
