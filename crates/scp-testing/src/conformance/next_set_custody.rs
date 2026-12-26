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

use scp_crypto::p256::{P256PublicKey, verify_prehash_strict};
use scp_kel::verify_indexed;
use scp_platform::{
    BackupRequest, CustodyProbe, ENCRYPTED_BACKUP_BYTES, IndexedSignature, KeyEventSignError,
    NextSetCustody, NextSetCustodyError, NextSetKeyHandle, PassphraseSource,
    PreRotationCustodyKind, ProbeSignature, RestoreMaterial, RestorePurpose, SHAMIR_SHARE_BYTES,
    SigningChange,
};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::key_custody::{V41_DIGEST_HEX, V41_PREIMAGE_HEX};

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

/// Spec 25 Vector 41's inception change, whose digest `D` is
/// [`V41_DIGEST_HEX`].
///
/// # Errors
///
/// [`ConformanceFailure`] when the fixture no longer decodes to that change.
pub fn v41_change() -> Result<SigningChange, ConformanceFailure> {
    let preimage = hex::decode(V41_PREIMAGE_HEX).map_err(context("Vector 41's preimage"))?;
    let change = SigningChange::inception(&preimage).map_err(context("Vector 41's preimage"))?;
    ensure(
        hex::encode(change.digest()) == V41_DIGEST_HEX,
        "Vector 41's digest drifted",
    )?;
    Ok(change)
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

/// Generates a key the custody will reveal and sign with. A headless custody
/// refuses both until the key is sealed (§9.7.4.1 item 4, the sealing
/// window), so on one this seals the key by its own method first and drops
/// the artifact.
async fn generate_ready<C: NextSetCustody>(
    custody: &C,
) -> Result<NextSetKeyHandle, ConformanceFailure> {
    let handle = custody.generate().await.map_err(context("generate"))?;
    let kind = custody.custody_kind();
    if is_headless(kind) {
        custody
            .seal_backup(&handle, request_for(kind))
            .await
            .map_err(context("seal_backup before the key's first use"))?;
    }
    Ok(handle)
}

/// The handles are distinct, and each reveals a distinct 33-byte compressed
/// SEC1 point that decodes.
///
/// # Errors
///
/// [`ConformanceFailure`] naming the first check that fails.
pub async fn generate_then_reveal_gives_compressed_point<C: NextSetCustody>(
    custody: &C,
) -> Result<(), ConformanceFailure> {
    let first = generate_ready(custody).await?;
    let second = generate_ready(custody).await?;
    ensure(first != second, "two generates returned one handle")?;
    let point = custody
        .reveal_public_key(&first)
        .await
        .map_err(context("reveal_public_key"))?;
    ensure(
        matches!(point[0], 0x02 | 0x03),
        "the revealed key is not a compressed point",
    )?;
    P256PublicKey::from_sec1(&point).map_err(context("the revealed point"))?;
    let other = custody
        .reveal_public_key(&second)
        .await
        .map_err(context("reveal_public_key"))?;
    ensure(point != other, "two keys revealed one point")
}

/// A change signature verifies under the revealed key over `D`, in the form
/// it carries, and a raw one is not a signature over the hash of the
/// assertion challenge.
///
/// # Errors
///
/// [`ConformanceFailure`] naming the first check that fails.
pub async fn sign_change_verifies<C: NextSetCustody>(
    custody: &C,
) -> Result<(), ConformanceFailure> {
    let handle = generate_ready(custody).await?;
    let point = custody
        .reveal_public_key(&handle)
        .await
        .map_err(context("reveal_public_key"))?;
    let change = v41_change()?;
    let signature = custody
        .sign_change(&handle, &change)
        .await
        .map_err(context("sign_change"))?;
    verify_indexed(&point, &change.digest(), signature.form(), &signature)
        .map_err(context("the change signature over D"))?;
    if let IndexedSignature::Raw { signature } = signature {
        let key = P256PublicKey::from_sec1(&point).map_err(context("the revealed point"))?;
        let challenge_hash: [u8; 32] = Sha256::digest(change.key_event_challenge()).into();
        ensure(
            verify_prehash_strict(&key, &challenge_hash, &signature).is_err(),
            "the raw signature covers the assertion challenge's hash, not D",
        )?;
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
    let point = custody
        .reveal_public_key(&handle)
        .await
        .map_err(context("reveal_public_key"))?;
    let probe = CustodyProbe::fresh().map_err(context("CustodyProbe::fresh"))?;
    let signature = custody
        .sign_probe(&handle, &probe)
        .await
        .map_err(context("sign_probe"))?;
    // `verify` recomputes the probe's digest or challenge, so a signature
    // over the nonce, an event digest or a key-event challenge fails here.
    signature
        .verify(&probe, &point)
        .map_err(context("the probe signature"))?;
    let other = CustodyProbe::fresh().map_err(context("CustodyProbe::fresh"))?;
    ensure(
        signature.verify(&other, &point).is_err(),
        "the probe signature verifies against another probe",
    )?;
    let over_event = match custody
        .sign_change(&handle, &v41_change()?)
        .await
        .map_err(context("sign_change"))?
    {
        IndexedSignature::Raw { signature } => ProbeSignature::raw(signature),
        IndexedSignature::WebAuthnAssertion(assertion) => ProbeSignature::assertion(assertion),
    };
    ensure(
        over_event.verify(&probe, &point).is_err(),
        "a change signature verifies as a probe signature",
    )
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
    let change = v41_change()?;
    custody
        .sign_change(&handle, &change)
        .await
        .map_err(context("sign_change before destroy"))?;
    custody.destroy(&handle).await.map_err(context("destroy"))?;
    check_gone(custody, &handle, &change, "a destroyed handle").await?;
    custody
        .sign_change(&kept, &change)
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
    check_gone(custody, &unknown, &v41_change()?, "an unissued handle").await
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
    let sign_change = custody.sign_change(handle, change).await;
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

/// The headless branch of the seal and restore cases needs the errors and
/// the custody the headless-backup change adds, so a headless custody fails
/// the case until then instead of passing unchecked.
// Stub — see SCP-390: the headless branch asserts `BackupWindowClosed` and
// `CommitmentMismatch` once the headless custody lands.
fn headless_branch_unwritten() -> ConformanceFailure {
    failure(HEADLESS_BRANCH_UNWRITTEN)
}

const HEADLESS_BRANCH_UNWRITTEN: &str = "the headless seal and restore branch is not written yet";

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
/// A headless custody refuses, with `MethodNotOffered`, every
/// request whose method differs from its own kind.
///
/// # Errors
///
/// [`ConformanceFailure`] naming the first check that fails, and for a
/// headless custody until its branch is written.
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
        return Err(headless_branch_unwritten());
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
    custody
        .sign_change(&handle, &v41_change()?)
        .await
        .map_err(context("sign_change after a refused seal"))?;
    Ok(())
}

/// A custody that is not headless refuses `restore` with
/// `MethodNotOffered` for every kind of material under each
/// [`RestorePurpose`].
///
/// A headless custody
/// refuses, with `MethodNotOffered`, material whose method differs from its
/// own kind, under each purpose.
///
/// # Errors
///
/// [`ConformanceFailure`] naming the first check that fails, and for a
/// headless custody until its branch is written.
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
    if headless {
        return Err(headless_branch_unwritten());
    }
    Ok(())
}

/// `restore` never returns a handle the custody already holds.
///
/// A caller's destroy of a restored handle then never destroys the key the
/// artifact copies (`09-security-model.md` §9.7.4.1, "Restore"). A custody
/// that is not headless refuses every restore under both purposes with
/// `MethodNotOffered`, and a returned handle equal to the one key it holds
/// fails first.
///
/// # Errors
///
/// [`ConformanceFailure`] naming the first check that fails, and for a
/// headless custody until its branch is written.
pub async fn restore_returns_a_fresh_handle<C: NextSetCustody>(
    custody: &C,
) -> Result<(), ConformanceFailure> {
    if is_headless(custody.custody_kind()) {
        return Err(headless_branch_unwritten());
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

/// Every case's name and outcome against a fresh custody from `construct`,
/// in the order of the one case list the conformance macro also expands.
pub async fn run_every_case<C: NextSetCustody>(
    construct: impl Fn() -> C,
) -> Vec<(&'static str, Result<(), ConformanceFailure>)> {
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
pub fn distinct_custodies_draw_distinct_ids<C: NextSetCustody>(
    construct: &impl Fn() -> C,
) -> Result<(), ConformanceFailure> {
    let first = construct();
    let second = construct();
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
            generate_then_reveal_gives_compressed_point
            sign_change_verifies
            sign_probe_signs_the_probe_preimage_only
            destroy_prevents_sign
            invalid_handle_errors
            seal_backup_refused_off_headless_or_outside_window
            restore_refuses_commitment_mismatch
            restore_returns_a_fresh_handle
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
                $crate::conformance::next_set_custody::$case(&$constructor()).await
            }
        )*
        $(
            #[tokio::test]
            async fn $pair() -> ::core::result::Result<
                (),
                $crate::conformance::next_set_custody::ConformanceFailure,
            > {
                $crate::conformance::next_set_custody::$pair(&$constructor)
            }
        )*
    };
    (@run ($construct:ident) {$($case:ident)*} {$($pair:ident)*}) => {
        ::std::vec![
            $(
                (
                    ::core::stringify!($case),
                    $crate::conformance::next_set_custody::$case(&$construct()).await,
                ),
            )*
            $(
                (
                    ::core::stringify!($pair),
                    $crate::conformance::next_set_custody::$pair(&$construct),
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
/// `distinct_custodies_draw_distinct_ids`, which evaluates it twice. The caller's crate must depend on `scp-platform` and
/// on `tokio` with the `macros` and `rt` features.
#[macro_export]
macro_rules! next_set_custody_conformance {
    ($constructor:expr) => {
        fn next_set_custody_conformance_constructor() -> impl ::scp_platform::NextSetCustody {
            $constructor
        }

        mod next_set_custody_conformance {
            $crate::__next_set_custody_cases!(
                @each tests (super::next_set_custody_conformance_constructor)
            );
        }
    };
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::future::Future;
    use std::sync::{Mutex, PoisonError};

    use scp_platform::testing::InMemoryNextSetCustody;
    use scp_platform::{
        BackupArtifact, BackupRequest, CustodyProbe, ENCRYPTED_BACKUP_BYTES, IndexedSignature,
        KeyEventSignError, KeyEventSigner, MaybeSend, NextSetCustody, NextSetCustodyError,
        NextSetKeyHandle, PreRotationCustodyKind, ProbeSignature, RestoreMaterial, RestorePurpose,
        SigningChange,
    };
    use zeroize::Zeroizing;

    use super::{HEADLESS_BRANCH_UNWRITTEN, run_every_case, v41_change};

    crate::next_set_custody_conformance!(InMemoryNextSetCustody::new());

    /// The one way each meta-test implementor departs from
    /// `InMemoryNextSetCustody`.
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Flaw {
        /// None: the positive control.
        Unbroken,
        /// `sign_probe` signs Vector 41's event digest `D` in place of the
        /// probe's digest.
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
        ) -> impl Future<Output = Result<IndexedSignature, KeyEventSignError>> + MaybeSend {
            let member = self.inner_of(*member);
            async move { self.inner.sign_change(&member, change).await }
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
            let change = v41_change().map_err(|_| KeyEventSignError::MemberNotFound)?;
            match self.inner.sign_change(member, &change).await? {
                IndexedSignature::Raw { signature } => Ok(ProbeSignature::raw(signature)),
                IndexedSignature::WebAuthnAssertion(assertion) => {
                    Ok(ProbeSignature::assertion(assertion))
                }
            }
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
        ) -> Result<[u8; 33], NextSetCustodyError> {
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

    /// Every case's name and the check it failed, `None` for a pass.
    async fn checks(flaw: Flaw) -> Vec<(&'static str, Option<String>)> {
        run_every_case(|| Mutant::new(flaw))
            .await
            .into_iter()
            .map(|(case, outcome)| (case, outcome.err().map(|f| f.check().to_owned())))
            .collect()
    }

    /// The nine cases in list order, each failing the check given for it.
    fn expected(failing: &[(&str, &str)]) -> Vec<(&'static str, Option<String>)> {
        [
            "generate_then_reveal_gives_compressed_point",
            "sign_change_verifies",
            "sign_probe_signs_the_probe_preimage_only",
            "destroy_prevents_sign",
            "invalid_handle_errors",
            "seal_backup_refused_off_headless_or_outside_window",
            "restore_refuses_commitment_mismatch",
            "restore_returns_a_fresh_handle",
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

    /// A custody of a headless kind reaches the stub branch of the seal and
    /// restore cases, which fail it, after passing the method checks.
    #[tokio::test]
    async fn a_headless_custody_fails_the_unwritten_branch() {
        assert_eq!(
            checks(Flaw::HeadlessKind).await,
            expected(&[
                (
                    "seal_backup_refused_off_headless_or_outside_window",
                    HEADLESS_BRANCH_UNWRITTEN
                ),
                (
                    "restore_refuses_commitment_mismatch",
                    HEADLESS_BRANCH_UNWRITTEN
                ),
                ("restore_returns_a_fresh_handle", HEADLESS_BRANCH_UNWRITTEN),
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
                    "seal_backup_refused_off_headless_or_outside_window",
                    "seal_backup by the ShamirSecretSharing method on the \
                     EncryptedOfflineBackup custody"
                ),
                (
                    "restore_refuses_commitment_mismatch",
                    "restore by the ShamirSecretSharing method on the \
                     EncryptedOfflineBackup custody under Rotation"
                ),
                ("restore_returns_a_fresh_handle", HEADLESS_BRANCH_UNWRITTEN),
            ])
        );
    }
}
