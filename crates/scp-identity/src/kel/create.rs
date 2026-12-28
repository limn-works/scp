//! `Identity::create`: the inception under the collection flow
//! (`03-identity.md` §3.10.10; `09-security-model.md` §9.7.4.1 items 3 to 5,
//! §9.7.4.2 R10).
//!
//! `create` runs every refusal that needs no key synchronously, then hands
//! the rest to a spawned task, because no order avoids holding a key across
//! an await: generation is itself an await, and the device record carries
//! the event digest, which needs the keys. Until that record exists, a
//! creation record (`17-persistence-and-storage.md` §17.3) names each key
//! before the next is generated, so `Identity::unfinished` reaches every key
//! a crash leaves. The task runs from the first key through the device-record
//! write, so a caller that drops `create` cancels nothing, and its result
//! owns an abandonment guard that destroys every key the composition minted
//! when nobody takes the pending event out of it.

use std::future::Future;
use std::sync::{Arc, Mutex, PoisonError};

use scp_crypto::composite::CompositePublicKey;
use scp_crypto::key_id::{SigningAlgorithm, SigningPublicKey};
use scp_crypto::slh_dsa::SlhDsaPublicKey;
use scp_did::{
    CommitmentEntry, CustodyProfile, CustodyType, EntryRole, FixedCommitment, HeadlessNextSetError,
    Identifier, KeyAlgorithm, KeyCondition, KeyRole, check_copyable_declaration,
    check_headless_next_set, quorums_overlap,
};
use scp_kel::constants::MAX_NEXT_SET_SIZE;
use scp_kel::{
    CheckStep, Continuation, CustodyProbe, EncodedPreimage, EventPreimage, InceptionFields,
    KeyStateSnapshot, SignerGroup, SigningChange, SnapshotEntry, derive_identifier,
    encode_preimage, prerotation_commitment,
};
use scp_platform::{
    BackupRequest, EncryptedStorage, KeyHandle, KeyType, NextSetCustodyError, NextSetKeyHandle,
    PreRotationCustodyKind, PublicKey, RestorePurpose,
};

use super::abandon::{NamedNextKey, abandon_composition, destroy_keys};
use super::creation_record::{
    CreationId, CreationRecord, MemberHandles, delete_creation_record, read_creation_record,
    write_creation_record,
};
use super::device_record::{
    DeviceRecord, EventRef, NextSetEntry, read_device_record, write_device_record,
};
use super::error::{CleanupFailure, CreateError, UndestroyedKey};
use super::slot::{ErasedBackupCeremony, KeyCustodySlot, NextSetCustodySlot};
use super::unfinished::KeptComposition;
use super::{Identity, IdentityConfig, IdentityError, ScpIdentity};

/// The members that sign one group, each by root-set or next-set index and
/// by the algorithm of its signature (`09-security-model.md` §9.7.4.2
/// definitions, "Signature algorithm list").
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupSigners {
    /// Each member's index and the algorithm its signature takes, the byte
    /// field 7 binds beside the index.
    pub members: Vec<(u8, SigningAlgorithm)>,
}

/// Who signs an event that needs a root threshold (`03-identity.md`
/// §3.10.10).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignerPlan {
    /// This SDK signs every group with its own members and publishes.
    ThisSdk,
    /// The preimage binds each group's signer index list and algorithm list, and
    /// the composing method returns the event awaiting signatures.
    Groups {
        /// The reveal group of a reveal-authorized event.
        reveal: GroupSigners,
        /// The group of the root set the event installs; an inception's one
        /// group.
        installed_root: GroupSigners,
        /// The group of the standing root set.
        standing_root: GroupSigners,
    },
}

/// What a composing method returns under the collection flow
/// (`03-identity.md` §3.10.10).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EventOutcome {
    /// The composed event, awaiting the signatures its plan names.
    AwaitingSignatures(PendingEvent),
}

/// A composed event awaiting its signatures (`03-identity.md` §3.10.10).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingEvent {
    /// The identity the event creates or extends.
    pub identifier: Identifier,
    /// The event's signed preimage.
    pub preimage: Vec<u8>,
    /// SHA-256 of `preimage`.
    pub event_digest: [u8; 32],
    /// The encoded event units from the inception through the predecessor,
    /// which each signing device checks the event against at the head it
    /// holds (`09-security-model.md` §9.7.4.2 R10). Empty for an inception.
    pub chain: Vec<Vec<u8>>,
}

/// What `create` returns once the device record holds the composition
/// (`03-identity.md` §3.10.10).
pub struct Created<S: EncryptedStorage + Clone> {
    /// The handle.
    pub identity: Identity<S>,
    /// The inception, awaiting its signatures.
    pub outcome: EventOutcome,
}

/// What the synchronous checks hand the spawned task.
#[derive(Debug)]
pub(super) struct CheckedPlan {
    /// The algorithm the root member's signature takes, which a root group
    /// admits only as `MlDsa87EcdsaP384Sha512` (§9.7.4.2 definitions).
    pub(super) root_algorithm: SigningAlgorithm,
    /// Each next-set member's method, in list order, as its commitment
    /// entry declares it.
    pub(super) members: Vec<CustodyType>,
    /// The next threshold the next-set check read from
    /// `IdentityConfig.next_threshold`, which the commitment list carries.
    pub(super) next_threshold: u32,
    /// Each member's ceremony and its request, in list order, `None` for a
    /// `Custom` slot: the one request the next-set check read, which reaches
    /// `seal_backup` (§3.10.10).
    pub(super) requests: Vec<Option<CeremonyPlan>>,
}

/// A `Copyable` slot's ceremony and the request the next-set check read
/// from it once.
pub(super) struct CeremonyPlan {
    ceremony: ErasedBackupCeremony,
    request: BackupRequest,
}

impl std::fmt::Debug for CeremonyPlan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CeremonyPlan")
            .field("request", &self.request)
            .finish_non_exhaustive()
    }
}

impl<S: EncryptedStorage + Clone + 'static> Identity<S> {
    /// Composes the inception event under the collection flow, and writes its
    /// `KeptComposition` into this device's record
    /// (`17-persistence-and-storage.md` §17.3) before it returns
    /// (`09-security-model.md` §9.7.4.2 R10).
    ///
    /// Before any key exists, `create` runs the next-set check of
    /// `03-identity.md` §3.10.10 (§9.7.4.1 item 4; on `Headless`, the floor
    /// rule of "The headless floor in a set"), then refuses a plan other than
    /// one `installed_root` member at root index 0. It then generates the
    /// next-set members in list order and confirms each signs
    /// (§9.7.4.1 item 5(d)) before it generates the next, mints `#0` and
    /// `#active`, composes the inception, and writes the device record. A
    /// creation record names each key before the next is generated, and
    /// `create` deletes it once the device record names every key.
    ///
    /// On a failure or a panic after the first key, `create` destroys every
    /// key it minted, removes its records, and then returns the error or
    /// resumes the panic. A key it fails to destroy stays named in the
    /// creation record, which [`unfinished`](Self::unfinished) lists.
    ///
    /// Must be awaited inside a Tokio runtime: everything from the first key
    /// through the record write runs in a spawned task, which dropping the
    /// returned future does not cancel. A task whose caller left destroys
    /// every key it minted and removes its record. A runtime shutdown
    /// cancels the task as a process stop does, and the creation or device
    /// record then names every key, for
    /// [`abandon_unfinished`](Self::abandon_unfinished).
    ///
    /// # Errors
    ///
    /// [`CreateError::error`] is:
    /// - [`IdentityError::IllegalKeyEvent`] at `Content` where `next_set`
    ///   holds no member or more than `MAX_NEXT_SET_SIZE`, or
    ///   `next_threshold` lies outside 1 to the member count.
    /// - On `Headless`, the floor rule's refusals in its order:
    ///   [`IdentityError::ThresholdAdmitsDisjointQuorums`] where
    ///   `next_threshold` is at or below half the member count;
    ///   [`IdentityError::MethodNotOfferedOnProfile`] where a member declares
    ///   no method, or one the table does not offer on `Headless`;
    ///   [`IdentityError::NoIndependentSubstrate`] where no member is the
    ///   floor, or the members that are not the floor reach `next_threshold`.
    /// - On another profile, for the first member in list order whose method
    ///   is not admitted on `config.profile`:
    ///   [`IdentityError::MethodNotOfferedOnProfile`] where another method is
    ///   admitted there, shipped or caller-supplied, and
    ///   [`IdentityError::NoIndependentSubstrate`] where none is; then
    ///   [`IdentityError::ThresholdAdmitsDisjointQuorums`] where
    ///   `next_threshold` is at or below half the member count.
    /// - [`IdentityError::BackupCeremonyMismatch`] for the first member whose
    ///   slot arm does not match its method: a copyable method outside a
    ///   `Copyable` slot, or another method inside one.
    /// - [`IdentityError::SignatureSetIncomplete`] for a plan other than one
    ///   `installed_root` member at index 0, and for `SignerPlan::ThisSdk`.
    /// - [`IdentityError::IllegalKeyEvent`] at `Header` where the one
    ///   `installed_root` member names an algorithm other than
    ///   `MlDsa87EcdsaP384Sha512`.
    /// - [`IdentityError::ThresholdAdmitsDisjointQuorums`] for an
    ///   `installed_root` group of more than one member, which the inception's
    ///   threshold of 1 cannot cover by a majority.
    /// - [`IdentityError::IllegalKeyEvent`] where the composed inception
    ///   fails R2 or R3's check order.
    /// - [`IdentityError::CustodySigningFailed`] where a custody fails to
    ///   generate, reveal or probe a key, or a member's probe signature does
    ///   not verify against that member's public key, or a copyable member's
    ///   probe handle is not destroyed.
    /// - [`IdentityError::BackupNotConfirmed`] where a copyable member's
    ///   `seal_backup` fails, its ceremony returns no material, or `restore`
    ///   refuses the material.
    /// - [`IdentityError::PersistFailed`] where a record cannot be written,
    ///   the creation record is gone because `abandon_unfinished` abandoned
    ///   the creation, a device record already exists for the identifier,
    ///   or the runtime cancelled the task.
    ///
    /// [`CreateError::cleanup`] is `Some` where the cleanup after that
    /// failure left a key live or the creation record in place
    /// ([`CleanupFailure::Incomplete`]), or where the runtime cancelled the
    /// task before any cleanup ran ([`CleanupFailure::NotAttempted`]).
    pub fn create(
        config: IdentityConfig<S>,
        signers: SignerPlan,
    ) -> impl Future<Output = Result<Created<S>, CreateError>> + Send {
        let checked = check_create(&config, signers);
        async move {
            let plan = checked?;
            let creation = CreationId::fresh()?;
            let shared = SharedMinted::default();
            let task = tokio::spawn(compose_inception(
                config,
                plan,
                creation,
                Arc::clone(&shared),
            ));
            match task.await {
                Ok(Ok(mut result)) => {
                    let (identity, outcome) = result.take().ok_or(IdentityError::PersistFailed)?;
                    Ok(Created { identity, outcome })
                }
                Ok(Err(error)) => Err(error),
                Err(join) if join.is_panic() => std::panic::resume_unwind(join.into_panic()),
                Err(join) => {
                    tracing::error!(%join, %creation, "the runtime cancelled identity creation");
                    // The cancelled task attempted no cleanup, so every key
                    // it minted may be live.
                    let minted = minted_now(&shared);
                    Err(CreateError {
                        error: IdentityError::PersistFailed,
                        cleanup: Some(Box::new(CleanupFailure::NotAttempted {
                            creation,
                            composition: minted.recorded.map(|(identifier, event_digest)| {
                                KeptComposition {
                                    identifier,
                                    sequence: 0,
                                    event_digest,
                                }
                            }),
                            minted: minted.all(),
                        })),
                    })
                }
            }
        }
    }
}

/// The refusals `create` runs before any key exists, in order: the next-set
/// check (`03-identity.md` §3.10.10; §9.7.4.1 item 4), then the plan's shape
/// and the threshold rule (item 3). Reads `config.next_threshold` once, and
/// the checked plan carries that value to the commitment list.
pub(super) fn check_create<S: EncryptedStorage + Clone>(
    config: &IdentityConfig<S>,
    signers: SignerPlan,
) -> Result<CheckedPlan, IdentityError> {
    let next_threshold = config.next_threshold;
    check_next_set_size(&config.next_set, next_threshold)?;
    let members = check_offer(&config.next_set, next_threshold, &config.profile)?;
    let requests = check_ceremonies(&config.next_set)?;
    let root_algorithm = check_plan(signers)?;
    Ok(CheckedPlan {
        root_algorithm,
        members,
        next_threshold,
        requests,
    })
}

/// The first step of the next-set check (`03-identity.md` §3.10.10,
/// "`create`'s first check is the next-set check"): the set's size and the
/// threshold's range, as content refusals.
fn check_next_set_size(
    next_set: &[NextSetCustodySlot],
    next_threshold: u32,
) -> Result<(), IdentityError> {
    let content = IdentityError::IllegalKeyEvent {
        stage: CheckStep::Content,
    };
    let count = next_set.len();
    if !(1..=MAX_NEXT_SET_SIZE as usize).contains(&count)
        || !usize::try_from(next_threshold).is_ok_and(|threshold| (1..=count).contains(&threshold))
    {
        tracing::error!(
            count,
            next_threshold,
            "the next set's size or threshold is out of range"
        );
        return Err(content);
    }
    Ok(())
}

/// The method-by-profile step of the next-set check (§9.7.4.1 item 4):
/// on `Headless` the headless floor rule over the members' methods, which
/// checks the threshold before any method, so a set that is both
/// under-thresholded and not offered gives `ThresholdAdmitsDisjointQuorums`;
/// otherwise each member's method in list order, then quorum overlap.
/// Returns each member's declared method, in list order. A kind that
/// declares no method names no method the table offers on `Headless`.
fn check_offer(
    next_set: &[NextSetCustodySlot],
    next_threshold: u32,
    profile: &CustodyProfile,
) -> Result<Vec<CustodyType>, IdentityError> {
    let count = next_set.len();
    if matches!(profile, CustodyProfile::Headless) {
        if !quorums_overlap(count, next_threshold) {
            return Err(IdentityError::ThresholdAdmitsDisjointQuorums);
        }
        let members = next_set
            .iter()
            .map(|slot| {
                let custody = slot
                    .custody_kind()
                    .declared_custody_type()
                    .ok_or(IdentityError::MethodNotOfferedOnProfile)?;
                check_declaration(slot, custody)
            })
            .collect::<Result<Vec<_>, _>>()?;
        check_headless_next_set(&members, next_threshold).map_err(headless_refusal)?;
        return Ok(members);
    }
    let members = next_set
        .iter()
        .map(|slot| {
            let custody = check_offer_off_headless(slot.custody_kind(), profile, admitted_on)?;
            check_declaration(slot, custody)
        })
        .collect::<Result<Vec<_>, _>>()?;
    if !quorums_overlap(count, next_threshold) {
        return Err(IdentityError::ThresholdAdmitsDisjointQuorums);
    }
    Ok(members)
}

/// The last step of the next-set check: each member's slot arm, and each
/// `Copyable` slot's ceremony request against the slot's custody kind.
/// Reads each ceremony's request once and returns it, `None` for a
/// `Custom` slot; that one value reaches `seal_backup`.
fn check_ceremonies(
    next_set: &[NextSetCustodySlot],
) -> Result<Vec<Option<CeremonyPlan>>, IdentityError> {
    let mut requests = Vec::with_capacity(next_set.len());
    for (slot, member) in next_set.iter().zip(0u8..) {
        let kind = slot.custody_kind();
        if copyable(kind) != slot.ceremony().is_some() {
            tracing::error!(
                member,
                ?kind,
                "a next-set member sits in a slot of the wrong arm"
            );
            return Err(IdentityError::BackupCeremonyMismatch { member });
        }
        let plan = slot.ceremony().map(|ceremony| CeremonyPlan {
            ceremony: ceremony.clone(),
            request: ceremony.request(),
        });
        if let Some(plan) = &plan
            && plan.request.custody_kind() != kind
        {
            tracing::error!(member, ?kind, requested = ?plan.request.custody_kind(), "a ceremony requests another method than its custody's");
            return Err(IdentityError::BackupCeremonyMismatch { member });
        }
        requests.push(plan);
    }
    Ok(requests)
}

/// Whether `kind` is one of the three copyable methods, whose member needs a
/// `Copyable` slot and its ceremony (§9.7.4.1 item 4, "Headless methods").
/// Every arm names its kinds, so a kind added to the enum fails to compile
/// here until someone decides its arm.
const fn copyable(kind: PreRotationCustodyKind) -> bool {
    match kind {
        PreRotationCustodyKind::EncryptedOfflineBackup
        | PreRotationCustodyKind::ShamirSecretSharing
        | PreRotationCustodyKind::PaperBackupBip39 => true,
        PreRotationCustodyKind::InMemory
        | PreRotationCustodyKind::HardwareSecurityKey
        | PreRotationCustodyKind::SecondaryDeviceEnclave
        | PreRotationCustodyKind::PlatformCloudKeyStore
        | PreRotationCustodyKind::Callback
        | PreRotationCustodyKind::IndependentPrincipalBackend => false,
    }
}

/// An inception has one group, `installed_root`, and this SDK mints one root
/// member at index 0 under threshold 1 (§3.10.10; §9.7.4.1 quorum overlap).
/// A root group admits the composite alone (§9.7.4.2 definitions, "Signature
/// algorithm list"), so a member that names `SlhDsaSha2_192s` is refused at
/// the step that reads field 7, `Header`, before any key exists.
fn check_plan(signers: SignerPlan) -> Result<SigningAlgorithm, IdentityError> {
    let SignerPlan::Groups {
        reveal,
        installed_root,
        standing_root,
    } = signers
    else {
        // Stub — see SCP-006: `ThisSdk` signs and publishes through the
        // `IdentityBackend` the publish half adds (03-identity.md §3.10.10).
        return Err(IdentityError::SignatureSetIncomplete);
    };
    if !reveal.members.is_empty() || !standing_root.members.is_empty() {
        return Err(IdentityError::SignatureSetIncomplete);
    }
    match installed_root.members.as_slice() {
        [(0, SigningAlgorithm::MlDsa87EcdsaP384Sha512)] => {
            Ok(SigningAlgorithm::MlDsa87EcdsaP384Sha512)
        }
        [(0, algorithm)] => {
            tracing::error!(
                ?algorithm,
                "a root group names an algorithm it does not admit"
            );
            Err(IdentityError::IllegalKeyEvent {
                stage: CheckStep::Header,
            })
        }
        members if !quorums_overlap(members.len(), 1) => {
            Err(IdentityError::ThresholdAdmitsDisjointQuorums)
        }
        _ => Err(IdentityError::SignatureSetIncomplete),
    }
}

/// The method-by-profile check on a profile other than `Headless`, under the
/// admission table `admits` (`03-identity.md` §3.10.10, SCP-IDENT-1121).
///
/// `admits` answers both whether the kind's method is admitted and whether
/// another method is, over `CustodyType::ALL`, the type's own variant list,
/// so a method added to the type is weighed here. A refused method gives
/// `MethodNotOfferedOnProfile` where another method is admitted and
/// `NoIndependentSubstrate` where none is. The table is an argument so that
/// a test reaches the second answer, which no profile gives under this
/// build's table, since a caller-supplied `Fido2Token` conforms everywhere.
fn check_offer_off_headless(
    kind: PreRotationCustodyKind,
    profile: &CustodyProfile,
    admits: impl Fn(CustodyType, &CustodyProfile) -> bool,
) -> Result<CustodyType, IdentityError> {
    if let Some(custody_type) = kind.declared_custody_type()
        && admits(custody_type, profile)
    {
        return Ok(custody_type);
    }
    let admitted_elsewhere = CustodyType::ALL.iter().any(|&other| admits(other, profile));
    Err(if admitted_elsewhere {
        IdentityError::MethodNotOfferedOnProfile
    } else {
        IdentityError::NoIndependentSubstrate
    })
}

/// The copyable-method condition of §9.7.4.1 item 4 on a member whose kind
/// declares `custody`: its custody's declaration must match that kind and,
/// for a copyable method, conform. The one condition function decides it;
/// a refusal is `MethodNotOfferedOnProfile`.
fn check_declaration(
    slot: &NextSetCustodySlot,
    custody: CustodyType,
) -> Result<CustodyType, IdentityError> {
    check_copyable_declaration(Some(custody), slot.copyable_declaration()).map_err(|refusal| {
        tracing::error!(%refusal, %custody, "a next-set member's method declaration is not offered");
        IdentityError::MethodNotOfferedOnProfile
    })?;
    Ok(custody)
}

/// The `IdentityError` each refusal of the headless floor rule maps to
/// (`09-security-model.md` §9.7.4.1 item 4, "The headless floor in a set").
fn headless_refusal(refusal: HeadlessNextSetError) -> IdentityError {
    tracing::error!(%refusal, "the next set does not meet the headless floor");
    match refusal {
        HeadlessNextSetError::NotOffered { .. } => IdentityError::MethodNotOfferedOnProfile,
        HeadlessNextSetError::QuorumsCanBeDisjoint { .. } => {
            IdentityError::ThresholdAdmitsDisjointQuorums
        }
        HeadlessNextSetError::NoFloorMember
        | HeadlessNextSetError::NonFloorMembersMeetThreshold { .. } => {
            IdentityError::NoIndependentSubstrate
        }
        HeadlessNextSetError::ThresholdOutOfRange { .. } => IdentityError::IllegalKeyEvent {
            stage: CheckStep::Content,
        },
    }
}

/// Whether `custody_type` may hold a next-set member on `profile`, a profile
/// other than `Headless`: the SDK admits it, shipped or caller-supplied
/// (`CustodyOffer::admits`).
fn admitted_on(custody_type: CustodyType, profile: &CustodyProfile) -> bool {
    custody_type.offered_on(profile).admits()
}

/// The keys a composition minted so far, shared with the cleanup so a
/// panic in the composition loses none of them.
#[derive(Debug, Default, Clone)]
pub(super) struct Minted {
    /// The identifier whose device record the composition is about to
    /// write, once it is (§17.3, "One record owns a key").
    identifier: Option<Identifier>,
    /// Each next-set member's handles, in mint order.
    next: Vec<MemberHandles>,
    /// `#0`, then `#active`.
    keys: Vec<KeyHandle>,
    /// The inception whose device record names every key, once written.
    recorded: Option<(Identifier, [u8; 32])>,
}

impl Minted {
    /// The creation record naming every key minted so far.
    fn record(&self) -> CreationRecord {
        CreationRecord {
            identifier: self.identifier,
            next: self.next.clone(),
            keys: self.keys.clone(),
        }
    }

    /// Every key minted so far, as undestroyed keys.
    fn all(&self) -> Vec<UndestroyedKey> {
        self.next_handles()
            .into_iter()
            .map(|key| UndestroyedKey::NextSetMember {
                member: key.member,
                handle: key.handle,
            })
            .chain(self.keys.iter().copied().map(UndestroyedKey::Key))
            .collect()
    }

    /// Names `probe` as `member`'s probe handle. The member's generated
    /// handle is always named first; were it absent, the probe handle is
    /// named as the member's only handle, so no minted handle goes unnamed.
    fn note_probe(&mut self, member: u8, custody_id: [u8; 16], probe: NextSetKeyHandle) {
        match self.next.iter_mut().find(|entry| entry.member == member) {
            Some(entry) => entry.probe = Some(probe),
            None => self.next.push(MemberHandles {
                member,
                custody_id,
                generated: probe,
                probe: None,
            }),
        }
    }

    /// Every next-set handle minted so far, with its member index and
    /// custody id.
    fn next_handles(&self) -> Vec<NamedNextKey> {
        self.next
            .iter()
            .flat_map(|entry| {
                entry.handles().map(|(member, handle)| NamedNextKey {
                    member,
                    custody_id: entry.custody_id,
                    handle,
                    commitment: None,
                })
            })
            .collect()
    }
}

/// The minted keys, shared between the composition and its cleanup.
type SharedMinted = Arc<Mutex<Minted>>;

/// A copy of the minted keys. A poisoned lock still holds every key the
/// composition recorded before it panicked.
fn minted_now(shared: &SharedMinted) -> Minted {
    shared
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone()
}

/// The spawned half of `create`: runs the composition in its own task, so a
/// panic there is caught, and on a failure or a panic destroys every key the
/// composition minted before it returns the error or resumes the panic
/// (§17.3).
pub(super) async fn compose_inception<S: EncryptedStorage + Clone + 'static>(
    config: IdentityConfig<S>,
    plan: CheckedPlan,
    creation: CreationId,
    shared: SharedMinted,
) -> Result<CreateResult<S>, CreateError> {
    let composing = tokio::spawn(compose_keys_and_record(
        config.clone(),
        plan,
        creation,
        Arc::clone(&shared),
    ));
    let (error, panic) = match composing.await {
        Ok(Ok((keys, pending))) => {
            return Ok(CreateResult {
                inner: Some((Identity { config, keys }, pending)),
                runtime: tokio::runtime::Handle::current(),
            });
        }
        Ok(Err(error)) => (error, None),
        Err(join) if join.is_panic() => (IdentityError::PersistFailed, Some(join.into_panic())),
        Err(join) => {
            tracing::error!(%join, "the runtime cancelled the composition");
            (IdentityError::PersistFailed, None)
        }
    };

    let minted = minted_now(&shared);
    // Name every minted key first, including one whose own rewrite failed,
    // so a key this cleanup fails to destroy stays listed.
    let named = {
        let _held = config.record_lock.hold().await;
        write_creation_record(&config.persistence, creation, &minted.record()).await
    };
    let abandoned = match minted.recorded {
        Some((identifier, event_digest)) => {
            match abandon_composition(&config, &identifier, &event_digest).await {
                Ok(undestroyed) => Some(undestroyed),
                Err(abandon) => {
                    tracing::error!(code = abandon.code(), "removing the device record failed");
                    None
                }
            }
        }
        None => None,
    };
    let records_clean = minted.recorded.is_none() || abandoned.is_some();
    let undestroyed = match abandoned {
        Some(undestroyed) => undestroyed,
        // A refused check destroys none, so every key stays live.
        None => destroy_keys(&config, &minted.next_handles(), &minted.keys)
            .await
            .unwrap_or_else(|refused| {
                tracing::error!(
                    code = refused.code(),
                    "the cleanup's next-set check refused"
                );
                minted.all()
            }),
    };
    let removed = undestroyed.is_empty() && records_clean && {
        let _held = config.record_lock.hold().await;
        delete_creation_record(&config.persistence, creation)
            .await
            .is_ok()
    };
    let cleanup = (!removed).then(|| {
        tracing::error!(
            code = error.code(),
            %creation,
            undestroyed = undestroyed.len(),
            named = named.is_ok(),
            "identity creation failed, and its cleanup did not complete"
        );
        CleanupFailure::Incomplete {
            creation,
            // Where the record could not be rewritten, it may not name the
            // last key, so the caller gets every key minted.
            undestroyed: if named.is_ok() || undestroyed.is_empty() {
                undestroyed
            } else {
                minted.all()
            },
        }
    });
    if let Some(panic) = panic {
        std::panic::resume_unwind(panic);
    }
    Err(CreateError {
        error,
        cleanup: cleanup.map(Box::new),
    })
}

/// Adds a key to the shared list, then rewrites the creation record to name
/// it, refusing where the record is gone because `abandon_unfinished`
/// abandoned this creation (§17.3).
async fn note_minted<S: EncryptedStorage + Clone>(
    config: &IdentityConfig<S>,
    creation: CreationId,
    shared: &SharedMinted,
    add: impl FnOnce(&mut Minted),
) -> Result<(), IdentityError> {
    let record = {
        let mut minted = shared.lock().unwrap_or_else(PoisonError::into_inner);
        add(&mut minted);
        minted.record()
    };
    let _held = config.record_lock.hold().await;
    require_creation_record(config, creation).await?;
    write_creation_record(&config.persistence, creation, &record).await
}

/// Refuses where `creation`'s record is gone.
async fn require_creation_record<S: EncryptedStorage + Clone>(
    config: &IdentityConfig<S>,
    creation: CreationId,
) -> Result<(), IdentityError> {
    if read_creation_record(&config.persistence, creation)
        .await?
        .is_none()
    {
        tracing::error!(%creation, "the creation record is gone: abandon_unfinished abandoned it");
        return Err(IdentityError::PersistFailed);
    }
    Ok(())
}

/// Step 5 of §2.6: the inception preimage over `#0`, `#active` and one
/// commitment entry per next-set member, in list order, each entry declaring
/// its own key's custody type and `SlhDsaSha2_192s`, under the next threshold
/// the next-set check read. The snapshot names `#0` and `#active` by `key_id`
/// and field 13 carries both composite keys (§9.7.4.2 fields 10 and 13).
/// Returns the preimage and the commitment it binds.
async fn compose_preimage(
    custody: &KeyCustodySlot,
    plan: CheckedPlan,
    root: KeyHandle,
    active: KeyHandle,
    next_keys: &[SlhDsaPublicKey],
) -> Result<(EncodedPreimage, FixedCommitment), IdentityError> {
    let root_key = composite_key(custody.public_key(&root).await, "#0")?;
    let active_key = composite_key(custody.public_key(&active).await, "#active")?;
    let commitment = FixedCommitment {
        commitments: plan
            .members
            .iter()
            .zip(next_keys)
            .map(|(&custody_type, key)| CommitmentEntry {
                commitment: prerotation_commitment(key),
                custody_type,
                key_algorithm: KeyAlgorithm::SlhDsaSha2_192s,
            })
            .collect(),
        next_threshold: plan.next_threshold,
    };
    let encoded = inception_preimage(&InceptionDraft {
        root: current_entry(
            &root_key,
            EntryRole::RootMember,
            custody.custody_type(root).key_entry_custody_type(),
        ),
        active: current_entry(
            &active_key,
            EntryRole::Active,
            custody.custody_type(active).key_entry_custody_type(),
        ),
        root_key,
        active_key,
        root_algorithm: plan.root_algorithm,
        commitment: commitment.clone(),
    })?;
    Ok((encoded, commitment))
}

/// Steps 1 to 6 of §2.6: the creation record, each next-set member and its
/// probe in list order, `#0` and `#active`, the inception, and the
/// device-record write that supersedes the creation record.
async fn compose_keys_and_record<S: EncryptedStorage + Clone>(
    config: IdentityConfig<S>,
    mut plan: CheckedPlan,
    creation: CreationId,
    shared: SharedMinted,
) -> Result<(ScpIdentity, PendingEvent), IdentityError> {
    // The record exists before the first key, so `unfinished` lists every
    // creation that reached a generation (§17.3).
    write_creation_record(&config.persistence, creation, &CreationRecord::default()).await?;

    // Each member is generated, named and probed before the next is
    // generated (§9.7.4.1 item 5, steps (c) and (d)).
    let requests = std::mem::take(&mut plan.requests);
    let mut next = Vec::with_capacity(config.next_set.len());
    let mut next_keys = Vec::with_capacity(config.next_set.len());
    for ((slot, ceremony), member) in config.next_set.iter().zip(requests).zip(0u8..) {
        let custody_id = slot.custody_id();
        let handle = slot
            .generate()
            .await
            .map_err(|error| custody_failed("generating a next-set member", &error))?;
        note_minted(&config, creation, &shared, |minted| {
            minted.next.push(MemberHandles {
                member,
                custody_id,
                generated: handle,
                probe: None,
            });
        })
        .await?;
        // A `Custom` member's own key signs the probe; a `Copyable` member's
        // restored copy does, and is destroyed once the probe verifies.
        let (key, restored) = match ceremony {
            None => (reveal_member(slot, &handle).await?, None),
            Some(plan) => {
                let copy = CopyableMember {
                    member,
                    custody_id,
                    handle,
                };
                let (key, probe) =
                    restore_copy(&config, creation, &shared, slot, plan, copy).await?;
                (key, Some(probe))
            }
        };
        let probe = CustodyProbe::fresh()
            .map_err(|error| custody_failed("drawing the probe nonce", &error))?;
        slot.sign_probe(&restored.unwrap_or(handle), &probe)
            .await
            .map_err(|error| custody_failed("signing the reachability probe", &error))?
            .verify(&probe, &SigningPublicKey::SlhDsaSha2_192s(key))
            .map_err(|error| custody_failed("verifying the reachability probe", &error))?;
        if let Some(restored) = restored {
            slot.destroy(&restored)
                .await
                .map_err(|error| custody_failed("destroying the probe handle", &error))?;
        }
        next.push(NextSetEntry {
            member,
            custody_id,
            handle,
            commitment: prerotation_commitment(&key),
        });
        next_keys.push(key);
    }
    // Every member's committed key is still there before the root keys
    // exist or the preimage is composed (§3.10.10).
    confirm_every_member(&config, &next, &next_keys).await?;

    let custody = &config.custody;
    let root = custody
        .generate_key_event_keypair()
        .await
        .map_err(|error| custody_failed("generating #0", &error))?;
    note_minted(&config, creation, &shared, |minted| minted.keys.push(root)).await?;
    let active = custody
        .generate_keypair(KeyType::CompositeSigning)
        .await
        .map_err(|error| custody_failed("generating #active", &error))?;
    note_minted(&config, creation, &shared, |minted| {
        minted.keys.push(active);
    })
    .await?;
    let (encoded, commitment) = compose_preimage(custody, plan, root, active, &next_keys).await?;
    let preimage = encoded.signed_preimage();
    SigningChange::inception(&preimage)?;
    let identifier = inception_identifier(&encoded)?;
    let event_digest = encoded.event_digest();
    let record = inception_record(root, active, next, identifier, event_digest);
    {
        let _held = config.record_lock.hold().await;
        require_creation_record(&config, creation).await?;
        refuse_existing_record(&config, &identifier).await?;
        // The creation record names the identifier before the device record
        // exists, so once both exist the device record alone owns the keys
        // (§17.3, "One record owns a key").
        let named = name_identifier(&shared, identifier);
        write_creation_record(&config.persistence, creation, &named).await?;
        write_device_record(&config.persistence, &identifier, &record).await?;
        lock_minted(&shared).recorded = Some((identifier, event_digest));
        // The device record now names every key, and supersedes the
        // creation record.
        delete_creation_record(&config.persistence, creation).await?;
    }
    let pending = PendingEvent {
        identifier,
        preimage,
        event_digest,
        chain: vec![],
    };
    // The records are settled; from here the `CreateResult` guard owns
    // abandonment.
    Ok((
        ScpIdentity {
            identity_key: root,
            active_signing_key: active,
            pre_rotation_commitment: commitment,
            identifier,
        },
        pending,
    ))
}

/// A copyable member's index, custody id and generated key.
struct CopyableMember {
    member: u8,
    custody_id: [u8; 16],
    handle: NextSetKeyHandle,
}

/// The identifier the composed inception derives (§9.7.4.2).
fn inception_identifier(encoded: &EncodedPreimage) -> Result<Identifier, IdentityError> {
    derive_identifier(encoded.preimage()).map_err(|error| {
        tracing::error!(%error, "the composed inception derives no identifier");
        IdentityError::IllegalKeyEvent {
            stage: CheckStep::InceptionBinding,
        }
    })
}

/// The device record an inception's composition writes (§17.3).
fn inception_record(
    root: KeyHandle,
    active: KeyHandle,
    next: Vec<NextSetEntry>,
    identifier: Identifier,
    event_digest: [u8; 32],
) -> DeviceRecord {
    DeviceRecord {
        root: vec![(0, root)],
        active: Some(active),
        next,
        kept: vec![EventRef {
            identifier,
            sequence: 0,
            event_digest,
        }],
        pending: vec![],
        own_host: vec![],
    }
}

/// Refuses a fresh inception whose identifier a device record already
/// names, which is never overwritten, because its keys would be lost.
async fn refuse_existing_record<S: EncryptedStorage + Clone>(
    config: &IdentityConfig<S>,
    identifier: &Identifier,
) -> Result<(), IdentityError> {
    if read_device_record(&config.persistence, identifier)
        .await?
        .is_some()
    {
        tracing::error!(%identifier, "a device record already exists for a fresh inception");
        return Err(IdentityError::PersistFailed);
    }
    Ok(())
}

/// The minted keys, whoever held the lock when it was poisoned.
fn lock_minted(shared: &SharedMinted) -> std::sync::MutexGuard<'_, Minted> {
    shared.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Records `identifier` among the minted keys and returns the creation
/// record that names it.
fn name_identifier(shared: &SharedMinted, identifier: Identifier) -> CreationRecord {
    let mut minted = lock_minted(shared);
    minted.identifier = Some(identifier);
    minted.record()
}

/// The 48-byte SLH-DSA-SHA2-192s public key of a next-set member (§9.5).
async fn reveal_member(
    slot: &NextSetCustodySlot,
    handle: &NextSetKeyHandle,
) -> Result<SlhDsaPublicKey, IdentityError> {
    slot.reveal_public_key(handle)
        .await
        .map_err(|error| custody_failed("revealing a next-set member", &error))
}

/// Step (c) of §9.7.4.1 item 5 for a copyable member: seals the key with
/// the request the next-set check read, hands the artifact to the host,
/// restores what the host kept under `RestorePurpose::Probe` against the
/// sealed key's commitment, refuses a restored handle equal to the
/// generated one, and names the probe handle in the creation record.
/// `compose_keys_and_record` has the probe handle sign the probe and
/// destroys it, and [`confirm_every_member`] later requires the generated
/// handle to reveal the member's key (§3.10.10). Returns the member's
/// public key and the probe handle.
async fn restore_copy<S: EncryptedStorage + Clone>(
    config: &IdentityConfig<S>,
    creation: CreationId,
    shared: &SharedMinted,
    slot: &NextSetCustodySlot,
    plan: CeremonyPlan,
    copy: CopyableMember,
) -> Result<(SlhDsaPublicKey, NextSetKeyHandle), IdentityError> {
    let CopyableMember {
        member,
        custody_id,
        handle,
    } = copy;
    let CeremonyPlan { ceremony, request } = plan;
    let not_confirmed = |what: &str, error: &dyn std::fmt::Display| {
        tracing::error!(member, what, %error, "a copyable member's backup was not confirmed");
        IdentityError::BackupNotConfirmed { member }
    };
    // A seal failure is the custody's (§3.10.10).
    let artifact = slot
        .seal_backup(&handle, request)
        .await
        .map_err(|error| custody_failed("sealing a copyable member", &error))?;
    // A sealed key keeps its public key (§9.7.4.1, "The sealing window").
    let key = reveal_member(slot, &handle).await?;
    let material = ceremony
        .hand_over(artifact)
        .await
        .map_err(|error| not_confirmed("the host ceremony", &error))?;
    let probe = slot
        .restore(
            material,
            prerotation_commitment(&key),
            RestorePurpose::Probe,
        )
        .await
        .map_err(|error| not_confirmed("restoring the probe handle", &error))?;
    // Destroying a probe handle equal to the generated one would destroy the
    // committed key (§9.7.4.1, "Restore").
    if probe == handle {
        return Err(not_confirmed(
            "restoring the probe handle",
            &"restore returned the generated handle",
        ));
    }
    note_minted(config, creation, shared, |minted| {
        minted.note_probe(member, custody_id, probe);
    })
    .await?;
    Ok((key, probe))
}

/// Reveals every member's generated handle once, before the preimage is
/// composed, and requires the key that member committed to (§3.10.10).
///
/// One custody may serve more than one member, and a restore that hands a
/// later member's probe an earlier member's handle lets that probe's
/// destroy take a committed key no check of the later member reveals. A
/// `Copyable` member found holding another key or no key gives
/// `BackupNotConfirmed`, because its ceremony's restore and probe destroy
/// are the steps that touch a committed key; a `Custom` member gives
/// `CustodySigningFailed`, because no ceremony ran against its custody, so
/// the loss is the custody's own.
async fn confirm_every_member<S: EncryptedStorage + Clone>(
    config: &IdentityConfig<S>,
    next: &[NextSetEntry],
    keys: &[SlhDsaPublicKey],
) -> Result<(), IdentityError> {
    for ((slot, entry), key) in config.next_set.iter().zip(next).zip(keys) {
        let member = entry.member;
        let lost = |what: &dyn std::fmt::Display| {
            tracing::error!(member, %what, "a next-set member's committed key is gone or changed");
            if slot.ceremony().is_some() {
                IdentityError::BackupNotConfirmed { member }
            } else {
                IdentityError::CustodySigningFailed
            }
        };
        match slot.reveal_public_key(&entry.handle).await {
            Ok(after) if after == *key => {}
            Ok(_) => return Err(lost(&"another key")),
            Err(NextSetCustodyError::HandleNotFound) => {
                return Err(lost(&NextSetCustodyError::HandleNotFound));
            }
            Err(error) => {
                return Err(custody_failed(
                    "revealing a next-set member before the preimage",
                    &error,
                ));
            }
        }
    }
    Ok(())
}

/// The inputs of an inception preimage.
#[derive(Debug, Clone)]
pub(super) struct InceptionDraft {
    /// `#0`'s snapshot entry.
    pub(super) root: SnapshotEntry,
    /// `#active`'s snapshot entry.
    pub(super) active: SnapshotEntry,
    /// `#0`'s composite public key, which field 13 carries first.
    pub(super) root_key: CompositePublicKey,
    /// `#active`'s composite public key, which field 13 carries second.
    pub(super) active_key: CompositePublicKey,
    /// The algorithm field 7 binds for root index 0.
    pub(super) root_algorithm: SigningAlgorithm,
    /// The first commitment list.
    pub(super) commitment: FixedCommitment,
}

/// A `Current` snapshot entry naming `key` by its `key_id` (§9.5), which
/// carries no compromise position. Inception lists only the root member and
/// `#active` (§9.7.4.2, "Key role").
fn current_entry(
    key: &CompositePublicKey,
    role: EntryRole,
    custody_type: CustodyType,
) -> SnapshotEntry {
    SnapshotEntry {
        key_id: *SigningPublicKey::MlDsa87EcdsaP384Sha512(key.clone())
            .key_id()
            .as_bytes(),
        role,
        condition: KeyCondition::Current,
        compromised_from: 0,
        custody_type,
        key_algorithm: KeyAlgorithm::MlDsa87EcdsaP384Sha512,
    }
}

/// Encodes the inception the draft describes (§9.7.4.2): one root member
/// at threshold 1, `#active`, no delegator, the commitment list, and field
/// 13's two composite keys in snapshot order.
pub(super) fn inception_preimage(draft: &InceptionDraft) -> Result<EncodedPreimage, IdentityError> {
    let preimage = EventPreimage::inception(InceptionFields {
        root_group: SignerGroup {
            indices: vec![0],
            algorithms: vec![draft.root_algorithm],
        },
        key_state: KeyStateSnapshot {
            root_threshold: 1,
            keys: vec![draft.root, draft.active],
            service_key_role: KeyRole::Active,
            delegator: Identifier::ZERO,
        },
        continuation: Continuation::FixesCommitment(draft.commitment.clone()),
        installed_keys: vec![draft.root_key.clone(), draft.active_key.clone()],
    });
    encode_preimage(&preimage).map_err(|error| {
        // The decoder refuses at step 4 every value the encoder refuses.
        tracing::error!(%error, "the composed inception does not encode");
        IdentityError::IllegalKeyEvent {
            stage: CheckStep::Header,
        }
    })
}

/// A root member's or `#active`'s public key, the 2,689-byte composite key,
/// validated under §9.5 "Key validation" before it enters the preimage.
fn composite_key(
    key: Result<PublicKey, scp_platform::PlatformError>,
    which: &str,
) -> Result<CompositePublicKey, IdentityError> {
    let key = key.map_err(|error| custody_failed(which, &error))?;
    CompositePublicKey::from_bytes(key.as_bytes()).map_err(|error| {
        tracing::error!(
            which,
            len = key.as_bytes().len(),
            %error,
            "a custody returned a public key that is not a valid composite key"
        );
        IdentityError::CustodySigningFailed
    })
}

/// Logs a custody failure and returns SCP-IDENT-1111.
pub(super) fn custody_failed(step: &str, error: &dyn std::fmt::Display) -> IdentityError {
    tracing::error!(step, %error, "a custody operation failed during identity creation");
    IdentityError::CustodySigningFailed
}

/// What the spawned task hands `create`: the handle and the pending event,
/// with a guard that abandons the composition when the value is dropped
/// before `create` takes them out (`03-identity.md` §3.10.10).
pub(super) struct CreateResult<S: EncryptedStorage + Clone + 'static> {
    inner: Option<(Identity<S>, PendingEvent)>,
    runtime: tokio::runtime::Handle,
}

impl<S: EncryptedStorage + Clone + 'static> CreateResult<S> {
    /// Takes the handle and the outcome, disarming the guard.
    pub(super) fn take(&mut self) -> Option<(Identity<S>, EventOutcome)> {
        self.inner
            .take()
            .map(|(identity, pending)| (identity, EventOutcome::AwaitingSignatures(pending)))
    }
}

impl<S: EncryptedStorage + Clone + 'static> Drop for CreateResult<S> {
    fn drop(&mut self) {
        let Some((identity, pending)) = self.inner.take() else {
            return;
        };
        let config = identity.config;
        self.runtime.spawn(async move {
            match abandon_composition(&config, &pending.identifier, &pending.event_digest).await {
                Ok(undestroyed) if undestroyed.is_empty() => {}
                Ok(undestroyed) => tracing::error!(
                    undestroyed = undestroyed.len(),
                    identifier = %pending.identifier,
                    "abandoning an inception nobody took left keys live; its device record stays for abandon_unfinished"
                ),
                Err(error) => tracing::error!(
                    code = error.code(),
                    identifier = %pending.identifier,
                    "abandoning an inception nobody took failed; its device record stays for abandon_unfinished"
                ),
            }
        });
    }
}

#[cfg(test)]
#[path = "create_tests.rs"]
mod tests;
