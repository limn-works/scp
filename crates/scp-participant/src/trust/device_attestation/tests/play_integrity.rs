//! Play Integrity checks 1 through 6 and the `PlayIntegrityVerifier` entry
//! parser (`09-security-model.md` §9.3.1), against spec 25 §25.35 Vector 87's
//! preimage.
//!
//! Every failure runs through [`rejection_case`], which first reads the
//! unmutated fixture as `Verified`, then asserts the mutation's outcome and
//! the check that stopped the run, then reruns without that check and asserts
//! the outcome is gone. [`rejection_cases!`] generates each case's test and
//! the list the meta-test reads, so a case cannot be counted without
//! existing.
//!
//! The verifiers' key states come from `scp_protocol::test_kel`'s composite
//! key-event logs, resolved through `scp_kel::classify`, the only constructor
//! of a `ResolvedState`. A verifier signs the whole 238-byte preimage under
//! `SCP-ACTIVE-SIGNATURE-V1` (§9.5).

use std::time::{Duration, SystemTime};

use scp_crypto::SignatureContext;
use scp_crypto::signature_field::{SCP_SIGNATURE_BYTES, ScpSignature};
use scp_did::{Identifier, KeyCondition};
use scp_kel::ResolvedState;
use sha2::{Digest, Sha256};

use super::{
    CheckFn, PLAY_INTEGRITY_CHECKS, PREIMAGE_LEN, PlayIntegrityCheck, PlayIntegrityFailure,
    PlayIntegrityRead, PreimageFields, Run, Stop, VERDICT_LEN, Verdict, VerifierEntryFault,
    parse_play_integrity_verifier_entry, read_play_integrity, run, run_play_integrity_checks,
    verify_under_current_active,
};
use scp_protocol::crypto::forgeries::{Forgery, sign_active};
use scp_protocol::test_kel::{self, incept, key};
use crate::trust::device_attestation::test_ca::{BoxResult, DAY, T0, TestResult};
use crate::trust::device_attestation::{
    DeviceAttestationPlatform, DeviceAttestationRejection as R, DeviceAttestationUnverifiable as U,
    VerifiedDeviceAttestation, device_attestation_binding_digest,
};
use crate::trust::sybil::{AcceptedAndroidPackage, ContextSybilPolicy};
use scp_protocol::crypto::anchored_key::FreshState;

// ── Spec 25 §25.35 Vector 87 ────────────────────────────────────────────────

/// Vector 87's integrity token.
const V87_TOKEN: &[u8] = b"SCP test vector integrity token";
/// Vector 87: SHA-256(token).
const V87_TOKEN_DIGEST: &str = "f3eedcddd35d370d042a0eb4e19b4b57a918a421aee1d96845c08c1fbdb9fe03";
/// Vector 87: SHA-256("com.example.scp").
const V87_PACKAGE_HASH: &str = "ee760b2de75a5f5a5e7eaa046eca0df481765a163b7088338eb7c54dee70daae";
/// Vector 86's `signing_cert_sha256`, which Vector 87 takes as `cert_digest`.
const V87_CERT_DIGEST: &str = "83599d12bbbeff09725d9d6ea2222acadb684c092b9f534dbaf10f973f6f5bd0";
/// Vector 84a's `D`.
const V84A_BINDING: &str = "66318c86819e17ad71427eabe4cf46590f16adb2bed9e43c9c7dc18ea060bbd3";
const V87_TOKEN_ISSUED_AT: u64 = 1_767_225_600;
const V87_CHECKED_AT: u64 = 1_767_225_660;
/// Vector 87's 238-byte preimage.
pub(in crate::trust::device_attestation) const V87_PREIMAGE: &str = concat!(
    "5343502d504c41592d494e544547524954592d564552444943542d56313aaca2",
    "c93825d53244c823000db9dec0a02498bdb3ed96aa2ce038425b4c65001e54c1",
    "1378109c934f30fab4b6757e7d5325560950f8fa485a4c05ba346c9b7f266631",
    "8c86819e17ad71427eabe4cf46590f16adb2bed9e43c9c7dc18ea060bbd3f3ee",
    "dcddd35d370d042a0eb4e19b4b57a918a421aee1d96845c08c1fbdb9fe03ee76",
    "0b2de75a5f5a5e7eaa046eca0df481765a163b7088338eb7c54dee70daae8359",
    "9d12bbbeff09725d9d6ea2222acadb684c092b9f534dbaf10f973f6f5bd00000",
    "00006955b900000000006955b93c",
);
/// Vector 87's verdict up to its signature field: `verifier ‖ package_hash ‖
/// cert_digest ‖ BE64(token_issued_at) ‖ BE64(checked_at)`, 112 bytes.
pub(in crate::trust::device_attestation) const V87_SIGNED_FIELDS: &str = concat!(
    "aca2c93825d53244c823000db9dec0a02498bdb3ed96aa2ce038425b4c65001e",
    "ee760b2de75a5f5a5e7eaa046eca0df481765a163b7088338eb7c54dee70daae",
    "83599d12bbbeff09725d9d6ea2222acadb684c092b9f534dbaf10f973f6f5bd0",
    "000000006955b900000000006955b93c",
);

fn bytes32(hex_text: &str) -> BoxResult<[u8; 32]> {
    hex::decode(hex_text)?
        .try_into()
        .map_err(|_| "32 bytes".into())
}

/// `SHA-256(label)` as an identifier, as §25.35 derives its fixtures.
pub(in crate::trust::device_attestation) fn fixture_identifier(label: &str) -> Identifier {
    Identifier::from_bytes(Sha256::digest(label).into())
}

// ── Key-event logs and resolution ───────────────────────────────────────────

/// A verifier identity: its composite key-event log and the seed of the key
/// its current `#active` entry names (`scp_protocol::test_kel::key`).
pub(in crate::trust::device_attestation) struct Identity {
    pub(in crate::trust::device_attestation) identifier: Identifier,
    log: test_kel::Identity,
    /// The seed of the `#active` key the head lists `Current`.
    pub(in crate::trust::device_attestation) active: u8,
}

impl Identity {
    fn new(log: test_kel::Identity, active: u8) -> Self {
        Self {
            identifier: log.identifier,
            log,
            active,
        }
    }

    /// Verifier A: root key 1, `#active` key 2, committed next key 3.
    fn a() -> BoxResult<Self> {
        Ok(Self::new(incept(1, 2, 3)?, 2))
    }

    /// Verifier A, then a rotation that installs `#active` key 4 and drops
    /// key 2 `Compromised` from sequence 1.
    fn a_compromised() -> BoxResult<Self> {
        Ok(Self::new(
            incept(1, 2, 3)?.rotate_dropping(4, KeyCondition::Compromised)?,
            4,
        ))
    }

    /// Verifier A, then a `RootRecovery{CoSigns}` that installs root key 5
    /// and `#active` key 6 and drops key 2 `Superseded`.
    fn a_recovered() -> BoxResult<Self> {
        Ok(Self::new(incept(1, 2, 3)?.recover(5, Some(6), 7)?, 6))
    }

    /// Verifier B: root key 11, `#active` key 12.
    fn b() -> BoxResult<Self> {
        Ok(Self::new(incept(11, 12, 13)?, 12))
    }

    /// The key state a first-contact resolution at `resolved_at_secs`
    /// accepts.
    pub(in crate::trust::device_attestation) fn resolved(
        &self,
        resolved_at_secs: u64,
    ) -> BoxResult<ResolvedState> {
        self.resolved_at(Duration::from_secs(resolved_at_secs))
    }

    /// The key state a first-contact resolution at `resolved_at` since the
    /// epoch accepts.
    fn resolved_at(&self, resolved_at: Duration) -> BoxResult<ResolvedState> {
        self.log.resolved_at(SystemTime::UNIX_EPOCH + resolved_at)
    }

    /// The current `#active` key's signature over `preimage`.
    pub(in crate::trust::device_attestation) fn sign(
        &self,
        preimage: &[u8],
    ) -> BoxResult<ScpSignature> {
        sign_active(&key(self.active)?, preimage)
    }
}

pub(in crate::trust::device_attestation) fn verifier_a() -> BoxResult<Identity> {
    Identity::a()
}

fn verifier_b() -> BoxResult<Identity> {
    Identity::b()
}

// ── Fixture ─────────────────────────────────────────────────────────────────

/// The reader's time.
pub(in crate::trust::device_attestation) const NOW: u64 = T0;
const MAX_AGE_SECS: u64 = 30 * DAY;
const PACKAGE: &str = "com.example.scp";
const OTHER_PACKAGE: &str = "com.example.other";
const CERT: [u8; 32] = [0x83; 32];
const CONTEXT: &str = "ctx-1";
const CHALLENGE: [u8; 32] = [0x11; 32];
const TOKEN: &[u8] = b"integrity token A";

/// What the verdict's signature covers, where a case signs over values other
/// than the ones the reader reads.
#[derive(Clone)]
struct SignedOver {
    /// The preimage's `subject`.
    subject: Identifier,
    /// The identifier the signed `D` covers.
    binding_subject: Identifier,
    /// The context the signed `D` covers.
    context_id: String,
    /// The token whose digest the preimage carries.
    token: Vec<u8>,
}

struct Fixture {
    policy: ContextSybilPolicy,
    /// The identifier being read.
    subject: Identifier,
    context_id: String,
    /// The token the entry carries.
    token: Vec<u8>,
    verifier: Identifier,
    package_hash: [u8; 32],
    cert_digest: [u8; 32],
    token_issued_at: u64,
    checked_at: u64,
    /// The seed of the key that signs (`scp_protocol::test_kel::key`).
    signer: u8,
    signed: SignedOver,
    /// `None` for the signer's genuine `#active` signature, or the forgery
    /// of it the verdict carries.
    forgery: Option<Forgery>,
    verdict_hook: fn(&mut Vec<u8>),
    key_states: Vec<ResolvedState>,
    /// The reader's time since the epoch.
    now: Duration,
}

fn package(name: &str, verifier: Identifier) -> AcceptedAndroidPackage {
    AcceptedAndroidPackage {
        package_name: name.to_owned(),
        signing_cert_sha256: CERT,
        verifier_identifier: verifier,
    }
}

impl Fixture {
    /// An entry every check passes: verifier A signs for the subject, the
    /// context, the token and the one accepted package, and the caller
    /// supplies A's key state resolved ten seconds ago.
    fn valid() -> BoxResult<Self> {
        let a = verifier_a()?;
        let subject = fixture_identifier("SCP test vector identifier subject");
        let mut policy = ContextSybilPolicy::standard();
        policy.device_attestation_challenge = CHALLENGE;
        policy.device_attestation_max_age_secs = MAX_AGE_SECS;
        policy.accepted_android_packages = vec![package(PACKAGE, a.identifier)];
        Ok(Self {
            policy,
            subject,
            context_id: CONTEXT.to_owned(),
            token: TOKEN.to_vec(),
            verifier: a.identifier,
            package_hash: Sha256::digest(PACKAGE).into(),
            cert_digest: CERT,
            token_issued_at: NOW - 120,
            checked_at: NOW - 60,
            signer: a.active,
            signed: SignedOver {
                subject,
                binding_subject: subject,
                context_id: CONTEXT.to_owned(),
                token: TOKEN.to_vec(),
            },
            forgery: None,
            verdict_hook: |_| {},
            key_states: vec![a.resolved(NOW - 10)?],
            now: Duration::from_secs(NOW),
        })
    }

    /// Makes `identity` the verdict's verifier and signer.
    fn signed_by(&mut self, identity: &Identity) {
        self.verifier = identity.identifier;
        self.signer = identity.active;
    }

    /// The verdict field: the signed fields, the signature over what
    /// [`SignedOver`] names, then each hook.
    fn verdict(&self) -> BoxResult<Vec<u8>> {
        let signed_binding = device_attestation_binding_digest(
            &self.signed.binding_subject,
            &self.signed.context_id,
            &CHALLENGE,
        )?;
        let fields = PreimageFields {
            verifier: *self.verifier.as_bytes(),
            subject: *self.signed.subject.as_bytes(),
            binding: *signed_binding.as_bytes(),
            token_digest: Sha256::digest(&self.signed.token).into(),
            package_hash: self.package_hash,
            cert_digest: self.cert_digest,
            token_issued_at: self.token_issued_at,
            checked_at: self.checked_at,
        };
        let preimage = fields.preimage();
        let signer = key(self.signer)?;
        let signature = match self.forgery {
            None => sign_active(&signer, &preimage)?,
            Some(forgery) => forgery.sign(&signer, &preimage, SignatureContext::Active)?,
        };
        let mut verdict = Vec::with_capacity(VERDICT_LEN);
        verdict.extend_from_slice(self.verifier.as_bytes());
        verdict.extend_from_slice(&self.package_hash);
        verdict.extend_from_slice(&self.cert_digest);
        verdict.extend_from_slice(&self.token_issued_at.to_be_bytes());
        verdict.extend_from_slice(&self.checked_at.to_be_bytes());
        verdict.extend_from_slice(signature.as_bytes());
        (self.verdict_hook)(&mut verdict);
        Ok(verdict)
    }

    fn run(&self, checks: &[(PlayIntegrityCheck, CheckFn)]) -> BoxResult<Run> {
        let policy = self.policy.validated()?;
        let binding = device_attestation_binding_digest(
            &self.subject,
            &self.context_id,
            &self.policy.device_attestation_challenge,
        )?;
        let verdict = self.verdict()?;
        let verifiers: Vec<&ResolvedState> = self.key_states.iter().collect();
        let read = PlayIntegrityRead {
            token: &self.token,
            verdict: &verdict,
            binding: &binding,
            policy,
            verifiers: &verifiers,
            now: self.now,
        };
        let full = run(&read, checks);
        if checks.len() == PLAY_INTEGRITY_CHECKS.len() {
            // The production entry points return what the full array does.
            let expected = full.result.map_err(|stop| match stop {
                Stop::Fail(failure) => failure,
                Stop::Prerequisite(check) => check.prerequisite_failure(),
            });
            assert_eq!(
                run_play_integrity_checks(&read),
                expected,
                "run_play_integrity_checks runs every check"
            );
            assert_eq!(
                read_play_integrity(&read, "entry-0").map(|verified| verified.minted_at()),
                expected,
                "read_play_integrity runs every check"
            );
        }
        Ok(full)
    }

    /// The reader's outcome for the fixture, through `read_play_integrity`.
    fn read_entry(&self) -> BoxResult<Result<VerifiedDeviceAttestation, PlayIntegrityFailure>> {
        let policy = self.policy.validated()?;
        let binding = device_attestation_binding_digest(
            &self.subject,
            &self.context_id,
            &self.policy.device_attestation_challenge,
        )?;
        let verdict = self.verdict()?;
        let verifiers: Vec<&ResolvedState> = self.key_states.iter().collect();
        let read = PlayIntegrityRead {
            token: &self.token,
            verdict: &verdict,
            binding: &binding,
            policy,
            verifiers: &verifiers,
            now: self.now,
        };
        Ok(read_play_integrity(&read, "entry-0"))
    }

    fn run_all(&self) -> BoxResult<Run> {
        self.run(&PLAY_INTEGRITY_CHECKS)
    }
}

// ── Harness ─────────────────────────────────────────────────────────────────

type Mutation = fn(&mut Fixture) -> TestResult;

/// Every check except `check`.
fn without(check: PlayIntegrityCheck) -> Vec<(PlayIntegrityCheck, CheckFn)> {
    PLAY_INTEGRITY_CHECKS
        .iter()
        .filter(|(id, _)| *id != check)
        .copied()
        .collect()
}

fn require_verified(run: &Run, what: &str) -> TestResult {
    match &run.result {
        Ok(_) => Ok(()),
        Err(stop) => Err(format!(
            "{what}: expected Verified, got {stop:?} after {:?}",
            run.ran
        )
        .into()),
    }
}

/// The four steps of every failure test.
fn rejection_case(
    mutate: Mutation,
    check: PlayIntegrityCheck,
    failure: PlayIntegrityFailure,
) -> TestResult {
    let mut fixture = Fixture::valid()?;
    require_verified(&fixture.run_all()?, "unmutated fixture")?;
    mutate(&mut fixture)?;
    let full = fixture.run_all()?;
    assert_eq!(full.result, Err(Stop::Fail(failure)), "ran {:?}", full.ran);
    assert_eq!(
        full.ran.last(),
        Some(&check),
        "the named check stopped the run"
    );
    let rerun = fixture.run(&without(check))?;
    assert_ne!(
        rerun.result,
        Err(Stop::Fail(failure)),
        "without {check:?} the outcome must be gone; ran {:?}",
        rerun.ran
    );
    Ok(())
}

/// A must-pass case: the mutated fixture still reads `Verified`.
fn passes(mutate: Mutation) -> TestResult {
    let mut fixture = Fixture::valid()?;
    mutate(&mut fixture)?;
    require_verified(&fixture.run_all()?, "must-pass case")
}

macro_rules! rejection_cases {
    ($($name:ident: $check:ident => $kind:ident($cause:expr), $mutate:expr;)+) => {
        $(
            #[test]
            fn $name() -> TestResult {
                rejection_case(
                    $mutate,
                    PlayIntegrityCheck::$check,
                    PlayIntegrityFailure::$kind($cause),
                )
            }
        )+
        /// The check each generated case names, one entry per case.
        const COVERED_CHECKS: &[PlayIntegrityCheck] = &[$(PlayIntegrityCheck::$check),+];
    };
}

#[test]
fn every_check_has_a_rejection_case() {
    for check in PlayIntegrityCheck::ALL {
        assert!(
            COVERED_CHECKS.contains(&check),
            "{check:?} has no rejection case"
        );
    }
    let listed: Vec<PlayIntegrityCheck> = PLAY_INTEGRITY_CHECKS.iter().map(|(id, _)| *id).collect();
    assert_eq!(
        listed,
        PlayIntegrityCheck::ALL,
        "the array runs every check once, in order"
    );
}

// ── Mutations ───────────────────────────────────────────────────────────────

/// The offset of the signature field in the verdict.
const SIGNATURE_AT: usize = VERDICT_LEN - SCP_SIGNATURE_BYTES;

rejection_cases! {
    // §9.3.1 Play Integrity check 1.
    empty_packages_no_verifier_named: VerifierNamed => Unverifiable(U::NoVerifierNamed), |f| {
        f.policy.accepted_android_packages.clear();
        Ok(())
    };
    // SCP-385 criterion 5.
    verdict_zero_bytes_absent: VerdictPresent => Unverifiable(U::VerdictAbsent), |f| {
        f.verdict_hook = |verdict| verdict.fill(0);
        Ok(())
    };
    verdict_one_byte_short_malformed: VerdictLength => Rejected(R::MalformedEntry), |f| {
        f.verdict_hook = |verdict| {
            verdict.pop();
        };
        Ok(())
    };
    verdict_empty_malformed: VerdictLength => Rejected(R::MalformedEntry), |f| {
        f.verdict_hook = Vec::clear;
        Ok(())
    };
    // 4,843 zero bytes are malformed, not absent: absence is 4,844 zero
    // bytes.
    verdict_one_byte_short_zero_bytes_malformed: VerdictLength => Rejected(R::MalformedEntry), |f| {
        f.verdict_hook = |verdict| {
            verdict.clear();
            verdict.resize(VERDICT_LEN - 1, 0);
        };
        Ok(())
    };
    verdict_one_byte_long_malformed: VerdictLength => Rejected(R::MalformedEntry), |f| {
        f.verdict_hook = |verdict| verdict.push(0);
        Ok(())
    };
    token_issued_after_checked_malformed: TimestampOrder => Rejected(R::MalformedEntry), |f| {
        f.token_issued_at = f.checked_at + 1;
        Ok(())
    };
    // §9.3.1 Play Integrity check 2.
    package_hash_unmatched: Package => Rejected(R::PackageNotAccepted), |f| {
        f.package_hash = Sha256::digest(OTHER_PACKAGE).into();
        Ok(())
    };
    cert_digest_unmatched: Package => Rejected(R::PackageNotAccepted), |f| {
        f.cert_digest = [0x99; 32];
        Ok(())
    };
    // §9.3.1 Play Integrity check 3: elements match the package and the
    // certificate, and none names the verdict's verifier.
    package_unnamed_verifier: Verifier => Unverifiable(U::VerdictFromUnnamedVerifier), |f| {
        let b = verifier_b()?;
        f.policy.accepted_android_packages = vec![package(PACKAGE, b.identifier)];
        f.key_states.push(b.resolved(NOW - 10)?);
        Ok(())
    };
    // §9.3.1 Play Integrity check 3, binding B4 part one: the verdict for this
    // package is signed by the verifier another accepted package names.
    verdict_signed_by_other_packages_verifier:
        Verifier => Unverifiable(U::VerdictFromUnnamedVerifier), |f| {
        let b = verifier_b()?;
        f.policy
            .accepted_android_packages
            .push(package(OTHER_PACKAGE, b.identifier));
        f.signed_by(&b);
        f.key_states.push(b.resolved(NOW - 10)?);
        Ok(())
    };
    // §9.3.1 Play Integrity check 4.
    checked_at_301_past_now_not_yet_valid: NotYetValid => Rejected(R::NotYetValid), |f| {
        f.checked_at = NOW + 301;
        Ok(())
    };
    issued_past_max_age_expired: MaxAge => Rejected(R::Expired), |f| {
        f.token_issued_at = NOW - MAX_AGE_SECS - 1;
        Ok(())
    };
    // Check 4 compares at full precision: half a second past the maximum age
    // is expired, which a reader truncating its time would read as on time.
    issued_max_age_and_half_second_ago_expired: MaxAge => Rejected(R::Expired), |f| {
        f.token_issued_at = NOW - MAX_AGE_SECS;
        f.now = Duration::new(NOW, 500_000_000);
        Ok(())
    };
    // SCP-385 criterion 6.
    verifier_absent_from_list: VerifierKeyState => Unverifiable(U::VerifierKeyStateUnresolved), |f| {
        f.key_states.clear();
        Ok(())
    };
    // Binding B4 part two: the only supplied key state is another identity's.
    verifier_key_state_of_other_identity:
        VerifierKeyState => Unverifiable(U::VerifierKeyStateUnresolved), |f| {
        f.key_states = vec![verifier_b()?.resolved(NOW - 10)?];
        Ok(())
    };
    // Check 5: resolved exactly MAX_ATTESTATION_KEY_RESOLUTION_STALENESS ago.
    stale_verifier_key_state_unresolved:
        VerifierKeyState => Unverifiable(U::VerifierKeyStateUnresolved), |f| {
        f.key_states = vec![verifier_a()?.resolved(NOW - 300)?];
        Ok(())
    };
    // SCP-386 criterion 1.
    subject_not_reader_identifier: Signature => Rejected(R::VerdictSignatureInvalid), |f| {
        f.signed.subject = fixture_identifier("the reader's own identifier");
        Ok(())
    };
    // SCP-386 criterion 2.
    // A bit of the ML-DSA-87 part, past the field's two length bytes.
    verdict_signature_flipped_bit: Signature => Rejected(R::VerdictSignatureInvalid), |f| {
        f.verdict_hook = |verdict| verdict[SIGNATURE_AT + 7] ^= 0x01;
        Ok(())
    };
    // §9.5 "The signature field": a nonzero fill byte is no signature field.
    verdict_signature_fill_byte_nonzero: Signature => Rejected(R::VerdictSignatureInvalid), |f| {
        f.verdict_hook = |verdict| {
            if let Some(last) = verdict.last_mut() {
                *last = 0x01;
            }
        };
        Ok(())
    };
    // PQ-014 criterion 1: the verifier's key signs SHA-256 of the preimage.
    verdict_signature_over_digest_rejected:
        Signature => Rejected(R::VerdictSignatureInvalid), |f| {
        f.forgery = Some(Forgery::OverDigest);
        Ok(())
    };
    // PQ-014 criterion 1: the verifier's key signs under another context.
    verdict_signature_under_other_context_rejected:
        Signature => Rejected(R::VerdictSignatureInvalid), |f| {
        f.forgery = Some(Forgery::OtherContext);
        Ok(())
    };
    // PQ-014 criterion 1: only the P-384 part verifies over the preimage.
    verdict_p384_part_alone_rejected: Signature => Rejected(R::VerdictSignatureInvalid), |f| {
        f.forgery = Some(Forgery::P384Only);
        Ok(())
    };
    // The signer stays A's first `#active` key, which the rotated state lists
    // `Compromised{from: 1}`.
    signed_by_compromised_active_after_rotation:
        Signature => Rejected(R::VerdictSignatureInvalid), |f| {
        f.key_states = vec![Identity::a_compromised()?.resolved(NOW - 10)?];
        Ok(())
    };
    // The signer stays A's first `#active` key, which the recovered state
    // lists `Superseded`.
    signed_by_superseded_active_after_recovery:
        Signature => Rejected(R::VerdictSignatureInvalid), |f| {
        f.key_states = vec![Identity::a_recovered()?.resolved(NOW - 10)?];
        Ok(())
    };
    // Binding B5: the tag is this context's, the verdict covers another's `D`.
    verdict_for_other_context_under_this_tag:
        Signature => Rejected(R::VerdictSignatureInvalid), |f| {
        f.signed.context_id = "ctx-2".to_owned();
        Ok(())
    };
    // Binding B8: the entry carries token B beside a verdict over token A.
    token_b_with_verdict_over_token_a: Signature => Rejected(R::VerdictSignatureInvalid), |f| {
        f.token = b"integrity token B".to_vec();
        Ok(())
    };
}

// ── Must-pass cases ─────────────────────────────────────────────────────────

/// §9.3.1 Play Integrity check 4: `checked_at` exactly the skew past the
/// reader's time.
#[test]
fn checked_at_300_past_now_passes() -> TestResult {
    passes(|f| {
        f.checked_at = NOW + 300;
        Ok(())
    })
}

/// §9.3.1 Play Integrity check 4: the reader's time exactly `token_issued_at`
/// plus the maximum age.
#[test]
fn issued_exactly_max_age_ago_passes() -> TestResult {
    passes(|f| {
        f.token_issued_at = NOW - MAX_AGE_SECS;
        Ok(())
    })
}

/// Check 5: a key state resolved one second inside the bound.
#[test]
fn key_state_resolved_299_seconds_ago_passes() -> TestResult {
    passes(|f| {
        f.key_states = vec![verifier_a()?.resolved(NOW - 299)?];
        Ok(())
    })
}

/// §9.3.1 Play Integrity check 2: two elements name one package and certificate
/// with two verifiers, and a verdict from either passes.
#[test]
fn package_two_verifiers_accepts_either() -> TestResult {
    passes(|f| {
        let b = verifier_b()?;
        f.policy
            .accepted_android_packages
            .push(package(PACKAGE, b.identifier));
        f.key_states.push(b.resolved(NOW - 10)?);
        Ok(())
    })?;
    passes(|f| {
        let b = verifier_b()?;
        f.policy
            .accepted_android_packages
            .push(package(PACKAGE, b.identifier));
        f.signed_by(&b);
        f.key_states.push(b.resolved(NOW - 10)?);
        Ok(())
    })
}

/// SCP-386 criterion 2: after the rotation and after the recovery, a
/// verdict under the new Current `#active` key passes, which makes each
/// rotation case fail on the key alone.
#[test]
fn signed_by_current_active_after_rotation_passes() -> TestResult {
    passes(|f| {
        let rotated = Identity::a_compromised()?;
        f.signer = rotated.active;
        f.key_states = vec![rotated.resolved(NOW - 10)?];
        Ok(())
    })?;
    passes(|f| {
        let recovered = Identity::a_recovered()?;
        f.signer = recovered.active;
        f.key_states = vec![recovered.resolved(NOW - 10)?];
        Ok(())
    })
}

/// Check 5 compares at full precision: a key state resolved at 0.4 s into
/// the reader's current second passes a read at 0.6 s into it, which a reader
/// truncating its time to whole seconds would refuse as before the
/// resolution.
#[test]
fn key_state_resolved_within_current_second_passes() -> TestResult {
    passes(|f| {
        f.now = Duration::new(NOW, 600_000_000);
        f.key_states = vec![verifier_a()?.resolved_at(Duration::new(NOW, 400_000_000))?];
        Ok(())
    })
}

/// Check 5: a key state resolved after the reader's time is not fresh, by a
/// fraction of a second.
#[test]
fn key_state_resolved_after_now_unresolved() -> TestResult {
    let mut fixture = Fixture::valid()?;
    fixture.now = Duration::new(NOW, 400_000_000);
    fixture.key_states = vec![verifier_a()?.resolved_at(Duration::new(NOW, 600_000_000))?];
    match fixture.run_all()?.result {
        Err(Stop::Fail(PlayIntegrityFailure::Unverifiable(U::VerifierKeyStateUnresolved))) => {
            Ok(())
        }
        other => Err(format!("expected VerifierKeyStateUnresolved, got {other:?}").into()),
    }
}

/// Check 4: `token_issued_at` equal to `checked_at` is in order.
#[test]
fn token_issued_at_equals_checked_at_passes() -> TestResult {
    passes(|f| {
        f.token_issued_at = f.checked_at;
        Ok(())
    })
}

/// SCP-386 criterion 1: the preimage's `subject` is the identifier being read.
/// The reader takes no identifier of its own, so a reader whose identifier
/// differs from the subject reads a verdict over the subject as `Verified`; the
/// case `subject_not_reader_identifier` shows a verdict over the reader's own
/// identifier fails.
#[test]
fn subject_differs_from_reader_identifier_passes() -> TestResult {
    let fixture = Fixture::valid()?;
    assert_ne!(
        fixture.subject,
        fixture_identifier("the reader's own identifier")
    );
    assert_eq!(fixture.signed.subject, fixture.subject);
    require_verified(&fixture.run_all()?, "verdict over the subject")
}

/// A `Verified` read carries the platform, the entry id, `SHA-256(token)` and
/// `token_issued_at` (§9.3.1).
#[test]
fn verified_fields() -> TestResult {
    let fixture = Fixture::valid()?;
    let verified = fixture
        .read_entry()?
        .map_err(|failure| format!("{failure:?}"))?;
    assert_eq!(
        verified.platform(),
        DeviceAttestationPlatform::PlayIntegrity
    );
    assert_eq!(verified.entry_id(), "entry-0");
    assert_eq!(
        verified.credential(),
        &<[u8; 32]>::from(Sha256::digest(TOKEN))
    );
    assert_eq!(verified.minted_at(), NOW - 120);
    Ok(())
}

/// A check needing a part whose admitting check did not run fails closed in
/// production with that check's own outcome.
#[test]
fn prerequisite_fails_closed() {
    assert_eq!(
        PlayIntegrityCheck::VerdictLength.prerequisite_failure(),
        PlayIntegrityFailure::Rejected(R::MalformedEntry)
    );
    assert_eq!(
        PlayIntegrityCheck::VerifierKeyState.prerequisite_failure(),
        PlayIntegrityFailure::Unverifiable(U::VerifierKeyStateUnresolved)
    );
}

// ── Spec 25 §25.35 Vector 87 ────────────────────────────────────────────────

/// Verifier A's composite signature over Vector 87's preimage, in the
/// verdict after Vector 87's signed fields: the 4,844-byte verdict.
pub(in crate::trust::device_attestation) fn v87_verdict() -> BoxResult<Vec<u8>> {
    let mut verdict = hex::decode(V87_SIGNED_FIELDS)?;
    verdict.extend_from_slice(verifier_a()?.sign(&hex::decode(V87_PREIMAGE)?)?.as_bytes());
    Ok(verdict)
}

/// §9.3.1 Play Integrity check 6 and spec 25 §25.35 Vector 87: the verdict
/// splits into Vector 87's fields and its signature field, and check 6's
/// preimage, recomputed from that verdict, the reader's `D` and the token, is
/// Vector 87's 238 bytes. The last assertions show a verdict one byte short
/// or long does not parse (SCP-385 criterion 5).
#[test]
fn verdict_preimage_238_bytes_matches_generator() -> TestResult {
    let verdict_bytes = v87_verdict()?;
    assert_eq!(verdict_bytes.len(), VERDICT_LEN);
    assert_eq!(VERDICT_LEN, 4_844);
    let verdict = Verdict::parse(&verdict_bytes).ok_or("4,844 bytes parse")?;
    let verifier = fixture_identifier("SCP test vector identifier verifier");
    let subject = fixture_identifier("SCP test vector identifier subject");
    assert_eq!(verdict.verifier, verifier);
    assert_eq!(verdict.package_hash, bytes32(V87_PACKAGE_HASH)?);
    assert_eq!(
        verdict.package_hash,
        <[u8; 32]>::from(Sha256::digest(PACKAGE))
    );
    assert_eq!(verdict.cert_digest, bytes32(V87_CERT_DIGEST)?);
    assert_eq!(verdict.token_issued_at, V87_TOKEN_ISSUED_AT);
    assert_eq!(verdict.checked_at, V87_CHECKED_AT);
    assert_eq!(
        verdict
            .signature
            .as_ref()
            .map(|field| field.as_bytes().as_slice()),
        verdict_bytes.get(112..)
    );

    let mut challenge = [0u8; 32];
    for (byte, value) in challenge.iter_mut().zip(0x20u8..) {
        *byte = value;
    }
    let binding = device_attestation_binding_digest(&subject, "ctx-1", &challenge)?;
    assert_eq!(binding.as_bytes(), &bytes32(V84A_BINDING)?);
    let fields = PreimageFields::of(&verdict, &binding, V87_TOKEN);
    assert_eq!(fields.token_digest, bytes32(V87_TOKEN_DIGEST)?);
    let preimage = fields.preimage();
    assert_eq!(preimage.len(), PREIMAGE_LEN);
    assert_eq!(hex::encode(&preimage), V87_PREIMAGE);

    assert_eq!(Verdict::parse(&verdict_bytes[..VERDICT_LEN - 1]), None);
    let mut long = verdict_bytes;
    long.push(0);
    assert_eq!(Verdict::parse(&long), None);
    Ok(())
}

/// SCP-386 criterion 2 and PQ-014 criterion 1: a composite signature over
/// Vector 87's whole preimage verifies through check 6's verification under
/// the key state whose Current `#active` key made it, and fails as each of
/// the three forgeries, by the root key, which holds no `#active` role, and
/// under another identity's name.
#[test]
fn generator_verdict_signature_verifies() -> TestResult {
    let a = verifier_a()?;
    let resolved = a.resolved(NOW)?;
    let preimage = hex::decode(V87_PREIMAGE)?;
    let at = SystemTime::UNIX_EPOCH + Duration::from_secs(NOW);
    let fresh = FreshState::check(&resolved, at)?;
    let genuine = a.sign(&preimage)?;
    assert!(verify_under_current_active(
        fresh,
        &a.identifier,
        &preimage,
        &genuine
    ));

    for forgery in Forgery::ALL {
        let forged = forgery.sign(&key(a.active)?, &preimage, SignatureContext::Active)?;
        assert!(
            !verify_under_current_active(fresh, &a.identifier, &preimage, &forged),
            "{forgery:?}"
        );
    }

    let by_root = sign_active(&key(1)?, &preimage)?;
    assert!(!verify_under_current_active(
        fresh,
        &a.identifier,
        &preimage,
        &by_root
    ));

    // The right key under another identity's name is refused: the key state
    // must be the verdict's `verifier`'s.
    let other = verifier_b()?.identifier;
    assert_ne!(other, a.identifier);
    assert!(!verify_under_current_active(
        fresh, &other, &preimage, &genuine
    ));
    Ok(())
}

// ── The `PlayIntegrityVerifier` entry ───────────────────────────────────────

const ENDPOINT: &str = "com.example.scp 123456789012 https://verifier.example/verdict";

/// The canonical `id` and `serviceEndpoint` parse; an `id` of another
/// identifier or with a non-canonical index does not.
#[test]
fn play_integrity_verifier_entry_parse() -> TestResult {
    let verifier = fixture_identifier("SCP test vector identifier verifier");
    let id = format!("{verifier}#play-integrity-verifier-0");
    let parsed = parse_play_integrity_verifier_entry(&verifier, &id, ENDPOINT)?;
    assert_eq!(parsed.index, 0);
    assert_eq!(parsed.package_name, PACKAGE);
    assert_eq!(parsed.cloud_project_number, 123_456_789_012);
    assert_eq!(parsed.verdict_url, "https://verifier.example/verdict");

    let other_index = format!("{verifier}#play-integrity-verifier-12");
    assert_eq!(
        parse_play_integrity_verifier_entry(&verifier, &other_index, "p 1 https://h")
            .map(|entry| entry.index),
        Ok(12)
    );

    let must_fail = [
        (
            "another identifier's id",
            format!(
                "{}#play-integrity-verifier-0",
                fixture_identifier("another")
            ),
            VerifierEntryFault::IdNotOfVerifier,
        ),
        (
            "another fragment",
            format!("{verifier}#play-integrity-verifier0"),
            VerifierEntryFault::IdNotOfVerifier,
        ),
        (
            "an index with a leading zero",
            format!("{verifier}#play-integrity-verifier-01"),
            VerifierEntryFault::IndexNotCanonical,
        ),
        (
            "an empty index",
            format!("{verifier}#play-integrity-verifier-"),
            VerifierEntryFault::IndexNotCanonical,
        ),
    ];
    for (what, id, fault) in must_fail {
        assert_eq!(
            parse_play_integrity_verifier_entry(&verifier, &id, ENDPOINT),
            Err(fault),
            "{what}"
        );
    }
    Ok(())
}

/// Each `serviceEndpoint` that departs from the one canonical form fails
/// with its own fault.
#[test]
fn play_integrity_verifier_endpoint_must_fail() {
    let verifier = fixture_identifier("SCP test vector identifier verifier");
    let id = format!("{verifier}#play-integrity-verifier-0");
    let must_fail = [
        (
            "a project number with a leading zero",
            "com.example.scp 0123456789012 https://verifier.example/verdict",
            VerifierEntryFault::ProjectNumberNotCanonical,
        ),
        (
            "a signed project number",
            "com.example.scp +123456789012 https://verifier.example/verdict",
            VerifierEntryFault::ProjectNumberNotCanonical,
        ),
        (
            "a project number past u64",
            "com.example.scp 18446744073709551616 https://verifier.example/verdict",
            VerifierEntryFault::ProjectNumberNotCanonical,
        ),
        (
            "two spaces between fields",
            "com.example.scp  123456789012 https://verifier.example/verdict",
            VerifierEntryFault::FieldsNotThree,
        ),
        (
            "four fields",
            "com.example.scp 123456789012 https://verifier.example/verdict extra",
            VerifierEntryFault::FieldsNotThree,
        ),
        (
            "a trailing space",
            "com.example.scp 123456789012 https://verifier.example/verdict ",
            VerifierEntryFault::FieldsNotThree,
        ),
        (
            "an empty package name",
            " 123456789012 https://verifier.example/verdict",
            VerifierEntryFault::FieldsNotThree,
        ),
        (
            "an http:// URL",
            "com.example.scp 123456789012 http://verifier.example/verdict",
            VerifierEntryFault::UrlNotHttps,
        ),
        (
            "an uppercase scheme",
            "com.example.scp 123456789012 HTTPS://verifier.example/verdict",
            VerifierEntryFault::UrlNotHttps,
        ),
        (
            "a URL with no authority",
            "com.example.scp 123456789012 https:///verdict",
            VerifierEntryFault::UrlNotHttps,
        ),
        (
            "a bare scheme",
            "com.example.scp 123456789012 https://",
            VerifierEntryFault::UrlNotHttps,
        ),
    ];
    for (what, endpoint, fault) in must_fail {
        assert_eq!(
            parse_play_integrity_verifier_entry(&verifier, &id, endpoint),
            Err(fault),
            "{what}"
        );
    }
}
