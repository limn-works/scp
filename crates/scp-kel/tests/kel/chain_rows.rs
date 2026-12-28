//! One fixture per R3 defect past the inception (`09-security-model.md`
//! §9.7.4.2 R3): each row serves a base chain and one unit, and expects
//! `Valid` at the base's head with one `Discarded` at the next position.
//!
//! Each row runs through `validate_entry`, which names the unit by its
//! served index and, where the unit was read for a position, that position.
//! It also checks that `extend` on the base returns the same defect with the
//! chain unchanged, and that `validate_change` on the unit's signed preimage
//! fails at the same check where that check reads no signature, and passes
//! or fails later where it does.
//!
//! An SLH-DSA signature takes seconds to make in a debug build, so a row
//! whose unit fails before step 9 carries zero bytes at each reveal index
//! (`unrevealed`), and only a base chain or a row that reaches step 9 signs
//! a reveal.

use scp_crypto::key_id::{SigningAlgorithm, SigningPublicKey, VerifiedSigningKeyError};
use scp_crypto::slh_dsa::SlhDsaPublicKey;
use scp_did::{
    CommitmentEntry, CustodyType, EntryRole, FixedCommitment, Identifier, KeyAlgorithm,
    KeyCondition, KeyEntry, KeyRole,
};
use scp_kel::{
    AlgorithmListLength, AlgorithmNotAdmitted, AlgorithmRole, BodyError, BodyList, CheckStep,
    ContentDefect, Continuation, DidDiscriminatorField, DistinctList, EntryValidation,
    EntryVerdict, EventDefect, EventKind, EventPreimage, FailureClass, HeaderDiscriminator,
    HeaderError, HeaderField, InstalledKey, InstalledRootSet, KeyStateSnapshot, SignerGroupRole,
    SignerList, StandingRootDeclaration, StandingRootSigning, ThresholdField, ValidatedChain,
    validate_entry,
};

use super::chain_support::{
    Base, ENTRY_ALGORITHM, ENTRY_CONDITION, ENTRY_CUSTODY, ENTRY_ROLE, Error, Fixture, KIND_AT,
    Recovery, Ring, STANDING_ROOT_AT, SentinelCase, Slot, UNKNOWN_BYTE, Wire, be32, current,
    device, digest_of, entry, entry_at, f1, f2, f3, flip, host, inception, inception_base,
    key_state_on, rollover_on, root_group, root_member, rotated, service_role_at, set_snapshot,
    sha256, sign_on, signature_field_at, signed, signed_of, slots, snapshot, unit, unit_of,
};
use super::fixtures::TestResult;

/// `SCP-PREROTATION-COMMITMENT-V1:`, the commitment construction's
/// separator (§9.7.4.2 definitions).
const PREROTATION_SEPARATOR: &[u8] = b"SCP-PREROTATION-COMMITMENT-V1:";
/// `MAX_EVENT_BYTES` (§9.18.17).
const MAX_EVENT_BYTES: usize = 245_760;
/// The signature length of one `MlDsa87EcdsaP384Sha512` index (§9.18.17).
const COMPOSITE_SIGNATURE_LEN: usize = 4_732;
/// The signature length of one `SlhDsaSha2_192s` index (§9.18.17).
const SLH_SIGNATURE_LEN: usize = 16_224;
/// The `Host` entries `seal_bound` installs: with them a `KeyState` on F1
/// leaves a whole number of 32-byte seals of room under `MAX_EVENT_BYTES`.
const SEAL_BOUND_HOSTS: usize = 18;

/// What a row's `Discarded` carries.
pub enum Expect {
    Content(ContentDefect),
    Body(fn(&BodyError) -> bool),
    Header(fn(&HeaderError) -> bool),
    /// A header failure inside fields 1 through 4, before the predecessor
    /// digest decodes, so the unit joins no chain.
    LeadingHeader(fn(&HeaderError) -> bool),
    NamedCount,
    VerifiedCount,
    Walk,
    Signature(SignerGroupRole, u8),
    Predecessor,
    Separator,
}

impl Expect {
    const fn stage(&self) -> CheckStep {
        match self {
            Self::Content(_) | Self::Body(_) => CheckStep::Content,
            Self::Header(_) | Self::LeadingHeader(_) | Self::Predecessor => CheckStep::Header,
            Self::NamedCount => CheckStep::NamedCount,
            Self::VerifiedCount => CheckStep::VerifiedCount,
            Self::Walk => CheckStep::Walk,
            Self::Signature(..) => CheckStep::Signatures,
            Self::Separator => CheckStep::Separator,
        }
    }

    fn matches(&self, defect: &EventDefect, digest: [u8; 32]) -> bool {
        match (self, defect) {
            (Self::Content(expected), EventDefect::Content { digest: d, defect }) => {
                *d == digest && defect == expected
            }
            (
                Self::Body(check),
                EventDefect::Content {
                    digest: d,
                    defect: ContentDefect::Body(error),
                },
            ) => *d == digest && check(error),
            (Self::Header(check) | Self::LeadingHeader(check), EventDefect::Header(error)) => {
                check(error)
            }
            (Self::NamedCount, EventDefect::NamedCountShort { digest: d })
            | (Self::VerifiedCount, EventDefect::VerifiedCountShort { digest: d }) => *d == digest,
            (Self::Walk, EventDefect::Walk(_) | EventDefect::UnconsumedBytes { .. })
            | (Self::Predecessor, EventDefect::PredecessorMismatch { .. })
            | (Self::Separator, EventDefect::NoSeparator) => true,
            (
                Self::Signature(role, index),
                EventDefect::Signature {
                    digest: d,
                    role: r,
                    index: i,
                    ..
                },
            ) => *d == digest && r == role && i == index,
            _ => false,
        }
    }

    /// Whether the unit joins no chain in `validate_entry`: it failed before
    /// its predecessor digest decoded, or names a predecessor no chain
    /// holds.
    const fn unplaced(&self) -> bool {
        matches!(
            self,
            Self::Separator | Self::LeadingHeader(_) | Self::Predecessor
        )
    }

    /// The class §9.7.4.2 R3 gives the failing check.
    const fn class(&self) -> FailureClass {
        match self {
            Self::Predecessor => FailureClass::ProvesNothing,
            Self::Walk | Self::VerifiedCount | Self::Signature(..) => FailureClass::CopyDamage,
            Self::Content(_)
            | Self::Body(_)
            | Self::Header(_)
            | Self::LeadingHeader(_)
            | Self::NamedCount
            | Self::Separator => FailureClass::Illegal,
        }
    }
}

/// A row that writes an unknown byte at an offset and expects a body error.
type BodyCase<At> = (&'static str, At, fn(&BodyError) -> bool);
/// A row that patches the wire and expects a header error.
type HeaderCase = (
    &'static str,
    fn(&mut Wire) -> Result<(), Error>,
    fn(&HeaderError) -> bool,
);

pub struct Row {
    pub name: &'static str,
    pub base: Base,
    pub unit: Vec<u8>,
    pub expect: Expect,
}

const fn rank(step: CheckStep) -> u8 {
    match step {
        CheckStep::Unit => 0,
        CheckStep::Separator => 1,
        CheckStep::InceptionBinding => 2,
        CheckStep::Header => 3,
        CheckStep::Walk => 4,
        CheckStep::NamedCount => 5,
        CheckStep::VerifiedCount => 6,
        CheckStep::Content => 7,
        CheckStep::Signatures => 8,
    }
}

/// The one chain `validate_entry` returns `Valid` for over `units`, with the
/// units it discarded.
fn valid(
    identifier: &Identifier,
    units: &[&[u8]],
) -> Result<(ValidatedChain, Vec<scp_kel::Discarded>), Error> {
    let EntryValidation { verdict, discarded } = validate_entry(identifier, units);
    let EntryVerdict::Valid { chains } = &verdict else {
        return Err(format!("expected Valid, got {verdict:?} with {discarded:?}").into());
    };
    chains
        .single()
        .map(|chain| (chain.clone(), discarded))
        .ok_or_else(|| format!("expected one chain, got {chains:?}").into())
}

/// The valid chain `base` serves, with no unit discarded.
fn chain_of(base: &Base) -> Result<ValidatedChain, Error> {
    let (chain, discarded) = valid(&base.identifier, &base.refs())?;
    if !discarded.is_empty() {
        return Err(format!("{}: discards {discarded:?}", base.name).into());
    }
    Ok(chain)
}

/// Runs one row through `validate_entry`, `extend` and `validate_change`.
pub fn check(row: &Row) -> TestResult {
    let name = row.name;
    let (chain, discarded) = valid(&row.base.identifier, &row.base.with(&row.unit))
        .map_err(|error| format!("{name}: {error}"))?;
    assert_eq!(chain, chain_of(&row.base)?, "{name}");
    let [discard] = discarded.as_slice() else {
        return Err(format!("{name}: discards {discarded:?}").into());
    };
    let position = row.base.len();
    assert_eq!(discard.served_index(), usize::try_from(position)?, "{name}");
    let read_for = (!row.expect.unplaced()).then_some(position);
    assert_eq!(discard.read_for(), read_for, "{name}: {discard:?}");
    let stage = row.expect.stage();
    assert_eq!(discard.stage(), stage, "{name}: {discard:?}");
    assert_eq!(discard.class(), row.expect.class(), "{name}: {discard:?}");
    let signed = signed_of(&row.unit)?;
    let digest = digest_of(signed);
    assert!(
        row.expect.matches(discard.defect(), digest),
        "{name}: {discard:?}"
    );
    let carries_digest = matches!(
        stage,
        CheckStep::NamedCount
            | CheckStep::VerifiedCount
            | CheckStep::Content
            | CheckStep::Signatures
    );
    assert_eq!(discard.digest(), carries_digest.then_some(digest), "{name}");

    let base = chain_of(&row.base)?;
    let change = base.validate_change(signed);
    match base.clone().extend(&row.unit) {
        Ok(_) => return Err(format!("{name}: extend accepted the unit").into()),
        Err((back, extended)) => {
            assert_eq!(back, base, "{name}");
            assert_eq!(extended.defect(), discard.defect(), "{name}");
            assert_eq!(extended.read_for(), Some(position), "{name}");
            assert_eq!(extended.served_index(), 0, "{name}");
        }
    }
    let reads_no_signature = matches!(
        stage,
        CheckStep::Separator | CheckStep::Header | CheckStep::NamedCount | CheckStep::Content
    );
    match change {
        Err(refused) if reads_no_signature => {
            assert_eq!(refused.defect(), discard.defect(), "{name}");
            assert_eq!(refused.read_for(), Some(position), "{name}");
            assert_eq!(refused.served_index(), 0, "{name}");
        }
        Ok(_) if reads_no_signature => {
            return Err(format!("{name}: validate_change accepted").into());
        }
        Err(refused) => assert!(rank(refused.stage()) > rank(stage), "{name}: {refused:?}"),
        Ok(_) => {}
    }
    Ok(())
}

/// The commitment construction over a public key's encoding (§9.7.4.2
/// definitions): `SHA-256("SCP-PREROTATION-COMMITMENT-V1:" ‖ key)`.
fn commitment(public_key: &[u8]) -> [u8; 32] {
    sha256(&[PREROTATION_SEPARATOR, public_key])
}

/// The commitment over the encoding of the key `ring` holds for `key_id`:
/// 48 bytes for an SLH-DSA key, 2,689 for a composite key.
fn commitment_to(ring: &Ring, key_id: &[u8; 32]) -> Result<[u8; 32], Error> {
    Ok(commitment(ring.get(key_id)?.public.as_bytes()))
}

/// A continuation fixing `commitments`, each a next-set member held as a
/// passkey, at `next_threshold`. A commitment is 32 bytes the verifier
/// compares and never opens, so a row fixes any value it needs.
fn commits(commitments: &[[u8; 32]], next_threshold: u32) -> Continuation {
    Continuation::FixesCommitment(FixedCommitment {
        commitments: commitments
            .iter()
            .map(|commitment| CommitmentEntry {
                commitment: *commitment,
                custody_type: CustodyType::Passkey,
                key_algorithm: KeyAlgorithm::SlhDsaSha2_192s,
            })
            .collect(),
        next_threshold,
    })
}

/// A 32-byte value derived from `label`: a commitment no key of any fixture
/// opens, a device `wrapping_key_id`, or a host `host_wrap_key_id`.
fn label(label: &str) -> [u8; 32] {
    sha256(&[label.as_bytes()])
}

/// An SLH-DSA-SHA2-192s public key no fixture commits to: every 48-byte
/// string is one (§9.5 "Key validation").
fn unknown_reveal() -> Result<SlhDsaPublicKey, Error> {
    Ok(SlhDsaPublicKey::from_bytes(&[0x5A; 48])?)
}

/// Field 13's keys for `key_ids`, from `ring`.
fn installs(ring: &Ring, key_ids: &[[u8; 32]]) -> Result<Vec<InstalledKey>, Error> {
    Ok(ring
        .installs(key_ids)?
        .iter()
        .map(InstalledKey::from)
        .collect())
}

/// Sets field 10 (and field 9 where the kind installs a root) to `snapshot`,
/// and field 13 to the composite keys `snapshot` installs over `base`'s
/// snapshot.
fn relist(
    ring: &Ring,
    base: &Base,
    preimage: &mut EventPreimage,
    snapshot: KeyStateSnapshot,
) -> Result<(), Error> {
    preimage.installed_keys = ring
        .installed_by(Some(&base.snapshot), &snapshot)?
        .iter()
        .map(InstalledKey::from)
        .collect();
    set_snapshot(preimage, snapshot);
    Ok(())
}

/// A `KeyState` on `base` carrying `snapshot`, edited by `edit`, signed by
/// the root standing at `base`'s head.
fn key_state(
    ring: &Ring,
    base: &Base,
    snapshot: KeyStateSnapshot,
    edit: impl FnOnce(&mut EventPreimage),
) -> Result<Vec<u8>, Error> {
    let mut preimage = key_state_on(ring, base, snapshot)?;
    edit(&mut preimage);
    sign_on(ring, base, &preimage)
}

/// A unit over `wire`'s fields with the slots `preimage` names after
/// `base`'s head: each composite slot signed by its key, and each reveal
/// slot carrying zero bytes. A row whose unit fails before step 9 needs no
/// reveal signature, because sub-check 7b passes on a root or standing-root
/// group.
fn unrevealed(
    ring: &Ring,
    base: &Base,
    preimage: &EventPreimage,
    wire: &Wire,
) -> Result<Vec<u8>, Error> {
    let slots: Vec<Slot<'_>> = slots(ring, preimage, &base.root)
        .into_iter()
        .map(|(algorithm, key)| {
            (
                algorithm,
                key.filter(|key| key.algorithm() == SigningAlgorithm::MlDsa87EcdsaP384Sha512),
            )
        })
        .collect();
    unit(&wire.fields(), &slots)
}

/// `StandingRootSigning::CoSigns` with the standing root's index 0.
fn cosigned() -> StandingRootSigning {
    StandingRootSigning::CoSigns {
        standing_root_group: root_group(&[0]),
    }
}

/// F1 and the further keys the rows on it name, every one held in its
/// ring.
struct OnF1 {
    fx: Fixture,
    /// F1's root member.
    root: [u8; 32],
    /// F1's first next-set member.
    next0: [u8; 32],
    /// The `#active` key a legal `KeyState` on F1 rotates to.
    new_active: [u8; 32],
    /// A second `#active` key no legal event installs.
    other_active: [u8; 32],
    /// A composite key no event of F1 lists.
    stranger: [u8; 32],
    /// K′'s two members and the `#active` key of a `RootRecovery` on F1.
    k_prime: [u8; 32],
    k_two: [u8; 32],
    recovered_active: [u8; 32],
    /// Two host keys.
    host_a: [u8; 32],
    host_b: [u8; 32],
    /// Nine root members, one past `MAX_ROOT_SET_SIZE` with F1's own.
    extra_roots: Vec<[u8; 32]>,
    /// The host keys `seal_bound` installs.
    seal_hosts: Vec<[u8; 32]>,
    /// A26 on F1.
    a26: Vec<u8>,
}

impl OnF1 {
    fn new() -> Result<Self, Error> {
        let mut fx = f1()?;
        let a26 = a26_on(&mut fx)?;
        let root = *fx.roots.first().ok_or("F1 has a root member")?;
        let next0 = *fx.next.first().ok_or("F1 has a next set")?;
        let ring = &mut fx.ring;
        let new_active = ring.composite("rows-new-active")?;
        let other_active = ring.composite("rows-other-active")?;
        let stranger = ring.composite("rows-stranger")?;
        let k_prime = ring.composite("rows-k-prime")?;
        let k_two = ring.composite("rows-k-two")?;
        let recovered_active = ring.composite("rows-recovered-active")?;
        let host_a = ring.composite("rows-host-a")?;
        let host_b = ring.composite("rows-host-b")?;
        let extra_roots = (0..9)
            .map(|n| ring.composite(&format!("rows-root-{n}")))
            .collect::<Result<_, _>>()?;
        let seal_hosts = (0..SEAL_BOUND_HOSTS)
            .map(|n| ring.composite(&format!("seal-bound-host-{n}")))
            .collect::<Result<_, _>>()?;
        Ok(Self {
            fx,
            root,
            next0,
            new_active,
            other_active,
            stranger,
            k_prime,
            k_two,
            recovered_active,
            host_a,
            host_b,
            extra_roots,
            seal_hosts,
            a26,
        })
    }

    const fn ring(&self) -> &Ring {
        &self.fx.ring
    }

    const fn base(&self) -> &Base {
        &self.fx.base
    }

    /// F1's `#active` key.
    const fn active(&self) -> [u8; 32] {
        self.fx.active
    }

    /// The snapshot of a legal `KeyState` on F1: `#active` rotated to
    /// `new_active`.
    fn changed(&self) -> KeyStateSnapshot {
        rotated(&self.base().snapshot, self.new_active)
    }

    fn row(&self, name: &'static str, unit: Vec<u8>, expect: Expect) -> Row {
        Row {
            name,
            base: self.base().clone(),
            unit,
            expect,
        }
    }

    /// A `KeyState` on F1 carrying `snapshot`, edited by `edit`.
    fn key_state(
        &self,
        snapshot: KeyStateSnapshot,
        edit: impl FnOnce(&mut EventPreimage),
    ) -> Result<Vec<u8>, Error> {
        key_state(self.ring(), self.base(), snapshot, edit)
    }

    /// A `KeyState` on F1 whose snapshot `edit` changes from `changed`.
    fn edited(&self, edit: impl FnOnce(&mut KeyStateSnapshot)) -> Result<Vec<u8>, Error> {
        let mut snapshot = self.changed();
        edit(&mut snapshot);
        self.key_state(snapshot, |_| {})
    }

    /// The legal `KeyState` on F1 with its wire bytes `patch` edits.
    fn key_state_wire(
        &self,
        patch: impl FnOnce(&mut Wire) -> Result<(), Error>,
    ) -> Result<Vec<u8>, Error> {
        let preimage = key_state_on(self.ring(), self.base(), self.changed())?;
        self.on_wire(&preimage, patch)
    }

    /// `preimage` on F1, its reveal slots unsigned.
    fn on(&self, preimage: &EventPreimage) -> Result<Vec<u8>, Error> {
        self.on_wire(preimage, |_| Ok(()))
    }

    /// `preimage` on F1 with its wire bytes `patch` edits, its reveal slots
    /// unsigned.
    fn on_wire(
        &self,
        preimage: &EventPreimage,
        patch: impl FnOnce(&mut Wire) -> Result<(), Error>,
    ) -> Result<Vec<u8>, Error> {
        let mut wire = Wire::of(preimage);
        patch(&mut wire)?;
        unrevealed(self.ring(), self.base(), preimage, &wire)
    }

    /// A legal `CommitmentRollover` on F1: it reveals `next0` and fixes one
    /// fresh commitment at next threshold 1.
    fn rollover(&self) -> Result<EventPreimage, Error> {
        rollover_on(
            self.ring(),
            self.base(),
            &[0],
            &[self.next0],
            commits(&[label("rows-rollover-next")], 1),
        )
    }

    /// A `RootRecovery` on F1 under `signing`: it reveals `next0`, installs
    /// `k_prime` at `k_threshold` with `recovered_active`, and fixes one
    /// fresh commitment at next threshold 1.
    fn recovery(
        &self,
        k_prime: &[[u8; 32]],
        k_threshold: u32,
        signing: StandingRootSigning,
    ) -> Result<EventPreimage, Error> {
        Recovery {
            ring: self.ring(),
            base: self.base(),
            signing,
            reveal: &[0],
            revealed: &[self.next0],
            k_prime,
            k_threshold,
            active: self.recovered_active,
            continuation: commits(&[label("rows-recovery-next")], 1),
        }
        .preimage()
    }

    /// The legal `RootRecovery{CoSigns}` on F1 installing `k_prime` alone.
    fn recovery_one(&self) -> Result<EventPreimage, Error> {
        self.recovery(&[self.k_prime], 1, cosigned())
    }

    /// The `RootRecovery{CoSigns}` on F1 installing `k_prime` and `k_two`.
    fn recovery_two(&self, k_threshold: u32) -> Result<EventPreimage, Error> {
        self.recovery(&[self.k_prime, self.k_two], k_threshold, cosigned())
    }
}

/// The A26 unit on `fixture`: a `KeyState` listing two `Current` `#active`
/// keys, signed by the fixture's root at index 0. It adds the two keys to
/// the fixture's ring.
pub fn a26_on(fixture: &mut Fixture) -> Result<Vec<u8>, Error> {
    let first = fixture.ring.composite("a26-active-first")?;
    let second = fixture.ring.composite("a26-active-second")?;
    let mut snapshot = rotated(&fixture.base.snapshot, first);
    snapshot.keys.push(current(second, EntryRole::Active));
    key_state(&fixture.ring, &fixture.base, snapshot, |_| {})
}

const fn content(defect: ContentDefect) -> Expect {
    Expect::Content(defect)
}

/// Byte offsets inside a unit: the length prefix, then the separator, then
/// field 4 at offset 41 of the head.
const SEPARATOR_AT: usize = 4;
const PREDECESSOR_AT: usize = 4 + 17 + 41;

/// A unit whose signed preimage ends one byte into field 4, with no
/// signature field.
fn truncated_in_field_4(unit: &[u8]) -> Result<Vec<u8>, Error> {
    let signed = signed_of(unit)?;
    let cut = signed.get(..PREDECESSOR_AT - 4 + 1).ok_or("short")?;
    unit_of(cut, &[])
}

/// Rows on F1's legal `KeyState`, served after the wrong base or with a
/// byte flipped.
fn legal_unit_rows(f: &OnF1) -> Result<Vec<Row>, Error> {
    let legal = f.key_state(f.changed(), |_| {})?;
    let signature_at = signature_field_at(&legal)?;
    Ok(vec![
        f.row("C2", flip(&legal, PREDECESSOR_AT)?, Expect::Predecessor),
        f.row(
            "C3",
            flip(&legal, signature_at + 10)?,
            Expect::VerifiedCount,
        ),
        f.row("C10", flip(&legal, SEPARATOR_AT)?, Expect::Separator),
        f.row(
            "C10-leading",
            truncated_in_field_4(&legal)?,
            Expect::LeadingHeader(|e| {
                matches!(
                    e,
                    HeaderError::Truncated {
                        field: HeaderField::PredecessorDigest
                    }
                )
            }),
        ),
    ])
}

/// The rows on a `KeyState` whose signer index list is illegal or names too
/// few keys.
fn key_state_rows(f: &OnF1) -> Result<Vec<Row>, Error> {
    let mut rows = Vec::new();
    let mut f3 = f3()?;
    let one_index = f3.ring.composite("rows-f3-one-index-active")?;
    let twice = f3.ring.composite("rows-f3-twice-active")?;
    let named_one = key_state(
        &f3.ring,
        &f3.base,
        rotated(&f3.base.snapshot, one_index),
        |p| p.signer_groups = vec![root_group(&[0])],
    )?;
    rows.push(Row {
        name: "A1/C9",
        base: f3.base.clone(),
        unit: named_one,
        expect: Expect::NamedCount,
    });
    // A repeated index counts once toward the 2-of-3 root's threshold, so
    // 7a fails before 7b reads either signature.
    let named_twice = key_state(&f3.ring, &f3.base, rotated(&f3.base.snapshot, twice), |p| {
        p.signer_groups = vec![root_group(&[0, 0])];
    })?;
    rows.push(Row {
        name: "A1-repeated",
        base: f3.base,
        unit: named_twice,
        expect: Expect::NamedCount,
    });

    let indexed: [(&'static str, &[u8], Expect); 4] = [
        (
            "A2",
            &[0, 0],
            content(ContentDefect::RepeatedIndex {
                role: SignerGroupRole::Root,
                index: 0,
            }),
        ),
        (
            "A3",
            &[0, 5],
            content(ContentDefect::IndexOutOfRange {
                role: SignerGroupRole::Root,
                index: 5,
            }),
        ),
        // The boundary: index 1 against F1's one-member root.
        (
            "A3-boundary",
            &[0, 1],
            content(ContentDefect::IndexOutOfRange {
                role: SignerGroupRole::Root,
                index: 1,
            }),
        ),
        ("A3-keyless", &[5], Expect::NamedCount),
    ];
    for (name, indices, expect) in indexed {
        let unit = f.key_state(f.changed(), |p| p.signer_groups = vec![root_group(indices)])?;
        rows.push(f.row(name, unit, expect));
    }

    // A repeated index keeps the first signature the list names there:
    // valid then garbage passes 7b and fails step 8; garbage then valid
    // fails 7b. A zero-filled composite field decodes (§9.5) and verifies
    // under no key.
    let root = f.ring().get(&f.root)?;
    let mut repeated = key_state_on(f.ring(), f.base(), f.changed())?;
    repeated.signer_groups = vec![root_group(&[0, 0])];
    let fields = Wire::of(&repeated).fields();
    let composite = SigningAlgorithm::MlDsa87EcdsaP384Sha512;
    rows.push(f.row(
        "A2-valid-then-garbage",
        unit(&fields, &[(composite, Some(root)), (composite, None)])?,
        content(ContentDefect::RepeatedIndex {
            role: SignerGroupRole::Root,
            index: 0,
        }),
    ));
    rows.push(f.row(
        "A2-garbage-then-valid",
        unit(&fields, &[(composite, None), (composite, Some(root))])?,
        Expect::VerifiedCount,
    ));
    Ok(rows)
}

/// The rows on a `KeyState` on F1 whose sequence, root or key listing is
/// illegal.
fn key_state_change_rows(f: &OnF1) -> Result<Vec<Row>, Error> {
    let active = f.active();
    let other = f.other_active;
    let extra_roots = f.extra_roots.clone();
    Ok(vec![
        f.row(
            "A7",
            f.edited(|s| {
                for member in extra_roots.into_iter().rev() {
                    s.keys.insert(1, root_member(member));
                }
            })?,
            content(ContentDefect::RootSetTooLarge { size: 10 }),
        ),
        f.row(
            "A10",
            f.key_state(f.changed(), |p| p.sequence = 2)?,
            content(ContentDefect::SequenceNotNext {
                expected: 1,
                found: 2,
            }),
        ),
        f.row(
            "A13",
            f.edited(|s| s.root_threshold = 2)?,
            content(ContentDefect::KeyStateRootChanged),
        ),
        f.row(
            "A15",
            f.edited(|s| s.keys.push(current(active, EntryRole::Active)))?,
            content(ContentDefect::KeyListedTwice { key_id: active }),
        ),
        f.row(
            "A16",
            f.edited(|s| {
                s.keys
                    .push(entry(other, EntryRole::Active, KeyCondition::Retired));
            })?,
            content(ContentDefect::KeyNotCurrentNorDropped { key_id: other }),
        ),
    ])
}

/// The listing rows the post-quantum key-event form adds: a key listed
/// twice in each space, a Host wrapping key repeated, and field 13 against
/// the entries the event installs (§9.7.4.2 R3 indicators, **Installation**).
fn listing_rows(f: &OnF1) -> Result<Vec<Row>, Error> {
    let new_active = f.new_active;
    let stranger = installs(f.ring(), &[f.stranger])?;
    let wrap = label("rows-wrap");
    let wrapping = label("rows-device");
    let (host_a, host_b) = (f.host_a, f.host_b);
    Ok(vec![
        // One `key_id` in the signing space, as `#active` and as a host key.
        f.row(
            "A15-across-roles",
            f.edited(|s| {
                s.keys
                    .insert(2, host(new_active, wrap, KeyCondition::Current));
            })?,
            content(ContentDefect::KeyListedTwice { key_id: new_active }),
        ),
        // One `wrapping_key_id` twice in the `Device` space.
        f.row(
            "A15-device",
            f.edited(|s| {
                s.keys.insert(2, device(wrapping, KeyCondition::Current));
                s.keys.insert(2, device(wrapping, KeyCondition::Current));
            })?,
            content(ContentDefect::KeyListedTwice { key_id: wrapping }),
        ),
        f.row(
            "host-wrap-not-distinct",
            f.edited(|s| {
                s.keys.insert(2, host(host_b, wrap, KeyCondition::Current));
                s.keys.insert(2, host(host_a, wrap, KeyCondition::Current));
            })?,
            content(ContentDefect::HostWrapKeyNotDistinct { wrap_key_id: wrap }),
        ),
        f.row(
            "field-13-one-short",
            f.key_state(f.changed(), |p| p.installed_keys.clear())?,
            content(ContentDefect::InstalledKeyCount {
                entries: 1,
                keys: 0,
            }),
        ),
        f.row(
            "field-13-one-extra",
            f.key_state(f.changed(), |p| {
                p.installed_keys.extend(stranger.iter().cloned());
            })?,
            content(ContentDefect::InstalledKeyCount {
                entries: 1,
                keys: 2,
            }),
        ),
        // A39: field 13 carries a valid composite key of another `key_id`.
        f.row(
            "A39",
            f.key_state(f.changed(), |p| p.installed_keys = stranger)?,
            content(ContentDefect::InvalidInstalledKey {
                key_id: new_active,
                error: VerifiedSigningKeyError::KeyIdMismatch,
            }),
        ),
        invalid_installed_key_row(f)?,
    ])
}

/// A39-invalid: field 13 carries 2,689 bytes that are no valid composite
/// key (§9.5 "Key validation"). The expected error is scp-crypto's own
/// refusal of those bytes.
fn invalid_installed_key_row(f: &OnF1) -> Result<Row, Error> {
    let bytes = [0xFF_u8; 2689];
    let error = SigningPublicKey::from_bytes(SigningAlgorithm::MlDsa87EcdsaP384Sha512, &bytes)
        .err()
        .ok_or("2,689 bytes of 0xFF decode as a composite key")?;
    let unit = f.key_state_wire(|wire| {
        wire.installed_keys = [be32(1).as_slice(), &bytes].concat();
        Ok(())
    })?;
    Ok(f.row(
        "A39-invalid",
        unit,
        content(ContentDefect::InvalidInstalledKey {
            key_id: f.new_active,
            error: VerifiedSigningKeyError::Key(error),
        }),
    ))
}

/// A key entry or commitment entry whose `key_algorithm` is outside its
/// role (§9.7.4.2 "Key algorithm").
fn algorithm_rows(f: &OnF1) -> Result<Vec<Row>, Error> {
    let set = |key_id: [u8; 32], algorithm: KeyAlgorithm| {
        move |s: &mut KeyStateSnapshot| {
            for listed in &mut s.keys {
                if listed.key_id == key_id {
                    listed.key_algorithm = algorithm;
                }
            }
        }
    };
    let wrapping = label("rows-device");
    let host_a = f.host_a;
    let mut next_set = f.rollover()?;
    next_set.continuation = Some(Continuation::FixesCommitment(FixedCommitment {
        commitments: vec![CommitmentEntry {
            commitment: label("rows-rollover-next"),
            custody_type: CustodyType::Passkey,
            key_algorithm: KeyAlgorithm::MlDsa87EcdsaP384Sha512,
        }],
        next_threshold: 1,
    }));
    let outside = |role: AlgorithmRole, algorithm: KeyAlgorithm| {
        content(ContentDefect::AlgorithmOutsideRole { role, algorithm })
    };
    Ok(vec![
        f.row(
            "algorithm-root-member",
            f.edited(set(f.root, KeyAlgorithm::MlKem1024P384))?,
            outside(
                AlgorithmRole::Key(KeyRole::RootMember),
                KeyAlgorithm::MlKem1024P384,
            ),
        ),
        f.row(
            "algorithm-active",
            f.edited(set(f.new_active, KeyAlgorithm::SlhDsaSha2_192s))?,
            outside(
                AlgorithmRole::Key(KeyRole::Active),
                KeyAlgorithm::SlhDsaSha2_192s,
            ),
        ),
        f.row(
            "algorithm-host",
            f.edited(|s| {
                s.keys
                    .insert(2, host(host_a, label("rows-wrap"), KeyCondition::Current));
                set(host_a, KeyAlgorithm::SlhDsaSha2_192s)(s);
            })?,
            outside(
                AlgorithmRole::Key(KeyRole::Host),
                KeyAlgorithm::SlhDsaSha2_192s,
            ),
        ),
        f.row(
            "algorithm-device",
            f.edited(|s| {
                s.keys.insert(2, device(wrapping, KeyCondition::Current));
                set(wrapping, KeyAlgorithm::MlDsa87EcdsaP384Sha512)(s);
            })?,
            outside(
                AlgorithmRole::Key(KeyRole::Device),
                KeyAlgorithm::MlDsa87EcdsaP384Sha512,
            ),
        ),
        f.row(
            "algorithm-next-set",
            f.on(&next_set)?,
            outside(AlgorithmRole::NextSet, KeyAlgorithm::MlDsa87EcdsaP384Sha512),
        ),
    ])
}

/// A `Host` entry installed with a `host_wrap_key_id` an earlier event
/// listed (§9.7.4.2 **Installation**): F1, then a `KeyState` installing
/// `host_a` with the wrap key, then one retiring it, then one installing
/// `host_b` with the same wrap key.
fn wrap_reuse_row(f: &OnF1) -> Result<Row, Error> {
    let ring = f.ring();
    let wrap = label("rows-reused-wrap");
    let keys = |hosts: &[_]| {
        let mut snapshot = f.base().snapshot.clone();
        snapshot.keys.extend_from_slice(hosts);
        snapshot
    };
    let installed = f.base().extend(
        ring,
        &key_state_on(
            ring,
            f.base(),
            keys(&[host(f.host_a, wrap, KeyCondition::Current)]),
        )?,
    )?;
    let retired = installed.extend(
        ring,
        &key_state_on(
            ring,
            &installed,
            keys(&[host(f.host_a, wrap, KeyCondition::Retired)]),
        )?,
    )?;
    let unit = key_state(
        ring,
        &retired,
        keys(&[host(f.host_b, wrap, KeyCondition::Current)]),
        |_| {},
    )?;
    Ok(Row {
        name: "wrap-key-reused",
        base: retired,
        unit,
        expect: content(ContentDefect::WrapKeyReused { wrap_key_id: wrap }),
    })
}

fn key_state_discriminator_rows(f: &OnF1) -> Result<Vec<Row>, Error> {
    let mut rows = Vec::new();
    let patches: [BodyCase<usize>; 4] = [
        ("A17-field-10", ENTRY_ALGORITHM, |e| {
            matches!(
                e,
                BodyError::UnknownDidDiscriminator {
                    field: DidDiscriminatorField::KeyAlgorithm,
                    ..
                }
            )
        }),
        ("A19b", ENTRY_CUSTODY, |e| {
            matches!(
                e,
                BodyError::UnknownDidDiscriminator {
                    field: DidDiscriminatorField::CustodyType,
                    ..
                }
            )
        }),
        ("A19c", ENTRY_ROLE, |e| {
            matches!(
                e,
                BodyError::UnknownDidDiscriminator {
                    field: DidDiscriminatorField::Role,
                    ..
                }
            )
        }),
        ("A19d", ENTRY_CONDITION, |e| {
            matches!(
                e,
                BodyError::UnknownDidDiscriminator {
                    field: DidDiscriminatorField::Condition,
                    ..
                }
            )
        }),
    ];
    for (name, at, expected) in patches {
        let unit =
            f.key_state_wire(|wire| Wire::set(&mut wire.snapshot, entry_at(1, at), UNKNOWN_BYTE))?;
        rows.push(f.row(name, unit, Expect::Body(expected)));
    }
    let service = service_role_at(&f.changed());
    rows.push(f.row(
        "A19e",
        f.key_state_wire(|wire| Wire::set(&mut wire.snapshot, service, UNKNOWN_BYTE))?,
        Expect::Body(|e| {
            matches!(
                e,
                BodyError::UnknownDidDiscriminator {
                    field: DidDiscriminatorField::ServiceKeyRole,
                    ..
                }
            )
        }),
    ));

    Ok(rows)
}

fn key_state_header_rows(f: &OnF1) -> Result<Vec<Row>, Error> {
    let mut rows = Vec::new();
    let header_rows: [HeaderCase; 6] = [
        (
            "A18a-short",
            |wire| {
                wire.algorithms = be32(0).to_vec();
                Ok(())
            },
            |e| {
                *e == HeaderError::AlgorithmListLength(AlgorithmListLength {
                    role: SignerGroupRole::Root,
                    indices: 1,
                    algorithms: 0,
                })
            },
        ),
        (
            "A18a-long",
            |wire| {
                wire.algorithms = vec![0, 0, 0, 2, 0x01, 0x01];
                Ok(())
            },
            |e| {
                *e == HeaderError::AlgorithmListLength(AlgorithmListLength {
                    role: SignerGroupRole::Root,
                    indices: 1,
                    algorithms: 2,
                })
            },
        ),
        (
            "A18b",
            |wire| Wire::set(&mut wire.algorithms, 4, 0x03),
            |e| {
                *e == HeaderError::UnknownDiscriminator {
                    field: HeaderDiscriminator::SignatureAlgorithm,
                    value: 0x03,
                }
            },
        ),
        (
            "A18c",
            |wire| Wire::set(&mut wire.algorithms, 4, 0x02),
            |e| {
                *e == HeaderError::AlgorithmNotAdmitted(AlgorithmNotAdmitted {
                    role: SignerGroupRole::Root,
                    position: 0,
                    algorithm: SigningAlgorithm::SlhDsaSha2_192s,
                })
            },
        ),
        (
            "A19",
            |wire| Wire::set(&mut wire.head, KIND_AT, 0x05),
            |e| {
                *e == HeaderError::UnknownDiscriminator {
                    field: HeaderDiscriminator::EventType,
                    value: 0x05,
                }
            },
        ),
        (
            "A19a",
            |wire| Wire::set(&mut wire.head, STANDING_ROOT_AT, 0x03),
            |e| {
                *e == HeaderError::UnknownDiscriminator {
                    field: HeaderDiscriminator::StandingRoot,
                    value: 0x03,
                }
            },
        ),
    ];
    for (name, patch, expected) in header_rows {
        rows.push(f.row(name, f.key_state_wire(patch)?, Expect::Header(expected)));
    }

    Ok(rows)
}

/// The header failures after field 4 that `key_state_header_rows` does not
/// reach: the preimage ends inside field 5, 6 or 7, or a signer list's count
/// implies more bytes than remain. Field 4 decoded, so each unit is read for
/// position 1.
fn key_state_short_header_rows(f: &OnF1) -> Result<Vec<Row>, Error> {
    let mut rows = Vec::new();
    let header_rows: [HeaderCase; 4] = [
        (
            "Truncated-standing-root",
            |wire| {
                wire.head.truncate(STANDING_ROOT_AT);
                after_field(wire, 5);
                Ok(())
            },
            |e| {
                *e == HeaderError::Truncated {
                    field: HeaderField::StandingRoot,
                }
            },
        ),
        (
            "Truncated-indices",
            |wire| {
                wire.indices.truncate(2);
                after_field(wire, 6);
                Ok(())
            },
            |e| {
                *e == HeaderError::Truncated {
                    field: HeaderField::SignerIndices,
                }
            },
        ),
        (
            "Truncated-algorithms",
            |wire| {
                wire.algorithms.truncate(2);
                after_field(wire, 7);
                Ok(())
            },
            |e| {
                *e == HeaderError::Truncated {
                    field: HeaderField::SignatureAlgorithms,
                }
            },
        ),
        (
            "CountOverRemaining",
            |wire| {
                wire.indices = be32(15).to_vec();
                after_field(wire, 6);
                Ok(())
            },
            |e| {
                *e == HeaderError::CountOverRemaining {
                    list: SignerList::Indices(SignerGroupRole::Root),
                    count: 15,
                    remaining: 0,
                }
            },
        ),
    ];
    for (name, patch, expected) in header_rows {
        rows.push(f.row(name, f.key_state_wire(patch)?, Expect::Header(expected)));
    }

    Ok(rows)
}

/// Empties every field of `wire` after field `last`, so the preimage ends
/// inside or at the end of it.
fn after_field(wire: &mut Wire, last: u8) {
    if last < 6 {
        wire.indices.clear();
    }
    if last < 7 {
        wire.algorithms.clear();
    }
    for later in [
        &mut wire.revealed,
        &mut wire.installed,
        &mut wire.snapshot,
        &mut wire.seals,
        &mut wire.continuation,
        &mut wire.installed_keys,
    ] {
        later.clear();
    }
}

fn key_state_snapshot_rows(f: &OnF1) -> Result<Vec<Row>, Error> {
    let (root, active) = (f.root, f.active());
    let mut stranger_signed = key_state_on(f.ring(), f.base(), f.changed())?;
    stranger_signed.signer_groups = vec![root_group(&[0])];
    let mut wire = Wire::of(&stranger_signed);
    Wire::set(&mut wire.snapshot, entry_at(1, ENTRY_CUSTODY), 0x0A)?;
    let stranger = f.ring().get(&f.stranger)?;
    Ok(vec![
        f.row(
            "A21",
            f.edited(|s| {
                s.keys = vec![
                    root_member(root),
                    entry(active, EntryRole::Active, KeyCondition::Retired),
                ];
            })?,
            content(ContentDefect::ServiceRoleUnresolved),
        ),
        f.row(
            "A24",
            f.key_state(f.base().snapshot.clone(), |_| {})?,
            content(ContentDefect::SnapshotUnchanged),
        ),
        f.row(
            "A26/C16-on-F1",
            f.a26.clone(),
            content(ContentDefect::TwoCurrentActive),
        ),
        f.row(
            "A29",
            f.edited(|s| s.delegator = Identifier::from_bytes([0x11; 32]))?,
            content(ContentDefect::NonzeroDelegator),
        ),
        f.row(
            "A37",
            f.edited(|s| {
                for listed in &mut s.keys {
                    if listed.key_id == active {
                        listed.condition = KeyCondition::Compromised;
                        listed.compromised_from = 2;
                    }
                }
            })?,
            content(ContentDefect::CompromisedFromAfterSequence {
                key_id: active,
                from: 2,
                sequence: 1,
            }),
        ),
        // C13: an unknown custody byte in a unit signed by a key the
        // standing root does not hold; 7b fails before step 8 decodes.
        f.row(
            "C13",
            unit(
                &wire.fields(),
                &[(SigningAlgorithm::MlDsa87EcdsaP384Sha512, Some(stranger))],
            )?,
            Expect::VerifiedCount,
        ),
    ])
}

fn key_state_drop_rows(f: &OnF1) -> Result<Vec<Row>, Error> {
    let (root, active, new_active) = (f.root, f.active(), f.new_active);
    let other = Identifier::from_bytes(label("rows-other-identifier"));
    let keys = |keys: Vec<scp_kel::SnapshotEntry>| move |s: &mut KeyStateSnapshot| s.keys = keys;
    let superseded = entry(active, EntryRole::Active, KeyCondition::Superseded);
    Ok(vec![
        f.row(
            "A42",
            f.edited(keys(vec![
                root_member(root),
                current(new_active, EntryRole::Active),
            ]))?,
            content(ContentDefect::SilentDrop { key_id: active }),
        ),
        f.row(
            "A43-superseded",
            f.edited(keys(vec![root_member(root), superseded]))?,
            content(ContentDefect::SupersededWithoutSuccessor { key_id: active }),
        ),
        f.row(
            "A43-retired",
            f.edited(keys(vec![
                root_member(root),
                current(new_active, EntryRole::Active),
                entry(active, EntryRole::Active, KeyCondition::Retired),
            ]))?,
            content(ContentDefect::RetiredWithSuccessor { key_id: active }),
        ),
        f.row(
            "A44",
            f.edited(keys(vec![
                root_member(root),
                current(new_active, EntryRole::Active),
                entry(active, EntryRole::RootMember, KeyCondition::Superseded),
            ]))?,
            content(ContentDefect::RoleChanged {
                key_id: active,
                installed: KeyRole::Active,
                listed: KeyRole::RootMember,
            }),
        ),
        f.row(
            "A45",
            f.key_state(f.changed(), |p| p.identifier = other)?,
            content(ContentDefect::IdentifierFieldMismatch),
        ),
        f.row(
            "A46",
            f.edited(keys(vec![
                current(new_active, EntryRole::Active),
                root_member(root),
                superseded,
            ]))?,
            content(ContentDefect::SnapshotOrder { key_id: root }),
        ),
        f.row(
            "A47",
            f.edited(|s| s.service_key_role = KeyRole::RootMember)?,
            content(ContentDefect::ServiceRoleNotActive {
                role: KeyRole::RootMember,
            }),
        ),
    ])
}

fn key_state_sentinel_rows(f: &OnF1) -> Result<Vec<Row>, Error> {
    let mut rows = Vec::new();
    let sentinels: [SentinelCase; 4] = [
        ("A48-KeyState-5", 5, |p| {
            p.standing_root = Some(StandingRootDeclaration::CoSigns);
        }),
        ("A48-KeyState-8", 8, |p| {
            if let Ok(key) = SlhDsaPublicKey::from_bytes(&[2; 48]) {
                p.revealed_keys = vec![key];
            }
        }),
        ("A48-KeyState-9", 9, |p| {
            p.installed_root_set = p.key_state.as_ref().map(KeyStateSnapshot::root_set);
        }),
        ("A48-KeyState-12", 12, |p| {
            p.continuation = Some(Continuation::Abandons);
        }),
    ];
    for (name, field, edit) in sentinels {
        rows.push(f.row(
            name,
            f.key_state(f.changed(), edit)?,
            content(ContentDefect::SentinelHeld { field }),
        ));
    }

    // A41e: F1's own inception served again at position 1.
    let mut again = inception(
        f.ring(),
        &f.fx.roots,
        1,
        &[0],
        f.active(),
        commits(&[label("rows-inception-next")], 1),
    )?;
    again.identifier = f.base().identifier;
    again.sequence = 1;
    again.predecessor_digest = f.base().head;
    rows.push(f.row(
        "A41e",
        sign_on(f.ring(), f.base(), &again)?,
        content(ContentDefect::KindAtPosition {
            kind: EventKind::Inception,
        }),
    ));
    Ok(rows)
}

/// The rows on a `CommitmentRollover` on F1.
fn rollover_rows(f: &OnF1) -> Result<Vec<Row>, Error> {
    let mut rows = Vec::new();
    let first = CommitmentEntry {
        commitment: label("rows-rollover-next"),
        custody_type: CustodyType::Passkey,
        key_algorithm: KeyAlgorithm::SlhDsaSha2_192s,
    };
    let duplicates = [
        (
            "A4b",
            CommitmentEntry {
                custody_type: CustodyType::Hsm,
                ..first
            },
        ),
        ("A4c", first),
    ];
    for (name, second) in duplicates {
        let mut preimage = f.rollover()?;
        preimage.continuation = Some(Continuation::FixesCommitment(FixedCommitment {
            commitments: vec![first, second],
            next_threshold: 1,
        }));
        rows.push(f.row(
            name,
            f.on(&preimage)?,
            content(ContentDefect::NotDistinct {
                list: DistinctList::Commitments,
            }),
        ));
    }
    let v53 = f.rollover()?;
    rows.push(f.row(
        "A6a",
        f.on_wire(&v53, |wire| {
            wire.continuation = [&[0x01][..], &list(6, 34), &be32(1)].concat();
            Ok(())
        })?,
        Expect::Body(|e| {
            *e == BodyError::CountOverMax {
                list: BodyList::Commitments,
                count: 6,
                max: 5,
            }
        }),
    ));
    rows.push(f.row(
        "A6b",
        f.on_wire(&v53, |wire| {
            wire.indices = [&be32(6)[..], &[0, 1, 2, 3, 4, 5], &be32(1), &[0]].concat();
            Ok(())
        })?,
        Expect::Header(|e| {
            *e == HeaderError::CountOverMax {
                list: SignerList::Indices(SignerGroupRole::Reveal),
                count: 6,
                max: 5,
            }
        }),
    ));
    let mut over_threshold = f.rollover()?;
    over_threshold.continuation = Some(commits(&[label("rows-rollover-next")], 2));
    rows.push(f.row(
        "A9b",
        f.on(&over_threshold)?,
        content(ContentDefect::ThresholdOutOfRange {
            field: ThresholdField::Next,
            threshold: 2,
            size: 1,
        }),
    ));
    rows.push(f.row(
        "A18c-reveal",
        f.on_wire(&v53, |wire| Wire::set(&mut wire.algorithms, 4, 0x01))?,
        Expect::Header(|e| {
            *e == HeaderError::AlgorithmNotAdmitted(AlgorithmNotAdmitted {
                role: SignerGroupRole::Reveal,
                position: 0,
                algorithm: SigningAlgorithm::MlDsa87EcdsaP384Sha512,
            })
        }),
    ));

    Ok(rows)
}

/// A count-prefixed list of `count` distinct `width`-byte items.
fn list(count: u32, width: usize) -> Vec<u8> {
    let mut out = count.to_be_bytes().to_vec();
    for item in 0..count {
        let mut bytes = vec![0x05; width];
        if let Some(first) = bytes.first_mut() {
            *first = u8::try_from(item).unwrap_or(u8::MAX);
        }
        out.extend_from_slice(&bytes);
    }
    out
}

/// A rollover on F1 edited by `edit`, its reveal slot unsigned.
fn rollover_with(f: &OnF1, edit: impl FnOnce(&mut EventPreimage)) -> Result<Vec<u8>, Error> {
    let mut preimage = f.rollover()?;
    edit(&mut preimage);
    f.on(&preimage)
}

/// Empties a rollover's standing-root group, so no group but the reveal
/// group can pass 7a.
fn keyless(preimage: &mut EventPreimage) {
    if let Some(standing) = preimage.signer_groups.get_mut(1) {
        *standing = root_group(&[]);
    }
}

fn rollover_reveal_rows(f: &OnF1) -> Result<Vec<Row>, Error> {
    let stranger = unknown_reveal()?;
    let next0 = f.ring().get(&f.next0)?.recovery_key()?;
    let root_commitment = commitment_to(f.ring(), &f.root)?;
    let v53 = f.rollover()?;
    Ok(vec![
        f.row(
            "A11",
            rollover_with(f, |p| p.revealed_keys = vec![stranger])?,
            content(ContentDefect::RevealMismatch { index: 0 }),
        ),
        f.row(
            "A11-keyless",
            rollover_with(f, |p| {
                p.revealed_keys = vec![stranger];
                keyless(p);
            })?,
            Expect::NamedCount,
        ),
        f.row(
            "A12",
            rollover_with(f, |p| p.revealed_keys = vec![next0, stranger])?,
            content(ContentDefect::RevealCountMismatch {
                indices: 1,
                keys: 2,
            }),
        ),
        f.row(
            "A12-keyless",
            rollover_with(f, |p| {
                p.revealed_keys = vec![stranger, next0];
                keyless(p);
            })?,
            Expect::NamedCount,
        ),
        f.row(
            "A17-field-12",
            // 0x01, count, then the entry's commitment, custody, algorithm.
            f.on_wire(&v53, |wire| {
                Wire::set(&mut wire.continuation, 1 + 4 + 32 + 1, UNKNOWN_BYTE)
            })?,
            Expect::Body(|e| {
                matches!(
                    e,
                    BodyError::UnknownDidDiscriminator {
                        field: DidDiscriminatorField::KeyAlgorithm,
                        ..
                    }
                )
            }),
        ),
        f.row(
            "A19f",
            f.on_wire(&v53, |wire| Wire::set(&mut wire.continuation, 0, 0x02))?,
            Expect::Body(|e| *e == BodyError::UnknownContinuation { value: 0x02 }),
        ),
        // A28b: a commitment over the root member's composite key, which F1's
        // inception installed.
        f.row(
            "A28b",
            rollover_with(f, |p| p.continuation = Some(commits(&[root_commitment], 1)))?,
            content(ContentDefect::CommitmentToInstalledKey {
                commitment: root_commitment,
            }),
        ),
        f.row(
            "A32",
            rollover_with(f, |p| p.continuation = None)?,
            content(ContentDefect::ContinuationMissing),
        ),
        // A36-same-event: the rollover re-commits the key it reveals.
        f.row(
            "A36-same-event",
            {
                let next0_commitment = commitment_to(f.ring(), &f.next0)?;
                rollover_with(f, |p| {
                    p.continuation = Some(commits(&[next0_commitment], 1));
                })?
            },
            content(ContentDefect::CommitmentToRevealedKey {
                commitment: commitment_to(f.ring(), &f.next0)?,
            }),
        ),
    ])
}

fn rollover_sentinel_rows(f: &OnF1) -> Result<Vec<Row>, Error> {
    let mut rows = Vec::new();
    let sentinels: [SentinelCase; 4] = [
        ("A48-Rollover-5", 5, |p| {
            p.standing_root = Some(StandingRootDeclaration::Lost);
        }),
        ("A48-Rollover-9", 9, |p| {
            p.installed_root_set = Some(InstalledRootSet {
                members: vec![[2; 32]],
                threshold: 1,
            });
        }),
        ("A48-Rollover-10", 10, |p| {
            p.key_state = Some(snapshot(vec![root_member([3; 32])], 1));
        }),
        ("A48-Rollover-11", 11, |p| p.seals = vec![[0x22; 32]]),
    ];
    for (name, field, edit) in sentinels {
        rows.push(f.row(
            name,
            rollover_with(f, edit)?,
            content(ContentDefect::SentinelHeld { field }),
        ));
    }
    // Field 13 on a kind that carries it as a sentinel: F1's root member's
    // composite key.
    let root_key = f.ring().get(&f.root)?.composite_key()?.as_bytes().to_vec();
    let v53 = f.rollover()?;
    rows.push(f.row(
        "A48-Rollover-13",
        f.on_wire(&v53, |wire| {
            wire.installed_keys = [be32(1).as_slice(), &root_key].concat();
            Ok(())
        })?,
        content(ContentDefect::SentinelHeld { field: 13 }),
    ));

    // A field 8 whose count runs past the remaining bytes.
    let undecodable = |wire: &mut Wire| Wire::set(&mut wire.revealed, 0, 0x7F);
    rows.push(f.row(
        "field-8-undecodable",
        f.on_wire(&v53, undecodable)?,
        Expect::Body(|e| {
            matches!(
                e,
                BodyError::CountOverRemaining {
                    list: BodyList::RevealedKeys,
                    ..
                }
            )
        }),
    ));
    let mut reveal_only = f.rollover()?;
    keyless(&mut reveal_only);
    rows.push(f.row(
        "field-8-undecodable-reveal-only",
        f.on_wire(&reveal_only, undecodable)?,
        Expect::NamedCount,
    ));
    Ok(rows)
}

/// Sets a `RootRecovery`'s K′ group, its second group.
fn k_group(preimage: &mut EventPreimage, indices: &[u8]) {
    if let Some(group) = preimage.signer_groups.get_mut(1) {
        *group = root_group(indices);
    }
}

/// The rows on a `RootRecovery` on F1.
fn recovery_rows(f: &OnF1) -> Result<Vec<Row>, Error> {
    let k_prime = f.k_prime;
    // A1's threshold-signed fixture: K′ is 2-of-2 and its group names one.
    let mut named_one = f.recovery_two(2)?;
    k_group(&mut named_one, &[0]);
    let root_set = |members: Vec<[u8; 32]>, threshold| {
        move |p: &mut EventPreimage| {
            p.installed_root_set = Some(InstalledRootSet { members, threshold });
        }
    };
    let mut repeated = f.recovery_one()?;
    root_set(vec![k_prime, k_prime], 1)(&mut repeated);
    let mut over = f.recovery_one()?;
    root_set(vec![k_prime], 2)(&mut over);
    Ok(vec![
        f.row(
            "A1-recovery",
            f.on(&named_one)?,
            content(ContentDefect::IndexCountBelowThreshold {
                role: SignerGroupRole::ReplacementRoot,
                named: 1,
                threshold: 2,
            }),
        ),
        f.row(
            "A4a",
            f.on(&repeated)?,
            content(ContentDefect::NotDistinct {
                list: DistinctList::RootSet,
            }),
        ),
        f.row(
            "A5",
            f.on_wire(&f.recovery_one()?, |wire| {
                wire.installed = [list(10, 32), be32(1).to_vec()].concat();
                Ok(())
            })?,
            Expect::Body(|e| {
                *e == BodyError::CountOverMax {
                    list: BodyList::InstalledRootSet,
                    count: 10,
                    max: 9,
                }
            }),
        ),
        f.row(
            "A9a",
            f.on(&over)?,
            content(ContentDefect::ThresholdOutOfRange {
                field: ThresholdField::Root,
                threshold: 2,
                size: 1,
            }),
        ),
        // K′ is 2-of-2 and both members sign; the fixed next threshold is 1.
        f.row(
            "A20",
            f.on(&f.recovery_two(2)?)?,
            content(ContentDefect::NextThresholdBelowRoot {
                next_threshold: 1,
                root_threshold: 2,
            }),
        ),
        f.row(
            "A28a",
            {
                let mut committed = f.recovery_one()?;
                committed.continuation = Some(commits(&[commitment_to(f.ring(), &k_prime)?], 1));
                f.on(&committed)?
            },
            content(ContentDefect::InstalledKeyCommitted { key_id: k_prime }),
        ),
        f.row(
            "A33",
            {
                let mut abandons = f.recovery_one()?;
                abandons.continuation = Some(Continuation::Abandons);
                f.on(&abandons)?
            },
            content(ContentDefect::RecoveryAbandons),
        ),
    ])
}

fn recovery_root_rows(f: &OnF1) -> Result<Vec<Row>, Error> {
    let (k_prime, k_two) = (f.k_prime, f.k_two);
    let mut rows = Vec::new();
    // Field 9 differs from the snapshot's root in members, in member order,
    // and in threshold. K′'s key set is field 9's members whose keys field
    // 13 carries, so each member field 9 names is a key the event installs:
    // the members row names the recovery's `#active` key.
    let mut members = f.recovery_one()?;
    members.installed_root_set = Some(InstalledRootSet {
        members: vec![f.recovered_active],
        threshold: 1,
    });
    let mut order = f.recovery_two(1)?;
    order.installed_root_set = Some(InstalledRootSet {
        members: vec![k_two, k_prime],
        threshold: 1,
    });
    let mut threshold = f.recovery_two(1)?;
    threshold.installed_root_set = Some(InstalledRootSet {
        members: vec![k_prime, k_two],
        threshold: 2,
    });
    for (name, preimage) in [
        ("A38-members", members),
        ("A38-order", order),
        ("A38-threshold", threshold),
    ] {
        rows.push(f.row(
            name,
            f.on(&preimage)?,
            content(ContentDefect::InstalledRootMismatch),
        ));
    }
    let mut sealed = f.recovery_one()?;
    sealed.seals = vec![[0x22; 32]];
    rows.push(f.row(
        "A48-Recovery-11",
        f.on(&sealed)?,
        content(ContentDefect::SentinelHeld { field: 11 }),
    ));
    let v54 = f.recovery_one()?;
    rows.push(f.row(
        "A19a-recovery",
        f.on_wire(&v54, |wire| {
            Wire::set(&mut wire.head, STANDING_ROOT_AT, 0x03)
        })?,
        Expect::Header(|e| {
            *e == HeaderError::UnknownDiscriminator {
                field: HeaderDiscriminator::StandingRoot,
                value: 0x03,
            }
        }),
    ));
    rows.push(f.row(
        "recovery-without-standing-root",
        f.on_wire(&v54, |wire| {
            Wire::set(&mut wire.head, STANDING_ROOT_AT, 0x00)
        })?,
        Expect::Header(|e| *e == HeaderError::RootRecoveryWithoutStandingRoot),
    ));

    Ok(rows)
}

/// A `RootRecovery` that keeps F1's root member `Current`: whether a
/// recovery may keep one is open, so it fails closed with its own defect.
/// Field 9 then holds the kept member at index 0 and K′'s at index 1, and
/// only K′'s key is in field 13, so the K′ group names index 1.
fn recovery_kept_rows(f: &OnF1) -> Result<Vec<Row>, Error> {
    let mut preimage = f.recovery_one()?;
    relist(
        f.ring(),
        f.base(),
        &mut preimage,
        snapshot(
            vec![
                root_member(f.root),
                root_member(f.k_prime),
                current(f.recovered_active, EntryRole::Active),
                entry(f.active(), EntryRole::Active, KeyCondition::Superseded),
            ],
            1,
        ),
    )?;
    k_group(&mut preimage, &[1]);
    Ok(vec![f.row(
        "recovery-keeps-root-member",
        f.on(&preimage)?,
        content(ContentDefect::KeptRootMember { key_id: f.root }),
    )])
}

/// Rows over one `RootRecovery{CoSigns}` on F1 whose groups verify against
/// their own key sets (criterion 18). The reveal signature is made once and
/// reused in every unit.
fn recovery_signature_rows(f: &OnF1) -> Result<Vec<Row>, Error> {
    let ring = f.ring();
    let v54 = f.recovery_one()?;
    let signed = signed(&Wire::of(&v54).fields());
    let reveal = ring.get(&f.next0)?.sign(&signed)?;
    let k_prime = ring.get(&f.k_prime)?.sign(&signed)?;
    let root = ring.get(&f.root)?.sign(&signed)?;
    let field = |k_group: &scp_kel::IndexedSignature, standing: &scp_kel::IndexedSignature| {
        unit_of(
            &signed,
            &[reveal.as_bytes(), k_group.as_bytes(), standing.as_bytes()].concat(),
        )
    };
    let good = field(&k_prime, &root)?;
    let signature_at = signature_field_at(&good)?;
    let mut stripped = good.clone();
    stripped.truncate(good.len() - COMPOSITE_SIGNATURE_LEN);
    Ok(vec![
        f.row(
            "K′-group-signed-by-standing-root",
            field(&root, &root)?,
            Expect::Signature(SignerGroupRole::ReplacementRoot, 0),
        ),
        f.row(
            "C11",
            field(&k_prime, &k_prime)?,
            Expect::Signature(SignerGroupRole::StandingRoot, 0),
        ),
        f.row(
            "C14",
            flip(&good, signature_at + SLH_SIGNATURE_LEN + 10)?,
            Expect::Signature(SignerGroupRole::ReplacementRoot, 0),
        ),
        f.row(
            "C15",
            flip(&good, signature_at + 10)?,
            Expect::Signature(SignerGroupRole::Reveal, 0),
        ),
        f.row("C4", stripped, Expect::Walk),
    ])
}

/// Rows on a `RootRecovery{Lost}` on F1: its reveal group alone can pass
/// 7a, because K′ never counts.
fn lost_rows(f: &OnF1) -> Result<Vec<Row>, Error> {
    let lost = f.recovery(&[f.k_prime], 1, StandingRootSigning::Lost)?;
    // C7: a third group's signature inside the unit.
    let mut third = f.on(&lost)?;
    third.resize(third.len() + COMPOSITE_SIGNATURE_LEN, 0);
    let mut unknown = lost;
    unknown.revealed_keys = vec![unknown_reveal()?];
    Ok(vec![
        f.row("C7", third, Expect::Walk),
        // C8: a `{Lost}` whose reveal does not match F1's commitment.
        f.row("C8", f.on(&unknown)?, Expect::NamedCount),
    ])
}

/// Rows on F2 and F3, and F1's legal unit served after F2.
fn f2_rows(f: &OnF1) -> Result<Vec<Row>, Error> {
    let mut f2 = f2()?;
    let k_prime = f2.ring.composite("rows-f2-k-prime")?;
    let recovered = f2.ring.composite("rows-f2-recovered-active")?;
    let third = f2.ring.composite("rows-f2-active-3")?;
    let next0 = *f2.next.first().ok_or("F2 has a next set")?;
    let mut rows = vec![Row {
        name: "C2b",
        base: f2.base.clone(),
        unit: f.key_state(f.changed(), |_| {})?,
        expect: Expect::Predecessor,
    }];
    // A40: a `{Lost}` whose reveal meets the threshold it fixes, 1, and not
    // F2's standing next threshold, 2.
    let lost = Recovery {
        ring: &f2.ring,
        base: &f2.base,
        signing: StandingRootSigning::Lost,
        reveal: &[0],
        revealed: &[next0],
        k_prime: &[k_prime],
        k_threshold: 1,
        active: recovered,
        continuation: commits(&[label("rows-f2-next")], 1),
    }
    .preimage()?;
    rows.push(Row {
        name: "A40",
        base: f2.base.clone(),
        unit: unrevealed(&f2.ring, &f2.base, &lost, &Wire::of(&lost))?,
        expect: Expect::NamedCount,
    });
    // C16: F2's 1-of-2 root names both indices, one signature verifies and
    // the other is flipped; step 8 runs before step 9.
    let mut two_active = f2.base.snapshot.clone();
    two_active.keys.push(current(third, EntryRole::Active));
    let signed_unit = key_state(&f2.ring, &f2.base, two_active, |p| {
        p.signer_groups = vec![root_group(&[0, 1])];
    })?;
    let at = signature_field_at(&signed_unit)? + COMPOSITE_SIGNATURE_LEN + 10;
    rows.push(Row {
        name: "C16",
        base: f2.base,
        unit: flip(&signed_unit, at)?,
        expect: content(ContentDefect::TwoCurrentActive),
    });
    Ok(rows)
}

/// Rows whose base extends F1.
fn chained_rows(f: &OnF1) -> Result<Vec<Row>, Error> {
    let ring = f.ring();
    let (root, active, new_active) = (f.root, f.active(), f.new_active);
    // A34: any event after an abandonment.
    let abandoned = f.base().extend(
        ring,
        &rollover_on(ring, f.base(), &[0], &[f.next0], Continuation::Abandons)?,
    )?;
    let after = key_state(ring, &abandoned, f.changed(), |_| {})?;
    // A35: a key a first `KeyState` dropped is installed again.
    let swapped = f
        .base()
        .extend(ring, &key_state_on(ring, f.base(), f.changed())?)?;
    let back = snapshot(
        vec![
            root_member(root),
            current(active, EntryRole::Active),
            entry(new_active, EntryRole::Active, KeyCondition::Superseded),
        ],
        1,
    );
    let reinstalled = key_state(ring, &swapped, back, |_| {})?;
    // A `CommitmentRollover` committing to the `#active` key an earlier
    // `KeyState` installed (§9.7.4.2 **Commitment freshness**).
    let installed_commitment = commitment_to(ring, &new_active)?;
    let rollover = rollover_on(
        ring,
        &swapped,
        &[0],
        &[f.next0],
        commits(&[installed_commitment], 1),
    )?;
    let commits_installed = unrevealed(ring, &swapped, &rollover, &Wire::of(&rollover))?;
    Ok(vec![
        Row {
            name: "A34",
            base: abandoned,
            unit: after,
            expect: content(ContentDefect::AfterAbandonment),
        },
        Row {
            name: "A35",
            base: swapped.clone(),
            unit: reinstalled,
            expect: content(ContentDefect::KeyInstalledTwice { key_id: active }),
        },
        Row {
            name: "rollover-commits-to-installed-active",
            base: swapped,
            unit: commits_installed,
            expect: content(ContentDefect::CommitmentToInstalledKey {
                commitment: installed_commitment,
            }),
        },
    ])
}

/// A base whose inception commits to the SLH-DSA key `next0` and to the
/// composite key `x` at next threshold 1, and the same base after a
/// rollover that reveals `next0` and fixes a commitment to the SLH-DSA key
/// `r` alone. `x`'s commitment stands at the inception and is superseded
/// after the rollover.
struct Committed {
    ring: Ring,
    base: Base,
    rolled: Base,
    next0: [u8; 32],
    x: [u8; 32],
    r: [u8; 32],
    /// A composite key no event lists.
    y: [u8; 32],
    /// The `#active` key a `RootRecovery` on `base` installs.
    z: [u8; 32],
}

impl Committed {
    fn new() -> Result<Self, Error> {
        let mut ring = Ring::new();
        let root = ring.composite("committed-root")?;
        let active = ring.composite("committed-active")?;
        let next0 = ring.recovery("committed-next-0")?;
        let r = ring.recovery("committed-next-r")?;
        let x = ring.composite("committed-x")?;
        let y = ring.composite("committed-y")?;
        let z = ring.composite("committed-z")?;
        let continuation = commits(
            &[commitment_to(&ring, &next0)?, commitment_to(&ring, &x)?],
            1,
        );
        let preimage = inception(&ring, &[root], 1, &[0], active, continuation)?;
        let base = inception_base("committed", &ring, &preimage)?;
        let rollover = rollover_on(
            &ring,
            &base,
            &[0],
            &[next0],
            commits(&[commitment_to(&ring, &r)?], 1),
        )?;
        let rolled = base.extend(&ring, &rollover)?;
        Ok(Self {
            ring,
            base,
            rolled,
            next0,
            x,
            r,
            y,
            z,
        })
    }
}

/// The rows reading what the chain revealed and committed at or before an
/// event (§9.7.4.2 **Installation**, **Commitment freshness**).
fn committed_rows(_: &OnF1) -> Result<Vec<Row>, Error> {
    let c = Committed::new()?;
    let ring = &c.ring;
    // A27: the key `rolled` revealed, listed as `#active`. Its `key_id` is
    // an SLH-DSA key's, and a `key_id` binds its algorithm (§9.5), so no
    // composite key in field 13 has it.
    let mut revealed = key_state_on(ring, &c.rolled, rotated(&c.rolled.snapshot, c.y))?;
    set_snapshot(&mut revealed, rotated(&c.rolled.snapshot, c.next0));
    let installs_revealed = sign_on(ring, &c.rolled, &revealed)?;
    // A36: a commitment to the key `rolled` revealed.
    let recommit = rollover_on(
        ring,
        &c.rolled,
        &[0],
        &[c.r],
        commits(&[commitment_to(ring, &c.next0)?], 1),
    )?;
    let recommits = unrevealed(ring, &c.rolled, &recommit, &Wire::of(&recommit))?;
    // A `RootRecovery` installing into K′ the key whose commitment stands.
    let recovery = Recovery {
        ring,
        base: &c.base,
        signing: cosigned(),
        reveal: &[0],
        revealed: &[c.next0],
        k_prime: &[c.x],
        k_threshold: 1,
        active: c.z,
        continuation: commits(&[label("committed-recovery-next")], 1),
    }
    .preimage()?;
    let x_committed = content(ContentDefect::InstalledKeyCommitted { key_id: c.x });
    Ok(vec![
        Row {
            name: "A27",
            base: c.rolled.clone(),
            unit: installs_revealed,
            expect: content(ContentDefect::InvalidInstalledKey {
                key_id: c.next0,
                error: VerifiedSigningKeyError::KeyIdMismatch,
            }),
        },
        Row {
            name: "A36",
            base: c.rolled.clone(),
            unit: recommits,
            expect: content(ContentDefect::CommitmentToRevealedKey {
                commitment: commitment_to(ring, &c.next0)?,
            }),
        },
        Row {
            name: "key-state-installs-unrevealed-next",
            base: c.base.clone(),
            unit: key_state(ring, &c.base, rotated(&c.base.snapshot, c.x), |_| {})?,
            expect: content(ContentDefect::InstalledKeyCommitted { key_id: c.x }),
        },
        Row {
            name: "recovery-installs-unrevealed-next",
            base: c.base.clone(),
            unit: unrevealed(ring, &c.base, &recovery, &Wire::of(&recovery))?,
            expect: content(ContentDefect::InstalledKeyCommitted { key_id: c.x }),
        },
        // `x`'s commitment, fixed at the inception, was superseded by the
        // rollover and still counts.
        Row {
            name: "key-state-installs-superseded-commitment",
            base: c.rolled.clone(),
            unit: key_state(ring, &c.rolled, rotated(&c.rolled.snapshot, c.x), |_| {})?,
            expect: x_committed,
        },
    ])
}

/// A8: a `KeyState` on F1 one seal over `MAX_EVENT_BYTES`.
fn bound_rows(f: &OnF1) -> Result<Vec<Row>, Error> {
    let (over, _) = seal_bound(f)?;
    Ok(vec![
        f.row(
            "A8",
            over,
            Expect::Header(|e| {
                *e == HeaderError::EventTooLong {
                    encoded_len: 245_792,
                }
            }),
        ),
        wrap_reuse_row(f)?,
    ])
}

/// The `KeyState` units on F1 one seal over and exactly at
/// `MAX_EVENT_BYTES`: the encoded length is the signed preimage plus 4,732
/// bytes for the one root index (§9.18.17). The event keeps F1's keys and
/// installs 18 `Host` keys, each 76 bytes in field 10 and 2,689 in field
/// 13, the smallest count whose snapshot leaves a whole number of 32-byte
/// seals of room.
fn seal_bound(f: &OnF1) -> Result<(Vec<u8>, Vec<u8>), Error> {
    let mut bound = f.base().snapshot.clone();
    bound
        .keys
        .extend(f.seal_hosts.iter().enumerate().map(|(n, key_id)| {
            host(
                *key_id,
                label(&format!("seal-bound-wrap-{n}")),
                KeyCondition::Current,
            )
        }));
    let empty = key_state_on(f.ring(), f.base(), bound)?;
    let empty_len = signed(&Wire::of(&empty).fields()).len() + COMPOSITE_SIGNATURE_LEN;
    let room = MAX_EVENT_BYTES
        .checked_sub(empty_len)
        .ok_or("the snapshot alone is over MAX_EVENT_BYTES")?;
    if !room.is_multiple_of(32) {
        return Err(format!("{room} bytes of room is not a whole number of seals").into());
    }
    let at = |seals: usize| -> Result<Vec<u8>, Error> {
        let mut preimage = empty.clone();
        for n in 0..seals {
            let mut seal = [0x33; 32];
            let (prefix, _) = seal.split_at_mut(8);
            prefix.copy_from_slice(&u64::try_from(n)?.to_be_bytes());
            preimage.seals.push(seal);
        }
        sign_on(f.ring(), f.base(), &preimage)
    };
    Ok((at(room / 32 + 1)?, at(room / 32)?))
}

/// One group of rows on F1.
type Builder = fn(&OnF1) -> Result<Vec<Row>, Error>;

/// The rows of this module.
pub fn rows() -> Result<Vec<Row>, Error> {
    let f = OnF1::new()?;
    let builders: [Builder; 22] = [
        legal_unit_rows,
        key_state_rows,
        key_state_change_rows,
        listing_rows,
        algorithm_rows,
        key_state_short_header_rows,
        key_state_discriminator_rows,
        key_state_header_rows,
        key_state_snapshot_rows,
        key_state_drop_rows,
        key_state_sentinel_rows,
        rollover_rows,
        rollover_reveal_rows,
        rollover_sentinel_rows,
        recovery_rows,
        recovery_root_rows,
        recovery_kept_rows,
        recovery_signature_rows,
        lost_rows,
        f2_rows,
        chained_rows,
        committed_rows,
    ];
    let mut rows = bound_rows(&f)?;
    for build in builders {
        rows.extend(build(&f)?);
    }
    Ok(rows)
}

#[test]
fn every_defect_past_the_inception_is_discarded_at_its_step() -> TestResult {
    for row in rows()? {
        check(&row)?;
    }
    Ok(())
}

#[test]
fn a_key_state_at_max_event_bytes_is_valid() -> TestResult {
    let f = OnF1::new()?;
    let (_, at_bound) = seal_bound(&f)?;
    let (chain, discarded) = valid(&f.base().identifier, &f.base().with(&at_bound))?;
    assert!(discarded.is_empty(), "{discarded:?}");
    assert_eq!(chain.head_digest(), digest_of(signed_of(&at_bound)?));
    Ok(())
}

/// A `RootRecovery` that re-lists the controller's own `#active` key keeps
/// it: "A key an event lists `Current` that is `Current` at its
/// predecessor is kept, and keeping installs nothing" (§9.7.4.2
/// **Installation**), and §9.12 re-lists an uncompromised key.
#[test]
fn a_recovery_that_keeps_active_is_valid() -> TestResult {
    let f = OnF1::new()?;
    let ring = f.ring();
    let listed = |key_id: [u8; 32], role, condition| -> Result<KeyEntry, Error> {
        Ok(KeyEntry {
            key_id,
            public_key: Some(ring.get(&key_id)?.public.clone()),
            role,
            condition,
            compromised_from: 0,
            custody_type: CustodyType::Passkey,
            key_algorithm: KeyAlgorithm::MlDsa87EcdsaP384Sha512,
        })
    };
    let mut preimage = f.recovery_one()?;
    relist(
        ring,
        f.base(),
        &mut preimage,
        snapshot(
            vec![
                current(f.active(), EntryRole::Active),
                root_member(f.k_prime),
                entry(f.root, EntryRole::RootMember, KeyCondition::Superseded),
            ],
            1,
        ),
    )?;
    let unit = sign_on(ring, f.base(), &preimage)?;
    let (chain, discarded) = valid(&f.base().identifier, &f.base().with(&unit))?;
    assert!(discarded.is_empty(), "{discarded:?}");
    assert_eq!(chain.head_digest(), digest_of(signed_of(&unit)?));
    let change = chain_of(f.base())?
        .validate_change(signed_of(&unit)?)
        .map_err(|discard| format!("{discard:?}"))?;
    assert_eq!(change.effect().kind, EventKind::RootRecovery);
    assert_eq!(
        change.effect().installed_keys,
        vec![listed(
            f.k_prime,
            EntryRole::RootMember,
            KeyCondition::Current
        )?]
    );
    assert_eq!(
        change.effect().dropped_keys,
        vec![listed(
            f.root,
            EntryRole::RootMember,
            KeyCondition::Superseded
        )?]
    );
    Ok(())
}

/// A `KeyState` on F1 drops its `#active` key as `Compromised` from the
/// event's own sequence, N = sequence, which R3 accepts.
#[test]
fn compromised_from_the_event_sequence_is_valid() -> TestResult {
    let f = OnF1::new()?;
    let mut snapshot = f.changed();
    for listed in &mut snapshot.keys {
        if listed.key_id == f.active() {
            listed.condition = KeyCondition::Compromised;
            listed.compromised_from = 1;
        }
    }
    let base = f
        .base()
        .extend(f.ring(), &key_state_on(f.ring(), f.base(), snapshot)?)?;
    let chain = chain_of(&base)?;
    assert_eq!(chain.head_sequence(), 1);
    Ok(())
}

/// A `Device` entry whose `wrapping_key_id` equals a signing entry's
/// `key_id` in one snapshot is valid: "A signing key and a wrapping key are
/// keys of different algorithms, so no rule compares one with the other"
/// (§9.7.4.2 **Installation**), and `KeyListedTwice` compares within one
/// space.
#[test]
fn a_device_entry_may_share_a_signing_key_id() -> TestResult {
    let f = OnF1::new()?;
    let mut snapshot = f.changed();
    snapshot
        .keys
        .insert(2, device(f.new_active, KeyCondition::Current));
    let base = f
        .base()
        .extend(f.ring(), &key_state_on(f.ring(), f.base(), snapshot)?)?;
    let chain = chain_of(&base)?;
    assert_eq!(chain.head_sequence(), 1);
    Ok(())
}
