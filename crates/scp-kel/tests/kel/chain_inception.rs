//! Position zero (`09-security-model.md` §9.7.4.2 R2, R3): an inception
//! that recomputes to the served identifier and fails R2 or an R3 indicator
//! makes the identifier `InceptionInvalid`, and `validate_inception` refuses
//! the same candidate with the same defect. A unit that fails before it
//! binds, or at the walk or a signature check, is discarded and leaves
//! position zero open.
//!
//! Every row edits F1's inception, the 1-of-1 root committing to two next
//! keys that `f1` builds.

use scp_crypto::SignatureContext;
use scp_crypto::key_id::{SigningAlgorithm, VerifiedSigningKeyError};
use scp_did::{
    CommitmentEntry, CustodyType, EntryRole, FixedCommitment, Identifier, KeyAlgorithm,
    KeyCondition, KeyRole,
};
use scp_kel::{
    AlgorithmListLength, AlgorithmNotAdmitted, AlgorithmRole, BodyError, BodyList, CheckStep,
    ContentDefect, Continuation, DidDiscriminatorField, Discarded, DistinctList, EntryValidation,
    EntryVerdict, EventPreimage, FailureClass, HeaderDiscriminator, HeaderError, InceptionDefect,
    InceptionFields, InceptionHeaderDefect, InceptionRefusal, InstalledKey, InstalledRootSet,
    KeyStateSnapshot, SignerGroup, SignerGroupRole, StandingRootDeclaration, ThresholdField,
    decode_preimage, validate_entry, validate_inception,
};

use super::chain_support::{
    ENTRY_ALGORITHM, ENTRY_CONDITION, ENTRY_CUSTODY, ENTRY_ROLE, Error, Fixture, KIND_AT, Ring,
    SEPARATOR, STANDING_ROOT_AT, SentinelCase, UNKNOWN_BYTE, Wire, current, device, entry,
    entry_at, f1, fixes, flip, host, identifier_of, inception, key_state_on, root_group,
    root_member, rotated, service_role_at, sha256, sign_inception, sign_inception_wire, sign_on,
    signature_field_at, signed, signed_of, snapshot, unit_of,
};
use super::chain_valid::valid;
use super::fixtures::TestResult;

/// `MAX_EVENT_BYTES` (§9.18.17).
const MAX_EVENT_BYTES: usize = 245_760;
/// The length of one `MlDsa87EcdsaP384Sha512` indexed signature (§9.7.4.2,
/// the indexed signature).
const COMPOSITE_SIGNATURE_LEN: usize = 4_732;
/// The commitment construction's separator (§9.7.4.2 definitions).
const PREROTATION_SEPARATOR: &[u8] = b"SCP-PREROTATION-COMMITMENT-V1:";

/// One family of rows.
type Builder = fn(&mut Fixture) -> Result<Vec<Row>, Error>;

/// What an `InceptionInvalid` row carries.
enum Expect {
    ZeroCheck(InceptionHeaderDefect),
    Header(HeaderError),
    /// A body byte no `scp_did` enumeration registers, in this field.
    UnknownDid(DidDiscriminatorField),
    Content(ContentDefect),
}

impl Expect {
    fn matches(&self, defect: &InceptionDefect) -> bool {
        match (self, defect) {
            (Self::ZeroCheck(expected), InceptionDefect::ZeroCheck(found)) => expected == found,
            (Self::Header(expected), InceptionDefect::Header(found)) => expected == found,
            (
                Self::UnknownDid(expected),
                InceptionDefect::Content(ContentDefect::Body(BodyError::UnknownDidDiscriminator {
                    field,
                    ..
                })),
            ) => expected == field,
            (Self::Content(expected), InceptionDefect::Content(found)) => expected == found,
            _ => false,
        }
    }

    const fn stage(&self) -> CheckStep {
        match self {
            Self::ZeroCheck(_) | Self::Header(_) => CheckStep::Header,
            Self::UnknownDid(_) | Self::Content(_) => CheckStep::Content,
        }
    }
}

struct Row {
    name: &'static str,
    unit: Vec<u8>,
    expect: Expect,
}

const fn row(name: &'static str, unit: Vec<u8>, expect: Expect) -> Row {
    Row { name, unit, expect }
}

/// Serves the row's unit under the identifier its signed preimage
/// recomputes to, and hands the signed preimage to `validate_inception`.
fn check(row: &Row) -> TestResult {
    let name = row.name;
    let signed = signed_of(&row.unit)?;
    let served = identifier_of(signed);
    let EntryValidation { verdict, discarded } = validate_entry(&served, &[&row.unit]);
    let EntryVerdict::InceptionInvalid { defect } = verdict else {
        return Err(format!("{name}: {verdict:?} with {discarded:?}").into());
    };
    assert!(discarded.is_empty(), "{name}: {discarded:?}");
    assert!(row.expect.matches(&defect), "{name}: {defect:?}");
    match validate_inception(signed) {
        Err(refusal @ InceptionRefusal::Invalid(_)) => {
            assert_eq!(refusal, InceptionRefusal::Invalid(defect), "{name}");
            assert_eq!(refusal.stage(), row.expect.stage(), "{name}");
        }
        other => return Err(format!("{name}: validate_inception gave {other:?}").into()),
    }
    Ok(())
}

fn root(f: &Fixture) -> Result<[u8; 32], Error> {
    Ok(*f.roots.first().ok_or("F1 lists one root member")?)
}

/// F1's first next-set member, the one key a reveal names.
fn first_next(f: &Fixture) -> Result<&[[u8; 32]], Error> {
    Ok(f.next.get(..1).ok_or("F1 commits to two next keys")?)
}

/// F1's inception preimage: the preimage `f1` signs.
fn base(f: &Fixture) -> Result<EventPreimage, Error> {
    inception(
        &f.ring,
        &f.roots,
        1,
        &[0],
        f.active,
        fixes(&f.ring, &f.next, 1)?,
    )
}

/// F1's inception edited by `edit`, signed by the root its field 9
/// installs.
fn edited(f: &Fixture, edit: impl FnOnce(&mut EventPreimage)) -> Result<Vec<u8>, Error> {
    let mut preimage = base(f)?;
    edit(&mut preimage);
    sign_inception(&f.ring, &preimage)
}

/// F1's inception with its wire bytes patched after encoding.
fn patched(
    f: &Fixture,
    patch: impl FnOnce(&mut Wire) -> Result<(), Error>,
) -> Result<Vec<u8>, Error> {
    let preimage = base(f)?;
    let mut wire = Wire::of(&preimage);
    patch(&mut wire)?;
    sign_inception_wire(&f.ring, &preimage, &wire)
}

/// An inception over `key_state`, naming `signers`: field 9 is the
/// snapshot's root and field 13 the composite keys of every signing entry
/// the snapshot lists `Current` (§9.7.4.2 **Installation**).
fn over(
    ring: &Ring,
    key_state: KeyStateSnapshot,
    signers: &[u8],
    continuation: Continuation,
) -> Result<EventPreimage, Error> {
    Ok(EventPreimage::inception(InceptionFields {
        root_group: root_group(signers),
        installed_keys: ring.installed_by(None, &key_state)?,
        key_state,
        continuation,
    }))
}

/// F1's inception whose snapshot `edit` changes, with fields 9 and 13
/// rebuilt from the edited snapshot.
fn snapshot_edit(f: &Fixture, edit: impl FnOnce(&mut KeyStateSnapshot)) -> Result<Vec<u8>, Error> {
    let mut snapshot = f.base.snapshot.clone();
    edit(&mut snapshot);
    sign_inception(
        &f.ring,
        &over(&f.ring, snapshot, &[0], fixes(&f.ring, &f.next, 1)?)?,
    )
}

/// The commitment construction over the composite key of `key_id`, the
/// commitment R3's freshness rule computes for an installed key
/// (§9.7.4.2 **Commitment freshness**).
fn commitment_to(ring: &Ring, key_id: &[u8; 32]) -> Result<[u8; 32], Error> {
    Ok(sha256(&[
        PREROTATION_SEPARATOR,
        ring.get(key_id)?.composite_key()?.as_bytes(),
    ]))
}

/// The commitments F1's inception fixes, one per next-set member.
fn f1_commitments(f: &Fixture) -> Result<Vec<[u8; 32]>, Error> {
    f.next
        .iter()
        .map(|key_id| f.ring.get(key_id)?.commitment())
        .collect()
}

/// A commitment list over `commitments`, each a `Passkey` SLH-DSA entry.
fn committing(commitments: &[[u8; 32]], next_threshold: u32) -> Continuation {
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

/// A count-prefixed list of `count` distinct `width`-byte items.
fn list(count: u32, width: usize) -> Result<Vec<u8>, Error> {
    let mut out = count.to_be_bytes().to_vec();
    for item in 0..count {
        let mut bytes = vec![0x05; width];
        let first = bytes.first_mut().ok_or("empty item")?;
        *first = u8::try_from(item)?;
        out.extend_from_slice(&bytes);
    }
    Ok(out)
}

/// A `KeyState` at position 1 on F1, signed by F1's root.
fn later_event(f: &mut Fixture) -> Result<Vec<u8>, Error> {
    let active = f.ring.composite("pr3-later-active")?;
    let preimage = key_state_on(&f.ring, &f.base, rotated(&f.base.snapshot, active))?;
    sign_on(&f.ring, &f.base, &preimage)
}

/// Rows on the root group's indices and on distinctness in fields 9 and 12.
fn signer_rows(f: &mut Fixture) -> Result<Vec<Row>, Error> {
    let root = root(f)?;
    let b = f.ring.composite("pr3-root-b")?;
    let c = f.ring.composite("pr3-root-c")?;
    let two_of_three = inception(
        &f.ring,
        &[root, b, c],
        2,
        &[0],
        f.active,
        fixes(&f.ring, &f.next, 2)?,
    )?;
    let Continuation::FixesCommitment(commitment) = fixes(&f.ring, &f.next, 1)? else {
        return Err("F1 fixes a commitment".into());
    };
    let first = *commitment.commitments.first().ok_or("no commitment")?;
    let with_extra = |extra: CommitmentEntry| {
        let mut doubled = commitment.clone();
        doubled.commitments.push(extra);
        edited(f, |p| {
            p.continuation = Some(Continuation::FixesCommitment(doubled));
        })
    };
    let root_role = SignerGroupRole::Root;
    Ok(vec![
        row(
            "A1",
            sign_inception(&f.ring, &two_of_three)?,
            Expect::Content(ContentDefect::IndexCountBelowThreshold {
                role: root_role,
                named: 1,
                threshold: 2,
            }),
        ),
        row(
            "A2",
            edited(f, |p| p.signer_groups = vec![root_group(&[0, 0])])?,
            Expect::Content(ContentDefect::RepeatedIndex {
                role: root_role,
                index: 0,
            }),
        ),
        row(
            "A3",
            edited(f, |p| p.signer_groups = vec![root_group(&[0, 5])])?,
            Expect::Content(ContentDefect::IndexOutOfRange {
                role: root_role,
                index: 5,
            }),
        ),
        row(
            "A4a",
            edited(f, |p| {
                p.installed_root_set = Some(InstalledRootSet {
                    members: vec![root, root],
                    threshold: 1,
                });
            })?,
            Expect::Content(ContentDefect::NotDistinct {
                list: DistinctList::RootSet,
            }),
        ),
        row(
            "A4b",
            with_extra(CommitmentEntry {
                custody_type: CustodyType::Hsm,
                ..first
            })?,
            Expect::Content(ContentDefect::NotDistinct {
                list: DistinctList::Commitments,
            }),
        ),
        row(
            "A4c",
            with_extra(first)?,
            Expect::Content(ContentDefect::NotDistinct {
                list: DistinctList::Commitments,
            }),
        ),
    ])
}

/// Rows on the thresholds and the continuation, fields 9 and 12, and on
/// commitment freshness at position zero.
fn threshold_rows(f: &mut Fixture) -> Result<Vec<Row>, Error> {
    let root = root(f)?;
    let b = f.ring.composite("pr3-root-b")?;
    let two_of_two = inception(
        &f.ring,
        &[root, b],
        2,
        &[0, 1],
        f.active,
        fixes(&f.ring, first_next(f)?, 1)?,
    )?;
    let active_commitment = committing(&[commitment_to(&f.ring, &f.active)?], 1);
    let one_next = fixes(&f.ring, first_next(f)?, 2)?;
    Ok(vec![
        row(
            "A9a",
            edited(f, |p| {
                p.installed_root_set = Some(InstalledRootSet {
                    members: vec![root],
                    threshold: 2,
                });
            })?,
            Expect::Content(ContentDefect::ThresholdOutOfRange {
                field: ThresholdField::Root,
                threshold: 2,
                size: 1,
            }),
        ),
        row(
            "A9b",
            edited(f, |p| p.continuation = Some(one_next))?,
            Expect::Content(ContentDefect::ThresholdOutOfRange {
                field: ThresholdField::Next,
                threshold: 2,
                size: 1,
            }),
        ),
        row(
            "A20",
            sign_inception(&f.ring, &two_of_two)?,
            Expect::Content(ContentDefect::NextThresholdBelowRoot {
                next_threshold: 1,
                root_threshold: 2,
            }),
        ),
        // The inception commits to its own `#active` key's composite key.
        row(
            "A28a",
            edited(f, |p| p.continuation = Some(active_commitment))?,
            Expect::Content(ContentDefect::InstalledKeyCommitted { key_id: f.active }),
        ),
        row(
            "A31-abandons",
            edited(f, |p| p.continuation = Some(Continuation::Abandons))?,
            Expect::Content(ContentDefect::InceptionFixesNoCommitment),
        ),
        row(
            "A31-none",
            edited(f, |p| p.continuation = None)?,
            Expect::Content(ContentDefect::InceptionFixesNoCommitment),
        ),
    ])
}

/// A mismatch row: its name, the root group's indices, and the members and
/// threshold field 9 carries.
type MismatchCase = (&'static str, &'static [u8], Vec<[u8; 32]>, u32);

/// Criterion 7 at position zero: field 9 differs from the snapshot's root
/// in members, in member order, and in threshold. Every member field 9
/// names is a key the snapshot installs, so the root group's index check
/// passes and the comparison with the snapshot is the first to fail.
fn mismatch_rows(f: &mut Fixture) -> Result<Vec<Row>, Error> {
    let root = root(f)?;
    let b = f.ring.composite("pr3-root-b")?;
    let mut rows = Vec::new();
    let cases: [MismatchCase; 3] = [
        ("A38-members", &[0], vec![b], 1),
        ("A38-order", &[0, 1], vec![b, root], 1),
        ("A38-threshold", &[0, 1], vec![root, b], 2),
    ];
    for (name, signers, members, threshold) in cases {
        let mut preimage = inception(
            &f.ring,
            &[root, b],
            1,
            signers,
            f.active,
            fixes(&f.ring, &f.next, 1)?,
        )?;
        preimage.installed_root_set = Some(InstalledRootSet { members, threshold });
        rows.push(row(
            name,
            sign_inception(&f.ring, &preimage)?,
            Expect::Content(ContentDefect::InstalledRootMismatch),
        ));
    }
    Ok(rows)
}

/// Rows on the snapshot's size and service role, field 10.
fn snapshot_rows(f: &mut Fixture) -> Result<Vec<Row>, Error> {
    let root = root(f)?;
    let active = f.active;
    let mut roots = vec![root];
    for n in 0..9 {
        roots.push(f.ring.composite(&format!("pr3-root-{n:02}"))?);
    }
    let mut keys: Vec<_> = roots.iter().map(|key_id| root_member(*key_id)).collect();
    keys.push(current(active, EntryRole::Active));
    let mut too_large = over(
        &f.ring,
        snapshot(keys, 1),
        &[0],
        fixes(&f.ring, &f.next, 1)?,
    )?;
    too_large.installed_root_set = Some(InstalledRootSet {
        members: vec![root],
        threshold: 1,
    });
    Ok(vec![
        row(
            "A7",
            sign_inception(&f.ring, &too_large)?,
            Expect::Content(ContentDefect::RootSetTooLarge { size: 10 }),
        ),
        row(
            "A15",
            snapshot_edit(f, |s| {
                s.keys.push(current(active, EntryRole::Active));
            })?,
            Expect::Content(ContentDefect::KeyListedTwice { key_id: active }),
        ),
        row(
            "A21",
            snapshot_edit(f, |s| s.keys = vec![root_member(root)])?,
            Expect::Content(ContentDefect::ServiceRoleUnresolved),
        ),
    ])
}

/// Rows on the snapshot's key list and roles, field 10, and on field 13.
fn snapshot_key_rows(f: &mut Fixture) -> Result<Vec<Row>, Error> {
    let root = root(f)?;
    let new_active = f.ring.composite("pr3-active-2")?;
    let host_key = f.ring.composite("pr3-host")?;
    let mut host_committed = f1_commitments(f)?;
    host_committed.push(commitment_to(&f.ring, &host_key)?);
    let mut host_snapshot = f.base.snapshot.clone();
    host_snapshot.keys.push(host(
        host_key,
        sha256(&[b"pr3-host-wrap"]),
        KeyCondition::Current,
    ));
    let host_unit = sign_inception(
        &f.ring,
        &over(&f.ring, host_snapshot, &[0], committing(&host_committed, 1))?,
    )?;
    let mut wrong_key = base(f)?;
    wrong_key.installed_keys = f
        .ring
        .installs(&[root, new_active])?
        .iter()
        .map(InstalledKey::from)
        .collect();
    let mut short_keys = base(f)?;
    short_keys.installed_keys.truncate(1);
    Ok(vec![
        row(
            "A26",
            snapshot_edit(f, |s| {
                s.keys.push(current(new_active, EntryRole::Active));
            })?,
            Expect::Content(ContentDefect::TwoCurrentActive),
        ),
        // A host key the inception installs has a commitment the same
        // inception fixes (§9.7.4.2 **Commitment freshness**, "in any role").
        row(
            "inception-host-key-is-own-next-set-member",
            host_unit,
            Expect::Content(ContentDefect::InstalledKeyCommitted { key_id: host_key }),
        ),
        row(
            "A29",
            snapshot_edit(f, |s| s.delegator = Identifier::from_bytes([0x11; 32]))?,
            Expect::Content(ContentDefect::NonzeroDelegator),
        ),
        row(
            "A39",
            sign_inception(&f.ring, &wrong_key)?,
            Expect::Content(ContentDefect::InvalidInstalledKey {
                key_id: f.active,
                error: VerifiedSigningKeyError::KeyIdMismatch,
            }),
        ),
        row(
            "A39-count",
            sign_inception(&f.ring, &short_keys)?,
            Expect::Content(ContentDefect::InstalledKeyCount {
                entries: 2,
                keys: 1,
            }),
        ),
        row(
            "A46",
            snapshot_edit(f, |s| {
                s.keys.push(entry(
                    new_active,
                    EntryRole::Active,
                    KeyCondition::Superseded,
                ));
            })?,
            Expect::Content(ContentDefect::KeyNotCurrentNorDropped { key_id: new_active }),
        ),
        row(
            "A47",
            snapshot_edit(f, |s| s.service_key_role = KeyRole::RootMember)?,
            Expect::Content(ContentDefect::ServiceRoleNotActive {
                role: KeyRole::RootMember,
            }),
        ),
    ])
}

/// Rows whose key or commitment entry carries an algorithm outside its
/// role (§9.7.4.2 "Key algorithm").
fn algorithm_rows(f: &mut Fixture) -> Result<Vec<Row>, Error> {
    let active = f.active;
    let Continuation::FixesCommitment(mut commitment) = fixes(&f.ring, &f.next, 1)? else {
        return Err("F1 fixes a commitment".into());
    };
    for listed in &mut commitment.commitments {
        listed.key_algorithm = KeyAlgorithm::MlDsa87EcdsaP384Sha512;
    }
    Ok(vec![
        row(
            "active-key-algorithm-outside-role",
            snapshot_edit(f, |s| {
                for listed in &mut s.keys {
                    if listed.key_id == active {
                        listed.key_algorithm = KeyAlgorithm::SlhDsaSha2_192s;
                    }
                }
            })?,
            Expect::Content(ContentDefect::AlgorithmOutsideRole {
                role: AlgorithmRole::Key(KeyRole::Active),
                algorithm: KeyAlgorithm::SlhDsaSha2_192s,
            }),
        ),
        row(
            "next-set-algorithm-outside-role",
            edited(f, |p| {
                p.continuation = Some(Continuation::FixesCommitment(commitment));
            })?,
            Expect::Content(ContentDefect::AlgorithmOutsideRole {
                role: AlgorithmRole::NextSet,
                algorithm: KeyAlgorithm::MlDsa87EcdsaP384Sha512,
            }),
        ),
    ])
}

/// Rows whose key-entry or service-role discriminator no decoder accepts.
/// Entry 1 is F1's `#active` entry, after the 44-byte root entry.
fn decode_rows(f: &mut Fixture) -> Result<Vec<Row>, Error> {
    let mut rows = Vec::new();
    let body: [(&'static str, usize, DidDiscriminatorField); 4] = [
        ("A17", ENTRY_ALGORITHM, DidDiscriminatorField::KeyAlgorithm),
        ("A19b", ENTRY_CUSTODY, DidDiscriminatorField::CustodyType),
        ("A19c", ENTRY_ROLE, DidDiscriminatorField::Role),
        ("A19d", ENTRY_CONDITION, DidDiscriminatorField::Condition),
    ];
    for (name, at, field) in body {
        let unit = patched(f, |wire| {
            Wire::set(&mut wire.snapshot, entry_at(1, at), UNKNOWN_BYTE)
        })?;
        rows.push(row(name, unit, Expect::UnknownDid(field)));
    }
    let service = service_role_at(&f.base.snapshot);
    rows.push(row(
        "A19e",
        patched(f, |wire| {
            Wire::set(&mut wire.snapshot, service, UNKNOWN_BYTE)
        })?,
        Expect::UnknownDid(DidDiscriminatorField::ServiceKeyRole),
    ));
    Ok(rows)
}

/// Rows whose continuation discriminator or list count no decoder accepts:
/// field 9 over `MAX_ROOT_SET_SIZE` (9) and field 12 over
/// `MAX_NEXT_SET_SIZE` (5).
fn count_rows(f: &mut Fixture) -> Result<Vec<Row>, Error> {
    Ok(vec![
        row(
            "A19f",
            patched(f, |wire| Wire::set(&mut wire.continuation, 0, 0x02))?,
            Expect::Content(ContentDefect::Body(BodyError::UnknownContinuation {
                value: 0x02,
            })),
        ),
        row(
            "A5",
            patched(f, |wire| {
                let mut installed = list(10, 32)?;
                installed.extend_from_slice(&1_u32.to_be_bytes());
                wire.installed = installed;
                Ok(())
            })?,
            Expect::Content(ContentDefect::Body(BodyError::CountOverMax {
                list: BodyList::InstalledRootSet,
                count: 10,
                max: 9,
            })),
        ),
        row(
            "A6a",
            patched(f, |wire| {
                let mut continuation = vec![0x01];
                continuation.extend(list(6, 34)?);
                continuation.extend_from_slice(&1_u32.to_be_bytes());
                wire.continuation = continuation;
                Ok(())
            })?,
            Expect::Content(ContentDefect::Body(BodyError::CountOverMax {
                list: BodyList::Commitments,
                count: 6,
                max: 5,
            })),
        ),
    ])
}

/// Rows whose field 7 fails step 4's algorithm-list checks, which step 3's
/// second half applies at position zero.
fn algorithm_list_rows(f: &mut Fixture) -> Result<Vec<Row>, Error> {
    let root_role = SignerGroupRole::Root;
    Ok(vec![
        row(
            "A18a-short",
            patched(f, |wire| {
                wire.algorithms = 0_u32.to_be_bytes().to_vec();
                Ok(())
            })?,
            Expect::Header(HeaderError::AlgorithmListLength(AlgorithmListLength {
                role: root_role,
                indices: 1,
                algorithms: 0,
            })),
        ),
        row(
            "A18a-long",
            patched(f, |wire| {
                wire.algorithms = vec![0, 0, 0, 2, 0x01, 0x01];
                Ok(())
            })?,
            Expect::Header(HeaderError::AlgorithmListLength(AlgorithmListLength {
                role: root_role,
                indices: 1,
                algorithms: 2,
            })),
        ),
        row(
            "A18b",
            patched(f, |wire| Wire::set(&mut wire.algorithms, 4, UNKNOWN_BYTE))?,
            Expect::Header(HeaderError::UnknownDiscriminator {
                field: HeaderDiscriminator::SignatureAlgorithm,
                value: UNKNOWN_BYTE,
            }),
        ),
        row(
            "A18c",
            edited(f, |p| {
                p.signer_groups = vec![SignerGroup {
                    indices: vec![0],
                    algorithms: vec![SigningAlgorithm::SlhDsaSha2_192s],
                }];
            })?,
            Expect::Header(HeaderError::AlgorithmNotAdmitted(AlgorithmNotAdmitted {
                role: root_role,
                position: 0,
                algorithm: SigningAlgorithm::SlhDsaSha2_192s,
            })),
        ),
    ])
}

/// Rows the header or the zero check refuses.
fn header_rows(f: &mut Fixture) -> Result<Vec<Row>, Error> {
    let later = later_event(f)?;
    let too_long = edited(f, |p| {
        p.seals = (0..8_000_u32)
            .map(|n| sha256(&[b"pr3-seal", &n.to_be_bytes()]))
            .collect();
    })?;
    let encoded_len = u64::try_from(signed_of(&too_long)?.len() + COMPOSITE_SIGNATURE_LEN)?;
    Ok(vec![
        row(
            "A19a",
            patched(f, |wire| Wire::set(&mut wire.head, STANDING_ROOT_AT, 0x03))?,
            Expect::Header(HeaderError::UnknownDiscriminator {
                field: HeaderDiscriminator::StandingRoot,
                value: 0x03,
            }),
        ),
        row(
            "A19",
            patched(f, |wire| Wire::set(&mut wire.head, KIND_AT, 0x05))?,
            Expect::ZeroCheck(InceptionHeaderDefect::NotInception { value: 0x05 }),
        ),
        row(
            "A41a",
            edited(f, |p| p.identifier = Identifier::from_bytes([0x01; 32]))?,
            Expect::ZeroCheck(InceptionHeaderDefect::NonzeroIdentifier),
        ),
        row(
            "A41b",
            edited(f, |p| p.sequence = 1)?,
            Expect::ZeroCheck(InceptionHeaderDefect::NonzeroSequence),
        ),
        row(
            "A41c",
            edited(f, |p| p.predecessor_digest = [0x01; 32])?,
            Expect::ZeroCheck(InceptionHeaderDefect::NonzeroPredecessor),
        ),
        row(
            "A41d",
            later,
            Expect::ZeroCheck(InceptionHeaderDefect::NotInception { value: 0x02 }),
        ),
        row(
            "A8",
            too_long,
            Expect::Header(HeaderError::EventTooLong { encoded_len }),
        ),
    ])
}

/// Rows holding a field an inception carries as its sentinel.
fn sentinel_rows(f: &mut Fixture) -> Result<Vec<Row>, Error> {
    let revealed = f.ring.reveals(first_next(f)?)?;
    let mut rows = vec![row(
        "A48-Inception-8",
        edited(f, |p| p.revealed_keys = revealed)?,
        Expect::Content(ContentDefect::SentinelHeld { field: 8 }),
    )];
    let sentinels: [SentinelCase; 2] = [
        ("A48-Inception-5", 5, |p| {
            p.standing_root = Some(StandingRootDeclaration::CoSigns);
        }),
        ("A48-Inception-11", 11, |p| p.seals = vec![[0x22; 32]]),
    ];
    for (name, field, edit) in sentinels {
        rows.push(row(
            name,
            edited(f, edit)?,
            Expect::Content(ContentDefect::SentinelHeld { field }),
        ));
    }
    Ok(rows)
}

#[test]
fn every_inception_defect_makes_the_identifier_invalid() -> TestResult {
    let mut f = f1()?;
    let builders: [Builder; 11] = [
        signer_rows,
        sentinel_rows,
        threshold_rows,
        mismatch_rows,
        snapshot_rows,
        snapshot_key_rows,
        algorithm_rows,
        decode_rows,
        count_rows,
        algorithm_list_rows,
        header_rows,
    ];
    for build in builders {
        for row in build(&mut f)? {
            check(&row)?;
        }
    }
    Ok(())
}

/// A41d: a later event's bytes served at position zero derive no
/// identifier through `inception_identifier`, and R3 reads its field 1.
#[test]
fn a_later_event_derives_no_inception_identifier() -> TestResult {
    let mut f = f1()?;
    let unit = later_event(&mut f)?;
    let fields = signed_of(&unit)?
        .strip_prefix(SEPARATOR)
        .ok_or("no separator")?;
    let decoded = decode_preimage(fields)?;
    assert_eq!(decoded.inception_identifier(), None);
    Ok(())
}

/// Every unit served for position zero of F1's identifier is discarded:
/// the verdict is `NoInception` with each discard.
fn no_inception(f: &Fixture, units: &[&[u8]]) -> Result<Vec<Discarded>, Error> {
    let EntryValidation { verdict, discarded } = validate_entry(&f.base.identifier, units);
    if verdict == EntryVerdict::NoInception {
        Ok(discarded)
    } else {
        Err(format!("expected NoInception, got {verdict:?}").into())
    }
}

fn inception_unit(f: &Fixture) -> Result<Vec<u8>, Error> {
    Ok(f.base.units.first().ok_or("no F1 unit")?.clone())
}

/// What one discard of the first served unit carries.
struct Single {
    stage: CheckStep,
    class: FailureClass,
    /// The position the unit was read for; `None` where it joined no chain.
    read_for: Option<u64>,
    digest: Option<[u8; 32]>,
}

/// One discard, of the first served unit.
fn assert_single(discarded: &[Discarded], expected: &Single) -> TestResult {
    let [discard] = discarded else {
        return Err(format!("discards {discarded:?}").into());
    };
    assert_eq!(discard.served_index(), 0, "{discard:?}");
    assert_eq!(discard.read_for(), expected.read_for, "{discard:?}");
    assert_eq!(discard.stage(), expected.stage, "{discard:?}");
    assert_eq!(discard.class(), expected.class, "{discard:?}");
    assert_eq!(discard.digest(), expected.digest, "{discard:?}");
    Ok(())
}

/// C1: a flipped preimage byte recomputes to another identifier.
#[test]
fn an_inception_that_recomputes_elsewhere_is_discarded() -> TestResult {
    let f = f1()?;
    let unit = inception_unit(&f)?;
    let last = signature_field_at(&unit)? - 1;
    let flipped = flip(&unit, last)?;
    assert_single(
        &no_inception(&f, &[&flipped])?,
        &Single {
            stage: CheckStep::InceptionBinding,
            class: FailureClass::ProvesNothing,
            read_for: Some(0),
            digest: None,
        },
    )
}

/// C3 at position zero: a flipped signature byte fails 7b, with the
/// inception's digest.
#[test]
fn an_inception_whose_signature_fails_is_discarded_with_its_digest() -> TestResult {
    let f = f1()?;
    let unit = inception_unit(&f)?;
    let flipped = flip(&unit, signature_field_at(&unit)? + 10)?;
    assert_single(
        &no_inception(&f, &[&flipped])?,
        &Single {
            stage: CheckStep::VerifiedCount,
            class: FailureClass::CopyDamage,
            read_for: Some(0),
            digest: Some(f.base.head),
        },
    )
}

/// A root signature made under the `#active` key's context, not the root
/// context its key-event context names (§9.7.4.2, the indexed signature),
/// verifies against no key of the root set. Sub-check 7b reads the
/// signature field, so the inception is discarded as copy damage and the
/// identifier is not invalid.
#[test]
fn an_inception_signed_under_the_active_context_is_discarded() -> TestResult {
    let f = f1()?;
    let fields = Wire::of(&base(&f)?).fields();
    let signed = signed(&fields);
    let signature = f
        .ring
        .get(&root(&f)?)?
        .sign_under(&signed, SignatureContext::Active)?;
    let unit = unit_of(&signed, signature.as_bytes())?;
    assert_eq!(identifier_of(&signed), f.base.identifier);
    assert_single(
        &no_inception(&f, &[&unit])?,
        &Single {
            stage: CheckStep::VerifiedCount,
            class: FailureClass::CopyDamage,
            read_for: Some(0),
            digest: Some(f.base.head),
        },
    )
}

/// C5: a one-byte unit after a valid inception is discarded at step 1;
/// C5b: one byte appended inside the inception's unit is discarded at the
/// walk.
#[test]
fn bytes_no_unit_frames_are_discarded() -> TestResult {
    let f = f1()?;
    let unit = inception_unit(&f)?;
    let (chain, discarded) = valid(&f.base.identifier, &[&unit, &[0x00]])?;
    assert_eq!(chain.head_digest(), f.base.head);
    let [discard] = discarded.as_slice() else {
        return Err(format!("discards {discarded:?}").into());
    };
    assert_eq!(
        (
            discard.served_index(),
            discard.read_for(),
            discard.stage(),
            discard.class(),
            discard.digest()
        ),
        (1, None, CheckStep::Unit, FailureClass::ProvesNothing, None)
    );

    let mut appended = unit;
    appended.push(0x00);
    assert_single(
        &no_inception(&f, &[&appended])?,
        &Single {
            stage: CheckStep::Walk,
            class: FailureClass::CopyDamage,
            read_for: Some(0),
            digest: None,
        },
    )
}

/// C10: a flipped separator byte; C12: a length prefix past the unit.
#[test]
fn unframed_and_unseparated_inceptions_are_discarded() -> TestResult {
    let f = f1()?;
    let unit = inception_unit(&f)?;
    let unseparated = flip(&unit, 4)?;
    assert_single(
        &no_inception(&f, &[&unseparated])?,
        &Single {
            stage: CheckStep::Separator,
            class: FailureClass::Illegal,
            read_for: None,
            digest: None,
        },
    )?;
    match validate_inception(signed_of(&unseparated)?) {
        Err(InceptionRefusal::Discarded(discard)) => {
            assert_eq!(discard.stage(), CheckStep::Separator);
        }
        other => return Err(format!("C10: {other:?}").into()),
    }

    // A length prefix that claims every byte of the unit, so the preimage
    // it frames runs past the unit's end whatever the signature bytes hold.
    let mut unframed = unit;
    let past_end = u32::try_from(unframed.len())?;
    let prefix = unframed.first_chunk_mut::<4>().ok_or("no prefix")?;
    *prefix = past_end.to_be_bytes();
    assert_single(
        &no_inception(&f, &[&unframed])?,
        &Single {
            stage: CheckStep::Unit,
            class: FailureClass::ProvesNothing,
            read_for: None,
            digest: None,
        },
    )
}

/// R2 accepts F1's inception unsigned: the candidate is the signed
/// preimage alone, and no signature is part of it.
#[test]
fn an_inception_passes_validate_inception() -> TestResult {
    let f = f1()?;
    let unit = inception_unit(&f)?;
    let change = validate_inception(signed_of(&unit)?).map_err(|refusal| format!("{refusal:?}"))?;
    assert_eq!(change.preimage(), signed_of(&unit)?);
    assert_eq!(change.digest(), f.base.head);
    Ok(())
}

/// F1's inception padded: a `Host` entry where `host_key` names one,
/// `extra` more commitments, `devices` `Device` entries, and `seals`
/// key-event seals.
fn padded(
    f: &Fixture,
    host_key: Option<[u8; 32]>,
    extra: usize,
    devices: usize,
    seals: usize,
) -> Result<EventPreimage, Error> {
    let mut snapshot = f.base.snapshot.clone();
    if let Some(key_id) = host_key {
        snapshot.keys.push(host(
            key_id,
            sha256(&[b"pad-host-wrap"]),
            KeyCondition::Current,
        ));
    }
    for n in 0..devices {
        snapshot.keys.push(device(
            sha256(&[b"pad-device", &n.to_be_bytes()]),
            KeyCondition::Current,
        ));
    }
    let mut commitments = f1_commitments(f)?;
    commitments.extend((0..extra).map(|n| sha256(&[b"pad-commitment", &n.to_be_bytes()])));
    let mut preimage = over(&f.ring, snapshot, &[0], committing(&commitments, 1))?;
    preimage.seals = (0..seals)
        .map(|n| sha256(&[b"pad-seal", &n.to_be_bytes()]))
        .collect();
    Ok(preimage)
}

/// The encoded length of an inception whose root group names one index:
/// its signed preimage, separator included, plus one composite signature
/// (§9.18.17 `MAX_EVENT_BYTES`).
fn encoded_len(preimage: &EventPreimage) -> usize {
    SEPARATOR.len() + Wire::of(preimage).fields().len() + COMPOSITE_SIGNATURE_LEN
}

/// Criterion 8 at position zero: an inception whose encoded length is
/// exactly `MAX_EVENT_BYTES` passes step 4's length check, and one seal
/// more fails it with the encoded length. Seals are 32 bytes. A host entry
/// with its field 13 key adds 2,765 bytes, a commitment 34 and a `Device`
/// entry 44, so one choice of the three leaves a whole number of seals to
/// the bound. An inception carries field 11 as its sentinel, so the unit
/// at the bound fails step 3's second half at that sentinel instead.
#[test]
fn an_inception_at_max_event_bytes_passes_the_length_check() -> TestResult {
    let mut f = f1()?;
    let pad_host = f.ring.composite("pad-host")?;
    let mut found = None;
    'search: for host_key in [None, Some(pad_host)] {
        for extra in 0..2 {
            for devices in 0..8 {
                let len = encoded_len(&padded(&f, host_key, extra, devices, 0)?);
                if let Some(room) = MAX_EVENT_BYTES.checked_sub(len)
                    && room.is_multiple_of(32)
                {
                    found = Some((host_key, extra, devices, room / 32));
                    break 'search;
                }
            }
        }
    }
    let (host_key, extra, devices, seals) = found.ok_or("no padding aligns the seals")?;
    let at_bound = sign_inception(&f.ring, &padded(&f, host_key, extra, devices, seals)?)?;
    assert_eq!(
        signed_of(&at_bound)?.len() + COMPOSITE_SIGNATURE_LEN,
        MAX_EVENT_BYTES
    );
    let over_bound = sign_inception(&f.ring, &padded(&f, host_key, extra, devices, seals + 1)?)?;
    for (unit, expected) in [
        (
            at_bound,
            InceptionDefect::Content(ContentDefect::SentinelHeld { field: 11 }),
        ),
        (
            over_bound,
            InceptionDefect::Header(HeaderError::EventTooLong {
                encoded_len: u64::try_from(MAX_EVENT_BYTES + 32)?,
            }),
        ),
    ] {
        let served = identifier_of(signed_of(&unit)?);
        let EntryValidation { verdict, discarded } = validate_entry(&served, &[&unit]);
        assert!(discarded.is_empty(), "{discarded:?}");
        assert_eq!(
            verdict,
            EntryVerdict::InceptionInvalid {
                defect: expected.clone()
            }
        );
        assert_eq!(
            validate_inception(signed_of(&unit)?),
            Err(InceptionRefusal::Invalid(expected))
        );
    }
    Ok(())
}
