//! `verify_indexed`, `IndexedSignature::read`, step 4's algorithm-list
//! checks, the `MAX_EVENT_BYTES` bound and the host-key fingerprint
//! (`09-security-model.md` §9.7.4.2, the indexed signature and the check
//! order; §9.5, the composite and recovery signatures; §9.18.17).
//!
//! Every key is a harness key whose seed is `SHA-256(label)`, and every
//! expected length, byte string and digest is computed here.

use scp_crypto::SignatureContext;
use scp_crypto::composite::{CompositeError, MLDSA87_SIGNATURE_LEN};
use scp_crypto::key_id::SigningAlgorithm;
use scp_crypto::signature_field::ScpSignature;
use scp_crypto::slh_dsa::{SlhDsaPublicKey, SlhDsaSignature};
use scp_did::{
    CommitmentEntry, CustodyType, EntryRole, FixedCommitment, Identifier, KeyAlgorithm,
    KeyCondition,
};
use scp_kel::constants::MAX_EVENT_BYTES;
use scp_kel::{
    AlgorithmListLength, AlgorithmNotAdmitted, CheckStep, Continuation, EntryVerdict, EventDefect,
    EventPreimage, HeaderError, IndexedSignature, IndexedSignatureError, IndexedSignatureReadError,
    RootRecoveryFields, SignerGroupRole, StandingRootSigning, encode_preimage,
    host_key_fingerprint, validate_entry, verify_indexed,
};

use crate::chain_support::{
    Base, Error, Key, Wire, current, entry, f1, key_state_on, reveal_group, rollover_on,
    root_group, root_member, rotated, sha256, signed_of, snapshot, unit, unit_of,
};
use crate::fixtures::{TestResult, read_unit};

const COMPOSITE: SigningAlgorithm = SigningAlgorithm::MlDsa87EcdsaP384Sha512;
const SLH_DSA: SigningAlgorithm = SigningAlgorithm::SlhDsaSha2_192s;
/// The bytes of a composite signature field (§9.5).
const COMPOSITE_FIELD_LEN: usize = 4732;
/// The bytes of an SLH-DSA-SHA2-192s signature (§9.5).
const SLH_DSA_SIGNATURE_LEN: usize = 16_224;

/// The composite signature field an indexed signature carries, or an error
/// for an SLH-DSA signature.
fn composite_field(signature: IndexedSignature) -> Result<ScpSignature, Error> {
    match signature {
        IndexedSignature::Composite(field) => Ok(field),
        IndexedSignature::SlhDsa(_) => {
            Err("an SLH-DSA signature carries no composite field".into())
        }
    }
}

/// `signed` with the low bit of its last byte flipped: another message of
/// the same length.
fn other_message(signed: &[u8]) -> Result<Vec<u8>, Error> {
    let mut other = signed.to_vec();
    *other.last_mut().ok_or("empty message")? ^= 0x01;
    Ok(other)
}

/// The 4,732-byte field form of a raw composite signature, written by hand:
/// `BE16(len) ‖ signature ‖ zero fill` (§9.5).
fn field_of(signature: &[u8]) -> Result<Vec<u8>, Error> {
    let mut field = u16::try_from(signature.len())?.to_be_bytes().to_vec();
    field.extend_from_slice(signature);
    if field.len() > COMPOSITE_FIELD_LEN {
        return Err("the signature overruns its field".into());
    }
    field.resize(COMPOSITE_FIELD_LEN, 0);
    Ok(field)
}

/// An inception root key over F1's inception signs under `Root`, a next-set
/// key signs under `Recovery`, and `verify_indexed` accepts each over the
/// whole signed preimage, separator included (§9.7.4.2, the indexed
/// signature). The signature the inception unit carries for root index 0
/// reads off its signature field and verifies too.
#[test]
fn verify_indexed_accepts_a_composite_root_and_an_slh_dsa_recovery_signature() -> TestResult {
    let fixture = f1()?;
    let unit_bytes = fixture.base.units.first().ok_or("no inception unit")?;
    let signed = signed_of(unit_bytes)?;
    let root = fixture.ring.get(fixture.roots.first().ok_or("no root")?)?;
    let next = fixture
        .ring
        .get(fixture.next.first().ok_or("no next key")?)?;

    let composite = root.sign_under(signed, SignatureContext::Root)?;
    assert_eq!(composite.algorithm(), COMPOSITE);
    verify_indexed(&root.public, signed, COMPOSITE, &composite)?;

    let recovery = next.sign_under(signed, SignatureContext::Recovery)?;
    assert_eq!(recovery.algorithm(), SLH_DSA);
    assert_eq!(recovery.as_bytes().len(), SLH_DSA_SIGNATURE_LEN);
    verify_indexed(&next.public, signed, SLH_DSA, &recovery)?;

    let field = unit_bytes
        .get(4 + signed.len()..)
        .ok_or("unit shorter than its signed preimage")?;
    let (carried, consumed) = IndexedSignature::read(COMPOSITE, field)?;
    assert_eq!(consumed, field.len());
    verify_indexed(&root.public, signed, COMPOSITE, &carried)?;
    Ok(())
}

/// A composite signature verifies only when both of its parts verify
/// (§9.5). The test splices the ML-DSA-87 part of a signature over one
/// message onto the ECDSA DER of a signature over another, by the same key:
/// over the first message the ECDSA part is wrong, and over the second the
/// ML-DSA part is wrong.
#[test]
fn a_composite_signature_with_either_part_wrong_is_refused() -> TestResult {
    let fixture = f1()?;
    let signed = signed_of(fixture.base.units.first().ok_or("no inception unit")?)?;
    let other = other_message(signed)?;
    let root = fixture.ring.get(fixture.roots.first().ok_or("no root")?)?;
    let first = composite_field(root.sign(signed)?)?;
    let second = composite_field(root.sign(&other)?)?;

    let mldsa = first
        .signature()
        .get(..MLDSA87_SIGNATURE_LEN)
        .ok_or("signature shorter than its ML-DSA-87 part")?;
    let der = second
        .signature()
        .get(MLDSA87_SIGNATURE_LEN..)
        .ok_or("signature shorter than its ML-DSA-87 part")?;
    let spliced = ScpSignature::decode(&field_of(&[mldsa, der].concat())?)?;
    let spliced = IndexedSignature::Composite(spliced);

    assert_eq!(
        verify_indexed(&root.public, signed, COMPOSITE, &spliced),
        Err(IndexedSignatureError::Composite(
            CompositeError::P384Rejected
        ))
    );
    assert_eq!(
        verify_indexed(&root.public, &other, COMPOSITE, &spliced),
        Err(IndexedSignatureError::Composite(
            CompositeError::MlDsaRejected
        ))
    );
    Ok(())
}

/// A composite key's signature over the signed preimage under the `#active`
/// key's context string is no key-event signature, because a key event
/// verifies under `SCP-ROOT-SIGNATURE-V1` (§9.5).
#[test]
fn a_signature_under_another_context_does_not_verify() -> TestResult {
    let fixture = f1()?;
    let signed = signed_of(fixture.base.units.first().ok_or("no inception unit")?)?;
    let root = fixture.ring.get(fixture.roots.first().ok_or("no root")?)?;
    let active = root.sign_under(signed, SignatureContext::Active)?;
    assert_eq!(
        verify_indexed(&root.public, signed, COMPOSITE, &active),
        Err(IndexedSignatureError::Composite(
            CompositeError::MlDsaRejected
        ))
    );
    Ok(())
}

/// A composite signature checked against another key, or over another
/// signed preimage, does not verify.
#[test]
fn a_composite_signature_rejects_another_key_and_another_preimage() -> TestResult {
    let fixture = f1()?;
    let signed = signed_of(fixture.base.units.first().ok_or("no inception unit")?)?;
    let root = fixture.ring.get(fixture.roots.first().ok_or("no root")?)?;
    let active = fixture.ring.get(&fixture.active)?;
    let signature = root.sign(signed)?;
    assert_eq!(
        verify_indexed(&active.public, signed, COMPOSITE, &signature),
        Err(IndexedSignatureError::Composite(
            CompositeError::MlDsaRejected
        ))
    );
    assert_eq!(
        verify_indexed(&root.public, &other_message(signed)?, COMPOSITE, &signature),
        Err(IndexedSignatureError::Composite(
            CompositeError::MlDsaRejected
        ))
    );
    Ok(())
}

/// `verify_indexed` rejects a signature of an algorithm other than the one
/// field 7 declares before any other check, and a key of another algorithm
/// next (§9.7.4.2 field 7). Neither check reads the signature's bytes, so
/// the SLH-DSA signature here is 16,224 zero bytes.
#[test]
fn a_signature_of_another_algorithm_than_declared_is_rejected() -> TestResult {
    let fixture = f1()?;
    let signed = signed_of(fixture.base.units.first().ok_or("no inception unit")?)?;
    let root = fixture.ring.get(fixture.roots.first().ok_or("no root")?)?;
    let next = fixture
        .ring
        .get(fixture.next.first().ok_or("no next key")?)?;
    let composite = root.sign(signed)?;
    let zero_slh =
        IndexedSignature::SlhDsa(SlhDsaSignature::from_bytes(&[0; SLH_DSA_SIGNATURE_LEN]));

    assert_eq!(
        verify_indexed(&root.public, signed, COMPOSITE, &zero_slh),
        Err(IndexedSignatureError::AlgorithmMismatch {
            declared: COMPOSITE,
            carried: SLH_DSA,
        })
    );
    assert_eq!(
        verify_indexed(&root.public, signed, SLH_DSA, &composite),
        Err(IndexedSignatureError::AlgorithmMismatch {
            declared: SLH_DSA,
            carried: COMPOSITE,
        })
    );
    assert_eq!(
        verify_indexed(&next.public, signed, COMPOSITE, &composite),
        Err(IndexedSignatureError::KeyAlgorithmMismatch {
            declared: COMPOSITE,
            key: SLH_DSA,
        })
    );
    assert_eq!(
        verify_indexed(&root.public, signed, SLH_DSA, &zero_slh),
        Err(IndexedSignatureError::KeyAlgorithmMismatch {
            declared: SLH_DSA,
            key: COMPOSITE,
        })
    );
    Ok(())
}

/// A read takes exactly one indexed signature off the front of a field, by
/// the algorithm declared for it: 4,732 bytes for a composite field and
/// 16,224 for an SLH-DSA signature (§9.10.12, the signature-field walk).
#[test]
fn reads_take_one_signature_and_leave_the_rest() -> TestResult {
    let fixture = f1()?;
    let signed = signed_of(fixture.base.units.first().ok_or("no inception unit")?)?;
    let root = fixture.ring.get(fixture.roots.first().ok_or("no root")?)?;
    let composite = root.sign(signed)?;
    let slh_bytes = [0xA5; SLH_DSA_SIGNATURE_LEN];
    let field = [composite.as_bytes(), slh_bytes.as_slice()].concat();
    assert_eq!(field.len(), COMPOSITE_FIELD_LEN + SLH_DSA_SIGNATURE_LEN);

    let (first, consumed) = IndexedSignature::read(COMPOSITE, &field)?;
    assert_eq!(consumed, COMPOSITE_FIELD_LEN);
    assert_eq!(first, composite);
    let rest = field.get(consumed..).ok_or("short field")?;
    let (second, consumed) = IndexedSignature::read(SLH_DSA, rest)?;
    assert_eq!(consumed, SLH_DSA_SIGNATURE_LEN);
    assert_eq!(second.algorithm(), SLH_DSA);
    assert_eq!(second.as_bytes(), slh_bytes.as_slice());
    Ok(())
}

/// A field one byte shorter than the declared algorithm's signature is
/// `Truncated`, for each algorithm.
#[test]
fn reads_reject_a_part_running_past_the_field() {
    let composite_short = [0; COMPOSITE_FIELD_LEN - 1];
    assert_eq!(
        IndexedSignature::read(COMPOSITE, &composite_short),
        Err(IndexedSignatureReadError::Truncated {
            algorithm: COMPOSITE,
            remaining: COMPOSITE_FIELD_LEN - 1,
        })
    );
    let slh_short = [0; SLH_DSA_SIGNATURE_LEN - 1];
    assert_eq!(
        IndexedSignature::read(SLH_DSA, &slh_short),
        Err(IndexedSignatureReadError::Truncated {
            algorithm: SLH_DSA,
            remaining: SLH_DSA_SIGNATURE_LEN - 1,
        })
    );
    // A whole composite field is too short for an SLH-DSA signature.
    assert_eq!(
        IndexedSignature::read(SLH_DSA, &[0; COMPOSITE_FIELD_LEN]),
        Err(IndexedSignatureReadError::Truncated {
            algorithm: SLH_DSA,
            remaining: COMPOSITE_FIELD_LEN,
        })
    );
}

/// Validates `base`'s units then `unit`, and returns the defect of the one
/// unit discarded, after asserting that the inception stands, that the
/// discarded unit is `unit`, and that step 4 found it.
fn header_defect(base: &Base, unit: &[u8]) -> Result<EventDefect, Error> {
    let validation = validate_entry(&base.identifier, &base.with(unit));
    assert!(
        matches!(validation.verdict, EntryVerdict::Valid { .. }),
        "{:?}",
        validation.verdict
    );
    let [discarded] = validation.discarded.as_slice() else {
        return Err(format!("{:?}", validation.discarded).into());
    };
    assert_eq!(discarded.served_index(), base.units.len());
    assert_eq!(discarded.stage(), CheckStep::Header);
    Ok(discarded.defect().clone())
}

/// Past the inception, a root group naming SLH-DSA and a reveal group naming
/// the composite are each discarded at step 4, because a root group admits
/// only `MlDsa87EcdsaP384Sha512` and the reveal group only
/// `SlhDsaSha2_192s` (§9.7.4.2 R3, the check order's step 4). Step 4 fails
/// before step 5 reads the signature field, so each unit's signature slots
/// hold zero bytes at the lengths the patched field 7 declares.
#[test]
fn a_group_naming_an_algorithm_it_does_not_admit_is_discarded_at_the_header() -> TestResult {
    let mut fixture = f1()?;
    let active = fixture.ring.composite("sig-header-active")?;
    let key_state = key_state_on(
        &fixture.ring,
        &fixture.base,
        rotated(&fixture.base.snapshot, active),
    )?;
    // Field 7 of a KeyState: BE32(1) then the root group's one algorithm.
    let mut wire = Wire::of(&key_state);
    Wire::set(&mut wire.algorithms, 4, SLH_DSA.to_byte())?;
    let root_slh = unit(&wire.fields(), &[(SLH_DSA, None)])?;
    assert_eq!(
        header_defect(&fixture.base, &root_slh)?,
        EventDefect::Header(HeaderError::AlgorithmNotAdmitted(AlgorithmNotAdmitted {
            role: SignerGroupRole::Root,
            position: 0,
            algorithm: SLH_DSA,
        }))
    );

    let next = *fixture.next.first().ok_or("no next key")?;
    let rollover = rollover_on(
        &fixture.ring,
        &fixture.base,
        &[0],
        &[next],
        Continuation::Abandons,
    )?;
    // Field 7 of a CommitmentRollover: BE32(1) and the reveal group's
    // algorithm, then BE32(1) and the standing-root group's.
    let mut wire = Wire::of(&rollover);
    Wire::set(&mut wire.algorithms, 4, COMPOSITE.to_byte())?;
    let reveal_composite = unit(&wire.fields(), &[(COMPOSITE, None), (COMPOSITE, None)])?;
    assert_eq!(
        header_defect(&fixture.base, &reveal_composite)?,
        EventDefect::Header(HeaderError::AlgorithmNotAdmitted(AlgorithmNotAdmitted {
            role: SignerGroupRole::Reveal,
            position: 0,
            algorithm: COMPOSITE,
        }))
    );
    Ok(())
}

/// Past the inception, a root group whose algorithm list is shorter than
/// its index list is discarded at step 4 (§9.7.4.2 R3, the check order's
/// step 4).
#[test]
fn an_algorithm_list_shorter_than_its_index_list_is_discarded_at_the_header() -> TestResult {
    let mut fixture = f1()?;
    let active = fixture.ring.composite("sig-list-active")?;
    let key_state = key_state_on(
        &fixture.ring,
        &fixture.base,
        rotated(&fixture.base.snapshot, active),
    )?;
    let mut wire = Wire::of(&key_state);
    wire.algorithms = 0u32.to_be_bytes().to_vec();
    let short_list = unit(&wire.fields(), &[(COMPOSITE, None)])?;
    assert_eq!(
        header_defect(&fixture.base, &short_list)?,
        EventDefect::Header(HeaderError::AlgorithmListLength(AlgorithmListLength {
            role: SignerGroupRole::Root,
            indices: 1,
            algorithms: 0,
        }))
    );
    Ok(())
}

/// The largest event the registered set sizes admit fits `MAX_EVENT_BYTES`
/// (§9.18.17, the `MAX_EVENT_BYTES` row): a `RootRecovery{CoSigns}` over a
/// 9-member standing root, naming 5 reveals, installing a 9-member K′ and a
/// new `#active`, and dropping the 9 standing members and the old `#active`.
/// The decoded header's encoded length is the signed preimage plus 4,732
/// bytes per composite index and 16,224 per SLH-DSA index, which is
/// 194,995 bytes, the figure §9.18.17 computes.
#[test]
fn the_largest_root_recovery_fits_max_event_bytes() -> TestResult {
    let k_prime = (0..9)
        .map(|member| Key::composite(&format!("sig-size-k-prime-{member}")))
        .collect::<Result<Vec<_>, _>>()?;
    let active = Key::composite("sig-size-active")?;
    // No test signs this event, so the revealed keys, the standing members
    // and the commitments are arbitrary bytes of their lengths.
    let revealed = (1..=5u8)
        .map(|byte| SlhDsaPublicKey::from_bytes(&[byte; 48]))
        .collect::<Result<Vec<_>, _>>()?;
    let mut keys: Vec<_> = k_prime.iter().map(|key| root_member(key.id)).collect();
    keys.push(current(active.id, EntryRole::Active));
    keys.extend((0..9u8).map(|member| {
        entry(
            [0x40 + member; 32],
            EntryRole::RootMember,
            KeyCondition::Superseded,
        )
    }));
    keys.push(entry(
        [0x50; 32],
        EntryRole::Active,
        KeyCondition::Superseded,
    ));
    let installed_keys = k_prime
        .iter()
        .chain([&active])
        .map(|key| key.composite_key().cloned())
        .collect::<Result<Vec<_>, _>>()?;
    let continuation = Continuation::FixesCommitment(FixedCommitment {
        commitments: (0..5u8)
            .map(|member| CommitmentEntry {
                commitment: [0x60 + member; 32],
                custody_type: CustodyType::Passkey,
                key_algorithm: KeyAlgorithm::SlhDsaSha2_192s,
            })
            .collect(),
        next_threshold: 5,
    });
    let all_nine: Vec<u8> = (0..9).collect();
    let preimage = EventPreimage::root_recovery(RootRecoveryFields {
        identifier: Identifier::from_bytes(sha256(&[b"sig-size-identifier"])),
        sequence: 1,
        predecessor_digest: sha256(&[b"sig-size-predecessor"]),
        standing_root_signing: StandingRootSigning::CoSigns {
            standing_root_group: root_group(&all_nine),
        },
        reveal_group: reveal_group(&[0, 1, 2, 3, 4]),
        replacement_root_group: root_group(&all_nine),
        revealed_keys: revealed,
        key_state: snapshot(keys, 9),
        continuation,
        installed_keys,
    });

    let signed = encode_preimage(&preimage)?.signed_preimage();
    // The layout §9.7.4.2 states: the separator (17); fields 1 to 5 (74);
    // fields 6 and 7, three groups each, 4 + 5, 4 + 9 and 4 + 9 bytes (35
    // each); field 8, BE32 then 5 keys of 48 (244); field 9, BE32, 9
    // key_ids and the threshold (296); field 10, the threshold, BE32, 20
    // entries of 44, the service role and the delegator (921); field 11,
    // BE32(0) (4); field 12, the tag, BE32, 5 entries of 34 and the
    // threshold (179); field 13, BE32 then 10 keys of 2,689 (26,894).
    let other_fields = 17 + 74 + 35 + 35 + 244 + 296 + 921 + 4 + 179;
    assert_eq!(other_fields, 1805);
    assert_eq!(signed.len(), other_fields + 4 + 10 * 2689);

    let composite_indices = 9 + 9;
    let slh_indices = 5;
    let signatures = composite_indices * COMPOSITE_FIELD_LEN + slh_indices * SLH_DSA_SIGNATURE_LEN;
    let unit_bytes = unit_of(&signed, &vec![0; signatures])?;
    let read = read_unit(&unit_bytes)?;
    let expected = u64::try_from(signed.len() + signatures)?;
    assert_eq!(read.header().encoded_len(), expected);
    assert_eq!(expected, 194_995);
    assert!(read.header().encoded_len() <= u64::from(MAX_EVENT_BYTES));
    Ok(())
}

/// The host-key fingerprint is the first 20 bytes of
/// `SHA-256("SCP-HOST-KEY-FINGERPRINT-V1:" ‖ operator ‖ host_key_id ‖
/// host_wrap_key_id)`, and a change to any one input changes it
/// (`05-contexts.md` §5.16.5; §9.18.2).
#[test]
fn host_key_fingerprint_is_the_truncated_separated_digest() -> TestResult {
    let operator = sha256(&[b"sig-fingerprint-operator"]);
    let host_key_id = sha256(&[b"sig-fingerprint-host-key"]);
    let wrap_key_id = sha256(&[b"sig-fingerprint-wrap-key"]);
    let digest = sha256(&[
        b"SCP-HOST-KEY-FINGERPRINT-V1:",
        &operator,
        &host_key_id,
        &wrap_key_id,
    ]);
    let fingerprint = host_key_fingerprint(&operator, &host_key_id, &wrap_key_id);
    assert_eq!(
        fingerprint.as_slice(),
        digest.get(..20).ok_or("short digest")?
    );

    let mut changed = operator;
    changed[0] ^= 0x01;
    assert_ne!(
        host_key_fingerprint(&changed, &host_key_id, &wrap_key_id),
        fingerprint
    );
    let mut changed = host_key_id;
    changed[0] ^= 0x01;
    assert_ne!(
        host_key_fingerprint(&operator, &changed, &wrap_key_id),
        fingerprint
    );
    let mut changed = wrap_key_id;
    changed[0] ^= 0x01;
    assert_ne!(
        host_key_fingerprint(&operator, &host_key_id, &changed),
        fingerprint
    );
    Ok(())
}
