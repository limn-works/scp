//! Context misconduct attestation tests
//! (`07-trust-validation-and-capabilities.md` §7.4.2; spec 25 Vector 140).

use scp_crypto::p256::sign_prehash_rfc6979;
use scp_did::KeyCondition;

use super::*;
use crate::context::acceptance::OperatorStates;
use crate::context::chain::{ChainEntry, ChainEntryFields, RecordSig};
use crate::context::evidence::{Evidence, EvidenceCheck};
use crate::context::genesis::{OperatorSet, PairCheck};
use crate::context::submission::HeldGenesis;
use crate::context::test_fixtures::{
    SECONDARY_SCALAR, TestOperator, fixture, high_s, scalar_key, spec_bytes, two_operators,
    vector_101_genesis_hash, vector_111_signers,
};
use crate::test_kel::{TestResult, key};

/// A context of two operators at threshold 2, an equivocation both signed
/// at position 9, and a third identity that issues attestations.
struct Case {
    ops: [TestOperator; 2],
    issuer: TestOperator,
    genesis_hash: [u8; 32],
    set: OperatorSet,
}

fn case() -> TestResult<Case> {
    let ops = two_operators(0x10, 0x20)?;
    let set = OperatorSet::new(
        2,
        &[ops[0].operator(), ops[1].operator()],
        ops[0].operator(),
    )?;
    Ok(Case {
        ops,
        issuer: TestOperator::new(0x60)?,
        genesis_hash: fixture("misconduct genesis"),
        set,
    })
}

impl Case {
    /// A chain entry at position 9 over the fixture `label`, signed by both
    /// operators under their host keys at their heads.
    fn entry(&self, label: &str) -> TestResult<Vec<u8>> {
        let mut entry = ChainEntry::new(ChainEntryFields {
            genesis_hash: self.genesis_hash,
            position: 9,
            item_hash: fixture(label),
            previous_hash: fixture("misconduct previous"),
        })?;
        for op in &self.ops {
            let sig =
                RecordSig::sign_for_testing(&entry, op.operator(), &key(op.host.0), op.id.head)?;
            entry.push_signature(sig)?;
        }
        Ok(entry.encode())
    }

    fn equivocation(&self) -> TestResult<Evidence> {
        Ok(Evidence::equivocation(
            self.entry("misconduct item a")?,
            self.entry("misconduct item b")?,
            self.ops
                .iter()
                .map(|op| op.assignment(&self.genesis_hash, 0))
                .collect::<TestResult<Vec<_>>>()?,
        )?)
    }

    fn states(&self) -> TestResult<OperatorStates> {
        Ok(OperatorStates::new(vec![
            self.ops[0].state()?,
            self.ops[1].state()?,
        ])?)
    }

    /// `evidence` verified by the evidence verifier under `states`, with no
    /// first-seen record.
    fn verified(
        &self,
        evidence: &Evidence,
        states: &OperatorStates,
    ) -> TestResult<VerifiedEvidence> {
        Ok(evidence.verify(EvidenceCheck {
            genesis: &HeldGenesis::for_testing(self.genesis_hash),
            operator_set: &self.set,
            operator_states: states,
            first_seen: &FirstSeenSet::new(),
            pair: PairCheck::NotAPair,
        })?)
    }

    /// The issuer's fields naming `operator` over `evidence_hash`.
    fn fields(&self, operator: Identifier, evidence_hash: [u8; 32]) -> MisconductAttestationFields {
        MisconductAttestationFields {
            issuer: self.issuer.operator(),
            key_state_head: self.issuer.id.head,
            genesis_hash: self.genesis_hash,
            operator,
            evidence_hash,
            issued_at: 1_700_086_400,
        }
    }

    /// `fields` signed by the issuer's `#active` key.
    fn signed(
        &self,
        fields: MisconductAttestationFields,
    ) -> TestResult<ContextMisconductAttestation> {
        let signature =
            sign_prehash_rfc6979(&key(self.issuer.active), &fields.misconduct_digest())?;
        Ok(ContextMisconductAttestation::from_parts(fields, signature))
    }
}

/// The attestation's 232 bytes re-read give the same attestation, and its
/// fields sit at their §7.4.2 offsets.
#[test]
fn misconduct_attestation_round_trips() -> TestResult {
    let c = case()?;
    let attestation = c.signed(c.fields(c.ops[1].operator(), fixture("misconduct claim")))?;
    let bytes = attestation.encode();
    assert_eq!(bytes.len(), MISCONDUCT_ATTESTATION_LEN);
    assert_eq!(&bytes[..32], c.issuer.operator().as_bytes());
    assert_eq!(&bytes[32..64], &c.issuer.id.head);
    assert_eq!(&bytes[64..96], &c.genesis_hash);
    assert_eq!(&bytes[96..128], c.ops[1].operator().as_bytes());
    assert_eq!(&bytes[128..160], &fixture("misconduct claim"));
    assert_eq!(&bytes[160..168], &1_700_086_400u64.to_be_bytes());
    assert_eq!(&bytes[168..], attestation.signature());
    assert_eq!(ContextMisconductAttestation::decode(&bytes)?, attestation);
    Ok(())
}

/// A byte after the signature is refused.
#[test]
fn misconduct_attestation_rejects_trailing_bytes() -> TestResult {
    let c = case()?;
    let mut bytes = c
        .signed(c.fields(c.ops[1].operator(), fixture("misconduct claim")))?
        .encode();
    bytes.push(0);
    assert_eq!(
        ContextMisconductAttestation::decode(&bytes),
        Err(MisconductDecodeError::Length { got: 233 })
    );
    Ok(())
}

/// Every field has a fixed width, so the form has no variable field; the
/// one boundary is the total length, read at each side of 232.
#[test]
fn misconduct_attestation_length_boundary_table() -> TestResult {
    let c = case()?;
    let bytes = c
        .signed(c.fields(c.ops[1].operator(), fixture("misconduct claim")))?
        .encode();
    for (len, accepted) in [(0, false), (231, false), (232, true), (233, false)] {
        let mut input = bytes.clone();
        input.resize(len, 0);
        let read = ContextMisconductAttestation::decode(&input);
        if accepted {
            assert_eq!(read?.encode(), bytes);
        } else {
            assert_eq!(read, Err(MisconductDecodeError::Length { got: len }));
        }
    }
    Ok(())
}

/// The issuer's signature verifies under its `#active` key at its head and
/// returns the attestation's mark; another identity's state, another
/// signer, and a changed field are refused.
#[test]
fn misconduct_attestation_rejects_other_signer() -> TestResult {
    let c = case()?;
    let fields = c.fields(c.ops[1].operator(), fixture("misconduct claim"));
    let attestation = c.signed(fields)?;
    let none = FirstSeenSet::new();
    let verified = attestation.verify(&c.issuer.state()?, &none)?;
    assert_eq!(verified.attestation(), &attestation);
    assert_eq!(
        verified.first_seen_mark().map(|mark| *mark.as_bytes()),
        Some(fields.misconduct_digest())
    );
    assert_eq!(
        attestation.verify(&c.ops[0].state()?, &none),
        Err(MisconductVerifyError::Key(
            AnchoredKeyError::IdentityMismatch
        ))
    );
    let by_other = ContextMisconductAttestation::from_parts(
        fields,
        sign_prehash_rfc6979(&key(c.ops[0].active), &fields.misconduct_digest())?,
    );
    assert_eq!(
        by_other.verify(&c.issuer.state()?, &none),
        Err(MisconductVerifyError::Signature)
    );
    let moved = ContextMisconductAttestation::from_parts(
        MisconductAttestationFields {
            operator: c.ops[0].operator(),
            ..fields
        },
        *attestation.signature(),
    );
    assert_eq!(
        moved.verify(&c.issuer.state()?, &none),
        Err(MisconductVerifyError::Signature)
    );
    let off_chain = ContextMisconductAttestation::from_parts(
        MisconductAttestationFields {
            key_state_head: fixture("misconduct off-chain head"),
            ..fields
        },
        *attestation.signature(),
    );
    assert_eq!(
        off_chain.verify(&c.issuer.state()?, &none),
        Err(MisconductVerifyError::Key(AnchoredKeyError::HeadNotOnChain))
    );
    Ok(())
}

/// The high-S twin of a valid signature is refused.
#[test]
fn misconduct_attestation_rejects_high_s() -> TestResult {
    let c = case()?;
    let attestation = c.signed(c.fields(c.ops[1].operator(), fixture("misconduct claim")))?;
    let twin = ContextMisconductAttestation::from_parts(
        *attestation.fields(),
        high_s(attestation.signature()),
    );
    assert_ne!(twin.signature(), attestation.signature());
    assert_eq!(
        twin.verify(&c.issuer.state()?, &FirstSeenSet::new()),
        Err(MisconductVerifyError::Signature)
    );
    Ok(())
}

/// After the issuer's log marks the signing `#active` key `Compromised`,
/// the attestation verifies only for a verifier that recorded its mark
/// before the mark, and earns no new mark.
#[test]
fn misconduct_attestation_under_compromised_key_needs_first_seen() -> TestResult {
    let mut c = case()?;
    let attestation = c.signed(c.fields(c.ops[1].operator(), fixture("misconduct claim")))?;
    let mut seen = FirstSeenSet::new();
    let mark = attestation
        .verify(&c.issuer.state()?, &FirstSeenSet::new())?
        .first_seen_mark()
        .ok_or("an uncompromised key earns a mark")?;
    seen.record(mark);
    c.issuer.id = c
        .issuer
        .id
        .clone()
        .rotate_dropping(0x6a, KeyCondition::Compromised)?;
    let state = c.issuer.state()?;
    assert!(matches!(
        attestation.verify(&state, &FirstSeenSet::new()),
        Err(MisconductVerifyError::CompromisedUnrecorded { .. })
    ));
    let verified = attestation.verify(&state, &seen)?;
    assert_eq!(verified.first_seen_mark(), None);
    Ok(())
}

/// Spec 25 Vector 140: the attestation's bytes, its fields, its
/// `misconduct_digest`, and its signature under reference key 2, the
/// member operator's `#active` key.
#[test]
fn misconduct_attestation_matches_vector_140() -> TestResult {
    let bytes = spec_bytes("attestation (232 bytes):")?;
    let attestation = ContextMisconductAttestation::decode(&bytes)?;
    assert_eq!(attestation.encode(), bytes);
    let [(member, _), (admin, _)] = vector_111_signers()?;
    let fields = attestation.fields();
    assert_eq!(fields.issuer, member.operator);
    assert_eq!(fields.key_state_head, member.key_state_head);
    assert_eq!(fields.genesis_hash, vector_101_genesis_hash()?);
    assert_eq!(fields.operator, admin.operator);
    // Vector 109's `evidence_hash`.
    assert_eq!(
        hex::encode(fields.evidence_hash),
        "0b0af48a1e16cfc7ce8d377b1ed6f272b73e26c9d67cd3f20501ae084379ee3f"
    );
    assert_eq!(fields.issued_at, 1_700_086_400);
    let digest = fields.misconduct_digest();
    assert_eq!(
        hex::encode(digest),
        "8b9c53010872ff8fb68c3e6af53dabd826c89676963b14de1c55cbe6a398c765"
    );
    verify_prehash_strict(
        &scalar_key(SECONDARY_SCALAR)?.public_key(),
        &digest,
        attestation.signature(),
    )?;
    Ok(())
}

/// An attestation names its operator beside the evidence it claims, and
/// is refused beside evidence of another `evidence_hash`, in that order
/// before any other check.
#[test]
fn attestation_rejects_other_claim() -> TestResult {
    let c = case()?;
    let evidence = c.equivocation()?;
    let verified = c.verified(&evidence, &c.states()?)?;
    assert_eq!(
        verified.named(),
        [c.ops[0].operator(), c.ops[1].operator()].as_slice()
    );
    let none = FirstSeenSet::new();
    let issuer = c.issuer.state()?;
    let naming = c
        .signed(c.fields(c.ops[1].operator(), *verified.evidence_hash()))?
        .verify(&issuer, &none)?;
    assert_eq!(naming.names_evidence(&verified), Ok(c.ops[1].operator()));
    let other = c
        .signed(c.fields(c.ops[1].operator(), fixture("misconduct other claim")))?
        .verify(&issuer, &none)?;
    assert_eq!(
        other.names_evidence(&verified),
        Err(NamesEvidenceError::ClaimMismatch)
    );
    let elsewhere = c
        .signed(MisconductAttestationFields {
            genesis_hash: fixture("misconduct other genesis"),
            ..c.fields(c.ops[1].operator(), *verified.evidence_hash())
        })?
        .verify(&issuer, &none)?;
    assert_eq!(
        elsewhere.names_evidence(&verified),
        Err(NamesEvidenceError::ContextMismatch)
    );
    Ok(())
}

/// An attestation naming an identity outside the operator set, or an
/// operator whose signing host key its log marks `Compromised` outside
/// the verifier's first-seen record, names no one; the other operator,
/// whose signatures attribute, is named.
#[test]
fn attestation_rejects_unnamed_operator() -> TestResult {
    let mut c = case()?;
    let evidence = c.equivocation()?;
    let none = FirstSeenSet::new();
    let issuer = c.issuer.state()?;
    let host = c.ops[0].host.0;
    c.ops[0].id = c.ops[0]
        .id
        .clone()
        .drop_host(host, KeyCondition::Compromised)?;
    let verified = c.verified(&evidence, &c.states()?)?;
    assert_eq!(verified.named(), [c.ops[1].operator()].as_slice());
    for unnamed in [c.ops[0].operator(), c.issuer.operator()] {
        let attestation = c
            .signed(c.fields(unnamed, *verified.evidence_hash()))?
            .verify(&issuer, &none)?;
        assert_eq!(
            attestation.names_evidence(&verified),
            Err(NamesEvidenceError::OperatorNotNamed)
        );
    }
    let named = c
        .signed(c.fields(c.ops[1].operator(), *verified.evidence_hash()))?
        .verify(&issuer, &none)?;
    assert_eq!(named.names_evidence(&verified), Ok(c.ops[1].operator()));
    Ok(())
}

/// The module imports nothing from the credential-layer attestation module
/// and names no Ed25519 type, read from its own source.
#[test]
fn misconduct_module_uses_no_trust_attestation_path() {
    let source = include_str!("../misconduct.rs");
    for line in source
        .lines()
        .filter(|line| line.trim_start().starts_with("use "))
    {
        assert!(!line.contains("trust"), "{line}");
    }
    for path in ["crate::trust", "super::trust", "super::super::trust"] {
        assert!(!source.contains(path), "{path}");
    }
    assert!(!source.to_ascii_lowercase().contains("ed25519"));
    assert!(source.contains("verify_prehash_strict"));
}
