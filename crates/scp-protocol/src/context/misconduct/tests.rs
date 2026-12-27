//! Context misconduct attestation tests
//! (`07-trust-validation-and-capabilities.md` §7.4.2; spec 25 Vector 140).

use scp_crypto::p256::sign_prehash_rfc6979;
use scp_did::KeyCondition;
use std::time::SystemTime;

use super::*;
use crate::context::acceptance::OperatorStates;
use crate::context::chain::{ChainEntry, ChainEntryFields, RecordSig};
use crate::context::evidence::{Evidence, EvidenceCheck};
use crate::context::genesis::{OperatorSet, PairCheck};
use crate::context::submission::HeldGenesis;
use crate::context::test_fixtures::{
    SECONDARY_SCALAR, TestOperator, fixture, high_s, scalar_key, spec_bytes,
    vector_101_genesis_hash, vector_111_signers,
};
use crate::test_kel::{TestResult, key};

/// A context of operators in ascending byte order at a threshold, an
/// equivocation at position 9, and an identity outside the operator set
/// that issues attestations.
struct Case {
    ops: Vec<TestOperator>,
    issuer: TestOperator,
    genesis_hash: [u8; 32],
    set: OperatorSet,
}

/// Two operators at threshold 2.
fn case() -> TestResult<Case> {
    case_of(&[0x10, 0x20], 2)
}

/// Operators from `seeds` at `threshold`.
fn case_of(seeds: &[u8], threshold: u32) -> TestResult<Case> {
    let mut ops = seeds
        .iter()
        .map(|seed| TestOperator::new(*seed))
        .collect::<TestResult<Vec<_>>>()?;
    ops.sort_by(|a, b| a.operator().as_bytes().cmp(b.operator().as_bytes()));
    let ids: Vec<Identifier> = ops.iter().map(TestOperator::operator).collect();
    let set = OperatorSet::new(threshold, &ids, ids[0])?;
    Ok(Case {
        ops,
        issuer: TestOperator::new(0x60)?,
        genesis_hash: fixture("misconduct genesis"),
        set,
    })
}

impl Case {
    /// A chain entry at position 9 over the fixture `label`, signed by each
    /// of `signers` under its host key at its head.
    fn entry_by(&self, label: &str, signers: &[&TestOperator]) -> TestResult<Vec<u8>> {
        let mut entry = ChainEntry::new(ChainEntryFields {
            genesis_hash: self.genesis_hash,
            position: 9,
            item_hash: fixture(label),
            previous_hash: fixture("misconduct previous"),
        })?;
        for op in signers {
            let sig =
                RecordSig::sign_for_testing(&entry, op.operator(), &key(op.host.0), op.id.head)?;
            entry.push_signature(sig)?;
        }
        Ok(entry.encode())
    }

    /// Every operator.
    fn all(&self) -> Vec<&TestOperator> {
        self.ops.iter().collect()
    }

    /// An equivocation whose two entries `a` and `b` signs, carrying the
    /// assignment of each operator among them.
    fn equivocation_by(&self, a: &[&TestOperator], b: &[&TestOperator]) -> TestResult<Evidence> {
        Ok(Evidence::equivocation(
            self.entry_by("misconduct item a", a)?,
            self.entry_by("misconduct item b", b)?,
            self.ops
                .iter()
                .filter(|op| {
                    let id = op.operator();
                    a.iter().chain(b).any(|signer| signer.operator() == id)
                })
                .map(|op| op.assignment(&self.genesis_hash, 0))
                .collect::<TestResult<Vec<_>>>()?,
        )?)
    }

    fn equivocation(&self) -> TestResult<Evidence> {
        self.equivocation_by(&self.all(), &self.all())
    }

    fn states(&self) -> TestResult<OperatorStates> {
        Ok(OperatorStates::new(
            self.ops
                .iter()
                .map(TestOperator::state)
                .collect::<TestResult<Vec<_>>>()?,
        )?)
    }

    /// `evidence` verified by the evidence verifier under `states`, with no
    /// first-seen record.
    fn verified(
        &self,
        evidence: &Evidence,
        states: &OperatorStates,
    ) -> TestResult<VerifiedEvidence> {
        Ok(evidence.verify(EvidenceCheck {
            now: SystemTime::now(),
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
    let verified = attestation.verify(&c.issuer.state()?, SystemTime::now(), &none)?;
    assert_eq!(verified.attestation(), &attestation);
    assert_eq!(
        verified.first_seen_mark().map(|mark| *mark.as_bytes()),
        Some(fields.misconduct_digest())
    );
    assert_eq!(
        attestation.verify(&c.ops[0].state()?, SystemTime::now(), &none),
        Err(MisconductVerifyError::Key(
            AnchoredKeyError::IdentityMismatch
        ))
    );
    let by_other = ContextMisconductAttestation::from_parts(
        fields,
        sign_prehash_rfc6979(&key(c.ops[0].active), &fields.misconduct_digest())?,
    );
    assert_eq!(
        by_other.verify(&c.issuer.state()?, SystemTime::now(), &none),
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
        moved.verify(&c.issuer.state()?, SystemTime::now(), &none),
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
        off_chain.verify(&c.issuer.state()?, SystemTime::now(), &none),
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
        twin.verify(&c.issuer.state()?, SystemTime::now(), &FirstSeenSet::new()),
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
        .verify(&c.issuer.state()?, SystemTime::now(), &FirstSeenSet::new())?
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
        attestation.verify(&state, SystemTime::now(), &FirstSeenSet::new()),
        Err(MisconductVerifyError::CompromisedUnrecorded { .. })
    ));
    let verified = attestation.verify(&state, SystemTime::now(), &seen)?;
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
        "9653081c201107b0a9bb8d1f67f3b5fdd57eb0963b7f8239eff965df19575924"
    );
    assert_eq!(fields.issued_at, 1_700_086_400);
    let digest = fields.misconduct_digest();
    assert_eq!(
        hex::encode(digest),
        "307d263d6c332e879ffe48d393082079c968d1f31cdce27bbf1e88fcc2481796"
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
        .verify(&issuer, SystemTime::now(), &none)?;
    assert_eq!(
        naming.names_evidence(&verified).map(|key| *key.operator()),
        Ok(c.ops[1].operator())
    );
    let other = c
        .signed(c.fields(c.ops[1].operator(), fixture("misconduct other claim")))?
        .verify(&issuer, SystemTime::now(), &none)?;
    assert_eq!(
        other.names_evidence(&verified),
        Err(NamesEvidenceError::ClaimMismatch)
    );
    let elsewhere = c
        .signed(MisconductAttestationFields {
            genesis_hash: fixture("misconduct other genesis"),
            ..c.fields(c.ops[1].operator(), *verified.evidence_hash())
        })?
        .verify(&issuer, SystemTime::now(), &none)?;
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
            .verify(&issuer, SystemTime::now(), &none)?;
        assert_eq!(
            attestation.names_evidence(&verified),
            Err(NamesEvidenceError::OperatorNotNamed)
        );
    }
    let named = c
        .signed(c.fields(c.ops[1].operator(), *verified.evidence_hash()))?
        .verify(&issuer, SystemTime::now(), &none)?;
    assert_eq!(
        named.names_evidence(&verified).map(|key| *key.operator()),
        Ok(c.ops[1].operator())
    );
    Ok(())
}

/// Evidence of one act whose entry carries a signature the verifier skips,
/// or one valid signature fewer above the threshold, has another
/// `evidence_hash` and the same act identity, so an issuer's attestations
/// over the three share one count key; another act has another identity.
#[test]
fn malleated_evidence_keeps_its_act_identity_and_count_key() -> TestResult {
    let c = case_of(&[0x10, 0x20, 0x30], 2)?;
    let states = c.states()?;
    let all = c.all();
    let original = c.verified(&c.equivocation()?, &states)?;
    let mut appended = all.clone();
    appended.push(&c.issuer);
    let skipped = c.verified(&c.equivocation_by(&appended, &all)?, &states)?;
    let fewer = c.verified(&c.equivocation_by(&all[..2], &all)?, &states)?;
    let none = FirstSeenSet::new();
    let issuer = c.issuer.state()?;
    let operator = c.ops[0].operator();
    let key_over = |evidence: &VerifiedEvidence| -> TestResult<MisconductCountKey> {
        Ok(c.signed(c.fields(operator, *evidence.evidence_hash()))?
            .verify(&issuer, SystemTime::now(), &none)?
            .names_evidence(evidence)?)
    };
    let original_key = key_over(&original)?;
    for variant in [&skipped, &fewer] {
        assert_ne!(variant.evidence_hash(), original.evidence_hash());
        assert_eq!(variant.act_id(), original.act_id());
        assert_eq!(key_over(variant)?, original_key);
    }
    assert_eq!(original_key.act_id(), original.act_id());
    assert_eq!(original_key.issuer(), &c.issuer.operator());
    assert_eq!(original_key.genesis_hash(), &c.genesis_hash);
    let other = Evidence::equivocation(
        c.entry_by("misconduct item a", &all)?,
        c.entry_by("misconduct item c", &all)?,
        c.ops
            .iter()
            .map(|op| op.assignment(&c.genesis_hash, 0))
            .collect::<TestResult<Vec<_>>>()?,
    )?;
    let other = c.verified(&other, &states)?;
    assert_ne!(other.act_id(), original.act_id());
    assert_ne!(key_over(&other)?, original_key);
    Ok(())
}

/// Every path in `source`, its segments joined by `::`: each path of every
/// `use` tree, a glob as `*` and a rename as its original name, every
/// other path, of a type or an expression, through syn's `visit_path`, and
/// each macro invocation's token stream, whose paths syn does not parse,
/// as its tokens joined with no space.
fn paths(source: &str) -> TestResult<Vec<String>> {
    fn walk(tree: &syn::UseTree, prefix: &str, out: &mut Vec<String>) {
        let join = |name: String| {
            if prefix.is_empty() {
                name
            } else {
                format!("{prefix}::{name}")
            }
        };
        match tree {
            syn::UseTree::Path(path) => walk(&path.tree, &join(path.ident.to_string()), out),
            syn::UseTree::Name(name) => out.push(join(name.ident.to_string())),
            syn::UseTree::Rename(rename) => out.push(join(rename.ident.to_string())),
            syn::UseTree::Glob(_) => out.push(join("*".to_owned())),
            syn::UseTree::Group(group) => {
                for item in &group.items {
                    walk(item, prefix, out);
                }
            }
        }
    }
    struct Paths(Vec<String>);
    impl<'ast> syn::visit::Visit<'ast> for Paths {
        fn visit_item_use(&mut self, item: &'ast syn::ItemUse) {
            walk(&item.tree, "", &mut self.0);
        }
        fn visit_path(&mut self, path: &'ast syn::Path) {
            let segments: Vec<String> = path
                .segments
                .iter()
                .map(|segment| segment.ident.to_string())
                .collect();
            self.0.push(segments.join("::"));
            syn::visit::visit_path(self, path);
        }
        fn visit_macro(&mut self, mac: &'ast syn::Macro) {
            self.0.push(
                mac.tokens
                    .to_string()
                    .split_whitespace()
                    .collect::<String>(),
            );
            syn::visit::visit_macro(self, mac);
        }
    }
    let mut paths = Paths(Vec::new());
    syn::visit::Visit::visit_file(&mut paths, &syn::parse_file(source)?);
    Ok(paths.0)
}

/// Whether any path of `source` names a `trust` segment.
fn names_trust(source: &str) -> TestResult<bool> {
    Ok(paths(source)?
        .iter()
        .any(|path| path.split("::").any(|segment| segment == "trust")))
}

/// The module names nothing of the credential-layer attestation module and
/// no Ed25519 type: no path of its source, parsed, holds a `trust` segment,
/// whether in a `use` tree, a type, an expression or a macro's tokens. A
/// nested import, a renamed import, a type path, an expression path and a
/// path inside a macro invocation naming `trust` are each caught, and a
/// clean module passes.
#[test]
fn misconduct_module_uses_no_trust_attestation_path() -> TestResult {
    let source = include_str!("../misconduct.rs");
    assert!(!names_trust(source)?);
    assert!(paths(source)?.contains(&"scp_crypto::p256::verify_prehash_strict".to_owned()));
    assert!(paths(source)?.contains(&"AnchoredKey::Uncompromised".to_owned()));
    assert!(!source.to_ascii_lowercase().contains("ed25519"));
    assert!(names_trust(
        "use crate::{\n    context::first_seen,\n    trust::Attestation,\n};\n"
    )?);
    assert!(names_trust("use crate::trust as credentials;\n")?);
    assert!(names_trust("fn f(_: crate::trust::Attestation) {}\n")?);
    assert!(names_trust(
        "fn f() -> Vec<u8> { super::super::trust::encode(&[]) }\n"
    )?);
    assert!(names_trust(
        "fn f(x: u8) -> bool { matches!(x, crate::trust::LEVEL) }\n"
    )?);
    assert!(!names_trust(
        "use crate::context::first_seen::FirstSeenSet;\nfn f(_: FirstSeenSet) {}\n"
    )?);
    Ok(())
}

/// `09-security-model.md` §9.7.1, log-anchored class: an attestation
/// verifies under an issuer state fresh at the reader's time, at the last
/// instant inside `MAX_ATTESTATION_KEY_RESOLUTION_STALENESS`, and is
/// refused at the bound itself, so a stale state earns no mark.
#[test]
fn misconduct_attestation_refused_under_stale_issuer_state() -> TestResult {
    let c = case()?;
    let attestation = c.signed(c.fields(c.ops[1].operator(), fixture("misconduct claim")))?;
    let at = SystemTime::now();
    let state = c.issuer.id.resolved_at(at)?;
    let (inside, past) = crate::test_kel::freshness_edges(at);
    let none = FirstSeenSet::new();
    assert!(
        attestation
            .verify(&state, inside, &none)?
            .first_seen_mark()
            .is_some()
    );
    assert_eq!(
        attestation.verify(&state, past, &none),
        Err(MisconductVerifyError::Key(AnchoredKeyError::StaleKeyState))
    );
    Ok(())
}
