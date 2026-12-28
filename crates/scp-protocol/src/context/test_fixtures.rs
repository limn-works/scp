//! Spec 25's fixtures for the running-context codec tests, held once so a
//! change to a vector's input changes every test that reads it.

use scp_crypto::SignatureContext;
use scp_crypto::composite::CompositeSigningKey;
use scp_crypto::signature_field::ScpSignature;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::chain::{SignedRecord, SignerRule, sealed};
use super::host_assignment::HostAssignment;
use super::join_key::JoinKey;
use crate::test_kel::TestResult;

/// A record that carries its signers' assignments, as a node-list record
/// does (`09-security-model.md` §9.6.3), for the signer and verifier tests
/// that run before any such record type is built. `digest` stands in for
/// its `record_digest`.
pub(crate) struct CarryingRecord {
    pub(crate) genesis_hash: [u8; 32],
    pub(crate) assignments: Vec<HostAssignment>,
    pub(crate) digest: [u8; 32],
}

impl sealed::Sealed for CarryingRecord {}

impl SignedRecord for CarryingRecord {
    fn genesis_hash(&self) -> &[u8; 32] {
        &self.genesis_hash
    }

    fn signer_rule(&self) -> SignerRule<'_> {
        SignerRule::Carried(&self.assignments)
    }

    fn record_digest(&self) -> [u8; 32] {
        self.digest
    }
}

/// The specs this crate's tests check the code against, and spec 25's blocks.
///
/// A test reads a spec when it runs, never through `include_str!`: CI runs the
/// binary `main` already compiled on a change that edits only specs, and an
/// included text would be the one `main` held. The module carries its own
/// `#[cfg(test)]`, so the reads sit in a test module the CI's prose routing
/// finds by reading this file. A spec that cannot be read fails the test.
#[cfg(test)]
#[allow(clippy::expect_used)]
pub(crate) mod specs {
    use std::path::{Path, PathBuf};
    use std::sync::LazyLock;

    /// The repository root.
    fn workspace_root() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .nth(2)
            .expect("scp-protocol sits at crates/scp-protocol")
            .to_path_buf()
    }

    /// Spec 09's text.
    pub static SPEC_09: LazyLock<String> = LazyLock::new(|| {
        std::fs::read_to_string(workspace_root().join(".docs/specs/09-security-model.md"))
            .expect("spec 09 is readable")
    });

    /// Spec 25's text, read for vector inputs too long to repeat in a test.
    pub static SPEC_25: LazyLock<String> = LazyLock::new(|| {
        std::fs::read_to_string(workspace_root().join(".docs/specs/25-test-vectors.md"))
            .expect("spec 25 is readable")
    });

    /// The lines under `header` in spec 25 that carry its two-space indent,
    /// joined with the indent removed.
    pub fn spec_block(header: &str) -> super::TestResult<String> {
        let mut lines = SPEC_25.lines().skip_while(|line| *line != header);
        if lines.next().is_none() {
            return Err(format!("spec 25 has no line {header:?}").into());
        }
        Ok(lines
            .map_while(|line| line.strip_prefix("  "))
            .collect::<String>())
    }

    /// [`spec_block`] read as hexadecimal bytes, a leading `0x` dropped.
    pub fn spec_bytes(header: &str) -> super::TestResult<Vec<u8>> {
        let block = spec_block(header)?;
        Ok(hex::decode(block.strip_prefix("0x").unwrap_or(&block))?)
    }
}

pub(crate) use specs::{spec_block, spec_bytes};

/// Spec 25 §25.2's fixture `label`: `SHA-256("SCP test vector " ‖ label)`.
pub(crate) fn fixture(label: &str) -> [u8; 32] {
    Sha256::digest(format!("SCP test vector {label}").as_bytes()).into()
}

/// §25.2's reference, secondary and tertiary seeds, whose composite keys
/// (`09-security-model.md` §9.5 "Keys from seeds") sign spec 25's
/// context-record vectors.
const REFERENCE_SEEDS: [&str; 3] = [
    "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
    "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
    "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
];

/// The composite key whose 32-byte seed is `seed` (§9.5 "Keys from seeds").
pub(crate) fn seed_key(seed: [u8; 32]) -> TestResult<CompositeSigningKey> {
    Ok(scp_crypto::seed::CompositeSeed::from_bytes(&Zeroizing::new(seed))?.signing_key()?)
}

/// §25.2's composite key `index`: 1 the reference key, 2 the secondary, 3
/// the tertiary.
pub(crate) fn reference_key(index: usize) -> TestResult<CompositeSigningKey> {
    let seed = REFERENCE_SEEDS
        .get(index.wrapping_sub(1))
        .ok_or("§25.2 names reference keys 1 to 3")?;
    seed_key(
        hex::decode(seed)?
            .try_into()
            .map_err(|_| "a reference seed is 32 bytes")?,
    )
}

/// Vector 111's host key of the operator `role` (`admin`, `member`, or
/// `admin 2` for Vector 123): the composite key whose seed is the fixture
/// "host key `role`".
pub(crate) fn vector_host_key(role: &str) -> TestResult<CompositeSigningKey> {
    seed_key(fixture(&format!("host key {role}")))
}

/// Vector 111's host wrapping key of the operator `role`: the
/// MLKEM1024-P384 key `DeriveKeyPair` gives for the fixture "host wrap key
/// `role`" (draft-ietf-hpke-pq-05 §4).
pub(crate) fn vector_host_wrap_key(
    role: &str,
) -> TestResult<scp_crypto::mlkem1024p384::MlKem1024P384PublicKey> {
    Ok(
        scp_crypto::mlkem1024p384::derive_key_pair(&fixture(&format!("host wrap key {role}")))?
            .public_key(),
    )
}

/// The §25.1 composite signature fixture, the file
/// `scripts/gen-test-vectors-p256.py --write-fixtures` writes.
const SIGNATURE_FIXTURE: &str =
    include_str!("../../../../tests/conformance/vectors/composite_signatures.json");

/// The fixture's 4,732-byte signature field `label`.
pub(crate) fn fixture_signature(label: &str) -> TestResult<ScpSignature> {
    let fixture: serde_json::Value = serde_json::from_str(SIGNATURE_FIXTURE)?;
    let field = fixture["signatures"][label]
        .as_str()
        .ok_or_else(|| format!("the fixture has no entry {label}"))?;
    Ok(ScpSignature::decode(&hex::decode(field)?)?)
}

/// The fixture's signature `label`, checked against the block spec 25
/// prints for it: the field's SHA-256, the signature's length and its
/// P-384 part as printed, a signature by `key` over the whole `message`
/// under `context`, and one that fails under another context.
pub(crate) fn printed_signature(
    label: &str,
    key: &scp_crypto::composite::CompositePublicKey,
    message: &[u8],
    context: SignatureContext,
) -> TestResult<ScpSignature> {
    let field = fixture_signature(label)?;
    let lines: Vec<&str> = specs::SPEC_25.lines().collect();
    let marker = format!("fixture entry \"{label}\":");
    let at = lines
        .iter()
        .position(|line| line.trim_end().ends_with(&marker))
        .ok_or_else(|| format!("spec 25 prints no signature {label}"))?;
    let printed_sha = lines.get(at + 1).ok_or("no SHA-256 line")?.trim();
    if hex::encode(Sha256::digest(field.as_bytes())) != printed_sha {
        return Err(format!("{label}: the field's SHA-256 is not the printed one").into());
    }
    let der_at = (0..at)
        .rev()
        .find(|&i| {
            lines
                .get(i)
                .is_some_and(|line| line.contains("P-384 part, DER"))
        })
        .ok_or("no DER line")?;
    let printed_der: String = lines
        .get(der_at + 1..at)
        .ok_or("no DER bytes")?
        .iter()
        .map(|line| line.trim())
        .collect();
    let signature = field.signature();
    let der = signature
        .get(scp_crypto::composite::MLDSA87_SIGNATURE_LEN..)
        .ok_or("a composite signature holds its ML-DSA-87 part")?;
    if hex::encode(der) != printed_der {
        return Err(format!("{label}: the P-384 part is not the printed one").into());
    }
    let printed_len = format!("signature length: {} bytes", signature.len());
    if lines
        .get(der_at.saturating_sub(1))
        .is_none_or(|line| line.trim() != printed_len)
    {
        return Err(format!("{label}: the signature length is not the printed one").into());
    }
    scp_crypto::composite::verify(key, message, context, signature)?;
    let other = if context == SignatureContext::Active {
        SignatureContext::Host
    } else {
        SignatureContext::Active
    };
    if scp_crypto::composite::verify(key, message, other, signature).is_ok() {
        return Err(format!("{label} verifies under another context").into());
    }
    Ok(field)
}

/// Spec 25 §25.37's fixture "join key", as a join-time key.
pub(crate) fn fixture_key() -> JoinKey {
    JoinKey::from_secret(Zeroizing::new(fixture("join key")))
}

/// Spec 25 Vector 101's `genesis_hash`.
pub(crate) const VECTOR_101_GENESIS_HASH: &str =
    "b846d8f0ac7611fa67bd69717e95e5e944e9096d11f18a693001ea6f1d198ce9";

/// The SHA-256 of Vector 101's 9,782-byte genesis record.
pub(crate) const VECTOR_101_GENESIS_RECORD_SHA256: &str =
    "f2acc822a5b621af45a5a8c5d282ddbff03f4e6c2322df739df3f606598df6c9";

/// [`VECTOR_101_GENESIS_HASH`] as bytes.
pub(crate) fn vector_101_genesis_hash() -> TestResult<[u8; 32]> {
    Ok(hex::decode(VECTOR_101_GENESIS_HASH)?
        .try_into()
        .map_err(|_| "genesis hash is not 32 bytes")?)
}

/// Spec 25 Vector 111's `params_hash`, SHA-256(`c`).
pub(crate) const VECTOR_111_PARAMS_HASH: &str =
    "43b58da5e2567bdc0fc31451a9fcee0d0ad39340c73ff5ec776c2905a340c0ae";

/// Spec 25 Vector 115's resubmission (kind 0x05), 420 bytes.
pub(crate) const VECTOR_115_RESUBMISSION: &str = concat!(
    "010500b846d8f0ac7611fa67bd69717e95e5e944e9096d11f18a693001ea6f1d",
    "198ce9441ce1330047569fe7460b348820a07bdd40aadd97f543c5a99b00e9f6",
    "5d23910000000000000000000000000000014d010200b846d8f0ac7611fa67bd",
    "69717e95e5e944e9096d11f18a693001ea6f1d198ce9142516f4db11b332ec8b",
    "26c5c241726e66993f9e473589bcd0bfff073143cd4000000001000000000000",
    "000000000000000000f60001000220de694bac97e7eaf5d4959e477a17149cda",
    "6b5e78e3197171a53a163d45d7bbd100000000000000010140635343502d5355",
    "424d49542d41442d56313a0200000000000000000263f17911181dfb60f9dc80",
    "475018164d8645729d67e26c3dac98251d4283f5350000000000000000e3b0c4",
    "4298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855208fc5",
    "dbcb5c0697551aea259361686cf8d73de06a699e848d3aa1cd662b77a1ae4040",
    "59a925b71b227d22142cfad486b68adbed5c2e628c345ef33f34c8b211ce2683",
    "59a925b71b227d22142cfad486b68adbed5c2e628c345ef33f34c8b211ce2683",
    "00000000",
);

/// Spec 25 Vector 115's inner submission hash, which a receipt for the
/// resubmission names.
pub(crate) const VECTOR_115_MESSAGE_SUBMISSION_HASH: &str =
    "43138a7e02396827218abf8acc7f4f5b87300724a062effcee13309d6e34b7a3";

// The inputs of spec 25 Vectors 117 and 118 (§25.38) that carry no
// signature and no host key, as `scripts/gen-test-vectors-p256.py` prints
// them.

/// Spec 25 Vector 117's `head_entry_digest`, the fixture "answer head entry".
pub(crate) const VECTOR_117_HEAD_ENTRY_DIGEST: &str =
    "c99f6b44470deb3628c2337c24619bb19667031e1d57bb6a22132793a1f98469";
/// Spec 25 Vector 117's `receipt_digest` of the application message at position 10.
pub(crate) const VECTOR_117_MESSAGE_RECEIPT_DIGEST: &str =
    "e25675fdde9538a0e9b1fcc429bdd0ba9614d318d8c6efdd97c4c48661f471d8";
/// Spec 25 Vector 117's reason-11 `refusal_digest` of the application message.
pub(crate) const VECTOR_117_REFUSAL_11_DIGEST: &str =
    "9d440ca61c2b7ad3df28de46ef93dbbd467eaaf7be30daa53ebb75872f45a7a1";
/// Spec 25 Vector 117's reason-8 `refusal_digest`, `detail` = `BE64(2)`.
pub(crate) const VECTOR_117_REFUSAL_8_DIGEST: &str =
    "dc8c84d03f4d64e393616d4136cf825492a255e790dc05c436839e3c120ed4b9";
/// Spec 25 Vector 117's `receipt_digest` of the resubmission at position 11, naming the inner hash.
pub(crate) const VECTOR_117_RESUBMISSION_RECEIPT_DIGEST: &str =
    "0444b8a3b46c5df1d288a4353354314077fc2ec6156552e5a40034592481fd42";
/// Spec 25 Vector 117's reason-11 `refusal_digest` of the resubmission, naming its own hash.
pub(crate) const VECTOR_117_RESUBMISSION_REFUSAL_DIGEST: &str =
    "c6f693bb4f67a74cefba963a3990b91506ea6d65ef7eeb8d67a1f2b24de9bd15";
/// Spec 25 Vector 118's `bridge_target`, Vector 70c's.
pub(crate) const VECTOR_118_BRIDGE_TARGET: &str =
    "12de2f623eb40ac3fd26c36710f3c8ba5d46229168d408749004bdba50dadc2a";
/// The 32-byte seed of Vector 118's fixture `wrapping_key`, the
/// MLKEM1024-P384 key (§9.5) a node address's bridge carries.
pub(crate) const VECTOR_118_WRAPPING_KEY_SEED: &str =
    "7dd8dd9fe7afbbb8c401514a732f18e4f87d1abed75b3784904cc71fbed5f889";
/// Spec 25 Vector 118's direct `route_field`.
pub(crate) const VECTOR_118_DIRECT_ROUTE: &str = concat!(
    "0000001d7773733a2f2f6e6f64652e6578616d706c652e636f6d2f7363702f7631000000206e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a3",
    "0617afa01d",
);
/// Spec 25 Vector 118's bridged `route_field` up to its wrapping key:
/// `BE32(31) ‖ url ‖ BE32(1,697) ‖ bridge_target`. The 1,665 key bytes
/// follow.
pub(crate) const VECTOR_118_BRIDGED_ROUTE_HEAD: &str = concat!(
    "0000001f7773733a2f2f6272696467652e6578616d706c652e636f6d2f7363702f7631000006a112de2f623eb40ac3fd26c36710f3c8ba5d46229168d408749004",
    "bdba50dadc2a",
);
/// The composite signature field of the key [`crate::test_kel::key`] derives from `seed` over the
/// whole `preimage` under `context` (`09-security-model.md` §9.5).
pub(crate) fn sign_with(
    seed: u8,
    preimage: &[u8],
    context: SignatureContext,
) -> TestResult<ScpSignature> {
    Ok(ScpSignature::from_composite(
        &crate::test_kel::key(seed)?.sign(preimage, context)?,
    )?)
}

/// [`sign_with`] under `SCP-ACTIVE-SIGNATURE-V1`, as an `#active` key signs
/// an assignment, a genesis record or a head-route record.
pub(crate) fn sign_active(seed: u8, preimage: &[u8]) -> TestResult<ScpSignature> {
    sign_with(seed, preimage, SignatureContext::Active)
}

/// A well-formed signature field that verifies under no key: `BE16(0)`
/// and 4,730 zero bytes, a zero-length signature (§9.5 "The signature
/// field"), for a codec test that reads no signature. It is the same field
/// on every call, so two codec fixtures built from it compare equal.
pub(crate) fn unchecked_signature() -> TestResult<ScpSignature> {
    Ok(ScpSignature::decode(
        &[0; scp_crypto::signature_field::SCP_SIGNATURE_BYTES],
    )?)
}

/// `signature` with byte `at` of its field flipped, `at` inside the
/// composite signature the field's `BE16(len)` counts, so the field still
/// decodes and the signature no longer verifies.
pub(crate) fn flipped(signature: &ScpSignature, at: usize) -> TestResult<ScpSignature> {
    let mut bytes = signature.as_bytes().to_vec();
    let byte = bytes.get_mut(2 + at).ok_or("flip offset past the field")?;
    *byte ^= 0x01;
    Ok(ScpSignature::decode(&bytes)?)
}

/// The two signers of a record in the context `genesis_hash`, in ascending
/// byte order of operators: each operator's assignment of its host pair
/// at its head, and its host key, which signs record signatures.
pub(crate) fn assigned_signers(
    genesis_hash: &[u8; 32],
) -> TestResult<[(HostAssignment, CompositeSigningKey); 2]> {
    let [a, b] = two_operators(0x10, 0x20)?;
    Ok([
        (
            a.assignment(genesis_hash, 0)?,
            crate::test_kel::key(a.host.0)?,
        ),
        (
            b.assignment(genesis_hash, 0)?,
            crate::test_kel::key(b.host.0)?,
        ),
    ])
}

/// An operator for the acceptance tests: its log, with one host pair
/// installed after its inception, and the seeds of its `#active` key and
/// host pair.
#[derive(Clone)]
pub(crate) struct TestOperator {
    pub(crate) id: crate::test_kel::Identity,
    pub(crate) active: u8,
    pub(crate) host: (u8, u8),
}

impl TestOperator {
    /// Root `seed`, `#active` `seed + 1`, next `seed + 2`, and the host
    /// pair (`seed + 3`, `seed + 4`) installed at sequence 1.
    pub(crate) fn new(seed: u8) -> TestResult<Self> {
        let host = (seed + 3, seed + 4);
        Ok(Self {
            id: crate::test_kel::incept(seed, seed + 1, seed + 2)?.install_hosts(&[host])?,
            active: seed + 1,
            host,
        })
    }

    /// The operator's identifier.
    pub(crate) const fn operator(&self) -> scp_did::Identifier {
        self.id.identifier
    }

    /// The state a resolution of the log accepts.
    pub(crate) fn state(&self) -> TestResult<scp_kel::ResolvedState> {
        self.id.resolved()
    }

    /// The operator's assignment of its host pair at its head in the
    /// context `genesis_hash`, signed by its `#active` key.
    pub(crate) fn assignment(
        &self,
        genesis_hash: &[u8; 32],
        assign_seq: u64,
    ) -> TestResult<HostAssignment> {
        let mut assignment = HostAssignment {
            operator: self.id.identifier,
            assign_seq,
            host_key_id: crate::test_kel::key_id(self.host.0)?,
            host_wrap_key_id: crate::test_kel::wrap_key_id(self.host.1)?,
            key_state_head: self.id.head,
            signature: unchecked_signature()?,
        };
        assignment.signature = sign_active(self.active, &assignment.signed_preimage(genesis_hash))?;
        Ok(assignment)
    }

    /// A record signature under the operator's host key over `record` at
    /// `key_state_head`, as a host computer signs one.
    pub(crate) fn sign(
        &self,
        record: &dyn SignedRecord,
        key_state_head: [u8; 32],
    ) -> TestResult<super::chain::ReceivedRecordSig> {
        let sig = super::chain::RecordSig::sign_for_testing(
            record,
            self.id.identifier,
            &crate::test_kel::key(self.host.0)?,
            key_state_head,
        )?;
        Ok(super::chain::ReceivedRecordSig::decode(&sig.encode())?)
    }
}

/// Two operators in ascending byte order of identifiers.
pub(crate) fn two_operators(first: u8, second: u8) -> TestResult<[TestOperator; 2]> {
    let (a, b) = (TestOperator::new(first)?, TestOperator::new(second)?);
    Ok(if a.operator().as_bytes() < b.operator().as_bytes() {
        [a, b]
    } else {
        [b, a]
    })
}

/// A genesis record of `ops`, given in ascending byte order, each at its
/// log's head and signed by its `#active` key, under
/// [`ContextParams::for_test_by`](super::params::ContextParams::for_test_by)
/// of the first, its admin and leaf operator, with `edit` applied; every
/// other operator a member; `threshold` its `operator_threshold`.
pub(crate) fn signed_genesis(
    ops: &[TestOperator],
    threshold: u32,
    edit: impl FnOnce(&mut super::params::ContextParams),
) -> TestResult<super::genesis::GenesisRecord> {
    use super::genesis::{GenesisOperator, OperatorSet, UnsignedGenesis, UnsignedGenesisFields};
    let creator = ops.first().ok_or("a genesis has an operator")?.operator();
    let mut params =
        super::params::ContextParams::for_test_by(&scp_did::DID::from(creator.to_string()));
    edit(&mut params);
    let identifiers: Vec<scp_did::Identifier> = ops.iter().map(TestOperator::operator).collect();
    let unsigned = UnsignedGenesis::new(UnsignedGenesisFields {
        operator_set: OperatorSet::new(threshold, &identifiers, creator)?,
        params: super::params::GenesisParams::encode(&params)?,
        operators: ops
            .iter()
            .map(|op| GenesisOperator {
                key_state_head: op.id.head,
                role: if op.operator() == creator {
                    "admin"
                } else {
                    "member"
                }
                .to_owned(),
            })
            .collect(),
        creator,
        pair_digest: [0; 32],
        predecessor: None,
        created_at_secs: 1_700_000_000,
        nonce: [0x4e; 32],
    })?;
    let preimage = unsigned.signed_preimage();
    let signatures = ops
        .iter()
        .map(|op| sign_active(op.active, &preimage))
        .collect::<TestResult<Vec<_>>>()?;
    Ok(unsigned.into_record(signatures, None)?)
}

/// Spec 25's fixture identifier `label`: `SHA-256("SCP test vector
/// identifier " ‖ label)`.
pub(crate) fn fixture_identifier(label: &str) -> scp_did::Identifier {
    scp_did::Identifier::from_bytes(fixture(&format!("identifier {label}")))
}

/// Vector 101's operator set: its member and admin, threshold 2, the admin
/// the leaf operator.
pub(crate) fn vector_101_operator_set() -> TestResult<super::genesis::OperatorSet> {
    let admin = fixture_identifier("genesis operator admin");
    Ok(super::genesis::OperatorSet::new(
        2,
        &[fixture_identifier("genesis operator member"), admin],
        admin,
    )?)
}

/// Vector 101's genesis record over Vector 111's `c`, carrying the
/// signatures spec 25 prints: its member's `#active` key (§25.2 secondary)
/// and its admin's (§25.2 reference) each over the record's whole preimage
/// under `SCP-ACTIVE-SIGNATURE-V1`, read from the §25.1 fixture and checked
/// against the printed blocks. Its `genesis_hash` is Vector 101's, which no
/// signature enters, and its bytes are the record spec 25 prints.
pub(crate) fn vector_101_genesis_record() -> TestResult<super::genesis::GenesisRecord> {
    use super::genesis::{GenesisOperator, UnsignedGenesis, UnsignedGenesisFields};
    let unsigned = UnsignedGenesis::new(UnsignedGenesisFields {
        operator_set: vector_101_operator_set()?,
        params: super::params::GenesisParams::from_wire(
            super::params::VECTOR_111_C.as_bytes().to_vec(),
        )?,
        operators: vec![
            GenesisOperator {
                key_state_head: fixture("member genesis head"),
                role: "member".to_owned(),
            },
            GenesisOperator {
                key_state_head: fixture("admin genesis head"),
                role: "admin".to_owned(),
            },
        ],
        creator: fixture_identifier("genesis operator admin"),
        pair_digest: [0; 32],
        predecessor: None,
        created_at_secs: 1_700_000_000,
        nonce: fixture("genesis nonce"),
    })?;
    let preimage = unsigned.signed_preimage();
    if hex::encode(&preimage)
        != spec_block(
            "signed preimage = \"SCP-CONTEXT-GENESIS-V2:\" ‖ set_digest ‖ rest_digest (87 bytes):",
        )?
    {
        return Err("Vector 101's signed preimage is not the printed one".into());
    }
    let signatures = [("member", 2), ("admin", 1)]
        .into_iter()
        .map(|(role, key)| {
            printed_signature(
                &format!("vector_101.signature_{role}"),
                &reference_key(key)?.public_key(),
                &preimage,
                SignatureContext::Active,
            )
        })
        .collect::<TestResult<Vec<_>>>()?;
    let record = unsigned.into_record(signatures, None)?;
    if record.genesis_hash() != vector_101_genesis_hash()? {
        return Err("Vector 101's fields give another genesis_hash".into());
    }
    if hex::encode(Sha256::digest(record.encode())) != VECTOR_101_GENESIS_RECORD_SHA256 {
        return Err("Vector 101's genesis record is not the printed one".into());
    }
    Ok(record)
}

/// Vector 101's operator `role`, `"member"` or `"admin"`: the fixture
/// identifier "genesis operator `role`".
pub(crate) fn vector_operator(role: &str) -> scp_did::Identifier {
    fixture_identifier(&format!("genesis operator {role}"))
}

/// Vector 101's genesis key-state head of the operator `role`.
pub(crate) fn vector_genesis_head(role: &str) -> [u8; 32] {
    fixture(&format!("{role} genesis head"))
}

/// Vector 101's `#active` key of the operator `role`: §25.2's reference
/// key for the admin, its secondary key for the member.
pub(crate) fn vector_active_key(role: &str) -> TestResult<CompositeSigningKey> {
    reference_key(if role == "admin" { 1 } else { 2 })
}

/// Vector 111's host assignment of the operator `role` at `assign_seq` 0
/// and its genesis head, carrying the signature spec 25 prints, checked
/// against its block, and whose first 136 bytes are the ones printed.
pub(crate) fn vector_111_assignment(role: &str) -> TestResult<HostAssignment> {
    let genesis_hash = vector_101_genesis_hash()?;
    let mut assignment = HostAssignment {
        operator: vector_operator(role),
        assign_seq: 0,
        host_key_id: *vector_host_key(role)?.public_key().key_id().as_bytes(),
        host_wrap_key_id: *crate::crypto::hpke::mlkem1024p384::wrapping_key_id(
            &vector_host_wrap_key(role)?,
        )
        .as_bytes(),
        key_state_head: vector_genesis_head(role),
        signature: unchecked_signature()?,
    };
    assignment.signature = printed_signature(
        &format!("vector_111.assignment_{role}"),
        &vector_active_key(role)?.public_key(),
        &assignment.signed_preimage(&genesis_hash),
        SignatureContext::Active,
    )?;
    let head = spec_bytes(&format!(
        "assignment, {role} (4868 bytes), up to its signature:"
    ))?;
    if assignment.encode().get(..136) != Some(head.as_slice()) {
        return Err(format!("Vector 111's {role} assignment is not the printed one").into());
    }
    Ok(assignment)
}

/// Vector 111's two assignments, member then admin, in ascending byte
/// order of operators.
pub(crate) fn vector_111_assignments() -> TestResult<Vec<HostAssignment>> {
    Ok(vec![
        vector_111_assignment("member")?,
        vector_111_assignment("admin")?,
    ])
}

/// The record signature of the operator `role` under its Vector 111 host
/// key at its genesis head over `record_digest`, carrying the signature
/// spec 25 prints under the fixture entry `label`, checked against its
/// block.
pub(crate) fn vector_record_sig(
    label: &str,
    record_digest: &[u8; 32],
    role: &str,
) -> TestResult<super::chain::ReceivedRecordSig> {
    let operator = vector_operator(role);
    let host = vector_host_key(role)?.public_key();
    let host_key_id = *host.key_id().as_bytes();
    let key_state_head = vector_genesis_head(role);
    let signature = printed_signature(
        label,
        &host,
        &super::chain::signer_preimage(record_digest, &operator, &host_key_id, &key_state_head),
        SignatureContext::Host,
    )?;
    Ok(super::chain::ReceivedRecordSig {
        operator,
        host_key_id,
        key_state_head,
        signature,
    })
}

/// Vector 103's founding confirmation: the admin operator at its genesis
/// head confirming the fixture "founding entry digest 2", carrying the
/// signature spec 25 prints, checked against its block.
pub(crate) fn vector_103_confirmation() -> TestResult<super::head_route::FoundingConfirmation> {
    let mut confirmation = super::head_route::FoundingConfirmation {
        operator: vector_operator("admin"),
        key_state_head: vector_genesis_head("admin"),
        entry_digest_2: fixture("founding entry digest 2"),
        signature: unchecked_signature()?,
    };
    confirmation.signature = printed_signature(
        "vector_103.confirmation",
        &vector_active_key("admin")?.public_key(),
        &confirmation.signed_preimage(&vector_101_genesis_hash()?),
        SignatureContext::Active,
    )?;
    Ok(confirmation)
}

/// Vector 102's key positions in RFC 8785 form: the member's element then
/// the admin's, as Vector 102 prints them.
pub(crate) fn vector_102_key_positions() -> TestResult<Vec<u8>> {
    let section = specs::SPEC_25
        .split("\n### Vector 102:")
        .nth(1)
        .ok_or("spec 25 has no Vector 102")?;
    let element = |prefix: &str| -> TestResult<&str> {
        section
            .lines()
            .find_map(|line| line.strip_prefix(prefix))
            .map(str::trim_start)
            .ok_or_else(|| format!("Vector 102 prints no line {prefix:?}").into())
    };
    Ok(format!("[{},{}]", element("member:")?, element("admin:")?).into_bytes())
}

/// Vector 122's baseline fields at `p_add` 2, the nine Vector 122
/// prints: Vector 101's genesis record, the key-free values
/// (`governance_state`, the policy, the ceiling, `null`, `[]`), Vector
/// 102's key positions, Vector 111's two assignments and Vector 101's
/// operator set.
pub(crate) fn vector_122_baseline_fields() -> TestResult<super::baseline::BaselineFields> {
    let operator_set = vector_101_operator_set()?;
    let assignments = vector_111_assignments()?;
    Ok(super::baseline::BaselineFields {
        genesis_record: vector_101_genesis_record()?.encode().to_vec(),
        governance_state: super::governance::state::GovernanceStateValue::decode(
            spec_block("governance_state:")?.as_bytes(),
        )?,
        governance_policy: br#"{"SingleAdmin":{"admin_did":"scp:iqoocmyai5lj7z2gbm2iqifappoubkw5s72uhrnjtmaot5s5eoiq"}}"#
            .to_vec(),
        capability_ceiling: spec_block("capability_ceiling:")?.into_bytes(),
        economic_policy: b"null".to_vec(),
        key_positions: vector_102_key_positions()?,
        open_proposals: b"[]".to_vec(),
        host_assignments: super::host_assignment::AssignmentList::new(assignments)?,
        operator_set,
    })
}

/// [`vector_122_baseline_fields`] as the body at `p_add` 2 after the
/// fixture "founding entry digest 2".
pub(crate) fn vector_122_baseline_body() -> TestResult<super::baseline::BaselineBody> {
    Ok(super::baseline::BaselineBody::new(
        super::baseline::BaselineBodyConfig {
            p_add: 2,
            entry_digest: fixture("founding entry digest 2"),
            fields: vector_122_baseline_fields()?,
        },
    )?)
}

/// Vector 122's signed baseline frame at position 2: [`vector_122_baseline_body`]
/// under both operators' record signatures over Vector 111's
/// `baseline_digest`, the signatures spec 25 prints, each checked against
/// its block. Its bytes are the frame Vector 122 prints.
pub(crate) fn vector_122_frame() -> TestResult<super::baseline::ReceivedBaselineFrame> {
    let genesis_hash = vector_101_genesis_hash()?;
    let body = vector_122_baseline_body()?;
    let digest = body.baseline_digest(&genesis_hash);
    let mut bytes = body.encode();
    bytes.extend_from_slice(&2u32.to_be_bytes());
    for role in ["member", "admin"] {
        bytes.extend_from_slice(
            &vector_record_sig(&format!("vector_111.baseline_{role}"), &digest, role)?.encode(),
        );
    }
    if hex::encode(Sha256::digest(&bytes))
        != hex::encode(spec_bytes(
            "baseline frame, position 2: 30999 bytes, SHA-256",
        )?)
    {
        return Err("Vector 122's frame is not the printed one".into());
    }
    Ok(super::baseline::ReceivedBaselineFrame::decode(
        genesis_hash,
        &bytes,
    )?)
}
