//! Writes the fuzz seeds that no spec 25 vector prints whole, each built by
//! the crate's own encoder from vector values.
//!
//! `fuzz/vector_seeds.py` writes those values to `target/seed-parts/`
//! first; run this from `fuzz/` after it:
//!
//! ```text
//! python3.12 fuzz/vector_seeds.py
//! (cd fuzz && cargo run --locked --example seed_emit)
//! ```
//!
//! The seeds:
//!
//! - `fuzz_context_records/seed_bundle_*`: three `InvitationBundle`s
//!   (`05-contexts.md` §5.12.3.1) behind the target's selector 0x02, over
//!   Vector 101's genesis record, Vector 118's direct address record,
//!   Vector 112's chain entry and item as the Add, Vector 122's baseline
//!   frame, Vector 119's join-key grant and Vector 124's leaf. One carries
//!   a checkpoint and the leaves after it, one no checkpoint and the leaves
//!   from 0, and one is an authors group's bundle with `read_bans`, its
//!   genesis record Vector 101's rebuilt over `c` with `mode` `Broadcast`.
//! - `fuzz_record_carrier/seed_first_blob_bundle`: the first blob of a
//!   bundle too long for one blob (`09-security-model.md` §9.18.11).
//! - `fuzz_context_evidence/seed_observation`: observation evidence (tag
//!   0x03) of Vector 112's chain entry and item.
//! - `fuzz_push_message/seed_*`: a registration per platform and a
//!   deregistration, each with a composite signature field cut from Vector
//!   112's first record signature; the target reads no signature.
//! - `fuzz_broadcast_envelope/seed_sealed_envelope`: a `BroadcastEnvelope`
//!   (`05-contexts.md` §5.14.5) that `seal_broadcast` builds over content
//!   `encrypt_broadcast` seals, signed with `Ed25519` over its
//!   `build_broadcast_signing_payload`, the form `open_broadcast` verifies.

use std::error::Error;
use std::fs;
use std::path::Path;

use ed25519_dalek::{Signer, SigningKey};
use scp_crypto::signature_field::{SCP_SIGNATURE_BYTES, ScpSignature};
use scp_did::{DID, Identifier};
use scp_event_log::leaf::ReceivedLeaf;
use scp_protocol::context::baseline::ReceivedBaselineFrame;
use scp_protocol::context::evidence::{Evidence, ObservationEvidence};
use scp_protocol::context::genesis::{
    GenesisRecord, UnsignedGenesis, UnsignedGenesisFields, context_id,
};
use scp_protocol::context::join_bundle::{
    CheckpointLeaf, FoundingConfirmations, InvitationBundle, InvitationBundleConfig,
};
use scp_protocol::context::key_positions::ContestedBranches;
use scp_protocol::context::params::{ContextMode, GenesisParams, VECTOR_111_C};
use scp_protocol::context::record_carrier::{CarrierKind, MAX_RECORD_CHUNK_BYTES};
use scp_protocol::context::{
    InclusionPath, MetadataSnapshot, OperationalMetadata, StructuralMetadata, StructuralSources,
};
use scp_protocol::crypto::sender_keys::{
    BroadcastEnvelope, BroadcastKey, SealBroadcastParams, SenderKey, SigningPayloadFields,
    build_broadcast_signing_payload, encrypt_broadcast, seal_broadcast,
};
use scp_protocol::discovery::push::{
    PushDeregistration, PushPlatform, PushRegistration, PushRelay,
    push_deregistration_signing_bytes, push_registration_signing_bytes,
};
use scp_protocol::envelope::SCP_PROTOCOL_VERSION;
use sha2::{Digest, Sha256};

type Result<T, E = Box<dyn Error>> = std::result::Result<T, E>;

/// A record signature: `signer ‖ key_state_head ‖ entry_digest ‖ signature`
/// (`05-contexts.md` §5.16.5).
const RECORD_SIG_LEN: usize = 96 + SCP_SIGNATURE_BYTES;

/// A chain entry's header before `BE32(n)` (`05-contexts.md` §5.16.5).
const CHAIN_ENTRY_HEADER_LEN: usize = 104;

/// The registrant the push module's own tests name.
const REGISTRANT: &str = "did:dht:z6Mkp5HpCyHSafDFTtqRzbKWJsxVLaGz1sQojsLVQfHQ9u8m";

/// The relay the push target signs under.
const PUSH_RELAY: &str = "wss://relay.example";

fn part(name: &str) -> Result<Vec<u8>> {
    let path = Path::new("target/seed-parts").join(name);
    fs::read(&path).map_err(|error| {
        format!(
            "{}: {error}; run python3.12 fuzz/vector_seeds.py first",
            path.display()
        )
        .into()
    })
}

fn write(target: &str, name: &str, bytes: &[u8]) -> Result<()> {
    let directory = Path::new("corpus").join(target);
    if !directory.is_dir() {
        return Err(format!("{} is no corpus directory", directory.display()).into());
    }
    fs::write(directory.join(name), bytes)?;
    println!("{target}/{name} {}", bytes.len());
    Ok(())
}

fn digest(label: &str) -> [u8; 32] {
    Sha256::digest(label.as_bytes()).into()
}

/// `0x02 ‖ bytes`, the context-records target's bundle selector.
fn bundle_seed(bytes: &[u8]) -> Vec<u8> {
    let mut seed = vec![2];
    seed.extend_from_slice(bytes);
    seed
}

/// The parts every bundle shares, read once.
struct Parts {
    genesis: GenesisRecord,
    address_record: Vec<u8>,
    entry: Vec<u8>,
    item: Vec<u8>,
    baseline: Vec<u8>,
    join_key_seal: Vec<u8>,
    leaf: Vec<u8>,
    structural: StructuralMetadata,
}

impl Parts {
    fn read() -> Result<Self> {
        let c = GenesisParams::from_wire(VECTOR_111_C.as_bytes().to_vec())?;
        let genesis = GenesisRecord::decode(&part("genesis_101")?, c)?;
        let baseline = part("baseline_frame_122")?;
        let frame = ReceivedBaselineFrame::decode(genesis.genesis_hash(), &baseline)?;
        let structural = StructuralMetadata::derive(StructuralSources {
            genesis: &genesis,
            baseline: frame.body(),
        })?;
        Ok(Self {
            genesis,
            address_record: part("address_record_118_direct")?,
            entry: part("entry_112")?,
            item: part("item_112")?,
            baseline,
            join_key_seal: part("join_key_grant_119")?,
            leaf: part("leaf_124")?,
            structural,
        })
    }

    /// `chain_entry ‖ BE32(len(item)) ‖ item`.
    fn add_entry(&self) -> Result<Vec<u8>> {
        let mut out = self.entry.clone();
        out.extend_from_slice(&u32::try_from(self.item.len())?.to_be_bytes());
        out.extend_from_slice(&self.item);
        Ok(out)
    }

    /// Vector 124's leaf at `leaf_index` of a six-leaf tree, with a
    /// three-hash path.
    fn leaf(&self, leaf_index: u64) -> Result<CheckpointLeaf> {
        Ok(CheckpointLeaf {
            leaf: ReceivedLeaf::decode(&self.leaf)?,
            proof: InclusionPath {
                leaf_index,
                tree_size: 6,
                path: (0..3)
                    .map(|n| digest(&format!("leaf {leaf_index} path {n}")))
                    .collect(),
            },
        })
    }

    /// A bundle with `checkpoint`, a snapshot the codec passes unparsed
    /// (`// Stub — see SCP-337` on the field), and the leaves at
    /// `leaf_indexes`.
    fn config(&self, checkpoint: Vec<u8>, leaf_indexes: &[u64]) -> Result<InvitationBundleConfig> {
        Ok(InvitationBundleConfig {
            context_id: context_id(&self.genesis.genesis_hash()),
            creator_did: self.genesis.creator(),
            genesis_record: self.genesis.encode().to_vec(),
            context_params: self.genesis.params().clone(),
            address_record: self.address_record.clone(),
            add_entry: self.add_entry()?,
            baseline: self.baseline.clone(),
            join_key_seal: self.join_key_seal.clone(),
            founding_confirmations: FoundingConfirmations::default(),
            checkpoint,
            checkpoint_leaves: leaf_indexes
                .iter()
                .map(|index| self.leaf(*index))
                .collect::<Result<_>>()?,
            checkpoint_read_bans: Vec::new(),
            contested_branches: ContestedBranches::default(),
            metadata_snapshot: MetadataSnapshot {
                structural: self.structural.clone(),
                operational: OperationalMetadata::default(),
            },
        })
    }

    /// The 40 bytes of Vector 112's entry header as the checkpoint.
    fn checkpoint(&self) -> Vec<u8> {
        self.entry[..40].to_vec()
    }

    /// `config` in a broadcast context: Vector 101's record rebuilt over
    /// `c` with `mode` `Broadcast`, keeping Vector 101's signatures, which
    /// no bundle check reads, and three ascending `read_bans`.
    fn broadcast(&self) -> Result<InvitationBundleConfig> {
        let text = VECTOR_111_C.replace(r#""mode":"Encrypted""#, r#""mode":"Broadcast""#);
        let params = GenesisParams::from_wire(text.into_bytes())?;
        if params.params().mode != ContextMode::Broadcast {
            return Err("Vector 111's c names no Encrypted mode".into());
        }
        let genesis = &self.genesis;
        let record = UnsignedGenesis::new(UnsignedGenesisFields {
            operator_set: *genesis.operator_set(),
            params: params.clone(),
            operators: genesis.operators().to_vec(),
            creator: genesis.creator(),
            pair_digest: genesis.pair_digest(),
            predecessor: genesis.predecessor().copied(),
            created_at_secs: genesis.created_at_secs(),
            nonce: genesis.nonce(),
        })?
        .into_record(genesis.signatures().to_vec(), genesis.consent().cloned())?;
        let mut bans: Vec<Identifier> = (0..3)
            .map(|n| Identifier::from_bytes(digest(&format!("read ban {n}"))))
            .collect();
        bans.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
        let mut config = self.config(self.checkpoint(), &[3, 4, 5])?;
        config.context_id = context_id(&record.genesis_hash());
        config.genesis_record = record.encode().to_vec();
        config.context_params = params;
        config.checkpoint_read_bans = bans;
        config.metadata_snapshot.structural.mode = ContextMode::Broadcast;
        Ok(config)
    }
}

fn wire(config: InvitationBundleConfig) -> Result<Vec<u8>> {
    let bytes = InvitationBundle::new(config)?.to_wire_bytes()?.to_vec();
    InvitationBundle::from_wire_bytes(&bytes)?;
    Ok(bytes)
}

/// The first blob of `record`, a bundle longer than one blob:
/// `0x01 ‖ BE32(len(A)) ‖ A ‖ BE64(len(R)) ‖ BE32(k) ‖ k × SHA-256(s_i)`,
/// with `A` the bundle's four head fields (`09-security-model.md`
/// §9.18.11) and each `s_i` a chunk as `PlainSeal` seals it, its own bytes.
fn bundle_first_blob(parts: &Parts, record: &[u8]) -> Result<Vec<u8>> {
    let structural = rmp_serde::to_vec_named(&parts.structural)?;
    let head: [&[u8]; 4] = [
        parts.genesis.encode(),
        &parts.entry,
        &parts.address_record,
        &structural,
    ];
    if head.len() != CarrierKind::InvitationBundle.head_field_count() {
        return Err("a bundle's head holds four fields".into());
    }
    let mut a = Vec::new();
    for field in head {
        a.extend_from_slice(&u32::try_from(field.len())?.to_be_bytes());
        a.extend_from_slice(field);
    }
    let chunks: Vec<&[u8]> = record.chunks(MAX_RECORD_CHUNK_BYTES).collect();
    let mut blob = vec![1];
    blob.extend_from_slice(&u32::try_from(a.len())?.to_be_bytes());
    blob.extend_from_slice(&a);
    blob.extend_from_slice(&u64::try_from(record.len())?.to_be_bytes());
    blob.extend_from_slice(&u32::try_from(chunks.len())?.to_be_bytes());
    for chunk in chunks {
        blob.extend_from_slice(&Sha256::digest(chunk));
    }
    Ok(blob)
}

fn push_seeds(signature: &ScpSignature) -> Result<()> {
    let relay = PushRelay::direct(PUSH_RELAY)?;
    for (name, platform, token) in [
        (
            "seed_registration_apns",
            PushPlatform::Apns,
            digest("apns token").to_vec(),
        ),
        (
            "seed_registration_fcm",
            PushPlatform::Fcm,
            digest("fcm token").to_vec(),
        ),
        (
            "seed_registration_webpush",
            PushPlatform::WebPush,
            digest("webpush token").to_vec(),
        ),
    ] {
        let registration = PushRegistration {
            registrant: DID::from(REGISTRANT),
            platform,
            token,
            routing_ids: vec![digest("routing id 0"), digest("routing id 1")],
            timestamp: 1_700_000_000,
            signature: signature.clone(),
        };
        push_registration_signing_bytes(&registration, &relay)?;
        let bytes = registration.to_msgpack()?;
        if PushRegistration::from_msgpack(&bytes)? != registration {
            return Err("a registration does not read back".into());
        }
        write("fuzz_push_message", name, &bytes)?;
    }
    let deregistration = PushDeregistration {
        registrant: DID::from(REGISTRANT),
        platform: PushPlatform::Fcm,
        token: digest("fcm token").to_vec(),
        timestamp: 1_700_000_100,
        signature: signature.clone(),
    };
    push_deregistration_signing_bytes(&deregistration, &relay)?;
    let bytes = deregistration.to_msgpack()?;
    if PushDeregistration::from_msgpack(&bytes)? != deregistration {
        return Err("a deregistration does not read back".into());
    }
    write("fuzz_push_message", "seed_deregistration_fcm", &bytes)
}

/// One broadcast envelope of Vector 101's context, epoch 0, sequence 1.
fn broadcast_seed(parts: &Parts) -> Result<()> {
    let context = context_id(&parts.genesis.genesis_hash());
    let key = BroadcastKey::from_parts(
        SenderKey::from_bytes(digest("broadcast key")),
        0,
        REGISTRANT.to_owned(),
    );
    let nonce: [u8; 12] = digest("broadcast nonce")[..12].try_into()?;
    let content = encrypt_broadcast(&key, b"broadcast seed payload", &nonce, &context, 1)?;
    let payload = build_broadcast_signing_payload(&SigningPayloadFields {
        version: SCP_PROTOCOL_VERSION,
        context_id: &context,
        author_did: REGISTRANT,
        sequence: 1,
        key_epoch: 0,
        timestamp: 1_700_000_000,
        nonce: &nonce,
        encrypted_content: &content,
        provenance: None,
    })?;
    let signature = SigningKey::from_bytes(&digest("broadcast author"))
        .sign(&payload)
        .to_bytes();
    let envelope = seal_broadcast(
        &key,
        content,
        &nonce,
        &SealBroadcastParams {
            context_id: &context,
            sequence: 1,
            timestamp: 1_700_000_000,
            provenance: None,
            signature,
        },
    )?;
    let bytes = rmp_serde::to_vec(&envelope)?;
    if rmp_serde::from_slice::<BroadcastEnvelope>(&bytes)? != envelope {
        return Err("the broadcast envelope does not read back".into());
    }
    write("fuzz_broadcast_envelope", "seed_sealed_envelope", &bytes)
}

fn main() -> Result<()> {
    let parts = Parts::read()?;

    let with_snapshot = wire(parts.config(parts.checkpoint(), &[3, 4, 5])?)?;
    write(
        "fuzz_context_records",
        "seed_bundle_with_snapshot",
        &bundle_seed(&with_snapshot),
    )?;
    let without = wire(parts.config(Vec::new(), &[0, 1, 2, 3])?)?;
    write(
        "fuzz_context_records",
        "seed_bundle_without_snapshot",
        &bundle_seed(&without),
    )?;
    let read_bans = wire(parts.broadcast()?)?;
    write(
        "fuzz_context_records",
        "seed_bundle_read_bans",
        &bundle_seed(&read_bans),
    )?;

    // A checkpoint of one blob's room puts the bundle past one blob.
    let long_checkpoint: Vec<u8> = parts
        .item
        .iter()
        .copied()
        .cycle()
        .take(MAX_RECORD_CHUNK_BYTES)
        .collect();
    let long = wire(parts.config(long_checkpoint, &[3, 4, 5])?)?;
    write(
        "fuzz_record_carrier",
        "seed_first_blob_bundle",
        &bundle_first_blob(&parts, &long)?,
    )?;

    broadcast_seed(&parts)?;

    let observation = ObservationEvidence::new(parts.entry.clone(), parts.item.clone())?;
    write(
        "fuzz_context_evidence",
        "seed_observation",
        &Evidence::Observation(observation).encode()?,
    )?;

    let record_sig = parts
        .entry
        .get(CHAIN_ENTRY_HEADER_LEN + 4..CHAIN_ENTRY_HEADER_LEN + 4 + RECORD_SIG_LEN)
        .ok_or("Vector 112's entry carries no record signature")?;
    push_seeds(&ScpSignature::decode(
        &record_sig[RECORD_SIG_LEN - SCP_SIGNATURE_BYTES..],
    )?)
}
