//! Support for the scp-kel tests (`09-security-model.md` §9.7.4.2): keys
//! derived from test labels, a field writer that applies none of the
//! encoder's refusals, units signed slot by slot, and the base chains the
//! tests extend.
//!
//! Every expected identifier and digest a test compares against is computed
//! here with `sha2` over bytes the test assembled itself; none is a value
//! scp-kel returns. A key's seed is `SHA-256(label)`, so every fixture key
//! is fixed, nonzero and reproducible (§9.5 "Keys from seeds").

use scp_crypto::SignatureContext;
use scp_crypto::composite::{CompositePublicKey, CompositeSigningKey};
use scp_crypto::key_id::{SigningAlgorithm, SigningPublicKey};
use scp_crypto::seed::{CompositeSeed, RecoverySeed};
use scp_crypto::signature_field::ScpSignature;
use scp_crypto::slh_dsa::{SlhDsaPublicKey, SlhDsaSigningKey};
use scp_did::{
    CommitmentEntry, CustodyType, EntryRole, FixedCommitment, Identifier, KeyAlgorithm,
    KeyCondition, KeyRole,
};
use scp_kel::{
    Continuation, EventKind, EventPreimage, IndexedSignature, InstalledRootSet, KeyStateFields,
    KeyStateSnapshot, SignerGroup, SignerGroupRole, SnapshotEntry, StandingRootDeclaration,
    key_event_context, prerotation_commitment, signature_len,
};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

pub type Error = Box<dyn std::error::Error>;

/// `SCP-KEL-EVENT-V1:`, spec 09 §9.7.4.2's event separator.
pub const SEPARATOR: &[u8] = b"SCP-KEL-EVENT-V1:";
/// `SCP-KEL-ID-V1:`, the identifier derivation's separator (`03-identity.md`
/// §3.1).
const ID_SEPARATOR: &[u8] = b"SCP-KEL-ID-V1:";
/// The bytes of a composite public key, the length of one field 13 entry
/// (§9.7.4.2, field 13).
pub const COMPOSITE_KEY_LEN: usize = 2689;
/// The bytes of an SLH-DSA-SHA2-192s public key, the length of one field 8
/// entry (§9.7.4.2, field 8).
pub const RECOVERY_KEY_LEN: usize = 48;

pub fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().into()
}

/// The private half of a fixture key.
enum Signer {
    Composite(Box<CompositeSigningKey>),
    Recovery(Box<SlhDsaSigningKey>),
}

/// One signing key a fixture holds: a composite key for a root member, an
/// `#active` key or a host key, or an SLH-DSA key for a next-set member
/// (§9.7.4.2 "Key algorithm"). Its seed is `SHA-256(label)`.
pub struct Key {
    signer: Signer,
    /// The public key.
    pub public: SigningPublicKey,
    /// The public key's `key_id` (§9.5).
    pub id: [u8; 32],
}

impl Key {
    /// The composite key whose seed is `SHA-256(label)`.
    pub fn composite(label: &str) -> Result<Self, Error> {
        let seed = CompositeSeed::from_bytes(&Zeroizing::new(sha256(&[label.as_bytes()])))?;
        let signing = seed.signing_key()?;
        let public = SigningPublicKey::MlDsa87EcdsaP384Sha512(signing.public_key());
        Ok(Self {
            id: *public.key_id().as_bytes(),
            public,
            signer: Signer::Composite(Box::new(signing)),
        })
    }

    /// The SLH-DSA-SHA2-192s key whose seed is `SHA-256(label)`.
    pub fn recovery(label: &str) -> Result<Self, Error> {
        let seed = RecoverySeed::from_bytes(&Zeroizing::new(sha256(&[label.as_bytes()])))?;
        let signing = seed.signing_key();
        let public = SigningPublicKey::SlhDsaSha2_192s(signing.public_key());
        Ok(Self {
            id: *public.key_id().as_bytes(),
            public,
            signer: Signer::Recovery(Box::new(signing)),
        })
    }

    pub const fn algorithm(&self) -> SigningAlgorithm {
        self.public.algorithm()
    }

    /// The composite public key, as field 13 carries it.
    pub fn composite_key(&self) -> Result<&CompositePublicKey, Error> {
        match &self.public {
            SigningPublicKey::MlDsa87EcdsaP384Sha512(key) => Ok(key),
            SigningPublicKey::SlhDsaSha2_192s(_) => Err("an SLH-DSA key is no composite".into()),
        }
    }

    /// The SLH-DSA public key, as field 8 carries it.
    pub fn recovery_key(&self) -> Result<SlhDsaPublicKey, Error> {
        match &self.public {
            SigningPublicKey::SlhDsaSha2_192s(key) => Ok(*key),
            SigningPublicKey::MlDsa87EcdsaP384Sha512(_) => {
                Err("a composite key is no SLH-DSA key".into())
            }
        }
    }

    /// The key's pre-rotation commitment (§9.7.4.2 definitions).
    pub fn commitment(&self) -> Result<[u8; 32], Error> {
        Ok(prerotation_commitment(&self.recovery_key()?))
    }

    /// The indexed signature over `message` under the key-event context of
    /// the key's algorithm: `Root` for a composite key, `Recovery` for an
    /// SLH-DSA key (§9.7.4.2, the indexed signature).
    pub fn sign(&self, message: &[u8]) -> Result<IndexedSignature, Error> {
        self.sign_under(message, key_event_context(self.algorithm()))
    }

    /// The indexed signature over `message` under `context`.
    pub fn sign_under(
        &self,
        message: &[u8],
        context: SignatureContext,
    ) -> Result<IndexedSignature, Error> {
        Ok(match &self.signer {
            Signer::Composite(key) => {
                IndexedSignature::from(ScpSignature::from_composite(&key.sign(message, context)?)?)
            }
            Signer::Recovery(key) => IndexedSignature::from(&key.sign(message, context)?),
        })
    }
}

/// Every key a fixture signs with, so a signer slot resolves its key from
/// the `key_id` the preimage names.
#[derive(Default)]
pub struct Ring {
    keys: Vec<Key>,
}

impl Ring {
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds the composite key of `label` and returns its `key_id`.
    pub fn composite(&mut self, label: &str) -> Result<[u8; 32], Error> {
        Ok(self.add(Key::composite(label)?))
    }

    /// Adds the SLH-DSA key of `label` and returns its `key_id`.
    pub fn recovery(&mut self, label: &str) -> Result<[u8; 32], Error> {
        Ok(self.add(Key::recovery(label)?))
    }

    /// Adds `key` and returns its `key_id`.
    pub fn add(&mut self, key: Key) -> [u8; 32] {
        let key_id = key.id;
        if self.key(&key_id).is_none() {
            self.keys.push(key);
        }
        key_id
    }

    pub fn key(&self, key_id: &[u8; 32]) -> Option<&Key> {
        self.keys.iter().find(|key| key.id == *key_id)
    }

    /// The key whose `key_id` is `key_id`, or an error naming none.
    pub fn get(&self, key_id: &[u8; 32]) -> Result<&Key, Error> {
        self.key(key_id)
            .ok_or_else(|| "no ring key has that key_id".into())
    }

    /// The composite public keys of `key_ids`, in order, as field 13
    /// carries them.
    pub fn installs(&self, key_ids: &[[u8; 32]]) -> Result<Vec<CompositePublicKey>, Error> {
        key_ids
            .iter()
            .map(|key_id| self.get(key_id)?.composite_key().cloned())
            .collect()
    }

    /// The SLH-DSA public keys of `key_ids`, in order, as field 8 carries
    /// them.
    pub fn reveals(&self, key_ids: &[[u8; 32]]) -> Result<Vec<SlhDsaPublicKey>, Error> {
        key_ids
            .iter()
            .map(|key_id| self.get(key_id)?.recovery_key())
            .collect()
    }

    /// The composite keys of every signing entry `snapshot` installs over
    /// `previous`, in snapshot order: its `Current` signing entries that
    /// `previous` does not list `Current` (§9.7.4.2 **Installation**), and
    /// at the inception (`previous` `None`) every signing entry.
    pub fn installed_by(
        &self,
        previous: Option<&KeyStateSnapshot>,
        snapshot: &KeyStateSnapshot,
    ) -> Result<Vec<CompositePublicKey>, Error> {
        let kept = |key_id: &[u8; 32]| {
            previous.is_some_and(|previous| {
                previous.keys.iter().any(|entry| {
                    entry.is_signing()
                        && entry.key_id == *key_id
                        && entry.condition == KeyCondition::Current
                })
            })
        };
        snapshot
            .keys
            .iter()
            .filter(|entry| {
                entry.is_signing()
                    && entry.condition == KeyCondition::Current
                    && !kept(&entry.key_id)
            })
            .map(|entry| self.get(&entry.key_id)?.composite_key().cloned())
            .collect()
    }
}

/// The signed preimage, `SCP-KEL-EVENT-V1: ‖ fields`.
pub fn signed(fields: &[u8]) -> Vec<u8> {
    [SEPARATOR, fields].concat()
}

/// `SHA-256("SCP-KEL-ID-V1:" ‖ signed preimage)`.
pub fn identifier_of(signed: &[u8]) -> Identifier {
    Identifier::from_bytes(sha256(&[ID_SEPARATOR, signed]))
}

/// `SHA-256(signed preimage)`.
pub fn digest_of(signed: &[u8]) -> [u8; 32] {
    sha256(&[signed])
}

/// The signed preimage a unit carries, read with the test's own length
/// prefix reader.
pub fn signed_of(unit: &[u8]) -> Result<&[u8], Error> {
    let (prefix, rest) = unit.split_first_chunk::<4>().ok_or("unit under 4 bytes")?;
    let len = usize::try_from(u32::from_be_bytes(*prefix))?;
    Ok(rest.get(..len).ok_or("length prefix past the unit")?)
}

/// `BE32(len) ‖ signed ‖ signature field`.
pub fn unit_of(signed: &[u8], signature_field: &[u8]) -> Result<Vec<u8>, Error> {
    let mut unit = u32::try_from(signed.len())?.to_be_bytes().to_vec();
    unit.extend_from_slice(signed);
    unit.extend_from_slice(signature_field);
    Ok(unit)
}

/// One signature slot: the algorithm field 7 names at it, and the key that
/// signs it, or `None` for a slot no key fills.
pub type Slot<'r> = (SigningAlgorithm, Option<&'r Key>);

/// A unit over `fields` whose signature field holds one indexed signature
/// per slot, in group order then index-list order: each slot's key signs the
/// whole signed preimage under its key-event context, and a slot no key
/// fills carries zero bytes at its algorithm's length.
pub fn unit(fields: &[u8], slots: &[Slot<'_>]) -> Result<Vec<u8>, Error> {
    let signed = signed(fields);
    let mut signature_field = Vec::new();
    for (algorithm, key) in slots {
        match key {
            Some(key) => signature_field.extend_from_slice(key.sign(&signed)?.as_bytes()),
            None => signature_field.resize(signature_field.len() + signature_len(*algorithm), 0),
        }
    }
    unit_of(&signed, &signature_field)
}

/// The key each signature slot names, with the algorithm field 7 names at
/// it: a reveal index's key is the revealed key at its position, a K′ or
/// inception root index's is field 9's member, and a root or standing-root
/// index past the inception is `standing`'s member. A slot whose `key_id`
/// no key in `ring` holds is `None`.
pub fn slots<'r>(ring: &'r Ring, preimage: &EventPreimage, standing: &[[u8; 32]]) -> Vec<Slot<'r>> {
    let roles = preimage.signer_group_roles().unwrap_or(&[]);
    let installed: &[[u8; 32]] = preimage
        .installed_root_set
        .as_ref()
        .map_or(&[], |root| root.members.as_slice());
    let mut out = Vec::new();
    for (group, role) in preimage.signer_groups.iter().zip(roles) {
        for (position, index) in group.indices.iter().enumerate() {
            let key_id = match role {
                SignerGroupRole::Reveal => preimage
                    .revealed_keys
                    .get(position)
                    .map(|key| *key.key_id().as_bytes()),
                SignerGroupRole::ReplacementRoot => installed.get(usize::from(*index)).copied(),
                SignerGroupRole::Root if preimage.kind == EventKind::Inception => {
                    installed.get(usize::from(*index)).copied()
                }
                SignerGroupRole::Root | SignerGroupRole::StandingRoot => {
                    standing.get(usize::from(*index)).copied()
                }
            };
            let algorithm = group
                .algorithms
                .get(position)
                .copied()
                .unwrap_or_else(|| role.admits());
            out.push((algorithm, key_id.and_then(|key_id| ring.key(&key_id))));
        }
    }
    out
}

/// A preimage's thirteen fields, segment by segment, written with none of
/// the encoder's refusals, so a fixture carries any value its types hold
/// and a test patches a segment's bytes for a value they cannot.
#[derive(Clone)]
pub struct Wire {
    /// Fields 1 to 5.
    pub head: Vec<u8>,
    /// Field 6, every group's count and indices.
    pub indices: Vec<u8>,
    /// Field 7, every group's count and algorithm bytes.
    pub algorithms: Vec<u8>,
    /// Field 8.
    pub revealed: Vec<u8>,
    /// Field 9.
    pub installed: Vec<u8>,
    /// Field 10.
    pub snapshot: Vec<u8>,
    /// Field 11.
    pub seals: Vec<u8>,
    /// Field 12.
    pub continuation: Vec<u8>,
    /// Field 13.
    pub installed_keys: Vec<u8>,
}

/// Field 1's offset in [`Wire::head`].
pub const KIND_AT: usize = 0;
/// Field 5's offset in [`Wire::head`].
pub const STANDING_ROOT_AT: usize = 73;
/// One snapshot entry's length for every role but `Host`, and the offsets
/// of its discriminators (§9.7.4.2, the key-state snapshot's order).
pub const ENTRY_LEN: usize = 44;
/// A `Host` entry's length: the 44 bytes every entry carries, then its
/// 32-byte `host_wrap_key_id`.
pub const HOST_ENTRY_LEN: usize = 76;
pub const ENTRY_ROLE: usize = 32;
pub const ENTRY_CONDITION: usize = 33;
pub const ENTRY_CUSTODY: usize = 42;
pub const ENTRY_ALGORITHM: usize = 43;

pub fn be32(len: usize) -> [u8; 4] {
    u32::try_from(len).unwrap_or(u32::MAX).to_be_bytes()
}

const fn kind_byte(kind: EventKind) -> u8 {
    match kind {
        EventKind::Inception => 0x01,
        EventKind::KeyState => 0x02,
        EventKind::CommitmentRollover => 0x03,
        EventKind::RootRecovery => 0x04,
    }
}

impl Wire {
    pub fn of(preimage: &EventPreimage) -> Self {
        let mut head = vec![kind_byte(preimage.kind)];
        head.extend_from_slice(preimage.identifier.as_bytes());
        head.extend_from_slice(&preimage.sequence.to_be_bytes());
        head.extend_from_slice(&preimage.predecessor_digest);
        head.push(match preimage.standing_root {
            None => 0x00,
            Some(StandingRootDeclaration::CoSigns) => 0x01,
            Some(StandingRootDeclaration::Lost) => 0x02,
        });
        let mut indices = Vec::new();
        let mut algorithms = Vec::new();
        for group in &preimage.signer_groups {
            indices.extend_from_slice(&be32(group.indices.len()));
            indices.extend_from_slice(&group.indices);
        }
        for group in &preimage.signer_groups {
            algorithms.extend_from_slice(&be32(group.algorithms.len()));
            algorithms.extend(group.algorithms.iter().map(|algorithm| algorithm.to_byte()));
        }
        let mut revealed = be32(preimage.revealed_keys.len()).to_vec();
        for key in &preimage.revealed_keys {
            revealed.extend_from_slice(key.as_bytes());
        }
        let installed = preimage
            .installed_root_set
            .as_ref()
            .map_or_else(|| vec![0; 4], installed_bytes);
        let snapshot = preimage
            .key_state
            .as_ref()
            .map_or_else(|| vec![0; 4], snapshot_bytes);
        let mut seals = be32(preimage.seals.len()).to_vec();
        for seal in &preimage.seals {
            seals.extend_from_slice(seal);
        }
        let continuation = match &preimage.continuation {
            None => vec![0; 4],
            Some(Continuation::Abandons) => vec![0x00],
            Some(Continuation::FixesCommitment(commitment)) => {
                let mut out = vec![0x01];
                out.extend_from_slice(&be32(commitment.commitments.len()));
                for entry in &commitment.commitments {
                    out.extend_from_slice(&entry.commitment);
                    out.push(entry.custody_type.to_byte());
                    out.push(entry.key_algorithm.to_byte());
                }
                out.extend_from_slice(&commitment.next_threshold.to_be_bytes());
                out
            }
        };
        let mut installed_keys = be32(preimage.installed_keys.len()).to_vec();
        for key in &preimage.installed_keys {
            installed_keys.extend_from_slice(key.as_bytes());
        }
        Self {
            head,
            indices,
            algorithms,
            revealed,
            installed,
            snapshot,
            seals,
            continuation,
            installed_keys,
        }
    }

    pub fn fields(&self) -> Vec<u8> {
        [
            self.head.as_slice(),
            &self.indices,
            &self.algorithms,
            &self.revealed,
            &self.installed,
            &self.snapshot,
            &self.seals,
            &self.continuation,
            &self.installed_keys,
        ]
        .concat()
    }

    /// Sets the byte at `offset` of a segment.
    pub fn set(segment: &mut [u8], offset: usize, value: u8) -> Result<(), Error> {
        *segment.get_mut(offset).ok_or("offset past the segment")? = value;
        Ok(())
    }
}

fn installed_bytes(root: &InstalledRootSet) -> Vec<u8> {
    let mut out = be32(root.members.len()).to_vec();
    for member in &root.members {
        out.extend_from_slice(member);
    }
    out.extend_from_slice(&root.threshold.to_be_bytes());
    out
}

fn snapshot_bytes(snapshot: &KeyStateSnapshot) -> Vec<u8> {
    let mut out = snapshot.root_threshold.to_be_bytes().to_vec();
    out.extend_from_slice(&be32(snapshot.keys.len()));
    for entry in &snapshot.keys {
        out.extend_from_slice(&entry.key_id);
        out.push(entry.role.kind().to_byte());
        out.push(entry.condition.to_byte());
        out.extend_from_slice(&entry.compromised_from.to_be_bytes());
        out.push(entry.custody_type.to_byte());
        out.push(entry.key_algorithm.to_byte());
        if let Some(wrap) = entry.role.wrap_key_id() {
            out.extend_from_slice(&wrap);
        }
    }
    out.push(snapshot.service_key_role.to_byte());
    out.extend_from_slice(snapshot.delegator.as_bytes());
    out
}

/// The bytes entry `entry` takes in a snapshot segment: 76 where it holds a
/// wrap key and 44 otherwise, as [`Wire::of`] writes it.
const fn entry_len(entry: &SnapshotEntry) -> usize {
    if entry.role.wrap_key_id().is_some() {
        HOST_ENTRY_LEN
    } else {
        ENTRY_LEN
    }
}

/// The offset of entry `entry`'s byte `at` in a snapshot segment whose
/// entries before it are 44 bytes each, none a `Host` entry.
pub const fn entry_at(entry: usize, at: usize) -> usize {
    8 + entry * ENTRY_LEN + at
}

/// The offset of the service-key role in a snapshot segment.
pub fn service_role_at(snapshot: &KeyStateSnapshot) -> usize {
    8 + snapshot.keys.iter().map(entry_len).sum::<usize>()
}

/// A signing entry for `key_id` in `role`, a composite key held as a passkey.
pub const fn entry(key_id: [u8; 32], role: EntryRole, condition: KeyCondition) -> SnapshotEntry {
    SnapshotEntry {
        key_id,
        role,
        condition,
        compromised_from: 0,
        custody_type: CustodyType::Passkey,
        key_algorithm: KeyAlgorithm::MlDsa87EcdsaP384Sha512,
    }
}

pub const fn current(key_id: [u8; 32], role: EntryRole) -> SnapshotEntry {
    entry(key_id, role, KeyCondition::Current)
}

/// The root member entry for `key_id`.
pub const fn root_member(key_id: [u8; 32]) -> SnapshotEntry {
    current(key_id, EntryRole::RootMember)
}

/// A `Host` entry listing the host key `key_id` with its host wrapping
/// key's `wrapping_key_id`, `wrap_key_id`.
pub const fn host(
    key_id: [u8; 32],
    wrap_key_id: [u8; 32],
    condition: KeyCondition,
) -> SnapshotEntry {
    entry(key_id, EntryRole::Host { wrap_key_id }, condition)
}

/// A `Device` entry listing a device wrapping key's `wrapping_key_id`, an
/// MLKEM1024-P384 key (§9.7.4.2 "Key role").
pub const fn device(wrapping_key_id: [u8; 32], condition: KeyCondition) -> SnapshotEntry {
    SnapshotEntry {
        key_id: wrapping_key_id,
        role: EntryRole::Device,
        condition,
        compromised_from: 0,
        custody_type: CustodyType::Passkey,
        key_algorithm: KeyAlgorithm::MlKem1024P384,
    }
}

/// A snapshot over `keys` with the `Active` service role and no delegator.
pub const fn snapshot(keys: Vec<SnapshotEntry>, root_threshold: u32) -> KeyStateSnapshot {
    KeyStateSnapshot {
        root_threshold,
        keys,
        service_key_role: KeyRole::Active,
        delegator: Identifier::ZERO,
    }
}

/// A commitment list over the SLH-DSA keys `next` names in `ring`, at
/// `next_threshold`.
pub fn fixes(ring: &Ring, next: &[[u8; 32]], next_threshold: u32) -> Result<Continuation, Error> {
    Ok(Continuation::FixesCommitment(FixedCommitment {
        commitments: next
            .iter()
            .map(|key_id| {
                Ok(CommitmentEntry {
                    commitment: ring.get(key_id)?.commitment()?,
                    custody_type: CustodyType::Passkey,
                    key_algorithm: KeyAlgorithm::SlhDsaSha2_192s,
                })
            })
            .collect::<Result<_, Error>>()?,
        next_threshold,
    }))
}

/// A group naming `indices`, each under the algorithm `role` admits.
pub fn group(role: SignerGroupRole, indices: &[u8]) -> SignerGroup {
    SignerGroup {
        indices: indices.to_vec(),
        algorithms: vec![role.admits(); indices.len()],
    }
}

/// A root-indexed group (root, K′ or standing root) naming `indices`.
pub fn root_group(indices: &[u8]) -> SignerGroup {
    group(SignerGroupRole::Root, indices)
}

/// The reveal group naming `indices`.
pub fn reveal_group(indices: &[u8]) -> SignerGroup {
    group(SignerGroupRole::Reveal, indices)
}

/// A served chain: the identifier, the units in served order, the root
/// standing at its head, and the snapshot standing at its head.
#[derive(Clone)]
pub struct Base {
    pub name: &'static str,
    pub identifier: Identifier,
    pub units: Vec<Vec<u8>>,
    /// The head's digest, computed here.
    pub head: [u8; 32],
    /// The `key_id`s of the root standing at the head, which a successor's
    /// root or standing-root group indexes.
    pub root: Vec<[u8; 32]>,
    /// The snapshot standing at the head (R8), which a successor's key list
    /// and field 13 are read against.
    pub snapshot: KeyStateSnapshot,
}

impl Base {
    pub fn refs(&self) -> Vec<&[u8]> {
        self.units.iter().map(Vec::as_slice).collect()
    }

    /// The served units followed by `unit`.
    pub fn with<'a>(&'a self, unit: &'a [u8]) -> Vec<&'a [u8]> {
        let mut units = self.refs();
        units.push(unit);
        units
    }

    pub fn len(&self) -> u64 {
        u64::try_from(self.units.len()).unwrap_or(u64::MAX)
    }

    /// The chain extended by `preimage`'s unit `unit`, over `fields`.
    pub fn then(&self, preimage: &EventPreimage, fields: &[u8], unit: Vec<u8>) -> Self {
        let mut next = self.clone();
        next.units.push(unit);
        next.head = digest_of(&signed(fields));
        if let Some(root) = &preimage.installed_root_set {
            next.root.clone_from(&root.members);
        }
        if let Some(snapshot) = &preimage.key_state {
            next.snapshot = snapshot.clone();
        }
        next
    }

    /// The chain extended by `preimage`, signed by every key it names past
    /// this chain's head.
    pub fn extend(&self, ring: &Ring, preimage: &EventPreimage) -> Result<Self, Error> {
        let wire = Wire::of(preimage);
        let unit = sign_wire(ring, self, preimage, &wire)?;
        Ok(self.then(preimage, &wire.fields(), unit))
    }
}

/// A fixture inception, signed by every root index its group names.
pub fn inception_base(
    name: &'static str,
    ring: &Ring,
    preimage: &EventPreimage,
) -> Result<Base, Error> {
    let fields = Wire::of(preimage).fields();
    let unit = unit(&fields, &slots(ring, preimage, &[]))?;
    let signed = signed(&fields);
    Ok(Base {
        name,
        identifier: identifier_of(&signed),
        units: vec![unit],
        head: digest_of(&signed),
        root: preimage
            .installed_root_set
            .as_ref()
            .map_or_default(|root| root.members.clone()),
        snapshot: preimage
            .key_state
            .clone()
            .ok_or("an inception carries a snapshot")?,
    })
}

/// An inception installing `roots` at `root_threshold` and `active`, its
/// root group naming `signers`, continuing with `continuation`. Field 13
/// carries every root member's and the `#active` key's composite key from
/// `ring`.
pub fn inception(
    ring: &Ring,
    roots: &[[u8; 32]],
    root_threshold: u32,
    signers: &[u8],
    active: [u8; 32],
    continuation: Continuation,
) -> Result<EventPreimage, Error> {
    let mut keys: Vec<SnapshotEntry> = roots.iter().map(|root| root_member(*root)).collect();
    keys.push(current(active, EntryRole::Active));
    let key_state = snapshot(keys, root_threshold);
    Ok(EventPreimage::inception(scp_kel::InceptionFields {
        root_group: root_group(signers),
        installed_keys: ring.installed_by(None, &key_state)?,
        key_state,
        continuation,
    }))
}

/// A fixture: a base chain at its inception, the ring holding every key it
/// names, and the `key_id`s of its root members, its `#active` key and its
/// next-set members, in the order the inception lists them.
pub struct Fixture {
    pub ring: Ring,
    pub base: Base,
    pub roots: Vec<[u8; 32]>,
    pub active: [u8; 32],
    pub next: Vec<[u8; 32]>,
}

/// The fixture inception `name` builds: `roots` root labels at
/// `root_threshold` signed by `signers`, the `#active` label, and the
/// next-set labels `next` committed at `next_threshold`. Every label is
/// prefixed by `name`, so two fixtures share no key.
pub fn fixture(
    name: &'static str,
    roots: &[&str],
    root_threshold: u32,
    signers: &[u8],
    next: &[&str],
    next_threshold: u32,
) -> Result<Fixture, Error> {
    let mut ring = Ring::new();
    let roots = roots
        .iter()
        .map(|label| ring.composite(&format!("{name}-{label}")))
        .collect::<Result<Vec<_>, _>>()?;
    let active = ring.composite(&format!("{name}-active"))?;
    let next = next
        .iter()
        .map(|label| ring.recovery(&format!("{name}-{label}")))
        .collect::<Result<Vec<_>, _>>()?;
    let continuation = fixes(&ring, &next, next_threshold)?;
    let preimage = inception(&ring, &roots, root_threshold, signers, active, continuation)?;
    let base = inception_base(name, &ring, &preimage)?;
    Ok(Fixture {
        ring,
        base,
        roots,
        active,
        next,
    })
}

/// F1: a 1-of-1 root committing to two next keys at next threshold 1, so
/// one reveal leaves the other member unrevealed.
pub fn f1() -> Result<Fixture, Error> {
    fixture("f1", &["root"], 1, &[0], &["next-0", "next-1"], 1)
}

/// F2: a 1-of-2 root, committing to two next keys at next threshold 2.
pub fn f2() -> Result<Fixture, Error> {
    fixture(
        "f2",
        &["root-a", "root-b"],
        1,
        &[0],
        &["next-0", "next-1"],
        2,
    )
}

/// F3: a 2-of-3 root, committing to two next keys at next threshold 2.
pub fn f3() -> Result<Fixture, Error> {
    fixture(
        "f3",
        &["root-a", "root-b", "root-c"],
        2,
        &[0, 1],
        &["next-0", "next-1"],
        2,
    )
}

/// A `KeyState` at the position after `base`'s head, naming root index 0,
/// carrying `snapshot`, with field 13 holding the composite keys `snapshot`
/// installs over `base`'s snapshot.
pub fn key_state_on(
    ring: &Ring,
    base: &Base,
    snapshot: KeyStateSnapshot,
) -> Result<EventPreimage, Error> {
    Ok(EventPreimage::key_state(KeyStateFields {
        identifier: base.identifier,
        sequence: base.len(),
        predecessor_digest: base.head,
        root_group: root_group(&[0]),
        installed_keys: ring.installed_by(Some(&base.snapshot), &snapshot)?,
        key_state: snapshot,
        seals: Vec::new(),
    }))
}

/// `before` with `#active` rotated to `active`: its other `Current` entries
/// kept in order, the new key `Current` after them, and every `Current`
/// `#active` of `before` listed `Superseded` last. It is a legal successor
/// of `before` wherever `active` names a key no earlier event listed.
pub fn rotated(before: &KeyStateSnapshot, active: [u8; 32]) -> KeyStateSnapshot {
    let is_current = |entry: &&SnapshotEntry| entry.condition == KeyCondition::Current;
    let mut keys: Vec<SnapshotEntry> = before
        .keys
        .iter()
        .filter(is_current)
        .filter(|entry| entry.role != EntryRole::Active)
        .copied()
        .collect();
    keys.push(current(active, EntryRole::Active));
    keys.extend(
        before
            .keys
            .iter()
            .filter(is_current)
            .filter(|entry| entry.role == EntryRole::Active)
            .map(|entry| SnapshotEntry {
                condition: KeyCondition::Superseded,
                ..*entry
            }),
    );
    KeyStateSnapshot {
        keys,
        ..before.clone()
    }
}

/// Sets field 10 and, for a kind that installs a root, field 9 to the
/// snapshot's root set, as the constructors do. Field 13 is left as it was.
pub fn set_snapshot(preimage: &mut EventPreimage, snapshot: KeyStateSnapshot) {
    if preimage.installed_root_set.is_some() {
        preimage.installed_root_set = Some(snapshot.root_set());
    }
    preimage.key_state = Some(snapshot);
}

/// Flips the low bit of `unit[offset]`.
pub fn flip(unit: &[u8], offset: usize) -> Result<Vec<u8>, Error> {
    let mut out = unit.to_vec();
    let byte = out.get_mut(offset).ok_or("offset past the unit")?;
    *byte ^= 0x01;
    Ok(out)
}

/// The offset of a unit's signature field.
pub fn signature_field_at(unit: &[u8]) -> Result<usize, Error> {
    Ok(4 + signed_of(unit)?.len())
}

/// A `KeyRole` byte no registered role takes.
pub const UNKNOWN_BYTE: u8 = 0x7F;

/// A unit over `preimage`'s fields, each signature slot signed by the key
/// it names past `base`'s head.
pub fn sign_on(ring: &Ring, base: &Base, preimage: &EventPreimage) -> Result<Vec<u8>, Error> {
    sign_wire(ring, base, preimage, &Wire::of(preimage))
}

/// A unit over `wire`'s fields, with the slots `preimage` names.
pub fn sign_wire(
    ring: &Ring,
    base: &Base,
    preimage: &EventPreimage,
    wire: &Wire,
) -> Result<Vec<u8>, Error> {
    unit(&wire.fields(), &slots(ring, preimage, &base.root))
}

/// An inception unit, signed by the root members its field 9 installs.
pub fn sign_inception(ring: &Ring, preimage: &EventPreimage) -> Result<Vec<u8>, Error> {
    sign_inception_wire(ring, preimage, &Wire::of(preimage))
}

pub fn sign_inception_wire(
    ring: &Ring,
    preimage: &EventPreimage,
    wire: &Wire,
) -> Result<Vec<u8>, Error> {
    unit(&wire.fields(), &slots(ring, preimage, &[]))
}

/// A `CommitmentRollover` after `base`'s head: it reveals `revealed` under
/// the reveal group naming `reveal`, co-signed by the standing root at
/// index 0, and continues with `continuation`.
pub fn rollover_on(
    ring: &Ring,
    base: &Base,
    reveal: &[u8],
    revealed: &[[u8; 32]],
    continuation: Continuation,
) -> Result<EventPreimage, Error> {
    Ok(EventPreimage::commitment_rollover(
        scp_kel::CommitmentRolloverFields {
            identifier: base.identifier,
            sequence: base.len(),
            predecessor_digest: base.head,
            reveal_group: reveal_group(reveal),
            standing_root_group: root_group(&[0]),
            revealed_keys: ring.reveals(revealed)?,
            continuation,
        },
    ))
}

/// A `RootRecovery` after `base`'s head: it reveals `revealed` under
/// `reveal`, installs `k_prime` at `k_threshold` with `active`, drops every
/// key `Current` at `base`'s head as `Superseded`, and continues with
/// `continuation`. Field 13 carries K′'s and `active`'s composite keys.
pub struct Recovery<'a> {
    pub ring: &'a Ring,
    pub base: &'a Base,
    pub signing: scp_kel::StandingRootSigning,
    pub reveal: &'a [u8],
    pub revealed: &'a [[u8; 32]],
    pub k_prime: &'a [[u8; 32]],
    pub k_threshold: u32,
    pub active: [u8; 32],
    pub continuation: Continuation,
}

impl Recovery<'_> {
    pub fn preimage(self) -> Result<EventPreimage, Error> {
        let mut keys: Vec<SnapshotEntry> = self
            .k_prime
            .iter()
            .map(|member| root_member(*member))
            .collect();
        keys.push(current(self.active, EntryRole::Active));
        keys.extend(
            self.base
                .snapshot
                .keys
                .iter()
                .filter(|entry| entry.condition == KeyCondition::Current)
                .map(|entry| SnapshotEntry {
                    condition: KeyCondition::Superseded,
                    ..*entry
                }),
        );
        let key_state = snapshot(keys, self.k_threshold);
        let indices: Vec<u8> = (0..self.k_prime.len())
            .map(u8::try_from)
            .collect::<Result<_, _>>()?;
        Ok(EventPreimage::root_recovery(scp_kel::RootRecoveryFields {
            identifier: self.base.identifier,
            sequence: self.base.len(),
            predecessor_digest: self.base.head,
            standing_root_signing: self.signing,
            reveal_group: reveal_group(self.reveal),
            replacement_root_group: root_group(&indices),
            revealed_keys: self.ring.reveals(self.revealed)?,
            installed_keys: self
                .ring
                .installed_by(Some(&self.base.snapshot), &key_state)?,
            key_state,
            continuation: self.continuation,
        }))
    }
}

/// A row that holds a field the kind requires to be its sentinel.
pub type SentinelCase = (&'static str, u8, fn(&mut EventPreimage));
