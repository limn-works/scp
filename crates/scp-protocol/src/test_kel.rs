//! Key-event logs for tests and fuzz targets.
//!
//! An identity whose one root key signs each event, with spec 25's
//! seed-to-scalar rule for every key, and the key state the verdict
//! classifier accepts over its log.

use scp_crypto::p256::{P256SecretKey, SeedLabel, sign_prehash_rfc6979};
use scp_did::{
    CommitmentEntry, CustodyType, EntryRole, FixedCommitment, Identifier, KeyAlgorithm,
    KeyCondition, KeyEntry, KeyRole,
};
use std::time::SystemTime;

use scp_kel::{
    Continuation, EncodedPreimage, EventPreimage, InceptionFields, KeyStateFields,
    KeyStateSnapshot, OperatorProof, ResolutionInput, ResolutionVerdict, ResolvedState,
    RetainedChain, RetainedLog, SignatureForm, SignerGroup, SourceExhaustion, SourceRead, classify,
    encode_preimage, prerotation_commitment,
};
use sha2::{Digest, Sha256};

/// A test's result, with any error boxed.
pub type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

/// The P-256 key spec 25 derives from 32 bytes of `seed`.
#[must_use]
pub fn key(seed: u8) -> P256SecretKey {
    P256SecretKey::from_seed(SeedLabel::TestVectorKey, &[seed; 32])
}

/// The compressed point of [`key`].
#[must_use]
pub fn point(seed: u8) -> [u8; 33] {
    key(seed).public_key().to_compressed()
}

/// One identity: its root key, its log, and the digest and snapshot of the
/// log's last event.
pub struct Identity {
    root: P256SecretKey,
    /// The identity's identifier.
    pub identifier: Identifier,
    units: Vec<Vec<u8>>,
    /// The preimage digest of the log's last event, the identity's
    /// `key_state_head` after it.
    pub head: [u8; 32],
    snapshot: KeyStateSnapshot,
}

const fn entry(key: [u8; 33], role: EntryRole, condition: KeyCondition) -> KeyEntry {
    KeyEntry {
        key,
        role,
        condition,
        compromised_from: 0,
        custody_type: CustodyType::Software,
        key_algorithm: KeyAlgorithm::EcdsaP256Sha256,
    }
}

fn root_group() -> SignerGroup {
    SignerGroup {
        indices: vec![0],
        forms: vec![SignatureForm::Raw],
    }
}

/// `BE32(len) ‖ signed preimage ‖ the root key's raw signature`.
fn unit(encoded: &EncodedPreimage, root: &P256SecretKey) -> TestResult<Vec<u8>> {
    let signed = encoded.signed_preimage();
    let signature = sign_prehash_rfc6979(root, &Sha256::digest(&signed).into())?;
    let mut unit = u32::try_from(signed.len())?.to_be_bytes().to_vec();
    unit.extend_from_slice(&signed);
    unit.extend_from_slice(&signature);
    Ok(unit)
}

/// An inception with one root member at threshold 1, one `#active` key and
/// a commitment to one next key.
///
/// # Errors
///
/// A signing, encoding or key-event-log error, boxed.
pub fn incept(root_seed: u8, active_seed: u8, next_seed: u8) -> TestResult<Identity> {
    let root = key(root_seed);
    let snapshot = KeyStateSnapshot {
        root_threshold: 1,
        keys: vec![
            entry(
                point(root_seed),
                EntryRole::RootMember,
                KeyCondition::Current,
            ),
            entry(point(active_seed), EntryRole::Active, KeyCondition::Current),
        ],
        witnesses: vec![Identifier::from_bytes([0x77; 32])],
        witnessing_interval: 3600,
        service_key_role: KeyRole::Active,
        delegator: Identifier::ZERO,
    };
    let encoded = encode_preimage(&EventPreimage::inception(InceptionFields {
        root_group: root_group(),
        key_state: snapshot.clone(),
        continuation: Continuation::FixesCommitment(FixedCommitment {
            commitments: vec![CommitmentEntry {
                commitment: prerotation_commitment(&point(next_seed)),
                custody_type: CustodyType::Software,
                key_algorithm: KeyAlgorithm::EcdsaP256Sha256,
            }],
            next_threshold: 1,
        }),
    }))?;
    let identifier = encoded
        .inception_identifier()
        .ok_or("an inception derives its identifier")?;
    Ok(Identity {
        units: vec![unit(&encoded, &root)?],
        head: encoded.event_digest(),
        root,
        identifier,
        snapshot,
    })
}

impl Identity {
    /// The log extended by a `KeyState` that installs `active_seed`'s key and
    /// drops every earlier `#active` key `Superseded`, in R3's snapshot
    /// order: kept entries, the installed key, the dropped entries.
    ///
    /// # Errors
    ///
    /// A signing, encoding or key-event-log error, boxed.
    pub fn rotate(self, active_seed: u8) -> TestResult<Self> {
        self.rotate_dropping(active_seed, KeyCondition::Superseded)
    }

    /// [`Self::rotate`] with every earlier `#active` key dropped in
    /// `condition`; a `Compromised` entry names this event's own sequence as
    /// its `from`, as §9.12 step 1 has a controller write it.
    ///
    /// # Errors
    ///
    /// A signing, encoding or key-event-log error, boxed.
    pub fn rotate_dropping(self, active_seed: u8, condition: KeyCondition) -> TestResult<Self> {
        let sequence = u64::try_from(self.units.len())?;
        // A key list names the keys `Current` here and the keys this event
        // drops (§9.7.4.2 R8), so an entry an earlier event dropped is not
        // carried.
        let (dropped, kept): (Vec<KeyEntry>, Vec<KeyEntry>) = self
            .snapshot
            .keys
            .iter()
            .copied()
            .filter(|entry| entry.condition == KeyCondition::Current)
            .partition(|entry| entry.role == EntryRole::Active);
        let mut snapshot = self.snapshot.clone();
        snapshot.keys = kept;
        snapshot.keys.push(entry(
            point(active_seed),
            EntryRole::Active,
            KeyCondition::Current,
        ));
        snapshot
            .keys
            .extend(dropped.into_iter().map(|entry| KeyEntry {
                condition,
                compromised_from: if condition == KeyCondition::Compromised {
                    sequence
                } else {
                    0
                },
                ..entry
            }));
        self.append(snapshot)
    }

    /// The log extended by a `KeyState` that keeps every `Current` entry and
    /// installs one `Host` key per `(key_seed, wrap_seed)` pair, each `Current`
    /// with `point(wrap_seed)` as its host wrapping key.
    ///
    /// # Errors
    ///
    /// A signing, encoding or key-event-log error, boxed.
    pub fn install_hosts(self, hosts: &[(u8, u8)]) -> TestResult<Self> {
        let mut snapshot = self.snapshot.clone();
        snapshot
            .keys
            .retain(|entry| entry.condition == KeyCondition::Current);
        snapshot
            .keys
            .extend(hosts.iter().map(|&(key_seed, wrap_seed)| {
                entry(
                    point(key_seed),
                    EntryRole::Host {
                        wrap_key: point(wrap_seed),
                    },
                    KeyCondition::Current,
                )
            }));
        self.append(snapshot)
    }

    /// The log extended by a root-signed `KeyState` carrying `snapshot`.
    fn append(mut self, snapshot: KeyStateSnapshot) -> TestResult<Self> {
        let encoded = encode_preimage(&EventPreimage::key_state(KeyStateFields {
            identifier: self.identifier,
            sequence: u64::try_from(self.units.len())?,
            predecessor_digest: self.head,
            root_group: root_group(),
            key_state: snapshot.clone(),
            seals: Vec::new(),
        }))?;
        self.units.push(unit(&encoded, &self.root)?);
        self.head = encoded.event_digest();
        self.snapshot = snapshot;
        Ok(self)
    }

    /// The key state a first-contact resolution of the log accepts.
    ///
    /// It comes through the verdict classifier, the one constructor of a
    /// `ResolvedState` (`03-identity.md` §3.10.10): two sources, read to the
    /// end under two distinct proven operator keys, serve the log (§9.7.4.2
    /// R11's floor).
    ///
    /// # Errors
    ///
    /// A signing, encoding or key-event-log error, boxed.
    pub fn resolved(&self) -> TestResult<ResolvedState> {
        let source = |name: &str, operator: u8| SourceRead {
            name: name.to_owned(),
            units: self.units.clone(),
            exhaustion: SourceExhaustion::Exhausted,
            proof: OperatorProof::Verified {
                operator_key: [operator; 33],
            },
        };
        let classification = classify(ResolutionInput {
            identifier: self.identifier,
            held: None,
            reads: &[source("relay-a", 0x02), source("relay-b", 0x03)],
            now: SystemTime::now(),
        })?;
        match classification.verdict {
            ResolutionVerdict::Adopted { .. } | ResolutionVerdict::Confirmed => {}
            other => return Err(format!("expected Adopted, got {other:?}").into()),
        }
        classification
            .key_state
            .ok_or_else(|| "an Adopted verdict carries a key state".into())
    }

    /// The log as a validating store holds it: every unit admitted as one
    /// frame by a `RetainedLog`, the one constructor of a `RetainedChain`
    /// (`03-identity.md` §3.10.10).
    ///
    /// # Errors
    ///
    /// A signing, encoding or key-event-log error, boxed.
    pub fn retained(&self) -> TestResult<RetainedChain> {
        let mut log = RetainedLog::new(self.identifier);
        let units: Vec<&[u8]> = self.units.iter().map(Vec::as_slice).collect();
        let _: scp_kel::HoldOutcome = log.admit(&units)?;
        let [retained] = <[RetainedChain; 1]>::try_from(log.retained())
            .map_err(|held| format!("expected one retained chain, got {}", held.len()))?;
        Ok(retained)
    }
}

/// The replayed state, which no resolution accepted, reaches only this
/// crate's own tests: the `testing` surface other crates and the fuzz
/// targets build against hands out only states a resolution accepted
/// (`03-identity.md` §3.10.10).
#[cfg(test)]
impl Identity {
    /// The one chain of the unforked log `validate_entry` accepts.
    fn chain(&self) -> TestResult<scp_kel::ValidatedChain> {
        let units: Vec<&[u8]> = self.units.iter().map(Vec::as_slice).collect();
        let validation = scp_kel::validate_entry(&self.identifier, &units);
        if !validation.discarded.is_empty() {
            return Err(format!("discarded {:?}", validation.discarded).into());
        }
        match validation.verdict {
            scp_kel::EntryVerdict::Valid { chains } => chains
                .single()
                .cloned()
                .ok_or_else(|| format!("expected one chain, got {chains:?}").into()),
            other => Err(format!("expected a valid chain, got {other:?}").into()),
        }
    }

    /// The replay of [`Self::chain`] at its head.
    ///
    /// # Errors
    ///
    /// A signing, encoding or key-event-log error, boxed.
    pub fn replayed(&self) -> TestResult<scp_kel::ReplayedState> {
        Ok(scp_kel::replay(&self.chain()?))
    }
}
