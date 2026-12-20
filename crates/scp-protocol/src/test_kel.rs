//! Key-event logs for tests and fuzz targets.
//!
//! An identity whose one root key signs each event, with spec 25's
//! seed-to-scalar rule for every key, and the key state the verdict
//! classifier accepts over its log.

use scp_crypto::p256::{P256SecretKey, SeedLabel, sign_prehash_rfc6979};
use scp_did::{
    CommitmentEntry, CustodyType, EntryRole, FixedCommitment, Identifier, KeyAlgorithm,
    KeyCondition, KeyEntry, KeyRole, NodeUrl,
};
use std::collections::HashSet;
use std::time::SystemTime;

use scp_kel::{
    CommitmentRolloverFields, Continuation, EncodedPreimage, EventPreimage, InceptionFields,
    KeyStateFields, KeyStateSnapshot, ResolutionInput, ResolutionVerdict, ResolvedState,
    RootRecoveryFields, SignatureForm, SignerGroup, SourceExhaustion, SourceRead,
    StandingRootSigning, classify, encode_preimage, prerotation_commitment,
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

/// A key for `index` from a space wider than [`key`]'s 256 seeds: spec 25's
/// seed-to-scalar rule over the seed `0xA5` followed by `index` big-endian,
/// for a log that installs more keys than [`key`] names.
#[must_use]
pub fn wide_key(index: u32) -> P256SecretKey {
    let mut seed = [0xA5; 32];
    seed[28..].copy_from_slice(&index.to_be_bytes());
    P256SecretKey::from_seed(SeedLabel::TestVectorKey, &seed)
}

/// One identity: its root key, the key its standing commitment names, its
/// log, and the digest and snapshot of the log's last event.
///
/// A clone is the same log, which a test extends into a second branch.
#[derive(Clone)]
pub struct Identity {
    root: P256SecretKey,
    /// `None` when the inception committed to a bare commitment
    /// ([`incept_from`]), so no reveal can be written.
    next: Option<P256SecretKey>,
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
    signed_unit(encoded, &[root])
}

/// `BE32(len) ‖ signed preimage ‖ one raw signature per signer`, the
/// signers in the event's group order.
fn signed_unit(encoded: &EncodedPreimage, signers: &[&P256SecretKey]) -> TestResult<Vec<u8>> {
    let signed = encoded.signed_preimage();
    let digest: [u8; 32] = Sha256::digest(&signed).into();
    let mut unit = u32::try_from(signed.len())?.to_be_bytes().to_vec();
    unit.extend_from_slice(&signed);
    for signer in signers {
        unit.extend_from_slice(&sign_prehash_rfc6979(signer, &digest)?);
    }
    Ok(unit)
}

/// A commitment list of the one key `next` at threshold 1.
fn commit_to(next: &P256SecretKey) -> Continuation {
    Continuation::FixesCommitment(FixedCommitment {
        commitments: vec![CommitmentEntry {
            commitment: prerotation_commitment(&next.public_key().to_compressed()),
            custody_type: CustodyType::Software,
            key_algorithm: KeyAlgorithm::EcdsaP256Sha256,
        }],
        next_threshold: 1,
    })
}

/// An inception with one root member at threshold 1, one `#active` key and
/// a commitment to one next key.
///
/// # Errors
///
/// A signing, encoding or key-event-log error, boxed.
pub fn incept(root_seed: u8, active_seed: u8, next_seed: u8) -> TestResult<Identity> {
    incept_committing(
        Inception {
            root: key(root_seed),
            active: point(active_seed),
            host: None,
            commitment: prerotation_commitment(&point(next_seed)),
            custody_type: CustodyType::Software,
        },
        Some(key(next_seed)),
    )
}

/// What [`incept_from`] writes: one root member at threshold 1, one
/// `#active` key, an optional host key with its wrapping key, and a
/// commitment to one next key, every key declared in `custody_type`.
pub struct Inception {
    /// The root member's key, which signs the inception.
    pub root: P256SecretKey,
    /// The `#active` key.
    pub active: [u8; 33],
    /// A host key and its host wrapping key, listed after `#active`.
    pub host: Option<([u8; 33], [u8; 33])>,
    /// The commitment to the next key.
    pub commitment: [u8; 32],
    /// The custody every key declares.
    pub custody_type: CustodyType,
}

/// The inception [`Inception`] describes, signed by its root member.
///
/// # Errors
///
/// A signing, encoding or key-event-log error, boxed.
pub fn incept_from(inception: Inception) -> TestResult<Identity> {
    incept_committing(inception, None)
}

/// [`incept_from`], holding `next`, the key `inception.commitment` commits
/// to, when the caller has it.
fn incept_committing(inception: Inception, next: Option<P256SecretKey>) -> TestResult<Identity> {
    let Inception {
        root,
        active,
        host,
        commitment,
        custody_type,
    } = inception;
    let declared = |key, role| KeyEntry {
        custody_type,
        ..entry(key, role, KeyCondition::Current)
    };
    let mut keys = vec![
        declared(root.public_key().to_compressed(), EntryRole::RootMember),
        declared(active, EntryRole::Active),
    ];
    if let Some((host_key, wrap_key)) = host {
        keys.push(declared(host_key, EntryRole::Host { wrap_key }));
    }
    let snapshot = KeyStateSnapshot {
        root_threshold: 1,
        keys,
        service_key_role: KeyRole::Active,
        delegator: Identifier::ZERO,
    };
    let encoded = encode_preimage(&EventPreimage::inception(InceptionFields {
        root_group: root_group(),
        key_state: snapshot.clone(),
        continuation: Continuation::FixesCommitment(FixedCommitment {
            commitments: vec![CommitmentEntry {
                commitment,
                custody_type,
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
        next,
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
        self.rotate_to(point(active_seed), condition)
    }

    /// [`Self::rotate_dropping`] installing the `#active` key `active`, a
    /// compressed point.
    ///
    /// # Errors
    ///
    /// A signing, encoding or key-event-log error, boxed.
    pub fn rotate_to(self, active: [u8; 33], condition: KeyCondition) -> TestResult<Self> {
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
        snapshot
            .keys
            .push(entry(active, EntryRole::Active, KeyCondition::Current));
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

    /// The key the standing commitment names.
    ///
    /// # Errors
    ///
    /// When the inception committed to a bare commitment, so the fixture
    /// holds no key to reveal.
    fn standing_next(&self) -> TestResult<P256SecretKey> {
        Ok(self
            .next
            .clone()
            .ok_or("the standing commitment names no key this fixture holds")?)
    }

    /// The log extended by a `CommitmentRollover` that reveals the standing
    /// commitment's key, signed by it and by the standing root, and commits
    /// to `next_seed`'s key: the reveal R6 ranks 1 (§9.7.4.2).
    ///
    /// # Errors
    ///
    /// A signing, encoding or key-event-log error, boxed.
    pub fn rollover(mut self, next_seed: u8) -> TestResult<Self> {
        let standing = self.standing_next()?;
        let next = key(next_seed);
        let encoded = encode_preimage(&EventPreimage::commitment_rollover(
            CommitmentRolloverFields {
                identifier: self.identifier,
                sequence: u64::try_from(self.units.len())?,
                predecessor_digest: self.head,
                reveal_group: root_group(),
                standing_root_group: root_group(),
                revealed_keys: vec![standing.public_key().to_compressed()],
                continuation: commit_to(&next),
            },
        ))?;
        self.units
            .push(signed_unit(&encoded, &[&standing, &self.root])?);
        self.head = encoded.event_digest();
        self.next = Some(next);
        Ok(self)
    }

    /// The log extended by a `RootRecovery{CoSigns}` that reveals the
    /// standing commitment's key, installs `root_seed`'s key as the one root
    /// member and `active_seed`'s as `#active`, drops the earlier root and
    /// `#active` keys `Superseded`, and commits to `next_seed`'s key.
    ///
    /// # Errors
    ///
    /// A signing, encoding or key-event-log error, boxed.
    pub fn recover(self, root_seed: u8, active_seed: u8, next_seed: u8) -> TestResult<Self> {
        self.recover_with(root_seed, active_seed, next_seed, true)
    }

    /// [`Self::recover`] as a `RootRecovery{Lost}`: the standing root signs
    /// nothing, so the reveal R6 ranks 2 (§9.7.4.2).
    ///
    /// # Errors
    ///
    /// A signing, encoding or key-event-log error, boxed.
    pub fn recover_lost(self, root_seed: u8, active_seed: u8, next_seed: u8) -> TestResult<Self> {
        self.recover_with(root_seed, active_seed, next_seed, false)
    }

    fn recover_with(
        mut self,
        root_seed: u8,
        active_seed: u8,
        next_seed: u8,
        co_signs: bool,
    ) -> TestResult<Self> {
        let standing = self.standing_next()?;
        let root = key(root_seed);
        let next = key(next_seed);
        let mut keys = vec![
            entry(
                point(root_seed),
                EntryRole::RootMember,
                KeyCondition::Current,
            ),
            entry(point(active_seed), EntryRole::Active, KeyCondition::Current),
        ];
        keys.extend(
            self.snapshot
                .keys
                .iter()
                .filter(|entry| entry.condition == KeyCondition::Current)
                .map(|entry| KeyEntry {
                    condition: KeyCondition::Superseded,
                    ..*entry
                }),
        );
        let snapshot = KeyStateSnapshot {
            keys,
            ..self.snapshot.clone()
        };
        let encoded = encode_preimage(&EventPreimage::root_recovery(RootRecoveryFields {
            identifier: self.identifier,
            sequence: u64::try_from(self.units.len())?,
            predecessor_digest: self.head,
            standing_root_signing: if co_signs {
                StandingRootSigning::CoSigns {
                    standing_root_group: root_group(),
                }
            } else {
                StandingRootSigning::Lost
            },
            reveal_group: root_group(),
            replacement_root_group: root_group(),
            revealed_keys: vec![standing.public_key().to_compressed()],
            key_state: snapshot.clone(),
            continuation: commit_to(&next),
        }))?;
        let signers: &[&P256SecretKey] = if co_signs {
            &[&standing, &root, &self.root]
        } else {
            &[&standing, &root]
        };
        self.units.push(signed_unit(&encoded, signers)?);
        self.head = encoded.event_digest();
        self.root = root;
        self.next = Some(next);
        self.snapshot = snapshot;
        Ok(self)
    }

    /// Each event unit of the log, `BE32(len) ‖ signed preimage ‖ signature
    /// field`, from the inception.
    #[must_use]
    pub fn units(&self) -> &[Vec<u8>] {
        &self.units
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

    /// The key state a first-contact resolution of the log accepts, through
    /// the verdict classifier, the one constructor of a `ResolvedState`
    /// (`03-identity.md` §3.10.10): three listed sources, each read to the
    /// end, serve the log (§9.7.4.2 R11's floor).
    ///
    /// # Errors
    ///
    /// A signing, encoding or key-event-log error, boxed.
    pub fn resolved(&self) -> TestResult<ResolvedState> {
        let listed = ["a", "b", "c"]
            .into_iter()
            .map(|name| NodeUrl::new(&format!("wss://{name}.example/scp/v1")))
            .collect::<Result<HashSet<NodeUrl>, _>>()?;
        let reads: Vec<SourceRead> = listed
            .iter()
            .map(|url| SourceRead {
                url: url.clone(),
                units: self.units.clone(),
                exhaustion: SourceExhaustion::Exhausted,
            })
            .collect();
        let classification = classify(ResolutionInput {
            identifier: self.identifier,
            held: None,
            reads: &reads,
            listed: &listed,
            own_nodes: &HashSet::new(),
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

    /// The one chain a retained log holds after admitting the log's units:
    /// the chain a node admits a record under (§9.10.12), and the chain the
    /// identity's own writer checks its service record under
    /// (`03-identity.md` §3.10.13), with no network read.
    ///
    /// # Errors
    ///
    /// A key-event-log error, boxed.
    pub fn retained(&self) -> TestResult<scp_kel::RetainedChain> {
        let mut log = scp_kel::RetainedLog::new(self.identifier);
        let units: Vec<&[u8]> = self.units.iter().map(Vec::as_slice).collect();
        match log.admit(&units)? {
            scp_kel::HoldOutcome::AcceptedExtended { .. } => {}
            other => return Err(format!("expected the first chain held, got {other:?}").into()),
        }
        let mut chains = log.retained();
        match (chains.pop(), chains.is_empty()) {
            (Some(chain), true) => Ok(chain),
            _ => Err("expected one retained chain".into()),
        }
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
