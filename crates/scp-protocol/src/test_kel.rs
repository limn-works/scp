//! Key-event logs for tests and fuzz targets.
//!
//! An identity whose one root key signs each event, with spec 25's
//! seed-to-scalar rule for every key, and the key state the verdict
//! classifier accepts over its log.

#![cfg(any(test, feature = "testing"))]

use scp_crypto::p256::{P256SecretKey, SeedLabel, sign_prehash_rfc6979};
use scp_did::{
    CommitmentEntry, CustodyType, EntryRole, FixedCommitment, Identifier, KeyAlgorithm,
    KeyCondition, KeyEntry, KeyRole, NodeUrl,
};
use std::collections::HashSet;
use std::time::{Duration, SystemTime};

use scp_kel::{
    CommitmentRolloverFields, Continuation, EncodedPreimage, EventPreimage, InceptionFields,
    KeyStateFields, KeyStateSnapshot, ResolutionInput, ResolutionVerdict, ResolvedState,
    RootRecoveryFields, SignatureForm, SignerGroup, SignerGroupRole, SourceExhaustion, SourceRead,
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

/// [`point`] as the checked point a host assignment holds.
#[must_use]
pub fn host_point(seed: u8) -> crate::context::CompressedPoint {
    crate::context::CompressedPoint::from(&key(seed).public_key())
}

/// One identity: its root key, the next key its standing commitment names
/// when the builder knows it, its log, and the digest and snapshot of the
/// log's last event.
///
/// A clone is the same log, which a test extends into a second branch.
#[derive(Clone)]
pub struct Identity {
    root: P256SecretKey,
    /// `None` after [`incept_from`], which receives only the commitment.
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

/// `BE32(len) ‖ signed preimage ‖` one raw signature per signer, in signer
/// group order.
fn unit(encoded: &EncodedPreimage, signers: &[&P256SecretKey]) -> TestResult<Vec<u8>> {
    let signed = encoded.signed_preimage();
    let digest: [u8; 32] = Sha256::digest(&signed).into();
    let mut unit = u32::try_from(signed.len())?.to_be_bytes().to_vec();
    unit.extend_from_slice(&signed);
    for signer in signers {
        unit.extend_from_slice(&sign_prehash_rfc6979(signer, &digest)?);
    }
    Ok(unit)
}

/// A commitment to the one next key `next_seed` names, at threshold 1.
fn fixes(next_seed: u8) -> Continuation {
    Continuation::FixesCommitment(FixedCommitment {
        commitments: vec![CommitmentEntry {
            commitment: prerotation_commitment(&point(next_seed)),
            custody_type: CustodyType::Software,
            key_algorithm: KeyAlgorithm::EcdsaP256Sha256,
        }],
        next_threshold: 1,
    })
}

/// `entry` listed in `condition`, a `Compromised` entry naming `sequence`
/// as its `from`, as §9.12 step 1 has a controller write it.
const fn dropped_at(entry: KeyEntry, condition: KeyCondition, sequence: u64) -> KeyEntry {
    KeyEntry {
        condition,
        compromised_from: if matches!(condition, KeyCondition::Compromised) {
            sequence
        } else {
            0
        },
        ..entry
    }
}

/// An inception with one root member at threshold 1, one `#active` key and
/// a commitment to one next key.
///
/// # Errors
///
/// A signing, encoding or key-event-log error, boxed.
pub fn incept(root_seed: u8, active_seed: u8, next_seed: u8) -> TestResult<Identity> {
    let mut identity = incept_from(Inception {
        root: key(root_seed),
        active: point(active_seed),
        host: None,
        commitment: prerotation_commitment(&point(next_seed)),
        custody_type: CustodyType::Software,
    })?;
    identity.next = Some(key(next_seed));
    Ok(identity)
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
        units: vec![unit(&encoded, &[&root])?],
        head: encoded.event_digest(),
        root,
        next: None,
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
        snapshot.keys.extend(
            dropped
                .into_iter()
                .map(|entry| dropped_at(entry, condition, sequence)),
        );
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

    /// The log extended by a `KeyState` that keeps every other `Current`
    /// entry and lists the `Host` entry of `host_seed`'s key in `condition`;
    /// a `Compromised` entry names this event's own sequence as its `from`.
    /// R3 discards a `Superseded` drop that installs no successor in the
    /// role, so a `Superseded` host key goes through [`Self::rotate_host`].
    ///
    /// # Errors
    ///
    /// A signing, encoding or key-event-log error, boxed, and an error when
    /// no `Current` `Host` entry lists that key.
    pub fn drop_host(self, host_seed: u8, condition: KeyCondition) -> TestResult<Self> {
        let sequence = u64::try_from(self.units.len())?;
        let (kept, host) = self.without_current_host(host_seed)?;
        let mut snapshot = self.snapshot.clone();
        snapshot.keys = kept;
        snapshot.keys.push(dropped_at(host, condition, sequence));
        self.append(snapshot)
    }

    /// The log extended by a `KeyState` that keeps every other `Current`
    /// entry, installs `new_seed`'s key as a `Host` entry with
    /// `point(new_wrap_seed)` as its host wrapping key, and drops
    /// `old_seed`'s host key `Superseded`.
    ///
    /// # Errors
    ///
    /// A signing, encoding or key-event-log error, boxed, and an error when
    /// no `Current` `Host` entry lists `old_seed`'s key.
    pub fn rotate_host(self, old_seed: u8, new_seed: u8, new_wrap_seed: u8) -> TestResult<Self> {
        let (kept, old) = self.without_current_host(old_seed)?;
        let mut snapshot = self.snapshot.clone();
        snapshot.keys = kept;
        snapshot.keys.push(entry(
            point(new_seed),
            EntryRole::Host {
                wrap_key: point(new_wrap_seed),
            },
            KeyCondition::Current,
        ));
        snapshot
            .keys
            .push(dropped_at(old, KeyCondition::Superseded, 0));
        self.append(snapshot)
    }

    /// The log extended by a `RootRecovery{CoSigns}` that reveals the key
    /// the standing commitment names, installs `new_root_seed`'s key as the
    /// one root member, commits to `next_seed`'s key, and drops the old root
    /// member `Superseded`. With `active_seed`, it installs that key as
    /// `#active` and drops the old `#active` `Superseded`; with `None`, it
    /// keeps the `#active` key `Current`. Every other `Current` entry stays.
    /// The revealed key, the new root and the old root sign, in that group
    /// order (§9.7.4.2).
    ///
    /// # Errors
    ///
    /// A signing, encoding or key-event-log error, boxed, and an error when
    /// the identity came from [`incept_from`], which knows no next key.
    pub fn recover(
        self,
        new_root_seed: u8,
        active_seed: Option<u8>,
        next_seed: u8,
    ) -> TestResult<Self> {
        self.recover_with(new_root_seed, active_seed, next_seed, true)
    }

    /// [`Self::recover`] as a `RootRecovery{Lost}`: the standing root signs
    /// nothing, so the reveal R6 ranks 2 (§9.7.4.2).
    ///
    /// # Errors
    ///
    /// As [`Self::recover`].
    pub fn recover_lost(
        self,
        new_root_seed: u8,
        active_seed: Option<u8>,
        next_seed: u8,
    ) -> TestResult<Self> {
        self.recover_with(new_root_seed, active_seed, next_seed, false)
    }

    /// The log extended by a `RootRecovery`, `co_signs` choosing `CoSigns`
    /// or `Lost`.
    fn recover_with(
        mut self,
        new_root_seed: u8,
        active_seed: Option<u8>,
        next_seed: u8,
        co_signs: bool,
    ) -> TestResult<Self> {
        let new_root = key(new_root_seed);
        let (dropped, kept): (Vec<KeyEntry>, Vec<KeyEntry>) = self
            .snapshot
            .keys
            .iter()
            .copied()
            .filter(|entry| entry.condition == KeyCondition::Current)
            .partition(|entry| {
                entry.role == EntryRole::RootMember
                    || (active_seed.is_some() && entry.role == EntryRole::Active)
            });
        let mut snapshot = self.snapshot.clone();
        snapshot.keys = kept;
        snapshot.keys.push(entry(
            point(new_root_seed),
            EntryRole::RootMember,
            KeyCondition::Current,
        ));
        if let Some(seed) = active_seed {
            snapshot
                .keys
                .push(entry(point(seed), EntryRole::Active, KeyCondition::Current));
        }
        snapshot.keys.extend(
            dropped
                .into_iter()
                .map(|entry| dropped_at(entry, KeyCondition::Superseded, 0)),
        );
        let next = self
            .next
            .as_ref()
            .ok_or("recover reveals the next key, and incept_from received only its commitment")?;
        let preimage = EventPreimage::root_recovery(RootRecoveryFields {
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
            revealed_keys: vec![next.public_key().to_compressed()],
            key_state: snapshot.clone(),
            continuation: fixes(next_seed),
        });
        let roles = preimage
            .signer_group_roles()
            .ok_or("a RootRecovery names its signer groups")?;
        let signers: Vec<&P256SecretKey> = roles
            .iter()
            .map(|role| match role {
                SignerGroupRole::Reveal => next,
                SignerGroupRole::ReplacementRoot => &new_root,
                SignerGroupRole::Root | SignerGroupRole::StandingRoot => &self.root,
            })
            .collect();
        let encoded = encode_preimage(&preimage)?;
        let unit = unit(&encoded, &signers)?;
        self.units.push(unit);
        self.head = encoded.event_digest();
        self.snapshot = snapshot;
        self.root = new_root;
        self.next = Some(key(next_seed));
        Ok(self)
    }

    /// The log extended by a `CommitmentRollover` that reveals the key the
    /// standing commitment names, signed by it and by the standing root, and
    /// commits to `next_seed`'s key: the reveal R6 ranks 1 (§9.7.4.2).
    ///
    /// # Errors
    ///
    /// A signing, encoding or key-event-log error, boxed, and an error when
    /// the identity came from [`incept_from`], which knows no next key.
    pub fn rollover(mut self, next_seed: u8) -> TestResult<Self> {
        let next = self
            .next
            .as_ref()
            .ok_or("rollover reveals the next key, and incept_from received only its commitment")?;
        let encoded = encode_preimage(&EventPreimage::commitment_rollover(
            CommitmentRolloverFields {
                identifier: self.identifier,
                sequence: u64::try_from(self.units.len())?,
                predecessor_digest: self.head,
                reveal_group: root_group(),
                standing_root_group: root_group(),
                revealed_keys: vec![next.public_key().to_compressed()],
                continuation: fixes(next_seed),
            },
        ))?;
        let unit = unit(&encoded, &[next, &self.root])?;
        self.units.push(unit);
        self.head = encoded.event_digest();
        self.next = Some(key(next_seed));
        Ok(self)
    }

    /// The log extended by an abandoning `CommitmentRollover`: it reveals
    /// the key the standing commitment names, signed by it and by the
    /// standing root, and declares the identity terminal (§9.7.4.2 R4), so
    /// the key state from it on carries an `Abandoned` commitment.
    ///
    /// # Errors
    ///
    /// A signing, encoding or key-event-log error, boxed, and an error when
    /// the identity came from [`incept_from`], which knows no next key.
    pub fn abandon(mut self) -> TestResult<Self> {
        let next = self
            .next
            .take()
            .ok_or("abandon reveals the next key, and incept_from received only its commitment")?;
        let encoded = encode_preimage(&EventPreimage::commitment_rollover(
            CommitmentRolloverFields {
                identifier: self.identifier,
                sequence: u64::try_from(self.units.len())?,
                predecessor_digest: self.head,
                reveal_group: root_group(),
                standing_root_group: root_group(),
                revealed_keys: vec![next.public_key().to_compressed()],
                continuation: Continuation::Abandons,
            },
        ))?;
        let unit = unit(&encoded, &[&next, &self.root])?;
        self.units.push(unit);
        self.head = encoded.event_digest();
        Ok(self)
    }

    /// Every `Current` entry but the `Host` entry of `host_seed`'s key, in
    /// snapshot order, and that entry.
    fn without_current_host(&self, host_seed: u8) -> TestResult<(Vec<KeyEntry>, KeyEntry)> {
        let host_key = point(host_seed);
        let (hosts, kept): (Vec<KeyEntry>, Vec<KeyEntry>) = self
            .snapshot
            .keys
            .iter()
            .copied()
            .filter(|entry| entry.condition == KeyCondition::Current)
            .partition(|entry| {
                entry.key == host_key && matches!(entry.role, EntryRole::Host { .. })
            });
        let [host] = <[KeyEntry; 1]>::try_from(hosts)
            .map_err(|_| "no single Current Host entry lists the key")?;
        Ok((kept, host))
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
        self.units.push(unit(&encoded, &[&self.root])?);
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
        self.resolved_at(SystemTime::now())
    }

    /// As [`Self::resolved`], resolved at `now`: a state resolved more than
    /// the §9.18.7 freshness bound before a verifier reads it is stale.
    ///
    /// # Errors
    ///
    /// As [`Self::resolved`].
    pub fn resolved_at(&self, now: SystemTime) -> TestResult<ResolvedState> {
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
            now,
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

/// The two instants a freshness test reads a state resolved at `at` at.
///
/// They are (`09-security-model.md` §9.18.7) the last instant before
/// `MAX_ATTESTATION_KEY_RESOLUTION_STALENESS` has passed, at which the state
/// is fresh, and the instant the bound has passed exactly, at which it is
/// not: a state exactly the bound old is not fresh, so a test that reads
/// the second fails under a comparison that admits the bound itself.
#[must_use]
pub fn freshness_edges(at: SystemTime) -> (SystemTime, SystemTime) {
    let bound = Duration::from_secs(scp_kel::constants::MAX_ATTESTATION_KEY_RESOLUTION_STALENESS);
    (at + bound - Duration::from_nanos(1), at + bound)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The entry the head's key state lists for `key`.
    fn listed(state: &ResolvedState, key: &[u8; 33]) -> TestResult<KeyEntry> {
        Ok(*state
            .key_state()
            .keys
            .iter()
            .find(|entry| entry.key == *key)
            .ok_or("the head lists the key")?)
    }

    /// `drop_host` lists the host key `Retired` or `Compromised` at its own
    /// sequence, and a `Compromised` drop names that sequence as `from`.
    #[test]
    fn drop_host_lists_the_host_key_in_its_condition() -> TestResult {
        for condition in [KeyCondition::Retired, KeyCondition::Compromised] {
            let dropped = incept(0x01, 0x02, 0x03)?
                .install_hosts(&[(0x04, 0x05), (0x06, 0x07)])?
                .drop_host(0x04, condition)?;
            let state = dropped.resolved()?;
            assert_eq!(listed(&state, &point(0x04))?.condition, condition);
            assert_eq!(
                listed(&state, &point(0x06))?.condition,
                KeyCondition::Current
            );
            assert_eq!(
                state.compromised_from(&point(0x04)),
                (condition == KeyCondition::Compromised).then_some(2)
            );
        }
        Ok(())
    }

    /// `rotate_host` installs the new pair `Current` and drops the old host
    /// key `Superseded`.
    #[test]
    fn rotate_host_installs_the_new_pair_and_supersedes_the_old() -> TestResult {
        let rotated = incept(0x01, 0x02, 0x03)?
            .install_hosts(&[(0x04, 0x05)])?
            .rotate_host(0x04, 0x08, 0x09)?;
        let state = rotated.resolved()?;
        let new = listed(&state, &point(0x08))?;
        assert_eq!(new.condition, KeyCondition::Current);
        assert_eq!(
            new.role,
            EntryRole::Host {
                wrap_key: point(0x09)
            }
        );
        assert_eq!(
            listed(&state, &point(0x04))?.condition,
            KeyCondition::Superseded
        );
        Ok(())
    }

    /// `recover` with `None` keeps the `#active` key `Current` and the host
    /// keys standing; with a seed it supersedes the old `#active`. Both
    /// replace the root, and a second recovery reveals the key the first
    /// committed to.
    #[test]
    fn recover_replaces_the_root_and_keeps_or_replaces_active() -> TestResult {
        let kept = incept(0x01, 0x02, 0x03)?
            .install_hosts(&[(0x04, 0x05)])?
            .recover(0x0a, None, 0x0b)?;
        let state = kept.resolved()?;
        assert_eq!(state.head_sequence(), 2);
        assert_eq!(listed(&state, &point(0x0a))?.role, EntryRole::RootMember);
        assert_eq!(
            listed(&state, &point(0x02))?.condition,
            KeyCondition::Current
        );
        assert_eq!(
            listed(&state, &point(0x04))?.condition,
            KeyCondition::Current
        );
        assert_eq!(
            listed(&state, &point(0x01))?.condition,
            KeyCondition::Superseded
        );

        let replaced = incept(0x01, 0x02, 0x03)?
            .recover(0x0a, Some(0x0c), 0x0b)?
            .recover(0x0d, None, 0x0e)?;
        let state = replaced.resolved()?;
        assert_eq!(state.head_sequence(), 2);
        for (seed, condition) in [
            (0x0a, KeyCondition::Superseded),
            (0x0c, KeyCondition::Current),
            (0x0d, KeyCondition::Current),
        ] {
            assert_eq!(listed(&state, &point(seed))?.condition, condition);
        }
        assert_eq!(
            listed(&state, &point(0x0c))?.condition,
            KeyCondition::Current
        );
        Ok(())
    }
}
