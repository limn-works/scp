//! Key-event logs for tests and fuzz targets.
//!
//! An identity whose one composite root key signs each event, every key
//! derived from a one-byte seed repeated 32 times (`09-security-model.md`
//! §9.5 "Keys from seeds"), and the key state the verdict classifier accepts
//! over its log.

#![cfg(any(test, feature = "testing"))]

use scp_crypto::SignatureContext;
use scp_crypto::composite::{CompositePublicKey, CompositeSigningKey};
use scp_crypto::key_id::SigningAlgorithm;
use scp_crypto::mlkem1024p384::{MlKem1024P384PublicKey, derive_key_pair};
use scp_crypto::seed::{CompositeSeed, RecoverySeed};
use scp_crypto::signature_field::ScpSignature;
use scp_crypto::slh_dsa::SlhDsaSigningKey;
use scp_did::{
    CommitmentEntry, CustodyType, EntryRole, FixedCommitment, Identifier, KeyAlgorithm,
    KeyCondition, KeyRole, NodeUrl,
};
use std::collections::HashSet;
use std::time::{Duration, SystemTime};
use zeroize::Zeroizing;

use scp_kel::{
    CommitmentRolloverFields, Continuation, EncodedPreimage, EventPreimage, InceptionFields,
    IndexedSignature, KeyStateFields, KeyStateSnapshot, ResolutionInput, ResolutionVerdict,
    ResolvedState, RootRecoveryFields, SignerGroup, SignerGroupRole, SnapshotEntry,
    SourceExhaustion, SourceRead, StandingRootSigning, classify, encode_preimage,
    prerotation_commitment,
};

use crate::crypto::hpke::mlkem1024p384::wrapping_key_id;

/// A test's result, with any error boxed.
pub type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

/// The composite key whose 32-byte seed is `seed` repeated
/// (`09-security-model.md` §9.5 "Keys from seeds"); seed 0 is the all-zero
/// seed, which the seed rule refuses.
///
/// # Errors
///
/// A seed or key-derivation error, boxed.
pub fn key(seed: u8) -> TestResult<CompositeSigningKey> {
    Ok(CompositeSeed::from_bytes(&Zeroizing::new([seed; 32]))?.signing_key()?)
}

/// The public half of [`key`].
///
/// # Errors
///
/// As [`key`].
pub fn public_key(seed: u8) -> TestResult<CompositePublicKey> {
    Ok(key(seed)?.public_key())
}

/// The `key_id` of [`key`] (§9.5).
///
/// # Errors
///
/// As [`key`].
pub fn key_id(seed: u8) -> TestResult<[u8; 32]> {
    Ok(*public_key(seed)?.key_id().as_bytes())
}

/// The MLKEM1024-P384 host wrapping key derived from `seed` repeated 32
/// times (`05-contexts.md` §5.16.5 "Host key").
///
/// # Errors
///
/// A key-derivation error, boxed.
pub fn wrap_key(seed: u8) -> TestResult<MlKem1024P384PublicKey> {
    Ok(derive_key_pair(&[seed; 32])?.public_key())
}

/// The `wrapping_key_id` of [`wrap_key`] (§9.5).
///
/// # Errors
///
/// As [`wrap_key`].
pub fn wrap_key_id(seed: u8) -> TestResult<[u8; 32]> {
    Ok(*wrapping_key_id(&wrap_key(seed)?).as_bytes())
}

/// The SLH-DSA-SHA2-192s next-set key whose seed is `seed` repeated
/// (§9.7.4.2 "Key algorithm").
fn next_key(seed: u8) -> TestResult<SlhDsaSigningKey> {
    Ok(RecoverySeed::from_bytes(&Zeroizing::new([seed; 32]))?.signing_key())
}

/// The pre-rotation commitment to [`next_key`]'s public key.
///
/// # Errors
///
/// A seed error, boxed.
pub fn commitment(seed: u8) -> TestResult<[u8; 32]> {
    Ok(prerotation_commitment(&next_key(seed)?.public_key()))
}

/// One identity: the seed of its root key, the seed of the next key its
/// standing commitment names when the builder knows it, its log, and the
/// digest and snapshot of the log's last event.
///
/// A clone is the same log, which a test extends into a second branch.
#[derive(Clone)]
pub struct Identity {
    root: u8,
    /// `None` after [`incept_from`], which receives only the commitment.
    next: Option<u8>,
    /// The identity's identifier.
    pub identifier: Identifier,
    units: Vec<Vec<u8>>,
    /// The preimage digest of the log's last event, the identity's
    /// `key_state_head` after it.
    pub head: [u8; 32],
    snapshot: KeyStateSnapshot,
}

/// A `Current` composite-key entry for `key` in `role`.
fn entry(key: &CompositePublicKey, role: EntryRole, custody_type: CustodyType) -> SnapshotEntry {
    SnapshotEntry {
        key_id: *key.key_id().as_bytes(),
        role,
        condition: KeyCondition::Current,
        compromised_from: 0,
        custody_type,
        key_algorithm: KeyAlgorithm::MlDsa87EcdsaP384Sha512,
    }
}

/// The one-member composite root group, index 0.
fn root_group() -> SignerGroup {
    SignerGroup {
        indices: vec![0],
        algorithms: vec![SigningAlgorithm::MlDsa87EcdsaP384Sha512],
    }
}

/// The one-member SLH-DSA reveal group, index 0.
fn reveal_group() -> SignerGroup {
    SignerGroup {
        indices: vec![0],
        algorithms: vec![SigningAlgorithm::SlhDsaSha2_192s],
    }
}

/// One key that signs an event slot.
enum Signer<'a> {
    Composite(&'a CompositeSigningKey),
    Recovery(&'a SlhDsaSigningKey),
}

/// `BE32(len) ‖ signed preimage ‖` one indexed signature per signer, in
/// signer group order, each over the whole signed preimage under its
/// algorithm's key-event context (§9.7.4.2, "Indexed signature").
fn unit(encoded: &EncodedPreimage, signers: &[Signer<'_>]) -> TestResult<Vec<u8>> {
    let signed = encoded.signed_preimage();
    let mut unit = u32::try_from(signed.len())?.to_be_bytes().to_vec();
    unit.extend_from_slice(&signed);
    for signer in signers {
        let signature = match signer {
            Signer::Composite(key) => IndexedSignature::from(ScpSignature::from_composite(
                &key.sign(&signed, SignatureContext::Root)?,
            )?),
            Signer::Recovery(key) => {
                IndexedSignature::from(&key.sign(&signed, SignatureContext::Recovery)?)
            }
        };
        unit.extend_from_slice(signature.as_bytes());
    }
    Ok(unit)
}

/// A commitment to `commitment`, one next key at threshold 1.
fn fixes_commitment(commitment: [u8; 32], custody_type: CustodyType) -> Continuation {
    Continuation::FixesCommitment(FixedCommitment {
        commitments: vec![CommitmentEntry {
            commitment,
            custody_type,
            key_algorithm: KeyAlgorithm::SlhDsaSha2_192s,
        }],
        next_threshold: 1,
    })
}

/// `entry` listed in `condition`, a `Compromised` entry naming `sequence`
/// as its `from`, as §9.12 step 1 has a controller write it.
const fn dropped_at(entry: SnapshotEntry, condition: KeyCondition, sequence: u64) -> SnapshotEntry {
    SnapshotEntry {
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
/// a commitment to one next key, each named by its seed.
///
/// # Errors
///
/// A signing, encoding or key-event-log error, boxed.
pub fn incept(root_seed: u8, active_seed: u8, next_seed: u8) -> TestResult<Identity> {
    let mut identity = incept_from(Inception {
        root: root_seed,
        active: public_key(active_seed)?,
        host: None,
        commitment: commitment(next_seed)?,
        custody_type: CustodyType::Software,
    })?;
    identity.next = Some(next_seed);
    Ok(identity)
}

/// What [`incept_from`] writes.
///
/// It is one root member at threshold 1, one `#active` key, an optional host key with its host wrapping key's
/// `wrapping_key_id`, and a commitment to one next key, every key declared
/// in `custody_type`.
pub struct Inception {
    /// The seed of the root member's key ([`key`]), which signs the
    /// inception.
    pub root: u8,
    /// The `#active` key.
    pub active: CompositePublicKey,
    /// A host key and its host wrapping key's `wrapping_key_id`, listed
    /// after `#active`.
    pub host: Option<(CompositePublicKey, [u8; 32])>,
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
    let root_key = key(root)?;
    let root_public = root_key.public_key();
    let mut keys = vec![
        entry(&root_public, EntryRole::RootMember, custody_type),
        entry(&active, EntryRole::Active, custody_type),
    ];
    let mut installed_keys = vec![root_public, active];
    if let Some((host_key, wrap_key_id)) = host {
        keys.push(entry(
            &host_key,
            EntryRole::Host { wrap_key_id },
            custody_type,
        ));
        installed_keys.push(host_key);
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
        continuation: fixes_commitment(commitment, custody_type),
        installed_keys,
    }))?;
    let identifier = encoded
        .inception_identifier()
        .ok_or("an inception derives its identifier")?;
    Ok(Identity {
        units: vec![unit(&encoded, &[Signer::Composite(&root_key)])?],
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
        self.rotate_to(public_key(active_seed)?, condition)
    }

    /// [`Self::rotate_dropping`] installing the `#active` key `active`.
    ///
    /// # Errors
    ///
    /// A signing, encoding or key-event-log error, boxed.
    pub fn rotate_to(
        self,
        active: CompositePublicKey,
        condition: KeyCondition,
    ) -> TestResult<Self> {
        let sequence = u64::try_from(self.units.len())?;
        // A key list names the keys `Current` here and the keys this event
        // drops (§9.7.4.2 R8), so an entry an earlier event dropped is not
        // carried.
        let (dropped, kept): (Vec<SnapshotEntry>, Vec<SnapshotEntry>) = self
            .current()
            .partition(|entry| entry.role == EntryRole::Active);
        let mut snapshot = self.snapshot.clone();
        snapshot.keys = kept;
        snapshot
            .keys
            .push(entry(&active, EntryRole::Active, CustodyType::Software));
        snapshot.keys.extend(
            dropped
                .into_iter()
                .map(|entry| dropped_at(entry, condition, sequence)),
        );
        self.append(snapshot, vec![active])
    }

    /// The log extended by a `KeyState` that keeps every `Current` entry and
    /// installs one `Host` key per `(key_seed, wrap_seed)` pair, each
    /// `Current`, with the [`key`] of `key_seed` as its key and the
    /// [`wrap_key_id`] of `wrap_seed` as its host wrapping key's id.
    ///
    /// # Errors
    ///
    /// A signing, encoding or key-event-log error, boxed.
    pub fn install_hosts(self, hosts: &[(u8, u8)]) -> TestResult<Self> {
        let mut snapshot = self.snapshot.clone();
        snapshot.keys = self.current().collect();
        let mut installed = Vec::with_capacity(hosts.len());
        for &(key_seed, wrap_seed) in hosts {
            let host = public_key(key_seed)?;
            snapshot.keys.push(entry(
                &host,
                EntryRole::Host {
                    wrap_key_id: wrap_key_id(wrap_seed)?,
                },
                CustodyType::Software,
            ));
            installed.push(host);
        }
        self.append(snapshot, installed)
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
        self.append(snapshot, Vec::new())
    }

    /// The log extended by a `KeyState` that keeps every other `Current`
    /// entry, installs `new_seed`'s key as a `Host` entry with
    /// the [`wrap_key_id`] of `new_wrap_seed` as its host wrapping key's id, and
    /// drops `old_seed`'s host key `Superseded`.
    ///
    /// # Errors
    ///
    /// A signing, encoding or key-event-log error, boxed, and an error when
    /// no `Current` `Host` entry lists `old_seed`'s key.
    pub fn rotate_host(self, old_seed: u8, new_seed: u8, new_wrap_seed: u8) -> TestResult<Self> {
        let (kept, old) = self.without_current_host(old_seed)?;
        let host = public_key(new_seed)?;
        let mut snapshot = self.snapshot.clone();
        snapshot.keys = kept;
        snapshot.keys.push(entry(
            &host,
            EntryRole::Host {
                wrap_key_id: wrap_key_id(new_wrap_seed)?,
            },
            CustodyType::Software,
        ));
        snapshot
            .keys
            .push(dropped_at(old, KeyCondition::Superseded, 0));
        self.append(snapshot, vec![host])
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
        let new_root = key(new_root_seed)?;
        let old_root = key(self.root)?;
        let (dropped, kept): (Vec<SnapshotEntry>, Vec<SnapshotEntry>) =
            self.current().partition(|entry| {
                entry.role == EntryRole::RootMember
                    || (active_seed.is_some() && entry.role == EntryRole::Active)
            });
        let mut snapshot = self.snapshot.clone();
        snapshot.keys = kept;
        let new_root_public = new_root.public_key();
        snapshot.keys.push(entry(
            &new_root_public,
            EntryRole::RootMember,
            CustodyType::Software,
        ));
        let mut installed_keys = vec![new_root_public];
        if let Some(seed) = active_seed {
            let active = public_key(seed)?;
            snapshot
                .keys
                .push(entry(&active, EntryRole::Active, CustodyType::Software));
            installed_keys.push(active);
        }
        snapshot.keys.extend(
            dropped
                .into_iter()
                .map(|entry| dropped_at(entry, KeyCondition::Superseded, 0)),
        );
        let next = next_key(self.next.ok_or(
            "recover reveals the next key, and incept_from received only its commitment",
        )?)?;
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
            reveal_group: reveal_group(),
            replacement_root_group: root_group(),
            revealed_keys: vec![next.public_key()],
            key_state: snapshot.clone(),
            continuation: fixes_commitment(commitment(next_seed)?, CustodyType::Software),
            installed_keys,
        });
        let roles = preimage
            .signer_group_roles()
            .ok_or("a RootRecovery names its signer groups")?;
        let signers: Vec<Signer<'_>> = roles
            .iter()
            .map(|role| match role {
                SignerGroupRole::Reveal => Signer::Recovery(&next),
                SignerGroupRole::ReplacementRoot => Signer::Composite(&new_root),
                SignerGroupRole::Root | SignerGroupRole::StandingRoot => {
                    Signer::Composite(&old_root)
                }
            })
            .collect();
        let encoded = encode_preimage(&preimage)?;
        let unit = unit(&encoded, &signers)?;
        self.units.push(unit);
        self.head = encoded.event_digest();
        self.snapshot = snapshot;
        self.root = new_root_seed;
        self.next = Some(next_seed);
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
        let next = next_key(self.next.ok_or(
            "rollover reveals the next key, and incept_from received only its commitment",
        )?)?;
        let encoded = encode_preimage(&EventPreimage::commitment_rollover(
            CommitmentRolloverFields {
                identifier: self.identifier,
                sequence: u64::try_from(self.units.len())?,
                predecessor_digest: self.head,
                reveal_group: reveal_group(),
                standing_root_group: root_group(),
                revealed_keys: vec![next.public_key()],
                continuation: fixes_commitment(commitment(next_seed)?, CustodyType::Software),
            },
        ))?;
        let root = key(self.root)?;
        let unit = unit(
            &encoded,
            &[Signer::Recovery(&next), Signer::Composite(&root)],
        )?;
        self.units.push(unit);
        self.head = encoded.event_digest();
        self.next = Some(next_seed);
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
        let next = next_key(self.next.take().ok_or(
            "abandon reveals the next key, and incept_from received only its commitment",
        )?)?;
        let encoded = encode_preimage(&EventPreimage::commitment_rollover(
            CommitmentRolloverFields {
                identifier: self.identifier,
                sequence: u64::try_from(self.units.len())?,
                predecessor_digest: self.head,
                reveal_group: reveal_group(),
                standing_root_group: root_group(),
                revealed_keys: vec![next.public_key()],
                continuation: Continuation::Abandons,
            },
        ))?;
        let root = key(self.root)?;
        let unit = unit(
            &encoded,
            &[Signer::Recovery(&next), Signer::Composite(&root)],
        )?;
        self.units.push(unit);
        self.head = encoded.event_digest();
        Ok(self)
    }

    /// The snapshot's `Current` entries, in snapshot order.
    fn current(&self) -> impl Iterator<Item = SnapshotEntry> + '_ {
        self.snapshot
            .keys
            .iter()
            .copied()
            .filter(|entry| entry.condition == KeyCondition::Current)
    }

    /// Every `Current` entry but the `Host` entry of `host_seed`'s key, in
    /// snapshot order, and that entry.
    fn without_current_host(
        &self,
        host_seed: u8,
    ) -> TestResult<(Vec<SnapshotEntry>, SnapshotEntry)> {
        let host_key_id = key_id(host_seed)?;
        let (hosts, kept): (Vec<SnapshotEntry>, Vec<SnapshotEntry>) =
            self.current().partition(|entry| {
                entry.key_id == host_key_id && matches!(entry.role, EntryRole::Host { .. })
            });
        let [host] = <[SnapshotEntry; 1]>::try_from(hosts)
            .map_err(|_| "no single Current Host entry lists the key")?;
        Ok((kept, host))
    }

    /// Each event unit of the log, `BE32(len) ‖ signed preimage ‖ signature
    /// field`, from the inception.
    #[must_use]
    pub fn units(&self) -> &[Vec<u8>] {
        &self.units
    }

    /// The log extended by a root-signed `KeyState` carrying `snapshot`,
    /// whose field 13 carries `installed_keys`: the public key of each entry
    /// the event installs, in snapshot order (§9.7.4.2 field 13).
    fn append(
        mut self,
        snapshot: KeyStateSnapshot,
        installed_keys: Vec<CompositePublicKey>,
    ) -> TestResult<Self> {
        let encoded = encode_preimage(&EventPreimage::key_state(KeyStateFields {
            identifier: self.identifier,
            sequence: u64::try_from(self.units.len())?,
            predecessor_digest: self.head,
            root_group: root_group(),
            key_state: snapshot.clone(),
            seals: Vec::new(),
            installed_keys,
        }))?;
        let root = key(self.root)?;
        self.units
            .push(unit(&encoded, &[Signer::Composite(&root)])?);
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
    use scp_did::KeyEntry;

    /// The entry the head's key state lists for the key of `key_id`.
    fn listed(state: &ResolvedState, key_id: &[u8; 32]) -> TestResult<KeyEntry> {
        Ok(state
            .key_state()
            .keys
            .iter()
            .find(|entry| entry.key_id == *key_id)
            .cloned()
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
            assert_eq!(listed(&state, &key_id(0x04)?)?.condition, condition);
            assert_eq!(
                listed(&state, &key_id(0x06)?)?.condition,
                KeyCondition::Current
            );
            assert_eq!(
                state.compromised_from(&key_id(0x04)?),
                (condition == KeyCondition::Compromised).then_some(2)
            );
        }
        Ok(())
    }

    /// `rotate_host` installs the new pair `Current`, carrying the new host
    /// key's public key, and drops the old host key `Superseded`.
    #[test]
    fn rotate_host_installs_the_new_pair_and_supersedes_the_old() -> TestResult {
        let rotated = incept(0x01, 0x02, 0x03)?
            .install_hosts(&[(0x04, 0x05)])?
            .rotate_host(0x04, 0x08, 0x09)?;
        let state = rotated.resolved()?;
        let new = listed(&state, &key_id(0x08)?)?;
        assert_eq!(new.condition, KeyCondition::Current);
        assert_eq!(
            new.role,
            EntryRole::Host {
                wrap_key_id: wrap_key_id(0x09)?
            }
        );
        assert_eq!(
            new.public_key,
            Some(scp_crypto::key_id::SigningPublicKey::MlDsa87EcdsaP384Sha512(public_key(0x08)?))
        );
        assert_eq!(
            listed(&state, &key_id(0x04)?)?.condition,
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
        assert_eq!(listed(&state, &key_id(0x0a)?)?.role, EntryRole::RootMember);
        for (seed, condition) in [
            (0x02, KeyCondition::Current),
            (0x04, KeyCondition::Current),
            (0x01, KeyCondition::Superseded),
        ] {
            assert_eq!(listed(&state, &key_id(seed)?)?.condition, condition);
        }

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
            assert_eq!(listed(&state, &key_id(seed)?)?.condition, condition);
        }
        Ok(())
    }
}
