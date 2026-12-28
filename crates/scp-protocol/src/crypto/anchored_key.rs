//! The signer keys §9.7.1's log-anchored and current-key classes name, read
//! from the signer's key-event log as a party resolved it.
//!
//! Sources: `09-security-model.md` §9.7.1 log-anchored and current-key rows;
//! §9.7.4.2 R8; `03-identity.md` §3.10.10 `ResolvedState`.
//!
//! A verifier that takes a bare key trusts its caller to have read the key
//! at the right position of the right identity's log. These functions read
//! the key from a [`ChainView`]: a `ResolvedState`, which only the verdict
//! classifier constructs, or a `RetainedChain`, which only a validating
//! store's log constructs. They refuse another identity's state and a head
//! off its chain.
//!
//! Every reader of a key takes a [`FreshState`], which only
//! [`FreshState::check`] builds, from a [`Resolution`] and the reader's
//! current time: §9.7.1 has every class arm check the freshness of the key
//! state it reads, because an older state can list as `Current` a key a
//! later event dropped.

use std::time::SystemTime;

use scp_crypto::composite::CompositePublicKey;
use scp_crypto::key_id::SigningPublicKey;
use scp_did::{EntryRole, Identifier, KeyCondition, KeyEntry};
use scp_kel::{ChainView, ResolvedState, RetainedChain, is_fresh_at};

/// The `#active` key a log-anchored signature verifies under, and whether
/// the signer's chain lists that key `Compromised`.
///
/// §9.7.1 accepts a log-anchored artifact under a key its chain lists
/// `Compromised{from: N}` only when the verifier holds a first-seen record
/// for it, so a caller matches on this type and refuses
/// [`Self::Compromised`] unless it holds one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum AnchoredKey {
    /// No event of the chain lists the key `Compromised`.
    Uncompromised(CompositePublicKey),
    /// An event of the chain lists the key `Compromised{from}`.
    Compromised {
        /// The key, `Current` at the artifact's `key_state_head`.
        key: CompositePublicKey,
        /// The position the entry names.
        from: u64,
    },
}

/// Why a signer's key could not be read from the resolved key state handed
/// in.
///
/// No variant carries bytes from the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AnchoredKeyError {
    /// The resolved log's inception derives another identifier than the
    /// signer the object names.
    #[error("the resolved key state is another identity's")]
    IdentityMismatch,
    /// The object's key-state head names no event of the signer's resolved
    /// chain.
    #[error("key_state_head names no event of the signer's chain")]
    HeadNotOnChain,
    /// The key state lists no single `Current` `#active` key, or that
    /// entry carries no composite public key (§9.5).
    #[error("the signer's #active key is not one composite key")]
    ActiveKey,
    /// The key state lists the named `key_id` in no `Current` `Host` entry,
    /// or that entry carries no composite public key.
    #[error("the named host key is not Current in a host role")]
    HostKeyNotCurrent,
    /// The key state's resolution is older than
    /// `MAX_ATTESTATION_KEY_RESOLUTION_STALENESS` at the reader's `now`, or
    /// `now` precedes it (`09-security-model.md` §9.7.1, §9.18.7): no class
    /// reads a key from a stale state.
    #[error("the signer's key state is not fresh")]
    StaleKeyState,
}

/// The private half of [`Resolution`], so only this crate names a chain's
/// resolution instant.
mod resolution {
    pub trait Sealed {}
}

/// A key-event log read at a known instant: a party's resolution, or a
/// chain a node read from its own store (`09-security-model.md` §9.18.7).
///
/// Only this crate implements it, for [`ResolvedState`], whose instant is
/// its resolution's, and for [`ReadChain`].
pub trait Resolution: resolution::Sealed {
    /// The chain the resolution read.
    type Chain: ChainView + ?Sized;

    /// The chain.
    fn chain(&self) -> &Self::Chain;

    /// Whether the chain, fetched and verified at its resolution instant,
    /// is fresh at `now` (§9.18.7).
    fn is_fresh(&self, now: SystemTime) -> bool;
}

impl resolution::Sealed for ResolvedState {}

impl Resolution for ResolvedState {
    type Chain = Self;

    fn chain(&self) -> &Self {
        self
    }

    fn is_fresh(&self, now: SystemTime) -> bool {
        Self::is_fresh(self, now)
    }
}

/// A chain a node retains, with the instant the node read it from its own
/// store (`09-security-model.md` §9.6.3, "What a node keeps").
///
/// A node's admission applies no freshness bound: its store holds only the
/// events published to that node and can lack a later key drop for any
/// length of time, so its read is no resolution (§9.7.1), and a chain
/// stamped at the read passes [`FreshState::check`] by construction. The
/// bound is not needed there, because the admission decides no reader's
/// acceptance and every reader checks freshness on its own resolution.
/// Only the node's admission path builds one, which the structural test
/// `read_chain_built_only_by_node_admission` checks over every crate.
#[derive(Debug, Clone)]
pub struct ReadChain {
    chain: RetainedChain,
    read_at: SystemTime,
}

impl ReadChain {
    /// `chain`, read from the node's store at `read_at`.
    #[must_use]
    pub const fn new(chain: RetainedChain, read_at: SystemTime) -> Self {
        Self { chain, read_at }
    }

    /// The chain.
    #[must_use]
    pub const fn retained(&self) -> &RetainedChain {
        &self.chain
    }

    /// The chain, without its read instant.
    #[must_use]
    pub fn into_retained(self) -> RetainedChain {
        self.chain
    }
}

impl resolution::Sealed for ReadChain {}

impl Resolution for ReadChain {
    type Chain = RetainedChain;

    fn chain(&self) -> &RetainedChain {
        &self.chain
    }

    fn is_fresh(&self, now: SystemTime) -> bool {
        is_fresh_at(self.read_at, now)
    }
}

/// A chain whose read was fresh at the reader's current time: the one input
/// of every key reader here, so no reader reaches a `Current` verdict from a
/// state nobody checked.
///
/// Only [`FreshState::check`] builds one; its field is private:
///
/// ```compile_fail,E0451
/// use scp_kel::ResolvedState;
/// use scp_protocol::crypto::anchored_key::FreshState;
/// fn unchecked(state: &ResolvedState) -> FreshState<'_, ResolvedState> {
///     FreshState { state }
/// }
/// ```
///
/// A reader takes a `FreshState`, never a raw state:
///
/// ```compile_fail,E0308
/// use scp_kel::ResolvedState;
/// use scp_protocol::context::genesis::ReaderGenesis;
/// use scp_protocol::context::host_assignment::{HostAssignment, HostAssignmentError, VerifiedAssignment};
/// fn raw(
///     assignment: &HostAssignment,
///     genesis: ReaderGenesis<'_>,
///     state: &ResolvedState,
/// ) -> Result<VerifiedAssignment, HostAssignmentError> {
///     assignment.accept_current(genesis, state)
/// }
/// ```
///
/// ```
/// use std::time::SystemTime;
/// use scp_kel::ResolvedState;
/// use scp_protocol::context::genesis::ReaderGenesis;
/// use scp_protocol::context::host_assignment::{HostAssignment, HostAssignmentError, VerifiedAssignment};
/// use scp_protocol::crypto::anchored_key::FreshState;
/// fn checked(
///     assignment: &HostAssignment,
///     genesis: ReaderGenesis<'_>,
///     state: &ResolvedState,
///     now: SystemTime,
/// ) -> Result<VerifiedAssignment, HostAssignmentError> {
///     assignment.accept_current(genesis, &FreshState::check(state, now)?)
/// }
/// ```
#[derive(Debug)]
pub struct FreshState<'a, S: ?Sized> {
    state: &'a S,
}

impl<S: ?Sized> Clone for FreshState<'_, S> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<S: ?Sized> Copy for FreshState<'_, S> {}

impl<'a, S: ChainView + ?Sized> FreshState<'a, S> {
    /// `resolution`'s chain, when it is fresh at `now`, the reader's current
    /// time, which every caller takes from its own caller: less than
    /// `MAX_ATTESTATION_KEY_RESOLUTION_STALENESS` has passed since the
    /// resolution, and `now` does not precede it (§9.7.1, §9.18.7).
    ///
    /// # Errors
    ///
    /// [`AnchoredKeyError::StaleKeyState`] for a state that is not fresh.
    pub fn check<R: Resolution<Chain = S> + ?Sized>(
        resolution: &'a R,
        now: SystemTime,
    ) -> Result<Self, AnchoredKeyError> {
        if resolution.is_fresh(now) {
            Ok(Self {
                state: resolution.chain(),
            })
        } else {
            Err(AnchoredKeyError::StaleKeyState)
        }
    }

    /// The chain.
    #[must_use]
    pub const fn state(&self) -> &'a S {
        self.state
    }
}

/// One `Host` entry of an operator's key state: the composite host key, its
/// `key_id`, and the `wrapping_key_id` of the host wrapping key listed beside
/// it (`05-contexts.md` §5.16.5 "Host key"; `09-security-model.md` §9.5
/// "`key_id`").
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HostEntry {
    /// The host key, the entry's `public_key`.
    pub(crate) key: CompositePublicKey,
    /// The host key's `key_id`, the entry's `key_id`.
    pub(crate) host_key_id: [u8; 32],
    /// The `wrapping_key_id` of the host wrapping key the entry lists.
    pub(crate) wrap_key_id: [u8; 32],
}

/// A host-role entry read at a key-state head, and whether the operator's
/// chain lists its host key `Compromised` anywhere.
///
/// `05-contexts.md` §5.16.5 "Attribution" lets a record signature under a
/// host key that its operator's log marks `Compromised` attribute nothing
/// outside a first-seen record, so a caller matches on this type, as on
/// [`AnchoredKey`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum AnchoredHost {
    /// No event of the chain lists the host key `Compromised`.
    Uncompromised(HostEntry),
    /// An event of the chain lists the host key `Compromised{from}`.
    Compromised {
        /// The entry, `Current` at the head read.
        entry: HostEntry,
        /// The position the `Compromised` entry names.
        from: u64,
    },
}

/// The log-anchored class: the `#active` key `Current` at the event of
/// `resolved`'s chain whose §9.5.1 preimage digest is `key_state_head`, when
/// `resolved` is `signer`'s.
///
/// `resolved` is the key state a party's resolution of `signer` accepted
/// (§9.7.4.2 R14), or a chain a node retains for `signer`, read at a past
/// position through [`ChainView::keys_at`]. The result names
/// a `Compromised` entry for the key on any event of the chain, before or
/// after `key_state_head`; whether the verifier's first-seen record admits
/// it is the caller's to decide, because only the caller knows when it
/// first verified the object.
///
/// The state is a [`FreshState`] (§9.7.1: the log-anchored arm rejects a
/// state older than `MAX_ATTESTATION_KEY_RESOLUTION_STALENESS`, §9.18.7).
pub(crate) fn active_at<S: ChainView + ?Sized>(
    fresh: &FreshState<'_, S>,
    signer: &Identifier,
    key_state_head: &[u8; 32],
) -> Result<AnchoredKey, AnchoredKeyError> {
    let resolved = fresh.state();
    if resolved.identifier() != signer {
        return Err(AnchoredKeyError::IdentityMismatch);
    }
    let keys = resolved
        .keys_at(key_state_head)
        .map_err(|_| AnchoredKeyError::HeadNotOnChain)?;
    let entry = active_entry(&keys)?;
    let key = composite_key(entry).ok_or(AnchoredKeyError::ActiveKey)?;
    Ok(match resolved.compromised_from(&entry.key_id) {
        Some(from) => AnchoredKey::Compromised { key, from },
        None => AnchoredKey::Uncompromised(key),
    })
}

/// The current-key class: the `#active` key `Current` at the head of
/// `resolved`'s chain, when `resolved` is `signer`'s.
///
/// # Errors
///
/// [`AnchoredKeyError::IdentityMismatch`] when `resolved` is another identity's,
/// and the reason when its head lists no readable `Current` `#active` key.
pub fn current_active<S: ChainView + ?Sized>(
    fresh: &FreshState<'_, S>,
    signer: &Identifier,
) -> Result<CompositePublicKey, AnchoredKeyError> {
    let resolved = fresh.state();
    if resolved.identifier() != signer {
        return Err(AnchoredKeyError::IdentityMismatch);
    }
    let entry = active_entry(resolved.head_keys())?;
    composite_key(entry).ok_or(AnchoredKeyError::ActiveKey)
}

/// The composite public key an entry carries, or `None` for an entry with
/// no key or with an SLH-DSA key (§9.5: only a recovery key signs with
/// SLH-DSA, and it holds no operational role).
pub(crate) fn composite_key(entry: &KeyEntry) -> Option<CompositePublicKey> {
    match &entry.public_key {
        Some(SigningPublicKey::MlDsa87EcdsaP384Sha512(key)) => Some(key.clone()),
        Some(SigningPublicKey::SlhDsaSha2_192s(_)) | None => None,
    }
}

/// The host-role entry `Current` at the event of `resolved`'s chain whose
/// §9.5.1 preimage digest is `key_state_head` whose `key_id` is
/// `host_key_id`, when
/// `resolved` is `operator`'s (`05-contexts.md` §5.16.5, "`host_key` and
/// `host_wrap_key` are one host-role entry of that operator's key state at
/// `key_state_head`").
///
/// The identity check comes first, so another identity's log that lists the
/// same key bytes decides nothing about `operator`'s host key. The result
/// names a `Compromised` entry for the host key on any event of the chain.
pub(crate) fn host_entry_at<S: ChainView + ?Sized>(
    fresh: &FreshState<'_, S>,
    operator: &Identifier,
    key_state_head: &[u8; 32],
    host_key_id: &[u8; 32],
) -> Result<AnchoredHost, AnchoredKeyError> {
    let resolved = fresh.state();
    if resolved.identifier() != operator {
        return Err(AnchoredKeyError::IdentityMismatch);
    }
    let entry = host_entry_listed(resolved, key_state_head, host_key_id)?;
    Ok(match resolved.compromised_from(host_key_id) {
        Some(from) => AnchoredHost::Compromised { entry, from },
        None => AnchoredHost::Uncompromised(entry),
    })
}

/// The `wrapping_key_id` `resolved`'s chain lists beside `host_key_id`,
/// `Current`
/// in a host role at `key_state_head`, when `resolved` is `operator`'s: a
/// listing check of an assignment's pair, over any chain a [`ChainView`]
/// reads. It returns no key, so no signature is checked under a key it read;
/// a signature's key comes from [`host_entry_at`] or [`current_host`], which
/// take a [`FreshState`].
pub(crate) fn listed_host_wrap_key<S: ChainView + ?Sized>(
    resolved: &S,
    operator: &Identifier,
    key_state_head: &[u8; 32],
    host_key_id: &[u8; 32],
) -> Result<[u8; 32], AnchoredKeyError> {
    if resolved.identifier() != operator {
        return Err(AnchoredKeyError::IdentityMismatch);
    }
    Ok(host_entry_listed(resolved, key_state_head, host_key_id)?.wrap_key_id)
}

/// The host entry listing `host_key_id` `Current` at `key_state_head`.
fn host_entry_listed<S: ChainView + ?Sized>(
    resolved: &S,
    key_state_head: &[u8; 32],
    host_key_id: &[u8; 32],
) -> Result<HostEntry, AnchoredKeyError> {
    let keys = resolved
        .keys_at(key_state_head)
        .map_err(|_| AnchoredKeyError::HeadNotOnChain)?;
    current_host_entry(&keys, host_key_id)
}

/// The host-role entry `Current` at the head of `resolved`'s chain whose
/// `key_id` is `host_key_id`, when `resolved` is `operator`'s (`05-contexts.md` §5.16.5,
/// "A host key that a current assignment names counts only while it stays
/// `Current` in its operator's host role").
pub(crate) fn current_host<S: ChainView + ?Sized>(
    fresh: &FreshState<'_, S>,
    operator: &Identifier,
    host_key_id: &[u8; 32],
) -> Result<HostEntry, AnchoredKeyError> {
    let resolved = fresh.state();
    if resolved.identifier() != operator {
        return Err(AnchoredKeyError::IdentityMismatch);
    }
    current_host_entry(resolved.head_keys(), host_key_id)
}

/// The one entry of `keys` that lists `host_key_id` `Current` in a `Host`
/// role. A key appears in one entry of a snapshot (R3), so a second match,
/// an entry of another role or condition, and an entry whose `public_key` is
/// absent or not a composite key all fail closed.
fn current_host_entry(
    keys: &[KeyEntry],
    host_key_id: &[u8; 32],
) -> Result<HostEntry, AnchoredKeyError> {
    let mut named = keys
        .iter()
        .filter(|entry| entry.key_id == *host_key_id && entry.condition == KeyCondition::Current);
    let (Some(entry), None) = (named.next(), named.next()) else {
        return Err(AnchoredKeyError::HostKeyNotCurrent);
    };
    let EntryRole::Host { wrap_key_id } = entry.role else {
        return Err(AnchoredKeyError::HostKeyNotCurrent);
    };
    Ok(HostEntry {
        key: composite_key(entry).ok_or(AnchoredKeyError::HostKeyNotCurrent)?,
        host_key_id: *host_key_id,
        wrap_key_id,
    })
}

/// The one entry `keys` lists `Current` in `#active`. R3 accepts no snapshot
/// with none or with two, so a resolved state always has one; a second or a
/// missing one fails closed all the same.
fn active_entry(keys: &[KeyEntry]) -> Result<&KeyEntry, AnchoredKeyError> {
    let mut current = keys.iter().filter(|entry| {
        entry.role == EntryRole::Active && entry.condition == KeyCondition::Current
    });
    let (Some(entry), None) = (current.next(), current.next()) else {
        return Err(AnchoredKeyError::ActiveKey);
    };
    Ok(entry)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_kel::{TestResult, incept, key, key_id, wrap_key_id};
    use scp_did::KeyCondition;

    /// `state`, checked fresh now.
    fn fresh(state: &ResolvedState) -> Result<FreshState<'_, ResolvedState>, AnchoredKeyError> {
        FreshState::check(state, SystemTime::now())
    }

    /// The `Host` entry of `key_seed`'s key with `wrap_seed`'s wrapping key.
    fn host(key_seed: u8, wrap_seed: u8) -> TestResult<HostEntry> {
        Ok(HostEntry {
            key: key(key_seed)?.public_key(),
            host_key_id: key_id(key_seed)?,
            wrap_key_id: wrap_key_id(wrap_seed)?,
        })
    }

    /// `05-contexts.md` §5.16.5: the pair is read at the head the caller
    /// names, so a later rotation of the host key leaves the earlier head's
    /// answer unchanged and the head's answer names the successor.
    #[test]
    fn host_entry_at_reads_the_pair_at_the_head_named() -> TestResult {
        let installed = incept(0x51, 0x52, 0x53)?.install_hosts(&[(0x54, 0x55)])?;
        let first_head = installed.head;
        let rotated = installed.rotate_host(0x54, 0x56, 0x57)?;
        let state = rotated.resolved()?;
        let id = rotated.identifier;
        assert_eq!(
            host_entry_at(&fresh(&state)?, &id, &first_head, &key_id(0x54)?)?,
            AnchoredHost::Uncompromised(host(0x54, 0x55)?)
        );
        assert_eq!(
            host_entry_at(&fresh(&state)?, &id, &rotated.head, &key_id(0x54)?),
            Err(AnchoredKeyError::HostKeyNotCurrent)
        );
        assert_eq!(
            host_entry_at(&fresh(&state)?, &id, &rotated.head, &key_id(0x56)?)?,
            AnchoredHost::Uncompromised(host(0x56, 0x57)?)
        );
        assert_eq!(
            host_entry_at(&fresh(&state)?, &id, &[0x22; 32], &key_id(0x54)?),
            Err(AnchoredKeyError::HeadNotOnChain)
        );
        Ok(())
    }

    /// `05-contexts.md` §5.16.5 "Host assignment" (criterion 5 of RCTX-006,
    /// the host assignment story): identity B lists V's host pair in B's
    /// own log, and B's state answers nothing for operator V.
    #[test]
    fn host_entry_at_refuses_other_identity_listing_same_key() -> TestResult {
        let v = incept(0x51, 0x52, 0x53)?.install_hosts(&[(0x54, 0x55)])?;
        let b = incept(0x61, 0x62, 0x63)?.install_hosts(&[(0x54, 0x55)])?;
        let b_state = b.resolved()?;
        assert_eq!(
            host_entry_at(&fresh(&b_state)?, &v.identifier, &b.head, &key_id(0x54)?),
            Err(AnchoredKeyError::IdentityMismatch)
        );
        assert_eq!(
            current_host(&fresh(&b_state)?, &v.identifier, &key_id(0x54)?),
            Err(AnchoredKeyError::IdentityMismatch)
        );
        assert_eq!(
            host_entry_at(
                &fresh(&v.resolved()?)?,
                &v.identifier,
                &v.head,
                &key_id(0x54)?
            )?,
            AnchoredHost::Uncompromised(host(0x54, 0x55)?)
        );
        Ok(())
    }

    /// `current_host` reads the head: a host key `Current` there passes, and
    /// one a later event dropped does not.
    #[test]
    fn current_host_refuses_after_drop() -> TestResult {
        let installed = incept(0x51, 0x52, 0x53)?.install_hosts(&[(0x54, 0x55)])?;
        assert_eq!(
            current_host(
                &fresh(&installed.resolved()?)?,
                &installed.identifier,
                &key_id(0x54)?
            )?,
            host(0x54, 0x55)?
        );
        let dropped = installed.drop_host(0x54, KeyCondition::Retired)?;
        assert_eq!(
            current_host(
                &fresh(&dropped.resolved()?)?,
                &dropped.identifier,
                &key_id(0x54)?
            ),
            Err(AnchoredKeyError::HostKeyNotCurrent)
        );
        Ok(())
    }

    /// An `#active` key is in no host role, and a host key a `KeyState`
    /// drops `Retired` is not `Current` at that event.
    #[test]
    fn host_entry_at_refuses_active_key_and_dropped_host_key() -> TestResult {
        let dropped = incept(0x51, 0x52, 0x53)?
            .install_hosts(&[(0x54, 0x55)])?
            .drop_host(0x54, KeyCondition::Retired)?;
        let state = dropped.resolved()?;
        let id = dropped.identifier;
        assert_eq!(
            host_entry_at(&fresh(&state)?, &id, &dropped.head, &key_id(0x52)?),
            Err(AnchoredKeyError::HostKeyNotCurrent)
        );
        assert_eq!(
            host_entry_at(&fresh(&state)?, &id, &dropped.head, &key_id(0x54)?),
            Err(AnchoredKeyError::HostKeyNotCurrent)
        );
        Ok(())
    }

    /// §9.7.1 "The class reads that entry wherever on the chain it sits": a
    /// host key dropped `Compromised` at 2, with a rotation standing above
    /// the drop, reads as `Compromised{from: 2}` at the head where it was
    /// `Current`.
    #[test]
    fn host_entry_at_names_a_later_compromised_mark() -> TestResult {
        let installed = incept(0x51, 0x52, 0x53)?.install_hosts(&[(0x54, 0x55)])?;
        let first_head = installed.head;
        let marked = installed
            .drop_host(0x54, KeyCondition::Compromised)?
            .rotate(0x58)?;
        assert_eq!(
            host_entry_at(
                &fresh(&marked.resolved()?)?,
                &marked.identifier,
                &first_head,
                &key_id(0x54)?,
            )?,
            AnchoredHost::Compromised {
                entry: host(0x54, 0x55)?,
                from: 2,
            }
        );
        Ok(())
    }

    /// After a rotation, the key at the inception's digest is the first
    /// `#active` and the head's is the second; another identity's resolved
    /// state and a digest off the chain are refused.
    #[test]
    fn reads_the_key_at_the_named_position_of_the_signers_log() -> TestResult {
        let alice = incept(0x51, 0x52, 0x53)?;
        let first_head = alice.head;
        let alice = alice.rotate(0x54)?;
        let resolved = alice.resolved()?;
        assert_eq!(
            active_at(&fresh(&resolved)?, &alice.identifier, &first_head)?,
            AnchoredKey::Uncompromised(key(0x52)?.public_key())
        );
        assert_eq!(
            active_at(&fresh(&resolved)?, &alice.identifier, &alice.head)?,
            AnchoredKey::Uncompromised(key(0x54)?.public_key())
        );
        assert_eq!(
            current_active(&fresh(&resolved)?, &alice.identifier)?,
            key(0x54)?.public_key()
        );
        let bob = incept(0x61, 0x62, 0x63)?;
        assert_eq!(
            active_at(&fresh(&resolved)?, &bob.identifier, &first_head),
            Err(AnchoredKeyError::IdentityMismatch)
        );
        assert_eq!(
            current_active(&fresh(&resolved)?, &bob.identifier),
            Err(AnchoredKeyError::IdentityMismatch)
        );
        assert_eq!(
            active_at(&fresh(&resolved)?, &alice.identifier, &[0x22; 32]),
            Err(AnchoredKeyError::HeadNotOnChain)
        );
        Ok(())
    }

    /// §9.7.1 "The class reads that entry wherever on the chain it sits": a
    /// key a later `KeyState` drops `Compromised` reads as `Compromised` at
    /// a head where it was `Current`, with a further
    /// rotation standing above the dropping event; a key dropped
    /// `Superseded` reads as uncompromised.
    #[test]
    fn a_later_compromised_entry_is_named() -> TestResult {
        let alice = incept(0x51, 0x52, 0x53)?;
        let first_head = alice.head;
        let compromised = alice
            .rotate_dropping(0x54, KeyCondition::Compromised)?
            .rotate(0x55)?;
        let expected = AnchoredKey::Compromised {
            key: key(0x52)?.public_key(),
            from: 1,
        };
        assert_eq!(
            active_at(
                &fresh(&compromised.resolved()?)?,
                &compromised.identifier,
                &first_head,
            )?,
            expected
        );
        assert_eq!(
            active_at(
                &fresh(&compromised.resolved()?)?,
                &compromised.identifier,
                &compromised.head,
            )?,
            AnchoredKey::Uncompromised(key(0x55)?.public_key())
        );
        let superseded = incept(0x51, 0x52, 0x53)?.rotate(0x54)?;
        assert_eq!(
            active_at(
                &fresh(&superseded.resolved()?)?,
                &superseded.identifier,
                &first_head
            )?,
            AnchoredKey::Uncompromised(key(0x52)?.public_key())
        );
        Ok(())
    }

    /// `09-security-model.md` §9.7.1: every class arm checks the freshness
    /// of the key state it reads, so no reader runs on a state exactly
    /// `MAX_ATTESTATION_KEY_RESOLUTION_STALENESS` old, and each reads it at
    /// the last instant inside the bound. A node's read of a chain it
    /// retains is measured from the instant of that read. The listing check
    /// of a host pair reads no key a signature verifies under, so it reads
    /// any chain.
    #[test]
    fn key_readers_refuse_a_stale_state() -> TestResult {
        let installed = incept(0x51, 0x52, 0x53)?.install_hosts(&[(0x54, 0x55)])?;
        let at = SystemTime::now();
        let state = installed.resolved_at(at)?;
        let (inside, past) = crate::test_kel::freshness_edges(at);
        let (id, head) = (installed.identifier, installed.head);
        let fresh = FreshState::check(&state, inside)?;
        assert_eq!(
            active_at(&fresh, &id, &head)?,
            AnchoredKey::Uncompromised(key(0x52)?.public_key())
        );
        assert_eq!(current_active(&fresh, &id)?, key(0x52)?.public_key());
        assert_eq!(
            host_entry_at(&fresh, &id, &head, &key_id(0x54)?)?,
            AnchoredHost::Uncompromised(host(0x54, 0x55)?)
        );
        assert_eq!(
            current_host(&fresh, &id, &key_id(0x54)?)?,
            host(0x54, 0x55)?
        );
        assert_eq!(
            FreshState::check(&state, past).map(|_| ()),
            Err(AnchoredKeyError::StaleKeyState)
        );
        let before = at - std::time::Duration::from_nanos(1);
        assert_eq!(
            FreshState::check(&state, before).map(|_| ()),
            Err(AnchoredKeyError::StaleKeyState)
        );
        let read = ReadChain::new(installed.retained()?, at);
        assert!(FreshState::check(&read, inside).is_ok());
        assert_eq!(
            FreshState::check(&read, past).map(|_| ()),
            Err(AnchoredKeyError::StaleKeyState)
        );
        assert_eq!(
            listed_host_wrap_key(&state, &id, &head, &key_id(0x54)?)?,
            wrap_key_id(0x55)?
        );
        Ok(())
    }

    /// The one production file that builds a [`ReadChain`], beside this
    /// file, which defines it: the node's admission path.
    const NODE_ADMISSION: &str = "scp-node/src/public_records/admission.rs";

    /// The repository root.
    fn workspace_root() -> Result<std::path::PathBuf, String> {
        Ok(std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .nth(2)
            .ok_or("scp-protocol sits at crates/scp-protocol")?
            .to_path_buf())
    }

    /// Whether `attrs` hold exactly `#[cfg(test)]`.
    fn is_cfg_test(attrs: &[syn::Attribute]) -> bool {
        attrs.iter().any(|attr| {
            attr.path().is_ident("cfg")
                && attr
                    .meta
                    .require_list()
                    .is_ok_and(|list| list.tokens.to_string() == "test")
        })
    }

    /// Whether the code of `source` outside `#[cfg(test)]` items names
    /// `ReadChain`: in any identifier syn parses (a `use` tree, a type or an
    /// expression path) or in a macro invocation's tokens, which syn does
    /// not parse.
    fn names_read_chain(source: &str) -> TestResult<bool> {
        struct Names(bool);
        impl<'ast> syn::visit::Visit<'ast> for Names {
            fn visit_ident(&mut self, ident: &'ast syn::Ident) {
                self.0 |= ident == "ReadChain";
            }
            fn visit_macro(&mut self, mac: &'ast syn::Macro) {
                self.0 |= mac
                    .tokens
                    .to_string()
                    .split(|c: char| !c.is_alphanumeric() && c != '_')
                    .any(|token| token == "ReadChain");
                syn::visit::visit_macro(self, mac);
            }
            fn visit_item(&mut self, item: &'ast syn::Item) {
                let attrs = match item {
                    syn::Item::Mod(item) => &item.attrs,
                    syn::Item::Fn(item) => &item.attrs,
                    syn::Item::Impl(item) => &item.attrs,
                    syn::Item::Use(item) => &item.attrs,
                    _ => return syn::visit::visit_item(self, item),
                };
                if !is_cfg_test(attrs) {
                    syn::visit::visit_item(self, item);
                }
            }
        }
        let mut names = Names(false);
        syn::visit::Visit::visit_file(&mut names, &syn::parse_file(source)?);
        Ok(names.0)
    }

    /// Every `.rs` file under `dir`, test files and directories (`tests`,
    /// `benches`, `tests.rs`, `*_tests.rs`) and build output left out.
    fn production_sources(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) -> TestResult {
        for entry in std::fs::read_dir(dir)? {
            let path = entry?.path();
            let name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or_default();
            if path.is_dir() {
                if !matches!(name, "tests" | "benches" | "target") {
                    production_sources(&path, out)?;
                }
            } else if path.extension().is_some_and(|e| e == "rs")
                && name != "tests.rs"
                && !name.ends_with("_tests.rs")
            {
                out.push(path);
            }
        }
        Ok(())
    }

    /// `09-security-model.md` §9.6.3, "What a node keeps": a node's
    /// admission applies no freshness bound, so a [`ReadChain`], whose
    /// freshness check passes at the read, is built on the node's admission
    /// path and nowhere else. Every crate's production source, parsed,
    /// names `ReadChain` only in this file and the admission file; the scan finds the admission file's use, and a
    /// construction elsewhere, through a path or inside a macro, fails it
    /// while one inside a `#[cfg(test)]` module does not.
    #[test]
    fn read_chain_built_only_by_node_admission() -> TestResult {
        let crates = workspace_root()?.join("crates");
        let mut sources = Vec::new();
        production_sources(&crates, &mut sources)?;
        let mut naming = Vec::new();
        for path in &sources {
            let source = std::fs::read_to_string(path)?;
            if source.contains("ReadChain") && names_read_chain(&source)? {
                naming.push(path.strip_prefix(&crates)?.to_string_lossy().into_owned());
            }
        }
        naming.sort();
        assert_eq!(
            naming,
            vec![
                NODE_ADMISSION.to_owned(),
                "scp-protocol/src/crypto/anchored_key.rs".to_owned()
            ]
        );
        assert!(names_read_chain(
            "fn f(c: RetainedChain, t: SystemTime) {\n    let _ = scp_protocol::crypto::anchored_key::ReadChain::new(c, t);\n}\n"
        )?);
        assert!(names_read_chain(
            "use scp_protocol::crypto::anchored_key::ReadChain as Stamped;\n"
        )?);
        assert!(names_read_chain(
            "fn f(c: RetainedChain, t: SystemTime) -> Vec<Stamped> { vec![ReadChain::new(c, t)] }\n"
        )?);
        assert!(!names_read_chain(
            "#[cfg(test)]\nmod tests {\n    fn f(c: RetainedChain, t: SystemTime) { let _ = ReadChain::new(c, t); }\n}\n"
        )?);
        Ok(())
    }
}
