//! The signer keys §9.7.1's log-anchored and current-key classes name, read
//! from the signer's key-event log as a party resolved it or a validating
//! store retains it.
//!
//! Sources: `09-security-model.md` §9.7.1 log-anchored and current-key rows;
//! §9.7.4.2 R8; §9.6.3 "The binding" and "The record"; `03-identity.md`
//! §3.10.10 `ResolvedState`, `RetainedLog` and `RetainedChain`; §9.10.12.
//!
//! A verifier that takes a bare key trusts its caller to have read the key
//! at the right position of the right identity's log. These functions read
//! the key from a `KeyStateSource`, a crate-private trait with two
//! implementors: a party's [`ResolvedState`], which only the verdict
//! classifier constructs, and a validating store's [`RetainedChain`], which
//! only a [`RetainedLog`](scp_kel::RetainedLog) constructs. The trait is
//! private so the two sources reach separate public entry points: a party's
//! verifiers take a `ResolvedState` only, and a store's admission entry
//! points take a `RetainedChain` and return types no party consumer accepts
//! (`03-identity.md` §3.10.10). The identity check and the head-on-chain
//! refusal are the same for both.

use scp_crypto::p256::P256PublicKey;
use scp_did::{EntryRole, Identifier, KeyCondition, KeyEntry, KeyState};
use scp_kel::{NotOnChain, ResolvedState, RetainedChain};

/// The key state a log-anchored or current-key read takes the signer's key
/// from. Crate-private: no caller outside scp-protocol names it, so a public
/// verifier fixes which source it takes.
pub(crate) trait KeyStateSource {
    /// The identifier the chain's inception recomputes to.
    fn identifier(&self) -> &Identifier;

    /// The key state at the chain's head.
    fn key_state(&self) -> &KeyState;

    /// The key state at the chain's event whose preimage digest is `digest`.
    fn key_state_at(&self, digest: &[u8; 32]) -> Result<KeyState, NotOnChain>;

    /// Each event's preimage digest, from the inception to the head.
    fn event_digests(&self) -> impl Iterator<Item = [u8; 32]> + '_;
}

impl KeyStateSource for ResolvedState {
    fn identifier(&self) -> &Identifier {
        Self::identifier(self)
    }

    fn key_state(&self) -> &KeyState {
        Self::key_state(self)
    }

    fn key_state_at(&self, digest: &[u8; 32]) -> Result<KeyState, NotOnChain> {
        Self::key_state_at(self, digest)
    }

    fn event_digests(&self) -> impl Iterator<Item = [u8; 32]> + '_ {
        Self::event_digests(self)
    }
}

impl KeyStateSource for RetainedChain {
    fn identifier(&self) -> &Identifier {
        Self::identifier(self)
    }

    fn key_state(&self) -> &KeyState {
        Self::key_state(self)
    }

    fn key_state_at(&self, digest: &[u8; 32]) -> Result<KeyState, NotOnChain> {
        Self::key_state_at(self, digest)
    }

    fn event_digests(&self) -> impl Iterator<Item = [u8; 32]> + '_ {
        Self::event_digests(self)
    }
}

/// The `#active` key a log-anchored signature verifies under, and whether
/// the signer's chain lists that key `Compromised`.
///
/// §9.7.1 accepts a log-anchored artifact under a key its chain lists
/// `Compromised{from: N}` only when the verifier holds a first-seen record
/// for it, so a caller matches on this type and refuses
/// [`Self::Compromised`] unless it holds one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AnchoredKey {
    /// No event of the chain lists the key `Compromised`.
    Uncompromised(P256PublicKey),
    /// An event of the chain lists the key `Compromised{from}`.
    Compromised {
        /// The key, `Current` at the artifact's `key_state_head`.
        key: P256PublicKey,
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
    /// The key state lists no single `Current` `#active` key, or that key
    /// does not decode as a P-256 point.
    #[error("the signer's #active key is not one point on P-256")]
    ActiveKey,
}

/// The log-anchored class: the `#active` key `Current` at the event of
/// `resolved`'s chain whose §9.5.1 preimage digest is `key_state_head`, when
/// `resolved` is `signer`'s.
///
/// `resolved` is the key state a party's resolution of `signer` accepted
/// (§9.7.4.2 R14) or a chain a validating store retains (§9.10.12), read at a
/// past position through [`KeyStateSource::key_state_at`]. The result names
/// a `Compromised` entry for the key on any event of the chain, before or
/// after `key_state_head`; whether the verifier's first-seen record admits
/// it is the caller's to decide, because only the caller knows when it
/// first verified the object.
pub(crate) fn active_at(
    resolved: &impl KeyStateSource,
    signer: &Identifier,
    key_state_head: &[u8; 32],
) -> Result<AnchoredKey, AnchoredKeyError> {
    if resolved.identifier() != signer {
        return Err(AnchoredKeyError::IdentityMismatch);
    }
    let state = resolved
        .key_state_at(key_state_head)
        .map_err(|_| AnchoredKeyError::HeadNotOnChain)?;
    let entry = active_entry(&state.keys)?;
    let key = P256PublicKey::from_sec1(&entry.key).map_err(|_| AnchoredKeyError::ActiveKey)?;
    Ok(
        compromised_from(resolved, &entry.key)?.map_or(AnchoredKey::Uncompromised(key), |from| {
            AnchoredKey::Compromised { key, from }
        }),
    )
}

/// The `from` of the first `Compromised` entry any event of `resolved`'s
/// chain lists for `key`. Each event's key list names a dropped key only in
/// the event that drops it (§9.7.4.2 R8), so the walk reads every event.
fn compromised_from(
    resolved: &impl KeyStateSource,
    key: &[u8; 33],
) -> Result<Option<u64>, AnchoredKeyError> {
    for digest in resolved.event_digests() {
        let state = resolved
            .key_state_at(&digest)
            .map_err(|_| AnchoredKeyError::HeadNotOnChain)?;
        if let Some(entry) = state
            .keys
            .iter()
            .find(|entry| entry.key == *key && entry.condition == KeyCondition::Compromised)
        {
            return Ok(Some(entry.compromised_from));
        }
    }
    Ok(None)
}

/// The current-key class: the `#active` key `Current` at the head of
/// `resolved`'s chain, when `resolved` is `signer`'s.
pub(crate) fn current_active(
    resolved: &impl KeyStateSource,
    signer: &Identifier,
) -> Result<P256PublicKey, AnchoredKeyError> {
    if resolved.identifier() != signer {
        return Err(AnchoredKeyError::IdentityMismatch);
    }
    let entry = active_entry(&resolved.key_state().keys)?;
    P256PublicKey::from_sec1(&entry.key).map_err(|_| AnchoredKeyError::ActiveKey)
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
    use crate::test_kel::{TestResult, incept, key};
    use scp_did::KeyCondition;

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
            active_at(&resolved, &alice.identifier, &first_head)?,
            AnchoredKey::Uncompromised(key(0x52).public_key())
        );
        assert_eq!(
            active_at(&resolved, &alice.identifier, &alice.head)?,
            AnchoredKey::Uncompromised(key(0x54).public_key())
        );
        assert_eq!(
            current_active(&resolved, &alice.identifier)?,
            key(0x54).public_key()
        );
        let bob = incept(0x61, 0x62, 0x63)?;
        assert_eq!(
            active_at(&resolved, &bob.identifier, &first_head),
            Err(AnchoredKeyError::IdentityMismatch)
        );
        assert_eq!(
            current_active(&resolved, &bob.identifier),
            Err(AnchoredKeyError::IdentityMismatch)
        );
        assert_eq!(
            active_at(&resolved, &alice.identifier, &[0x22; 32]),
            Err(AnchoredKeyError::HeadNotOnChain)
        );
        Ok(())
    }

    /// `03-identity.md` §3.10.10: a store-held `RetainedChain` and a party's
    /// `ResolvedState` of one log give the same key at every position, and
    /// the same identity and head-on-chain refusals.
    #[test]
    fn a_retained_chain_reads_as_the_resolved_state_does() -> TestResult {
        let alice = incept(0x51, 0x52, 0x53)?;
        let first_head = alice.head;
        let alice = alice.rotate(0x54)?;
        let resolved = alice.resolved()?;
        let retained = alice.retained()?;
        let bob = incept(0x61, 0x62, 0x63)?;
        for head in [first_head, alice.head, [0x22; 32]] {
            assert_eq!(
                active_at(&retained, &alice.identifier, &head),
                active_at(&resolved, &alice.identifier, &head)
            );
            assert_eq!(
                active_at(&retained, &bob.identifier, &head),
                Err(AnchoredKeyError::IdentityMismatch)
            );
        }
        assert_eq!(
            active_at(&retained, &alice.identifier, &first_head)?,
            AnchoredKey::Uncompromised(key(0x52).public_key())
        );
        assert_eq!(
            active_at(&retained, &alice.identifier, &[0x22; 32]),
            Err(AnchoredKeyError::HeadNotOnChain)
        );
        assert_eq!(
            current_active(&retained, &alice.identifier)?,
            key(0x54).public_key()
        );
        assert_eq!(
            current_active(&retained, &bob.identifier),
            Err(AnchoredKeyError::IdentityMismatch)
        );
        Ok(())
    }

    /// §9.7.1 "The class reads that entry wherever on the chain it sits": a
    /// key a later `KeyState` drops `Compromised` reads as `Compromised` at
    /// a head where it was `Current`, from both sources; a key dropped
    /// `Superseded` reads as uncompromised.
    #[test]
    fn a_later_compromised_entry_is_named() -> TestResult {
        let alice = incept(0x51, 0x52, 0x53)?;
        let first_head = alice.head;
        let compromised = alice.rotate_dropping(0x54, KeyCondition::Compromised)?;
        let expected = AnchoredKey::Compromised {
            key: key(0x52).public_key(),
            from: 1,
        };
        assert_eq!(
            active_at(
                &compromised.resolved()?,
                &compromised.identifier,
                &first_head
            )?,
            expected
        );
        assert_eq!(
            active_at(
                &compromised.retained()?,
                &compromised.identifier,
                &first_head
            )?,
            expected
        );
        assert_eq!(
            active_at(
                &compromised.resolved()?,
                &compromised.identifier,
                &compromised.head
            )?,
            AnchoredKey::Uncompromised(key(0x54).public_key())
        );
        let superseded = incept(0x51, 0x52, 0x53)?.rotate(0x54)?;
        assert_eq!(
            active_at(&superseded.resolved()?, &superseded.identifier, &first_head)?,
            AnchoredKey::Uncompromised(key(0x52).public_key())
        );
        Ok(())
    }
}
