//! The signer keys §9.7.1's log-anchored and current-key classes name, read
//! from the signer's key-event log as a party resolved it or a validating
//! store retains it.
//!
//! Sources: `09-security-model.md` §9.7.1 log-anchored and current-key rows;
//! §9.7.4.2 R8; §9.6.3 "The record"; `03-identity.md`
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
//!
//! No production caller reads these functions yet: the node binding and the
//! governor-signed node-list record that called them are deleted, and RCTX-001
//! keeps the read for the log-anchored verifiers still to come (SCP-399's
//! node-list record among them). Only this module's tests call them until then.
#![cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "no production caller until the log-anchored verifiers land; RCTX-001 keeps the read"
    )
)]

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
/// past position through [`KeyStateSource::key_state_at`]. §9.7.1's
/// first-seen rule for a later `Compromised` marking stays the caller's,
/// because it reads when the verifier first saw the object.
pub(crate) fn active_at(
    resolved: &impl KeyStateSource,
    signer: &Identifier,
    key_state_head: &[u8; 32],
) -> Result<P256PublicKey, AnchoredKeyError> {
    if resolved.identifier() != signer {
        return Err(AnchoredKeyError::IdentityMismatch);
    }
    let state = resolved
        .key_state_at(key_state_head)
        .map_err(|_| AnchoredKeyError::HeadNotOnChain)?;
    active_of(&state.keys)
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
    active_of(&resolved.key_state().keys)
}

/// The one key `keys` lists `Current` in `#active`. R3 accepts no snapshot
/// with none or with two, so a resolved state always has one; a second or a
/// missing one fails closed all the same.
fn active_of(keys: &[KeyEntry]) -> Result<P256PublicKey, AnchoredKeyError> {
    let mut current = keys.iter().filter(|entry| {
        entry.role == EntryRole::Active && entry.condition == KeyCondition::Current
    });
    let (Some(entry), None) = (current.next(), current.next()) else {
        return Err(AnchoredKeyError::ActiveKey);
    };
    P256PublicKey::from_sec1(&entry.key).map_err(|_| AnchoredKeyError::ActiveKey)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_kel::{TestResult, incept, key};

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
            key(0x52).public_key()
        );
        assert_eq!(
            active_at(&resolved, &alice.identifier, &alice.head)?,
            key(0x54).public_key()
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
            key(0x52).public_key()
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
}
