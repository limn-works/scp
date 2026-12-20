//! The signer keys §9.7.1's log-anchored and current-key classes name, read
//! from the signer's key-event log as a party resolved it.
//!
//! Sources: `09-security-model.md` §9.7.1 log-anchored and current-key rows;
//! §9.7.4.2 R8; `03-identity.md` §3.10.10 `ResolvedState`.
//!
//! A verifier that takes a bare key trusts its caller to have read the key
//! at the right position of the right identity's log. These functions read
//! the key from a [`ResolvedState`], which only the verdict classifier
//! constructs, and refuse another identity's state and a head off its chain.

use scp_crypto::p256::P256PublicKey;
use scp_did::{EntryRole, Identifier, KeyCondition, KeyEntry};
use scp_kel::ResolvedState;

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
/// (§9.7.4.2 R14), read at a past position through
/// [`ResolvedState::key_state_at`]. The result names
/// a `Compromised` entry for the key on any event of the chain, before or
/// after `key_state_head`; whether the verifier's first-seen record admits
/// it is the caller's to decide, because only the caller knows when it
/// first verified the object.
pub(crate) fn active_at(
    resolved: &ResolvedState,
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
    Ok(resolved
        .compromised_from(&entry.key)
        .map_or(AnchoredKey::Uncompromised(key), |from| {
            AnchoredKey::Compromised { key, from }
        }))
}

/// The current-key class: the `#active` key `Current` at the head of
/// `resolved`'s chain, when `resolved` is `signer`'s.
pub(crate) fn current_active(
    resolved: &ResolvedState,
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
                &compromised.resolved()?,
                &compromised.identifier,
                &compromised.head
            )?,
            AnchoredKey::Uncompromised(key(0x55).public_key())
        );
        let superseded = incept(0x51, 0x52, 0x53)?.rotate(0x54)?;
        assert_eq!(
            active_at(&superseded.resolved()?, &superseded.identifier, &first_head)?,
            AnchoredKey::Uncompromised(key(0x52).public_key())
        );
        Ok(())
    }
}
