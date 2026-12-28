//! The facts of one key-event chain that a check reads over a chain a party
//! resolved and over a chain a validating store retains.
//!
//! Sources: `09-security-model.md` §9.6.3 step 2 and "What a node keeps";
//! `05-contexts.md` §5.16.5 "Host assignment"; `03-identity.md` §3.10.10
//! `ResolvedState` and `RetainedChain`.
//!
//! A reader decides §9.6.3 step 2 over the [`ResolvedState`](crate::ResolvedState)
//! of each operator, and a node decides the same step over the
//! [`RetainedChain`](crate::RetainedChain)s it retains for each operator. One
//! decision reads both through [`ChainView`], which only those two types
//! implement, so no caller hands in a chain that no resolution accepted and
//! no store retained.

use scp_did::{Identifier, KeyEntry};

use crate::NotOnChain;

pub mod sealed {
    /// The seal of [`ChainView`](super::ChainView): only scp-kel's own chain
    /// types implement it.
    pub trait Sealed {}
}

/// The facts of one validated key-event chain.
///
/// They are its identity, the keys listed at its head and at a past event,
/// the position of an event, and the three lookups the void rule of
/// `05-contexts.md` §5.16.5 composes.
///
/// Sealed: [`ResolvedState`](crate::ResolvedState) and
/// [`RetainedChain`](crate::RetainedChain) are its implementors, and no type
/// outside this crate implements it. A foreign type that supplies every
/// method still fails, on the missing `sealed::Sealed` bound alone:
///
/// ```compile_fail,E0277
/// use scp_did::{Identifier, KeyEntry};
/// use scp_kel::NotOnChain;
///
/// struct Fake(Identifier);
///
/// impl scp_kel::ChainView for Fake {
///     fn identifier(&self) -> &Identifier {
///         &self.0
///     }
///     fn head_sequence(&self) -> u64 {
///         0
///     }
///     fn head_keys(&self) -> &[KeyEntry] {
///         &[]
///     }
///     fn keys_at(&self, digest: &[u8; 32]) -> Result<Vec<KeyEntry>, NotOnChain> {
///         Err(NotOnChain { digest: *digest })
///     }
///     fn sequence_of(&self, digest: &[u8; 32]) -> Result<u64, NotOnChain> {
///         Err(NotOnChain { digest: *digest })
///     }
///     fn compromised_from(&self, _: &[u8; 32]) -> Option<u64> {
///         None
///     }
///     fn latest_root_recovery(&self) -> Option<u64> {
///         None
///     }
///     fn first_non_current_after(&self, _: &[u8; 32], _: u64) -> Option<u64> {
///         None
///     }
///     fn drops_at(&self, _: &[u8; 32], _: &[u8; 32]) -> bool {
///         false
///     }
/// }
/// ```
///
/// The positive control:
///
/// ```
/// fn reads(chain: &impl scp_kel::ChainView) -> u64 {
///     chain.head_sequence()
/// }
/// fn resolved(state: &scp_kel::ResolvedState) -> u64 {
///     reads(state)
/// }
/// ```
pub trait ChainView: sealed::Sealed {
    /// The identifier the chain's inception recomputes to.
    fn identifier(&self) -> &Identifier;

    /// The sequence of the chain's head event.
    fn head_sequence(&self) -> u64;

    /// The keys the chain's head event lists, in snapshot order.
    fn head_keys(&self) -> &[KeyEntry];

    /// The keys listed at the chain's event whose preimage digest
    /// (`09-security-model.md` §9.5.1) is `digest`: that position's latest
    /// snapshot, whatever events follow it (§9.7.4.2 R8).
    ///
    /// # Errors
    ///
    /// [`NotOnChain`] where no event of the chain has that digest.
    fn keys_at(&self, digest: &[u8; 32]) -> Result<Vec<KeyEntry>, NotOnChain>;

    /// The sequence of the chain's event whose preimage digest is `digest`.
    ///
    /// # Errors
    ///
    /// [`NotOnChain`] where no event of the chain has that digest.
    fn sequence_of(&self, digest: &[u8; 32]) -> Result<u64, NotOnChain>;

    /// The `from` of the `Compromised` entry an event of the chain lists for
    /// the key whose `key_id` is `key_id` wherever on the chain that event sits,
    /// or `None`.
    fn compromised_from(&self, key_id: &[u8; 32]) -> Option<u64>;

    /// The sequence of the last `RootRecovery` event on the chain, or `None`
    /// when the chain holds none.
    fn latest_root_recovery(&self) -> Option<u64>;

    /// The smallest sequence above `after` of an event of the chain that
    /// lists the key whose `key_id` is `key_id` in a condition other than `Current`, or `None` when none
    /// does. A key list names a dropped key only in the event that drops it
    /// (§9.7.4.2 R8), and a key's drop is final in every role.
    fn first_non_current_after(&self, key_id: &[u8; 32], after: u64) -> Option<u64>;

    /// Whether the chain's event whose preimage digest is `digest` is the
    /// event that drops the key whose `key_id` is `key_id` from `Current`: a
    /// state-carrying event whose key list first names that key in another
    /// condition (§9.7.4.2 R8). `false` for a digest off the chain and for
    /// an event that carries no key list, such as a `CommitmentRollover`,
    /// whose position's snapshot is an earlier event's.
    fn drops_at(&self, digest: &[u8; 32], key_id: &[u8; 32]) -> bool;
}
