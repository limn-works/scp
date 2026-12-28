//! The key state and its name-bound enumerations
//! (`09-security-model.md` §9.7.4.2 definitions).
//!
//! These are the field lists the spec's key-state table and the sentence
//! after it state, one name and one type each, so every SDK binding carries
//! the same names. The types hold values and check only that each one-byte
//! discriminator is a registered value. They neither encode nor decode the
//! key-state snapshot, and they apply none of R3's semantic checks.

use std::fmt;

use scp_crypto::composite::CompositePublicKey;
use scp_crypto::key_id::SigningPublicKey;

use crate::identifier::Identifier;

/// A one-byte discriminator that is not a registered value of its
/// enumeration. R3 rejects it under its unrecognized-discriminator clause
/// (`09-security-model.md` §9.7.4.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, thiserror::Error)]
#[error("unknown {kind} discriminator 0x{value:02x}")]
pub struct UnknownDiscriminator {
    /// The enumeration the byte was read as. It names a type, not a field:
    /// `role` and `service_key_role` both read a [`KeyRole`].
    pub kind: DiscriminatorKind,
    /// The unregistered byte.
    pub value: u8,
}

/// The name-bound enumerations that carry a one-byte discriminator.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DiscriminatorKind {
    /// [`KeyRole`].
    KeyRole,
    /// [`KeyCondition`].
    KeyCondition,
    /// [`CustodyType`].
    CustodyType,
    /// [`KeyAlgorithm`].
    KeyAlgorithm,
}

/// Writes the type name `09-security-model.md` §9.7.4.2 gives the enumeration.
impl fmt::Display for DiscriminatorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::KeyRole => "KeyRole",
            Self::KeyCondition => "KeyCondition",
            Self::CustodyType => "CustodyType",
            Self::KeyAlgorithm => "KeyAlgorithm",
        })
    }
}

/// Defines a name-bound enumeration with registered one-byte discriminators:
/// `#[repr(u8)]`, `to_byte`, and a `TryFrom<u8>` that rejects every
/// unregistered byte with [`UnknownDiscriminator`].
macro_rules! name_bound_enum {
    (
        $(#[$meta:meta])*
        $name:ident {
            $( $(#[$vmeta:meta])* $variant:ident = $byte:literal ),+ $(,)?
        }
    ) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        #[repr(u8)]
        pub enum $name {
            $( $(#[$vmeta])* $variant = $byte ),+
        }

        impl $name {
            /// Every variant, in declaration order. The list is the macro's
            /// own variant list, so a variant added to the type is in it.
            pub const ALL: &'static [Self] = &[$(Self::$variant),+];

            /// The registered one-byte discriminator this value encodes as.
            #[must_use]
            pub const fn to_byte(self) -> u8 {
                self as u8
            }
        }

        impl TryFrom<u8> for $name {
            type Error = UnknownDiscriminator;

            fn try_from(value: u8) -> Result<Self, Self::Error> {
                match value {
                    $( $byte => Ok(Self::$variant), )+
                    _ => Err(UnknownDiscriminator { kind: DiscriminatorKind::$name, value }),
                }
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(match self {
                    $( Self::$variant => stringify!($variant), )+
                })
            }
        }
    };
}

name_bound_enum! {
    /// A key's role (`09-security-model.md` §9.7.4.2, "Key role"). Every key
    /// entry of a key-state snapshot carries it, and the snapshot's
    /// service-key role takes the same encoding.
    KeyRole {
        /// A member of the standing root set.
        RootMember = 0x01,
        /// The Active Signing Key `#active`, the identity's one operational role.
        Active = 0x02,
        /// A host key: attests only a context leaf and signs only the records
        /// `05-contexts.md` §5.16.5 names. An identity may list several keys
        /// `Current` in this role at once, and each entry carries a host
        /// wrapping key ([`EntryRole::Host`]).
        Host = 0x03,
        /// A device's wrapping-key entry: the `wrapping_key_id` of one member
        /// device's stable wrapping key. It signs nothing.
        Device = 0x04,
    }
}

/// A key entry's role with what the role carries (`09-security-model.md`
/// §9.7.4.2, "Definitions").
///
/// A `Host` entry carries its host wrapping key and no other role carries
/// one, so no entry holds a role and a wrapping key that disagree.
/// [`kind`](Self::kind) is the one-byte [`KeyRole`] the wire, the
/// service-key role and every role comparison read.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EntryRole {
    /// A member of the standing root set.
    RootMember,
    /// The Active Signing Key `#active`.
    Active,
    /// A host key.
    Host {
        /// The `wrapping_key_id` of the host wrapping key, an MLKEM1024-P384
        /// key held in the same host custody as the entry's key
        /// (`05-contexts.md` §5.16.5, "Host key"; `09-security-model.md`
        /// §9.5).
        wrap_key_id: [u8; 32],
    },
    /// A device's wrapping-key entry, whose `key_id` is the device's
    /// `wrapping_key_id` (§9.7.4.2, "Key role").
    Device,
}

impl EntryRole {
    /// The role's one-byte discriminator.
    #[must_use]
    pub const fn kind(&self) -> KeyRole {
        match self {
            Self::RootMember => KeyRole::RootMember,
            Self::Active => KeyRole::Active,
            Self::Host { .. } => KeyRole::Host,
            Self::Device => KeyRole::Device,
        }
    }

    /// The host wrapping key's `wrapping_key_id` a `Host` entry carries, and
    /// `None` for every other role.
    #[must_use]
    pub const fn wrap_key_id(&self) -> Option<[u8; 32]> {
        match self {
            Self::Host { wrap_key_id } => Some(*wrap_key_id),
            Self::RootMember | Self::Active | Self::Device => None,
        }
    }
}

name_bound_enum! {
    /// A key's condition at a position (`09-security-model.md` §9.7.4.2, the
    /// key-state snapshot's order).
    KeyCondition {
        /// The key is in force at this position.
        Current = 0x01,
        /// The key was replaced in the ordinary course.
        Superseded = 0x02,
        /// The key was withdrawn without a replacement.
        Retired = 0x03,
        /// The key is compromised from the position its entry's
        /// `compromised_from` names.
        Compromised = 0x04,
    }
}

name_bound_enum! {
    /// The substrate that holds a key's private half (`09-security-model.md`
    /// §9.7.4.2, "Custody type"). The value is the author's declaration and
    /// reads as `Software` unless a platform proof verifies.
    CustodyType {
        /// A passkey, the platform-synced `WebAuthn` credential.
        Passkey = 0x01,
        /// A roaming FIDO2 security key.
        Fido2Token = 0x02,
        /// A hardware security module.
        Hsm = 0x03,
        /// The Apple Secure Enclave.
        SecureEnclave = 0x04,
        /// The Android Keystore.
        AndroidKeystore = 0x05,
        /// An encrypted offline backup.
        EncryptedOfflineBackup = 0x06,
        /// Shamir secret shares.
        ShamirShares = 0x07,
        /// A paper backup.
        PaperBackup = 0x08,
        /// A key held in software.
        Software = 0x09,
    }
}

name_bound_enum! {
    /// A key's algorithm (`09-security-model.md` §9.7.4.2, "Key algorithm").
    KeyAlgorithm {
        /// The composite signature `id-MLDSA87-ECDSA-P384-SHA512` (§9.5): every
        /// root member, `#active` key and host key.
        MlDsa87EcdsaP384Sha512 = 0x01,
        /// SLH-DSA-SHA2-192s (§9.5): every next-set member.
        SlhDsaSha2_192s = 0x02,
        /// The MLKEM1024-P384 HPKE KEM (§9.5): a device's wrapping key.
        MlKem1024P384 = 0x03,
    }
}

/// One key the key state names (`09-security-model.md` §9.7.4.2, `KeyEntry`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct KeyEntry {
    /// The key's `key_id` (§9.5); on a `Device` entry, the device wrapping
    /// key's `wrapping_key_id`.
    pub key_id: [u8; 32],
    /// The key the installing event carried, which the verifier read in its
    /// replay; `None` on a `Device` entry alone.
    pub public_key: Option<SigningPublicKey>,
    /// What the key may do, with the host wrapping key a `Host` entry
    /// carries.
    pub role: EntryRole,
    /// The key's condition at this position.
    pub condition: KeyCondition,
    /// The position a `Compromised` entry is compromised from, and zero for
    /// every other condition.
    pub compromised_from: u64,
    /// The substrate the author declares holds the private half.
    pub custody_type: CustodyType,
    /// The key's algorithm.
    pub key_algorithm: KeyAlgorithm,
}

/// One member of the next set's commitment list (`09-security-model.md`
/// §9.7.4.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CommitmentEntry {
    /// `SHA-256("SCP-PREROTATION-COMMITMENT-V1:" ‖ pre_rotation_public_key)`.
    pub commitment: [u8; 32],
    /// The substrate the author declares holds the committed key.
    pub custody_type: CustodyType,
    /// The committed key's algorithm.
    pub key_algorithm: KeyAlgorithm,
}

/// The commitment list and next threshold a commitment-fixing event fixes
/// (`09-security-model.md` §9.7.4.2, the key state's fields).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct FixedCommitment {
    /// One entry per member of the next set.
    pub commitments: Vec<CommitmentEntry>,
    /// The next threshold n a reveal must meet.
    pub next_threshold: u32,
}

/// The commitment the latest reveal-authorized event at or before a
/// position fixed, or the abandonment that ended the chain
/// (`09-security-model.md` §9.7.4.2 definitions and R4).
///
/// It is `Fixed` until an abandoning `CommitmentRollover` and `Abandoned`
/// from that position on; no later event exists on that chain (R4).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum StandingCommitment {
    /// The list and threshold the latest commitment-fixing event fixed.
    Fixed(FixedCommitment),
    /// The abandoning `CommitmentRollover` ended the chain.
    Abandoned {
        /// The abandoning rollover's sequence.
        at_sequence: u64,
        /// The abandoning rollover's preimage digest.
        event_digest: [u8; 32],
    },
}

/// An identity's derived key state at a position (`09-security-model.md`
/// §9.7.4.2, the key state's fields).
///
/// `03-identity.md` §3.10.10 has `IdentityBackend::resolve` return this
/// object to a caller, so every binding carries these field names.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct KeyState {
    /// The signing threshold t of the standing root.
    pub root_threshold: u32,
    /// One entry per key the state names: every root member, the `#active`
    /// key, every host key and every device wrapping key.
    pub keys: Vec<KeyEntry>,
    /// The role whose `Current` key signs the service record.
    pub service_key_role: KeyRole,
    /// The delegating identity's identifier, [`Identifier::ZERO`] where the
    /// identity is undelegated.
    pub delegator: Identifier,
    /// The commitment the latest reveal-authorized event at or before this
    /// position fixed, or the abandonment that ended the chain.
    pub standing_commitment: StandingCommitment,
}

/// Why a key state designates no service-record key (`03-identity.md`
/// §3.10.13 "Who signs it", `09-security-model.md` §9.7.4.2 R3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, thiserror::Error)]
pub enum ServiceKeyDesignationError {
    /// The service-key role is not `Active`. R3 accepts `Active` as the
    /// role's one value, and a root member or a host key never signs the
    /// record.
    #[error("the service-key role is {0}, not Active")]
    RoleNotActive(KeyRole),
    /// No key is `Current` in the role.
    #[error("no key is Current in the service-key role")]
    NoCurrentKey,
    /// More than one key is `Current` in the role, a state R3 discards.
    #[error("more than one key is Current in the service-key role")]
    SeveralCurrentKeys,
    /// The `Current` key carries no composite public key, which R3 refuses
    /// for an `Active` entry.
    #[error("the service key is not a composite public key")]
    NotComposite,
}

/// The composite key a key state's `service_key_role` and `keys` designate to
/// sign the identity's service record.
///
/// It is the one key listed `Current` in that role, which is `Active`
/// (`03-identity.md` §3.10.13 "Who signs it", `09-security-model.md`
/// §9.7.4.2 R3). It is the one derivation of that key: every reader, the node and the writer read it
/// from a key state's two fields, and R3's validation reads it from an event
/// snapshot's two fields, so a state and the snapshot it replays from cannot
/// designate two keys.
///
/// # Errors
///
/// [`ServiceKeyDesignationError`] when the role is not `Active`, or when
/// no key or more than one key is `Current` in it.
pub fn designated_service_key(
    service_key_role: KeyRole,
    keys: &[KeyEntry],
) -> Result<&CompositePublicKey, ServiceKeyDesignationError> {
    if service_key_role != KeyRole::Active {
        return Err(ServiceKeyDesignationError::RoleNotActive(service_key_role));
    }
    let mut current = keys.iter().filter(|entry| {
        entry.condition == KeyCondition::Current && entry.role.kind() == KeyRole::Active
    });
    let entry = current
        .next()
        .ok_or(ServiceKeyDesignationError::NoCurrentKey)?;
    if current.next().is_some() {
        return Err(ServiceKeyDesignationError::SeveralCurrentKeys);
    }
    match &entry.public_key {
        Some(SigningPublicKey::MlDsa87EcdsaP384Sha512(key)) => Ok(key),
        Some(SigningPublicKey::SlhDsaSha2_192s(_)) | None => {
            Err(ServiceKeyDesignationError::NotComposite)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Checks one enumeration against the spec's literal table: each value
    /// encodes to its registered byte and decodes back, and every byte the
    /// table does not list is rejected naming the enumeration.
    fn assert_byte_table<T>(kind: DiscriminatorKind, table: &[(T, u8)], to_byte: fn(T) -> u8)
    where
        T: Copy + PartialEq + fmt::Debug + TryFrom<u8, Error = UnknownDiscriminator>,
    {
        for &(value, byte) in table {
            assert_eq!(
                to_byte(value),
                byte,
                "{kind}::{value:?} encodes as 0x{byte:02x}"
            );
            assert_eq!(T::try_from(byte), Ok(value), "{kind} decodes 0x{byte:02x}");
        }
        for byte in u8::MIN..=u8::MAX {
            if table.iter().any(|&(_, b)| b == byte) {
                continue;
            }
            assert_eq!(
                T::try_from(byte),
                Err(UnknownDiscriminator { kind, value: byte }),
                "{kind} rejects 0x{byte:02x}"
            );
        }
    }

    #[test]
    fn name_bound_enums_map_every_registered_byte_and_reject_the_rest() {
        assert_byte_table(
            DiscriminatorKind::KeyRole,
            &[
                (KeyRole::RootMember, 0x01),
                (KeyRole::Active, 0x02),
                (KeyRole::Host, 0x03),
                (KeyRole::Device, 0x04),
            ],
            KeyRole::to_byte,
        );
        assert_byte_table(
            DiscriminatorKind::KeyCondition,
            &[
                (KeyCondition::Current, 0x01),
                (KeyCondition::Superseded, 0x02),
                (KeyCondition::Retired, 0x03),
                (KeyCondition::Compromised, 0x04),
            ],
            KeyCondition::to_byte,
        );
        assert_byte_table(
            DiscriminatorKind::CustodyType,
            &[
                (CustodyType::Passkey, 0x01),
                (CustodyType::Fido2Token, 0x02),
                (CustodyType::Hsm, 0x03),
                (CustodyType::SecureEnclave, 0x04),
                (CustodyType::AndroidKeystore, 0x05),
                (CustodyType::EncryptedOfflineBackup, 0x06),
                (CustodyType::ShamirShares, 0x07),
                (CustodyType::PaperBackup, 0x08),
                (CustodyType::Software, 0x09),
            ],
            CustodyType::to_byte,
        );
        assert_byte_table(
            DiscriminatorKind::KeyAlgorithm,
            &[
                (KeyAlgorithm::MlDsa87EcdsaP384Sha512, 0x01),
                (KeyAlgorithm::SlhDsaSha2_192s, 0x02),
                (KeyAlgorithm::MlKem1024P384, 0x03),
            ],
            KeyAlgorithm::to_byte,
        );
    }

    fn composite_key(byte: u8) -> CompositePublicKey {
        let Ok(seed) =
            scp_crypto::seed::CompositeSeed::from_bytes(&zeroize::Zeroizing::new([byte; 32]))
        else {
            unreachable!("a nonzero seed")
        };
        let Ok(key) = seed.signing_key() else {
            unreachable!("every seed derives a key")
        };
        key.public_key()
    }

    fn entry(byte: u8, role: EntryRole, condition: KeyCondition) -> KeyEntry {
        let key = composite_key(byte);
        KeyEntry {
            key_id: *key.key_id().as_bytes(),
            public_key: Some(SigningPublicKey::MlDsa87EcdsaP384Sha512(key)),
            role,
            condition,
            compromised_from: 0,
            custody_type: CustodyType::Software,
            key_algorithm: KeyAlgorithm::MlDsa87EcdsaP384Sha512,
        }
    }

    /// A root member, a superseded `#active`, the current `#active` and a
    /// host key.
    fn state() -> KeyState {
        KeyState {
            root_threshold: 1,
            keys: vec![
                entry(1, EntryRole::RootMember, KeyCondition::Current),
                entry(2, EntryRole::Active, KeyCondition::Superseded),
                entry(3, EntryRole::Active, KeyCondition::Current),
                entry(
                    4,
                    EntryRole::Host {
                        wrap_key_id: [5; 32],
                    },
                    KeyCondition::Current,
                ),
            ],
            service_key_role: KeyRole::Active,
            delegator: Identifier::ZERO,
            standing_commitment: StandingCommitment::Fixed(FixedCommitment {
                commitments: Vec::new(),
                next_threshold: 1,
            }),
        }
    }

    /// The designation is the one `Current` `#active` key, never a root
    /// member, a host key or a superseded `#active`.
    #[test]
    fn the_designated_service_key_is_the_current_active_key() {
        let state = state();
        assert_eq!(
            designated_service_key(state.service_key_role, &state.keys),
            Ok(&composite_key(3))
        );
    }

    #[test]
    fn a_state_designating_no_key_is_refused() {
        for role in [KeyRole::RootMember, KeyRole::Host, KeyRole::Device] {
            let mut other_role = state();
            other_role.service_key_role = role;
            assert_eq!(
                designated_service_key(other_role.service_key_role, &other_role.keys),
                Err(ServiceKeyDesignationError::RoleNotActive(role))
            );
        }
        let mut none_current = state();
        none_current.keys.remove(2);
        assert_eq!(
            designated_service_key(none_current.service_key_role, &none_current.keys),
            Err(ServiceKeyDesignationError::NoCurrentKey)
        );
        let mut two_current = state();
        two_current
            .keys
            .push(entry(6, EntryRole::Active, KeyCondition::Current));
        assert_eq!(
            designated_service_key(two_current.service_key_role, &two_current.keys),
            Err(ServiceKeyDesignationError::SeveralCurrentKeys)
        );
    }

    #[test]
    fn display_spells_each_variant_as_the_spec_names_it() {
        assert_eq!(KeyRole::RootMember.to_string(), "RootMember");
        assert_eq!(KeyRole::Host.to_string(), "Host");
        assert_eq!(KeyCondition::Compromised.to_string(), "Compromised");
        assert_eq!(CustodyType::Fido2Token.to_string(), "Fido2Token");
        assert_eq!(
            KeyAlgorithm::MlDsa87EcdsaP384Sha512.to_string(),
            "MlDsa87EcdsaP384Sha512"
        );
        assert_eq!(KeyAlgorithm::SlhDsaSha2_192s.to_string(), "SlhDsaSha2_192s");
        assert_eq!(KeyRole::Device.to_string(), "Device");
    }

    #[test]
    fn unknown_discriminator_names_the_spec_type() {
        for (kind, name) in [
            (DiscriminatorKind::KeyRole, "KeyRole"),
            (DiscriminatorKind::KeyCondition, "KeyCondition"),
            (DiscriminatorKind::CustodyType, "CustodyType"),
            (DiscriminatorKind::KeyAlgorithm, "KeyAlgorithm"),
        ] {
            assert_eq!(kind.to_string(), name);
        }
        assert_eq!(
            KeyCondition::try_from(0x05).map_err(|e| e.to_string()),
            Err("unknown KeyCondition discriminator 0x05".to_owned())
        );
    }
}
