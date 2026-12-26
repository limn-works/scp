//! The copyable next-set methods' declarations and the one condition that
//! decides them (`09-security-model.md` §9.7.4.1 item 4, "Headless
//! methods").
//!
//! Every next-set custody states a [`CopyableDeclaration`]: a custody of a
//! copyable kind states where its artifact resides, and every other custody
//! states that it is not copyable. [`check_copyable_declaration`] is the
//! only function that decides a declaration; identity creation and the
//! headless copyable custody's constructor both call it.

use crate::key_state::CustodyType;

/// The number of shares a Shamir split emits (`09-security-model.md`
/// §9.7.4.1 item 4).
pub const SHAMIR_SHARE_COUNT: usize = 5;

/// The number of shares that reconstruct a Shamir split's key.
pub const SHAMIR_THRESHOLD: usize = 3;

/// A copyable method and the caller's statement of where its artifact
/// resides, which the method's condition reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CopyableMethod {
    /// The encrypted offline backup: where its passphrase, or the key that
    /// encrypts it, resides.
    Encrypted {
        /// The passphrase's residence.
        passphrase: PassphraseResidence,
    },
    /// The 3-of-5 Shamir split: where each of the five shares resides, in
    /// share order.
    Shamir {
        /// Each share's domain.
        shares: [ShareDomain; SHAMIR_SHARE_COUNT],
    },
    /// The 24-word BIP39 paper backup: who keeps the words.
    Paper {
        /// The words' custodian.
        custodian: PaperCustodian,
    },
}

impl CopyableMethod {
    /// The custody type a commitment entry records for this method.
    #[must_use]
    pub const fn custody_type(self) -> CustodyType {
        match self {
            Self::Encrypted { .. } => CustodyType::EncryptedOfflineBackup,
            Self::Shamir { .. } => CustodyType::ShamirShares,
            Self::Paper { .. } => CustodyType::PaperBackup,
        }
    }
}

/// What a next-set custody states about its method. A required value: no
/// custody omits it, and none defaults to either arm.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CopyableDeclaration {
    /// The custody's method is not one of the three copyable methods.
    NotCopyable,
    /// The custody's method is copyable, with its residence.
    Copyable(CopyableMethod),
}

/// Where an encrypted offline backup's passphrase, or the key that encrypts
/// it, resides.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PassphraseResidence {
    /// A key-encryption key in an isolation domain the operational host
    /// cannot read protects the passphrase.
    KekIsolated {
        /// The domain.
        domain: IsolationDomain,
    },
    /// The user supplies the passphrase at each recovery, and nothing the
    /// server can reach persists it.
    EnteredAtEachRecovery,
    /// The server can reach the passphrase, which makes the backup equal to
    /// in-memory custody and does not conform.
    ServerReachable,
}

/// The isolation a passphrase's key-encryption key inherits.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum IsolationDomain {
    /// A key management service.
    Kms,
    /// A hardware security module.
    Hsm,
    /// A second device.
    SecondDevice,
}

/// Where one Shamir share resides.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ShareDomain {
    /// Inside the operational host's blast radius: the host, or a store
    /// whose compromise follows from the host's.
    OperationalHost,
    /// In a domain whose compromise is independent of the operational
    /// host's.
    Independent,
}

/// Who keeps a paper backup's words.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PaperCustodian {
    /// A human writes the words down and keeps them.
    Human,
    /// The unattended server holds the words, which does not conform.
    UnattendedServer,
}

/// Why [`check_copyable_declaration`] refused a declaration.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, thiserror::Error)]
pub enum CopyableRefusal {
    /// A copyable custody type with no copyable declaration.
    #[error("{custody} is copyable, and its custody states no residence")]
    Undeclared {
        /// The custody type the custody's kind declares.
        custody: CustodyType,
    },
    /// A declaration of a method other than the custody's kind declares, or
    /// a copyable declaration from a custody whose kind is not copyable.
    #[error("the custody declares {declared}, and its kind declares another method")]
    AnotherMethod {
        /// The custody type the declaration names.
        declared: CustodyType,
    },
    /// The server can reach the encrypted backup's passphrase.
    #[error("an encrypted backup whose passphrase the server can reach does not conform")]
    ServerReachablePassphrase,
    /// Fewer than three Shamir shares reside outside the operational host's
    /// blast radius, so the host's adversary gathers three.
    #[error("{independent} Shamir shares reside in independent domains; 3 are required")]
    TooFewIndependentShares {
        /// How many shares the declaration places in an independent domain.
        independent: usize,
    },
    /// A paper backup is human custody, never a substrate the unattended
    /// server holds.
    #[error("a paper backup is human custody, never held by the unattended server")]
    PaperOnUnattendedServer,
}

/// Decides a next-set custody's method declaration (`09-security-model.md`
/// §9.7.4.1 item 4, "Headless methods").
///
/// `custody` is the custody type the custody's kind declares, `None` for a
/// kind that declares none, and `declaration` is what the custody states.
/// The two must agree, and a copyable method's residence must conform on
/// `Headless`.
///
/// # Errors
///
/// - [`CopyableRefusal::Undeclared`] for a copyable `custody` declared
///   [`CopyableDeclaration::NotCopyable`].
/// - [`CopyableRefusal::AnotherMethod`] for a declared method other than
///   `custody`, a copyable one included where `custody` is not copyable.
/// - [`CopyableRefusal::ServerReachablePassphrase`],
///   [`CopyableRefusal::TooFewIndependentShares`] and
///   [`CopyableRefusal::PaperOnUnattendedServer`] for a residence under
///   which the method does not conform.
pub fn check_copyable_declaration(
    custody: Option<CustodyType>,
    declaration: CopyableDeclaration,
) -> Result<(), CopyableRefusal> {
    let method = match declaration {
        CopyableDeclaration::Copyable(method) => method,
        CopyableDeclaration::NotCopyable => {
            return match custody {
                Some(
                    custody @ (CustodyType::EncryptedOfflineBackup
                    | CustodyType::ShamirShares
                    | CustodyType::PaperBackup),
                ) => Err(CopyableRefusal::Undeclared { custody }),
                Some(
                    CustodyType::SecureEnclave
                    | CustodyType::AndroidKeystore
                    | CustodyType::Software
                    | CustodyType::Passkey
                    | CustodyType::Fido2Token
                    | CustodyType::Hsm,
                )
                | None => Ok(()),
            };
        }
    };
    if custody != Some(method.custody_type()) {
        return Err(CopyableRefusal::AnotherMethod {
            declared: method.custody_type(),
        });
    }
    match method {
        CopyableMethod::Encrypted {
            passphrase: PassphraseResidence::ServerReachable,
        } => Err(CopyableRefusal::ServerReachablePassphrase),
        CopyableMethod::Paper {
            custodian: PaperCustodian::UnattendedServer,
        } => Err(CopyableRefusal::PaperOnUnattendedServer),
        CopyableMethod::Shamir { shares } => {
            let independent = shares
                .iter()
                .filter(|domain| **domain == ShareDomain::Independent)
                .count();
            if independent < SHAMIR_THRESHOLD {
                return Err(CopyableRefusal::TooFewIndependentShares { independent });
            }
            Ok(())
        }
        CopyableMethod::Encrypted {
            passphrase:
                PassphraseResidence::KekIsolated { .. } | PassphraseResidence::EnteredAtEachRecovery,
        }
        | CopyableMethod::Paper {
            custodian: PaperCustodian::Human,
        } => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ENCRYPTED: CopyableMethod = CopyableMethod::Encrypted {
        passphrase: PassphraseResidence::EnteredAtEachRecovery,
    };

    fn declared(method: CopyableMethod) -> Result<(), CopyableRefusal> {
        check_copyable_declaration(
            Some(method.custody_type()),
            CopyableDeclaration::Copyable(method),
        )
    }

    #[test]
    fn each_conforming_declaration_is_admitted() {
        use ShareDomain::{Independent, OperationalHost};
        for method in [
            ENCRYPTED,
            CopyableMethod::Encrypted {
                passphrase: PassphraseResidence::KekIsolated {
                    domain: IsolationDomain::Kms,
                },
            },
            CopyableMethod::Shamir {
                shares: [
                    Independent,
                    Independent,
                    Independent,
                    OperationalHost,
                    OperationalHost,
                ],
            },
            CopyableMethod::Paper {
                custodian: PaperCustodian::Human,
            },
        ] {
            assert_eq!(declared(method), Ok(()), "{method:?}");
        }
    }

    #[test]
    fn each_nonconforming_residence_is_refused() {
        use ShareDomain::{Independent, OperationalHost};
        assert_eq!(
            declared(CopyableMethod::Encrypted {
                passphrase: PassphraseResidence::ServerReachable,
            }),
            Err(CopyableRefusal::ServerReachablePassphrase)
        );
        assert_eq!(
            declared(CopyableMethod::Shamir {
                shares: [
                    Independent,
                    Independent,
                    OperationalHost,
                    OperationalHost,
                    OperationalHost,
                ],
            }),
            Err(CopyableRefusal::TooFewIndependentShares { independent: 2 })
        );
        assert_eq!(
            declared(CopyableMethod::Paper {
                custodian: PaperCustodian::UnattendedServer,
            }),
            Err(CopyableRefusal::PaperOnUnattendedServer)
        );
    }

    #[test]
    fn a_declaration_must_match_the_kind() {
        assert_eq!(
            check_copyable_declaration(
                Some(CustodyType::ShamirShares),
                CopyableDeclaration::NotCopyable
            ),
            Err(CopyableRefusal::Undeclared {
                custody: CustodyType::ShamirShares
            })
        );
        for custody in [
            Some(CustodyType::ShamirShares),
            Some(CustodyType::Hsm),
            None,
        ] {
            assert_eq!(
                check_copyable_declaration(custody, CopyableDeclaration::Copyable(ENCRYPTED)),
                Err(CopyableRefusal::AnotherMethod {
                    declared: CustodyType::EncryptedOfflineBackup
                }),
                "{custody:?}"
            );
        }
        for custody in [Some(CustodyType::Hsm), Some(CustodyType::Software), None] {
            assert_eq!(
                check_copyable_declaration(custody, CopyableDeclaration::NotCopyable),
                Ok(()),
                "{custody:?}"
            );
        }
    }
}
