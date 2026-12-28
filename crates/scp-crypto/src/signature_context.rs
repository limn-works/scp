//! The context strings §9.5 registers, one per kind of signing key
//! (`09-security-model.md` §9.5 "Composite signature" and "Recovery
//! signature").
//!
//! Every signing function of this crate takes a [`SignatureContext`], and
//! every verifier passes the context of the role it resolved the key in, so a
//! signature made in one role fails in every other. No signing function takes
//! a context as bytes.

/// The context string a signature is made and verified under (§9.5).
///
/// The composite signature takes every variant but [`Self::Recovery`], and
/// SLH-DSA-SHA2-192s takes [`Self::Recovery`] alone: a key of one algorithm
/// never signs in a role of the other.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SignatureContext {
    /// An MLS-layer signature over the RFC 9420 `SignContent` bytes: the
    /// empty context string.
    MlsSignContent,
    /// An MLS leaf key's signature over a §9.5.1 preimage:
    /// `SCP-LEAF-SIGNATURE-V1`.
    Leaf,
    /// A root member's signature: `SCP-ROOT-SIGNATURE-V1`.
    Root,
    /// An `#active` key's signature: `SCP-ACTIVE-SIGNATURE-V1`.
    Active,
    /// A host key's signature: `SCP-HOST-SIGNATURE-V1`.
    Host,
    /// A participation signing key's signature:
    /// `SCP-PARTICIPATION-SIGNATURE-V1`.
    Participation,
    /// A pre-rotation key's SLH-DSA-SHA2-192s signature:
    /// `SCP-RECOVERY-SIGNATURE-V1`.
    Recovery,
}

impl SignatureContext {
    /// Every registered context, in the order §9.5 lists them.
    pub const ALL: [Self; 7] = [
        Self::MlsSignContent,
        Self::Leaf,
        Self::Root,
        Self::Active,
        Self::Host,
        Self::Participation,
        Self::Recovery,
    ];

    /// The context string's ASCII bytes, as the signature algorithm takes it.
    #[must_use]
    pub const fn as_bytes(self) -> &'static [u8] {
        match self {
            Self::MlsSignContent => b"",
            Self::Leaf => b"SCP-LEAF-SIGNATURE-V1",
            Self::Root => b"SCP-ROOT-SIGNATURE-V1",
            Self::Active => b"SCP-ACTIVE-SIGNATURE-V1",
            Self::Host => b"SCP-HOST-SIGNATURE-V1",
            Self::Participation => b"SCP-PARTICIPATION-SIGNATURE-V1",
            Self::Recovery => b"SCP-RECOVERY-SIGNATURE-V1",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::SignatureContext;

    /// Each context's bytes are the string §9.5 registers, and no two
    /// contexts share bytes.
    #[test]
    fn contexts_are_the_registered_strings_and_distinct() {
        let expected: [&[u8]; 7] = [
            b"",
            b"SCP-LEAF-SIGNATURE-V1",
            b"SCP-ROOT-SIGNATURE-V1",
            b"SCP-ACTIVE-SIGNATURE-V1",
            b"SCP-HOST-SIGNATURE-V1",
            b"SCP-PARTICIPATION-SIGNATURE-V1",
            b"SCP-RECOVERY-SIGNATURE-V1",
        ];
        for (context, bytes) in SignatureContext::ALL.iter().zip(expected) {
            assert_eq!(context.as_bytes(), bytes, "{context:?}");
        }
        for (i, a) in SignatureContext::ALL.iter().enumerate() {
            for b in SignatureContext::ALL.iter().skip(i + 1) {
                assert_ne!(a.as_bytes(), b.as_bytes(), "{a:?} and {b:?}");
            }
        }
    }
}
