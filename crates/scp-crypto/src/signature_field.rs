//! The signature field, the one fixed form a composite signature travels in
//! outside MLS (`09-security-model.md` §9.5 "The signature field"; ADR-073,
//! "Order of the change", step 2).
//!
//! A field is [`SCP_SIGNATURE_BYTES`] (4,732) bytes: `BE16(len) ‖ signature ‖
//! zero bytes`, where `len` is the length of the RFC 10073 signature, at most
//! 4,730, and the zero bytes fill the field. So no record's length depends on
//! the signature it holds. Every field a spec types as `ScpSignature`, or
//! writes as `signature (4,732)`, holds this form.

use crate::composite::{CompositeSignature, MAX_SIGNATURE_LEN};

/// Length of the signature field (§9.5, §9.18).
pub const SCP_SIGNATURE_BYTES: usize = 4732;

/// Length of the field's length prefix.
const LEN_PREFIX: usize = 2;

const _: () = assert!(LEN_PREFIX + MAX_SIGNATURE_LEN == SCP_SIGNATURE_BYTES);

/// Errors from decoding or filling a signature field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum SignatureFieldError {
    /// The field was not [`SCP_SIGNATURE_BYTES`] bytes.
    #[error("signature field must be {SCP_SIGNATURE_BYTES} bytes, got {0}")]
    FieldLength(usize),
    /// The field's `len` was above 4,730.
    #[error("signature field length {0} is above {MAX_SIGNATURE_LEN}")]
    SignatureLength(usize),
    /// A byte of the zero fill was not zero.
    #[error("signature field fill holds a nonzero byte at offset {0}")]
    NonzeroFill(usize),
}

/// A signature field: 4,732 bytes holding one composite signature, its
/// length, and zero fill. Every value of this type decoded under §9.5's rules
/// or was filled from a signer's output.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct ScpSignature(Box<[u8; SCP_SIGNATURE_BYTES]>);

impl core::fmt::Debug for ScpSignature {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "ScpSignature(len {})", self.signature().len())
    }
}

impl ScpSignature {
    /// Fills a field from a composite signature.
    ///
    /// # Errors
    ///
    /// [`SignatureFieldError::SignatureLength`] for a signature above 4,730
    /// bytes, which no signer returns.
    pub fn from_composite(signature: &CompositeSignature) -> Result<Self, SignatureFieldError> {
        let bytes = signature.as_bytes();
        let len = u16::try_from(bytes.len())
            .ok()
            .filter(|len| usize::from(*len) <= MAX_SIGNATURE_LEN)
            .ok_or(SignatureFieldError::SignatureLength(bytes.len()))?;
        let mut field = Box::new([0u8; SCP_SIGNATURE_BYTES]);
        let (prefix, rest) = field.split_at_mut(LEN_PREFIX);
        prefix.copy_from_slice(&len.to_be_bytes());
        let (body, _fill) = rest.split_at_mut(bytes.len());
        body.copy_from_slice(bytes);
        Ok(Self(field))
    }

    /// Decodes a field, refusing a field of another length, a `len` above
    /// 4,730, and a nonzero fill byte (§9.5: "A verifier MUST reject a field
    /// whose `len` is above 4,730 or whose filling holds a nonzero byte").
    ///
    /// # Errors
    ///
    /// [`SignatureFieldError::FieldLength`],
    /// [`SignatureFieldError::SignatureLength`] or
    /// [`SignatureFieldError::NonzeroFill`].
    pub fn decode(bytes: &[u8]) -> Result<Self, SignatureFieldError> {
        let field: &[u8; SCP_SIGNATURE_BYTES] = bytes
            .try_into()
            .map_err(|_| SignatureFieldError::FieldLength(bytes.len()))?;
        let (prefix, rest) = field.split_at(LEN_PREFIX);
        let len = usize::from(u16::from_be_bytes([prefix[0], prefix[1]]));
        if len > MAX_SIGNATURE_LEN {
            return Err(SignatureFieldError::SignatureLength(len));
        }
        let (_, fill) = rest.split_at(len);
        if let Some(at) = fill.iter().position(|byte| *byte != 0) {
            return Err(SignatureFieldError::NonzeroFill(LEN_PREFIX + len + at));
        }
        Ok(Self(Box::new(*field)))
    }

    /// The 4,732-byte field.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; SCP_SIGNATURE_BYTES] {
        &self.0
    }

    /// The RFC 10073 signature the field holds, the `len` bytes after the
    /// prefix, for [`crate::composite::verify`].
    #[must_use]
    pub fn signature(&self) -> &[u8] {
        let len = usize::from(u16::from_be_bytes([self.0[0], self.0[1]]));
        self.0.get(LEN_PREFIX..LEN_PREFIX + len).unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SignatureContext;
    use crate::composite::{CompositeSigningKey, verify};

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    /// A field filled from a signer's output is 4,732 bytes, leads with the
    /// signature's length, holds the signature, and zero-fills the rest; it
    /// decodes to itself and its signature verifies.
    #[test]
    fn filled_field_round_trips() -> TestResult {
        let key = CompositeSigningKey::generate()?;
        let signature = key.sign(b"message", SignatureContext::Active)?;
        let field = ScpSignature::from_composite(&signature)?;
        let bytes = field.as_bytes();
        let len = signature.as_bytes().len();
        assert_eq!(bytes.len(), 4732);
        assert_eq!(usize::from(u16::from_be_bytes([bytes[0], bytes[1]])), len);
        assert_eq!(&bytes[2..2 + len], signature.as_bytes());
        assert!(bytes[2 + len..].iter().all(|b| *b == 0));
        let decoded = ScpSignature::decode(bytes)?;
        assert_eq!(decoded, field);
        verify(
            &key.public_key(),
            b"message",
            SignatureContext::Active,
            decoded.signature(),
        )?;
        Ok(())
    }

    /// PQ-010 criterion 5: a `len` of 4,731 is refused, and 4,730 is the
    /// largest that decodes.
    #[test]
    fn decode_rejects_len_above_4730() {
        let mut field = [0u8; SCP_SIGNATURE_BYTES];
        field[..2].copy_from_slice(&4731u16.to_be_bytes());
        assert_eq!(
            ScpSignature::decode(&field),
            Err(SignatureFieldError::SignatureLength(4731))
        );
        field[..2].copy_from_slice(&u16::MAX.to_be_bytes());
        assert_eq!(
            ScpSignature::decode(&field),
            Err(SignatureFieldError::SignatureLength(usize::from(u16::MAX)))
        );
        field[..2].copy_from_slice(&4730u16.to_be_bytes());
        assert!(ScpSignature::decode(&field).is_ok());
    }

    /// PQ-010 criterion 5: a nonzero byte anywhere in the fill is refused,
    /// the first and the last fill byte included.
    #[test]
    fn decode_rejects_nonzero_fill() {
        let len = 4700usize;
        let mut field = [0u8; SCP_SIGNATURE_BYTES];
        field[..2].copy_from_slice(&4700u16.to_be_bytes());
        field[2..2 + len].fill(0xab);
        assert!(ScpSignature::decode(&field).is_ok());
        for at in [2 + len, SCP_SIGNATURE_BYTES - 1] {
            let mut bad = field;
            bad[at] = 0x01;
            assert_eq!(
                ScpSignature::decode(&bad),
                Err(SignatureFieldError::NonzeroFill(at))
            );
        }
    }

    /// PQ-010 criterion 5: a field of any other length is refused.
    #[test]
    fn decode_rejects_other_lengths() {
        let field = [0u8; SCP_SIGNATURE_BYTES + 1];
        for len in [0, 2, SCP_SIGNATURE_BYTES - 1, SCP_SIGNATURE_BYTES + 1] {
            assert_eq!(
                ScpSignature::decode(&field[..len]),
                Err(SignatureFieldError::FieldLength(len))
            );
        }
    }
}
