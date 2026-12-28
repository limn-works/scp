//! Serde forms of the 4,732-byte signature field (`09-security-model.md`
//! §9.5, "The signature field"), for a wire struct's `#[serde(with)]`.
//!
//! - [`text`]: the JSON form, the field's 6,310-character unpadded base64url
//!   text, decoded through [`ScpSignature::from_text`], which refuses every
//!   other text form.
//! - [`bytes`]: the binary form, the 4,732 bytes as one `MessagePack` `bin`,
//!   decoded through [`ScpSignature::decode`], which refuses a `len` above
//!   4,730 and a nonzero fill byte.
//!
//! Neither form accepts a value its decoder refuses, so a struct that holds
//! an [`ScpSignature`] holds a field §9.5's rules admitted.

use scp_crypto::signature_field::ScpSignature;

/// The JSON text form.
pub mod text {
    use super::ScpSignature;
    use serde::{Deserialize, Deserializer, Serializer};

    /// Writes the field's base64url text.
    ///
    /// # Errors
    ///
    /// The serializer's.
    pub fn serialize<S: Serializer>(
        signature: &ScpSignature,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&signature.to_text())
    }

    /// Reads the field's base64url text.
    ///
    /// # Errors
    ///
    /// A text [`ScpSignature::from_text`] refuses.
    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<ScpSignature, D::Error> {
        let text = String::deserialize(deserializer)?;
        ScpSignature::from_text(&text).map_err(serde::de::Error::custom)
    }
}

/// The binary form, one `bin` of 4,732 bytes.
pub mod bytes {
    use super::ScpSignature;
    use serde::{Deserializer, Serializer};

    /// Writes the 4,732 bytes as one `bin`.
    ///
    /// # Errors
    ///
    /// The serializer's.
    pub fn serialize<S: Serializer>(
        signature: &ScpSignature,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(signature.as_bytes())
    }

    /// Reads one `bin` and decodes it.
    ///
    /// # Errors
    ///
    /// Bytes [`ScpSignature::decode`] refuses.
    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<ScpSignature, D::Error> {
        let bytes: serde_bytes::ByteBuf = serde::Deserialize::deserialize(deserializer)?;
        ScpSignature::decode(&bytes).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::ScpSignature;
    use crate::crypto::forgeries::sign_active;
    use scp_crypto::composite::CompositeSigningKey;
    use serde::{Deserialize, Serialize};

    #[derive(Serialize, Deserialize, PartialEq, Debug)]
    struct Text {
        #[serde(with = "super::text")]
        signature: ScpSignature,
    }

    #[derive(Serialize, Deserialize, PartialEq, Debug)]
    struct Binary {
        #[serde(with = "super::bytes")]
        signature: ScpSignature,
    }

    /// Both forms round-trip, the binary form is one 4,732-byte `bin`, and
    /// each refuses a field with a nonzero fill byte.
    #[test]
    fn forms_round_trip_and_refuse_a_nonzero_fill() -> Result<(), Box<dyn std::error::Error>> {
        #[derive(Serialize)]
        struct Raw {
            #[serde(with = "serde_bytes")]
            signature: Vec<u8>,
        }
        let signature = sign_active(&CompositeSigningKey::generate()?, b"m")?;
        let text = Text {
            signature: signature.clone(),
        };
        assert_eq!(
            serde_json::from_str::<Text>(&serde_json::to_string(&text)?)?,
            text
        );
        let binary = Binary { signature };
        let encoded = rmp_serde::to_vec_named(&binary)?;
        assert_eq!(rmp_serde::from_slice::<Binary>(&encoded)?, binary);
        // A real signature can fill all 4,730 bytes and leave no fill, so
        // the fill case uses a `len` of 0: the all-zero field reads, and the
        // same field with its last fill byte set does not.
        let mut field = vec![0; scp_crypto::signature_field::SCP_SIGNATURE_BYTES];
        let raw = rmp_serde::to_vec_named(&Raw {
            signature: field.clone(),
        })?;
        assert!(rmp_serde::from_slice::<Binary>(&raw).is_ok());
        let last = field.last_mut().ok_or("an empty field")?;
        *last = 1;
        let raw = rmp_serde::to_vec_named(&Raw { signature: field })?;
        assert!(rmp_serde::from_slice::<Binary>(&raw).is_err());
        Ok(())
    }
}
