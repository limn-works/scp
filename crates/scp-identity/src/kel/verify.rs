//! Local checks on an identifier and its inception (`03-identity.md` §3.1;
//! `09-security-model.md` §9.7.4.2 R2 and R3). Neither makes a network call.

use scp_did::Identifier;
use scp_kel::{EntryVerdict, validate_entry};

use super::IdentityError;

/// Whether `inception_event`, one encoded event unit, is a valid inception
/// of `identifier` (`09-security-model.md` §9.7.4.2 R2 and R3).
///
/// The unit must recompute to `identifier`, as
/// `SHA-256("SCP-KEL-ID-V1:" ‖ signed preimage)`, and pass every step of
/// R3's check order for position zero, its signature included. A unit that
/// is discarded, recomputes to another identifier, or is not an inception
/// gives `false`.
#[must_use]
pub fn verify_did(identifier: &Identifier, inception_event: &[u8]) -> bool {
    let validation = validate_entry(identifier, &[inception_event]);
    matches!(validation.verdict, EntryVerdict::Valid { .. }) && validation.discarded.is_empty()
}

/// Parses the canonical text form of an identifier (`03-identity.md` §3.1).
///
/// # Errors
///
/// [`IdentityError::NonCanonicalIdentifier`] where `text` is not the
/// canonical form: uppercase, padded, `did:` prefixed, or of any other
/// shape. No input is lowercased, trimmed or unpadded first.
pub fn parse_identifier(text: &str) -> Result<Identifier, IdentityError> {
    Ok(text.parse::<Identifier>()?)
}

#[cfg(test)]
mod tests {
    use scp_crypto::SignatureContext;
    use scp_crypto::composite::CompositePublicKey;
    use scp_crypto::key_id::{SigningAlgorithm, SigningPublicKey};
    use scp_crypto::seed::{CompositeSeed, RecoverySeed};
    use scp_crypto::signature_field::ScpSignature;
    use scp_did::{
        CommitmentEntry, CustodyType, EntryRole, FixedCommitment, KeyAlgorithm, KeyCondition,
        KeyRole,
    };
    use scp_kel::{
        Continuation, EventPreimage, InceptionFields, KeyStateFields, KeyStateSnapshot,
        SignerGroup, SnapshotEntry, encode_preimage, prerotation_commitment,
    };
    use sha2::{Digest, Sha256};
    use zeroize::Zeroizing;

    use super::*;

    type TestError = Box<dyn std::error::Error>;
    type TestResult = Result<(), TestError>;

    /// `SHA-256(label)`, the seed spec 25 derives each fixture key from.
    fn seed_of(label: &str) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(Sha256::digest(label.as_bytes()).into())
    }

    /// A composite key whose seed is `SHA-256(label)` (§9.5 "Keys from
    /// seeds").
    struct Composite {
        signing: scp_crypto::composite::CompositeSigningKey,
        public: CompositePublicKey,
        key_id: [u8; 32],
    }

    fn composite(label: &str) -> Result<Composite, TestError> {
        let signing = CompositeSeed::from_bytes(&seed_of(label))?.signing_key()?;
        let public = signing.public_key();
        let key_id = *SigningPublicKey::MlDsa87EcdsaP384Sha512(public.clone())
            .key_id()
            .as_bytes();
        Ok(Composite {
            signing,
            public,
            key_id,
        })
    }

    fn entry(key: &Composite, role: EntryRole, custody_type: CustodyType) -> SnapshotEntry {
        SnapshotEntry {
            key_id: key.key_id,
            role,
            condition: KeyCondition::Current,
            compromised_from: 0,
            custody_type,
            key_algorithm: KeyAlgorithm::MlDsa87EcdsaP384Sha512,
        }
    }

    fn snapshot(keys: Vec<SnapshotEntry>) -> KeyStateSnapshot {
        KeyStateSnapshot {
            root_threshold: 1,
            keys,
            service_key_role: KeyRole::Active,
            delegator: Identifier::ZERO,
        }
    }

    fn root_group() -> SignerGroup {
        SignerGroup {
            indices: vec![0],
            algorithms: vec![SigningAlgorithm::MlDsa87EcdsaP384Sha512],
        }
    }

    /// One passkey-held SLH-DSA member whose seed is `SHA-256(label)`, at
    /// threshold 1.
    fn fixes_commitment(label: &str) -> Result<Continuation, TestError> {
        let next = RecoverySeed::from_bytes(&seed_of(label))?
            .signing_key()
            .public_key();
        Ok(Continuation::FixesCommitment(FixedCommitment {
            commitments: vec![CommitmentEntry {
                commitment: prerotation_commitment(&next),
                custody_type: CustodyType::Passkey,
                key_algorithm: KeyAlgorithm::SlhDsaSha2_192s,
            }],
            next_threshold: 1,
        }))
    }

    /// `BE32(len) ‖ signed preimage ‖ root index 0's 4,732-byte signature
    /// field` over the whole signed preimage under `SCP-ROOT-SIGNATURE-V1`
    /// (§9.7.4.2, "Indexed signature").
    fn signed_unit(preimage: &EventPreimage, root: &Composite) -> Result<Vec<u8>, TestError> {
        let signed = encode_preimage(preimage)?.signed_preimage();
        let signature =
            ScpSignature::from_composite(&root.signing.sign(&signed, SignatureContext::Root)?)?;
        let mut unit = u32::try_from(signed.len())?.to_be_bytes().to_vec();
        unit.extend_from_slice(&signed);
        unit.extend_from_slice(signature.as_bytes());
        Ok(unit)
    }

    /// Spec 25 Vector 51: eight root members, one per custody type from
    /// `Passkey` to `PaperBackup`, a `Software` `#active` key and one
    /// next-set member, with the `KeyState` that rotates `#active`. Returns
    /// the identifier the inception derives, the signed inception unit and
    /// the signed `KeyState` unit.
    fn vector_51() -> Result<(Identifier, Vec<u8>, Vec<u8>), TestError> {
        let mut roots = Vec::new();
        let mut keys = Vec::new();
        for (index, custody_type) in CustodyType::ALL.iter().take(8).enumerate() {
            let root = composite(&format!("scp-25-v51-root-{index}"))?;
            keys.push(entry(&root, EntryRole::RootMember, *custody_type));
            roots.push(root);
        }
        let active = composite("scp-25-v51-active")?;
        let mut inception_keys = keys.clone();
        inception_keys.push(entry(&active, EntryRole::Active, CustodyType::Software));
        let mut installed: Vec<CompositePublicKey> =
            roots.iter().map(|root| root.public.clone()).collect();
        installed.push(active.public.clone());
        let inception = EventPreimage::inception(InceptionFields {
            root_group: root_group(),
            key_state: snapshot(inception_keys),
            continuation: fixes_commitment("scp-25-v51-next")?,
            installed_keys: installed,
        });
        let encoded = encode_preimage(&inception)?;
        assert_eq!(hex::encode(encoded.event_digest()), V51_INCEPTION_DIGEST);
        let identifier = scp_kel::derive_identifier(&inception)?;
        let root = roots.first().ok_or("vector 51 has a root member")?;
        let inception_unit = signed_unit(&inception, root)?;

        let rotated = composite("scp-25-v51-active-rotated")?;
        keys.push(entry(&rotated, EntryRole::Active, CustodyType::Software));
        keys.push(SnapshotEntry {
            condition: KeyCondition::Superseded,
            ..entry(&active, EntryRole::Active, CustodyType::Software)
        });
        let key_state = EventPreimage::key_state(KeyStateFields {
            identifier,
            sequence: 1,
            predecessor_digest: encoded.event_digest(),
            root_group: root_group(),
            key_state: snapshot(keys),
            seals: Vec::new(),
            installed_keys: vec![rotated.public],
        });
        assert_eq!(
            hex::encode(encode_preimage(&key_state)?.event_digest()),
            V51_KEY_STATE_DIGEST
        );
        Ok((identifier, inception_unit, signed_unit(&key_state, root)?))
    }

    /// A signed one-member inception over fresh fixture keys whose
    /// continuation is `continuation`, and the identifier it derives.
    fn signed_inception(continuation: Continuation) -> Result<(Identifier, Vec<u8>), TestError> {
        let root = composite("scp-identity-verify-root")?;
        let active = composite("scp-identity-verify-active")?;
        let inception = EventPreimage::inception(InceptionFields {
            root_group: root_group(),
            key_state: snapshot(vec![
                entry(&root, EntryRole::RootMember, CustodyType::Software),
                entry(&active, EntryRole::Active, CustodyType::Software),
            ]),
            continuation,
            installed_keys: vec![root.public.clone(), active.public.clone()],
        });
        let identifier = scp_kel::derive_identifier(&inception)?;
        Ok((identifier, signed_unit(&inception, &root)?))
    }

    #[test]
    fn vector_51_inception_verifies() -> TestResult {
        let (identifier, unit, _) = vector_51()?;
        assert_eq!(hex::encode(identifier.as_bytes()), V51_IDENTIFIER);
        assert!(verify_did(&identifier, &unit));
        Ok(())
    }

    #[test]
    fn a_flipped_signature_byte_fails() -> TestResult {
        let (identifier, mut unit, _) = vector_51()?;
        // The first byte of the ML-DSA-87 part, after the unit's length
        // prefix, the signed preimage and the field's BE16 length.
        let signed_len = usize::try_from(u32::from_be_bytes(
            unit.get(..4).ok_or("a unit")?.try_into()?,
        ))?;
        let at = 4 + signed_len + 2;
        *unit.get_mut(at).ok_or("a signature byte")? ^= 0x01;
        assert!(!verify_did(&identifier, &unit));
        Ok(())
    }

    #[test]
    fn another_identifier_fails() -> TestResult {
        let (identifier, unit, _) = vector_51()?;
        let mut bytes = *identifier.as_bytes();
        bytes[0] ^= 0x01;
        assert!(!verify_did(&Identifier::from_bytes(bytes), &unit));
        Ok(())
    }

    #[test]
    fn a_composed_inception_that_fixes_a_commitment_verifies() -> TestResult {
        let (identifier, unit) = signed_inception(fixes_commitment("scp-identity-verify-next")?)?;
        assert!(verify_did(&identifier, &unit));
        Ok(())
    }

    #[test]
    fn an_inception_that_abandons_fails() -> TestResult {
        let (identifier, unit) = signed_inception(Continuation::Abandons)?;
        assert!(!verify_did(&identifier, &unit));
        Ok(())
    }

    #[test]
    fn a_key_state_unit_fails() -> TestResult {
        let (identifier, _, key_state_unit) = vector_51()?;
        assert!(!verify_did(&identifier, &key_state_unit));
        Ok(())
    }

    #[test]
    fn the_canonical_form_parses_and_round_trips() -> TestResult {
        let identifier = Identifier::from_bytes(
            hex::decode(V51_IDENTIFIER)?
                .try_into()
                .map_err(|_| "32 bytes")?,
        );
        assert_eq!(parse_identifier(&identifier.to_string())?, identifier);
        Ok(())
    }

    #[test]
    fn non_canonical_forms_give_1106() -> TestResult {
        let identifier = Identifier::from_bytes(
            hex::decode(V51_IDENTIFIER)?
                .try_into()
                .map_err(|_| "32 bytes")?,
        );
        let canonical = identifier.to_string();
        let body = canonical.trim_start_matches("scp:");
        let inputs = [
            canonical.to_ascii_uppercase(),
            format!("scp:{}", body.to_ascii_uppercase()),
            format!("{canonical}===="),
            format!("did:dht:{body}"),
        ];
        for input in inputs {
            let error = parse_identifier(&input)
                .err()
                .ok_or("non-canonical input parsed")?;
            assert_eq!(error, IdentityError::NonCanonicalIdentifier, "{input}");
            assert_eq!(error.code(), "SCP-IDENT-1106");
        }
        Ok(())
    }

    // Spec 25 Vector 51 (`25-test-vectors.md` §25.26): the identifier, the
    // inception's preimage digest and the `KeyState`'s preimage digest.
    const V51_IDENTIFIER: &str = "da4f3688500682fdfc07c5c6b8cfbe1fd12aab9bedb9a2f7271f94c4ad8a0ad1";
    const V51_INCEPTION_DIGEST: &str =
        "677ba9a8feb1620f2271aba239b4e3a4f914a59e1f219e6d71157844d9d4ef3f";
    const V51_KEY_STATE_DIGEST: &str =
        "87d3e97cd42ca1963418017c1bd89e7ad5d3fc5b3a08d28af740fd4c9ca876ee";
}
