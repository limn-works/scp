//! MLS `group_context` `scp_context_params` extension helpers (spec §5.13.3).
//!
//! Every SCP context binds its parameters into the MLS group's `group_context`
//! via a custom extension (IANA private-use type ID `0xFF02`, RFC 9420 §17.3)
//! whose `ExtensionData` is the RFC 8785 (JCS) canonical-JSON encoding of an
//! [`ActorContextExtension`]. Because the `group_context` is folded into the MLS
//! key schedule and the confirmation tag, the committed parameters are
//! cryptographically bound to the group: they cannot be silently altered after
//! creation, and any member — including a Welcome-based joiner — reads the same
//! bytes the creator committed.
//!
//! This closes finding **FFI-02**: a joiner must not build authority from
//! parameters it merely received out-of-band from the (untrusted) caller. It
//! reads [`ActorContextExtension`] out of `group_context` here and verifies it
//! against the context's declared parameters via
//! [`ActorContextExtension::verify_against`].
//!
//! # Layering
//!
//! [`ActorContextExtension`] and its canonical encoding / verification predicate
//! are the pure protocol layer (`scp_protocol::context`). This module is the MLS
//! glue: it wraps the canonical bytes in an `Extension::Unknown`, attaches it to
//! a group's `group_context` at creation (via
//! [`create_group_with_context`](crate::group::create_group_with_context)), and
//! reads it back off any member's replicated `group_context`
//! ([`ScpMlsGroup::group_context_extension`]). The creator/joiner orchestration
//! (deciding *which* [`ActorContextExtension`] to commit and calling
//! `verify_against`) lives in `scp-runtime`.
//!
//! # Extension type ID
//!
//! Uses `0xFF02` from the RFC 9420 §17.3 private-use range (`0xFF00`-`0xFFFF`),
//! sourced from the single canonical constant
//! [`scp_protocol::context::SCP_CONTEXT_EXTENSION_TYPE_ID`]. Unlike the
//! `scp_wrapping_key` `LeafNode` extension (`0xFF01`), this is a **`group_context`
//! extension**: it lives once on the group rather than once per leaf.
//!
//! # Member capabilities and `RequiredCapabilities`
//!
//! Every member's leaf declares the `0xFF02` type in its capabilities
//! ([`scp_leaf_capabilities`](crate::capabilities::scp_leaf_capabilities), the
//! one set every leaf this crate builds declares). This is **mandatory**, not
//! cosmetic: `OpenMLS` rejects an Add proposal (RFC 9420 §12.1.8.2, `valn0502`)
//! unless the joiner's leaf supports *every* extension present in the group's
//! `group_context`, so a leaf built elsewhere that omits `0xFF02` cannot join.
//!
//! Every group also lists `0xFF01` and `0xFF02` as extension types and
//! `0xF000` as a proposal type in its `RequiredCapabilities` extension
//! (`05-contexts.md` §5.13.3, "The type names the rule set";
//! `create_group_inner` writes it at founding). openmls then refuses any leaf
//! that does not declare all three (RFC 9420 §7.3 and §11.1). The `0xFF02`
//! entry is required, not redundant: openmls accepts a
//! `GroupContextExtensions` proposal only when its `RequiredCapabilities`
//! lists every non-default extension the proposal carries (`valn1001`), and
//! every key-position Commit carries such a proposal with the `0xFF02`
//! extension.
//!
//! See spec §5.13.3 and `.docs/specs/05-contexts.md`.

use openmls::group::GroupContext;
use openmls::prelude::*;

use scp_protocol::context::{
    ActorContextExtension, RunningFields, SCP_CONTEXT_EXTENSION_TYPE_ID, ScpContextExtension,
    check_running_fields,
};

use crate::error::MlsError;
use crate::group::ScpMlsGroup;

/// Builds an `Extension::Unknown` for the `scp_context_params` `group_context`
/// extension from an [`ActorContextExtension`].
///
/// The extension's `ExtensionData` is the RFC 8785 (JCS) canonical-JSON encoding
/// of `ext`, produced by [`ActorContextExtension::to_canonical_bytes`]. The type ID
/// is [`SCP_CONTEXT_EXTENSION_TYPE_ID`] (`0xFF02`).
///
/// # Errors
///
/// Returns [`MlsError::ExtensionError`] if the extension cannot be canonically
/// serialized.
pub fn make_context_params_extension(ext: &ActorContextExtension) -> Result<Extension, MlsError> {
    let bytes = ext.to_canonical_bytes().map_err(|e| {
        MlsError::ExtensionError(format!("encoding scp_context_params extension: {e}"))
    })?;
    Ok(Extension::Unknown(
        SCP_CONTEXT_EXTENSION_TYPE_ID,
        UnknownExtension(bytes),
    ))
}

/// Builds the `Extensions<GroupContext>` set to hand to
/// [`MlsGroupCreateConfig`]'s `with_group_context_extensions`, containing exactly
/// the `scp_context_params` (`0xFF02`) extension.
///
/// # Errors
///
/// Returns [`MlsError::ExtensionError`] if the extension cannot be canonically
/// serialized, or if the single-element extension set cannot be constructed
/// (e.g. `0xFF02` is somehow not valid in a `group_context`).
pub fn group_context_extensions(
    ext: &ActorContextExtension,
) -> Result<Extensions<GroupContext>, MlsError> {
    let extension = make_context_params_extension(ext)?;
    Extensions::<GroupContext>::single(extension)
        .map_err(|e| MlsError::ExtensionError(format!("building group_context extension set: {e}")))
}

/// Extracts the [`ActorContextExtension`] from a group's `group_context` extension
/// set, if the `scp_context_params` (`0xFF02`) extension is present.
///
/// Returns `Ok(None)` when the extension is absent (e.g. a wrapping-key-only
/// group created before context binding was wired). Returns an error only when
/// the `0xFF02` extension *is* present but its `ExtensionData` is not the
/// canonical encoding of an [`ActorContextExtension`].
///
/// # Errors
///
/// Returns [`MlsError::ContextExtensionRefused`] with
/// [`ContextExtensionRefusal::Undecodable`](crate::ContextExtensionRefusal::Undecodable)
/// if the `0xFF02` extension is present but its payload fails canonical
/// decoding.
pub fn extract_context_params(
    exts: &Extensions<GroupContext>,
) -> Result<Option<ActorContextExtension>, MlsError> {
    match exts.unknown(SCP_CONTEXT_EXTENSION_TYPE_ID) {
        None => Ok(None),
        Some(unknown) => {
            let ext = ActorContextExtension::from_canonical_bytes(&unknown.0)
                .map_err(crate::ContextExtensionRefusal::Undecodable)?;
            Ok(Some(ext))
        }
    }
}

/// Rule 11's running-context check of a received Commit, before merge
/// (`05-contexts.md` §5.13.3 rule 11, §5.16.3 "Reserved fields").
///
/// The `0xFF02` extension of `proposed`, the extensions the Commit's
/// `GroupContextExtensions` proposal carries, decodes as the spec
/// [`ScpContextExtension`] and commits the running-context members
/// `expected` holds, which
/// [`expected_running_fields`](scp_protocol::context::expected_running_fields)
/// derives for that Commit. The member client and the running context call
/// it before they merge or order a Commit.
///
/// # Errors
///
/// [`MlsError::ContextExtensionRefused`] with
/// [`ContextExtensionRefusal::Removed`](crate::ContextExtensionRefusal::Removed)
/// when `proposed` carries no `0xFF02` extension,
/// [`ContextExtensionRefusal::Undecodable`](crate::ContextExtensionRefusal::Undecodable)
/// when it does not decode, or
/// [`ContextExtensionRefusal::RunningFields`](crate::ContextExtensionRefusal::RunningFields)
/// naming the first member that differs.
pub fn check_commit_running_fields(
    expected: &RunningFields,
    proposed: &Extensions<GroupContext>,
) -> Result<(), MlsError> {
    let data = proposed
        .unknown(SCP_CONTEXT_EXTENSION_TYPE_ID)
        .ok_or(crate::ContextExtensionRefusal::Removed)?;
    let extension = ScpContextExtension::from_canonical_bytes(&data.0)
        .map_err(crate::ContextExtensionRefusal::Undecodable)?;
    check_running_fields(expected, &extension.running_fields())
        .map_err(|error| crate::ContextExtensionRefusal::RunningFields(error).into())
}

impl ScpMlsGroup {
    /// Reads the [`ActorContextExtension`] committed into this group's
    /// `group_context`, if present.
    ///
    /// This is the joiner's (and any member's) read path: it inspects the
    /// replicated `group_context` extensions — the same bytes the creator
    /// committed and that every member's key schedule is bound to — and decodes
    /// the `scp_context_params` (`0xFF02`) extension. The `scp-runtime` layer
    /// then calls [`ActorContextExtension::verify_against`] to check the committed
    /// parameters against the context's declared identity and parameters
    /// (spec §5.13.3, finding FFI-02).
    ///
    /// Returns `Ok(None)` for a group with no `0xFF02` extension (e.g. a
    /// wrapping-key-only group).
    ///
    /// # Errors
    ///
    /// Returns [`MlsError::GroupDestroyed`] if the group has been destroyed.
    /// Returns [`MlsError::ContextExtensionRefused`] with
    /// [`ContextExtensionRefusal::Undecodable`](crate::ContextExtensionRefusal::Undecodable)
    /// if the `0xFF02` extension is present but its payload fails canonical
    /// decoding.
    pub fn group_context_extension(&self) -> Result<Option<ActorContextExtension>, MlsError> {
        let exts = self.inner()?.extensions();
        extract_context_params(exts)
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::doc_markdown,
    clippy::panic
)]
mod tests {
    use super::*;

    use scp_clock::SystemClock;
    use scp_did::DID;
    use scp_protocol::context::params::{CeilingPolicy, ContextMode};
    use scp_protocol::context::roles::{Capability, CapabilityCeiling};
    use scp_protocol::context::{ActorContextExtension, GovernanceModelConfig};

    /// The empty governance leaf block every test Commit here carries.
    const EMPTY_BLOCK: crate::GovernanceLeafBlockInput<'static> =
        crate::GovernanceLeafBlockInput::empty("test-context");

    // -----------------------------------------------------------------------
    // Fixtures
    // -----------------------------------------------------------------------

    fn test_credential(name: &str) -> crate::credential::ScpCredential {
        crate::credential::ScpCredential::new(
            format!("did:dht:z6Mk{name}"),
            None,
            scp_did::SigningKeyId::Active,
        )
        .unwrap()
    }

    fn sample_context_extension(context_id: &str) -> ActorContextExtension {
        let governance = GovernanceModelConfig::Threshold {
            signers: vec![
                DID::from("did:dht:z6MkAlice".to_owned()),
                DID::from("did:dht:z6MkBob".to_owned()),
            ],
            threshold: 2,
            voting_window_secs: 86_400,
        };
        let ceiling = CapabilityCeiling::new([Capability::MessagesRead, Capability::MessagesWrite]);
        ActorContextExtension::for_root(scp_protocol::context::ScpContextGenesis {
            context_id: context_id.to_owned(),
            creator_did: DID::from("did:dht:z6MkAlice".to_owned()),
            creation_timestamp_secs: 1_700_000_000,
            mode: ContextMode::Encrypted,
            ttl: None,
            promotion_policy: scp_protocol::context::params::PromotionPolicy::NoPromotion,
            governance: &governance,
            ceiling_policy: CeilingPolicy::Immutable,
            ceiling: &ceiling,
            key_positions: &scp_protocol::context::key_positions::KeyPositions::default(),
        })
        .unwrap()
    }

    // -----------------------------------------------------------------------
    // Pure helper unit tests
    // -----------------------------------------------------------------------

    #[test]
    fn make_and_extract_context_params_roundtrip() {
        let ext = sample_context_extension("ctx:roundtrip");
        let extension = make_context_params_extension(&ext).unwrap();

        assert_eq!(
            extension.extension_type(),
            ExtensionType::Unknown(SCP_CONTEXT_EXTENSION_TYPE_ID),
            "extension must carry the 0xFF02 type id"
        );

        let exts = Extensions::<GroupContext>::single(extension).unwrap();
        let extracted = extract_context_params(&exts).unwrap();
        assert_eq!(extracted, Some(ext));
    }

    #[test]
    fn extract_context_params_returns_none_when_absent() {
        let exts = Extensions::<GroupContext>::default();
        let extracted = extract_context_params(&exts).unwrap();
        assert_eq!(extracted, None);
    }

    #[test]
    fn extract_context_params_rejects_malformed_payload() {
        let extension = Extension::Unknown(
            SCP_CONTEXT_EXTENSION_TYPE_ID,
            UnknownExtension(b"not canonical json".to_vec()),
        );
        let exts = Extensions::<GroupContext>::single(extension).unwrap();
        let result = extract_context_params(&exts);
        assert!(
            matches!(
                result,
                Err(MlsError::ContextExtensionRefused(
                    crate::ContextExtensionRefusal::Undecodable(
                        scp_protocol::context::ScpContextBindingError::DeserializationFailed(_)
                    )
                ))
            ),
            "malformed 0xFF02 payload must yield ContextExtensionUndecodable, got {result:?}"
        );
    }

    // -----------------------------------------------------------------------
    // MLS group integration: creator read-back
    // -----------------------------------------------------------------------

    /// The creator's own `group_context` carries the committed extension,
    /// byte-identical to what was embedded.
    #[test]
    fn create_group_with_context_embeds_extension_for_creator() {
        let cred = test_credential("alice");
        let wrapping_key = scp_crypto::p256::testing::valid_uncompressed_point(0xAA);
        let ctx_ext = sample_context_extension("ctx:creator");

        let group =
            crate::group::create_group_with_context(&cred, &wrapping_key, &ctx_ext, &SystemClock)
                .unwrap();

        let read_back = group.group_context_extension().unwrap();
        assert_eq!(
            read_back,
            Some(ctx_ext),
            "creator's group_context must contain the committed ActorContextExtension"
        );
    }

    /// A wrapping-key-only group has no `0xFF02` extension: the reader returns
    /// `None` (not an error).
    #[test]
    fn wrapping_only_group_has_no_context_extension() {
        let cred = test_credential("alice");
        let wrapping_key = scp_crypto::p256::testing::valid_uncompressed_point(0xAA);
        let group = crate::group::create_group(&cred, &wrapping_key, &SystemClock).unwrap();

        let read_back = group.group_context_extension().unwrap();
        assert_eq!(
            read_back, None,
            "a wrapping-key-only group must not report a context extension"
        );
    }

    /// Regression for the OpenMLS `valn0502` requirement: a `KeyPackage` whose
    /// leaf omits `0xFF02` from its capabilities cannot be added to a context
    /// group. No builder in this crate makes such a leaf, so the test builds
    /// it through openmls's own `KeyPackage` builder.
    #[test]
    fn a_key_package_without_0xff02_is_rejected_by_a_context_group() {
        let alice_cred = test_credential("alice");
        let alice_wrapping = scp_crypto::p256::testing::valid_uncompressed_point(0xAA);
        let ctx_ext = sample_context_extension("ctx:valn0502");
        let mut alice_group = crate::group::create_group_with_context(
            &alice_cred,
            &alice_wrapping,
            &ctx_ext,
            &SystemClock,
        )
        .unwrap();

        let provider = crate::InMemoryMlsProvider::default();
        let signer = openmls_basic_credential::SignatureKeyPair::new(
            crate::group::SCP_CIPHERSUITE.signature_algorithm(),
        )
        .unwrap();
        let bob_kp = KeyPackage::builder()
            .leaf_node_capabilities(Capabilities::new(
                None,
                Some(&[crate::group::SCP_CIPHERSUITE]),
                Some(&[ExtensionType::Unknown(
                    crate::wrapping_extension::SCP_WRAPPING_KEY_EXTENSION_TYPE,
                )]),
                Some(&[ProposalType::Custom(
                    scp_protocol::context::key_positions::KEY_HISTORY_ADVANCE_PROPOSAL_TYPE,
                )]),
                Some(&[CredentialType::Basic]),
            ))
            .leaf_node_extensions(
                Extensions::single(crate::wrapping_extension::make_wrapping_key_extension(
                    &scp_crypto::p256::testing::valid_uncompressed_point(0xBB),
                ))
                .unwrap(),
            )
            .key_package_lifetime(crate::lifetime::key_package_lifetime(&SystemClock))
            .build(
                crate::group::SCP_CIPHERSUITE,
                &provider,
                &signer,
                CredentialWithKey {
                    credential: BasicCredential::new(test_credential("bob").to_bytes().unwrap())
                        .into(),
                    signature_key: signer.to_public_vec().into(),
                },
            )
            .unwrap();
        let bob_kp_in: KeyPackageIn = bob_kp.key_package().clone().into();

        match crate::group::add_member(&mut alice_group, bob_kp_in, &EMPTY_BLOCK, &SystemClock) {
            Err(MlsError::AddMemberFailed(_)) => {}
            Err(other) => panic!("expected AddMemberFailed, got {other:?}"),
            Ok(_) => {
                panic!("a leaf without 0xFF02 support must be rejected from a context group")
            }
        }
    }

    /// A `KeyPackage` from
    /// [`generate_key_package_with_context_params`](crate::group::generate_key_package_with_context_params)
    /// declares [`scp_leaf_capabilities`](crate::capabilities::scp_leaf_capabilities),
    /// whose `0xFF02` (`scp_context_params`) entry `valn0502` checks when the
    /// KP is added to a context group, and carries the `0xFF01` wrapping-key
    /// leaf extension that admission requires (spec 09 §9.16.1).
    #[test]
    fn context_params_key_package_declares_the_scp_capabilities_and_carries_wrapping_key() {
        let cred = test_credential("kp-caps");
        let wrapping = scp_crypto::p256::testing::valid_uncompressed_point(0x5A);
        let (kp, _s, _p) =
            crate::group::generate_key_package_with_context_params(&cred, &wrapping, &SystemClock)
                .unwrap();
        assert_eq!(
            kp.key_package().leaf_node().capabilities(),
            &crate::capabilities::scp_leaf_capabilities()
        );
        assert_eq!(
            crate::wrapping_extension::extract_wrapping_key(
                kp.key_package().leaf_node().extensions()
            )
            .unwrap(),
            Some(scp_protocol::crypto::hpke::p256::P256Point::try_from(wrapping).unwrap()),
        );
    }

    // -----------------------------------------------------------------------
    // MLS group integration: through-join (the FFI-02 read path)
    // -----------------------------------------------------------------------

    /// AC (rules 1/2 substrate): a Welcome-based joiner reads the *same*
    /// [`ActorContextExtension`] the creator committed into `group_context`,
    /// byte-identical.
    #[test]
    fn context_extension_survives_welcome_join() {
        let alice_cred = test_credential("alice");
        let alice_wrapping = scp_crypto::p256::testing::valid_uncompressed_point(0xAA);
        let ctx_ext = sample_context_extension("ctx:through-join");

        let mut alice_group = crate::group::create_group_with_context(
            &alice_cred,
            &alice_wrapping,
            &ctx_ext,
            &SystemClock,
        )
        .unwrap();

        let bob_cred = test_credential("bob");
        let bob_wrapping = scp_crypto::p256::testing::valid_uncompressed_point(0xBB);
        let (bob_kp, bob_signer, bob_provider) =
            crate::group::generate_key_package_with_context_params(
                &bob_cred,
                &bob_wrapping,
                &SystemClock,
            )
            .unwrap();

        let bob_kp_in: KeyPackageIn = bob_kp.key_package().clone().into();
        let add_result =
            crate::group::add_member(&mut alice_group, bob_kp_in, &EMPTY_BLOCK, &SystemClock)
                .unwrap();

        let bob_group =
            crate::group::join_group(&add_result.welcome, bob_provider, bob_signer, &SystemClock)
                .unwrap();

        // The joiner recovers the committed extension from the replicated
        // group_context — the FFI-02 read path.
        let bob_read = bob_group.group_context_extension().unwrap();
        assert_eq!(
            bob_read,
            Some(ctx_ext.clone()),
            "joiner must read the creator's committed ActorContextExtension"
        );

        // And it is byte-identical to the creator's own view.
        assert_eq!(
            bob_group.group_context_extension().unwrap(),
            alice_group.group_context_extension().unwrap(),
            "joiner and creator must observe identical context extensions"
        );

        // Byte-for-byte identity on the canonical wire encoding.
        assert_eq!(
            bob_read.unwrap().to_canonical_bytes().unwrap(),
            ctx_ext.to_canonical_bytes().unwrap(),
            "canonical bytes must match exactly"
        );
    }

    /// AC (OpenMLS uncertainty flagged by the plan): the `group_context`
    /// extension survives *later* commits. Add a second member (epoch advance),
    /// have the first joiner process that commit, and confirm every member still
    /// reads the original extension.
    #[test]
    fn context_extension_survives_later_commits() {
        let alice_cred = test_credential("alice");
        let alice_wrapping = scp_crypto::p256::testing::valid_uncompressed_point(0xAA);
        let ctx_ext = sample_context_extension("ctx:multi-commit");

        let mut alice_group = crate::group::create_group_with_context(
            &alice_cred,
            &alice_wrapping,
            &ctx_ext,
            &SystemClock,
        )
        .unwrap();

        // Add Bob (epoch 1).
        let bob_cred = test_credential("bob");
        let bob_wrapping = scp_crypto::p256::testing::valid_uncompressed_point(0xBB);
        let (bob_kp, bob_signer, bob_provider) =
            crate::group::generate_key_package_with_context_params(
                &bob_cred,
                &bob_wrapping,
                &SystemClock,
            )
            .unwrap();
        let bob_kp_in: KeyPackageIn = bob_kp.key_package().clone().into();
        let add_bob =
            crate::group::add_member(&mut alice_group, bob_kp_in, &EMPTY_BLOCK, &SystemClock)
                .unwrap();
        let mut bob_group =
            crate::group::join_group(&add_bob.welcome, bob_provider, bob_signer, &SystemClock)
                .unwrap();

        // Add Carol (epoch 2) — a later commit distributed to existing members.
        let carol_cred = test_credential("carol");
        let carol_wrapping = scp_crypto::p256::testing::valid_uncompressed_point(0xCC);
        let (carol_kp, _carol_signer, _carol_provider) =
            crate::group::generate_key_package_with_context_params(
                &carol_cred,
                &carol_wrapping,
                &SystemClock,
            )
            .unwrap();
        let carol_kp_in: KeyPackageIn = carol_kp.key_package().clone().into();
        let add_carol =
            crate::group::add_member(&mut alice_group, carol_kp_in, &EMPTY_BLOCK, &SystemClock)
                .unwrap();

        // Bob processes the Carol-add commit to advance to epoch 2.
        let commit_bytes = crate::ratchet::serialize_mls_message(&add_carol.commit).unwrap();
        crate::encrypt::decrypt_with_sender_did(&mut bob_group, &commit_bytes).unwrap();

        assert_eq!(
            alice_group.epoch().unwrap(),
            2,
            "alice at epoch 2 after two adds"
        );
        assert_eq!(bob_group.epoch().unwrap(), 2, "bob advanced to epoch 2");

        // The context extension is unchanged for both members after the later
        // commit.
        assert_eq!(
            alice_group.group_context_extension().unwrap(),
            Some(ctx_ext.clone()),
            "creator's context extension must survive later commits"
        );
        assert_eq!(
            bob_group.group_context_extension().unwrap(),
            Some(ctx_ext.clone()),
            "joiner's context extension must survive later commits it processed"
        );
        // Spec §5.13.3 "Creation timestamp": `T0` is a genesis fact no AddMember
        // Commit changes.
        for group in [&alice_group, &bob_group] {
            assert_eq!(
                group
                    .group_context_extension()
                    .unwrap()
                    .map(|e| e.creation_timestamp_secs),
                Some(ctx_ext.creation_timestamp_secs),
            );
        }
    }

    /// Spec §5.13.3 rule 1: a `0xFF02` payload that omits
    /// `creation_timestamp_secs` is not a valid extension, so reading the
    /// group's extension fails instead of returning a value.
    #[test]
    fn a_group_whose_extension_omits_the_creation_timestamp_does_not_read() {
        let mut json = serde_json::to_value(sample_context_extension("ctx:no-t0")).unwrap();
        json.as_object_mut()
            .unwrap()
            .remove("creation_timestamp_secs")
            .expect("the fixture carries the field");
        let group = crate::group::create_group_with_raw_context_params(
            &test_credential("alice"),
            &scp_crypto::p256::testing::valid_uncompressed_point(0xAA),
            scp_protocol::jcs::to_vec(&json, scp_protocol::jcs::IntegerBound::Exact).unwrap(),
            &SystemClock,
        )
        .unwrap();
        let read = group.group_context_extension();
        assert!(
            matches!(
                &read,
                Err(MlsError::ContextExtensionRefused(
                    crate::ContextExtensionRefusal::Undecodable(
                        scp_protocol::context::ScpContextBindingError::DeserializationFailed(reason)
                    )
                )) if reason.contains("creation_timestamp_secs")
            ),
            "{read:?}"
        );
    }

    /// Spec §5.13.3 "Serialization": a member rejects an extension whose
    /// `creation_timestamp_secs` exceeds 2^53 − 1.
    #[test]
    fn a_group_whose_creation_timestamp_exceeds_two_to_the_53_minus_one_does_not_read() {
        let over = scp_protocol::context::MAX_CREATION_TIMESTAMP_SECS + 1;
        let ext = ActorContextExtension {
            creation_timestamp_secs: over,
            ..sample_context_extension("ctx:big-t0")
        };
        let group = crate::group::create_group_with_raw_context_params(
            &test_credential("alice"),
            &scp_crypto::p256::testing::valid_uncompressed_point(0xAA),
            scp_protocol::jcs::to_vec(&ext, scp_protocol::jcs::IntegerBound::Exact).unwrap(),
            &SystemClock,
        )
        .unwrap();
        let read = group.group_context_extension();
        assert!(
            matches!(
                &read,
                Err(MlsError::ContextExtensionRefused(
                    crate::ContextExtensionRefusal::Undecodable(
                        scp_protocol::context::ScpContextBindingError::CreationTimestampOutOfRange {
                            value
                        }
                    )
                )) if *value == over
            ),
            "{read:?}"
        );
    }

    // -----------------------------------------------------------------------
    // Rule 11, genesis half: a receiver refuses, before merge, a Commit whose
    // GroupContextExtensions proposal changes a genesis field or omits 0xFF02
    // -----------------------------------------------------------------------

    /// Alice's group, which commits `sample_context_extension`, and Bob, who
    /// joined it from Alice's Welcome; both sit at epoch 1.
    fn rule_11_pair(context_id: &str) -> (ScpMlsGroup, ScpMlsGroup) {
        let mut alice = crate::group::create_group_with_context(
            &test_credential("alice"),
            &scp_crypto::p256::testing::valid_uncompressed_point(0xAA),
            &sample_context_extension(context_id),
            &SystemClock,
        )
        .unwrap();
        let (bob_kp, bob_signer, bob_provider) =
            crate::group::generate_key_package_with_context_params(
                &test_credential("bob"),
                &scp_crypto::p256::testing::valid_uncompressed_point(0xBB),
                &SystemClock,
            )
            .unwrap();
        let add = crate::group::add_member(
            &mut alice,
            bob_kp.key_package().clone().into(),
            &EMPTY_BLOCK,
            &SystemClock,
        )
        .unwrap();
        let bob =
            crate::group::join_group(&add.welcome, bob_provider, bob_signer, &SystemClock).unwrap();
        assert_eq!(bob.epoch().unwrap(), 1);
        (alice, bob)
    }

    /// Alice commits a `GroupContextExtensions` proposal whose `0xFF02` is
    /// `change` applied to the committed extension, or that omits `0xFF02`
    /// when `change` is `None`. Bob refuses the Commit with `expected` and
    /// keeps his epoch and his group context's extension.
    fn assert_bob_refuses(
        context_id: &str,
        change: Option<fn(&mut ActorContextExtension)>,
        expected: &str,
    ) {
        let (mut alice, mut bob) = rule_11_pair(context_id);
        let committed = bob.group_context_extension().unwrap().unwrap();
        let data = change.map(|change| {
            let mut proposed = committed.clone();
            change(&mut proposed);
            assert_ne!(proposed, committed, "the proposal changes the extension");
            proposed.to_canonical_bytes().unwrap()
        });
        let commit =
            crate::group::hostile_group_context_extensions_commit(&mut alice, data, &EMPTY_BLOCK)
                .unwrap();
        let refused = crate::encrypt::decrypt_with_sender_did(&mut bob, &commit)
            .expect_err("Bob refuses the Commit");
        assert_eq!(refused.to_string(), expected);
        assert_eq!(bob.epoch().unwrap(), 1, "Bob's epoch is unchanged");
        assert_eq!(
            bob.group_context_extension().unwrap(),
            Some(committed),
            "Bob's group context keeps the committed extension"
        );
    }

    /// The refusal text for a change of `field`.
    fn changed(field: &'static str) -> String {
        MlsError::from(crate::ContextExtensionRefusal::GenesisChanged(
            scp_protocol::context::ScpContextBindingError::GenesisFieldChanged { field },
        ))
        .to_string()
    }

    #[test]
    fn a_receiver_refuses_a_commit_that_changes_ttl_secs() {
        assert_bob_refuses(
            "ctx:r11-ttl",
            Some(|e| e.ttl_secs = Some(7200)),
            &changed("ttl_secs"),
        );
    }

    #[test]
    fn a_receiver_refuses_a_commit_that_changes_promotion_policy_from_0_to_1() {
        assert_bob_refuses(
            "ctx:r11-promotion",
            Some(|e| e.promotion_policy = 1),
            &changed("promotion_policy"),
        );
    }

    #[test]
    fn a_receiver_refuses_a_commit_that_changes_creation_timestamp_secs() {
        assert_bob_refuses(
            "ctx:r11-t0",
            Some(|e| e.creation_timestamp_secs += 1),
            &changed("creation_timestamp_secs"),
        );
    }

    #[test]
    fn a_receiver_refuses_a_commit_that_changes_creator_did() {
        assert_bob_refuses(
            "ctx:r11-creator",
            Some(|e| e.creator_did = DID::from("did:dht:z6MkMallory".to_owned())),
            &changed("creator_did"),
        );
    }

    #[test]
    fn a_receiver_refuses_a_commit_that_changes_context_id() {
        assert_bob_refuses(
            "ctx:r11-id",
            Some(|e| e.context_id = "ctx:another".to_owned()),
            &changed("context_id"),
        );
    }

    #[test]
    fn a_receiver_refuses_a_commit_that_changes_ceiling_policy_from_0_to_1() {
        assert_bob_refuses(
            "ctx:r11-ceiling-policy",
            Some(|e| e.ceiling_policy = 1),
            &changed("ceiling_policy"),
        );
    }

    #[test]
    fn a_receiver_refuses_a_commit_that_changes_context_mode_from_0_to_1() {
        assert_bob_refuses(
            "ctx:r11-mode",
            Some(|e| e.context_mode = 1),
            &changed("context_mode"),
        );
    }

    #[test]
    fn a_receiver_refuses_a_commit_that_adds_a_parent_context_id() {
        assert_bob_refuses(
            "ctx:r11-parents",
            Some(|e| e.parent_context_ids.push("ctx:parent".to_owned())),
            &changed("parent_context_ids"),
        );
    }

    #[test]
    fn a_receiver_refuses_a_commit_that_changes_parent_governance_hash() {
        assert_bob_refuses(
            "ctx:r11-parent-hash",
            Some(|e| e.parent_governance_hash = Some([0x5a; 32])),
            &changed("parent_governance_hash"),
        );
    }

    #[test]
    fn a_receiver_refuses_a_commit_that_omits_the_context_extension() {
        assert_bob_refuses(
            "ctx:r11-omitted",
            None,
            &MlsError::from(crate::ContextExtensionRefusal::Removed).to_string(),
        );
    }

    /// Rule 11's `RequiredCapabilities` sentence: a `GroupContextExtensions`
    /// proposal that keeps `0xFF02` and adds `0xFF03`, a type every leaf
    /// supports, to `RequiredCapabilities` is refused before merge, and Bob
    /// keeps his epoch and his group context.
    #[test]
    fn a_receiver_refuses_a_commit_that_adds_a_type_to_required_capabilities() {
        use openmls::prelude::{Extension, ExtensionType, RequiredCapabilitiesExtension};
        let (mut alice, mut bob) = rule_11_pair("ctx:r11-required");
        let before = bob.inner().unwrap().extensions().clone();
        let mut extensions = before.clone();
        let mut required: Vec<ExtensionType> =
            crate::group::FOUNDING_REQUIRED_EXTENSION_TYPES.to_vec();
        required.push(ExtensionType::Unknown(
            crate::keypackage_attestation::SCP_KEYPACKAGE_ATTESTATION_EXTENSION_TYPE,
        ));
        extensions
            .add_or_replace(Extension::RequiredCapabilities(
                RequiredCapabilitiesExtension::new(
                    &required,
                    &crate::group::FOUNDING_REQUIRED_PROPOSAL_TYPES,
                    &[],
                ),
            ))
            .unwrap();
        assert_ne!(
            extensions.required_capabilities(),
            before.required_capabilities()
        );
        let commit =
            crate::group::hostile_extensions_commit(&mut alice, extensions, &EMPTY_BLOCK).unwrap();
        let refused = crate::encrypt::decrypt_with_sender_did(&mut bob, &commit)
            .expect_err("Bob refuses the Commit");
        assert!(
            matches!(
                refused,
                MlsError::ContextExtensionRefused(
                    crate::ContextExtensionRefusal::GroupContextExtensions(
                        scp_protocol::context::GroupContextRefusal::RequiredCapabilitiesChanged
                    )
                )
            ),
            "{refused:?}"
        );
        assert_eq!(bob.epoch().unwrap(), 1, "Bob's epoch is unchanged");
        assert_eq!(bob.inner().unwrap().extensions(), &before);
    }

    /// Positive control: a `GroupContextExtensions` proposal that changes only
    /// `key_positions_hash`, a field Commits update, merges at the receiver.
    #[test]
    fn a_receiver_merges_a_commit_that_changes_only_an_updatable_hash() {
        let (mut alice, mut bob) = rule_11_pair("ctx:r11-control");
        let mut proposed = bob.group_context_extension().unwrap().unwrap();
        proposed.key_positions_hash = [0x42; 32];
        let commit = crate::group::hostile_group_context_extensions_commit(
            &mut alice,
            Some(proposed.to_canonical_bytes().unwrap()),
            &EMPTY_BLOCK,
        )
        .unwrap();
        crate::encrypt::decrypt_with_sender_did(&mut bob, &commit).unwrap();
        assert_eq!(bob.epoch().unwrap(), 2);
        assert_eq!(bob.group_context_extension().unwrap(), Some(proposed));
    }

    // -----------------------------------------------------------------------
    // Rule 11's running-context check
    // -----------------------------------------------------------------------

    /// A spec extension whose running-context members are `fields`.
    fn spec_extension(fields: &RunningFields) -> ScpContextExtension {
        ScpContextExtension {
            context_id: scp_protocol::context::genesis::context_id(&fields.genesis_hash),
            genesis_hash: fields.genesis_hash,
            context_leaf_index: fields.context_leaf_index,
            context_leaf_key: fields.context_leaf_key,
            join_key_hash: fields.join_key_hash,
            operator_set_hash: fields.operator_set_hash,
            creator_did: scp_did::Identifier::from_bytes([0x21; 32]),
            creation_timestamp_secs: 1_700_000_000,
            ttl_secs: Some(3600),
            promotion_policy: 0,
            context_mode: 0,
            governance_policy_hash: [0x01; 32],
            ceiling_policy: 0,
            ceiling_hash: [0x02; 32],
            economic_policy_hash: [0x03; 32],
            governance_state_hash: [0x04; 32],
            log_head_hash: [0x05; 32],
            binding_epoch: 0,
            governance_epoch: fields.governance_epoch,
            governance_actor: fields.governance_actor,
            context_update_run: fields.context_update_run,
            key_positions_hash: [0x06; 32],
            parent_context_ids: Vec::new(),
            parent_governance_hash: None,
        }
    }

    fn running_fields() -> RunningFields {
        RunningFields {
            genesis_hash: [0x61; 32],
            context_leaf_index: 0,
            context_leaf_key: scp_protocol::context::ContextLeafKey::from(
                &scp_crypto::p256::P256PublicKey::from_sec1(
                    &scp_crypto::p256::testing::valid_uncompressed_point(0xAB),
                )
                .unwrap(),
            ),
            join_key_hash: [0x4a; 32],
            operator_set_hash: [0x51; 32],
            governance_epoch: 2,
            governance_actor: Some(scp_did::Identifier::from_bytes([0x22; 32])),
            context_update_run: 0,
        }
    }

    fn proposal(extension: &ScpContextExtension) -> Extensions<GroupContext> {
        Extensions::<GroupContext>::single(Extension::Unknown(
            SCP_CONTEXT_EXTENSION_TYPE_ID,
            UnknownExtension(extension.to_canonical_bytes().unwrap()),
        ))
        .unwrap()
    }

    /// A proposal whose running-context members are the expected ones
    /// passes; one that changes `operator_set_hash`, a reserved field, is
    /// refused with a typed rejection naming it.
    #[test]
    fn the_running_context_check_refuses_a_changed_reserved_field() {
        let expected = running_fields();
        assert!(
            check_commit_running_fields(&expected, &proposal(&spec_extension(&expected))).is_ok()
        );
        let changed = RunningFields {
            operator_set_hash: [0x52; 32],
            ..expected
        };
        let refused = check_commit_running_fields(&expected, &proposal(&spec_extension(&changed)));
        assert!(
            matches!(
                refused,
                Err(MlsError::ContextExtensionRefused(
                    crate::ContextExtensionRefusal::RunningFields(
                        scp_protocol::context::RunningFieldError {
                            field: scp_protocol::context::RunningField::OperatorSetHash
                        }
                    )
                ))
            ),
            "{refused:?}"
        );
    }

    /// A proposal with no `0xFF02` extension, or one that does not decode as
    /// the spec extension, is refused.
    #[test]
    fn the_running_context_check_refuses_an_absent_or_undecodable_extension() {
        let expected = running_fields();
        assert!(matches!(
            check_commit_running_fields(&expected, &Extensions::<GroupContext>::default()),
            Err(MlsError::ContextExtensionRefused(
                crate::ContextExtensionRefusal::Removed
            ))
        ));
        let shipped = Extensions::<GroupContext>::single(
            make_context_params_extension(&sample_context_extension("ctx:shipped")).unwrap(),
        )
        .unwrap();
        assert!(matches!(
            check_commit_running_fields(&expected, &shipped),
            Err(MlsError::ContextExtensionRefused(
                crate::ContextExtensionRefusal::Undecodable(
                    scp_protocol::context::ScpContextBindingError::DeserializationFailed(_)
                )
            ))
        ));
    }
}
