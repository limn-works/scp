//! Key custody conformance test macro.
//!
//! The `key_custody_conformance` macro generates 26 test cases that validate
//! any `KeyCustody` implementation against the
//! protocol specification (ADR-006):
//!
//! 1. `generate_sign_verify_roundtrip` — generate Ed25519 keypair, sign data, verify signature
//! 2. `destroy_prevents_sign` — generate, destroy, attempt sign -> `KeyNotFound`;
//!    later generates never return the destroyed id
//! 3. `distinct_handles` — generate two keypairs, handles are different
//! 4. `sign_with_invalid_handle_errors` — sign with non-existent handle -> `KeyNotFound`
//! 5. `composite_generate_sign_verify` — composite signing key: 2,689-byte
//!    public key; a `sign_composite` signature verifies over the message and
//!    context given and over no other; the recovery context is refused with
//!    `CustodyError`; `sign_composite` refuses an Ed25519 key and `sign` a
//!    composite key, each with `WrongKeyType` (§9.5)
//! 6. `wrong_key_type` — `sign` or `sign_composite` with an MLKEM1024-P384
//!    key, or `decapsulate` with a composite signing key, yields
//!    `WrongKeyType`
//! 7. `destroy_prevents_use` — a destroyed composite signing key and
//!    MLKEM1024-P384 key can no longer sign, decapsulate, or report a public
//!    key: each is `KeyNotFound`
//! 8. `identity_keys_derive` — an identity key, generated or imported (or,
//!    for a custody expanded with `imports: false`, generated, with the
//!    import refused as `Unsupported`), derives the same v1 and v2
//!    pseudonyms on every call
//! 9. `derive_from_operational_key_is_not_identity_key` — an operational
//!    key of every type is refused as a derivation source with
//!    `NotIdentityKey`, and the operational Ed25519 key still signs
//! 10. `destroyed_identity_derives_key_not_found` — after an identity is
//!     destroyed, its v1 and v2 derivations fail with `KeyNotFound`, and a
//!     bystander identity still derives the same points (§9.10.4.A)
//!
//! The key-event cases (spec 16 §16.12.3; SCP-345) run on a handle from
//! `generate_key_event_keypair` unless they name another. An expansion with
//! `key_events: false`, for a custody that holds no key-event key (a key
//! file, `17-persistence-and-storage.md` §17.8), instead requires that mint,
//! `sign_change` and `sign_probe` each to be refused as `Unsupported`, and
//! every case that names a key-event refusal then requires `Unsupported`:
//!
//! 11. `key_event_refuses_sign` — `sign` and `sign_composite` are each
//!     `WrongKeyType`
//! 12. `key_event_refuses_derive_pseudonym` — v1 derivation is
//!     `NotIdentityKey`
//! 13. `key_event_refuses_derive_rotatable_pseudonym` — v2 derivation is
//!     `NotIdentityKey`
//! 14. `key_event_not_minted_by_generate_keypair` —
//!     `generate_keypair(CompositeKeyEvent)` is `WrongKeyType`
//! 15. `identity_mint_never_key_event` — an identity handle refuses
//!     `sign_change` with `WrongKeyType` and signs Ed25519
//! 16. `key_event_signs_change` — `sign_change` under `Root` over a fixed
//!     inception verifies through `scp_kel::verify_indexed` under the
//!     handle's 2,689-byte composite public key; under `Active` it signs a
//!     signature that does not verify as a key-event signature; under
//!     `Recovery` it is `WrongKeyType` (§9.5)
//! 17. `signing_key_refuses_sign_change` — a `CompositeSigning` handle refuses
//!     `sign_change` and `sign_probe` with `WrongKeyType`
//! 18. `no_import_as_key_event` — an imported key, if the custody imports at
//!     all, refuses `sign_change` with `WrongKeyType`
//! 19. `key_event_signs_probe` — `sign_probe` verifies through
//!     `ProbeSignature::verify` over the probe's message, and fails over
//!     another probe
//! 20. `destroyed_key_event_handle_refuses_sign_change` — after a destroy,
//!     `sign_change` and `sign_probe` are `MemberNotFound`
//!
//! The MLKEM1024-P384 cases (ADR-073 decision 7, `09-security-model.md` §9.5):
//!
//! 21. `mlkem1024p384_decapsulate_matches_encapsulation` — a generated
//!     `HpkeMlKem1024P384` key has a 1,665-byte public key, and `decapsulate`
//!     of an encapsulation to it returns the encapsulation's shared secret,
//!     the one input of the HPKE key schedule that opens a seal to the key
//! 22. `decapsulate_refuses_other_key_types` — an Ed25519 and a composite
//!     signing handle are each refused with `WrongKeyType`
//! 23. `key_event_refuses_decapsulate` — a key-event handle is refused with
//!     `WrongKeyType`
//! 24. `decapsulate_refuses_malformed_enc` — an `enc` of 1,664 or 1,666 bytes,
//!     and one whose P-384 part is not a point, are refused with `InvalidEnc`
//! 25. `decapsulate_checks_enc_before_reading_any_key` — a malformed `enc`
//!     under a destroyed key is `InvalidEnc`, not `KeyNotFound`
//! 26. `destroyed_mlkem1024p384_key_refuses_decapsulate` — after a destroy,
//!     `decapsulate` and `public_key` are `KeyNotFound`
//!
//! See ADR-006 in `.docs/adrs/phase-1.md` for the platform adapter design.

/// Generates 26 conformance tests for a `KeyCustody` implementation.
///
/// # Arguments
///
/// The macro takes an expression that evaluates to an instance of a type
/// implementing `KeyCustody`. This expression is called once per test to
/// create a fresh custody provider with no pre-existing keys.
///
/// A custody that cannot import a seed (`import_ed25519_signing_key` is
/// [`PlatformError::Unsupported`](scp_platform::PlatformError::Unsupported),
/// as the trait requires of such a backend) adds `, imports: false`; its
/// `identity_keys_derive` then requires that refusal and derives from the
/// generated identity alone. Every other expansion requires the import.
///
/// A custody that holds no key-event key adds `, key_events: false` (after
/// `imports:` when both are given); its key-event cases then require the
/// `Unsupported` refusal of the mint and of both `KeyEventSigner` methods.
///
/// # Example
///
/// ```ignore
/// use scp_testing::key_custody_conformance;
///
/// key_custody_conformance!(InMemoryKeyCustody::new());
/// ```
///
/// See ADR-006 and spec section 17.11.
#[macro_export]
macro_rules! key_custody_conformance {
    ($factory:expr) => {
        $crate::key_custody_conformance!($factory, imports: true, key_events: true);
    };
    ($factory:expr, imports: $imports:literal) => {
        $crate::key_custody_conformance!($factory, imports: $imports, key_events: true);
    };
    ($factory:expr, key_events: $key_events:literal) => {
        $crate::key_custody_conformance!($factory, imports: true, key_events: $key_events);
    };
    ($factory:expr, imports: $imports:literal, key_events: $key_events:literal) => {
        #[allow(
            clippy::unwrap_used,
            clippy::expect_used,
            clippy::panic,
            unused_imports
        )]
        mod key_custody_conformance {
            use super::*;

            use scp_platform::{KeyCustody, KeyHandle, KeyType, PlatformError};
            use $crate::conformance::key_custody::test_helpers::assert_key_not_found;

            #[tokio::test]
            async fn key_event_refuses_sign() {
                let custody = $factory;
                $crate::conformance::key_custody::cases::key_event_refuses_sign(&custody, $key_events).await;
            }

            #[tokio::test]
            async fn key_event_refuses_decapsulate() {
                let custody = $factory;
                $crate::conformance::key_custody::cases::key_event_refuses_decapsulate(&custody, $key_events).await;
            }

            #[tokio::test]
            async fn mlkem1024p384_decapsulate_matches_encapsulation() {
                let custody = $factory;
                let handle = custody
                    .generate_keypair(KeyType::HpkeMlKem1024P384)
                    .await
                    .expect("generate_keypair(HpkeMlKem1024P384) should succeed");
                let public_key = custody
                    .public_key(&handle)
                    .await
                    .expect("public_key should succeed");
                assert_eq!(
                    public_key.as_bytes().len(),
                    1665,
                    "an MLKEM1024-P384 public key is 1,665 bytes"
                );
                let (enc, expected) =
                    $crate::conformance::key_custody::test_helpers::mlkem1024p384_encapsulate(
                        public_key.as_bytes(),
                    )
                    .expect("encapsulate to the custody's public key");
                let shared = custody
                    .decapsulate(&handle, &enc)
                    .await
                    .expect("decapsulate should succeed");
                assert!(
                    *shared.as_bytes() == expected,
                    "decapsulate must return the secret the encapsulation to its key produced"
                );
            }

            #[tokio::test]
            async fn decapsulate_refuses_other_key_types() {
                let custody = $factory;
                let enc = $crate::conformance::key_custody::test_helpers::mlkem1024p384_enc()
                    .expect("a well-formed enc");
                for key_type in [KeyType::Ed25519, KeyType::CompositeSigning] {
                    let handle = custody
                        .generate_keypair(key_type)
                        .await
                        .expect("generate_keypair should succeed");
                    let result = custody.decapsulate(&handle, &enc).await;
                    assert!(
                        matches!(
                            &result,
                            Err(PlatformError::WrongKeyType {
                                expected: KeyType::HpkeMlKem1024P384,
                                actual,
                            }) if *actual == key_type
                        ),
                        "decapsulate with a {key_type:?} key must be WrongKeyType, got {:?}",
                        result.map(|_| ())
                    );
                }
            }

            #[tokio::test]
            async fn decapsulate_refuses_malformed_enc() {
                let custody = $factory;
                let handle = custody
                    .generate_keypair(KeyType::HpkeMlKem1024P384)
                    .await
                    .expect("generate_keypair(HpkeMlKem1024P384) should succeed");
                let enc = $crate::conformance::key_custody::test_helpers::mlkem1024p384_enc()
                    .expect("a well-formed enc");
                let mut long = enc.clone();
                long.push(0);
                for (label, bad, len) in [("short", &enc[1..], 1664usize), ("long", &long[..], 1666)]
                {
                    let result = custody.decapsulate(&handle, bad).await;
                    assert!(
                        matches!(
                            result,
                            Err(PlatformError::InvalidEnc(
                                ::scp_crypto::mlkem1024p384::KemError::EncLength(n)
                            )) if n == len
                        ),
                        "a {label} enc must be InvalidEnc, got {:?}",
                        result.map(|_| ())
                    );
                }
                let mut off_curve = enc;
                let last = off_curve.len() - 1;
                off_curve[last] ^= 1;
                let result = custody.decapsulate(&handle, &off_curve).await;
                assert!(
                    matches!(
                        result,
                        Err(PlatformError::InvalidEnc(
                            ::scp_crypto::mlkem1024p384::KemError::P384(_)
                        ))
                    ),
                    "an enc whose P-384 part is not a point must be InvalidEnc, got {:?}",
                    result.map(|_| ())
                );
            }

            /// The `enc` is checked before any key is looked up, read or
            /// expanded (§9.5): a malformed `enc` under a key the custody
            /// never held is still `InvalidEnc`, not `KeyNotFound`. Fails if
            /// a custody reads its key store before it checks `enc`.
            #[tokio::test]
            async fn decapsulate_checks_enc_before_reading_any_key() {
                let custody = $factory;
                let handle = custody
                    .generate_keypair(KeyType::HpkeMlKem1024P384)
                    .await
                    .expect("generate_keypair(HpkeMlKem1024P384) should succeed");
                custody
                    .destroy_key(&handle)
                    .await
                    .expect("destroy_key should succeed");
                let enc = $crate::conformance::key_custody::test_helpers::mlkem1024p384_enc()
                    .expect("a well-formed enc");
                let result = custody.decapsulate(&handle, &enc[1..]).await;
                assert!(
                    matches!(
                        result,
                        Err(PlatformError::InvalidEnc(
                            ::scp_crypto::mlkem1024p384::KemError::EncLength(1664)
                        ))
                    ),
                    "a short enc under an absent key must be InvalidEnc, got {:?}",
                    result.map(|_| ())
                );
            }

            #[tokio::test]
            async fn destroyed_mlkem1024p384_key_refuses_decapsulate() {
                let custody = $factory;
                let handle = custody
                    .generate_keypair(KeyType::HpkeMlKem1024P384)
                    .await
                    .expect("generate_keypair(HpkeMlKem1024P384) should succeed");
                custody
                    .destroy_key(&handle)
                    .await
                    .expect("destroy_key should succeed");
                let enc = $crate::conformance::key_custody::test_helpers::mlkem1024p384_enc()
                    .expect("a well-formed enc");
                assert_key_not_found(
                    custody.decapsulate(&handle, &enc).await.map(|_| ()),
                    "decapsulate with a destroyed MLKEM1024-P384 key",
                );
                assert_key_not_found(
                    custody.public_key(&handle).await.map(|_| ()),
                    "public_key of a destroyed MLKEM1024-P384 key",
                );
            }

            #[tokio::test]
            async fn key_event_refuses_derive_pseudonym() {
                let custody = $factory;
                $crate::conformance::key_custody::cases::key_event_refuses_derive_pseudonym(&custody, $key_events).await;
            }

            #[tokio::test]
            async fn key_event_refuses_derive_rotatable_pseudonym() {
                let custody = $factory;
                $crate::conformance::key_custody::cases::key_event_refuses_derive_rotatable_pseudonym(&custody, $key_events).await;
            }

            #[tokio::test]
            async fn key_event_not_minted_by_generate_keypair() {
                let custody = $factory;
                $crate::conformance::key_custody::cases::key_event_not_minted_by_generate_keypair(&custody, $key_events).await;
            }

            #[tokio::test]
            async fn identity_mint_never_key_event() {
                let custody = $factory;
                $crate::conformance::key_custody::cases::identity_mint_never_key_event(&custody, $key_events).await;
            }

            #[tokio::test]
            async fn key_event_signs_change() {
                let custody = $factory;
                $crate::conformance::key_custody::cases::key_event_signs_change(&custody, $key_events).await;
            }

            #[tokio::test]
            async fn signing_key_refuses_sign_change() {
                let custody = $factory;
                $crate::conformance::key_custody::cases::signing_key_refuses_sign_change(&custody, $key_events).await;
            }

            #[tokio::test]
            async fn no_import_as_key_event() {
                let custody = $factory;
                $crate::conformance::key_custody::cases::no_import_as_key_event(&custody, $key_events).await;
            }

            #[tokio::test]
            async fn key_event_signs_probe() {
                let custody = $factory;
                $crate::conformance::key_custody::cases::key_event_signs_probe(&custody, $key_events).await;
            }

            #[tokio::test]
            async fn destroyed_key_event_handle_refuses_sign_change() {
                let custody = $factory;
                $crate::conformance::key_custody::cases::destroyed_key_event_handle_refuses_sign_change(&custody, $key_events).await;
            }

            #[tokio::test]
            async fn generate_sign_verify_roundtrip() {
                let custody = $factory;
                let handle = custody
                    .generate_keypair(KeyType::Ed25519)
                    .await
                    .expect("generate_keypair should succeed");

                let data = b"conformance test data";
                let signature = custody
                    .sign(&handle, data)
                    .await
                    .expect("sign should succeed");

                let public_key = custody
                    .public_key(&handle)
                    .await
                    .expect("public_key should succeed");

                // Verify the Ed25519 signature using the public key.
                $crate::conformance::key_custody::test_helpers::verify_ed25519_signature(
                    public_key.as_bytes(),
                    data,
                    signature.as_bytes(),
                );
            }

            #[tokio::test]
            async fn destroy_prevents_sign() {
                let custody = $factory;
                let handle = custody
                    .generate_keypair(KeyType::Ed25519)
                    .await
                    .expect("generate_keypair should succeed");

                // Destroy the key.
                custody
                    .destroy_key(&handle)
                    .await
                    .expect("destroy_key should succeed");

                assert_key_not_found(
                    custody.sign(&handle, b"data").await.map(|_| ()),
                    "sign with a destroyed key",
                );

                // The destroyed id is never issued again (spec 16 §16.12.3).
                for _ in 0..4 {
                    let fresh = custody
                        .generate_keypair(KeyType::Ed25519)
                        .await
                        .expect("generate_keypair after destroy should succeed");
                    assert_ne!(fresh, handle, "a destroyed key's id was issued again");
                }
            }

            #[tokio::test]
            async fn distinct_handles() {
                let custody = $factory;
                let handle_a = custody
                    .generate_keypair(KeyType::Ed25519)
                    .await
                    .expect("first generate_keypair should succeed");

                let handle_b = custody
                    .generate_keypair(KeyType::Ed25519)
                    .await
                    .expect("second generate_keypair should succeed");

                assert_ne!(
                    handle_a, handle_b,
                    "two generated keypairs should have distinct handles"
                );

                // Also verify they produce different public keys.
                let pk_a = custody
                    .public_key(&handle_a)
                    .await
                    .expect("public_key a should succeed");
                let pk_b = custody
                    .public_key(&handle_b)
                    .await
                    .expect("public_key b should succeed");
                assert_ne!(
                    pk_a, pk_b,
                    "two generated keypairs should have distinct public keys"
                );
            }

            #[tokio::test]
            async fn sign_with_invalid_handle_errors() {
                let custody = $factory;
                // Use an extremely high handle ID that was never generated.
                let invalid_handle = KeyHandle::new(u64::MAX);

                assert_key_not_found(
                    custody.sign(&invalid_handle, b"data").await.map(|_| ()),
                    "sign with a handle never generated",
                );
            }

            #[tokio::test]
            async fn composite_generate_sign_verify() {
                use scp_crypto::SignatureContext;
                let custody = $factory;
                let handle = custody
                    .generate_keypair(KeyType::CompositeSigning)
                    .await
                    .expect("generate_keypair(CompositeSigning) should succeed");
                let public_key = custody
                    .public_key(&handle)
                    .await
                    .expect("public_key should succeed");
                assert_eq!(
                    public_key.as_bytes().len(),
                    scp_crypto::composite::PUBLIC_KEY_LEN,
                    "a composite signing key's public key is 2,689 bytes"
                );

                for (message, context) in [
                    (&b""[..], SignatureContext::Active),
                    (b"a host record", SignatureContext::Host),
                    (&[0xA5; 1000][..], SignatureContext::Participation),
                ] {
                    let signature = custody
                        .sign_composite(&handle, message, context)
                        .await
                        .expect("sign should succeed");
                    assert_eq!(
                        signature.as_bytes().len(),
                        scp_crypto::signature_field::SCP_SIGNATURE_BYTES,
                        "the signature field is 4,732 bytes"
                    );
                    $crate::conformance::key_custody::test_helpers::verify_composite_signature(
                        public_key.as_bytes(),
                        message,
                        context,
                        &signature,
                    )
                    .expect("the composite signature must verify");
                    let other = if context == SignatureContext::Active {
                        SignatureContext::Root
                    } else {
                        SignatureContext::Active
                    };
                    assert!(
                        $crate::conformance::key_custody::test_helpers::verify_composite_signature(
                            public_key.as_bytes(),
                            message,
                            other,
                            &signature,
                        )
                        .is_err(),
                        "a signature must not verify under another context"
                    );
                    assert!(
                        $crate::conformance::key_custody::test_helpers::verify_composite_signature(
                            public_key.as_bytes(),
                            b"another message",
                            context,
                            &signature,
                        )
                        .is_err(),
                        "a signature must not verify over another message"
                    );
                }

                let recovery = custody
                    .sign_composite(&handle, b"m", SignatureContext::Recovery)
                    .await;
                assert!(
                    matches!(recovery, Err(scp_platform::PlatformError::CustodyError(_))),
                    "the recovery context belongs to SLH-DSA, got {:?}",
                    recovery.map(|_| ())
                );
                let ed25519 = custody
                    .generate_keypair(KeyType::Ed25519)
                    .await
                    .expect("generate_keypair(Ed25519) should succeed");
                let refused = custody
                    .sign_composite(&ed25519, b"m", SignatureContext::Active)
                    .await;
                assert!(
                    matches!(
                        refused,
                        Err(scp_platform::PlatformError::WrongKeyType {
                            expected: KeyType::CompositeSigning,
                            actual: KeyType::Ed25519,
                        })
                    ),
                    "sign_composite refuses an Ed25519 key, got {:?}",
                    refused.map(|_| ())
                );
                let refused = custody.sign(&handle, b"m").await;
                assert!(
                    matches!(
                        refused,
                        Err(scp_platform::PlatformError::WrongKeyType {
                            expected: KeyType::Ed25519,
                            actual: KeyType::CompositeSigning,
                        })
                    ),
                    "sign refuses a composite signing key, got {:?}",
                    refused.map(|_| ())
                );
            }

            #[tokio::test]
            async fn destroy_prevents_use() {
                let custody = $factory;
                let signing = custody
                    .generate_keypair(KeyType::CompositeSigning)
                    .await
                    .expect("generate_keypair(CompositeSigning) should succeed");
                let kem = custody
                    .generate_keypair(KeyType::HpkeMlKem1024P384)
                    .await
                    .expect("generate_keypair(HpkeMlKem1024P384) should succeed");
                // A well-formed enc, so only the destroyed key can refuse.
                let enc = $crate::conformance::key_custody::test_helpers::mlkem1024p384_enc()
                    .expect("a well-formed enc");
                custody
                    .destroy_key(&signing)
                    .await
                    .expect("destroy_key(CompositeSigning) should succeed");
                custody
                    .destroy_key(&kem)
                    .await
                    .expect("destroy_key(HpkeMlKem1024P384) should succeed");

                assert_key_not_found(
                    custody
                        .sign_composite(&signing, &[0u8; 32], scp_crypto::SignatureContext::Active)
                        .await
                        .map(|_| ()),
                    "sign_composite with a destroyed composite signing key",
                );
                assert_key_not_found(
                    custody.public_key(&signing).await.map(|_| ()),
                    "public_key of a destroyed composite signing key",
                );
                assert_key_not_found(
                    custody.decapsulate(&kem, &enc).await.map(|_| ()),
                    "decapsulate with a destroyed MLKEM1024-P384 key",
                );
                assert_key_not_found(
                    custody.public_key(&kem).await.map(|_| ()),
                    "public_key of a destroyed MLKEM1024-P384 key",
                );
            }

            #[tokio::test]
            async fn identity_keys_derive() {
                let custody = $factory;
                let generated = custody
                    .generate_identity_keypair()
                    .await
                    .expect("generate_identity_keypair should succeed");
                let import = custody
                    .import_ed25519_signing_key(
                        &$crate::conformance::key_custody::test_helpers::import_seed(),
                    )
                    .await;
                let mut identities = vec![generated];
                if $imports {
                    identities.push(import.expect("import_ed25519_signing_key should succeed"));
                } else {
                    assert!(
                        matches!(import, Err(PlatformError::Unsupported(_))),
                        "a custody declared without import must refuse it as Unsupported, \
                         got {import:?}"
                    );
                }
                for identity in identities {
                    let v1 = custody
                        .derive_pseudonym(&identity, b"ctx")
                        .await
                        .expect("an identity key derives a v1 pseudonym");
                    assert_eq!(
                        custody
                            .derive_pseudonym(&identity, b"ctx")
                            .await
                            .expect("an identity key derives a v1 pseudonym"),
                        v1
                    );
                    let v2 = custody
                        .derive_rotatable_pseudonym(&identity, b"ctx", 3)
                        .await
                        .expect("an identity key derives a v2 pseudonym");
                    assert_eq!(
                        custody
                            .derive_rotatable_pseudonym(&identity, b"ctx", 3)
                            .await
                            .expect("an identity key derives a v2 pseudonym"),
                        v2
                    );
                    assert_ne!(v1, v2, "v1 and v2 use different domain separators");
                }
            }

            #[tokio::test]
            async fn derive_from_operational_key_is_not_identity_key() {
                let custody = $factory;
                for key_type in [
                    KeyType::Ed25519,
                    KeyType::CompositeSigning,
                    KeyType::HpkeMlKem1024P384,
                ] {
                    let operational = custody
                        .generate_keypair(key_type)
                        .await
                        .expect("generate_keypair should succeed");
                    let v1 = custody.derive_pseudonym(&operational, b"ctx").await;
                    assert!(
                        matches!(v1, Err(PlatformError::NotIdentityKey)),
                        "v1 derivation from an operational {key_type:?} key must be \
                         NotIdentityKey, got {v1:?}"
                    );
                    let v2 = custody
                        .derive_rotatable_pseudonym(&operational, b"ctx", 1)
                        .await;
                    assert!(
                        matches!(v2, Err(PlatformError::NotIdentityKey)),
                        "v2 derivation from an operational {key_type:?} key must be \
                         NotIdentityKey, got {v2:?}"
                    );
                }
                // The refusal is the role: the same operational Ed25519 key
                // still signs.
                let operational = custody
                    .generate_keypair(KeyType::Ed25519)
                    .await
                    .expect("generate_keypair should succeed");
                custody
                    .sign(&operational, b"data")
                    .await
                    .expect("an operational Ed25519 key signs");
            }

            #[tokio::test]
            async fn destroyed_identity_derives_key_not_found() {
                let custody = $factory;
                let u = custody
                    .generate_identity_keypair()
                    .await
                    .expect("generate_identity_keypair should succeed");
                let v = custody
                    .generate_identity_keypair()
                    .await
                    .expect("generate_identity_keypair should succeed");
                let v_static = custody
                    .derive_pseudonym(&v, b"ctx")
                    .await
                    .expect("v derives");
                let v_rotatable = custody
                    .derive_rotatable_pseudonym(&v, b"ctx", 7)
                    .await
                    .expect("v derives");
                custody
                    .derive_pseudonym(&u, b"ctx")
                    .await
                    .expect("u derives before the destroy");

                custody
                    .destroy_key(&u)
                    .await
                    .expect("destroy_key should succeed");

                assert_key_not_found(
                    custody.derive_pseudonym(&u, b"ctx").await.map(|_| ()),
                    "v1 derivation from a destroyed identity",
                );
                assert_key_not_found(
                    custody
                        .derive_rotatable_pseudonym(&u, b"ctx", 7)
                        .await
                        .map(|_| ()),
                    "v2 derivation from a destroyed identity",
                );
                assert_eq!(
                    custody
                        .derive_pseudonym(&v, b"ctx")
                        .await
                        .expect("the bystander still derives"),
                    v_static
                );
                assert_eq!(
                    custody
                        .derive_rotatable_pseudonym(&v, b"ctx", 7)
                        .await
                        .expect("the bystander still derives"),
                    v_rotatable
                );
            }

            #[tokio::test]
            async fn wrong_key_type() {
                let custody = $factory;
                let signing = custody
                    .generate_keypair(KeyType::CompositeSigning)
                    .await
                    .expect("generate_keypair(CompositeSigning) should succeed");
                let kem = custody
                    .generate_keypair(KeyType::HpkeMlKem1024P384)
                    .await
                    .expect("generate_keypair(HpkeMlKem1024P384) should succeed");

                let result = custody.sign(&kem, &[0u8; 32]).await;
                assert!(
                    matches!(
                        result,
                        Err(scp_platform::PlatformError::WrongKeyType {
                            expected: KeyType::Ed25519,
                            actual: KeyType::HpkeMlKem1024P384,
                        })
                    ),
                    "sign with an MLKEM1024-P384 key must be WrongKeyType, got {result:?}"
                );
                let result = custody
                    .sign_composite(&kem, &[0u8; 32], scp_crypto::SignatureContext::Active)
                    .await;
                assert!(
                    matches!(
                        result,
                        Err(scp_platform::PlatformError::WrongKeyType {
                            expected: KeyType::CompositeSigning,
                            actual: KeyType::HpkeMlKem1024P384,
                        })
                    ),
                    "sign_composite with an MLKEM1024-P384 key must be WrongKeyType, got {:?}",
                    result.map(|_| ())
                );

                let enc = $crate::conformance::key_custody::test_helpers::mlkem1024p384_enc()
                    .expect("a well-formed enc");
                let result = custody.decapsulate(&signing, &enc).await;
                assert!(
                    matches!(
                        result,
                        Err(scp_platform::PlatformError::WrongKeyType {
                            expected: KeyType::HpkeMlKem1024P384,
                            actual: KeyType::CompositeSigning,
                        })
                    ),
                    "decapsulate with a signing key must be WrongKeyType, got {:?}",
                    result.map(|_| ())
                );
            }
        }
    };
}

/// The pre-rotation commitment the fixture inception carries. The signing
/// rule reads no next-set key, so any 32 bytes stand for one.
const FIXTURE_COMMITMENT: [u8; 32] = [0x5C; 32];

/// The [`SigningChange`](scp_platform::SigningChange) every key-event case
/// signs (`09-security-model.md` §9.7.4.2).
///
/// It is an inception of one root member at root threshold 1 and an
/// `#active` key, both composite keys derived from fixed seeds (§9.5 "Keys
/// from seeds"), whose field 13 carries both public keys, committing to one
/// next-set key at next threshold 1.
///
/// # Errors
///
/// The encoder's or `SigningChange::inception`'s refusal, which a change to
/// the event format would cause.
pub fn inception_change() -> Result<scp_platform::SigningChange, String> {
    use scp_did::{
        CommitmentEntry, CustodyType, EntryRole, FixedCommitment, Identifier, KeyAlgorithm,
        KeyCondition, KeyRole,
    };
    use scp_kel::{
        Continuation, EventPreimage, InceptionFields, KeyStateSnapshot, SignerGroup,
        SignerGroupRole, SnapshotEntry,
    };

    let composite = |byte: u8| -> Result<scp_crypto::composite::CompositePublicKey, String> {
        Ok(
            scp_crypto::seed::CompositeSeed::from_bytes(&zeroize::Zeroizing::new([byte; 32]))
                .map_err(|e| e.to_string())?
                .signing_key()
                .map_err(|e| e.to_string())?
                .public_key(),
        )
    };
    let root = composite(0x11)?;
    let active = composite(0x22)?;
    let entry = |key: &scp_crypto::composite::CompositePublicKey, role| SnapshotEntry {
        key_id: *key.key_id().as_bytes(),
        role,
        condition: KeyCondition::Current,
        compromised_from: 0,
        custody_type: CustodyType::Passkey,
        key_algorithm: KeyAlgorithm::MlDsa87EcdsaP384Sha512,
    };
    let key_state = KeyStateSnapshot {
        root_threshold: 1,
        keys: vec![
            entry(&root, EntryRole::RootMember),
            entry(&active, EntryRole::Active),
        ],
        service_key_role: KeyRole::Active,
        delegator: Identifier::ZERO,
    };
    let preimage = EventPreimage::inception(InceptionFields {
        root_group: SignerGroup {
            indices: vec![0],
            algorithms: vec![SignerGroupRole::Root.admits()],
        },
        key_state,
        continuation: Continuation::FixesCommitment(FixedCommitment {
            commitments: vec![CommitmentEntry {
                commitment: FIXTURE_COMMITMENT,
                custody_type: CustodyType::Passkey,
                key_algorithm: KeyAlgorithm::SlhDsaSha2_192s,
            }],
            next_threshold: 1,
        }),
        installed_keys: vec![root, active],
    });
    let encoded = scp_kel::encode_preimage(&preimage).map_err(|e| e.to_string())?;
    scp_platform::SigningChange::inception(&encoded.signed_preimage())
        .map_err(|refusal| format!("the fixture inception is refused: {refusal:?}"))
}

#[cfg(test)]
mod tests {
    /// The fixture every key-event conformance case signs builds, so a drift
    /// in the event format or in `SigningChange` fails here first.
    #[test]
    fn inception_fixture_is_a_signing_change() {
        let change = super::inception_change();
        assert!(
            change
                .as_ref()
                .is_ok_and(|change| change.signed_preimage().starts_with(b"SCP-KEL-EVENT-V1:")),
            "the fixture is a signing change over a separated preimage: {:?}",
            change.err()
        );
    }
}

/// The key-event cases the macro expands, one function per case.
///
/// Each is generic over the custody, and `key_events` is the expansion's
/// `key_events:` value. A case that cannot go on after a failed assertion
/// returns; every failure is an assertion.
pub mod cases {
    use scp_crypto::SignatureContext;
    use scp_crypto::key_id::{SigningAlgorithm, SigningPublicKey};
    use scp_platform::{
        CustodyProbe, KeyCustody, KeyEventSignError, KeyHandle, KeyType, PlatformError,
        SigningChange,
    };

    use super::inception_change;
    use super::test_helpers::{import_seed, verify_ed25519_signature};

    /// `result`'s value, after asserting that it is `Ok`.
    ///
    /// # Panics
    ///
    /// Panics naming `what` when `result` is an error.
    pub fn ok<T, E: std::fmt::Debug>(result: Result<T, E>, what: &str) -> Option<T> {
        assert!(result.is_ok(), "{what}: {:?}", result.as_ref().err());
        result.ok()
    }

    /// The fixture change every case signs.
    fn change() -> Option<SigningChange> {
        ok(inception_change(), "the fixture inception")
    }

    /// A fresh probe.
    fn probe() -> Option<CustodyProbe> {
        ok(CustodyProbe::fresh(), "the OS RNG draws a nonce")
    }

    /// A fresh key-event handle when `key_events`; otherwise asserts that the
    /// custody refuses the mint and both signatures as `Unsupported` and
    /// returns `None`.
    ///
    /// # Panics
    ///
    /// Panics when the custody departs from either contract.
    pub async fn key_event_handle<C: KeyCustody>(
        custody: &C,
        key_events: bool,
    ) -> Option<KeyHandle> {
        if key_events {
            return ok(
                custody.generate_key_event_keypair().await,
                "generate_key_event_keypair",
            );
        }
        let minted = custody.generate_key_event_keypair().await;
        assert!(
            matches!(minted, Err(PlatformError::Unsupported(_))),
            "a custody without key-event keys refuses the mint as Unsupported, got {minted:?}"
        );
        let handle = ok(
            custody.generate_keypair(KeyType::CompositeSigning).await,
            "generate_keypair(CompositeSigning)",
        )?;
        let signed = custody
            .sign_change(&handle, &change()?, SignatureContext::Root)
            .await;
        assert!(
            matches!(signed, Err(KeyEventSignError::Unsupported(_))),
            "a custody without key-event keys refuses sign_change as Unsupported, got {:?}",
            signed.map(|_| ())
        );
        let probed = custody.sign_probe(&handle, &probe()?).await;
        assert!(
            matches!(probed, Err(KeyEventSignError::Unsupported(_))),
            "a custody without key-event keys refuses sign_probe as Unsupported, got {:?}",
            probed.map(|_| ())
        );
        None
    }

    /// Asserts the refusal of a member that is no key-event key: the
    /// `WrongKeyType` of a custody with key-event keys, the `Unsupported` of
    /// one without.
    ///
    /// # Panics
    ///
    /// Panics naming `what` on any other result.
    pub fn assert_not_key_event<T>(
        result: Result<T, KeyEventSignError>,
        key_events: bool,
        what: &str,
    ) {
        let refused = result.map(|_| ());
        assert!(
            matches!(
                (&refused, key_events),
                (Err(KeyEventSignError::WrongKeyType), true)
                    | (Err(KeyEventSignError::Unsupported(_)), false)
            ),
            "{what}: got {refused:?}"
        );
    }

    /// The handle's composite public key.
    async fn composite_key<C: KeyCustody>(
        custody: &C,
        handle: &KeyHandle,
    ) -> Option<SigningPublicKey> {
        let public_key = ok(custody.public_key(handle).await, "public_key")?;
        assert_eq!(
            public_key.as_bytes().len(),
            scp_crypto::composite::PUBLIC_KEY_LEN,
            "a key-event key's public key is the composite public key"
        );
        ok(
            SigningPublicKey::from_bytes(
                SigningAlgorithm::MlDsa87EcdsaP384Sha512,
                public_key.as_bytes(),
            ),
            "a key-event key's public key decodes",
        )
    }

    /// Case 23.
    ///
    /// # Panics
    ///
    /// Panics when the custody departs from the case.
    pub async fn key_event_refuses_decapsulate<C: KeyCustody>(custody: &C, key_events: bool) {
        let Some(handle) = key_event_handle(custody, key_events).await else {
            return;
        };
        // A well-formed enc, so only the key type can refuse.
        let Some(enc) = ok(
            super::test_helpers::mlkem1024p384_enc(),
            "a well-formed enc",
        ) else {
            return;
        };
        let result = custody.decapsulate(&handle, &enc).await;
        assert!(
            matches!(
                result,
                Err(PlatformError::WrongKeyType {
                    expected: KeyType::HpkeMlKem1024P384,
                    actual: KeyType::CompositeKeyEvent,
                })
            ),
            "decapsulate with a key-event key must be WrongKeyType, got {:?}",
            result.map(|_| ())
        );
    }

    /// Case 11.
    ///
    /// # Panics
    ///
    /// Panics when the custody departs from the case.
    pub async fn key_event_refuses_sign<C: KeyCustody>(custody: &C, key_events: bool) {
        let Some(handle) = key_event_handle(custody, key_events).await else {
            return;
        };
        let result = custody.sign(&handle, &[0u8; 32]).await;
        assert!(
            matches!(
                result,
                Err(PlatformError::WrongKeyType {
                    expected: KeyType::Ed25519,
                    actual: KeyType::CompositeKeyEvent,
                })
            ),
            "raw sign with a key-event key must be WrongKeyType, got {result:?}"
        );
        let result = custody
            .sign_composite(&handle, &[0u8; 32], SignatureContext::Root)
            .await;
        assert!(
            matches!(
                result,
                Err(PlatformError::WrongKeyType {
                    expected: KeyType::CompositeSigning,
                    actual: KeyType::CompositeKeyEvent,
                })
            ),
            "sign_composite with a key-event key must be WrongKeyType, got {:?}",
            result.map(|_| ())
        );
    }

    /// Case 12.
    ///
    /// # Panics
    ///
    /// Panics when the custody departs from the case.
    pub async fn key_event_refuses_derive_pseudonym<C: KeyCustody>(custody: &C, key_events: bool) {
        let Some(handle) = key_event_handle(custody, key_events).await else {
            return;
        };
        let result = custody.derive_pseudonym(&handle, b"ctx").await;
        assert!(
            matches!(result, Err(PlatformError::NotIdentityKey)),
            "v1 derivation from a key-event key must be NotIdentityKey, got {result:?}"
        );
    }

    /// Case 13.
    ///
    /// # Panics
    ///
    /// Panics when the custody departs from the case.
    pub async fn key_event_refuses_derive_rotatable_pseudonym<C: KeyCustody>(
        custody: &C,
        key_events: bool,
    ) {
        let Some(handle) = key_event_handle(custody, key_events).await else {
            return;
        };
        let result = custody.derive_rotatable_pseudonym(&handle, b"ctx", 3).await;
        assert!(
            matches!(result, Err(PlatformError::NotIdentityKey)),
            "v2 derivation from a key-event key must be NotIdentityKey, got {result:?}"
        );
    }

    /// Case 14: no custody mints a key-event key through `generate_keypair`.
    ///
    /// # Panics
    ///
    /// Panics when the custody departs from the case.
    pub async fn key_event_not_minted_by_generate_keypair<C: KeyCustody>(
        custody: &C,
        _key_events: bool,
    ) {
        let result = custody.generate_keypair(KeyType::CompositeKeyEvent).await;
        assert!(
            matches!(
                result,
                Err(PlatformError::WrongKeyType {
                    actual: KeyType::CompositeKeyEvent,
                    ..
                })
            ),
            "generate_keypair(CompositeKeyEvent) must be WrongKeyType, got {result:?}"
        );
    }

    /// Case 15.
    ///
    /// # Panics
    ///
    /// Panics when the custody departs from the case.
    pub async fn identity_mint_never_key_event<C: KeyCustody>(custody: &C, key_events: bool) {
        let Some(identity) = ok(
            custody.generate_identity_keypair().await,
            "generate_identity_keypair",
        ) else {
            return;
        };
        let Some(change) = change() else { return };
        assert_not_key_event(
            custody
                .sign_change(&identity, &change, SignatureContext::Root)
                .await,
            key_events,
            "sign_change by an identity key",
        );
        let Some(public_key) = ok(custody.public_key(&identity).await, "public_key") else {
            return;
        };
        let Some(signature) = ok(custody.sign(&identity, b"identity").await, "identity sign")
        else {
            return;
        };
        verify_ed25519_signature(public_key.as_bytes(), b"identity", signature.as_bytes());
    }

    /// Case 16.
    ///
    /// # Panics
    ///
    /// Panics when the custody departs from the case.
    pub async fn key_event_signs_change<C: KeyCustody>(custody: &C, key_events: bool) {
        let Some(handle) = key_event_handle(custody, key_events).await else {
            return;
        };
        let (Some(key), Some(change)) = (composite_key(custody, &handle).await, change()) else {
            return;
        };
        let Some(signed) = ok(
            custody
                .sign_change(&handle, &change, SignatureContext::Root)
                .await,
            "a key-event key signs a change",
        ) else {
            return;
        };
        let verified = scp_kel::verify_indexed(
            &key,
            change.signed_preimage(),
            SigningAlgorithm::MlDsa87EcdsaP384Sha512,
            &signed,
        );
        assert!(
            verified.is_ok(),
            "the key-event signature verifies over the signed preimage under Root: {verified:?}"
        );
        // A signature under another context the composite takes is no
        // key-event signature, so the custody signs under the context given.
        let Some(other) = ok(
            custody
                .sign_change(&handle, &change, SignatureContext::Active)
                .await,
            "a composite key signs under Active",
        ) else {
            return;
        };
        assert!(
            scp_kel::verify_indexed(
                &key,
                change.signed_preimage(),
                SigningAlgorithm::MlDsa87EcdsaP384Sha512,
                &other,
            )
            .is_err(),
            "a signature under Active verifies as a key-event signature"
        );
        assert_eq!(
            custody
                .sign_change(&handle, &change, SignatureContext::Recovery)
                .await
                .map(|_| ()),
            Err(KeyEventSignError::WrongKeyType),
            "a composite key signs nothing under Recovery"
        );
    }

    /// Case 17.
    ///
    /// # Panics
    ///
    /// Panics when the custody departs from the case.
    pub async fn signing_key_refuses_sign_change<C: KeyCustody>(custody: &C, key_events: bool) {
        let Some(handle) = ok(
            custody.generate_keypair(KeyType::CompositeSigning).await,
            "generate_keypair(CompositeSigning)",
        ) else {
            return;
        };
        let (Some(change), Some(probe)) = (change(), probe()) else {
            return;
        };
        assert_not_key_event(
            custody
                .sign_change(&handle, &change, SignatureContext::Root)
                .await,
            key_events,
            "sign_change by a composite signing key",
        );
        assert_not_key_event(
            custody.sign_probe(&handle, &probe).await,
            key_events,
            "sign_probe by a composite signing key",
        );
    }

    /// Case 18.
    ///
    /// # Panics
    ///
    /// Panics when the custody departs from the case.
    pub async fn no_import_as_key_event<C: KeyCustody>(custody: &C, key_events: bool) {
        let imported = custody.import_ed25519_signing_key(&import_seed()).await;
        assert!(
            matches!(imported, Ok(_) | Err(PlatformError::Unsupported(_))),
            "import must succeed or be Unsupported, got {imported:?}"
        );
        let (Ok(imported), Some(change)) = (imported, change()) else {
            return;
        };
        assert_not_key_event(
            custody
                .sign_change(&imported, &change, SignatureContext::Root)
                .await,
            key_events,
            "sign_change by an imported key",
        );
    }

    /// Case 19.
    ///
    /// # Panics
    ///
    /// Panics when the custody departs from the case.
    pub async fn key_event_signs_probe<C: KeyCustody>(custody: &C, key_events: bool) {
        let Some(handle) = key_event_handle(custody, key_events).await else {
            return;
        };
        let (Some(key), Some(probe), Some(other)) =
            (composite_key(custody, &handle).await, probe(), probe())
        else {
            return;
        };
        let Some(signature) = ok(
            custody.sign_probe(&handle, &probe).await,
            "a key-event key signs a probe",
        ) else {
            return;
        };
        // `verify` recomputes the probe's message, so a signature over the
        // nonce alone, over a change, or under another context fails here.
        let verified = signature.verify(&probe, &key);
        assert!(
            verified.is_ok(),
            "the probe signature verifies over the probe's message: {verified:?}"
        );
        assert!(
            signature.verify(&other, &key).is_err(),
            "a probe signature verifies over another probe"
        );
    }

    /// Case 20.
    ///
    /// # Panics
    ///
    /// Panics when the custody departs from the case.
    pub async fn destroyed_key_event_handle_refuses_sign_change<C: KeyCustody>(
        custody: &C,
        key_events: bool,
    ) {
        let Some(handle) = key_event_handle(custody, key_events).await else {
            return;
        };
        let (Some(change), Some(probe)) = (change(), probe()) else {
            return;
        };
        let signed = custody
            .sign_change(&handle, &change, SignatureContext::Root)
            .await;
        assert!(
            signed.is_ok(),
            "a key-event key signs before the destroy: {:?}",
            signed.err()
        );
        let destroyed = custody.destroy_key(&handle).await;
        assert!(destroyed.is_ok(), "destroy_key: {destroyed:?}");
        assert_eq!(
            custody
                .sign_change(&handle, &change, SignatureContext::Root)
                .await
                .map(|_| ()),
            Err(KeyEventSignError::MemberNotFound),
        );
        assert_eq!(
            custody.sign_probe(&handle, &probe).await.map(|_| ()),
            Err(KeyEventSignError::MemberNotFound),
        );
    }
}

/// Helper functions used by the conformance test macro.
///
/// These are public so the macro-generated tests can reference them, but
/// they are implementation details of the conformance suite.
pub mod test_helpers {
    /// Asserts that `result` is exactly [`PlatformError::KeyNotFound`], the
    /// failure a bridge reports as `SCP-CRYPTO-4006`.
    ///
    /// # Panics
    ///
    /// Panics naming `what` when `result` is `Ok` or any other error.
    ///
    /// [`PlatformError::KeyNotFound`]: scp_platform::PlatformError::KeyNotFound
    #[allow(clippy::panic)]
    pub fn assert_key_not_found(result: Result<(), scp_platform::PlatformError>, what: &str) {
        match result {
            Err(scp_platform::PlatformError::KeyNotFound) => {}
            Err(other) => panic!("{what}: expected KeyNotFound, got {other:?}"),
            Ok(()) => panic!("{what}: expected KeyNotFound, got Ok"),
        }
    }

    /// A fixed Ed25519 seed for the identity-import case.
    #[must_use]
    pub fn import_seed() -> zeroize::Zeroizing<[u8; 32]> {
        zeroize::Zeroizing::new([0x5Au8; 32])
    }

    /// Verifies an Ed25519 signature against a public key and message.
    ///
    /// # Panics
    ///
    /// Panics if the public key is not 32 bytes, the signature is not 64 bytes,
    /// or the signature does not verify.
    #[allow(clippy::expect_used, clippy::panic)]
    pub fn verify_ed25519_signature(public_key: &[u8], message: &[u8], signature: &[u8]) {
        use ed25519_dalek::VerifyingKey;

        assert_eq!(
            public_key.len(),
            32,
            "Ed25519 public key should be 32 bytes"
        );
        assert_eq!(signature.len(), 64, "Ed25519 signature should be 64 bytes");

        let vk_bytes: [u8; 32] = public_key
            .try_into()
            .expect("public key should be 32 bytes");
        let verifying_key = VerifyingKey::from_bytes(&vk_bytes).expect("valid Ed25519 public key");

        let sig_bytes: [u8; 64] = signature.try_into().expect("signature should be 64 bytes");
        let sig = ed25519_dalek::Signature::from_bytes(&sig_bytes);

        verifying_key
            .verify_strict(message, &sig)
            .expect("signature verification should succeed");
    }

    /// Verifies a composite signature field over `message` under `context`
    /// against a 2,689-byte composite public key (§9.5).
    ///
    /// # Errors
    ///
    /// The public key is not a valid composite key, or the signature does not
    /// verify.
    pub fn verify_composite_signature(
        public_key: &[u8],
        message: &[u8],
        context: scp_crypto::SignatureContext,
        signature: &scp_crypto::signature_field::ScpSignature,
    ) -> Result<(), scp_crypto::composite::CompositeError> {
        let key = scp_crypto::composite::CompositePublicKey::from_bytes(public_key)?;
        scp_crypto::composite::verify(&key, message, context, signature.signature())
    }

    /// Encapsulates to `public_key` outside the custody under test.
    ///
    /// Returns the 1,665-byte `enc` and the 32-byte shared secret the
    /// custody's `decapsulate` of that `enc` must return
    /// (`09-security-model.md` §9.5). The HPKE key schedule is a function of that secret alone, so a custody
    /// whose secret matches opens every seal to its key.
    ///
    /// # Errors
    ///
    /// The KEM's error when `public_key` is not an MLKEM1024-P384 public key
    /// or the random source fails.
    pub fn mlkem1024p384_encapsulate(
        public_key: &[u8],
    ) -> Result<(Vec<u8>, [u8; 32]), scp_crypto::mlkem1024p384::KemError> {
        let recipient = scp_crypto::mlkem1024p384::MlKem1024P384PublicKey::from_bytes(public_key)?;
        let (enc, shared) = scp_crypto::mlkem1024p384::encapsulate(&recipient)?;
        Ok((enc.as_bytes().to_vec(), *shared.as_bytes()))
    }

    /// A well-formed 1,665-byte `enc`, encapsulated to a fresh key outside the
    /// custody under test.
    ///
    /// # Errors
    ///
    /// The KEM's error when the random source fails.
    pub fn mlkem1024p384_enc() -> Result<Vec<u8>, scp_crypto::mlkem1024p384::KemError> {
        let key = scp_crypto::mlkem1024p384::MlKem1024P384PrivateKey::generate()?;
        let (enc, _) = scp_crypto::mlkem1024p384::encapsulate(&key.public_key())?;
        Ok(enc.as_bytes().to_vec())
    }
}
