//! Key custody conformance test macro.
//!
//! The `key_custody_conformance` macro generates 30 test cases that validate
//! any `KeyCustody` implementation against the
//! protocol specification (ADR-006):
//!
//! 1. `generate_sign_verify_roundtrip` — generate Ed25519 keypair, sign data, verify signature
//! 2. `destroy_prevents_sign` — generate, destroy, attempt sign -> `KeyNotFound`;
//!    later generates never return the destroyed id
//! 3. `distinct_handles` — generate two keypairs, handles are different
//! 4. `sign_with_invalid_handle_errors` — sign with non-existent handle -> `KeyNotFound`
//! 5. `p256_generate_sign_verify` — P-256 signing key: 33-byte public key;
//!    signatures over 64 distinct 32-byte digests all verify strictly
//!    (low-`s`); data that is not 32 bytes is refused with `CustodyError`
//! 6. `hpke_p256_dh_agree_matches_ecdh` — HPKE P-256 key: 65-byte public key,
//!    `dh_agree` equals `ecdh_p256` from the peer side
//! 7. `hpke_p256_dh_agree_rejects_off_curve_peer` — a 65-byte point off the
//!    curve is refused with `CustodyError`
//! 8. `p256_wrong_key_type` — signing with an HPKE key, or key agreement with
//!    a signing key, yields `WrongKeyType`
//! 9. `hpke_p256_dh_agree_rejects_non_uncompressed_peer` — valid coordinates
//!    under a `0x05` or `0x02` prefix, and the 33-byte compressed point, are
//!    refused with `CustodyError` (RFC 9180 §7.1.1)
//! 10. `p256_destroy_prevents_use` — destroyed P-256 keys of both types can
//!     no longer sign, agree, or report a public key: each is `KeyNotFound`
//! 11. `identity_keys_derive` — an identity key, generated or imported (or,
//!     for a custody expanded with `imports: false`, generated, with the
//!     import refused as `Unsupported`), derives the same v1 and v2
//!     pseudonyms on every call
//! 12. `derive_from_operational_key_is_not_identity_key` — an operational
//!     key of every type is refused as a derivation source with
//!     `NotIdentityKey`, and the operational Ed25519 key still signs
//! 13. `destroyed_identity_derives_key_not_found` — after an identity is
//!     destroyed, its v1 and v2 derivations fail with `KeyNotFound`, and a
//!     bystander identity still derives the same points (§9.10.4.A)
//!
//! The key-event cases (spec 16 §16.12.3; SCP-345) run on a handle from
//! `generate_key_event_keypair` unless they name another:
//!
//! 14. `key_event_refuses_sign` — raw `sign` is `WrongKeyType`
//! 15. `key_event_refuses_dh_agree` — `dh_agree` is `WrongKeyType`
//! 16. `key_event_refuses_derive_pseudonym` — v1 derivation is
//!     `NotIdentityKey`
//! 17. `key_event_refuses_derive_rotatable_pseudonym` — v2 derivation is
//!     `NotIdentityKey`
//! 18. `key_event_not_minted_by_generate_keypair` —
//!     `generate_keypair(P256KeyEvent)` is `WrongKeyType`
//! 19. `identity_mint_never_key_event` — an identity handle refuses
//!     `sign_change` with `WrongKeyType` and signs Ed25519
//! 20. `key_event_signs_change` — `sign_change` over Vector 41 verifies
//!     strictly over its digest `D` under the handle's 33-byte public key
//! 21. `signing_key_refuses_sign_change` — a `P256Signing` handle refuses
//!     `sign_change` and `sign_probe` with `WrongKeyType`
//! 22. `no_import_as_key_event` — an imported key, if the custody imports at
//!     all, refuses `sign_change` with `WrongKeyType`
//! 23. `key_event_signs_probe` — `sign_probe` verifies over the probe's raw
//!     digest
//! 24. `destroyed_key_event_handle_refuses_sign_change` — after a destroy,
//!     `sign_change` and `sign_probe` are `MemberNotFound`
//! 25. `dh_agree_accepts_own_public_key` — an HPKE P-256 key agrees with its
//!     own public key, returning the same 32 bytes on every call and bytes
//!     other than its agreement with another key: the self-agreement that
//!     wraps a running context's storage key (`05-contexts.md` §5.16.2
//!     item 8)
//!
//! The MLKEM1024-P384 cases (ADR-073 decision 7, `09-security-model.md` §9.5):
//!
//! 26. `mlkem1024p384_decapsulate_matches_encapsulation` — a generated
//!     `HpkeMlKem1024P384` key has a 1,665-byte public key, and `decapsulate`
//!     of an encapsulation to it returns the encapsulation's shared secret,
//!     the one input of the HPKE key schedule that opens a seal to the key
//! 27. `decapsulate_refuses_other_key_types` — an Ed25519, P-256 signing and
//!     HPKE P-256 handle are each refused with `WrongKeyType`
//! 28. `key_event_refuses_decapsulate` — a key-event handle is refused with
//!     `WrongKeyType`
//! 29. `decapsulate_refuses_malformed_enc` — an `enc` of 1,664 or 1,666 bytes,
//!     and one whose P-384 part is not a point, are refused with `InvalidEnc`
//! 30. `decapsulate_checks_enc_before_reading_any_key` — a malformed `enc`
//!     under a destroyed key is `InvalidEnc`, not `KeyNotFound`
//! 31. `destroyed_mlkem1024p384_key_refuses_decapsulate` — after a destroy,
//!     `decapsulate` and `public_key` are `KeyNotFound`
//!
//! See ADR-006 in `.docs/adrs/phase-1.md` for the platform adapter design.

/// Generates 31 conformance tests for a `KeyCustody` implementation.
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
        $crate::key_custody_conformance!($factory, imports: true);
    };
    ($factory:expr, imports: $imports:literal) => {
        #[allow(
            clippy::unwrap_used,
            clippy::expect_used,
            clippy::panic,
            unused_imports
        )]
        mod key_custody_conformance {
            use super::*;

            use scp_platform::{
                CustodyProbe, IndexedSignature, KeyCustody, KeyEventSignError, KeyEventSigner,
                KeyHandle, KeyType, PlatformError,
            };
            use $crate::conformance::key_custody::test_helpers::assert_key_not_found;
            use $crate::conformance::key_custody::v41_signing_change;

            #[tokio::test]
            async fn key_event_refuses_sign() {
                let custody = $factory;
                let handle = custody
                    .generate_key_event_keypair()
                    .await
                    .expect("generate_key_event_keypair should succeed");
                let result = custody.sign(&handle, &[0u8; 32]).await;
                assert!(
                    matches!(
                        result,
                        Err(PlatformError::WrongKeyType {
                            actual: KeyType::P256KeyEvent,
                            ..
                        })
                    ),
                    "raw sign with a key-event key must be WrongKeyType, got {:?}",
                    result.map(|_| ())
                );
            }

            #[tokio::test]
            async fn key_event_refuses_dh_agree() {
                let custody = $factory;
                let handle = custody
                    .generate_key_event_keypair()
                    .await
                    .expect("generate_key_event_keypair should succeed");
                // A valid uncompressed peer, so only the key type can refuse.
                let peer = $crate::conformance::key_custody::test_helpers::generator_point();
                let result = custody.dh_agree(&handle, &peer).await;
                assert!(
                    matches!(
                        result,
                        Err(PlatformError::WrongKeyType {
                            actual: KeyType::P256KeyEvent,
                            ..
                        })
                    ),
                    "dh_agree with a key-event key must be WrongKeyType, got {:?}",
                    result.map(|_| ())
                );
            }

            #[tokio::test]
            async fn key_event_refuses_decapsulate() {
                let custody = $factory;
                let handle = custody
                    .generate_key_event_keypair()
                    .await
                    .expect("generate_key_event_keypair should succeed");
                // A well-formed enc, so only the key type can refuse.
                let enc = $crate::conformance::key_custody::test_helpers::mlkem1024p384_enc()
                    .expect("a well-formed enc");
                let result = custody.decapsulate(&handle, &enc).await;
                assert!(
                    matches!(
                        result,
                        Err(PlatformError::WrongKeyType {
                            expected: KeyType::HpkeMlKem1024P384,
                            actual: KeyType::P256KeyEvent,
                        })
                    ),
                    "decapsulate with a key-event key must be WrongKeyType, got {:?}",
                    result.map(|_| ())
                );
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
                for key_type in [KeyType::Ed25519, KeyType::P256Signing, KeyType::HpkeP256] {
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
                let handle = custody
                    .generate_key_event_keypair()
                    .await
                    .expect("generate_key_event_keypair should succeed");
                let result = custody.derive_pseudonym(&handle, b"ctx").await;
                assert!(
                    matches!(result, Err(PlatformError::NotIdentityKey)),
                    "v1 derivation from a key-event key must be NotIdentityKey, got {result:?}"
                );
            }

            #[tokio::test]
            async fn key_event_refuses_derive_rotatable_pseudonym() {
                let custody = $factory;
                let handle = custody
                    .generate_key_event_keypair()
                    .await
                    .expect("generate_key_event_keypair should succeed");
                let result = custody.derive_rotatable_pseudonym(&handle, b"ctx", 3).await;
                assert!(
                    matches!(result, Err(PlatformError::NotIdentityKey)),
                    "v2 derivation from a key-event key must be NotIdentityKey, got {result:?}"
                );
            }

            #[tokio::test]
            async fn key_event_not_minted_by_generate_keypair() {
                let custody = $factory;
                let result = custody.generate_keypair(KeyType::P256KeyEvent).await;
                assert!(
                    matches!(
                        result,
                        Err(PlatformError::WrongKeyType {
                            actual: KeyType::P256KeyEvent,
                            ..
                        })
                    ),
                    "generate_keypair(P256KeyEvent) must be WrongKeyType, got {result:?}"
                );
            }

            #[tokio::test]
            async fn identity_mint_never_key_event() {
                let custody = $factory;
                let identity = custody
                    .generate_identity_keypair()
                    .await
                    .expect("generate_identity_keypair should succeed");
                let result = custody.sign_change(&identity, &v41_signing_change()).await;
                assert_eq!(
                    result.map(|_| ()),
                    Err(KeyEventSignError::WrongKeyType),
                    "an identity key is no key-event key"
                );
                let public_key = custody
                    .public_key(&identity)
                    .await
                    .expect("public_key should succeed");
                let signature = custody
                    .sign(&identity, b"identity")
                    .await
                    .expect("an identity key signs");
                $crate::conformance::key_custody::test_helpers::verify_ed25519_signature(
                    public_key.as_bytes(),
                    b"identity",
                    signature.as_bytes(),
                );
            }

            #[tokio::test]
            async fn key_event_signs_change() {
                let custody = $factory;
                let handle = custody
                    .generate_key_event_keypair()
                    .await
                    .expect("generate_key_event_keypair should succeed");
                let public_key = custody
                    .public_key(&handle)
                    .await
                    .expect("public_key should succeed");
                let change = v41_signing_change();
                let signed = custody
                    .sign_change(&handle, &change)
                    .await
                    .expect("a key-event key signs a change");
                let IndexedSignature::Raw { signature } = signed else {
                    panic!("a raw-arm custody signs the raw form, got {signed:?}");
                };
                $crate::conformance::key_custody::test_helpers::verify_p256_prehash_strict(
                    public_key.as_bytes(),
                    &change.digest(),
                    &signature,
                )
                .expect("the key-event signature verifies strictly over D");
            }

            #[tokio::test]
            async fn signing_key_refuses_sign_change() {
                let custody = $factory;
                let handle = custody
                    .generate_keypair(KeyType::P256Signing)
                    .await
                    .expect("generate_keypair(P256Signing) should succeed");
                assert_eq!(
                    custody
                        .sign_change(&handle, &v41_signing_change())
                        .await
                        .map(|_| ()),
                    Err(KeyEventSignError::WrongKeyType),
                    "a P-256 signing key is no key-event key"
                );
                let probe = CustodyProbe::fresh().expect("the OS RNG draws a nonce");
                assert_eq!(
                    custody.sign_probe(&handle, &probe).await.map(|_| ()),
                    Err(KeyEventSignError::WrongKeyType),
                    "a P-256 signing key signs no custody probe"
                );
            }

            #[tokio::test]
            async fn no_import_as_key_event() {
                let custody = $factory;
                let seed = $crate::conformance::key_custody::test_helpers::import_seed();
                match custody.import_ed25519_signing_key(&seed).await {
                    Err(PlatformError::Unsupported(_)) => {}
                    Err(other) => panic!("import must succeed or be Unsupported, got {other:?}"),
                    Ok(imported) => assert_eq!(
                        custody
                            .sign_change(&imported, &v41_signing_change())
                            .await
                            .map(|_| ()),
                        Err(KeyEventSignError::WrongKeyType),
                        "an imported key is no key-event key"
                    ),
                }
            }

            #[tokio::test]
            async fn key_event_signs_probe() {
                let custody = $factory;
                let handle = custody
                    .generate_key_event_keypair()
                    .await
                    .expect("generate_key_event_keypair should succeed");
                let public_key = custody
                    .public_key(&handle)
                    .await
                    .expect("public_key should succeed");
                let key: [u8; 33] = public_key
                    .as_bytes()
                    .try_into()
                    .expect("a key-event key's public key is the compressed point");
                let probe = CustodyProbe::fresh().expect("the OS RNG draws a nonce");
                let signature = custody
                    .sign_probe(&handle, &probe)
                    .await
                    .expect("a key-event key signs a probe");
                // `verify` recomputes the probe's raw digest, so a signature
                // over the nonce alone or over a change digest fails here.
                signature
                    .verify(&probe, &key)
                    .expect("the probe signature verifies over the raw digest");
            }

            #[tokio::test]
            async fn destroyed_key_event_handle_refuses_sign_change() {
                let custody = $factory;
                let handle = custody
                    .generate_key_event_keypair()
                    .await
                    .expect("generate_key_event_keypair should succeed");
                custody
                    .sign_change(&handle, &v41_signing_change())
                    .await
                    .expect("a key-event key signs before the destroy");
                custody
                    .destroy_key(&handle)
                    .await
                    .expect("destroy_key should succeed");
                assert_eq!(
                    custody
                        .sign_change(&handle, &v41_signing_change())
                        .await
                        .map(|_| ()),
                    Err(KeyEventSignError::MemberNotFound),
                );
                let probe = CustodyProbe::fresh().expect("the OS RNG draws a nonce");
                assert_eq!(
                    custody.sign_probe(&handle, &probe).await.map(|_| ()),
                    Err(KeyEventSignError::MemberNotFound),
                );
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
            async fn p256_generate_sign_verify() {
                let custody = $factory;
                let handle = custody
                    .generate_keypair(KeyType::P256Signing)
                    .await
                    .expect("generate_keypair(P256Signing) should succeed");
                let public_key = custody
                    .public_key(&handle)
                    .await
                    .expect("public_key should succeed");
                assert_eq!(
                    public_key.as_bytes().len(),
                    33,
                    "a P-256 signing key's public key is the compressed point"
                );

                // 64 distinct digests: RFC 6979 gives a high raw `s` for
                // about half of them, so all of them verifying strictly shows
                // the low-`s` normalisation (a lone digest passes by luck
                // half the time).
                for i in 0..64u8 {
                    let digest = [i; 32];
                    let signature = custody
                        .sign(&handle, &digest)
                        .await
                        .expect("sign should succeed");
                    $crate::conformance::key_custody::test_helpers::verify_p256_prehash_strict(
                        public_key.as_bytes(),
                        &digest,
                        signature.as_bytes(),
                    )
                    .expect("the P-256 signature must verify strictly");
                }

                for data in [&[0u8; 31][..], &[0u8; 33][..], &[][..], b"not a digest"] {
                    let result = custody.sign(&handle, data).await;
                    assert!(
                        matches!(result, Err(scp_platform::PlatformError::CustodyError(_))),
                        "P-256 signing of {} bytes must be CustodyError, got {:?}",
                        data.len(),
                        result.map(|_| ())
                    );
                }
            }

            #[tokio::test]
            async fn hpke_p256_dh_agree_matches_ecdh() {
                let custody = $factory;
                let handle = custody
                    .generate_keypair(KeyType::HpkeP256)
                    .await
                    .expect("generate_keypair(HpkeP256) should succeed");
                let public_key = custody
                    .public_key(&handle)
                    .await
                    .expect("public_key should succeed");
                assert_eq!(
                    public_key.as_bytes().len(),
                    65,
                    "an HPKE P-256 key's public key is the uncompressed point"
                );

                let (peer, expected) =
                    $crate::conformance::key_custody::test_helpers::p256_peer_and_shared_secret(
                        public_key.as_bytes(),
                    )
                    .expect("the HPKE public key is a valid P-256 point");
                let shared = custody
                    .dh_agree(&handle, &peer)
                    .await
                    .expect("dh_agree should succeed");
                assert_eq!(
                    shared.as_bytes(),
                    &expected,
                    "dh_agree must equal ecdh_p256 computed from the peer side"
                );
            }

            #[tokio::test]
            async fn dh_agree_accepts_own_public_key() {
                let custody = $factory;
                let handle = custody
                    .generate_keypair(KeyType::HpkeP256)
                    .await
                    .expect("generate_keypair(HpkeP256) should succeed");
                let own = custody
                    .public_key(&handle)
                    .await
                    .expect("public_key should succeed");
                let first = custody
                    .dh_agree(&handle, own.as_bytes())
                    .await
                    .expect("dh_agree with the key's own public key must succeed");
                let second = custody
                    .dh_agree(&handle, own.as_bytes())
                    .await
                    .expect("a repeated self-agreement must succeed");
                assert_eq!(
                    first.as_bytes(),
                    second.as_bytes(),
                    "a self-agreement is deterministic"
                );
                let other = custody
                    .generate_keypair(KeyType::HpkeP256)
                    .await
                    .expect("generate_keypair(HpkeP256) should succeed");
                let other_public = custody
                    .public_key(&other)
                    .await
                    .expect("public_key should succeed");
                let with_other = custody
                    .dh_agree(&handle, other_public.as_bytes())
                    .await
                    .expect("dh_agree with another key should succeed");
                assert_ne!(
                    first.as_bytes(),
                    with_other.as_bytes(),
                    "a self-agreement is the agreement with the key's own point"
                );
            }

            #[tokio::test]
            async fn hpke_p256_dh_agree_rejects_off_curve_peer() {
                let custody = $factory;
                let handle = custody
                    .generate_keypair(KeyType::HpkeP256)
                    .await
                    .expect("generate_keypair(HpkeP256) should succeed");
                let off_curve =
                    $crate::conformance::key_custody::test_helpers::off_curve_p256_point()
                        .expect("the generator is a valid point");
                let result = custody.dh_agree(&handle, &off_curve).await;
                assert!(
                    matches!(result, Err(scp_platform::PlatformError::CustodyError(_))),
                    "dh_agree must refuse a 65-byte point that is not on P-256 with \
                     CustodyError, got {:?}",
                    result.map(|_| ())
                );
            }

            #[tokio::test]
            async fn hpke_p256_dh_agree_rejects_non_uncompressed_peer() {
                let custody = $factory;
                let handle = custody
                    .generate_keypair(KeyType::HpkeP256)
                    .await
                    .expect("generate_keypair(HpkeP256) should succeed");
                let public_key = custody
                    .public_key(&handle)
                    .await
                    .expect("public_key should succeed");
                let (peer, _) =
                    $crate::conformance::key_custody::test_helpers::p256_peer_and_shared_secret(
                        public_key.as_bytes(),
                    )
                    .expect("the HPKE public key is a valid P-256 point");
                let mut prefix_05 = peer.clone();
                prefix_05[0] = 0x05;
                let mut prefix_02 = peer.clone();
                prefix_02[0] = 0x02;
                let compressed =
                    $crate::conformance::key_custody::test_helpers::compress_p256_point(&peer)
                        .expect("the peer is a valid P-256 point");
                for (label, bad) in [
                    ("0x05 prefix", prefix_05),
                    ("0x02 prefix on 65 bytes", prefix_02),
                    ("33-byte compressed", compressed),
                ] {
                    let result = custody.dh_agree(&handle, &bad).await;
                    assert!(
                        matches!(result, Err(scp_platform::PlatformError::CustodyError(_))),
                        "dh_agree must refuse a {label} peer with CustodyError, got {:?}",
                        result.map(|_| ())
                    );
                }
            }

            #[tokio::test]
            async fn p256_destroy_prevents_use() {
                let custody = $factory;
                let signing = custody
                    .generate_keypair(KeyType::P256Signing)
                    .await
                    .expect("generate_keypair(P256Signing) should succeed");
                let hpke = custody
                    .generate_keypair(KeyType::HpkeP256)
                    .await
                    .expect("generate_keypair(HpkeP256) should succeed");
                let hpke_public = custody
                    .public_key(&hpke)
                    .await
                    .expect("public_key should succeed");
                let (peer, _) =
                    $crate::conformance::key_custody::test_helpers::p256_peer_and_shared_secret(
                        hpke_public.as_bytes(),
                    )
                    .expect("the HPKE public key is a valid P-256 point");
                custody
                    .destroy_key(&signing)
                    .await
                    .expect("destroy_key(P256Signing) should succeed");
                custody
                    .destroy_key(&hpke)
                    .await
                    .expect("destroy_key(HpkeP256) should succeed");

                assert_key_not_found(
                    custody.sign(&signing, &[0u8; 32]).await.map(|_| ()),
                    "sign with a destroyed P-256 signing key",
                );
                assert_key_not_found(
                    custody.public_key(&signing).await.map(|_| ()),
                    "public_key of a destroyed P-256 signing key",
                );
                assert_key_not_found(
                    custody.dh_agree(&hpke, &peer).await.map(|_| ()),
                    "dh_agree with a destroyed HPKE P-256 key",
                );
                assert_key_not_found(
                    custody.public_key(&hpke).await.map(|_| ()),
                    "public_key of a destroyed HPKE P-256 key",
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
                for key_type in [KeyType::Ed25519, KeyType::P256Signing, KeyType::HpkeP256] {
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
            async fn p256_wrong_key_type() {
                let custody = $factory;
                let signing = custody
                    .generate_keypair(KeyType::P256Signing)
                    .await
                    .expect("generate_keypair(P256Signing) should succeed");
                let hpke = custody
                    .generate_keypair(KeyType::HpkeP256)
                    .await
                    .expect("generate_keypair(HpkeP256) should succeed");

                let result = custody.sign(&hpke, &[0u8; 32]).await;
                assert!(
                    matches!(
                        result,
                        Err(scp_platform::PlatformError::WrongKeyType {
                            actual: KeyType::HpkeP256,
                            ..
                        })
                    ),
                    "sign with an HPKE key must be WrongKeyType, got {result:?}"
                );

                let hpke_public = custody
                    .public_key(&hpke)
                    .await
                    .expect("public_key should succeed");
                let result = custody.dh_agree(&signing, hpke_public.as_bytes()).await;
                assert!(
                    matches!(
                        result,
                        Err(scp_platform::PlatformError::WrongKeyType {
                            actual: KeyType::P256Signing,
                            ..
                        })
                    ),
                    "dh_agree with a signing key must be WrongKeyType, got {:?}",
                    result.map(|_| ())
                );
            }
        }
    };
}

/// Spec 25 Vector 41's preimage (364 bytes, separator included), as hex.
pub const V41_PREIMAGE_HEX: &str = concat!(
    "5343502d4b454c2d4556454e542d56313a010000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000100",
    "00000001010000000000000001033b1cac23f45cf1cdfdf0b32f8f777b99166c",
    "1b69649c2295b1517883d47f3027000000010000000100000002033b1cac23f4",
    "5cf1cdfdf0b32f8f777b99166c1b69649c2295b1517883d47f30270101000000",
    "000000000001010223702a648232f2d00713de9289753c2fbd4c4efa7e1e3390",
    "5e3723a412b20aea020100000000000000000101020000000000000000000000",
    "000000000000000000000000000000000000000000000000000100000001421b",
    "e508c6ed135a9737895007e5ba16f9542e1b3440f6d00a515de80a3e43eb0101",
    "00000001",
);

/// Spec 25 Vector 41's preimage digest `D`, as hex.
pub const V41_DIGEST_HEX: &str = "c339ba3c070fc055d1d5818108d2d246097338f745991112a2a170e6d7845e08";

/// The [`SigningChange`](scp_platform::SigningChange) of Vector 41's
/// inception preimage, whose digest is [`V41_DIGEST_HEX`].
///
/// # Panics
///
/// Panics if the fixed preimage does not decode or is refused, which a
/// change to the fixture or to `SigningChange::inception` would cause.
#[must_use]
#[allow(clippy::expect_used, clippy::panic)]
pub fn v41_signing_change() -> scp_platform::SigningChange {
    let preimage = hex::decode(V41_PREIMAGE_HEX).expect("Vector 41's preimage is hex");
    match scp_platform::SigningChange::inception(&preimage) {
        Ok(change) => change,
        Err(refusal) => panic!("Vector 41's preimage is a legal inception: {refusal:?}"),
    }
}

#[cfg(test)]
mod tests {
    /// The fixture every key-event conformance case signs is Vector 41's,
    /// so a drift in the preimage or in `SigningChange` fails here first.
    #[test]
    fn v41_fixture_digest_is_d() {
        assert_eq!(
            hex::encode(super::v41_signing_change().digest()),
            super::V41_DIGEST_HEX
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

    /// Verifies a raw 64-byte P-256 signature over a 32-byte digest under
    /// the strict (low-`s`) rule, against a 33-byte compressed public key.
    ///
    /// # Errors
    ///
    /// The public key is not a valid P-256 point, or the signature does not
    /// verify strictly.
    ///
    /// # Panics
    ///
    /// Panics if the public key is not 33 bytes (the compressed point).
    pub fn verify_p256_prehash_strict(
        public_key: &[u8],
        digest: &[u8; 32],
        signature: &[u8],
    ) -> Result<(), scp_crypto::p256::P256Error> {
        assert_eq!(
            public_key.len(),
            scp_crypto::p256::COMPRESSED_POINT_LEN,
            "a P-256 signing public key is the 33-byte compressed point"
        );
        let pk = scp_crypto::p256::P256PublicKey::from_sec1(public_key)?;
        scp_crypto::p256::verify_prehash_strict(&pk, digest, signature)
    }

    /// Returns a fixed peer's uncompressed public key and the shared secret
    /// that peer computes with `own_public` (`ecdh_p256` from the peer side).
    ///
    /// # Errors
    ///
    /// `own_public` is not a valid P-256 point.
    pub fn p256_peer_and_shared_secret(
        own_public: &[u8],
    ) -> Result<(Vec<u8>, [u8; 32]), scp_crypto::p256::P256Error> {
        let own = scp_crypto::p256::P256PublicKey::from_sec1(own_public)?;
        let peer = scp_crypto::p256::P256SecretKey::from_scalar_bytes(&[0x2Au8; 32])?;
        let shared = scp_crypto::p256::ecdh_p256(&peer, &own);
        Ok((peer.public_key().to_uncompressed().to_vec(), *shared))
    }

    /// The 65-byte uncompressed encoding of the P-256 generator.
    ///
    /// # Panics
    ///
    /// Never in practice; the scalar 1 is valid.
    #[must_use]
    #[allow(clippy::expect_used)]
    pub fn generator_point() -> [u8; 65] {
        let mut one = [0u8; 32];
        one[31] = 1;
        scp_crypto::p256::P256SecretKey::from_scalar_bytes(&one)
            .expect("the scalar 1 is valid")
            .public_key()
            .to_uncompressed()
    }

    /// The 33-byte compressed encoding of a 65-byte uncompressed point.
    ///
    /// # Errors
    ///
    /// `uncompressed` is not a valid P-256 point.
    pub fn compress_p256_point(
        uncompressed: &[u8],
    ) -> Result<Vec<u8>, scp_crypto::p256::P256Error> {
        Ok(scp_crypto::p256::P256PublicKey::from_sec1(uncompressed)?
            .to_compressed()
            .to_vec())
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

    /// A 65-byte uncompressed SEC1 encoding (`0x04 ‖ x ‖ y`) of a point that
    /// is not on P-256: the generator with the last bit of `y` flipped.
    ///
    /// # Errors
    ///
    /// Never in practice; the generator scalar is a constant.
    ///
    /// # Panics
    ///
    /// Panics if the tweaked point is still on the curve.
    pub fn off_curve_p256_point() -> Result<[u8; 65], scp_crypto::p256::P256Error> {
        let mut one = [0u8; 32];
        one[31] = 1;
        let generator = scp_crypto::p256::P256SecretKey::from_scalar_bytes(&one)?;
        let mut point = generator.public_key().to_uncompressed();
        point[64] ^= 1;
        assert!(
            scp_crypto::p256::P256PublicKey::from_sec1(&point).is_err(),
            "the tweaked generator must be off the curve"
        );
        Ok(point)
    }
}
