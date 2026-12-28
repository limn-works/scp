//! App Attest checks 1 through 12 (`09-security-model.md` §9.3.1).
//!
//! Every rejection runs through [`rejection_case`], which first reads the
//! unmutated fixture as `Verified`, then asserts the mutation's cause and the
//! check that stopped the run, then reruns without that check and asserts the
//! cause is gone. [`rejection_cases!`] generates each case's test and the
//! list the meta-test reads, so a case cannot be counted without existing.

use scp_crypto::p256::P256SecretKey;
use scp_crypto::p384::{self, P384SecretKey};
use scp_did::Identifier;
use sha2::{Digest, Sha256};

use crate::trust::device_attestation::app_attest::{
    APP_ATTEST_CHECKS, APPLE_APP_ATTESTATION_ROOT, AppAttestCheck, AppAttestRead, AppAttestRoot,
    Certificate, ChainFault, CheckFn, ClientData, Run, Stop, choose_platform_path, lenient_object,
    parse_auth_data, read_app_attest, read_with_root, run, verify_chain,
};
use crate::trust::device_attestation::test_ca::{
    AAGUID_DEVELOPMENT, Alg, BoxResult, Built, CredentialId, Curve, DAY, Fixture, Issued,
    MACOS_ACL_BLOB, MANY, MANY_BOUND, MAX_AGE_SECS, Nonce, T0, TestExtension, TestResult,
    acl_blob_extension, cbor_array, cbor_bytes, cbor_head, cbor_map, cbor_text, explicit,
    extensions_with_category, nonce_extension, octets, platform_extension, policy_for, seq, tlv,
};
use crate::trust::device_attestation::x509::CertificateMalformed;
use crate::trust::device_attestation::{
    AppAttestObjectError, BindingDigest, DeviceAttestationPlatform,
    DeviceAttestationRejection as R, canonicalize_app_attest_object,
    device_attestation_binding_digest, x509,
};
use crate::trust::sybil::{AcceptedAppId, ApplePlatform};

// ── Harness ─────────────────────────────────────────────────────────────────

/// Every check except `check`.
fn without(check: AppAttestCheck) -> Vec<(AppAttestCheck, CheckFn)> {
    APP_ATTEST_CHECKS
        .iter()
        .filter(|(id, _)| *id != check)
        .copied()
        .collect()
}

fn require_verified(run: &Run, what: &str) -> TestResult {
    match &run.result {
        Ok(_) => Ok(()),
        Err(stop) => Err(format!(
            "{what}: expected Verified, got {stop:?} after {:?}",
            run.ran
        )
        .into()),
    }
}

/// The four steps of every rejection test.
fn rejection_case(mutate: fn(&mut Fixture), check: AppAttestCheck, cause: R) -> TestResult {
    let mut fixture = Fixture::valid();
    require_verified(&fixture.run_all()?, "unmutated fixture")?;
    mutate(&mut fixture);
    refused_by(&fixture, check, cause)
}

/// `fixture` is refused for `cause` by `check`, and by no other check.
fn refused_by(fixture: &Fixture, check: AppAttestCheck, cause: R) -> TestResult {
    let full = fixture.run_all()?;
    assert_eq!(full.result, Err(Stop::Reject(cause)), "ran {:?}", full.ran);
    assert_eq!(
        full.ran.last(),
        Some(&check),
        "the named check stopped the run"
    );
    let rerun = fixture.run(&without(check))?;
    assert_ne!(
        rerun.result,
        Err(Stop::Reject(cause)),
        "without {check:?} the cause must be gone; ran {:?}",
        rerun.ran
    );
    Ok(())
}

/// A must-pass case: the mutated fixture still reads `Verified`.
fn passes(mutate: fn(&mut Fixture)) -> TestResult {
    let mut fixture = Fixture::valid();
    mutate(&mut fixture);
    require_verified(&fixture.run_all()?, "must-pass case")
}

macro_rules! rejection_cases {
    ($($name:ident: $check:ident => $cause:ident, $mutate:expr;)+) => {
        $(
            #[test]
            fn $name() -> TestResult {
                rejection_case($mutate, AppAttestCheck::$check, R::$cause)
            }
        )+
        /// The check each generated case names, one entry per case.
        const COVERED_CHECKS: &[AppAttestCheck] = &[$(AppAttestCheck::$check),+];
    };
}

#[test]
fn every_check_has_a_rejection_case() {
    for check in AppAttestCheck::ALL {
        assert!(
            COVERED_CHECKS.contains(&check),
            "{check:?} has no rejection case"
        );
    }
    let listed: Vec<AppAttestCheck> = APP_ATTEST_CHECKS.iter().map(|(id, _)| *id).collect();
    assert_eq!(
        listed,
        AppAttestCheck::ALL,
        "the array runs every check once, in order"
    );
}

// ── Object hooks (check 1) ──────────────────────────────────────────────────

fn x5c(built: &Built) -> Vec<u8> {
    cbor_array(&[cbor_bytes(&built.leaf), cbor_bytes(&built.intermediate)])
}

fn fmt_pair() -> (Vec<u8>, Vec<u8>) {
    (cbor_text("fmt"), cbor_text("apple-appattest"))
}

fn statement_pair(built: &Built) -> (Vec<u8>, Vec<u8>) {
    (
        cbor_text("attStmt"),
        cbor_map(&[(cbor_text("x5c"), x5c(built))]),
    )
}

fn auth_data_pair(built: &Built) -> (Vec<u8>, Vec<u8>) {
    (cbor_text("authData"), cbor_bytes(&built.auth_data))
}

/// A map head with a one-byte argument where the immediate form fits.
fn long_map_head(count: u8) -> Vec<u8> {
    vec![0xb8, count]
}

fn extra_top_level_key(built: &Built) -> Vec<u8> {
    // "zzz" sorts between "fmt" and "attStmt", so the map stays canonical.
    cbor_map(&[
        fmt_pair(),
        (cbor_text("zzz"), cbor_head(0, 0)),
        statement_pair(built),
        auth_data_pair(built),
    ])
}

fn statement_with_receipt(built: &Built, receipt: Vec<u8>) -> Vec<u8> {
    cbor_map(&[
        fmt_pair(),
        (
            cbor_text("attStmt"),
            cbor_map(&[
                (cbor_text("x5c"), x5c(built)),
                (cbor_text("receipt"), receipt),
            ]),
        ),
        auth_data_pair(built),
    ])
}

fn tagged_receipt(built: &Built) -> Vec<u8> {
    let mut receipt = cbor_head(6, 24);
    receipt.extend(cbor_bytes(b"receipt"));
    statement_with_receipt(built, receipt)
}

fn byte_string_receipt(built: &Built) -> Vec<u8> {
    statement_with_receipt(built, cbor_bytes(b"receipt"))
}

fn x5c_one_element(built: &Built) -> Vec<u8> {
    cbor_map(&[
        fmt_pair(),
        (
            cbor_text("attStmt"),
            cbor_map(&[(cbor_text("x5c"), cbor_array(&[cbor_bytes(&built.leaf)]))]),
        ),
        auth_data_pair(built),
    ])
}

fn tagged_x5c_element(built: &Built) -> Vec<u8> {
    let mut leaf = cbor_head(6, 24);
    leaf.extend(cbor_bytes(&built.leaf));
    cbor_map(&[
        fmt_pair(),
        (
            cbor_text("attStmt"),
            cbor_map(&[(
                cbor_text("x5c"),
                cbor_array(&[leaf, cbor_bytes(&built.intermediate)]),
            )]),
        ),
        auth_data_pair(built),
    ])
}

fn indefinite_auth_data(built: &Built) -> Vec<u8> {
    let (first, second) = built.auth_data.split_at(built.auth_data.len() / 2);
    let mut value = vec![0x5f];
    value.extend(cbor_bytes(first));
    value.extend(cbor_bytes(second));
    value.push(0xff);
    cbor_map(&[
        fmt_pair(),
        statement_pair(built),
        (cbor_text("authData"), value),
    ])
}

fn auth_data_twice_valid_first(built: &Built) -> Vec<u8> {
    cbor_map(&[
        fmt_pair(),
        statement_pair(built),
        auth_data_pair(built),
        (cbor_text("authData"), cbor_bytes(&[0u8; 10])),
    ])
}

fn auth_data_twice_valid_second(built: &Built) -> Vec<u8> {
    cbor_map(&[
        fmt_pair(),
        statement_pair(built),
        (cbor_text("authData"), cbor_bytes(&[0u8; 10])),
        auth_data_pair(built),
    ])
}

fn top_level_out_of_order(built: &Built) -> Vec<u8> {
    cbor_map(&[auth_data_pair(built), fmt_pair(), statement_pair(built)])
}

fn statement_out_of_order(built: &Built) -> Vec<u8> {
    cbor_map(&[
        fmt_pair(),
        (
            cbor_text("attStmt"),
            cbor_map(&[
                (cbor_text("receipt"), cbor_bytes(b"r")),
                (cbor_text("x5c"), x5c(built)),
            ]),
        ),
        auth_data_pair(built),
    ])
}

fn long_top_level_head(built: &Built) -> Vec<u8> {
    let mut out = long_map_head(3);
    for (key, value) in [fmt_pair(), statement_pair(built), auth_data_pair(built)] {
        out.extend(key);
        out.extend(value);
    }
    out
}

fn long_statement_head(built: &Built) -> Vec<u8> {
    let mut statement = long_map_head(1);
    statement.extend(cbor_text("x5c"));
    statement.extend(x5c(built));
    cbor_map(&[
        fmt_pair(),
        (cbor_text("attStmt"), statement),
        auth_data_pair(built),
    ])
}

fn long_x5c_array_head(built: &Built) -> Vec<u8> {
    let mut array = vec![0x98, 0x02];
    array.extend(cbor_bytes(&built.leaf));
    array.extend(cbor_bytes(&built.intermediate));
    cbor_map(&[
        fmt_pair(),
        (cbor_text("attStmt"), cbor_map(&[(cbor_text("x5c"), array)])),
        auth_data_pair(built),
    ])
}

fn long_x5c_byte_string_head(built: &Built) -> Vec<u8> {
    // A four-byte length where the two-byte form fits.
    let mut leaf = vec![0x5a];
    leaf.extend_from_slice(&u32::try_from(built.leaf.len()).unwrap_or(0).to_be_bytes());
    leaf.extend_from_slice(&built.leaf);
    let mut array = cbor_head(4, 2);
    array.extend(leaf);
    array.extend(cbor_bytes(&built.intermediate));
    cbor_map(&[
        fmt_pair(),
        (cbor_text("attStmt"), cbor_map(&[(cbor_text("x5c"), array)])),
        auth_data_pair(built),
    ])
}

fn repeated_x5c_key(built: &Built) -> Vec<u8> {
    cbor_map(&[
        fmt_pair(),
        (
            cbor_text("attStmt"),
            cbor_map(&[
                (cbor_text("x5c"), x5c(built)),
                (cbor_text("x5c"), x5c(built)),
            ]),
        ),
        auth_data_pair(built),
    ])
}

fn packed_fmt(built: &Built) -> Vec<u8> {
    cbor_map(&[
        (cbor_text("fmt"), cbor_text("packed")),
        statement_pair(built),
        auth_data_pair(built),
    ])
}

fn x5c_three_elements(built: &Built) -> Vec<u8> {
    cbor_map(&[
        fmt_pair(),
        (
            cbor_text("attStmt"),
            cbor_map(&[(
                cbor_text("x5c"),
                cbor_array(&[
                    cbor_bytes(&built.leaf),
                    cbor_bytes(&built.intermediate),
                    cbor_bytes(&built.root),
                ]),
            )]),
        ),
        auth_data_pair(built),
    ])
}

// ── authData hooks (check 2) ────────────────────────────────────────────────

/// An extensions map of `MANY` distinct integer keys, with a repeat of the
/// first key appended when `repeat` is set.
fn many_extension_keys(repeat: bool) -> Vec<u8> {
    let count = MANY + u64::from(repeat);
    let mut map = cbor_head(5, count);
    for key in 0..MANY {
        map.extend(cbor_head(0, key));
        map.extend(cbor_head(0, 0));
    }
    if repeat {
        map.extend(cbor_head(0, 0));
        map.extend(cbor_head(0, 0));
    }
    map
}

#[test]
fn extension_key_check_is_quasilinear() -> TestResult {
    for repeat in [false, true] {
        let mut fixture = Fixture::valid();
        fixture.extensions = Some(many_extension_keys(repeat));
        let built = fixture.build()?;
        let started = std::time::Instant::now();
        let parsed = parse_auth_data(&built.auth_data);
        let elapsed = started.elapsed();
        assert!(elapsed < MANY_BOUND, "took {elapsed:?}");
        if repeat {
            assert_eq!(parsed.err(), Some(R::MalformedToken));
        } else {
            let pairs = parsed
                .map_err(|reason| format!("{reason:?}"))?
                .extensions
                .ok_or("extensions read")?;
            assert_eq!(pairs.len(), usize::try_from(MANY)?);
        }
    }
    Ok(())
}

fn truncate_to_54(auth_data: &mut Vec<u8>) {
    auth_data.truncate(54);
}

fn truncate_inside_credential_id(auth_data: &mut Vec<u8>) {
    auth_data.truncate(55 + 32 - 1);
}

// ── Certificate hooks (check 3) ─────────────────────────────────────────────

/// The leaf with its outer `signatureAlgorithm` length in long form.
fn long_form_algorithm_length(issued: &Issued) -> Vec<u8> {
    let content = issued.outer_alg.get(2..).unwrap_or_default();
    let mut algorithm = vec![0x30, 0x81, u8::try_from(content.len()).unwrap_or(0)];
    algorithm.extend_from_slice(content);
    let mut bits = vec![issued.unused_bits];
    bits.extend_from_slice(&issued.signature);
    seq(&[&issued.tbs, &algorithm, &tlv(&[0x03], &bits)])
}

/// The leaf with its signature `BIT STRING` length as `0x82 0x00 nn`.
fn padded_signature_length(issued: &Issued) -> Vec<u8> {
    let mut bits = vec![issued.unused_bits];
    bits.extend_from_slice(&issued.signature);
    let mut field = vec![0x03, 0x82, 0x00, u8::try_from(bits.len()).unwrap_or(0)];
    field.extend(bits);
    seq(&[&issued.tbs, &issued.outer_alg, &field])
}

/// The leaf with the last byte of its signature's `s` flipped: the DER and the
/// rebuild are unchanged, and only the signature no longer verifies.
fn forged_signature(issued: &Issued) -> Vec<u8> {
    let mut forged = issued.clone();
    if let Some(last) = forged.signature.last_mut() {
        *last ^= 0x01;
    }
    forged.der()
}

/// An unrecognised OID, 1.3.6.1.4.1.99999.1.
const OID_UNRECOGNISED: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x86, 0x8d, 0x1f, 0x01];

fn without_intermediate_extension(fixture: &mut Fixture, oid: &[u8]) {
    fixture
        .intermediate_extensions
        .retain(|extension| extension.oid != oid);
}

fn replace_intermediate_extension(fixture: &mut Fixture, oid: &[u8], value: &[u8]) {
    without_intermediate_extension(fixture, oid);
    fixture
        .intermediate_extensions
        .push(TestExtension::critical(oid, value.to_vec()));
}

/// One check 3 refusal: the mutation, the rule that refuses it, and whether
/// the leaf's signature still verifies over the mutated leaf's digest.
type ChainRow = (&'static str, fn(&mut Fixture), ChainFault, bool);

use Certificate::{Intermediate as Int, Leaf, Root};

/// Every rule of check 3, each with an input only that rule refuses: every
/// row leaves the other rules satisfied, so deleting the named rule turns the
/// row's expected fault into a later one or into `Ok`.
const CHAIN_FAULTS: [ChainRow; 36] = [
    (
        "foreign root",
        |f| f.anchor_seed = Some([0x09; 32]),
        ChainFault::SignatureInvalid(Int),
        true,
    ),
    (
        "leaf notBefore later than now plus 300 s",
        |f| f.now_secs = T0 - 301,
        ChainFault::MintedInFuture,
        true,
    ),
    (
        "intermediate ends before leaf notBefore",
        |f| f.intermediate.not_after = T0 - 1,
        ChainFault::NotValidAtMinting(Int),
        true,
    ),
    (
        "intermediate starts after leaf notBefore",
        |f| f.intermediate.not_before = T0 + 1,
        ChainFault::NotValidAtMinting(Int),
        true,
    ),
    (
        "root ends before leaf notBefore",
        |f| f.root.not_after = T0 - 1,
        ChainFault::NotValidAtMinting(Root),
        true,
    ),
    (
        "leaf notBefore after its notAfter",
        |f| f.leaf.not_after = T0 - 1,
        ChainFault::NotValidAtMinting(Leaf),
        true,
    ),
    (
        "root key P-256",
        |f| f.root.curve_override = Some(Curve::P256),
        ChainFault::IssuerKeyNotP384(Root),
        true,
    ),
    (
        "intermediate key P-256",
        |f| f.intermediate.curve_override = Some(Curve::P256),
        ChainFault::IssuerKeyNotP384(Int),
        true,
    ),
    (
        "leaf key P-384",
        |f| f.leaf.curve_override = Some(Curve::P384),
        ChainFault::LeafKeyNotP256,
        true,
    ),
    (
        "root P-384 point off the curve",
        |f| f.root.curve_override = Some(Curve::P384Invalid),
        ChainFault::P384PointInvalid(Root),
        true,
    ),
    (
        "intermediate P-384 point off the curve",
        |f| f.intermediate.curve_override = Some(Curve::P384Invalid),
        ChainFault::P384PointInvalid(Int),
        true,
    ),
    (
        "leaf P-256 point off the curve",
        |f| f.leaf.curve_override = Some(Curve::P256Invalid),
        ChainFault::P256PointInvalid,
        true,
    ),
    (
        "intermediate inner ecdsa-with-SHA512",
        |f| {
            f.intermediate.inner_alg = Alg::Sha512;
            f.intermediate.outer_alg = Alg::Sha512;
        },
        ChainFault::UnsupportedAlgorithm(Int),
        true,
    ),
    (
        "intermediate outer algorithm differs",
        |f| f.intermediate.outer_alg = Alg::Sha256,
        ChainFault::RebuildDiffers(Int),
        true,
    ),
    (
        "leaf long-form outer length",
        |f| f.leaf_hook = Some(long_form_algorithm_length),
        ChainFault::RebuildDiffers(Leaf),
        true,
    ),
    (
        "leaf 0x82 0x00 nn length",
        |f| f.leaf_hook = Some(padded_signature_length),
        ChainFault::RebuildDiffers(Leaf),
        true,
    ),
    (
        "leaf NULL outer parameters",
        |f| f.leaf.outer_alg = Alg::Sha256Null,
        ChainFault::RebuildDiffers(Leaf),
        true,
    ),
    (
        "leaf nonzero unused bits",
        |f| f.leaf.unused_bits = 1,
        ChainFault::RebuildDiffers(Leaf),
        true,
    ),
    (
        "leaf outer algorithm differs from inner",
        |f| f.leaf.outer_alg = Alg::Sha384,
        ChainFault::RebuildDiffers(Leaf),
        true,
    ),
    (
        "leaf inner ecdsa-with-SHA512",
        |f| {
            f.leaf.inner_alg = Alg::Sha512;
            f.leaf.outer_alg = Alg::Sha512;
        },
        ChainFault::UnsupportedAlgorithm(Leaf),
        true,
    ),
    (
        "leaf inner ecdsa-with-SHA256 with NULL",
        |f| {
            f.leaf.inner_alg = Alg::Sha256Null;
            f.leaf.outer_alg = Alg::Sha256Null;
        },
        ChainFault::UnsupportedAlgorithm(Leaf),
        true,
    ),
    (
        "leaf inner RSA",
        |f| {
            f.leaf.inner_alg = Alg::Rsa;
            f.leaf.outer_alg = Alg::Rsa;
        },
        ChainFault::UnsupportedAlgorithm(Leaf),
        true,
    ),
    (
        "forged SHA-256 leaf signature",
        |f| f.leaf_hook = Some(forged_signature),
        ChainFault::SignatureInvalid(Leaf),
        false,
    ),
    (
        "forged SHA-384 leaf signature",
        |f| {
            f.leaf.inner_alg = Alg::Sha384;
            f.leaf.outer_alg = Alg::Sha384;
            f.leaf_hook = Some(forged_signature);
        },
        ChainFault::SignatureInvalid(Leaf),
        false,
    ),
    (
        "leaf issuer is not the intermediate's subject",
        |f| f.leaf_issuer_name = "Other CA".to_owned(),
        ChainFault::IssuerNameMismatch(Leaf),
        true,
    ),
    (
        "intermediate issuer is not the root's subject",
        |f| f.intermediate_issuer_name = "Other Root".to_owned(),
        ChainFault::IssuerNameMismatch(Int),
        true,
    ),
    (
        "intermediate without basicConstraints",
        |f| without_intermediate_extension(f, x509::OID_BASIC_CONSTRAINTS),
        ChainFault::IntermediateNotCa,
        true,
    ),
    (
        "intermediate basicConstraints cA omitted",
        |f| replace_intermediate_extension(f, x509::OID_BASIC_CONSTRAINTS, &[0x30, 0x00]),
        ChainFault::IntermediateNotCa,
        true,
    ),
    (
        "intermediate basicConstraints cA written FALSE",
        |f| {
            replace_intermediate_extension(
                f,
                x509::OID_BASIC_CONSTRAINTS,
                &[0x30, 0x03, 0x01, 0x01, 0x00],
            );
        },
        ChainFault::Malformed(Int, CertificateMalformed::BasicConstraintsMalformed),
        true,
    ),
    (
        "intermediate without keyUsage",
        |f| without_intermediate_extension(f, x509::OID_KEY_USAGE),
        ChainFault::IntermediateCannotSignCertificates,
        true,
    ),
    (
        "intermediate keyUsage without keyCertSign",
        |f| replace_intermediate_extension(f, x509::OID_KEY_USAGE, &[0x03, 0x02, 0x07, 0x80]),
        ChainFault::IntermediateCannotSignCertificates,
        true,
    ),
    (
        "intermediate keyUsage keyCertSign only in padding",
        |f| replace_intermediate_extension(f, x509::OID_KEY_USAGE, &[0x03, 0x02, 0x03, 0x04]),
        ChainFault::Malformed(Int, CertificateMalformed::BitStringPaddingNotZero),
        true,
    ),
    (
        "intermediate pathLenConstraint not minimal",
        |f| {
            replace_intermediate_extension(
                f,
                x509::OID_BASIC_CONSTRAINTS,
                &[0x30, 0x07, 0x01, 0x01, 0xff, 0x02, 0x02, 0x00, 0x00],
            );
        },
        ChainFault::Malformed(Int, CertificateMalformed::IntegerNotMinimal),
        true,
    ),
    (
        "intermediate keyUsage not a BIT STRING",
        |f| replace_intermediate_extension(f, x509::OID_KEY_USAGE, &[0x04, 0x01, 0x06]),
        ChainFault::Malformed(Int, CertificateMalformed::KeyUsageMalformed),
        true,
    ),
    (
        "intermediate unrecognised critical extension",
        |f| {
            f.intermediate_extensions
                .push(TestExtension::critical(OID_UNRECOGNISED, vec![0x05, 0x00]));
        },
        ChainFault::UnrecognisedCriticalExtension(Int),
        true,
    ),
    (
        "leaf unrecognised critical extension",
        |f| {
            f.extra_leaf_extensions
                .push(TestExtension::critical(OID_UNRECOGNISED, vec![0x05, 0x00]));
        },
        ChainFault::UnrecognisedCriticalExtension(Leaf),
        true,
    ),
];

fn intermediate_public_key(fixture: &Fixture) -> BoxResult<p384::P384PublicKey> {
    Ok(P384SecretKey::from_seed(&fixture.intermediate_seed)?.public_key()?)
}

fn chain_of(fixture: &Fixture) -> BoxResult<Result<(), ChainFault>> {
    Ok(chain_of_built(fixture, &fixture.build()?))
}

fn chain_of_built(fixture: &Fixture, built: &Built) -> Result<(), ChainFault> {
    verify_chain(
        &built.anchor,
        &built.intermediate,
        &built.leaf,
        fixture.now_secs,
    )
}

#[test]
fn every_chain_rule_refuses_its_own_input() -> TestResult {
    assert_eq!(chain_of(&Fixture::valid())?, Ok(()), "unmutated chain");
    require_verified(&Fixture::valid().run_all()?, "unmutated fixture")?;
    for (what, mutate, fault, signature_verifies) in CHAIN_FAULTS {
        let mut fixture = Fixture::valid();
        mutate(&mut fixture);
        let built = fixture.build()?;
        assert_eq!(chain_of_built(&fixture, &built), Err(fault), "{what}");
        let verifies = p384::verify_prehash_der_lenient(
            &intermediate_public_key(&fixture)?,
            &built.leaf_issued.digest,
            &x509::ecdsa_sig_value_der(
                x509::split_certificate(&built.leaf)?.r,
                x509::split_certificate(&built.leaf)?.s,
            ),
        )
        .is_ok();
        assert_eq!(verifies, signature_verifies, "{what}: leaf signature");
        refused_by(
            &fixture,
            AppAttestCheck::CertificateChain,
            R::CertificateChainInvalid,
        )
        .map_err(|error| format!("{what}: {error}"))?;
    }
    Ok(())
}

#[test]
fn apple_samples_meet_the_path_rules() -> TestResult {
    for (name, object, ..) in SAMPLES {
        let parts = lenient_object(object).ok_or("sample object did not decode")?;
        let at_minting = sample_leaf(object)?.not_before;
        assert_eq!(
            verify_chain(
                APPLE_APP_ATTESTATION_ROOT.der(),
                &parts.intermediate,
                &parts.leaf,
                at_minting,
            ),
            Ok(()),
            "{name}"
        );
    }
    Ok(())
}

#[test]
fn rebuild_comparison_runs_separately_from_signature_check() -> TestResult {
    let mut fixture = Fixture::valid();
    fixture.leaf_hook = Some(long_form_algorithm_length);
    let built = fixture.build()?;
    let parts = x509::split_certificate(&built.leaf)?;
    let tbs = x509::parse_tbs(parts.tbs)?;
    let issuer = intermediate_public_key(&fixture)?;
    assert_eq!(
        x509::verify_signature(&issuer, tbs.signature_algorithm, &parts),
        Ok(())
    );
    assert!(!x509::rebuild_matches(
        &built.leaf,
        &parts,
        &tbs.signature_algorithm_tlv
    ));
    // The unmutated leaf passes both.
    let clean = Fixture::valid().build()?;
    let parts = x509::split_certificate(&clean.leaf)?;
    let tbs = x509::parse_tbs(parts.tbs)?;
    assert_eq!(
        x509::verify_signature(&issuer, tbs.signature_algorithm, &parts),
        Ok(())
    );
    assert!(x509::rebuild_matches(
        &clean.leaf,
        &parts,
        &tbs.signature_algorithm_tlv
    ));
    Ok(())
}

// ── The rejection cases ─────────────────────────────────────────────────────

fn other_identifier_digest(
    fixture: &Fixture,
    identifier: &str,
    context: &str,
) -> BoxResult<[u8; 32]> {
    let identifier = Identifier::from_bytes(Sha256::digest(identifier.as_bytes()).into());
    Ok(*device_attestation_binding_digest(
        &identifier,
        context,
        &fixture.policy.device_attestation_challenge,
    )?
    .as_bytes())
}

fn bundle_and_category(version: Vec<u8>) -> Vec<u8> {
    // "apple_bundle_version_01" (23 bytes) sorts before
    // "apple_validation_category_01" (28 bytes).
    cbor_map(&[
        (cbor_text("apple_bundle_version_01"), version),
        (
            cbor_text("apple_validation_category_01"),
            cbor_bytes(&4u32.to_le_bytes()),
        ),
    ])
}

fn accept_bundle_versions(fixture: &mut Fixture, versions: &[&str]) {
    for accepted in &mut fixture.policy.accepted_app_ids {
        accepted.accepted_bundle_versions = versions.iter().map(|v| (*v).to_owned()).collect();
    }
}

fn mac(fixture: &mut Fixture) {
    *fixture = Fixture::valid_mac();
}

rejection_cases! {
    // SCP-383 criterion 4: keys and types.
    extra_top_level_key_malformed: ObjectEncoding => MalformedToken,
        |f| f.object_hook = Some(extra_top_level_key);
    tagged_receipt_malformed: ObjectEncoding => MalformedToken,
        |f| f.object_hook = Some(tagged_receipt);
    x5c_with_one_element_malformed: ObjectEncoding => MalformedToken,
        |f| f.object_hook = Some(x5c_one_element);
    tagged_x5c_element_malformed: ObjectEncoding => MalformedToken,
        |f| f.object_hook = Some(tagged_x5c_element);
    // SCP-383 criterion 5: canonical encoding.
    indefinite_length_auth_data_malformed: ObjectEncoding => MalformedToken,
        |f| f.object_hook = Some(indefinite_auth_data);
    auth_data_twice_valid_first_malformed: ObjectEncoding => MalformedToken,
        |f| f.object_hook = Some(auth_data_twice_valid_first);
    auth_data_twice_valid_second_malformed: ObjectEncoding => MalformedToken,
        |f| f.object_hook = Some(auth_data_twice_valid_second);
    top_level_key_order_malformed: ObjectEncoding => MalformedToken,
        |f| f.object_hook = Some(top_level_out_of_order);
    statement_key_order_malformed: ObjectEncoding => MalformedToken,
        |f| f.object_hook = Some(statement_out_of_order);
    long_top_level_map_head_malformed: ObjectEncoding => MalformedToken,
        |f| f.object_hook = Some(long_top_level_head);
    long_statement_map_head_malformed: ObjectEncoding => MalformedToken,
        |f| f.object_hook = Some(long_statement_head);
    long_x5c_array_head_malformed: ObjectEncoding => MalformedToken,
        |f| f.object_hook = Some(long_x5c_array_head);
    long_x5c_byte_string_head_malformed: ObjectEncoding => MalformedToken,
        |f| f.object_hook = Some(long_x5c_byte_string_head);
    repeated_x5c_key_malformed: ObjectEncoding => MalformedToken,
        |f| f.object_hook = Some(repeated_x5c_key);
    // SCP-383 criterion 4: an `fmt` other than `apple-appattest`, and an `x5c`
    // of three byte strings.
    packed_fmt_malformed: ObjectEncoding => MalformedToken,
        |f| f.object_hook = Some(packed_fmt);
    x5c_with_three_elements_malformed: ObjectEncoding => MalformedToken,
        |f| f.object_hook = Some(x5c_three_elements);
    // SCP-383 criterion 6: offsets.
    auth_data_54_bytes_truncated: AuthData => AuthDataTruncated,
        |f| f.auth_data_hook = Some(truncate_to_54);
    credential_id_length_31_invalid: AuthData => CredentialIdLengthInvalid,
        |f| f.credential_id_length = Some(31);
    auth_data_ends_inside_credential_id_truncated: AuthData => AuthDataTruncated,
        |f| f.auth_data_hook = Some(truncate_inside_credential_id);
    // SCP-384 criterion 1: COSE key and extensions.
    truncated_cose_key_malformed: AuthData => MalformedToken,
        |f| {
            f.extensions = None;
            f.cose_key = Some(vec![0xa5, 0x01, 0x02, 0x03]);
        };
    truncated_extensions_map_malformed: AuthData => MalformedToken,
        |f| f.extensions = Some(vec![0xa1, 0x61]);
    extensions_not_a_map_malformed: AuthData => MalformedToken,
        |f| f.extensions = Some(cbor_array(&[cbor_head(0, 1)]));
    // A repeated key that checks 11 and 12 never read, so only check 2 can
    // see it; `extension` refuses a repeat of a key it reads as well.
    extensions_repeated_key_malformed: AuthData => MalformedToken,
        |f| {
            f.extensions = Some(cbor_map(&[
                (cbor_text("other"), cbor_head(0, 1)),
                (cbor_text("other"), cbor_head(0, 2)),
            ]));
        };
    // A COSE key that is well-formed CBOR but not a map. Check 6 reads the
    // leaf's key, not this one, so only check 2 can see it.
    cose_key_not_a_map_malformed: AuthData => MalformedToken,
        |f| f.cose_key = Some(cbor_bytes(&[0u8; 4]));
    // Keys checks 11 and 12 never read, so only check 2 can see them.
    extensions_byte_string_key_malformed: AuthData => MalformedToken,
        |f| f.extensions = Some(cbor_map(&[(cbor_bytes(b"key"), cbor_head(0, 1))]));
    extensions_array_key_malformed: AuthData => MalformedToken,
        |f| f.extensions = Some(cbor_map(&[(cbor_array(&[]), cbor_head(0, 1))]));
    extensions_repeated_integer_key_malformed: AuthData => MalformedToken,
        |f| {
            f.extensions = Some(cbor_map(&[
                (cbor_head(1, 4), cbor_head(0, 1)),
                (cbor_head(1, 4), cbor_head(0, 2)),
            ]));
        };
    extensions_trailing_bytes_malformed: AuthData => MalformedToken,
        |f| {
            let mut extensions = extensions_with_category(&4u32.to_le_bytes());
            extensions.push(0x00);
            f.extensions = Some(extensions);
        };
    // SCP-384 criterion 2: the chain. `every_chain_rule_refuses_its_own_input`
    // runs one case per rule of check 3 through `rejection_case`.
    chain_to_foreign_root_invalid: CertificateChain => CertificateChainInvalid,
        |f| f.anchor_seed = Some([0x09; 32]);
    // §9.3.1 App Attest check 4: maximum age.
    app_attest_expired: MaxAge => Expired,
        |f| f.now_secs = T0 + MAX_AGE_SECS + 1;
    // SCP-384 criteria 4 and 5 and B2: the nonce.
    missing_8_2_malformed_token: Nonce => MalformedToken,
        |f| f.nonce = Nonce::Absent;
    nonce_31_bytes_malformed_token: Nonce => MalformedToken,
        |f| f.nonce = Nonce::Raw(nonce_extension(&[0u8; 31]));
    nonce_wrong_tag_malformed_token: Nonce => MalformedToken,
        |f| f.nonce = Nonce::Raw(seq(&[&explicit(2, &octets(&[0u8; 32]))]));
    nonce_binds_identifier: Nonce => NonceMismatch,
        |f| {
            if let Ok(digest) = other_identifier_digest(f, "identifier X", "ctx-1") {
                f.binding_digest = other_identifier_digest(f, "identifier Y", "ctx-1").unwrap_or([0; 32]);
                f.nonce = Nonce::ForDigest(digest);
            }
        };
    nonce_binds_context: Nonce => NonceMismatch,
        |f| {
            if let Ok(digest) = other_identifier_digest(f, "identifier X", "ctx-X") {
                f.binding_digest = other_identifier_digest(f, "identifier X", "ctx-Y").unwrap_or([0; 32]);
                f.nonce = Nonce::ForDigest(digest);
            }
        };
    // SCP-384 criterion 6 and B1: the key ID.
    hybrid_chain_a_cred_id_b_key_id_mismatch: KeyId => KeyIdMismatch,
        |f| {
            if let Ok(key) = P256SecretKey::from_scalar_bytes(&[0x04; 32]) {
                f.credential_id = CredentialId::Raw(Sha256::digest(key.public_key().to_uncompressed()).to_vec());
            }
        };
    // SCP-385 criterion 1: the path.
    watchos_without_8_6_platform_unreported: PlatformPath => PlatformUnreported,
        |f| f.platform = Some(platform_extension(b"watchos"));
    malformed_8_7_platform_unreported: PlatformPath => PlatformUnreported,
        |f| f.platform = Some(vec![0x04, 0x01, 0x00]);
    // SCP-385 criterion 4 and B3: the aclBlob.
    mac_missing_8_6: AclBlob => AclBlobMismatch,
        |f| {
            mac(f);
            f.acl_blob = None;
        };
    mac_wrong_acl_blob: AclBlob => AclBlobMismatch,
        |f| {
            mac(f);
            f.acl_blob = Some(acl_blob_extension(&[0u8; 66]));
        };
    mac_acl_blob_wrong_tag: AclBlob => AclBlobMismatch,
        |f| {
            mac(f);
            f.acl_blob = Some(seq(&[&explicit(2, &octets(&MACOS_ACL_BLOB))]));
        };
    leaf_with_8_6_takes_macos_path: AclBlob => AclBlobMismatch,
        |f| f.acl_blob = Some(vec![0x05, 0x00]);
    // §9.3.1 App Attest check 8: the App ID.
    rp_id_hash_unmatched: AppId => AppIdNotAccepted,
        |f| f.rp_id = "TEAMID1234.org.example.other".to_owned();
    empty_app_id_list: AppId => AppIdNotAccepted,
        |f| f.policy.accepted_app_ids.clear();
    platform_mismatch: AppId => PlatformMismatch,
        |f| f.policy = policy_for(ApplePlatform::MacOs);
    // SCP-385 criterion 4: a Mac attestation against an App ID labelled `Ios`.
    mac_attestation_against_ios_label: AppId => PlatformMismatch,
        |f| {
            mac(f);
            f.policy = policy_for(ApplePlatform::Ios);
        };
    // SCP-385 criterion 2.
    nonzero_counter: Counter => CounterNotZero,
        |f| f.counter = 1;
    // SCP-385 criterion 3.
    develop_aaguid: Aaguid => DevelopmentEnvironment,
        |f| f.aaguid = AAGUID_DEVELOPMENT;
    other_aaguid_malformed: Aaguid => MalformedToken,
        |f| f.aaguid = *b"appattestother\0\0";
    // §9.3.1 App Attest check 11: the validation category.
    category_three_bytes_malformed: ValidationCategory => MalformedToken,
        |f| f.extensions = Some(extensions_with_category(&[4, 0, 0]));
    category_text_malformed: ValidationCategory => MalformedToken,
        |f| f.extensions = Some(cbor_map(&[(cbor_text("apple_validation_category_01"), cbor_text("4"))]));
    category_0_rejected: ValidationCategory => ValidationCategoryNotAccepted,
        |f| {
            f.policy.accepted_validation_categories = vec![0, 4];
            f.extensions = Some(extensions_with_category(&0u32.to_le_bytes()));
        };
    category_7_rejected: ValidationCategory => ValidationCategoryNotAccepted,
        |f| {
            f.policy.accepted_validation_categories = vec![7, 4];
            f.extensions = Some(extensions_with_category(&7u32.to_le_bytes()));
        };
    category_8_rejected: ValidationCategory => ValidationCategoryNotAccepted,
        |f| {
            f.policy.accepted_validation_categories = vec![8, 4];
            f.extensions = Some(extensions_with_category(&8u32.to_le_bytes()));
        };
    category_9_rejected: ValidationCategory => ValidationCategoryNotAccepted,
        |f| {
            f.policy.accepted_validation_categories = vec![9, 4];
            f.extensions = Some(extensions_with_category(&9u32.to_le_bytes()));
        };
    category_5_not_accepted: ValidationCategory => ValidationCategoryNotAccepted,
        |f| f.extensions = Some(extensions_with_category(&5u32.to_le_bytes()));
    category_4_outside_non_empty_list: ValidationCategory => ValidationCategoryNotAccepted,
        |f| f.policy.accepted_validation_categories = vec![5];
    category_absent_on_macos: ValidationCategory => ValidationCategoryNotAccepted,
        |f| {
            mac(f);
            f.extensions = None;
        };
    category_absent_on_ios_with_flag_set: ValidationCategory => ValidationCategoryNotAccepted,
        |f| {
            f.extensions = None;
            f.policy.require_validation_category = true;
        };
    // §9.3.1 App Attest check 12: the bundle version.
    bundle_version_byte_string_malformed: BundleVersion => MalformedToken,
        |f| f.extensions = Some(bundle_and_category(cbor_bytes(b"1.0")));
    bundle_version_outside_list: BundleVersion => BundleVersionNotAccepted,
        |f| {
            accept_bundle_versions(f, &["2.0"]);
            f.extensions = Some(bundle_and_category(cbor_text("1.0")));
        };
    bundle_version_absent_with_non_empty_list: BundleVersion => BundleVersionNotAccepted,
        |f| accept_bundle_versions(f, &["1.0"]);
}

// ── Must-pass cases ─────────────────────────────────────────────────────────

#[test]
fn statement_with_byte_string_receipt_passes() -> TestResult {
    passes(|f| f.object_hook = Some(byte_string_receipt))
}

#[test]
fn non_canonical_extensions_map_passes() -> TestResult {
    passes(|f| {
        // Category key before bundle key: not RFC 8949 §4.2.1 order.
        f.extensions = Some(cbor_map(&[
            (
                cbor_text("apple_validation_category_01"),
                cbor_bytes(&4u32.to_le_bytes()),
            ),
            (cbor_text("apple_bundle_version_01"), cbor_text("1.0")),
        ]));
    })
}

#[test]
fn extensions_found_with_ed_bit_clear() -> TestResult {
    // With the flag set, an absent category fails; the run passes only if the
    // reader finds the extensions although the ED flag is clear.
    passes(|f| {
        f.flags = 0x40;
        f.policy.require_validation_category = true;
    })
}

#[test]
fn leaf_not_before_now_plus_300_passes() -> TestResult {
    passes(|f| f.now_secs = T0 - 300)
}

#[test]
fn intermediate_not_before_equal_to_leaf_not_before_passes() -> TestResult {
    passes(|f| f.intermediate.not_before = T0)
}

#[test]
fn certificates_valid_at_leaf_not_before_after_their_not_after_pass() -> TestResult {
    // Validity is read at the leaf's notBefore, not at the reader's time.
    passes(|f| f.now_secs = T0 + 20 * DAY)
}

#[test]
fn app_attest_at_max_age_passes() -> TestResult {
    passes(|f| f.now_secs = T0 + MAX_AGE_SECS)
}

#[test]
fn sha256_signed_leaf_verifies() -> TestResult {
    let fixture = Fixture::valid();
    assert_eq!(fixture.leaf.inner_alg, Alg::Sha256);
    let built = fixture.build()?;
    assert_eq!(
        x509::parse_tbs(x509::split_certificate(&built.leaf)?.tbs)?.signature_algorithm,
        x509::SignatureAlgorithm::EcdsaSha256
    );
    require_verified(&fixture.run_all()?, "SHA-256 leaf")?;
    passes(|f| {
        f.intermediate.inner_alg = Alg::Sha256;
        f.intermediate.outer_alg = Alg::Sha256;
    })
}

#[test]
fn sha384_signed_intermediate_verifies() -> TestResult {
    let fixture = Fixture::valid();
    assert_eq!(fixture.intermediate.inner_alg, Alg::Sha384);
    let built = fixture.build()?;
    assert_eq!(
        x509::parse_tbs(x509::split_certificate(&built.intermediate)?.tbs)?.signature_algorithm,
        x509::SignatureAlgorithm::EcdsaSha384
    );
    require_verified(&fixture.run_all()?, "SHA-384 intermediate")?;
    passes(|f| {
        f.leaf.inner_alg = Alg::Sha384;
        f.leaf.outer_alg = Alg::Sha384;
    })
}

#[test]
fn high_s_chain_verifies() -> TestResult {
    let mut fixture = Fixture::valid();
    let low = fixture.build()?;
    fixture.leaf.high_s = true;
    fixture.intermediate.high_s = true;
    let high = fixture.build()?;
    assert_ne!(low.leaf_issued.signature, high.leaf_issued.signature);
    assert_ne!(
        low.intermediate_issued.signature,
        high.intermediate_issued.signature
    );
    require_verified(&fixture.run_all()?, "high-s chain")
}

#[test]
fn category_5_in_list_passes() -> TestResult {
    passes(|f| {
        f.policy.accepted_validation_categories = vec![5];
        f.extensions = Some(extensions_with_category(&5u32.to_le_bytes()));
    })
}

#[test]
fn category_absent_on_ios_with_flag_clear_passes() -> TestResult {
    passes(|f| f.extensions = None)
}

#[test]
fn bundle_version_in_list_passes() -> TestResult {
    passes(|f| {
        accept_bundle_versions(f, &["0.9", "1.0"]);
        f.extensions = Some(bundle_and_category(cbor_text("1.0")));
    })
}

#[test]
fn mac_attestation_verifies() -> TestResult {
    let run = Fixture::valid_mac().run_all()?;
    require_verified(&run, "macOS fixture")?;
    assert!(run.ran.contains(&AppAttestCheck::AclBlob));
    Ok(())
}

#[test]
fn verified_carries_platform_entry_credential_and_minted_at() -> TestResult {
    let fixture = Fixture::valid();
    let built = fixture.build()?;
    let verified = fixture
        .run_all()?
        .result
        .map_err(|stop| format!("expected Verified, got {stop:?}"))?;
    assert_eq!(verified.platform(), DeviceAttestationPlatform::AppAttest);
    assert_eq!(verified.entry_id(), "entry-1");
    assert_eq!(
        verified.credential(),
        &<[u8; 32]>::from(Sha256::digest(built.leaf_point))
    );
    assert_eq!(verified.minted_at(), T0);
    Ok(())
}

// ── Platform path (SCP-385 criteria 1 and 4, B3) ────────────────────────────

fn path_of(mutate: fn(&mut Fixture)) -> BoxResult<Option<ApplePlatform>> {
    let mut fixture = Fixture::valid();
    mutate(&mut fixture);
    let built = fixture.build()?;
    Ok(choose_platform_path(&x509::parse_tbs(
        x509::split_certificate(&built.leaf)?.tbs,
    )?))
}

#[test]
fn choose_platform_path_on_test_ca_leaves() -> TestResult {
    assert_eq!(
        path_of(|f| f.platform = Some(platform_extension(b"macosx")))?,
        Some(ApplePlatform::MacOs)
    );
    assert_eq!(
        path_of(|f| f.platform = Some(platform_extension(b"iphoneos")))?,
        Some(ApplePlatform::Ios)
    );
    assert_eq!(path_of(|f| f.platform = None)?, Some(ApplePlatform::Ios));
    assert_eq!(
        path_of(|f| f.acl_blob = Some(acl_blob_extension(&MACOS_ACL_BLOB)))?,
        Some(ApplePlatform::MacOs)
    );
    assert_eq!(
        path_of(|f| f.platform = Some(platform_extension(b"watchos")))?,
        None
    );
    // An 8.7 without [1026], as iOS 14 through 17 write it.
    assert_eq!(
        path_of(|f| f.platform = Some(seq(&[&tlv(&[0xbf, 0x8a, 0x78], &octets(b"17.6.1"))])))?,
        Some(ApplePlatform::Ios)
    );
    Ok(())
}

#[test]
fn ios_path_never_runs_acl_blob_check() -> TestResult {
    for platform in [Some(platform_extension(b"iphoneos")), None] {
        let mut fixture = Fixture::valid();
        fixture.platform = platform;
        // No 8.6: the aclBlob comparison would fail if it ran.
        assert!(fixture.acl_blob.is_none());
        let run = fixture.run_all()?;
        require_verified(&run, "iOS leaf")?;
        assert!(
            !run.ran.contains(&AppAttestCheck::AclBlob),
            "ran {:?}",
            run.ran
        );
        assert!(run.ran.contains(&AppAttestCheck::PlatformPath));
    }
    Ok(())
}

#[test]
fn mac_attestation_against_ios_label_runs_acl_blob_before_app_id() -> TestResult {
    let mut fixture = Fixture::valid_mac();
    fixture.policy = policy_for(ApplePlatform::Ios);
    let run = fixture.run_all()?;
    assert_eq!(run.result, Err(Stop::Reject(R::PlatformMismatch)));
    let acl = run.ran.iter().position(|id| *id == AppAttestCheck::AclBlob);
    let app = run.ran.iter().position(|id| *id == AppAttestCheck::AppId);
    assert!(acl.is_some() && acl < app, "ran {:?}", run.ran);
    // A Mac leaf with a wrong aclBlob under an Ios label stops at the aclBlob.
    fixture.acl_blob = Some(acl_blob_extension(&[0u8; 66]));
    assert_eq!(
        fixture.run_all()?.result,
        Err(Stop::Reject(R::AclBlobMismatch))
    );
    Ok(())
}

#[test]
fn same_app_id_both_platforms_selects_path() -> TestResult {
    let both = |fixture: &mut Fixture| {
        fixture.policy.accepted_app_ids = vec![
            AcceptedAppId {
                app_id: crate::trust::device_attestation::test_ca::APP_ID.to_owned(),
                platform: ApplePlatform::Ios,
                accepted_bundle_versions: vec!["9.9".to_owned()],
            },
            AcceptedAppId {
                app_id: crate::trust::device_attestation::test_ca::APP_ID.to_owned(),
                platform: ApplePlatform::MacOs,
                accepted_bundle_versions: Vec::new(),
            },
        ];
    };
    // The iOS leaf selects the Ios element, whose version list it misses.
    let mut ios = Fixture::valid();
    both(&mut ios);
    assert_eq!(
        ios.run_all()?.result,
        Err(Stop::Reject(R::BundleVersionNotAccepted))
    );
    // The Mac leaf selects the MacOs element, whose list is empty.
    let mut mac_fixture = Fixture::valid_mac();
    both(&mut mac_fixture);
    require_verified(&mac_fixture.run_all()?, "Mac leaf, both elements")
}

// ── The pinned anchor ───────────────────────────────────────────────────────

/// §25.35 Vector 88: SHA-256 of Apple's App Attestation Root CA DER.
const APPLE_ROOT_SHA256_HEX: &str =
    "1cb9823ba28ba6ad2d33a006941de2ae4f513ef1d4e831b9f7e0fa7b6242c932";

#[test]
fn pinned_root_fingerprint() -> TestResult {
    let pinned = APPLE_APP_ATTESTATION_ROOT.der();
    assert_eq!(hex::encode(Sha256::digest(pinned)), APPLE_ROOT_SHA256_HEX);
    // The pinned root is a P-384 certificate the chain parser reads.
    let root = x509::parse_tbs(x509::split_certificate(pinned)?.tbs)?;
    assert!(matches!(root.key, x509::SubjectKey::P384(_)));
    Ok(())
}

#[test]
fn macos_acl_blob_is_the_spec_base64() -> TestResult {
    use base64::Engine as _;
    let spec = base64::engine::general_purpose::STANDARD.decode(
        "MEAMAjExMDowCQwCb2uhAwEB/zAJDAJvYaEDAQH/MAsMBG9kZWyhAwEB/zAVDARvc2duoAYMBHJzZWMwBaYDAgEB",
    )?;
    assert_eq!(spec.as_slice(), MACOS_ACL_BLOB.as_slice());
    Ok(())
}

#[test]
fn test_ca_attestation_refused_by_pinned_root_reader() -> TestResult {
    let fixture = Fixture::valid();
    let built = fixture.build()?;
    let read = AppAttestRead {
        attestation_object: &built.object,
        client_data: ClientData::from_test_bytes(&fixture.binding_digest),
        policy: fixture.policy.validated()?,
        now_secs: fixture.now_secs,
        entry_id: "entry-1",
    };
    assert!(read_with_root(&AppAttestRoot::from_test_der(&built.root), &read).is_ok());
    assert_eq!(read_app_attest(&read), Err(R::CertificateChainInvalid));
    Ok(())
}

/// The production path: `D` from [`device_attestation_binding_digest`],
/// passed as a [`BindingDigest`], is the client data check 5 hashes.
#[test]
fn binding_digest_is_the_client_data() -> TestResult {
    let mut fixture = Fixture::valid();
    let identifier = Identifier::from_bytes(Sha256::digest(b"identifier").into());
    let digest: BindingDigest = device_attestation_binding_digest(
        &identifier,
        "ctx-1",
        &fixture.policy.device_attestation_challenge,
    )?;
    fixture.binding_digest = *digest.as_bytes();
    let built = fixture.build()?;
    let read = AppAttestRead {
        attestation_object: &built.object,
        client_data: ClientData::from(&digest),
        policy: fixture.policy.validated()?,
        now_secs: fixture.now_secs,
        entry_id: "entry-1",
    };
    let root = AppAttestRoot::from_test_der(&built.root);
    assert!(read_with_root(&root, &read).is_ok());
    // The same object under the digest of another context fails check 5.
    let other = device_attestation_binding_digest(
        &identifier,
        "ctx-2",
        &fixture.policy.device_attestation_challenge,
    )?;
    let read = AppAttestRead {
        client_data: ClientData::from(&other),
        ..read
    };
    assert_eq!(read_with_root(&root, &read), Err(R::NonceMismatch));
    Ok(())
}

// ── Recorded Apple samples ──────────────────────────────────────────────────

/// The client data an upstream test passed to Apple with a sample
/// (`samples/SOURCES.md`).
#[derive(Debug, Clone, Copy)]
enum SampleClientData {
    /// A `clientDataHash` the upstream test records in base64.
    Base64(&'static str),
    /// SHA-256 of a challenge, as the upstream test hashes it.
    Sha256Of(&'static [u8]),
    /// Client data the upstream test passes unhashed.
    Raw(&'static [u8]),
}

impl SampleClientData {
    fn bytes(self) -> BoxResult<Vec<u8>> {
        use base64::Engine as _;
        Ok(match self {
            Self::Base64(text) => base64::engine::general_purpose::STANDARD.decode(text)?,
            Self::Sha256Of(challenge) => Sha256::digest(challenge).to_vec(),
            Self::Raw(bytes) => bytes.to_vec(),
        })
    }
}

/// Each sample's name, object, App ID, client data, and the outcome of
/// checks 1 through 12 against the pinned root: the two development objects
/// stop at check 10, and the production object verifies.
/// A sample's name, object, App ID, client data and expected outcome.
type Sample = (
    &'static str,
    &'static [u8],
    &'static str,
    SampleClientData,
    Option<R>,
);

const SAMPLES: [Sample; 3] = [
    (
        "ios-14.4",
        include_bytes!("samples/ios-14.4.cbor"),
        "6MURL8TA57.de.vincent-haupert.apple-appattest-poc",
        SampleClientData::Base64("i+ZcylFa0JfJU5Z9GNY12G3XihQu09B3UmvtEca+xns="),
        Some(R::DevelopmentEnvironment),
    ),
    (
        "go-dev",
        include_bytes!("samples/go-dev.cbor"),
        "NFVU6DQWLM.com.turtlecrypt.appattestfun",
        SampleClientData::Sha256Of(b"server_challenge"),
        Some(R::DevelopmentEnvironment),
    ),
    (
        "go-prod",
        include_bytes!("samples/go-prod.cbor"),
        "0352187391.com.apple.example_app_attest",
        SampleClientData::Raw(b"test_server_challenge"),
        None,
    ),
];

fn sample_leaf(object: &[u8]) -> BoxResult<x509::Tbs> {
    let parts = lenient_object(object).ok_or("sample object did not decode")?;
    Ok(x509::parse_tbs(x509::split_certificate(&parts.leaf)?.tbs)?)
}

/// A policy accepting `app_id` on iOS with the longest maximum age.
fn sample_policy(app_id: &str) -> crate::trust::sybil::ContextSybilPolicy {
    let mut policy = policy_for(ApplePlatform::Ios);
    policy.device_attestation_max_age_secs =
        crate::trust::sybil::MAX_DEVICE_ATTESTATION_MAX_AGE_SECS;
    if let Some(accepted) = policy.accepted_app_ids.first_mut() {
        accepted.app_id = app_id.to_owned();
    }
    policy
}

/// Checks 1 through 12 on Apple's bytes against the pinned root, with each
/// sample's own App ID and client data, a minute after the leaf's
/// `notBefore` and a day after its `notAfter`. Every check, the nonce over
/// `authData ‖ clientData` and the key ID over the 65-byte point among them,
/// runs on data Apple produced, so a formula the reader and the test CA share
/// cannot pass here unless Apple uses it too.
#[test]
fn recorded_samples_run_every_check() -> TestResult {
    for (name, object, app_id, client_data, expected) in SAMPLES {
        let policy = sample_policy(app_id);
        let client_data = client_data.bytes()?;
        let leaf = sample_leaf(object)?;
        for now_secs in [leaf.not_before + 60, leaf.not_after + DAY] {
            assert!(
                now_secs
                    <= policy
                        .validated()?
                        .device_attestation_expiry(leaf.not_before),
                "{name}: the read is inside the maximum age"
            );
            let read = AppAttestRead {
                attestation_object: object,
                client_data: ClientData::from_test_bytes(&client_data),
                policy: policy.validated()?,
                now_secs,
                entry_id: "entry-1",
            };
            let recorded = run(&APPLE_APP_ATTESTATION_ROOT, &read, &APP_ATTEST_CHECKS);
            if let Some(cause) = expected {
                assert_eq!(recorded.result, Err(Stop::Reject(cause)), "{name}");
                assert_eq!(recorded.ran.last(), Some(&AppAttestCheck::Aaguid), "{name}");
            } else {
                let verified = recorded
                    .result
                    .map_err(|stop| format!("{name}: expected Verified, got {stop:?}"))?;
                assert_eq!(verified.minted_at(), leaf.not_before, "{name}");
                assert_eq!(recorded.ran.len(), 12, "{name}: every iOS check ran");
            }
            assert_eq!(
                read_app_attest(&read).err(),
                expected,
                "{name}: the pinned-root reader agrees"
            );
        }
        // Other client data breaks the nonce.
        let other = [0x5a; 32];
        let read = AppAttestRead {
            attestation_object: object,
            client_data: ClientData::from_test_bytes(&other),
            policy: policy.validated()?,
            now_secs: leaf.not_before + 60,
            entry_id: "entry-1",
        };
        assert_eq!(read_app_attest(&read), Err(R::NonceMismatch), "{name}");
    }
    Ok(())
}

#[test]
fn recorded_sample_leaves_take_the_ios_path() -> TestResult {
    for (name, object, ..) in SAMPLES {
        assert_eq!(
            choose_platform_path(&sample_leaf(object)?),
            Some(ApplePlatform::Ios),
            "{name}"
        );
    }
    Ok(())
}

#[test]
fn vendored_samples_pass_encoding_checks() -> TestResult {
    let policy = policy_for(ApplePlatform::Ios);
    let encoding_checks: Vec<(AppAttestCheck, CheckFn)> = APP_ATTEST_CHECKS
        .iter()
        .filter(|(id, _)| {
            matches!(
                id,
                AppAttestCheck::ObjectEncoding | AppAttestCheck::AuthData
            )
        })
        .copied()
        .collect();
    for (name, object, ..) in SAMPLES {
        let canonical = canonicalize_app_attest_object(object)?;
        assert_eq!(
            canonicalize_app_attest_object(&canonical)?,
            canonical,
            "{name}: idempotent"
        );
        for input in [object, canonical.as_slice()] {
            let read = AppAttestRead {
                attestation_object: input,
                client_data: ClientData::from_test_bytes(&[0x5a; 32]),
                policy: policy.validated()?,
                now_secs: T0,
                entry_id: "entry-1",
            };
            let recorded = run(&APPLE_APP_ATTESTATION_ROOT, &read, &encoding_checks);
            assert_eq!(
                recorded.ran,
                [AppAttestCheck::ObjectEncoding, AppAttestCheck::AuthData],
                "{name}: {:?}",
                recorded.result
            );
            assert!(recorded.result.is_ok(), "{name}: {:?}", recorded.result);
        }
    }
    Ok(())
}

// ── The owner's re-encoding ─────────────────────────────────────────────────

#[test]
fn canonicalize_drops_receipt_and_unknown_keys() -> TestResult {
    let mut fixture = Fixture::valid();
    let expected = fixture.build()?.object;
    fixture.object_hook = Some(byte_string_receipt);
    assert_eq!(
        canonicalize_app_attest_object(&fixture.build()?.object)?,
        expected
    );
    fixture.object_hook = Some(extra_top_level_key);
    assert_eq!(
        canonicalize_app_attest_object(&fixture.build()?.object)?,
        expected
    );
    // Out-of-order and long-head inputs come out canonical.
    fixture.object_hook = Some(top_level_out_of_order);
    assert_eq!(
        canonicalize_app_attest_object(&fixture.build()?.object)?,
        expected
    );
    fixture.object_hook = Some(long_x5c_byte_string_head);
    assert_eq!(
        canonicalize_app_attest_object(&fixture.build()?.object)?,
        expected
    );
    Ok(())
}

#[test]
fn canonicalize_refuses_malformed_objects() -> TestResult {
    let mut fixture = Fixture::valid();
    let valid = fixture.build()?.object;
    let mut trailing = valid.clone();
    trailing.push(0x00);
    assert_eq!(
        canonicalize_app_attest_object(&trailing),
        Err(AppAttestObjectError::NotWellFormed)
    );
    assert_eq!(
        canonicalize_app_attest_object(valid.get(..valid.len() - 1).unwrap_or_default()),
        Err(AppAttestObjectError::NotWellFormed)
    );
    let refused: [fn(&Built) -> Vec<u8>; 3] =
        [x5c_one_element, tagged_x5c_element, repeated_x5c_key];
    for hook in refused {
        fixture.object_hook = Some(hook);
        assert_eq!(
            canonicalize_app_attest_object(&fixture.build()?.object),
            Err(AppAttestObjectError::UnexpectedShape)
        );
    }
    // A tagged receipt is dropped with the receipt.
    fixture.object_hook = Some(tagged_receipt);
    assert_eq!(
        canonicalize_app_attest_object(&fixture.build()?.object)?,
        valid
    );
    let wrong_fmt = cbor_map(&[
        (cbor_text("fmt"), cbor_text("packed")),
        (
            cbor_text("attStmt"),
            cbor_map(&[(
                cbor_text("x5c"),
                cbor_array(&[cbor_bytes(b"a"), cbor_bytes(b"b")]),
            )]),
        ),
        (cbor_text("authData"), cbor_bytes(b"x")),
    ]);
    assert_eq!(
        canonicalize_app_attest_object(&wrong_fmt),
        Err(AppAttestObjectError::UnexpectedShape)
    );
    Ok(())
}
