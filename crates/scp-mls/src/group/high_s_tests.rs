//! A Commit, a `LeafNode` and a `KeyPackage` whose composite signature
//! carries its P-384 part in high-`s` form are each refused
//! (`09-security-model.md` §9.5: the verifier accepts only `s` at most
//! n/2). A signer that signs low-`s` and then rewrites `s` to `n − s` for one
//! `SignContent` label makes each signature; the same signer with no label
//! rewritten is the control.

use openmls::prelude::tls_codec::Deserialize as _;
use openmls_traits::signatures::{Signer, SignerError};
use scp_clock::SystemClock;

use super::*;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

/// The empty governance leaf block every test Commit carries.
const EMPTY_BLOCK: crate::GovernanceLeafBlockInput<'static> =
    crate::GovernanceLeafBlockInput::empty("test-context");

/// The P-384 group order n, big-endian.
const P384_N: [u8; 48] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xc7, 0x63, 0x4d, 0x81, 0xf4, 0x37, 0x2d, 0xdf,
    0x58, 0x1a, 0x0d, 0xb2, 0x48, 0xb0, 0xa7, 0x7a, 0xec, 0xec, 0x19, 0x6a, 0xcc, 0xc5, 0x29, 0x73,
];

/// One minimal DER INTEGER of the big-endian unsigned `value`.
fn der_integer(value: &[u8]) -> Vec<u8> {
    let start = value
        .iter()
        .position(|b| *b != 0)
        .unwrap_or(value.len() - 1);
    let mut body = value[start..].to_vec();
    if body[0] & 0x80 != 0 {
        body.insert(0, 0);
    }
    let mut out = vec![0x02, u8::try_from(body.len()).unwrap_or(u8::MAX)];
    out.extend_from_slice(&body);
    out
}

/// `n − s` over 48-byte big-endian integers.
fn n_minus(s: &[u8]) -> [u8; 48] {
    let mut padded = [0u8; 48];
    padded[48 - s.len()..].copy_from_slice(s);
    let mut out = [0u8; 48];
    let mut borrow = 0i16;
    for i in (0..48).rev() {
        let mut d = i16::from(P384_N[i]) - i16::from(padded[i]) - borrow;
        borrow = 0;
        if d < 0 {
            d += 256;
            borrow = 1;
        }
        out[i] = u8::try_from(d).unwrap_or(0);
    }
    out
}

/// The composite signature with its P-384 `s` replaced by `n − s`.
fn high_s(signature: &[u8]) -> Vec<u8> {
    let split = scp_crypto::composite::MLDSA87_SIGNATURE_LEN;
    let der = &signature[split..];
    // SEQUENCE (0x30, len) ‖ INTEGER r ‖ INTEGER s, every length one byte.
    let r_len = usize::from(der[3]);
    let r = &der[4..4 + r_len];
    let s_at = 4 + r_len;
    let s = &der[s_at + 2..s_at + 2 + usize::from(der[s_at + 1])];
    let mut body = der_integer(r);
    body.extend(der_integer(&n_minus(s)));
    let mut out = signature[..split].to_vec();
    out.push(0x30);
    out.push(u8::try_from(body.len()).unwrap_or(u8::MAX));
    out.extend(body);
    out
}

/// A leaf signer that rewrites to high-`s` every signature whose
/// `SignContent` label is `label`, and no other.
struct HighS<'a> {
    inner: &'a LeafSigner,
    label: Option<&'static [u8]>,
}

impl Signer for HighS<'_> {
    fn sign(&self, payload: &[u8]) -> Result<Vec<u8>, SignerError> {
        let signature = self.inner.sign(payload)?;
        // `SignContent`: a one-byte varint length, then "MLS 1.0 " ‖ label.
        let labelled = self
            .label
            .is_some_and(|label| payload.get(1..).is_some_and(|rest| rest.starts_with(label)));
        Ok(if labelled {
            high_s(&signature)
        } else {
            signature
        })
    }

    fn signature_scheme(&self) -> SignatureScheme {
        self.inner.signature_scheme()
    }
}

fn credential(name: &str) -> TestResult<ScpCredential> {
    Ok(ScpCredential::new(
        format!("did:dht:z6Mk{name}"),
        None,
        scp_did::SigningKeyId::Active,
    )?)
}

/// A `KeyPackage` for bob whose signatures `label` rewrites.
fn key_package(label: Option<&'static [u8]>) -> TestResult<KeyPackageIn> {
    let provider = InMemoryMlsProvider::default();
    let signer = LeafSigner::generate()?;
    let cred = credential("bob")?;
    let credential_with_key = CredentialWithKey {
        credential: BasicCredential::new(cred.to_bytes()?).into(),
        signature_key: signer.to_public_vec().into(),
    };
    let wrapping = scp_crypto::p256::testing::uncompressed_point_for(&cred.did);
    let bundle = KeyPackage::builder()
        .leaf_node_capabilities(crate::capabilities::scp_leaf_capabilities())
        .leaf_node_extensions(Extensions::single(
            crate::wrapping_extension::make_wrapping_key_extension(&wrapping),
        )?)
        .key_package_lifetime(key_package_lifetime(&SystemClock))
        .build(
            SCP_CIPHERSUITE,
            &provider,
            &HighS {
                inner: &signer,
                label,
            },
            credential_with_key,
        )?;
    let bytes = bundle.key_package().tls_serialize_detached()?;
    Ok(KeyPackageIn::tls_deserialize_exact(&bytes)?)
}

fn alice() -> TestResult<ScpMlsGroup> {
    let cred = credential("alice")?;
    Ok(create_group(
        &cred,
        &scp_crypto::p256::testing::uncompressed_point_for(&cred.did),
        &SystemClock,
    )?)
}

#[test]
fn a_key_package_signed_high_s_is_refused() -> TestResult {
    assert!(
        add_member(
            &mut alice()?,
            key_package(None)?,
            &EMPTY_BLOCK,
            &SystemClock
        )
        .is_ok()
    );
    let high = key_package(Some(b"MLS 1.0 KeyPackageTBS"))?;
    assert!(add_member(&mut alice()?, high, &EMPTY_BLOCK, &SystemClock).is_err());
    Ok(())
}

#[test]
fn a_leaf_node_signed_high_s_is_refused() -> TestResult {
    let high = key_package(Some(b"MLS 1.0 LeafNodeTBS"))?;
    assert!(add_member(&mut alice()?, high, &EMPTY_BLOCK, &SystemClock).is_err());
    Ok(())
}

/// Alice adds bob, then commits an Add of carol under `label`; returns
/// whether bob accepts that Commit.
fn bob_accepts_commit(label: Option<&'static [u8]>) -> TestResult<bool> {
    let mut alice = alice()?;
    let bob_cred = credential("bob")?;
    let (bundle, signer, provider) = generate_key_package(
        &bob_cred,
        &scp_crypto::p256::testing::uncompressed_point_for(&bob_cred.did),
        &SystemClock,
    )?;
    let add = add_member(
        &mut alice,
        bundle.key_package().clone().into(),
        &EMPTY_BLOCK,
        &SystemClock,
    )?;
    let mut bob = join_group(&add.welcome, provider, signer, &SystemClock)?;
    let carol = key_package(None)?.validate(alice.provider.crypto(), ProtocolVersion::Mls10)?;
    let commit = {
        let inner = alice.signer.as_ref().ok_or("alice signer")?;
        let g = alice.group.as_mut().ok_or("alice group")?;
        let (commit, _, _) = g.add_members(&alice.provider, &HighS { inner, label }, &[carol])?;
        commit.tls_serialize_detached()?
    };
    let message = MlsMessageIn::tls_deserialize_exact(&commit)?.try_into_protocol_message()?;
    let g = bob.group.as_mut().ok_or("bob group")?;
    Ok(g.process_message(&bob.provider, message).is_ok())
}

#[test]
fn a_commit_signed_high_s_is_refused() -> TestResult {
    assert!(bob_accepts_commit(None)?);
    assert!(!bob_accepts_commit(Some(b"MLS 1.0 FramedContentTBS"))?);
    Ok(())
}
