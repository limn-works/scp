//! `KeyEventSigner`'s futures are `Send` off wasm32 (§9.7.4.2 R10), a
//! `SigningChange` hands its signer the change's whole signed preimage, and
//! a custody probe's message and signatures (§9.7.4.1 item 5, step d; §9.5).

use std::future::{Future, ready};
use std::pin::pin;
use std::task::{Context, Poll, Waker};

use scp_crypto::SignatureContext;
use scp_crypto::composite::CompositeError;
use scp_crypto::key_id::{SigningAlgorithm, SigningPublicKey};
use scp_crypto::seed::RecoverySeed;
use scp_kel::{
    CUSTODY_PROBE_MESSAGE_LEN, CustodyProbe, IndexedSignature, IndexedSignatureError,
    KeyEventSignError, KeyEventSigner, MaybeSend, ProbeSignature, SigningChange, key_event_context,
    verify_indexed,
};
use zeroize::Zeroizing;

use crate::chain_support::{Error, Key, f1, sha256, signed_of};
use crate::fixtures::TestResult;

/// The probe nonce `00 01 … 1f`.
const COUNTING_NONCE: [u8; 32] = [
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
];

/// A signer holding one harness key, which signs each message it is handed
/// under the context it is handed. Its key refuses a context it cannot sign
/// under, and the signer reports that refusal as `WrongKeyType`.
struct HeldKeySigner {
    key: Key,
}

impl KeyEventSigner for HeldKeySigner {
    type Member = ();

    fn sign_change(
        &self,
        (): &(),
        change: &SigningChange,
        context: SignatureContext,
    ) -> impl Future<Output = Result<IndexedSignature, KeyEventSignError>> + MaybeSend {
        ready(
            self.key
                .sign_under(change.signed_preimage(), context)
                .map_err(|_| KeyEventSignError::WrongKeyType),
        )
    }

    fn sign_probe(
        &self,
        (): &(),
        probe: &CustodyProbe,
    ) -> impl Future<Output = Result<ProbeSignature, KeyEventSignError>> + MaybeSend {
        let context = CustodyProbe::context(self.key.algorithm());
        ready(match self.key.sign_under(&probe.message(), context) {
            Ok(IndexedSignature::Composite(signature)) => Ok(ProbeSignature::composite(signature)),
            Ok(IndexedSignature::SlhDsa(_)) => Err(KeyEventSignError::Unsupported(
                "the test signer signs probes with composite keys only",
            )),
            Err(_) => Err(KeyEventSignError::WrongKeyType),
        })
    }
}

// `MaybeSend` is `Send` on every target but wasm32, which runs on one
// thread, so the `Send` proof below holds natively only.
#[cfg(not(target_arch = "wasm32"))]
const fn assert_send<T: Send>(_: &T) {}

/// Compiles only when every `KeyEventSigner`'s futures are `Send`, whatever
/// the implementor: the bound comes from the trait, not from
/// `HeldKeySigner`.
#[cfg(not(target_arch = "wasm32"))]
fn futures_are_send<S: KeyEventSigner>(
    signer: &S,
    member: &S::Member,
    change: &SigningChange,
    probe: &CustodyProbe,
) {
    assert_send(&signer.sign_change(member, change, SignatureContext::Root));
    assert_send(&signer.sign_probe(member, probe));
}

/// F1's inception, as the `SigningChange` its root member signs, and its
/// signed preimage.
fn f1_change() -> Result<(SigningChange, Vec<u8>), Error> {
    let fixture = f1()?;
    let signed = signed_of(fixture.base.units.first().ok_or("no inception unit")?)?.to_vec();
    let change = SigningChange::inception(&signed)
        .map_err(|refusal| format!("F1's inception refused: {refusal:?}"))?;
    Ok((change, signed))
}

fn ready_value<F: Future>(future: F) -> Option<F::Output> {
    let mut future = pin!(future);
    match future
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
    {
        Poll::Ready(value) => Some(value),
        Poll::Pending => None,
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn futures_are_send_natively() -> TestResult {
    let signer = HeldKeySigner {
        key: Key::composite("signer-send")?,
    };
    let (change, _) = f1_change()?;
    futures_are_send(&signer, &(), &change, &CustodyProbe::fresh()?);
    Ok(())
}

/// The signer receives the change's whole signed preimage, separator
/// included, and a composite key's signature over it under `Root` verifies
/// as a key-event signature (§9.7.4.2 R13). The same key under `Recovery`
/// signs nothing.
#[test]
fn signing_change_hands_the_signer_the_signed_preimage() -> TestResult {
    let (change, preimage) = f1_change()?;
    assert_eq!(change.signed_preimage(), preimage.as_slice());
    assert!(preimage.starts_with(b"SCP-KEL-EVENT-V1:"));

    // F1's root member, whose seed is SHA-256("f1-root").
    let signer = HeldKeySigner {
        key: Key::composite("f1-root")?,
    };
    let algorithm = signer.key.algorithm();
    let signature = ready_value(signer.sign_change(&(), &change, key_event_context(algorithm)))
        .ok_or("future pending")??;
    verify_indexed(&signer.key.public, &preimage, algorithm, &signature)?;

    let refused = ready_value(signer.sign_change(&(), &change, SignatureContext::Recovery))
        .ok_or("future pending")?;
    assert_eq!(refused, Err(KeyEventSignError::WrongKeyType));
    Ok(())
}

/// The probe message is `"SCP-CUSTODY-PROBE-V1:"` followed by the 32-byte
/// nonce, 53 bytes.
#[test]
fn custody_probe_message_is_the_separator_then_the_nonce() {
    let expected = [b"SCP-CUSTODY-PROBE-V1:".as_slice(), &COUNTING_NONCE].concat();
    assert_eq!(expected.len(), 53);
    assert_eq!(CUSTODY_PROBE_MESSAGE_LEN, 53);
    assert_eq!(
        CustodyProbe::new(COUNTING_NONCE).message().as_slice(),
        expected.as_slice()
    );
}

/// A composite key's probe signature, which the signer makes under the
/// context `CustodyProbe::context` names, `Root`, verifies against that key.
#[test]
fn a_composite_probe_signature_under_root_verifies() -> TestResult {
    let probe = CustodyProbe::new(COUNTING_NONCE);
    let signer = HeldKeySigner {
        key: Key::composite("signer-probe-root")?,
    };
    assert_eq!(
        CustodyProbe::context(signer.key.algorithm()),
        SignatureContext::Root
    );
    let signature = ready_value(signer.sign_probe(&(), &probe)).ok_or("future pending")??;
    assert_eq!(
        signature.algorithm(),
        SigningAlgorithm::MlDsa87EcdsaP384Sha512
    );
    signature.verify(&probe, &signer.key.public)?;
    Ok(())
}

/// A composite signature over the probe message under the `#active` key's
/// context does not verify as a probe signature.
#[test]
fn a_composite_probe_signature_under_another_context_does_not_verify() -> TestResult {
    let probe = CustodyProbe::new(COUNTING_NONCE);
    let key = Key::composite("signer-probe-root")?;
    let IndexedSignature::Composite(field) =
        key.sign_under(&probe.message(), SignatureContext::Active)?
    else {
        return Err("a composite key made an SLH-DSA signature".into());
    };
    assert_eq!(
        ProbeSignature::composite(field).verify(&probe, &key.public),
        Err(IndexedSignatureError::Composite(
            CompositeError::MlDsaRejected
        ))
    );
    Ok(())
}

/// An SLH-DSA key's signature over the probe message under `Recovery`
/// verifies against that key.
#[test]
fn an_slh_dsa_probe_signature_under_recovery_verifies() -> TestResult {
    let probe = CustodyProbe::new(COUNTING_NONCE);
    let seed = RecoverySeed::from_bytes(&Zeroizing::new(sha256(&[b"signer-probe-recovery"])))?;
    let signing = seed.signing_key();
    let key = SigningPublicKey::SlhDsaSha2_192s(signing.public_key());
    let context = CustodyProbe::context(key.algorithm());
    assert_eq!(context, SignatureContext::Recovery);
    let signature = ProbeSignature::slh_dsa(&signing.sign(&probe.message(), context)?);
    assert_eq!(signature.algorithm(), SigningAlgorithm::SlhDsaSha2_192s);
    signature.verify(&probe, &key)?;
    Ok(())
}
