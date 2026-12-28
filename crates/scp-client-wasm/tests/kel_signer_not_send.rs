//! On wasm32, `scp_kel::KeyEventSigner` admits a signer whose futures are not
//! `Send` (`09-security-model.md` §9.7.4.2 R10). The ADR-057 browser client
//! signs by awaiting a wasm-bindgen `JsFuture`, which is not `Send`, so a
//! `Send` bound on wasm32 would leave it no implementation.
//!
//! `RcSigner`'s future holds an `Rc`. The file compiles only when
//! `MaybeSend` puts no bound on wasm32. Off wasm32 the trait requires `Send`
//! futures and this impl cannot compile, so the file compiles for wasm32
//! alone; `wasm-pack test --node crates/scp-client-wasm` builds and runs it.
#![cfg(target_arch = "wasm32")]

use std::future::Future;
use std::pin::{Pin, pin};
use std::rc::Rc;
use std::task::{Context, Poll, Waker};

use scp_crypto::SignatureContext;
use scp_crypto::composite::CompositeSigningKey;
use scp_crypto::key_id::{SigningAlgorithm, SigningPublicKey};
use scp_crypto::seed::CompositeSeed;
use scp_crypto::signature_field::ScpSignature;
use scp_kel::{
    CustodyProbe, IndexedSignature, KeyEventSignError, KeyEventSigner, MaybeSend, ProbeSignature,
    SigningChange,
};
use wasm_bindgen_test::wasm_bindgen_test;
use zeroize::Zeroizing;

/// A signer whose futures hold an `Rc` of its composite key, as a signer
/// awaiting a `JsFuture` holds its `JsValue`s.
struct RcSigner(Rc<CompositeSigningKey>);

/// A future that is not `Send`, because it holds an `Rc`. It signs `message`
/// under `context` with the key it holds (§9.5) and wraps the signature
/// field with `wrap`.
struct RcFuture<T> {
    key: Rc<CompositeSigningKey>,
    message: Vec<u8>,
    context: SignatureContext,
    wrap: fn(ScpSignature) -> T,
}

impl<T> Future for RcFuture<T> {
    type Output = Result<T, KeyEventSignError>;

    fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Self::Output> {
        let signed = self
            .key
            .sign(&self.message, self.context)
            .ok()
            .and_then(|signature| ScpSignature::from_composite(&signature).ok())
            .map(self.wrap)
            .ok_or(KeyEventSignError::Unsupported(
                "the composite key did not sign",
            ));
        Poll::Ready(signed)
    }
}

impl KeyEventSigner for RcSigner {
    type Member = ();

    fn sign_change(
        &self,
        (): &(),
        change: &SigningChange,
        context: SignatureContext,
    ) -> impl Future<Output = Result<IndexedSignature, KeyEventSignError>> + MaybeSend {
        RcFuture {
            key: Rc::clone(&self.0),
            message: change.signed_preimage().to_vec(),
            context,
            wrap: IndexedSignature::Composite,
        }
    }

    fn sign_probe(
        &self,
        (): &(),
        probe: &CustodyProbe,
    ) -> impl Future<Output = Result<ProbeSignature, KeyEventSignError>> + MaybeSend {
        RcFuture {
            key: Rc::clone(&self.0),
            message: probe.message().to_vec(),
            context: CustodyProbe::context(SigningAlgorithm::MlDsa87EcdsaP384Sha512),
            wrap: ProbeSignature::composite,
        }
    }
}

#[wasm_bindgen_test]
fn a_signer_holding_an_rc_signs_a_probe_on_wasm32() -> Result<(), Box<dyn std::error::Error>> {
    let key = CompositeSeed::from_bytes(&Zeroizing::new([0x5a; 32]))?.signing_key()?;
    let public = SigningPublicKey::MlDsa87EcdsaP384Sha512(key.public_key());
    let signer = RcSigner(Rc::new(key));
    let probe = CustodyProbe::fresh()?;
    let mut future = pin!(signer.sign_probe(&(), &probe));
    let Poll::Ready(signed) = future
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
    else {
        return Err("the Rc-holding future did not resolve on its first poll".into());
    };
    let signed = signed?;
    assert_eq!(signed.algorithm(), SigningAlgorithm::MlDsa87EcdsaP384Sha512);
    signed.verify(&probe, &public)?;
    assert!(
        signed.verify(&CustodyProbe::fresh()?, &public).is_err(),
        "the probe signature verifies over its own probe alone"
    );
    Ok(())
}
