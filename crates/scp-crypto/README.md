# scp-crypto

The low-level **cryptographic anchor** for SCP (Shared Context Protocol):
strict Ed25519 signature verification (`verify_ed25519_signature`), the P-256
primitives that standards outside SCP fix (`p256`: the ES256 push provider
tokens, Web Push ECDH, and the pseudonym's seed-to-point step; no SCP identity
signs with P-256), the P-384 primitives, the composite signature
`id-MLDSA87-ECDSA-P384-SHA512` of RFC 10073 (`composite`, §9.5), the
MLKEM1024-P384 KEM of draft-ietf-hpke-pq-05 (`mlkem1024p384`, §9.5), the
recovery-key signature SLH-DSA-SHA2-192s of FIPS 205 (`slh_dsa`, §9.5), the
typed context string every signing function takes (`signature_context`), the
seeds identity keys derive from (`seed`), the `key_id` that names a signing key
(`key_id`), the 4,732-byte signature field (`signature_field`), the
software-custody pseudonym derivation (§9.10.4), the typed custody failure, and
the composite `ScpSigner` trait.

This is a wasm-safe capability leaf. It depends on no other SCP crate, and its
external dependencies are `RustCrypto` crates (`ml-dsa` and `slh-dsa` among them),
`ed25519-dalek`, and `libcrux-ml-kem` and `libcrux-sha3` in their portable
code, all of which compile to `wasm32-unknown-unknown` for the in-browser SCP
client (ADR-057). Ed25519
verification paths across the workspace delegate to `verify_ed25519_signature`
rather than re-inlining `VerifyingKey::from_bytes` + `Signature::from_bytes` +
`verify_strict`.

Verification uses `verify_strict` (cofactorless, rejects small-order points) —
the strongest mode ed25519-dalek provides.

Part of the `scp-clock` / `scp-crypto` / `scp-did` split that dissolved the old
`scp-primitives` junk-drawer crate (ADR-057 Amendment, 2026-06-30).
