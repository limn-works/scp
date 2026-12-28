# SCP's copy of `openmls_traits`

This directory is `openmls_traits` 0.6.0 from the `traits/` directory of <https://github.com/openmls/openmls> at commit `be248d4b1306d87a641ce24ed0ffcab2b27967f6`, the commit the root `Cargo.toml` pins for `openmls`. The root `Cargo.toml` patches both the crates.io and the git source of `openmls_traits` to this path, so every crate in the graph, `openmls` included, compiles this copy.

SCP copies the crate because OpenMLS lists its suites, signature schemes and HPKE KEMs as closed enums here, and SCP's MLS suite `SCP_256_MLKEM1024P384_AES256GCM_SHA384_MLDSA87P384` (`0xF014`, ADR-073 decision 10; `09-security-model.md` §9.5) needs one added row in each. The copy changes no behaviour of `openmls_traits` beyond those rows and what they force. No `openmls` source is changed.

## Upstream checksums

SHA-256 of the upstream files this copy changes:

| File | Upstream SHA-256 | Copy SHA-256 |
|------|------------------|--------------|
| `Cargo.toml` | `6309594dd440188db1624fee289f7232f0136aad91e8c5c94a1e26b88cb3c785` | `7eef43f2bc0e9555b6a42ad5896e3a60ec607d99943e7f9ccdbcb20a604762be` |
| `src/types.rs` | `343e5c1a0215e6f0299a40292049bf57254f4ba2a8f209af475e191ef76d5d38` | `ea644e3dd256441b94017dac72126fa4b9cd6a96c7bb5d621b26701b5ee66f4d` |

`LICENSE` is upstream's root `LICENSE` (SHA-256 `43e5e3c4b5cca67f9ea912f7e1929702a848aa765d3b3e14f25d3838a5a5565d`), which the crate's `license = "MIT"` names. Every other file is byte-identical to upstream.

## The whole difference

`Cargo.toml` writes out the four values upstream inherits from the OpenMLS workspace (`rust-version`, `serde`, `tls_codec`, `maybe-async`), because the copy sits outside that workspace, and adds a header comment.

`src/types.rs` adds the signature scheme `MLDSA87_ECDSA_P384` (`0xFE14`, RFC 8446 §4.2.3 private-use range) and its decoding, removes the `draft-ietf-mls-pq-ciphersuites` gate from the `MlKem1024P384` (`0x0051`) HPKE KEM, adds the suite `0xF014` with its decoding and algorithm row, and raises the count in upstream's decoding test by one.

```diff
--- upstream/traits/Cargo.toml
+++ vendor/openmls_traits/Cargo.toml
@@ -1,9 +1,20 @@
+# SCP's copy of openmls_traits 0.6.0 at openmls commit
+# be248d4b1306d87a641ce24ed0ffcab2b27967f6 (the commit the root Cargo.toml pins).
+# `src/types.rs` adds SCP's MLS suite
+# `SCP_256_MLKEM1024P384_AES256GCM_SHA384_MLDSA87P384` (`0xF014`), the TLS
+# signature scheme `MLDSA87_ECDSA_P384` (`0xFE14`) that suite signs with, and
+# lists the `MlKem1024P384` HPKE KEM (`0x0051`) without the draft feature
+# (ADR-073 decision 10; `09-security-model.md` §9.5). This file writes out the
+# four values upstream inherits from its workspace, and `LICENSE` is upstream's
+# root licence. `SCP-COPY.md` names the upstream checksums and holds the whole
+# difference. The root `[workspace]` excludes `vendor/`, so this crate inherits
+# nothing from SCP's workspace.
 [package]
 name = "openmls_traits"
 version = "0.6.0"
 authors = ["OpenMLS Authors"]
 edition = "2021"
-rust-version.workspace = true
+rust-version = "1.94.0"
 description = "Traits used by OpenMLS"
 license = "MIT"
 documentation = "https://docs.rs/openmls_traits"
@@ -25,6 +36,6 @@
 targeted-messages-draft = []
 
 [dependencies]
-serde = { workspace = true, features = ["derive"] }
-tls_codec = { workspace = true }
-maybe-async = { workspace = true }
+serde = { version = "^1.0", features = ["derive"] }
+tls_codec = { version = "0.5", features = ["derive", "serde", "mls"] }
+maybe-async = "0.2.11"
```

```diff
--- upstream/traits/src/types.rs
+++ vendor/openmls_traits/src/types.rs
@@ -112,6 +112,9 @@
     /// ML-DSA87
     #[cfg(feature = "draft-ietf-mls-pq-ciphersuites")]
     MLDSA87 = 0x0906,
+    /// SCP: the composite `id-MLDSA87-ECDSA-P384-SHA512` of RFC 10073, in the
+    /// RFC 8446 §4.2.3 private-use range.
+    MLDSA87_ECDSA_P384 = 0xFE14,
 }
 
 impl TryFrom<u16> for SignatureScheme {
@@ -124,6 +127,7 @@
             0x0603 => Ok(SignatureScheme::ECDSA_SECP521R1_SHA512),
             0x0807 => Ok(SignatureScheme::ED25519),
             0x0808 => Ok(SignatureScheme::ED448),
+            0xFE14 => Ok(SignatureScheme::MLDSA87_ECDSA_P384),
             #[cfg(feature = "draft-ietf-mls-pq-ciphersuites")]
             0x0904 => Ok(SignatureScheme::MLDSA44),
             #[cfg(feature = "draft-ietf-mls-pq-ciphersuites")]
@@ -222,7 +226,6 @@
     ///
     /// [draft-ietf-hpke-pq]: https://datatracker.ietf.org/doc/html/draft-ietf-hpke-pq
     /// [draft-irtf-cfrg-concrete-hybrid-kems]: https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-concrete-hybrid-kems
-    #[cfg(feature = "draft-ietf-mls-pq-ciphersuites")]
     MlKem1024P384 = 0x0051,
 
     /// XWing combiner for ML-KEM and X25519
@@ -571,6 +574,10 @@
     /// [draft-ietf-mls-pq-ciphersuites]: https://datatracker.ietf.org/doc/draft-ietf-mls-pq-ciphersuites
     #[cfg(feature = "draft-ietf-mls-pq-ciphersuites")]
     MLS_256_MLKEM1024_AES256GCM_SHA384_MLDSA87 = 0x0907,
+
+    /// SCP: ML-KEM1024 + P-384 | AES-GCM256 | SHA2-384 | composite ML-DSA87 + EcDSA P384,
+    /// in the RFC 9420 §17.1 private-use range.
+    SCP_256_MLKEM1024P384_AES256GCM_SHA384_MLDSA87P384 = 0xF014,
 }
 
 impl core::fmt::Display for Ciphersuite {
@@ -606,6 +613,7 @@
             0x0005 => Ok(Ciphersuite::MLS_256_DHKEMP521_AES256GCM_SHA512_P521),
             0x0006 => Ok(Ciphersuite::MLS_256_DHKEMX448_CHACHA20POLY1305_SHA512_Ed448),
             0x0007 => Ok(Ciphersuite::MLS_256_DHKEMP384_AES256GCM_SHA384_P384),
+            0xF014 => Ok(Ciphersuite::SCP_256_MLKEM1024P384_AES256GCM_SHA384_MLDSA87P384),
             _ => Self::pq_from_u16(v).ok_or_else(|| {
                 Self::Error::DecodingError(format!("{v} is not a valid ciphersuite value"))
             }),
@@ -683,6 +691,7 @@
             Self::MLS_256_DHKEMP521_AES256GCM_SHA512_P521             => (DhKemP521,  HkdfSha512, Aes256Gcm,        Sha2_512, ECDSA_SECP521R1_SHA512),
             Self::MLS_256_DHKEMX448_CHACHA20POLY1305_SHA512_Ed448     => (DhKem448,   HkdfSha512, ChaCha20Poly1305, Sha2_512, ED448),
             Self::MLS_256_DHKEMP384_AES256GCM_SHA384_P384             => (DhKemP384,  HkdfSha384, Aes256Gcm,        Sha2_384, ECDSA_SECP384R1_SHA384),
+            Self::SCP_256_MLKEM1024P384_AES256GCM_SHA384_MLDSA87P384  => (MlKem1024P384, HkdfSha384, Aes256Gcm,     Sha2_384, MLDSA87_ECDSA_P384),
             #[cfg(feature = "draft-ietf-mls-pq-ciphersuites")]
             pq => pq.pq_algorithms(),
         }
@@ -723,7 +732,8 @@
             | Self::MLS_256_DHKEMX448_AES256GCM_SHA512_Ed448
             | Self::MLS_256_DHKEMP521_AES256GCM_SHA512_P521
             | Self::MLS_256_DHKEMX448_CHACHA20POLY1305_SHA512_Ed448
-            | Self::MLS_256_DHKEMP384_AES256GCM_SHA384_P384 => self.algorithms(),
+            | Self::MLS_256_DHKEMP384_AES256GCM_SHA384_P384
+            | Self::SCP_256_MLKEM1024P384_AES256GCM_SHA384_MLDSA87P384 => self.algorithms(),
         }
     }
 
@@ -847,9 +857,9 @@
 
         // Update when adding a ciphersuite.
         let expected = if cfg!(feature = "draft-ietf-mls-pq-ciphersuites") {
-            20
+            21
         } else {
-            7
+            8
         };
         assert_eq!(decoded, expected);
     }
```
