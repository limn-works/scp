# 25. Cryptographic Test Vectors

## 25.1 Purpose

This section carries known-answer test vectors for SCP's cryptographic constructions, and an independent implementer runs them before attempting interoperability testing. Each vector states its inputs, its useful intermediate values, and its output in lowercase hexadecimal, with every integer big-endian unless the vector says otherwise.

**The generator.** `scripts/gen-test-vectors-p256.py` produces every keyed byte this section prints, except the bytes of §25.21, §25.22 and §25.24, which come from the checked-in JSON fixtures those sections name, and those of Vectors 153, 154 and 157, which RFC 10073, draft-ietf-hpke-pq-05 and NIST's ACVP server publish. Run it from the repository root:

```bash
python3.12 scripts/gen-test-vectors-p256.py
```

The script uses nothing outside the Python standard library with one exception: it derives Vector 141's Argon2id key through the `cryptography` package, and without that package it exits with an error that names the package and prints no vector. A pure-Python Argon2id under the parameters of `17-persistence-and-storage.md` §17.8 took 45 seconds for one derivation when measured on 2026-12-25, and CI runs the generator on every pull request. The script self-gates before it prints a byte: it checks itself against `SHA-256("")`, the RFC 6979 Appendix A.2.5 P-256 nonce and signature, RFC 5869 Appendix A.1 for HKDF-SHA256, FIPS 197 Appendix C.1 and the zero-key GCM test case for AES-128-GCM, RFC 8291 Appendix A for WebPush message encryption, the 12-word and 24-word English cases of the Trezor BIP39 reference vectors (`https://github.com/trezor/python-mnemonic/blob/master/vectors.json`) for the BIP39 encoding of Vectors 141 and 143, RFC 10073's Vector 153 key for its ML-DSA-87 key generation and P-384 point multiplication, NIST's ACVP keyGen and sigVer cases of Vector 157 for its SLH-DSA-SHA2-192s key generation, signing and verification, and the Vector 35 `DataProvenance` hash, which the Rust KAT that §25.8 names computes independently through `rmp_serde`, and it computes every public key twice by two scalar multiplications sharing no arithmetic, and a third time through the `cryptography` package where that package imports. A mismatch raises before anything prints.

**Identifier strings in the fixtures.** Where a signed or hashed structure takes a fixture party's identifier as UTF-8 bytes, the vectors print it in the `scp:` text form that Vector 57 of §25.29 pins: `"scp:"` followed by the lowercase, unpadded RFC 4648 base32 of the 32-byte identifier, 56 characters in all, so each such field carries the length prefix `BE32(56)` or the MessagePack header `0xd9 0x38`. Each fixture party's 32-byte identifier is `SHA-256("SCP test vector identifier <role>")` over the ASCII label, with one role per party, following the precedent of §25.9. Each `<role>` is the label the vector gives that party, spelled exactly as the vector spells it. A fixture identifier is bound to no key: the vectors that carry one pin a preimage, not a binding between an identifier and the key that signs it. The rule covers the fixture parties only: Vector 52's signed export preimage carries the literal snapshot string `"creator_did":"<scp-identifier:creator>"`, which is not an identifier in the `scp:` form, and Vectors 41 through 57 are unchanged by it.

**Which vectors print the composite.** ADR-073, post-quantum cryptography and algorithm replacement, moved every SCP signature and HPKE seal off P-256. A vector whose construction the code now builds under §9.5's composite signature or MLKEM1024-P384 HPKE prints that form. Where a vector and the section it cites differ, the section holds. The story of `.docs/prds/post-quantum.json` that changes each construction replaces its vectors in the same change.

**What a signature covers.** Every SCP signature here is the composite signature `id-MLDSA87-ECDSA-P384-SHA512` of `09-security-model.md` §9.5 over the whole §9.5.1 preimage, never over its SHA-256: the canonical hash a vector prints is the structure's name, and the signed message is the preimage it hashes. Each signature names the context string of its signing key's role (§9.5), and a vector states which.

**How a printed signature is fixed.** A composite signature is hedged: its ML-DSA-87 part draws 32 random bytes `rnd` (FIPS 204 Algorithm 2), so one message under one key has many valid signatures. A vector that prints a signature fixes `rnd` as `SHA-256("SCP test vector rnd " ‖ label)`, where `label` is the vector's fixture label (for example `vector_5`), and its P-384 part uses the RFC 6979 nonce with SHA-384 that §9.5 fixes for a software signer, so the printed bytes are one output of the hedged algorithm. A signature field is 4,732 bytes, so a vector prints its signature's length, its P-384 part as DER, and the SHA-256 of its field; the full fields are the entries of `tests/conformance/vectors/composite_signatures.json`, keyed by label, which `python3.12 scripts/gen-test-vectors-p256.py --write-fixtures` writes. A conformance check verifies a printed signature against its key, its preimage and its context, and checks its own signer by verifying what that signer produced; no signer is expected to reproduce the printed bytes, because no API that ships takes a caller's `rnd`.

```
Composite signature fixture:
  path:    tests/conformance/vectors/composite_signatures.json
  entries: 67
  SHA-256 of the file:
    0x462421e68d5fd789b3ada2ec60d1b7d6972ba87d7cb43d29d5e054615dcdaf4c
```

## 25.2 Reference Key Material

Three 32-byte seeds carry the keys of this section. Each seed gives a composite key under §9.5 "Keys from seeds", the derivation Vector 158 pins, and that key signs the vectors that name it. Each seed also gives a P-256 keypair under the seed-to-scalar rule below; a P-256 key signs nothing of SCP's and serves only the WebPush VAPID token (§25.30), which RFC 8292 fixes on P-256, and the fixtures that stand in for an outside party's key. An implementer reproduces every key from its seed alone.

**Seed-to-scalar rule.** A seed becomes a private scalar by the extra-random-bits method of FIPS 186-5 Appendix A.2.1, which §9.10.4 states in full: expand the seed to 48 bytes with HKDF-Expand-SHA256 under a label, read those bytes as a big-endian integer, reduce modulo `n − 1`, and add one. P-256 carries no RFC 8032 seed expansion, so the curve ruling of 2026-09-10 required a defined step here. The label for these three fixtures is the ASCII string `"SCP-TEST-VECTOR-KEY-V1"`, which labels a test fixture and names no protocol object, so §9.18.2 registers no separator for it.

Each key prints its seed, its private scalar, the 33-byte SEC1 compressed point §9.5 fixes for signature verification, and the 65-byte uncompressed point RFC 9420 §5.1.2 and RFC 9180 §7.1 fix. **These three are fixtures and their private scalars are published here**, so no key below ever signs for a real party.

```
Reference seed:
  9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60
Reference private scalar:
  6f0712104c3f61ba04526a822836d3f4a13be12e09a8c3c7586b2da0c795998b
Reference public key, compressed:
  033b1cac23f45cf1cdfdf0b32f8f777b99166c1b69649c2295b1517883d47f30
  27
Reference public key, uncompressed:
  043b1cac23f45cf1cdfdf0b32f8f777b99166c1b69649c2295b1517883d47f30
  27471695574e78728df503a0c21dd1da9f7b77252d8398527a1b2177c78224f0
  51

Secondary seed:
  4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb
Secondary private scalar:
  0fed5549df222a5cf0b537e423fbd60875c6fb2b334b381a0c0a6c89eae9ac6a
Secondary public key, compressed:
  0223702a648232f2d00713de9289753c2fbd4c4efa7e1e33905e3723a412b20a
  ea
Secondary public key, uncompressed:
  0423702a648232f2d00713de9289753c2fbd4c4efa7e1e33905e3723a412b20a
  ead0992a08064d996d9268dc511c7430f3a4e614871d4a888b52a8dbecb56d6d
  a6

Tertiary seed:
  c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7
Tertiary private scalar:
  55118deda48fbb900efe9692e644dc5971211c8d3dfcc50f117d842c6056be4f
Tertiary public key, compressed:
  026fc6523b7b1e22ff3fbce8740cfbb7cbc816501864bf40f683db69c860d1a6
  70
Tertiary public key, uncompressed:
  046fc6523b7b1e22ff3fbce8740cfbb7cbc816501864bf40f683db69c860d1a6
  700192d543b6d5d6b3d7990f4463d2f0692bcb7bdbaf3b1ee8f4465dd888323d
  f0
```

The three seeds are RFC 8032 Section 7.1's first three test-vector seeds, and the seed-to-scalar rule above turns each into a P-256 scalar. The corpus retains them so its provenance stays legible across the curve change of §9.5. The P-256 keys sign no SCP structure. An implementation that cannot reproduce one of the keys below from its seed MUST NOT proceed with interoperability testing, and §25.17 step 2 names what is broken.

**The composite reference keys.** Each seed above, under §9.5 "Keys from seeds" (HKDF-SHA384 with an empty salt), gives the composite key that the vectors call the reference, secondary and tertiary composite key. Each key is 2,689 bytes, so the vectors print its length, its SHA-256, its 97-byte P-384 part and its `key_id` (§9.5, `KeyAlgorithm` byte 0x01).

```
Reference composite key (2689 bytes), SHA-256:
  4921c9a05fceac15b58f5ad0379e12918117f95fdc376fa19510ff761991f87f
Reference composite key, P-384 part:
  044960985ffe04a843ce7befae0e0b2f26b61e47b08fed2a05e6f1046892fede
  bc3fca8fbe065607bc704a202c586a4ec67016352d75adeddb8b60e6356514d9
  0c175eca6f11422ac976b7d664629323d60f82588445515372f3c1a3007e3ede
  87
Reference composite key, key_id:
  6fbe49e22aa877ea0699ff25661cfc165932069d09b4ddb299d968e51db4d973
Secondary composite key (2689 bytes), SHA-256:
  ea05e282051a076c34605c5ca927b66b4190ce8577f2179ebbd98a280a693b95
Secondary composite key, P-384 part:
  0475aa2c853bbdab95d8c2a5204bd5770511c33c535caf1f76776a15cc6becfb
  0af3c76423663190753c177eca3445fdd0e1ad8660c57ba2e7635c04e5c24809
  3ec087f899f6d42085ee14a8c11fcc2f9bc6a154b06eb20329d86cdd1fd9535d
  e0
Secondary composite key, key_id:
  fdf8d597e9dd9d91e69d22c7fc1d83606b840403b8e125fc5c828aa574d7711a
Tertiary composite key (2689 bytes), SHA-256:
  284cd50735cedcf5c0f2a0350e9e44a7b13b33fbf43b7982b4b34ef3614a27d0
Tertiary composite key, P-384 part:
  04934285514d31db412e4f63a1486719b8ce829dfa0cd4a41fc55da0eb6f973a
  158b9205b0115b6a0f9c6402b4462e2ccee96552425008b13699b818eb171db9
  a1f16c755ed8e6770e670d6251cdfd07dada55d03a0c6ae0030579876e2737a2
  83
Tertiary composite key, key_id:
  118cff1f7a7fec1c3b65b01f81b724f532f9199554bb12a58abda201680a70fb
```

## 25.3 Canonical Hash Construction Vectors

All signed structures use the canonical hash construction defined in §9.5.1. These vectors verify the byte-level construction.

### 25.3.1 Domain Separator Encoding

**Vector 1: Domain separator is raw UTF-8 bytes, no length prefix.**

```
Input:
  domain_separator: "SCP-INNER-ENVELOPE-V1:"

Expected bytes:
  0x5343502d494e4e45522d454e56454c4f50452d56313a
  (ASCII encoding of "SCP-INNER-ENVELOPE-V1:")
```

### 25.3.2 Variable-Length Field Encoding

**Vector 2: String field with 4-byte BE length prefix.**

```
Input:
  field_value: "#active"      (the signing_key_id an InnerEnvelope carries, §9.5.2)

Expected bytes:
  0x00000007              (length = 7, 4-byte BE)
  0x23616374697665        (UTF-8 bytes)

Combined: 0x0000000723616374697665
```

### 25.3.3 Fixed-Length Field Encoding

**Vector 3: u64 integer as 8-byte BE.**

```
Input:
  value: 1700000000 (Unix timestamp)

Expected bytes:
  0x000000006553f100
```

### 25.3.4 Optional Absent Field Encoding

**Vector 4: Absent optional field uses SHA-256(0x00) sentinel under its present form's rule (§9.5.1).**

```
Input:
  field: absent, present form fixed-length (an optional u64 or 32-byte hash)

Expected bytes (32 bytes, bare):
  SHA-256(0x00) = 0x6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d

Input:
  field: absent, present form variable-length (optional bytes)

Expected bytes (36 bytes, BE32(32) || SHA-256(0x00)):
  0x000000206e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d
```

## 25.4 InnerEnvelope Signing Vectors (§9.5.2)

Domain: `"SCP-INNER-ENVELOPE-V1:"`

### Vector 5: Minimal InnerEnvelope

```
Input:
  version:           256 (0x0100 — SCP/1.0)
  message_type:      0x00 (Standard discriminator byte)
  context_id:       "test-context-01"
  sender_did:       "scp:hv6a3pfs4qcibthh3kaekzhfo2xxqlfnie7ups6hvcsqsmkipyla"
                    (the identifier SHA-256("SCP test vector identifier sender") in text form)
  epoch:            1
  generation_number: 0
  sequence_number:  0
  timestamp:        1700000000
  payload_hash:     SHA-256("hello world") = 0xb94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9
  provenance_hash:  absent (use sentinel)
  signing_key_id:   "#active"

Canonical hash input (concatenated bytes):
  "SCP-INNER-ENVELOPE-V1:"                    (22 bytes, no length prefix)
  || BE16(256)                                  (2 bytes — version, 0x01 0x00)
  || 0x00                                      (1 byte — message_type discriminator)
  || BE32(15) || "test-context-01"             (4 + 15 = 19 bytes)
  || BE32(56) || sender_did                    (4 + 56 = 60 bytes)
  || BE64(1)                                   (8 bytes — epoch)
  || BE64(0)                                   (8 bytes — generation_number)
  || BE64(0)                                   (8 bytes — sequence_number)
  || BE64(1700000000)                          (8 bytes — timestamp)
  || BE32(32) || payload_hash                  (4 + 32 = 36 bytes)
  || BE32(32) || SHA-256(0x00)                 (4 + 32 = 36 bytes — absent provenance)
  || BE32(7)  || "#active"                     (4 + 7 = 11 bytes)

Total: 22 + 2 + 1 + 19 + 60 + 8 + 8 + 8 + 8 + 36 + 36 + 11 = 219 bytes

Preimage (hex, 219 bytes):
  5343502d494e4e45522d454e56454c4f50452d56313a0100000000000f746573742d636f6e746578742d3031000000387363703a68763661337066733471636962746868336b61656b7a68666f327878716c666e696537757073366876637371736d6b6970796c61000000000000000100000000000000000000000000000000000000006553f10000000020b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9000000206e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d0000000723616374697665

Canonical hash SHA-256(preimage) (32 bytes):
  0xcdc77fc58cb85548ba41ba1f5f074182a6af339847af091bf33020eb9fefab59

Composite signature, the reference composite key (§25.2), context SCP-ACTIVE-SIGNATURE-V1, over the preimage above
(ML-DSA-87 rnd = SHA-256("SCP test vector rnd vector_5")):
  signature length: 4729 bytes
  P-384 part, DER (102 bytes):
    306402303024ed46834e01a6ee13716d38f8e3dab29cfb8ad0003bd3b5ac5eb0
    fc2f3da4af21ab5a639999ac20518c463d124fa202304d58890649d5186a5dd6
    a310e3e7e9d7da5926d7a6099c5c9ccfaf1d49dd2bad171f0b6d89bcd8093c9e
    3074e6839b53
  SHA-256 of the 4,732-byte signature field, fixture entry "vector_5":
    d33673c6d85522c1ed229f8e82f8388e7a08d06903065c805f55ffd0240157be

Verification vector:
  public key: the reference composite key (§25.2)
  message:    the preimage above
  context:    SCP-ACTIVE-SIGNATURE-V1
  signature:  fixture entry "vector_5"
  verdict:    accept
```

Implementations MUST produce identical preimage bytes. The composite key signs the whole preimage, and its SHA-256 is the canonical hash that names the envelope.

**What an implementation matches.** No signer reproduces the signature bytes above, because the ML-DSA-87 part of every composite signature draws its own `rnd` (§9.5); the vector fixes one `rnd` so that its bytes are stable (§25.1). A conformance check verifies the fixture's signature against the reference composite key, the preimage and the context string, refuses it under any other context string, and verifies a signature its own signer made over the same preimage. That holds for every signer class: a software signer, a platform signer and a hardware signer each pass the same verification and none passes a byte comparison.

### Vector 6: InnerEnvelope with Provenance

Same as Vector 5 but with `provenance_hash` present:

```
Input changes:
  provenance_hash: 0xabcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789

Canonical hash input changes:
  Position 8 (provenance_hash): BE32(32) || 0xabcdef...
  (replaces the SHA-256(0x00) sentinel)

Preimage (hex, 219 bytes):
  5343502d494e4e45522d454e56454c4f50452d56313a0100000000000f746573742d636f6e746578742d3031000000387363703a68763661337066733471636962746868336b61656b7a68666f327878716c666e696537757073366876637371736d6b6970796c61000000000000000100000000000000000000000000000000000000006553f10000000020b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde900000020abcdef0123456789abcdef0123456789abcdef0123456789abcdef01234567890000000723616374697665

Canonical hash SHA-256(preimage) (32 bytes):
  0xdfb243d4574dec6c798782906e381ed875f18b9b2b14a8bd87d0b2e8df1e1c1b

Composite signature, the reference composite key (§25.2), context SCP-ACTIVE-SIGNATURE-V1, over the preimage above
(ML-DSA-87 rnd = SHA-256("SCP test vector rnd vector_6")):
  signature length: 4730 bytes
  P-384 part, DER (103 bytes):
    3065023100f3cc6c0bf72fadc44ec72b4d3ccdea245a0730c672a666892e2263
    be7726696b831c846f59508ea0f3be0029130f2fbe02305d98e11b8e2c7e1575
    e3fb7150898c5adfa779ae8889d70dbcc5a8a99c2a63b68ab7d30e44c0659ec4
    3d190e250ec8e0
  SHA-256 of the 4,732-byte signature field, fixture entry "vector_6":
    3f2e41c31eb4098ba7de6998b7fe4a568a67fa89adfcafc8319f58984de3449f

Verification vector:
  public key: the reference composite key (§25.2)
  message:    the preimage above
  context:    SCP-ACTIVE-SIGNATURE-V1
  signature:  fixture entry "vector_6"
  verdict:    accept
```

## 25.5 Vote Signing Vectors (§9.5.2)

Domain: `"SCP-VOTE-V1:"`

### Vector 7: Approval Vote

```
Input:
  proposal_id:  0x0102030405060708091011121314151617181920212223242526272829303132
  voter_did:    "scp:bbxkpyevxkco6odwvddqgluf3ug2a3qj3lacn4olgxtpshuk4a6a"
                (the identifier SHA-256("SCP test vector identifier voter") in text form)
  vote_type:    VoteType::Approve (JSON: "Approve", 9 bytes with quotes)
  timestamp:    1700000000

Canonical hash input (per §9.5.2 SignedVote):
  "SCP-VOTE-V1:"                                           (12 bytes)
  || proposal_id                                            (32 bytes, fixed-length)
  || BE32(56)  || voter_did                                (4 + 56 = 60 bytes)
  || BE32(9)   || "\"Approve\""                             (4 + 9 = 13 bytes, JSON)
  || BE64(1700000000)                                       (8 bytes)

Total: 12 + 32 + 60 + 13 + 8 = 125 bytes

Preimage (hex, 125 bytes):
  5343502d564f54452d56313a0102030405060708091011121314151617181920212223242526272829303132000000387363703a6262786b70796576786b636f366f647776646471676c7566337567326133716a336c61636e346f6c677874707368756b346136610000000922417070726f766522000000006553f100

Canonical hash SHA-256(preimage) (32 bytes):
  0x3a0c35742f6ddd8c3a935f924ede5ca85ad905c1312ca99e18eb618223769c67

Composite signature, the reference composite key (§25.2), context SCP-ACTIVE-SIGNATURE-V1, over the preimage above
(ML-DSA-87 rnd = SHA-256("SCP test vector rnd vector_7")):
  signature length: 4729 bytes
  P-384 part, DER (102 bytes):
    30640230799211285fec7c3d71b3ed718ee6eab8ffd0c7166c10ff682f0e6d87
    b7579274681854e86f5d3b3c8bfab22ef286c6fd0230693e98f58cf62bbd2a99
    59a3f32405c4d453ef11baedf04ffb0f04e2b90c2d4e7c0f845229e073517b44
    52e1c4f919b1
  SHA-256 of the 4,732-byte signature field, fixture entry "vector_7":
    c2a478110e6185965483887a7f20175389c9798e3684c9b4cabb3f2baf55ceb3

Verification vector:
  public key: the reference composite key (§25.2)
  message:    the preimage above
  context:    SCP-ACTIVE-SIGNATURE-V1
  signature:  fixture entry "vector_7"
  verdict:    accept

Note: vote_type is serialized as compact JSON via serde_json (no whitespace).
VoteType::Approve → "\"Approve\"" (9 bytes). VoteType::Reject → "\"Reject\"" (8 bytes).
context_id is NOT included — the vote is bound to a context via the proposal_id hash.
```

## 25.6 Reset Request Signing Vectors (§23.5.2)

Domain: `"SCP-RESET-REQUEST-V2:"`

### Vector 8: Reset Request

```
Input:
  context_id:             "sync-test-context"
  member_did:             "scp:ufveadjgygwpujfense3z6e6jwthxmug26owvhrjnvzdfjkjrq5q"
                          (the identifier SHA-256("SCP test vector identifier sync member") in text form)
  last_known_epoch:       42
  reset_counter:          3
  member_since:           7
  key_package_hash:       the fixture SHA-256("SCP test vector reset key package")
                          0x9359dcb9b37147e0c119e478f4d8b8c475c4fa31243e94027ca1077b1e71e8cb
  replaced_leaf_key_hash: the fixture SHA-256("SCP test vector reset replaced leaf key")
                          0xfb1e9bac7f42f1a3fe85d081ae5c5f32f1fc95ca63cb90b64fb2c5dd10c4748c
  reason:                 "extended offline (8 days)" (691,200 seconds offline, the ExtendedOffline
                          text form of 09-security-model.md §9.5.2)
  nonce:                  0x01020304050607080910111213141516 (16 bytes)
  timestamp:              1700000000

Canonical hash input (per 09-security-model.md §9.5.2 ResetRequest):
  "SCP-RESET-REQUEST-V2:"                     (21 bytes)
  || BE32(17) || "sync-test-context"           (4 + 17 = 21 bytes)
  || BE32(56) || member_did                    (4 + 56 = 60 bytes)
  || BE64(42)                                  (8 bytes — last_known_epoch)
  || BE64(3)                                   (8 bytes — reset_counter)
  || BE64(7)                                   (8 bytes — member_since)
  || key_package_hash                          (32 bytes, fixed-length, no length prefix)
  || replaced_leaf_key_hash                    (32 bytes, fixed-length, no length prefix)
  || BE32(25) || "extended offline (8 days)"   (4 + 25 = 29 bytes — reason)
  || nonce                                     (16 bytes, fixed-length, no length prefix)
  || BE64(1700000000)                          (8 bytes)

Total: 21 + 21 + 60 + 8 + 8 + 8 + 32 + 32 + 29 + 16 + 8 = 243 bytes

Preimage (hex, 243 bytes):
  5343502d52455345542d524551554553542d56323a0000001173796e632d746573742d636f6e74657874000000387363703a7566766561646a6779677770756a66656e7365337a3665366a777468786d756732366f777668726a6e767a64666a6b6a72713571000000000000002a000000000000000300000000000000079359dcb9b37147e0c119e478f4d8b8c475c4fa31243e94027ca1077b1e71e8cbfb1e9bac7f42f1a3fe85d081ae5c5f32f1fc95ca63cb90b64fb2c5dd10c4748c00000019657874656e646564206f66666c696e6520283820646179732901020304050607080910111213141516000000006553f100

Canonical hash SHA-256(preimage) (32 bytes):
  0x297543898a4b59aa32bd65a6f008edc362f47875ab5eb9d485237a923ce8f76e

Composite signature, the reference composite key (§25.2), context SCP-ACTIVE-SIGNATURE-V1, over the preimage above
(ML-DSA-87 rnd = SHA-256("SCP test vector rnd vector_8")):
  signature length: 4730 bytes
  P-384 part, DER (103 bytes):
    3065023100dadb6fd0906563a86bcece6be56161d636d3f12ecc9121de3dfed8
    a9fcb5d559f103b54d92a82ee3b79503a940c2be0002307c101fb3fe60ff4739
    49a9b05fc8c144a70c872ff8c1fb53a2f075b0f322b9e88e98b6cd671330b790
    b37393ac99f8fe
  SHA-256 of the 4,732-byte signature field, fixture entry "vector_8":
    5732c9d1a666b7e26054570f08b5e020eb1ac30f01d8ce486eb29314cedae941

Verification vector:
  public key: the reference composite key (§25.2)
  message:    the preimage above
  context:    SCP-ACTIVE-SIGNATURE-V1
  signature:  fixture entry "vector_8"
  verdict:    accept
```

The `nonce` above carries 16 bytes, which is the width the field list states and the width the 243-byte total assumes. Before 2026-09-10 this vector printed a 17-byte literal beside the label "16 bytes", so an implementer following §25.17 step 3 would have measured one byte more than the stated total and read a correct encoding as wrong.

## 25.7 Envelope Padding Vectors (§9.10)

Bucket sizes: `[256, 1024, 4096, 16384, 65536, 262144]`.

Format: `[payload][zero padding][4-byte BE original length]`.

### Vector 9: Empty Payload

```
Input:  payload = [] (0 bytes)
Needed: 0 + 4 = 4 bytes
Bucket: 256 (smallest >= 4)

Output: 252 zero bytes || 0x00000000
Total:  256 bytes
```

### Vector 10: Small Payload

```
Input:  payload = 0x68656c6c6f ("hello", 5 bytes)
Needed: 5 + 4 = 9 bytes
Bucket: 256 (smallest >= 9)

Output: 0x68656c6c6f || 247 zero bytes || 0x00000005
Total:  256 bytes
```

### Vector 11: Exact Bucket Boundary

```
Input:  payload = 252 bytes of 0xAB
Needed: 252 + 4 = 256 bytes
Bucket: 256 (exact fit)

Output: 252 bytes of 0xAB || 0 zero bytes || 0x000000FC
Total:  256 bytes
```

### Vector 12: One Byte Over Bucket Boundary

```
Input:  payload = 253 bytes of 0xAB
Needed: 253 + 4 = 257 bytes
Bucket: 1024 (next bucket)

Output: 253 bytes of 0xAB || 767 zero bytes || 0x000000FD
Total:  1024 bytes
```

### Vector 13: Maximum Payload

```
Input:  payload = 262140 bytes of 0x42
Needed: 262140 + 4 = 262144 bytes
Bucket: 262144 (largest bucket, exact fit)

Output: 262140 bytes of 0x42 || 0 zero bytes || 0x0003FFFC
Total:  262144 bytes
```

### Vector 14: Payload Too Large (Error)

```
Input:  payload = 262141 bytes
Needed: 262141 + 4 = 262145 bytes
Bucket: none (exceeds largest bucket)

Expected: Error — PayloadTooLarge
```

## 25.8 Merkle Tree Vectors (§11, RFC 6962)

Construction: Leaf hash = `SHA-256(0x00 || data)`. Interior hash = `SHA-256(0x01 || left || right)`. Empty tree root = `SHA-256("")`.

### Vector 15: Empty Tree

```
Expected root: SHA-256("") = 0xe3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
```

### Vector 16: Single Leaf

```
Input: event_data = 0x48656c6c6f ("Hello")

Leaf hash: SHA-256(0x00 || 0x48656c6c6f)
         = SHA-256(0x0048656c6c6f)
         = 0x90b626dbb1e994c962942db2b3b16d97c63f679912a176bb96f4e308c213005b

Root: 0x90b626dbb1e994c962942db2b3b16d97c63f679912a176bb96f4e308c213005b
      (single leaf = root)
```

### Vector 17: Two Leaves

```
Input:
  event_1 = 0x4576656e7431 ("Event1")
  event_2 = 0x4576656e7432 ("Event2")

Leaf 1: SHA-256(0x00 || event_1) = 0x00d9ea40d70522a7d0aa41e2708afd5dc148a4dcc26011d598cbc28cdbde306f
Leaf 2: SHA-256(0x00 || event_2) = 0x7a7b6da2a00d46f75c01d0c5a33cb62e99caa7f0ebbd084a169a00874751e7a3

Root: SHA-256(0x01 || leaf_1 || leaf_2)
    = 0x9f7a0b4b3965ce3eb4dda7c7c56bc9f7fb2c627d5120692d4ff8e531920ebbf9
```

### Vector 18: Three Leaves (Unbalanced)

```
Input:
  event_1 = 0x41 ("A")
  event_2 = 0x42 ("B")
  event_3 = 0x43 ("C")

Leaf 1: SHA-256(0x00 || 0x41) = 0xc00b4d3c929cb5cc316691ed4636f634576f2c9b2954767234c5274e9dde185d
Leaf 2: SHA-256(0x00 || 0x42) = 0x87afe6086fe4571e37657e76281301f189c75ebae1d2eaafb56d578067a1d95e
Leaf 3: SHA-256(0x00 || 0x43) = 0xb563a5e69628743929eddec0ccfeb0745c39577e12a72e84915edd6633cb97f2

Interior 1: SHA-256(0x01 || leaf_1 || leaf_2) = 0xed692f01f7f6c46930d7ad8f9adad3f9f38b7379cf6a8d2f399a0ba1e914fe25

Root: SHA-256(0x01 || interior_1 || leaf_3)
    = 0x961d2e2be20f538ffdf56962a86d1bd165498f222684ee4c5e02c1e9f852adc5
```

Note: RFC 6962 tree construction with 3 leaves produces an unbalanced tree where the third leaf is promoted to the right child of the root. Implementations MUST follow the RFC 6962 §2 construction algorithm for this case.

### Vector 19: Four Leaves (Balanced)

```
Input:
  event_1 = 0x41 ("A")
  event_2 = 0x42 ("B")
  event_3 = 0x43 ("C")
  event_4 = 0x44 ("D")

Leaf 1: SHA-256(0x00 || 0x41) = 0xc00b4d3c929cb5cc316691ed4636f634576f2c9b2954767234c5274e9dde185d
Leaf 2: SHA-256(0x00 || 0x42) = 0x87afe6086fe4571e37657e76281301f189c75ebae1d2eaafb56d578067a1d95e
Leaf 3: SHA-256(0x00 || 0x43) = 0xb563a5e69628743929eddec0ccfeb0745c39577e12a72e84915edd6633cb97f2
Leaf 4: SHA-256(0x00 || 0x44) = 0x08a2afecc9feaef6737f055c177a56a363d28a78d7b259b8c5f66b32174f2e7d

Interior L: SHA-256(0x01 || leaf_1 || leaf_2) = 0xed692f01f7f6c46930d7ad8f9adad3f9f38b7379cf6a8d2f399a0ba1e914fe25
Interior R: SHA-256(0x01 || leaf_3 || leaf_4) = 0xd62c77efa9be96355bb8b07aefc985914377de5aec1287998c9a10f11cd8d075

Root: SHA-256(0x01 || interior_L || interior_R)
    = 0x5c8dc617d287a4297eb2bcb81b37644b5138e57ad461c657db152109e3fc9fca
```

### Vector 162: Index-Bound Inclusion Paths (RFC 9162 §2.1.3)

The leaves are those of Vectors 18 and 19 continued, `"A"` (0x41) to `"H"` (0x48), each `SHA-256(0x00 || byte)`. For every tree size n from 1 to 8 and every leaf index i < n, the audit path below is RFC 9162 §2.1.3.1's `PATH(i, D[n])`, nearest sibling first, and the root is the RFC 6962 root of the first n leaves. A verifier follows RFC 9162 §2.1.3.2: it derives each step's side from i and n, never from the path, and it accepts a path only when its length is the one i and n fix and the computed root equals the root it supplies (`07-trust-validation-and-capabilities.md` §7.3.1, "Proof of absence"). The path of index i presented as any other index j < n of the same tree fails. The §25.1 generator (`scripts/gen-test-vectors-p256.py`) prints each value as `vector_156.*`, and asserts that the reference verifier accepts every path and rejects every relabelled one. A tree of one leaf has an empty path.

```
n = 1: root = 0xc00b4d3c929cb5cc316691ed4636f634576f2c9b2954767234c5274e9dde185d
  i = 0: path = []
n = 2: root = 0xed692f01f7f6c46930d7ad8f9adad3f9f38b7379cf6a8d2f399a0ba1e914fe25
  i = 0: path =
    0x87afe6086fe4571e37657e76281301f189c75ebae1d2eaafb56d578067a1d95e
  i = 1: path =
    0xc00b4d3c929cb5cc316691ed4636f634576f2c9b2954767234c5274e9dde185d
n = 3: root = 0x961d2e2be20f538ffdf56962a86d1bd165498f222684ee4c5e02c1e9f852adc5
  i = 0: path =
    0x87afe6086fe4571e37657e76281301f189c75ebae1d2eaafb56d578067a1d95e
    0xb563a5e69628743929eddec0ccfeb0745c39577e12a72e84915edd6633cb97f2
  i = 1: path =
    0xc00b4d3c929cb5cc316691ed4636f634576f2c9b2954767234c5274e9dde185d
    0xb563a5e69628743929eddec0ccfeb0745c39577e12a72e84915edd6633cb97f2
  i = 2: path =
    0xed692f01f7f6c46930d7ad8f9adad3f9f38b7379cf6a8d2f399a0ba1e914fe25
n = 4: root = 0x5c8dc617d287a4297eb2bcb81b37644b5138e57ad461c657db152109e3fc9fca
  i = 0: path =
    0x87afe6086fe4571e37657e76281301f189c75ebae1d2eaafb56d578067a1d95e
    0xd62c77efa9be96355bb8b07aefc985914377de5aec1287998c9a10f11cd8d075
  i = 1: path =
    0xc00b4d3c929cb5cc316691ed4636f634576f2c9b2954767234c5274e9dde185d
    0xd62c77efa9be96355bb8b07aefc985914377de5aec1287998c9a10f11cd8d075
  i = 2: path =
    0x08a2afecc9feaef6737f055c177a56a363d28a78d7b259b8c5f66b32174f2e7d
    0xed692f01f7f6c46930d7ad8f9adad3f9f38b7379cf6a8d2f399a0ba1e914fe25
  i = 3: path =
    0xb563a5e69628743929eddec0ccfeb0745c39577e12a72e84915edd6633cb97f2
    0xed692f01f7f6c46930d7ad8f9adad3f9f38b7379cf6a8d2f399a0ba1e914fe25
n = 5: root = 0x2bdbcd79bf92b8dad52ba685f01bef520f0cda04468a13a6bd27bfbeebff64d7
  i = 0: path =
    0x87afe6086fe4571e37657e76281301f189c75ebae1d2eaafb56d578067a1d95e
    0xd62c77efa9be96355bb8b07aefc985914377de5aec1287998c9a10f11cd8d075
    0x6a8fd6b98e6e602358b45ef3d81dd9fab39900137bed7c806a2fd18fd1701ec9
  i = 1: path =
    0xc00b4d3c929cb5cc316691ed4636f634576f2c9b2954767234c5274e9dde185d
    0xd62c77efa9be96355bb8b07aefc985914377de5aec1287998c9a10f11cd8d075
    0x6a8fd6b98e6e602358b45ef3d81dd9fab39900137bed7c806a2fd18fd1701ec9
  i = 2: path =
    0x08a2afecc9feaef6737f055c177a56a363d28a78d7b259b8c5f66b32174f2e7d
    0xed692f01f7f6c46930d7ad8f9adad3f9f38b7379cf6a8d2f399a0ba1e914fe25
    0x6a8fd6b98e6e602358b45ef3d81dd9fab39900137bed7c806a2fd18fd1701ec9
  i = 3: path =
    0xb563a5e69628743929eddec0ccfeb0745c39577e12a72e84915edd6633cb97f2
    0xed692f01f7f6c46930d7ad8f9adad3f9f38b7379cf6a8d2f399a0ba1e914fe25
    0x6a8fd6b98e6e602358b45ef3d81dd9fab39900137bed7c806a2fd18fd1701ec9
  i = 4: path =
    0x5c8dc617d287a4297eb2bcb81b37644b5138e57ad461c657db152109e3fc9fca
n = 6: root = 0x27f629c55e28c78c848084f537a9171f55a615667f24318c9992cab36f6c7d7f
  i = 0: path =
    0x87afe6086fe4571e37657e76281301f189c75ebae1d2eaafb56d578067a1d95e
    0xd62c77efa9be96355bb8b07aefc985914377de5aec1287998c9a10f11cd8d075
    0x0cf787b60da0e474cd87dcbb091f118e364a9a7ceb481845c6b414e98020afe9
  i = 1: path =
    0xc00b4d3c929cb5cc316691ed4636f634576f2c9b2954767234c5274e9dde185d
    0xd62c77efa9be96355bb8b07aefc985914377de5aec1287998c9a10f11cd8d075
    0x0cf787b60da0e474cd87dcbb091f118e364a9a7ceb481845c6b414e98020afe9
  i = 2: path =
    0x08a2afecc9feaef6737f055c177a56a363d28a78d7b259b8c5f66b32174f2e7d
    0xed692f01f7f6c46930d7ad8f9adad3f9f38b7379cf6a8d2f399a0ba1e914fe25
    0x0cf787b60da0e474cd87dcbb091f118e364a9a7ceb481845c6b414e98020afe9
  i = 3: path =
    0xb563a5e69628743929eddec0ccfeb0745c39577e12a72e84915edd6633cb97f2
    0xed692f01f7f6c46930d7ad8f9adad3f9f38b7379cf6a8d2f399a0ba1e914fe25
    0x0cf787b60da0e474cd87dcbb091f118e364a9a7ceb481845c6b414e98020afe9
  i = 4: path =
    0xc02b4bb4ab96197a9a5a4537d8b87f27c1c8f3f9572d215c505c5f3339ee4399
    0x5c8dc617d287a4297eb2bcb81b37644b5138e57ad461c657db152109e3fc9fca
  i = 5: path =
    0x6a8fd6b98e6e602358b45ef3d81dd9fab39900137bed7c806a2fd18fd1701ec9
    0x5c8dc617d287a4297eb2bcb81b37644b5138e57ad461c657db152109e3fc9fca
n = 7: root = 0x316cc65a242cdebb8795b5d051b4912380e76ed2e4e64dae44a5fd04e7251951
  i = 0: path =
    0x87afe6086fe4571e37657e76281301f189c75ebae1d2eaafb56d578067a1d95e
    0xd62c77efa9be96355bb8b07aefc985914377de5aec1287998c9a10f11cd8d075
    0xf24f4fc768c14e1903bd09721502e97b5b058db6439d64662a64d9e0c4a20598
  i = 1: path =
    0xc00b4d3c929cb5cc316691ed4636f634576f2c9b2954767234c5274e9dde185d
    0xd62c77efa9be96355bb8b07aefc985914377de5aec1287998c9a10f11cd8d075
    0xf24f4fc768c14e1903bd09721502e97b5b058db6439d64662a64d9e0c4a20598
  i = 2: path =
    0x08a2afecc9feaef6737f055c177a56a363d28a78d7b259b8c5f66b32174f2e7d
    0xed692f01f7f6c46930d7ad8f9adad3f9f38b7379cf6a8d2f399a0ba1e914fe25
    0xf24f4fc768c14e1903bd09721502e97b5b058db6439d64662a64d9e0c4a20598
  i = 3: path =
    0xb563a5e69628743929eddec0ccfeb0745c39577e12a72e84915edd6633cb97f2
    0xed692f01f7f6c46930d7ad8f9adad3f9f38b7379cf6a8d2f399a0ba1e914fe25
    0xf24f4fc768c14e1903bd09721502e97b5b058db6439d64662a64d9e0c4a20598
  i = 4: path =
    0xc02b4bb4ab96197a9a5a4537d8b87f27c1c8f3f9572d215c505c5f3339ee4399
    0x81904e68a8b9a2427e9e87e2c61b1098057608d18357d70d9281e8513941cf53
    0x5c8dc617d287a4297eb2bcb81b37644b5138e57ad461c657db152109e3fc9fca
  i = 5: path =
    0x6a8fd6b98e6e602358b45ef3d81dd9fab39900137bed7c806a2fd18fd1701ec9
    0x81904e68a8b9a2427e9e87e2c61b1098057608d18357d70d9281e8513941cf53
    0x5c8dc617d287a4297eb2bcb81b37644b5138e57ad461c657db152109e3fc9fca
  i = 6: path =
    0x0cf787b60da0e474cd87dcbb091f118e364a9a7ceb481845c6b414e98020afe9
    0x5c8dc617d287a4297eb2bcb81b37644b5138e57ad461c657db152109e3fc9fca
n = 8: root = 0xb13f019bd17bf7371b2ac2427a7c3780cab6c4281ff23af529f2ab2e6030cfae
  i = 0: path =
    0x87afe6086fe4571e37657e76281301f189c75ebae1d2eaafb56d578067a1d95e
    0xd62c77efa9be96355bb8b07aefc985914377de5aec1287998c9a10f11cd8d075
    0x6163f4ef47d3c2ab5a35357ca6031af809f7dd4a2b786c949f06bb6e163ba2e7
  i = 1: path =
    0xc00b4d3c929cb5cc316691ed4636f634576f2c9b2954767234c5274e9dde185d
    0xd62c77efa9be96355bb8b07aefc985914377de5aec1287998c9a10f11cd8d075
    0x6163f4ef47d3c2ab5a35357ca6031af809f7dd4a2b786c949f06bb6e163ba2e7
  i = 2: path =
    0x08a2afecc9feaef6737f055c177a56a363d28a78d7b259b8c5f66b32174f2e7d
    0xed692f01f7f6c46930d7ad8f9adad3f9f38b7379cf6a8d2f399a0ba1e914fe25
    0x6163f4ef47d3c2ab5a35357ca6031af809f7dd4a2b786c949f06bb6e163ba2e7
  i = 3: path =
    0xb563a5e69628743929eddec0ccfeb0745c39577e12a72e84915edd6633cb97f2
    0xed692f01f7f6c46930d7ad8f9adad3f9f38b7379cf6a8d2f399a0ba1e914fe25
    0x6163f4ef47d3c2ab5a35357ca6031af809f7dd4a2b786c949f06bb6e163ba2e7
  i = 4: path =
    0xc02b4bb4ab96197a9a5a4537d8b87f27c1c8f3f9572d215c505c5f3339ee4399
    0xe6d17fcacd978e9756cc20d565e9daed7e1a79b4c1c445e96a0223ccd2791a28
    0x5c8dc617d287a4297eb2bcb81b37644b5138e57ad461c657db152109e3fc9fca
  i = 5: path =
    0x6a8fd6b98e6e602358b45ef3d81dd9fab39900137bed7c806a2fd18fd1701ec9
    0xe6d17fcacd978e9756cc20d565e9daed7e1a79b4c1c445e96a0223ccd2791a28
    0x5c8dc617d287a4297eb2bcb81b37644b5138e57ad461c657db152109e3fc9fca
  i = 6: path =
    0x4d2ae2d6e0000b72a5739078e0e83bc029b6232edabff84d012acd1d4803db51
    0x0cf787b60da0e474cd87dcbb091f118e364a9a7ceb481845c6b414e98020afe9
    0x5c8dc617d287a4297eb2bcb81b37644b5138e57ad461c657db152109e3fc9fca
  i = 7: path =
    0x81904e68a8b9a2427e9e87e2c61b1098057608d18357d70d9281e8513941cf53
    0x0cf787b60da0e474cd87dcbb091f118e364a9a7ceb481845c6b414e98020afe9
    0x5c8dc617d287a4297eb2bcb81b37644b5138e57ad461c657db152109e3fc9fca
```

### Vector 163: Proof of Absence by Position (§7.3.1)

The log holds seven unsigned `MessageSent` events, sequences 0 to 6. Event s has `actor_did` the identifier below, `timestamp` 1700000000 + s, payload the ASCII bytes `"message s"`, `prev_hash` the leaf hash before it (zeros for event 0), and an empty signature; each leaf is `SHA-256(0x00 || rmp_serde(Event))` (Vector 32). The head is the leaf count 7 and the root below. E1 is event 3 with `timestamp` 1700000004: the leaf at index 3 is not E1, and E1's proof is the inclusion proof of leaf 3 at tree size 7, whose path is Vector 162's form. E2 is an event with `sequence` 9, `timestamp` 1700000009 and payload `"message 9"`: 9 is 7 or more, so its proof is empty, and a proof that carries an occupant fails. E3 is event 3's bytes with `timestamp` written in the 9-byte `0xcf` form: it decodes to event 3 but is not `rmp_serde` of it, so a verifier refuses it and a prover never reports it absent (`07-trust-validation-and-capabilities.md` §7.3.1, "Proof of absence"). A proof of absence of event 3 itself does not exist. The §25.1 generator prints each value as `vector_157.*`.

```
actor_did = scp:gweyicxangesw4cafjfvafnt2cusxvt7nxked4z6356q4fzkmqoa
leaf_0 = 0x679b53ea24f98bd20c819e46a71eb9dc400c336a9e2fffd992b11dd9402be9c4
leaf_1 = 0xeecac56a0324bba13833b28f86574271d574d696440fec3ea63c6774ed1f8d20
leaf_2 = 0x924c92e3918407bceae4b9cb310c3b6fa09597b685004480f7d78bb9d391e7cd
leaf_3 = 0x1b43d951999b9ec5b2a478be5ca1dfcfea15dd54d5cddf9a2d994773cda90563
leaf_4 = 0x1a04f00503d8d5bf4bed88909eac1c2398826ad26ca6bb79e9a08ae6420f555e
leaf_5 = 0xa22feb08b60297fe41d0c6d3aac7da01c58533a9807e65fd57b0ec483646a1cd
leaf_6 = 0x6b5edf64d5edc084180afd030b471cc1a5047b665e33a97aa3bf3bf25b94941e
root (n = 7) = 0xb005c46af1801d26d32236b1200bd0d1ace15691656441e236fe1a733a4c228a
event 3 bytes =
  97ab4d65737361676553656e74d9387363703a67776579696378616e67657377
  346361666a667661666e7432637573787674376e786b6564347a363335367134
  667a6b6d716f61ce6553f1030391c4096d6573736167652033dc0020cc924ccc
  92cce3cc91cc8407ccbccceacce4ccb9cccb310c3b6fcca0cc95cc97ccb6cc85
  0044cc80ccf7ccd7cc8bccb9ccd3cc91cce7cccdc400
E1 bytes =
  97ab4d65737361676553656e74d9387363703a67776579696378616e67657377
  346361666a667661666e7432637573787674376e786b6564347a363335367134
  667a6b6d716f61ce6553f1040391c4096d6573736167652033dc0020cc924ccc
  92cce3cc91cc8407ccbccceacce4ccb9cccb310c3b6fcca0cc95cc97ccb6cc85
  0044cc80ccf7ccd7cc8bccb9ccd3cc91cce7cccdc400
E1 leaf hash = 0x1de41c1f6e2e663713b6617ef964bc788f4dc79f6a9831ae6cf2ee26cbb64223
E1 proof: occupant leaf_index 3, tree_size 7, leaf_hash = leaf_3, path =
  0x924c92e3918407bceae4b9cb310c3b6fa09597b685004480f7d78bb9d391e7cd
  0x658ede70a0b41c980fd9f71902e68b94e9d4b66989f0644908d87ee54733e965
  0xa2a344a9ef25a5fbaba1cc4c2703d923bedbacfbb1e6258cfcea7df634701dee
E2 bytes =
  97ab4d65737361676553656e74d9387363703a67776579696378616e67657377
  346361666a667661666e7432637573787674376e786b6564347a363335367134
  667a6b6d716f61ce6553f1090991c4096d6573736167652039dc00206b5eccdf
  64ccd5ccedccc0cc84180accfd030b471cccc1cca5047b665e33cca97acca3cc
  bf3bccf25bcc94cc941ec400
E2 proof: no occupant
E3 bytes (refused) =
  97ab4d65737361676553656e74d9387363703a67776579696378616e67657377
  346361666a667661666e7432637573787674376e786b6564347a363335367134
  667a6b6d716f61cf000000006553f1030391c4096d6573736167652033dc0020
  cc924ccc92cce3cc91cc8407ccbccceacce4ccb9cccb310c3b6fcca0cc95cc97
  ccb6cc850044cc80ccf7ccd7cc8bccb9ccd3cc91cce7cccdc400
```

### Vector 89: Compact Range of a Pruned Prefix (§17.3)

The prefix record of a log pruned to p leaves holds the compact range of leaves 0 to p − 1: one subtree hash for each bit set in p, largest subtree first (`17-persistence-and-storage.md` §17.3, "Prefix record"). The fold of the compact range from the right, `r = SHA-256(0x01 || c_i || r)`, equals the RFC 6962 root of the first p leaves. Appending leaf p adds a one-leaf subtree and merges the last two subtrees while they cover equal leaf counts, and the fold of the result equals the root of the first p + 1 leaves. The data leaves continue those of Vectors 18 and 19, `"A"` (0x41) to `"I"` (0x49), and each `[a, b)` below covers leaves a to b − 1. The §25.1 generator (`scripts/gen-test-vectors-p256.py`) prints every hash below as `vector_89.*`, and asserts that each fold and each root after the append equal its RFC 6962 root over the same leaves.

```
Leaf 5: SHA-256(0x00 || 0x45) = 0x6a8fd6b98e6e602358b45ef3d81dd9fab39900137bed7c806a2fd18fd1701ec9
Leaf 6: SHA-256(0x00 || 0x46) = 0xc02b4bb4ab96197a9a5a4537d8b87f27c1c8f3f9572d215c505c5f3339ee4399
Leaf 7: SHA-256(0x00 || 0x47) = 0x81904e68a8b9a2427e9e87e2c61b1098057608d18357d70d9281e8513941cf53
Leaf 8: SHA-256(0x00 || 0x48) = 0x4d2ae2d6e0000b72a5739078e0e83bc029b6232edabff84d012acd1d4803db51
Leaf 9: SHA-256(0x00 || 0x49) = 0x8b218b1d3c571d7f8f754bcac93c85e9abf4a384dadd24abce3cd2d3755ace66

p = 1
  compact_range:  [0, 1) = 0xc00b4d3c929cb5cc316691ed4636f634576f2c9b2954767234c5274e9dde185d
  last_leaf_hash:          0xc00b4d3c929cb5cc316691ed4636f634576f2c9b2954767234c5274e9dde185d
  root(1) = fold:          0xc00b4d3c929cb5cc316691ed4636f634576f2c9b2954767234c5274e9dde185d
  append "B":     [0, 2) = 0xed692f01f7f6c46930d7ad8f9adad3f9f38b7379cf6a8d2f399a0ba1e914fe25
  root(2):                 0xed692f01f7f6c46930d7ad8f9adad3f9f38b7379cf6a8d2f399a0ba1e914fe25

p = 2
  compact_range:  [0, 2) = 0xed692f01f7f6c46930d7ad8f9adad3f9f38b7379cf6a8d2f399a0ba1e914fe25
  last_leaf_hash:          0x87afe6086fe4571e37657e76281301f189c75ebae1d2eaafb56d578067a1d95e
  root(2) = fold:          0xed692f01f7f6c46930d7ad8f9adad3f9f38b7379cf6a8d2f399a0ba1e914fe25
  append "C":     [0, 2) = 0xed692f01f7f6c46930d7ad8f9adad3f9f38b7379cf6a8d2f399a0ba1e914fe25
                  [2, 3) = 0xb563a5e69628743929eddec0ccfeb0745c39577e12a72e84915edd6633cb97f2
  root(3):                 0x961d2e2be20f538ffdf56962a86d1bd165498f222684ee4c5e02c1e9f852adc5

p = 3
  compact_range:  [0, 2) = 0xed692f01f7f6c46930d7ad8f9adad3f9f38b7379cf6a8d2f399a0ba1e914fe25
                  [2, 3) = 0xb563a5e69628743929eddec0ccfeb0745c39577e12a72e84915edd6633cb97f2
  last_leaf_hash:          0xb563a5e69628743929eddec0ccfeb0745c39577e12a72e84915edd6633cb97f2
  root(3) = fold:          0x961d2e2be20f538ffdf56962a86d1bd165498f222684ee4c5e02c1e9f852adc5
  append "D":     [0, 4) = 0x5c8dc617d287a4297eb2bcb81b37644b5138e57ad461c657db152109e3fc9fca
  root(4):                 0x5c8dc617d287a4297eb2bcb81b37644b5138e57ad461c657db152109e3fc9fca

p = 7
  compact_range:  [0, 4) = 0x5c8dc617d287a4297eb2bcb81b37644b5138e57ad461c657db152109e3fc9fca
                  [4, 6) = 0x0cf787b60da0e474cd87dcbb091f118e364a9a7ceb481845c6b414e98020afe9
                  [6, 7) = 0x81904e68a8b9a2427e9e87e2c61b1098057608d18357d70d9281e8513941cf53
  last_leaf_hash:          0x81904e68a8b9a2427e9e87e2c61b1098057608d18357d70d9281e8513941cf53
  root(7) = fold:          0x316cc65a242cdebb8795b5d051b4912380e76ed2e4e64dae44a5fd04e7251951
  append "H":     [0, 8) = 0xb13f019bd17bf7371b2ac2427a7c3780cab6c4281ff23af529f2ab2e6030cfae
  root(8):                 0xb13f019bd17bf7371b2ac2427a7c3780cab6c4281ff23af529f2ab2e6030cfae

p = 8
  compact_range:  [0, 8) = 0xb13f019bd17bf7371b2ac2427a7c3780cab6c4281ff23af529f2ab2e6030cfae
  last_leaf_hash:          0x4d2ae2d6e0000b72a5739078e0e83bc029b6232edabff84d012acd1d4803db51
  root(8) = fold:          0xb13f019bd17bf7371b2ac2427a7c3780cab6c4281ff23af529f2ab2e6030cfae
  append "I":     [0, 8) = 0xb13f019bd17bf7371b2ac2427a7c3780cab6c4281ff23af529f2ab2e6030cfae
                  [8, 9) = 0x8b218b1d3c571d7f8f754bcac93c85e9abf4a384dadd24abce3cd2d3755ace66
  root(9):                 0x9a439556481fe15c7885286c21302d6c512d7c997d000dc2fd6fe5114076133a
```

A pruned log that holds the p = 7 compact range and the entry for leaf `"H"` gives root(8), the root the unpruned eight-leaf log gives, and the entry for `"H"` carries `prev_hash` = the p = 7 `last_leaf_hash`.

Note: The vectors above use abstract `data` leaves to pin the RFC 6962 tree construction itself (leaf/interior domain prefixes, unbalanced promotion). The typed-leaf vector below pins the *typed* leaf preimage.

### Vector 32: Typed-Leaf KAT (closed `EventType` taxonomy)

Each leaf is `SHA-256(0x00 || rmp_serde(Event))` over a canonical `scp_event_log::Event` whose `event_type` is one of the closed `EventType` taxonomy (ADR-011 AC1 + typed-event unification Amendment + the cross-context-saga event model — Amendment §6 added `CrossContextOutletInvoked` (tag 76) and spec §6.2.4 added `CrossContextDivergenceMarker` (tag 77); the ADR-031 amendment of 2026-10-12 (`phase-6.md`) added the `ModifyPseudonymRotationPolicy` action that `PseudonymRotationPolicyModified` (tag 78) records; ADR-066 decision 24 added `Checkpoint` (tag 79) and decision 40 added `KeyPositionRecorded` (tag 80)). Each event carries the composite signature of the §25.2 reference composite key under `SCP-ACTIVE-SIGNATURE-V1` over the event's 32-byte canonical hash, the bytes the event log hands its signer; §25.1 fixes each signature's `rnd`, and its 4,732-byte field is the fixture entry `vector_32.event_<seq>`, so the full-event MessagePack bytes — and therefore the leaf hashes — reproduce. Structured payloads are encoded with positional `rmp_serde::to_vec` of the per-variant payload struct (`scp_event_log::payload`), except the `KeyPositionRecorded` payload, which is the six-item array `07-trust-validation-and-capabilities.md` §7.3.1.1 step 1.6 defines item by item; the two opaque payloads carry the documented `key=value;…` bytes shown.

**`EventType` tags.** This table is the complete closed `EventType` taxonomy and fixes the `event_type_tag` that the signed value below carries for each variant. The tags are protocol constants and never change. Tag 59 is retired: it belonged to `PseudonymAnnounced`, which is not a durable event, and no event carries it. Tag 16 is retired: it belonged to `AbsenceProofRequested`, the record of a rate limit on absence proofs that ADR-011's amendment of 2026-12-27 withdrew, and no event carries it. Row 18 names `KeyEpochAdvance`, which the code carries today: no key epoch advance is a log record (ADR-066 decisions 36 and 37), so SCP-349 removes the variant from the code and retires tag 18 in this row together, as tag 59 was retired. Row 38 names `CeilingModificationPending`, the name the code carries today: ADR-066 decision 21 renames that variant `GovernanceProposalRecorded`, keeping tag 38, and SCP-335 renames it in the code and in this row together. Row 15 names `ConsistencyCheckpoint`, which the code carries today: members exchange no consistency checkpoint (`23-sync-and-offline-strategy.md` §23.16.1), so RCTX-055 removes the variant from the code and retires tag 15 in this row together, as tag 59 was retired. Row 79 names `Checkpoint`, the leaf a checkpoint Commit carries (ADR-066 decision 24). SCP-401 added the variant with no payload codec, and SCP-337 adds its payload, `CheckpointPayload`. Row 80 names `KeyPositionRecorded`, the leaf a key-position Commit derives for each identity it advances (`09-security-model.md` §9.7.1), whose payload Vector 80 fixes. SCP-401 added the variant and its payload codec. A new `EventType` variant takes the lowest tag above every tag ever allocated, and no tag is reused, a retired tag included.

| Tag | `EventType` variant |
|-----|---------------------|
| 0 | `ContextCreated` |
| 1 | `ContextClosing` |
| 2 | `ContextClosed` |
| 3 | `ContextExpired` |
| 4 | `MemberJoined` |
| 5 | `MemberLeft` |
| 6 | `RoleAssigned` |
| 7 | `TokenRevoked` |
| 8 | `MessageSent` |
| 9 | `OutletRegistered` |
| 10 | `OutletUpdated` |
| 11 | `OutletInvoked` |
| 12 | `OutletVerified` |
| 13 | `OutletInterfaceEstablished` |
| 14 | `GovernanceAction` |
| 15 | `ConsistencyCheckpoint` |
| 16 | retired |
| 17 | `MemberBlocked` |
| 18 | `KeyEpochAdvance` |
| 19 | `MediaSessionStarted` |
| 20 | `MediaSessionEnded` |
| 21 | `PaymentReceived` |
| 22 | `EconomicPolicyChanged` |
| 23 | `SpendingUcanGranted` |
| 24 | `SpendingUcanRevoked` |
| 25 | `GovernanceProposalCreated` |
| 26 | `GovernanceVoteCast` |
| 27 | `GovernanceVoteWithdrawn` |
| 28 | `GovernanceProposalResolved` |
| 29 | `GovernanceConflictDetected` |
| 30 | `GovernanceConflictResolved` |
| 31 | `GovernanceDeadlockRecovery` |
| 32 | `GovernanceActionExecuted` |
| 33 | `EconomicPolicyApplied` |
| 34 | `ProvenanceAttached` |
| 35 | `ProvenanceReceived` |
| 36 | `AdminTransferred` |
| 37 | `CeilingModified` |
| 38 | `CeilingModificationPending` |
| 39 | `ThresholdModified` |
| 40 | `SignerAdded` |
| 41 | `SignerRemoved` |
| 42 | `ChildContextCreated` |
| 43 | `ContextPromoted` |
| 44 | `ContentKeysRotated` |
| 45 | `MemberReset` |
| 46 | `MemberSuspended` |
| 47 | `MemberSuspendedAll` |
| 48 | `MemberUnblocked` |
| 49 | `AccessRestored` |
| 50 | `GovernanceReconfigured` |
| 51 | `GovernanceFreezeExpired` |
| 52 | `HardRateLimitModified` |
| 53 | `EconomicPolicyLocked` |
| 54 | `ContextMigrationStarted` |
| 55 | `OutletRemoved` |
| 56 | `PruningPolicyModified` |
| 57 | `CommitBroadcasted` |
| 58 | `CommitBroadcastPending` |
| 59 | retired |
| 60 | `ContextTombstoned` |
| 61 | `ContextMigrationCancelled` |
| 62 | `TtlExtended` |
| 63 | `TtlExtensionRejected` |
| 64 | `AccessRevoked` |
| 65 | `SpendApproved` |
| 66 | `PaymentCaptureFailed` |
| 67 | `ConsequenceTriggered` |
| 68 | `ConsequenceEnforced` |
| 69 | `ConsequenceEnforcementFailed` |
| 70 | `ConsequenceEscalatedToSuspendAll` |
| 71 | `CommitBroadcastSucceeded` |
| 72 | `CommitBroadcastFailed` |
| 73 | `RecoveryEpochAdvanced` |
| 74 | `AppBound` |
| 75 | `AppUnbound` |
| 76 | `CrossContextOutletInvoked` |
| 77 | `CrossContextDivergenceMarker` |
| 78 | `PseudonymRotationPolicyModified` |
| 79 | `Checkpoint` |
| 80 | `KeyPositionRecorded` |

**MessagePack layout of a signed `Event`.** The seven fields serialize positionally, so an implementer reproduces the bytes without reading Rust: a 7-element array holding the `EventType` variant **name** as a string, the actor DID as a string, the timestamp as an unsigned integer, the sequence as an unsigned integer, the one-element `EventPayload` array holding the payload as a MessagePack binary, the 32-byte `prev_hash` as a 32-element array of unsigned integers, and the 4,732-byte signature field (§9.5) as a MessagePack binary. The signed value is `SHA-256("SCP-EVENT-V1:" || BE16(event_type_tag) || BE32(len(actor_did)) || actor_did || BE64(timestamp) || BE64(sequence) || BE32(len(payload)) || payload || prev_hash)`. This layout and this signed value are the V1 form the code carries today. ADR-066 decision 23 adds `signing_key_id` and `key_state_head` to `Event` and moves its signature to the `"SCP-EVENT-V2:"` preimage of `09-security-model.md` §9.5.2, and SCP-336 changes the code and this vector together. Vector 124 prints the context-leaf form of a leaf under that preimage, the 9-element array `scp_event_log::leaf::Event` encodes.

**The actor and payload identifiers are fixture identifiers.** Each is `SHA-256("SCP test vector identifier <role>")` in the `scp:` text form, with the role in parentheses below (§25.1). The actor identifier is not derived from the signing key: this vector pins the typed-leaf preimage and the RFC 6962 root, not a binding between an identifier and a key.

```
Signing key: the §25.2 reference composite key, context SCP-ACTIVE-SIGNATURE-V1,
             over each event's 32-byte canonical hash
Actor DID:   "scp:gweyicxangesw4cafjfvafnt2cusxvt7nxked4z6356q4fzkmqoa"  (event-log actor)
Context ID:  "ctx-kat"

Events (append order; each prev_hash = previous leaf hash, genesis = [0u8;32]):

  seq 0  AppBound                 ts 1700000000  tag 74
         payload = rmp(AppBoundPayload{ app_did:"scp:n5hzj47neu6axurs4j5c2raqo3bvyxmuhir75dypf5enuktwmzga" (app),
                       app_name:"Scheduler",
                       app_version:"1.0.0", capabilities:["outlet:call:*"] })
         signature: fixture entry "vector_32.event_0", 4729 bytes
           P-384 part, DER (102 bytes):
             30640230159a1576183fb7391e55651e79e2b543034ee120110e395571251112
             d3bf209b3d734bc3225398d21b229a02d4db14a802302ee96b88e7e3e84816c0
             e8fcb647f0ddcf0ce225d8c8cca3beb86da01c647484dd7709c9c14594e02038
             1ad4481cda85
           SHA-256 of the signature field:
             ce1bbbb7e6c0cbbb968e6dba4960675c03d63d58c37c6dcacc4fefd71fe11b1f
         leaf = 0x90c279cba1144364d5e05f096d5d2fb68130fbcca665ca0ef1750792fb5a60c5

  seq 1  SpendApproved            ts 1700000001  tag 65
         payload = rmp(SpendApprovedPayload{ spender:"scp:gugakbvop4hkbtpmivkcnpm6z75kvk5nrk35wnfiwkxn2tv5cegq" (agent),
                       amount:5000,
                       purpose:"inference" })
         signature: fixture entry "vector_32.event_1", 4729 bytes
           P-384 part, DER (102 bytes):
             30640230286282c8c284a1cf8fdc081259361bcf7a21d1cb9fe0e6d83668347e
             5d3d06c0c64c182bb53c46b76a4abd34384925a702305518098387312b8e62ba
             4cdacf142135c9ebe939add3b765a51f2cee298c08046384afc128f6936d5eaa
             8a334dbd123b
           SHA-256 of the signature field:
             344e6f879a47611d05862215227c03cefbade76059ab640414a86adeed45c4bd
         leaf = 0xde27acfbb999ff0aa54caa5ca4f156fa957a74ac7438bdb24fb7d52f0e7bf28c

  seq 2  TtlExtended              ts 1700000002  tag 62
         payload = rmp(TtlExtendedPayload{ old_deadline_unix:1700000000,
                       new_deadline_unix:1800000000, proposal_id:[0xAB;32],
                       consenting_members:["scp:i3cbnrsij6l54zihsollo6mzasshwszcz5uoi6j5a3hv7x4s24ca" (a),
                       "scp:ihyapxk7wahtonmyfkolh4c2sq5vd52u3f477ik3xc5fontsqima" (b)] })
         signature: fixture entry "vector_32.event_2", 4730 bytes
           P-384 part, DER (103 bytes):
             3065023100f75acc109efe8c137f916d5f3f615c194fd1b070815d50dc9284e7
             da682dc7c27a06fa637880cdcbf811996320ace30402301157bbfc1f297b3958
             d903576aae0b54e7c85ab781ac6ea35e0e8198c7fa35284bb950e0e357ce79b0
             6649eb67ccc7de
           SHA-256 of the signature field:
             02f3e5ca728b67136330734390e6f0abb1476ea13492b9e1796ccb10fe838a9b
         leaf = 0xea552266a31e05dfdb85582e77e8d1b9ac81fc17267aa0a5472deefc60041881

  seq 3  RecoveryEpochAdvanced    ts 1700000003  tag 73
         payload = rmp(RecoveryEpochAdvancedPayload{ old_epoch:7, new_epoch:8 })
         signature: fixture entry "vector_32.event_3", 4730 bytes
           P-384 part, DER (103 bytes):
             3065023100e20c5130e500761d22a9c6e47b28f2e7ca3fd0cac0356fabd22bc8
             36424a38ae0d7e28ff6f64f206b3ecf1f377cf218202303f2092aea486f711e2
             898cd170f2d25266df9e34836bd7a4cd9f581df46f780d193be9d778eaeb831f
             9f7db0a91211e5
           SHA-256 of the signature field:
             9d0a17f0eeb063824fbf856bdfe027d417bbfb4a6f414b6459d01ff29c47b8e0
         leaf = 0xe90db8ec3035bb566e0fe46589f274624064b18c18069c9039e097baf878142f

  seq 4  ContextTombstoned        ts 1700000004  tag 60
         payload = rmp(ContextTombstonedPayload{ destination_id:"ctx-dest",
                       migration_proposal_id:[0xCD;32] })
         signature: fixture entry "vector_32.event_4", 4729 bytes
           P-384 part, DER (102 bytes):
             306402305f7b66856a302edd6fe56f490ea8e693abcc8dfec5f3800e7af278ff
             7d5aa94675defe082a33f632ff0a6f1e37a4095b023068d2836f865933763403
             d65a653430e689c820780d03a71fdd54c44ddfe663672b4cbe3812cad49b088d
             0b5d2ceb9fde
           SHA-256 of the signature field:
             519d5bedb25ea1af7e129ce6375511dcfeaf1f31bdeb6bf5cd653aab62739282
         leaf = 0x6c0208c6472fe042b2fe06566f6e626e6dbefe03ebae47f39ec6ec297186d8cc

  seq 5  ConsequenceTriggered     ts 1700000005  tag 67
         payload = b"member_did=scp:ni4vblzmv5aysoj57nmwlnrzkznatwiks2txqtva66hma3sgqneq;rule_index=2;trigger_kind=absence;action_type=suspend"
                   (m)
         signature: fixture entry "vector_32.event_5", 4729 bytes
           P-384 part, DER (102 bytes):
             3064023055673cff2f51fbdde29c9ada3b644aff19104260b552a6aef28d7ad6
             91a5f65a6da98b742620e3f3d80127b9f7ca865c0230131b27dbf946b2d90efe
             67a8a1aa676ca1a1f2e0d5cb6e4beb97fa10af07efa498f67aea43c7cd33f66d
             00caf7f37c09
           SHA-256 of the signature field:
             e68c3e4b5de7bb0b2b0cf4177d07ad8a3ee7e9d5777baddd33b517bdfdf5cfca
         leaf = 0x69caa0a8617a2c639c4416bcdf28c50faf92745416df767fbb45447068f7f076

  seq 6  CommitBroadcastSucceeded ts 1700000006  tag 71
         payload = b"operation=join;attempts=3"
         signature: fixture entry "vector_32.event_6", 4729 bytes
           P-384 part, DER (102 bytes):
             30640230262117f1bf91a2bec5e598fabb29a580d1f566c37156a947f012ae49
             42ce51f8bd595a5bbe7152d562fe2acbc43b00990230157ea52ba04522b2a45e
             06d7734303dafc62b37f09fdd46b9b4cc0308bdf42938515009e2008c3c5681b
             5d32f2c50b18
           SHA-256 of the signature field:
             8ab874e11d4a48014a23e7bf347c495ed63cab2a1e4ea19b4e06fd733d8ad5c5
         leaf = 0xe460837b387557ae06ba501a7e4920bc24f1513a068c6e7ed374a1fe6422e3a9

  seq 7  RoleAssigned             ts 1700000007  tag 6
         payload = rmp(RoleAssignedPayload{ subject_did:"scp:mu3leerpopwlqi4da5g65wgpv5cp4lmvxfpebotmnyugveds37qa" (carol),
                       role:"admin" })
         signature: fixture entry "vector_32.event_7", 4729 bytes
           P-384 part, DER (102 bytes):
             3064023040dd7c295c5314bd3807997842361719b9cb4b17555615a254e87241
             782cea87a7dd3806565d5f1c65ae659b5902920b023032ae20853f1f4e8752b0
             d89b9e5cf2c1c59f6c2300a28c23ca7584c0b28aaa1466b51e9d614ee1313a23
             9f5c859792a9
           SHA-256 of the signature field:
             19f5085ab1d700264e07a2a53447c8290dcee6a54313a66661d052c9a9259243
         leaf = 0x4cd4fee2de5d1e294806d2c2288baad7d7578e169598a8814a328021479474c4

  seq 8  MemberJoined             ts 1700000008  tag 4
         payload = rmp(MembershipChangePayload{ subject_did:"scp:xwseckbpifculwol66dbthmywocvxzfskyzedf2wg6qqr3pywu2q" (dave),
                       role_name:"member" })
         signature: fixture entry "vector_32.event_8", 4729 bytes
           P-384 part, DER (102 bytes):
             306402307170cd090f7320f2a71576bd05ee3e0c9ec14ae280dcb640edb23b55
             ad0841d3aef01a3f63d9588cedf669a6182828fa023038bdde6e7c1530b574da
             5664185914ffb41d05d70b2baae5c6e299b7a9f98a9cff5f60bdbda5451359ec
             8474909bbd13
           SHA-256 of the signature field:
             d82dc615ce5cf59a46b67e4e97b050174a6623addb7867b6769c6da453d168e4
         leaf = 0x5e4c6571afada459d6917296ae526e09fbde3652be243b4bf6acab4cbb7a5fe6

RFC 6962 tree::root over the 9 leaves:
  0x79be704a706e406e17c426c47ba09da5f04c931124ddf142040c5caf3650b064
```

**Only the fixture's signatures reproduce these leaves.** Each leaf hashes the event's signature bytes, and the ML-DSA-87 part of every composite signature draws its own `rnd` (§9.5), so a signer of any class produces a different signature for the same canonical hash and therefore a different leaf and a different root, which is correct behavior and not a conformance failure. A check that reproduces the leaves places each fixture signature in its event. A conformance check for such a signer verifies each event's signature against the signer's public key and compares the root only against a tree it built from its own events.

Regenerate the vector with `python3.12 scripts/gen-test-vectors-p256.py` (§25.1). `crates/scp-event-log/tests/test_vectors.rs` verifies each fixture signature and asserts every leaf and the root.

### Vector 33: Checkpoint Root KAT — deleted 2026-12-19

**This vector is gone and this heading records why.** It pinned the `ConsistencyCheckpoint` root and the `SCP-CHECKPOINT-V1:` hash layout (`23-sync-and-offline-strategy.md` §23.16.1), and members no longer exchange consistency checkpoints. Vector 32 still pins the root it reused. The number 33 is not reused.

### Vector 35: `DataProvenance` -> `provenance_hash` KAT (§24.3.3)

Pins the canonical provenance-hash encoding — `SHA-256(rmp_serde::to_vec(DataProvenance))`, positional MessagePack in struct-declaration field order (§24.3.3). This is the single encoding used by the signed BroadcastEnvelope `provenance_hash` (§5.14.5), the inner-envelope provenance hash, and the FFI event-log `ProvenanceAttached` / `ProvenanceReceived` payloads — so this hash is identical whether computed on a signed path or recorded in an event log. `payment_amount` (an `Amount`) encodes as a **native MessagePack integer** (`uint`) here: ADR-060's decimal-string wire form applies only to human-readable encodings (JSON); binary MessagePack keeps the native `u64`, so ADR-060 changes no byte of this KAT.

```
DataProvenance (all fields populated; field order per §24.2.1):
  source_context:     "ctx-kat-provenance"
  source_type:        Persistent
  counterparties:     ["scp:nog6fhpyfhhmerfnq7ggtjk4m7hme7rkfovqrce2jnecf7tdu54q",
                       "scp:gnv52mckv7p7qq5zgbetmtpnglpjrtr5nurq66dxczjzqs3f2k2a"]
                      (the fixture identifiers alice and bob, §25.1)
  purpose:            Some("kat")
  discovery_method:   SharedContext("ctx-shared")
  age:                300 s
  memory_scope:       Full
  chain_depth:        1
  chain_path:         Some(["ctx-hop-1"])
  payment_amount:     Some(Amount(1000))   # wire: native MessagePack uint 1000 (ADR-060 binary path)
  payment_adapter:    Some("stripe")
  payment_receipt_id: Some([0x11; 32])

provenance_hash = SHA-256(rmp_serde::to_vec(DataProvenance))
  = 0xfa9cbfad74121473e2df010ac3b39f74bc30912d9168bc2efc77a25077ad1c01

Absent-provenance sentinel (ADR-002):
  provenance_hash = SHA-256(0x00)
  = 0x6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d
```

Reference implementation and assertions: `crates/scp-protocol/src/crypto/sender_keys/broadcast.rs` (`vector_35_data_provenance_hash_kat`), which encodes the struct through `rmp_serde`. The generator (§25.1) encodes the same value with its own MessagePack writer and self-gates on this hash.

## 25.9 Key Continuity Fingerprint Vectors (§9.11)

Domain: `"SCP-KEY-CONTINUITY-V1:"`

§9.11 states one construction and it is two-party: the fingerprint covers both parties' 32-byte identifiers, both root sets under the §9.5.1 repeated-field rule, and both `#active` keys. Every key in it is the key's 32-byte `key_id` (§9.5), which is fixed-length and therefore carries no length prefix.

```
fingerprint = SHA-256("SCP-KEY-CONTINUITY-V1:"
                      || id_lo || BE32(count(lo_root)) || lo_root_members || lo_active
                      || id_hi || BE32(count(hi_root)) || hi_root_members || hi_active)
```

`id_lo` is whichever of the two identifiers is lower under unsigned byte comparison, and its whole block comes first.

**The identifiers below are stated constants.** §9.7.4.2 R13 makes an identifier `SHA-256("SCP-KEL-ID-V1:" || inception_signed_preimage)`, and §25.26 derives one from a real inception event. These vectors state each identifier as the SHA-256 of a fixed ASCII string instead, because the fingerprint construction consumes 32 opaque bytes and a stated constant exercises it exactly as a derived identifier would.

### Vector 20: Two-Party Fingerprint

Party A carries a two-member root set; party B carries a one-member root set, which exercises §9.11's rule that a one-member set still carries its `BE32(1)` count.

```
Input:
  identifier_a = SHA-256("SCP test vector identifier A")
               = 0xbcdcea594dbb12037950ee2d0f356300ea8e37d9dfb01b87c6249033e871095e
  identifier_b = SHA-256("SCP test vector identifier B")
               = 0xf30cbaf928e7bd22a3d2f4aecf6573120a0cdddd8600aa685f61e7f72c78e856

  a_root_set (2 members, in the order the key state carries), as key_ids:
    0xcf71de3624556bcbf9f9187c5823d064ca9aacf821816fe091d9f0feb7dfd034
    0x5c9080f5694bbc2d5bfba28a77de9d60205433da2d9da1488819f70a90d354ff
  a_active_key, as its key_id:
    0xbdce45fa0bf503d6e6d827d7bc9d1e56c73fec4403fba5af8a22c3f6bc897e3b

  b_root_set (1 member), as key_ids:
    0xd059d2516fc8f267eacf3644c986856ea2c772cac2a93bcc72afeb983e81feed
  b_active_key, as its key_id:
    0x7a1fc76faa913f9f6843ee966e7135c2844cd994c0b11aa12275074c4a093de0

Ordering: identifier_a < identifier_b, so party A's block comes first.

Preimage (hex, 254 bytes):
  5343502d4b45592d434f4e54494e554954592d56313abcdcea594dbb12037950ee2d0f356300ea8e37d9dfb01b87c6249033e871095e00000002cf71de3624556bcbf9f9187c5823d064ca9aacf821816fe091d9f0feb7dfd0345c9080f5694bbc2d5bfba28a77de9d60205433da2d9da1488819f70a90d354ffbdce45fa0bf503d6e6d827d7bc9d1e56c73fec4403fba5af8a22c3f6bc897e3bf30cbaf928e7bd22a3d2f4aecf6573120a0cdddd8600aa685f61e7f72c78e85600000001d059d2516fc8f267eacf3644c986856ea2c772cac2a93bcc72afeb983e81feed7a1fc76faa913f9f6843ee966e7135c2844cd994c0b11aa12275074c4a093de0

Total: 22 + 32 + 4 + 32 + 32 + 32 + 32 + 4 + 32 + 32 = 254 bytes

Fingerprint:
  0xaed70a7c52cfb5b4990611dd4bac2959c551dec5a5a184d764534a4c76faced0
```

Every key in the preimage is one of the five 32-byte `key_id`s above, so substituting any single key changes the fingerprint. The five keys are the composite keys of the seeds `0x41×32`, `0x42×32`, `0x43×32`, `0x44×32`, and `0x45×32` (§9.5 "Keys from seeds"), and each `key_id` is `SHA-256("SCP-KEY-ID-V1:" ‖ BE8(0x01) ‖ public_key)`.

### Vector 38: Fingerprint Ordering Is Argument-Order Independent

Two parties compute the fingerprint from opposite sides, so each supplies its own block first. §9.11 orders the blocks by the identifiers, never by who is computing, so both parties MUST reach the same value.

```
Input: Vector 20's inputs, with party B supplied first and party A second.

Preimage: byte-identical to Vector 20's 254-byte preimage.

Fingerprint:
  0xaed70a7c52cfb5b4990611dd4bac2959c551dec5a5a184d764534a4c76faced0
```

An implementation that concatenates the caller's own block first computes two different values for one honest pair and raises §9.11's maximum-severity MITM alert against an honest counterparty.

## 25.11 Proposal ID Vectors (§9.5.2)

Domain: `"SCP-PROPOSAL-V2:"`

### Vector 23: Governance Proposal ID

```
Input:
  context_id:   "gov-proposal-context"
  proposer_did: "scp:flrkfgy6ehrwj35ay57p36ldffarlcmh2mj7smr7rauyvpreyqfa"
                (the fixture identifier proposer, §25.1)
  action_bytes: {"AddMember":{"did":"scp:ykcz3x3dycntc6lkxzbe3nixvd7w5c37riaowlh26lczdnc5vmja","role":"member"}}
                (96 bytes — the compact JSON of GovernanceAction::AddMember, whose
                 "did" is the fixture identifier new member, §25.1)
                hex: 0x7b224164644d656d626572223a7b22646964223a227363703a796b637a3378336479636e7463366c6b787a6265336e697876643777356333377269616f776c6832366c637a646e6335766d6a61222c22726f6c65223a226d656d626572227d7d
  anchor_seq:    4
  expires_epoch: 7

Canonical hash input (per §9.5.2 GovernanceProposal ID):
  "SCP-PROPOSAL-V2:"                           (16 bytes)
  || BE32(20) || "gov-proposal-context"         (4 + 20 = 24 bytes)
  || BE32(56) || proposer_did                  (4 + 56 = 60 bytes)
  || BE32(96) || action_bytes                   (4 + 96 = 100 bytes, length-prefixed)
  || BE64(4)                                    (8 bytes — anchor_seq)
  || BE64(7)                                    (8 bytes — expires_epoch)

Total: 16 + 24 + 60 + 100 + 8 + 8 = 216 bytes

Preimage (hex, 216 bytes):
  5343502d50524f504f53414c2d56323a00000014676f762d70726f706f73616c2d636f6e74657874000000387363703a666c726b66677936656872776a3335617935377033366c64666661726c636d68326d6a37736d7237726175797670726579716661000000607b224164644d656d626572223a7b22646964223a227363703a796b637a3378336479636e7463366c6b787a6265336e697876643777356333377269616f776c6832366c637a646e6335766d6a61222c22726f6c65223a226d656d626572227d7d00000000000000040000000000000007

Proposal ID:
  0x2c837cf662a1f1c96736d6f5474d335156c85ff9cef56f458de7f54578873d1f

Note: action_bytes is the canonical JSON serialization of the GovernanceAction
enum (compact, no whitespace — equivalent to serde_json::to_vec in Rust or
json.dumps(separators=(',', ':')) in Python). JSON is used rather than
MessagePack for cross-implementation determinism (see §9.5.2). Field order
matches §9.5.2: context_id, proposer_did, action_bytes, anchor_seq,
expires_epoch.
```

Before 2026-09-10 this vector carried `0xdeadbeef01020304` labelled a placeholder, together with a note telling a later author to substitute real JSON. Those eight bytes are not a JSON serialization of any `GovernanceAction`, so the vector pinned no proposal ID and its stated 85-byte total measured a preimage no conforming producer builds. The `AddMember` action above is a real variant of the enum §9.5.2 names, stated literally, so this vector now derives from its own printed inputs. The domain separator is 16 ASCII bytes, not the 17 the vector previously stated.

## 25.12 HPKE Key Distribution Vectors

These vectors verify the domain separation between sender key and access key HPKE operations.

### Vector 24: Sender Key HPKE Info String

```
Input:
  context_id: "hpke-test-context"
  sender_did: "scp:jx35aojrkpxu2pjy7k6v6blpsotz5iakm7yui2t3rc6lmthfcbpa"
              (the fixture identifier hpke sender, §25.1)
  epoch:      42

Info string (concatenated bytes):
  "scp-sender-key-v1"                     (17 bytes)
  || BE32(17) || "hpke-test-context"       (4 + 17 = 21 bytes)
  || BE32(56) || sender_did              (4 + 56 = 60 bytes)
  || BE64(42)                              (8 bytes)

Total: 17 + 21 + 60 + 8 = 106 bytes

Info string (hex, 106 bytes):
  0x7363702d73656e6465722d6b65792d76310000001168706b652d746573742d636f6e74657874000000387363703a6a783335616f6a726b70787532706a79376b367636626c70736f747a3569616b6d377975693274337263366c6d74686663627061000000000000002a
```

Note: the sender key info string uses 4-byte BE length-prefixed context_id and sender_did fields, matching the access key info string structure. Length prefixes prevent boundary-shift collisions with adversarial inputs.

### Vector 25: Access Key HPKE Info String

```
Input:
  context_id: "hpke-test-context"
  member_did: "scp:4ggxxxop37nk6djtrfoclzjx6s7bi44zcsf6v4qit2zpoctr5tea"
              (the fixture identifier hpke member, §25.1)
  epoch:      42

Info string (concatenated bytes):
  "scp-access-key-v1"                     (17 bytes)
  || BE32(17) || "hpke-test-context"       (4 + 17 = 21 bytes)
  || BE32(56) || member_did              (4 + 56 = 60 bytes)
  || BE64(42)                              (8 bytes)

Total: 17 + 21 + 60 + 8 = 106 bytes

Info string (hex, 106 bytes):
  0x7363702d6163636573732d6b65792d76310000001168706b652d746573742d636f6e74657874000000387363703a3467677878786f7033376e6b36646a7472666f636c7a6a78367337626934347a637366367634716974327a706f63747235746561000000000000002a
```

Note: Both the sender key and access key info strings use 4-byte BE length-prefixed context_id and DID fields. Domain separation between the two is provided by distinct prefix strings (`"scp-sender-key-v1"` vs `"scp-access-key-v1"`), which ensures the two info strings can never collide even with adversarial inputs.

Both prefixes are 17 ASCII bytes. Before 2026-09-10 these two vectors stated an 18-byte prefix and a total one byte longer than their fields, so an implementer following §25.17 step 3 would have read a correct encoding as wrong.

**Neither vector prints a KEM output.** These two vectors pin the `info` strings and the domain separation between them, which is what §9.16.2 and §9.17.1 fix. The seal itself is HPKE base mode with MLKEM1024-P384, HKDF-SHA384 and AES-256-GCM (§9.5), and Vector 154 prints its known-answer bytes, so no vector here restates them.

## 25.13 Attestation Signing Vectors (§3.5.2, §9.5.1)

Domain: `"SCP-IDENTITY-LINK-ATTESTATION-V1:"`

### Vector 26: Identity Link Attestation Signature

The signing payload uses the canonical hash construction from §9.5.1 with domain separator `"SCP-IDENTITY-LINK-ATTESTATION-V1:"`. Fields are serialized in a fixed order. Sub-structures (`claim`, `evidence`, `revocation_status`) are serialized as MessagePack (`rmp_serde::to_vec_named`, sorted-key encoding) and included as variable-length byte fields.

Note: this is the *signature* construction (used by `verify_signature`). The *attestation ID* uses a different domain separator (`"SCP-ATTESTATION-ID-V1:"`) and different fields — see `compute_id()` in `attestation.rs`.

```
Input:
  id:                "att-001"
  attestation_type:  "identity_link"
  issuer:            "scp:mhe6nmpij74wrgb46ngrakeetnlycmnfmcgppkfqqufyl7kkl3ia"
                     (the fixture identifier issuer, §25.1)
  subject:           the issuer's identifier (same as issuer for self-attestation)
  issued_at:         1700000000
  expires_at:        absent (no expiry — use absent sentinel)
  claim:             AttestationClaim { platform: "google.com", platform_handle: "alice@gmail.com",
                       platform_id: None, link_type: "self_attestation" }
  evidence:          AttestationEvidence { method: "oauth", proof: "{\"provider\":\"google.com\",\"subject_id\":\"12345\",\"verified_at\":1700000000}",
                       verified_at: 1700000000, verifier_did: None }
  revocation_status: RevocationStatus::Active

Canonical hash input:
  "SCP-IDENTITY-LINK-ATTESTATION-V1:"         (33 bytes, no length prefix)
  || BE32(7)   || "att-001"                    (4 + 7 = 11 bytes — id)
  || BE32(13)  || "identity_link"              (4 + 13 = 17 bytes — attestation_type)
  || BE32(56)  || issuer                     (4 + 56 = 60 bytes — issuer)
  || BE32(56)  || subject                    (4 + 56 = 60 bytes — subject)
  || BE64(1700000000)                          (8 bytes — issued_at)
  || SHA-256(0x00)                              (32 bytes, raw — no length prefix — absent expires_at sentinel)
  || BE32(80)  || msgpack(claim)               (4 + 80 = 84 bytes — claim as MessagePack)
  || BE32(110) || msgpack(evidence)            (4 + 110 = 114 bytes — evidence as MessagePack)
  || BE32(7)   || msgpack(revocation_status)    (4 + 7 = 11 bytes — revocation_status as MessagePack)

Total: 33 + 11 + 17 + 60 + 60 + 8 + 32 + 84 + 114 + 11 = 430 bytes

MessagePack sub-structures (name-keyed maps; a `None` field is omitted, so
`platform_id` and `verifier_did` do not appear):

  msgpack(claim), 80 bytes:
    0x83a8706c6174666f726daa676f6f676c652e636f6daf706c6174666f726d5f68616e646c65af616c69636540676d61696c2e636f6da96c696e6b5f74797065b073656c665f6174746573746174696f6e

  msgpack(evidence), 110 bytes:
    0x83a66d6574686f64a56f61757468a570726f6f66d9477b2270726f7669646572223a22676f6f676c652e636f6d222c227375626a6563745f6964223a223132333435222c2276657269666965645f6174223a313730303030303030307dab76657269666965645f6174ce6553f100

  msgpack(revocation_status), 7 bytes:
    0xa6416374697665

Preimage (hex, 430 bytes):
  5343502d4944454e544954592d4c494e4b2d4154544553544154494f4e2d56313a000000076174742d3030310000000d6964656e746974795f6c696e6b000000387363703a6d6865366e6d70696a37347772676234366e6772616b6565746e6c79636d6e666d636770706b6671717566796c376b6b6c336961000000387363703a6d6865366e6d70696a37347772676234366e6772616b6565746e6c79636d6e666d636770706b6671717566796c376b6b6c336961000000006553f1006e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d0000005083a8706c6174666f726daa676f6f676c652e636f6daf706c6174666f726d5f68616e646c65af616c69636540676d61696c2e636f6da96c696e6b5f74797065b073656c665f6174746573746174696f6e0000006e83a66d6574686f64a56f61757468a570726f6f66d9477b2270726f7669646572223a22676f6f676c652e636f6d222c227375626a6563745f6964223a223132333435222c2276657269666965645f6174223a313730303030303030307dab76657269666965645f6174ce6553f10000000007a6416374697665

Canonical hash SHA-256(preimage) (32 bytes):
  0x7c30340a9e30605a1569b44e5f5bf9902b7b79246f9984c858c1d5b13a8bd66f

Composite signature, the issuer's `#active` key, the reference composite key (§25.2), context SCP-ACTIVE-SIGNATURE-V1, over the preimage above
(ML-DSA-87 rnd = SHA-256("SCP test vector rnd vector_26")):
  signature length: 4730 bytes
  P-384 part, DER (103 bytes):
    30650231008f652c3fda75c95d6471bacaddbd5afc06abc9731020036612a8a6
    1d183523a4f4e196b49d4c99256a018425da91d7cd02300455a37e0228b23fa6
    b658a5ec4b3d77414c1c7176a898f2c7eeab2d6bffa8ec2c28816f08d5bef008
    425a9ddfc3c980
  SHA-256 of the 4,732-byte signature field, fixture entry "vector_26":
    d6250a07d9e038ad402cf0d9d458e4bfba7d05d765185eb3e7aa1816598dfea4

Verification vector:
  public key: the reference composite key (§25.2)
  message:    the preimage above
  context:    SCP-ACTIVE-SIGNATURE-V1
  signature:  fixture entry "vector_26"
  verdict:    accept
```

The issuer's `#active` key signs the whole preimage, never its SHA-256 (§9.5). **What an implementation matches.** No signer reproduces the signature bytes above, because the ML-DSA-87 part of every composite signature draws its own `rnd` (§9.5); §25.1 fixes one `rnd` so that the printed bytes are stable. A conformance check verifies the fixture's signature against the signing key, the preimage and the context string, refuses it under any other context string, and verifies a signature its own signer made over the same preimage. Before 2026-09-10 this vector printed no hash at all and told the reader to compute one from the Rust reference implementation, so it pinned nothing an independent implementer could check.

## 25.14 Pseudonymization Vectors (§24.3.5)

Domain: `"SCP-PSEUDONYM-V1:"`

### Vector 27: DID Pseudonymization

`pseudonymize_did` derives a context-scoped pseudonym from a DID, context ID, and a pseudonym key using the canonical hash construction.

```
Input:
  pseudonym_key:  0x746573742d70736575646f6e796d2d6b6579 ("test-pseudonym-key", 18 bytes)
  context_id:     "test-context-01"
  did:            "scp:op44kdck7awcy7szako3hn72h4himmwiez3ongmzxlcao3syf7na"
                  (the fixture identifier pseudonymized member, §25.1)

Canonical hash input:
  "SCP-PSEUDONYM-V1:"                           (17 bytes, no length prefix)
  || BE32(18)  || "test-pseudonym-key"           (4 + 18 = 22 bytes)
  || BE32(15)  || "test-context-01"              (4 + 15 = 19 bytes)
  || BE32(56)  || did                           (4 + 56 = 60 bytes)

Total: 17 + 22 + 19 + 60 = 118 bytes

Expected SHA-256:
  0x8fac3766eee1f083b0e52ee261c3ae79773ceed3dc1fb36ed171cbe91022fa60

Result: did:pseudo:8fac3766eee1f083b0e52ee261c3ae79773ceed3dc1fb36ed171cbe91022fa60
```

The pseudonym is deterministic: the same (key, context, DID) triple always produces the same pseudonym. Different keys or contexts produce unrelated pseudonyms for the same DID.

## 25.15 Outlet Interface Offer ID Vectors (§6.2.0.1)

Domain: `"SCP-OFFER-ID-V1:"`

### Vector 28: Outlet Interface Offer ID

`compute_offer_id` derives a deterministic 32-byte offer ID from the source context, outlet ID, target context, and timestamp.

```
Input:
  source_context:  "source-ctx-01"
  outlet_id:         "outlet-abc123"
  target_context:  "target-ctx-02"
  timestamp:       1700000000

Canonical hash input:
  "SCP-OFFER-ID-V1:"                            (16 bytes, no length prefix)
  || BE32(13) || "source-ctx-01"                 (4 + 13 = 17 bytes)
  || BE32(13) || "outlet-abc123"                 (4 + 13 = 17 bytes)
  || BE32(13) || "target-ctx-02"                 (4 + 13 = 17 bytes)
  || BE64(1700000000)                            (8 bytes)

Total: 16 + 17 + 17 + 17 + 8 = 75 bytes

Expected SHA-256:
  0xea9ce09b497405e8c160c8d0d57067c726092866f6d1ec541e8e6081a5328733
```

## 25.16 Attestation ID Vectors (§3.5.2)

Domain: `"SCP-ATTESTATION-ID-V1:"`

### Vector 29: Attestation ID Computation

`compute_id` derives a deterministic attestation ID from the issuer DID, platform, platform handle, and issuance timestamp. Note: this uses a *different* domain separator from the attestation *signature* construction in §25.13.

```
Input:
  issuer:           "scp:mhe6nmpij74wrgb46ngrakeetnlycmnfmcgppkfqqufyl7kkl3ia"
                    (the fixture identifier issuer, §25.1)
  platform:         "google.com"
  platform_handle:  "alice@gmail.com"
  issued_at:        1700000000

Canonical hash input:
  "SCP-ATTESTATION-ID-V1:"                      (22 bytes, no length prefix)
  || BE32(56)  || issuer                        (4 + 56 = 60 bytes)
  || BE32(10)  || "google.com"                   (4 + 10 = 14 bytes)
  || BE32(15)  || "alice@gmail.com"              (4 + 15 = 19 bytes)
  || BE64(1700000000)                            (8 bytes)

Total: 22 + 60 + 14 + 19 + 8 = 123 bytes

Expected SHA-256:
  0xe742f0c58ad19c527626b51608d3d8ef2a4093188fa98f1a70041f7b59044ce2
```

## 25.17 Verification Procedure

To verify an implementation against these test vectors:

1. **SHA-256 sanity check.** Compute `SHA-256("")` and verify it equals `0xe3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`. If this fails, the SHA-256 implementation is broken.

2. **Key sanity check.** Load each reference seed (§25.2), derive its composite key under §9.5 "Keys from seeds", and verify the key's SHA-256, P-384 part and `key_id` against the values §25.2 prints. Derive the P-256 scalar and public key under the seed-to-scalar rule and verify them too. If one fails, the ML-DSA-87 or P-384 key generation, the HKDF, or the reading of a derivation rule is broken.

3. **Encoding verification.** For each vector, construct the canonical byte sequence from the specified inputs using the encoding rules in §9.5.1. Compare the byte sequence length against the expected total. If lengths differ, the encoding is wrong.

4. **Hash verification.** Compute SHA-256 of each canonical byte sequence. Compare against the expected hash the vector prints.

5. **Signature verification.** For signed structures, verify the fixture's signature (§25.1) against the vector's composite key, the whole preimage and the context string the vector names, and confirm the verifier refuses it under every other context string of §9.5, and refuses it with the P-384 part's `s` replaced by `n − s` (§9.5's low-`s` rule). Then sign the preimage with your own signer and **verify the signature your signer produced against the same key, preimage and context**, and **confirm that its P-384 part carries the low `s`** (§9.5), because a substrate that returns the high form leaves that conversion to the code around it. No signer reproduces the printed bytes, because ML-DSA-87 draws its own `rnd`.

5a. **Point validation.** Confirm your parser applies §9.5's key-validation criterion to every wire-read key before that key reaches any signature verification and any key agreement. §25.2's three composite keys are the positive cases; flip the final byte of the tertiary composite key's P-384 part to obtain an off-curve negative case.

6. **Padding verification.** For each padding vector, construct the padded output and verify the total length matches the expected bucket size. Strip the padding and verify the original payload is recovered.

7. **Merkle tree verification.** Construct trees incrementally and verify the root hash matches after each append. Verify inclusion proofs for specific leaves.

## 25.18 Generating Reference Outputs

§25.1 names the generator, states how to run it, states which values it produces, and states which published known-answer tests it checks itself against. A value printed above that the generator does not reproduce is a defect in this section.

**One shipped artifact still carries the superseded signature algorithm.** `tests/conformance/vectors/outlet_streaming_saga_vectors.json` carries the values these vectors printed before 2026-09-10, under the algorithm §9.5 of the security-model spec superseded on that date. The artifact flow puts the spec first, so this section is the authority for every byte above until that artifact is regenerated on the composite signature of §9.5, and an implementer comparing against it today reproduces the superseded values. The outlet registration fixture of §25.24 is regenerated on the composite signature. `outlet_streaming_saga_vectors.json` also pins, as `expected_signature_hex`, one 64-byte signature over a streaming receipt's digest, a form `06-cross-context-communication.md` §6.2.4 and §6.2.5 no longer define: a target context's operators sign that digest with record signatures, `BE32(k) ‖ k × record_sig`. §25.22 and that spec are authoritative for a streaming receipt until that artifact is regenerated.

Independent implementations SHOULD run the generator, compare its output against the values printed above, and then embed those outputs in their own test suites.

## 25.19 Per-Context Pseudonym Derivation Vectors (§9.10.4, §9.10.4.A, §9.10.4.1)

These vectors pin the **software-custody** per-context pseudonym derivation. Software custody is cross-platform deterministic: every SDK (Rust, Swift, Kotlin, TypeScript, Python) MUST reproduce the exact public-key bytes below for the same identity seed, `context_id`, and epoch. Under the §9.10.4.A native interim, native software custody reproduces them when the 32-byte `identity_scalar` below is held as the identity's Ed25519 seed; the Rust, Swift and Kotlin KATs install it that way in the custody under test. The TypeScript and Python KATs pass it to the software-host export `p256_software_pseudonym_point`, which runs the production derivation and returns the point. The v1 routing id that each bridge's callback adapter computes from the Vector 30 point is asserted per bridge: for PyO3 and UniFFI by a Rust test, and for napi, whose Rust unit tests cannot host a JavaScript callback, by a TypeScript test that runs through the addon (the tests are named below). **Hardware custody** (Secure Enclave, Android Keystore TEE, HSM) is device-local by design — the `pseudonym_secret` is a device-local secret generated inside the hardware boundary, so hardware pseudonyms are NOT expected to match these values and are NOT cross-device deterministic (§9.10.4.A).

Derivation recipe (all implementations agree):

```
identity_scalar = the 32-byte P-256 private scalar (§25.2 states how a seed
                  becomes one; §9.10.4.A names this value as the HKDF input)

pseudonym_secret = HKDF-SHA256(
  ikm  = identity_scalar (32 bytes),
  salt = "scp-pseudonym-secret-v1",
  info = "",                                   (empty)
  len  = 32
)

# v1 (static):
context_seed_v1 = HMAC-SHA256(pseudonym_secret, context_id || "scp-pseudonym")

# v2 (rotatable, BE64 epoch):
context_seed_v2 = HMAC-SHA256(pseudonym_secret, context_id || BE64(epoch) || "scp-pseudonym-v2")

# seed-to-scalar (FIPS 186-5 A.2.1, extra random bits — §9.10.4):
scalar_input = HKDF-Expand-SHA256(context_seed, "SCP-PSEUDONYM-P256-V1", 48)
d            = (int(scalar_input) mod (n - 1)) + 1
pseudonym_public_key = d·G   (33-byte compressed; d is discarded)

# routing id (every routing field carries this, never the point):
pseudonym_routing_id = SHA-256("scp-pseudonym-routing-v1:" || pseudonym_public_key)
```

The 32-byte `context_seed` is the HKDF-Expand input of the seed-to-scalar rule, never a scalar in its own right: §9.10.4 forbids reducing it directly, which biases the low-order scalars, and forbids reject-and-retry, which makes the derivation diverge across implementations that draw retries differently. The HMAC `data` is plain concatenation with NO length prefixes — these are fixed-format internal inputs, and the domain-separator suffix (`"scp-pseudonym"` vs `"scp-pseudonym-v2"`) plus the fixed 8-byte BE64 epoch make the encoding unambiguous.

The two vectors below take a 32-byte identity **seed** as their stated input and turn it into the identity scalar by the §25.2 rule, so each vector derives from bytes it prints.

### Vector 30: Pseudonym Derivation — identity seed 0x01×32

```
Input:
  identity_seed:         0x0101010101010101010101010101010101010101010101010101010101010101
  context_id:            "context-alpha"  (0x636f6e746578742d616c706861, 13 bytes)
  epoch (v2):            1

Identity scalar (§25.2 seed-to-scalar, label "SCP-TEST-VECTOR-KEY-V1"):
  0x32c69e4a096fadd1a8d0a21e0a97f124d5c4c8c5b15b96027beadb91c2f3ec64

Expected pseudonym_secret:
  0xb88e781bb954a6681abc9016f8f69939f0e624311aeaa7e8f1b145857f58de82

Expected context_seed_v1:
  0x47ea801c24e8a4d577f04837eca0674fbbf160127fa2d1a4bb1420150b0a048b

Expected v1 pseudonym public key (33-byte compressed):
  0x0367e9d3809d6f9bc6854132aff27c2a399463bb516db76f844d79a7b0453c8f72

Expected v1 pseudonym_routing_id:
  0xb7faa05dea2cef1b7aff6a48fa5b7b9ffe217b25f3152d78d597bb9078e98307

Expected context_seed_v2 (epoch = 1):
  0x6ab63aa150992ff032f6963c31dc9f5a8bd4e9518516f9fbd3bea7bc07f64b38

Expected v2 pseudonym public key (epoch = 1, 33-byte compressed):
  0x0276c50b92dacbe6ae1a3761d007b7fe75016a4c076f214694c95d13162ff24479

Expected v2 pseudonym_routing_id (epoch = 1):
  0xb19754a5e88c993683f99e48646ba518cba80dec0693f920c5671263650b6ae9
```

### Vector 31: Pseudonym Derivation — identity seed 0x9d,0x01..0x1f

```
Input:
  identity_seed:         0x9d0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
  context_id:            "context-alpha"  (0x636f6e746578742d616c706861, 13 bytes)
  epoch (v2):            1

Identity scalar (§25.2 seed-to-scalar, label "SCP-TEST-VECTOR-KEY-V1"):
  0x65d56a863d03d31ea15ade82f677058d5bbe53afedc6ff7d2b8846aa25a1bc2b

Expected pseudonym_secret:
  0x17ef25ad3e5be8adad38c4c5a1c68d3daca80015e81bdcae2ae8940645774739

Expected context_seed_v1:
  0x5157d14a2362044199ba88d66d6a52a4bfbe0598ebe921c5fb9c362d3bebaedd

Expected v1 pseudonym public key (33-byte compressed):
  0x0239f7c3213f3567183fd2fcf7aec6c884bc70e0e694c42053284a4b5ebef4fe2d

Expected v1 pseudonym_routing_id:
  0xcab5ff45d21b6d0425fa7657e89fc68514965cbb4ca2b9549f4ccf430d581e7c

Expected context_seed_v2 (epoch = 1):
  0x8133a9d716dcbe729b1f447ac0efccf3795e8bf28da2db4744090d0316ead730

Expected v2 pseudonym public key (epoch = 1, 33-byte compressed):
  0x037967cfe8d3111cdd72288ea3f444c15b710300323162fec63ca9036af73754e3

Expected v2 pseudonym_routing_id (epoch = 1):
  0x3c0ac4dec86c0dafe38195a7b66cdfec6b0ae0d44834c6e8b6b6129e097b5e27
```

`spec_25_19_vectors_30_31` in `crates/scp-crypto/src/pseudonym.rs` (the wasm-safe home of the derivation, ADR-057 Option A) and `pseudonym_derivation_matches_golden_vectors` in `crates/scp-client-wasm/tests/pseudonym_derivation_cross_target_kat.rs` assert every value above, routing ids included, on native and on `wasm32`. `scripts/gen-test-vectors-p256.py` emits them. `test_software_pseudonym_point_reproduces_spec_25_19` in `bindings/python/tests/test_p256_host_helpers.py` and the matching test in `bindings/typescript/tests/p256-host-helpers.test.ts` assert the four points through the bridge exports. The Vector 30 v1 routing id is asserted through each bridge's callback adapter: for PyO3 by `callback_pseudonym_routing_id_is_spec_25_19_vector_30` in `crates/scp-ffi/src/custody.rs`, for UniFFI by `callback_pseudonym_routing_id_is_spec_25_19_vector_30` in `crates/scp-ffi/uniffi/src/bridge.rs`, and for napi by the test "the host receives the caller's context and epoch unchanged and the bridge returns the §25.19 Vector 30 routing ids" in `bindings/typescript/tests/custody-bridge-checks.test.ts`, which drives the addon's `TestingCallbackCustody`.

### Vector 36: `PseudonymAnnouncement` wire format + classifier decisions (§9.10.4)

These vectors pin the on-the-wire **pseudonym announcement** — the `MessagePack` payload a member broadcasts on the shared bootstrap channel to teach peers their per-context routing ID — and the pure §9.10.4 accept/reject classifier that both the native orchestrator and the in-browser client run over an inbound announcement. Because the announcement type and the classifier live in the wasm-safe `scp-protocol::context::pseudonym` module (ADR-057 T-1), native and `wasm32` MUST produce byte-identical wire bytes and identical accept/reject decisions.

**Wire format.** `PseudonymAnnouncement` is serialized with `rmp_serde::to_vec_named` — a name-keyed `MessagePack` map with three fields, in declaration order: `tag` (string), `member_did` (string), `pseudonym` (32-byte `serde_bytes` binary). **The `pseudonym` field carries the 32-byte per-context pseudonym routing id**, `SHA-256("scp-pseudonym-routing-v1:" || context_pseudonym)` over the 33-byte compressed pseudonym public key (§9.10.4 of the security-model spec), and never the point itself; that is why it is 32 bytes and why the reserved-value comparisons below, against `[0;32]` and against the two other routing ids, compare values of one width. The `0x42 × 32` value this vector carries is an opaque fixture routing id and is not derived from Vectors 30 or 31. No `usize`, no float, no map-iteration order, so a fixed value re-encodes deterministically and target-independently.

```
Input:
  tag:        "\0scp:pseudonym-announce:v1"   (PSEUDONYM_ANNOUNCEMENT_TAG, 26 bytes, NUL-prefixed)
  member_did: "scp:z5glr2inbuzd33xrfkdgpjejz4x7z4r2jxcsfvdxbwtgoi73xx2q"
              (the fixture identifier announcing member, §25.1; 56 bytes)
  pseudonym:  0x42 × 32

MessagePack layout:
  0x83                                   fixmap, 3 entries
  0xa3 "tag"                             key
  0xba <26 bytes>  "\0scp:pseudonym-announce:v1"   str8 value (NUL-prefixed magic tag)
  0xaa "member_did"                      key
  0xd9 0x38 <56 bytes> "scp:z5gl…xx2q"    str8 value
  0xa9 "pseudonym"                        key
  0xc4 0x20 <32 bytes> 0x42×32            bin8 value (serde_bytes)

Expected bytes (hex, single continuous string):
  83a3746167ba007363703a70736575646f6e796d2d616e6e6f756e63653a7631aa6d656d6265725f646964d9387363703a7a35676c7232696e62757a6433337872666b6467706a656a7a3478377a3472326a78637366766478627774676f69373378783271a970736575646f6e796dc4204242424242424242424242424242424242424242424242424242424242424242
```

**Classifier decisions.** `classify_pseudonym_announcement(plaintext, sender_did, context_id, registry)` returns a `PseudonymAnnouncementDecision` over the four-step §9.10.4 validation. The reject `reason` strings are stable `&'static str`s and are part of this vector — a change to any is wire-observable:

| Case | `sender_did` | payload / registry | Decision | `reason` |
|------|--------------|--------------------|----------|----------|
| ordinary app data | member | `b"hello world"` / `Some({})` | `NotAnnouncement` | — |
| legitimate announce | member | golden announce (member, `0x42×32`) / `Some({})` | `Accept { member, 0x42×32 }` | — |
| sender mismatch | member | announce claims `other` / `Some({})` | `Rejected` (carries `claimed_did = other`) | `pseudonym announcement member_did does not match sender` |
| reserved value | member | announce with `[0;32]` **or** `context_routing_id(ctx)` **or** `broadcast_routing_id(ctx)` / `Some({})` | `Rejected` | `pseudonym announcement uses a reserved routing ID` |
| broadcast context | member | golden announce / `None` | `Rejected` | `pseudonym announcement received on broadcast context` |
| cross-DID collision | member | golden announce / `Some({other → 0x42×32})` | `Rejected` | `pseudonym announcement collides with another member's routing ID` |

where `member = "scp:z5glr2inbuzd33xrfkdgpjejz4x7z4r2jxcsfvdxbwtgoi73xx2q"` (the fixture identifier announcing member), `other = "scp:ur5v4nca7x4lfagd2fojmjydguxwjwvfz2tur63s3x3k5vvqmppa"` (the fixture identifier other member), and `ctx = "ctx-adr057-pseudonym-kat"`.

This vector is mechanically enforced on BOTH native and `wasm32` by `pseudonym_wire_and_classifier_match_golden_vectors` in `crates/scp-client-wasm/tests/pseudonym_cross_target_kat.rs` (native `#[test]` + `#[wasm_bindgen_test]`, run under `wasm-pack test --node`): `native == golden` and `wasm == golden` together prove `native == wasm` (ADR-057 T-1 / Prerequisite 5). The pure predicate + classifier unit tests also live in `crates/scp-protocol/src/context/pseudonym.rs`.

### Vector 58: `PseudonymAnnouncementV2` rotation announcement wire format + classifier decisions (§9.10.4.1)

These vectors pin the v2 **rotation announcement** that a member of a context with a rotation policy publishes on the shared bootstrap channel after each rotation, and the decisions of the §9.10.4.1 receipt-ordering rule that runs after the four §9.10.4 checks of Vector 36. The number 37 belongs to the KeyPackage attestation vector in §25.23, and the numbers 39 and 40 belong to the vectors §25.25 deleted, so this vector takes the next unused number.

**Wire format.** A sender serializes `PseudonymAnnouncementV2` the way Vector 36 serializes v1, with `rmp_serde::to_vec_named`: a name-keyed MessagePack map with four fields in declaration order, `tag` (string), `member_did` (string), `pseudonym_epoch` (u64), and `routing_id` (32-byte `serde_bytes` binary). The encoder writes `pseudonym_epoch` in MessagePack's shortest unsigned-integer form, so epoch 1 is the single byte `0x01` and epoch 2^32 is `0xcf` followed by eight big-endian bytes. The `0x43 × 32` value is an opaque fixture routing ID, distinct from Vector 36's `0x42 × 32` and not derived from Vectors 30 or 31. The fixture identifier announcing member is the `member_did` of Vector 36.

```
Input (golden, epoch 1):
  tag:             "\0scp:pseudonym-announce:v2"   (26 bytes, NUL-prefixed)
  member_did:      "scp:z5glr2inbuzd33xrfkdgpjejz4x7z4r2jxcsfvdxbwtgoi73xx2q"
                   (the fixture identifier announcing member, §25.1; 56 bytes)
  pseudonym_epoch: 1
  routing_id:      0x43 × 32

MessagePack layout:
  0x84                                        fixmap, 4 entries
  0xa3 "tag"                                  key
  0xba <26 bytes> "\0scp:pseudonym-announce:v2"   fixstr value
  0xaa "member_did"                           key
  0xd9 0x38 <56 bytes> "scp:z5gl…xx2q"         str8 value
  0xaf "pseudonym_epoch"                      key
  0x01                                        positive fixint value
  0xaa "routing_id"                           key
  0xc4 0x20 <32 bytes> 0x43×32                 bin8 value (serde_bytes)

Expected bytes (hex, 163 bytes, single continuous string):
  84a3746167ba007363703a70736575646f6e796d2d616e6e6f756e63653a7632aa6d656d6265725f646964d9387363703a7a35676c7232696e62757a6433337872666b6467706a656a7a3478377a3472326a78637366766478627774676f69373378783271af70736575646f6e796d5f65706f636801aa726f7574696e675f6964c4204343434343434343434343434343434343434343434343434343434343434343

Input (epoch 2^32 = 4294967296; every other field as above):
  pseudonym_epoch value bytes: 0xcf 0x0000000100000000   uint64

Expected bytes (hex, 171 bytes, single continuous string):
  84a3746167ba007363703a70736575646f6e796d2d616e6e6f756e63653a7632aa6d656d6265725f646964d9387363703a7a35676c7232696e62757a6433337872666b6467706a656a7a3478377a3472326a78637366766478627774676f69373378783271af70736575646f6e796d5f65706f6368cf0000000100000000aa726f7574696e675f6964c4204343434343434343434343434343434343434343434343434343434343434343
```

`scripts/` holds no generator for these bytes. The Python `msgpack` package produced both strings from the inputs above, and the same encoding run reproduces the Vector 36 bytes, which checks that it matches `rmp_serde::to_vec_named` on this field layout.

**Classifier decisions.** The classifier takes the plaintext, the authenticated MLS sender, the context ID, the receiver's registry (`None` for a broadcast context), and the receiver's own routing IDs (its current routing ID, plus every routing ID on its query-only list, `09-security-model.md` §9.10.4.1). A registry record is written `(epoch, routing_id)`, with epoch `—` for a record a v1 announcement wrote. The decision is one of four: `NotAnnouncement`, `Accept` (carrying the member, the epoch or none, and the routing ID, which replace the member's record), `Unchanged` (an idempotent re-announcement; the registry stays as it is), or `Rejected` with a stable `reason`. The four §9.10.4 reasons of Vector 36 keep their strings, and the two ordering reasons below are new. Like Vector 36's strings, each `reason` string is part of this vector, so a change to one is wire-observable:

| Case | `sender_did` | payload / registry / receiver's own routing IDs | Decision | `reason` |
|------|--------------|--------------------------------------------------|----------|----------|
| first v2, no record | member | golden v2 (epoch 1, `0x43×32`) / `Some({})` / `{}` | `Accept { member, 1, 0x43×32 }` | — |
| v2 over a v1 record | member | golden v2 / `Some({member → (—, 0x42×32)})` / `{}` | `Accept { member, 1, 0x43×32 }` | — |
| higher epoch | member | golden v2 / `Some({member → (0, 0x44×32)})` / `{}` | `Accept { member, 1, 0x43×32 }` | — |
| same epoch, same value | member | golden v2 / `Some({member → (1, 0x43×32)})` / `{}` | `Unchanged` | — |
| same epoch, other value | member | golden v2 / `Some({member → (1, 0x44×32)})` / `{}` | `Rejected` | `pseudonym announcement epoch does not advance the recorded epoch` |
| lower epoch | member | golden v2 / `Some({member → (2, 0x44×32)})` / `{}` | `Rejected` | `pseudonym announcement epoch does not advance the recorded epoch` |
| v1 after v2 | member | Vector 36 golden v1 (`0x42×32`) / `Some({member → (1, 0x43×32)})` / `{}` | `Rejected` | `pseudonym v1 announcement follows a recorded v2 announcement` |
| v1 over v1 | member | Vector 36 golden v1 / `Some({member → (—, 0x44×32)})` / `{}` | `Accept { member, —, 0x42×32 }` | — |
| sender mismatch | member | golden v2 except `member_did = other` / `Some({})` / `{}` | `Rejected` (carries `claimed_did = other`) | `pseudonym announcement member_did does not match sender` |
| reserved value | member | golden v2 except `routing_id` = `[0;32]` **or** `context_routing_id(ctx)` **or** `broadcast_routing_id(ctx)` / `Some({})` / `{}` | `Rejected` | `pseudonym announcement uses a reserved routing ID` |
| broadcast context | member | golden v2 / `None` / `{}` | `Rejected` | `pseudonym announcement received on broadcast context` |
| cross-DID collision | member | golden v2 / `Some({other → (—, 0x43×32)})` / `{}` | `Rejected` | `pseudonym announcement collides with another member's routing ID` |
| receiver's current routing ID | member | golden v2 / `Some({})` / `{current: 0x43×32}` | `Rejected` | `pseudonym announcement collides with another member's routing ID` |
| receiver's query-only routing ID | member | golden v2 / `Some({})` / `{current: 0x45×32, query_only: [0x43×32]}` | `Rejected` | `pseudonym announcement collides with another member's routing ID` |
| extra key | member | golden v2 map plus a fifth key / `Some({})` / `{}` | `NotAnnouncement` | — |
| short `routing_id` | member | golden v2 with a 31-byte `routing_id` / `Some({})` / `{}` | `NotAnnouncement` | — |

where `member`, `other` and `ctx` are the values Vector 36 defines. Every `Rejected` and `Unchanged` row leaves the registry exactly as the row's input states it.

A conforming implementation reproduces both byte strings and every decision in the table on native and on `wasm32`, as Vector 36 requires of v1. `vector_58_v2_wire_and_decision_table_match_on_every_target` in `crates/scp-client-wasm/tests/pseudonym_cross_target_kat.rs` asserts both on native and on `wasm32` (native `#[test]` plus `#[wasm_bindgen_test]`), and `vector_58_v2_wire_bytes_match_golden` and `vector_58_decision_table` in `crates/scp-protocol/src/context/pseudonym.rs` assert them beside the classifier.

## 25.20 Trust Attestation Signing Vectors (§7.4.1, §9.5.2)

Domain: `"SCP-ATTESTATION-V1:"`

### Vector 34: Trust Attestation Signature

The signing payload for the common attestation envelope (`trust::Attestation`, §7.4.1) uses the canonical hash construction from §9.5.1 with domain separator `"SCP-ATTESTATION-V1:"` and the §9.5.2 Attestation field order. The `claim` field is serialized as RFC 8785 (JCS) canonical JSON — sorted keys, no whitespace — so a claim constructed with any key insertion order yields identical bytes. Per the §9.5.2 I-JSON constraint, claim numeric values MUST be within |n| ≤ 2^53 (this vector's claim uses `42`). `evidence` and `revocation_status` are serialized as MessagePack (`rmp_serde::to_vec_named`). The renewal fields (`renewal_interval`, `renewed_at`) are excluded from the signed preimage (§9.5.2) and do not appear below.

Note: this is the *signature* construction for the generic trust attestation envelope. It is distinct from the IdentityLinkAttestation signature (§25.13, domain `"SCP-IDENTITY-LINK-ATTESTATION-V1:"`, MessagePack claim) and from the attestation *ID* computation (§25.16, domain `"SCP-ATTESTATION-ID-V1:"`).

```
Input:
  id:                "att-trust-001"
  attestation_type:  Endorsement  (type tag 4 per attestation_type_tag())
  issuer:            "scp:mhe6nmpij74wrgb46ngrakeetnlycmnfmcgppkfqqufyl7kkl3ia"
                     (the fixture identifier issuer, §25.1)
  subject:           "scp:ktarg6aqtsju6mh2ws3hk7t5kmsvmckq7d5eqwsmaw5di3e3p4ta"
                     (the fixture identifier subject, §25.1)
  claim:             {"level": "gold", "score": 42}
                       JCS: {"level":"gold","score":42}  (27 bytes)
  evidence:          absent (variable-length field: BE32(32) || absent sentinel)
  issued_at:         1700000000
  expires_at:        absent (no expiry — use absent sentinel)
  revocation_status: RevocationStatus::Active
                       msgpack: 0xa6 "Active"  (7 bytes)

Canonical hash input:
  "SCP-ATTESTATION-V1:"                          (19 bytes, no length prefix)
  || BE32(13) || "att-trust-001"                  (4 + 13 = 17 bytes — id)
  || BE16(4)                                      (2 bytes — attestation_type tag)
  || BE32(56) || issuer                          (4 + 56 = 60 bytes — issuer)
  || BE32(56) || subject                         (4 + 56 = 60 bytes — subject)
  || BE32(27) || {"level":"gold","score":42}      (4 + 27 = 31 bytes — claim as JCS)
  || BE32(32) || SHA-256(0x00)                     (4 + 32 = 36 bytes — absent evidence sentinel, prefixed as present evidence is)
  || BE64(1700000000)                              (8 bytes — issued_at)
  || SHA-256(0x00)                                 (32 bytes, raw — no length prefix — absent expires_at sentinel)
  || BE32(7)  || msgpack(Active)                  (4 + 7 = 11 bytes — revocation_status as MessagePack)

Total: 19 + 17 + 2 + 60 + 60 + 31 + 36 + 8 + 32 + 11 = 276 bytes

Preimage (hex, 276 bytes):
  5343502d4154544553544154494f4e2d56313a0000000d6174742d74727573742d3030310004000000387363703a6d6865366e6d70696a37347772676234366e6772616b6565746e6c79636d6e666d636770706b6671717566796c376b6b6c336961000000387363703a6b7461726736617174736a75366d6832777333686b3774356b6d73766d636b71376435657177736d6177356469336533703474610000001b7b226c6576656c223a22676f6c64222c2273636f7265223a34327d000000206e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d000000006553f1006e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d00000007a6416374697665

Expected SHA-256 (= canonical_attestation_bytes output):
  0x1f9c8030daf165902bcae0a99e6120f0501ecaba7f182aad160ca89ec9d0f8fd

Composite signature, the issuer's `#active` key, the reference composite key (§25.2), context SCP-ACTIVE-SIGNATURE-V1, over the preimage above
(ML-DSA-87 rnd = SHA-256("SCP test vector rnd vector_34")):
  signature length: 4729 bytes
  P-384 part, DER (102 bytes):
    306402307063ee866644a05aa831cff6def6380bf4b864ec9154e106122b25e8
    77994287efc3b9a9b5454800e10a4d5b62228cfe02307ccb61cf04085928ffb7
    6cd367f83d6fdcefd7f0f1304acab74c93958b7cc6939d550b06fc3aaf8afaef
    fc666cbf6e8e
  SHA-256 of the 4,732-byte signature field, fixture entry "vector_34":
    25b67eadf8dd547f69e0b2de6eab48d533b025decc1e1d53cfd5b11356a519ba

Verification vector:
  public key: the reference composite key (§25.2)
  message:    the preimage above
  context:    SCP-ACTIVE-SIGNATURE-V1
  signature:  fixture entry "vector_34"
  verdict:    accept
```

The issuer's `#active` key signs the whole 276-byte preimage under `SCP-ACTIVE-SIGNATURE-V1`, never its SHA-256 (§9.5), and verification follows §25.17 step 5. **What an implementation matches.** No signer reproduces the signature bytes above, because the ML-DSA-87 part of every composite signature draws its own `rnd` (§9.5); §25.1 fixes one `rnd` so that the printed bytes are stable. A conformance check verifies the fixture's signature against the signing key, the preimage and the context string, refuses it under any other context string, and verifies a signature its own signer made over the same preimage.

`vector_34_trust_attestation_signature` in `crates/scp-runtime/tests/test_vectors.rs` asserts the expected hash through `canonical_attestation_bytes`, and verifies the fixture's signature over the preimage under the reference composite key and refuses it under another context string.

## 25.21 Outlet Streaming Conformance Vectors (§5.4.5)

Progressive-output (streaming) outlet invocation (§5.4.5, ADR-061) is exercised by a shared set of 7 scenario vectors that pin the observable behavior of a stream end-to-end: the ordered chunk transcript, the credit-grant timing, the cancellation billing boundary, and the terminal status recorded in the `OutletInvokedEvent` (`StreamTerminalStatus`, §5.4.5 "Event log shape"). Unlike the cryptographic known-answer vectors above, these are **behavioral** vectors — they carry payload *descriptors*, not literal signed wire bytes. Every chunk signature (`OutletStreamChunk.sig`) and every `caveats_binding` is **recomputed** by the harness at replay time under the §25.2 reference operator key (the composite key derived from seed `0x9d61…7f60`), because the operator signature preimage (`SCP-OUTLET-CHUNK-SIG-V1:`, §5.4.5) binds the per-stream `request_id`, `sequence`, and `caveats_binding`, none of which are fixed until the stream is opened.

The canonical vector file is `tests/conformance/vectors/outlet_stream_vectors.json` (top-level `{version, vectors:[7]}`). The four language SDKs consume the **same** JSON so the drain-side chunk decoding, credit granting, cancellation, and terminal-status mapping match the Rust core byte-for-byte across bindings.

### Scenario matrix

| Vector | Outlet kind | Scenario | `expected_end_status` | `expected_error_code` |
|--------|-------------|----------|-----------------------|-----------------------|
| `non_streaming` | action | Degenerate two-chunk stream (`Data` then `End`); the §5.4.5 "Non-streaming invocation" case | `Ok` | — |
| `multi_chunk` | query | Ten `Data` chunks with one interleaved non-billable `Progress` chunk (§5.4.5 `ChunkPayload::Progress`), followed by `End`; ordered multi-chunk transcript (§5.4.5 ordering). The `Progress` chunk is forwarded, consumes a sequence slot (the monotonicity cursor advances across it), and is NOT billed | `Ok` | — |
| `cancellation` | query | Signed `OutletCancel` mid-stream; cancel-ack terminal pins the billing boundary (§5.4.5 "Cancellation and billing boundary") | `Cancelled` | — |
| `error_terminal` | action | Executor emits `Data(seq0)` then a terminal `Error{terminal:true}` at seq1 (§5.4.5 billing: a billable `Data` chunk PRECEDES the terminal here, so escrow is settled for that one delivered chunk — this vector is NOT the "terminal `Error` before any `Data`" full-refund case) | `Error` | `SCP-OUTLET-6130` |
| `error_recoverable` | query | Non-terminal `Error{terminal:false}` is informational; the stream continues and closes `Ok` (§5.4.5 `ChunkPayload::Error` semantics) | `Ok` | — |
| `sequence_gap` | query | Receiver observes a missing `sequence` (0,1,3 — 2 dropped) and MUST cancel (§5.4.5 "Ordering and gaps") | `Cancelled` | `SCP-OUTLET-6131` |
| `credit_stall` | query | Credit window of 1, no grant → the executor stalls past `stream_credit_stall_secs` → framework credit-stall terminal (§5.4.5 "Credit-based backpressure"). NOTE: this vector exercises the credit-**stall** terminal (`SCP-OUTLET-6133` / `execution.credit-stall`) ONLY. The distinct cumulative-ceiling `execution.credit-exhausted` terminal (`SCP-OUTLET-6131`, window driven to its `max_calls` cap) is a SEPARATE condition NOT covered by this 7-vector set (future coverage follow-up) — do not read `credit_stall` as covering it | `Error` | `SCP-OUTLET-6133` |

All rows cite §5.4.5. Sequences are strictly monotonic from `0`; the producer pump renumbers emitted chunks under its own outer cursor, so the runtime-driven replays assert monotonic-from-zero rather than the vector's literal sequence field (which is authoritative only for the receiver-side gap check).

### Two error-code traps (do not conflate)

- **`credit_stall` → `SCP-OUTLET-6133` / `execution.credit-stall`**, NOT `6131`. The round-4 cancel-ack-vs-credit-stall split gave the credit-stall terminal its own dedicated code (`CODE_EXECUTION_CREDIT_STALL`, `crates/scp-protocol/src/context/outlets/error_codes.rs`). A window that reaches zero and is not replenished within `stream_credit_stall_secs` is `CreditStall` (`TerminateReason::CreditStall`), distinct from the cumulative-ceiling `execution.credit-exhausted` (6131). The vector was renamed to `credit_stall` (its earlier name used "exhaustion") so the name matches the terminal it actually drives — an "exhaustion" name misread the retry-policy / error class; the distinct `execution.credit-exhausted` (6131) terminal is not exercised by this set.
- **`sequence_gap` → `SCP-OUTLET-6131` / `execution.stream-gap`** (consolidated). `SLUG_EXECUTION_STREAM_GAP = "execution.stream-gap"` shares `CODE_EXECUTION_CREDIT` (`SCP-OUTLET-6131`) with `execution.credit-exhausted` — two Execution-class slugs under one code, both `Immediate` (idempotent "retry now"). The node-level `execution.stream-cap-exhausted` was split off to its own code `SCP-OUTLET-6132` (`CODE_EXECUTION_STREAM_CAP`, `WithBackoff`) per #2209 — a node-at-capacity condition needs back-off, not immediate retry, and retry policy is keyed on the code.

### Replay locations

The vectors are replayed at every layer so a regression at any tier is caught:

| Layer | Location | Coverage |
|-------|----------|----------|
| Runtime (direct) | `crates/scp-testing/tests/integration/outlet_stream_conformance.rs` | All 7 through the raw `open_stream_session` dispatch pump; `sequence_gap` via the receiver tracker; `credit_stall` via a real 1-second credit-stall timer. |
| Runtime (through-open-path) | `crates/scp-testing/tests/integration/outlet_stream_vectors_through_open_path.rs` | All 7 through the real `Supervisor::open_outlet_stream` control path with context/outlet/member/UCAN registration and runtime-derived-cursor cancel signing. |
| PyO3 bridge | `crates/scp-ffi/tests/outlet_stream_vectors_real.rs` | `non_streaming`, `cancellation`, `error_terminal` driven live through `outlet_stream_open`→`poll_next`→`grant_credit`/`cancel`; `sequence_gap` via the receiver tracker over a signed transcript; `multi_chunk`/`error_recoverable`/`credit_stall` are covered at the runtime layer (the PyO3 handler seam is single-shot per `BridgeStreamExecutor`). |
| NAPI bridge | `crates/scp-ffi/napi/src/outlet_stream/tests.rs` (`#[cfg(test)]` `mod streaming_vectors` + `mod streaming_vectors_live`) | Same live/runtime split, driven through the NAPI `_on` exports. Internal module, not an external `tests/` target: the napi addon is a `cdylib` whose runtime symbols only link under `#[cfg(test)]`, so an external test target cannot resolve them. `mod streaming_vectors` carries all-7-vector wire integrity + `sequence_gap`; `mod streaming_vectors_live` drives `non_streaming`/`cancellation`/`error_terminal` live. |
| UniFFI bridge | `crates/scp-ffi/uniffi/tests/outlet_stream_vectors_real.rs` (external, all-7 wire integrity + `sequence_gap`) + `crates/scp-ffi/uniffi/src/outlet_stream/tests.rs` (`#[cfg(test)]` `mod streaming_vectors_live`) | The external target verifies wire integrity for all 7; the live open→poll of `non_streaming`/`cancellation`/`error_terminal` needs crate-internal setup seams (`Scp.inner` is `pub(crate)`), so it lives in the internal module. |
| WASM (pure wrappers) | `crates/scp-client-wasm/src/lib.rs` (`#[cfg(test)]`) | For each of the 7 vectors, every chunk is signed under the §25.2 operator key and asserted `true` under `outletStreamVerifyChunkSignature` (and `false` under a wrong key); `outletStreamComputeCaveatsBinding` matches the core helper. WASM has no tokio runtime (ADR-034/057), so it verifies **wire integrity**, not terminal status. |
| SDK drains | Python / TypeScript / Swift / Kotlin SDK smoke tests | Land via the SDK half of SCP-OUT-039, consuming this same vector JSON. |

Because the PyO3/NAPI/UniFFI handler-registration seam produces a single aggregate value (`BridgeStreamExecutor`, `crates/scp-ffi/src/outlet_stream.rs`), the three multi-emission vectors — `multi_chunk` (10 `Data` chunks plus an interleaved `Progress` chunk), `error_recoverable` (`Data` → non-terminal `Error` → `Data`), and `credit_stall` (needs a second billable chunk to park past the window) — cannot be produced by a single-shot handler and are therefore **not faked** at the bridge layer; they are covered at the runtime tiers (every real-bridge test documents this deferral explicitly). `error_terminal` is NOT deferred — a single-shot handler that returns `Err` maps to the framework terminal `Error` `SCP-OUTLET-6130`, so it is driven live at all three bridges. The receiver-side `sequence_gap` check is a Rust-layer receiver *test oracle* at every runtime/bridge tier because a lossless same-context pump cannot produce a gap; the runtime pump is the *producer* in the same-context case and therefore has no gap of its own to detect. The **permanent, transport-agnostic receiver check** is the SDK `InvocationHandle` drain (§5.4.5 "Ordering and gaps" — the receiver locus is the invoker-side SDK framework): it is dormant over the lossless same-context transport and becomes load-bearing when chunks are consumed over a lossy cross-context / relayed transport. The tracker's emitted code is the consolidated `SCP-OUTLET-6131` (`execution.stream-gap`), a test-local reimplementation of the §5.4.5 receiver rule. When slice-3 introduces a cross-context reassembly layer, any additional authoritative gap-detection there is **reconciled with the SDK-drain check as defense-in-depth** (mirroring the revocation dual-locus), NOT as a replacement for it — the SDK-drain receiver check remains the transport-agnostic invariant.

## 25.22 Cross-Context Streaming-Saga Conformance Vectors (§6.2.4 / §6.2.5)

The **transactional-streaming** corner of the outlet taxonomy (ADR-061 *streaming saga*; §6.2.4 cross-context outlet invocation saga; §6.2.5 outlet invocation modes) is exercised by a set of **6 scenario vectors** that pin the observable artifacts of a cross-context stream: the sealed RFC-6962 `stream_manifest_hash` (§5.4.5 chunk manifest; a fixed 32 bytes regardless of stream length, ADR-061), the self-verifying `SCP-XCTX-STREAM-RECEIPT-V1` receipt over that root (`crates/scp-protocol/src/context/outlets/cross_context_saga.rs`), the atomic dual event-log join, the receive-side gap terminal, and the aggregate-schema terminal. This complements the same-context §25.21 set (`§5.4.5` progressive output), which does not exercise the saga's seal/receipt/dual-log artifacts.

The canonical vector file is `tests/conformance/vectors/outlet_streaming_saga_vectors.json` (top-level `{version, vectors:[6]}`, each entry a `{name, spec}` envelope). Every chunk signature and every `caveats_binding` is **recomputed** at replay time under the §25.2 reference operator key (the composite key derived from seed `0x9d61…7f60`); the receipt round-trip KAT pins its 32-byte digest byte-exact. A streaming receipt carries its target context's operators' record signatures, `BE32(k) ‖ k × record_sig` over its `SCP-XCTX-STREAM-RECEIPT-V1` digest (§6.2.5; `05-contexts.md` §5.16.5, host keys, host assignments, records, and record signatures), and `BE32(len(peer_set)) ‖ peer_set` (§6.2.4; `05-contexts.md` §5.16.7, member client). This section prints no signature bytes for a streaming receipt. That fixture is one of the unported artifacts §25.18 names.

### Scenario matrix

| Vector | Scenario | Pinned artifact | Terminal / code |
|--------|----------|-----------------|-----------------|
| `stream_receipt_kat` | Fixed 9-field `SCP-XCTX-STREAM-RECEIPT-V1` input → byte-exact 32-byte digest, which a receipt's target context's operators sign as `BE32(k) ‖ k × record_sig` (§6.2.5); a receipt carries those record signatures and `BE32(len(peer_set)) ‖ peer_set` (§6.2.4); every single-field mutation changes that digest | `expected_preimage_hex` (32 B) | — |
| `seal_phase` | A sealed chunk sequence reaches Committed at seal-close with a non-zero manifest root and a verifiable receipt (§6.2.5) | `expected_stream_manifest_hash` | `Ok` |
| `xctx_10_chunk` | A 10-chunk A→B stream; the target `OutletInvoked` and caller `CrossContextOutletInvoked` dual-log leaves carry the IDENTICAL root (§6.2.4 dual event-log) | `expected_stream_manifest_hash` + `dual_log_identity` | `Ok` |
| `truncated_close` | A mid-stream crash after chunk 5 of 10 seals the durable PREFIX; the receipt is over the truncated (prefix) root, distinct from the full-stream root; escrow settles at the prefix `billed_count`; the outlet exec fn is invoked exactly once (§17.16.4 recovery) | `expected_prefix_manifest_hash` (≠ `expected_full_manifest_hash`), `billed_count`, `exec_invocations` | `Ok` (truncated) |
| `receive_side_drain_lossy` | A lossy A-leg dropping a chunk (delivered sequences 0,1,3) is caught by the invoker-side SDK-drain gap detector (SCP-OUT-037, §5.4.5:515), NOT a runtime bridge detector (SCP-OUT-045) | `expected_caveats_binding` | `Cancelled` / `SCP-OUTLET-6131` |
| `aggregate_schema_violation` | An `End.aggregate` violating the outlet's `aggregate_schema` is an Output-class schema violation | `aggregate_schema` + `violating_aggregate` | `Error` / `SCP-OUTLET-6140` |

### Layered coverage and replay locations (Class-S boundary, honest scope)

The checked-in vectors + the `scp-testing` harness VERIFY the declared cryptographic artifacts through **public protocol primitives only** — `CrossContextOutletStreamReceipt::{signing_preimage, verify}`, `compute_chunk_manifest_root`, dual-hash structural identity, the §25.21 `ReceiverSequenceTracker` oracle, and `validate_value_against_schema` → error-code mapping. Driving a LIVE resident-actor streaming saga to `Committed` (seal-close) or a truncated close requires seeding resident-actor `StreamCapture` state, reachable only via `spawn_actor_with_state`, which is `pub(in crate::context)` — the deliberate **Class-S actor-state isolation boundary** (a security property, NOT a test shortcut; the SAME boundary SCP-OUT-047's AC8 documents). The external `scp-testing` crate does not breach it; the live substance is proven runtime-side.

| Scenario | Verified in-vector (harness, public primitives) | Live substance proven runtime-side |
|----------|--------------------------------------------------|------------------------------------|
| `stream_receipt_kat` | `outlet_streaming_saga_conformance.rs` `stream_receipt_kat_is_byte_exact_and_tamper_evident` — byte-exact 32-byte digest; this test also checks one 64-byte signature, a form `06-cross-context-communication.md` §6.2.4, cross-context outlet invocation saga, no longer defines (§25.18), and rejects 9 single-field mutations under that signature | digest covered in-vector (pure known-answer); no vector covers a streaming receipt's record signatures or `peer_set` |
| `receive_side_drain_lossy` | `receive_side_drain_lossy_fires_stream_gap_6131` — per-chunk-signed gapped transcript → `ReceiverSequenceTracker` fires `SCP-OUTLET-6131` | fully covered in-vector (the SDK-drain receiver rule is the permanent invariant, §25.21) |
| `aggregate_schema_violation` | `aggregate_schema_violation_maps_to_6140` — `validate_value_against_schema` Err → `CODE_OUTPUT_VIOLATION` (a conforming aggregate passes) | fully covered in-vector (pure validator) |
| `seal_phase` | `seal_phase_manifest_root_and_receipt_verify` — `compute_chunk_manifest_root` == pinned non-zero hash; reconstructed receipt `verify()`s under one 64-byte signature, a form `06-cross-context-communication.md` §6.2.4, cross-context outlet invocation saga, no longer defines (§25.18) | the drive to `Committed` at seal-close: `xctx_streaming_saga_paid_drive_ac1_ac3_ac5_ac6` (`crates/scp-runtime/src/context/supervisor/supervisor.rs`) |
| `xctx_10_chunk` | `xctx_10_chunk_dual_log_carries_identical_root` — root == pinned hash; receipt `verify()`s under one 64-byte signature, a form `06-cross-context-communication.md` §6.2.4, cross-context outlet invocation saga, no longer defines (§25.18); both dual-log leaf payloads byte-identical | the live 10-chunk drive recording BOTH event logs over the same root: `xctx_streaming_saga_paid_drive_ac1_ac3_ac5_ac6` |
| `truncated_close` | `truncated_close_prefix_root_and_receipt_verify` — prefix root == pinned non-zero hash (≠ full root); prefix `billed_count` == prefix Data count; receipt over the prefix root `verify()`s under one 64-byte signature, a form `06-cross-context-communication.md` §6.2.4, cross-context outlet invocation saga, no longer defines (§25.18) | the escrow settlement at the prefix `billed_count` + exactly-once outlet-exec (no re-invoke on replayed close): `xctx_streaming_saga_truncated_close_ac7`. (The live drive's `billed_count` may fall in a small range around the pinned prefix count depending on which durable `StreamCaptureAppend` landed before the crash window; the vector pins the deterministic prefix.) |

All rows cite §6.2.4 / §6.2.5 / ADR-061. The harness reuses the SCP-OUT-039 shared oracle (`crates/scp-testing/tests/integration/outlet_stream_vectors_common.rs`) for the §25.2 key, chunk signing, `compute_caveats_binding`, and the `ReceiverSequenceTracker`, so the two streaming vector sets stay byte-consistent.

## 25.23 KeyPackage Attestation Signing Vectors (§9.7.1, §9.5.2, §9.18.7)

Domain: `"SCP-KEYPACKAGE-ATTESTATION-V1:"`

### Vector 37: the composite KeyPackage attestation preimage and `0xFF03` body

The `KeyPackageAttestation` (§9.5.2) of a `key_package` leaf whose role is `#active` binds the leaf's four public keys to its identifier under the composite `#active` key. Fields 1 to 5 of its ten-field preimage come from the leaf and the `KeyPackage` that hold the body: the identifier, the 2,689-byte leaf `signature_key`, the 1,665-byte ratchet-tree `encryption_key`, SHA-256 of the 1,665-byte `init_key`, and the 1,665-byte `0xFF01` wrapping key. The body carries only fields 6 to 10, the `init_key_binding` byte `0x01` with `init_key_hash`, and the 4,732-byte signature field, so it repeats no key the leaf carries: 11 + 2,689 + 1 + 8 + 8 + 1 + 32 + 4,732 = 7,482 bytes.

The leaf `signature_key` and `active_key` are composite public keys from the 32-byte seeds `0x44×32` and `0x55×32` under Vector 158's derivation. The three HPKE keys are fixture bytes standing in for MLKEM1024-P384 public keys, since the preimage and the body place them and no step here decodes them: each is the first 1,665 bytes of SHA-256(`SCP test vector <name>` ‖ BE32(i)) for i = 0, 1, …, with the names `leaf encryption key`, `init key` and `wrapping key`. The signature is the composite signature under `active_key`, context `SCP-ACTIVE-SIGNATURE-V1`, over the whole 8,858-byte preimage, with no SHA-256 step (§9.5: a signature over a §9.5.1 structure signs the whole preimage). The composite signs with fresh randomness, so no signature bytes are printed: a verifier checks the signature field it reads against the preimage, which the inputs below rebuild and its SHA-256 below identifies, and the body is the 2,750-byte head below followed by that 4,732-byte field.

```
Input:
  did:                  "scp:gomjxlxjt4kesb5fghb6tpykrvhsxdduwwlo3uwgmvh2jhoqvjyq"
                        (the fixture identifier leaf attester, §25.1; 56 bytes)
  leaf_signature_key:   composite key of seed 0x44×32 (2,689 bytes), SHA-256
                        0xb9cc25fcd33dab30b8bc227bbcf82334d74e68e90918291e4216b9310c005ae3
  leaf_encryption_key:  fixture "leaf encryption key" (1,665 bytes), SHA-256
                        0x953ab463fc04ed9703a2747813967e797ba7255d2a08afad7d4bad992a52979f
  init_key:             fixture "init key" (1,665 bytes); init_key_hash = SHA-256(init_key)
                        0xf453703d3dc1cfc32f763b67400f59f2c98da1bce9fcefacf3259bb429fb9a5a
  wrapping_key:         fixture "wrapping key" (1,665 bytes), SHA-256
                        0x3af651d256352d514227886ee3bd7c950fc18daf6893fb9c968d075765ae9d2a
  signing_key_id:       "#active" (7 bytes)
  active_key:           composite key of seed 0x55×32 (2,689 bytes), SHA-256
                        0xd18abbd6e2438dbe70d62703de680f0853c3d83cb2dd8214a098a4741b254e6d
  active_key_algorithm: 0x01 (the composite, §9.18.17)
  issued_at:            1700000000
  expires_at:           1700086400

Preimage (§9.5.1, §9.5.2):
  "SCP-KEYPACKAGE-ATTESTATION-V1:"    (30 bytes, no length prefix)
  || BE32(56) || did                   (60 bytes)
  || leaf_signature_key                (2,689 bytes)
  || leaf_encryption_key               (1,665 bytes)
  || init_key_hash                     (32 bytes)
  || wrapping_key                      (1,665 bytes)
  || BE32(7) || "#active"              (11 bytes)
  || active_key                        (2,689 bytes)
  || 0x01                              (1 byte)
  || BE64(1700000000)                  (8 bytes)
  || BE64(1700086400)                  (8 bytes)
  = 8858 bytes, the message the signature covers; its SHA-256, which identifies it
  0x2a8fae23a2c4a50615925f1f069bf8695080fe6e02faf772b5f7d6aaea9c9c53

0xFF03 body head, BE32(7) || "#active" || active_key || 0x01 || BE64(issued_at)
|| BE64(expires_at) || 0x01 || init_key_hash: 2750 bytes, SHA-256
  0xbca6edbc1ba714fa5710a93b9d1d1f4a397b7a736480e8c416a3e70dcc6be37b
its last 60 bytes:
  55c86371a370a81eaa1701000000006553f100000000006555428001f453703d3dc1cfc32f763b67400f59f2c98da1bce9fcefacf3259bb429fb9a5a
body: the head || the 4,732-byte signature field = 7482 bytes
```

`vector_37_preimage_and_body_match_spec_25` in `crates/scp-mls/src/keypackage_attestation/composite/tests.rs` builds the preimage and the body from these inputs, checks both hashes, signs the preimage under `active_key`, verifies, and decodes the body back; `a_signature_over_the_preimage_hash_is_refused` refuses a signature over the preimage's SHA-256.

### Vector 80: key positions, a `KeyHistoryAdvance` body and `KeyPositionRecorded` (§9.7.1, §9.10.12; §5.13.3 "Key positions")

Every value comes from `scripts/gen-test-vectors-p256.py`, which builds it from the §9.7.1, §9.10.12 and §5.13.3 tables. The fixture identity is Vector 41's inception, `scp:pxcxtrqgnhbftmrqj36i4xwoapds675dhwapyicy3f5lg3cy45ga`. Its two branch events are Vector 53's `CommitmentRollover` and Vector 54's `RootRecovery{CoSigns}`, both at `seq` 1 after the inception. Each names a standing-root group that the root standing at the fork point signs, so under R6 both rank 1 and a position that holds both is Contested. Each frame ends in its event's signature field, whose composite and SLH-DSA signatures are hedged, so the vector prints each frame's head and length and no frame bytes after the signed preimage.

```
fork point (Vector 41 inception) digest: 0x2c1fbf3c71f251f0f74e16fb9cdbd9de6e87d5062db705bb3f2843ff85292955
rollover branch digest d1:  0xeae9e2e1d34874e33c6000f1e36da4f6b2e5c713ace80ccba6dcd58877ba217e
recovery branch digest d2:  0xeb324b7915e2378f5e501a4dd6fa9656ed08b8cc8fdbc05c7ec6edb6431236e6

Key-event frame (§9.10.12) of the rollover, 21,235 bytes:
  version 0x02 || identifier (32) || BE64(1) || BE64(1) || BE32(1) || BE32(len(signed preimage)) || Vector 53's signed preimage || its signature field (16,224 + 4,732 bytes)
  head, the 57 bytes before the signed preimage:
  027dc579c60669c259b2304efc8e5ece03c72f7fa33d80fc2058d97ab36c58e7
  4c0000000000000001000000000000000100000001000000de

Key-event frame of the recovery, 31,604 bytes: the same layout around Vector 54's signed preimage and its signature field (16,224 + 3 × 4,732 bytes)
  head:
  027dc579c60669c259b2304efc8e5ece03c72f7fa33d80fc2058d97ab36c58e7
  4c0000000000000001000000000000000100000001000016e3
```

**A `KeyHistoryAdvance`.** The body is its one field, BE32(21,235) || the rollover frame, 21,239 bytes. The frame ends in hedged signatures, so no vector fixes the body's SHA-256.

**`key_positions_hash` over three positions.** The fixture positions:
- The Contested position of this vector's identity, with heads d1 and d2 in ascending digest order and `contested_since` 12. It recorded the recovery at epoch 5, while it was Linear, and the contest recorded at epoch 12 left `recovered_at` unchanged at [5, 1, d2].
- A Linear held position whose chain holds a fixture `RootRecovery`, with `recovered_at` [9, 1, d].
- An unheld position with two `presented` tips, `pending_since` 10, and `staged_by` carol.

The two other identifiers are fixture identifiers (§25.1) of the labels "key position linear" and "key position unheld". Each digest other than d1 and d2 is SHA-256("SCP test vector " || label).

```
contested: ["scp:pxcxtrqgnhbftmrqj36i4xwoapds675dhwapyicy3f5lg3cy45ga",[[1,"eae9e2e1d34874e33c6000f1e36da4f6b2e5c713ace80ccba6dcd58877ba217e"],[1,"eb324b7915e2378f5e501a4dd6fa9656ed08b8cc8fdbc05c7ec6edb6431236e6"]],12,[],null,null,[5,1,"eb324b7915e2378f5e501a4dd6fa9656ed08b8cc8fdbc05c7ec6edb6431236e6"],null]
linear:    ["scp:enj27ejbilkxpwnnr33gqabqefwajgjsoltnfgl464kdwnt67tha",[[2,"dfe2fcbda22289e6a431b91dc065ff2842235cefa3b69b6436ac18ff51246539"]],null,[],null,null,[9,1,"e917a900d4403397bc6eaa58d6e6f5e060dc8efb2936029c48cb07c1208ea423"],null]
unheld:    ["scp:xncveguwtk6mo346wk5u6zt7qa6q2cs7b2ckym2kfm3qdydl4oaa",[[4,"11c8d8b1f08012b935f36393ff0682eee6fecc096213d672ddb8c3323e6dcea0"]],null,[[6,"dc2505b691c7b68758895d6593ae40a535c8112aef683cb5cadc9b430a9ea492"],[7,"e6ce988be7bc8910621c96d1ebc01a4d418e65d9f6a7135dca00beec2fdd9f22"]],10,"scp:mu3leerpopwlqi4da5g65wgpv5cp4lmvxfpebotmnyugveds37qa",null,null]

order by the UTF-8 bytes of the identifier: linear,contested,unheld
key_positions_hash = SHA-256(JCS(positions)):
  0xf385275102ad5b6089b80033b38f26041bc69fc6d6e8257fce867ebdcede8592

reseated:  ["scp:enj27ejbilkxpwnnr33gqabqefwajgjsoltnfgl464kdwnt67tha",[[2,"dfe2fcbda22289e6a431b91dc065ff2842235cefa3b69b6436ac18ff51246539"]],null,[],null,null,[9,1,"e917a900d4403397bc6eaa58d6e6f5e060dc8efb2936029c48cb07c1208ea423"],[7,2,true,5]]
key_positions_hash with the reseated position in place of the linear one:
  0xec0d66f8d4a78345eccafd00142c656a21d5a807b8ad6e81aa9205cf978c860f

reseated_unplaced:  ["scp:enj27ejbilkxpwnnr33gqabqefwajgjsoltnfgl464kdwnt67tha",[[2,"dfe2fcbda22289e6a431b91dc065ff2842235cefa3b69b6436ac18ff51246539"]],null,[],null,null,[9,1,"e917a900d4403397bc6eaa58d6e6f5e060dc8efb2936029c48cb07c1208ea423"],[7,2,true,null]]
key_positions_hash with the reseated_unplaced position in place of the linear one:
  0x0559af92e686c0af9c7fc5fa8f89b7111888f26a3a5d0e473ae48970e96bb0a2
```

The `reseated` position is the Linear position with `reseat` [7, 2, true, 5]: `request_seq` 7, `count` 2 and `leaf_index` 5 differ, so an implementation that writes the four fields in any order other than `[request_seq, count, open, leaf_index]` gives a different hash. The `reseated_unplaced` position is the same position with `leaf_index` null, the value after a Remove of the re-seated leaf.

**The `KeyPositionRecorded` payload of the unheld position.** The six-item array `07-trust-validation-and-capabilities.md` §7.3.1.1 step 1.6 defines, `[identifier, heads, contested_since, presented, pending_since, staged_by]`, each header and integer in its shortest MessagePack form, with `presented` in ascending digest order and `staged_by` present, 229 bytes:

```
0x96d9387363703a786e637665677577746b366d6f333436776b3575367a743771613671326373376232636b796d326b666d33716479646c346f6161919204c42011c8d8b1f08012b935f36393ff0682eee6fecc096213d672ddb8c3323e6dcea0c0929206c420dc2505b691c7b68758895d6593ae40a535c8112aef683cb5cadc9b430a9ea4929207c420e6ce988be7bc8910621c96d1ebc01a4d418e65d9f6a7135dca00beec2fdd9f220ad9387363703a6d75336c656572706f70776c71693464613567363577677076356370346c6d7678667065626f746d6e7975677665647333377161
```

**The `KeyPositionRecorded` payload of the contested position.** `[identifier, [[1, d1], [1, d2]], 12, [], nil, nil]`: both heads at `seq` 1, d1 before d2 in ascending digest order, and no `presented`, `pending_since` or `staged_by`, 136 bytes:

```
0x96d9387363703a70786378747271676e686266746d72716a3336693478776f617064733637356468776170796963793366356c6733637934356761929201c420eae9e2e1d34874e33c6000f1e36da4f6b2e5c713ace80ccba6dcd58877ba217e9201c420eb324b7915e2378f5e501a4dd6fa9656ed08b8cc8fdbc05c7ec6edb6431236e60c90c0c0
```

**Two heads whose digest order is not their `seq` order.** A Contested position of the fixture identifier of the label "key position uneven", `scp:7wqzfo5oofsz7xlclzper2khdw5jqdla4xzfpr6urlcgmcdai77a`, holds a head at `seq` 3 with digest a = SHA-256("SCP test vector key position uneven head a") and a head at `seq` 5 with digest b = SHA-256("SCP test vector key position uneven head b"), with `contested_since` 14. Digest b sorts before digest a, so the payload lists the head at `seq` 5 first, and an encoder that orders `heads` by `seq` writes other bytes. 136 bytes:

```
0x96d9387363703a3777717a666f356f6f66737a37786c636c7a706572326b686477356a71646c6134787a6670723675726c63676d63646169373761929205c4200007dd6c317ef192b7fb3378932b335dca8180bfef3d521b1f0ceb3c0e288e8f9203c420a76984670aed56e6e9a79a38a14361589b18a8b3ac8f81fc0eaa0345e668a1500e90c0c0
```

**The largest `KeyPositionRecorded` payload and leaf.** The generator builds the payload in which every one of the six items takes its widest form: the identifier of the label "key position largest", eight heads and eight `presented` tips, each `seq` 2^64 − 1 with the digest SHA-256("SCP test vector key position largest head i") or SHA-256("SCP test vector key position largest tip i") for i from 0 to 7, `contested_since` and `pending_since` 2^64 − 1, and `staged_by` the identifier of the label "key position largest stager". The leaf carries it in the nine-element leaf of `07-trust-validation-and-capabilities.md` §7.3.1.1 "The leaf bound" with that rule's widest values: `actor_did` the identifier of the label "key position largest committer", `timestamp` and `sequence` 2^64 − 1, a `prev_hash` of 32 bytes 0xff, a zero 32-byte `signature_digest`, `signing_key_id` `"#active"`, and a zero `key_state_head`. A leaves array of fourteen such leaves fits `MAX_GOVERNANCE_LEAF_BYTES` (15,616), and one of fifteen does not; `MAX_KEY_ADVANCES_PER_COMMIT` stays 13, the count derived when a leaf carried a 64-byte signature (`09-security-model.md` §9.18.17).

```
payload (841 bytes), SHA-256:
  0x2b5e01b758d4683d42094a237e0ab8de99f7d31c183d5ce9a728042e4d7dd53c
leaf (1085 bytes), SHA-256:
  0x874d2b2ac057a868fde611ae1f905db0aa91a1e68751d703b5dc6886ea2150e6
leaves array of 13 leaves: 14145 bytes
leaves array of 14 leaves: 15233 bytes
leaves array of 15 leaves: 16321 bytes
```

**A Linear position with no recovery, as a hash fixture.** The `resolved` element is this vector's identity Linear at the one head [1, d1], with no `recovered_at` and no `contested_since`. It checks how an implementation hashes those two nulls: one that writes the [5, 1, d2] the contested position carries, or a `contested_since`, gives a different hash. No advance reaches it from the contested position, because d1 and d2 tie at rank 1, which R7 makes terminal (`09-security-model.md` §9.7.4.2).

```
resolved:  ["scp:pxcxtrqgnhbftmrqj36i4xwoapds675dhwapyicy3f5lg3cy45ga",[[1,"eae9e2e1d34874e33c6000f1e36da4f6b2e5c713ace80ccba6dcd58877ba217e"]],null,[],null,null,null,null]
key_positions_hash with the resolved position in place of the contested one:
  0x55f6fa39122a1ced655e42b248449ac9c041dfb2e7c241cec64ec36c0262f5bd
```

## 25.24 Outlet Registration V3 Vectors (§5.4.1)

Domain: `"SCP-OUTLET-REGISTRATION-V3:"` (ADR-066 decisions 31, 33 and 35). It replaces `"SCP-OUTLET-REGISTRATION-V2:"`, which replaced the deleted pre-rename `"SCP-TOOL-REGISTRATION-V1:"` (ADR-049 §1, hard break, no aliases). The V3 preimage adds the 32-byte `context_term` after the separator (ADR-066 decision 42), `reads_context_byte` and `capabilities_hash` after `kind_byte`, and the operator's `key_state_head` after `registered_at_be`, so no signature under the V1 or the V2 domain verifies under V3.

The canonical conformance fixture lives at:

```
tests/conformance/vectors/outlet_registration_v3.json
```

The fixture holds **18 known-input / known-output vectors**. Each is signed with the composite of `09-security-model.md` §9.5 by the composite key of the §25.2 reference seed, over the whole V3 preimage under `SCP-ACTIVE-SIGNATURE-V1`. The composite's ML-DSA-87 part is randomized, so a regeneration writes another `expected_signature` and another `expected_header`, whose last element is the signature field's SHA-256; every other value is a known answer. The operator is Vector 111's admin operator, whose `#active` key is the §25.2 reference key: every vector names it by its `scp:` text form (`09-security-model.md` §9.5.2) and carries its key-state head from Vector 111. Every vector registers into one context after genesis, whose `genesis_hash`, the file's `context_term`, is SHA-256(`SCP test vector outlet registration context`); the file's `other_context_term`, SHA-256(`SCP test vector outlet registration other context`), stands for another context's `genesis_hash`. Every entry carries:

| Field | Type | Description |
|-------|------|-------------|
| `name` | string | Stable case identifier (e.g., `minimal-query`, `with-100-test-vectors`). |
| `notes` | string | Human-readable description and spec cross-reference. |
| `input` | object | The registration's terms: every §5.4.1 field except `key_state_head` and `signature`. |
| `key_state_head` | hex string | The operator's key-state head (32 bytes / 64 hex). |
| `expected_preimage` | hex string | Raw byte sequence fed into SHA-256, beginning `"SCP-OUTLET-REGISTRATION-V3:"` and the file's `context_term`. |
| `expected_canonical_hash` | hex string | SHA-256 of `expected_preimage` (32 bytes / 64 hex), the V3 digest; the operator signs its whole preimage. |
| `expected_signature` | hex string | The operator's 4,732-byte composite signature field (§9.5) over `expected_preimage` under `SCP-ACTIVE-SIGNATURE-V1` (9,464 hex). |
| `expected_header` | hex string | The vector's `OutletRegistrationHeader`, the 15-element positional array of §5.4.1. |
| `operator_did` | string | The operator's `scp:` text form, the same in every vector. |
| `operator_public_key` | hex string | The composite public key of the §25.2 reference seed, 2,689 bytes / 5,378 hex (§9.5). |
| `other_context_canonical_hash` | hex string | The V3 digest of the same terms and head under `other_context_term`; `expected_signature` does not verify over it. |

### 25.24.1 Vector index

| # | Name | Shape |
|---|------|-------|
| 1 | `minimal-query` | Read-only outlet (`kind = query`), `cost = None`, `reads_context = 0x00`, empty `declared_capabilities`. |
| 2 | `minimal-action` | Mutating outlet (`kind = action`), `cost = None`. |
| 3 | `query-cost-none` | Query outlet, explicit `cost = None` (exercises the absent-cost preimage branch, `cost_hash = SHA-256(0x00)`). |
| 4 | `query-cost-zero` | Query outlet with `OutletCost { amount: 0, currency, payee }` (cost-present-but-zero branch). |
| 5 | `action-cost-positive` | Action outlet with `cost.amount > 0`, `currency` `"USD"` encoded as `bin 8` of length 4, a `payee`, and a two-entry `message_catalog`. |
| 6 | `with-aggregate-schema` | `schema.aggregate` is present, describing the terminal streamed-aggregate shape (§5.4.5); committed via `schema_hash`. |
| 7 | `max-size-schema` | Input schema approaches the §5.4.1 64 KiB serialized cap. |
| 8 | `with-100-test-vectors` | Carries 100 registration test vectors (the §5.4.1 maximum). |
| 9 | `llm-backed-impl-hash` | `implementation_hash = SHA-256(model_id \|\| ":" \|\| system_prompt_utf8)` per the LLM-backed §5.4.1 rule, with `cost.cost_formula` set for per-token pricing (§19.4). |
| 10 | `remote-service-impl-hash` | `implementation_hash = SHA-256(canonical_jcs(openapi_spec))` per the remote-service §5.4.1 rule, with `cost.cost_formula` set for dynamic per-call pricing (§19.4). |
| 11 | `multi-caveat-invocation-target` | Paid Action outlet whose registered shape is compatible with multi-caveat UCAN invocation (§7.3.8). |
| 12 | `cross-context-invocation-target` | Action outlet exposed via cross-context interface (§6.2.0.1). |
| 13 | `reads-messages` | `reads_context = 0x01` (`MESSAGES`). |
| 14 | `reads-event-log` | `reads_context = 0x02` (`EVENT_LOG`). |
| 15 | `reads-membership` | `reads_context = 0x04` (`MEMBERSHIP`). |
| 16 | `reads-outlet-registry` | `reads_context = 0x08` (`OUTLET_REGISTRY`). |
| 17 | `reads-all-four` | `reads_context = 0x0F`, every area. |
| 18 | `two-declared-capabilities` | `declared_capabilities = ["messages:read", "outlet:call:*"]`, ascending by UTF-8 bytes. |

Vectors 1 to 12 read no area and declare no capability. Every vector's `capabilities_hash` is `SHA-256(MessagePack(declared_capabilities))`, which is `SHA-256(0x90)` for an empty list, and every MessagePack term follows §5.4.1's "The MessagePack form of each hashed term".

### 25.24.2 V1 and V2 rejection corpus

The fixture also carries 18 entries under `rejection_corpus`, one for each vector and in the same order. Each entry contains:

- `v1_preimage` — the byte sequence under the deleted `SCP-TOOL-REGISTRATION-V1:` domain for the same logical input;
- `v1_canonical_hash` — `SHA-256(v1_preimage)`;
- `v2_preimage` — the byte sequence under the superseded `SCP-OUTLET-REGISTRATION-V2:` domain, the V3 preimage without `reads_context_byte`, `capabilities_hash` and `key_state_head`;
- `v2_canonical_hash` — `SHA-256(v2_preimage)`;
- `v3_canonical_hash` — a copy of the matching vector's `expected_canonical_hash`.

**Context-term refusals.** Each vector's `other_context_canonical_hash` is a refusal vector for a header under another context's term: the header verifies in the context it was signed for and fails in every other, because the receiver supplies its own context's term. A genesis outlet signs under the genesis term of `05-contexts.md` §5.4.1, not under `genesis_hash`, which commits its signature; Vector 111 derives that term for its genesis outlet and carries the two refusals that term adds, the header under `genesis_hash` and the header under the term of a sibling genesis record whose `outlets` list alone differs.

Conformance test `CONF-045` checks that for every entry `v1_canonical_hash` and `v2_canonical_hash` each differ from `v3_canonical_hash`, that `v3_canonical_hash` equals the V3 digest the Rust core computes, and that a signature by the reference key over the V2 preimage fails verification over the V3 preimage. `CONF-044` checks that each vector's signature verifies over its V3 preimage and not over that preimage's SHA-256, that it fails over the preimage under `other_context_term`, and that `other_context_canonical_hash` is the digest the Rust core computes under that term. A signature over a V1 or V2 preimage verifies under no V3 code path.

### 25.24.3 Conformance procedure

The conformance suite validates the vectors against the **Rust core only**: the V3 preimage builder, the signed registration's header encoder and decoder, and direct composite verification of each signature over its V3 preimage under `operator_public_key` and `SCP-ACTIVE-SIGNATURE-V1`. It does **not** exercise the FFI bridges: no bridge builds a signed registration until SCP-342 replaces each bridge's local registry with the Commit path, and SCP-OUT-009 criterion 4 owns verification through each bridge. The WASM bridge is N/A per ADR-057. The suite:

```bash
cargo test -p scp-testing --test conformance \
  conf_043_outlet_registration_v3_shape \
  conf_044_outlet_registration_v3_sign_verify \
  conf_045_outlet_registration_v1_v2_rejected \
  conf_046_outlet_registration_v3_matches_generator -- --nocapture
```

Independent implementations SHOULD parse `outlet_registration_v3.json`, reconstruct each registration from `input`, `key_state_head` and the file's `context_term`, recompute the V3 preimage byte for byte, check that its SHA-256 equals `expected_canonical_hash`, verify the signature under `operator_public_key`, and decode and re-encode `expected_header` byte for byte. Implementers MUST also confirm that each rejection-corpus entry's V1 and V2 hashes differ from its `v3_canonical_hash`.

### 25.24.4 Regenerating the fixture

```bash
cargo test -p scp-testing --test conformance \
  conf_outlet_registration_v3_regen -- --ignored --nocapture
```

The regenerator is `#[ignore]` by default so the default `cargo test` run does not write to disk. `CONF-046` compares the on-disk file byte for byte with the generator's current output, so a code change that alters any vector's bytes fails until the fixture is regenerated.

### 25.24.5 The catalog and schema hash fixture

```
tests/conformance/vectors/outlet_catalog_hash.json
```

This fixture pins `catalog_hash` and `schema_hash` for inputs that cross every bridge (SCP-OUT-040 criterion 10). `scripts/gen-outlet-catalog-hash-fixture.py` writes its bytes from §5.4.1's "The MessagePack form of each hashed term" with an encoder that shares no code with the bridges under test, and checks each number case against the bytes §5.4.1 lists. Each case carries `name`, `term` (`catalog` or `schema`), the JSON text a bridge receives, `messagepack` (the hex of the term's MessagePack form) and `hash` (the hex of its SHA-256). A catalog case's text is `catalog`; a schema case's texts are `input_schema`, `output_schema` and `aggregate_schema`, `null` for a schema with no aggregate, and a NAPI or UniFFI test passes each text to the bridge unchanged. The cases:

- three catalogs: empty, one entry, and two entries one of whose templates is 300 bytes, so its string takes `str 16`;
- one schema with an object whose keys arrive out of byte order, a negative and a multi-byte integer, a fraction, a 40-byte string, `true`, `false`, `null`, an array, and an aggregate schema;
- the nine number cases of §5.4.1, each as the input schema `{"type":"object","properties":{"a":{"type":"string"},"b":{"type":"string"}},"x":<literal>}` with the output schema `{"type":"object"}` and no aggregate schema, so that registration accepts it: the schema names a `type`, and its input declares the two fields the schema specificity floor of `09-security-model.md` §9.2.1 requires: `1`, `1.0`, `1e2`, `-0`, `0.5`, `18446744073709551615`, `-9223372036854775808`, `18446744073709551616` and `9007199254740993.5`.

Each of the PyO3, NAPI and UniFFI bridges registers every case through its `outlet_register` export and checks that the registered terms hash to the fixture's `hash`:

```bash
cargo test -p scp-ffi --features testing --test outlet_catalog_hash
cargo test -p scp-ffi-napi --features testing outlet_catalog_hash
cargo test -p scp-ffi-uniffi --features testing outlet_catalog_hash
```

## 25.25 Vectors of two deleted records — deleted 2026-09-10

**These vectors are gone and this heading records why.** The two records cut on Alec's ruling of 2026-08-25 (`09-security-model.md` §9.5.2) were deleted with their preimage tables and their code, so no vector pins them and the generator builds neither. The vector numbers 39 and 40 stay unassigned.

## 25.26 Post-Quantum Key-Event Vectors (§9.7.4.2 definitions, §9.5, §9.18.17)

**What these vectors pin.** §9.7.4.2's definitions fix the thirteen fields of the key-event preimage and their order. These vectors pin an inception's bytes, its preimage digest and the identifier R13 derives from it, the two routing ids that identifier derives, and the bytes and digests of the `KeyState` events that extend it. §25.29 pins the `CommitmentRollover` and `RootRecovery` events of the same identity.

**Keys.** Every key is a fixture key whose 32-byte seed is SHA-256 of an ASCII label, derived under §9.5 "Keys from seeds" as Vectors 158 and 159 derive theirs. A root member, an `#active` key and a host key are composite keys, `MlDsa87EcdsaP384Sha512`: 2,689-byte public keys, `KeyAlgorithm` `0x01` in the snapshot and `SigningAlgorithm` `0x01` in field 7 and in the `key_id`. A next-set member is an SLH-DSA-SHA2-192s key: a 48-byte public key, `KeyAlgorithm` `0x02` in the continuation and `SigningAlgorithm` `0x02` in field 7. Each key is printed by its `key_id`, `SHA-256("SCP-KEY-ID-V1:" ‖ BE8(SigningAlgorithm) ‖ public key)` (§9.5). Every key carries `CustodyType` `Passkey` (`0x01`) except where a vector names another.

**How an event is printed.** Fields 1 to 12 are printed whole. Field 13 holds one 2,689-byte public key per key the event installs, so it is printed by its length, the keys it holds in order, and its SHA-256. The signed preimage is `"SCP-KEL-EVENT-V1:"` (17 bytes) ‖ field 1 ‖ … ‖ field 13, and the preimage digest is its SHA-256. The encoded length is the signed preimage's length plus, per index the signer groups name, 4,732 bytes for a composite index and 16,224 for an SLH-DSA index (§9.18.17 `MAX_EVENT_BYTES`).

**No vector prints a signature.** Composite and SLH-DSA signing are hedged, so two signatures by one key over one event differ. `crates/scp-kel/tests/kel/vectors.rs` derives every key from its label, signs each event afresh under its key's key-event context (`Root` for a composite key, `Recovery` for an SLH-DSA key), and checks that `validate_inception` and `validate_entry` accept the result.

### Vector 41: an inception

A 1-of-1 root set, one `#active` key, and a 1-of-1 next set. The root group names root index 0 under `SigningAlgorithm` `0x01`. Field 9 installs the root member's `key_id` at threshold 1. The snapshot lists the root member, then `#active`, both `Current`, with root threshold 1, service-key role `Active` and the all-zero delegator. Field 12 fixes one commitment over the next key with custody `Passkey`, key algorithm `0x02` and next threshold 1. Field 13 carries the root member's public key, then `#active`'s. Fields 2 and 4 are 32 zero bytes and field 3 is `BE64(0)`; field 5 is the one byte `0x00`, and fields 8 and 11 are `BE32(0)`, the sentinels of a kind that does not carry them.

```
root member 0 (seed SHA-256("scp-25-v41-root")), key_id:
  86fd109505b6c7acb9f0d558d64a33b47ab14fd46ed80c7c07d5286e853471d0
#active (seed SHA-256("scp-25-v41-active")), key_id:
  4c7c185f114050f9113ee86a3d07158f1d56889a48a1f4e34e83a28f682486cd
next member 0 (seed SHA-256("scp-25-v41-next")), key_id:
  6ae2c5feca41d9816bf5fbb515b40d50ab33cc7c775344c925907dc788c916da
next member 0, 48-byte SLH-DSA-SHA2-192s public key:
  9fb393e08013962b4571fcb5573588991e5a955e0f3131999127848a5d1a3e72
  b60280db2759e19a69c6f9a8b9840b09
pre-rotation commitment, SHA-256("SCP-PREROTATION-COMMITMENT-V1:" ‖ next member 0):
  5674923625bca44cd88531473f99f197f910ed9984928b517566e7b08423d6e1

fields 1 to 12 (304 bytes):
  0100000000000000000000000000000000000000000000000000000000000000
  0000000000000000000000000000000000000000000000000000000000000000
  0000000000000000000000000001000000000101000000000000000186fd1095
  05b6c7acb9f0d558d64a33b47ab14fd46ed80c7c07d5286e853471d000000001
  000000010000000286fd109505b6c7acb9f0d558d64a33b47ab14fd46ed80c7c
  07d5286e853471d00101000000000000000001014c7c185f114050f9113ee86a
  3d07158f1d56889a48a1f4e34e83a28f682486cd020100000000000000000101
  0200000000000000000000000000000000000000000000000000000000000000
  000000000001000000015674923625bca44cd88531473f99f197f910ed998492
  8b517566e7b08423d6e1010200000001
field 13 (5,382 bytes), BE32(2) ‖ root member 0 ‖ #active, SHA-256:
  3307b9afdf11c65affd99e626805a4ec8293e94a1cabf25e380ef6f3cee72b83
signed preimage, "SCP-KEL-EVENT-V1:" ‖ fields 1 to 13: 5,703 bytes
preimage digest, SHA-256(signed preimage):
  2c1fbf3c71f251f0f74e16fb9cdbd9de6e87d5062db705bb3f2843ff85292955
encoded length (§9.18.17 MAX_EVENT_BYTES, 245,760): 10,435 bytes
identifier, SHA-256("SCP-KEL-ID-V1:" ‖ signed preimage):
  7dc579c60669c259b2304efc8e5ece03c72f7fa33d80fc2058d97ab36c58e74c
routing id, SHA-256("scp:did:" ‖ identifier):
  12de2f623eb40ac3fd26c36710f3c8ba5d46229168d408749004bdba50dadc2a
service-record routing id, SHA-256("scp:svc:" ‖ identifier) (Vector 48's address):
  cce082286969ac9500077a76b7faf91c55e636f4288963ac04fd198188f4e433
```

**Conformance procedure.** Derive the three keys from their labels, rebuild the thirteen fields in §9.7.4.2's order, and compare fields 1 to 12 byte for byte and field 13 by its SHA-256. Recompute the digest, the identifier and the two routing ids. Sign the signed preimage with root member 0 under `Root` and run R2 over the result.

### Vector 42: an inception signed in the WebAuthn assertion form — deleted 2026-12-27

**This vector is gone and this heading records why.** A key event's signatures are composite or SLH-DSA signatures over the signed preimage (§9.7.4.2), and no key event carries a WebAuthn assertion, so the assertion form Vector 42 pinned no longer exists. The number 42 is not reused.

### Vector 50: a `KeyState` that pins both composite absent-field sentinels

This `KeyState` sits at sequence 1 of Vector 41's identity, with `predecessor_digest` Vector 41's preimage digest. Its root group names root index 0, Vector 41's root member. It rotates `#active` to a fresh key: the snapshot lists the root member `Current`, the fresh key `Current`, then Vector 41's `#active` `Superseded`. It carries one key-event seal, `SHA-256("SCP-KEL-SEAL-V1:" ‖ D)` over the fixture digest D = SHA-256("scp-25-sealed-delegate-event"). Field 13 carries the fresh key alone, because the root member is kept. Field 9 and field 12 each carry the four-byte composite sentinel `BE32(0)`: field 9 writes no trailing threshold, and field 12 is never the one byte `0x00`, which declares abandonment.

```
new #active (seed SHA-256("scp-25-v50-active")), key_id:
  51ad04a5703a9617d7dd3e919e1fe0a0c68dd6c5568e52219022196449aa258c
sealed event digest D:
  1c7f9fb5d17d8773900e072f0fea733baf4fc5e2ce240107df69072646e775a2
key-event seal:
  caf80a0c2332b8a2e1454c355f84142f34d24e92b45db3c0948d90adbd762488
field 9:  00000000   (4 bytes)
field 12: 00000000   (4 bytes)

fields 1 to 12 (305 bytes):
  027dc579c60669c259b2304efc8e5ece03c72f7fa33d80fc2058d97ab36c58e7
  4c00000000000000012c1fbf3c71f251f0f74e16fb9cdbd9de6e87d5062db705
  bb3f2843ff852929550000000001000000000101000000000000000000000001
  0000000386fd109505b6c7acb9f0d558d64a33b47ab14fd46ed80c7c07d5286e
  853471d001010000000000000000010151ad04a5703a9617d7dd3e919e1fe0a0
  c68dd6c5568e52219022196449aa258c0201000000000000000001014c7c185f
  114050f9113ee86a3d07158f1d56889a48a1f4e34e83a28f682486cd02020000
  0000000000000101020000000000000000000000000000000000000000000000
  00000000000000000000000001caf80a0c2332b8a2e1454c355f84142f34d24e
  92b45db3c0948d90adbd76248800000000
field 13 (2,693 bytes), BE32(1) ‖ new #active, SHA-256:
  40cc11b21af83ea915f506783b5919a4536a54a25fe621d5b057e699ee26ade8
signed preimage, "SCP-KEL-EVENT-V1:" ‖ fields 1 to 13: 3,015 bytes
preimage digest, SHA-256(signed preimage):
  0dfc9bb758c5bedac2432ec37c4c263b0185b0f44e0c60ae7e64d85927d87d15
encoded length (§9.18.17 MAX_EVENT_BYTES, 245,760): 7,747 bytes
```

**Conformance procedure.** Rebuild the event from the field order and the sentinel rule §9.7.4.2's definitions state, compare fields 1 to 12 byte for byte, and recompute the digest. An implementation that writes field 9's sentinel as eight bytes, or field 12's as the one byte `0x00`, produces a different digest here and a different `predecessor_digest` at every later event.

### Vector 51: an inception whose key entries carry every registered `CustodyType` value

`CustodyType`'s nine values are registered bytes (`09-security-model.md` §9.7.4.2 definitions). The byte sits at offset 42 of every key entry, inside the inception preimage the identifier digests, so two bindings that number the nine differently derive two identifiers for one identity, and R2 then makes each reject every identity the other created. **This identity carries a 1-of-8 root and one `#active` key, so its inception snapshot's nine entries carry the nine values, one each.** Root member i, of seed label `scp-25-v51-root-i`, carries value i + 1, and `#active`, of label `scp-25-v51-active`, carries `Software` (`0x09`). The root group names root index 0. Field 12 fixes one commitment over the next key `scp-25-v51-next` with custody `Passkey` and next threshold 1, and field 13 carries the eight root members' public keys, then `#active`'s. The `KeyState` at sequence 1 rotates `#active` to `scp-25-v51-active-rotated` in `Software` and lists the inception's `#active` `Superseded` after it.

| Variant | Byte | Key | `key_id` |
|---|---|---|---|
| `Passkey` | `0x01` | `scp-25-v51-root-0` | `70ad7245dec0ee933aceb9ce8185864a5a383995d6cd2538c37142a6f66c1a6f` |
| `Fido2Token` | `0x02` | `scp-25-v51-root-1` | `aaf01613fe1913051c683ec7dfc608e198fbc7521a5ae4b8a8c7404a17c0218c` |
| `Hsm` | `0x03` | `scp-25-v51-root-2` | `d75892ab11c08e062998831ac7951bdafc46cb6873ee80bb1d3a36c8798a5bc5` |
| `SecureEnclave` | `0x04` | `scp-25-v51-root-3` | `0f94c8dff485f57b61038202c3493699bb59486f42e9647678f26dddb5b0a289` |
| `AndroidKeystore` | `0x05` | `scp-25-v51-root-4` | `406a55e5c45da5a3e4be91e6efc36afc5cb996549cd7c9eb244339d74d412e26` |
| `EncryptedOfflineBackup` | `0x06` | `scp-25-v51-root-5` | `d1bc6114cb84ceabfaad42445befc4aae12f5a2d8c8ab9276d0086001802f66c` |
| `ShamirShares` | `0x07` | `scp-25-v51-root-6` | `d7d135be6fa6bd84ea8ebf75c677fcc107d5f825f9d00097e63513a475e956d5` |
| `PaperBackup` | `0x08` | `scp-25-v51-root-7` | `c57182a6ba76afe6b93c3ac9f3f85d7706caeff3b3e9dbd8a983c15a11bacb01` |
| `Software` | `0x09` | `scp-25-v51-active` | `9ec13ebc9dcc79452b1004b9512523ba0e363acc4a1a7ccf6b8ea4952ca9c453` |

```
next member 0 (seed SHA-256("scp-25-v51-next")), key_id:
  23aa529bc46c4d7637188ed86ae118d01202e3ac02458b508e7de5d86aceafac
rotated #active (seed SHA-256("scp-25-v51-active-rotated")), key_id:
  adc543c9f92cd3a5721d7a785a6ba0172022ab5457c4566bf40451f67fa3c978

inception:
fields 1 to 12 (836 bytes):
  0100000000000000000000000000000000000000000000000000000000000000
  0000000000000000000000000000000000000000000000000000000000000000
  0000000000000000000000000001000000000101000000000000000870ad7245
  dec0ee933aceb9ce8185864a5a383995d6cd2538c37142a6f66c1a6faaf01613
  fe1913051c683ec7dfc608e198fbc7521a5ae4b8a8c7404a17c0218cd75892ab
  11c08e062998831ac7951bdafc46cb6873ee80bb1d3a36c8798a5bc50f94c8df
  f485f57b61038202c3493699bb59486f42e9647678f26dddb5b0a289406a55e5
  c45da5a3e4be91e6efc36afc5cb996549cd7c9eb244339d74d412e26d1bc6114
  cb84ceabfaad42445befc4aae12f5a2d8c8ab9276d0086001802f66cd7d135be
  6fa6bd84ea8ebf75c677fcc107d5f825f9d00097e63513a475e956d5c57182a6
  ba76afe6b93c3ac9f3f85d7706caeff3b3e9dbd8a983c15a11bacb0100000001
  000000010000000970ad7245dec0ee933aceb9ce8185864a5a383995d6cd2538
  c37142a6f66c1a6f010100000000000000000101aaf01613fe1913051c683ec7
  dfc608e198fbc7521a5ae4b8a8c7404a17c0218c010100000000000000000201
  d75892ab11c08e062998831ac7951bdafc46cb6873ee80bb1d3a36c8798a5bc5
  0101000000000000000003010f94c8dff485f57b61038202c3493699bb59486f
  42e9647678f26dddb5b0a289010100000000000000000401406a55e5c45da5a3
  e4be91e6efc36afc5cb996549cd7c9eb244339d74d412e260101000000000000
  00000501d1bc6114cb84ceabfaad42445befc4aae12f5a2d8c8ab9276d008600
  1802f66c010100000000000000000601d7d135be6fa6bd84ea8ebf75c677fcc1
  07d5f825f9d00097e63513a475e956d5010100000000000000000701c57182a6
  ba76afe6b93c3ac9f3f85d7706caeff3b3e9dbd8a983c15a11bacb0101010000
  00000000000008019ec13ebc9dcc79452b1004b9512523ba0e363acc4a1a7ccf
  6b8ea4952ca9c453020100000000000000000901020000000000000000000000
  000000000000000000000000000000000000000000000000000100000001d866
  f503faf69f949d15d96efaff7eada63e8bf43fce4efbe691cc0ad8ace9d70102
  00000001
field 13 (24,205 bytes), BE32(9) ‖ root members 0 to 7 ‖ #active, SHA-256:
  0cb1081fb8e3dc9b1b2479bc32ff79b33a577e93f5d63f1ba7bfcd874206673c
signed preimage, "SCP-KEL-EVENT-V1:" ‖ fields 1 to 13: 25,058 bytes
preimage digest, SHA-256(signed preimage):
  677ba9a8feb1620f2271aba239b4e3a4f914a59e1f219e6d71157844d9d4ef3f
encoded length (§9.18.17 MAX_EVENT_BYTES, 245,760): 29,790 bytes
identifier:
  da4f3688500682fdfc07c5c6b8cfbe1fd12aab9bedb9a2f7271f94c4ad8a0ad1
routing id, SHA-256("scp:did:" ‖ identifier):
  778d1595008df2996b9728204c2f42b6197a07baf17c4cdf3aa3afa27df035aa

KeyState at sequence 1:
fields 1 to 12 (581 bytes):
  02da4f3688500682fdfc07c5c6b8cfbe1fd12aab9bedb9a2f7271f94c4ad8a0a
  d10000000000000001677ba9a8feb1620f2271aba239b4e3a4f914a59e1f219e
  6d71157844d9d4ef3f0000000001000000000101000000000000000000000001
  0000000a70ad7245dec0ee933aceb9ce8185864a5a383995d6cd2538c37142a6
  f66c1a6f010100000000000000000101aaf01613fe1913051c683ec7dfc608e1
  98fbc7521a5ae4b8a8c7404a17c0218c010100000000000000000201d75892ab
  11c08e062998831ac7951bdafc46cb6873ee80bb1d3a36c8798a5bc501010000
  00000000000003010f94c8dff485f57b61038202c3493699bb59486f42e96476
  78f26dddb5b0a289010100000000000000000401406a55e5c45da5a3e4be91e6
  efc36afc5cb996549cd7c9eb244339d74d412e26010100000000000000000501
  d1bc6114cb84ceabfaad42445befc4aae12f5a2d8c8ab9276d0086001802f66c
  010100000000000000000601d7d135be6fa6bd84ea8ebf75c677fcc107d5f825
  f9d00097e63513a475e956d5010100000000000000000701c57182a6ba76afe6
  b93c3ac9f3f85d7706caeff3b3e9dbd8a983c15a11bacb010101000000000000
  00000801adc543c9f92cd3a5721d7a785a6ba0172022ab5457c4566bf40451f6
  7fa3c9780201000000000000000009019ec13ebc9dcc79452b1004b9512523ba
  0e363acc4a1a7ccf6b8ea4952ca9c45302020000000000000000090102000000
  0000000000000000000000000000000000000000000000000000000000000000
  0000000000
field 13 (2,693 bytes), BE32(1) ‖ rotated #active, SHA-256:
  79d27610505cf99020adc2bea717548403bf9eb2585d31872da3e01428ce1e4c
signed preimage, "SCP-KEL-EVENT-V1:" ‖ fields 1 to 13: 3,291 bytes
preimage digest, SHA-256(signed preimage):
  87d3e97cd42ca1963418017c1bd89e7ad5d3fc5b3a08d28af740fd4c9ca876ee
encoded length (§9.18.17 MAX_EVENT_BYTES, 245,760): 8,023 bytes
```

**Conformance procedure.** Rebuild the inception snapshot from the key-entry order §9.7.4.2's definitions state, read byte 42 of each key entry, and compare the nine values against the table. An implementation that numbers `CustodyType` from `0x00`, or orders the nine variants differently, produces a different snapshot, a different preimage, a different digest and a different identifier.

### Vector 114: a `KeyState` that lists two `Host` entries and a `Device` entry

A `Host` entry is 76 bytes: the 44 bytes every entry carries, role `0x03`, then the 32-byte `host_wrap_key_id` after `key_algorithm`. A `Device` entry is 44 bytes, role `0x04`, key algorithm `MlKem1024P384` (`0x03`), and its `key_id` is the device wrapping key's `wrapping_key_id` (§9.7.4.2 "Key role"). This `KeyState` sits at sequence 1 of Vector 41's identity, keeps Vector 41's root member and `#active` `Current`, and installs two host keys and one member device, all `Current`, so it also shows an identity listing two keys `Current` in the `Host` role at once. The admin host's `host_wrap_key_id` is Vector 155's `wrapping_key_id`, over Vector 154's MLKEM1024-P384 key. The member host's `host_wrap_key_id` is SHA-256("scp-25-v114-host-wrap-member") and the device's `wrapping_key_id` is SHA-256("scp-25-v114-device-wrap"): fixture ids that no key stands behind. Field 13 carries the two host keys and no key for the `Device` entry.

```
admin host key (seed SHA-256("scp-25-v114-host-admin")), key_id:
  c9af40eb9b130ea15cb3a77b70e28e378ad35aa9d4d21d690f42e77606ad52f2
admin host_wrap_key_id (Vector 155):
  a5aed69afdd344a7493191fd396ab7558124393ba2e760700e898db6e77b294a
member host key (seed SHA-256("scp-25-v114-host-member")), key_id:
  c779aad7b1aaa91a97c2f147a943a7e881dcbe6c7421660de0562655a6f4d688
member host_wrap_key_id:
  2f24b652a40dff908f7de9ba73e742b7dc5151192b6957fb7b3a13f4a8c1aeee
device wrapping_key_id:
  288de90032deab618f82862705419712896723894cb24460be1adfa07d7fdd53
snapshot entries, in order: root member, #active, admin host, member host, device

admin Host entry (76 bytes) = key_id ‖ role 0x03 ‖ condition 0x01 ‖ BE64(0) ‖ custody 0x01 ‖ key algorithm 0x01 ‖ host_wrap_key_id:
  c9af40eb9b130ea15cb3a77b70e28e378ad35aa9d4d21d690f42e77606ad52f2
  030100000000000000000101a5aed69afdd344a7493191fd396ab7558124393b
  a2e760700e898db6e77b294a
member Host entry (76 bytes):
  c779aad7b1aaa91a97c2f147a943a7e881dcbe6c7421660de0562655a6f4d688
  0301000000000000000001012f24b652a40dff908f7de9ba73e742b7dc515119
  2b6957fb7b3a13f4a8c1aeee
Device entry (44 bytes) = wrapping_key_id ‖ role 0x04 ‖ condition 0x01 ‖ BE64(0) ‖ custody 0x01 ‖ key algorithm 0x03:
  288de90032deab618f82862705419712896723894cb24460be1adfa07d7fdd53
  040100000000000000000103

fields 1 to 12 (425 bytes):
  027dc579c60669c259b2304efc8e5ece03c72f7fa33d80fc2058d97ab36c58e7
  4c00000000000000012c1fbf3c71f251f0f74e16fb9cdbd9de6e87d5062db705
  bb3f2843ff852929550000000001000000000101000000000000000000000001
  0000000586fd109505b6c7acb9f0d558d64a33b47ab14fd46ed80c7c07d5286e
  853471d00101000000000000000001014c7c185f114050f9113ee86a3d07158f
  1d56889a48a1f4e34e83a28f682486cd020100000000000000000101c9af40eb
  9b130ea15cb3a77b70e28e378ad35aa9d4d21d690f42e77606ad52f203010000
  0000000000000101a5aed69afdd344a7493191fd396ab7558124393ba2e76070
  0e898db6e77b294ac779aad7b1aaa91a97c2f147a943a7e881dcbe6c7421660d
  e0562655a6f4d6880301000000000000000001012f24b652a40dff908f7de9ba
  73e742b7dc5151192b6957fb7b3a13f4a8c1aeee288de90032deab618f828627
  05419712896723894cb24460be1adfa07d7fdd53040100000000000000000103
  0200000000000000000000000000000000000000000000000000000000000000
  000000000000000000
field 13 (5,382 bytes), BE32(2) ‖ admin host key ‖ member host key, SHA-256:
  b4644569d943f843f22259b74a747fe295d7c540a0e0df4e6cb5e2c08ad6c6a6
signed preimage, "SCP-KEL-EVENT-V1:" ‖ fields 1 to 13: 5,824 bytes
preimage digest, SHA-256(signed preimage):
  0976b65625372c539fdf0d7ad7340ed1c8789da96967cf825c2de95736cbdc67
encoded length (§9.18.17 MAX_EVENT_BYTES, 245,760): 10,556 bytes
```

**Conformance procedure.** Rebuild the snapshot from the key-entry order §9.7.4.2's definitions state, compare fields 1 to 12 byte for byte, and recompute the digest. An implementation that writes a `Host` entry in 44 bytes, puts the wrapping key anywhere but after `key_algorithm`, reads a wrapping key for a role other than `Host`, or carries a public key in field 13 for the `Device` entry, produces a different event and a different digest.

### Vector 165: a host key's fingerprint

`host_key_fingerprint` is the first 20 bytes of `SHA-256("SCP-HOST-KEY-FINGERPRINT-V1:" ‖ operator (32) ‖ host_key_id (32) ‖ host_wrap_key_id (32))` (`05-contexts.md` §5.16.5). The operator is Vector 41's identifier, the host key is Vector 114's admin host key, and the host wrapping key's `wrapping_key_id` is Vector 155's.

```
operator (Vector 41's identifier):
  7dc579c60669c259b2304efc8e5ece03c72f7fa33d80fc2058d97ab36c58e74c
host_key_id (Vector 114's admin host key):
  c9af40eb9b130ea15cb3a77b70e28e378ad35aa9d4d21d690f42e77606ad52f2
host_wrap_key_id (Vector 155):
  a5aed69afdd344a7493191fd396ab7558124393ba2e760700e898db6e77b294a
preimage (124 bytes = 28-byte separator + 96 bytes):
  5343502d484f53542d4b45592d46494e4745525052494e542d56313a7dc579c6
  0669c259b2304efc8e5ece03c72f7fa33d80fc2058d97ab36c58e74cc9af40eb
  9b130ea15cb3a77b70e28e378ad35aa9d4d21d690f42e77606ad52f2a5aed69a
  fdd344a7493191fd396ab7558124393ba2e760700e898db6e77b294a
host_key_fingerprint (20 bytes):
  bd69b473426b360e7c5e4c4f2726844111c07ceb
```

**Conformance procedure.** Recompute the fingerprint from the three ids. An implementation that hashes the host wrapping public key in place of its `wrapping_key_id`, or orders the three ids differently, produces another fingerprint, and `add_host_key` refuses the pair under the fingerprint its host computer displayed.

### Vector 52: the context-export signature preimage — deleted 2026-12-19

**This vector is gone and this heading records why.** A member's SDK exports and imports no context state (`05-contexts.md` §5.16.7, "What it keeps"; ADR-071, "What not to build"), so the `SCP-CONTEXT-EXPORT-V3:` preimage this vector pinned belongs to no construct. A running context moves by the move export of `05-contexts.md` §5.16.2, "Move". That export is an HPKE Auth seal with info `"SCP-CONTEXT-MOVE-V1:" ‖ genesis_hash ‖ new_host_key` and signs no preimage, so this vector cannot pin it. The number 52 is not reused.

## 25.27 Node-List Vectors (§9.6.3)

**Vectors 43 to 46, 90 and 91 are withdrawn, and their numbers are not reused.** Vector 43 pinned a witness's cosigned head, Vector 44 a node proof of control, Vector 45 a witness's conflict statement, Vector 46 the two-heads fault proof, Vector 90 the node identifier derived from a node key, and Vector 91 the node binding. A node holds no key and signs nothing, and no witness signs (`09-security-model.md` §9.7.4.2 definitions, §9.7.4.3), so none of these objects exists and no vector can pin one. A `NodeId` is `SHA-256("SCP-NODE-URL-ID-V1:" || canonical URL)` (`09-security-model.md` §9.18.2).

### Vector 49: a node-list record

A node-list record (`09-security-model.md` §9.6.3) in its `0x06` frame (§9.10.12), built from values this section already prints. The node-list context is Vector 101's: its `operator_set` (two operators, threshold 2), `rest_digest` and `genesis_hash`. It carries Vector 111's two host assignments, member first because the member operator's identifier sorts first; `sequence` is 1; and its entries are the URLs `wss://node.example.com/scp/v1` and `wss://node2.example.com/scp/v1`, in that order, because byte 10 is `.` (0x2e) against `2` (0x32). Both operators sign, in ascending operator order, each with its Vector 111 host key and the `key_state_head` its assignment names, over the whole preimage of `SHA-256("SCP-CONTEXT-RECORD-SIG-V1:" ‖ node_list_digest ‖ operator ‖ host_key_id ‖ key_state_head)` under `SCP-HOST-SIGNATURE-V1` (`05-contexts.md` §5.16.5, "Record signature"; `09-security-model.md` §9.5). Each `record_sig` is `operator ‖ host_key_id ‖ key_state_head ‖` its 4,732-byte signature field, 4,828 bytes; each assignment is 4,868 bytes, so the vector prints each record signature's first 96 bytes and its signature, and the frame's length and SHA-256. The fixture file of §25.1 holds each signature field under the entry the block names.

```
operator_set (104 bytes):
  0000000200000002142516f4db11b332ec8b26c5c241726e66993f9e473589bcd0bfff073143cd40441ce1330047569fe7460b348820a07bdd40aadd97f543c5
  a99b00e9f65d2391441ce1330047569fe7460b348820a07bdd40aadd97f543c5a99b00e9f65d2391
rest_digest:
  0x019d6b9658a2646074cbbbcbfbe6079bb637350902fc3f97801beda7e9dfebf3
genesis_hash:
  0xb846d8f0ac7611fa67bd69717e95e5e944e9096d11f18a693001ea6f1d198ce9
sequence: 1
m (assignment count): 2
assignment_digest, member:
  0x31f02f3d3b3c54511101d639545b40aee25c29cd80b2540291329596dbe38bfe
assignment_digest, admin:
  0x7a493aacf8ea74f446abe16fb87cc0de9497b626dececd77b46db2b3c327c905
url 0: wss://node.example.com/scp/v1
url 1: wss://node2.example.com/scp/v1
entries preimage = BE32(e) ‖ e × (BE32(len) ‖ url) (71 bytes):
  000000020000001d7773733a2f2f6e6f64652e6578616d706c652e636f6d2f7363702f76310000001e7773733a2f2f6e6f6465322e6578616d706c652e636f6d
  2f7363702f7631
entries_hash:
  0x6a675aca8fc85a8452e596d44a7f5eee8ec0027d9c98d4fe6ce12ae005c53ad4
node_list_digest preimage (157 bytes):
  5343502d4e4f44452d4c4953542d56313ab846d8f0ac7611fa67bd69717e95e5e944e9096d11f18a693001ea6f1d198ce900000000000000010000000231f02f
  3d3b3c54511101d639545b40aee25c29cd80b2540291329596dbe38bfe7a493aacf8ea74f446abe16fb87cc0de9497b626dececd77b46db2b3c327c9056a675a
  ca8fc85a8452e596d44a7f5eee8ec0027d9c98d4fe6ce12ae005c53ad4
node_list_digest:
  0x38c725014493039de1635f4f7617d95d050f1eb41986848b9a838fa73393ec91
record_sig, member (4828 bytes), operator ‖ host_key_id ‖ key_state_head:
  142516f4db11b332ec8b26c5c241726e66993f9e473589bcd0bfff073143cd40dbabd4645192121040f271f8715fb77eba61ae76ff72f4ea6dd04ff90f48422b
  7baa60666438799244bdc285f830059f419b35a0918eb77771e493217b2fbc08
  Composite signature, the member operator's Vector 111 host key, context SCP-HOST-SIGNATURE-V1, over the record-signature preimage over node_list_digest
  (ML-DSA-87 rnd = SHA-256("SCP test vector rnd vector_49.record_sig_member")):
    signature length: 4730 bytes
    P-384 part, DER (103 bytes):
      3065023100c82c48999ca2f3820e205d18800bd51185b255c28784936921c146
      90425198b271b960ccfa61786cd13adce9f43af1e602301a4cd4928b8f70b53b
      80cbe61586d740bc3f12f29ef80f2cf63593e65eaa28107b119bd8e6ef3cfecb
      d63b4ce348d5d6
    SHA-256 of the 4,732-byte signature field, fixture entry "vector_49.record_sig_member":
      375cc2251cec4044892b226ddb7135ac4828b2d3b36a95fb9db6890e73e53266
record_sig, admin (4828 bytes), operator ‖ host_key_id ‖ key_state_head:
  441ce1330047569fe7460b348820a07bdd40aadd97f543c5a99b00e9f65d23914eb95babc5939adcd9225b2588273c22d2d96c82c05c26869b9b95b9d7fedadb
  9ab5bf02a10a4454e75b4ae46e36190d456fb0e4bd3bb550d50418c4012d6db1
  Composite signature, the admin operator's Vector 111 host key, context SCP-HOST-SIGNATURE-V1, over the record-signature preimage over node_list_digest
  (ML-DSA-87 rnd = SHA-256("SCP test vector rnd vector_49.record_sig_admin")):
    signature length: 4729 bytes
    P-384 part, DER (102 bytes):
      30640230694ba653e9495c6419d8e3cfde577c19791374829c15319346848892
      b8ba449911e6c462899d6fbb794fbbdb995c8d50023038c81d74cf75558a6afc
      a0374f0591ae9e79806b3a870f05b186eb530cd3afd8cb0c733d9ee6e58aaf66
      b2f500be09fd
    SHA-256 of the 4,732-byte signature field, fixture entry "vector_49.record_sig_admin":
      697cea498bf0be1ea239fc5292e730e6bf8a99cb76d30ba8dce6db6eae5c36c0
frame = 0x06 ‖ node_list_record (node_list_record 19647 bytes): 19648 bytes, SHA-256
  db607a9d27c385eae91fc53371937be9e4486fbd2a7dd58daae4cee434c0b5cb
routing id = SHA-256("scp:nls:" ‖ genesis_hash):
  0xdd1c78c5234119fb35e1415b0afee5d56bea7631a2b87246b2f3827b9d9f0c1b
```

**Conformance procedure.** Decode the frame field by field, refusing any byte the layout does not take; recompute `genesis_hash` from `operator_set` and `rest_digest` under §5.16.6 and compare it with the frame's field; recompute `entries_hash` and `node_list_digest`; verify each `record_sig` under the host key it names; and re-encode the record, which must give the frame byte for byte. An implementation that writes anything after a URL inside an entry, as the withdrawn layout's node bindings did, produces another `entries_hash` and another digest, and a strict decoder refuses its frame.

## 25.28 Pre-Rotation Commitment and Service Record Vectors (§9.7.4.2 definitions, `03-identity.md` §3.10.13)

### Vector 47: the pre-rotation commitment

The commitment is `SHA-256("SCP-PREROTATION-COMMITMENT-V1:" ‖ pre_rotation_public_key)` over one member of the next set, the public key being a 48-byte SLH-DSA-SHA2-192s public key carrying no length prefix (§9.7.4.2 definitions). Two distinct keys give two distinct commitments.

```
47a — Vector 41's next member, seed SHA-256("scp-25-v41-next")
      public key:
      9fb393e08013962b4571fcb5573588991e5a955e0f3131999127848a5d1a3e72
      b60280db2759e19a69c6f9a8b9840b09
      preimage (78 bytes = 30-byte separator + 48-byte key):
      5343502d505245524f544154494f4e2d434f4d4d49544d454e542d56313a9fb3
      93e08013962b4571fcb5573588991e5a955e0f3131999127848a5d1a3e72b602
      80db2759e19a69c6f9a8b9840b09
      commitment:
      5674923625bca44cd88531473f99f197f910ed9984928b517566e7b08423d6e1

47b — Vector 53's next member, seed SHA-256("scp-25-v53-next")
      public key:
      a6b69011eeebb267fdb38da21c9173ad86f05c59ba2284410a39e31ea7eca773
      50326231f0b1cd7ec969f49e01a19338
      preimage (78 bytes):
      5343502d505245524f544154494f4e2d434f4d4d49544d454e542d56313aa6b6
      9011eeebb267fdb38da21c9173ad86f05c59ba2284410a39e31ea7eca7735032
      6231f0b1cd7ec969f49e01a19338
      commitment:
      22d361dc8dbb1f5b6b1467980863b556eb4e0f6d2f32823c341848e2b5acd600
```

### Vector 48: a service record signed by the designated operational key

A service record is `(identifier, sequence, entries)`, and `03-identity.md` §3.10.13 states its preimage: every entry carries its `id`, `type` and `serviceEndpoint` under the variable-length rule and nothing after them. The identifier is Vector 41's. The signature is the composite signature of Vector 41's `#active` key, the key the record's `service_key_role` designates, over the whole preimage under `SCP-ACTIVE-SIGNATURE-V1` (§3.10.13, §9.5). The record's sequence is its own and is unrelated to the key-event log's. Entries 0 and 1 are `SCPNode` entries (`18-addressability-and-deployment.md` §18.2.1). Entry 2 is an `IdentityPrivateState` entry, whose target's derivation id every device derives from its URL (`03-identity.md` §3.7). Entry 3 is an `SCPNode` entry whose `serviceEndpoint` carries a query, so it has no canonical form under `09-security-model.md` §9.18.2: the signature covers it, and a reader keeps the record and routes to no node for that entry.

```
identifier:    7dc579c60669c259b2304efc8e5ece03c72f7fa33d80fc2058d97ab36c58e74c
sequence:      4
entry_count:   4
  entry 0:  id "#scp-node-1", type "SCPNode", serviceEndpoint "wss://node.example.com/scp/v1"
  entry 1:  id "#scp-node-2", type "SCPNode", serviceEndpoint "wss://node2.example.com/scp/v1"
  entry 2:  id "#private-state-1", type "IdentityPrivateState", serviceEndpoint "wss://node.example.com/scp/v1"
  entry 3:  id "#scp-node-3", type "SCPNode", serviceEndpoint "wss://node3.example.com/scp/v1?region=eu"

entries field (270 bytes) = BE32(4) || each entry's id, type, serviceEndpoint
under §9.5.1's variable-length rule, in that order, with no discriminator and
nothing after them:
  000000040000000b237363702d6e6f64652d31000000075343504e6f64650000
  001d7773733a2f2f6e6f64652e6578616d706c652e636f6d2f7363702f763100
  00000b237363702d6e6f64652d32000000075343504e6f64650000001e777373
  3a2f2f6e6f6465322e6578616d706c652e636f6d2f7363702f76310000001023
  707269766174652d73746174652d31000000144964656e746974795072697661
  746553746174650000001d7773733a2f2f6e6f64652e6578616d706c652e636f
  6d2f7363702f76310000000b237363702d6e6f64652d33000000075343504e6f
  6465000000287773733a2f2f6e6f6465332e6578616d706c652e636f6d2f7363
  702f76313f726567696f6e3d6575

Address, SHA-256("scp:svc:" || identifier):
  cce082286969ac9500077a76b7faf91c55e636f4288963ac04fd198188f4e433

Preimage (332 bytes = 22-byte separator + 310 field bytes):
  5343502d534552564943452d5245434f52442d56313a7dc579c60669c259b230
  4efc8e5ece03c72f7fa33d80fc2058d97ab36c58e74c00000000000000040000
  00040000000b237363702d6e6f64652d31000000075343504e6f64650000001d
  7773733a2f2f6e6f64652e6578616d706c652e636f6d2f7363702f7631000000
  0b237363702d6e6f64652d32000000075343504e6f64650000001e7773733a2f
  2f6e6f6465322e6578616d706c652e636f6d2f7363702f763100000010237072
  69766174652d73746174652d31000000144964656e7469747950726976617465
  53746174650000001d7773733a2f2f6e6f64652e6578616d706c652e636f6d2f
  7363702f76310000000b237363702d6e6f64652d33000000075343504e6f6465
  000000287773733a2f2f6e6f6465332e6578616d706c652e636f6d2f7363702f
  76313f726567696f6e3d6575
Canonical hash:
  491fc309a0706086a1d0d18f603443fc51d099942d9a305dc107906c6846f8fc
Composite signature, Vector 41's `#active` key (seed SHA-256("scp-25-v41-active")), context SCP-ACTIVE-SIGNATURE-V1, over the preimage above
(ML-DSA-87 rnd = SHA-256("SCP test vector rnd vector_48")):
  signature length: 4729 bytes
  P-384 part, DER (102 bytes):
    306402304894daba00a181478205b443197d3d052116adb138c68ec6c8181579
    63aa361ee53c96f84f433c78fb982edc398ae12402301c1df296ff865041f6f7
    d75c72d7d3c00c5176f45075f246d4f4b171a24bfebfa0c1f5f633be0bd7a60e
    171c1125015b
  SHA-256 of the 4,732-byte signature field, fixture entry "vector_48":
    be215f25197fd32a2481f6a8d2a659398963d3a7dd3808bac08dfdaf2ec59c0f
Object bytes on the wire: 5042 (310 field bytes + the 4,732-byte signature field)
```

**What an implementation matches.** No signer reproduces the signature bytes above, because the ML-DSA-87 part of every composite signature draws its own `rnd` (§9.5); §25.1 fixes one `rnd` so that the printed bytes are stable. A conformance check verifies the fixture's signature against the signing key, the preimage and the context string, refuses it under any other context string, and verifies a signature its own signer made over the same preimage.

### Vector 70: push signing bytes and push routing IDs

`09-security-model.md` §9.5.2 states the `PushRegistration` and `PushDeregistration` signature preimages, and §9.18.2 states the two push routing ID derivations. The registrant's `#active` key signs, and a node verifies, the whole preimage under `SCP-ACTIVE-SIGNATURE-V1` (§9.5), so these vectors print no signature. The registrant is the §25.1 sender fixture in its 56-byte `scp:` text form. The token is the 8 bytes `0123456789abcdef`. The registration carries the two routing IDs `SHA-256("SCP test vector push routing id 1")` and `SHA-256("SCP test vector push routing id 2")`, platform APNs (`0x01`) and timestamp 1700000000; the deregistration carries platform FCM (`0x02`) and timestamp 1700000300. Each preimage ends with the canonical relay URL under a 4-byte length and then `bridge_target`, 32 bare bytes.

Relays A and B are reached at their `"scp-push-registration"` IDs, so each of their preimages ends with the absent value `SHA-256(0x00)`. The bridge address is a `NodeAddress` whose `url` is the bridge node's URL `wss://bridge.example.com/scp/v1` and whose `bridge_target` is Vector 41's key-event routing id, the identity routing ID of `10-infrastructure-and-self-hosting.md` §10.12.4.1 (`09-security-model.md` §9.5.2, **NodeAddress**). Its preimages end with that target, and its push routing ID is the tier 3 form `SHA-256("scp-push-bridge:" || canonical bridge_url || bridge_target)`, which differs from the bridge relay's own `"scp-push-registration"` ID.

```
70a — relay A, "wss://relay.example", no target
      PushRegistration preimage (225 bytes):
      5343502d505553482d52454749535445522d56313a000000387363703a687636
      61337066733471636962746868336b61656b7a68666f327878716c666e696537
      757073366876637371736d6b6970796c6101000000080123456789abcdef0000
      0002f8f7da66a5b0f0d9466a2e1d8145fc72717465bb5e95638084d956dabd1e
      f6607c6b6cbf3a3930e627c126cfe0d79a6014853588f8aa56cfef59b6ef2725
      356e000000006553f100000000137773733a2f2f72656c61792e6578616d706c
      656e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa0
      1d
      PushDeregistration preimage (159 bytes):
      5343502d505553482d444552454749535445522d56313a000000387363703a68
      763661337066733471636962746868336b61656b7a68666f327878716c666e69
      6537757073366876637371736d6b6970796c6102000000080123456789abcdef
      000000006553f22c000000137773733a2f2f72656c61792e6578616d706c656e
      340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d
      push routing ID, SHA-256("scp-push-registration" || url):
      b980a702c8f9cc2504a164bde90549a079621c8306fdf64d2c3adefd2739367a

70b — relay B, "wss://relay.example/scp/v1", no target
      PushRegistration preimage (232 bytes):
      5343502d505553482d52454749535445522d56313a000000387363703a687636
      61337066733471636962746868336b61656b7a68666f327878716c666e696537
      757073366876637371736d6b6970796c6101000000080123456789abcdef0000
      0002f8f7da66a5b0f0d9466a2e1d8145fc72717465bb5e95638084d956dabd1e
      f6607c6b6cbf3a3930e627c126cfe0d79a6014853588f8aa56cfef59b6ef2725
      356e000000006553f1000000001a7773733a2f2f72656c61792e6578616d706c
      652f7363702f76316e340b9cffb37a989ca544e6bb780a2c78901d3fb3373876
      8511a30617afa01d
      PushDeregistration preimage (166 bytes):
      5343502d505553482d444552454749535445522d56313a000000387363703a68
      763661337066733471636962746868336b61656b7a68666f327878716c666e69
      6537757073366876637371736d6b6970796c6102000000080123456789abcdef
      000000006553f22c0000001a7773733a2f2f72656c61792e6578616d706c652f
      7363702f76316e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511
      a30617afa01d
      push routing ID, SHA-256("scp-push-registration" || url):
      b2f96d91d7b43038f18f9d1b686a5e033f8e07635e9baa819754d6a829942fcd

70c — the bridge address, "wss://bridge.example.com/scp/v1"
      bridge_target:
      12de2f623eb40ac3fd26c36710f3c8ba5d46229168d408749004bdba50dadc2a
      PushRegistration preimage (237 bytes):
      5343502d505553482d52454749535445522d56313a000000387363703a687636
      61337066733471636962746868336b61656b7a68666f327878716c666e696537
      757073366876637371736d6b6970796c6101000000080123456789abcdef0000
      0002f8f7da66a5b0f0d9466a2e1d8145fc72717465bb5e95638084d956dabd1e
      f6607c6b6cbf3a3930e627c126cfe0d79a6014853588f8aa56cfef59b6ef2725
      356e000000006553f1000000001f7773733a2f2f6272696467652e6578616d70
      6c652e636f6d2f7363702f763112de2f623eb40ac3fd26c36710f3c8ba5d4622
      9168d408749004bdba50dadc2a
      PushDeregistration preimage (171 bytes):
      5343502d505553482d444552454749535445522d56313a000000387363703a68
      763661337066733471636962746868336b61656b7a68666f327878716c666e69
      6537757073366876637371736d6b6970796c6102000000080123456789abcdef
      000000006553f22c0000001f7773733a2f2f6272696467652e6578616d706c65
      2e636f6d2f7363702f763112de2f623eb40ac3fd26c36710f3c8ba5d46229168
      d408749004bdba50dadc2a
      tier 3 routing preimage (79 bytes = 16-byte prefix + 31-byte URL + 32-byte target):
      7363702d707573682d6272696467653a7773733a2f2f6272696467652e657861
      6d706c652e636f6d2f7363702f763112de2f623eb40ac3fd26c36710f3c8ba5d
      46229168d408749004bdba50dadc2a
      tier 3 push routing ID:
      fea8408fb738327d468c006f78bb6d181c2fb6bca05a4bc6acc8caf1ed295394
      the bridge relay's own push routing ID, SHA-256("scp-push-registration" || url):
      e47cce36c946ac50a2ee3dbc40f0416d7012bf82344c8f24a756c0f62242eea1
```

**Conformance procedure.** An implementation that omits `bridge_target` produces preimages 32 bytes shorter: 193 bytes for relay A's registration and 127 for its deregistration. One that signs the absent value for the bridge entry produces 70c's preimages with their last 32 bytes replaced by `SHA-256(0x00)`, and a relay holding that entry rejects the signature with `4060`. One that appends the target to the `"scp-push-registration"` form produces `SHA-256("scp-push-registration" || url || target)`, which differs from 70c's tier 3 ID, and when the target is 32 printable ASCII bytes it equals the `"scp-push-registration"` ID of a longer URL.

## 25.29 Reveal-Authorized Event, Ranking and Identifier Text-Form Vectors (§9.7.4.2 definitions, R3, R6, `03-identity.md` §3.1)

Vectors 53 to 55, 68 and 69 each extend Vector 41's identity at sequence 1, with `predecessor_digest` Vector 41's preimage digest. Each reveal consumes the commitment Vector 41's inception fixed, over Vector 41's next member, and the standing root at each event's predecessor is Vector 41's one-member root. A reveal group names commitment index 0 under `SigningAlgorithm` `0x02`, and field 8 carries Vector 41's next member's 48-byte public key; a root, K′ or standing-root group names index 0 under `0x01`. Keys, printing and signing follow §25.26: no vector prints a signature, and `crates/scp-kel/tests/kel/vectors.rs` signs each event afresh, the reveal under `Recovery` and every composite index under `Root`.

**Snapshot order.** Vectors 54, 55 and 69 list the `Current` entries first and each dropped entry after them, under the snapshot-order rule §9.7.4.2's definitions state. Each dropped key in Vectors 54 and 55 is `Superseded`, because a successor takes its role; Vector 69's dropped key is `Compromised{from: 1}`, because the standing root asserts the compromise.

### Vector 53: a `CommitmentRollover`

The reveal group names commitment index 0 and the standing-root group names root index 0. Field 12 fixes one fresh commitment with custody `Passkey` and next threshold 1. Fields 5, 9, 10, 11 and 13 carry their sentinels.

```
consumed commitment (Vector 41's):
  5674923625bca44cd88531473f99f197f910ed9984928b517566e7b08423d6e1
next member 0 (seed SHA-256("scp-25-v53-next")), key_id:
  b76e5368f04c2f866eb6b7a5b22a9a31c85b54effa88d5c1bfad9cfb8e6a9bab
next commitment:
  22d361dc8dbb1f5b6b1467980863b556eb4e0f6d2f32823c341848e2b5acd600

fields 1 to 12 (201 bytes):
  037dc579c60669c259b2304efc8e5ece03c72f7fa33d80fc2058d97ab36c58e7
  4c00000000000000012c1fbf3c71f251f0f74e16fb9cdbd9de6e87d5062db705
  bb3f2843ff852929550000000001000000000100000000010200000001010000
  00019fb393e08013962b4571fcb5573588991e5a955e0f3131999127848a5d1a
  3e72b60280db2759e19a69c6f9a8b9840b090000000000000000000000000100
  00000122d361dc8dbb1f5b6b1467980863b556eb4e0f6d2f32823c341848e2b5
  acd600010200000001
field 13: 00000000   (BE32(0), the event installs no signing key)
signed preimage, "SCP-KEL-EVENT-V1:" ‖ fields 1 to 13: 222 bytes
preimage digest, SHA-256(signed preimage):
  eae9e2e1d34874e33c6000f1e36da4f6b2e5c713ace80ccba6dcd58877ba217e
encoded length (§9.18.17 MAX_EVENT_BYTES, 245,760): 21,178 bytes
```

### Vector 54: a `RootRecovery{CoSigns}`

`standing_root` is `0x01`, and the event names three groups: the reveal, the installed set K′, then the standing root. K′ is one member at threshold 1, which field 9 installs. The snapshot lists K′ and a fresh `#active` `Current`, then Vector 41's root member and `#active` `Superseded`, with root threshold 1. Field 12 fixes one fresh commitment with next threshold 1, field 11 is `BE32(0)`, and field 13 carries K′'s public key, then the new `#active`'s.

```
K′ member 0 (seed SHA-256("scp-25-v54-root")), key_id:
  13cae33ba7c42ea2db2193ac00f566f019a55bd7e0469f3c8caa5a45f71e8e15
new #active (seed SHA-256("scp-25-v54-active")), key_id:
  be841f38402134a8d5b0a1187db65239b7bdf547187ae45f7c31d29fc76f0b6c
next member 0 (seed SHA-256("scp-25-v54-next")), key_id:
  1ade065625da0d7a6b579bdcd7c1681bdc8ffc41a4d9fc57934b1ecad2b475f2
next commitment:
  3d986e560d2b7e12e6e7f594487c44d30f03c772db24d1468843aeffb6f3512b

fields 1 to 12 (460 bytes):
  047dc579c60669c259b2304efc8e5ece03c72f7fa33d80fc2058d97ab36c58e7
  4c00000000000000012c1fbf3c71f251f0f74e16fb9cdbd9de6e87d5062db705
  bb3f2843ff852929550100000001000000000100000000010000000001020000
  0001010000000101000000019fb393e08013962b4571fcb5573588991e5a955e
  0f3131999127848a5d1a3e72b60280db2759e19a69c6f9a8b9840b0900000001
  13cae33ba7c42ea2db2193ac00f566f019a55bd7e0469f3c8caa5a45f71e8e15
  00000001000000010000000413cae33ba7c42ea2db2193ac00f566f019a55bd7
  e0469f3c8caa5a45f71e8e15010100000000000000000101be841f38402134a8
  d5b0a1187db65239b7bdf547187ae45f7c31d29fc76f0b6c0201000000000000
  0000010186fd109505b6c7acb9f0d558d64a33b47ab14fd46ed80c7c07d5286e
  853471d00102000000000000000001014c7c185f114050f9113ee86a3d07158f
  1d56889a48a1f4e34e83a28f682486cd02020000000000000000010102000000
  0000000000000000000000000000000000000000000000000000000000000000
  0001000000013d986e560d2b7e12e6e7f594487c44d30f03c772db24d1468843
  aeffb6f3512b010200000001
field 13 (5,382 bytes), BE32(2) ‖ K′ member 0 ‖ new #active, SHA-256:
  73abc23144f40574b45d873bf0becef114fa2ac44e8ee22f24b412ec42fc9e4e
signed preimage, "SCP-KEL-EVENT-V1:" ‖ fields 1 to 13: 5,859 bytes
preimage digest, SHA-256(signed preimage):
  eb324b7915e2378f5e501a4dd6fa9656ed08b8cc8fdbc05c7ec6edb6431236e6
encoded length (§9.18.17 MAX_EVENT_BYTES, 245,760): 31,547 bytes
```

### Vector 55: a `RootRecovery{Lost}`

`standing_root` is `0x02`, and the event names two groups: the reveal, then the installed set K′. No standing-root group appears, so the event names no index for one, and its signature field holds one composite signature fewer than Vector 54's. Every other field follows Vector 54's layout with its own keys.

```
K′ member 0 (seed SHA-256("scp-25-v55-root")), key_id:
  78aa29df574e55ca99383693514012ecec8c930c3a1d7fee1ef383df92d95e51
new #active (seed SHA-256("scp-25-v55-active")), key_id:
  41df5164da9af0ca924d8f1da1214772abe6cde55a3d28a63f4a5c732e55ab82
next member 0 (seed SHA-256("scp-25-v55-next")), key_id:
  2f08c1223686982e9dd283f4586daf818b1cc48083745eff6e1b69fcbd77bd48
next commitment:
  e4e4495692ba4e72f33137bf301f67d831e6c0e259ca14e13661ba14183bdf5d

fields 1 to 12 (450 bytes):
  047dc579c60669c259b2304efc8e5ece03c72f7fa33d80fc2058d97ab36c58e7
  4c00000000000000012c1fbf3c71f251f0f74e16fb9cdbd9de6e87d5062db705
  bb3f2843ff852929550200000001000000000100000000010200000001010000
  00019fb393e08013962b4571fcb5573588991e5a955e0f3131999127848a5d1a
  3e72b60280db2759e19a69c6f9a8b9840b090000000178aa29df574e55ca9938
  3693514012ecec8c930c3a1d7fee1ef383df92d95e5100000001000000010000
  000478aa29df574e55ca99383693514012ecec8c930c3a1d7fee1ef383df92d9
  5e5101010000000000000000010141df5164da9af0ca924d8f1da1214772abe6
  cde55a3d28a63f4a5c732e55ab8202010000000000000000010186fd109505b6
  c7acb9f0d558d64a33b47ab14fd46ed80c7c07d5286e853471d0010200000000
  0000000001014c7c185f114050f9113ee86a3d07158f1d56889a48a1f4e34e83
  a28f682486cd0202000000000000000001010200000000000000000000000000
  00000000000000000000000000000000000000000000000100000001e4e44956
  92ba4e72f33137bf301f67d831e6c0e259ca14e13661ba14183bdf5d01020000
  0001
field 13 (5,382 bytes), BE32(2) ‖ K′ member 0 ‖ new #active, SHA-256:
  8f4c75130653b9b58e8a633f28083cf66aaf42c4b9465bd749309a6770108398
signed preimage, "SCP-KEL-EVENT-V1:" ‖ fields 1 to 13: 5,849 bytes
preimage digest, SHA-256(signed preimage):
  06726950207ba5923edb3a2c51bfc2cfa365728442cde48e3253595281958c98
encoded length (§9.18.17 MAX_EVENT_BYTES, 245,760): 26,805 bytes
```

### Vector 56: R6 ranks a rank-1 suffix above a rank-2 suffix

A verifier holding Vector 41's inception receives Vector 54 and Vector 55, two suffixes that diverge from that event. Each suffix's first event reveals the commitment standing at the shared prefix. Vector 54's first event carries a standing-root signature that verifies against the root standing at its predecessor, so R6 ranks that suffix 1. Vector 55's first event carries none, so R6 ranks that suffix 2. The lower rank number wins, and the winning suffix supersedes the losing one in its entirety.

```
shared prefix head (Vector 41's preimage digest):
  2c1fbf3c71f251f0f74e16fb9cdbd9de6e87d5062db705bb3f2843ff85292955
standing commitment at the shared prefix:
  5674923625bca44cd88531473f99f197f910ed9984928b517566e7b08423d6e1
suffix A head (Vector 54):
  eb324b7915e2378f5e501a4dd6fa9656ed08b8cc8fdbc05c7ec6edb6431236e6
suffix A rank: 1
suffix B head (Vector 55):
  06726950207ba5923edb3a2c51bfc2cfa365728442cde48e3253595281958c98
suffix B rank: 2
winner:
  eb324b7915e2378f5e501a4dd6fa9656ed08b8cc8fdbc05c7ec6edb6431236e6
```

### Vector 57: the identifier's text form

`03-identity.md` §3.1 fixes the text form as `scp:` followed by the RFC 4648 base32 encoding of the identifier's 32 bytes, lowercase and without padding. A parser rejects the two variants below with `IdentityError::NonCanonicalIdentifier`, or with a `NonCanonicalIdentifier` error of its own that the identity API maps to that variant (`03-identity.md` §3.1).

```
identifier (Vector 41):
  7dc579c60669c259b2304efc8e5ece03c72f7fa33d80fc2058d97ab36c58e74c
text form (56 characters):
  scp:pxcxtrqgnhbftmrqj36i4xwoapds675dhwapyicy3f5lg3cy45ga
rejected, uppercase:
  scp:PXCXTRQGNHBFTMRQJ36I4XWOAPDS675DHWAPYICY3F5LG3CY45GA
rejected, padded:
  scp:pxcxtrqgnhbftmrqj36i4xwoapds675dhwapyicy3f5lg3cy45ga====
```

### Vector 68: a root-co-signed `CommitmentRollover` that abandons

Vector 53's event with field 12 declaring abandonment: the one byte `0x00` and nothing after it, so fields 1 to 12 are 42 bytes shorter than Vector 53's. Every byte before field 12 equals Vector 53's, and the groups, the revealed key and the consumed commitment are Vector 53's. The standing root co-signs, which R4 requires of every abandoning rollover.

```
continuation: 0x00   (Abandons)
consumed commitment:
  5674923625bca44cd88531473f99f197f910ed9984928b517566e7b08423d6e1

fields 1 to 12 (159 bytes):
  037dc579c60669c259b2304efc8e5ece03c72f7fa33d80fc2058d97ab36c58e7
  4c00000000000000012c1fbf3c71f251f0f74e16fb9cdbd9de6e87d5062db705
  bb3f2843ff852929550000000001000000000100000000010200000001010000
  00019fb393e08013962b4571fcb5573588991e5a955e0f3131999127848a5d1a
  3e72b60280db2759e19a69c6f9a8b9840b0900000000000000000000000000
field 13: 00000000   (BE32(0), the event installs no signing key)
signed preimage, "SCP-KEL-EVENT-V1:" ‖ fields 1 to 13: 180 bytes
preimage digest, SHA-256(signed preimage):
  a342a3eae3a8934a243ce280e63bfe520232e0fa70a0e22a86877456ff5fdb26
encoded length (§9.18.17 MAX_EVENT_BYTES, 245,760): 21,136 bytes
```

**Conformance procedure.** A chain of Vector 41 then Vector 68 is valid and terminal: R4 discards any event whose predecessor chain contains Vector 68. An implementation that writes field 12's abandonment as `BE32(0)`, the absent-field sentinel, produces fields 1 to 12 three bytes longer and a different digest.

### Vector 69: a `KeyState` that drops a key as `Compromised{from: N}`

A `KeyState` at sequence 1, signed by the standing root alone, that keeps root member 0, installs a fresh `#active` key, and drops Vector 41's `#active` as `Compromised` from position 1. N is the event's own sequence, the largest value R8 admits on this event. Fields 5, 8, 9 and 12 carry their sentinels, field 11 is an empty list, and field 13 carries the fresh key.

```
new #active (seed SHA-256("scp-25-v69-active")), key_id:
  d421badeefdcd77e209d1a15f1f09e5fe6b918750db4ee963515fa69e53ddd30
compromised_from: 1   (the entry's eight bytes 0000000000000001)
Compromised entry (44 bytes) = Vector 41's #active key_id ‖ role 0x02 ‖ condition 0x04 ‖ BE64(1) ‖ custody 0x01 ‖ key algorithm 0x01:
  4c7c185f114050f9113ee86a3d07158f1d56889a48a1f4e34e83a28f682486cd
  020400000000000000010101

fields 1 to 12 (273 bytes):
  027dc579c60669c259b2304efc8e5ece03c72f7fa33d80fc2058d97ab36c58e7
  4c00000000000000012c1fbf3c71f251f0f74e16fb9cdbd9de6e87d5062db705
  bb3f2843ff852929550000000001000000000101000000000000000000000001
  0000000386fd109505b6c7acb9f0d558d64a33b47ab14fd46ed80c7c07d5286e
  853471d0010100000000000000000101d421badeefdcd77e209d1a15f1f09e5f
  e6b918750db4ee963515fa69e53ddd300201000000000000000001014c7c185f
  114050f9113ee86a3d07158f1d56889a48a1f4e34e83a28f682486cd02040000
  0000000000010101020000000000000000000000000000000000000000000000
  0000000000000000000000000000000000
field 13 (2,693 bytes), BE32(1) ‖ new #active, SHA-256:
  baeeae8d69dd4ff027537caf1ed36a42757c15d05b417692771a48a8e20ca70c
signed preimage, "SCP-KEL-EVENT-V1:" ‖ fields 1 to 13: 2,983 bytes
preimage digest, SHA-256(signed preimage):
  716d573435cd71fd01778db0d7672fea60b3276119ac378b387b8ce552f80a06
encoded length (§9.18.17 MAX_EVENT_BYTES, 245,760): 7,715 bytes
```

**Conformance procedure.** Replaying Vector 41 then Vector 69 yields the third entry with condition `Compromised` and `compromised_from` 1. An implementation that drops the entry on replay, or that writes `compromised_from` as zero, loses the record the log-anchored evidence class of `09-security-model.md` §9.7.1 reads.

## 25.30 WebPush Token, Wake Body and VAPID JWT Vectors (`22-human-readable-addressing.md` §22.11.4, `10-infrastructure-and-self-hosting.md` §10.7.1)

Both vectors take the subscription keys and the sender inputs of RFC 8291 Appendix A, so an implementer checks the WebPush encryption against the RFC's published example first and against these vectors second. The generator reproduces the RFC 8291 Appendix A ciphertext, FIPS 197 Appendix C.1 and the zero-key GCM test case before it prints a byte.

### Vector 59: a WebPush token

The token encodes one browser subscription as `BE32(len(endpoint)) || endpoint || p256dh || auth` (§22.11.4). `p256dh` and `auth` are the user agent's public key and authentication secret from RFC 8291 Appendix A, and the endpoint takes the form of the push resource URLs RFC 8030 prints.

```
endpoint (59 bytes):
  https://push.example.net/p/LBhhw0OohO-Wl4Oi971UGsB7sdQGUibx
p256dh (RFC 8291 Appendix A ua_public):
  042571b2becdfde360551aaf1ed0f4cd366c11cebe555f89bcb7b186a5333917
  3168ece2ebe018597bd30479b86e3c8f8eced577ca59187e9246990db682008b
  0e
auth (RFC 8291 Appendix A auth):
  05305932a1c7eabe13b6cec9fda48882
token (144 bytes):
  0000003b68747470733a2f2f707573682e6578616d706c652e6e65742f702f4c
  42686877304f6f684f2d576c344f693937315547734237736451475569627804
  2571b2becdfde360551aaf1ed0f4cd366c11cebe555f89bcb7b186a533391731
  68ece2ebe018597bd30479b86e3c8f8eced577ca59187e9246990db682008b0e
  05305932a1c7eabe13b6cec9fda48882
longest token, with a 2,048-byte endpoint (§9.18.13):
  2133 bytes
```

### Vector 60: a WebPush wake body and its `Authorization` header

The body is the RFC 8291 encryption of the wake plaintext `{"scp":"1"}` as one aes128gcm record with `rs` 4,096 (§10.7.1 step 5). A relay draws a fresh ephemeral key pair and salt for every wake, so no two real wake bodies match; this vector fixes both to RFC 8291 Appendix A's `as_private` and `salt`, so it reproduces exactly. The intermediates follow RFC 8291 §3.4 and RFC 8188 §2: `prk_key = HMAC-SHA256(auth, ecdh_secret)`, `ikm = HMAC-SHA256(prk_key, "WebPush: info" || 0x00 || ua_public || as_public || 0x01)`, `prk = HMAC-SHA256(salt, ikm)`, `cek` the first 16 bytes of `HMAC-SHA256(prk, "Content-Encoding: aes128gcm" || 0x00 || 0x01)`, and `nonce` the first 12 bytes of `HMAC-SHA256(prk, "Content-Encoding: nonce" || 0x00 || 0x01)`. The record encrypts the plaintext followed by the delimiter `0x02`.

```
plaintext (11 bytes):
  7b22736370223a2231227d
ephemeral private key (RFC 8291 Appendix A as_private):
  c9f58f89813e9f8e872e71f42aa64e1757c9254dcc62b72ddc010bb4043ea11c
ephemeral public key (keyid):
  04fe33f4ab0dea71914db55823f73b54948f41306d920732dbb9a59a53286482
  200e597a7b7bc260ba1c227998580992e93973002f3012a28ae8f06bbb78e5ec
  0f
salt (RFC 8291 Appendix A salt):
  0c6bfaadad67958803092d454676f397
ecdh_secret:
  932acbd63208387133837b0cd995911c3441eb66000998614a592727aef6912b
prk_key:
  4a7af724cc5a1d50d71d6267e70742e765a3a42b5dd84204181ca40dc656df69
ikm:
  4b895831bfcbd05c427aad16843c7cd772a0498a94dba90ecb359476c5d8cab8
prk:
  d3dfde5191abb2fc428430864427642e20d7ad178638455e48274270f0522527
cek:
  a088555b4e0c45dcb65cdf4288a2f14e
nonce:
  e21ffde6495727913faa7a0d
header, salt || rs || idlen || keyid (86 bytes):
  0c6bfaadad67958803092d454676f397000010004104fe33f4ab0dea71914db5
  5823f73b54948f41306d920732dbb9a59a53286482200e597a7b7bc260ba1c22
  7998580992e93973002f3012a28ae8f06bbb78e5ec0f
ciphertext, AES-128-GCM of plaintext || 0x02 with its tag (28 bytes):
  deddc85612f0a034109eae8c1bde9c4f0cc78cfeb46af48de50400fd
body (114 bytes):
  0c6bfaadad67958803092d454676f397000010004104fe33f4ab0dea71914db5
  5823f73b54948f41306d920732dbb9a59a53286482200e597a7b7bc260ba1c22
  7998580992e93973002f3012a28ae8f06bbb78e5ec0fdeddc85612f0a034109e
  ae8c1bde9c4f0cc78cfeb46af48de50400fd
```

The VAPID key is §25.2's reference key, which is not the ephemeral key, as RFC 8292 §2 requires. `aud` is the origin of Vector 59's endpoint, and an endpoint that names port 8443 has the audience `https://push.example.net:8443`. The claims below are serialized with no whitespace in the order `aud`, `exp`, `sub`. §10.7.1 fixes neither that order nor `exp`, so an implementation reproduces the signature only from this exact claims string; with any other claims it checks that the signature verifies under `k`. The signature is RFC 6979 ECDSA over the SHA-256 of the signing input, low-`s`, as `r || s`.

```
VAPID public key k (§25.2 reference key, uncompressed, base64url):
  BDscrCP0XPHN_fCzL493e5kWbBtpZJwilbFReIPUfzAnRxaVV054co31A6DCHdHa
  n3t3JS2DmFJ6GyF3x4Ik8FE
JOSE header:
  {"typ":"JWT","alg":"ES256"}
claims:
  {"aud":"https://push.example.net","exp":1700043200,"sub":"mailto
  :operator@relay.example"}
signing input:
  eyJ0eXAiOiJKV1QiLCJhbGciOiJFUzI1NiJ9.eyJhdWQiOiJodHRwczovL3B1c2g
  uZXhhbXBsZS5uZXQiLCJleHAiOjE3MDAwNDMyMDAsInN1YiI6Im1haWx0bzpvcGV
  yYXRvckByZWxheS5leGFtcGxlIn0
SHA-256(signing input):
  5585c581e754d22b3281c15282d1c472f8c9c3255bcfff34fe2147cf1c29ab09
signature (r || s):
  5716be9290e287360d15c7473601159c64693b6caccd5b380fb0593c9a156a57
  6288a822d005ad23ec01035ef237c9c8e008b0c3d717e47a4766a70e1d8ef621
Authorization header value:
  vapid t=eyJ0eXAiOiJKV1QiLCJhbGciOiJFUzI1NiJ9.eyJhdWQiOiJodHRwczo
  vL3B1c2guZXhhbXBsZS5uZXQiLCJleHAiOjE3MDAwNDMyMDAsInN1YiI6Im1haWx
  0bzpvcGVyYXRvckByZWxheS5leGFtcGxlIn0.Vxa-kpDihzYNFcdHNgEVnGRpO2y
  szVs4D7BZPJoValdiiKgi0AWtI-wBA17yN8nI4Aiww9cX5HpHZqcOHY72IQ, k=B
  DscrCP0XPHN_fCzL493e5kWbBtpZJwilbFReIPUfzAnRxaVV054co31A6DCHdHan
  3t3JS2DmFJ6GyF3x4Ik8FE
```

The claims string, the signing input and the header value are each one line; the breaks above wrap them for width only.

## 25.31 Trust Challenge Vectors (§7.3.4)

`07-trust-validation-and-capabilities.md` §7.3.4 fixes four encodings: the request preimage under `SCP-CHALLENGE-REQ-V1:`, the response preimage under `SCP-CHALLENGE-RESP-V1:`, the verification record preimage under `SCP-CHALLENGE-VERIFY-V1:`, and the `verification_id` and `suite_digest` derivations. §7.3.4.6 fixes the capability definition preimage under `SCP-CAPABILITY-DEFINITION-V1:`. The request and record encodings each changed under the same separator, and no earlier encoding has a vector. None of these vectors carries a key or a signature: each pins a preimage, which the signer's `#active` key signs whole under `SCP-ACTIVE-SIGNATURE-V1` (§9.5), and its SHA-256 digest, which names the record, so none depends on the signature algorithm. `verifier` and `subject` are the §25.1 fixture identifiers of those roles, in the `scp:` text form, so each carries the length prefix `00000038`. `capability_uri` is an identifier-scoped URI whose definer is the fixture identifier `definer`. A protocol capability URI would need at least the minimum number of test cases §7.3.4.3 sets for it, 20 for `schema-validation/v1`, and a conforming SDK refuses a one-case request for one.

The five vectors share these inputs:

- `challenge_id`: the 32 bytes `01` through `20`;
- `capability_uri`: `scp:tfgiiao36zlseo2tzfoi32knfx6topped3qloxcsube5gdvfrqgq:capability:schema-validation/v1`, whose definer `scp:tfgiiao36zlseo2tzfoi32knfx6topped3qloxcsube5gdvfrqgq` ends in `q`, so the last base32 character carries four zero bits (§7.3.4.1);
- `created_at` 1700000000 and `expires_at` 1700086400, a one-day window;
- `max_retries` 2, `cooldown_secs` 3600 and `pass_threshold_bps` 8000, which equal Vector 65's definition;
- `context_id`: `test-context-01`;
- `verifier` and `subject`: the fixture identifiers `verifier` and `subject`.

```
challenge_id:   0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20
verifier:       scp:vsrmsobf2uzejsbdaag3txwauasjrpnt5wlkulhahbbfwtdfaapa
subject:        scp:ktarg6aqtsju6mh2ws3hk7t5kmsvmckq7d5eqwsmaw5di3e3p4ta
```

### Vector 65: the capability definition

The fixture URI is identifier-scoped, so its definition is a definer-signed §7.3.4.6 record. Inputs: `capability_uri` as above; `min_cases` `Total(1)`, so the tag byte is `00` and the count is 1; `pass_threshold_bps` 8000; `max_retries` 2; `cooldown_secs` 3600; `description` `Fixture definition for spec 25 vectors 59-62.`. The description is part of the preimage, so the vector keeps its text as written.

**`Def` (187 bytes):**

```
  5343502d4341504142494c4954592d444546494e4954494f4e2d56313a000000
  587363703a7466676969616f33367a6c73656f32747a666f6933326b6e667836
  746f7070656433716c6f7863737562653567647666727167713a636170616269
  6c6974793a736368656d612d76616c69646174696f6e2f763100000000010000
  1f400000000200000e100000002d4669787475726520646566696e6974696f6e
  20666f72207370656320323520766563746f72732035392d36322e
```

```
definition_digest = SHA-256(Def):  1947de3173cb08e14fa71bd41bb256274ba2b62e0d0d9e73b83af1a971ee8f67
```

### Vector 61: the challenge request

Inputs, beyond the shared ones: `definition_digest` the Vector 65 value; one test case with `test_id` `schema-validation-001`, `input` `{"name":"widget","count":3}`, `category` `schema` and `weight` 10000, whose expected output `SchemaMatch { schema: {"type":"object","required":["name","count"]} }` stays with the challenger and enters no byte of the request.

`input` enters the preimage as RFC 8785 canonical JSON behind a 4-byte big-endian length.

```
JCS(input):     {"count":3,"name":"widget"}
```

**`test_cases` field `T` (the count, then the one element; 74 bytes):**

```
  0000000100000015736368656d612d76616c69646174696f6e2d303031000000
  1b7b22636f756e74223a332c226e616d65223a22776964676574227d00000006
  736368656d6100002710
```

`suite_digest` is `SHA-256(T)` with no domain prefix, and Vectors 62 and 63 carry it. `T` carries no byte of the expected output:

```
suite_digest = SHA-256(T):  9cec9fc1c4c6a8a835e448fd94c33310692514aa51c4b52d2ba2d4a819f13cd8
```

**`R` (418 bytes):**

```
  5343502d4348414c4c454e47452d5245512d56313a0102030405060708090a0b
  0c0d0e0f101112131415161718191a1b1c1d1e1f20000000587363703a746667
  6969616f33367a6c73656f32747a666f6933326b6e667836746f707065643371
  6c6f7863737562653567647666727167713a6361706162696c6974793a736368
  656d612d76616c69646174696f6e2f76311947de3173cb08e14fa71bd41bb256
  274ba2b62e0d0d9e73b83af1a971ee8f670000000100000015736368656d612d
  76616c69646174696f6e2d3030310000001b7b22636f756e74223a332c226e61
  6d65223a22776964676574227d00000006736368656d61000027100000000065
  53f10000000000655542800000000200000e1000001f400000000f746573742d
  636f6e746578742d3031000000387363703a7673726d736f626632757a656a73
  626461616733747877617561736a72706e7435776c6b756c6861686262667774
  646661617061000000387363703a6b7461726736617174736a75366d68327773
  33686b3774356b6d73766d636b71376435657177736d61773564693365337034
  7461
```

```
D = SHA-256(R):  bf8a8adb49daf2eb0078296f1a4bd29a637b992aa1c795cf930a863978c0e7e2
```

### Vector 64: the challenge response, attempt 2

The subject answers the one case of Vector 61 with `{"count":3,"name":"widget"}`, which satisfies the schema. Inputs: `challenge_id` and `subject` as above; `request_digest` Vector 61's `D`; `attempt` 2; one output for `schema-validation-001`. Vector 64 is the first vector under `SCP-CHALLENGE-RESP-V1:`.

**`P` (210 bytes):**

```
  5343502d4348414c4c454e47452d524553502d56313a0102030405060708090a
  0b0c0d0e0f101112131415161718191a1b1c1d1e1f20bf8a8adb49daf2eb0078
  296f1a4bd29a637b992aa1c795cf930a863978c0e7e2000000387363703a6b74
  61726736617174736a75366d6832777333686b3774356b6d73766d636b713764
  35657177736d6177356469336533703474610000000200000001000000157363
  68656d612d76616c69646174696f6e2d3030310000001b7b22636f756e74223a
  332c226e616d65223a22776964676574227d
```

```
D_r = SHA-256(P):  f6e06ef6438935719b8b784119b6f75e8095ea27ffdfb8c60efc1c88bddb4949
```

### Vector 62: the verification record, failed attempt 1

Attempt 1 answered with `{"name":"widget"}`, which lacks the required `count`, so the case failed. Its response preimage takes the inputs of Vector 64 except `attempt` 1 and that output; the record's `response_digest` is that response's `D_r`.

**Attempt-1 response `P` (200 bytes):**

```
  5343502d4348414c4c454e47452d524553502d56313a0102030405060708090a
  0b0c0d0e0f101112131415161718191a1b1c1d1e1f20bf8a8adb49daf2eb0078
  296f1a4bd29a637b992aa1c795cf930a863978c0e7e2000000387363703a6b74
  61726736617174736a75366d6832777333686b3774356b6d73766d636b713764
  35657177736d6177356469336533703474610000000100000001000000157363
  68656d612d76616c69646174696f6e2d303031000000117b226e616d65223a22
  776964676574227d
```

```
D_r = SHA-256(P):  e2d6a7768d281382acb3573e23ba9c76f58c07509c2f7727a151b589a687a185
```

Record inputs: `verifier`, `subject`, `capability_uri` and `challenge_id` as above; `definition_digest` the Vector 65 value; `suite_digest` the Vector 61 value; `attempt` 1; `response_digest` the attempt-1 `D_r`; `max_retries` 2, `cooldown_secs` 3600 and `pass_threshold_bps` 8000; `min_category_cases` 1; `passed` false; `score` 0; `test_count` 1 and `pass_count` 0; `challenge_created_at` 1700000000 and `challenge_expires_at` 1700086400; `timestamp` 1700000600; `expires_at` 1707776600, `timestamp` plus 7776000 seconds (90 days); `context_id` `test-context-01`.

**`verification_id` preimage (256 bytes):**

```
  000000387363703a7673726d736f626632757a656a7362646161673374787761
  7561736a72706e7435776c6b756c686168626266777464666161706100000038
  7363703a6b7461726736617174736a75366d6832777333686b3774356b6d7376
  6d636b71376435657177736d617735646933653370347461000000587363703a
  7466676969616f33367a6c73656f32747a666f6933326b6e667836746f707065
  6433716c6f7863737562653567647666727167713a6361706162696c6974793a
  736368656d612d76616c69646174696f6e2f76310102030405060708090a0b0c
  0d0e0f101112131415161718191a1b1c1d1e1f2000000001000000006553f358
```

```
verification_id:               9554fd256e3c6bb5ee6c73e1ca28e72ade44785bde24d84c17869cb1da667b77
```

**`R_v` (480 bytes):**

```
  5343502d4348414c4c454e47452d5645524946592d56313a9554fd256e3c6bb5
  ee6c73e1ca28e72ade44785bde24d84c17869cb1da667b77000000387363703a
  7673726d736f626632757a656a73626461616733747877617561736a72706e74
  35776c6b756c6861686262667774646661617061000000387363703a6b746172
  6736617174736a75366d6832777333686b3774356b6d73766d636b7137643565
  7177736d617735646933653370347461000000587363703a7466676969616f33
  367a6c73656f32747a666f6933326b6e667836746f7070656433716c6f786373
  7562653567647666727167713a6361706162696c6974793a736368656d612d76
  616c69646174696f6e2f76311947de3173cb08e14fa71bd41bb256274ba2b62e
  0d0d9e73b83af1a971ee8f679cec9fc1c4c6a8a835e448fd94c33310692514aa
  51c4b52d2ba2d4a819f13cd80102030405060708090a0b0c0d0e0f1011121314
  15161718191a1b1c1d1e1f2000000001e2d6a7768d281382acb3573e23ba9c76
  f58c07509c2f7727a151b589a687a1850000000200000e1000001f4000000001
  00000000000000000100000000000000006553f1000000000065554280000000
  006553f3580000000065ca9a580000000f746573742d636f6e746578742d3031
```

```
D_v = SHA-256(R_v):            b4c5366bb9a106b8819cb974e602a6490a9b1b3f862497a6def7764d5bfa162d
```

### Vector 63: the verification record, passing attempt 2 at the cooldown boundary

Inputs as in Vector 62 except: `attempt` 2; `response_digest` Vector 64's `D_r`; `passed` true; `score` 10000; `pass_count` 1; `timestamp` 1700004200; `expires_at` 1707780200. The challenger graded attempt 2 at Vector 62's `timestamp` plus `cooldown_secs`, the earliest time §7.3.4 step 3 admits it.

**`verification_id` preimage (256 bytes):**

```
  000000387363703a7673726d736f626632757a656a7362646161673374787761
  7561736a72706e7435776c6b756c686168626266777464666161706100000038
  7363703a6b7461726736617174736a75366d6832777333686b3774356b6d7376
  6d636b71376435657177736d617735646933653370347461000000587363703a
  7466676969616f33367a6c73656f32747a666f6933326b6e667836746f707065
  6433716c6f7863737562653567647666727167713a6361706162696c6974793a
  736368656d612d76616c69646174696f6e2f76310102030405060708090a0b0c
  0d0e0f101112131415161718191a1b1c1d1e1f20000000020000000065540168
```

```
verification_id:               5cec3cdef9ef548b71a346c713eead24381a8cac1e0d422e1a788cf524d99d63
```

**`R_v` (480 bytes):**

```
  5343502d4348414c4c454e47452d5645524946592d56313a5cec3cdef9ef548b
  71a346c713eead24381a8cac1e0d422e1a788cf524d99d63000000387363703a
  7673726d736f626632757a656a73626461616733747877617561736a72706e74
  35776c6b756c6861686262667774646661617061000000387363703a6b746172
  6736617174736a75366d6832777333686b3774356b6d73766d636b7137643565
  7177736d617735646933653370347461000000587363703a7466676969616f33
  367a6c73656f32747a666f6933326b6e667836746f7070656433716c6f786373
  7562653567647666727167713a6361706162696c6974793a736368656d612d76
  616c69646174696f6e2f76311947de3173cb08e14fa71bd41bb256274ba2b62e
  0d0d9e73b83af1a971ee8f679cec9fc1c4c6a8a835e448fd94c33310692514aa
  51c4b52d2ba2d4a819f13cd80102030405060708090a0b0c0d0e0f1011121314
  15161718191a1b1c1d1e1f2000000002f6e06ef6438935719b8b784119b6f75e
  8095ea27ffdfb8c60efc1c88bddb49490000000200000e1000001f4000000001
  01000027100000000100000001000000006553f1000000000065554280000000
  00655401680000000065caa8680000000f746573742d636f6e746578742d3031
```

```
D_v = SHA-256(R_v):            765bf9ca092df576175ae942aae2a0cc501fba5f899a96dbd065157f5e6c0fa3
```

## 25.32 Participation Signer Derivation and Seed-Wrap Vectors (`07-trust-validation-and-capabilities.md` §7.3.2.1)

`07-trust-validation-and-capabilities.md` §7.3.2.1 fixes two constructions over a context's `participation_signing_seed`: the derivation of the participation signer's 32-byte `signer_seed` and the composite key §9.5 "Keys from seeds" derives from it, and the HPKE wrap of the seed to the holding admin's `scp_wrapping_key` (`0xFF01`) leaf key. `09-security-model.md` §9.18.3 registers their labels. `scripts/gen-test-vectors-p256.py` emits these bytes like every other keyed byte here, and it opens the Vector 67 seal through the `cryptography` package's ML-KEM-1024 decapsulation, which shares no code with the generator's encapsulation. The Rust tests in `crates/scp-protocol/src/trust/participation_seed.rs` check them.

Both vectors share these inputs:

- `participation_signing_seed`: the 32 bytes `00` through `1f`;
- `context_id`: `context-alpha`, whose 13 UTF-8 bytes are `636f6e746578742d616c706861`.

### Vector 66: the participation signing key

`salt` is the SHA-256 of the 27 ASCII bytes `SCP-PARTICIPATION-SIGNER-V1`. `info` is the 25 ASCII bytes `scp-participation-signer:` followed by the `context_id` bytes, with no length prefix. The expansion is 32 bytes, the `signer_seed`, and the signing key is the composite key of that seed (§9.5 "Keys from seeds"; PQ-014 criterion 4).

```
participation_signing_seed:
  000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
salt = SHA-256("SCP-PARTICIPATION-SIGNER-V1"):
  c23bba4622e901f27bfd4b0faf56328911bdae514b6eb4774cc4f9b35d8a1957
info (38 bytes):
  7363702d70617274696369706174696f6e2d7369676e65723a636f6e74657874
  2d616c706861
prk = HKDF-Extract(salt, participation_signing_seed):
  0b6cc9ae75973e9ccf9ab536d092e92483c516293a35b80128237ea90f86ac48
signer_seed = HKDF-Expand(prk, info, 32):
  94b394743b1d0d7f09077136f9f6480fbc6a48595db3784e02090535632139f6
signer public key (2689 bytes), SHA-256:
  e7d1d51641f7b01833d6f68f1178c463d27a8d96e1774b7c952ccf561b76bb8d
signer public key, P-384 part (97 bytes, uncompressed):
  045dba1ad06ae4b3c6fee317d2b57cd93fe471bdeec9613b7fbae0dd04a05971
  04186948f3d169c7101d2aa84eaaa30dbf2c106f149ad6ca4297e17806a613b7
  31b31cc34c841dfd72fe24373928b771ad430f11a14402ebf13201894edc163f
  71
signer key_id:
  53ad439b8c179aebaeb9455e8d3d74730624750d84429e72e07b810850df6cfe
```

An implementation that drops the salt, expands another length, or omits `context_id` from `info` derives a different `signer_seed` from these inputs, and one seed under another `context_id` derives another key.

### Vector 67: the seed wrap

The suite is HPKE base mode with MLKEM1024-P384, HKDF-SHA384 and AES-256-GCM (§9.5; RFC 9180 `kdf_id` `0x0002`, `aead_id` `0x0002`). The recipient is the MLKEM1024-P384 key whose 32-byte seed is the §25.2 reference private scalar's bytes. A real sender draws fresh encapsulation randomness for every wrap; this fixture fixes the 80 bytes of randomness to `00` through `4f`, the 32-byte ML-KEM `m` and then the 48-byte P-384 ephemeral scalar, so the bytes reproduce. `info` is the 28 ASCII bytes `scp-participation-seed-wrap:` followed by the `context_id` bytes, with no length prefix. The AAD is empty, the sequence number is 0, and the plaintext is the Vector 66 seed.

```
recipient seed:
  6f0712104c3f61ba04526a822836d3f4a13be12e09a8c3c7586b2da0c795998b
pkR (1,665 bytes), SHA-256:
  32935802346a7e3778d02f7bf4fcbef1132be92b4e861206d04e3b1320fa4580
encapsulation randomness (80 bytes):
  000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
  202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f
  404142434445464748494a4b4c4d4e4f
info (41 bytes):
  7363702d70617274696369706174696f6e2d736565642d777261703a636f6e74
  6578742d616c706861
aad:            (empty)
enc (1665 bytes), SHA-256:
  4c74e2bbf0e9bafdb8ec8292b1a6ac353127f26f4cb5995f1dbc2220f0744eba
ciphertext (48 bytes, the 32-byte sealed seed and the 16-byte tag):
  61be41055cc2803f91a4f001f96830ca9b0f3c73d35d9e35a7bc2f5f74b8ec3d
  baa31f56a100bf91de56ba1fbbb62f17
```

Opening `enc` and `ciphertext` with the recipient's private key under the same `info` and the empty AAD yields the Vector 66 seed, and deriving under Vector 66 from that seed yields Vector 66's signer public key, which is the comparison §7.3.2.1 requires of every opener. Opening under the `info` of any other `context_id` fails the AEAD tag check.

## 25.33 Concurrent-Commit Fork-Merge Vectors — deleted 2026-11-02

**These vectors are gone and this heading records why.** ADR-067's forks are gone: a running context appends exactly one Commit per epoch to one chain, and each member merges that Commit after it verifies it (`05-contexts.md` §5.16.2 item 1, §5.16.7). No member keeps a second branch, so the `ForkNotice` and `DepartureRequest` preimages, the fork record, `merge_state_hash`, the PPRF over child init secrets, the signed-leaf import, the re-check, the merge function G and the rank no longer exist, and the generator builds none of them. Vector numbers 71 to 79 stay unused.

## 25.34 Custody-Reachability Probe Vectors (`09-security-model.md` §9.7.4.1 item 5)

Step (d) of §9.7.4.1 item 5 confirms a non-copyable substrate is reachable with one test signature over the 53 bytes `"SCP-CUSTODY-PROBE-V1:" ‖ nonce`, unhashed, where the nonce is 32 fresh random bytes. The member signs them under its key's key-event context, `Recovery` for an SLH-DSA next-set key and `Root` for a composite key, and the signature verifies against the public key the commitment covers. The separator is the 21 ASCII bytes `SCP-CUSTODY-PROBE-V1:`; it is neither a prefix of `"SCP-KEL-EVENT-V1:"` nor prefixed by it, so no probe message equals a signed key-event preimage. A ceremony draws every nonce fresh; the two below are fixtures. Signatures are hedged, so no vector prints one: `crates/scp-kel/tests/kel/vectors.rs` signs 83a's message with Vector 41's next member and with its root member, and verifies each as a probe signature.

### Vector 83: the probe message

```
83a — nonce: the 32 bytes 00 through 1f
      nonce:
      000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
      message (53 bytes = 21-byte separator + 32-byte nonce):
      5343502d435553544f44592d50524f42452d56313a000102030405060708090a
      0b0c0d0e0f101112131415161718191a1b1c1d1e1f

83b — nonce: the 32 bytes 5a
      nonce:
      5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a
      message (53 bytes):
      5343502d435553544f44592d50524f42452d56313a5a5a5a5a5a5a5a5a5a5a5a
      5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a
```

A verifier accepts a signature over 83a's message as a probe signature over 83a's nonce. It rejects the same key's signature over a signed key-event preimage as a probe signature, because it rebuilds the message from the nonce and never takes the signed bytes from the signer.

## 25.35 Device-Attestation Vectors (`09-security-model.md` §9.3.1)

These vectors pin the four digests §9.3.1 of the security spec defines, the Play Integrity verdict a verifier signs, and the fingerprint of the root certificate an App Attest reader pins. The subject and the verifier are the fixture identifiers `SHA-256("SCP test vector identifier subject")` and `SHA-256("SCP test vector identifier verifier")` (§25.1). The context id is the 5 ASCII bytes `ctx-1`, and the context's `device_attestation_challenge` is the 32 bytes 20 through 3f. `scripts/gen-test-vectors-p256.py` builds every preimage from §9.3.1's byte layout with its own SHA-256 and composite-signature code and shares no code with the Rust reader.

### Vector 84: the binding digest `D` and the tag `T`

```
84a — D = SHA-256("SCP-DEVICE-ATTESTATION-V1:" || BE32(56) || subject text form
                  || BE32(5) || "ctx-1" || challenge)
      challenge (32 bytes):
      202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f
      preimage (127 bytes = 122 + 5):
      5343502d4445564943452d4154544553544154494f4e2d56313a000000387363
      703a6b7461726736617174736a75366d6832777333686b3774356b6d73766d63
      6b71376435657177736d617735646933653370347461000000056374782d3120
      2122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f
      D:
      66318c86819e17ad71427eabe4cf46590f16adb2bed9e43c9c7dc18ea060bbd3

84b — T = SHA-256("SCP-DEVICE-ATTESTATION-TAG-V1:" || BE32(56) || subject text form
                  || BE32(5) || "ctx-1" || challenge)
      preimage (131 bytes = 126 + 5):
      5343502d4445564943452d4154544553544154494f4e2d5441472d56313a0000
      00387363703a6b7461726736617174736a75366d6832777333686b3774356b6d
      73766d636b71376435657177736d617735646933653370347461000000056374
      782d31202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c
      3d3e3f
      T:
      4d462ead28cfe33b7cee1d01fd9da538e984858260227fcfd3d53c2b4c27d550
      T in an entry's serviceEndpoint, unpadded base64url (43 characters):
      TUYurSjP4zt87h0B_Z2lOOmEhYJgIn_P09U8K0wn1VA
```

The two preimages differ only in the separator, so `T` equals no `D` short of a SHA-256 collision.

### Vector 85: the assertion digest `A`

```
85 — A = SHA-256("SCP-DEVICE-ASSERTION-V1:" || BE32(len(m)) || m)
     m, the 33 ASCII bytes "SCP test vector assertion request":
     534350207465737420766563746f7220617373657274696f6e20726571756573
     74
     preimage (61 bytes = 24 + 4 + 33):
     5343502d4445564943452d415353455254494f4e2d56313a0000002153435020
     7465737420766563746f7220617373657274696f6e2072657175657374
     A:
     678ab334973418b55ed733637a81b24c6e9d37bc4ea89df227cecf9c3ebedc35
```

### Vector 86: the policy digest `P`

The policy holds one element in every list:

- `device_attestation_challenge`: Vector 84's challenge;
- `device_attestation_max_age_secs`: 2,592,000;
- `accepted_app_ids`: one `AcceptedAppId` with `app_id` `"ABCDE12345.com.example.scp"`, `platform` `Ios` (`0x00`), and `accepted_bundle_versions` `["1.0"]`;
- `accepted_validation_categories`: `[4]`;
- `require_validation_category`: true (`0x01`);
- `accepted_android_packages`: one `AcceptedAndroidPackage` with `package_name` `"com.example.scp"`, `signing_cert_sha256` the SHA-256 of the ASCII bytes `SCP test vector signing certificate`, and `verifier_identifier` the verifier's 32 raw bytes.

```
86 — signing_cert_sha256:
     83599d12bbbeff09725d9d6ea2222acadb684c092b9f534dbaf10f973f6f5bd0
     preimage (215 bytes):
     5343502d4445564943452d4154544553544154494f4e2d504f4c4943592d5631
     3a202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e
     3f0000000000278d00000000010000001a414243444531323334352e636f6d2e
     6578616d706c652e736370000000000100000003312e30000000010000000401
     000000010000000f636f6d2e6578616d706c652e73637083599d12bbbeff0972
     5d9d6ea2222acadb684c092b9f534dbaf10f973f6f5bd0aca2c93825d53244c8
     23000db9dec0a02498bdb3ed96aa2ce038425b4c65001e
     P:
     8bb83191f4f322501d2cd65070a4f61b438887934aaea29f1797f974d5fe19ef
```

### Vector 87: the Play Integrity verdict

The token is the 31 ASCII bytes `SCP test vector integrity token`, the package is Vector 86's, `cert_digest` is Vector 86's `signing_cert_sha256`, `token_issued_at` is 1,767,225,600 (2026-01-01T00:00:00Z), and `checked_at` is 60 seconds later. The verifier's `#active` key, §25.2's reference composite key, signs the whole preimage under `SCP-ACTIVE-SIGNATURE-V1` (§9.5), and §25.1 fixes the signature's `rnd`.

```
87 — SHA-256(token):
     f3eedcddd35d370d042a0eb4e19b4b57a918a421aee1d96845c08c1fbdb9fe03
     package_hash = SHA-256("com.example.scp"):
     ee760b2de75a5f5a5e7eaa046eca0df481765a163b7088338eb7c54dee70daae
     preimage (238 bytes = 30-byte separator + verifier + subject + D (Vector 84a)
       + SHA-256(token) + package_hash + cert_digest + BE64(token_issued_at)
       + BE64(checked_at)):
     5343502d504c41592d494e544547524954592d564552444943542d56313aaca2
     c93825d53244c823000db9dec0a02498bdb3ed96aa2ce038425b4c65001e54c1
     1378109c934f30fab4b6757e7d5325560950f8fa485a4c05ba346c9b7f266631
     8c86819e17ad71427eabe4cf46590f16adb2bed9e43c9c7dc18ea060bbd3f3ee
     dcddd35d370d042a0eb4e19b4b57a918a421aee1d96845c08c1fbdb9fe03ee76
     0b2de75a5f5a5e7eaa046eca0df481765a163b7088338eb7c54dee70daae8359
     9d12bbbeff09725d9d6ea2222acadb684c092b9f534dbaf10f973f6f5bd00000
     00006955b900000000006955b93c
     preimage digest:
     4098e91f88231da38665691770a1b026e60a8d184efae9bb2f11a3107fbe6e79
     Composite signature, the reference composite key (§25.2), context SCP-ACTIVE-SIGNATURE-V1, over the preimage above
     (ML-DSA-87 rnd = SHA-256("SCP test vector rnd vector_87")):
       signature length: 4730 bytes
       P-384 part, DER (103 bytes):
         3065023100bc4d06534ebcaf0f32ebe69a619b8b95b685834f8699f24b4a3e9f
         084b139ff28366d88e2eb345129facfa649e3f1a86023044060e491ab5185b3f
         989c9045b29394a7e534ce60dd015e37fbe9cc86956c3fa0f368723a61077d91
         3d553d0a303543
       SHA-256 of the 4,732-byte signature field, fixture entry "vector_87":
         1f30621cd5c8ff63a0fc71b9f64bb7a16b0c220e065a301d0f2effc74a858742
     verdict head (112 bytes = verifier + package_hash + cert_digest
       + BE64(token_issued_at) + BE64(checked_at)):
     aca2c93825d53244c823000db9dec0a02498bdb3ed96aa2ce038425b4c65001e
     ee760b2de75a5f5a5e7eaa046eca0df481765a163b7088338eb7c54dee70daae
     83599d12bbbeff09725d9d6ea2222acadb684c092b9f534dbaf10f973f6f5bd0
     000000006955b900000000006955b93c
     verdict (4,844 bytes = the head + the 4,732-byte signature field), SHA-256:
     c81b94e0030d866c490b46671b6f1525d1b90241b3179d1fc2bbfeeafff389e9
```

A reader that recomputes the preimage with `subject` set to its own identifier, or with the `D` of another context, gets a different digest, and Play Integrity check 6 returns `Rejected{VerdictSignatureInvalid}`.

### Vector 88: the pinned Apple App Attestation Root CA

`scripts/apple-app-attestation-root-ca.pem` holds the certificate Apple publishes at https://www.apple.com/certificateauthority/Apple_App_Attestation_Root_CA.pem. Its DER is 549 bytes, its key is a P-384 key, and it signs itself with ecdsa-with-SHA384. A reader that pins a root whose DER has another SHA-256 pins a different certificate.

```
88 — SHA-256(root certificate DER):
     1cb9823ba28ba6ad2d33a006941de2ae4f513ef1d4e831b9f7e0fa7b6242c932
```

## 25.36 Context Operator Vectors — deleted 2026-12-19

**These vectors are gone and this heading records why.** `05-contexts.md` §5.16 has a context's running context sign its chain entries, receipts, and address records with its operators' host keys, so the `ContextOperatorBinding`, the per-context `context_key`, the `ContextNodeAddress`, and the `SCP-CONTEXT-CHAIN-V1:` and `SCP-CONTEXT-RECEIPT-V1:` preimages these vectors pinned no longer exist. Vectors 81 and 82, which pinned the `ReseatGroupInfo` and the old re-seat request, are gone for the same reason: §5.16.7 replaced the external re-seat with a re-seat Commit.

## 25.37 Commits a Context Leaf Authors (`05-contexts.md` §5.12.3.5, §5.13.3, §5.16.4 to §5.16.7; `07-trust-validation-and-capabilities.md` §7.3.1.1; `09-security-model.md` §9.5.2, §9.9.3)

Every identifier is a fixture identifier (§25.9 precedent), named by its label, and every other 32-byte input named "fixture" is SHA-256 of `"SCP test vector "` followed by the label in quotes. The genesis operators are "genesis operator admin", whose `#active` key is the §25.2 reference composite key, and "genesis operator member", whose `#active` key is the §25.2 secondary composite key. Their genesis key-state heads are the fixtures "admin genesis head" and "member genesis head". Every signature is the composite of `09-security-model.md` §9.5 over the whole preimage of the digest it names, under the context string of the signing key's role, and travels as a 4,732-byte signature field; each vector prints the signature's length, its P-384 part and the field's SHA-256, and the fixture file of §25.1 holds the field under the entry the block names. A field of 97 bytes or more that holds a signature prints as its length and SHA-256.

### Vector 101: a genesis record with roles and a creator

Inputs: `params_hash` SHA-256(`c`), where `c` is the RFC 8785 form of the genesis `ContextParams` that Vector 111 prints (`05-contexts.md` §5.12.3.5); `operator_threshold` 2; the two genesis operators in ascending byte order of identifiers, member then admin, with roles `member` and `admin`; `leaf_operator` and `creator` the admin operator; `pair_digest` 32 zero bytes; `has_predecessor` 0; `created_at_secs` 1700000000; `nonce` the fixture "genesis nonce". `set_digest`, `rest_digest` and `genesis_hash` are computed from the printed `operator_set` and `genesis_rest` as `05-contexts.md` §5.16.6 lays out. Each operator's `#active` key signs the whole preimage of `genesis_hash`, `"SCP-CONTEXT-GENESIS-V2:" ‖ set_digest ‖ rest_digest`, under `SCP-ACTIVE-SIGNATURE-V1`, in operator order, and the record is `operator_set ‖ genesis_rest ‖` both 4,732-byte signature fields.

```
operator_set (104 bytes):
  0000000200000002142516f4db11b332ec8b26c5c241726e66993f9e473589bcd0bfff073143cd40441ce1330047569fe7460b348820a07bdd40aadd97f543c5
  a99b00e9f65d2391441ce1330047569fe7460b348820a07bdd40aadd97f543c5a99b00e9f65d2391
genesis_rest (214 bytes):
  43b58da5e2567bdc0fc31451a9fcee0d0ad39340c73ff5ec776c2905a340c0ae7baa60666438799244bdc285f830059f419b35a0918eb77771e493217b2fbc08
  066d656d6265729ab5bf02a10a4454e75b4ae46e36190d456fb0e4bd3bb550d50418c4012d6db10561646d696e441ce1330047569fe7460b348820a07bdd40aa
  dd97f543c5a99b00e9f65d2391000000000000000000000000000000000000000000000000000000000000000000000000006553f100744a79e626ffe0718ca9
  b4a2b2119e7afffd9f110dcb25625ac2af87860830cb
set_digest:
  0x0478b4ae56341b01a2b401bafb14d7272749104e4f3541a16f4751cc28fd4130
rest_digest:
  0x019d6b9658a2646074cbbbcbfbe6079bb637350902fc3f97801beda7e9dfebf3
genesis_hash:
  0xb846d8f0ac7611fa67bd69717e95e5e944e9096d11f18a693001ea6f1d198ce9
context_id:
  ctx-b33272f9d742fdf0932297caa2d91329a81a994e060b3add28b1f36773402ba8
signed preimage = "SCP-CONTEXT-GENESIS-V2:" ‖ set_digest ‖ rest_digest (87 bytes):
  5343502d434f4e544558542d47454e455349532d56323a0478b4ae56341b01a2b401bafb14d7272749104e4f3541a16f4751cc28fd4130019d6b9658a2646074
  cbbbcbfbe6079bb637350902fc3f97801beda7e9dfebf3
Composite signature, the member operator's #active key (§25.2 secondary), context SCP-ACTIVE-SIGNATURE-V1, over the signed preimage above
(ML-DSA-87 rnd = SHA-256("SCP test vector rnd vector_101.signature_member")):
  signature length: 4729 bytes
  P-384 part, DER (102 bytes):
    306402301cb796b7dfd923ac7cde6179950a2a3bdabf4932a85be457c886c8a0
    c0b57994e645413a18eb941d9c3745086af2ea0c02304b2ea5dd294e63956e31
    ac01d0084787c0f2f77e2ee5088481e93711980f26987684d6f0e882a70f1a0b
    485314cc35ef
  SHA-256 of the 4,732-byte signature field, fixture entry "vector_101.signature_member":
    f7ed8ffd977b84b553e985b62b5fc54ae449905ee2ca688675e45fad48d87a73
Composite signature, the admin operator's #active key (§25.2 reference), context SCP-ACTIVE-SIGNATURE-V1, over the signed preimage above
(ML-DSA-87 rnd = SHA-256("SCP test vector rnd vector_101.signature_admin")):
  signature length: 4729 bytes
  P-384 part, DER (102 bytes):
    306402303f93f9c3b18b3e2be0119dd54e310d3663b10be58b8fe993e761519d
    ee3098bff64efe308c435c003780c8b40d391aba023074e7f23da9b465384e18
    077b066a22d3308da7b4485b7c72a437c40304a16f663c55844b3aea5107436e
    a27849efc0a8
  SHA-256 of the 4,732-byte signature field, fixture entry "vector_101.signature_admin":
    72c5c571ded8145bf3eba54ea3e152ce7fc34395693f044df5a77da126be74a4
genesis_record: 9782 bytes, SHA-256
  0xf2acc822a5b621af45a5a8c5d282ddbff03f4e6c2322df739df3f606598df6c9
```

### Vector 102: the founding key positions

Each genesis operator's position at position 2 has its genesis `key_state_head` as its one head: the member operator's at `seq` 0 and the admin operator's at `seq` 3. Neither chain holds a `RootRecovery`, so `recovered_at` and `reseat` are `null`.

```
member: ["scp:cqsrn5g3cgztf3ele3c4eqlsnztjsp46i42ytpgqx77qomkdzvaa",[[0,"7baa60666438799244bdc285f830059f419b35a0918eb77771e493217b2fbc08"]],null,[],null,null,null,null]
admin:  ["scp:iqoocmyai5lj7z2gbm2iqifappoubkw5s72uhrnjtmaot5s5eoiq",[[3,"9ab5bf02a10a4454e75b4ae46e36190d456fb0e4bd3bb550d50418c4012d6db1"]],null,[],null,null,null,null]
key_positions_hash = SHA-256(JCS(positions)):
  0x900f94a039fc9a7fa2e267e68d3a40b4137a44f74663e83a549925bcdad89c2b
```

### Vector 103: a founding confirmation

The admin operator confirms, with `entry_digest_2` the fixture "founding entry digest 2". Its `#active` key signs the whole preimage `"SCP-CONTEXT-FOUNDING-OK-V1:" ‖ genesis_hash ‖ operator ‖ key_state_head ‖ entry_digest_2` under `SCP-ACTIVE-SIGNATURE-V1`, and the confirmation is `operator ‖ key_state_head ‖ entry_digest_2 ‖` the signature field.

```
founding_digest:
  0x93653006347697cd1171193ef08cbbb23ec73c2aa3352a27a169eac07516113e
founding_confirmation (4828 bytes), operator ‖ key_state_head ‖ entry_digest_2:
  441ce1330047569fe7460b348820a07bdd40aadd97f543c5a99b00e9f65d23919ab5bf02a10a4454e75b4ae46e36190d456fb0e4bd3bb550d50418c4012d6db1
  e44033964f27d0246091c804c8a851cd71f911fa6b1ca4ee762f61297f66aac1
Composite signature, the admin operator's #active key, context SCP-ACTIVE-SIGNATURE-V1, over the founding-confirmation preimage
(ML-DSA-87 rnd = SHA-256("SCP test vector rnd vector_103.confirmation")):
  signature length: 4730 bytes
  P-384 part, DER (103 bytes):
    3065023100803e1887f92f11fdfae3e5e916876c8ae0a89ae4962f70fc0e5cae
    a06a51070b7a9430f117845c800abb01c1ec9177a802303d2183474e64d689e7
    e3980fe2cdd040a79de9e7a2f91a007c81348e29eefecb34656f511450ecb0e3
    df530f6746fae9
  SHA-256 of the 4,732-byte signature field, fixture entry "vector_103.confirmation":
    50cd13579ed17cd21f180b9f02449543b3aaa48fc0a7934c554962b048352c0e
founding_confirmation SHA-256:
  0xed53e524a49c5a363fc7acd1441a97f09f8c2b1e63dac1b79653c00c0bd272e7
```

### Vector 104: a proposal ID with `expires_epoch`, and a vote that approves it

The proposal is Vector 23's `AddMember` action by the fixture proposer, in Vector 101's context, with `anchor_seq` 4 and `expires_epoch` 7. The proposer signs its proposal record under a leaf whose `signature_key` is the composite key Vector 158's derivation gives from Vector 37's leaf seed, 32 bytes 0x44, and it signs the whole `"SCP-GOVERNANCE-PROPOSAL-V1:"` preimage under the context string `SCP-LEAF-SIGNATURE-V1` (`09-security-model.md` §9.5.1). The fixture voter approves it with `expires_epoch` 7 under a leaf whose `signature_key` is Vector 158's composite key, which signs the whole `"SCP-VOTE-V2:"` preimage the same way. Each `leaf_key_hash` is SHA-256 of that 2,689-byte key. The canonical hash names each structure, and no key signs it. Each printed signature fixes its ML-DSA-87 `rnd` (§25.1); an implementation verifies the printed signature over the preimage under the key, and checks that a signature over the canonical hash, or under the empty context string, does not verify.

```
"SCP-PROPOSAL-V2:" preimage (264 bytes):
  5343502d50524f504f53414c2d56323a000000446374782d62333332373266396437343266646630393332323937636161326439313332396138316139393465
  303630623361646432386231663336373733343032626138000000387363703a666c726b66677936656872776a3335617935377033366c64666661726c636d68
  326d6a37736d7237726175797670726579716661000000607b224164644d656d626572223a7b22646964223a227363703a796b637a3378336479636e7463366c
  6b787a6265336e697876643777356333377269616f776c6832366c637a646e6335766d6a61222c22726f6c65223a226d656d626572227d7d0000000000000004
  0000000000000007
proposal_id:
  0xca693979dddf3aeaeea499e75fd48b46810b008676366a1810e6f85d1cacbe1a
proposer leaf_key_hash:
  0x284cd50735cedcf5c0f2a0350e9e44a7b13b33fbf43b7982b4b34ef3614a27d0
"SCP-GOVERNANCE-PROPOSAL-V1:" preimage (163 bytes):
  5343502d474f5645524e414e43452d50524f504f53414c2d56313a000000446374782d6233333237326639643734326664663039333232393763616132643931
  3332396138316139393465303630623361646432386231663336373733343032626138ca693979dddf3aeaeea499e75fd48b46810b008676366a1810e6f85d1c
  acbe1ab9cc25fcd33dab30b8bc227bbcf82334d74e68e90918291e4216b9310c005ae3
canonical hash:
  0xa51a1e6a12633085aceb03e63908bf6cfea14a0e8f9519aa3e8fada16e7c65c9
Composite signature, the proposer's leaf key (Vector 37's leaf seed), context SCP-LEAF-SIGNATURE-V1, over the preimage above
(ML-DSA-87 rnd = SHA-256("SCP test vector rnd vector_104.governance_proposal")):
  signature length: 4730 bytes
  P-384 part, DER (103 bytes):
    3065023100d21f672f76126bfd5e715d79c34b7ef06e62a1fb467d8d84bcfd76
    e1070a7dbad1966cb17197c86e9c94e4de0721c8e602303d8c0773871d3b028e
    a81996044bfda05771dd65e6e3966fce3984b0b099ab80d5fdb95162ef2ad2db
    ead143d54554b4
  SHA-256 of the 4,732-byte signature field, fixture entry "vector_104.governance_proposal":
    fcde343e01121f56fca59ba9a29254b67bd43ac8ce8d5c3a6b1dd3d7371223b3
leaf_key_hash:
  0xea05e282051a076c34605c5ca927b66b4190ce8577f2179ebbd98a280a693b95
"SCP-VOTE-V2:" preimage (217 bytes):
  5343502d564f54452d56323a000000446374782d6233333237326639643734326664663039333232393763616132643931333239613831613939346530363062
  3361646432386231663336373733343032626138ca693979dddf3aeaeea499e75fd48b46810b008676366a1810e6f85d1cacbe1a00000000387363703a626278
  6b70796576786b636f366f647776646471676c7566337567326133716a336c61636e346f6c677874707368756b3461366158fb00a1fd829a41cfe58ec7cb0c62
  2a1eb6d7a20e3821f00854713d7a6e6baa0000000000000007
canonical hash:
  0x44c9ca58e2e8288d0ff950139f88f54a97c16f689c1d4df98a741ecd3d71ebe0
Composite signature, the voter's leaf key (Vector 158's seed), context SCP-LEAF-SIGNATURE-V1, over the preimage above
(ML-DSA-87 rnd = SHA-256("SCP test vector rnd vector_104.vote")):
  signature length: 4729 bytes
  P-384 part, DER (102 bytes):
    30640230056273d9fa52a21e0a29474c0812c4c427fad4c1c7fff9dc03df351e
    d83902bd61b028c176a80c9c57ee68401b92cad902300c5211fc96d3a04a7e5c
    ab7e42fbae798356427541c6fed9631fb4ad3cc275aa00abee777c4f893032ba
    0feff084142f
  SHA-256 of the 4,732-byte signature field, fixture entry "vector_104.vote":
    e06a95048af00fd7e8b2fbe4045e797d912ddde519401f9de1f0d9554100a757
```

### Vector 146: a child creation proposal's `child_params` and `match_hash`

`c_child` is Vector 111's 2,206-byte `c`. `creator` and `leaf_operator` are Vector 101's admin operator, `operator_threshold` is 2, and the operators are Vector 101's two, member then admin in ascending byte order, with roles `member` and `admin`. `child_params` is BE32(2206) ‖ `c_child` ‖ the bytes printed after `c`, as `05-contexts.md` §5.9.1 item 7 lays it out. `match_hash` is SHA-256(`"SCP-CHILD-MATCH-V1:"` ‖ `child_params`), and the `CreateChildContext` action carries it as the JSON string of its lowercase hexadecimal, so its `action_bytes` are 104 bytes.

```
child_params (2359 bytes), after BE32(2206) ‖ c:
  441ce1330047569fe7460b348820a07bdd40aadd97f543c5a99b00e9f65d23910000000200000002142516f4db11b332ec8b26c5c241726e66993f9e473589bc
  d0bfff073143cd40066d656d626572441ce1330047569fe7460b348820a07bdd40aadd97f543c5a99b00e9f65d23910561646d696e441ce1330047569fe7460b
  348820a07bdd40aadd97f543c5a99b00e9f65d2391
SHA-256(child_params):
  0x2a101dfa8feb22b9652e315c3e2ba43ac2931622b22bf0a03ab7a7918e4ae0fd
match_hash:
  0x71466a708e413fe136a56755caf392db3ddebccce0bd8ef53e5283e515ae7fe1
action_bytes (104 bytes):
  {"CreateChildContext":{"match_hash":"71466a708e413fe136a56755caf392db3ddebccce0bd8ef53e5283e515ae7fe1"}}
```

### Vector 105: `governance_epoch` over five Commits

Commits acting as alice, alice, bob, none (an Update of the context leaf alone) and alice, from `governance_epoch` 0 and `governance_actor` `null`. After each Commit:

```
1: 1 scp:nog6fhpyfhhmerfnq7ggtjk4m7hme7rkfovqrce2jnecf7tdu54q
2: 1 scp:nog6fhpyfhhmerfnq7ggtjk4m7hme7rkfovqrce2jnecf7tdu54q
3: 2 scp:gnv52mckv7p7qq5zgbetmtpnglpjrtr5nurq66dxczjzqs3f2k2a
4: 2 scp:gnv52mckv7p7qq5zgbetmtpnglpjrtr5nurq66dxczjzqs3f2k2a
5: 3 scp:nog6fhpyfhhmerfnq7ggtjk4m7hme7rkfovqrce2jnecf7tdu54q
```

### Vector 106: an executing Commit's leaves

Vector 104's proposal executes in a Commit its context leaf authors. Both leaves name the proposer as `actor_did`, carry the annotation `timestamp` 1700000100, `signing_key_id` `"#ctx"`, 32 zero bytes as `signature_digest`, which name no signature, and 32 zero bytes as `key_state_head`. The `MemberJoined` leaf is at sequence 5 with `prev_hash` the fixture "executing commit prev leaf"; the `GovernanceActionExecuted` leaf follows it at sequence 6.

```
MemberJoined (271 bytes):
  99ac4d656d6265724a6f696e6564d9387363703a666c726b66677936656872776a3335617935377033366c64666661726c636d68326d6a37736d723772617579
  7670726579716661ce6553f1640591c44292d9387363703a796b637a3378336479636e7463366c6b787a6265336e697876643777356333377269616f776c6832
  366c637a646e6335766d6a61a66d656d626572dc0020cce03b0e0727ccedccb4cce904cca9745cccd913ccf14156ccfcccb5ccc5ccc2cc865e5b597fcc89cceb
  06cc8d26ccd1c4200000000000000000000000000000000000000000000000000000000000000000a423637478c4200000000000000000000000000000000000
  000000000000000000000000000000
leaf hash:
  0x8252d69a9007973cc7613a67823151bfac13f7660bc7df3e95eaad0b5784a828
GovernanceActionExecuted (419 bytes):
  99b8476f7665726e616e6365416374696f6e4578656375746564d9387363703a666c726b66677936656872776a3335617935377033366c64666661726c636d68
  326d6a37736d7237726175797670726579716661ce6553f1640691c4c994d9387363703a796b637a3378336479636e7463366c6b787a6265336e697876643777
  356333377269616f776c6832366c637a646e6335766d6a61a94164644d656d626572c420ca693979dddf3aeaeea499e75fd48b46810b008676366a1810e6f85d
  1cacbe1ac4607b224164644d656d626572223a7b22646964223a227363703a796b637a3378336479636e7463366c6b787a6265336e6978766437773563333772
  69616f776c6832366c637a646e6335766d6a61222c22726f6c65223a226d656d626572227d7ddc0020cc8252ccd6cc9acc9007cc973cccc7613a67cc823151cc
  bfccac13ccf7660bccc7ccdf3ecc95cceaccad0b57cc84cca828c4200000000000000000000000000000000000000000000000000000000000000000a4236374
  78c4200000000000000000000000000000000000000000000000000000000000000000
leaf hash:
  0xfc421b3ca448f8359281e0a99f45b7af8ca0c8a046e98bef2b2de0e9c5d6960e
```

### Vector 107: a `ContextExpired` leaf

Vector 101's context closes at `ttl_deadline` 4300000000, which takes 9 MessagePack bytes. The leaf names the `context_id` as `actor_did`, carries `ttl_deadline` as `timestamp`, and sits at sequence 12 with `prev_hash` the fixture "ttl close prev leaf". `07-trust-validation-and-capabilities.md` §7.3.1.1 bounds such a leaf at 257 bytes, which a sequence of 9 bytes and a `prev_hash` whose every byte is above 0x7f reach.

```
ContextExpired (234 bytes):
  99ae436f6e7465787445787069726564d9446374782d623333323732663964373432666466303933323239376361613264393133323961383161393934653036
  30623361646432386231663336373733343032626138cf00000001004ccb000c91c40a91cf00000001004ccb00dc002005cce3ccbf6b4bccb977ccab2571ccff
  39cccd29782bcccd5dcc832acc9f5d31cc9eccdbccadcca15acccaccffccefccc6c4200000000000000000000000000000000000000000000000000000000000
  000000a423637478c4200000000000000000000000000000000000000000000000000000000000000000
leaf hash:
  0xab0f59c049d153dc32b2e8c2b77e03b5c75e76bb7e447536f6b57c0199f35b5d
```

### Vector 108: an operator claim that names its role

The fixture "operator claimant" claims role `member` in Vector 101's context at `head_position` 9, `head_entry_digest` the fixture "claim head entry digest", and `key_state_head` the fixture "claimant head". The new operator set holds the two genesis operators and the claimant, with `operator_threshold` 2 and the admin operator as `leaf_operator`. The claimant's `#active` key, the §25.2 tertiary composite key, signs the whole preimage under `SCP-ACTIVE-SIGNATURE-V1`.

```
set_digest:
  0xfc5008fdff3ec7883d9ad59005fe7b0d24236863e4ca07597b046f2522ab8afb
claim preimage (205 bytes):
  5343502d434f4e544558542d4f50455241544f522d434c41494d2d56313ab846d8f0ac7611fa67bd69717e95e5e944e9096d11f18a693001ea6f1d198ce9c4d9
  eaa3cb3f6edd9f190f8504705a39a859595cdcf613097f386fd761d22975971c404ac0b1242c8d4e2ce9866d85c33cc825784c0358cc753e39dc6815bb9a0000
  000000000009c018b86485736315f681c0cba58b3696a8e7467a1c0c124008e790bfc730daadfc5008fdff3ec7883d9ad59005fe7b0d24236863e4ca07597b04
  6f2522ab8afb066d656d626572
claim_digest:
  0xe9d3398946152e926692bc91999ff0f32a9aaf16896b58f16aaadbeb12cedeb8
Composite signature, the claimant's #active key (§25.2 tertiary), context SCP-ACTIVE-SIGNATURE-V1, over the preimage above
(ML-DSA-87 rnd = SHA-256("SCP test vector rnd vector_108.claim")):
  signature length: 4729 bytes
  P-384 part, DER (102 bytes):
    306402306690884209695b344b15baff0ff46c1a731b12af1ef89fc52d1c1917
    9b84c6c206e43ce0dbeb0b438e06fbaeb09cb72102303951022a8d732e1cc279
    8284fe8c0ef82fd649393071091ea59c72f8c068275fe57a8af7bb7227e0bf73
    0bbe920dc1b7
  SHA-256 of the 4,732-byte signature field, fixture entry "vector_108.claim":
    1295529991731b3ab34fc681e8a1a71687345dd3b5a1621ebecd7c784042f353
```

### Vector 109: an equivocation proof with full signature sets

Two chain entries of Vector 101's context at position 7, with `previous_hash` the fixture "equivocation previous entry" and item hashes the fixtures "equivocation item a" and "equivocation item b". Each entry carries a record signature of both genesis operators, in ascending byte order of operators, each under the operator's Vector 111 host key, the composite key whose 32-byte seed is the fixture "host key admin" or "host key member", with the operator's genesis key-state head, over the whole record-signature preimage under `SCP-HOST-SIGNATURE-V1`. `e1` is the entry whose `entry_digest` sorts first.

```
host_key_id, member:
  0xdbabd4645192121040f271f8715fb77eba61ae76ff72f4ea6dd04ff90f48422b
host_key_id, admin:
  0x4eb95babc5939adcd9225b2588273c22d2d96c82c05c26869b9b95b9d7fedadb
entry_digest e1 (item "equivocation item a"):
  0x58b7845fc359f6ad527780737f3df0eef851018c1a2875013b05c4c800498436
Composite signature, the member operator's host key, context SCP-HOST-SIGNATURE-V1, over the record-signature preimage over e1's entry_digest
(ML-DSA-87 rnd = SHA-256("SCP test vector rnd vector_109.entry_a_member")):
  signature length: 4730 bytes
  P-384 part, DER (103 bytes):
    306502310089c43663be34bb322a5cce9f9eb1b1c579323f6d2d211e9bdd6f36
    ba580ebf3c5025494f382c48cf85ab7debb04ba6fe023072471b4615a9dc2c55
    a63bb56be65dff3465c6dd23ee67e81723299969a6229a4b3f45e9b803dca00d
    8712f2f1c0a493
  SHA-256 of the 4,732-byte signature field, fixture entry "vector_109.entry_a_member":
    ef465dc74a7fb7bb99a52ffd40870e8a1608dd6fb8a344b54514de4df64273a7
Composite signature, the admin operator's host key, context SCP-HOST-SIGNATURE-V1, over the record-signature preimage over e1's entry_digest
(ML-DSA-87 rnd = SHA-256("SCP test vector rnd vector_109.entry_a_admin")):
  signature length: 4729 bytes
  P-384 part, DER (102 bytes):
    306402300eaad00673f38d22672d8b71f0e3a44ad5cb8bc261bdc2a02d6567e5
    799b84c0702a7834070080c186fc05f7c3dafd800230280c8f926d519fe46f46
    1ad532432802cb9c653f82a008a9551561b1f4ec3212784203e01eae8b5cc7d9
    96afc970fef3
  SHA-256 of the 4,732-byte signature field, fixture entry "vector_109.entry_a_admin":
    df3318ddc8aee07bc82541c818ce0bfb7baed0b6e354f3a082b851e5299e94c4
chain_entry e1: 9764 bytes, SHA-256
  0x724d594d4cecf0f47d628e4d7aae18fb7400e1128173a4b7ee09ba0e97b54566
entry_digest e2 (item "equivocation item b"):
  0x9ee26e22920c591d3f11da1019da085a67b8cfedcd3ef02a7a6fb23963e69952
Composite signature, the member operator's host key, context SCP-HOST-SIGNATURE-V1, over the record-signature preimage over e2's entry_digest
(ML-DSA-87 rnd = SHA-256("SCP test vector rnd vector_109.entry_b_member")):
  signature length: 4730 bytes
  P-384 part, DER (103 bytes):
    30650231008fe4ab3c5d26b61ed406375d2676dc202e6a0231127207641efb1a
    73dbe75303a99d72952cb8ad32ab81f274e81738c702307ba0cb2fbe5000de96
    575c7cb72e94ada31ea40ecb576e2762b61c1d904ef25ecb54e0e399b055bd68
    98a181545ea1cd
  SHA-256 of the 4,732-byte signature field, fixture entry "vector_109.entry_b_member":
    7357a825f480441205b031f2c820f2d7625b4eea7ceb92f6b6e4ee7826d23c09
Composite signature, the admin operator's host key, context SCP-HOST-SIGNATURE-V1, over the record-signature preimage over e2's entry_digest
(ML-DSA-87 rnd = SHA-256("SCP test vector rnd vector_109.entry_b_admin")):
  signature length: 4729 bytes
  P-384 part, DER (102 bytes):
    306402302e3e4a6e5a418f0f72fbc720de4312a74998f329e2f072410ec840b6
    26974db510f2ffea5a1fd75753a55ff56d8eed3902307006298e55e844c1cc69
    bb3eb6cc687df783e9308af931dfcb253a48f59f9a788add4fd4b6b59b77a5f7
    9601eed0b4aa
  SHA-256 of the 4,732-byte signature field, fixture entry "vector_109.entry_b_admin":
    237e0873b444389ea22ea0d6ca8e767a00a228683ee3a04a185d3b948b68ce57
chain_entry e2: 9764 bytes, SHA-256
  0x4a2188cebfc19cb0e494978077d647b83cf5dd822e635a23bead803c0329a27e
evidence (tag 0x01): 29277 bytes, SHA-256
  0xa38f348205b1ae4fe6c21f1b9b0261d22c092288e36894b4b8b711b38809c90e
evidence_core: 19537 bytes, SHA-256
  0x5a3f77b115c1770ce1b4f7c38a8e3be5376ba64dcaba1b298d7a9aed346858b3
evidence_hash:
  0xf6e8d95621ec7a565837ad4b4e32b9a4800cdc957386e03e971b264823cf61b6
```

The proof names both operators, because each signed both entries.

`evidence` ends with `BE32(2)` and Vector 111's two host assignments; `evidence_hash` is computed over `evidence_core`, the first 19537 bytes.

### Vector 110: `context_update_run`

```
K5, move record, K5: K5 accepted run=1; move appended run=1; K5 accepted run=1
K5, K5:              K5 accepted run=1; K5 rejected run=1
```

### Vector 111: the founding region

Vector 101's context, founded with one genesis outlet. Its genesis `ContextParams` are the RFC 8785 form `c` below (2206 bytes), whose 39 members `05-contexts.md` §5.12.3.5 fixes, and `params_hash` is SHA-256(`c`), so this vector exercises `05-contexts.md` §5.16.6 check 1. The values the founding region reads from `c` are: `ttl` 3600, so `ttl_deadline` is 1700003600; `promotion_policy` 0, `context_mode` 0, `ceiling_policy` 0; no economic policy and no parent; the ceiling `governance:propose`, `governance:vote`, `member:invite`, `member:remove`, `messages:read`, `messages:write`, `metadata:edit`, `outlet:call:*`, `outlet:query:*`, `role:assign`; `roles` `[]`, so the context has the four built-in roles of §5.5.1 and no custom role; voters the admin operator, whose `admin` role holds `governance:vote`; `outlet_registration_policy` `{"rules":[]}`; `memory_scope` `"Full"`; `pseudonym_rotation` `null`; and one outlet, whose header `outlets` lists. `context_metadata_key` is the fixture "context metadata key", and every other field holds its §9.18.B default or its empty value.

The outlet's `OutletRegistrationHeader` (§5.4.1) has `outlet_id` `kat-outlet`, kind Query (0), `reads_context` 0x01, no declared capabilities, `name` `KAT outlet`, `description_hash` SHA-256(`KAT outlet description`), `operator_did` the admin operator, `schema_hash` and `implementation_hash` the fixtures "outlet schema" and "outlet implementation", `test_vectors_hash` and `catalog_hash` SHA-256(0x90), no `cost`, `registered_at` 1700000000, and `key_state_head` the admin operator's genesis head. Its last element, `signature_digest`, is SHA-256 of the registration's 4,732-byte signature field. The admin operator's `#active` key, the §25.2 reference composite key, signs the whole V3 preimage under the genesis term of `05-contexts.md` §5.4.1, under `SCP-ACTIVE-SIGNATURE-V1`: `c_0` is `c` with the entry's last 64 hexadecimal characters, `signature_digest`, replaced by zeros; `params_hash_0` is SHA-256(`c_0`); `rest_digest_0` is the `rest_digest` of `genesis_rest` with `params_hash_0` in place of `params_hash`; and the term is SHA-256(`SCP-OUTLET-GENESIS-CONTEXT-V1:` ‖ `set_digest` ‖ `rest_digest_0`), with Vector 101's `set_digest`. The vector also prints two refusals: the header's V3 digest under Vector 101's `genesis_hash`, and its V3 digest under the term of a sibling genesis record whose `outlets` list adds a second header, `kat-outlet-sibling` named `KAT outlet sibling` with every other element the genesis outlet's, its `signature_digest` zeroed as well. The signature verifies over neither preimage.

Each operator's host key is the composite key whose 32-byte seed is the fixture "host key admin" or "host key member" (`09-security-model.md` §9.5, "Keys from seeds"); its host wrapping key is the MLKEM1024-P384 key `DeriveKeyPair(ikm)` of draft-ietf-hpke-pq-05 §4 gives for `ikm` the fixture "host wrap key admin" or "host wrap key member". Each operator's host assignment is `operator ‖ BE64(assign_seq) ‖ host_key_id ‖ host_wrap_key_id ‖ key_state_head ‖` signature field, 4,868 bytes, with `assign_seq` 0 and its genesis head, and the operator's `#active` key signs the whole preimage of `assignment_digest` under `SCP-ACTIVE-SIGNATURE-V1`. The vector prints each assignment's first 136 bytes, the fields before its signature. The start record at position 1 lists both assignments. `entry_digest_2` is Vector 103's fixture "founding entry digest 2", and the join-time key is the fixture "join key".

```
host key seed, member (fixture "host key member"):
  0x0474cc46ae95acb9d47e40bb32d43deacb626fc0e70e00970f522b3067e0dfa5
host_key_id, member:
  0xdbabd4645192121040f271f8715fb77eba61ae76ff72f4ea6dd04ff90f48422b
host wrap key ikm, member (fixture "host wrap key member"):
  0x73006b526a88b8dd604d8783eb7f090e87bfa91a6a617599a57dba9fbb3afb54
host wrap key, member: 1665 bytes, SHA-256
  0x78ac99d7a86c1d5031a3a729dbac3960348d6a26e63305cf2a8c70e4360d662c
host_wrap_key_id, member:
  0x6a8382ec85647dc344fbd461e2b3f6b520dd85b839f7b1e51de79be0f52cbf38
host key seed, admin (fixture "host key admin"):
  0x4dc104351c2ba7236af59204ceee5aa582e81e3a95f5983f35ea8004f34b5a2e
host_key_id, admin:
  0x4eb95babc5939adcd9225b2588273c22d2d96c82c05c26869b9b95b9d7fedadb
host wrap key ikm, admin (fixture "host wrap key admin"):
  0x8ff21b5005d2cb5827b8f0e450bb4640a8c12bc051aa3ffc211f735de3ff9532
host wrap key, admin: 1665 bytes, SHA-256
  0xd500ec6857a55b92e22cc8d78eff3de2d35a3b8695d8695d356ef18bd1120572
host_wrap_key_id, admin:
  0x448d611cb589559cb54f8f4daa1d89a02a86bf2bee7c6c877ec0bb32fbdfdcc8
assignment digest, member:
  0x31f02f3d3b3c54511101d639545b40aee25c29cd80b2540291329596dbe38bfe
assignment, member (4868 bytes), up to its signature:
  142516f4db11b332ec8b26c5c241726e66993f9e473589bcd0bfff073143cd400000000000000000dbabd4645192121040f271f8715fb77eba61ae76ff72f4ea
  6dd04ff90f48422b6a8382ec85647dc344fbd461e2b3f6b520dd85b839f7b1e51de79be0f52cbf387baa60666438799244bdc285f830059f419b35a0918eb777
  71e493217b2fbc08
Composite signature, the member operator's #active key, context SCP-ACTIVE-SIGNATURE-V1, over the assignment-digest preimage
(ML-DSA-87 rnd = SHA-256("SCP test vector rnd vector_111.assignment_member")):
  signature length: 4730 bytes
  P-384 part, DER (103 bytes):
    30650231009988fb7c4e1d43694b60e0421c1bf2263902ac529e5861aa374565
    11b3cd741ff7d75df8d7c037a17e77f0bba9ddc30e02307875518bfdca59ca23
    c5c1f061edecfcaad73ce5146c86358529fcd16d6591656cf81b0bb6c984f8f8
    f31fca3e49047b
  SHA-256 of the 4,732-byte signature field, fixture entry "vector_111.assignment_member":
    829fb31d8bdc25eb80536c98bd11a3e1a8643a73e2a1a908ed06c33be54fc655
assignment digest, admin:
  0x7a493aacf8ea74f446abe16fb87cc0de9497b626dececd77b46db2b3c327c905
assignment, admin (4868 bytes), up to its signature:
  441ce1330047569fe7460b348820a07bdd40aadd97f543c5a99b00e9f65d239100000000000000004eb95babc5939adcd9225b2588273c22d2d96c82c05c2686
  9b9b95b9d7fedadb448d611cb589559cb54f8f4daa1d89a02a86bf2bee7c6c877ec0bb32fbdfdcc89ab5bf02a10a4454e75b4ae46e36190d456fb0e4bd3bb550
  d50418c4012d6db1
Composite signature, the admin operator's #active key, context SCP-ACTIVE-SIGNATURE-V1, over the assignment-digest preimage
(ML-DSA-87 rnd = SHA-256("SCP test vector rnd vector_111.assignment_admin")):
  signature length: 4730 bytes
  P-384 part, DER (103 bytes):
    306502310086e5220960191f83addfe5489bfde92fda34f115efbb0b54cd79c9
    311d7198d6afbd0f62029434648614bf472f1f083e02306ead7be9be1ad56d86
    d6432259fda0e47622134fe1ce4e628536ea50b4a8419b4498171905a857377a
    9eb9d10e2e4592
  SHA-256 of the 4,732-byte signature field, fixture entry "vector_111.assignment_admin":
    2304085ede741d48a4777310bc99c45519d69fdac98deeb282141e9d4e9477f1
params_hash_0 = SHA-256(c_0):
  0xc24c692236b429e3bfcde592ff0dd98ae7ed91e49aa7e889476b674f0bc6ac8b
rest_digest_0:
  0x1ae3ca9865052c0ac84fc8673c1ccf677ccbf7c1de6d6236876b123aab7200a0
genesis outlet term = SHA-256("SCP-OUTLET-GENESIS-CONTEXT-V1:" ‖ set_digest ‖ rest_digest_0):
  0x590269d8364d67a796b54d20c6a46ad07afb8d0442336b0f175dffe1fba5c681
outlet V3 digest, under the genesis outlet term:
  0x838482363007d3e909735b67c5f42d27e1f6a72ed2c2a163f6364ae7b4b19f80
refused: outlet V3 digest under genesis_hash:
  0x011b533b7cd089baa1be46b21f95809e7ce143c1d53e67e8fb12e45b25334e6a
sibling rest_digest_0, outlets kat-outlet and kat-outlet-sibling:
  0x18822c509aa1c211d93d22f726eadf3fe74d747efa41c2eab03bc40242d78598
sibling genesis outlet term:
  0x39391d04bc41ac5743237548d11582aad330e3044d015e18f449a2eb8341cb43
refused: outlet V3 digest under the sibling term:
  0x682166f1bf7aec97241a1722b50377b5945fb994a39e4e0618c732b70e81709a
Composite signature, the admin operator's #active key (§25.2 reference), context SCP-ACTIVE-SIGNATURE-V1, over the outlet's V3 preimage under the genesis outlet term
(ML-DSA-87 rnd = SHA-256("SCP test vector rnd vector_111.outlet")):
  signature length: 4730 bytes
  P-384 part, DER (103 bytes):
    3065023100d23037e3172144f8002e6a25b87a703907ff877318a4ba1b8bc18d
    ab1a9fddecee3fe529b393eba60accf3ea24d175ee02300d3674edd4077cc4b0
    980b94757428192cffec98e077a349ec5c8d43dcf59ee87bf69ff6b1b7218a23
    d37cc347fb9514
  SHA-256 of the 4,732-byte signature field, fixture entry "vector_111.outlet":
    e9b9475f9b09ed2ab28fc998c4c19ca5465a9e9b0bfa69366628ff8554072afb
c (2206 bytes):
  {"allow_automatic_access_revocation":false,"capability_requirements":[],"ceiling":["governance:propose","governance:vote","membe
  r:invite","member:remove","messages:read","messages:write","metadata:edit","outlet:call:*","outlet:query:*","role:assign"],"ceil
  ing_policy":"Immutable","consequence_rules":[],"context_metadata_key":"6163057314473af272271adf55d9ab3f7bc984bf470528282e7c1d200
  ea8eacf","counterparty_policy":"Redacted","economic_policy":null,"epoch_retention":8,"extensions":[],"governance":{"SingleAdmin"
  :{"admin_did":"scp:iqoocmyai5lj7z2gbm2iqifappoubkw5s72uhrnjtmaot5s5eoiq"}},"max_chain_depth":null,"max_concurrent_inbound_stream
  s_per_invoker":8,"max_concurrent_inbound_streams_per_origin_invoker":16,"max_concurrent_inbound_streams_per_outlet":128,"max_nes
  ting_depth":null,"memory_scope":"Full","metadata_visibility":{"child_context_info":"PreJoin","context_age":"PreJoin","creator_id
  entity":"PreJoin","description":"PreJoin","economic_policy":"PreJoin","member_count":"PreJoin","name":"PreJoin","outlet_interfac
  e_count":"PreJoin"},"min_protocol_version":null,"mode":"Encrypted","node_list":null,"outlet_registration_policy":{"rules":[]},"o
  utlets":["9faa6b61742d6f75746c6574000190aa4b4154206f75746c6574c420b65ee975384f57bf2b393f2a06d36b9b3255a248e5daef9b98eacd3165fd9a
  87d9387363703a69716f6f636d796169356c6a377a3267626d32697169666170706f75626b77357337327568726e6a746d616f74357335656f6971c420eb5636
  a040c9238c5cbe265793ee6ef75072f37e95db0188f8b30b9adde7bf2ec42038a09a6a8f4f8ee81afb5caabc21e2767ce86e317b64b31cd91ca00259c988b8c4
  209e076ceaf246b6003d9c2680a2b4cf0bffd069805902b0b5edeebf49039fe4bdc0c4209e076ceaf246b6003d9c2680a2b4cf0bffd069805902b0b5edeebf49
  039fe4bdce6553f100c4209ab5bf02a10a4454e75b4ae46e36190d456fb0e4bd3bb550d50418c4012d6db1c420e9b9475f9b09ed2ab28fc998c4c19ca5465a9e
  9b0bfa69366628ff8554072afb"],"parents":[],"participation_requirements":[],"predecessor_root":null,"projection_policy":null,"prom
  otion_policy":"NoPromotion","pseudonym_rotation":null,"roles":[],"session_cap":null,"stream_cancel_ack_secs":5,"stream_credit_st
  all_secs":30,"stream_max_duration_secs":900,"stream_seal_idle_secs":45,"stream_ucan_recheck_secs":10,"stream_window_default":32,
  "template_id":null,"ttl":3600}
params_hash = SHA-256(c):
  0x43b58da5e2567bdc0fc31451a9fcee0d0ad39340c73ff5ec776c2905a340c0ae
```

The four leaves, F = 1 + 1 + 2, each with `timestamp` 1700000000 and `sequence` its index: `ContextCreated [genesis_hash]` and `OutletRegistered [header]` by the admin operator as creator, then `MemberJoined [O, role]` for the member operator and the admin operator, in ascending byte order of identifiers.

```
leaf 0, ContextCreated (226 bytes):
  99ae436f6e7465787443726561746564d9387363703a69716f6f636d796169356c6a377a3267626d32697169666170706f75626b77357337327568726e6a746d
  616f74357335656f6971ce6553f1000091c42391c420b846d8f0ac7611fa67bd69717e95e5e944e9096d11f18a693001ea6f1d198ce9dc002000000000000000
  00000000000000000000000000000000000000000000000000c4200000000000000000000000000000000000000000000000000000000000000000a423637478
  c4200000000000000000000000000000000000000000000000000000000000000000
leaf hash: 0xcb03bafb7c28c9eba32de9fbe1763bf96e385ae87c1eeba38799dad1ddd7efde
leaf 1, OutletRegistered (543 bytes):
  99b04f75746c657452656769737465726564d9387363703a69716f6f636d796169356c6a377a3267626d32697169666170706f75626b77357337327568726e6a
  746d616f74357335656f6971ce6553f1000191c501489faa6b61742d6f75746c6574000190aa4b4154206f75746c6574c420b65ee975384f57bf2b393f2a06d3
  6b9b3255a248e5daef9b98eacd3165fd9a87d9387363703a69716f6f636d796169356c6a377a3267626d32697169666170706f75626b77357337327568726e6a
  746d616f74357335656f6971c420eb5636a040c9238c5cbe265793ee6ef75072f37e95db0188f8b30b9adde7bf2ec42038a09a6a8f4f8ee81afb5caabc21e276
  7ce86e317b64b31cd91ca00259c988b8c4209e076ceaf246b6003d9c2680a2b4cf0bffd069805902b0b5edeebf49039fe4bdc0c4209e076ceaf246b6003d9c26
  80a2b4cf0bffd069805902b0b5edeebf49039fe4bdce6553f100c4209ab5bf02a10a4454e75b4ae46e36190d456fb0e4bd3bb550d50418c4012d6db1c420e9b9
  475f9b09ed2ab28fc998c4c19ca5465a9e9b0bfa69366628ff8554072afbdc0020cccb03ccbaccfb7c28ccc9ccebcca32dcce9ccfbcce1763bccf96e385acce8
  7c1eccebcca3cc87cc99ccdaccd1ccddccd7ccefccdec4200000000000000000000000000000000000000000000000000000000000000000a423637478c42000
  00000000000000000000000000000000000000000000000000000000000000
leaf hash: 0xfaae4820864ac4babe87cfb4aa3810c7d9907b320b6c464ddb8d8761014d7f9f
leaf 2, MemberJoined member (272 bytes):
  99ac4d656d6265724a6f696e6564d9387363703a637173726e35673363677a746633656c6533633465716c736e7a746a73703436693432797470677178373771
  6f6d6b647a766161ce6553f1000291c44292d9387363703a637173726e35673363677a746633656c6533633465716c736e7a746a737034366934327974706771
  783737716f6d6b647a766161a66d656d626572dc0020ccfaccae4820cc864accc4ccbaccbecc87cccfccb4ccaa3810ccc7ccd9cc907b320b6c464dccdbcc8dcc
  8761014d7fcc9fc4200000000000000000000000000000000000000000000000000000000000000000a423637478c42000000000000000000000000000000000
  00000000000000000000000000000000
leaf hash: 0xc85684bee2dc48d8cdba855308cf058ebd55fe7ff4b041af4e1de8621ca96037
leaf 3, MemberJoined admin (272 bytes):
  99ac4d656d6265724a6f696e6564d9387363703a69716f6f636d796169356c6a377a3267626d32697169666170706f75626b77357337327568726e6a746d616f
  74357335656f6971ce6553f1000391c44192d9387363703a69716f6f636d796169356c6a377a3267626d32697169666170706f75626b77357337327568726e6a
  746d616f74357335656f6971a561646d696edc0020ccc856cc84ccbecce2ccdc48ccd8cccdccbacc855308cccf05cc8eccbd55ccfe7fccf4ccb041ccaf4e1dcc
  e8621ccca96037c4200000000000000000000000000000000000000000000000000000000000000000a423637478c42000000000000000000000000000000000
  00000000000000000000000000000000
leaf hash: 0xb1d42ad0e8f3d9111698fafca0fb55cfb092408151ff8aedc50f8eaa37ec2071
log head body (72 bytes):
  00000000000000044bebe91a07705a89d0062f9447822d074479ad0630bb6e373c102726eb22b003b1d42ad0e8f3d9111698fafca0fb55cfb092408151ff8aed
  c50f8eaa37ec2071
log_head_hash:
  0xfb7424f626963bcc90ca903f18490a538fde423d2fc4371c23ef8c68f35cbe8b
```

The position-2 governance state, with its ten members, in its RFC 8785 form, the SHA-256 of that form (the extension's `governance_state_hash`), and the ceiling in its RFC 8785 form:

```
governance_state:
  {"members":[["scp:cqsrn5g3cgztf3ele3c4eqlsnztjsp46i42ytpgqx77qomkdzvaa","member"],["scp:iqoocmyai5lj7z2gbm2iqifappoubkw5s72uhrnj
  tmaot5s5eoiq","admin"]],"memory_scope":"Full","node_list":null,"outlet_policy":{"rules":[]},"outlets":["9faa6b61742d6f75746c6574
  000190aa4b4154206f75746c6574c420b65ee975384f57bf2b393f2a06d36b9b3255a248e5daef9b98eacd3165fd9a87d9387363703a69716f6f636d79616935
  6c6a377a3267626d32697169666170706f75626b77357337327568726e6a746d616f74357335656f6971c420eb5636a040c9238c5cbe265793ee6ef75072f37e
  95db0188f8b30b9adde7bf2ec42038a09a6a8f4f8ee81afb5caabc21e2767ce86e317b64b31cd91ca00259c988b8c4209e076ceaf246b6003d9c2680a2b4cf0b
  ffd069805902b0b5edeebf49039fe4bdc0c4209e076ceaf246b6003d9c2680a2b4cf0bffd069805902b0b5edeebf49039fe4bdce6553f100c4209ab5bf02a10a
  4454e75b4ae46e36190d456fb0e4bd3bb550d50418c4012d6db1c420e9b9475f9b09ed2ab28fc998c4c19ca5465a9e9b0bfa69366628ff8554072afb"],"pseu
  donym_rotation":null,"roles":[],"ttl_deadline":1700003600,"ucan_revocations":[],"voters":["scp:iqoocmyai5lj7z2gbm2iqifappoubkw5s
  72uhrnjtmaot5s5eoiq"]}
governance_state_hash:
  0xbd4626190cf27ed31effa5d64981acba35f96c7d80816a98467e11222671147a
capability_ceiling:
  ["governance:propose","governance:vote","member:invite","member:remove","messages:read","messages:write","metadata:edit","outlet
  :call:*","outlet:query:*","role:assign"]
```

The epoch-1 `0xFF02` extension, with `context_leaf_key` the admin operator's host `key_id`, `key_positions_hash` Vector 102's value, every 32-byte hash as lowercase hexadecimal, and `operator_set_hash` the `SCP-CONTEXT-OPERATOR-SET-V2:` digest over the operator set and both assignment digests (`05-contexts.md` §5.16.4), in RFC 8785 form (1295 bytes):

```
  {"binding_epoch":0,"ceiling_hash":"2ddd60c2802b38ab8df9b4d931884a88014ac8dae4a4ee3b134577bda7dd3b79","ceiling_policy":0,"context
  _id":"ctx-b33272f9d742fdf0932297caa2d91329a81a994e060b3add28b1f36773402ba8","context_leaf_index":0,"context_leaf_key":"4eb95babc
  5939adcd9225b2588273c22d2d96c82c05c26869b9b95b9d7fedadb","context_mode":0,"context_update_run":0,"creation_timestamp_secs":17000
  00000,"creator_did":"scp:iqoocmyai5lj7z2gbm2iqifappoubkw5s72uhrnjtmaot5s5eoiq","economic_policy_hash":"74234e98afe7498fb5daf1f36
  ac2d78acc339464f950703b8c019892f982b90b","genesis_hash":"b846d8f0ac7611fa67bd69717e95e5e944e9096d11f18a693001ea6f1d198ce9","gove
  rnance_actor":null,"governance_epoch":0,"governance_policy_hash":"c7c7eb6c74707da2fbac54a4aaed6cffa852e796d455ca7557bf427d2d53fe
  b5","governance_state_hash":"bd4626190cf27ed31effa5d64981acba35f96c7d80816a98467e11222671147a","join_key_hash":"4750d291653b408c
  99b4756f40259f135136235180855a9ddfa181252f734b0c","key_positions_hash":"900f94a039fc9a7fa2e267e68d3a40b4137a44f74663e83a549925bc
  dad89c2b","log_head_hash":"fb7424f626963bcc90ca903f18490a538fde423d2fc4371c23ef8c68f35cbe8b","operator_set_hash":"cd6287610bc891
  d1f06fbdcb9ea7a3aedbbbb9c309de0dac4544df7912e47072","parent_context_ids":[],"parent_governance_hash":null,"promotion_policy":0,"
  ttl_secs":3600}
SHA-256: 0x61ead48a8dbe9674ab0092addbe6ecfd9175e0a942bcb39c59bd748604c6d5c4
```

The position-2 baseline carries the 9 fields "Founding region" gives, with `economic_policy` `null` and `open_proposals` `[]`, under both operators' record signatures, each over the whole record-signature preimage of `baseline_digest` under `SCP-HOST-SIGNATURE-V1`:

```
baseline_digest:
  0xc601528e2efb1098e2712dac44e3d1e9f7f0e4239f1c7f374b9d7df4c5e717cc
Baseline frame body: 30999 bytes, SHA-256
  0x101b463b2012b137fd254dd248d602c5a0ebf475da51f4f5d721fec9589e1f8f
Composite signature, the member operator's host key, context SCP-HOST-SIGNATURE-V1, over the record-signature preimage over baseline_digest
(ML-DSA-87 rnd = SHA-256("SCP test vector rnd vector_111.baseline_member")):
  signature length: 4729 bytes
  P-384 part, DER (102 bytes):
    30640230587305f5c89cbfc4b8dec832ba01e1d64c675d595b9a0820aa0d3e65
    65656648232e5cba9ee78d4283bea1ffda5e1b4602305dfabbe8a65f50246134
    f67ab2c2d623758673c62406854bea51d93c79164e26234bb799f5245fe5c9de
    258704cee8f6
  SHA-256 of the 4,732-byte signature field, fixture entry "vector_111.baseline_member":
    f374bb90513b3db8b9ebd6211cb6131d9deae954a5b3992649577d8ea9a18ae3
Composite signature, the admin operator's host key, context SCP-HOST-SIGNATURE-V1, over the record-signature preimage over baseline_digest
(ML-DSA-87 rnd = SHA-256("SCP test vector rnd vector_111.baseline_admin")):
  signature length: 4729 bytes
  P-384 part, DER (102 bytes):
    306402301b11601f8305da26d2f701b4a323b4e7c8a80cac16e12b70c81ce8bc
    87cfec572c2244cf1917ee93ace369874bd3b5f602301c723540d3c7a96578ed
    d26e310158b809e1f80f4ce3ed9f2796995cc29a476de301666bf95b2f7f16bf
    d230e11b0fd9
  SHA-256 of the 4,732-byte signature field, fixture entry "vector_111.baseline_admin":
    57d60e255a26b90589a845ea6f458d45c27713f64da7db9a243a3d8d6832833c
```

### Vector 156: a child context's extension

A child of Vector 111's context and of a second context whose identifier is `"ctx-"` ‖ lowercase hex of SHA-256(`"SCP-CONTEXT-ID-V1:"` ‖ SHA-256(`"SCP test vector second parent genesis"`)) (`05-contexts.md` §5.12.3.5 `parents` row, §5.13.3 rule 5). The child's `c` is Vector 111's `c` with this `parents` member, the two parents in the order of general rule 7, each with the one `ParentGovernanceConfig` context creation accepts (473 bytes):

```
  [{"config":{"can_close_child":false,"can_evict_members":false,"can_restrict_ceiling":false,"on_sever":"preserve_membership","req
  uires_approval_for":[]},"context_id":"ctx-5ae1572dc9d176482e8c88ef84579bbc2497746219cf643ba08ccd4a4d643928"},{"config":{"can_clo
  se_child":false,"can_evict_members":false,"can_restrict_ceiling":false,"on_sever":"preserve_membership","requires_approval_for":
  []},"context_id":"ctx-b33272f9d742fdf0932297caa2d91329a81a994e060b3add28b1f36773402ba8"}]
parent_governance_hash = SHA-256(parents):
  0xcfb3ac6c94efe63ec355a2a380927261beb8f07b355463fcd6b3c4f1874da0a4
```

The child's genesis record is Vector 101's with `params_hash` SHA-256 of the child's `c`:

```
params_hash:  0x4a2dcf8ef611613bdc15728b4e08c8ec92c47f298dd664a31fc8a6f80f481dee
genesis_hash: 0x08ca4f0bc1225df40918e04e169dba385f7faaf4ac7b8ee58b707872e331491e
context_id:   ctx-021f0e7c71be381f41d55a43476c6a4e353a2accf2723155d3cce2f6f5f58f8a
```

The child's extension is Vector 111's epoch-1 extension with the four members the child's genesis sets, `context_id`, `genesis_hash`, `parent_context_ids` and `parent_governance_hash`; every other member keeps Vector 111's value, so the vector pins rule 5 and the encoding, not a founding region. In RFC 8785 form (1498 bytes):

```
  {"binding_epoch":0,"ceiling_hash":"2ddd60c2802b38ab8df9b4d931884a88014ac8dae4a4ee3b134577bda7dd3b79","ceiling_policy":0,"context
  _id":"ctx-021f0e7c71be381f41d55a43476c6a4e353a2accf2723155d3cce2f6f5f58f8a","context_leaf_index":0,"context_leaf_key":"4eb95babc
  5939adcd9225b2588273c22d2d96c82c05c26869b9b95b9d7fedadb","context_mode":0,"context_update_run":0,"creation_timestamp_secs":17000
  00000,"creator_did":"scp:iqoocmyai5lj7z2gbm2iqifappoubkw5s72uhrnjtmaot5s5eoiq","economic_policy_hash":"74234e98afe7498fb5daf1f36
  ac2d78acc339464f950703b8c019892f982b90b","genesis_hash":"08ca4f0bc1225df40918e04e169dba385f7faaf4ac7b8ee58b707872e331491e","gove
  rnance_actor":null,"governance_epoch":0,"governance_policy_hash":"c7c7eb6c74707da2fbac54a4aaed6cffa852e796d455ca7557bf427d2d53fe
  b5","governance_state_hash":"bd4626190cf27ed31effa5d64981acba35f96c7d80816a98467e11222671147a","join_key_hash":"4750d291653b408c
  99b4756f40259f135136235180855a9ddfa181252f734b0c","key_positions_hash":"900f94a039fc9a7fa2e267e68d3a40b4137a44f74663e83a549925bc
  dad89c2b","log_head_hash":"fb7424f626963bcc90ca903f18490a538fde423d2fc4371c23ef8c68f35cbe8b","operator_set_hash":"cd6287610bc891
  d1f06fbdcb9ea7a3aedbbbb9c309de0dac4544df7912e47072","parent_context_ids":["ctx-5ae1572dc9d176482e8c88ef84579bbc2497746219cf643ba
  08ccd4a4d643928","ctx-b33272f9d742fdf0932297caa2d91329a81a994e060b3add28b1f36773402ba8"],"parent_governance_hash":"cfb3ac6c94efe
  63ec355a2a380927261beb8f07b355463fcd6b3c4f1874da0a4","promotion_policy":0,"ttl_secs":3600}
SHA-256: 0x6f7bb7d103a743f71bf17c22d426adb27089771a1fc245eecefcc3ffc36a5993
```

### Vector 112: a close notice

Vector 111's context closes by its TTL close at chain position 3, the Commit after the founding Commit, sent in epoch 1 by the context leaf at leaf index 0. The item is not a Commit any member could merge: its two MLS-encrypted fields are fixed bytes, `encrypted_sender_data` the fixture "encrypted sender data" and the content ciphertext SHA-256(`SCP test vector private message ciphertext`) twice. `group_id` is SHA-256("SCP-MLS-GROUP-ID-V1:" ‖ `genesis_hash` ‖ `context_metadata_key`) over Vector 111's genesis record and `c` (`05-contexts.md` §5.16.2, "Start"), the governance-leaf key SHA-256(`SCP test vector governance leaf key`), all 32 bytes, in place of the exporter output, and the block nonce the first 12 bytes of SHA-256(`SCP test vector governance leaf nonce`). The vector covers the governance block, the item, its chain entry, the notice, its seal, and check 11's replay: the generator opens the seal, reads `group_id` and `epoch` from the item, rebuilds the block's additional data, opens the block under the notice's key, checks the zero padding and the canonical body, finds exactly one `ContextExpired` leaf, and checks that a key with one bit changed fails the AEAD check. The notice travels in one blob, so it is sealed as `0x00 ‖ notice` (`05-contexts.md` §5.16.7, "Records larger than one blob"), and the replay reads the notice after that form byte. The seal's salt is the fixture "close notice seal salt". A notice longer than one blob seals each chunk under CLOSE-CHUNK (`SCP-CONTEXT-CLOSE-CHUNK-SEAL-V1`); the vector pins that label with its seal key under the salt fixture "close notice chunk seal salt". The item's `side` is 16 zero bytes, an empty `welcome`, `reseat_request`, `rejoin_proofs` and `signatures` (`05-contexts.md` §5.16.5, "Submission"). The block body is printed in full and the chain entry as its record signatures, length and SHA-256, so an implementation rebuilds the item from them and the fixtures.

A vector built from the Rust implementation must cover what this one cannot: a TTL-close Commit of a group its context leaf founded, processed by a second member, with the governance-leaf key taken from that group's MLS exporter before the merge and the notice built from that member's state; and the founding Commit's item at position 2, whose `entry_digest_2` replaces Vector 103's fixture.

```
group_id:
  0xde694bac97e7eaf5d4959e477a17149cda6b5e78e3197171a53a163d45d7bbd1
ContextExpired, sequence 4 (231 bytes):
  99ae436f6e7465787445787069726564d9446374782d623333323732663964373432666466303933323239376361613264393133323961383161393934653036
  30623361646432386231663336373733343032626138ce6553ff100491c40691ce6553ff10dc0020ccb1ccd42accd0cce8ccf3ccd91116cc98ccfaccfccca0cc
  fb55cccfccb0cc9240cc8151ccffcc8accedccc50fcc8eccaa37ccec2071c4200000000000000000000000000000000000000000000000000000000000000000
  a423637478c4200000000000000000000000000000000000000000000000000000000000000000
block body (238 bytes):
  94c09091c4e799ae436f6e7465787445787069726564d9446374782d623333323732663964373432666466303933323239376361613264393133323961383161
  39393465303630623361646432386231663336373733343032626138ce6553ff100491c40691ce6553ff10dc0020ccb1ccd42accd0cce8ccf3ccd91116cc98cc
  faccfccca0ccfb55cccfccb0cc9240cc8151ccffcc8accedccc50fcc8eccaa37ccec2071c4200000000000000000000000000000000000000000000000000000
  000000000000a423637478c420000000000000000000000000000000000000000000000000000000000000000090
block additional data:
  534350470100000020de694bac97e7eaf5d4959e477a17149cda6b5e78e3197171a53a163d45d7bbd1000000000000000100000000
governance block: 32805 bytes, SHA-256
  0xa8d6aa2c6aa7ef1af55cac00622ecad061ba378112b5a21be52782b7adca6519
mls: 32954 bytes; item: 32979 bytes
item_hash:
  0x23ea9c3bfc5c0bcc56691ce7b2cc384c70f3154a16d84b9d58312e9dd62ab034
entry_digest_3:
  0x0c86181bac62da26555bfa0dc4cf27640b237e21f4e3622f1a3bcbc4dd38c823
Composite signature, the member operator's host key, context SCP-HOST-SIGNATURE-V1, over the record-signature preimage over entry_digest_3
(ML-DSA-87 rnd = SHA-256("SCP test vector rnd vector_112.entry_member")):
  signature length: 4730 bytes
  P-384 part, DER (103 bytes):
    3065023100ae8bceaf23a28e2f0bc672a352676c416f948afbef5b18daa58884
    bf9b5f1f8b66d8a029a6364c804242ea31c53fb3da02305acc1db553888e3b0c
    8a32d3916c8ddbd81c1da395a9e4be756ecfef8c81608524718b5364f53663d3
    491e83f36fbdf4
  SHA-256 of the 4,732-byte signature field, fixture entry "vector_112.entry_member":
    ffdff839f124e8f357eedfd7f02c67e7503579a847bfbbd4f36eba55aae75e63
Composite signature, the admin operator's host key, context SCP-HOST-SIGNATURE-V1, over the record-signature preimage over entry_digest_3
(ML-DSA-87 rnd = SHA-256("SCP test vector rnd vector_112.entry_admin")):
  signature length: 4729 bytes
  P-384 part, DER (102 bytes):
    306402302b37163a5d115ecc844eadcf073e052a79c69d9ba2cd654b8d445aa8
    67c685efbdd08ea793a753aa78fa83e1bf025ee5023042855776f55d98bb0008
    08b60a5fc62d725c148c264b1a18b616c07768c46d9658517b80a4bbad0aceeb
    b890e86261d7
  SHA-256 of the 4,732-byte signature field, fixture entry "vector_112.entry_admin":
    3273f17cafc9ec5d78ef29d8e2d3a4e5631d558c2c5acf564ec5555b9470715e
chain entry: 9764 bytes, SHA-256
  0xdca6e500aa12c47963828248c8d7b80e6468be68d6c5ef1f821f2675553c1754
notice: 52527 bytes, SHA-256
  0x31adb22cc331ad2eb3981fa9e3628086a20e1766352adad5243df38c6c0d9a08
seal key:
  0xc9647da5d8394e33a8a24f86346978596cba87393925ae47f11b14fb3c9eb195
CLOSE-CHUNK seal key:
  0xa5b4383147abe0ba3379d0239028edb734f1627bb5359039d7074b780d7501e2
sealed notice 0x00 ‖ notice: 52576 bytes, SHA-256
  0x046dfd898d4bcc93984b4bbdc36874bc5ef386bf8ad3464d7ed8cb2ae517689b
```

### Vector 113: founding evidence over an off-shape baseline

Founding evidence (`09-security-model.md` §9.9.3 step 1, tag 0x04) against Vector 111's context. `g` is Vector 101's genesis record and `c` Vector 111's. `si` is the start record item `0x01 ‖ BE32(2) ‖` both of Vector 111's host assignments, and `se` its chain entry at position 1: `genesis_hash`, position 1, the item hash of `si` under kind 0x11, the `entry_digest` of position 0, whose item hash is `genesis_hash` and whose previous-entry digest is SHA-256(0x00) (`05-contexts.md` §5.16.5), and both operators' record signatures. The off-shape baseline differs from Vector 111's only in `capability_ceiling`, which adds `media:voice`, and both operators sign it, each over the whole record-signature preimage under `SCP-HOST-SIGNATURE-V1`. `bh` is its hash form: `p_add` 2, `entry_digest_2`, `BE32(9)`, the nine field hashes, and both record signatures; `v` is `BE32(0)`, because the first condition compares hashes and reads no field. The evidence proves misconduct: `bh`'s `p_add` is 2, and its hash at index 3, `capability_ceiling`, differs from SHA-256 of `c`'s `ceiling` in the form `05-contexts.md` §5.13.3 rule 4 gives. It names both operators, because `bh` carries both record signatures. The honest negative takes Vector 111's baseline in the same hash form; every hash it holds equals the one "Founding region" gives, so it proves no misconduct. Both evidences have one length, because the hash form holds only fixed-width hashes.

```
entry_digest, position 1:
  0x15194f4b2ac21da04acea156ed5fd45a81e28325c0b33e69bb9db39e4ab032d3
Composite signature, the member operator's host key, context SCP-HOST-SIGNATURE-V1, over the record-signature preimage over the position-1 entry_digest
(ML-DSA-87 rnd = SHA-256("SCP test vector rnd vector_113.start_entry_member")):
  signature length: 4730 bytes
  P-384 part, DER (103 bytes):
    306502310087fa37ab744f5d58dba071cabba3c5afbc0a3d68be954fa3bc35dc
    1f978dafa04d71296960c6ab29ef1411ff7fae320202302b5872eda58aad696f
    07f65237a57957382fac2605e7304ef0cf1308fdf62555795e6093438862c69d
    d9088e0b742e3b
  SHA-256 of the 4,732-byte signature field, fixture entry "vector_113.start_entry_member":
    4ef2f707dc890161a75ab1cdfb1da119dfb9aa27fc7d757dcb98d97dd9134eac
Composite signature, the admin operator's host key, context SCP-HOST-SIGNATURE-V1, over the record-signature preimage over the position-1 entry_digest
(ML-DSA-87 rnd = SHA-256("SCP test vector rnd vector_113.start_entry_admin")):
  signature length: 4730 bytes
  P-384 part, DER (103 bytes):
    3065023100923c42a1c46239f96f60c8e17a3239781d5969caef74c02d48d537
    a921f1f70893500576c7ae1df769ec280ff08a3cda02307f1041b0e58a383860
    3fb4c5f5daeb2b1f4e497e9843c8fcc6d805a28d9fb24fb5381f6a1563f20278
    ba7b17046e6402
  SHA-256 of the 4,732-byte signature field, fixture entry "vector_113.start_entry_admin":
    bf2005973d9fbc66ef2f2db99d13f2f785267f870644b943ccd7b1beec2cd8a7
se: 9764 bytes, SHA-256
  0x6a7038575392ff82a004d210e03336a9b7ce00bfed09a34ef8f4bdac89caa6fd
off-shape baseline_digest:
  0x53932dfa5266c7a02f7515198104c9c0f6077394b3f5aa29dee3ae3edab09c99
Composite signature, the member operator's host key, context SCP-HOST-SIGNATURE-V1, over the record-signature preimage over the off-shape baseline_digest
(ML-DSA-87 rnd = SHA-256("SCP test vector rnd vector_113.off_baseline_member")):
  signature length: 4730 bytes
  P-384 part, DER (103 bytes):
    3065023100aa1a044c21c7031206a68855f4c55b89c320f0a34610bc72870aa3
    5f869a01170fecefed206c2d6506b5c19f79a22bdb0230308936c23cf2f28bb4
    370b6d64865e15c911bc747ac581dbbe8b93811935db285a0434a123bb48d1d1
    c804f0c24d022b
  SHA-256 of the 4,732-byte signature field, fixture entry "vector_113.off_baseline_member":
    fb291d12210372d1ad5d765a29581f071e273094812004326a67f95536cdd4fb
Composite signature, the admin operator's host key, context SCP-HOST-SIGNATURE-V1, over the record-signature preimage over the off-shape baseline_digest
(ML-DSA-87 rnd = SHA-256("SCP test vector rnd vector_113.off_baseline_admin")):
  signature length: 4730 bytes
  P-384 part, DER (103 bytes):
    30650231009a39de369a4e309c5a75df6bafda076556fd585596b271644155d1
    eda28b3c4f55cb4187708904fd5d0605fc38c155b902300273e5a3e129216aac
    85f4281cbc1f8783042aaa7fa2db2c685ab71e6c4ce46217e28b2167b8e11bea
    d62917d72dad00
  SHA-256 of the 4,732-byte signature field, fixture entry "vector_113.off_baseline_admin":
    728f0aad7f7fd14752ea3575c2a296bb21a426221c398a8667171f9025b9af4e
evidence (off-shape, misconduct): 41514 bytes; evidence_hash
  0x87977727818a7e0484c0914b41c983d09cd01091ec5b14bd0e1287557e0a333d
evidence (honest, no misconduct): 41514 bytes; evidence_hash
  0x0d568908ab6477c83e2f77e2f56e0710fb9c37d07a52b478465f449477a4f140
```

### Vector 124: one context-leaf leaf

A `MemberJoined` leaf that a context leaf authors, in the form `09-security-model.md` §9.5.2 "Event" and `07-trust-validation-and-capabilities.md` §7.3.1.1 "The leaf bound" give it. Its inputs are `event_type` `MemberJoined`, tag 4 in Vector 32's table; `actor_did` the identifier "genesis operator member"; `timestamp` 1700000000; `sequence` 2; the payload `[actor_did, "member"]` as positional `rmp_serde` of `MembershipChangePayload`; and `prev_hash` the fixture "context leaf leaf prev hash". `signing_key_id` is `"#ctx"`, `key_state_head` 32 zero bytes, and `signature_digest` 32 zero bytes, which name no signature, because no key signs the leaf. The preimage is `"SCP-EVENT-V2:"` followed by the eight fields of the §9.5.2 table in table order, so it ends with `BE32(4)`, `"#ctx"` and the 32 zero bytes of `key_state_head`, with no length before them, and it omits `signature_digest`. `canonical_hash` is SHA-256 of the preimage. The leaf is the 9-element `rmp_serde` array, which puts `signature_digest` after `prev_hash` and before `signing_key_id`, and its leaf hash is SHA-256(0x00 ‖ leaf).

```
actor_did: scp:cqsrn5g3cgztf3ele3c4eqlsnztjsp46i42ytpgqx77qomkdzvaa
payload (66 bytes):
  92d9387363703a637173726e35673363677a746633656c6533633465716c736e7a746a737034366934327974706771783737716f6d6b647a766161a66d656d62
  6572
prev_hash:
  0x41ef3da8157a0a52ea9dba43a314eacbb300d0eb8a3d741824b432825aad38e1
preimage (233 bytes):
  5343502d4556454e542d56323a0004000000387363703a637173726e35673363677a746633656c6533633465716c736e7a746a73703436693432797470677178
  3737716f6d6b647a766161000000006553f10000000000000000020000004292d9387363703a637173726e35673363677a746633656c6533633465716c736e7a
  746a737034366934327974706771783737716f6d6b647a766161a66d656d62657241ef3da8157a0a52ea9dba43a314eacbb300d0eb8a3d741824b432825aad38
  e100000004236374780000000000000000000000000000000000000000000000000000000000000000
canonical_hash:
  0x8ef0a5e589572eb250937b4620d89c0f2934e926090457ab4532bb81b4f07404
leaf (271 bytes):
  99ac4d656d6265724a6f696e6564d9387363703a637173726e35673363677a746633656c6533633465716c736e7a746a73703436693432797470677178373771
  6f6d6b647a766161ce6553f1000291c44292d9387363703a637173726e35673363677a746633656c6533633465716c736e7a746a737034366934327974706771
  783737716f6d6b647a766161a66d656d626572dc002041ccef3dcca8157a0a52cceacc9dccba43cca314cceacccbccb300ccd0ccebcc8a3d741824ccb432cc82
  5accad38cce1c4200000000000000000000000000000000000000000000000000000000000000000a423637478c4200000000000000000000000000000000000
  000000000000000000000000000000
leaf_hash:
  0xefa99ff5ed814269f16fa5a58388e9e7c896dc5a6137323a22f9a1a687b87dfc
```

## 25.39 Join-Time Keys, Head Routes, Large Records, Context Records and Proofs (`05-contexts.md` §5.12.3.1, §5.16.3, §5.16.6, §5.16.7; `09-security-model.md` §9.5, §9.9.3, §9.18.11)

Its vectors use §25.37's context. `genesis_hash` is Vector 101's, `join_key` is the fixture "join key" that Vector 111 commits, and every other 32-byte input named "fixture" is SHA-256 of `"SCP test vector "` followed by the label in quotes. The generator computes `genesis_hash`, the genesis record and `c` by calling Vector 101's and Vector 111's own functions, so a change to the genesis construction reaches every vector here.

### Vector 119: the join-time key, its eight seals and its grant

`join_key_hash` = SHA-256(`"SCP-CONTEXT-JOIN-KEY-V1:"` ‖ `join_key`) and `head_route` = SHA-256(`"SCP-CONTEXT-HEADS-V1:"` ‖ `join_key` ‖ `genesis_hash`). Each label `L` of the eight seals HEAD, DIVERGENCE, RESUBMIT, EVIDENCE, FOUNDING, CLOSE, REATTEST and MISCONDUCT seals the 29 ASCII bytes "SCP test vector sealed record" under the salt fixture "seal salt `l`", where `l` is `L` in lower case: the seal key is HKDF-SHA256(salt, `join_key`, `"SCP-CONTEXT-L-SEAL-V1"`, 32), and the sealed value is salt ‖ AES-256-GCM(seal key, nonce 0^96, aad = `genesis_hash`, plaintext), 77 bytes.

The grant seals `join_key` to the joiner "genesis operator member" at `p_add` 3. The recipient key, standing for the `0xFF01` key of the joiner's leaf, is the MLKEM1024-P384 key whose 32-byte seed is the fixture "joiner wrap key" (`09-security-model.md` §9.5). `info` = `"SCP-CONTEXT-JOIN-KEY-GRANT-V1:"` ‖ `genesis_hash` ‖ BE64(3) ‖ joiner, 102 bytes, and `aad` is empty. `join_key_seal` = `enc` (1,665) ‖ `ct` (48), 1,713 bytes, the single-shot HPKE Base output under §9.5's suite: KEM `0x0051` MLKEM1024-P384, HKDF-SHA384 and AES-256-GCM. The 80 encapsulation bytes are fixed: ML-KEM-1024's `m` is SHA-256(`"SCP test vector kem m vector_119.grant"`) and the ephemeral P-384 scalar input is SHA-384(`"SCP test vector kem e vector_119.grant"`). The generator seals with the same code that reproduces Vector 154's draft-ietf-hpke-pq-05 Appendix A.6.1 values, and opens the grant through the `cryptography` package's ML-KEM-1024.

```
join_key:
  0x41f2655f9a17433c1d5ea6308213609792672150e8e4fb49afbde30e3f111cda
genesis_hash:
  0xb846d8f0ac7611fa67bd69717e95e5e944e9096d11f18a693001ea6f1d198ce9
join_key_hash:
  0x4750d291653b408c99b4756f40259f135136235180855a9ddfa181252f734b0c
head_route:
  0x14d6452005143f1513cfe2dde3da7cc1676b577167360fa266e3231b28779033
HEAD seal key:
  0x06138b730d4f3fc38337ce3dd3a74a484c621ca6499067fd0c60252254a1886b
HEAD sealed (77 bytes):
  6c2b0c25be1497968669f010247d891bd07e84fe1260e35646a6f70be463b64d701fdc13970d277d7fba64d12ee19d387e3f7c3f2e37622ab550fc1cbc9cd1f9
  1112d848d8076e700e255888f6
DIVERGENCE seal key:
  0x469fcf431e32b3d275292c343733a32b54eb03e7836e56f1f80b5b0b541be57c
DIVERGENCE sealed (77 bytes):
  6ff8e3caaeda0a33c42385077d73951770d5cc7d4bdf323c269a7193d7eabcda53fe1d8dddac25367b5beffb0a81ee67ab6dd7f0bb4662d54806a93013506875
  fa4827597a53fa2c38f83914bc
RESUBMIT seal key:
  0x8f5a267f6317a396f0c025e3147292f053291f3b65eee1fc3e37f5790b871290
RESUBMIT sealed (77 bytes):
  f7a5a2dcaae768941a8d089f2fab05825d1d3d5096656085956dc67cecc547f170c05cd98a2de92d2cc22c5773c15998d930a1bf163da53a2ebc8bb4785dadce
  5cfb337a5a165fbfc7eacd4f31
EVIDENCE seal key:
  0x5c841a42617a68ee75282dcf6b8382aac04a0d56d9bd8c68530e43c561c1b88c
EVIDENCE sealed (77 bytes):
  57ddfa9b1870c8a14b60d0a7e6f07e0d3163edc5bb04da68a62b07c17c43b6d2fc264f01c0fe2a162693fca9d504476b27964b21ea0c3387fa52f7f141b9a26b
  63d9c075ffc652decf7b0280af
FOUNDING seal key:
  0xe059a7ef194b24c94c296be49095bc726694d80edc81d1a77edbd50d9e2f7161
FOUNDING sealed (77 bytes):
  ee06afe91446aa39001da645028b480582f13aef07570a493a15eb12ca3edaf0b28326d8c83392a43a7d1ba6d8b0c8bc19c60bcf1b3b3b8eae6a6b90250a6ce4
  0307786f7dbab2703b524542bd
CLOSE seal key:
  0x88c1f4c1a06c5b6367a31d76e9a3b9fdebc71e1da7677a9582903013979d8ff6
CLOSE sealed (77 bytes):
  456cb8d548295b12a6573af22381f7d504f7bf0c44be01dcbf98dab11b0ab3fc1734b1e5f9ceaa278e5e26e500b06de36afa73bf0f244ebe1da33f6868cb727b
  440dfc6af574f7d9096e0bd2ab
REATTEST seal key:
  0xd7df77070d9afd296f9d01a598b10d50ccdcd7879b42b8960e885c9dea4c8420
REATTEST sealed (77 bytes):
  e8556d575c1eb2eb447b265601359c36aa4840988a081a81e49ef659ef1c4967d179095afd3fa89b0b0b7de6fd7ed88500c1547e415947e32957650bb74c96d5
  b822ecbd1100be1d5a141f6fd1
MISCONDUCT seal key:
  0x7cac410acd27d0e366905a7cf96774e9a046999e6575fe2923aba156944437cb
MISCONDUCT sealed (77 bytes):
  9ad7e09756a81ac23293857c8f48cb1c4a500896fd02b424cfbce75ea1e564bde18f281b45f885b9cf6519beaf62f592762309f8e588e636dcac3ec968767d2a
  8ba52141ca407bf01151973083
joiner:
  0x142516f4db11b332ec8b26c5c241726e66993f9e473589bcd0bfff073143cd40
recipient public key: 1665 bytes, SHA-256
  0xe4d2f045c6d0b1fce649c9d9b9a3b93798e2cc34b594d200f57221b721511fa9
recipient wrapping_key_id:
  0xe8d8296e64e2633b1b9a7637d068c9724d5de3fd10c5f959598ca8cca850a72a
encapsulation randomness, m ‖ scalar input (80 bytes):
  4b09a3e815cdb9daab1bcc6151c993d093b7d594e1785a65c7feeddcfd2a710f33cc5b755652c13798cc8d1a328869bd2690894b5c970912dc2b1abf01251434
  b919c6e6205a2d8fe4136e7ce748b145
info (102 bytes):
  5343502d434f4e544558542d4a4f494e2d4b45592d4752414e542d56313ab846d8f0ac7611fa67bd69717e95e5e944e9096d11f18a693001ea6f1d198ce90000
  000000000003142516f4db11b332ec8b26c5c241726e66993f9e473589bcd0bfff073143cd40
enc: 1665 bytes, SHA-256
  0x3417076194dd8f6e22c42fc23d51821d2b66b6a0475d56c3a4dab2a0853a416d
ct (48 bytes):
  c07a404923f323a3c29f4ad60a41f84f9d81746fd64389c618021a8d04aac12ee8f52934a06856dc722d28c9590e362a
join_key_seal: 1713 bytes, SHA-256
  0x3ae1057dba18dd40acab4ea6a971d1faa24c9e05573886ff1669ee74242e38e6
```

### Vector 120: founding evidence one byte past one chunk

The record `R` is founding evidence (`09-security-model.md` §9.9.3 step 1, tag 0x04) of 260097 bytes, `MAX_RECORD_CHUNK_BYTES` + 1. Its `g` is Vector 101's genesis record and its `c` is the `c` Vector 111 prints. `si` is the fixture "carrier start item", and `bh` is a baseline hash form (`09-security-model.md` §9.9.3 step 1) at `p_add` 2 whose entry digest is the fixture "carrier baseline entry", whose nine field hashes are the fixtures "carrier baseline field 0" to "carrier baseline field 8", and which carries no record signature, 336 bytes: a reader parses `bh`, and counting its signatures against a threshold is the verifier's. `se` is empty, which the second condition allows; a non-empty `se` is a `chain_entry` that a reader decodes. `v` holds field 1, the fixture "carrier governance state", field 7, the fixture "carrier host assignments", and field 8, 247624 bytes of 0x6f. `A` is BE32-length-prefixed `tag` (the one byte 0x04), `g`, `si`, `se` and `bh`, 10171 bytes; `c` is in `R` only (`05-contexts.md` §5.16.7, "Records larger than one blob"). `R` is longer than `MAX_RECORD_CHUNK_BYTES`, so it travels as a first blob and splits into two chunks of 260,096 bytes and 1 byte. Each chunk is sealed under the EVIDENCE-CHUNK seal (`SCP-CONTEXT-EVIDENCE-CHUNK-SEAL-V1`) and the first blob under the EVIDENCE seal, each with a fixed salt: the fixtures "carrier chunk 0 salt", "carrier chunk 1 salt" and "carrier first blob salt".

```
genesis record (g): 9782 bytes, SHA-256
  0xf2acc822a5b621af45a5a8c5d282ddbff03f4e6c2322df739df3f606598df6c9
evidence_hash of R:
  0x47ed8e82aa3eb3ef10b1748b004ee17438a80d758e0476408bc643822deb2917
manifest (76 bytes):
  000000000003f80100000002a997242f1af69a41a752c00075861042d430bbfbd90850334f9e84894bf859d8744181b4db6f609e9cf6a7fd3fedd48a4040935a
  97d067cc4190871fce5f2dbe
manifest_hash:
  0x282181b7fc064e41db5ae3f0770a9bca2ebcc46870eb14cb1633929cf59e9e0c
chunk_route_0:
  0x83f6d07a01272b110b2a5a8e462817e862603b3848a73780bf7dde5b442c9597
chunk_route_1:
  0xf781dcd204711c95b025b3ddbd89c39ec39ab8eecdd5b8f547c92b55f9bcb6ac
sealed chunk 0: 260144 bytes, SHA-256
  0xa997242f1af69a41a752c00075861042d430bbfbd90850334f9e84894bf859d8
sealed chunk 1: 49 bytes, SHA-256
  0x744181b4db6f609e9cf6a7fd3fedd48a4040935a97d067cc4190871fce5f2dbe
first blob 0x01 ‖ BE32(len A) ‖ A ‖ manifest: 10252 bytes, SHA-256
  0xac293490c78f017a2c10d77b6978c6c185da00771b18416d5b91ded838b4a598
sealed first blob: 10300 bytes, SHA-256
  0xa844cd894da47f8865340c049e7f9662300fb384500b18e506960c5fb2cb9ca6
```

### Vector 121: a head record and a divergence post

The head record (`05-contexts.md` §5.16.7, "Heads") names position 3 of Vector 111's context: `entry_digest` is Vector 112's `entry_digest_3`, `last_sent_sequence` is 7, `member` is the member operator "genesis operator member", `leaf_index` is 1, and `key_state_head` is the fixture "member genesis head", which Vector 101 gives the member operator. The §25.2 secondary composite key, the member operator's `#active` key in Vector 101, signs the whole preimage of `head_digest` = SHA-256(`"SCP-CONTEXT-HEAD-V1:"` ‖ `genesis_hash` ‖ BE64(3) ‖ `entry_digest_3` ‖ BE64(7) ‖ `member` ‖ BE32(1) ‖ `key_state_head`) under `SCP-ACTIVE-SIGNATURE-V1`. `e` is Vector 112's 9,764-byte chain entry, so the record is 116 + 4,732 + 4 + 9,764 = 14,616 bytes; the vector prints its first 116 bytes, the fields before its signature. The divergence post ("Divergence post") is BE32(9764) ‖ `e`, 9,768 bytes. Each is sealed as `0x00 ‖ R` under its head-route label, HEAD and DIVERGENCE, with the salt fixtures "head record seal salt" and "divergence post seal salt".

```
head preimage (168 bytes):
  5343502d434f4e544558542d484541442d56313ab846d8f0ac7611fa67bd69717e95e5e944e9096d11f18a693001ea6f1d198ce900000000000000030c86181b
  ac62da26555bfa0dc4cf27640b237e21f4e3622f1a3bcbc4dd38c8230000000000000007142516f4db11b332ec8b26c5c241726e66993f9e473589bcd0bfff07
  3143cd40000000017baa60666438799244bdc285f830059f419b35a0918eb77771e493217b2fbc08
head_digest:
  0x4bb04d07cc0d6d4231abfd6fce615edf64d75e3da466d36cc90f2be352973a50
Composite signature, the member operator's #active key (§25.2 secondary), context SCP-ACTIVE-SIGNATURE-V1, over the head preimage above
(ML-DSA-87 rnd = SHA-256("SCP test vector rnd vector_121.head")):
  signature length: 4730 bytes
  P-384 part, DER (103 bytes):
    3065023100c6bf3f56a605848f8f839a964203e420750f29236e1766e068c0e5
    7902799d90d01f1e1dde7473f4b6ee38ff63991d0f02300961af492a1f71642a
    8c85974ff674077826ad430af2663a33bd215717a6b86be88ae3f6aeffd6cd6f
    ca78d5cddb21ca
  SHA-256 of the 4,732-byte signature field, fixture entry "vector_121.head":
    5de4f366691afe88d6fdafb80bf32e6108b97bf7155bd053b4302c6c70d94da9
head record (14616 bytes), up to its signature:
  00000000000000030c86181bac62da26555bfa0dc4cf27640b237e21f4e3622f1a3bcbc4dd38c8230000000000000007142516f4db11b332ec8b26c5c241726e
  66993f9e473589bcd0bfff073143cd40000000017baa60666438799244bdc285f830059f419b35a0918eb77771e493217b2fbc08
head record SHA-256:
  0x27b28b09119e6154be72c492ed746a170dea69f113e15d411a38235c985ead83
head record sealed under HEAD: 14665 bytes, SHA-256
  0xc53d15d7c7f5f5f21c43ad6e86e05457f1f2ebc4aa8a2e05d13d6aa3bcad2680
divergence post sealed under DIVERGENCE: 9817 bytes, SHA-256
  0x7fffbcc0170e51ba2b6f914082f2670100f7605319525a526256e92b5c7b478f
```

### Vector 122: context records

The context records (kind 0x11) of Vector 111's context (`05-contexts.md` §5.16.3) and the move record's digest (§5.16.2). The start record `si` is the one Vector 113 orders at position 1: `0x01 ‖ BE32(2) ‖` Vector 111's member and admin assignments, in that order, because the member operator's identifier sorts first. The host-change record is `0x02 ‖` the member assignment, 4,869 bytes. The vector prints each record that carries an assignment by its length and SHA-256; the assignments are Vector 111's. The move record is `0x03 ‖ BE32(2) ‖` the same two assignments, so its bytes are the start record's with the first byte 0x03; its `move_record_digest` is SHA-256(`"SCP-CONTEXT-MOVE-RECORD-V1:"` ‖ `genesis_hash` ‖ BE64(3) ‖ BE32(2) ‖ the member's `assignment_digest` ‖ the admin's), at position 3. Each `item_hash` is SHA-256(`"SCP-CONTEXT-ITEM-V1:"` ‖ 0x11 ‖ item).

The phase records are two sagas between Vector 111's context, `a`, whose `genesis_hash` is Vector 101's, and a peer `b`, whose `genesis_hash` is the fixture "vector 122 peer genesis". The first saga, `saga_id` the fixture "vector 122 saga id", runs Prepare from `a`, Prepared from `b`, Commit from `a` and Committed from `b`. The second, `saga_id` the fixture "vector 122 abort saga id", runs Prepare from `a` and then an Abort from `a` with `reason` 1, which a sender may send after its own Prepare. Each record's `to_genesis_hash` is the other context's, and `from_genesis_hash`, which only `phase_digest` covers, is its sender's. A sender's first record names position 10 of `a` with `from_entry_digest` the fixture "vector 122 entry digest 10", or position 20 of `b` with the fixture "vector 122 peer entry digest 20"; each later record of that sender names the next position, whose `entry_digest` is SHA-256(`"SCP-CONTEXT-CHAIN-V2:"` ‖ the sender's `genesis_hash` ‖ BE64(position) ‖ the sender's previous phase record's `item_hash` ‖ the `entry_digest` before it). `previous_phase_digest` is 32 zero bytes for each saga's first record and the `phase_digest` of the record before it otherwise. Both Prepares carry the fixture "vector 122 invocation envelope" and the Committed the fixture "vector 122 receipt", 32 bytes each: at this layer the envelope and the receipt are opaque bytes. These chain positions are fixtures, not Vector 112's chain, which closes at position 3; the vector fixes the records' bytes and digests, not a saga's acceptance.

```
start record si: 9741 bytes, SHA-256
  0x1fbe30656a0fbfd5e2911245d81118083bd0a56dc07e3b782aec40d72ad7ae81
start record si item_hash:
  0x0b515e786aee9659a0e9b51009b9201ac4711a7b7ff06367f020eef145c27639
host-change record, member: 4869 bytes, SHA-256
  0x1e0d4399eebed332eadd90b03e2b2f49cadbd14f6e9b0566d2d2afd9add47237
host-change record item_hash:
  0xca9634a6c7f09e35c67af9e761c5642c4ab97bcbf70ed23dfccb6dfce2142e62
move record item_hash:
  0xb6d30d057a78a2ef2ef4f1900094c0dda1cfc3ebe47dd5ad90895a852366c510
move_record_digest, position 3:
  0x6930afd9dac13fbe030b1b3eca350ba80ba82804c8e21fa2a83e8eee11bbc604
phase record, Prepare (174 bytes):
  05a724b93e64348bdf824abddf468ee6378afd17809552fbf28acf43ddc3aa8716016bc0facc032420ec20c14563f38fe91e046de6c2a44172fd332ea6b1920d
  5458000000000000000ae36a7567c8045f9d408aa1b72f73386bbf2d99cf7eadc46ef645ec2b893b589300000000000000000000000000000000000000000000
  0000000000000000000000000020b3f955f29a4ee766d9b094ad3ca5bd455af546e5dbc36b930c55ac9048b6a161
phase_digest, Prepare:
  0x9aefed7c29891f74c2a9c4cd2f8144d8155b490cf35b292cae73991b5af4da8e
phase record, Prepared (142 bytes):
  05a724b93e64348bdf824abddf468ee6378afd17809552fbf28acf43ddc3aa871602b846d8f0ac7611fa67bd69717e95e5e944e9096d11f18a693001ea6f1d19
  8ce900000000000000140fc80f6c5895bdddca287ec23738f4eb89047685668539678c0fbf6f174fe0369aefed7c29891f74c2a9c4cd2f8144d8155b490cf35b
  292cae73991b5af4da8e00000000
phase_digest, Prepared:
  0xff51ce4353b57cc9e31b0662d5aed83962b406ea5b559215d62847d0bc28dd10
phase record, Commit (142 bytes):
  05a724b93e64348bdf824abddf468ee6378afd17809552fbf28acf43ddc3aa8716036bc0facc032420ec20c14563f38fe91e046de6c2a44172fd332ea6b1920d
  5458000000000000000b8b8c87eaf989b59f4aac617a10374830a010e3a09d9d78feeac9257c5a5e1900ff51ce4353b57cc9e31b0662d5aed83962b406ea5b55
  9215d62847d0bc28dd1000000000
phase_digest, Commit:
  0xc362539ba5788a527d33a4c6f26821485b5130a318efd01318d61cc5373f7eab
phase record, Committed (174 bytes):
  05a724b93e64348bdf824abddf468ee6378afd17809552fbf28acf43ddc3aa871604b846d8f0ac7611fa67bd69717e95e5e944e9096d11f18a693001ea6f1d19
  8ce9000000000000001501065d4fe7a3f664dcc84441b0a5ae5b4fd8d81a13a0f4606f73341831fd6c37c362539ba5788a527d33a4c6f26821485b5130a318ef
  d01318d61cc5373f7eab000000208fc17b4483b9e3b55907828cc18b5c5df976693f26d2703f2fe5c69c4fcdbbe2
phase_digest, Committed:
  0x84a44ac8d330f0d1bb8cd2f558dec14728dae91b7ed44233eff222a85e12128b
phase record, second saga Prepare (174 bytes):
  05cf38866e289096977566b603010d0600d0c939c52fa440b61338d888dfbdb55b016bc0facc032420ec20c14563f38fe91e046de6c2a44172fd332ea6b1920d
  5458000000000000000c92d62124ee1e7643979fdd09af8b2804f606baae0cacd2ce7d7043630e98d7ef00000000000000000000000000000000000000000000
  0000000000000000000000000020b3f955f29a4ee766d9b094ad3ca5bd455af546e5dbc36b930c55ac9048b6a161
phase_digest, second saga Prepare:
  0xf8a995f58ecb3dda819cf6817d3ea84412a4bfc0bc53ee89322f40e64a13d62e
phase record, second saga Abort (144 bytes):
  05cf38866e289096977566b603010d0600d0c939c52fa440b61338d888dfbdb55b056bc0facc032420ec20c14563f38fe91e046de6c2a44172fd332ea6b1920d
  5458000000000000000db8ba7a0c62cfc4495206ff56c3f713c393d257fb5858421587ce659be414fd1df8a995f58ecb3dda819cf6817d3ea84412a4bfc0bc53
  ee89322f40e64a13d62e000000020001
phase_digest, second saga Abort:
  0xb8368ed727e8e258e6666f5ee73a98a771bef27e9a10b5ae0ab557654cecd81a
```

Vector 111's signed baseline at position 2: the frame body (`05-contexts.md` §5.16.6 "Join bundle") is `BE64(2) ‖ entry_digest_2 ‖ BE32(9)` and the nine fields, each as `BE32(len(f)) ‖ f`, 21,339 bytes, followed by `BE32(2)` and both operators' record signatures over Vector 111's `baseline_digest`, which Vector 111 prints. The vector prints the frame's length and SHA-256. The fields are, in order, Vector 101's genesis record, Vector 111's `governance_state`, its governance policy and `capability_ceiling` in their RFC 8785 forms, `null`, Vector 102's key positions in RFC 8785 form, `[]`, `BE32(2) ‖` Vector 111's member and admin assignments, and Vector 101's `operator_set`. Each field's SHA-256 is the hash `baseline_digest` covers. The baseline record (kind 0x11, `record_type` 0x04) is `0x04 ‖` the body, without the signatures, and its `item_hash` is the last value below.

```
baseline frame, position 2: 30999 bytes, SHA-256
  0x101b463b2012b137fd254dd248d602c5a0ebf475da51f4f5d721fec9589e1f8f
baseline field genesis_record SHA-256:
  0xf2acc822a5b621af45a5a8c5d282ddbff03f4e6c2322df739df3f606598df6c9
baseline field governance_state SHA-256:
  0xbd4626190cf27ed31effa5d64981acba35f96c7d80816a98467e11222671147a
baseline field governance_policy SHA-256:
  0xc7c7eb6c74707da2fbac54a4aaed6cffa852e796d455ca7557bf427d2d53feb5
baseline field capability_ceiling SHA-256:
  0x2ddd60c2802b38ab8df9b4d931884a88014ac8dae4a4ee3b134577bda7dd3b79
baseline field economic_policy SHA-256:
  0x74234e98afe7498fb5daf1f36ac2d78acc339464f950703b8c019892f982b90b
baseline field key_positions SHA-256:
  0x900f94a039fc9a7fa2e267e68d3a40b4137a44f74663e83a549925bcdad89c2b
baseline field open_proposals SHA-256:
  0x4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945
baseline field host_assignments SHA-256:
  0x38f5145847f5f89e66d37573396ff069b50cc1cf23d713a46d59af328f8e0844
baseline field operator_set SHA-256:
  0x8f116fcbc12ec93c554e408cd74fe40508fb5569193f31e961c7eaf424ff2c67
baseline record item_hash:
  0x47fb5a6116b089898e906b74e7330fd24d35ad9bf45024941311e0e042b68eef
```

### Vector 147: join bundle parts

The parts of an `InvitationBundle` (`05-contexts.md` §5.12.3.1) whose bytes another implementation must match. No whole bundle is printed: Vector 111's `entry_digest_2` is the fixture "founding entry digest 2", so no Add entry agrees with Vector 111's baseline, and a whole bundle would not be self-consistent.

The structural metadata is Vector 111's, computed from Vector 111's `c`, Vector 101's genesis record and Vector 122's position-2 baseline, in the serialization of §5.12.3.1: the ceiling is the baseline's `capability_ceiling` in its order, `governance` is `SingleAdmin` without its admin, `ttl_deadline` (1,700,003,600) and `memory_scope` are the baseline `governance_state`'s, `economic_policy` is the baseline's `null`, the genesis operators, threshold and leaf operator are the genesis record's, and `current_operator_set` is the baseline's `operator_set`, here the same set. The founding confirmations are `BE32(1) ‖` Vector 103's confirmation. The checkpoint leaf is `BE32(len(leaf)) ‖ leaf ‖ proof` for Vector 124's leaf at index 0 of a two-leaf tree whose second leaf is the 32-byte fixture "vector 147 sibling leaf": `proof` is `BE64(0) ‖ BE64(2) ‖ BE8(1) ‖` that leaf's leaf hash, against the root printed.

```
structural metadata (1041 bytes):
  de0011ab74656d706c6174655f6964c0a76365696c696e679ab1476f7665726e616e636550726f706f7365ae476f7665726e616e6365566f7465ac4d656d6265
  72496e76697465ac4d656d62657252656d6f7665ac4d6573736167657352656164ad4d657373616765735772697465ac4d6574616461746145646974ad4f7574
  6c657443616c6c416c6cae4f75746c65745175657279416c6caa526f6c6541737369676eae6365696c696e675f706f6c696379a9496d6d757461626c65a5726f
  6c657390aa676f7665726e616e6365ab53696e676c6541646d696eac74746c5f646561646c696e65ce6553ff10b070726f6d6f74696f6e5f706f6c696379ab4e
  6f50726f6d6f74696f6eac6d656d6f72795f73636f7065a446756c6ca46d6f6465a9456e63727970746564b36d657461646174615f7669736962696c69747988
  ac6d656d6265725f636f756e74a75072654a6f696eab636f6e746578745f616765a75072654a6f696eb063726561746f725f6964656e74697479a75072654a6f
  696ea46e616d65a75072654a6f696eab6465736372697074696f6ea75072654a6f696eaf65636f6e6f6d69635f706f6c696379a75072654a6f696eb66f75746c
  65745f696e746572666163655f636f756e74a75072654a6f696eb26368696c645f636f6e746578745f696e666fa75072654a6f696eaf65636f6e6f6d69635f70
  6f6c696379c0b167656e657369735f6f70657261746f727392d9387363703a637173726e35673363677a746633656c6533633465716c736e7a746a7370343669
  34327974706771783737716f6d6b647a766161d9387363703a69716f6f636d796169356c6a377a3267626d32697169666170706f75626b77357337327568726e
  6a746d616f74357335656f6971b26f70657261746f725f7468726573686f6c6402ad6c6561665f6f70657261746f72d9387363703a69716f6f636d796169356c
  6a377a3267626d32697169666170706f75626b77357337327568726e6a746d616f74357335656f6971b463757272656e745f6f70657261746f725f73657483b2
  6f70657261746f725f7468726573686f6c6402a96f70657261746f727392d9387363703a637173726e35673363677a746633656c6533633465716c736e7a746a
  737034366934327974706771783737716f6d6b647a766161d9387363703a69716f6f636d796169356c6a377a3267626d32697169666170706f75626b77357337
  327568726e6a746d616f74357335656f6971ad6c6561665f6f70657261746f72d9387363703a69716f6f636d796169356c6a377a3267626d3269716966617070
  6f75626b77357337327568726e6a746d616f74357335656f6971b1636f6e73657175656e63655f72756c657390d921616c6c6f775f6175746f6d617469635f61
  63636573735f7265766f636174696f6ec2
founding confirmations: 4832 bytes, SHA-256
  0xcaf3bfa897e5c61609970ff4ed1a4b68fc9ad9cfa041962903801b30bed899df
sibling leaf hash:
  0x583aebd711de898ae01d98571de3fcf1aa11987737bd53b0531e860f9b007887
inclusion root:
  0xe827e7bd93320c9910dc0242c810441f705c79a7e47d650306ee31f5ee4ac42e
checkpoint leaf (324 bytes):
  0000010f99ac4d656d6265724a6f696e6564d9387363703a637173726e35673363677a746633656c6533633465716c736e7a746a737034366934327974706771
  783737716f6d6b647a766161ce6553f1000291c44292d9387363703a637173726e35673363677a746633656c6533633465716c736e7a746a7370343669343279
  74706771783737716f6d6b647a766161a66d656d626572dc002041ccef3dcca8157a0a52cceacc9dccba43cca314cceacccbccb300ccd0ccebcc8a3d741824cc
  b432cc825accad38cce1c4200000000000000000000000000000000000000000000000000000000000000000a423637478c42000000000000000000000000000
  000000000000000000000000000000000000000000000000000000000000000000000201583aebd711de898ae01d98571de3fcf1aa11987737bd53b0531e860f
  9b007887
```

### Vector 123: a head re-attestation and a drop proof

(a) A head re-attestation (`05-contexts.md` §5.16.5, "Head re-attestation") of a host-change entry of Vector 101's context. The item is `0x02 ‖` the admin's host assignment at `assign_seq` 1, whose host key is the composite key whose 32-byte seed is the fixture "host key admin 2" and whose host wrapping key is the MLKEM1024-P384 key `DeriveKeyPair` gives for the fixture "host wrap key admin 2", at the admin's genesis key-state head, signed by the admin's `#active` key over the whole assignment-digest preimage under `SCP-ACTIVE-SIGNATURE-V1`. Its chain entry is at position 3, with `previous_hash` Vector 113's `entry_digest_2`, the fixture "founding entry digest 2". Each genesis operator's `#active` key signs the whole preimage of `reattest_digest` at its genesis key-state head under `SCP-ACTIVE-SIGNATURE-V1`, and the `head_reattestation` lists both, in ascending byte order of operators.

```
host_key_id, admin 2:
  0x7dd8089cd4d1ae1af65d013c08654db1bfb6c6bb10deb5cd4e663a7bb88c27ec
host_wrap_key_id, admin 2:
  0x991a7b8ddd3a7eea2d1927c5149cfd1d8e588d493e574f7b08c48a06a159c44d
assignment_digest:
  0x104dee4fced4081b1ec506aaa86273521464fb3f58dca69e9a6fcdf19031ce19
Composite signature, the admin operator's #active key, context SCP-ACTIVE-SIGNATURE-V1, over the assignment-digest preimage
(ML-DSA-87 rnd = SHA-256("SCP test vector rnd vector_123.assignment")):
  signature length: 4729 bytes
  P-384 part, DER (102 bytes):
    3064023009a2f1d99083f7774d21c102616bc247f9bdd7e892735fd28b8740de
    1422fa906a0a86720f2abc70852c2c904eda684402306b1bd42a5b1aba9f4e1b
    1682d11af37c711ddea558dc7efb0cb0e60a183e02273cbaa71bffa1bca23f7a
    c90a74053df3
  SHA-256 of the 4,732-byte signature field, fixture entry "vector_123.assignment":
    87f5c92958192c4325fe95c9bfbcf85851942caeca305f06b05d4fc76e50625c
host-change item: 4869 bytes, SHA-256
  0xc6006c8889adc8da1a3e8293b7b590d2cb051f1fcaedaa7d2928c65329f8f0ec
entry_digest_3:
  0x8680d5ca6a931db941b46d4f8456aa250d74c0aa7754ca8b82fdcb8a147c2356
reattest_digest, member:
  0xc83e79ea07621f19365583da9642de6675da042ef31437732f65f2291814ed2a
Composite signature, the member operator's #active key, context SCP-ACTIVE-SIGNATURE-V1, over the reattest-digest preimage
(ML-DSA-87 rnd = SHA-256("SCP test vector rnd vector_123.reattest_member")):
  signature length: 4730 bytes
  P-384 part, DER (103 bytes):
    3065023100b96842f0a8aeed1c7bdf6aa206177e4839edcce72bf17b6232c99b
    24fec71f6dd56b60e557791872c00193a0fb27209b0230574eb4b2989363386e
    ba558a140ac7f4eb7bec7a39d670333a9ddb3e8387aa9df9a40305221d4997a9
    821aaece008a03
  SHA-256 of the 4,732-byte signature field, fixture entry "vector_123.reattest_member":
    9dc784999f9805286bc54756ae38767a04dc739fc0d5b1b7d5fe227c286e9c68
reattest_digest, admin:
  0xb95775efea5d39a5ab0c38e077f8ad7ff2f5a7e89d9e6da84092aa7c0e99cced
Composite signature, the admin operator's #active key, context SCP-ACTIVE-SIGNATURE-V1, over the reattest-digest preimage
(ML-DSA-87 rnd = SHA-256("SCP test vector rnd vector_123.reattest_admin")):
  signature length: 4730 bytes
  P-384 part, DER (103 bytes):
    30650231008ea0fdf10a3d89df30eaadafc2ec94ee4c2e0bd044ef592a3782b4
    f33520fcf5b6f1160cbe27c67053bd79c069314f4a023064ba2543a86cc41554
    e4fe82ee8f3208ea0ba47c49f0aadd198ac77760658f635cdd3fb817397ce453
    e04c1fa1f36f28
  SHA-256 of the 4,732-byte signature field, fixture entry "vector_123.reattest_admin":
    276ca08a4536cc78cbe37c8bb3e587f28e40afc1b799e2ad0338a203e43d7d58
head_reattestation: 9636 bytes, SHA-256
  0x8192cf6348726a1c013e53c22baba38045179eeebb30f0fe4cf464fe1dc5fa81
```

(b) A drop proof (`09-security-model.md` §9.9.3, tag 0x02). `r` is Vector 117's receipt at position 10 of Vector 115's application message, which both operators signed; `s` is that submission. `e` is a chain entry at position 10 with `item_hash` the fixture "drop item" and `previous_hash` the fixture "drop previous entry", signed by both operators under Vector 111's host keys at their genesis key-state heads, over the whole record-signature preimage under `SCP-HOST-SIGNATURE-V1`. The tail is `BE32(2)` and Vector 111's two host assignments.

```
entry_digest of e:
  0xa08840f5b6585208b265665385e0c29db608960bab3788b6465e74846372e843
Composite signature, the member operator's host key, context SCP-HOST-SIGNATURE-V1, over the record-signature preimage over e's entry_digest
(ML-DSA-87 rnd = SHA-256("SCP test vector rnd vector_123.drop_entry_member")):
  signature length: 4730 bytes
  P-384 part, DER (103 bytes):
    3065023100d55bc03cf9f102ea0e99087768137f830434358c55efa40867e0fc
    7d4cbf3516910a1bbb65c2f928bfcf33ba4817494202306026eaffc7b5a7791c
    99dc31b6ed2f9f8f1f20457d8858cdb2a7a3d9b76b0eeb33b5bc77c834affc89
    7ac6d3f2794534
  SHA-256 of the 4,732-byte signature field, fixture entry "vector_123.drop_entry_member":
    bd2c0c61ef9fdb48740019f8769d3fa954c244532b25a7344817d30db3024654
Composite signature, the admin operator's host key, context SCP-HOST-SIGNATURE-V1, over the record-signature preimage over e's entry_digest
(ML-DSA-87 rnd = SHA-256("SCP test vector rnd vector_123.drop_entry_admin")):
  signature length: 4729 bytes
  P-384 part, DER (102 bytes):
    30640230618b100a9a0d0767f118e6db1ad481a9665898002bf1616bb7dddd29
    b7600fb85ce83579bb8f6fcd10f42f7b84aadb510230768820ea7fb8aaccd221
    b73f0fa2554e238784428cf8a0ef7bc4af5a348402ae74acc869336423ac88b3
    13903639d724
  SHA-256 of the 4,732-byte signature field, fixture entry "vector_123.drop_entry_admin":
    461fce74f7dada6af97928f70c9fa484fbd6e577f9241411dbb11572d3b497b3
e: 9764 bytes, SHA-256
  0x0f40cee3609bf346e006e23fd3702d5e925c4e24d676567e1aeacfd778ca9f2e
evidence (tag 0x02): 29550 bytes, SHA-256
  0xbc615e2d96e321537e4cfb2e70f7293ad11781671ff0fe0a7cd326c0ebe09a1f
evidence_core: the first 19810 bytes
evidence_hash:
  0x0394ebde811936134d1cc7aac6226af8a7d0c7efba70aee9d7db5001375d629e
```

The proof names both operators.

### Vector 150: a join bundle's `contested_branches`

The `contested_branches` field of an `InvitationBundle` (`05-contexts.md` §5.12.3.1, "Contested branches") for one Contested position: Vector 80's, whose identifier is Vector 80's `identifier_text` and whose two branches are one frame each, Vector 80's `frame_rollover` and `frame_recovery`, both at sequence 1 after the fork point at Vector 41's inception. The branches are in ascending byte order of their head digests, so the rollover branch comes first. Each frame ends in hedged signatures, so the vector prints the field's head up to the first frame and its length. A bundle with no Contested position carries the field empty.

```
identifier:
  scp:pxcxtrqgnhbftmrqj36i4xwoapds675dhwapyicy3f5lg3cy45ga
branch 0 head (rollover):
  eae9e2e1d34874e33c6000f1e36da4f6b2e5c713ace80ccba6dcd58877ba217e
branch 1 head (recovery):
  eb324b7915e2378f5e501a4dd6fa9656ed08b8cc8fdbc05c7ec6edb6431236e6
contested_branches: 52,919 bytes
head, BE32(56) ‖ identifier ‖ BE32(2) ‖ BE32(1) ‖ BE32(len(branch 0's frame)):
  000000387363703a70786378747271676e686266746d72716a3336693478776f
  617064733637356468776170796963793366356c673363793435676100000002
  00000001000052f3
then branch 0's frame, BE32(1) ‖ BE32(len(branch 1's frame)), and branch 1's frame
```

### Vector 140: a context misconduct attestation

A context misconduct attestation (`07-trust-validation-and-capabilities.md` §7.4.2) over Vector 109's equivocation in Vector 101's context. The issuer is the member operator, at its genesis key-state head, signing the whole preimage with its `#active` key, the §25.2 secondary composite key, under `SCP-ACTIVE-SIGNATURE-V1`; the subject's operator is the admin operator, whom Vector 109's proof names; `claim` is Vector 109's `evidence_hash`; `issued_at` is 1700086400.

```
preimage (194 bytes):
  5343502d434f4e544558542d4d4953434f4e445543542d56313a142516f4db11b332ec8b26c5c241726e66993f9e473589bcd0bfff073143cd407baa60666438
  799244bdc285f830059f419b35a0918eb77771e493217b2fbc08b846d8f0ac7611fa67bd69717e95e5e944e9096d11f18a693001ea6f1d198ce9441ce1330047
  569fe7460b348820a07bdd40aadd97f543c5a99b00e9f65d2391f6e8d95621ec7a565837ad4b4e32b9a4800cdc957386e03e971b264823cf61b6000000006555
  4280
misconduct_digest:
  0x332d0c1fb4f0675b49626cc9a91c4cd787f7aaf7233c7c5d047a51f63fd9c6b6
Composite signature, the member operator's #active key (§25.2 secondary), context SCP-ACTIVE-SIGNATURE-V1, over the preimage above
(ML-DSA-87 rnd = SHA-256("SCP test vector rnd vector_140.attestation")):
  signature length: 4730 bytes
  P-384 part, DER (103 bytes):
    3065023100abfae88212a2a7bf1d7d94f4312fb10a728f3e78b81f7aaf56daf9
    1a270d60dba3ad7cd43649b144bfbb520b2f49ca0c02307ce8be4d7a671a7c3a
    6958ef19d32619131ffed4d92d7773e77e027d78819e302aca9fb6064de7b558
    7ecee4341cf4b3
  SHA-256 of the 4,732-byte signature field, fixture entry "vector_140.attestation":
    3dae0b31e5b18189997ea3de9b601832bf6a7f5bf6505e8b3d05c68e8891ed58
attestation: 4900 bytes, SHA-256
  0x02282893029e2a6aacf3ccc721ccc83657e917801fc86cc6713b3a580092f50b
```

## 25.38 Submissions, Record Signatures, Answers and Address Records (`05-contexts.md` §5.16.5, §5.16.7)

Every identifier is a fixture identifier (§25.1), named by its label, and every other 32-byte input named "fixture" is SHA-256 of `"SCP test vector "` followed by the label in quotes, as in §25.37.

### Vector 115: submissions in Vector 101's context

Submissions to Vector 101's context, whose `genesis_hash` the generator takes from Vector 101's genesis record. Each names `head_position` 2 and, as `head_entry_digest`, the fixture "submission head entry".

The application message is kind 0x02, class 0, from the member operator's leaf 1 at `sender_seq` 0, with an empty `side`, so `side_hash` is SHA-256 of no bytes. Its `mls` is an RFC 9420 `PrivateMessage` (version 1, wire format 2) in Vector 112's group, epoch 1, `content_type` application (1), whose `authenticated_data` is `ad` alone (99 bytes, under the two-byte size 0x4063). Its two encrypted fields are fixed bytes, as in Vector 112: `encrypted_sender_data` is the fixture "submission encrypted sender data" and the content ciphertext is SHA-256(`SCP test vector submission ciphertext`) twice. `submission_hash` is SHA-256 of the submission bytes.

The resubmission is kind 0x05 (`05-contexts.md` §5.16.5): the admin operator's leaf 0 resubmits the application message, with `class` and `sender_seq` 0, an empty `mls`, and the application message's submission bytes whole as its `side`. A refusal of it names its own `submission_hash`; a receipt names the inner one, the application message's `submission_hash`.

The Commit is kind 0x01, class 3, `sender_seq` 1. Its `side` carries the 23-byte ASCII `welcome` `SCP test vector welcome`, an empty `reseat_request`, an empty `rejoin_proofs` and an empty `signatures`, because its block names no digest.

```
genesis_hash:
  0xb846d8f0ac7611fa67bd69717e95e5e944e9096d11f18a693001ea6f1d198ce9
head_entry_digest:
  0x63f17911181dfb60f9dc80475018164d8645729d67e26c3dac98251d4283f535
application message ad (99 bytes):
  5343502d5355424d49542d41442d56313a0200000000000000000263f17911181dfb60f9dc80475018164d8645729d67e26c3dac98251d4283f5350000000000
  000000e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
application message mls (246 bytes):
  0001000220de694bac97e7eaf5d4959e477a17149cda6b5e78e3197171a53a163d45d7bbd100000000000000010140635343502d5355424d49542d41442d5631
  3a0200000000000000000263f17911181dfb60f9dc80475018164d8645729d67e26c3dac98251d4283f5350000000000000000e3b0c44298fc1c149afbf4c899
  6fb92427ae41e4649b934ca495991b7852b855208fc5dbcb5c0697551aea259361686cf8d73de06a699e848d3aa1cd662b77a1ae404059a925b71b227d22142c
  fad486b68adbed5c2e628c345ef33f34c8b211ce268359a925b71b227d22142cfad486b68adbed5c2e628c345ef33f34c8b211ce2683
application message submission (333 bytes):
  010200b846d8f0ac7611fa67bd69717e95e5e944e9096d11f18a693001ea6f1d198ce9142516f4db11b332ec8b26c5c241726e66993f9e473589bcd0bfff0731
  43cd4000000001000000000000000000000000000000f60001000220de694bac97e7eaf5d4959e477a17149cda6b5e78e3197171a53a163d45d7bbd100000000
  000000010140635343502d5355424d49542d41442d56313a0200000000000000000263f17911181dfb60f9dc80475018164d8645729d67e26c3dac98251d4283
  f5350000000000000000e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855208fc5dbcb5c0697551aea259361686cf8d73de06a69
  9e848d3aa1cd662b77a1ae404059a925b71b227d22142cfad486b68adbed5c2e628c345ef33f34c8b211ce268359a925b71b227d22142cfad486b68adbed5c2e
  628c345ef33f34c8b211ce2683
application message submission_hash:
  0x43138a7e02396827218abf8acc7f4f5b87300724a062effcee13309d6e34b7a3
resubmission (420 bytes):
  010500b846d8f0ac7611fa67bd69717e95e5e944e9096d11f18a693001ea6f1d198ce9441ce1330047569fe7460b348820a07bdd40aadd97f543c5a99b00e9f6
  5d23910000000000000000000000000000014d010200b846d8f0ac7611fa67bd69717e95e5e944e9096d11f18a693001ea6f1d198ce9142516f4db11b332ec8b
  26c5c241726e66993f9e473589bcd0bfff073143cd4000000001000000000000000000000000000000f60001000220de694bac97e7eaf5d4959e477a17149cda
  6b5e78e3197171a53a163d45d7bbd100000000000000010140635343502d5355424d49542d41442d56313a0200000000000000000263f17911181dfb60f9dc80
  475018164d8645729d67e26c3dac98251d4283f5350000000000000000e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855208fc5
  dbcb5c0697551aea259361686cf8d73de06a699e848d3aa1cd662b77a1ae404059a925b71b227d22142cfad486b68adbed5c2e628c345ef33f34c8b211ce2683
  59a925b71b227d22142cfad486b68adbed5c2e628c345ef33f34c8b211ce268300000000
resubmission submission_hash, which a refusal names:
  0xca7422ddf060d475b964e9d3113516dc90616560a09cce79f3775c66c2e5c67f
inner submission_hash, which a receipt names:
  0x43138a7e02396827218abf8acc7f4f5b87300724a062effcee13309d6e34b7a3
Commit side (39 bytes):
  00000017534350207465737420766563746f722077656c636f6d65000000000000000000000000
Commit side_hash:
  0x8ec4f66611246034a3e15317c3ad2aadd37f23a03f66bfe68f290e4b33230c5f
Commit ad (99 bytes):
  5343502d5355424d49542d41442d56313a0103000000000000000263f17911181dfb60f9dc80475018164d8645729d67e26c3dac98251d4283f5350000000000
  0000018ec4f66611246034a3e15317c3ad2aadd37f23a03f66bfe68f290e4b33230c5f
```

### Vector 116: a subscriber envelope

A subscriber submission (`05-contexts.md` §5.16.5) to Vector 101's context: kind 0x02, class 0, `leaf_index` 0, `sender_seq` 0, an empty `side`, and a subscriber envelope as its `mls`. The subscriber's identifier is SHA-256(`SCP test vector identifier subscriber`), its `key_state_head` the fixture "subscriber key state head", and its `#active` key §25.2's tertiary composite key, which signs the whole preimage of `subscriber_digest` under `SCP-ACTIVE-SIGNATURE-V1`. The envelope is `ad ‖ key_state_head ‖` the 4,732-byte signature field `‖ BE32(len(payload)) ‖ payload`. `ad` names `head_position` 2 and Vector 115's `head_entry_digest`. The payload is the 34-byte ASCII `SCP test vector subscriber payload`.

```
subscriber:
  0xd89962024d727b23e778fec4c92de1bb62ec37ce42fe270f268620446cd7dc8f
key_state_head:
  0xdf196cccc5ddebee9c43ddabbfb7a385147e526cec39f8c256c61fc51a2ad838
ad (99 bytes):
  5343502d5355424d49542d41442d56313a0200000000000000000263f17911181dfb60f9dc80475018164d8645729d67e26c3dac98251d4283f5350000000000
  000000e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
subscriber preimage (252 bytes):
  5343502d535542534352494245522d5355424d49542d56313ab846d8f0ac7611fa67bd69717e95e5e944e9096d11f18a693001ea6f1d198ce9d89962024d727b
  23e778fec4c92de1bb62ec37ce42fe270f268620446cd7dc8fdf196cccc5ddebee9c43ddabbfb7a385147e526cec39f8c256c61fc51a2ad8385343502d535542
  4d49542d41442d56313a0200000000000000000263f17911181dfb60f9dc80475018164d8645729d67e26c3dac98251d4283f5350000000000000000e3b0c442
  98fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855196080e1cd9d3b1f82d7978bb8129bf92121a2587ae87b57422880b8eaeac84b
subscriber_digest:
  0xce542fe1a3639d07990e7aa17a77b3c36f4f580cf6dbfa452dc9a8916ba70cdb
Composite signature, the subscriber's #active key (§25.2 tertiary), context SCP-ACTIVE-SIGNATURE-V1, over the preimage above
(ML-DSA-87 rnd = SHA-256("SCP test vector rnd vector_116.subscriber")):
  signature length: 4729 bytes
  P-384 part, DER (102 bytes):
    3064023010bb32cf8d786bd8a591683a2bbdaa6f224d7021b3bb88dda85652bf
    1760c881dcdf7858ca2ebdb34e3221812289d32302304415de24d185bcff9ef0
    5a974e44e89159170433751b1df3ca9268bf661a55ee08c13001551c4c81c8d6
    94cbeabcb6ff
  SHA-256 of the 4,732-byte signature field, fixture entry "vector_116.subscriber":
    0025b2f304cee5b6cb3ea534800c014b53a4cbcc3e4c6ae8910c9094828bfe6e
envelope: 4901 bytes, SHA-256
  0xcc6f19c7fc1b75f9235ad5d3d7fa78d96c4cbee7719f1acf231d0beff2a889d2
submission_hash:
  0x1a1d1489b28d48ecaca74834a08ca8672a65f8f3210637e6216fbb4fd4e81d22
```

### Vector 117: receipts and refusals of Vector 115's submissions

Answers in Vector 101's context (`05-contexts.md` §5.16.5 "Receipt and refusal"), each as the body of its context-link frame (§5.16.7: 0x02 for a receipt, 0x03 for a refusal), which carries no `genesis_hash`. Each answer carries a `record_sig` of both genesis operators, in ascending byte order of operators, each under its Vector 111 host key, which Vector 111's assignment names by `host_key_id`, at the `key_state_head` that assignment names, over the whole record-signature preimage of the answer's digest under `SCP-HOST-SIGNATURE-V1`. Each body prints as its length and SHA-256. Each refusal binds `head_position` 9 and, as `head_entry_digest`, the fixture "answer head entry".

- The application message's receipt names position 10 and its `submission_hash`.
- Its reason-11 refusal carries an empty `detail`; its reason-8 refusal carries `detail` = `BE64(2)`, a `request_seq` of 2.
- The resubmission's receipt names position 11 and the inner `submission_hash`, the application message's; its reason-11 refusal names the resubmission's own `submission_hash`.

```
signing key_state_head, member:
  0x7baa60666438799244bdc285f830059f419b35a0918eb77771e493217b2fbc08
signing key_state_head, admin:
  0x9ab5bf02a10a4454e75b4ae46e36190d456fb0e4bd3bb550d50418c4012d6db1
head_entry_digest:
  0xc99f6b44470deb3628c2337c24619bb19667031e1d57bb6a22132793a1f98469
message receipt receipt_digest:
  0xe25675fdde9538a0e9b1fcc429bdd0ba9614d318d8c6efdd97c4c48661f471d8
Composite signature, the member operator's host key, context SCP-HOST-SIGNATURE-V1, over the record-signature preimage over the receipt_digest
(ML-DSA-87 rnd = SHA-256("SCP test vector rnd vector_117.message_receipt_member")):
  signature length: 4730 bytes
  P-384 part, DER (103 bytes):
    306502310094fcdd5911ba40b61d36bf8dc3b054f8a90535334b68032448e4a2
    7dabd79c8572d2b614da365d58a9c410a8f9b65dae02305d72b656328679c21d
    f0f968f1b7566ea9058b6d614e810893443e393e4024c846b26c80744db5e4c2
    6b52738c7a40ba
  SHA-256 of the 4,732-byte signature field, fixture entry "vector_117.message_receipt_member":
    b70fa0250e3c383b41dec147a950f3e71e19e297ffdb6ee505b0041b34092797
Composite signature, the admin operator's host key, context SCP-HOST-SIGNATURE-V1, over the record-signature preimage over the receipt_digest
(ML-DSA-87 rnd = SHA-256("SCP test vector rnd vector_117.message_receipt_admin")):
  signature length: 4730 bytes
  P-384 part, DER (103 bytes):
    3065023100bb546821cf56ec00767c084a34b467270887eec88a2b001c21e2c0
    089e68d7a0363e08bca1324bcdb7e963c4d85ce535023074c941911a28a692d9
    ebb9cc2c692bf4572574678066eb370748e356febc7e2734478be9e0caf81b55
    bc428bedc475c7
  SHA-256 of the 4,732-byte signature field, fixture entry "vector_117.message_receipt_admin":
    52b7616db5392bd93aebf616fa6918e374d1df0f016e850a9d8c96c2aa764aec
message receipt body: 9700 bytes, SHA-256
  0x2dceadf0c17296f5629436ea5097664a139a1c50431c900d3f6cc830170c9ea9
message reason-11 refusal refusal_digest:
  0x9d440ca61c2b7ad3df28de46ef93dbbd467eaaf7be30daa53ebb75872f45a7a1
Composite signature, the member operator's host key, context SCP-HOST-SIGNATURE-V1, over the record-signature preimage over the refusal_digest
(ML-DSA-87 rnd = SHA-256("SCP test vector rnd vector_117.message_refusal_11_member")):
  signature length: 4729 bytes
  P-384 part, DER (102 bytes):
    306402300c2c32c75719da93604e3397e0410562e45714206be3507bf95f2ec8
    a8475ef4585b2054a0c2728f21a8a7263ae4488e02302c19f069390e63215458
    144468c0d329852a380c21c8a63bd0aff5fab8ca6be158a60bc0c9e173fc038d
    03e16fd876f5
  SHA-256 of the 4,732-byte signature field, fixture entry "vector_117.message_refusal_11_member":
    f9ef794363a2597938f13b39f65bdad3b06f6a6c4cde27efe33fc48d91934ea7
Composite signature, the admin operator's host key, context SCP-HOST-SIGNATURE-V1, over the record-signature preimage over the refusal_digest
(ML-DSA-87 rnd = SHA-256("SCP test vector rnd vector_117.message_refusal_11_admin")):
  signature length: 4729 bytes
  P-384 part, DER (102 bytes):
    306402306b9d8decc7833419a0b8f306c54c7054b6242bce7769d299ea2fc288
    060986cee10f8b2110856e2f473ec1e3b158e2db02302045e0ad0b99e1f5f14f
    552af628cdeefe64e393921cf3589905b8696922d4df5cd8da83dd1ca9c8fb47
    5e82a7173596
  SHA-256 of the 4,732-byte signature field, fixture entry "vector_117.message_refusal_11_admin":
    b01cd904225f9f5813ba759713f1d949f7ba4c56b1e055032151c04106c2c1e0
message reason-11 refusal body: 9738 bytes, SHA-256
  0xcda9cf31543e7c07ee9479125a490c432e1aa52f0d2aca53d211e953e2ca8a70
message reason-8 refusal refusal_digest:
  0xdc8c84d03f4d64e393616d4136cf825492a255e790dc05c436839e3c120ed4b9
Composite signature, the member operator's host key, context SCP-HOST-SIGNATURE-V1, over the record-signature preimage over the refusal_digest
(ML-DSA-87 rnd = SHA-256("SCP test vector rnd vector_117.message_refusal_8_member")):
  signature length: 4730 bytes
  P-384 part, DER (103 bytes):
    30650231009fc4165de71ea0cb555eb84f4c3f4632e573b3d8e2dd374e1ea462
    9e75e161ddf4f74f8f6810ae92d63dcb42a96fc696023062cab46c0659c717eb
    62fd4b706b8613a5d659d3338d7197026646bd4e00d56a5ec618a2f645229277
    4cf19369a66488
  SHA-256 of the 4,732-byte signature field, fixture entry "vector_117.message_refusal_8_member":
    d0ae834365f39997b3ce6eda370a8eeddcb2a3833bae02fbba617fb9a7e75863
Composite signature, the admin operator's host key, context SCP-HOST-SIGNATURE-V1, over the record-signature preimage over the refusal_digest
(ML-DSA-87 rnd = SHA-256("SCP test vector rnd vector_117.message_refusal_8_admin")):
  signature length: 4729 bytes
  P-384 part, DER (102 bytes):
    306402302d08ca3c1a76232ae6800f6217a870e02508ab3c1ecf708aaadef99e
    6c151b174d8f21145b04c1bbc2c5ca20d92a867f02306fdac49b0856064506f4
    8a6e51eb251d25ddbe9d37c8cbf1f560e8268609c321a6f5d045a6c837397911
    280b9f30da62
  SHA-256 of the 4,732-byte signature field, fixture entry "vector_117.message_refusal_8_admin":
    b8886bb933bbfb1da1eba676e07ef4d306b34f93b9562ee38b2c853d249a01c2
message reason-8 refusal body: 9746 bytes, SHA-256
  0x3a7ffb8f2c10c1e87a7c7bedfa7c0d40c0863492fc6f3cd5ab74ba63d8a9ba9b
resubmission receipt receipt_digest:
  0x0444b8a3b46c5df1d288a4353354314077fc2ec6156552e5a40034592481fd42
Composite signature, the member operator's host key, context SCP-HOST-SIGNATURE-V1, over the record-signature preimage over the receipt_digest
(ML-DSA-87 rnd = SHA-256("SCP test vector rnd vector_117.resubmission_receipt_member")):
  signature length: 4730 bytes
  P-384 part, DER (103 bytes):
    30650231009f542889ea1d418cce0a8cc2d61e42746ba4f9486e920c6783629e
    a164216757c71419e9fd3a49a15b8625ea8cdc73e102307d0823598c8de2c756
    e2618022c5f96631579c26033f55471e6b57c8734c46318df9db3434ddd047d0
    e67048be295afa
  SHA-256 of the 4,732-byte signature field, fixture entry "vector_117.resubmission_receipt_member":
    7a016166271c371f6990c8c6695dcfa55da6ab36f20cefa0dd1e5242075ba15d
Composite signature, the admin operator's host key, context SCP-HOST-SIGNATURE-V1, over the record-signature preimage over the receipt_digest
(ML-DSA-87 rnd = SHA-256("SCP test vector rnd vector_117.resubmission_receipt_admin")):
  signature length: 4730 bytes
  P-384 part, DER (103 bytes):
    3065023100c79a666d9a56c583931781df3c16208e41cb84c1061b60e769060f
    2cb6cf5bae40ff4c4dc2e3555a1b27b71de4763749023033be6f6180f6d945c5
    2ee52c13ac18f87bf0dc7ff82f230fafe52c7e8c8a712116e68b68acfd437ae3
    a8bca01fe06cb2
  SHA-256 of the 4,732-byte signature field, fixture entry "vector_117.resubmission_receipt_admin":
    ca931eec10c8467e96a93f9e2eb5ca20b56017401c873a17a56f3105c919d2a4
resubmission receipt body: 9700 bytes, SHA-256
  0xf55c237848948d8b2368315b46d48bde6d551b997f2a2e6051794f3e75a323e1
resubmission refusal refusal_digest:
  0xc6f693bb4f67a74cefba963a3990b91506ea6d65ef7eeb8d67a1f2b24de9bd15
Composite signature, the member operator's host key, context SCP-HOST-SIGNATURE-V1, over the record-signature preimage over the refusal_digest
(ML-DSA-87 rnd = SHA-256("SCP test vector rnd vector_117.resubmission_refusal_member")):
  signature length: 4730 bytes
  P-384 part, DER (103 bytes):
    3065023100b76826a5770690c8aec1d8a4fa128b62678d11d15642c8b6352407
    dae9086c7b6ff16cfb36892f03c051663468e6976902302249ec36c565557ba4
    3cd83ca16eb03d6783a608e7cfb791692d252967816f537773a8c6919b0d4567
    fc401b4fede7cf
  SHA-256 of the 4,732-byte signature field, fixture entry "vector_117.resubmission_refusal_member":
    a9f2aec5a3a3083b5bccca9e8d1016781ee80f5eafb9553fbccf298da71d0a9a
Composite signature, the admin operator's host key, context SCP-HOST-SIGNATURE-V1, over the record-signature preimage over the refusal_digest
(ML-DSA-87 rnd = SHA-256("SCP test vector rnd vector_117.resubmission_refusal_admin")):
  signature length: 4730 bytes
  P-384 part, DER (103 bytes):
    3065023100e7ce4c412271ceaf41a16924233fe4a7b34008af36c72093613836
    9d1a7b45be863f045a00a52f6c44a771454d7753c3023069b308e06e0a3f6be9
    9379abb5e8f965b42c5a972fefd14fdf9927392463dbd69b5c0164156c473f8f
    04bd4dabfb942b
  SHA-256 of the 4,732-byte signature field, fixture entry "vector_117.resubmission_refusal_admin":
    cb3e8a202eda460e5335f514212cb92f1afc4b21f70800a6e8ea5f3fbe375803
resubmission refusal body: 9738 bytes, SHA-256
  0xf3c53858dec1dce7c4bd61eacee29ce738f3fe5cffa313efa3cc23215a72b92a
```

### Vector 118: address records under Vector 111's assignments

Two address records of Vector 101's context (`05-contexts.md` §5.16.5 "Address record") at `sequence` 1, each carrying Vector 111's two assignments in ascending byte order of operators and a `record_sig` of each operator as in Vector 117. Each record is `genesis_hash ‖ BE64(sequence) ‖ BE16(suite) ‖ BE32(2) ‖` the assignments `‖ host_wrap_key ‖ BE32(len(route_field)) ‖ route_field ‖ BE32(2) ‖` the record signatures, with `suite` 0xF014 and `host_wrap_key` the admin operator's 1,665-byte host wrapping key, which its assignment names; `address_digest` covers the same fields under `"SCP-CONTEXT-ADDRESS-V5:"`. `route_field` is a `NodeAddress` in its `09-security-model.md` §9.5.2 encoding. The direct record's address has `url` `wss://node.example.com/scp/v1` and no `bridge`, so its `bridge` body is `SHA-256(0x00)`. The bridged record's address has Vector 70c's bridge URL `wss://bridge.example.com/scp/v1` and a `bridge` of Vector 70c's `bridge_target` and, as `wrapping_key`, the 1,665-byte MLKEM1024-P384 public key whose 32-byte seed is the fixture "address wrapping key".

```
bridge_target:
  0x12de2f623eb40ac3fd26c36710f3c8ba5d46229168d408749004bdba50dadc2a
wrapping_key seed (fixture "address wrapping key"):
  0x7dd8dd9fe7afbbb8c401514a732f18e4f87d1abed75b3784904cc71fbed5f889
wrapping_key: 1665 bytes, SHA-256
  0x1d5905e6b7151f0512807e6a6953ea76c6997d470eadd0db2e6b435c7ddc38ee
direct route_field (69 bytes):
  0000001d7773733a2f2f6e6f64652e6578616d706c652e636f6d2f7363702f7631000000206e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a3
  0617afa01d
direct address_digest:
  0x863dc3ac86088e509c477d93e49c57392644f1b24f47beb4aaaee965adeb8e3f
Composite signature, the member operator's host key, context SCP-HOST-SIGNATURE-V1, over the record-signature preimage over the direct address_digest
(ML-DSA-87 rnd = SHA-256("SCP test vector rnd vector_118.direct_member")):
  signature length: 4729 bytes
  P-384 part, DER (102 bytes):
    306402303147cea627db64a5bceff2c26b8bb83c8602788ec8d670a524911253
    a3a74c90d2e5339343687f2a32415c4c6751b97a023023bcbeec58c37b548f2c
    01d7119a26759d4f324ffed86bab1f156e675e1546f6cffea1297b9e6092840f
    abd5023b8693
  SHA-256 of the 4,732-byte signature field, fixture entry "vector_118.direct_member":
    781491f709412f868a9818abb58f8f3e86830f1dab8df5344a3d9ad33e7b3e19
Composite signature, the admin operator's host key, context SCP-HOST-SIGNATURE-V1, over the record-signature preimage over the direct address_digest
(ML-DSA-87 rnd = SHA-256("SCP test vector rnd vector_118.direct_admin")):
  signature length: 4729 bytes
  P-384 part, DER (102 bytes):
    306402303f61ce66fab8dd7e29d520b8f22dd5ba7b921ed6203259c26122c400
    656c21659891aab57c663ce7414d058b590cbf5a02303066e63d85a1233973cd
    e7560775756d8cdc88d858e6ec824a87b3e5dba94106be78455582fb4c666c5c
    778aa7f813cd
  SHA-256 of the 4,732-byte signature field, fixture entry "vector_118.direct_admin":
    26d6b0643cc0948ccb028304620fd31eee2ebe534682147beda953d6314ab186
direct address_record: 21180 bytes, SHA-256
  0x15d1bf478e4de7993a1ff7b38d24e188ea5a7107f385d401797709a42cbfaf53
bridged route_field (1736 bytes), up to its wrapping_key:
  0000001f7773733a2f2f6272696467652e6578616d706c652e636f6d2f7363702f7631000006a112de2f623eb40ac3fd26c36710f3c8ba5d46229168d4087490
  04bdba50dadc2a
bridged route_field SHA-256:
  0xa620a84170bc4d55508bc1c6a3b9c451b6cc5d8b6fca39ccf9eee72fcc97de03
bridged address_digest:
  0x09063037fa01127328e28266ef10487fcae3d2edc14c16ed23da9a142a9ca8de
Composite signature, the member operator's host key, context SCP-HOST-SIGNATURE-V1, over the record-signature preimage over the bridged address_digest
(ML-DSA-87 rnd = SHA-256("SCP test vector rnd vector_118.bridged_member")):
  signature length: 4729 bytes
  P-384 part, DER (102 bytes):
    306402307a8fdc23b0df093c34b6b475293567af2720b6e70fb5783ba9c4ef0e
    09230a835fd82c5caefd358494eb7401d7dab8690230617a1fafb116058e4b4d
    f10cb58596cccc518812691a1dc9b55c636a3e20b334403d383a34b621ecfcf4
    85cd1ba91856
  SHA-256 of the 4,732-byte signature field, fixture entry "vector_118.bridged_member":
    bbbced55a1526e32968400f5f3ba58bd871b3653e87f71dc4358033fb2951280
Composite signature, the admin operator's host key, context SCP-HOST-SIGNATURE-V1, over the record-signature preimage over the bridged address_digest
(ML-DSA-87 rnd = SHA-256("SCP test vector rnd vector_118.bridged_admin")):
  signature length: 4730 bytes
  P-384 part, DER (103 bytes):
    3065023100a17437f77001dd4697cb46504ffb3d6219bd6e950f7d2aa302c7a5
    66b286173f0b33dc451cab789289484aea71763f8f02305b20ad38f132bd3dc3
    97d760e7e77f3f97ff99ab2a8d911f5a3b0388a36b41cf31249c2007fc9ddd66
    33a0773b2ca25c
  SHA-256 of the 4,732-byte signature field, fixture entry "vector_118.bridged_admin":
    f23bbfb1cd24b9e38e5338a123f5197b5fed1cec2fd675b2431f9e474aa3b765
bridged address_record: 22847 bytes, SHA-256
  0x457af1d0bd6a7fb8e028f820f8f5c901e24529e36555e07f89ff7a2aa1d97eb4
```

## 25.40 Headless Copyable Next-Set Backups (`09-security-model.md` §9.7.4.1 item 4)

Each vector backs up a next-set key's 32-byte seed (§9.5 "Keys from seeds"), here the bytes of §25.2's tertiary scalar read as a seed. The key is the SLH-DSA-SHA2-192s key that seed derives, and the commitment below is `SHA-256("SCP-PREROTATION-COMMITMENT-V1:" ‖ public_key)` over its 48-byte public key (§9.7.4.2 definitions). Each fixture named here is SHA-256 of `"SCP test vector "` followed by the label in quotes, as in §25.38. A `restore` of each artifact against the commitment below returns a handle whose key reveals the public key below.

```
seed:
  0x55118deda48fbb900efe9692e644dc5971211c8d3dfcc50f117d842c6056be4f
public_key (48 bytes, SLH-DSA-SHA2-192s):
  0x01b9ae32d110f9b225e279c895731e1d60a9b70629df8e359dff196dcd3354142dc2a6b3d9b4a081ab02f4e010b45d06
commitment:
  0x3a3831a8c7f1b8438da26d88b4d9f799963cf9f9b26c36e72c60389e56755463
```

### Vector 141: an encrypted offline backup

The salt is the first 16 bytes of the fixture "next-set backup salt" and the nonce the first 12 bytes of the fixture "next-set backup nonce". The passphrase is "café", given once in NFC (U+00E9) and once in NFD (U+0065 U+0301); both forms normalize under NFKD to one byte string, so they derive one key and seal one backup. The key is Argon2id over those bytes and the salt, with 65,536 KiB of memory, 3 iterations, parallelism 1, version 0x13 and a 32-byte output (`17-persistence-and-storage.md` §17.8). The associated data is `"SCP-NEXT-SET-BACKUP-V1:"`, the byte 0x01, then the commitment. The backup is the version byte 0x01, the salt, the nonce, the AES-256-GCM ciphertext of the scalar and the 16-byte tag, 77 bytes; under any other commitment its tag does not verify. The generated passphrase is the 12-word BIP39 English mnemonic of the first 16 bytes of the fixture "generated passphrase", the entropy a seal with `PassphraseSource::Generate` draws from the CSPRNG.

```
salt:
  0x609e8876ba510e8285941f8b2e3647d8
nonce:
  0x7848cb9d4baa274d99f6b234
passphrase_nfc_utf8:
  0x636166c3a9
passphrase_nfd_utf8:
  0x63616665cc81
passphrase_nfkd_utf8 (both forms):
  0x63616665cc81
associated_data (56 bytes):
  0x5343502d4e4558542d5345542d4241434b55502d56313a01
  3a3831a8c7f1b8438da26d88b4d9f799963cf9f9b26c36e72c60389e56755463
key:
  0x34d1807cbc07fe92f742f3fc6cfc2600a197ff7a279678a53ad3f23c7ded788c
backup (77 bytes):
  0x01609e8876ba510e8285941f8b2e3647d87848cb9d4baa274d99f6b234
  efb8762c2acde5730f2a2768c7683235eb2fea4c621a304b72a5a0057c24b0d4
  98055f85d88b00eaf11d0307e5585333
generated_entropy:
  0x1ac4509ab5a773735448b7d35b5350bb
generated_passphrase:
  bracket card chase hero jaguar rifle eye black spy surround stage jazz
```

### Vector 142: a 3-of-5 Shamir split

The split runs over GF(2^8) under the reduction polynomial 0x11B. Byte i of the seed is the constant term of `s_i + a1_i·x + a2_i·x^2`, where `a1` is the first 32 coefficient bytes, the fixture "Shamir a1", and `a2` the last 32, the fixture "Shamir a2". Share x is the version byte 0x01, then x, then the 32 values of those polynomials at x. Every one of the ten sets of three shares reconstructs the seed by Lagrange interpolation at 0, in any order; the vector prints the reconstruction from shares 2, 4 and 5.

```
coefficients (64 bytes, a1 then a2):
  9bf0d9839f84abcfa848c478e401f3424742779eb0e0df2e94b892efd9027300
  1b7be3f89738e61e1478ed21967790f441929b361734a69003e2b7afc9f170cd
share_1 (34 bytes):
  0x0101d59ab796ac33f641b2cebfcb9432bfef77f1f0259a28bcb18627a16c70a5bd82
share_2:
  0x0102141d853deb7c436d15959ce65b815720e0dba8721af7ce252eb35163c0bb8356
share_3:
  0x01039496bf46e3c00ebca9a5b5bf29f73496e60b44dabd23b79bb9e97423d048809b
share_4:
  0x0104a40d76ce5d04c37ac304f94ff871fe930ad1a88ea03c1a7447097fa30dd7282b
share_5:
  0x010524864cb555b88eab7f34d0168a079d250c01442607e863cad0535ae31d242be6
combined from shares 2, 4 and 5:
  0x55118deda48fbb900efe9692e644dc5971211c8d3dfcc50f117d842c6056be4f
```

### Vector 143: a 24-word paper backup

The 32-byte seed is the BIP39 entropy. Its checksum is the first byte of SHA-256 of the seed, and the 264 bits of seed and checksum, read as 24 indices of 11 bits each, most significant first, name the words of the BIP39 English list. The list is `crates/scp-platform/src/headless_backup/english.txt`, the BIP-0039 file, whose SHA-256 the vector prints. The words are joined by single ASCII spaces.

```
checksum:
  0x74
word_list_sha256:
  0x2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda
words:
  fence midnight kiwi empower wing siege desk spot napkin cram damage real
  bamboo mixture crunch sauce shallow joy garage analyst ship clip weird update
```

## 25.41 Broadcast Envelope and Key-Destruction Signatures (`09-security-model.md` §9.5.2; `05-contexts.md` §5.14.5)

`scripts/gen-test-vectors-p256.py` produces both vectors. Each signature is the composite signature of §25.2's reference composite key, the author's or member's `#active` key, over the whole preimage under `SCP-ACTIVE-SIGNATURE-V1` (§9.5), with the `rnd` §25.1 fixes.

### Vector 148: a broadcast envelope signature

The ten fields of the §9.5.2 `BroadcastEnvelope` table under `"SCP-BROADCAST-ENVELOPE-V1:"`. `signing_key_id` is `#active` and is in the preimage only, never on the wire; `content_hash` is SHA-256 of the envelope's `encrypted_content` as carried; the envelope carries no provenance, so `provenance_hash` is the bare absent sentinel SHA-256(0x00), the present form being a fixed 32 bytes (§9.5.1).

```
Input:
  version:           0x0100
  context_id:        "ctx:broadcast-vector"
  author_did:        "scp:mhe6nmpij74wrgb46ngrakeetnlycmnfmcgppkfqqufyl7kkl3ia"
                     (the fixture identifier issuer, §25.1)
  signing_key_id:    "#active"
  sequence:          7
  key_epoch:         2
  timestamp:         1700000000000
  nonce:             0x000102030405060708090a0b
  encrypted_content: the 40 bytes 0x20 to 0x47
  provenance:        absent

Canonical hash input:
  "SCP-BROADCAST-ENVELOPE-V1:"                   (26 bytes, no length prefix)
  || BE16(0x0100)                                 (2 bytes — version)
  || BE32(20) || context_id                       (4 + 20 = 24 bytes)
  || BE32(56) || author_did                       (4 + 56 = 60 bytes)
  || BE32(7)  || "#active"                        (4 + 7 = 11 bytes — signing_key_id)
  || BE64(7)                                      (8 bytes — sequence)
  || BE64(2)                                      (8 bytes — key_epoch)
  || BE64(1700000000000)                          (8 bytes — timestamp)
  || nonce                                        (12 bytes, raw)
  || content_hash                                 (32 bytes, raw)
  || SHA-256(0x00)                                (32 bytes, raw — absent provenance_hash)

Total: 26 + 2 + 24 + 60 + 11 + 8 + 8 + 8 + 12 + 32 + 32 = 223 bytes

encrypted_content:
  0x202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f4041424344454647
content_hash:
  0x5f383a6d28ddb122a6588dd244ff7400aa94b869fe217b06a0a90930d762de2f
Preimage (hex, 223 bytes):
  5343502d42524f4144434153542d454e56454c4f50452d56313a0100000000146374783a62726f6164636173742d766563746f72000000387363703a6d686536
  6e6d70696a37347772676234366e6772616b6565746e6c79636d6e666d636770706b6671717566796c376b6b6c33696100000007236163746976650000000000
  00000700000000000000020000018bcfe56800000102030405060708090a0b5f383a6d28ddb122a6588dd244ff7400aa94b869fe217b06a0a90930d762de2f6e
  340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d
Expected SHA-256:
  0x57eb4d8046621b946c80f166265a244a905eb11b27e600f6ac0d7cf36de16e05
Composite signature, the reference composite key (§25.2), context SCP-ACTIVE-SIGNATURE-V1, over the preimage above
(ML-DSA-87 rnd = SHA-256("SCP test vector rnd vector_148")):
  signature length: 4730 bytes
  P-384 part, DER (103 bytes):
    3065023100cfa514d85e36f858b932157071de6e4ee6df15f6bf275eeebcdd8d
    cface87f5459ebfcf211e534bad3b7c85a4719104402306d7d87e5e7f8579fcc
    2bca890281de370c447de5909457b366b1d261252895e231b0243d46ab5f822f
    c9aa73b2840b73
  SHA-256 of the 4,732-byte signature field, fixture entry "vector_148":
    74ac18ee708247a68c00fe8ce8069a75bedad1b1b0961bd9808b3fca63f4be80
```

### Vector 149: a key-destruction signature

The six fields of the §9.5.2 `KeyDestructionAttestation` table under `"SCP-KEY-DESTRUCTION-V1:"`, once with a platform attestation proof and once without. `key_state_head` is SHA-256 of `"SCP test vector key_state_head"`. `platform_attestation` is variable-length, so its absent form keeps the length prefix: `00 00 00 20` followed by SHA-256(0x00) (§9.5.1).

```
Input:
  context_id:      "ctx:destroyed"
  member_did:      "scp:ktarg6aqtsju6mh2ws3hk7t5kmsvmckq7d5eqwsmaw5di3e3p4ta"
                   (the fixture identifier subject, §25.1)
  destroyed_at:    1700000000
  method:          HardwareBacked (0x01) with the proof; SoftwareOnly (0x00) without
  platform:        "android-keystore"
  attestation_data: 16 bytes of 0xcd

Canonical hash input:
  "SCP-KEY-DESTRUCTION-V1:"                      (23 bytes, no length prefix)
  || BE32(13) || context_id                       (4 + 13 = 17 bytes)
  || BE32(56) || member_did                       (4 + 56 = 60 bytes)
  || BE64(1700000000)                             (8 bytes — destroyed_at)
  || key_state_head                               (32 bytes, raw)
  || method                                       (1 byte)
  || BE32(36) || BE32(16) || platform || attestation_data
                                                  (4 + 36 = 40 bytes — platform_attestation)
     absent: BE32(32) || SHA-256(0x00)            (4 + 32 = 36 bytes)

Total: 23 + 17 + 60 + 8 + 32 + 1 + 40 = 181 bytes; absent, 177 bytes

key_state_head:
  0xb967915d4364da02813abd28cb93a2f0e9c85d70da0d89f980c9ed382b58a361
Preimage with the proof (hex, 181 bytes):
  5343502d4b45592d4445535452554354494f4e2d56313a0000000d6374783a64657374726f796564000000387363703a6b7461726736617174736a75366d6832
  777333686b3774356b6d73766d636b71376435657177736d617735646933653370347461000000006553f100b967915d4364da02813abd28cb93a2f0e9c85d70
  da0d89f980c9ed382b58a361010000002400000010616e64726f69642d6b657973746f7265cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd
Expected SHA-256:
  0xb0e5b4e2bb3833fd873102fb404747ee15a179a05cc0d6ff602bc465892dd458
Composite signature, the reference composite key (§25.2), context SCP-ACTIVE-SIGNATURE-V1, over the preimage above
(ML-DSA-87 rnd = SHA-256("SCP test vector rnd vector_149")):
  signature length: 4729 bytes
  P-384 part, DER (102 bytes):
    306402304dfe2afba27427a0cd1cbcd17c1e09ce203eb4666712b89d65b2df81
    0d2e4b5fb524a4820e4cb6aac28f426750e08bd102301fdda8a2ec7235656d2e
    3cad5a53e92c39c5d6e834c46e015391115a68f530b98122238e13326761bf11
    b709b7bed0f7
  SHA-256 of the 4,732-byte signature field, fixture entry "vector_149":
    9f202748f1f49538e719231d68af81aecf09971e0a58c47cc14cd24f75a13863
Preimage without the proof (hex, 177 bytes):
  5343502d4b45592d4445535452554354494f4e2d56313a0000000d6374783a64657374726f796564000000387363703a6b7461726736617174736a75366d6832
  777333686b3774356b6d73766d636b71376435657177736d617735646933653370347461000000006553f100b967915d4364da02813abd28cb93a2f0e9c85d70
  da0d89f980c9ed382b58a36100000000206e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d
Expected SHA-256:
  0xa2dad99e62fae0a8d43e3d24207060945930176d1bb4116895351517013b35a1
Composite signature, the reference composite key (§25.2), context SCP-ACTIVE-SIGNATURE-V1, over the preimage above
(ML-DSA-87 rnd = SHA-256("SCP test vector rnd vector_149.absent")):
  signature length: 4730 bytes
  P-384 part, DER (103 bytes):
    3065023100964fd907a8bb1794dd8a07a7019049fd53d3c559f189c80d7e5bba
    aa52c0d713f2fe03a1bd77c46874ef4d0861354f6302305b14c81cb254e4a94d
    ff31c209f01ceceb908e1f8eaea3139d7639fcd62ba4506e42c49bfa71d04575
    73dbc33bc8326f
  SHA-256 of the 4,732-byte signature field, fixture entry "vector_149.absent":
    14bd55007a022697cf2eb6fecc75b805d432f0a32bc83a1462ec58d6b4306f3b
```

`vector_148_broadcast_envelope_signature` and `vector_149_key_destruction_signature` in `crates/scp-runtime/tests/test_vectors.rs` assert these preimages through `broadcast_envelope_preimage` and the key-destruction attestation's preimage, and verify the fixture's signatures over them under the reference composite key and refuse them under another context string.

## 25.42 BroadcastEpochAdvance Signatures (`05-contexts.md` §5.14.8; `09-security-model.md` §9.5.1, §9.7.1)

### Vector 151: a `BroadcastEpochAdvance` at an identity-key rotation

The six fields of the §5.14.8 `BroadcastEpochAdvance` signature under `"SCP-BROADCAST-EPOCH-ADVANCE-V1:"`, with `drop_event` present: the advance at the rotation that dropped the author's retired `#active` key. `drop_event` is a fixed 32 bytes with no length prefix; here it is SHA-256 of `"SCP test vector drop_event"`.

```
Input:
  context_id:    "ctx:broadcast-vector"
  author_did:    "scp:mhe6nmpij74wrgb46ngrakeetnlycmnfmcgppkfqqufyl7kkl3ia"
                 (the fixture identifier issuer, §25.1)
  epoch:         3
  bound_epoch:   5
  last_sequence: 41
  drop_event:    SHA-256("SCP test vector drop_event")

Canonical hash input:
  "SCP-BROADCAST-EPOCH-ADVANCE-V1:"              (31 bytes, no length prefix)
  || BE32(20) || context_id                       (4 + 20 = 24 bytes)
  || BE32(56) || author_did                       (4 + 56 = 60 bytes)
  || BE64(3)                                      (8 bytes — epoch)
  || BE64(5)                                      (8 bytes — bound_epoch)
  || BE64(41)                                     (8 bytes — last_sequence)
  || drop_event                                   (32 bytes, raw)

Total: 31 + 24 + 60 + 8 + 8 + 8 + 32 = 171 bytes

drop_event:
  0xeb5434dcbb38a1fce589bab8c25184d834c2d0a4fa283e0fa02470bf15ca708c
Preimage (hex, 171 bytes):
  5343502d42524f4144434153542d45504f43482d414456414e43452d56313a000000146374783a62726f6164636173742d766563746f72000000387363703a6d
  6865366e6d70696a37347772676234366e6772616b6565746e6c79636d6e666d636770706b6671717566796c376b6b6c33696100000000000000030000000000
  0000050000000000000029eb5434dcbb38a1fce589bab8c25184d834c2d0a4fa283e0fa02470bf15ca708c
Expected SHA-256:
  0x6531bee74be5e17fe537b501ae32cbe3833dae4f9ab5187f2a10f0fa1156b079
Composite signature, the reference composite key (§25.2), context SCP-ACTIVE-SIGNATURE-V1, over the preimage above
(ML-DSA-87 rnd = SHA-256("SCP test vector rnd vector_151")):
  signature length: 4729 bytes
  P-384 part, DER (102 bytes):
    3064023013cc7b214ecf1ceb1aa45c96f55c7a2def59bbe2331a0b53d719824c
    da229912865f946f086f1f1b6d99500aa0ecedc902304b94d7d39239236fa1b5
    1e2f243eb29fe1dfd49d8f568bf0dbe4dde879124fb44c594e7f81cb8372a5f2
    fb09eb009346
  SHA-256 of the 4,732-byte signature field, fixture entry "vector_151":
    4529a90432715eeaacdcb1768a99eabd7d32d002fe9e65bdb3553c030d1ca8d2
```

### Vector 152: a `BroadcastEpochAdvance` with no drop event

The same advance with `drop_event` absent, as a block's or a `RotateContentKeys` rotation's advance carries it. The present form is a fixed 32 bytes, so the absent form is the bare sentinel SHA-256(0x00), with no length prefix (§9.5.1), and the preimage keeps its 171 bytes.

```
Canonical hash input:
  as Vector 151, with
  || SHA-256(0x00)                                (32 bytes, raw — absent drop_event)

Preimage (hex, 171 bytes):
  5343502d42524f4144434153542d45504f43482d414456414e43452d56313a000000146374783a62726f6164636173742d766563746f72000000387363703a6d
  6865366e6d70696a37347772676234366e6772616b6565746e6c79636d6e666d636770706b6671717566796c376b6b6c33696100000000000000030000000000
  00000500000000000000296e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d
Expected SHA-256:
  0xbe5b84e97e043ea5c75bc73c5ef918627d144aed3e9ddf8ece3859590527db62
Composite signature, the reference composite key (§25.2), context SCP-ACTIVE-SIGNATURE-V1, over the preimage above
(ML-DSA-87 rnd = SHA-256("SCP test vector rnd vector_152")):
  signature length: 4729 bytes
  P-384 part, DER (102 bytes):
    30640230385ea9179ac03074d00c1c6f9f27177af8bea748ef873b713796f971
    6a9914bcc0588b991e81c7016a9ac34013601e93023013bbfb22e6bd012ab25b
    d3897c378377e5d24713a200049654649299240d7bce941213f2202ae29c3779
    708530a22752
  SHA-256 of the 4,732-byte signature field, fixture entry "vector_152":
    adc291f74ff2eae6c6fc1dbe0c892d04db526bbd66465d9ebb36057895b90c94
```

`vector_151_152_broadcast_epoch_advance_signature` in `crates/scp-runtime/tests/test_vectors.rs` asserts these preimages through `broadcast_epoch_advance_digest`, and verifies the fixture's signatures over them under the reference composite key and refuses them under another context string.

## 25.43 Post-Quantum Primitive Vectors (`09-security-model.md` §9.5)

The composite signature and the MLKEM1024-P384 HPKE suite of §9.5, and the `wrapping_key_id` that names an HPKE public key. Vectors 153 and 154 are the vectors their standards publish. `scripts/gen-test-vectors-p256.py` holds their published fields, each pinned by its SHA-256, and prints them. It generates the rest: Vector 153's `M'` and its low-`s` forms (the DER of `(r, n − s)` for each published ECDSA part, and the SHA-256 of each signature carrying it), which RFC 10073 does not publish; Vector 154's `skRm`, `key` and `base_nonce`, each checked against the published value; and Vector 155. Vector 154's `pkRm`, `enc`, `shared_secret` and `ct` need ML-KEM-1024 and AES-256-GCM, which the script's standard library lacks, so it prints them as published. Each value of 97 bytes or more prints as 32-byte lines with its length and SHA-256.

### Vector 153: the RFC 10073 composite signature, `id-MLDSA87-ECDSA-P384-SHA512`

The source is RFC 10073 Appendix E, the entry `"tcId": "id-MLDSA87-ECDSA-P384-SHA512"` of the test vectors the RFC cites (`lamps-wg/draft-composite-sigs`, commit `f0627ab`, file `src/testvectors.json`, SHA-256 `a60f697f9fd94c3cd5e4501a40c4396d9a9ffc7cf0f8a1ddd87dedbb46a7abf0`). Its fields are base64 and print here as hex.

Both published signatures carry an ECDSA `s` above n/2. RFC 10073 §9.2.2 allows that, and §9.5 refuses it, so a verifier refuses each signature as published with the high-`s` error. Each one verifies once its ECDSA part is replaced by the DER of `(r, n − s)`, its ML-DSA-87 part unchanged, and that replacement, the low-`s` form, prints below. A wrong replacement would not verify.

`sk` is the 96-byte private key form of RFC 10073 §4.3: the 32-byte ML-DSA-87 seed `ξ`, then the RFC 5915 `ECPrivateKey` `30 3e 02 01 01 04 30 ‖ d ‖ a0 07 06 05 2b 81 04 00 22`. SCP stores no such form (§9.5 "Keys from seeds"), and the test builds the key from `ξ` and `d`.

```
Input:
  m:   "The quick brown fox jumps over the lazy dog."   (44 bytes)
  ctx: "The lethargic, colorless dog sat beneath the energetic, stationary fox."   (71 bytes)
pk (2689 bytes, SHA-256 f5736b5f8dd94841eea0edac1781ea5dbd4086e85544a8d63e73504c2b7507ac):
  549de643b930a7355321ff63321de9448d72f9b69430555f9bd7331c327fcaa5
  7d9bbf7b1bf011bcd5c315ffacd6c66be6f10c85a6387cf6d55c4af0a9486fc2
  4810dbab0ae7ed2beafdb52b3e7f0af5f8a74d27b533d8cf371b876911d3c6a8
  c7902f342da753fccd8a6d8627b772eb2ef9cc5c970ca5e6cf48113a66165aea
  68d428d362f596029bf6b513f9782d316f5da15248c934588f43315cff738514
  6a31da68a0efd352c07b1df7c9c76665d366cd48a13c959d6446f2ad6a9976aa
  ffa45f856386fb6f981c4015503385519057a4ce203239aecc1c75d4b894e8cb
  945c3edbe66ca3813bd4e7998288769ef28069c236f3cdcfc9d364a30b09f507
  92a8ee6af3130b6124c2803a043a0f42d73ce12dfb545e9e1a91743b777efa75
  6ee1dd566530863f4841f674c89131ba0178c3839194d5abcccc203b75e1c126
  d3833928ff78dea9e8e755f8bf3810522c712ad68856eecd78c3b256a20ff4de
  78ed2052ef3b71eca03dcb4590f30269e984fee237a348daaea8becd0ab61c5a
  a862c0f1bdf4de5ab9440e580e5a801bbff64fec9150564290c4051ae862a5d1
  3e541e98dc10c0122eafc1dac5230cfed72f329353e668934e73363eff297832
  1da2a2c4696e33c4a106c1646e0a80225be31a48c3542456dd6cb422cb7fb766
  106ba07724d3ac24cb5a14479c0336aed78d1a37bcb135b30de3ba8c42d16814
  9c6581da1f6801a3500662f77402525159a3598812a2509652ce3b910d23fb13
  9a6abc42c02ae1720217bd140debc2db3507f03e70f923d6e5ef462d53223e19
  5f4b84380cec79869f45f59265b73e8b973b86a720c05c53a074f53ddc6da471
  927950c0144938b53610ac16a20dabe5d61b7b36b9644c05ac91f6a5105de892
  ed35a1ddf98dfaadd30280ac638b20b077fe9c39ec1fe1616b242486a44cf2d0
  fa19f08b228bb24e50d9fd3537730e1ff31cd8f35ec3c12786530e732f43e1a7
  68037249d8eb0b1d8bd10aaad089437845b03adf53f7249367f53c361a813b05
  45f504a954706df5018a219d9a82731d2f77e3a0cb60295f6c6753825e22316d
  eef05342cd55446a488d977349519cc5d7d95c82e3d9384d7b3cde747f1b8b48
  466cacec00e62592e9270b0268aa3c70f3f4130b336d338bf1c4197da92b3a88
  edad2f0ba4e731b84dbac11652e35166687d96d6f2b7bbd9aa612f75bc59ca1b
  93fe55da6b7b0794006fa68bc8c6f3be77bca4f68b2efb4ede3e1e693a58dbbf
  f319e91e2b2331b53b7c162c2879f0088791ec782acd728d9ed39f83bb5a2cd2
  ae448e9832303eedf027ac9f97014545dc72a763ebdf8fde8532d7d196675a0e
  6187d095b0cc9dfbdbc6c456f7dde6a72b5a564a51e0e0e21c7d10b62936a243
  516fb12847675840b4429d3aa64e518b94740752e56688cc637a7c99efe7f60d
  6d039b51041b3cc8f101028bf6e8bc15fc456b0cad1d764e77351e4c5f858806
  91a9f22738026c4566ffc4c892f8ec1cc1d07cbb140a6d4d5ebc0fdf26458525
  a15eb09d9d13ea0371bde6bcfe17f85fc2a2fbd48dd406ea5cbcfc746ac3e72a
  17a7f9d2dd25588f5367b02e54cdbafea0430817cb94ecebfe559dfb788e4f84
  c43d5ba50fd36aa2e16abbbd21773a2dcd1cd168f3384590142764b51423c3be
  c27d9e1721b8be97a766dc66d7422f4d48fed10d4730fe514276b1e220584888
  4ebc1d8b6d655ba3e73620e9e935fe415d8130e428e4c428747537571cf3d598
  a9b226c12c62ae4047848c66daa21920731aee6ac93244c6d85b0d6dd632bf01
  1e7e5ed768da9eb1a63a09a066681561e8182d250aaf8c6aba2e08bcbed3ba50
  976e57db4b22a8ca88d7d80c29a55598ee4206e56d25b5dc712412abbc05cefb
  2ee1edf63c2ecc6227a2f4dc060a0ecead185ccbedd55de9dd785f36ea736c4a
  4418f1691d4e9c02edbf5fd9650ea345f20d4c98a80e96958eec59894a19b4c5
  146e5405c5bf90fd0abf582637f9e0448b555f8ba4c67270fe594439b001dc0a
  b98236a117d90b3b60f193a74a90b15f2556ab3344130a103f0032148b778574
  3986b8d38924cd42fa26e395821f7965cc225a8661155cb88a9703b72bacc3cb
  7b2a9468d54f457607d6d4e5e402fc8ea2fa66331b8dc888a5d91bcf7befeb97
  91b3affcb45b748430bc28a8222f6a9822eca2080149f02bcb8a0bf923aa3a98
  231eabe744665ecba21264efb0528922f9076b1e1d7d98757eae550440d29237
  92a8b0b560ce937b0fc954c342062416784473d566111cf4711de0ac277bfaea
  3fcc3c8f8e8c995bfb98fe08754ecaa016e4c0630a877c19ff432ac0445f4729
  c06921bd1d025054f73ba064287d3e85ca987c0c86e0c98a715c7df5d3f5a674
  4250b5db1cfd0e480edf5203d4ae098cdb5a9fbed394879bbceef4c2d09ba0ef
  573867e8ab3091de3595e336a61a7a866c948082130b23bd3564e0a57350fc02
  0ef389f48f274b40e6ffa5600fd5c1c0382dca4fbb8aefd5ab08dac11e122b0c
  ae79c335c0ae27cb7eb128ab9b9e02f36bafc255a37156a9f995472fec5f1596
  f4bcb70d305b65cae196889fda0d8f5d4d1fd80ef7b19f23d20c7008956e7f04
  00e9cf8e394c2f99333b8fd14ad983cc983edd78bf6640617373c2023f6ceb85
  22b28b798c3770e8fe4598802cb7bde0826251251ae4cba31d28c50abf9e39cf
  87e8c76bbb12cd161e88db17e4ab5f79e7134ac51fae2fdff7201b57b9d96384
  35714d81a68b465a84a5b6950c0c29be2a9ab92187f1ef4849a4e4ad81e2d5e8
  e87170e476c23401a7862f725d6b54120260287b2d3d1fa1283f247b47408b18
  bd3d7d65127d5edea7aa5a97e11fa8ae1ed23a542c31d94befb41b0adb57a8f7
  dc3fb18afb5e3f9e97d37c1566826f1395a76b22cd760d6402f25a92595f965b
  210ef531ff11959e3ae04d6c9e26a3d600eeaf5f92afb1589a9ee51f1f41aa95
  5f80072d048f2dd2c6218dc241ee48308aec643ef0604b65c12a77a8efab3d5c
  01a20bf3fb049a6e42f71e7fdb0698e86a150bd5675e43f0185c59a41ea4f745
  d8d20eefca9824921e2a8bfe5f8cbe7a651cc25fccd22346285f5990c4e5690e
  2067bd5f4dca20ebbcee70f7f89d66b6ad8e678209029e8303d05c997e79886d
  45caca84b42f2a112525cdf97b1bfc463fc587cd9de6f5bd1880929120229c66
  5c62989980a543c8c1a3248019793f289acbe8dcd0a1e4f262dd4306db4a4f97
  ac01cf03960ff48a32294937fa7368540877340202a4ebb72a303bdc37a9a48c
  402a36e48cd37141628fac32376e28198b56550b18d0ee06ce8718901d4b3069
  3d73d0fb7a5621a25d41fba9fe10f4bea7f4e4b6c3904b6679618aef1b8d7b22
  50871af6be3d659d8df314b77a9bfd25929205e6acde9fbad8efa5414cbc6520
  830b57f1cced53e05994a187ada4abb464bb079dd9b7c57479eabd8c0118d443
  6dad6211112bfdaf2b609fc3dcb49c17ffd0f2d5421c68339933aebc8c866612
  0ee244d4eddbf4c82060f1c475ac624aee6f1b91e7e46b5381b9db64d95d7a2c
  9db34f017121da8cfb12387bd7850e359e4df5d8d7177b9229b4babbec85a77d
  afd23f2274041004443f27cad72f33dc9e305a94aab491e5ce57532ef07b14f3
  04f2cf94fb86cf326b32ba08096b20e49c4224e5407a6a3eedc326c4a1caf80a
  830b183aa86fa6fa0a4351210a470ea013950d89061ef6b235e21320ac266dd3
  48a4131f80cce502f756c3fea40b7b4da118544fa98509793fd3f14e40adc6a9
  eb
sk (96 bytes):
  c820546550a403a52225825d612f205ec4501276cf1996efbd541679613d5283
  303e0201010430482985a168faf19aff28218f87f5bdc90c22bf4fd26b41c8a8
  a858740d12e4db782a0f858dc6468d424d2b7692c6d18fa00706052b81040022

M' = "CompositeAlgorithmSignatures2025" ‖ "COMPSIG-MLDSA87-ECDSA-P384-SHA512" ‖ BE8(71) ‖ ctx ‖ SHA-512(m)
M' (hex, 201 bytes):
  436f6d706f73697465416c676f726974686d5369676e61747572657332303235
  434f4d505349472d4d4c44534138372d45434453412d503338342d5348413531
  3247546865206c65746861726769632c20636f6c6f726c65737320646f672073
  61742062656e656174682074686520656e657267657469632c2073746174696f
  6e61727920666f782e91ea1245f20d46ae9a037a989f54f1f790f0a47607eeb8
  a14d12890cea77a1bbc6c7ed9cf205e67b7f2b8fd4c7dfd3a7a8617e45f3c463
  d481c7e586c39ac1ed

sWithContext as published (4730 bytes, SHA-256 83adca8e38c0ebbf52241b641b0af621327365300332d179bec33a249e92eec2; refused with the high-s error):
  8a63ee8bb149b0cf69ec08894e56fd7a9e4595741714022097a7919216c22937
  c5b04fbde488b3303b89bd86f3a0a31a1e9aa015440d7958adf67a528e64bb13
  1aea485bda08ca7557c5a6519049f4ac51f4e5790baddf53c0e5eadb555ed4ea
  c486358b38bcc5f36eed6ffce7a6a3028f8f51b18ac5b5dbb364a80f537a4839
  699b23b3899227ed889dce29fe31b56318d423d19e7804982cc319a2c5d64457
  32677c4e3d1027e9b5352fab9116bc6318a223ad58e86a86304dca33faa9e95f
  ed9eb7c7aab9d3d42eba94b268c21c928acb71ffb61ded5c72c51c81664f8b06
  9ee12d78cb87e3ae799e7069849dc228a43ac7a18361b82560441964a79aea7b
  aa56c6645f05d81ce9e846fb3bd3554b9ebd8fbcbfa86610579e9612844235e5
  381d7f8deb333d338bbd28933cbca29c4c388c7ee03c2695581f768a5aa05fa9
  de4dc25468df55be29e9c65020038779a6410e7526e9833f4abe2ea8b0075d57
  1afe8e3784b5b9833843e2252511228f15e788128d3b89a8b081b6afeef7349e
  06abc5f6d27acb72781096ac1483b7960dd70a298723b0b6f065592c5ef43cfb
  7919034efc89a2523b527379f14f0c9a1c2835d200f7c765efb0e3d4b2a24507
  d2c0ec14bdc1387ce3d5bd48a5aaf14dccce80e26cb27e4c036327f9479fbaff
  42339ee9ad84e728baca7e3b1a3c2351a58f49eab81d59858f125b708c973554
  18cff85c67cd6078b265712e223feb123bca915a9055844314c4f2b459a0e819
  01be4fb9ef7126b82235722f76adfd1b620a58ea03eb8525508b1db89b9d3eef
  5f0bd0401e4ff1ed2ee0893a1d8daa71797930ad31272f54d77340ff7515d5b2
  65a7d02b569eed595ab452cd21d005470c302badd086a476b402634f5ea307c8
  a2793333d87fb2a194bdb625b98ea38ab5c8657bafd740c6cdd0af9d41dc8f29
  bf645a31e4a0fbdd144df3271b5600da678f7257abb89b383510e553ac8adc81
  328ead08db6e8cfdbaac4b76eb8fa8bde4a33731f2ed071ccbce1fca104de530
  daec4ad28f70fa08c9a6862bc9db4d80e75b1ecb29b9e7a9827c34889dc31525
  502f721568e524c9c721d24eb7c1c57067253b1532da8279ed2e5c13d65aeb9e
  d8671d9677b69b86ecd6ba4cc59819fdd3b5b91de0d120a758bb07d2c2bd76b7
  b05e037b2b545ac4575045e84b2382e9c7c7e0899392a920ecde3338938ec66d
  7545e6229920c58923889ad21626b9692fd35df9025e1bd1ef74e95adf171583
  43612da09a8f914f9b33c5e6705990ec9155fc5721680e6777e17b88bee312f8
  da1a91fc12313b564edacf0198e10756702c93f491a1ef32179ff4217daf5612
  ee983e36d98bc58481fe76d2a1874c4dbea2afe07606ade7daa3deed9795afae
  57c5ed4ef872bc304abf04d743db8eabeabe3514b5dcdde588d4cbb7d5eb4550
  22a2e2799bc26aea9a2ed5d7ef4d2a0dfe5342a5c089461db18b947733b4856c
  69ce384789a9fbfab74661af90cebb45309f74ceb4eef46417d8e536ede04cee
  4ab2a163c4acabd4ba3ef66eb8a6039b66e96070c7632fccca4fc0bd9c2a4d54
  90a1341e41db8a78d6c45a5daf49c1c77dbfe503ae3b291d847f0ff9f6b2d4cc
  aabec73fbeda2b570ee9b1af10ea4fbee64a5d51f32e3577f0682cd8ac4286dd
  a0272c81bd89a7581b46a595a0116eea7baee890f06e36232f7f43f73c40535a
  28b6efa7253f8e2cb14e94bd85024871d175e89e895bce0f4bc0d57cef795552
  b3167c8cc515f9ce8d675e09283b3382ae11ec6720d2172d1c9ca4294eea7240
  b5b8dda109f0aa1d120a08d0615efb48fb1468a762878b85b09eb92fe87bae46
  325b2e2ae5cc782cfcc512c72b53a0a107315de9e63b0a615a58d89cd717af6e
  a8b8aa1a5aa3daf153bee5711e91b98f04cf87a0489b01e18c337a814db31b04
  e5ad13271d340568775ed42016c5860cd26cb4adc0ea12392d7b0af0d9979b00
  363be88e582ef3d678f437ec0cc88bccf3cccc89ecb6a20ee0b30b43a39891f9
  0e36effce6f396ff4e9c4db7925aa62e8dfca6d219807771c4d7bdc13c84e95a
  7f06bf2121bb1b6d9312bc3664f2f5cca838a9562fce6f846249101f7a9f160f
  0c73b30dbc423fd1293ddc1958129afe01c8d943db2303bb71b502b46ccc71b7
  91151f696945baf6ad318f092620a557d02295cfadbd96635677286f01e9a5c7
  280603d4d6aa46af0e21a89cd2ee34d167f4073ce4a3712c6838df66a4992b1c
  4f23108d59bce4dbbe1305dcdea935f00f610df18f58140cbb5024680163f964
  36171dae61437037a2d8b92fa1809fa118e26aa3241ae8629a5707cda1247624
  fcdb9b2be447a805d2c767efd5c464a25cbd0e81edf0d189da13c0d705cd67e7
  7ff09d32cd315800db0d55bb5d844513449c81279ce6edf72325663c27254936
  577cefe9a06837c8951eb60aaefedabb9598fff6448a8e5aed6724868f8faa4d
  0ba1cc22fbb0694f5e5500d5a85d623994438efbb3b96e5a4a43a7a31e14682c
  3c9ef768785a26dfed43494216fb4b8b52ac27d0d890ccda988230152ae00909
  b8db75fedef240c6ba1f1d624e44c3417efe23f6517abada2c494186b879dee3
  00522df3d70c369c3fd9db7a0e4c8724e507992ad9c7d81185bd25ad60e0b38a
  9fe2d6f48867fa8afebe9917826c06de4de3c54238ad2222cebadfffd0ff24c1
  a24dcded6d92cba00ab4484ab24da19022211e474a2d217e45c2e3ecf01444d2
  2231e7e5a14d07914f10e6cc1ac7757ee7f77dc12cb42ba9fb1c7fce95ec3034
  9d8dc1fd06b7795cedc313043ef46ef57b3cda3b2e706149cd07d55dcb4d4aaa
  e18cfbaf2cd639213611b5de3fa9e06bb0d373c60a030851293d75e61eb8b5b4
  fbb9687c795d41f63c40849183ae5db77481b6a9b87599393df2fa7099900c5f
  3a7d8e5408b453fdf26b45051b22998e1a498243ca105c2cc9ed7c01603e355d
  bf5d2322de1f73d63f71d3396388da86a56a242af718588251db52ad4fbe5ffa
  a90c8b32a09e18189c2ccbdf46ec2626f38990925a730fd76b34d3c41c557098
  a301618fbfa8653518af5c3dc1078bdb5a731c0135034a2b5557b8dfc6cf9572
  de073ed0f55847d663f0a4897e2c3deb355471c685d5a3cf565c4864c86d355a
  df46ed60700320772a9c7520aafe4d16bfe25bafe3baeb1c101cb75e640c672b
  8d9c70987a7cf199f63c3a46e306a633b7f37e568188d273f56c300bb4675d64
  46373331411fef9e08a94651121733761f1de48f8122103d2766da9853682f0a
  4f7f7ffd04c0e57d312b5a2c1767f62dda15774f8490e663d32b996303243552
  99efad24b4784c1e88675764975ee7e7297427386806db28ff7f6c5dd4a32cf8
  17b80b7013c02543ec8f44d4b80ff507b6507f572df9ffc52cf77aee2f01df90
  3467182390b648130a830786f1ede5cf128afd29ca9ed59f7eb7178b3a8aa1a2
  bb26d6e90a7f08cd04d86d1a24f2c58b4c90b2c08ee4a8fb7330f50e171856e7
  9be70e3369fd3b9fa0a10f40a7ebf8cf859f62eea080f13bcc396f745fceb36d
  1e65756b6228f1548438a6c832d55f38b44292af01e9b90a303c649709ac4564
  cc5b8acd5caa9963fb00a32c51769200e44ddb54fbabda74b7a24b59887f2c11
  09ff42eecd42f404d74046c7e812f34fd72e31a547e6ecd861a290f4c3b1fd74
  9c6376f547d599c591d93dd89a2d1e1f4f1e27cca46228c6cdef4a9031df4143
  25ab07fe993784d8a4325fc4f2be6d21cd15d559114aa582d88e631f77e9a861
  be53eeb390c15f595949a0ea16a891bbd1fcff73a01d5d297312ca27c272eff2
  c15726754a4cab9a875e431ff1fc199106cd3d40e7b0275ed037c570d49e38c4
  926d7e2b0bb1ecbb2f6ec087fc0ac0b7ac73663e2dbf7b4130f77ba3f9c37d62
  ac817f18040d1cc08110cb3d5cfd6dca13e73a77bc4087174b128f44ac9a5e8d
  606d33c6f9f4ed5c38a2fda850891f846403412adbc7643a56646e2c92e84c86
  f5b8859fa885e0e1c55643927ac483c7bbc75b1fde9b55ca07c9737f6a6bc50a
  dbccfde79c3185385b39c1a09fb5bc308a4cb41d3cd9607d4233b67b63dbc779
  787b22caa5f0603319843219c4e7fc7584fd09adbbb75910d8c7c5ab12552e3b
  a1bbed5c07dd140455f2c9e54cf79a73c50b0972cc326ffe627f9bdc49f97818
  a5958926aa1dc8e156fa59191be07a4335a332c575051994765e4e7a9c879aa5
  3d2dfe7d706be8c9a063fa9c148a8080edd952fab69a199f4fec9650f7db0bed
  9b1ada3927970da0c620aef7283eda3751993c34e6391ccd7852231a7dcb58d9
  0cd1034083db7862ac1c85a519d3d428a536878fbbf1752c5f0f36db9fa3d2b4
  a86d7f406c59aeb8482314ccbbd9ca13376b20c839d13ecbe03d646f78c05042
  f757f67a4da1a8031a91eb259e74da285dbeb360a339223190afa673dfd373bc
  71e785bdd95dbd5bad507b283e45749454dc14e0eedb00f44afa4158533e26c8
  505bc135c5d9c387f414607fc41bbaaabf0a3e5f6db2d3c96f382460fb39dfd8
  658804b185ff9004d6188293e880e20553859b44b573ba58b7adb94d27497abc
  88c14009690bc3f1a652c28fc5d1fd97e72d4549bd312734f99404420a73ecde
  f55f71d421cccda486a2bd359ce3586561b880015c9357072307eb7760be88ca
  cdbeac555a8c3ae3236569b109cb75df262e96ec016393d94b7bef4cec9fd139
  dc5087078f2a4b2f1f329776cce09648227be227e3bd21075b3408b8c5d526ed
  20561b4dddbe56cae864b4ff933d4b0448ff1632c010a181f827b7d6fddbd263
  0411e28f7296986e102dd78a18c02d2be21ee7512a74ce89ab809ee12fba2a78
  e610eedd70a3a39eab5a5c634af047bfcc187583bbd803d0bf7a7920fff2f8a2
  50e9573ade13b7712f288ecd0188b4bd1da1ea81aafee2635d66cd1cd5140c14
  91bd4976544b853ebccd376b30ec6e951696a1900891782954417585f8a44c05
  dee542348a235020bc865f2bede800de250ac4b5af6c1ea1f0664779b027882e
  6ccd16f4a6d7b774b65e8501779bec1265f558581f830d268636c3ce702ff320
  5543bd475912c8476bd90b38ee54fc54144dfa587a3881a9b31c65084e9dc861
  ca050770f8fdd11363c0031c99222ce248f616f99e83a516fbf635273df4956b
  eb48cd3d3fd2fe431779f303360a94fede61c59039ac56f70469b2e1cba3946f
  d490e5adabbe06670741d13be88f947e5e11ab48505fe3f180779232499e8a4a
  5cdd15960cf15f548e9fa8b51c4d0be5e1a0a73910e731c790b60f39e0be6cbb
  70fb0b91abea15eb376e66c0f2ea5d46d55b83855bc675dd3bab19fb3c028772
  9f3cf812378c2ad64b500e5bdd79345d2c5a99eeab3d141ef39c6c5a60a93342
  3f97c3be48666b2b00eade1e93affc725f99ac908f6cd7e35124a6e64d809482
  30fc16ff56b9815571089851bf857deb4b7175d2a69d60c0df082685ee2dfba1
  3032db232c86b6837d26db33d5faddcd7d390e0bd3b8e9f0f120959c44ecfea4
  b0cd6e19377d87b5e7c70d87efa28923139c8a5c5256e13b8005687be0804229
  f4ee4847cd6041e5d93a8351670bad560817deec3455da3505d64c3c9b196f8a
  47715c8acd18d0c651063d435f9c5ec3e12ef262dd09983004dbc7a74928624f
  675ce1424c3795e37807f8a132daac100be8b7775f5d942272b36db6312d95f9
  728b7c1275cc8c98f4ffc4efe97cf7a993ece68f334b8f5afd07c7e40ebfeab4
  695e9bcc6cbea043f0e1905883a05594056cfb0d99ae034839eb330d9a59dac0
  333af1c8c7b987e47343d8436cd7a4eae8f8356fca355397a1a8579e78fa9a2e
  fe1c4c96687f63166c048edefbb892b0b9de1794dd026fe92a226cd72038d5e6
  1f20340258c64b36bf43195dc17860db7470f2046900c594220d47f7b6ab3960
  b151f9e07ef61ce77e868183a2f3c473708bb4360bf2a43200675d549187c741
  c9a95d8856d6aa1612c64b58a15237dfb96bba453e82e511abefd4ffe9c0101e
  751bbc6356971c15869d14be88bdcb64e2850189143947889743c7cb8eb89fc1
  92311e8b4322c816af7523c7aeb3ad8a03ad28bf580aca53be887fb40814b291
  a72ad2ced873ed5fd499da7c75f497ab803f3f364c0002bc55c760112a5f352a
  1ad3becf272c5813f6292c65a31724a7139a908903de010139166a9fddaa1df9
  934d799de85a0399de7dfedfc847de0c1d72dc969468eb0e802ded4f3d5be510
  3ffd15f31e7cd7ca3e3d8e9155e2e4090525cb86a630e4c8bbc7ac9724e6494b
  662c6bc98ebf50145b48c298059534fd64dcc50555a8de449c00d5253a04f49c
  5c015b4c692fa45ff83ecda374766a71654f996046d3b3de1871cf480aaa0524
  16193e59bde40b0c333db6c3ee71e5e9ee09576577a6dbddeb070e1d657c989e
  b4c34588abb0b1d5d82b3246506f80b820334b4ebdeb00000000000000000000
  0000000000000000000000060d1119222930363065023046606ffd5d5197bb39
  57972e4b40af217c0af825b41c4aa35a83aa3a9a4052ac628171cb36dae6465d
  b7f6aa934a0cf4023100eb7bb51b5b1169a39daadb337cc5e41c114a076cf3b6
  0fac16b79abaf23c364c8d7f06cd58d1a0b342ed780fbbdecb62
DER of the published ECDSA part (103 bytes):
  3065023046606ffd5d5197bb3957972e4b40af217c0af825b41c4aa35a83aa3a
  9a4052ac628171cb36dae6465db7f6aa934a0cf4023100eb7bb51b5b1169a39d
  aadb337cc5e41c114a076cf3b60fac16b79abaf23c364c8d7f06cd58d1a0b342
  ed780fbbdecb62
DER of (r, n − s), the low-s ECDSA part (102 bytes):
  3064023046606ffd5d5197bb3957972e4b40af217c0af825b41c4aa35a83aa3a
  9a4052ac628171cb36dae6465db7f6aa934a0cf4023014844ae4a4ee965c6255
  24cc833a1be3eeb5f8930c49f053b0abb2c701faf792ca9b06e4efdf06c7a9fe
  a15b10e65e11
sWithContext in low-s form: the first 4,627 bytes above, then that DER (4729 bytes, SHA-256 670a9ea39f6b0e35a548577b9b067648cb2f0ee2e83be2c21e298f8f800aa9d7; verifies under ctx)

s, the signature under the empty context, as published (4730 bytes, SHA-256 d9f52c723e87f55fefaaade27637a55bfa5ab32a42ee0173c6e48219109878db; refused with the high-s error)
DER of the published ECDSA part (103 bytes):
  3065023069ca292b1eab5f7c5a851fb22af923980f3cb8f6a19066f2776d4d7e
  e346f0963140bb0669d97624d4f967466739da38023100c9c81b728a27b7341d
  9355d9c6b03d88b395afc736488e9a73dc963b8ca882258de45ef74adbc44958
  676a5189a14f8e
DER of (r, n − s) (102 bytes):
  3064023069ca292b1eab5f7c5a851fb22af923980f3cb8f6a19066f2776d4d7e
  e346f0963140bb0669d97624d4f967466739da3802303637e48d75d848cbe26c
  aa26394fc2774c6a5038c9b771655386b746678eabb9ca35aebafdd4e3319484
  af194323d9e5
s in low-s form (4729 bytes, SHA-256 bdd5af72b21941efddff72ca9b70b9c44495e562fef9e1e39cdc3c891b5b5ac8; verifies under the empty context)
```

`vector_153_rfc10073_mldsa87_p384` in `crates/scp-crypto/tests/test_vectors.rs` asserts that the key built from `sk`'s `ξ` and `d` derives `pk`, that each published signature is refused with the high-`s` error, that each low-`s` form verifies under its own context and fails under the other, and that a fresh signature from that key verifies. `vector_153_message_representative` in `crates/scp-crypto/src/composite.rs` asserts `M'`.

### Vector 154: MLKEM1024-P384 HPKE, draft-ietf-hpke-pq-05 Appendix A.6.1

The source is draft-ietf-hpke-pq-05 Appendix A.6.1, the JSON entry with `mode` 0, `kem_id` 81, `kdf_id` 2 and `aead_id` 2 (the draft's `test-vectors.json` in `hpkewg/hpke-pq`, SHA-256 `35c59f4a0132e5631e50ac039d8ca3a72e99f5e92dfd94d45338d6ae243f613c`, entry index 5). The suite is KEM `0x0051`, HKDF-SHA384 and AES-256-GCM in Base mode, `suite_id` `48504b45005100020002`. `info` is the 40 ASCII characters `4f6465206f6e2061204772656369616e2055726e`, the JSON field read once as text; only that reading reproduces `key`. Encryptions 1 to 9 use sequence numbers above 0, and SCP seals once at sequence 0, so this vector prints encryption 0 alone. It prints the exporter's `exporter_secret` and all five exports, because SCP's MLS provider exports through this suite's HPKE (RFC 9180 §5.3; RFC 9420 §8.3 `ExternalInit`): `exporter_secret = LabeledExpand(secret, "exp", ks_context, 48)`, and each export is `LabeledExpand(exporter_secret, "sec", exporter_context, L)`.

```
info (40 bytes):
  3466363436353230366636653230363132303437373236353633363936313665
  3230353537323665
ikmE (80 bytes; ML-KEM m = bytes 0..32, P-384 scalar input = bytes 32..80):
  a2aa5d3e682abee327d4d258e47fdf9b987efc96a15e1f11fd81413206d1ae2a
  b11e0d808cb65a680cf32b00eed796e02d149f3454974db3e1751cf2fc1916e0
  d887c307c18b28645809760d00d6191a
ikmR (32 bytes):
  14c036a5e3c4af452baccdcd62cf818f250607076c299636e5c8074b3c757df1
skRm = DeriveKeyPair(ikmR), the 32-byte seed:
  0ba4a1ff718a4444da0016d59f449e28d8abdeac107ee105e5ac0dc1e8219b37
pkRm (1665 bytes, SHA-256 2fa438cda8bdfa993e8286a31a3c7d90766dacd114131cd5dfecf466eab936e3):
  dd5407b4430e39f3416a6bc8e7d43b2a72c4f7480b1fd19e0c552af07b8f5bba
  626c2c462724600d3b1598a254fa287661f14d1cf53a08019cb352b7078b2e6d
  a44afb80467bc58c0b016933941a386609b66c8fecb0802ed41559dbb80ea577
  3d3c446f60c103d121049722f7106658422b1a074ccac083e3503a70a259ad15
  358b49b08f7b6502125cae1c18f3e596e4318297b3634e5a57a1275b60499b6f
  e88372520f3ce62e90d36300c7395769227075a796943e9c257e213791a9fba9
  55647167951bab3b8fd1a6baa6fca016ec51d59caed7bc45b77c1417ea1ae266
  2e96d2338cf5a81178071ea127891788511731dd450b60c125f3cb10a847b9e9
  558455608271a3b26ab3a996a697421441e28a4cc410c04b35379c04098f2415
  097481fb1c8a5e25392c56130e948c17d59bc0f01ac9353359ec6d5d19cbbe75
  589033717f797fb967c01877272d4509fb3c8259a13dc7d78eebb51c152bab16
  2b5259f0a36e3c2f8468ac14c279b65929070546f3b572d2b84324943c227011
  c878533629c96a235b4d88b498c0bba890535f00c98c01b620e3c5b293014d23
  00f07b9d6c6a8e4c09c05532b5b4017099d1262f299f7b92663fbb074d115a29
  f7a7d56b366a6cc48c931b19d12cb6ea28487a0c27d0cd5df93349b8c5f8d595
  6196543e429d41f82d734c8dc5281d214c7b7ab32d9dba2c79b0007f229ad1b0
  2e91c3ad1abc8d3ac16a9b951610d5293204522f4b049c77905115418ce571c1
  ac43906799a2898f901105efe93c5acca2fbc72fc61a96a13b6869931009da8b
  2f472914828908d85fd4806fb12a28b254b8f600c9b9a41ada526e41c8719ffa
  71a7638c1ed4b4d86972e6da7442d98a5a9b8c5dd69fa5dc5c76a11f2a439436
  c779b255604f2947205434cd8a155852864d009fc062623f5c89f3c381be153e
  0479b032240e1c762e67d81728993f14431c8b0b3d3bb9103cb0262ef34d02d9
  a3cef9bd25845a392320156784adb54df0691428d7b290827903abaa8fc009c5
  7881a42c09dfa7bd9ec8c3e234b9f107ac00b42964266fd615b25bd906a1c762
  a9f7678b56af6b9598e9db1fd1573f6dd803885b3907a0c4d618a6337b29f37c
  8515509755e74e7364a6b32447cba852aa396ad9863a8d444aa39b519855bd8e
  f40488776c02997033a4a6ac9520d898972b7aa49edc50d4b9143197974b1b3e
  36668bccc0be1754a263ba63ada761aa852717050eec3b36a46835828569c527
  bae503725679654e652520c5369fb0b862174110d5b36cd5c91d78c6d49752ef
  c5c10b8a6dd51ba20dbc384cc20a30308912644090c8726536a35c906a752476
  63798b94a3647de50caea55324825719f99d2b649e7d77be5e242a3227c89f41
  98da3c59e81c5f1b999e5601968ef5b1ca6574b2501c33383fbe92ad8ff5a2ba
  98b60428153b463ff32131c49b6272681dbe2299e8d292a163b903d7911dfc61
  afa104e01433c2ab322b884743d338be8272e11561e51a4d53d371daf430d41c
  997192ac2c27197385cd5a373bfc3ca8d6db042e16076afa6ac31abceea7bff7
  3915c42acb25077405438ba8989ccd44b05d4043f8a3217b05bf899c8651bcc7
  40ba9a678c6b9bc9313bc21a8a38205e079d1051a6bf1071f6a0a38f3a0db88a
  7c9415cd5af72c3dd247bd20b14ea0a1d988816f101e302c9bf3918839e68a4f
  19c621e446940305c0567dbb2c8f6fb0257d09727e164a021b562a1bc2cde1b0
  64dac144ba4f84f14ebee5999db03b2d892d629c134fca1457b851b1891f0554
  37caeba081814b029672b21c9a4283384bc93a8579ca5eb99067d84c0e10c3b5
  bc1d7311829f95458a0b40e52681b1c262112b6c7f374ea86978359c096dfcaf
  af097d520b10c021c2d0e0ab9dd8570d9b3f884448379367caabbbe924478f72
  b0470c7c1ed956fe4b791db29ac9b6b905a8aac1b904fff757fddb27348932a6
  560f4b776c2a74510b11379800b538b27114715273f43f9f7acb63b3addf3019
  66591b963979028449cef3802269c8f94282364546ce91957b509c5f5696cfa4
  9bb1eacae0219c963b802b35986a0b857c0144a9d1cab7d29d851970bda11b2c
  86811023b216d4930ca94f97d80b7b65a0cb7a9ada2b37bde4355c5b65c5ec15
  b1eb61530b04566a4299e91afbef01cc121f19ab90b705b5bf2e57373c16c686
  04a70238ee7c3f7e7d364957e5f4e32fa6747c811fb22b7efde99966fd0da372
  510c6e1fce1b25ce287707e5b3b0a2384e884cc6a3ac281fa6f5705d09ef0a82
  3bfed3af81d8e5a38bb914d2269de2a4e47a1d7cdc6d85cbc009ea787f2eefed
  4b
enc (1665 bytes, SHA-256 dca2c5ed53db453080df9de9e7d38191d10f8362fc9b47c57650c357ed99588c):
  6252bc46bca0a8fea250a751deef5ebcd053d86881cab58afe159028253fa5be
  d2fb7eca382831b2e9a0714629521466d6092509a0892e93d927d177c9b0ccfe
  66e2fa44f2f1426ce7148cab999bcdae2e3db25ced0d669c078772346cdf7b12
  fca942f5ea27ab175e74b861d1aac098384e848537627d21b64f460e008b8c5a
  15c6811c892d49a053f8a1c06a8b1960b4650a8c7f91ecaf50079e34e2aeb1bb
  45935cd4b578cb7a2578b2cd4215f803a02353d9bc83f096e2982b41e9e089d1
  58b4dade7959915d2ae7b66c9ec4aa9f5f85faa62a8d4cedaace187eef5da43f
  f523b4de139cfb7ee3edda8d2e45af7b591646920836ac97d83067a5f3ccc9bd
  f6b10958b2542a600dd5e27d51d3a3179aa82260b272f3580bd76c19d6c7f996
  0a04d72197904800a35234b84c50c142e68ddccc5a89dcb94491a1f03981bc1c
  4d033f48fb18b4da14bdfb64b4e2e9985f21d634e3a4a88ca9f2782a2f11c796
  32e23139b2c26d16de006c211f09493a7985e5eac0952a65449ecb84c2d0b7c7
  ee27c5c127851b9b8061f8f9c64d6e98650bbe7321a2fad69fa6ced8adffdad8
  f40dbd7122406211c09957d37eeab1721200abf815e66b0afa5d2986f66afa9b
  80bfcd0bbdd6b848a19486f5a2daff4793b54d0a1ab99593977dbf5619599199
  78f21d6b924fc19cdd54572b72f1f6fb4f765501b955dc833bf627684f367e0b
  b02232ef428bd3aaa20aaebf36861432f6b1eaa022f5db22566d0065cc78f205
  9f777ded29c2f7218c8995a988fc81af98b9d97551efef39b72b84cab58154c9
  03ff724959d286d8159d1a0aee218ede82edb148286f7ff8fc8ec4a8fb48fe91
  2851a3a677f6c27529edb36d811402a9e5658aade9e91df8c13765e41aca064b
  14397613426dfb51f7971c29d8d688233a4e3a1e6e1c96e1c1ec39b4d2c0fbc5
  258e1f363ce11c803183e4af52777ec4750dde7d499f4d8e1a69f78af8e3c2e7
  5bb8de85376ab29d7f3da499a8480196258436386151b57252d104a061112721
  b73ce1f2f5bb0334fd417d88bab0fdac368f46b2db22330adb6cd8e747dc14ef
  f8cef6353c94f9525f6d0c1d32ec20b7ec624ad8df4b5e82b72375bee995fad8
  c9694e765e2c5ff3d97e9cddf8848618bf08c7680f1a9f2cef663f81ad95f8ac
  a6855f8aec99157ce9758883877326d08d75872a549f524cc5abadc3b007f9ad
  37072376e97f7c7997b1548dcef72ebb751251a1f499c6d79bd4a6ce83331d44
  9aff880e19473fea5ec9387ff984f24d56a7dd58426af98203506a7d7e8c0039
  9144e91d9283e4cda4c3d7b7baa58bd7b58028101e57ef0410eb6bdf15aaad25
  949f0e4e3610655197a6b6a6d9941109828299c567cb68bd18e2359552959bea
  6ac6d51c181caf35b0f5fa0a6b075c3309bb06ff3bf36c6110241be25bb26b5c
  36b74059fb0c72a0af36e65e8ea7cd4836f79931fa72b0606941a7f1474cab15
  0b90ef2f7bd69b994e128177f387e6963dd7d5c15899230163b743cda48777fe
  95d64d5a61278e2375e77a556e0ee52ef944e36a141123d6d03ba39db4481db4
  0a545aa14b91bb14663d717f93d2db3fbf838c4dfda0ad866b652a1f2dba6bec
  b1f856e1583305447824396bd2c8eb7ad02c86c9779aec904e85732141bef525
  fe5c271ccb655e7dbc5f82327971905e9e8c52bbddac260500a8e7667e206994
  7da3d62405fa357a0a96a937fd6b6ab9b0fc52fec997e63819fb1666db67429f
  c2971f8aa53ff690877fe1b4c334a82c416822cfd06e2eb783e7bc20a76c6596
  990b12f06e3a597764e2ca85b14f511e63eee821338d80451d714dc8fb2f3cc9
  a5077553f121ae5edc0ac2e37f70e6454bc5bc3582b4da9872fddde5a0abc3f9
  81fb5af044a78ec102827bccdca891218faeb27b0ccde8fb71f0b32dda854f73
  7dfb7811c386c7d833d3bc81952b83b964dd61464477fb50f86ff5eb5b6f3929
  928ab7cdec9974cfb97086fdf21ae4fd0d137ccb825d45584b5cadaac383abd8
  d8d7b97229aea44e0985db277fc8c38bc93b520dfb197e5a9106c48e903c2120
  e12a710261db45a17d41342a4053ce23b80fdfd90278dc64e0f6dc794d3740b3
  4a28041f00a5b70e3c1dcc6e60944fd1cf6dbad0907c55b5501cea7acbce32c0
  2066dab5a7f3bc2c2c237689b0299e18269df7252eab5e543ab03a777faef62f
  04d1b38e73e0254b09c72a40c7a1e073dc3725a32f5d9de0e9de45d907b4cba4
  8c3e078b4dcd78668b3ebd5c67b1682aa5beaed5e02473d713ff3181acd63c98
  fde2f301e53c92b751c7dae053d7914f5c0c4633c0b16377c47fe22c64ec4bae
  84
shared_secret:
  226311ca7023793ede9bd9503137298e036add770ea5a6c46efbd17e2c1a0855
key:
  26143789a8c64c529d174ee0a614460bdefdcb82dfae5eb82821deb7bab61dc8
base_nonce:     b0dc993388b766c96e7a8267

Encryption 0 (sequence 0, nonce = base_nonce):
aad:            436f756e742d30   ("Count-0")
pt (58 bytes):
  3432363536313735373437393230363937333230373437323735373436383263
  3230373437323735373436383230363236353631373537343739
ct (74 bytes, the 58-byte ciphertext and the 16-byte tag):
  1af5c6176d191f913bb9a39ae6af2c5847d5effca2d794242de5464ef287bfd6
  d5f6735bab1b42b3d29a6b131a91b180b04dbf6afc395bdc35f2b8558db9c62c
  e54c81872b42d222459a

exporter_secret (48 bytes):
  5b92680d4c918985d6184e85b2696079047c2ecc21c19f58ed7bbbbed68a2037
  20120ce34ae2dc8aac2e992b484f3738
exports (L = 32 each; exporter_context is ASCII "pseudorandom0" to "pseudorandom4"):
  0: exporter_context 70736575646f72616e646f6d30
     exported_value   29c8d4342d91ac6b7be5167cd58db0d6f0db21356c4dda73964e0d1bcca575fb
  1: exporter_context 70736575646f72616e646f6d31
     exported_value   8218e9f4d94056911a6e0b46446ea36b02f16ed7b8f2d7333a153dd7d914c422
  2: exporter_context 70736575646f72616e646f6d32
     exported_value   9470d784dddfa4c994942dbbc6466d7bf557253f1055018a7c0e7c11d1f91b19
  3: exporter_context 70736575646f72616e646f6d33
     exported_value   d3e89c0a3ae9836c5de623e4470de1cafab694f2fa17ebb144aa2f93d9ad7491
  4: exporter_context 70736575646f72616e646f6d34
     exported_value   1909e2bc8d6d98ca41f88f000c0cb0722160a4263cee5e1bd5817f276248db54
```

The in-module tests of `crates/scp-crypto/src/mlkem1024p384.rs` assert `DeriveKeyPair(ikmR) = skRm`, `skRm → pkRm`, encapsulation to `pkRm` with `ikmE` as its randomness giving `enc` and `shared_secret`, and decapsulation of `enc` under `skRm`. Those of `crates/scp-protocol/src/crypto/hpke/mlkem1024p384.rs` assert `key` and `base_nonce`, the seal of `pt` giving `enc` and `ct`, the open of `ct`, and (`a61_exports`) the five exports, from the published `shared_secret` and through `setup_receiver_and_export` on `enc` under `skRm`.

### Vector 155: `wrapping_key_id` of Vector 154's `pkRm`

```
Input:
  kem_id:     0x0051
  public_key: Vector 154 pkRm (1,665 bytes)

Preimage: "SCP-WRAPPING-KEY-ID-V1:" (23 bytes) ‖ BE16(0x0051) (2 bytes) ‖ public_key (1,665 bytes)
Total: 23 + 2 + 1,665 = 1,690 bytes

Preimage head (hex, 25 bytes; pkRm follows):
  5343502d5752415050494e472d4b45592d49442d56313a0051
wrapping_key_id = SHA-256(preimage):
  0xa5aed69afdd344a7493191fd396ab7558124393ba2e760700e898db6e77b294a
```

`vector_155_wrapping_key_id` in `crates/scp-runtime/tests/test_vectors.rs` asserts the value through `scp_protocol::crypto::hpke::mlkem1024p384::wrapping_key_id`, and hashes the printed preimage head with `pkRm` to the same value.

## 25.44 Recovery Signatures, Keys from Seeds, `key_id` and the Signature Field (`09-security-model.md` §9.5)

The recovery-key signature SLH-DSA-SHA2-192s, the derivation of each identity key from a 32-byte seed, the `key_id` that names a signing key, and the 4,732-byte signature field, all of §9.5. Vector 157 is the vector NIST publishes for SLH-DSA-SHA2-192s. `scripts/gen-test-vectors-p256.py` holds its published fields, each pinned by its SHA-256, and checks them with its own FIPS 205 code: key generation recomputes the key-generation case's `pk`, signing reproduces the verification case's signature from its `sk` and `additionalRandomness`, and verification accepts it and refuses it once one byte of the message, the context, the public key or the signature changes. The script generates Vectors 158 to 161, with its own FIPS 204 ML-DSA-87 key generation, which it first checks against Vector 153's `pk`. Each value of 97 bytes or more prints as 32-byte lines with its length and SHA-256.

### Vector 157: NIST ACVP SLH-DSA-SHA2-192s

The source is NIST's ACVP server, `usnistgov/ACVP-Server` commit `3adf083`, under `gen-val/json-files`. The verification case is test group 21 (`SLH-DSA-SHA2-192s`, `signatureInterface` `external`, `preHash` `pure`), `tcId` 288, of `SLH-DSA-sigVer-FIPS205/internalProjection.json` (SHA-256 `fc63f0985992bad1e68d24a74b3eec2b82199b4a94b06ba7195b61c44ec092d0`), whose `testPassed` is true. The key-generation case is test group 5, `tcId` 41, of `SLH-DSA-keyGen-FIPS205/internalProjection.json` (SHA-256 `37e3005b8c9592ea602157e46eb7d9cd17d95455b9c5fc0c1a1a4726609c8592`). The fields are hex as published, printed in lower case. The external, pure interface signs `M' = 0x00 ‖ BE8(len(ctx)) ‖ ctx ‖ M`, the same form §9.5's recovery signature takes under `SCP-RECOVERY-SIGNATURE-V1`, so the vector exercises the bytes SCP signs with another context string.

```
Key generation, tcId 41:
  skSeed (24 bytes):
    d08bb6f89d7de5cd278a63db307e7b1e03b451581f4c96d2
  skPrf (24 bytes):
    fc2a0a9952b69f67b0d6f36f9ffb7b187b5950b1a717c96c
  pkSeed (24 bytes):
    dab8eb6860170221ce520c3a8eb37b0b1c5a2dc4af309f50
  pk = slh_keygen_internal(skSeed, skPrf, pkSeed) (48 bytes):
    dab8eb6860170221ce520c3a8eb37b0b1c5a2dc4af309f50895b8a319ca3fa02
    6cd4d8a1f17f91746c32f85522bcba51

Verification, tcId 288:
  pk (48 bytes):
    72c4b04645524868a874c3110cc307404b6f5370543985aad91ca74d56b75009
    4f5f7c535eaae981a9835947fad02167
  sk: SK.seed ‖ SK.prf ‖ PK.seed ‖ PK.root (96 bytes):
    6a457e0e3e954b41c7404b89e5f4906d06f6c66f8b7285c92a2f30b0a2a2fef8
    f67ece0390054492ac27c59132b562c872c4b04645524868a874c3110cc30740
    4b6f5370543985aad91ca74d56b750094f5f7c535eaae981a9835947fad02167
  additionalRandomness, the hedged signer's addrnd (24 bytes):
    de9170fa358fd9fd162a5ff799577ac95ba4df22f85e98df
  message (1 bytes):
    cd
  context (74 bytes):
    aeb14975306b4dc54b8da748ba5268e08510ba5b66c9608c70140c951b683c85
    d92b4d9e6f5f0ed086c6c0fae3eadd6839fa8a34e4710bfb4fb9d43e3cd38c0c
    878b3398baa2db0f459f
  signature (16224 bytes, SHA-256 183f88870b5a453eb1a82ab60955e1ae170fddc2df302b5217cc3c78f38ff066):
    06ebadf0816689ed0449909802d3d3cf6b08129ec290d135df61332f166cfdf9
    006af9d28eb2f618522113d45eab0a09f8f80a7d0fd53207c149f2f7a18fb488
    89e3b1707f5f7add66ba58db88f6ae519121c847f30de29fab370e58fd227aac
    d8c3e226a08d736b041e7a5241d9ea092e01cc909fde30347d8f929019592982
    db2a7e303129b3711a9163cdefadb1c7150f1ed95a263fd7703fb1da93ebaa83
    d007b364e9e396bead11f00602fc695d2056bfe85aca9d2888a42bedb00a5cd2
    c4e87191cb821d6a5154704971fbd07bd128eee43eef53747e0e9a863c2ac963
    50018f03ed0ce56d9e4ac5e035fe6167b29208a589690b760a1256db94f9e8c9
    ba59a36728e05900739c29adb1ab53b4c6293119b773028d53fa3cd39e2df1a1
    dc2a33de883d072d879c8d61d07d7bbe2d5241cb358911f32bce67021e24f044
    4d6a096050c0c7624e04d3c4dc78a1180cbfca65bf3b63e6bea756a3a567fe4a
    725dc1a3a44672a385edd1eaeac89e302ae3783e24534a7c04efb69ba5fdc88d
    53a5ab0976b11fa965d001b49b11659d8939274ded31baa7e2610a9a1d73e734
    8c24ff43f871338dc8bb9f6703f5ca4de5541dea6321ffefcd570e48a23fd527
    27466625f9b8388746926f57dbc6d9f3afa391790821aacb6360df087dd3b8d4
    e06cc51a05bb449ac1b8a7ef70f6adfd904d7f9316274e23590cbf1f6e192a13
    f82b3e75f5fc507264c5be86d715d4938c6f4951ba477bbf40ad0385f787120c
    90215fc762bade48990fad837709345a38d8c397d52773eded323a08b4110925
    a6ebcf0c91f14ef5695ac56b4731dfc186db13eabb46d2e2ca8cedd7c517f0b6
    243bc6091476fc1c03a9d33d8778c854a130dc542a87c41560f33bde53b5a1f0
    bdc60460254f557180ea54aea1a3f94a16b777ab4fb26f64afe10482af4c4509
    0ea7a661fd672f8f396023ad4a860812c57828c4d6f4fc36d900108e28be7650
    964cb1099b4165d8b8fd478392ca36e225c00afe6a8f960ea218d46d46ff3112
    9605516744e5410526da2851b826ce066ae2dd0ae1ea07fa0228c8f497fdd973
    7da0527cab50522e7d8a9e957f24870869bd463136f54358c2ffa02d5768be8a
    02683c916a89a9feb25ab926caad8d663351e4aa5649fd811bb583f9104adf68
    f3d8f14f68b0472a1c6231d0d4ffbe34dfa6c18ff0d93ec406569b5998dace82
    e7e55f483b24c9f7370eee97c5b94f275ad8665f9db20a6911c4ff8c732f93ba
    3292340510d8af1925185f2a396f083d0e0ceebe647d3c70afdc95ef10ed982f
    94a736185f8d66f415bc2e9b836070b17c42c646ec36b740cdc890a43e131423
    791f02803a9ea17d87bb785fb3ac25bb3470d1f12bdf6d18a340add80e110fda
    f604b09bc9dce9399e8bf19165837d01b53f7ce32644bb14312b5fadff9d2458
    aa69c0b8dde3c9eaefeb2622252eb65570816cdd2bc77208a242101ac8fd3a0e
    986d56d8eb6158f050cddb1b4f1cbf20a9cd59086406f84150025887a63208da
    7da711563316cf3137d91771284dc7c2a968ed208663d30e17173d5d3387b105
    cf596a05d910e5fca05541d3b6427902ae88bf59e0f654481308856a9ccd2087
    18a9f9ac5a31d7b3c4bf23eb4179491f6148cf453605df4e13673e867ab7101a
    86ec6b493c79178d85fbdbac5230b3f0b51cadf92b6516f95d6cf06a9db0e885
    a6866a8796e291d32968aa111cf2fc2f5f5341a2d8702d44ca3d5d4a351bb688
    74a57f4bf834eaae3fac7deba4ac0fc2a0532919089a077bd8dbc4371aa10b5c
    3998665cb0c9f7435f59e79e6b4c21e10dae469ee3101306057d99e679d38943
    a131e08a885cacfb896b4c29ec286dd7306b3806e9060c7964326dfd71888e3b
    ce921f8ee0b64e22fc0b7ef4c13f18d842e7a684de9d05e8e33a2fd78e70d2ae
    5b74e927636b6825dc1aa13c99576208f4e69cc40310854082c18df34acd6920
    2e1e7f4a9e1fc7b7a99a6403f2d6d34a4e21b718655603408bcf4565a9e35c1b
    57f4f84421a009aa98aa32924dc0a32dac95909370b1409db1e87c066127aefd
    567dafcc448310675e8e03f8045acd7c275d9cc0ace119632fb641d17a438ae5
    4bf376be425ae4540ebf367e5c8f48964cf2fdcb04984c3efca85cf3a07782fc
    1191a4e77601e7762182756724f253ea2ea103c8278625e43d7da7c149858fc4
    b48d44c8615ac81ea64fc7f77a18edb91073c31fa53e18322d4a24d518ad17b5
    1a03cd2c3899ad9f18892e83d4103041b5bde9bc95ab89ca91e1c34b440ce419
    3fb63265825146dbd1ddc74a6f3266aa58c70450933f09422ef489817d9585e4
    0980ef3c85fd00a4e9eee5f5669d2002d5d777b3d34c4b4ba23b948c03b122ab
    b8e471da50869ad2221883e0f9e4f7e5ee9ada9dce678e2df18f8f4e64857862
    f9cd7882b94ee6ab3d3661dc930851539fdb601e7f1498bb54596368ca2db9e6
    6a660a9d3a5e08be566e9a0dbc11b42a9ab87eb96f31971c2adfa05be5df9299
    b1713c5c1ef6d30a882053d4c6caef991c316c0be64af8a8cfd6c002479c46c0
    756b69d3370798f1746b179d059cfce8a8ec0a8dc5f36b87e91e72357859d3af
    636e6fca828415b760064a06ced4bbc220b84aa067a08a8ff8cdefc3b51078d4
    7c2d281b69a742f80d2a20389e03ec45e79f621c8b8bbcc59c0aaed4f2ee7d80
    befaffa2447bb36e9a6f6bd76954708fcf131484825bff9cf3b2361700ed1357
    5f141d8b155b5017960692a1eea074764a08db2e8352eda865705fdae521dc91
    81fa37c3979bac85a2ea25c201d05bc6cc277284ddaed8194ce0cb5e63f7dd9b
    2a7f23a789ec912fae7393bd7a2a6bcd4260fc27290c4a40aedbedfe95616f1e
    99887c5b67aa80117411e637fd9d30e5d12f1d5ef882e7b729ba1fe56078484e
    22b7aba93b33cbff290d9894b210a1361035cbdfa412c6261a1fe4829b6f8769
    3e65568ff42d097789d5540ab8b657898808b0fa4a47fc24ddb35f30878636f3
    cddfb5e119759c413336524d44b57b7b47b72509ab9e19d508b63eb6ee278715
    040676386f22f6fd3163c8fb16656ff96f7d2ece18e52e0a79f5f99f3be3b56c
    2fd3b35784c871e725c5071cbad102f58278c0e236346dcb119ff27a0489e2d8
    80f28c33b53850949a5436257335b3090f6046254ba148ecbafc33633204ff8f
    f061dfc17ec3df0ab14a77d4e5f02a95c631fd16aa3c339ea8dcb5498b36e131
    b82f48707839c0f701e288990f3dd45a1fd2c6356b71a23a2b676b4a7f9512d7
    cce461c901eb7ca30dc528bc5008d117b22a701331390b382abda0e70a5d546a
    9658ed9c893d7d9d1fc09b5479a53c2a8cc11e52238c270846dacb0fdfeecd28
    bd7d5d3e2bd27fd2fcadf24dad41d39ee424d0de55f4a735ed1f159c2c48d73e
    06b367e2ae4d27286782980c8ab3f9a0ac618d2e96495771bec56f26d16130b9
    301b962ea5f56e62e75bd483c4f84b36609dba19ae6d0b44b8a4d53b6456483a
    ac29337a98ff13f1e3c0e48e2b344f6ed457b2528030a1d5478f816be54e2ea6
    733f2cb6ca7ace84ac3329696a54281f83d0181c8cff080db628e59771d5b03e
    1e598e5e0980e0eb1310e221ef2fed2c19117ee9ee1060f423b64bb2e01afb28
    d6691b07d54bbf31d47f42c0ad85acf8a088b862a5a06f5aece7e5949fb44a19
    878a299ccd14501089281e3ad0f8c4da1e3b2d81a6ef7e9b62f3b8280c7a1fbb
    9342c8ca0e55644179a131e93fe003deade5269e6bcf038e7698719f63a0a6fc
    189fa2fa8eae78dcbd2278d954520f31988079be62d86e2d107c4c495310d5c7
    1a7753e1643b334a392ae0a84906003a7c45574b239737f81ccc5fba2c210562
    8b57d7e168598a459f496785e81ef159e035f858e8005df393b5b19f31faf7fc
    e2234949dfdee30ba578061f8cefdcc9b31216f85f499448cf1b9504b70bbfdb
    96d661f71b8fe571b426e9c731ef797caa8c8ded20399fc2df345787bcbd6db4
    8e12cb254fb78a0cf62e9cd2d3b315615330211f1f34918e3365e6a2069df74b
    3da65d1b3a520ed8128774a59f23da68dffe98e96126008fa4dd4262eb1194d7
    d47d4c5111f29e17259f41cf891145330acf0c8c90716b2c826b9084fb0c54a0
    5f7b66f307a8d7de6ea47db785ca076835f14b2cce77fb1d50ea6816b1eee52a
    902b886ae365055a344d735240ca371600d6ab72331a38f47df38bdbdfcc7cdc
    9af92839b0a51ec4536c7b9e81ab2e38628ce5d7d01fdc86f7983dbf4466735e
    718412ecbaea4407de55d412a69eeebb32561b323e3a96b6bfdbcad45ef4cd0c
    fbd65ce2aaf2fee8498284418616b45831f7e5718b758f11c0085998fa3dbab5
    16ae215f69197ce7c2f267c8342157f8ff4729b79e8f147e93dca551c54bf437
    2df23f19973c84a46b4539a77cfe336a57752e26f5d2bbcd60d4785cc5b932ae
    da4b74ab2c1cd0d1e22e842e619dd2c1497f0d93009f00749e775ff0f8caa82c
    2093f3275276a39e22b017649182ec88f130cbb4f422c1b205ea45b4c981497d
    4a1972976b0a9ce260f9eb1464a512c3323a90ad0863eee3cf28348f42b4b41f
    842480d59054e331885002f26a26839d9a4064323b682b7cb2c78bab67c06999
    b6fe200b9d418d91b852d4a9b550c9d74f88df2538b09b0380a72661e2b5c650
    4ceebf907451735bb3f5dae53917b99674741e82b474f762579b628767a55569
    e11f2a8cc9ed19985e714449dda5706b8a87d78e40a83bec6b4bce1c6f826855
    de9ba8f853eb73a32b4afe76d901ea3d9ca14484527f2d07a025aa3d6669c2c2
    ff765a1c3ac9ce6fba938f6f20c23267c7060a94a7420d429b136938395c52fb
    c0256e9433b72f7291bc83fbe85acbc3514b8da0b3cd9e30518704b644fd4516
    184646bf9f661a98ff7e1962e122959a59ce4e33833544b8674959c7de4e3b1f
    c85be9db0960d291129f59cea1eca7d74c0d8d25e2aaaf30f28db5eb42d23ed7
    d8985697b7e0dacd518916bbf00bdb3044fb67f75bb70a79b52cf33e586f418a
    f783d50baec6e80eccfb356ac8e22207f392b66b09f246c48b0f275d11f07889
    5c8407e842a2ad7bb49a4becdde461141f7f2acd4d91ea908506756a10dcef22
    60373ca13f88789c7f3c1e041ae148d80256ecd96804bedfc97b974681890b24
    1d9b701b0c67b64896f658bdfe9506ed02c52c7da14264b9449147e4260ab22e
    265ffab1f438a58566ca549fc5e6744be291c308abcb4db6240aa1783f976c59
    de806c4c14f65e28919233e22d35b17ab7a1e4c85c7f67f38ae46d931cd851d7
    0e54f58cdd4a3eab53372b4fc05e552bd41f362106b69bbbd0b6232d9767fa29
    86d61c983de76fa00b4aa4a0e03c7b0c38bb111e1955e0fbad81a2e5e37d4505
    5084af96045689a1b77ea8c226100481eac3a5604bbced1a07a4d56b52952d37
    b26c5d291639ae39d3de660077157d2a67b6417dd69cb0db7bb1059bc3aec085
    9b68f131a276b4867d52b48fb67585cc5c26f61399e525c2f2b3c4625e9e94c0
    645f624cff49db8ea138b56c67afdde16f65bac35b331eea783380f81d9aa091
    9b6f309a5ed79268e11b485b5d3d5b69dc5036407e6870dbb47cd49b9de894bb
    c93386eb35f0e19af32b374c73fb70b04283c64e0c27c996f40adaa56e337961
    0ba1f6370170b7ff0ea394482302a36fcef576210ba4df9de8c67d4e467a1a8e
    7599648b6edf6e6d89089ce0a8041816337f71d2c775a5659b018742042fb64f
    a1cd43fdc261536989fdd5ce21f3412e2ebdfa80f4626004f384861817a1c36a
    7994205655447ef33d68808946e275853e0638ef777b871e0eefc7bfbdaba684
    db58311dd4642a8f9ab81512cbfa622c8b065579137f8f58570cf1dae2b9518d
    5a089f1f5fbb8dc5f72252c503c229693f6c03be6a0e4d52af9d1d5d5e3a5c43
    7d5209ca7519fe80664927b742d01ba9614c93a0c4f2c2a66127473f9e241abd
    c79a282d8b36e30090029a36989f580958a2d2c8ef8da72ea23059db3acebb9d
    b13f526c376164faa0b8cdabf8da48b4bedc8078581fac4af02313b89b47f5a7
    163593462cb602f82885489b4d70a4fa46b8c53a5059f9e393a967bc7f80a080
    9237b844e3f22f59b4ebe790da08b97e95a756fe7640ec51e5c35b82e8c0801e
    2c040ce17a669cb726b63a09a6cba1e4724cbc3073d93ef5c21ddd039aaade8f
    5d69699617265777c6ac53ffb42dbe233d1c7d0c66f65cca659f236ac98e76fd
    757b0ea6a30ab739f3ebe5d6af67f8ebe037695d0e54eaed22e1fbb7dd0b3435
    09e8d6dcad9dfda48f9ba9c58dfa8f9c3015ff4d64513e049cc4e0ff1a80757e
    0aa91087b3d1ad2404569df94e815e6821045056a388e72dd898629d9bb50cf5
    1a425b448e5ba3edb3285b22ab4f1a2cb112b5ba61a25993b5cb4319b10e7bba
    4d396f19e7a670bf31a08cad44ca06bfaf31acf6e873d69d2f82eab57013b444
    eabe707d1822be5f9123bf539e567b2731a2059a5b1132eb60d9555451184d1b
    f9afb26cd5b75ca74f3d223384ab325b72eada8f58ce37283ec4430afbeda8f6
    13f5b73ce3449920640a59059b38c7951e05a3125448427ff9012c4452fd3887
    d3a892c44c31673a3db587b345cbf61315b5f227c37544bfd4934ffac35bd68d
    1c6bd430f85c25e1cc97bb9632cf99aea56c6f53f0b31b5c01abbd6762e5f802
    ab421481dc8ea1842333ea95b818ab68a779d6858d0cd33c75a3a99a3991b825
    0c320f9174729aeb30ccd85a39da4b58da45def7034fa682ddf77d4b93b66d58
    385583e479abe2a40b55fdd8ab657b7f2ab603d14da963008cc500550ca5082d
    988cd58d49158e13864f8b1c562b4d70673372f346747c25af67211c60ca9c70
    4d4cd6e691ac702fed398362e7b9f524095ac6cb2f192817541c1ea4f589d476
    e69df35eb9f80a884d5326152fbf75dda4da405cbf7ebce823acba8e2408645a
    47acd624bc304473991d997750e046563dcb43cea92cf012546b21ff572b90c1
    8d5dee66dd0d6f94ab47b21b96c5f64c85a9c060198ef2bdacf757d12dab026a
    d862309b7a9943795030eb626f5c296fecdba92f744632da7c7357b1e4c2753c
    ad49baf9dc2476f3c760de3298cb4b46b6accafb9bbb27e81a86528176ba8fbb
    91a24632f9be36b59b7c9d7698c745b1a6546c5188727010a0ce5e728f2132e8
    ab01565b092fecd1be3218244a2a9d938b31684d2038861397e5d8d74f46dcb6
    e2048ea3d085d73b21de1b1604f951a5601b4a2c2b17af9ccb533146d9ed1900
    87da5726be1cb82a6014e8bd28e819403fb8aba5ac47ef122de345583d6591f1
    bb06b8654469063a8b9d35928d882e8f42ddd24a9b467e9af110e36bc47d584e
    c703709d3ee19ff04c89df1000ecef390010e449cb0c8b6514036b9551d0bc4f
    5a008d641784f6fee332b13169375531601db3ab911b721f1906b50ec031220b
    aceec3d35633f59c7ec571959cc6e3e382946c3aa4bdefa006aa7772307b7eaf
    b96d3c82d4b188d4abd8db4e08ade4e218c488ab4c43bc8ac546ea2926fe71f6
    844457060415cbd8cdaeec6d0d4b9e3493b8ed47c97ccdb5d0d7833abbdff167
    f40d3129990ce29d7ed5885b235f1128c657d72534afb93c29fd562c5aea8d1c
    e117075c39e6b03d25b462a0b6e616d123a6af9c5731d2d19a30302993033471
    b380dabad24b77012c579e13fd3127ed513dff8161dd7446c33e7362661ed47d
    441a4b5c93c8b3c9e27339fde0da851e258a84a53548977fbaa6bafd859b332a
    914cc5445b80878c97f68c64e7180d903ed55b1e3eff27776cbfab0eb799f16c
    a9043b9ff6434420264538a15d782f357f1c854a8d1ec78b71ec540395332692
    7f212ba1c6c62c360eff696b43ca49574c2e72971fd21f9ddb1382db7630b6ff
    ca8161693137e96b15d0557f493169f04bd381efce2ffec2cb6e91ee7de51cfe
    2d17026fb499d0533e606e445b7381b9cfe20567a6b83605bc0103c7c99def75
    cfe9baea1448db45a545d372cf66603967f21e2c803393893f32f6f4f2ae64ab
    6161641ab8c1b33943e64248e41e74d9ec9407cd1fb348e4c870f31060b00ec0
    4898cf0337b26b76da11f2e8b24828f63127d910c8b66fae1a75abd116033eb1
    ad42cc0fe60e5155b0c87b7a6f51e04b3024e86b3417ce469b6f5bd938f078b4
    d27ea20f583388ec6f88dc5842d7e2b829d7d69db03a6d7f5c4bbeba577f7270
    9b4deb755716191800f75f30e04a28f56329ee593df4c73c0dffdb0ba4bbe5dd
    8e6ec72a377871a0e43be335e74953fd8ac53cca69c83d9cc57d7b0a76e7e778
    809c24825a2035a8872249d2580b149cb72999b53a883e5c1ac21cf8883778f5
    a56b2fce896841180d9b768f0fb73bce9385968097c9f9fcbf781dad2394621e
    ce13365d997b55752263a3c934394fd5a044209967b30f1848136bd08862f136
    d49084342f0a8f62955622ccbd06a657e220c759afc17199f5c56ed56d39b4bc
    b42923e7bc166b39eced20f4fbfe861beda807cdcf4c01cd306fe74288d87b0a
    7335db21f77e36864e72680e7463265ceb3bc9c5d18442790647317b80d5b576
    c27b2c012a7620e30cb3b41bc6659ba9ed762ebfd8cccfb72d87611a5b432740
    8072ef39dacac89a4539eb2284d02f0d5d48280d19c91dbff67bca024121b8ec
    8cdd7b78d5ae3fa6450132cf4222441dbcd5b9a7c485918fc9a17e4ceb379075
    47a67b812f7fa5cfb283fbb308667898a6e02e8212a9aa1df7d9f5e04f58ac4e
    d00f1d3936b15804ed526b634bf99899ce74789c781c27dba3f7a7c303f9c09f
    080bfd37e525b971402d93540d2e8e2dfb4525d4ec8787255446f2bfc2f4f776
    7ea5da21a16d79ca5ab1b9215b46efb46779d8f089b491b7f2b28024fbd4f959
    e0750a33c03e7b19a5af3eb768721183098ea95d2c16e8c374090a64c24c129d
    b715c186476d8587dac4a79e563b7f5afcb34331cbfcd42bbbb7a2c356b94fb8
    bfff2b88e07a5e786667e8a912ed061b2c265eeaa63e3c7f65cfdcbe8c9d9be9
    31cf47fa65b2794f8efdda7cab899513477f143a65c65fe2f373e304a4c404d6
    ae2d598a0293bfad58f2814ff649d65dd4ae543e064c29138660aaa1b13bb914
    91509c55d539c02443ac8bfd6cbc6609a2519d37b939359d6bb257fd2295ff73
    50f7b6cc593c775b34a117dd3cea5640b4c2d1dc6b8d9cb187332f4c288de7cd
    ca7fd398c384be4c66924fe32b85dc31885a5c4d1454e28bcc4925411dbbaf3a
    bb5bd602a1499dd8e8d46e51e909c918eb894f44a8477b0d9aa3542ff9bbaa01
    570fe2f0f1fcb1b3cdd661eaf975fd5f5fc5b5e3cc4fd2bae0411aa80ad28af3
    6e9ecfbe3c38cb800dff3de967510252970f49655b13875bf15d4de93d3f9a74
    08fdbb6abaed7e075704f2856d7d0f3c4709e4acc164c06f3ae391428954abf2
    61f1f8b748bfb8c086e6418b3d64eec8a9f4c0e3598967f6cf3e452a2d07236a
    c10c93791ccbb6eb6926c6fdb7ab427897bd17d6d7f3faad4e3fb48d31568621
    9cc5b3f2c0f387ec9314b8b391464110ab67b1b0ffb74cfdefd6e311fbc62ace
    7915b37b79f90e68a1d75bb6c0c6b661f4b6d5fcc6e799ea85d6227415ca086c
    2d02c5898c904e27c0f11b55def01c0d5e0dfb823faf5c404efd91e2e0375bba
    7570cde397308665936f418774c1c539f9d1eaa5739ff823d2ad78f499518423
    ca5d1a3480c42609aeb47fcc2e114feec1c60639ad60d3d6a15e78b984302ffb
    7b287fb28a2f76ea7c745f1e64f29234e94c6291820d80108791ee933c0eb9f6
    9743ecbfa8198fbe83e5ed2f2760a2648783200994b3fb463b6850dde17ead87
    70166260863ada49ba423e2e1905791ad2e82d17e1a378c8776def2a38ac938a
    d65823d6cf9344bdb794806152ee462e62057b00c695e2c24c61b8706dfd8aad
    a438f339f9dc40a6ae5ab2f3336614973cb99c5d452f2b74cf8d75ed25abfc6a
    a8d27275fc99d2f4e1b473202b45670ce6cced968793e64bf23cad3b6ee22013
    3d42fdef9cfe30f7f141386560f13e79e38f9a2e56e2a25839cc08ee87a9b062
    63fa14a09a2ab9874cf4442fa54b1bb51a7169355c25aaa111dbd03fa0b2dffe
    dba13d680a0bdd2457b2a5ff79d07e77d3d2dbd86a4cc8e88468bfe81f17c095
    2214cf1d119907e7e8d030eee8467dc3b2a26aa0e74193355c4f4e4a13d95ce6
    eab46e362f94430fd77563669883399ec862eced09885e39ac8bef01bbbf7f42
    5acaad36732a27de3281d73267cdec3e479ec5ca7596466d4f20135adbfc2590
    775bfd4b63e7465d88f5faf402e24a2d0c7cf29f9c9c68def046b61870b9fea7
    f7dfa40e76743fe036ba2bd4d00dbe70003efe0fb49583b41f10db5ce49d8c0f
    3974fab0197c7f45b85efc6df50a975832afed90b2b0b7824c0e58f6d2abf4d6
    1e63972e1e68133f1c66b537c11a76c6e0748feb644196d3181ba0759536004c
    a1d5179c0395cd65f3adfc1d0752dcf94c7eed0806e110ca7d698c5c61aba47f
    73e8cf3fc5c764c4b5cf548672830c3c1e0b7a685d2c88b2fe627962cbf0a2e9
    f95bf474c88483dbd7d93dc9a46406a3e239054359d453532d62e5269ebc5eff
    761f54cf2bd223de0d11c1f0fef26e108c5d1017c7d3b40fcf359fc16e500231
    e6bd5313b27e9ef5675b36cb2cebb58e83fcb73bc862117ee2b0ffb1abf3c944
    1221f7ad96f2cb4610d4b4a8937e73f24d63e25229f6e9ad71874426f0510708
    f1e125e2efc2cd0c83373523f138a05f2d0c4ee5c8bd6e4fa7f6952f6cc11bb6
    88eecce09ad993a96ce80ef83b3fc0b76824c9d77f31d772edcc1a4afdcb1d8d
    04785ea5b657df5253e34af67fc599d42b6533bd59ec87ac2666afd9008f5dc9
    8d2b85dfa2be61dbfdf240c2b39c1a8356f5d782125d61136ec693c245b44f70
    689ae76c49e1ac4a5a3a41c776a5df97c24c99ddc07f83a651e49f3435f3a131
    000ba5515b6ab54c2fca13c56293dcfd2ca65de8baee47e2e90016eb4f272946
    046bb3dcdbf48245f02142585f72e7a76da6329e7496bd93edbefc6c07853e78
    a95db9dd120760141cf6871eabd3d1bbbf6f52dd01e7cf156d8da11cb78dc34b
    a8813317ffbd0c0cef46907d0e9c393f285159344885179691cf44282e43e046
    a7dade1522d6fb40244ae57be6edcce653114583021a5a66fb74e4fe5b1db45f
    916036c706620b58be4299f58b30891210f64b4ef37467e850a94be76743d2ae
    4367f62a0288386f071e2e7a7f5b5795996fb7dda047804da38ee088dddac308
    1df8e9c1c04c48567476b2fa8777a36c34927e89704e042c4789aed7cf805c35
    86463e88c05017bf8f7aac67429e98b0492fafbac518a8d0539c09d682e65717
    59a539a925582215b860af490aab1d51170e5f78f70823e72e1973b8bc289402
    17a50e6cdd7ebe1c56a048c0bda9708e78e053d1b7271f2e08a54284c00b0701
    e92f7c47a13830341da2296871b3832e558ab949f6720c1f611f0e752e2f9d1d
    d427e06fe9926caea3a5aa65eaeb2c7e83be0fcfc5b6d44c09aea347a5f0b22c
    879fac4ad1ad421241a4ff2bd8675ff982030b3d1ac582119fdfa22657667402
    976e39bf6d72bc86076ea1dfde55187586ea629727316a9f0525e22c7594288f
    30b5a0e3613d4d88241ecb6c1ac26f2480f56331b20d3f966b2e02dfd6876d74
    e6129d9d9d80265fca98a25ef14c040e3738127a4ce8d82e6ce18aea8a760653
    87bfd73887e10e4ccda164e96b2eeaa66d3bccfc6db291485588c6fae67d42c3
    db3a93c1a75672627ca96d0efe12463d534ebe168d37e462aa252d79f9eefc07
    e11a8a01bbf8abc6bde69d1148f25f435d985089ae03c3fcd7031c91b797b3e3
    38d04ab24371da6c31dde0ed33cdfa81565c6444e78a0bdd994522ed16ea6ab3
    d48cf7e914740292d3d63a6023144b75812bca778207ab72e69d9d2cf11738d9
    c8bdf0994e67270de8126dc5a315f044334a9a0a4043639c13ed8aa7fb5091c8
    74345fa2c286b4e8837897443d1325f745e8a9c4c1b4642b6ed6ce943cedfd36
    637170360fc599d7dc0a7dd7b56955f4250fb9751db26d6be22f598f16dd2131
    9b530ca1edf52471c914c61ade54e747f70b8b6d51524054a4ae904a5db906a2
    481e111b1a0e508c5e3d09753c23f61ce8bafec48b04c7eac3fd59713a997ac4
    39454887edf32cb660eeeac5e3513a34676bbceabd714ebc9a25d07cbcc59338
    08914c08cc1aee579f27e4d3e3055eaec4c052cd3d20771ce45619436f6bc2e1
    1ef28f16aae06643a92cbd42f0e6f4b4e68f04e29a08d04619d808be53c8a19a
    e640589f44675ec5e081224d6cb18f1f8c9cf5ded122ff88319c74b14adf0163
    9260a1ce10f98636ab9e6eff4101cc3c98c3c6b4ad347e06cdcf53d673455795
    03af02c80a5b3b68cf3f63e0e8043ad3f90607a28edecbefb1d8c9e405023d0e
    b0ac48f504d5e2cab43c02af3e2212f98f974c0b50d541f078a3e7128a64ba47
    4403a58e6678d9ffadf886f7ef99ad64cafe20c203e0dda2a1248aeb1f8d70a7
    e281d314726136cedc736dcd17a0a464f0114bf70ac9a80b9a595bd7b71628af
    7a39198aa8354735c8f76b35a81351d4faf21918c34b434ed8b87f90ce8000df
    e5814657eb2e3924ce14b76bfc00200cb3d73fd9cc9c83baecdbfed46b6f8211
    53590da45df7abbfe7e87ed8a70e55ba964921f1783b71d04520e3fff8bf00bb
    ee54e05b76c5b4054d4e5c34fa20d1f4b8b147f0277ce38513508f5582d2e916
    37468cffffa18736e8139521d72ff4848aa6ae4b0943ee8ae0efaa15eeadeb46
    66fff15c95a068fce8b652ac81f060658d59c67c6a903903620c8f14352d69c8
    df0e2b018c696521c1224851ddf896688507ef515c818da102d1110306c8690d
    5ac5f62735a755bca8e1ee1670cb2f9f14bd8582d084606123830687593e00cb
    82a334c5dac59161dc64c2204c2e6b9d81fedaf0880832524f48b276e29f5430
    c87aa35d4ab7031fa66e985252e0ef13f63ec1f3bc40827385e3156f6d647f94
    59790e2800005f62aa63149ef42ffbff2a82bcbebc512ce1838311e05d5eed2f
    39529040f69d45c7633707caf125736a0ac3934ac974ac3c6267e4f4be835feb
    6ab698d3192fb78c14bfd0300b5a05714c88a4af9e971fb3de80d59cddcbb5f8
    0622bbf19c5a848c1bdfb4e6e59d00ab8317f81dec7509e70b32a58e11d16d61
    e71776142eb3bab6f5331703dd01292a7be70a4e7a7e232a6f025bb16df2218c
    7655e55414ad179a2cc67f7c5acfa1154e383d4efcded69421bb5ee07a3b19ca
    050c352681e212a93cbbd62660209f307c1d754b908e2ca3774825e80babece6
    65d1b0f63b40cfa1d1e26ceb8ef3fccf0c161ef705a0d493d2f0cb9806f1707c
    c37c7add668044819419df6a9a928f347597462064db9a2a8dfeaa36ace1c19b
    175724992705bf333b5d86a89dd1b3118792defc7e778b756f8d0a708fa47572
    ad789ddf6059567733e3bec053c926c524897ca09097e8686f3df77118237450
    ce3ab1aa6f7290d64898f0dc100d8d0d17e3103490cedb0d1d1e7b6c3dde3c11
    56d60902cbc15a93e30209eb10844472f5c9913e1cd78e14978e0b6a77c66b68
    c821c54bda0e032d54a5ff9b0f03b1def4bf1d29f51039ac3b34502770d1ab4c
    db3f6fab2bd9f4b9eeac2d54b1b534302c1e66db7ea381e6ed9c88ae560031cf
    bac45ec7b47307f0d0a1d9f433da36ab33f835b458982f83ae93a47cbfc3d4cc
    d3ef63e287ba22b257b5030a99fc70748a40babecf701f93f3594193d5130337
    bea22ba40e62a0f6fdaf68d0a9b1910f535c9377dcbd61b76ca788bab43d696d
    5f52e61be61b6b35ddf3534cde0924f6e83ad09ad324e65d335d9631c24a29b6
    897be2baadb715f011503c47228d280137a1e5abb7fbf1cf39426fa3944d7ffa
    0a8fd1de106e2ea797c601a7b594ccfd4eb5c1073acd171d73beb0894ec43081
    4366acd8f2a45eb933cd36aa9a5dee115a893f44860275cea350c7b15dd58c85
    aea1129326b1607d0ea368a1c37c9630f492302a4e8cef356db18e758b44801d
    ae8b708413eee88693b6aa662956a48b452ffdbcae78d1aba06e172c03e7d749
    c4cc9523b3849d30f26d258bb7f5c13cd5652d74dfacb8e063a9cd77df8c260b
    1d860a9de999def020452bd25f5e5a9834ee157e9b6c6aeb00d59b09fae216a3
    bae1332ad93544bde0e05d3d33e8b9b970321ee61121a7fafc7e6e1d87cad196
    87ee6f1719a793c9c061de1a8b197a1f8f54bcadc315e84997a3a13b0f41dc29
    de181e7878c6a663df66ac534382dd2cac7796f1787ea1b4a9d70fe399d6ea48
    0ca3ba9c24952355e564750add14e1e450b5ff4048753e6b64857e17b9479ef0
    82a4509b7a8062d754d0a12daede6a72de6480c3ae2a6a9e92dbd9a5e4b934af
    5ee244c1708002daa57c41d1007f58d786ed7897d2ddbbb5f3ac48c6fb8a71e0
    06113edb40d2cb1b1a650950d302730734d558a7332af769685af62c0f3bf60c
    188ea598f4bd2e53ed552e2d4e7ad913d8a3158b664243162110dde32b4e60df
    b0055d4df1b53edc7ee4148893be587bdbaa45e552dac2697182c183e24a934a
    4f0d6f2e2af903c069f3cbf2efeb8ed5ab843bec942a721c70b4b8a155f9cde7
    404baaa41542fe71b8fc6a93d71b2b3266bc753372cfad5e7ef255ab292f957f
    7f28f9888042782781ea10b5036d44ed06440113ad47eeced2a1a630a542e5e8
    e6326b0ae95c8ee6bcf7340e16c10a4d1a23368358c06982457c55c12d123abb
    c922ec6381d1f3ada7c5e00873074c59970ba31aab905f27b17484a27dbe1f1d
    e8ec1386688bb8be8f8037ae6271f7500c0eee481ec36181cb2b11b1a29afb1d
    0e6faaa7d202592bf593f75c2e42a77d47a275667f2d3dd9f6fa20720e475f4f
    f0952ee324ff518d966dc7525cef25cf81d9b54efb09133320a0e986d969413b
    57b3931ef783b246a76c5e3f48add886e77d79da86d67a0fb4a092de9cb04e4d
    db021f6697eebe39e77d7e3f891f356e1bd630e3e35737864da3b597c45d0c81
    10b8a2e00c3744e456206c78f8e0ac3a5da63237521314e06b13a67d03882d1b
    37626f1e6c0ccd4362f343e2b4398b49dbddf7332599701382f651328988a7f2
    0c2bc470f1d94ce75892ec0825eca20cff832b5b9bb54f850ad6ba707831af07
    2b00dc97a70d5c7289d6522ead816b6b8b17f3b05ad5577d04ccdfbfca93fe78
    cd958b5e810b1cf15704c1474ad9113be22a9291950676f187b0f1fa66023519
    af3403f3844708a1bebf3561aaa84aa9eadec3f59d4d9d15ab17e44a345f6bdc
    12f86f5b41c8a8c5fdcb1b6f469355df8128ed6a82550ef345b0ac46047deb33
    9547b15f1182b711eab7abdcc741faefedf82898c5fdb414b4f0fcfbff0889c3
    5b3f93fa4440f53bef6e4f2ae382b743b97d56c49d2efd64eb3396e92390c253
    5d94b9dd4382ebdc47ef1ded81bfb2b8368dfbca0b0295f5ca92322541299440
    c97317c6728b5a7fbbb57c3165e35462dfe91c1c82f04faf5d0b6e4613eb7af8
    7e71f146c3614f79173c4543d3d5e127be0b0b50851957f1ff984f2a881aeef6
    945c67430e0540b8b14d0cf4f5854d0713de9922c1e7009434f5631fba4c9efd
    2b22a0820135ffcd7883b714a2bb8387091445ddbd3b55226b2a96e166b3da5a
    3798cb0f10c3117f0d7d1fb671b4c42691e29ac242f46740d7365ef756e7f595
    d3db1e9b2486e01a6b4a9ac4df07d29c5221800c6a85c0b14bb8e5bbf3372158
    6ed3bd7a98699bf64ef3d34b985c7c179791aa40b925339fb725f2dd10974820
    356ce32e29ca387d445c65125a61e295243ce92777e7972f33576fe02fb204be
    3e1ef74eebf66fb74eb2e851c4c2090291ab8e8c0a3bbf0ea1241fabaa2f1764
    94c44731b1f25a21bacfff941ce4d926f69a88fb35728c899f5eebfc23706a8e
    58c45feb7a2ee9d736ab77e9620a031a53388db3a0e4db4c0ff337f701665658
    348987a6b6407c17ce378729726fba7b66f408afdc58d2b287ed8aad157fe5c9
    3482f1a7c1e4f142e46bba6b9496c146f21dfc31bcdc165c5098f0f52b15b4d9
    77a43182a5b32763d767018f4d45ca40a11b91208d81ed2fc2cc9dc5a7fcbc7d
    005e6307753faea197827e2f4a9bba301f4d429f7143ff20c7d9f6db49c18cd6
    ae447ac620dc39be581fa128a5d04e0596d2031bc54f5e2f6da17d7530d83725
    523274b3189f92438db0e7ef28b5605cd950a25ba359d088b5aa28a7a11c3d21
    579de0224973513ffd7f9ee380bc263bdfcbd79eba309cf6c1ad9e6c0649b2fe
    049147eac3f2221a9e0f725e23f91f762cec365048c8e7bc2bb6a7f51a8a13e3
    2465d50614bb1a888010ec86f712ee4e4fe0fb82703f973dc924149fbce43b5f
    fbba72a2de9d032b6a15c35906b0674544a95997bb75a577c372726d9bfac44e
    d5f8b8df297467a44b4f5f262b54be8f81f61793b792bbe3f72ad3d7f3b99b31
    24e52df1728d6920a72c73e09f4dadb601b747e63a8ba0e64da72c888d302724
    9b445676b6933c983639d6228b6053d4c8c44206160e9b9c9bd146f75539cc29
    e495b89517828711aa798a2d4ab19d9e3bfe9f2c2d0b281d66778f913db4485d
    592fe99fae6106c161d9aa09a8e84b1af0dcb99f14b2d90184f65dc3a2996460
    1c09c61cfa426e8a14f741cad216b6d004459c63cbd64170072b638ed2f4eee4
    dcef291adaa0e1cdfcc9f6df87207ed6fe16223f41b167ba06142c3f0260075a
    1ee7e87d9faba9a7793de057913241ac39b47ae490698c0f232926df2adaa805
    3e3ac9a55ec571771b30ecd4582ed26f2b61e0fde58484628af1e9f3ac02a618
    0a10c765c48311c058c2ba54cad30ffa2d38680659ee9b3e71ca6ca62f16e8e1
    ab3ed84eccf278d68ba0bfe770c10580f92d8e7a83f343c1928d6ac58d0a2a0c
    b19c1354cba2baf42def95dcf22f4584082148542e32c2ebc176fbecf754c2a5
    e83eb75df267de38656dab38a8f70360187342e46c7875572c8ce0cf77bc534f
    74d27af1862dfe3462ba32fd38d61be74e530d66bdcce19c4efef9b295ea31c0
    c2e5df26613c3348611ad5b5b563bbe0a0837edd5b1dcccc1e92350850bd07f8
    dfc32a74b5e636a27d231312f1cb2da532686757b100ac3117d18cbb68ac2335
    1bfda169de3aa5b3683830cec2a01e4b196bb1a5104bdbe90d62a7219d35c2f4
    0521ca925b5fe2c9226acdfded8623e955719ab4a139235284620596356abf47
    6baa639ba5ba160ddb88be23600d6ccfb3122b2b1101d4705e7c639aa5d035ff
    53778ec3c23c38c63a703de172a2116a4e186a2c347d3689d473c6d8347a4c97
    08c154f109c746fab105db5955e1a1d2aea4187309ca0bdf494ab9128748ba67
    3bf23b84ebbdd9c5d3c89ad68bd2d9367b2d0ffe897271c2ece50d9837054221
    1670bd1340b7b8006a0e88ad30a2a312aa85bf3372291e2770ac0458695a810d
    d398156b4ed684ef60b6c553ce7da0f2723c33d1036a5dcd944dfb30f2c07305
    532583173f044a2e0d4fa766cd2a6d7541955db4f872581bab8353bc48953939
    790bcb80e6be0d5c105637e5049b809880bf21babf29ae51b89c8bb6459ed9c6
    4fba614a4177aefdf061b813bde86cb1a3ab6cdfa1ca54bf5070883e95af617c
    c042f304e37679073f324bf61bc2f4b99b4f3e5271311af9b49ea1b94907deb2
    65c94036af92c1155f435937bc894de75319a4950f0fae85871dd2d0bc54b7c1
    16cfe0223d65a4a7f8083a65b6b9964a31c1c985dab1bce47399b6365ad37a16
    dc24cf7581080b42ebea96f53b1ab9685cccfe38376a49f80a4f657ad9e5fe85
    1ae18101693c27b7e60dcf9df280ed26875f5a37081a0de21b4227d240b5245b
    25bd2ccc92a25cb6892b120e0d99315df1f187e6148359b04125c71f197a3d2c
    6ab8bc4f75b6274789c4125534a8bbf710bc22a16decc09797a1753a80b9d9b9
    3469d33d4c422370cfb8b82fad02df01ebe331db9c1fe49e7887a4e0ac451d15
    c2476271b4ab30f4910639bc0cbc027ab11d81f536fbc0e2b5dd40f899c5883b
    cbd2fd7a2b59ebb1e1f9b39c0ec8e9f66ef15ffd42a12892296de1fbecbf2e99
    dc384b76173eb766979325a503ae0f91aeb87adedbe629733b35d0898394f646
    20e9f1080c243ca724eec24ee946ab5317e85e11c45be48cc366df7cabb8ab52
    7fc8057ea1e27c2fba24333bb9718d8225e5a31320c7b27c1fef2531dff56978
    e3fd8f6a40c0bcabf6be45c034fe426f0f9223cc8dd9709ab6587d6c4f32ac74
    6cb74b1406ac724ccb803ac6cdf23c779defda97abc6619f0a9757aee5304456
    d8e7faa470df0d703e6d7427185b47aec091ce5e0b2026fdb37ab1b5ec5d3a0b
    240766f28d6bfad302799e21b7cd423936de4aff7487e791181015e9a04e82ee
    d14a8f028d9d16bc446c3442fa78f39ce1686b1e19e4a0480f227c844ad7ce7a
    40185f44de4b779dee36f47c6ed77991f1489b2be1a81b073428f943193b2468
    fa25ec5da22a18636a205d7c2b8f1babdddd560fb0e35154a98cb2903adc3a93
    6967ce72c9d251a375d4324572f8341fa4f022111c344df5e4ccad436c6d5217
    60a38e97ae7142c788228877b3b2f595ab2c713712f5cc2c81c6522d0a4cc56e
    ae86b299ec1949ecb52972d98aaa3377c69b827ac2772a33e8b1749b9fd8936e
    af008b08312342f02990b9644c14ec60ef5c2703546398c0e2e8214195c630a7
    9c09a1589ac6c30577ec12ac93110c1b1fd1306d0390dabec31b904e7fe82812
    9fd506713b19e43519d8d27507bd786ba30844a0c9bf3e1998308d20553c7844
    e5f51a5bc38a8c66a6253cd67e8bf8544df650207c0ce2806b78b0edd97fb561
    afa16cc9ba12b78b7257f6f280e0870756aadbb15b1e2bbd35e47edd87b16d26
    2d386c4a4230a63f8e4ee71cb50ff397dfcda45e682fdc60e9a872bd60b44eb1
    d2db54636cbde87bfba4b549d6e01abd337947f019253ddc42946e69adbe1c1d
    0ee8a10a5c6159cf62432bfda6c75b220975c16a60b86980777608d30641e587
    8534d58f28ebc6731e568d3feb0981a0bd73461b197ccd87a931ce84c8272ff6
    8786504004d838931ecb8b1755d7fad74f0807a0db648c7a818d8eb8f985a44f
    af55b0b3906f483d96996f06908f485790d2acbdfac87f9b3ef199f51a5b54bc
    b2a1fae4804018ebf1e09662f37f434e953779c579f5378a373e8c579b3527fc
    49cf63d35a9c16519e54a8b4057c42f4c10f6fe67e872d87f4dc1c5755b5cebe
    dab170a6ed6f10ecc61d22aacf6e016efe758f7ecf3f141158ff659631c3bf7e
    f68f22dc940c4431d2a0ce0a533bb0aee8285071da6f09fa9080a422bcb0d079
    f6e913ae9989409ec5f664b188ab968b22c40abe8a4d295b80cccd94165dafdd
    d2bf3a2a30a3f030d248cf9367895f447565a50ea29252617a599dfa2a097082
    b254b96a9d4fd64f2669bbf995aa44df32971c6b8e100dd520e5f26daf6f137a
    6a824abb2fc6b87b177a791563798b819ff18ab25db7e12f9a4e3d99fa63e898
    5f2930c34e3171b665c0aa454eb8e5f0bcfb50ec97d54248adb703728689348f
    d96f0e30b1d210d05206daf52134dc1d4da0175c4cb4a5f9ac0f3df712bfcbe0
    ddb6152b3b2c7b73924a21f597033eb7f3cc1767cdfd8dac02ae2ac4ce0d4daf
    7c11cb0d27f8ed0f4490c2c04c849cb2e3b4572044e4d3611ccf6027e5da4778
    eef8f89852594753dddf2bd2d83da8f416456b43bad0136195cbd2c0130f3aa2
    7f744f3909775fa9f4e545d7948dd00894f3dc3c230104765261852c0c633c2d
    1285873ddcf58cef9a4db416af3ae12e7188ad93f998c624cee41d8518b3b002
    b3cae4b222066019af09eb8416874c7b0e4e81243225603a2d08b418d3f91835
    ae987a7e0357d2278cfa563e8ca68ae303f6bed995e0f7343bf498fdcbe91ea1
    211499a3e38a6469bdd0a024d787eb296c1959132007cac39274276a00dab8f9
    c8fa28de72f5d3ebd909e964fe215810aea8ee8aa910c2fde8c9e156c8c7e7c3
    714113032c87362d46dbe25a6fd95cf08f230531a9b6aeb7b346cbd462ee7355
    99390ee8a9d52fc26f754327339db69b57a2545c6d164c667e5a3cf4b7d653a3
    9ee9c9d668a62894c35847e7dcfcaa15b9a091cf7222606169e3b9e9890243d0
    5c3a3002d9a72b29c911ef3b293114de8da2c59c93938a9113a34d5d583dd8db
    9c9661adb36ecbc4fe838ef4d84e598a1b730bedc8ddac46dd8eebbd70e68d07
    5b82b87db5c3c2c73dbf75e994878c013445bcb34864da2eaf4d51d5c6c6e74a
    b1e24d928dfee9d9c451b7b338b15023407c832b443e5553e9b98fa997c1686b
    6c8427848fea67b2e306a4ba1d4c9a81b77737b609724893d7b72a426464f1c4
    aeff85b96027caea5b8f34bf762571260ae437c5aaa15d9b21bb8dcba7fc7b0b
    743e1655568b56295a381d6b386397d80f8642dff1534274b107453bcde5fc36
    7b746e89de2535998d5c4414cf7c9c44b67eaa2c0ca25dd5ec21f264c4ef4baf
    00ea0f91f735ce2c0802829de2a770f1b92e1aabd7edc0d04610413da4f6a814
    e3a14e94e8f7b0626a491826e17317ac14449b3764a570016ae955f912b83139
    8c72724c60438de2f8f06451af2986935c7f6d60e427a240e209fe31ec4411fe
    d4bcaa705d995790bcce5143824f954c8053081b50501672b535fe7fecdd1a17
    8c3f02fe19b7db140eddb216fbd9fc97c5dcd25d00c4a0f97d1ad8dc1152775a
    8d6e49d722ecc4d8e1df5c2786ff9fae841fc97beb013e69443dd2833438bc89
    c4dae39a9300c97cd00ae27c6eb1a6a474cd559ed03624a2a0dcc7cdbe480bbc
    e0ed9eb5b375df8e9afc666334e7e1ed4ae6975b70e7393d77190c71590573c6
    5a7ea561d1e4d575d2c97780dee55b2608d1d79d9890c9cbf39abb3c8fc2b68b
    e71e8fda982ca3ac0146d315cdb0eef6fe95f104f64163d800245a0f1f8508ae
    b1b249a988889d8058d03bc13e81d37801d9a301cc3352d8d3ecea5a24ecd75a
    9f92a687dbdadd794d95f5f21ec9c114f6e42edd0377236a71187e3e1634d3a5
    ef5746de6e8583b7e5740d528ce49ba0844c3275f410d06918242633ed630aef
    4e83c5dca6684473c675ad44e678291cdbaa2660765b2f07f121d0ad8c1c722e
    de10e213198998672338920b6f0dc47c622949a9ecbfcba7f491cac6a1660010
    6d7e2f4a1d325a323ec35eb10fe41eceb713a2b0f23c7bfe91170c4053533053
    2093f87129c984417a5c1c4bf8601617e4ba32771d1a73577f9c9be047d527a9
    ae891dd1e74955993b82cb6f576d52486225bee4c94fbf1047b44951eb206e03
    61343e6cb7bbf55b34ed908f2a237b4b0821f8d7f7c9bc5c6acbce36e0418056
    7c97d95545cf907e1776cd73d82e94ee65388b0ea04069fadaa3c9153893d730
    bf154c4d3a82a1f70155dcd985af026b7d4c49472a22c45a6761eb2da89300bb
    4a051a7f16ad44a71ef3afbbb58bcb1f6fe43a4141036b0188aec52dc2e4effd
    59c4e8ec4da12d64a38e81adfbcde821f13140db4c500fb6fd38b190ac59b205
    c3c0dbfb08754516f47664d2a47d10edc24a86d25f7964e88c602e680d3cad7f
    e99ce0107c0424bb839d67c4cb0a7439d62b7df1220c72be5f6324a2be74af9f
    4210bba4baf37a184c8bc52402b4f075837fca3c737f063877d61129102742d7
    710043dd2787ca9b456e90aa82dbd9e6fb3ee45b29f146db966b61e0aa5ea19a
    927b9a597952ddb24f0dc9d9f0fdcc3fd461df67344c2eb3240dc1b04e15e3dc
    fe03cb99690a78b786ad3bb48e1520da4ffb3e4596ea83583970a4a3a9e8fdf6
    cd39b2fe000417147fb0b19cf391f86ba180ef81a902aaaae8d0fe84a6987a0e
    439c88e958ae1977d794f5c9e67872165e6ac91ab7a3018993b16f91f8c1461e
    d1043d08a99f01b1f7de70d186f0d4ba6f18bcfbefcb7d4d799b0ca8528dd456
    8cceea8a139604804f4e3981b28595a0f0bb7ce30d03abcb5c16842a63fbfe4f
    5319be90ca3e165553e9b5d91f1ea7e8b2ec9acafe7b327b495863a41f696962
    c80ff4755e2510edc2e47e530e774e800f9f17d0a93324b30dc83c06f24d78a0
    e48a74119045857121f109412db7770697e828a8e324c2e65252d31533a3bdec
    870aec8f1c10fc7fb31c52e0382886f55ec0b8f8152686fa3efef29e8b41fb1c
    4b89727157e280f379c93950546b5e482158515c82f458a1fa0c436e8d533def
    03707d25f4db6937a82b257ceda7c7ba73713d62ddb26d27092e502047018322
    22ae81b68f425441101bc3c674430eb79bf0a07b0d0bf726716a5943eaf107e5
    a61e4e2798d8ae6d10ae00932209be76d7c7f4e29812721283782317ee12c44a
    92ebaf5631f6375ab834332b2fd505b94581369da8934dba4da8a292d670b795
    387d5b3c76d4ca5491746e15c2c62cd8de8db8bb362b5b67c0e53842923dc17d
    5cf013b296eb5856c2f91ee8e920273f31ca23958a2849c1c516f9f52ad1c4b6
    320d4760730bc9fe278c4e45422acb44c60a22eac20094457009bfaef30aad40
    e30a12480097bd435c2611671b863ad24631b4f56eca660ac435555cdcb90585
    ef90d17968f2a82ce5b899a4d86f4b57744314326a62fc16b7419706ba795034
    ef5170470b44aa5a9b8d4291e356709de99ee4e0e7e202294abea1ee25a961b7
    e4b160c68f4008bfc95223135a7dc87f42ade0bd803332f01891d3df4d9707fd
    6af0af2e71f2504235b536ce7170ba285fd2a4c1373804e7167e97047ef3283c
```

The in-module tests of `crates/scp-crypto/src/slh_dsa.rs` (`src/slh_dsa/tests.rs`) assert that `slh_keygen_internal` over the key-generation seeds gives its `pk`, that the verification case's signature verifies, that it fails when one byte of the message, the signature, the public key or the context changes, and that signing the message under the context with `sk` and `additionalRandomness` reproduces the signature byte for byte.

### Vector 158: a composite key from a seed

§9.5 "Keys from seeds", with HKDF-SHA384 under an empty salt: `mldsa_seed = HKDF(seed, "SCP-COMPOSITE-MLDSA87-SEED-V1", 32)`, `p384_input = HKDF(seed, "SCP-COMPOSITE-P384-SCALAR-V1", 56)`, `d = (int(p384_input) mod (n − 1)) + 1`. The public key is the FIPS 204 ML-DSA-87 public key of `ML-DSA.KeyGen_internal(mldsa_seed)` followed by the uncompressed P-384 point `d · G`.

```
seed (32 bytes):
  000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
mldsa_seed (32 bytes):
  7d09a5374c08acf891239e1b4eaf39a4d0079fc6880a26612a8d746a5495dcdf
p384_input (56 bytes):
  bd26469a7230cbffe902d60b5643f7311111af049cc3a4b7fdd9c2bc7948280a
  c3834ac4c67ff9476aa47c1a1a7484a213dc30052b2e5ed7
d (48 bytes):
  e902d60b5643f7311111af049cc3a4b827ade963070394024f15b277eb80daf7
  64ce55a0c51f34a02074e242518cb04a
P-384 point d · G, the last 97 bytes of the public key (97 bytes, SHA-256 9d8eed7a469f3886a95b91e306215ef3f094e5306f2620df4510145f2a5d2d82):
  046693ef2bde156eb5b5aa63a91f279530c984cdbd05f3f522a491d47f47f3d8
  a2d4b372a8188650daf873de75696bdba81abac222dd99e6a240813ed7e944c6
  93bca28c8796a63ed8b11fa832d2ea6efce1355db26dfc9d13c830191a352312
  7e
public key (2689 bytes, SHA-256 58fb00a1fd829a41cfe58ec7cb0c622a1eb6d7a20e3821f00854713d7a6e6baa):
  d16dd03c04709d74562e7932d6099e90f06d9a9ce28a0b78f7a92c52416ab951
  7542019dc693c05880e4a687ef60f92b69f4823b47970fccf60f567f0fb2536b
  3b8960d80c41fc2dc0ca0fd749f6b3e9e9176e8eb40eb406497fab933d5cfce4
  06a33cd42877957dfe3ec8deeaaf5b4d54d9af7aa7d1dcaed95c37f50ee13a21
  410a4bc9cb99af02897567e1d09bd5f225ccc483f9f678e5d93ceee33e04db35
  994329fd4deb3e765779381a3ac976301e7527b2a2ced2fa0c2679466750e48a
  37e749295e0085fc478875ca6d4de215ef378d31ffde9616dfc80ea5c872fdf2
  97b96a028dfd58b393638efd45ad62f6e3ddbc76725d56189a1a1c9a64749941
  79f2d8a3f8cfae909145c0dc18d343e46f4ebc565aa5dd3357694eaa128cf774
  5053e3244fd1e1bcfa67d497f34ef66c8e27f2062b91cee59599eebae022b84e
  26e287ceefea6fc278e6dee9693a84566658f0ef4a57d2f89abd875513c956c3
  23474b6ff36ad007806a2f08d92519f5ffd9c17a202b4d3361bc58e8fd7efe34
  3bc01b95045a8b70757b377d4a849dbd40fba983d9904d9bf451872813811a03
  a3f046489f875708923a6ed80b6dc45581cef5375258a1d0ec39a57142980735
  a4ea5bc88be063037d16dc1a0fb10c2c40a6cae0b06c8f419bd8d428bffd0071
  af7bd0b122bf0468995c223336d05d46fef96c12063f6160000b7396fb8fc7a8
  bba6f28fcd220392bf52787a46629acce64648c44bea1e8587684d5e53ebd7f8
  fe51812852c1720e80ea97d75b21c3819f15c54b0587e24d62fca350204e2422
  6f45a174b81776d43e9a3ebc2ed2b0222764a8120caebf0370106018dae8cd2e
  1e8f832e1bc8ef2f69ad564d4de997faa060c66f6e1f612be7e7cb7312c9e1d1
  f8f17df40a77006b4d84d193ebd82bd1a4d634ccaa258f765174550ba68773ed
  e3352a499dd688f8f61270f04e19c339e26522b4e81069747bc4cca869cfe64a
  d038bf40687de00c4b7d3815cc441702fce9d1d61aba81927a9492155e886131
  ab4e659eb8e11c764d42d9b1430d08d57fceed40a928405a45a199c80f60bf59
  fade0d849e01aa4b4bab68ba4abef4273f19b9e9822e18831ad6b1e050bb2306
  5976bafe14ba7d8b83b53e59eaf91f92349025747728c89cc30d9e54481741c3
  1cfd6e669e875db7e6a433766e47ff0fea8f71f40d4ac8e97b46990890a50500
  bf5ebdc1f87bf364a80a3ad84cf0117d24dfc59a61db43de9a99ff337b987ee5
  53b4a1e81dab05b7648a433f93491e7ef88c5602efca9d79cb665a407d9f9c1f
  c7d05aafcd531fc6e67ed2d402f059b7f36c632987645a5adedcedfcd2e15faf
  101d75e54e8c901ce03523471284d8aaa6a8df6811e039aa88c95d07cf6ed94b
  3b351da7b1641a6b70ab41c5219a51fbdc1ea33f8272427f667259c2e8261a4e
  5920333c40f7e4896644a3dca48c03e97889494974ef128ad1761b37aed20778
  225a25865dcb90447265cca521fae8ec60de8276c966607658296ef20c3d4da7
  8650333c3ebbacbd825882320527f1e294a2845e89b53c6f1f8136aeead76f1e
  12021d61dc0bbc84709952828ab36115621a14184bce498477daa5e0eaa9fac5
  83299625df7cce5fc91dab4428f705570656efd03cfccc602a60ec2efad2fd99
  24c47c0622d160766d69b6f2450b2cbe444653bb9385072d6c714e9b9434a2b5
  06e5c29635d8a545b48758db5867c7961aac74455681057b1e93c85858cabbb2
  2cbfc7012e05b0d99a23fd7bcbfbfcf865ca519870bdbb1dffb9060c0efcdd67
  9ed8a0e600882ba7a5242497c6c0c3b4fe8a429c4cf4e44356e222fab542a149
  6c9daf128e7ca1a814616f91bb8505a19304c0add43c94a5917f897d3a075bb4
  30be17266b59e34db20d20865fadb35162a4faa0e5b40e03d3145354f284448b
  13e0cbaf7427a0a319624ce1f87a2a9471a47c3eced45aa0b7285b1d4c62d697
  153ebbf3387d25c015392e17708fb9b7e5414fb35496ed699ea1c7a40507842e
  1450db18b3d31374441334ebe9aac3eea6fc2a9ed433de1fc5f4020bbbfdd861
  85ddf28f476e499d72f12801c9424c3c014f0c91d6f9a6c02adac694561715f3
  5e5a777d93da918727641b2ca89170777f4da16b6efea9874e76fe6f3b19abbe
  312771c436b45139ca7e7ab31bfdad9a009e85eda7e0ebe57807db301838405c
  b745b6813427c22686fb5f97a416714275d7388bcfb00556211b34ca3416035b
  f362043b36f54c8660f86bab262e7938dc06488ec3469261f15ddbde0a0f84e5
  49ec18e21ac41db934ee36ede3ae30a08a2dac73428c1602864f5d074c23a3e1
  2e1bcbc36d7dfd9a6a8f5c1884476c2b94348d0442c2c3c948e50d7c873b55d3
  1322078132a38606d0cfee895adb90a8ed7430d0000e3d789b933a87ca19cb72
  7ff78ed9de0651bbf0dd0edf48ce3dc30092ed869475f73d4d6ed81f4cc31bfa
  3693e64408c5a30c85e194b8c059e933f9a87d9d6917d563d2451829ea114bcd
  f1f6538f9bedde862cadc40bfe532ac16a7c9045112e7c5771fb3894dc4b1360
  26316b78baeb8004d759a86c4838b29148f1875cf3e9688192130d830b296317
  77059492d62952277b994eaf4b04b7659bca884cbfc00a8233986c8765ebc8e8
  598c214c7bdbcd3179ba374d3fef6123057a1bd953dffaa979ac6d4d7cd5e4f2
  d0d2a8412fff49139f85f2ab7f89aa96e0adaef6571d6a39b515d8f33dbed2a6
  c6552e8fa580334e96adc09d9f6b794454a16198e8b2d535e28355d4ad458d2a
  d11aa846ff2b77ac8126abcd2699e37c9a96689429a0a1976ad80d0f3b5d5ca2
  632c4046e95db5635923bbf865c308e6e3ebd6357f279b9c6d883fa92d7f28ee
  ea9d26c7b93dfc825907d8ef05da9197741f93c7a0e1f4320a77316e07f087ca
  a9eea4724586209de72aadb619b2ee812ea661184c210bfbe669c53f9294c9d2
  4a443b623e25bbc7f0edb3db873f775f083fd16222c82ed2f3188cc3c24a17e7
  c4615bb79946ad9d9c620c1f24609cfb8503dff82671fd5163675a5edb24800e
  77098069275249e60287fe5e434bc2f0ab90baeb2227c66d96d34cae217d228b
  942406b546cc120bbd49daa62298551f7ccc60aba15bea0588cb08cb65d406e1
  bae5841d58a244dee631e141071c7034767f5530d24948c1ed6dcae0498ee6e8
  49e768fd17a2fadd4395e1e6142cb22f7cd4732835c65cffb767c6ec8370c8ee
  d48d4bf774061257ac1390175efb2ff32c2d2ba92100bad088f196f223444bd8
  877774267f53b8e493b8228cf9af565b3424a9733f9e35e487c1a95aff33b48b
  2b48c1b63893d32bd20977527e6e3f3f37e5f39d2753ea8f74b6d71d5e97e65f
  f423f210504b5344ca31f1f19b016959e7810a2c1f8c8da9a352ff413328a5f4
  4ac65f7d16aaacc9a53e0a6b3a5fe25d7fa798c1908045fe9fd44c80bb0cc27e
  1ef6aa5f71ef1454ba000b896e9f148af87a5ed1b5e0b3b6cd4c9993b5d63695
  edf39b18fc23f45b3b5852c352f1d007489a7c5309bffae001913598341e3efe
  b45dd13e81e69dcb8323ec2e15dff318826d4d01f59f9136fbb184eaa0c70750
  0fa9e160ab0abc1b02a8333a202d79723cf58f189515b40bfc958dbf389403d4
  046693ef2bde156eb5b5aa63a91f279530c984cdbd05f3f522a491d47f47f3d8
  a2d4b372a8188650daf873de75696bdba81abac222dd99e6a240813ed7e944c6
  93bca28c8796a63ed8b11fa832d2ea6efce1355db26dfc9d13c830191a352312
  7e
```

`vector_158_composite_key_from_seed` in `crates/scp-crypto/tests/test_vectors.rs` asserts the public key through `CompositeSeed::signing_key`, and that the key signs and verifies.

### Vector 159: a recovery key from a seed

§9.5 "Keys from seeds": `SK.seed ‖ SK.prf ‖ PK.seed = HKDF(seed, "SCP-RECOVERY-SLHDSA192S-SEED-V1", 72)`, 24 bytes each, then FIPS 205 `slh_keygen_internal`. The public key is `PK.seed ‖ PK.root`.

```
seed (32 bytes):
  202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f
SK.seed (24 bytes):
  ccf82c1fe23f62a3ce951e452ed5d95ebff3ca2188a9a95b
SK.prf (24 bytes):
  b07916c7832365d72ec9881033558db1ae366eeb06528f66
PK.seed (24 bytes):
  18a41c4291f79e019fa673d465081f0588cfd147c95192b7
public key (48 bytes):
  18a41c4291f79e019fa673d465081f0588cfd147c95192b7a7727efede6c3eb5
  acd386fce4c6b921f9de61d7bf36e0c4
```

`vector_159_recovery_key_from_seed` in `crates/scp-crypto/tests/test_vectors.rs` asserts the public key through `RecoverySeed::signing_key`.

### Vector 160: `key_id` of Vectors 158 and 159

`key_id = SHA-256("SCP-KEY-ID-V1:" ‖ BE8(key_algorithm) ‖ public_key)`, where `key_algorithm` is `MlDsa87EcdsaP384Sha512` `0x01` for Vector 158's key and `SlhDsaSha2_192s` `0x02` for Vector 159's (§9.7.4.2 definitions).

```
Composite, Vector 158:
  preimage: "SCP-KEY-ID-V1:" (14 bytes) ‖ BE8(0x01) ‖ public key (2,689 bytes), 2,704 bytes
  preimage head (15 bytes; the public key follows):
    5343502d4b45592d49442d56313a01
  key_id:
    f770420af86cdefff4ca18d65e9b2b31dfbc9e57ad5f54ec3446df8f117b80bd
Recovery, Vector 159:
  preimage: "SCP-KEY-ID-V1:" (14 bytes) ‖ BE8(0x02) ‖ public key (48 bytes), 63 bytes
  preimage head (15 bytes; the public key follows):
    5343502d4b45592d49442d56313a02
  key_id:
    c919937b7a0a482ed1d4ce2039eda2f9ba48ca6365a9d1f2016caa9f4ccf0a08
```

`vector_160_key_ids` in `crates/scp-crypto/tests/test_vectors.rs` asserts both values through each key type's `key_id` and through `SigningPublicKey`.

### Vector 161: the signature field of Vector 153's low-`s` signature

The field holds Vector 153's `sWithContext` in its low-`s` form, 4,729 bytes: `BE16(4729) ‖ signature ‖ one zero byte`, 4,732 bytes (§9.5 "The signature field").

```
head, BE16(4729):
  1279
tail, the signature's last two bytes and the one fill byte:
  5e1100
SHA-256 of the 4,732-byte field:
  f84482a4bb2ade15c76038750b154ea74cc85f41448aa7bbf3309a81d75e8339
```

`vector_161_signature_field` in `crates/scp-crypto/tests/test_vectors.rs` asserts the field's SHA-256, decodes it, and verifies the signature it yields under Vector 153's context.

## 25.45 Governance Signatures Beside the Block (`07-trust-validation-and-capabilities.md` §7.3.1.1)

### Vector 164: a vote record, a signature field, their digests and the encrypted `signatures` field

The vote record approves Vector 104's proposal: `voter_did` the fixture voter, choice 0, `leaf_key_hash` Vector 104's voter `leaf_key_hash`, and `expires_epoch` 7. Its 4,730 signature bytes are `fixture_expand("governance signatures vote signature", 4730)`, the first 4,730 bytes of SHA-256(`SCP test vector governance signatures vote signature` ‖ BE32(i)) for i = 0, 1, …, so the record is `fixarray(5) ‖ str8(56) voter_did ‖ 0x00 ‖ bin8(32) leaf_key_hash ‖ 0x07 ‖ bin16(4730) signature`, 4,828 bytes. The signature field is `BE16(4730) ‖ fixture_expand("governance signatures field signature", 4730)`, 4,732 bytes. The field's decoder checks encodings and digests, not signatures, so these bytes need not be a signature and are none; Vector 104 prints real composite signatures under fixed randomness (§25.1).

The vote digest is SHA-256 of the record, and the signature digest SHA-256 of the 4,732-byte field. A body that names them holds the vote digest in `votes`, and the signature digest where a leaf, a checkpoint payload, a cosignature or a reset-request record names it. The plaintext is `BE32(1) ‖ BE32(4828) ‖ record ‖ BE32(1) ‖ field`, 9,572 bytes. The key is SHA-256(`SCP test vector governance signatures key`) in place of the governance-leaf key the exporter gives, the nonce the first 12 bytes of SHA-256(`SCP test vector governance signatures nonce`), and the additional data the block's for `group_id` the fixture "governance signatures group id", epoch 1 and sender leaf 0, with the magic `SCPV` in place of `SCPG`. The field is `nonce ‖ AES-256-GCM(key, nonce, plaintext, additional data)`, 9,600 bytes.

```
vote record (4828 bytes), first 100 bytes:
  95d9387363703a6262786b70796576786b636f366f647776646471676c7566337567326133716a336c61636e346f6c677874707368756b3461366100c42058fb
  00a1fd829a41cfe58ec7cb0c622a1eb6d7a20e3821f00854713d7a6e6baa07c5127a0fe1
vote digest, SHA-256 of the record:
  0036f279ec91778c9e83b60d69b60a6dfaca65e89413b66d0501b6f9158e532b
signature digest, SHA-256 of the signature field:
  073664b0461cb1e8894727c715fc2d75a667780d0edc6ec709de45d15347b985
plaintext (9572 bytes), SHA-256:
  f3fcb836d51a8e0cd5d3bfe45d51e1370b88268ad077dcd0228242b32ff31f4e
group_id:
  dd198eb8caa5485cd183c58bf5dece4bfd024e64653bca20941250cc0b2c87c7
additional data:
  534350560100000020dd198eb8caa5485cd183c58bf5dece4bfd024e64653bca20941250cc0b2c87c7000000000000000100000000
key:
  54fded510fcc7a4f7e9e4f6a50a33068d02350d2e00423b17ab92be42d64d589
nonce:
  d21bd8502b35ca32e3d9b30f
signatures field (9600 bytes), SHA-256:
  18a5437a7191a46701a9f49daa4121ce3f33eb0204a93d9391e3db942886ece3
tag, the field's last 16 bytes:
  6db08962948f3bc8ad0e2ba48dd7c087
```

`vector_164_signatures_field` in `crates/scp-mls/src/governance_signatures/tests.rs` builds the record and the field from these inputs, seals them through `CommitSignatures` under the vector's key, nonce and binding, asserts each printed value, and opens the field against the two digests.
