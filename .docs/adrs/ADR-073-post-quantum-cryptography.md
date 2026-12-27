# ADR-073: Post-Quantum Cryptography and Algorithm Replacement

**Status:** Accepted 2026-12-27. Alec wrote that he prefers a design that "takes maximum advantage of anything available to us today that we have even some degree of confidence in, while also saving us from a world where we're going, oh shit, we have to upgrade everything". On the four choices of decisions 1 to 4, each put to him with a recommendation and an alternative, he wrote "Whatever you suggest, we will do." **Amends:** ADR-063, the inception-derived identity key-event log, in its curve ruling and its choice of a passkey as the root key; ADR-006, platform abstraction, in its `KeyCustody` key types and `dh_agree`; ADR-066, in the size of the governance leaf block.

**Spec:** `09-security-model.md` §9.5, §9.5.2, §9.7.1, §9.7.4, §9.7.4.2, §9.13, §9.16, §9.17 and §9.18; `05-contexts.md` §5.9.1, §5.12.3.1, §5.16.2, §5.16.3, §5.16.5 and §5.16.7; `07-trust-validation-and-capabilities.md` §7.3.1.1; `03-identity.md` §3.7.2 and §3.10.10; `10-infrastructure-and-self-hosting.md` §10.7.1; `17-persistence-and-storage.md` §17.8. Section "Order of the change" states which decisions those sections carry today.

## Context

SCP used P-256 for every key agreement and every signature. A quantum computer running Shor's algorithm breaks P-256, and Alec asked SCP to plan for a P-256 break that comes sooner. No party has published a break of P-256.

A break has different effects on the two uses:

- **Key agreement.** An attacker can record ciphertext now and decrypt it after the break. No later upgrade protects what the attacker recorded.
- **Signatures.** An attacker forges only after the break, and only against a party that still accepts the broken algorithm. Replacing the algorithm in time stops the forgery.

SCP has no users and no data to preserve, so this record changes SCP/1 in place and defines no migration from P-256.

## Decision

1. **The passkey unlocks the root key and does not sign as it.** The root key is a composite signing key of decision 12 that the SDK generates from a random 32-byte seed. The SDK stores the seed encrypted, once for each unlock method, and the default method is a passkey whose WebAuthn PRF output derives the encryption key. Passkey providers sign only with classical algorithms, so a passkey that signs would keep the identity resting on one. The SDK requires a tested second unlock method that does not depend on the first passkey. While the SDK signs a key event, the seed is in the app's memory, so malware running in the app at that moment can copy it. The owner replaces a stolen root key with a recovery key.
2. **Recovery keys use SLH-DSA-SHA2-192s (FIPS 205), and every other identity key uses the composite of decision 12.** SLH-DSA rests only on hash functions, so it has no second algorithm beside it. A break of ML-DSA and P-384 together leaves the owner able to install new keys.
3. **Every key agreement combines ML-KEM-1024 (FIPS 203) with ECDH on P-384.** The HPKE KEM is `0x0051`, and decision 10 names the MLS suite. An attacker needs to break both to read recorded traffic.
4. **A context moves to a new suite by itself.** An SCP release that adds a suite states a date. From that date a running context moves its MLS group to the new suite by MLS ReInit (RFC 9420 §11.2) and keeps its members, rules and log. A member whose app lacks the new suite rejoins after it updates. After the move, a member rejects new objects of that context under the old suite.
5. **A log names an HPKE public key by digest.** A key-event log repeats its key list in every event, and an HPKE public key is now 1,665 bytes. The log carries the 32-byte `wrapping_key_id` instead, and the object that needs the key carries the key. Because the digest covers the KEM's identifier, a later KEM changes no log format.
6. **A signature replaces HPKE's Auth mode.** The post-quantum KEMs define no Auth mode. `storage_key_wrap` and `move_export` become Base mode seals that the sending operator's host key signs, and the recipient verifies the signature before it decapsulates.
7. **Key custody decapsulates.** `KeyCustody::decapsulate(handle, enc)` returns the KEM's shared secret and replaces `dh_agree`, which returned a Diffie-Hellman output that no post-quantum KEM has.
8. **The context link uses the same KEM.** The member sends a fresh KEM public key, and the running context answers with an encapsulated key. The earlier handshake agreed its traffic keys with ephemeral P-256 alone.
9. **A node connection requires X25519MLKEM768 in TLS 1.3.** No party falls back to TLS 1.2.
10. **SCP defines its own MLS suite, and MLS leaf keys sign with the composite of decision 12.** The suite is `SCP_256_MLKEM1024P384_AES256GCM_SHA384_MLDSA87P384`, value `0xF014` in the range RFC 9420 §17.1 reserves for private use. It takes the KEM, KDF, AEAD and hash of `MLS_192_MLKEM1024P384_AES256GCM_SHA384_P384` (`0x0014`) from draft-ietf-mls-pq-ciphersuites and pairs them with a signature scheme that no suite in that draft uses. Alec asked "Why? We can literally change anything." about an earlier form of this decision, which kept leaf keys on P-384 for that reason. Leaf keys sign group updates, governance proposals and votes, so all three become post-quantum signatures. When the standard defines this pairing, SCP moves to its number under decision 4.
11. **A Commit carries its votes beside its governance block.** The governance leaf block carries the SHA-256 digest of each approving vote record. The vote records travel, encrypted under a key exported from the Commit's sending epoch, in the Commit's `side`, which the running context delivers to every member with the Commit (`05-contexts.md` §5.16.5). A member checks each record against its digest and then verifies its signature. A member's verdict on a Commit still depends only on that Commit, as `07-trust-validation-and-capabilities.md` §7.3.1.1 requires, so a member that joined after a vote was cast can check it. 96 votes with composite signatures fill about 465 KB, too much for a block that every Commit carries at one fixed size.

12. **Every signature SCP makes, except a recovery key's, combines ML-DSA-87 with ECDSA on P-384.** The scheme is `id-MLDSA87-ECDSA-P384-SHA512` of RFC 10073, Composite ML-DSA, published in November 2026. The two keys are one key to the rest of SCP, and a verifier accepts the signature only when both parts verify. ML-DSA was standardized in 2024. If someone breaks it suddenly, P-384 still stops forgeries until every context has moved to a replacement. If someone breaks P-384, ML-DSA-87 stops them. Alec asked "Why asymmetric?" about an earlier form of this record, in which key agreement had two algorithms and signatures had one.
13. **No SCP rule treats a signature's bytes as unique.** A party that breaks P-384 can turn a valid composite signature into a second valid one over the same content (RFC 10073 calls this the loss of SUF-CMA). It cannot sign new content. Step 2 checks each hash that covers a signature, and no replay or duplicate check may rest on one.

## Options considered

- **Keep the passkey as the root signer, beside an ML-DSA-87 signature.** Rejected. It stops a thief who copies the ML-DSA seed, but only while P-256 holds, and it keeps the WebAuthn assertion form that verifiers parse today. A recovery key already answers a stolen root key.
- **ML-DSA-87 alone.** Rejected. NSA's CNSA 2.0 suite uses it alone, and it saves about 100 bytes a signature. A sudden break of ML-DSA would let an attacker forge every signature but a recovery key's until contexts moved.
- **ML-KEM-1024 alone.** Rejected. ML-KEM is newer than elliptic-curve Diffie-Hellman, and a break of ML-KEM would expose recorded traffic with no remedy.
- **A smaller or combined signature for votes.** Rejected for now. Alec asked on 2026-12-27 whether votes could use a post-quantum scheme made for them. A vote happens rarely, so 465 KB at 96 approvals costs less than a second algorithm in every client. Three kinds of scheme exist:
  - *Smaller signatures.* FN-DSA-1024 (Falcon) signs in about 1,280 bytes and would bring 96 votes to about 133 KB with P-384 beside it. NIST had not published FIPS 206 by December 2026, and its signing is hard to protect against timing attacks. NIST's nine third-round candidates include smaller ones still, and that round lasts until about 2028.
  - *One proof for many signatures.* Aerie, published by a16z crypto in October 2026, proves 16,384 Falcon-1024 signatures in about 66 KiB. Its ML-DSA support is unfinished, and its page reports no audit.
  - *One shared key.* Threshold ML-DSA yields one ordinary signature for the group. It hides who voted, needs several rounds with voters online, and needs new key shares when a voter joins or leaves. SCP requires each approval to name its voter.
  Decision 11 keeps votes in a part of the Commit of their own, so a later scheme changes that part alone. SCP reconsiders this when FIPS 206 is final or an audited proof system accepts ML-DSA-87.
- **P-521 in place of P-384.** Rejected. Alec asked on 2026-12-27 "Why aren't we using p521?" Size and speed do not decide it: P-521 adds 36 bytes to each key, encapsulated key and signature, and ran within a fifth of P-384's speed in a benchmark of the RustCrypto crates. Two facts decide it.
  - *It adds little protection.* The best known classical attack on P-384 takes about 2^192 steps, which is already out of reach. Shor's algorithm breaks both curves, and the bounds of Roetteler et al. (2017) give 3,484 logical qubits for P-384 and 4,719 for P-521.
  - *Its code is weaker.* `libcrux-p384` takes its field arithmetic from fiat-crypto, whose arithmetic is generated with a machine-checked proof. The libcrux provider has no P-521 of its own and calls the RustCrypto `p521` crate, which has no independent audit. An error in the curve code is likelier than an attack that breaks P-384 and spares P-521.
  RFC 10073 defines the P-521 signature pairing, and a LAMPS draft defines the KEM pairing. The HPKE draft defines no P-521 pairing. SCP could define its own, so that gap is not the reason.
- **MLS suite `0x0022`, ML-KEM-1024 with ML-DSA-87.** Rejected. It drops the curve from key agreement.
- **MLS suite `0x0014`, with P-384 leaf signatures.** Rejected. A party that breaks P-384 could sign group updates, proposals and votes as another member of a group it belongs to.
- **Votes signed by the `#active` key, over suite `0x0014`.** Rejected. It protects votes and leaves group updates on P-384.
- **A vote in each context before it moves to a new suite.** Rejected. A context whose members do not vote would stay on a broken algorithm.
- **A larger maximum blob size.** Rejected. A Welcome and a join bundle grow with the group, so no fixed size holds them, and `05-contexts.md` §5.16.7 already splits a record across blobs.

## Consequences

- **Sizes grow.** An HPKE public key and an encapsulated key grow from 65 to 1,665 bytes each. In a measurement with OpenMLS 0.10.0, changed in one table row to sign with ML-DSA-87 alone, and with SCP-sized attestations, a KeyPackage grows from 1.0 KB to 24.4 KB, the Welcome to a 96-member group from 99 KB to 1,928 KB, and the worst-case key update in that group from 13 KB to 199 KB.
- **SCP carries a change to OpenMLS.** The suite and its signature scheme are added to the tables of `openmls_traits` and to the provider's list of supported suites. No other MLS implementation can join an SCP group until it adds the suite.
- **A Commit's length shows that it carries votes.** The governance block keeps one fixed size, and the votes beside it make a Commit that executes a voted action up to about 465 KB longer. An observer of the link learns that a vote passed and about how many approvals it had. It does not learn the action or the voters. Hiding this would add about 465 KB to every Commit.
- **Until step 2, the governance leaf block is 36 KiB.** The specs state step 1 with suite `0x0014`, whose P-384 signatures are 32 bytes longer than P-256 signatures, so 96 votes do not fit 32 KiB. Decision 11 replaces the vote records with digests. Alec's cap of 96 approvals and his 8 KiB action limit stand.
- **`MAX_PUBLISHED_KEY_PACKAGES` falls from 64 to 16,** because one KeyPackage set must fit one blob.
- **`MAX_RECORD_CHUNK_BYTES` falls from 261,120 to 260,096,** because an HPKE seal now adds 1,681 bytes.
- **The KEM is a draft.** Its construction can change before it becomes an RFC. SCP then changes with it, before launch in place and after launch under decision 4.
- **The composite costs verification time and little space.** It adds about 100 bytes to each signature and 97 bytes to each public key. On the machine that ran the measurement, P-384 took 1.6 ms to sign and 3.2 ms to verify, and ML-DSA-87 took under 1 ms for each. No measurement covers the composite itself.
- **A short message carries about 14 KB of signatures.** The MLS leaf key signs it, the sender's `#active` key signs its inner envelope, and at least one host key signs its chain entry. Each composite signature is about 4,730 bytes. Step 2 decides whether the inner signature can go, because the `0xFF03` attestation already binds the leaf key to the sender, and whether a host key can sign a batch of chain entries.
- **SCP carries code for the composite.** The crypto provider that OpenMLS calls needs the composite's sign, verify and key generation functions, beside the row in the suite table.
- **Two libraries are new.** `libcrux-p384` and the Rust SLH-DSA library have not been through a review that SCP relies on. Each needs one before launch.

## Order of the change

Each step leaves the specs consistent with themselves.

1. **Key agreement.** Decisions 3 and 5 to 9. The specs carry these now, with MLS suite `0x0014`, whose key agreement is the one decision 10 names. `25-test-vectors.md` still prints the P-256 vectors that the code's tests read, and the story that changes the code replaces them.
2. **Signatures.** Decisions 1, 2 and 10 to 13. The specs still state ECDSA on P-256 for identity, envelope and UCAN signatures, and P-384 for MLS leaf signatures. A composite signature is about 4,730 bytes, so this step also gives new forms to three structures that repeat signatures: the checkpoint leaf, which carries up to 95 cosignatures inside the fixed governance leaf block; the leaves of that block; and a key event, which carries up to 48. It gives new bounds to two more: a context record carries up to 16 record signatures, about 75 KB, and a node-list change carries up to 16 operator approvals in a leaf that `MAX_GOVERNANCE_LEAF_BYTES` limits to 15,616 bytes.
3. **Replacement.** Decision 4. `13-versioning-and-protocol-evolution.md` §13.8 still says that a context never upgrades.

## Acceptance criteria

- No SCP key agreement uses a classical curve alone.
- After step 2, no identity, envelope, UCAN, MLS leaf, proposal or vote signature verifies under a classical curve.
- After step 3, a test moves a context between two suites and shows that its identifier, members, rules and log are unchanged, and that a member then rejects a new object under the old suite.
