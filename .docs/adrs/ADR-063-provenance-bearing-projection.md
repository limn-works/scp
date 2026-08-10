# ADR-063: Provenance-Bearing Projection — Served Content Is Always Retrievable in Verifiable Form

**Status:** Proposed (2026-08-10). **Two distinct things are being recorded here and they have different standing — read this before treating any part as settled.**

- **The guarantee itself is DECIDED, by the maintainer, on 2026-07-14.** Verbatim: *"keep it so that access guarantees the option of pulling content as prov bearing data"* → *"guarantee it."* Recorded in GitHub Discussion #2139 under *The maintainer's stance / decisions*: *"**Provenance-bearing access is a guarantee, not an operator toggle:** access to the content guarantees the option of pulling it as provenance-bearing data. **Decision: guarantee it.**"* This ADR does not re-open it, and nothing below may weaken it.
- **The wire shape that delivers the guarantee is this ADR's own design work and is NOT yet ratified.** The maintainer ruled on the *property*; the *mechanism* — including a breaking change to the `BroadcastEnvelope` signature formula — was never put to a human. §Ratification states exactly what needs a signature and why. Downstream stories are blocked on it.

**Supersedes in fact (not in form):** nothing. **Retires:** issue #2135 (closed `NOT_PLANNED` under a title describing a plan its own comment thread withdrew). **Resolves:** issue #2284. **Relates to:** ADR-038 (Content Access Key Layer — the confirmation-oracle rationale this ADR must not violate), ADR-039 (`#active`/`#agent` multi-key verification methods), ADR-042 (structured broadcast content), ADR-053 + spec §10.17 (node is not a participant), ADR-062 (capability injection / prove-absent dev backends — **Accepted**; supplies the enforcement pattern used in §Decision 2), ADR-052 + `.docs/standards/construction.md` (agent-first API design).

**Upstream spec basis:** §5.14 (Broadcast Contexts), §5.14.5 (`BroadcastEnvelope`), §9.5.1 (Canonical Hash Construction), §9.5.2 (Signed Structure Definitions), §10.12.11 (Self-Hosted Website Surface), §10.17 (Node vs. Participant), §18.11 (HTTP Broadcast Projection), §24 (Provenance).

---

## Context

### The tenet that does not currently hold

Protocol tenet #1 is *"Provenance everywhere. All non-private data carries verifiable origin metadata. The absence of provenance is itself a signal."* It does not hold for anything SCP serves over HTTP, and — as this ADR establishes below — it does not hold on the native protocol path either.

### The ruling, and how it was lost

On 2026-07-14 the maintainer framed the requirement (*"keep it so that access guarantees the option of pulling content as prov bearing data"*) and then ruled on it (*"guarantee it"*), confirmed back the same minute as a hard guarantee with **no operator opt-out**.

The ruling was written to exactly one place: a comment on issue **#2135**. That issue was closed `NOT_PLANNED` thirty-eight minutes later, and its title still reads *"run scp-node under the operator's DID (delegated `#agent`)"* — a plan the very thread carrying the ruling had explicitly withdrawn. The ruling was subsequently re-recorded in Discussion **#2139**, which is invisible to issue-based burndown.

The loss is documented, not hypothesised: on 2026-08-10 an agent that independently rediscovered the underlying defect filed issue **#2284** stating the requirement *"exists in no spec, ADR, story, or issue"* and that the work was *"blocked on a design decision that was raised on 2026-07-14 and never resolved."* It **had** been resolved, that same night, by the maintainer. **This ADR exists because a ruling that lives only in an issue comment is a ruling that will be lost.** That is the whole reason the artifact step precedes the code step.

### Why the guarantee is load-bearing, not a nicety

SCP's security model rests on *"Encryption-as-access-control. MLS group keys enforce membership. Relays are untrusted dumb pipes."* An HTTP projection surface is the one place that model is deliberately suspended: the node decrypts and serves plaintext to browsers that have neither MLS nor a DID trust anchor (§10.12.11).

Without the guarantee, TLS proves you reached the host and proves nothing about who authored the bytes. "Untrusted node" silently degrades to "trust the node for content integrity" — precisely what the encryption-as-access-control and provenance-everywhere tenets exist to prevent. With the guarantee, a compromised or malicious host cannot forge or tamper undetectably: altered bytes fail a signature check against the author's resolvable DID, independent of the node.

### What the code does today — verified against `origin/main` @ `16b9ed8d0`

Three serving paths — the feed (`crates/scp-node/src/projection.rs:1474`), the per-message endpoint (`:1934`), and the site handler (`:2310`) — plus `commit_deploy` (`crates/scp-node/src/lib.rs:1258`) all decrypt via `open_broadcast_trusted`, whose own doc reads *"Decrypts a `BroadcastEnvelope` **without signature verification**."* The `FeedMessage` the node emits (`projection.rs:1388-1405`) carries `id`, `context_id`, `author_did`, `sequence`, `timestamp`, `key_epoch`, `published_at`, and base64 content — and **no `signature` field and no `provenance` field**, though `BroadcastEnvelope` carries both. The site handler returns `content.body` raw with no provenance affordance at all. An HTTP consumer therefore receives bytes it can neither verify nor attribute, and the `author_did` it does receive is an unauthenticated string.

### Two findings that changed the shape of this decision

Issue #2284 framed the problem as "projection drops the signature." Reading the cryptography showed that framing is too generous in one direction and too narrow in the other.

**Finding 1 — the `BroadcastEnvelope` signature does not bind the content, so a broadcast-key holder can forge any author's content.** `build_broadcast_signing_payload` (`crates/scp-protocol/src/crypto/sender_keys/broadcast.rs:441-460`) covers exactly eight fields: `version`, `context_id`, `author_did`, `sequence`, `key_epoch`, `timestamp`, `nonce`, `provenance_hash`. It covers neither the plaintext, nor the ciphertext, nor any content hash — deliberately, per §5.14.5's "No `content_hash` field" rationale.

The AES-256-GCM AAD (`context_id || author_did || key_epoch || sequence`) binds cleartext *metadata*, not content authorship, and the broadcast key is *symmetric and distributed*: §5.14.3 gives it to every registered subscriber on request. So the attack is:

> Take a genuine envelope `E` from author A. Build `E'` keeping `version`, `context_id`, `author_did`, `sequence`, `key_epoch`, `timestamp`, `nonce`, `provenance`, and A's `signature` **byte-identical**, and replace `encrypted_content` with `AES-256-GCM(A_key, same nonce, same AAD, evil_plaintext)`. The signature verifies (its preimage is unchanged). The epoch matches. The AEAD tag verifies (the forger computed it with the real key). The receiver attributes `evil_plaintext` to A.

Nothing is broken to mount this; it is a direct evaluation of a function the key holder can already compute. A fresh nonce is impossible — the nonce is inside the signature — which is why §5.14.5's claim that including the nonce *"binds the signature to the specific encryption operation"* is false: it binds the signature to the specific **nonce**, and a nonce does not determine a ciphertext. No outer layer defeats it: `OuterEnvelope` is unsigned; the ADR-038 `WrappedContent` layer is not applied on the broadcast path at all (`crates/scp-runtime/src/context/messaging_helpers.rs:1691-1696` takes a branch that never reaches `build_inner_wire`); and `blob_id` is `SHA-256` computed **by the relay at PUBLISH time** (`crates/scp-transport/src/native/server.rs:1262`), so a forger who simply publishes `E'` gets an honest fresh `blob_id` and the client-side hash check compares against a value the same relay just declared.

Blast radius: **any subscriber of author A** (open contexts grant the key on DID-authenticated registration; gated contexts grant it to any `messages:read` UCAN holder — including every paying subscriber of a `paid-broadcast` context), and **the projection node**, which per §18.11.5 holds every epoch key for every context it projects.

A second-order escalation, worth stating because it widens the blast radius past key holders: `E` and `E'` share a (key, nonce) pair, which is a textbook Joux "forbidden attack" instance. Any **passive observer with no key at all** — the relay, a CDN, a scraper — can recover the GHASH subkey `H` from the two same-nonce (ciphertext, tag) pairs and forge further same-nonce ciphertexts with valid tags. Publishing the evidence of the attack hands part of the capability to the untrusted pipe.

**Finding 2 — the verifying decryptor has zero production callers.** `open_broadcast` — the *only* function that checks the envelope signature — is called from three unit tests and nowhere else. Every production decryption site calls `open_broadcast_trusted`. `BroadcastReplayDetector` (`broadcast.rs:766`), which §5.14.5's receive path mandates, likewise has zero production callers.

This is the shape CLAUDE.md's stand-in tenet forbids, in its purest form: **the spec promises a guarantee the code does not deliver, and the code's own doc comment asserts the promise** (*"Peer-to-peer consumers MUST use `open_broadcast`"* — a function nothing calls). Per the tenet, *"Masking a missing production backend with a dev construct ships a false guarantee, which is strictly worse than the capability being honestly absent (absence is detectable; a nullifier lies)."* An unverified decryptor that the spec describes as verifying is a lie of exactly that kind. This is why §Decision 2 removes the ability to express it rather than adding a check that must be remembered.

**Finding 3 — the spec contradicts itself about this in three places.** These are not stylistic; each one is why ordinary review passed the defect:

| Location | Says | Reality |
|---|---|---|
| `05-contexts.md` §5.14.12 | broadcast **retains** *"content integrity (content_hash + signature)"* | §5.14.5, 83 lines earlier, abolishes `content_hash` from both the envelope and the signature. The line names a field that does not exist. |
| `05-contexts.md` §5.14.5 | the AAD *"prevents attribution forgery … by context members who possess the broadcast key"* | The AAD prevents *metadata* forgery. Content forgery by a key holder is exactly what Finding 1 demonstrates. |
| `09-security-model.md` §9.5.2 | a **different** `BroadcastEnvelope` signature: no `version`, `signing_key_id` at position 3, `content_hash` (SHA-256 of **plaintext**) at position 7, and the nonce *"intentionally excluded … including it in the signed hash would be redundant"* | §5.14.5 says the opposite on every one of those four points, and the code follows §5.14.5. §9.5.2 also carries a stale note (*"the full signed structure above is the target format … per #352"*) — #352 landed and produced a different shape. |

§9.5.2's plaintext `content_hash` is *itself* a confirmation oracle even though the digest is never transmitted, because the signature is public and verification is public: an attacker guesses the body, recomputes the digest, and checks `verify(pk, H', σ)`. So §9.5.2 as written violates ADR-038.

### What #2284 got right, and what it could not have known

#2284 correctly identified that the spec models broadcast as encryption-only and never defines a signed-plaintext public-serve mode, and correctly refused to write code before the fork was settled. What it could not have known is that **neither** side of its fork is implementable on the existing primitive: serving the sealed envelope does not yield a verifiable content binding (Finding 1), and serving plaintext plus the envelope signature yields a signature that does not cover the plaintext. **A content-binding signature has to be created either way.** That, not the transport shape, is the real decision.

---

## Decision

### Decision 0 — The guarantee, stated normatively

**SCP-PROVSERVE-9000 (MUST).** For every representation of broadcast content that an SCP node serves over HTTP, the act of accessing that representation MUST also afford retrieval of the same content in **verifiable form**: a form from which a consumer can, using only (a) the retrieved bytes and (b) resolution of the author's DID, establish that the content was authored by the named DID and has not been altered. Verification MUST NOT depend on trusting the serving node, its TLS certificate, its DNS, or any statement it makes about itself.

**SCP-PROVSERVE-9001 (MUST NOT).** There is **no operator opt-out**, no configuration key, no build feature, and no per-context, per-author, or per-deploy setting that disables the affordance. `ProjectionPolicy` (§18.11.2.1) governs **who may access** content; it does not govern **whether accessed content is verifiable**.

**SCP-PROVSERVE-9002 (MUST, fail closed).** If a node cannot produce the verifiable form for a given item — missing epoch key, unresolvable author DID, absent or invalid author signature, a payload format that cannot carry provenance — it MUST NOT serve that item in **any** representation. It fails closed with a typed error. Serving a plain representation whose verifiable counterpart is unavailable is the false-guarantee shape the tenets forbid, and is forbidden here explicitly.

**Why "no opt-out" is the mechanism, not the ceremony.** The strongest external systems achieve a *hard* provenance guarantee only by eliminating the unsigned representation from the data model (Nostr: content exists only as a signed event; AT Protocol: no API writes a record outside a signed commit). Everything that made provenance optional got a *soft* guarantee whose failure mode is silent: C2PA documents whole-manifest stripping as a threat whose only mitigation is an out-of-band manifest repository, and states that partial removal is detectable while whole removal is not. The single piece of prior art for converting soft into hard is an out-of-band, independently-anchored declaration that *everything* is sealed (the expired `draft-flores-aidp-provenance`, whose `_aidp` DNS TXT record carries a sealing policy of `all` or `none`) — so that absence becomes positive evidence of tampering.

The maintainer's "no operator opt-out" ruling gives SCP that property **for free and more strongly**: because the guarantee is protocol-wide and admits no per-operator variation, a consumer needs no discovery mechanism and no per-operator policy fetch to know that a conformant SCP projection always offers the verifiable form. Absence is a signal — mechanically, exactly as tenet #1 says. An operator toggle would have destroyed this: the moment absence can mean "the operator chose not to," it can no longer mean "someone stripped it."

### Decision 1 — Bind the ciphertext into the envelope signature (`V2`)

The `BroadcastEnvelope` signature formula becomes, under a **new** domain separator `"SCP-BROADCAST-ENVELOPE-V2:"`:

```
Ed25519_sign(active_or_agent_signing_key, SHA-256(
    "SCP-BROADCAST-ENVELOPE-V2:"
    || version                    // 2 bytes BE
    || len(context_id) || context_id
    || len(author_did) || author_did
    || len(signing_key_id) || signing_key_id
    || sequence                   // 8 bytes BE
    || key_epoch                  // 8 bytes BE
    || timestamp                  // 8 bytes BE
    || nonce                      // 12 bytes raw
    || content_ciphertext_hash    // 32 bytes raw
    || provenance_hash            // 32 bytes raw
))

content_ciphertext_hash = SHA-256(encrypted_content)   // ciphertext || auth_tag, the whole field
```

**Why the *ciphertext* hash and not the plaintext hash.** ADR-038's objection — which stands and is not being reversed — is to *"storing SHA-256(plaintext) alongside ciphertext,"* which is a confirmation oracle for low-entropy messages. `SHA-256(encrypted_content)` is a deterministic function of a value already published in the clear. It reveals exactly zero bits beyond the ciphertext, so ADR-038's rationale does not reach it. It simultaneously **preserves** §5.14.5's pre-decryption-verification property, which was the *other* reason `content_hash` was omitted: `encrypted_content` is a cleartext envelope field, so a verifier hashes it and checks the signature with no key material at all. Both original objections are satisfied; neither is traded away.

Hash the whole `encrypted_content` field, including the AEAD tag: it binds the tag, so a tag bit-flip is rejected at signature check rather than at AEAD open, and it avoids introducing a `len < 16` slicing error path. The field is already bounded to 512 KiB on deserialization, so the cost is negligible.

**`signing_key_id` is added in the same bump.** `BroadcastEnvelope` carries no persona field today, so an `#agent`-signed broadcast is byte-indistinguishable from an `#active`-signed one and a verifier that tries both keys accepts either — cross-persona confusion that `InnerEnvelope` already closes and that §9.5.2 already requires at position 3. Deferring it would mean a *second* breaking change to the same public type, which the no-DOA-decisions tenet forbids.

**Hard cutover, no dual-accept window.** No verifier may accept `V1` and `V2`. A migration window in which both are accepted is a trivial downgrade: an attacker mounts the Finding-1 attack and the `V1` branch accepts it. The repo is pre-release and carries a standing no-migration-code rule, so the hard cutover is available; take it. `"SCP-BROADCAST-ENVELOPE-V1:"` is retired from the §9.18.2 domain-separator registry, replaced by `V2`.

**Scope note, stated so it is not mistaken for something larger.** This closes Finding 1 for *all* broadcast consumers, native and HTTP alike. It is not a projection feature that happens to fix a bug; it is a protocol-layer correctness fix that the projection guarantee happens to require. It would be needed even if HTTP projection did not exist.

### Decision 2 — Delete `open_broadcast_trusted`; make unverified decryption unnameable

`open_broadcast_trusted` and `open_broadcast_content` are **deleted**, not deprecated, not gated, not documented-against. `open_broadcast` — which requires the author's `ed25519_dalek::VerifyingKey` — becomes the only way to decrypt a `BroadcastEnvelope` anywhere in the tree. Every current caller (`projection.rs:1474`, `:1934`, `:2310`; `lib.rs:1258`) is rewritten to resolve the author's DID and pass the verifying key, and to fail closed per SCP-PROVSERVE-9002 when it cannot.

`BroadcastReplayDetector` is wired on the same paths, closing the second half of §5.14.5's unimplemented receive path.

**This is deliberately a type-level fix, not a gate.** CLAUDE.md warns against mechanical checks that *"redundantly re-check, in weaker source-text/AST/runtime form, a property the type system … already enforces soundly,"* and against denylists *"chasing one more spelling."* A CI grep for `open_broadcast_trusted` would be exactly that. Deleting the function makes skipping verification **not expressible** — closed by construction, enforced by the compiler, zero ongoing gate surface.

**Precedent, in this repo, just ratified.** ADR-062 §Decision 1 fixed the E1 in-memory-DHT defect by *deleting the `= InMemoryDhtClient` default type parameter* so that *"no silent in-memory DHT default is expressible."* Same disease (a convenience arm that silently nullifies a security property), same cure (remove the arm so the compiler enforces the invariant), same repo, an ADR that reached `Accepted` on 2026-08-10. Decision 2 is that pattern applied to signature verification.

**Relationship to ADR-062's prove-absence gate (G1).** ADR-062's status line records the G1 property as **not yet achieved** (`allow_unencrypted_storage` remains allowlisted three times and enabled in all four shipped FFI manifests, tracked as #2292's follow-up 1). That is a *feature-graph* gate over dev/test backends and it neither blocks nor is blocked by this ADR: Decision 2's enforcement is the type system, which needs no allowlist entry and adds no row to G1. Stated explicitly so nobody wires a dependency that does not exist — and stated the other way too: **this ADR must not add a gate line as a substitute for the deletion.** If a future reviewer proposes "keep `open_broadcast_trusted` and add a check-script," that is the non-convergent-enforcement anti-pattern and the answer is no.

### Decision 3 — The verifiable form is the sealed protocol artifact, at a parallel endpoint

For every projected item, a node MUST serve the **`BroadcastEnvelope` exactly as published** — the same bytes the relay stores, MessagePack-encoded — at a parallel, derivable address, under media type **`application/vnd.scp.broadcast-envelope`**, together with the epoch **decoding key** required to open it.

```
Human/browser form   GET https://site.example/about
                     → decrypted body, Content-Type from ContentMetadata

Verifiable form      GET https://site.example/.scp/verify/<blob_id_hex>
                     → application/vnd.scp.broadcast-envelope   (the sealed envelope bytes)

Decoding key         GET https://site.example/.scp/key/<routing_id_hex>/<key_epoch>
                     → the AES-256 broadcast key for that author-epoch
```

Both plain responses carry an RFC 8288 `Link` header advertising the verifiable form and the author DID:

```
Link: </.scp/verify/<blob_id_hex>>; rel="https://scp.limn.works/rel/verifiable-form";
        type="application/vnd.scp.broadcast-envelope"
Link: <did:dht:z6Mk…>; rel="https://scp.limn.works/rel/author"
```

Consumer procedure: fetch the envelope → resolve `author_did` → resolve the verification method named by `signing_key_id` → hash `encrypted_content` → verify the `V2` signature → fetch the epoch key → `open_broadcast` → deserialize `BroadcastContent` → compare `body` against the bytes served on the plain path.

**Why "publish the decryption key" is not the confidentiality hole it sounds like.** The key is being reclassified, not weakened. For a context whose effective `ProjectionRule` is `Public`, §18.11.6 already states the content is *"served without authentication"* — its confidentiality is **already zero by construction**, and the broadcast key protects nothing that the feed endpoint is not already handing out in plaintext. Publishing it removes no access control that exists; it converts a key that was doing no confidentiality work into a *decoding* key. For `Gated`, the key is **not published** — it is served over the *same authenticated request*, to the same consumer who just passed the same `messages:read` UCAN check that §5.14.4 says entitles them to request the key natively. So in neither case is a new grant created. This is a reclassification with a bounded, stated residue (below), not a carve-out.

**The one real residue, stated rather than buried.** A per-author *block* (§5.14.8) advances the epoch and denies the blocked subscriber the new key natively. A blocked subscriber holding a still-valid, unrevoked `messages:read` UCAN can pass the gated projection check and thereby obtain the new epoch key. **This divergence exists today and is not created here** — the same subscriber already receives the decrypted plaintext of that epoch from the feed endpoint — but Decision 3 widens it from "the projected items" to "any item under that author-epoch whose ciphertext they can obtain elsewhere." The fix is not to weaken this ADR: it is that per-author block must propagate to the projection's authorization state exactly as governance ban already does via `propagate_ban_keys` (§18.11.5). That is a real gap in §18.11.6, it is in scope, and it is written into the spec change and the PRD as a required acceptance criterion — not as a follow-up.

### Decision 4 — One artifact, one author signature; no separate content attestation

**Rejected: adding a second author signature over the plaintext inside `BroadcastContent`.** This was the more obvious reading of #2284's "public-signed-plaintext" fork and it is the wrong answer, for three reasons that compound:

1. **It reintroduces ADR-038's oracle as a load-bearing invariant.** A signature over `SHA-256(body)` *is* a confirmation oracle the moment it becomes visible to anyone lacking the body — the attacker guesses, recomputes, and calls `verify`. It would make "this signature must never escape the ciphertext boundary" a critical invariant *in the one component whose entire purpose is to decrypt inner content and re-serve it over HTTP*. Decision 1's ciphertext digest is oracle-free unconditionally, with no invariant to maintain.
2. **Two overlapping signed structures create a splice surface.** `context_id`, `author_did`, `sequence`, `key_epoch`, `timestamp`, and `provenance_hash` would appear in both the envelope signature and the inner attestation. Unless every verifier cross-checks every duplicated field, an attacker pairs message A's inner attestation with message B's outer envelope. This exact bug class is documented in IPNS, which shipped a record carrying both signed and unsigned copies of the same fields and had to add a normative *"MUST never be used unless it is the same as signed"* rule plus a field-equality check to close it. A cross-check that must be remembered is a defect.
3. **It buys nothing.** Either design requires teaching the decrypting consumer to resolve the author's `#active`/`#agent` key — the projection node resolves author keys for nothing today; its cached `member_keys` are for UCAN issuer verification only. The wiring cost is identical, and Decision 1 additionally fixes the native path.

### Decision 5 — Legacy raw-payload broadcast content is removed

§18.11.9 today serves legacy (no `BROADCAST_CONTENT_MAGIC`) payloads through the JSON feed only, and states *"all existing broadcast content should be re-published under the new format."* Under SCP-PROVSERVE-9002 a payload that cannot carry `ContentMetadata` cannot be served in a verifiable form that names its own path and content type, so it cannot be served at all. The legacy arm is **deleted**, along with the magic-prefix version-detection fallback. `BroadcastContent` becomes the only inner payload format.

This is the no-carve-out choice on purpose. Keeping a "legacy content is exempt from the guarantee" branch would be an invariant weakened to fit an inherited compatibility concern that the pre-launch posture does not actually impose.

### Decision 6 — The guarantee is invariant to the parked node-identity question

Discussion #2139 records the node-identity and custody model — whether the node holds any DID, whether the co-located participant *"shares the node's custody"* (§10.17) or the operator signs entirely off-box — as **open and parked**. This ADR does not resolve it and does not depend on it.

Decisions 0–5 are stated in terms of *the author DID named in the envelope*, whoever that turns out to be. Under every candidate custody model the guarantee holds identically: the served content carries the author's signature and provenance, and any consumer can verify it against a resolvable DID without trusting the node. The *strength* of the "compromised node cannot forge" property does vary with the model — it is maximal when the signing key is not node-held, which is the direction §10.17 and ADR-053 already point — but the guarantee itself is not contingent on that question being answered.

**Stated explicitly because the opposite would be an artifact-flow violation:** a downstream ADR must not resolve an upstream discussion's open question. Anyone reading this ADR as having settled node identity is reading it wrong.

---

## Alternatives considered

Each option is given the same treatment: what it is, what it costs, what it buys, and why it was or was not chosen. Costs are stated as concretely as benefits.

### Alt 1 — Envelope-with-published-key, ciphertext-bound signature **(CHOSEN — Decisions 1 + 3)**

*What:* bind `SHA-256(encrypted_content)` into the envelope signature; serve the sealed envelope plus the epoch decoding key at parallel endpoints.

*Costs.* A breaking change to a public wire format and to the domain-separator registry, requiring a hard cutover. The verifiable form is not human-inspectable — a consumer must implement MessagePack, AES-256-GCM, Ed25519, and DID resolution to read it, which is a real barrier for a casual verifier and cannot be done with `curl` and `openssl` alone. Publishing a decryption key for public contexts has **no external prior art** — an exhaustive survey of SXG, RFC 9421/9530, DSSE/in-toto, JWS-detached, COSE/C2PA, Nostr, IPFS/IPNS, AT Protocol, and W3C VC Data Integrity found *zero* deployed systems that encrypt public content and publish the key, because that construction has no confidentiality goal. That absence is a genuine cost: no external validation to lean on, and a reviewer's instinct will (correctly) flag it as unusual. It also carries the per-author-block residue named in Decision 3.

*Benefits.* One signature, one artifact, one verification code path shared byte-for-byte between the native SCP path and the HTTP path. No new canonicalization surface — the signed bytes are a fixed ciphertext, so none of the malleability, key-ordering, or silent-scope-reduction hazards that afflict signature schemes over structured data apply. No splice surface. Preserves both of §5.14.5's original properties (no plaintext oracle; verify-before-decrypt). Fixes Finding 1 for every consumer, not just HTTP ones. The verifiable form is *already stored* by the relay, so serving it requires no new production step.

*On the missing prior art.* The reframing that defuses it: SCP is not *choosing* to encrypt public content. The content is encrypted because the protocol's storage and transport layers are uniformly opaque — relays are dumb pipes that see only sealed blobs (§9.9.1). The verifiable form is simply *the protocol artifact as published*. Under that framing the architecture has strong prior art after all: **AT Protocol's `com.atproto.sync.getRecord`** is an unauthenticated HTTP GET returning *"data blocks needed to prove the existence or non-existence of record in the current version of repo"* as `application/vnd.ipld.car` — the protocol's own signed artifact, in its own media type, at a parallel endpoint, while the human-facing `app.bsky.*` API serves unsigned views at different paths. That is precisely Decision 3's shape. The only inherited difference is that SCP's artifact is AEAD-sealed rather than plain DAG-CBOR.

### Alt 2 — Public-signed-plaintext via a content attestation inside `BroadcastContent` **(REJECTED — Decision 4)**

*What:* leave `BroadcastEnvelope` untouched; add an author signature over `(context_id, author_did, sequence, key_epoch, timestamp, path, content_type, SHA-256(body), provenance_hash)` inside the encrypted `BroadcastContent`; the projection emits body plus attestation.

*Costs.* Reintroduces the ADR-038 plaintext-hash oracle as an invariant that must hold forever in the component least likely to hold it. Creates a six-field splice surface between two overlapping signed structures (the IPNS bug class). Requires a second signing operation, a second canonical encoding, and a second signature format kept in lockstep across four language bindings. Loses pre-decryption rejection of content forgeries. Does not fix Finding 1 for consumers that do not decrypt.

*Benefits — real, and worth naming.* No change to `BroadcastEnvelope`, so no wire break for relays and no `V2` cutover. Works uniformly for gated projection with no key disclosure at all, which sidesteps Decision 3's per-author-block residue entirely. Produces a verifiable form a consumer can check with plain bytes plus one Ed25519 verify, no AEAD and no MessagePack — materially lower barrier to independent verification, and closer to the ecosystem's dominant "sign the object, embed the proof" pattern (C2PA, Nostr, VC Data Integrity, FEP-8b32).

*Why rejected.* The oracle re-introduction and the splice surface are structural defects that must be *maintained against*, whereas Alt 1's costs are one-time (a cutover) or bounded-and-fixable (the block residue, which is being fixed in the same change). "Requires a discipline nobody breaks" loses to "the compiler forbids it" on the same grounds as Decision 2.

### Alt 3 — Restore a plaintext `content_hash` to the envelope signature **(REJECTED)**

*What:* the obvious fix — put `SHA-256(plaintext)` back at position 7, as §9.5.2 already specifies.

*Costs.* Directly reverses ADR-038 and reintroduces the confirmation oracle for low-entropy messages on the *native* path, where content is genuinely confidential. Destroys the pre-decryption-verification property. Contradicts §5.14.5's metadata-privacy statement about what the cleartext envelope contains.

*Benefits.* Simplest possible verification story: served plaintext is directly checkable against the envelope signature with no decryption at all. Would make the served-plaintext form verifiable *without* publishing any key — the single cleanest answer to Decision 3's residue.

*Why rejected.* The oracle is not theoretical for broadcast: gated and paid contexts carry confidential low-entropy content, and this construction lets any observer confirm a guessed body against a public signature. ADR-038's reasoning is correct and stands. Listed because it is the intuitive answer and because §9.5.2 currently *specifies* it — meaning this alternative is not hypothetical, it is a live spec defect that Decision 1 must overwrite rather than silently diverge from.

### Alt 4 — The node signs what it serves **(REJECTED)**

*What:* the node attests "I served these bytes," signing with its own key.

*Costs.* It is precisely the guarantee the ruling forbids: it makes verification mean "trust the node," so a compromised node forges freely and the property that motivated the whole ruling evaporates. It also requires the node to hold a DID-bound signing identity, contradicting §10.17 and ADR-053 (*"a node never participates in a context as itself"*) and pre-empting #2139's parked question from downstream.

*Benefits.* Cheapest to implement by a wide margin — no wire change, no key resolution, no consumer complexity — and it does provide genuine value against a *transport* attacker (a CDN or MITM) even though it provides none against the node.

*Why rejected, and why it is listed anyway.* It is the cheapest path and therefore the one a future reviewer under schedule pressure will propose. Recording the rejection with its rationale is the point of writing it down.

### Alt 5 — Content addressing only **(REJECTED)**

*What:* serve `blob_id` / a CID alongside the content and call that provenance.

*Costs.* A content address proves bytes match a hash; it proves nothing about authorship, authority, recency, or revocation. Worse, `blob_id` is computed *by the relay* at publish time (`server.rs:1262`), so a consumer who learns a `blob_id` from the same node it is checking has learned nothing — the check is circular. A compromised node substitutes both the bytes and the address.

*Benefits.* Free — the values already exist and are already served. Provides genuine deduplication and cache-coherence value, and is a sound *component* of a larger scheme (it is exactly the role a digest plays as an in-toto `subject`).

*Why rejected.* It answers "are these the bytes named by this identifier?" and the ruling asks "who authored these bytes?" Those are different questions. Retained as a non-normative convenience, never as the guarantee.

### Alt 6 — `Accept`-negotiated verifiable form on the same URL **(REJECTED for the transport shape)**

*What:* one URL; a consumer sends `Accept: application/vnd.scp.broadcast-envelope` and gets the sealed form, a browser gets HTML.

*Costs.* **Branch divergence** — the dominant failure mode in this whole problem space. As soon as the verifiable form and the human form are separately-produced artifacts selected by a request header, a compromised host can serve honest signed bytes to the tiny verifying audience and tampered plain bytes to everyone else, and the verifying audience is structurally unable to detect it. It also needs a correct `Vary` key, which for the only deployed precedent (SXG) depends on *relative* q-values between `application/signed-exchange` and `text/html` and is genuinely hard to express — a cache-poisoning surface. And the one ecosystem that shipped it is retiring it: Cloudflare's Automatic Signed Exchanges began removal on 2025-10-20, and Google Search documentation removed its SXG references on 2026-07-01.

*Benefits.* One URL, no address derivation, and content negotiation is the textbook HTTP answer to "same resource, different representation."

*Why rejected, and what is kept.* Parallel endpoints (Alt 1 / AT Protocol's shape) have the same divergence hazard *in principle*, so the hazard is closed by a different mechanism rather than by the URL layout: **Decision 2 forces the plain body to be derived from the verified artifact in the same request path** — the node cannot decrypt at all without checking the author signature, so the bytes it serves to a browser are provably the bytes it just verified. That is the structural closure; endpoint layout is then a free choice, and the parallel-endpoint form is chosen because it is cacheable, `Vary`-free, and matches the closest working system. The `Link` header from Decision 3 preserves negotiation's one real benefit — discoverability from the plain response — at zero cost, using RFC 8288 extension relation types (there is **no** registered IANA link relation for signatures or provenance; the only attempt, `draft-palmer-signature-link-relation`, expired in 2016 unadopted).

---

## External convention — primary sources consulted

Validated before accepting an internally-consistent design, per the standing rule.

| Source | What it establishes | Bearing |
|---|---|---|
| RFC 9421 (HTTP Message Signatures) §1.4, §7.2.1 | *"this specification does not define a means to directly cover HTTP message content"*; body coverage requires `Content-Digest`; signatures are reconstructed from the live exchange, not portable | An HTTP-header signature is **not** a portable provenance artifact. Rules out "just sign the response." |
| RFC 9530 (Digest Fields) §6.1, §6.3 | a digest alone is strippable and forgeable — *"an on-path malicious actor can either remove a digest value entirely or substitute it"*; a signature must cover the digest **and** the surrounding metadata | Why Decision 1 binds `content_type`/`path` transitively (inside `BroadcastContent`, inside the ciphertext, inside the hash) rather than leaving them unsigned. |
| DSSE `protocol.md` (PAE) | `PAE = "DSSEv1" ‖ SP ‖ LEN(type) ‖ SP ‖ type ‖ SP ‖ LEN(body) ‖ SP ‖ body` — domain separation plus injective length-prefixed framing | Confirms §9.5.1's `canonical_hash` shape is the right family. `V2` keeps every variable field length-prefixed. |
| in-toto Attestation v1 / Sigstore bundles | provenance ships as a signed *statement about* an artifact identified by digest; Sigstore carries **both** detached-over-digest and payload-in-envelope forms and picks by artifact kind | The industry did not universally pick A or B. Envelope-with-inline-payload for small structured artifacts; detached-over-digest for large opaque ones. A broadcast message is the former. |
| RFC 7515 App. F + RFC 7797 §5.1, §8 | detached payloads lift all character restrictions but transfer to the application *"responsibility for ensuring payloads … won't be modified during transmission"* | The sharpest cost of any plaintext-plus-detached-signature design: byte-fidelity through a text-transforming pipeline. Alt 1 does not pay it (ciphertext is opaque). |
| C2PA 2.1 + Security Considerations 1.0 §4.2.1.1–.2 | manifest stripping is a named threat; *partial* removal is detectable via hashes, *whole* removal is not; the only mitigation offered is out-of-band manifest repositories, which *"can introduce security and privacy issues"* | The flagship deployed provenance system has a **soft** guarantee. Direct justification for SCP-PROVSERVE-9001/9002. |
| Nostr NIP-01 / protocol README | `id = sha256(canonical positional serialization)`, schnorr `sig`; *"Relays can also lie about data published by others, but … every note is signed"*; clients verify | Hard guarantee achieved by eliminating the unsigned representation. Purest deployment of signed-plaintext-over-untrusted-relays. |
| AT Protocol repository + sync specs; `com.atproto.sync.getRecord` | unauthenticated HTTP GET returning *"data blocks needed to prove the existence or non-existence of record"* as `application/vnd.ipld.car`; signature covers a commit whose `data` is an MST root; keys resolved from the DID document because *"neither the signature itself nor the signed commit indicate … the specific public key used"* | The closest working system to this requirement, and the direct model for Decision 3's parallel endpoint + protocol-native media type. Also validates `signing_key_id`: they had to solve the same key-identification gap. |
| IPNS Record spec §5.2–§5.3 | `"ipns-signature:"` prefix; `signatureV2` over the CBOR `data`; normative *"Value from `IpnsEntry.value` MUST never be used unless it is the same as signed"* plus a V1/V2 field-equality check | The dual-field / splice bug class, from a system that shipped it and had to patch it. Decision 4's second rejection ground. |
| RFC 8785 (JCS) §1, §3.2.3, §5; W3C VC Data Integrity §2.4.3 | canonicalization is required for signing *structured* data, and brings malleability, UTF-16-ordering subtleties, and silent-scope-reduction (*"MUST throw an error … when data is dropped by a JSON-LD processor"*) | Alt 1 signs a fixed byte string and has **no** canonicalization surface. A material, often-overlooked advantage. |
| Mozilla standards-positions, "Signed HTTP Exchanges" (`negative`) | *"the ability for an origin to act on behalf of another without a client ever contacting the authoritative server is worrisome, as is the removal of a guarantee of confidentiality … the host serving the web package has access to plain text"* | The one browser-vendor objection touching this design. It is about **browser origin semantics**, which SCP does not attempt to hijack. Its confidentiality half argues *for* Alt 1's shape. |
| `draft-flores-aidp-provenance` §3.3, §4.6 (expired) | detached seal over *"the served bytes exactly as served"*, no canonicalization; a `_aidp` DNS TXT record declaring a sealing policy of `all` or `none` | The only prior art for converting optional provenance into a hard guarantee. SCP-PROVSERVE-9001 achieves the same effect protocol-wide, without a per-operator declaration. |
| RFC 8288 (Web Linking); IANA Link Relations registry | extension relation types as full URIs are conformant; **no** registered relation exists for signature/provenance/digest; `draft-palmer-signature-link-relation` expired 2016 unadopted | Why Decision 3 uses a URI relation type and does not wait on registration. |

Two honest negative results, recorded because they are load-bearing:
- **No published WebKit/Apple position on SXG exists.** Safari never implemented it; there is no opposition statement. Do not cite one.
- **No deployed prior art exists for encrypting public content and publishing the decryption key.** Alt 1's key-publication step stands on its own reasoning (the key is doing no confidentiality work for a `Public` rule) and on the AT-Protocol-shaped reframing, not on precedent.

---

## Consequences

**Positive.** Tenet #1 holds for served content, mechanically. Finding 1 — a content-attribution forgery exploitable by any subscriber of any broadcast author, and partially by a passive relay — is closed protocol-wide. The unverified decryptor becomes inexpressible. Three spec contradictions are reconciled to one authority. A consumer's verification code is identical on the native and HTTP paths.

**Negative, stated plainly.** A breaking change to a public wire format and to §9.18.2, with a hard cutover and no dual-accept window. All existing broadcast content must be re-published (already anticipated by §18.11.9). Every projection request gains a DID resolution and an Ed25519 verification; the existing 60-second UCAN validation cache is the model for amortising the key lookup, and the per-IP rate limiter of §18.11.6 already exists for the same reason. Verification requires MessagePack + AES-GCM + Ed25519 + DID resolution, which is a real barrier for a casual verifier — a reference verifier in each SDK is therefore part of the work, not an optional extra. `open_broadcast_trusted` deletion touches four call sites and their tests.

**Neutral.** Browsers are unaffected: they receive the same bytes with two extra `Link` headers.

---

## Enforcement

Per CLAUDE.md's "enforce mechanically" tenet **and** its warning against non-convergent enforcement, this ADR adds **no new gate script**.

1. **The `open_broadcast_trusted` deletion is the enforcement** for "no unverified decryption." The compiler is the check; there is nothing to grep for because the name will not exist.
2. **`open_broadcast`'s signature is the enforcement** for "the author's key was resolved" — it takes a `&VerifyingKey` and there is no way to call it without one.
3. **The `V2` domain separator is the enforcement** for the hard cutover — a `V1` signature simply fails to verify.
4. **Existing surfaces are extended, not duplicated:** the §9.18.2 domain-separator registry row is replaced; `pipeline_wiring.rs` gains an assertion that the projection path calls `open_broadcast`; the SDK capability matrix gains the reference-verifier rows. Extending existing coverage is the legitimate modification category under CLAUDE.md's enforcement-file rule.

No allowlist, no denylist, no name-matching, nothing that grows by one entry per new spelling.

---

## Ratification — what needs a human signature, and why

The **guarantee** (Decision 0) is the maintainer's, ruled 2026-07-14, and is not in question.

Three items below it are this ADR's own design and constitute permanent, public commitments that no agent should self-authorize:

1. **The `V2` envelope signature and its hard cutover** (Decision 1) — a breaking change to a public wire format and to the domain-separator registry, in a protocol whose "no DOA decisions" tenet makes such changes one-shot.
2. **Publishing the epoch broadcast key for `Public`-rule contexts** (Decision 3) — sound on the stated reasoning, but with zero external precedent, so it deserves a human look rather than an agent's confidence.
3. **Deleting `open_broadcast_trusted` outright** (Decision 2) — removing a public API with no replacement for its current callers other than "resolve a key and fail closed."

Until these are ratified this ADR remains `Proposed`, and per the standing rule that downstream must not build on an unsettled upstream, every story in `.docs/prds/provenance-bearing-projection.json` carries **`blockedByIssues: [2294]`**. **This is not a deferral of the work** — the design is complete and written; what is outstanding is a signature on a permanent commitment, which is exactly the class of thing the escalation rule reserves for a human. On ratification, flip this status to `Accepted` and the stories unblock mechanically.

**Tracking:** ratification is **#2294**. The restored ruling and the work it governs are **#2295**, which retires **#2135** and closes **#2284**.

**Not blocked on, and deliberately so:** the node-identity and custody question of Discussion #2139 (see Decision 6), and ADR-062's open G1 gap (#2292 follow-up 1, see Decision 2).

---

## Non-goals / boundaries

- **Does not decide node identity or custody.** Decision 6. #2139 stays parked; this design is invariant to its outcome.
- **Does not change relay behaviour.** Relays continue to see opaque sealed blobs. The §9.9.1 relay capability ceiling is untouched.
- **Does not add confidentiality to public content.** Publishing a decoding key for a `Public` rule removes nothing, because §18.11.6 already serves that content unauthenticated.
- **Does not address encrypted-context (MLS) content.** `InnerEnvelope` already binds `payload_hash` and `signing_key_id` (§9.5.2) and has no projection surface. Out of this ADR's subject matter, not deferred from it.
- **Does not build a browser-side verifier.** Browsers are not verifiers and Decision 3 does not pretend otherwise; the `Link` header is an affordance for agents, crawlers, and archivers.

---

## Provenance chain

`GitHub Discussion #2139` (maintainer ruling, 2026-07-14 — *"Decision: guarantee it"*) → `issue #2135` comment thread (same ruling, then closed `NOT_PLANNED` under a withdrawn title — the loss event) → `issue #2284` (independent rediscovery, 2026-08-10, recorded as unresolved) → **this ADR** → spec §5.14.5 / §5.14.12 / §9.5.2 / §9.18.2 / §10.12.11 / §18.6.4 / §18.11 → `.docs/prds/provenance-bearing-projection.json` → code.

Verified sources for every code claim: `crates/scp-protocol/src/crypto/sender_keys/broadcast.rs` (`:165` struct, `:441-460` signing payload, `:620-652` `open_broadcast`, `:670` `open_broadcast_trusted`, `:766` `BroadcastReplayDetector`); `crates/scp-node/src/projection.rs` (`:1388-1405` `FeedMessage`, `:1474`/`:1934`/`:2310` decrypt sites); `crates/scp-node/src/lib.rs:1258`; `crates/scp-runtime/src/context/messaging_helpers.rs:1691-1696`; `crates/scp-transport/src/native/server.rs:1262`.
