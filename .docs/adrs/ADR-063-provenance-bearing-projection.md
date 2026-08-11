# ADR-063: Provenance-Bearing Projection — Served Content Is Always Retrievable in Verifiable Form

**Status:** Proposed (2026-08-10). **Two distinct things are being recorded here and they have different standing — read this before treating any part as settled.**

- **The guarantee itself is DECIDED, by the maintainer, on 2026-07-14.** Its only durable record is GitHub Discussion #2139, under *The maintainer's stance / decisions*: *"**Provenance-bearing access is a guarantee, not an operator toggle:** access to the content guarantees the option of pulling it as provenance-bearing data. **Decision: guarantee it.**"* This ADR does not re-open it, and nothing below may weaken it.
- **The mechanism that delivers the guarantee is this ADR's own design work.** The maintainer ruled on the *property*; the *mechanism* — including a breaking change to the `BroadcastEnvelope` signature formula — was never put to a human. §Ratification states what needs a signature, what does not, and why.

> **Provenance honesty about the ruling itself — read this, because the alternative is the failure this ADR was written about.** The ruling was made **in conversation** on 2026-07-14 and is quoted in session records as *"keep it so that access guarantees the option of pulling content as prov bearing data"* → *"guarantee it."* **Those exact strings appear in no GitHub artifact.** The nearest durable record, Discussion #2139, is an agent's third-person transcription, in a thread whose own status header reads *"Open design questions — **parked, not decided** … **no conclusions are asserted here.**"* And #2135's closing comment retroactively disclaimed the comment block that carried the ruling, as *"a 'settled requirement' that [is] **not decided** and should not be relied on"* — a disclaimer later narrowed to cover only the *approach*, but not narrowed in the text itself.
>
> So: the ruling is real, it is being acted on, and **this ADR is the first artifact that actually carries it.** What #2294 confirms is therefore not a recorded decision but a **first written statement of one**. An ADR whose thesis is *"a ruling that lives only in an issue comment will be lost"* cannot itself found its central premise on an unsourced quotation and a self-disclaiming thread without saying so plainly. Anyone who finds this ADR should know exactly how strong its foundation is.

**Supersedes in fact (not in form):** nothing. **Retires:** issue #2135 (closed `NOT_PLANNED` under a title describing a plan its own comment thread withdrew). **Resolves:** issue #2284. **Relates to:** ADR-038 (Content Access Key Layer — the confirmation-oracle rationale this ADR must not violate), ADR-039 (`#active`/`#agent` multi-key verification methods), ADR-042 (structured broadcast content), ADR-053 + spec §10.17 (node is not a participant), ADR-062 (capability injection / prove-absent dev backends — **Accepted**; supplies the enforcement pattern used in §Decision 2), ADR-052 + `.docs/standards/construction.md` (agent-first API design).

**Upstream spec basis:** §5.14 (Broadcast Contexts), §5.14.5 (`BroadcastEnvelope`), §9.5.1 (Canonical Hash Construction), §9.5.2 (Signed Structure Definitions), §9.10.4 (Per-Context Pseudonyms), §10.12.11 (Self-Hosted Website Surface), §10.17 (Node vs. Participant), §13.2 (Version Field in Wire Structures), §18.11 (HTTP Broadcast Projection), §24.3.5 (Counterparty Privacy in Provenance).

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

Without the guarantee, TLS proves you reached the host and proves nothing about who authored the bytes. "Untrusted node" silently degrades to "trust the node for content integrity" — precisely what the encryption-as-access-control and provenance-everywhere tenets exist to prevent. With the guarantee, **tampering is always detectable**: altered bytes fail a signature check against the author's resolvable DID, independent of the node.

**Unforgeability is a separate and weaker claim, and this ADR does not overstate it.** Whether a compromised host can *author* new content in the operator's name depends on where the author's signing key lives, and in the bundled `--self-host` shape §10.17 specifies today the key is in the node's process. See Decision 6, which states the consequence rather than assuming the favourable custody model.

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

### Decision 1 — Bind the ciphertext into the envelope signature

The `BroadcastEnvelope` signature formula is **corrected in place**, under the existing domain separator `"SCP-BROADCAST-ENVELOPE-V1:"`:

```
Ed25519_sign(active_or_agent_signing_key, SHA-256(
    "SCP-BROADCAST-ENVELOPE-V1:"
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

**`signing_key_id` is added in the same correction.** `BroadcastEnvelope` carries no persona field today, so an `#agent`-signed broadcast is byte-indistinguishable from an `#active`-signed one and a verifier that tries both keys accepts either — cross-persona confusion that `InnerEnvelope` already closes and that §9.5.2 already requires at position 3. Both are defects in one preimage; correcting that preimage twice would be strictly worse than correcting it once.

**No version bump — the formula is corrected in place.** The separator stays `"SCP-BROADCAST-ENVELOPE-V1:"`. There is no `V2`, no `V1`/`V2` coexistence, no cutover window, no dual-accept rule, and consequently no downgrade analysis: there is only ever one formula, and a signature computed over the old field list simply fails to verify under the corrected one.

This is accuracy, not leniency. Introducing a `V2` would assert that a `V1` existed *for someone* — that some counterparty had verified under the old formula and needed a path forward. **No such counterparty exists.** The project is pre-release, no SDK has shipped, and — verified across the tree at the time of writing — nothing outside `crates/scp-protocol` computes or checks a broadcast-envelope preimage: no language binding, no pinned known-answer digest, no conformance fixture. The only in-tree consumers are the two runtime send paths and the protocol crate's own `seal_broadcast` / `open_broadcast`, all of which change together. A version bump for an audience of nobody manufactures a migration story, a retired-separator registry row, and a permanent "MUST NOT accept `V1`" rule that every future reader must carry, all to describe an event that never happened. **While the protocol is pre-release, a wrong signed structure is corrected in place under its existing separator; a separator increments only for a change a released counterparty could observe (§13.2).**

> **Correction record.** An earlier version of this decision bumped the separator to `"SCP-BROADCAST-ENVELOPE-V2:"` and built the whole versioned-transition apparatus around it: a hard-cutover ruling, a dual-accept rejection with its downgrade argument, a retired-separator row in the §9.18.2 registry, a `V1`-rejection clause in the §25 test vectors, and consequence text framed as a migration. **All of that scaffolding is deleted.** It was internally consistent and entirely fictional — it described the management of a transition between two audiences, one of which does not exist. The *substance* is unchanged and is the entire reason this decision exists: the preimage bound no content, that is a live exploitable forgery (Finding 1), and binding `content_ciphertext_hash` fixes it. Only the versioning wrapper goes.

**Scope note, stated so it is not mistaken for something larger.** This closes Finding 1 for *all* broadcast consumers, native and HTTP alike. It is not a projection feature that happens to fix a bug; it is a protocol-layer correctness fix that the projection guarantee happens to require. It would be needed even if HTTP projection did not exist.

### Decision 2 — Delete `open_broadcast_trusted`; make unverified decryption unnameable

`open_broadcast_trusted` and `open_broadcast_content` are **deleted**, not deprecated, not gated, not documented-against. `open_broadcast` — which requires the author's `ed25519_dalek::VerifyingKey` — becomes the only way to decrypt a `BroadcastEnvelope` anywhere in the tree. Every current caller (`projection.rs:1474`, `:1934`, `:2310`; `lib.rs:1258`) is rewritten to resolve the author's DID and pass the verifying key, and to fail closed per SCP-PROVSERVE-9002 when it cannot.

`BroadcastReplayDetector` closes the second half of §5.14.5's unimplemented receive path — **on the subscriber transport receive path, and there only.** It MUST NOT be invoked from any projection handler, nor from any helper a projection handler calls.

> **Correction record.** An earlier version of this decision said the replay detector is *"wired on the same paths"* — meaning the four projection call sites — and PBP-003/PBP-006 carried a criterion permitting it to live in "the verified-open helper **or its documented caller contract**," which licensed exactly that wiring. It is wrong, and it would have taken down every projected site the first time a consumer read out of order.
>
> `BroadcastReplayDetector::check_and_advance` (`crates/scp-protocol/src/crypto/sender_keys/broadcast.rs:785`) is a **monotonic per-author high-water mark**: it accepts a sequence strictly greater than the last one seen, then advances the mark. That is the right primitive for a **stream** — a subscriber consuming a relay subscription in publication order, where a repeated or regressing sequence is a replay.
>
> The projection handlers are not a stream. They are **random-access reads**: `?since=<blob_id>` pagination (§18.11.3), a direct `GET /messages/<blob_id>` (§18.11.4), and a path lookup into the deploy index (§18.11.10) that resolves whichever asset a browser happens to request, in whatever order the page references them. Under a high-water mark, one fetch of the highest-sequence blob permanently poisons every lower-sequence item: the site breaks, the archive empties, and the failure is indistinguishable from content revocation. It is also shared mutable state on an anonymous surface — one reader's request order would decide what every other reader can see. A self-inflicted denial of service on the exact surface this ADR exists to make trustworthy.
>
> **Projection integrity does not need it and is not weakened by its absence.** Replaying an *authentic* envelope to a read-only random-access reader returns the same authentic bytes the reader would have received anyway; there is no state to corrupt and no ordering to subvert. Every substantive forgery is already rejected by the envelope signature (Decision 1) and the `ContentAttestation` (Decision 3), both of which are stateless checks. The verified-open helper is therefore explicitly **not** the place for the check: a decryption primitive shared by streaming and random-access callers must not carry stream-only state.

**This is deliberately a type-level fix, not a gate.** CLAUDE.md warns against mechanical checks that *"redundantly re-check, in weaker source-text/AST/runtime form, a property the type system … already enforces soundly,"* and against denylists *"chasing one more spelling."* A CI grep for `open_broadcast_trusted` would be exactly that. Deleting the function makes skipping verification **not expressible** — closed by construction, enforced by the compiler, zero ongoing gate surface.

**Precedent, in this repo, just ratified.** ADR-062 §Decision 1 fixed the E1 in-memory-DHT defect by *deleting the `= InMemoryDhtClient` default type parameter* so that *"no silent in-memory DHT default is expressible."* Same disease (a convenience arm that silently nullifies a security property), same cure (remove the arm so the compiler enforces the invariant), same repo, an ADR that reached `Accepted` on 2026-08-10. Decision 2 is that pattern applied to signature verification.

**Relationship to ADR-062's prove-absence gate (G1).** ADR-062's status line records the G1 property as **not yet achieved**: `allow_unencrypted_storage` remains allowlisted three times in `scripts/check-shipped-feature-graph.sh` and enabled in all four shipped FFI manifests. Note that this gap is **not tracked by any issue** — it is a bullet under *"Follow-ups (deliberately not fixed here)"* in the description of PR **#2292**, which is merged, so the bullet is now inert prose in a closed artifact. An earlier draft of this ADR cited it as "tracked as #2292's follow-up 1," which was itself the deferral-dressed-as-a-decision pattern this ADR opens by condemning. Naming it here does not track it either; it needs an issue, which is outside this ADR's subject matter to file but is recorded so the next reader does not repeat the mistaken citation. That gap is a *feature-graph* gate over dev/test backends and it neither blocks nor is blocked by this ADR: Decision 2's enforcement is the type system, which needs no allowlist entry and adds no row to G1. Stated explicitly so nobody wires a dependency that does not exist — and stated the other way too: **this ADR must not add a gate line as a substitute for the deletion.** If a future reviewer proposes "keep `open_broadcast_trusted` and add a check-script," that is the non-convergent-enforcement anti-pattern and the answer is no.

### Decision 3 — The verifiable form is the plaintext plus an author `ContentAttestation`; no key is ever published

`BroadcastContent` (§18.11.9) gains a mandatory `attestation` member: an Ed25519 signature by the author, under the domain separator `"SCP-CONTENT-ATTESTATION-V1:"`, over a canonical §9.5.1 preimage of `context_id`, `author_did`, `signing_key_id`, `sequence`, `key_epoch`, `timestamp`, `path`, `content_type`, and `SHA-256(body)`. It is minted by the author at publish time, alongside the envelope signature, and it lives **inside** the AEAD ciphertext — so relays never see it and the `BroadcastEnvelope` wire format is unchanged.

> **Correction record — `provenance_hash` is cut from the attestation preimage, and only from it.** An earlier version of this decision put `provenance_hash` at position 10, mirroring the envelope's field set. That was mirroring for its own sake, and it was wrong for a mechanical reason: **every field in a signed preimage becomes a mandatory public field of the served document**, because a consumer who cannot reconstruct the preimage cannot verify. Signing the provenance hash therefore *forced* the attestation document to publish provenance in the exact byte-form the author signed — which is raw, unpseudonymized `counterparties` whenever the source context's `counterparty_policy` is `full`. §24.3.5 forbids precisely that on a surface an anonymous consumer can reach, in terms that admit no policy exception.
>
> Worse, it made §24.3.5's own `redact_counterparties` remedy — a *retroactive* operation, applied when a policy changes after publication — permanently unimplementable for all broadcast content. You cannot retroactively redact a value that an immutable author signature commits to. A signature that freezes a privacy decision at publish time removes the ability to ever revise it, for every message ever published.
>
> **What is given up, stated plainly rather than glossed.** The `provenance` member of the attestation document is now *not* covered by the `attestation` signature. An HTTP consumer verifies **authorship and body integrity** cryptographically; the provenance it reads alongside is node-asserted. That is a real reduction, and it is the correct trade — the alternative on offer was never "signed provenance," it was "signed *raw* provenance, unredactable forever," and the serve-time pseudonymization §Decision 7 requires could not have survived any publish-time signature in any case. The claim SCP-PROVSERVE-9000 makes — authored by the named DID, unaltered — is unaffected, because `author_did` and `body_sha256` remain in the preimage. §18.11.13.2 states the unsigned-provenance property to the consumer explicitly, so nobody mistakes it for attested.
>
> **The native path is untouched.** The envelope preimage still binds `provenance_hash` (§5.14.5). That path is encrypted, has no public export, and is read only by parties holding the broadcast key, so §24.3.5's export rule does not reach it and there is nothing to weaken.
>
> Nothing had to be migrated: no code, no pinned vector, and no SDK had ever computed the attestation preimage. `"SCP-CONTENT-ATTESTATION-V1:"` is therefore edited in place rather than superseded — the same pre-release in-place-correction rule Decision 1 applies to the envelope.

For every projected item, a node MUST serve, at a parallel derivable address, the **body bytes exactly as authored** together with that attestation and the item's provenance:

```
Human/browser form   GET https://site.example/about
                     → body bytes, Content-Type from ContentMetadata

Verifiable form      GET https://site.example/.well-known/scp/attest/<blob_id_hex>
                     → application/vnd.scp.content-attestation+json
                       { author_did, signing_key_id, context_id, sequence, key_epoch,
                         timestamp, path, content_type, body_sha256, provenance,
                         attestation }
```

Every member of that document except `provenance` is a field of the signed preimage, which is what makes the document self-verifying. `provenance` is carried alongside, pseudonymized per §Decision 7, and is **not** covered by `attestation` — see the correction record above.

The plain response carries RFC 8288 `Link` headers advertising the verifiable form and the author DID.

Consumer procedure: fetch the plain body → fetch the attestation document → resolve `author_did` → resolve the verification method named by `signing_key_id` → recompute `SHA-256(body)` and confirm it equals `body_sha256` → rebuild the canonical preimage → verify. **One Ed25519 verification over bytes the consumer already holds.** No decryption, no MessagePack, no key.

**No key is published, at any rule, ever.** This is the decisive property and it is why this shape was chosen over the alternative in Alt 1.

> **Reversal record.** An earlier draft of this ADR decided the opposite: serve the sealed `BroadcastEnvelope` plus the epoch broadcast key at `/.scp/verify/` and `/.scp/key/`, on the reasoning that for a `Public` projection rule the key "protects no confidentiality that exists." **That reasoning was false and the decision is reversed.** It silently equated the *key's* scope with the *projection's serving* scope, and those are not equal. The broadcast key is per-author-per-epoch and covers everything that author published to that context at that epoch — which is strictly more than what the projection serves:
>
> - **Superseded deploys.** §18.11.10 serves only blobs under `current_deploy_id`; prior deploys stay in blob storage for their TTL under the same epoch key. Publishing it would decrypt every retracted page and rolled-back draft. For a self-hosted site this is the likeliest real leak.
> - **Aged-out ciphertext.** Once a blob passes its TTL the projection stops serving it, but anyone holding the ciphertext plus a published key decrypts it forever — converting a time-bounded availability property into permanent disclosure.
> - **Other relays.** `routing_id` is public (§5.14.6), so any blob that author published to that context on a relay this node does not project becomes readable.
> - **The relay ceiling.** "Relays are untrusted dumb pipes" is a *cryptographic* property, not a behavioural one. Publishing the key at an unauthenticated URL lets the relay — which stores every ciphertext for that `routing_id` — read all of it. The earlier draft's non-goal claiming the §9.9.1 ceiling was "untouched" was simply wrong.
> - **The epoch-purge remedy.** §18.11.4/§18.11.5 make a `Both`-scope governance ban permanent by purging epoch keys so historical content "is no longer decryptable." That remedy rests entirely on the node being the sole key holder. Publishing the key once — to one client, one CDN — makes a governance action specified as permanent merely advisory. This was an invariant destroyed to fit a design choice, and the earlier draft did not notice.
> - **Per-author blocks.** §5.14.8 blocking works by advancing the epoch so the blocked party never receives the new key. Under a `Public` rule the key endpoint is unauthenticated, so there is no DID to deny — the blocked subscriber simply fetches it. The earlier draft claimed a denial-set fix covered this; it cannot, for the unauthenticated case.
> - **It was not even addressable.** The endpoint was specified as `/.scp/key/<routing_id>/<epoch>` and described as returning "the key for that author-epoch" — with no author component in the address. That shape was inherited from `ProjectedContext.keys: HashMap<u64, BroadcastKey>` (`crates/scp-node/src/projection.rs:376`), a per-epoch-only registry that encodes a single-author assumption the spec elsewhere contradicts (§18.11.2.1 allows per-author rules on one context; §18.11.5 rotates keys per author). An accidental data-structure shape had been copied into a public URL.
>
> Every one of those dissolves under Decision 3 as it now stands, because nothing is published but the content and a signature over it.

**Address.** The verifiable form lives under `/.well-known/scp/` (RFC 8615), the prefix this spec already uses for the discovery on-ramp (§18.3) — not a second, novel `/.scp/` prefix. Beyond avoiding drift, this is a deployment correctness point: many servers and CDNs deny dotfile-prefixed paths (`location ~ /\.`) by default, so a `/.scp/` provenance surface would be silently 403'd in front of exactly the self-hosted nodes it exists to protect, whereas `/.well-known/` is special-cased everywhere. It also makes the path reservation free — `.well-known` is already reserved by RFC 8615, so no publish-time `ContentPath` rejection rule is needed.

### Decision 4 — Why the attestation and the envelope signature are both required, and neither is redundant

They protect different things on different paths, and each is necessary:

- **The envelope signature (Decision 1) protects the native path.** It binds the ciphertext, so a broadcast-key holder cannot substitute content while reusing the author's signature, and the check is performed *before* decryption — rejecting forgeries without touching key material.
- **The `ContentAttestation` (Decision 3) protects the HTTP path.** A consumer receiving plaintext cannot check the envelope signature, which commits to a ciphertext they do not have. The attestation is the only thing that binds *served bytes* to an author.

**Why the two do not create a splice surface.** They share six fields (`context_id`, `author_did`, `signing_key_id`, `sequence`, `key_epoch`, `timestamp`), which is the shape that produced the IPNS dual-field bug — where a record carried both signed and unsigned copies and needed a normative *"MUST never be used unless it is the same as signed"* rule plus a field-equality check. Here it does not arise, and the reason is structural: the attestation lives inside `encrypted_content`, and the envelope signature commits to `SHA-256(encrypted_content)`. **The outer signature transitively commits to the inner one.** Pairing message A's attestation with message B's envelope changes B's ciphertext and invalidates B's envelope signature. There is no cross-check for a verifier to remember, because the composition enforces it.

**Why the attestation is not an ADR-038 confirmation oracle.** A signature over `SHA-256(body)` is an oracle only to a party who holds the signature and lacks the body: they guess, recompute, and call `verify`. **That party does not exist here.** On the native path the attestation is inside the AEAD ciphertext, so anyone who can read it already holds the body. On the HTTP path SCP-PROVSERVE-9002 forbids serving either representation without the other, so a consumer holding the attestation holds the body by construction. And for a `Public` rule the body is public by definition, which is the whole point of projecting it. The oracle requires a separation this design never creates.

> **Correction record.** An earlier draft rejected the attestation on three grounds, and all three were wrong. (1) The oracle claim was overstated — it named a hazard without identifying any party who could exploit it, for the reasons just given. (2) The splice claim was defeated by this ADR's own Decision 1, as shown above; the draft argued the two decisions were in tension when in fact one closes the other's stated risk. (3) The draft asserted the attestation "buys nothing" thirty-odd lines after listing three real benefits for it. That is not a symmetric comparison; it is a rejection written to justify a pick already made. The costs the attestation genuinely does carry — a second signing operation, a second canonical encoding, and a second domain separator to keep registered — are real, and are stated in Alt 2 without a thumb on the scale.

### Decision 5 — Legacy raw-payload broadcast content is removed

§18.11.9 today serves legacy (no `BROADCAST_CONTENT_MAGIC`) payloads through the JSON feed only, and states *"all existing broadcast content should be re-published under the new format."* Under SCP-PROVSERVE-9002 a payload that cannot carry `ContentMetadata` cannot be served in a verifiable form that names its own path and content type, so it cannot be served at all. The legacy arm is **deleted**, along with the magic-prefix version-detection fallback. `BroadcastContent` becomes the only inner payload format.

This is the no-carve-out choice on purpose. Keeping a "legacy content is exempt from the guarantee" branch would be an invariant weakened to fit an inherited compatibility concern that the pre-launch posture does not actually impose.

### Decision 6 — Verifiability is invariant to the parked node-identity question; anti-forgery value is not, and today it is zero in the bundled shape

Discussion #2139 records the node-identity and custody model — whether the node holds any DID, whether the co-located participant *"shares the node's custody"* (§10.17) or the operator signs entirely off-box — as **open and parked**. This ADR does not resolve it and does not depend on it. Decisions 0–5 are stated in terms of *the author DID named in the envelope*, whoever that turns out to be.

But two different properties are at stake and they must not be conflated:

- **Verifiability is genuinely invariant.** Under every candidate custody model, served content carries the author's signature and provenance and any consumer can verify it against a resolvable DID without trusting the node. This holds unconditionally.
- **"A compromised node cannot forge" is *contingent on custody*, and in the shape `--self-host` actually is today, it is false.** §10.17 specifies the self-host binary as the **bundled** shape: a co-located SDK participant client *"running inside the node process and **sharing the node's custody**."* If the author's signing key is in the node's process, an attacker who compromises the node holds it and mints attestations that verify correctly against the author's resolvable DID. The property is not weakened in that shape — it is **absent**.

An earlier draft of this ADR said the property's *"strength does vary with the model."* That is a hedge describing a spectrum, and this is a binary. Worse, the same draft wrote the strong claim flatly into normative spec text (§10.12.11), roughly a thousand lines from the §10.17 clause that contradicts it — reproducing, inside the fix, the exact multi-section-contradiction failure mode this ADR exists to correct. Both are now stated honestly.

**What follows, and what does not.** The honest statement is that this ADR delivers the guarantee's *verifiability* half unconditionally, and its *anti-forgery-against-a-compromised-host* half only when the author's signing key is not held by the serving process. That is a real, material argument for off-box custody — and it is precisely the question #2139 has parked. **It is not this ADR's to answer.** A downstream ADR must not resolve an upstream discussion's open question, and inventing an answer here to make a security claim land better would be exactly that. It is recorded as input to #2139, not as a decision.

**Stated explicitly:** anyone reading this ADR as having settled node identity is reading it wrong, and anyone quoting the guarantee as "a compromised self-hosting box cannot forge" without the custody qualifier is quoting it wrong.

### Decision 7 — Provenance served on an unauthenticated projection surface is pseudonymized

Decision 3's correction closes the **signing** half of the §24.3.5 conflict. The **export** half survives it independently and has to be closed on its own terms.

§18.11.13 and PBP-008 require every projected representation to emit `provenance` — on the feed (§18.11.3), on the per-message endpoint (§18.11.4), and in the attestation document itself. A `DataProvenance` whose `counterparties` were attached under a source context with `counterparty_policy: full` carries **raw counterparty DIDs**, and §24.3.1 makes `full` a legitimate, supported setting. Serving those DIDs to an anonymous HTTP consumer discloses the membership roster of a context that consumer is not a member of — which is a context-isolation breach, and which §24.3.5 forbids in terms that admit no policy exception: a querier without membership in the source context *"MUST NOT receive raw counterparty DIDs … regardless of policy,"* and export is *"always pseudonymized at minimum."*

**§24.3.5 as written did not reach the projection surface, and the gap is structural rather than accidental.** Its clauses are addressed to the provenance **store** (cross-context queries against it) and to **export** (audit, cross-system transfer, backup). An anonymous HTTP consumer of a projected page is neither a querier of a store nor a recipient of an export in any enumerated sense, so a literal reading leaves the surface uncovered — while the reasoning behind every one of those clauses applies to it exactly. §24.3.5 therefore gains an explicit clause naming unauthenticated projection surfaces and applying the export rule to them in full, as a `MUST`.

**No new pseudonymization scheme is introduced.** The clause uses the two operations §24.3.5 already defines — `pseudonymize_counterparties` and `redact_counterparties` — over §9.10.4's context-scoped pseudonyms. Nothing is invented, and nothing existing is weakened: the rule is strictly *more* restrictive than the policy it overrides.

**The rule is total, with no fail-closed gap.** Exactly two output forms are permitted (pseudonymized, or empty), and `redact_counterparties` needs no key material at all — it empties a list. So one of the two is always available to whichever party produces the served representation, on every input, and there is no case in which SCP-PROVSERVE-9002 has to suppress an item for want of a privacy-safe provenance form. That totality is what makes this a rule rather than a best effort.

**This is cheap only because of Decision 3's correction, and that is the point.** With `provenance_hash` out of the attestation preimage, the served provenance is no longer frozen by an author signature, so the transformation can be applied at serve time by the party that actually holds the pseudonym key. Had `provenance_hash` stayed in the preimage, this decision would have been unimplementable — not hard, *impossible*, because the served bytes would have had to equal the signed bytes and the signed bytes are the raw ones. The two corrections are one fix seen from two sides.

**What it costs.** Where a source context's policy was `full`, an HTTP consumer sees pseudonyms instead of DIDs and cannot cross-reference counterparties against its own trust graph. That is the §24.3.5 trade already made everywhere else in the protocol, applied to one more surface; §24.3.5's own quality-evaluation clause covers the consequence (pseudonyms satisfy the non-empty condition, so the `EphemeralKnownParties` tier is preserved; redaction to empty may degrade it, which §24.3.5 states is intentional).

---

## Alternatives considered

Each option is given the same treatment: what it is, what it costs, what it buys, and why it was or was not chosen. Costs are stated as concretely as benefits.

### Alt 1 — Envelope-with-published-key **(REJECTED — see the reversal record in Decision 3)**

*What:* bind `SHA-256(encrypted_content)` into the envelope signature; serve the sealed envelope plus the epoch decoding key at parallel endpoints, so the verifiable form is the protocol artifact itself.

*Benefits — real, and they are why an earlier draft chose this.* One signature and one artifact, with a verification code path shared byte-for-byte between the native SCP path and the HTTP path. No new canonicalization surface — the signed bytes are a fixed ciphertext, so none of the malleability, key-ordering, or silent-scope-reduction hazards of signing structured data apply. No second domain separator, no second signing operation. The verifiable form is *already stored* by the relay, so serving it needs no new production step. And the architecture has real prior art: **AT Protocol's `com.atproto.sync.getRecord`** is an unauthenticated HTTP GET returning the protocol's own signed artifact in its own media type (`application/vnd.ipld.car`) at a parallel endpoint, while the human-facing `app.bsky.*` API serves unsigned views elsewhere.

*Costs — decisive.* Publishing the epoch broadcast key discloses **strictly more than the projection serves**: superseded deploys, aged-out ciphertext, blobs on relays this node does not project, and — because the key is symmetric — everything the untrusted relay already stores for that `routing_id`, which falsifies the relay ceiling cryptographically. It also makes the `Both`-scope governance-ban epoch purge (§18.11.5) permanently unenforceable, converting a remedy the spec calls permanent into an advisory one, and it defeats §5.14.8 per-author blocking outright for any `Public` rule, where the key endpoint is unauthenticated and there is no DID to deny. The full enumeration is in Decision 3's reversal record. Separately, the verifiable form is not human-inspectable: a consumer needs MessagePack, AES-256-GCM, Ed25519, and DID resolution, which cannot be done with `curl` and `openssl`. And an exhaustive primary-source survey found **zero deployed systems** that encrypt public content and publish the key — the construction has no confidentiality goal anywhere in the literature, so there is no external validation to lean on.

*Why rejected.* Any one of the disclosure findings would be disqualifying; the epoch-purge one is an invariant destroyed to fit the design, which the artifact-flow discipline forbids. The benefits are real but every one of them is preserved by Alt 2 except "no second domain separator," which is a small, one-time cost.

### Alt 2 — Author `ContentAttestation` over the plaintext, inside `BroadcastContent` **(CHOSEN — Decisions 1 + 3 + 4)**

*What:* keep Decision 1's ciphertext-bound envelope signature *and* add an author signature over `(context_id, author_did, signing_key_id, sequence, key_epoch, timestamp, path, content_type, SHA-256(body))` inside the encrypted `BroadcastContent`. The projection serves body plus attestation. No key is ever published.

*Costs — stated without a thumb on the scale.* A second signing operation per message, a second canonical preimage, and a second domain separator to register and keep in lockstep across four language bindings. Content forgeries are rejected *after* decryption on the HTTP path rather than before — though metadata forgeries are still caught pre-decryption by the envelope signature, and on the native path that signature catches content forgeries pre-decryption too. `BroadcastContent` gains a required member, which is a breaking change to the inner payload format (though not to the relay-visible wire format, and §18.11.9 already anticipates a re-publish).

*Benefits.* Nothing is disclosed but the content itself and a signature over it, which dissolves every one of Alt 1's disclosure costs. Uniform across `Public` and `Gated` with no asymmetry and no residue. The verifiable form is checkable with plain bytes plus one Ed25519 verification — a materially lower barrier to independent verification, which matters because a guarantee nobody can afford to check is a guarantee in name only. It is also the ecosystem's dominant pattern: C2PA, Nostr, W3C VC Data Integrity, and ActivityPub's FEP-8b32 all sign the object and attach the proof, and FEP-8b32 specifically documents the Fediverse *migrating* to it from HTTP-layer signatures because tying authentication to delivery "limits the flexibility of the protocol."

*On the two hazards this shape is normally accused of.* Both are closed by construction rather than by discipline — the ADR-038 oracle has no party who could exploit it, and the splice surface is eliminated because the envelope signature transitively commits to the inner attestation. Decision 4 gives the full argument.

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
| DSSE `protocol.md` (PAE) | `PAE = "DSSEv1" ‖ SP ‖ LEN(type) ‖ SP ‖ type ‖ SP ‖ LEN(body) ‖ SP ‖ body` — domain separation plus injective length-prefixed framing | Confirms §9.5.1's `canonical_hash` shape is the right family. The corrected broadcast preimage keeps every variable field length-prefixed. |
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

**Negative, stated plainly.** A breaking change to a public wire format: the `BroadcastEnvelope` gains a `signing_key_id` field and its signature preimage is redefined in place, so every previously published broadcast is unverifiable under the corrected formula and must be re-published (already anticipated by §18.11.9). Because the project is pre-release this costs nothing beyond re-publishing, which is exactly why the correction is taken now rather than versioned around. Every projection request gains a DID resolution and an Ed25519 verification; the existing 60-second UCAN validation cache is the model for amortising the key lookup, and the per-IP rate limiter of §18.11.6 already exists for the same reason. Verification requires MessagePack + AES-GCM + Ed25519 + DID resolution, which is a real barrier for a casual verifier — a reference verifier in each SDK is therefore part of the work, not an optional extra. `open_broadcast_trusted` deletion touches four call sites and their tests.

**Neutral.** Browsers are unaffected: they receive the same bytes with two extra `Link` headers.

**Two consequences worth naming so they are not discovered later.** (1) The `provenance` served alongside projected content is pseudonymized (Decision 7) and is not covered by the attestation signature (Decision 3's correction record); a consumer gets cryptographic assurance of *authorship and body integrity*, and node-asserted, privacy-transformed lineage. (2) Replay detection stays off the projection paths entirely (Decision 2's correction record), so a projection handler holds no per-author sequence state and two concurrent anonymous readers cannot affect each other's results.

---

## Enforcement

Per CLAUDE.md's "enforce mechanically" tenet **and** its warning against non-convergent enforcement, this ADR adds **no new gate script**.

1. **The `open_broadcast_trusted` deletion is the enforcement** for "no unverified decryption." The compiler is the check; there is nothing to grep for because the name will not exist.
2. **`open_broadcast`'s signature is the enforcement** for "the author's key was resolved" — it takes a `&VerifyingKey` and there is no way to call it without one.
3. **The corrected preimage is self-enforcing.** A signature computed over the old, unbound field list does not verify against the corrected one. There is nothing to negotiate, nothing to reject by name, and no version predicate for an implementation to get wrong.
4. **A required `attestation` member on `BroadcastContent` is the enforcement** for "served content is attested" — a payload without it fails deserialization, so there is no unattested value to serve.
5. **Existing surfaces are extended, not duplicated:** the §9.18.2 domain-separator registry gains a row for `"SCP-CONTENT-ATTESTATION-V1:"` and its existing `"SCP-BROADCAST-ENVELOPE-V1:"` row is corrected in place; `pipeline_wiring.rs` gains an assertion that the projection path calls `open_broadcast`; the SDK capability matrix gains the reference-verifier rows. Extending existing coverage is the legitimate modification category under CLAUDE.md's enforcement-file rule.

No allowlist, no denylist, no name-matching, nothing that grows by one entry per new spelling.

### The root cause of Finding 3, and the systemic fix

Three spec sections disagreed about the broadcast signature for months, and it is worth being precise about *why*, because "reviewers were careless" is the wrong answer and produces the wrong remedy.

**Signed-structure definitions in this repo are prose tables, duplicated across §5.14.5, §5.14.12, §9.5.2, §9.18.2 — and, as a completeness sweep found, §13.2.2, `sketch.md` and `technical-overview.md` as well — with no mechanical binding to each other or to `build_broadcast_signing_payload`.** Every copy is internally plausible on its own. §5.14.12's *"content_hash + signature"* survived review for exactly that reason: it named a field that *sounded* right. The repo enforces mechanically nearly everywhere else; a signature preimage is one of the few places where a document can drift from another document and from the code indefinitely, and nothing notices.

Reconciling the tables by hand — which this ADR does — plus adding *"§5.14.5 is the normative source; this table mirrors it and MUST NOT diverge from it"* to §9.5.2 is **necessary but not sufficient**, and by this ADR's own standards it is the weaker kind of fix: a convention that must be remembered, which Decision 2 rejects in favour of "the compiler forbids it."

**The systemic fix:** every domain separator in the §9.18.2 registry gets a **golden known-answer test vector** — fixed inputs and a pinned digest, checked in, asserted by `cargo test`, and registered in `.docs/specs/25-test-vectors.md`. A preimage pinned by a KAT cannot drift silently: any table, any document, and any implementation that disagrees produces a different digest and fails a test. This is not a new gate script and does not fall under §Enforcement's no-new-gate rule — a test vector is the mechanism §9.18.2 and §25 already use, it is closed by construction (a positive pinning, not a denylist), and it re-checks nothing the type system can enforce, since a signature preimage is exactly what types cannot constrain.

**PBP-001 and PBP-002 ship the vectors for the two structures this ADR touches** — `"SCP-BROADCAST-ENVELOPE-V1:"` (PBP-001) and `"SCP-CONTENT-ATTESTATION-V1:"` (PBP-002). They are separate stories because only the second is a ratifiable commitment; see §Ratification. Extending coverage to the **fourteen remaining registry rows** spans the identity, governance, sender-key, migration, and participation subsystems, none of which this ADR touches; folding it in would make this ADR unreviewable. It is **issue #2296**, with the full separator list and a per-row acceptance matrix. Recording it here without filing it would have been the deferral pattern; filing it *instead of* doing in-scope work would have been the tracking-issue pattern. It is neither — the in-scope vectors ship in PBP-001, and the genuinely-separate remainder is an owned, actionable item rather than a sentence in a decision record.

---

## Ratification — what needs a human signature, and why

An earlier draft of this section listed three items and blocked **all eleven** PRD stories on ratifying them. That was wrong in a way worth recording, because it is the failure mode this repo's tenets name explicitly: **it blocked the fix for a live, exploitable, unbounded-blast-radius forgery on a human signature that the fix does not actually require.** "Escalate only for genuine judgment calls" cuts both ways — under-escalating hides a decision, and over-escalating manufactures a blocker and calls it diligence. Auditing the three honestly:

| Item | Genuine judgment call? |
|---|---|
| Binding the content into the envelope preimage (Decision 1) | **No.** The shipped preimage is proven exploitably forgeable by any subscriber and any projecting node. Binding the content is forced. Correcting it in place rather than bumping the separator is likewise forced — there is no counterparty on the old formula, so there is no transition to manage and nothing for a human to choose between. This is a correctness fix, not a decision. |
| Deleting `open_broadcast_trusted` (Decision 2) | **No.** This ADR's own §Context argues it is the exact construct CLAUDE.md's stand-in tenet forbids. Removing something the tenets forbid does not need a signature, and ADR-062 §Decision 1 set the precedent without one. |
| Publishing the epoch broadcast key (former Decision 3) | **Yes** — and it was the one item that genuinely needed a human, and it was **wrong**. It is now reversed on its merits (see Decision 3's reversal record), so there is nothing left to ratify. |

**What actually needs a signature, and it is one thing.** The `ContentAttestation` (Decision 3) makes `BroadcastContent` carry a required new member and registers a second signature format and domain separator across five SDKs. That is a permanent, public commitment under the "no DOA decisions" tenet — inside the ciphertext, so relays are unaffected and the `BroadcastEnvelope` wire format is untouched, but a commitment nonetheless. Alongside it, per §Status, **#2294 also confirms that this ADR's statement of Decision 0 faithfully reflects the 2026-07-14 ruling** — since this is the first artifact to carry it, that confirmation is the point at which the ruling stops depending on an agent's transcription.

**Blocking, therefore: the two stories that *make* the commitment carry it, and nothing else does.** `PBP-002` (the `"SCP-CONTENT-ATTESTATION-V1:"` separator and its pinned KAT) and `PBP-004` (the required `attestation` member on `BroadcastContent`, and its minting) carry `blockedByIssues: [2294]`. Everything downstream — serving the attestation, the reference verifier, the cross-SDK surface — merely *consumes* a format those two freeze, and is transitively blocked through `blockedBy` without restating the issue.

> **Correction record.** A prior version of this paragraph put the block on `gate-pbp-3` alone and declared `gate-pbp-1` and `gate-pbp-2` unblocked. That was self-defeating: the separator and the required member both ship inside those two gates, so the commitment would have landed — in a public wire format and in a pinned `§25` vector — *before* the issue asking to ratify it was ever answered. A gate that cannot prevent the thing it gates is ceremony. Fixing it required splitting the attestation slice out of the envelope slice in `PBP-001`/`PBP-002` and in `PBP-003`/`PBP-004`, which §Decision 4 already licenses: the two signatures protect different things on different paths and neither is redundant, so they are separable in fact and not only in prose.

**What stays unblocked, and it is the majority of the work:** the envelope content-binding forgery fix (PBP-001), the send-path reorder and provenance threading (PBP-003), the SDK provenance parameter (PBP-005), the deletion of the unverified decryptor (PBP-006), envelope verify-before-serve on all four projection sites (PBP-007), and provenance emission on every response (PBP-008). A live vulnerability is not ratifiable subject matter, and treating it as such would be a deferral wearing a process gown.

**Tracking:** ratification is **#2294**. The restored ruling and the work it governs are **#2295**, which retires **#2135** and closes **#2284**.

**Not blocked on, and deliberately so:** the node-identity and custody question of Discussion #2139 (see Decision 6), and ADR-062's open G1 gap (#2292 follow-up 1, see Decision 2).

---

## Non-goals / boundaries

- **Does not decide node identity or custody.** Decision 6. #2139 stays parked. *Verifiability* is invariant to its outcome; the anti-forgery property is not, and Decision 6 says so rather than assuming the favourable model.
- **Does not change relay behaviour or the relay capability ceiling.** Relays continue to see opaque sealed blobs, and the `ContentAttestation` lives inside the AEAD ciphertext, so nothing new becomes readable to a relay. *This claim was false in an earlier draft* that published the epoch broadcast key — a symmetric key the relay could then have used to read everything it stores for that `routing_id`. Reversing Decision 3 is what makes the claim true; it is stated here as a checked property, not an assumption.
- **Does not address encrypted-context (MLS) content.** `InnerEnvelope` already binds `payload_hash` and `signing_key_id` (§9.5.2) and has no projection surface. Out of this ADR's subject matter, not deferred from it.

**Removed from an earlier draft's non-goals, because they were invented scope-cuts rather than real constraints:**

- *"Does not add confidentiality to public content."* Vacuous once Decision 3 is reversed — no key is published, so there is nothing to say.
- *"Does not build a browser-side verifier. Browsers are not verifiers."* This was a scope-cut asserting a false constraint. §10.12.11 governs a **website** surface whose overwhelming consumer population is browsers, so declaring the `Link` header to be "for agents, crawlers, and archivers" would deliver the guarantee to everyone except the people it protects. And the capability plainly exists in this repo: `crates/scp-client-wasm/` (ADR-057) already runs an in-browser SCP client doing MLS and DID resolution, and §18.11.13.6 already requires a TypeScript reference verifier whose SDK has a browser target. Decision 3's shape — plaintext plus one Ed25519 verification over a small JSON document — is well within what a browser can do, which is one more reason it beat the sealed-envelope alternative. Browser-side verification is therefore **in scope** and is covered by the TypeScript reference-verifier story, PBP-015.

---

## Provenance chain

`GitHub Discussion #2139` (maintainer ruling, 2026-07-14 — *"Decision: guarantee it"*) → `issue #2135` comment thread (same ruling, then closed `NOT_PLANNED` under a withdrawn title — the loss event) → `issue #2284` (independent rediscovery, 2026-08-10, recorded as unresolved) → **this ADR** → spec §5.14.5 / §5.14.12 / §9.5.2 / §9.18.2 / §10.12.11 / §13.2.2 / §18.6.4 / §18.11 / §24.3.5 / §25.25 → `.docs/prds/provenance-bearing-projection.json` → code.

Verified sources for every code claim: `crates/scp-protocol/src/crypto/sender_keys/broadcast.rs` (`:165` struct, `:441-460` signing payload, `:620-652` `open_broadcast`, `:670` `open_broadcast_trusted`, `:766` `BroadcastReplayDetector`); `crates/scp-node/src/projection.rs` (`:1388-1405` `FeedMessage`, `:1474`/`:1934`/`:2310` decrypt sites); `crates/scp-node/src/lib.rs:1258`; `crates/scp-runtime/src/context/messaging_helpers.rs:1691-1696`; `crates/scp-transport/src/native/server.rs:1262`.
