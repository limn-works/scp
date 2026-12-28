# 3. Identity

## 3.1 Root of Identity

An identity's identifier is the digest of its inception event's signed preimage, and it encodes no key (`09-security-model.md` §9.7.4.2 R13). It is not a username, not an email, and not an account on someone's server.

**The identifier's text form is `scp:` followed by the RFC 4648 base32 encoding of its 32 bytes, in lowercase and without padding**, which is 52 base32 characters and 56 characters in all. **That form is the one canonical form, and a parser MUST reject every other string with `IdentityError::NonCanonicalIdentifier`, or with a `NonCanonicalIdentifier` error of its own that the identity API maps to that variant**, uppercase or padded base32 and a DID string included (§3.10.10). Every field that carries an identifier as a string carries this form: every signed structure `09-security-model.md` §9.5.2 enumerates, a UCAN's `iss` and `aud`, a context's membership records, and the runtime's keys. Vector 57 of `25-test-vectors.md` §25.29 pins the encoding.

The identifier never changes. A root change installs a fresh root set under the same identifier, so a relying party re-verifies key continuity against that set rather than reading a rename (`09-security-model.md` §9.11).

The identity publishes no W3C Decentralized Identifiers document. Key material and each key's condition live in the key-event log, and transport and service metadata live in the service record (`18-addressability-and-deployment.md` §18.2.2A, §3.10.13).

## 3.2 Key Custody

A key's custody type names the substrate that holds its private half, and `09-security-model.md` §9.7.4.1 item 4 states which custody types the SDK may offer for a pre-rotation key on each custody profile. `SecureEnclave` and `AndroidKeystore` conform on no profile, because the operational key sits in that same keystore under that same application principal. `EncryptedOfflineBackup`, `ShamirShares` and `PaperBackup` conform on the `Headless` profile alone, because each yields key bytes a holder can copy, and there only under the conditions item 4 copies from ADR-054, pre-rotation custody substrate isolation, and never as the headless floor, which item 4 makes an independent-principal KMS, HSM or cloud-vault backend. A passkey is the default pre-rotation substrate on every other profile.

The identifier does not depend on custody, because it is the inception event's digest and encodes no key (`09-security-model.md` §9.7.4.2 R13). A controller therefore moves its operational signing capability from one substrate to another under the key custody migration protocol (§3.2.1), and every relying party keeps resolving the same identifier.

**Host keys are held in a host computer's key custody.** A running context signs its records with host keys of its operators (`05-contexts.md` §5.16.5), and its leaf operator's host key signs its context leaf's `0xFF03` attestation (`05-contexts.md` §5.16.3). A host computer's key custody holds each host key as a composite signing key (`09-security-model.md` §9.5) and each host wrapping key as an MLKEM1024-P384 key, and the host computer records beside each pair it generates the operator for which it generated that pair (`05-contexts.md` §5.16.5, "Host key"). A running context uses a host key only to sign the structures `05-contexts.md` §5.16 names, which returns the 4,732-byte signature field of `09-security-model.md` §9.5, and uses a host wrapping key only through that custody's `decapsulate` operation, to open the HPKE seals `05-contexts.md` §5.16.2 names. A node holds no key of a context (`05-contexts.md` §5.16.1).

### 3.2.1 Key Custody Migration Protocol

Custody migration moves the operational signing capability from one custody provider to another — a passkey to a FIDO2 token, a secure element to a self-managed key — and the identifier does not change, because the identifier is the inception event's digest and encodes no key (`09-security-model.md` §9.7.4.2 R13). An operational-key custody migration leaves the root set unchanged; case 2 below is the one case in which the root itself changes.

**Case 1, Active Signing Key migration.** The controller generates a new key in the target custody provider, and the standing root signs a `KeyState` whose key list carries the new key `Current` in the `#active` role and carries the replaced key's drop entry naming its new condition — `Superseded` where the new key takes the role, `Retired` where none does (`09-security-model.md` §9.7.4.2 R3 for the kind and its signatures, R8 for what a key list names). **For a compromised `#active` the controller composes one `KeyState`** that drops the stolen key from the key list and carries that key's `Compromised{from: N}` entry, N being that `KeyState`'s own sequence, **and composes no `RootRecovery`**, because an operational-key compromise changes no root (`09-security-model.md` §9.12 step 1). That entry is what arms the first-seen test of the log-anchored evidence class (`09-security-model.md` §9.7.1), which is how a stolen `#active` stops anchoring a forged durable artifact behind the compromise. A peer that observes a migration `KeyState` sets no standing against the identifier, because `09-security-model.md` §9.11 reserves `PendingReverify` for an observed `RootRecovery` and for a `Contested` verdict. A routine operational rotation is therefore transparent to peers.

**Case 2, root key change.** The root changes by a `RootRecovery`: a threshold-satisficing subset of the next set authorizes the event, a fresh root set generated under that recovery's device boundary is installed (`09-security-model.md` §9.7.4.2 R3 and R10), and the identifier does not change. Relying parties re-verify key continuity against the fresh root set (`09-security-model.md` §9.11). A planned root move that follows no compromise — a custody substrate decommissioned while its key stays unexportable — is the same event: a `RootRecovery{CoSigns}` whose key-state snapshot marks nothing compromised where the composing device holds an `OwnHostKeyRecord` for every `Current` host key (`09-security-model.md` §9.7.4.2 R10), and marks each other host key `Compromised` (`09-security-model.md` §9.12). Alec ruled on 2026-09-06 that the planned move is the same event as a recovery, and he gave the reason: an attacker would use a separate benign kind too, so peers could not trust the distinction.

**The migration protocol runs five ordered steps.**

1. **Initiate on the target device.** Generate the new keypair in the target custody provider and record the key's algorithm and its custody type, both of which `09-security-model.md` §9.7.4.2's definitions fix. The custody type is a declaration the requesting device wrote, and every consumer reads it as `Software` until a platform proof verifies (`27-attestations.md` §27.4.4), so no step below reads it as a hardware rating.
2. **Authorize on a device holding a threshold of the standing root.** Compose the `KeyState` carrying the complete key state and sign it with a root signature by the standing root set (`09-security-model.md` §9.7.4.2 R3 and R8).
3. **Publish, re-sign, and reissue.** Publish the extended key-event log to every entry of the publication set, which is the identity's own `SCPNode` nodes together with the fallback set (§3.10.5). Re-sign the service record under the new key and republish it (§3.10.13): the rotation resets every reader's high-water mark for that record, and every copy the replaced key signed stops verifying the moment a reader adopts the `KeyState` of step 2. Issue MLS Update proposals in every active context (§9.7.3). Revoke every UCAN the replaced key signed and reissue under the new one.
4. **Re-sign the attestation chain.** Every identity attestation the replaced key signed is re-signed under the new key and republished (§3.5), which the SDK does as one transaction with the steps above.
5. **Destroy the replaced key material** after confirmed publication, which `09-security-model.md` §9.7.4.2 R10 defines as durable self-retention together with acceptance by at least one entry of the publication set. The controller waits on confirmed publication alone: whether the publish cycle reached a fallback-set entry, which `PublishOutcome.fallback_reached` reports (§3.10.10), gates no destruction. A controller that destroyed on a local signature alone would leave every party that never received the event resolving the replaced key as `Current`, and the identity could then sign nothing that party accepts.

**A context that watched no retirement holds no boundary.** A context whose log records no retirement Commit for the replaced `#active` holds no boundary for that key, and a member verifying content signed by that key in that context returns `ContentVerdict::Invalid{NoBoundary}`, the type `09-security-model.md` §9.7.1 defines together with the content rule. Step 3's Updates are what create the boundary, and `09-security-model.md` §9.7.4.2 R4 admits a context the controller cannot reach.

**Invariant.** At no point during migration are there zero valid signing keys for the identity, and at no point is the service record left signed by a key no reader will accept, because step 3 republishes it under the new key before step 5 destroys the replaced one. A peer that adopted the `KeyState` before step 3's Update reaches one of its contexts waits out `LEAF_REPLACEMENT_GRACE` before it proposes Remove for the not-yet-replaced leaf (`09-security-model.md` §9.12 step 1a, §9.18.17); without that wait the overlap would evict the migrating member from its own context.

### 3.2.2 Custody Request Vocabulary

**A caller that creates an identity through the PyO3, napi-rs or UniFFI bridge names the backend that holds the identity's private keys with one of two request values, `encrypted_file` and `os_keystore`, and every bridge MUST accept both on every identity-creating entry point.** Alec accepted this two-value vocabulary on 2026-08-28. A request value is a local choice of backend. It is not the key-state `CustodyType` that `09-security-model.md` §9.7.4.2 defines, which a key entry carries inside the inception preimage.

- **`encrypted_file`** selects `FileKeyCustody`, the software-key backend of `17-persistence-and-storage.md` §17.8. Argon2id over a passphrase derives the key that AES-256-GCM wraps each stored private key under, and the file carries the HMAC-SHA-256 commitment and file tag that §17.8's FileKeyCustody Key-File Format defines. The key file is `$HOME/.scp/keys.bin`, and the passphrase is the value of the environment variable `SCP_KEY_PASSPHRASE`.
- **`os_keystore`** selects the host operating system's own key store, which SCP does not implement and reaches only through a `KeyCustodyProvider` the caller passes to `identity_create_with_custody`. The provider generates every private key, holds it, and performs every signature and key agreement on it, so no private key crosses the FFI boundary (ADR-006, platform abstraction with an in-memory testing adapter). ADR-025's `AppleKeyCustody` and ADR-027's `AndroidKeyCustody` hold the keys on Apple and Android hosts.

An identity handle's custody accessor MUST return the request value the identity was created with, `encrypted_file` or `os_keystore`. A provider could front a store other than the operating system's, and the accessor still returns `os_keystore`, because the accessor reports what the caller requested.

**The vocabulary has no `platform` value and no `software` value.** Each value names a backend, because a caller choosing custody chooses which backend SCP dispatches to, and SCP dispatches to backends it does not own: the Apple Keychain and the Android Keystore. `platform` already carries two other meanings: W3C WebAuthn §5.4.5 defines a "platform" authenticator as one physically bound to a client device, and Windows CNG names the TPM `MS_PLATFORM_CRYPTO_PROVIDER`. A caller reading `platform` therefore cannot tell whether it asked for a device-bound key, a TPM key or the operating system's key store. `software` names where key bytes sit, which is a property of a key, not a backend: `encrypted_file` always holds software keys, and `os_keystore` holds software keys for any key its store cannot operate on in hardware.

**`in_memory` is a testing-build affordance and never a peer of the two request values.** `InMemoryKeyCustody` holds plaintext keys, so `17-persistence-and-storage.md` §17.8 classifies it as a security nullifier that a shipped artifact must not contain. A bridge built with the `testing` feature accepts the string `in_memory`. A bridge built without the `testing` feature answers `in_memory` with `SCP-IDENT-1008`. An SDK's custody type MUST carry `encrypted_file` and `os_keystore` and no other member, so a test harness that needs in-memory custody reaches it outside the SDK's custody type.

**`os_keystore` promises that the keys sit in the host's store and that every use of them goes through the provider. It promises no hardware backing.** Which keys a host store holds in hardware depends on the host, the key's algorithm and the provider: the platform table of `17-persistence-and-storage.md` §17.8 records that no phone or browser key store signs with the composite of `09-security-model.md` §9.5 today, so the store holds the key's 32-byte seed encrypted, and the SDK signs in its own memory. An HPKE keypair is held the same way. No reader may infer hardware backing from a request value.

**Every request outside the vocabulary fails closed with a typed error, and no bridge falls back to another backend.** A bridge MUST check the `testing_seed` argument before it reads the request value, so one input yields one code on every bridge.

| Request | Code |
|---|---|
| A `testing_seed` with any value other than `in_memory` | `SCP-VALID-7009` |
| `os_keystore` with no `KeyCustodyProvider` | `SCP-IDENT-1003` |
| A `KeyCustodyProvider` with any value other than `os_keystore` | `SCP-IDENT-1005` |
| `in_memory` on a bridge built without the `testing` feature | `SCP-IDENT-1008` |
| Any other string, including `platform`, `software`, `file` and `callback` | `SCP-VALID-7005` |

Every rejection message names `encrypted_file` and `os_keystore` as the values the bridge accepts. `.docs/standards/sdk-common.md` §Custody request lists the codes a bad `encrypted_file` input returns.

**Scope.** This section governs only the request strings an FFI caller passes to create an identity. It does not govern the key-state `CustodyType` of `09-security-model.md` §9.7.4.2, the custody value an identity publishes, or the target custody provider of a custody migration (§3.2.1).

## 3.3 Recovery

**Where the root cannot be recovered by key material at all, the person establishes a new identity**, and `09-security-model.md` §9.7.4.1's failure-mode table states that outcome, so a reader of this section does not look here for a mechanism that re-establishes custody of the same identity.

**A root changes only through a `RootRecovery`**, which carries an indexed signature group from a threshold-satisficing subset of the standing next set (`09-security-model.md` §9.7.4.2 R3 for the kind and its signature groups, R10 for the procedure the controller follows).

**The three mechanisms below help a controller reach its own credentials, and none of them authorizes a root change**, because no trusted contact and no platform account holds a member of the next set.

- **Trusted device recovery:** another device the person controls vouches for a new one. The trusted device enrolls the new device into the identity's device registry and distributes the Private State Key (PSK) via HPKE (§3.7.2), so recovery is device enrollment and runs the same cryptographic protocol.
- **Social recovery:** trusted contacts confirm the person's identity, the recovering device is enrolled as a new device (§3.7.2), and it receives the PSK from an existing enrolled device. Where no enrolled device remains, PSK recovery requires re-keying: a new PSK is generated, the private state history encrypted under the old PSK is permanently inaccessible under the forward-only property of §9.17.5, and the identity starts a fresh private state log.
- **Platform-backed recovery:** where custody sits in an Apple or Google account, that platform's recovery mechanisms apply. The PSK is stored in the platform's secure key store (Keychain, Keystore — §17.8) and may be recoverable through platform backup and restore, such as iCloud Keychain sync and Google Cloud Key Vault. That path does not depend on another SCP device being available.

**Every recovery path above ends at confirmed publication.** A recovery that re-establishes custody appends a key event, and that event takes effect at each relying party the moment that party resolves the extended chain from the nodes it queries under `09-security-model.md` §9.7.4.2 (§3.10.1, `09-security-model.md` §9.7.4.3). Every relying party sets `PendingReverify` on an observed `RootRecovery`, and the exit is the out-of-band fingerprint comparison of `09-security-model.md` §9.11.

For new users with a single device and no SCP contacts, platform-backed recovery is the practical safety net. Social and device recovery grow in value over time as users add devices and build connections. Apps should prompt for trusted recovery contacts during onboarding — the same pattern Google and Apple use today.

## 3.4 Linking Existing Identities

Existing platform identities (Google, Apple, social accounts) can be linked to a protocol identity but are never the root. They serve as convenience and interop, not as source of truth.


## 3.5 Identity Attestations

A user can publish cryptographic attestations binding their external platform identities to their identifier. These attestations are the mechanism that makes social graph import possible.

An attestation says: "The human behind the identity `<scp-identifier:alice>` is the same human behind `@alice` on X." The attestation is verifiable — the user proves ownership of the external identity (e.g., by signing a challenge, posting a proof, or using OAuth) and the result is a signed statement linking the two.

Properties of identity attestations:

- **Non-fungible.** The attestation binds one external identity to one identifier. It cannot be transferred, forked, or shared. This is the foundation for cross-platform identity attribution.
- **User-initiated.** Only the human creates attestations for their own identities. No third party can assert a link on someone's behalf.
- **Independently verifiable.** Any participant can verify the attestation without relying on a central authority. Verification methods vary by platform (OAuth proof, signed message, DNS record, etc.).
- **Revocable.** Users can revoke attestations at any time, severing the link.
- **Discoverable.** Other SCP participants can look up whether a given external identity maps to a known identifier. Attestations are discoverable through contexts with discovery outlets (§6.2.2B [no such section]) and service-record entries (§3.5.3). Reverse-lookup, from an external handle to an identifier, is provided by the `attestation_lookup` outlet in contexts with discovery outlets (§22.5).

Identity attestations enable two critical flows:

1. **Social graph import.** A user exports their follower list from X. Their local agent resolves each handle against known attestations. Contacts who have also joined SCP are automatically discoverable.
2. **Cross-platform reputation continuity.** Trust judgments about a person can follow them across platforms — not because platforms share data, but because the human has cryptographically proven they're the same person.

### 3.5.0 Attestation Classes

Identity link attestations are sub-classified into two classes based on when and how the external identity ownership was verified. The class is a property of the verification method, not of the attestation envelope — the wire format (§3.5.2) is the same for both classes. The class determines the trust model: who must verify, when, and what the attestation proves on its own. See ADR-044 for the design rationale and rejected alternatives.

**Class 1: Cryptographic.** The provider's confirmation of identity ownership was cryptographically verified at attestation creation time. Verification methods: `Oauth`, `ChallengeResponse`.

- The SDK performs the verification flow (OAuth code exchange, challenge-response round trip) locally at creation time.
- On success, the SDK extracts the minimal identifying claim (`provider`, `subject_id`, `verified_at`) and signs it with the identity's `#active` key. This SDK-signed proof replaces the raw provider token — no JWT, no OIDC ID token, no PII is stored.
- The attestation proof is: `{ "provider": "<platform>", "subject_id": "<platform_user_id>", "verified_at": <unix_s> }` signed by the issuer's `#active` key. The signature is the one on the `IdentityLinkAttestation` envelope itself — the proof field carries the claim content, the envelope signature covers it.
- Self-attestation model: issuer == subject. The identity's controller asserts "I verified this at creation time." Consumers trust the assertion because: (a) the `#active` key signed it, (b) the claim is minimal (no forgery incentive beyond the link itself), and (c) falsifying the link provides no benefit — social graph import (§3.6) only works if the external account is genuinely controlled.
- **No raw token storage.** The SDK MUST discard the OAuth access token, refresh token, and ID token after extracting the `subject_id`. Only the minimal signed claim persists. This eliminates PII leakage — Google OIDC tokens always include `email`, Apple tokens include `email` when requested. None of that data enters the attestation.

**Class 2: Reference.** The proof is a live external resource that consumers must verify themselves. Verification methods: `SignedPost`, `DnsRecord`.

- The user places their identifier, in the text form §3.1 fixes, in an externally-visible location: a profile bio, a DNS TXT record, or a public post.
- The attestation's `proof` field points to the resource URL or record location. No cryptographic proof of ownership exists at creation time, so the proof is the continued presence of that identifier in the external resource.
- **Zero trust until verified.** A Reference attestation carries no trust weight on its own. Consumers MUST fetch the proof URL or query the DNS record and confirm the identifier is present before granting any trust weight. An unverified Reference attestation is equivalent to no attestation.
- Verification is consumer-side, cached with a 1-hour TTL (§3.5.4). Consumers that cannot verify (offline, rate-limited, proof URL inaccessible) MUST treat the attestation as unverified.

The class distinction is critical for trust evaluation (§7.5). Class 1 attestations provide immediate trust signal once the `#active` signature verifies. Class 2 attestations provide no trust signal until the consumer independently verifies the proof — they are pointers, not proofs.

### 3.5.1 Provider Registry

The following 16 platforms are supported for identity link attestations. New providers are added by spec amendment only — the set is closed to prevent proliferation of unverifiable attestation targets.

| Platform | `platform` value | Class | Verification method | Proof location | Renewal interval |
|----------|-----------------|-------|--------------------|----|-----------------|
| GitHub | `github.com` | 2 (Reference) | `SignedPost` | Profile bio carrying the identifier | 90 days |
| X / Twitter | `x.com` | 2 (Reference) | `SignedPost` | Profile description carrying the identifier | 90 days |
| Google | `google.com` | 1 (Cryptographic) | `Oauth` | SDK-signed OIDC claim | 30 days |
| Apple | `apple.com` | 1 (Cryptographic) | `Oauth` | SDK-signed OIDC claim | 30 days |
| Microsoft | `microsoft.com` | 1 (Cryptographic) | `Oauth` | SDK-signed OIDC claim | 30 days |
| LinkedIn | `linkedin.com` | 1 (Cryptographic) | `Oauth` | SDK-signed OIDC claim | 30 days |
| Discord | `discord.com` | 1 (Cryptographic) | `Oauth` | SDK-signed OIDC claim | 30 days |
| Reddit | `reddit.com` | 2 (Reference) | `SignedPost` | Profile bio carrying the identifier | 90 days |
| Bluesky | `bluesky.com` | 2 (Reference) | `SignedPost` | Profile description carrying the identifier | 90 days |
| Mastodon | `mastodon:<instance>` | 2 (Reference) | `SignedPost` | Profile bio carrying the identifier | 90 days |
| Telegram | `telegram.com` | 1 (Cryptographic) | `ChallengeResponse` | Bot-verified round trip | 60 days |
| npm | `npm` | 2 (Reference) | `SignedPost` | Profile page carrying the identifier | 90 days |
| PyPI | `pypi` | 2 (Reference) | `SignedPost` | Profile page carrying the identifier | 90 days |
| Steam | `steam` | 1 (Cryptographic) | `ChallengeResponse` | Bot-verified round trip | 60 days |
| .well-known | `well-known` | 2 (Reference) | `DnsRecord` | `/.well-known/scp` endpoint carrying the identifier | 180 days |
| DNS | `dns` | 2 (Reference) | `DnsRecord` | TXT record at `_scp-verify.<domain>` carrying the identifier | 180 days |

**Platform value conventions:**

- OIDC providers use their token issuer domain: `google.com`, `apple.com`, `microsoft.com`, `linkedin.com`, `discord.com`.
- Social platforms use their primary domain: `github.com`, `x.com`, `reddit.com`, `bluesky.com`, `telegram.com`.
- Mastodon instances use the `mastodon:<instance>` format (e.g., `mastodon:mastodon.social`) because the Mastodon API endpoint varies by instance. The `platform_id` field SHOULD contain the Mastodon account URI (`@user@instance`).
- Package registries use the bare registry name: `npm`, `pypi`. The `platform_handle` field contains the package author username.
- `.well-known` uses the bare string `well-known`. The `platform_handle` field contains the domain name. The proof is an HTTP GET to `https://<domain>/.well-known/scp`, which must return the identifier.
- DNS uses the bare string `dns`. The `platform_handle` field contains the domain name.

**`ChallengeResponse` verification method:** the registry above names two platforms that use it, Telegram and Steam, and the mechanism is platform-agnostic beyond them. Any verifier — a context governance engine or another participant — challenges an agent to prove a capability or an identity claim over a cryptographic round trip. The verifier chooses the `platform` value, such as the context id or its own domain, and `evidence.verifier_did` names the verifier that issued the challenge.

**`ChallengeResponse` creation flow:**
1. A verifier sends a random 32-byte challenge to the subject.
2. The subject signs the challenge with their Active Signing Key (`#active`).
3. The SDK constructs the proof: `{ "challenge": "<hex>", "response_signature": "<hex>" }`.
4. The full `IdentityLinkAttestation` envelope is signed by the subject's `#active` key.

**`ChallengeResponse` verification:** Verify `response_signature` is valid for `challenge` under the subject's `#active` key. Verify `verifier_did` is a known, trusted verifier.

**Class 1 (Cryptographic) creation flow:**

1. The SDK initiates an OAuth 2.0 authorization code flow with the OIDC provider. Minimal scope: `openid` only (no `email`, no `profile`). Apple Sign In uses the `sub` claim from the identity token.
2. On success, the SDK receives the ID token (JWT). It extracts `sub` (subject identifier) and discards the token.
3. The SDK constructs the proof content: `{ "provider": "<platform>", "subject_id": "<sub>", "verified_at": <unix_s> }`.
4. The SDK signs the full `IdentityLinkAttestation` envelope, which includes the proof content in `evidence.proof`, with the identity's `#active` key.
5. The SDK discards the access token, refresh token, and ID token. Only the signed attestation persists.

**Class 2 (Reference) creation flow:**

1. The user places their identifier, in the text form §3.1 fixes, in the platform-specific location: a profile bio or a DNS TXT record.
2. The SDK constructs the proof pointer: for `SignedPost`, `{ "post_url": "<url>", "nonce": "<random_hex>", "posted_at": <unix_s> }`; for `DnsRecord`, `{ "domain": "<domain>", "record_name": "_scp-verify" }`.
3. The SDK signs the full `IdentityLinkAttestation` envelope with the identity's `#active` key.
4. The attestation is published. It carries zero trust weight until a consumer fetches and verifies the proof.

### 3.5.2 Identity Attestation Wire Format

Identity attestations use the attestation envelope defined in §7.4.1, with identity-link-specific fields. The wire serialization is MessagePack (§17), consistent with all other SCP wire formats. The signature scope uses the §9.5.1 canonical hash construction — see "Signature scope" below.

```
 IdentityLinkAttestation {
  id:           String,          // Deterministic ID (see below), hex-encoded
  type:         "identity_link",
  issuer:       Identifier,      // the identifier claiming the external identity
  subject:      Identifier,      // same as issuer (self-attestation)
  issued_at:    u64,             // Unix timestamp (s)
  expires_at:   Option<u64>,     // Optional expiry (s). If absent, valid until revoked.
  claim: {
    platform:       String,      // Platform identifier per §3.5.1 provider registry
    platform_handle: String,     // Handle on the platform: "@alice", "alice123", etc.
    platform_id:    Option<String>, // Platform-specific immutable user ID (e.g., OIDC sub claim, Twitter user ID)
    link_type:      "self_attestation",
  },
  evidence: {
    method:         String,      // Verification method: "oauth", "signed_post", "dns_record", "challenge_response"
    proof:          String,           // Method-specific proof data (opaque — see below)
    verified_at:    u64,         // Unix timestamp (s) of last verification
    verifier_did:   Option<Identifier>, // the verifier's identifier, where a third party verified (challenge_response only)
  },
  revocation_status: RevocationStatus, // Active or Revoked (§7.4.1). MUST be in signed scope.
  signature:    ScpSignature,      // the 4,732-byte signature field; signs the §9.5.1 preimage (see Signature scope below), using issuer's #active key
}
```

> **Proof opacity.** Verifiers MUST use the `proof` string as-is in the
> signature scope — do not parse and re-serialize. This ensures:
> (1) forward compatibility with new verification methods,
> (2) cross-implementation canonical hash determinism,
> (3) verifiers need not understand proof contents to verify signatures.

**Signature scope:** The signature covers the §9.5.1 canonical hash of `(id, attestation_type, issuer, subject, issued_at, expires_at, claim, evidence, revocation_status)` using domain separator `"SCP-IDENTITY-LINK-ATTESTATION-V1:"`. String and identifier fields use 4-byte BE length-prefixed encoding, `issued_at` uses 8-byte BE u64, `expires_at` uses the absent sentinel when not set, and sub-structures (`claim`, `evidence`, `revocation_status`) are individually serialized as MessagePack (sorted-key encoding) and included as variable-length byte fields. See §25.13 (Vector 26) for the exact construction.

**Attestation ID construction:** the `id` field is a hex-encoded SHA-256 digest over the attestation's identifying fields under the canonical hash construction of `09-security-model.md` §9.5.1. The domain separator `"SCP-ATTESTATION-ID-V1:"` keeps the digest from colliding with another protocol's.

```
id = hex(SHA-256(
  "SCP-ATTESTATION-ID-V1:"                          (22 bytes, no length prefix)
  || BE32(len(issuer_did))  || issuer_did            (4 + N bytes)
  || BE32(len(platform))    || platform              (4 + N bytes)
  || BE32(len(platform_handle)) || platform_handle   (4 + N bytes)
  || BE64(issued_at)                                 (8 bytes)
))
```

The `issued_at` timestamp is encoded as 8-byte big-endian for deterministic cross-platform computation. See §25.16 (Vector 29) for a test vector.

**Revocation check:** Verifiers check revocation by resolving the issuer's service record (§3.10.13) and reading its `AttestationRevocations` pointer (`18-addressability-and-deployment.md` §18.2.2). The pointer's target returns a list of revoked attestation IDs. If the attestation's `id` appears in the list, it is revoked. Additionally, the `revocation_status` field in the attestation itself is checked — if `Revoked`, the attestation is invalid regardless of the revocation endpoint.

### 3.5.3 Service-Record Attestation Entry

Identity link attestations are published as entries in the issuer's service record (§3.10.13). This enables discovery: any party resolving the service record can enumerate the issuer's identity links without querying a separate registry.

**Service-record entry format:**

```
Service {
  id:              "<identifier>#attestation-<platform>--<index>",
  type:            "ScpIdentityLinkAttestation",
  serviceEndpoint: "<attestation_id>"                       // Hex-encoded attestation ID (§3.5.2)
}
```

**Fragment naming convention:** `attestation-<platform>--<index>`, where `<platform>` is the `platform` value from the provider registry (§3.5.1) and `<index>` is a zero-based integer that disambiguates several attestations for one platform, such as several Mastodon instances.

**Fields:**

- `id`: the identifier followed by the fragment. The fragment encodes the platform for a human reader, and `<index>` disambiguates several attestations for one platform.
- `type`: `ScpIdentityLinkAttestation` (constant). Consumers filter service-record entries by this type to discover identity link attestations.
- `serviceEndpoint`: The attestation ID (hex string). Consumers use this to look up the full `IdentityLinkAttestation` from the attestation store on the identity's `SCPNode` nodes (§3.10.13).

**A builder admits an attestation into the record only after verifying it.** The issuer is the record's identifier; the subject equals the issuer; `id` equals hex(SHA-256(issuer ‖ platform ‖ handle ‖ issued_at)) (§3.5.2); `platform` names a row of the §3.5.1 registry and carries only ASCII letters, digits, `.`, `-`, `_` and `:`, so the fragment parses as one DID-URL fragment; `evidence.method` is the method that row names; and steps 1 to 4 of the Class 1 procedure of §3.5.4 pass under the identifier's resolved key state. A revoked attestation receives no entry (**Lifecycle** below), and any other failure refuses the record, because the record is the identity's own signed claim and a claim it never verified would assert another identity's link under this one's key.

**A reader binds each entry to the record.** An entry of type `ScpIdentityLinkAttestation` is the identity's claim only where the attestation its `serviceEndpoint` names carries that `id`, names the record's identifier as its issuer, carries the platform the entry's fragment names, and passes the checks the builder runs, with a revoked attestation refused. The reader fetches that attestation from the attestation store on the identity's `SCPNode` nodes. **A bound entry is verified only where its method is Class 1** (§3.5.0). A bound entry whose method is Class 2 is unverified, the state §3.5.4 step 3 names, until the consumer's fetch of the proof resource confirms it, so a binding's verdict names which of the two it reached and no reader can take a Reference link as verified.

**Maximum attestations per service record:** 64. This prevents service-record bloat — each entry adds to the record's size, which is replicated across resolvers — while providing enough headroom for users with many platform identities. The limit applies to service-record entries of type `ScpIdentityLinkAttestation` only; other entry types have their own limits.

**Bridge-layer attestation store limit:** a bridge attestation store enforces that same 64-attestation cap, under the constant `MAX_IDENTITY_LINK_ATTESTATIONS_PER_DID` that `scp-ffi-common` defines, so the service record and the store share one bound.

**Lifecycle:** When an attestation is revoked, the corresponding entry MUST be removed from the service record. When an attestation is renewed (re-verified), the entry is unchanged — it still points to the same attestation ID. When an attestation is replaced (new attestation for the same platform+handle), the service entry's `serviceEndpoint` is updated to the new attestation ID.

### 3.5.4 Verification

Verification procedure depends on the attestation class (§3.5.0).

**Class 1 (Cryptographic) verification:**

1. Resolve the issuer's key state (§3.10.4). Read the public key it lists `Current` in the `#active` role.
2. Verify the composite signature on the attestation envelope against the issuer's public key.
3. Check `revocation_status` is `Active`. If `Revoked`, reject.
4. Check `expires_at` (if present). If expired, reject. An attestation is expired at every `now` with `now >= expires_at`, so `expires_at` is the first second at which it no longer holds, and every check of an attestation's expiry makes this one comparison.
5. Check freshness: if `evidence.verified_at` is older than the renewal interval for the verification method (§3.5.1), the attestation is stale. Stale attestations are degraded (reduced trust weight), not rejected outright.
6. **Trust the self-attestation.** Because issuer == subject, the `#active` signature is sufficient. The attestation asserts "I performed OAuth verification at `verified_at` and the OIDC `sub` was `subject_id`." There is no cryptographic proof that the OAuth flow actually occurred — this is a self-attestation. It is acceptable for identity links because: (a) the claim is minimal, (b) the only use case is linking identities the user actually controls, (c) falsifying a link provides no protocol benefit (social graph import only surfaces genuine contacts).

**Class 2 (Reference) verification:**

1. Perform steps 1-5 from Class 1 verification (signature, revocation, expiry, freshness).
2. **Fetch the proof resource.** For `SignedPost`: HTTP GET the `post_url`, confirm the response body carries the issuer's identifier and the nonce. For `DnsRecord`: perform a DNS TXT lookup for `_scp-verify.<domain>`, confirm a record carries the issuer's identifier. DNSSEC validation is RECOMMENDED where the domain supports it.
3. **If the fetch fails or the identifier is not present:** the attestation is unverified. Treat as if the attestation does not exist for trust evaluation. Do not cache a negative result — transient failures (rate limiting, DNS propagation delays) should not permanently invalidate an attestation.
4. **If the fetch succeeds and the identifier is present:** the attestation is verified. Cache the result.

**Where an SCP SDK sits in this flow.** Step 2 belongs to the consumer, as §3.5.1 states for every Class 2 method ("a live external resource that consumers must verify themselves"). An SDK verification operation therefore takes that consumer's fetch outcome as a required input and performs every other step of this list itself. A consumer that fetched the resource and found in it everything step 2 requires (the issuer's identifier, and for `SignedPost` the nonce as well) reports `confirmed`, and the operation returns a verdict. A consumer that fetched nothing reports `not_fetched`, and the operation raises the step-3 state — "unverified", distinct from "rejected" — so a consumer never records a rejection this section forbids caching. A consumer that reports `confirmed` without fetching anything states a falsehood about its own step 2; no SDK can detect that, which is why step 2 names the consumer as the party that performs it.

**Verification cache:**

- Consumer-side. Each consumer maintains its own cache of Reference attestation verification results.
- TTL: 1 hour. After TTL expires, the consumer MUST re-verify before granting trust weight.
- Cache key: attestation ID.
- Cache entries: `{ attestation_id, verified: bool, verified_at: u64, expires_at: u64 }`.
- Class 1 attestations do not require caching, because signature verification is deterministic and fast.

**Renewal intervals.** The provider registry of §3.5.1 carries the interval for every platform. A consumer SHOULD re-verify at that interval, and an attestation that is stale but not expired is degraded rather than rejected. The intervals track how fast each proof decays: an OIDC token expires and its account may be revoked, a profile bio is edited and its account suspended, a `ChallengeResponse` leaves no persistent proof at all, and a DNS record or a `.well-known` endpoint changes hands only with its domain. A `ChallengeResponse` attestation that names no platform in that registry renews at 60 days.

### 3.5.6 Security Considerations

**SDK-signed proofs are self-attestation summaries.** Class 1 proofs assert "I performed OAuth and the provider confirmed my identity." This is a self-attestation — there is no way for a consumer to independently verify that the OAuth flow occurred. This is acceptable ONLY for identity links, where issuer == subject. SDK-signed proofs MUST NOT be used for cross-party attestation types (endorsements, capability delegations, etc.) where the issuer and subject differ.

**No PII in attestations.** The attestation contains only: platform name, platform handle, platform user ID (opaque identifier, not email or name), and verification timestamp. No raw JWT, no OIDC claims beyond `sub`, no email addresses, no display names. The `openid`-only scope ensures the OIDC provider returns the minimum possible claim set. SDKs MUST NOT request `email` or `profile` scopes for attestation creation.

**Reference attestations carry zero trust until verified.** A Class 2 attestation with an unverified proof URL provides no trust signal whatsoever. Trust evaluation (§7.5) MUST score unverified Reference attestations at zero. This prevents an attacker from publishing a Reference attestation pointing to a URL they do not control — the attestation exists, but no consumer will trust it until they verify the proof.

**`revocation_status` in signed fields.** The `revocation_status` field is included in the signature scope (§3.5.2). This prevents re-activation: an attacker who obtains a `Revoked` attestation cannot strip the status and present it as `Active` because the signature covers `revocation_status`. However, this does NOT prevent replay of the original `Active`-signed version — the original attestation remains valid until consumers check the revocation endpoint. The revocation endpoint check (§18.2.2 `AttestationRevocations`) is ALWAYS required regardless of `revocation_status` value. The signed field is defense-in-depth, not a complete revocation mechanism.

## 3.6 Social Graph

SCP holds no global social graph: no friends list, no public follower count, and no network-wide structure a party can query.

**Social graph data is context state.** Each context already knows its members, their roles, and their participation history, and that state is verifiable against the context's event log and governed by the context's permissions (§5.9). No agent owns a separate copy.

**A party's view of its own graph is computed, not stored.** The SDK queries the contexts the party participates in through the capability-gated interfaces §7 defines, derives relationship strength from shared participation — how many contexts, over how long, in what roles — and presents the result. The data stays in the contexts and the protocol checks permissions before it answers.

**Sharing that view is capability-gated**, under the same model as any other data access (§7.3). A grant is scoped per identifier ("Bob sees my connections, Carol does not"), per capability ("Bob sees that I am in this context and sees no other"), per context ("every member here sees that I am a member and sees nothing else"), or per category ("close contacts see my full list"). The scoping reaches relationship metadata as well as existence: a party may see that two identities share one context without seeing that they share another. No new primitive is required, because graph visibility falls out of the trust equation §1 states, `trust = f(identity, capability, context, metadata)`.

**Block and mute live in identity private state** (§3.7), which is persistent, portable, and encrypted.

**Blocking runs at three tiers, each enforced through the same three cryptographic layers** (§9.16, §9.17): a block-list check denies key re-requests to the blocked identity; the blocker's SDK destroys the blocked party's cached keys and plaintext, which is a protocol requirement for a compliant client; and deleting the blocked party's per-member access key revokes that party's access to stored content.

- **Tier 1, identity to identity inside one context, unilateral.** The blocker rotates its sender key to exclude the blocked identity, destroys that identity's cached content, and deletes its access key. It reaches the blocker's own content in that one context and no other member's. Unblocking is forward-only: the blocked party receives future content, and content from before and during the block stays inaccessible because its access keys were destroyed rather than archived.
- **Tier 2, identity to identity across every shared context.** Stored in identity private state, Tier 2 applies Tier 1 to every context the two identities share at once. The block is bidirectional: both SDKs rotate their sender keys to exclude each other (§9.16.3).
- **Tier 3, governance-gated, context-level.** Context governance revokes a member's access to all content in the context through the propose-and-approve path of §5.9, under the actions `RevokeAccess`, `RestoreAccess`, and `RotateContentKeys` (ADR-031). Restoration is forward-only.

Tiers 1 and 2 are per-relationship and Tier 3 is per-context, so a party Tier 3 revoked sees no content in the context while a party Tier 1 blocked still sees every other member's. The three tiers compose: where both a member and governance have revoked one party's access, each revocation is reversed independently.

**Mute is unidirectional and enforced in the SDK.** A party that mutes another stops seeing that party's content, and the muted party is unaffected. The muter is not adversarial against itself, so SDK-level enforcement suffices and cryptographic exclusion is not required.

## 3.7 Identity Private State

An identity has public state — its key-event log, its service record, and its published attestations — and **private state**: encrypted data that only the identity owner can read, replicated for availability and portability.

Context state handles multi-party social data. Identity private state handles single-party personal data. Together they cover every category of protocol-relevant state without requiring anything to live only on a local device.

```
Identity
├── Public State
│   ├── Key-event log (`09-security-model.md` §9.7.4.2 definitions)
│   │   ├── the root set — up to MAX_ROOT_SET_SIZE composite keys with a threshold
│   │   ├── #active — the one role that signs content and attestations (composite)
│   │   ├── host keys — any number, each with its host wrapping key's id (composite signing key)
│   │   └── the designation of the key that signs the service record
│   ├── Service record (§3.10.13) — SCPNode entries, private-state nodes,
│   │   broadcast advertisements, self-asserted capability URIs, pointers
│   └── Published attestations (§3.5) — their own signed objects
│
└── Private State (encrypted, replicated)
    ├── Block / mute list
    ├── Graph visibility policies (default + per-identity grants)
    ├── Agent configuration defaults (cross-context preferences)
    ├── Personal annotations on other identities
    ├── Petnames for identities and contexts (§22.4) — per-identity, per `SCP` instance (ADR-048)
    ├── Notification preferences
    ├── Draft attestations (not yet published)
    └── (extensible — any identity-level private data)
```

**The human identity's key state names one operational role that signs content and attestations, `#active`, and any number of host keys in the `Host` role** (`09-security-model.md` §9.7.4.2 definitions). An agent is a separate identity with its own key-event log, which the human's log anchors by cooperative delegation, so no key of an agent's appears in a human's identity. ADR-063, the inception-derived key-event-log identity substrate, supersedes ADR-039, the shared-DID human-agent identity model, and ADR-064, cooperative delegation, is the artifact that writes the replacing model. That model is unspecified as of 2026-09-10 (`00-open-questions.md`), and `09-security-model.md` §9.1 invariant 1 states it.

**Encryption model.** Private state is encrypted with a dedicated symmetric **Private State Key (PSK)** — an AES-256 key used exclusively for identity private state encryption. The PSK is not derived from any signing key. An SCP signing key is an ECDSA key (`09-security-model.md` §9.5) and signs only — it never encrypts. The PSK is generated independently and distributed to the identity owner's devices via HPKE (§3.7.2).

**Cryptographic specification:**

- **Algorithm:** AES-256-GCM (RFC 5116).
- **Key:** 32-byte random Private State Key (PSK), generated via CSPRNG (e.g., `OsRng`). The PSK is a raw symmetric key — it is not managed through `KeyCustody` (which handles asymmetric signing and HPKE keys). One PSK per identity, shared across all enrolled devices.
- **Nonce:** 96-bit (12-byte) random nonce, generated per event via CSPRNG. Each event in the private state log gets a unique nonce. The nonce is stored alongside the ciphertext — it is not secret.
- **AAD (Additional Authenticated Data):** `identifier_bytes || "scp-private-state-v1" || sequence_number`, where `identifier_bytes` is the identity's 32 raw digest bytes carrying no length prefix, because §9.5.1 gives a fixed-length field none; `"scp-private-state-v1"` is the domain separator as raw UTF-8 bytes, fixed per version and carrying no length prefix; and `sequence_number` is the event's sequence number as an 8-byte big-endian u64. AAD binding prevents: (a) ciphertext from one identity being replayed against another, (b) events being reordered within the log, (c) cross-protocol confusion with other AES-256-GCM uses in SCP.
- **Encryption key:** `enc_key = HKDF-SHA-256(ikm: PSK, salt: SHA-256("scp-private-state-enc-salt-v1"), info: "scp-private-state-enc-v1" || identifier_bytes, len: 32)`. AES-256-GCM seals and opens under `enc_key` and never under the PSK, so no key serves both as an HKDF input and as an AEAD key. `enc_key` takes no node identifier, so every node's copy of one event carries one ciphertext.
- **Domain separator:** `"scp-private-state-v1"`. Distinct from `"scp-sender-key-v1"` (§9.16.2), `"scp-access-key-v1"` (§9.17.1), and all other SCP domain separators.

```
Encryption (per event):
  nonce = random(12)
  aad = identifier_bytes || "scp-private-state-v1" || sequence_number
  (ciphertext, tag) = AES-256-GCM-Seal(enc_key, nonce, plaintext_event, aad)
  stored: { nonce, ciphertext, tag, sequence_number }

Decryption (per event):
  aad = identifier_bytes || "scp-private-state-v1" || sequence_number
  plaintext = AES-256-GCM-Open(enc_key, nonce, ciphertext, tag, aad)
  if tag verification fails → reject (tampered or wrong key)
```

**Storage model.** The SDK stores private state as encrypted blobs on the identity's private-state nodes, one copy per node. A node stores and serves the blobs at the routing id below, and cannot read or interpret them, because it holds neither the PSK nor `enc_key`. A node cannot address the blobs it does not hold, because each node's routing id is distinct. This is encryption-as-access-control (§10.5) applied to an identity's own state.

**Which nodes hold it.** The SDK takes the first non-empty set among three sources, in this order:

1. the targets the `IdentityPrivateState` entries of the identity's service record name (§3.10.13);
2. the identity's `SCPNode` entries (§3.10.13);
3. up to three entries of the node list the SDK holds (`09-security-model.md` §9.6.3), which are entries the identity's record does not name, taken in ascending byte order of `SHA-256("SCP-PRIVATE-STATE-NODE-RANK-V1:" ‖ identifier_bytes ‖ url)` over the identifier's 32 raw bytes and the entry's canonical URL, so that identities spread across the list and every device that computes the choice gets one set.

On the first write the SDK publishes a service record carrying one `IdentityPrivateState` entry per chosen node, so every enrolled device reads one set from source 1. A phone-only identity names no node of its own, so its blobs sit on listed nodes under the private-state quota class of `09-security-model.md` §9.18.B.

**Derivation id.** Each target node's 32-byte derivation id is its node identifier, `SHA-256("SCP-NODE-URL-ID-V1:" ‖ canonical URL)` (`09-security-model.md` §9.7.4.2 definitions), which is the `node_id` input of the three per-node derivations below. Every device derives it from the URL that target's `IdentityPrivateState` entry carries (§3.10.13), and never from the current list, so a node joining, leaving or moving in the list changes no routing id and no write key.

**Routing ID derivation.** The SDK addresses the blobs on each target node at a per-node `routing_id`:

```
private_state_routing_id(node) = HKDF-SHA-256(
    ikm:  private_state_key,          // the 32-byte PSK above, which no node holds
    salt: SHA-256("scp-private-state-salt-v1"),
    info: "scp-private-state-v1" || identifier_bytes || node_id,
    len:  32
)
```

`node_id` is the target's 32-byte derivation id, written raw with no length prefix. A node learns its own routing id from the writes it receives and cannot compute the routing id the owner uses at any other node, so it cannot fetch the owner's copy elsewhere or make a first write there.

**The input is the PSK and never a public value**, and `identifier_bytes` is the identity's 32-byte inception-derived identifier (`09-security-model.md` §9.7.4.2 R13). The derivation uses HKDF (RFC 5869) over the PSK in place of plain SHA-256 over the identifier, so that a node holding a known identifier cannot compute the routing id and identify which blobs hold that identity's private state. **A root key is the wrong input on two counts**, and this states both rather than leaving a reader to keep the old one: the key-event model gives an identity a root **set** with a threshold rather than one `#0` key, so "the `#0` public key" names no value for an organization; and every root member is public in the log the identity publishes to its publication set, so a derivation over it gives any node that resolved the identity the routing id for free. The identity's own devices alone hold the PSK, so a node cannot address the blobs. **A root recovery therefore moves no routing id**, because the recovery installs a fresh root set and changes no PSK; §3.7.2 states when the PSK itself rotates and what re-addressing that costs.

The domain separation (`"scp-private-state-v1"` info string and `"scp-private-state-salt-v1"` salt) prevents collision with other routing ID derivation schemes: key-event record routing uses `SHA-256("scp:did:" || identifier_bytes)` (§3.10.2), encrypted context routing uses HMAC-SHA256 keyed on the per-identity `pseudonym_secret` with `"scp-pseudonym"` (§9.10.4), which is a different secret from the PSK above, broadcast context routing uses `SHA-256(context_id)` (§5.14), and context metadata routing uses `HMAC-SHA256(context_metadata_key, context_id || "scp-metadata-v2")` (§9.10.4.B).

**Write proof.** A node authenticates no publisher (ADR-004), and retained blobs carry no TTL, so without a proof any party could append to the owner's routing id and no party could delete the blobs at a routing id a PSK rotation retired. Each target node has a write key:

```
write_key(node) = HKDF-SHA-256(
    ikm:  private_state_key,
    salt: SHA-256("scp-private-state-write-salt-v1"),
    info: "scp-private-state-write-v1" || identifier_bytes || node_id,
    len:  32
)
```

The first write to a routing id stores `SHA-256(write_key)` at the node. Every later append and every delete at that routing id presents `write_key`, and the node refuses a write whose key does not hash to the stored value. No party other than the owner knows the routing id before the first write, so no party reaches it first. The key differs per node, so a node that saw `write_key` cannot replay it at another node. The node checks the write proof alone and never reads the content.

**Sync model.** Append-only event log, same pattern as context event logs. Each device appends events, such as "blocked identifier Y at timestamp T" and "granted Bob graph visibility at scope Z". Any device that holds the PSK reconstructs current state from the log. Multi-device consistency: two phones and a laptop all hold the same PSK, all append to the same log, all converge to the same state. See §3.7.2 for how the PSK is distributed to devices.

**Integrity.** The event log is authenticated via an append-only hash chain. Each event entry is hashed as:

```
event_hash[0] = SHA-256("SCP-PRIVATE-LOG-V1:" || event_data[0])
event_hash[i] = SHA-256("SCP-PRIVATE-LOG-V1:" || event_hash[i-1] || event_data[i])
```

The head hash (`event_hash[N-1]`) serves as the integrity root for the entire log. On each read from a node, the device verifies the chain by recomputing hashes from the last verified checkpoint forward. If a node has tampered with, reordered, or omitted events, the hash chain breaks and the device detects it. Every node's copy carries one chain.

**Verification procedure:**

1. The device stores the last verified `(event_count, head_hash)` tuple locally (in platform secure storage, alongside identity key material).
2. On fetch, the device receives new events from the node starting after `event_count`.
3. The device computes `event_hash[event_count]` using the stored `head_hash` as the previous hash and the first new event's data.
4. Each subsequent event extends the chain: `event_hash[i] = SHA-256("SCP-PRIVATE-LOG-V1:" || event_hash[i-1] || event_data[i])`.
5. If the node also returns a claimed head hash, the device verifies it matches the locally computed chain head. Mismatch indicates tampering.

The domain separator `"SCP-PRIVATE-LOG-V1:"` prevents cross-domain hash collisions with context event logs (which use the construction in §9.5). `event_data` is the serialized event bytes (MessagePack per §17). This is a linear hash chain (not a Merkle tree) because the single-owner case does not require efficient inclusion proofs or consistency proofs — the owner holds the full log and verifies sequentially. Context event logs use the full Merkle tree construction (§9.5) because multi-party verification requires proof exchange. The AES-256-GCM authentication tag provides per-event integrity verification: any modification to ciphertext, nonce, or associated data causes tag verification failure.

**Relationship to context state.** Identity private state is the single-owner case of context state: the same integrity model and the same encryption-as-access-control, with a membership count of one and no governance, no roles, and no capability ceiling. The encryption is the access control, and the owner alone holds the PSK.

**Protocol-level constants (immutable):**

- **Size constraints.** Less constrained than context state. The single-owner case allows growth (block lists, annotations, agent memory, draft attestations) without imposing storage on other participants. A node MAY enforce a per-routing-id quota under the private-state class of `09-security-model.md` §9.18.B, but the protocol does not mandate minimalism for identity private state.
- **Node obligations.** A node retains the blobs at a private-state routing id until a delete that presents that routing id's `write_key` succeeds, and refuses any append or delete whose `write_key` does not hash to the value the first write stored. A node serves the blobs to any reader, because the encryption is the access control.
- **Key rotation.** On identity key rotation (§9.12), the PSK is rotated: generate a new PSK, re-encrypt private state events, distribute the new PSK to all enrolled devices via HPKE (§3.7.2). The old PSK is destroyed on all devices after re-encryption completes. Before it destroys the old PSK, each device derives and keeps, for every target node, the old `(routing_id, write_key)` pair, and keeps each pair until the delete of that old routing id succeeds at that node, so a node that is offline at rotation time loses the old blobs on a later delete. A device keeps no old PSK. For large private state, re-encryption is incremental: most recent events first, backfill in background. Each re-encrypted event receives a fresh random nonce.
- **Discovery pointer.** Explicit. The identity's service record (§3.10.13) carries one `IdentityPrivateState` entry per node that stores its private state, each naming that node's URL, from which every device derives the node's derivation id. A device therefore fetches private state from the nodes the record names and never guesses. The key-event log carries no private-state location: the location is transport metadata, so it rides the service record, and changing it appends no key event (`09-security-model.md` §9.6.3).
- **Node entries.** The identity's service record (§3.10.13) carries `SCPNode` entries, each naming by URL a node that holds the identity's public records. The designated service key signs that record and the key-event log carries only the designation of that key, so changing a node entry warms no root key (`09-security-model.md` §9.6.3, §3.10.13).

### 3.7.1 Block List Storage

Identity private state stores block lists at two granularities:

**Global block list.** Identities blocked across every shared context (Tier 2). Stored as an append-only event log within identity private state:

- `BlockDID { target_did, timestamp }` — add an identifier to the global block list.
- `UnblockDID { target_did, timestamp }` — remove an identifier from the global block list.

The current block list is derived by replaying the event log, and §3.7.1.1's table states which event types commute.

**Per-context block list.** Identities blocked in one context only (Tier 1). Same event types but scoped:

- `BlockDIDInContext { target_did, context_id, timestamp }`
- `UnblockDIDInContext { target_did, context_id, timestamp }`

**Block list propagation.** When a global block is issued (Tier 2), the SDK propagates to all shared contexts:

1. Enumerate contexts where both the blocker and the target are members.
2. For each shared context, execute the Tier 1 block protocol (§9.16.3) — rotate sender key, destroy cached content, delete access key.
3. Record the block in identity private state.

Propagation is best-effort and idempotent — if the SDK is offline for some contexts, the block executes on next connection. The identity private state event log is the authoritative record; per-context enforcement is the mechanism.

**ProtocolRepository methods.** The `Storage` trait (§17) requires these methods for block list persistence:

- `get_global_block_list(subject: &Identifier) -> Result<Vec<Identifier>>`
- `is_globally_blocked(blocker: &Identifier, target: &Identifier) -> Result<bool>`
- `get_context_block_list(subject: &Identifier, context_id: &ContextId) -> Result<Vec<Identifier>>`
- `is_blocked_in_context(blocker: &Identifier, target: &Identifier, context_id: &ContextId) -> Result<bool>`

These methods derive current state from the identity private state event log. Implementations MAY maintain materialized views for query performance.

**Write operations.** Block list mutations are performed through identity private state events. The SDK provides:

- `add_global_block(blocker: &Identifier, target: &Identifier) -> Result<()>` — appends a `BlockDID` event, then propagates to every shared context (§9.16.3).
- `remove_global_block(blocker: &Identifier, target: &Identifier) -> Result<()>` — appends an `UnblockDID` event, then propagates forward-only restoration to the shared contexts.
- `add_context_block(blocker: &Identifier, target: &Identifier, context_id: &ContextId) -> Result<()>` — appends a `BlockDIDInContext` event, then executes the Tier 1 block protocol.
- `remove_context_block(blocker: &Identifier, target: &Identifier, context_id: &ContextId) -> Result<()>` — appends an `UnblockDIDInContext` event, then executes forward-only restoration.

Each write triggers sender key rotation (§9.16.3), access key operations (§9.17.5), and SDK-mandated state destruction (§9.16.7) as side effects.

**Conflict resolution for same-target block/unblock.** Where two devices simultaneously block and unblock one target identifier, the operations are NOT commutative. Resolution rule: **block wins.** When replaying the event log, if both `BlockDID { target: X }` and `UnblockDID { target: X }` exist with the same timestamp (within 1-second tolerance), the block takes precedence. For events with different timestamps, the later timestamp determines the current state.

### 3.7.1.1 Exhaustive Private State Event Types

All identity private state event types, organized by category:

**Block/Mute events:**

| Event type | Fields | Commutative | Notes |
|-----------|--------|-------------|-------|
| `BlockDID` | `target_did: Identifier, timestamp: u64` | Yes (different targets) | Global block (Tier 2) |
| `UnblockDID` | `target_did: Identifier, timestamp: u64` | Yes (different targets) | Global unblock |
| `BlockDIDInContext` | `target_did: Identifier, context_id: ContextId, timestamp: u64` | Yes | Per-context block (Tier 1) |
| `UnblockDIDInContext` | `target_did: Identifier, context_id: ContextId, timestamp: u64` | Yes | Per-context unblock |
| `MuteDID` | `target_did: Identifier, timestamp: u64` | Yes | Global mute |
| `UnmuteDID` | `target_did: Identifier, timestamp: u64` | Yes | Global unmute |
| `MuteDIDInContext` | `target_did: Identifier, context_id: ContextId, timestamp: u64` | Yes | Per-context mute |
| `UnmuteDIDInContext` | `target_did: Identifier, context_id: ContextId, timestamp: u64` | Yes | Per-context unmute |

**Graph visibility events:**

| Event type | Fields | Commutative | Notes |
|-----------|--------|-------------|-------|
| `SetDefaultGraphVisibility` | `visibility: GraphVisibility, timestamp: u64` | No | Default visibility for every identity |
| `GrantGraphVisibility` | `target_did: Identifier, scope: VisibilityScope, timestamp: u64` | Yes (different targets) | Per-identity override |
| `RevokeGraphVisibility` | `target_did: Identifier, timestamp: u64` | Yes | Remove a per-identity override |

**Agent configuration events:**

| Event type | Fields | Commutative | Notes |
|-----------|--------|-------------|-------|
| `SetAgentConfig` | `key: String, value: MessagePackValue, timestamp: u64` | No (same key) | Key-value agent preferences |
| `DeleteAgentConfig` | `key: String, timestamp: u64` | No (same key) | Remove a preference |

**Annotation events:**

| Event type | Fields | Commutative | Notes |
|-----------|--------|-------------|-------|
| `SetAnnotation` | `target_did: Identifier, key: String, value: String, timestamp: u64` | No (same target+key) | Personal note on an identity |
| `DeleteAnnotation` | `target_did: Identifier, key: String, timestamp: u64` | No (same target+key) | Remove annotation |

**Petname events (§22.4):**

| Event type | Fields | Commutative | Notes |
|-----------|--------|-------------|-------|
| `SetPetname` | `target: PetnameTarget, name: String, timestamp: u64` | No (same target) | `PetnameTarget` = an identifier or a `ContextId` |
| `DeletePetname` | `target: PetnameTarget, timestamp: u64` | No (same target) | Remove petname |

**Notification events:**

| Event type | Fields | Commutative | Notes |
|-----------|--------|-------------|-------|
| `SetNotificationPreference` | `scope: NotificationScope, level: NotificationLevel, timestamp: u64` | No (same scope) | `NotificationScope` = `Global`, `PerContext(id)`, `PerIdentity(identifier)` |

**Attestation draft events:**

| Event type | Fields | Commutative | Notes |
|-----------|--------|-------------|-------|
| `SaveDraftAttestation` | `draft_id: String, attestation: IdentityLinkAttestation, timestamp: u64` | Yes (different drafts) | Draft not yet published |
| `DeleteDraftAttestation` | `draft_id: String, timestamp: u64` | Yes | Remove draft |
| `PublishDraftAttestation` | `draft_id: String, timestamp: u64` | Yes | Mark draft as published |

**Device registry events:**

| Event type | Fields | Commutative | Notes |
|-----------|--------|-------------|-------|
| `EnrollDevice` | `device_id: String, device_hpke_pubkey: [u8; 1665], device_name: String, enrolled_at: u64` | Yes | New device enrollment |
| `UnenrollDevice` | `device_id: String, timestamp: u64` | Yes | Device removal |


**Recovery contact events:**

| Event type | Fields | Commutative | Notes |
|-----------|--------|-------------|-------|
| `AddRecoveryContact` | `contact_did: Identifier, timestamp: u64` | Yes | Designate recovery contact |
| `RemoveRecoveryContact` | `contact_did: Identifier, timestamp: u64` | Yes | Remove recovery contact |

For non-commutative events (same key/target modified from multiple devices), conflict resolution is **last-timestamp-wins** with tie-breaking by lexicographic comparison of the event hash.

### 3.7.2 Multi-Device Private State Key Distribution

Identity private state is encrypted with a single PSK shared across all of the identity owner's devices. The challenge: each device has its own keys, which its store never exports (§9.7.2), so the PSK must be distributed TO each device rather than derived FROM a shared secret.

**Device enrollment model.** Each device generates a device-specific MLKEM1024-P384 keypair via `KeyCustody::generate_keypair(KeyType::HpkeMlKem1024P384)` at device enrollment time. This keypair is used exclusively for receiving HPKE-wrapped key material (PSK distribution, PSK rotation). The HPKE public key is published in the identity's device registry — an encrypted list within identity private state itself (bootstrapped during identity creation, see below).

**Why not derive the PSK from a root member?** The SDK opens a root member's seed only to sign a key event, behind an unlock method the owner operates (`09-security-model.md` §9.7.4.1), and wipes it afterwards. Deriving an everyday encryption key from the root would open that seed on every device enrollment and rotation, and would tie the PSK's secrecy to a key that a recovery replaces. Each device therefore generates its own MLKEM1024-P384 keypair for PSK distribution, and that keypair is device-local, rotatable, and revocable on device removal without touching any identity key.

**Identity creation (first device):**

1. Generate the PSK: 32 random bytes via CSPRNG.
2. Generate a device-local MLKEM1024-P384 keypair via `KeyCustody`.
3. Store the PSK locally in the device's secure key store.
4. Initialize the device registry in identity private state with this device's HPKE public key. The device registry is the first event in the private state log, and the device seals it under the `enc_key` the PSK derives (§3.7), which only this device can derive at this point.
5. Publish the encrypted private state to the private-state nodes of §3.7, writing each node's `SHA-256(write_key)` on that first write.

**Adding a new device (device enrollment):**

```
Existing device (Device A) enrolls new device (Device B):

1. Device B generates an MLKEM1024-P384 keypair via KeyCustody.
2. Device B presents its HPKE public key to Device A.
   Transport: out-of-band (QR code, local network, NFC) or via
   a standing bilateral context (§5.12.4) between the human's devices.
3. Device A verifies the enrollment request (user confirmation required).
4. Device A wraps the PSK to Device B's HPKE public key:
   enc, sealed_psk = HPKE-Seal(
     mode: Base,
     kem: MLKEM1024-P384,
     kdf: HKDF-SHA384,
     aead: AES-256-GCM,
     recipient_pk: device_b_hpke_pubkey,
     info: "scp-private-state-v1" || identifier_bytes || "device-enroll",
     plaintext: psk
   )
5. Device A sends (enc, sealed_psk) to Device B via the same channel.
6. Device B opens the HPKE ciphertext using its HPKE private key,
   recovering the PSK.
7. Device A appends a DeviceEnrolled event to the private state log:
   DeviceEnrolled { device_hpke_pubkey, enrolled_at, enrolled_by_device }
   This event is encrypted with the PSK (readable by all enrolled devices).
8. Device B can now decrypt and append to the private state event log.
```

**HPKE suite.** Device enrollment and PSK distribution use MLKEM1024-P384, HKDF-SHA384, AES-256-GCM — the same HPKE suite as MLS (§9.5) and sender key distribution (§9.16.2). The `info` parameter carries the domain separator `"scp-private-state-v1"`, the identifier and the purpose string, which keeps this HPKE context distinct from sender key HPKE (`"scp-sender-key-v1"`) and access key HPKE (`"scp-access-key-v1"`). The full construction is `"scp-private-state-v1" || identifier_bytes || purpose`, where `identifier_bytes` is the identity's 32 raw digest bytes carrying no length prefix and `purpose` is a fixed-version UTF-8 string carrying none either. The `aad` is empty, because the `info` already binds the identifier and each device gets a fresh encapsulation, so no cross-recipient substitution surface exists.

**Purpose strings.** Two purposes are defined, distinguishing the two flows that wrap a PSK to a device key:

- `"device-enroll"` — initial PSK distribution when a device is enrolled (the flow above) and during trusted-device / social recovery (recovery IS enrollment, §3.3).
- `"psk-rotate"` — re-wrapping a freshly generated PSK to all remaining enrolled devices when a `PskRotated` event is emitted: on device removal (above) and on compromise recovery key rotation (§9.12 step 6).

The purpose string binds each HPKE ciphertext to its flow, so a `device-enroll` wrap cannot be opened in a `psk-rotate` context (different `info` produces a different HPKE key schedule, causing AEAD failure).

**Device removal:**

1. An authorized device appends a `DeviceRemoved { device_hpke_pubkey, removed_at }` event to the private state log.
2. The removing device rotates the PSK: generates a new PSK, re-wraps it via HPKE to all remaining enrolled devices' HPKE public keys, and appends a `PskRotated { wrapped_keys: Vec<(device_pubkey, hpke_ciphertext)> }` event.
3. Re-encryption of existing private state events proceeds incrementally under the new PSK (same as key rotation, §3.7 protocol-level constants).
4. The removed device's cached PSK becomes useless for future events. Historical events encrypted under the old PSK are accessible only if the removed device retained the old PSK locally — the protocol cannot force deletion on an untrusted device (same honest limitation as §9.15).

**Device registry.**

The device registry is stored within identity private state as a sequence of `DeviceEnrolled` and `DeviceRemoved` events. The current set of enrolled devices is derived by replaying the log (same pattern as block lists, §3.7.1). Each entry contains:

```
DeviceEnrolled {
    device_hpke_pubkey: [u8; 1665], // MLKEM1024-P384 public key for HPKE
    enrolled_at: u64,                 // Unix timestamp (milliseconds)
    enrolled_by_device: [u8; 1665],   // HPKE pubkey of the enrolling device
    device_label: String,             // Human-readable label ("iPhone", "Laptop")
}

DeviceRemoved {
    device_hpke_pubkey: [u8; 1665],
    removed_at: u64,
}

PskRotated {
    wrapped_keys: Vec<DeviceWrappedPsk>,  // One entry per enrolled device
    rotated_at: u64,
}

DeviceWrappedPsk {
    device_hpke_pubkey: [u8; 1665],
    enc: Vec<u8>,           // HPKE encapsulated key
    sealed_psk: Vec<u8>,    // HPKE-sealed PSK
}
```

**Bootstrap paradox resolution.** The device registry is itself encrypted with the PSK — so how does the first device read it? The first device generated the PSK (step 1 of identity creation) and holds it locally before any private state events exist. The first `DeviceEnrolled` event is encrypted with that PSK. Subsequent devices receive the PSK via HPKE before they need to read the log. There is no circular dependency: the PSK is always distributed out-of-band (HPKE to device key) before the device attempts to read PSK-encrypted events.

**Interaction with trusted device recovery (§3.3).** When a user recovers their identity on a new device via trusted device recovery, the recovery flow includes PSK distribution: the trusted device wraps the current PSK to the new device's HPKE public key via the same enrollment protocol above. This is the same mechanism as adding a new device — recovery IS enrollment. The recovering device generates a fresh MLKEM1024-P384 keypair, the trusted device wraps the PSK, and the new device gains access to the full private state history.

**Interaction with key rotation (§9.12).** Step 6 of the compromise recovery protocol specifies "re-encrypt identity private state under the new key." With PSK-based encryption, this means: (a) generate a new PSK, (b) wrap the new PSK to all enrolled devices via HPKE, (c) append a `PskRotated` event, (d) re-encrypt existing events under the new PSK incrementally. If the compromise involved a device (device stolen), that device is removed first (device removal protocol above), and the PSK rotation excludes the compromised device's HPKE public key.

**ProtocolRepository methods.** The `Storage` trait (§17) requires these additional methods for PSK and device management:

- `store_private_state_key(subject: &Identifier, psk: &Zeroizing<[u8; 32]>) -> Result<(), StoreError>`
- `load_private_state_key(subject: &Identifier) -> Result<Option<Zeroizing<[u8; 32]>>, StoreError>`
- `store_device_registry_event(subject: &Identifier, seq: u64, event: &[u8]) -> Result<(), StoreError>`
- `load_device_registry(subject: &Identifier) -> Result<Vec<DeviceRegistryEvent>, StoreError>`

The PSK MUST be stored in the platform's secure key store (Keychain on Apple, Keystore on Android, SQLCipher-encrypted storage on desktop/server — per §17.8 platform-specific key custody). The PSK is zeroized on destruction (`Zeroizing<[u8; 32]>`).

## 3.8 Resolution Security

Resolution is the trust root for the whole protocol: where an attacker can substitute what a resolution returns, it defeats encryption, authentication and capability validation together.

**The protocol has one identifier method, and it is inception-derived.** An identifier is self-certifying through its key-event log: the identifier is the digest of the inception event's signed preimage and encodes no key (`09-security-model.md` §9.7.4.2 R13). A resolver recomputes the identifier from the served chain's inception event and verifies every later event under R3, so a served record is verifiable against the identifier without trusting any intermediary. MITM on resolution is impossible given the correct identifier. A stale head of the accepted chain is rejected by sequence, and two chains that diverge are settled by fork precedence (R6, R12). See §9.6.1 for the full specification.

**Key Continuity Verification:** Signal-style safety numbers over two identifiers, which let two parties confirm out of band that each holds the other's correct keys. See `09-security-model.md` §9.11.

### 3.8.1 The Identifier in a Deterministic Derivation

**A derivation that two independent parties must reproduce byte for byte consumes the identifier's 32 raw digest bytes** (`09-security-model.md` §9.7.4.2 R13). A standing pair's `pair_digest` (`05-contexts.md` §5.16.6) is one such derivation. A fixed-length digest admits exactly one encoding, so two honest parties cannot split onto divergent values, and the length-prefix discipline of `09-security-model.md` §9.5.1 keeps the field boundaries unambiguous whatever the neighbouring fields carry. **A string that is not the canonical form of an inception-derived identifier is rejected at a fail-loud admission gate, with `IdentityError::NonCanonicalIdentifier` (§3.10.10), and never silently coerced**, at every gate that takes an identifier from outside the SDK: without that gate three conforming implementations hash, hex-decode, or left-pad the same bad input, each derives a different value, and the cross-party check fires at the peer while the party holding the bad input believes its identifier valid.

**A preimage that takes the identifier as UTF-8 bytes takes its text form** (§3.1), and `09-security-model.md` §9.5.2 enumerates those preimages.

## 3.9 Key Lifecycle

Identity keys follow a defined lifecycle: generation (in the substrates `09-security-model.md` §9.7.4.1 item 4 names), distribution (as key state carried by the identity's key-event log), rotation (a `KeyState` or `RootRecovery` event signed by the standing root set, `09-security-model.md` §9.7.4.2 R3), and destruction (for ephemeral context keys). The full key lifecycle specification, including compromise recovery, is in §9.7.4.

## 3.10 Identity Resolution

Resolution returns a key state the resolver derived from a chain it verified itself. An identity publishes its key-event log to SCP nodes through the PUBLISH and QUERY operations ADR-004 defines, at a deterministic routing id, and the protocol runs no second resolution layer, because ADR-063, the inception-derived key-event-log identity substrate, made that log the one source of an identity's key state.

The resolver recomputes the identifier from the inception event, verifies every later event under the standing root, settles a divergence under the root rule, and derives the key state from the latest state-carrying event at or before the head it adopted (`09-security-model.md` §9.6.1, §9.7.4.2 R2, R3, R6 and R8). Every node is untrusted for integrity, and the validation a node runs before it stores a record adds availability and never a trust input (§3.10.2).

### 3.10.1 Which Nodes a Resolution Queries

A resolver queries two disjoint node sets, in parallel: the identity's own nodes, which are the `SCPNode` entries of the service record this resolver last accepted (§3.10.13, `09-security-model.md` §9.6.3), and the fallback set, which `09-security-model.md` §9.7.4.2's definitions state over the node list of `09-security-model.md` §9.6.3. Only the fallback set is available on day one, because a reader learns an identity's own nodes only from that identity's service record.

Parallel query makes resolution latency the latency of the fastest node that answers. A resolver holding an accepted baseline cancels its remaining queries once one valid response arrives; a resolver holding none satisfies R11's first-contact floor before it ends the resolution.

### 3.10.2 Node-Based Resolution

An identity's key-event log rides in the key-event record frame `09-security-model.md` §9.10.12 states, at `routing_id = SHA-256("scp:did:" ‖ identifier_bytes)` over the identifier's 32 raw digest bytes (`09-security-model.md` §9.7.4.2 R13). That separator keeps the address from colliding with every other routing derivation the protocol runs (§9.10.4, §5.14), and it is why the frame carries no record-kind byte: the address is the type discriminant.

**First contact and resolution require SCP-native listed nodes**, because R11's floor counts only entries of the accepted node list (`09-security-model.md` §9.7.4.2 R11), so a party whose only transport is a foreign adapter adopts no head on any first contact. **A verifier still depends on no node for correctness, because it verifies every event itself**; KERI calls that property end-verifiability in `spec-body` §End-verifiable, "KERI has no security dependency on any other infrastructure".

**A resolver MAY QUERY any node that stores the target identity's key-event log**, whether or not the node list or that identity's service record names it. A node outside the node list counts toward neither the first-contact floor nor the fallback set.

**A resolution of an operator of the node-list context also queries its bootstrap nodes.** A resolver resolving an identity that the `operator_set` of its held `NodeListRecord` lists, or, holding none, that it resolves under `09-security-model.md` §9.6.3 step 2, also queries every bootstrap URL of `NODE_LIST_POINTER` and every bootstrap URL of its held record. Those nodes count toward neither the first-contact floor nor the fallback set (`09-security-model.md` §9.13). A bootstrap URL that is also an entry of the accepted node list counts as that entry, because `09-security-model.md` §9.13 counts a URL toward R11's floor and the fallback set by its place on an accepted `NodeListRecord` alone. The query exists because step 2 reads the operators from the bootstrap nodes, and a running context of the node-list context would otherwise resolve its own operators only through the list it publishes.

### 3.10.4 Resolution Protocol

The resolution protocol runs seven steps.

1. **Compute the routing id**, `SHA-256("scp:did:" ‖ identifier_bytes)`.
2. **QUERY in parallel** on the identity's own nodes and on the fallback set. The identity's own nodes come from the service-record copy the backend holds; `resolve` refreshes that copy through `read_service_record` where it holds none or where the copy is past §9.10.7's caching bound, and where that read returns any `ServiceRecordVerdict` other than `Adopted` — `Rejected`, `Absent` or `Inconclusive` — this step queries the fallback set alone. **One source serves a chain as an ordered sequence of frames, so one QUERY does not necessarily return a whole chain**: the resolver pages the routing id, takes every frame each page returns, and assembles frames into chains itself by predecessor digest. **The walk's cursor, its exhaustion condition and its fetch bound are `09-security-model.md` §9.7.4.2 R9's**, and this step states none of its own. The two sets go out together and never one after the other: a resolver holding no service record knows no node of the identity's own, and a resolver holding one still needs `FIRST_CONTACT_FLOOR` listed URLs to reach R11's floor.
3. **For each response**: (a) decode the frame and assemble the chain segments the node served, trusting no framing byte; (b) recompute the identifier from the inception event and discard the response where it differs (`09-security-model.md` §9.7.4.2 R2); (c) verify every event in `09-security-model.md` §9.7.4.2 R3's check order, so the resolver discards a defective event at any sequence past the inception and treats its position as unserved, and returns `Invalid` only where the inception recomputes to the served identifier and fails R2 or R3.
4. **Settle the surviving chains from the sources the walk read to exhaustion.** The resolver settles only after every queried source is exhausted, has failed, has left a QUERY page unanswered past `RESOLUTION_SOURCE_DEADLINE_SECS`, or has reached `SOURCE_WALK_DEADLINE_SECS` since its walk's first query (`09-security-model.md` §9.7.4.2 R9, §9.18.17), and it ranks every chain any source served by then. A source the walk did not exhaust yields `Inconclusive{MissingEvents}`, and R9's rank-1 early stop is the one exception (`09-security-model.md` §9.7.4.2 R9). Where one chain is a prefix of another, take the longer, and discard a head of the accepted chain at a strictly lower sequence without changing accepted state (`09-security-model.md` §9.7.4.2 R12). Where two chains diverge from a shared prefix, apply fork precedence (R6) and return `Contested` where it ties (R7).
5. **Satisfy the first-contact floor** where the resolver holds no accepted baseline, **counting a node only where it is an entry of the accepted node list, the walk read it to exhaustion, and it served a chain that survived step 3**, and counting distinct canonical URLs (`09-security-model.md` §9.7.4.2 R11). A node that answered with an empty response failed nothing and served nothing, so it counts toward no floor. A resolver that runs a node counts its own store toward no floor. Where the count falls below `FIRST_CONTACT_FLOOR` the resolver returns `Inconclusive{BelowFloor}` and adopts no head, and that payload separates the listed URLs that answered from the listed URLs read to exhaustion that served a valid chain (`09-security-model.md` §9.7.4.2 R11). A resolver holding an accepted baseline resolves against one node and this step does not bind it. The resolutions that omit this step are the ones `09-security-model.md` §9.6.3's acceptance procedure runs, of the node-list context's operators in its step 2, because a floor there would need the list the party is accepting; §9.6.3 states the residual that leaves.
6. **Report every branch it did not adopt.** The resolver fills `unadopted_heads` and raises one `IdentityForkObserved` per newly seen branch head (`09-security-model.md` §9.7.4.3).
7. **Derive the key state** from the latest state-carrying event at or before the adopted head (`09-security-model.md` §9.7.4.2 R8) and cache it under the §9.10.7 caching policy. Resolution yields key state, and the service record settles under its own rules at its own address (§3.10.13).

**Two nodes serving heads of one chain at one sequence** are compared event by event over each event's preimage digest, never over the chain bytes and never over the framing. Where every position's digests agree the two records are one chain, whether or not their bytes match, because §9.5 admits a hardware signer and a platform signer that each draw their own nonce, and two encodings of one event are then ordinary. Where the digests differ at any position the two heads are divergent events at one sequence, and step 4 settles them. KERI identifies an event by its digest in the same way, under `spec-body` §SAID fields.

**Where every node fails**, a cached key state under seven days old is returned as a `Confirmed` verdict carrying the cached head, with `HeadProvenance` unchanged and no nodes reached; otherwise resolution fails. **The returned `ResolvedState` keeps the resolution instant of the resolution that cached it**, so `ResolvedState::is_fresh` is false once 300 seconds have passed since that instant (`09-security-model.md` §9.18.17, `MAX_ATTESTATION_KEY_RESOLUTION_STALENESS`), and a `09-security-model.md` §9.11 gate that reads it fails closed. `IdentityError` carries no variant for that failure, and §3.10.10 reserves `SCP-IDENT-1105` for it. `Confirmed` is the verdict because the cached head is a head the party already adopted and re-adopts, which is what that verdict means everywhere else in `09-security-model.md` §9.7.4.2 R14. **The resolver MUST NOT fabricate a key state.** A node that does not answer within the per-node timeout is a failure for that attempt, and the resolver falls through to the others and does not retry that node synchronously.

### 3.10.5 Publishing Protocol

On appending a key event the owner builds the chain from the inception event to the new head, and hands that chain to `publish` (§3.10.10). **`publish` and `publish_service_record` each address the publication set, which is the union of the `SCPNode` entries the identity's own accepted service record names and the fallback set** (`09-security-model.md` §9.7.4.2 definitions state the fallback set, and §3.10.13 states the record). The controller chooses its own nodes, the node-list context's operators choose the list the fallback set comes from, and the SDK computes the union. The SDK never adds the node that runs a context to the publication set because the identity belongs to that context (§3.10.9). **A publisher that holds no accepted service record of its own holds a publication set equal to the fallback set**, except at its inception, whose publication set is the `own_nodes` of its `IdentityConfig` together with the fallback set; `create` publishes the inception to that set and then a service record whose `SCPNode` entries are `own_nodes` (§3.10.10), which keeps them in every later publication set. **R10's self-observation cadence fetches over that same set**, and `PublishOutcome` carries one entry per member of it (§3.10.10). Without the union the first of the two node sets §3.10.1 makes a resolver query would be empty for the life of every identity, and step 3 of §3.2.1 would name an act no method performs. **The backend segments per entry**: it reads each entry's declared `max_blob_size` through `read_policy` and splits the chain into contiguous segments each fitting one frame at that entry, then publishes those frames to that entry in sequence order. `18-addressability-and-deployment.md` §18.3.3 states that the value is the node's own, so one segmentation for the whole publication set costs the publisher every entry that declares a smaller frame. **Where that entry's declared `max_blob_size` admits no segment of the chain** — a segment carries at least one whole event, so a ceiling below one frame's fixed prefix plus one maximal event admits none — **the publisher sends nothing to that entry and records `EntryResult::NotSent { reason: SegmentTooLarge }` for it**, because `PublishOutcome` names every entry of the publication set exactly once (§3.10.10). **`publish` sends each entry only the events that entry does not hold, starting at the first event it lacks**, which the publisher learns by querying the routing id rather than from its own memory of an acknowledgement, because `09-security-model.md` §9.7.4.2 R10's frame-admission rule refuses a frame that repeats a held event. **An entry that serves every event of the chain receives no frame, and its result is `Accepted`**, because it already holds the write the cycle would send. **The publisher sends an entry its frames one at a time in sequence order, and sends that entry no frame after the first one it does not store**, because a later frame's predecessor would be missing there and the entry would answer `4040`; the answer to that first frame is the entry's result. **Where an entry answers `4044`, the publisher runs R3's check order over the chain it was handed, from the inception to the frame's last event**: each event of the frame that check discards is one `DiscardedOwnEvent` in `PublishOutcome.discarded_own`, and where it discards none the publisher records the pair (entry, SHA-256(`routing_id ‖ frame`)) in the instance store and sends that frame to that entry in no later cycle, giving the entry `EntryResult::NotSent { reason: NonConforming }` in each later cycle that reaches it (`09-security-model.md` §9.7.4.2 R10). **A non-conforming record holds for `NON_CONFORMING_RETENTION_SECS` (604,800 s, seven days)**, after which the publisher sends that frame to that entry once more: a node whose check order was faulty and was corrected later receives the chain again, and a node still faulty costs one frame a week. **The publisher keeps at most 64 refusal keys per entry and 4,096 per identity**, dropping that entry's oldest key first, so no entry's refusals displace another entry's. **Where the publisher's own check discards an event, the verdict is terminal**: the publisher records that event's digest in the instance store beside the non-conforming record, frames every later cycle's chain only up to the first recorded event, gives an entry that lacks that event the frames before it and then `EntryResult::NotSent { reason: OwnEventDiscarded }`, and carries the event in each later outcome's `discarded_own`, because R10's frame-admission rule says such a publisher "re-sends none of the frame". A retry driver returns on an outcome whose `discarded_own` is not empty, because no later cycle publishes that event. **The publisher holds no served blob past the page it reads**: it folds each page at the identity's `scp:did:` routing id into the set of the chain's own event digests the page's frames carry, and each page at its `scp:svc:` routing id into whether a blob equals the record's frame, so what it holds for one entry is one page, as the transport's message bound limits it, plus 32 bytes per event of the chain. **Each entry's run, its walk, its `read_policy` read and every frame, completes within one total deadline, `PUBLISH_ENTRY_DEADLINE_SECS` (300 s)**; an entry whose run passes it is `Unreachable`, and every other entry's run and result go on unaffected. Without the total deadline, an entry that declares a one-event frame ceiling and answers each frame just inside the per-request deadline holds the cycle's outcome for that deadline times the chain's length. **Where an entry's walk ends unexhausted**, at the fetch bound, at a page error after its first page, or at the walk deadline, its held set is partial, so the publisher frames from the event after the last chain event the entry served and never from a gap the unread pages may fill. **An entry whose first QUERY page fails is read as serving no event**: the publisher still reads its `read_policy` and sends it the chain's frames from the inception, and sets `read_failed` in its `EntryOutcome`, because a node that refuses a read, for example with `4020`, may still store the write. An entry that answers neither the policy read nor a PUBLISH is `Unreachable`. Where that entry already holds an event the frame repeats, it answers `4040` under R10's frame-admission rule, the entry's result names that answer, and no refusal is recorded. The same holds for a walk at the identity's `scp:svc:` routing id. **Appending a key event is not the only publication**: `09-security-model.md` §9.7.4.2 R10's self-observation cadence re-reads every entry of the publication set and states which relation carries a publication and what each one publishes.

**Confirmed publication is durable self-retention plus acceptance by any entry of the publication set** (`09-security-model.md` §9.7.4.2 R10). Every ceremony that destroys a spent key waits on confirmed publication and on nothing else (§3.2.1 step 5). Whether a cycle reached the fallback set is a separate report, `PublishOutcome.fallback_reached` (§3.10.6), and it gates no ceremony. A gate on a fallback-set acceptance would let the listed nodes, by all refusing an identity, freeze every reveal of an identity that runs its own node.

**A PUBLISH carrying a key-event record, a service record or a node-list record sets the wire's `retain` flag**, and `09-security-model.md` §9.10.12 states what a node does with that flag. **A node may stop holding such a record on terms its operator declares** (`09-security-model.md` §9.7.4.2 R9), and R10's self-observation cadence is what returns it.

### 3.10.6 Anti-Segmentation Invariant

**Publishing to the fallback set is a MUST of attempt and report.** An identity that published only to nodes of its own would be resolvable only by a party that already holds its service record, because a first-contact reader knows no node of that identity to query, so identities would partition into islands reachable by their existing contacts and by nobody else. **Every publish cycle MUST send to every entry of the fallback set, and `PublishOutcome.fallback_reached` MUST report whether any fallback-set entry accepted the write** (§3.10.10). A cycle that no fallback-set entry accepted MUST be reported as degraded, and the report gates nothing. **A publish cycle that no entry of the publication set accepted MUST be reported to the caller as a failed publication**, never as a success. Acceptance and not reachability is the term, and **an entry whose result is `Accepted` accepted the write** (§3.10.10), because a node that answers a publisher and refuses the write stores nothing, and `09-security-model.md` §9.7.4.2 R10 gates confirmed publication on acceptance by at least one publication-set entry. **An acceptance records that the entry stored the bytes and never that the entry still holds them at a later moment**, because a node may stop holding what it once held on terms its operator declares (`09-security-model.md` §9.7.4.2 R9). What the controller runs against a later displacement is R10's self-observation cadence, whose arms decide which entries carry a publication and what each one publishes (§3.10.5). The ceremony that destroys spent keys rests on the other half of R10's confirmed publication, the controller's durable retention of the signed event, which no displacement at any node reaches.

**A refusal is never a verdict about the identity**, which `09-security-model.md` §9.7.4.2 R9 states with the recourse it names. The recourse is mechanical here because the fallback set comes from the node list, which the identity did not choose (`09-security-model.md` §9.6.3). **Where every entry of the publication set refuses**, the SDK reports the failed publication with the ceiling each entry declared and the retry interval the publisher's own counter measured, and surfaces the entries to the controller. **The two figures are the ones `EntryResult::Refused` carries** (§3.10.10), and each has its own source: an entry declares `rate_limit_publish` in the `node_config` object it publishes at `.well-known/scp` (`18-addressability-and-deployment.md` §18.3.3), and no entry sends a retry interval at any point of the exchange, because ADR-004's `ERR` message carries no ceiling and no interval. A controller holding a signed reveal-authorized event retains it and resumes the ceremony from `PublishSent` when an entry accepts (`09-security-model.md` §9.7.4.2 R10).

**The three MUSTs above read `PublishOutcome`'s per-entry list**, which §3.10.10 declares along with the variants an entry's result takes and the rule that picks one where a cycle sent an entry several frames. A reader of this section therefore learns from that section what a mixed cycle reports, and takes no reading of its own: without one declared rule, an entry that stored the first three frames of a five-frame chain and refused the fourth read as accepted under one binding and as refused under another, and the accepting reading reported a confirmed publication for a chain no node holds whole.

### 3.10.7 Version Resolution

The sequence orders one chain against its own prefixes, because an event's sequence is its predecessor's plus one and a verifier discards an event whose sequence is anything else (`09-security-model.md` §9.7.4.2 definitions). Among heads of one chain the highest sequence is the newest, whichever node served it, and a resolver replaces a stale head by re-publishing the longer chain to the node that served the shorter one.

**The sequence decides nothing between two chains that diverge from a shared prefix**, because each chain's author assigned its own sequence numbers past the fork. Fork precedence settles those (`09-security-model.md` §9.7.4.2 R6), and it may adopt a chain whose head sequence is lower than the head the resolver previously held (R12). KERI reaches the same conclusion about a sequence number in `spec-body` §First Seen Policy, where `sn` is a location and never an arbiter.

### 3.10.8 Security Analysis

**What a node-list entry carries is `09-security-model.md` §9.6.3's**: a canonical URL and nothing else, so no analysis here of what a misbehaving node reaches rests on who runs a listed node.

**Node misbehavior is availability-only and never integrity on a warm-cache or multi-node resolution.** Three controls hold that together, each covering one failure mode: the resolver's own chain verification rejects a forged record (`09-security-model.md` §9.6.1, §9.7.4.2 R2 and R3); its sequence check plus fork precedence across nodes rejects a stale or replayed genuine record (§3.10.4, §3.10.7); and a node that verifies a chain before it stores one raises the cost of the cold-cache purge-then-replay rollback.

**On a single-node first contact the integrity control is R11's floor of `FIRST_CONTACT_FLOOR` listed URLs read to exhaustion, and nothing on the node.** The last two controls above are node-side code, so they close nothing against a node whose operator omits them, and a reader holding no accepted service record takes every entry of the node list as its fallback set. R11's floor is therefore a count of listed URLs and never a test against a record that reader has not accepted.

**The floor counts distinct canonical URLs of entries of the accepted node list** (`09-security-model.md` §9.7.4.2 R11), and no party can check which operator runs a URL, so one party running `FIRST_CONTACT_FLOOR` listed URLs meets the floor alone. **A resolver that runs a node counts its own store toward no floor**: that store's chain enters R6's ranking as any served chain does.

**What the floor delivers, and what it does not.** It defeats fewer than `FIRST_CONTACT_FLOOR` dishonest listed nodes. Three inputs defeat it, because a genuine prefix truncated before the event the reader most needs verifies clean at each source and forks nothing for R6 to rank: the parties behind `FIRST_CONTACT_FLOOR` listed URLs colluding; one party running that many listed URLs; and one adversary occupying this reader's network path to each of them. The node-list context's curation is the only control on the second (`09-security-model.md` §9.7.4.2 definitions, "Source count").

**Suppression takes an identity's nodes down to the floor R11 sets.** To deny every first contact an attacker must reduce the entries that still serve a chain, across the identity's own nodes and the fallback set together because a resolver reads both, below the `FIRST_CONTACT_FLOOR` listed URLs `09-security-model.md` §9.7.4.2 R11's first-contact floor requires. Over a foreign transport that accumulates many blobs at one address, suppression resistance is best-effort: such storage contributes availability, and the resolver's own chain verification discards the junk. **A discarded byte is a byte the fetch bound counted**, because a resolver cannot tell which class a byte belongs to until it has read it (§9.7.4.2 R9), so junk at a routing id spends a first-contact resolver's download allowance whatever the verification then does with it.

### 3.10.9 Privacy Properties

**What a resolver can conclude from the nodes that answered it is `09-security-model.md` §9.7.4.2 R11's**, and `03-identity.md` §3.10.10's `ResolutionSources` is the value it surfaces, so the exposure this section analyses is the exposure that value records.

A node operator that answers a resolution learns that the resolver's network address queried one routing id, and it computes the same derivation, so it can name the identity for any identity it already knows. The operator of an identity's own node learns nothing it did not already hold, because that node already stores and serves the identity's public records. R11's floor sends a first contact's queries to at least `FIRST_CONTACT_FLOOR` listed URLs, so one node operator observes a whole first contact only where one party runs every listed URL the resolver reads.

**The SDK never adds the node that runs a context to an identity's publication set because the identity belongs to that context.** Under that addition each context's node would learn that identifier X belongs to its context, which is the cross-context linkage the per-context pseudonyms of `09-security-model.md` §9.10.4 exist to prevent. A context's node that the node list does not carry also counts toward no floor (`09-security-model.md` §9.7.4.2 R11). A resolver that requires network-address anonymity takes the transport-layer measures §9.10.11 states, and the §9.10.7 caching policy bounds how often it queries at all.

### 3.10.10 IdentityBackend, the Resolution Trait

**`IdentityBackend` is a sealed trait carrying ten methods and no others, and `NodeNetwork` is its one implementor.** ADR-063, the inception-derived key-event-log identity substrate, names that seam. The trait's supertrait is `sealed::Sealed`, the pattern `scp-protocol`'s `CaveatResolver: sealed::Sealed` already uses, so no crate outside `scp-identity` implements it and no caller supplies a backend of its own. **`IdentityBackend::resolve` takes the identifier's 32 raw digest bytes and returns a `ResolutionOutcome`**, which carries key state and no document. It queries the nodes on every call, and a cached key state answers it only on the all-nodes-fail return of §3.10.4. **`IdentityBackend::read_service_record` performs the service-record read** every resolution's node discovery depends on (§3.10.1); it returns a `ServiceRecordVerdict`, whose four variants are `Adopted` carrying the record, `Rejected{cause}` carrying why the reader refused it, `Absent`, and `Inconclusive` where the reader holds no accepted record and cannot meet the first-contact floor on its `scp:svc:` query (§3.10.13). **`publish` and `publish_service_record` each return a `PublishOutcome`, defined below beside the other types the trait returns**: a publish cycle addresses every entry of the publication set §3.10.5 names, so its result is a per-entry list and a single error variant carrying one scope cannot express it. **`resolve` performs the service-record read itself**, through `read_service_record`, at the point §3.10.4 step 2 names, and the backend holds the accepted copy, so a caller never sequences two calls to resolve an identifier and calls `read_service_record` only to read the record's own entries. **`read_policy` takes one node's `NodeUrl` and returns the `DeclaredWritePolicy` that node declares, and `None` where it declares none**, which is what `publish` segments the chain against. **`node_list` returns the `AcceptedNodeList` the network last accepted under `09-security-model.md` §9.6.3, and `None` where it holds none.** **The free function `fallback_set` computes the fallback set** of `09-security-model.md` §9.7.4.2's definitions from an accepted list and the identity's accepted service record; it is pure, so it is no method of the trait. **`observe` runs the network half of one pass of the self-observation cadence** `09-security-model.md` §9.7.4.2 R10 states: it fetches every entry of the publication set and compares what each served against the retained log the caller passes, so the pass reaches the network through the trait and never around it. **`publish_private` and `read_private` write and read identity private state at one node** under §3.7's per-node routing id and write proof. **`publish_key_packages` publishes an identity's KeyPackages as public records** (`09-security-model.md` §9.7.4). Every type name and every variant name below is name-bound under the criterion `09-security-model.md` §9.7.4.2's definitions state. `.docs/architecture.md` cites this section for the method set and states which crate implements the seam.

**Construction.** `CoreFields::new` takes the instance's encrypted storage and node client as required arguments and builds, in the bridge instance, one `IdentityRegistry`, one `Arc<NodeNetwork>` and the instance's one `RecordLock`. Its storage argument carries the `EncryptedStorage` bound that ADR-052, the unified construction pattern, states as its acceptance criterion 9, so an instance whose storage is not encrypted cannot exist and no identity is persisted unencrypted. `IdentityRegistry` is a map from identifier to the identity's actor. **The identity actor lives in the bridge instance, not in the Supervisor**, and it runs on `scp-identity` alone, because ADR-071, a running context is its context's authority, keeps the runtime crates out of phone and browser builds, and phones hold identities. No `dispatch_identity_*` method exists. A bridge's identity export calls `check_ready`, then the registry method of the same operation, which reaches the identity's actor; the table below names each operation's registry method and what the `scp-identity` helper it reaches does. **`NodeNetwork::new(storage, client)` is `pub` and takes no URL, no list and no pointer**, because the pointer is the release constant `NODE_LIST_POINTER` (`09-security-model.md` §9.6.4) and every piece of network state lives in the instance store; any call therefore builds the one correct network. `NodeNetwork` carries no fetch and no acceptance method of its own; both belong to the held-list type its `node_list_fetch` returns, and a build whose `NODE_LIST_POINTER` is absent (`09-security-model.md` §9.6.4) builds none, so it holds no list and fetches none. A build whose `NODE_LIST_POINTER` breaks a bootstrap rule of `09-security-model.md` §9.6.3 "The record" builds no network: `NodeNetwork::new` returns `IdentityError::ReleasePointerRefused` (SCP-IDENT-1138). The test constructor `NodeNetwork::with_pointer(storage, client, pointer)` is `#[cfg(any(test, feature = "testing"))]`, and `scripts/check-shipped-feature-graph.sh` keeps the `testing` feature out of every shipped artifact. **`IdentityConfig` carries no store, no record lock and no type parameter**: the bridge instance holds the instance's one `RecordLock`, which serializes this process's read-modify-writes of the device and creation records (`17-persistence-and-storage.md` §17.3), so no caller can hand two identities over one store two locks. The identity's creation record, its `KeptComposition`, its retained log, its verifier baselines, its held node list and its reported fork heads all live in the instance's one store.

**The handle.** `IdentityHandle { identifier: Identifier, registry: RegistryHandle }` names one identity the bridge instance's `IdentityRegistry` holds. It holds no store, no network and no key. Only `IdentityRegistry` constructs it, after `create` or `load` finds the identity in its map, so no caller builds a handle for an identifier the registry does not hold. **Every handle method reaches the identity's actor through `RegistryHandle`, and `RegistryHandle` refuses every call once the bridge instance has begun shutdown, with `IdentityError::InstanceShutDown`**, so a handle never acts on a closed store. An identity-domain failure returns `ContextError::Identity(IdentityError)`, carrying the code unchanged. The SDK `Identity` object of each binding wraps the bridge's handle id, and each bridge export calls `check_ready` before the registry method, so an act on a suspended or shut-down instance returns the bridge's lifecycle error.

**The entry points.** Each operation below runs from the bridge export, through `check_ready`, to the `IdentityRegistry` method the table names, then to the identity's actor mailbox, its handler, and the helper in `scp-identity`, which is generic over `B: IdentityBackend` and which the bridge instance instantiates with `NodeNetwork`. An operation marked "registry" runs in the registry itself, because its subject may have no actor.

| Registry method | Target | What the helper does |
|---|---|---|
| `create(config, signers)` | registry | Runs the method-by-profile check; reads `node_list()`, with one bounded fetch where the network holds none; refuses with `SCP-IDENT-1102` before any key where the publication probe of `09-security-model.md` §9.7.4.2 R10 reaches no entry of `config.own_nodes` ∪ the fallback set for both read and publish; then writes the creation record, generates the keys, composes the inception, writes the `KeptComposition`, publishes the inception and a service record naming `config.own_nodes` (§3.10.5), spawns the actor, and returns `Created` |
| `load(identifier)` | registry | Returns the `IdentityHandle` of an identity the instance store holds, spawning its actor; refuses an identifier the store does not hold with `SCP-IDENT-1127` `IdentityUnknown` |
| `cosign(identifier, pending)` | the actor of the identity whose member this device holds | Checks the chain against the actor's retained log and signs; no network |
| `attach(identifier, pending, signatures)` | actor | Verifies the set, appends, publishes |
| `rotate_active`, `add_host_key`, `rotate_host_key`, `retire_host_key` | actor | Composes, then signs or returns the `PendingEvent`, then publishes |
| `abandon_pending(identifier, pending)` | actor | `abandon_pending`'s body, below |
| `unfinished()`, `abandon_unfinished(item)` | registry | The creation-record walk of `17-persistence-and-storage.md` §17.3 |
| `observe_self(identifier)` | actor, and the cadence task | Calls `observe` with the actor's retained log, then publishes what R10's arms name |
| `recovery_begin(identifier, kind, signers)`, `recovery_resume(handle)` | actor | `begin` runs `observe` first, then the recovery helper in `scp-identity` |
| `recovery_load_pending(identifier)`, `recovery_abort(identifier, composing_device)` | actor | `load_pending_recovery` and `abort_recovery` of `09-security-model.md` §9.7.4.2 R10, whose refusals `SCP-IDENT-1107` and `SCP-IDENT-1110` are unchanged |
| `publish_service_record(identifier, entries)` | actor | Signs under the designated key, checks the signed record under the controller's own retained chain (§3.10.13 **Who signs it**), then calls `publish_service_record` |
| `private_append(identifier, event)`, `private_sync(identifier)` | actor | §3.7, through `publish_private` and `read_private` |
| `resolve(identifier)` | registry | `resolve` |
| `node_list()`, `fallback_set(identifier)`, `read_policy(url)` | registry | Read-only |
| `scpid_verify(challenge, response)` | registry | §3.11.4 against `resolve` (§3.11.8) |

**`observe_self` sits on the identity handle, and the fetch it runs sits on `IdentityBackend` as `observe`**, because the duty compares what an entry served against the controller's own retained log, which the identity's actor holds, and because the fetch needs the network, which only the trait reaches. One pass returns one `SelfObservation`, which carries one `EntryObservation` for every entry of the publication set, how far the SDK reached that entry and, for an entry it read to exhaustion, one `ChainObservation` per chain the entry served, and one `DiscardedOwnEvent` for every event of the controller's own retained log that R3's check order discards.

**How `observe` runs one pass.** It reads every entry of the publication set in ascending canonical-URL order, walks each to exhaustion under R9, and classifies each served chain against the controller's own chain; the digests the controller authored are that chain's events. **The stored retained log is the source of truth**: the pass holds the identity's record lock from reading the stored log to writing it back, runs `validate_entry` over the stored units and the caller's units together, and takes as its own chain the valid chain that holds the stored marker's head, or, where none holds it or none is stored, the valid chain with the highest head sequence, then the lowest head digest. A stale or concurrent pass therefore never shortens the stored log. A chain is `alerted` where its relation is `Diverged` or `Extending(Withheld)`, where the entry served units R3 discarded, a blob at the identity's `scp:did:` routing id that does not decode as a key-event frame of the identity included, because the frame decoder refuses a whole frame for one unit that fails R3's framing or separator step (`09-security-model.md` §9.10.12), where the relation is `Absent` and the entry served units, or where the chain the reading would adopt holds an event the controller's own chain does not hold and the controller did not author, which `09-security-model.md` §9.7.4.2 R10's extending arm requires ("alerts at maximum severity on every event in that prefix that it did not author"). The alert reads that set of digests off the relation reading, so a foreign root-signed event adopted under `Extending(Adopted)` is alerted, and a foreign event at a sequence the retained log holds is alerted whether or not it is valid. Where an entry's chains adopt a chain, the adopted chain becomes the controller's own chain for the entries after it, and a `Contested` adoption adopts nothing. `observe` publishes nothing and fills `republished` with `None` on every chain, because `observe_self` on the identity handle publishes and fills it. A retained log holding no valid inception is `IllegalKeyEvent`, at the stage its inception failed. `observe` persists the adopted log and its marker before it returns, as `17-persistence-and-storage.md` §17.3 "Retained log record" states, and a failed write, or a log past the byte bound that section states, is `PersistFailed`.

```rust
/// One identity the bridge instance's `IdentityRegistry` holds. Every
/// method reaches the identity's actor through `RegistryHandle`, and each
/// returns `ContextError::Identity(IdentityError::InstanceShutDown)` once
/// the bridge instance has begun shutdown.
pub struct IdentityHandle { identifier: Identifier, registry: RegistryHandle }

impl IdentityHandle {
    pub fn identifier(&self) -> &Identifier;

    /// Runs one pass of the self-observation cadence
    /// `09-security-model.md` §9.7.4.2 R10 states, over every entry of the
    /// publication set §3.10.5 names. Asynchronous, because it fetches from
    /// every entry and may publish to some of them.
    pub fn observe_self(&self)
        -> impl Future<Output = Result<SelfObservation, ContextError>> + Send;
}
```

**The write API is one method per consequential act on the identity handle, and every event that needs a root threshold goes through one collection flow**: `create`'s inception, `rotate_active`, `add_host_key`, `rotate_host_key` and `retire_host_key`, and the rollover, recovery and abandonment `Recovery::begin` composes. **Under `SignerPlan::ThisSdk` the composing method signs every group with the members this SDK's custody holds, publishes, and returns `EventOutcome::Published` in one call**, refusing with `IdentityError::SignatureSetIncomplete` where those members fall short of a group's threshold. **Under `SignerPlan::Groups` it returns `EventOutcome::AwaitingSignatures`** carrying the unsigned `PendingEvent`, whose preimage binds the signer index list and signature-algorithm list the plan names for each group the kind carries; a group the kind does not carry is empty, and an inception's one group is `installed_root`. **Each holder of a named member, the composer included, calls `cosign` on its own instance's handle for that identity**, which runs the display confirmation `09-security-model.md` §9.7.4.2 R10's device-boundary paragraph states and returns the `IndexedSignature` of the one member its custody holds, after it refuses a `PendingEvent` whose `chain` ends at a head other than the one this device holds, and refuses with `IdentityError::SignaturePending` an event at a sequence where this device's `PendingSignatureRecord` names a different event (`09-security-model.md` §9.7.4.2 R10). **`abandon_pending` is local**: the device's own user discards that device's own `PendingSignatureRecord` for the `PendingEvent` and, on the composing device, its `KeptComposition`, after which that device's `attach` refuses the composition with `IdentityError::NoPendingSignature`; no other device's state changes, and the call refuses with `IdentityError::NoPendingSignature` where the device holds neither (R10). **On the composing device of an inception, `abandon_pending` destroys the keys that composition minted, each next-set member, the root member `#0` and `#active`, before it writes the device record without the `KeptComposition`** (`17-persistence-and-storage.md` §17.3), because an inception that is never published installs those keys on no chain. Destroying them is safe only while no signature over that event has been released: a released signature can complete the event, publishing it fixes the commitment list, and `09-security-model.md` §9.7.4.1 item 8 then requires every standing next-set key to be retained. **`cosign` and `abandon_pending` each reach the identity's actor through the handle**, and each works after a restart, because the registry's `load` returns a handle for any identity the instance store holds and the device record lives in that store. **`cosign` and `attach` each compute the event digest as SHA-256 of `PendingEvent::preimage` and refuse a `PendingEvent` whose `event_digest` differs with `IdentityError::PendingDigestMismatch`.** **`attach` verifies each signature against its group and index, refuses with `IdentityError::SignatureSetIncomplete` where a group falls short of the plan, publishes the signed event, and returns the cycle's `PublishOutcome`**; for a reveal-authorized event it runs R10's ceremony from the `Signed` write through the removal. The application carries a `PendingEvent` and each `IndexedSignature` between the holders' devices, and the protocol defines no transport for them. `create` composes the inception event, writes its `KeptComposition` into the device record before it returns (`09-security-model.md` §9.7.4.2 R10), and returns the handle beside the flow's outcome, as `Created`. **`create`'s first check is the next-set check, before it reads the signer plan and before it generates any key**, so a `Headless` caller learns the substrate requirement whatever plan it passed. It refuses a `next_set` outside 1 to `MAX_NEXT_SET_SIZE` entries, or a `next_threshold` outside 1 to that count, with `IdentityError::IllegalKeyEvent{stage: Content}`. On a profile other than `Headless` it refuses a member whose method, read from `NextSetCustody::custody_kind()`, its profile does not admit with `IdentityError::NoIndependentSubstrate` or `IdentityError::MethodNotOfferedOnProfile`, under the rule `09-security-model.md` §9.7.4.1 item 4 states, checking the members in list order, and then refuses a `next_threshold` at or below half the member count with `IdentityError::ThresholdAdmitsDisjointQuorums`. On `Headless` it applies the headless floor rule of `09-security-model.md` §9.7.4.1 item 4 to the members' methods, which refuses a `next_threshold` at or below half the member count with `IdentityError::ThresholdAdmitsDisjointQuorums` before it reads any member's method, because that rule runs after the quorum-overlap rule; the floor rule then refuses a member that declares no method, or one the table does not offer on `Headless`, with `IdentityError::MethodNotOfferedOnProfile`, and so does the copyable-method condition of `09-security-model.md` §9.7.4.1 item 4 for a member whose `NextSetCustody::copyable_declaration()` does not match its `custody_kind()` or states a residence under which its method does not conform, and a set with no `Hsm` member, or with non-`Hsm` members at or above `next_threshold`, with `IdentityError::NoIndependentSubstrate`. It refuses a copyable member in a `Custom` slot, a member of any other method in a `Copyable` slot, and a `Copyable` slot whose ceremony's `request()` names a method other than the slot's `custody_kind()`, with `IdentityError::BackupCeremonyMismatch { member }`. It reads each ceremony's `request()` once, in this check, and that one value is the request `seal_backup` receives. **`create` generates the members in list order, and confirms each before it generates the next** (`09-security-model.md` §9.7.4.1 item 5, steps (c) and (d)). For a `Custom` member it generates the key, names it in the creation record, and has that key sign a fresh `CustodyProbe`. For a `Copyable` member it generates the key, names it in the creation record, calls `seal_backup` with the request the next-set check read, hands the artifact to `hand_over`, restores the returned material under `RestorePurpose::Probe` against the commitment of the sealed key's public key, refuses a restored handle equal to the generated one, names the restored handle in the creation record, has that handle sign a fresh `CustodyProbe`, and destroys it once the probe verifies. **Before it composes the inception preimage, `create` reveals every member's generated handle once and requires the point that member committed to**, because one custody may serve more than one member, and a restore that hands a later member's probe an earlier member's handle would let that probe's destroy take a committed key that no check of the later member reveals. A probe that does not verify against the member's public key, and a custody error from `generate`, `seal_backup`, `reveal_public_key`, `sign_probe` or `destroy`, fail `create` with `IdentityError::CustodySigningFailed`. A ceremony error, a `restore` refusal, a restored handle equal to the generated one, and a `Copyable` member whose generated handle that final reveal finds holding another point or no key, fail it with `IdentityError::BackupNotConfirmed { member }`. A `Custom` member that the final reveal finds holding another point or no key fails it with `IdentityError::CustodySigningFailed`, because no ceremony ran against that member's custody, so the loss is the custody's own. Each failure destroys every key `create` minted. **`create` then refuses with `IdentityError::NoFallbackSourceReachable` (`SCP-IDENT-1102`), before it generates any key, where the network holds no accepted node list after one bounded fetch, or where the publication probe of `09-security-model.md` §9.7.4.2 R10 reaches no entry of the publication set for both read and publish.** At inception the identity has no service record, so its publication set is the fallback set, which is empty without a list. `SCP-IDENT-1102` is a refusal before composition: no event is signed and no key is generated or destroyed, so a caller that reads it as "nothing happened, retry" reads it correctly, and a failure after signing reports `SCP-IDENT-1103` or `SCP-IDENT-1107`. **No failure leaves a key no call reaches**: `create` names each key it mints in a creation record (`17-persistence-and-storage.md` §17.3) before it generates the next, and on a failure or a panic destroys every key it minted; a failed cleanup returns `CreateError` with the original error and `CleanupFailure::Incomplete` naming the creation and every key left live. Where the runtime cancels `create`'s task, no cleanup runs, and `CleanupFailure::NotAttempted` names the creation, the inception's `KeptComposition` where the device record was written, and every key minted, each of which may be live. **`unfinished` lists every creation record and every `KeptComposition` the instance store holds**, except a creation record that names an identifier whose device record exists, which it deletes, because that creation finished and its device record owns the keys (`17-persistence-and-storage.md` §17.3, "One record owns a key"). `abandon_unfinished` abandons one listed item. For a creation it first checks every next-set entry of the record: the config's slot at the entry's `member` index must exist, and its `custody_id()` must equal the custody id the entry records. Where a slot does not exist or carries another custody id, it destroys no key, leaves the record as it was, and returns `IdentityError::NextSetConfigMismatch { member }` for the first such member. It then destroys every key the record names, each next-set member through its slot, counting a handle that slot's custody no longer holds as destroyed, and deletes the record; a key whose destroy fails stays named in the record and the call returns `IdentityError::CustodySigningFailed`. Handed a creation whose record names an identifier whose device record exists, it deletes the record, destroys no key, and returns `IdentityError::NoUnfinishedCreation`. For a composition it runs `abandon_pending`'s body. **Before `abandon_pending`'s body destroys any key of an inception, it checks every next-set entry of the device record**: the config's slot at the entry's `member` index must exist, its `custody_id()` must equal the custody id the entry records, and where the slot reveals a key under the entry's handle, that key's pre-rotation commitment must equal the entry's commitment. Where a slot does not exist, carries another custody id, or reveals another commitment, the body destroys no key, leaves the record as it was, and returns `IdentityError::NextSetConfigMismatch { member }` for the first such member; where `reveal_public_key` fails with a custody error other than `HandleNotFound`, it destroys no key, leaves the record, and returns `IdentityError::CustodySigningFailed`. A handle that the slot's custody no longer holds counts as destroyed, because that custody issued it and never reissues a destroyed key's handle (`09-security-model.md` §9.7.4.1, "Handles and the custody id"); the custody-id check exists because another custody's answer that it holds no key under a handle proves nothing, so a reordered config would get that answer for a live key. The body then destroys each next-set member through its slot, and where a member's destroy fails it rewrites the device record keeping only the entries of the members left live (`17-persistence-and-storage.md` §17.3). **`abandon_pending` on an inception destroys keys only where the record holds no `PendingSignatureRecord`, the inception's own included, and no other `KeptComposition`**; otherwise it removes only the abandoned event's entries and destroys no key, because a `PendingSignatureRecord` records a signature this device released, and a released signature forbids destroying a standing next-set key (`09-security-model.md` §9.7.4.1 item 8). `rotate_active` composes a `KeyState` that installs a fresh `#active` key, and its `RotationReason` decides the replaced key's condition: `Routine` drops it as `Superseded`, and `Compromised` drops it as `Compromised{from: N}`, where N is the rotating event's own sequence. **Three methods list and drop host keys** (`09-security-model.md` §9.7.4, "Host keys"; `05-contexts.md` §5.16.5, "Host key"). `create` lists no host key, and a controller installs a host key only through `add_host_key` or `rotate_host_key`, the two methods that check its fingerprint; `Recovery::begin` keeps only host keys the key state already lists (`09-security-model.md` §9.7.4.2 R10) and installs none. Each composes one `KeyState`, which the standing root signs at its threshold under the collection flow above, as it signs `rotate_active`'s (`09-security-model.md` §9.7.4.2 R3). Each keeps every other entry of the key state unchanged, its `host_wrap_key_id` included, and keeps the root threshold, the service-key designation, the delegator and the standing commitment. Each takes the public keys only: a host computer's custody generates the private halves, and the controller's device composes the event, so the host computer need hold no root member. Nothing in the event authenticates where those public keys came from, so `add_host_key` and `rotate_host_key` each take, as a required argument, the `HostKeyFingerprint` that the caller obtained from the generating host computer (`05-contexts.md` §5.16.5, "Host key"). That argument asserts that the caller read the value from the host computer over a channel it trusts; a caller that derives it from the pair it received has verified nothing. A fingerprint that reached the caller over the same route as the `NewHostKey` bytes authenticates nothing against a party that controls that route. Each of the two methods computes `host_key_fingerprint` of the pair it is asked to list, for the listing identity, and on a mismatch signs nothing and refuses with `IdentityError::HostKeyFingerprintMismatch` (`SCP-IDENT-1130`) before any sign call. Where a signing device runs the display confirmation of `09-security-model.md` §9.7.4.2 R10, that confirmation also shows the `host_key_fingerprint` of every `Host` entry the event installs, and a declined confirmation signs nothing and returns `IdentityError::UserVerificationDeclined`. `add_host_key` installs `NewHostKey.host_key` `Current` in the `Host` role, with the `wrapping_key_id` (`09-security-model.md` §9.5) of `NewHostKey.host_wrap_key` as its `host_wrap_key_id` and `NewHostKey.custody_type` as its custody type, and drops no key. `rotate_host_key` installs the successor the same way and drops `HostKeyRotation.replaced`; because the key the event installs takes the replaced key's role, `Routine` drops the replaced key as `Superseded` and `Compromised` drops it as `Compromised{from: N}`, N being the event's own sequence (`09-security-model.md` §9.7.4.2 R8). `retire_host_key` drops `HostKeyRetirement.key` and installs no key; `Routine` drops it as `Retired` and `Compromised` drops it as `Compromised{from: N}`, N being the event's own sequence. No method changes a kept host key's `host_wrap_key_id`, so a new host wrapping key takes a new host key, which `rotate_host_key` installs (`09-security-model.md` §9.7.4.2 R3). `rotate_host_key` and `retire_host_key` refuse with `IdentityError::HostKeyNotCurrent` (`SCP-IDENT-1128`), before they read any key from custody and before any sign call, where the key they name is not listed `Current` in the `Host` role at the head the composing device holds. All three refuse with `IdentityError::IllegalKeyEvent { stage }` before any sign call where the composed candidate fails `09-security-model.md` §9.7.4.2 R3's check order, for example on a key that fails the key validation of `09-security-model.md` §9.5; a `Host` entry the event installs whose key an earlier event on the chain listed, in any role; a `host_wrap_key` that fails the key validation of `09-security-model.md` §9.5; a `Host` entry the event installs whose `host_wrap_key_id` an earlier event on the chain listed or another entry in the snapshot carries; a host key whose commitment equals a commitment fixed on the chain; or an event over `MAX_EVENT_BYTES`. A running context reads these events in each operator's own key-event log: `05-contexts.md` §5.16.2 item 9 replaces its storage key on a rotation, retirement or compromise mark of a host key that the operator's current host assignment names, and §5.16.2 "Start" stops a running context whose host key stops being `Current` in a host role. Every composing method refuses a threshold that breaks `09-security-model.md` §9.7.4.1's quorum-overlap rule. `Recovery::begin` (R10) composes the reveal-authorized events, and a compromised root member leaves the root set under a `RootRecovery`, because a `KeyState` drops no root member (R3).

```rust
impl IdentityRegistry {
    /// Composes the inception event under the collection flow above, and
    /// writes its `KeptComposition` into this device's record
    /// (`17-persistence-and-storage.md` §17.3) before it returns
    /// (`09-security-model.md` §9.7.4.2 R10).
    pub fn create(&self, config: IdentityConfig, signers: SignerPlan)
        -> impl Future<Output = Result<Created, CreateError>> + Send;

    /// The handle of an identity the instance store holds.
    pub fn load(&self, identifier: &Identifier)
        -> impl Future<Output = Result<IdentityHandle, ContextError>> + Send;

    /// Lists every creation record and every `KeptComposition` the instance
    /// store holds (`17-persistence-and-storage.md` §17.3).
    pub fn unfinished(&self)
        -> impl Future<Output = Result<Vec<Unfinished>, ContextError>> + Send;

    /// Abandons one listed item: a creation's keys are destroyed and its
    /// record deleted; a composition is abandoned as `abandon_pending` does.
    pub fn abandon_unfinished(&self, item: &Unfinished)
        -> impl Future<Output = Result<(), ContextError>> + Send;
}

impl IdentityHandle {
    /// Composes a `KeyState` under the collection flow above.
    pub fn rotate_active(&self, reason: RotationReason, signers: SignerPlan)
        -> impl Future<Output = Result<EventOutcome, ContextError>> + Send;

    /// Composes a `KeyState` that installs `key.host_key` `Current` in the
    /// `Host` role with `key.host_wrap_key`, under the collection flow above,
    /// after `fingerprint` equals the pair's `host_key_fingerprint` for this
    /// identity.
    pub fn add_host_key(&self, key: NewHostKey, fingerprint: HostKeyFingerprint, signers: SignerPlan)
        -> impl Future<Output = Result<EventOutcome, ContextError>> + Send;

    /// Composes a `KeyState` that installs `rotation.successor` in the `Host`
    /// role and drops `rotation.replaced` under `rotation.reason`, after
    /// `fingerprint` equals the successor's `host_key_fingerprint` for this
    /// identity.
    pub fn rotate_host_key(
        &self,
        rotation: HostKeyRotation,
        fingerprint: HostKeyFingerprint,
        signers: SignerPlan,
    ) -> impl Future<Output = Result<EventOutcome, ContextError>> + Send;

    /// Composes a `KeyState` that drops `retirement.key` under
    /// `retirement.reason` and installs no key.
    pub fn retire_host_key(&self, retirement: HostKeyRetirement, signers: SignerPlan)
        -> impl Future<Output = Result<EventOutcome, ContextError>> + Send;

    /// Called by any holder of a named member, on its own instance's handle
    /// for the identity. The instance store holds the device's
    /// `PendingSignatureRecord`.
    pub fn cosign(&self, pending: &PendingEvent)
        -> impl Future<Output = Result<IndexedSignature, ContextError>> + Send;

    pub fn attach(&self, pending: PendingEvent, signatures: Vec<IndexedSignature>)
        -> impl Future<Output = Result<PublishOutcome, ContextError>> + Send;

    /// Called on a device whose own user abandons a `PendingEvent`: clears
    /// this device's `PendingSignatureRecord` naming `pending.event_digest`
    /// and, on the composing device, discards the composition, so this device
    /// neither attaches nor publishes it; no other device's state changes
    /// (`09-security-model.md` §9.7.4.2 R10). For an inception composition
    /// it first destroys the keys that composition minted.
    pub fn abandon_pending(&self, pending: &PendingEvent)
        -> impl Future<Output = Result<(), ContextError>> + Send;
}

/// What the registry's `create` takes. Every field is required, and none
/// has a default (`.docs/standards/construction.md`). The identity's store
/// is the instance's, so the config names none.
#[derive(Clone)]
pub struct IdentityConfig {
    /// Holds the root members and `#active`.
    pub custody: KeyCustodySlot,
    /// One custody per next-set member, in the order of the inception's
    /// commitment list, each apart from `custody` (`09-security-model.md`
    /// §9.7.4.1 item 3). It holds between 1 and `MAX_NEXT_SET_SIZE` entries,
    /// and two entries may hold one custody.
    pub next_set: Vec<NextSetCustodySlot>,
    /// The next threshold n over `next_set` (`09-security-model.md` §9.7.4.2
    /// definitions).
    pub next_threshold: u32,
    /// The nodes this identity names as its own, published at creation in
    /// its first service record's `SCPNode` entries (§3.10.5); empty for an
    /// identity that names none, which `create` then refuses without an
    /// accepted node list.
    pub own_nodes: Vec<NodeUrl>,
    /// The `CustodyProfile` `09-security-model.md` §9.7.4.1 states, against
    /// which `create` checks each next-set member's method and, on
    /// `Headless`, the floor rule of §9.7.4.1 item 4.
    pub profile: CustodyProfile,
}

/// The custody of one next-set member (`.docs/standards/construction.md`).
pub enum NextSetCustodySlot {
    /// A custody whose key signs where it resides.
    Custom(ErasedNextSetCustody),
    /// A custody of one of the three copyable methods
    /// (`09-security-model.md` §9.7.4.1 item 4), with the ceremony that hands
    /// its artifact to the host.
    Copyable { custody: ErasedNextSetCustody, ceremony: ErasedBackupCeremony },
}

/// The host's part of steps (c) and (d) of `09-security-model.md` §9.7.4.1
/// item 5 for a copyable next-set member.
pub trait BackupCeremony: Send + Sync {
    /// The request `create` passes to `NextSetCustody::seal_backup`.
    fn request(&self) -> BackupRequest;
    /// Takes the sealed artifact, keeps it where the custody's declared
    /// condition places it, and returns the material re-entered or re-scanned
    /// from that place.
    fn hand_over(&self, artifact: BackupArtifact)
        -> impl Future<Output = Result<RestoreMaterial, BackupCeremonyError>> + Send;
}

/// Why a host's ceremony returned no material.
pub enum BackupCeremonyError {
    /// The host's user declined.
    Declined,
    /// The host could not keep or re-read the artifact. The message carries
    /// no artifact byte.
    Failed(String),
}

/// What `create` returns once the device record holds the composition.
pub struct Created {
    pub identity: IdentityHandle,
    pub outcome: EventOutcome,
}

/// Why `create` failed: the error of the failing step, which is
/// `ContextError::Identity` carrying the `IdentityError`, and the
/// cleanup that did not complete, if any.
pub struct CreateError { pub error: ContextError, pub cleanup: Option<Box<CleanupFailure>> }

/// A cleanup that did not complete; what it names stays listed by
/// `unfinished`.
pub enum CleanupFailure {
    /// The cleanup ran and left keys live or the creation record in place.
    Incomplete { creation: CreationId, undestroyed: Vec<UndestroyedKey> },
    /// The runtime cancelled the task, so no cleanup ran: every key in
    /// `minted` may be live, named by the creation record or, where
    /// `composition` is `Some`, by the device record.
    NotAttempted { creation: CreationId, composition: Option<KeptComposition>, minted: Vec<UndestroyedKey> },
}

/// One key a cleanup failed to destroy.
pub enum UndestroyedKey { NextSetMember { member: u8, handle: NextSetKeyHandle }, Key(KeyHandle) }

/// The 16 random bytes naming one creation record.
pub struct CreationId(pub [u8; 16]);

/// One item `unfinished` lists.
pub enum Unfinished { Creation(CreationId), Composition(KeptComposition) }

/// A node's identifier, `SHA-256("SCP-NODE-URL-ID-V1:" ‖ canonical URL)`
/// (`09-security-model.md` §9.7.4.2 definitions). `NodeId::of(&NodeUrl)`
/// is its one constructor.
pub struct NodeId([u8; 32]);

/// A node's canonical URL under `09-security-model.md` §9.18.2's canonical
/// URL rule, whose path ends in `/scp/v1`.
pub struct NodeUrl(String);

/// The node list a party last accepted (`09-security-model.md` §9.6.3):
/// its sequence and its URLs in ascending byte order. Only that section's
/// acceptance procedure constructs it, so its fields are private.
pub struct AcceptedNodeList { /* the accepted record and the genesis it was accepted under */ }
impl AcceptedNodeList {
    pub fn sequence(&self) -> u64;
    pub fn urls(&self) -> &[NodeUrl];
    pub fn node_list_digest(&self) -> [u8; 32];
}

/// A lock clones share.
pub struct RecordLock(Arc<tokio::sync::Mutex<()>>);

/// The members that sign one group, each by root-set or next-set index and
/// by the algorithm of its key (`09-security-model.md` §9.7.4.2 definitions).
pub struct GroupSigners { pub members: Vec<(u8, KeyAlgorithm)> }

/// Who signs an event that needs a root threshold. `ThisSdk` signs every
/// group with this SDK's own members; `Groups` names each group's signer
/// index list and signature-algorithm list for the preimage to bind.
pub enum SignerPlan {
    ThisSdk,
    Groups { reveal: GroupSigners, installed_root: GroupSigners, standing_root: GroupSigners },
}

/// What a composing method returns under the collection flow.
pub enum EventOutcome {
    Published(PublishOutcome),
    AwaitingSignatures(PendingEvent),
}

pub enum SignatureGroup { Reveal, InstalledRoot, StandingRoot }

/// A composed event awaiting its signatures.
pub struct PendingEvent {
    pub identifier: Identifier,
    pub preimage: Vec<u8>,
    pub event_digest: [u8; 32],
    /// The encoded event units from the inception through the predecessor,
    /// which each signing device checks the event against at the head it
    /// holds (`09-security-model.md` §9.7.4.2 R10).
    pub chain: Vec<Vec<u8>>,
}

/// One member's indexed signature over a pending event, of the fixed length
/// its algorithm gives.
pub struct IndexedSignature { pub group: SignatureGroup, pub index: u8, pub signature: Vec<u8> }

/// Why `rotate_active` replaces the `#active` key, which decides the replaced
/// key's condition.
pub enum RotationReason { Routine, Compromised }

/// One host key and its host wrapping key, as a host computer's custody
/// generated them (`05-contexts.md` §5.16.5). Every field is required.
pub struct NewHostKey {
    /// The 2,689-byte composite signing key (`09-security-model.md` §9.5).
    pub host_key: [u8; 2689],
    /// The 1,665-byte MLKEM1024-P384 public key in the same custody.
    pub host_wrap_key: [u8; 1665],
    /// The substrate the host computer declares holds both private halves.
    pub custody_type: CustodyType,
}

/// A host key's `host_key_fingerprint` (`05-contexts.md` §5.16.5, "Host key"):
/// the first 20 bytes of SHA-256("SCP-HOST-KEY-FINGERPRINT-V1:" ‖ operator ‖
/// host_key_id ‖ host_wrap_key_id), as the generating host computer displayed it.
/// The caller reads it from that host computer over a channel it trusts.
pub struct HostKeyFingerprint(pub [u8; 20]);

/// What `rotate_host_key` takes. Every field is required.
pub struct HostKeyRotation {
    /// The host key to drop, `Current` in the `Host` role at the held head.
    pub replaced: KeyId,
    /// The host key to install in its place.
    pub successor: NewHostKey,
    /// `Routine` drops `replaced` as `Superseded`; `Compromised` drops it as
    /// `Compromised{from: N}`, N being the event's own sequence.
    pub reason: RotationReason,
}

/// What `retire_host_key` takes. Every field is required.
pub struct HostKeyRetirement {
    /// The host key to drop, `Current` in the `Host` role at the held head.
    pub key: KeyId,
    /// `Routine` drops `key` as `Retired`; `Compromised` drops it as
    /// `Compromised{from: N}`, N being the event's own sequence.
    pub reason: RotationReason,
}
```

The one unit a section outside this one reproduces, delimited here so it reproduces bytes rather than a paraphrase:

- <!-- scp:fragment id="identity-backend-methods" -->`IdentityBackend` is sealed and carries ten methods and no others, each naming the backend as its receiver: `resolve`, `publish`, `read_service_record`, `publish_service_record`, `read_policy`, `node_list`, `observe`, `publish_private`, `read_private` and `publish_key_packages`.<!-- scp:end id="identity-backend-methods" -->


```rust
mod sealed { pub trait Sealed {} }

/// Key-state resolution and publication across the SCP node network
/// (§3.10.4, §3.10.5). `NodeNetwork` is the one implementor.
pub trait IdentityBackend: sealed::Sealed + Send + Sync {
    /// `identifier` is the inception-derived identifier as its 32 raw digest
    /// bytes (`09-security-model.md` §9.7.4.2 R13), never its text form,
    /// because every derivation this trait performs consumes the digest.
    fn resolve(&self, identifier: &Identifier)
        -> impl Future<Output = Result<ResolutionOutcome, IdentityError>> + Send;

    /// Publishes the identity's key-event chain at its routing id (§3.10.5).
    /// **The cycle addresses every entry of the publication set** — the union
    /// of the `SCPNode` entries the identity's own accepted service record
    /// names and the fallback set (§3.10.5) — so an identity's own nodes
    /// receive the chain they must hold for §3.10.1's first query set to
    /// answer.
    /// `chain` is the encoded events from the inception event to the head, and
    /// the backend segments them per entry against that entry's declared
    /// `max_blob_size` (`18-addressability-and-deployment.md` §18.3.3): the
    /// value is each node's own, so a caller that pre-cut one frame slice for
    /// the whole set would lose every entry declaring a smaller frame. Where
    /// an entry's declared ceiling admits no segment of the chain the publisher
    /// sends nothing to that entry and records
    /// `EntryResult::NotSent { reason: SegmentTooLarge }` for it (§3.10.5).
    fn publish(&self, identifier: &Identifier, chain: &[Vec<u8>])
        -> impl Future<Output = Result<PublishOutcome, IdentityError>> + Send;

    /// Reads the identity's service record at `SHA-256("scp:svc:" ‖ identifier)`
    /// under the settlement rules of §3.10.13.
    fn read_service_record(&self, identifier: &Identifier)
        -> impl Future<Output = Result<ServiceRecordVerdict, IdentityError>> + Send;

    /// Publishes the identity's service record, signed under its designated
    /// key and checked under the writer's own retained chain (§3.10.13 **Who
    /// signs it**), to the same publication set `publish` addresses. Each
    /// entry receives `record.frame()`, the signed frame a node stores. The
    /// controller retains the record for the self-observation cadence under
    /// the identity's record lock, and only where its sequence exceeds the
    /// retained record's: a lower sequence, or the retained sequence with
    /// other bytes, which readers would refuse as an equivocation, is
    /// `ServiceRecordNotNewer` and nothing is published.
    fn publish_service_record(&self, identifier: &Identifier, record: &SignedServiceRecord)
        -> impl Future<Output = Result<PublishOutcome, IdentityError>> + Send;

    /// Reads one node's declared write policy from the `node_config` object
    /// that node publishes at `.well-known/scp`
    /// (`18-addressability-and-deployment.md` §18.3.3). `publish` calls this
    /// for each entry it addresses, because it segments the chain against that
    /// entry's declared `max_blob_size` (§3.10.5). **`url` names any node the
    /// caller can address**, and the fallback set is one source of such URLs
    /// and not the bound on them. **Returns `None` where that node declares
    /// no write policy** — it serves no `.well-known/scp`, serves one carrying
    /// no `node_config` member, or serves an object the caller cannot decode —
    /// and the publisher then applies the defaults
    /// `18-addressability-and-deployment.md` §18.3.3 states for each absent
    /// term. **No variant of `IdentityError` names that condition and none is
    /// added for it**, because a node declaring no policy is the case §18.3.3
    /// admits by marking `node_config` optional. A node that answers the
    /// request with a status other than success, with a body past the read
    /// bound, or with a response that is not HTTP serves no
    /// `.well-known/scp`, so it too returns `None`. **Returns
    /// `IdentityError::NodeUnreachable` where the node answers nothing**: the
    /// dial fails or passes its deadline, or the link closes before the
    /// answer, because a publisher that segments against defaults it did not read
    /// from a node it never reached sends frames the node may refuse.
    fn read_policy(&self, url: &NodeUrl)
        -> impl Future<Output = Result<Option<DeclaredWritePolicy>, IdentityError>> + Send;

    /// The node list this network last accepted under
    /// `09-security-model.md` §9.6.3, or `None` where it holds none.
    fn node_list(&self) -> Option<AcceptedNodeList>;

    /// Fetches every entry of the identity's publication set and compares
    /// what each served against `retained`, the controller's own retained
    /// log, under `09-security-model.md` §9.7.4.2 R10. Publishes nothing:
    /// the caller publishes what R10's arms name.
    fn observe(&self, identifier: &Identifier, retained: &[Vec<u8>])
        -> impl Future<Output = Result<SelfObservation, IdentityError>> + Send;

    /// Appends one encrypted private-state blob at `routing_id` on the node
    /// `node` names, presenting `proof` (§3.7). `node` is the target's
    /// identifier, which derives from the URL the target's
    /// `IdentityPrivateState` entry carries (§3.7, "Derivation id").
    fn publish_private(&self, routing_id: &RoutingId, node: &NodeId, blob: &[u8], proof: WriteProof)
        -> impl Future<Output = Result<EntryResult, IdentityError>> + Send;

    /// Reads the private-state blobs at `routing_id` on the node `node`
    /// names, after the blob index `after` (§3.7).
    fn read_private(&self, routing_id: &RoutingId, node: &NodeId, after: u64)
        -> impl Future<Output = Result<Vec<Vec<u8>>, IdentityError>> + Send;

    /// Publishes the identity's KeyPackages as public records
    /// (`09-security-model.md` §9.7.4).
    fn publish_key_packages(&self, identifier: &Identifier, key_packages: &[Vec<u8>])
        -> impl Future<Output = Result<PublishOutcome, IdentityError>> + Send;
}

/// The fallback set of `09-security-model.md` §9.7.4.2's definitions: the
/// entries of `list` that `record` does not name, or every entry where that
/// set is empty or `record` is `None`. Pure.
pub fn fallback_set(list: &AcceptedNodeList, record: Option<&VerifiedServiceRecord>) -> Vec<NodeUrl>;

/// The first write to a private-state routing id carries `FirstWrite`, which
/// stores `SHA-256(write_key)` at the node; every later append and every
/// delete carries `Key` (§3.7).
pub enum WriteProof { FirstWrite { write_key_hash: [u8; 32] }, Key { write_key: [u8; 32] } }

/// The error half of this trait's ten methods, of the registry and handle
/// methods and of the recovery entry points `09-security-model.md`
/// §9.7.4.2 R10 declares. The type carries thirty-two
/// variants and no others, and `SCP-IDENT-1105` is reserved and names none. A refusal the protocol mandates carries one of these
/// variants, so four bindings mint one code rather than four and a caller tells
/// a custody choice from a network condition. **The identity half's one refusal reaches a caller through
/// `EntryResult::Refused` alone**, because a refusal is what one entry answered
/// and a publish cycle returns one `PublishOutcome` naming every entry of the
/// publication set exactly once: an error variant carrying one ceiling for a
/// cycle that read three ceilings discards two of them, and a caller holding
/// that error reads no per-entry list, which is the list §3.10.6's three MUSTs
/// read.
///
/// The codes take `SCP-IDENT-1100` through `SCP-IDENT-1199`, the first free
/// hundred-block of the `SCP-IDENT-` range `.docs/standards/sdk-common.md`
/// reserves: `SCP-IDENT-1000` through `SCP-IDENT-1063` are allocated against
/// the superseded identity model, and a redesign variant reusing one of those
/// numbers would fire a caller's handler for a condition it never named.
pub enum IdentityError {
    /// SCP-IDENT-1100. No substrate satisfies the independent-residence
    /// requirement of `09-security-model.md` §9.7.4.1 item 3a, so identity
    /// creation and every later reveal fail closed.
    NoIndependentSubstrate,
    /// SCP-IDENT-1101. The SDK holds a threshold of the standing root, so it
    /// refuses to sign `standing_root: Lost` (§9.7.4.2 R3).
    RootThresholdHeld,
    /// SCP-IDENT-1102. No publication-set entry answered both the read probe
    /// and the publish probe of §9.7.4.2 R10 at an inception, or the SDK holds
    /// no accepted node list or no such entry answered at a reveal-authorized
    /// event, so it refuses to compose that event and generates no key.
    NoFallbackSourceReachable,
    /// SCP-IDENT-1103. The SDK can observe, in a member of the store set, an
    /// unpublished reveal-authorized event or a pending `RecoveryHandle` for
    /// this identity; or its adopted log already reveals the commitment the
    /// event would reveal; or its handle vanished or changed digest before it
    /// signed or published; or, as a cosigner, it recorded a commitment the
    /// event reveals (`09-security-model.md` §9.7.4.2 R10).
    RevealAlreadyPending,
    /// SCP-IDENT-1104. The verifier could not persist a contested verdict, its
    /// retained suffixes, or the accepted-head baseline (§9.7.4.2 R14), or a
    /// device could not read or write its device record
    /// (`17-persistence-and-storage.md` §17.3).
    PersistFailed,
    /// SCP-IDENT-1106. A string reached an admission gate that is not the
    /// canonical form of an inception-derived identifier (§3.1).
    NonCanonicalIdentifier,
    /// SCP-IDENT-1107. `abort_recovery` found the signed event in the device's
    /// own store, so it refused to clear the handle; `resume_recovery`
    /// completes the ceremony (`09-security-model.md` §9.7.4.2 R10).
    SignedRevealUnpublished,
    /// SCP-IDENT-1108. The SDK did not reach every member of a non-empty store
    /// set, whether it reached some members or none, so it refused to compose
    /// a reveal-authorized event (`09-security-model.md` §9.7.4.2 R10). The
    /// condition is routine
    /// on a laptop whose pre-rotation authenticator is absent from its port,
    /// so a caller routes on this code rather than on
    /// `NoFallbackSourceReachable`, which names a publication set none of
    /// whose entries answered the probe.
    StorePartiallyUnreadable,
    /// SCP-IDENT-1109. A passkey gesture was cancelled or failed while the SDK
    /// opened a seed envelope to sign a key event, or the human declined R10's display confirmation
    /// (`09-security-model.md` §9.7.4.2 R10).
    UserVerificationDeclined,
    /// SCP-IDENT-1110. `resume_recovery` found a handle past `Composed` and no
    /// signed event in any store it reaches (`09-security-model.md` §9.7.4.2 R10).
    RecoveryPreimageMissing,
    /// SCP-IDENT-1111. The custody backend returned an error while the SDK
    /// generated, sealed, revealed, signed with or destroyed a key-event key,
    /// or a next-set custody's probe signature did not verify (`09-security-model.md`
    /// §9.7.4.1 item 5, §9.7.4.2 R10).
    CustodySigningFailed,
    /// SCP-IDENT-1112. `IdentityHandle::attach` received signatures that fall short
    /// of a group the event's `SignerPlan` names (§3.10.10).
    SignatureSetIncomplete,
    /// SCP-IDENT-1113. The adopted log does not hold the event the store
    /// set's last-reveal marker names, and no entry of the publication set
    /// served it (`09-security-model.md` §9.7.4.2 R10).
    LastRevealUnadopted { sequence: u64, event_digest: [u8; 32] },
    /// SCP-IDENT-1114. A `PendingEvent`'s `event_digest` differs from the
    /// SHA-256 of its `preimage` (§3.10.10).
    PendingDigestMismatch,
    /// SCP-IDENT-1115. A root set or next set of more than one member carries
    /// a threshold at or below half its size (`09-security-model.md` §9.7.4.1).
    ThresholdAdmitsDisjointQuorums,
    /// SCP-IDENT-1116. An SDK entry point that creates an identity received no
    /// custody argument. The Python and TypeScript SDKs raise it before any
    /// bridge call; the Swift and Kotlin SDKs require the argument at compile
    /// time.
    CustodyRequired,
    /// SCP-IDENT-1117. The candidate key event fails R3's check order, or R2
    /// for an inception, at `stage`, so no device signs it; or the recovery
    /// ceremony's confirm check found the signed event's copy failing with a
    /// failure that is not an illegality failure (R3), so the ceremony
    /// destroyed nothing (`09-security-model.md` §9.7.4.2 R10).
    IllegalKeyEvent { stage: CheckStep },
    /// SCP-IDENT-1118. The chain a signing device was handed ends at
    /// `handed_head`, and the head that device holds is `held_head`, so a
    /// signature would fork the identity's own chain
    /// (`09-security-model.md` §9.7.4.2 R10).
    SigningBaseStale { handed_head: [u8; 32], held_head: [u8; 32] },
    /// SCP-IDENT-1119. The device holds a `PendingSignatureRecord` naming
    /// `event_digest` at `sequence`, and the candidate is a different event at
    /// that sequence, so a signature would fork the identity's own chain until
    /// the record clears (`09-security-model.md` §9.7.4.2 R10).
    SignaturePending { sequence: u64, event_digest: [u8; 32] },
    /// SCP-IDENT-1120. `abandon_pending` named an event for which this
    /// device holds neither a `PendingSignatureRecord` nor a `KeptComposition`,
    /// so nothing cleared, or `attach` was handed an event that is not
    /// reveal-authorized and whose `KeptComposition` this device does not hold, so
    /// nothing was published (`09-security-model.md` §9.7.4.2 R10).
    NoPendingSignature { event_digest: [u8; 32] },
    /// SCP-IDENT-1121. The method of the next-set custody `create` was
    /// handed is not admitted on the config's `CustodyProfile`, while
    /// another method is admitted on that profile, shipped or
    /// caller-supplied, so `create` generated no key
    /// (`09-security-model.md` §9.7.4.1 item 4, "Method by profile"). On
    /// `Headless` the floor rule of §9.7.4.1 item 4, "The headless floor in
    /// a set", decides the code. The caller changes its next-set custody to
    /// a method the profile admits. Where no method is admitted on the
    /// profile, `create` returns `NoIndependentSubstrate` instead.
    MethodNotOfferedOnProfile,
    /// SCP-IDENT-1122. `abandon_unfinished` named a creation for which the
    /// store holds no creation record, or holds one that names an identifier
    /// whose device record exists, which it deleted
    /// (`17-persistence-and-storage.md` §17.3), so nothing was destroyed.
    NoUnfinishedCreation,
    /// SCP-IDENT-1127. The registry's `load` named an identifier the
    /// instance store holds no identity for (§3.10.10).
    IdentityUnknown,
    /// SCP-IDENT-1128. `rotate_host_key` or `retire_host_key` named a key,
    /// or `Recovery::begin` was handed a kept host key, that the key state at
    /// this device's held head does not list `Current` in the `Host` role, so
    /// nothing was composed or signed (§3.10.10, `09-security-model.md`
    /// §9.7.4.2 R10).
    HostKeyNotCurrent { key: KeyId },
    /// SCP-IDENT-1129. `Recovery::begin` was handed a kept host key for
    /// which the composing device holds no `OwnHostKeyRecord` naming that key
    /// and its installing event's digest, so nothing was composed or signed
    /// (`09-security-model.md` §9.7.4.2 R10, §9.12 step 1).
    HostKeyForeign { key: KeyId },
    /// SCP-IDENT-1130. `add_host_key` or `rotate_host_key` was handed a
    /// fingerprint that differs from the `host_key_fingerprint` of the pair it
    /// was asked to list, for this identity, so nothing was composed or
    /// signed (§3.10.10, `05-contexts.md` §5.16.5).
    HostKeyFingerprintMismatch { key: KeyId },
    /// SCP-IDENT-1131. The bridge instance has begun shutdown, so
    /// `RegistryHandle` refused the call and no identity's actor ran it
    /// (§3.10.10, "The handle").
    InstanceShutDown,
    /// SCP-IDENT-1132. The device was asked to sign a log-anchored artifact
    /// while its `HeldHeadMarker` names no head, or while its signing key is
    /// not the key that the latest state-carrying event at or before the
    /// marked head lists `Current` in the artifact's role, so nothing was
    /// signed (`09-security-model.md` §9.7.4.2 R10). SCP-IDENT-1123 through
    /// SCP-IDENT-1126 are assigned to no variant and are never reused.
    NoAdoptedHead,
    /// SCP-IDENT-1133. A copyable next-set member sits in a `Custom` slot,
    /// a member of another method sits in a `Copyable` slot, or a `Copyable`
    /// slot's ceremony requests a method other than its custody's kind, so
    /// `create` generated no key (§3.10.10).
    BackupCeremonyMismatch { member: u8 },
    /// SCP-IDENT-1134. A copyable member's ceremony returned no material,
    /// `restore` refused what it returned or returned the generated handle,
    /// or the member's generated handle no longer revealed its committed
    /// point before the preimage was composed, so `create` destroyed every
    /// key it minted
    /// (`09-security-model.md` §9.7.4.1 item 5, step (d)).
    BackupNotConfirmed { member: u8 },
    /// SCP-IDENT-1135. An abandonment found that the config has no slot at
    /// `member`, that the slot's custody id differs from the one the device
    /// record or the creation record names for that entry, or that the slot
    /// reveals a key whose commitment differs from the one the device record
    /// names, so it destroyed no key and left the record as it was
    /// (`17-persistence-and-storage.md` §17.3). A custody that kept no store
    /// and was constructed again after `create` carries a new custody id, so
    /// it gives this code for every member it held.
    NextSetConfigMismatch { member: u8 },
    /// SCP-IDENT-1136. The node a read named answered nothing: the dial
    /// failed or passed its deadline, or the link closed before the answer
    /// (`read_policy`). A node that answers and declares no write policy is
    /// `Ok(None)`, not this error, so a caller tells a node it could not
    /// reach from a node that left every term to §18.3.3's defaults.
    NodeUnreachable,
    /// SCP-IDENT-1137. A root member's seed is not sealed under two tested
    /// unlock methods, the second independent of the first
    /// (`09-security-model.md` §9.7.4.1, "A root member's unlock methods"),
    /// so `create` or `Recovery::begin` signed nothing.
    SecondUnlockRequired,
    /// SCP-IDENT-1138. The build's `NODE_LIST_POINTER` breaks a bootstrap
    /// rule of `09-security-model.md` §9.6.3 "The record", or its
    /// `min_list_sequence` is 0, so `NodeNetwork::new` builds no network
    /// and the SDK does not start (`09-security-model.md` §9.6.4).
    ReleasePointerRefused,
    /// SCP-IDENT-1139. `publish_service_record` was handed a record whose
    /// sequence `offered` is below the retained record's `held`, or equals it
    /// with other bytes, so the SDK retained and published nothing (§3.10.10).
    ServiceRecordNotNewer { held: u64, offered: u64 },
}

/// The step of `09-security-model.md` §9.7.4.2 R3's check order at which an
/// event failed. Step 6 computes the digest and cannot fail, so it has no
/// variant. `InceptionBinding` is step 3's first half; a failure at step 3's
/// second half is the verdict `Invalid` and is never a discard. `NamedCount`
/// is step 7's sub-check 7a and `VerifiedCount` its sub-check 7b, so the
/// stage alone says which side of R3's illegality test a step-7 failure is on.
/// `Header` is step 4: fields 1 through 7, the form-list lengths and the
/// encoded-length bound, every one of them an illegality failure.
pub enum CheckStep { Unit, Separator, InceptionBinding, Header, Walk, NamedCount, VerifiedCount, Content, Signatures }

/// The head a device that holds a key-event member last adopted, and never
/// an event it signed and has not adopted, persisted at
/// `HELD_HEAD_MARKER_BYTES` (`09-security-model.md` §9.18.17) and read by
/// §9.7.4.2 R10's signing rule, whose `mode` decides whether the device
/// signs every event at that head or a reveal-authorized event alone.
/// **Its fields are private, and it has two constructors**: `from_bytes`
/// reads a persisted marker, and `adopt` writes the marker for a chain the
/// device adopts, taking the mode as a required argument. The held head is
/// the head "which its `HeldHeadMarker` names" (§9.7.4.2 R10), so a signer
/// builds its held head only from a marker, never from the chain it was
/// handed, and every marker move chooses its mode.
pub struct HeldHeadMarker { identifier: Identifier, sequence: u64, event_digest: [u8; 32], mode: MarkerMode }

impl HeldHeadMarker {
    /// The marker at `chain`'s head, a chain R3's check order accepted
    /// (`ValidatedChain`, which only that check order constructs).
    pub fn adopt(chain: &ValidatedChain, mode: MarkerMode) -> HeldHeadMarker;
    /// Decodes `HELD_HEAD_MARKER_BYTES`, refusing any other length and any
    /// mode byte other than `0x00` or `0x01`.
    pub fn from_bytes(bytes: &[u8]) -> Result<HeldHeadMarker, HeldHeadMarkerError>;
    pub fn to_bytes(&self) -> [u8; HELD_HEAD_MARKER_BYTES];
    pub fn identifier(&self) -> Identifier;
    pub fn sequence(&self) -> u64;
    pub fn event_digest(&self) -> [u8; 32];
    pub fn mode(&self) -> MarkerMode;
}

pub enum HeldHeadMarkerError { Length { len: usize }, Mode { byte: u8 } }

/// `RevealOnly` is written only by R10's third exit under `Contested`;
/// every other marker move writes `Any`.
pub enum MarkerMode { Any, RevealOnly }

/// An event that is not reveal-authorized, which a device signed and has not
/// adopted, persisted at `PENDING_SIGNATURE_RECORD_BYTES`
/// (`09-security-model.md` §9.18.17). §9.7.4.2 R10's signing rule states the
/// four ways it clears.
pub struct PendingSignatureRecord { pub identifier: Identifier, pub sequence: u64, pub event_digest: [u8; 32] }

/// An event that is not reveal-authorized, which this device composed and
/// returned as `EventOutcome::AwaitingSignatures` and has not published,
/// persisted at `KEPT_COMPOSITION_BYTES` (`09-security-model.md` §9.18.17)
/// before the composing method returns; `attach` publishes only an event
/// whose `KeptComposition` the device holds (§9.7.4.2 R10).
pub struct KeptComposition { pub identifier: Identifier, pub sequence: u64, pub event_digest: [u8; 32] }

/// One node's declared write policy, as that node publishes it at
/// `.well-known/scp`. **The type carries two fields and no others**, which
/// are the two write-policy terms `18-addressability-and-deployment.md`
/// §18.3.3 states: `max_blob_size` and `rate_limit_publish`. A node that
/// serializes this type discloses those terms and nothing else. Every field's
/// doc names what its absence means and states no figure of its own. Each
/// field carries the name of its `node_config` row, and
/// `18-addressability-and-deployment.md` §18.3.3 is the section a reader finds
/// the wire form of a node's declaration in.
pub struct DeclaredWritePolicy {
    /// The largest blob one PUBLISH may carry, in bytes. Absent means the
    /// node declares no ceiling of its own. `publish` segments the chain per
    /// entry against this value (§3.10.5).
    pub max_blob_size: Option<u64>,
    /// Messages per minute per publishing address. Absent takes the default
    /// `18-addressability-and-deployment.md` §18.3.3 states, and zero turns
    /// the term off.
    pub rate_limit_publish: Option<u64>,
}

/// What one publish cycle over the publication set did (§3.10.5, §3.10.6):
/// the union of the `SCPNode` entries the identity's own accepted service
/// record names and the fallback set. The cycle addresses every member, so
/// the outcome is one per-entry list and no partition of whole-cycle arms:
/// **every entry of the publication set appears in `per_entry` exactly once,
/// so `per_entry` is the declared value a caller reads the publication set
/// from**, and "did any entry accept" is a question the caller derives from
/// the list rather than an arm this type has to choose.
pub struct PublishOutcome {
    pub per_entry: Vec<EntryOutcome>,
    /// True where at least one fallback-set entry accepted the write. Every
    /// cycle sends to every fallback-set entry whatever the identity's own
    /// nodes answered, and a cycle where this is false is degraded and gates
    /// nothing (§3.10.5, §3.10.6).
    pub fallback_reached: bool,
    /// One `DiscardedOwnEvent` for each event of a frame an entry answered
    /// with `4044` that the publisher's own check of R3 then discarded
    /// (`09-security-model.md` §9.7.4.2 R10), in this cycle or in an
    /// earlier one whose recorded discard stopped this cycle's frames before
    /// the event (§3.10.5); empty where neither holds.
    pub discarded_own: Vec<DiscardedOwnEvent>,
}

/// One publication-set entry's answer. `entry` holds the node URL, which is
/// the unit `ResolutionSources::nodes_reached` holds.
///
/// **One entry answers once per frame, and `result` carries the strictest of
/// those answers**: `Accepted` names an entry that stored every frame the
/// cycle sent it, and an entry that refused, failed on, or could not be
/// reached for any one frame carries that answer instead. Without the rule an
/// entry that stored three frames of five and refused the fourth reads as
/// `Accepted` under one binding and as `Refused` under another, and the
/// `Accepted` reading reports a confirmed publication for a chain no node
/// holds whole.
pub struct EntryOutcome {
    pub entry: String,
    pub result: EntryResult,
    /// True where the entry's QUERY walk ended at a failed page, so the
    /// publisher read its held set as partial, or as empty where the first
    /// page failed (§3.10.5).
    pub read_failed: bool,
}

/// What one entry answered. Every SDK binding carries the type name and all
/// six variant names verbatim.
pub enum EntryResult {
    /// The entry stored the write.
    Accepted,
    /// The entry answered ADR-004's `4020` RATE_LIMITED. **This variant
    /// carries the rate-limit payload itself and reads no `scope` and no
    /// `value` off the wire**, because ADR-004's `ERR` message carries neither
    /// field. The publisher fills the
    /// payload from what it already holds, and each figure has its own source:
    /// the ceiling is the `rate_limit_publish` term that entry declared and
    /// `read_policy` returned, and the retry interval is the wait the
    /// publisher's own counter measured. §3.10.6 obliges the SDK to surface
    /// both figures.
    Refused { ceiling_per_minute: u64, retry_after_seconds: u64 },
    /// The entry answered and named no declared term, carrying the wire code
    /// it sent: `4040` DID_RECORD_REJECTED, which a publisher meets when it
    /// sends a later segment first, `4044` KEY_EVENT_ILLEGAL, after which the
    /// publisher checks the frame itself and re-sends it to that node in no
    /// later cycle (`09-security-model.md` §9.7.4.2 R10), `4010` BLOB_TOO_LARGE, which it meets when
    /// it segmented against a stale `max_blob_size`, `5001` STORAGE_FULL,
    /// which is the refusal `09-security-model.md` §9.7.4.2 R9's seam sentence
    /// permits a node to make on terms its operator declares, and `5000` and
    /// `5002`. **`4020` reaches `Refused` and reaches no other variant.**
    /// Without this variant one binding recorded such an answer as
    /// `Unreachable`, which says the entry answered nothing, and another
    /// recorded it as `Refused` with a ceiling the node never sent.
    Failed { code: u16 },
    /// The entry answered nothing, or its run passed
    /// `PUBLISH_ENTRY_DEADLINE_SECS` (§3.10.5).
    Unreachable,
    /// The publisher sent the entry nothing (§3.10.5), so the entry sent no
    /// code.
    NotSent { reason: NotSentReason },
}

/// Why the publisher sent an entry nothing.
pub enum NotSentReason {
    /// The entry's declared `max_blob_size` admits no segment of the chain.
    SegmentTooLarge,
    /// The next frame is one this entry answered with `4044` that the
    /// publisher's own check passed, so the publisher recorded the entry as
    /// a non-conforming node for that frame and sends it there in no later
    /// cycle (`09-security-model.md` §9.7.4.2 R10).
    NonConforming,
    /// The entry lacks an own event the publisher's check discarded in this
    /// cycle or an earlier one, and the publisher frames no event from that
    /// one on (§3.10.5).
    OwnEventDiscarded,
}

/// What one pass of the self-observation cadence observed.
pub struct SelfObservation {
    /// One per entry of the publication set, each entry exactly once.
    pub entries: Vec<EntryObservation>,
    /// Every event of the controller's own retained log that R3's check
    /// order discards. The SDK alerted on each and republishes none of them.
    pub discarded_own: Vec<DiscardedOwnEvent>,
    /// The error that stopped the pass's re-publication, such as a store
    /// record that cannot be read or written; the entries observed before it
    /// stay in `entries`, and a chain the re-publication did not reach keeps
    /// `republished` absent.
    pub republish_failure: Option<IdentityError>,
}

/// An event of the controller's own retained log that R3's check order
/// discards (`09-security-model.md` §9.7.4.2 R10).
pub struct DiscardedOwnEvent {
    pub sequence: u64,
    /// Absent where the unit failed before R3's step 6 computes the digest.
    pub event_digest: Option<[u8; 32]>,
    pub stage: CheckStep,
    pub class: OwnDiscardClass,
}

/// `Reveal` where the discarded own event is reveal-authorized, so the
/// standing commitment it failed to replace still stands.
pub enum OwnDiscardClass { Change, Reveal }

/// What one pass of the self-observation cadence observed at one entry of the
/// publication set. `SelfObservation::entries` carries one per entry, exactly once.
pub struct EntryObservation {
    pub entry: String,
    pub reach: EntryReach,
}

/// How far the SDK reached one entry, and the act `09-security-model.md`
/// §9.7.4.2 R10 names for each reach.
pub enum EntryReach {
    /// The entry answered nothing. The SDK alerted and published nothing.
    Unreachable,
    /// The SDK stopped before R9's page walk read the entry to exhaustion.
    /// The SDK alerted, named the entry, and published nothing.
    Unexhausted,
    /// The page walk read the entry to exhaustion: one observation per chain
    /// the entry served. An empty entry, and an entry whose frames chain to
    /// nothing, each yield one observation whose `relation` is `Absent`.
    Answered(Vec<ChainObservation>),
}

/// The relation the SDK decided for one chain an answered entry served, and
/// what it did about it.
pub struct ChainObservation {
    /// The head digest of the chain's valid prefix; absent under `Absent`.
    pub head: Option<[u8; 32]>,
    pub relation: ChainRelation,
    /// The entry's answer to the re-publication the relation's arm sent;
    /// absent where the arm publishes nothing.
    pub republished: Option<EntryResult>,
    /// True where R10 obliged an alert for this chain.
    pub alerted: bool,
}

/// The five relations `09-security-model.md` §9.7.4.2 R10 names, which that
/// rule decides over each chain's valid prefix.
pub enum ChainRelation {
    Absent,
    Identical,
    Superseded,
    Extending(ExtendingAct),
    Diverged,
}

/// What the extending arm did with the served chain.
pub enum ExtendingAct {
    /// The chain carried no `RootRecovery{Lost}` the SDK did not author, and
    /// the SDK adopted the whole valid prefix.
    Adopted,
    /// The SDK adopted the prefix before the first such event and withheld
    /// that event and every event past it.
    Withheld,
}

/// Every resolution returns one of the six verdicts of
/// `09-security-model.md` §9.7.4.2 R14, so a caller routes the verdict and
/// computes the `09-security-model.md` §9.11 standing from it. An `Err` is a
/// local failure, a storage or persistence error, and never a verdict.
pub struct ResolutionOutcome {
    pub verdict: ResolutionVerdict,
    /// Present on `Confirmed` and `Adopted`, absent on every other verdict:
    /// a `ResolvedState`, which only the verdict classifier constructs, on
    /// `Confirmed` and `Adopted`. Its `key_state()` is the derived key state
    /// `09-security-model.md` §9.7.4.2's definitions define, and this section
    /// cites that definition and writes no field list and no second definition
    /// of it. That same name spells the event kind `EventKind::KeyState`, which
    /// is a variant of a different type and is the event a chain carries
    /// rather than the state a chain derives. Its `standing_commitment()` is
    /// the `StandingCommitment` below. A binding carries it as the read-only
    /// record `KeyStateView`, and no SDK function takes a `KeyStateView` as
    /// input.
    pub key_state: Option<ResolvedState>,
    pub sources: ResolutionSources,
    /// The candidates this resolution could not retain under R9's bounds
    /// (`09-security-model.md` §9.7.4.2 R9, the eviction rule). It equals
    /// `Contested`'s `residue` where the verdict is `Contested`, and it
    /// carries the count beside every other verdict.
    pub residue: u32,
    /// The head digest of each valid branch the resolver retains under R9
    /// and did not adopt, in ascending byte order (`09-security-model.md`
    /// §9.7.4.3). Outside the tied chains of a `Contested` verdict, a branch
    /// that only an unexhausted source served has no head here, because R9
    /// retains no such chain (`09-security-model.md` §9.7.4.2 R9), and
    /// `sources.unexhausted` names that source.
    pub unadopted_heads: Vec<[u8; 32]>,
}

/// The event the SDK raises on the instance's event stream for each branch
/// head it has not reported before for `identifier`
/// (`09-security-model.md` §9.7.4.3).
pub struct IdentityForkObserved {
    pub identifier: Identifier,
    pub adopted_head: [u8; 32],
    pub branch_head: [u8; 32],
}

/// The key state a resolution accepted: the state replaying the validated
/// chain derived, and the instant of the resolution. Only the verdict
/// classifier constructs it, on `Confirmed` or `Adopted`, so every
/// verification decision a party makes on key state reads one a resolution
/// accepted. A validating store's admission and selection
/// (`09-security-model.md` §9.10.12) read the chains the store retains under
/// `09-security-model.md` §9.7.4.2 R9 instead, as `RetainedChain` below.
/// Store admission is availability only and grants no trust.
pub struct ResolvedState { /* the validated chain, the replayed state, the identifier, the head's digest and sequence, and the resolution instant; private */ }

impl ResolvedState {
    /// The identifier the resolved chain's inception recomputes to.
    pub fn identifier(&self) -> &Identifier;
    /// The preimage digest of the resolved chain's head event.
    pub fn head_digest(&self) -> [u8; 32];
    /// The sequence of the resolved chain's head event.
    pub fn head_sequence(&self) -> u64;
    pub fn key_state(&self) -> &KeyState;
    /// The key state at the resolved chain's event whose
    /// `09-security-model.md` §9.5.1 preimage digest is `digest`: that
    /// position's latest snapshot with the standing commitment at that
    /// position, whatever events follow it (`09-security-model.md` §9.7.4.2
    /// R8). A verifier reads a log-anchored signature's key here, at the
    /// signed object's `key_state_head` (`09-security-model.md` §9.7.1, the
    /// log-anchored row), so the key is read on the chain the resolution
    /// adopted and never on a chain the signer hands in. `NotOnChain` where
    /// no event of the resolved chain has that digest.
    pub fn key_state_at(&self, digest: &[u8; 32]) -> Result<KeyState, NotOnChain>;
    pub fn standing_commitment(&self) -> &StandingCommitment;
    /// False once `MAX_ATTESTATION_KEY_RESOLUTION_STALENESS`
    /// (`09-security-model.md` §9.18.7) has passed since the resolution, and
    /// false where `now` precedes the resolution instant, because a clock
    /// stepped backward would otherwise extend that bound.
    pub fn is_fresh(&self, now: SystemTime) -> bool;
}

/// One chain a validating store retains under `09-security-model.md`
/// §9.7.4.2 R9, accepted or suffix, with the key state replaying it derives.
/// Only `RetainedLog` below constructs it, from the chains it holds, and a
/// `RetainedLog` takes event units and never a validated chain: it validates
/// each frame's units against the chains it holds and ranks the result under
/// R9 itself. No caller can present a chain the log did not validate and
/// rank. It carries no verdict and no resolution instant: a store admits a
/// record for availability, and no party's trust decision reads a
/// `RetainedChain`. A party's verifier of a log-anchored or current-key
/// signature (`09-security-model.md` §9.7.1) takes a `ResolvedState` only. A
/// store's admission of a node-list record or entry (§9.10.12) has its own
/// entry points, which take a `RetainedChain` and return admitted types that
/// are distinct from a party's verified types, so no party consumer accepts a
/// value a store verified. A writer checks its own service record before it
/// publishes under the `RetainedChain` a `RetainedLog` over the controller's
/// own retained log holds, the log the writer authored (§3.10.13 **Who signs
/// it**), and receives a `SignedServiceRecord`: the frame to publish, with no
/// entries a reader could take as verified. That check is the writer's own
/// consistency check and no party's trust decision.
pub struct RetainedChain { /* the validated chain, the replayed state, the identifier; private */ }

impl RetainedChain {
    /// The identifier the retained chain's inception recomputes to.
    pub fn identifier(&self) -> &Identifier;
    /// The preimage digest of the retained chain's head event.
    pub fn head_digest(&self) -> [u8; 32];
    /// The key state at the retained chain's head.
    pub fn key_state(&self) -> &KeyState;
    /// The key state at the retained chain's event whose
    /// `09-security-model.md` §9.5.1 preimage digest is `digest`, read as
    /// `ResolvedState::key_state_at` reads it. `NotOnChain` where no event of
    /// the retained chain has that digest.
    pub fn key_state_at(&self, digest: &[u8; 32]) -> Result<KeyState, NotOnChain>;
}

/// One identifier's key-event log as a validating store holds it
/// (`09-security-model.md` §9.10.12): the chains it retains under
/// `09-security-model.md` §9.7.4.2 R9, built from the event units of the
/// frames the store admitted, in the order it admitted them.
pub struct RetainedLog { /* the identifier and the R9 holder; private */ }

impl RetainedLog {
    pub fn new(identifier: Identifier) -> Self;
    /// Admits one frame's event units under R10's frame admission and R3:
    /// the first unit is the identifier's inception or extends an event of
    /// a chain the log holds, and is not an event the log holds; each later
    /// unit extends the unit before it; each passes R3's check order. It then
    /// holds the extended chain under R9. Each unit is validated once,
    /// against the chain it extends, and never replayed with the log.
    pub fn admit(&mut self, units: &[&[u8]]) -> Result<HoldOutcome, FrameRefusal>;
    /// Every chain the log retains, accepted or suffix, as `RetainedChain`.
    pub fn retained(&self) -> Vec<RetainedChain>;
}

/// The commitment the latest reveal-authorized event fixed, or the
/// abandonment that ended the chain (`09-security-model.md` §9.7.4.2
/// definitions and R4).
pub enum StandingCommitment {
    Fixed(FixedCommitment),
    Abandoned { at_sequence: u64, event_digest: [u8; 32] },
}

pub struct FixedCommitment { pub commitments: Vec<CommitmentEntry>, pub next_threshold: u32 }

/// The read-only record a binding returns for a `ResolvedState`. Its fields
/// are private, and its one constructor is `From<&ResolvedState>` in
/// `crates/scp-ffi/common`, which reads each field from the `ResolvedState`
/// accessor of the same name.
pub struct KeyStateView {
    identifier: Identifier,
    head_digest: [u8; 32],
    head_sequence: u64,
    key_state: KeyState,
    standing_commitment: StandingCommitment,
}

impl KeyStateView {
    pub fn identifier(&self) -> &Identifier;
    pub fn head_digest(&self) -> [u8; 32];
    pub fn head_sequence(&self) -> u64;
    pub fn key_state(&self) -> &KeyState;
    pub fn standing_commitment(&self) -> &StandingCommitment;
}

/// What a resolution learned about its sources. Each list holds distinct
/// canonical URLs. `exhausted` holds only the URLs R11's first-contact floor
/// counts (`09-security-model.md` §9.7.4.2 R11); `nodes_reached` and
/// `unexhausted` hold every queried URL that answered, listed or not.
pub struct ResolutionSources {
    /// The node URLs the resolver reached: every queried URL that answered,
    /// listed or not.
    pub nodes_reached: Vec<NodeUrl>,
    /// The listed URLs the resolver read to exhaustion and that served a
    /// valid chain. R11's floor counts the distinct entries here.
    pub exhausted: Vec<NodeUrl>,
    /// The queried URLs that answered and that the resolver did not read to
    /// exhaustion, listed or not. R11's floor counts none of them.
    pub unexhausted: Vec<NodeUrl>,
    /// The record the party assigned for the head it adopted. On the cached
    /// return §3.10.4 states, this carries the value an earlier resolution
    /// recorded, beside an empty `nodes_reached` and an empty `exhausted`.
    pub head_provenance: HeadProvenance,
}

/// What a service-record read returned (§3.10.13). `Adopted` carries a
/// `VerifiedServiceRecord`, the only value from which a caller reads a
/// record's entries: only verification under the `ResolvedState` of the
/// identifier read builds one, or, on §3.10.13's contested arm, verification
/// under the `ContestedBasis` of that identifier's `Contested` verdict, the
/// shared prefix. Only `RetentionSet::contested_basis` builds one, over the
/// prefix the verdict classifier recorded or the verifier's own persisted set
/// restored; no caller sets a retention set's basis to a chain it chose, and
/// the value exposes no key state. A store's admission returns a distinct type,
/// and so does the writer's check, whose `SignedServiceRecord` is the type
/// `publish_service_record` takes.
pub enum ServiceRecordVerdict {
    /// The record the reader verified. `record.frame()` gives the signed
    /// frame bytes a node stores. A reader holding a `Contested` resolution
    /// verdict returns the record it holds here where that record qualifies
    /// under §3.10.13's contested paragraph, and the caller reads the contest
    /// off the resolution verdict it already holds.
    Adopted { record: VerifiedServiceRecord },
    /// The refusal §3.10.13's "How a reader settles one read" names.
    Rejected { cause: ServiceRecordRejection },
    /// No record is a candidate, and the reader holds a mark, whatever the
    /// nodes served, or, holding none, met the first-contact floor with
    /// nothing served (§3.10.13).
    Absent,
    /// The reader holds no mark and could not meet the first-contact floor
    /// on its `scp:svc:` query, or it holds no key state to verify a record
    /// under, because the key-event resolution returned none and the read
    /// may not settle under a held accepted, uncontested basis, and it then
    /// sends no `scp:svc:` query (§3.10.13). The two
    /// fields are the payload `09-security-model.md` §9.7.4.2 R14's
    /// `BelowFloor` cause carries, written here directly and under no
    /// `InconclusiveCause` discriminator: a service record occupies no
    /// position on any chain, so `MissingEvents`'s sequence range has no
    /// referent in this read and an exhaustive match would handle an arm
    /// no rule can reach.
    Inconclusive { exhausted: u32, reached: u32 },
}

/// Why a reader refused a service record it verified (§3.10.13). Each variant
/// names one refusal that section states.
pub enum ServiceRecordRejection {
    /// The record carries more than `MAX_SERVICE_RECORD_ENTRIES` entries
    /// (`09-security-model.md` §9.18.17).
    TooManyEntries,
    /// The record's sequence is the maximum representable value.
    SequenceExhausted,
    /// The signature does not verify against the designated key, or the key
    /// state designates none.
    SignatureInvalid,
    /// Two records that verify at the read's top sequence carry different
    /// signed bytes, the held record counting as one.
    Equivocation,
    /// The identity's resolution returned `Contested` and the reader holds no
    /// record that qualifies under §3.10.13's contested paragraph, so it
    /// routes on nothing. Where it does hold one, the read returns that
    /// record as `Adopted`.
    IdentityContested,
    /// The record, the reader's mark, the key state it verifies under or the
    /// walks it settles names an identifier other than the one read.
    IdentifierMismatch,
    /// The key state's head sits below the head the reader's mark was
    /// accepted under: the read keeps the mark and settles nothing.
    StateBehindMark,
}
```

**This section declares `ResolutionVerdict`, `InconclusiveCause`, `TieClass` and `SequenceRange`, each field carrying a type, and `09-security-model.md` §9.7.4.2 R14 states the rule that selects a verdict and declares no type.** A head is named by its 32-byte preimage digest and a position by its sequence, so `fork_position` is a sequence and `head`, `heads`, `shared_prefix_head` and `accepted_head` are digests.

```rust
/// The six verdicts a resolution returns (`09-security-model.md` §9.7.4.2
/// R14). Every SDK binding carries the type name and all six variant names
/// verbatim.
pub enum ResolutionVerdict {
    /// The candidate head equals the accepted head at an equal sequence.
    Confirmed,
    /// The verifier replaced its baseline. `baseline_decreased` is true where
    /// the adopted head sits at a lower sequence than the head it replaced.
    Adopted { head: [u8; 32], baseline_decreased: bool },
    /// R6 ranked two suffixes as a tie and R7 classified it. `residue` counts
    /// the candidates the verifier could not retain under R9's bounds.
    Contested {
        tie: TieClass,
        heads: Vec<[u8; 32]>,
        shared_prefix_head: [u8; 32],
        fork_position: u64,
        residue: u32,
    },
    /// The verifier reached no verdict on the bytes it read.
    Inconclusive { cause: InconclusiveCause },
    /// The inception event recomputes to the served identifier and fails
    /// R2 or R3, so the identifier names no valid chain.
    Invalid,
    /// The candidate head sat at a strictly lower sequence on the accepted
    /// chain, so the verifier changed no stored state.
    Discarded { accepted_head: [u8; 32] },
}

/// Why a resolution was inconclusive (`09-security-model.md` §9.7.4.2 R14).
pub enum InconclusiveCause {
    /// The verifier holds no event for the sequences `range` names.
    /// `failed_sources` holds the node URLs that failed to serve, and it is
    /// empty where R9's fetch bound stopped the verifier itself.
    MissingEvents { range: SequenceRange, failed_sources: Vec<String> },
    /// The resolution did not meet R11's first-contact floor. `exhausted`
    /// counts the distinct listed URLs read to exhaustion that served a valid
    /// chain; `reached` counts the listed URLs that answered, in the floor's
    /// unit, so it leaves out a node the verifier runs
    /// (`09-security-model.md` §9.7.4.2 R11).
    BelowFloor { exhausted: u32, reached: u32 },
}

/// How R7 classified a tie (`09-security-model.md` §9.7.4.2 R7).
pub enum TieClass {
    Rank1Terminal,
    Rank2Terminal,
    Rank3Pending,
}

/// The sequences a verifier holds no event for. `from` is absent where the
/// verifier holds an event at every sequence of the chain it assembled, which
/// is what a verifier that read a complete chain and stopped while reading
/// beyond it holds. `to` is absent where the stop left the chain's head
/// sequence unknown (`09-security-model.md` §9.7.4.2 R9's fetch bound).
pub struct SequenceRange {
    pub from: Option<u64>,
    pub to: Option<u64>,
}
```

`HeadProvenance` is the type `09-security-model.md` §9.7.4.2's definitions fix. A resolver assigns `head_provenance` from the source of the head it adopted, under the assignment those definitions state: `FloorRead` where the resolution that adopted the head met R11's first-contact floor, and `SingleNode` otherwise.

**The outcome carries the verdict rather than an `Option`**, because `09-security-model.md` §9.6.4 maps `Contested`, `Inconclusive` and `Invalid` to three different standings and a caller holding one absent value cannot tell them apart. **It records the listed URLs the resolver read to exhaustion**, because R11 counts a source only where the walk read it to exhaustion and it served a valid chain.

### 3.10.11 Bootstrap and Network Growth

On day one the SDK fetches the node list at its `scp:nls:` routing id from the bootstrap nodes the release constant `NODE_LIST_POINTER` names, and accepts it under the procedure of `09-security-model.md` §9.6.3 (`18-addressability-and-deployment.md` §18.5.1). A build that carries no pointer fetches nothing and holds no list (`09-security-model.md` §9.6.4). The node-list context's operators exist before any list does, so each creates its identity naming the bootstrap nodes as its own nodes (§3.10.5, `09-security-model.md` §9.6.3 "The operators' duty"). An identity then publishes its chain to the fallback set that list yields and names no node of its own, so every first contact reads `FIRST_CONTACT_FLOOR` entries of that list, counted by URL. As identities name nodes of their own in `SCPNode` entries, a resolver holding a baseline reaches one of those first and the fallback set carries less of the load. A first contact still reads listed nodes whatever the identity's service record names (`09-security-model.md` §9.7.4.2 R11), so growth changes what R11's floor costs in latency and never whether an identity can meet it.

### 3.10.12 Phase Integration

The routing derivation is a pure function in `scp-core`; the key-event record frame is a deterministic encoder and decoder in `scp-protocol` (`09-security-model.md` §9.10.12); publication, multi-node QUERY, node-list acceptance and the `IdentityBackend` of §3.10.10 are `NodeNetwork` in `scp-identity`. The identity actor lives in the bridge instance and runs on `scp-identity`; no runtime crate holds it (§3.10.10, "Construction"). `.docs/architecture.md` states the crate layout, and this section adds no rule.

### 3.10.13 The Service Record


**The wire frame that carries this record, and the two further retained frames beside it, are `09-security-model.md` §9.10.12's**, so an implementer reading this section for the record's contents reads that one for the bytes it travels in.

**What the record carries.** An identity's service record carries at most `MAX_SERVICE_RECORD_ENTRIES` entries (`09-security-model.md` §9.18.17). **The record's reader is what enforces that cap**: it rejects a record carrying more entries, whatever its signature, and returns `ServiceRecordVerdict::Rejected{TooManyEntries}` (§3.10.10). The cap binds this reader and no key event, because the record is separately addressed, separately signed, and occupies no position on any chain, so `09-security-model.md` §9.7.4.2 R3 carries no service-record clause. A resolver therefore opens no more concurrent queries against an identity's own nodes than the cap admits; without it a signed record naming one third-party host in five thousand `SCPNode` entries is a fan-out primitive every resolution fires. It carries every transport and service field that identity publishes: its `SCPNode` entries, the nodes holding its encrypted private state, its broadcast-context advertisements, its self-asserted capability URIs, the pointer to its context-hosted participation statements, the pointer to its attestation revocation status, and its encrypted seed envelopes (`18-addressability-and-deployment.md` §18.2.2 enumerates the entry types). Those capability URIs are the self-asserted third of what the retired `SCPCapabilities` entry carried (`18-addressability-and-deployment.md` §18.2.2A); a verifier-signed challenge-verification record is an attestation (§7.3.4), and economic metadata belongs to `19-economic-governance.md` §19.9. **The record carries no key condition and no key that grants anything**: a root signature covers each of those in the key-event log, and a reader that found one here would be reading key state from a key weaker than the root. **No entry binds a node key**, because a node holds no key: an `SCPNode` entry carries a URL alone, and the record's signature under the designated key authenticates that URL (`09-security-model.md` §9.6.3). KERI draws the same line, carrying endpoint and role metadata in signed reply records outside the log (`spec-body` §Reply Message Body).

**The record's bytes.** A service record is `(identifier, sequence, entries)`, and its signature preimage is

```
SHA-256("SCP-SERVICE-RECORD-V1:" ‖ identifier ‖ sequence ‖ entries)
```

under the `09-security-model.md` §9.5.1 construction: the 32-byte identifier raw, `sequence` as an 8-byte big-endian `u64`, and `entries` under the repeated-field rule. **Every entry type carries its `id`, `type` and `serviceEndpoint` under the variable-length rule, in that order, and nothing after them.** **The `ScpSeedEnvelopes` entry.** A record carries at most one, with the `id` `#scp-seed-envelopes`. Its `serviceEndpoint` is the identity's 95-byte seed envelopes (`09-security-model.md` §9.7.4.1), each in unpadded base64url (127 characters), joined by `.`, in ascending byte order of the envelopes with none twice, at most 64 of them. A reader that meets a `serviceEndpoint` of another form ignores the entry and keeps the record, because no verdict reads an envelope. An `IdentityPrivateState` entry carries no derivation id, because every device derives it from the entry's URL (§3.7, "Derivation id"). The binary reader rejects the whole record where an entry's bytes do not parse or bytes follow the last entry, because the signature covers every entry. Without this encoding two bindings compute two preimages over one record and neither's signature verifies at the other. `09-security-model.md` §9.18.2 registers the separator, `09-security-model.md` §9.7.1 classifies the record in the attestation class, and `25-test-vectors.md` §25.28 pins the bytes. The entry layout changed before the protocol's first release, from one that carried relay fields and a derivation id to the three strings above, and the separator keeps its `-V1:` suffix under `09-security-model.md` §9.5.1's pre-release rule.

**Where the record lives.** A service record is addressed at `SHA-256("scp:svc:" ‖ identifier_bytes)` over the identifier's 32 raw digest bytes (`09-security-model.md` §9.7.4.2 R13), distinct from the key-event record's address, so one QUERY returns records of one kind. **A reader refuses a record whose `identifier` is not the identifier it read**, whatever its signature, and returns `ServiceRecordVerdict::Rejected{IdentifierMismatch}` (§3.10.10). A node chooses what it serves at an address, so the address does not prove which identity a record names; the identifier inside the signed bytes does.

**Who signs it.** The record carries a signature by the operational key the latest state-carrying key event designates for the service-record role, never by a root member. A reader verifies in two steps and never one: it verifies the key-event log under `09-security-model.md` §9.7.4.2 R2 and R3, reads the designation out of the verified chain, then verifies the record's signature against the designated key (`09-security-model.md` §9.6.3). R3 discards a state-carrying event whose designation names a key that event does not list `Current`, so the designated key is always one the current key state lists. **A writer checks its own record before it publishes, under its own retained chain**, the log it authored (§3.10.10 `RetainedChain`), with the same checks in the same order: the record's identifier is the chain's, then the chain's designated key verifies the signature. It resolves no state of its own over the network to do so, so a newly created identity, whose log no first-contact floor yet covers, publishes its service record.

**A reader holding no accepted service record applies the first-contact floor to the record**, as §3.10.4 step 5 does to the key-event log, and returns the verdict §3.10.10 declares for a reader that cannot meet the floor. §3.10.10 states that verdict's shape and this paragraph states no field of it. A single node can serve a genuine record truncated to an older sequence exactly as it can serve a truncated chain, and such a reader holds no high-water mark to compare against.

**How a reader settles two copies: last writer wins on the record's own sequence**, which is monotonic and unrelated to the log's. A reader rejects a record at the maximum representable value, so no writer exhausts the space. **The high-water mark is keyed to the pair (identifier, the `key_id` the designation resolved to)**: a mark scoped to the identifier alone would let one record written at a high sequence by a briefly held key block the controller's own recovery record forever. **The mark resets when the key state lists another `key_id` `Current` in the designated role**, so a routine rotation resets it and the reader accepts the first record the new key signs at any sequence. **This pair key is a reader's acceptance test**, so a party designating a fresh key on every `KeyState` plants no second stored record while each reader still refuses a stale one. The reset is sound because a root signature covers the event listing that key and the replaced key's holder cannot produce one. **Fork precedence does not apply here and MUST NOT be applied**: a service record has no reveal-authorized event class, so no legitimate update lowers the sequence, and two signature-valid records at one sequence are the designated key's holder equivocating. A reader holding two such records rejects both and reports the identity's transport metadata as unresolved.

**How a reader settles one read.** A read queries several nodes, and the reader settles it over every record they served together. Each blob is one record, and a blob that does not decode as a service-record frame is dropped and decides nothing. **A reader refuses a record** that carries more than the entry cap (`TooManyEntries`), sits at the maximum sequence (`SequenceExhausted`), names another identifier (`IdentifierMismatch`) or fails the designated key's signature (`SignatureInvalid`), and it runs the checks in that order. A record that breaks both decode checks is refused for `SequenceExhausted`, because the record's bytes carry the sequence before the entry count, and a key state that designates no key fails every record's signature check. A record that verifies at a sequence below the reader's mark for its designated key is no candidate either, and the read reports it as it reports any refusal to a reader holding a mark: not at all. **A refused record is no candidate, whatever another node served**: a node chooses what it serves, so a rule under which one node's refused record defeated another node's verifying record would let any single node deny an identity's transport metadata. The candidates are the records that pass every check, served by any node, listed or not, read to exhaustion or not. The highest sequence among them wins. Two candidates at that sequence whose signed bytes differ are `Rejected{Equivocation}` and move no mark, and the held record counts as one of them where that sequence is the mark's; equivocation is the one refusal that defeats a verifying record, because it needs two signatures by the designated key. A candidate carrying the held record's signed bytes is the held record: the read returns the held record, re-verified under the key state, as `Adopted`, and moves only the instant the reader last accepted it, from which the caching bound counts, so the head the mark was first accepted under stays its anchor. A newly adopted record becomes the mark, and the mark records the head digest and sequence of the `ResolvedState` the record verified under, which the contested paragraph below reads. **A reader holding a mark that has no candidate returns `Absent`, whatever refused records the nodes served**, and keeps its mark and its held copy as `Absent` leaves them: every refusal cause is one a single node can produce, because a malformed frame needs no key and an old genuine record can be replayed, so none may change what a mark holder routes on. Its held copy stays usable until the caching bound, and the mark stays, so a later truncated copy is still no candidate. **A reader holding no mark is a first contact**, and the first-contact floor binds it alone. Where it has no candidate and some record was refused, the read returns `Rejected` with the refusal furthest down the check order, the record that passed the most checks, and that refusal outranks `Absent` and `Inconclusive` because it reports a record a node served. Otherwise the floor counts the distinct listed URLs, none a node the verifier runs, read to exhaustion that served a candidate, or, where nothing was served, read to exhaustion; below `FIRST_CONTACT_FLOOR` the read returns `Inconclusive`, whose `exhausted` counts the URLs that served a candidate (0 where nothing was served) and whose `reached` counts the listed URLs that answered, none a node the verifier runs. Exhaustion gates that count and nothing else: a record is one self-authenticating frame, so a node that pads its answer past the fetch bound gains nothing it could not gain by withholding the record. **A mark whose record the key state's designated key no longer verifies is reset before the checks, and the read then settles exactly as a reader holding no mark**: under no stale check, as "The mark resets" above states, and under the first-contact floor, because the reader knows nothing of the new key's records that a first-contact reader does not, so one node could otherwise roll it back to an older record of the new key. A reset read that adopts nothing leaves the reader holding no mark, because the held copy is signed by a key the identity no longer designates. A mark resets only under a key state whose head is at or past the head the mark was accepted under: a key state below it is `Rejected{StateBehindMark}`, and the mark stays, because an older state can designate a key the identity has since replaced. A mark, a key state or a set of walks naming another identifier than the one read is `Rejected{IdentifierMismatch}`, and the mark stays.

**A reader holding a `Contested` verdict accepts no new service record** for that identity, because a contested identity has no adopted key state and therefore no authorized designation: it reads no served record, so it sends no query, and it moves no mark. **It keeps one record, the one it holds, and routes on it where that record qualifies**: the head the reader verified the record under when it accepted it is an event of the shared prefix, and the shared prefix's key state designates, in the service-record role, the key the record verifies under. The reader re-tests both conditions from the stored frame bytes on every read, because a composite tie can lower the shared prefix later, and the key the mark stores beside the frame is an index that decides neither. `read_service_record` returns a qualifying record as `Adopted` (§3.10.10), and the caller reads the contest off the resolution verdict it already holds. **While the verdict is `Contested` and the held record qualifies, the caching bound of `09-security-model.md` §9.10.7 does not run for that record**, because the reader accepts no new record while the contest stands, and a bound would let a contester cut the identity's transport once it passed. Where the record does not qualify, or the reader holds none, it routes on nothing and says so, returning `Rejected{IdentityContested}`. **A reader that accepted its record under a branch past the shared prefix holds no qualifying record**, and so returns `Rejected{IdentityContested}`; a holder of a threshold of the identity's next keys whose branch the reader adopted before the controller's own branch reached it causes that case. Freezing on a record the divergence's author wrote would hand routing to whichever claimant published last, and reporting every contested identity unroutable would let any party that contests an identity cut its transport, which the qualifying record prevents for every party whose branch the reader did not adopt.

**How a backend runs a read, and which nodes `resolve` queries.** A read needs a key state, so it first resolves the key-event log over the fallback set alone, and that resolution persists as every resolution does; this is how a reader holding no record learns the key its first record verifies under. Under a held `Contested` verdict the read resolves nothing, sends no query, and settles against the held set's shared prefix as the contested paragraph above states. Where the first resolution returns `Contested`, the read settles the same way. Where it returns a `Discarded` or `Inconclusive` verdict, and the verifier holds an accepted, uncontested basis, the read settles under the key state that basis replays to only where both of these hold: (a) no source, exhausted or not, served a valid chain that R6 ranks above the basis or level with it, a chain the basis is a proper prefix of included, which the resolution's settlement reports so the backend never re-derives it; and (b) the instant of the resolution that cached that key state is within the caching bound of the identifier's contact tier, the bound the cached key state takes (`09-security-model.md` §9.10.7 item 3). Those verdicts keep the baseline as the verifier's accepted state (`09-security-model.md` §9.7.4.2 R11, R14), so `resolve` still reaches the identity's own nodes while the fallback set lags them. Condition (a) exists because a resolution that saw a higher-ranked chain it could not read through may be the suppressed newest head of `09-security-model.md` §9.7.4.2 R12, and settling under the older basis there would accept a record signed by a key that head retired; condition (b) bounds how old a basis the read trusts by the bound every other use of the cached state applies. An `Invalid` verdict reads no record, because the identity then has no valid key state. The read decides the contested arm under the record lock it reads the held set under, so a contest another resolution ended meanwhile falls through to the resolved path. Where the verifier holds no such basis, or (a) or (b) fails, the read reads no record and returns `Inconclusive` with `exhausted` 0 and `reached` the listed URLs that resolution reached. Otherwise the read queries the record's address on the held record's `SCPNode` URLs and the fallback set over them, and settles under that key state against the held mark. **The read settles under the record lock, against the verifier record it loads under that lock, and only where that record still holds the head of the key state the read settles under as its accepted, uncontested basis.** Where another call stored a resolution while the read walked, so that the record holds another basis, a contest, or no basis, the read settles nothing, moves no mark, and returns `Inconclusive` with `exhausted` 0 and `reached` the listed URLs that resolution reached. The rule binds the resolved path and the held-basis path alike, because a record accepted under a basis the verifier has since replaced can be signed by a key the replacing head retired. `resolve` routes on the held record's `SCPNode` URLs without a read while the copy is within the caching bound of the identifier's contact tier and no `Contested` verdict is held; otherwise it runs the read, and where the read adopts a record it resolves again over that record's nodes and the fallback set together, and where it adopts none the read's first resolution is the outcome, because §3.10.4 step 2 then queries the fallback set alone. Under a held `Contested` verdict `resolve` routes on the qualifying record the read returns, and the caching bound does not run for it. A backend that runs no node passes an empty `verifier_runs`. Bootstrap URLs join a resolution only where the identifier is an operator of the held list's `operator_set`, because §9.6.3 resolves those operators before any list is held.

**A reader MUST NOT route to a node URL from a cached copy past the caching bound** of §9.10.7, except from the qualifying record of the contested paragraph above: it re-resolves, and where it cannot it reports the identity as unroutable. A stale service record loses an identity its reachability and costs it none of its key state, because key state comes from the log.

**What changing the record costs, and what it does not.** A node-entry change, a move of private state to other nodes, and a capability-URI edit are each one service-record write signed by the designated operational key. Each appends no key event and changes no key state, so the root set stays cold across every change to an identity's transport configuration, which is the property the split exists to deliver. KERI draws the same line: changing an endpoint is a reply record and not a key event.

**What an attacker holding the designated key can and cannot do.** It can substitute the identity's `SCPNode` entries and re-point traffic. It cannot empty the fallback set of a first-contact resolver, which the accepted node list supplies, and it cannot change a key, a key's condition, or the designation itself. Re-pointing is fail-closed rather than a substitution of identity, because MLS group keys and not node reachability enforce membership. **It can also deny the identity's transport metadata**: two signature-valid records at one sequence make every reader that holds both report the metadata unresolved, under the settlement rule above. That denial reaches transport metadata and reaches no key, no condition, and no membership, and a first-contact resolver still reads the fallback set the accepted node list supplies.

Four things defend the record against a node serving a genuine copy truncated to an older sequence: the record's own signature under the designated key, its monotonic sequence read against the reader's high-water mark, the first-contact floor above, and the caching bound above.

## 3.11 Identity Authentication for External Services (SCPID)

SCP identities can authenticate to services outside the protocol. A relying party, SCP-native or not, verifies that a request comes from the holder of one identifier without joining a context, understanding MLS, or running SCP infrastructure. It needs one capability: resolve an SCP identity's key-event log from SCP nodes and verify a composite signature.

This is analogous to "Sign in with Ethereum" (EIP-4361) but simpler: no blockchain state, no gas, no wallet abstraction. The identity's key-event log is the identity provider, self-certifying because the identifier is the digest of its inception event (`09-security-model.md` §9.6.1).

**Relationship to the protocol's own signed requests.** SCP already signs requests under `#active` for context reader authentication (§6.2.2B [no such section]) and for handle outlet requests (§22.3.1). SCPID extracts and generalizes this pattern into a standalone protocol that external services can implement without SCP SDK dependencies.

### 3.11.1 Protocol Overview

```
Client (identifier holder)             Relying Party (service)
       |                                       |
       |  1. GET /auth/challenge                |
       | ------------------------------------>  |
       |                                       |
       |  2. { nonce, audience, expires_at }    |
       | <------------------------------------  |
       |                                       |
       |  3. Sign challenge with #active        |
       |                                       |
       |  4. POST /auth/verify                  |
       |     { did, signing_key_id, signature, ts }     |
       | ------------------------------------>  |
       |                                       |
       |  5. Resolve the identifier, verify sig |
       |                                       |
       |  6. { authenticated: true, did }       |
       | <------------------------------------  |
       |                                       |
```

The protocol is stateless from the client's perspective. The relying party issues a challenge, the client signs it, and the relying party verifies the signature against the public key the identity's current key state lists in the named role. No session state is established at the protocol level — session management (cookies, tokens, etc.) is the relying party's concern.

### 3.11.2 Challenge Format

The relying party generates a challenge:

```
ScpIdChallenge {
    protocol:   String,      // "scpid/1.0" — MUST reject unrecognized versions
    nonce:      [u8; 32],    // 32 bytes, CSPRNG-generated
    audience:   String,      // URI identifying the relying party (e.g., "https://app.example.com")
    issued_at:  u64,         // Unix timestamp (ms) when the challenge was created
    expires_at: u64,         // Unix timestamp (ms) when the challenge expires
}
```

**Field constraints:**

| Field | Constraint | Rationale |
|-------|-----------|-----------|
| `nonce` | 32 bytes, CSPRNG | Replay prevention. Must be unique per challenge. |
| `audience` | URI, max 2048 bytes UTF-8 | Audience binding. Prevents signature reuse across services. |
| `issued_at` | Unix ms, must be <= current time | Prevents pre-dated challenges. |
| `expires_at` | Unix ms, must be > `issued_at`, MUST NOT exceed 300 seconds (5 minutes) | Short-lived to minimize replay window. |

**Wire format.** Challenges are serialized as JSON for transport. The relying party chooses the transport (HTTP, WebSocket, QR code, etc.) — the protocol does not mandate a specific transport.

### 3.11.3 Response Format

The client constructs and signs the response:

```
ScpIdResponse {
    protocol:       String,   // "scpid/1.0" — MUST reject unrecognized versions
    did:            Identifier, // the signer's identifier
    signing_key_id: String,   // the role that signed: "#active"
    nonce:          [u8; 32], // Echo of the challenge nonce
    audience:       String,   // Echo of the challenge audience
    signed_at:      u64,      // Unix timestamp (ms) when the client signed
    signature:      ScpSignature, // 4,732 bytes (09-security-model.md §9.5); JSON base64url
}
```

**Signed content construction:**

The signed content follows the §9.5.1 canonical hash construction: SHA-256 of domain-separated, length-prefixed fields. The composite signature signs the concatenation those bytes hash, under the context string `SCP-ACTIVE-SIGNATURE-V1` (`09-security-model.md` §9.5).

```
signed_bytes = SHA-256(
    "SCP-DID-AUTH-V1:"
    || BE32(len(did))              || did              // the signer's identifier, UTF-8
    || BE32(len(signing_key_id))   || signing_key_id   // "#active", UTF-8
    || nonce                                            // 32 bytes, fixed (no length prefix per §9.5.1)
    || BE32(len(audience))         || audience          // audience URI, UTF-8
    || signed_at as u64 BE                              // 8 bytes, big-endian
)
signature = composite_sign(active_key, signed_bytes)   // 09-security-model.md §9.5; signs the bytes signed_bytes hashes
```

**SCPID signed content field order:**

| Order | Field | Encoding |
|-------|-------|----------|
| 1 | `did` | 4-byte BE length prefix + UTF-8 bytes |
| 2 | `signing_key_id` | 4-byte BE length prefix + UTF-8 bytes |
| 3 | `nonce` | 32 bytes raw (fixed-length, no prefix per §9.5.1) |
| 4 | `audience` | 4-byte BE length prefix + UTF-8 bytes |
| 5 | `signed_at` | 8-byte big-endian u64 |

**This preimage takes the identifier as UTF-8 bytes in the text form §3.1 fixes**, and `09-security-model.md` §9.5.2 enumerates it among the preimages that take that form. The domain separator `"SCP-DID-AUTH-V1:"` prevents cross-protocol signature reuse. The SHA-256 wrap aligns with the majority SCP signing pattern (InnerEnvelope, BroadcastEnvelope, sender keys, access keys, sync structures, claims). The `did` and `signing_key_id` fields bind the signature to the signer's identifier and to the role that produced it, so a relying party cannot be shown a signature transplanted from another identity or presented under a role that did not sign.

**Signing key and signing identity:**

- `#active` — the identity's one operational signing key (`09-security-model.md` §9.7.4.2 definitions). A human identity signs an SCPID response under it, and the custody substrate holding it supplies whatever local gate it offers, such as a biometric prompt.
- A delegated agent identity signs its own SCPID responses under its own `#active`. A relying party tells an agent from a human by the responding identifier and never by a fragment, because a delegated identity's key state names the delegator that anchors it (`09-security-model.md` §9.7.4.2 definitions). The delegation model states how a verifier checks that anchor, and it is unspecified as of 2026-09-10 (`00-open-questions.md`), so `09-security-model.md` §9.7.4.2 R3 makes `Invalid` every identifier whose inception names a nonzero delegator, and discards every later event that names one, so no delegated agent identity resolves today.

### 3.11.4 Verification Procedure

The relying party verifies a response:

```
1. Parse the ScpIdResponse.
2. Check nonce matches the issued challenge's nonce. Reject if mismatched.
   Consume the nonce (single-use). Reject replays.
3. Check audience matches the issued challenge's audience URI.
   Audience comparison MUST be exact byte-for-byte string comparison,
   not URI normalization.
4. Check the challenge has not expired: current_time <= expires_at.
   Check signed_at is within the challenge's [issued_at, expires_at] window.
5. Resolve the identity's key state:
   a. QUERY the identity's routing ID on SCP nodes (§3.10.4).
   b. Recompute the identifier from the served chain's inception event and
      verify every event of the chain (§9.6.1); derive the key state from
      the chain's latest state-carrying event (`09-security-model.md`
      §9.7.4.2 R8), which is what a resolution yields
      (`09-security-model.md` §9.6.1).
   c. Cache policy: the key state MUST be fresh — resolved within the last
      300 seconds. A stale key state MUST trigger a fresh resolution.
6. Read the public key the key state lists `Current` in the role
   signing_key_id names.
7. Confirm signing_key_id is "#active". Reject any other value
   with KEY_NOT_AUTHORIZED. A human identity's key state names one
   operational role (`09-security-model.md` §9.1 invariant 1), so
   "#active" is the only role a relying party accepts here.
8. Confirm the key state lists that key `Current`
   (`09-security-model.md` §9.7.4.2 definitions). Reject if not.
9. Reconstruct signed_bytes from did, signing_key_id, nonce, audience,
   signed_at per §3.11.3 (SHA-256 of canonical concatenation).
10. Verify the composite signature (`09-security-model.md` §9.5, both parts,
    low-`s` enforced) over the bytes signed_bytes hashes, under the
    extracted public key.
11. If all checks pass: the request is authenticated as originating from
    the holder of the key the key state lists `Current` in the role
    signing_key_id names.
```

**Error responses.** The relying party SHOULD return structured errors:

| Condition | Error | Code |
|-----------|-------|------|
| Nonce unknown, mismatched, or expired | `CHALLENGE_EXPIRED` | `SCP-IDENT-1030` |
| Audience mismatch | `AUDIENCE_MISMATCH` | `SCP-IDENT-1031` |
| `signed_at` outside challenge window or challenge expired | `TIMESTAMP_INVALID` | `SCP-IDENT-1032` |
| Resolution failed | `DID_RESOLUTION_FAILED` | `SCP-IDENT-1033` |
| `signing_key_id` is not `#active` | `KEY_NOT_AUTHORIZED` | `SCP-IDENT-1034` |
| Signature verification failed | `SIGNATURE_INVALID` | `SCP-IDENT-1035` |
| Key state stale (> 300s, refresh failed) | `KEY_STATE_STALE` | `SCP-IDENT-1036` |
| Key custody or signing operation failed | `SIGNING_FAILED` | `SCP-IDENT-1037` |
| Input validation failure | `INVALID_INPUT` | `SCP-IDENT-1038` |

**Error response guidance.** Relying parties SHOULD NOT return specific error codes to untrusted clients. Return a generic failure (e.g., HTTP 401 with `"authentication_failed"`) for all verification failures. Specific `SCP-IDENT-103x` codes are for server-side logging and debugging only. Exposing which step failed provides a verification oracle that helps an attacker enumerate valid identifiers and probe key configurations.

### 3.11.5 Wire Format

**Challenge (JSON, served by relying party):**

```json
{
  "protocol": "scpid/1.0",
  "nonce": "<64 hex chars>",
  "audience": "https://app.example.com",
  "issued_at": 1741910400000,
  "expires_at": 1741910700000
}
```

**Response (JSON, sent by client):**

```json
{
  "protocol": "scpid/1.0",
  "did": "<the signer's identifier, in the text form 03 §3.1 fixes>",
  "signing_key_id": "#active",
  "nonce": "<64 hex chars>",
  "audience": "https://app.example.com",
  "signed_at": 1741910405000,
  "signature": "<128 hex chars>"
}
```

The `protocol` field identifies the authentication scheme and version. Relying parties MUST reject responses with unrecognized protocol versions. Version negotiation is outside scope — clients and relying parties agree on protocol version out-of-band (e.g., the challenge's `protocol` field declares what the relying party accepts).

**Protocol version binding.** The `V1` suffix in the domain separator `SCP-DID-AUTH-V1:` is the cryptographic binding for the protocol version. A new protocol version MUST use a new domain separator (e.g., `SCP-DID-AUTH-V2:`). The `protocol` field in the wire format is for human readability and version negotiation; it is not a security control — it is not included in the signed content.

### 3.11.6 Security Properties

**Replay prevention.** The nonce is single-use. The relying party MUST track issued nonces and reject any nonce presented more than once, and it MAY prune a nonce after `expires_at`, because it rejects an expired challenge whatever the nonce state says. A relying party spread over several server instances MUST hold that nonce store in a strongly-consistent data store, such as Redis with NX-SET or a database with a unique constraint, because an eventually-consistent store accepts one nonce twice. Alternatively, bind the challenge to a specific server instance using HMAC: `nonce = HMAC-SHA-256(server_secret, random_bytes || issued_at)`, verified without shared state. In this case, the relying party reconstructs the `ScpIdChallenge` from the HMAC nonce and stored parameters before passing it to `scpid_verify`.

**Audience binding.** The `audience` field is included in the signed content. A signature produced for `https://app-a.example.com` does not verify for `https://app-b.example.com`. This prevents cross-service signature relay attacks where an attacker presents a legitimate signature obtained from one service to another. Audience comparison MUST be exact byte-for-byte string comparison, not URI normalization. The relying party MUST publish its canonical audience URI and the client MUST use it verbatim. This matches the OIDC `aud` claim comparison model.

**Timestamp freshness.** The `signed_at` timestamp must fall within the challenge's validity window (`issued_at` <= `signed_at` <= `expires_at`). This bounds the useful lifetime of a stolen challenge to the challenge's expiry window.

**No bearer tokens.** The protocol does not produce a bearer token. Each authentication is a fresh challenge-response cycle. Session management (issuing a JWT, setting a cookie, etc.) is the relying party's responsibility and is explicitly outside this protocol's scope. A compromised session token therefore does not compromise the identity, because re-authentication requires the private key.

**Key compromise recovery.** Where `#active` is compromised, the standing root signs a `KeyState` (`09-security-model.md` §9.7.4.2 R3) whose key list carries a fresh `#active` `Current` and does not carry the compromised key at all, and a verifier reads that key's condition by replaying the log (`09-security-model.md` §9.7.4.2 R8, §9.12). After the rotation the old key is no longer `Current`, so verification step 7 rejects its signatures, and content it signed is accepted only under §9.7.1's boundary rule. Recovery latency is bounded by key-event-log propagation to the identity's publication set (§3.10.5) and by the 5-minute resolution-freshness bound of §9.7.1 check 2.

**MITM resistance.** SCPID does not provide channel binding. If the transport between client and relying party is compromised (no TLS), an attacker can intercept and replay the challenge-response in real time. Relying parties MUST serve challenges and accept responses over TLS. The audience field mitigates relay attacks across services but does not replace transport-layer encryption.

**Agent vs. human distinction.** The responding identity tells the relying party whether a human or an agent signed the challenge: a human identity signs under its own `#active`, and an agent signs under the `#active` of its own delegated identity, whose key state names the human identity that anchors it (`09-security-model.md` §9.7.4.2 definitions). The `did` field is inside the signed content (§3.11.3), so the distinction is cryptographically authenticated. The relying party can enforce authorization policies on it — requiring a human identity for destructive operations and accepting a delegated agent identity for routine API access. **No delegated agent identity resolves today**, because `09-security-model.md` §9.7.4.2 R3 makes `Invalid` every identifier whose inception names a nonzero `delegator` until the delegation model is specified, which it is not as of 2026-09-10 (`00-open-questions.md`), so this paragraph states the distinction that model will carry.

### 3.11.7 Relationship to Context Membership

SCPID and context membership are independent authentication mechanisms for different purposes:

| | SCPID | Context membership |
|---|---|---|
| **Proves** | Control of an identity's `#active` key | Membership in an MLS group |
| **Scope** | Per-request, stateless | Persistent, epoch-based |
| **Use case** | HTTP APIs, webhooks, external services | Protocol operations within a context |
| **Requires SCP SDK** | No (key-state resolution and composite signature verification) | Yes (MLS, key packages, group state) |
| **Session state** | None (relying party's concern) | MLS epoch (protocol-managed) |

An SCP-native app will typically use **context membership** for protocol operations (messaging, governance, outlet invocation) and **SCPID** for HTTP API endpoints (REST APIs, webhooks, OAuth callbacks) that need to authenticate requests from identifier holders outside the MLS channel.

### 3.11.8 SDK API Surface

The SDK provides functions for all three protocol roles. **The three signatures below take and return the identifier's 32 raw digest bytes and never its text form**, because the SDK encodes the text form of §3.1 itself where the `"SCP-DID-AUTH-V1:"` challenge of §3.11.3 needs it, so no binding encodes one of its own. SCPID operations use `ScpIdError` rather than `IdentityError`, which keeps protocol-level authentication errors separate from the identity layer's own concerns, resolution and key management. This avoids polluting `scp-identity`'s error type with SCPID-specific variants.

**Challenge generation (relying party):**

```rust
/// Generate an SCPID challenge for the given audience.
///
/// Generates a 32-byte CSPRNG nonce, sets issued_at to the current time,
/// and computes expires_at from the TTL. TTL MUST NOT exceed 300 seconds.
pub fn scpid_challenge(
    audience: &str,
    ttl: Duration,
) -> Result<ScpIdChallenge, ScpIdError>;
```

**Challenge signing (client):**

```rust
/// Sign an SCPID challenge under the named operational role.
///
/// Constructs signed_bytes per §3.11.3 (SHA-256 of canonical concatenation
/// including the identifier and signing_key_id), signs with the composite of §9.5, returns
/// the response. §3.11.3 states the deferral that preimage waits on.
pub async fn scpid_sign(
    custody: &impl KeyCustody,
    signing_key: &KeyHandle,
    identifier: &Identifier,
    signing_key_id: SigningKeyId,  // Active — the identity's `#active` role
    challenge: &ScpIdChallenge,
) -> Result<ScpIdResponse, ScpIdError>;
```

**Response verification (relying party):**

```rust
/// Verify an SCPID response against the original challenge.
///
/// Performs the full 11-step verification procedure (§3.11.4): nonce match,
/// audience match, timestamp window, key-state resolution, key extraction,
/// signing_key_id constraint, condition check, signed_bytes reconstruction,
/// and composite signature verification.
///
/// The caller MUST ensure the challenge has not been previously consumed
/// (single-use enforcement). The method checks the response against the
/// challenge but does not track cross-request nonce state. The SDK exposes
/// it as the instance operation `scp.scpid_verify`, and it resolves through
/// the instance's one `NodeNetwork` (§3.10.10), so no caller hands it a
/// backend.
impl IdentityRegistry {
    pub fn scpid_verify(
        &self,
        challenge: &ScpIdChallenge,
        response: &ScpIdResponse,
    ) -> impl Future<Output = Result<ScpIdAuthentication, ScpIdError>> + Send;
}

pub struct ScpIdAuthentication {
    pub identifier: Identifier,
    pub signing_key_id: SigningKeyId,
    pub signed_at: u64,
}
```

**Non-SCP relying parties** can implement verification without the SCP SDK. The only dependencies are:
1. An SCP node QUERY client and the key-event-log verification of §9.6.1 (recompute the identifier, verify every event).
2. SHA-256 (standard, available everywhere).
3. Verifiers for ML-DSA-87 (FIPS 204), for ECDSA on P-384 that rejects a high-`s` signature, and for SLH-DSA-SHA2-192s (FIPS 205), which verifies the log's recovery events.
4. JSON parsing.

That list is the whole dependency set, so a service with no other relationship to SCP can implement verification.

### 3.11.9 Implementation Notes for Non-SCP Relying Parties

A service that wants to accept SCP identity authentication without running SCP software:

1. **Key-state resolution.** QUERY the identity's routing ID, `SHA-256("scp:did:" || identifier_bytes)`, on the SCP nodes the identity's service record names in `SCPNode` entries (§3.10.13) and on the listed nodes of the node list (`18-addressability-and-deployment.md` §18.5.1); each stored blob is a key-event record frame (§9.10.12) whose `value` carries a segment of the identity's key-event log. Assemble the chain, recompute the identifier from its inception event, verify every event, and derive the key state from the latest state-carrying event (§9.6.1). A relying party that holds no prior chain for the identity reads at least `FIRST_CONTACT_FLOOR` node-list entries, counted by distinct canonical URL, each read to exhaustion and each serving a valid chain (`09-security-model.md` §9.7.4.2 R11). For SCPID verification, a resolved key state MUST be cached for no more than 300 seconds. The general caching policy of `09-security-model.md` §9.10.7 (24h/7d) does NOT apply to SCPID verification — authentication requires current key state.

2. **Reading the key from the key state.** The key state lists every key `Current` at the adopted position, by role and by condition, and lists no other key (`09-security-model.md` §9.7.4.2 definitions). Match `signing_key_id` to the role the key state names, confirm the key state lists that key `Current`, and read its 2,689-byte public key from the event that installed the `key_id` the state lists. A relying party needing an earlier key's condition replays the log instead (`09-security-model.md` §9.7.4.2 R8). It parses no identity document and needs none, because the protocol publishes an identity's keys in the key-event log alone (ADR-063, the inception-derived key-event-log identity substrate).

3. **Signature verification.** Reconstruct `signed_bytes` per §3.11.3, whose preimage takes the identifier as UTF-8 bytes in the text form §3.1 fixes: concatenate the domain separator `"SCP-DID-AUTH-V1:"`, length-prefixed identifier, length-prefixed `signing_key_id`, raw 32-byte `nonce`, length-prefixed `audience`, and 8-byte big-endian `signed_at`. Verify the composite signature over that concatenation as RFC 10073 states for `id-MLDSA87-ECDSA-P384-SHA512`, with the context string `SCP-ACTIVE-SIGNATURE-V1`: both the ML-DSA-87 part and the P-384 part must verify, and a high `s` is refused (`09-security-model.md` §9.5). A library that offers ML-DSA-87 with a context string and ECDSA on P-384 suffices, because the composite is a fixed combination of the two.

4. **Nonce management.** Store issued nonces with their `expires_at`. Reject duplicates. Prune expired entries. For distributed deployments, use a strongly-consistent store or HMAC-based nonce generation (§3.11.6).

No SCP SDK, no MLS, and no context management. The verification path is: two node QUERYs, the chain verification of §9.6.1, one JSON parse, and one composite signature verify.
