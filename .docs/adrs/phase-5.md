# Phase 5 Architecture Decision Records — Media, Apple Platform, Swift SDK

**Date:** February 23, 2026
**Phase goal:** Real-time media transport, Apple platform, Swift SDK.
**Timeline:** Weeks 17-20
**Dependencies between ADRs:**

```
Phase 1-4 ADRs
       |
       ├── ADR-024 (Media) <── ADR-001 (MLS), ADR-018 (TTL/Ceiling)
       ├── ADR-025 (Apple) <── Phase 1-2 Rust + ADR-021 (UniFFI)
       └── ADR-026 (Swift) <── ADR-021 (UniFFI) + ADR-025 (Apple)
```

Build order: ADR-024 (depends on Phase 1-4) --> ADR-025 (depends on Phase 1-2 Rust + ADR-021) --> ADR-026 (depends on ADR-021 + ADR-025)

---

## ADR-024: Real-Time Media Transport

**Status:** Accepted

### Context

Spec §10.9.1 specifies a delegated media model. SCP governs membership, signaling, and key material. WebRTC handles actual media transport. This separation means contexts support voice/video without the protocol becoming a media transport. The key insight: MLS already provides a secure group key agreement mechanism. MLS key export (RFC 9420 §8) derives DTLS-SRTP keys for WebRTC, binding media session security to context group membership.

### Decision

Implement `scp-media/` crate. Delegated model: context provides identity + trust + governance + MLS-derived key material. Media flows over WebRTC/DTLS-SRTP. Signaling (SDP offers/answers, ICE candidates) goes through SCP as standard encrypted governed messages. No media data touches SCP relays.

### Rationale

- **Delegated over integrated:** SCP is a social protocol, not a media transport. Building media routing into SCP relays would make relays complex, high-bandwidth, and expensive. Delegating to WebRTC (purpose-built for media) keeps SCP relays as simple dumb pipes for encrypted messages.
- **MLS key export for media security:** MLS provides `exporter()` (RFC 9420 §8) which derives application-specific keys from the group state. Using this for DTLS-SRTP means media session keys are cryptographically bound to context membership — only current epoch members can derive them. Member removal triggers MLS epoch advance, which automatically invalidates prior media keys.
- **Signaling as governed messages:** SDP offers, answers, and ICE candidates flow as standard SCP messages — encrypted, authenticated, governed by context, recorded in event log. This means media session initiation is subject to the same capability checks as any other context action.
- **No media through relays:** Media frames flow peer-to-peer or through WebRTC SFU (Selective Forwarding Unit) using DTLS-SRTP. SCP relays never see or route media data. This keeps relay requirements minimal and avoids bandwidth costs.

### Implementation

- **Language:** Rust
- **Crate:** `scp-media`
- **WebRTC:** Platform-specific integration (webrtc-rs for native, browser WebRTC API for WASM)

### Dependencies

- **ADR-001 (MLS):** MLS key export (RFC 9420 §8) derives media session keys.
- **ADR-008 (Context Lifecycle/Capability Ceiling):** Media session initiation requires `media.*` capability in context ceiling.
- **ADR-009 (Roles/Capability Ceiling):** Media capabilities checked against context ceiling before session start.

### Acceptance Criteria

1. **Key types:**

```rust
pub struct MediaSession {
    pub session_id: String,
    pub context_id: ContextId,
    pub participants: Vec<[u8; 32]>,
    pub capabilities: Vec<MediaCapability>,
    pub state: MediaSessionState,
    pub started_at: u64,
}

pub enum MediaCapability {
    Voice,        // maps to ceiling entry media.voice
    Video,        // maps to ceiling entry media.video
    ScreenShare,  // maps to ceiling entry media.screenShare
}

pub enum MediaSessionState {
    Initiating,
    Active,
    Ended,
}

pub enum SignalingMessage {
    Offer(SessionDescription),
    Answer(SessionDescription),
    IceCandidate(Candidate),
    SessionEnd,
}

pub struct SessionDescription {
    pub sdp: String,
    pub sender_did: [u8; 32],
}

pub struct Candidate {
    pub candidate: String,
    pub sdp_mid: Option<String>,
    pub sdp_mline_index: Option<u16>,
    pub sender_did: [u8; 32],
}

pub struct MediaKeyMaterial {
    pub dtls_srtp_keys: Vec<u8>,
    pub epoch: u64,
    pub context_id: ContextId,
}
```

2. **MLS key export:**
   - Derive media session keys via MLS exporter (RFC 9420 §8, spec §10.9.1).
   - Keys are bound to context group state — only current epoch members can derive.
   - `export_media_keys(mls_group, label, context, length) -> MediaKeyMaterial`.

3. **Epoch-based key invalidation:**
   - Only current MLS group members can derive media keys.
   - Member removal triggers MLS epoch advance which invalidates prior media keys.
   - Receivers must re-derive keys after each epoch advance.

4. **Capability ceiling check:**
   - Media session initiation requires corresponding `media.*` capability in context ceiling.
   - `check_media_capability(context, capability) -> Result<(), MediaError>`.
   - Rejected if ceiling doesn't include the requested media type.

5. **Signaling via SCP messages:**
   - SDP offers/answers and ICE candidates flow as standard SCP messages.
   - Encrypted, authenticated, governed by context, recorded in event log.
   - Signaling messages use a dedicated `MessageType::Signaling` variant.

6. **Session teardown:**
   - Member removal from context invalidates their media session keys via MLS epoch advance.
   - Explicit `SessionEnd` message for graceful teardown.
   - `end_media_session(session_id) -> Result<(), MediaError>`.

7. **No media through SCP relays:**
   - Media frames flow peer-to-peer or through WebRTC SFU using DTLS-SRTP with MLS-derived keys.
   - SCP relays handle only signaling messages (small, infrequent).

8. **Session metadata in event log:**
   - Participants, start time, end time, capabilities used recorded in context event log.
   - Used for participation record derivation (ADR-017).

### Scope

**Files (~4):**

| File | Purpose |
|------|---------|
| `mod.rs` | Module root, `MediaSession`, `MediaCapability`, `SignalingMessage`, re-exports |
| `keys.rs` | `export_media_keys`, `MediaKeyMaterial`, MLS exporter integration |
| `session.rs` | Session lifecycle: initiate, join, end. Capability ceiling checks |
| `signaling.rs` | `SessionDescription`, `Candidate`, signaling message construction and routing |

WebRTC library integration is platform-specific (webrtc-rs for native, browser WebRTC API for WASM).

**Estimated functions:** ~12 public functions, ~8 internal helpers.

---

## ADR-025: Apple Platform Adapter

**Status:** Accepted. **Amended:** 2026-09-10 (the P-256 curve ruling and the passkey root custody ruling) and 2026-09-27 (the device-attestation binding and offline verification, the bind and byte-count requirements of `AppleStorage`, and the typed `ScpError` the adapter throws when App Attest is unavailable) and 2026-09-28 (the adapter handing `challenge` to `attestKey` unchanged and rejecting a `challenge` that is not 32 bytes before it generates a key or calls Apple, the 32-byte `requestHash` check of `assertRequest`, and the Rust core, not the adapter, publishing the attestation object and stripping `receipt`) and 2026-09-29 (SCP-307, `derivePseudonym` returns the pseudonym point; acceptance criterion 4: the `registerPush` name, the token bytes and `ScpError` of `ApplePushProvider`, the fixed wake signal its `handleNotification` returns, its rejection of received bytes that differ from the permitted payload by more than JSON whitespace outside string literals, its conformance to the UniFFI `PushProvider` protocol, and the §10.7 quotation in place of the paraphrases in the Decision's push-notifications paragraph and criterion 4's opacity item; acceptance criterion 3: the adapter running its App Attest calls one at a time, each bounded at 25 seconds with `SCP-ATTEST-9027` on expiry, discarding an answer that arrives after the bound, and releasing a cancelled caller) and 2026-10-03 (acceptance criterion 3: the adapter's attestation record, the `SCP-ATTEST-9021` an `attest` on a recorded key throws without calling Apple, and the key each App Attest error keeps or discards, with codes `SCP-ATTEST-9022` through `SCP-ATTEST-9024`) and 2026-10-04 (acceptance criterion 3: the key probe that follows an `attestKey` answer of `DCErrorInvalidKey`, the code each probe answer throws, and the replacement key an `attest` generates and attests when the stored key carries an attestation record; acceptance criteria 7 and 10 and the Scope row of `AppleDeviceAttestation.swift`; and the Context, File layout, Scope and Dependencies sentences that said the Swift providers implement their UniFFI callback interfaces and are passed into the Rust engine). The 2026-09-10 amendment, the 2026-09-29 SCP-307 amendment and the 2026-09-27 amendment follow, in that order; the 2026-09-28 changes are edits to the 2026-09-27 amendment, which marks them in its closing note, and to the `attest` and `assertRequest` items of acceptance criterion 3; the 2026-09-29 changes are edits to the Decision's push-notifications paragraph, to the `registerPush`, `handleNotification` and opacity items of acceptance criterion 4, the new `PushProvider` conformance item, and the call-ordering item of acceptance criterion 3, each of which marks its own; the 2026-10-03 changes are the new key-lifecycle item and an edit to the call-ordering item of acceptance criterion 3, each of which marks its own; the 2026-10-04 changes are edits to the call-ordering and key-lifecycle items of acceptance criterion 3, to acceptance criteria 7 and 10, to the Scope table, to the Context's UniFFI paragraph, to the File layout table and to the Dependencies list, each of which marks its own. The 2026-10-10 changes (SCP-307, a key's role is fixed at generation) are edits to step 1 of the compromise recovery list and to the `generateKeypair` item of acceptance criterion 1, each of which marks its own. The 2026-10-10 custody request vocabulary changes are the amendment of that name below and edits to the ADR-026 item of the Dependencies list and to acceptance criterion 6, each of which marks its own. The 2026-10-11 changes (`AppleKeyCustody` conforms to the UniFFI `KeyCustodyProvider` protocol) are edits to the custody request vocabulary amendment, to the Context's UniFFI paragraph, to the File layout table, to the ADR-021 item of the Dependencies list and to the conformance item of acceptance criterion 4, each of which marks its own. The 2026-10-12 changes (the per-platform wake signal of `10-infrastructure-and-self-hosting.md` §10.7.1 step 5, the parsed-dictionary receipt rule, and the push call order) are the amendment of that name below and edits to the Decision's push-notifications paragraph, to the code block's `ApplePushProvider` comment, to the `handleNotification` and relay items of acceptance criterion 4, to the new call-order item of acceptance criterion 4, and to the `ApplePushProvider` test item of acceptance criterion 7, each of which marks its own. The 2026-10-19 changes (the platform signer of `09-security-model.md` §9.5 on an Apple platform without a Secure Enclave, the per-key custody record, and the Rust bridge converting a host signature to raw low-s) are edits to the Context's Secure Enclave paragraph, to the key custody item of the What This ADR Will Decide list, to the Decision's key custody paragraph, to the rationale's Secure Enclave paragraph, to the biometric gating section's closing note on issue #392, its biometric-enhancement paragraph, its `custodyType` reporting paragraph, the two SCP rows of its industry comparison and its `.required` summary, to the key destruction note, to the file-tree comment, to the key sample of the code block (its comment and its access-control `guard`), to the `generateKeypair` (its operations and its failures), `sign`, `dhAgree`, `derivePseudonym` and `custodyType` items of acceptance criterion 1, to acceptance criterion 8, and to the `AppleKeyCustody.swift` row of the Scope table, each of which marks its own. The 2026-10-20 change (SCP-307 criterion 37, the adapter's key types are `ed25519`, `p256` and `hpke-p256`) is the amendment of that name below. The 2026-10-25 change (story PUSH-015 exports `push_enable(provider, platform)`, `push_disable` and `push_handle_wake`, the first two return each relay's result and throw `SCP-TRANS-5104` until story PUSH-037) is an edit to the call-order item of acceptance criterion 4, which marks its own.

**Amendment (2026-09-10 — every SCP key is ECDSA on P-256, and root custody defaults to a passkey).** ADR-063, inception-derived self-certifying identity over a key-event log, carries the curve ruling in §The curve and the root's custody, which names §9.5 of `09-security-model.md` as the home of its reason, and carries the provenance of the curve it superseded in §Alternatives considered. `09-security-model.md` §9.7.4.1 item 4 states the passkey default. This ADR's Context named the Secure Enclave's P-256-only support as "the key constraint shaping this ADR" and called it "not a limitation the protocol can design around". That sentence inverted cause and effect: Apple fixed the hardware and SCP chose the curve. Three consequences for this ADR, each written into the text below. The Secure Enclave now holds SCP operational signing keys on Apple platforms, so the Rationale's "Why Keychain … not Secure Enclave" argument is withdrawn. Acceptance criterion 8, which forbade `AppleKeyCustody` from generating or using a Secure Enclave key for SCP signing, is inverted and restated. The root member is held by a passkey through Apple's passkey provider, so no Keychain generic-password item holds it.

**Amendment (2026-09-29 — SCP-307).** When `AppleKeyCustody` implements the UniFFI `KeyCustodyProvider` (ADR-021, as its 2026-09-29 amendment states), `derivePseudonym` returns the 33-byte compressed pseudonym point rather than the `PseudonymKeypair` below, and stores no pseudonym key.

**Amendment (2026-09-27 — App Attest binds the identifier, the context and its challenge, and a peer verifies the attestation offline).** `09-security-model.md` §9.3.1, reading a device attestation, owns the construction and the reader's procedure, and this ADR carries them into the Apple adapter. Three consequences, each written into the text below. First, `clientDataHash` is the binding digest `D = SHA-256("SCP-DEVICE-ATTESTATION-V1:" ‖ BE32(56) ‖ identifier_text ‖ BE32(n) ‖ context_id ‖ challenge)`, where `identifier_text` is the identifier's `scp:` text form, `context_id` is the UTF-8 bytes of the context's id, and `challenge` is the context's 32-byte `device_attestation_challenge`. That replaces both earlier inputs this ADR carried: the Decision's `SHA-256(challenge || deviceID)` and acceptance criterion 3's `SHA-256(clientDataJSON)`, which disagreed with each other and named no identifier. App Attest therefore writes `SHA-256(authData ‖ D)` as the credential certificate's nonce. The Rust core computes `D` and passes it to the adapter as the shipped trait's `challenge`, and the adapter hashes no identifier. Second, no relay and no Apple endpoint verifies the attestation. The Rust core publishes the attestation object in an `ScpDeviceAttestation` service-record entry, and every reader verifies offline the certificate chain to Apple's App Attestation Root CA at the credential certificate's `notBefore`, the context's maximum age, the nonce, the key ID, the App ID, the counter, the AAGUID, the platform path the certificate's extensions select, the `aclBlob` on the macOS path, and the `apple_validation_category_01` and `apple_bundle_version_01` extensions. The Rust core strips `receipt` from the attestation object before publishing, because no peer can use it, and the SDK re-attests before the entry passes the context's `device_attestation_max_age_secs`. Assertions carry the assertion digest `A = SHA-256("SCP-DEVICE-ASSERTION-V1:" ‖ BE32(len(m)) ‖ m)` as their client data, so no assertion input equals a `D`. Third, an unsupported device and a simulator publish no entry, so the synthetic software-only token this ADR once decided is withdrawn, as the no-dev-stand-in tenet of `AGENTS.md` requires. A reader returns `Rejected{MalformedToken}` for a placeholder token. The shipped `AppleDeviceAttestation` hands App Attest a 32-byte `challenge` unchanged, rejects a `challenge` of another length, reads no `device_id`, and throws on an unsupported device instead of returning the synthetic token; story SCP-095 of `.docs/prds/main.json` stands in progress until every requirement of acceptance criterion 3 holds, in the adapter and in the Rust core. No Rust code meets the requirements that fall outside the adapter, because no Rust code yet holds or calls the `DeviceAttestationProvider` callback: nothing computes `D`, passes `D` to `attest`, publishes the attestation object, strips `attStmt.receipt` from it, re-attests before the credential certificate's `notBefore` plus the context's `device_attestation_max_age_secs`, computes the assertion digest `A`, or passes `A` to `assertRequest`. Story SCP-316, still pending, specifies the reader, and no code verifies a device attestation yet. The adapter carries no verifier, because the maintainer ruled on 2026-09-26 that reading-side verification belongs to the keri workstream. (Edited 2026-09-28. This amendment previously said the adapter publishes the attestation object and strips `receipt`, which `09-security-model.md` §9.3.1 ("What the owner's SDK does") assigns to the SDK rather than the adapter. It also said the adapter still builds the JSON document, passes no 32-byte `challenge` to App Attest unchanged, rejects no `challenge` of another length, and writes `device_id` into the JSON document it hashes.)

**Amendment (2026-12-19 — no context weighs device attestation at admission yet).** `00-open-questions.md` "Context sybil policy: wire form, challenge carrier and admission rule" holds the `ContextSybilPolicy` struct, the carrier of a context's device-attestation challenge, and the admission rule that consumes a verified signal. Until it is settled, context creation accepts no sybil policy, `ContextParams` has no field for one (`05-contexts.md` §5.12.3.5), and no context weighs device attestation at admission. The adapter's construction above stands; no context yet supplies the `device_attestation_challenge` it binds.

**Amendment (2026-10-10 — the custody request vocabulary).** `03-identity.md` §3.2.2 defines the two values a caller passes to create an identity, `encrypted_file` and `os_keystore`, and Alec accepted that vocabulary on 2026-08-28. A caller reaches `AppleKeyCustody` with `os_keystore`, by passing it as the `KeyCustodyProvider` of `identity_create_with_custody`, and the identity handle then reports `os_keystore`. That path requires `AppleKeyCustody` to conform to the UniFFI `KeyCustodyProvider` protocol, and it does. (Amended 2026-10-11; this sentence previously ended "which, as the Context's 2026-10-04 amendment records, it does not yet do".) This ADR wanted a platform adapter that a custody request selects, and the `os_keystore` path is that selection, so §3.2.2 satisfies this ADR and does not supersede it. The string `"platform"` that the Dependencies list and acceptance criterion 6 named is not a request value, and §3.2.2 has every bridge answer it with `SCP-VALID-7005`. `os_keystore` promises no hardware backing, because which keys the host store holds in hardware depends on the key and the provider (§3.2.2).

**Amendment (2026-10-12 — the wake signal per platform, the parsed-dictionary receipt rule, and the push call order).** Before this amendment, step 5 of `10-infrastructure-and-self-hosting.md` §10.7.1 fixed the relay's push payload as one platform-neutral byte string, and this ADR fixed the APNs payload as `{"aps": {"content-available": 1}}`. Both texts claimed to define the exact bytes the relay sends to APNs, and the two byte strings differed. iOS wakes a background app only for a payload that carries `aps.content-available`, so the §10.7.1 text was wrong for APNs. §10.7.1 step 5 now holds a wake-signal table with one request per platform, and this ADR cites that table instead of restating the bytes. Acceptance criterion 4 also made `handleNotification` compare the received bytes with the permitted payload, allowing only JSON whitespace between tokens. iOS hands the app a parsed `userInfo` dictionary in `application(_:didReceiveRemoteNotification:fetchCompletionHandler:)` and never the bytes the relay sent, so no code on the real delivery path could run that byte comparison. The push workstream decided on 2026-10-12 that the device accepts an APNs wake only when the parsed dictionary has exactly the key `aps`, and `aps` has exactly the key `content-available` with the value 1; §10.7.1 step 5 states that rule as the APNs device receipt rule, and criterion 4 applies it. The ADRs never stated which side starts each push path, so criterion 4 now states the call order of the UniFFI `PushProvider` callback: the app calls the Rust core, and the Rust core calls the provider.

**Amendment (2026-10-20 — SCP-307 criterion 37, the adapter's key types are `ed25519`, `p256` and `hpke-p256`).** `AppleKeyCustody` holds three key types: Ed25519 keys in the Keychain, and P-256 signing and HPKE P-256 keys in the Secure Enclave or, where none exists, the platform signer of `09-security-model.md` §9.5. The X25519 custody type and its `dh_agree` path are removed under SCP-307 criterion 37, as ADR-021's 2026-10-20 amendment records for every bridge: `KeyType` has no `x25519` case, and `dhAgree` agrees only on an HPKE P-256 key. A Keychain item whose recorded type the adapter does not know is still destroyed by `destroyKey`, which removes whatever the id names.

### Context

SCP's platform adapter layer (ADR-006) defines four traits: `KeyCustody`, `DeviceAttestation`, `Push`, and `Storage`. Phase 1-2 provided in-memory implementations for testing. The Apple platform adapter provides production implementations for iOS and macOS using Apple's hardware security APIs.

**Apple's Secure Enclave performs P-256 key operations and no others**, and since the curve ruling of 2026-09-10 every SCP key is a P-256 key, so the enclave holds every SCP operational signing key on an iOS or macOS device that has one. `AppleKeyCustody` generates each such key inside the Secure Enclave, or in the platform signer of `09-security-model.md` §9.5 where none exists, and the private bytes never leave the signer that holds them (amended 2026-10-19; this sentence previously said the enclave holds every key on iOS and macOS and named no other signer). Until 2026-09-10 this ADR read the same hardware fact in the opposite direction, and the amendment above records who changed it and when.

The root member follows a different substrate again: `09-security-model.md` §9.7.4.1 item 4 makes a passkey the default root custody, which on Apple platforms is the system passkey provider rather than a Keychain generic-password item or an enclave key this adapter creates. §17.8 of the persistence spec names the Secure Enclave and the passkey in its Apple row. Android reaches the same hardware floor from API 23 (ADR-027, the Android platform adapter).

The Apple adapter is implemented in Swift. (Amended 2026-10-04; this paragraph previously read "The UniFFI bridge (ADR-021) exposes platform traits as callback interfaces. Swift implementations of `KeyCustodyProvider`, `StorageProvider`, and `PushProvider` are passed into the Rust engine at initialization. This means the Apple adapter is implemented in Swift and bridged into Rust through UniFFI's callback interface mechanism — not as a Rust implementation of the traits.". `AppleStorage` and `ApplePushProvider` do not conform to their callback interfaces, and `AppleKeyCustody` conforms to `KeyCustodyProvider`. Amended 2026-10-11; this sentence previously named `AppleKeyCustody` among the adapters that do not conform.)

### What This ADR Will Decide

- Key custody implementation: P-256 operational signing key generation in the Secure Enclave, or in the platform signer of `09-security-model.md` §9.5 where none exists (amended 2026-10-19; this item previously named the Secure Enclave alone), Keychain item storage for the material the enclave cannot hold, and the passkey provider for the root member.
- Device attestation implementation: App Attest (`DCAppAttestService`) for hardware-backed device attestation on iOS/macOS.
- Push notification implementation: APNs with opaque payloads per §10.7.
- Storage implementation: SQLCipher with Keychain-protected key derivation + `NSFileProtectionCompleteUntilFirstUserAuthentication` on iOS.
- Keychain access group and protection class selection.
- NSFileProtection level selection and rationale.
- Key destruction attestation for ephemeral context close (§9.15).

### Decision

Implement the Apple platform adapter in Swift (`bindings/swift/Sources/SCP/Platform/`) as four Swift classes conforming to the UniFFI callback interfaces defined in `scp.udl` (ADR-021). The adapter is injected into the Rust engine at SDK initialization via UniFFI callback interface binding.

**Key custody:** `AppleKeyCustody` generates each P-256 operational signing key inside the Secure Enclave through `SecKeyCreateRandomKey` with `kSecAttrTokenIDSecureEnclave`, or in the platform signer of `09-security-model.md` §9.5 where none exists, a permanent Security-framework `SecKey` without `kSecAttrTokenID`, and that signer performs every signature and every ECDH agreement on the key; acceptance criterion 8 states how the adapter chooses between them (amended 2026-10-19; this paragraph previously named the Secure Enclave alone). Neither signer's private bytes leave it through the adapter, so no code path exports them and none crosses the Swift/Rust FFI boundary. The Keychain holds the enclave key references and the material the enclave cannot hold, as generic password items with `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` protection, tagged with a `scp.key.<key_id>` label and access group `$(AppIdentifierPrefix).dev.limn.scp`. The root member is held by the system passkey provider and this class neither generates nor stores it.

**Device attestation:** `AppleDeviceAttestation` uses `DCAppAttestService` (App Attest). A Secure Enclave-backed P-256 key is generated via `generateKey(completionHandler:)`. Attestations are requested via `attestKey(_:clientDataHash:completionHandler:)` where `clientDataHash` is the binding digest `D` of `09-security-model.md` §9.3.1, which the Rust core computes over the identifier's `scp:` text form, the context id and the context's `device_attestation_challenge` and passes to the adapter as `challenge`. Assertions are generated via `generateAssertion(_:clientDataHash:completionHandler:)` for subsequent operations, over the assertion digest `A` of §9.3.1. The Rust core is to publish the attestation object the adapter returns in an `ScpDeviceAttestation` service-record entry, though no Rust code yet holds or calls the `DeviceAttestationProvider` callback, as the 2026-09-27 binding amendment above records; each reader verifies it offline against Apple's App Attestation Root CA under §9.3.1. On simulator and in environments where App Attest is unavailable, `attest()` and `assertRequest()` throw `ScpError.Identity` carrying code `SCP-ATTEST-9019`, the adapter mints no token, and the SDK publishes no entry. App Attest is unavailable when `isSupported` is `false` or when `generateKey`, `attestKey` or `generateAssertion` answers with `DCError.featureUnsupported`.

**Push notifications:** `ApplePushProvider` wraps UNUserNotificationCenter and registers with APNs via `UIApplication.registerForRemoteNotifications()` / `NSApplication.registerForRemoteNotifications()`. The relay sends the APNs request of the wake-signal table in `10-infrastructure-and-self-hosting.md` §10.7.1 step 5, a silent push whose body carries no field beyond `aps.content-available`. (Amended 2026-10-12; this sentence previously read "The APNs payload is strictly opaque per §10.7: `{"aps": {"content-available": 1}}` with no additional fields.") A content-available notification (silent push) wakes the app. The app then connects to its relay set and pulls all pending encrypted envelopes. `10-infrastructure-and-self-hosting.md` §10.7 states: "Push payloads MUST contain a wake signal and nothing else. No context ID, no sender identifier, no message preview, no metadata of any kind." (Amended 2026-09-29; this paragraph previously read "No context ID, sender identifier, message preview, or other metadata is included in the payload." in place of the §10.7 quotation.) Apple/Google learn only that the device received a notification at a specific time.

**Storage:** `AppleStorage` wraps a SQLCipher-encrypted SQLite database (`rusqlite` with `bundled-sqlcipher` feature, bridged via UniFFI). The encryption key is a 32-byte secret stored in Keychain with `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`. The SQLite database file itself carries `NSFileProtectionCompleteUntilFirstUserAuthentication` (iOS only), which allows background processing while the device is locked after first unlock. On macOS, file-level protection is not applicable.

### Rationale

**Why the Secure Enclave holds the operational signing keys:**
The Secure Enclave is a coprocessor that generates P-256 keys and performs signature and ECDH operations on them without releasing the private bytes. Every SCP key is a P-256 key since 2026-09-10, so the enclave holds each operational signing key wherever one exists and the strongest custody Apple offers is the one SCP uses; on an Apple platform without one, the platform signer of `09-security-model.md` §9.5 holds it (amended 2026-10-19; this sentence previously ended at "the one SCP uses"). Until that ruling this section argued the reverse from the same hardware fact, because SCP then signed with a curve the enclave does not implement; the amendment at the head of this ADR records why that argument rested on a curve choice rather than on the hardware.

**Why App Attest for device attestation (not manual P-256):**
App Attest is Apple's supported API for hardware-backed device attestation. It uses a Secure Enclave-backed P-256 key under the hood and ties the attestation to the device, the app, and the Apple App Attest service. Using App Attest means the protocol gets Secure Enclave security for attestation without managing P-256 keys manually. The alternative — manual P-256 Secure Enclave key management for attestation — would require building and operating an attestation verification service from scratch. App Attest provides this at no infrastructure cost.

**Why `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` for Keychain protection:**
This protection class allows Keychain access when the device is locked, as long as the device has been unlocked at least once since boot. This is necessary for SCP background operations — processing incoming messages, maintaining relay connections, responding to push notifications — which all run while the device may be locked. `kSecAttrAccessibleWhenUnlocked` (stricter) would break background processing. `kSecAttrAccessibleAlways` (weaker) is deprecated and provides no meaningful security boundary. `ThisDeviceOnly` prevents iCloud Keychain backup, ensuring keys remain bound to the device.

**Why `NSFileProtectionCompleteUntilFirstUserAuthentication` for the SQLite file:**
Same rationale as the Keychain protection class: background processing requires file access when the device is locked after first unlock. `NSFileProtectionComplete` (stronger) encrypts the file with the user's passcode key and makes it inaccessible while the device is locked — this breaks background message processing. `NSFileProtectionCompleteUntilFirstUserAuthentication` provides strong encryption while enabling the background operations SCP requires.

**Why the adapter is in Swift (not Rust):**
Apple's Keychain, App Attest, and APNs APIs are Objective-C/Swift frameworks (`Security.framework`, `DeviceCheck.framework`, `UserNotifications.framework`). Calling them from Rust requires either direct FFI or an intermediate Swift layer. UniFFI's callback interface mechanism provides a clean, type-safe boundary: Swift implements the trait, Rust calls it through the generated bridge. This is exactly the pattern ADR-021 established. Implementing the adapter in Swift keeps Apple-specific code in the Swift SDK where it belongs and eliminates a raw Objective-C FFI layer in Rust.

**APNs opacity (§10.7):**
Silent push (`content-available: 1`) is the only APNs payload format that satisfies the opacity requirement. Alert notifications (`alert` payload) would include a visible notification with text, exposing context activity to both Apple and potentially the device lock screen. Silent push wakes the app in background with zero user-visible metadata. The SCP engine handles everything after wake.

### Biometric gating

**Amendment (2026-03-08, #392):** `AppleKeyCustody` supports optional biometric authentication (Face ID / Touch ID) gating for key access operations. This is controlled by the `BiometricPolicy` parameter at initialization time.

**Why biometric gating, not Secure Enclave key custody:**
Issue #392, the Secure Enclave key-custody request, asked for enclave-backed key custody. An agent closed it on the finding that the enclave performs P-256 operations and cannot generate, import, or operate on an Ed25519 or X25519 key, and Alec reopened it for research that never happened. The curve ruling of 2026-09-10 removed the mismatch that closure rested on, and the Key-custody paragraph above now places every operational signing key in the enclave, or in the platform signer of `09-security-model.md` §9.5 where none exists (amended 2026-10-19; this sentence previously ended at "in the enclave"). This section survives because biometric gating is a separate control that outlives the curve change.

**The biometric enhancement** adds a second factor: the enclave, or the platform signer of `09-security-model.md` §9.5 where none exists, holds the key material, and biometric authentication gates each use of it (amended 2026-10-19; this sentence previously named the enclave alone). Signal and WhatsApp hold Curve25519 keys in the Keychain because their protocols use that curve, so the enclave cannot hold them; SCP reaches enclave custody because it uses the curve the enclave implements.

**Policy options:**
- `BiometricPolicy.none` (default): Keys use `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`. No biometric prompt. Background operations work while the device is locked. This is the existing behavior.
- `BiometricPolicy.required`: Keys are stored with `SecAccessControl` using `.biometryCurrentSet` and `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`. Face ID / Touch ID is required before `sign`, `dhAgree`, or `derivePseudonym` can access key material. `publicKey` and `destroyKey` do not require biometric authentication.

**`.biometryCurrentSet` vs `.biometryAny`:**
`.biometryCurrentSet` ties key access to the specific set of biometrics enrolled at key creation time. If a new fingerprint is enrolled or Face ID is reset, existing keys become inaccessible -- the Keychain returns `errSecAuthFailed`. This naturally triggers the compromise recovery flow (Section 9.12) since the biometric identity changed. `.biometryAny` would allow newly enrolled biometrics to access existing keys, which weakens the security model.

**Protection class change under biometric policy:**
When biometric gating is active, the protection class changes from `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` to `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`. This is required because `SecAccessControl` with biometric flags needs the stricter protection class -- background access while locked is incompatible with biometric authentication (the user cannot authenticate while the device is locked). Applications using `.required` must handle this constraint: background SCP operations (relay connections, message processing) will fail while the device is locked.

**Passcode fallback:**
If the device has no biometric hardware (e.g., older iPads, Mac mini), `.biometryCurrentSet` falls back to device passcode authentication. The key is still gated, but by passcode rather than biometric. This is standard iOS/macOS behavior -- no special handling is needed.

**`custodyType` reporting:**
`custodyType()` returns the string acceptance criterion 1 records per key at mint: `"hardware"` for a key the Secure Enclave holds, and for a key the platform signer of `09-security-model.md` §9.5 holds, `"software"` under `.none` and `"software_biometric"` under `.required` (amended 2026-10-19; this sentence previously returned `"software"` for `.none` and `"software_biometric"` for `.required` for every key). This allows the protocol engine and remote participants to understand the custody level without exposing implementation details.

**Industry comparison:**

| App | Signing key storage | SE for attestation | Biometric gating |
|-----|--------------------|--------------------|-----------------|
| Signal | Keychain (Curve25519) | No (no attestation) | Optional (app lock) |
| WhatsApp | Keychain (Curve25519) | No (no attestation) | Optional (app lock) |
| SCP (`.none`) | Secure Enclave (P-256), or the §9.5 platform signer where none exists (amended 2026-10-19) | Yes (App Attest P-256) | No |
| SCP (`.required`) | Secure Enclave (P-256), or the §9.5 platform signer where none exists (amended 2026-10-19) | Yes (App Attest P-256) | Yes (per-operation) |

SCP with `.required` on a device with a Secure Enclave provides the strongest custody model Apple platforms offer: the private key never leaves the Secure Enclave (or, where none exists, the platform signer of `09-security-model.md` §9.5, which reports `"software_biometric"`; amended 2026-10-19), a biometric gate stands in front of each use of it, and App Attest supplies hardware-backed device attestation.

### Amendment (2026-09-27): the adapter throws a typed `ScpError` when App Attest is unavailable

**What this amendment changes.** The Decision's "Device attestation" paragraph ended: "On simulator and in environments where App Attest is unavailable, the adapter publishes no entry and returns an error to its caller." Before the 2026-09-27 binding amendment at the head of this ADR, that paragraph ended: "On simulator and in environments where App Attest is unavailable, the adapter falls back to a software-only attestation with `method: .softwareOnly`." Acceptance criterion 3 once required `verify(token:)` to check "that the attestation bytes are non-empty and the key ID is present," and required the unavailable-service path to return "a synthetic token with `method: .softwareOnly`. Does not crash or throw; the caller receives a valid (but software-only) token." The binding amendment deleted the software-only fallback from the Decision, and it had acceptance criterion 3 throw `PlatformError.attestationUnavailable`, a case the shipped `PlatformError` enum does not carry. This amendment rewrites the Decision's closing sentence and acceptance criterion 3 so that `attest()` and `assertRequest()` throw `ScpError.Identity` carrying `SCP-ATTEST-9019`, which `AttestationError.unsupported` maps to, when App Attest is unavailable, because the UniFFI `DeviceAttestationProvider` callback declares `ScpError` as its error type and UniFFI panics on the Rust side when a callback throws any other type. The adapter's `verify(token:)` method, which returned `true` for every non-empty token, is deleted, because the maintainer ruled on 2026-09-26 that reading-side verification belongs to the keri workstream. §9.3.1 of `09-security-model.md` holds the criterion a reader applies to an App Attest attestation object. The two paragraphs below record why the superseded software-only clauses could not stand.

**Provenance of the superseded clauses.** On 2026-07-16 at 17:48 the maintainer granted the software-only fallback as a *"transient exemption but comment well"*, after establishing the premise *"oh is this hardware custody/identity"*. That premise placed device attestation inside the hardware-and-keychain family whose production backend the project had already deferred, on the reading that device attestation means App Attest or Play Integrity — hardware-backed — and that the capability fails closed while the hardware backend is unavailable. The shipped clauses did not fail closed: they minted a token on the unavailable-service path and specified a verifier that accepted every non-empty token. This amendment records the decay of the grant's premise. The grant covered a capability that reports its own absence; the clauses specified a capability that reports a hardware-backed guarantee it does not hold.

**Why the superseded clauses cannot stand.** Three artifacts govern the unavailable-service path, and each one rules the same way.

- The builder tenet in `AGENTS.md`, "No dev/test-only stand-ins in production," names an always-succeeds verifier or attestation among the constructs that may never be reachable on a shipped production path, and requires the capability to fail closed with a typed error when the real backend is unavailable.
- §17.17.2 of the persistence-and-storage spec classifies each capability's development arm. SCP-CAPSEL-8010, the rule that every development arm is either a durability-only affordance or a security nullifier, lists attestation among the properties whose nullification makes an arm a nullifier, and §17.17.2 names device attestation among the capabilities the classification binds. SCP-CAPSEL-8001, the rule that selection fails closed, forbids reaching a development arm as a degradation path from an unsatisfiable production selection, and the `isSupported == false` path is that degradation path. SCP-CAPSEL-8012, the rule that nullifier arms are provably absent from shipped production artifacts, then bars the software-only arm from the shipped adapter.
- §16.12.4 of the test-infrastructure spec defines `attestation_conformance!()` with an `invalid_token_rejected` case that fabricates a token and asserts `verify` returns `false`. That macro states what this project expects of every device-attestation verifier, so a verifier that accepted every non-empty token, a fabricated one included, contradicted an expectation this project had already written down.

**What this amendment does not change.** `KeyDestructionAttestation.method = .softwareOnly` for Keychain-backed keys, specified under "Key destruction attestation (§9.15)" and in acceptance criterion 9, is a different mechanism and stands unchanged. That field reports the trust level of a destruction the adapter actually performed, and §9.15 of the security-model spec defines software-only as one of three recorded levels that the protocol carries as metadata without gating on it. Reporting a real destruction at its real trust level asserts nothing false, which is what separates it from a minted attestation token.

### Implementation

- **Language:** Swift 6.2+
- **Platforms:** iOS 17+, macOS 14+
- **Frameworks:** `Security.framework` (Keychain), `DeviceCheck.framework` (App Attest), `UserNotifications.framework` (APNs)
- **Module:** `bindings/swift/Sources/SCP/Platform/`
- **Bridge:** UniFFI callback interfaces (`KeyCustodyProvider`, `StorageProvider`, `PushProvider`) defined in `crates/scp-ffi/uniffi/src/scp.udl` (ADR-021)

**File layout:**

| File | Purpose |
|------|---------|
| `bindings/swift/Sources/SCP/Platform/AppleKeyCustody.swift` | `KeyCustodyProvider` implementation: Keychain read/write, signing, DH agreement, pseudonym derivation, key destruction (amended 2026-10-11; from 2026-10-04 this cell omitted the opening "`KeyCustodyProvider` implementation:", because `AppleKeyCustody` did not conform to that callback interface) |
| `bindings/swift/Sources/SCP/Platform/AppleDeviceAttestation.swift` | `DeviceAttestationProvider` implementation: App Attest key generation, attestation, assertion |
| `bindings/swift/Sources/SCP/Platform/ApplePushProvider.swift` | APNs registration, opaque silent push payload, wake signal routing (amended 2026-10-04; this cell previously began "`PushProvider` implementation:", and `ApplePushProvider` does not conform to that callback interface) |
| `bindings/swift/Sources/SCP/Platform/AppleStorage.swift` | SQLCipher bridge, Keychain key derivation, `NSFileProtectionCompleteUntilFirstUserAuthentication` (amended 2026-10-04; this cell previously began "`StorageProvider` implementation:", and `AppleStorage` does not conform to that callback interface) |
| `bindings/swift/Sources/SCP/Platform/PlatformAdapter.swift` | `ApplePlatformAdapter`: aggregates the four providers, exposes `make()` factory, injects into `SCP.init()` |

**Key platform API usage:**

```swift
// AppleKeyCustody — generate a permanent P-256 key inside the Secure Enclave, or,
// where none exists, in the platform signer of 09-security-model.md §9.5: the same
// attributes without kSecAttrTokenID and without .privateKeyUsage.
// The private key never leaves its signer; the adapter keeps only its tag.
// (Amended 2026-10-19; this sample previously stored private key bytes in a
// generic-password item, which criterion 8 forbids, and force-unwrapped the
// access control.)
var cfError: Unmanaged<CFError>?
guard let access = SecAccessControlCreateWithFlags(
    nil, kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly, [.privateKeyUsage], &cfError
) else {
    throw PlatformError.custodyError("access control: \(String(describing: cfError))")
}
let attributes: [String: Any] = [
    kSecAttrKeyType as String:              kSecAttrKeyTypeECSECPrimeRandom,
    kSecAttrKeySizeInBits as String:        256,
    kSecAttrTokenID as String:              kSecAttrTokenIDSecureEnclave,
    kSecUseDataProtectionKeychain as String: true,
    kSecAttrAccessGroup as String:          "\(appIdentifierPrefix).dev.limn.scp",
    kSecPrivateKeyAttrs as String: [
        kSecAttrIsPermanent as String:      true,
        kSecAttrApplicationTag as String:   Data("scp.key.\(keyId)".utf8),
        kSecAttrAccessControl as String:    access,
    ],
]
let privateKey = SecKeyCreateRandomKey(attributes as CFDictionary, &cfError)

// AppleDeviceAttestation — generate App Attest key and attest
let service = DCAppAttestService.shared
service.generateKey { keyId, error in
    guard let keyId else { /* handle error */ return }
    // challenge is D (09-security-model.md §9.3.1), computed by the Rust core and passed through
    // DeviceAttestationProvider.attest(challenge:deviceId:); the adapter hashes no identifier.
    let clientDataHash = challenge
    service.attestKey(keyId, clientDataHash: clientDataHash) { attestation, error in
        // attestation: Data — return the raw attestation object; the Rust core strips
        // attStmt.receipt and publishes it in an ScpDeviceAttestation entry
    }
}

// ApplePushProvider — register and return opaque token
UIApplication.shared.registerForRemoteNotifications()
// Token delivered via AppDelegate.application(_:didRegisterForRemoteNotificationsWithDeviceToken:)
// APNs request sent by relay: the APNs row of the §10.7.1 step 5 wake-signal table
// (amended 2026-10-12; this comment previously restated the payload bytes)

// AppleStorage — derive SQLCipher key from Keychain secret
let keychainSecret = try keychainRead(account: "scp.db.key")
// Pass to SQLCipher via rusqlite PRAGMA key before any other operations
// connection.execute_batch("PRAGMA key = \"x'\(keychainSecret.hexEncodedString())'\"")

// iOS file protection: set before opening SQLite file
let dbUrl = applicationSupportDirectory.appendingPathComponent("scp.db")
try FileManager.default.setAttributes(
    [.protectionKey: FileProtectionType.completeUntilFirstUserAuthentication],
    ofItemAtPath: dbUrl.path
)
```

**Key destruction attestation (§9.15):**

When an ephemeral context closes, `AppleKeyCustody.destroyKey(keyId:)`:
1. Deletes the Keychain item via `SecItemDelete`.
2. Confirms deletion by attempting retrieval — verifies `errSecItemNotFound` is returned.
3. Returns `DestructionAttestation { method: .softwareOnly, confirmed: true }`.

Note: The Secure Enclave-backed P-256 key used by App Attest cannot be independently attested as destroyed by the protocol — it is managed entirely by `DCAppAttestService` and not used for SCP message keys. For an SCP P-256 key the enclave holds, `destroyKey` deletes the Keychain reference and the enclave discards the key with it; for one the platform signer of `09-security-model.md` §9.5 holds, `destroyKey` deletes the permanent `SecKey` item (amended 2026-10-19), and this adapter reports the outcome it can observe. The `KeyDestructionAttestation.method` field is set to `.softwareOnly` to be honest about this trust level per §9.15.

**Compromise recovery (§9.12):**

The `AppleKeyCustody` adapter supports all six steps of the compromise recovery protocol:
1. Key rotation: `destroyKey(oldKeyId)` + `generateKeypair(keyType, role)`, with the role of the key it replaces (amended 2026-10-10; this step previously read `generateKeypair(keyType)`).
2. MLS Update: triggered by `scp-core` after key rotation.
3. UCAN revocation: triggered by `scp-core`.
4. KeyPackage rotation: triggered by `scp-core`.
5. Contact notification: triggered by `scp-core`.
6. Identity private state re-encryption: new key available via `publicKey(newKeyHandle)`.

The adapter itself is stateless with respect to the recovery protocol — it stores key material and executes operations, but the recovery orchestration lives in `scp-core`.

### Dependencies

- **ADR-006 (Platform Abstraction):** Defines the `KeyCustody`, `DeviceAttestation`, `Push`, and `Storage` trait signatures. (Amended 2026-10-04; this item previously ended "The Apple adapter implements these.".)
- **ADR-021 (UniFFI Bridge):** Defines the callback interfaces (`KeyCustodyProvider`, `StorageProvider`, `PushProvider`) in `scp.udl`. (Amended 2026-10-04; this item previously ended "The Apple adapter implements these callback interfaces in Swift. The adapter is injected into the Rust engine via UniFFI's callback interface binding." `AppleStorage` and `ApplePushProvider` do not conform to their callback interfaces, and `AppleKeyCustody` conforms to `KeyCustodyProvider`. Amended 2026-10-11; this sentence previously named `AppleKeyCustody` among the adapters that do not conform.)
- **Phase 1-2 Rust core:** The Apple adapter is called from `scp-core` through the UniFFI bridge. Phase 1-2 must be implemented before the adapter can be exercised in integration tests.
- **ADR-026 (Swift SDK):** The Swift SDK initializes the Apple adapter and injects it into `SCP.init()`. The adapter is not directly visible to SDK consumers — it is the platform implementation a caller selects with the custody request value `os_keystore` (`03-identity.md` §3.2.2). (Amended 2026-10-10; this item previously ended "selected when `custody: "platform"` is specified".)

### Acceptance Criteria

1. **`AppleKeyCustody` — Keychain storage:**
   - `generateKeypair(keyType: KeyType, role: KeyRole) -> KeyHandle`: Records `role` (identity or operational) with the key for the key's lifetime, because only an identity key may be a pseudonym-derivation source (`09-security-model.md` §9.10.4.A) (amended 2026-10-10; this item previously took `keyType` alone). Generates a P-256 keypair in the Secure Enclave, or in the platform signer of `09-security-model.md` §9.5 where none exists (amended 2026-10-19; this sentence previously named the Secure Enclave alone), stores the key reference in Keychain with `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`, and returns an opaque handle (UUID string). Fails with `PlatformError.keychainError(OSStatus)` on Keychain failure, with `PlatformError.secureEnclaveKeyCreationFailed(OSStatus)` when the Secure Enclave refuses to create the key (the software backing is never tried), and with `PlatformError.mintRollbackIncomplete(keyId:cause:)`, naming the key id so the caller can destroy it, when a mint fails after its key was created and the store cannot confirm that key deleted (amended 2026-10-19; this sentence previously listed the Keychain failure alone). A P-256 mint reserves its id with a companion item that records the minting process (its pid and start time) until the public key is recorded. Before it reserves, every P-256 mint sweeps the reservations whose minting process is gone, meaning no process has the pid or the process under it started at another time, deleting the key, confirming it gone and only then deleting the companion. A reservation whose process may be alive is never swept. The sweep is best-effort per reservation: a reservation whose key or companion it cannot delete stays reserved, the adapter logs its id through `Logger` with no key material, and the mint goes on, because removing an orphan cleans up an inert leak on which no §9.15 guarantee depends. A scan that the Keychain ends with `errSecInvalidRecord`, which the macOS file keychain returns while another thread changes a matching item, ends that sweep, and a later mint's sweep finds what it missed. Every companion and reservation query, the sweep's scan and the metadata read included, carries one fixed `kSecAttrService`, so the adapter never reads or deletes an item that another writer stored under the same account with another service. An id whose companion still carries the pending marker reads as absent: `custodyType` returns `"in_memory"`, and every operation on it but `destroyKey` fails with `PlatformError.keyNotFound`, as for an id the adapter holds no key under (amended 2026-10-20). Called during identity creation for the Active Signing Key and the pre-rotation key. It is not called for the root member, which the system passkey provider holds (`09-security-model.md` §9.7.4.1 item 4).
   - `sign(keyHandle: String, data: Data) -> Data`: Asks the key's signer (the Secure Enclave, or the platform signer of `09-security-model.md` §9.5 where no enclave exists) to sign `data` under the referenced P-256 key and returns that signer's output, DER or raw. The Rust bridge converts the output to the 64-byte raw `r || s` signature of §9.5 with `s` in the low half of the group order, and verifies it strictly against the key's public key before any caller sees it. Returns `PlatformError.wrongKeyType` for a handle whose key type does not sign. (Amended 2026-10-19; this item previously read "Asks the Secure Enclave to sign `data` under the referenced P-256 key and returns the 64-byte raw `r || s` signature of `09-security-model.md` §9.5, with `s` in the low half of the group order.")
   - `publicKey(keyHandle: String) -> Data`: Returns the 33-byte SEC1 compressed P-256 public key for a handle.
   - `destroyKey(keyHandle: String)`: Deletes the Keychain item. Verifies deletion by confirming `errSecItemNotFound` on re-fetch. Returns `PlatformError.destructionFailed` if the item persists.
   - `dhAgree(keyHandle: String, peerPublic: Data) -> Data`: Performs P-256 ECDH inside the Secure Enclave, or in the platform signer of `09-security-model.md` §9.5 where none exists, and returns the 32-byte shared secret, which is the x-coordinate of the agreed point. The private key never leaves its signer (amended 2026-10-19; this item previously named the Secure Enclave alone). Returns `PlatformError.wrongKeyType` for a handle whose key type does not agree.
   - `derivePseudonym(keyHandle: String, contextId: Data) -> Data`: Takes the handle of an Ed25519 identity key and refuses every other key type, P-256 and HPKE P-256 handles included, with `PlatformError.wrongKeyType`. It reads that key's 32-byte seed from the Keychain, computes `pseudonym_secret = HKDF-SHA256(seed, "scp-pseudonym-secret-v1")` and `HMAC-SHA256(pseudonym_secret, contextId || "scp-pseudonym")`, reduces the result to a P-256 scalar through the seed-to-scalar step of §9.10.4 of the security-model spec, wipes its copy of the seed, and returns the 33-byte compressed pseudonym point; it stores no pseudonym key and returns no scalar. The HMAC key is the 32-byte `pseudonym_secret`, NEVER the public key — public key bytes would be a membership-enumeration oracle (§9.10.4.A). No P-256 private scalar is read or exported by this or any other operation of the adapter. (Amended 2026-10-19; this item previously returned a `PseudonymKeypair` and keyed a software-held key's `pseudonym_secret` on its P-256 private scalar.)
   - `custodyType(keyHandle: String) -> String`: Returns the UniFFI custody string the adapter recorded for the key when it minted it: `"hardware"` for a key the Secure Enclave holds, `"software"` for a software-held key, `"software_biometric"` for a software-held key gated by `BiometricPolicy.required`, and `"in_memory"` for an id the adapter holds no key under. The value is read from the key's own record, never derived from its key type, because one key type can be held by either backing. (Amended 2026-10-19; this item previously read "Returns `CustodyType.secureEnclave` for a key the enclave holds and `CustodyType.keychain` for one it does not.")

2. **`AppleKeyCustody` — Keychain access:**
   - All Keychain items use `kSecAttrAccessGroup: "\(appIdentifierPrefix).dev.limn.scp"`.
   - All Keychain items use `kSecAttrAccessible: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`.
   - Key items use `kSecClass: kSecClassGenericPassword` with `kSecAttrAccount: "scp.key.<keyHandle>"` and the fixed `kSecAttrService: "dev.limn.scp.key"`, which every query the adapter runs also carries (amended 2026-10-20; this item previously named the account alone).
   - No Keychain item ever uses `kSecAttrAccessibleAlways` or an iCloud-synced protection class.

3. **`AppleDeviceAttestation` — App Attest:**
   - `attest(challenge, deviceId) -> Data`: Generates an App Attest key via `DCAppAttestService.generateKey`, requests attestation with `clientDataHash = D`, the binding digest of `09-security-model.md` §9.3.1 over the identifier's `scp:` text form, the context id and the context's `device_attestation_challenge`. The Rust core computes `D` and passes it as the shipped trait method `attest(challenge, device_id)`'s `challenge`; the adapter passes that `challenge` to `attestKey(_:clientDataHash:completionHandler:)` unchanged, hashes no identifier, and does not read `device_id`. The adapter reads `DCAppAttestService.isSupported` first and throws `SCP-ATTEST-9019` when it is `false`, whatever the `challenge` length; on a device that supports App Attest, it rejects a `challenge` that is not 32 bytes with `SCP-ATTEST-9026` before it calls `generateKey` or `attestKey`. Returns the raw attestation object, which the Rust core publishes, with `attStmt.receipt` removed, as the context's one `app-attest` entry in the §9.3.1 format. The SDK re-attests before the credential certificate's `notBefore` plus the context's `device_attestation_max_age_secs`. (Amended 2026-09-27; this criterion previously hashed a `clientDataJSON` document that named no identifier. Amended 2026-09-28; this criterion previously read "the adapter rejects a `challenge` that is not 32 bytes, hashes no identifier", and named neither the App Attest call that receives `challenge`, when the rejection happens, nor that `SCP-ATTEST-9019` takes precedence over the length check on a device without App Attest.)
   - The adapter does not verify. Every reader runs the offline checks of `09-security-model.md` §9.3.1 on the published entry and returns `DeviceAttestationVerdict`; story SCP-316, still pending, specifies that reader, and no code verifies a device attestation yet.
   - On simulator or when App Attest is unavailable: `DCAppAttestService.shared.isSupported == false`, or `generateKey`, `attestKey` or `generateAssertion` answers with `DCError.featureUnsupported` → `attest()` and `assertRequest()` throw `ScpError.Identity` carrying code `SCP-ATTEST-9019`, which the adapter's `AttestationError.unsupported` maps to, and return no bytes, and the SDK publishes no entry, so a reader returns `Absent`. The adapter throws `ScpError` rather than a `PlatformError` case, because the UniFFI `DeviceAttestationProvider` callback declares `ScpError` as its error type and UniFFI panics on the Rust side when a callback throws a type the callback does not declare. The adapter mints no attestation object, no assertion, and no stand-in for either. (Amended 2026-09-27, twice. This criterion previously read "`attest()` throws `PlatformError.attestationUnavailable`, a case the shipped enum does not yet carry", and before that it returned a synthetic software-only token.)
   - `assertRequest(requestHash: Data) -> Data`: Generates a per-request assertion via `DCAppAttestService.generateAssertion(_:clientDataHash:)`, passing `requestHash` as `clientDataHash` unchanged. Used for subsequent authenticated operations after initial attestation. `requestHash` is the 32-byte assertion digest `A` of `09-security-model.md` §9.3.1 over the caller's request bytes, never the caller's bytes themselves, The adapter reads `DCAppAttestService.isSupported` first and throws `SCP-ATTEST-9019` when it is `false`, whatever the `requestHash` length; on a device that supports App Attest, it rejects a `requestHash` that is not 32 bytes with `SCP-ATTEST-9026` before it calls `generateAssertion`. (Amended 2026-09-28; this criterion previously read "passing `requestHash` as `clientDataHash`" and "`requestHash` is the assertion digest `A`", and set no length check and no precedence between `SCP-ATTEST-9019` and the length check. Amended 2026-09-27, twice. This criterion previously named a `generateAssertion(keyId: String, clientData: Data)` method, which the adapter does not have, and gave Apple's selector as `generateAssertion(_:clientData:)`, which `DCAppAttestService` does not have.)
   - Call ordering: the adapter serializes its calls. One call is the whole of one `attest` (`generateKey` when neither a replacement key ID nor a stored key ID without an attestation record is stored, then `attestKey`, then the key probe's `generateAssertion` when `attestKey` answers `DCErrorInvalidKey`) or of one `assertRequest` (`generateAssertion`), from its read of the stored key ID until the call ends. The serializer runs one call at a time, in the order it accepts them. The serializer accepts a call when its actor runs that call's job, and Swift's actor executor may run a later, higher-priority job first, so the acceptance order can differ from the order callers called `attest` or `assertRequest`; mutual exclusion holds under either order. The `isSupported` check and the 32-byte check run before a call is queued, so a call either check rejects waits for no other call. The stored key ID lives in a `UserDefaults` object, and every instance `init()` builds reads `UserDefaults.standard`, which the process shares, so the adapter attaches one lock and one call serializer to the `UserDefaults` object that holds the key ID, and every instance over that object takes that pair. No Swift global holds the pair. Each call waits until every call the serializer accepted before it ends, so an `assertRequest` accepted after an `attest` waits while that `attest`'s `attestKey` waits for Apple's server. A running call ends at the first of four events: its read of the stored key ID ends it without an App Attest call, with `SCP-ATTEST-9020` when an `assertRequest` reads no stored key ID; Apple's answers end it (every answer from its App Attest methods except a `generateKey` answer that carries a key ID and no error, which leads to `attestKey`, and an `attestKey` answer of `DCErrorInvalidKey`, which leads to the key probe); 25 seconds pass from the call's start; or its caller's task is cancelled. The 25 seconds cover `generateKey`, `attestKey` and the key probe together, not each method. When the bound expires, the waiting `attest` or `assertRequest` throws `SCP-ATTEST-9027`, which no other condition carries, and the serializer starts the next queued call. The bound starts when the call starts: time a caller spends queued counts against no bound, and a caller queued behind `n` calls can wait up to `n + 1` times 25 seconds in all. The 25-second bound therefore sits below the runtime's 30-second actor `HANDLER_TIMEOUT` for a call that starts at once, and a caller queued behind a slow call can exceed `HANDLER_TIMEOUT` before its own call starts. When the caller's task is cancelled, whether its call is queued or running, the caller stops waiting and the adapter throws `SCP-ATTEST-9001` (`AttestationError.serviceError`, with a message that begins `CancellationError:`), and its call leaves the queue; a call cancelled while queued never reaches Apple. A completion handler that runs after its call ended is discarded: it writes no key ID or attestation record to `UserDefaults`, discards no key ID, starts no further App Attest call, and resumes no caller. An end that arrives while the adapter stores a key ID or hands App Attest a method takes effect when that step returns. An end that arrives while the adapter reads the stored key ID takes effect at once, and the adapter checks whether the call ended immediately before it stores a key ID or hands App Attest a method, so a call never starts an App Attest method after it ended. While every call ends with Apple's answer, App Attest has one outstanding call at a time, and each call reads the stored key ID after every preceding call wrote it. After a timeout or a cancellation, Apple can still be working on the abandoned call while the next call runs, and the adapter does not wait for Apple's answer to an abandoned call or count abandoned calls, so after `k` abandoned calls App Attest can hold up to `k + 1` outstanding calls. Each `generateKey` abandoned that way can leave a key that no stored key ID names, and the next `attest` generates another. The adapter serializes its calls because a call that bypassed the serializer could read the stored key ID before a preceding `attest` wrote it. (Amended 2026-09-29; this criterion previously set no call ordering. The time bound, `SCP-ATTEST-9027`, the discard of a late answer and cancellation follow Alec's ruling of 2026-09-29. Amended 2026-10-03; this item previously read "an `assertRequest` that reads no stored key ID ends its call at that read with `SCP-ATTEST-9020` and calls no App Attest method" and "it writes no key ID to `UserDefaults`". Amended 2026-10-04; this item previously read "One call is the whole of one `attest` (`generateKey` when no key ID is stored, then `attestKey`)", "except a `generateKey` answer that carries a key ID and no error, which leads to `attestKey`)" and "The 25 seconds cover `generateKey` and `attestKey` together, not each method", and it read "`generateKey` when no key ID is stored" and "with `SCP-ATTEST-9020` when an `assertRequest` reads no stored key ID and with `SCP-ATTEST-9021` when an `attest` reads a stored key that carries an attestation record", "mutual exclusion and the one-key guarantee below hold under either order" and "so concurrent `attest` calls on a device with no stored key generate one key".)
   - **Key lifecycle on error.** `DCError.h` lists three conditions behind one code, `DCErrorInvalidKey`: calling `attestKey:clientDataHash:completionHandler:` for a key already attested, calling `generateAssertion:clientDataHash:completionHandler:` with an unattested key, and an App Attest service rejecting a key. When `attestKey` returns an attestation object, the adapter records that key ID as attested in `UserDefaults`, beside the key ID. A key the adapter generates while its stored key carries an attestation record is stored as a replacement beside that key. When `attestKey` returns an attestation object for a replacement key, the adapter makes that key ID the stored key ID. `attestKey` therefore receives only a key with no record, and its `DCErrorInvalidKey` names either a key Apple attested whose record was never written or a rejected key; the record cannot tell those apart, so the adapter runs the key probe: it asks `generateAssertion` for an assertion with that key over the key-probe input `K` of `09-security-model.md` §9.3.1, inside the same serialized call, and discards that assertion. When the probe returns an assertion, the adapter throws `SCP-ATTEST-9021`: for the stored key, it records the key ID as attested and keeps the key, so a later `attest` generates a replacement key; for a replacement key, it discards the replacement key ID, writes no record, and keeps the stored key, because the adapter holds no record that the `attestKey` call Apple answered returned an attestation object to a caller, and promoting that key would move `assertRequest` off the key an earlier published attestation names, onto a key no published attestation may name. When the probe answers `DCErrorInvalidKey`, the adapter throws `SCP-ATTEST-9023` and discards the key ID: for the stored key, the key ID and its record; for a replacement key, the replacement key ID alone, keeping the stored key and its record. Every other probe answer keeps the key and writes no record: `DCErrorServerUnavailable` throws `SCP-ATTEST-9024`, `DCErrorFeatureUnsupported` throws `SCP-ATTEST-9019`, any other error throws `SCP-ATTEST-9001`, and an answer with neither an assertion nor an error throws `SCP-ATTEST-9025`. `assertRequest`'s `generateAssertion` answering `DCErrorInvalidKey` for a key with no record names either an unattested key or a key Apple attested whose record was never written and that Apple's service then rejected; the record cannot tell those apart, so the adapter keeps the key and throws `SCP-ATTEST-9022` (`AttestationError.keyNotAttested`). For a key with a record it means a rejected key: the adapter discards the key ID and the record, makes any replacement key ID the stored key ID, and throws `SCP-ATTEST-9023` (`AttestationError.keyRejected`). `DCErrorServerUnavailable` from `attestKey` or `generateAssertion` keeps the key and throws `SCP-ATTEST-9024` (`AttestationError.serverUnavailable`). For `attestKey`, `DCError.h` instructs a caller to "try the attestation again later using the same key and the same value for the `clientDataHash` parameter", since "retrying with the same inputs helps to preserve the risk metric for a given device". `DCError.h` documents `DCErrorServerUnavailable` for `attestKey` only; for `generateAssertion` the adapter keeps the key because the code names no rejection. The adapter writes the record, makes a replacement key ID the stored key ID, or discards a key ID only for the App Attest answer that ends its call, before the caller resumes and before the next serialized call reads the stored key ID. (Amended 2026-10-03; this criterion previously set no key lifecycle on error, and every App Attest error other than `DCErrorFeatureUnsupported` threw `SCP-ATTEST-9001`. Amended 2026-10-04; for an `attestKey` answer of `DCErrorInvalidKey` this item previously read "the record cannot tell those apart, so the adapter keeps the key and throws `SCP-ATTEST-9001`". Amended 2026-10-04 again; this item previously read "an `attest` that reads a stored key carrying that record throws `SCP-ATTEST-9021` (`AttestationError.keyAlreadyAttested`), calls no App Attest method, and keeps the key and its record", "When the probe returns an assertion, the adapter records the key ID as attested, keeps the key, and throws `SCP-ATTEST-9021`" and "When the probe answers `DCErrorInvalidKey`, the adapter discards the key ID and throws `SCP-ATTEST-9023`", "the adapter discards the key ID and the record and throws `SCP-ATTEST-9023`", "and the next `attest` generates a new key" and "the code names no rejection, the one condition for which the adapter discards a key", and it read "The adapter discards a stored key ID for the third condition alone, the one in which Apple's service rejects the key" and "Discarding a key on any condition other than a rejection strands a live Secure Enclave key, and a retry of `attestKey` after `DCErrorServerUnavailable` needs the same key".)

4. **`ApplePushProvider` — APNs:**
   - `registerPush() -> Data`: Registers with APNs via `registerForRemoteNotifications()`. The method carries the name the UniFFI `PushProvider` callback declares. Returns the APNs device token bytes, because the UniFFI `PushProvider` callback returns token bytes. Throws an `ScpError` if APNs registration fails, because the UniFFI `PushProvider` callback declares `ScpError` as its error type. (Amended 2026-09-29; this criterion previously read "`register() -> PushToken`: Registers with APNs via `registerForRemoteNotifications()`. Returns the device token as hex string. Fails with `PlatformError.pushRegistrationFailed(String)` if APNs registration fails.")
   - `handleNotification(payload: Data) -> Data`: Processes an incoming silent push notification. `payload` is the JSON serialization of the `userInfo` dictionary iOS delivered to `application(_:didReceiveRemoteNotification:fetchCompletionHandler:)`, because iOS hands the app a parsed dictionary and never the bytes the relay sent. The adapter parses `payload` into a dictionary and applies the APNs device receipt rule of `10-infrastructure-and-self-hosting.md` §10.7.1 step 5: it accepts the payload only when the dictionary has exactly one top-level key, `aps`, and `aps` has exactly one key, `content-available`, whose value is the integer 1. For an accepted payload it returns fixed wake signal bytes, the UTF-8 APNs body of the §10.7.1 wake-signal table, because the UniFFI `PushProvider` callback returns wake signal bytes and the APNs wake signal carries no context ID. The adapter never returns the received bytes. Throws an `ScpError` for a payload larger than 4096 bytes, the APNs maximum, for bytes that are not a JSON object, for a dictionary holding any top-level key other than `aps`, for an `aps` value that is not a dictionary or that holds any key other than `content-available`, and for a `content-available` value other than the integer 1; a boolean `true` and a fractional number are not the integer 1. A JSON parser keeps one value for a key the bytes repeat, and the adapter returns fixed bytes, so a value the parser drops never reaches the caller. (Amended 2026-10-12; this criterion previously verified the received bytes rather than the parsed dictionary, and threw for bytes that differed from the permitted payload by anything beyond JSON whitespace between tokens, a check no code on the iOS delivery path can run. Amended 2026-09-29; this criterion previously read "`handleNotification(payload: Data) -> WakeSignal`: Processes an incoming silent push notification. Verifies the payload is `{"aps": {"content-available": 1}}`. Returns `WakeSignal.wake`. Rejects payloads containing any field other than `aps.content-available`.")
   - The relay MUST send only the APNs request of the §10.7.1 step 5 wake-signal table. (Amended 2026-10-12; this sentence previously restated the payload bytes.) The adapter enforces opacity on receipt. `10-infrastructure-and-self-hosting.md` §10.7 states: "Push payloads MUST contain a wake signal and nothing else. No context ID, no sender identifier, no message preview, no metadata of any kind." (Amended 2026-09-29; this item previously ended "No context ID, sender identifier, or message count is acceptable in the payload.", a list §10.7 does not use.)
   - `ApplePushProvider` conforms to the UniFFI `PushProvider` protocol, as the Decision requires, and every method of that conformance throws only `ScpError`. UniFFI panics on the Rust side when a callback throws a type the callback does not declare, so a conformance that let a `PushError` cross the callback would turn each rejected payload into a panic; the conformance translates each `PushError` case to an `ScpError`. The shipped actor does not meet this bullet yet: it declares no conformance, names its registration method `register()` where the protocol names `registerPush()`, and throws `PushError`. `AppleStorage` has the same gap against the `StorageProvider` protocol. `AppleKeyCustody` conforms to the `KeyCustodyProvider` protocol and throws only `ScpError` from it (amended 2026-10-11; this item previously gave `AppleKeyCustody` the same gap). GitHub issue #2492, "Swift AppleStorage, ApplePushProvider, and AppleKeyCustody do not conform to their UniFFI callback protocols, and throw types the callbacks do not declare", tracks all three. No Rust code holds or calls a `PushProvider` yet. (Amended 2026-09-29; criterion 4 stated no conformance requirement before this bullet.)
   - **Call order.** The app starts both push paths, and the Rust core calls the UniFFI `PushProvider` callback inside each. (Amended 2026-10-12; criterion 4 stated no call order before this item.)
     - Enabling push: the app calls the exported `push_enable(provider, platform)` with its `ApplePushProvider` and `PushPlatform.apns`. The Rust core calls `provider.registerPush()`, signs one `PushRegistration` (§10.7.1) carrying the returned token for each relay in the relay set, each over that relay's canonical URL (`09-security-model.md` §9.5.2), publishes each registration to its own relay, records the provider and the platform on the instance, and returns each relay's result. (Amended 2026-10-25; this item previously named the export `push_enable(provider)`, with no platform and no result.)
     - Handling a wake: iOS delivers the silent push to `application(_:didReceiveRemoteNotification:fetchCompletionHandler:)`. The app passes the JSON serialization of `userInfo` to the exported `push_handle_wake(payload)`. The Rust core calls `provider.handleNotification(payload)`, which applies the receipt rule above and returns the wake signal bytes or throws `ScpError`. On a thrown `ScpError`, the Rust core makes no relay connection. On wake signal bytes, the Rust core connects to the relay set, pulls every pending envelope under a 25-second deadline, and returns a `WakeOutcome` of `NewData`, `NoData` or `Failed`. The app passes `UIBackgroundFetchResult.newData`, `.noData` or `.failed` to the completion handler for those three outcomes.
     - The deadline is 25 seconds, because iOS gives an app that a silent push woke about 30 seconds of background execution before it suspends the app.
     - The wake's pull is the push-wake pull mode of ADR-029 §2 (`.docs/adrs/phase-6.md`). The wake dials the union of the persisted `relay_urls` of every Active context and queries each context only at the relays its own `relay_urls` name. The pull signs and publishes nothing. The member DID is the bridge's local identity, the DID its `NodeMlsFactory` holds. No cover traffic runs on the wake's connections (`09-security-model.md` §9.10.6). (Amended 2026-10-23; this criterion previously named no relay set, member DID, publishing rule or cover-traffic rule for the wake.) *Amended 2026-12-19 by ADR-071:* ADR-029 §2 withdrew the relay-set pull this item describes. A woken member client catches up over each context link (ADR-029 §2 Phase 1), and no artifact yet states what a wake runs (ADR-071 Consequences). Do not build the relay-set pull.
     - Story PUSH-015 of `.docs/prds/push.json` exports `push_enable(provider, platform)`, `push_disable()` and `push_handle_wake(payload)`; `platform` names the push service whose wake signal `push_handle_wake` checks. `push_enable` and `push_disable` are async and return `PushRelayOutcomes`, the deregistration and registration result for each relay. What `push_handle_wake` runs is held by `00-open-questions.md` "Push-wake over context links"; the device-wake story of `.docs/prds/push.json` that would have built it was retired on 2026-12-19. `push_enable` and `push_disable` throw `SCP-TRANS-5104` before they call the provider or record anything, because the device has no P-256 `#active` signing key to sign a `PushRegistration` with; story PUSH-037 makes them register and deregister. Until then no provider is enabled, so `push_handle_wake` throws `SCP-TRANS-5105` before it calls `handleNotification`. (Amended 2026-10-25; this item previously read "Neither `push_enable` nor `push_handle_wake` exists yet. Stories PUSH-015 and PUSH-016 of `.docs/prds/push.json` add them.")
   - APNs registration uses the `.alert` notification category with `UNAuthorizationOptions.alert` only for system notification permission; the actual push payload remains silent.

5. **`AppleStorage` — SQLCipher:**
   - `set(key: String, value: Data)`: Writes `(key, value)` to the SQLCipher-encrypted SQLite database. (Amended 2026-09-27; this line previously read "`store(key: String, value: Data)`", a method name neither the UniFFI `StorageProvider` protocol nor `AppleStorage` uses.)
   - `get(key: String) -> Data?`: Returns stored data or nil. (Amended 2026-09-27; this line previously read "`retrieve(key: String) -> Data?`", a method name neither the UniFFI `StorageProvider` protocol nor `AppleStorage` uses.)
   - `delete(key: String)`: Removes a key.
   - `listKeys(prefix: String) -> [String]`: Lists keys matching a prefix in lexicographic order.
   - `deletePrefix(prefix: String) -> UInt64`: Deletes all keys matching a prefix. Returns count deleted.
   - `exists(key: String) -> Bool`: Returns true if the key exists.
   - Every one of the six methods above throws when SQLite rejects a parameter bind, and none of them reports a result computed from an unbound parameter. SQLite reports a rejected bind through a return code and leaves that parameter reading `NULL`, and a statement carrying `NULL` where a key belongs still steps to `SQLITE_DONE`: `delete` would then remove no row and return, `exists` would answer `false` for a key the database holds, and `get` would answer `nil` for it. Reading each bind's return code is what turns those three answers into a thrown `StorageError.databaseError`. (Amended 2026-09-27; criterion 5 stated no bind requirement before this bullet.)
   - Every one of the six methods above binds each key and each prefix at that string's exact UTF-8 byte count, so two keys that differ only after a zero byte name two rows. A C string ends at its first zero byte, so a method that handed SQLite a C string pointer and a negative length would answer `set("a\0b", x)` by writing the one-byte key `a`, `set("a\0c", y)` would overwrite that same row, and `get("a\0b")` would then answer `y`. SQLite answers `SQLITE_OK` for that bind and steps that statement to `SQLITE_DONE`, so the return code the bullet above reads rejects nothing here, and the byte count is what separates those two keys. The same byte count also forbids a null pointer, which SQLite reads as a request to bind `NULL` while still answering `SQLITE_OK`. (Amended 2026-09-27; criterion 5 stated no byte-count requirement before this bullet.)
   - Database encryption: 32-byte key stored in Keychain with `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`. Passed to SQLCipher via `PRAGMA key` before any other operation on the connection.
   - iOS: database file has `NSFileProtectionCompleteUntilFirstUserAuthentication` attribute set before first open.
   - macOS: file protection not applicable; Keychain-protected encryption key provides the access control.

6. **`PlatformAdapter` initialization:**

   ```swift
   public final class ApplePlatformAdapter {
       public static func make() throws -> ApplePlatformAdapter {
           let keyCustody = AppleKeyCustody()
           let attestation = AppleDeviceAttestation()
           let push = ApplePushProvider()
           let storage = try AppleStorage.open()
           return ApplePlatformAdapter(
               keyCustody: keyCustody,
               attestation: attestation,
               push: push,
               storage: storage
           )
       }
   }
   ```

   - `ApplePlatformAdapter.make()` is called by `SCP.init()` when the caller requests `os_keystore` custody (ADR-026, `03-identity.md` §3.2.2). (Amended 2026-10-10; this item previously read "when `custody: "platform"` is specified".)
   - All four providers are initialized before the Rust engine starts. If any provider fails to initialize (e.g., Keychain inaccessible at boot), `make()` returns a descriptive `PlatformError`.

7. **Conformance test suite:**
   - A Swift test suite under `bindings/swift/Tests/SCPTests/Platform/` covers each of the four providers by applying this ADR's acceptance criteria to it directly. A suite covers a provider when, for each constraint that provider's criteria state and a `swift test` host reaches, one case exists that fails if that constraint is removed. A constraint falls outside a `swift test` host when it depends on an API that host lacks: the host runs no App Attest service, holds no APNs entitlement, runs outside an app bundle with no Keychain access group, holds no Secure Enclave key it can generate under an app entitlement, and compiles no iOS file-protection code. Examples of such constraints are `attest()` reaching Apple's App Attest service, criterion 2's `kSecAttrAccessGroup` on every `AppleKeyCustody` item, criterion 8's Secure Enclave generation of every operational signing key, `AppleStorage` holding its encryption key in the Keychain under `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`, and the iOS database file carrying `NSFileProtectionCompleteUntilFirstUserAuthentication`. Each Rust implementation of an `scp-platform` trait that calls one of the four providers through a UniFFI callback interface passes the matching conformance macro in `crates/scp-testing/src/conformance/` (ADR-006): `key_custody_conformance!()`, `storage_conformance!()`, `attestation_conformance!()` or `push_conformance!()`. (Amended 2026-10-04; this item previously read "All four providers pass the platform trait conformance macros defined in `scp-platform/testing/` (ADR-006): `key_custody_conformance!()`, `storage_conformance!()`, `attestation_conformance!()`, `push_conformance!()`.")
   - Tests run on real devices (CI must include a physical iOS device lane for Keychain, App Attest, and APNs registration tests). On the simulator `DCAppAttestService.shared.isSupported` reads `false`, so a simulator lane asserts the fail-closed path against the real `DCAppAttestService.shared` and exercises no substitute attestation. CI runs neither lane yet: its one Swift test job runs `swift test` on a macOS host, and the host tests inject a fake App Attest service. GitHub issue #2521, "CI runs no iOS simulator or physical-device lane for the Apple platform adapters (ADR-025 criterion 7)", tracks both lanes. (Amended 2026-10-04; this item previously read "Tests run on real devices (CI must include a physical iOS device lane for Keychain and App Attest tests). Simulator-only tests use `#if targetEnvironment(simulator)` fallback paths.")
   - `AppleKeyCustody` round-trip test: `generateKeypair(.p256Signing)` → `sign(data)` → `publicKey()` → verify signature → `destroyKey()` → confirm re-fetch fails.
   - `AppleStorage` round-trip test: `set(key, data)` → `get(key)` → `listKeys(prefix)` → `delete(key)` → `exists(key) == false`. (Amended 2026-10-04; this item previously read "`store(key, data)` → `retrieve(key)`", method names that criterion 5's 2026-09-27 amendment replaced with `set` and `get`.)
   - `AppleDeviceAttestation` test on real device: `attest()` returns an attestation object whose credential-certificate nonce equals `SHA-256(authData ‖ D)`. On simulator: `attest()` throws `ScpError.Identity` carrying `SCP-ATTEST-9019`, and the test asserts that thrown error. (Amended 2026-10-04; this item previously read "On simulator: `attest()` throws `PlatformError.attestationUnavailable` without crashing.", a case the shipped `PlatformError` enum does not carry.)
   - `ApplePushProvider` test on real device: APNs registration returns non-empty APNs device token bytes. On a `swift test` host: `handleNotification` accepts the APNs body of the §10.7.1 step 5 wake-signal table and throws for each payload criterion 4 rejects. (Amended 2026-10-12; this sentence previously restated the payload bytes.) (Amended 2026-10-04; this item previously read "`ApplePushProvider` test: `register()` returns a non-empty token string. `handleNotification` rejects non-opaque payloads.".)

8. **Secure Enclave signing keys (inverted by the 2026-09-10 amendment):**
   - Where a Secure Enclave exists, `AppleKeyCustody` MUST generate every P-256 operational signing key in the Secure Enclave through `SecKeyCreateRandomKey` with `kSecAttrTokenIDSecureEnclave`, and MUST perform every signature and every ECDH agreement on such a key inside the enclave; where none exists, the next item governs and the platform signer of `09-security-model.md` §9.5 holds the key. (Amended 2026-10-19; this item previously began "`AppleKeyCustody` MUST generate" and named no alternative.)
   - On an Apple platform without a Secure Enclave, such as the Simulator or an Intel Mac without a T2 chip, `AppleKeyCustody` holds its P-256 keys in the platform signer of `09-security-model.md` §9.5: a permanent Security-framework `SecKey` in the data-protection Keychain, with no token id. The adapter chooses the backing once, from an enclave availability probe, and reports each such key as `"software"` (or `"software_biometric"`). A key creation that fails on a host with an enclave is a typed error and never selects the software backing. (Amended 2026-10-19; before this item the criterion admitted no P-256 key without an enclave.)
   - `AppleKeyCustody` MUST expose no operation that returns private key bytes, from either signer: the enclave cannot produce them, and the adapter never calls `SecKeyCopyExternalRepresentation` on a platform-signer private key (amended 2026-10-19; this item previously gave the enclave as the only reason).
   - `AppleKeyCustody` MUST NOT generate or store the root member. `09-security-model.md` §9.7.4.1 item 4 places the root in the system passkey provider.
   - Until the 2026-09-10 curve ruling this criterion read the other way and forbade every enclave signing key. The amendment at the head of this ADR records the ruling and the reason.

9. **Key destruction verification (§9.15):**
   - `destroyKey` verifies deletion before returning.
   - `DestructionAttestation.method` is always `.softwareOnly` for Keychain-backed keys.
   - The attestation is signed by the identity key (not the destroyed key) per §9.15 protocol step 3.

10. **Conditional compilation:**
    - All Apple platform APIs are gated behind `#if os(iOS) || os(macOS)`.
    - Background processing code is gated behind `#if canImport(UIKit)` (iOS) vs `#if canImport(AppKit)` (macOS).
    - Simulator paths are gated behind `#if targetEnvironment(simulator)`, and none of them produces an attestation token. `AppleDeviceAttestation` has no simulator path: it reads `isSupported` from its App Attest service at runtime and throws `ScpError.Identity` carrying `SCP-ATTEST-9019` when that reads `false`, as it does on the simulator. (Amended 2026-10-04; this item previously ended at "none of them produces an attestation token" and named no class.)

### Scope

**Files (~5):**

| File | Purpose |
|------|---------|
| `bindings/swift/Sources/SCP/Platform/AppleKeyCustody.swift` | P-256 key generation in the Secure Enclave or, where none exists, the platform signer of `09-security-model.md` §9.5 (amended 2026-10-19; previously "Secure Enclave key generation"), P-256 signing, P-256 ECDH, pseudonym derivation, key destruction (amended 2026-10-04; this cell previously began "`KeyCustodyProvider` —") |
| `bindings/swift/Sources/SCP/Platform/AppleDeviceAttestation.swift` | `DeviceAttestationProvider` — App Attest key generation, attestation, assertion, fail-closed error when App Attest is unavailable (amended 2026-10-04; this cell previously ended "simulator fallback", and the adapter has no simulator fallback) |
| `bindings/swift/Sources/SCP/Platform/ApplePushProvider.swift` | APNs registration, opaque silent push payload enforcement (amended 2026-10-04; this cell previously began "`PushProvider` —") |
| `bindings/swift/Sources/SCP/Platform/AppleStorage.swift` | SQLCipher-encrypted SQLite, Keychain key derivation, `NSFileProtection` (amended 2026-10-04; this cell previously began "`StorageProvider` —") |
| `bindings/swift/Sources/SCP/Platform/PlatformAdapter.swift` | `ApplePlatformAdapter.make()` — aggregates all four providers, injected by `SCP.init()` |

**Estimated functions:** ~20 public methods across four provider implementations, ~10 internal helpers (Keychain query builders, error mapping, SQLCipher connection setup).

---

## ADR-026: Swift SDK

**Status:** Accepted

**Amended 2026-09-10.** ADR-063, inception-derived self-certifying identity over a key-event log, made resolution return a key state, and an example here writes a named placeholder where an identifier's text form (`03-identity.md` §3.1) would stand.

### Context

The UniFFI bridge (ADR-021) generates raw Swift bindings from the Rust protocol engine. While functional, the generated surface is not idiomatic Swift — it lacks actor isolation, `AsyncSequence` streams, the `@Observable` macro, and the ergonomic patterns Swift developers expect. The Apple platform adapter (ADR-025) provides the `KeyCustody`, `PushProvider`, `Storage`, and `DeviceAttestationProvider` implementations injected into the Rust engine via UniFFI callback interfaces.

The Swift SDK ergonomics layer wraps the generated bindings to produce an idiomatic Swift API that feels native to the platform: `async/await` throughout, actor-isolated state, structured concurrency with `AsyncStream<Message>`, `@Observable` for SwiftUI, and `deinit`-safe resource cleanup. The ergonomics layer is pure Swift — zero protocol logic, zero duplication of Rust behavior. This mirrors the ADR-014 (Python SDK) pattern: flat FFI bridge → idiomatic language wrapper.

Swift 6.2 with `SWIFT_DEFAULT_ACTOR_ISOLATION = MainActor` is the baseline, making `@MainActor` the default. Types that need to operate off the main actor (background crypto, streaming) explicitly opt out.

### Decision

Implement the Swift SDK as the `SCP` Swift package at `bindings/swift/`. The package imports `ScpFFI.xcframework` (UniFFI-generated binary), re-exports it through `Sources/SCP/Internal/ScpBindings.swift`, and builds a pure Swift ergonomics layer in `Sources/SCP/`. The top-level entry point is `SCP` — an actor that initializes the identity and injects the Apple platform adapter. `SCPContext` is the primary interactive type — an actor exposing `AsyncStream<Message>` for streaming and a `close()` / `deinit` lifecycle.

Actor isolation follows the Swift 6.2 approachable concurrency rules: data carrier types (`Message`, `ResolutionOutcome`, `OutletDefinition`) are `nonisolated struct` and `Sendable` by definition. Interactive types (`SCP`, `SCPContext`, `SCPIdentity`) are custom actors. `SCPEventLog` and `SCPTransport` are `nonisolated` since they have no mutable state after construction. `SwiftUI` observation uses `@Observable` for SCP state containers (Swift 5.9+). Streaming uses `AsyncStream<Message>` (not Combine) — the right choice for Swift 6 structured concurrency. The SPM package is configured as a binary framework target with XCFramework checksum verification.

### Rationale

- **Actor isolation over `@MainActor` default for interactive types:** `SCP` and `SCPContext` manage mutable protocol state (MLS group, sender keys, connection handles). Custom actors enforce serial access to this state without blocking the main thread. `@MainActor` would block UI updates during crypto operations — wrong for any non-trivial workload.
- **`AsyncStream<Message>` over Combine:** Swift 6 strict concurrency treats Combine as a compatibility layer, not the forward path. `AsyncStream` integrates naturally with `for await` loops, structured concurrency cancellation, and `TaskGroup`. It requires zero imported frameworks and works identically on iOS, macOS, and in Swift package tests. Combine's `Publisher` → `AsyncSequence` bridging adds indirection without benefit.
- **`@Observable` for SwiftUI state:** The `@Observable` macro (Swift 5.9+, iOS 17+) tracks property access at the granularity of individual properties rather than the whole object. This means `SCPContextState` annotated with `@Observable` triggers minimal view updates when only `memberCount` changes, not when `lastMessage` changes. Property wrappers like `@Published` (Combine) are legacy in this context.
- **`deinit` + explicit `close()` for resource cleanup:** SCP contexts hold live crypto state (MLS group keys, sender AES-256 keys) that must be zeroed on deallocation. `close()` is the user-visible method for graceful teardown (leave the MLS group, flush the event log, close the transport connection). `deinit` is the safety net — it schedules a `Task { try? await close() }` to prevent resource leaks when a context object is dropped without explicit close. The Rust core holds that crypto state: its owned secret fields zeroize on drop, and the allocator that §9.15 of the security-model spec (freed heap memory) requires wipes each heap block the core frees. §9.15 lists the Swift runtime's heap among the limits of that wipe. This matches the `Symbol.asyncDispose` pattern in the TypeScript SDK.
- **`nonisolated struct` for DTOs:** Data carrier types (`Message`, `ResolutionOutcome`, `OutletDefinition`, `Provenance`) are value types with no mutable state after construction. Marking them `nonisolated struct` makes all members inherit nonisolated context, satisfying Swift 6 `Sendable` without `@unchecked Sendable`. They cross actor boundaries freely as `Sendable` values.
- **`SCP.create()` as async factory, not `init`:** The identity initialization path (`identity_create()`) is async, because it generates keys and publishes the inception event. Swift actors cannot have `async init`. The factory pattern `await SCP.create()` is the idiomatic solution. `ApplePlatformAdapter.make()` is injected at creation time — the caller controls custody.
- **SPM binary framework target:** XCFramework binary distribution via SPM `binaryTarget` with checksum verification gives consumers a single `Package.swift` dependency with no Rust toolchain requirement. Swift compiler verifies the binary against the declared checksum on resolution.
- **Flat delegation pattern — no logic in Swift:** Every Swift SDK method calls exactly one UniFFI bridge function. Zero protocol logic lives in the Swift layer. This prevents divergence between the Rust engine and the Swift surface and ensures one implementation of every operation.

### Implementation

**Language:** Swift 6.2+

**Package:** `bindings/swift/` published as `SCP` Swift package via GitHub releases.

**Dependencies from UniFFI:** `identity_create()`, `identity_load()`, `identity_resolve()`, `context_create()`, `context_join()`, `context_leave()`, `context_close()`, `context_send()`, `context_subscribe()` (callback interface), `outlet_register()`, `outlet_invoke()`, `outlet_verify()`, `ucan_validate()`, `ucan_mint()`, `ucan_revoke()`, `event_log_query()`, `event_log_verify()`, `transport_connect()`, `transport_disconnect()`, `transport_status()`, and the `ScpError` enum — all from `ScpBindings.swift`.

**File layout:**

```
bindings/swift/
  Package.swift                       # SPM package definition (binary + source targets)
  Sources/
    SCP/
      SCP.swift                       # SCP actor — top-level entry point, identity + transport init
      Identity.swift                  # SCPIdentity actor, ResolutionOutcome struct
      Context.swift                   # SCPContext actor, AsyncStream<Message>, lifecycle
      Outlets.swift                     # OutletDefinition, TestVector, OutletVerificationResult structs
      Trust.swift                     # evaluateTrust(), TrustEvaluation struct
      EventLog.swift                  # SCPEventLog class (nonisolated), Event, Proof, Checkpoint
      Transport.swift                 # TransportConfig struct, transport connection helpers
      Types.swift                     # Message, Provenance, Capability, ContextParams (nonisolated structs)
      Errors.swift                    # ScpError enum (mirrors UniFFI ScpError), LocalizedError conformance
      Ucan.swift                      # UCAN validate(), mint(), revoke() (nonisolated free functions)
      Mcp.swift                       # serveMcp(), McpClient
      Platform/
        AppleKeyCustody.swift         # KeyCustodyProvider implementation (Secure Enclave P-256 keys, or the platform signer without an enclave — see ADR-025; amended 2026-10-19, previously "Keychain, not Secure Enclave")
        AppleDeviceAttestation.swift  # DeviceAttestationProvider (DCAppAttestService)
        ApplePushProvider.swift       # PushProvider (APNs)
        AppleStorage.swift            # StorageProvider (SQLCipher + Keychain key — see ADR-025)
        PlatformAdapter.swift         # ApplePlatformAdapter.make() factory
      Internal/
        ScpBindings.swift             # UniFFI-generated bindings (auto-generated, do not edit)
  Tests/
    SCPTests/
      IdentityTests.swift
      ContextTests.swift
      OutletsTests.swift
      UcanTests.swift
      TransportTests.swift
      EventLogTests.swift
      McpTests.swift
      Conformance/
        ConformanceTests.swift        # Cross-language conformance test suite
```

**Package.swift:**

```swift
// swift-tools-version: 6.2
import PackageDescription

let package = Package(
    name: "SCP",
    platforms: [
        .iOS(.v17),
        .macOS(.v14),
    ],
    products: [
        .library(name: "SCP", targets: ["SCP"]),
    ],
    targets: [
        .binaryTarget(
            name: "ScpFFI",
            url: "https://github.com/limn/scp-swift/releases/download/0.1.0/ScpFFI.xcframework.zip",
            checksum: "<sha256-checksum>"
        ),
        .target(
            name: "SCP",
            dependencies: ["ScpFFI"],
            path: "Sources/SCP",
            swiftSettings: [
                .enableExperimentalFeature("StrictConcurrency"),
            ]
        ),
        .testTarget(
            name: "SCPTests",
            dependencies: ["SCP"],
            path: "Tests/SCPTests"
        ),
    ]
)
```

**`SCP` actor — top-level entry point:**

```swift
/// Top-level SCP SDK entry point. Initialize once per process.
public actor SCP {
    public let identity: SCPIdentity

    private init(identity: SCPIdentity) {
        self.identity = identity
    }

    /// Create an SCP instance with the specified custody method.
    /// On Apple platforms, `custody: .platform` uses Keychain-backed key storage.
    /// `custody: .inMemory` uses software keys (testing only).
    public static func create(custody: CustodyMethod = .platform) async throws -> SCP {
        let adapter: ApplePlatformAdapter?
        if custody == .platform {
            adapter = try ApplePlatformAdapter.make()
        } else {
            adapter = nil
        }
        let handle = try await identity_create(
            custody: custody.rawValue,
            keyCustody: adapter?.keyCustody,
            storage: adapter?.storage,
            pushProvider: adapter?.pushProvider,
            deviceAttestation: adapter?.deviceAttestation
        )
        let identity = SCPIdentity(handle: handle)
        return SCP(identity: identity)
    }

    /// Create a new context.
    public func createContext(params: ContextParams) async throws -> SCPContext {
        let handle = try await context_create(identity: identity.handle, params: params.toRecord())
        return SCPContext(handle: handle)
    }

    /// Join an existing context by ID.
    public func joinContext(id: String) async throws -> SCPContext {
        let handle = try await context_join_by_id(identity: identity.handle, contextId: id)
        return SCPContext(handle: handle)
    }
}
```

**`SCPIdentity` actor:**

```swift
/// An SCP identity. Holds the signing key handle — never exposes private key bytes.
public actor SCPIdentity {
    public let identifier: Data
    public let custodyType: String

    internal let handle: IdentityHandle

    internal init(handle: IdentityHandle) {
        self.identifier = handle.identifier()
        self.custodyType = handle.custodyType()
        self.handle = handle
    }

    /// Load an existing identity from storage.
    public static func load(identifier: Data) async throws -> SCPIdentity {
        let handle = try await identity_load(identifier: identifier)
        return SCPIdentity(handle: handle)
    }

    /// Resolve another identity's key state.
    public func resolve(identifier: Data) async throws -> ResolutionOutcome {
        let record = try await identity_resolve(identifier: identifier)
        return ResolutionOutcome(from: record)
    }

    /// Rotate this identity's signing key. Returns an updated identity.
    public func rotateKey() async throws -> SCPIdentity {
        let handle = try await identity_rotate_key(identity: self.handle)
        return SCPIdentity(handle: handle)
    }
}
```

**`SCPContext` actor:**

```swift
/// An active SCP context. Send messages, receive streams, invoke outlets.
/// Always `close()` when done. `deinit` schedules close as a safety net.
public actor SCPContext {
    public let contextId: String
    public private(set) var state: ContextState

    private let handle: ContextHandle
    private var streamContinuation: AsyncStream<Message>.Continuation?

    internal init(handle: ContextHandle) {
        self.contextId = handle.contextId()
        self.state = ContextState(rawValue: handle.state()) ?? .active
        self.handle = handle
    }

    deinit {
        // Safety net: schedule close if caller forgot to call it explicitly.
        // `try?` intentionally suppresses errors in the deinit path.
        let h = handle
        Task { try? await context_close(handle: h) }
    }

    /// Send a message to this context.
    public func send(_ payload: Data) async throws {
        guard state == .active else { throw ScpError.context(message: "Context is not active", code: "SCP-CTX-2001") }
        try await context_send(handle: handle, payload: payload)
    }

    /// AsyncStream of incoming messages. Yields until the context closes.
    public var messages: AsyncStream<Message> {
        AsyncStream { continuation in
            self.streamContinuation = continuation
            context_subscribe(handle: handle, listener: MessageListenerAdapter(continuation: continuation))
        }
    }

    /// Invoke a registered outlet in this context.
    public func invoke(outlet: String, input: Data) async throws -> Data {
        let output = try await outlet_invoke(handle: handle, outletId: outlet, inputJson: input)
        return output
    }

    /// Register an outlet in this context through an outlet Commit or a
    /// RegisterOutlet proposal (ADR-010 criterion 2 amendment, ADR-066 decision 31).
    public func registerOutlet(_ definition: OutletDefinition) async throws -> OutletRegistrationOutcome {
        try await outlet_register(handle: handle, registration: definition.toRecord())
    }

    /// Leave this context gracefully.
    public func leave() async throws {
        try await context_leave(handle: handle, identity: nil)
        state = .closed
    }

    /// Close this context (admin only). Terminates the context for all members.
    public func close() async throws {
        try await context_close(handle: handle)
        state = .closed
        streamContinuation?.finish()
        streamContinuation = nil
    }
}

/// Adapts the UniFFI `MessageListener` callback interface to `AsyncStream.Continuation`.
private final class MessageListenerAdapter: MessageListener, @unchecked Sendable {
    private let continuation: AsyncStream<Message>.Continuation

    init(continuation: AsyncStream<Message>.Continuation) {
        self.continuation = continuation
    }

    func onMessage(message: ScpMessage) {
        continuation.yield(Message(from: message))
    }

    func onError(error: ScpError) {
        continuation.finish()
    }

    func onComplete() {
        continuation.finish()
    }
}
```

**Error hierarchy:**

```swift
/// Swift error enum mirroring the UniFFI ScpError variants.
/// Conforms to LocalizedError for SwiftUI and system error presentation.
public enum ScpError: Error, Sendable {
    case identity(message: String, code: String)
    case context(message: String, code: String)
    case permission(message: String, code: String)
    case crypto(message: String, code: String)
    case transport(message: String, code: String)
    case outlet(message: String, code: String)
    case validation(message: String, code: String)
}

extension ScpError: LocalizedError {
    public var errorDescription: String? {
        switch self {
        case .identity(let message, _): return message
        case .context(let message, _): return message
        case .permission(let message, _): return message
        case .crypto(let message, _): return message
        case .transport(let message, _): return message
        case .outlet(let message, _): return message
        case .validation(let message, _): return message
        }
    }

    public var errorCode: String {
        switch self {
        case .identity(_, let code): return code
        case .context(_, let code): return code
        case .permission(_, let code): return code
        case .crypto(_, let code): return code
        case .transport(_, let code): return code
        case .outlet(_, let code): return code
        case .validation(_, let code): return code
        }
    }
}

/// Maps UniFFI-generated ScpError to the Swift SDK ScpError.
extension ScpError {
    init(from ffiError: ScpBindings.ScpError) {
        switch ffiError {
        case .identity(let message, let code): self = .identity(message: message, code: code)
        case .context(let message, let code): self = .context(message: message, code: code)
        case .permission(let message, let code): self = .permission(message: message, code: code)
        case .crypto(let message, let code): self = .crypto(message: message, code: code)
        case .transport(let message, let code): self = .transport(message: message, code: code)
        case .outlet(let message, let code): self = .outlet(message: message, code: code)
        case .validation(let message, let code): self = .validation(message: message, code: code)
        }
    }
}
```

**Data carrier types (`nonisolated struct`, `Sendable`):**

```swift
/// An incoming SCP message. Sendable value type — safe to pass across actor boundaries.
public nonisolated struct Message: Sendable {
    public let senderDid: String
    public let content: Data
    public let timestamp: TimeInterval
    public let sequence: Int64
    public let contextId: String
    public let provenance: Provenance?

    init(from record: ScpMessage) {
        self.senderDid = record.senderDid
        self.content = record.content
        self.timestamp = TimeInterval(record.timestamp) / 1000.0
        self.sequence = record.sequence
        self.contextId = record.contextId
        self.provenance = record.provenance.map(Provenance.init(from:))
    }
}

/// Context creation parameters.
public nonisolated struct ContextParams: Sendable {
    public let ceiling: [String]
    public let outlets: [OutletDefinition]
    public let governance: GovernanceModel
    public let ttl: TimeInterval?
    public let memoryScope: MemoryScope

    public init(
        ceiling: [String],
        outlets: [OutletDefinition] = [],
        governance: GovernanceModel = .singleAdmin,
        ttl: TimeInterval? = nil,
        memoryScope: MemoryScope = .full
    ) {
        self.ceiling = ceiling
        self.outlets = outlets
        self.governance = governance
        self.ttl = ttl
        self.memoryScope = memoryScope
    }
}

/// A registered SCP outlet definition.
public nonisolated struct OutletDefinition: Sendable {
    public let name: String
    public let description: String
    public let kind: OutletKind                       // Query or Action (§5.4.2)
    public let readsContext: Set<OutletReadArea>      // areas the executor reads (§5.4.1)
    public let declaredCapabilities: [String]         // §5.3.1 names, no repeats
    public let messageCatalog: [OutletMessageTemplate]
    public let inputSchema: String      // JSON Schema string
    public let outputSchema: String     // JSON Schema string
    public let implementationHash: Data                // 32-byte SHA-256 (§5.4.1)
    public let operatorIdentifier: String              // identifier text (03-identity.md §3.1)
    public let testVectors: [TestVector]?
}

/// What one resolution learned, mirroring `03-identity.md` §3.10.10.
public nonisolated struct ResolutionOutcome: Sendable {
    public let verdict: ResolutionVerdict
    /// Present on `.confirmed` and `.adopted`, absent on every other verdict.
    public let keyState: KeyState?
    public let sources: ResolutionSources
    public let resolvedAt: TimeInterval
}
```

**SwiftUI `@Observable` state container:**

```swift
/// SwiftUI-observable state container for an SCP context.
/// Use this as the `@State` in a view that displays context data.
@Observable
public final class SCPContextState: @unchecked Sendable {
    public private(set) var messages: [Message] = []
    public private(set) var memberCount: Int = 0
    public private(set) var isActive: Bool = false

    private var streamTask: Task<Void, Never>?

    /// Attach this state container to a live context. Begins streaming messages.
    public func attach(to context: SCPContext) {
        isActive = true
        streamTask = Task { [weak self] in
            for await message in await context.messages {
                guard let self else { break }
                self.messages.append(message)
            }
            self?.isActive = false
        }
    }

    deinit {
        streamTask?.cancel()
    }
}
```

**UCAN free functions (nonisolated):**

```swift
/// Validate a UCAN token for a capability in a context.
/// Throws `ScpError.permission` if the token is invalid or the capability is not granted.
public func validateUcan(token: String, capability: String, contextId: String) async throws {
    try await ucan_validate(token: token, capability: capability, contextId: contextId)
}

/// Mint a UCAN token delegating capabilities to a member identity.
public func mintUcan(
    identity: SCPIdentity,
    memberDid: String,
    capabilities: [String]
) async throws -> String {
    try await ucan_mint(identity: identity.handle, memberDid: memberDid, capabilities: capabilities)
}

/// Revoke a previously minted UCAN token.
public func revokeUcan(identity: SCPIdentity, tokenId: String) async throws {
    try await ucan_revoke(identity: identity.handle, tokenId: tokenId)
}
```

**Async bridging pattern — `CheckedContinuation`:**

UniFFI generates Swift `async` functions directly for all `async fn` bridge functions. The `CheckedContinuation` pattern is used only when wrapping the `context_subscribe` callback interface (which is callback-based, not async-return):

```swift
// Internal: wrap the UniFFI callback subscription in an AsyncStream.
// AsyncStream.Continuation is the Swift-native equivalent of CheckedContinuation for streams.
private func makeMessageStream(handle: ContextHandle) -> AsyncStream<Message> {
    AsyncStream { continuation in
        let listener = MessageListenerAdapter(continuation: continuation)
        context_subscribe(handle: handle, listener: listener)
        continuation.onTermination = { _ in
            // Cancellation propagates to the Rust subscription automatically
            // when the MessageListenerAdapter is deallocated.
        }
    }
}
```

### Dependencies

- **ADR-021 (UniFFI Bridge):** The Swift SDK wraps the UniFFI-generated `ScpBindings.swift` and `ScpFFI.xcframework`. Every SDK public method calls exactly one UniFFI bridge function. The bridge defines the flat function surface (`identity_create`, `context_create`, etc.), opaque object handles (`IdentityHandle`, `ContextHandle`), value records (`ScpMessage`, `ContextParams`), the `ScpError` enum, and the `MessageListener` callback interface.
- **ADR-025 (Apple Platform Adapter):** The `ApplePlatformAdapter` (implemented in ADR-025) is instantiated by `SCP.create(custody: .platform)` and injected into the Rust engine via UniFFI callback interfaces (`KeyCustodyProvider`, `StorageProvider`, `PushProvider`, `DeviceAttestationProvider`). The Swift SDK depends on the `Platform/` files being present in `Sources/SCP/Platform/`.
- **ADR-006 (Platform Abstraction):** Platform trait definitions (`KeyCustody`, `PushProvider`, `Storage`, `DeviceAttestationProvider`) shape the UniFFI callback interface contracts that the Swift SDK implements.
- **ADR-013 (PyO3 Bridge) / ADR-014 (Python SDK):** The ergonomics layer pattern — flat FFI bridge → idiomatic language wrapper — is established here and applied to Swift. Swift SDK mirrors the structural choices (no logic in the wrapper layer, delegation only) and the type category decisions (opaque handles for crypto state, value types for data).
- **ADR-022 (TypeScript SDK):** Parallel patterns: `AsyncStream<Message>` (Swift) mirrors `AsyncIterable<Message>` (TypeScript); `deinit` + `close()` (Swift) mirrors `Symbol.asyncDispose` (TypeScript). Conformance test suite is shared.

### Acceptance Criteria

1. **Package builds for all Apple targets:**

   ```bash
   swift build
   xcodebuild build -scheme SCP -destination 'platform=iOS Simulator,name=iPhone 16'
   xcodebuild build -scheme SCP -destination 'platform=macOS'
   ```

   All three commands exit 0 with zero warnings at `SWIFT_STRICT_CONCURRENCY=complete`.

2. **`SCP.create()` factory:**
   - `await SCP.create(custody: .platform)` returns an `SCP` actor with a valid `identity.identifier`.
   - `await SCP.create(custody: .inMemory)` returns an `SCP` actor with a software-backed identity (for testing).
   - `SCP.create()` calls `ApplePlatformAdapter.make()` when `custody == .platform` and injects all four providers.

3. **`SCPIdentity` operations:**

   ```swift
   let scp = try await SCP.create(custody: .inMemory)
   let identity = scp.identity
   #expect(await identity.identifier.count == 32)
   #expect(await identity.custodyType == "in_memory")

   let outcome = try await identity.resolve(identifier: await identity.identifier)
   #expect(!doc.verificationMethods.isEmpty)

   let rotated = try await identity.rotateKey()
   #expect(await rotated.identifier == identity.identifier)  // the identifier is stable; key material rotates
   ```

4. **`SCPContext` lifecycle:**
   - `await scp.createContext(params:)` returns an `SCPContext` with `state == .active`.
   - `await context.send(payload)` delivers an encrypted message (no throw for valid payload).
   - `await context.close()` transitions `state` to `.closed` and finishes the message stream.
   - After `close()`, `send()` throws `ScpError.context` with code `"SCP-CTX-2001"`.
   - `deinit` without `close()` triggers cleanup — verified by allocating a context and setting its reference to nil without calling `close()`, then asserting no resource leak in the test teardown.

5. **Message streaming via `AsyncStream<Message>`:**

   ```swift
   let context = try await scp.createContext(params: ContextParams(ceiling: ["messages:read", "messages:write"]))
   let stream = await context.messages

   // Producer task sends 3 messages
   let producer = Task {
       for i in 0..<3 {
           try await context.send(Data("message \(i)".utf8))
       }
       try await context.close()
   }

   var received: [Message] = []
   for await message in stream {
       received.append(message)
   }
   #expect(received.count == 3)
   ```

6. **`ScpError` hierarchy:**
   - All UniFFI `ScpError` variants map 1:1 to Swift `ScpError` cases.
   - Each case has associated `message: String` and `code: String`.
   - `ScpError` conforms to `LocalizedError` — `errorDescription` returns the human-readable message.
   - Error codes follow `SCP-{CATEGORY}-{NUMBER}` format.
   - Errors thrown from bridge functions surface as `ScpError` (not raw UniFFI types) in the ergonomics layer.

7. **UCAN operations:**
   - `mintUcan(identity:memberDid:capabilities:)` returns a non-empty token string.
   - `validateUcan(token:capability:contextId:)` does not throw for a valid token and matching capability.
   - `validateUcan(token:capability:contextId:)` throws `ScpError.permission` for an invalid or expired token.
   - `revokeUcan(identity:tokenId:)` does not throw for a valid token ID.

8. **Outlet operations:**

   ```swift
   let outletId = try await context.registerOutlet(OutletDefinition(
       name: "summarize",
       description: "Summarize text",
       kind: .query,
       readsContext: [.messages],
       declaredCapabilities: ["messages:read"],
       messageCatalog: [],
       inputSchema: #"{"type":"object","properties":{"text":{"type":"string"}}}"#,
       outputSchema: #"{"type":"object","properties":{"summary":{"type":"string"}}}"#,
       implementationHash: implementationDigest,
       operatorIdentifier: operatorIdentifier,
       testVectors: nil
   ))
   #expect(outletId.hasPrefix("outlet-"))
   ```

9. **Event log queries:**

   ```swift
   let eventLog = await context.eventLog()
   let events = try await eventLog.query(since: Date().addingTimeInterval(-3600))
   #expect(events.allSatisfy { $0.contextId == context.contextId })

   let checkpoint = try await eventLog.checkpoint()
   #expect(!checkpoint.merkleRoot.isEmpty)
   ```

10. **SwiftUI `@Observable` integration:**
    - `SCPContextState` is `@Observable`.
    - `attach(to:)` begins appending messages to `messages` array.
    - `isActive` transitions `true` on attach, `false` when context closes.
    - Changes to `SCPContextState` properties trigger SwiftUI view updates (verified via `withObservationTracking` in tests).

11. **Swift 6 strict concurrency — zero warnings:**
    - No `@unchecked Sendable` in `Sources/SCP/` (excluding `MessageListenerAdapter` which is a UniFFI callback adapter and is explicitly justified).
    - No `nonisolated(unsafe)` anywhere.
    - No force unwraps (`!`) and no force try (`try!`) anywhere.
    - `swift build` with `-strict-concurrency=complete` exits 0 with zero warnings.

12. **Test suite passes:**

    ```bash
    swift test                                                                   # All unit tests
    xcodebuild test -scheme SCP -destination 'platform=iOS Simulator,name=iPhone 16'  # iOS
    xcodebuild test -scheme SCP -destination 'platform=macOS'                   # macOS
    ```

    All tests use Swift Testing (`@Test`, `#expect`). No XCTest.

13. **Conformance tests:**
    - The cross-language conformance test suite (from `scaffold/shared.md`) passes for Swift.
    - A context created by the Swift SDK is joinable by the Python SDK and TypeScript SDK (verified with shared test vectors).
    - Messages sent from Swift are receivable by Python and TypeScript SDK consumers.

14. **SPM distribution:**

    ```swift
    // In a consumer's Package.swift
    dependencies: [
        .package(url: "https://github.com/limn/scp-swift", from: "0.1.0"),
    ],
    targets: [
        .target(name: "MyApp", dependencies: ["SCP"]),
    ]
    ```

    `swift package resolve` completes successfully. No Rust toolchain required by the consumer.

### Scope

**Files (~16):**

| File | Purpose |
|------|---------|
| `Package.swift` | SPM package definition — binary XCFramework target + SCP source target + test target |
| `Sources/SCP/SCP.swift` | `SCP` actor — top-level entry point, `create()` factory, `createContext()`, `joinContext()` |
| `Sources/SCP/Identity.swift` | `SCPIdentity` actor — identifier, `load()`, `resolve()`, `rotateKey()` |
| `Sources/SCP/Context.swift` | `SCPContext` actor — `send()`, `messages` stream, `invoke()`, `registerOutlet()`, `leave()`, `close()`, `deinit` |
| `Sources/SCP/Outlets.swift` | `OutletDefinition`, `TestVector`, `OutletVerificationResult` nonisolated structs |
| `Sources/SCP/Trust.swift` | `evaluateTrust()`, `TrustEvaluation` struct |
| `Sources/SCP/EventLog.swift` | `SCPEventLog` (nonisolated class), `Event`, `Proof`, `Checkpoint` structs |
| `Sources/SCP/Transport.swift` | `TransportConfig` struct, transport connection helpers |
| `Sources/SCP/Types.swift` | `Message`, `Provenance`, `Capability`, `ContextParams`, `ResolutionOutcome`, enums — all nonisolated Sendable structs |
| `Sources/SCP/Errors.swift` | `ScpError` enum, `LocalizedError` conformance, `init(from: ScpBindings.ScpError)` mapping |
| `Sources/SCP/Ucan.swift` | `validateUcan()`, `mintUcan()`, `revokeUcan()` free functions |
| `Sources/SCP/Mcp.swift` | `serveMcp()`, `McpClient` |
| `Sources/SCP/Platform/PlatformAdapter.swift` | `ApplePlatformAdapter.make()` factory — assembles all four providers |
| `Sources/SCP/Platform/AppleKeyCustody.swift` | `KeyCustodyProvider` — Keychain + DCAppAttestService |
| `Sources/SCP/Platform/AppleDeviceAttestation.swift` | `DeviceAttestationProvider` — DCAppAttestService |
| `Sources/SCP/Platform/ApplePushProvider.swift` | `PushProvider` — APNs |
| `Sources/SCP/Platform/AppleStorage.swift` | `StorageProvider` — SQLCipher + Keychain key (ADR-025) |
| `Sources/SCP/Internal/ScpBindings.swift` | UniFFI-generated bindings (auto-generated, never edit manually) |

**Estimated functions:** ~35 public functions/methods, ~12 public types (actors + structs + enums), ~8 internal helpers.
