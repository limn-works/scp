# 13. Versioning and Protocol Evolution

The protocol will evolve. New capabilities, new attestation types, new transport bindings, refinements to governance primitives. This section defines the concrete mechanisms that ensure evolution is orderly: a version numbering scheme, wire-level version fields, negotiation rules, forward compatibility contracts, degraded-mode behavior, and an extension point registry.

## 13.1 Protocol Version Number

SCP uses a two-component version: `major.minor`. The initial release is **SCP/1.0**.

- **Major version** increments on breaking wire format changes — changes that make messages from the new version unreadable by the old version even when following the forward compatibility rules (§13.5). Examples: redefining the signed structure field order, changing the encryption scheme, removing a required field.
- **Minor version** increments on backward-compatible additions — new optional fields, new message types, new extension point registrations. An SCP/1.0 implementation encountering an SCP/1.1 message can still process it (with degraded feature set per §13.6). A minor version never changes which MLS Commit, proposal or leaf a member accepts, or the state a member derives from merging one (§13.7.4).

Version numbers are monotonically increasing integers. There is no patch component — the protocol specification is not software. Editorial corrections to the spec that do not change wire behavior do not change the version number.

**Current version:** SCP/1.0.

## 13.2 Version Field in Wire Structures

Every top-level wire structure includes a `version` field as its first serialized field. This field is a `u16` encoding `(major << 8) | minor`, giving range `0.0` through `255.255`. SCP/1.0 encodes as `0x0100` (decimal 256).

### 13.2.1 InnerEnvelope

The `version` field is added as the first field in the signed structure (§9.5.2). The domain separator is unchanged — the version is data within the structure, not part of the domain separator. The domain separator version suffix (e.g., `"SCP-INNER-ENVELOPE-V1:"`) tracks structural layout changes independently; the `version` field inside the structure tracks protocol semantics.

**Updated signed structure:** `version` takes order 1 and `message_type` takes order 2. `09-security-model.md` §9.5.2 states every field of this structure and its encoding.

Adding `version` as field 1 and `message_type` as field 2 changes the field positions of all subsequent fields, which changes the signed bytes. This is intentional — both fields are part of the signature commitment. The `message_type` discriminator byte prevents type-flipping attacks where an adversary replays a message under a different type semantics (#290). The domain separator is `"SCP-INNER-ENVELOPE-V1:"` for the initial protocol version (v1). Future protocol versions will increment the domain separator (e.g., `V2`) when the signed structure changes.

The `InnerEnvelope` MessagePack serialization includes `version` as the first map key (or first positional field if using positional encoding — see §9.5.2 for the canonical field ordering).

### 13.2.2 BroadcastEnvelope

Same pattern. The `version` field takes order 1 in the signed structure, and `09-security-model.md` §9.5.2 states every other field and its encoding, `signing_key_id` and the ciphertext's `content_hash` included.

The domain separator stays `"SCP-BROADCAST-ENVELOPE-V1:"`. No broadcast envelope has been signed and persisted under an earlier field list, so the field list §9.5.2 states completes the V1 structure; it is no V2 increment.

### 13.2.3 OuterEnvelope

The outer envelope gains a `version` field as its first serialized field. Since the outer envelope is unsigned (§9.10.2), this is purely for deserialization routing — it tells the recipient which version's deserializer to use.

**Updated outer envelope fields (what relays see):**

1. **Version** — `u16`, protocol version
2. **Routing identifier** — per-context pseudonym (§9.10.4)
3. **Recipient hint** — recipient pseudonym for directed messages, or broadcast marker
4. **Blob TTL** — how long the relay should store before deletion
5. **Encrypted blob** — everything else

Relays MUST forward outer envelopes with unrecognized version numbers without modification. The relay is a dumb pipe — it does not interpret the version field. Recipients use the version field to select the correct deserialization path for the encrypted blob's inner contents.

### 13.2.4 Relay Protocol Messages

The relay wire format (ADR-004) already uses URL-path versioning (`/scp/v1`) for major version negotiation and requires unknown fields to be ignored (forward compatibility). The relay message envelope gains an optional `v` field:

```
{
  "op": <string>,
  "ref": <string>,
  "v": <u16>,        // protocol version (optional; absent = 0x0100 / SCP/1.0)
  ...
}
```

The `v` field is optional for backward compatibility — messages without `v` are treated as SCP/1.0. This field enables minor-version feature detection within a single URL-path major version. For example, a relay running SCP/1.2 that receives a `PUBLISH` with `v: 0x0103` (SCP/1.3) knows the client supports features up to 1.3.

Major version changes use a new URL path (`/scp/v2`). A relay MAY serve multiple major versions simultaneously on different paths. A relay that does not support a requested major version path returns HTTP 404 (existing ADR-004 behavior).

## 13.3 Version Advertisement

Implementations advertise their supported protocol version through three mechanisms, each serving a different discovery scenario. The service record advertises the major version alone, in the URL path; `.well-known/scp` and the relay handshake advertise the minor version and the extensions.

### 13.3.1 Service Record Entry

The `SCPNode` service-record entry (`18-addressability-and-deployment.md` §18.2.1) carries a URL that encodes the major version in its path (`/scp/v1`), so major version advertisement needs no new field. The entry advertises no minor version and no extension, because every entry carries its `id`, `type` and `serviceEndpoint` and nothing after them (`03-identity.md` §3.10.13): the record's signature covers those three strings alone, so a property beside them would reach a reader unauthenticated. A peer reads the minor version from `.well-known/scp` (§13.3.2) or from the relay handshake (§13.3.3).

### 13.3.2 .well-known/scp

The `.well-known/scp` document (§18.3) already has a `version` field (currently `1`). This field is the document format version, not the protocol version. A new `protocol_version` field is added:

```json
{
  "version": 1,
  "protocol_version": "1.0",
  "did": "<the operator's identifier, in the text form 03 §3.1 fixes>",
  "relay": "wss://relay.example.com/scp/v1",
  ...
}
```

When absent, `protocol_version` defaults to `"1.0"`. This enables web-based discovery of the operator's protocol version before connecting.

### 13.3.3 Relay Handshake

Upon WebSocket connection to `/scp/v1`, the relay sends an unsolicited `EVENT` message with type `hello`:

```
{
  "op": "EVENT",
  "type": "hello",
  "protocol_version": "1.0",
  "extensions": ["scp:ext:broadcast-projection/v1"],
  "limits": {
    "max_blob_size": 262144,
    "max_subscriptions": 100,
    "max_query_limit": 1000
  }
}
```

The `hello` event is the relay's self-description. It is sent once, immediately after the WebSocket connection is established, before the client sends any messages. Fields:

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `protocol_version` | string | Yes | Highest supported protocol version (`"major.minor"` format). |
| `extensions` | array of string | No | Supported protocol extensions (§13.7). Empty array or absent if none. |
| `limits` | object | No | Relay operator limits (same fields as ADR-004 §Relay Operator Configuration). |

Clients that receive a `hello` with a higher minor version than they support proceed normally — the forward compatibility rules (§13.5) ensure interoperability. Clients that receive a `hello` with a higher major version than they support MUST disconnect and attempt a lower-versioned URL path if available.

Relays that predate the `hello` event (SCP/1.0 implementations deployed before this mechanism was added) will not send it. Clients MUST NOT require `hello` — if no `hello` is received within 5 seconds of connection, the client assumes SCP/1.0 with default limits.

## 13.4 Version Negotiation

SCP uses a **highest-common-version** model. There is no explicit negotiation handshake — version selection is implicit from the connection path and message version fields.

**Major version:** Selected by URL path. A client connects to `/scp/v1` or `/scp/v2`. If the relay returns 404, the client tries lower major versions in descending order. The first successful connection establishes the major version for that session.

**Minor version:** Selected per-message. Each message carries its own version field (§13.2). A sender uses the highest minor version it supports. A recipient processes the message according to the forward compatibility rules (§13.5) — if the message contains features from a higher minor version, the recipient ignores unknown fields and processes what it understands.

**Context-level minimum version:** Contexts MAY declare a `min_protocol_version` in their `ContextParams`:

```
min_protocol_version: Option<(u8, u8)>  // (major, minor), e.g., (1, 2) for SCP/1.2
```

When set, the SDK MUST reject attempts to join a context whose `min_protocol_version` exceeds the SDK's supported version. This is enforced client-side — the SDK checks the context metadata (§5.7, visible before opt-in) and refuses to join if incompatible. The `min_protocol_version` field is visible in context structural metadata alongside the capability ceiling and governance model.

When absent, `min_protocol_version` defaults to `(1, 0)`.

## 13.5 Forward Compatibility Rules

These rules define how implementations handle messages from higher minor versions within the same major version. They are MANDATORY for all SCP implementations.

### 13.5.1 Unknown Fields

Implementations MUST ignore unknown fields in MessagePack maps. This is already required by ADR-004 for relay protocol messages and is extended to all SCP wire structures:

- **InnerEnvelope:** Unknown fields MUST be preserved for forward-compatible roundtripping. The signature covers only the fields defined in the signed structure (§13.2.1). Unknown fields are not part of the signature commitment and MUST NOT cause signature verification failure. Intermediaries and SDK storage layers that deserialize and re-serialize inner envelopes MUST NOT strip fields they do not recognize. Implementations MUST preserve the MessagePack type fidelity of unknown fields — a Binary field MUST roundtrip as Binary, not degrade to Array. Extensions carry no authenticity guarantee: fields in the extensions map are not covered by the envelope signature and MUST NOT be used for security-sensitive decisions.
- **BroadcastEnvelope:** Same rule as InnerEnvelope — unknown fields MUST be ignored during processing but need not be preserved (broadcast envelopes are not forwarded by intermediaries).
- **OuterEnvelope:** Unknown fields MUST be preserved during relay forwarding. Relays MUST NOT strip unknown fields from outer envelopes.
- **Relay protocol messages:** Unknown fields MUST be ignored (existing ADR-004 rule).
- **ContextParams:** A client rejects a `ContextParams` RFC 8785 form `c` that holds a member the `05-contexts.md` §5.12.3.5 table does not list for a protocol version the client implements, and joins no such context. A row a later version adds names that version and the value a reader uses when the member is absent, and a context whose `c` holds such a member sets `min_protocol_version` to that version, so a client that implements an earlier version refuses to join (§13.4).

### 13.5.2 Unknown Message Types

Implementations MUST handle unknown relay protocol `op` values gracefully:

- **Relay receiving unknown client op:** Responds with `ERR { code: 4001, msg: "unknown op" }` (existing ADR-004 behavior).
- **Client receiving unknown relay op:** Logs the message and ignores it. MUST NOT disconnect. Unknown ops from the relay are assumed to be informational (like new `EVENT` types from a higher minor version).

### 13.5.3 Unknown Attestation Types

Unknown `attestation_type` tags (§9.5.2) MUST be preserved in storage and forwarding but ignored during trust evaluation. An SCP/1.0 implementation encountering an attestation with type tag `0x0010` (defined in SCP/1.2) stores it faithfully and passes it through, but does not factor it into trust scores. This ensures attestations are not lost during version transitions.

### 13.5.4 Unknown Capability URIs

The capability URI namespace (ADR-041) is self-versioning — each capability includes `/v{N}`. Unknown `scp:capability:*` URIs MUST be rejected by SDKs (existing ADR-041 rule — this prevents capability spoofing). Unknown `scp:system:*` URIs MUST be ignored. An identifier-scoped custom capability is always accepted, because its definer carries the authority for it and the protocol does not.

### 13.5.5 Unknown Context Modes

If a context's metadata declares a `ContextMode` value that the SDK does not recognize, the SDK MUST NOT join the context. Unknown modes may have security properties the SDK cannot enforce. The SDK SHOULD report the unrecognized mode to the application layer so the user can update their SDK.

## 13.6 Degraded Mode

When an implementation encounters a context or peer using a higher minor version, it operates in degraded mode: full participation in understood features, silent non-participation in unrecognized features. Degraded mode never reaches a Commit verdict, because no minor version changes one (§13.7.4).

### 13.6.1 Degraded Mode Behaviors

| Situation | Behavior |
|-----------|----------|
| Unknown fields in InnerEnvelope | Preserve for roundtrip forwarding. Process known fields normally. |
| Unknown fields in ContextParams | Reject `c`, and refuse to join (§13.5.1, `05-contexts.md` §5.12.3.5). A field that a Commit verdict reads is never unknown to a member, because adding one is a new rule set (§13.7.4). |
| Unknown relay EVENT type | Ignore. Continue normal operation. |
| Context `min_protocol_version` exceeds SDK version | Refuse to join. Report to application layer. |
| Unknown `ContextMode` | Refuse to join. Report to application layer. |
| Governance action variant outside the context's rule set | In an MLS context, every member rejects a Commit that carries one, because a new variant is a new rule set (§13.7.4). Do not propose or vote on it. Log warning. |
| Peer sends message with higher minor version | Process known fields. Ignore unknown. |
| Relay `hello` shows higher minor version | Proceed normally. |
| Relay `hello` shows higher major version | Disconnect. Try lower major version path. |

### 13.6.2 Degraded Mode Reporting

SDKs MUST expose degraded-mode status to the application layer. When operating in degraded mode, the SDK emits a structured event:

```
DegradedMode {
    context_id: ContextId,
    local_version: (u8, u8),
    remote_version: (u8, u8),    // highest version observed from peers
    unsupported_features: Vec<String>,  // human-readable descriptions
}
```

The application decides how to present this to users — update prompts, feature unavailability indicators, or silent acceptance.

## 13.7 Extension Point Registration

Extensions add protocol features without incrementing the protocol version. They are opt-in capabilities that implementations can advertise and negotiate independently. Extensions use the `scp:ext:` URI namespace.

### 13.7.1 Extension URI Format

```
scp:ext:{kebab-case-name}/v{integer}
```

Examples: `scp:ext:broadcast-projection/v1`, `scp:ext:media-signaling/v1`, `scp:ext:coap-transport/v1`.

The `scp:ext:` prefix is reserved for protocol-defined extensions. A third-party extension uses a URI scoped to its definer's identifier, written in the text form `03-identity.md` §3.1 fixes.

### 13.7.2 Extension Advertisement

Extensions are advertised through the two mechanisms of §13.3 that advertise the minor version. The service record advertises no extension, because an `SCPNode` entry carries its URL and nothing else (§13.3.1):

- **Relay `hello` event:** `extensions` array lists supported relay-side extensions.
- **`.well-known/scp`:** `relay_config` gains optional `extensions` array.

Context-level extensions are declared in `ContextParams` as an optional `extensions: Vec<String>` field. Contexts can require specific extensions for participation — a context that uses a new encryption scheme defined as an extension can declare it, and SDKs that don't support the extension refuse to join (same as `min_protocol_version`).

### 13.7.3 Extension Negotiation

Extensions follow the same highest-common model as version negotiation. There is no handshake — implementations use extensions they support and ignore extension-specific features they don't. If a context requires an extension (listed in `ContextParams.extensions`), SDKs that do not support the extension MUST NOT join.

### 13.7.4 Extension vs. Version Bump

| Change type | Mechanism |
|-------------|-----------|
| New optional field in existing structure that no Commit, proposal or leaf verdict reads | Minor version bump |
| New message type that no MLS Commit carries | Minor version bump |
| New attestation type | Extension (self-versioned via `attestation_type` tag) |
| New capability URI | Extension (self-versioned via `/v{N}` suffix per ADR-041) |
| New transport binding | Extension (independent of protocol version) |
| New `ContextMode` | Minor version bump (security implications require version gate); a mode is a genesis field of the context extension, and an SDK that lacks it refuses to join (§13.5.5), so every member of a context runs that mode's rules |
| Changed field encoding in signed structure | Major version bump + domain separator increment |
| Removed required field | Major version bump |
| A replacement MLS suite or HPKE suite | A new row of the suite table and a suite move (§13.8.2). No version bump: the context extension type and its verdict rules stay the same |
| Any other new encryption algorithm | Major version bump (security-critical) |
| New MLS proposal type, governance action variant, derived event-log leaf type or Commit class; a new field of the context extension that a verdict reads; or a changed rule that decides whether a member accepts an MLS Commit, a proposal or a leaf, or the state it derives from one (`05-contexts.md` §5.13.3; `07-trust-validation-and-capabilities.md` §7.3.1.1; `09-security-model.md` §9.7.1, §9.7.4.2, and the §9.18 constants they read) | Major version bump with a new context extension type ID |

**The context extension type names the rule set.** Each major version has its own context extension type ID (SCP/1: `0xFF02`, `05-contexts.md` §5.13.3). A group's GroupContext carries that type, and exactly one such type, and its `RequiredCapabilities` lists it. MLS admits no leaf that does not support every GroupContext extension and every required capability (RFC 9420 §7.3 and §11.1), so no implementation of another rule set joins the group. An implementation of several runs the rules of the type the group carries. A Commit's verdict therefore reads group state for its rules, never a version field a sender or a relay declares. `min_protocol_version` (§13.4) stays a floor on features outside Commits.

### 13.7.5 Registered Extensions

The initial SCP/1.0 release defines zero extensions. The extension registry is empty at launch. New extensions are defined in subsequent spec updates or ADRs, each with:

1. Extension URI
2. Scope (relay-side, client-side, or both)
3. Wire format additions (new fields, new message types)
4. Interaction with existing features
5. Forward compatibility impact

The extension registry is maintained as part of the protocol specification. There is no separate registry service — the spec is the registry. This follows the "protocol requires no operator" tenet.

## 13.8 Version Transition Procedure

### 13.8.1 A New Major Version

When a new major version is released:

1. **Dual-serve period.** Relays SHOULD serve both the old and new major version paths simultaneously for a transition period. The transition period length is defined in the version's release notes (recommended minimum: 6 months).
2. **Context migration.** Contexts do not automatically upgrade. A context created under SCP/1.x remains an SCP/1.x context. To use SCP/2.x features, create a new context and migrate members. Context migration tooling (member re-invitation, history reference) is an SDK concern, not a protocol concern.
3. **Identity continuity.** An identity's service record MAY carry `SCPNode` entries for several major versions (`03-identity.md` §3.10.13), and the identifier does not change across protocol versions.
4. **No implicit upgrade.** The protocol never silently upgrades a context or connection to a new major version. A suite move (§13.8.2) is no major version transition. All major version transitions are explicit — new URL path, new context, new wire format.

### 13.8.2 A Replacement Suite

ADR-073, post-quantum cryptography and algorithm replacement, decision 4, has a context change its algorithms without its members founding a new context. A **suite** here is one row of the suite table (`09-security-model.md` §9.5, "The suite table"): an MLS ciphersuite, and the HPKE suite that seals every key of a context running that ciphersuite. A **suite move** replaces a context's MLS group with a new group under a later row. `05-contexts.md` §5.16.8 states its records and checks.

**What a release states.** An SCP release that adds a row gives it two dates in Unix seconds:
- `move_from`: from this date a running context moves each context it runs to the row's suite;
- `refuse_from`: from this date a member treats every earlier row as retired, whether or not it saw its context move.

A release sets `move_from` at least 90 days after its own publication, and `refuse_from` at least 90 days after `move_from`, so that members update before a move leaves them behind. A release that answers a published break of the current suite may set both sooner. A later release may change either date. Different releases may therefore hold different dates, so no member's verdict on a chain item reads a date or a clock: a date decides only when a running context starts a move, and what a client does with its own submissions and joins.

**Who starts it.** The running context starts the move. No member proposes it and no vote decides it, because a context whose members do not vote would stay on a broken algorithm. It moves on or after `move_from`, or earlier once it holds a KeyPackage under the new suite for every member leaf.

**What stays the same.** A context keeps its `genesis_hash`, its `context_id`, its members and their roles, its governance state, its operator set, its event log and its chain. The two items of the move take the next two positions of that chain. They carry no event-log leaf, so `log_head_hash` does not change. The new group carries the same context extension type, `0xFF02`, and so the same verdict rules (§13.7.4). Those rules hold the checks of a suite move from the first release on, so a client that knows one suite can still judge a move to a later one.

**What is drawn again.** Every secret that was sealed or agreed under the old suite can be read by a party that recorded it and later breaks that suite. A move draws each of these again and seals it under the new suite:

| Secret | Who draws it, and when |
|---|---|
| Every MLS secret of the group | The new group, from KeyPackages under the new suite |
| Join-time key, and with it the head route | The running context, in the move (`05-contexts.md` §5.16.8) |
| Storage key | The running context, before the move, under its leaf operator's host wrapping key of the new suite (`05-contexts.md` §5.16.2 item 9) |
| Sender keys | Each member, before its first message after the move. The move sets `binding_epoch`, so every receiver refuses a message under an older key (`09-security-model.md` §9.16.10) |
| Access keys | The running context, for each member when it opens the new group and for a returning member at its return (`09-security-model.md` §9.17.2 item 7) |
| Broadcast keys | Each author, before its first message after the move. A subscriber registers again with a wrapping key of the new suite first (`05-contexts.md` §5.14.3) |
| Stable wrapping keys (`0xFF01`), host wrapping keys and device wrapping keys | Each owner, when its client first runs a release that carries the new row |
| Participation seed | The current admin's client, which MUST propose `RotateParticipationKey` when it installs the new group or returns (`07-trust-validation-and-capabilities.md` §7.3.2.1). Until that action executes, the old seed stays in use, and a party that breaks the old suite can sign participation statements with it |

A move does not change the genesis `ContextParams` or the `context_metadata_key` they hold, because `genesis_hash` commits them. A party that breaks the old suite reads both from an invitation it recorded, with the names and rules the genesis `ContextParams` state. It also reads every message it recorded before the move. No later step can take back either.

**A member whose app lacks the new suite.** Before the move it takes part as before, and nothing asks it to act. At the move:
- its client verifies the first of the two items, learns that the context moved to a suite it does not implement, stops submitting, and reports `SuiteUpdateRequired` with the suite's number to the application. It keeps the history it holds;
- it stays a member with its role, and holds no leaf in the new group. The move derives no `MemberLeft` leaf, and the member stays a voter where it was one, as a member that is offline does. Governance can still remove it;
- once it updates, its client asks its running context for a leaf and receives a Welcome, with no invitation and no vote. It reads messages sent from then on. It cannot read a message sent between the move and its return, because no key of the new group reached it.

**How a joiner and a restored device learn of a move.** Neither saw the move, so neither relies on having seen it:
- the address record, which the operators' host keys sign, names the context's current suite. A joiner refuses a Welcome under an earlier row than the highest-sequence address record it accepted names, and a restored device opens no context link under one;
- from `refuse_from`, both refuse every suite of an earlier row without reading any record.

Between the two dates, a joiner that reaches only nodes that withhold the newer address record can be given a Welcome to the old group. That takes a threshold of the operators' host keys as well, because the chain entry, the baseline and the address record all carry their signatures.

**From `refuse_from` on.** A client whose clock is at or past `refuse_from` of a row it implements, in a context still on an earlier row:
- signs, seals and submits nothing under the retired suite, joins no context under it, and mints no KeyPackage under it;
- still reads the chain up to the head its running context serves, through any move that chain holds, because operators' host keys sign each entry and the retired suite does not. It then closes its link and reports `SuiteRetired`;
- installs the new group and resumes when the chain it reads holds the move.

A running context may move after `refuse_from`, and a member accepts that move as it accepts one before that date. A context whose host never updates stops there. Its operators can move it to an updated host computer (`05-contexts.md` §5.16.2, "Move"), which then performs the suite move.

**What a suite move does not replace.** A suite move changes the group's leaf signatures, because the MLS ciphersuite names them. It does not change the keys of an identity: an identity's `#active`, root, recovery and host keys change by key events (`09-security-model.md` §9.7.4.2). How SCP retires a signature algorithm that those keys use, when signatures already made under it can no longer be trusted, is open (`00-open-questions.md`, "Retiring an identity signature algorithm").

## 13.9 Implementation Conformance

An implementation claiming SCP/1.x conformance MUST:

1. Include the `version` field as the first field in all wire structures (§13.2).
2. Set `version` to `0x0100` (SCP/1.0) or the highest minor version it fully implements.
3. Ignore unknown fields in all deserialized structures, except `InnerEnvelope` and `OuterEnvelope` where unknown fields MUST be preserved for forward-compatible roundtripping with full type fidelity (§13.5.1), and `ContextParams`, whose RFC 8785 form `c` a client rejects when it holds a member the `05-contexts.md` §5.12.3.5 table does not list (§13.5.1).
4. Handle unknown relay ops without disconnecting (§13.5.2).
5. Preserve unknown fields in `InnerEnvelope` and `OuterEnvelope` when forwarding or re-serializing — including intermediaries, SDK storage layers, and relays (§13.5.1).
6. Refuse to join contexts with unrecognized `ContextMode` (§13.5.5).
7. Refuse to join contexts with `min_protocol_version` higher than supported (§13.4).
8. Report degraded-mode status to the application layer (§13.6.2).
9. In an MLS context, run the verdict rules of the one context extension type the group's GroupContext carries, and refuse a group that carries none the implementation implements, or more than one (§13.7.4).
10. Carry the suite table of its release, and refuse a retired suite as §13.8.2 states.

Conformance testing for version handling is part of the SDK conformance suite (§16).
