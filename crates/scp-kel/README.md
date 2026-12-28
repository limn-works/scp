# scp-kel

The **key-event log** for SCP (Shared Context Protocol), as
`09-security-model.md` §9.7.4.2 defines it: the codec for a key event's byte
constructions, the identifier and routing derivations, the validation of an
entry's served events into chains (R3), and the replay of a validated chain
into key state (R8). Each has exactly one implementation (ADR-063,
implementation constraints).

This crate owns:

- `EventPreimage` and its parts (`EventKind`, `StandingRootDeclaration`,
  `SignerGroup`, `SignerGroupRole`, `InstalledRootSet`, `KeyStateSnapshot`,
  `SnapshotEntry`, `Continuation`, `InstalledKey`) — the thirteen-field
  key-event preimage, with one typed constructor per kind that places every
  sentinel the kind carries, derives field 9 from the snapshot, and writes
  field 13, the composite public keys of the signing keys the event
  installs. A snapshot entry names its key by `key_id`; a `Host` entry
  carries its `host_wrap_key_id` and a `Device` entry a `wrapping_key_id`.
- `encode_preimage` and `decode_preimage` — the only constructors of
  `EncodedPreimage`, which holds a preimage with its field bytes; the
  signed preimage is `"SCP-KEL-EVENT-V1:" ‖ fields`, with the separator
  implied, so no accessor strips it. Its `event_digest` and
  `inception_identifier` (`None` for every kind but `Inception`) read those
  bytes and cannot fail. Both directions read one count-bound table, pair
  each algorithm list with its index list (`AlgorithmListLength` where the
  lengths differ, `AlgorithmNotAdmitted` for an algorithm the group does not
  admit) and read one encoded-length function over the pairs (the signed
  preimage plus 4,732 bytes per composite index and 16,224 per SLH-DSA
  index, at most `MAX_EVENT_BYTES`), so encode succeeds exactly where decode
  of its output succeeds (§9.7.4.2, the count-bound rule; §9.18.17). Decode
  errors split by stage: `HeaderError` for fields 1 to 7 and step 4's
  checks, `BodyError` for fields 8 to 13.
- `decode_event` — reads one §9.10.12 event unit (`BE32(len)`, the signed
  preimage, the signature field) into an `EventUnit` whose variant is the
  stage of §9.7.4.2's check order that stopped it: `Unframed` (step 1),
  `NoSeparator` (step 2), `HeaderFailed` (step 4, with its `HeaderError`) or
  `Read`. A `ReadUnit` holds the `EventHeader` of fields 1 to 7, whose
  `HeaderGroup`s pair each index with its algorithm (`NamedSigner`), the
  signature-field walk (step 5) as a `SignatureField` of `NamedSignature`s
  with the bytes the unit consumed, or a `SignatureFieldError`, and the
  body decode, kept apart. Fields 1 to 13 are parsed once.
- `RawSignedPreimage` — the received signed preimage of a unit past step 2,
  built only by `decode_event`, which strips the separator once and keeps
  the field bytes: its `identifier` (hashed from the received
  bytes, so it exists even when the body fails to decode), its
  `event_digest`, and `inception_zero_checks`, R3's inception header checks
  read with the header's own reader (`InceptionHeaderDefect`).
- `derive_identifier` — `SHA-256("SCP-KEL-ID-V1:" ‖ inception signed preimage)`,
  refusing any preimage that is not a zero-position inception.
- `prerotation_commitment`, `key_event_seal` and `host_key_fingerprint` — the
  pre-rotation commitment over a 48-byte SLH-DSA public key, the key-event
  seal, and a host key's 20-byte fingerprint over the operator, the host
  key's `key_id` and its `host_wrap_key_id` (`05-contexts.md` §5.16.5).
- `routing_id` — the four routing identifiers an identifier's objects are
  stored under (§9.7.4.2 R13, §9.18.2).
- `IndexedSignature` (`Composite(ScpSignature)`, 4,732 bytes, or
  `SlhDsa(SlhDsaSignature)`, 16,224 bytes), `IndexedSignature::read`
  (failing with `IndexedSignatureReadError`), and `verify_indexed` (failing
  with `IndexedSignatureError`) — one entry of a signature field, walked by
  the algorithm field 7 names, and verified over the whole signed preimage,
  separator included: a composite signature under `SignatureContext::Root`
  with `scp_crypto::composite::verify`, an SLH-DSA signature under
  `SignatureContext::Recovery` with `scp_crypto::slh_dsa::verify`
  (§9.7.4.2, the indexed signature). `signature_len` and
  `key_event_context` give each algorithm's length and context.
- `KeyEventSigner` — the one contract every key-event member signs through
  (§9.7.4.2 R10). `sign_change` takes a `SigningChange`, whose
  `signed_preimage` is the message every signer signs, and the
  `SignatureContext` to sign under; `sign_probe` takes a `CustodyProbe`.
  `sign_change` returns an `IndexedSignature` and `sign_probe` a
  `ProbeSignature`, which no conversion turns into an `IndexedSignature`;
  each fails with a `KeyEventSignError`. Its futures are `MaybeSend`: `Send`
  on every target but wasm32, where the browser client awaits a
  wasm-bindgen `JsFuture`.
- `CustodyProbe` — §9.7.4.1 item 5 step d's reachability probe. `fresh` draws
  its 32-byte nonce from the operating system's random source and fails with
  `ProbeNonceError` when that source fails; `new`, compiled only under
  `cfg(test)` or the `testing` feature, takes the nonce. A probe is neither
  `Clone` nor `Copy`. `message` is the 53 bytes
  `"SCP-CUSTODY-PROBE-V1:" ‖ nonce`, signed under `Root` by a composite key
  and under `Recovery` by an SLH-DSA key.
- `ProbeSignature` — a signature over a `CustodyProbe`. `verify(&probe, &key)`
  verifies it over `message` under the context of the key's algorithm.
- `validate_entry` — §9.7.4.2 R3's check order over an entry's served units,
  the one reader of them: it assembles the units by predecessor digest, runs
  every check, and returns an `EntryValidation` whose `EntryVerdict` is
  `Valid` with the `ValidChains`, `InceptionInvalid`, or `NoInception`, and
  every `Discarded` unit with its `EventDefect`, `CheckStep` and
  `FailureClass`. A defect past the inception is a discard, never a verdict
  on the identity. `ValidatedChain` is built only here: `extend` reads one
  more unit, `prefix` cuts it at a position, and `validate_change` checks a
  candidate preimage into a `ValidatedChange`. `HeldHead` and `SigningChange`
  carry the head a signer signs at. `ValidChains::single` returns the chain
  of an unforked entry and `None` for a forked one; choosing among forks is
  R6's fork choice (SCP-310), so no accessor returns one fork of several.
- `replay` and `key_state_at` — the key state the adopted `ValidatedChain`
  derives at its head or at one of its events (R8): that position's latest
  snapshot with the standing commitment there, nothing diffed or merged, as a
  `ReplayedState` carrying the identifier, the position's digest and
  sequence, and the `#active` key and root count R3 resolved for that
  snapshot (`active_key`, `root_members`, `root_count`). Each key entry's
  `public_key` is the key the installing event's field 13 carried, tied to
  its `key_id`, and `None` on a `Device` entry alone. `ReplayedState` has no
  public constructor, so every one comes
  from a validated chain; `key_state_at` fails with `NotOnChain` for a
  digest the chain does not hold.

The key-state value types (`Identifier`, `KeyState`, `KeyEntry`,
`CommitmentEntry`, `StandingCommitment` (`Fixed` or `Abandoned`),
`FixedCommitment` and the four name-bound enumerations) come from `scp-did`;
key validation, `key_id`s and signature verification come from `scp-crypto`.

The crate is a wasm-safe Layer 1 crate (`.docs/architecture.md`, "Layered
Dependency Graph"): no async runtime, no I/O, no clock, and no pointer-width
integer or float on the wire. `KeyEventSigner` declares future-returning
methods, and this crate runs no future. It compiles to
`wasm32-unknown-unknown`.
`scripts/check-protocol-deps.sh` rejects an async-runtime or platform edge in
its dependency tree.
