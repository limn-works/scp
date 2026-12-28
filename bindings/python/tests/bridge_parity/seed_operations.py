"""Seed operation library for cross-bridge parity tests.

Each OpSpec describes:
  - `name`: test ID
  - `py_call`: a function that runs the op on the in-process PyO3 bridge
    and returns a raw dict response (pre-normalization).
  - `node_call`: a dict sent via JSON-RPC to the Bun runner; the runner
    dispatches on the "op" name and returns a raw dict response.
  - `schema`: OpSchema used to normalize both responses for comparison.

Adding a new op is ~20 lines: one `OpSpec`, one `py_call`, one case in
the Bun runner's dispatch. The library is append-only.

Storage-required model (ADR-049 / spec §17.6): any op that creates a
context MUST first attach a supervisor backed by a storage backend. The
PyO3 runtime never defaults storage and `SCP({"type": "in_memory"})` (bare constructor) carries
none, so a context op on a bare instance fail-closes with SCP-CTX-2001.
Such ops use `OpContext.attached_scp()`, which calls
`configure_local_transport(did)` — the bridge-layer DEV affordance that
seeds an encrypted in-memory store and attaches a local-transport
supervisor in one shot. The alt-bridge runners need no equivalent explicit
call: NAPI/UniFFI seed their in-memory `mls_storage` at CONSTRUCTION TIME
(`new_napi` / `new_uniffi`). Both sides therefore end up backed by an in-memory store
and emit identical canonical output. See `OpContext.attached_scp` for the
full rationale. Non-context ops (identity_create, scpid_sign error paths,
transport_status) need no supervisor and keep the bare `SCP({"type": "in_memory"})` constructor.

Current op library: 15 ops (`SEED_OPS` below). The first 5 are the MVP per ADR-046;
ops 6-10 cover outlet registration, UCAN mint/validate-error, transport
status, and filtered event-log query; op 11 pins the
unregistered-DID rejection code (SCP-IDENT-1001) across every bridge;
the structured `ucan_evaluate` op pins the six-boolean
`CapabilityValidation` return (no-throw partial-false path) across
every bridge; `outlet_capability_parse` replays the §5.4.2.1 parse
fixture `tests/conformance/vectors/outlet_capability_parse.json` through
every bridge's scoped-capability check; `event_log_verify_parity_real_lifecycle_event`
pins the event-log verify answers for inclusion and absence claims at a
head the runner computes, against a foreign root, past the log, on a
present event, and on non-canonical event bytes.
Crypto outputs compare byte-exactly: `identity_create_deterministic`
pins DID + identity-key verifying bytes under a fixed seed, and
`sign_message` pins the SCPID signature byte-exactly under the
`signed_at_override` testing affordance (see `scp-runtime::scpid_sign`).
The latter also derives a distinct `#active` key from `seed[32..64]`
under the `testing` feature, matching scp-core's two-key
`DidDht::create` sequence.

Resolved divergences (previously xfail'd tripwires, now full parity):
  - context_id format (§18.4.1): all three bridges emit 64-char lowercase
    hex via `hex::encode(32 random bytes)`. PyO3's `generate_context_id`
    (crates/scp-ffi/src/types.rs) remains the reference.
  - event_log_append starting sequence: all bridges emit `ContextCreated`
    at context-create time via `builder_create_context`. PyO3 was rewired
    from `NoOpEventLogProvider` to `MerkleEventLogProvider` matching the
    NAPI/UniFFI bridges.
  - invalid_capability_rejected unregistered-DID code: aligned on
    SCP-IDENT-1001 (identity-domain, identity-not-found) across bridges.
    The MVP op exercises the malformed-challenge path (SCP-IDENT-1038,
    shared); `unregistered_did_rejected` (op 11 below) locks the
    IDENT-1001 alignment into the parity gate.
  - sign_message signature byte-exactness: previously shape-only because
    Ed25519 covers a wall-clock `signed_at`. Now byte-exact via the
    `signed_at_override` parameter on `scpid_sign`, wired across all
    three bridges + scp-core under the `testing` feature. Paired with a
    distinct `#active` key (derived from `seed[32..64]` to
    match scp-core's two-key sequence) so the signature hashes are
    identical across every bridge.

----------------------------------------------------------------------
XFAIL-STRICT POLICY — READ BEFORE LANDING A FIX
----------------------------------------------------------------------
The `xfail_bridges` / `xfail_reason` fields on an OpSpec translate to
`@pytest.mark.xfail(strict=True)` in `test_bridge_parity.py`. "Strict"
means: if the divergence is fixed and the test starts PASSING, CI FAILS
with XPASS. That is by design — silent passes would hide that the fix
also needs a harness update.

When fixing a newly discovered divergence:
  1. Remove `xfail_bridges=(...)` and `xfail_reason=...` from the OpSpec.
  2. Update the op's docstring block to drop the "xfail'd" language.
  3. Run the full parity suite locally; all cases should pass.

There is no separate tracking document — git history and the inline
docstrings on each OpSpec carry the rationale.
----------------------------------------------------------------------
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .normalizer import FieldSpec, OpSchema

# ---------------------------------------------------------------------------
# Shape constants — single source of truth for what cross-bridge output
# is expected to look like. Updating these is the primary way to tighten
# parity guarantees over time.
# ---------------------------------------------------------------------------

# did:dht zbase32 DIDs are "did:dht:z" + 40..200 zbase32 chars.
# zbase32 alphabet (RFC draft): ybndrfg8ejkmcpqxot1uwisza345h769
DID_DHT_PATTERN = r"did:dht:z[ybndrfg8ejkmcpqxot1uwisza345h769]{40,200}"

# Spec §18.4.1: context IDs MUST be 64-char lowercase hex. All three bridges
# (PyO3, NAPI, UniFFI) now emit spec-compliant hex IDs via
# `hex::encode(32 random bytes)` — regex is fully anchored to reject any
# non-conformant format (e.g. the legacy `ctx-<uuidv4>` shape the parity
# harness caught).
CONTEXT_ID_PATTERN = r"^[0-9a-f]{64}$"

# All three bridges reject the malformed SCPID challenge with
# SCP-IDENT-1038 (validation error) before they ever reach the identity
# registry lookup. This is the parity we want: the challenge's
# protocol/shape validation is shared via scp-protocol, so all bridges
# agree on the code.
#
# Note: the valid-challenge + unregistered-DID path historically diverged
# (PyO3 SCP-IDENT-1001, NAPI SCP-PERM-3023). The
# bridges are now aligned on SCP-IDENT-1001 (identity-domain, identity-not-
# found). The MVP op below exercises the malformed-challenge path per
# ADR-046; the companion `unregistered_did_rejected` op locks the
# IDENT-1001 alignment into the parity gate.
EXPECTED_INVALID_CAPABILITY_CODE = "SCP-IDENT-1038"
# Pinned SCP-IDENT-1001 code for the valid-challenge + unregistered-DID
# path. Used by `OP_UNREGISTERED_DID_REJECTED` below.
EXPECTED_UNREGISTERED_DID_CODE = "SCP-IDENT-1001"

# Shape-valid `did:dht:z…` DID that is NOT registered in any bridge's
# identity registry. zbase32 suffix is 64 chars, which decodes to 40 bytes
# (not the 32 bytes a real did:dht key would) — so the UniFFI path (which
# validates the DID's zbase32 suffix when it resolves the DID) also
# surfaces the same error through `From<IdentityError>` → IDENT-1001. The
# DID still passes the bridge-level `validate_did` shape check
# (`did:{method}:{id}` with lowercase-alphanumeric method), so every
# bridge enters its registry lookup path before rejecting. Pinned fixture
# — do not change without updating every runner.
FAKE_UNREGISTERED_DID = "did:dht:znever1never1never1never1never1never1never1never1never1never1neva"


# ---------------------------------------------------------------------------
# OpSpec: a single cross-bridge op
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class OpContext:
    """Per-op execution context passed to py_call.

    Holds the imported PyO3 module so py_call closures don't need to
    re-import. Carries a scratch dict for ops that build on each other
    within a single test (none do currently, but the hook is here for
    future expansion without a refactor).
    """

    scp_core: Any
    scratch: dict[str, Any]

    def attached_scp(self, seed: bytes | None = None) -> tuple[Any, Any]:
        """Build a fresh PyO3 `SCP` with a supervisor attached, plus an identity.

        Storage-required model (ADR-049 / spec §17.6): the PyO3 runtime
        never defaults storage, and `PyBridgeInstance::new_py` (the bare
        `SCP({"type": "in_memory"})` constructor) carries no storage backend. Any context /
        event-log / outlet / UCAN-with-context op therefore needs a
        supervisor attached *with* a storage backend first, otherwise the
        supervisor build fails closed and the op surfaces SCP-CTX-2001.

        `configure_local_transport(did)` is the sanctioned bridge-layer
        DEV affordance: it seeds the encrypted in-memory storage backend
        (the equivalent of `SCP.with_storage({"type": "in_memory"})`)
        *and* attaches a `LocalTransportProvider`-backed supervisor in one
        call. This is exactly the affordance the production relay path
        (`configure_relay_transport`) deliberately does NOT provide — it
        fail-closes without storage so a forgetful production caller never
        silently runs on an ephemeral in-memory store.

        Cross-bridge parity note: the NAPI and UniFFI (Kotlin/Swift)
        constructors seed their in-memory `mls_storage` backend AT
        CONSTRUCTION TIME (see `new_napi` / `new_uniffi` in the respective
        `runtime.rs`), so their `context_create` auto-attaches a supervisor
        with no explicit attach call. PyO3 alone defers the dev
        affordance to `configure_local_transport`. This helper is the PyO3
        equivalent of those bridges' constructor-time seeding, so both
        sides of every parity comparison end up backed by an encrypted
        in-memory store and emit byte-identical canonical output.

        Returns the attached `SCP` instance and the created identity so
        callers can reference `identity.did`.
        """
        scp = self.scp_core.SCP({"type": "in_memory"})
        identity = (
            scp.identity_create("in_memory", seed)
            if seed is not None
            else scp.identity_create("in_memory")
        )
        scp.configure_local_transport(identity.did)
        return scp, identity


@dataclass(frozen=True)
class OpSpec:
    name: str
    py_call: Callable[[OpContext], dict[str, Any]]
    node_call: dict[str, Any]
    schema: OpSchema
    # Bridges for which this op is a known divergence (xfail'd). Empty
    # tuple means all bridges are expected to pass. Inline docstrings on
    # each OpSpec carry the rationale when the tuple is non-empty.
    xfail_bridges: tuple[str, ...] = ()
    xfail_reason: str = ""
    # Post-normalization absolute-value assertions. Each tuple is
    # (dotted_field_path, expected_value). Checked AFTER the PyO3 vs alt
    # bridge equality assert — so both sides must agree on the value AND
    # the value must equal the literal we committed to.
    #
    # Rationale: "exact" comparators only verify that PyO3 and the alt
    # bridge produce the SAME value. If all bridges drift together (e.g.
    # all three start returning "UNKNOWN"), parity holds but the spec
    # commitment breaks silently. `expected_values` pins the ground truth.
    #
    # Use for fields whose value is a spec-level commitment (error codes,
    # protocol strings). Do NOT use for values that legitimately vary per
    # call (DIDs, signatures, timestamps) — those belong on `FieldSpec`
    # as `regex`/`timestamp_window`.
    expected_values: tuple[tuple[str, Any], ...] = ()


def _extract_code(text: str) -> str | None:
    """Best-effort extraction of an SCP-XXXX-NNNN code from a message."""
    m = re.search(r"SCP-[A-Z]+-\d+", text)
    return m.group(0) if m else None


# ---------------------------------------------------------------------------
# op 1: identity_create_deterministic
#
# Each bridge creates its own identity using a FIXED 32-byte seed fed
# through the `testing`-gated `seed` parameter on `identity_create`. The
# seed drives `rand::rngs::StdRng::from_seed` (same KDF across every
# bridge per ADR-046), so:
#   - the identity-key Ed25519 private bytes are byte-identical,
#   - the DID derived from `z{zbase32(identity_pubkey)}` is byte-identical,
#   - the exposed `verifying_key` hex is byte-identical.
#
# Both `did` and `verifying_key` are compared EXACTLY against the known
# expected values below. Any drift in the underlying keygen or DID
# derivation breaks the test immediately.
# ---------------------------------------------------------------------------


# Fixed 32-byte seed used by every bridge on this op. 0x7B chosen
# arbitrarily — any stable seed works; changing it invalidates the
# expected DID/verifying_key below (recompute both).
PARITY_SEED_HEX = "7b" * 32

# Expected outputs under `PARITY_SEED_HEX`. These are the ground truth
# the bridges are being held to. If legitimate key-derivation changes
# (e.g. StdRng algorithm update) require moving these, update all three
# bridges AND these constants in the same PR.
#
# Derivation: `SigningKey::from_bytes(StdRng::from_seed([0x7b; 32])
# .fill_bytes(32))`, verifying key = SigningKey.verifying_key().to_bytes().
# DID = `did:dht:z{zbase32(verifying_key)}`.
#
# To regenerate after a legitimate KDF bump, run:
#   cargo test -p scp-identity print_parity_seed_expected_values \
#     -- --ignored --nocapture
EXPECTED_SEEDED_VERIFYING_KEY_HEX = (
    "4a08f8429d35967b4f0e2d987f45e1220d8173ace4097a539a6103ced5611f0c"
)
EXPECTED_SEEDED_DID = "did:dht:zjerxoow7gsm8suaqfsc86txbreganh7chorzwwh4crbh7imbdhgy"


def _py_identity_create(ctx: OpContext) -> dict[str, Any]:
    seed = bytes.fromhex(PARITY_SEED_HEX)
    scp = ctx.scp_core.SCP({"type": "in_memory"})
    identity = scp.identity_create("in_memory", seed)
    return {
        "did": identity.did,
        "custody": "in_memory",
        "verifying_key": identity.verifying_key,
    }


OP_IDENTITY_CREATE = OpSpec(
    name="identity_create_deterministic",
    py_call=_py_identity_create,
    node_call={
        "op": "identity_create",
        "args": {"custody": "in_memory", "seed_hex": PARITY_SEED_HEX},
    },
    schema=OpSchema(
        fields=(
            # Exact DID + verifying_key comparison is the whole point of
            # the seeded path: both sides must derive the same bytes.
            FieldSpec("did", "exact"),
            FieldSpec("custody", "exact"),
            FieldSpec("verifying_key", "bytes_from_hex"),
        )
    ),
    # Ground-truth pinning: the `expected_values` tuples below anchor
    # the DID + verifying_key to the literal outputs produced by
    # `SigningKey::from_bytes(StdRng::from_seed([0x7b; 32]).fill_bytes(32))`.
    # If the KDF ever changes (e.g. rand crate algorithm bump), these
    # constants must move in the same PR that changes all three bridges.
    expected_values=(
        ("did", EXPECTED_SEEDED_DID),
        # `bytes_from_hex` canonicalizes to base64 in the normalizer, so
        # the expected value must also be the base64 of the raw key.
        (
            "verifying_key",
            __import__("base64")
            .b64encode(bytes.fromhex(EXPECTED_SEEDED_VERIFYING_KEY_HEX))
            .decode("ascii"),
        ),
    ),
)


# ---------------------------------------------------------------------------
# op 2: context_create
#
# Random context ID per bridge, freshly-created identity per bridge.
# Compare shapes plus the deterministic `mode` echo. The context_id
# regex is anchored to the spec-compliant hex form per §18.4.1 — all
# three bridges (PyO3, NAPI, UniFFI) emit `hex::encode(32 random
# bytes)`.
# ---------------------------------------------------------------------------


# Every create declares a non-empty ceiling: the PyO3 and NAPI bridges reject
# an absent or null one with SCP-VALID-7004 and an empty one with SCP-VALID-7005
# (construction.md M2).
_PARITY_CEILING = ["messages:read", "messages:write"]


def _py_context_create(ctx: OpContext) -> dict[str, Any]:
    scp, identity = ctx.attached_scp()
    params = {
        "governance": {"model": "single_admin"},
        "epoch_retention": 8,
        "outlet_registration_policy": {"rules": []},
        "mode": "encrypted",
        "ceiling": _PARITY_CEILING,
    }
    handle = scp.context_create(identity.did, params)
    return {
        "context_id": handle.context_id,
        "creator_did": identity.did,
        "mode": "encrypted",
    }


OP_CONTEXT_CREATE = OpSpec(
    name="context_create",
    py_call=_py_context_create,
    node_call={
        "op": "context_create",
        "args": {
            "params": {
                "governance": {"model": "single_admin"},
                "epochRetention": 8,
                "outletRegistrationPolicy": {"rules": []},
                "mode": "encrypted",
                "ceiling": _PARITY_CEILING,
            }
        },
    },
    schema=OpSchema(
        fields=(
            FieldSpec("context_id", "regex", pattern=CONTEXT_ID_PATTERN),
            FieldSpec("creator_did", "regex", pattern=DID_DHT_PATTERN),
            FieldSpec("mode", "exact"),
        )
    ),
)


# ---------------------------------------------------------------------------
# op 3: invalid_capability_rejected
#
# Error-path parity: both bridges must reject an invalid SCPID sign
# attempt with a structured error code. The DID is unregistered (we
# pass a syntactically valid but never-created DID).
#
# Real divergence caught by the harness: differing codes per bridge.
# PyO3 returned SCP-IDENT-1001 (reference); NAPI returned SCP-PERM-3023.
# Aligned across the bridges on
# SCP-IDENT-1001 for the unregistered-DID path; the op below exercises
# the malformed-challenge path (SCP-IDENT-1038, shared), and
# `OP_UNREGISTERED_DID_REJECTED` (op 11) locks in the IDENT-1001 path.
# ---------------------------------------------------------------------------


def _py_invalid_sign(ctx: OpContext) -> dict[str, Any]:
    scp = ctx.scp_core.SCP({"type": "in_memory"})
    try:
        scp.scpid_sign(
            "did:dht:znevercreatednevercreatednevercreatednevercreated",
            "#active",
            '{"protocol":"scpid/1","nonce":"00","audience":"x","issued_at":0,"expires_at":0}',
        )
    except Exception as err:  # we want the error shape — test surface
        err_type = type(err).__name__
        code = getattr(err, "code", None) or _extract_code(str(err))
        return {
            "error": {
                "type": err_type,
                "code": code or "UNKNOWN",
                "message": str(err),
            }
        }
    return {"error": {"type": "none", "code": "NONE", "message": "no error raised"}}


OP_INVALID_CAPABILITY = OpSpec(
    name="invalid_capability_rejected",
    py_call=_py_invalid_sign,
    node_call={"op": "invalid_capability_rejected", "args": {}},
    schema=OpSchema(
        fields=(
            FieldSpec("error.type", "ignore"),
            # `error.code` must be an exact match. All three bridges
            # should produce EXPECTED_INVALID_CAPABILITY_CODE for this
            # malformed-challenge path.
            FieldSpec("error.code", "exact"),
            FieldSpec("error.message", "ignore"),
        )
    ),
    # Pin the absolute value so joint drift (e.g. all bridges switching
    # to "UNKNOWN" together) cannot pass parity silently. SCP-IDENT-1038
    # is the committed shared code for the malformed-challenge path;
    # this assertion enforces that commitment.
    expected_values=(("error.code", EXPECTED_INVALID_CAPABILITY_CODE),),
)


# ---------------------------------------------------------------------------
# op 4: event_log_append
#
# Cross-bridge exposed path: create a context, then query the event log.
# Compare event count + first event type + starting sequence exactly.
#
# All three bridges (PyO3, NAPI, UniFFI) emit a `ContextCreated`
# event at context-create time via `builder_create_context` in scp-runtime.
# The PyO3 bridge was previously wired to `NoOpEventLogProvider` and so
# returned an empty log for this path; it now uses `MerkleEventLogProvider`
# matching the other bridges.
# ---------------------------------------------------------------------------


def _py_event_log_append(ctx: OpContext) -> dict[str, Any]:
    scp, identity = ctx.attached_scp()
    handle = scp.context_create(
        identity.did,
        {
            "governance": {"model": "single_admin"},
            "epoch_retention": 8,
            "outlet_registration_policy": {"rules": []},
            "mode": "encrypted",
            "ceiling": _PARITY_CEILING,
        },
    )
    events = scp.event_log_query(handle.context_id, None)
    first = events[0] if events else None
    if first is None:
        return {"event_count": 0, "first_event_type": "", "first_sequence": 0}
    return {
        "event_count": len(events),
        "first_event_type": str(first.event_type),
        "first_sequence": int(first.sequence),
    }


OP_EVENT_LOG_APPEND = OpSpec(
    name="event_log_append",
    py_call=_py_event_log_append,
    node_call={"op": "event_log_append", "args": {}},
    schema=OpSchema(
        fields=(
            FieldSpec("event_count", "exact"),
            FieldSpec("first_event_type", "exact"),
            FieldSpec("first_sequence", "exact"),
        )
    ),
)


# ---------------------------------------------------------------------------
# op 5: sign_message (via SCPID)
#
# Each bridge creates an identity using the shared parity seed, then
# generates a challenge and signs it via SCPID. Under the `testing`-
# gated `signed_at_override` affordance (wired across all three bridges
# and `scp-runtime::scpid_sign`), the harness pins `signed_at` in the
# canonical hash to `PARITY_SIGNED_AT_MS`. Combined with:
#
#   - seed → identity key (`#0`) and active key (`#active`) both byte-
#     identical across bridges (StdRng::from_seed stream consumed in the
#     same order by every bridge),
#   - `PARITY_NONCE_HEX` pinned in the challenge,
#   - fixed audience string,
#
# every bridge's Ed25519 signature is byte-identical. This FieldSpec
# uses `bytes_from_hex` + an `expected_values` pin so the gate catches
# any drift in the SCPID canonical-hash construction, the key-sequence
# contract, or the override plumbing.
# ---------------------------------------------------------------------------


# Pinned Unix millisecond timestamp stuffed into the SCPID canonical
# hash. The challenge's issued_at / expires_at must straddle this value;
# we use a far-future `expires_at` (year 2286) so wall-clock expiry
# never trips.
PARITY_SIGNED_AT_MS = 1_700_000_000_000
PARITY_CHALLENGE_EXPIRES_AT_MS = 9_999_999_999_000
# Fixed 32-byte nonce so the canonical hash is fully determined.
PARITY_NONCE_HEX = "aa" * 32

# Pinned SCPID signature under the fixture above. Ground truth is
# produced by `scp-runtime::tests::print_parity_sign_golden_value`:
#   cargo test -p scp-runtime --lib print_parity_sign_golden_value \
#     -- --ignored --nocapture
# If you change the seed, canonical-hash construction, or override
# plumbing, rerun that test and update this literal in the same PR.
EXPECTED_SEEDED_SIGNATURE_HEX = (
    "b46755a5bebcfe331e9f937e9668302a4283b490752f0c4e9260b879acf2e9d7"
    "3f4476765c4f4f11c47e61fcbe6c0611acbff84af6e3ce9ed5fa8ceaa6672d0b"
)


def _pinned_challenge_json(audience: str = "https://parity-test.example.com") -> str:
    """Build the pinned SCPID challenge used by the parity sign path.

    Mirrored in `node_bridge_runner.ts::patchChallengeForOverride` so
    every bridge feeds an IDENTICAL challenge into `scpid_sign`.
    """
    return json.dumps(
        {
            "protocol": "scpid/1.0",
            "nonce": PARITY_NONCE_HEX,
            "audience": audience,
            "issued_at": PARITY_SIGNED_AT_MS,
            "expires_at": PARITY_CHALLENGE_EXPIRES_AT_MS,
        }
    )


def _py_sign_message(ctx: OpContext) -> dict[str, Any]:
    seed = bytes.fromhex(PARITY_SEED_HEX)
    scp = ctx.scp_core.SCP({"type": "in_memory"})
    identity = scp.identity_create("in_memory", seed)
    challenge_json = _pinned_challenge_json()
    response_json = scp.scpid_sign(
        identity.did,
        "#active",
        challenge_json,
        PARITY_SIGNED_AT_MS,
    )
    response = json.loads(response_json)
    return {
        "protocol": response.get("protocol"),
        "did": response.get("did"),
        "signing_key_id": response.get("signing_key_id"),
        "signature": response.get("signature"),
    }


OP_SIGN_MESSAGE = OpSpec(
    name="sign_message",
    py_call=_py_sign_message,
    node_call={
        "op": "sign_message",
        "args": {
            "audience": "https://parity-test.example.com",
            "ttl_seconds": 60,
            "payload": "parity-test-v1",
            "seed_hex": PARITY_SEED_HEX,
            "signed_at_override": PARITY_SIGNED_AT_MS,
        },
    },
    schema=OpSchema(
        fields=(
            FieldSpec("protocol", "exact"),
            FieldSpec("signing_key_id", "exact"),
            # DID is byte-exact under the shared seed.
            FieldSpec("did", "exact"),
            # Signatures are now byte-exact under the shared seed +
            # pinned override. `bytes_from_hex` canonicalizes to base64
            # in the normalizer, so the expected literal must match.
            FieldSpec("signature", "bytes_from_hex"),
        )
    ),
    expected_values=(
        ("did", EXPECTED_SEEDED_DID),
        (
            "signature",
            __import__("base64")
            .b64encode(bytes.fromhex(EXPECTED_SEEDED_SIGNATURE_HEX))
            .decode("ascii"),
        ),
    ),
)


# ---------------------------------------------------------------------------
# op 6: outlet_register
#
# Register a single valid outlet in a fresh context. No bridge builds the
# outlet Commit yet (SCP-342), so every bridge validates the registration,
# runs the lifecycle gate and the capability check, and then refuses with
# SCP-OUTLET-6036; the op pins that every bridge refuses with the same code.
# ---------------------------------------------------------------------------


# Ceiling must include `outlet:register` to permit the registration action.
_OUTLET_CEILING = ["messages:read", "messages:write", "outlet:register", "outlet_call:*"]
_OUTLET_NAME = "parity_probe"
_EXPECTED_OUTLET_REGISTER_CODE = "SCP-OUTLET-6036"
_OUTLET_SCHEMA: dict[str, Any] = {
    "input_schema": {
        "type": "object",
        "properties": {"x": {"type": "integer"}, "label": {"type": "string"}},
    },
    "output_schema": {
        "type": "object",
        "properties": {"y": {"type": "integer"}, "status": {"type": "string"}},
    },
}


def _py_outlet_register(ctx: OpContext) -> dict[str, Any]:
    scp, identity = ctx.attached_scp()
    handle = scp.context_create(
        identity.did,
        {
            "governance": {"model": "single_admin"},
            "epoch_retention": 8,
            "outlet_registration_policy": {"rules": []},
            "mode": "encrypted",
            "ceiling": _OUTLET_CEILING,
        },
    )
    try:
        scp.outlet_register(
            handle.context_id,
            {
                "name": _OUTLET_NAME,
                "description": "parity harness probe outlet",
                "kind": "Action",
                "reads_context": [],
                "declared_capabilities": [],
                "message_catalog": [],
                "implementation_hash": "ab" * 32,
                "operator_did": identity.did,
                "schema": _OUTLET_SCHEMA,
            },
        )
    except Exception as err:
        err_type = type(err).__name__
        code = getattr(err, "code", None) or _extract_code(str(err))
        return {"error": {"type": err_type, "code": code or "UNKNOWN"}}
    return {"error": {"type": "none", "code": "NONE"}}


OP_OUTLET_REGISTER = OpSpec(
    name="outlet_register",
    py_call=_py_outlet_register,
    node_call={
        "op": "outlet_register",
        "args": {
            "governance": {"model": "single_admin"},
            "name": _OUTLET_NAME,
            "description": "parity harness probe outlet",
            "kind": "Action",
            "schema": _OUTLET_SCHEMA,
            "ceiling": _OUTLET_CEILING,
        },
    },
    schema=OpSchema(
        fields=(
            FieldSpec("error.type", "ignore"),
            FieldSpec("error.code", "exact"),
        )
    ),
    # Spec-pin the refusal: a joint drift to success or to another code
    # would pass parity step 3 but break the fail-closed contract.
    expected_values=(("error.code", _EXPECTED_OUTLET_REGISTER_CODE),),
)


# ---------------------------------------------------------------------------
# op 7: ucan_mint
#
# Mint a UCAN in a freshly created context with a pinned member DID and
# capability set. All three bridges return metadata — issuer, audience,
# capabilities — byte-exactly under those inputs. The encoded JWT is
# NOT compared: PyO3's PyUcanToken intentionally does not expose the
# JWT (see crates/scp-ffi/src/ucan.rs), and both the signature and the
# wall-clock `exp` would diverge even if it did. Extending the SCPID
# `signed_at_override` affordance to UCAN minting is a possible future
# op; until then the `exp` field prevents byte-exact JWT parity.
#
# The `audience` is a fixed well-formed DID string (the bridges don't
# require the DID to be resolvable for minting). Capabilities are
# compared as a sorted set — bridges may differ on list ordering but
# the set must match.
# ---------------------------------------------------------------------------


_UCAN_MEMBER_DID = "did:dht:zparitymemberparitymemberparitymemberparitymember"
_UCAN_CEILING = ["messages:read", "messages:write"]
# Capabilities are context-scoped by the bridges: passing "messages:read"
# becomes "scp:ctx:{context_id}/messages:read" in the minted token. The
# context_id is random per bridge, so we compare the capability COUNT
# (shape-only) rather than literal URIs. Issuer = creator_did (random per
# bridge), audience = _UCAN_MEMBER_DID (fixed) — issuer is regex'd, audience
# is exact.
_UCAN_REQUESTED_CAPS = ["messages:read"]


def _py_ucan_mint(ctx: OpContext) -> dict[str, Any]:
    scp, identity = ctx.attached_scp()
    handle = scp.context_create(
        identity.did,
        {
            "governance": {"model": "single_admin"},
            "epoch_retention": 8,
            "outlet_registration_policy": {"rules": []},
            "mode": "encrypted",
            "ceiling": _UCAN_CEILING,
        },
    )
    token = scp.ucan_mint(handle.context_id, _UCAN_MEMBER_DID, _UCAN_REQUESTED_CAPS)
    return {
        "issuer": token.issuer,
        "audience": token.audience,
        "capability_count": len(token.capabilities),
    }


OP_UCAN_MINT = OpSpec(
    name="ucan_mint",
    py_call=_py_ucan_mint,
    node_call={
        "op": "ucan_mint",
        "args": {
            "governance": {"model": "single_admin"},
            "member_did": _UCAN_MEMBER_DID,
            "capabilities": _UCAN_REQUESTED_CAPS,
            "ceiling": _UCAN_CEILING,
        },
    },
    schema=OpSchema(
        fields=(
            # Issuer is the context creator's DID — different per bridge
            # (random identity creation) but must match did:dht shape.
            FieldSpec("issuer", "regex", pattern=DID_DHT_PATTERN),
            # Audience is the fixed member DID we passed in; must round-trip.
            FieldSpec("audience", "exact"),
            # Count exactly matches the number of requested capabilities.
            FieldSpec("capability_count", "exact"),
        )
    ),
    expected_values=(
        ("audience", _UCAN_MEMBER_DID),
        ("capability_count", len(_UCAN_REQUESTED_CAPS)),
    ),
)


# ---------------------------------------------------------------------------
# op 8: ucan_validate_malformed
#
# Validate a clearly-malformed UCAN token ("not.a.jwt"). All bridges
# share `scp_protocol::crypto::ucan::validate::parse_ucan` and now map its
# `UcanError` outputs through each bridge's canonical `From<UcanError>`
# mapping to SCP-PERM-3001 — matching the reference PyO3 behaviour. UniFFI
# previously emitted SCP-PERM-3002 via inline
# ad-hoc error construction; that divergence was fixed in the same PR
# that removed the xfail on this op.
# ---------------------------------------------------------------------------


_MALFORMED_UCAN = "not.a.jwt"
# Canonical PERM_3001 across all three bridges (UcanError → SCP-PERM-3001).
_EXPECTED_MALFORMED_UCAN_CODE = "SCP-PERM-3001"


def _py_ucan_validate_malformed(ctx: OpContext) -> dict[str, Any]:
    scp, identity = ctx.attached_scp()
    handle = scp.context_create(
        identity.did,
        {
            "governance": {"model": "single_admin"},
            "epoch_retention": 8,
            "outlet_registration_policy": {"rules": []},
            "mode": "encrypted",
            "ceiling": _UCAN_CEILING,
        },
    )
    try:
        scp.ucan_validate(
            handle.context_id,
            _MALFORMED_UCAN,
            # Any well-formed capability string — the malformed-JWT
            # rejection happens at parse, before capability matching.
            "scp:ctx:any/messages:read",
            # The enforcing gate fails closed without a presenting agent; supply
            # one so the malformed JWT is still rejected at PARSE (the behavior
            # under test), not short-circuited by the fail-closed audience gate.
            identity.did,
        )
    except Exception as err:
        err_type = type(err).__name__
        code = getattr(err, "code", None) or _extract_code(str(err))
        return {"error": {"type": err_type, "code": code or "UNKNOWN"}}
    return {"error": {"type": "none", "code": "NONE"}}


OP_UCAN_VALIDATE_MALFORMED = OpSpec(
    name="ucan_validate_malformed",
    py_call=_py_ucan_validate_malformed,
    node_call={
        "op": "ucan_validate_malformed",
        "args": {"governance": {"model": "single_admin"}, "ceiling": _UCAN_CEILING},
    },
    schema=OpSchema(
        fields=(
            FieldSpec("error.type", "ignore"),
            FieldSpec("error.code", "exact"),
        )
    ),
    expected_values=(("error.code", _EXPECTED_MALFORMED_UCAN_CODE),),
)


# ---------------------------------------------------------------------------
# op: ucan_evaluate_malformed
#
# Companion to OP_UCAN_VALIDATE_MALFORMED. Where `ucan_validate` THROWS on a
# malformed token, the structured `ucan_evaluate` op returns a per-stage
# CapabilityValidation summary. A malformed JWT fails at stage 1 (parse), so
# every bridge must return tokens_valid=false with all later fields false —
# WITHOUT throwing. This pins the new structured op's cross-bridge shape and
# the all-false short-circuit behavior. (A "not.a.jwt" string fails the FFI
# UCAN-token validator before reaching evaluate; the bridges all surface that
# as a thrown ValidationError. The parity contract here is the THROWN-code
# alignment, identical to the validate companion.)
#
# The OTHER half of the structured contract — a parseable, well-signed token
# that reaches evaluate_ucan and returns a PARTIAL-FALSE struct without
# throwing — is exercised by OP_UCAN_EVALUATE_STRUCTURED (below), which
# compares the six returned booleans byte-for-byte across every bridge. The
# six-field short-circuit field mapping and the read-only / no-nonce-record
# invariant are additionally pinned at the core level by the
# `evaluate_ucan_*` tests in
# `crates/scp-runtime/tests/ucan_validate_integration.rs`.
# ---------------------------------------------------------------------------


def _py_ucan_evaluate_malformed(ctx: OpContext) -> dict[str, Any]:
    scp, identity = ctx.attached_scp()
    handle = scp.context_create(
        identity.did,
        {
            "governance": {"model": "single_admin"},
            "epoch_retention": 8,
            "outlet_registration_policy": {"rules": []},
            "mode": "encrypted",
            "ceiling": _UCAN_CEILING,
        },
    )
    try:
        scp.ucan_evaluate(
            handle.context_id,
            _MALFORMED_UCAN,
            "scp:ctx:any/messages:read",
            # Fail-closed presenting-agent gate: supply one so the malformed JWT
            # is rejected at PARSE (the behavior under test), not short-circuited.
            identity.did,
        )
    except Exception as err:
        err_type = type(err).__name__
        code = getattr(err, "code", None) or _extract_code(str(err))
        return {"error": {"type": err_type, "code": code or "UNKNOWN"}}
    return {"error": {"type": "none", "code": "NONE"}}


OP_UCAN_EVALUATE_MALFORMED = OpSpec(
    name="ucan_evaluate_malformed",
    py_call=_py_ucan_evaluate_malformed,
    node_call={
        "op": "ucan_evaluate_malformed",
        "args": {"governance": {"model": "single_admin"}, "ceiling": _UCAN_CEILING},
    },
    schema=OpSchema(
        fields=(
            FieldSpec("error.type", "ignore"),
            FieldSpec("error.code", "exact"),
        )
    ),
    expected_values=(("error.code", _EXPECTED_MALFORMED_UCAN_CODE),),
)


# ---------------------------------------------------------------------------
# op: ucan_evaluate_structured
#
# The structured-return half of the `ucan_evaluate` contract. Where
# OP_UCAN_EVALUATE_MALFORMED pins the THROWN-code path (a "not.a.jwt" string
# rejected by the FFI token validator before the pipeline runs), this op pins
# the NO-THROW path: a parseable, validly-signed root UCAN that reaches core
# `evaluate_ucan` and returns a per-stage `CapabilityValidation` (six booleans)
# WITHOUT throwing.
#
# Construction: mint a valid root token granting `messages:read` in a context
# whose ceiling is `messages:read`, then evaluate it requiring `messages:write`
# (a capability the token does NOT grant). The pipeline short-circuits: parse
# succeeds (`tokens_valid: true`), but the step-6 invoked-capability grant-match
# fails — `messages:write` is not in the token's `att` set — so `signatures_valid`
# and everything after it are false. The result is therefore the deterministic,
# identical-across-bridges partial struct:
#
#   {tokens_valid: true, signatures_valid: false, within_ceiling: false,
#    nonce_valid: false, not_revoked: false, time_bounds_valid: false}
#
# All six booleans are compared exactly across every bridge (PyO3 reference vs.
# NAPI / UniFFI-Kotlin / UniFFI-Swift). The literals are pinned via
# `expected_values` so joint drift (e.g. all bridges flipping a field) is caught.
# ---------------------------------------------------------------------------


# Token grants `messages:read`; evaluation requires `messages:write`. The
# ceiling permits both so the divergence is purely the unstated invoked
# capability, keeping the failing stage (grant-match, inside `signatures_valid`)
# unambiguous and identical across bridges.
_UCAN_STRUCTURED_GRANTED_CAPS = ["messages:read"]
_UCAN_STRUCTURED_REQUIRED_CAP = "messages:write"


def _py_ucan_evaluate_structured(ctx: OpContext) -> dict[str, Any]:
    scp, identity = ctx.attached_scp()
    handle = scp.context_create(
        identity.did,
        {
            "governance": {"model": "single_admin"},
            "epoch_retention": 8,
            "outlet_registration_policy": {"rules": []},
            "mode": "encrypted",
            "ceiling": _UCAN_CEILING,
        },
    )
    token = scp.ucan_mint(handle.context_id, _UCAN_MEMBER_DID, _UCAN_STRUCTURED_GRANTED_CAPS)
    # Evaluate against a capability the token does NOT grant. The required URI is
    # context-scoped exactly as minting scopes the granted caps.
    required = f"scp:ctx:{handle.context_id}/{_UCAN_STRUCTURED_REQUIRED_CAP}"
    # Presenting agent is REQUIRED (fail-closed): pass the token's audience
    # (the minted member DID) so the step-5 audience check passes and the
    # failing stage is purely the grant-match, identical across bridges.
    result = scp.ucan_evaluate(handle.context_id, token.encoded, required, _UCAN_MEMBER_DID)
    return {
        "tokens_valid": result.tokens_valid,
        "signatures_valid": result.signatures_valid,
        "within_ceiling": result.within_ceiling,
        "nonce_valid": result.nonce_valid,
        "not_revoked": result.not_revoked,
        "time_bounds_valid": result.time_bounds_valid,
    }


OP_UCAN_EVALUATE_STRUCTURED = OpSpec(
    name="ucan_evaluate_structured",
    py_call=_py_ucan_evaluate_structured,
    node_call={
        "op": "ucan_evaluate_structured",
        "args": {
            "governance": {"model": "single_admin"},
            "member_did": _UCAN_MEMBER_DID,
            "capabilities": _UCAN_STRUCTURED_GRANTED_CAPS,
            "required_capability": _UCAN_STRUCTURED_REQUIRED_CAP,
            "ceiling": _UCAN_CEILING,
        },
    },
    schema=OpSchema(
        fields=(
            FieldSpec("tokens_valid", "exact"),
            FieldSpec("signatures_valid", "exact"),
            FieldSpec("within_ceiling", "exact"),
            FieldSpec("nonce_valid", "exact"),
            FieldSpec("not_revoked", "exact"),
            FieldSpec("time_bounds_valid", "exact"),
        )
    ),
    expected_values=(
        ("tokens_valid", True),
        ("signatures_valid", False),
        ("within_ceiling", False),
        ("nonce_valid", False),
        ("not_revoked", False),
        ("time_bounds_valid", False),
    ),
)


# ---------------------------------------------------------------------------
# op 9: transport_status_disconnected
#
# Query the transport status with no relay connected.
#
# **Bridge semantics differ for this op**:
#   - **PyO3**: `SCP.transport_status()` — handleless instance method,
#     returns the per-instance BridgeInstance snapshot. With no connect,
#     that state is `{connected: false, relay_url: None, latency_ms: None}`.
#   - **NAPI**: `SCP.transportStatus(manager: Option<&NapiTransportManager>)`
#     — pass `null` for the stateless probe path on the same instance.
#   - **UniFFI (Kotlin/Swift)**: `Scp.transportStatus(manager:
#     TransportManager)` — REQUIRES a non-optional TransportManager handle
#     after ADR-048 Phase D / #1549 PR 4. The prior handleless probe was
#     deleted when the process-wide default bridge was removed; without a
#     relay fixture to wire up a real `transport_connect` first, the
#     runners cannot produce a TransportManager.
#
# UniFFI is xfailed below on that basis. Aligning UniFFI with the other
# bridges requires either exposing a handleless instance-level probe on
# `Scp` or teaching the parity harness to spin up a relay fixture — both
# are cross-cutting enough to track outside this gate.
# ---------------------------------------------------------------------------


def _py_transport_status(ctx: OpContext) -> dict[str, Any]:
    scp = ctx.scp_core.SCP({"type": "in_memory"})
    status = scp.transport_status()
    return {
        "connected": status.connected,
        "relay_url": status.relay_url,
        "latency_ms": status.latency_ms,
    }


OP_TRANSPORT_STATUS = OpSpec(
    name="transport_status_disconnected",
    py_call=_py_transport_status,
    node_call={"op": "transport_status", "args": {}},
    schema=OpSchema(
        fields=(
            FieldSpec("connected", "exact"),
            # relay_url and latency_ms are None when disconnected. Compare
            # exactly — a bridge returning "" or 0.0 instead of null is a
            # real divergence we want to catch.
            FieldSpec("relay_url", "exact"),
            FieldSpec("latency_ms", "exact"),
        )
    ),
    expected_values=(
        ("connected", False),
        ("relay_url", None),
        ("latency_ms", None),
    ),
)


# ---------------------------------------------------------------------------
# op 10: event_log_query_filtered
#
# Create a context (emits ContextCreated), then query the event log
# with an `event_type=ContextCreated` filter. All three bridges support
# this filter key and must return exactly one event whose type matches
# the filter. This locks in the filter semantics independently of op 4,
# which does an unfiltered query.
# ---------------------------------------------------------------------------


_EVENT_LOG_FILTER = {"event_type": "ContextCreated"}


def _py_event_log_query_filtered(ctx: OpContext) -> dict[str, Any]:
    scp, identity = ctx.attached_scp()
    handle = scp.context_create(
        identity.did,
        {
            "governance": {"model": "single_admin"},
            "epoch_retention": 8,
            "outlet_registration_policy": {"rules": []},
            "mode": "encrypted",
            "ceiling": _PARITY_CEILING,
        },
    )
    events = scp.event_log_query(handle.context_id, _EVENT_LOG_FILTER)
    first = events[0] if events else None
    return {
        "event_count": len(events),
        "first_event_type": str(first.event_type) if first is not None else "",
    }


OP_EVENT_LOG_FILTERED = OpSpec(
    name="event_log_query_filtered",
    py_call=_py_event_log_query_filtered,
    node_call={
        "op": "event_log_query_filtered",
        "args": {"filter": _EVENT_LOG_FILTER},
    },
    schema=OpSchema(
        fields=(
            FieldSpec("event_count", "exact"),
            FieldSpec("first_event_type", "exact"),
        )
    ),
    expected_values=(
        ("event_count", 1),
        ("first_event_type", "ContextCreated"),
    ),
)


# ---------------------------------------------------------------------------
# op 11: unregistered_did_rejected
#
# Companion to op 3. Op 3 exercises the malformed-challenge path
# (SCP-IDENT-1038) — the challenge JSON fails shape validation before any
# DID lookup happens. This op exercises the OTHER historically-divergent
# path: a VALID challenge paired with a well-formed but unregistered
# DID. Before alignment, PyO3 returned SCP-IDENT-1001 and NAPI returned
# SCP-PERM-3023. All bridges
# (PyO3, NAPI, UniFFI-Kotlin, UniFFI-Swift) now converge on
# SCP-IDENT-1001 (identity-domain, identity-not-found) for this path.
#
# Bridge-specific dispatch:
#   - PyO3/NAPI `scpid_sign(did_string, …)` looks the DID up in
#     the bridge-local identity registry; an absent entry surfaces
#     IDENT-1001 from `with_identity` / `sign_with_identity`.
#   - UniFFI `scpid_sign(identity: Identity, …)` takes an opaque handle,
#     not a DID string — it never performs the registry lookup the other
#     bridges do. To exercise the same unregistered-DID code path, the
#     Kotlin/Swift runners call the UniFFI `identityResolve` entrypoint
#     with the fake DID instead:
#     the fake DID's 64-char zbase32 suffix decodes to 40 bytes (not the
#     32 required by did:dht), so `DidDht::extract_public_key` returns
#     `IdentityError::InvalidDidFormat` locally — no DHT round-trip — and
#     the bridge's blanket `From<IdentityError>` mapping in
#     `crates/scp-ffi/uniffi/src/bridge.rs` surfaces it as IDENT-1001.
#     This keeps every bridge locked to the same committed code without
#     requiring UniFFI's `scpid_sign` to replicate the other bridges'
#     DID-string-to-registry lookup semantics.
# ---------------------------------------------------------------------------


def _py_unregistered_did_rejected(ctx: OpContext) -> dict[str, Any]:
    scp = ctx.scp_core.SCP({"type": "in_memory"})
    challenge_json = _pinned_challenge_json()
    try:
        scp.scpid_sign(FAKE_UNREGISTERED_DID, "#active", challenge_json)
    except Exception as err:
        err_type = type(err).__name__
        code = getattr(err, "code", None) or _extract_code(str(err))
        return {"error": {"type": err_type, "code": code or "UNKNOWN"}}
    return {"error": {"type": "none", "code": "NONE"}}


OP_UNREGISTERED_DID_REJECTED = OpSpec(
    name="unregistered_did_rejected",
    py_call=_py_unregistered_did_rejected,
    node_call={"op": "unregistered_did_rejected", "args": {}},
    schema=OpSchema(
        fields=(
            FieldSpec("error.type", "ignore"),
            # `error.code` must match EXPECTED_UNREGISTERED_DID_CODE
            # exactly across every bridge; this is the whole point of
            # this op. Mirrors OP_UCAN_VALIDATE_MALFORMED.
            FieldSpec("error.code", "exact"),
        )
    ),
    # Pin the committed code. If all bridges silently drift (e.g. to
    # "UNKNOWN"), exact-equality parity would still hold — this literal
    # pin is what catches that mode.
    expected_values=(("error.code", EXPECTED_UNREGISTERED_DID_CODE),),
)


# ---------------------------------------------------------------------------
# op 12: outlet_capability_parse
#
# Every case of `tests/conformance/vectors/outlet_capability_parse.json`
# (05-contexts.md §5.4.2.1, which requires bridge parsers to apply the stem
# algorithm identically) becomes a list of probes, each a granted list and a
# required string, that every bridge answers through its scoped-capability
# check: PyO3 `py_check_scoped_capability`, napi `checkScopedCapability`,
# UniFFI `sandbox_check_capability` (Kotlin `sandboxCheckCapability`, Swift
# `sandboxCheckCapability(grantedCapabilities:requiredCapability:)`). Each
# check parses every string with `Capability::new`, drops a granted string
# that fails, denies a required string that fails, and otherwise returns
# `CapabilityCeiling::contains`, under which `outlet_query:*` covers every
# query id, `outlet_call:*` every call id, and neither covers the other
# family (§5.4.2).
#
# The probes pin which capability a bridge parsed, not only whether it
# parsed. For an `outlet` case of family F, id I, and other family G:
# - granted [input] covers `outlet_F:I` and does not cover `outlet_G:I`;
# - for one id, granted [input] does not cover `outlet_F:other-outlet`, and
#   for the wildcard it does;
# - granted [`outlet_F:*`] covers the input and granted [`outlet_G:*`] does
#   not, so a parse into the wrong family or into a custom capability fails.
# A `none` case is denied to a holder of exactly its own string. A
# `not_outlet` case (step 1: admitted as neither stem) is covered by neither
# family wildcard. A bridge answers "grant" or "deny" per probe, in order,
# and both sides must also equal the verdicts the fixture implies.
# ---------------------------------------------------------------------------


_REPO_ROOT = Path(__file__).resolve().parents[4]
_PARSE_FIXTURE = _REPO_ROOT / "tests/conformance/vectors/outlet_capability_parse.json"

# An outlet id no fixture case uses.
_OTHER_OUTLET_ID = "other-outlet"


def _outlet_capability_parse_probes() -> list[tuple[list[str], str, str]]:
    fixture = json.loads(_PARSE_FIXTURE.read_text(encoding="utf-8"))
    cases = fixture["cases"]
    kinds = {case["parse"] for case in cases}
    if kinds != {"outlet", "none", "not_outlet"}:
        raise AssertionError(
            f"outlet_capability_parse.json must hold outlet, none and not_outlet cases, has {kinds}"
        )
    probes: list[tuple[list[str], str, str]] = []
    for case in cases:
        value = case["input"]
        if case["parse"] == "outlet":
            family = case["family"]
            outlet_id = case["outlet_id"]
            other = {"query": "call", "call": "query"}[family]
            if outlet_id == _OTHER_OUTLET_ID:
                raise AssertionError(f"{case['name']}: outlet id collides with the probe id")
            wildcard = outlet_id == "*"
            probes += [
                ([value], f"outlet_{family}:{outlet_id}", "grant"),
                ([value], f"outlet_{other}:{outlet_id}", "deny"),
                ([value], f"outlet_{family}:{_OTHER_OUTLET_ID}", "grant" if wildcard else "deny"),
                ([f"outlet_{family}:*"], value, "grant"),
                ([f"outlet_{other}:*"], value, "deny"),
            ]
        elif case["parse"] == "none":
            probes.append(([value], value, "deny"))
        elif case["parse"] == "not_outlet":
            probes += [
                (["outlet_query:*"], value, "deny"),
                (["outlet_call:*"], value, "deny"),
            ]
        else:
            raise AssertionError(f"{case['name']}: unknown parse {case['parse']!r}")
    return probes


_OUTLET_CAPABILITY_PARSE_PROBES = _outlet_capability_parse_probes()


def _py_outlet_capability_parse(ctx: OpContext) -> dict[str, Any]:
    check = ctx.scp_core.py_check_scoped_capability
    return {
        "verdicts": [
            "grant" if check(granted, required) else "deny"
            for granted, required, _ in _OUTLET_CAPABILITY_PARSE_PROBES
        ]
    }


OP_OUTLET_CAPABILITY_PARSE = OpSpec(
    name="outlet_capability_parse",
    py_call=_py_outlet_capability_parse,
    node_call={
        "op": "outlet_capability_parse",
        "args": {
            "probes": [
                {"granted": granted, "required": required}
                for granted, required, _ in _OUTLET_CAPABILITY_PARSE_PROBES
            ]
        },
    },
    schema=OpSchema(fields=(FieldSpec("verdicts", "exact"),)),
    expected_values=(("verdicts", [verdict for _, _, verdict in _OUTLET_CAPABILITY_PARSE_PROBES]),),
)


# ---------------------------------------------------------------------------
# op 13: event_log_verify_parity_real_lifecycle_event
#
# Every bridge creates a context, which appends a `ContextCreated` leaf to
# the context's event log (07-trust-validation-and-capabilities.md §7.3.1),
# and answers seven claims through its `event_log_verify` export: PyO3
# `SCP.event_log_verify`, NAPI `eventLogVerify`, UniFFI `eventLogVerify` from
# Kotlin and Swift. Each claim carries a head the runner computed itself
# (ADR-011 criteria 3 to 5): `tree_size` is the log's event count from the
# bridge's own event-log query, and `root` is the RFC 6962 root the runner
# computes over the queried leaf hashes.
#
# The runner also encodes the `ContextCreated` event as `rmp_serde(Event)`
# from its queried fields (an empty payload, `sequence` 0, a zero
# `prev_hash`, an empty signature) and checks that the bytes hash to the
# queried leaf hash, so the absence claims name exact event bytes.
#
# 1. Inclusion of the `ContextCreated` leaf at the head: verified, with the
#    details field set {leaf_index, tree_size, leaf_hash, path}.
# 2. The same claim against a root of 32 0xab bytes: not verified.
# 3. The same claim at `tree_size` + 1: SCP-VALID-7022.
# 4. Absence of the `ContextCreated` event itself: SCP-CTX-2150.
# 5. Absence of that event with its timestamp + 1, at the head: verified,
#    with the occupant at leaf index 0.
# 6. The same absence claim against the foreign root: not verified.
# 7. Absence of the `ContextCreated` bytes with `sequence` 0 encoded as
#    `0xcc 0x00` in place of `0x00`, the same Event in non-canonical bytes:
#    SCP-VALID-7022.
# Hashes are not compared, because each run creates a different context.
# ---------------------------------------------------------------------------


EXPECTED_ABSENCE_OF_PRESENT_LEAF_CODE = "SCP-CTX-2150"
EXPECTED_MALFORMED_CLAIM_CODE = "SCP-VALID-7022"
_FOREIGN_ROOT = "ab" * 32


def _mp_uint(value: int) -> bytes:
    """The most compact MessagePack encoding of a non-negative integer."""
    if value < 0x80:
        return bytes([value])
    if value < 0x100:
        return b"\xcc" + value.to_bytes(1, "big")
    if value < 0x10000:
        return b"\xcd" + value.to_bytes(2, "big")
    if value < 0x100000000:
        return b"\xce" + value.to_bytes(4, "big")
    return b"\xcf" + value.to_bytes(8, "big")


def _mp_str(text: str) -> bytes:
    raw = text.encode()
    if len(raw) < 32:
        return bytes([0xA0 | len(raw)]) + raw
    if len(raw) < 0x100:
        return b"\xd9" + bytes([len(raw)]) + raw
    return b"\xda" + len(raw).to_bytes(2, "big") + raw


def _context_created_bytes(actor_did: str, timestamp: int, sequence: bytes = b"\x00") -> bytes:
    """`rmp_serde(Event)` of a `ContextCreated` event at `sequence` 0."""
    return (
        b"\x97"
        + _mp_str("ContextCreated")
        + _mp_str(actor_did)
        + _mp_uint(timestamp)
        + sequence
        + b"\x91\xc4\x00"
        + b"\xdc\x00\x20"
        + b"\x00" * 32
        + b"\xc4\x00"
    )


def _rfc6962_root(leaves: list[bytes]) -> bytes:
    """The RFC 6962 Merkle tree hash of `leaves` (leaf hashes)."""
    if not leaves:
        return hashlib.sha256(b"").digest()
    if len(leaves) == 1:
        return leaves[0]
    split = 1 << ((len(leaves) - 1).bit_length() - 1)
    return hashlib.sha256(
        b"\x01" + _rfc6962_root(leaves[:split]) + _rfc6962_root(leaves[split:])
    ).digest()


def _py_verify_error(scp: Any, context_id: str, claim: dict[str, Any]) -> dict[str, Any]:
    try:
        scp.event_log_verify(context_id, claim)
    except Exception as err:
        code = getattr(err, "code", None) or _extract_code(str(err))
        return {"error": {"type": type(err).__name__, "code": code or "UNKNOWN"}}
    return {"error": {"type": "none", "code": "NONE"}}


def _py_event_log_verify(ctx: OpContext) -> dict[str, Any]:
    scp, identity = ctx.attached_scp()
    handle = scp.context_create(
        identity.did,
        {
            "governance": {"model": "single_admin"},
            "epoch_retention": 8,
            "outlet_registration_policy": {"rules": []},
            "mode": "encrypted",
            "ceiling": _PARITY_CEILING,
        },
    )
    context_id = handle.context_id
    events = sorted(scp.event_log_query(context_id, None), key=lambda e: int(e.sequence))
    created = [e for e in events if str(e.event_type) == "ContextCreated"]
    if len(created) != 1:
        raise AssertionError(f"expected one ContextCreated event, got {len(created)}")
    tree_size = len(events)
    root = _rfc6962_root([bytes.fromhex(str(dict(e.payload)["hash"])) for e in events]).hex()
    leaf_index = int(created[0].sequence)
    actor_did = str(created[0].actor_did)
    timestamp = int(created[0].timestamp)
    present = _context_created_bytes(actor_did, timestamp)
    present_hash = str(dict(created[0].payload)["hash"])

    def inclusion_claim(size: int, claim_root: str) -> dict[str, Any]:
        return {
            "type": "inclusion",
            "leaf_index": leaf_index,
            "tree_size": size,
            "root": claim_root,
        }

    def absence_claim(event: bytes, claim_root: str) -> dict[str, Any]:
        return {"type": "absence", "event": event.hex(), "tree_size": tree_size, "root": claim_root}

    proof = scp.event_log_verify(context_id, inclusion_claim(tree_size, root))
    details = dict(proof.details)
    inclusion = {
        "proof_type": str(proof.proof_type),
        "verified": bool(proof.verified),
        "leaf_index": int(details["leaf_index"]),
        "tree_size": int(details["tree_size"]),
        "path_length": len(list(details["path"])),
        "leaf_hash_hex_length": len(str(details["leaf_hash"])),
        "detail_keys": sorted(details),
    }
    foreign = scp.event_log_verify(context_id, inclusion_claim(tree_size, _FOREIGN_ROOT))
    absent = _context_created_bytes(actor_did, timestamp + 1)
    honest = scp.event_log_verify(context_id, absence_claim(absent, root))
    honest_details = dict(honest.details)
    occupant = dict(honest_details["occupant"])
    absence_foreign = scp.event_log_verify(context_id, absence_claim(absent, _FOREIGN_ROOT))
    return {
        "leaf_index_claimed": leaf_index,
        "tree_size": tree_size,
        "event_bytes_match_leaf": hashlib.sha256(b"\x00" + present).hexdigest() == present_hash,
        "inclusion": inclusion,
        "inclusion_foreign_root_verified": bool(foreign.verified),
        "inclusion_beyond_log": _py_verify_error(
            scp, context_id, inclusion_claim(tree_size + 1, root)
        ),
        "absence_present": _py_verify_error(scp, context_id, absence_claim(present, root)),
        "absence_honest": {
            "proof_type": str(honest.proof_type),
            "verified": bool(honest.verified),
            "sequence": int(honest_details["sequence"]),
            "tree_size": int(honest_details["tree_size"]),
            "occupant_leaf_index": int(occupant["leaf_index"]),
            "detail_keys": sorted(honest_details),
        },
        "absence_foreign_root_verified": bool(absence_foreign.verified),
        "absence_non_canonical": _py_verify_error(
            scp,
            context_id,
            absence_claim(_context_created_bytes(actor_did, timestamp, b"\xcc\x00"), root),
        ),
    }


OP_EVENT_LOG_VERIFY = OpSpec(
    name="event_log_verify_parity_real_lifecycle_event",
    py_call=_py_event_log_verify,
    node_call={"op": "event_log_verify", "args": {}},
    schema=OpSchema(
        fields=(
            FieldSpec("leaf_index_claimed", "exact"),
            FieldSpec("tree_size", "exact"),
            FieldSpec("event_bytes_match_leaf", "exact"),
            FieldSpec("inclusion.proof_type", "exact"),
            FieldSpec("inclusion.verified", "exact"),
            FieldSpec("inclusion.leaf_index", "exact"),
            FieldSpec("inclusion.tree_size", "exact"),
            FieldSpec("inclusion.path_length", "exact"),
            FieldSpec("inclusion.leaf_hash_hex_length", "exact"),
            FieldSpec("inclusion.detail_keys", "exact"),
            FieldSpec("inclusion_foreign_root_verified", "exact"),
            FieldSpec("inclusion_beyond_log.error.type", "ignore"),
            FieldSpec("inclusion_beyond_log.error.code", "exact"),
            FieldSpec("absence_present.error.type", "ignore"),
            FieldSpec("absence_present.error.code", "exact"),
            FieldSpec("absence_honest.proof_type", "exact"),
            FieldSpec("absence_honest.verified", "exact"),
            FieldSpec("absence_honest.sequence", "exact"),
            FieldSpec("absence_honest.tree_size", "exact"),
            FieldSpec("absence_honest.occupant_leaf_index", "exact"),
            FieldSpec("absence_honest.detail_keys", "exact"),
            FieldSpec("absence_foreign_root_verified", "exact"),
            FieldSpec("absence_non_canonical.error.type", "ignore"),
            FieldSpec("absence_non_canonical.error.code", "exact"),
        )
    ),
    expected_values=(
        ("event_bytes_match_leaf", True),
        ("inclusion.proof_type", "inclusion"),
        ("inclusion.verified", True),
        ("inclusion.leaf_hash_hex_length", 64),
        ("inclusion.detail_keys", ["leaf_hash", "leaf_index", "path", "tree_size"]),
        ("inclusion_foreign_root_verified", False),
        ("inclusion_beyond_log.error.code", EXPECTED_MALFORMED_CLAIM_CODE),
        ("absence_present.error.code", EXPECTED_ABSENCE_OF_PRESENT_LEAF_CODE),
        ("absence_honest.proof_type", "absence"),
        ("absence_honest.verified", True),
        ("absence_honest.sequence", 0),
        ("absence_honest.occupant_leaf_index", 0),
        ("absence_honest.detail_keys", ["occupant", "sequence", "tree_size"]),
        ("absence_foreign_root_verified", False),
        ("absence_non_canonical.error.code", EXPECTED_MALFORMED_CLAIM_CODE),
    ),
)


# ---------------------------------------------------------------------------
# ops 16-17: context_create_with_node_list, context_create_node_list_refused
#
# The create params member `node_list` (spec 05 §5.12.3.5): every bridge
# founds a context with the same list and reads back, through its
# `context_node_list` export, the genesis member, the governance-state list
# in force and `params_hash`. `params_hash` differs per bridge (the creator
# and the drawn metadata key differ), so only its form is compared. A list of
# two entries breaks the count rule of spec 09 §9.6.3, and every bridge
# refuses it with the same code (`.docs/standards/sdk-common.md` §A node list
# in the create params).
# ---------------------------------------------------------------------------

PARITY_NODE_LIST: dict[str, list[str]] = {
    "entries": [
        "wss://node00.example.com/scp/v1",
        "wss://node01.example.com/scp/v1",
        "wss://node02.example.com/scp/v1",
    ],
    "bootstrap": ["ws://8.8.8.1/scp/v1"],
}

PARITY_SHORT_NODE_LIST: dict[str, list[str]] = {
    "entries": PARITY_NODE_LIST["entries"][:2],
    "bootstrap": PARITY_NODE_LIST["bootstrap"],
}

EXPECTED_NODE_LIST_COUNT_CODE = "SCP-VALID-7160"


def _py_node_list_params(node_list: dict[str, list[str]]) -> dict[str, Any]:
    return {
        "governance": {"model": "single_admin"},
        "epoch_retention": 8,
        "outlet_registration_policy": {"rules": []},
        "mode": "encrypted",
        "ceiling": _PARITY_CEILING,
        "node_list": node_list,
    }


def _py_list_form(raw: Any) -> dict[str, list[str]] | None:
    if raw is None:
        return None
    return {"entries": list(raw.entries), "bootstrap": list(raw.bootstrap)}


def _py_context_create_with_node_list(ctx: OpContext) -> dict[str, Any]:
    scp, identity = ctx.attached_scp()
    handle = scp.context_create(identity.did, _py_node_list_params(PARITY_NODE_LIST))
    read = scp.context_node_list(handle)
    return {
        "genesis": _py_list_form(read.genesis),
        "in_force": _py_list_form(read.in_force),
        "params_hash": read.params_hash,
    }


OP_CONTEXT_CREATE_WITH_NODE_LIST = OpSpec(
    name="context_create_with_node_list",
    py_call=_py_context_create_with_node_list,
    node_call={"op": "context_create_with_node_list", "args": {"nodeList": PARITY_NODE_LIST}},
    schema=OpSchema(
        fields=(
            FieldSpec("genesis", "exact"),
            FieldSpec("in_force", "exact"),
            FieldSpec("params_hash", "regex", pattern=r"[0-9a-f]{64}"),
        )
    ),
    expected_values=(
        ("genesis", PARITY_NODE_LIST),
        ("in_force", PARITY_NODE_LIST),
    ),
)


def _py_context_create_node_list_refused(ctx: OpContext) -> dict[str, Any]:
    scp, identity = ctx.attached_scp()
    try:
        scp.context_create(identity.did, _py_node_list_params(PARITY_SHORT_NODE_LIST))
    except Exception as err:  # the error shape is the surface under test
        code = getattr(err, "code", None) or _extract_code(str(err))
        return {
            "error": {"type": type(err).__name__, "code": code or "UNKNOWN", "message": str(err)}
        }
    return {"error": {"type": "none", "code": "NONE", "message": "no error raised"}}


OP_CONTEXT_CREATE_NODE_LIST_REFUSED = OpSpec(
    name="context_create_node_list_refused",
    py_call=_py_context_create_node_list_refused,
    node_call={
        "op": "context_create_node_list_refused",
        "args": {"nodeList": PARITY_SHORT_NODE_LIST},
    },
    schema=OpSchema(
        fields=(
            FieldSpec("error.type", "ignore"),
            FieldSpec("error.code", "exact"),
            FieldSpec("error.message", "ignore"),
        )
    ),
    expected_values=(("error.code", EXPECTED_NODE_LIST_COUNT_CODE),),
)


# ---------------------------------------------------------------------------
# op 14: outlet_registry_read_parity_new_context
#
# Every bridge creates a context and reads its outlet registry and its
# cross-context outlet interfaces through the `outlet_list`,
# `outlet_interface_list` and `outlet_get` exports: PyO3 `SCP.outlet_list`,
# NAPI `outletList`, UniFFI `outletList` from Kotlin and Swift. Each read
# reaches the context actor through `Supervisor::registered_outlets` and
# `Supervisor::outlet_interfaces`.
#
# A new context holds no outlet (05-contexts.md §5.4 "Registration and its
# policy": only an outlet Commit adds one) and no interface (06 §6.2.0.1:
# only an established offer adds one), so every bridge must list none of
# either and refuse `outlet_get` of an id with SCP-OUTLET-6002, the code the
# native registry (`OUTLET_6002`) defines as outlet not found.
#
# Each runner then closes the context through its bridge's close export and
# reads all three again. The context actor refuses a read of a context that
# is not Active (`state::require_active`, the check close, send and register
# use), so every bridge must refuse each read with SCP-CTX-2001. A bridge
# that answered the reads from a constant instead of the actor would return
# its empty lists here too, so these three fields fail it.
# ---------------------------------------------------------------------------


EXPECTED_OUTLET_NOT_FOUND_CODE = "SCP-OUTLET-6002"
EXPECTED_CONTEXT_NOT_ACTIVE_CODE = "SCP-CTX-2001"
PARITY_ABSENT_OUTLET_ID = "parity-absent-outlet"


def _py_refusal(read: Callable[[], Any]) -> dict[str, Any]:
    """Run one bridge read that must refuse, in the `absent_get` form."""
    try:
        read()
    except Exception as err:
        code = getattr(err, "code", None) or _extract_code(str(err))
        return {"error": {"type": type(err).__name__, "code": code or "UNKNOWN"}}
    return {"error": {"type": "none", "code": "NONE"}}


def _py_outlet_registry_read(ctx: OpContext) -> dict[str, Any]:
    scp, identity = ctx.attached_scp()
    handle = scp.context_create(
        identity.did,
        {
            "governance": {"model": "single_admin"},
            "epoch_retention": 8,
            "outlet_registration_policy": {"rules": []},
            "mode": "encrypted",
            "ceiling": [*_PARITY_CEILING, "context:close"],
        },
    )
    context_id = handle.context_id
    outlets = scp.outlet_list(context_id)
    interfaces = scp.outlet_interface_list(context_id)
    absent = _py_refusal(lambda: scp.outlet_get(context_id, PARITY_ABSENT_OUTLET_ID))
    scp.context_close(handle, identity.did)
    return {
        "outlet_count": len(outlets),
        "interface_count": len(interfaces),
        "absent_get": absent,
        "closed_list": _py_refusal(lambda: scp.outlet_list(context_id)),
        "closed_get": _py_refusal(lambda: scp.outlet_get(context_id, PARITY_ABSENT_OUTLET_ID)),
        "closed_interfaces": _py_refusal(lambda: scp.outlet_interface_list(context_id)),
    }


OP_OUTLET_REGISTRY_READ = OpSpec(
    name="outlet_registry_read_parity_new_context",
    py_call=_py_outlet_registry_read,
    node_call={"op": "outlet_registry_read", "args": {"outlet_id": PARITY_ABSENT_OUTLET_ID}},
    schema=OpSchema(
        fields=(
            FieldSpec("outlet_count", "exact"),
            FieldSpec("interface_count", "exact"),
            FieldSpec("absent_get.error.type", "ignore"),
            FieldSpec("absent_get.error.code", "exact"),
            FieldSpec("closed_list.error.type", "ignore"),
            FieldSpec("closed_list.error.code", "exact"),
            FieldSpec("closed_get.error.type", "ignore"),
            FieldSpec("closed_get.error.code", "exact"),
            FieldSpec("closed_interfaces.error.type", "ignore"),
            FieldSpec("closed_interfaces.error.code", "exact"),
        )
    ),
    expected_values=(
        ("outlet_count", 0),
        ("interface_count", 0),
        ("absent_get.error.code", EXPECTED_OUTLET_NOT_FOUND_CODE),
        ("closed_list.error.code", EXPECTED_CONTEXT_NOT_ACTIVE_CODE),
        ("closed_get.error.code", EXPECTED_CONTEXT_NOT_ACTIVE_CODE),
        ("closed_interfaces.error.code", EXPECTED_CONTEXT_NOT_ACTIVE_CODE),
    ),
)


# ---------------------------------------------------------------------------
# Why there is NO missing-signing-custody parity op here.
#
# The missing-signing-custody condition (a sign operation invoked for an
# identity/handle that retains no custody) is deliberately NOT a cross-bridge
# equality op: (a) the expected code diverges by bridge BY DESIGN, so an
# equality comparator would force a false match; and (b) the no-custody handle
# is not reachable through the public JSON-RPC flow the parity runners drive —
# a normal `context_create` always stamps the creator's retained custody onto
# the returned handle, and the runner exposes no synthetic-handle construction
# to bypass that. The condition is instead covered by per-bridge inline tests.
#
# For the canonical code and its full per-bridge cross-bridge contract, see the
# "SCP-IDENT-1017 and its cross-bridge contract" section in
# `.docs/standards/sdk-common.md`.


# ---------------------------------------------------------------------------
# Library
# ---------------------------------------------------------------------------


SEED_OPS: tuple[OpSpec, ...] = (
    OP_IDENTITY_CREATE,
    OP_CONTEXT_CREATE,
    OP_INVALID_CAPABILITY,
    OP_EVENT_LOG_APPEND,
    OP_SIGN_MESSAGE,
    OP_OUTLET_REGISTER,
    OP_UCAN_MINT,
    OP_UCAN_VALIDATE_MALFORMED,
    OP_UCAN_EVALUATE_MALFORMED,
    OP_UCAN_EVALUATE_STRUCTURED,
    OP_TRANSPORT_STATUS,
    OP_EVENT_LOG_FILTERED,
    OP_UNREGISTERED_DID_REJECTED,
    OP_OUTLET_CAPABILITY_PARSE,
    OP_EVENT_LOG_VERIFY,
    OP_CONTEXT_CREATE_WITH_NODE_LIST,
    OP_CONTEXT_CREATE_NODE_LIST_REFUSED,
    OP_OUTLET_REGISTRY_READ,
)
