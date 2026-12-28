# SCP Python SDK

> `scp-python` -- Shared Context Protocol for Python

Cryptographic identity, encrypted contexts, capability-based auth, and outlet invocation for AI agents. Built on Rust via PyO3.

## Install

```bash
pip install scp-python
```

## Quick Start

This quick start runs only in a build compiled with the `testing` feature (`maturin develop --features testing` in `bindings/python`). A published wheel has no independent next-set substrate, so it raises `SCP-IDENT-1100` for `CustodyType.ENCRYPTED_FILE`. Set `SCP_KEY_PASSPHRASE` before you run it: the identity's keys go to `$HOME/.scp/keys.bin`, sealed under that passphrase.

```python
import asyncio

from scp_sdk import SCP, CustodyType, OutletRegistrationPolicy


async def main():
    # Every call goes through an SCP instance, which takes a required storage backend.
    scp = SCP({"type": "in_memory"})

    # Create a cryptographic identity (DID) whose keys live in the encrypted key file.
    identity = await scp.identity_create(CustodyType.ENCRYPTED_FILE)
    print(f"DID: {identity.did}")

    # Create an encrypted context that this identity administers.
    ctx = await scp.context_create(
        identity.did,
        {
            "ceiling": ["messages:read", "messages:write", "context:close"],
            "memory_scope": "ephemeral",
            "governance": {"model": "single_admin"},
            "epoch_retention": 8,
            "outlet_registration_policy": OutletRegistrationPolicy(rules=[]),
        },
    )
    print(f"Context: {ctx.context_id} ({ctx.state})")

    await scp.shutdown(5.0)


asyncio.run(main())
```

`tests/test_readme_quickstart.py` reads the block above from this file and runs it.

## Founding a Context with a Node List

A context founded with the create params member `node_list` publishes a node list (spec 09 §9.6.3). `ContextNodeList` takes `entries` and `bootstrap` by keyword only. The bridge checks the list before any other member and refuses a list that breaks a rule with `ValidationError` carrying the rule's code:

| Rule | Code |
|------|------|
| `entries` holds 3 to 16 URLs, `bootstrap` 1 to 15 | `SCP-VALID-7160` |
| A URL is at most 128 bytes long | `SCP-VALID-7161` |
| A URL is a node URL: scheme `ws` or `wss`, a path that ends in `/scp/v1`, and for `ws` a host that is an address literal | `SCP-VALID-7162` |
| A URL is in its canonical form (spec 09 §9.18.2): lowercase host, no default port | `SCP-VALID-7163` |
| An entry's host is no local address literal, such as `127.0.0.1` | `SCP-VALID-7164` |
| A bootstrap URL's host is a public address literal, not a host name | `SCP-VALID-7165` |
| A bootstrap URL's host is not a local address literal | `SCP-VALID-7166` |
| No URL repeats within a list | `SCP-VALID-7167` |
| Each list is in strictly ascending byte order | `SCP-VALID-7168` |
| No two URLs of one list name one node (equal port, path and host) | `SCP-VALID-7169` |

A value that is not `None`, a `ContextNodeList` or a dict of exactly `entries` and `bootstrap`, each a list of strings, is refused with `SCP-VALID-7000`, and so is a list in a create that names a `template_id`. `scp.context_node_list(context)` reads the genesis list, the list in force and `params_hash`. This example runs in a build compiled with the `testing` feature, with `SCP_KEY_PASSPHRASE` set, as the quick start does.

```python
import asyncio

from scp_sdk import SCP, ContextNodeList, CustodyType, OutletRegistrationPolicy, ValidationError


def params(node_list):
    return {
        "ceiling": ["messages:read", "messages:write"],
        "memory_scope": "ephemeral",
        "governance": {"model": "single_admin"},
        "epoch_retention": 8,
        "outlet_registration_policy": OutletRegistrationPolicy(rules=[]),
        "node_list": node_list,
    }


async def main():
    scp = SCP({"type": "in_memory"})
    founder = await scp.identity_create(CustodyType.ENCRYPTED_FILE)
    node_list = ContextNodeList(
        entries=[
            "wss://node00.example.com/scp/v1",
            "wss://node01.example.com/scp/v1",
            "wss://node02.example.com/scp/v1",
        ],
        bootstrap=["ws://8.8.8.1/scp/v1"],
    )
    context = await scp.context_create(founder.did, params(node_list))
    read = await scp.context_node_list(context)
    print(f"Genesis list: {read.genesis == node_list}")

    try:
        await scp.context_create(
            founder.did,
            params(ContextNodeList(entries=node_list.entries[:2], bootstrap=node_list.bootstrap)),
        )
    except ValidationError as refused:
        print(f"Refused: {refused.code}")

    await scp.shutdown(5.0)


asyncio.run(main())
```

`tests/test_readme_quickstart.py` runs the block above.

## Requirements

- A Python version inside the `requires-python` range that `pyproject.toml` declares
- Nothing else when a wheel exists for your platform: wheels are pre-built for CPython 3.10-3.13 on Linux x86_64 and aarch64 with glibc 2.28 or newer, macOS 11 or newer, and Windows x86_64
- A build from source needs a Rust toolchain and a C compiler (gcc or clang on Linux, the Xcode Command Line Tools on macOS, MSVC on Windows), because SQLCipher compiles from C source on every platform. This holds both when pip falls back to the source distribution because no wheel matches and when you run `maturin develop` in `bindings/python`. On Linux and Windows the build also compiles OpenSSL, which needs a full perl, plus make on Linux. On Windows, NASM is optional: with it on PATH OpenSSL builds its assembly routines, and without it the build configures OpenSSL with `no-asm`. Setting `OPENSSL_NO_VENDOR` to anything but `0` skips that OpenSSL build and links the host's OpenSSL instead. On macOS the build compiles no OpenSSL, because SQLCipher uses CommonCrypto from the OS, unless `OPENSSL_DIR` (or both `OPENSSL_LIB_DIR` and `OPENSSL_INCLUDE_DIR`) is set, in which case SQLCipher links that OpenSSL's libcrypto dynamically. The build scripts read each of these variables first under the target triple as a prefix, so `AARCH64_APPLE_DARWIN_OPENSSL_DIR` or `X86_64_UNKNOWN_LINUX_GNU_OPENSSL_NO_VENDOR` has the same effect as the bare name for that target.

## API Reference

Generated from source via `pydoc`. Build locally:

```bash
cd bindings/python
python -m pydoc scp_sdk
```

Published API docs are generated on every release by CI.

## Type Checking

PEP 561 compliant. The package ships `py.typed` marker and `_scp_core.pyi` stubs for full IDE autocompletion and mypy/pyright support.

```bash
mypy your_code.py  # type stubs resolve automatically
```

## Examples

See [`examples/`](./examples/) for runnable scripts:

| File | Description |
|------|-------------|
| `basic_messaging.py` | Create identity, context, send/receive messages |
| `outlet_invocation.py` | Register and invoke a outlet with test vectors |
| `mcp_integration.py` | Expose SCP outlets via MCP JSON-RPC server |
| `multi_agent.py` | Coordinate multiple agents in a shared context |

## Error Handling

When an `SCP` method rejects its arguments before calling the native module, it raises a subclass of `scp_sdk.ScpError` that carries a machine-readable `code`. Here `identity_create` rejects a missing custody choice with `IdentityError` code `SCP-IDENT-1116`. Like the quick start, this example needs a build with the `testing` feature.

```python
import asyncio

from scp_sdk import SCP, IdentityError


async def main():
    scp = SCP({"type": "in_memory"})
    custody = None  # for example, a setting nobody filled in
    try:
        await scp.identity_create(custody)
    except IdentityError as e:
        print(f"[{e.code}] {e.message}")
    finally:
        await scp.shutdown(5.0)


asyncio.run(main())
```

`tests/test_readme_quickstart.py` runs this block too.

## Outlets

`ctx.outlets` holds every outlet verb of a context, with the sub-namespaces `ctx.outlets.sessions` and `ctx.outlets.offers`. `ctx.outlets.invoke(...)` opens a stream outside any session and returns an `InvocationHandle`, which is awaitable, for the aggregate, and async-iterable, for each chunk. `ctx.outlets.sessions.invoke(...)` calls the outlet through a session that `ctx.outlets.sessions.open(...)` opened (spec 06 §6.2.1) and returns the output JSON. `ContextId`, `OutletId` and `SessionId` are three distinct types, none a `str`, so a type checker rejects a context id passed where an outlet id belongs and an outlet id passed where a session id belongs. `ctx.id` is the context's own id as a `ContextId`. An outlet input is a JSON object as text, named `input_json`, and every JSON result is returned as text, `sessions.invoke` returning the bridge's text unchanged. `RegisteredOutlet.terms["registered_at"]` is the same `int` as `RegisteredOutlet.registered_at`.

`ctx.outlets.invoke_cross_context_saga(options)` runs the spec 06 §6.2.4 cross-context saga from this context against `options.target` and returns a `SagaResult`; `ctx.outlets.invoke_cross_context_streaming_saga(options)` opens the streaming saga and returns a `StreamingSagaHandle`, which is awaitable and async-iterable like an `InvocationHandle`. Each takes a keyword-only options object (`InvokeCrossContextSagaOptions`, `InvokeCrossContextStreamingSagaOptions`) that names no source context and no caller: the source is `ctx` and the caller is the identity `ctx` is bound to.

```python
from scp_sdk import (
    Context,
    ContextId,
    InvokeCrossContextSagaOptions,
    InvokeCrossContextStreamingSagaOptions,
)


async def call_weather(
    ctx: Context,
    target_context_id: ContextId,
    saga_nonce_hex: str,
    stream_nonce_hex: str,
    now_ms: int,
    ucan_token: str,
) -> None:
    # list and get read the context's registered outlets.
    weather = next(outlet for outlet in await ctx.outlets.list() if outlet.name == "weather")
    print("Registered at:", (await ctx.outlets.get(weather.outlet_id)).registered_at)

    # invoke: one stream, drained to its End aggregate.
    handle = ctx.outlets.invoke(weather.outlet_id, '{"city": "Berlin"}', ucan_token=ucan_token)
    aggregate = await handle
    print("Aggregate:", aggregate.value)

    # sessions.open, sessions.invoke, sessions.close: calls through an open session.
    session_id = await ctx.outlets.sessions.open(weather.outlet_id, ctx.id)
    output = await ctx.outlets.sessions.invoke(
        session_id, '{"city": "Paris"}', ucan_token=ucan_token
    )
    print("Session output:", output)
    await ctx.outlets.sessions.close(session_id)

    # invoke_cross_context_saga: an outlet of another context, from this one.
    saga = await ctx.outlets.invoke_cross_context_saga(
        InvokeCrossContextSagaOptions(
            target=target_context_id,
            outlet_id=weather.outlet_id,
            input_json='{"city": "Rome"}',
            asserted_nonce_hex=saga_nonce_hex,
            timestamp_ms=now_ms,
            chain_depth=0,
        )
    )
    print("Saga", saga.saga_id, "output:", saga.output)

    # invoke_cross_context_streaming_saga: the same call, streamed chunk by chunk.
    stream = ctx.outlets.invoke_cross_context_streaming_saga(
        InvokeCrossContextStreamingSagaOptions(
            target=target_context_id,
            outlet_id=weather.outlet_id,
            input_json='{"city": "Oslo"}',
            asserted_nonce_hex=stream_nonce_hex,
            timestamp_ms=now_ms,
            chain_depth=0,
            ucan_token=ucan_token,
        )
    )
    async for chunk in stream:
        print("Chunk", chunk.sequence, chunk.kind)
```

Omit `ttl_seconds` and the session persists for the lifetime of the context; set it and the outlet's context garbage-collects the session once it expires (spec 06 §6.2.1).

`register(definition)` takes an `OutletDefinition` whose `kind` (`OutletKind.Query` or `OutletKind.Action`) has no default; the bridge validates the definition and then refuses with `SCP-OUTLET-6036`, because no code builds the outlet Commit until SCP-342. `update(definition)` and `deregister(outlet_id)` refuse with `SCP-OUTLET-6036` for the same reason, after the bridge validates their argument and before any lookup. `verify(outlet_id)` refuses an outlet the context does not hold with `SCP-OUTLET-6002` and a registered one with `SCP-OUTLET-6037`, because no executor runs test vectors until SCP-026. `offers` proposes, accepts, revokes and lists outlet interfaces with other contexts. Every verb raises the typed SDK error (`OutletError`, `ContextError`, `ValidationError`, ...) carrying the code the bridge or the SDK check raised. A code in `SCP-OUTLET-6100` through `SCP-OUTLET-6179` raises the `OutletError` subclass of its spec 05 §5.4.4 class (`OutletProtocolError`, `OutletAuthorizationError`, `OutletInputError`, `OutletExecutionError`, `OutletOutputError`, `OutletEconomicError`, `OutletTransportError` or `OutletGovernanceError`), which carries `code`, `slug`, `class_`, `retry`, `detail` and `source_chain`, and whose message has every email address and DID replaced by `[redacted]`.

## Source

- Scaffold: `.docs/scaffold/python.md`
- Standards: `.docs/standards/python.md`
- API sketch: `.docs/sketch.md`
