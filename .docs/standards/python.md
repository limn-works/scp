# Python Standards

Python conventions, toolchain, and CI for the SCP Python SDK. References `sdk-common.md` for cross-language invariants and `conventions.md` for git/branch conventions. See `.docs/scaffold/python.md` for package layout, build configuration, PyO3 bridge patterns, and type definitions.

## Toolchain

| Tool | Version | Purpose |
|------|---------|---------|
| Python | 3.10+ | Minimum supported version, the `requires-python` floor in `bindings/python/pyproject.toml`; the published wheels cover CPython 3.10-3.13. `match` and `X \| Y` union syntax (3.10) are available. PEP 695 type parameter syntax and `type X` statements (3.12) are not: write type aliases as `X: TypeAlias = ...`. ruff (`target-version = "py310"`), which CI runs, rejects syntax newer than 3.10 but not standard-library names newer than 3.10 (`typing.Self`, `tomllib`); mypy (`python_version = "3.10"`) rejects both; CI runs it over `bindings/python/examples` only, in the `Python / test` job. |
| maturin | latest | Build tool for PyO3 Rust extension |
| ruff | latest | Linter + formatter (replaces flake8, isort, black) |
| mypy | latest | Static type checker (`--strict` mode) |
| pytest | latest | Test framework |
| pytest-asyncio | latest | Async test support |

## Code Style

### Async-first

All SDK methods that perform I/O are `async def`. Sync convenience wrappers are separate.

```python
class Context:
    async def send(self, message: str | bytes, identity: Identity | None = None) -> None:
        """Send a message to this context."""
        ...

    def send_sync(self, message: str | bytes, identity: Identity | None = None) -> None:
        """Synchronous convenience wrapper for send()."""
        return run_sync(self.send(message, identity))
```

### Sync wrapper pattern

Uses a dedicated background event loop running in a daemon thread. This is safe to call from any context — plain scripts, Jupyter notebooks, inside async functions, and inside other frameworks' event loops. See ADR-014 acceptance criterion 6.

```python
# scp_sdk/sync.py
import asyncio
import threading
from typing import TypeVar

_T = TypeVar("_T")

_sync_loop: asyncio.AbstractEventLoop | None = None
_sync_loop_lock = threading.Lock()

def _get_sync_loop() -> asyncio.AbstractEventLoop:
    global _sync_loop
    if _sync_loop is None or _sync_loop.is_closed():
        with _sync_loop_lock:
            if _sync_loop is None or _sync_loop.is_closed():
                _sync_loop = asyncio.new_event_loop()
                t = threading.Thread(target=_sync_loop.run_forever, daemon=True)
                t.start()
    return _sync_loop

def run_sync(coro: Coroutine[Any, Any, _T]) -> _T:
    """Run an async coroutine synchronously from any context."""
    loop = _get_sync_loop()
    future = asyncio.run_coroutine_threadsafe(coro, loop)
    return future.result()
```

### Type hints

Full PEP 484 type annotations on every public function, method, and class attribute. Use `from __future__ import annotations` for forward references.

```python
from __future__ import annotations
from dataclasses import dataclass

@dataclass
class Config:
    relay_url: str
    timeout: float = 30.0
    max_retries: int = 3
```

### Generated PyO3 type stub (`_scp_core.pyi`)

The extension-module stub `bindings/python/scp_sdk/_scp_core.pyi` is the type-checker's and IDE's view of the `_scp_core` PyO3 bridge. Its function/method **parameter lists are generated**, not hand-maintained: PyO3 binds positional parameters by declaration order (absent an explicit `#[pyo3(signature = ...)]`), so the Rust `#[pyfunction]` / `#[pymethods]` signatures are the single source of truth for the Python-visible keyword surface. A hand-edited stub drifts silently — mypy/pyright trust the stub itself, so a transposed or missing parameter is invisible.

`scripts/generate-pyi.py` reads the authoritative Rust signatures (via tree-sitter) and rewrites each stub signature's positional parameter **names, order, and arity** to match, carrying each parameter's hand-authored annotation and default by name (a transposition auto-heals; a pure rename keeps its type via positional fallback). Prose — docstrings, section comments, value classes, property blocks — is preserved verbatim. It also asserts **set parity**: every export has a stub and every stubbed symbol is a real export.

**Mechanism preventing drift:** `scripts/check-pyi-generated.sh` runs the generator in `--check` mode in CI (job `pyi-generated`) and fails on any name / order / arity mismatch or missing/extra symbol. Its `--self-test` mode plants a deliberately-transposed parameter and proves the gate rejects it. Both the committed stub and the regenerated candidate pass through the same `ruff format`, so the comparison is formatting-stable — only a genuine signature difference produces a diff. To change a signature: edit the Rust export, run `python3.12 scripts/generate-pyi.py`, and commit the regenerated stub. Never hand-edit the parameter lists.

### Dataclasses for configuration

Use `@dataclass` for all value types (messages, tool definitions, events). Not Pydantic — keep dependencies minimal. See `.docs/scaffold/python.md` for canonical dataclass definitions (Message, ToolDefinition, etc.).

### Context managers for resource lifecycle

```python
class Context:
    async def __aenter__(self) -> Context:
        return self

    async def __aexit__(self, *exc: Any) -> None:
        if self.state == "active":
            await self.leave(self._default_identity)
```

### Logging

Use Python `logging` module. Logger name: `scp_sdk`.

```python
import logging

logger = logging.getLogger("scp_sdk")
```

Rust `tracing` output forwards to Python logging via pyo3 log bridge.

### Import order

1. `__future__` imports
2. Standard library
3. Third-party packages
4. Local (`scp_sdk`) modules

Enforced by `ruff` isort rules.

## Testing

### Test framework

pytest with pytest-asyncio. All test files in `tests/`.

Configure pytest-asyncio in `pyproject.toml`:

```toml
[tool.pytest.ini_options]
asyncio_mode = "auto"
```

This avoids needing `@pytest.mark.asyncio` on every async test.

### Fixtures

```python
# tests/conftest.py
import pytest
from scp_sdk import Identity, Context
from tests.harness_custody import create_in_memory_identity

@pytest.fixture
async def alice(scp):
    # CustodyType has no in-memory member (spec 03 section 3.2.2); the
    # test-only helper passes the raw string to a `testing` bridge build.
    return await create_in_memory_identity(scp)

@pytest.fixture
async def context(alice):
    async with await Context.create(
        creator=alice,
        ceiling=["messaging", "outlet_call"],
    ) as ctx:
        yield ctx
```

### Test naming

```python
async def test_identity_create_returns_a_32_byte_identifier(alice):
    assert len(alice.identifier) == 32  # 09-security-model.md §9.7.4.2 R13

async def test_context_send_requires_active_state():
    ...

async def test_ucan_rejects_replayed_nonce():
    ...
```

Format: `test_{action}_{condition_or_expected_result}`.

### Conformance tests

```python
# tests/conformance/test_conformance.py
import json
from pathlib import Path

FIXTURES = Path(__file__).parent.parent.parent.parent / "tests" / "conformance"

@pytest.mark.parametrize("fixture", load_fixtures(FIXTURES / "identity.json"))
async def test_conformance(fixture):
    result = await run_operation(fixture["operation"], fixture["input"])
    assert_matches(result, fixture["expected"])
```

## CI Commands

```bash
# Format check
ruff format --check bindings/python/

# Lint
ruff check bindings/python/

# Type check
mypy bindings/python/scp_sdk/ --strict

# Build extension (dev mode), from the directory whose pyproject.toml holds [tool.maturin].
# `ci-bridge` is the profile CI's pyo3-module job tests with; it compiles incrementally.
(cd bindings/python && maturin develop --profile ci-bridge --features testing)

# Run tests
pytest bindings/python/tests/ -v

# Run async tests
pytest bindings/python/tests/ -v --asyncio-mode=auto

# Build wheel, from the same directory
(cd bindings/python && maturin build --release)

# Build wheels for all platforms (CI: the python-wheels job in
# .github/workflows/build-matrix.yml, from bindings/python, one wheel per CPython
# minor per target).
# The flags and variable below give each wheel the tag the Platform Wheels table
# names: CI builds the Linux wheels inside the manylinux_2_28 container, and
# MACOSX_DEPLOYMENT_TARGET sets the macOS floor in the universal2 tag.
(cd bindings/python && maturin build --release --target x86_64-unknown-linux-gnu --compatibility manylinux_2_28 -i python3.10 python3.11 python3.12 python3.13)
(cd bindings/python && maturin build --release --target aarch64-unknown-linux-gnu --compatibility manylinux_2_28 -i python3.10 python3.11 python3.12 python3.13)
(cd bindings/python && MACOSX_DEPLOYMENT_TARGET=11.0 maturin build --release --target universal2-apple-darwin -i python3.10 python3.11 python3.12 python3.13)
(cd bindings/python && maturin build --release --target x86_64-pc-windows-msvc -i python3.10 python3.11 python3.12 python3.13)
```

## CI Matrix

| Job | Runs on | Python versions | Trigger |
|-----|---------|-----------------|---------|
| ruff (lint+format) | ubuntu-latest | 3.12 | Every PR |
| pyi-generated (`.pyi` ↔ PyO3 signature parity) | ubuntu-latest | 3.12 | Every PR |
| test | ubuntu-latest, macos-latest | 3.12, 3.13 | Every PR |
| rust-build-pyo3-wheel-features (`scp-ffi` library with the wheel's `[tool.maturin] features`, vendored OpenSSL) | ubuntu-latest | 3.12 | Every PR that changes Rust or `bindings/python/` |
| python-wheel-build (`ci.yml`: a debug wheel with the wheel's `[tool.maturin] features`, installed; every `scp_sdk` module imported; readelf shows no dynamic libcrypto or libssl) | ubuntu-latest | 3.10, 3.12 | Every PR that changes Rust or `bindings/python/` |
| python-wheels (`build-matrix.yml`) | ubuntu-latest (x86_64, aarch64), macos-latest (universal2), windows-latest | 3.10, 3.11, 3.12, 3.13 | Tagged release |
| publish (PyPI) | ubuntu-latest | 3.12 | Tagged release |

`.github/workflows/ci.yml` and `.github/workflows/build-matrix.yml` are the record of which jobs run. Read the workflow before you state that a check exists, and delete a row here in the change that removes its job. No workflow runs `pip-audit` or a job named `conformance`; `bridge-parity` in `ci.yml` is the cross-SDK comparison.

## Platform Wheels

maturin builds binary wheels with the Rust extension embedded, one per CPython minor 3.10-3.13 for each platform in the table below. A user whose platform and CPython minor a wheel covers installs with `pip install scp-python` and needs no Rust toolchain.

| Platform | Architecture | Wheel tag |
|----------|-------------|-----------|
| Linux | x86_64 | manylinux_2_28_x86_64 |
| Linux | aarch64 | manylinux_2_28_aarch64 |
| macOS | universal2 | macosx_11_0_universal2 |
| Windows | x86_64 | win_amd64 |

The Linux wheels need glibc 2.28 or newer. The Linux and Windows wheels embed an OpenSSL compiled from source (`scp-ffi/vendored-openssl`) that SQLCipher uses; the macOS wheel's SQLCipher uses CommonCrypto from the OS. `sdk-common.md` §OpenSSL in Prebuilt Client Artifacts states that rule for every client artifact, and its reason and cost. On a platform with no matching wheel, pip falls back to the sdist, which compiles the extension on the installing machine; `bindings/python/README.md` §Requirements lists the tools that build needs.
