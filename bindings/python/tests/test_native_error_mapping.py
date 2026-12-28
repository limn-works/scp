"""Every SDK call into the native extension raises the exported SDK classes.

``scp_sdk._extension.MappedNative`` wraps the instance :class:`scp_sdk.SCP`
holds, and ``native_module`` wraps every module-level function, so a bridge
refusal reaches the caller as its :mod:`scp_sdk.errors` class with its code
(``.docs/standards/sdk-common.md`` §Error hierarchy). The structural tests
below fail when SDK code reaches the extension another way.
"""

from __future__ import annotations

import ast
import traceback
from pathlib import Path

import pytest

from scp_sdk._extension import MappedNative, _translating
from scp_sdk.errors import (
    REDACTED,
    SagaAbortedError,
    ScpError,
    StorageError,
    ValidationError,
    _bridge_cause,
    _coded_bridge_error,
)

_SDK_ROOT = Path(__file__).resolve().parents[1] / "scp_sdk"


class _NativeRoot(Exception):
    """Stands in for the extension's root exception, ``_scp_core.ScpError``."""


class _NativeValidation(_NativeRoot):
    """Stands in for ``_scp_core.ValidationError``."""


class _SagaAbortedDoubleError(_NativeRoot):
    """Stands in for ``_scp_core.SagaAbortedError``, matched by class name."""


_SagaAbortedDoubleError.__name__ = "SagaAbortedError"


class _Native:
    """A native object whose methods raise as the extension's do."""

    count = 3

    def refuse(self) -> None:
        raise _NativeValidation("[SCP-VALID-7160] validation error: entries holds 2 URLs")

    def abort(self) -> None:
        raise _SagaAbortedDoubleError("[SCP-SAGA-13050] saga aborted", "SCP-SAGA-13050", 250)

    def wrong_argument(self) -> None:
        raise TypeError("argument 'x': expected str")


def test_a_native_refusal_raises_the_exported_class_with_its_code() -> None:
    with pytest.raises(ValidationError) as caught:
        MappedNative(_Native(), _NativeRoot).refuse()
    assert caught.value.code == "SCP-VALID-7160"
    assert isinstance(caught.value.__cause__, _NativeValidation)


def test_a_saga_terminal_keeps_its_datum() -> None:
    with pytest.raises(SagaAbortedError) as caught:
        MappedNative(_Native(), _NativeRoot).abort()
    assert caught.value.code == "SCP-SAGA-13050"
    assert caught.value.retry_after_ms == 250


_CALLER_DID = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"
_OWNER_EMAIL = "alice@example.com"


class _ContextDoubleError(_NativeRoot):
    """Stands in for ``_scp_core.ContextError``, which carries outlet codes."""


class _NativeLeaking:
    """A native object whose refusals carry a DID and an email, as a
    re-validation refusal or an operator's outlet text can."""

    def outlet_refuse(self) -> None:
        raise _ContextDoubleError(
            f"[SCP-OUTLET-6110] context error: refused {_CALLER_DID} owned by {_OWNER_EMAIL}"
        )

    def saga_abort(self) -> None:
        raise _SagaAbortedDoubleError(
            f"[SCP-SAGA-13013] saga aborted: caller_did '{_CALLER_DID}' by {_OWNER_EMAIL}",
            "SCP-SAGA-13013",
            None,
        )


def _chain(err: BaseException) -> list[BaseException]:
    """``err`` and every exception reachable through ``__cause__`` and ``__context__``."""
    seen: list[BaseException] = []
    pending: list[BaseException | None] = [err]
    while pending:
        link = pending.pop()
        if link is None or any(link is s for s in seen):
            continue
        seen.append(link)
        pending.extend((link.__cause__, link.__context__))
    return seen


@pytest.mark.parametrize("method", ["outlet_refuse", "saga_abort"])
def test_a_refusal_holding_a_did_chains_no_exception_holding_it(method: str) -> None:
    native = MappedNative(_NativeLeaking(), _NativeRoot)
    with pytest.raises(ScpError) as caught:
        getattr(native, method)()
    err = caught.value
    assert err.__cause__ is None
    assert err.__context__ is None
    printed = [
        "".join(traceback.format_exception(err)),
        *(repr(link) for link in _chain(err)),
        *(str(arg) for link in _chain(err) for arg in link.args),
    ]
    for text in printed:
        assert _CALLER_DID not in text
        assert "did:key:" not in text
        assert _OWNER_EMAIL not in text
    assert REDACTED in str(err)


def test_a_wrapper_rethrowing_a_redacted_refusal_chains_nothing_holding_it() -> None:
    """A namespace's ``raise ... from _bridge_cause(exc)`` over the redacted
    SDK error keeps the chain free of the native text as well."""
    native = MappedNative(_NativeLeaking(), _NativeRoot)
    with pytest.raises(ScpError) as caught:
        try:
            native.outlet_refuse()
        except ScpError as exc:
            raise _coded_bridge_error(exc) from _bridge_cause(exc)
    rendered = "".join(traceback.format_exception(caught.value))
    assert _CALLER_DID not in rendered
    assert _OWNER_EMAIL not in rendered
    assert all(_OWNER_EMAIL not in repr(link) for link in _chain(caught.value))


def test_an_exception_outside_the_native_root_passes_unchanged() -> None:
    with pytest.raises(TypeError):
        MappedNative(_Native(), _NativeRoot).wrong_argument()


def test_data_and_classes_pass_through_unwrapped() -> None:
    assert MappedNative(_Native(), _NativeRoot).count == 3
    assert _translating(_NativeValidation, _NativeRoot) is _NativeValidation


def _modules() -> list[tuple[Path, ast.Module]]:
    return [(path, ast.parse(path.read_text())) for path in sorted(_SDK_ROOT.glob("*.py"))]


def _type_checking_lines(tree: ast.Module) -> set[int]:
    """The line numbers inside ``if TYPE_CHECKING:`` blocks."""
    lines: set[int] = set()
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.If)
            and isinstance(node.test, ast.Name)
            and node.test.id == "TYPE_CHECKING"
        ):
            for child in node.body:
                lines.update(range(child.lineno, (child.end_lineno or child.lineno) + 1))
    return lines


def test_only_the_loader_imports_the_extension_at_run_time() -> None:
    """No SDK module but ``_extension.py`` imports ``scp_sdk._scp_core`` outside
    a ``TYPE_CHECKING`` block, so every run-time read goes through
    ``native_module``. ``__init__.py`` imports it only to fail a broken build
    while the package loads, and binds no name an SDK call reads."""
    offenders = []
    for path, tree in _modules():
        if path.name in {"_extension.py", "__init__.py"}:
            continue
        typing_only = _type_checking_lines(tree)
        for node in ast.walk(tree):
            names: list[str] = []
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom):
                module = node.module or ""
                names = [f"{module}.{alias.name}" for alias in node.names] + [module]
            if any(name.startswith("scp_sdk._scp_core") for name in names) and (
                node.lineno not in typing_only
            ):
                offenders.append(f"{path.name}:{node.lineno}")
    assert offenders == []


def test_the_native_class_is_reached_only_behind_the_mapping() -> None:
    """Every call of ``_native_cls()`` is an argument of ``mapped_native``, so
    the native ``SCP`` class and every instance it builds sit behind
    ``MappedNative``. The check finds the call it guards."""
    found = 0
    for path, tree in _modules():
        wrapped: set[int] = set()
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and node.func.id == "mapped_native"
            ):
                wrapped.update(id(arg) for arg in node.args)
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and node.func.id == "_native_cls"
            ):
                found += 1
                assert id(node) in wrapped, f"{path.name}:{node.lineno} calls _native_cls unwrapped"
    assert found >= 1


def _extension_or_skip() -> None:
    from tests.conftest import skip_reason_if_extension_absent

    try:
        from scp_sdk import _scp_core  # noqa: F401
    except Exception as exc:
        pytest.skip(skip_reason_if_extension_absent(exc))


def test_an_instance_holds_its_native_handle_behind_the_mapping() -> None:
    _extension_or_skip()
    from scp_sdk import SCP

    with SCP({"type": "in_memory"}) as scp:
        assert isinstance(scp._native, MappedNative)


def test_the_constructor_reports_a_storage_refusal_as_storage_error() -> None:
    """A storage config with no ``type`` is ``StorageError`` with
    ``SCP-STORAGE-8000``, not the extension's own class."""
    _extension_or_skip()
    from scp_sdk import SCP

    with pytest.raises(StorageError) as caught:
        SCP({})  # type: ignore[typeddict-item]
    assert caught.value.code == "SCP-STORAGE-8000"


def test_a_module_function_reports_a_refusal_as_its_sdk_class() -> None:
    """A free function read through ``native_module`` raises an SDK class."""
    _extension_or_skip()
    from scp_sdk._extension import native_module

    with pytest.raises(ScpError) as caught:
        native_module().template_get_params("NoSuchTemplate", "did:dht:zCreator", 8)
    assert type(caught.value).__module__ == "scp_sdk.errors"
    assert caught.value.code.startswith("SCP-VALID-")
