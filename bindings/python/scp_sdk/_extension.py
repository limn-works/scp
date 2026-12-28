"""Tell an absent ``_scp_core`` extension apart from one that failed to load.

Python raises ``ImportError`` for both causes, so the exception type decides
nothing: a missing extension and a present ``.so`` whose ``dlopen`` failed —
an undefined symbol, a libpython the module was not built against, a missing
transitive shared library — both arrive here as ``ImportError``. The
extension file's presence is what separates them, and
:func:`extension_is_installed` reports that presence without executing the
file.

The probe asks two questions, because neither one alone finds every present
file. :func:`importlib.util.find_spec` locates a file the running interpreter
would import, which is a file whose name ends in one of
``importlib.machinery.EXTENSION_SUFFIXES``. A module built by a different
interpreter carries that interpreter's tag —
``_scp_core.cpython-311-x86_64-linux-gnu.so`` — which matches none of this
interpreter's suffixes, so ``find_spec`` reports absence while the file sits
in the package directory. :func:`extension_file_on_disk` reads that directory
and answers for such a file.

:func:`reject_load_failure` applies the separation. ``scp_sdk/__init__.py``
swallows an absent extension, which lets a pure-Python environment import the
package, and raises :class:`~scp_sdk.errors.ValidationError` carrying
:data:`EXTENSION_LOAD_FAILED_CODE` for a load failure. That error is not an ``ImportError``,
so every ``except ImportError: pytest.skip(...)`` guard in
``bindings/python/tests`` lets it through and the job fails instead of exiting
0 over zero executed assertions.
"""

from __future__ import annotations

import functools
import importlib.util
import os
from typing import Any

from scp_sdk.errors import ValidationError, _bridge_cause, _native_error_to_sdk

#: Import path maturin installs the compiled extension at (see pyproject.toml
#: ``module-name``).
EXTENSION_MODULE = "scp_sdk._scp_core"

#: Dynamic-library suffixes a compiled CPython extension file ends in, across
#: the platforms this SDK ships wheels for: ``.so`` on Linux and macOS,
#: ``.pyd`` on Windows, ``.dylib`` for a macOS build that names its output that
#: way. This list is deliberately not ``importlib.machinery.EXTENSION_SUFFIXES``
#: — that list holds the suffixes the *running* interpreter imports, and a file
#: built by another interpreter is exactly the file this module must still see.
_EXTENSION_FILE_SUFFIXES = (".so", ".pyd", ".dylib")

#: Code :func:`native_module` raises when no extension file is present. The
#: ts-native SDK throws the same code when no napi addon package resolves
#: (``bindings/typescript/src/internal/native.ts``), and
#: ``.docs/standards/sdk-common.md`` registers it. It is the only load failure
#: a test skip guard may treat as absence.
EXTENSION_ABSENT_CODE = "SCP-VALID-7081"

#: Code raised when an extension file is present and loading it failed, or it
#: loaded without an export the SDK calls. The ts-native SDK throws the same
#: code for the same condition, and ``.docs/standards/sdk-common.md`` registers
#: it. A test skip guard must fail on it.
EXTENSION_LOAD_FAILED_CODE = "SCP-VALID-7082"


def extension_file_on_disk() -> bool:
    """Report whether an extension file for :data:`EXTENSION_MODULE` sits in the package.

    CRITERION: the directory holding this module also holds a file whose name
    is the extension module's leaf name, then a ``.``, then any interpreter
    tag, then a dynamic-library suffix — the name CPython gives every compiled
    extension it installs. ``_scp_core.so`` and
    ``_scp_core.cpython-311-x86_64-linux-gnu.so`` both satisfy it;
    ``_scp_core_helper.so``, ``_scp_core.py`` and ``scp.py`` do not.

    maturin installs the extension into that directory, because
    ``pyproject.toml`` names the module ``scp_sdk._scp_core`` and this module
    is ``scp_sdk._extension``.
    """
    leaf = EXTENSION_MODULE.rpartition(".")[2]
    try:
        names = os.listdir(os.path.dirname(os.path.abspath(__file__)))
    except OSError:
        return False
    return any(
        name.startswith(f"{leaf}.") and name.endswith(_EXTENSION_FILE_SUFFIXES) for name in names
    )


def extension_is_installed() -> bool:
    """Report whether a compiled extension file for this SDK is present.

    Returns ``True`` when :func:`importlib.util.find_spec` locates a module
    this interpreter would import, and ``True`` when
    :func:`extension_file_on_disk` finds a file this interpreter would not
    import — a module another interpreter built. Both are present files, and a
    present file makes an ``ImportError`` a load failure rather than an
    absence.
    """
    try:
        if importlib.util.find_spec(EXTENSION_MODULE) is not None:
            return True
    except (ImportError, AttributeError, ValueError):
        pass
    return extension_file_on_disk()


def reject_load_failure(exc: ImportError) -> None:
    """Raise when ``exc`` came from a present extension, return when it came from none.

    Args:
        exc: The ``ImportError`` that importing the extension raised.

    Raises:
        ValidationError: :data:`EXTENSION_LOAD_FAILED_CODE` when :func:`extension_is_installed`
            reports the extension file is present, which makes ``exc`` a load
            failure rather than an absence.
    """
    if not extension_is_installed():
        return
    raise ValidationError(
        f"The {EXTENSION_MODULE} extension module is installed but failed to "
        f"load: {exc}. Rebuild it for this interpreter with "
        f"`maturin develop --release` from bindings/python.",
        code=EXTENSION_LOAD_FAILED_CODE,
    ) from exc


class MissingExportError(ValidationError, AttributeError):
    """A loaded extension lacks an export the SDK asked for.

    Carries :data:`EXTENSION_LOAD_FAILED_CODE`, because a module that loaded
    without a name the SDK calls is a stale or partial build, the same
    condition the ts-native SDK reports with that code. It is also an
    ``AttributeError``, so ``hasattr`` and ``getattr(..., default)`` probes for
    an optional export keep returning ``False`` and the default.
    """


def _translating(value: Any, root: type[Exception]) -> Any:
    """Return ``value``, with a function or method wrapped so its native errors translate.

    A class, an exception class and a non-callable attribute come back as they
    are, so ``isinstance`` checks, constructors and data reads see the native
    object. A call through the wrapper that raises an instance of ``root``,
    the extension's root exception, raises the SDK class
    :func:`~scp_sdk.errors._native_error_to_sdk` selects. Its ``__cause__`` is
    the native exception only when that exception holds no email and no DID
    (:func:`~scp_sdk.errors._bridge_cause`), and it is raised outside the
    ``except`` block, so ``__context__`` never holds the native exception
    either: the SDK error's chain carries no text the redactor removed
    (``.docs/standards/sdk-common.md``, outlet error contract). Any other
    exception, such as a ``TypeError`` for a wrong argument or an exception a
    Python callback raised, passes unchanged.
    """
    if isinstance(value, type) or not callable(value):
        return value

    @functools.wraps(value)
    def call(*args: Any, **kwargs: Any) -> Any:
        try:
            return value(*args, **kwargs)
        except root as exc:
            translated = _native_error_to_sdk(exc)
            cause = _bridge_cause(exc)
        raise translated from cause

    return call


class MappedNative:
    """A native object whose every method raises SDK exceptions, never native ones.

    :class:`scp_sdk.SCP` holds its native instance only through this proxy, so
    every SDK operation that calls the instance, in any module, reports a
    bridge refusal as the exported :mod:`scp_sdk.errors` class with its code.
    Attribute reads pass through :func:`_translating`.
    """

    __slots__ = ("_root", "_target")

    def __init__(self, target: Any, root: type[Exception]) -> None:
        self._target = target
        self._root = root

    def __getattr__(self, name: str) -> Any:
        return _translating(getattr(self._target, name), self._root)

    def __repr__(self) -> str:
        return f"MappedNative({self._target!r})"


class _NativeExports:
    """Read attributes off the extension, raising :class:`MissingExportError` for an absent one.

    A module-level function comes back wrapped by :func:`_translating`, so a
    free-function SDK wrapper reports a bridge refusal as its SDK class.
    """

    __slots__ = ("_module",)

    def __init__(self, module: Any) -> None:
        self._module = module

    def __getattr__(self, name: str) -> Any:
        try:
            value = getattr(self._module, name)
        except AttributeError as exc:
            raise MissingExportError(
                f"{EXTENSION_MODULE} loaded but does not export {name!r}. Rebuild "
                "it with `maturin develop --release` from bindings/python.",
                code=EXTENSION_LOAD_FAILED_CODE,
            ) from exc
        root = getattr(self._module, "ScpError", None)
        # A module with no root exception class raises no native SDK error,
        # so there is nothing to translate and its exports come back as they are.
        if not (isinstance(root, type) and issubclass(root, Exception)):
            return value
        return _translating(value, root)


def mapped_native(target: Any) -> MappedNative:
    """Return ``target``, a native class or instance, behind a :class:`MappedNative`.

    Raises:
        ValidationError: as :func:`native_module` raises.
    """
    return MappedNative(target, native_module().ScpError)


def native_module() -> Any:
    """Return the ``_scp_core`` extension's exports, imported lazily.

    The returned object reads every attribute off the extension module, and
    reading a name the module does not export raises
    :class:`MissingExportError` with :data:`EXTENSION_LOAD_FAILED_CODE`, so
    every module-level call an SDK wrapper makes through it reports a stale
    build with the registered code instead of a bare ``AttributeError``.

    Raised at call time, not at import time, so a pure-Python environment can
    import :mod:`scp_sdk` and reach a meaningful error the first time it uses
    the bridge.

    The import names :data:`EXTENSION_MODULE`, the package-scoped module that
    :func:`extension_is_installed` probes. A bare ``import _scp_core`` would
    search all of ``sys.path`` whenever the package's own extension is absent,
    so a stray top-level ``_scp_core`` — an old ``maturin build`` output in the
    working directory or on ``PYTHONPATH`` — would load in its place, and a
    stray one that failed to ``dlopen`` would be reported as an absence because
    the probe never looked at it.

    Raises:
        ValidationError: :data:`EXTENSION_ABSENT_CODE` when the extension is
            not installed.
        ValidationError: :data:`EXTENSION_LOAD_FAILED_CODE` when the extension is
            installed and failed to load. The two codes differ because the ``scp`` fixture in
            ``bindings/python/tests/conftest.py`` skips on the first and fails
            on the second.
        MissingExportError: :data:`EXTENSION_LOAD_FAILED_CODE`, on attribute
            access to the returned object, for a name the extension does not
            export.
    """
    try:
        import scp_sdk._scp_core as native  # type: ignore[import-not-found]
    except ImportError as exc:
        reject_load_failure(exc)
        raise ValidationError(
            f"The {EXTENSION_MODULE} extension module is not installed. "
            "Install scp-python with: pip install scp-python",
            code=EXTENSION_ABSENT_CODE,
        ) from exc
    return _NativeExports(native)
