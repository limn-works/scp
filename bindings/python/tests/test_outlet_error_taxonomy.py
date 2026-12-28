"""SCP-OUT-031: the spec 05 §5.4.4 outlet error hierarchy in the Python SDK.

The tests load ``tests/conformance/vectors/outlet_error_fixtures.json``, the
corpus the Rust gate ``crates/scp-testing/tests/integration/outlet_error_conformance.rs``
reads, and assert:

- the eight ``Outlet``-prefixed class subclasses import and sit directly under
  :class:`~scp_sdk.errors.OutletError`;
- a bridge error with a code in ``SCP-OUTLET-6100..6179`` becomes the subclass
  whose code range holds it only when its whole text is ``[<code>] <class>:
  <slug>``, and the generic ``OutletError`` otherwise; every
  ``bridge_messages`` entry goes through the production mapper;
- every ``fixtures`` and ``supplementary`` descriptor round-trips field for
  field, source chains included, and every ``malformed`` and
  ``malformed_descriptor`` descriptor is refused with ``SCP-VALID-7005``;
- the developer-facing message has its email and DID redacted, saga
  terminals included, and no public API returns the unredacted text;
- ``Credit(0)`` raises ``InvalidGrant``, an Input-class ``OutletError``;
- ``CatalogKey`` accepts exactly what Rust ``CatalogKey::try_new`` accepts.
"""

from __future__ import annotations

import copy
import json
import time
from pathlib import Path
from typing import Any

import pytest

from scp_sdk.errors import (
    _ALLOCATED_OUTLET_CODES,
    REDACTED,
    CatalogKey,
    ContextError,
    ContextHop,
    InvalidGrant,
    MalformedCatalogKey,
    OutletAuthorizationError,
    OutletDescriptorError,
    OutletEconomicError,
    OutletError,
    OutletErrorClass,
    OutletExecutionError,
    OutletExecutionPanicDetail,
    OutletExecutionTimeoutDetail,
    OutletGovernanceError,
    OutletInputError,
    OutletOutputError,
    OutletProtocolError,
    OutletTransportError,
    RetryDelay,
    RetryNever,
    RetryWithBackoff,
    SagaAbortedError,
    SagaBusyError,
    SagaNeedsRepairError,
    StreamAlreadyClosed,
    StreamGap,
    _coded_bridge_error,
    _native_error_to_sdk,
    redact_pii,
)
from scp_sdk.outlets import Credit, _terminal_chunk_error, _translate_bridge_error

_REPO_ROOT = Path(__file__).resolve().parents[3]
_FIXTURES_PATH = _REPO_ROOT / "tests/conformance/vectors/outlet_error_fixtures.json"
_FIXTURE_FILE: dict[str, Any] = json.loads(_FIXTURES_PATH.read_text())

#: The fixture keys that mark an entry and are not part of a descriptor.
_MARKER_KEYS = ("name", "malformed", "supplementary", "rule")

#: Each §5.4.4 class, its SDK subclass, and the first code of its range.
_CLASSES: tuple[tuple[OutletErrorClass, type[OutletError], int], ...] = (
    (OutletErrorClass.PROTOCOL, OutletProtocolError, 6100),
    (OutletErrorClass.AUTHORIZATION, OutletAuthorizationError, 6110),
    (OutletErrorClass.INPUT, OutletInputError, 6120),
    (OutletErrorClass.EXECUTION, OutletExecutionError, 6130),
    (OutletErrorClass.OUTPUT, OutletOutputError, 6140),
    (OutletErrorClass.ECONOMIC, OutletEconomicError, 6150),
    (OutletErrorClass.TRANSPORT, OutletTransportError, 6160),
    (OutletErrorClass.GOVERNANCE, OutletGovernanceError, 6170),
)


def _descriptor(entry: dict[str, Any]) -> dict[str, Any]:
    """The descriptor part of a fixture entry: the entry without its markers."""
    return {key: value for key, value in entry.items() if key not in _MARKER_KEYS}


def _entries(section: str) -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = _FIXTURE_FILE[section]
    return entries


def _entry(section: str, name: str) -> dict[str, Any]:
    """The fixture entry of ``section`` named ``name``."""
    return next(e for e in _entries(section) if e["name"] == name)


def _hex_id(byte: int) -> str:
    """A well-formed hop ``context_id``: 64 lowercase hex characters."""
    return f"{byte:02x}" * 32


class _NativeContextError(Exception):
    """Stands in for the PyO3 ``ContextError`` the bridge raises for an outlet code."""


_NativeContextError.__name__ = "ContextError"


def _bridge_exception(code: str, wire_class: str, slug: str) -> _NativeContextError:
    """The exception the PyO3 bridge raises for a ``ContextError::Outlet``.

    ``ScpPyError::ContextError`` displays as ``[<code>] context error:
    <message>``, and the ``ContextError::Outlet`` message is ``[<code>]
    <class>: <slug>``.
    """
    return _native_outlet_exception(code, f"[{code}] {wire_class}: {slug}")


def _native_outlet_exception(code: str, bridge_text: str) -> _NativeContextError:
    """The exception the PyO3 bridge raises for an outlet error whose bridge
    text is ``bridge_text``: the fixture's ``bridge_envelopes.pyo3`` text,
    which the PyO3 bridge's Rust test asserts byte for byte."""
    envelope: str = _FIXTURE_FILE["bridge_envelopes"]["pyo3"]
    return _NativeContextError(envelope.replace("{code}", code).replace("{message}", bridge_text))


def _native_saga_terminal(name: str, formatted: str, code: str, datum: object) -> Exception:
    """The saga terminal the PyO3 bridge raises: an exception class named
    ``name`` with ``(formatted, code, datum)`` as its args."""
    native_type: type[Exception] = type(name, (Exception,), {})
    return native_type(formatted, code, datum)


# ---------------------------------------------------------------------------
# Hierarchy
# ---------------------------------------------------------------------------


class TestHierarchy:
    def test_eight_outlet_prefixed_classes_import_from_errors(self) -> None:
        from scp_sdk.errors import (  # noqa: F401 - the import itself is the assertion
            OutletAuthorizationError,
            OutletEconomicError,
            OutletExecutionError,
            OutletGovernanceError,
            OutletInputError,
            OutletOutputError,
            OutletProtocolError,
            OutletTransportError,
        )

    @pytest.mark.parametrize(("error_class", "error_type", "first_code"), _CLASSES)
    def test_each_class_subclass_sits_directly_under_outlet_error(
        self, error_class: OutletErrorClass, error_type: type[OutletError], first_code: int
    ) -> None:
        assert error_type.__bases__ == (OutletError,)
        err = error_type("refused")
        assert err.class_ is error_class
        assert err.code == f"SCP-OUTLET-{first_code}"

    @pytest.mark.parametrize(("error_class", "error_type", "first_code"), _CLASSES)
    def test_a_class_subclass_refuses_a_code_outside_its_range(
        self, error_class: OutletErrorClass, error_type: type[OutletError], first_code: int
    ) -> None:
        # The next class's first code is one past this class's range; the
        # Governance range ends at 6179, so 6180 is past it.
        with pytest.raises(OutletDescriptorError):
            error_type("refused", f"SCP-OUTLET-{first_code + 10}")
        with pytest.raises(OutletDescriptorError):
            error_type("refused", f"SCP-OUTLET-{first_code - 1}")

    def test_generic_outlet_error_carries_no_class_fields(self) -> None:
        err = OutletError("outlet absent", "SCP-OUTLET-6002")
        assert err.class_ is None
        assert err.slug is None
        assert err.retry is None
        assert err.detail is None
        assert err.source_chain == ()

    def test_generic_outlet_error_refuses_class_fields(self) -> None:
        with pytest.raises(OutletDescriptorError):
            OutletError("outlet absent", "SCP-OUTLET-6002", slug="protocol.violation")

    def test_stream_already_closed_is_a_protocol_error_with_its_registered_pair(self) -> None:
        closed = StreamAlreadyClosed("stream closed")
        assert isinstance(closed, OutletProtocolError)
        assert closed.code == "SCP-OUTLET-6101"
        assert closed.slug == "protocol.stream-already-closed"

    def test_stream_gap_is_an_execution_error_with_its_registered_slug(self) -> None:
        gap = StreamGap("sequence gap")
        assert isinstance(gap, OutletExecutionError)
        assert gap.code == "SCP-OUTLET-6131"
        assert gap.slug == "execution.stream-gap"


# ---------------------------------------------------------------------------
# Bridge error to class
# ---------------------------------------------------------------------------


class TestBridgeErrorToClass:
    @pytest.mark.parametrize("entry", _entries("fixtures"), ids=lambda entry: entry["name"])
    def test_bridge_error_builds_the_class_subclass_with_code_and_slug(
        self, entry: dict[str, Any]
    ) -> None:
        exc = _bridge_exception(entry["code"], entry["class"], entry["slug"])
        err = _native_error_to_sdk(exc)
        error_class = OutletErrorClass(entry["class"])
        expected_type = next(t for c, t, _ in _CLASSES if c is error_class)
        assert type(err) is expected_type
        assert isinstance(err, OutletError)
        assert err.code == entry["code"]
        assert err.slug == entry["slug"]
        assert err.class_ is error_class
        # The bridge message carries no retry policy, detail or opacity fields.
        assert err.retry is None
        assert err.detail is None
        assert err.pad_nonce is None
        assert err.registration_event_id is None

    @pytest.mark.parametrize(("error_class", "error_type", "first_code"), _CLASSES)
    def test_an_unallocated_code_in_a_class_range_builds_the_generic_error(
        self, error_class: OutletErrorClass, error_type: type[OutletError], first_code: int
    ) -> None:
        # No class range allocates its last code, so the class subclass is not
        # built even though the class owns the range.
        code = f"SCP-OUTLET-{first_code + 9}"
        err = _native_error_to_sdk(_bridge_exception(code, error_class.value, "x.y"))
        assert type(err) is OutletError
        assert err.code == code
        assert err.class_ is None
        assert err.slug is None

    def test_bare_outlet_surface_without_bridge_prefix_maps_too(self) -> None:
        exc = _NativeContextError("[SCP-OUTLET-6120] input: input.schema-violation")
        err = _native_error_to_sdk(exc)
        assert type(err) is OutletInputError
        assert err.slug == "input.schema-violation"

    @pytest.mark.parametrize(
        "translate",
        [_native_error_to_sdk, _coded_bridge_error, _translate_bridge_error],
        ids=["native-error-to-sdk", "coded-bridge-error", "outlets-translator"],
    )
    @pytest.mark.parametrize("entry", _entries("bridge_messages"), ids=lambda entry: entry["name"])
    def test_bridge_message_builds_the_error_the_fixture_names(
        self, entry: dict[str, Any], translate: Any
    ) -> None:
        err = translate(_native_outlet_exception(entry["code"], entry["message"]))
        assert isinstance(err, OutletError)
        assert err.code == entry["code"]
        if entry["class"] is None:
            assert type(err) is OutletError
        else:
            error_class = OutletErrorClass(entry["class"])
            assert type(err) is next(t for c, t, _ in _CLASSES if c is error_class)
        assert err.class_ == (None if entry["class"] is None else OutletErrorClass(entry["class"]))
        assert err.slug == entry["slug"]
        # The bridge text carries none of these, so each is absent.
        assert err.retry is None
        assert err.detail is None
        assert err.source_chain == ()
        assert err.pad_nonce is None
        assert err.registration_event_id is None

    def test_bridge_message_corpus_holds_both_outcomes(self) -> None:
        # A corpus of only exact matches, or only fallbacks, would leave one
        # branch of the parametrized test above unexercised.
        classes = [entry["class"] for entry in _entries("bridge_messages")]
        assert None in classes
        assert any(c is not None for c in classes)

    def test_allocated_codes_are_the_fixture_codes(self) -> None:
        # The fixtures cover all 15 allocated codes, which the Rust gate pins
        # to the registry, so equality here pins the SDK copy too.
        assert {entry["code"] for entry in _entries("fixtures")} == _ALLOCATED_OUTLET_CODES

    @pytest.mark.parametrize("code", ["SCP-OUTLET-6002", "SCP-OUTLET-6036", "SCP-OUTLET-6180"])
    def test_code_outside_the_taxonomy_keeps_the_generic_outlet_error(self, code: str) -> None:
        err = _native_error_to_sdk(_NativeContextError(f"[{code}] context error: refused"))
        assert type(err) is OutletError
        assert err.code == code
        assert err.class_ is None

    def test_other_families_keep_their_mapping(self) -> None:
        err = _native_error_to_sdk(_NativeContextError("[SCP-CTX-2001] context error: x"))
        assert type(err) is ContextError
        assert err.code == "SCP-CTX-2001"

    def test_outlets_translator_builds_the_class_subclass(self) -> None:
        exc = _bridge_exception("SCP-OUTLET-6160", "transport", "transport.relay-unavailable")
        err = _translate_bridge_error(exc)
        assert type(err) is OutletTransportError
        assert isinstance(err, OutletTransportError)
        assert err.slug == "transport.relay-unavailable"

    def test_terminal_chunk_with_an_operator_message_builds_the_generic_error(self) -> None:
        err = _terminal_chunk_error({"code": "SCP-OUTLET-6130", "message": "handler panic"})
        assert type(err) is OutletError
        assert err.code == "SCP-OUTLET-6130"
        assert err.class_ is None
        assert err.slug is None

    def test_terminal_chunk_with_the_exact_bridge_text_builds_the_class(self) -> None:
        err = _terminal_chunk_error(
            {
                "code": "SCP-OUTLET-6130",
                "message": "[SCP-OUTLET-6130] execution: execution.handler-panic",
            }
        )
        assert type(err) is OutletExecutionError
        assert err.slug == "execution.handler-panic"
        assert err.retry is None


# ---------------------------------------------------------------------------
# Descriptor round-trip
# ---------------------------------------------------------------------------


class TestDescriptorRoundTrip:
    @pytest.mark.parametrize(
        "entry",
        _entries("fixtures") + _entries("supplementary"),
        ids=lambda entry: entry["name"],
    )
    def test_descriptor_round_trips_field_for_field(self, entry: dict[str, Any]) -> None:
        descriptor = _descriptor(entry)
        err = OutletError.from_descriptor(copy.deepcopy(descriptor))
        error_class = OutletErrorClass(entry["class"])
        assert type(err) is next(t for c, t, _ in _CLASSES if c is error_class)
        assert err.code == entry["code"]
        assert err.slug == entry["slug"]
        assert err.class_ is error_class
        assert err._to_descriptor() == descriptor

    def test_fixture_corpus_counts(self) -> None:
        # The Rust gate pins these counts; a silent truncation of the corpus
        # would make the parametrized tests above and below vacuous.
        assert len(_entries("fixtures")) >= 30
        assert len(_entries("malformed")) == 8
        assert len(_entries("supplementary")) == 7
        assert len(_entries("malformed_descriptor")) == 8
        assert len(_entries("bridge_messages")) == 8

    def test_execution_panic_hash_survives_as_32_bytes(self) -> None:
        entry = _entry("supplementary", "supp--execution-panic-hash-bytes")
        err = OutletError.from_descriptor(_descriptor(entry))
        assert isinstance(err.detail, OutletExecutionPanicDetail)
        assert err.detail.panic_location_hash == bytes(range(32))

    def test_elapsed_ms_above_two_to_the_53_survives_exactly(self) -> None:
        entry = _entry("supplementary", "supp--execution-timeout-large-u64")
        err = OutletError.from_descriptor(_descriptor(entry))
        assert isinstance(err.detail, OutletExecutionTimeoutDetail)
        assert err.detail.elapsed_ms == 9_007_199_254_740_993

    @pytest.mark.parametrize(
        ("name", "hops"),
        [
            ("supp--chain-one-hop", 1),
            ("supp--chain-three-hops", 3),
            ("supp--chain-sixteen-hops", 16),
        ],
    )
    def test_source_chain_round_trips_hop_for_hop(self, name: str, hops: int) -> None:
        entry = _entry("supplementary", name)
        chain = entry["source_chain"]
        assert len(chain) == hops
        err = OutletError.from_descriptor(_descriptor(entry))
        assert err.source_chain == tuple(
            ContextHop(
                context_id=hop["context_id"],
                hop_index=hop["hop_index"],
                wrapped_code=hop["wrapped_code"],
            )
            for hop in chain
        )
        assert err._to_descriptor()["source_chain"] == chain

    def test_message_of_exactly_1024_bytes_is_accepted(self) -> None:
        entry = _entry("supplementary", "supp--message-at-1024-bytes")
        assert len(entry["message"].encode("utf-8")) == 1024
        assert OutletError.from_descriptor(_descriptor(entry)).message == entry["message"]

    def test_backoff_whose_min_equals_its_max_is_accepted(self) -> None:
        entry = _entry("supplementary", "supp--backoff-min-equals-max")
        err = OutletError.from_descriptor(_descriptor(entry))
        assert err.retry == RetryWithBackoff(
            min=RetryDelay(secs=1, nanos=0), max=RetryDelay(secs=1, nanos=0)
        )

    def test_subclass_factory_refuses_a_descriptor_of_another_class(self) -> None:
        protocol = next(e for e in _entries("fixtures") if e["class"] == "protocol")
        with pytest.raises(OutletDescriptorError):
            OutletInputError.from_descriptor(_descriptor(protocol))
        assert type(OutletProtocolError.from_descriptor(_descriptor(protocol))) is (
            OutletProtocolError
        )

    def test_bridge_surfaced_error_cannot_be_written_as_a_descriptor(self) -> None:
        err = _native_error_to_sdk(
            _bridge_exception("SCP-OUTLET-6110", "authorization", "authorization.denied")
        )
        with pytest.raises(OutletDescriptorError) as refused:
            err._to_descriptor()
        assert refused.value.code == "SCP-VALID-7005"

    def test_descriptor_export_is_not_public(self) -> None:
        # The export writes the unredacted message, so no public name reaches it.
        assert not hasattr(OutletError, "to_descriptor")
        assert [
            name for name in dir(OutletError) if "descriptor" in name and not name.startswith("_")
        ] == ["from_descriptor"]


class TestDescriptorRefusal:
    @pytest.mark.parametrize("entry", _entries("malformed"), ids=lambda entry: entry["name"])
    def test_malformed_detail_shape_is_refused(self, entry: dict[str, Any]) -> None:
        with pytest.raises(OutletDescriptorError) as refused:
            OutletError.from_descriptor(_descriptor(entry))
        assert refused.value.code == "SCP-VALID-7005"

    @pytest.mark.parametrize(
        "entry", _entries("malformed_descriptor"), ids=lambda entry: entry["name"]
    )
    def test_malformed_descriptor_breaking_a_cap_is_refused_with_7005(
        self, entry: dict[str, Any]
    ) -> None:
        with pytest.raises(OutletDescriptorError) as refused:
            OutletError.from_descriptor(_descriptor(entry))
        assert refused.value.code == "SCP-VALID-7005"

    def test_each_malformed_descriptor_differs_from_a_valid_one_only_in_its_cap(self) -> None:
        # Repairing the broken field makes each entry valid, so every refusal
        # above comes from the cap the entry names and from nothing else.
        repairs: dict[str, Any] = {
            "chain": lambda d: d.__setitem__(
                "source_chain",
                [{"context_id": _hex_id(0xC1), "hop_index": 0, "wrapped_code": "SCP-OUTLET-6130"}],
            ),
            "message": lambda d: d.__setitem__("message", "m" * 1024),
            "detail": lambda d: d.__setitem__(
                "detail", {"shape": "governance", "action": "a" * 1024}
            ),
            "retry": lambda d: d.__setitem__(
                "retry",
                {
                    "policy": "with-backoff",
                    "min": {"secs": 1, "nanos": 0},
                    "max": {"secs": 30, "nanos": 0},
                },
            ),
        }
        for entry in _entries("malformed_descriptor"):
            descriptor = _descriptor(entry)
            repairs[entry["rule"]](descriptor)
            assert isinstance(OutletError.from_descriptor(descriptor), OutletError), entry["name"]

    @pytest.mark.parametrize(("error_class", "error_type", "first_code"), _CLASSES)
    def test_class_that_does_not_own_the_code_range_is_refused(
        self, error_class: OutletErrorClass, error_type: type[OutletError], first_code: int
    ) -> None:
        entry = next(e for e in _entries("fixtures") if e["class"] == error_class.value)
        descriptor = _descriptor(entry)
        other = next(c for c, _, _ in _CLASSES if c is not error_class)
        descriptor["class"] = other.value
        with pytest.raises(OutletDescriptorError):
            OutletError.from_descriptor(descriptor)

    @pytest.mark.parametrize(
        "corrupt",
        [
            lambda d: d.__setitem__(
                "source_chain",
                [{"context_id": _hex_id(0xAA), "hop_index": "0", "wrapped_code": d["code"]}],
            ),
            lambda d: d.__setitem__(
                "source_chain", [{"context_id": 1, "hop_index": 0, "wrapped_code": d["code"]}]
            ),
            lambda d: d.__setitem__(
                "retry",
                {"policy": "after", "delay": {"secs": "1", "nanos": 0}},
            ),
            lambda d: d.__setitem__("detail", {"shape": "governance", "action": 7}),
        ],
        ids=["hop-index-str", "context-id-int", "delay-secs-str", "detail-field-int"],
    )
    def test_wrong_typed_field_is_refused(self, corrupt: Any) -> None:
        entry = next(e for e in _entries("fixtures") if e["class"] == "governance")
        descriptor = _descriptor(entry)
        corrupt(descriptor)
        with pytest.raises(OutletDescriptorError) as refused:
            OutletError.from_descriptor(descriptor)
        assert refused.value.code == "SCP-VALID-7005"

    def test_reserved_tail_code_is_refused(self) -> None:
        descriptor = _descriptor(_entries("fixtures")[0])
        descriptor["code"] = "SCP-OUTLET-6180"
        with pytest.raises(OutletDescriptorError):
            OutletError.from_descriptor(descriptor)

    @pytest.mark.parametrize(
        "required",
        ["code", "slug", "class", "message", "retry", "pad_nonce", "registration_event_id"],
    )
    def test_missing_required_key_is_refused(self, required: str) -> None:
        descriptor = _descriptor(_entries("fixtures")[0])
        del descriptor[required]
        with pytest.raises(OutletDescriptorError) as refused:
            OutletError.from_descriptor(descriptor)
        assert refused.value.code == "SCP-VALID-7005"

    def test_unknown_key_is_refused(self) -> None:
        descriptor = _descriptor(_entries("fixtures")[0])
        descriptor["tag7"] = 1
        with pytest.raises(OutletDescriptorError):
            OutletError.from_descriptor(descriptor)

    @pytest.mark.parametrize(
        ("field", "value"),
        [
            ("pad_nonce", "00"),
            ("pad_nonce", "0F" * 16),
            ("registration_event_id", "zz" * 32),
            ("retry", {"policy": "sometimes"}),
            ("retry", {"policy": "after", "delay": {"secs": 1, "nanos": 1_000_000_000}}),
            ("slug", "Protocol.Violation"),
            ("slug", "protocol.violation\n"),
            ("detail", {"shape": "protocol", "rule": "x", "extra": 1}),
            ("detail", {"shape": "no-such-shape"}),
            ("class", "network"),
            ("message", 7),
        ],
    )
    def test_field_of_wrong_type_or_form_is_refused(self, field: str, value: object) -> None:
        descriptor = _descriptor(_entries("fixtures")[0])
        descriptor[field] = value
        with pytest.raises(OutletDescriptorError):
            OutletError.from_descriptor(descriptor)

    def test_execution_detail_with_a_short_panic_hash_is_refused(self) -> None:
        entry = _entry("supplementary", "supp--execution-panic-hash-bytes")
        descriptor = _descriptor(entry)
        descriptor["detail"] = {"shape": "execution-panic", "panic_location_hash": [0] * 31}
        with pytest.raises(OutletDescriptorError):
            OutletError.from_descriptor(descriptor)

    def test_non_mapping_descriptor_is_refused(self) -> None:
        with pytest.raises(OutletDescriptorError):
            OutletError.from_descriptor([])  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# PII redaction
# ---------------------------------------------------------------------------


class TestRedaction:
    @pytest.mark.parametrize("case", _entries("redaction"), ids=lambda case: repr(case["text"]))
    def test_redact_pii_gives_the_fixture_result(self, case: dict[str, str]) -> None:
        assert redact_pii(case["text"]) == case["redacted"]

    def test_redact_pii_is_linear_on_a_million_percent_signs(self) -> None:
        # A backtracking email pattern tries every start in the run, which is
        # quadratic: at this length the call would run for hours, past the bound.
        percents = "%" * 1_000_000
        started = time.monotonic()
        assert redact_pii(percents) == percents
        assert redact_pii(percents + "@") == percents + "@"
        elapsed = time.monotonic() - started
        assert elapsed < 5.0, f"redacting a million percent signs took {elapsed:.2f}s"

    def test_redact_pii_replaces_emails_and_dids(self) -> None:
        text = "mail bob.smith+x@mail.example.org as did:dht:abc123 or did:web:a.b%3A8080:p"
        assert redact_pii(text) == f"mail {REDACTED} as {REDACTED} or {REDACTED}"

    def test_redact_pii_keeps_text_without_pii(self) -> None:
        assert redact_pii("authorization: authorization.denied") == (
            "authorization: authorization.denied"
        )

    def test_fixture_message_is_redacted_in_every_developer_facing_form(self) -> None:
        entry = next(
            e for e in _entries("fixtures") if "@" in e["message"] and "did:" in e["message"]
        )
        raw = entry["message"]
        assert "alice@example.com" in raw
        err = OutletError.from_descriptor(_descriptor(entry))
        assert isinstance(err, OutletAuthorizationError)
        for rendered in (err.message, str(err), repr(err), str(err.args[0])):
            assert "alice@example.com" not in rendered
            assert "did:key:" not in rendered
            assert rendered.count(REDACTED) == 2
        assert err.message == (f"Access denied for {REDACTED} acting as {REDACTED} on this outlet.")
        # The internal descriptor export reproduces its input, so it keeps the
        # plaintext.
        assert err._to_descriptor()["message"] == raw

    def test_generic_outlet_error_from_the_bridge_is_redacted(self) -> None:
        exc = _native_outlet_exception(
            "SCP-OUTLET-6110",
            "denied for carol@example.net as did:dht:z6MkCarol01 "
            "[SCP-OUTLET-6110] authorization: authorization.denied",
        )
        err = _native_error_to_sdk(exc)
        assert type(err) is OutletError
        assert err.slug is None
        for rendered in (err.message, str(err), repr(err), *map(str, err.args)):
            assert "carol@example.net" not in rendered
            assert "did:" not in rendered

    @pytest.mark.parametrize(
        ("name", "code", "datum", "sdk_type"),
        [
            ("SagaAbortedError", "SCP-SAGA-13013", None, SagaAbortedError),
            ("SagaNeedsRepairError", "SCP-SAGA-13065", "saga-1", SagaNeedsRepairError),
            ("SagaBusyError", "SCP-SAGA-13066", _hex_id(0xAB), SagaBusyError),
        ],
    )
    def test_saga_terminal_with_a_did_holds_no_did_on_any_public_surface(
        self, name: str, code: str, datum: object, sdk_type: type[OutletError]
    ) -> None:
        caller = "did:dht:z6MkSagaCaller01"
        exc = _native_saga_terminal(
            name,
            f"[{code}] saga aborted: outlet re-bound to caller_did '{caller}' "
            "by dave@example.org: UCAN audience mismatch",
            code,
            datum,
        )
        err = _native_error_to_sdk(exc)
        assert type(err) is sdk_type
        assert err.code == code
        surfaces = (err.message, str(err), repr(err), *map(str, err.args))
        for rendered in surfaces:
            assert caller not in rendered
            assert "did:" not in rendered
            assert "dave@example.org" not in rendered
        assert REDACTED in err.message


# ---------------------------------------------------------------------------
# InvalidGrant and Credit
# ---------------------------------------------------------------------------


class TestInvalidGrant:
    @pytest.mark.parametrize("raw", [0, -1, 2**32, True, "1"])
    def test_credit_out_of_range_raises_invalid_grant(self, raw: Any) -> None:
        with pytest.raises(InvalidGrant) as refused:
            Credit(raw)
        err = refused.value
        assert isinstance(err, OutletError)
        assert isinstance(err, OutletInputError)
        assert err.code == "SCP-OUTLET-6120"
        assert err.slug == "input.invalid-grant"
        assert err.class_ is OutletErrorClass.INPUT

    def test_credit_in_range_is_accepted(self) -> None:
        assert Credit(1).value == 1
        assert Credit(2**32 - 1).value == 2**32 - 1


# ---------------------------------------------------------------------------
# CatalogKey
# ---------------------------------------------------------------------------


_KEY_256_BYTES = ".".join(["a" * 64, "a" * 64, "a" * 64, "a" * 61])


class TestCatalogKey:
    @pytest.mark.parametrize(
        "raw",
        ["a", "a-1", "protocol.violation", "a.b.c", "a" * 64, "z9." + "b" * 64, _KEY_256_BYTES],
    )
    def test_catalog_key_accepts_what_rust_accepts(self, raw: str) -> None:
        assert len(_KEY_256_BYTES) == 256
        assert CatalogKey(raw).value == raw

    @pytest.mark.parametrize(
        "raw",
        [
            "",
            "A",
            "1a",
            "-a",
            "a.",
            ".a",
            "a..b",
            "a.1b",
            "a_b",
            "a\n",
            "a b",
            "a" * 65,
            _KEY_256_BYTES + "a",
            "é",
        ],
    )
    def test_catalog_key_refuses_what_rust_refuses(self, raw: str) -> None:
        with pytest.raises(MalformedCatalogKey) as refused:
            CatalogKey(raw)
        assert refused.value.code == "SCP-VALID-7005"

    def test_catalog_key_refuses_a_non_string(self) -> None:
        with pytest.raises(MalformedCatalogKey):
            CatalogKey(7)  # type: ignore[arg-type]

    @pytest.mark.parametrize("entry", _entries("fixtures"), ids=lambda entry: entry["name"])
    def test_every_fixture_slug_is_a_catalog_key(self, entry: dict[str, Any]) -> None:
        assert CatalogKey(entry["slug"]) == CatalogKey(entry["slug"])

    def test_retry_never_fixture_parses_to_retry_never(self) -> None:
        entry = _entries("fixtures")[0]
        assert entry["retry"] == {"policy": "never"}
        assert OutletError.from_descriptor(_descriptor(entry)).retry == RetryNever()
