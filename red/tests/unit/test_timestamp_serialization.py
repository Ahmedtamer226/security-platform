"""Outgoing timestamps: UTC, whole seconds, ``Z`` suffix (Shared Technical Standards s.2).

Senders truncate fractions (never round). Receiving is unchanged: input may
carry up to 6 fraction digits and must end in ``Z`` (or be an aware UTC datetime).
"""

from __future__ import annotations

import copy
import json
import re
from datetime import UTC, datetime, timedelta, timezone, tzinfo

import pytest
from pydantic import TypeAdapter, ValidationError

from red_team.models import AttackSurfaceMap, PocCandidate, PocReplay
from red_team.models.common import UTC_TIMESTAMP_PATTERN, UtcTimestamp, _serialize_utc

TA = TypeAdapter(UtcTimestamp)


class _Plus2(tzinfo):
    """A non-``timezone`` tzinfo (like a named zone), without needing tzdata on Windows."""

    def utcoffset(self, dt: datetime | None) -> timedelta:
        return timedelta(hours=2)

    def dst(self, dt: datetime | None) -> timedelta:
        return timedelta(0)

    def tzname(self, dt: datetime | None) -> str:
        return "TEST+2"


WHOLE_SECONDS_Z = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")


def dump(value: object) -> str:
    return json.loads(TA.dump_json(TA.validate_python(value)))


# ---- the serializer itself ------------------------------------------------------------


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (datetime(2026, 12, 15, 10, 30, 0, tzinfo=UTC), "2026-12-15T10:30:00Z"),
        (datetime(2026, 12, 15, 10, 30, 0, 1, tzinfo=UTC), "2026-12-15T10:30:00Z"),
        (datetime(2026, 12, 15, 10, 30, 0, 500_000, tzinfo=UTC), "2026-12-15T10:30:00Z"),
        (datetime(2026, 12, 15, 10, 30, 0, 999_999, tzinfo=UTC), "2026-12-15T10:30:00Z"),
        # truncation never carries into the next minute / day / year
        (datetime(2026, 12, 31, 23, 59, 59, 999_999, tzinfo=UTC), "2026-12-31T23:59:59Z"),
    ],
)
def test_serializer_truncates_to_whole_seconds(value: datetime, expected: str) -> None:
    assert _serialize_utc(value) == expected


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (
            datetime(2026, 12, 15, 12, 30, 0, tzinfo=timezone(timedelta(hours=2))),
            "2026-12-15T10:30:00Z",
        ),
        (
            datetime(
                2026, 12, 15, 5, 0, 0, 250_000, tzinfo=timezone(timedelta(hours=-5, minutes=-30))
            ),
            "2026-12-15T10:30:00Z",
        ),
        (
            datetime(2026, 12, 15, 0, 30, 0, tzinfo=timezone(timedelta(hours=14))),
            "2026-12-14T10:30:00Z",
        ),
        (
            datetime(2026, 12, 15, 12, 30, 0, tzinfo=_Plus2()),
            "2026-12-15T10:30:00Z",
        ),
    ],
)
def test_serializer_converts_to_utc(value: datetime, expected: str) -> None:
    assert _serialize_utc(value) == expected


def test_serializer_output_always_has_z_and_no_offset() -> None:
    out = _serialize_utc(datetime(2026, 12, 15, 10, 30, 0, 123_456, tzinfo=UTC))
    assert out.endswith("Z")
    assert "+" not in out and ".0" not in out
    assert WHOLE_SECONDS_Z.fullmatch(out)
    assert re.fullmatch(UTC_TIMESTAMP_PATTERN, out)  # still valid for the shared schema


# ---- through the UtcTimestamp type: receiving unchanged, sending truncated ----------------


@pytest.mark.parametrize(
    ("incoming", "outgoing"),
    [
        ("2026-12-15T10:30:00Z", "2026-12-15T10:30:00Z"),
        ("2026-12-15T10:30:00.5Z", "2026-12-15T10:30:00Z"),
        ("2026-12-15T10:30:00.123Z", "2026-12-15T10:30:00Z"),
        ("2026-12-15T10:30:00.999999Z", "2026-12-15T10:30:00Z"),
    ],
)
def test_accepted_inputs_serialize_as_whole_seconds(incoming: str, outgoing: str) -> None:
    assert dump(incoming) == outgoing
    assert json.loads(TA.dump_json(TA.validate_json(json.dumps(incoming)))) == outgoing


def test_fraction_is_kept_in_memory_and_dropped_only_on_output() -> None:
    parsed = TA.validate_python("2026-12-15T10:30:00.123456Z")
    assert parsed.microsecond == 123_456  # receiving behaviour unchanged
    assert dump(parsed) == "2026-12-15T10:30:00Z"


def test_aware_utc_datetime_input_still_accepted() -> None:
    assert dump(datetime(2026, 12, 15, 10, 30, 0, 42, tzinfo=UTC)) == "2026-12-15T10:30:00Z"


@pytest.mark.parametrize(
    "bad",
    [
        "2026-12-15T10:30:00",  # no zone
        "2026-12-15T10:30:00+00:00",  # offset instead of Z
        "2026-12-15T12:30:00+02:00",
        "2026-12-15T10:30:00.1234567Z",  # 7 fraction digits
        "2026-12-15 10:30:00Z",
        datetime(2026, 12, 15, 10, 30),  # naive
        datetime(2026, 12, 15, 12, 30, tzinfo=timezone(timedelta(hours=2))),  # aware, not UTC
        1797066212,
    ],
)
def test_rejected_inputs_unchanged(bad: object) -> None:
    with pytest.raises(ValidationError):
        TA.validate_python(bad)


def test_python_mode_dump_still_returns_datetime() -> None:
    """Serializer is when_used='json': in-process model_dump() keeps the datetime."""
    value = TA.validate_python("2026-12-15T10:30:00.5Z")
    assert TA.dump_python(value) == value
    assert TA.dump_python(value, mode="json") == "2026-12-15T10:30:00Z"


# ---- every call site: ASM.generated_at and PoC replay.verified_at ---------------------------


def test_asm_generated_at_is_truncated_on_output(fixture_doc) -> None:
    doc = copy.deepcopy(fixture_doc("asm_sample"))
    doc["generated_at"] = "2026-12-14T09:00:00.987654Z"
    out = json.loads(AttackSurfaceMap.model_validate(doc).model_dump_json())
    assert out["generated_at"] == "2026-12-14T09:00:00Z"


def test_poc_verified_at_is_truncated_on_output(fixture_doc) -> None:
    doc = copy.deepcopy(fixture_doc("poc_reflected_xss"))
    doc["replay"]["verified_at"] = "2026-12-14T09:05:00.5Z"
    poc = PocReplay.model_validate_json(json.dumps(doc))
    assert json.loads(poc.model_dump_json())["replay"]["verified_at"] == "2026-12-14T09:05:00Z"
    assert poc.model_dump(mode="json")["replay"]["verified_at"] == "2026-12-14T09:05:00Z"


def test_poc_verified_at_set_from_code_is_truncated(fixture_doc) -> None:
    poc = PocReplay.model_validate(fixture_doc("poc_reflected_xss"))
    poc.replay.verified_at = datetime(2026, 12, 14, 9, 5, 0, 777_000, tzinfo=UTC)
    assert json.loads(poc.model_dump_json())["replay"]["verified_at"] == "2026-12-14T09:05:00Z"


def test_null_verified_at_stays_null(fixture_doc) -> None:
    poc = PocCandidate.model_validate(fixture_doc("poc_unverified_candidate"))  # A1: internal
    assert json.loads(poc.model_dump_json())["replay"]["verified_at"] is None
