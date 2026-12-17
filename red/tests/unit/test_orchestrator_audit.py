"""Red Operator audit log (M01-06): who/what/when/exercise_run_id/result as JSON lines, and
never a token or secret. Offline."""

from __future__ import annotations

import json

from red_team.orchestrator.audit import REDACTED, AuditLog, scrub

RUN_ID = "11111111-1111-4111-8111-111111111111"


def log_at(tmp_path, **kw) -> AuditLog:
    return AuditLog(tmp_path / "audit" / "red.jsonl", echo=False, **kw)


def read(tmp_path) -> list[dict]:
    path = tmp_path / "audit" / "red.jsonl"
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def test_record_writes_the_audited_core_fields(tmp_path) -> None:
    line = log_at(tmp_path).record(
        "exercise.read", result="ok", exercise_run_id=RUN_ID, target="juice-shop.lab"
    )
    assert line["service"] == "red" and line["event"] == "operator_action"
    assert line["actor"] == "red-operator" and line["action"] == "exercise.read"
    assert line["exercise_run_id"] == RUN_ID and line["target"] == "juice-shop.lab"
    assert line["result"] == "ok" and line["ts"].endswith("Z")
    assert read(tmp_path) == [line]


def test_the_actor_is_configurable(tmp_path) -> None:
    line = log_at(tmp_path, actor="ahmed").record(
        "recon.start", result="ok", exercise_run_id=RUN_ID
    )
    assert line["actor"] == "ahmed"


def test_extra_safe_fields_are_kept(tmp_path) -> None:
    line = log_at(tmp_path).record(
        "engine.run", result="ok", exercise_run_id=RUN_ID, findings=2, weaknesses=5
    )
    assert line["findings"] == 2 and line["weaknesses"] == 5


def test_a_caller_cannot_override_a_core_field(tmp_path) -> None:
    line = log_at(tmp_path).record(
        "x", result="ok", exercise_run_id=RUN_ID, actor="attacker", service="evil"
    )
    assert line["actor"] == "red-operator" and line["service"] == "red"


def test_a_sensitive_field_name_is_dropped(tmp_path) -> None:
    line = log_at(tmp_path).record(
        "finding.post",
        result="accepted",
        exercise_run_id=RUN_ID,
        token="deadbeef" * 8,
        authorization="Bearer x.y.z",
        note="posted one finding",
    )
    assert line["token"] == REDACTED and line["authorization"] == REDACTED
    assert line["note"] == "posted one finding"


def test_a_secret_value_in_a_free_string_is_scrubbed(tmp_path) -> None:
    line = log_at(tmp_path).record(
        "engine.run",
        result="ok",
        exercise_run_id=RUN_ID,
        note="sent Authorization: Bearer aaa.bbb.ccc to the target",
    )
    assert "Bearer" not in line["note"] and "aaa.bbb.ccc" not in line["note"]
    assert REDACTED in line["note"]


def test_nested_structures_are_scrubbed(tmp_path) -> None:
    line = log_at(tmp_path).record(
        "engine.run",
        result="ok",
        exercise_run_id=RUN_ID,
        detail={"headers": {"authorization": "Bearer a.b.c"}, "notes": ["token=" + "f" * 40]},
    )
    assert line["detail"]["headers"]["authorization"] == REDACTED
    assert REDACTED in line["detail"]["notes"][0]


def test_records_append(tmp_path) -> None:
    audit = log_at(tmp_path)
    audit.record("recon.start", result="ok", exercise_run_id=RUN_ID)
    audit.record("exercise.end", result="ok", exercise_run_id=RUN_ID)
    lines = read(tmp_path)
    assert [line["action"] for line in lines] == ["recon.start", "exercise.end"]


def test_a_write_failure_does_not_raise(tmp_path) -> None:
    blocker = tmp_path / "blocker"
    blocker.write_text("not a dir")
    audit = AuditLog(blocker / "red.jsonl", echo=False)
    line = audit.record("x", result="ok", exercise_run_id=RUN_ID)  # must not raise
    assert line["action"] == "x"


def test_echo_also_emits_to_the_logger(tmp_path, caplog) -> None:
    import logging

    audit = AuditLog(tmp_path / "audit" / "red.jsonl", echo=True)
    with caplog.at_level(logging.INFO):
        audit.record("recon.start", result="ok", exercise_run_id=RUN_ID)
    assert "operator_action" in caplog.text and "recon.start" in caplog.text


def test_scrub_handles_the_credential_shapes() -> None:
    assert scrub("plain text with nothing secret") == "plain text with nothing secret"
    assert "Bearer" not in scrub("Bearer abc123def456")
    assert scrub("hash " + "a" * 40) == "hash " + REDACTED
    assert "sk-secret" not in scrub("api_key=sk-secret-value")
