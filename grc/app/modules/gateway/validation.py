"""Cross-field contract validation for API-03 findings and API-04 incidents.

Pydantic checks each field on its own; the rules here relate fields to each other.
Each failure raises APIError(422) with a JSON Pointer to the offending field, so Red and
Blue see exactly what to fix. No database access here: rules that need stored data
(asset tier, existing findings) are in the gateway services.
"""

from __future__ import annotations

import re

from app.core.exceptions import APIError, schema_error
from app.modules.risk_engine.cvss import base_score
from app.schemas.common import parse_utc
from app.schemas.finding import FindingIn, Poc
from app.schemas.incident import IncidentIn

# Placeholder syntax from the standard: {{s1.token}}
PLACEHOLDER_RE = re.compile(r"\{\{\s*(s(?:[1-9]|10))\.([A-Za-z0-9_]+)\s*\}\}")
SENSITIVE_HEADERS = {"authorization", "cookie", "x-api-key"}
MTT_TOLERANCE_SEC = 1


# --------------------------------------------------------------------------- findings


def validate_finding(finding: FindingIn) -> None:
    poc = finding.poc

    if poc.replay.status != "verified":
        raise APIError(
            422, "not_verified", "poc.replay.status must be 'verified'", "/poc/replay/status"
        )

    for name in ("finding_id", "asset_id", "exercise_run_id"):
        if getattr(poc, name) != getattr(finding, name):
            raise schema_error(f"poc.{name} must equal the top-level {name}", f"/poc/{name}")

    vuln = poc.vulnerability
    for name in ("cwe", "mitre_attack_id", "cvss_vector", "cvss_score"):
        if getattr(vuln, name) != getattr(finding, name):
            raise schema_error(
                f"poc.vulnerability.{name} must equal the top-level {name}",
                f"/poc/vulnerability/{name}",
            )

    expected_score = base_score(finding.cvss_vector)
    if expected_score != finding.cvss_score:
        raise schema_error(
            f"cvss_score {finding.cvss_score} does not match cvss_vector "
            f"(CVSS 3.1 base score is {expected_score})",
            "/cvss_score",
        )

    if finding.evidence != poc.evidence:
        raise schema_error("evidence must be identical to poc.evidence", "/evidence")

    # Time order (Finding v1.0 contract, ADR-004): the replay is verified first, the PoC is
    # recorded after it, and the finding is detected last.
    if poc.replay.verified_at is None:
        raise schema_error("a verified replay needs verified_at", "/poc/replay/verified_at")
    verified_at = parse_utc(poc.replay.verified_at)
    created_at = parse_utc(poc.created_at)
    if not verified_at <= created_at <= parse_utc(finding.detected_at):
        raise schema_error(
            "timestamps must satisfy poc.replay.verified_at <= poc.created_at <= detected_at",
            "/detected_at",
        )

    _validate_poc_steps(poc)
    _validate_chain(finding, [s.step_id for s in poc.steps])
    _validate_sarif(finding.sarif, finding.cwe)


def _validate_poc_steps(poc: Poc) -> None:
    seen: list[str] = []
    extracts: dict[str, set[str]] = {}
    for index, step in enumerate(poc.steps):
        base = f"/poc/steps/{index}"
        if step.step_id in seen:
            raise schema_error(f"duplicate step_id {step.step_id}", f"{base}/step_id")
        for dep_index, dep in enumerate(step.depends_on):
            if dep not in seen:
                raise schema_error(
                    f"depends_on '{dep}' must reference an earlier step",
                    f"{base}/depends_on/{dep_index}",
                )
        _check_sensitive_headers(step.headers, f"{base}/headers")
        _check_placeholders(
            f"{step.url} {step.headers} {step.body}", step.depends_on, extracts, base
        )
        seen.append(step.step_id)
        extracts[step.step_id] = set((step.extract or {}).keys())

    if poc.auth.required:
        if poc.auth.login_step is None:
            raise schema_error(
                "auth.login_step is required when auth.required is true", "/poc/auth/login_step"
            )
        if poc.auth.login_step not in seen:
            raise schema_error("auth.login_step must reference a PoC step", "/poc/auth/login_step")

    for kind in ("success", "failure"):
        for index, assertion in enumerate(getattr(poc.assertions, kind)):
            pointer = f"/poc/assertions/{kind}/{index}"
            if assertion.step_id not in seen:
                raise schema_error(
                    "assertion step_id must reference a PoC step", f"{pointer}/step_id"
                )
            if assertion.subject == "json_path_value" and not assertion.json_path:
                raise schema_error(
                    "json_path is required for subject json_path_value", f"{pointer}/json_path"
                )

    _check_sensitive_headers(
        poc.control_check.benign_request.headers, "/poc/control_check/benign_request/headers"
    )


def _check_sensitive_headers(headers: dict[str, str], pointer: str) -> None:
    """Authorization / Cookie / X-Api-Key may only hold placeholders, never live secrets."""
    for name, value in headers.items():
        if name.lower() not in SENSITIVE_HEADERS:
            continue
        rest = PLACEHOLDER_RE.sub("", value)
        rest = re.sub(r"^\s*(Bearer|Basic)\s*", "", rest, flags=re.IGNORECASE)
        if name.lower() == "cookie":
            rest = re.sub(r"[A-Za-z0-9_\-.]+=", "", rest)
            rest = rest.replace(";", "")
        if rest.strip():
            raise schema_error(
                f"header {name} must contain only {{{{sN.name}}}} placeholders, not live values",
                f"{pointer}/{name}",
            )


def _check_placeholders(
    text: str, depends_on: list[str], extracts: dict[str, set[str]], pointer: str
) -> None:
    for match in PLACEHOLDER_RE.finditer(text):
        step_id, key = match.group(1), match.group(2)
        if step_id not in depends_on:
            raise schema_error(
                f"placeholder {{{{{step_id}.{key}}}}} needs '{step_id}' in depends_on",
                f"{pointer}/depends_on",
            )
        if key not in extracts.get(step_id, set()):
            raise schema_error(
                f"placeholder {{{{{step_id}.{key}}}}} is not extracted by step {step_id}",
                pointer,
            )


def _validate_chain(finding: FindingIn, step_ids: list[str]) -> None:
    orders = [c.order for c in finding.chain_steps]
    if orders != list(range(1, len(orders) + 1)):
        raise schema_error("chain_steps order must be contiguous 1..n in sequence", "/chain_steps")
    position = {step_id: n for n, step_id in enumerate(step_ids)}
    previous = -1
    seen: set[str] = set()
    for index, chain_step in enumerate(finding.chain_steps):
        pointer = f"/chain_steps/{index}/poc_step_id"
        if chain_step.poc_step_id not in position:
            raise schema_error("chain step must reference an existing PoC step", pointer)
        if chain_step.poc_step_id in seen:
            raise schema_error("each PoC step may appear once in chain_steps", pointer)
        if position[chain_step.poc_step_id] < previous:
            raise schema_error("chain_steps must follow the PoC step order", pointer)
        seen.add(chain_step.poc_step_id)
        previous = position[chain_step.poc_step_id]


def _validate_sarif(sarif: dict, cwe: str) -> None:
    """Structural SARIF 2.1.0 checks agreed in the standard (not full schema validation)."""
    if sarif.get("version") != "2.1.0":
        raise schema_error("sarif.version must be '2.1.0'", "/sarif/version")
    runs = sarif.get("runs")
    if not isinstance(runs, list) or len(runs) != 1:
        raise schema_error("sarif.runs must contain exactly one run", "/sarif/runs")
    run = runs[0]
    if not isinstance(run, dict):
        raise schema_error("sarif run must be an object", "/sarif/runs/0")
    driver = (run.get("tool") or {}).get("driver") if isinstance(run.get("tool"), dict) else None
    if (
        not isinstance(driver, dict)
        or not isinstance(driver.get("name"), str)
        or not driver["name"]
    ):
        raise schema_error("sarif run needs tool.driver.name", "/sarif/runs/0/tool/driver/name")
    results = run.get("results")
    if not isinstance(results, list) or len(results) != 1:
        raise schema_error("sarif run must contain exactly one result", "/sarif/runs/0/results")
    result = results[0]
    if not isinstance(result, dict) or result.get("ruleId") != cwe:
        raise schema_error("sarif result ruleId must equal cwe", "/sarif/runs/0/results/0/ruleId")
    message = result.get("message")
    if not isinstance(message, dict) or not (message.get("text") or message.get("id")):
        raise schema_error(
            "sarif result needs message.text or message.id", "/sarif/runs/0/results/0/message"
        )


# --------------------------------------------------------------------------- incidents


def _seconds_between(start: str | None, end: str | None) -> int | None:
    if start is None or end is None:
        return None
    return int((parse_utc(end) - parse_utc(start)).total_seconds())


def expected_mtt(incident: IncidentIn) -> dict[str, int | None]:
    """How each MTT metric is derived from the timestamps.

    mttd = detected - attack_started; mttc = contained - detected;
    mttr = resolved - detected. The MTTR base (detection vs attack start) is not stated in
    the standard: TEAM CONFIRMATION NEEDED with Youssef.
    """
    return {
        "mttd_sec": _seconds_between(incident.attack_started_at, incident.detected_at),
        "mttc_sec": _seconds_between(incident.detected_at, incident.contained_at),
        "mttr_sec": _seconds_between(incident.detected_at, incident.resolved_at),
    }


def validate_incident(incident: IncidentIn) -> None:
    order = [
        ("attack_started_at", incident.attack_started_at),
        ("detected_at", incident.detected_at),
    ]
    for later in ("contained_at", "resolved_at"):
        value = getattr(incident, later)
        if value is not None and parse_utc(value) < parse_utc(incident.detected_at):
            raise schema_error(f"{later} cannot be before detected_at", f"/{later}")
    if order[0][1] is not None and parse_utc(order[0][1]) > parse_utc(incident.detected_at):
        raise schema_error("attack_started_at cannot be after detected_at", "/attack_started_at")

    for name, expected in expected_mtt(incident).items():
        sent = getattr(incident, name)
        if sent is None:
            continue
        if expected is None:
            raise schema_error(f"{name} is set but its timestamps are null", f"/{name}")
        if abs(sent - expected) > MTT_TOLERANCE_SEC:
            raise schema_error(
                f"{name}={sent} does not match its timestamps ({expected})", f"/{name}"
            )

    for index, retest in enumerate(incident.poc_retests):
        if retest.result == "patched" and retest.control_check != "passed":
            raise schema_error(
                "a patched retest requires control_check 'passed'",
                f"/poc_retests/{index}/control_check",
            )
