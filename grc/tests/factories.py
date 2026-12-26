"""Builders for valid contract payloads. Tests copy and break one field at a time."""

from __future__ import annotations

import copy
import uuid

JUICE_SHOP = "d8162aaf-6c70-42ed-8e96-7ffa40104d0e"  # juice-shop.lab, tier 2
WIKI = "521b2a61-a5b6-436d-85c6-f5a0d1763638"  # wiki.corp.lab, tier 4
PAYMENTS = "372d7ede-d108-4d42-9554-bdbb29f34445"  # payments-api.corp.lab, tier 1
STANDALONE_EXERCISE = "66f67171-8704-4437-9b92-de4f9b4715af"

XSS_VECTOR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"  # base score 6.1


def new_id() -> str:
    return str(uuid.uuid4())


def finding(
    asset_id: str = JUICE_SHOP,
    exercise_run_id: str = STANDALONE_EXERCISE,
    finding_id: str | None = None,
) -> dict:
    finding_id = finding_id or new_id()
    evidence = {
        "type": "dom_execution",
        "detail": "alert fired in headless browser",
        "artifact_ref": "runs/x/console.log",
    }
    poc = {
        "schema_version": "1.0",
        "poc_id": new_id(),
        "finding_id": finding_id,
        "asset_id": asset_id,
        "exercise_run_id": exercise_run_id,
        "vulnerability": {
            "category": "web",
            "name": "Reflected XSS",
            "cwe": "CWE-79",
            "mitre_attack_id": "T1059.007",
            "cvss_vector": XSS_VECTOR,
            "cvss_score": 6.1,
        },
        "auth": {"required": True, "login_step": "s1", "session_type": "jwt"},
        "steps": [
            {
                "step_id": "s1",
                "depends_on": [],
                "method": "POST",
                "url": "http://juice-shop.lab:3000/rest/user/login",
                "headers": {"Content-Type": "application/json"},
                "body": {"email": "test@lab", "password": "synthetic-lab-pass"},
                "timeout_ms": 5000,
                "expected": {
                    "status": 200,
                    "json_path": "$.authentication.token",
                    "body_contains": None,
                },
                "extract": {"token": "$.authentication.token"},
            },
            {
                "step_id": "s2",
                "depends_on": ["s1"],
                "method": "GET",
                "url": "http://juice-shop.lab:3000/search?q=PAYLOAD",
                "headers": {"Authorization": "Bearer {{s1.token}}"},
                "body": None,
                "timeout_ms": 5000,
                "expected": {"status": 200, "json_path": None, "body_contains": "reflected-marker"},
                "extract": {},
            },
        ],
        "evidence": evidence,
        "assertions": {
            "success": [
                {
                    "step_id": "s2",
                    "subject": "evidence_observed",
                    "op": "eq",
                    "value": True,
                    "json_path": None,
                }
            ],
            "failure": [
                {"step_id": "s2", "subject": "status", "op": "eq", "value": 403, "json_path": None}
            ],
        },
        "control_check": {
            "benign_request": {
                "method": "GET",
                "url": "http://juice-shop.lab:3000/rest/products",
                "headers": {"Authorization": "Bearer {{s1.token}}"},
            },
            "expected": {"status": 200, "body_contains": "products"},
            "auth_validated": True,
            "target_reachable": True,
            "timeout_ms": 5000,
            "result": "passed",
        },
        "replay": {
            "status": "verified",
            "result": "vulnerable",
            "control_check": "passed",
            "verified_at": "2026-12-14T09:05:00Z",
            "verifier": "playwright",
        },
        "created_at": "2026-12-14T09:05:00Z",
    }
    return {
        "schema_version": "1.0",
        "finding_id": finding_id,
        "exercise_run_id": exercise_run_id,
        "asset_id": asset_id,
        "title": "Reflected XSS in product search",
        "cwe": "CWE-79",
        "stride": ["tampering", "information_disclosure"],
        "mitre_attack_id": "T1059.007",
        "cvss_vector": XSS_VECTOR,
        "cvss_score": 6.1,
        "verified": True,
        "evidence": copy.deepcopy(evidence),
        "poc": poc,
        "chain_steps": [
            {
                "order": 1,
                "poc_step_id": "s1",
                "mitre_attack_id": "T1078",
                "description": "Log in with a synthetic lab account",
            },
            {
                "order": 2,
                "poc_step_id": "s2",
                "mitre_attack_id": "T1059.007",
                "description": "Inject script into the search parameter",
            },
        ],
        "detected_at": "2026-12-14T09:05:30Z",
        "sarif": {
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {"driver": {"name": "red-agent", "version": "1.0.0"}},
                    "results": [
                        {
                            "ruleId": "CWE-79",
                            "level": "error",
                            "message": {"text": "Reflected XSS in search"},
                        }
                    ],
                }
            ],
        },
    }


def incident(
    asset_id: str = JUICE_SHOP,
    exercise_run_id: str = STANDALONE_EXERCISE,
    incident_id: str | None = None,
    revision: int = 1,
    status: str = "executed",
    action: str = "virtual_patch",
    related: list[str] | None = None,
    approved_by: str | None = "analyst-001",
) -> dict:
    return {
        "schema_version": "1.0",
        "incident_id": incident_id or new_id(),
        "exercise_run_id": exercise_run_id,
        "asset_id": asset_id,
        "revision": revision,
        "alert_ids": [new_id()],
        "mitre_ids": ["T1059.007"],
        "xai_explanation": {
            "model": "rules+isolation_forest",
            "score": 0.91,
            "top_features": ["script_tag_in_query", "rare_user_agent"],
            "summary": "Script payload in search parameter matched XSS rule.",
        },
        "containment_action": action,
        "containment_status": status,
        "approved_by": approved_by,
        "attack_started_at": "2026-12-14T09:00:00Z",
        "detected_at": "2026-12-14T09:01:30Z",
        "contained_at": "2026-12-14T09:05:00Z" if status == "executed" else None,
        "resolved_at": None,
        "mttd_sec": 90,
        "mttc_sec": 210 if status == "executed" else None,
        "mttr_sec": None,
        "related_finding_ids": related or [],
        "poc_retests": [],
    }
