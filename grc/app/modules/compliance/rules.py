"""Pure compliance rules (no database): mapping checks, status checks, gap maths.

Kept separate so the logic can be unit-tested and explained line by line.
"""

from __future__ import annotations

CLASSIFICATIONS = ("equivalent", "overlapping", "partial", "framework_specific")
CLASSIFICATION_MEANING = {
    "equivalent": "Both clauses require the same outcome; meeting one meets the other.",
    "overlapping": "The clauses share a core requirement but each also asks for something "
    "the other does not.",
    "partial": "One clause covers only part of the other.",
    "framework_specific": "No counterpart exists in the target framework.",
}
STATUSES = ("not_assessed", "implemented", "partial", "missing")
MIN_RATIONALE = 40

# Evidence types and how they bear on a requirement's status.
SUPPORTS = {"policy", "incident", "document"}
CONTRADICTS = {"finding"}
CONTEXT = {"risk"}
EVIDENCE_TYPES = SUPPORTS | CONTRADICTS | CONTEXT


def mapping_errors(
    *,
    classification: str,
    source_framework: str,
    target_framework: str,
    target_framework_of_requirement: str | None,
    source_text: str,
    target_text: str | None,
    rationale: str,
    supporting_evidence: list,
) -> list[tuple[str, str]]:
    """Return (json_pointer, message) problems. Empty list = the mapping is acceptable."""
    errors: list[tuple[str, str]] = []
    if classification not in CLASSIFICATIONS:
        errors.append(("/classification", f"must be one of {list(CLASSIFICATIONS)}"))
        return errors
    if target_framework == source_framework:
        errors.append(("/target_framework_id", "must differ from the source framework"))
    if len(rationale.strip()) < MIN_RATIONALE:
        errors.append(
            (
                "/rationale",
                f"a legal/technical rationale of at least {MIN_RATIONALE} characters is required",
            )
        )
    if not source_text.strip():
        errors.append(("/source_requirement_id", "the source clause has no text"))
    if classification == "framework_specific":
        if target_framework_of_requirement is not None:
            errors.append(
                ("/target_requirement_id", "must be empty for a framework-specific mapping")
            )
        return errors
    if target_framework_of_requirement is None:
        errors.append(("/target_requirement_id", "is required for this classification"))
    elif target_framework_of_requirement != target_framework:
        errors.append(("/target_requirement_id", "belongs to a different framework"))
    if not (target_text or "").strip():
        errors.append(("/target_requirement_id", "the target clause has no text"))
    if not supporting_evidence:
        # Similarity alone is never enough: a reviewer needs something to check.
        errors.append(
            (
                "/supporting_evidence",
                "at least one piece of supporting evidence is "
                "required (a similarity score is not evidence)",
            )
        )
    return errors


def status_errors(
    status: str, evidence: list[dict], open_findings: int, note: str | None, applicable: bool
) -> list[tuple[str, str]]:
    """Rules for setting a requirement's implementation status."""
    errors: list[tuple[str, str]] = []
    if not applicable:
        if not note:
            errors.append(("/status_note", "explain why the requirement is not applicable"))
        return errors
    if status not in STATUSES:
        errors.append(("/implementation_status", f"must be one of {list(STATUSES)}"))
        return errors
    supporting = [e for e in evidence if e["type"] in SUPPORTS]
    if status == "implemented":
        if not supporting:
            errors.append(
                (
                    "/evidence",
                    "implemented needs at least one supporting evidence item "
                    "(approved policy, contained incident or document)",
                )
            )
        if open_findings:
            errors.append(
                (
                    "/evidence",
                    f"{open_findings} open Red finding(s) contradict this "
                    "control; use partial or missing until they are fixed",
                )
            )
    if status == "partial" and not (evidence and note):
        errors.append(("/status_note", "partial needs evidence and a note on what is missing"))
    if status == "missing" and not note:
        errors.append(("/status_note", "explain what is missing"))
    return errors


def gap_summary(requirements: list[dict]) -> dict:
    """requirements: [{applicable, implementation_status}] for one framework."""
    applicable = [r for r in requirements if r["applicable"]]
    counts = {s: sum(r["implementation_status"] == s for r in applicable) for s in STATUSES}
    total = len(applicable)
    coverage = None
    strict = None
    if total:
        # Partial counts as half. Documented in docs/grc/compliance-mapping.md.
        coverage = round((counts["implemented"] + 0.5 * counts["partial"]) * 100 / total, 1)
        strict = round(counts["implemented"] * 100 / total, 1)
    return {
        "total_requirements": len(requirements),
        "applicable_requirements": total,
        "not_applicable": len(requirements) - total,
        "implemented": counts["implemented"],
        "partially_implemented": counts["partial"],
        "missing": counts["missing"],
        "awaiting_review": counts["not_assessed"],
        "coverage_percent": coverage,
        "strict_coverage_percent": strict,
    }
