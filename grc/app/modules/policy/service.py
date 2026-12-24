"""Policy hierarchy generator: POLICY -> STANDARD -> SOP (SRS M08-03).

- Drafts are generated only from retrieved, cited regulatory text. With no supporting
  text GRC refuses to generate (no invented requirements).
- Every draft starts as `draft` with origin `ai_draft` (or `template` when the LLM is
  unavailable). Nothing generated is ever approved automatically.
- Each edit creates a new version; history is never overwritten. Editing an approved
  document puts it back to `draft`.
- Only a human with `approvals:decide` (the CISO) may approve or reject, and not a version
  they wrote themselves (separation of duties).
"""

from __future__ import annotations

import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import Settings
from app.core import audit
from app.core.authentication import Principal
from app.core.exceptions import APIError, not_found
from app.models.policy import Policy, PolicyVersion
from app.modules.regulatory_rag import guard
from app.modules.regulatory_rag.backends import BackendUnavailable, RagBackends
from app.modules.regulatory_rag.service import Retrieved, retrieve
from app.schemas.common import format_utc, utcnow

LEVELS = ("policy", "standard", "sop")
POLICY_SCHEMA = {
    "type": "object",
    "properties": {
        "policy": {
            "type": "object",
            "properties": {"title": {"type": "string"}, "statement": {"type": "string"}},
            "required": ["title", "statement"],
        },
        "standard": {
            "type": "object",
            "properties": {
                "title": {"type": "string"},
                "requirements": {"type": "array", "items": {"type": "string"}},
            },
            "required": ["title", "requirements"],
        },
        "sop": {
            "type": "object",
            "properties": {
                "title": {"type": "string"},
                "steps": {"type": "array", "items": {"type": "string"}},
            },
            "required": ["title", "steps"],
        },
        "cited_source_ids": {"type": "array", "items": {"type": "string"}},
    },
    "required": ["policy", "standard", "sop", "cited_source_ids"],
}
POLICY_SYSTEM_PROMPT = guard.SYSTEM_PROMPT + (
    "\nTask: draft a three-level document set for the topic: a short POLICY statement "
    "(what and why), a STANDARD with specific measurable requirements, and an SOP with "
    "numbered operational steps. Base every requirement on the sources and cite them. "
    "These are drafts for human review; never describe them as approved."
)


def _reference(r: Retrieved) -> dict:
    return {
        "chunk_id": r.chunk.chunk_id,
        "framework_id": r.chunk.framework_id,
        "clause_id": r.chunk.clause_id,
        "article_number": r.chunk.article_number,
        "page_start": r.chunk.page_start,
        "page_end": r.chunk.page_end,
        "document_title": r.document.title,
    }


def _ref_lines(refs: list[dict]) -> str:
    lines = []
    for ref in refs:
        where = ref["clause_id"] or (
            f"Article {ref['article_number']}" if ref["article_number"] else "unnumbered section"
        )
        lines.append(
            f"- {ref['framework_id']} {where} ({ref['document_title']}, p.{ref['page_start']})"
        )
    return "\n".join(lines)


def _bodies_from_llm(result: dict, refs: list[dict]) -> dict[str, tuple[str, str]]:
    header = "> AI-generated draft. Requires review and approval by the policy owner and CISO.\n\n"
    tail = "\n\n## Supporting references\n" + _ref_lines(refs)
    std_reqs = "\n".join(f"{i}. {r}" for i, r in enumerate(result["standard"]["requirements"], 1))
    sop_steps = "\n".join(f"{i}. {s}" for i, s in enumerate(result["sop"]["steps"], 1))
    return {
        "policy": (result["policy"]["title"], header + result["policy"]["statement"] + tail),
        "standard": (result["standard"]["title"], header + "## Requirements\n" + std_reqs + tail),
        "sop": (result["sop"]["title"], header + "## Procedure\n" + sop_steps + tail),
    }


def _bodies_from_template(topic: str, refs: list[dict]) -> dict[str, tuple[str, str]]:
    header = (
        "> Template draft (the AI service was unavailable). The policy owner must "
        "write the content from the referenced clauses.\n\n"
    )
    tail = "\n\n## Supporting references\n" + _ref_lines(refs)
    return {
        "policy": (
            f"{topic} Policy",
            header + "## Purpose\n\n## Scope\n\n## Policy statement\n" + tail,
        ),
        "standard": (f"{topic} Standard", header + "## Requirements\n" + tail),
        "sop": (f"{topic} Procedure", header + "## Roles\n\n## Procedure steps\n" + tail),
    }


def generate(
    db: Session,
    backends: RagBackends,
    settings: Settings,
    principal: Principal,
    topic: str,
    framework_ids: list[str] | None,
    owner: str,
) -> list[Policy]:
    hits, _ = retrieve(db, backends, settings, principal, topic, framework_ids)
    if not hits:
        raise APIError(
            422,
            "schema_invalid",
            "No indexed regulatory text supports this topic, "
            "so no draft was generated. Upload the relevant documents first.",
            "topic",
        )
    sources = []
    by_source = {}
    for i, hit in enumerate(hits, start=1):
        sid = f"S{i}"
        text, _ = guard.sanitise(hit.chunk.text)
        sources.append((sid, f"{hit.chunk.framework_id} {hit.chunk.clause_id or ''}".strip(), text))
        by_source[sid] = hit
    prompt = guard.build_user_prompt(f"Topic: {topic}", sources, [])
    try:
        result = backends.llm.generate_json(
            POLICY_SYSTEM_PROMPT, prompt, POLICY_SCHEMA, task="policy_generation"
        )
        cited = [s for s in result.get("cited_source_ids", []) if s in by_source]
        if not cited:
            raise BackendUnavailable("draft did not cite the supplied sources")
        refs = [_reference(by_source[s]) for s in cited]
        bodies, origin = _bodies_from_llm(result, refs), "ai_draft"
    except (BackendUnavailable, KeyError, TypeError):
        refs = [_reference(h) for h in hits]
        bodies, origin = _bodies_from_template(topic, refs), "template"

    now = utcnow()
    created: list[Policy] = []
    parent_id = None
    for level in LEVELS:
        title, body = bodies[level]
        policy = Policy(
            policy_id=str(uuid.uuid4()),
            level=level,
            parent_id=parent_id,
            title=title[:200] or f"{topic} {level}",
            topic=topic[:200],
            owner=owner,
            status="draft",
            current_version=1,
            created_by=principal.actor,
            created_at=now,
            updated_at=now,
        )
        db.add(policy)
        db.flush()  # parent row must exist before the child's foreign key
        db.add(
            PolicyVersion(
                version_id=str(uuid.uuid4()),
                policy_id=policy.policy_id,
                version=1,
                body=body,
                references=refs,
                origin=origin,
                author=principal.actor,
                change_note="Initial generated draft; requires human review",
                created_at=now,
            )
        )
        created.append(policy)
        parent_id = policy.policy_id
    audit.record(
        db,
        principal.audit_actor,
        "policy.generated",
        "policy",
        created[0].policy_id,
        details={
            "topic": topic,
            "origin": origin,
            "references": len(refs),
            "ids": [p.policy_id for p in created],
        },
    )
    db.commit()
    return created


def _get(db: Session, policy_id: str) -> Policy:
    policy = db.get(Policy, policy_id)
    if policy is None:
        raise not_found("Unknown policy_id", "policy_id")
    return policy


def _latest(db: Session, policy: Policy) -> PolicyVersion:
    return db.scalar(
        select(PolicyVersion).where(
            PolicyVersion.policy_id == policy.policy_id,
            PolicyVersion.version == policy.current_version,
        )
    )


def edit(
    db: Session,
    principal: Principal,
    policy_id: str,
    body: str,
    change_note: str,
    title: str | None,
    owner: str | None,
) -> Policy:
    policy = _get(db, policy_id)
    if policy.status == "retired":
        raise APIError(409, "conflict", "Retired documents cannot be edited")
    previous = _latest(db, policy)
    policy.current_version += 1
    policy.updated_at = utcnow()
    if title:
        policy.title = title
    if owner:
        policy.owner = owner
    old_status = policy.status
    if policy.status in ("approved", "in_review", "rejected"):
        policy.status = "draft"  # any change needs a fresh review
        policy.decided_by = policy.decided_at = policy.decision_rationale = None
    db.add(
        PolicyVersion(
            version_id=str(uuid.uuid4()),
            policy_id=policy_id,
            version=policy.current_version,
            body=body,
            references=previous.references if previous else [],
            origin="human",
            author=principal.actor,
            change_note=change_note,
            created_at=policy.updated_at,
        )
    )
    audit.record(
        db,
        principal.audit_actor,
        "policy.edited",
        "policy",
        policy_id,
        details={
            "version": policy.current_version,
            "status_before": old_status,
            "change_note": change_note,
        },
    )
    db.commit()
    return policy


def submit(db: Session, principal: Principal, policy_id: str) -> Policy:
    policy = _get(db, policy_id)
    if policy.status not in ("draft", "rejected"):
        raise APIError(409, "conflict", f"Cannot submit a document in status {policy.status}")
    policy.status = "in_review"
    policy.updated_at = utcnow()
    audit.record(
        db,
        principal.audit_actor,
        "policy.submitted",
        "policy",
        policy_id,
        details={"version": policy.current_version},
    )
    db.commit()
    return policy


def decide(
    db: Session, principal: Principal, policy_id: str, decision: str, rationale: str
) -> Policy:
    if principal.kind != "human":
        raise APIError(403, "forbidden", "Only a human CISO can approve or reject policies")
    policy = _get(db, policy_id)
    if policy.status != "in_review":
        raise APIError(409, "conflict", "Only documents in review can be decided")
    version = _latest(db, policy)
    if version is not None and version.author == principal.actor:
        # Separation of duties: whoever generated or edited this version cannot decide it.
        raise APIError(409, "conflict", "You cannot approve or reject a version you authored")
    now = utcnow()
    policy.status = "approved" if decision == "approve" else "rejected"
    policy.decided_by = principal.actor
    policy.decided_at = now
    policy.decision_rationale = rationale
    policy.updated_at = now
    audit.record(
        db,
        principal.audit_actor,
        f"policy.{policy.status}",
        "policy",
        policy_id,
        details={"version": policy.current_version, "rationale": rationale},
    )
    db.commit()
    return policy


def to_dict(db: Session, policy: Policy, with_versions: bool = False) -> dict:
    latest = _latest(db, policy)
    out = {
        "policy_id": policy.policy_id,
        "level": policy.level,
        "parent_id": policy.parent_id,
        "title": policy.title,
        "topic": policy.topic,
        "owner": policy.owner,
        "status": policy.status,
        "current_version": policy.current_version,
        "created_by": policy.created_by,
        "created_at": format_utc(policy.created_at),
        "updated_at": format_utc(policy.updated_at),
        "decided_by": policy.decided_by,
        "decided_at": format_utc(policy.decided_at) if policy.decided_at else None,
        "decision_rationale": policy.decision_rationale,
        "body": latest.body if latest else "",
        "origin": latest.origin if latest else None,
        "references": latest.references if latest else [],
        "children": [
            c.policy_id
            for c in db.scalars(select(Policy).where(Policy.parent_id == policy.policy_id))
        ],
    }
    if with_versions:
        out["versions"] = [
            {
                "version": v.version,
                "origin": v.origin,
                "author": v.author,
                "change_note": v.change_note,
                "created_at": format_utc(v.created_at),
                "body": v.body,
            }
            for v in db.scalars(
                select(PolicyVersion)
                .where(PolicyVersion.policy_id == policy.policy_id)
                .order_by(PolicyVersion.version)
            )
        ]
    return out


def list_policies(db: Session, status: str | None, level: str | None) -> list[Policy]:
    stmt = select(Policy)
    if status:
        stmt = stmt.where(Policy.status == status)
    if level:
        stmt = stmt.where(Policy.level == level)
    return list(db.scalars(stmt.order_by(Policy.created_at.desc())))
