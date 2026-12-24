"""Risk treatment plans (SRS M11-01), optimizer runs (M11-02) and acceptance (M11-03).

Strategies:
- mitigate / transfer / avoid: reduce the residual score by `expected_reduction` points
  once done. The register itself only changes through evidence (a Red retest or Blue
  containment), so completing a plan marks the risk "treated_pending_verification".
- accept: no reduction; the plan goes straight to PENDING_CISO_APPROVAL and only a CISO
  decision can turn the risk "accepted".
"""

from __future__ import annotations

import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core import audit
from app.core.authentication import Principal
from app.core.exceptions import APIError, not_found, schema_error
from app.models.policy import Policy
from app.models.risk import RiskItem
from app.models.treatment import ApprovalRequest, TreatmentPlan
from app.modules.approvals import service as approvals
from app.modules.treatment import optimizer
from app.schemas.common import format_utc, utcnow

REDUCING = ("mitigate", "transfer", "avoid")
EDITABLE = ("proposed", "planned", "in_progress")
TRANSITIONS = {
    "proposed": {"planned", "cancelled"},
    "planned": {"in_progress", "cancelled", "proposed"},
    "in_progress": {"completed", "cancelled"},
}


def to_dict(plan: TreatmentPlan) -> dict:
    return {
        "treatment_id": plan.treatment_id,
        "risk_id": plan.risk_id,
        "strategy": plan.strategy,
        "description": plan.description,
        "required_resources": plan.required_resources,
        "estimated_cost": plan.estimated_cost,
        "expected_reduction": plan.expected_reduction,
        "owner": plan.owner,
        "deadline": plan.deadline,
        "status": plan.status,
        "rationale": plan.rationale,
        "mandatory": plan.mandatory,
        "depends_on": plan.depends_on,
        "approval_request_id": plan.approval_request_id,
        "completion_evidence": plan.completion_evidence,
        "created_by": plan.created_by,
        "created_at": format_utc(plan.created_at),
        "updated_at": format_utc(plan.updated_at),
    }


def _risk(db: Session, risk_id: str) -> RiskItem:
    risk = db.get(RiskItem, risk_id)
    if risk is None:
        raise not_found("Unknown risk_id", "/risk_id")
    return risk


def get(db: Session, treatment_id: str) -> TreatmentPlan:
    plan = db.get(TreatmentPlan, treatment_id)
    if plan is None:
        raise not_found("Unknown treatment_id", "treatment_id")
    return plan


def _check_reduction(strategy: str, reduction: int, risk: RiskItem) -> None:
    if strategy == "accept":
        if reduction != 0:
            raise schema_error(
                "Accepting a risk does not reduce it: expected_reduction must be 0",
                "/expected_reduction",
            )
        return
    cap = risk.residual_score - 1  # the residual score cannot go below 1
    if cap < 1:
        raise schema_error(
            "This risk is already at the minimum residual score (1)", "/expected_reduction"
        )
    if not 1 <= reduction <= cap:
        raise schema_error(
            f"expected_reduction must be 1..{cap} for this risk "
            f"(residual score {risk.residual_score})",
            "/expected_reduction",
        )


def _check_dependencies(db: Session, treatment_id: str | None, depends_on: list[str]) -> None:
    if treatment_id and treatment_id in depends_on:
        raise schema_error("A treatment cannot depend on itself", "/depends_on")
    for dep_id in depends_on:
        dep = db.get(TreatmentPlan, dep_id)
        if dep is None:
            raise schema_error(f"Unknown dependency {dep_id}", "/depends_on")
        if dep.strategy == "accept":
            raise schema_error("A treatment cannot depend on a risk acceptance", "/depends_on")
    # cycle check: walk dependencies of dependencies
    if treatment_id:
        stack, seen = list(depends_on), set()
        while stack:
            current = stack.pop()
            if current == treatment_id:
                raise schema_error("Dependencies would form a cycle", "/depends_on")
            if current in seen:
                continue
            seen.add(current)
            node = db.get(TreatmentPlan, current)
            stack.extend(node.depends_on if node else [])


def risk_snapshot(db: Session, risk_id: str) -> dict:
    risk = db.get(RiskItem, risk_id)
    if risk is None:
        return {"missing": True}
    return {
        "risk_id": risk.risk_id,
        "title": risk.title,
        "asset_id": risk.asset_id,
        "residual_score": risk.residual_score,
        "residual_rating": risk.residual_rating,
        "methodology": risk.methodology,
        "status": risk.status,
    }


def create(db: Session, principal: Principal, data: dict) -> TreatmentPlan:
    risk = _risk(db, data["risk_id"])
    if risk.status != "open":
        raise APIError(409, "conflict", f"Risk is {risk.status}; only open risks can be treated")
    _check_reduction(data["strategy"], data["expected_reduction"], risk)
    _check_dependencies(db, None, data.get("depends_on", []))
    now = utcnow()
    plan = TreatmentPlan(
        treatment_id=str(uuid.uuid4()),
        status="proposed",
        created_by=principal.actor,
        created_at=now,
        updated_at=now,
        **data,
    )
    db.add(plan)
    db.flush()
    if plan.strategy == "accept":
        if plan.mandatory or plan.depends_on:
            raise schema_error(
                "A risk acceptance cannot be mandatory or have dependencies", "/strategy"
            )
        request = approvals.submit(
            db,
            principal,
            request_type="risk_acceptance",
            subject_id=risk.risk_id,
            title=f"Accept risk: {risk.title}"[:200],
            justification=plan.rationale,
            snapshot={"risk": risk_snapshot(db, risk.risk_id), "treatment_id": plan.treatment_id},
            treatment_id=plan.treatment_id,
            valid_until=plan.deadline,
        )
        plan.status = "pending_ciso_approval"
        plan.approval_request_id = request.request_id
        risk.treatment_status = "acceptance_pending"
    else:
        risk.treatment_status = "treatment_planned"
    audit.record(
        db,
        principal.audit_actor,
        "treatment.created",
        "treatment",
        plan.treatment_id,
        details={
            "risk_id": risk.risk_id,
            "strategy": plan.strategy,
            "cost": plan.estimated_cost,
            "reduction": plan.expected_reduction,
        },
    )
    db.commit()
    return plan


def update(db: Session, principal: Principal, treatment_id: str, changes: dict) -> TreatmentPlan:
    plan = get(db, treatment_id)
    if plan.strategy == "accept":
        raise APIError(
            409,
            "conflict",
            "A risk acceptance changes only through the CISO "
            "approval workflow (withdraw it and create a new one)",
        )
    if plan.status not in EDITABLE:
        raise APIError(409, "conflict", f"A {plan.status} treatment cannot be edited")
    risk = _risk(db, plan.risk_id)
    new_status = changes.pop("status", None)
    if "expected_reduction" in changes:
        _check_reduction(plan.strategy, changes["expected_reduction"], risk)
    if "depends_on" in changes:
        _check_dependencies(db, treatment_id, changes["depends_on"])
    before = {k: getattr(plan, k) for k in changes}
    for key, value in changes.items():
        setattr(plan, key, value)
    if new_status and new_status != plan.status:
        if new_status not in TRANSITIONS.get(plan.status, set()):
            raise APIError(409, "conflict", f"Cannot move from {plan.status} to {new_status}")
        if new_status == "completed":
            if not plan.completion_evidence:
                raise schema_error(
                    "completion_evidence is required to complete a treatment",
                    "/completion_evidence",
                )
            # The score drops only when evidence (a Red retest or Blue containment) shows it.
            risk.treatment_status = "treated_pending_verification"
        before["status"] = plan.status
        plan.status = new_status
    plan.updated_at = utcnow()
    audit.record(
        db,
        principal.audit_actor,
        "treatment.updated",
        "treatment",
        treatment_id,
        details={"before": before, "after": {**changes, "status": plan.status}},
    )
    db.commit()
    return plan


def list_plans(db: Session, risk_id: str | None, status: str | None) -> list[TreatmentPlan]:
    stmt = select(TreatmentPlan)
    if risk_id:
        stmt = stmt.where(TreatmentPlan.risk_id == risk_id)
    if status:
        stmt = stmt.where(TreatmentPlan.status == status)
    return list(db.scalars(stmt.order_by(TreatmentPlan.created_at)))


# ---------------------------------------------------------------- optimizer
def optimize(
    db: Session, principal: Principal, budget: int, treatment_ids: list[str] | None, apply: bool
) -> dict:
    stmt = select(TreatmentPlan).where(
        TreatmentPlan.strategy.in_(REDUCING), TreatmentPlan.status.in_(("proposed", "planned"))
    )
    if treatment_ids:
        stmt = stmt.where(TreatmentPlan.treatment_id.in_(treatment_ids))
    plans = [
        p
        for p in db.scalars(stmt.order_by(TreatmentPlan.created_at))
        if db.get(RiskItem, p.risk_id).status == "open"
    ]
    if treatment_ids and len(plans) != len(set(treatment_ids)):
        found = {p.treatment_id for p in plans}
        missing = [t for t in treatment_ids if t not in found]
        raise schema_error(
            f"Not eligible (unknown, accepted, finished or on a closed risk): {missing}",
            "/treatment_ids",
        )
    ids = {p.treatment_id for p in plans}
    excluded = {}
    candidates = []
    for plan in plans:
        deps = []
        for dep in plan.depends_on:
            if dep in ids:
                deps.append(dep)
            elif db.get(TreatmentPlan, dep).status in ("in_progress", "completed"):
                continue  # already being done, so the dependency is satisfied
            else:
                excluded[plan.treatment_id] = f"depends on {dep}, which is not a candidate"
        if plan.treatment_id in excluded:
            continue
        candidates.append(
            optimizer.Candidate(
                id=plan.treatment_id,
                label=plan.description[:60],
                cost=plan.estimated_cost,
                reduction=plan.expected_reduction,
                group=plan.risk_id,
                mandatory=plan.mandatory,
                depends_on=tuple(deps),
            )
        )
    # drop candidates whose dependency was itself excluded (repeat until stable)
    changed = True
    while changed:
        changed = False
        kept = {c.id for c in candidates}
        for c in list(candidates):
            if any(d not in kept for d in c.depends_on):
                excluded[c.id] = "its dependency could not be considered"
                candidates.remove(c)
                changed = True
    caps = {c.group: db.get(RiskItem, c.group).residual_score - 1 for c in candidates}
    try:
        result = optimizer.solve(candidates, budget, caps)
    except optimizer.OptimizerError as exc:
        raise APIError(422, "schema_invalid", str(exc), "/budget") from exc
    except optimizer.SolverUnavailable as exc:
        raise APIError(503, "internal", str(exc)) from exc

    by_id = {p.treatment_id: p for p in plans}

    def row(treatment_id: str) -> dict:
        p = by_id[treatment_id]
        return {
            "treatment_id": treatment_id,
            "risk_id": p.risk_id,
            "strategy": p.strategy,
            "description": p.description,
            "cost": p.estimated_cost,
            "reduction": p.expected_reduction,
            "mandatory": p.mandatory,
            "explanation": result.explanations.get(
                treatment_id, f"Excluded: {excluded.get(treatment_id)}"
            ),
        }

    if apply:
        for treatment_id in result.selected:
            if by_id[treatment_id].status == "proposed":
                by_id[treatment_id].status = "planned"
                by_id[treatment_id].updated_at = utcnow()
    audit.record(
        db,
        principal.audit_actor,
        "treatment.optimized",
        "treatment",
        None,
        details={
            "budget": budget,
            "solver": result.solver,
            "selected": result.selected,
            "total_cost": result.total_cost,
            "reduction": result.total_reduction,
            "applied": apply,
        },
    )
    db.commit()
    return {
        "budget": budget,
        "solver": result.solver,
        "objective": "maximise expected risk reduction, then minimise cost",
        "selected": [row(t) for t in result.selected],
        "rejected": [row(t) for t in result.rejected] + [row(t) for t in excluded],
        "total_cost": result.total_cost,
        "total_reduction": result.total_reduction,
        "remaining_budget": result.remaining_budget,
        "applied": apply,
    }


# ---------------------------------------------------------------- approval handlers
def _acceptance_apply(db: Session, request: ApprovalRequest, approved: bool, actor: str) -> None:
    plan = db.get(TreatmentPlan, request.treatment_id)
    risk = db.get(RiskItem, request.subject_id)
    plan.status = "approved" if approved else "rejected"
    plan.updated_at = utcnow()
    if approved:
        risk.status = "accepted"
        risk.treatment_status = "accepted"
    else:
        risk.treatment_status = "acceptance_rejected"


def _acceptance_withdrawn(db: Session, request: ApprovalRequest) -> None:
    plan = db.get(TreatmentPlan, request.treatment_id)
    plan.status = "cancelled"
    db.get(RiskItem, request.subject_id).treatment_status = "untreated"


def _acceptance_snapshot(db: Session, risk_id: str) -> dict:
    request = db.scalar(
        select(ApprovalRequest).where(
            ApprovalRequest.subject_id == risk_id,
            ApprovalRequest.request_type == "risk_acceptance",
            ApprovalRequest.status == approvals.PENDING,
        )
    )
    return {
        "risk": risk_snapshot(db, risk_id),
        "treatment_id": request.treatment_id if request else None,
    }


ACCEPTANCE_HANDLER = approvals.Handler(
    _acceptance_snapshot, _acceptance_apply, _acceptance_withdrawn
)


def policy_snapshot(db: Session, policy_id: str) -> dict:
    policy = db.get(Policy, policy_id)
    if policy is None:
        return {"missing": True}
    return {
        "policy_id": policy.policy_id,
        "title": policy.title,
        "version": policy.current_version,
        "status": policy.status,
    }


def submit_policy_exception(
    db: Session,
    principal: Principal,
    policy_id: str,
    title: str,
    justification: str,
    valid_until: str,
) -> ApprovalRequest:
    if db.get(Policy, policy_id) is None:
        raise not_found("Unknown policy_id", "/policy_id")
    request = approvals.submit(
        db,
        principal,
        request_type="policy_exception",
        subject_id=policy_id,
        title=title,
        justification=justification,
        snapshot=policy_snapshot(db, policy_id),
        valid_until=valid_until,
    )
    db.commit()
    return request


EXCEPTION_HANDLER = approvals.Handler(
    policy_snapshot,
    lambda db, request, approved, actor: None,  # the decision itself is the record
    lambda db, request: None,
)
